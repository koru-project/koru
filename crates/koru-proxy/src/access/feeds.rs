//! IP feeds: address lists that koru fetches and refreshes by itself, such
//! as Spamhaus DROP, Tor exit nodes or FireHOL, for `ip_deny` and rules.
//!
//! A feed is declared once under `[[server.ip_feed]]` and named in a list
//! as `"feed:<name>"`. Its addresses live in a process-wide registry, so a
//! reload keeps what was fetched; with `server.ip_feed_dir` each list is
//! also kept on disk and read at start, before the first fetch.
//!
//! A feed never matches a private, loopback or link-local address: lists
//! such as FireHOL's include 10.0.0.0/8 and 192.168.0.0/16 as bogons, and
//! used as a deny list they would refuse koru's own network.

use std::collections::HashMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::{Duration, Instant, SystemTime};

use arc_swap::ArcSwap;
use serde::{Deserialize, Serialize};

use crate::access::policy::IpNet;

/// The most a feed may be, fetched or read.
pub const MAX_SIZE: usize = 32 << 20;
/// How often a fetched feed is refreshed unless set, and at least.
pub const DEFAULT_REFRESH: Duration = Duration::from_secs(3600);
pub const MIN_REFRESH: Duration = Duration::from_secs(600);
/// A file feed is read again when it changes, looked at this often.
pub const FILE_CHECK: Duration = Duration::from_secs(10);
/// After a failed fetch, the next try; sooner when there is no list yet.
const RETRY: Duration = Duration::from_secs(300);
const FIRST_RETRY: Duration = Duration::from_secs(30);

/// `[[server.ip_feed]]` as written.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawFeed {
    pub name: String,
    pub url: Option<String>,
    pub file: Option<String>,
    pub refresh_secs: Option<u64>,
}

/// Where a feed comes from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Source {
    Url(String),
    File(PathBuf),
}

impl RawFeed {
    pub fn parse(&self) -> Result<(String, Source, Duration), String> {
        let name = &self.name;
        if name.is_empty() || name.len() > 64 || !name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_') {
            return Err(format!("ip_feed {name:?}: a name is lower-case letters, digits, `-` and `_`"));
        }
        let source = match (&self.url, &self.file) {
            (Some(url), None) if url.starts_with("https://") || url.starts_with("http://") => Source::Url(url.clone()),
            (Some(url), None) => return Err(format!("ip_feed {name}: url {url:?} must start with https:// or http://")),
            (None, Some(file)) if !file.is_empty() => Source::File(file.into()),
            _ => return Err(format!("ip_feed {name}: give it a `url` or a `file`, one of them")),
        };
        let refresh = match (&source, self.refresh_secs) {
            (Source::File(_), Some(_)) => return Err(format!("ip_feed {name}: a file is read again when it changes; refresh_secs is for a url")),
            (Source::File(_), None) => FILE_CHECK,
            (Source::Url(_), None) => DEFAULT_REFRESH,
            (Source::Url(_), Some(s)) if Duration::from_secs(s) < MIN_REFRESH => {
                return Err(format!("ip_feed {name}: refresh_secs must be at least {} (lists ask not to be fetched more often)", MIN_REFRESH.as_secs()));
            }
            (Source::Url(_), Some(s)) => Duration::from_secs(s),
        };
        Ok((name.clone(), source, refresh))
    }
}

/// Address ranges, merged and sorted, in IPv6 space (IPv4 as
/// `::ffff:a.b.c.d`): a lookup is a binary search.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Ranges(Vec<(u128, u128)>);

fn as_v6(ip: IpAddr) -> u128 {
    match ip {
        IpAddr::V4(v4) => u128::from(v4.to_ipv6_mapped()),
        IpAddr::V6(v6) => u128::from(v6),
    }
}

impl Ranges {
    fn from_nets(nets: &[IpNet]) -> Self {
        let mut spans: Vec<(u128, u128)> = nets
            .iter()
            .map(|n| {
                let (addr, prefix) = n.parts();
                let (start, bits) = match addr {
                    IpAddr::V4(_) => (as_v6(addr), 96 + u32::from(prefix)),
                    IpAddr::V6(_) => (as_v6(addr), u32::from(prefix)),
                };
                let host = if bits >= 128 { 0 } else { u128::MAX >> bits };
                (start & !host, start | host)
            })
            .collect();
        spans.sort_unstable();
        let mut merged: Vec<(u128, u128)> = Vec::with_capacity(spans.len());
        for (start, end) in spans {
            match merged.last_mut() {
                Some(last) if start <= last.1.saturating_add(1) => last.1 = last.1.max(end),
                _ => merged.push((start, end)),
            }
        }
        Self(merged)
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        let ip = match ip {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
            v4 => v4,
        };
        let x = as_v6(ip);
        let i = self.0.partition_point(|(start, _)| *start <= x);
        i > 0 && self.0[i - 1].1 >= x
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// What a list held: its ranges, and how many lines were taken and passed
/// over.
#[derive(Debug, Default)]
pub struct Parsed {
    pub ranges: Ranges,
    pub entries: usize,
    pub skipped: usize,
}

/// Read a list: one address or CIDR block a line, the first word of it;
/// comments after `#` or `;`; or JSON lines with a `cidr` (Spamhaus).
/// Blocks broader than /8 (IPv4) or /16 (IPv6) are passed over: no list
/// means to refuse an eighth of the internet.
pub fn parse_list(text: &str) -> Parsed {
    let mut nets = Vec::new();
    let mut skipped = 0;
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with(['#', ';']) || line.starts_with("//") {
            continue;
        }
        let entry = if line.starts_with('{') {
            match serde_json::from_str::<serde_json::Value>(line) {
                // Spamhaus ends with a line of metadata.
                Ok(v) if v.get("type").and_then(|t| t.as_str()) == Some("metadata") => continue,
                Ok(v) => v.get("cidr").or_else(|| v.get("ip")).and_then(|c| c.as_str()).map(str::to_string),
                Err(_) => None,
            }
        } else {
            line.split(|c: char| c.is_whitespace() || c == ';' || c == ',' || c == '#').next().map(str::to_string)
        };
        match entry.as_deref().map(IpNet::parse) {
            Some(Ok(net)) if net.parts().1 >= if net.parts().0.is_ipv4() { 8 } else { 16 } => nets.push(net),
            _ => skipped += 1,
        }
    }
    Parsed { entries: nets.len(), ranges: Ranges::from_nets(&nets), skipped }
}

/// Addresses no feed matches: this host and its private networks.
fn is_private(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_private() || v4.is_loopback() || v4.is_link_local() || v4.is_unspecified() || (v4.octets()[0] == 100 && (v4.octets()[1] & 0xc0) == 64),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => is_private(IpAddr::V4(v4)),
            None => v6.is_loopback() || v6.is_unspecified() || (v6.segments()[0] & 0xfe00) == 0xfc00 || (v6.segments()[0] & 0xffc0) == 0xfe80,
        },
    }
}

/// How a feed is doing, for the admin interface and the metrics.
#[derive(Debug, Clone, Default, Serialize)]
pub struct Status {
    pub name: String,
    pub source: String,
    /// Address ranges in force.
    pub entries: usize,
    /// Lines that were not addresses, or too broad, in the last list read.
    pub skipped: usize,
    /// When the list in force was read (seconds since 1970).
    pub updated: Option<u64>,
    /// Why the last attempt failed; the list before it stays in force.
    pub error: Option<String>,
}

/// One feed: its addresses, swapped whole when a new list comes.
pub struct Feed {
    pub name: String,
    pub source: Source,
    ranges: ArcSwap<Ranges>,
    status: Mutex<Status>,
    next: Mutex<Instant>,
    /// For a file: when it was last changed, as last read.
    modified: Mutex<Option<SystemTime>>,
    cache: Option<PathBuf>,
}

impl std::fmt::Debug for Feed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Feed({})", self.name)
    }
}

fn registry() -> &'static Mutex<HashMap<String, Weak<Feed>>> {
    static R: OnceLock<Mutex<HashMap<String, Weak<Feed>>>> = OnceLock::new();
    R.get_or_init(Default::default)
}

fn now_secs() -> u64 {
    SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

impl Feed {
    /// The feed `name` from `source`: the one already running when it has
    /// the same source and cache (a reload keeps its addresses), otherwise
    /// a new one, with what the cache or the file holds. Nothing running
    /// is changed: a configuration that is only checked (`koru check`, the
    /// admin's validation) and never applied leaves the live feeds alone.
    pub fn declare(name: &str, source: Source, refresh: Duration, cache_dir: Option<&Path>) -> Arc<Feed> {
        let mut reg = registry().lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        reg.retain(|_, w| w.strong_count() > 0);
        let cache = match &source {
            Source::Url(_) => cache_dir.map(|d| d.join(format!("{name}.txt"))),
            Source::File(_) => None,
        };
        let key = format!("{name}\0{source:?}\0{cache:?}");
        if let Some(feed) = reg.get(&key).and_then(Weak::upgrade) {
            return feed;
        }
        let shown = match &source {
            Source::Url(u) => u.clone(),
            Source::File(p) => p.display().to_string(),
        };
        let feed = Arc::new(Feed {
            name: name.to_string(),
            source,
            ranges: ArcSwap::from_pointee(Ranges::default()),
            status: Mutex::new(Status { name: name.to_string(), source: shown, ..Status::default() }),
            next: Mutex::new(Instant::now()),
            modified: Mutex::new(None),
            cache,
        });
        // What is on disk serves until the first fetch.
        let stored = match (&feed.source, &feed.cache) {
            (Source::File(path), _) => Some(path.clone()),
            (Source::Url(_), Some(cache)) => Some(cache.clone()),
            _ => None,
        };
        if let Some(path) = stored
            && let Ok(meta) = std::fs::metadata(&path)
            && meta.len() as usize <= MAX_SIZE
            && let Ok(text) = std::fs::read_to_string(&path)
        {
            let parsed = parse_list(&text);
            if parsed.entries > 0 || matches!(feed.source, Source::File(_)) {
                let updated = meta.modified().ok().and_then(|m| m.duration_since(SystemTime::UNIX_EPOCH).ok()).map(|d| d.as_secs());
                feed.install(parsed, updated);
                if let Source::File(_) = feed.source {
                    *feed.modified.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = meta.modified().ok();
                }
                // A cache younger than the refresh needs no fetch yet.
                if let (Source::Url(_), Some(age)) = (&feed.source, meta.modified().ok().and_then(|m| m.elapsed().ok())) {
                    *feed.next.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = Instant::now() + refresh.saturating_sub(age);
                }
            }
        }
        reg.insert(key, Arc::downgrade(&feed));
        feed
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        !is_private(ip) && self.ranges.load().contains(ip)
    }

    pub fn status(&self) -> Status {
        let mut s = self.status.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clone();
        s.name = self.name.clone();
        s.entries = self.ranges.load().len();
        s
    }

    fn install(&self, parsed: Parsed, updated: Option<u64>) {
        let mut status = self.status.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        status.skipped = parsed.skipped;
        status.updated = updated.or_else(|| Some(now_secs()));
        status.error = None;
        self.ranges.store(Arc::new(parsed.ranges));
    }

    fn failed(&self, error: String) {
        let mut status = self.status.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if status.updated.is_some() {
            log::warn!("ip feed {}: {error}; the list before stays in force", self.name);
        } else {
            // Nothing in force yet: try again soon.
            log::warn!("ip feed {}: {error}; trying again in {}s", self.name, FIRST_RETRY.as_secs());
            self.again_in(FIRST_RETRY);
        }
        status.error = Some(error);
    }

    /// Whether it is time to look again; claims the turn when so.
    fn due(&self) -> bool {
        let mut next = self.next.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if Instant::now() < *next {
            return false;
        }
        // Until the attempt says otherwise.
        *next = Instant::now() + RETRY;
        true
    }

    fn again_in(&self, wait: Duration) {
        *self.next.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = Instant::now() + wait;
    }

    /// Fetch or read the list again, if it is time; then wait `refresh`.
    pub async fn refresh(&self, http: &crate::upstreams::client::Client, refresh: Duration) {
        if !self.due() {
            return;
        }
        match &self.source {
            Source::File(path) => {
                self.again_in(refresh);
                let modified = std::fs::metadata(path).and_then(|m| m.modified()).ok();
                let mut last = self.modified.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                if modified.is_some() && modified == *last {
                    return;
                }
                match std::fs::read(path) {
                    Ok(bytes) if bytes.len() > MAX_SIZE => self.failed(format!("{} is larger than {MAX_SIZE} bytes", path.display())),
                    Ok(bytes) => {
                        *last = modified;
                        drop(last);
                        let parsed = parse_list(&String::from_utf8_lossy(&bytes));
                        log::info!("ip feed {}: {} ranges from {}", self.name, parsed.ranges.len(), path.display());
                        self.install(parsed, None);
                    }
                    Err(e) => self.failed(format!("{}: {e}", path.display())),
                }
            }
            Source::Url(url) => match http.fetch(url, Duration::from_secs(60), MAX_SIZE).await {
                Ok(answer) if answer.status == 200 => {
                    let text = String::from_utf8_lossy(&answer.body);
                    let parsed = parse_list(&text);
                    // An error page or an empty answer is not a list.
                    if parsed.entries == 0 {
                        self.failed(format!("{url}: no addresses in the answer ({} bytes)", answer.body.len()));
                        return;
                    }
                    if let Some(cache) = &self.cache {
                        let tmp = cache.with_extension("txt.tmp");
                        if let Err(e) = std::fs::write(&tmp, &answer.body).and_then(|_| std::fs::rename(&tmp, cache)) {
                            log::warn!("ip feed {}: cannot keep it in {}: {e}", self.name, cache.display());
                        }
                    }
                    log::info!("ip feed {}: {} ranges from {url} ({} lines passed over)", self.name, parsed.ranges.len(), parsed.skipped);
                    self.install(parsed, None);
                    self.again_in(refresh);
                }
                Ok(answer) => self.failed(format!("{url}: status {}", answer.status)),
                Err(e) => self.failed(e),
            },
        }
    }
}

/// The feed lines of the metrics page.
pub fn prometheus(feeds: &Feeds) -> String {
    let mut names: Vec<&String> = feeds.keys().collect();
    names.sort();
    let mut out = String::from("# HELP koru_ip_feed_ranges Address ranges in force, by IP feed.\n# TYPE koru_ip_feed_ranges gauge\n");
    for name in &names {
        out.push_str(&format!("koru_ip_feed_ranges{{feed=\"{name}\"}} {}\n", feeds[*name].feed.status().entries));
    }
    out.push_str("# HELP koru_ip_feed_age_seconds Since the list in force was read, by IP feed.\n# TYPE koru_ip_feed_age_seconds gauge\n");
    for name in &names {
        if let Some(updated) = feeds[*name].feed.status().updated {
            out.push_str(&format!("koru_ip_feed_age_seconds{{feed=\"{name}\"}} {}\n", now_secs().saturating_sub(updated)));
        }
    }
    out
}

/// A feed as a configuration declares it: the feed, and how often this
/// configuration has it fetched.
#[derive(Debug, Clone)]
pub struct Declared {
    pub feed: Arc<Feed>,
    pub refresh: Duration,
}

/// The feeds a configuration declares, by name.
pub type Feeds = HashMap<String, Declared>;

/// Keeps the running configuration's feeds fresh.
pub struct Updater {
    pub runtime: crate::web::proxy::SharedRuntime,
    pub http: Arc<crate::upstreams::client::Client>,
}

#[async_trait::async_trait]
impl pingora::services::background::BackgroundService for Updater {
    async fn start(&self, mut shutdown: pingora::server::ShutdownWatch) {
        let mut tick = tokio::time::interval(Duration::from_secs(5));
        loop {
            tokio::select! {
                _ = shutdown.changed() => return,
                _ = tick.tick() => {}
            }
            let feeds: Vec<Declared> = self.runtime.load().feeds.values().cloned().collect();
            for d in feeds {
                let http = self.http.clone();
                tokio::spawn(async move { d.feed.refresh(&http, d.refresh).await });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn reads_the_usual_formats() {
        // Tor's exit list: one address a line.
        let tor = parse_list("171.25.193.25\n80.67.167.81\n\n");
        assert_eq!((tor.entries, tor.skipped), (2, 0));
        assert!(tor.ranges.contains(ip("80.67.167.81")) && !tor.ranges.contains(ip("80.67.167.82")));
        // Spamhaus drop.txt: `;` comments, a comment after each block.
        let drop = parse_list("; Spamhaus DROP List\n1.10.16.0/20 ; SBL256894\n223.254.0.0/16 ; SBL212803\n; EOF\n");
        assert_eq!((drop.entries, drop.skipped), (2, 0));
        assert!(drop.ranges.contains(ip("1.10.31.255")) && !drop.ranges.contains(ip("1.10.32.0")));
        // Spamhaus JSON lines, with the metadata line at the end.
        let json = parse_list("{\"cidr\":\"2001:678:254::/48\",\"sblid\":\"SBL1\"}\n{\"cidr\":\"1.19.0.0/16\"}\n{\"type\":\"metadata\",\"records\":2}\n");
        assert_eq!((json.entries, json.skipped), (2, 0));
        assert!(json.ranges.contains(ip("2001:678:254:1::5")) && json.ranges.contains(ip("1.19.2.3")));
        // FireHOL: `#` comments; 224.0.0.0/3 is too broad to take.
        let firehol = parse_list("#\n# firehol_level1\n#\n223.254.0.0/16\n224.0.0.0/3\nnot an address\n");
        assert_eq!((firehol.entries, firehol.skipped), (1, 2));
        assert!(!firehol.ranges.contains(ip("230.0.0.1")));
        assert_eq!(parse_list("<html><body>Error</body></html>").entries, 0);
        assert_eq!(parse_list("0.0.0.0/0\n::/0\n").entries, 0, "the whole internet is no entry");
    }

    #[test]
    fn ranges_merge_and_are_searched() {
        let p = parse_list("10.0.0.0/24\n10.0.1.0/24\n10.0.0.5\n192.0.2.0/25\n2001:db8::/32\n");
        assert_eq!(p.ranges.len(), 3, "adjacent and inner blocks merge: {:?}", p.ranges);
        for yes in ["10.0.0.0", "10.0.1.255", "192.0.2.127", "::ffff:192.0.2.1", "2001:db8:ffff::1"] {
            assert!(p.ranges.contains(ip(yes)), "{yes}");
        }
        for no in ["10.0.2.0", "9.255.255.255", "192.0.2.128", "2001:db9::1", "::"] {
            assert!(!p.ranges.contains(ip(no)), "{no}");
        }
    }

    #[test]
    fn private_addresses_are_never_matched() {
        let feed = Feed::declare("test-private", Source::Url("https://feed.example/x".into()), DEFAULT_REFRESH, None);
        feed.install(parse_list("10.0.0.0/8\n192.168.0.0/16\n100.64.0.0/10\n198.51.100.0/24\nfc00::/7\n"), None);
        for no in ["10.1.2.3", "192.168.1.1", "100.64.0.1", "127.0.0.1", "::1", "fd00::1", "fe80::1", "::ffff:10.0.0.1"] {
            assert!(!feed.contains(ip(no)), "{no}");
        }
        assert!(feed.contains(ip("198.51.100.7")));
    }

    #[test]
    fn a_reload_keeps_what_was_fetched() {
        let source = Source::Url("https://feed.example/keep".into());
        let first = Feed::declare("test-keep", source.clone(), DEFAULT_REFRESH, None);
        first.install(parse_list("198.51.100.0/24\n"), None);
        let again = Feed::declare("test-keep", source, Duration::from_secs(7200), None);
        assert!(Arc::ptr_eq(&first, &again) && again.contains(ip("198.51.100.1")));
        let moved = Feed::declare("test-keep", Source::Url("https://other.example/".into()), DEFAULT_REFRESH, None);
        assert!(!moved.contains(ip("198.51.100.1")), "another source starts empty");
        assert!(first.contains(ip("198.51.100.1")), "and the running one is left as it was");
        assert!(Arc::ptr_eq(&first, &Feed::declare("test-keep", Source::Url("https://feed.example/keep".into()), DEFAULT_REFRESH, None)));
    }

    #[test]
    fn settings() {
        let raw = |t: &str| toml::from_str::<RawFeed>(t).unwrap().parse();
        assert_eq!(raw("name='tor'\nurl='https://check.torproject.org/torbulkexitlist'").unwrap().2, DEFAULT_REFRESH);
        assert_eq!(raw("name='mine'\nfile='/etc/koru/deny.txt'").unwrap().2, FILE_CHECK);
        assert!(raw("name='Tor'\nurl='https://x'").unwrap_err().contains("lower-case"));
        assert!(raw("name='x'").unwrap_err().contains("one of them"));
        assert!(raw("name='x'\nurl='https://a'\nfile='/b'").unwrap_err().contains("one of them"));
        assert!(raw("name='x'\nurl='ftp://a'").unwrap_err().contains("https://"));
        assert!(raw("name='x'\nurl='https://a'\nrefresh_secs=60").unwrap_err().contains("at least 600"));
        assert!(raw("name='x'\nfile='/a'\nrefresh_secs=600").unwrap_err().contains("when it changes"));
    }
}
