//! Per-site access policy: address lists, rate limiting and exclusions.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::Instant;

/// An address block in CIDR notation; a bare address is a block of one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpNet {
    addr: IpAddr,
    prefix: u8,
}

impl IpNet {
    pub fn parse(s: &str) -> Result<Self, String> {
        let (addr, prefix) = match s.split_once('/') {
            Some((a, p)) => (a, Some(p)),
            None => (s, None),
        };
        let addr: IpAddr = addr.trim().parse().map_err(|_| format!("{s:?} is not an IP address or CIDR block"))?;
        let max = if addr.is_ipv4() { 32 } else { 128 };
        let prefix = match prefix {
            Some(p) => p.trim().parse::<u8>().ok().filter(|p| *p <= max).ok_or_else(|| format!("{s:?}: prefix length must be 0 to {max}"))?,
            None => max,
        };
        Ok(Self { addr, prefix })
    }

    /// The block's first address and its prefix length.
    pub fn parts(&self) -> (IpAddr, u8) {
        (self.addr, self.prefix)
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        // An IPv4 client reaching an IPv6 listener shows up IPv4-mapped.
        let ip = match ip {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
            v4 => v4,
        };
        match (self.addr, ip) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => {
                let mask = if self.prefix == 0 { 0 } else { u32::MAX << (32 - u32::from(self.prefix)) };
                u32::from(net) & mask == u32::from(ip) & mask
            }
            (IpAddr::V6(net), IpAddr::V6(ip)) => {
                let mask = if self.prefix == 0 { 0 } else { u128::MAX << (128 - u32::from(self.prefix)) };
                u128::from(net) & mask == u128::from(ip) & mask
            }
            _ => false,
        }
    }
}

/// A list of address blocks, and of IP feeds (`"feed:<name>"`) where the
/// list takes them.
#[derive(Debug, Clone, Default)]
pub struct IpSet {
    nets: Vec<IpNet>,
    feeds: Vec<std::sync::Arc<crate::access::feeds::Feed>>,
}

impl IpSet {
    /// Addresses and blocks only.
    pub fn parse(entries: &[String]) -> Result<Self, String> {
        if let Some(e) = entries.iter().find(|e| e.starts_with("feed:")) {
            return Err(format!("{e:?}: feeds are for ip_deny and for rules, not for a list that lets clients in or trusts them"));
        }
        Self::parse_with(entries, &crate::access::feeds::Feeds::new())
    }

    /// Addresses, blocks and the feeds of `feeds` by name.
    pub fn parse_with(entries: &[String], feeds: &crate::access::feeds::Feeds) -> Result<Self, String> {
        let mut set = Self::default();
        for e in entries {
            match e.strip_prefix("feed:") {
                Some(name) => {
                    let feed = feeds.get(name).ok_or_else(|| format!("{e:?}: no [[server.ip_feed]] is named {name:?}"))?;
                    set.feeds.push(feed.feed.clone());
                }
                None => set.nets.push(IpNet::parse(e)?),
            }
        }
        Ok(set)
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        self.nets.iter().any(|n| n.contains(ip)) || self.feeds.iter().any(|f| f.contains(ip))
    }

    /// Why `ip` is in the list: `None` when it is not, `Some(None)` for an
    /// address or block written in it, `Some(Some(name))` for a feed.
    pub fn matched(&self, ip: IpAddr) -> Option<Option<&str>> {
        if self.nets.iter().any(|n| n.contains(ip)) {
            return Some(None);
        }
        self.feeds.iter().find(|f| f.contains(ip)).map(|f| Some(f.name.as_str()))
    }

    pub fn is_empty(&self) -> bool {
        self.nets.is_empty() && self.feeds.is_empty()
    }
}

/// The client address for a request: the peer, unless the peer is a trusted
/// proxy, in which case the right-most address in `X-Forwarded-For` that is
/// not itself a trusted proxy.
pub fn client_ip(peer: Option<IpAddr>, forwarded_for: Option<&str>, trusted: &IpSet) -> Option<IpAddr> {
    let peer = peer?;
    if !trusted.contains(peer) {
        return Some(peer);
    }
    let Some(list) = forwarded_for else { return Some(peer) };
    for hop in list.rsplit(',') {
        match hop.trim().parse::<IpAddr>() {
            Ok(ip) if trusted.contains(ip) => continue,
            Ok(ip) => return Some(ip),
            // A malformed entry ends the chain we can vouch for.
            Err(_) => break,
        }
    }
    Some(peer)
}

/// A path pattern: exact, or a prefix when it ends in `*`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathPattern {
    text: String,
    prefix: bool,
}

impl PathPattern {
    pub fn parse(s: &str) -> Result<Self, String> {
        if !s.starts_with('/') {
            return Err(format!("path {s:?} must start with /"));
        }
        let (text, prefix) = match s.strip_suffix('*') {
            Some(p) => (p, true),
            None => (s, false),
        };
        if text.contains('*') {
            return Err(format!("path {s:?}: `*` is only allowed at the end"));
        }
        Ok(Self { text: text.to_string(), prefix })
    }

    /// Match against the raw request path (no query string).
    ///
    /// A path that could be read differently by the server behind us never
    /// matches: otherwise `/open/../admin` would borrow the exclusion written
    /// for `/open/*`.
    pub fn matches(&self, path: &[u8]) -> bool {
        let ambiguous = path.windows(2).any(|w| w == b".." || w == b"//") || path.iter().any(|b| matches!(b, b'%' | b'\\' | b';'));
        if ambiguous {
            return false;
        }
        if self.prefix { path.starts_with(self.text.as_bytes()) } else { path == self.text.as_bytes() }
    }
}

/// Findings to ignore on part of a site.
#[derive(Debug, Clone)]
pub struct Exclusion {
    /// Where it applies; everywhere when absent.
    pub path: Option<PathPattern>,
    /// Detector names; all detectors when empty.
    pub detectors: Vec<String>,
    /// Finding locations (`json:/content`, `query:q`), matched as prefixes;
    /// all locations when empty.
    pub locations: Vec<String>,
}

impl Exclusion {
    pub fn applies_to_path(&self, path: &[u8]) -> bool {
        self.path.as_ref().is_none_or(|p| p.matches(path))
    }

    pub fn covers(&self, detector: &str, location: &str) -> bool {
        (self.detectors.is_empty() || self.detectors.iter().any(|d| d == detector))
            && (self.locations.is_empty() || self.locations.iter().any(|l| location.starts_with(l.as_str())))
    }
}

const SHARDS: usize = 16;
/// Per-shard entry count at which finished windows are swept out.
const SWEEP_AT: usize = 20_000;

/// What a rate limit counts by.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum LimitKey {
    /// The client's address (a /64 for IPv6).
    #[default]
    Client,
    /// The value of a request header: an API key, a token.
    Header(String),
    /// The value of a cookie: a session.
    Cookie(String),
    /// The value of a query parameter, decoded.
    Query(String),
}

impl LimitKey {
    /// `client`, `header:<name>`, `cookie:<name>` or `query:<name>`.
    pub fn parse(s: &str) -> Result<Self, String> {
        let named = |prefix: &str| s.strip_prefix(prefix).map(str::trim).filter(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_graphic())).map(str::to_string);
        if s == "client" {
            return Ok(Self::Client);
        }
        if let Some(name) = named("header:") {
            http::HeaderName::from_bytes(name.as_bytes()).map_err(|_| format!("rate_limit: key {s:?}: not a header name"))?;
            return Ok(Self::Header(name.to_ascii_lowercase()));
        }
        if let Some(name) = named("cookie:") {
            return Ok(Self::Cookie(name));
        }
        if let Some(name) = named("query:") {
            return Ok(Self::Query(name));
        }
        Err(format!("rate_limit: key {s:?} must be \"client\", \"header:<name>\", \"cookie:<name>\" or \"query:<name>\""))
    }
}

/// The counter for a key's value: a keyed hash, so values cannot be chosen
/// to collide, kept apart from client addresses (bit 126 set; addresses
/// use the low 32 bits or bit 127).
pub fn value_key(value: &[u8]) -> u128 {
    use std::hash::BuildHasher;
    static STATE: std::sync::OnceLock<std::collections::hash_map::RandomState> = std::sync::OnceLock::new();
    let state = STATE.get_or_init(std::collections::hash_map::RandomState::new);
    1 << 126 | u128::from(state.hash_one(value))
}

/// Whether a counter is a value's (see [`value_key`]) rather than an address's.
pub fn is_value_key(key: u128) -> bool {
    key >> 126 == 1
}

/// A request limit per client address, or per value of a header, cookie
/// or query parameter (`key`).
///
/// Without `burst`, a fixed window: `requests` in each `window_secs`.
/// With `burst`, a token bucket (nginx's `limit_req … burst=N nodelay`):
/// a client may send `burst` requests at once, and earns new ones at
/// `requests` per `window_secs`; a request with no token left is refused,
/// never delayed.
///
/// Limits with the same `zone` name share one counter, wherever they are
/// written: several routes, or several sites.
#[derive(Debug)]
pub struct RateLimit {
    pub requests: u32,
    pub window_secs: u64,
    pub burst: Option<u32>,
    pub zone: Option<String>,
    pub key: LimitKey,
    started: Instant,
    /// Fixed window: (window number, requests in it). Bucket: (when last
    /// seen in milliseconds, tokens left in thousandths).
    shards: [Mutex<HashMap<u128, (u64, u32)>>; SHARDS],
}

impl RateLimit {
    pub fn new(requests: u32, window_secs: u64) -> Self {
        Self { requests, window_secs, burst: None, zone: None, key: LimitKey::Client, started: Instant::now(), shards: std::array::from_fn(|_| Mutex::new(HashMap::new())) }
    }

    /// Count by `key` rather than by client address.
    pub fn by(mut self, key: LimitKey) -> Self {
        self.key = key;
        self
    }

    pub fn with_burst(mut self, burst: Option<u32>) -> Self {
        self.burst = burst;
        self
    }

    pub fn in_zone(mut self, zone: Option<String>) -> Self {
        self.zone = zone;
        self
    }

    /// Whether two limits say the same thing (for a shared zone).
    pub fn same_terms(&self, other: &RateLimit) -> bool {
        (self.requests, self.window_secs, self.burst, &self.key) == (other.requests, other.window_secs, other.burst, &other.key)
    }

    /// Count one request from a client. Returns the seconds to wait when
    /// the client is over its limit.
    pub fn check(&self, ip: IpAddr) -> Result<(), u64> {
        self.check_key(Self::key(ip))
    }

    /// Count one request under a counter: [`RateLimit::key`] for an
    /// address, [`value_key`] for a value.
    pub fn check_key(&self, key: u128) -> Result<(), u64> {
        match self.burst {
            None => self.check_at(key, self.started.elapsed().as_secs()),
            Some(burst) => self.take_token(key, burst, self.started.elapsed().as_millis() as u64),
        }
    }

    pub fn key(ip: IpAddr) -> u128 {
        // One IPv6 customer holds a whole /64.
        match ip {
            IpAddr::V4(v4) => u128::from(u32::from(v4)),
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(u128::from(v6) >> 64 | 1 << 127, |v4| u128::from(u32::from(v4))),
        }
    }

    fn shard(&self, key: u128) -> std::sync::MutexGuard<'_, HashMap<u128, (u64, u32)>> {
        self.shards[(key as usize ^ (key >> 64) as usize) % SHARDS].lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn check_at(&self, key: u128, now: u64) -> Result<(), u64> {
        let window = now / self.window_secs;
        let mut map = self.shard(key);
        if map.len() >= SWEEP_AT {
            map.retain(|_, (w, _)| *w == window);
        }
        let entry = map.entry(key).or_insert((window, 0));
        if entry.0 != window {
            *entry = (window, 0);
        }
        entry.1 = entry.1.saturating_add(1);
        if entry.1 > self.requests { Err(self.window_secs - now % self.window_secs) } else { Ok(()) }
    }

    /// The token bucket: tokens are kept in thousandths.
    fn take_token(&self, key: u128, burst: u32, now_ms: u64) -> Result<(), u64> {
        let full = u64::from(burst) * 1000;
        // `requests` tokens a window is `requests / window_secs` thousandths
        // of a token a millisecond.
        let (rate, window) = (u64::from(self.requests), self.window_secs.max(1));
        let earned = |ms: u64| ms.saturating_mul(rate) / window;
        let mut map = self.shard(key);
        if map.len() >= SWEEP_AT {
            // A bucket that has had time to fill again is as good as a new one.
            map.retain(|_, (seen, left)| u64::from(*left) + earned(now_ms.saturating_sub(*seen)) < full);
        }
        let entry = map.entry(key).or_insert((now_ms, full as u32));
        let tokens = (u64::from(entry.1) + earned(now_ms.saturating_sub(entry.0))).min(full);
        if tokens >= 1000 {
            *entry = (now_ms, (tokens - 1000) as u32);
            Ok(())
        } else {
            // Not counted: waiting is what refills it.
            let wait_ms = ((1000 - tokens) * window).div_ceil(rate);
            Err(wait_ms.div_ceil(1000).max(1))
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
    fn bursts() {
        // 2 a second, 5 at once.
        let l = RateLimit::new(2, 1).with_burst(Some(5));
        let (a, b) = (RateLimit::key(ip("198.51.100.1")), RateLimit::key(ip("198.51.100.2")));
        for _ in 0..5 {
            assert_eq!(l.take_token(a, 5, 0), Ok(()));
        }
        assert_eq!(l.take_token(a, 5, 0), Err(1), "the burst is spent; wait for a token");
        assert_eq!(l.take_token(b, 5, 0), Ok(()), "another client has its own");
        // Half a second earns one token, not two.
        assert_eq!(l.take_token(a, 5, 500), Ok(()));
        assert!(l.take_token(a, 5, 500).is_err());
        // A refusal costs nothing: after a second, two more.
        assert_eq!((l.take_token(a, 5, 1500), l.take_token(a, 5, 1500), l.take_token(a, 5, 1500).is_err()), (Ok(()), Ok(()), true));
        // Left alone, it fills to the burst and no further.
        for _ in 0..5 {
            assert_eq!(l.take_token(a, 5, 600_000), Ok(()));
        }
        assert!(l.take_token(a, 5, 600_000).is_err());
        // A slow rate: 1 an hour, burst 1. The wait is told in seconds.
        let slow = RateLimit::new(1, 3600).with_burst(Some(1));
        assert_eq!(slow.take_token(a, 1, 0), Ok(()));
        assert_eq!(slow.take_token(a, 1, 1_800_000), Err(1800));
        assert_eq!(slow.take_token(a, 1, 3_600_000), Ok(()));
    }

    #[test]
    fn cidr_blocks() {
        let n = IpNet::parse("10.1.0.0/16").unwrap();
        assert!(n.contains(ip("10.1.255.3")));
        assert!(!n.contains(ip("10.2.0.1")));
        assert!(n.contains(ip("::ffff:10.1.2.3")));
        assert!(IpNet::parse("192.0.2.7").unwrap().contains(ip("192.0.2.7")));
        assert!(!IpNet::parse("192.0.2.7").unwrap().contains(ip("192.0.2.8")));
        assert!(IpNet::parse("2001:db8::/32").unwrap().contains(ip("2001:db8:1::5")));
        assert!(!IpNet::parse("2001:db8::/32").unwrap().contains(ip("2001:db9::1")));
        assert!(IpNet::parse("0.0.0.0/0").unwrap().contains(ip("8.8.8.8")));
        assert!(!IpNet::parse("0.0.0.0/0").unwrap().contains(ip("::1")));
        assert!(IpNet::parse("10.0.0.0/33").is_err());
        assert!(IpNet::parse("example.com").is_err());
    }

    #[test]
    fn client_address_behind_proxies() {
        let trusted = IpSet::parse(&["10.0.0.0/8".into()]).unwrap();
        // Direct client: the header is the client's own claim and is ignored.
        assert_eq!(client_ip(Some(ip("203.0.113.9")), Some("1.2.3.4"), &trusted), Some(ip("203.0.113.9")));
        // Through our proxy: the right-most untrusted hop.
        assert_eq!(client_ip(Some(ip("10.0.0.1")), Some("6.6.6.6, 198.51.100.7, 10.0.0.2"), &trusted), Some(ip("198.51.100.7")));
        assert_eq!(client_ip(Some(ip("10.0.0.1")), None, &trusted), Some(ip("10.0.0.1")));
        assert_eq!(client_ip(Some(ip("10.0.0.1")), Some("junk"), &trusted), Some(ip("10.0.0.1")));
        assert_eq!(client_ip(None, Some("1.2.3.4"), &trusted), None);
    }

    #[test]
    fn path_patterns() {
        let p = PathPattern::parse("/api/paste/*").unwrap();
        assert!(p.matches(b"/api/paste/new"));
        assert!(!p.matches(b"/api/other"));
        assert!(!p.matches(b"/api/paste/../admin"));
        assert!(!p.matches(b"/api/paste/%2e%2e/admin"));
        assert!(!p.matches(b"/api/paste//x"));
        assert!(!p.matches(b"/api/paste/..;/admin"));
        let exact = PathPattern::parse("/hook").unwrap();
        assert!(exact.matches(b"/hook"));
        assert!(!exact.matches(b"/hook/x"));
        assert!(PathPattern::parse("hook").is_err());
        assert!(PathPattern::parse("/a/*/b").is_err());
    }

    #[test]
    fn exclusions() {
        let e = Exclusion { path: None, detectors: vec!["xss".into()], locations: vec!["json:/content".into()] };
        assert!(e.covers("xss", "json:/content/0"));
        assert!(!e.covers("sqli", "json:/content"));
        assert!(!e.covers("xss", "query:q"));
        let all = Exclusion { path: None, detectors: vec![], locations: vec![] };
        assert!(all.covers("anything", "anywhere"));
    }

    #[test]
    fn keys_are_kept_apart() {
        // A value's counter is never an address's, and the same value is
        // the same counter.
        let v = value_key(b"key-1");
        assert_eq!(v, value_key(b"key-1"));
        assert_ne!(v, value_key(b"key-2"));
        assert!(is_value_key(v) && !is_value_key(RateLimit::key(ip("2001:db8::1"))) && !is_value_key(RateLimit::key(ip("198.51.100.1"))));
        assert!(RateLimit::key(ip("198.51.100.1")) >> 126 == 0 && RateLimit::key(ip("2001:db8::1")) >> 126 == 2);
        let r = RateLimit::new(1, 10).by(LimitKey::Header("x-api-key".into()));
        assert!(r.check_key(value_key(b"a")).is_ok());
        assert!(r.check_key(value_key(b"a")).is_err());
        assert!(r.check_key(value_key(b"b")).is_ok(), "another key has its own");
        assert_eq!(LimitKey::parse("header:X-Api-Key"), Ok(LimitKey::Header("x-api-key".into())));
        assert_eq!(LimitKey::parse("query:token"), Ok(LimitKey::Query("token".into())));
        assert!(LimitKey::parse("header:bad name").is_err() && LimitKey::parse("ip").is_err());
    }

    #[test]
    fn rate_limit_windows() {
        let r = RateLimit::new(3, 10);
        let a = RateLimit::key(ip("198.51.100.1"));
        for _ in 0..3 {
            assert!(r.check_at(a, 0).is_ok());
        }
        assert_eq!(r.check_at(a, 4), Err(6));
        assert!(r.check_at(RateLimit::key(ip("198.51.100.2")), 4).is_ok());
        // The next window starts clean.
        assert!(r.check_at(a, 10).is_ok());
        // One /64 is one client.
        let r = RateLimit::new(1, 10);
        assert!(r.check_at(RateLimit::key(ip("2001:db8:0:1::1")), 0).is_ok());
        assert!(r.check_at(RateLimit::key(ip("2001:db8:0:1::2")), 0).is_err());
        assert!(r.check_at(RateLimit::key(ip("2001:db8:0:2::1")), 0).is_ok());
    }
}
