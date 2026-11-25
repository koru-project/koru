//! The servers behind a site: choosing one, steering around the ones that
//! are down, and checking on them.

use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use pingora::connectors::http::Connector;
use pingora::http::RequestHeader;
use pingora::server::ShutdownWatch;
use pingora::services::background::BackgroundService;
use pingora::upstreams::peer::HttpPeer;
use serde::{Deserialize, Serialize};

use crate::upstreams::balance::{self, Candidate, Hint, InFlight, Policy};
use crate::config::Site;
use crate::web::proxy::SharedRuntime;
use crate::upstreams::resolve::Resolver;

/// How long an upstream that refused a connection is left alone.
const REST: Duration = Duration::from_secs(10);

/// One backend server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Upstream {
    pub host: String,
    pub port: u16,
    pub tls: bool,
    /// Spoken to in HTTP/2 (`h2c://` without TLS, `h2://` with): what gRPC
    /// needs. Otherwise HTTP/1.1.
    pub http2: bool,
    /// The address, when the upstream is given as one; names are resolved
    /// when used (see `resolve`).
    pub ip: Option<IpAddr>,
}

impl Upstream {
    pub fn parse(s: &str) -> Result<Self, String> {
        let uri: http::Uri = s.parse().map_err(|e| format!("upstream {s:?}: {e}"))?;
        let (tls, http2) = match uri.scheme_str() {
            Some("http") => (false, false),
            Some("https") => (true, false),
            Some("h2c") => (false, true),
            Some("h2") => (true, true),
            _ => return Err(format!("upstream {s:?}: must start with http:// or https:// (or h2c:// or h2:// for HTTP/2, as gRPC needs)")),
        };
        let Some(host) = uri.host() else {
            return Err(format!("upstream {s:?}: missing host"));
        };
        if !matches!(uri.path(), "" | "/") || uri.query().is_some() {
            return Err(format!("upstream {s:?}: must not contain a path or query"));
        }
        let port = uri.port_u16().unwrap_or(if tls { 443 } else { 80 });
        let host = host.trim_matches(['[', ']']).to_string();
        Ok(Self { ip: host.parse().ok(), host, port, tls, http2 })
    }

    /// `host:port`, as in a `Host` header.
    pub fn authority(&self) -> String {
        if self.host.contains(':') { format!("[{}]:{}", self.host, self.port) } else { format!("{}:{}", self.host, self.port) }
    }
}

impl std::fmt::Display for Upstream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let scheme = match (self.tls, self.http2) {
            (false, false) => "http",
            (true, false) => "https",
            (false, true) => "h2c",
            (true, true) => "h2",
        };
        write!(f, "{scheme}://{}", self.authority())
    }
}

/// One entry of `upstreams`: an address, or a table with its weight.
#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub enum RawUpstream {
    Url(String),
    Weighted(RawWeighted),
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawWeighted {
    url: String,
    #[serde(default = "one")]
    weight: u32,
}

fn one() -> u32 {
    1
}

impl RawUpstream {
    pub fn parse(&self) -> Result<(Upstream, u32), String> {
        match self {
            RawUpstream::Url(url) => Ok((Upstream::parse(url)?, 1)),
            RawUpstream::Weighted(RawWeighted { url, weight }) => {
                if !(1..=balance::MAX_WEIGHT).contains(weight) {
                    return Err(format!("upstream {url:?}: weight must be 1 to {}", balance::MAX_WEIGHT));
                }
                Ok((Upstream::parse(url)?, *weight))
            }
        }
    }
}

/// Milliseconds on a clock that only moves forward; never 0.
fn now_ms() -> u64 {
    static START: OnceLock<Instant> = OnceLock::new();
    START.get_or_init(Instant::now).elapsed().as_millis() as u64 + 1
}

#[derive(Debug)]
struct Member {
    upstream: Upstream,
    /// A connection failed: no requests before this time (0: none failed).
    resting_until: AtomicU64,
    /// The health check's verdict.
    unhealthy: AtomicBool,
    /// Check results in a row that contradict the verdict.
    streak: AtomicU32,
    next_check: AtomicU64,
    /// Requests in progress here.
    in_flight: Arc<AtomicUsize>,
    /// Its name in the balancing cookie and in hashes.
    tag: String,
    /// Its share of requests; 1 unless set.
    weight: u32,
}

/// The state of one upstream, for the admin interface.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct MemberStatus {
    pub upstream: String,
    /// `up`, `resting` (a connection just failed) or `down` (health check).
    pub state: &'static str,
    /// Requests in progress on it.
    pub in_flight: usize,
    pub weight: u32,
}

/// A group of interchangeable upstreams.
#[derive(Debug)]
pub struct Pool {
    members: Vec<Member>,
    next: AtomicUsize,
    policy: Policy,
    /// The order of turns when weights differ (see `balance::schedule`).
    schedule: Vec<usize>,
    /// Asked of every upstream now and then; the site's, or a route's own.
    check: Option<HealthCheck>,
}

impl Pool {
    pub fn new(upstreams: Vec<Upstream>) -> Self {
        Self::weighted(upstreams.into_iter().map(|u| (u, 1)).collect())
    }

    /// Upstreams with their weights.
    pub fn weighted(upstreams: Vec<(Upstream, u32)>) -> Self {
        let schedule = balance::schedule(&upstreams.iter().map(|(_, w)| *w).collect::<Vec<_>>());
        let members = upstreams
            .into_iter()
            .map(|(upstream, weight)| Member {
                weight,
                tag: balance::tag(&[], &upstream.to_string()),
                upstream,
                resting_until: AtomicU64::new(0),
                unhealthy: AtomicBool::new(false),
                streak: AtomicU32::new(0),
                next_check: AtomicU64::new(0),
                in_flight: Arc::default(),
            })
            .collect();
        Self { members, next: AtomicUsize::new(0), policy: Policy::default(), schedule, check: None }
    }

    /// Check the upstreams with `check`.
    pub fn checked_by(mut self, check: Option<HealthCheck>) -> Self {
        self.check = check;
        self
    }

    pub fn health_check(&self) -> Option<&HealthCheck> {
        self.check.as_ref()
    }

    /// Share requests by `policy`; `key` is the server's secret, which the
    /// upstreams' names to clients are made with.
    pub fn balanced(mut self, policy: Policy, key: &[u8]) -> Self {
        for m in &mut self.members {
            m.tag = balance::tag(key, &m.upstream.to_string());
        }
        self.policy = policy;
        self
    }

    pub fn policy(&self) -> &Policy {
        &self.policy
    }

    /// Upstream `i`'s name in the balancing cookie.
    pub fn tag(&self, i: usize) -> &str {
        &self.members[i].tag
    }

    /// Count a request in progress on upstream `i`, until the value is dropped.
    pub fn enter(&self, i: usize) -> InFlight {
        InFlight::enter(&self.members[i].in_flight)
    }

    pub fn len(&self) -> usize {
        self.members.len()
    }

    pub fn is_empty(&self) -> bool {
        self.members.is_empty()
    }

    pub fn upstream(&self, i: usize) -> &Upstream {
        &self.members[i].upstream
    }

    pub fn upstreams(&self) -> impl Iterator<Item = &Upstream> {
        self.members.iter().map(|m| &m.upstream)
    }

    fn usable(&self, i: usize, now: u64) -> bool {
        let m = &self.members[i];
        !m.unhealthy.load(Ordering::Relaxed) && m.resting_until.load(Ordering::Relaxed) <= now
    }

    /// The upstream for a request, by the pool's policy, skipping those in
    /// `tried` and those that are down. When all the rest are down one is
    /// tried anyway: better a slow answer than none, and it may have come
    /// back.
    pub fn pick(&self, tried: &[usize], hint: &Hint<'_>) -> Option<usize> {
        let turn = self.next.fetch_add(1, Ordering::Relaxed);
        let now = now_ms();
        let candidate = |i: usize| Candidate { index: i, tag: &self.members[i].tag, in_flight: self.members[i].in_flight.load(Ordering::Relaxed), weight: self.members[i].weight };
        let untried = (0..self.members.len()).filter(|i| !tried.contains(i));
        let up: Vec<_> = untried.clone().filter(|&i| self.usable(i, now)).map(candidate).collect();
        if !up.is_empty() {
            return balance::choose(&self.policy, &up, hint, turn, &self.schedule);
        }
        balance::choose(&self.policy, &untried.map(candidate).collect::<Vec<_>>(), hint, turn, &self.schedule)
    }

    /// A connection to upstream `i` failed. True when this is news.
    pub fn connect_failed(&self, i: usize) -> bool {
        let now = now_ms();
        self.members[i].resting_until.swap(now + REST.as_millis() as u64, Ordering::Relaxed) <= now
    }

    /// A connection to upstream `i` succeeded.
    pub fn connected(&self, i: usize) {
        self.members[i].resting_until.store(0, Ordering::Relaxed);
    }

    /// Record a health check result. `Some(healthy)` when the verdict changes.
    pub fn checked(&self, i: usize, ok: bool, check: &HealthCheck) -> Option<bool> {
        let m = &self.members[i];
        let healthy = !m.unhealthy.load(Ordering::Relaxed);
        if ok == healthy {
            m.streak.store(0, Ordering::Relaxed);
            return None;
        }
        let streak = m.streak.fetch_add(1, Ordering::Relaxed) + 1;
        if streak < if ok { check.healthy_after } else { check.unhealthy_after } {
            return None;
        }
        m.streak.store(0, Ordering::Relaxed);
        m.unhealthy.store(!ok, Ordering::Relaxed);
        if ok {
            m.resting_until.store(0, Ordering::Relaxed);
        }
        Some(ok)
    }

    /// Whether upstream `i` is due a health check; claims it when so.
    fn claim_check(&self, i: usize, interval: Duration) -> bool {
        let now = now_ms();
        let m = &self.members[i];
        let due = m.next_check.load(Ordering::Relaxed);
        due <= now && m.next_check.compare_exchange(due, now + interval.as_millis() as u64, Ordering::Relaxed, Ordering::Relaxed).is_ok()
    }

    pub fn status(&self) -> Vec<MemberStatus> {
        let now = now_ms();
        self.members
            .iter()
            .map(|m| MemberStatus {
                upstream: m.upstream.to_string(),
                in_flight: m.in_flight.load(Ordering::Relaxed),
                weight: m.weight,
                state: if m.unhealthy.load(Ordering::Relaxed) {
                    "down"
                } else if m.resting_until.load(Ordering::Relaxed) > now {
                    "resting"
                } else {
                    "up"
                },
            })
            .collect()
    }
}

/// A route's `health_check`: its own, or `false` for none where the site
/// has one.
#[derive(Debug, Deserialize)]
#[serde(untagged)]
pub enum RawRouteHealthCheck {
    Switch(bool),
    Settings(RawHealthCheck),
}

/// `[site.health_check]` (or a route's) as written in the file.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawHealthCheck {
    path: String,
    #[serde(default = "default_interval")]
    interval_secs: u64,
    #[serde(default = "default_timeout")]
    timeout_secs: u64,
    #[serde(default = "default_unhealthy_after")]
    unhealthy_after: u32,
    #[serde(default = "default_healthy_after")]
    healthy_after: u32,
}

fn default_interval() -> u64 {
    10
}
fn default_timeout() -> u64 {
    3
}
fn default_unhealthy_after() -> u32 {
    2
}
fn default_healthy_after() -> u32 {
    1
}

/// Ask every upstream for a page now and then; skip the ones that fail.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HealthCheck {
    pub path: String,
    pub interval: Duration,
    pub timeout: Duration,
    pub unhealthy_after: u32,
    pub healthy_after: u32,
}

impl HealthCheck {
    pub fn parse(raw: RawHealthCheck) -> Result<Self, String> {
        if !raw.path.starts_with('/') || raw.path.bytes().any(|b| b <= b' ' || b >= 0x7f) {
            return Err(format!("path {:?} must be a URL path such as /healthz", raw.path));
        }
        if raw.interval_secs == 0 || raw.timeout_secs == 0 || raw.unhealthy_after == 0 || raw.healthy_after == 0 {
            return Err("interval_secs, timeout_secs, unhealthy_after and healthy_after must be at least 1".into());
        }
        Ok(Self { path: raw.path, interval: Duration::from_secs(raw.interval_secs), timeout: Duration::from_secs(raw.timeout_secs), unhealthy_after: raw.unhealthy_after, healthy_after: raw.healthy_after })
    }
}

/// One request to `upstream`; any answer below 400 counts as healthy.
async fn probe(connector: &Connector, resolver: &Arc<Resolver>, upstream: &Upstream, check: &HealthCheck) -> Result<(), String> {
    let ip = match upstream.ip {
        Some(ip) => ip,
        None => resolver.resolve(&upstream.host).await?,
    };
    let mut peer = HttpPeer::new(SocketAddr::new(ip, upstream.port), upstream.tls, upstream.host.clone()).map_err(|e| e.to_string())?;
    peer.options.connection_timeout = Some(check.timeout);
    peer.options.total_connection_timeout = Some(check.timeout);
    if upstream.http2 {
        peer.options.set_http_version(2, 2);
    }
    let exchange = async {
        let (mut session, _) = connector.get_http_session(&peer).await?;
        let mut req = RequestHeader::build("GET", check.path.as_bytes(), Some(3))?;
        req.insert_header("Host", upstream.authority())?;
        req.insert_header("User-Agent", "koru-health-check")?;
        req.insert_header("Connection", "close")?;
        session.write_request_header(Box::new(req)).await?;
        session.finish_request_body().await?;
        session.read_response_header().await?;
        Ok::<u16, Box<pingora::Error>>(session.response_header().map_or(0, |r| r.status.as_u16()))
    };
    match tokio::time::timeout(check.timeout, exchange).await {
        Ok(Ok(status)) if (200..400).contains(&status) => Ok(()),
        Ok(Ok(status)) => Err(format!("answered {status}")),
        Ok(Err(e)) => Err(e.to_string()),
        Err(_) => Err(format!("no answer in {}s", check.timeout.as_secs())),
    }
}

/// Runs the sites' health checks.
pub struct Checker {
    pub runtime: SharedRuntime,
    pub resolver: Arc<Resolver>,
}

#[async_trait]
impl BackgroundService for Checker {
    async fn start(&self, mut shutdown: ShutdownWatch) {
        let connector = Arc::new(Connector::new(None));
        let mut tick = tokio::time::interval(Duration::from_secs(1));
        loop {
            tokio::select! {
                _ = shutdown.changed() => return,
                _ = tick.tick() => {}
            }
            // A reload brings new sites with new pools; they start as
            // healthy and are checked at once. Each pool by its own check:
            // a route's upstreams may answer on another path, or not at all.
            let rt = self.runtime.load_full();
            for site in rt.sites.iter() {
                for which in site.pool_ids() {
                    let Some(pool) = site.pool(which) else { continue };
                    let Some(check) = pool.health_check() else { continue };
                    for i in 0..pool.len() {
                        if !pool.claim_check(i, check.interval) {
                            continue;
                        }
                        let (site, connector, resolver) = (site.clone(), connector.clone(), self.resolver.clone());
                        tokio::spawn(async move { check_one(&site, which, i, &connector, &resolver).await });
                    }
                }
            }
        }
    }
}

async fn check_one(site: &Site, which: Option<usize>, i: usize, connector: &Connector, resolver: &Arc<Resolver>) {
    let Some(pool) = site.pool(which) else { return };
    let Some(check) = pool.health_check() else { return };
    let upstream = pool.upstream(i);
    let result = probe(connector, resolver, upstream, check).await;
    match (pool.checked(i, result.is_ok(), check), result) {
        (Some(true), _) => log::info!("site {}: upstream {upstream} is healthy again", site.name),
        (Some(false), Err(e)) => log::warn!("site {}: upstream {upstream} failed its health check ({e}); not used until it passes", site.name),
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pool(n: u16) -> Pool {
        Pool::new((0..n).map(|i| Upstream::parse(&format!("http://127.0.0.1:{}", 9000 + i)).unwrap()).collect())
    }

    #[test]
    fn parses_upstreams() {
        let u = Upstream::parse("https://backend.internal").unwrap();
        assert_eq!((u.host.as_str(), u.port, u.tls, u.ip), ("backend.internal", 443, true, None));
        assert_eq!(u.to_string(), "https://backend.internal:443");
        assert_eq!(Upstream::parse("http://[::1]:9001").unwrap().authority(), "[::1]:9001");
        assert!(Upstream::parse("ftp://a").is_err() && Upstream::parse("http://a/path").is_err());
    }

    #[test]
    fn takes_turns() {
        let p = pool(3);
        let order: Vec<usize> = (0..5).map(|_| p.pick(&[], &Hint::default()).unwrap()).collect();
        assert_eq!(order, [0, 1, 2, 0, 1]);
    }

    #[test]
    fn steers_around_failures() {
        let p = pool(3);
        assert!(p.connect_failed(1), "the first failure is news");
        assert!(!p.connect_failed(1));
        let picks: Vec<usize> = (0..6).map(|_| p.pick(&[], &Hint::default()).unwrap()).collect();
        assert!(!picks.contains(&1), "{picks:?}");
        assert_eq!(p.status()[1].state, "resting");
        p.connected(1);
        assert!((0..3).map(|_| p.pick(&[], &Hint::default()).unwrap()).any(|i| i == 1));
    }

    #[test]
    fn retries_skip_what_was_tried() {
        let p = pool(2);
        assert_eq!(p.pick(&[0], &Hint::default()), Some(1));
        assert_eq!(p.pick(&[0, 1], &Hint::default()), None);
        // Everything is down: try one all the same.
        p.connect_failed(0);
        p.connect_failed(1);
        assert!(p.pick(&[], &Hint::default()).is_some());
        assert_eq!(p.pick(&[1], &Hint::default()), Some(0));
    }

    #[test]
    fn health_verdicts_need_a_streak() {
        let p = pool(2);
        let check = HealthCheck { path: "/".into(), interval: Duration::from_secs(10), timeout: Duration::from_secs(1), unhealthy_after: 2, healthy_after: 2 };
        assert_eq!(p.checked(0, false, &check), None);
        assert_eq!(p.checked(0, true, &check), None, "one success resets the count");
        assert_eq!(p.checked(0, false, &check), None);
        assert_eq!(p.checked(0, false, &check), Some(false));
        assert_eq!(p.status()[0].state, "down");
        assert!((0..4).all(|_| p.pick(&[], &Hint::default()) == Some(1)));
        assert_eq!(p.checked(0, true, &check), None);
        assert_eq!(p.checked(0, true, &check), Some(true));
        assert_eq!(p.status()[0].state, "up");
    }

    #[test]
    fn checks_are_claimed_once_per_interval() {
        let p = pool(1);
        assert!(p.claim_check(0, Duration::from_secs(60)));
        assert!(!p.claim_check(0, Duration::from_secs(60)));
    }

    #[test]
    fn health_check_settings() {
        let parse = |t: &str| HealthCheck::parse(toml::from_str(t).unwrap());
        let c = parse("path = '/healthz'").unwrap();
        assert_eq!((c.interval.as_secs(), c.timeout.as_secs(), c.unhealthy_after, c.healthy_after), (10, 3, 2, 1));
        assert!(parse("path = 'healthz'").is_err());
        assert!(parse("path = '/a b'").is_err());
        assert!(parse("path = '/'\ninterval_secs = 0").is_err());
    }
}
