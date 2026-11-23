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

/// A list of address blocks.
#[derive(Debug, Clone, Default)]
pub struct IpSet(Vec<IpNet>);

impl IpSet {
    pub fn parse(entries: &[String]) -> Result<Self, String> {
        entries.iter().map(|e| IpNet::parse(e)).collect::<Result<Vec<_>, _>>().map(Self)
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        self.0.iter().any(|n| n.contains(ip))
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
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

/// A fixed-window request counter per client address.
#[derive(Debug)]
pub struct RateLimit {
    pub requests: u32,
    pub window_secs: u64,
    started: Instant,
    shards: [Mutex<HashMap<u128, (u64, u32)>>; SHARDS],
}

impl RateLimit {
    pub fn new(requests: u32, window_secs: u64) -> Self {
        Self { requests, window_secs, started: Instant::now(), shards: std::array::from_fn(|_| Mutex::new(HashMap::new())) }
    }

    /// Count one request. Returns the seconds until the window resets when
    /// the client is over its limit.
    pub fn check(&self, ip: IpAddr) -> Result<(), u64> {
        self.check_at(ip, self.started.elapsed().as_secs())
    }

    fn check_at(&self, ip: IpAddr, now: u64) -> Result<(), u64> {
        // One IPv6 customer holds a whole /64.
        let key = match ip {
            IpAddr::V4(v4) => u128::from(u32::from(v4)),
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(u128::from(v6) >> 64 | 1 << 127, |v4| u128::from(u32::from(v4))),
        };
        let window = now / self.window_secs;
        let shard = &self.shards[(key as usize ^ (key >> 64) as usize) % SHARDS];
        let mut map = shard.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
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
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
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
    fn rate_limit_windows() {
        let r = RateLimit::new(3, 10);
        let a = ip("198.51.100.1");
        for _ in 0..3 {
            assert!(r.check_at(a, 0).is_ok());
        }
        assert_eq!(r.check_at(a, 4), Err(6));
        assert!(r.check_at(ip("198.51.100.2"), 4).is_ok());
        // The next window starts clean.
        assert!(r.check_at(a, 10).is_ok());
        // One /64 is one client.
        let r = RateLimit::new(1, 10);
        assert!(r.check_at(ip("2001:db8:0:1::1"), 0).is_ok());
        assert!(r.check_at(ip("2001:db8:0:1::2"), 0).is_err());
        assert!(r.check_at(ip("2001:db8:0:2::1"), 0).is_ok());
    }
}
