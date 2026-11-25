//! Which upstream gets a request: the balancing policies.
//!
//! This module only chooses among the upstreams it is offered; which ones
//! are up, and which were already tried for the request, is the pool's
//! business (`pool`).
//!
//! Every policy but `first` honours weights: an upstream of weight 3 gets
//! three times the requests of one of weight 1 (in turn, at random, and by
//! client address), or is given three times the requests in progress
//! before it counts as busier (least connections).

use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use serde::Deserialize;
use sha2::{Digest, Sha256};

/// The cookie that keeps a client on its upstream, unless another is named.
pub const DEFAULT_COOKIE: &str = "koru_upstream";

/// How a pool shares requests among its upstreams.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum Policy {
    /// Each in turn.
    #[default]
    RoundRobin,
    /// The one with the fewest requests in progress.
    LeastConnections,
    /// Any one.
    Random,
    /// The first that is up: the others are spares.
    First,
    /// The same upstream for the same client address, for as long as that
    /// upstream is up.
    ClientIp,
    /// The same upstream for the same browser: a cookie of this name says
    /// which.
    Cookie(String),
}

impl Policy {
    pub fn as_str(&self) -> &'static str {
        match self {
            Policy::RoundRobin => "round_robin",
            Policy::LeastConnections => "least_connections",
            Policy::Random => "random",
            Policy::First => "first",
            Policy::ClientIp => "client_ip",
            Policy::Cookie(_) => "cookie",
        }
    }

    /// The cookie this policy reads and sets.
    pub fn cookie(&self) -> Option<&str> {
        match self {
            Policy::Cookie(name) => Some(name),
            _ => None,
        }
    }
}

/// `balance = "…"`, or a table when the policy has settings of its own.
#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub enum RawBalance {
    Name(String),
    Table(RawBalanceTable),
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawBalanceTable {
    policy: String,
    /// The cookie's name, for `policy = "cookie"`.
    cookie: Option<String>,
}

impl RawBalance {
    pub fn parse(&self) -> Result<Policy, String> {
        let (name, cookie) = match self {
            RawBalance::Name(name) => (name.as_str(), None),
            RawBalance::Table(t) => (t.policy.as_str(), t.cookie.as_deref()),
        };
        if cookie.is_some() && name != "cookie" {
            return Err(format!("balance: `cookie` names the cookie of policy \"cookie\", not of {name:?}"));
        }
        Ok(match name {
            "round_robin" => Policy::RoundRobin,
            "least_connections" => Policy::LeastConnections,
            "random" => Policy::Random,
            "first" => Policy::First,
            "client_ip" => Policy::ClientIp,
            "cookie" => {
                let name = cookie.unwrap_or(DEFAULT_COOKIE);
                let token = !name.is_empty() && name.len() <= 64 && name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'));
                if !token {
                    return Err(format!("balance: cookie name {name:?} must be letters, digits, `_`, `-` or `.`"));
                }
                Policy::Cookie(name.to_string())
            }
            other => return Err(format!("balance: unknown policy {other:?}; one of round_robin, least_connections, random, first, client_ip, cookie")),
        })
    }
}

/// What a request brings to the choice.
#[derive(Debug, Clone, Copy, Default)]
pub struct Hint<'a> {
    pub client: Option<IpAddr>,
    /// The value of the policy's cookie, when the request carries it.
    pub cookie: Option<&'a str>,
}

/// One upstream that may be chosen.
#[derive(Debug, Clone, Copy)]
pub struct Candidate<'a> {
    /// Its place in the pool.
    pub index: usize,
    /// Its stable name to clients: see [`tag`].
    pub tag: &'a str,
    /// Requests it is serving now.
    pub in_flight: usize,
    /// Its share of requests relative to the others; 1 unless set.
    pub weight: u32,
}

/// The highest weight an upstream may have.
pub const MAX_WEIGHT: u32 = 100;

/// The order in which weighted upstreams take their turns: nginx's smooth
/// weighted round robin, so that weights 5, 1, 1 give `a a b a c a a`
/// rather than five `a` in a row. Empty when all weights are equal, which
/// is plain turns.
pub fn schedule(weights: &[u32]) -> Vec<usize> {
    if weights.windows(2).all(|w| w[0] == w[1]) {
        return Vec::new();
    }
    let total: i64 = weights.iter().map(|&w| i64::from(w)).sum();
    let mut current = vec![0i64; weights.len()];
    (0..total)
        .map(|_| {
            for (c, &w) in current.iter_mut().zip(weights) {
                *c += i64::from(w);
            }
            let best = (0..weights.len()).max_by_key(|&i| (current[i], std::cmp::Reverse(i))).unwrap_or(0);
            current[best] -= total;
            best
        })
        .collect()
}

/// An upstream's name in the cookie: stable while the upstream stays in
/// the configuration, and saying nothing about its address. `key` is the
/// server's secret, so that tags cannot be computed from guessed addresses.
pub fn tag(key: &[u8], upstream: &str) -> String {
    let digest = Sha256::new().chain_update(b"koru upstream tag\0").chain_update(key).chain_update(b"\0").chain_update(upstream.as_bytes()).finalize();
    digest[..8].iter().map(|b| format!("{b:02x}")).collect()
}

fn mix(a: u64, b: &[u8]) -> u64 {
    let digest = Sha256::new().chain_update(a.to_be_bytes()).chain_update(b).finalize();
    u64::from_be_bytes(std::array::from_fn(|i| digest[i]))
}

/// One client address as a number; a /64 is one IPv6 client.
fn client_key(ip: IpAddr) -> u64 {
    match ip {
        IpAddr::V4(v4) => u64::from(u32::from(v4)),
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or((u128::from(v6) >> 64) as u64 | 1 << 63, |v4| u64::from(u32::from(v4))),
    }
}

fn random() -> u64 {
    let mut bytes = [0u8; 8];
    // Without the system's randomness a clock does: this spreads load, it
    // guards nothing.
    if getrandom::fill(&mut bytes).is_err() {
        return std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.subsec_nanos() as u64);
    }
    u64::from_be_bytes(bytes)
}

/// A number in (0, 1] from a hash, for weighted choices.
fn unit(h: u64) -> f64 {
    ((h >> 11) as f64 + 1.0) / (1u64 << 53) as f64
}

/// Choose among `candidates`, which are in pool order and all acceptable.
/// `turn` is the pool's running count of choices; `schedule` the pool's
/// weighted order (see [`schedule`]), empty when weights are equal.
pub fn choose(policy: &Policy, candidates: &[Candidate<'_>], hint: &Hint<'_>, turn: usize, schedule: &[usize]) -> Option<usize> {
    let in_turn = || {
        let plain = || candidates.get(turn % candidates.len().max(1)).map(|c| c.index);
        if schedule.is_empty() {
            return plain();
        }
        // Every upstream is on offer: the pool's schedule. Otherwise one
        // for those that are, so that the turns of one that is down are
        // shared by weight, not handed to its neighbour.
        let members = schedule.iter().max().map_or(0, |m| m + 1);
        if candidates.len() == members {
            return Some(schedule[turn % schedule.len()]);
        }
        let own = self::schedule(&candidates.iter().map(|c| c.weight).collect::<Vec<_>>());
        if own.is_empty() {
            return plain();
        }
        candidates.get(own[turn % own.len()]).map(|c| c.index)
    };
    match policy {
        _ if candidates.is_empty() => None,
        Policy::RoundRobin => in_turn(),
        Policy::First => candidates.first().map(|c| c.index),
        Policy::Random => {
            let total: u64 = candidates.iter().map(|c| u64::from(c.weight.max(1))).sum();
            let mut at = random() % total;
            candidates
                .iter()
                .find(|c| {
                    let w = u64::from(c.weight.max(1));
                    if at < w {
                        return true;
                    }
                    at -= w;
                    false
                })
                .map(|c| c.index)
        }
        // The fewest requests in progress for its weight. Among equals each
        // in turn, or an idle pool would send everything to its first
        // upstream.
        Policy::LeastConnections => {
            let load = |c: &Candidate<'_>| (c.in_flight as u128, u128::from(c.weight.max(1)));
            let lighter = |a: (u128, u128), b: (u128, u128)| a.0 * b.1 < b.0 * a.1;
            let least = candidates.iter().map(load).reduce(|a, b| if lighter(b, a) { b } else { a })?;
            let equals: Vec<_> = candidates.iter().filter(|c| !lighter(least, load(c))).collect();
            if equals.len() > 1 && !schedule.is_empty() {
                let offered: Vec<Candidate<'_>> = equals.iter().map(|c| **c).collect();
                return choose(&Policy::RoundRobin, &offered, hint, turn, schedule);
            }
            Some(equals[turn % equals.len()].index)
        }
        // The highest of a score from hash(client, upstream) and the
        // weight: when an upstream goes, only its own clients move.
        // Weighted rendezvous hashing: weight / -ln(hash).
        Policy::ClientIp => match hint.client {
            Some(ip) => {
                let score = |c: &Candidate<'_>| f64::from(c.weight.max(1)) / -unit(mix(client_key(ip), c.tag.as_bytes())).ln().min(-f64::MIN_POSITIVE);
                candidates.iter().max_by(|a, b| score(a).total_cmp(&score(b))).map(|c| c.index)
            }
            None => in_turn(),
        },
        Policy::Cookie(_) => hint.cookie.and_then(|v| candidates.iter().find(|c| c.tag == v)).map(|c| c.index).or_else(in_turn),
    }
}

/// The value of cookie `name` in a `Cookie` header.
pub fn cookie_value<'a>(header: Option<&'a str>, name: &str) -> Option<&'a str> {
    header?.split(';').filter_map(|pair| pair.trim().split_once('=')).find(|(n, _)| *n == name).map(|(_, v)| v)
}

/// The `Set-Cookie` that keeps a browser on the upstream with `tag`. A
/// session cookie: it lasts as long as the browser's own session does.
pub fn set_cookie(name: &str, tag: &str, secure: bool) -> String {
    format!("{name}={tag}; Path=/; HttpOnly; SameSite=Lax{}", if secure { "; Secure" } else { "" })
}

/// One request in progress on an upstream; counted until dropped.
#[derive(Debug)]
pub struct InFlight(Arc<AtomicUsize>);

impl InFlight {
    pub fn enter(counter: &Arc<AtomicUsize>) -> Self {
        counter.fetch_add(1, Ordering::Relaxed);
        Self(counter.clone())
    }
}

impl Drop for InFlight {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn candidates<'a>(tags: &'a [String], in_flight: &[usize]) -> Vec<Candidate<'a>> {
        tags.iter().enumerate().map(|(index, tag)| Candidate { index, tag, in_flight: in_flight[index], weight: 1 }).collect()
    }

    fn tags(n: usize) -> Vec<String> {
        (0..n).map(|i| tag(b"key", &format!("http://10.0.0.{i}:80"))).collect()
    }

    fn parse(text: &str) -> Result<Policy, String> {
        #[derive(Deserialize)]
        struct T {
            balance: RawBalance,
        }
        toml::from_str::<T>(text).map_err(|e| e.to_string())?.balance.parse()
    }

    #[test]
    fn settings() {
        assert_eq!(parse("balance = 'least_connections'"), Ok(Policy::LeastConnections));
        assert_eq!(parse("balance = 'cookie'"), Ok(Policy::Cookie(DEFAULT_COOKIE.into())));
        assert_eq!(parse("[balance]\npolicy = 'cookie'\ncookie = 'srv'"), Ok(Policy::Cookie("srv".into())));
        assert!(parse("balance = 'fastest'").unwrap_err().contains("unknown policy"));
        assert!(parse("[balance]\npolicy = 'random'\ncookie = 'srv'").unwrap_err().contains("names the cookie"));
        assert!(parse("[balance]\npolicy = 'cookie'\ncookie = 'a b'").is_err());
        assert!(parse("[balance]\npolicy = 'cookie'\nname = 'x'").is_err());
    }

    #[test]
    fn turns_spares_and_load() {
        let t = tags(3);
        let idle = candidates(&t, &[0, 0, 0]);
        let none = Hint::default();
        assert_eq!((0..4).map(|turn| choose(&Policy::RoundRobin, &idle, &none, turn, &[]).unwrap()).collect::<Vec<_>>(), [0, 1, 2, 0]);
        assert!((0..4).all(|turn| choose(&Policy::First, &idle, &none, turn, &[]) == Some(0)));
        // The first is gone: the next one is the first.
        assert_eq!(choose(&Policy::First, &idle[1..], &none, 7, &[]), Some(1));
        let busy = candidates(&t, &[5, 2, 2]);
        assert_eq!((0..4).map(|turn| choose(&Policy::LeastConnections, &busy, &none, turn, &[]).unwrap()).collect::<Vec<_>>(), [1, 2, 1, 2]);
        assert!((0..50).all(|turn| choose(&Policy::Random, &idle, &none, turn, &[]).is_some_and(|i| i < 3)));
        assert_eq!(choose(&Policy::RoundRobin, &[], &none, 0, &[]), None);
    }

    #[test]
    fn a_client_keeps_its_upstream() {
        let t = tags(4);
        let all = candidates(&t, &[0; 4]);
        let policy = Policy::ClientIp;
        let of = |ip: &str, among: &[Candidate<'_>]| choose(&policy, among, &Hint { client: Some(ip.parse().unwrap()), cookie: None }, 0, &[]).unwrap();
        let clients: Vec<String> = (1..=200).map(|i| format!("198.51.{}.{}", i % 7, i)).collect();
        let homes: Vec<usize> = clients.iter().map(|c| of(c, &all)).collect();
        // The same answer every time, whatever the turn; and every upstream gets some.
        assert_eq!(homes, clients.iter().map(|c| of(c, &all)).collect::<Vec<_>>());
        assert!((0..4).all(|i| homes.iter().filter(|h| **h == i).count() > 20), "{homes:?}");
        // Upstream 2 goes: only its clients move.
        let without: Vec<_> = all.iter().copied().filter(|c| c.index != 2).collect();
        for (client, home) in clients.iter().zip(&homes) {
            let now = of(client, &without);
            assert!(if *home == 2 { now != 2 } else { now == *home });
        }
        // One IPv6 customer is one client.
        assert_eq!(of("2001:db8:0:1::1", &all), of("2001:db8:0:1::ffff", &all));
    }

    #[test]
    fn a_cookie_names_its_upstream() {
        let t = tags(3);
        let all = candidates(&t, &[0; 3]);
        let policy = Policy::Cookie("srv".into());
        let with = |cookie: Option<&str>, among: &[Candidate<'_>], turn| choose(&policy, among, &Hint { client: None, cookie }, turn, &[]);
        assert!((0..5).all(|turn| with(Some(&t[2]), &all, turn) == Some(2)));
        // No cookie, or one for an upstream that is not offered: in turn.
        assert_eq!((with(None, &all, 0), with(None, &all, 1)), (Some(0), Some(1)));
        assert_eq!(with(Some("junk"), &all, 1), Some(1));
        assert_eq!(with(Some(&t[2]), &all[..2], 1), Some(1));
        assert_eq!(cookie_value(Some("a=1; srv=abc; b=2"), "srv"), Some("abc"));
        assert_eq!(cookie_value(Some("xsrv=abc"), "srv"), None);
        assert_eq!(cookie_value(None, "srv"), None);
        assert_eq!(set_cookie("srv", "abc", true), "srv=abc; Path=/; HttpOnly; SameSite=Lax; Secure");
        // Tags differ per upstream and per key, and are plain hex.
        assert_ne!(t[0], t[1]);
        assert_ne!(tag(b"other", "http://10.0.0.0:80"), t[0]);
        assert!(t[0].len() == 16 && t[0].bytes().all(|b| b.is_ascii_hexdigit()));
    }

    fn weighted<'a>(tags: &'a [String], weights: &[u32]) -> Vec<Candidate<'a>> {
        tags.iter().enumerate().map(|(index, tag)| Candidate { index, tag, in_flight: 0, weight: weights[index] }).collect()
    }

    fn shares(picks: impl Iterator<Item = usize>, n: usize) -> Vec<usize> {
        let mut counts = vec![0; n];
        picks.for_each(|i| counts[i] += 1);
        counts
    }

    #[test]
    fn weights_in_turn() {
        assert!(schedule(&[1, 1, 1]).is_empty(), "equal weights are plain turns");
        assert!(schedule(&[4, 4]).is_empty());
        let s = schedule(&[5, 1, 1]);
        assert_eq!(s, [0, 0, 1, 0, 2, 0, 0], "spread out, not five in a row");
        let t = tags(3);
        let all = weighted(&t, &[5, 1, 1]);
        let none = Hint::default();
        assert_eq!(shares((0..700).map(|turn| choose(&Policy::RoundRobin, &all, &none, turn, &s).unwrap()), 3), [500, 100, 100]);
        // One is down: its turns go to the others, never to it.
        let without: Vec<_> = all.iter().copied().filter(|c| c.index != 0).collect();
        let picks = shares((0..700).map(|turn| choose(&Policy::RoundRobin, &without, &none, turn, &s).unwrap()), 3);
        assert_eq!(picks, [0, 350, 350], "the others share its turns as their weights say");
        let t4 = tags(3);
        let heavy = weighted(&t4, &[1, 2, 6]);
        let s4 = schedule(&[1, 2, 6]);
        let rest: Vec<_> = heavy.iter().copied().filter(|c| c.index != 0).collect();
        assert_eq!(shares((0..800).map(|turn| choose(&Policy::RoundRobin, &rest, &none, turn, &s4).unwrap()), 3), [0, 200, 600]);
    }

    #[test]
    fn weights_at_random_and_by_client() {
        let t = tags(2);
        let all = weighted(&t, &[3, 1]);
        let none = Hint::default();
        let random = shares((0..8000).map(|turn| choose(&Policy::Random, &all, &none, turn, &[]).unwrap()), 2);
        assert!((5600..6400).contains(&random[0]), "{random:?}");
        let by_client = shares(
            (0..8000u32).map(|i| {
                let ip = std::net::IpAddr::V4(std::net::Ipv4Addr::from(0x0a00_0000 + i));
                choose(&Policy::ClientIp, &all, &Hint { client: Some(ip), cookie: None }, 0, &[]).unwrap()
            }),
            2,
        );
        assert!((5600..6400).contains(&by_client[0]), "{by_client:?}");
    }

    #[test]
    fn weights_and_load() {
        let t = tags(2);
        let none = Hint::default();
        // Weight 3 with 5 in progress is lighter than weight 1 with 2.
        let c = [Candidate { index: 0, tag: &t[0], in_flight: 5, weight: 3 }, Candidate { index: 1, tag: &t[1], in_flight: 2, weight: 1 }];
        assert!((0..4).all(|turn| choose(&Policy::LeastConnections, &c, &none, turn, &[]) == Some(0)));
        // Idle: shared by weight.
        let idle = weighted(&t, &[3, 1]);
        let s = schedule(&[3, 1]);
        assert_eq!(shares((0..400).map(|turn| choose(&Policy::LeastConnections, &idle, &none, turn, &s).unwrap()), 2), [300, 100]);
    }

    #[test]
    fn requests_in_progress_are_counted() {
        let counter = Arc::new(AtomicUsize::new(0));
        let (a, b) = (InFlight::enter(&counter), InFlight::enter(&counter));
        assert_eq!(counter.load(Ordering::Relaxed), 2);
        drop(a);
        drop(b);
        assert_eq!(counter.load(Ordering::Relaxed), 0);
    }
}
