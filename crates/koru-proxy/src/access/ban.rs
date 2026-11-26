//! Temporary bans: a client refused too often is refused everything for a
//! while, without looking at what it sends.
//!
//! What is remembered lives for the life of the process and outlasts a
//! reload. Bans are only looked at where a site has `[site.ban]`: taking
//! that out of the configuration ends them.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

/// Clients remembered at most.
const MAX_CLIENTS: usize = 200_000;

/// What a client did that counts towards a ban.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Offence {
    /// The firewall or a rule blocked the request.
    Block,
    /// Over its rate limit.
    RateLimit,
    /// A wrong user name or password.
    Auth,
    /// A request to a trap (`[site.trap]`).
    Trap,
}

/// `[site.ban]` as written.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawBan {
    /// Refusals…
    after: u32,
    /// …within this long…
    #[serde(default = "default_within")]
    within_secs: u64,
    /// …ban the client for this long.
    #[serde(default = "default_for")]
    for_secs: u64,
    /// Which refusals count; all of them when absent.
    count: Option<Vec<Offence>>,
}

fn default_within() -> u64 {
    60
}
fn default_for() -> u64 {
    600
}

/// When a site bans a client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    pub after: u32,
    pub within: Duration,
    pub lasts: Duration,
    pub count: Vec<Offence>,
}

impl RawBan {
    pub fn parse(&self) -> Result<Settings, String> {
        if self.after == 0 || self.within_secs == 0 || self.for_secs == 0 {
            return Err("ban: after, within_secs and for_secs must be at least 1".into());
        }
        if self.for_secs > 30 * 24 * 3600 {
            return Err("ban: for_secs must be at most 30 days (2592000); deny an address for good with ip_deny".into());
        }
        let count = self.count.clone().unwrap_or_else(|| vec![Offence::Block, Offence::RateLimit, Offence::Auth, Offence::Trap]);
        if count.is_empty() {
            return Err("ban: count must name at least one of block, rate_limit, auth, trap".into());
        }
        Ok(Settings { after: self.after, within: Duration::from_secs(self.within_secs), lasts: Duration::from_secs(self.for_secs), count })
    }
}

/// A client address as bans see it: one IPv6 /64 is one client.
fn client_key(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(_) => ip,
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6((u128::from(v6) & (u128::MAX << 64)).into()),
        },
    }
}

#[derive(Debug)]
struct Record {
    /// Refusals since `since`.
    strikes: u32,
    since: Instant,
    banned_until: Option<Instant>,
}

/// A ban in force, for the admin interface.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Ban {
    pub site: String,
    /// The address, or the start of the IPv6 /64.
    pub client: String,
    pub seconds_left: u64,
}

/// Who is banned, and who is on the way.
#[derive(Debug, Default)]
pub struct State {
    clients: Mutex<HashMap<(String, IpAddr), Record>>,
}

/// The process's bans.
pub fn state() -> &'static State {
    static STATE: OnceLock<State> = OnceLock::new();
    STATE.get_or_init(State::default)
}

impl State {
    fn clients(&self) -> std::sync::MutexGuard<'_, HashMap<(String, IpAddr), Record>> {
        self.clients.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// How long `client` is still banned from `site`, if it is.
    pub fn banned(&self, site: &str, client: IpAddr) -> Option<Duration> {
        self.banned_at(site, client, Instant::now())
    }

    fn banned_at(&self, site: &str, client: IpAddr, now: Instant) -> Option<Duration> {
        let clients = self.clients();
        // Looked up with a borrowed key would need a second map; the
        // allocation is small next to everything else a request costs.
        let until = clients.get(&(site.to_string(), client_key(client)))?.banned_until?;
        until.checked_duration_since(now).filter(|left| !left.is_zero())
    }

    /// Count a refusal. True when it is the one that bans the client.
    pub fn strike(&self, site: &str, client: IpAddr, settings: &Settings) -> bool {
        self.strike_at(site, client, settings, Instant::now())
    }

    /// Count a refusal that weighs as `weight` of them.
    pub fn strikes(&self, site: &str, client: IpAddr, settings: &Settings, weight: u32) -> bool {
        self.weighted_at(site, client, settings, weight, Instant::now())
    }

    fn strike_at(&self, site: &str, client: IpAddr, settings: &Settings, now: Instant) -> bool {
        self.weighted_at(site, client, settings, 1, now)
    }

    fn weighted_at(&self, site: &str, client: IpAddr, settings: &Settings, weight: u32, now: Instant) -> bool {
        let mut clients = self.clients();
        if clients.len() >= MAX_CLIENTS {
            // Forget whoever is neither banned nor recently refused; when
            // that is not enough, the unbanned.
            clients.retain(|_, r| r.banned_until.is_some_and(|u| u > now) || now.duration_since(r.since) < settings.within);
            if clients.len() >= MAX_CLIENTS {
                clients.retain(|_, r| r.banned_until.is_some_and(|u| u > now));
            }
            if clients.len() >= MAX_CLIENTS {
                return false;
            }
        }
        let record = clients.entry((site.to_string(), client_key(client))).or_insert(Record { strikes: 0, since: now, banned_until: None });
        if record.banned_until.is_some_and(|u| u > now) {
            return false;
        }
        if record.banned_until.take().is_some() || now.duration_since(record.since) >= settings.within {
            (record.strikes, record.since) = (0, now);
        }
        record.strikes = record.strikes.saturating_add(weight);
        if record.strikes < settings.after {
            return false;
        }
        record.banned_until = Some(now + settings.lasts);
        true
    }

    /// The bans in force, longest first.
    pub fn list(&self) -> Vec<Ban> {
        let now = Instant::now();
        let mut bans: Vec<Ban> = self
            .clients()
            .iter()
            .filter_map(|((site, client), r)| {
                let left = r.banned_until?.checked_duration_since(now)?;
                Some(Ban { site: site.clone(), client: if client.is_ipv6() { format!("{client}/64") } else { client.to_string() }, seconds_left: left.as_secs().max(1) })
            })
            .collect();
        bans.sort_by(|a, b| b.seconds_left.cmp(&a.seconds_left).then_with(|| a.client.cmp(&b.client)));
        bans
    }

    /// Lift the ban of `client` on `site`. True when there was one.
    pub fn lift(&self, site: &str, client: IpAddr) -> bool {
        self.clients().remove(&(site.to_string(), client_key(client))).is_some_and(|r| r.banned_until.is_some_and(|u| u > Instant::now()))
    }

    /// Clients banned now, by site, for the metrics.
    pub fn counts(&self) -> Vec<(String, usize)> {
        let now = Instant::now();
        let mut by_site: std::collections::BTreeMap<String, usize> = Default::default();
        for ((site, _), r) in self.clients().iter() {
            if r.banned_until.is_some_and(|u| u > now) {
                *by_site.entry(site.clone()).or_default() += 1;
            }
        }
        by_site.into_iter().collect()
    }
}

/// The ban lines of the metrics page.
pub fn prometheus() -> String {
    let mut out = String::from("# HELP koru_banned_clients Clients banned now, by site.\n# TYPE koru_banned_clients gauge\n");
    for (site, n) in state().counts() {
        out.push_str(&format!("koru_banned_clients{{site=\"{}\"}} {n}\n", site.replace('\\', "\\\\").replace('"', "\\\"")));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn settings(text: &str) -> Result<Settings, String> {
        toml::from_str::<RawBan>(text).map_err(|e| e.to_string())?.parse()
    }

    #[test]
    fn written_settings() {
        let s = settings("after = 5").unwrap();
        assert_eq!((s.after, s.within, s.lasts), (5, Duration::from_secs(60), Duration::from_secs(600)));
        assert_eq!(s.count, [Offence::Block, Offence::RateLimit, Offence::Auth, Offence::Trap]);
        assert_eq!(settings("after = 5\ncount = ['auth']").unwrap().count, [Offence::Auth]);
        assert!(settings("after = 0").is_err());
        assert!(settings("after = 3\ncount = []").is_err());
        assert!(settings("after = 3\ncount = ['typo']").is_err());
        assert!(settings("after = 3\nfor_secs = 99999999").unwrap_err().contains("ip_deny"));
        assert!(settings("within_secs = 3").is_err(), "`after` has no default");
    }

    #[test]
    fn strikes_ban_and_bans_end() {
        let state = State::default();
        let s = settings("after = 3\nwithin_secs = 10\nfor_secs = 100").unwrap();
        let (a, start) = (ip("198.51.100.7"), Instant::now());
        let at = |secs: u64| start + Duration::from_secs(secs);
        assert!(!state.strike_at("shop", a, &s, at(0)));
        assert!(!state.strike_at("shop", a, &s, at(1)));
        assert!(state.banned_at("shop", a, at(1)).is_none());
        assert!(state.strike_at("shop", a, &s, at(2)), "the third bans");
        assert_eq!(state.banned_at("shop", a, at(2)), Some(Duration::from_secs(100)));
        // Per site, and per client.
        assert!(state.banned_at("blog", a, at(2)).is_none());
        assert!(state.banned_at("shop", ip("198.51.100.8"), at(2)).is_none());
        // While banned nothing more is counted, and the ban is not extended.
        assert!(!state.strike_at("shop", a, &s, at(50)));
        assert_eq!(state.banned_at("shop", a, at(101)), Some(Duration::from_secs(1)));
        assert!(state.banned_at("shop", a, at(102)).is_none());
        // Afterwards the count starts again from nothing.
        assert!(!state.strike_at("shop", a, &s, at(103)));
        assert!(!state.strike_at("shop", a, &s, at(104)));
        assert!(state.strike_at("shop", a, &s, at(105)));
    }

    #[test]
    fn heavy_strikes() {
        let state = State::default();
        let s = settings("after = 4").unwrap();
        let (a, now) = (ip("198.51.100.7"), Instant::now());
        assert!(!state.weighted_at("shop", a, &s, 3, now));
        assert!(state.weighted_at("shop", a, &s, 3, now), "3 + 3 is past 4");
    }

    #[test]
    fn old_strikes_are_forgotten() {
        let state = State::default();
        let s = settings("after = 3\nwithin_secs = 10").unwrap();
        let (a, start) = (ip("198.51.100.7"), Instant::now());
        let at = |secs: u64| start + Duration::from_secs(secs);
        assert!(!state.strike_at("shop", a, &s, at(0)));
        assert!(!state.strike_at("shop", a, &s, at(9)));
        // Ten seconds after the first: a new count.
        assert!(!state.strike_at("shop", a, &s, at(10)));
        assert!(!state.strike_at("shop", a, &s, at(11)));
        assert!(state.strike_at("shop", a, &s, at(12)));
    }

    #[test]
    fn lists_and_lifts() {
        let state = State::default();
        let s = settings("after = 1\nfor_secs = 300").unwrap();
        assert!(state.strike("shop", ip("2001:db8:0:1::5"), &s));
        assert!(state.strike("shop", ip("::ffff:192.0.2.9"), &s));
        // The whole /64 is banned; an IPv4 client is itself however it arrives.
        assert!(state.banned("shop", ip("2001:db8:0:1::99")).is_some());
        assert!(state.banned("shop", ip("2001:db8:0:2::5")).is_none());
        assert!(state.banned("shop", ip("192.0.2.9")).is_some());
        let mut clients: Vec<String> = state.list().into_iter().map(|b| b.client).collect();
        clients.sort();
        assert_eq!(clients, ["192.0.2.9", "2001:db8:0:1::/64"]);
        assert_eq!(state.counts(), [("shop".to_string(), 2)]);
        assert!(state.lift("shop", ip("2001:db8:0:1::1")));
        assert!(!state.lift("shop", ip("2001:db8:0:1::1")));
        assert!(state.banned("shop", ip("2001:db8:0:1::5")).is_none());
        assert_eq!(state.list().len(), 1);
    }
}
