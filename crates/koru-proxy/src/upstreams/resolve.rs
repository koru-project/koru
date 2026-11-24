//! Upstream host names: resolved asynchronously and cached by their DNS TTL.
//!
//! Requests never wait for DNS while an answer is cached, even an expired
//! one: an expired entry is served while a single background lookup
//! refreshes it, and a failed refresh keeps the last good answer (logged).
//! Only the first request for a name waits, and concurrent first requests
//! share one lookup. Several addresses are used in turn.
//!
//! When a connection to a cached address fails, the name is looked up
//! again at once (`recheck`), at most once a second: a container that was
//! recreated under a new address is found without waiting for the TTL.
//!
//! IPv4 addresses are preferred when a name has both, so a service that
//! listens only on IPv4 (common for `localhost` and in containers) is not
//! tried over IPv6.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use tokio::time::Instant;

use async_trait::async_trait;

/// Answers are kept at least this long, whatever their TTL says…
const MIN_TTL: Duration = Duration::from_secs(5);
/// …and at most this long.
const MAX_TTL: Duration = Duration::from_secs(300);
/// After a failed lookup, wait this long before trying again.
const RETRY: Duration = Duration::from_secs(5);
/// A first lookup gives up after this long.
const TIMEOUT: Duration = Duration::from_secs(5);
/// A failed connection looks a name up again at most this often.
const RECHECK: Duration = Duration::from_secs(1);

/// Where answers come from; DNS in production, a table in tests.
#[async_trait]
pub trait Lookup: Send + Sync {
    /// The addresses of `host` and how long they may be cached.
    async fn lookup(&self, host: &str) -> Result<(Vec<IpAddr>, Duration), String>;

    /// The names an address says it has (PTR records).
    async fn reverse(&self, _addr: IpAddr) -> Result<Vec<String>, String> {
        Err("no reverse lookups here".into())
    }
}

/// The system's DNS configuration (`/etc/resolv.conf`, `/etc/hosts`).
pub struct SystemDns(hickory_resolver::TokioResolver);

impl SystemDns {
    pub fn new() -> Result<Self, String> {
        let mut builder = hickory_resolver::Resolver::builder_tokio().map_err(|e| format!("DNS configuration: {e}"))?;
        builder.options_mut().ip_strategy = hickory_resolver::config::LookupIpStrategy::Ipv4thenIpv6;
        // Our own cache keeps answers; the resolver's would hide TTLs.
        builder.options_mut().cache_size = 0;
        Ok(Self(builder.build().map_err(|e| format!("DNS configuration: {e}"))?))
    }
}

#[async_trait]
impl Lookup for SystemDns {
    async fn lookup(&self, host: &str) -> Result<(Vec<IpAddr>, Duration), String> {
        let answer = self.0.lookup_ip(host).await.map_err(|e| e.to_string())?;
        let ttl = answer.valid_until().saturating_duration_since(std::time::Instant::now());
        let addrs: Vec<IpAddr> = answer.iter().collect();
        if addrs.is_empty() {
            return Err("no addresses".into());
        }
        Ok((addrs, ttl))
    }

    async fn reverse(&self, addr: IpAddr) -> Result<Vec<String>, String> {
        let answer = self.0.reverse_lookup(addr).await.map_err(|e| e.to_string())?;
        Ok(answer.answers().iter().filter_map(|r| match &r.data { hickory_resolver::proto::rr::RData::PTR(name) => Some(name.to_string()), _ => None }).collect())
    }
}

struct Entry {
    addrs: Vec<IpAddr>,
    /// When the answer should be looked up again.
    refresh_at: Instant,
    /// When the answer was looked up.
    looked_up: Instant,
    refreshing: AtomicBool,
}

/// The cache of upstream addresses, shared by every configuration.
pub struct Resolver {
    lookup: Arc<dyn Lookup>,
    cache: RwLock<HashMap<String, Arc<Entry>>>,
    /// One first lookup per name at a time.
    first: Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
    /// Names whose last lookup failed, and when to try again.
    failed: Mutex<HashMap<String, (Instant, String)>>,
    next: AtomicUsize,
}

impl std::fmt::Debug for Resolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Resolver").finish_non_exhaustive()
    }
}

fn clamp(ttl: Duration) -> Duration {
    ttl.clamp(MIN_TTL, MAX_TTL)
}

impl Resolver {
    pub fn new(lookup: Arc<dyn Lookup>) -> Arc<Self> {
        Arc::new(Self { lookup, cache: RwLock::default(), first: Mutex::default(), failed: Mutex::default(), next: AtomicUsize::new(0) })
    }

    /// Whether an address belongs to one of `domains`, by the test the
    /// search engines publish for their crawlers: the address names a host
    /// under the domain (reverse lookup), and that host name leads back to
    /// the address (forward lookup). Only the second half makes it proof:
    /// anyone can write any name into the reverse record of their own
    /// address.
    pub async fn belongs_to(&self, addr: IpAddr, domains: &[impl AsRef<str>]) -> bool {
        let check = async {
            for name in self.lookup.reverse(addr).await.unwrap_or_default() {
                let name = name.trim_end_matches('.').to_ascii_lowercase();
                if domains.iter().any(|d| name.strip_suffix(d.as_ref()).is_some_and(|host| host.ends_with('.')))
                    && self.lookup.lookup(&name).await.is_ok_and(|(addrs, _)| addrs.contains(&addr))
                {
                    return true;
                }
            }
            false
        };
        tokio::time::timeout(Duration::from_secs(3), check).await.unwrap_or(false)
    }

    fn cached(&self, host: &str) -> Option<Arc<Entry>> {
        self.cache.read().unwrap_or_else(std::sync::PoisonError::into_inner).get(host).cloned()
    }

    fn store(&self, host: &str, addrs: Vec<IpAddr>, ttl: Duration) {
        let now = Instant::now();
        let entry = Arc::new(Entry { addrs, refresh_at: now + clamp(ttl), looked_up: now, refreshing: AtomicBool::new(false) });
        self.cache.write().unwrap_or_else(std::sync::PoisonError::into_inner).insert(host.to_string(), entry);
        self.failed.lock().unwrap_or_else(std::sync::PoisonError::into_inner).remove(host);
    }

    fn pick(&self, addrs: &[IpAddr]) -> IpAddr {
        addrs[self.next.fetch_add(1, Ordering::Relaxed) % addrs.len()]
    }

    /// An address for `host`, waiting for DNS only when nothing is cached.
    pub async fn resolve(self: &Arc<Self>, host: &str) -> Result<IpAddr, String> {
        if let Some(entry) = self.cached(host) {
            if Instant::now() >= entry.refresh_at && !entry.refreshing.swap(true, Ordering::AcqRel) {
                let (me, host, old) = (self.clone(), host.to_string(), entry.clone());
                tokio::spawn(async move { me.refresh(&host, &old).await });
            }
            return Ok(self.pick(&entry.addrs));
        }
        if let Some((until, why)) = self.failed.lock().unwrap_or_else(std::sync::PoisonError::into_inner).get(host)
            && Instant::now() < *until
        {
            return Err(format!("cannot resolve {host}: {why}"));
        }
        let gate = self.first.lock().unwrap_or_else(std::sync::PoisonError::into_inner).entry(host.to_string()).or_default().clone();
        let _turn = gate.lock().await;
        // Someone else may have finished the lookup while we waited.
        if let Some(entry) = self.cached(host) {
            return Ok(self.pick(&entry.addrs));
        }
        let result = tokio::time::timeout(TIMEOUT, self.lookup.lookup(host)).await.unwrap_or_else(|_| Err("timed out".into()));
        match result {
            Ok((addrs, ttl)) => {
                let ip = self.pick(&addrs);
                self.store(host, addrs, ttl);
                Ok(ip)
            }
            Err(e) => {
                log::warn!("upstream {host}: cannot resolve: {e}");
                self.failed.lock().unwrap_or_else(std::sync::PoisonError::into_inner).insert(host.to_string(), (Instant::now() + RETRY, e.clone()));
                Err(format!("cannot resolve {host}: {e}"))
            }
        }
    }

    async fn refresh(&self, host: &str, old: &Entry) {
        match tokio::time::timeout(TIMEOUT, self.lookup.lookup(host)).await.unwrap_or_else(|_| Err("timed out".into())) {
            Ok((addrs, ttl)) => {
                if addrs != old.addrs {
                    log::info!("upstream {host}: now {}", addrs.iter().map(IpAddr::to_string).collect::<Vec<_>>().join(", "));
                }
                self.store(host, addrs, ttl);
            }
            Err(e) => {
                // Keep serving the last good answer; try again shortly.
                log::warn!("upstream {host}: lookup failed, keeping {}: {e}", old.addrs.iter().map(IpAddr::to_string).collect::<Vec<_>>().join(", "));
                self.store(host, old.addrs.clone(), RETRY);
            }
        }
    }

    /// A connection to `failed`, an address of `host`, failed: look the
    /// name up again now, unless that was done in the last second. True
    /// when `host` now has other addresses, so that trying again is worth it.
    pub async fn recheck(self: &Arc<Self>, host: &str, failed: IpAddr) -> bool {
        let settled = |entry: Option<Arc<Entry>>| match entry {
            Some(e) if !e.addrs.contains(&failed) => Some(true),
            Some(e) if e.looked_up.elapsed() < RECHECK => Some(false),
            _ => None,
        };
        if let Some(answer) = settled(self.cached(host)) {
            return answer;
        }
        let gate = self.first.lock().unwrap_or_else(std::sync::PoisonError::into_inner).entry(host.to_string()).or_default().clone();
        let _turn = gate.lock().await;
        // Someone else may have looked it up while we waited.
        if let Some(answer) = settled(self.cached(host)) {
            return answer;
        }
        match tokio::time::timeout(TIMEOUT, self.lookup.lookup(host)).await.unwrap_or_else(|_| Err("timed out".into())) {
            Ok((addrs, ttl)) => {
                let moved = !addrs.contains(&failed);
                if moved {
                    log::info!("upstream {host}: {failed} refused, now {}", addrs.iter().map(IpAddr::to_string).collect::<Vec<_>>().join(", "));
                }
                self.store(host, addrs, ttl);
                moved
            }
            Err(e) => {
                log::warn!("upstream {host}: lookup after a failed connection: {e}");
                if let Some(old) = self.cached(host) {
                    self.store(host, old.addrs.clone(), RETRY);
                }
                false
            }
        }
    }

    /// Look names up ahead of the first request, and say which fail.
    pub async fn warm(self: &Arc<Self>, hosts: Vec<String>) {
        for host in hosts {
            if self.cached(&host).is_none() {
                let _ = self.resolve(&host).await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicU32;

    #[derive(Default)]
    struct Table {
        answers: Mutex<HashMap<String, Result<Vec<IpAddr>, String>>>,
        calls: AtomicU32,
        ttl: Duration,
        delay: Duration,
    }

    #[async_trait]
    impl Lookup for Table {
        async fn lookup(&self, host: &str) -> Result<(Vec<IpAddr>, Duration), String> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            tokio::time::sleep(self.delay).await;
            let a = self.answers.lock().unwrap().get(host).cloned().unwrap_or_else(|| Err("NXDOMAIN".into()));
            a.map(|v| (v, self.ttl))
        }
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn table(ttl: Duration, delay: Duration) -> Arc<Table> {
        Arc::new(Table { ttl, delay, ..Default::default() })
    }

    #[tokio::test]
    async fn caches_and_rotates() {
        let t = table(Duration::from_secs(60), Duration::ZERO);
        t.answers.lock().unwrap().insert("app".into(), Ok(vec![ip("10.0.0.1"), ip("10.0.0.2")]));
        let r = Resolver::new(t.clone());
        let a = r.resolve("app").await.unwrap();
        let b = r.resolve("app").await.unwrap();
        assert_ne!(a, b, "both addresses are used");
        for _ in 0..10 {
            r.resolve("app").await.unwrap();
        }
        assert_eq!(t.calls.load(Ordering::SeqCst), 1, "answered from the cache");
    }

    #[tokio::test]
    async fn first_lookups_are_shared() {
        let t = table(Duration::from_secs(60), Duration::from_millis(50));
        t.answers.lock().unwrap().insert("app".into(), Ok(vec![ip("10.0.0.1")]));
        let r = Resolver::new(t.clone());
        let all = futures_join(&r, 20).await;
        assert!(all.iter().all(|a| *a == Ok(ip("10.0.0.1"))));
        assert_eq!(t.calls.load(Ordering::SeqCst), 1);
    }

    async fn futures_join(r: &Arc<Resolver>, n: usize) -> Vec<Result<IpAddr, String>> {
        let tasks: Vec<_> = (0..n).map(|_| {
            let r = r.clone();
            tokio::spawn(async move { r.resolve("app").await })
        }).collect();
        let mut out = Vec::new();
        for t in tasks {
            out.push(t.await.unwrap());
        }
        out
    }

    #[tokio::test(start_paused = true)]
    async fn expired_answers_are_served_while_refreshing() {
        let t = table(Duration::from_secs(1), Duration::ZERO);
        t.answers.lock().unwrap().insert("app".into(), Ok(vec![ip("10.0.0.1")]));
        let r = Resolver::new(t.clone());
        assert_eq!(r.resolve("app").await.unwrap(), ip("10.0.0.1"));
        // The address changes; after the (minimum) TTL the old one is still
        // served once, while a background lookup fetches the new one.
        t.answers.lock().unwrap().insert("app".into(), Ok(vec![ip("10.0.0.9")]));
        tokio::time::advance(MIN_TTL + Duration::from_secs(1)).await;
        assert_eq!(r.resolve("app").await.unwrap(), ip("10.0.0.1"));
        tokio::task::yield_now().await;
        tokio::task::yield_now().await;
        assert_eq!(r.resolve("app").await.unwrap(), ip("10.0.0.9"));
        assert_eq!(t.calls.load(Ordering::SeqCst), 2);

        // DNS fails: the last good answer stays in use.
        t.answers.lock().unwrap().insert("app".into(), Err("SERVFAIL".into()));
        tokio::time::advance(MAX_TTL).await;
        assert_eq!(r.resolve("app").await.unwrap(), ip("10.0.0.9"));
        tokio::task::yield_now().await;
        tokio::task::yield_now().await;
        assert_eq!(r.resolve("app").await.unwrap(), ip("10.0.0.9"));
    }

    #[tokio::test(start_paused = true)]
    async fn a_failed_connection_looks_the_name_up_again() {
        let t = table(Duration::from_secs(600), Duration::ZERO);
        t.answers.lock().unwrap().insert("edge".into(), Ok(vec![ip("172.22.0.13")]));
        let r = Resolver::new(t.clone());
        assert_eq!(r.resolve("edge").await.unwrap(), ip("172.22.0.13"));
        // Unchanged in DNS: nothing new to try, and the next failure within
        // a second does not ask again.
        tokio::time::advance(RECHECK).await;
        assert!(!r.recheck("edge", ip("172.22.0.13")).await);
        assert!(!r.recheck("edge", ip("172.22.0.13")).await);
        assert_eq!(t.calls.load(Ordering::SeqCst), 2);
        // The container comes back under a new address: found at once,
        // long before the TTL runs out.
        t.answers.lock().unwrap().insert("edge".into(), Ok(vec![ip("172.22.0.17")]));
        tokio::time::advance(RECHECK).await;
        assert!(r.recheck("edge", ip("172.22.0.13")).await);
        assert_eq!(r.resolve("edge").await.unwrap(), ip("172.22.0.17"));
        // A late failure report about the old address needs no lookup.
        assert!(r.recheck("edge", ip("172.22.0.13")).await);
        assert_eq!(t.calls.load(Ordering::SeqCst), 3);
        // DNS down: the last answer stays.
        t.answers.lock().unwrap().insert("edge".into(), Err("SERVFAIL".into()));
        tokio::time::advance(RECHECK).await;
        assert!(!r.recheck("edge", ip("172.22.0.17")).await);
        assert_eq!(r.resolve("edge").await.unwrap(), ip("172.22.0.17"));
    }

    #[tokio::test(start_paused = true)]
    async fn unknown_names_fail_and_are_retried_later() {
        let t = table(Duration::from_secs(60), Duration::ZERO);
        let r = Resolver::new(t.clone());
        assert!(r.resolve("nope").await.unwrap_err().contains("NXDOMAIN"));
        assert!(r.resolve("nope").await.is_err());
        assert_eq!(t.calls.load(Ordering::SeqCst), 1, "a failure is remembered briefly");
        t.answers.lock().unwrap().insert("nope".into(), Ok(vec![ip("10.0.0.3")]));
        tokio::time::advance(RETRY + Duration::from_secs(1)).await;
        assert_eq!(r.resolve("nope").await.unwrap(), ip("10.0.0.3"));
    }

    #[tokio::test]
    async fn system_resolver_reads_hosts_file() {
        let r = Resolver::new(Arc::new(SystemDns::new().unwrap()));
        // localhost is in every /etc/hosts; IPv4 is preferred.
        assert_eq!(r.resolve("localhost").await.unwrap(), ip("127.0.0.1"));
    }
}
