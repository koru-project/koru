//! Live counters and the event tap: what the admin interface reads while the
//! proxy runs. Everything here is lock-free on the request path.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::Serialize;

/// Minutes of per-minute history kept in memory.
pub const MINUTES: usize = 24 * 60;

/// Request counts for one site, since the process started.
#[derive(Debug, Default)]
pub struct SiteCounters {
    pub requests: AtomicU64,
    pub blocked: AtomicU64,
    pub detected: AtomicU64,
    pub logged: AtomicU64,
}

#[derive(Debug, Clone, Copy, Default, Serialize, PartialEq, Eq)]
pub struct Counts {
    pub requests: u64,
    pub blocked: u64,
    pub detected: u64,
    pub logged: u64,
}

impl SiteCounters {
    pub fn snapshot(&self) -> Counts {
        Counts {
            requests: self.requests.load(Ordering::Relaxed),
            blocked: self.blocked.load(Ordering::Relaxed),
            detected: self.detected.load(Ordering::Relaxed),
            logged: self.logged.load(Ordering::Relaxed),
        }
    }
}

#[derive(Debug, Default)]
struct Bucket {
    /// Minutes since the epoch that this slot currently counts.
    minute: AtomicU64,
    counters: SiteCounters,
}

/// One minute of traffic.
#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
pub struct Minute {
    /// Start of the minute, seconds since the epoch.
    pub at: u64,
    #[serde(flatten)]
    pub counts: Counts,
}

type Tap = Box<dyn Fn(&serde_json::Value) + Send + Sync>;

/// Process-wide counters; survives configuration reloads.
pub struct Telemetry {
    pub started: SystemTime,
    minutes: Box<[Bucket]>,
    sites: Mutex<HashMap<String, Arc<SiteCounters>>>,
    tap: OnceLock<Tap>,
}

impl Default for Telemetry {
    fn default() -> Self {
        Self { started: SystemTime::now(), minutes: (0..MINUTES).map(|_| Bucket::default()).collect(), sites: Mutex::default(), tap: OnceLock::new() }
    }
}

impl std::fmt::Debug for Telemetry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Telemetry").field("started", &self.started).finish_non_exhaustive()
    }
}

fn now_minute() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs() / 60
}

impl Telemetry {
    /// The counters for a site, created on first use. Called when a
    /// configuration is built, not per request.
    pub fn site(&self, name: &str) -> Arc<SiteCounters> {
        let mut sites = self.sites.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        sites.entry(name.to_string()).or_default().clone()
    }

    /// Every site seen since start, with its counts.
    pub fn sites(&self) -> Vec<(String, Counts)> {
        let sites = self.sites.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut out: Vec<_> = sites.iter().map(|(n, c)| (n.clone(), c.snapshot())).collect();
        out.sort_by(|a, b| a.0.cmp(&b.0));
        out
    }

    fn bucket(&self, minute: u64) -> &SiteCounters {
        let b = &self.minutes[(minute % MINUTES as u64) as usize];
        let seen = b.minute.load(Ordering::Acquire);
        // The first request of a new minute claims and clears the slot. A
        // count racing the reset may land in either minute; that is fine.
        if seen != minute && b.minute.compare_exchange(seen, minute, Ordering::AcqRel, Ordering::Acquire).is_ok() {
            for c in [&b.counters.requests, &b.counters.blocked, &b.counters.detected, &b.counters.logged] {
                c.store(0, Ordering::Relaxed);
            }
        }
        &b.counters
    }

    /// Count one request for a site.
    pub fn request(&self, site: &SiteCounters) {
        site.requests.fetch_add(1, Ordering::Relaxed);
        self.bucket(now_minute()).requests.fetch_add(1, Ordering::Relaxed);
    }

    /// Count an event by its action (`block`, `detect`, `log`; others are ignored).
    pub fn action(&self, site: &SiteCounters, action: &str) {
        fn field<'a>(c: &'a SiteCounters, action: &str) -> Option<&'a AtomicU64> {
            match action {
                "block" => Some(&c.blocked),
                "detect" => Some(&c.detected),
                "log" => Some(&c.logged),
                _ => None,
            }
        }
        if let Some(c) = field(site, action) {
            c.fetch_add(1, Ordering::Relaxed);
        }
        if let Some(c) = field(self.bucket(now_minute()), action) {
            c.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// The last `n` minutes, oldest first, the current minute included.
    pub fn minutes(&self, n: usize) -> Vec<Minute> {
        let now = now_minute();
        let n = n.min(MINUTES) as u64;
        (0..n)
            .rev()
            .map(|back| {
                let minute = now - back.min(now);
                let b = &self.minutes[(minute % MINUTES as u64) as usize];
                let counts = if b.minute.load(Ordering::Acquire) == minute { b.counters.snapshot() } else { Counts::default() };
                Minute { at: minute * 60, counts }
            })
            .collect()
    }

    /// Receive a copy of every event from now on. Only the first call takes effect.
    pub fn set_tap(&self, tap: impl Fn(&serde_json::Value) + Send + Sync + 'static) -> bool {
        self.tap.set(Box::new(tap)).is_ok()
    }

    pub fn tap(&self, event: &serde_json::Value) {
        if let Some(tap) = self.tap.get() {
            tap(event);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_by_site_and_minute() {
        let t = Telemetry::default();
        let a = t.site("a");
        t.request(&a);
        t.request(&a);
        t.action(&a, "block");
        t.action(&a, "pass");
        assert_eq!(t.site("a").snapshot(), Counts { requests: 2, blocked: 1, detected: 0, logged: 0 });
        let last = t.minutes(3);
        assert_eq!(last.len(), 3);
        assert_eq!(last[2].counts.requests, 2);
        assert_eq!(last[0].counts, Counts::default());
        assert!(last[1].at < last[2].at);
    }

    #[test]
    fn stale_slot_is_reset() {
        let t = Telemetry::default();
        let old = now_minute() - MINUTES as u64;
        t.bucket(old).requests.fetch_add(7, Ordering::Relaxed);
        // The same slot, one day later, starts at zero.
        assert_eq!(t.bucket(now_minute()).requests.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn tap_sees_events() {
        let t = Telemetry::default();
        let seen = Arc::new(AtomicU64::new(0));
        let s = seen.clone();
        assert!(t.set_tap(move |_| {
            s.fetch_add(1, Ordering::Relaxed);
        }));
        t.tap(&serde_json::json!({}));
        assert_eq!(seen.load(Ordering::Relaxed), 1);
    }
}
