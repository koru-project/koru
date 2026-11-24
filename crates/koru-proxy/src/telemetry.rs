//! Live counters and the event tap: what the admin interface reads while the
//! proxy runs. Everything here is lock-free on the request path.

use std::collections::{HashMap, VecDeque};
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
    /// The browser challenge: times it was asked for, and passed.
    pub challenged: AtomicU64,
    pub challenge_passed: AtomicU64,
    /// Answers by status class, 1xx to 5xx; and the bytes of their bodies.
    pub status: [AtomicU64; 5],
    pub bytes: AtomicU64,
}

/// The upper bounds of the request-duration histogram, in milliseconds.
pub const DURATION_BOUNDS_MS: [u64; 11] = [5, 10, 25, 50, 100, 250, 500, 1000, 2500, 5000, 10_000];

/// How long requests took, as a Prometheus histogram keeps it.
#[derive(Debug, Default)]
pub struct Durations {
    /// Requests no longer than each bound, then all of them.
    buckets: [AtomicU64; 12],
    sum_ms: AtomicU64,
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
    /// The latest requests, newest last, when someone asked for them.
    recent: Mutex<VecDeque<serde_json::Value>>,
    recent_max: AtomicU64,
    recent_seq: AtomicU64,
    durations: Durations,
}

impl Default for Telemetry {
    fn default() -> Self {
        Self { started: SystemTime::now(), minutes: (0..MINUTES).map(|_| Bucket::default()).collect(), sites: Mutex::default(), tap: OnceLock::new(), recent: Mutex::default(), recent_max: AtomicU64::new(0), recent_seq: AtomicU64::new(0), durations: Durations::default() }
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
            for c in [&b.counters.requests, &b.counters.blocked, &b.counters.detected, &b.counters.logged, &b.counters.challenged, &b.counters.challenge_passed] {
                c.store(0, Ordering::Relaxed);
            }
        }
        &b.counters
    }

    /// A request is done: its status, body bytes and duration, for the
    /// metrics page.
    pub fn done(&self, site: Option<&SiteCounters>, status: u16, bytes: u64, duration_ms: u64) {
        if let Some(site) = site {
            if let Some(class) = (status / 100).checked_sub(1).filter(|c| *c < 5) {
                site.status[usize::from(class)].fetch_add(1, Ordering::Relaxed);
            }
            site.bytes.fetch_add(bytes, Ordering::Relaxed);
        }
        let d = &self.durations;
        for (i, bound) in DURATION_BOUNDS_MS.iter().enumerate() {
            if duration_ms <= *bound {
                d.buckets[i].fetch_add(1, Ordering::Relaxed);
            }
        }
        d.buckets[DURATION_BOUNDS_MS.len()].fetch_add(1, Ordering::Relaxed);
        d.sum_ms.fetch_add(duration_ms, Ordering::Relaxed);
    }

    /// The counters in Prometheus's text format. `upstreams` is each
    /// site's upstreams with whether they are in use (up) right now.
    pub fn prometheus(&self, upstreams: &[(String, String, bool)]) -> String {
        use std::fmt::Write;
        // Label values: backslash, quote and newline escaped.
        let esc = |s: &str| s.replace('\\', "\\\\").replace('"', "\\\"").replace('\n', "\\n");
        let mut out = String::new();
        let _ = writeln!(out, "# HELP koru_build_info The running koru.\n# TYPE koru_build_info gauge\nkoru_build_info{{version=\"{}\"}} 1", env!("CARGO_PKG_VERSION"));
        let started = self.started.duration_since(SystemTime::UNIX_EPOCH).map_or(0, |d| d.as_secs());
        let _ = writeln!(out, "# HELP koru_start_time_seconds When koru started, in seconds since the epoch.\n# TYPE koru_start_time_seconds gauge\nkoru_start_time_seconds {started}");
        let sites = {
            let map = self.sites.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            let mut v: Vec<(String, Arc<SiteCounters>)> = map.iter().map(|(n, c)| (n.clone(), c.clone())).collect();
            v.sort_by(|a, b| a.0.cmp(&b.0));
            v
        };
        let mut family = |name: &str, help: &str, value: &dyn Fn(&SiteCounters) -> u64| {
            let _ = writeln!(out, "# HELP {name} {help}\n# TYPE {name} counter");
            for (site, c) in &sites {
                let _ = writeln!(out, "{name}{{site=\"{}\"}} {}", esc(site), value(c));
            }
        };
        family("koru_requests_total", "Requests received, by site.", &|c| c.requests.load(Ordering::Relaxed));
        family("koru_blocked_total", "Requests blocked or refused, by site.", &|c| c.blocked.load(Ordering::Relaxed));
        family("koru_detected_total", "Attacks seen but let through (detect mode), by site.", &|c| c.detected.load(Ordering::Relaxed));
        family("koru_challenges_total", "Browser challenges asked for, by site.", &|c| c.challenged.load(Ordering::Relaxed));
        family("koru_challenges_passed_total", "Browser challenges passed, by site.", &|c| c.challenge_passed.load(Ordering::Relaxed));
        family("koru_response_bytes_total", "Bytes of response bodies sent, by site.", &|c| c.bytes.load(Ordering::Relaxed));
        let _ = writeln!(out, "# HELP koru_responses_total Answers sent, by site and status class.\n# TYPE koru_responses_total counter");
        for (site, c) in &sites {
            for (i, class) in ["1xx", "2xx", "3xx", "4xx", "5xx"].iter().enumerate() {
                let _ = writeln!(out, "koru_responses_total{{site=\"{}\",class=\"{class}\"}} {}", esc(site), c.status[i].load(Ordering::Relaxed));
            }
        }
        let _ = writeln!(out, "# HELP koru_request_duration_seconds How long requests took, from arrival to the last byte sent.\n# TYPE koru_request_duration_seconds histogram");
        for (i, bound) in DURATION_BOUNDS_MS.iter().enumerate() {
            let _ = writeln!(out, "koru_request_duration_seconds_bucket{{le=\"{}\"}} {}", *bound as f64 / 1000.0, self.durations.buckets[i].load(Ordering::Relaxed));
        }
        let all = self.durations.buckets[DURATION_BOUNDS_MS.len()].load(Ordering::Relaxed);
        let _ = writeln!(out, "koru_request_duration_seconds_bucket{{le=\"+Inf\"}} {all}\nkoru_request_duration_seconds_sum {}\nkoru_request_duration_seconds_count {all}", self.durations.sum_ms.load(Ordering::Relaxed) as f64 / 1000.0);
        let _ = writeln!(out, "# HELP koru_upstream_up Whether an upstream is in use (1) or resting or failing its health check (0).\n# TYPE koru_upstream_up gauge");
        for (site, upstream, up) in upstreams {
            let _ = writeln!(out, "koru_upstream_up{{site=\"{}\",upstream=\"{}\"}} {}", esc(site), esc(upstream), u8::from(*up));
        }
        out
    }

    /// Count one request for a site.
    pub fn request(&self, site: &SiteCounters) {
        site.requests.fetch_add(1, Ordering::Relaxed);
        self.bucket(now_minute()).requests.fetch_add(1, Ordering::Relaxed);
    }

    /// Count an event by its action (`block`, `detect`, `log`, and the
    /// browser challenge's `challenge` and `challenge-passed`; others are ignored).
    pub fn action(&self, site: &SiteCounters, action: &str) {
        fn field<'a>(c: &'a SiteCounters, action: &str) -> Option<&'a AtomicU64> {
            match action {
                "block" => Some(&c.blocked),
                "detect" => Some(&c.detected),
                "log" => Some(&c.logged),
                "challenge" => Some(&c.challenged),
                "challenge-passed" => Some(&c.challenge_passed),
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

    /// Keep the latest `n` requests in memory (for the admin interface).
    pub fn keep_recent(&self, n: usize) {
        self.recent_max.store(n as u64, Ordering::Relaxed);
    }

    pub fn keeps_recent(&self) -> bool {
        self.recent_max.load(Ordering::Relaxed) > 0
    }

    /// Remember a request (an access-log record); it is given a `seq`.
    pub fn record_request(&self, mut request: serde_json::Value) {
        let max = self.recent_max.load(Ordering::Relaxed) as usize;
        if max == 0 {
            return;
        }
        if let Some(map) = request.as_object_mut() {
            map.insert("seq".into(), (self.recent_seq.fetch_add(1, Ordering::Relaxed) + 1).into());
        }
        let mut recent = self.recent.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        while recent.len() >= max {
            recent.pop_front();
        }
        recent.push_back(request);
    }

    /// One page of the remembered requests that `keep` accepts, newest
    /// first: up to `limit` of those older than `before`, how many match in
    /// all, and where the next page starts (when there is one).
    pub fn recent_page(&self, limit: usize, before: Option<u64>, keep: impl Fn(&serde_json::Value) -> bool) -> (Vec<serde_json::Value>, usize, Option<u64>) {
        let recent = self.recent.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let seq = |r: &serde_json::Value| r.get("seq").and_then(serde_json::Value::as_u64).unwrap_or(0);
        let (mut page, mut total, mut more) = (Vec::new(), 0, false);
        for r in recent.iter().rev().filter(|r| keep(r)) {
            total += 1;
            if before.is_some_and(|b| seq(r) >= b) {
                continue;
            }
            if page.len() < limit {
                page.push(r.clone());
            } else {
                more = true;
            }
        }
        let next = if more { page.last().map(seq) } else { None };
        (page, total, next)
    }

    /// Up to `limit` of the remembered requests that `keep` accepts, newest first.
    pub fn recent(&self, limit: usize, keep: impl Fn(&serde_json::Value) -> bool) -> Vec<serde_json::Value> {
        let recent = self.recent.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        recent.iter().rev().filter(|r| keep(r)).take(limit).cloned().collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prometheus_text() {
        let t = Telemetry::default();
        let site = t.site("shop.example");
        t.request(&site);
        t.request(&site);
        t.action(&site, "block");
        t.done(Some(&site), 200, 1500, 7);
        t.done(Some(&site), 403, 100, 2);
        t.done(None, 404, 0, 20_000);
        let text = t.prometheus(&[("shop.example".into(), "http://10.0.0.5:3000".into(), true), ("shop.example".into(), "http://10.0.0.6:3000".into(), false)]);
        for line in [
            "# TYPE koru_requests_total counter",
            "koru_requests_total{site=\"shop.example\"} 2",
            "koru_blocked_total{site=\"shop.example\"} 1",
            "koru_response_bytes_total{site=\"shop.example\"} 1600",
            "koru_responses_total{site=\"shop.example\",class=\"2xx\"} 1",
            "koru_responses_total{site=\"shop.example\",class=\"4xx\"} 1",
            "# TYPE koru_request_duration_seconds histogram",
            "koru_request_duration_seconds_bucket{le=\"0.005\"} 1",
            "koru_request_duration_seconds_bucket{le=\"0.01\"} 2",
            "koru_request_duration_seconds_bucket{le=\"10\"} 2",
            "koru_request_duration_seconds_bucket{le=\"+Inf\"} 3",
            "koru_request_duration_seconds_sum 20.009",
            "koru_request_duration_seconds_count 3",
            "koru_upstream_up{site=\"shop.example\",upstream=\"http://10.0.0.5:3000\"} 1",
            "koru_upstream_up{site=\"shop.example\",upstream=\"http://10.0.0.6:3000\"} 0",
        ] {
            assert!(text.lines().any(|l| l == line), "missing {line:?} in:\n{text}");
        }
        // Every sample line is `name{labels} value` or `name value`; label values are escaped.
        let odd = Telemetry::default();
        odd.site("a\"b\\c");
        assert!(odd.prometheus(&[]).contains("site=\"a\\\"b\\\\c\""));
    }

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
    fn remembers_the_latest_requests() {
        let t = Telemetry::default();
        t.record_request(serde_json::json!({"n": 0}));
        assert!(t.recent(10, |_| true).is_empty(), "off until asked for");
        t.keep_recent(3);
        for n in 1..=5 {
            t.record_request(serde_json::json!({"n": n}));
        }
        let got: Vec<(u64, u64)> = t.recent(10, |_| true).iter().map(|r| (r["n"].as_u64().unwrap(), r["seq"].as_u64().unwrap())).collect();
        assert_eq!(got, [(5, 5), (4, 4), (3, 3)]);
        assert_eq!(t.recent(10, |r| r["n"] == 4).len(), 1);
        assert_eq!(t.recent(1, |_| true)[0]["n"], 5);
        // Pages: two at a time, then what is left.
        let (first, total, next) = t.recent_page(2, None, |_| true);
        assert_eq!((first.iter().map(|r| r["n"].as_u64().unwrap()).collect::<Vec<_>>(), total, next), (vec![5, 4], 3, Some(4)));
        let (second, total, next) = t.recent_page(2, next, |_| true);
        assert_eq!((second.iter().map(|r| r["n"].as_u64().unwrap()).collect::<Vec<_>>(), total, next), (vec![3], 3, None));
        assert_eq!(t.recent_page(2, None, |r| r["n"] == 3).1, 1);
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
