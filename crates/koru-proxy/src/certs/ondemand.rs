//! On-demand TLS: a certificate fetched during the first handshake for a
//! name that is not in the configuration, for services whose users point
//! their own domains at them. Design and reasoning: docs/design.md,
//! "On-demand TLS".
//!
//! The order of things, all before the handshake (`stream::Router` calls
//! [`OnDemand::prepare`] at its peek at the ClientHello):
//!
//! 1. a certificate in memory, or on disk: use it;
//! 2. the name is checked (ASCII, a dot, lengths, no IP, `allowed_suffixes`);
//! 3. the `ask` URL is asked, through a cache, within rate limits; only a
//!    200 allows, everything else is a refusal;
//! 4. one order per name at a time, at most `max_concurrent_issuance` at
//!    once, `issue_per_hour`, `max_certificates`, backoff after failures;
//! 5. the handshake waits up to [`WAIT`]; the order goes on after that.
//!
//! The rustls certificate lookup during the handshake only reads the
//! bounded memory cache ([`OnDemand::cached`]).

use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use arc_swap::ArcSwap;
use async_trait::async_trait;
use pingora::tls::sign::CertifiedKey;
use serde::Serialize;
use tokio::sync::{Semaphore, watch};
use tokio::time::Instant;

/// How long a handshake waits for a new certificate.
pub const WAIT: Duration = Duration::from_secs(12);
/// An allowed answer is trusted this long.
const ALLOW_FOR: Duration = Duration::from_secs(3600);
/// An ask that failed (timeout, connection error) counts as a refusal for
/// this long: closed, but not locked out for long by a passing outage.
const ERROR_FOR: Duration = Duration::from_secs(30);
/// Repeated refusals of one name stretch its refusal up to this.
const REFUSAL_MAX: Duration = Duration::from_secs(86_400);
/// Ask calls at once; per client address and in all, per minute.
const ASK_AT_ONCE: usize = 8;
const ASK_PER_CLIENT_PER_MINUTE: u32 = 10;
const ASK_PER_MINUTE: u32 = 120;
/// Remembered answers; past this, expired ones are dropped, then new
/// names are refused until there is room.
const MAX_ANSWERS: usize = 10_000;
/// Certificates kept in memory for handshakes.
const MAX_IN_MEMORY: usize = 512;
/// Failed orders back off per name: 1 minute, 10 minutes, an hour, a day.
const BACKOFF: [u64; 4] = [60, 600, 3600, 86_400];
/// Let's Encrypt's limit on new orders per account (300 per 3 hours) and on
/// failed validations per name (5 an hour): shown in the admin.
pub const CA_ORDERS_LIMIT: (usize, u64) = (300, 3 * 3600);
pub const CA_FAILURES_LIMIT: (usize, u64) = (5, 3600);

/// `[server.acme.on_demand]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OnDemandSettings {
    /// Asked `?name=<name>` before issuing; only a 200 allows.
    pub ask: String,
    pub ask_timeout: Duration,
    /// When not empty, names must be one of these or end in `.` + one.
    pub allowed_suffixes: Vec<String>,
    pub max_certificates: usize,
    pub max_concurrent_issuance: usize,
    pub issue_per_hour: usize,
    pub refusal_cache: Duration,
    /// In the order tried: TLS-ALPN-01 first, then HTTP-01.
    pub challenges: Vec<Challenge>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Challenge {
    TlsAlpn01,
    Http01,
}

impl Challenge {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "tls-alpn-01" => Some(Self::TlsAlpn01),
            "http-01" => Some(Self::Http01),
            _ => None,
        }
    }
}

/// Why a handshake for a name does not go ahead.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// Not a name koru would ever issue for.
    BadName(&'static str),
    /// The ask URL said no, or could not be asked.
    NotAllowed,
    /// Too many ask calls (for this client, or in all).
    AskLimited,
    /// Earlier orders for the name failed; not tried again yet.
    BackingOff,
    /// `max_certificates` reached.
    Full,
    /// `issue_per_hour`, or too many orders waiting.
    IssueLimited,
    /// The order did not finish in time; it goes on in the background.
    Pending,
    /// The order failed.
    Failed(String),
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Refusal::BadName(why) => write!(f, "not a name to issue for: {why}"),
            Refusal::NotAllowed => write!(f, "not allowed by the ask URL"),
            Refusal::AskLimited => write!(f, "too many ask calls"),
            Refusal::BackingOff => write!(f, "earlier orders failed; backing off"),
            Refusal::Full => write!(f, "max_certificates reached"),
            Refusal::IssueLimited => write!(f, "issuance rate limit"),
            Refusal::Pending => write!(f, "certificate still being issued"),
            Refusal::Failed(e) => write!(f, "issuance failed: {e}"),
        }
    }
}

/// Checks a requested name. Returns it in the form koru keys everything by.
pub fn check_name(raw: &str, allowed_suffixes: &[String]) -> Result<String, &'static str> {
    if !raw.is_ascii() {
        return Err("not ASCII");
    }
    let name = raw.trim_end_matches('.').to_ascii_lowercase();
    if name.is_empty() || name.len() > 253 {
        return Err("empty or longer than 253 characters");
    }
    if name.parse::<IpAddr>().is_ok() || name.trim_start_matches('[').trim_end_matches(']').parse::<std::net::Ipv6Addr>().is_ok() {
        return Err("an IP address");
    }
    if !name.contains('.') {
        return Err("no dot");
    }
    for label in name.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err("a label is empty or longer than 63 characters");
        }
        if !label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') || label.starts_with('-') || label.ends_with('-') {
            return Err("a label holds characters a host name cannot");
        }
    }
    if name.split('.').next_back().is_some_and(|tld| tld.bytes().all(|b| b.is_ascii_digit())) {
        return Err("an IP address");
    }
    if !allowed_suffixes.is_empty() && !allowed_suffixes.iter().any(|s| name == *s || name.ends_with(&format!(".{s}"))) {
        return Err("outside allowed_suffixes");
    }
    Ok(name)
}

/// Asks whether a name may have a certificate.
#[async_trait]
pub trait Ask: Send + Sync {
    /// `Ok(true)` only for a 200; `Ok(false)` for any other answer; `Err`
    /// when it could not be asked.
    async fn ask(&self, url: &str, name: &str, timeout: Duration) -> Result<bool, String>;
}

/// The real one: a GET through koru's HTTP client, which never follows
/// redirects.
pub struct HttpAsk(pub Arc<crate::upstreams::client::Client>);

#[async_trait]
impl Ask for HttpAsk {
    async fn ask(&self, url: &str, name: &str, timeout: Duration) -> Result<bool, String> {
        let sep = if url.contains('?') { '&' } else { '?' };
        // The name is checked: letters, digits, dots and hyphens only.
        let answer = self.0.send("GET", &format!("{url}{sep}name={name}"), &[], None, timeout).await?;
        Ok(answer.status == 200)
    }
}

/// Orders a certificate for one name: (certificate chain PEM, key PEM).
#[async_trait]
pub trait Issue: Send + Sync {
    /// `replacing`: the certificate file this order renews, if any.
    async fn issue(&self, name: &str, challenges: &[Challenge], replacing: Option<&Path>) -> Result<(String, String), String>;

    /// Whether the authority wants this certificate renewed now (ACME
    /// Renewal Information). `None`: it does not say.
    async fn renewal_due(&self, _cert: &Path) -> Option<bool> {
        None
    }
}

/// What happened, for the event log.
pub type Notify = Arc<dyn Fn(&str, &str, &str) + Send + Sync>;

#[derive(Clone)]
struct Answer {
    allowed: bool,
    until: Instant,
    refusals: u32,
    at: SystemTime,
}

#[derive(Default)]
struct Window {
    start: Option<Instant>,
    count: u32,
}

impl Window {
    /// Count one more in this minute; false past `max`.
    fn take(&mut self, max: u32, now: Instant) -> bool {
        if self.start.is_none_or(|s| now.duration_since(s) >= Duration::from_secs(60)) {
            self.start = Some(now);
            self.count = 0;
        }
        if self.count >= max {
            return false;
        }
        self.count += 1;
        true
    }
}

#[derive(Default)]
struct AskLimits {
    all: Window,
    clients: HashMap<IpAddr, Window>,
}

struct Failure {
    count: u32,
    next: Instant,
    error: String,
    /// When validations failed, for the CA's per-name hourly limit.
    recent: VecDeque<SystemTime>,
}

/// A small least-recently-used map.
struct Lru {
    map: HashMap<String, (Arc<CertifiedKey>, u64)>,
    tick: u64,
}

impl Lru {
    fn get(&mut self, name: &str) -> Option<Arc<CertifiedKey>> {
        self.tick += 1;
        let tick = self.tick;
        self.map.get_mut(name).map(|(k, t)| {
            *t = tick;
            k.clone()
        })
    }

    fn put(&mut self, name: String, key: Arc<CertifiedKey>) {
        self.tick += 1;
        if self.map.len() >= MAX_IN_MEMORY
            && !self.map.contains_key(&name)
            && let Some(oldest) = self.map.iter().min_by_key(|(_, (_, t))| *t).map(|(n, _)| n.clone())
        {
            self.map.remove(&oldest);
        }
        self.map.insert(name, (key, self.tick));
    }

    fn remove(&mut self, name: &str) {
        self.map.remove(name);
    }
}

type Outcome = Option<Result<(), String>>;

/// The on-demand certificates of a running koru.
pub struct OnDemand {
    settings: ArcSwap<OnDemandSettings>,
    dir: PathBuf,
    asker: Arc<dyn Ask>,
    issuer: Arc<dyn Issue>,
    notify: Notify,
    memory: Mutex<Lru>,
    answers: Mutex<HashMap<String, Answer>>,
    ask_limits: Mutex<AskLimits>,
    ask_slots: Semaphore,
    /// One ask per name at a time: handshakes arriving together for a new
    /// name wait for the first one's answer instead of each asking.
    asking: Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
    issue_slots: Arc<Semaphore>,
    waiting: AtomicUsize,
    inflight: Mutex<HashMap<String, watch::Receiver<Outcome>>>,
    /// When orders were placed: for `issue_per_hour` and the CA's limit.
    orders: Mutex<VecDeque<(Instant, SystemTime)>>,
    failures: Mutex<HashMap<String, Failure>>,
    /// Certificates on disk.
    count: AtomicUsize,
}

/// One certificate, for the admin.
#[derive(Debug, Clone, Serialize)]
pub struct CertInfo {
    pub name: String,
    /// Seconds since the epoch.
    pub not_before: Option<i64>,
    pub not_after: Option<i64>,
    pub last_ask: Option<bool>,
    pub last_ask_at: Option<i64>,
    pub last_error: Option<String>,
    /// When a failed name is tried again, seconds since the epoch.
    pub retry_at: Option<i64>,
}

/// The state of on-demand TLS, for the admin.
#[derive(Debug, Clone, Serialize)]
pub struct Snapshot {
    pub certificates: Vec<CertInfo>,
    pub max_certificates: usize,
    /// Orders in the last 3 hours, against the CA's 300.
    pub orders_3h: usize,
    pub orders_3h_limit: usize,
    /// Orders in the last hour, against `issue_per_hour`.
    pub orders_1h: usize,
    pub issue_per_hour: usize,
    /// Names with failed validations in the last hour, and the most for one.
    pub failing_names: usize,
    pub most_failures_1h: usize,
    pub failures_1h_limit: usize,
}

fn epoch(t: SystemTime) -> i64 {
    t.duration_since(SystemTime::UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64)
}

impl OnDemand {
    pub fn new(settings: OnDemandSettings, acme_dir: &Path, asker: Arc<dyn Ask>, issuer: Arc<dyn Issue>, notify: Notify) -> Arc<Self> {
        let dir = acme_dir.join("on-demand");
        let count = std::fs::read_dir(&dir).map(|d| d.flatten().filter(|e| e.path().extension().is_some_and(|x| x == "crt")).count()).unwrap_or(0);
        Arc::new(Self {
            issue_slots: Arc::new(Semaphore::new(settings.max_concurrent_issuance.max(1))),
            settings: ArcSwap::from_pointee(settings),
            dir,
            asker,
            issuer,
            notify,
            memory: Mutex::new(Lru { map: HashMap::new(), tick: 0 }),
            answers: Mutex::default(),
            ask_limits: Mutex::default(),
            ask_slots: Semaphore::new(ASK_AT_ONCE),
            asking: Mutex::default(),
            waiting: AtomicUsize::new(0),
            inflight: Mutex::default(),
            orders: Mutex::default(),
            failures: Mutex::default(),
            count: AtomicUsize::new(count),
        })
    }

    /// New settings from a reload. (`max_concurrent_issuance` takes effect
    /// on restart.)
    pub fn set_settings(&self, settings: OnDemandSettings) {
        self.settings.store(Arc::new(settings));
    }

    fn files(&self, name: &str) -> (PathBuf, PathBuf) {
        // `name` passed check_name: letters, digits, dots and hyphens.
        (self.dir.join(format!("{name}.crt")), self.dir.join(format!("{name}.key")))
    }

    /// The certificate for a name, if in memory. For the handshake: never
    /// waits, never touches the disk.
    pub fn cached(&self, name: &str) -> Option<Arc<CertifiedKey>> {
        lock(&self.memory).get(name)
    }

    /// Make sure `raw` (the requested server name) has a certificate in
    /// memory, issuing one if allowed. `client` is who asked, for limits.
    pub async fn prepare(self: &Arc<Self>, raw: &str, client: Option<IpAddr>) -> Result<(), Refusal> {
        let settings = self.settings.load_full();
        let name = check_name(raw, &settings.allowed_suffixes).map_err(Refusal::BadName)?;
        if self.cached(&name).is_some() {
            return Ok(());
        }
        if self.load_from_disk(&name) {
            return Ok(());
        }
        if !self.allowed(&name, client, &settings, false).await? {
            return Err(Refusal::NotAllowed);
        }
        self.issue_and_wait(&name, &settings, WAIT).await
    }

    /// A stored, unexpired certificate into memory.
    fn load_from_disk(&self, name: &str) -> bool {
        let (crt, key) = self.files(name);
        if !crt.is_file() || crate::certs::acme::validity(&crt.to_string_lossy()).is_none_or(|(left, _)| left <= 0) {
            return false;
        }
        match crate::certs::tls::load_certified(&crt.to_string_lossy(), &key.to_string_lossy()) {
            Ok(k) => {
                lock(&self.memory).put(name.to_string(), k);
                true
            }
            Err(e) => {
                log::warn!("on-demand: {name}: stored certificate unusable: {e}");
                false
            }
        }
    }

    /// Whether `name` may have a certificate: the cache, else the ask URL
    /// within its limits. `fresh` skips the cache (at renewal).
    async fn allowed(&self, name: &str, client: Option<IpAddr>, settings: &OnDemandSettings, fresh: bool) -> Result<bool, Refusal> {
        if !fresh && let Some(a) = self.answer(name) {
            return Ok(a);
        }
        let gate = lock(&self.asking).entry(name.to_string()).or_default().clone();
        let result = {
            let _turn = gate.lock().await;
            // Answered while we waited.
            match self.answer(name) {
                Some(a) if !fresh => Ok(a),
                _ => self.ask_now(name, client, settings).await,
            }
        };
        let mut asking = lock(&self.asking);
        if Arc::strong_count(&gate) <= 2 {
            asking.remove(name);
        }
        result
    }

    /// The cached answer for a name, while it lasts.
    fn answer(&self, name: &str) -> Option<bool> {
        lock(&self.answers).get(name).filter(|a| Instant::now() < a.until).map(|a| a.allowed)
    }

    async fn ask_now(&self, name: &str, client: Option<IpAddr>, settings: &OnDemandSettings) -> Result<bool, Refusal> {
        let now = Instant::now();
        let previous = lock(&self.answers).get(name).cloned();
        {
            let mut limits = lock(&self.ask_limits);
            if let Some(ip) = client {
                if limits.clients.len() > MAX_ANSWERS {
                    limits.clients.retain(|_, w| w.start.is_some_and(|s| now.duration_since(s) < Duration::from_secs(60)));
                }
                if !limits.clients.entry(ip).or_default().take(ASK_PER_CLIENT_PER_MINUTE, now) {
                    return Err(Refusal::AskLimited);
                }
            }
            if !limits.all.take(ASK_PER_MINUTE, now) {
                return Err(Refusal::AskLimited);
            }
        }
        let Ok(_slot) = self.ask_slots.try_acquire() else { return Err(Refusal::AskLimited) };
        let result = self.asker.ask(&settings.ask, name, settings.ask_timeout).await;
        let refusals = previous.as_ref().map_or(0, |a| if a.allowed { 0 } else { a.refusals });
        let (allowed, until, refusals) = match &result {
            Ok(true) => (true, now + ALLOW_FOR, 0),
            Ok(false) => {
                let n = refusals + 1;
                let wait = settings.refusal_cache.saturating_mul(1 << (n - 1).min(16)).min(REFUSAL_MAX);
                (false, now + wait, n)
            }
            Err(e) => {
                log::warn!("on-demand: {name}: cannot ask {}: {e}", settings.ask);
                (false, now + ERROR_FOR, refusals)
            }
        };
        let mut answers = lock(&self.answers);
        if answers.len() >= MAX_ANSWERS && !answers.contains_key(name) {
            answers.retain(|_, a| now < a.until);
            if answers.len() >= MAX_ANSWERS {
                return Err(Refusal::AskLimited);
            }
        }
        answers.insert(name.to_string(), Answer { allowed, until, refusals, at: SystemTime::now() });
        if !allowed && result.is_ok() {
            (self.notify)("refused", name, "not allowed by the ask URL");
        }
        Ok(allowed)
    }

    /// One order per name: start it, or join the one running, and wait up
    /// to `wait`.
    async fn issue_and_wait(self: &Arc<Self>, name: &str, settings: &OnDemandSettings, wait: Duration) -> Result<(), Refusal> {
        let mut rx = {
            let mut inflight = lock(&self.inflight);
            match inflight.get(name) {
                Some(rx) => rx.clone(),
                None => {
                    self.may_order(name, settings)?;
                    let (tx, rx) = watch::channel(None);
                    inflight.insert(name.to_string(), rx.clone());
                    let (me, name, settings) = (self.clone(), name.to_string(), settings.clone());
                    tokio::spawn(async move {
                        let result = me.order(&name, &settings).await;
                        lock(&me.inflight).remove(&name);
                        let _ = tx.send(Some(result));
                    });
                    rx
                }
            }
        };
        let done = tokio::time::timeout(wait, rx.wait_for(Option::is_some)).await;
        match done {
            Ok(Ok(outcome)) => match outcome.as_ref() {
                Some(Ok(())) => Ok(()),
                Some(Err(e)) => Err(Refusal::Failed(e.clone())),
                None => Err(Refusal::Pending),
            },
            Ok(Err(_)) => Err(Refusal::Failed("the order was dropped".into())),
            Err(_) => Err(Refusal::Pending),
        }
    }

    /// The limits that apply before an order is placed.
    fn may_order(&self, name: &str, settings: &OnDemandSettings) -> Result<(), Refusal> {
        if let Some(f) = lock(&self.failures).get(name)
            && Instant::now() < f.next
        {
            return Err(Refusal::BackingOff);
        }
        if self.count.load(Ordering::Relaxed) >= settings.max_certificates && !self.files(name).0.is_file() {
            return Err(Refusal::Full);
        }
        let hour_ago = Instant::now().checked_sub(Duration::from_secs(3600));
        let last_hour = lock(&self.orders).iter().filter(|(t, _)| hour_ago.is_none_or(|h| *t > h)).count();
        if last_hour >= settings.issue_per_hour {
            (self.notify)("rate-limited", name, "issue_per_hour reached");
            return Err(Refusal::IssueLimited);
        }
        // A short queue behind the orders running; past it, refuse.
        if self.waiting.load(Ordering::Relaxed) >= settings.max_concurrent_issuance.max(1) * 2 {
            (self.notify)("rate-limited", name, "too many orders waiting");
            return Err(Refusal::IssueLimited);
        }
        Ok(())
    }

    /// Place the order and store what comes back.
    async fn order(&self, name: &str, settings: &OnDemandSettings) -> Result<(), String> {
        self.waiting.fetch_add(1, Ordering::Relaxed);
        let slot = self.issue_slots.clone().acquire_owned().await;
        self.waiting.fetch_sub(1, Ordering::Relaxed);
        let _slot = slot.map_err(|e| e.to_string())?;
        {
            let mut orders = lock(&self.orders);
            let now = Instant::now();
            while orders.front().is_some_and(|(t, _)| now.duration_since(*t) > Duration::from_secs(CA_ORDERS_LIMIT.1)) {
                orders.pop_front();
            }
            orders.push_back((now, SystemTime::now()));
        }
        // One order per name among the koru instances that share the
        // store: whoever comes second finds the certificate there.
        let crt = self.files(name).0;
        let before = crate::certs::acme::written(&crt);
        let _lock = crate::certs::acme::lock_store(self.dir.parent().unwrap_or(&self.dir), name).await?;
        if crate::certs::acme::written(&crt) != before && self.load_from_disk(name) {
            log::info!("on-demand: the certificate for {name} was stored by another koru");
            return Ok(());
        }
        let renewing = crt.is_file();
        log::info!("on-demand: ordering a certificate for {name}");
        let result = match self.issuer.issue(name, &settings.challenges, renewing.then_some(crt.as_path())).await {
            Ok((chain, key)) => self.store(name, &chain, &key),
            Err(e) => Err(e),
        };
        match &result {
            Ok(()) => {
                lock(&self.failures).remove(name);
                (self.notify)(if renewing { "renewed" } else { "issued" }, name, "");
                log::info!("on-demand: certificate for {name} stored");
            }
            Err(e) => {
                let mut failures = lock(&self.failures);
                let f = failures.entry(name.to_string()).or_insert(Failure { count: 0, next: Instant::now(), error: String::new(), recent: VecDeque::new() });
                f.count += 1;
                f.next = Instant::now() + Duration::from_secs(BACKOFF[(f.count as usize - 1).min(BACKOFF.len() - 1)]);
                f.error = e.clone();
                f.recent.push_back(SystemTime::now());
                (self.notify)("failed", name, e);
                log::warn!("on-demand: {name}: {e}; next attempt in {} s", BACKOFF[(f.count as usize - 1).min(BACKOFF.len() - 1)]);
            }
        }
        result
    }

    fn store(&self, name: &str, chain: &str, key: &str) -> Result<(), String> {
        let (crt, keyfile) = self.files(name);
        let new = !crt.is_file();
        crate::certs::acme::write_private(&keyfile, key.as_bytes()).map_err(|e| format!("{}: {e}", keyfile.display()))?;
        crate::certs::acme::write_private(&crt, chain.as_bytes()).map_err(|e| format!("{}: {e}", crt.display()))?;
        let certified = crate::certs::tls::load_certified(&crt.to_string_lossy(), &keyfile.to_string_lossy())?;
        lock(&self.memory).put(name.to_string(), certified);
        if new {
            self.count.fetch_add(1, Ordering::Relaxed);
        }
        Ok(())
    }

    fn drop_name(&self, name: &str) {
        let (crt, key) = self.files(name);
        let _ = std::fs::remove_file(&crt);
        let _ = std::fs::remove_file(&key);
        lock(&self.memory).remove(name);
        self.count.fetch_sub(1, Ordering::Relaxed);
        (self.notify)("dropped", name, "no longer allowed by the ask URL");
        log::info!("on-demand: {name} no longer allowed; its certificate is removed");
    }

    /// The names with certificates on disk.
    fn stored(&self) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(&self.dir)
            .map(|d| d.flatten().filter_map(|e| e.file_name().to_str().and_then(|n| n.strip_suffix(".crt")).map(str::to_string)).collect())
            .unwrap_or_default();
        names.sort();
        names
    }

    /// One renewal pass: every stored certificate due for renewal is asked
    /// about again; allowed ones are renewed, the others removed.
    pub async fn renew_due(self: &Arc<Self>) {
        let settings = self.settings.load_full();
        let stored = self.stored();
        self.follow_the_store(&stored);
        for name in stored {
            if check_name(&name, &[]).is_err() {
                continue;
            }
            let crt = self.files(&name).0;
            let Some((left, lifetime)) = crate::certs::acme::validity(&crt.to_string_lossy()) else { continue };
            // By its age, or because the authority's renewal window has come.
            if !crate::certs::acme::due_for_renewal(left, lifetime) && self.issuer.renewal_due(&crt).await != Some(true) {
                continue;
            }
            match self.allowed(&name, None, &settings, true).await {
                Ok(true) => {
                    if let Err(e) = self.issue_and_wait(&name, &settings, Duration::from_secs(600)).await {
                        log::warn!("on-demand: renewing {name}: {e}");
                    }
                }
                Ok(false) if lock(&self.answers).get(&name).is_some_and(|a| a.refusals > 0) => self.drop_name(&name),
                // Could not ask: try again next pass, keep the certificate.
                _ => {}
            }
        }
    }

    /// What another koru sharing the store has done since the last pass:
    /// certificates it renewed are loaded in place of the old ones, those
    /// it removed are forgotten, and the count is the store's.
    fn follow_the_store(&self, stored: &[String]) {
        self.count.store(stored.len(), Ordering::Relaxed);
        let in_memory: Vec<(String, Arc<CertifiedKey>)> = lock(&self.memory).map.iter().map(|(n, (k, _))| (n.clone(), k.clone())).collect();
        for (name, key) in in_memory {
            if stored.binary_search(&name).is_err() {
                lock(&self.memory).remove(&name);
                continue;
            }
            let on_disk = std::fs::read(self.files(&name).0).ok().and_then(|pem| x509_parser::pem::parse_x509_pem(&pem).ok().map(|(_, pem)| pem.contents));
            if on_disk.as_deref().is_some_and(|der| key.cert.first().is_none_or(|c| c.as_ref() != der)) {
                self.load_from_disk(&name);
            }
        }
    }

    pub fn snapshot(&self) -> Snapshot {
        let settings = self.settings.load_full();
        let answers = lock(&self.answers);
        let failures = lock(&self.failures);
        let now_i = Instant::now();
        let now_s = SystemTime::now();
        let hour_ago = now_s - Duration::from_secs(3600);
        let mut names = self.stored();
        names.extend(failures.keys().cloned());
        names.sort();
        names.dedup();
        let certificates = names
            .into_iter()
            .map(|name| {
                let crt = self.files(&name).0;
                let (not_before, not_after) = std::fs::read(&crt)
                    .ok()
                    .and_then(|pem| {
                        let (_, pem) = x509_parser::pem::parse_x509_pem(&pem).ok()?;
                        let cert = pem.parse_x509().ok()?;
                        Some((Some(cert.validity().not_before.timestamp()), Some(cert.validity().not_after.timestamp())))
                    })
                    .unwrap_or((None, None));
                let a = answers.get(&name);
                let f = failures.get(&name);
                CertInfo {
                    not_before,
                    not_after,
                    last_ask: a.map(|a| a.allowed),
                    last_ask_at: a.map(|a| epoch(a.at)),
                    last_error: f.map(|f| f.error.clone()),
                    retry_at: f.filter(|f| f.next > now_i).map(|f| epoch(now_s + (f.next - now_i))),
                    name,
                }
            })
            .collect();
        let orders = lock(&self.orders);
        let orders_1h = orders.iter().filter(|(_, t)| *t > hour_ago).count();
        let failing: Vec<usize> = failures.values().map(|f| f.recent.iter().filter(|t| **t > hour_ago).count()).filter(|n| *n > 0).collect();
        Snapshot {
            certificates,
            max_certificates: settings.max_certificates,
            orders_3h: orders.len(),
            orders_3h_limit: CA_ORDERS_LIMIT.0,
            orders_1h,
            issue_per_hour: settings.issue_per_hour,
            failing_names: failing.len(),
            most_failures_1h: failing.iter().copied().max().unwrap_or(0),
            failures_1h_limit: CA_FAILURES_LIMIT.0,
        }
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Renews on-demand certificates, hourly.
pub struct Renewer(pub Arc<OnDemand>);

#[async_trait]
impl pingora::services::background::BackgroundService for Renewer {
    async fn start(&self, mut shutdown: pingora::server::ShutdownWatch) {
        loop {
            self.0.renew_due().await;
            tokio::select! {
                _ = shutdown.changed() => return,
                () = tokio::time::sleep(Duration::from_secs(3600)) => {}
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicU32;

    #[test]
    fn names() {
        let ok = |n: &str| check_name(n, &[]);
        assert_eq!(ok("Mail.Customer.COM."), Ok("mail.customer.com".into()));
        assert_eq!(ok("xn--bcher-kva.example"), Ok("xn--bcher-kva.example".into()));
        assert_eq!(ok("bücher.example"), Err("not ASCII"));
        assert_eq!(ok("192.0.2.1"), Err("an IP address"));
        assert_eq!(ok("2001:db8::1"), Err("an IP address"));
        assert_eq!(ok("1.2.3.4.5"), Err("an IP address"));
        assert_eq!(ok("localhost"), Err("no dot"));
        assert_eq!(ok("*.example.com"), Err("a label holds characters a host name cannot"));
        assert_eq!(ok("a..example"), Err("a label is empty or longer than 63 characters"));
        assert_eq!(ok(&format!("{}.example", "a".repeat(64))), Err("a label is empty or longer than 63 characters"));
        assert_eq!(ok(&format!("{}.example", "a.".repeat(130))), Err("empty or longer than 253 characters"));
        assert_eq!(ok("-bad.example"), Err("a label holds characters a host name cannot"));
        assert_eq!(ok("a_b.example"), Err("a label holds characters a host name cannot"));
        let suffixes = vec!["customers.example".to_string()];
        assert_eq!(check_name("shop.customers.example", &suffixes), Ok("shop.customers.example".into()));
        assert_eq!(check_name("customers.example", &suffixes), Ok("customers.example".into()));
        assert_eq!(check_name("evilcustomers.example", &suffixes), Err("outside allowed_suffixes"));
    }

    struct FakeAsk {
        allow: Mutex<Vec<String>>,
        calls: AtomicU32,
        down: std::sync::atomic::AtomicBool,
    }

    #[async_trait]
    impl Ask for FakeAsk {
        async fn ask(&self, _url: &str, name: &str, _timeout: Duration) -> Result<bool, String> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            if self.down.load(Ordering::SeqCst) {
                return Err("connection refused".into());
            }
            Ok(self.allow.lock().unwrap().iter().any(|n| n == name))
        }
    }

    struct FakeIssue {
        orders: AtomicU32,
        delay: Duration,
        fail: std::sync::atomic::AtomicBool,
        pem: (String, String),
    }

    #[async_trait]
    impl Issue for FakeIssue {
        async fn issue(&self, _name: &str, _c: &[Challenge], _replacing: Option<&Path>) -> Result<(String, String), String> {
            self.orders.fetch_add(1, Ordering::SeqCst);
            tokio::time::sleep(self.delay).await;
            if self.fail.load(Ordering::SeqCst) {
                return Err("validation failed".into());
            }
            Ok(self.pem.clone())
        }
    }

    fn pem() -> (String, String) {
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = rcgen::CertificateParams::new(vec!["x.example".to_string()]).unwrap().self_signed(&key).unwrap();
        (cert.pem(), key.serialize_pem())
    }

    fn settings() -> OnDemandSettings {
        OnDemandSettings {
            ask: "http://backend/ask".into(),
            ask_timeout: Duration::from_secs(3),
            allowed_suffixes: vec![],
            max_certificates: 1000,
            max_concurrent_issuance: 4,
            issue_per_hour: 20,
            refusal_cache: Duration::from_secs(600),
            challenges: vec![Challenge::TlsAlpn01, Challenge::Http01],
        }
    }

    struct Rig {
        od: Arc<OnDemand>,
        ask: Arc<FakeAsk>,
        issue: Arc<FakeIssue>,
        events: Arc<Mutex<Vec<(String, String)>>>,
        dir: PathBuf,
    }

    impl Drop for Rig {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    fn rig(allow: &[&str], delay: Duration, s: OnDemandSettings) -> Rig {
        static N: AtomicU32 = AtomicU32::new(0);
        let dir = std::env::temp_dir().join(format!("koru-ondemand-{}-{}", std::process::id(), N.fetch_add(1, Ordering::SeqCst)));
        let ask = Arc::new(FakeAsk { allow: Mutex::new(allow.iter().map(|s| s.to_string()).collect()), calls: AtomicU32::new(0), down: Default::default() });
        let issue = Arc::new(FakeIssue { orders: AtomicU32::new(0), delay, fail: Default::default(), pem: pem() });
        let events = Arc::new(Mutex::new(Vec::new()));
        let ev = events.clone();
        let notify: Notify = Arc::new(move |what: &str, name: &str, _: &str| ev.lock().unwrap().push((what.to_string(), name.to_string())));
        let od = OnDemand::new(s, &dir, ask.clone(), issue.clone(), notify);
        Rig { od, ask, issue, events, dir }
    }

    #[tokio::test]
    async fn allowed_names_are_issued_once_and_kept() {
        let r = rig(&["shop.customer.example"], Duration::ZERO, settings());
        assert_eq!(r.od.prepare("Shop.Customer.Example", None).await, Ok(()));
        assert!(r.od.cached("shop.customer.example").is_some());
        assert_eq!(r.od.prepare("shop.customer.example", None).await, Ok(()));
        assert_eq!(r.issue.orders.load(Ordering::SeqCst), 1);
        assert_eq!(r.ask.calls.load(Ordering::SeqCst), 1);
        // From disk after a restart, without asking.
        let again = OnDemand::new(settings(), &r.dir, r.ask.clone(), r.issue.clone(), Arc::new(|_: &str, _: &str, _: &str| {}));
        assert_eq!(again.prepare("shop.customer.example", None).await, Ok(()));
        assert_eq!((r.issue.orders.load(Ordering::SeqCst), r.ask.calls.load(Ordering::SeqCst)), (1, 1));
        assert_eq!(r.events.lock().unwrap().as_slice(), [("issued".to_string(), "shop.customer.example".to_string())]);
    }

    #[tokio::test]
    async fn refusals_are_closed_and_cached() {
        let r = rig(&[], Duration::ZERO, settings());
        assert_eq!(r.od.prepare("other.example", None).await, Err(Refusal::NotAllowed));
        assert_eq!(r.od.prepare("other.example", None).await, Err(Refusal::NotAllowed));
        assert_eq!(r.ask.calls.load(Ordering::SeqCst), 1, "the refusal is cached");
        assert_eq!(r.issue.orders.load(Ordering::SeqCst), 0);
        // Ask down: closed, nothing issued, and cached only briefly.
        r.ask.down.store(true, Ordering::SeqCst);
        assert_eq!(r.od.prepare("down.example", None).await, Err(Refusal::NotAllowed));
        assert_eq!(r.issue.orders.load(Ordering::SeqCst), 0);
        // Bad names are never asked about.
        assert_eq!(r.od.prepare("10.0.0.1", None).await, Err(Refusal::BadName("an IP address")));
        assert_eq!(r.ask.calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn concurrent_handshakes_share_one_order() {
        let r = rig(&["new.example"], Duration::from_millis(100), settings());
        let all: Vec<_> = (0..100).map(|_| {
            let od = r.od.clone();
            tokio::spawn(async move { od.prepare("new.example", None).await })
        }).collect();
        for t in all {
            assert_eq!(t.await.unwrap(), Ok(()));
        }
        assert_eq!(r.issue.orders.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn concurrent_handshakes_share_one_ask() {
        let r = rig(&["new.example"], Duration::from_millis(50), settings());
        let client: IpAddr = "198.51.100.8".parse().unwrap();
        let all: Vec<_> = (0..50).map(|_| {
            let od = r.od.clone();
            tokio::spawn(async move { od.prepare("new.example", Some(client)).await })
        }).collect();
        for t in all {
            assert_eq!(t.await.unwrap(), Ok(()));
        }
        assert_eq!(r.ask.calls.load(Ordering::SeqCst), 1, "one ask for fifty handshakes from one client");
        assert!(lock(&r.od.asking).is_empty());
    }

    #[tokio::test]
    async fn random_names_stay_within_the_ask_limits() {
        let r = rig(&[], Duration::ZERO, settings());
        let client: IpAddr = "198.51.100.7".parse().unwrap();
        let mut refused_by_limit = 0;
        for i in 0..1000 {
            if r.od.prepare(&format!("r{i}.example"), Some(client)).await == Err(Refusal::AskLimited) {
                refused_by_limit += 1;
            }
        }
        assert_eq!(r.ask.calls.load(Ordering::SeqCst), ASK_PER_CLIENT_PER_MINUTE, "one client: its own limit");
        assert_eq!(refused_by_limit, 1000 - ASK_PER_CLIENT_PER_MINUTE as usize);
        // Many clients: the overall limit.
        for i in 0..1000u32 {
            let ip = IpAddr::from([10, 0, (i >> 8) as u8, i as u8]);
            let _ = r.od.prepare(&format!("s{i}.example"), Some(ip)).await;
        }
        assert!(r.ask.calls.load(Ordering::SeqCst) <= ASK_PER_MINUTE, "{}", r.ask.calls.load(Ordering::SeqCst));
        assert_eq!(r.issue.orders.load(Ordering::SeqCst), 0);
        assert!(lock(&r.od.answers).len() <= MAX_ANSWERS);
    }

    #[tokio::test]
    async fn failures_back_off_and_limits_hold() {
        let r = rig(&["a.example", "b.example", "c.example"], Duration::ZERO, OnDemandSettings { issue_per_hour: 2, ..settings() });
        r.issue.fail.store(true, Ordering::SeqCst);
        assert!(matches!(r.od.prepare("a.example", None).await, Err(Refusal::Failed(_))));
        assert_eq!(r.od.prepare("a.example", None).await, Err(Refusal::BackingOff));
        assert_eq!(r.issue.orders.load(Ordering::SeqCst), 1);
        r.issue.fail.store(false, Ordering::SeqCst);
        assert_eq!(r.od.prepare("b.example", None).await, Ok(()));
        assert_eq!(r.od.prepare("c.example", None).await, Err(Refusal::IssueLimited), "two orders this hour already");
        let snap = r.od.snapshot();
        assert_eq!((snap.orders_1h, snap.failing_names, snap.most_failures_1h), (2, 1, 1));
        assert!(snap.certificates.iter().any(|c| c.name == "a.example" && c.retry_at.is_some() && c.last_error.is_some()));
    }

    #[tokio::test]
    async fn max_certificates() {
        let r = rig(&["a.example", "b.example"], Duration::ZERO, OnDemandSettings { max_certificates: 1, ..settings() });
        assert_eq!(r.od.prepare("a.example", None).await, Ok(()));
        assert_eq!(r.od.prepare("b.example", None).await, Err(Refusal::Full));
    }

    #[tokio::test]
    async fn the_handshake_waits_only_so_long() {
        let r = rig(&["slow.example"], Duration::from_millis(400), settings());
        assert_eq!(r.od.issue_and_wait("slow.example", &settings(), Duration::from_millis(50)).await, Err(Refusal::Pending));
        // The order went on: the next visit finds the certificate.
        tokio::time::sleep(Duration::from_millis(600)).await;
        assert_eq!(r.od.prepare("slow.example", None).await, Ok(()));
        assert_eq!(r.issue.orders.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn two_instances_share_a_store() {
        // Two korus, one certificate store: a name asked of both at once
        // is ordered once, and the second serves what the first stored.
        let a = rig(&["shop.example"], Duration::from_millis(200), settings());
        let ask = Arc::new(FakeAsk { allow: Mutex::new(vec!["shop.example".to_string()]), calls: AtomicU32::new(0), down: Default::default() });
        let issue = Arc::new(FakeIssue { orders: AtomicU32::new(0), delay: Duration::from_millis(200), fail: Default::default(), pem: pem() });
        let b = OnDemand::new(settings(), &a.dir, ask, issue.clone(), Arc::new(|_: &str, _: &str, _: &str| {}));
        let (ra, rb) = tokio::join!(a.od.prepare("shop.example", None), b.prepare("shop.example", None));
        assert!(ra.is_ok() && rb.is_ok());
        assert_eq!(a.issue.orders.load(Ordering::SeqCst) + issue.orders.load(Ordering::SeqCst), 1, "one order between them");
        assert!(a.od.cached("shop.example").is_some() && b.cached("shop.example").is_some());

        // One renews (here: a new certificate is written); the other's
        // next pass loads it in place of the one it holds.
        let old = b.cached("shop.example").unwrap().cert[0].clone();
        let (chain, key) = pem();
        a.od.store("shop.example", &chain, &key).unwrap();
        b.follow_the_store(&b.stored());
        assert_ne!(b.cached("shop.example").unwrap().cert[0], old);
        // One drops the name; the other forgets it.
        a.od.drop_name("shop.example");
        b.follow_the_store(&b.stored());
        assert!(b.cached("shop.example").is_none());
        assert_eq!(b.count.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn renewal_asks_again() {
        let r = rig(&["keep.example", "gone.example"], Duration::ZERO, settings());
        // Certificates that are already due (valid for a minute).
        let expiring = |name: &str| {
            let key = rcgen::KeyPair::generate().unwrap();
            let mut p = rcgen::CertificateParams::new(vec![name.to_string()]).unwrap();
            p.not_before = time::OffsetDateTime::now_utc() - time::Duration::days(80);
            p.not_after = time::OffsetDateTime::now_utc() + time::Duration::minutes(1);
            let cert = p.self_signed(&key).unwrap();
            r.od.store(name, &cert.pem(), &key.serialize_pem()).unwrap();
        };
        expiring("keep.example");
        expiring("gone.example");
        r.ask.allow.lock().unwrap().retain(|n| n != "gone.example");
        r.od.renew_due().await;
        assert_eq!(r.issue.orders.load(Ordering::SeqCst), 1, "keep.example renewed");
        assert!(r.od.files("keep.example").0.is_file());
        assert!(!r.od.files("gone.example").0.is_file(), "gone.example removed");
        assert!(r.od.cached("gone.example").is_none());
        let events = r.events.lock().unwrap().clone();
        assert!(events.contains(&("renewed".into(), "keep.example".into())) && events.contains(&("dropped".into(), "gone.example".into())), "{events:?}");
    }
}
