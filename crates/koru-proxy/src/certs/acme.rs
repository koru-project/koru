//! Automatic certificates: obtain and renew them from an ACME certificate
//! authority (Let's Encrypt by default) using the HTTP-01 challenge, or
//! DNS-01 (see `dns01`) when a DNS provider is configured.
//!
//! The authority proves we control a host name by fetching
//! `http://<host>/.well-known/acme-challenge/<token>` and expecting a value
//! only the account holder can compute. The proxy answers those requests
//! from [`Challenges`]; this module puts the values there while an order is
//! in flight.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use arc_swap::ArcSwap;
use async_trait::async_trait;
use instant_acme::{Account, AccountCredentials, AuthorizationStatus, ChallengeType, Identifier, NewAccount, NewOrder, OrderStatus, RetryPolicy};
use pingora::server::ShutdownWatch;
use pingora::services::background::BackgroundService;
use tokio::sync::Notify;

use crate::certs::tls::{CertTable, SniResolver, TlsFiles};

pub const LETS_ENCRYPT: &str = "https://acme-v02.api.letsencrypt.org/directory";
pub const CHALLENGE_PATH: &str = "/.well-known/acme-challenge/";

/// Renew when less than this fraction of a certificate's lifetime is left:
/// 30 days for a 90-day certificate, 2 days for a 6-day one. A fixed number
/// of days would either renew short-lived certificates on every check or
/// leave long-lived ones too late.
const RENEW_WHEN_LEFT: (i64, i64) = (1, 3);
/// How often certificates are checked.
const CHECK_EVERY: Duration = Duration::from_secs(3600);

/// `[server.acme]` in the configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcmeSettings {
    /// Where the account key and the certificates are kept.
    pub dir: PathBuf,
    /// Contact address given to the authority (expiry warnings).
    pub email: Option<String>,
    /// The authority's directory URL.
    pub directory: String,
    /// Extra root certificate (PEM) for reaching a private authority.
    pub root_cert: Option<String>,
    /// Prove control of names through DNS instead of over HTTP.
    pub dns: Option<crate::certs::dns01::DnsSettings>,
    /// Certificates for names not in the configuration (`tls = "on-demand"`).
    pub on_demand: Option<crate::certs::ondemand::OnDemandSettings>,
    /// Who may read the certificate and key files, for other services
    /// that use them: the mode (0600 unless set) and a group.
    pub files: FilePerms,
    /// Run after a certificate is issued or renewed, without a shell.
    pub hook: Vec<String>,
    /// Told (a POST with JSON) after a certificate is issued or renewed.
    pub notify: Option<String>,
    /// Signs what `notify` posts (HMAC-SHA256), so the receiver knows it
    /// is from koru.
    pub notify_secret: Option<String>,
    /// Certificates copied elsewhere for other services, by the stored
    /// certificate's file.
    pub exports: Vec<(String, crate::certs::export::Export)>,
}

/// The mode and group of the certificate and key files koru writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FilePerms {
    pub mode: u32,
    pub group: Option<u32>,
}

impl Default for FilePerms {
    fn default() -> Self {
        Self { mode: 0o600, group: None }
    }
}

impl FilePerms {
    /// From `file_mode` (octal, such as "0640") and `group` (a name from
    /// /etc/group, or a number).
    pub fn parse(mode: Option<&str>, group: Option<&str>) -> Result<Self, String> {
        let mode = match mode {
            None => 0o600,
            Some(m) => {
                let n = u32::from_str_radix(m.trim_start_matches("0o"), 8).map_err(|_| format!("file_mode {m:?} must be octal, such as \"0640\""))?;
                if n & !0o777 != 0 || n & 0o600 != 0o600 || n & 0o111 != 0 {
                    return Err(format!("file_mode {m:?}: the owner must be able to read and write, and nothing is executable (0600, 0640, 0644)"));
                }
                n
            }
        };
        let group = match group {
            None => None,
            Some(g) => Some(match g.parse::<u32>() {
                Ok(id) => id,
                Err(_) => std::fs::read_to_string("/etc/group")
                    .ok()
                    .and_then(|text| text.lines().find_map(|l| {
                        let mut f = l.split(':');
                        (f.next() == Some(g)).then(|| f.nth(1).and_then(|id| id.parse().ok())).flatten()
                    }))
                    .ok_or_else(|| format!("group {g:?} is not in /etc/group; give its number"))?,
            }),
        };
        Ok(Self { mode, group })
    }
}

impl AcmeSettings {
    /// Where the certificate stored in `cert` is copied to, if anywhere.
    pub fn export_for(&self, cert: &str) -> Option<&crate::certs::export::Export> {
        self.exports.iter().find(|(file, _)| file == cert).map(|(_, export)| export)
    }

    /// Where the certificate and key of a site live. `name` is the site's
    /// first host; anything that is not a plain host character is replaced.
    pub fn files_for(&self, name: &str) -> (String, String) {
        let safe: String = name.chars().map(|c| if c.is_ascii_alphanumeric() || matches!(c, '.' | '-') { c.to_ascii_lowercase() } else { '_' }).collect();
        let base = self.dir.join("certs").join(safe);
        (format!("{}.crt", base.display()), format!("{}.key", base.display()))
    }

    fn account_file(&self) -> PathBuf {
        // One account per authority: credentials for one are useless at another.
        let host: String = self.directory.split("://").nth(1).unwrap_or(&self.directory).chars().map(|c| if c.is_ascii_alphanumeric() || matches!(c, '.' | '-') { c } else { '_' }).collect();
        self.dir.join(format!("account-{host}.json"))
    }
}

/// Challenge responses being served right now: token to key authorization.
///
/// Also written to the certificate store while an order runs: when several
/// koru instances share the store behind a load balancer, the authority's
/// check may reach another instance than the one that placed the order,
/// and that one answers from the file.
#[derive(Debug, Default)]
pub struct Challenges {
    live: Mutex<HashMap<String, String>>,
    store: Option<PathBuf>,
}

/// A token as authorities make them (base64url): safe as a file name.
fn token_is_plain(token: &str) -> bool {
    !token.is_empty() && token.len() <= 256 && token.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// A host name that is safe as a file name: letters, digits, dots and
/// hyphens, not starting with a dot.
fn name_is_plain(name: &str) -> bool {
    !name.is_empty() && name.len() <= 253 && !name.starts_with('.') && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
}

impl Challenges {
    /// With the answers also kept in the certificate store.
    pub fn in_store(acme_dir: &Path) -> Self {
        Self { live: Mutex::default(), store: Some(acme_dir.join("challenges").join("http")) }
    }

    fn file(&self, token: &str) -> Option<PathBuf> {
        self.store.as_ref().filter(|_| token_is_plain(token)).map(|dir| dir.join(token))
    }

    /// The response for a request path, if it is a challenge we set up.
    pub fn answer(&self, path: &str) -> Option<String> {
        let token = path.strip_prefix(CHALLENGE_PATH)?;
        if let Some(value) = self.live.lock().unwrap_or_else(std::sync::PoisonError::into_inner).get(token) {
            return Some(value.clone());
        }
        std::fs::read_to_string(self.file(token)?).ok()
    }

    fn insert(&self, token: String, value: String) {
        if let Some(file) = self.file(&token)
            && let Err(e) = write_private(&file, value.as_bytes())
        {
            log::warn!("acme: {}: {e}; other koru instances cannot answer this challenge", file.display());
        }
        self.live.lock().unwrap_or_else(std::sync::PoisonError::into_inner).insert(token, value);
    }

    fn remove(&self, token: &str) {
        self.live.lock().unwrap_or_else(std::sync::PoisonError::into_inner).remove(token);
        if let Some(file) = self.file(token) {
            let _ = std::fs::remove_file(file);
        }
    }
}

/// A lock in the certificate store, held while a certificate is ordered:
/// koru instances that share the store order a name once, not once each.
/// An advisory lock on a file; it ends with the process that holds it.
pub struct StoreLock(#[allow(dead_code)] std::fs::File);

/// Take the lock for `what` (a certificate's name, or `account`), waiting
/// for whoever holds it.
pub async fn lock_store(acme_dir: &Path, what: &str) -> Result<StoreLock, String> {
    let safe: String = what.chars().map(|c| if c.is_ascii_alphanumeric() || matches!(c, '.' | '-') { c.to_ascii_lowercase() } else { '_' }).collect();
    let path = acme_dir.join("locks").join(format!("{safe}.lock"));
    tokio::task::spawn_blocking(move || {
        use std::os::unix::fs::OpenOptionsExt;
        let failed = |e: std::io::Error| format!("{}: {e}", path.display());
        std::fs::create_dir_all(path.parent().unwrap_or(Path::new("."))).map_err(failed)?;
        let file = std::fs::OpenOptions::new().write(true).create(true).truncate(false).mode(0o600).open(&path).map_err(failed)?;
        rustix::fs::flock(&file, rustix::fs::FlockOperation::LockExclusive).map_err(|e| failed(e.into()))?;
        Ok(StoreLock(file))
    })
    .await
    .map_err(|e| e.to_string())?
}

/// When a file was last written; `None` when it is not there.
pub fn written(path: &Path) -> Option<SystemTime> {
    std::fs::metadata(path).and_then(|m| m.modified()).ok()
}

/// `notify`: a POST of JSON about a certificate, to a service that wants
/// to know (a mail server that must reload, a backend that shows
/// "certificate active"). In the background, three attempts; a failure is
/// only logged. With a secret, the body is signed:
/// `X-Koru-Signature: sha256=<HMAC-SHA256 of the body, hex>`, and the body
/// carries `time` (seconds since 1970) so that an old one can be refused.
#[derive(Clone)]
pub struct Notifier {
    url: String,
    secret: Option<String>,
    http: Arc<crate::upstreams::client::Client>,
}

impl Notifier {
    pub fn new(settings: &AcmeSettings, http: Arc<crate::upstreams::client::Client>) -> Option<Self> {
        Some(Self { url: settings.notify.clone()?, secret: settings.notify_secret.clone(), http })
    }

    pub fn signature(secret: &str, body: &[u8]) -> String {
        use hmac::Mac;
        let mut mac = hmac::Hmac::<sha2::Sha256>::new_from_slice(secret.as_bytes()).expect("HMAC takes a key of any length");
        mac.update(body);
        let hex: String = mac.finalize().into_bytes().iter().map(|b| format!("{b:02x}")).collect();
        format!("sha256={hex}")
    }

    pub fn send(&self, mut body: serde_json::Value) {
        if let Some(map) = body.as_object_mut() {
            map.insert("time".into(), SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs()).into());
        }
        let body = body.to_string();
        let mut headers = vec![("Content-Type", "application/json".to_string())];
        if let Some(secret) = &self.secret {
            headers.push(("X-Koru-Signature", Self::signature(secret, body.as_bytes())));
        }
        let (http, url) = (self.http.clone(), self.url.clone());
        tokio::spawn(async move {
            for attempt in 1..=3u64 {
                match http.send("POST", &url, &headers, Some(body.clone().into()), Duration::from_secs(5)).await {
                    Ok(a) if a.status < 300 => return,
                    Ok(a) => log::warn!("acme: notify {url}: status {}", a.status),
                    Err(e) => log::warn!("acme: notify {url}: {e}"),
                }
                tokio::time::sleep(Duration::from_secs(5 * attempt)).await;
            }
        });
    }
}

/// The identifier ACME Renewal Information knows a certificate by.
fn certificate_id(cert: &Path) -> Option<instant_acme::CertificateIdentifier<'static>> {
    let pem = std::fs::read(cert).ok()?;
    let (_, pem) = x509_parser::pem::parse_x509_pem(&pem).ok()?;
    let der = pingora::tls::CertificateDer::from(pem.contents);
    instant_acme::CertificateIdentifier::try_from(&der).ok().map(instant_acme::CertificateIdentifier::into_owned)
}

struct Suggested {
    id: String,
    renew_at: i64,
    window: (i64, i64),
    ask_again: Instant,
}

/// ACME Renewal Information (RFC 9773): the authority says when it would
/// like each certificate renewed, which is how it asks for an early
/// renewal (a revocation ahead, say) or spreads its load. koru picks a
/// moment in the window it suggests and keeps to it. An authority without
/// ARI, or one that cannot be reached, changes nothing: the certificate's
/// age decides, as it also does when the window would be too late.
#[derive(Default)]
pub struct Ari(Mutex<HashMap<PathBuf, Suggested>>);

/// A moment in the window, chosen at random as the RFC asks, so that the
/// clients of an authority do not all come at once.
fn moment_in(window: (i64, i64)) -> i64 {
    let span = (window.1 - window.0).max(0) as u64;
    let mut bytes = [0u8; 8];
    if span == 0 || getrandom::fill(&mut bytes).is_err() {
        return window.0;
    }
    window.0 + (u64::from_le_bytes(bytes) % span) as i64
}

impl Ari {
    /// Whether the authority's window says this certificate should be
    /// renewed now. `None`: it does not say.
    pub async fn due(&self, account: &Account, cert: &Path) -> Option<bool> {
        let id = certificate_id(cert)?;
        let key = id.to_string();
        let now = SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs() as i64;
        let known = |all: &HashMap<PathBuf, Suggested>| all.get(cert).filter(|s| s.id == key).map(|s| (s.renew_at, s.window, s.ask_again));
        let before = known(&self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner));
        if let Some((renew_at, _, ask_again)) = before
            && Instant::now() < ask_again
        {
            return Some(now >= renew_at);
        }
        let (info, again) = match account.renewal_info(&id).await {
            Ok(answer) => answer,
            Err(instant_acme::Error::Unsupported(_)) => return None,
            Err(e) => {
                log::debug!("acme: renewal information for {}: {e}", cert.display());
                // What was known still holds.
                return before.map(|(renew_at, _, _)| now >= renew_at);
            }
        };
        let window = (info.suggested_window.start.unix_timestamp(), info.suggested_window.end.unix_timestamp());
        // The moment once picked stays, unless the window moved.
        let renew_at = match before {
            Some((renew_at, old, _)) if old == window => renew_at,
            _ => {
                let renew_at = moment_in(window);
                log::info!("acme: {}: the authority suggests renewing between {} and {}; koru will at {}", cert.display(), crate::observe::events::rfc3339(UNIX_EPOCH + Duration::from_secs(window.0.max(0) as u64)), crate::observe::events::rfc3339(UNIX_EPOCH + Duration::from_secs(window.1.max(0) as u64)), crate::observe::events::rfc3339(UNIX_EPOCH + Duration::from_secs(renew_at.max(0) as u64)));
                renew_at
            }
        };
        let ask_again = Instant::now() + again.clamp(Duration::from_secs(600), Duration::from_secs(86_400));
        self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner).insert(cert.to_path_buf(), Suggested { id: key, renew_at, window, ask_again });
        Some(now >= renew_at)
    }

    /// For an order that renews `cert`: what to name as replaced, when the
    /// authority has ARI (it then does not count the order against its
    /// limits).
    pub fn replaces(&self, cert: &Path) -> Option<instant_acme::CertificateIdentifier<'static>> {
        let id = certificate_id(cert)?;
        let known = self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner).get(cert).is_some_and(|s| s.id == id.to_string());
        known.then_some(id)
    }
}

/// A new order, named as the replacement of a certificate when the
/// authority has ARI; if it does not take that, an order like any other.
async fn new_order(account: &Account, identifiers: &[Identifier], replaces: Option<instant_acme::CertificateIdentifier<'static>>) -> Result<instant_acme::Order, String> {
    if let Some(id) = replaces {
        match account.new_order(&NewOrder::new(identifiers).replaces(id)).await {
            Ok(order) => return Ok(order),
            Err(e) => log::info!("acme: the authority did not take the order as a replacement ({e}); ordering anew"),
        }
    }
    account.new_order(&NewOrder::new(identifiers)).await.map_err(|e| format!("new order: {e}"))
}

/// Seconds until the first certificate in a PEM file expires, and its whole
/// lifetime in seconds; `None` if the file is missing or unreadable, which
/// means "issue one".
pub fn validity(cert_path: &str) -> Option<(i64, i64)> {
    let pem = std::fs::read(cert_path).ok()?;
    let (_, pem) = x509_parser::pem::parse_x509_pem(&pem).ok()?;
    let cert = pem.parse_x509().ok()?;
    let now = SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs() as i64;
    let (from, to) = (cert.validity().not_before.timestamp(), cert.validity().not_after.timestamp());
    Some((to - now, to - from))
}

/// Whether a certificate with this much left of this lifetime should be replaced.
pub fn due_for_renewal(left: i64, lifetime: i64) -> bool {
    left * RENEW_WHEN_LEFT.1 < lifetime.max(0) * RENEW_WHEN_LEFT.0 || left <= 0
}

/// Write a file so that readers never see half of it, readable by us only.
pub fn write_private(path: &Path, contents: &[u8]) -> std::io::Result<()> {
    write_with(path, contents, FilePerms::default())
}

/// The same, with the mode and group other services need to read it.
pub fn write_with(path: &Path, contents: &[u8], perms: FilePerms) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let tmp = path.with_extension("tmp");
    let mut f = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&tmp)?;
    f.write_all(contents)?;
    f.sync_all()?;
    // The group first, then the mode that lets it read: never readable by
    // a group it was not meant for. (The umask does not apply to chmod.)
    if let Some(gid) = perms.group {
        std::os::unix::fs::chown(&tmp, None, Some(gid))?;
    }
    if perms.mode != 0o600 {
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(perms.mode))?;
    }
    std::fs::rename(&tmp, path)
}

/// Keeps the certificates of `tls = "acme"` sites issued and fresh.
pub struct AcmeManager {
    pub settings: AcmeSettings,
    /// Every site's certificate files, replaced on reload.
    pub sites: Arc<ArcSwap<Vec<TlsFiles>>>,
    pub resolver: Arc<SniResolver>,
    pub challenges: Arc<Challenges>,
    /// Signalled on reload so new sites do not wait for the next check.
    pub wake: Arc<Notify>,
    /// Where DNS-01 records are published; HTTP-01 is used without it.
    pub dns: Option<crate::certs::dns01::Publisher>,
    /// For `notify`.
    pub notifier: Option<Notifier>,
    pub ari: Ari,
    pub account: tokio::sync::Mutex<Option<Account>>,
    /// Where events go: the running configuration's event log.
    pub events: crate::web::proxy::SharedRuntime,
    /// Certificates whose copy for other services could not be written
    /// last time: an event is written when a copy starts failing, not on
    /// every pass while it does.
    pub copy_failing: Mutex<std::collections::HashSet<String>>,
}

impl AcmeManager {
    fn record(&self, what: &str, site: &TlsFiles, reason: String) {
        self.events.load().record(crate::certs::event(what, "acme", &site.hosts, reason));
    }

    async fn account(&self) -> Result<Account, String> {
        let mut cached = self.account.lock().await;
        if let Some(a) = cached.as_ref() {
            return Ok(a.clone());
        }
        let a = account(&self.settings).await?;
        *cached = Some(a.clone());
        Ok(a)
    }
}

/// The ACME account for these settings: restored from its file, or created
/// (and saved) on first use.
pub async fn account(settings: &AcmeSettings) -> Result<Account, String> {
    {
        let builder = || match &settings.root_cert {
            Some(root) => Account::builder_with_root(root),
            None => Account::builder(),
        };
        let file = settings.account_file();
        // Instances that share the store share the account: the first to
        // come creates it, the others wait and read it.
        let _lock = if file.is_file() { None } else { Some(lock_store(&settings.dir, "account").await?) };
        if let Ok(text) = std::fs::read_to_string(&file) {
            let credentials: AccountCredentials = serde_json::from_str(&text).map_err(|e| format!("{}: {e}", file.display()))?;
            return builder().map_err(|e| e.to_string())?.from_credentials(credentials).await.map_err(|e| format!("restoring the ACME account: {e}"));
        }
        let contact: Vec<String> = settings.email.iter().map(|e| format!("mailto:{e}")).collect();
        let contact: Vec<&str> = contact.iter().map(String::as_str).collect();
        let (account, credentials) = builder()
            .map_err(|e| e.to_string())?
            .create(&NewAccount { contact: &contact, terms_of_service_agreed: true, only_return_existing: false }, settings.directory.clone(), None)
            .await
            .map_err(|e| format!("creating the ACME account: {e}"))?;
        let json = serde_json::to_vec_pretty(&credentials).map_err(|e| e.to_string())?;
        write_private(&file, &json).map_err(|e| format!("{}: {e}", file.display()))?;
        log::info!("acme: created an account at {}", settings.directory);
        Ok(account)
    }
}

impl AcmeManager {

    /// Order, validate and store one certificate.
    async fn issue(&self, account: &Account, site: &TlsFiles, replaces: Option<instant_acme::CertificateIdentifier<'static>>) -> Result<(), String> {
        let identifiers: Vec<Identifier> = site.hosts.iter().map(|h| Identifier::Dns(h.to_ascii_lowercase())).collect();
        let mut order = new_order(account, &identifiers, replaces).await?;

        let mut tokens = Vec::new();
        let mut records = Vec::new();
        let outcome = async {
            let mut authorizations = order.authorizations();
            while let Some(result) = authorizations.next().await {
                let mut authz = result.map_err(|e| format!("authorization: {e}"))?;
                match authz.status {
                    AuthorizationStatus::Pending => {}
                    AuthorizationStatus::Valid => continue,
                    other => return Err(format!("authorization is {other:?}")),
                }
                if let Some(dns) = &self.dns {
                    let mut challenge = authz.challenge(ChallengeType::Dns01).ok_or("the authority offered no DNS-01 challenge")?;
                    let Identifier::Dns(host) = challenge.identifier().identifier else {
                        return Err("DNS-01 only proves control of DNS names".to_string());
                    };
                    let name = crate::certs::dns01::record_name(host);
                    let value = challenge.key_authorization().dns_value();
                    records.push(dns.publish(&name, &value).await?);
                    challenge.set_ready().await.map_err(|e| format!("challenge: {e}"))?;
                    continue;
                }
                let mut challenge = authz.challenge(ChallengeType::Http01).ok_or("the authority offered no HTTP-01 challenge")?;
                let token = challenge.token.clone();
                self.challenges.insert(token.clone(), challenge.key_authorization().as_str().to_string());
                tokens.push(token);
                challenge.set_ready().await.map_err(|e| format!("challenge: {e}"))?;
            }
            let retries = RetryPolicy::new().timeout(Duration::from_secs(90));
            match order.poll_ready(&retries).await.map_err(|e| format!("validation: {e}"))? {
                OrderStatus::Ready => {}
                other if self.dns.is_some() => return Err(format!("validation ended with the order {other:?}; the authority did not find the TXT record")),
                other => return Err(format!("validation ended with the order {other:?}; is port 80 of every host reaching this proxy?")),
            }
            let key_pem = order.finalize().await.map_err(|e| format!("finalize: {e}"))?;
            let chain_pem = order.poll_certificate(&retries).await.map_err(|e| format!("certificate download: {e}"))?;
            Ok((chain_pem, key_pem))
        }
        .await;
        for token in &tokens {
            self.challenges.remove(token);
        }
        if let Some(dns) = &self.dns {
            for record in &records {
                if let Err(e) = dns.remove(record).await {
                    log::warn!("acme: the TXT record {} was not removed: {e}", record.name);
                }
            }
        }
        let (chain_pem, key_pem) = outcome?;
        // Key first: a certificate without its key would be picked up as broken.
        write_with(Path::new(&site.key), key_pem.as_bytes(), self.settings.files).map_err(|e| format!("{}: {e}", site.key))?;
        write_with(Path::new(&site.cert), chain_pem.as_bytes(), self.settings.files).map_err(|e| format!("{}: {e}", site.cert))?;
        Ok(())
    }

    /// Bring a certificate's copy for other services in line with the
    /// store. Said in the log when it is written, and when it cannot be;
    /// the next pass tries again.
    fn export(&self, site: &TlsFiles) {
        let Some(export) = self.settings.export_for(&site.cert) else { return };
        let result = export.sync(Path::new(&site.cert), Path::new(&site.key));
        let was_failing = {
            let mut failing = self.copy_failing.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            if result.is_err() { !failing.insert(site.cert.clone()) } else { failing.remove(&site.cert) }
        };
        match result {
            Ok(true) => log::info!("acme: certificate for {} copied to {}", site.hosts.join(", "), export.dir.display()),
            Ok(false) => {}
            Err(e) => {
                log::error!("acme: the certificate for {} was not copied for other services: {e}", site.hosts.join(", "));
                if !was_failing {
                    self.record("failed", site, format!("not copied to {}: {e}", export.dir.display()));
                }
            }
        }
    }

    /// Tell whoever else uses the certificate that it is new: the hook
    /// command and the notify URL. In the background: neither holds up
    /// the next certificate, and a failure of either is only logged.
    fn announce(&self, site: &TlsFiles, event: &'static str) {
        let not_after = validity(&site.cert).map(|(left, _)| SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64) + left);
        if let Some((program, args)) = self.settings.hook.split_first() {
            let mut command = std::process::Command::new(program);
            command
                .args(args)
                .env("KORU_CERT_EVENT", event)
                .env("KORU_CERT_HOSTS", site.hosts.join(","))
                .env("KORU_CERT_FILE", &site.cert)
                .env("KORU_KEY_FILE", &site.key)
                .env("KORU_CERT_EXPORT_DIR", self.settings.export_for(&site.cert).map(|e| e.dir.display().to_string()).unwrap_or_default())
                .stdin(std::process::Stdio::null());
            let shown = self.settings.hook.join(" ");
            let (events, hosts) = (self.events.clone(), site.hosts.clone());
            tokio::task::spawn_blocking(move || {
                let failure = match command.status() {
                    Ok(s) if s.success() => {
                        log::info!("acme: hook `{shown}` ran");
                        return;
                    }
                    Ok(s) => format!("hook `{shown}` ended with {s}"),
                    Err(e) => format!("hook `{shown}` did not start: {e}"),
                };
                log::warn!("acme: {failure}");
                events.load().record(crate::certs::event("failed", "acme", &hosts, failure));
            });
        }
        if let Some(notifier) = &self.notifier {
            notifier.send(serde_json::json!({ "event": event, "hosts": site.hosts, "cert_file": site.cert, "key_file": site.key, "not_after": not_after }));
        }
    }

    /// One pass over all sites. Returns whether any certificate changed.
    async fn check(&self, backoff: &mut HashMap<String, (Instant, u32)>) -> bool {
        let sites = self.sites.load_full();
        // Copies for other services: made when a certificate is there and
        // its copy is not, whoever stored it (this koru, or another one
        // sharing the store).
        for site in sites.iter().filter(|s| s.acme) {
            self.export(site);
        }
        // The authority's renewal window is asked about only once there is
        // an account: none is created just to ask.
        let has_account = self.settings.account_file().is_file();
        let mut due = Vec::new();
        for site in sites.iter().filter(|s| s.acme) {
            if backoff.get(&site.cert).is_some_and(|(next, _)| Instant::now() < *next) {
                continue;
            }
            let by_age = validity(&site.cert).is_none_or(|(left, lifetime)| due_for_renewal(left, lifetime));
            let by_window = !by_age
                && has_account
                && match self.account().await {
                    Ok(account) => self.ari.due(&account, Path::new(&site.cert)).await == Some(true),
                    Err(_) => false,
                };
            if by_age || by_window {
                due.push((site, by_window, written(Path::new(&site.cert))));
            }
        }
        if due.is_empty() {
            return false;
        }
        let account = match self.account().await {
            Ok(a) => a,
            Err(e) => {
                log::error!("acme: {e}");
                return false;
            }
        };
        let mut changed = false;
        for (site, by_window, before) in due {
            let names = site.hosts.join(", ");
            // One order per certificate among the instances that share
            // the store: whoever comes second finds it done.
            let _lock = match lock_store(&self.settings.dir, &site.cert.rsplit('/').next().unwrap_or(&site.cert).replace(".crt", "")).await {
                Ok(lock) => lock,
                Err(e) => {
                    log::error!("acme: {names}: {e}");
                    continue;
                }
            };
            if written(Path::new(&site.cert)) != before {
                log::info!("acme: the certificate for {names} was renewed by another koru");
                changed = true;
                continue;
            }
            match validity(&site.cert) {
                Some((left, lifetime)) if by_window => log::info!("acme: requesting a certificate for {names} (the authority's renewal window has come; the current one has {} of {} days left)", left / 86_400, lifetime / 86_400),
                Some((left, lifetime)) => log::info!("acme: requesting a certificate for {names} (the current one has {} of {} days left)", left / 86_400, lifetime / 86_400),
                None => log::info!("acme: requesting a certificate for {names} (none stored yet)"),
            }
            let renewing = validity(&site.cert).is_some();
            let replaces = if renewing { self.ari.replaces(Path::new(&site.cert)) } else { None };
            match self.issue(&account, site, replaces).await {
                Ok(()) => {
                    backoff.remove(&site.cert);
                    changed = true;
                    log::info!("acme: certificate for {names} stored in {}", site.cert);
                    // Before anyone is told: a hook finds the copy in place.
                    self.export(site);
                    let what = if renewing { "renewed" } else { "issued" };
                    let until = validity(&site.cert).map(|(left, _)| crate::observe::events::rfc3339(SystemTime::now() + Duration::from_secs(left.max(0) as u64)));
                    let mut reason = format!("certificate {what}");
                    if let Some(until) = until {
                        reason.push_str(&format!(", valid until {}", &until[..10]));
                    }
                    let copied = !self.copy_failing.lock().unwrap_or_else(std::sync::PoisonError::into_inner).contains(&site.cert);
                    if let Some(export) = self.settings.export_for(&site.cert).filter(|_| copied) {
                        reason.push_str(&format!(", copied to {}", export.dir.display()));
                    }
                    self.record(what, site, reason);
                    self.announce(site, what);
                }
                Err(e) => {
                    // Authorities rate-limit failed validations; back off
                    // one hour, then two, four, up to a day.
                    let failures = backoff.get(&site.cert).map_or(0, |(_, n)| *n) + 1;
                    let wait = Duration::from_secs(3600 * (1u64 << (failures - 1).min(5)).min(24));
                    backoff.insert(site.cert.clone(), (Instant::now() + wait, failures));
                    log::error!("acme: {names}: {e}; next attempt in {} h", wait.as_secs() / 3600);
                    self.record("failed", site, format!("{e}; next attempt in {} h", wait.as_secs() / 3600));
                }
            }
        }
        changed
    }
}

/// The ALPN protocol of the TLS-ALPN-01 challenge (RFC 8737).
pub const ACME_TLS_ALPN: &[u8] = b"acme-tls/1";

/// TLS-ALPN-01 challenge certificates being served right now, by name.
/// `stream::Router` answers a hello that offers `acme-tls/1` with one of
/// these, on a TLS setup of its own, and closes.
///
/// As with [`Challenges`], the digest is also kept in the certificate
/// store while the order runs, for the other instances that share it.
#[derive(Default)]
pub struct AlpnChallenges {
    live: Mutex<HashMap<String, Arc<pingora::tls::sign::CertifiedKey>>>,
    store: Option<PathBuf>,
}

impl AlpnChallenges {
    pub fn in_store(acme_dir: &Path) -> Self {
        Self { live: Mutex::default(), store: Some(acme_dir.join("challenges").join("alpn")) }
    }

    fn file(&self, name: &str) -> Option<PathBuf> {
        self.store.as_ref().filter(|_| name_is_plain(name)).map(|dir| dir.join(name.to_ascii_lowercase()))
    }

    pub fn get(&self, name: &str) -> Option<Arc<pingora::tls::sign::CertifiedKey>> {
        if let Some(live) = self.live.lock().unwrap_or_else(std::sync::PoisonError::into_inner).get(name) {
            return Some(live.clone());
        }
        // Another instance's order: the digest it left in the store.
        let hex = std::fs::read_to_string(self.file(name)?).ok()?;
        let hex = hex.trim();
        if hex.len() != 64 || !hex.is_ascii() {
            return None;
        }
        let digest: Vec<u8> = (0..32).map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16)).collect::<Result<_, _>>().ok()?;
        Self::certificate(name, &digest).ok()
    }

    fn insert(&self, name: &str, digest: &[u8]) -> Result<(), String> {
        let certified = Self::certificate(name, digest)?;
        if let Some(file) = self.file(name) {
            let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
            if let Err(e) = write_private(&file, hex.as_bytes()) {
                log::warn!("acme: {}: {e}; other koru instances cannot answer this challenge", file.display());
            }
        }
        self.live.lock().unwrap_or_else(std::sync::PoisonError::into_inner).insert(name.to_string(), certified);
        Ok(())
    }

    /// The self-signed certificate for `name` carrying the acmeIdentifier
    /// extension with the key authorization's digest.
    fn certificate(name: &str, digest: &[u8]) -> Result<Arc<pingora::tls::sign::CertifiedKey>, String> {
        use pingora::tls::{CertificateDer, CryptoProvider, PrivateKeyDer};
        let key = rcgen::KeyPair::generate().map_err(|e| e.to_string())?;
        let mut params = rcgen::CertificateParams::new(vec![name.to_string()]).map_err(|e| e.to_string())?;
        params.custom_extensions = vec![rcgen::CustomExtension::new_acme_identifier(digest)];
        let cert = params.self_signed(&key).map_err(|e| e.to_string())?;
        pingora::tls::install_default_crypto_provider();
        let provider = CryptoProvider::get_default().ok_or("no TLS crypto provider is installed")?;
        let signing = provider.key_provider.load_private_key(PrivateKeyDer::Pkcs8(key.serialize_der().into())).map_err(|e| e.to_string())?;
        Ok(Arc::new(pingora::tls::sign::CertifiedKey::new(vec![CertificateDer::from(cert.der().to_vec())], signing)))
    }

    fn remove(&self, name: &str) {
        self.live.lock().unwrap_or_else(std::sync::PoisonError::into_inner).remove(name);
        if let Some(file) = self.file(name) {
            let _ = std::fs::remove_file(file);
        }
    }
}

/// Orders single-name certificates for on-demand TLS: TLS-ALPN-01 or
/// HTTP-01, in the order asked, each where koru listens for it.
pub struct OnDemandIssuer {
    pub settings: AcmeSettings,
    pub http: Arc<Challenges>,
    pub alpn: Arc<AlpnChallenges>,
    /// Whether koru listens for plain HTTP (HTTP-01) and HTTPS (TLS-ALPN-01).
    pub http_listening: bool,
    pub https_listening: bool,
    pub account: tokio::sync::Mutex<Option<Account>>,
    pub ari: Ari,
}

impl OnDemandIssuer {
    async fn account(&self) -> Result<Account, String> {
        let mut cached = self.account.lock().await;
        if let Some(a) = cached.as_ref() {
            return Ok(a.clone());
        }
        let a = account(&self.settings).await?;
        *cached = Some(a.clone());
        Ok(a)
    }

    async fn order(&self, account: &Account, name: &str, kind: crate::certs::ondemand::Challenge, replaces: Option<instant_acme::CertificateIdentifier<'static>>) -> Result<(String, String), String> {
        use crate::certs::ondemand::Challenge;
        let identifiers = [Identifier::Dns(name.to_string())];
        let mut order = new_order(account, &identifiers, replaces).await?;
        let mut token = None;
        let outcome = async {
            let mut authorizations = order.authorizations();
            while let Some(result) = authorizations.next().await {
                let mut authz = result.map_err(|e| format!("authorization: {e}"))?;
                match authz.status {
                    AuthorizationStatus::Pending => {}
                    AuthorizationStatus::Valid => continue,
                    other => return Err(format!("authorization is {other:?}")),
                }
                let wanted = match kind {
                    Challenge::TlsAlpn01 => ChallengeType::TlsAlpn01,
                    Challenge::Http01 => ChallengeType::Http01,
                };
                let mut challenge = authz.challenge(wanted.clone()).ok_or_else(|| format!("the authority offered no {wanted:?} challenge"))?;
                match kind {
                    Challenge::TlsAlpn01 => self.alpn.insert(name, challenge.key_authorization().digest().as_ref())?,
                    Challenge::Http01 => {
                        self.http.insert(challenge.token.clone(), challenge.key_authorization().as_str().to_string());
                        token = Some(challenge.token.clone());
                    }
                }
                challenge.set_ready().await.map_err(|e| format!("challenge: {e}"))?;
            }
            let retries = RetryPolicy::new().timeout(Duration::from_secs(60));
            match order.poll_ready(&retries).await.map_err(|e| format!("validation: {e}"))? {
                OrderStatus::Ready => {}
                other => return Err(format!("validation by {kind:?} ended with the order {other:?}")),
            }
            let key_pem = order.finalize().await.map_err(|e| format!("finalize: {e}"))?;
            let chain_pem = order.poll_certificate(&retries).await.map_err(|e| format!("certificate download: {e}"))?;
            Ok((chain_pem, key_pem))
        }
        .await;
        self.alpn.remove(name);
        if let Some(t) = token {
            self.http.remove(&t);
        }
        outcome
    }
}

#[async_trait]
impl crate::certs::ondemand::Issue for OnDemandIssuer {
    async fn renewal_due(&self, cert: &Path) -> Option<bool> {
        // The certificate was ordered with an account; none is made to ask.
        if !self.settings.account_file().is_file() {
            return None;
        }
        self.ari.due(&self.account().await.ok()?, cert).await
    }

    async fn issue(&self, name: &str, challenges: &[crate::certs::ondemand::Challenge], replacing: Option<&Path>) -> Result<(String, String), String> {
        use crate::certs::ondemand::Challenge;
        let account = self.account().await?;
        let usable: Vec<Challenge> = challenges.iter().copied().filter(|c| match c {
            Challenge::TlsAlpn01 => self.https_listening,
            Challenge::Http01 => self.http_listening,
        }).collect();
        if usable.is_empty() {
            return Err("no challenge koru can answer: TLS-ALPN-01 needs listen_https, HTTP-01 listen_http".into());
        }
        let mut errors = Vec::new();
        for kind in usable {
            match self.order(&account, name, kind, replacing.and_then(|cert| self.ari.replaces(cert))).await {
                Ok(pem) => return Ok(pem),
                Err(e) => errors.push(e),
            }
        }
        Err(errors.join("; then "))
    }
}

#[async_trait]
impl BackgroundService for AcmeManager {
    async fn start(&self, mut shutdown: ShutdownWatch) {
        let mut backoff = HashMap::new();
        // When each certificate file was written: another koru sharing the
        // store may renew one, and this one must then load it.
        let files = |sites: &[TlsFiles]| sites.iter().filter(|s| s.acme).map(|s| written(Path::new(&s.cert))).collect::<Vec<_>>();
        let mut seen = files(&self.sites.load());
        loop {
            let ordered = self.check(&mut backoff).await;
            let now = files(&self.sites.load());
            if ordered || std::mem::replace(&mut seen, now.clone()) != now {
                match CertTable::load(&self.sites.load()) {
                    Ok(table) => self.resolver.replace(table),
                    Err(e) => log::error!("acme: new certificate not loaded: {e}"),
                }
            }
            tokio::select! {
                _ = shutdown.changed() => return,
                () = self.wake.notified() => {}
                () = tokio::time::sleep(CHECK_EVERY) => {}
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_names_are_safe() {
        let s = AcmeSettings { dir: "/var/lib/koru/acme".into(), email: None, directory: LETS_ENCRYPT.into(), root_cert: None, dns: None, on_demand: None, files: FilePerms::default(), hook: vec![], notify: None, notify_secret: None, exports: vec![] };
        assert_eq!(s.files_for("*.home.example.com").0, "/var/lib/koru/acme/certs/_.home.example.com.crt");
        assert_eq!(s.files_for("Example.com"), ("/var/lib/koru/acme/certs/example.com.crt".into(), "/var/lib/koru/acme/certs/example.com.key".into()));
        assert_eq!(s.files_for("../../etc/x").0, "/var/lib/koru/acme/certs/.._.._etc_x.crt");
        assert_eq!(s.account_file(), PathBuf::from("/var/lib/koru/acme/account-acme-v02.api.letsencrypt.org_directory.json"));
    }

    #[test]
    fn file_modes_and_groups() {
        assert_eq!(FilePerms::parse(None, None), Ok(FilePerms { mode: 0o600, group: None }));
        assert_eq!(FilePerms::parse(Some("0640"), Some("1001")), Ok(FilePerms { mode: 0o640, group: Some(1001) }));
        assert_eq!(FilePerms::parse(Some("644"), None).unwrap().mode, 0o644);
        assert!(FilePerms::parse(Some("0400"), None).is_err(), "koru must be able to replace it");
        assert!(FilePerms::parse(Some("0750"), None).is_err(), "nothing executable");
        assert!(FilePerms::parse(Some("rw-r-----"), None).is_err());
        assert_eq!(FilePerms::parse(None, Some("root")).unwrap().group, Some(0));
        assert!(FilePerms::parse(None, Some("no-such-group-koru")).unwrap_err().contains("/etc/group"));
        // Written with the mode asked for, whatever the umask.
        let dir = std::env::temp_dir().join(format!("koru-perms-{}", std::process::id()));
        let file = dir.join("x.key");
        write_with(&file, b"k", FilePerms { mode: 0o640, group: None }).unwrap();
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&file).unwrap().permissions().mode() & 0o777, 0o640);
        write_private(&file, b"k").unwrap();
        assert_eq!(std::fs::metadata(&file).unwrap().permissions().mode() & 0o777, 0o600);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn instances_that_share_a_store() {
        let dir = std::env::temp_dir().join(format!("koru-acme-store-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        // HTTP-01: what one instance sets up, the other answers; nothing is left behind.
        let (a, b) = (Challenges::in_store(&dir), Challenges::in_store(&dir));
        a.insert("tok_-9".into(), "tok_-9.thumb".into());
        assert_eq!(b.answer("/.well-known/acme-challenge/tok_-9").as_deref(), Some("tok_-9.thumb"));
        // A token is never a path.
        std::fs::write(dir.join("secret"), "x").unwrap();
        for bad in ["../secret", "..%2Fsecret", "a/b", "", "tok.9"] {
            assert_eq!(b.answer(&format!("/.well-known/acme-challenge/{bad}")), None, "{bad}");
        }
        a.remove("tok_-9");
        assert_eq!(b.answer("/.well-known/acme-challenge/tok_-9"), None);
        assert_eq!(Challenges::default().answer("/.well-known/acme-challenge/tok_-9"), None);

        // TLS-ALPN-01: the digest travels, each instance makes its own certificate.
        let (a, b) = (AlpnChallenges::in_store(&dir), AlpnChallenges::in_store(&dir));
        a.insert("shop.example", &[7u8; 32]).unwrap();
        assert!(a.get("shop.example").is_some() && b.get("shop.example").is_some());
        assert!(b.get("other.example").is_none() && b.get("../secret").is_none() && b.get(".hidden").is_none());
        a.remove("shop.example");
        assert!(b.get("shop.example").is_none());

        // The lock: the second waits for the first.
        let first = lock_store(&dir, "shop.example").await.unwrap();
        let other = lock_store(&dir, "other.example").await.unwrap();
        let second = tokio::spawn({ let dir = dir.clone(); async move { lock_store(&dir, "shop.example").await.map(|_| Instant::now()) } });
        tokio::time::sleep(Duration::from_millis(150)).await;
        assert!(!second.is_finished(), "the lock is held");
        let released = Instant::now();
        drop(first);
        assert!(second.await.unwrap().unwrap() >= released);
        drop(other);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn notifications_are_signed() {
        // RFC 4231, test case 2.
        assert_eq!(Notifier::signature("Jefe", b"what do ya want for nothing?"), "sha256=5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");
    }

    #[test]
    fn a_moment_in_the_renewal_window() {
        for _ in 0..200 {
            let t = moment_in((1000, 2000));
            assert!((1000..2000).contains(&t));
        }
        assert_eq!(moment_in((500, 500)), 500);
        assert_eq!(moment_in((500, 400)), 500);
        // A self-signed certificate has no authority key identifier: no ARI.
        assert!(certificate_id(Path::new("/nonexistent")).is_none());
    }

    #[test]
    fn challenges_answer_only_what_was_set() {
        let c = Challenges::default();
        c.insert("tok".into(), "tok.thumb".into());
        assert_eq!(c.answer("/.well-known/acme-challenge/tok").as_deref(), Some("tok.thumb"));
        assert_eq!(c.answer("/.well-known/acme-challenge/other"), None);
        assert_eq!(c.answer("/tok"), None);
        c.remove("tok");
        assert_eq!(c.answer("/.well-known/acme-challenge/tok"), None);
    }

    #[test]
    fn missing_certificate_needs_issuing() {
        assert_eq!(validity("/nonexistent/koru-test.crt"), None);
    }

    #[test]
    fn renewal_follows_the_lifetime() {
        let day = 86_400;
        // 90-day certificate: renewed in its last 30 days.
        assert!(!due_for_renewal(31 * day, 90 * day));
        assert!(due_for_renewal(29 * day, 90 * day));
        // 6-day certificate: fresh is fine, the last 2 days are not.
        assert!(!due_for_renewal(6 * day - 60, 6 * day));
        assert!(!due_for_renewal(3 * day, 6 * day));
        assert!(due_for_renewal(2 * day - 1, 6 * day));
        // Expired, or nonsense dates.
        assert!(due_for_renewal(-5, 90 * day));
        assert!(due_for_renewal(0, 0));
    }
}
