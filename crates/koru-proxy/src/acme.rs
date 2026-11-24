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

use crate::tls::{CertTable, SniResolver, TlsFiles};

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
    pub dns: Option<crate::dns01::DnsSettings>,
    /// Certificates for names not in the configuration (`tls = "on-demand"`).
    pub on_demand: Option<crate::ondemand::OnDemandSettings>,
    /// Who may read the certificate and key files, for other services
    /// that use them: the mode (0600 unless set) and a group.
    pub files: FilePerms,
    /// Run after a certificate is issued or renewed, without a shell.
    pub hook: Vec<String>,
    /// Told (a POST with JSON) after a certificate is issued or renewed.
    pub notify: Option<String>,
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
#[derive(Debug, Default)]
pub struct Challenges(Mutex<HashMap<String, String>>);

impl Challenges {
    /// The response for a request path, if it is a challenge we set up.
    pub fn answer(&self, path: &str) -> Option<String> {
        let token = path.strip_prefix(CHALLENGE_PATH)?;
        self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner).get(token).cloned()
    }

    fn insert(&self, token: String, value: String) {
        self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner).insert(token, value);
    }

    fn remove(&self, token: &str) {
        self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner).remove(token);
    }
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
    pub dns: Option<crate::dns01::Cloudflare>,
    /// For `notify`.
    pub http: Arc<crate::client::Client>,
}

impl AcmeManager {
    async fn account(&self) -> Result<Account, String> {
        account(&self.settings).await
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
    async fn issue(&self, account: &Account, site: &TlsFiles) -> Result<(), String> {
        let identifiers: Vec<Identifier> = site.hosts.iter().map(|h| Identifier::Dns(h.to_ascii_lowercase())).collect();
        let mut order = account.new_order(&NewOrder::new(&identifiers)).await.map_err(|e| format!("new order: {e}"))?;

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
                    let name = crate::dns01::record_name(host);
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
                .stdin(std::process::Stdio::null());
            let shown = self.settings.hook.join(" ");
            tokio::task::spawn_blocking(move || match command.status() {
                Ok(s) if s.success() => log::info!("acme: hook `{shown}` ran"),
                Ok(s) => log::warn!("acme: hook `{shown}` ended with {s}"),
                Err(e) => log::warn!("acme: hook `{shown}` did not start: {e}"),
            });
        }
        if let Some(url) = self.settings.notify.clone() {
            let body = serde_json::json!({ "event": event, "hosts": site.hosts, "cert_file": site.cert, "key_file": site.key, "not_after": not_after });
            let http = self.http.clone();
            tokio::spawn(async move {
                for attempt in 1..=3u64 {
                    match http.send("POST", &url, &[("Content-Type", "application/json".to_string())], Some(body.to_string().into()), Duration::from_secs(5)).await {
                        Ok(a) if a.status < 300 => return,
                        Ok(a) => log::warn!("acme: notify {url}: status {}", a.status),
                        Err(e) => log::warn!("acme: notify {url}: {e}"),
                    }
                    tokio::time::sleep(Duration::from_secs(5 * attempt)).await;
                }
            });
        }
    }

    /// One pass over all sites. Returns whether any certificate changed.
    async fn check(&self, backoff: &mut HashMap<String, (Instant, u32)>) -> bool {
        let sites = self.sites.load_full();
        let due: Vec<&TlsFiles> = sites
            .iter()
            .filter(|s| s.acme)
            .filter(|s| validity(&s.cert).is_none_or(|(left, lifetime)| due_for_renewal(left, lifetime)))
            .filter(|s| backoff.get(&s.cert).is_none_or(|(next, _)| Instant::now() >= *next))
            .collect();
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
        for site in due {
            let names = site.hosts.join(", ");
            match validity(&site.cert) {
                Some((left, lifetime)) => log::info!("acme: requesting a certificate for {names} (the current one has {} of {} days left)", left / 86_400, lifetime / 86_400),
                None => log::info!("acme: requesting a certificate for {names} (none stored yet)"),
            }
            let renewing = validity(&site.cert).is_some();
            match self.issue(&account, site).await {
                Ok(()) => {
                    backoff.remove(&site.cert);
                    changed = true;
                    log::info!("acme: certificate for {names} stored in {}", site.cert);
                    self.announce(site, if renewing { "renewed" } else { "issued" });
                }
                Err(e) => {
                    // Authorities rate-limit failed validations; back off
                    // one hour, then two, four, up to a day.
                    let failures = backoff.get(&site.cert).map_or(0, |(_, n)| *n) + 1;
                    let wait = Duration::from_secs(3600 * (1u64 << (failures - 1).min(5)).min(24));
                    backoff.insert(site.cert.clone(), (Instant::now() + wait, failures));
                    log::error!("acme: {names}: {e}; next attempt in {} h", wait.as_secs() / 3600);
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
#[derive(Default)]
pub struct AlpnChallenges(Mutex<HashMap<String, Arc<pingora::tls::sign::CertifiedKey>>>);

impl AlpnChallenges {
    pub fn get(&self, name: &str) -> Option<Arc<pingora::tls::sign::CertifiedKey>> {
        self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner).get(name).cloned()
    }

    /// The self-signed certificate for `name` carrying the acmeIdentifier
    /// extension with the key authorization's digest.
    fn insert(&self, name: &str, digest: &[u8]) -> Result<(), String> {
        use pingora::tls::{CertificateDer, CryptoProvider, PrivateKeyDer};
        let key = rcgen::KeyPair::generate().map_err(|e| e.to_string())?;
        let mut params = rcgen::CertificateParams::new(vec![name.to_string()]).map_err(|e| e.to_string())?;
        params.custom_extensions = vec![rcgen::CustomExtension::new_acme_identifier(digest)];
        let cert = params.self_signed(&key).map_err(|e| e.to_string())?;
        pingora::tls::install_default_crypto_provider();
        let provider = CryptoProvider::get_default().ok_or("no TLS crypto provider is installed")?;
        let signing = provider.key_provider.load_private_key(PrivateKeyDer::Pkcs8(key.serialize_der().into())).map_err(|e| e.to_string())?;
        let certified = pingora::tls::sign::CertifiedKey::new(vec![CertificateDer::from(cert.der().to_vec())], signing);
        self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner).insert(name.to_string(), Arc::new(certified));
        Ok(())
    }

    fn remove(&self, name: &str) {
        self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner).remove(name);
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
}

impl OnDemandIssuer {
    async fn order(&self, account: &Account, name: &str, kind: crate::ondemand::Challenge) -> Result<(String, String), String> {
        use crate::ondemand::Challenge;
        let identifiers = [Identifier::Dns(name.to_string())];
        let mut order = account.new_order(&NewOrder::new(&identifiers)).await.map_err(|e| format!("new order: {e}"))?;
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
impl crate::ondemand::Issue for OnDemandIssuer {
    async fn issue(&self, name: &str, challenges: &[crate::ondemand::Challenge]) -> Result<(String, String), String> {
        use crate::ondemand::Challenge;
        let account = {
            let mut cached = self.account.lock().await;
            match cached.as_ref() {
                Some(a) => a.clone(),
                None => {
                    let a = account(&self.settings).await?;
                    *cached = Some(a.clone());
                    a
                }
            }
        };
        let usable: Vec<Challenge> = challenges.iter().copied().filter(|c| match c {
            Challenge::TlsAlpn01 => self.https_listening,
            Challenge::Http01 => self.http_listening,
        }).collect();
        if usable.is_empty() {
            return Err("no challenge koru can answer: TLS-ALPN-01 needs listen_https, HTTP-01 listen_http".into());
        }
        let mut errors = Vec::new();
        for kind in usable {
            match self.order(&account, name, kind).await {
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
        loop {
            if self.check(&mut backoff).await {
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
        let s = AcmeSettings { dir: "/var/lib/koru/acme".into(), email: None, directory: LETS_ENCRYPT.into(), root_cert: None, dns: None, on_demand: None, files: FilePerms::default(), hook: vec![], notify: None };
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
