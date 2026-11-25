//! HTTPS for the admin listener: a certificate from files, from ACME (the
//! files the ACME manager keeps renewed), or self-signed by koru.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use arc_swap::ArcSwapOption;
use koru_proxy::config::{AdminSettings, AdminTls};
use pingora::tls::sign::CertifiedKey;
use pingora::tls::{ClientHello, ResolvesServerCert, ServerConfig};

/// A self-signed certificate is replaced when it has less than this left.
const SELF_SIGNED_RENEW: i64 = 30 * 86_400;
const SELF_SIGNED_DAYS: i64 = 397;

/// Client certificates the admin listener requires, re-read when the CA or
/// revocation list files change.
struct ClientAuth {
    verifier: Arc<koru_proxy::access::mtls::ListenerVerifier>,
    ca: String,
    crls: Vec<String>,
    modified: Mutex<Vec<Option<SystemTime>>>,
}

impl ClientAuth {
    fn files(&self) -> Vec<Option<SystemTime>> {
        std::iter::once(&self.ca).chain(&self.crls).map(|f| mtime(f)).collect()
    }

    fn refresh(&self) -> Result<bool, String> {
        let seen = self.files();
        let mut last = self.modified.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if *last == seen {
            return Ok(false);
        }
        let ca = koru_proxy::access::mtls::ClientCa::load(&self.ca, &self.crls)?;
        self.verifier.set(&[ca], true)?;
        *last = seen;
        Ok(true)
    }
}

/// The admin listener's certificate, re-read when its file changes.
pub struct AdminCert {
    client: Option<ClientAuth>,
    cert: String,
    key: String,
    /// ACME files may not exist until the first order completes.
    may_be_missing: bool,
    current: ArcSwapOption<CertifiedKey>,
    modified: Mutex<Option<SystemTime>>,
}

impl std::fmt::Debug for AdminCert {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AdminCert").field("cert", &self.cert).finish_non_exhaustive()
    }
}

impl ResolvesServerCert for AdminCert {
    fn resolve(&self, _hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        if let Some(key) = self.current.load_full() {
            return Some(key);
        }
        // Waiting for the first ACME certificate: look for it now rather
        // than at the next minute.
        let _ = self.refresh();
        self.current.load_full()
    }
}

fn mtime(path: &str) -> Option<SystemTime> {
    std::fs::metadata(path).and_then(|m| m.modified()).ok()
}

impl AdminCert {
    fn new(cert: String, key: String, may_be_missing: bool) -> Result<Self, String> {
        let c = Self { client: None, cert, key, may_be_missing, current: ArcSwapOption::empty(), modified: Mutex::new(None) };
        c.refresh()?;
        Ok(c)
    }

    /// Load the files again if they changed. A file that fails to load keeps
    /// the previous certificate in use.
    pub fn refresh(&self) -> Result<bool, String> {
        let seen = mtime(&self.cert);
        let mut last = self.modified.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if seen.is_none() {
            return if self.may_be_missing { Ok(false) } else { Err(format!("{} does not exist", self.cert)) };
        }
        if seen == *last {
            return Ok(false);
        }
        let key = koru_proxy::certs::tls::load_certified(&self.cert, &self.key)?;
        self.current.store(Some(key));
        *last = seen;
        Ok(true)
    }

    /// Re-read the client certificate authority and revocation lists now
    /// (after a revocation), rather than at the next minute.
    pub fn refresh_client_auth(&self) -> Result<bool, String> {
        self.client.as_ref().map_or(Ok(false), ClientAuth::refresh)
    }

    pub fn is_loaded(&self) -> bool {
        self.current.load().is_some()
    }

    /// Re-read the files every minute, so a renewed certificate is used
    /// without a restart.
    pub async fn watch(self: Arc<Self>) {
        loop {
            tokio::time::sleep(Duration::from_secs(60)).await;
            match self.refresh() {
                Ok(true) => log::info!("admin: certificate {} reloaded", self.cert),
                Ok(false) => {}
                Err(e) => log::error!("admin: keeping the current certificate: {e}"),
            }
            if let Some(client) = &self.client {
                match client.refresh() {
                    Ok(true) => log::info!("admin: client certificate authority {} reloaded", client.ca),
                    Ok(false) => {}
                    Err(e) => log::error!("admin: keeping the current client certificate settings: {e}"),
                }
            }
        }
    }
}

/// The admin listener's TLS settings and the certificate behind them.
pub type Prepared = (Arc<ServerConfig>, Arc<AdminCert>);

/// The rustls configuration for the admin listener, or `None` for plain HTTP.
pub fn prepare(settings: &AdminSettings) -> Result<Option<Prepared>, String> {
    let cert = match &settings.tls {
        None => return Ok(None),
        Some(AdminTls::Files { cert, key }) => AdminCert::new(cert.clone(), key.clone(), false)?,
        Some(AdminTls::Acme { cert, key }) => {
            let c = AdminCert::new(cert.clone(), key.clone(), true)?;
            if !c.is_loaded() {
                log::warn!("admin: no certificate yet for {}; HTTPS to the admin interface works once ACME has issued it", settings.hosts.join(", "));
            }
            c
        }
        Some(AdminTls::SelfSigned) => {
            let (cert, key) = self_signed(settings)?;
            AdminCert::new(cert, key, false)?
        }
    };
    pingora::tls::install_default_crypto_provider();
    let mut cert = cert;
    // With client_ca, the handshake fails without a certificate from that
    // authority: nobody else reaches even the sign-in page.
    let verifier = match &settings.client_ca {
        Some(ca) => {
            let client = ClientAuth { verifier: Arc::default(), ca: ca.clone(), crls: settings.client_crl.clone(), modified: Mutex::new(Vec::new()) };
            client.refresh().map_err(|e| format!("client_ca: {e}"))?;
            let verifier = client.verifier.clone();
            cert.client = Some(client);
            Some(verifier)
        }
        None => None,
    };
    let cert = Arc::new(cert);
    let builder = ServerConfig::builder();
    let builder = match verifier {
        Some(v) => builder.with_client_cert_verifier(v),
        None => builder.with_no_client_auth(),
    };
    let mut config = builder.with_cert_resolver(cert.clone());
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(Some((Arc::new(config), cert)))
}

/// The names a self-signed certificate covers: the configured hosts, the
/// listen address when it is a specific one, and localhost.
fn names(settings: &AdminSettings) -> Vec<String> {
    let mut names = settings.hosts.clone();
    let ip = settings.listen.ip();
    if !ip.is_unspecified() {
        names.push(ip.to_string());
    }
    for n in ["localhost", "127.0.0.1", "::1"] {
        names.push(n.to_string());
    }
    let mut seen = std::collections::HashSet::new();
    names.retain(|n| seen.insert(n.clone()));
    names
}

fn files_next_to(db: &str) -> (PathBuf, PathBuf) {
    let dir = Path::new(db).parent().filter(|d| !d.as_os_str().is_empty()).unwrap_or(Path::new("."));
    (dir.join("admin-tls.crt"), dir.join("admin-tls.key"))
}

/// Create (or renew, or re-create for changed names) the self-signed
/// certificate next to the database. Its SHA-256 fingerprint is logged so
/// the first browser warning can be checked against it.
pub fn self_signed(settings: &AdminSettings) -> Result<(String, String), String> {
    let (cert_path, key_path) = files_next_to(&settings.db);
    let (cert_s, key_s) = (cert_path.display().to_string(), key_path.display().to_string());
    let wanted = names(settings);
    let usable = key_path.exists()
        && koru_proxy::certs::acme::validity(&cert_s).is_some_and(|(left, _)| left > SELF_SIGNED_RENEW)
        && covered_names(&cert_s).is_some_and(|have| wanted.iter().all(|n| have.contains(n)));
    if !usable {
        let mut params = rcgen::CertificateParams::new(wanted.clone()).map_err(|e| format!("self-signed certificate: {e}"))?;
        params.distinguished_name.push(rcgen::DnType::CommonName, "koru admin");
        let now = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).map_err(|e| e.to_string())?.as_secs() as i64;
        let at = |secs: i64| time::OffsetDateTime::from_unix_timestamp(secs).map_err(|e| format!("self-signed certificate: {e}"));
        params.not_before = at(now - 3600)?;
        params.not_after = at(now + SELF_SIGNED_DAYS * 86_400)?;
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).map_err(|e| format!("self-signed certificate: {e}"))?;
        let cert = params.self_signed(&key).map_err(|e| format!("self-signed certificate: {e}"))?;
        write_private(&key_path, key.serialize_pem().as_bytes()).map_err(|e| format!("cannot write {key_s}: {e}"))?;
        write_private(&cert_path, cert.pem().as_bytes()).map_err(|e| format!("cannot write {cert_s}: {e}"))?;
        log::info!("admin: created a self-signed certificate for {}", wanted.join(", "));
    }
    if let Some(fp) = fingerprint(&cert_s) {
        log::info!("admin: certificate SHA-256 fingerprint {fp}");
    }
    Ok((cert_s, key_s))
}

fn pem_der(path: &str) -> Option<Vec<u8>> {
    let pem = std::fs::read(path).ok()?;
    let (_, pem) = x509_parser::pem::parse_x509_pem(&pem).ok()?;
    Some(pem.contents)
}

fn covered_names(path: &str) -> Option<Vec<String>> {
    use x509_parser::prelude::*;
    let der = pem_der(path)?;
    let (_, cert) = X509Certificate::from_der(&der).ok()?;
    let san = cert.subject_alternative_name().ok()??;
    Some(
        san.value
            .general_names
            .iter()
            .filter_map(|n| match n {
                GeneralName::DNSName(d) => Some(d.to_string()),
                GeneralName::IPAddress(b) => match b.len() {
                    4 => Some(std::net::Ipv4Addr::new(b[0], b[1], b[2], b[3]).to_string()),
                    16 => <[u8; 16]>::try_from(*b).ok().map(|a| std::net::Ipv6Addr::from(a).to_string()),
                    _ => None,
                },
                _ => None,
            })
            .collect(),
    )
}

/// SHA-256 of the certificate, as browsers show it.
pub fn fingerprint(path: &str) -> Option<String> {
    use sha2::Digest;
    let der = pem_der(path)?;
    Some(sha2::Sha256::digest(&der).iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(":"))
}

fn write_private(path: &Path, contents: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let tmp = path.with_extension("tmp");
    let mut f = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&tmp)?;
    f.write_all(contents)?;
    f.sync_all()?;
    std::fs::rename(&tmp, path)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn settings(dir: &Path, hosts: &[&str]) -> AdminSettings {
        AdminSettings {
            listen: "0.0.0.0:9443".parse().unwrap(),
            tls: Some(AdminTls::SelfSigned),
            hosts: hosts.iter().map(|h| h.to_string()).collect(),
            client_ca: None,
            client_crl: vec![],
            db: dir.join("admin.db").display().to_string(),
            event_retention_days: 1,
            max_events: 1,
            max_captured: 1,
            oidc: None,
        }
    }

    #[test]
    fn self_signed_is_created_kept_and_renamed() {
        let dir = std::env::temp_dir().join(format!("koru-admin-tls-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let s = settings(&dir, &["admin.internal"]);
        let (cert, key) = self_signed(&s).unwrap();
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&key).unwrap().permissions().mode() & 0o777, 0o600);
        let names = covered_names(&cert).unwrap();
        assert!(names.contains(&"admin.internal".to_string()) && names.contains(&"127.0.0.1".to_string()), "{names:?}");
        let (left, _) = koru_proxy::certs::acme::validity(&cert).unwrap();
        assert!(left > 390 * 86_400);
        // The same names: the certificate is kept.
        let first = fingerprint(&cert).unwrap();
        self_signed(&s).unwrap();
        assert_eq!(fingerprint(&cert).unwrap(), first);
        // A new name: a new certificate.
        self_signed(&settings(&dir, &["admin.internal", "waf.internal"])).unwrap();
        assert_ne!(fingerprint(&cert).unwrap(), first);
        // It loads, and the listener configuration offers HTTP/2.
        let (config, c) = prepare(&s).unwrap().unwrap();
        assert!(c.is_loaded());
        assert_eq!(config.alpn_protocols[0], b"h2");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn missing_files() {
        let mut s = settings(Path::new("/nonexistent"), &[]);
        s.tls = Some(AdminTls::Files { cert: "/nonexistent/c.pem".into(), key: "/nonexistent/k.pem".into() });
        assert!(prepare(&s).unwrap_err().contains("does not exist"));
        // ACME files appear later; until then nothing is served.
        s.tls = Some(AdminTls::Acme { cert: "/nonexistent/c.pem".into(), key: "/nonexistent/k.pem".into() });
        assert!(!prepare(&s).unwrap().unwrap().1.is_loaded());
        s.tls = Some(AdminTls::SelfSigned);
        s.client_ca = Some("/nonexistent/ca.pem".into());
        s.db = std::env::temp_dir().join(format!("koru-admin-ca-{}/admin.db", std::process::id())).display().to_string();
        assert!(prepare(&s).unwrap_err().contains("client_ca"));
        let _ = std::fs::remove_dir_all(Path::new(&s.db).parent().unwrap());
    }
}
