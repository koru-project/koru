//! TLS termination: one certificate per site, chosen by the name the client
//! asks for (SNI), replaceable while running.

use std::collections::HashMap;
use std::fmt;
use std::sync::Arc;

use arc_swap::ArcSwap;
use pingora::tls::sign::CertifiedKey;
use pingora::tls::{ClientHello, CryptoProvider, ResolvesServerCert};

use crate::config::normalize_host;

/// Certificate and key files for one site, as named in the configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsFiles {
    pub hosts: Vec<String>,
    pub cert: String,
    pub key: String,
    /// The files are written by the ACME manager and may not exist yet.
    pub acme: bool,
}

/// Loaded certificates, indexed the way hosts are routed.
#[derive(Default)]
pub struct CertTable {
    exact: HashMap<String, Arc<CertifiedKey>>,
    /// `(".example.com", key)` for `*.example.com`.
    wildcard: Vec<(String, Arc<CertifiedKey>)>,
    /// For `*` sites and for clients that send no name.
    fallback: Option<Arc<CertifiedKey>>,
}

impl fmt::Debug for CertTable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "CertTable({} exact, {} wildcard)", self.exact.len(), self.wildcard.len())
    }
}

/// Load a certificate chain and its private key from PEM files.
pub fn load_certified(cert: &str, key: &str) -> Result<Arc<CertifiedKey>, String> {
    load_one(&TlsFiles { hosts: vec![], cert: cert.to_string(), key: key.to_string(), acme: false })
}

fn load_one(files: &TlsFiles) -> Result<Arc<CertifiedKey>, String> {
    pingora::tls::install_default_crypto_provider();
    let (certs, key) = pingora::tls::load_certs_and_key_files(&files.cert, &files.key)
        .map_err(|e| format!("cannot read {} / {}: {e}", files.cert, files.key))?
        .ok_or_else(|| format!("{} holds no certificate, or {} holds no private key", files.cert, files.key))?;
    let provider = CryptoProvider::get_default().ok_or("no TLS crypto provider is installed")?;
    let signing = provider.key_provider.load_private_key(key).map_err(|e| format!("{}: unusable private key: {e}", files.key))?;
    let certified = CertifiedKey::new(certs, signing);
    certified.keys_match().map_err(|e| format!("{} and {} do not belong together: {e}", files.cert, files.key))?;
    Ok(Arc::new(certified))
}

impl CertTable {
    pub fn load(sites: &[TlsFiles]) -> Result<Self, String> {
        let mut table = Self::default();
        for files in sites {
            // Not issued yet: the site has no certificate until the first
            // order completes.
            if files.acme && !std::path::Path::new(&files.cert).exists() {
                continue;
            }
            let key = load_one(files)?;
            // The first certificate also answers clients that send no name.
            table.fallback.get_or_insert_with(|| key.clone());
            for host in &files.hosts {
                if host == "*" {
                    table.fallback = Some(key.clone());
                } else if let Some(suffix) = host.strip_prefix("*.") {
                    table.wildcard.push((format!(".{}", suffix.to_ascii_lowercase()), key.clone()));
                } else {
                    table.exact.insert(normalize_host(host), key.clone());
                }
            }
        }
        Ok(table)
    }

    pub fn is_empty(&self) -> bool {
        self.fallback.is_none()
    }

    /// The certificate configured for this very name (exact or wildcard),
    /// not the fallback.
    fn find_specific(&self, name: &str) -> Option<Arc<CertifiedKey>> {
        let name = normalize_host(name);
        if let Some(k) = self.exact.get(&name) {
            return Some(k.clone());
        }
        self.wildcard
            .iter()
            .filter(|(suffix, _)| name.len() > suffix.len() && name.ends_with(suffix.as_str()))
            .max_by_key(|(suffix, _)| suffix.len())
            .map(|(_, k)| k.clone())
    }
}

/// Picks the certificate for each handshake from the current table.
pub struct SniResolver {
    table: ArcSwap<CertTable>,
    /// Certificates fetched for names as they are asked for.
    on_demand: std::sync::OnceLock<Arc<crate::certs::ondemand::OnDemand>>,
}

impl fmt::Debug for SniResolver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SniResolver({:?})", self.table.load())
    }
}

impl SniResolver {
    pub fn new(table: CertTable) -> Self {
        Self { table: ArcSwap::from_pointee(table), on_demand: std::sync::OnceLock::new() }
    }

    pub fn set_on_demand(&self, on_demand: Arc<crate::certs::ondemand::OnDemand>) {
        let _ = self.on_demand.set(on_demand);
    }

    /// Whether a configured certificate (not the fallback) covers `name`.
    pub fn covers(&self, name: &str) -> bool {
        self.table.load().find_specific(name).is_some()
    }

    /// Use new certificates for handshakes from now on.
    pub fn replace(&self, table: CertTable) {
        self.table.store(Arc::new(table));
    }
}

impl ResolvesServerCert for SniResolver {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let table = self.table.load();
        let Some(name) = hello.server_name() else { return table.fallback.clone() };
        // Configured certificates first, then on-demand ones (memory only:
        // nothing here may wait), then the fallback.
        table
            .find_specific(name)
            .or_else(|| self.on_demand.get().and_then(|od| od.cached(&normalize_host(name))))
            .or_else(|| table.fallback.clone())
    }
}
