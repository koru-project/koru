//! Client certificates (mutual TLS): only clients holding a certificate
//! issued by a given authority may use a site or the admin interface.
//!
//! A TLS listener serves many sites, and the certificate is asked for once
//! per connection, before the request (and so the site) is known. So:
//!
//! - the listener asks every client for a certificate from any authority a
//!   site trusts ([`ListenerVerifier`]), and requires one only when every
//!   site requires one;
//! - after the handshake the chain is kept with the connection
//!   ([`PeerCert`]), and each request is checked against its own site's
//!   authority ([`ClientCa::accepts`]), so a certificate issued for one site
//!   never opens another.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use arc_swap::{ArcSwap, ArcSwapOption};
use async_trait::async_trait;
use pingora::listeners::TlsAccept;
use pingora::protocols::tls::TlsRef;
use rustls::client::danger::HandshakeSignatureValid;
use rustls::pki_types::{CertificateDer, CertificateRevocationListDer, UnixTime, pem::PemObject};
use rustls::server::WebPkiClientVerifier;
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{DigitallySignedStruct, DistinguishedName, RootCertStore, SignatureScheme};

fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    pingora::tls::install_default_crypto_provider();
    rustls::crypto::CryptoProvider::get_default().cloned().unwrap_or_else(|| Arc::new(rustls::crypto::ring::default_provider()))
}

/// An authority whose client certificates a site (or the admin interface)
/// accepts, with its revocation lists.
pub struct ClientCa {
    /// The CA file, which identifies the authority in logs and caches.
    pub file: String,
    roots: Vec<CertificateDer<'static>>,
    crls: Vec<CertificateRevocationListDer<'static>>,
    /// Requires a certificate; checks revocation when CRLs are given.
    strict: Arc<dyn ClientCertVerifier>,
}

impl std::fmt::Debug for ClientCa {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClientCa").field("file", &self.file).field("roots", &self.roots.len()).field("crls", &self.crls.len()).finish()
    }
}

impl ClientCa {
    /// Read the authority's certificates (PEM, one or more) and optional
    /// revocation lists (PEM).
    pub fn load(ca: &str, crls: &[String]) -> Result<Arc<Self>, String> {
        let roots: Vec<CertificateDer<'static>> =
            CertificateDer::pem_file_iter(ca).map_err(|e| format!("cannot read {ca}: {e}"))?.collect::<Result<_, _>>().map_err(|e| format!("{ca}: {e}"))?;
        if roots.is_empty() {
            return Err(format!("{ca} holds no certificate"));
        }
        let mut lists = Vec::new();
        for path in crls {
            let more: Vec<CertificateRevocationListDer<'static>> = CertificateRevocationListDer::pem_file_iter(path)
                .map_err(|e| format!("cannot read {path}: {e}"))?
                .collect::<Result<_, _>>()
                .map_err(|e| format!("{path}: {e}"))?;
            if more.is_empty() {
                return Err(format!("{path} holds no revocation list"));
            }
            lists.extend(more);
        }
        let mut store = RootCertStore::empty();
        for r in &roots {
            store.add(r.clone()).map_err(|e| format!("{ca}: not a usable CA certificate: {e}"))?;
        }
        let strict = WebPkiClientVerifier::builder_with_provider(Arc::new(store), provider())
            .with_crls(lists.clone())
            .build()
            .map_err(|e| format!("{ca}: {e}"))?;
        Ok(Arc::new(Self { file: ca.to_string(), roots, crls: lists, strict }))
    }

    /// Whether this authority issued the client's certificate, and it is
    /// valid now, meant for clients and not revoked.
    pub fn accepts(&self, peer: &PeerCert) -> bool {
        if let Some(seen) = peer.checked.lock().unwrap_or_else(std::sync::PoisonError::into_inner).get(&self.file) {
            return *seen;
        }
        let Some((leaf, rest)) = peer.chain.split_first() else { return false };
        let ok = self.strict.verify_client_cert(leaf, rest, UnixTime::now()).is_ok();
        peer.checked.lock().unwrap_or_else(std::sync::PoisonError::into_inner).insert(self.file.clone(), ok);
        ok
    }

    /// A verifier for a listener that only this authority's clients may use.
    pub fn required(&self) -> Arc<dyn ClientCertVerifier> {
        self.strict.clone()
    }
}

/// What a listener asks of clients: certificates from any of these
/// authorities, required or not.
struct Policy {
    any: Arc<dyn ClientCertVerifier>,
    required: bool,
}

/// The listener's client certificate verifier, replaced on reload.
#[derive(Default)]
pub struct ListenerVerifier {
    policy: ArcSwapOption<Policy>,
    /// rustls borrows the hint list from the verifier, so a list cannot be
    /// swapped out from under it. Each distinct list is kept (they change
    /// only when the set of authorities does, which is rare).
    hints: ArcSwap<&'static [DistinguishedName]>,
}

impl std::fmt::Debug for ListenerVerifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ListenerVerifier").field("active", &self.policy.load().is_some()).finish()
    }
}

impl ListenerVerifier {
    /// Ask for certificates from `cas`; require one when `required`. With
    /// no authorities, no certificate is asked for.
    pub fn set(&self, cas: &[Arc<ClientCa>], required: bool) -> Result<(), String> {
        if cas.is_empty() {
            self.policy.store(None);
            return Ok(());
        }
        let mut store = RootCertStore::empty();
        let mut crls = Vec::new();
        for ca in cas {
            for r in &ca.roots {
                store.add(r.clone()).map_err(|e| format!("{}: {e}", ca.file))?;
            }
            crls.extend(ca.crls.iter().cloned());
        }
        // A first filter only: the site's own authority decides, with its
        // own revocation lists, on every request.
        let mut builder = WebPkiClientVerifier::builder_with_provider(Arc::new(store), provider()).with_crls(crls).allow_unknown_revocation_status();
        if !required {
            builder = builder.allow_unauthenticated();
        }
        let any = builder.build().map_err(|e| e.to_string())?;
        let hints = any.root_hint_subjects();
        let same = |a: &[DistinguishedName], b: &[DistinguishedName]| a.len() == b.len() && a.iter().zip(b).all(|(x, y)| x.as_ref() == y.as_ref());
        if !same(**self.hints.load(), hints) {
            self.hints.store(Arc::new(Vec::leak(hints.to_vec())));
        }
        self.policy.store(Some(Arc::new(Policy { any, required })));
        Ok(())
    }

    fn reject<T>() -> Result<T, rustls::Error> {
        Err(rustls::Error::General("client certificates are not accepted here".into()))
    }
}

impl ClientCertVerifier for ListenerVerifier {
    fn offer_client_auth(&self) -> bool {
        self.policy.load().is_some()
    }

    fn client_auth_mandatory(&self) -> bool {
        self.policy.load().as_ref().is_some_and(|p| p.required)
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        let hints: &'static [DistinguishedName] = **self.hints.load();
        hints
    }

    fn verify_client_cert(&self, end_entity: &CertificateDer<'_>, intermediates: &[CertificateDer<'_>], now: UnixTime) -> Result<ClientCertVerified, rustls::Error> {
        match &*self.policy.load() {
            Some(p) => p.any.verify_client_cert(end_entity, intermediates, now),
            None => Self::reject(),
        }
    }

    fn verify_tls12_signature(&self, message: &[u8], cert: &CertificateDer<'_>, dss: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &provider().signature_verification_algorithms)
    }

    fn verify_tls13_signature(&self, message: &[u8], cert: &CertificateDer<'_>, dss: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &provider().signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        provider().signature_verification_algorithms.supported_schemes()
    }
}

/// The certificate a client presented, kept with its connection.
#[derive(Debug)]
pub struct PeerCert {
    chain: Vec<CertificateDer<'static>>,
    /// The leaf certificate's subject, such as `CN=alice, O=Example`.
    pub subject: String,
    /// SHA-256 of the leaf certificate, hex.
    pub fingerprint: String,
    /// Which authorities accept it, decided once per connection.
    checked: Mutex<HashMap<String, bool>>,
}

impl PeerCert {
    pub fn new(chain: Vec<CertificateDer<'static>>) -> Option<Self> {
        use sha2::Digest;
        let leaf = chain.first()?;
        let subject = x509_parser::parse_x509_certificate(leaf).map(|(_, c)| c.subject().to_string()).unwrap_or_default();
        let fingerprint = sha2::Sha256::digest(leaf).iter().map(|b| format!("{b:02x}")).collect();
        Some(Self { chain, subject, fingerprint, checked: Mutex::default() })
    }
}

/// A subject as a header value: bytes outside printable ASCII (and `%`)
/// become `%XX`, so a name like `CN=Çağrı` survives intact and nothing in a
/// certificate can break the header.
pub fn header_safe(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if (0x20..0x7f).contains(&b) && b != b'%' {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// What the TLS handshake told us about the client, kept with the connection.
#[derive(Debug)]
pub struct TlsClient {
    /// The host name the connection was opened for (SNI).
    pub server_name: Option<String>,
    pub cert: Option<PeerCert>,
    /// The JA4 fingerprint of the client's hello.
    pub ja4: Option<String>,
}

/// Keeps each connection's client certificate and server name for the
/// request handlers.
pub struct KeepPeerCert;

#[async_trait]
impl TlsAccept for KeepPeerCert {
    async fn handshake_complete_callback(&self, tls: &TlsRef) -> Option<Arc<dyn std::any::Any + Send + Sync>> {
        let cert = tls.peer_cert_chain_der().and_then(|c| PeerCert::new(c.to_vec()));
        Some(Arc::new(TlsClient { server_name: tls.server_name().map(str::to_string), cert, ja4: crate::net::ja4::current() }))
    }
}

#[cfg(test)]
pub mod testing {
    //! A throwaway authority and client certificates for tests.
    use rcgen::{CertificateParams, CertifiedIssuer, ExtendedKeyUsagePurpose, IsCa, BasicConstraints, KeyPair, RevokedCertParams, CertificateRevocationListParams, SerialNumber, KeyIdMethod};

    pub struct Authority {
        pub issuer: CertifiedIssuer<'static, KeyPair>,
    }

    pub fn authority(name: &str) -> Authority {
        let mut p = CertificateParams::new(Vec::<String>::new()).unwrap();
        p.distinguished_name.push(rcgen::DnType::CommonName, name);
        p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        p.key_usages = vec![rcgen::KeyUsagePurpose::KeyCertSign, rcgen::KeyUsagePurpose::CrlSign];
        let key = KeyPair::generate().unwrap();
        Authority { issuer: CertifiedIssuer::self_signed(p, key).unwrap() }
    }

    impl Authority {
        pub fn pem(&self) -> String {
            self.issuer.pem()
        }

        /// A client certificate: (DER, serial).
        pub fn client(&self, cn: &str, serial: u64) -> Vec<u8> {
            let mut p = CertificateParams::new(Vec::<String>::new()).unwrap();
            p.distinguished_name.push(rcgen::DnType::CommonName, cn);
            p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
            p.serial_number = Some(SerialNumber::from(serial));
            let key = KeyPair::generate().unwrap();
            p.signed_by(&key, &self.issuer).unwrap().der().to_vec()
        }

        pub fn crl(&self, revoked: &[u64]) -> String {
            let now = time::OffsetDateTime::now_utc();
            let params = CertificateRevocationListParams {
                this_update: now - time::Duration::hours(1),
                next_update: now + time::Duration::days(7),
                crl_number: SerialNumber::from(1u64),
                issuing_distribution_point: None,
                revoked_certs: revoked
                    .iter()
                    .map(|s| RevokedCertParams { serial_number: SerialNumber::from(*s), revocation_time: now - time::Duration::minutes(5), reason_code: None, invalidity_date: None })
                    .collect(),
                key_identifier_method: KeyIdMethod::Sha256,
            };
            params.signed_by(&self.issuer).unwrap().pem().unwrap()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::testing::authority;
    use super::*;

    fn write(dir: &std::path::Path, name: &str, text: &str) -> String {
        let p = dir.join(name);
        std::fs::write(&p, text).unwrap();
        p.display().to_string()
    }

    fn peer(der: Vec<u8>) -> PeerCert {
        PeerCert::new(vec![CertificateDer::from(der)]).unwrap()
    }

    #[test]
    fn site_authority_decides() {
        let dir = std::env::temp_dir().join(format!("koru-mtls-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let staff = authority("staff CA");
        let partners = authority("partner CA");
        let staff_file = write(&dir, "staff.pem", &staff.pem());
        let crl_file = write(&dir, "staff.crl", &staff.crl(&[2]));
        let ca = ClientCa::load(&staff_file, &[crl_file]).unwrap();
        let other = ClientCa::load(&write(&dir, "partners.pem", &partners.pem()), &[]).unwrap();

        let alice = peer(staff.client("alice", 1));
        assert_eq!(alice.subject, "CN=alice");
        assert_eq!(alice.fingerprint.len(), 64);
        assert!(ca.accepts(&alice));
        assert!(ca.accepts(&alice), "cached answer");
        assert!(!other.accepts(&alice), "one authority's certificate does not open another's site");
        assert!(!ca.accepts(&peer(staff.client("bob", 2))), "revoked");
        assert!(!ca.accepts(&peer(partners.client("mallory", 3))));
        assert!(other.accepts(&peer(partners.client("pat", 4))));

        // The listener asks for either authority, and requires one only when told.
        let l = ListenerVerifier::default();
        assert!(!l.offer_client_auth());
        l.set(&[ca.clone(), other.clone()], false).unwrap();
        assert!(l.offer_client_auth() && !l.client_auth_mandatory());
        assert_eq!(l.root_hint_subjects().len(), 2);
        let now = UnixTime::now();
        assert!(l.verify_client_cert(&CertificateDer::from(partners.client("pat", 5)), &[], now).is_ok());
        assert!(l.verify_client_cert(&CertificateDer::from(authority("stranger").client("x", 6)), &[], now).is_err());
        l.set(std::slice::from_ref(&ca), true).unwrap();
        assert!(l.client_auth_mandatory());
        assert_eq!(l.root_hint_subjects().len(), 1);
        l.set(&[], false).unwrap();
        assert!(!l.offer_client_auth());

        assert_eq!(header_safe("CN=Çağ\r\n%x"), "CN=%C3%87a%C4%9F%0D%0A%25x");
        assert!(ClientCa::load(&write(&dir, "empty.pem", ""), &[]).unwrap_err().contains("no certificate"));
        assert!(ClientCa::load("/nonexistent.pem", &[]).unwrap_err().contains("cannot read"));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
