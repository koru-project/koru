//! A small certificate authority for client certificates (mutual TLS).
//!
//! An authority is a directory:
//!
//! | file           | what                                                    |
//! |----------------|---------------------------------------------------------|
//! | `ca.crt`       | the authority's certificate: use it as `client_ca`      |
//! | `crl.pem`      | its revocation list: use it as `client_crl`             |
//! | `ca.key`       | its private key, mode 0600                              |
//! | `koru-ca.json` | what it issued and revoked                              |
//!
//! Client certificates are handed out as password-protected PKCS#12
//! (`.p12`) files that browsers and operating systems import. Private keys
//! of clients are never stored. Every change takes an exclusive lock on the
//! directory, so the command line and the admin interface can both use it.

use std::fs::{File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use rcgen::{
    BasicConstraints, CertificateParams, CertificateRevocationListParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyIdMethod,
    KeyPair, KeyUsagePurpose, RevocationReason, RevokedCertParams, SanType, SerialNumber,
};
use serde::{Deserialize, Serialize};

pub type Result<T> = std::result::Result<T, String>;

pub const CA_CERT: &str = "ca.crt";
pub const CA_KEY: &str = "ca.key";
pub const CRL: &str = "crl.pem";
pub const STATE: &str = "koru-ca.json";
const LOCK: &str = ".lock";

/// A revocation list is valid this long, and rewritten when less is left.
pub const CRL_DAYS: i64 = 30;
pub const CRL_RENEW_DAYS: i64 = 10;
pub const MAX_CLIENT_DAYS: u32 = 3 * 365;
pub const MIN_P12_PASSWORD: usize = 8;

fn now() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64)
}

fn at(secs: i64) -> Result<time::OffsetDateTime> {
    time::OffsetDateTime::from_unix_timestamp(secs).map_err(|e| e.to_string())
}

/// One certificate the authority issued.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Record {
    /// Hex, as `openssl x509 -serial` prints it.
    pub serial: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    /// Seconds since the epoch.
    pub issued: i64,
    pub not_after: i64,
    /// SHA-256 of the certificate, hex: what koru logs and forwards.
    pub fingerprint: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked: Option<i64>,
}

impl Record {
    pub fn status(&self, now: i64) -> &'static str {
        if self.revoked.is_some() {
            "revoked"
        } else if self.not_after <= now {
            "expired"
        } else {
            "valid"
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct State {
    version: u32,
    name: String,
    crl_number: u64,
    #[serde(default)]
    crl_next_update: i64,
    certs: Vec<Record>,
}

/// An open authority, holding the directory lock until dropped.
pub struct Ca {
    dir: PathBuf,
    state: State,
    issuer: Issuer<'static, KeyPair>,
    not_after: i64,
    _lock: File,
}

impl std::fmt::Debug for Ca {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Ca").field("dir", &self.dir).field("name", &self.state.name).finish_non_exhaustive()
    }
}

/// What issuing produced: the record, and the `.p12` to hand to the client.
pub struct Issued {
    pub record: Record,
    pub p12: Vec<u8>,
}

impl std::fmt::Debug for Issued {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Issued").field("record", &self.record).field("p12", &format_args!("{} bytes", self.p12.len())).finish()
    }
}

/// The `.p12` encryption. Modern is AES-256 with an HMAC-SHA256 MAC; legacy
/// (3DES, SHA-1 MAC) is for older macOS and Windows, which cannot read it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum P12Format {
    #[default]
    Modern,
    Legacy,
}

fn write_file(path: &Path, data: &[u8], private: bool) -> Result<()> {
    let tmp = path.with_extension("tmp");
    let mut f = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(if private { 0o600 } else { 0o644 })
        .open(&tmp)
        .map_err(|e| format!("cannot write {}: {e}", tmp.display()))?;
    f.write_all(data).and_then(|()| f.sync_all()).map_err(|e| format!("cannot write {}: {e}", tmp.display()))?;
    std::fs::rename(&tmp, path).map_err(|e| format!("cannot write {}: {e}", path.display()))
}

fn lock(dir: &Path) -> Result<File> {
    let f = OpenOptions::new().write(true).create(true).truncate(false).mode(0o600).open(dir.join(LOCK)).map_err(|e| format!("cannot lock {}: {e}", dir.display()))?;
    f.lock().map_err(|e| format!("cannot lock {}: {e}", dir.display()))?;
    Ok(f)
}

/// Whether `dir` holds a koru authority.
pub fn is_authority(dir: &Path) -> bool {
    dir.join(STATE).is_file() && dir.join(CA_CERT).is_file()
}

/// The authority directory a `client_ca` file belongs to, if koru manages it.
pub fn managing(client_ca: &Path) -> Option<PathBuf> {
    let dir = client_ca.parent()?;
    (client_ca.file_name()? == CA_CERT && is_authority(dir)).then(|| dir.to_path_buf())
}

fn random_serial() -> Result<SerialNumber> {
    // 128 bits, positive, never starting with a zero byte.
    let mut b = [0u8; 16];
    getrandom::fill(&mut b).map_err(|e| format!("no randomness: {e}"))?;
    b[0] = (b[0] & 0x7f) | 0x40;
    Ok(SerialNumber::from_slice(&b))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn check_name(name: &str) -> Result<()> {
    let n = name.trim();
    if n.is_empty() || n.chars().count() > 64 || n.chars().any(|c| c.is_control()) {
        return Err("a name is 1 to 64 printable characters".into());
    }
    Ok(())
}

impl Ca {
    /// Create an authority in `dir` (which must not hold one yet), valid for `years`.
    pub fn init(dir: &Path, name: &str, years: u32) -> Result<Self> {
        check_name(name)?;
        if !(1..=30).contains(&years) {
            return Err("an authority is valid for 1 to 30 years".into());
        }
        std::fs::create_dir_all(dir).map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
        let lock = lock(dir)?;
        if dir.join(STATE).exists() || dir.join(CA_KEY).exists() {
            return Err(format!("{} already holds an authority", dir.display()));
        }
        let mut p = CertificateParams::new(Vec::<String>::new()).map_err(|e| e.to_string())?;
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, name.trim());
        dn.push(DnType::OrganizationName, name.trim());
        p.distinguished_name = dn;
        // It signs client certificates and nothing below them.
        p.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        p.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign, KeyUsagePurpose::DigitalSignature];
        p.serial_number = Some(random_serial()?);
        let t = now();
        p.not_before = at(t - 3600)?;
        let not_after = t + i64::from(years) * 365 * 86_400;
        p.not_after = at(not_after)?;
        p.use_authority_key_identifier_extension = false;
        p.key_identifier_method = KeyIdMethod::Sha256;
        let key = KeyPair::generate().map_err(|e| e.to_string())?;
        let cert = p.self_signed(&key).map_err(|e| e.to_string())?;
        write_file(&dir.join(CA_KEY), key.serialize_pem().as_bytes(), true)?;
        write_file(&dir.join(CA_CERT), cert.pem().as_bytes(), false)?;
        let issuer = Issuer::new(p, key);
        let mut ca = Self { dir: dir.to_path_buf(), state: State { version: 1, name: name.trim().to_string(), crl_number: 0, crl_next_update: 0, certs: vec![] }, issuer, not_after, _lock: lock };
        ca.write_crl()?;
        Ok(ca)
    }

    /// Open the authority in `dir`, waiting for other users of it to finish.
    pub fn open(dir: &Path) -> Result<Self> {
        if !is_authority(dir) {
            return Err(format!("{} does not hold a koru authority (create one with `koru ca init`)", dir.display()));
        }
        let lock = lock(dir)?;
        let read = |f: &str| std::fs::read_to_string(dir.join(f)).map_err(|e| format!("cannot read {}: {e}", dir.join(f).display()));
        let state: State = serde_json::from_str(&read(STATE)?).map_err(|e| format!("{}: {e}", dir.join(STATE).display()))?;
        if state.version != 1 {
            return Err(format!("{}: written by a newer koru", dir.join(STATE).display()));
        }
        let key = KeyPair::from_pem(&read(CA_KEY)?).map_err(|e| format!("{}: {e}", dir.join(CA_KEY).display()))?;
        let cert_pem = read(CA_CERT)?;
        let not_after = x509_parser::pem::parse_x509_pem(cert_pem.as_bytes())
            .ok()
            .and_then(|(_, p)| p.parse_x509().ok().map(|c| c.validity().not_after.timestamp()))
            .ok_or_else(|| format!("{}: not a certificate", dir.join(CA_CERT).display()))?;
        let issuer = Issuer::from_ca_cert_pem(&cert_pem, key).map_err(|e| format!("{}: {e}", dir.join(CA_CERT).display()))?;
        Ok(Self { dir: dir.to_path_buf(), state, issuer, not_after, _lock: lock })
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn name(&self) -> &str {
        &self.state.name
    }

    /// When the authority itself expires (seconds since the epoch).
    pub fn not_after(&self) -> i64 {
        self.not_after
    }

    pub fn certs(&self) -> &[Record] {
        &self.state.certs
    }

    pub fn ca_file(&self) -> PathBuf {
        self.dir.join(CA_CERT)
    }

    pub fn crl_file(&self) -> PathBuf {
        self.dir.join(CRL)
    }

    fn save(&self) -> Result<()> {
        let json = serde_json::to_vec_pretty(&self.state).map_err(|e| e.to_string())?;
        write_file(&self.dir.join(STATE), &json, true)
    }

    /// Issue a client certificate for `name`, valid `days`, packed with its
    /// new private key into a `.p12` protected by `password`.
    pub fn issue(&mut self, name: &str, email: Option<&str>, days: u32, password: &str, format: P12Format) -> Result<Issued> {
        check_name(name)?;
        if !(1..=MAX_CLIENT_DAYS).contains(&days) {
            return Err(format!("a client certificate is valid for 1 to {MAX_CLIENT_DAYS} days"));
        }
        if password.chars().count() < MIN_P12_PASSWORD {
            return Err(format!("the .p12 password must be at least {MIN_P12_PASSWORD} characters"));
        }
        let email = email.map(str::trim).filter(|e| !e.is_empty());
        if let Some(e) = email
            && (!e.contains('@') || e.len() > 254 || e.chars().any(|c| c.is_whitespace() || c.is_control()))
        {
            return Err(format!("{e:?} is not an e-mail address"));
        }
        let t = now();
        let not_after = (t + i64::from(days) * 86_400).min(self.not_after);
        if not_after <= t + 3600 {
            return Err("the authority itself expires too soon to issue certificates".into());
        }
        let mut p = CertificateParams::new(Vec::<String>::new()).map_err(|e| e.to_string())?;
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, name.trim());
        dn.push(DnType::OrganizationName, self.state.name.as_str());
        p.distinguished_name = dn;
        if let Some(e) = email {
            p.subject_alt_names = vec![SanType::Rfc822Name(e.try_into().map_err(|_| format!("{e:?} is not an e-mail address"))?)];
        }
        p.is_ca = IsCa::ExplicitNoCa;
        p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        let serial = random_serial()?;
        p.serial_number = Some(serial.clone());
        p.not_before = at(t - 300)?;
        p.not_after = at(not_after)?;
        p.use_authority_key_identifier_extension = true;
        let key = KeyPair::generate().map_err(|e| e.to_string())?;
        let cert = p.signed_by(&key, &self.issuer).map_err(|e| e.to_string())?;
        let der = cert.der().to_vec();
        let fingerprint = {
            use sha2::Digest;
            hex(&sha2::Sha256::digest(&der))
        };
        let ca_der = std::fs::read_to_string(self.ca_file())
            .ok()
            .and_then(|p| x509_parser::pem::parse_x509_pem(p.as_bytes()).ok().map(|(_, p)| p.contents))
            .ok_or("cannot read the authority's certificate")?;
        let p12 = pack(name.trim(), &key.serialize_der(), &der, &ca_der, password, format)?;
        let record = Record { serial: hex(serial.as_ref()), name: name.trim().to_string(), email: email.map(str::to_string), issued: t, not_after, fingerprint, revoked: None };
        self.state.certs.push(record.clone());
        self.save()?;
        Ok(Issued { record, p12 })
    }

    /// Revoke the certificate whose serial is `serial` (or starts with it,
    /// if that is unambiguous and at least 8 digits), and rewrite the CRL.
    pub fn revoke(&mut self, serial: &str) -> Result<Record> {
        let want = serial.trim().trim_start_matches("0x").to_ascii_lowercase().replace(':', "");
        if want.len() < 8 {
            return Err("give at least 8 digits of the serial".into());
        }
        let matches: Vec<usize> = self.state.certs.iter().enumerate().filter(|(_, r)| r.serial.starts_with(&want)).map(|(i, _)| i).collect();
        let i = match matches[..] {
            [i] => i,
            [] => return Err(format!("no certificate with serial {serial}")),
            _ => return Err(format!("serial {serial} is ambiguous; give more digits")),
        };
        if self.state.certs[i].revoked.is_some() {
            return Err(format!("{} is already revoked", self.state.certs[i].serial));
        }
        self.state.certs[i].revoked = Some(now());
        self.write_crl()?;
        Ok(self.state.certs[i].clone())
    }

    /// Rewrite the revocation list (also done after every revocation).
    pub fn write_crl(&mut self) -> Result<()> {
        let t = now();
        self.state.crl_number += 1;
        let revoked = self
            .state
            .certs
            .iter()
            .filter_map(|r| {
                let when = r.revoked?;
                // Expired certificates are refused anyway; keep the list short.
                (r.not_after > t).then_some((r, when))
            })
            .map(|(r, when)| {
                let bytes: Vec<u8> = (0..r.serial.len()).step_by(2).filter_map(|i| u8::from_str_radix(&r.serial[i..i + 2], 16).ok()).collect();
                Ok(RevokedCertParams { serial_number: SerialNumber::from_slice(&bytes), revocation_time: at(when)?, reason_code: Some(RevocationReason::Unspecified), invalidity_date: None })
            })
            .collect::<Result<Vec<_>>>()?;
        let next = t + CRL_DAYS * 86_400;
        let params = CertificateRevocationListParams {
            this_update: at(t - 300)?,
            next_update: at(next)?,
            crl_number: SerialNumber::from(self.state.crl_number),
            issuing_distribution_point: None,
            revoked_certs: revoked,
            key_identifier_method: KeyIdMethod::Sha256,
        };
        let crl = params.signed_by(&self.issuer).map_err(|e| e.to_string())?;
        write_file(&self.crl_file(), crl.pem().map_err(|e| e.to_string())?.as_bytes(), false)?;
        self.state.crl_next_update = next;
        self.save()
    }

    /// Rewrite the revocation list if it expires within `CRL_RENEW_DAYS`.
    /// Returns whether it did.
    pub fn refresh_crl(&mut self) -> Result<bool> {
        if self.state.crl_next_update - now() > CRL_RENEW_DAYS * 86_400 {
            return Ok(false);
        }
        self.write_crl().map(|()| true)
    }
}

fn pack(alias: &str, key_der: &[u8], cert_der: &[u8], ca_der: &[u8], password: &str, format: P12Format) -> Result<Vec<u8>> {
    use p12_keystore::{Certificate, EncryptionAlgorithm, KeyStore, KeyStoreEntry, MacAlgorithm, PrivateKey, PrivateKeyChain};
    let key = PrivateKey::from_der(key_der).map_err(|e| e.to_string())?;
    let certs = [Certificate::from_der(cert_der).map_err(|e| e.to_string())?, Certificate::from_der(ca_der).map_err(|e| e.to_string())?];
    let mut local_id = [0u8; 20];
    getrandom::fill(&mut local_id).map_err(|e| format!("no randomness: {e}"))?;
    let mut store = KeyStore::new();
    store.add_entry(alias, KeyStoreEntry::PrivateKeyChain(PrivateKeyChain::new(local_id.to_vec(), key, certs)));
    let writer = store.writer(password);
    let writer = match format {
        P12Format::Modern => writer.encryption_algorithm(EncryptionAlgorithm::PbeWithHmacSha256AndAes256).mac_algorithm(MacAlgorithm::HmacSha256),
        P12Format::Legacy => writer.encryption_algorithm(EncryptionAlgorithm::PbeWithShaAnd3KeyTripleDesCbc).mac_algorithm(MacAlgorithm::HmacSha1),
    };
    // Legacy readers expect OpenSSL's traditional 2048 rounds.
    let rounds = if format == P12Format::Legacy { 2048 } else { 50_000 };
    writer.encryption_iterations(rounds).mac_iterations(rounds).write().map_err(|e| e.to_string())
}

/// A random password for a `.p12`: 20 letters and digits, without the ones
/// easily confused when read aloud or typed (0/O, 1/l/I).
pub fn generate_password() -> Result<String> {
    const ALPHABET: &[u8] = b"abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    let mut out = String::new();
    while out.len() < 20 {
        let mut b = [0u8; 32];
        getrandom::fill(&mut b).map_err(|e| format!("no randomness: {e}"))?;
        // Rejection sampling keeps every character equally likely.
        for x in b {
            if (x as usize) < ALPHABET.len() * (256 / ALPHABET.len()) && out.len() < 20 {
                out.push(ALPHABET[x as usize % ALPHABET.len()] as char);
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use x509_parser::prelude::FromDer;

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("koru-ca-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    #[test]
    fn issue_list_revoke() {
        let dir = tmp("cycle");
        {
            let ca = Ca::init(&dir, "Example staff", 10).unwrap();
            assert_eq!(ca.name(), "Example staff");
        }
        assert!(Ca::init(&dir, "again", 10).unwrap_err().contains("already holds"));
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(dir.join(CA_KEY)).unwrap().permissions().mode() & 0o777, 0o600);
        assert!(is_authority(&dir) && managing(&dir.join(CA_CERT)) == Some(dir.clone()));
        assert!(managing(&dir.join("other.pem")).is_none());

        let mut ca = Ca::open(&dir).unwrap();
        assert!(ca.issue("alice", None, 365, "short", P12Format::Modern).unwrap_err().contains("password"));
        assert!(ca.issue("", None, 365, "long enough", P12Format::Modern).is_err());
        assert!(ca.issue("x", Some("not-mail"), 365, "long enough", P12Format::Modern).is_err());
        let alice = ca.issue("alice", Some("alice@example.com"), 365, "long enough", P12Format::Modern).unwrap();
        let bob = ca.issue("bob", None, 30, "long enough", P12Format::Legacy).unwrap();
        assert_eq!(alice.record.serial.len(), 32);
        assert_eq!(alice.record.status(now()), "valid");

        // The .p12 opens with its password and holds the key, the
        // certificate and the authority.
        let store = p12_keystore::KeyStore::from_pkcs12(&alice.p12, "long enough", p12_keystore::Pkcs12ImportPolicy::Relaxed).unwrap();
        let (_, chain) = store.private_key_chain().unwrap();
        assert_eq!(chain.certs().len(), 2);
        assert!(chain.certs()[0].subject().contains("alice"));
        assert!(p12_keystore::KeyStore::from_pkcs12(&alice.p12, "wrong password", p12_keystore::Pkcs12ImportPolicy::Relaxed).is_err());
        assert!(p12_keystore::KeyStore::from_pkcs12(&bob.p12, "long enough", p12_keystore::Pkcs12ImportPolicy::Relaxed).is_ok());

        // Its certificate: a client certificate from this authority.
        let (_, cert) = x509_parser::parse_x509_certificate(chain.certs()[0].as_der()).unwrap();
        assert!(cert.extended_key_usage().unwrap().unwrap().value.client_auth);
        assert!(!cert.is_ca());
        assert_eq!(cert.issuer().to_string(), "CN=Example staff, O=Example staff");
        drop(ca);

        let mut ca = Ca::open(&dir).unwrap();
        assert_eq!(ca.certs().len(), 2);
        assert!(ca.revoke("12").unwrap_err().contains("8 digits"));
        let r = ca.revoke(&bob.record.serial[..12]).unwrap();
        assert_eq!(r.name, "bob");
        assert!(ca.revoke(&bob.record.serial).unwrap_err().contains("already"));
        let crl = std::fs::read(dir.join(CRL)).unwrap();
        let (_, pem) = x509_parser::pem::parse_x509_pem(&crl).unwrap();
        let (_, list) = x509_parser::revocation_list::CertificateRevocationList::from_der(&pem.contents).unwrap();
        let serials: Vec<String> = list.iter_revoked_certificates().map(|c| hex(c.raw_serial())).collect();
        assert_eq!(serials, std::slice::from_ref(&bob.record.serial));
        assert!(!ca.refresh_crl().unwrap(), "fresh lists are left alone");
        drop(ca);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn locking_serialises_users() {
        let dir = tmp("lock");
        drop(Ca::init(&dir, "Locked", 1).unwrap());
        let ca = Ca::open(&dir).unwrap();
        let d = dir.clone();
        let t = std::thread::spawn(move || {
            let start = std::time::Instant::now();
            drop(Ca::open(&d).unwrap());
            start.elapsed()
        });
        std::thread::sleep(std::time::Duration::from_millis(200));
        drop(ca);
        assert!(t.join().unwrap() >= std::time::Duration::from_millis(150), "the second user waited");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn passwords() {
        let a = generate_password().unwrap();
        assert_eq!(a.len(), 20);
        assert_ne!(a, generate_password().unwrap());
        assert!(!a.contains(['0', 'O', '1', 'l', 'I']));
    }
}
