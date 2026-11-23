//! HTTP basic authentication for a site or a route.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::Argon2;
use base64::Engine as _;
use serde::Deserialize;
use sha2::{Digest, Sha256};

/// How long a password that was checked is remembered. Checking takes tens
/// of milliseconds by design, and a browser sends the password with every
/// request.
const REMEMBER: Duration = Duration::from_secs(300);
const REMEMBERED_MAX: usize = 4096;

/// `[site.basic_auth]` as written in the file.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawBasicAuth {
    #[serde(default = "default_realm")]
    realm: String,
    /// User name to password hash (from `koru hash-password`).
    users: BTreeMap<String, String>,
}

fn default_realm() -> String {
    "Restricted".to_string()
}

/// Only people with a user name and password get through.
#[derive(Debug)]
pub struct BasicAuth {
    /// The `WWW-Authenticate` value.
    pub challenge: String,
    users: HashMap<String, String>,
    /// Digests of the credentials that passed, and until when that counts.
    remembered: Mutex<HashMap<[u8; 32], Instant>>,
}

/// Hash a password for the `users` table (Argon2id, random salt).
pub fn hash_password(password: &str) -> Result<String, String> {
    let mut salt = [0u8; 16];
    getrandom::fill(&mut salt).map_err(|e| e.to_string())?;
    let salt = SaltString::encode_b64(&salt).map_err(|e| e.to_string())?;
    Argon2::default().hash_password(password.as_bytes(), &salt).map(|h| h.to_string()).map_err(|e| e.to_string())
}

fn verify(hash: &str, password: &[u8]) -> bool {
    PasswordHash::new(hash).is_ok_and(|parsed| Argon2::default().verify_password(password, &parsed).is_ok())
}

/// A hash nobody's password matches, checked for unknown users so that
/// they take as long to refuse as known ones.
fn nobody() -> &'static str {
    static HASH: OnceLock<String> = OnceLock::new();
    HASH.get_or_init(|| hash_password("koru: no such user").unwrap_or_default())
}

/// The user name and password in an `Authorization: Basic …` value.
fn credentials(header: &str) -> Option<(String, Vec<u8>)> {
    let (scheme, encoded) = header.trim().split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("basic") {
        return None;
    }
    let decoded = base64::engine::general_purpose::STANDARD.decode(encoded.trim()).ok()?;
    let colon = decoded.iter().position(|&b| b == b':')?;
    Some((String::from_utf8(decoded[..colon].to_vec()).ok()?, decoded[colon + 1..].to_vec()))
}

/// What became of a request's credentials.
#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    /// The user that signed in.
    Allowed(String),
    /// None were sent: the browser has yet to ask for them.
    Missing,
    /// Wrong user name or password; the name that was tried.
    Refused(String),
}

impl BasicAuth {
    pub fn parse(raw: RawBasicAuth) -> Result<Self, String> {
        if raw.users.is_empty() {
            return Err("users must not be empty".into());
        }
        if raw.realm.is_empty() || raw.realm.bytes().any(|b| b == b'"' || b == b'\\' || !(b' '..0x7f).contains(&b)) {
            return Err(format!("realm {:?} must be plain text without quotes", raw.realm));
        }
        for (name, hash) in &raw.users {
            if name.is_empty() || name.contains(':') || name.chars().any(char::is_control) {
                return Err(format!("user name {name:?} must not be empty or contain `:`"));
            }
            let parsed = PasswordHash::new(hash).map_err(|_| format!("user {name}: the password must be a hash made by `koru hash-password`, not the password itself"))?;
            if !parsed.algorithm.as_str().starts_with("argon2") {
                return Err(format!("user {name}: {} hashes are not supported; make one with `koru hash-password`", parsed.algorithm));
            }
        }
        Ok(Self { challenge: format!("Basic realm=\"{}\", charset=\"UTF-8\"", raw.realm), users: raw.users.into_iter().collect(), remembered: Mutex::default() })
    }

    /// Check an `Authorization` header value.
    pub async fn check(self: &Arc<Self>, header: Option<&str>) -> Outcome {
        let Some((user, password)) = header.and_then(credentials) else { return Outcome::Missing };
        let hash = self.users.get(&user).cloned();
        let key: [u8; 32] = Sha256::new().chain_update(user.as_bytes()).chain_update([0]).chain_update(&password).chain_update([0]).chain_update(hash.as_deref().unwrap_or_default()).finalize().into();
        let now = Instant::now();
        if self.remembered.lock().unwrap_or_else(std::sync::PoisonError::into_inner).get(&key).is_some_and(|until| *until > now) {
            return Outcome::Allowed(user);
        }
        // Argon2 is slow on purpose; keep it off the threads that serve requests.
        let known = hash.is_some();
        let hash = hash.unwrap_or_else(|| nobody().to_string());
        let passed = tokio::task::spawn_blocking(move || verify(&hash, &password)).await.unwrap_or(false);
        if !(passed && known) {
            return Outcome::Refused(user);
        }
        let mut remembered = self.remembered.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if remembered.len() >= REMEMBERED_MAX {
            remembered.retain(|_, until| *until > now);
            if remembered.len() >= REMEMBERED_MAX {
                remembered.clear();
            }
        }
        remembered.insert(key, now + REMEMBER);
        Outcome::Allowed(user)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn basic(user: &str, password: &str) -> String {
        format!("Basic {}", base64::engine::general_purpose::STANDARD.encode(format!("{user}:{password}")))
    }

    fn auth(users: &[(&str, &str)]) -> Arc<BasicAuth> {
        let users = users.iter().map(|(u, p)| (u.to_string(), hash_password(p).unwrap())).collect();
        Arc::new(BasicAuth::parse(RawBasicAuth { realm: "Staff".into(), users }).unwrap())
    }

    #[tokio::test]
    async fn checks_passwords() {
        let a = auth(&[("alice", "correct horse"), ("bob", "pa:ss")]);
        assert_eq!(a.challenge, "Basic realm=\"Staff\", charset=\"UTF-8\"");
        assert_eq!(a.check(None).await, Outcome::Missing);
        assert_eq!(a.check(Some("Bearer abc")).await, Outcome::Missing);
        assert_eq!(a.check(Some("Basic !!!")).await, Outcome::Missing);
        assert_eq!(a.check(Some(&basic("alice", "correct horse"))).await, Outcome::Allowed("alice".into()));
        assert_eq!(a.check(Some(&basic("alice", "wrong"))).await, Outcome::Refused("alice".into()));
        assert_eq!(a.check(Some(&basic("mallory", "correct horse"))).await, Outcome::Refused("mallory".into()));
        assert_eq!(a.check(Some(&basic("bob", "pa:ss"))).await, Outcome::Allowed("bob".into()), "a password may contain a colon");
        assert_eq!(a.check(Some(&basic("alice", "pa:ss"))).await, Outcome::Refused("alice".into()));
        let lower = basic("alice", "correct horse").replacen("Basic", "basic", 1);
        assert_eq!(a.check(Some(&lower)).await, Outcome::Allowed("alice".into()));
    }

    #[tokio::test]
    async fn remembers_what_passed() {
        let a = auth(&[("alice", "correct horse")]);
        let header = basic("alice", "correct horse");
        assert_eq!(a.check(Some(&header)).await, Outcome::Allowed("alice".into()));
        assert_eq!(a.remembered.lock().unwrap().len(), 1);
        let started = Instant::now();
        for _ in 0..200 {
            assert_eq!(a.check(Some(&header)).await, Outcome::Allowed("alice".into()));
        }
        assert!(started.elapsed() < Duration::from_millis(500), "remembered checks do not hash again");
        assert_eq!(a.check(Some(&basic("alice", "wrong"))).await, Outcome::Refused("alice".into()));
        assert_eq!(a.remembered.lock().unwrap().len(), 1, "failures are not remembered");
    }

    #[test]
    fn settings() {
        let parse = |t: &str| BasicAuth::parse(toml::from_str(t).unwrap()).map(|a| a.challenge);
        let hash = hash_password("x").unwrap();
        assert_eq!(parse(&format!("[users]\nalice = '{hash}'")).unwrap(), "Basic realm=\"Restricted\", charset=\"UTF-8\"");
        assert!(parse("[users]").unwrap_err().contains("must not be empty"));
        assert!(parse("[users]\nalice = 'secret'").unwrap_err().contains("koru hash-password"));
        assert!(parse("[users]\nalice = '$2y$10$abcdefghijklmnopqrstuuOZ4C2yUVKWqM0zY1fQ9N2zQ5mS7dR8W'").unwrap_err().contains("koru hash-password"));
        assert!(parse(&format!("[users]\n'a:b' = '{hash}'")).unwrap_err().contains("user name"));
        assert!(parse(&format!("realm = 'a\"b'\n[users]\nalice = '{hash}'")).unwrap_err().contains("realm"));
    }
}
