//! Traps: paths no page links to and no client of the site's own calls.
//! koru answers them itself (the upstream never sees the request), and
//! whoever asks has told us what they are: a scanner, or someone reading
//! what was not meant for them.
//!
//! ```toml
//! [site.trap]
//! common = true                          # what scanners ask for, answered 404
//! paths = ["/api/internal/*"]            # answered 401, as if there were something
//! bait = ["/api/v1/keys", "/.env.old"]   # answered with a key that opens nothing
//! ```
//!
//! A request to a trap is an event, makes the client suspect where the
//! site challenges the suspicious, and counts towards a ban where the site
//! bans (`trap` in `ban.count`). One that brings credentials to a trap, or
//! that later shows a key taken from bait, counts [`HEAVY`] times: a
//! mistyped address does neither.
//!
//! The key given as bait is signed, not remembered: `ak_`, the start of
//! the id of the event about the request it was given to, and a signature
//! over it. Any later request that carries one is recognised, and its
//! event names the one in which the key was handed out. Keys outlive a
//! restart where the server has `challenge_secret_file`.

use std::collections::HashMap;

use hmac::Mac;
use serde::Deserialize;

use crate::web::route::RoutePath;

/// What a request that brings credentials to a trap, or uses a bait key,
/// counts for towards a ban.
pub const HEAVY: u32 = 3;

const KEY_PREFIX: &str = "ak_";
/// Hex digits of the event id in a bait key, and of the signature.
const ID_LEN: usize = 20;
const MAC_LEN: usize = 12;

/// `[site.trap]` as written.
#[derive(Debug, Clone, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct RawTrap {
    /// The built-in list of what scanners ask for: all of it, or groups.
    common: Option<RawCommon>,
    #[serde(default)]
    paths: Vec<String>,
    #[serde(default)]
    bait: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
enum RawCommon {
    All(bool),
    Groups(Vec<String>),
}

#[derive(Debug, Deserialize)]
struct Group {
    group: String,
    paths: Vec<String>,
}

fn groups() -> Vec<Group> {
    crate::data::parse(crate::data::TRAPS)
}

/// How a trap answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Answer {
    /// 404: nothing here, as far as the client can tell.
    NotFound,
    /// 401: something here, and a reason to try a password on it.
    Unauthorized,
    /// 200, with a key that opens nothing.
    Bait,
}

/// A site's traps.
#[derive(Debug)]
pub struct Trap {
    exact: HashMap<Vec<u8>, Answer>,
    patterns: Vec<(RoutePath, Answer)>,
    /// Signs bait keys.
    key: Vec<u8>,
    bait: bool,
}

impl RawTrap {
    /// `served` says whether the site itself serves a path somewhere of
    /// its own (a route other than the catch-all): a trap there would
    /// catch the site's own visitors.
    pub fn parse(&self, key: &[u8], served: impl Fn(&[u8]) -> Option<String>) -> Result<Trap, String> {
        let mut trap = Trap { exact: HashMap::new(), patterns: Vec::new(), key: key.to_vec(), bait: !self.bait.is_empty() };
        let literal = |p: &str| p.trim_end_matches('*').as_bytes().to_vec();
        // The site's own lists first: where a path is in two, the first stands.
        for (list, name, answer) in [(&self.bait, "bait", Answer::Bait), (&self.paths, "paths", Answer::Unauthorized)] {
            for p in list {
                if p == "/" || p == "/*" {
                    return Err(format!("trap.{name}: {p:?} would trap the whole site"));
                }
                if let Some(route) = served(&literal(p)) {
                    return Err(format!("trap.{name}: {p:?} is served by the route {route}; a trap must be a path nothing real answers"));
                }
                trap.add(p, answer).map_err(|e| format!("trap.{name}: {e}"))?;
            }
        }
        let all = groups();
        let chosen: Vec<&Group> = match &self.common {
            None | Some(RawCommon::All(false)) => Vec::new(),
            Some(RawCommon::All(true)) => all.iter().collect(),
            Some(RawCommon::Groups(names)) => {
                let known = || all.iter().map(|g| g.group.as_str()).collect::<Vec<_>>().join(", ");
                names.iter().map(|n| all.iter().find(|g| &g.group == n).ok_or_else(|| format!("trap.common: no group {n:?} (there are: {})", known()))).collect::<Result<_, _>>()?
            }
        };
        for p in chosen.iter().flat_map(|g| &g.paths) {
            // What the site serves is no trap, whatever the list says.
            if served(&literal(p)).is_none() {
                trap.add(p, Answer::NotFound)?;
            }
        }
        if trap.exact.is_empty() && trap.patterns.is_empty() {
            return Err("trap: nothing to trap; set common, paths or bait".into());
        }
        Ok(trap)
    }
}

impl Trap {
    fn add(&mut self, path: &str, answer: Answer) -> Result<(), String> {
        if path.contains('*') {
            let pattern = RoutePath::parse(path)?;
            if !self.patterns.iter().any(|(p, _)| p.pattern() == pattern.pattern()) {
                self.patterns.push((pattern, answer));
            }
        } else {
            if !path.starts_with('/') {
                return Err(format!("path {path:?} must start with /"));
            }
            self.exact.entry(path.as_bytes().to_vec()).or_insert(answer);
        }
        Ok(())
    }

    /// The trap at `canonical` (the path as the upstream would read it).
    pub fn at(&self, canonical: &[u8]) -> Option<Answer> {
        self.exact.get(canonical).copied().or_else(|| self.patterns.iter().find(|(p, _)| p.matches(canonical)).map(|(_, a)| *a))
    }

    /// Whether any path answers with bait: only then are requests looked
    /// through for bait keys.
    pub fn has_bait(&self) -> bool {
        self.bait
    }

    /// The key given to the request that `event_id` is about.
    pub fn bait_key(&self, event_id: &str) -> String {
        let id: String = event_id.chars().filter(char::is_ascii_hexdigit).take(ID_LEN).collect();
        format!("{KEY_PREFIX}{id}{}", self.sign(&id))
    }

    fn sign(&self, id: &str) -> String {
        let mut mac = hmac::Hmac::<sha2::Sha256>::new_from_slice(&self.key).expect("HMAC takes a key of any length");
        mac.update(b"koru bait key|");
        mac.update(id.as_bytes());
        mac.finalize().into_bytes().iter().flat_map(|b| [b >> 4, b & 15]).take(MAC_LEN).map(|n| char::from_digit(n.into(), 16).unwrap_or('0')).collect()
    }

    /// A bait key of this site's somewhere in `text`: the start of the id
    /// of the event in which it was given out.
    pub fn bait_in<'a>(&self, text: &'a [u8]) -> Option<&'a str> {
        let (prefix, len) = (KEY_PREFIX.as_bytes(), ID_LEN + MAC_LEN);
        let mut from = 0;
        while let Some(i) = text[from..].windows(prefix.len()).position(|w| w == prefix) {
            let start = from + i + prefix.len();
            from = start;
            let Some(rest) = text.get(start..start + len).and_then(|r| std::str::from_utf8(r).ok()) else { continue };
            let (id, mac) = rest.split_at(ID_LEN);
            // Not a key when more hex follows: that is some other long number.
            let ends = text.get(start + len).is_none_or(|b| !b.is_ascii_hexdigit());
            if ends && rest.bytes().all(|b| b.is_ascii_hexdigit()) && same(&self.sign(id), mac) {
                return Some(id);
            }
        }
        None
    }
}

/// Compare without telling, by the time taken, where two strings differ.
fn same(a: &str, b: &str) -> bool {
    a.len() == b.len() && a.bytes().zip(b.bytes()).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Whether a request brings something meant to open a door: an
/// `Authorization` or API-key header, or a field named like a password in
/// its query or body.
pub fn brings_credentials(headers: &http::HeaderMap, query: &[u8], body: &[u8]) -> bool {
    const NAMES: [&[u8]; 8] = [b"password", b"passwd", b"pwd=", b"token", b"secret", b"api_key", b"apikey", b"api-key"];
    let named = |text: &[u8]| {
        let lower = text.to_ascii_lowercase();
        NAMES.iter().any(|n| lower.windows(n.len()).any(|w| w == *n))
    };
    headers.contains_key(http::header::AUTHORIZATION) || headers.contains_key("x-api-key") || named(query) || named(&body[..body.len().min(4096)])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn trap(text: &str) -> Result<Trap, String> {
        toml::from_str::<RawTrap>(text).map_err(|e| e.to_string())?.parse(b"secret", |p| p.starts_with(b"/wp-admin").then(|| "/wp-admin/*".to_string()))
    }

    #[test]
    fn the_built_in_list_reads() {
        let groups = groups();
        assert!(groups.len() >= 4);
        for g in &groups {
            assert!(!g.paths.is_empty(), "{}", g.group);
            for p in &g.paths {
                assert!(p.starts_with('/') && p.len() > 2 && (!p.contains('*') || p.ends_with("/*")), "{p}");
                // Asked for unbidden by software that means no harm.
                assert!(!["/robots.txt", "/favicon.ico"].contains(&p.as_str()) && !p.starts_with("/.well-known"), "{p}");
            }
        }
    }

    #[test]
    fn paths_and_their_answers() {
        let t = trap("common = true\npaths = ['/api/internal/*', '/debug']\nbait = ['/api/keys', '/.env']").unwrap();
        assert_eq!(t.at(b"/api/internal/export"), Some(Answer::Unauthorized));
        assert_eq!(t.at(b"/debug"), Some(Answer::Unauthorized));
        assert_eq!(t.at(b"/debug/x"), None);
        assert_eq!(t.at(b"/api/keys"), Some(Answer::Bait));
        // The site's own choice stands over the built-in list.
        assert_eq!(t.at(b"/.env"), Some(Answer::Bait));
        assert_eq!(t.at(b"/.git/config"), Some(Answer::NotFound));
        assert_eq!(t.at(b"/wp-login.php"), Some(Answer::NotFound));
        // The site serves this itself.
        assert_eq!(t.at(b"/wp-admin/index.php"), None);
        assert_eq!(t.at(b"/"), None);
        assert_eq!(t.at(b"/index.html"), None);
        assert!(t.has_bait());

        let t = trap("common = ['secrets']").unwrap();
        assert_eq!((t.at(b"/.env"), t.at(b"/wp-login.php"), t.has_bait()), (Some(Answer::NotFound), None, false));
    }

    #[test]
    fn refused_settings() {
        assert!(trap("").unwrap_err().contains("nothing to trap"));
        assert!(trap("common = false").is_err());
        assert!(trap("common = ['nonsense']").unwrap_err().contains("secrets"));
        assert!(trap("paths = ['/*']").unwrap_err().contains("whole site"));
        assert!(trap("paths = ['api']").is_err());
        assert!(trap("paths = ['/wp-admin/users']").unwrap_err().contains("served by the route /wp-admin/*"));
        assert!(trap("answer = 'x'").is_err());
    }

    #[test]
    fn bait_keys() {
        let t = trap("bait = ['/keys']").unwrap();
        let key = t.bait_key("0123456789abcdef0123456789abcdef");
        assert_eq!(key.len(), 3 + ID_LEN + MAC_LEN);
        assert!(key.starts_with("ak_0123456789abcdef0123"));
        assert_eq!(t.bait_in(format!("Bearer {key}").as_bytes()), Some("0123456789abcdef0123"));
        assert_eq!(t.bait_in(format!("/x?ak_no=1&key={key}&z=2").as_bytes()), Some("0123456789abcdef0123"));
        // Changed, cut short, part of something longer, or another site's.
        let mut forged = key.clone().into_bytes();
        forged[10] = if forged[10] == b'0' { b'1' } else { b'0' };
        assert_eq!(t.bait_in(&forged), None);
        assert_eq!(t.bait_in(&key.as_bytes()[..key.len() - 1]), None);
        assert_eq!(t.bait_in(format!("{key}00").as_bytes()), None);
        assert_eq!(t.bait_in(b"ak_ ak_ ak_"), None);
        let other = toml::from_str::<RawTrap>("bait = ['/keys']").unwrap().parse(b"another secret", |_| None).unwrap();
        assert_eq!(other.bait_in(key.as_bytes()), None);
    }

    #[test]
    fn credentials() {
        let none = http::HeaderMap::new();
        assert!(!brings_credentials(&none, b"page=2", b""));
        assert!(brings_credentials(&none, b"user=a&Password=b", b""));
        assert!(brings_credentials(&none, b"", br#"{"username":"admin","password":"x"}"#));
        assert!(brings_credentials(&none, b"api_key=1", b""));
        let mut h = http::HeaderMap::new();
        h.insert(http::header::AUTHORIZATION, "Basic YTpi".parse().unwrap());
        assert!(brings_credentials(&h, b"", b""));
        // A cookie goes wherever the browser does.
        let mut h = http::HeaderMap::new();
        h.insert(http::header::COOKIE, "sid=1".parse().unwrap());
        assert!(!brings_credentials(&h, b"", b""));
    }
}
