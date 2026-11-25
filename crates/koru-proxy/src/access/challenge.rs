//! The browser challenge: before a request reaches the site, the client
//! must show that it runs JavaScript, and (with `kind = "pow"`) spend some
//! computing time on it.
//!
//! A request without a valid pass gets a small page whose script solves a
//! puzzle and comes back with the answer; koru checks it, sets a signed
//! cookie, and sends the browser on to where it was going. Requests with
//! the cookie pass untouched until it expires.
//!
//! What it stops: scripts, scanners and floods from clients that do not
//! run JavaScript, and it makes each new pass cost something. What it does
//! not stop: a real browser driven by a program. It also shuts out every
//! client without JavaScript, so it is off unless asked for, and routes
//! for APIs, feeds and webhooks should keep it off.
//!
//! Nothing is remembered per challenge. The page carries a random salt,
//! an expiry and the difficulty, signed (HMAC-SHA256) together with the
//! site and the client's network; the answer brings them back with a
//! nonce such that SHA-256(salt:nonce) starts with `difficulty` zero bits
//! (`kind = "js"` is the same with no zero bits asked: the script must run
//! and hash, nothing more). The cookie is signed the same way. Both are
//! bound to the client's network (/24, or /48 for IPv6), so a pass solved
//! on one machine is no use to a thousand others, while a phone that
//! changes address within its network keeps its pass.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use hmac::Mac;
use serde::Deserialize;
use sha2::Digest;

/// Where the answer comes back to, and the script that computes it. On
/// every site that has a challenge anywhere; not forwarded upstream.
pub const VERIFY_PATH: &str = "/.koru/challenge";
pub const SCRIPT_PATH: &str = "/.koru/challenge.js";
pub const COOKIE: &str = "koru_pass";
/// How long a page's puzzle may take to come back.
const ANSWER_WITHIN: Duration = Duration::from_secs(300);
/// More work for a client that has given cause for suspicion.
const SUSPECT_EXTRA_BITS: u8 = 4;
const MAX_DIFFICULTY: u8 = 26;
/// Clients remembered at most (suspects, and request counts of the minute).
const MAX_CLIENTS: usize = 200_000;

/// When a client is challenged.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    #[default]
    Off,
    /// Only clients that gave cause: too many requests, or a request the
    /// engine found something in.
    Suspicious,
    /// Everyone without a pass.
    Always,
}

impl Mode {
    pub fn as_str(self) -> &'static str {
        match self {
            Mode::Off => "off",
            Mode::Suspicious => "suspicious",
            Mode::Always => "always",
        }
    }
}

/// What the client must do.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    /// Run the script: one hash, no work to speak of.
    Js,
    /// Proof of work: find a hash with `difficulty` leading zero bits.
    #[default]
    Pow,
}

/// `challenge` on a site: the mode alone, or a table.
#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub enum RawChallenge {
    Mode(Mode),
    Table(RawTable),
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawTable {
    #[serde(default)]
    mode: Mode,
    #[serde(default)]
    kind: Kind,
    difficulty: Option<u8>,
    valid_secs: Option<u64>,
    suspect_rate: Option<u32>,
    suspect_secs: Option<u64>,
    allow_crawlers: Option<bool>,
    #[serde(default)]
    suspect_ja4: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    pub mode: Mode,
    pub kind: Kind,
    /// Leading zero bits of the hash (`pow`): each one doubles the work.
    pub difficulty: u8,
    /// How long a pass lasts.
    pub valid: Duration,
    /// Requests a minute from one client that make it suspect; 0: never.
    pub suspect_rate: u32,
    /// How long a client stays suspect.
    pub suspect_for: Duration,
    /// Let the crawlers of search engines through, once their address has
    /// been checked to be theirs.
    pub allow_crawlers: bool,
    /// TLS fingerprints (JA4, whole or a start ending in `*`) whose
    /// clients are suspect from their first request.
    pub suspect_ja4: Vec<String>,
}

impl Default for Settings {
    fn default() -> Self {
        Self { mode: Mode::Off, kind: Kind::Pow, difficulty: 16, valid: Duration::from_secs(12 * 3600), suspect_rate: 120, suspect_for: Duration::from_secs(900), allow_crawlers: true, suspect_ja4: Vec::new() }
    }
}

impl Settings {
    pub fn parse(raw: Option<RawChallenge>) -> Result<Self, String> {
        let default = Self::default();
        let t = match raw {
            None => return Ok(default),
            Some(RawChallenge::Mode(mode)) => return Ok(Self { mode, ..default }),
            Some(RawChallenge::Table(t)) => t,
        };
        let difficulty = t.difficulty.unwrap_or(default.difficulty);
        if !(1..=24).contains(&difficulty) {
            return Err("challenge.difficulty must be between 1 and 24 (zero bits of the hash; 16 takes a browser a fraction of a second, each bit doubles it)".into());
        }
        if t.valid_secs.is_some_and(|s| !(60..=30 * 86_400).contains(&s)) {
            return Err("challenge.valid_secs must be between 60 and 2592000 (30 days)".into());
        }
        if t.suspect_secs == Some(0) {
            return Err("challenge.suspect_secs must be at least 1".into());
        }
        crate::net::ja4::check_patterns(&t.suspect_ja4).map_err(|e| format!("challenge.suspect_ja4: {e}"))?;
        Ok(Self {
            mode: t.mode,
            kind: t.kind,
            difficulty,
            valid: t.valid_secs.map_or(default.valid, Duration::from_secs),
            suspect_rate: t.suspect_rate.unwrap_or(default.suspect_rate),
            suspect_for: t.suspect_secs.map_or(default.suspect_for, Duration::from_secs),
            allow_crawlers: t.allow_crawlers.unwrap_or(default.allow_crawlers),
            suspect_ja4: t.suspect_ja4,
        })
    }

    /// The zero bits asked of a client.
    pub fn required(&self, suspect: bool) -> u8 {
        match self.kind {
            Kind::Js => 0,
            Kind::Pow if suspect => (self.difficulty + SUSPECT_EXTRA_BITS).min(MAX_DIFFICULTY),
            Kind::Pow => self.difficulty,
        }
    }
}

/// What koru remembers between requests: which clients are suspect on
/// which site, and how many requests each sent it this minute. One for
/// the process, kept across reloads. Also the signing key used when the configuration names none:
/// made at start, so a restart asks every browser again.
pub struct State {
    key: [u8; 32],
    suspects: Mutex<HashMap<Client, Instant>>,
    /// The minute being counted, and each client's requests in it.
    rates: Mutex<(u64, HashMap<Client, u32>)>,
    /// Addresses that said they were a crawler: whether they are, and
    /// until when that answer is kept.
    crawlers: Mutex<HashMap<IpAddr, (bool, Instant)>>,
}

/// A search-engine crawler: what it calls itself, and the domains its
/// addresses resolve to. The list is `data/crawlers.ron`.
#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Crawler {
    name: String,
    domains: Vec<String>,
}

static CRAWLERS: LazyLock<Vec<Crawler>> = LazyLock::new(|| crate::data::parse(crate::data::CRAWLERS));
/// How long a checked address is remembered.
const CRAWLER_CHECK_KEPT: Duration = Duration::from_secs(3600);

/// The domains a client that names itself a crawler must come from.
pub fn crawler_domains(user_agent: Option<&str>) -> Option<&'static [String]> {
    let ua = user_agent?.to_ascii_lowercase();
    CRAWLERS.iter().find(|c| ua.contains(&c.name)).map(|c| c.domains.as_slice())
}

/// A client of a site: the site's name hashed, and the address.
type Client = (u64, IpAddr);

/// A site's name, short enough to keep per client.
fn site_key(site: &str) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    site.hash(&mut h);
    h.finish()
}

static STATE: LazyLock<State> = LazyLock::new(|| {
    let mut key = [0u8; 32];
    // As for nonces and session keys: no random source, no koru.
    getrandom::fill(&mut key).expect("the system's random source");
    State { key, suspects: Mutex::default(), rates: Mutex::default(), crawlers: Mutex::default() }
});

pub fn state() -> &'static State {
    &STATE
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

impl State {
    pub fn key(&self) -> &[u8] {
        &self.key
    }

    /// Whether `client`, which names itself a crawler, comes from that
    /// crawler's network. Looked up once an hour per address.
    pub async fn is_crawler(&self, client: IpAddr, domains: &[impl AsRef<str>], resolver: &crate::upstreams::resolve::Resolver) -> bool {
        let now = Instant::now();
        if let Some((verdict, until)) = lock(&self.crawlers).get(&client).copied()
            && now < until
        {
            return verdict;
        }
        let verdict = resolver.belongs_to(client, domains).await;
        let mut crawlers = lock(&self.crawlers);
        if crawlers.len() >= MAX_CLIENTS {
            crawlers.retain(|_, (_, until)| *until > now);
        }
        if crawlers.len() < MAX_CLIENTS {
            crawlers.insert(client, (verdict, now + CRAWLER_CHECK_KEPT));
        }
        verdict
    }

    /// A client gave cause for suspicion.
    pub fn suspect(&self, site: &str, client: IpAddr, how_long: Duration) {
        let mut suspects = lock(&self.suspects);
        let now = Instant::now();
        if suspects.len() >= MAX_CLIENTS {
            suspects.retain(|_, until| *until > now);
            if suspects.len() >= MAX_CLIENTS {
                return;
            }
        }
        suspects.insert((site_key(site), client), now + how_long);
    }

    pub fn is_suspect(&self, site: &str, client: IpAddr) -> bool {
        lock(&self.suspects).get(&(site_key(site), client)).is_some_and(|until| *until > Instant::now())
    }

    /// Count a request; whether the client is now over `limit` a minute.
    pub fn over_rate(&self, site: &str, client: IpAddr, limit: u32) -> bool {
        let client = (site_key(site), client);
        let minute = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs() / 60);
        let mut rates = lock(&self.rates);
        if rates.0 != minute {
            *rates = (minute, HashMap::new());
        }
        if rates.1.len() >= MAX_CLIENTS && !rates.1.contains_key(&client) {
            return false;
        }
        let count = rates.1.entry(client).or_insert(0);
        *count += 1;
        *count > limit
    }
}

/// The network a pass is good for: /24, or /48 for IPv6.
fn network(client: IpAddr) -> String {
    match client {
        IpAddr::V4(a) => {
            let o = a.octets();
            format!("{}.{}.{}", o[0], o[1], o[2])
        }
        IpAddr::V6(a) => match a.to_ipv4_mapped() {
            Some(v4) => network(IpAddr::V4(v4)),
            None => {
                let s = a.segments();
                format!("{:x}:{:x}:{:x}", s[0], s[1], s[2])
            }
        },
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn sign(key: &[u8], parts: &[&str]) -> String {
    let mut mac = hmac::Hmac::<sha2::Sha256>::new_from_slice(key).expect("HMAC takes a key of any length");
    for part in parts {
        mac.update(part.as_bytes());
        mac.update(b"|");
    }
    hex(&mac.finalize().into_bytes())
}

/// Compare without telling, by the time taken, where two strings differ.
fn same(a: &str, b: &str) -> bool {
    a.len() == b.len() && a.bytes().zip(b.bytes()).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// A puzzle, as the page carries it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Puzzle {
    pub salt: String,
    pub expires: u64,
    pub difficulty: u8,
    pub sig: String,
}

pub fn puzzle(key: &[u8], site: &str, client: IpAddr, difficulty: u8) -> Puzzle {
    let mut salt = [0u8; 16];
    getrandom::fill(&mut salt).expect("the system's random source");
    let (salt, expires) = (hex(&salt), now() + ANSWER_WITHIN.as_secs());
    let sig = sign(key, &["puzzle", site, &network(client), &salt, &expires.to_string(), &difficulty.to_string()]);
    Puzzle { salt, expires, difficulty, sig }
}

fn leading_zero_bits(hash: &[u8]) -> u32 {
    let mut bits = 0;
    for byte in hash {
        bits += byte.leading_zeros();
        if *byte != 0 {
            break;
        }
    }
    bits
}

/// Check an answer: the puzzle is ours, for this site and client, still
/// open, and the nonce does the work. The difficulty solved.
pub fn check_answer(key: &[u8], site: &str, client: IpAddr, puzzle: &Puzzle, nonce: &str) -> Result<u8, &'static str> {
    let expected = sign(key, &["puzzle", site, &network(client), &puzzle.salt, &puzzle.expires.to_string(), &puzzle.difficulty.to_string()]);
    if !same(&expected, &puzzle.sig) {
        return Err("not a puzzle koru gave this client");
    }
    if now() > puzzle.expires {
        return Err("the puzzle has expired");
    }
    if nonce.len() > 32 || !nonce.bytes().all(|b| b.is_ascii_digit()) {
        return Err("not an answer");
    }
    let hash = sha2::Sha256::digest(format!("{}:{nonce}", puzzle.salt).as_bytes());
    if leading_zero_bits(&hash) < u32::from(puzzle.difficulty) {
        return Err("the answer does not solve the puzzle");
    }
    Ok(puzzle.difficulty)
}

/// The cookie value for a client that solved a puzzle of `difficulty`.
pub fn pass(key: &[u8], site: &str, client: IpAddr, difficulty: u8, valid: Duration) -> String {
    let expires = now() + valid.as_secs();
    format!("{expires}.{difficulty}.{}", sign(key, &["pass", site, &network(client), &expires.to_string(), &difficulty.to_string()]))
}

/// The difficulty a pass was earned at, if it is ours, for this site and
/// client, and has not expired.
pub fn check_pass(key: &[u8], site: &str, client: IpAddr, value: &str) -> Option<u8> {
    let mut parts = value.splitn(3, '.');
    let (expires, difficulty, sig) = (parts.next()?, parts.next()?, parts.next()?);
    let (e, d): (u64, u8) = (expires.parse().ok()?, difficulty.parse().ok()?);
    (now() <= e && same(&sign(key, &["pass", site, &network(client), expires, difficulty]), sig)).then_some(d)
}

/// The pass among a request's cookies.
pub fn cookie(header: Option<&str>) -> Option<&str> {
    header?.split(';').find_map(|c| c.trim().strip_prefix(COOKIE)?.strip_prefix('='))
}

/// Where to send the browser after the answer: a path on this site, never
/// another site.
pub fn safe_target(to: &str) -> &str {
    let plain = to.starts_with('/') && !to.starts_with("//") && !to.starts_with("/\\") && to.len() <= 4096 && !to.bytes().any(|b| b.is_ascii_control()) && !to.starts_with(VERIFY_PATH);
    if plain { to } else { "/" }
}

fn escape(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;").replace('\'', "&#39;")
}

/// The page: what is happening, in the visitor's language, and a form the
/// script fills in and sends. The script is a file of its own, so that a
/// site's Content-Security-Policy with `script-src 'self'` lets it run.
pub fn page(lang: crate::web::blockpage::Lang, host: &str, puzzle: &Puzzle, to: &str) -> String {
    let w = crate::web::blockpage::words(lang);
    let text = escape(&w.challenge_text.replace("{host}", host));
    format!(
        r#"<!doctype html>
<html lang="{lang}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex">
<title>{title}</title>
<style>
:root {{ color-scheme: light dark; }}
body {{ margin: 0; min-height: 100vh; display: grid; place-items: center; font: 16px/1.5 system-ui, sans-serif; background: Canvas; color: CanvasText; }}
main {{ max-width: 32rem; padding: 2rem 1.5rem; text-align: center; }}
h1 {{ font-size: 1.4rem; margin: 0 0 .75rem; }}
p {{ margin: .5rem 0; opacity: .85; }}
progress {{ width: 100%; margin-top: 1.25rem; }}
small {{ display: block; margin-top: 2rem; opacity: .6; }}
</style>
</head>
<body>
<main>
<h1>{title}</h1>
<p>{text}</p>
<noscript><p><strong>{noscript}</strong></p></noscript>
<progress id="koru-progress"></progress>
<form id="koru-challenge" method="get" action="{action}">
<input type="hidden" name="salt" value="{salt}">
<input type="hidden" name="expires" value="{expires}">
<input type="hidden" name="difficulty" value="{difficulty}">
<input type="hidden" name="sig" value="{sig}">
<input type="hidden" name="nonce" value="">
<input type="hidden" name="to" value="{to}">
</form>
<small>{footer}</small>
</main>
<script src="{script}"></script>
</body>
</html>
"#,
        lang = lang.code(),
        title = escape(&w.challenge_title),
        noscript = escape(&w.challenge_noscript),
        footer = escape(&w.footer),
        action = VERIFY_PATH,
        script = SCRIPT_PATH,
        salt = escape(&puzzle.salt),
        expires = puzzle.expires,
        difficulty = puzzle.difficulty,
        sig = escape(&puzzle.sig),
        to = escape(safe_target(to)),
    )
}

/// The script: SHA-256 in plain JavaScript (the browser's own is not
/// available on a page served over plain HTTP), tried on nonce after nonce,
/// a slice at a time so that the page stays alive.
pub const SCRIPT: &str = r#"(function () {
  'use strict';
  var K = [0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2];
  var W = new Int32Array(64);
  // The leading zero bits of SHA-256 of an ASCII text shorter than 56 bytes.
  function zeroBits(text) {
    var n = text.length, i, block = new Int32Array(16);
    for (i = 0; i < n; i++) block[i >> 2] |= text.charCodeAt(i) << (24 - 8 * (i & 3));
    block[n >> 2] |= 0x80 << (24 - 8 * (n & 3));
    block[15] = n * 8;
    var a = 0x6a09e667, b = 0xbb67ae85 | 0, c = 0x3c6ef372, d = 0xa54ff53a | 0, e = 0x510e527f, f = 0x9b05688c | 0, g = 0x1f83d9ab, h = 0x5be0cd19;
    var h0 = a;
    for (i = 0; i < 64; i++) {
      if (i < 16) W[i] = block[i];
      else {
        var x = W[i - 15], y = W[i - 2];
        W[i] = (W[i - 16] + ((x >>> 7 | x << 25) ^ (x >>> 18 | x << 14) ^ (x >>> 3)) + W[i - 7] + ((y >>> 17 | y << 15) ^ (y >>> 19 | y << 13) ^ (y >>> 10))) | 0;
      }
      var t1 = (h + ((e >>> 6 | e << 26) ^ (e >>> 11 | e << 21) ^ (e >>> 25 | e << 7)) + ((e & f) ^ (~e & g)) + K[i] + W[i]) | 0;
      var t2 = (((a >>> 2 | a << 30) ^ (a >>> 13 | a << 19) ^ (a >>> 22 | a << 10)) + ((a & b) ^ (a & c) ^ (b & c))) | 0;
      h = g; g = f; f = e; e = (d + t1) | 0; d = c; c = b; b = a; a = (t1 + t2) | 0;
    }
    var first = (h0 + a) | 0;
    if (first !== 0) return Math.clz32(first);
    return 32 + Math.clz32((0xbb67ae85 + b) | 0);
  }
  var form = document.getElementById('koru-challenge');
  if (!form) return;
  var salt = form.elements.salt.value, need = parseInt(form.elements.difficulty.value, 10) || 0, nonce = 0;
  function work() {
    var until = Date.now() + 40;
    do {
      for (var i = 0; i < 2000; i++, nonce++) {
        if (zeroBits(salt + ':' + nonce) >= need) {
          form.elements.nonce.value = String(nonce);
          form.submit();
          return;
        }
      }
    } while (Date.now() < until);
    setTimeout(work, 0);
  }
  work();
})();
"#;

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &[u8] = b"0123456789abcdef0123456789abcdef";

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    /// What the script does.
    fn solve(p: &Puzzle) -> String {
        (0u64..).find(|n| leading_zero_bits(&sha2::Sha256::digest(format!("{}:{n}", p.salt).as_bytes())) >= u32::from(p.difficulty)).unwrap().to_string()
    }

    #[test]
    fn settings() {
        let parse = |t: &str| {
            #[derive(Deserialize)]
            struct S {
                challenge: Option<RawChallenge>,
            }
            Settings::parse(toml::from_str::<S>(t).unwrap().challenge)
        };
        assert_eq!(parse("").unwrap().mode, Mode::Off);
        let always = parse("challenge = 'always'").unwrap();
        assert_eq!((always.mode, always.kind, always.difficulty), (Mode::Always, Kind::Pow, 16));
        let t = parse("[challenge]\nmode = 'suspicious'\nkind = 'js'\ndifficulty = 20\nvalid_secs = 3600\nsuspect_rate = 30\nsuspect_secs = 60").unwrap();
        assert_eq!((t.mode, t.kind, t.valid, t.suspect_rate, t.suspect_for), (Mode::Suspicious, Kind::Js, Duration::from_secs(3600), 30, Duration::from_secs(60)));
        // `js` asks for no work, whoever asks; `pow` asks suspects for more.
        assert_eq!((t.required(false), t.required(true)), (0, 0));
        assert_eq!((always.required(false), always.required(true)), (16, 20));
        assert!(parse("[challenge]\ndifficulty = 0").unwrap_err().contains("between 1 and 24"));
        assert!(parse("[challenge]\ndifficulty = 30").unwrap_err().contains("between 1 and 24"));
        assert!(parse("[challenge]\nvalid_secs = 5").unwrap_err().contains("valid_secs"));
    }

    #[test]
    fn a_puzzle_solved_earns_a_pass() {
        let client = ip("203.0.113.7");
        let p = puzzle(KEY, "shop", client, 8);
        let nonce = solve(&p);
        assert_eq!(check_answer(KEY, "shop", client, &p, &nonce), Ok(8));
        // The same network may answer; another may not, nor another site.
        assert_eq!(check_answer(KEY, "shop", ip("203.0.113.200"), &p, &nonce), Ok(8));
        assert!(check_answer(KEY, "shop", ip("203.0.114.7"), &p, &nonce).is_err());
        assert!(check_answer(KEY, "blog", client, &p, &nonce).is_err());
        assert!(check_answer(b"another key, as long as the first", "shop", client, &p, &nonce).is_err());
        // A puzzle made easier, or kept open longer, is not ours.
        assert!(check_answer(KEY, "shop", client, &Puzzle { difficulty: 0, ..p.clone() }, "0").is_err());
        assert!(check_answer(KEY, "shop", client, &Puzzle { expires: p.expires + 1, ..p.clone() }, &nonce).is_err());
        // A nonce that does not do the work, or is not one.
        let wrong = (0u64..).map(|n| n.to_string()).find(|n| leading_zero_bits(&sha2::Sha256::digest(format!("{}:{n}", p.salt).as_bytes())) < 8).unwrap();
        assert_eq!(check_answer(KEY, "shop", client, &p, &wrong), Err("the answer does not solve the puzzle"));
        assert!(check_answer(KEY, "shop", client, &p, "1e3").is_err() && check_answer(KEY, "shop", client, &p, "").is_ok() == (leading_zero_bits(&sha2::Sha256::digest(format!("{}:", p.salt).as_bytes())) >= 8));
        // An expired one.
        let old = Puzzle { expires: 1, sig: sign(KEY, &["puzzle", "shop", &network(client), &p.salt, "1", "8"]), ..p.clone() };
        assert_eq!(check_answer(KEY, "shop", client, &old, &nonce), Err("the puzzle has expired"));

        let value = pass(KEY, "shop", client, 8, Duration::from_secs(60));
        assert_eq!(check_pass(KEY, "shop", client, &value), Some(8));
        assert_eq!(check_pass(KEY, "shop", ip("203.0.113.99"), &value), Some(8));
        assert_eq!(check_pass(KEY, "shop", ip("198.51.100.1"), &value), None);
        assert_eq!(check_pass(KEY, "blog", client, &value), None);
        // Not forgeable: a later expiry, a higher difficulty, rubbish.
        let (e, rest) = value.split_once('.').unwrap();
        assert_eq!(check_pass(KEY, "shop", client, &format!("{}.{rest}", e.parse::<u64>().unwrap() + 1)), None);
        assert_eq!(check_pass(KEY, "shop", client, &value.replacen(".8.", ".20.", 1)), None);
        for junk in ["", "x", "1.2", "9999999999.8.00", "a.b.c"] {
            assert_eq!(check_pass(KEY, "shop", client, junk), None, "{junk}");
        }
        assert_eq!(check_pass(KEY, "shop", client, &pass(KEY, "shop", client, 8, Duration::ZERO)), Some(8));
    }

    #[test]
    fn networks() {
        assert_eq!(network(ip("203.0.113.7")), "203.0.113");
        assert_eq!(network(ip("::ffff:203.0.113.7")), "203.0.113");
        assert_eq!(network(ip("2001:db8:1:2::3")), network(ip("2001:db8:1:ffff::9")));
        assert_ne!(network(ip("2001:db8:1::3")), network(ip("2001:db8:2::3")));
    }

    #[test]
    fn cookies_and_targets() {
        assert_eq!(cookie(Some("a=1; koru_pass=9.8.ab; b=2")), Some("9.8.ab"));
        assert_eq!(cookie(Some("koru_passx=1; other=2")), None);
        assert_eq!(cookie(None), None);
        assert_eq!(safe_target("/a/b?c=d"), "/a/b?c=d");
        for bad in ["//evil.example", "/\\evil.example", "https://evil.example", "", "/a\nb", "/.koru/challenge?x"] {
            assert_eq!(safe_target(bad), "/", "{bad:?}");
        }
    }

    #[test]
    fn suspects_and_rates() {
        let s = State { key: [0; 32], suspects: Mutex::default(), rates: Mutex::default(), crawlers: Mutex::default() };
        let a = ip("192.0.2.1");
        assert!(!s.is_suspect("shop", a));
        s.suspect("shop", a, Duration::from_secs(60));
        assert!(s.is_suspect("shop", a) && !s.is_suspect("shop", ip("192.0.2.2")));
        // On the site where the cause was given, not on its neighbours.
        assert!(!s.is_suspect("blog", a));
        s.suspect("shop", a, Duration::ZERO);
        assert!(!s.is_suspect("shop", a));
        let b = ip("192.0.2.9");
        assert!((0..3).all(|_| !s.over_rate("shop", b, 3)));
        assert!(s.over_rate("shop", b, 3) && !s.over_rate("shop", ip("192.0.2.10"), 3) && !s.over_rate("blog", b, 3));
    }

    #[tokio::test]
    async fn crawlers_are_checked_not_believed() {
        use crate::upstreams::resolve::{Lookup, Resolver};
        struct Dns;
        #[async_trait::async_trait]
        impl Lookup for Dns {
            async fn lookup(&self, host: &str) -> Result<(Vec<IpAddr>, Duration), String> {
                match host {
                    "crawl-66-249-66-1.googlebot.com" => Ok((vec![ip("66.249.66.1")], Duration::from_secs(60))),
                    // Claimed by the reverse record of someone else's address.
                    "crawl-1.googlebot.com" => Ok((vec![ip("66.249.66.2")], Duration::from_secs(60))),
                    _ => Err("NXDOMAIN".into()),
                }
            }
            async fn reverse(&self, addr: IpAddr) -> Result<Vec<String>, String> {
                match addr.to_string().as_str() {
                    "66.249.66.1" => Ok(vec!["crawl-66-249-66-1.googlebot.com.".into()]),
                    "203.0.113.5" => Ok(vec!["crawl-1.googlebot.com.".into()]),
                    "203.0.113.6" => Ok(vec!["notgooglebot.com.".into(), "googlebot.com.evil.example.".into()]),
                    _ => Err("NXDOMAIN".into()),
                }
            }
        }
        assert_eq!(crawler_domains(Some("Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)")), Some(&["googlebot.com".to_string(), "google.com".to_string()][..]));
        assert_eq!(crawler_domains(Some("Mozilla/5.0 Firefox/130")), None);
        assert_eq!(crawler_domains(None), None);
        let resolver = Resolver::new(std::sync::Arc::new(Dns));
        let s = State { key: [0; 32], suspects: Mutex::default(), rates: Mutex::default(), crawlers: Mutex::default() };
        let google = crawler_domains(Some("Googlebot")).unwrap();
        assert!(s.is_crawler(ip("66.249.66.1"), google, &resolver).await);
        // The name of a crawler on an address that is not one's: no reverse
        // record, one that points at Google but is not confirmed by Google,
        // names that only look alike.
        for fake in ["198.51.100.9", "203.0.113.5", "203.0.113.6"] {
            assert!(!s.is_crawler(ip(fake), google, &resolver).await, "{fake}");
        }
        // A real Googlebot is not Bing's.
        assert!(!resolver.belongs_to(ip("66.249.66.1"), crawler_domains(Some("bingbot")).unwrap()).await);
    }

    /// Against the real DNS: `cargo test -- --ignored real_dns`.
    #[tokio::test]
    #[ignore = "needs the network"]
    async fn real_dns_knows_googlebot() {
        let resolver = crate::upstreams::resolve::Resolver::new(std::sync::Arc::new(crate::upstreams::resolve::SystemDns::new().unwrap()));
        let google = crawler_domains(Some("Googlebot")).unwrap();
        assert!(resolver.belongs_to(ip("66.249.66.1"), google).await);
        assert!(!resolver.belongs_to(ip("1.1.1.1"), google).await);
    }

    #[test]
    fn the_page() {
        let p = Puzzle { salt: "ab".into(), expires: 5, difficulty: 16, sig: "cd".into() };
        let html = page(crate::web::blockpage::Lang::DEFAULT, "shop.example", &p, "/a?b=\"><script>");
        assert!(html.contains(r#"name="salt" value="ab""#) && html.contains(r#"name="difficulty" value="16""#));
        assert!(html.contains(r#"<script src="/.koru/challenge.js"></script>"#));
        assert!(html.contains("&quot;&gt;&lt;script&gt;") && !html.contains("\"><script>"));
        assert!(html.contains("shop.example"));
    }
}
