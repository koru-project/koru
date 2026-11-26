//! The maze: links that people do not see, leading into pages koru writes
//! itself, each of which links further in. Nobody reads their way four
//! pages deep into it: a client that does follows every link it finds,
//! whatever `nofollow` and robots.txt say.
//!
//! ```toml
//! [site.maze]
//! show = "suspects"   # who is shown the links: "suspects" (default) or "everyone"
//! depth = 4           # how deep a client goes before it is marked
//! robots = true       # robots.txt forbids the maze, so the well-behaved stay out
//! ban = false         # whether a page at that depth also counts towards a ban
//! ```
//!
//! Nothing is stored. A page is written from its address alone, out of
//! `data/maze.ron`: true, plain, and of no use to anyone who came for the
//! site. Its address carries how deep it is, the network of the client it
//! was made for, and a signature: a page is served to anyone who has its
//! address, but only the client it was made for is counted, so a link
//! planted on someone else's page marks nobody.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};

use hmac::Mac;
use serde::Deserialize;
use sha2::Digest;

/// Links on a page of the maze, and in a page of the site.
const LINKS: usize = 6;
const LINKS_SHOWN: usize = 2;
const SEED_LEN: usize = 12;
const NET_LEN: usize = 8;
const MAC_LEN: usize = 12;
/// Pages of the maze one client is given a minute.
pub const PAGES_A_MINUTE: u32 = 60;
/// How long before a client that is still in the maze is written about again.
const EVENT_EVERY: Duration = Duration::from_secs(3600);
const MAX_CLIENTS: usize = 100_000;

/// `[site.maze]` as written.
#[derive(Debug, Clone, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct RawMaze {
    #[serde(default)]
    show: Show,
    depth: Option<u8>,
    robots: Option<bool>,
    #[serde(default)]
    ban: bool,
}

/// Who is shown the way in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Show {
    /// Clients there is already something against, and declared AI crawlers.
    #[default]
    Suspects,
    /// Every client but search engines.
    Everyone,
}

#[derive(Debug, Deserialize)]
struct Subject {
    title: String,
    sentences: Vec<String>,
}

static SUBJECTS: LazyLock<Vec<Subject>> = LazyLock::new(|| crate::data::parse(crate::data::MAZE));
static AI_CRAWLERS: LazyLock<Vec<String>> = LazyLock::new(|| crate::data::parse(crate::data::AI_CRAWLERS));

/// Whether a client names itself a crawler that gathers pages for AI models.
pub fn ai_crawler(user_agent: Option<&str>) -> bool {
    user_agent.map(str::to_ascii_lowercase).is_some_and(|ua| AI_CRAWLERS.iter().any(|c| ua.contains(c.as_str())))
}

/// A site's maze.
#[derive(Debug)]
pub struct Maze {
    pub show: Show,
    pub depth: u8,
    pub robots: bool,
    pub ban: bool,
    /// `/` + ten hex digits + `/`: where the maze is, on this site.
    prefix: String,
    key: Vec<u8>,
}

/// A page of the maze, as its address says.
#[derive(Debug, PartialEq, Eq)]
pub struct Page {
    pub depth: u8,
    seed: String,
    /// Made for the client that asks for it now.
    pub own: bool,
}

impl RawMaze {
    pub fn parse(&self, key: &[u8], site: &str) -> Result<Maze, String> {
        let depth = self.depth.unwrap_or(4);
        if !(1..=50).contains(&depth) {
            return Err("maze.depth must be between 1 and 50".into());
        }
        let mut maze = Maze { show: self.show, depth, robots: self.robots.unwrap_or(true), ban: self.ban, prefix: String::new(), key: key.to_vec() };
        maze.prefix = format!("/{}/", maze.sign(&["prefix", site], 10));
        Ok(maze)
    }
}

impl Maze {
    fn sign(&self, parts: &[&str], len: usize) -> String {
        let mut mac = hmac::Hmac::<sha2::Sha256>::new_from_slice(&self.key).expect("HMAC takes a key of any length");
        mac.update(b"koru maze");
        for part in parts {
            mac.update(b"|");
            mac.update(part.as_bytes());
        }
        hex(&mac.finalize().into_bytes(), len)
    }

    /// Where the maze is: `/xxxxxxxxxx/`.
    pub fn prefix(&self) -> &str {
        &self.prefix
    }

    /// What robots.txt says about it.
    pub fn robots_lines(&self) -> String {
        format!("User-agent: *\nDisallow: {}\n", self.prefix)
    }

    fn net(&self, client: IpAddr) -> String {
        self.sign(&["net", &network(client)], NET_LEN)
    }

    fn address(&self, depth: u8, seed: &str, client: IpAddr) -> String {
        let (depth, net) = (format!("{depth:02x}"), self.net(client));
        format!("{}{depth}{seed}{net}{}", self.prefix, self.sign(&["page", &depth, seed, &net], MAC_LEN))
    }

    /// The page at `path`, when it is in the maze: `Some(None)` for an
    /// address in the maze that is not one koru gave out.
    pub fn page(&self, path: &str, client: IpAddr) -> Option<Option<Page>> {
        let rest = path.strip_prefix(self.prefix.as_str())?;
        // The way in that robots.txt forbids.
        if rest.is_empty() {
            return Some(Some(Page { depth: 0, seed: "0".repeat(SEED_LEN), own: true }));
        }
        if rest.len() != 2 + SEED_LEN + NET_LEN + MAC_LEN || !rest.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()) {
            return Some(None);
        }
        let (depth, rest) = rest.split_at(2);
        let (seed, rest) = rest.split_at(SEED_LEN);
        let (net, mac) = rest.split_at(NET_LEN);
        if !same(&self.sign(&["page", depth, seed, net], MAC_LEN), mac) {
            return Some(None);
        }
        Some(Some(Page { depth: u8::from_str_radix(depth, 16).unwrap_or(u8::MAX), seed: seed.to_string(), own: same(&self.net(client), net) }))
    }

    /// The links put into a page of the site at `path` for `client`: not
    /// seen, not announced to screen readers, not reached by the keyboard.
    /// `hidden` and not a style: a site's Content-Security-Policy may
    /// refuse styles, and the links must not show because of it.
    pub fn links(&self, path: &[u8], client: IpAddr) -> String {
        let from = hex(&sha2::Sha256::digest([b"koru maze entry|", path].concat()), SEED_LEN);
        let mut rng = Rng::new(&from);
        let links: String = (0..LINKS_SHOWN).map(|i| format!(r#"<a href="{}" rel="nofollow" tabindex="-1">{}</a>"#, self.address(1, &self.sign(&["seed", &from, &i.to_string()], SEED_LEN), client), rng.subject().title)).collect();
        format!(r#"<div hidden aria-hidden="true">{links}</div>"#)
    }

    /// The page itself: always the same for the same address.
    pub fn render(&self, page: &Page, client: IpAddr) -> String {
        let mut rng = Rng::new(&page.seed);
        let subject = rng.subject();
        let mut body = format!("<h1>{}</h1>\n", subject.title);
        for _ in 0..3 + rng.below(3) {
            let sentences: Vec<&str> = (0..3 + rng.below(3)).map(|_| subject.sentences[rng.below(subject.sentences.len())].as_str()).collect();
            let mut said = Vec::new();
            for s in sentences {
                if !said.contains(&s) {
                    said.push(s);
                }
            }
            body.push_str(&format!("<p>{}</p>\n", said.join(" ")));
        }
        body.push_str("<h2>See also</h2>\n<ul>\n");
        let deeper = page.depth.saturating_add(1);
        for i in 0..LINKS {
            let seed = self.sign(&["seed", &page.seed, &i.to_string()], SEED_LEN);
            body.push_str(&format!("<li><a href=\"{}\" rel=\"nofollow\">{}</a></li>\n", self.address(deeper, &seed, client), Rng::new(&seed).subject().title));
        }
        body.push_str("</ul>\n");
        format!("<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n<meta name=\"robots\" content=\"noindex, nofollow\">\n<title>{}</title>\n</head>\n<body>\n{body}</body>\n</html>\n", subject.title)
    }
}

/// Choices that follow from a page's address and nothing else.
struct Rng {
    state: [u8; 32],
    used: usize,
}

impl Rng {
    fn new(seed: &str) -> Self {
        Self { state: sha2::Sha256::digest(seed.as_bytes()).into(), used: 0 }
    }

    fn below(&mut self, n: usize) -> usize {
        if self.used + 2 > self.state.len() {
            (self.state, self.used) = (sha2::Sha256::digest(self.state).into(), 0);
        }
        let v = usize::from(self.state[self.used]) << 8 | usize::from(self.state[self.used + 1]);
        self.used += 2;
        v % n.max(1)
    }

    fn subject(&mut self) -> &'static Subject {
        static NONE: LazyLock<Subject> = LazyLock::new(|| Subject { title: "Notes".into(), sentences: vec!["Nothing is written here yet.".into()] });
        let n = self.below(SUBJECTS.len());
        SUBJECTS.get(n).filter(|s| !s.sentences.is_empty()).unwrap_or(&NONE)
    }
}

fn hex(bytes: &[u8], len: usize) -> String {
    bytes.iter().flat_map(|b| [b >> 4, b & 15]).take(len).map(|n| char::from_digit(n.into(), 16).unwrap_or('0')).collect()
}

/// Compare without telling, by the time taken, where two strings differ.
fn same(a: &str, b: &str) -> bool {
    a.len() == b.len() && a.bytes().zip(b.bytes()).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// The network a page is made for: a /24, or a /48 of IPv6. A crawler
/// that comes back from the next address is still itself.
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

#[derive(Debug, Default)]
struct Visitor {
    minute: u64,
    pages: u32,
    written_about: Option<Instant>,
}

/// Who is in a maze now: how fast, and whether it has been said.
#[derive(Debug, Default)]
pub struct State {
    visitors: Mutex<HashMap<(String, String), Visitor>>,
}

pub fn state() -> &'static State {
    static STATE: LazyLock<State> = LazyLock::new(State::default);
    &STATE
}

impl State {
    fn visitor<T>(&self, site: &str, client: IpAddr, f: impl FnOnce(&mut Visitor) -> T) -> Option<T> {
        let mut visitors = self.visitors.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let key = (site.to_string(), network(client));
        if visitors.len() >= MAX_CLIENTS && !visitors.contains_key(&key) {
            let now = Instant::now();
            visitors.retain(|_, v| v.written_about.is_some_and(|t| now.duration_since(t) < EVENT_EVERY));
            if visitors.len() >= MAX_CLIENTS {
                return None;
            }
        }
        Some(f(visitors.entry(key).or_default()))
    }

    /// Count a page given to `client`; false when it has had its share of
    /// this minute.
    pub fn may_have_page(&self, site: &str, client: IpAddr) -> bool {
        let minute = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs() / 60);
        self.visitor(site, client, |v| {
            if v.minute != minute {
                (v.minute, v.pages) = (minute, 0);
            }
            v.pages += 1;
            v.pages <= PAGES_A_MINUTE
        })
        .unwrap_or(true)
    }

    /// Whether to write an event about `client` being deep in the maze:
    /// once, and again after an hour.
    pub fn worth_an_event(&self, site: &str, client: IpAddr) -> bool {
        let now = Instant::now();
        self.visitor(site, client, |v| {
            let due = v.written_about.is_none_or(|t| now.duration_since(t) >= EVENT_EVERY);
            if due {
                v.written_about = Some(now);
            }
            due
        })
        .unwrap_or(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn maze(text: &str) -> Maze {
        toml::from_str::<RawMaze>(text).unwrap().parse(b"secret", "shop").unwrap()
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    /// Every address a page links to.
    fn hrefs(html: &str) -> Vec<String> {
        html.split("href=\"").skip(1).map(|s| s.split('"').next().unwrap().to_string()).collect()
    }

    #[test]
    fn what_is_written_reads() {
        assert!(SUBJECTS.len() >= 8);
        for s in SUBJECTS.iter() {
            assert!(s.sentences.len() >= 8, "{}", s.title);
            for text in s.sentences.iter().chain([&s.title]) {
                assert!(!text.contains(['<', '>', '&', '"']), "{text}");
            }
        }
        assert!(ai_crawler(Some("Mozilla/5.0 (compatible; GPTBot/1.2; +https://openai.com/gptbot)")));
        assert!(!ai_crawler(Some("Mozilla/5.0 (X11; Linux x86_64) Firefox/140.0")));
        assert!(!ai_crawler(None));
        // A search engine is never an AI crawler here: it is let alone.
        assert!(!ai_crawler(Some("Mozilla/5.0 (compatible; Googlebot/2.1)")) && !ai_crawler(Some("bingbot/2.0")));
    }

    #[test]
    fn settings() {
        let m = maze("");
        assert_eq!((m.show, m.depth, m.robots, m.ban), (Show::Suspects, 4, true, false));
        assert_eq!(m.prefix().len(), 12);
        assert!(m.robots_lines().contains(&format!("Disallow: {}", m.prefix())));
        let m = maze("show = 'everyone'\ndepth = 2\nrobots = false\nban = true");
        assert_eq!((m.show, m.depth, m.robots, m.ban), (Show::Everyone, 2, false, true));
        let parse = |t: &str| toml::from_str::<RawMaze>(t).map_err(|e| e.to_string()).and_then(|r| r.parse(b"k", "s"));
        assert!(parse("depth = 0").is_err());
        assert!(parse("show = 'nobody'").is_err());
        // Each site, and each secret, has its maze somewhere else.
        assert_ne!(maze("").prefix(), toml::from_str::<RawMaze>("").unwrap().parse(b"secret", "blog").unwrap().prefix());
        assert_ne!(maze("").prefix(), toml::from_str::<RawMaze>("").unwrap().parse(b"other", "shop").unwrap().prefix());
    }

    #[test]
    fn links_lead_in_and_on() {
        let m = maze("");
        let client = ip("198.51.100.7");
        let shown = m.links(b"/products", client);
        assert!(shown.starts_with("<div hidden aria-hidden=\"true\">") && shown.matches("rel=\"nofollow\" tabindex=\"-1\"").count() == 2);
        // Not the same links on every page of the site.
        assert_ne!(shown, m.links(b"/about", client));
        assert_eq!(shown, m.links(b"/products", client));
        let mut at = hrefs(&shown).remove(0);
        for depth in 1..=6 {
            let page = m.page(&at, client).unwrap().unwrap();
            assert_eq!((page.depth, page.own), (depth, true));
            let html = m.render(&page, client);
            assert_eq!(html, m.render(&page, client), "a page is the same every time");
            assert!(html.contains("noindex, nofollow") && html.contains("<h1>"));
            let next = hrefs(&html);
            assert_eq!(next.len(), LINKS);
            assert!(next.iter().all(|l| l.starts_with(m.prefix())));
            at = next[depth as usize % LINKS].clone();
        }
    }

    #[test]
    fn whose_page_it_is() {
        let m = maze("");
        let at = hrefs(&m.links(b"/", ip("198.51.100.7"))).remove(0);
        // The same network is the same client; another is served, not counted.
        assert!(m.page(&at, ip("198.51.100.200")).unwrap().unwrap().own);
        assert!(!m.page(&at, ip("203.0.113.5")).unwrap().unwrap().own);
        // The way in is anyone's.
        assert_eq!(m.page(m.prefix(), ip("203.0.113.5")), Some(Some(Page { depth: 0, seed: "0".repeat(SEED_LEN), own: true })));
        // Not in the maze at all, and in it but not koru's.
        assert_eq!(m.page("/products", ip("198.51.100.7")), None);
        let mut forged = at.clone().into_bytes();
        let depth_digit = m.prefix().len() + 1;
        forged[depth_digit] = b'9';
        assert_eq!(m.page(std::str::from_utf8(&forged).unwrap(), ip("198.51.100.7")), Some(None));
        assert_eq!(m.page(&format!("{}zz", m.prefix()), ip("198.51.100.7")), Some(None));
        assert_eq!(m.page(&at.to_uppercase(), ip("198.51.100.7")), None);
        assert_eq!(m.page(&format!("{}{}", m.prefix(), at[m.prefix().len()..].to_uppercase()), ip("198.51.100.7")), Some(None));
    }

    #[test]
    fn visitors() {
        let state = State::default();
        let a = ip("198.51.100.7");
        assert!((0..PAGES_A_MINUTE).all(|_| state.may_have_page("shop", a)));
        assert!(!state.may_have_page("shop", a));
        assert!(state.may_have_page("shop", ip("203.0.113.5")));
        assert!(state.worth_an_event("shop", a));
        assert!(!state.worth_an_event("shop", a));
        assert!(!state.worth_an_event("shop", ip("198.51.100.8")), "one network, one client");
        assert!(state.worth_an_event("blog", a));
    }
}
