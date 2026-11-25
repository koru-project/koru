//! User-defined rules: block, allow or log requests by what they look like.
//!
//! Rules are checked in the order they are written; the first `block` or
//! `allow` that matches decides. A rule matches when all of its conditions do.

use std::net::IpAddr;

use koru_engine::decode::url_decode;
use regex::bytes::Regex;
use serde::Deserialize;

use crate::access::policy::{IpSet, PathPattern};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Action {
    /// Refuse the request.
    Block,
    /// Forward it without inspection.
    Allow,
    /// Record an event and carry on.
    Log,
}

/// A rule as written in the configuration file.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawRule {
    name: String,
    action: Action,
    status: Option<u16>,
    path: Option<String>,
    #[serde(default)]
    methods: Vec<String>,
    #[serde(default)]
    ip: Vec<String>,
    #[serde(default)]
    not_ip: Vec<String>,
    #[serde(default)]
    country: Vec<String>,
    #[serde(default)]
    not_country: Vec<String>,
    #[serde(default)]
    when: Vec<RawWhen>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawWhen {
    field: String,
    contains: Option<String>,
    equals: Option<String>,
    prefix: Option<String>,
    suffix: Option<String>,
    regex: Option<String>,
    exists: Option<bool>,
    #[serde(default)]
    not: bool,
}

/// The part of a request a condition looks at.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Field {
    Path,
    /// The whole query string, decoded.
    Query,
    /// One query parameter, decoded.
    QueryParam(String),
    Header(String),
    Cookie(String),
    Host,
    Body,
    /// The JA4 fingerprint of the client's TLS hello; none over plain HTTP.
    Ja4,
}

impl Field {
    fn parse(s: &str) -> Result<Self, String> {
        let lower = s.to_ascii_lowercase();
        let named = |prefix: &str| lower.strip_prefix(prefix).filter(|n| !n.is_empty()).map(str::to_string);
        Ok(match lower.as_str() {
            "path" => Self::Path,
            "query" => Self::Query,
            "host" => Self::Host,
            "body" => Self::Body,
            "ja4" => Self::Ja4,
            _ => {
                if let Some(n) = named("header:") {
                    Self::Header(n)
                } else if let Some(n) = s.get(6..).filter(|_| lower.starts_with("query:")).filter(|n| !n.is_empty()) {
                    // Parameter and cookie names keep their case.
                    Self::QueryParam(n.to_string())
                } else if let Some(n) = s.get(7..).filter(|_| lower.starts_with("cookie:")).filter(|n| !n.is_empty()) {
                    Self::Cookie(n.to_string())
                } else {
                    return Err(format!("unknown field {s:?} (use path, query, query:<name>, header:<name>, cookie:<name>, host or body)"));
                }
            }
        })
    }
}

#[derive(Debug)]
enum Test {
    Contains(Vec<u8>),
    Equals(Vec<u8>),
    Prefix(Vec<u8>),
    Suffix(Vec<u8>),
    Regex(Regex),
    Exists(bool),
}

/// One condition on a request: a field, a test, and whether it is turned
/// round. Rules and routes both take them.
#[derive(Debug)]
pub struct When {
    field: Field,
    test: Test,
    negate: bool,
}

impl When {
    pub fn parse(w: RawWhen) -> Result<Self, String> {
        let field = Field::parse(&w.field)?;
        let text = |s: String| s.to_ascii_lowercase().into_bytes();
        let mut tests: Vec<Test> = Vec::new();
        tests.extend(w.contains.map(|s| Test::Contains(text(s))));
        tests.extend(w.equals.map(|s| Test::Equals(text(s))));
        tests.extend(w.prefix.map(|s| Test::Prefix(text(s))));
        tests.extend(w.suffix.map(|s| Test::Suffix(text(s))));
        if let Some(re) = w.regex {
            tests.push(Test::Regex(Regex::new(&re).map_err(|e| format!("regex {re:?}: {e}"))?));
        }
        tests.extend(w.exists.map(Test::Exists));
        if tests.len() != 1 {
            return Err(format!("condition on {:?} needs exactly one of contains, equals, prefix, suffix, regex, exists", w.field));
        }
        Ok(When { field, test: tests.remove(0), negate: w.not })
    }

    /// For a route: the fields known when a route is chosen. The body is
    /// not there yet, and the connection's details are the client's, not
    /// the request's.
    pub fn for_route(w: RawWhen) -> Result<Self, String> {
        let when = Self::parse(w)?;
        if matches!(when.field, Field::Body | Field::Ja4) {
            return Err("a route's condition is on path, query, query:<name>, header:<name>, cookie:<name> or host".into());
        }
        Ok(when)
    }

    /// Whether the request meets it; `path` is what the `path` field sees.
    pub fn holds(&self, view: &View<'_>, path: &[u8]) -> bool {
        self.test.matches(&self.values(view, path)) != self.negate
    }
}

/// A validated rule.
#[derive(Debug)]
pub struct Rule {
    pub name: String,
    pub action: Action,
    /// Status for a block; the site's `block_status` when unset.
    pub status: Option<u16>,
    path: Option<PathPattern>,
    /// For block and log rules: the pattern lowercased, matched against the
    /// normalised path.
    path_loose: Option<(Vec<u8>, bool)>,
    methods: Vec<String>,
    ip: IpSet,
    not_ip: IpSet,
    /// Two-letter codes; the client must be in one of these countries.
    country: Vec<String>,
    /// The client must not be in any of these countries.
    not_country: Vec<String>,
    when: Vec<When>,
}

/// What a rule can see of a request.
pub struct View<'a> {
    pub method: &'a str,
    /// Path and query exactly as received.
    pub target: &'a [u8],
    pub host: &'a str,
    pub headers: &'a http::HeaderMap,
    /// The buffered part of the body; empty for bodies that are streamed.
    pub body: &'a [u8],
    pub client: Option<IpAddr>,
    /// The client's country, when it is known.
    pub country: Option<&'a str>,
    /// The JA4 fingerprint of the connection's TLS hello.
    pub ja4: Option<&'a str>,
}

/// The path as the server behind us is likely to resolve it: decoded,
/// `\` as `/`, `.` and `..` applied, repeated slashes removed, lowercased.
/// Used for block rules, so that `/Admin`, `/%61dmin` and `/x/../admin` are
/// all still `/admin`.
pub fn normalise_path(raw: &[u8]) -> Vec<u8> {
    normalise(raw, true)
}

/// [`normalise_path`], with or without lowercasing.
pub fn normalise(raw: &[u8], lowercase: bool) -> Vec<u8> {
    let decoded = url_decode(raw, false).unwrap_or_else(|| raw.to_vec());
    let mut segments: Vec<&[u8]> = Vec::new();
    let unified: Vec<u8> = decoded
        .iter()
        .map(|&b| match b {
            b'\\' => b'/',
            _ if lowercase => b.to_ascii_lowercase(),
            _ => b,
        })
        .collect();
    for seg in unified.split(|&b| b == b'/') {
        // `;params` after a segment are ignored by Java servers.
        let seg = seg.split(|&b| b == b';').next().unwrap_or(seg);
        match seg {
            b"" | b"." => {}
            b".." => {
                segments.pop();
            }
            s => segments.push(s),
        }
    }
    let mut out = Vec::with_capacity(unified.len());
    for seg in &segments {
        out.push(b'/');
        out.extend_from_slice(seg);
    }
    if out.is_empty() || (unified.ends_with(b"/") && !out.ends_with(b"/")) {
        out.push(b'/');
    }
    out
}

fn lower(v: &[u8]) -> Vec<u8> {
    v.to_ascii_lowercase()
}

impl Test {
    /// Text comparisons ignore ASCII case; a regex decides for itself.
    fn matches(&self, values: &[Vec<u8>]) -> bool {
        match self {
            Self::Exists(want) => values.is_empty() != *want,
            Self::Regex(re) => values.iter().any(|v| re.is_match(v)),
            Self::Contains(n) => values.iter().any(|v| {
                let v = lower(v);
                n.is_empty() || v.windows(n.len()).any(|w| w == &n[..])
            }),
            Self::Equals(n) => values.iter().any(|v| lower(v) == *n),
            Self::Prefix(n) => values.iter().any(|v| lower(v).starts_with(n)),
            Self::Suffix(n) => values.iter().any(|v| lower(v).ends_with(n)),
        }
    }
}

fn query_of(target: &[u8]) -> &[u8] {
    target.iter().position(|&b| b == b'?').map_or(&[][..], |i| &target[i + 1..])
}

fn decode(v: &[u8]) -> Vec<u8> {
    url_decode(v, true).unwrap_or_else(|| v.to_vec())
}

impl When {
    fn values(&self, view: &View<'_>, path: &[u8]) -> Vec<Vec<u8>> {
        match &self.field {
            Field::Path => vec![path.to_vec()],
            Field::Query => {
                let q = query_of(view.target);
                if q.is_empty() { vec![] } else { vec![decode(q)] }
            }
            Field::QueryParam(name) => query_of(view.target)
                .split(|&b| b == b'&')
                .filter_map(|pair| {
                    let (k, v) = match pair.iter().position(|&b| b == b'=') {
                        Some(i) => (&pair[..i], &pair[i + 1..]),
                        None => (pair, &[][..]),
                    };
                    (decode(k) == name.as_bytes()).then(|| decode(v))
                })
                .collect(),
            Field::Header(name) => view.headers.get_all(name.as_str()).iter().map(|v| v.as_bytes().to_vec()).collect(),
            Field::Cookie(name) => view
                .headers
                .get_all(http::header::COOKIE)
                .iter()
                .flat_map(|h| h.as_bytes().split(|&b| b == b';'))
                .filter_map(|part| {
                    let part = part.trim_ascii();
                    let i = part.iter().position(|&b| b == b'=')?;
                    (&part[..i] == name.as_bytes()).then(|| part[i + 1..].to_vec())
                })
                .collect(),
            Field::Host => vec![view.host.as_bytes().to_vec()],
            Field::Ja4 => view.ja4.map(|f| vec![f.as_bytes().to_vec()]).unwrap_or_default(),
            Field::Body => {
                if view.body.is_empty() { vec![] } else { vec![view.body.to_vec()] }
            }
        }
    }
}

impl Rule {
    pub fn parse(raw: RawRule, block_status_ok: impl Fn(u16) -> bool, feeds: &crate::access::feeds::Feeds) -> Result<Self, String> {
        let name = raw.name.trim().to_string();
        if name.is_empty() {
            return Err("a rule needs a name".into());
        }
        let err = |msg: String| format!("rule {name:?}: {msg}");
        if let Some(s) = raw.status {
            if raw.action != Action::Block {
                return Err(err("status only applies to action = \"block\"".into()));
            }
            if !block_status_ok(s) {
                return Err(err("status must be a 4xx or 5xx status".into()));
            }
        }
        let path = raw.path.as_deref().map(PathPattern::parse).transpose().map_err(err)?;
        let path_loose = raw.path.as_deref().map(|p| match p.strip_suffix('*') {
            Some(prefix) => (prefix.to_ascii_lowercase().into_bytes(), true),
            None => (p.to_ascii_lowercase().into_bytes(), false),
        });
        let methods: Vec<String> = raw.methods.iter().map(|m| m.to_ascii_uppercase()).collect();
        // A feed may only make a rule match more: never decide who skips
        // inspection (allow), nor, through `not_ip`, match everyone while
        // it is empty.
        let feeds_in = |list: &[String]| list.iter().any(|e| e.starts_with("feed:"));
        if feeds_in(&raw.not_ip) {
            return Err(err("not_ip: feeds are not taken here; a feed that failed to load would match every client".into()));
        }
        if raw.action == Action::Allow && feeds_in(&raw.ip) {
            return Err(err("ip: an allow rule does not take feeds; a remote list should not decide who skips inspection".into()));
        }
        let ip = IpSet::parse_with(&raw.ip, feeds).map_err(|e| err(format!("ip: {e}")))?;
        let not_ip = IpSet::parse_with(&raw.not_ip, feeds).map_err(|e| err(format!("not_ip: {e}")))?;
        let country = crate::access::geo::parse_countries(&raw.country).map_err(|e| err(format!("country: {e}")))?;
        let not_country = crate::access::geo::parse_countries(&raw.not_country).map_err(|e| err(format!("not_country: {e}")))?;
        let when = raw.when.into_iter().map(When::parse).collect::<Result<Vec<_>, _>>().map_err(err)?;
        if path.is_none() && methods.is_empty() && ip.is_empty() && not_ip.is_empty() && country.is_empty() && not_country.is_empty() && when.is_empty() {
            return Err(err("has no conditions and would match every request".into()));
        }
        Ok(Self { name, action: raw.action, status: raw.status, path, path_loose, methods, ip, not_ip, country, not_country, when })
    }

    /// Whether the rule needs to know where clients are.
    pub fn uses_country(&self) -> bool {
        !self.country.is_empty() || !self.not_country.is_empty()
    }

    pub fn matches(&self, view: &View<'_>) -> bool {
        let raw_path = view.target.split(|&b| b == b'?').next().unwrap_or(view.target);
        // The two actions err in opposite directions. An allow rule must not
        // be reachable by spelling a path oddly, so it matches the raw path
        // strictly. A block rule must not be avoidable that way, so it
        // matches the normalised path.
        let normal = normalise_path(raw_path);
        if self.action == Action::Allow {
            if let Some(p) = &self.path
                && !p.matches(raw_path)
            {
                return false;
            }
        } else if let Some((text, prefix)) = &self.path_loose {
            let hit = if *prefix { normal.starts_with(text) } else { normal == *text || normal.strip_suffix(b"/") == Some(&text[..]) };
            if !hit {
                return false;
            }
        }
        if !self.methods.is_empty() && !self.methods.iter().any(|m| m == view.method) {
            return false;
        }
        if !self.ip.is_empty() && !view.client.is_some_and(|ip| self.ip.contains(ip)) {
            return false;
        }
        if view.client.is_some_and(|ip| self.not_ip.contains(ip)) {
            return false;
        }
        // A client whose country is unknown is in no country.
        if !self.country.is_empty() && !view.country.is_some_and(|c| self.country.iter().any(|x| x == c)) {
            return false;
        }
        if view.country.is_some_and(|c| self.not_country.iter().any(|x| x == c)) {
            return false;
        }
        let path_for_fields: &[u8] = if self.action == Action::Allow { raw_path } else { &normal };
        self.when.iter().all(|w| w.holds(view, path_for_fields))
    }
}

/// The first rule that decides the request, after recording `log` matches.
pub fn evaluate<'r>(rules: &'r [Rule], view: &View<'_>, mut on_log: impl FnMut(&'r Rule)) -> Option<&'r Rule> {
    for rule in rules {
        if rule.matches(view) {
            match rule.action {
                Action::Log => on_log(rule),
                Action::Block | Action::Allow => return Some(rule),
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rules(toml_text: &str) -> Vec<Rule> {
        #[derive(Deserialize)]
        struct Doc {
            rule: Vec<RawRule>,
        }
        let doc: Doc = toml::from_str(toml_text).unwrap();
        doc.rule.into_iter().map(|r| Rule::parse(r, |s| (400..600).contains(&s), &Default::default()).unwrap()).collect()
    }

    fn view<'a>(method: &'a str, target: &'a str, headers: &'a http::HeaderMap, body: &'a [u8], client: &str) -> View<'a> {
        View { method, target: target.as_bytes(), host: "example.com", headers, body, client: client.parse().ok(), country: None, ja4: None }
    }

    fn decide(rules: &[Rule], v: &View<'_>) -> Option<(Action, String)> {
        evaluate(rules, v, |_| {}).map(|r| (r.action, r.name.clone()))
    }

    #[test]
    fn path_normalisation() {
        for (raw, want) in [
            ("/admin", "/admin"),
            ("/Admin/", "/admin/"),
            ("/%61dmin", "/admin"),
            ("/x/../admin", "/admin"),
            ("//admin", "/admin"),
            ("/./admin", "/admin"),
            ("/admin;jsessionid=1/users", "/admin/users"),
            ("\\admin", "/admin"),
            ("/", "/"),
            ("/../..", "/"),
        ] {
            assert_eq!(String::from_utf8(normalise_path(raw.as_bytes())).unwrap(), want, "{raw}");
        }
    }

    #[test]
    fn block_rules_cannot_be_dodged() {
        let r = rules(
            r#"
[[rule]]
name = "admin is internal"
action = "block"
path = "/admin/*"
not_ip = ["10.0.0.0/8"]
"#,
        );
        let h = http::HeaderMap::new();
        for target in ["/admin/users", "/ADMIN/users", "/%61dmin/users", "/x/../admin/users", "//admin/users", "/admin;x/users"] {
            assert_eq!(decide(&r, &view("GET", target, &h, b"", "203.0.113.1")).map(|d| d.0), Some(Action::Block), "{target}");
        }
        assert_eq!(decide(&r, &view("GET", "/admin/users", &h, b"", "10.1.2.3")), None);
        assert_eq!(decide(&r, &view("GET", "/administrator", &h, b"", "203.0.113.1")), None);
    }

    #[test]
    fn allow_rules_cannot_be_borrowed() {
        let r = rules(
            r#"
[[rule]]
name = "health check"
action = "allow"
path = "/health"
"#,
        );
        let h = http::HeaderMap::new();
        assert_eq!(decide(&r, &view("GET", "/health", &h, b"", "1.1.1.1")).map(|d| d.0), Some(Action::Allow));
        for target in ["/Health", "/health/../admin", "/%68ealth", "//health", "/health;x"] {
            assert_eq!(decide(&r, &view("GET", target, &h, b"", "1.1.1.1")), None, "{target}");
        }
    }

    #[test]
    fn conditions() {
        let r = rules(
            r#"
[[rule]]
name = "no scripted logins"
action = "block"
status = 429
path = "/login"
methods = ["post"]
[[rule.when]]
field = "header:user-agent"
regex = "(?i)^(curl|python-requests)"

[[rule]]
name = "debug flag"
action = "block"
[[rule.when]]
field = "query:debug"
exists = true

[[rule]]
name = "api needs a token"
action = "block"
path = "/api/*"
[[rule.when]]
field = "header:authorization"
exists = false

[[rule]]
name = "legacy export"
action = "log"
[[rule.when]]
field = "body"
contains = "EXPORT_ALL"
"#,
        );
        let mut curl = http::HeaderMap::new();
        curl.insert("user-agent", "curl/8.5".parse().unwrap());
        let mut browser = http::HeaderMap::new();
        browser.insert("user-agent", "Mozilla/5.0".parse().unwrap());
        browser.insert("authorization", "Bearer x".parse().unwrap());

        let d = evaluate(&r, &view("POST", "/login", &curl, b"", "1.1.1.1"), |_| {}).unwrap();
        assert_eq!((d.name.as_str(), d.status), ("no scripted logins", Some(429)));
        assert_eq!(decide(&r, &view("GET", "/login", &curl, b"", "1.1.1.1")), None);
        assert_eq!(decide(&r, &view("POST", "/login", &browser, b"", "1.1.1.1")), None);
        assert_eq!(decide(&r, &view("GET", "/x?a=1&debug=", &browser, b"", "1.1.1.1")).unwrap().1, "debug flag");
        assert_eq!(decide(&r, &view("GET", "/x?%64ebug=1", &browser, b"", "1.1.1.1")).unwrap().1, "debug flag");
        assert_eq!(decide(&r, &view("GET", "/api/items", &curl, b"", "1.1.1.1")).unwrap().1, "api needs a token");
        assert_eq!(decide(&r, &view("GET", "/api/items", &browser, b"", "1.1.1.1")), None);

        let mut logged = Vec::new();
        let d = evaluate(&r, &view("POST", "/x", &browser, b"mode=export_all", "1.1.1.1"), |rule| logged.push(rule.name.clone()));
        assert!(d.is_none());
        assert_eq!(logged, ["legacy export"]);
    }

    #[test]
    fn countries() {
        let r = rules("[[rule]]\nname='abroad'\naction='block'\npath='/admin/*'\nnot_country=['tr','DE']\n[[rule]]\nname='watch'\naction='block'\ncountry=['RU']\n");
        assert!(r[0].uses_country());
        let h = http::HeaderMap::new();
        let from = |target: &'static str, country: Option<&'static str>| {
            let mut v = view("GET", target, &h, b"", "203.0.113.9");
            v.country = country;
            decide(&r, &v).map(|d| d.1)
        };
        assert_eq!(from("/admin/x", Some("US")).as_deref(), Some("abroad"));
        assert_eq!(from("/admin/x", Some("TR")), None);
        assert_eq!(from("/admin/x", None).as_deref(), Some("abroad"), "an unknown country is not one of the listed ones");
        assert_eq!(from("/", Some("RU")).as_deref(), Some("watch"));
        assert_eq!(from("/", Some("US")), None);
        assert_eq!(from("/", None), None);
        let bad: RawRule = toml::from_str("name='x'\naction='block'\ncountry=['Russia']").unwrap();
        assert!(Rule::parse(bad, |_| true, &Default::default()).unwrap_err().contains("two-letter"));
    }

    #[test]
    fn rejects_bad_rules() {
        let parse = |text: &str| {
            #[derive(Deserialize)]
            struct Doc {
                rule: Vec<RawRule>,
            }
            let doc: Doc = toml::from_str(text).unwrap();
            Rule::parse(doc.rule.into_iter().next().unwrap(), |s| (400..600).contains(&s), &Default::default()).unwrap_err()
        };
        assert!(parse("[[rule]]\nname=\"x\"\naction=\"block\"\n").contains("no conditions"));
        assert!(parse("[[rule]]\nname=\"x\"\naction=\"allow\"\nstatus=403\npath=\"/a\"\n").contains("status only applies"));
        assert!(parse("[[rule]]\nname=\"x\"\naction=\"block\"\n[[rule.when]]\nfield=\"nope\"\ncontains=\"a\"\n").contains("unknown field"));
        assert!(parse("[[rule]]\nname=\"x\"\naction=\"block\"\n[[rule.when]]\nfield=\"path\"\n").contains("exactly one"));
        assert!(parse("[[rule]]\nname=\"x\"\naction=\"block\"\n[[rule.when]]\nfield=\"path\"\nregex=\"(\"\n").contains("regex"));
    }
}
