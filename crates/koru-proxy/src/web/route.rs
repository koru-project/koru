//! What a site does with a request besides inspecting it: routes by path,
//! redirects, path rewrites and header changes.

use std::collections::BTreeMap;

use http::{HeaderName, HeaderValue};
use serde::Deserialize;

use std::sync::Arc;
use std::time::Duration;

use crate::access::auth::{BasicAuth, RawBasicAuth};
use crate::web::files::Files;
use crate::access::forward::{ForwardAuth, RawRouteForwardAuth};
use crate::upstreams::pool::Pool;

/// `[[site.route]]` as written in the file.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawRoute {
    /// Exact, a prefix (`/api/*`), or with `*` inside it: one or more
    /// characters of one segment.
    #[serde(default)]
    pub path: String,
    /// Instead of `path`: a regular expression the path must match.
    pub path_regex: Option<String>,
    /// Only requests with one of these methods; any when empty.
    #[serde(default)]
    pub methods: Vec<String>,
    /// Only requests that meet every one of these: a header, query
    /// parameter, cookie or host.
    #[serde(default)]
    pub when: Vec<crate::access::rules::RawWhen>,
    #[serde(default)]
    pub upstreams: Vec<crate::upstreams::pool::RawUpstream>,
    /// How this route's own upstreams are checked, when not as the site's.
    pub health_check: Option<crate::upstreams::pool::RawRouteHealthCheck>,
    /// How requests are shared among this route's own upstreams.
    pub balance: Option<crate::upstreams::balance::RawBalance>,
    /// When a request an upstream failed is sent to another, here.
    pub retry: Option<crate::upstreams::retry::RawRetry>,
    pub strip_prefix: Option<String>,
    pub rewrite: Option<String>,
    pub redirect: Option<String>,
    pub redirect_status: Option<u16>,
    pub root: Option<String>,
    pub index: Option<Vec<String>>,
    pub fallback: Option<String>,
    /// List directories that have no index file.
    #[serde(default)]
    pub browse: bool,
    /// Serve `file.br`, `file.zst` or `file.gz` when it is there and the
    /// client accepts it.
    #[serde(default)]
    pub precompressed: bool,
    /// Texts replaced in the HTML pages of `root`, or in what the
    /// upstream answers.
    #[serde(default)]
    pub substitute: BTreeMap<String, String>,
    /// Replace every occurrence, not only the first.
    pub substitute_all: Option<bool>,
    /// Keep its answers in the cache, or not; the site's choice when absent.
    pub cache: Option<bool>,
    pub basic_auth: Option<RawBasicAuth>,
    pub forward_auth: Option<RawRouteForwardAuth>,
    pub upstream_tls_verify: Option<bool>,
    pub mode: Option<crate::config::Mode>,
    /// The browser challenge here: "off", "suspicious" or "always".
    pub challenge: Option<crate::access::challenge::Mode>,
    pub inspect_body: Option<bool>,
    /// Compress this route's answers, or not, whatever the site says.
    pub compress: Option<bool>,
    pub connect_timeout_secs: Option<u64>,
    pub read_timeout_secs: Option<u64>,
    pub write_timeout_secs: Option<u64>,
    pub max_body_size: Option<RawSize>,
    pub log_query: Option<bool>,
    pub log_path: Option<LogPath>,
    pub rate_limit: Option<crate::config::RawRateLimits>,
    #[serde(default)]
    pub request_headers: BTreeMap<String, String>,
    #[serde(default)]
    pub response_headers: BTreeMap<String, String>,
}

/// The parts of a request that templates can refer to.
#[derive(Debug, Clone, Copy)]
pub struct Target<'a> {
    pub scheme: &'a str,
    pub host: &'a str,
    /// The path as the client sent it.
    pub path: &'a [u8],
    /// The query string without its `?`.
    pub query: Option<&'a [u8]>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Part {
    Text(Vec<u8>),
    Scheme,
    Host,
    Path,
    Query,
    /// The path, and `?query` when there is one.
    Uri,
}

/// Text with `{scheme}`, `{host}`, `{path}`, `{query}` and `{uri}` in it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Template {
    parts: Vec<Part>,
    /// The template says what the query string is.
    sets_query: bool,
}

impl Template {
    fn parse(s: &str, allowed: &[&str]) -> Result<Self, String> {
        let mut parts = Vec::new();
        let mut rest = s;
        while let Some(open) = rest.find('{') {
            let Some(len) = rest[open..].find('}') else {
                return Err(format!("{s:?}: `{{` without `}}`"));
            };
            let name = &rest[open + 1..open + len];
            if !allowed.contains(&name) {
                return Err(format!("{s:?}: unknown placeholder {{{name}}} (known: {})", allowed.iter().map(|a| format!("{{{a}}}")).collect::<Vec<_>>().join(", ")));
            }
            if open > 0 {
                parts.push(Part::Text(rest.as_bytes()[..open].to_vec()));
            }
            parts.push(match name {
                "scheme" => Part::Scheme,
                "host" => Part::Host,
                "path" => Part::Path,
                "query" => Part::Query,
                _ => Part::Uri,
            });
            rest = &rest[open + len + 1..];
        }
        if !rest.is_empty() {
            parts.push(Part::Text(rest.as_bytes().to_vec()));
        }
        let sets_query = parts.iter().any(|p| match p {
            Part::Text(t) => t.contains(&b'?'),
            Part::Query | Part::Uri => true,
            _ => false,
        });
        Ok(Self { parts, sets_query })
    }

    pub fn render(&self, t: &Target<'_>) -> Vec<u8> {
        let mut out = Vec::new();
        for part in &self.parts {
            match part {
                Part::Text(text) => out.extend_from_slice(text),
                Part::Scheme => out.extend_from_slice(t.scheme.as_bytes()),
                Part::Host => out.extend_from_slice(t.host.as_bytes()),
                Part::Path => out.extend_from_slice(t.path),
                Part::Query => out.extend_from_slice(t.query.unwrap_or_default()),
                Part::Uri => {
                    out.extend_from_slice(t.path);
                    if let Some(q) = t.query {
                        out.push(b'?');
                        out.extend_from_slice(q);
                    }
                }
            }
        }
        out
    }
}

/// Answer with a redirect instead of forwarding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Redirect {
    to: Template,
    pub status: u16,
}

impl Redirect {
    pub fn parse(to: &str, status: Option<u16>) -> Result<Self, String> {
        let status = status.unwrap_or(302);
        if !matches!(status, 301 | 302 | 303 | 307 | 308) {
            return Err(format!("redirect_status must be 301, 302, 303, 307 or 308, not {status}"));
        }
        let template = Template::parse(to, &["scheme", "host", "path", "query", "uri"])?;
        // Where the redirect leads must be fixed by the configuration, not
        // by the request: `/{path}` would let `//evil.example` through as
        // a link to another site. Check the template's shape with the
        // request's parts marked.
        const VARIABLE: char = '\u{1}';
        let mut shape = String::new();
        for part in &template.parts {
            match part {
                Part::Text(t) => shape.push_str(&String::from_utf8_lossy(t)),
                Part::Scheme => shape.push_str("https"),
                Part::Host => shape.push_str("host.invalid"),
                Part::Path | Part::Uri => {
                    shape.push('/');
                    shape.push(VARIABLE);
                }
                Part::Query => shape.push(VARIABLE),
            }
        }
        let fixed = if let Some(rest) = shape.strip_prefix('/') {
            !rest.starts_with(['/', '\\', VARIABLE])
        } else if let Some(rest) = shape.strip_prefix("https://").or_else(|| shape.strip_prefix("http://")) {
            let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
            !authority.is_empty() && !authority.contains([VARIABLE, '@', '\\'])
        } else {
            false
        };
        if !fixed {
            return Err(format!("redirect {to:?} must start with https://name, http://name or a path such as /new"));
        }
        Ok(Self { to: template, status })
    }

    /// The `Location` value, unless the request cannot be put in a header.
    pub fn location(&self, t: &Target<'_>) -> Option<HeaderValue> {
        HeaderValue::from_bytes(&self.to.render(t)).ok()
    }
}

/// Changes to the path sent to the upstream.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Rewrite {
    strip_prefix: Option<Vec<u8>>,
    to: Option<Template>,
}

impl Rewrite {
    pub fn parse(strip_prefix: Option<&str>, rewrite: Option<&str>) -> Result<Self, String> {
        if let Some(p) = strip_prefix
            && (!p.starts_with('/') || p.len() < 2 || p.contains(['*', '?', '#']))
        {
            return Err(format!("strip_prefix {p:?} must be a path such as /api"));
        }
        let to = match rewrite {
            Some(r) if !r.starts_with('/') => return Err(format!("rewrite {r:?} must start with /")),
            Some(r) => Some(Template::parse(r, &["path", "query"])?),
            None => None,
        };
        Ok(Self { strip_prefix: strip_prefix.map(|p| p.trim_end_matches('/').as_bytes().to_vec()), to })
    }

    pub fn is_noop(&self) -> bool {
        self.strip_prefix.is_none() && self.to.is_none()
    }

    /// The request target for the upstream. `None` when the path does not
    /// literally start with the prefix to strip (it was written in some
    /// encoded form), in which case the request is refused rather than guessed at.
    pub fn apply(&self, path: &[u8], query: Option<&[u8]>) -> Option<Vec<u8>> {
        let mut path = path;
        if let Some(prefix) = &self.strip_prefix {
            let rest = path.strip_prefix(&prefix[..])?;
            if !rest.is_empty() && rest[0] != b'/' {
                return None;
            }
            path = if rest.is_empty() { b"/" } else { rest };
        }
        let mut out = match &self.to {
            Some(t) => {
                let out = t.render(&Target { scheme: "", host: "", path, query });
                if t.sets_query {
                    return Some(out);
                }
                out
            }
            None => path.to_vec(),
        };
        if let Some(q) = query {
            out.push(b'?');
            out.extend_from_slice(q);
        }
        Some(out)
    }
}

/// Headers that describe one connection; rewriting them breaks the proxy.
const UNTOUCHABLE: &[&str] = &["connection", "content-length", "transfer-encoding", "upgrade", "te", "trailer", "keep-alive", "proxy-connection"];

/// What `{nonce}` stands for in response headers and in `substitute`.
pub const NONCE: &str = "{nonce}";

/// A response's nonce: 128 bits from the system's random source, as 32 hex
/// digits. Made when first asked for, and the same for the whole response,
/// so that the header and the page agree. Never reused for another one.
#[derive(Debug, Default)]
pub struct Nonce(std::sync::OnceLock<String>);

impl Nonce {
    pub fn get(&self) -> &str {
        self.0.get_or_init(|| {
            let mut bytes = [0u8; 16];
            // No random source: nothing koru does would be safe. As for
            // session keys, there is no fallback.
            getrandom::fill(&mut bytes).expect("the system's random source");
            bytes.iter().map(|b| format!("{b:02x}")).collect()
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Value {
    Fixed(HeaderValue),
    /// Has `{nonce}` in it.
    WithNonce(String),
}

/// Headers to set (or, with an empty value, remove).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HeaderOps(Vec<(HeaderName, String, Option<Value>)>);

impl HeaderOps {
    /// Request headers: fixed values.
    pub fn parse(map: &BTreeMap<String, String>) -> Result<Self, String> {
        Self::parse_as(map, false)
    }

    /// Response headers: a value may carry the response's `{nonce}`.
    pub fn parse_response(map: &BTreeMap<String, String>) -> Result<Self, String> {
        Self::parse_as(map, true)
    }

    fn parse_as(map: &BTreeMap<String, String>, response: bool) -> Result<Self, String> {
        let mut ops = Vec::new();
        for (name, value) in map {
            let parsed: HeaderName = name.parse().map_err(|_| format!("{name:?} is not a header name"))?;
            if UNTOUCHABLE.contains(&parsed.as_str()) {
                return Err(format!("the {name} header belongs to the connection and cannot be changed"));
            }
            let fixed = HeaderValue::from_str(value).map_err(|_| format!("{name}: {value:?} is not a header value"))?;
            let value = match value {
                v if v.is_empty() => None,
                v if v.contains(NONCE) && response => Some(Value::WithNonce(v.clone())),
                v if v.contains(NONCE) => return Err(format!("{name}: {NONCE} is for response headers")),
                _ => Some(Value::Fixed(fixed)),
            };
            ops.push((parsed, name.clone(), value));
        }
        Ok(Self(ops))
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Whether a value carries the response's nonce.
    pub fn uses_nonce(&self) -> bool {
        self.0.iter().any(|(_, _, v)| matches!(v, Some(Value::WithNonce(_))))
    }

    /// A page koru writes itself, with the nonce on its `<style>` when the
    /// site's headers carry one: a policy that allows styles only by nonce
    /// would otherwise strip the page bare.
    pub fn sign_styles(&self, page: String, nonce: &Nonce) -> String {
        if self.uses_nonce() { page.replacen("<style>", &format!("<style nonce=\"{}\">", nonce.get()), 1) } else { page }
    }

    pub fn apply_request(&self, h: &mut pingora::http::RequestHeader) -> pingora::Result<()> {
        for (name, written, value) in &self.0 {
            match value {
                Some(Value::Fixed(v)) => h.insert_header(written.clone(), v.clone())?,
                // Refused when the file was read.
                Some(Value::WithNonce(_)) => {}
                None => {
                    h.remove_header(name);
                }
            }
        }
        Ok(())
    }

    pub fn apply_response(&self, h: &mut pingora::http::ResponseHeader, nonce: &Nonce) -> pingora::Result<()> {
        for (name, written, value) in &self.0 {
            match value {
                Some(Value::Fixed(v)) => h.insert_header(written.clone(), v.clone())?,
                Some(Value::WithNonce(v)) => h.insert_header(written.clone(), v.replace(NONCE, nonce.get()))?,
                None => {
                    h.remove_header(name);
                }
            }
        }
        Ok(())
    }
}

/// `substitute`: texts replaced in the HTML pages a directory serves, or
/// in what an upstream answers (`web::rewrite`): each once, at its first
/// occurrence, or every time with `substitute_all`. A replacement may
/// carry `{nonce}`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Substitute {
    pairs: Vec<(Vec<u8>, String)>,
    pub all: bool,
}

impl Substitute {
    pub fn parse(map: &BTreeMap<String, String>) -> Result<Self, String> {
        for (find, with) in map {
            if find.is_empty() {
                return Err("substitute: the text to replace must not be empty".into());
            }
            // A replacement that contains its own placeholder, or another's,
            // would make the result depend on the order.
            if map.keys().any(|k| with.contains(k.as_str())) {
                return Err(format!("substitute: the replacement for {find:?} contains a text to replace"));
            }
        }
        Ok(Self { pairs: map.iter().map(|(find, with)| (find.clone().into_bytes(), with.clone())).collect(), all: false })
    }

    /// Replace every occurrence, not only the first.
    pub fn every_time(mut self, all: bool) -> Self {
        self.all = all;
        self
    }

    pub fn is_empty(&self) -> bool {
        self.pairs.is_empty()
    }

    /// The texts and their replacements for one answer, `{nonce}` filled in.
    pub fn pairs(&self, nonce: &Nonce) -> Vec<(Vec<u8>, Vec<u8>)> {
        self.pairs.iter().map(|(find, with)| (find.clone(), with.replace(NONCE, nonce.get()).into_bytes())).collect()
    }

    pub fn apply(&self, page: Vec<u8>, nonce: &Nonce) -> Vec<u8> {
        match crate::web::rewrite::Rewriter::new(self.pairs(nonce), self.all) {
            Some(mut r) => r.feed(&page, true).to_vec(),
            None => page,
        }
    }
}

/// How much of a request's path is written to logs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum LogPath {
    /// As requested.
    #[default]
    Full,
    /// Only the route it fell under (`/share/*`), not what followed: for
    /// paths that carry ids or keys.
    Prefix,
}

/// Which paths a route is for: `/login`, `/api/*`, or a regular expression.
#[derive(Debug, Clone)]
pub struct RoutePath {
    /// `path_regex`: decides alone when set.
    regex: Option<regex::bytes::Regex>,
    text: Vec<u8>,
    prefix: bool,
    /// A `path` with `*` inside it, as the expression that matches it.
    wild: Option<regex::bytes::Regex>,
}

impl RoutePath {
    pub fn parse(s: &str) -> Result<Self, String> {
        if !s.starts_with('/') {
            return Err(format!("path {s:?} must start with /"));
        }
        let (text, prefix) = match s.strip_suffix('*') {
            Some(p) => (p, true),
            None => (s, false),
        };
        if s.contains("**") {
            return Err(format!("path {s:?}: `**` means nothing more than `*`; a `*` never crosses a `/`, and at the end of the path it means everything below"));
        }
        // Inside the path a `*` is one or more characters of one segment:
        // `/files/*/collab`, `/*-wasm/app.js`. Matched as a regular
        // expression, in time linear in the path.
        let wild = if text.contains('*') {
            let literal = |t: &str| t.split('*').map(regex::escape).collect::<Vec<_>>().join("[^/]+");
            let re = match (prefix, text.strip_suffix('/')) {
                (false, _) => format!("(?s-u)^{}$", literal(text)),
                // `/a/*/b/*` is also for `/a/x/b` itself.
                (true, Some(dir)) if !dir.is_empty() => format!("(?s-u)^{}(?:/|$)", literal(dir)),
                (true, _) => format!("(?s-u)^{}", literal(text)),
            };
            Some(regex::bytes::RegexBuilder::new(&re).size_limit(1 << 20).build().map_err(|e| format!("path {s:?}: {e}"))?)
        } else {
            None
        };
        Ok(Self { regex: None, text: text.as_bytes().to_vec(), prefix, wild })
    }

    /// A route for the paths a regular expression matches. Rust's regex
    /// engine takes time linear in the path, whatever the expression: a
    /// path cannot be written to stall it. It matches anywhere in the path
    /// unless anchored with `^` and `$`.
    pub fn parse_regex(re: &str) -> Result<Self, String> {
        if re.trim().is_empty() {
            return Err("path_regex must not be empty".into());
        }
        let regex = regex::bytes::RegexBuilder::new(re).size_limit(1 << 20).build().map_err(|e| format!("path_regex {re:?}: {e}"))?;
        Ok(Self { regex: Some(regex), text: re.as_bytes().to_vec(), prefix: false, wild: None })
    }

    /// Match the path as the upstream will read it (see [`canonical_path`]).
    pub fn matches(&self, canonical: &[u8]) -> bool {
        if let Some(re) = self.regex.as_ref().or(self.wild.as_ref()) {
            return re.is_match(canonical);
        }
        match (self.prefix, canonical.strip_prefix(self.text.as_slice())) {
            (false, rest) => rest == Some(&b""[..]),
            (true, Some(_)) => true,
            // `/api/*` is also for `/api` itself.
            (true, None) => self.text.strip_suffix(b"/").is_some_and(|dir| !dir.is_empty() && dir == canonical),
        }
    }

    /// The pattern as written: `/login`, `/api/*`, or `~` and the
    /// regular expression.
    pub fn pattern(&self) -> String {
        if self.regex.is_some() {
            return format!("~{}", String::from_utf8_lossy(&self.text));
        }
        format!("{}{}", String::from_utf8_lossy(&self.text), if self.prefix { "*" } else { "" })
    }

    fn covers_prefix(&self, prefix: &[u8]) -> bool {
        // A prefix to strip is literal text, before any `*` of the path;
        // a regular expression has no such text.
        self.regex.is_none() && !prefix.contains(&b'*') && self.text.strip_prefix(prefix).is_some_and(|rest| rest.is_empty() || rest[0] == b'/')
    }
}

/// The path with percent-encoding undone, `.` and `..` applied and repeated
/// slashes removed, so that `/a/../api/x` and `/%61pi/x` are routed as what
/// they are. Case is kept.
pub fn canonical_path(raw: &[u8]) -> Vec<u8> {
    crate::access::rules::normalise(raw, false)
}

/// One `[[site.route]]`: part of a site handled differently.
#[derive(Debug)]
pub struct Route {
    pub path: RoutePath,
    /// Methods it takes; any when empty.
    pub methods: Vec<String>,
    /// Texts replaced in what its upstream answers; the site's when absent.
    pub proxy_substitute: Option<Substitute>,
    /// Cached or not; the site's choice when absent.
    pub cache: Option<bool>,
    /// Conditions on the request beyond its path, all of which must hold.
    pub when: Vec<crate::access::rules::When>,
    /// Its own upstreams; the site's when absent.
    pub pool: Option<Pool>,
    /// A directory to serve instead of forwarding.
    pub files: Option<Files>,
    /// Its own user names and passwords; the site's when absent.
    pub basic_auth: Option<Arc<BasicAuth>>,
    /// Its own forward authentication: `Some(None)` switches the site's off here.
    pub forward_auth: Option<Option<Arc<ForwardAuth>>>,
    /// Whether an HTTPS upstream's certificate is checked; the site's setting when absent.
    pub upstream_tls_verify: Option<bool>,
    /// Inspection for this route (off, detect, block); the site's when absent.
    pub mode: Option<crate::config::Mode>,
    /// When clients are challenged here; as the site says when absent.
    pub challenge: Option<crate::access::challenge::Mode>,
    /// Whether request bodies are held and inspected; the site's setting when absent.
    pub inspect_body: Option<bool>,
    pub compress: Option<bool>,
    /// Timeouts for this route's upstream; `Some(None)` is "no limit".
    pub connect_timeout: Option<Duration>,
    pub read_timeout: Option<Option<Duration>>,
    pub write_timeout: Option<Option<Duration>>,
    /// Largest request body, in bytes; `Some(None)` is "no limit".
    pub max_body_size: Option<Option<u64>>,
    pub log_query: Option<bool>,
    pub log_path: Option<LogPath>,
    /// Its own request limits, instead of the site's; none: the site's.
    pub rate_limits: Vec<Arc<crate::access::policy::RateLimit>>,
    /// Its own terms for sending a failed request to another upstream.
    pub retry: Option<crate::upstreams::retry::Retry>,
    pub rewrite: Rewrite,
    pub redirect: Option<Redirect>,
    pub request_headers: HeaderOps,
    pub response_headers: HeaderOps,
}

impl Route {
    pub fn parse(raw: RawRoute, pool: Option<Pool>) -> Result<Self, String> {
        let (path, label) = match (raw.path.is_empty(), raw.path_regex.as_deref()) {
            (false, None) => (RoutePath::parse(&raw.path)?, raw.path.clone()),
            (true, Some(re)) => (RoutePath::parse_regex(re)?, format!("~{re}")),
            (false, Some(_)) => return Err(format!("route {}: give `path` or `path_regex`, not both", raw.path)),
            // Chosen by method or a header alone: every path.
            (true, None) if !raw.methods.is_empty() || !raw.when.is_empty() => (RoutePath::parse("/*")?, "/*".to_string()),
            (true, None) => return Err("a route needs a `path` (or a `path_regex`, `methods` or `when`)".into()),
        };
        let at = |e: String| format!("route {label}: {e}");
        let methods: Vec<String> = raw.methods.iter().map(|m| m.trim().to_ascii_uppercase()).collect();
        if methods.iter().any(|m| m.is_empty() || !m.bytes().all(|b| b.is_ascii_alphabetic())) {
            return Err(at("methods must be method names such as GET or POST".into()));
        }
        let when = raw.when.iter().cloned().map(crate::access::rules::When::for_route).collect::<Result<Vec<_>, _>>().map_err(at)?;
        let redirect = raw.redirect.as_deref().map(|r| Redirect::parse(r, raw.redirect_status)).transpose().map_err(at)?;
        if redirect.is_none() && raw.redirect_status.is_some() {
            return Err(at("redirect_status needs redirect".into()));
        }
        let rewrite = Rewrite::parse(raw.strip_prefix.as_deref(), raw.rewrite.as_deref()).map_err(at)?;
        if redirect.is_some() && (pool.is_some() || raw.root.is_some() || !rewrite.is_noop() || !raw.request_headers.is_empty() || !raw.response_headers.is_empty()) {
            return Err(at("a redirect answers by itself; upstreams, root, rewrites and headers do not apply".into()));
        }
        if raw.root.is_some() && pool.is_some() {
            return Err(at("give the route upstreams or a root, not both".into()));
        }
        if raw.root.is_none() && (raw.index.is_some() || raw.fallback.is_some()) {
            return Err(at("index and fallback need root".into()));
        }
        if raw.root.is_some() && !raw.request_headers.is_empty() {
            return Err(at("request_headers do not apply to files".into()));
        }
        if raw.precompressed && raw.root.is_none() {
            return Err(at("precompressed is for the files of `root`; this route has none".into()));
        }
        if (!raw.substitute.is_empty() || raw.substitute_all.is_some()) && redirect.is_some() {
            return Err(at("a redirect answers by itself; substitute does not apply".into()));
        }
        if raw.browse && raw.root.is_none() {
            return Err(at("browse lists the directories of `root`; this route has none".into()));
        }
        if raw.cache == Some(true) && (raw.root.is_some() || redirect.is_some()) {
            return Err(at("cache keeps what upstreams answer; this route sends nothing to one".into()));
        }
        let retry = raw.retry.as_ref().map(crate::upstreams::retry::RawRetry::parse).transpose().map_err(at)?;
        if retry.is_some() && (raw.root.is_some() || redirect.is_some()) {
            return Err(at("retry is for requests sent to upstreams; this route sends none".into()));
        }
        let substitute = Substitute::parse(&raw.substitute).map_err(at)?.every_time(raw.substitute_all.unwrap_or(false));
        // Proxied answers on this route: its own texts, when it has them.
        let proxy_substitute = (raw.root.is_none() && !substitute.is_empty()).then(|| substitute.clone());
        let files = raw.root.as_deref().map(|root| Files::parse_with(root, raw.index.as_deref(), raw.fallback.as_deref(), raw.browse)).transpose().map_err(at)?.map(|f| f.with(substitute, raw.precompressed));
        let basic_auth = raw.basic_auth.map(BasicAuth::parse).transpose().map_err(|e| at(format!("basic_auth: {e}")))?.map(Arc::new);
        let forward_auth = match raw.forward_auth {
            None => None,
            Some(RawRouteForwardAuth::Switch(false)) => Some(None),
            Some(RawRouteForwardAuth::Switch(true)) => return Err(at("forward_auth = true says nothing; give it a table with `url`, or leave it out to use the site's".into())),
            Some(RawRouteForwardAuth::Settings(settings)) => Some(Some(Arc::new(ForwardAuth::parse(settings).map_err(|e| at(format!("forward_auth: {e}")))?))),
        };
        if let Some(prefix) = &rewrite.strip_prefix
            && !path.covers_prefix(prefix)
        {
            return Err(at(format!("strip_prefix {:?} is not the start of the route's path", String::from_utf8_lossy(prefix))));
        }
        Ok(Self {
            path,
            pool,
            retry,
            files,
            basic_auth,
            forward_auth,
            upstream_tls_verify: raw.upstream_tls_verify,
            mode: raw.mode,
            challenge: raw.challenge,
            inspect_body: raw.inspect_body,
            compress: raw.compress,
            connect_timeout: match raw.connect_timeout_secs {
                Some(0) => return Err(at("connect_timeout_secs must be at least 1".into())),
                other => other.map(Duration::from_secs),
            },
            read_timeout: raw.read_timeout_secs.map(|s| Some(s).filter(|&s| s > 0).map(Duration::from_secs)),
            write_timeout: raw.write_timeout_secs.map(|s| Some(s).filter(|&s| s > 0).map(Duration::from_secs)),
            max_body_size: raw.max_body_size.as_ref().map(RawSize::bytes).transpose().map_err(|e| at(format!("max_body_size: {e}")))?.map(|n| Some(n).filter(|&n| n > 0)),
            log_query: raw.log_query,
            log_path: raw.log_path,
            rate_limits: raw.rate_limit.as_ref().map(crate::config::RawRateLimits::build).transpose().map_err(at)?.unwrap_or_default().into_iter().map(Arc::new).collect(),
            rewrite,
            redirect,
            methods,
            when,
            proxy_substitute,
            cache: raw.cache,
            request_headers: HeaderOps::parse(&raw.request_headers).map_err(|e| at(format!("request_headers: {e}")))?,
            response_headers: HeaderOps::parse_response(&raw.response_headers).map_err(|e| at(format!("response_headers: {e}")))?,
        })
    }
}

/// A size in bytes: a number, or text such as `"10MB"`.
#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub enum RawSize {
    Bytes(u64),
    Text(String),
}

impl RawSize {
    pub fn bytes(&self) -> Result<u64, String> {
        match self {
            Self::Bytes(n) => Ok(*n),
            Self::Text(s) => {
                let t = s.trim().to_ascii_lowercase();
                let digits = t.trim_end_matches(|c: char| c.is_ascii_alphabetic()).trim();
                let scale: u64 = match t[digits.len()..].trim() {
                    "" | "b" => 1,
                    "k" | "kb" => 1 << 10,
                    "m" | "mb" => 1 << 20,
                    "g" | "gb" => 1 << 30,
                    _ => return Err(format!("{s:?} is not a size; write bytes or e.g. \"10MB\"")),
                };
                digits.parse::<u64>().ok().and_then(|n| n.checked_mul(scale)).ok_or_else(|| format!("{s:?} is not a size; write bytes or e.g. \"10MB\""))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn target<'a>(path: &'a str, query: Option<&'a str>) -> Target<'a> {
        Target { scheme: "http", host: "www.example.com", path: path.as_bytes(), query: query.map(str::as_bytes) }
    }

    #[test]
    fn nonces_and_substitutions() {
        let (a, b) = (Nonce::default(), Nonce::default());
        assert_eq!(a.get().len(), 32);
        assert!(a.get().bytes().all(|c| c.is_ascii_hexdigit()));
        assert_eq!(a.get(), a.get());
        assert_ne!(a.get(), b.get());

        let map = |pairs: &[(&str, &str)]| pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect::<BTreeMap<_, _>>();
        let csp = map(&[("Content-Security-Policy", "style-src 'self' 'nonce-{nonce}'"), ("X-Env", "prod")]);
        let ops = HeaderOps::parse_response(&csp).unwrap();
        assert!(ops.uses_nonce());
        let mut resp = pingora::http::ResponseHeader::build(200, None).unwrap();
        ops.apply_response(&mut resp, &a).unwrap();
        assert_eq!(resp.headers["content-security-policy"], format!("style-src 'self' 'nonce-{}'", a.get()).as_str());
        assert!(HeaderOps::parse(&csp).unwrap_err().contains("response headers"));
        assert!(!HeaderOps::parse_response(&map(&[("X-Env", "prod")])).unwrap().uses_nonce());
        assert_eq!(ops.sign_styles("<style>a</style><style>b</style>".into(), &a), format!("<style nonce=\"{}\">a</style><style>b</style>", a.get()));

        // Each text once, at its first occurrence; the same nonce as the header.
        let sub = Substitute::parse(&map(&[("__NONCE__", "{nonce}"), ("__ENV__", "prod")])).unwrap();
        let page = sub.apply(b"<meta content=\"__NONCE__\"><p>__ENV__ __NONCE__</p>".to_vec(), &a);
        assert_eq!(String::from_utf8(page).unwrap(), format!("<meta content=\"{}\"><p>prod __NONCE__</p>", a.get()));
        assert_eq!(sub.apply(b"nothing here".to_vec(), &a), b"nothing here");
        assert!(Substitute::parse(&map(&[("", "x")])).unwrap_err().contains("empty"));
        assert!(Substitute::parse(&map(&[("A", "xBx"), ("B", "y")])).unwrap_err().contains("contains"));
        assert!(Substitute::default().is_empty());
    }

    #[test]
    fn redirects() {
        let r = Redirect::parse("https://example.com{uri}", Some(301)).unwrap();
        assert_eq!(r.location(&target("/a", Some("b=1"))).unwrap(), "https://example.com/a?b=1");
        assert_eq!(r.location(&target("/a", None)).unwrap(), "https://example.com/a");
        assert_eq!(Redirect::parse("/new{path}", None).unwrap().status, 302);
        assert_eq!(Redirect::parse("https://{host}/x?{query}", None).unwrap().location(&target("/a", Some("q"))).unwrap(), "https://www.example.com/x?q");
        assert!(Redirect::parse("{scheme}://{host}/maintenance", None).is_ok());
        assert!(Redirect::parse("/", None).is_ok());
        // Nothing that lets the request choose the site it is sent to.
        for bad in ["{path}", "/{path}", "//{path}", "https://{path}", "https://", "example.com", "/\\{path}", "{uri}"] {
            assert!(Redirect::parse(bad, None).is_err(), "{bad}");
        }
        assert!(Redirect::parse("/x", Some(200)).unwrap_err().contains("redirect_status"));
        assert!(Redirect::parse("/x{nope}", None).unwrap_err().contains("unknown placeholder"));
        assert!(Redirect::parse("/x{path", None).is_err());
        // A path that cannot be a header value gives no redirect.
        assert!(r.location(&Target { scheme: "http", host: "a", path: b"/a\nb", query: None }).is_none());
    }

    #[test]
    fn rewrites() {
        let strip = Rewrite::parse(Some("/api/"), None).unwrap();
        assert_eq!(strip.apply(b"/api/users", Some(b"p=1")).unwrap(), b"/users?p=1");
        assert_eq!(strip.apply(b"/api", None).unwrap(), b"/");
        assert_eq!(strip.apply(b"/apix", None), None);
        assert_eq!(strip.apply(b"/%61pi/users", None), None);
        let both = Rewrite::parse(Some("/old"), Some("/v2{path}")).unwrap();
        assert_eq!(both.apply(b"/old/a", Some(b"x")).unwrap(), b"/v2/a?x");
        let fixed = Rewrite::parse(None, Some("/index.php?route={path}&{query}")).unwrap();
        assert_eq!(fixed.apply(b"/a", Some(b"x=1")).unwrap(), b"/index.php?route=/a&x=1");
        assert!(Rewrite::parse(Some("api"), None).is_err());
        assert!(Rewrite::parse(Some("/"), None).is_err());
        assert!(Rewrite::parse(None, Some("v2")).is_err());
        assert!(Rewrite::parse(None, Some("/{host}")).is_err());
        assert!(Rewrite::default().is_noop());
    }

    #[test]
    fn route_paths() {
        let api = RoutePath::parse("/api/*").unwrap();
        assert!(api.matches(&canonical_path(b"/api/users")));
        assert!(api.matches(&canonical_path(b"/%61pi/users")));
        assert!(api.matches(&canonical_path(b"/x/../api//users")));
        assert!(!api.matches(&canonical_path(b"/api/../admin")));
        assert!(!api.matches(&canonical_path(b"/API/users")), "case matters");
        assert!(api.matches(&canonical_path(b"/api")), "the directory itself");
        assert!(!api.matches(&canonical_path(b"/apix")));
        assert!(!RoutePath::parse("/*").unwrap().matches(b""));
        assert!(RoutePath::parse("/api*").unwrap().matches(b"/api"));
        let exact = RoutePath::parse("/login").unwrap();
        assert!(exact.matches(b"/login") && !exact.matches(b"/login/x"));
        assert!(RoutePath::parse("api").is_err() && RoutePath::parse("/a/x*/b").is_ok() && RoutePath::parse("/a/**/b").is_err());
        // A regular expression in place of a path.
        let re = RoutePath::parse_regex(r"^/api/v[0-9]+/files/[^/]+/(collab|presence)/ws$").unwrap();
        assert!(re.matches(b"/api/v2/files/9f2c/collab/ws") && re.matches(b"/api/v10/files/x/presence/ws"));
        assert!(!re.matches(b"/api/v2/files/9f2c/content") && !re.matches(b"/x/api/v2/files/9f2c/collab/ws"));
        assert_eq!(re.pattern(), r"~^/api/v[0-9]+/files/[^/]+/(collab|presence)/ws$");
        assert!(RoutePath::parse_regex(r"\.php$").unwrap().matches(b"/index.php"), "unanchored: anywhere in the path");
        assert!(RoutePath::parse_regex("(").unwrap_err().contains("path_regex"));
        assert!(RoutePath::parse_regex(" ").is_err());
        // `*` inside a path: exactly one segment.
        let ws = RoutePath::parse("/api/v1/drive/files/*/collab/ws").unwrap();
        assert!(ws.matches(b"/api/v1/drive/files/9f2c/collab/ws"));
        assert!(!ws.matches(b"/api/v1/drive/files/9f2c/collab/ws/more"), "exact at the end");
        assert!(!ws.matches(b"/api/v1/drive/files//collab/ws"), "an empty segment is not one");
        assert!(!ws.matches(b"/api/v1/drive/files/a/b/collab/ws"), "one segment, not two");
        assert!(!ws.matches(b"/api/v1/drive/files/9f2c/collab"));
        assert_eq!(ws.pattern(), "/api/v1/drive/files/*/collab/ws");
        // `*` as part of a segment: one or more characters, never a `/`.
        let wasm = RoutePath::parse("/*-wasm/*").unwrap();
        assert!(wasm.matches(b"/crypto-wasm/mod.wasm") && wasm.matches(b"/a-wasm/b/c") && wasm.matches(b"/a-wasm"));
        assert!(!wasm.matches(b"/-wasm/x") && !wasm.matches(b"/a/b-wasm/x") && !wasm.matches(b"/a-wasmx/y") && !wasm.matches(b"/assets/a-wasm"));
        let js = RoutePath::parse("/assets/*.js").unwrap();
        assert!(js.matches(b"/assets/app.js") && js.matches(b"/assets/a.b.js"));
        assert!(!js.matches(b"/assets/.js") && !js.matches(b"/assets/x/app.js") && !js.matches(b"/assets/app.jsx") && !js.matches(b"/assets/app.js/"));
        let two = RoutePath::parse("/v*/users/*-*").unwrap();
        assert!(two.matches(b"/v2/users/a-b") && two.matches(b"/v2/users/a-b-c") && !two.matches(b"/v/users/a-b") && !two.matches(b"/v2/users/ab"));
        // The last `*` is "everything below", which may be nothing.
        assert!(two.matches(b"/v2/users/a-"));
        // Dots and other punctuation are themselves.
        assert!(!RoutePath::parse("/a.b/*/c").unwrap().matches(b"/aXb/1/c"));
        assert!(RoutePath::parse("/a/*/b/*").unwrap().matches(b"/a/1/b") && RoutePath::parse("/pre*/x*").unwrap().matches(b"/prefix/xyz/more"));
        assert!(RoutePath::parse("/a/**").unwrap_err().contains("**"));
        // ... and with everything below at the end.
        let shares = RoutePath::parse("/shares/*/files/*").unwrap();
        assert!(shares.matches(b"/shares/abc/files/x/y.txt") && shares.matches(b"/shares/abc/files/") && shares.matches(b"/shares/abc/files"));
        assert!(!shares.matches(b"/shares/abc/other/x") && !shares.matches(b"/shares/files/x"));
        let two = RoutePath::parse("/a/*/b/*/c").unwrap();
        assert!(two.matches(b"/a/1/b/2/c") && !two.matches(b"/a/1/b/c"));
    }

    fn raw(text: &str) -> RawRoute {
        toml::from_str(text).unwrap()
    }

    #[test]
    fn routes() {
        let r = Route::parse(raw("path='/api/*'\nstrip_prefix='/api'\n[response_headers]\nServer=''\nX-Frame-Options='DENY'"), None).unwrap();
        assert!(!r.rewrite.is_noop() && !r.response_headers.is_empty());
        let e = |t: &str| Route::parse(raw(t), None).unwrap_err();
        assert!(Route::parse(raw("path_regex='^/files/[^/]+/ws$'\nread_timeout_secs=3600"), None).unwrap().path.matches(b"/files/7/ws"));
        assert!(e("path='/a'\npath_regex='^/a$'").contains("not both"));
        assert!(e("mode='off'").contains("needs a `path`"));
        assert!(e("path_regex='^/api/'\nstrip_prefix='/api'").contains("strip_prefix"));
        assert!(e("path='/api/*'\nstrip_prefix='/other'").contains("not the start"));
        assert!(e("path='/a'\nredirect='/b'\nrewrite='/c'").contains("answers by itself"));
        assert!(e("path='/a'\nredirect_status=301").contains("needs redirect"));
        assert!(e("path='/a'\nfallback='/index.html'").contains("need root"));
        assert!(e("path='/a'\nroot='/nonexistent-koru'").contains("root"));
        assert!(e("path='/a'\nroot='/tmp'\nredirect='/b'").contains("answers by itself"));
        assert!(e("path='/a'\n[basic_auth]\nusers={}").contains("basic_auth"));
        assert!(e("path='/a'\nforward_auth=true").contains("says nothing"));
        assert!(e("path='/a'\nconnect_timeout_secs=0").contains("connect_timeout_secs"));
        let long = Route::parse(raw("path='/upload/*'\nmode='off'\ninspect_body=false\nread_timeout_secs=3600\nwrite_timeout_secs=0\nmax_body_size=0\nlog_query=false\nlog_path='prefix'"), None).unwrap();
        assert_eq!((long.read_timeout, long.write_timeout, long.max_body_size, long.inspect_body), (Some(Some(Duration::from_secs(3600))), Some(None), Some(None), Some(false)));
        assert_eq!((long.log_query, long.log_path, long.path.pattern()), (Some(false), Some(LogPath::Prefix), "/upload/*".to_string()));
        assert!(e("path='/a'\n[forward_auth]\nurl='nope'").contains("forward_auth"));
        assert!(matches!(Route::parse(raw("path='/a'\nforward_auth=false\nupstream_tls_verify=false"), None).unwrap(), Route { forward_auth: Some(None), upstream_tls_verify: Some(false), .. }));
        assert!(matches!(Route::parse(raw("path='/a'\n[forward_auth]\nurl='http://auth/check'"), None).unwrap().forward_auth, Some(Some(_))));
        assert!(Route::parse(raw("path='/a/*'\nroot='/tmp'\nstrip_prefix='/a'"), None).unwrap().files.is_some());
        assert!(Route::parse(raw("path='/a/*'\nroot='/tmp'\nupstreams=['http://x']"), Some(Pool::new(Vec::new()))).unwrap_err().contains("not both"));
        assert!(e("path='/a'\n[request_headers]\nConnection='close'").contains("belongs to the connection"));
        assert!(e("path='/a'\n[request_headers]\n'bad name'='x'").contains("not a header name"));
    }

    #[test]
    fn headers() {
        let ops = HeaderOps::parse(&BTreeMap::from([("X-Env".to_string(), "prod".to_string()), ("Server".to_string(), String::new())])).unwrap();
        let mut resp = pingora::http::ResponseHeader::build(200, None).unwrap();
        resp.insert_header("Server", "upstream").unwrap();
        resp.insert_header("x-env", "dev").unwrap();
        ops.apply_response(&mut resp, &Nonce::default()).unwrap();
        assert!(resp.headers.get("server").is_none());
        assert_eq!(resp.headers.get_all("x-env").iter().collect::<Vec<_>>(), ["prod"]);
    }

    #[test]
    fn sizes() {
        let size = |t: &str| toml::from_str::<BTreeMap<String, RawSize>>(&format!("v = {t}")).unwrap()["v"].bytes();
        assert_eq!(size("1048576"), Ok(1 << 20));
        assert_eq!(size("\"10MB\""), Ok(10 << 20));
        assert_eq!(size("\"512 k\""), Ok(512 << 10));
        assert_eq!(size("\"2GB\""), Ok(2 << 30));
        assert!(size("\"ten\"").is_err() && size("\"10XB\"").is_err() && size("\"99999999999GB\"").is_err());
    }
}
