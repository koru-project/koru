//! `[[site]]`: one protected site, as written and as run, and the table
//! that finds the site for a host name.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use serde::Deserialize;

use super::server::Server;
use super::{ConfigError, Mode, OnError, OversizeBody, RawTls, invalid};
use crate::access::auth::{BasicAuth, RawBasicAuth};
use crate::access::mtls::ClientCa;
use crate::access::policy::{Exclusion, IpSet, PathPattern, RateLimit};
use crate::access::rules::{RawRule, Rule};
use crate::certs::acme::AcmeSettings;
use crate::certs::tls::TlsFiles;
use crate::upstreams::pool::{HealthCheck, Pool, RawHealthCheck, RawRouteHealthCheck, RawUpstream};
use crate::web::files::{ErrorPages, Files};
use crate::web::route::{HeaderOps, RawRoute, RawSize, Redirect, Route, canonical_path};

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawRateLimit {
    requests: u32,
    window_secs: u64,
    /// With it, a token bucket: this many at once, then the steady rate.
    burst: Option<u32>,
    /// Limits with the same zone share one counter.
    zone: Option<String>,
    /// What is counted: "client" (default), "header:<name>",
    /// "cookie:<name>" or "query:<name>".
    key: Option<String>,
}

/// `rate_limit`: one limit, or a list of them that all apply (by address
/// and by API key, say).
#[derive(Debug, Deserialize)]
#[serde(untagged)]
pub enum RawRateLimits {
    One(RawRateLimit),
    Many(Vec<RawRateLimit>),
}

impl RawRateLimits {
    pub fn build(&self) -> Result<Vec<RateLimit>, String> {
        let list = match self {
            RawRateLimits::One(one) => std::slice::from_ref(one),
            RawRateLimits::Many(many) if many.is_empty() => return Err("rate_limit: an empty list limits nothing; leave it out".into()),
            RawRateLimits::Many(many) => many.as_slice(),
        };
        list.iter().map(RawRateLimit::build).collect()
    }
}

impl RawRateLimit {
    pub fn build(&self) -> Result<RateLimit, String> {
        if self.requests == 0 || self.window_secs == 0 || self.burst == Some(0) {
            return Err("rate_limit: requests, window_secs and burst must be at least 1".into());
        }
        if self.burst.is_some_and(|b| b > 1_000_000) {
            return Err("rate_limit: burst must be at most 1000000".into());
        }
        if self.zone.as_deref().is_some_and(|z| z.trim().is_empty()) {
            return Err("rate_limit: zone must not be empty".into());
        }
        let key = self.key.as_deref().map(crate::access::policy::LimitKey::parse).transpose()?.unwrap_or_default();
        Ok(RateLimit::new(self.requests, self.window_secs).with_burst(self.burst).in_zone(self.zone.clone()).by(key))
    }
}

/// The limits that share a counter, by zone name.
#[derive(Default)]
pub(crate) struct Zones(std::collections::HashMap<String, Arc<RateLimit>>);

impl Zones {
    /// The limit to use for `limit`: itself, or the one already made for
    /// its zone (which must say the same).
    pub(crate) fn share(&mut self, limit: Arc<RateLimit>) -> Result<Arc<RateLimit>, String> {
        let Some(zone) = limit.zone.clone() else { return Ok(limit) };
        match self.0.get(&zone) {
            Some(first) if first.same_terms(&limit) => Ok(first.clone()),
            Some(_) => Err(format!("rate_limit zone {zone:?} is given different requests, window_secs, burst or key in different places; a zone is one limit")),
            None => {
                self.0.insert(zone, limit.clone());
                Ok(limit)
            }
        }
    }
}


#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawExclusion {
    path: Option<String>,
    #[serde(default)]
    detectors: Vec<String>,
    #[serde(default)]
    locations: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RawSite {
    hosts: Vec<String>,
    #[serde(default)]
    upstreams: Vec<RawUpstream>,
    /// How requests are shared among the upstreams.
    balance: Option<crate::upstreams::balance::RawBalance>,
    /// When a request an upstream failed is sent to another.
    retry: Option<crate::upstreams::retry::RawRetry>,
    /// When a client refused too often is refused everything for a while.
    ban: Option<crate::access::ban::RawBan>,
    /// Paths nothing real answers, and what asking for one costs.
    trap: Option<crate::access::trap::RawTrap>,
    /// Links people do not see, into pages koru writes itself.
    maze: Option<crate::access::maze::RawMaze>,
    redirect: Option<String>,
    redirect_status: Option<u16>,
    #[serde(default = "default_connect_timeout")]
    connect_timeout_secs: u64,
    #[serde(default)]
    read_timeout_secs: u64,
    #[serde(default)]
    write_timeout_secs: u64,
    max_body_size: Option<RawSize>,
    health_check: Option<RawHealthCheck>,
    #[serde(default)]
    request_headers: std::collections::BTreeMap<String, String>,
    #[serde(default)]
    response_headers: std::collections::BTreeMap<String, String>,
    #[serde(default)]
    route: Vec<RawRoute>,
    root: Option<String>,
    index: Option<Vec<String>>,
    fallback: Option<String>,
    /// List directories that have no index file.
    #[serde(default)]
    browse: bool,
    /// Serve `file.br`, `file.zst` or `file.gz` when it is there.
    #[serde(default)]
    precompressed: bool,
    /// Texts replaced in the HTML pages of `root`, or in what the
    /// upstreams answer.
    #[serde(default)]
    substitute: std::collections::BTreeMap<String, String>,
    /// Replace every occurrence, not only the first.
    #[serde(default)]
    substitute_all: bool,
    /// The media types of upstream answers that are rewritten.
    substitute_types: Option<Vec<String>>,
    /// Keep answers the upstream marks cacheable in `[server.cache]`.
    #[serde(default)]
    cache: bool,
    #[serde(default)]
    compress: bool,
    #[serde(default)]
    error_pages: std::collections::BTreeMap<String, String>,
    block_contact: Option<String>,
    /// The browser challenge: "off" (default), "suspicious", "always", or a table.
    challenge: Option<crate::access::challenge::RawChallenge>,
    /// Keep whole requests on events: "off" (default), "detected", or a table.
    capture: Option<crate::observe::capture::RawCapture>,
    basic_auth: Option<RawBasicAuth>,
    forward_auth: Option<crate::access::forward::RawForwardAuth>,
    #[serde(default = "default_true")]
    upstream_tls_verify: bool,
    #[serde(default = "default_true")]
    inspect_body: bool,
    #[serde(default = "default_true")]
    log_query: bool,
    #[serde(default)]
    log_path: crate::web::route::LogPath,
    #[serde(default)]
    mode: Mode,
    #[serde(default)]
    on_error: OnError,
    #[serde(default = "default_body_limit")]
    body_inspect_limit: usize,
    #[serde(default)]
    oversize_body: OversizeBody,
    #[serde(default = "default_body_timeout")]
    body_timeout_secs: u64,
    #[serde(default = "default_threshold")]
    threshold: u32,
    #[serde(default = "default_block_status")]
    block_status: u16,
    #[serde(default = "default_methods")]
    allowed_methods: Vec<String>,
    #[serde(default)]
    ip_deny: Vec<String>,
    #[serde(default)]
    ip_allow: Vec<String>,
    #[serde(default)]
    ip_trust: Vec<String>,
    #[serde(default)]
    country_deny: Vec<String>,
    #[serde(default)]
    country_allow: Vec<String>,
    rate_limit: Option<RawRateLimits>,
    #[serde(default)]
    exclude: Vec<RawExclusion>,
    tls: Option<RawTls>,
    #[serde(default)]
    https_redirect: bool,
    client_ca: Option<String>,
    #[serde(default)]
    client_crl: Vec<String>,
    #[serde(default)]
    rule: Vec<RawRule>,
}


fn default_methods() -> Vec<String> {
    ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"].map(String::from).to_vec()
}

fn default_true() -> bool {
    true
}
fn default_connect_timeout() -> u64 {
    5
}
fn default_body_limit() -> usize {
    1 << 20
}
fn default_body_timeout() -> u64 {
    10
}
fn default_block_status() -> u16 {
    403
}
fn default_threshold() -> u32 {
    5
}


/// A client certificate authority's CA file and revocation list files.
type CaFiles = (String, Vec<String>);


/// A protected site: which hosts it answers for and how it is inspected.
#[derive(Debug)]
pub struct Site {
    pub name: String,
    /// The servers requests go to; none when the site only redirects.
    pub pool: Option<Pool>,
    /// Parts of the site handled differently, in the order they are tried.
    pub routes: Vec<Route>,
    /// Answer every request with a redirect.
    pub redirect: Option<Redirect>,
    pub connect_timeout: Duration,
    /// Longest wait for the upstream to send, or to take, the next piece.
    pub read_timeout: Option<Duration>,
    pub write_timeout: Option<Duration>,
    /// Largest request body accepted, in bytes.
    pub max_body_size: Option<u64>,
    pub health_check: Option<HealthCheck>,
    /// When a request an upstream failed is sent to another; a route may
    /// have its own.
    pub retry: Option<crate::upstreams::retry::Retry>,
    /// When a client refused too often is refused everything for a while.
    pub ban: Option<crate::access::ban::Settings>,
    /// Paths nothing real answers: koru answers them, and remembers who asked.
    pub trap: Option<crate::access::trap::Trap>,
    /// Links people do not see, into pages koru writes itself.
    pub maze: Option<crate::access::maze::Maze>,
    /// Headers set on what goes to the upstream, and on what comes back.
    pub request_headers: HeaderOps,
    pub response_headers: HeaderOps,
    /// Texts replaced in what the upstreams answer (a route may have its own).
    pub proxy_substitute: crate::web::route::Substitute,
    /// The media types of upstream answers that are rewritten.
    pub substitute_types: Vec<String>,
    /// Answers the upstream marks cacheable are kept (a route may say otherwise).
    pub cache: bool,
    /// A directory to serve instead of forwarding.
    pub files: Option<Files>,
    /// Compress responses for clients that accept it.
    pub compress: bool,
    /// The site's own pages for answers koru writes (blocks, 404, 502, …).
    pub error_pages: ErrorPages,
    /// User names and passwords asked for before anything is served.
    pub basic_auth: Option<Arc<BasicAuth>>,
    /// A service asked, per request, whether it may be served.
    pub forward_auth: Option<Arc<crate::access::forward::ForwardAuth>>,
    /// Whether an HTTPS upstream's certificate is checked.
    pub upstream_tls_verify: bool,
    /// Whether request bodies are held back and inspected.
    pub inspect_body: bool,
    /// Whether query strings are written to logs.
    pub log_query: bool,
    /// How much of the path is written to logs.
    pub log_path: crate::web::route::LogPath,
    pub mode: Mode,
    pub on_error: OnError,
    pub body_inspect_limit: usize,
    pub oversize_body: OversizeBody,
    pub body_timeout_secs: u64,
    pub threshold: u32,
    /// HTTP status sent when a request is blocked.
    pub block_status: u16,
    /// Who a blocked visitor should write to, on koru's own block page.
    pub block_contact: Option<String>,
    /// The browser challenge; a route may have a mode of its own.
    pub challenge: crate::access::challenge::Settings,
    /// Whole requests kept on events about what the engine found.
    pub capture: Option<crate::observe::capture::Capture>,
    /// Some part of the site has it on.
    pub has_challenge: bool,
    /// Upper-case method names; anything else gets 405.
    pub allowed_methods: Vec<String>,
    /// Clients refused outright.
    pub ip_deny: IpSet,
    /// When not empty, the only clients let in.
    pub ip_allow: IpSet,
    /// Clients that are neither inspected nor rate limited.
    pub ip_trust: IpSet,
    /// Two-letter codes of countries whose clients are refused.
    pub country_deny: Vec<String>,
    /// When not empty, the only countries let in.
    pub country_allow: Vec<String>,
    /// Every one of them must let a request through.
    pub rate_limits: Vec<Arc<RateLimit>>,
    pub exclusions: Vec<Exclusion>,
    /// Answer plain-HTTP requests with a redirect to HTTPS.
    pub https_redirect: bool,
    /// `tls = "on-demand"`: certificates fetched for names as they are asked for.
    pub on_demand_tls: bool,
    /// Only clients with a certificate from this authority get through.
    pub client_ca: Option<Arc<ClientCa>>,
    /// User-defined rules, in the order they are checked.
    pub rules: Vec<Rule>,
}

impl Site {
    /// The first route for a request path, as its index, looking at the
    /// path alone (for what is logged of a path; requests are routed by
    /// [`Self::route_of`]).
    pub fn route_for(&self, raw_path: &[u8]) -> Option<usize> {
        if self.routes.is_empty() {
            return None;
        }
        let path = canonical_path(raw_path);
        self.routes.iter().position(|r| r.path.matches(&path) && r.methods.is_empty() && r.when.is_empty())
    }

    /// The first route for a request: its path, and its method, headers,
    /// query and cookies where the route says.
    pub fn route_of(&self, req: &pingora::http::RequestHeader, host: &str) -> Option<usize> {
        if self.routes.is_empty() {
            return None;
        }
        let raw = req.raw_path();
        let raw_path = raw.split(|&b| b == b'?').next().unwrap_or(raw);
        let path = canonical_path(raw_path);
        let method = req.method.as_str();
        let view = crate::access::rules::View { method, target: raw, host, headers: &req.headers, body: &[], client: None, country: None, ja4: None };
        self.routes.iter().position(|r| r.path.matches(&path) && (r.methods.is_empty() || r.methods.iter().any(|m| m == method)) && r.when.iter().all(|w| w.holds(&view, &path)))
    }

    /// The upstreams of route `route`, or the site's own.
    pub fn pool(&self, route: Option<usize>) -> Option<&Pool> {
        route.and_then(|i| self.routes.get(i)).and_then(|r| r.pool.as_ref()).or(self.pool.as_ref())
    }

    /// The directory route `route` serves, or the site's own; none when
    /// the request is forwarded.
    pub fn files(&self, route: Option<usize>) -> Option<&Files> {
        match route.and_then(|i| self.routes.get(i)) {
            Some(r) if r.files.is_some() => r.files.as_ref(),
            Some(r) if r.pool.is_some() => None,
            _ => self.files.as_ref(),
        }
    }

    /// When a failed request is sent to another upstream on route `route`:
    /// the route's own terms, or the site's.
    pub fn retry(&self, route: Option<usize>) -> Option<&crate::upstreams::retry::Retry> {
        self.route(route).and_then(|r| r.retry.as_ref()).or(self.retry.as_ref())
    }

    /// The rate limit for route `route`: its own, or the site's.
    pub fn rate_limits(&self, route: Option<usize>) -> &[Arc<RateLimit>] {
        match self.route(route) {
            Some(r) if !r.rate_limits.is_empty() => &r.rate_limits,
            _ => &self.rate_limits,
        }
    }

    /// The forward authentication for route `route`: its own, none when
    /// the route opts out, or the site's.
    pub fn forward_auth(&self, route: Option<usize>) -> Option<&Arc<crate::access::forward::ForwardAuth>> {
        match route.and_then(|i| self.routes.get(i)).and_then(|r| r.forward_auth.as_ref()) {
            Some(own) => own.as_ref(),
            None => self.forward_auth.as_ref(),
        }
    }

    /// What is done with the engine's verdict on route `route`.
    pub fn mode(&self, route: Option<usize>) -> Mode {
        route.and_then(|i| self.routes.get(i)).and_then(|r| r.mode).unwrap_or(self.mode)
    }

    fn route(&self, route: Option<usize>) -> Option<&Route> {
        route.and_then(|i| self.routes.get(i))
    }

    /// When clients of `route` are challenged: the route's own mode, else the site's.
    pub fn challenge_mode(&self, route: Option<usize>) -> crate::access::challenge::Mode {
        self.route(route).and_then(|r| r.challenge).unwrap_or(self.challenge.mode)
    }

    /// Whether answers on `route` are compressed: the route's own setting,
    /// else the site's.
    pub fn compress(&self, route: Option<usize>) -> bool {
        self.route(route).and_then(|r| r.compress).unwrap_or(self.compress)
    }

    pub fn inspect_body(&self, route: Option<usize>) -> bool {
        self.route(route).and_then(|r| r.inspect_body).unwrap_or(self.inspect_body)
    }

    pub fn connect_timeout(&self, route: Option<usize>) -> Duration {
        self.route(route).and_then(|r| r.connect_timeout).unwrap_or(self.connect_timeout)
    }

    pub fn read_timeout(&self, route: Option<usize>) -> Option<Duration> {
        self.route(route).and_then(|r| r.read_timeout).unwrap_or(self.read_timeout)
    }

    pub fn write_timeout(&self, route: Option<usize>) -> Option<Duration> {
        self.route(route).and_then(|r| r.write_timeout).unwrap_or(self.write_timeout)
    }

    pub fn max_body_size(&self, route: Option<usize>) -> Option<u64> {
        self.route(route).and_then(|r| r.max_body_size).unwrap_or(self.max_body_size)
    }

    /// What of a request on route `route` may be written to logs: whether
    /// its query string may, and what stands in for its path when the
    /// path may not.
    pub fn log_privacy(&self, route: Option<usize>) -> (bool, Option<String>) {
        let r = self.route(route);
        let query = r.and_then(|r| r.log_query).unwrap_or(self.log_query);
        let path = match r.and_then(|r| r.log_path).unwrap_or(self.log_path) {
            crate::web::route::LogPath::Full => None,
            crate::web::route::LogPath::Prefix => Some(r.map_or_else(|| "/*".to_string(), |r| r.path.pattern())),
        };
        (query, path)
    }

    /// [`Self::log_privacy`] for a request path as it was sent. A path is
    /// under a route's privacy when it resolves to that route, and also
    /// when it only starts like it: `/share/<id>/../../x` is served as
    /// something else, but what was sent still has the id in it.
    pub fn log_privacy_of(&self, raw_path: &[u8]) -> (bool, Option<String>) {
        let (mut query, mut path) = self.log_privacy(self.route_for(raw_path));
        // Also with its percent-encoding undone, dot segments left alone.
        let decoded = koru_engine::decode::url_decode(raw_path, false);
        for (i, route) in self.routes.iter().enumerate() {
            if route.path.matches(raw_path) || decoded.as_deref().is_some_and(|d| route.path.matches(d)) {
                let (q, p) = self.log_privacy(Some(i));
                query &= q;
                path = path.or(p);
            }
        }
        (query, path)
    }

    pub fn upstream_tls_verify(&self, route: Option<usize>) -> bool {
        route.and_then(|i| self.routes.get(i)).and_then(|r| r.upstream_tls_verify).unwrap_or(self.upstream_tls_verify)
    }

    pub fn basic_auth(&self, route: Option<usize>) -> Option<&Arc<BasicAuth>> {
        route.and_then(|i| self.routes.get(i)).and_then(|r| r.basic_auth.as_ref()).or(self.basic_auth.as_ref())
    }

    /// What to pass to [`Self::pool`] to visit every pool once.
    pub fn pool_ids(&self) -> Vec<Option<usize>> {
        let routes = self.routes.iter().enumerate().filter(|(_, r)| r.pool.is_some()).map(|(i, _)| Some(i));
        self.pool.iter().map(|_| None).chain(routes).collect()
    }
}

/// Host-name routing table.
#[derive(Debug, Default)]
pub struct SiteTable {
    exact: HashMap<String, Arc<Site>>,
    /// `(".example.com", site)` for a `*.example.com` entry.
    wildcard: Vec<(String, Arc<Site>)>,
    default: Option<Arc<Site>>,
    /// Every site once, in file order.
    all: Vec<Arc<Site>>,
}

impl SiteTable {
    pub fn iter(&self) -> impl Iterator<Item = &Arc<Site>> {
        self.all.iter()
    }

    /// Find the site for a `Host` header value (port and case are ignored).
    pub fn lookup(&self, host: &str) -> Option<&Arc<Site>> {
        let host = normalize_host(host);
        if let Some(s) = self.exact.get(&host) {
            return Some(s);
        }
        // Longest suffix wins so `*.a.example.com` beats `*.example.com`.
        self.wildcard
            .iter()
            .filter(|(suffix, _)| host.len() > suffix.len() && host.ends_with(suffix.as_str()))
            .max_by_key(|(suffix, _)| suffix.len())
            .map(|(_, s)| s)
            .or(self.default.as_ref())
    }

    pub fn len(&self) -> usize {
        self.exact.len() + self.wildcard.len() + usize::from(self.default.is_some())
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Lowercase a host and drop any port, keeping IPv6 literals intact.
pub fn normalize_host(host: &str) -> String {
    let host = host.trim().trim_end_matches('.');
    let without_port = if let Some(rest) = host.strip_prefix('[') {
        rest.split(']').next().unwrap_or(rest)
    } else {
        match host.rsplit_once(':') {
            Some((h, p)) if !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) => h,
            _ => host,
        }
    };
    without_port.to_ascii_lowercase()
}


/// What reading a site needs to know of the rest of the file.
pub(super) struct World<'a> {
    pub server: &'a Server,
    pub acme: Option<&'a AcmeSettings>,
    /// Certificates are proved through DNS.
    pub dns: bool,
    /// The names of the engine's detectors, for exclusions.
    pub detectors: &'a [&'static str],
}

/// What the sites add up to, one after the other.
#[derive(Default)]
pub(super) struct Gathered {
    /// Certificate files, and certificates to get.
    pub tls: Vec<TlsFiles>,
    pub zones: Zones,
    /// Each authority (CA file and revocation lists) is loaded once.
    pub cas: Vec<(CaFiles, Arc<ClientCa>)>,
    /// No site so far takes clients without a certificate.
    pub every_site_requires: bool,
    /// Upstream host names, to resolve ahead of use.
    pub upstream_names: Vec<String>,
}

/// Check site number `i` of the file. With the site come its hosts, as written.
pub(super) fn build(rs: RawSite, i: usize, world: &World<'_>, gathered: &mut Gathered) -> Result<(Arc<Site>, Vec<String>), ConfigError> {
    let label = rs.hosts.first().cloned().unwrap_or_else(|| format!("#{}", i + 1));
    if rs.hosts.is_empty() {
        return invalid(format!("site {label}: hosts must not be empty"));
    }
    let at = |e: String| ConfigError::Invalid(format!("site {label}: {e}"));
    let redirect = rs.redirect.as_deref().map(|r| Redirect::parse(r, rs.redirect_status)).transpose().map_err(at)?;
    if redirect.is_none() && rs.redirect_status.is_some() {
        return invalid(format!("site {label}: redirect_status needs redirect"));
    }
    if redirect.is_some() && (!rs.upstreams.is_empty() || rs.root.is_some() || !rs.route.is_empty() || rs.health_check.is_some()) {
        return invalid(format!("site {label}: a site with `redirect` answers by itself; upstreams, root, routes and health checks do not apply"));
    }
    if rs.root.is_some() && !rs.upstreams.is_empty() {
        return invalid(format!("site {label}: give the site upstreams or a root, not both; a [[site.route]] can send some paths elsewhere"));
    }
    if redirect.is_none() && rs.root.is_none() && rs.upstreams.is_empty() {
        return invalid(format!("site {label}: upstreams must not be empty (or give the site a `root` or a `redirect`)"));
    }
    if rs.root.is_none() && (rs.index.is_some() || rs.fallback.is_some()) {
        return invalid(format!("site {label}: index and fallback need root"));
    }
    if rs.browse && rs.root.is_none() {
        return invalid(format!("site {label}: browse lists the directories of `root`; the site has none"));
    }
    if rs.cache && (redirect.is_some() || rs.root.is_some()) {
        return invalid(format!("site {label}: cache keeps what upstreams answer; give it to a site that forwards, or to its routes that do"));
    }
    if (rs.cache || rs.route.iter().any(|r| r.cache == Some(true))) && world.server.cache.is_none() {
        return invalid(format!("site {label}: cache needs a [server.cache] section, which says how much memory it may use"));
    }
    if rs.precompressed && rs.root.is_none() {
        return invalid(format!("site {label}: precompressed is for the files of `root`; the site has none"));
    }
    if (!rs.substitute.is_empty() || rs.substitute_all || rs.substitute_types.is_some()) && redirect.is_some() {
        return invalid(format!("site {label}: a site with `redirect` answers by itself; substitute does not apply"));
    }
    let substitute = crate::web::route::Substitute::parse(&rs.substitute).map_err(at)?.every_time(rs.substitute_all);
    let substitute_types: Vec<String> = rs.substitute_types.clone().unwrap_or_else(|| vec!["text/html".into()]).iter().map(|t| t.trim().to_ascii_lowercase()).collect();
    if substitute_types.is_empty() || substitute_types.iter().any(|t| t != "*" && (t.split('/').count() != 2 || t.contains(' '))) {
        return invalid(format!("site {label}: substitute_types are media types such as text/html, or \"*\""));
    }
    let proxy_substitute = substitute.clone();
    let files = rs.root.as_deref().map(|root| Files::parse_with(root, rs.index.as_deref(), rs.fallback.as_deref(), rs.browse)).transpose().map_err(at)?.map(|f| f.with(substitute, rs.precompressed));
    let error_pages = ErrorPages::load(&rs.error_pages).map_err(|e| at(format!("error_pages: {e}")))?;
    let basic_auth = rs.basic_auth.map(BasicAuth::parse).transpose().map_err(|e| at(format!("basic_auth: {e}")))?.map(Arc::new);
    if rs.connect_timeout_secs == 0 {
        return invalid(format!("site {label}: connect_timeout_secs must be at least 1"));
    }
    let max_body_size = rs.max_body_size.as_ref().map(RawSize::bytes).transpose().map_err(|e| at(format!("max_body_size: {e}")))?.filter(|&n| n > 0);
    let health_check = rs.health_check.map(HealthCheck::parse).transpose().map_err(|e| at(format!("health_check: {e}")))?;
    if rs.threshold == 0 {
        return invalid(format!("site {label}: threshold must be at least 1"));
    }
    if !(400..600).contains(&rs.block_status) {
        return invalid(format!("site {label}: block_status must be a 4xx or 5xx status"));
    }
    if rs.body_timeout_secs == 0 {
        return invalid(format!("site {label}: body_timeout_secs must be at least 1"));
    }
    let balance = rs.balance.as_ref().map(crate::upstreams::balance::RawBalance::parse).transpose().map_err(at)?;
    if balance.is_some() && rs.upstreams.is_empty() {
        return invalid(format!("site {label}: balance shares requests among `upstreams`; the site has none"));
    }
    // Upstreams are named to clients (the balancing cookie) with
    // the server's secret; without one, with this process's own.
    let tag_key: &[u8] = world.server.challenge_key.as_ref().map_or_else(|| crate::access::challenge::state().key(), |k| k.as_slice());
    let mut pool_of = |list: &[RawUpstream], policy: Option<&crate::upstreams::balance::Policy>, check: Option<HealthCheck>| -> Result<Option<Pool>, ConfigError> {
        let upstreams = list.iter().map(RawUpstream::parse).collect::<Result<Vec<_>, _>>().map_err(at)?;
        for (u, _) in upstreams.iter().filter(|(u, _)| u.ip.is_none()) {
            if !gathered.upstream_names.contains(&u.host) {
                gathered.upstream_names.push(u.host.clone());
            }
        }
        if let Some((u, _)) = upstreams.iter().enumerate().find_map(|(i, a)| upstreams[..i].iter().any(|b| b.0 == a.0).then_some(a)) {
            return invalid(format!("site {label}: upstream {u} is listed twice; give it a weight instead"));
        }
        Ok(if upstreams.is_empty() { None } else { Some(Pool::weighted(upstreams).balanced(policy.or(balance.as_ref()).cloned().unwrap_or_default(), tag_key).checked_by(check)) })
    };
    let pool = pool_of(&rs.upstreams, None, health_check.clone())?;
    let retry = rs.retry.as_ref().map(crate::upstreams::retry::RawRetry::parse).transpose().map_err(at)?;
    let ban = rs.ban.as_ref().map(crate::access::ban::RawBan::parse).transpose().map_err(at)?;
    let mut routes = Vec::new();
    for raw_route in rs.route {
        let own_policy = raw_route.balance.as_ref().map(crate::upstreams::balance::RawBalance::parse).transpose().map_err(at)?;
        if own_policy.is_some() && raw_route.upstreams.is_empty() {
            return invalid(format!("site {label}: a route's balance is for its own `upstreams`; this route uses the site's, so set balance on the site"));
        }
        // A route's own upstreams are checked as the site's are, unless the
        // route says otherwise.
        let check = match &raw_route.health_check {
            None => health_check.clone(),
            Some(_) if raw_route.upstreams.is_empty() => {
                return invalid(format!("site {label}: a route's health_check is for its own `upstreams`; this route uses the site's, which the site's health_check covers"));
            }
            Some(RawRouteHealthCheck::Switch(false)) => None,
            Some(RawRouteHealthCheck::Switch(true)) => return invalid(format!("site {label}: a route's health_check = true says nothing; give it a table with `path`, or leave it out to use the site's")),
            Some(RawRouteHealthCheck::Settings(raw)) => Some(HealthCheck::parse(raw.clone()).map_err(|e| at(format!("route health_check: {e}")))?),
        };
        let own = pool_of(&raw_route.upstreams, own_policy.as_ref(), check)?;
        let mut route = Route::parse(raw_route, own).map_err(at)?;
        route.rate_limits = std::mem::take(&mut route.rate_limits).into_iter().map(|l| gathered.zones.share(l)).collect::<Result<_, _>>().map_err(at)?;
        routes.push(route);
    }
    // A trap where the site has a route of its own would catch its visitors.
    let trap = rs
        .trap
        .as_ref()
        .map(|t| t.parse(tag_key, |path| routes.iter().map(|r| &r.path).find(|p| p.pattern() != "/*" && p.matches(path)).map(crate::web::route::RoutePath::pattern)))
        .transpose()
        .map_err(at)?;
    let maze = rs.maze.as_ref().map(|m| m.parse(tag_key, &label)).transpose().map_err(at)?;
    let forward_auth = rs.forward_auth.map(crate::access::forward::ForwardAuth::parse).transpose().map_err(|e| at(format!("forward_auth: {e}")))?.map(Arc::new);
    for name in forward_auth.iter().chain(routes.iter().filter_map(|r| r.forward_auth.as_ref()?.as_ref())).filter_map(|a| a.host_name()) {
        if !gathered.upstream_names.iter().any(|n| n == name) {
            gathered.upstream_names.push(name.to_string());
        }
    }
    let request_headers = HeaderOps::parse(&rs.request_headers).map_err(|e| at(format!("request_headers: {e}")))?;
    let response_headers = HeaderOps::parse_response(&rs.response_headers).map_err(|e| at(format!("response_headers: {e}")))?;
    let challenge = crate::access::challenge::Settings::parse(rs.challenge.clone()).map_err(at)?;
    let capture = rs.capture.as_ref().map(crate::observe::capture::RawCapture::settings).transpose().map_err(at)?.flatten();
    let has_challenge = challenge.mode != crate::access::challenge::Mode::Off || routes.iter().any(|r| r.challenge.is_some_and(|m| m != crate::access::challenge::Mode::Off));
    let ips = |field: &str, list: &[String]| IpSet::parse(list).map_err(|e| ConfigError::Invalid(format!("site {label}: {field}: {e}")));
    let allowed_methods: Vec<String> = rs.allowed_methods.iter().map(|m| m.to_ascii_uppercase()).collect();
    if allowed_methods.is_empty() || allowed_methods.iter().any(|m| m.is_empty() || !m.bytes().all(|b| b.is_ascii_alphabetic())) {
        return invalid(format!("site {label}: allowed_methods must be a non-empty list of method names"));
    }
    let rate_limits = rs.rate_limit.as_ref().map(RawRateLimits::build).transpose().map_err(at)?.unwrap_or_default().into_iter().map(|l| gathered.zones.share(Arc::new(l))).collect::<Result<Vec<_>, _>>().map_err(at)?;
    match &rs.tls {
        Some(RawTls::Files { cert, key }) => gathered.tls.push(TlsFiles { hosts: rs.hosts.clone(), cert: cert.clone(), key: key.clone(), acme: false }),
        Some(RawTls::Mode(mode)) if mode == "acme" => {
            let Some(settings) = world.acme else {
                return invalid(format!("site {label}: tls = \"acme\" needs a [server.acme] section with `dir`"));
            };
            // HTTP-01 proves control of one name at a time; a
            // wildcard would need the DNS challenge.
            if let Some(bad) = rs.hosts.iter().find(|h| h.contains('*')).filter(|h| !world.dns || *h == "*") {
                return invalid(format!("site {label}: tls = \"acme\" cannot cover the wildcard host {bad:?}; list the names, use certificate files, or set dns = \"cloudflare\" in [server.acme]"));
            }
            if world.server.listen_http.is_empty() && !world.dns {
                return invalid(format!("site {label}: tls = \"acme\" needs server.listen_http, which is where the authority checks the host"));
            }
            let (cert, key) = settings.files_for(&rs.hosts[0]);
            gathered.tls.push(TlsFiles { hosts: rs.hosts.clone(), cert, key, acme: true });
        }
        Some(RawTls::Mode(mode)) if mode == "on-demand" => {
            if world.acme.is_none_or(|a| a.on_demand.is_none()) {
                return invalid(format!("site {label}: tls = \"on-demand\" needs a [server.acme.on_demand] section with `ask`"));
            }
            if world.server.listen_https.is_empty() {
                return invalid(format!("site {label}: tls = \"on-demand\" needs server.listen_https"));
            }
        }
        Some(RawTls::Mode(other)) => return invalid(format!("site {label}: tls must be \"acme\", \"on-demand\" or {{ cert = \"…\", key = \"…\" }}, not {other:?}")),
        None => {}
    }
    if rs.client_ca.is_none() && !rs.client_crl.is_empty() {
        return invalid(format!("site {label}: client_crl needs client_ca"));
    }
    let client_ca = match &rs.client_ca {
        Some(path) => {
            if rs.tls.is_none() || world.server.listen_https.is_empty() {
                return invalid(format!("site {label}: client_ca needs tls on the site and server.listen_https: client certificates are part of HTTPS"));
            }
            let key = (path.clone(), rs.client_crl.clone());
            let ca = match gathered.cas.iter().find(|(k, _)| *k == key) {
                Some((_, ca)) => ca.clone(),
                None => {
                    let ca = ClientCa::load(path, &rs.client_crl).map_err(|e| ConfigError::Invalid(format!("site {label}: client_ca: {e}")))?;
                    gathered.cas.push((key, ca.clone()));
                    ca
                }
            };
            Some(ca)
        }
        None => {
            gathered.every_site_requires = false;
            None
        }
    };
    if rs.https_redirect && world.server.listen_https.is_empty() {
        return invalid(format!("site {label}: https_redirect needs server.listen_https"));
    }
    let mut rules = Vec::new();
    for raw_rule in rs.rule {
        rules.push(Rule::parse(raw_rule, |s| (400..600).contains(&s), &world.server.feeds).map_err(|e| ConfigError::Invalid(format!("site {label}: {e}")))?);
    }
    let country_deny = crate::access::geo::parse_countries(&rs.country_deny).map_err(|e| at(format!("country_deny: {e}")))?;
    let country_allow = crate::access::geo::parse_countries(&rs.country_allow).map_err(|e| at(format!("country_allow: {e}")))?;
    if world.server.geoip.is_none() && (!country_deny.is_empty() || !country_allow.is_empty() || rules.iter().any(Rule::uses_country)) {
        return invalid(format!("site {label}: country_deny, country_allow and country rules need server.geoip_db, the database that says where an address is"));
    }
    let mut exclusions = Vec::new();
    for ex in &rs.exclude {
        let path = ex.path.as_deref().map(PathPattern::parse).transpose().map_err(|e| ConfigError::Invalid(format!("site {label}: exclude: {e}")))?;
        if let Some(bad) = ex.detectors.iter().find(|d| !world.detectors.contains(&d.as_str())) {
            return invalid(format!("site {label}: exclude: unknown detector {bad:?} (world.detectors: {})", world.detectors.join(", ")));
        }
        if path.is_none() && ex.detectors.is_empty() && ex.locations.is_empty() {
            return invalid(format!("site {label}: exclude: an entry with no path, detectors or locations would disable inspection; use mode = \"off\""));
        }
        exclusions.push(Exclusion { path, detectors: ex.detectors.clone(), locations: ex.locations.clone() });
    }
    let site = Arc::new(Site {
        name: label.clone(),
        pool,
        routes,
        redirect,
        connect_timeout: Duration::from_secs(rs.connect_timeout_secs),
        read_timeout: Some(rs.read_timeout_secs).filter(|&s| s > 0).map(Duration::from_secs),
        write_timeout: Some(rs.write_timeout_secs).filter(|&s| s > 0).map(Duration::from_secs),
        max_body_size,
        health_check,
        retry,
        ban,
        trap,
        maze,
        request_headers,
        response_headers,
        proxy_substitute,
        substitute_types,
        cache: rs.cache,
        files,
        compress: rs.compress,
        error_pages,
        basic_auth,
        forward_auth,
        upstream_tls_verify: rs.upstream_tls_verify,
        inspect_body: rs.inspect_body,
        log_query: rs.log_query,
        log_path: rs.log_path,
        mode: rs.mode,
        on_error: rs.on_error,
        body_inspect_limit: rs.body_inspect_limit,
        oversize_body: rs.oversize_body,
        body_timeout_secs: rs.body_timeout_secs,
        threshold: rs.threshold,
        block_status: rs.block_status,
        block_contact: rs.block_contact.clone().or_else(|| world.server.block_contact.clone()).filter(|c| !c.trim().is_empty()),
        has_challenge,
        challenge,
        capture,
        allowed_methods,
        ip_deny: IpSet::parse_with(&rs.ip_deny, &world.server.feeds).map_err(|e| ConfigError::Invalid(format!("site {label}: ip_deny: {e}")))?,
        ip_allow: ips("ip_allow", &rs.ip_allow)?,
        ip_trust: ips("ip_trust", &rs.ip_trust)?,
        country_deny,
        country_allow,
        rate_limits,
        exclusions,
        https_redirect: rs.https_redirect,
        on_demand_tls: matches!(&rs.tls, Some(RawTls::Mode(m)) if m == "on-demand"),
        client_ca,
        rules,
    });
    Ok((site, rs.hosts))
}

impl SiteTable {
    /// Enter `site` under each of its `hosts`.
    pub(super) fn add(&mut self, site: &Arc<Site>, hosts: &[String]) -> Result<(), ConfigError> {
        self.all.push(site.clone());
        for h in hosts {
            let dup = || ConfigError::Invalid(format!("host {h:?} is listed in more than one site"));
            if h == "*" {
                if self.default.replace(site.clone()).is_some() {
                    return Err(dup());
                }
            } else if let Some(suffix) = h.strip_prefix("*.") {
                if suffix.is_empty() || suffix.contains('*') {
                    return invalid(format!("site {}: bad wildcard host {h:?}", site.name));
                }
                let suffix = format!(".{}", suffix.to_ascii_lowercase());
                if self.wildcard.iter().any(|(s, _)| *s == suffix) {
                    return Err(dup());
                }
                self.wildcard.push((suffix, site.clone()));
            } else {
                if h.is_empty() || h.contains('*') || h.contains('/') {
                    return invalid(format!("site {}: bad host {h:?}", site.name));
                }
                if self.exact.insert(normalize_host(h), site.clone()).is_some() {
                    return Err(dup());
                }
            }
        }
        Ok(())
    }

    /// Whether a site answers for exactly this host name.
    pub(super) fn has_host(&self, host: &str) -> bool {
        self.exact.contains_key(&normalize_host(host))
    }
}
