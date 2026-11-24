//! The koru configuration file (TOML): parsing and validation.

use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use serde::Deserialize;

use crate::policy::{Exclusion, IpSet, PathPattern, RateLimit};
use crate::rules::{RawRule, Rule};
use crate::acme::{AcmeSettings, LETS_ENCRYPT};
use crate::auth::{BasicAuth, RawBasicAuth};
use crate::files::{ErrorPages, Files};
use crate::mtls::ClientCa;
use crate::route::{HeaderOps, RawRoute, RawSize, Redirect, Route, canonical_path};
use crate::tls::TlsFiles;
pub use crate::upstream::Upstream;
use crate::upstream::{HealthCheck, Pool, RawHealthCheck};

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("cannot read {path}: {source}")]
    Read { path: String, source: std::io::Error },
    #[error("invalid configuration")]
    Parse(#[from] toml::de::Error),
    #[error("{0}")]
    Invalid(String),
}

fn invalid<T>(msg: impl Into<String>) -> Result<T, ConfigError> {
    Err(ConfigError::Invalid(msg.into()))
}

/// What the proxy does with the engine's verdict for a site.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    /// Forward without inspecting.
    Off,
    /// Inspect and log, never block.
    #[default]
    Detect,
    /// Inspect and reject attacks.
    Block,
}

/// What to do when the engine itself fails on a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum OnError {
    #[default]
    Pass,
    Block,
}

/// What to do with a body whose declared length exceeds the inspection limit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum OversizeBody {
    /// Forward it; only the headers and URL are inspected.
    #[default]
    Pass,
    /// Reject with 413.
    Reject,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawConfig {
    server: RawServer,
    admin: Option<RawAdmin>,
    #[serde(default)]
    site: Vec<RawSite>,
    #[serde(default)]
    stream: Vec<crate::stream::RawStream>,
    #[serde(default)]
    tcp: Vec<crate::stream::RawPort>,
    #[serde(default)]
    udp: Vec<crate::stream::RawPort>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawAdmin {
    listen: String,
    db: String,
    tls: Option<RawTls>,
    #[serde(default)]
    hosts: Vec<String>,
    #[serde(default)]
    insecure_plain_http: bool,
    client_ca: Option<String>,
    #[serde(default)]
    client_crl: Vec<String>,
    #[serde(default = "default_retention_days")]
    event_retention_days: u32,
    #[serde(default = "default_max_events")]
    max_events: u64,
    oidc: Option<RawOidc>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawOidc {
    issuer: String,
    client_id: String,
    client_secret_file: Option<String>,
    redirect_url: String,
    #[serde(default = "default_scopes")]
    scopes: Vec<String>,
    #[serde(default = "default_user_claim")]
    user_claim: String,
    #[serde(default = "default_groups_claim")]
    groups_claim: String,
    #[serde(default)]
    allowed_users: Vec<String>,
    #[serde(default)]
    allowed_groups: Vec<String>,
    #[serde(default = "default_oidc_name")]
    name: String,
}

fn default_scopes() -> Vec<String> {
    ["openid", "profile", "email"].map(String::from).to_vec()
}
fn default_user_claim() -> String {
    "preferred_username".to_string()
}
fn default_groups_claim() -> String {
    "groups".to_string()
}
fn default_oidc_name() -> String {
    "single sign-on".to_string()
}

/// The path of the admin interface that the identity provider sends
/// people back to.
pub const OIDC_CALLBACK: &str = "/api/v1/auth/oidc/callback";

/// `[admin.oidc]`: sign in to the admin interface through an OpenID
/// Connect identity provider.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OidcSettings {
    /// The provider's issuer URL, without a trailing slash.
    pub issuer: String,
    pub client_id: String,
    /// Where the client secret is kept; a public client (PKCE only) without it.
    pub client_secret_file: Option<String>,
    /// This interface's callback address, as registered at the provider.
    pub redirect_url: String,
    pub scopes: Vec<String>,
    /// The claim that names the user.
    pub user_claim: String,
    pub groups_claim: String,
    /// Who may sign in: these users, or members of these groups.
    pub allowed_users: Vec<String>,
    pub allowed_groups: Vec<String>,
    /// What the sign-in button calls the provider.
    pub name: String,
}

impl OidcSettings {
    fn parse(raw: RawOidc) -> Result<Self, String> {
        let local = |url: &str| ["http://localhost", "http://127.0.0.1", "http://[::1]"].iter().any(|p| url.strip_prefix(p).is_some_and(|rest| rest.is_empty() || rest.starts_with([':', '/'])));
        let issuer = raw.issuer.trim_end_matches('/').to_string();
        if !issuer.starts_with("https://") && !local(&issuer) {
            return Err("issuer must be an https:// URL".into());
        }
        if !raw.redirect_url.starts_with("https://") && !local(&raw.redirect_url) {
            return Err("redirect_url must be an https:// URL: sign-in must not cross the network in plain text".into());
        }
        if !raw.redirect_url.ends_with(OIDC_CALLBACK) {
            return Err(format!("redirect_url must be this interface's address followed by {OIDC_CALLBACK}"));
        }
        if raw.client_id.trim().is_empty() {
            return Err("client_id must not be empty".into());
        }
        if let Some(file) = &raw.client_secret_file
            && !Path::new(file).is_file()
        {
            return Err(format!("client_secret_file: {file} is not a file"));
        }
        if !raw.scopes.iter().any(|s| s == "openid") {
            return Err("scopes must include \"openid\"".into());
        }
        if raw.allowed_users.is_empty() && raw.allowed_groups.is_empty() {
            return Err("give allowed_users or allowed_groups: without them everyone the provider knows could administer koru".into());
        }
        if raw.user_claim.is_empty() || raw.groups_claim.is_empty() || raw.name.trim().is_empty() {
            return Err("user_claim, groups_claim and name must not be empty".into());
        }
        Ok(Self { issuer, client_id: raw.client_id, client_secret_file: raw.client_secret_file, redirect_url: raw.redirect_url, scopes: raw.scopes, user_claim: raw.user_claim, groups_claim: raw.groups_claim, allowed_users: raw.allowed_users, allowed_groups: raw.allowed_groups, name: raw.name })
    }
}

fn default_retention_days() -> u32 {
    30
}
fn default_max_events() -> u64 {
    1_000_000
}

/// Where the admin interface's certificate comes from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdminTls {
    /// PEM files you provide (from a public or your own authority).
    Files { cert: String, key: String },
    /// Issued and renewed over ACME, like a site's; the files live in the ACME directory.
    Acme { cert: String, key: String },
    /// Generated once by koru and kept next to the database.
    SelfSigned,
}

/// `[admin]`: the management API and web interface.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdminSettings {
    pub listen: std::net::SocketAddr,
    /// HTTPS for the admin listener; plain HTTP without it.
    pub tls: Option<AdminTls>,
    /// The names the interface is reached by (ACME and self-signed certificates).
    pub hosts: Vec<String>,
    /// Only clients with a certificate from this authority may connect.
    pub client_ca: Option<String>,
    pub client_crl: Vec<String>,
    /// SQLite database: users, sessions, events, configuration history.
    pub db: String,
    pub event_retention_days: u32,
    pub max_events: u64,
    pub oidc: Option<OidcSettings>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawServer {
    #[serde(default)]
    listen_http: Vec<String>,
    #[serde(default)]
    listen_https: Vec<String>,
    threads: Option<usize>,
    #[serde(default)]
    trusted_proxies: Vec<String>,
    /// Load balancers that put the PROXY protocol header on their connections.
    #[serde(default)]
    proxy_protocol_from: Vec<String>,
    event_log: Option<String>,
    access_log: Option<String>,
    health_path: Option<String>,
    /// Where a new koru asks this one for its listening sockets
    /// (`koru run --upgrade`), and how long this one then finishes its
    /// connections.
    upgrade_socket: Option<String>,
    #[serde(default = "default_upgrade_drain")]
    upgrade_drain_secs: u64,
    /// Connections open at once: in all, and from one client address.
    /// Unset or 0: no limit.
    max_connections: Option<usize>,
    max_connections_per_client: Option<usize>,
    /// How long a client may take over the TLS handshake, and over
    /// sending a request's head. 0: no limit of koru's own.
    #[serde(default = "default_handshake_timeout")]
    handshake_timeout_secs: u64,
    #[serde(default = "default_header_timeout")]
    header_timeout_secs: u64,
    /// Prometheus metrics, at this path on the listeners, for these clients.
    metrics_path: Option<String>,
    metrics_allow: Option<Vec<String>>,
    /// Signs the browser challenge's puzzles and passes; without it a key
    /// is made at each start.
    challenge_secret_file: Option<String>,
    geoip_db: Option<String>,
    /// Shown on the page a blocked visitor gets, unless a site says otherwise.
    block_contact: Option<String>,
    acme: Option<RawAcme>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawAcme {
    dir: String,
    email: Option<String>,
    directory: Option<String>,
    root_cert: Option<String>,
    /// A DNS provider's name: prove control of names through DNS (DNS-01).
    dns: Option<String>,
    /// A file holding the provider's API token, for providers with one.
    dns_token_file: Option<String>,
    /// A file of `NAME=value` lines: the provider's secrets, by the names
    /// they have in the environment.
    dns_credentials_file: Option<String>,
    /// The provider's API, when it is not the usual one.
    dns_api: Option<String>,
    /// Older names of `dns_token_file` and `dns_api`.
    cloudflare_token_file: Option<String>,
    cloudflare_api: Option<String>,
    /// `dns = "exec"`: the command that publishes and removes the record.
    dns_exec: Option<Vec<String>>,
    /// `dns = "httpreq"`: the endpoint, and `user:password` for it.
    dns_httpreq: Option<String>,
    dns_httpreq_auth_file: Option<String>,
    dns_resolvers: Option<Vec<String>>,
    /// How long a published record may take to become visible, in seconds.
    dns_wait_secs: Option<u64>,
    /// Certificates not tied to one site, such as a wildcard many sites share.
    #[serde(default)]
    certificate: Vec<RawAcmeCertificate>,
    on_demand: Option<RawOnDemand>,
    /// For other services that use the certificates koru keeps.
    file_mode: Option<String>,
    group: Option<toml::Value>,
    #[serde(default)]
    hook: Vec<String>,
    notify: Option<String>,
    notify_secret_file: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawOnDemand {
    ask: String,
    #[serde(default = "default_ask_timeout")]
    ask_timeout_secs: u64,
    #[serde(default)]
    allowed_suffixes: Vec<String>,
    #[serde(default = "default_max_certificates")]
    max_certificates: usize,
    #[serde(default = "default_max_concurrent_issuance")]
    max_concurrent_issuance: usize,
    #[serde(default = "default_issue_per_hour")]
    issue_per_hour: usize,
    #[serde(default = "default_refusal_cache")]
    refusal_cache_secs: u64,
    #[serde(default = "default_challenges")]
    challenges: Vec<String>,
}

fn default_handshake_timeout() -> u64 {
    10
}

fn default_header_timeout() -> u64 {
    30
}

fn default_upgrade_drain() -> u64 {
    300
}

fn default_ask_timeout() -> u64 {
    3
}
fn default_max_certificates() -> usize {
    1000
}
fn default_max_concurrent_issuance() -> usize {
    4
}
fn default_issue_per_hour() -> usize {
    20
}
fn default_refusal_cache() -> u64 {
    600
}
fn default_challenges() -> Vec<String> {
    vec!["tls-alpn-01".into(), "http-01".into()]
}

impl RawOnDemand {
    fn build(self) -> Result<crate::ondemand::OnDemandSettings, String> {
        let at = "server.acme.on_demand";
        if !(self.ask.starts_with("http://") || self.ask.starts_with("https://")) {
            return Err(format!("{at}.ask must be an http:// or https:// URL"));
        }
        if !(1..=30).contains(&self.ask_timeout_secs) {
            return Err(format!("{at}.ask_timeout_secs must be 1 to 30"));
        }
        if self.max_certificates == 0 || self.max_concurrent_issuance == 0 || self.issue_per_hour == 0 || self.refusal_cache_secs == 0 {
            return Err(format!("{at}: max_certificates, max_concurrent_issuance, issue_per_hour and refusal_cache_secs must be at least 1"));
        }
        let allowed_suffixes = self
            .allowed_suffixes
            .iter()
            .map(|s| crate::ondemand::check_name(s.trim_start_matches('.'), &[]).map_err(|why| format!("{at}.allowed_suffixes: {s:?}: {why}")))
            .collect::<Result<Vec<_>, _>>()?;
        let challenges = self.challenges.iter().map(|c| crate::ondemand::Challenge::parse(c).ok_or_else(|| format!("{at}.challenges: {c:?} is not \"tls-alpn-01\" or \"http-01\""))).collect::<Result<Vec<_>, _>>()?;
        if challenges.is_empty() {
            return Err(format!("{at}.challenges must name at least one"));
        }
        Ok(crate::ondemand::OnDemandSettings {
            ask: self.ask,
            ask_timeout: Duration::from_secs(self.ask_timeout_secs),
            allowed_suffixes,
            max_certificates: self.max_certificates,
            max_concurrent_issuance: self.max_concurrent_issuance,
            issue_per_hour: self.issue_per_hour,
            refusal_cache: Duration::from_secs(self.refusal_cache_secs),
            challenges,
        })
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawAcmeCertificate {
    hosts: Vec<String>,
}

/// `tls = { cert = "…", key = "…" }` or `tls = "acme"`.
#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub(crate) enum RawTls {
    Files {
        cert: String,
        key: String,
    },
    Mode(String),
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawRateLimit {
    requests: u32,
    window_secs: u64,
    /// With it, a token bucket: this many at once, then the steady rate.
    burst: Option<u32>,
    /// Limits with the same zone share one counter.
    zone: Option<String>,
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
        Ok(RateLimit::new(self.requests, self.window_secs).with_burst(self.burst).in_zone(self.zone.clone()))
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
            Some(_) => Err(format!("rate_limit zone {zone:?} is given different requests, window_secs or burst in different places; a zone is one limit")),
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
struct RawSite {
    hosts: Vec<String>,
    #[serde(default)]
    upstreams: Vec<String>,
    /// How requests are shared among the upstreams.
    balance: Option<crate::balance::RawBalance>,
    /// When a request an upstream failed is sent to another.
    retry: Option<crate::retry::RawRetry>,
    /// When a client refused too often is refused everything for a while.
    ban: Option<crate::ban::RawBan>,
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
    /// Texts replaced in the HTML pages of `root`.
    #[serde(default)]
    substitute: std::collections::BTreeMap<String, String>,
    #[serde(default)]
    compress: bool,
    #[serde(default)]
    error_pages: std::collections::BTreeMap<String, String>,
    block_contact: Option<String>,
    /// The browser challenge: "off" (default), "suspicious", "always", or a table.
    challenge: Option<crate::challenge::RawChallenge>,
    basic_auth: Option<RawBasicAuth>,
    forward_auth: Option<crate::forward::RawForwardAuth>,
    #[serde(default = "default_true")]
    upstream_tls_verify: bool,
    #[serde(default = "default_true")]
    inspect_body: bool,
    #[serde(default = "default_true")]
    log_query: bool,
    #[serde(default)]
    log_path: crate::route::LogPath,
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
    rate_limit: Option<RawRateLimit>,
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

/// Whether a certificate entry is the admin interface's own.
fn admin_hosts_only(t: &TlsFiles, admin: &Option<AdminSettings>) -> bool {
    matches!(admin, Some(AdminSettings { tls: Some(AdminTls::Acme { cert, .. }), .. }) if *cert == t.cert)
}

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
    pub retry: Option<crate::retry::Retry>,
    /// When a client refused too often is refused everything for a while.
    pub ban: Option<crate::ban::Settings>,
    /// Headers set on what goes to the upstream, and on what comes back.
    pub request_headers: HeaderOps,
    pub response_headers: HeaderOps,
    /// A directory to serve instead of forwarding.
    pub files: Option<Files>,
    /// Compress responses for clients that accept it.
    pub compress: bool,
    /// The site's own pages for answers koru writes (blocks, 404, 502, …).
    pub error_pages: ErrorPages,
    /// User names and passwords asked for before anything is served.
    pub basic_auth: Option<Arc<BasicAuth>>,
    /// A service asked, per request, whether it may be served.
    pub forward_auth: Option<Arc<crate::forward::ForwardAuth>>,
    /// Whether an HTTPS upstream's certificate is checked.
    pub upstream_tls_verify: bool,
    /// Whether request bodies are held back and inspected.
    pub inspect_body: bool,
    /// Whether query strings are written to logs.
    pub log_query: bool,
    /// How much of the path is written to logs.
    pub log_path: crate::route::LogPath,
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
    pub challenge: crate::challenge::Settings,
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
    pub rate_limit: Option<Arc<RateLimit>>,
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
    /// The first route for a request path, as its index.
    pub fn route_for(&self, raw_path: &[u8]) -> Option<usize> {
        if self.routes.is_empty() {
            return None;
        }
        let path = canonical_path(raw_path);
        self.routes.iter().position(|r| r.path.matches(&path))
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
    pub fn retry(&self, route: Option<usize>) -> Option<&crate::retry::Retry> {
        self.route(route).and_then(|r| r.retry.as_ref()).or(self.retry.as_ref())
    }

    /// The rate limit for route `route`: its own, or the site's.
    pub fn rate_limit(&self, route: Option<usize>) -> Option<&RateLimit> {
        self.route(route).and_then(|r| r.rate_limit.as_deref()).or(self.rate_limit.as_deref())
    }

    /// The forward authentication for route `route`: its own, none when
    /// the route opts out, or the site's.
    pub fn forward_auth(&self, route: Option<usize>) -> Option<&Arc<crate::forward::ForwardAuth>> {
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
    pub fn challenge_mode(&self, route: Option<usize>) -> crate::challenge::Mode {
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
            crate::route::LogPath::Full => None,
            crate::route::LogPath::Prefix => Some(r.map_or_else(|| "/*".to_string(), |r| r.path.pattern())),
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

/// A validated configuration.
#[derive(Debug)]
pub struct Config {
    pub listen_http: Vec<String>,
    pub listen_https: Vec<String>,
    /// Certificate files of the sites that have them.
    pub tls: Vec<TlsFiles>,
    /// Automatic certificates, when any site asks for them.
    pub acme: Option<AcmeSettings>,
    pub threads: usize,
    /// Proxies in front of koru whose `X-Forwarded-For` is believed.
    pub trusted_proxies: IpSet,
    /// Connections from these must start with a PROXY protocol header,
    /// which gives the client's address.
    pub proxy_protocol_from: IpSet,
    /// File that receives one JSON line per event; the process log if unset.
    pub event_log: Option<String>,
    /// File that receives one JSON line per request; none if unset.
    pub access_log: Option<String>,
    /// A path that answers "koru is up" on every listener and host.
    pub health_path: Option<String>,
    /// The Unix socket for upgrades without dropped connections, and how
    /// long a replaced koru finishes its connections.
    pub upgrade_socket: Option<std::path::PathBuf>,
    pub upgrade_drain: Duration,
    /// How many connections are taken, and how slow one may be.
    pub limits: crate::listeners::Limits,
    pub handshake_timeout: Option<Duration>,
    pub header_timeout: Option<Duration>,
    /// Where metrics are served, and to whom (the machine itself unless set).
    pub metrics_path: Option<String>,
    pub metrics_allow: IpSet,
    /// Signs the browser challenge, when the configuration names a secret.
    pub challenge_key: Option<Arc<Vec<u8>>>,
    /// Which country an address is in, when a database is configured.
    pub geoip: Option<Arc<crate::geo::GeoIp>>,
    pub sites: SiteTable,
    /// Site names in file order.
    pub site_names: Vec<String>,
    /// The authorities sites take client certificates from, for the HTTPS
    /// listeners to ask for; and whether every site requires one.
    pub client_cas: Vec<Arc<ClientCa>>,
    pub client_cert_required: bool,
    /// Upstream host names (not addresses), to resolve ahead of use.
    pub upstream_names: Vec<String>,
    /// Server names on the HTTPS ports that are passed through undecrypted.
    pub streams: Vec<crate::stream::StreamRoute>,
    /// Ports of their own forwarded whole: TCP and UDP.
    pub tcp: Vec<crate::stream::PortRoute>,
    pub udp: Vec<crate::stream::PortRoute>,
    pub admin: Option<AdminSettings>,
}

impl Config {
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let text = std::fs::read_to_string(path)
            .map_err(|source| ConfigError::Read { path: path.display().to_string(), source })?;
        Self::parse(&text)
    }

    pub fn parse(text: &str) -> Result<Self, ConfigError> {
        let raw: RawConfig = toml::from_str(text)?;

        if raw.server.listen_http.is_empty() && raw.server.listen_https.is_empty() && raw.tcp.is_empty() && raw.udp.is_empty() {
            return invalid("server: at least one address is required in listen_http or listen_https (or a [[tcp]] or [[udp]] port)");
        }
        for (field, list) in [("listen_http", &raw.server.listen_http), ("listen_https", &raw.server.listen_https)] {
            for addr in list {
                if addr.parse::<std::net::SocketAddr>().is_err() {
                    return invalid(format!("server.{field}: {addr:?} is not an ip:port address"));
                }
            }
        }
        if let Some(dup) = raw.server.listen_http.iter().find(|a| raw.server.listen_https.contains(a)) {
            return invalid(format!("server: {dup} is listed for both HTTP and HTTPS"));
        }
        let threads = match raw.server.threads {
            Some(0) => return invalid("server.threads: must be at least 1"),
            Some(n) => n,
            None => std::thread::available_parallelism().map_or(1, |n| n.get()),
        };
        if raw.site.is_empty() && raw.stream.is_empty() && raw.tcp.is_empty() && raw.udp.is_empty() {
            return invalid("at least one [[site]] is required");
        }
        use crate::stream::{PortRoute, Transport};
        let tcp = raw.tcp.into_iter().enumerate().map(|(i, r)| PortRoute::parse(r, Transport::Tcp).map_err(|e| ConfigError::Invalid(format!("tcp #{}: {e}", i + 1)))).collect::<Result<Vec<_>, _>>()?;
        let udp = raw.udp.into_iter().enumerate().map(|(i, r)| PortRoute::parse(r, Transport::Udp).map_err(|e| ConfigError::Invalid(format!("udp #{}: {e}", i + 1)))).collect::<Result<Vec<_>, _>>()?;
        // A TCP port is used once: by the HTTP listeners, the admin, or one [[tcp]].
        let overlaps = |a: std::net::SocketAddr, b: std::net::SocketAddr| a.port() == b.port() && (a.ip() == b.ip() || a.ip().is_unspecified() || b.ip().is_unspecified());
        let mut taken: Vec<(String, std::net::SocketAddr)> = raw.server.listen_http.iter().chain(&raw.server.listen_https).filter_map(|l| l.parse().ok().map(|a| (format!("listener {l}"), a))).collect();
        if let Some(a) = raw.admin.as_ref().and_then(|a| a.listen.parse().ok()) {
            taken.push(("admin.listen".into(), a));
        }
        for t in &tcp {
            if let Some((what, _)) = taken.iter().find(|(_, a)| overlaps(*a, t.listen)) {
                return invalid(format!("tcp {}: {} is already used by {what}", t.name, t.listen));
            }
            taken.push((format!("tcp {}", t.name), t.listen));
        }
        for (i, u) in udp.iter().enumerate() {
            if let Some(other) = udp[..i].iter().find(|o| overlaps(o.listen, u.listen)) {
                return invalid(format!("udp {}: {} is already used by udp {}", u.name, u.listen, other.name));
            }
        }
        let mut streams = Vec::new();
        for (i, rs) in raw.stream.into_iter().enumerate() {
            streams.push(crate::stream::StreamRoute::parse(rs).map_err(|e| ConfigError::Invalid(format!("stream #{}: {e}", i + 1)))?);
        }
        if !streams.is_empty() && raw.server.listen_https.is_empty() {
            return invalid("[[stream]] needs server.listen_https: connections are told apart by the name in their TLS hello");
        }

        if let Some(p) = &raw.server.health_path
            && (!p.starts_with('/') || p.len() < 2 || p.contains(['?', '#', ' ', '*']))
        {
            return invalid(format!("server.health_path: {p:?} must be a path such as /healthz"));
        }
        if raw.server.upgrade_socket.as_deref().is_some_and(|p| !p.starts_with('/')) {
            return invalid("server.upgrade_socket must be an absolute path, such as /run/koru/upgrade.sock");
        }
        // A Unix socket's path is limited by the kernel (108 bytes on Linux,
        // fewer elsewhere).
        if raw.server.upgrade_socket.as_deref().is_some_and(|p| p.len() > 100) {
            return invalid("server.upgrade_socket is too long for a Unix socket: at most 100 bytes");
        }
        if raw.server.upgrade_drain_secs == 0 {
            return invalid("server.upgrade_drain_secs must be at least 1");
        }
        if let Some(p) = &raw.server.metrics_path
            && (!p.starts_with('/') || p.len() < 2 || p.contains(['?', '#', ' ', '*']) || raw.server.health_path.as_ref() == Some(p))
        {
            return invalid(format!("server.metrics_path: {p:?} must be a path such as /metrics, and not the health path"));
        }
        let limits = crate::listeners::Limits {
            total: raw.server.max_connections.unwrap_or(0),
            per_client: raw.server.max_connections_per_client.unwrap_or(0),
            exempt: IpSet::parse(&[raw.server.trusted_proxies.clone(), raw.server.proxy_protocol_from.clone()].concat()).map_err(|e| ConfigError::Invalid(format!("server: {e}")))?,
        };
        if limits.total > 0 && limits.per_client > limits.total {
            return invalid("server.max_connections_per_client is more than server.max_connections");
        }
        let seconds = |s: u64| Some(Duration::from_secs(s)).filter(|d| !d.is_zero());
        let (handshake_timeout, header_timeout) = (seconds(raw.server.handshake_timeout_secs), seconds(raw.server.header_timeout_secs));
        let challenge_key = match &raw.server.challenge_secret_file {
            Some(file) => {
                let secret = std::fs::read_to_string(file).map_err(|e| ConfigError::Invalid(format!("server.challenge_secret_file {file}: {e}")))?.trim().to_string();
                if secret.len() < 32 {
                    return invalid(format!("server.challenge_secret_file {file}: a secret of at least 32 characters is needed (openssl rand -hex 32)"));
                }
                Some(Arc::new(secret.into_bytes()))
            }
            None => None,
        };
        let metrics_allow = IpSet::parse(raw.server.metrics_allow.as_deref().unwrap_or(&["127.0.0.0/8".to_string(), "::1".to_string()])).map_err(|e| ConfigError::Invalid(format!("server.metrics_allow: {e}")))?;
        let geoip = raw.server.geoip_db.as_deref().map(crate::geo::GeoIp::open).transpose().map_err(|e| ConfigError::Invalid(format!("server.geoip_db: {e}")))?.map(Arc::new);
        let trusted_proxies = IpSet::parse(&raw.server.trusted_proxies).map_err(|e| ConfigError::Invalid(format!("server.trusted_proxies: {e}")))?;
        let proxy_protocol_from = IpSet::parse(&raw.server.proxy_protocol_from).map_err(|e| ConfigError::Invalid(format!("server.proxy_protocol_from: {e}")))?;
        let known = koru_engine::Engine::new().detector_names();

        let mut acme_certificates = Vec::new();
        let acme = match raw.server.acme {
            Some(a) => {
                let directory = a.directory.unwrap_or_else(|| LETS_ENCRYPT.to_string());
                if !directory.starts_with("https://") {
                    return invalid("server.acme.directory must be an https:// URL");
                }
                if a.dir.trim().is_empty() {
                    return invalid("server.acme.dir must name a directory");
                }
                let resolvers = |list: Option<Vec<String>>| -> Result<Vec<std::net::SocketAddr>, ConfigError> {
                    list.unwrap_or_else(|| crate::dns01::PUBLIC_RESOLVERS.map(String::from).to_vec())
                        .iter()
                        .map(|r| r.parse().map_err(|_| ConfigError::Invalid(format!("server.acme.dns_resolvers: {r:?} is not an ip:port address"))))
                        .collect()
                };
                // `cloudflare_token_file` and `cloudflare_api` are the older
                // names of `dns_token_file` and `dns_api`.
                if (a.cloudflare_token_file.is_some() || a.cloudflare_api.is_some()) && a.dns.as_deref() != Some("cloudflare") {
                    return invalid("server.acme: cloudflare_token_file and cloudflare_api are for dns = \"cloudflare\"; other providers take dns_token_file, dns_credentials_file and dns_api");
                }
                if (a.cloudflare_token_file.is_some() && a.dns_token_file.is_some()) || (a.cloudflare_api.is_some() && a.dns_api.is_some()) {
                    return invalid("server.acme: give dns_token_file or cloudflare_token_file (and dns_api or cloudflare_api), not both");
                }
                let token_file = a.dns_token_file.or(a.cloudflare_token_file);
                let api = a.dns_api.or(a.cloudflare_api).map(|u| u.trim_end_matches('/').to_string());
                let api_keys = token_file.is_some() || a.dns_credentials_file.is_some() || api.is_some();
                let hook_keys = a.dns_exec.is_some() || a.dns_httpreq.is_some() || a.dns_httpreq_auth_file.is_some();
                for (key, file) in [("dns_token_file", &token_file), ("dns_credentials_file", &a.dns_credentials_file)] {
                    if let Some(file) = file
                        && !std::path::Path::new(file).is_file()
                    {
                        return invalid(format!("server.acme.{key}: {file} is not a file"));
                    }
                }
                if api.as_deref().is_some_and(|u| !u.starts_with("https://") && !u.starts_with("http://")) {
                    return invalid("server.acme.dns_api must be a URL");
                }
                if a.dns_wait_secs.is_some_and(|s| s == 0 || s > 3600) {
                    return invalid("server.acme.dns_wait_secs must be from 1 to 3600");
                }
                let wait = a.dns_wait_secs.map_or(crate::dns01::VISIBLE_WITHIN, Duration::from_secs);
                let credentials = crate::dns01::Credentials { file: a.dns_credentials_file.map(Into::into), token_file: token_file.map(Into::into) };
                let dns = match a.dns.as_deref() {
                    None => {
                        if api_keys || hook_keys || a.dns_resolvers.is_some() || a.dns_wait_secs.is_some() {
                            return invalid("server.acme: the dns_* settings need `dns`, the name of a DNS provider");
                        }
                        None
                    }
                    Some("exec") => {
                        let command = a.dns_exec.unwrap_or_default();
                        if command.first().is_none_or(|p| p.trim().is_empty()) || api_keys || a.dns_httpreq.is_some() || a.dns_httpreq_auth_file.is_some() {
                            return invalid("server.acme: dns = \"exec\" needs dns_exec = [\"/path/to/command\", …], and nothing of the other providers");
                        }
                        Some(crate::dns01::DnsSettings { provider: crate::dns01::Provider::Exec(command), api: None, credentials, resolvers: resolvers(a.dns_resolvers)?, wait })
                    }
                    Some("httpreq") => {
                        let url = a.dns_httpreq.unwrap_or_default();
                        if !(url.starts_with("http://") || url.starts_with("https://")) || api_keys || a.dns_exec.is_some() {
                            return invalid("server.acme: dns = \"httpreq\" needs dns_httpreq = \"http(s)://…\", and nothing of the other providers");
                        }
                        if let Some(file) = &a.dns_httpreq_auth_file
                            && !std::path::Path::new(file).is_file()
                        {
                            return invalid(format!("server.acme.dns_httpreq_auth_file: {file} is not a file"));
                        }
                        Some(crate::dns01::DnsSettings { provider: crate::dns01::Provider::HttpReq { url, auth_file: a.dns_httpreq_auth_file.map(Into::into) }, api: None, credentials, resolvers: resolvers(a.dns_resolvers)?, wait })
                    }
                    Some(name) => {
                        let Some(provider) = crate::dns01::Provider::named(name) else {
                            return invalid(format!("server.acme.dns: {name:?} is not a supported provider (supported: {})", crate::dns01::Provider::names().join(", ")));
                        };
                        if hook_keys {
                            return invalid("server.acme: dns_exec and dns_httpreq are for dns = \"exec\" and \"httpreq\"");
                        }
                        // One token is all a provider described in a file needs; the
                        // others take several secrets, by name.
                        if !matches!(provider, crate::dns01::Provider::Rest(_)) && credentials.token_file.is_some() {
                            return invalid(format!("server.acme: dns = {name:?} needs more than one secret; put them in the file named by dns_credentials_file (or in the environment), not in dns_token_file"));
                        }
                        Some(crate::dns01::DnsSettings { provider, api, credentials, resolvers: resolvers(a.dns_resolvers)?, wait })
                    }
                };
                acme_certificates = a.certificate;
                let on_demand = a.on_demand.map(RawOnDemand::build).transpose().map_err(ConfigError::Invalid)?;
                let group = match &a.group {
                    None => None,
                    Some(toml::Value::String(g)) => Some(g.clone()),
                    Some(toml::Value::Integer(n)) => Some(n.to_string()),
                    Some(_) => return invalid("server.acme.group must be a group name or number"),
                };
                let files = crate::acme::FilePerms::parse(a.file_mode.as_deref(), group.as_deref()).map_err(|e| ConfigError::Invalid(format!("server.acme: {e}")))?;
                if a.hook.first().is_some_and(|p| p.trim().is_empty()) {
                    return invalid("server.acme.hook: the first entry is the program to run");
                }
                if a.notify.as_deref().is_some_and(|u| !(u.starts_with("http://") || u.starts_with("https://"))) {
                    return invalid("server.acme.notify must be an http:// or https:// URL");
                }
                let notify_secret = match &a.notify_secret_file {
                    Some(_) if a.notify.is_none() => return invalid("server.acme.notify_secret_file signs what `notify` posts; there is no `notify`"),
                    Some(file) => {
                        let secret = std::fs::read_to_string(file).map_err(|e| ConfigError::Invalid(format!("server.acme.notify_secret_file {file}: {e}")))?.trim().to_string();
                        if secret.len() < 16 {
                            return invalid(format!("server.acme.notify_secret_file {file}: a secret of at least 16 characters is needed"));
                        }
                        Some(secret)
                    }
                    None => None,
                };
                Some(AcmeSettings { dir: a.dir.into(), email: a.email, directory, root_cert: a.root_cert, dns, on_demand, files, hook: a.hook, notify: a.notify, notify_secret })
            }
            None => None,
        };
        let dns01 = acme.as_ref().is_some_and(|a| a.dns.is_some());

        let mut tls = Vec::new();
        // Certificates of their own: issued for these names and used by
        // whichever sites the names cover.
        for (i, c) in acme_certificates.iter().enumerate() {
            let Some(settings) = &acme else { break };
            let at = format!("server.acme.certificate #{}", i + 1);
            if c.hosts.is_empty() {
                return invalid(format!("{at}: hosts must not be empty"));
            }
            if let Some(bad) = c.hosts.iter().find(|h| h.is_empty() || h.contains(['/', ' ']) || h.trim_start_matches("*.").contains('*') || *h == "*") {
                return invalid(format!("{at}: {bad:?} is not a host name"));
            }
            if !dns01 && c.hosts.iter().any(|h| h.contains('*')) {
                return invalid(format!("{at}: a wildcard certificate needs dns = \"cloudflare\" in [server.acme]; the HTTP challenge proves one name at a time"));
            }
            if !dns01 && raw.server.listen_http.is_empty() {
                return invalid(format!("{at}: needs server.listen_http, which is where the authority checks the host (or dns = \"cloudflare\")"));
            }
            if raw.server.listen_https.is_empty() {
                return invalid(format!("{at}: needs server.listen_https"));
            }
            let (cert, key) = settings.files_for(&c.hosts[0]);
            tls.push(TlsFiles { hosts: c.hosts.clone(), cert, key, acme: true });
        }
        let admin = match raw.admin {
            Some(a) => {
                let listen: std::net::SocketAddr = a.listen.parse().map_err(|_| ConfigError::Invalid(format!("admin.listen: {:?} is not an ip:port address", a.listen)))?;
                if raw.server.listen_http.iter().chain(&raw.server.listen_https).any(|l| l.parse::<std::net::SocketAddr>().ok() == Some(listen)) {
                    return invalid(format!("admin.listen: {listen} is also a proxy listener"));
                }
                if a.db.trim().is_empty() {
                    return invalid("admin.db must name a file");
                }
                if a.event_retention_days == 0 || a.max_events == 0 {
                    return invalid("admin: event_retention_days and max_events must be at least 1");
                }
                if let Some(bad) = a.hosts.iter().find(|h| h.is_empty() || h.contains(['/', ' ', '*'])) {
                    return invalid(format!("admin.hosts: {bad:?} is not a host name"));
                }
                let admin_tls = match a.tls {
                    None => {
                        if !listen.ip().is_loopback() && !a.insecure_plain_http {
                            return invalid("admin.listen: a non-loopback address needs admin.tls (a certificate, \"acme\" or \"self-signed\"); passwords must not cross the network in plain text");
                        }
                        None
                    }
                    Some(RawTls::Files { cert, key }) => Some(AdminTls::Files { cert, key }),
                    Some(RawTls::Mode(m)) if m == "self-signed" => Some(AdminTls::SelfSigned),
                    Some(RawTls::Mode(m)) if m == "acme" => {
                        let Some(settings) = &acme else {
                            return invalid("admin.tls = \"acme\" needs a [server.acme] section with `dir`");
                        };
                        if a.hosts.is_empty() {
                            return invalid("admin.tls = \"acme\" needs admin.hosts, the names the certificate is for");
                        }
                        if raw.server.listen_http.is_empty() && !dns01 {
                            return invalid("admin.tls = \"acme\" needs server.listen_http, which is where the authority checks the host");
                        }
                        let (cert, key) = settings.files_for(&a.hosts[0]);
                        tls.push(TlsFiles { hosts: a.hosts.clone(), cert: cert.clone(), key: key.clone(), acme: true });
                        Some(AdminTls::Acme { cert, key })
                    }
                    Some(RawTls::Mode(other)) => return invalid(format!("admin.tls must be \"acme\", \"self-signed\" or {{ cert = \"…\", key = \"…\" }}, not {other:?}")),
                };
                if a.client_ca.is_none() && !a.client_crl.is_empty() {
                    return invalid("admin.client_crl needs admin.client_ca");
                }
                if let Some(ca) = &a.client_ca {
                    if admin_tls.is_none() {
                        return invalid("admin.client_ca needs admin.tls: client certificates are part of HTTPS");
                    }
                    ClientCa::load(ca, &a.client_crl).map_err(|e| ConfigError::Invalid(format!("admin.client_ca: {e}")))?;
                }
                if a.insecure_plain_http && admin_tls.is_some() {
                    return invalid("admin: insecure_plain_http and tls contradict each other");
                }
                Some(AdminSettings { listen, tls: admin_tls, hosts: a.hosts, client_ca: a.client_ca, client_crl: a.client_crl, db: a.db, event_retention_days: a.event_retention_days, max_events: a.max_events, oidc: a.oidc.map(OidcSettings::parse).transpose().map_err(|e| ConfigError::Invalid(format!("admin.oidc: {e}")))? })
            }
            None => None,
        };

        let mut sites = SiteTable::default();
        let mut site_names = Vec::new();
        let mut zones = Zones::default();
        // Each authority (CA file and revocation lists) is loaded once.
        let mut loaded_cas: Vec<(CaFiles, Arc<ClientCa>)> = Vec::new();
        let mut every_site_requires = true;
        let mut upstream_names: Vec<String> = Vec::new();
        for (i, rs) in raw.site.into_iter().enumerate() {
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
            if (rs.precompressed || !rs.substitute.is_empty()) && rs.root.is_none() {
                return invalid(format!("site {label}: precompressed and substitute are for the files of `root`; the site has none"));
            }
            let substitute = crate::route::Substitute::parse(&rs.substitute).map_err(at)?;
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
            let balance = rs.balance.as_ref().map(crate::balance::RawBalance::parse).transpose().map_err(at)?;
            if balance.is_some() && rs.upstreams.is_empty() {
                return invalid(format!("site {label}: balance shares requests among `upstreams`; the site has none"));
            }
            // Upstreams are named to clients (the balancing cookie) with
            // the server's secret; without one, with this process's own.
            let tag_key: &[u8] = challenge_key.as_ref().map_or_else(|| crate::challenge::state().key(), |k| k.as_slice());
            let mut pool_of = |list: &[String], policy: Option<&crate::balance::Policy>| -> Result<Option<Pool>, ConfigError> {
                let upstreams = list.iter().map(|u| Upstream::parse(u)).collect::<Result<Vec<_>, _>>().map_err(ConfigError::Invalid)?;
                for u in upstreams.iter().filter(|u| u.ip.is_none()) {
                    if !upstream_names.contains(&u.host) {
                        upstream_names.push(u.host.clone());
                    }
                }
                Ok(if upstreams.is_empty() { None } else { Some(Pool::new(upstreams).balanced(policy.or(balance.as_ref()).cloned().unwrap_or_default(), tag_key)) })
            };
            let pool = pool_of(&rs.upstreams, None)?;
            let retry = rs.retry.as_ref().map(crate::retry::RawRetry::parse).transpose().map_err(at)?;
            let ban = rs.ban.as_ref().map(crate::ban::RawBan::parse).transpose().map_err(at)?;
            let mut routes = Vec::new();
            for raw_route in rs.route {
                let own_policy = raw_route.balance.as_ref().map(crate::balance::RawBalance::parse).transpose().map_err(at)?;
                if own_policy.is_some() && raw_route.upstreams.is_empty() {
                    return invalid(format!("site {label}: a route's balance is for its own `upstreams`; this route uses the site's, so set balance on the site"));
                }
                let own = pool_of(&raw_route.upstreams, own_policy.as_ref())?;
                let mut route = Route::parse(raw_route, own).map_err(at)?;
                route.rate_limit = route.rate_limit.take().map(|l| zones.share(l)).transpose().map_err(at)?;
                routes.push(route);
            }
            let forward_auth = rs.forward_auth.map(crate::forward::ForwardAuth::parse).transpose().map_err(|e| at(format!("forward_auth: {e}")))?.map(Arc::new);
            for name in forward_auth.iter().chain(routes.iter().filter_map(|r| r.forward_auth.as_ref()?.as_ref())).filter_map(|a| a.host_name()) {
                if !upstream_names.iter().any(|n| n == name) {
                    upstream_names.push(name.to_string());
                }
            }
            let request_headers = HeaderOps::parse(&rs.request_headers).map_err(|e| at(format!("request_headers: {e}")))?;
            let response_headers = HeaderOps::parse_response(&rs.response_headers).map_err(|e| at(format!("response_headers: {e}")))?;
            let challenge = crate::challenge::Settings::parse(rs.challenge.clone()).map_err(at)?;
            let has_challenge = challenge.mode != crate::challenge::Mode::Off || routes.iter().any(|r| r.challenge.is_some_and(|m| m != crate::challenge::Mode::Off));
            let ips = |field: &str, list: &[String]| IpSet::parse(list).map_err(|e| ConfigError::Invalid(format!("site {label}: {field}: {e}")));
            let allowed_methods: Vec<String> = rs.allowed_methods.iter().map(|m| m.to_ascii_uppercase()).collect();
            if allowed_methods.is_empty() || allowed_methods.iter().any(|m| m.is_empty() || !m.bytes().all(|b| b.is_ascii_alphabetic())) {
                return invalid(format!("site {label}: allowed_methods must be a non-empty list of method names"));
            }
            let rate_limit = rs.rate_limit.as_ref().map(RawRateLimit::build).transpose().map_err(at)?.map(|l| zones.share(Arc::new(l))).transpose().map_err(at)?;
            match &rs.tls {
                Some(RawTls::Files { cert, key }) => tls.push(TlsFiles { hosts: rs.hosts.clone(), cert: cert.clone(), key: key.clone(), acme: false }),
                Some(RawTls::Mode(mode)) if mode == "acme" => {
                    let Some(settings) = &acme else {
                        return invalid(format!("site {label}: tls = \"acme\" needs a [server.acme] section with `dir`"));
                    };
                    // HTTP-01 proves control of one name at a time; a
                    // wildcard would need the DNS challenge.
                    if let Some(bad) = rs.hosts.iter().find(|h| h.contains('*')).filter(|h| !dns01 || *h == "*") {
                        return invalid(format!("site {label}: tls = \"acme\" cannot cover the wildcard host {bad:?}; list the names, use certificate files, or set dns = \"cloudflare\" in [server.acme]"));
                    }
                    if raw.server.listen_http.is_empty() && !dns01 {
                        return invalid(format!("site {label}: tls = \"acme\" needs server.listen_http, which is where the authority checks the host"));
                    }
                    let (cert, key) = settings.files_for(&rs.hosts[0]);
                    tls.push(TlsFiles { hosts: rs.hosts.clone(), cert, key, acme: true });
                }
                Some(RawTls::Mode(mode)) if mode == "on-demand" => {
                    if acme.as_ref().is_none_or(|a| a.on_demand.is_none()) {
                        return invalid(format!("site {label}: tls = \"on-demand\" needs a [server.acme.on_demand] section with `ask`"));
                    }
                    if raw.server.listen_https.is_empty() {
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
                    if rs.tls.is_none() || raw.server.listen_https.is_empty() {
                        return invalid(format!("site {label}: client_ca needs tls on the site and server.listen_https: client certificates are part of HTTPS"));
                    }
                    let key = (path.clone(), rs.client_crl.clone());
                    let ca = match loaded_cas.iter().find(|(k, _)| *k == key) {
                        Some((_, ca)) => ca.clone(),
                        None => {
                            let ca = ClientCa::load(path, &rs.client_crl).map_err(|e| ConfigError::Invalid(format!("site {label}: client_ca: {e}")))?;
                            loaded_cas.push((key, ca.clone()));
                            ca
                        }
                    };
                    Some(ca)
                }
                None => {
                    every_site_requires = false;
                    None
                }
            };
            if rs.https_redirect && raw.server.listen_https.is_empty() {
                return invalid(format!("site {label}: https_redirect needs server.listen_https"));
            }
            let mut rules = Vec::new();
            for raw_rule in rs.rule {
                rules.push(Rule::parse(raw_rule, |s| (400..600).contains(&s)).map_err(|e| ConfigError::Invalid(format!("site {label}: {e}")))?);
            }
            let country_deny = crate::geo::parse_countries(&rs.country_deny).map_err(|e| at(format!("country_deny: {e}")))?;
            let country_allow = crate::geo::parse_countries(&rs.country_allow).map_err(|e| at(format!("country_allow: {e}")))?;
            if geoip.is_none() && (!country_deny.is_empty() || !country_allow.is_empty() || rules.iter().any(Rule::uses_country)) {
                return invalid(format!("site {label}: country_deny, country_allow and country rules need server.geoip_db, the database that says where an address is"));
            }
            let mut exclusions = Vec::new();
            for ex in &rs.exclude {
                let path = ex.path.as_deref().map(PathPattern::parse).transpose().map_err(|e| ConfigError::Invalid(format!("site {label}: exclude: {e}")))?;
                if let Some(bad) = ex.detectors.iter().find(|d| !known.contains(&d.as_str())) {
                    return invalid(format!("site {label}: exclude: unknown detector {bad:?} (known: {})", known.join(", ")));
                }
                if path.is_none() && ex.detectors.is_empty() && ex.locations.is_empty() {
                    return invalid(format!("site {label}: exclude: an entry with no path, detectors or locations would disable inspection; use mode = \"off\""));
                }
                exclusions.push(Exclusion { path, detectors: ex.detectors.clone(), locations: ex.locations.clone() });
            }
            site_names.push(label.clone());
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
                request_headers,
                response_headers,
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
                block_contact: rs.block_contact.clone().or_else(|| raw.server.block_contact.clone()).filter(|c| !c.trim().is_empty()),
                has_challenge,
                challenge,
                allowed_methods,
                ip_deny: ips("ip_deny", &rs.ip_deny)?,
                ip_allow: ips("ip_allow", &rs.ip_allow)?,
                ip_trust: ips("ip_trust", &rs.ip_trust)?,
                country_deny,
                country_allow,
                rate_limit,
                exclusions,
                https_redirect: rs.https_redirect,
                on_demand_tls: matches!(&rs.tls, Some(RawTls::Mode(m)) if m == "on-demand"),
                client_ca,
                rules,
            });
            sites.all.push(site.clone());
            for h in &rs.hosts {
                let dup = || ConfigError::Invalid(format!("host {h:?} is listed in more than one site"));
                if h == "*" {
                    if sites.default.replace(site.clone()).is_some() {
                        return Err(dup());
                    }
                } else if let Some(suffix) = h.strip_prefix("*.") {
                    if suffix.is_empty() || suffix.contains('*') {
                        return invalid(format!("site {label}: bad wildcard host {h:?}"));
                    }
                    let suffix = format!(".{}", suffix.to_ascii_lowercase());
                    if sites.wildcard.iter().any(|(s, _)| *s == suffix) {
                        return Err(dup());
                    }
                    sites.wildcard.push((suffix, site.clone()));
                } else {
                    if h.is_empty() || h.contains('*') || h.contains('/') {
                        return invalid(format!("site {label}: bad host {h:?}"));
                    }
                    if sites.exact.insert(normalize_host(h), site.clone()).is_some() {
                        return Err(dup());
                    }
                }
            }
        }

        if let Some(AdminSettings { tls: Some(AdminTls::Acme { .. }), hosts, .. }) = &admin
            && let Some(h) = hosts.iter().find(|h| sites.exact.contains_key(&normalize_host(h)))
        {
            return invalid(format!("admin.hosts: {h:?} is also a site's host; give the admin interface a name of its own"));
        }
        // A stream koru ends the TLS of needs a certificate like a site.
        for (i, st) in streams.iter().enumerate() {
            let at = format!("stream #{}", i + 1);
            match &st.tls {
                None => {}
                Some(crate::stream::StreamTls::Files { cert, key }) => tls.push(TlsFiles { hosts: st.hosts.clone(), cert: cert.clone(), key: key.clone(), acme: false }),
                Some(crate::stream::StreamTls::Acme) => {
                    let Some(settings) = &acme else {
                        return invalid(format!("{at}: tls = \"acme\" needs a [server.acme] section with `dir`"));
                    };
                    if let Some(bad) = st.hosts.iter().find(|h| h.contains('*')).filter(|_| !dns01) {
                        return invalid(format!("{at}: tls = \"acme\" cannot cover the wildcard host {bad:?}; list the names, use certificate files, or set dns = \"cloudflare\" in [server.acme]"));
                    }
                    if raw.server.listen_http.is_empty() && !dns01 {
                        return invalid(format!("{at}: tls = \"acme\" needs server.listen_http, which is where the authority checks the host"));
                    }
                    let (cert, key) = settings.files_for(&st.hosts[0]);
                    tls.push(TlsFiles { hosts: st.hosts.clone(), cert, key, acme: true });
                }
            }
        }
        if let Some(name) = streams.iter().flat_map(|s| s.names()).find(|n| sites.exact.contains_key(*n)) {
            return invalid(format!("{name:?} is both a [[stream]] host and a site's: a connection is passed through or handled here, not both"));
        }
        for name in streams.iter().filter_map(|s| s.host_name()).chain(tcp.iter().chain(&udp).filter_map(|p| p.target.host_name())) {
            if !upstream_names.iter().any(|n| n == name) {
                upstream_names.push(name.to_string());
            }
        }
        if !raw.server.listen_https.is_empty() && streams.is_empty() && !tls.iter().any(|t| !admin_hosts_only(t, &admin)) && !sites.iter().any(|s| s.on_demand_tls) {
            return invalid("server.listen_https is set but no site has a `tls = { cert, key }`, \"acme\" or \"on-demand\" entry");
        }
        Ok(Self { listen_http: raw.server.listen_http, listen_https: raw.server.listen_https, tls, acme, threads, trusted_proxies, proxy_protocol_from, event_log: raw.server.event_log, access_log: raw.server.access_log, health_path: raw.server.health_path, upgrade_socket: raw.server.upgrade_socket.map(Into::into), upgrade_drain: Duration::from_secs(raw.server.upgrade_drain_secs), limits, handshake_timeout, header_timeout, metrics_path: raw.server.metrics_path, metrics_allow, challenge_key, geoip, sites, site_names, upstream_names, streams, tcp, udp, client_cert_required: every_site_requires && !loaded_cas.is_empty(), client_cas: loaded_cas.into_iter().map(|(_, ca)| ca).collect(), admin })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: &str = r#"
[server]
listen_http = ["127.0.0.1:8080"]

[[site]]
hosts = ["Example.com", "*.example.com"]
upstreams = ["http://127.0.0.1:9000", "https://backend.internal"]
mode = "block"

[[site]]
hosts = ["*.api.example.com"]
upstreams = ["http://[::1]:9001"]
"#;

    #[test]
    fn parses_and_routes() {
        let c = Config::parse(BASE).unwrap();
        let s = c.sites.lookup("EXAMPLE.com:8080").unwrap();
        assert_eq!(s.mode, Mode::Block);
        assert_eq!(s.threshold, 5);
        let pool = s.pool(None).unwrap();
        assert_eq!(*pool.upstream(1), Upstream { host: "backend.internal".into(), port: 443, tls: true, http2: false, ip: None });
        assert_eq!(pool.upstream(0).ip, Some("127.0.0.1".parse().unwrap()));
        assert_eq!(c.sites.iter().count(), 2);
        assert_eq!(c.upstream_names, ["backend.internal"]);
        assert_eq!(c.sites.lookup("a.example.com").unwrap().name, "Example.com");
        assert_eq!(c.sites.lookup("x.api.example.com").unwrap().name, "*.api.example.com");
        assert_eq!(c.sites.lookup("x.api.example.com").unwrap().pool(None).unwrap().upstream(0).host, "::1");
        assert!(c.sites.lookup("other.org").is_none());
        assert!(c.sites.lookup("notexample.com").is_none());
    }

    #[test]
    fn default_site_catches_unknown_hosts() {
        let c = Config::parse(
            "[server]\nlisten_http=[\"127.0.0.1:1\"]\n[[site]]\nhosts=[\"*\"]\nupstreams=[\"http://a\"]\n",
        )
        .unwrap();
        let s = c.sites.lookup("anything").unwrap();
        assert_eq!(s.mode, Mode::Detect);
        assert_eq!(s.pool(None).unwrap().upstream(0).port, 80);
        assert_eq!((s.connect_timeout.as_secs(), s.read_timeout, s.max_body_size), (5, None, None));
    }

    #[test]
    fn policy_options() {
        let c = Config::parse(
            r#"
[server]
listen_http = ["127.0.0.1:1"]
trusted_proxies = ["10.0.0.0/8"]

[[site]]
hosts = ["a"]
upstreams = ["http://a"]
allowed_methods = ["get", "POST"]
ip_deny = ["203.0.113.0/24"]
ip_trust = ["192.0.2.1"]

[site.rate_limit]
requests = 100
window_secs = 10

[[site.exclude]]
path = "/api/paste/*"
detectors = ["xss"]

[[site]]
hosts = ["b"]
upstreams = ["http://b"]
"#,
        )
        .unwrap();
        let a = c.sites.lookup("a").unwrap();
        assert_eq!(a.allowed_methods, ["GET", "POST"]);
        assert!(a.ip_deny.contains("203.0.113.5".parse().unwrap()));
        assert!(a.ip_trust.contains("192.0.2.1".parse().unwrap()));
        assert_eq!(a.rate_limit.as_ref().unwrap().requests, 100);
        assert_eq!(a.exclusions.len(), 1);
        assert!(c.trusted_proxies.contains("10.9.9.9".parse().unwrap()));
        let b = c.sites.lookup("b").unwrap();
        assert!(b.rate_limit.is_none() && b.exclusions.is_empty());
        assert!(b.allowed_methods.contains(&"DELETE".to_string()));
    }

    #[test]
    fn round_robin() {
        let c = Config::parse(BASE).unwrap();
        let s = c.sites.lookup("example.com").unwrap();
        let pool = s.pool(None).unwrap();
        let ports: Vec<u16> = (0..3).map(|_| pool.upstream(pool.pick(&[], &crate::balance::Hint::default()).unwrap()).port).collect();
        assert_eq!(ports, [9000, 443, 9000]);
    }

    #[test]
    fn routes_and_proxy_settings() {
        let c = Config::parse(
            r#"
[server]
listen_http = ["127.0.0.1:1"]
access_log = "/tmp/access.jsonl"

[[site]]
hosts = ["a"]
upstreams = ["http://web:3000"]
connect_timeout_secs = 2
read_timeout_secs = 30
max_body_size = "10MB"

[site.response_headers]
Strict-Transport-Security = "max-age=31536000"

[site.health_check]
path = "/healthz"

[[site.route]]
path = "/api/*"
upstreams = ["http://api-1:4000", "http://api-2:4000"]
strip_prefix = "/api"

[[site.route]]
path = "/old/*"
redirect = "/new{path}"
redirect_status = 301

[[site.route]]
path = "/static/*"
[site.route.response_headers]
Cache-Control = "public, max-age=86400"

[[site]]
hosts = ["www.a"]
redirect = "https://a{uri}"
"#,
        )
        .unwrap();
        assert_eq!(c.access_log.as_deref(), Some("/tmp/access.jsonl"));
        assert_eq!(c.upstream_names, ["web", "api-1", "api-2"]);
        let a = c.sites.lookup("a").unwrap();
        assert_eq!((a.connect_timeout.as_secs(), a.read_timeout.map(|d| d.as_secs()), a.write_timeout, a.max_body_size), (2, Some(30), None, Some(10 << 20)));
        assert_eq!(a.health_check.as_ref().unwrap().path, "/healthz");
        assert_eq!(a.route_for(b"/api/users"), Some(0));
        assert_eq!(a.route_for(b"/x/../api/users"), Some(0));
        assert_eq!(a.route_for(b"/old/page"), Some(1));
        assert_eq!(a.route_for(b"/"), None);
        assert_eq!(a.pool(Some(0)).unwrap().len(), 2);
        assert_eq!(a.pool(Some(2)).unwrap().upstream(0).host, "web", "a route without upstreams uses the site's");
        assert_eq!(a.pool_ids(), [None, Some(0)]);
        assert_eq!((a.mode(None), a.mode(Some(0))), (Mode::Detect, Mode::Detect));
        assert_eq!(a.log_privacy_of(b"/api/users"), (true, None));
        let private = Config::parse("[server]\nlisten_http=[\"127.0.0.1:1\"]\n[[site]]\nhosts=[\"p\"]\nupstreams=[\"http://a\"]\n[[site.route]]\npath=\"/share/*\"\nlog_path=\"prefix\"\n[[site.route]]\npath=\"/cal/*\"\nlog_query=false\n").unwrap();
        let p = private.sites.lookup("p").unwrap();
        assert_eq!(p.log_privacy_of(b"/share/abc/file"), (true, Some("/share/*".to_string())));
        assert_eq!(p.log_privacy_of(b"/cal/feed"), (false, None));
        assert_eq!(p.log_privacy_of(b"/other"), (true, None));
        assert_eq!(p.log_privacy_of(b"/share/abc/../../etc/passwd"), (true, Some("/share/*".to_string())), "what was sent still has the id in it");
        assert_eq!(p.log_privacy_of(b"/x/../cal/feed"), (false, None), "and what it resolves to counts too");
        assert_eq!(p.log_privacy_of(b"/%73hare/abc/../../etc/passwd").1, Some("/share/*".to_string()), "however it is spelled");
        let modes = Config::parse("[server]\nlisten_http=[\"127.0.0.1:1\"]\n[[site]]\nhosts=[\"m\"]\nupstreams=[\"http://a\"]\nmode=\"block\"\n[[site.route]]\npath=\"/webhook\"\nmode=\"off\"\n[[site.route]]\npath=\"/beta/*\"\nmode=\"detect\"\n").unwrap();
        let m = modes.sites.lookup("m").unwrap();
        assert_eq!((m.mode(None), m.mode(m.route_for(b"/webhook")), m.mode(m.route_for(b"/beta/x")), m.mode(m.route_for(b"/other"))), (Mode::Block, Mode::Off, Mode::Detect, Mode::Block));
        let www = c.sites.lookup("www.a").unwrap();
        assert!(www.redirect.is_some() && www.pool(None).is_none() && www.pool_ids().is_empty());

        let site = |body: &str| format!("[server]\nlisten_http=[\"127.0.0.1:1\"]\n[[site]]\nhosts=[\"a\"]\n{body}");
        let up = "upstreams=[\"http://a\"]\n";
        assert!(err(&site("")).contains("upstreams must not be empty"));
        assert!(err(&site(&format!("{up}redirect=\"/x\"\n"))).contains("answers by itself"));
        assert!(err(&site("redirect=\"{path}\"\n")).contains("must start with"));
        assert!(err(&site(&format!("{up}redirect_status=301\n"))).contains("needs redirect"));
        assert!(err(&site(&format!("{up}connect_timeout_secs=0\n"))).contains("connect_timeout_secs"));
        assert!(err(&site(&format!("{up}max_body_size=\"lots\"\n"))).contains("max_body_size"));
        assert!(err(&site(&format!("{up}[site.health_check]\npath=\"x\"\n"))).contains("health_check"));
        assert!(err(&site(&format!("{up}[site.request_headers]\nConnection=\"close\"\n"))).contains("request_headers"));
        assert!(err(&site(&format!("{up}[[site.route]]\npath=\"api\"\n"))).contains("must start with /"));
        assert!(err(&site(&format!("{up}[[site.route]]\npath=\"/a\"\nupstreams=[\"ftp://x\"]\n"))).contains("http://"));
        assert!(Config::parse(&site(&format!("{up}max_body_size=0\n"))).unwrap().sites.lookup("a").unwrap().max_body_size.is_none());
    }

    #[test]
    fn countries() {
        let db = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/test-country.mmdb");
        let file = |server: &str, site: &str| format!("[server]\nlisten_http=[\"127.0.0.1:1\"]\n{server}\n[[site]]\nhosts=[\"a\"]\nupstreams=[\"http://a\"]\n{site}");
        let geo = format!("geoip_db=\"{db}\"");
        let c = Config::parse(&file(&geo, "country_deny=[\"ru\"]\ncountry_allow=[\"TR\",\"de\"]\n")).unwrap();
        let a = c.sites.lookup("a").unwrap();
        assert_eq!((a.country_deny.clone(), a.country_allow.clone()), (vec!["RU".to_string()], vec!["TR".to_string(), "DE".to_string()]));
        assert!(c.geoip.is_some());
        assert!(err(&file("", "country_deny=[\"RU\"]\n")).contains("need server.geoip_db"));
        assert!(err(&file("", "[[site.rule]]\nname=\"x\"\naction=\"block\"\ncountry=[\"RU\"]\n")).contains("need server.geoip_db"));
        assert!(Config::parse(&file(&geo, "[[site.rule]]\nname=\"x\"\naction=\"block\"\ncountry=[\"RU\"]\n")).is_ok());
        assert!(err(&file(&geo, "country_allow=[\"Turkey\"]\n")).contains("country_allow"));
    }

    #[test]
    fn dns_challenge_and_shared_certificates() {
        let file = |acme: &str, rest: &str| format!("[server]\nlisten_https=[\"127.0.0.1:2\"]\n[server.acme]\ndir=\"/tmp/x\"\n{acme}\n{rest}\n[[site]]\nhosts=[\"app.home.example\"]\nupstreams=[\"http://a\"]\n");
        let wild = "[[server.acme.certificate]]\nhosts=[\"*.home.example\",\"home.example\"]";
        // No listen_http is needed: nothing is proved over HTTP.
        let c = Config::parse(&file("dns=\"cloudflare\"\ndns_resolvers=[\"127.0.0.1:8053\"]", wild)).unwrap();
        let dns = c.acme.as_ref().unwrap().dns.as_ref().unwrap();
        assert_eq!((dns.api.as_ref(), dns.credentials.token_file.as_ref(), dns.resolvers.len()), (None, None, 1));
        assert_eq!(dns.provider, crate::dns01::Provider::Rest("cloudflare".into()));
        assert_eq!(c.tls.len(), 1);
        assert_eq!((c.tls[0].hosts.len(), c.tls[0].acme, c.tls[0].cert.as_str()), (2, true, "/tmp/x/certs/_.home.example.crt"));
        assert_eq!(Config::parse(&file("dns=\"cloudflare\"", wild)).unwrap().acme.unwrap().dns.unwrap().resolvers.len(), 2, "public resolvers by default");
        assert!(err(&file("", wild)).contains("a wildcard certificate needs dns"));
        assert!(err(&file("dns=\"bind\"", wild)).contains("not a supported provider (supported: azure, cloudflare, digitalocean"));
        assert!(err(&file("cloudflare_token_file=\"/x\"", "")).contains("are for dns = \"cloudflare\""));
        assert!(err(&file("dns_api=\"https://x\"", "")).contains("need `dns`"));
        assert_eq!(Config::parse(&file("dns=\"linode\"\ndns_wait_secs=900", wild)).unwrap().acme.unwrap().dns.unwrap().wait, Duration::from_secs(900));
        assert_eq!(dns.wait, Duration::from_secs(120));
        assert!(err(&file("dns=\"linode\"\ndns_wait_secs=0", wild)).contains("1 to 3600"));
        for name in ["route53", "gcloud", "azure", "ovh", "hetzner", "digitalocean", "godaddy", "gandi", "linode", "vultr"] {
            assert!(Config::parse(&file(&format!("dns=\"{name}\""), wild)).is_ok(), "{name}");
        }
        assert_eq!(Config::parse(&file("dns=\"hetzner\"\ndns_api=\"http://127.0.0.1:9/v1/\"", wild)).unwrap().acme.unwrap().dns.unwrap().api.as_deref(), Some("http://127.0.0.1:9/v1"));
        assert!(err(&file("dns=\"hetzner\"\ndns_api=\"api.example\"", wild)).contains("must be a URL"));
        assert!(err(&file("dns=\"hetzner\"\ndns_credentials_file=\"/nonexistent-koru\"", wild)).contains("is not a file"));
        assert!(err(&file("dns=\"route53\"\ndns_token_file=\"/etc/hostname\"", wild)).contains("more than one secret"));
        assert!(err(&file("dns=\"cloudflare\"\ndns_token_file=\"/etc/hostname\"\ncloudflare_token_file=\"/etc/hostname\"", wild)).contains("not both"));
        assert!(err(&file("dns=\"cloudflare\"\ncloudflare_token_file=\"/nonexistent-koru\"", wild)).contains("is not a file"));
        assert!(err(&file("dns=\"cloudflare\"\ndns_resolvers=[\"one.one.one.one\"]", wild)).contains("ip:port"));
        assert!(err(&file("dns=\"cloudflare\"", "[[server.acme.certificate]]\nhosts=[]")).contains("hosts must not be empty"));
        assert!(err(&file("dns=\"cloudflare\"", "[[server.acme.certificate]]\nhosts=[\"*\"]")).contains("not a host name"));
        // With DNS-01 a site's own certificate may be a wildcard too.
        let own = "[server]\nlisten_https=[\"127.0.0.1:2\"]\n[server.acme]\ndir=\"/tmp/x\"\ndns=\"cloudflare\"\n[[site]]\nhosts=[\"*.a.example\"]\nupstreams=[\"http://a\"]\ntls=\"acme\"\n";
        assert_eq!(Config::parse(own).unwrap().tls[0].hosts, ["*.a.example"]);
    }

    #[test]
    fn streams() {
        let file = |rest: &str| format!("[server]\nlisten_https=[\"127.0.0.1:2\"]\n[[stream]]\nhosts=[\"turn.example\",\"*.sfu.example\"]\nupstream=\"coturn:5349\"\nproxy_protocol=\"v2\"\n{rest}");
        // Pass-through alone is a valid configuration: no site, no certificate.
        let c = Config::parse(&file("")).unwrap();
        assert_eq!((c.streams.len(), c.sites.len()), (1, 0));
        assert!(c.streams[0].matches("a.sfu.example"));
        assert_eq!(c.upstream_names, ["coturn"]);
        let site = "[[site]]\nhosts=[\"turn.example\"]\nupstreams=[\"http://a\"]\ntls={cert=\"c\",key=\"k\"}\n";
        assert!(err(&file(site)).contains("both a [[stream]] host and a site's"));
        assert!(err("[server]\nlisten_http=[\"127.0.0.1:1\"]\n[[stream]]\nhosts=[\"a\"]\nupstream=\"b:1\"\n").contains("needs server.listen_https"));
        assert!(err(&file("[[stream]]\nhosts=[\"x\"]\nupstream=\"nope\"\n")).contains("stream #2"));
    }

    #[test]
    fn host_normalisation() {
        assert_eq!(normalize_host("A.B:443"), "a.b");
        assert_eq!(normalize_host("[::1]:80"), "::1");
        assert_eq!(normalize_host("a.b."), "a.b");
    }

    #[test]
    fn admin_settings() {
        let base = "[server]\nlisten_http=[\"127.0.0.1:1\"]\n[[site]]\nhosts=[\"a.example\"]\nupstreams=[\"http://a\"]\n";
        let with = |admin: &str| format!("{base}[admin]\ndb=\"x.db\"\n{admin}");
        let ok = Config::parse(&with("listen=\"127.0.0.1:9\"")).unwrap().admin.unwrap();
        assert_eq!(ok.tls, None);
        assert!(err(&with("listen=\"0.0.0.0:9\"")).contains("needs admin.tls"));
        assert!(Config::parse(&with("listen=\"0.0.0.0:9\"\ninsecure_plain_http=true")).is_ok());
        let s = Config::parse(&with("listen=\"0.0.0.0:9\"\ntls=\"self-signed\"")).unwrap();
        assert_eq!(s.admin.unwrap().tls, Some(AdminTls::SelfSigned));
        assert!(err(&with("listen=\"0.0.0.0:9\"\ntls=\"self-signed\"\ninsecure_plain_http=true")).contains("contradict"));
        assert!(err(&with("listen=\"0.0.0.0:9\"\ntls=\"acme\"\nhosts=[\"admin.example\"]")).contains("[server.acme]"));
        let acme = "[server]\nlisten_http=[\"127.0.0.1:1\"]\n[server.acme]\ndir=\"/tmp/acme\"\n[[site]]\nhosts=[\"a.example\"]\nupstreams=[\"http://a\"]\n[admin]\ndb=\"x.db\"\nlisten=\"0.0.0.0:9\"\ntls=\"acme\"\n".to_string();
        assert!(err(&acme).contains("needs admin.hosts"));
        assert!(err(&format!("{acme}hosts=[\"a.example\"]")).contains("also a site's host"));
        let c = Config::parse(&format!("{acme}hosts=[\"admin.example\"]")).unwrap();
        assert!(matches!(c.admin.unwrap().tls, Some(AdminTls::Acme { .. })));
        assert_eq!((c.tls.len(), c.tls[0].acme), (1, true));
        assert!(err(&with("listen=\"127.0.0.1:9\"\ntls=\"auto\"")).contains("admin.tls must be"));
    }

    #[test]
    fn oidc_settings() {
        let file = |oidc: &str| format!("[server]\nlisten_http=[\"127.0.0.1:1\"]\n[[site]]\nhosts=[\"a\"]\nupstreams=[\"http://a\"]\n[admin]\nlisten=\"127.0.0.1:9\"\ndb=\"x.db\"\n[admin.oidc]\n{oidc}");
        let base = "issuer=\"https://id.example/\"\nclient_id=\"koru\"\nredirect_url=\"https://waf.example/api/v1/auth/oidc/callback\"\n";
        let o = Config::parse(&file(&format!("{base}allowed_groups=[\"admins\"]"))).unwrap().admin.unwrap().oidc.unwrap();
        assert_eq!((o.issuer.as_str(), o.user_claim.as_str(), o.groups_claim.as_str(), o.name.as_str()), ("https://id.example", "preferred_username", "groups", "single sign-on"));
        assert_eq!(o.scopes, ["openid", "profile", "email"]);
        assert!(err(&file(base)).contains("allowed_users or allowed_groups"));
        assert!(err(&file(&base.replace("https://id.example/", "http://id.example"))).contains("issuer must be"));
        assert!(err(&file(&base.replace("https://waf.example", "http://waf.example"))).contains("redirect_url must be an https"));
        assert!(err(&file(&base.replace("/api/v1/auth/oidc/callback", "/callback"))).contains("followed by"));
        assert!(err(&file(&format!("{base}allowed_users=[\"a\"]\nscopes=[\"profile\"]"))).contains("openid"));
        assert!(err(&file(&format!("{base}allowed_users=[\"a\"]\nclient_secret_file=\"/nonexistent-koru\""))).contains("not a file"));
        // A provider on this machine may be plain HTTP (development, tests).
        let local = base.replace("https://id.example/", "http://127.0.0.1:9000").replace("https://waf.example", "http://localhost:9090");
        assert!(Config::parse(&file(&format!("{local}allowed_users=[\"a\"]"))).is_ok());
        assert!(err(&file(&format!("{}allowed_users=[\"a\"]", base.replace("https://id.example/", "http://127.0.0.1.evil.example")))).contains("issuer must be"));
    }

    #[test]
    fn client_certificates() {
        let dir = std::env::temp_dir().join(format!("koru-config-mtls-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let ca = dir.join("ca.pem");
        std::fs::write(&ca, crate::mtls::testing::authority("staff").pem()).unwrap();
        let ca = ca.display();
        let head = "[server]\nlisten_http=[\"127.0.0.1:1\"]\nlisten_https=[\"127.0.0.1:2\"]\n";
        let site = |host: &str, extra: &str| format!("[[site]]\nhosts=[\"{host}\"]\nupstreams=[\"http://a\"]\ntls={{cert=\"c\",key=\"k\"}}\n{extra}\n");
        let one = Config::parse(&format!("{head}{}{}", site("a", &format!("client_ca=\"{ca}\"")), site("b", ""))).unwrap();
        assert_eq!(one.client_cas.len(), 1);
        assert!(!one.client_cert_required, "site b takes anyone, so the listener cannot insist");
        assert!(one.sites.lookup("a").unwrap().client_ca.is_some() && one.sites.lookup("b").unwrap().client_ca.is_none());
        let all = Config::parse(&format!("{head}{}{}", site("a", &format!("client_ca=\"{ca}\"")), site("b", &format!("client_ca=\"{ca}\"")))).unwrap();
        assert_eq!(all.client_cas.len(), 1, "the same authority is loaded once");
        assert!(all.client_cert_required);
        assert!(err(&format!("{head}{}", site("a", "client_crl=[\"x\"]"))).contains("client_crl needs client_ca"));
        assert!(err(&format!("{head}{}", site("a", "client_ca=\"/nonexistent.pem\""))).contains("cannot read"));
        let no_tls = format!("{head}[[site]]\nhosts=[\"a\"]\nupstreams=[\"http://a\"]\nclient_ca=\"{ca}\"\n{}", site("b", ""));
        assert!(err(&no_tls).contains("client_ca needs tls"));
        let admin = |extra: &str| format!("[server]\nlisten_http=[\"127.0.0.1:1\"]\n[[site]]\nhosts=[\"a\"]\nupstreams=[\"http://a\"]\n[admin]\nlisten=\"127.0.0.1:9\"\ndb=\"x.db\"\n{extra}");
        assert!(err(&admin(&format!("client_ca=\"{ca}\""))).contains("needs admin.tls"));
        let ok = Config::parse(&admin(&format!("tls=\"self-signed\"\nclient_ca=\"{ca}\""))).unwrap();
        assert_eq!(ok.admin.unwrap().client_ca.as_deref(), Some(ca.to_string().as_str()));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    fn err(text: &str) -> String {
        Config::parse(text).unwrap_err().to_string()
    }

    #[test]
    fn dns_providers() {
        let head = "[server]\nlisten_https=[\"127.0.0.1:2\"]\n[server.acme]\ndir=\"/tmp/x\"\n";
        let tail = "[[server.acme.certificate]]\nhosts=[\"*.a.example\"]\n[[site]]\nhosts=[\"x.a.example\"]\nupstreams=[\"http://a\"]\n";
        let provider = |dns: &str| Config::parse(&format!("{head}{dns}\n{tail}")).map(|c| c.acme.unwrap().dns.unwrap().provider);
        assert_eq!(provider("dns=\"exec\"\ndns_exec=[\"/usr/local/bin/hook\", \"--zone\", \"a\"]").unwrap(), crate::dns01::Provider::Exec(vec!["/usr/local/bin/hook".into(), "--zone".into(), "a".into()]));
        assert_eq!(provider("dns=\"httpreq\"\ndns_httpreq=\"http://127.0.0.1:8080\"").unwrap(), crate::dns01::Provider::HttpReq { url: "http://127.0.0.1:8080".into(), auth_file: None });
        let e = |dns: &str| provider(dns).unwrap_err().to_string();
        assert!(e("dns=\"exec\"").contains("needs dns_exec"));
        assert!(e("dns=\"httpreq\"\ndns_httpreq=\"ftp://x\"").contains("needs dns_httpreq"));
        assert!(e("dns=\"exec\"\ndns_exec=[\"/x\"]\ndns_api=\"https://x\"").contains("nothing of the other providers"));
        assert!(e("dns_exec=[\"/x\"]").contains("need `dns`"));
        assert!(e("dns=\"bind\"").contains("exec, gandi, gcloud, godaddy, hetzner, httpreq"));
        assert_eq!(provider("dns=\"route53\"").unwrap(), crate::dns01::Provider::Route53);
    }

    #[test]
    fn rate_limit_zones() {
        let head = "[server]\nlisten_http=[\"127.0.0.1:1\"]\n";
        let limit = |terms: &str| format!("[site.route.rate_limit]\n{terms}\n");
        let text = format!(
            "{head}[[site]]\nhosts=[\"a\"]\nupstreams=[\"http://a\"]\n[[site.route]]\npath=\"/login\"\n{}[[site.route]]\npath=\"/signup\"\n{}[[site.route]]\npath=\"/other\"\n{}[[site]]\nhosts=[\"b\"]\nupstreams=[\"http://b\"]\n[site.rate_limit]\nrequests=5\nwindow_secs=60\nburst=10\nzone=\"auth\"\n",
            limit("requests=5\nwindow_secs=60\nburst=10\nzone=\"auth\""),
            limit("requests=5\nwindow_secs=60\nburst=10\nzone=\"auth\""),
            limit("requests=5\nwindow_secs=60\nburst=10"),
        );
        let c = Config::parse(&text).unwrap();
        let a = c.sites.lookup("a").unwrap();
        let of = |i: usize| a.routes[i].rate_limit.clone().unwrap();
        assert!(Arc::ptr_eq(&of(0), &of(1)), "one counter for both routes");
        assert!(!Arc::ptr_eq(&of(0), &of(2)), "no zone: its own");
        assert!(Arc::ptr_eq(&of(0), c.sites.lookup("b").unwrap().rate_limit.as_ref().unwrap()), "and across sites");
        assert_eq!(of(0).burst, Some(10));
        let differs = text.replacen("requests=5\nwindow_secs=60\nburst=10\nzone=\"auth\"", "requests=6\nwindow_secs=60\nburst=10\nzone=\"auth\"", 1);
        assert!(err(&differs).contains("a zone is one limit"));
        assert!(err(&text.replace("burst=10", "burst=0")).contains("at least 1"));
    }

    #[test]
    fn tcp_and_udp_ports() {
        let base = "[server]\nlisten_http=[\"0.0.0.0:80\"]\n[admin]\nlisten=\"127.0.0.1:9090\"\ndb=\"/tmp/x.db\"\n";
        let ok = Config::parse("[server]\n[[tcp]]\nlisten=\"0.0.0.0:3478\"\nupstream=\"turn:3478\"\n[[udp]]\nlisten=\"0.0.0.0:3478\"\nupstream=\"turn:3478\"\n").unwrap();
        assert_eq!((ok.tcp.len(), ok.udp.len()), (1, 1), "TCP and UDP on one port number; ports alone are enough");
        assert!(ok.upstream_names.contains(&"turn".to_string()));
        assert!(err(&format!("{base}[[tcp]]\nlisten=\"127.0.0.1:80\"\nupstream=\"a:1\"\n")).contains("already used by listener 0.0.0.0:80"));
        assert!(err(&format!("{base}[[tcp]]\nlisten=\"0.0.0.0:9090\"\nupstream=\"a:1\"\n")).contains("already used by admin.listen"));
        assert!(err("[server]\n[[tcp]]\nlisten=\"0.0.0.0:25\"\nupstream=\"a:1\"\n[[tcp]]\nlisten=\"10.0.0.1:25\"\nupstream=\"b:1\"\n").contains("already used by tcp 0.0.0.0:25"));
        assert!(err("[server]\n[[udp]]\nlisten=\"0.0.0.0:53\"\nupstream=\"a:1\"\n[[udp]]\nlisten=\"0.0.0.0:53\"\nupstream=\"b:1\"\nname=\"two\"\n").contains("udp two"));
        assert!(err("[server]\n[[udp]]\nlisten=\"0.0.0.0:53\"\nupstream=\"a:1\"\nproxy_protocol=\"v1\"\n").contains("udp #1"));
    }

    #[test]
    fn on_demand_settings() {
        let https = "[server]\nlisten_http=[\"127.0.0.1:1\"]\nlisten_https=[\"127.0.0.1:2\"]\n";
        let site = "[[site]]\nhosts=[\"*\"]\nupstreams=[\"http://a\"]\ntls=\"on-demand\"\n";
        assert!(err(&format!("{https}{site}")).contains("[server.acme.on_demand]"));
        let acme = "[server.acme]\ndir=\"/tmp/x\"\n[server.acme.on_demand]\n";
        let c = Config::parse(&format!("{https}{acme}ask=\"http://backend/ok\"\nallowed_suffixes=[\".Customers.Example\"]\n{site}")).unwrap();
        let od = c.acme.unwrap().on_demand.unwrap();
        assert_eq!(od.allowed_suffixes, ["customers.example"]);
        assert_eq!(od.challenges, [crate::ondemand::Challenge::TlsAlpn01, crate::ondemand::Challenge::Http01]);
        assert!(c.sites.lookup("anything.example").unwrap().on_demand_tls);
        assert!(c.tls.is_empty(), "no certificate files for an on-demand site");
        assert!(err(&format!("{https}{acme}ask=\"ftp://x\"\n{site}")).contains("ask must be"));
        assert!(err(&format!("{https}{acme}ask=\"http://x\"\nchallenges=[\"dns-01\"]\n{site}")).contains("not \"tls-alpn-01\""));
        assert!(err(&format!("{https}{acme}ask=\"http://x\"\nallowed_suffixes=[\"10.0.0.1\"]\n{site}")).contains("IP address"));
        assert!(err(&format!("[server]\nlisten_http=[\"127.0.0.1:1\"]\n{acme}ask=\"http://x\"\n{site}")).contains("needs server.listen_https"));
    }

    #[test]
    fn rejects_bad_configs() {
        assert!(err("[server]\nlisten_http=[]\n").contains("at least one address"));
        let https = "[server]\nlisten_http=[\"127.0.0.1:1\"]\nlisten_https=[\"127.0.0.1:2\"]\n";
        assert!(err(&format!("{https}[[site]]\nhosts=[\"a\"]\nupstreams=[\"http://a\"]\ntls=\"acme\"\n")).contains("[server.acme]"));
        assert!(err(&format!("{https}[server.acme]\ndir=\"/tmp/x\"\n[[site]]\nhosts=[\"*.a\"]\nupstreams=[\"http://a\"]\ntls=\"acme\"\n")).contains("wildcard"));
        assert!(err(&format!("{https}[[site]]\nhosts=[\"a\"]\nupstreams=[\"http://a\"]\ntls=\"auto\"\n")).contains("must be"));
        let ok = Config::parse(&format!("{https}[server.acme]\ndir=\"/tmp/x\"\n[[site]]\nhosts=[\"A.example\",\"b.example\"]\nupstreams=[\"http://a\"]\ntls=\"acme\"\n")).unwrap();
        assert_eq!((ok.tls[0].cert.as_str(), ok.tls[0].acme), ("/tmp/x/certs/a.example.crt", true));
        assert_eq!(ok.acme.unwrap().directory, LETS_ENCRYPT);
        assert!(err("[server]\nlisten_https=[\"127.0.0.1:1\"]\n[[site]]\nhosts=[\"a\"]\nupstreams=[\"http://a\"]\n").contains("no site has"));
        assert!(err("[server]\nlisten_http=[\"127.0.0.1:1\"]\n[[site]]\nhosts=[\"a\"]\nupstreams=[\"http://a\"]\nhttps_redirect=true\n").contains("https_redirect needs"));
        assert!(err("[server]\nlisten_http=[\"localhost\"]\n").contains("ip:port"));
        assert!(err("[server]\nlisten_http=[\"127.0.0.1:1\"]\n").contains("at least one [[site]]"));
        let site = |body: &str| format!("[server]\nlisten_http=[\"127.0.0.1:1\"]\n[[site]]\n{body}");
        assert!(err(&site("hosts=[\"a\"]\nupstreams=[\"ftp://a\"]\n")).contains("http://"));
        assert!(err(&site("hosts=[\"a\"]\nupstreams=[\"http://a/path\"]\n")).contains("path"));
        assert!(err(&site("hosts=[\"a\"]\nupstreams=[\"http://a\"]\nmode=\"nope\"\n")).contains("invalid configuration"));
        assert!(err(&site("hosts=[\"a\"]\nupstreams=[\"http://a\"]\ntypo=1\n")).contains("invalid configuration"));
        assert!(err(&site("hosts=[\"a\"]\nupstreams=[\"http://a\"]\nthreshold=0\n")).contains("threshold"));
        let ok = "hosts=[\"a\"]\nupstreams=[\"http://a\"]\n";
        assert!(err(&site(&format!("{ok}ip_deny=[\"nope\"]\n"))).contains("ip_deny"));
        assert!(err(&site(&format!("{ok}allowed_methods=[]\n"))).contains("allowed_methods"));
        assert!(err(&site(&format!("{ok}[site.rate_limit]\nrequests=0\nwindow_secs=1\n"))).contains("rate_limit"));
        assert!(err(&site(&format!("{ok}[[site.exclude]]\ndetectors=[\"nosuch\"]\n"))).contains("unknown detector"));
        assert!(err(&site(&format!("{ok}[[site.exclude]]\n"))).contains("disable inspection"));
        assert!(err(&site(&format!("{ok}[[site.exclude]]\npath=\"x\"\n"))).contains("must start with /"));
        let two = format!("{}[[site]]\nhosts=[\"A\"]\nupstreams=[\"http://b\"]\n", site("hosts=[\"a\"]\nupstreams=[\"http://a\"]\n"));
        assert!(err(&two).contains("more than one site"));
    }
}
