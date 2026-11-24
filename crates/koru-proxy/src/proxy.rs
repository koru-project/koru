//! The Pingora `ProxyHttp` implementation: routing, inspection, verdicts.

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::net::IpAddr;

use crate::ban::Offence;
use std::sync::Arc;
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use async_trait::async_trait;
use bytes::{Bytes, BytesMut};
use koru_engine::{Engine, Request, Verdict};
use pingora::Result;
use pingora::http::ResponseHeader;
use pingora::modules::http::compression::ResponseCompression;
use pingora::proxy::{ProxyHttp, Session};
use pingora::upstreams::peer::HttpPeer;

use crate::config::{Config, Mode, OnError, OversizeBody, Site, SiteTable};
use crate::acme::{CHALLENGE_PATH, Challenges};
use crate::events::EventSink;
use crate::files::Files;
use crate::policy::{self, IpSet};
use crate::rules;
use crate::telemetry::{SiteCounters, Telemetry};
use std::collections::HashMap;

/// Everything a request needs that changes on a config reload.
pub struct Runtime {
    pub sites: SiteTable,
    pub trusted_proxies: IpSet,
    /// Load balancers whose connections start with a PROXY protocol header.
    pub proxy_protocol_from: IpSet,
    /// Whether any site has `tls = "on-demand"`.
    pub on_demand_sites: bool,
    /// The HTTPS listeners: connections arriving on these are TLS.
    pub https: Vec<std::net::SocketAddr>,
    pub engine: Engine,
    pub events: EventSink,
    /// The path that answers "koru is up".
    health_path: Option<String>,
    metrics_path: Option<String>,
    metrics_allow: IpSet,
    /// How long a client may take over the TLS handshake and a request's head.
    pub handshake_timeout: Option<Duration>,
    pub header_timeout: Option<Duration>,
    /// Signs the browser challenge; the process's own key when absent.
    challenge_key: Option<Arc<Vec<u8>>>,
    /// One line per request, when an access log is configured.
    access: Option<EventSink>,
    geoip: Option<Arc<crate::geo::GeoIp>>,
    /// Server names passed through without decrypting (see `stream`).
    pub streams: Vec<crate::stream::StreamRoute>,
    /// `[[tcp]]` and `[[udp]]` ports (listeners are fixed at start; the
    /// rest of an entry follows reloads).
    pub tcp: Vec<crate::stream::PortRoute>,
    pub udp: Vec<crate::stream::PortRoute>,
    pub telemetry: Arc<Telemetry>,
    /// Each site's counters, looked up by site name without a lock.
    counters: HashMap<String, Arc<SiteCounters>>,
}

impl Runtime {
    /// Build the runtime for a configuration; opens the event log.
    pub fn new(config: Config, telemetry: Arc<Telemetry>) -> Result<Self, String> {
        let events = match &config.event_log {
            Some(path) => EventSink::open(path)?,
            None => EventSink::to_log(),
        };
        let access = config.access_log.as_deref().map(EventSink::open).transpose()?;
        let counters = config.site_names.iter().map(|n| (n.clone(), telemetry.site(n))).collect();
        let on_demand_sites = config.sites.iter().any(|s| s.on_demand_tls);
        let https = config.listen_https.iter().filter_map(|l| l.parse().ok()).collect();
        Ok(Self { sites: config.sites, trusted_proxies: config.trusted_proxies, proxy_protocol_from: config.proxy_protocol_from, on_demand_sites, https, engine: Engine::new(), events, health_path: config.health_path, metrics_path: config.metrics_path, metrics_allow: config.metrics_allow, challenge_key: config.challenge_key, handshake_timeout: config.handshake_timeout, header_timeout: config.header_timeout, access, geoip: config.geoip, streams: config.streams, tcp: config.tcp, udp: config.udp, telemetry, counters })
    }

    /// The country of an address, when a GeoIP database is configured.
    pub fn country(&self, ip: Option<IpAddr>) -> Option<String> {
        self.geoip.as_ref()?.country(ip?)
    }

    /// Note a passed-through connection in the access log.
    /// Whether a connection that arrived on `local` is on an HTTPS listener.
    pub fn is_https(&self, local: std::net::SocketAddr) -> bool {
        self.https.iter().any(|l| l.port() == local.port() && (l.ip().is_unspecified() || l.ip() == local.ip()))
    }

    pub fn log_stream(&self, record: serde_json::Value) {
        if let Some(log) = &self.access {
            log.write(record);
        }
    }

    /// Whether addresses are being located.
    pub fn has_geoip(&self) -> bool {
        self.geoip.is_some()
    }

    fn counters(&self, site: &Site) -> Option<&SiteCounters> {
        self.counters.get(&site.name).map(|c| &**c)
    }
}

/// The running configuration, shared between the proxy and the reloader.
pub type SharedRuntime = Arc<ArcSwap<Runtime>>;

pub struct KoruProxy {
    runtime: SharedRuntime,
    /// ACME challenge responses to serve while a certificate is being issued.
    challenges: Arc<Challenges>,
    /// Upstream host names, resolved and cached.
    resolver: Arc<crate::resolve::Resolver>,
    /// Connections to forward-authentication services, kept between checks.
    auth_connector: std::sync::OnceLock<pingora::connectors::http::Connector>,
}

impl KoruProxy {
    pub fn new(runtime: Runtime, challenges: Arc<Challenges>, resolver: Arc<crate::resolve::Resolver>) -> Self {
        Self { runtime: Arc::new(ArcSwap::from_pointee(runtime)), challenges, resolver, auth_connector: std::sync::OnceLock::new() }
    }

    /// A handle for replacing the running configuration; in-flight requests
    /// keep the one they started with.
    pub fn handle(&self) -> SharedRuntime {
        self.runtime.clone()
    }
}

#[derive(Default)]
pub struct Ctx {
    site: Option<Arc<Site>>,
    /// The address the request is attributed to.
    client: Option<IpAddr>,
    /// The TCP peer is one of our trusted proxies.
    via_trusted_proxy: bool,
    /// The client connection is TLS.
    tls: bool,
    /// The start of a streamed body, held back until it has been inspected.
    prefix: Option<Prefix>,
    /// The verified client certificate: subject and SHA-256 fingerprint.
    client_cert: Option<(String, String)>,
    /// The site's route this request falls under.
    route: Option<usize>,
    /// The request target for the upstream, when a route changes it.
    rewritten: Option<Vec<u8>>,
    /// The upstream chosen for this attempt, and those that failed before it.
    picked: Option<usize>,
    /// The address connected to for `picked`.
    picked_ip: Option<std::net::IpAddr>,
    tried: Vec<usize>,
    /// The request counts as in progress on `picked` while this lives.
    in_flight: Option<crate::balance::InFlight>,
    /// The cookie that keeps this browser on `picked`, to set on the answer.
    sticky: Option<String>,
    /// The upstream's answer was turned down in favour of another upstream.
    retrying: bool,
    /// A named upstream that refused: look it up again before the retry.
    recheck: Option<(usize, std::net::IpAddr)>,
    /// Each request rechecks a name once.
    rechecked: bool,
    /// The upstream that was reached.
    upstream: Option<String>,
    /// Request body bytes so far, for `max_body_size`.
    body_seen: u64,
    /// Who signed in with basic authentication.
    user: Option<String>,
    /// Headers the forward-authentication service set for the upstream.
    auth_headers: Vec<(http::HeaderName, http::HeaderValue)>,
    /// Not worth a line in the access log (health checks).
    quiet: bool,
    started: Option<Instant>,
    /// What the client's `Accept-Encoding` said, before it was narrowed to
    /// the one coding koru compresses with.
    accept_encoding: Option<String>,
    /// This response's `{nonce}`, for headers and substituted pages.
    nonce: crate::route::Nonce,
}

struct Prefix {
    /// The configuration the request started with.
    runtime: Arc<Runtime>,
    held: BytesMut,
}

/// What to do with a request after inspection.
enum Decision {
    Forward,
    Block { status: u16, event_id: String, error: &'static str },
}

/// Run the engine on the request with `body`, apply the site's exclusions
/// and mode, and log the event.
/// The inspection mode for a request: its route's, or the site's.
fn mode_of(site: &Site, session: &Session) -> Mode {
    if site.routes.is_empty() {
        return site.mode;
    }
    site.mode(site.route_for(path_and_query(session.req_header()).0))
}

fn judge(rt: &Runtime, site: &Site, session: &Session, client: Option<IpAddr>, body: &[u8]) -> Decision {
    let header = session.req_header();
    let mode = mode_of(site, session);
    let request = Request {
        method: header.method.as_str(),
        target: header.raw_path(),
        headers: header.headers.iter().map(|(n, v)| (n.as_str(), v.as_bytes())).collect(),
        body,
    };
    let mut verdict = match catch_unwind(AssertUnwindSafe(|| rt.engine.inspect(&request))) {
        Ok(v) => v,
        Err(_) => {
            let event_id = new_event_id();
            log::error!(target: "koru::event", "engine panicked; event_id={event_id} site={} on_error={:?}", site.name, site.on_error);
            if site.on_error == OnError::Block && mode == Mode::Block {
                return Decision::Block { status: 500, event_id, error: "request could not be inspected" };
            }
            return Decision::Forward;
        }
    };
    if verdict.findings.is_empty() {
        return Decision::Forward;
    }
    // Findings the site has chosen to ignore here.
    if !site.exclusions.is_empty() {
        let raw = header.raw_path();
        let path = raw.split(|&b| b == b'?').next().unwrap_or(raw);
        let active: Vec<_> = site.exclusions.iter().filter(|e| e.applies_to_path(path)).collect();
        if !active.is_empty() {
            verdict.findings.retain(|f| !active.iter().any(|e| e.covers(f.source, &f.location)));
            if verdict.findings.is_empty() {
                return Decision::Forward;
            }
        }
    }
    // Whoever sends what the engine finds something in is challenged from
    // now on, where the site challenges the suspicious.
    if site.has_challenge
        && let Some(ip) = client
    {
        crate::challenge::state().suspect(&site.name, ip, site.challenge.suspect_for);
    }
    let attack = verdict.is_attack(site.threshold);
    let block = attack && mode == Mode::Block;
    let action = match (attack, block) {
        (_, true) => "block",
        (true, false) => "detect",
        (false, _) => "pass",
    };
    let event_id = new_event_id();
    let reason = if attack { "attack detected" } else { "below threshold" };
    log_event(rt, site, session, client, Outcome { event_id: &event_id, action, reason, verdict: Some(&verdict) });
    if block {
        strike(rt, site, session, client, Offence::Block);
        Decision::Block { status: site.block_status, event_id, error: "blocked by koru" }
    } else {
        Decision::Forward
    }
}

/// Count a refusal towards a ban, where the site bans; the refusal that
/// brings the ban is the one event written about it.
fn strike(rt: &Runtime, site: &Site, session: &Session, client: Option<IpAddr>, offence: Offence) {
    let (Some(ban), Some(ip)) = (&site.ban, client) else { return };
    if !ban.count.contains(&offence) || site.ip_trust.contains(ip) {
        return;
    }
    if crate::ban::state().strike(&site.name, ip, ban) {
        let reason = format!("banned for {}s: refused {} times within {}s", ban.lasts.as_secs(), ban.after, ban.within.as_secs());
        log_event(rt, site, session, client, Outcome { event_id: &new_event_id(), action: "ban", reason: &reason, verdict: None });
    }
}

fn request_host(session: &Session) -> Option<&str> {
    let req = session.req_header();
    req.headers
        .get(http::header::HOST)
        .and_then(|v| v.to_str().ok())
        .or_else(|| req.uri.host())
}

/// The request's path and query string (without its `?`), as sent.
fn path_and_query(req: &pingora::http::RequestHeader) -> (&[u8], Option<&[u8]>) {
    let raw = req.raw_path();
    if raw.first() == Some(&b'/') {
        return match raw.iter().position(|&b| b == b'?') {
            Some(i) => (&raw[..i], Some(&raw[i + 1..])),
            None => (raw, None),
        };
    }
    // `GET http://host/path` and `OPTIONS *`.
    let path = req.uri.path();
    (if path.starts_with('/') { path.as_bytes() } else { b"/" }, req.uri.query().map(str::as_bytes))
}

fn declared_length(session: &Session) -> Option<usize> {
    session
        .req_header()
        .headers
        .get(http::header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.trim().parse().ok())
}

/// A gRPC call (`Content-Type: application/grpc…`). Its body is a stream
/// of binary messages that may never end while the client waits for
/// answers, and that the engine could not read anyway: never held back,
/// never inspected. The path and headers are, as for any request.
fn is_grpc(session: &Session) -> bool {
    session.req_header().headers.get(http::header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).is_some_and(|t| t.trim_start().to_ascii_lowercase().starts_with("application/grpc"))
}

/// What a banned client is told.
const BANNED: &str = "too many refused requests; try again later";

/// A stable word for what an answer of koru's own means, for clients that
/// act on it (`"code"` in the JSON body): the text in `"error"` may change.
fn error_code(status: u16, error: &str) -> &'static str {
    // Whatever block_status says.
    if error == "blocked by koru" {
        return "blocked";
    }
    // A client can tell "load a page first" from "you may not".
    if error == "browser check required" {
        return "challengeRequired";
    }
    if error == BANNED {
        return "banned";
    }
    match status {
        401 => "unauthorized",
        403 => "forbidden",
        404 => "notFound",
        405 => "methodNotAllowed",
        413 => "bodyTooLarge",
        421 => "misdirected",
        429 => "rateLimited",
        500..=599 => "unavailable",
        _ => "refused",
    }
}

/// An answer koru writes itself: the site's own page for the status when
/// it has one; for a refusal with an event id, koru's block page to a
/// browser; a short JSON body otherwise.
async fn answer(session: &mut Session, site: Option<&Site>, status: u16, error: &str, event_id: Option<&str>, extra: &[(http::HeaderName, String)]) -> Result<()> {
    let header = |name: http::header::HeaderName| session.req_header().headers.get(name).and_then(|v| v.to_str().ok());
    let host = request_host(session).map(crate::config::normalize_host).unwrap_or_default();
    let time = crate::events::rfc3339(std::time::SystemTime::now());
    let nonce = crate::route::Nonce::default();
    let page = site.and_then(|s| s.error_pages.render(status, event_id.unwrap_or_default(), &host, &time));
    let (content_type, body) = match page {
        Some(page) => page,
        // A visitor blocked by mistake can send the id to whoever runs the site.
        None if status != 401 && event_id.is_some() && crate::blockpage::wants_html(header(http::header::ACCEPT)) => {
            let lang = crate::blockpage::Lang::from_accept(header(http::header::ACCEPT_LANGUAGE));
            let details = crate::blockpage::Details { status, event_id: event_id.unwrap_or_default(), host: &host, time: &time, contact: site.and_then(|s| s.block_contact.as_deref()) };
            let page = crate::blockpage::render(lang, &details);
            ("text/html; charset=utf-8", Bytes::from(match site {
                Some(site) => site.response_headers.sign_styles(page, &nonce),
                None => page,
            }))
        }
        None => {
            let mut json = serde_json::Map::new();
            json.insert("error".into(), error.into());
            json.insert("code".into(), error_code(status, error).into());
            if let Some(id) = event_id {
                json.insert("event_id".into(), id.into());
            }
            ("application/json", Bytes::from(serde_json::Value::Object(json).to_string()))
        }
    };
    let mut resp = ResponseHeader::build(status, Some(4 + extra.len()))?;
    resp.insert_header(http::header::CONTENT_TYPE, content_type)?;
    resp.insert_header(http::header::CONTENT_LENGTH, body.len().to_string())?;
    resp.insert_header(http::header::CACHE_CONTROL, "no-store")?;
    for (name, value) in extra {
        resp.insert_header(name.clone(), value.as_str())?;
    }
    // The site's response headers go on what koru says itself, too: a
    // browser must see Strict-Transport-Security on an error as on a page.
    if let Some(site) = site {
        site.response_headers.apply_response(&mut resp, &nonce)?;
    }
    session.write_response_header(Box::new(resp), false).await?;
    session.write_response_body(Some(body), true).await
}

/// One line per noteworthy request, as JSON, under the `koru::event` target.
/// What happened to a request, for the event log.
struct Outcome<'a> {
    event_id: &'a str,
    action: &'a str,
    reason: &'a str,
    verdict: Option<&'a Verdict>,
}

/// What may be written about a request: its target and referer without
/// the parts the site keeps out of its logs.
struct Logged {
    target: String,
    referer: Option<String>,
    /// The query string is kept out.
    hides_query: bool,
    /// Something is kept out.
    private: bool,
}

const REDACTED: &str = "[redacted]";

fn logged(site: Option<&Site>, req: &pingora::http::RequestHeader) -> Logged {
    let referer = req.headers.get(http::header::REFERER).map(|v| String::from_utf8_lossy(v.as_bytes()).into_owned());
    let (path, query) = path_and_query(req);
    let (log_query, path_stands_in) = match site {
        Some(site) => site.log_privacy_of(path),
        None => (true, None),
    };
    if log_query && path_stands_in.is_none() {
        return Logged { target: String::from_utf8_lossy(req.raw_path()).into_owned(), referer, hides_query: false, private: false };
    }
    let mut target = path_stands_in.clone().unwrap_or_else(|| String::from_utf8_lossy(path).into_owned());
    if let Some(q) = query {
        target.push('?');
        target.push_str(if log_query { std::str::from_utf8(q).unwrap_or(REDACTED) } else { REDACTED });
    }
    // The page a request came from is usually on the same site, with the
    // same kind of address.
    let referer = referer.map(|r| {
        let after_scheme = r.find("://").map_or(0, |i| i + 3);
        let cut = if path_stands_in.is_some() { r[after_scheme..].find(['/', '?', '#']) } else { r[after_scheme..].find(['?', '#']) };
        match cut {
            Some(i) => format!("{}{}", &r[..after_scheme + i], if path_stands_in.is_some() { "/" } else { "" }),
            None => r,
        }
    });
    Logged { target, referer, hides_query: !log_query, private: true }
}

/// Whether a finding's evidence may be written for a request with private
/// parts: only when it was found somewhere that is not the address (a
/// body field, a cookie, a header other than the referer).
fn evidence_is_loggable(location: &str) -> bool {
    let (kind, name) = location.split_once(':').unwrap_or((location, ""));
    match kind {
        "header" => !name.eq_ignore_ascii_case("referer"),
        "cookie" | "form-name" | "form" | "json-key" | "json" | "xml-text" | "xml-attr" | "multipart" | "filename" | "file" | "body" => true,
        _ => false,
    }
}

fn log_event(rt: &Runtime, site: &Site, session: &Session, client: Option<IpAddr>, outcome: Outcome<'_>) {
    let Outcome { event_id, action, reason, verdict } = outcome;
    let req = session.req_header();
    let logged = logged(Some(site), req);
    let findings: Vec<_> = verdict
        .map(|v| &v.findings[..])
        .unwrap_or_default()
        .iter()
        .map(|f| {
            // What a detector found in the address would put the address
            // back into the log.
            let shown = !logged.private || evidence_is_loggable(&f.location);
            let location = match f.location.split_once(':') {
                Some((kind, _)) if logged.hides_query && kind.contains("query") => kind,
                _ => f.location.as_str(),
            };
            serde_json::json!({
                "category": f.category.as_str(),
                "severity": f.severity.score(),
                "source": f.source,
                "location": location,
                "decoded_via": f.decoded_via,
                "message": f.message,
                "evidence": if shown { f.evidence.as_str() } else { REDACTED },
            })
        })
        .collect();
    let event = serde_json::json!({
        "event_id": event_id,
        "site": site.name,
        "host": request_host(session),
        "action": action,
        "reason": reason,
        "score": verdict.map_or(0, Verdict::score),
        "client": client.map(|a| a.to_string()),
        "country": rt.country(client),
        "method": req.method.as_str(),
        "target": logged.target,
        "client_cert": peer_cert(session).map(|p| serde_json::json!({"subject": p.subject, "fingerprint": p.fingerprint})),
        "findings": findings,
    });
    let mut event = event;
    crate::events::stamp(&mut event);
    if let Some(c) = rt.counters(site) {
        rt.telemetry.action(c, action);
    }
    rt.telemetry.tap(&event);
    rt.events.write(event);
}

fn new_event_id() -> String {
    uuid::Uuid::new_v4().simple().to_string()
}

/// The fields of a query string, decoded.
fn query_fields(query: &[u8]) -> std::collections::HashMap<String, String> {
    fn decode(part: &[u8]) -> String {
        let mut out = Vec::with_capacity(part.len());
        let mut i = 0;
        while i < part.len() {
            let hex = |b: u8| (b as char).to_digit(16).map(|d| d as u8);
            match part[i] {
                b'+' => out.push(b' '),
                b'%' if part.get(i + 1).copied().and_then(hex).is_some() && part.get(i + 2).copied().and_then(hex).is_some() => {
                    out.push(hex(part[i + 1]).unwrap_or(0) * 16 + hex(part[i + 2]).unwrap_or(0));
                    i += 2;
                }
                b => out.push(b),
            }
            i += 1;
        }
        String::from_utf8_lossy(&out).into_owned()
    }
    query
        .split(|&b| b == b'&')
        .filter_map(|pair| {
            let mut it = pair.splitn(2, |&b| b == b'=');
            Some((decode(it.next()?), decode(it.next().unwrap_or_default())))
        })
        .collect()
}

/// The browser challenge (see `challenge.rs`): its own two paths, and the
/// check that a client of a challenged route holds a pass. Whether the
/// request was answered here.
async fn challenge(session: &mut Session, rt: &Runtime, site: &Site, client: Option<IpAddr>, trusted: bool, ctx: &Ctx, resolver: &crate::resolve::Resolver) -> Result<bool> {
    use crate::challenge as ch;
    let (path, query, head) = {
        let req = session.req_header();
        let (path, query) = path_and_query(req);
        (path.to_vec(), query.map(<[u8]>::to_vec), req.method == http::Method::HEAD)
    };
    let key = rt.challenge_key.as_deref().map_or(ch::state().key(), |k| k.as_slice());
    if path == ch::SCRIPT_PATH.as_bytes() {
        let mut resp = ResponseHeader::build(200, Some(4))?;
        resp.insert_header(http::header::CONTENT_TYPE, "text/javascript; charset=utf-8")?;
        resp.insert_header(http::header::CONTENT_LENGTH, ch::SCRIPT.len().to_string())?;
        resp.insert_header(http::header::CACHE_CONTROL, "public, max-age=3600")?;
        site.response_headers.apply_response(&mut resp, &ctx.nonce)?;
        session.write_response_header(Box::new(resp), head).await?;
        if !head {
            session.write_response_body(Some(Bytes::from_static(ch::SCRIPT.as_bytes())), true).await?;
        }
        return Ok(true);
    }
    let Some(ip) = client else { return Ok(false) };
    if path == ch::VERIFY_PATH.as_bytes() {
        let fields = query_fields(query.as_deref().unwrap_or_default());
        let field = |name: &str| fields.get(name).map(String::as_str).unwrap_or_default();
        let puzzle = ch::Puzzle { salt: field("salt").to_string(), expires: field("expires").parse().unwrap_or(0), difficulty: field("difficulty").parse().unwrap_or(u8::MAX), sig: field("sig").to_string() };
        return match ch::check_answer(key, &site.name, ip, &puzzle, field("nonce")) {
            Ok(difficulty) => {
                let cookie = format!("{}={}; Path=/; Max-Age={}; HttpOnly; SameSite=Lax{}", ch::COOKIE, ch::pass(key, &site.name, ip, difficulty, site.challenge.valid), site.challenge.valid.as_secs(), if ctx.tls { "; Secure" } else { "" });
                let mut resp = ResponseHeader::build(303, Some(5))?;
                resp.insert_header(http::header::LOCATION, ch::safe_target(field("to")))?;
                resp.insert_header(http::header::SET_COOKIE, cookie)?;
                resp.insert_header(http::header::CACHE_CONTROL, "no-store")?;
                resp.insert_header(http::header::CONTENT_LENGTH, "0")?;
                site.response_headers.apply_response(&mut resp, &ctx.nonce)?;
                if let Some(c) = rt.counters(site) {
                    rt.telemetry.action(c, "challenge-passed");
                }
                session.write_response_header(Box::new(resp), true).await?;
                Ok(true)
            }
            Err(why) => refuse(session, rt, site, client, 403, &format!("browser check failed: {why}"), None).await,
        };
    }
    let mode = site.challenge_mode(site.route_for(&path));
    if mode == ch::Mode::Off || trusted {
        return Ok(false);
    }
    let settings = &site.challenge;
    let state = ch::state();
    if settings.suspect_rate > 0 && state.over_rate(&site.name, ip, settings.suspect_rate) {
        state.suspect(&site.name, ip, settings.suspect_for);
    }
    let suspect = state.is_suspect(&site.name, ip);
    if mode == ch::Mode::Suspicious && !suspect {
        return Ok(false);
    }
    let need = settings.required(suspect);
    let header = |name: http::HeaderName| session.req_header().headers.get(name).and_then(|v| v.to_str().ok());
    if ch::cookie(header(http::header::COOKIE)).and_then(|pass| ch::check_pass(key, &site.name, ip, pass)).is_some_and(|solved| solved >= need) {
        return Ok(false);
    }
    // A search engine's crawler runs no script, and a site that shuts it
    // out drops out of the search results. Its name is not taken on trust.
    if settings.allow_crawlers
        && let Some(domains) = ch::crawler_domains(header(http::header::USER_AGENT))
        && state.is_crawler(ip, domains, resolver).await
    {
        return Ok(false);
    }
    if let Some(c) = rt.counters(site) {
        rt.telemetry.action(c, "challenge");
    }
    // A page can only be shown where a page was asked for. Anything else
    // (a script's request, an API call, a form post) is refused: a browser
    // gets its pass on the page it loads first.
    let navigation = matches!(session.req_header().method, http::Method::GET | http::Method::HEAD) && crate::blockpage::wants_html(header(http::header::ACCEPT));
    if !navigation {
        answer(session, Some(site), 403, "browser check required", None, &[(http::HeaderName::from_static("x-koru-challenge"), "required".to_string())]).await?;
        return Ok(true);
    }
    let lang = crate::blockpage::Lang::from_accept(header(http::header::ACCEPT_LANGUAGE));
    let host = request_host(session).map(crate::config::normalize_host).unwrap_or_default();
    let to = match &query {
        Some(q) => format!("{}?{}", String::from_utf8_lossy(&path), String::from_utf8_lossy(q)),
        None => String::from_utf8_lossy(&path).into_owned(),
    };
    let page = ch::page(lang, &host, &ch::puzzle(key, &site.name, ip, need), &to);
    let body = Bytes::from(site.response_headers.sign_styles(page, &ctx.nonce));
    let mut resp = ResponseHeader::build(403, Some(5))?;
    resp.insert_header(http::header::CONTENT_TYPE, "text/html; charset=utf-8")?;
    resp.insert_header(http::header::CONTENT_LENGTH, body.len().to_string())?;
    resp.insert_header(http::header::CACHE_CONTROL, "no-store")?;
    resp.insert_header(http::HeaderName::from_static("x-koru-challenge"), "required")?;
    site.response_headers.apply_response(&mut resp, &ctx.nonce)?;
    session.write_response_header(Box::new(resp), head).await?;
    if !head {
        session.write_response_body(Some(body), true).await?;
    }
    Ok(true)
}

/// Refuse a request for a policy reason (not an engine verdict).
async fn refuse(session: &mut Session, rt: &Runtime, site: &Site, client: Option<IpAddr>, status: u16, reason: &str, retry_after: Option<u64>) -> Result<bool> {
    let event_id = new_event_id();
    log_event(rt, site, session, client, Outcome { event_id: &event_id, action: "block", reason, verdict: None });
    let extra: Vec<_> = retry_after.map(|secs| (http::header::RETRY_AFTER, secs.to_string())).into_iter().collect();
    answer(session, Some(site), status, reason, Some(&event_id), &extra).await?;
    Ok(true)
}

/// What the TLS handshake of this connection told us about the client.
fn tls_client(session: &Session) -> Option<&crate::mtls::TlsClient> {
    session.digest()?.ssl_digest.as_ref()?.extension.get::<crate::mtls::TlsClient>()
}

/// The certificate the client presented on this connection, if any.
fn peer_cert(session: &Session) -> Option<&crate::mtls::PeerCert> {
    tls_client(session)?.cert.as_ref()
}

fn peer_ip(session: &Session) -> Option<IpAddr> {
    session.client_addr().and_then(|a| a.as_inet()).map(|a| a.ip())
}

/// The address the request really comes from, looking through trusted proxies.
fn client_ip(session: &Session, trusted: &IpSet) -> Option<IpAddr> {
    let forwarded = session.req_header().headers.get("x-forwarded-for").and_then(|v| v.to_str().ok());
    policy::client_ip(peer_ip(session), forwarded, trusted)
}

impl KoruProxy {
    /// Everything that can refuse or answer a request before it is
    /// forwarded: access policy, redirects, rules and the engine.
    /// True when the request has been answered.
    async fn admit(&self, session: &mut Session, ctx: &mut Ctx) -> Result<bool> {
        // The certificate authority checking that we control a host name.
        // Answered before anything else: the request comes over plain HTTP
        // from an address we cannot know in advance.
        let path = session.req_header().uri.path();
        if path.starts_with(CHALLENGE_PATH)
            && let Some(answer) = self.challenges.answer(path)
        {
            let mut resp = ResponseHeader::build(200, Some(2))?;
            resp.insert_header(http::header::CONTENT_TYPE, "application/octet-stream")?;
            resp.insert_header(http::header::CONTENT_LENGTH, answer.len().to_string())?;
            session.write_response_header(Box::new(resp), false).await?;
            session.write_response_body(Some(Bytes::from(answer)), true).await?;
            return Ok(true);
        }
        let rt = self.runtime.load_full();
        // "Is koru up?", for deploy scripts and load balancers: on every
        // listener and for every host, known or not.
        if rt.health_path.as_deref() == Some(path) {
            ctx.quiet = true;
            let body = serde_json::json!({"status": "ok", "version": env!("CARGO_PKG_VERSION"), "sites": rt.sites.iter().count(), "streams": rt.streams.len()}).to_string();
            let mut resp = ResponseHeader::build(200, Some(3))?;
            resp.insert_header(http::header::CONTENT_TYPE, "application/json")?;
            resp.insert_header(http::header::CONTENT_LENGTH, body.len().to_string())?;
            resp.insert_header(http::header::CACHE_CONTROL, "no-store")?;
            session.write_response_header(Box::new(resp), false).await?;
            session.write_response_body(Some(Bytes::from(body)), true).await?;
            return Ok(true);
        }
        // Prometheus metrics: on every listener, but only for the addresses
        // allowed (the machine itself unless set). Judged by the connection's
        // own address, never by X-Forwarded-For; anyone else gets what an
        // unknown path would.
        if rt.metrics_path.as_deref() == Some(path) && peer_ip(session).is_some_and(|ip| rt.metrics_allow.contains(ip)) {
            ctx.quiet = true;
            let mut upstreams = Vec::new();
            for site in rt.sites.iter() {
                for id in site.pool_ids() {
                    if let Some(pool) = site.pool(id) {
                        upstreams.extend(pool.status().into_iter().map(|m| (site.name.clone(), m.upstream, m.state == "up")));
                    }
                }
            }
            upstreams.sort();
            upstreams.dedup();
            let body = rt.telemetry.prometheus(&upstreams) + &crate::listeners::GATE.prometheus() + &crate::ban::prometheus();
            let mut resp = ResponseHeader::build(200, Some(3))?;
            resp.insert_header(http::header::CONTENT_TYPE, "text/plain; version=0.0.4; charset=utf-8")?;
            resp.insert_header(http::header::CONTENT_LENGTH, body.len().to_string())?;
            resp.insert_header(http::header::CACHE_CONTROL, "no-store")?;
            session.write_response_header(Box::new(resp), false).await?;
            session.write_response_body(Some(Bytes::from(body)), true).await?;
            return Ok(true);
        }
        let Some(site) = request_host(session).and_then(|h| rt.sites.lookup(h)).cloned() else {
            answer(session, None, 404, "unknown host", None, &[]).await?;
            return Ok(true);
        };
        ctx.site = Some(site.clone());
        if let Some(c) = rt.counters(&site) {
            rt.telemetry.request(c);
        }

        // Access policy first: it is cheap and does not depend on the content.
        let client = client_ip(session, &rt.trusted_proxies);
        ctx.client = client;
        ctx.via_trusted_proxy = peer_ip(session).is_some_and(|ip| rt.trusted_proxies.contains(ip));
        ctx.tls = session.digest().is_some_and(|d| d.ssl_digest.is_some());
        let trusted = client.is_some_and(|ip| site.ip_trust.contains(ip));
        if let Some(ip) = client
            && !trusted
        {
            if site.ip_deny.contains(ip) {
                return refuse(session, &rt, &site, client, 403, "client address is denied", None).await;
            }
            if !site.ip_allow.is_empty() && !site.ip_allow.contains(ip) {
                return refuse(session, &rt, &site, client, 403, "client address is not on the allow list", None).await;
            }
            if !site.country_deny.is_empty() || !site.country_allow.is_empty() {
                let country = rt.country(client);
                if country.as_ref().is_some_and(|c| site.country_deny.contains(c)) {
                    return refuse(session, &rt, &site, client, 403, "client country is denied", None).await;
                }
                // An address the database does not know is in no allowed country.
                if !site.country_allow.is_empty() && !country.is_some_and(|c| site.country_allow.contains(&c)) {
                    return refuse(session, &rt, &site, client, 403, "client country is not on the allow list", None).await;
                }
            }
        }
        // A banned client is refused whatever it asks for, and without a
        // line in the event log: the ban itself was the event.
        if let (Some(ip), false, Some(_)) = (client, trusted, &site.ban)
            && let Some(left) = crate::ban::state().banned(&site.name, ip)
        {
            if let Some(c) = rt.counters(&site) {
                rt.telemetry.action(c, "block");
            }
            answer(session, Some(&site), 403, BANNED, None, &[(http::header::RETRY_AFTER, left.as_secs().max(1).to_string())]).await?;
            return Ok(true);
        }
        // Not the ACME challenge path: a certificate authority checking a name
        // for someone else's ACME client (a mail server behind a route here)
        // comes over plain HTTP and must reach it. koru's own challenges
        // were answered above.
        if site.https_redirect && !ctx.tls && !session.req_header().uri.path().starts_with(CHALLENGE_PATH) {
            let host = crate::config::normalize_host(request_host(session).unwrap_or_default());
            let header = session.req_header();
            let target = header.uri.path_and_query().map_or("/", |p| p.as_str());
            let location = if host.contains(':') { format!("https://[{host}]{target}") } else { format!("https://{host}{target}") };
            let mut resp = ResponseHeader::build(308, Some(3))?;
            resp.insert_header(http::header::LOCATION, location)?;
            resp.insert_header(http::header::CONTENT_LENGTH, "0")?;
            site.response_headers.apply_response(&mut resp, &ctx.nonce)?;
            session.write_response_header(Box::new(resp), true).await?;
            return Ok(true);
        }
        // On-demand certificates cover one customer's name each: a connection
        // opened for one name must not carry requests for another.
        if site.on_demand_tls
            && let Some(opened_for) = tls_client(session).and_then(|t| t.server_name.as_deref()).map(crate::config::normalize_host)
            && request_host(session).map(crate::config::normalize_host).as_deref() != Some(opened_for.as_str())
        {
            return refuse(session, &rt, &site, client, 421, "host differs from the TLS server name", None).await;
        }
        // Client certificates: checked against this site's own authority.
        if let Some(ca) = &site.client_ca {
            let verdict = match peer_cert(session) {
                Some(p) if ca.accepts(p) => Ok((p.subject.clone(), p.fingerprint.clone())),
                Some(_) => Err("client certificate not accepted"),
                None => Err("client certificate required"),
            };
            match verdict {
                Ok(identity) => ctx.client_cert = Some(identity),
                Err(reason) => {
                    // A browser may reuse a connection opened for another
                    // host (HTTP/2 coalescing), on which it offered no
                    // certificate or one for that host. 421 makes it retry on
                    // a connection of its own, where it can present the right one.
                    let opened_for = tls_client(session).and_then(|t| t.server_name.as_deref()).map(crate::config::normalize_host);
                    let host = request_host(session).map(crate::config::normalize_host);
                    let status = if opened_for.is_some() && opened_for != host { 421 } else { 403 };
                    return refuse(session, &rt, &site, client, status, reason, None).await;
                }
            }
        }
        let method = session.req_header().method.as_str();
        if !site.allowed_methods.iter().any(|m| m == method) {
            return refuse(session, &rt, &site, client, 405, "method not allowed", None).await;
        }
        if let Some(max) = site.max_body_size(site.route_for(path_and_query(session.req_header()).0))
            && declared_length(session).is_some_and(|n| n as u64 > max)
        {
            return refuse(session, &rt, &site, client, 413, "request body too large", None).await;
        }
        let limit = site.rate_limit(site.route_for(path_and_query(session.req_header()).0));
        if let (Some(limit), Some(ip), false) = (limit, client, trusted)
            && let Err(retry) = limit.check(ip)
        {
            strike(&rt, &site, session, client, Offence::RateLimit);
            return refuse(session, &rt, &site, client, 429, "rate limit exceeded", Some(retry)).await;
        }
        // The browser challenge, for sites that have it somewhere.
        if site.has_challenge && challenge(session, &rt, &site, client, trusted, ctx, &self.resolver).await? {
            return Ok(true);
        }
        // Where the request goes: a redirect, or a route's upstreams and path.
        let (redirect, rewritten) = {
            let header = session.req_header();
            let (path, query) = path_and_query(header);
            ctx.route = site.route_for(path);
            let route = ctx.route.map(|i| &site.routes[i]);
            let host = crate::config::normalize_host(request_host(session).unwrap_or_default());
            let host = if host.contains(':') { format!("[{host}]") } else { host };
            let target = crate::route::Target { scheme: if ctx.tls { "https" } else { "http" }, host: &host, path, query };
            let redirect = site.redirect.as_ref().or(route.and_then(|r| r.redirect.as_ref())).map(|r| (r.status, r.location(&target)));
            let rewritten = route.filter(|r| !r.rewrite.is_noop()).map(|r| r.rewrite.apply(path, query));
            (redirect, rewritten)
        };
        if let Some(auth) = site.basic_auth(ctx.route).cloned() {
            let header = session.req_header().headers.get(http::header::AUTHORIZATION).and_then(|v| v.to_str().ok()).map(str::to_string);
            match auth.check(header.as_deref()).await {
                crate::auth::Outcome::Allowed(user) => ctx.user = Some(user),
                outcome => {
                    // A browser's first request carries no password and is
                    // not worth an event; a wrong one is.
                    let event_id = match outcome {
                        crate::auth::Outcome::Refused(user) => {
                            let id = new_event_id();
                            let reason = format!("wrong user name or password (user {:?})", user.chars().take(64).collect::<String>());
                            log_event(&rt, &site, session, client, Outcome { event_id: &id, action: "block", reason: &reason, verdict: None });
                            if !trusted {
                                strike(&rt, &site, session, client, Offence::Auth);
                            }
                            Some(id)
                        }
                        _ => None,
                    };
                    answer(session, Some(&site), 401, "user name and password required", event_id.as_deref(), &[(http::header::WWW_AUTHENTICATE, auth.challenge.clone())]).await?;
                    return Ok(true);
                }
            }
        }
        match redirect {
            Some((status, Some(location))) => {
                let mut resp = ResponseHeader::build(status, Some(2))?;
                resp.insert_header(http::header::LOCATION, location)?;
                resp.insert_header(http::header::CONTENT_LENGTH, "0")?;
                site.response_headers.apply_response(&mut resp, &ctx.nonce)?;
                session.write_response_header(Box::new(resp), true).await?;
                return Ok(true);
            }
            Some((_, None)) => {
                answer(session, Some(&site), 400, "bad request path", None, &[]).await?;
                return Ok(true);
            }
            None => {}
        }
        match rewritten {
            Some(Some(target)) => ctx.rewritten = Some(target),
            // The path reaches the route only in an encoded form; what the
            // upstream would make of it after rewriting is anyone's guess.
            Some(None) => {
                answer(session, Some(&site), 400, "bad request path", None, &[]).await?;
                return Ok(true);
            }
            None => {}
        }
        // The site's own rules, in order; the first block or allow decides.
        if !site.rules.is_empty() && !trusted {
            let country = if site.rules.iter().any(rules::Rule::uses_country) { rt.country(client) } else { None };
            let (decision, logged) = {
                let header = session.req_header();
                let view = rules::View {
                    method: header.method.as_str(),
                    target: header.raw_path(),
                    host: request_host(session).unwrap_or_default(),
                    headers: &header.headers,
                    body: session.get_buffered_body().map_or(&[][..], |b| b.as_ref()),
                    client,
                    country: country.as_deref(),
                };
                let mut logged = Vec::new();
                let decision = rules::evaluate(&site.rules, &view, |r| logged.push(r));
                (decision, logged)
            };
            for rule in logged {
                let reason = format!("rule: {}", rule.name);
                log_event(&rt, &site, session, client, Outcome { event_id: &new_event_id(), action: "log", reason: &reason, verdict: None });
            }
            if let Some(rule) = decision {
                let reason = format!("rule: {}", rule.name);
                match rule.action {
                    rules::Action::Block => {
                        strike(&rt, &site, session, client, Offence::Block);
                        return refuse(session, &rt, &site, client, rule.status.unwrap_or(site.block_status), &reason, None).await;
                    }
                    // Allowed requests are routine (health checks, webhooks)
                    // and are not logged; add a `log` rule to record them.
                    _ => return Ok(false),
                }
            }
        }
        if site.mode(ctx.route) == Mode::Off || trusted {
            return Ok(false);
        }

        // A body too large to hold is forwarded as a stream; its first
        // part is inspected on the way (see `request_body_filter`).
        let inspect_body = site.inspect_body(ctx.route) && !is_grpc(session);
        let buffered = session.get_buffered_body().is_some();
        let streamed = inspect_body && !buffered && declared_length(session).is_some_and(|n| n > site.body_inspect_limit);
        if streamed {
            ctx.prefix = Some(Prefix { runtime: rt.clone(), held: BytesMut::new() });
        }

        let decision = {
            let body = session.get_buffered_body().filter(|_| inspect_body).map_or(&[][..], |b| b.as_ref());
            judge(&rt, &site, session, client, body)
        };
        match decision {
            Decision::Forward => Ok(false),
            Decision::Block { status, event_id, error } => {
                ctx.prefix = None;
                answer(session, Some(&site), status, error, Some(&event_id), &[]).await?;
                Ok(true)
            }
        }
    }
}

/// The largest page `substitute` reads into memory.
const SUBSTITUTE_LIMIT: u64 = 4 * 1024 * 1024;

/// Send a file from the site's (or route's) directory.
async fn serve_files(session: &mut Session, site: &Site, files: &Files, ctx: &Ctx) -> Result<()> {
    use crate::files::{Found, Range};
    let (head, path, original, query, conditions) = {
        let req = session.req_header();
        let head = match req.method {
            http::Method::GET => false,
            http::Method::HEAD => true,
            _ => {
                answer(session, Some(site), 405, "method not allowed", None, &[(http::header::ALLOW, "GET, HEAD".to_string())]).await?;
                return Ok(());
            }
        };
        let (original, query) = path_and_query(req);
        // A route may have rewritten the path (strip_prefix).
        let path = match &ctx.rewritten {
            Some(target) => target.split(|&b| b == b'?').next().unwrap_or_default().to_vec(),
            None => original.to_vec(),
        };
        let header = |name: http::HeaderName| req.headers.get(name).and_then(|v| v.to_str().ok()).map(str::to_string);
        let conditions = (header(http::header::IF_NONE_MATCH), header(http::header::IF_MODIFIED_SINCE), header(http::header::RANGE), header(http::header::IF_RANGE), header(http::header::ACCEPT_ENCODING));
        (head, path, original.to_vec(), query.map(<[u8]>::to_vec), conditions)
    };
    let entry = match files.find(&crate::route::canonical_path(&path)).await {
        Found::File(entry) => entry,
        Found::AddSlash => {
            // Relative links in a directory's page need the final slash.
            let mut location = crate::files::encode_path(&crate::route::canonical_path(&original));
            location.push('/');
            if let Some(q) = query.as_deref().and_then(|q| std::str::from_utf8(q).ok()) {
                location.push('?');
                location.push_str(q);
            }
            let Ok(location) = http::HeaderValue::from_str(&location) else {
                return answer(session, Some(site), 400, "bad request path", None, &[]).await;
            };
            let mut resp = ResponseHeader::build(308, Some(2))?;
            resp.insert_header(http::header::LOCATION, location)?;
            resp.insert_header(http::header::CONTENT_LENGTH, "0")?;
            site.response_headers.apply_response(&mut resp, &ctx.nonce)?;
            return session.write_response_header(Box::new(resp), true).await;
        }
        Found::Listing(entries) => {
            let body = Bytes::from(site.response_headers.sign_styles(crate::files::listing_page(&crate::route::canonical_path(&path), &entries), &ctx.nonce));
            let mut resp = ResponseHeader::build(200, Some(4))?;
            resp.insert_header(http::header::CONTENT_TYPE, "text/html; charset=utf-8")?;
            resp.insert_header(http::header::CONTENT_LENGTH, body.len().to_string())?;
            resp.insert_header(http::header::CACHE_CONTROL, "no-cache")?;
            site.response_headers.apply_response(&mut resp, &ctx.nonce)?;
            session.write_response_header(Box::new(resp), head).await?;
            if !head {
                session.write_response_body(Some(body), true).await?;
            }
            return Ok(());
        }
        Found::Nothing => return answer(session, Some(site), 404, "not found", None, &[]).await,
    };
    let content_type = crate::files::content_type(&entry.path);
    let route = ctx.route.and_then(|i| site.routes.get(i));

    // A page with texts to replace is made for this response alone: read
    // whole, changed, and sent with nothing that would let a cache keep it
    // or ask "has it changed?" (no ETag, no Last-Modified, no ranges, no
    // precompressed copy). Compression, if the site has it, is done on
    // the way out.
    if !files.substitute.is_empty() && content_type.starts_with("text/html") {
        if entry.len > SUBSTITUTE_LIMIT {
            log::warn!("{}: {} bytes is more than substitute reads ({SUBSTITUTE_LIMIT}); served as it is", entry.path.display(), entry.len);
        } else {
            let Ok(page) = tokio::fs::read(&entry.path).await else {
                return answer(session, Some(site), 404, "not found", None, &[]).await;
            };
            let body = Bytes::from(files.substitute.apply(page, &ctx.nonce));
            let mut resp = ResponseHeader::build(200, Some(6))?;
            resp.insert_header(http::header::CONTENT_TYPE, content_type)?;
            resp.insert_header(http::header::CONTENT_LENGTH, body.len().to_string())?;
            resp.insert_header(http::header::CACHE_CONTROL, "no-cache")?;
            site.response_headers.apply_response(&mut resp, &ctx.nonce)?;
            if let Some(route) = route {
                route.response_headers.apply_response(&mut resp, &ctx.nonce)?;
            }
            resp.remove_header(&http::header::ETAG);
            resp.remove_header(&http::header::LAST_MODIFIED);
            session.write_response_header(Box::new(resp), head).await?;
            if !head {
                session.write_response_body(Some(body), true).await?;
            }
            return Ok(());
        }
    }

    // A compressed copy beside the file, for a client that accepts it and
    // wants the whole file (a range is of the file as it is).
    let (if_none_match, if_modified_since, range, if_range, accept_encoding) = conditions;
    let (entry, encoding) = match ctx.accept_encoding.as_deref().or(accept_encoding.as_deref()) {
        Some(accepted) if files.precompressed && range.is_none() => match files.encoded(&entry, accepted).await {
            Some((copy, coding)) => (copy, Some(coding)),
            None => (entry, None),
        },
        _ => (entry, None),
    };
    let Ok(mut file) = tokio::fs::File::open(&entry.path).await else {
        return answer(session, Some(site), 404, "not found", None, &[]).await;
    };

    let etag = crate::files::etag(&entry);
    let modified = crate::files::http_date(entry.modified);
    let unchanged = crate::files::not_modified(if_none_match.as_deref(), if_modified_since.as_deref(), &etag, &modified);
    // A range is for the version the client already has part of.
    let range = match range {
        Some(r) if !unchanged && if_range.as_deref().is_none_or(|v| v == etag || v == modified) => crate::files::parse_range(&r, entry.len),
        _ => Range::Whole,
    };
    let (status, first, len) = match range {
        _ if unchanged => (304, 0, 0),
        Range::Whole => (200, 0, entry.len),
        Range::Part(first, last) => (206, first, last - first + 1),
        Range::Unsatisfiable => (416, 0, 0),
    };
    let mut resp = ResponseHeader::build(status, Some(8))?;
    resp.insert_header(http::header::ETAG, etag.as_str())?;
    resp.insert_header(http::header::LAST_MODIFIED, modified.as_str())?;
    match status {
        304 => {}
        416 => {
            resp.insert_header(http::header::CONTENT_RANGE, format!("bytes */{}", entry.len))?;
            resp.insert_header(http::header::CONTENT_LENGTH, "0")?;
        }
        _ => {
            resp.insert_header(http::header::CONTENT_TYPE, content_type)?;
            resp.insert_header(http::header::CONTENT_LENGTH, len.to_string())?;
            match encoding {
                Some(coding) => resp.insert_header(http::header::CONTENT_ENCODING, coding)?,
                None => resp.insert_header(http::header::ACCEPT_RANGES, "bytes")?,
            }
            if status == 206 {
                resp.insert_header(http::header::CONTENT_RANGE, format!("bytes {first}-{}/{}", first + len - 1, entry.len))?;
            }
        }
    }
    // Which copy is sent depends on what the client accepts: caches must
    // know.
    if files.precompressed {
        resp.insert_header(http::header::VARY, "Accept-Encoding")?;
    }
    site.response_headers.apply_response(&mut resp, &ctx.nonce)?;
    if let Some(route) = route {
        route.response_headers.apply_response(&mut resp, &ctx.nonce)?;
    }
    // Part of a file is sent as it is on disk: its offsets are meaningless
    // once compressed. A compressed copy is not compressed again.
    if (status != 200 || encoding.is_some())
        && let Some(compression) = session.downstream_modules_ctx.get_mut::<ResponseCompression>()
    {
        compression.adjust_level(0);
    }
    if head || len == 0 {
        return session.write_response_header(Box::new(resp), true).await;
    }
    session.write_response_header(Box::new(resp), false).await?;

    use tokio::io::{AsyncReadExt, AsyncSeekExt};
    let failed = |e: std::io::Error| pingora::Error::because(pingora::ErrorType::InternalError, "reading a file to serve", e);
    if first > 0 {
        file.seek(std::io::SeekFrom::Start(first)).await.map_err(failed)?;
    }
    let mut left = len;
    while left > 0 {
        let mut chunk = BytesMut::zeroed(left.min(64 * 1024) as usize);
        let n = file.read(&mut chunk).await.map_err(failed)?;
        if n == 0 {
            // The file shrank after its length was announced.
            return pingora::Error::e_explain(pingora::ErrorType::InternalError, "file changed while it was being sent");
        }
        chunk.truncate(n);
        left -= n as u64;
        session.write_response_body(Some(chunk.freeze()), left == 0).await?;
    }
    Ok(())
}

#[async_trait]
impl ProxyHttp for KoruProxy {
    type CTX = Ctx;

    fn new_ctx(&self) -> Self::CTX {
        Ctx { started: Some(Instant::now()), ..Ctx::default() }
    }

    /// Hold the body until `request_filter` has inspected it.
    fn early_request_body_buffer_limit(&self, session: &Session, _ctx: &Self::CTX) -> Option<usize> {
        let rt = self.runtime.load();
        let site = rt.sites.lookup(request_host(session)?)?;
        let route = site.route_for(path_and_query(session.req_header()).0);
        // Nothing is held back where bodies are not inspected: uploads and
        // the like go straight through, at any size.
        if site.mode(route) == Mode::Off || !site.inspect_body(route) || is_grpc(session) || client_ip(session, &rt.trusted_proxies).is_some_and(|ip| site.ip_trust.contains(ip)) {
            return None;
        }
        let oversize = declared_length(session).is_some_and(|n| n > site.body_inspect_limit);
        if oversize && site.oversize_body == OversizeBody::Pass {
            // Forwarded unbuffered: only the URL and headers get inspected.
            return None;
        }
        Some(site.body_inspect_limit)
    }

    fn early_request_body_buffer_timeout(&self, session: &Session, _ctx: &Self::CTX) -> Option<Duration> {
        let rt = self.runtime.load();
        let secs = request_host(session)
            .and_then(|h| rt.sites.lookup(h))
            .map_or(10, |s| s.body_timeout_secs);
        Some(Duration::from_secs(secs))
    }

    /// Switch compression on for sites that ask for it. Decided here
    /// because Pingora reads `Accept-Encoding` right after this hook.
    async fn early_request_filter(&self, session: &mut Session, ctx: &mut Self::CTX) -> Result<()> {
        use pingora::protocols::http::compression::Algorithm;
        // The request's head has arrived: whoever was timing it can stop.
        crate::stream::head_arrived(session.client_addr().and_then(|a| a.as_inet()).copied());
        let rt = self.runtime.load();
        let wanted = request_host(session).and_then(|h| rt.sites.lookup(h)).is_some_and(|s| s.compress(s.route_for(path_and_query(session.req_header()).0)));
        if !wanted {
            return Ok(());
        }
        // Pingora takes the first encoding the client lists, and browsers
        // list gzip first. Narrow the list to the best one it accepts.
        let accepted = session.req_header().headers.get(http::header::ACCEPT_ENCODING).and_then(|v| v.to_str().ok()).unwrap_or_default().to_ascii_lowercase();
        let accepts = |name: &str| {
            accepted.split(',').any(|e| {
                let mut parts = e.split(';').map(str::trim);
                parts.next() == Some(name) && !parts.any(|p| p.strip_prefix("q=").is_some_and(|q| q.parse::<f32>().is_ok_and(|q| q == 0.0)))
            })
        };
        let (algorithm, level) = if accepts("zstd") {
            (Algorithm::Zstd, 3)
        } else if accepts("br") {
            (Algorithm::Brotli, 4)
        } else if accepts("gzip") {
            (Algorithm::Gzip, 6)
        } else {
            return Ok(());
        };
        // Said through the header Pingora reads; the upstream sees it too,
        // and may do the compressing itself.
        ctx.accept_encoding = Some(accepted);
        session.req_header_mut().insert_header(http::header::ACCEPT_ENCODING, algorithm.as_str())?;
        if let Some(compression) = session.downstream_modules_ctx.get_mut::<ResponseCompression>() {
            compression.adjust_algorithm_level(algorithm, level);
        }
        Ok(())
    }

    async fn request_filter(&self, session: &mut Session, ctx: &mut Self::CTX) -> Result<bool> {
        if self.admit(session, ctx).await? {
            return Ok(true);
        }
        let Some(site) = ctx.site.clone() else { return Ok(false) };
        // Admitted by koru; now by the site's authentication service, if
        // it has one. It is asked last so that it only sees requests that
        // passed inspection.
        if let Some(auth) = site.forward_auth(ctx.route).cloned() {
            let verdict = {
                let req = session.req_header();
                let host = request_host(session).unwrap_or_default().to_string();
                let original = crate::forward::Original { method: req.method.as_str(), proto: if ctx.tls { "https" } else { "http" }, host: &host, uri: req.raw_path(), client: ctx.client.map(|ip| ip.to_string()) };
                let connector = self.auth_connector.get_or_init(|| pingora::connectors::http::Connector::new(None));
                auth.check(connector, &self.resolver, req, &original).await
            };
            match verdict {
                Ok(crate::forward::Verdict::Allow(headers)) => ctx.auth_headers = headers,
                Ok(crate::forward::Verdict::Deny { status, headers, body }) => {
                    let mut resp = ResponseHeader::build(status, Some(headers.len() + 1))?;
                    for (name, value) in headers {
                        resp.append_header(name, value)?;
                    }
                    resp.insert_header(http::header::CONTENT_LENGTH, body.len().to_string())?;
                    site.response_headers.apply_response(&mut resp, &ctx.nonce)?;
                    session.write_response_header(Box::new(resp), body.is_empty()).await?;
                    if !body.is_empty() {
                        session.write_response_body(Some(body), true).await?;
                    }
                    return Ok(true);
                }
                // Not asked is not allowed.
                Err(e) => {
                    log::error!("site {}: the authentication service could not be asked: {e}", site.name);
                    answer(session, Some(&site), 502, "authentication service unavailable", None, &[]).await?;
                    return Ok(true);
                }
            }
        }
        // Files are served here; anything else goes upstream.
        let Some(files) = site.files(ctx.route) else { return Ok(false) };
        serve_files(session, &site, files, ctx).await?;
        Ok(true)
    }

    /// Inspect the first `body_inspect_limit` bytes of a streamed body before
    /// any of it reaches the upstream: chunks are held back until that much
    /// has arrived (or the body ends), judged, and then released together.
    async fn request_body_filter(&self, session: &mut Session, body: &mut Option<Bytes>, end_of_stream: bool, ctx: &mut Self::CTX) -> Result<()> {
        let Some(site) = ctx.site.clone() else { return Ok(()) };
        if let (Some(max), Some(chunk)) = (site.max_body_size(ctx.route), body.as_ref()) {
            // Bodies without a declared length are counted as they arrive.
            ctx.body_seen += chunk.len() as u64;
            if ctx.body_seen > max {
                return pingora::Error::e_explain(pingora::ErrorType::HTTPStatus(413), "request body too large");
            }
        }
        let Some(prefix) = ctx.prefix.as_mut() else { return Ok(()) };
        if let Some(chunk) = body.take() {
            prefix.held.extend_from_slice(&chunk);
        }
        if prefix.held.len() < site.body_inspect_limit && !end_of_stream {
            // "Nothing yet", as an empty piece: to Pingora, no piece at
            // all means the body has ended.
            *body = Some(Bytes::new());
            return Ok(());
        }
        let Some(prefix) = ctx.prefix.take() else { return Ok(()) };
        let window = &prefix.held[..prefix.held.len().min(site.body_inspect_limit)];
        if let Decision::Block { status, .. } = judge(&prefix.runtime, &site, session, ctx.client, window) {
            // Nothing of the body has been sent on; failing here ends the
            // upstream request and answers the client with the block status.
            return pingora::Error::e_explain(pingora::ErrorType::HTTPStatus(status), "blocked by koru");
        }
        *body = Some(prefix.held.freeze());
        Ok(())
    }

    /// Tell the upstream who the client is. Values a client could have
    /// forged are replaced unless they arrived through a trusted proxy.
    async fn upstream_request_filter(&self, session: &mut Session, upstream: &mut pingora::http::RequestHeader, ctx: &mut Self::CTX) -> Result<()> {
        let peer = peer_ip(session).map(|ip| ip.to_string());
        let inherited = |name: &str| if ctx.via_trusted_proxy { session.req_header().headers.get(name).and_then(|v| v.to_str().ok()).map(str::to_string) } else { None };
        if let Some(peer) = &peer {
            let chain = match inherited("x-forwarded-for") {
                Some(prev) if !prev.trim().is_empty() => format!("{prev}, {peer}"),
                _ => peer.clone(),
            };
            upstream.insert_header("x-forwarded-for", chain)?;
        }
        if let Some(client) = ctx.client {
            upstream.insert_header("x-real-ip", client.to_string())?;
        }
        let proto = inherited("x-forwarded-proto").unwrap_or_else(|| if ctx.tls { "https" } else { "http" }.to_string());
        upstream.insert_header("x-forwarded-proto", proto)?;
        // Who the client certificate says the client is; never what the
        // client itself sent under these names.
        upstream.remove_header("x-client-cert-subject");
        upstream.remove_header("x-client-cert-fingerprint");
        if let Some((subject, fingerprint)) = &ctx.client_cert {
            upstream.insert_header("x-client-cert-subject", crate::mtls::header_safe(subject))?;
            upstream.insert_header("x-client-cert-fingerprint", fingerprint.as_str())?;
        }
        if let Some(host) = inherited("x-forwarded-host").or_else(|| request_host(session).map(str::to_string)) {
            upstream.insert_header("x-forwarded-host", host)?;
        }
        // Who signed in, when the site asks for a password; never what the
        // client sent under this name.
        if let Some(site) = &ctx.site
            && site.basic_auth(ctx.route).is_some()
        {
            upstream.remove_header("x-remote-user");
            if let Some(user) = &ctx.user {
                upstream.insert_header("x-remote-user", crate::mtls::header_safe(user))?;
            }
        }
        // What the authentication service says about the user; never
        // what the client sent under these names.
        if let Some(site) = &ctx.site {
            // Also on a route that opts out of the site's check: the
            // upstream behind it may well believe these headers too.
            for auth in site.forward_auth.iter().chain(site.forward_auth(ctx.route)) {
                for name in &auth.copy_headers {
                    upstream.remove_header(name);
                }
            }
            for (name, value) in &ctx.auth_headers {
                upstream.append_header(name.clone(), value.clone())?;
            }
        }
        if let Some(target) = &ctx.rewritten {
            upstream.set_raw_path(target)?;
        }
        if let Some(site) = &ctx.site {
            site.request_headers.apply_request(upstream)?;
            if let Some(route) = ctx.route.and_then(|i| site.routes.get(i)) {
                route.request_headers.apply_request(upstream)?;
            }
        }
        Ok(())
    }

    async fn response_filter(&self, session: &mut Session, response: &mut ResponseHeader, ctx: &mut Self::CTX) -> Result<()> {
        // A compressor holds data back until it has enough to work on,
        // which would deliver a stream of events in one piece at its end.
        let streamed = response.headers.get(http::header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).is_some_and(|t| {
            let kind = t.split(';').next().unwrap_or_default().trim().to_ascii_lowercase();
            matches!(kind.as_str(), "text/event-stream" | "application/x-ndjson" | "application/jsonl" | "application/stream+json" | "application/grpc") || kind.starts_with("application/grpc")
        });
        if streamed
            && let Some(compression) = session.downstream_modules_ctx.get_mut::<ResponseCompression>()
            && compression.is_header_phase()
        {
            compression.adjust_level(0);
        }
        if let Some(site) = &ctx.site {
            site.response_headers.apply_response(response, &ctx.nonce)?;
            if let Some(route) = ctx.route.and_then(|i| site.routes.get(i)) {
                route.response_headers.apply_response(response, &ctx.nonce)?;
            }
        }
        if let Some(cookie) = ctx.sticky.take() {
            response.append_header(http::header::SET_COOKIE, cookie)?;
        }
        Ok(())
    }

    /// An upstream's answer with a status the site retries on: turn it
    /// down and send the request to another upstream, while there is one
    /// and the request can still be sent again. The last upstream's answer
    /// goes to the client, whatever it is.
    async fn upstream_response_filter(&self, session: &mut Session, response: &mut ResponseHeader, ctx: &mut Self::CTX) -> Result<()> {
        let (Some(site), Some(i)) = (ctx.site.as_ref(), ctx.picked) else { return Ok(()) };
        let (Some(retry), Some(pool)) = (site.retry(ctx.route), site.pool(ctx.route)) else { return Ok(()) };
        let status = response.status.as_u16();
        if !retry.on_status(status)
            || !retry.allows(&session.req_header().method)
            || session.downstream_session.retry_buffer_truncated()
            || !retry.has_more(ctx.tried.len() + 1, pool.len())
        {
            return Ok(());
        }
        log::warn!("site {}: upstream {} answered {status}; sending the request to another", site.name, pool.upstream(i));
        ctx.tried.push(i);
        ctx.picked = None;
        ctx.in_flight = None;
        ctx.retrying = true;
        let mut e = pingora::Error::explain(pingora::ErrorType::HTTPStatus(status), "the upstream's answer is retried on another upstream");
        e.set_retry(true);
        Err(e)
    }

    /// A request failed after it was sent. Pingora's own rule (send it
    /// again when the connection was a reused one that had gone stale, and
    /// the request is safe to repeat), plus the site's `retry`.
    fn error_while_proxy(&self, peer: &HttpPeer, session: &mut Session, e: Box<pingora::Error>, ctx: &mut Self::CTX, client_reused: bool) -> Box<pingora::Error> {
        use pingora::{ErrorSource, ErrorType};
        let mut e = e.more_context(format!("Peer: {peer}"));
        // Nothing of an answer has reached the client, and koru still
        // holds all of the request.
        let resendable = !session.downstream_session.retry_buffer_truncated() && session.response_written().is_none();
        if std::mem::take(&mut ctx.retrying) {
            e.set_retry(resendable);
            return e;
        }
        let unanswered = matches!(e.esource(), ErrorSource::Upstream) && matches!(e.etype(), ErrorType::ReadTimedout | ErrorType::WriteTimedout | ErrorType::ConnectionClosed | ErrorType::ReadError | ErrorType::WriteError);
        if resendable
            && unanswered
            && let (Some(site), Some(i)) = (ctx.site.as_ref(), ctx.picked)
            && let (Some(retry), Some(pool)) = (site.retry(ctx.route), site.pool(ctx.route))
            && retry.timeout
            && retry.allows(&session.req_header().method)
            && retry.has_more(ctx.tried.len() + 1, pool.len())
        {
            log::warn!("site {}: upstream {} did not answer ({}); sending the request to another", site.name, pool.upstream(i), e.etype().as_str());
            ctx.tried.push(i);
            ctx.picked = None;
            ctx.in_flight = None;
            e.set_retry(true);
            return e;
        }
        if !session.req_header().method.is_idempotent() || !resendable {
            e.set_retry(false);
        } else {
            e.retry.decide_reuse(client_reused);
        }
        e
    }

    /// A connection could not be made: leave that upstream alone for a
    /// while and, when the site has another, send the request there.
    /// Nothing has been sent yet, so this is safe for any request.
    fn fail_to_connect(&self, _session: &mut Session, _peer: &HttpPeer, ctx: &mut Self::CTX, mut e: Box<pingora::Error>) -> Box<pingora::Error> {
        ctx.in_flight = None;
        let (Some(site), Some(i)) = (ctx.site.as_ref(), ctx.picked.take()) else { return e };
        let Some(pool) = site.pool(ctx.route) else { return e };
        // A name may have moved (a recreated container): look it up again
        // and retry, once, before calling the upstream down.
        if pool.upstream(i).ip.is_none()
            && !ctx.rechecked
            && let Some(ip) = ctx.picked_ip
        {
            ctx.rechecked = true;
            ctx.recheck = Some((i, ip));
            e.set_retry(true);
            return e;
        }
        if pool.connect_failed(i) {
            log::warn!("site {}: cannot connect to upstream {} ({e}); trying it again in a while", site.name, pool.upstream(i));
        }
        ctx.tried.push(i);
        e.set_retry(ctx.tried.len() < pool.len());
        e
    }

    async fn connected_to_upstream(&self, _session: &mut Session, _reused: bool, peer: &HttpPeer, _fd: std::os::unix::io::RawFd, _digest: Option<&pingora::protocols::Digest>, ctx: &mut Self::CTX) -> Result<()> {
        if let (Some(site), Some(i)) = (ctx.site.as_ref(), ctx.picked)
            && let Some(pool) = site.pool(ctx.route)
        {
            pool.connected(i);
        }
        ctx.upstream = Some(peer._address.to_string());
        Ok(())
    }

    /// The answer when proxying fails. As Pingora's own, except that an
    /// upstream that is too slow gets 504 rather than 502.
    async fn fail_to_proxy(&self, session: &mut Session, e: &pingora::Error, ctx: &mut Self::CTX) -> pingora::proxy::FailToProxy {
        use pingora::{ErrorSource, ErrorType};
        let code = match (e.etype(), e.esource()) {
            (ErrorType::HTTPStatus(code), _) => *code,
            // Every upstream refused or could not be resolved.
            (ErrorType::ConnectNoRoute, _) => 502,
            (ErrorType::ConnectTimedout | ErrorType::TLSHandshakeTimedout | ErrorType::ReadTimedout | ErrorType::WriteTimedout, ErrorSource::Upstream) => 504,
            (_, ErrorSource::Upstream) => 502,
            // The client's connection is already gone, or (HTTP/2) it reset
            // the stream: there is no one to answer.
            (ErrorType::WriteError | ErrorType::ReadError | ErrorType::ConnectionClosed | ErrorType::H2Error, ErrorSource::Downstream) => 0,
            (_, ErrorSource::Downstream) => 400,
            (_, ErrorSource::Internal | ErrorSource::Unset) => 500,
        };
        // Written here rather than by Pingora, so that the site's page
        // and its response headers are on it.
        let site = ctx.site.clone();
        let host = request_host(session).map(crate::config::normalize_host).unwrap_or_default();
        let time = crate::events::rfc3339(std::time::SystemTime::now());
        let (content_type, body) = match site.as_ref().and_then(|s| s.error_pages.render(code, "", &host, &time)) {
            Some(page) => (Some(page.0), page.1),
            None => (None, Bytes::new()),
        };
        let sent = if code == 0 {
            Ok(())
        } else {
            let written = async {
                let mut resp = ResponseHeader::build(code, Some(4))?;
                if let Some(content_type) = content_type {
                    resp.insert_header(http::header::CONTENT_TYPE, content_type)?;
                }
                resp.insert_header(http::header::CONTENT_LENGTH, body.len().to_string())?;
                resp.insert_header(http::header::CACHE_CONTROL, "no-store")?;
                if let Some(site) = &site {
                    site.response_headers.apply_response(&mut resp, &ctx.nonce)?;
                }
                session.set_keepalive(None);
                session.write_response_header(Box::new(resp), body.is_empty()).await?;
                if !body.is_empty() {
                    session.write_response_body(Some(body), true).await?;
                }
                Ok::<_, Box<pingora::Error>>(())
            };
            written.await
        };
        if let Err(e) = sent {
            log::error!("failed to send error response to downstream: {e}");
        }
        pingora::proxy::FailToProxy { error_code: code, can_reuse_downstream: false }
    }

    /// What Pingora's own error lines say about a request: the same that
    /// koru's logs do, so an address kept out of those is not printed here.
    fn request_summary(&self, session: &Session, ctx: &Self::CTX) -> String {
        let req = session.req_header();
        let site = ctx.site.clone().or_else(|| request_host(session).and_then(|h| self.runtime.load().sites.lookup(h).cloned()));
        format!("{} {}, Host: {}", req.method, logged(site.as_deref(), req).target, request_host(session).unwrap_or_default())
    }

    /// A client that goes away mid-request (a closed tab, a WebSocket that
    /// ends without a goodbye) is not an error of ours. It still gets its
    /// line in the access log.
    fn suppress_error_log(&self, _session: &Session, _ctx: &Self::CTX, error: &pingora::Error) -> bool {
        use pingora::{ErrorSource, ErrorType};
        matches!(error.esource(), ErrorSource::Downstream) && matches!(error.etype(), ErrorType::ReadError | ErrorType::WriteError | ErrorType::ConnectionClosed | ErrorType::H2Error)
    }

    /// The access log: one line per request, whatever became of it.
    async fn logging(&self, session: &mut Session, error: Option<&pingora::Error>, ctx: &mut Self::CTX) {
        let rt = self.runtime.load();
        if ctx.quiet {
            return;
        }
        rt.telemetry.done(
            ctx.site.as_deref().and_then(|s| rt.counters(s)),
            session.response_written().map_or(0, |r| r.status.as_u16()),
            session.body_bytes_sent() as u64,
            ctx.started.map_or(0, |t| t.elapsed().as_millis() as u64),
        );
        if rt.access.is_none() && !rt.telemetry.keeps_recent() {
            return;
        }
        let req = session.req_header();
        let logged = logged(ctx.site.as_deref(), req);
        let client = ctx.client.or_else(|| peer_ip(session));
        let header = |name: http::HeaderName| req.headers.get(name).map(|v| String::from_utf8_lossy(v.as_bytes()).into_owned());
        let mut record = serde_json::json!({
            "site": ctx.site.as_ref().map(|s| s.name.as_str()),
            "host": request_host(session),
            "client": client.map(|a| a.to_string()),
            "country": rt.country(client),
            "method": req.method.as_str(),
            "target": logged.target,
            "protocol": format!("{:?}", req.version),
            "tls": ctx.tls,
            "status": session.response_written().map_or(0, |r| r.status.as_u16()),
            "bytes": session.body_bytes_sent(),
            "duration_ms": ctx.started.map_or(0, |t| t.elapsed().as_millis() as u64),
            "upstream": ctx.upstream,
            "user_agent": header(http::header::USER_AGENT),
            "referer": logged.referer,
            "error": error.map(|e| e.to_string()),
        });
        crate::events::stamp(&mut record);
        if let Some(log) = &rt.access {
            log.write(record.clone());
        }
        rt.telemetry.record_request(record);
    }

    async fn upstream_peer(&self, session: &mut Session, ctx: &mut Self::CTX) -> Result<Box<HttpPeer>> {
        let Some(site) = ctx.site.as_ref() else {
            return pingora::Error::e_explain(pingora::ErrorType::InternalError, "no site selected");
        };
        let Some(pool) = site.pool(ctx.route) else {
            return pingora::Error::e_explain(pingora::ErrorType::InternalError, "the site has no upstream");
        };
        // After a failed connection to a name: its new address, if it has
        // one, else the next upstream.
        let mut again = None;
        if let Some((i, failed)) = ctx.recheck.take() {
            if self.resolver.recheck(&pool.upstream(i).host, failed).await {
                again = Some(i);
            } else {
                if pool.connect_failed(i) {
                    log::warn!("site {}: cannot connect to upstream {}; trying it again in a while", site.name, pool.upstream(i));
                }
                ctx.tried.push(i);
            }
        }
        // What the request brings to the choice of upstream.
        let cookie = pool.policy().cookie().and_then(|name| {
            let header = session.req_header().headers.get(http::header::COOKIE)?.to_str().ok()?;
            crate::balance::cookie_value(Some(header), name).map(str::to_string)
        });
        let hint = crate::balance::Hint { client: ctx.client, cookie: cookie.as_deref() };
        loop {
            let Some(i) = again.take().or_else(|| pool.pick(&ctx.tried, &hint)) else {
                return pingora::Error::e_explain(pingora::ErrorType::ConnectNoRoute, "no upstream could be reached");
            };
            let up = pool.upstream(i);
            let ip = match up.ip {
                Some(ip) => ip,
                None => match self.resolver.resolve(&up.host).await {
                    Ok(ip) => ip,
                    Err(e) => {
                        if pool.connect_failed(i) {
                            log::warn!("site {}: upstream {up}: {e}; trying it again in a while", site.name);
                        }
                        ctx.tried.push(i);
                        continue;
                    }
                },
            };
            ctx.picked = Some(i);
            ctx.picked_ip = Some(ip);
            ctx.in_flight = Some(pool.enter(i));
            // A browser without the cookie, or with one for an upstream
            // that is gone or down, is told where it is now.
            ctx.sticky = pool.policy().cookie().filter(|_| cookie.as_deref() != Some(pool.tag(i))).map(|name| crate::balance::set_cookie(name, pool.tag(i), ctx.tls));
            // The name, not the address, is what the upstream's certificate and
            // virtual hosting expect.
            let mut peer = HttpPeer::new(std::net::SocketAddr::new(ip, up.port), up.tls, up.host.clone())?;
            if up.http2 {
                // HTTP/2 only: prior knowledge without TLS, ALPN with it.
                peer.options.set_http_version(2, 2);
            }
            peer.options.connection_timeout = Some(site.connect_timeout(ctx.route));
            peer.options.total_connection_timeout = Some(site.connect_timeout(ctx.route));
            if !site.upstream_tls_verify(ctx.route) {
                // For upstreams with a self-signed certificate: the
                // connection is encrypted, but not to a proven party.
                peer.options.verify_cert = false;
                peer.options.verify_hostname = false;
            }
            peer.options.read_timeout = site.read_timeout(ctx.route);
            peer.options.write_timeout = site.write_timeout(ctx.route);
            return Ok(Box::new(peer));
        }
    }
}
