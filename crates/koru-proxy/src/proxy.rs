//! The Pingora `ProxyHttp` implementation: routing, inspection, verdicts.

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use async_trait::async_trait;
use bytes::{Bytes, BytesMut};
use koru_engine::{Engine, Request, Verdict};
use pingora::Result;
use pingora::http::ResponseHeader;
use pingora::proxy::{ProxyHttp, Session};
use pingora::upstreams::peer::HttpPeer;

use crate::config::{Config, Mode, OnError, OversizeBody, Site, SiteTable};
use crate::acme::{CHALLENGE_PATH, Challenges};
use crate::events::EventSink;
use crate::policy::{self, IpSet};
use crate::rules;
use crate::telemetry::{SiteCounters, Telemetry};
use std::collections::HashMap;

/// Everything a request needs that changes on a config reload.
pub struct Runtime {
    pub sites: SiteTable,
    pub trusted_proxies: IpSet,
    pub engine: Engine,
    pub events: EventSink,
    /// One line per request, when an access log is configured.
    access: Option<EventSink>,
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
        Ok(Self { sites: config.sites, trusted_proxies: config.trusted_proxies, engine: Engine::new(), events, access, telemetry, counters })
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
}

impl KoruProxy {
    pub fn new(runtime: Runtime, challenges: Arc<Challenges>, resolver: Arc<crate::resolve::Resolver>) -> Self {
        Self { runtime: Arc::new(ArcSwap::from_pointee(runtime)), challenges, resolver }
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
    tried: Vec<usize>,
    /// The upstream that was reached.
    upstream: Option<String>,
    /// Request body bytes so far, for `max_body_size`.
    body_seen: u64,
    started: Option<Instant>,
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
fn judge(rt: &Runtime, site: &Site, session: &Session, client: Option<IpAddr>, body: &[u8]) -> Decision {
    let header = session.req_header();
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
            if site.on_error == OnError::Block && site.mode == Mode::Block {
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
    let attack = verdict.is_attack(site.threshold);
    let block = attack && site.mode == Mode::Block;
    let action = match (attack, block) {
        (_, true) => "block",
        (true, false) => "detect",
        (false, _) => "pass",
    };
    let event_id = new_event_id();
    let reason = if attack { "attack detected" } else { "below threshold" };
    log_event(rt, site, session, client, Outcome { event_id: &event_id, action, reason, verdict: Some(&verdict) });
    if block { Decision::Block { status: site.block_status, event_id, error: "blocked by koru" } } else { Decision::Forward }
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

async fn respond_json(session: &mut Session, status: u16, body: String) -> Result<()> {
    let mut resp = ResponseHeader::build(status, Some(3))?;
    resp.insert_header(http::header::CONTENT_TYPE, "application/json")?;
    resp.insert_header(http::header::CONTENT_LENGTH, body.len().to_string())?;
    resp.insert_header(http::header::CACHE_CONTROL, "no-store")?;
    session.write_response_header(Box::new(resp), false).await?;
    session.write_response_body(Some(Bytes::from(body)), true).await
}

/// One line per noteworthy request, as JSON, under the `koru::event` target.
/// What happened to a request, for the event log.
struct Outcome<'a> {
    event_id: &'a str,
    action: &'a str,
    reason: &'a str,
    verdict: Option<&'a Verdict>,
}

fn log_event(rt: &Runtime, site: &Site, session: &Session, client: Option<IpAddr>, outcome: Outcome<'_>) {
    let Outcome { event_id, action, reason, verdict } = outcome;
    let req = session.req_header();
    let findings: Vec<_> = verdict
        .map(|v| &v.findings[..])
        .unwrap_or_default()
        .iter()
        .map(|f| {
            serde_json::json!({
                "category": f.category.as_str(),
                "severity": f.severity.score(),
                "source": f.source,
                "location": f.location,
                "decoded_via": f.decoded_via,
                "message": f.message,
                "evidence": f.evidence,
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
        "method": req.method.as_str(),
        "target": String::from_utf8_lossy(req.raw_path()),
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

/// Refuse a request for a policy reason (not an engine verdict).
async fn refuse(session: &mut Session, rt: &Runtime, site: &Site, client: Option<IpAddr>, status: u16, reason: &str, retry_after: Option<u64>) -> Result<bool> {
    let event_id = new_event_id();
    log_event(rt, site, session, client, Outcome { event_id: &event_id, action: "block", reason, verdict: None });
    let body = serde_json::json!({"error": reason, "event_id": event_id}).to_string();
    let mut resp = ResponseHeader::build(status, Some(4))?;
    resp.insert_header(http::header::CONTENT_TYPE, "application/json")?;
    resp.insert_header(http::header::CONTENT_LENGTH, body.len().to_string())?;
    resp.insert_header(http::header::CACHE_CONTROL, "no-store")?;
    if let Some(secs) = retry_after {
        resp.insert_header(http::header::RETRY_AFTER, secs.to_string())?;
    }
    session.write_response_header(Box::new(resp), false).await?;
    session.write_response_body(Some(Bytes::from(body)), true).await?;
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
        if site.mode == Mode::Off || client_ip(session, &rt.trusted_proxies).is_some_and(|ip| site.ip_trust.contains(ip)) {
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

    async fn request_filter(&self, session: &mut Session, ctx: &mut Self::CTX) -> Result<bool> {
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
        let Some(site) = request_host(session).and_then(|h| rt.sites.lookup(h)).cloned() else {
            respond_json(session, 404, r#"{"error":"unknown host"}"#.to_string()).await?;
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
        }
        if site.https_redirect && !ctx.tls {
            let host = crate::config::normalize_host(request_host(session).unwrap_or_default());
            let header = session.req_header();
            let target = header.uri.path_and_query().map_or("/", |p| p.as_str());
            let location = if host.contains(':') { format!("https://[{host}]{target}") } else { format!("https://{host}{target}") };
            let mut resp = ResponseHeader::build(308, Some(3))?;
            resp.insert_header(http::header::LOCATION, location)?;
            resp.insert_header(http::header::CONTENT_LENGTH, "0")?;
            session.write_response_header(Box::new(resp), true).await?;
            return Ok(true);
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
        if let Some(max) = site.max_body_size
            && declared_length(session).is_some_and(|n| n as u64 > max)
        {
            return refuse(session, &rt, &site, client, 413, "request body too large", None).await;
        }
        if let (Some(limit), Some(ip), false) = (site.rate_limit.as_ref(), client, trusted)
            && let Err(retry) = limit.check(ip)
        {
            return refuse(session, &rt, &site, client, 429, "rate limit exceeded", Some(retry)).await;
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
        match redirect {
            Some((status, Some(location))) => {
                let mut resp = ResponseHeader::build(status, Some(2))?;
                resp.insert_header(http::header::LOCATION, location)?;
                resp.insert_header(http::header::CONTENT_LENGTH, "0")?;
                session.write_response_header(Box::new(resp), true).await?;
                return Ok(true);
            }
            Some((_, None)) => {
                respond_json(session, 400, r#"{"error":"bad request path"}"#.to_string()).await?;
                return Ok(true);
            }
            None => {}
        }
        match rewritten {
            Some(Some(target)) => ctx.rewritten = Some(target),
            // The path reaches the route only in an encoded form; what the
            // upstream would make of it after rewriting is anyone's guess.
            Some(None) => {
                respond_json(session, 400, r#"{"error":"bad request path"}"#.to_string()).await?;
                return Ok(true);
            }
            None => {}
        }
        // The site's own rules, in order; the first block or allow decides.
        if !site.rules.is_empty() && !trusted {
            let (decision, logged) = {
                let header = session.req_header();
                let view = rules::View {
                    method: header.method.as_str(),
                    target: header.raw_path(),
                    host: request_host(session).unwrap_or_default(),
                    headers: &header.headers,
                    body: session.get_buffered_body().map_or(&[][..], |b| b.as_ref()),
                    client,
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
                    rules::Action::Block => return refuse(session, &rt, &site, client, rule.status.unwrap_or(site.block_status), &reason, None).await,
                    // Allowed requests are routine (health checks, webhooks)
                    // and are not logged; add a `log` rule to record them.
                    _ => return Ok(false),
                }
            }
        }
        if site.mode == Mode::Off || trusted {
            return Ok(false);
        }

        // A body too large to hold is forwarded as a stream; its first
        // part is inspected on the way (see `request_body_filter`).
        let buffered = session.get_buffered_body().is_some();
        let streamed = !buffered && declared_length(session).is_some_and(|n| n > site.body_inspect_limit);
        if streamed {
            ctx.prefix = Some(Prefix { runtime: rt.clone(), held: BytesMut::new() });
        }

        let decision = {
            let body = session.get_buffered_body().map_or(&[][..], |b| b.as_ref());
            judge(&rt, &site, session, client, body)
        };
        match decision {
            Decision::Forward => Ok(false),
            Decision::Block { status, event_id, error } => {
                ctx.prefix = None;
                let body = serde_json::json!({"error": error, "event_id": event_id});
                respond_json(session, status, body.to_string()).await?;
                Ok(true)
            }
        }
    }

    /// Inspect the first `body_inspect_limit` bytes of a streamed body before
    /// any of it reaches the upstream: chunks are held back until that much
    /// has arrived (or the body ends), judged, and then released together.
    async fn request_body_filter(&self, session: &mut Session, body: &mut Option<Bytes>, end_of_stream: bool, ctx: &mut Self::CTX) -> Result<()> {
        let Some(site) = ctx.site.clone() else { return Ok(()) };
        if let (Some(max), Some(chunk)) = (site.max_body_size, body.as_ref()) {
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

    async fn response_filter(&self, _session: &mut Session, response: &mut ResponseHeader, ctx: &mut Self::CTX) -> Result<()> {
        if let Some(site) = &ctx.site {
            site.response_headers.apply_response(response)?;
            if let Some(route) = ctx.route.and_then(|i| site.routes.get(i)) {
                route.response_headers.apply_response(response)?;
            }
        }
        Ok(())
    }

    /// A connection could not be made: leave that upstream alone for a
    /// while and, when the site has another, send the request there.
    /// Nothing has been sent yet, so this is safe for any request.
    fn fail_to_connect(&self, _session: &mut Session, _peer: &HttpPeer, ctx: &mut Self::CTX, mut e: Box<pingora::Error>) -> Box<pingora::Error> {
        let (Some(site), Some(i)) = (ctx.site.as_ref(), ctx.picked.take()) else { return e };
        let Some(pool) = site.pool(ctx.route) else { return e };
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
    async fn fail_to_proxy(&self, session: &mut Session, e: &pingora::Error, _ctx: &mut Self::CTX) -> pingora::proxy::FailToProxy {
        use pingora::{ErrorSource, ErrorType};
        let code = match (e.etype(), e.esource()) {
            (ErrorType::HTTPStatus(code), _) => *code,
            (ErrorType::ConnectTimedout | ErrorType::TLSHandshakeTimedout | ErrorType::ReadTimedout | ErrorType::WriteTimedout, ErrorSource::Upstream) => 504,
            (_, ErrorSource::Upstream) => 502,
            // The client's connection is already gone.
            (ErrorType::WriteError | ErrorType::ReadError | ErrorType::ConnectionClosed, ErrorSource::Downstream) => 0,
            (_, ErrorSource::Downstream) => 400,
            (_, ErrorSource::Internal | ErrorSource::Unset) => 500,
        };
        if code > 0
            && let Err(e) = session.respond_error(code).await
        {
            log::error!("failed to send error response to downstream: {e}");
        }
        pingora::proxy::FailToProxy { error_code: code, can_reuse_downstream: false }
    }

    /// The access log: one line per request, whatever became of it.
    async fn logging(&self, session: &mut Session, error: Option<&pingora::Error>, ctx: &mut Self::CTX) {
        let rt = self.runtime.load();
        let Some(log) = &rt.access else { return };
        let req = session.req_header();
        let header = |name: http::HeaderName| req.headers.get(name).map(|v| String::from_utf8_lossy(v.as_bytes()).into_owned());
        log.write(serde_json::json!({
            "site": ctx.site.as_ref().map(|s| s.name.as_str()),
            "host": request_host(session),
            "client": ctx.client.or_else(|| peer_ip(session)).map(|a| a.to_string()),
            "method": req.method.as_str(),
            "target": String::from_utf8_lossy(req.raw_path()),
            "protocol": format!("{:?}", req.version),
            "tls": ctx.tls,
            "status": session.response_written().map_or(0, |r| r.status.as_u16()),
            "bytes": session.body_bytes_sent(),
            "duration_ms": ctx.started.map_or(0, |t| t.elapsed().as_millis() as u64),
            "upstream": ctx.upstream,
            "user_agent": header(http::header::USER_AGENT),
            "referer": header(http::header::REFERER),
            "error": error.map(|e| e.to_string()),
        }));
    }

    async fn upstream_peer(&self, _session: &mut Session, ctx: &mut Self::CTX) -> Result<Box<HttpPeer>> {
        let Some(site) = ctx.site.as_ref() else {
            return pingora::Error::e_explain(pingora::ErrorType::InternalError, "no site selected");
        };
        let Some(pool) = site.pool(ctx.route) else {
            return pingora::Error::e_explain(pingora::ErrorType::InternalError, "the site has no upstream");
        };
        loop {
            let Some(i) = pool.pick(&ctx.tried) else {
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
            // The name, not the address, is what the upstream's certificate and
            // virtual hosting expect.
            let mut peer = HttpPeer::new(std::net::SocketAddr::new(ip, up.port), up.tls, up.host.clone())?;
            peer.options.connection_timeout = Some(site.connect_timeout);
            peer.options.total_connection_timeout = Some(site.connect_timeout);
            peer.options.read_timeout = site.read_timeout;
            peer.options.write_timeout = site.write_timeout;
            return Ok(Box::new(peer));
        }
    }
}
