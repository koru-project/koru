//! The Pingora handler: what happens to a request, hook by hook.
//!
//! This file holds what a request carries with it (`Ctx`), the running
//! configuration (`Runtime`) and the hooks Pingora calls. What the hooks
//! do is in the modules beside it, each of which sees everything here:
//!
//! - `admit`: the checks before a request is forwarded, in order.
//! - `inspect`: the engine's verdict and what follows from it.
//! - `gate`: the browser challenge.
//! - `serve`: files.
//! - `forward`: sending a request upstream: choosing one, telling it who
//!   the client is, and trying another when one fails.
//! - `maze`: the maze's pages, its links in the site's pages, robots.txt.
//! - `trap`: paths nothing real answers, and keys given as bait.
//! - `answer`: the answers koru writes itself.
//! - `event`: events.
//! - `request`: reading a request.

mod admit;
mod answer;
pub mod cache;
mod event;
mod forward;
mod gate;
mod inspect;
mod maze;
mod request;
mod serve;
mod substitute;
mod trap;

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::net::IpAddr;

use crate::access::ban::Offence;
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
use crate::certs::acme::{CHALLENGE_PATH, Challenges};
use crate::observe::events::EventSink;
use crate::web::files::Files;
use crate::access::policy::{self, IpSet};
use crate::access::rules;
use crate::observe::telemetry::{SiteCounters, Telemetry};
use std::collections::HashMap;

use self::{answer::*, event::*, gate::*, inspect::*, request::*, serve::*};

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
    geoip: Option<Arc<crate::access::geo::GeoIp>>,
    /// Server names passed through without decrypting (see `stream`).
    pub streams: Vec<crate::net::stream::StreamRoute>,
    /// `[[tcp]]` and `[[udp]]` ports (listeners are fixed at start; the
    /// rest of an entry follows reloads).
    pub tcp: Vec<crate::net::stream::PortRoute>,
    pub udp: Vec<crate::net::stream::PortRoute>,
    pub telemetry: Arc<Telemetry>,
    /// The IP feeds the configuration declares, kept fresh by `feeds::Updater`.
    pub feeds: crate::access::feeds::Feeds,
    /// The response cache's size, when there is one.
    pub cache: Option<crate::config::CacheSettings>,
    /// Each site's counters, looked up by site name without a lock.
    counters: HashMap<String, Arc<SiteCounters>>,
}

impl Runtime {
    /// Build the runtime for a configuration; opens the event log.
    pub fn new(config: Config, telemetry: Arc<Telemetry>) -> Result<Self, String> {
        // Kept across reloads while its settings stay the same.
        let syslog = crate::observe::syslog::sender(config.syslog.as_ref());
        let events = match &config.event_log {
            Some(path) => EventSink::open(path)?,
            None => EventSink::to_log(),
        }
        .with_syslog(syslog.clone(), crate::observe::syslog::Kind::Events);
        let access = match &config.access_log {
            Some(path) => Some(EventSink::open(path)?),
            None => Some(EventSink::nowhere()),
        }
        .map(|s| s.with_syslog(syslog, crate::observe::syslog::Kind::Access))
        .filter(EventSink::is_open);
        let counters = config.site_names.iter().map(|n| (n.clone(), telemetry.site(n))).collect();
        let on_demand_sites = config.sites.iter().any(|s| s.on_demand_tls);
        let https = config.listen_https.iter().filter_map(|l| l.parse().ok()).collect();
        Ok(Self { sites: config.sites, trusted_proxies: config.trusted_proxies, proxy_protocol_from: config.proxy_protocol_from, on_demand_sites, https, engine: Engine::new(), events, health_path: config.health_path, metrics_path: config.metrics_path, metrics_allow: config.metrics_allow, challenge_key: config.challenge_key, handshake_timeout: config.handshake_timeout, header_timeout: config.header_timeout, access, geoip: config.geoip, streams: config.streams, tcp: config.tcp, udp: config.udp, telemetry, counters, feeds: config.feeds, cache: config.cache })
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
    resolver: Arc<crate::upstreams::resolve::Resolver>,
    /// Connections to forward-authentication services, kept between checks.
    auth_connector: std::sync::OnceLock<pingora::connectors::http::Connector>,
}

impl KoruProxy {
    pub fn new(runtime: Runtime, challenges: Arc<Challenges>, resolver: Arc<crate::upstreams::resolve::Resolver>) -> Self {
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
    /// The response cache is on for this request.
    cached: bool,
    /// Rewrites this answer's body (`substitute` on a proxied answer).
    rewriter: Option<crate::web::rewrite::Rewriter>,
    /// The maze's links, for this client, where the answer is a page.
    maze_links: Option<String>,
    /// The request is for robots.txt of a site whose maze it forbids.
    robots: bool,
    robots_out: Option<maze::Robots>,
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
    in_flight: Option<crate::upstreams::balance::InFlight>,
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
    nonce: crate::web::route::Nonce,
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
        let route = route(site, session);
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
        crate::net::stream::head_arrived(session.client_addr().and_then(|a| a.as_inet()).copied());
        let rt = self.runtime.load();
        let wanted = request_host(session).and_then(|h| rt.sites.lookup(h)).is_some_and(|s| s.compress(route(s, session)));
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
                let original = crate::access::forward::Original { method: req.method.as_str(), proto: if ctx.tls { "https" } else { "http" }, host: &host, uri: req.raw_path(), client: ctx.client.map(|ip| ip.to_string()) };
                let connector = self.auth_connector.get_or_init(|| pingora::connectors::http::Connector::new(None));
                auth.check(connector, &self.resolver, req, &original).await
            };
            match verdict {
                Ok(crate::access::forward::Verdict::Allow(headers)) => ctx.auth_headers = headers,
                Ok(crate::access::forward::Verdict::Deny { status, headers, body }) => {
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

    async fn upstream_request_filter(&self, session: &mut Session, upstream: &mut pingora::http::RequestHeader, ctx: &mut Self::CTX) -> Result<()> {
        self.tell_upstream(session, upstream, ctx).await?;
        substitute::ask_plain(upstream, ctx)?;
        // A stored answer reaches clients with other encodings: keep it
        // plain, and let koru compress it for each.
        if ctx.cached {
            upstream.insert_header(http::header::ACCEPT_ENCODING, "identity")?;
        }
        Ok(())
    }

    fn request_cache_filter(&self, session: &mut Session, ctx: &mut Self::CTX) -> Result<()> {
        let rt = self.runtime.load();
        cache::enable(&rt, session, ctx);
        Ok(())
    }

    fn cache_key_callback(&self, session: &Session, ctx: &mut Self::CTX) -> Result<pingora::cache::CacheKey> {
        Ok(cache::key(session, ctx))
    }

    fn response_cache_filter(&self, session: &Session, resp: &ResponseHeader, _ctx: &mut Self::CTX) -> Result<pingora::cache::RespCacheable> {
        Ok(cache::cacheable(session, resp))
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
        maze::robots_begin(session, response, ctx)?;
        substitute::begin(session, response, ctx)
    }

    async fn response_body_filter(&self, _session: &mut Session, body: &mut Option<Bytes>, end_of_stream: bool, ctx: &mut Self::CTX) -> Result<Option<Duration>> {
        substitute::body(body, end_of_stream, ctx);
        maze::robots_body(body, end_of_stream, ctx);
        Ok(None)
    }

    async fn upstream_response_filter(&self, session: &mut Session, response: &mut ResponseHeader, ctx: &mut Self::CTX) -> Result<()> {
        self.retry_on_status(session, response, ctx).await
    }

    fn error_while_proxy(&self, peer: &HttpPeer, session: &mut Session, e: Box<pingora::Error>, ctx: &mut Self::CTX, client_reused: bool) -> Box<pingora::Error> {
        self.retry_on_failure(peer, session, e, ctx, client_reused)
    }

    fn fail_to_connect(&self, session: &mut Session, peer: &HttpPeer, ctx: &mut Self::CTX, e: Box<pingora::Error>) -> Box<pingora::Error> {
        self.connect_failed(session, peer, ctx, e)
    }

    async fn connected_to_upstream(&self, _session: &mut Session, _reused: bool, peer: &HttpPeer, _fd: std::os::unix::io::RawFd, _digest: Option<&pingora::protocols::Digest>, ctx: &mut Self::CTX) -> Result<()> {
        self.connected(peer, ctx)
    }

    async fn fail_to_proxy(&self, session: &mut Session, e: &pingora::Error, ctx: &mut Self::CTX) -> pingora::proxy::FailToProxy {
        self.write_failure(session, e, ctx).await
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

    async fn logging(&self, session: &mut Session, error: Option<&pingora::Error>, ctx: &mut Self::CTX) {
        self.log_request(session, error, ctx).await
    }

    async fn upstream_peer(&self, session: &mut Session, ctx: &mut Self::CTX) -> Result<Box<HttpPeer>> {
        self.choose_upstream(session, ctx).await
    }
}
