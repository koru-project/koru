//! The HTTP API under `/api/v1/` and the embedded web interface.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use axum::Json;
use axum::Router;
use axum::body::Body;
use axum::extract::{ConnectInfo, FromRequestParts, Path, Query, Request, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, Uri, header, request::Parts};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use koru_proxy::Handles;
use koru_proxy::config::AdminSettings;
use rusqlite::Connection;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use utoipa::{OpenApi, ToSchema};

use crate::configedit;
use crate::db::{self, User};

pub const COOKIE: &str = "koru_session";
/// Failed logins allowed per client address in each window.
const LOGIN_FAILURES: u32 = 10;
const LOGIN_WINDOW: i64 = 15 * 60;

pub struct AppState {
    pub handles: Handles,
    pub db: Arc<Mutex<Connection>>,
    pub settings: AdminSettings,
    /// Events the database writer could not keep up with.
    pub dropped: Arc<AtomicU64>,
    pub detectors: Vec<&'static str>,
    /// The admin listener's certificate and client certificate settings.
    pub admin_cert: Option<Arc<crate::tls::AdminCert>>,
    /// One configuration change at a time.
    pub(crate) edit: tokio::sync::Mutex<()>,
    /// Sign-in through an identity provider, when configured.
    pub(crate) oidc: Option<Arc<crate::oidc::Oidc>>,
    throttle: Mutex<HashMap<IpAddr, (u32, i64)>>,
}

impl AppState {
    pub fn new(handles: Handles, db: Connection, settings: AdminSettings, dropped: Arc<AtomicU64>, admin_cert: Option<Arc<crate::tls::AdminCert>>) -> Self {
        Self {
            admin_cert,
            oidc: settings.oidc.clone().map(|o| Arc::new(crate::oidc::Oidc::new(o, handles.http.clone()))),
            handles,
            db: Arc::new(Mutex::new(db)),
            settings,
            dropped,
            detectors: koru_engine::Engine::new().detector_names(),
            edit: tokio::sync::Mutex::new(()),
            throttle: Mutex::default(),
        }
    }
}

pub(crate) type S = Arc<AppState>;

// ---------------------------------------------------------------- errors

#[derive(Debug)]
pub struct ApiError(StatusCode, String);

#[derive(Serialize, ToSchema)]
pub struct ErrorBody {
    pub error: String,
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        if self.0.is_server_error() {
            log::error!("admin: {}", self.1);
        }
        (self.0, Json(ErrorBody { error: self.1 })).into_response()
    }
}

pub(crate) fn err(status: StatusCode, msg: impl Into<String>) -> ApiError {
    ApiError(status, msg.into())
}

pub(crate) fn invalid(msg: impl Into<String>) -> ApiError {
    err(StatusCode::UNPROCESSABLE_ENTITY, msg)
}

pub(crate) fn internal(msg: impl Into<String>) -> ApiError {
    err(StatusCode::INTERNAL_SERVER_ERROR, msg)
}

pub(crate) type ApiResult<T> = Result<Json<T>, ApiError>;

/// Run database work off the async threads.
pub(crate) async fn db<T: Send + 'static>(s: &S, f: impl FnOnce(&mut Connection) -> db::Result<T> + Send + 'static) -> Result<T, ApiError> {
    let conn = s.db.clone();
    tokio::task::spawn_blocking(move || {
        let mut c = conn.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        f(&mut c)
    })
    .await
    .map_err(|e| internal(format!("database task failed: {e}")))?
    .map_err(internal)
}

// ---------------------------------------------------------------- clients and sessions

/// Marks requests that arrived over the admin listener's own TLS, with the
/// subject of the client certificate when one was required.
#[derive(Debug, Clone)]
pub struct Tls {
    pub client_cert: Option<String>,
}

/// Who is calling: the TCP peer, or, when koru itself forwards the request
/// from a loopback address, the client it names.
#[derive(Debug, Clone)]
pub struct Client {
    pub ip: IpAddr,
    pub https: bool,
    /// The verified client certificate's subject, over mutual TLS.
    pub cert: Option<String>,
}

impl<St: Send + Sync> FromRequestParts<St> for Client {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, _: &St) -> Result<Self, ApiError> {
        let peer = parts.extensions.get::<ConnectInfo<SocketAddr>>().map(|c| c.0.ip()).ok_or_else(|| internal("no peer address"))?;
        let h = |name: &str| parts.headers.get(name).and_then(|v| v.to_str().ok());
        if let Some(tls) = parts.extensions.get::<Tls>() {
            return Ok(Self { ip: peer, https: true, cert: tls.client_cert.clone() });
        }
        if peer.is_loopback() {
            let ip = h("x-real-ip").and_then(|v| v.trim().parse().ok()).unwrap_or(peer);
            return Ok(Self { ip, https: h("x-forwarded-proto") == Some("https"), cert: None });
        }
        Ok(Self { ip: peer, https: false, cert: None })
    }
}

pub(crate) fn cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|kv| kv.trim().split_once('='))
        .find(|(k, _)| *k == name)
        .map(|(_, v)| v.to_string())
        .filter(|v| v.len() == 64 && v.bytes().all(|b| b.is_ascii_hexdigit()))
}

pub(crate) fn session_cookie(value: &str, max_age: i64, secure: bool) -> HeaderValue {
    let secure = if secure { "; Secure" } else { "" };
    HeaderValue::from_str(&format!("{COOKIE}={value}; Path=/; HttpOnly; SameSite=Strict; Max-Age={max_age}{secure}")).unwrap_or(HeaderValue::from_static(""))
}

/// A signed-in user; requests without a live session get 401.
pub struct Authed(pub User);

impl FromRequestParts<S> for Authed {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, s: &S) -> Result<Self, ApiError> {
        let unauth = || err(StatusCode::UNAUTHORIZED, "sign in first");
        let token = cookie(&parts.headers, COOKIE).ok_or_else(unauth)?;
        let user = db(s, move |c| db::session_user(c, &token)).await?.ok_or_else(unauth)?;
        Ok(Self(user))
    }
}

/// Mutating requests must carry `X-Koru: 1` (which a cross-site form or
/// image cannot send) and, when the browser says where it comes from, come
/// from this same host.
async fn guard(req: Request, next: Next) -> Response {
    let is_api = req.uri().path().starts_with("/api/");
    if is_api && !matches!(*req.method(), Method::GET | Method::HEAD) {
        let h = req.headers();
        if h.get("x-koru").and_then(|v| v.to_str().ok()) != Some("1") {
            return err(StatusCode::FORBIDDEN, "missing the X-Koru: 1 header").into_response();
        }
        if let Some(origin) = h.get(header::ORIGIN).and_then(|v| v.to_str().ok()) {
            let host = h.get(header::HOST).and_then(|v| v.to_str().ok()).unwrap_or_default();
            let same = origin.strip_prefix("https://").or_else(|| origin.strip_prefix("http://")) == Some(host);
            if !same {
                return err(StatusCode::FORBIDDEN, "cross-origin request refused").into_response();
            }
        }
    }
    let mut resp = next.run(req).await;
    let h = resp.headers_mut();
    let set = |h: &mut HeaderMap, k: &'static str, v: &'static str| {
        h.insert(k, HeaderValue::from_static(v));
    };
    set(
        h,
        "content-security-policy",
        "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
    );
    set(h, "x-content-type-options", "nosniff");
    set(h, "x-frame-options", "DENY");
    set(h, "referrer-policy", "no-referrer");
    set(h, "cross-origin-opener-policy", "same-origin");
    if is_api {
        set(h, "cache-control", "no-store");
    }
    resp
}

// ---------------------------------------------------------------- auth

#[derive(Serialize, ToSchema)]
pub struct AuthState {
    /// No user exists yet: create one with `koru admin user add`.
    pub setup_needed: bool,
    pub user: Option<User>,
    /// What the identity provider is called, when signing in through one is possible.
    pub oidc: Option<String>,
}

#[utoipa::path(get, path = "/api/v1/auth/state", tag = "auth", responses((status = 200, body = AuthState)))]
async fn auth_state(State(s): State<S>, headers: HeaderMap) -> ApiResult<AuthState> {
    let token = cookie(&headers, COOKIE);
    let (count, user) = db(&s, move |c| Ok((db::user_count(c)?, token.map(|t| db::session_user(c, &t)).transpose()?.flatten()))).await?;
    Ok(Json(AuthState { setup_needed: count == 0, user, oidc: s.oidc.as_ref().map(|o| o.settings.name.clone()) }))
}

#[derive(Deserialize, ToSchema)]
pub struct Login {
    pub username: String,
    pub password: String,
}

fn throttled(s: &S, ip: IpAddr) -> bool {
    let t = s.throttle.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    t.get(&ip).is_some_and(|(n, since)| *n >= LOGIN_FAILURES && db::now_secs() - since < LOGIN_WINDOW)
}

fn failed(s: &S, ip: IpAddr) {
    let mut t = s.throttle.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let now = db::now_secs();
    if t.len() > 10_000 {
        t.retain(|_, (_, since)| now - *since < LOGIN_WINDOW);
    }
    let e = t.entry(ip).or_insert((0, now));
    if now - e.1 >= LOGIN_WINDOW {
        *e = (0, now);
    }
    e.0 += 1;
}

#[utoipa::path(post, path = "/api/v1/auth/login", tag = "auth", request_body = Login,
    responses((status = 200, body = User, description = "Signed in; the session cookie is set"), (status = 401, body = ErrorBody), (status = 429, body = ErrorBody)))]
async fn login(State(s): State<S>, client: Client, Json(body): Json<Login>) -> Result<Response, ApiError> {
    if throttled(&s, client.ip) {
        return Err(err(StatusCode::TOO_MANY_REQUESTS, "too many failed sign-ins; try again in 15 minutes"));
    }
    let name: String = body.username.chars().take(64).collect();
    let ip = client.ip.to_string();
    let cert = client.cert.clone().map(|c| format!("client certificate {c}")).unwrap_or_default();
    let found = db(&s, move |c| {
        let found = db::find_user(c, &name)?;
        let ok = match &found {
            Some((_, hash)) => db::verify_password(hash, &body.password),
            None => {
                db::verify_password(db::dummy_hash(), &body.password);
                false
            }
        };
        match found.filter(|_| ok) {
            Some((user, _)) => {
                let token = db::create_session(c, user.id)?;
                db::audit(c, &user.name, Some(&ip), "login", &cert)?;
                Ok(Some((user, token)))
            }
            None => {
                db::audit(c, &name, Some(&ip), "login failed", &cert)?;
                Ok(None)
            }
        }
    })
    .await?;
    let Some((user, token)) = found else {
        failed(&s, client.ip);
        return Err(err(StatusCode::UNAUTHORIZED, "wrong user name or password"));
    };
    s.throttle.lock().unwrap_or_else(std::sync::PoisonError::into_inner).remove(&client.ip);
    let mut resp = Json(user).into_response();
    resp.headers_mut().insert(header::SET_COOKIE, session_cookie(&token, db::SESSION_MAX, client.https));
    Ok(resp)
}

#[utoipa::path(post, path = "/api/v1/auth/logout", tag = "auth", responses((status = 204, description = "Signed out")))]
async fn logout(State(s): State<S>, client: Client, headers: HeaderMap) -> Result<Response, ApiError> {
    if let Some(token) = cookie(&headers, COOKIE) {
        db(&s, move |c| db::delete_session(c, &token)).await?;
    }
    let mut resp = StatusCode::NO_CONTENT.into_response();
    resp.headers_mut().insert(header::SET_COOKIE, session_cookie("", 0, client.https));
    Ok(resp)
}

#[derive(Deserialize, ToSchema)]
pub struct PasswordChange {
    pub current: String,
    pub new: String,
}

#[utoipa::path(post, path = "/api/v1/auth/password", tag = "auth", request_body = PasswordChange,
    responses((status = 204, description = "Changed; other sessions are ended"), (status = 403, body = ErrorBody), (status = 422, body = ErrorBody)))]
async fn change_password(State(s): State<S>, Authed(user): Authed, client: Client, Json(body): Json<PasswordChange>) -> Result<Response, ApiError> {
    db::check_password(&body.new).map_err(invalid)?;
    let ip = client.ip.to_string();
    let token = db(&s, move |c| {
        let Some((u, hash)) = db::find_user(c, &user.name)? else { return Ok(None) };
        if !db::verify_password(&hash, &body.current) {
            return Ok(None);
        }
        db::set_password(c, &u.name, &body.new)?;
        db::audit(c, &u.name, Some(&ip), "password changed", "")?;
        db::create_session(c, u.id).map(Some)
    })
    .await?
    .ok_or_else(|| err(StatusCode::FORBIDDEN, "the current password is wrong"))?;
    let mut resp = StatusCode::NO_CONTENT.into_response();
    resp.headers_mut().insert(header::SET_COOKIE, session_cookie(&token, db::SESSION_MAX, client.https));
    Ok(resp)
}

// ---------------------------------------------------------------- status and traffic

#[derive(Serialize, ToSchema)]
pub struct UpstreamHealth {
    pub upstream: String,
    /// up, resting (a connection just failed) or down (failed its health check).
    pub state: String,
}

#[derive(Serialize, ToSchema)]
pub struct SiteStatus {
    pub name: String,
    pub hosts: Vec<String>,
    pub upstreams: Vec<String>,
    /// Every upstream of the site and its routes, with its state.
    pub upstream_health: Vec<UpstreamHealth>,
    /// off, detect or block.
    pub mode: String,
    /// none, files or acme.
    pub tls: String,
    pub requests: u64,
    pub blocked: u64,
    pub detected: u64,
    pub logged: u64,
}

#[derive(Serialize, ToSchema)]
pub struct Certificate {
    pub hosts: Vec<String>,
    pub acme: bool,
    pub file: String,
    /// Seconds until it expires; absent when there is no readable certificate.
    pub expires_in: Option<i64>,
    pub lifetime: Option<i64>,
}

#[derive(Serialize, ToSchema)]
pub struct Reload {
    pub at: u64,
    pub ok: bool,
    pub message: String,
    pub warnings: Vec<String>,
}

impl From<koru_proxy::ReloadStatus> for Reload {
    fn from(r: koru_proxy::ReloadStatus) -> Self {
        Self { at: r.at, ok: r.ok, message: r.message, warnings: r.warnings }
    }
}

#[derive(Serialize, ToSchema)]
pub struct Status {
    pub version: String,
    /// Seconds since the epoch.
    pub started: u64,
    pub now: u64,
    pub config_path: Option<String>,
    /// The file on disk differs from the configuration in force.
    pub pending_changes: bool,
    /// When the configuration in force was loaded.
    pub applied_at: u64,
    pub last_reload: Option<Reload>,
    pub listen_http: Vec<String>,
    pub listen_https: Vec<String>,
    pub sites: Vec<SiteStatus>,
    pub certificates: Vec<Certificate>,
    pub events_dropped: u64,
    /// A GeoIP database is configured: events and requests carry a country.
    pub geoip: bool,
}

fn strings(v: Option<&Value>) -> Vec<String> {
    v.and_then(Value::as_array).map(|a| a.iter().filter_map(|x| x.as_str().map(str::to_string)).collect()).unwrap_or_default()
}

fn epoch(t: std::time::SystemTime) -> u64 {
    t.duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_secs()
}

#[utoipa::path(get, path = "/api/v1/status", tag = "status", responses((status = 200, body = Status)))]
async fn status(State(s): State<S>, _: Authed) -> ApiResult<Status> {
    let applied = s.handles.applied.load_full();
    let json = configedit::to_json(&applied.text).unwrap_or(Value::Null);
    let counts: HashMap<String, koru_proxy::telemetry::Counts> = s.handles.telemetry.sites().into_iter().collect();
    let runtime = s.handles.runtime.load();
    let health = |name: &str| -> Vec<UpstreamHealth> {
        let Some(site) = runtime.sites.iter().find(|site| site.name == name) else { return Vec::new() };
        site.pool_ids().into_iter().filter_map(|id| site.pool(id)).flat_map(|p| p.status()).map(|m| UpstreamHealth { upstream: m.upstream, state: m.state.to_string() }).collect()
    };
    let sites = json
        .get("site")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .map(|site| {
                    let hosts = strings(site.get("hosts"));
                    let name = hosts.first().cloned().unwrap_or_default();
                    let c = counts.get(&name).copied().unwrap_or_default();
                    SiteStatus {
                        upstreams: strings(site.get("upstreams")),
                        upstream_health: health(&name),
                        mode: site.get("mode").and_then(Value::as_str).unwrap_or("detect").to_string(),
                        tls: match site.get("tls") {
                            None => "none",
                            Some(Value::String(m)) if m == "on-demand" => "on-demand",
                            Some(Value::String(_)) => "acme",
                            Some(_) => "files",
                        }
                        .to_string(),
                        requests: c.requests,
                        blocked: c.blocked,
                        detected: c.detected,
                        logged: c.logged,
                        name,
                        hosts,
                    }
                })
                .collect()
        })
        .unwrap_or_default();
    let certificates = s
        .handles
        .tls_sites
        .load()
        .iter()
        .map(|t| {
            let v = koru_proxy::acme::validity(&t.cert);
            Certificate { hosts: t.hosts.clone(), acme: t.acme, file: t.cert.clone(), expires_in: v.map(|v| v.0), lifetime: v.map(|v| v.1) }
        })
        .collect();
    let pending_changes = match &s.handles.config_path {
        Some(p) => tokio::fs::read_to_string(p).await.map(|t| t != applied.text).unwrap_or(true),
        None => false,
    };
    let server = json.get("server");
    Ok(Json(Status {
        version: env!("CARGO_PKG_VERSION").to_string(),
        started: epoch(s.handles.telemetry.started),
        now: epoch(std::time::SystemTime::now()),
        config_path: s.handles.config_path.as_ref().map(|p| p.display().to_string()),
        pending_changes,
        applied_at: applied.at,
        last_reload: s.handles.last_reload.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clone().map(Into::into),
        listen_http: strings(server.and_then(|v| v.get("listen_http"))),
        listen_https: strings(server.and_then(|v| v.get("listen_https"))),
        sites,
        certificates,
        events_dropped: s.dropped.load(Ordering::Relaxed),
        geoip: runtime.has_geoip(),
    }))
}

#[derive(Serialize, ToSchema)]
pub struct MinuteCounts {
    /// Start of the minute, seconds since the epoch.
    pub at: u64,
    pub requests: u64,
    pub blocked: u64,
    pub detected: u64,
    pub logged: u64,
}

#[derive(Serialize, ToSchema)]
pub struct Traffic {
    /// Oldest first; counted in memory since koru started.
    pub minutes: Vec<MinuteCounts>,
}

#[derive(Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub struct TrafficQuery {
    /// How many minutes back, 1 to 1440 (default 60).
    pub minutes: Option<usize>,
}

#[utoipa::path(get, path = "/api/v1/traffic", tag = "status", params(TrafficQuery), responses((status = 200, body = Traffic)))]
async fn traffic(State(s): State<S>, _: Authed, Query(q): Query<TrafficQuery>) -> ApiResult<Traffic> {
    let n = q.minutes.unwrap_or(60).clamp(1, koru_proxy::telemetry::MINUTES);
    let minutes = s
        .handles
        .telemetry
        .minutes(n)
        .into_iter()
        .map(|m| MinuteCounts { at: m.at, requests: m.counts.requests, blocked: m.counts.blocked, detected: m.counts.detected, logged: m.counts.logged })
        .collect();
    Ok(Json(Traffic { minutes }))
}

#[derive(Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub struct RequestQuery {
    pub site: Option<String>,
    /// A status (`404`) or a class (`4xx`).
    pub status: Option<String>,
    /// Two-letter country code of the client.
    pub country: Option<String>,
    /// Text found in the target, client address, host or user agent.
    pub q: Option<String>,
    /// Only requests after this sequence number (`seq` of the newest one seen).
    pub after: Option<u64>,
    /// Only requests before this sequence number: `next` of the previous page.
    pub before: Option<u64>,
    /// 1 to 1000 (default 200).
    pub limit: Option<usize>,
}

#[derive(Serialize, ToSchema)]
pub struct Requests {
    /// Newest first: the access-log record of each request, with a `seq`.
    #[schema(value_type = Vec<Object>)]
    pub requests: Vec<Value>,
    /// How many requests are kept in memory.
    pub kept: usize,
    /// How many of them match the filters.
    pub total: usize,
    /// Pass as `before` for the next (older) page; absent on the last page.
    pub next: Option<u64>,
}

/// The latest requests koru handled, from memory: all of them, not only
/// the ones that became events. Gone on restart; set `server.access_log`
/// for a permanent record.
#[utoipa::path(get, path = "/api/v1/requests", tag = "status", params(RequestQuery), responses((status = 200, body = Requests)))]
async fn requests(State(s): State<S>, _: Authed, Query(q): Query<RequestQuery>) -> ApiResult<Requests> {
    let text = |r: &Value, k: &str| r.get(k).and_then(Value::as_str).map(str::to_ascii_lowercase).unwrap_or_default();
    let site = q.site.filter(|v| !v.is_empty());
    let country = q.country.filter(|v| !v.is_empty()).map(|c| c.to_ascii_lowercase());
    let needle = q.q.filter(|v| !v.is_empty()).map(|v| v.to_ascii_lowercase());
    let status = q.status.filter(|v| !v.is_empty()).map(|v| v.to_ascii_lowercase());
    let (requests, total, next) = s.handles.telemetry.recent_page(q.limit.unwrap_or(200).clamp(1, 1000), q.before, |r| {
        let code = r.get("status").and_then(Value::as_u64).unwrap_or(0);
        q.after.is_none_or(|after| r.get("seq").and_then(Value::as_u64).is_some_and(|seq| seq > after))
            && site.as_deref().is_none_or(|v| r.get("site").and_then(Value::as_str) == Some(v))
            && country.as_deref().is_none_or(|v| text(r, "country") == v)
            && status.as_deref().is_none_or(|v| match v.strip_suffix("xx") {
                Some(class) => class.parse::<u64>().is_ok_and(|c| code / 100 == c),
                None => v.parse::<u64>().is_ok_and(|c| code == c),
            })
            && needle.as_deref().is_none_or(|v| ["target", "client", "host", "user_agent"].iter().any(|k| text(r, k).contains(v)))
    });
    Ok(Json(Requests { requests, kept: crate::RECENT_REQUESTS, total, next }))
}

// ---------------------------------------------------------------- events

#[utoipa::path(get, path = "/api/v1/events", tag = "events", params(db::EventQuery), responses((status = 200, body = db::EventPage)))]
async fn events(State(s): State<S>, _: Authed, Query(q): Query<db::EventQuery>) -> ApiResult<db::EventPage> {
    db(&s, move |c| db::query_events(c, &q)).await.map(Json)
}

#[utoipa::path(get, path = "/api/v1/events/{id}", tag = "events", params(("id" = String, Path)), responses((status = 200, body = db::Event), (status = 404, body = ErrorBody)))]
async fn event(State(s): State<S>, _: Authed, Path(id): Path<String>) -> ApiResult<db::Event> {
    db(&s, move |c| db::get_event(c, &id)).await?.map(Json).ok_or_else(|| err(StatusCode::NOT_FOUND, "no such event"))
}

/// On-demand TLS, when configured: the certificates and the headroom left
/// under the issuance limits.
#[utoipa::path(get, path = "/api/v1/tls/on-demand", tag = "tls", responses((status = 200, body = Object, description = "null when on-demand TLS is not configured")))]
async fn on_demand(State(s): State<S>, _: Authed) -> Json<Option<koru_proxy::ondemand::Snapshot>> {
    Json(s.handles.on_demand.as_ref().map(|od| od.snapshot()))
}

/// The clients banned now (`[site.ban]`), longest first.
#[utoipa::path(get, path = "/api/v1/bans", tag = "status", responses((status = 200, body = Object, description = "a list of {site, client, seconds_left}")))]
async fn bans(_: Authed) -> Json<Vec<koru_proxy::ban::Ban>> {
    Json(koru_proxy::ban::state().list())
}

#[derive(Deserialize, ToSchema)]
pub struct BanLift {
    /// The site's name: its first host.
    pub site: String,
    /// The client's address; for IPv6 any address of its /64, with or without `/64`.
    pub client: String,
}

#[derive(Serialize, ToSchema)]
pub struct BanLifted {
    /// False when the client was not banned (any more).
    pub lifted: bool,
}

/// End a client's ban before its time.
#[utoipa::path(post, path = "/api/v1/bans/lift", tag = "status", request_body = BanLift, responses((status = 200, body = BanLifted), (status = 422, body = ErrorBody)))]
async fn ban_lift(State(s): State<S>, Authed(user): Authed, client: Client, Json(body): Json<BanLift>) -> ApiResult<BanLifted> {
    let address = body.client.trim().trim_end_matches("/64");
    let banned: std::net::IpAddr = address.parse().map_err(|_| err(StatusCode::UNPROCESSABLE_ENTITY, "client is not an IP address"))?;
    let lifted = koru_proxy::ban::state().lift(&body.site, banned);
    if lifted {
        let (name, ip, detail) = (user.name, client.ip.to_string(), format!("{} on {}", body.client.trim(), body.site));
        db(&s, move |c| db::audit(c, &name, Some(&ip), "lift ban", &detail)).await?;
    }
    Ok(Json(BanLifted { lifted }))
}

#[derive(Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub struct StatsQuery {
    /// Hours back, 1 to 720 (default 24).
    pub hours: Option<i64>,
}

#[utoipa::path(get, path = "/api/v1/events/stats", tag = "events", params(StatsQuery), responses((status = 200, body = db::EventStats)))]
async fn event_stats(State(s): State<S>, _: Authed, Query(q): Query<StatsQuery>) -> ApiResult<db::EventStats> {
    let hours = q.hours.unwrap_or(24).clamp(1, 720);
    db(&s, move |c| db::event_stats(c, hours)).await.map(Json)
}

#[utoipa::path(get, path = "/api/v1/detectors", tag = "events", responses((status = 200, body = Vec<String>)))]
async fn detectors(State(s): State<S>, _: Authed) -> Json<Vec<&'static str>> {
    Json(s.detectors.clone())
}

// ---------------------------------------------------------------- configuration

#[derive(Serialize, ToSchema)]
pub struct ConfigView {
    pub path: String,
    pub text: String,
    /// Send back with a change; a change to an older version is refused.
    pub version: String,
    /// koru may replace the file.
    pub writable: bool,
    /// The file as JSON.
    #[schema(value_type = Object)]
    pub parsed: Value,
}

fn config_path(s: &S) -> Result<std::path::PathBuf, ApiError> {
    s.handles.config_path.clone().ok_or_else(|| err(StatusCode::CONFLICT, "koru was started without a configuration file"))
}

#[utoipa::path(get, path = "/api/v1/config", tag = "config", responses((status = 200, body = ConfigView)))]
async fn config_get(State(s): State<S>, _: Authed) -> ApiResult<ConfigView> {
    let path = config_path(&s)?;
    let text = tokio::fs::read_to_string(&path).await.map_err(|e| internal(format!("cannot read {}: {e}", path.display())))?;
    // Saving replaces the file through a temporary one beside it, so the
    // folder must be writable too.
    let probe = path.with_file_name(format!(".{}.koru-probe", path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default()));
    let folder = std::fs::OpenOptions::new().write(true).create(true).truncate(true).open(&probe).is_ok();
    let _ = std::fs::remove_file(&probe);
    let writable = folder && std::fs::OpenOptions::new().append(true).open(&path).is_ok();
    Ok(Json(ConfigView { path: path.display().to_string(), version: configedit::version(&text), parsed: configedit::to_json(&text).unwrap_or(Value::Null), text, writable }))
}

#[derive(Serialize, Deserialize, ToSchema)]
pub struct ConfigText {
    pub text: String,
}

#[derive(Serialize, ToSchema)]
pub struct Validated {
    pub ok: bool,
    pub error: Option<String>,
}

#[utoipa::path(post, path = "/api/v1/config/validate", tag = "config", request_body = ConfigText, responses((status = 200, body = Validated)))]
async fn config_validate(_: Authed, Json(body): Json<ConfigText>) -> ApiResult<Validated> {
    let r = tokio::task::spawn_blocking(move || configedit::validate(&body.text).map(|_| ())).await.map_err(|e| internal(e.to_string()))?;
    Ok(Json(Validated { ok: r.is_ok(), error: r.err() }))
}

#[derive(Serialize, ToSchema)]
pub struct Saved {
    /// The file's version after the change.
    pub version: String,
    /// False when the change left the file as it was.
    pub changed: bool,
    pub message: String,
    /// Settings that need a restart to take effect.
    pub warnings: Vec<String>,
}

/// Apply an edit to the file: check the version, validate, write, reload.
/// A configuration that fails to load is taken back out of the file.
async fn apply(s: &S, user: &User, client: Client, expected: &str, note: String, edit: impl FnOnce(&str) -> Result<String, String> + Send + 'static) -> ApiResult<Saved> {
    let path = config_path(s)?;
    let _one_at_a_time = s.edit.lock().await;
    let current = tokio::fs::read_to_string(&path).await.map_err(|e| internal(format!("cannot read {}: {e}", path.display())))?;
    if configedit::version(&current) != expected {
        return Err(err(StatusCode::CONFLICT, "the configuration file has changed since it was loaded; reload it and make the change again"));
    }
    let before = current.clone();
    let next = tokio::task::spawn_blocking(move || {
        let next = edit(&current)?;
        configedit::validate(&next)?;
        Ok::<_, String>(next)
    })
    .await
    .map_err(|e| internal(e.to_string()))?
    .map_err(invalid)?;
    if next == before {
        return Ok(Json(Saved { version: configedit::version(&next), changed: false, message: "nothing changed".into(), warnings: vec![] }));
    }
    let write = |text: String| {
        let path = path.clone();
        async move {
            let shown = path.display().to_string();
            tokio::task::spawn_blocking(move || configedit::write_atomic(&path, &text)).await.map_err(|e| e.to_string())?.map_err(|e| format!("cannot write {shown}: {e}"))
        }
    };
    write(next.clone()).await.map_err(internal)?;
    let reload = s.handles.reload().await.ok_or_else(|| internal("the configuration cannot be reloaded"))?;
    if !reload.ok {
        let restored = write(before).await;
        let tail = match restored {
            Ok(()) => "the file was put back as it was".to_string(),
            Err(e) => format!("putting the old file back failed too: {e}"),
        };
        return Err(invalid(format!("{}; {tail}", reload.message)));
    }
    let (name, ip, n) = (user.name.clone(), client.ip.to_string(), note.clone());
    db(s, move |c| {
        db::save_history(c, &name, &n, &before)?;
        db::audit(c, &name, Some(&ip), "config", &n)
    })
    .await?;
    Ok(Json(Saved { version: configedit::version(&next), changed: true, message: reload.message, warnings: reload.warnings }))
}

#[derive(Deserialize, ToSchema)]
pub struct ConfigWrite {
    pub text: String,
    pub version: String,
    /// What the change is for, kept in the history.
    pub note: Option<String>,
}

fn note(n: Option<String>, default: &str) -> String {
    n.map(|n| n.trim().chars().take(200).collect::<String>()).filter(|n| !n.is_empty()).unwrap_or_else(|| default.to_string())
}

#[utoipa::path(put, path = "/api/v1/config", tag = "config", request_body = ConfigWrite,
    responses((status = 200, body = Saved), (status = 409, body = ErrorBody, description = "The file changed meanwhile"), (status = 422, body = ErrorBody)))]
async fn config_put(State(s): State<S>, Authed(user): Authed, client: Client, Json(body): Json<ConfigWrite>) -> ApiResult<Saved> {
    if body.text.len() > 1 << 20 {
        return Err(invalid("the configuration is larger than 1 MiB"));
    }
    let text = body.text;
    apply(&s, &user, client, &body.version, note(body.note, "edit the file"), move |_| Ok(text)).await
}

#[utoipa::path(post, path = "/api/v1/config/reload", tag = "config", responses((status = 200, body = Reload)))]
async fn config_reload(State(s): State<S>, Authed(user): Authed, client: Client) -> ApiResult<Reload> {
    let _one_at_a_time = s.edit.lock().await;
    let r = s.handles.reload().await.ok_or_else(|| internal("the configuration cannot be reloaded"))?;
    let (name, ip, detail) = (user.name, client.ip.to_string(), r.message.clone());
    db(&s, move |c| db::audit(c, &name, Some(&ip), "reload", &detail)).await?;
    Ok(Json(r.into()))
}

#[derive(Deserialize, ToSchema)]
pub struct SiteWrite {
    pub version: String,
    /// The site's keys as in the file (`hosts`, `upstreams`, `mode`, `rule`, …).
    #[schema(value_type = Object)]
    pub site: Value,
    pub note: Option<String>,
}

fn site_label(v: &Value) -> String {
    v.get("hosts").and_then(|h| h.get(0)).and_then(Value::as_str).unwrap_or("site").to_string()
}

#[utoipa::path(post, path = "/api/v1/config/sites", tag = "config", request_body = SiteWrite, responses((status = 200, body = Saved), (status = 409, body = ErrorBody), (status = 422, body = ErrorBody)))]
async fn site_add(State(s): State<S>, Authed(user): Authed, client: Client, Json(body): Json<SiteWrite>) -> ApiResult<Saved> {
    let n = note(body.note, &format!("add site {}", site_label(&body.site)));
    let site = body.site;
    apply(&s, &user, client, &body.version, n, move |t| configedit::add_site(t, &site)).await
}

#[utoipa::path(put, path = "/api/v1/config/sites/{index}", tag = "config", request_body = SiteWrite, params(("index" = usize, Path, description = "Position of the site in the file, from 0")),
    responses((status = 200, body = Saved), (status = 409, body = ErrorBody), (status = 422, body = ErrorBody)))]
async fn site_put(State(s): State<S>, Authed(user): Authed, client: Client, Path(index): Path<usize>, Json(body): Json<SiteWrite>) -> ApiResult<Saved> {
    let n = note(body.note, &format!("edit site {}", site_label(&body.site)));
    let site = body.site;
    apply(&s, &user, client, &body.version, n, move |t| configedit::replace_site(t, index, &site)).await
}

#[derive(Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub struct VersionQuery {
    pub version: String,
}

#[utoipa::path(delete, path = "/api/v1/config/sites/{index}", tag = "config", params(("index" = usize, Path), VersionQuery),
    responses((status = 200, body = Saved), (status = 409, body = ErrorBody), (status = 422, body = ErrorBody)))]
async fn site_delete(State(s): State<S>, Authed(user): Authed, client: Client, Path(index): Path<usize>, Query(q): Query<VersionQuery>) -> ApiResult<Saved> {
    apply(&s, &user, client, &q.version, format!("remove site #{}", index + 1), move |t| configedit::remove_site(t, index)).await
}

#[derive(Deserialize, ToSchema)]
pub struct EntryWrite {
    pub version: String,
    /// The entry's keys as in the file: for a stream `hosts`, `upstream`,
    /// `proxy_protocol`, `connect_timeout_secs`; for a TCP or UDP port also
    /// `listen`, `name`, `idle_timeout_secs`, `max_sessions`, `ip_allow`, `ip_deny`.
    #[schema(value_type = Object)]
    pub entry: Value,
    pub note: Option<String>,
}

/// `streams`, `tcp` or `udp` in a path: the list it names.
fn entry_list(kind: &str) -> Result<configedit::List, ApiError> {
    match kind {
        "streams" => Ok(configedit::List::Stream),
        "tcp" => Ok(configedit::List::Tcp),
        "udp" => Ok(configedit::List::Udp),
        _ => Err(err(StatusCode::NOT_FOUND, "no such list: streams, tcp or udp")),
    }
}

fn entry_label(list: configedit::List, v: &Value) -> String {
    let name = v.get("name").and_then(Value::as_str).or_else(|| v.get("listen").and_then(Value::as_str)).map(str::to_string).unwrap_or_else(|| site_label(v));
    let kind = match list {
        configedit::List::Tcp => "tcp port",
        configedit::List::Udp => "udp port",
        _ => "stream",
    };
    format!("{kind} {name}")
}

#[utoipa::path(post, path = "/api/v1/config/{kind}", tag = "config", request_body = EntryWrite, params(("kind" = String, Path, description = "streams, tcp or udp")),
    responses((status = 200, body = Saved), (status = 409, body = ErrorBody), (status = 422, body = ErrorBody)))]
async fn entry_add(State(s): State<S>, Authed(user): Authed, client: Client, Path(kind): Path<String>, Json(body): Json<EntryWrite>) -> ApiResult<Saved> {
    let list = entry_list(&kind)?;
    let n = note(body.note, &format!("add {}", entry_label(list, &body.entry)));
    let entry = body.entry;
    apply(&s, &user, client, &body.version, n, move |t| configedit::add_entry(t, list, &entry)).await
}

#[utoipa::path(put, path = "/api/v1/config/{kind}/{index}", tag = "config", request_body = EntryWrite, params(("kind" = String, Path, description = "streams, tcp or udp"), ("index" = usize, Path, description = "Position in the file, from 0")),
    responses((status = 200, body = Saved), (status = 409, body = ErrorBody), (status = 422, body = ErrorBody)))]
async fn entry_put(State(s): State<S>, Authed(user): Authed, client: Client, Path((kind, index)): Path<(String, usize)>, Json(body): Json<EntryWrite>) -> ApiResult<Saved> {
    let list = entry_list(&kind)?;
    let n = note(body.note, &format!("edit {}", entry_label(list, &body.entry)));
    let entry = body.entry;
    apply(&s, &user, client, &body.version, n, move |t| configedit::replace_entry(t, list, index, &entry)).await
}

#[utoipa::path(delete, path = "/api/v1/config/{kind}/{index}", tag = "config", params(("kind" = String, Path, description = "streams, tcp or udp"), ("index" = usize, Path), VersionQuery),
    responses((status = 200, body = Saved), (status = 409, body = ErrorBody), (status = 422, body = ErrorBody)))]
async fn entry_delete(State(s): State<S>, Authed(user): Authed, client: Client, Path((kind, index)): Path<(String, usize)>, Query(q): Query<VersionQuery>) -> ApiResult<Saved> {
    let list = entry_list(&kind)?;
    apply(&s, &user, client, &q.version, format!("remove {kind} #{}", index + 1), move |t| configedit::remove_entry(t, list, index)).await
}

#[derive(Deserialize, ToSchema)]
pub struct ServerWrite {
    pub version: String,
    /// Any of block_contact, trusted_proxies, health_path, geoip_db,
    /// event_log, access_log; null or empty removes one.
    #[schema(value_type = Object)]
    pub server: Value,
}

#[utoipa::path(put, path = "/api/v1/config/server", tag = "config", request_body = ServerWrite, responses((status = 200, body = Saved), (status = 409, body = ErrorBody), (status = 422, body = ErrorBody)))]
async fn server_put(State(s): State<S>, Authed(user): Authed, client: Client, Json(body): Json<ServerWrite>) -> ApiResult<Saved> {
    let server = body.server;
    apply(&s, &user, client, &body.version, "edit server settings".into(), move |t| configedit::set_server(t, &server)).await
}

#[utoipa::path(get, path = "/api/v1/config/history", tag = "config", responses((status = 200, body = Vec<db::HistoryEntry>)))]
async fn history(State(s): State<S>, _: Authed) -> ApiResult<Vec<db::HistoryEntry>> {
    db(&s, |c| db::list_history(c)).await.map(Json)
}

#[utoipa::path(get, path = "/api/v1/config/history/{id}", tag = "config", params(("id" = i64, Path)),
    responses((status = 200, body = ConfigText, description = "The file as it was before that change"), (status = 404, body = ErrorBody)))]
async fn history_entry(State(s): State<S>, _: Authed, Path(id): Path<i64>) -> ApiResult<ConfigText> {
    db(&s, move |c| db::history_text(c, id)).await?.map(|text| Json(ConfigText { text })).ok_or_else(|| err(StatusCode::NOT_FOUND, "no such version"))
}

// ---------------------------------------------------------------- users and audit

#[utoipa::path(get, path = "/api/v1/users", tag = "users", responses((status = 200, body = Vec<db::UserEntry>)))]
async fn users(State(s): State<S>, _: Authed) -> ApiResult<Vec<db::UserEntry>> {
    db(&s, |c| db::list_users(c)).await.map(Json)
}

#[derive(Deserialize, ToSchema)]
pub struct NewUser {
    pub name: String,
    pub password: String,
}

#[utoipa::path(post, path = "/api/v1/users", tag = "users", request_body = NewUser,
    responses((status = 204, description = "Added"), (status = 422, body = ErrorBody)))]
async fn user_add(State(s): State<S>, Authed(user): Authed, client: Client, Json(body): Json<NewUser>) -> Result<StatusCode, ApiError> {
    let ip = client.ip.to_string();
    // Its errors are the request's: a bad name, a short password, a name taken.
    db(&s, move |c| {
        if let Err(e) = db::add_user(c, body.name.trim(), &body.password) {
            return Ok(Err(invalid(e)));
        }
        db::audit(c, &user.name, Some(&ip), "user added", body.name.trim())?;
        Ok(Ok(StatusCode::NO_CONTENT))
    })
    .await?
}

#[derive(Deserialize, ToSchema)]
pub struct NewPassword {
    pub password: String,
}

#[utoipa::path(put, path = "/api/v1/users/{name}/password", tag = "users", params(("name" = String, Path)), request_body = NewPassword,
    responses((status = 204, description = "Set; their sessions are ended"), (status = 404, body = ErrorBody), (status = 422, body = ErrorBody)))]
async fn user_password(State(s): State<S>, Authed(user): Authed, client: Client, Path(name): Path<String>, Json(body): Json<NewPassword>) -> Result<StatusCode, ApiError> {
    if name == user.name {
        return Err(invalid("change your own password with your current one, under Your password"));
    }
    let ip = client.ip.to_string();
    db(&s, move |c| {
        let Some((_, hash)) = db::find_user(c, &name)? else { return Ok(Err(err(StatusCode::NOT_FOUND, format!("no user {name:?}")))) };
        if hash == "!" {
            return Ok(Err(invalid(format!("{name} signs in through the identity provider and has no password here"))));
        }
        if let Err(e) = db::set_password(c, &name, &body.password) {
            return Ok(Err(invalid(e)));
        }
        db::audit(c, &user.name, Some(&ip), "password set", &name)?;
        Ok(Ok(StatusCode::NO_CONTENT))
    })
    .await?
}

#[utoipa::path(delete, path = "/api/v1/users/{name}", tag = "users", params(("name" = String, Path)),
    responses((status = 204, description = "Removed; their sessions are ended"), (status = 404, body = ErrorBody), (status = 409, body = ErrorBody)))]
async fn user_delete(State(s): State<S>, Authed(user): Authed, client: Client, Path(name): Path<String>) -> Result<StatusCode, ApiError> {
    if name == user.name {
        return Err(err(StatusCode::CONFLICT, "you cannot remove yourself; another admin can"));
    }
    let ip = client.ip.to_string();
    db(&s, move |c| {
        if db::find_user(c, &name)?.is_none() {
            return Ok(Err(err(StatusCode::NOT_FOUND, format!("no user {name:?}"))));
        }
        db::delete_user(c, &name)?;
        db::audit(c, &user.name, Some(&ip), "user removed", &name)?;
        Ok(Ok(StatusCode::NO_CONTENT))
    })
    .await?
}

#[derive(Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub struct AuditQuery {
    /// 1 to 500 (default 100).
    pub limit: Option<u32>,
    /// Only entries older than this one (the `id` of the last entry seen).
    pub before: Option<i64>,
}

#[utoipa::path(get, path = "/api/v1/audit", tag = "users", params(AuditQuery), responses((status = 200, body = Vec<db::AuditEntry>)))]
async fn audit(State(s): State<S>, _: Authed, Query(q): Query<AuditQuery>) -> ApiResult<Vec<db::AuditEntry>> {
    db(&s, move |c| db::list_audit(c, q.limit.unwrap_or(100), q.before)).await.map(Json)
}

#[derive(Deserialize, ToSchema)]
pub struct HashRequest {
    pub password: String,
}

#[derive(Serialize, ToSchema)]
pub struct Hashed {
    /// What to store under the user's name in a site's `basic_auth.users`.
    pub hash: String,
}

/// Hash a password for a site's basic authentication (as `koru hash-password` does).
#[utoipa::path(post, path = "/api/v1/config/hash-password", tag = "config", request_body = HashRequest, responses((status = 200, body = Hashed), (status = 422, body = ErrorBody)))]
async fn hash_password(_: Authed, Json(body): Json<HashRequest>) -> ApiResult<Hashed> {
    if body.password.is_empty() || body.password.len() > 1024 {
        return Err(invalid("the password must be 1 to 1024 characters"));
    }
    let hash = tokio::task::spawn_blocking(move || koru_proxy::auth::hash_password(&body.password)).await.map_err(|e| internal(e.to_string()))?.map_err(internal)?;
    Ok(Json(Hashed { hash }))
}

// ---------------------------------------------------------------- spec, interface and routing

#[derive(OpenApi)]
#[openapi(
    info(title = "koru admin API", description = "Manage a running koru: status, events and the configuration file."),
    paths(
        auth_state, login, logout, change_password, status, traffic, requests, events, event, event_stats, detectors,
        config_get, config_validate, config_put, config_reload, site_add, site_put, site_delete, entry_add, entry_put, entry_delete, server_put, hash_password, history, history_entry, users, user_add, user_password, user_delete, audit,
        crate::oidc::login, crate::oidc::callback, crate::ca::list, crate::ca::create, crate::ca::issue, crate::ca::revoke, crate::ca::delete, on_demand, bans, ban_lift
    ),
    tags(
        (name = "auth", description = "Sessions. Mutating requests need the header `X-Koru: 1`."),
        (name = "status"), (name = "events"), (name = "config"), (name = "users"),
        (name = "ca", description = "Certificate authorities for client certificates (mTLS) managed by koru.")
    )
)]
pub struct ApiDoc;

async fn openapi() -> Json<utoipa::openapi::OpenApi> {
    Json(ApiDoc::openapi())
}

mod ui {
    include!(concat!(env!("OUT_DIR"), "/ui_files.rs"));
}

const NOT_BUILT: &str = "<!doctype html><meta charset=utf-8><title>koru</title>\
<p>The web interface is not built into this koru binary. Build it with \
<code>pnpm --dir ui install &amp;&amp; pnpm --dir ui build</code> and rebuild koru. \
The API is available under <code>/api/v1/</code>; its description is at <code>/api/v1/openapi.json</code>.</p>";

fn content_type(path: &str) -> &'static str {
    match path.rsplit('.').next().unwrap_or_default() {
        "html" => "text/html; charset=utf-8",
        "js" | "mjs" => "text/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "ico" => "image/x-icon",
        "json" | "map" => "application/json",
        "woff2" => "font/woff2",
        "txt" => "text/plain; charset=utf-8",
        _ => "application/octet-stream",
    }
}

async fn static_file(uri: Uri) -> Response {
    let path = uri.path().trim_start_matches('/');
    if path.starts_with("api/") {
        return err(StatusCode::NOT_FOUND, "no such API endpoint").into_response();
    }
    if ui::FILES.is_empty() {
        return ([(header::CONTENT_TYPE, "text/html; charset=utf-8")], NOT_BUILT).into_response();
    }
    let find = |p: &str| ui::FILES.iter().find(|(name, _)| *name == p);
    let (name, bytes, hit) = match find(if path.is_empty() { "index.html" } else { path }) {
        Some((n, b)) => (*n, *b, true),
        // Routes of the single-page interface all load index.html.
        None if !path.rsplit('/').next().unwrap_or_default().contains('.') => match find("index.html") {
            Some((n, b)) => (*n, *b, false),
            None => return StatusCode::NOT_FOUND.into_response(),
        },
        None => return StatusCode::NOT_FOUND.into_response(),
    };
    // Built assets carry a content hash in their name and never change.
    let cache = if hit && name.starts_with("assets/") { "public, max-age=31536000, immutable" } else { "no-cache" };
    ([(header::CONTENT_TYPE, content_type(name)), (header::CACHE_CONTROL, cache)], Body::from(bytes)).into_response()
}

pub fn router(state: S) -> Router {
    let api = Router::new()
        .route("/auth/state", get(auth_state))
        .route("/auth/login", post(login))
        .route("/auth/logout", post(logout))
        .route("/auth/password", post(change_password))
        .route("/status", get(status))
        .route("/tls/on-demand", get(on_demand))
        .route("/traffic", get(traffic))
        .route("/bans", get(bans))
        .route("/bans/lift", post(ban_lift))
        .route("/events", get(events))
        .route("/events/stats", get(event_stats))
        .route("/events/{id}", get(event))
        .route("/requests", get(requests))
        .route("/auth/oidc/login", get(crate::oidc::login))
        .route("/auth/oidc/callback", get(crate::oidc::callback))
        .route("/detectors", get(detectors))
        .route("/config/hash-password", post(hash_password))
        .route("/config", get(config_get).put(config_put))
        .route("/config/validate", post(config_validate))
        .route("/config/reload", post(config_reload))
        .route("/config/sites", post(site_add))
        .route("/config/sites/{index}", put(site_put).delete(site_delete))
        .route("/config/server", put(server_put))
        .route("/config/{kind}", post(entry_add))
        .route("/config/{kind}/{index}", put(entry_put).delete(entry_delete))
        .route("/config/history", get(history))
        .route("/config/history/{id}", get(history_entry))
        .route("/ca", get(crate::ca::list).post(crate::ca::create))
        .route("/ca/issue", post(crate::ca::issue))
        .route("/ca/revoke", post(crate::ca::revoke))
        .route("/ca/delete", post(crate::ca::delete))
        .route("/users", get(users).post(user_add))
        .route("/users/{name}", axum::routing::delete(user_delete))
        .route("/users/{name}/password", put(user_password))
        .route("/audit", get(audit))
        .route("/openapi.json", get(openapi));
    Router::new().nest("/api/v1", api).fallback(static_file).layer(middleware::from_fn(guard)).with_state(state)
}
