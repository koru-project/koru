//! The HTTP API under `/api/v1/` and the embedded web interface.

mod auth;
mod config;
mod events;
mod status;
mod users;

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

pub use self::status::Reload;
use self::{auth::*, config::*, events::*, status::*, users::*};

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

// ---------------------------------------------------------------- spec, interface and routing

#[derive(OpenApi)]
#[openapi(
    info(title = "koru admin API", description = "Manage a running koru: status, events and the configuration file."),
    paths(
        auth_state, login, logout, change_password, status, traffic, requests, events, event, event_stats, detectors,
        config_get, config_validate, config_put, config_reload, site_add, site_put, site_delete, entry_add, entry_put, entry_delete, server_put, hash_password, history, history_entry, users, user_add, user_password, user_delete, audit,
        crate::oidc::login, crate::oidc::callback, crate::ca::list, crate::ca::create, crate::ca::issue, crate::ca::revoke, crate::ca::delete, on_demand, bans, ban_lift, cache_purge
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
    ([(header::CONTENT_TYPE, koru_proxy::web::files::content_type(std::path::Path::new(name))), (header::CACHE_CONTROL, cache)], Body::from(bytes)).into_response()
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
        .route("/cache/purge", post(cache_purge))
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
