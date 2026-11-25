//! What koru is doing: sites, certificates, traffic and the request log.

use super::*;

#[derive(Serialize, ToSchema)]
pub struct UpstreamHealth {
    pub upstream: String,
    /// up, resting (a connection just failed) or down (failed its health check).
    pub state: String,
    /// Its share of requests; 1 unless set.
    pub weight: u32,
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
    /// The IP feeds, and how each is doing.
    pub ip_feeds: Vec<IpFeed>,
}

#[derive(Serialize, ToSchema)]
pub struct IpFeed {
    pub name: String,
    /// Its URL or file.
    pub source: String,
    /// Address ranges in force.
    pub entries: usize,
    /// Lines of the last list that were not addresses, or too broad.
    pub skipped: usize,
    /// When the list in force was read (seconds since 1970).
    pub updated: Option<u64>,
    /// Why the last attempt failed; the list before it stays in force.
    pub error: Option<String>,
}

pub(super) fn strings(v: Option<&Value>) -> Vec<String> {
    v.and_then(Value::as_array).map(|a| a.iter().filter_map(|x| x.as_str().map(str::to_string)).collect()).unwrap_or_default()
}

/// `upstreams` as addresses: a weighted one (`{ url, weight }`) by its url.
fn upstream_urls(v: Option<&Value>) -> Vec<String> {
    v.and_then(Value::as_array).map(|a| a.iter().filter_map(|x| x.as_str().or_else(|| x.get("url")?.as_str()).map(str::to_string)).collect()).unwrap_or_default()
}

pub(super) fn epoch(t: std::time::SystemTime) -> u64 {
    t.duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_secs()
}

#[utoipa::path(get, path = "/api/v1/status", tag = "status", responses((status = 200, body = Status)))]
pub(super) async fn status(State(s): State<S>, _: Authed) -> ApiResult<Status> {
    let applied = s.handles.applied.load_full();
    let json = configedit::to_json(&applied.text).unwrap_or(Value::Null);
    let counts: HashMap<String, koru_proxy::observe::telemetry::Counts> = s.handles.telemetry.sites().into_iter().collect();
    let runtime = s.handles.runtime.load();
    let health = |name: &str| -> Vec<UpstreamHealth> {
        let Some(site) = runtime.sites.iter().find(|site| site.name == name) else { return Vec::new() };
        site.pool_ids().into_iter().filter_map(|id| site.pool(id)).flat_map(|p| p.status()).map(|m| UpstreamHealth { upstream: m.upstream, state: m.state.to_string(), weight: m.weight }).collect()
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
                        upstreams: upstream_urls(site.get("upstreams")),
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
            let v = koru_proxy::certs::acme::validity(&t.cert);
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
        ip_feeds: {
            let mut feeds: Vec<IpFeed> = runtime
                .feeds
                .values()
                .map(|f| f.feed.status())
                .map(|s| IpFeed { name: s.name, source: s.source, entries: s.entries, skipped: s.skipped, updated: s.updated, error: s.error })
                .collect();
            feeds.sort_by(|a, b| a.name.cmp(&b.name));
            feeds
        },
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
pub(super) async fn traffic(State(s): State<S>, _: Authed, Query(q): Query<TrafficQuery>) -> ApiResult<Traffic> {
    let n = q.minutes.unwrap_or(60).clamp(1, koru_proxy::observe::telemetry::MINUTES);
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
pub(super) async fn requests(State(s): State<S>, _: Authed, Query(q): Query<RequestQuery>) -> ApiResult<Requests> {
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
