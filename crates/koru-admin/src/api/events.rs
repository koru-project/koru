//! Events and what follows from them: statistics, on-demand certificates, bans.

use super::*;

#[utoipa::path(get, path = "/api/v1/events", tag = "events", params(db::EventQuery), responses((status = 200, body = db::EventPage)))]
pub(super) async fn events(State(s): State<S>, _: Authed, Query(q): Query<db::EventQuery>) -> ApiResult<db::EventPage> {
    db(&s, move |c| db::query_events(c, &q)).await.map(Json)
}

#[utoipa::path(get, path = "/api/v1/events/{id}", tag = "events", params(("id" = String, Path)), responses((status = 200, body = db::Event), (status = 404, body = ErrorBody)))]
pub(super) async fn event(State(s): State<S>, _: Authed, Path(id): Path<String>) -> ApiResult<db::Event> {
    db(&s, move |c| db::get_event(c, &id)).await?.map(Json).ok_or_else(|| err(StatusCode::NOT_FOUND, "no such event"))
}

/// On-demand TLS, when configured: the certificates and the headroom left
/// under the issuance limits.
#[utoipa::path(get, path = "/api/v1/tls/on-demand", tag = "tls", responses((status = 200, body = Object, description = "null when on-demand TLS is not configured")))]
pub(super) async fn on_demand(State(s): State<S>, _: Authed) -> Json<Option<koru_proxy::certs::ondemand::Snapshot>> {
    Json(s.handles.on_demand.as_ref().map(|od| od.snapshot()))
}

/// The clients banned now (`[site.ban]`), longest first.
#[utoipa::path(get, path = "/api/v1/bans", tag = "status", responses((status = 200, body = Object, description = "a list of {site, client, seconds_left}")))]
pub(super) async fn bans(_: Authed) -> Json<Vec<koru_proxy::access::ban::Ban>> {
    Json(koru_proxy::access::ban::state().list())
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
pub(super) async fn ban_lift(State(s): State<S>, Authed(user): Authed, client: Client, Json(body): Json<BanLift>) -> ApiResult<BanLifted> {
    let address = body.client.trim().trim_end_matches("/64");
    let banned: std::net::IpAddr = address.parse().map_err(|_| err(StatusCode::UNPROCESSABLE_ENTITY, "client is not an IP address"))?;
    let lifted = koru_proxy::access::ban::state().lift(&body.site, banned);
    if lifted {
        let (name, ip, detail) = (user.name, client.ip.to_string(), format!("{} on {}", body.client.trim(), body.site));
        db(&s, move |c| db::audit(c, &name, Some(&ip), "lift ban", &detail)).await?;
    }
    Ok(Json(BanLifted { lifted }))
}

#[derive(Deserialize, ToSchema)]
pub struct CachePurge {
    /// The site's name: its first host.
    pub site: String,
}

/// Forget everything the response cache holds for a site.
#[utoipa::path(post, path = "/api/v1/cache/purge", tag = "status", request_body = CachePurge, responses((status = 200, body = Object, description = "{purged: true}")))]
pub(super) async fn cache_purge(State(s): State<S>, Authed(user): Authed, client: Client, Json(body): Json<CachePurge>) -> ApiResult<serde_json::Value> {
    let site = body.site.trim().to_string();
    if !s.handles.runtime.load().sites.iter().any(|x| x.name == site) {
        return Err(err(StatusCode::UNPROCESSABLE_ENTITY, "no such site"));
    }
    koru_proxy::web::proxy::cache::purge(&site);
    let (name, ip) = (user.name, client.ip.to_string());
    db(&s, move |c| db::audit(c, &name, Some(&ip), "purge cache", &site)).await?;
    Ok(Json(serde_json::json!({ "purged": true })))
}

#[derive(Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub struct StatsQuery {
    /// Hours back, 1 to 720 (default 24).
    pub hours: Option<i64>,
}

#[utoipa::path(get, path = "/api/v1/events/stats", tag = "events", params(StatsQuery), responses((status = 200, body = db::EventStats)))]
pub(super) async fn event_stats(State(s): State<S>, _: Authed, Query(q): Query<StatsQuery>) -> ApiResult<db::EventStats> {
    let hours = q.hours.unwrap_or(24).clamp(1, 720);
    db(&s, move |c| db::event_stats(c, hours)).await.map(Json)
}

#[utoipa::path(get, path = "/api/v1/detectors", tag = "events", responses((status = 200, body = Vec<String>)))]
pub(super) async fn detectors(State(s): State<S>, _: Authed) -> Json<Vec<&'static str>> {
    Json(s.detectors.clone())
}
