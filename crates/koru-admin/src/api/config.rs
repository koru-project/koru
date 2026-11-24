//! Reading and changing the configuration file: whole, a site, an entry, the server's settings; history.

use super::*;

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

pub(super) fn config_path(s: &S) -> Result<std::path::PathBuf, ApiError> {
    s.handles.config_path.clone().ok_or_else(|| err(StatusCode::CONFLICT, "koru was started without a configuration file"))
}

#[utoipa::path(get, path = "/api/v1/config", tag = "config", responses((status = 200, body = ConfigView)))]
pub(super) async fn config_get(State(s): State<S>, _: Authed) -> ApiResult<ConfigView> {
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
pub(super) async fn config_validate(_: Authed, Json(body): Json<ConfigText>) -> ApiResult<Validated> {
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
pub(super) async fn apply(s: &S, user: &User, client: Client, expected: &str, note: String, edit: impl FnOnce(&str) -> Result<String, String> + Send + 'static) -> ApiResult<Saved> {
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

pub(super) fn note(n: Option<String>, default: &str) -> String {
    n.map(|n| n.trim().chars().take(200).collect::<String>()).filter(|n| !n.is_empty()).unwrap_or_else(|| default.to_string())
}

#[utoipa::path(put, path = "/api/v1/config", tag = "config", request_body = ConfigWrite,
    responses((status = 200, body = Saved), (status = 409, body = ErrorBody, description = "The file changed meanwhile"), (status = 422, body = ErrorBody)))]
pub(super) async fn config_put(State(s): State<S>, Authed(user): Authed, client: Client, Json(body): Json<ConfigWrite>) -> ApiResult<Saved> {
    if body.text.len() > 1 << 20 {
        return Err(invalid("the configuration is larger than 1 MiB"));
    }
    let text = body.text;
    apply(&s, &user, client, &body.version, note(body.note, "edit the file"), move |_| Ok(text)).await
}

#[utoipa::path(post, path = "/api/v1/config/reload", tag = "config", responses((status = 200, body = Reload)))]
pub(super) async fn config_reload(State(s): State<S>, Authed(user): Authed, client: Client) -> ApiResult<Reload> {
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

pub(super) fn site_label(v: &Value) -> String {
    v.get("hosts").and_then(|h| h.get(0)).and_then(Value::as_str).unwrap_or("site").to_string()
}

#[utoipa::path(post, path = "/api/v1/config/sites", tag = "config", request_body = SiteWrite, responses((status = 200, body = Saved), (status = 409, body = ErrorBody), (status = 422, body = ErrorBody)))]
pub(super) async fn site_add(State(s): State<S>, Authed(user): Authed, client: Client, Json(body): Json<SiteWrite>) -> ApiResult<Saved> {
    let n = note(body.note, &format!("add site {}", site_label(&body.site)));
    let site = body.site;
    apply(&s, &user, client, &body.version, n, move |t| configedit::add_site(t, &site)).await
}

#[utoipa::path(put, path = "/api/v1/config/sites/{index}", tag = "config", request_body = SiteWrite, params(("index" = usize, Path, description = "Position of the site in the file, from 0")),
    responses((status = 200, body = Saved), (status = 409, body = ErrorBody), (status = 422, body = ErrorBody)))]
pub(super) async fn site_put(State(s): State<S>, Authed(user): Authed, client: Client, Path(index): Path<usize>, Json(body): Json<SiteWrite>) -> ApiResult<Saved> {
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
pub(super) async fn site_delete(State(s): State<S>, Authed(user): Authed, client: Client, Path(index): Path<usize>, Query(q): Query<VersionQuery>) -> ApiResult<Saved> {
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
pub(super) fn entry_list(kind: &str) -> Result<configedit::List, ApiError> {
    match kind {
        "streams" => Ok(configedit::List::Stream),
        "tcp" => Ok(configedit::List::Tcp),
        "udp" => Ok(configedit::List::Udp),
        _ => Err(err(StatusCode::NOT_FOUND, "no such list: streams, tcp or udp")),
    }
}

pub(super) fn entry_label(list: configedit::List, v: &Value) -> String {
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
pub(super) async fn entry_add(State(s): State<S>, Authed(user): Authed, client: Client, Path(kind): Path<String>, Json(body): Json<EntryWrite>) -> ApiResult<Saved> {
    let list = entry_list(&kind)?;
    let n = note(body.note, &format!("add {}", entry_label(list, &body.entry)));
    let entry = body.entry;
    apply(&s, &user, client, &body.version, n, move |t| configedit::add_entry(t, list, &entry)).await
}

#[utoipa::path(put, path = "/api/v1/config/{kind}/{index}", tag = "config", request_body = EntryWrite, params(("kind" = String, Path, description = "streams, tcp or udp"), ("index" = usize, Path, description = "Position in the file, from 0")),
    responses((status = 200, body = Saved), (status = 409, body = ErrorBody), (status = 422, body = ErrorBody)))]
pub(super) async fn entry_put(State(s): State<S>, Authed(user): Authed, client: Client, Path((kind, index)): Path<(String, usize)>, Json(body): Json<EntryWrite>) -> ApiResult<Saved> {
    let list = entry_list(&kind)?;
    let n = note(body.note, &format!("edit {}", entry_label(list, &body.entry)));
    let entry = body.entry;
    apply(&s, &user, client, &body.version, n, move |t| configedit::replace_entry(t, list, index, &entry)).await
}

#[utoipa::path(delete, path = "/api/v1/config/{kind}/{index}", tag = "config", params(("kind" = String, Path, description = "streams, tcp or udp"), ("index" = usize, Path), VersionQuery),
    responses((status = 200, body = Saved), (status = 409, body = ErrorBody), (status = 422, body = ErrorBody)))]
pub(super) async fn entry_delete(State(s): State<S>, Authed(user): Authed, client: Client, Path((kind, index)): Path<(String, usize)>, Query(q): Query<VersionQuery>) -> ApiResult<Saved> {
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
pub(super) async fn server_put(State(s): State<S>, Authed(user): Authed, client: Client, Json(body): Json<ServerWrite>) -> ApiResult<Saved> {
    let server = body.server;
    apply(&s, &user, client, &body.version, "edit server settings".into(), move |t| configedit::set_server(t, &server)).await
}

#[utoipa::path(get, path = "/api/v1/config/history", tag = "config", responses((status = 200, body = Vec<db::HistoryEntry>)))]
pub(super) async fn history(State(s): State<S>, _: Authed) -> ApiResult<Vec<db::HistoryEntry>> {
    db(&s, |c| db::list_history(c)).await.map(Json)
}

#[utoipa::path(get, path = "/api/v1/config/history/{id}", tag = "config", params(("id" = i64, Path)),
    responses((status = 200, body = ConfigText, description = "The file as it was before that change"), (status = 404, body = ErrorBody)))]
pub(super) async fn history_entry(State(s): State<S>, _: Authed, Path(id): Path<i64>) -> ApiResult<ConfigText> {
    db(&s, move |c| db::history_text(c, id)).await?.map(|text| Json(ConfigText { text })).ok_or_else(|| err(StatusCode::NOT_FOUND, "no such version"))
}
