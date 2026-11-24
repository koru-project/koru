//! Client certificate authorities managed by koru (see `koru-ca`), in the
//! admin interface: list, create, issue, revoke, delete.
//!
//! Only authorities koru knows about can be used here: those the
//! configuration points a `client_ca` at, and those created under the admin
//! database's `ca/` directory. The API never takes an arbitrary path.

use std::path::{Path, PathBuf};
use std::time::Duration;

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use base64::Engine;
use koru_ca::{Ca, P12Format, Record};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use utoipa::ToSchema;

use crate::api::{ApiResult, Authed, Client, ErrorBody, Reload, S, db, err, internal, invalid};

#[derive(Serialize, ToSchema)]
pub struct CertRecord {
    pub serial: String,
    pub name: String,
    pub email: Option<String>,
    pub issued: i64,
    pub not_after: i64,
    pub fingerprint: String,
    pub revoked: Option<i64>,
    /// valid, expired or revoked.
    pub status: String,
}

fn record(r: &Record, now: i64) -> CertRecord {
    CertRecord {
        serial: r.serial.clone(),
        name: r.name.clone(),
        email: r.email.clone(),
        issued: r.issued,
        not_after: r.not_after,
        fingerprint: r.fingerprint.clone(),
        revoked: r.revoked,
        status: r.status(now).to_string(),
    }
}

#[derive(Serialize, ToSchema)]
pub struct Authority {
    /// Its directory; identifies it in requests.
    pub dir: String,
    pub name: String,
    /// For `client_ca`.
    pub ca_file: String,
    /// For `client_crl`.
    pub crl_file: String,
    pub not_after: i64,
    /// Sites (and "admin") whose client_ca is this authority.
    pub used_by: Vec<String>,
    /// Of those, the ones that do not list its revocation list, where a
    /// revocation would have no effect.
    pub missing_crl: Vec<String>,
    pub certs: Vec<CertRecord>,
}

/// Where new authorities are created: next to the admin database.
fn home(s: &S) -> PathBuf {
    Path::new(&s.settings.db).parent().filter(|d| !d.as_os_str().is_empty()).unwrap_or(Path::new(".")).join("ca")
}

/// (directory, users, users without its CRL) of every authority koru knows.
fn known(s: &S) -> Vec<(PathBuf, Vec<String>, Vec<String>)> {
    let mut out: Vec<(PathBuf, Vec<String>, Vec<String>)> = Vec::new();
    let mut add = |dir: PathBuf, user: Option<String>, crls: &[String]| {
        let dir = std::fs::canonicalize(&dir).unwrap_or(dir);
        let i = match out.iter().position(|(d, _, _)| *d == dir) {
            Some(i) => i,
            None => {
                out.push((dir.clone(), vec![], vec![]));
                out.len() - 1
            }
        };
        if let Some(u) = user {
            let crl = dir.join(koru_ca::CRL);
            if !crls.iter().any(|c| std::fs::canonicalize(c).ok().as_deref() == Some(crl.as_path())) {
                out[i].2.push(u.clone());
            }
            out[i].1.push(u);
        }
    };
    let applied = s.handles.applied.load_full();
    let json = crate::configedit::to_json(&applied.text).unwrap_or(Value::Null);
    let strings = |v: Option<&Value>| -> Vec<String> { v.and_then(Value::as_array).map(|a| a.iter().filter_map(|x| x.as_str().map(str::to_string)).collect()).unwrap_or_default() };
    let mut users: Vec<(String, &Value)> = json.get("site").and_then(Value::as_array).into_iter().flatten().map(|site| (strings(site.get("hosts")).first().cloned().unwrap_or_default(), site)).collect();
    if let Some(a) = json.get("admin") {
        users.push(("admin".to_string(), a));
    }
    for (name, v) in users {
        if let Some(dir) = v.get("client_ca").and_then(Value::as_str).and_then(|ca| koru_ca::managing(Path::new(ca))) {
            add(dir, Some(name), &strings(v.get("client_crl")));
        }
    }
    if let Ok(entries) = std::fs::read_dir(home(s)) {
        for e in entries.flatten() {
            if koru_ca::is_authority(&e.path()) {
                add(e.path(), None, &[]);
            }
        }
    }
    out
}

fn now() -> i64 {
    crate::db::now_secs()
}

/// The authority a request names, if koru knows it.
fn find(s: &S, dir: &str) -> Result<(PathBuf, Vec<String>, Vec<String>), crate::api::ApiError> {
    let want = std::fs::canonicalize(dir).unwrap_or_else(|_| PathBuf::from(dir));
    known(s).into_iter().find(|(d, _, _)| *d == want).ok_or_else(|| err(StatusCode::NOT_FOUND, "koru does not manage an authority there"))
}

fn view(ca: &Ca, used_by: Vec<String>, missing_crl: Vec<String>) -> Authority {
    let t = now();
    let mut certs: Vec<CertRecord> = ca.certs().iter().map(|r| record(r, t)).collect();
    certs.sort_by_key(|c| std::cmp::Reverse(c.issued));
    Authority {
        dir: ca.dir().display().to_string(),
        name: ca.name().to_string(),
        ca_file: ca.ca_file().display().to_string(),
        crl_file: ca.crl_file().display().to_string(),
        not_after: ca.not_after(),
        used_by,
        missing_crl,
        certs,
    }
}

async fn blocking<T: Send + 'static>(f: impl FnOnce() -> Result<T, String> + Send + 'static) -> Result<T, String> {
    tokio::task::spawn_blocking(f).await.map_err(|e| e.to_string())?
}

#[utoipa::path(get, path = "/api/v1/ca", tag = "ca", responses((status = 200, body = Vec<Authority>)))]
pub async fn list(State(s): State<S>, _: Authed) -> ApiResult<Vec<Authority>> {
    let s2 = s.clone();
    blocking(move || {
        known(&s2)
            .into_iter()
            .map(|(dir, users, missing)| Ca::open(&dir).map(|ca| view(&ca, users, missing)))
            .collect::<Result<Vec<_>, _>>()
    })
    .await
    .map(Json)
    .map_err(internal)
}

#[derive(Deserialize, ToSchema)]
pub struct NewAuthority {
    pub name: String,
    /// 1 to 30 (default 10).
    pub years: Option<u32>,
}

#[utoipa::path(post, path = "/api/v1/ca", tag = "ca", request_body = NewAuthority,
    responses((status = 200, body = Authority, description = "Created next to the admin database; point a site's client_ca at its ca_file"), (status = 422, body = ErrorBody)))]
pub async fn create(State(s): State<S>, Authed(user): Authed, client: Client, Json(body): Json<NewAuthority>) -> ApiResult<Authority> {
    let slug: String = body.name.trim().to_lowercase().chars().map(|c| if c.is_ascii_alphanumeric() { c } else { '-' }).collect::<String>().split('-').filter(|p| !p.is_empty()).collect::<Vec<_>>().join("-");
    if slug.is_empty() {
        return Err(invalid("give the authority a name with some letters or digits"));
    }
    let dir = home(&s).join(&slug);
    if dir.exists() {
        return Err(invalid(format!("{} already exists", dir.display())));
    }
    let (name, years) = (body.name.clone(), body.years.unwrap_or(10));
    let made = blocking(move || Ca::init(&dir, &name, years).map(|ca| view(&ca, vec![], vec![]))).await.map_err(invalid)?;
    let (u, ip, detail) = (user.name, client.ip.to_string(), format!("{} in {}", made.name, made.dir));
    db(&s, move |c| crate::db::audit(c, &u, Some(&ip), "authority created", &detail)).await?;
    Ok(Json(made))
}

#[derive(Deserialize, ToSchema)]
pub struct IssueRequest {
    pub dir: String,
    pub name: String,
    pub email: Option<String>,
    /// Default 365.
    pub days: Option<u32>,
    /// 3DES instead of AES-256, for older macOS and Windows.
    #[serde(default)]
    pub legacy: bool,
    /// The .p12 password; generated when absent.
    pub password: Option<String>,
}

#[derive(Serialize, ToSchema)]
pub struct IssuedCert {
    pub record: CertRecord,
    /// The generated password, when none was given. Shown once.
    pub password: Option<String>,
    /// The .p12 file, base64. Not kept anywhere: download it now.
    pub p12: String,
    pub filename: String,
}

#[utoipa::path(post, path = "/api/v1/ca/issue", tag = "ca", request_body = IssueRequest,
    responses((status = 200, body = IssuedCert), (status = 404, body = ErrorBody), (status = 422, body = ErrorBody)))]
pub async fn issue(State(s): State<S>, Authed(user): Authed, client: Client, Json(body): Json<IssueRequest>) -> ApiResult<IssuedCert> {
    let (dir, _, _) = find(&s, &body.dir)?;
    let (password, generated) = match body.password.filter(|p| !p.is_empty()) {
        Some(p) => (p, false),
        None => (koru_ca::generate_password().map_err(internal)?, true),
    };
    let format = if body.legacy { P12Format::Legacy } else { P12Format::Modern };
    let (name, email, days, pw) = (body.name.clone(), body.email.clone(), body.days.unwrap_or(365), password.clone());
    let issued = blocking(move || Ca::open(&dir).and_then(|mut ca| ca.issue(&name, email.as_deref(), days, &pw, format))).await.map_err(invalid)?;
    let r = issued.record.clone();
    let (u, ip, detail) = (user.name, client.ip.to_string(), format!("{} (serial {})", r.name, r.serial));
    db(&s, move |c| crate::db::audit(c, &u, Some(&ip), "certificate issued", &detail)).await?;
    let filename = format!("{}.p12", r.name.chars().map(|c| if c.is_alphanumeric() || matches!(c, '.' | '-' | '_') { c } else { '_' }).collect::<String>());
    Ok(Json(IssuedCert { record: record(&r, now()), password: generated.then_some(password), p12: base64::engine::general_purpose::STANDARD.encode(&issued.p12), filename }))
}

#[derive(Deserialize, ToSchema)]
pub struct RevokeRequest {
    pub dir: String,
    pub serial: String,
}

#[derive(Serialize, ToSchema)]
pub struct Revoked {
    pub record: CertRecord,
    /// The reload that put the new revocation list in force for sites.
    pub reload: Option<Reload>,
}

/// Put a new revocation list in force everywhere: sites through a reload,
/// the admin listener directly.
async fn apply_crl(s: &S) -> Option<Reload> {
    if let Some(cert) = &s.admin_cert
        && let Err(e) = cert.refresh_client_auth()
    {
        log::error!("admin: client certificate settings: {e}");
    }
    let _one_at_a_time = s.edit.lock().await;
    s.handles.reload().await.map(Into::into)
}

#[utoipa::path(post, path = "/api/v1/ca/revoke", tag = "ca", request_body = RevokeRequest,
    responses((status = 200, body = Revoked), (status = 404, body = ErrorBody), (status = 422, body = ErrorBody)))]
pub async fn revoke(State(s): State<S>, Authed(user): Authed, client: Client, Json(body): Json<RevokeRequest>) -> ApiResult<Revoked> {
    let (dir, _, _) = find(&s, &body.dir)?;
    let serial = body.serial.clone();
    let r = blocking(move || Ca::open(&dir).and_then(|mut ca| ca.revoke(&serial))).await.map_err(invalid)?;
    let (u, ip, detail) = (user.name, client.ip.to_string(), format!("{} (serial {})", r.name, r.serial));
    db(&s, move |c| crate::db::audit(c, &u, Some(&ip), "certificate revoked", &detail)).await?;
    let reload = apply_crl(&s).await;
    Ok(Json(Revoked { record: record(&r, now()), reload }))
}

#[derive(Deserialize, ToSchema)]
pub struct DeleteAuthority {
    pub dir: String,
    /// Its name, typed again: deleting the private key cannot be undone.
    pub confirm: String,
}

#[utoipa::path(post, path = "/api/v1/ca/delete", tag = "ca", request_body = DeleteAuthority,
    responses((status = 204, description = "Deleted, with its private key and records"), (status = 404, body = ErrorBody), (status = 409, body = ErrorBody, description = "A site or the admin still uses it"), (status = 422, body = ErrorBody)))]
pub async fn delete(State(s): State<S>, Authed(user): Authed, client: Client, Json(body): Json<DeleteAuthority>) -> Result<StatusCode, crate::api::ApiError> {
    let (dir, used_by, _) = find(&s, &body.dir)?;
    if !used_by.is_empty() {
        return Err(err(StatusCode::CONFLICT, format!("still used by {}: remove it from their client_ca first", used_by.join(", "))));
    }
    // Only what koru made: an authority directly under its own ca/
    // directory, not a symbolic link, never a path elsewhere.
    let home = std::fs::canonicalize(home(&s)).map_err(|e| internal(e.to_string()))?;
    let real = std::fs::symlink_metadata(&dir).map(|m| m.is_dir()).unwrap_or(false);
    if dir.parent() != Some(home.as_path()) || !real || !koru_ca::is_authority(&dir) {
        return Err(invalid(format!("{} was not created here; delete it yourself if you no longer need it", dir.display())));
    }
    let d = dir.clone();
    let name = blocking(move || Ca::open(&d).map(|ca| ca.name().to_string())).await.map_err(internal)?;
    if body.confirm.trim() != name {
        return Err(invalid(format!("type the authority's name, {name:?}, to delete it")));
    }
    let d = dir.clone();
    blocking(move || std::fs::remove_dir_all(&d).map_err(|e| format!("cannot delete {}: {e}", d.display()))).await.map_err(internal)?;
    let (u, ip, detail) = (user.name, client.ip.to_string(), format!("{name} in {}", dir.display()));
    db(&s, move |c| crate::db::audit(c, &u, Some(&ip), "authority deleted", &detail)).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Revocation lists are valid for 30 days: rewrite them well before that,
/// and apply the new ones.
pub async fn keep_crls_fresh(s: S) {
    loop {
        let s2 = s.clone();
        let rewrote = blocking(move || {
            let mut any = false;
            for (dir, _, _) in known(&s2) {
                match Ca::open(&dir).and_then(|mut ca| ca.refresh_crl()) {
                    Ok(true) => {
                        log::info!("ca: revocation list of {} rewritten", dir.display());
                        any = true;
                    }
                    Ok(false) => {}
                    Err(e) => log::error!("ca: {}: {e}", dir.display()),
                }
            }
            Ok(any)
        })
        .await
        .unwrap_or(false);
        if rewrote {
            apply_crl(&s).await;
        }
        tokio::time::sleep(Duration::from_secs(6 * 3600)).await;
    }
}
