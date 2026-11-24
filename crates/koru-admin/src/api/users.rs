//! Admin users, the audit trail, and hashing passwords for sites.

use super::*;

#[utoipa::path(get, path = "/api/v1/users", tag = "users", responses((status = 200, body = Vec<db::UserEntry>)))]
pub(super) async fn users(State(s): State<S>, _: Authed) -> ApiResult<Vec<db::UserEntry>> {
    db(&s, |c| db::list_users(c)).await.map(Json)
}

#[derive(Deserialize, ToSchema)]
pub struct NewUser {
    pub name: String,
    pub password: String,
}

#[utoipa::path(post, path = "/api/v1/users", tag = "users", request_body = NewUser,
    responses((status = 204, description = "Added"), (status = 422, body = ErrorBody)))]
pub(super) async fn user_add(State(s): State<S>, Authed(user): Authed, client: Client, Json(body): Json<NewUser>) -> Result<StatusCode, ApiError> {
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
pub(super) async fn user_password(State(s): State<S>, Authed(user): Authed, client: Client, Path(name): Path<String>, Json(body): Json<NewPassword>) -> Result<StatusCode, ApiError> {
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
pub(super) async fn user_delete(State(s): State<S>, Authed(user): Authed, client: Client, Path(name): Path<String>) -> Result<StatusCode, ApiError> {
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
pub(super) async fn audit(State(s): State<S>, _: Authed, Query(q): Query<AuditQuery>) -> ApiResult<Vec<db::AuditEntry>> {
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
pub(super) async fn hash_password(_: Authed, Json(body): Json<HashRequest>) -> ApiResult<Hashed> {
    if body.password.is_empty() || body.password.len() > 1024 {
        return Err(invalid("the password must be 1 to 1024 characters"));
    }
    let hash = tokio::task::spawn_blocking(move || koru_proxy::access::auth::hash_password(&body.password)).await.map_err(|e| internal(e.to_string()))?.map_err(internal)?;
    Ok(Json(Hashed { hash }))
}
