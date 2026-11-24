//! Signing in and out, and changing one's password.

use super::*;

#[derive(Serialize, ToSchema)]
pub struct AuthState {
    /// No user exists yet: create one with `koru admin user add`.
    pub setup_needed: bool,
    pub user: Option<User>,
    /// What the identity provider is called, when signing in through one is possible.
    pub oidc: Option<String>,
}

#[utoipa::path(get, path = "/api/v1/auth/state", tag = "auth", responses((status = 200, body = AuthState)))]
pub(super) async fn auth_state(State(s): State<S>, headers: HeaderMap) -> ApiResult<AuthState> {
    let token = cookie(&headers, COOKIE);
    let (count, user) = db(&s, move |c| Ok((db::user_count(c)?, token.map(|t| db::session_user(c, &t)).transpose()?.flatten()))).await?;
    Ok(Json(AuthState { setup_needed: count == 0, user, oidc: s.oidc.as_ref().map(|o| o.settings.name.clone()) }))
}

#[derive(Deserialize, ToSchema)]
pub struct Login {
    pub username: String,
    pub password: String,
}

pub(super) fn throttled(s: &S, ip: IpAddr) -> bool {
    let t = s.throttle.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    t.get(&ip).is_some_and(|(n, since)| *n >= LOGIN_FAILURES && db::now_secs() - since < LOGIN_WINDOW)
}

pub(super) fn failed(s: &S, ip: IpAddr) {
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
pub(super) async fn login(State(s): State<S>, client: Client, Json(body): Json<Login>) -> Result<Response, ApiError> {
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
pub(super) async fn logout(State(s): State<S>, client: Client, headers: HeaderMap) -> Result<Response, ApiError> {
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
pub(super) async fn change_password(State(s): State<S>, Authed(user): Authed, client: Client, Json(body): Json<PasswordChange>) -> Result<Response, ApiError> {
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
