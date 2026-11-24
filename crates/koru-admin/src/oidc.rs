//! Signing in through an OpenID Connect identity provider: the
//! authorization-code flow with PKCE. The provider says who someone is;
//! `allowed_users` and `allowed_groups` say whether that someone may
//! administer koru. Local passwords keep working beside it, so the
//! interface stays reachable when the provider is not.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::extract::{Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use base64::Engine as _;
use jsonwebtoken::jwk::JwkSet;
use jsonwebtoken::{Algorithm, DecodingKey, Validation};
use koru_proxy::upstreams::client::Client as Http;
use koru_proxy::config::OidcSettings;
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::api::{Client, S};

const TIMEOUT: Duration = Duration::from_secs(10);
/// How long someone has to sign in at the provider.
const PENDING_FOR: Duration = Duration::from_secs(600);
const PENDING_MAX: usize = 1000;
/// The provider's endpoints and keys are fetched again after this long.
const REFRESH: Duration = Duration::from_secs(3600);
/// A token signed with a key we do not know makes us fetch the keys
/// again, but not more often than this.
const KEYS_AT_MOST_EVERY: Duration = Duration::from_secs(60);
/// The cookie that ties a sign-in to the browser that started it.
pub const STATE_COOKIE: &str = "koru_oidc";
const ALGORITHMS: &[Algorithm] = &[Algorithm::RS256, Algorithm::RS384, Algorithm::RS512, Algorithm::PS256, Algorithm::PS384, Algorithm::PS512, Algorithm::ES256, Algorithm::ES384, Algorithm::EdDSA];

#[derive(Debug, Clone, Deserialize)]
struct Provider {
    issuer: String,
    authorization_endpoint: String,
    token_endpoint: String,
    jwks_uri: String,
    userinfo_endpoint: Option<String>,
    #[serde(default)]
    token_endpoint_auth_methods_supported: Vec<String>,
}

struct Pending {
    nonce: String,
    verifier: String,
    started: Instant,
}

/// Who the provider says signed in.
#[derive(Debug, PartialEq, Eq)]
pub struct Identity {
    pub user: String,
    pub groups: Vec<String>,
}

/// Why a sign-in did not happen.
#[derive(Debug)]
pub enum Refusal {
    /// The provider vouched for someone who is not on the lists.
    NotAllowed(String),
    /// Something else: an expired attempt, a bad token, the provider down.
    Failed(String),
}

fn failed(msg: impl Into<String>) -> Refusal {
    Refusal::Failed(msg.into())
}

pub struct Oidc {
    pub settings: OidcSettings,
    http: Arc<Http>,
    provider: tokio::sync::Mutex<Option<(Provider, Instant)>>,
    keys: tokio::sync::Mutex<Option<(JwkSet, Instant)>>,
    pending: Mutex<HashMap<String, Pending>>,
}

fn random(bytes: usize) -> Result<Vec<u8>, String> {
    let mut buf = vec![0u8; bytes];
    getrandom::fill(&mut buf).map_err(|e| format!("no randomness: {e}"))?;
    Ok(buf)
}

fn b64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

/// Percent-encode a value for a query string or a form body.
fn encode(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for b in value.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn form(pairs: &[(&str, &str)]) -> String {
    pairs.iter().map(|(k, v)| format!("{k}={}", encode(v))).collect::<Vec<_>>().join("&")
}

/// The values of a claim that names groups: a list, or one name.
fn strings(claim: Option<&Value>) -> Vec<String> {
    match claim {
        Some(Value::Array(a)) => a.iter().filter_map(|v| v.as_str().map(str::to_string)).collect(),
        Some(Value::String(s)) => vec![s.clone()],
        _ => Vec::new(),
    }
}

impl Oidc {
    pub fn new(settings: OidcSettings, http: Arc<Http>) -> Self {
        Self { settings, http, provider: tokio::sync::Mutex::default(), keys: tokio::sync::Mutex::default(), pending: Mutex::default() }
    }

    async fn get_json(&self, url: &str, bearer: Option<&str>) -> Result<Value, String> {
        let mut headers = vec![("Accept", "application/json".to_string())];
        if let Some(token) = bearer {
            headers.push(("Authorization", format!("Bearer {token}")));
        }
        let answer = self.http.send("GET", url, &headers, None, TIMEOUT).await.map_err(|e| format!("{url}: {e}"))?;
        if answer.status != 200 {
            return Err(format!("{url}: status {}", answer.status));
        }
        answer.json().map_err(|e| format!("{url}: {e}"))
    }

    /// The provider's endpoints, from its discovery document.
    async fn provider(&self) -> Result<Provider, String> {
        let mut cached = self.provider.lock().await;
        if let Some((p, at)) = cached.as_ref()
            && at.elapsed() < REFRESH
        {
            return Ok(p.clone());
        }
        let doc = self.get_json(&format!("{}/.well-known/openid-configuration", self.settings.issuer), None).await?;
        let p: Provider = serde_json::from_value(doc).map_err(|e| format!("the provider's configuration is incomplete: {e}"))?;
        // The document must be about the issuer we asked for, and must not
        // send secrets or people anywhere in plain text.
        if p.issuer.trim_end_matches('/') != self.settings.issuer {
            return Err(format!("the provider calls itself {}, not {}", p.issuer, self.settings.issuer));
        }
        let plain_ok = self.settings.issuer.starts_with("http://");
        for url in [&p.authorization_endpoint, &p.token_endpoint, &p.jwks_uri].into_iter().chain(&p.userinfo_endpoint) {
            if !url.starts_with("https://") && !(plain_ok && url.starts_with("http://")) {
                return Err(format!("the provider's endpoint {url} is not https"));
            }
        }
        *cached = Some((p.clone(), Instant::now()));
        Ok(p)
    }

    /// The provider's signing keys; fetched again when `kid` is not among them.
    async fn keys(&self, provider: &Provider, kid: Option<&str>) -> Result<JwkSet, String> {
        let mut cached = self.keys.lock().await;
        if let Some((set, at)) = cached.as_ref() {
            let known = kid.is_none_or(|k| set.find(k).is_some());
            if (known && at.elapsed() < REFRESH) || at.elapsed() < KEYS_AT_MOST_EVERY {
                return Ok(set.clone());
            }
        }
        let set: JwkSet = serde_json::from_value(self.get_json(&provider.jwks_uri, None).await?).map_err(|e| format!("the provider's keys: {e}"))?;
        *cached = Some((set.clone(), Instant::now()));
        Ok(set)
    }

    /// Begin a sign-in: where to send the browser, and the state that
    /// must come back with it.
    pub async fn start(&self) -> Result<(String, String), String> {
        let provider = self.provider().await?;
        let state = crate::db::hex(&random(32)?);
        let nonce = b64(&random(24)?);
        let verifier = b64(&random(32)?);
        let challenge = b64(&Sha256::digest(verifier.as_bytes()));
        let query = form(&[
            ("response_type", "code"),
            ("client_id", &self.settings.client_id),
            ("redirect_uri", &self.settings.redirect_url),
            ("scope", &self.settings.scopes.join(" ")),
            ("state", &state),
            ("nonce", &nonce),
            ("code_challenge", &challenge),
            ("code_challenge_method", "S256"),
        ]);
        let mut pending = self.pending.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        pending.retain(|_, p| p.started.elapsed() < PENDING_FOR);
        if pending.len() >= PENDING_MAX {
            return Err("too many sign-ins are in progress".into());
        }
        pending.insert(state.clone(), Pending { nonce, verifier, started: Instant::now() });
        let join = if provider.authorization_endpoint.contains('?') { '&' } else { '?' };
        Ok((format!("{}{join}{query}", provider.authorization_endpoint), state))
    }

    /// Check an ID token: signed by the provider, for us, not expired, and
    /// answering this sign-in.
    async fn verify(&self, provider: &Provider, id_token: &str, nonce: &str) -> Result<Value, String> {
        let header = jsonwebtoken::decode_header(id_token).map_err(|e| format!("the ID token is not a token: {e}"))?;
        if !ALGORITHMS.contains(&header.alg) {
            return Err(format!("the ID token is signed with {:?}, which is not accepted", header.alg));
        }
        let keys = self.keys(provider, header.kid.as_deref()).await?;
        let candidates: Vec<_> = match &header.kid {
            Some(kid) => keys.find(kid).into_iter().collect(),
            None => keys.keys.iter().collect(),
        };
        if candidates.is_empty() {
            return Err("the ID token is signed with a key the provider does not publish".into());
        }
        let mut validation = Validation::new(header.alg);
        validation.set_audience(&[&self.settings.client_id]);
        validation.set_issuer(&[self.settings.issuer.clone(), format!("{}/", self.settings.issuer)]);
        validation.set_required_spec_claims(&["exp", "iss", "aud"]);
        validation.leeway = 60;
        let mut last = String::from("no usable key");
        for jwk in candidates {
            let key = match DecodingKey::from_jwk(jwk) {
                Ok(k) => k,
                Err(e) => {
                    last = e.to_string();
                    continue;
                }
            };
            match jsonwebtoken::decode::<Value>(id_token, &key, &validation) {
                Ok(data) => {
                    if data.claims.get("nonce").and_then(Value::as_str) != Some(nonce) {
                        return Err("the ID token answers another sign-in (nonce mismatch)".into());
                    }
                    return Ok(data.claims);
                }
                Err(e) => last = e.to_string(),
            }
        }
        Err(format!("the ID token was not accepted: {last}"))
    }

    /// Finish a sign-in with the code the provider sent back.
    pub async fn finish(&self, code: &str, state: &str) -> Result<Identity, Refusal> {
        let pending = self.pending.lock().unwrap_or_else(std::sync::PoisonError::into_inner).remove(state);
        let pending = pending.filter(|p| p.started.elapsed() < PENDING_FOR).ok_or_else(|| failed("the sign-in attempt is unknown or has expired"))?;
        let provider = self.provider().await.map_err(failed)?;

        let secret = match &self.settings.client_secret_file {
            Some(file) => Some(std::fs::read_to_string(file).map_err(|e| failed(format!("cannot read {file}: {e}")))?.trim().to_string()),
            None => None,
        };
        let mut fields = vec![("grant_type", "authorization_code"), ("code", code), ("redirect_uri", self.settings.redirect_url.as_str()), ("client_id", self.settings.client_id.as_str()), ("code_verifier", pending.verifier.as_str())];
        let mut headers = vec![("Content-Type", "application/x-www-form-urlencoded".to_string()), ("Accept", "application/json".to_string())];
        if let Some(secret) = &secret {
            let methods = &provider.token_endpoint_auth_methods_supported;
            if methods.iter().any(|m| m == "client_secret_post") && !methods.iter().any(|m| m == "client_secret_basic") {
                fields.push(("client_secret", secret.as_str()));
            } else {
                let pair = format!("{}:{}", encode(&self.settings.client_id), encode(secret));
                headers.push(("Authorization", format!("Basic {}", base64::engine::general_purpose::STANDARD.encode(pair))));
            }
        }
        let answer = self.http.send("POST", &provider.token_endpoint, &headers, Some(bytes::Bytes::from(form(&fields))), TIMEOUT).await.map_err(|e| failed(format!("token endpoint: {e}")))?;
        let tokens = answer.json().map_err(|e| failed(format!("token endpoint: {e}")))?;
        if answer.status != 200 {
            let why = tokens.get("error_description").or(tokens.get("error")).and_then(Value::as_str).unwrap_or("no reason given");
            return Err(failed(format!("the provider refused the code (status {}): {why}", answer.status)));
        }
        let id_token = tokens.get("id_token").and_then(Value::as_str).ok_or_else(|| failed("the provider sent no ID token"))?;
        let mut claims = self.verify(&provider, id_token, &pending.nonce).await.map_err(failed)?;

        // Some providers keep names and groups out of the ID token.
        let missing = |c: &Value| c.get(&self.settings.user_claim).is_none() || (!self.settings.allowed_groups.is_empty() && c.get(&self.settings.groups_claim).is_none());
        if missing(&claims)
            && let (Some(url), Some(access)) = (&provider.userinfo_endpoint, tokens.get("access_token").and_then(Value::as_str))
        {
            let info = self.get_json(url, Some(access)).await.map_err(failed)?;
            if info.get("sub") != claims.get("sub") {
                return Err(failed("the provider's user information is about someone else"));
            }
            if let (Some(into), Some(from)) = (claims.as_object_mut(), info.as_object()) {
                for (k, v) in from {
                    into.entry(k.clone()).or_insert(v.clone());
                }
            }
        }
        let user = claims.get(&self.settings.user_claim).and_then(Value::as_str).map(str::trim).filter(|u| !u.is_empty()).ok_or_else(|| failed(format!("the provider sent no {:?} claim", self.settings.user_claim)))?.to_string();
        if user.len() > 128 || user.chars().any(char::is_control) {
            return Err(failed("the provider sent an unusable user name"));
        }
        let groups = strings(claims.get(&self.settings.groups_claim));
        let allowed = self.settings.allowed_users.contains(&user) || groups.iter().any(|g| self.settings.allowed_groups.contains(g));
        if !allowed {
            return Err(Refusal::NotAllowed(user));
        }
        Ok(Identity { user, groups })
    }
}

fn redirect(to: &str) -> Response {
    let mut resp = StatusCode::FOUND.into_response();
    if let Ok(v) = HeaderValue::from_str(to) {
        resp.headers_mut().insert(header::LOCATION, v);
    }
    resp
}

fn state_cookie(value: &str, max_age: u64, secure: bool) -> HeaderValue {
    // Lax, not Strict: the browser must send it when the provider
    // redirects back here.
    let secure = if secure { "; Secure" } else { "" };
    HeaderValue::from_str(&format!("{STATE_COOKIE}={value}; Path=/api/v1/auth/oidc; HttpOnly; SameSite=Lax; Max-Age={max_age}{secure}")).unwrap_or(HeaderValue::from_static(""))
}

/// Send the browser to the provider.
#[utoipa::path(get, path = "/api/v1/auth/oidc/login", tag = "auth", responses((status = 302, description = "To the identity provider"), (status = 404, description = "OIDC is not configured")))]
pub async fn login(State(s): State<S>, client: Client) -> Response {
    let Some(oidc) = &s.oidc else { return StatusCode::NOT_FOUND.into_response() };
    match oidc.start().await {
        Ok((url, state)) => {
            let mut resp = redirect(&url);
            resp.headers_mut().insert(header::SET_COOKIE, state_cookie(&state, PENDING_FOR.as_secs(), client.https));
            resp
        }
        Err(e) => {
            log::error!("admin: OIDC sign-in cannot start: {e}");
            redirect("/?oidc_error=unavailable")
        }
    }
}

#[derive(Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub struct Callback {
    pub code: Option<String>,
    pub state: Option<String>,
    pub error: Option<String>,
}

/// Where the provider sends the browser back to.
#[utoipa::path(get, path = "/api/v1/auth/oidc/callback", tag = "auth", params(Callback), responses((status = 302, description = "To the interface, signed in or with `oidc_error`")))]
pub async fn callback(State(s): State<S>, client: Client, headers: HeaderMap, Query(q): Query<Callback>) -> Response {
    let Some(oidc) = s.oidc.clone() else { return StatusCode::NOT_FOUND.into_response() };
    let ip = client.ip.to_string();
    let outcome = async {
        if let Some(e) = &q.error {
            return Err(failed(format!("the provider reported {:?}", e.chars().take(100).collect::<String>())));
        }
        let (Some(code), Some(state)) = (&q.code, &q.state) else { return Err(failed("the provider sent no code")) };
        // The attempt must have been started by this browser: otherwise
        // someone could sign a victim in to an account of their choosing.
        if crate::api::cookie(&headers, STATE_COOKIE).as_deref() != Some(state.as_str()) {
            return Err(failed("the sign-in was not started in this browser"));
        }
        oidc.finish(code, state).await
    }
    .await;
    let mut resp = match outcome {
        Ok(identity) => {
            let detail = format!("OIDC ({}){}", oidc.settings.issuer, if identity.groups.is_empty() { String::new() } else { format!(", groups: {}", identity.groups.join(", ")) });
            let created = crate::api::db(&s, move |c| {
                let user = crate::db::oidc_user(c, &identity.user)?;
                let token = crate::db::create_session(c, user.id)?;
                crate::db::audit(c, &user.name, Some(&ip), "login", &detail)?;
                Ok(token)
            })
            .await;
            match created {
                Ok(token) => {
                    let mut resp = redirect("/");
                    resp.headers_mut().append(header::SET_COOKIE, crate::api::session_cookie(&token, crate::db::SESSION_MAX, client.https));
                    resp
                }
                Err(_) => redirect("/?oidc_error=failed"),
            }
        }
        Err(Refusal::NotAllowed(user)) => {
            log::warn!("admin: OIDC sign-in refused: {user:?} is not in allowed_users or a group in allowed_groups");
            let _ = crate::api::db(&s, move |c| crate::db::audit(c, &user, Some(&ip), "login failed", "OIDC: not on the allowed lists")).await;
            redirect("/?oidc_error=denied")
        }
        Err(Refusal::Failed(why)) => {
            log::warn!("admin: OIDC sign-in failed: {why}");
            redirect("/?oidc_error=failed")
        }
    };
    resp.headers_mut().append(header::SET_COOKIE, state_cookie("", 0, client.https));
    resp
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encoding() {
        assert_eq!(encode("https://waf.example/cb?x=1&y=a b"), "https%3A%2F%2Fwaf.example%2Fcb%3Fx%3D1%26y%3Da%20b");
        assert_eq!(form(&[("scope", "openid profile"), ("state", "ab-1_2.~")]), "scope=openid%20profile&state=ab-1_2.~");
    }

    #[test]
    fn group_claims() {
        assert_eq!(strings(Some(&serde_json::json!(["a", "b", 3]))), ["a", "b"]);
        assert_eq!(strings(Some(&serde_json::json!("admins"))), ["admins"]);
        assert!(strings(Some(&serde_json::json!({"a": 1}))).is_empty() && strings(None).is_empty());
    }
}
