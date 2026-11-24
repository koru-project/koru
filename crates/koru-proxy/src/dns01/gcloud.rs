//! Google Cloud DNS. A service account's key signs a short-lived request
//! for an access token; all TXT values of a name are one record set, and
//! a change swaps the set as it was for the set as it should be, in one
//! step that fails if someone else changed it meanwhile.
//!
//! Credentials: `GCE_SERVICE_ACCOUNT_FILE`, the path of the service
//! account's JSON key (role "DNS Administrator" on the project).
//! `GCE_PROJECT` names the project when it is not the key's own;
//! `GCE_ZONE_ID` names the managed zone when it should not be looked up.

use async_trait::async_trait;
use serde::Deserialize;
use serde_json::{Value, json};

use super::{Api, Backend, Record, fqdn, percent, zone_candidates};

const API: &str = "https://dns.googleapis.com/dns/v1";
const SCOPE: &str = "https://www.googleapis.com/auth/ndev.clouddns.readwrite";
const TTL: u32 = 60;

/// What koru reads of a service account's key file.
#[derive(Deserialize)]
struct Key {
    client_email: String,
    private_key: String,
    #[serde(default)]
    private_key_id: Option<String>,
    token_uri: String,
    #[serde(default)]
    project_id: Option<String>,
}

/// The signed request for an access token (a JWT, RS256), good for ten minutes.
fn assertion(key: &Key, now: u64) -> Result<String, String> {
    let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::RS256);
    header.kid = key.private_key_id.clone();
    let claims = json!({"iss": key.client_email, "scope": SCOPE, "aud": key.token_uri, "iat": now, "exp": now + 600});
    let signer = jsonwebtoken::EncodingKey::from_rsa_pem(key.private_key.as_bytes()).map_err(|e| format!("the service account's private_key cannot be used: {e}"))?;
    jsonwebtoken::encode(&header, &claims, &signer).map_err(|e| format!("cannot sign the token request: {e}"))
}

fn unquoted(value: &str) -> &str {
    value.strip_prefix('"').and_then(|v| v.strip_suffix('"')).unwrap_or(value)
}

/// A set as a change names it: nothing but what identifies it.
fn set(name: &str, ttl: u64, values: &[String]) -> Value {
    json!({"name": fqdn(name), "type": "TXT", "ttl": ttl, "rrdatas": values})
}

/// The change that turns the set `before` into one with `after`'s values
/// (none: the set goes).
fn change(name: &str, before: Option<&(Vec<String>, u64)>, after: &[String]) -> Value {
    let mut body = serde_json::Map::new();
    if let Some((values, ttl)) = before {
        body.insert("deletions".into(), json!([set(name, *ttl, values)]));
    }
    if !after.is_empty() {
        body.insert("additions".into(), json!([set(name, before.map_or(u64::from(TTL), |b| b.1), after)]));
    }
    Value::Object(body)
}

pub struct GoogleCloud {
    pub api: Api,
}

/// One operation's access: the token, and the project it is for.
struct Access {
    token: String,
    project: String,
}

impl GoogleCloud {
    fn refusal(status: u16, answer: &Value) -> String {
        let said = answer.pointer("/error/message").or_else(|| answer.get("error_description")).and_then(Value::as_str).unwrap_or("request refused");
        format!("Google Cloud DNS API: status {status}: {said}")
    }

    async fn access(&self) -> Result<Access, String> {
        let creds = &self.api.credentials;
        let file = creds.get("GCE_SERVICE_ACCOUNT_FILE")?;
        let text = std::fs::read_to_string(&file).map_err(|e| format!("cannot read the service account key {file}: {e}"))?;
        let key: Key = serde_json::from_str(&text).map_err(|e| format!("{file} is not a service account key: {e}"))?;
        let project = match creds.find("GCE_PROJECT")? {
            Some(project) => project,
            None => key.project_id.clone().ok_or("the service account key names no project; set GCE_PROJECT")?,
        };
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs());
        let form = format!("grant_type={}&assertion={}", percent("urn:ietf:params:oauth:grant-type:jwt-bearer"), percent(&assertion(&key, now)?));
        let reply = self.api.send("POST", &key.token_uri, &[("Content-Type", "application/x-www-form-urlencoded".to_string())], Some(form)).await.map_err(|e| format!("Google token request: {e}"))?;
        let answer = reply.json().unwrap_or(Value::Null);
        match answer.get("access_token").and_then(Value::as_str) {
            Some(token) if reply.status == 200 => Ok(Access { token: token.to_string(), project }),
            _ => Err(format!("Google token request: {}", Self::refusal(reply.status, &answer))),
        }
    }

    async fn call(&self, access: &Access, method: &str, path: &str, body: Option<&Value>) -> Result<Value, String> {
        let mut headers = vec![("Authorization", format!("Bearer {}", access.token))];
        if body.is_some() {
            headers.push(("Content-Type", "application/json".to_string()));
        }
        let url = format!("{}/projects/{}{path}", self.api.base(API), access.project);
        let reply = self.api.send(method, &url, &headers, body.map(Value::to_string)).await.map_err(|e| format!("Google Cloud DNS API: {e}"))?;
        let answer = reply.json().unwrap_or(Value::Null);
        if (200..300).contains(&reply.status) { Ok(answer) } else { Err(Self::refusal(reply.status, &answer)) }
    }

    async fn zone_of(&self, access: &Access, name: &str) -> Result<String, String> {
        if let Some(zone) = self.api.credentials.find("GCE_ZONE_ID")? {
            return Ok(zone);
        }
        for zone in zone_candidates(name) {
            let listed = self.call(access, "GET", &format!("/managedZones?dnsName={}", percent(&fqdn(zone))), None).await?;
            let public = listed.get("managedZones").and_then(Value::as_array).and_then(|zones| zones.iter().find(|z| z.get("visibility").and_then(Value::as_str) != Some("private")));
            if let Some(id) = public.and_then(|z| z.get("name")).and_then(Value::as_str) {
                return Ok(id.to_string());
            }
        }
        Err(format!("no public Cloud DNS zone in project {} holds {name}; has the service account the role DNS Administrator there? GCE_ZONE_ID names the zone without a lookup", access.project))
    }

    /// The TXT set at `name`: its values as stored, and its TTL.
    async fn values(&self, access: &Access, zone: &str, name: &str) -> Result<Option<(Vec<String>, u64)>, String> {
        let listed = self.call(access, "GET", &format!("/managedZones/{zone}/rrsets?name={}&type=TXT", percent(&fqdn(name))), None).await?;
        let found = listed.get("rrsets").and_then(Value::as_array).and_then(|sets| sets.iter().find(|s| s.get("name").and_then(Value::as_str) == Some(fqdn(name).as_str()) && s.get("type").and_then(Value::as_str) == Some("TXT")));
        Ok(found.map(|s| {
            let values = s.get("rrdatas").and_then(Value::as_array).map(|a| a.iter().filter_map(|v| v.as_str().map(str::to_string)).collect()).unwrap_or_default();
            (values, s.get("ttl").and_then(Value::as_u64).unwrap_or(u64::from(TTL)))
        }))
    }
}

#[async_trait]
impl Backend for GoogleCloud {
    async fn publish(&self, name: &str, value: &str) -> Result<Record, String> {
        let access = self.access().await?;
        let zone = self.zone_of(&access, name).await?;
        let before = self.values(&access, &zone, name).await?;
        let mut after = before.as_ref().map(|b| b.0.clone()).unwrap_or_default();
        if !after.iter().any(|v| unquoted(v) == value) {
            after.push(format!("\"{value}\""));
            self.call(&access, "POST", &format!("/managedZones/{zone}/changes"), Some(&change(name, before.as_ref(), &after))).await?;
        }
        Ok(Record { name: name.to_string(), value: value.to_string(), zone, id: String::new() })
    }

    async fn remove(&self, record: &Record) -> Result<(), String> {
        let access = self.access().await?;
        let Some(before) = self.values(&access, &record.zone, &record.name).await? else { return Ok(()) };
        if !before.0.iter().any(|v| unquoted(v) == record.value) {
            return Ok(());
        }
        let after: Vec<String> = before.0.iter().filter(|v| unquoted(v) != record.value).cloned().collect();
        self.call(&access, "POST", &format!("/managedZones/{}/changes", record.zone), Some(&change(&record.name, Some(&before), &after))).await.map(|_| ())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn changes_swap_the_set() {
        let name = "_acme-challenge.example.com";
        // Nothing there: the set is added.
        assert_eq!(change(name, None, &["\"a\"".into()]), json!({"additions": [{"name": "_acme-challenge.example.com.", "type": "TXT", "ttl": 60, "rrdatas": ["\"a\""]}]}));
        // A value joins another: the old set out, the new one in, with the TTL it had.
        let before = (vec!["\"a\"".to_string()], 300);
        let both = change(name, Some(&before), &["\"a\"".into(), "\"b\"".into()]);
        assert_eq!(both["deletions"][0]["rrdatas"], json!(["\"a\""]));
        assert_eq!((both["additions"][0]["rrdatas"].clone(), both["additions"][0]["ttl"].clone()), (json!(["\"a\"", "\"b\""]), json!(300)));
        // The last value goes: the set goes.
        assert_eq!(change(name, Some(&before), &[]).get("additions"), None);
        assert_eq!((unquoted("\"a b\""), unquoted("plain")), ("a b", "plain"));
    }

    #[test]
    fn a_key_that_is_none_is_said_so() {
        let key = Key { client_email: "x@y".into(), private_key: "not a key".into(), private_key_id: None, token_uri: "https://oauth2.googleapis.com/token".into(), project_id: None };
        assert!(assertion(&key, 0).unwrap_err().contains("private_key"));
    }
}
