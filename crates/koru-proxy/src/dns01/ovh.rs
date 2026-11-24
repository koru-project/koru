//! OVH. Each request is signed with the application's secret and the
//! consumer key; each value is a record of its own; and a zone must be
//! told to take up its changes.
//!
//! Credentials: `OVH_APPLICATION_KEY`, `OVH_APPLICATION_SECRET`,
//! `OVH_CONSUMER_KEY`, and `OVH_ENDPOINT` (`ovh-eu`, the default,
//! `ovh-ca` or `ovh-us`). The consumer key needs GET `/domain/zone/*`,
//! POST `/domain/zone/*/record`, POST `/domain/zone/*/refresh` and
//! DELETE `/domain/zone/*/record/*`.

use async_trait::async_trait;
use serde_json::{Value, json};
use sha1::{Digest, Sha1};

use super::{Api, Backend, Record, longest_zone, relative, text_at};

/// The API of a region; a URL is taken as it is.
fn endpoint(name: &str) -> Result<String, String> {
    Ok(match name {
        "ovh-eu" => "https://eu.api.ovh.com/1.0".to_string(),
        "ovh-ca" => "https://ca.api.ovh.com/1.0".to_string(),
        "ovh-us" => "https://api.us.ovhcloud.com/1.0".to_string(),
        url if url.starts_with("https://") || url.starts_with("http://") => url.trim_end_matches('/').to_string(),
        other => return Err(format!("OVH_ENDPOINT {other:?} is not ovh-eu, ovh-ca or ovh-us")),
    })
}

/// `X-Ovh-Signature`: "$1$" and the SHA-1, in hex, of the secret, the
/// consumer key, the method, the whole URL, the body and the time,
/// joined by `+`.
fn signature(secret: &str, consumer: &str, method: &str, url: &str, body: &str, time: i64) -> String {
    let digest = Sha1::digest(format!("{secret}+{consumer}+{method}+{url}+{body}+{time}"));
    format!("$1${}", digest.iter().map(|b| format!("{b:02x}")).collect::<String>())
}

pub struct Ovh {
    pub api: Api,
}

/// What one operation signs with.
struct Access {
    base: String,
    key: String,
    secret: String,
    consumer: String,
    /// OVH's clock, as it was when asked; requests carry its time.
    time: i64,
}

impl Ovh {
    fn refusal(status: u16, answer: &Value) -> String {
        format!("OVH API: status {status}: {}", answer.get("message").and_then(Value::as_str).unwrap_or("request refused"))
    }

    async fn access(&self) -> Result<Access, String> {
        let creds = &self.api.credentials;
        let base = match &self.api.base {
            Some(base) => base.clone(),
            None => endpoint(&creds.find("OVH_ENDPOINT")?.unwrap_or_else(|| "ovh-eu".to_string()))?,
        };
        let (key, secret, consumer) = (creds.get("OVH_APPLICATION_KEY")?, creds.get("OVH_APPLICATION_SECRET")?, creds.get("OVH_CONSUMER_KEY")?);
        let reply = self.api.send("GET", &format!("{base}/auth/time"), &[], None).await.map_err(|e| format!("OVH API: {e}"))?;
        let time = String::from_utf8_lossy(&reply.body).trim().parse::<i64>().map_err(|_| format!("OVH API: status {}: /auth/time did not answer with a time", reply.status))?;
        Ok(Access { base, key, secret, consumer, time })
    }

    async fn call(&self, access: &Access, method: &str, path: &str, body: Option<&Value>) -> Result<Value, String> {
        let url = format!("{}{path}", access.base);
        let body = body.map(Value::to_string);
        let mut headers = vec![
            ("X-Ovh-Application", access.key.clone()),
            ("X-Ovh-Consumer", access.consumer.clone()),
            ("X-Ovh-Timestamp", access.time.to_string()),
            ("X-Ovh-Signature", signature(&access.secret, &access.consumer, method, &url, body.as_deref().unwrap_or_default(), access.time)),
            ("Accept", "application/json".to_string()),
        ];
        if body.is_some() {
            headers.push(("Content-Type", "application/json;charset=utf-8".to_string()));
        }
        let reply = self.api.send(method, &url, &headers, body).await.map_err(|e| format!("OVH API: {e}"))?;
        let answer = reply.json().unwrap_or(Value::Null);
        if (200..300).contains(&reply.status) { Ok(answer) } else { Err(Self::refusal(reply.status, &answer)) }
    }

    /// Changes are not served until the zone is told to take them up.
    async fn refresh(&self, access: &Access, zone: &str) -> Result<(), String> {
        self.call(access, "POST", &format!("/domain/zone/{zone}/refresh"), None).await.map(|_| ())
    }
}

#[async_trait]
impl Backend for Ovh {
    async fn publish(&self, name: &str, value: &str) -> Result<Record, String> {
        let access = self.access().await?;
        let zones = self.call(&access, "GET", "/domain/zone", None).await?;
        let zones: Vec<&str> = zones.as_array().map(|a| a.iter().filter_map(Value::as_str).collect()).unwrap_or_default();
        let zone = longest_zone(name, zones.iter().copied()).ok_or_else(|| format!("no OVH zone holds {name}; is the domain in this account, and may the consumer key GET /domain/zone/*?"))?;
        let created = self.call(&access, "POST", &format!("/domain/zone/{zone}/record"), Some(&json!({"fieldType": "TXT", "subDomain": relative(name, zone), "target": value, "ttl": 60}))).await?;
        let id = text_at(&created, "/id").ok_or("OVH API: the new record has no id")?;
        self.refresh(&access, zone).await?;
        Ok(Record { name: name.to_string(), value: value.to_string(), zone: zone.to_string(), id })
    }

    async fn remove(&self, record: &Record) -> Result<(), String> {
        let access = self.access().await?;
        self.call(&access, "DELETE", &format!("/domain/zone/{}/record/{}", record.zone, record.id), None).await?;
        self.refresh(&access, &record.zone).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signs_as_ovh_documents() {
        // The parts, joined by "+", hashed: checked against sha1sum.
        assert_eq!(signature("secret", "consumer", "GET", "https://eu.api.ovh.com/1.0/domain/zone", "", 1_366_560_945), format!("$1${}", {
            let digest = Sha1::digest(b"secret+consumer+GET+https://eu.api.ovh.com/1.0/domain/zone++1366560945");
            digest.iter().map(|b| format!("{b:02x}")).collect::<String>()
        }));
        assert_eq!(Sha1::digest(b"abc").iter().map(|b| format!("{b:02x}")).collect::<String>(), "a9993e364706816aba3e25717850c26c9cd0d89d");
        assert!(signature("s", "c", "POST", "u", "{}", 1).starts_with("$1$") && signature("s", "c", "POST", "u", "{}", 1).len() == 43);
        assert_ne!(signature("s", "c", "POST", "u", "{}", 1), signature("s", "c", "POST", "u", "{}", 2));
    }

    #[test]
    fn regions() {
        assert_eq!(endpoint("ovh-eu").unwrap(), "https://eu.api.ovh.com/1.0");
        assert_eq!(endpoint("ovh-us").unwrap(), "https://api.us.ovhcloud.com/1.0");
        assert_eq!(endpoint("http://127.0.0.1:9/1.0/").unwrap(), "http://127.0.0.1:9/1.0");
        assert!(endpoint("ovh-mars").unwrap_err().contains("ovh-eu"));
    }
}
