//! DNS providers whose API is three calls with a token: find the zone,
//! create a TXT record, delete it. What differs between them (addresses,
//! field names, where the new record's id is) is written down in
//! `providers/*.ron`, one file per provider; this module is what reads
//! those files and makes the calls.
//!
//! In a file's paths, headers and bodies these stand for the request's
//! own values:
//!
//! - `{zone}`: the zone's name (`example.com`); `{zone_id}`: what the
//!   zone lookup found for it (the name again when the lookup has no `id`).
//! - `{name}`: the record's full name (`_acme-challenge.home.example.com`);
//!   `{relative}`: the same within the zone (`_acme-challenge.home`).
//! - `{value}`: the TXT value; `{id}`: the record's id from `create`.
//! - `{token}`: the API token.

use std::sync::OnceLock;

use async_trait::async_trait;
use serde::Deserialize;
use serde_json::Value;

use super::{Api, Backend, Record, relative, text_at, zone_candidates};

/// One provider, as its file describes it.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Spec {
    /// What `dns = "…"` calls it.
    pub name: String,
    /// What messages call it.
    pub title: String,
    /// The API, without a trailing slash.
    pub api: String,
    /// Names the token is looked for under, in order.
    pub token_env: Vec<String>,
    /// The header that carries the token, and its value.
    pub auth: (String, String),
    /// Finding the zone a record belongs in.
    pub zone: Probe,
    pub create: Call,
    pub remove: Call,
    /// A field that must be `true` for an answer to count (Cloudflare's `success`).
    #[serde(default)]
    pub success: Option<String>,
    /// Where an answer keeps what went wrong, as JSON pointers.
    pub errors: Vec<String>,
    /// What to check when no zone is found.
    #[serde(default)]
    pub hint: String,
}

/// A GET tried for each zone a record could be in, the most specific
/// first; the zone is the one that answers 200 (and has the `id` field).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Probe {
    pub path: String,
    #[serde(default)]
    pub headers: Vec<(String, String)>,
    /// A JSON pointer to the zone's id; without it the zone's name is its id.
    #[serde(default)]
    pub id: Option<String>,
    /// Statuses that mean "not this zone"; 404 always does.
    #[serde(default)]
    pub miss: Vec<u16>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Call {
    pub method: String,
    pub path: String,
    #[serde(default)]
    pub body: Option<Value>,
    /// A JSON pointer to the new record's id, for providers that delete by id.
    #[serde(default)]
    pub id: Option<String>,
}

const FILES: [&str; 7] = [
    include_str!("providers/cloudflare.ron"),
    include_str!("providers/digitalocean.ron"),
    include_str!("providers/gandi.ron"),
    include_str!("providers/godaddy.ron"),
    include_str!("providers/hetzner.ron"),
    include_str!("providers/linode.ron"),
    include_str!("providers/vultr.ron"),
];

fn load() -> Result<Vec<Spec>, String> {
    FILES.iter().map(|text| ron::from_str::<Spec>(text).map_err(|e| format!("{e}: {}", text.lines().next().unwrap_or_default()))).collect()
}

/// The providers described in `providers/`. The files are part of the
/// program and are checked by its tests; one that could not be read
/// would be left out here.
pub fn specs() -> &'static [Spec] {
    static SPECS: OnceLock<Vec<Spec>> = OnceLock::new();
    SPECS.get_or_init(|| load().unwrap_or_default())
}

pub fn spec(name: &str) -> Option<&'static Spec> {
    specs().iter().find(|s| s.name == name)
}

/// The values a request's templates are filled in with.
#[derive(Default)]
struct Fill<'a> {
    zone: &'a str,
    zone_id: &'a str,
    name: &'a str,
    value: &'a str,
    id: &'a str,
    token: &'a str,
}

impl Fill<'_> {
    fn text(&self, template: &str) -> String {
        [("{zone}", self.zone), ("{zone_id}", self.zone_id), ("{name}", self.name), ("{relative}", relative(self.name, self.zone)), ("{value}", self.value), ("{id}", self.id), ("{token}", self.token)]
            .iter()
            .fold(template.to_string(), |text, (key, value)| text.replace(key, value))
    }

    fn json(&self, template: &Value) -> Value {
        match template {
            Value::String(s) => Value::String(self.text(s)),
            Value::Array(items) => Value::Array(items.iter().map(|v| self.json(v)).collect()),
            Value::Object(fields) => Value::Object(fields.iter().map(|(k, v)| (k.clone(), self.json(v))).collect()),
            other => other.clone(),
        }
    }
}

/// A provider from `providers/`, with what it is called with.
pub struct Rest {
    pub spec: &'static Spec,
    pub api: Api,
}

impl Rest {
    /// One call; the answer's status and its JSON (null when it has none).
    async fn call(&self, method: &str, path: &str, extra: &[(String, String)], body: Option<&Value>, fill: &Fill<'_>) -> Result<(u16, Value), String> {
        let spec = self.spec;
        let mut headers = vec![(spec.auth.0.as_str(), fill.text(&spec.auth.1)), ("Accept", "application/json".to_string())];
        headers.extend(extra.iter().map(|(name, value)| (name.as_str(), fill.text(value))));
        if body.is_some() {
            headers.push(("Content-Type", "application/json".to_string()));
        }
        let url = format!("{}{}", self.api.base(&spec.api), fill.text(path));
        let reply = self.api.send(method, &url, &headers, body.map(|b| fill.json(b).to_string())).await.map_err(|e| format!("{} API: {e}", spec.title))?;
        Ok((reply.status, reply.json().unwrap_or(Value::Null)))
    }

    /// What an answer that is no success says, in the provider's words.
    fn refusal(&self, status: u16, answer: &Value) -> String {
        let said: Vec<String> = self.spec.errors.iter().filter_map(|p| text_at(answer, p)).collect();
        // A list of errors (Cloudflare): all of them.
        let listed: Vec<String> = answer.get("errors").and_then(Value::as_array).map(|a| a.iter().filter_map(|e| e.get("message").and_then(Value::as_str).map(str::to_string)).collect()).unwrap_or_default();
        let said = if listed.len() > 1 { listed } else { said };
        format!("{} API: status {status}: {}", self.spec.title, if said.is_empty() { "request refused".to_string() } else { said.join("; ") })
    }

    fn succeeded(&self, status: u16, answer: &Value) -> bool {
        (200..300).contains(&status) && self.spec.success.as_ref().is_none_or(|p| answer.pointer(p).and_then(Value::as_bool) == Some(true))
    }

    /// The zone that holds `name`, and the provider's id for it.
    async fn zone_of<'a>(&self, name: &'a str, token: &str) -> Result<(&'a str, String), String> {
        let probe = &self.spec.zone;
        for zone in zone_candidates(name) {
            let fill = Fill { zone, zone_id: zone, name, token, ..Fill::default() };
            let (status, answer) = self.call("GET", &probe.path, &probe.headers, None, &fill).await?;
            if status == 404 || probe.miss.contains(&status) {
                continue;
            }
            if !self.succeeded(status, &answer) {
                return Err(self.refusal(status, &answer));
            }
            match &probe.id {
                None => return Ok((zone, zone.to_string())),
                Some(pointer) => {
                    if let Some(id) = text_at(&answer, pointer) {
                        return Ok((zone, id));
                    }
                }
            }
        }
        Err(format!("no {} zone holds {name}{}", self.spec.title, if self.spec.hint.is_empty() { String::new() } else { format!("; {}", self.spec.hint) }))
    }
}

#[async_trait]
impl Backend for Rest {
    async fn publish(&self, name: &str, value: &str) -> Result<Record, String> {
        let token = self.api.credentials.token(&self.spec.token_env)?;
        let (zone, zone_id) = self.zone_of(name, &token).await?;
        let create = &self.spec.create;
        let fill = Fill { zone, zone_id: &zone_id, name, value, token: &token, ..Fill::default() };
        let (status, answer) = self.call(&create.method, &create.path, &[], create.body.as_ref(), &fill).await?;
        if !self.succeeded(status, &answer) {
            return Err(self.refusal(status, &answer));
        }
        let id = match &create.id {
            Some(pointer) => text_at(&answer, pointer).ok_or_else(|| format!("{} API: the new record has no id", self.spec.title))?,
            None => String::new(),
        };
        // The zone's name and the provider's id for it, as one field.
        Ok(Record { name: name.to_string(), value: value.to_string(), zone: format!("{zone} {zone_id}"), id })
    }

    async fn remove(&self, record: &Record) -> Result<(), String> {
        let token = self.api.credentials.token(&self.spec.token_env)?;
        let (zone, zone_id) = record.zone.split_once(' ').unwrap_or((&record.zone, &record.zone));
        let remove = &self.spec.remove;
        let fill = Fill { zone, zone_id, name: &record.name, value: &record.value, id: &record.id, token: &token };
        let (status, answer) = self.call(&remove.method, &remove.path, &[], remove.body.as_ref(), &fill).await?;
        // Gone already is gone.
        if status == 404 || self.succeeded(status, &answer) || (status < 300 && answer.is_null()) { Ok(()) } else { Err(self.refusal(status, &answer)) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_file_reads_and_makes_sense() {
        let specs = load().unwrap();
        assert_eq!(specs.len(), FILES.len());
        let mut names: Vec<&str> = specs.iter().map(|s| s.name.as_str()).collect();
        names.dedup();
        assert_eq!(names.len(), specs.len(), "names must differ, and files are listed in order");
        for s in &specs {
            let at = |what: &str| format!("{}: {what}", s.name);
            assert!(s.api.starts_with("https://") && !s.api.ends_with('/'), "{}", at("api"));
            assert!(!s.token_env.is_empty() && s.auth.1.contains("{token}"), "{}", at("token"));
            assert!(s.zone.path.starts_with('/') && s.zone.path.contains("{zone}") || s.zone.headers.iter().any(|(_, v)| v.contains("{zone}")), "{}", at("zone lookup"));
            for call in [&s.create, &s.remove] {
                assert!(matches!(call.method.as_str(), "POST" | "PUT" | "PATCH" | "DELETE") && call.path.starts_with('/'), "{}", at("call"));
            }
            let create = format!("{}{}", s.create.path, s.create.body.as_ref().map(Value::to_string).unwrap_or_default());
            assert!(create.contains("{value}") && (create.contains("{name}") || create.contains("{relative}")), "{}", at("create says what and where"));
            // A record is removed by its id, or by its value: never by name alone,
            // which would take a second certificate's value with it.
            let remove = format!("{}{}", s.remove.path, s.remove.body.as_ref().map(Value::to_string).unwrap_or_default());
            assert!(if s.create.id.is_some() { remove.contains("{id}") } else { remove.contains("{value}") }, "{}", at("remove names one record"));
            assert!(!s.errors.is_empty() && s.errors.iter().all(|p| p.starts_with('/')), "{}", at("errors"));
        }
    }

    #[test]
    fn templates_are_filled_in() {
        let fill = Fill { zone: "example.com", zone_id: "Z1", name: "_acme-challenge.home.example.com", value: "abc", id: "77", token: "t0k" };
        assert_eq!(fill.text("/zones/{zone_id}/records/{id}?name={name}&in={zone}"), "/zones/Z1/records/77?name=_acme-challenge.home.example.com&in=example.com");
        assert_eq!(fill.text("Bearer {token}"), "Bearer t0k");
        // Braces that are not ours are left alone (a JSON filter in a header).
        assert_eq!(fill.text("{\"domain\":\"{zone}\"}"), "{\"domain\":\"example.com\"}");
        let body: Value = serde_json::json!({"type": "TXT", "name": "{relative}", "ttl": 60, "records": [{"value": "\"{value}\""}]});
        assert_eq!(fill.json(&body), serde_json::json!({"type": "TXT", "name": "_acme-challenge.home", "ttl": 60, "records": [{"value": "\"abc\""}]}));
    }
}
