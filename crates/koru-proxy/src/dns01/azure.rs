//! Azure DNS. An application (service principal) gets a token with its
//! secret; all TXT values of a name are one record set, which is read,
//! changed and written back whole.
//!
//! Credentials: `AZURE_TENANT_ID`, `AZURE_CLIENT_ID`,
//! `AZURE_CLIENT_SECRET`, `AZURE_SUBSCRIPTION_ID`; the application needs
//! the role "DNS Zone Contributor" on the zone. `AZURE_RESOURCE_GROUP`
//! and `AZURE_ZONE_NAME` together name the zone when it should not be
//! looked up among the subscription's zones.

use async_trait::async_trait;
use serde_json::{Value, json};

use super::{Api, Backend, Record, longest_zone, percent, relative};

const API: &str = "https://management.azure.com";
const LOGIN: &str = "https://login.microsoftonline.com";
const VERSION: &str = "api-version=2018-05-01";
const TTL: u32 = 60;
/// Pages of zones read at most (a hundred zones each).
const MAX_PAGES: usize = 20;

/// The values of a record set: each record's strings, joined.
fn values_of(set: &Value) -> Vec<String> {
    let records = set.pointer("/properties/TXTRecords").and_then(Value::as_array);
    records.map(|a| a.iter().map(|r| r.get("value").and_then(Value::as_array).map(|parts| parts.iter().filter_map(Value::as_str).collect::<String>()).unwrap_or_default()).collect()).unwrap_or_default()
}

fn body(values: &[String], ttl: u64) -> Value {
    json!({"properties": {"TTL": ttl, "TXTRecords": values.iter().map(|v| json!({"value": [v]})).collect::<Vec<_>>()}})
}

/// The zone that holds `name` among a page of the subscription's zones:
/// its resource group and its name.
fn zone_among(page: &Value, name: &str) -> Option<(String, String)> {
    let zones: Vec<(&str, &str)> = page
        .get("value")
        .and_then(Value::as_array)?
        .iter()
        .filter(|z| z.pointer("/properties/zoneType").and_then(Value::as_str) != Some("Private"))
        .filter_map(|z| {
            let (zone, id) = (z.get("name")?.as_str()?, z.get("id")?.as_str()?);
            let group = id.split('/').skip_while(|part| !part.eq_ignore_ascii_case("resourceGroups")).nth(1)?;
            Some((group, zone))
        })
        .collect();
    let zone = longest_zone(name, zones.iter().map(|(_, zone)| *zone))?;
    zones.iter().find(|(_, z)| *z == zone).map(|(group, zone)| (group.to_string(), zone.to_string()))
}

pub struct Azure {
    pub api: Api,
}

struct Access {
    token: String,
    subscription: String,
}

impl Azure {
    fn refusal(status: u16, answer: &Value) -> String {
        let said = answer.pointer("/error/message").or_else(|| answer.get("error_description")).and_then(Value::as_str).unwrap_or("request refused");
        format!("Azure DNS API: status {status}: {}", said.lines().next().unwrap_or(said))
    }

    async fn access(&self) -> Result<Access, String> {
        let creds = &self.api.credentials;
        let (tenant, client, secret, subscription) = (creds.get("AZURE_TENANT_ID")?, creds.get("AZURE_CLIENT_ID")?, creds.get("AZURE_CLIENT_SECRET")?, creds.get("AZURE_SUBSCRIPTION_ID")?);
        let login = creds.find("AZURE_AUTHORITY_HOST")?.unwrap_or_else(|| LOGIN.to_string());
        let form = format!("grant_type=client_credentials&client_id={}&client_secret={}&scope={}", percent(&client), percent(&secret), percent(&format!("{API}/.default")));
        let url = format!("{}/{tenant}/oauth2/v2.0/token", login.trim_end_matches('/'));
        let reply = self.api.send("POST", &url, &[("Content-Type", "application/x-www-form-urlencoded".to_string())], Some(form)).await.map_err(|e| format!("Azure token request: {e}"))?;
        let answer = reply.json().unwrap_or(Value::Null);
        match answer.get("access_token").and_then(Value::as_str) {
            Some(token) if reply.status == 200 => Ok(Access { token: token.to_string(), subscription }),
            _ => Err(format!("Azure token request: {}", Self::refusal(reply.status, &answer))),
        }
    }

    /// One call; the status and the JSON of the answer.
    async fn call(&self, access: &Access, method: &str, url: &str, body: Option<&Value>) -> Result<(u16, Value), String> {
        let mut headers = vec![("Authorization", format!("Bearer {}", access.token))];
        if body.is_some() {
            headers.push(("Content-Type", "application/json".to_string()));
        }
        let reply = self.api.send(method, url, &headers, body.map(Value::to_string)).await.map_err(|e| format!("Azure DNS API: {e}"))?;
        Ok((reply.status, reply.json().unwrap_or(Value::Null)))
    }

    /// The resource group and name of the zone that holds `name`.
    async fn zone_of(&self, access: &Access, name: &str) -> Result<(String, String), String> {
        let creds = &self.api.credentials;
        if let (Some(group), Some(zone)) = (creds.find("AZURE_RESOURCE_GROUP")?, creds.find("AZURE_ZONE_NAME")?) {
            return Ok((group, zone));
        }
        let mut url = format!("{}/subscriptions/{}/providers/Microsoft.Network/dnszones?{VERSION}", self.api.base(API), access.subscription);
        let mut best: Option<(String, String)> = None;
        for _ in 0..MAX_PAGES {
            let (status, page) = self.call(access, "GET", &url, None).await?;
            if status != 200 {
                return Err(Self::refusal(status, &page));
            }
            if let Some(found) = zone_among(&page, name)
                && best.as_ref().is_none_or(|b| found.1.len() > b.1.len())
            {
                best = Some(found);
            }
            match page.get("nextLink").and_then(Value::as_str) {
                Some(next) if !next.is_empty() => url = next.to_string(),
                _ => break,
            }
        }
        best.ok_or_else(|| format!("no public Azure DNS zone in subscription {} holds {name}; has the application the role DNS Zone Contributor on it? AZURE_RESOURCE_GROUP and AZURE_ZONE_NAME name the zone without a lookup", access.subscription))
    }

    fn set_url(&self, access: &Access, group: &str, zone: &str, name: &str) -> String {
        format!("{}/subscriptions/{}/resourceGroups/{group}/providers/Microsoft.Network/dnsZones/{zone}/TXT/{}?{VERSION}", self.api.base(API), access.subscription, relative(name, zone))
    }

    /// The values at a record set's address, and its TTL; none when there is no set.
    async fn values(&self, access: &Access, url: &str) -> Result<Option<(Vec<String>, u64)>, String> {
        let (status, set) = self.call(access, "GET", url, None).await?;
        match status {
            404 => Ok(None),
            200 => Ok(Some((values_of(&set), set.pointer("/properties/TTL").and_then(Value::as_u64).unwrap_or(u64::from(TTL))))),
            _ => Err(Self::refusal(status, &set)),
        }
    }

    async fn write(&self, access: &Access, method: &str, url: &str, body: Option<&Value>) -> Result<(), String> {
        let (status, answer) = self.call(access, method, url, body).await?;
        if (200..300).contains(&status) { Ok(()) } else { Err(Self::refusal(status, &answer)) }
    }
}

#[async_trait]
impl Backend for Azure {
    async fn publish(&self, name: &str, value: &str) -> Result<Record, String> {
        let access = self.access().await?;
        let (group, zone) = self.zone_of(&access, name).await?;
        let url = self.set_url(&access, &group, &zone, name);
        let (mut values, ttl) = self.values(&access, &url).await?.unwrap_or((Vec::new(), u64::from(TTL)));
        if !values.iter().any(|v| v == value) {
            values.push(value.to_string());
            self.write(&access, "PUT", &url, Some(&body(&values, ttl))).await?;
        }
        Ok(Record { name: name.to_string(), value: value.to_string(), zone: format!("{group} {zone}"), id: String::new() })
    }

    async fn remove(&self, record: &Record) -> Result<(), String> {
        let access = self.access().await?;
        let (group, zone) = record.zone.split_once(' ').ok_or("the record does not say which zone it is in")?;
        let url = self.set_url(&access, group, zone, &record.name);
        let Some((values, ttl)) = self.values(&access, &url).await? else { return Ok(()) };
        if !values.contains(&record.value) {
            return Ok(());
        }
        let rest: Vec<String> = values.into_iter().filter(|v| *v != record.value).collect();
        if rest.is_empty() { self.write(&access, "DELETE", &url, None).await } else { self.write(&access, "PUT", &url, Some(&body(&rest, ttl))).await }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn record_sets() {
        let set = json!({"properties": {"TTL": 3600, "TXTRecords": [{"value": ["abc"]}, {"value": ["long", "er"]}]}});
        assert_eq!(values_of(&set), ["abc", "longer"]);
        assert_eq!(body(&["a".into(), "b".into()], 60), json!({"properties": {"TTL": 60, "TXTRecords": [{"value": ["a"]}, {"value": ["b"]}]}}));
        assert!(values_of(&json!({})).is_empty());
    }

    #[test]
    fn finds_the_zone_and_its_group() {
        let page = json!({"value": [
            {"id": "/subscriptions/s/resourceGroups/rg-main/providers/Microsoft.Network/dnsZones/example.com", "name": "example.com", "properties": {"zoneType": "Public"}},
            {"id": "/subscriptions/s/resourceGroups/rg-home/providers/Microsoft.Network/dnsZones/home.example.com", "name": "home.example.com"},
            {"id": "/subscriptions/s/resourceGroups/rg-in/providers/Microsoft.Network/dnsZones/in.home.example.com", "name": "in.home.example.com", "properties": {"zoneType": "Private"}},
        ]});
        assert_eq!(zone_among(&page, "_acme-challenge.example.com"), Some(("rg-main".into(), "example.com".into())));
        assert_eq!(zone_among(&page, "_acme-challenge.a.home.example.com"), Some(("rg-home".into(), "home.example.com".into())));
        assert_eq!(zone_among(&page, "_acme-challenge.in.home.example.com"), Some(("rg-home".into(), "home.example.com".into())), "a private zone is not it");
        assert_eq!(zone_among(&page, "_acme-challenge.example.org"), None);
    }
}
