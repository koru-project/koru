//! The ACME DNS-01 challenge: prove control of a domain by publishing a
//! TXT record in it. Unlike HTTP-01 it works for wildcard certificates and
//! for names that are not reachable from the internet.
//!
//! The record is published through the DNS provider's API; Cloudflare is
//! the one provider implemented.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use pingora::connectors::http::Connector;
use pingora::http::RequestHeader;
use pingora::upstreams::peer::HttpPeer;
use serde_json::{Value, json};

use crate::resolve::Resolver;
use crate::upstream::Upstream;

pub const CLOUDFLARE_API: &str = "https://api.cloudflare.com/client/v4";
/// Where the token is looked for when no file is configured.
pub const TOKEN_ENV: &str = "CLOUDFLARE_API_TOKEN";
/// Public resolvers asked whether the record is visible yet.
pub const PUBLIC_RESOLVERS: [&str; 2] = ["1.1.1.1:53", "8.8.8.8:53"];

const API_TIMEOUT: Duration = Duration::from_secs(20);
/// How long to wait for the record to show up before letting the
/// authority try anyway.
const VISIBLE_WITHIN: Duration = Duration::from_secs(120);

/// `dns = "cloudflare"` and its companions in `[server.acme]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsSettings {
    /// The provider's API, without a trailing slash.
    pub api: String,
    /// A file holding the API token; the environment when absent.
    pub token_file: Option<PathBuf>,
    /// Resolvers asked whether a published record is visible.
    pub resolvers: Vec<SocketAddr>,
}

impl DnsSettings {
    pub fn token(&self) -> Result<String, String> {
        let token = match &self.token_file {
            Some(file) => std::fs::read_to_string(file).map_err(|e| format!("cannot read {}: {e}", file.display()))?,
            None => std::env::var(TOKEN_ENV).map_err(|_| format!("no Cloudflare API token: set cloudflare_token_file in [server.acme], or {TOKEN_ENV} in the environment"))?,
        };
        let token = token.trim().to_string();
        if token.is_empty() || token.bytes().any(|b| b <= b' ' || b >= 0x7f) {
            return Err("the Cloudflare API token is empty or not a token".into());
        }
        Ok(token)
    }
}

/// The name of the TXT record that proves control of `host`
/// (`*.example.com` and `example.com` share one).
pub fn record_name(host: &str) -> String {
    format!("_acme-challenge.{}", host.trim_start_matches("*.").trim_end_matches('.').to_ascii_lowercase())
}

/// The zones a record could live in, most specific first:
/// `_acme-challenge.home.example.com` may be in `home.example.com` or `example.com`.
fn zone_candidates(record: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut rest = record;
    while let Some((_, parent)) = rest.split_once('.') {
        if !parent.contains('.') {
            break;
        }
        out.push(parent);
        rest = parent;
    }
    out
}

/// A record we published and must take down again.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Published {
    zone: String,
    id: String,
    pub name: String,
}

pub struct Cloudflare {
    settings: DnsSettings,
    resolver: Arc<Resolver>,
    connector: OnceLock<Connector>,
}

impl Cloudflare {
    pub fn new(settings: DnsSettings, resolver: Arc<Resolver>) -> Self {
        Self { settings, resolver, connector: OnceLock::new() }
    }

    /// One API call; the `result` of a successful answer.
    async fn call(&self, method: &str, path: &str, body: Option<Value>) -> Result<Value, String> {
        let token = self.settings.token()?;
        let url: http::Uri = format!("{}{path}", self.settings.api).parse().map_err(|e| format!("{}: {e}", self.settings.api))?;
        let (Some(scheme), Some(authority)) = (url.scheme_str(), url.authority()) else {
            return Err(format!("{} is not a URL", self.settings.api));
        };
        let service = Upstream::parse(&format!("{scheme}://{authority}"))?;
        let ip = match service.ip {
            Some(ip) => ip,
            None => self.resolver.resolve(&service.host).await?,
        };
        let mut peer = HttpPeer::new(SocketAddr::new(ip, service.port), service.tls, service.host.clone()).map_err(|e| e.to_string())?;
        peer.options.connection_timeout = Some(API_TIMEOUT);
        peer.options.total_connection_timeout = Some(API_TIMEOUT);
        let payload = body.map(|b| Bytes::from(b.to_string()));
        let exchange = async {
            let mut req = RequestHeader::build(method, url.path_and_query().map_or("/", |p| p.as_str()).as_bytes(), Some(6))?;
            req.insert_header("Host", authority.as_str())?;
            req.insert_header("Authorization", format!("Bearer {token}"))?;
            req.insert_header("Accept", "application/json")?;
            req.insert_header("User-Agent", "koru")?;
            if let Some(p) = &payload {
                req.insert_header("Content-Type", "application/json")?;
                req.insert_header("Content-Length", p.len().to_string())?;
            }
            let connector = self.connector.get_or_init(|| Connector::new(None));
            let (mut session, _) = connector.get_http_session(&peer).await?;
            session.write_request_header(Box::new(req)).await?;
            if let Some(p) = payload {
                session.write_request_body(p, true).await?;
            }
            session.finish_request_body().await?;
            session.read_response_header().await?;
            let status = session.response_header().map_or(0, |h| h.status.as_u16());
            let mut text = BytesMut::new();
            while let Some(chunk) = session.read_response_body().await? {
                if text.len() + chunk.len() > 1 << 20 {
                    break;
                }
                text.extend_from_slice(&chunk);
            }
            Ok::<_, Box<pingora::Error>>((status, text))
        };
        let (status, text) = match tokio::time::timeout(API_TIMEOUT, exchange).await {
            Ok(Ok(answer)) => answer,
            Ok(Err(e)) => return Err(format!("Cloudflare API: {e}")),
            Err(_) => return Err("Cloudflare API: no answer".into()),
        };
        let answer: Value = serde_json::from_slice(&text).map_err(|_| format!("Cloudflare API: status {status}, not JSON"))?;
        if answer.get("success").and_then(Value::as_bool) != Some(true) {
            let errors: Vec<String> = answer.get("errors").and_then(Value::as_array).map(|a| a.iter().filter_map(|e| e.get("message").and_then(Value::as_str).map(str::to_string)).collect()).unwrap_or_default();
            return Err(format!("Cloudflare API: status {status}: {}", if errors.is_empty() { "request refused".to_string() } else { errors.join("; ") }));
        }
        Ok(answer.get("result").cloned().unwrap_or(Value::Null))
    }

    async fn zone_of(&self, record: &str) -> Result<String, String> {
        for zone in zone_candidates(record) {
            let found = self.call("GET", &format!("/zones?name={zone}"), None).await?;
            if let Some(id) = found.get(0).and_then(|z| z.get("id")).and_then(Value::as_str) {
                return Ok(id.to_string());
            }
        }
        Err(format!("no Cloudflare zone holds {record}; does the token have Zone:Read and DNS:Edit for it?"))
    }

    /// Publish a TXT record, and wait until public resolvers show it.
    pub async fn publish(&self, name: &str, value: &str) -> Result<Published, String> {
        let zone = self.zone_of(name).await?;
        let created = self.call("POST", &format!("/zones/{zone}/dns_records"), Some(json!({"type": "TXT", "name": name, "content": value, "ttl": 60, "comment": "koru ACME challenge"}))).await?;
        let id = created.get("id").and_then(Value::as_str).ok_or("Cloudflare API: the new record has no id")?.to_string();
        let published = Published { zone, id, name: name.to_string() };
        if !visible(&self.settings.resolvers, name, value, VISIBLE_WITHIN).await {
            log::warn!("acme: {name} is not visible in DNS after {}s; asking the authority anyway", VISIBLE_WITHIN.as_secs());
        }
        Ok(published)
    }

    pub async fn remove(&self, record: &Published) -> Result<(), String> {
        self.call("DELETE", &format!("/zones/{}/dns_records/{}", record.zone, record.id), None).await.map(|_| ())
    }
}

/// Whether every resolver returns a TXT record with `value` for `name`,
/// asking again every few seconds until `within` has passed.
async fn visible(resolvers: &[SocketAddr], name: &str, value: &str, within: Duration) -> bool {
    use hickory_resolver::config::{ConnectionConfig, NameServerConfig, ResolverConfig};
    use hickory_resolver::net::runtime::TokioRuntimeProvider;
    use hickory_resolver::proto::rr::RecordType;
    if resolvers.is_empty() {
        return true;
    }
    let clients: Vec<_> = resolvers
        .iter()
        .filter_map(|addr| {
            let mut udp = ConnectionConfig::udp();
            udp.port = addr.port();
            let mut tcp = ConnectionConfig::tcp();
            tcp.port = addr.port();
            let config = ResolverConfig::from_parts(None, vec![], vec![NameServerConfig::new(addr.ip(), true, vec![udp, tcp])]);
            let mut builder = hickory_resolver::Resolver::builder_with_config(config, TokioRuntimeProvider::default());
            // Every question must reach the server: a cached "no such record" would hide the new one.
            builder.options_mut().cache_size = 0;
            builder.options_mut().attempts = 1;
            builder.options_mut().timeout = Duration::from_secs(3);
            builder.build().ok()
        })
        .collect();
    let fqdn = format!("{}.", name.trim_end_matches('.'));
    let deadline = tokio::time::Instant::now() + within;
    loop {
        let mut seen = 0;
        for client in &clients {
            if let Ok(answer) = client.lookup(fqdn.as_str(), RecordType::TXT).await
                && answer.answers().iter().any(|r| r.to_string().contains(value))
            {
                seen += 1;
            }
        }
        if seen == clients.len() {
            return true;
        }
        if tokio::time::Instant::now() + Duration::from_secs(3) > deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_secs(3)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn record_names() {
        assert_eq!(record_name("*.Home.Example.com"), "_acme-challenge.home.example.com");
        assert_eq!(record_name("home.example.com."), "_acme-challenge.home.example.com");
    }

    #[test]
    fn zones_to_try() {
        assert_eq!(zone_candidates("_acme-challenge.home.example.com"), ["home.example.com", "example.com"]);
        assert_eq!(zone_candidates("_acme-challenge.example.com"), ["example.com"]);
        assert!(zone_candidates("_acme-challenge.com").is_empty());
    }

    #[test]
    fn tokens() {
        let file = std::env::temp_dir().join(format!("koru-cf-token-{}", std::process::id()));
        let settings = |f: Option<&std::path::Path>| DnsSettings { api: CLOUDFLARE_API.into(), token_file: f.map(Into::into), resolvers: vec![] };
        std::fs::write(&file, "  abc123_-\n").unwrap();
        assert_eq!(settings(Some(&file)).token().unwrap(), "abc123_-");
        std::fs::write(&file, "two words").unwrap();
        assert!(settings(Some(&file)).token().unwrap_err().contains("not a token"));
        std::fs::remove_file(&file).unwrap();
        assert!(settings(Some(&file)).token().unwrap_err().contains("cannot read"));
    }
}
