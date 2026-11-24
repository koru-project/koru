//! The ACME DNS-01 challenge: prove control of a domain by publishing a
//! TXT record in it. Unlike HTTP-01 it works for wildcard certificates and
//! for names that are not reachable from the internet.
//!
//! The record is published by one of three providers: Cloudflare's API;
//! a command of yours (`dns = "exec"`); or an HTTP endpoint of yours
//! (`dns = "httpreq"`). The last two follow lego's `exec` and `httpreq`
//! providers, so that scripts and services written for lego (and, wrapped,
//! acme.sh's DNS hooks) work as they are: any DNS provider, without koru
//! knowing it.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use serde_json::{Value, json};

pub const CLOUDFLARE_API: &str = "https://api.cloudflare.com/client/v4";
/// Where the token is looked for when no file is configured.
pub const TOKEN_ENV: &str = "CLOUDFLARE_API_TOKEN";
/// Public resolvers asked whether the record is visible yet.
pub const PUBLIC_RESOLVERS: [&str; 2] = ["1.1.1.1:53", "8.8.8.8:53"];

const API_TIMEOUT: Duration = Duration::from_secs(20);
/// How long to wait for the record to show up before letting the
/// authority try anyway.
const VISIBLE_WITHIN: Duration = Duration::from_secs(120);

/// How the TXT record gets into DNS.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum Provider {
    /// Cloudflare's API (`api`, `token_file` in [`DnsSettings`]).
    #[default]
    Cloudflare,
    /// A command, run without a shell as
    /// `<command…> present|cleanup <fqdn.> <value>`.
    Exec(Vec<String>),
    /// An endpoint: `POST <url>/present` and `/cleanup` with
    /// `{"fqdn": "<fqdn.>", "value": "<value>"}`; `auth_file` holds
    /// `user:password` for HTTP basic authentication.
    HttpReq { url: String, auth_file: Option<PathBuf> },
}

/// How long a command or an endpoint may take.
const HOOK_TIMEOUT: Duration = Duration::from_secs(120);

/// `dns = "…"` and its companions in `[server.acme]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsSettings {
    pub provider: Provider,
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
    /// Cloudflare's zone and record ids.
    zone: String,
    id: String,
    pub name: String,
    value: String,
}

/// Publishes and removes the TXT records, through the provider chosen.
pub struct Publisher {
    settings: DnsSettings,
    client: Arc<crate::client::Client>,
}

/// `name` as lego's hooks expect it: fully qualified, with the final dot.
fn fqdn(name: &str) -> String {
    format!("{}.", name.trim_end_matches('.'))
}

/// Run `command present|cleanup <fqdn.> <value>` and wait for it.
async fn exec(command: &[String], action: &'static str, name: &str, value: &str) -> Result<(), String> {
    let Some((program, args)) = command.split_first() else { return Err("dns_exec names no command".into()) };
    let shown = command.join(" ");
    let mut cmd = std::process::Command::new(program);
    cmd.args(args)
        .args([action, &fqdn(name), value])
        .env("KORU_DNS_ACTION", action)
        .env("KORU_DNS_FQDN", fqdn(name))
        .env("KORU_DNS_VALUE", value)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped());
    tokio::task::spawn_blocking(move || {
        let mut child = cmd.spawn().map_err(|e| format!("dns_exec `{shown}`: {e}"))?;
        let deadline = std::time::Instant::now() + HOOK_TIMEOUT;
        loop {
            match child.try_wait().map_err(|e| format!("dns_exec `{shown}`: {e}"))? {
                Some(status) if status.success() => return Ok(()),
                Some(status) => {
                    let mut err = String::new();
                    if let Some(mut stderr) = child.stderr.take() {
                        let _ = std::io::Read::read_to_string(&mut stderr, &mut err);
                    }
                    let tail: String = err.trim().chars().rev().take(300).collect::<String>().chars().rev().collect();
                    return Err(format!("dns_exec `{shown} {action}` ended with {status}{}", if tail.is_empty() { String::new() } else { format!(": {tail}") }));
                }
                None if std::time::Instant::now() >= deadline => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!("dns_exec `{shown} {action}` did not finish in {}s", HOOK_TIMEOUT.as_secs()));
                }
                None => std::thread::sleep(Duration::from_millis(100)),
            }
        }
    })
    .await
    .map_err(|e| e.to_string())?
}

impl Publisher {
    pub fn new(settings: DnsSettings, client: Arc<crate::client::Client>) -> Self {
        Self { settings, client }
    }

    /// `POST <url>/<action>` with the record, as lego's httpreq does.
    async fn httpreq(&self, url: &str, auth_file: Option<&PathBuf>, action: &str, name: &str, value: &str) -> Result<(), String> {
        let mut headers = vec![("Content-Type", "application/json".to_string())];
        if let Some(file) = auth_file {
            use base64::Engine;
            let auth = std::fs::read_to_string(file).map_err(|e| format!("cannot read {}: {e}", file.display()))?;
            headers.push(("Authorization", format!("Basic {}", base64::engine::general_purpose::STANDARD.encode(auth.trim()))));
        }
        let body = Bytes::from(json!({ "fqdn": fqdn(name), "value": value }).to_string());
        let target = format!("{}/{action}", url.trim_end_matches('/'));
        let reply = self.client.send("POST", &target, &headers, Some(body), HOOK_TIMEOUT).await.map_err(|e| format!("dns_httpreq {target}: {e}"))?;
        if reply.status >= 300 {
            return Err(format!("dns_httpreq {target}: status {}", reply.status));
        }
        Ok(())
    }

    /// One API call; the `result` of a successful answer.
    async fn call(&self, method: &str, path: &str, body: Option<Value>) -> Result<Value, String> {
        let token = self.settings.token()?;
        let mut headers = vec![("Authorization", format!("Bearer {token}")), ("Accept", "application/json".to_string())];
        if body.is_some() {
            headers.push(("Content-Type", "application/json".to_string()));
        }
        let payload = body.map(|b| Bytes::from(b.to_string()));
        let reply = self.client.send(method, &format!("{}{path}", self.settings.api), &headers, payload, API_TIMEOUT).await.map_err(|e| format!("Cloudflare API: {e}"))?;
        let status = reply.status;
        let answer = reply.json().map_err(|e| format!("Cloudflare API: {e}"))?;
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
        let mut published = Published { zone: String::new(), id: String::new(), name: name.to_string(), value: value.to_string() };
        match &self.settings.provider {
            Provider::Cloudflare => {
                let zone = self.zone_of(name).await?;
                let created = self.call("POST", &format!("/zones/{zone}/dns_records"), Some(json!({"type": "TXT", "name": name, "content": value, "ttl": 60, "comment": "koru ACME challenge"}))).await?;
                published.id = created.get("id").and_then(Value::as_str).ok_or("Cloudflare API: the new record has no id")?.to_string();
                published.zone = zone;
            }
            Provider::Exec(command) => exec(command, "present", name, value).await?,
            Provider::HttpReq { url, auth_file } => self.httpreq(url, auth_file.as_ref(), "present", name, value).await?,
        }
        if !visible(&self.settings.resolvers, name, value, VISIBLE_WITHIN).await {
            log::warn!("acme: {name} is not visible in DNS after {}s; asking the authority anyway", VISIBLE_WITHIN.as_secs());
        }
        Ok(published)
    }

    pub async fn remove(&self, record: &Published) -> Result<(), String> {
        match &self.settings.provider {
            Provider::Cloudflare => self.call("DELETE", &format!("/zones/{}/dns_records/{}", record.zone, record.id), None).await.map(|_| ()),
            Provider::Exec(command) => exec(command, "cleanup", &record.name, &record.value).await,
            Provider::HttpReq { url, auth_file } => self.httpreq(url, auth_file.as_ref(), "cleanup", &record.name, &record.value).await,
        }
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

    #[tokio::test]
    async fn the_command_is_told_what_to_do() {
        let dir = std::env::temp_dir().join(format!("koru-dns-exec-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (script, log) = (dir.join("hook.sh"), dir.join("log"));
        std::fs::write(&script, format!("#!/bin/sh\necho \"$1 $2 $3 env=$KORU_DNS_ACTION extra=$EXTRA\" >> {}\n[ \"$3\" = bad ] && {{ echo 'provider said no' >&2; exit 3; }}\nexit 0\n", log.display())).unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        let command = vec![script.display().to_string()];
        exec(&command, "present", "_acme-challenge.example.com", "abc").await.unwrap();
        exec(&command, "cleanup", "_acme-challenge.example.com.", "abc").await.unwrap();
        assert_eq!(std::fs::read_to_string(&log).unwrap(), "present _acme-challenge.example.com. abc env=present extra=\ncleanup _acme-challenge.example.com. abc env=cleanup extra=\n");
        // A failure carries the command's own words.
        let err = exec(&command, "present", "_acme-challenge.example.com", "bad").await.unwrap_err();
        assert!(err.contains("exit status: 3") && err.contains("provider said no"), "{err}");
        assert!(exec(&["/nonexistent/koru-hook".to_string()], "present", "a.example", "v").await.unwrap_err().contains("dns_exec"));
        std::fs::remove_dir_all(dir).unwrap();
    }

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
        let settings = |f: Option<&std::path::Path>| DnsSettings { provider: Provider::Cloudflare, api: CLOUDFLARE_API.into(), token_file: f.map(Into::into), resolvers: vec![] };
        std::fs::write(&file, "  abc123_-\n").unwrap();
        assert_eq!(settings(Some(&file)).token().unwrap(), "abc123_-");
        std::fs::write(&file, "two words").unwrap();
        assert!(settings(Some(&file)).token().unwrap_err().contains("not a token"));
        std::fs::remove_file(&file).unwrap();
        assert!(settings(Some(&file)).token().unwrap_err().contains("cannot read"));
    }
}
