//! The ACME DNS-01 challenge: prove control of a domain by publishing a
//! TXT record in it. Unlike HTTP-01 it works for wildcard certificates and
//! for names that are not reachable from the internet.
//!
//! Who publishes the record is a [`Backend`]:
//!
//! - `rest`: providers whose API is "find the zone, create a record,
//!   delete it" with a token. Each is a file in `data/dns/*.ron`; adding
//!   one of that kind is adding a file.
//! - `route53`, `gcloud`, `azure`, `ovh`: providers that sign requests or
//!   keep all values of a name in one set, each in a module of its own.
//! - `hooks`: a command of yours (`dns = "exec"`) or an HTTP endpoint of
//!   yours (`dns = "httpreq"`), as lego's providers of those names call
//!   them: any DNS provider, without koru knowing it.

pub mod azure;
pub mod credentials;
pub mod gcloud;
pub mod hooks;
pub mod ovh;
pub mod rest;
pub mod route53;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;

pub use credentials::Credentials;

/// Public resolvers asked whether the record is visible yet.
pub const PUBLIC_RESOLVERS: [&str; 2] = ["1.1.1.1:53", "8.8.8.8:53"];

/// How long one call to a provider may take.
pub(crate) const API_TIMEOUT: Duration = Duration::from_secs(20);
/// How long to wait for the record to show up before letting the
/// authority try anyway, unless `dns_wait_secs` says otherwise.
pub const VISIBLE_WITHIN: Duration = Duration::from_secs(120);

/// How the TXT record gets into DNS.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Provider {
    /// One of `data/dns/*.ron`, by name.
    Rest(String),
    Route53,
    GoogleCloud,
    Azure,
    Ovh,
    /// A command, run without a shell as
    /// `<command…> present|cleanup <fqdn.> <value>`.
    Exec(Vec<String>),
    /// An endpoint: `POST <url>/present` and `/cleanup` with
    /// `{"fqdn": "<fqdn.>", "value": "<value>"}`; `auth_file` holds
    /// `user:password` for HTTP basic authentication.
    HttpReq { url: String, auth_file: Option<PathBuf> },
}

impl Provider {
    /// The provider `dns = "<name>"` asks for; the hooks have settings of
    /// their own and are made by the configuration.
    pub fn named(name: &str) -> Option<Self> {
        match name {
            "route53" => Some(Provider::Route53),
            "gcloud" => Some(Provider::GoogleCloud),
            "azure" => Some(Provider::Azure),
            "ovh" => Some(Provider::Ovh),
            other => rest::spec(other).map(|s| Provider::Rest(s.name.clone())),
        }
    }

    /// Every name `dns` accepts, for messages.
    pub fn names() -> Vec<String> {
        let mut names: Vec<String> = rest::specs().iter().map(|s| s.name.clone()).chain(["route53", "gcloud", "azure", "ovh", "exec", "httpreq"].map(String::from)).collect();
        names.sort();
        names
    }
}

/// `dns = "…"` and its companions in `[server.acme]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsSettings {
    pub provider: Provider,
    /// The provider's API when it is not the usual one, without a
    /// trailing slash.
    pub api: Option<String>,
    /// Where the provider's secrets are read from.
    pub credentials: Credentials,
    /// Resolvers asked whether a published record is visible.
    pub resolvers: Vec<SocketAddr>,
    /// How long a record may take to become visible.
    pub wait: Duration,
}

/// The name of the TXT record that proves control of `host`
/// (`*.example.com` and `example.com` share one).
pub fn record_name(host: &str) -> String {
    format!("_acme-challenge.{}", host.trim_start_matches("*.").trim_end_matches('.').to_ascii_lowercase())
}

/// The zones a record could live in, most specific first:
/// `_acme-challenge.home.example.com` may be in `home.example.com` or `example.com`.
pub(crate) fn zone_candidates(record: &str) -> Vec<&str> {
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

/// `name` relative to `zone`: `_acme-challenge.home` for
/// `_acme-challenge.home.example.com` in `example.com`.
pub fn relative<'a>(name: &'a str, zone: &str) -> &'a str {
    name.strip_suffix(zone).map_or(name, |rest| rest.trim_end_matches('.'))
}

/// The zone among `zones` that holds `record`: the longest that is its suffix.
pub fn longest_zone<'a>(record: &str, zones: impl IntoIterator<Item = &'a str>) -> Option<&'a str> {
    zones.into_iter().filter(|z| !z.is_empty() && (record == *z || record.ends_with(&format!(".{z}")))).max_by_key(|z| z.len())
}

/// `name` fully qualified, with the final dot.
pub fn fqdn(name: &str) -> String {
    format!("{}.", name.trim_end_matches('.'))
}

/// A record we published and must take down again.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Record {
    pub name: String,
    pub value: String,
    /// The provider's name or id for the zone, and for the record where
    /// it has one.
    pub zone: String,
    pub id: String,
}

impl Record {
    pub fn new(name: &str, value: &str) -> Self {
        Self { name: name.to_string(), value: value.to_string(), ..Self::default() }
    }
}

/// What publishes and removes TXT records at one provider.
///
/// A wildcard certificate with its apex needs two values at one name at
/// the same time: `publish` adds a value and `remove` takes away that
/// value only, whatever else is there.
#[async_trait]
pub trait Backend: Send + Sync {
    async fn publish(&self, name: &str, value: &str) -> Result<Record, String>;
    async fn remove(&self, record: &Record) -> Result<(), String>;
}

/// What a backend calls its provider with.
pub struct Api {
    pub client: Arc<crate::upstreams::client::Client>,
    pub credentials: Credentials,
    /// The API to use instead of the provider's usual one.
    pub base: Option<String>,
}

impl Api {
    /// The API's address: the configured one, else `usual`.
    pub fn base<'a>(&'a self, usual: &'a str) -> &'a str {
        self.base.as_deref().unwrap_or(usual)
    }

    pub async fn send(&self, method: &str, url: &str, headers: &[(&str, String)], body: Option<String>) -> Result<crate::upstreams::client::Answer, String> {
        self.client.send(method, url, headers, body.map(Bytes::from), API_TIMEOUT).await
    }
}

/// The field at JSON pointer `pointer` as text: a string as it is, a
/// number in digits.
pub(crate) fn text_at(value: &serde_json::Value, pointer: &str) -> Option<String> {
    match value.pointer(pointer)? {
        serde_json::Value::String(s) => Some(s.clone()),
        serde_json::Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

/// `text` percent-encoded for a URL's query or a form: everything but
/// letters, digits and `-._~`.
pub(crate) fn percent(text: &str) -> String {
    text.bytes().map(|b| if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') { (b as char).to_string() } else { format!("%{b:02X}") }).collect()
}

/// Publishes and removes the TXT records, through the provider chosen.
pub struct Publisher {
    backend: Box<dyn Backend>,
    resolvers: Vec<SocketAddr>,
    wait: Duration,
}

impl Publisher {
    pub fn new(settings: DnsSettings, client: Arc<crate::upstreams::client::Client>) -> Self {
        let api = Api { client, credentials: settings.credentials, base: settings.api };
        let backend: Box<dyn Backend> = match settings.provider {
            // The name was checked when the configuration was read.
            Provider::Rest(name) => Box::new(rest::Rest { spec: rest::spec(&name).unwrap_or_else(|| &rest::specs()[0]), api }),
            Provider::Route53 => Box::new(route53::Route53 { api }),
            Provider::GoogleCloud => Box::new(gcloud::GoogleCloud { api }),
            Provider::Azure => Box::new(azure::Azure { api }),
            Provider::Ovh => Box::new(ovh::Ovh { api }),
            Provider::Exec(command) => Box::new(hooks::Exec { command }),
            Provider::HttpReq { url, auth_file } => Box::new(hooks::HttpReq { url, auth_file, api }),
        };
        Self { backend, resolvers: settings.resolvers, wait: settings.wait }
    }

    /// Publish a TXT record, and wait until public resolvers show it.
    pub async fn publish(&self, name: &str, value: &str) -> Result<Record, String> {
        let record = self.backend.publish(name, value).await?;
        if !visible(&self.resolvers, name, value, self.wait).await {
            log::warn!("acme: {name} is not visible in DNS after {}s; asking the authority anyway (dns_wait_secs gives it longer)", self.wait.as_secs());
        }
        Ok(record)
    }

    pub async fn remove(&self, record: &Record) -> Result<(), String> {
        self.backend.remove(record).await
    }

    /// Try the provider out, as `koru dns-test` does: publish two values
    /// at `host`'s challenge name (what a wildcard certificate with its
    /// apex needs), then remove them one by one. Each step is reported
    /// through `say`.
    pub async fn try_out(&self, host: &str, mut say: impl FnMut(String)) -> Result<(), String> {
        let name = record_name(host);
        let values = ["koru-dns-test-1", "koru-dns-test-2"];
        let mut published = Vec::new();
        let mut failure = None;
        for value in values {
            match self.backend.publish(&name, value).await {
                Ok(record) => {
                    say(format!("published {name} TXT {value}"));
                    published.push(record);
                }
                Err(e) => {
                    failure = Some(format!("publishing {name}: {e}"));
                    break;
                }
            }
        }
        if failure.is_none() && !self.resolvers.is_empty() {
            for value in values {
                if visible(&self.resolvers, &name, value, self.wait).await {
                    say(format!("visible in DNS: {value}"));
                } else {
                    failure = Some(format!("{name} TXT {value} did not show up in DNS within {}s (dns_wait_secs gives it longer)", self.wait.as_secs()));
                    break;
                }
            }
        }
        // Whatever happened, nothing is left behind.
        for record in &published {
            match self.backend.remove(record).await {
                Ok(()) => say(format!("removed {} TXT {}", record.name, record.value)),
                Err(e) => failure = failure.or(Some(format!("removing {}: {e}", record.name))),
            }
        }
        failure.map_or(Ok(()), Err)
    }
}

/// `koru dns-test`: try out the DNS provider of `config` on `host`, saying
/// each step on standard output. Nothing is left in the zone.
pub fn try_out(config: &crate::config::Config, host: &str) -> Result<(), String> {
    let settings = config.acme.as_ref().and_then(|a| a.dns.clone()).ok_or("no DNS provider is configured: set `dns` in [server.acme]")?;
    let host = crate::config::normalize_host(host.trim_start_matches("*."));
    if host.is_empty() || !host.contains('.') {
        return Err(format!("{host:?} is not a host name"));
    }
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().map_err(|e| e.to_string())?;
    runtime.block_on(async {
        let lookup = crate::upstreams::resolve::SystemDns::new()?;
        let client = Arc::new(crate::upstreams::client::Client::new(crate::upstreams::resolve::Resolver::new(Arc::new(lookup))));
        Publisher::new(settings, client).try_out(&host, |step| println!("{step}")).await
    })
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
    fn names_within_zones() {
        assert_eq!(relative("_acme-challenge.home.example.com", "example.com"), "_acme-challenge.home");
        assert_eq!(relative("_acme-challenge.example.com", "example.com"), "_acme-challenge");
        assert_eq!(longest_zone("_acme-challenge.a.example.com", ["example.com", "a.example.com", "other.com", "ple.com"]), Some("a.example.com"));
        assert_eq!(longest_zone("_acme-challenge.example.com", ["notexample.com", ""]), None);
        assert_eq!(fqdn("a.example."), "a.example.");
        assert_eq!(percent("a b/c=d~e"), "a%20b%2Fc%3Dd~e");
    }

    #[test]
    fn every_provider_has_a_name() {
        let names = Provider::names();
        for name in ["cloudflare", "digitalocean", "hetzner", "godaddy", "gandi", "linode", "vultr", "route53", "gcloud", "azure", "ovh", "exec", "httpreq"] {
            assert!(names.iter().any(|n| n == name), "{name} is missing from {names:?}");
        }
        assert_eq!(Provider::named("hetzner"), Some(Provider::Rest("hetzner".into())));
        assert_eq!(Provider::named("route53"), Some(Provider::Route53));
        assert_eq!(Provider::named("nope"), None);
    }
}
