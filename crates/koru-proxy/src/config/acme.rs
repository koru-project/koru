//! `[server.acme]`: automatic certificates, the DNS provider for the
//! DNS-01 challenge, and on-demand issuing.

use std::time::Duration;

use serde::Deserialize;

use super::server::Server;
use super::{ConfigError, invalid};
use crate::certs::acme::{AcmeSettings, LETS_ENCRYPT};
use crate::certs::dns01;
use crate::certs::tls::TlsFiles;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RawAcme {
    dir: String,
    email: Option<String>,
    directory: Option<String>,
    root_cert: Option<String>,
    /// A DNS provider's name: prove control of names through DNS (DNS-01).
    dns: Option<String>,
    /// A file holding the provider's API token, for providers with one.
    dns_token_file: Option<String>,
    /// A file of `NAME=value` lines: the provider's secrets, by the names
    /// they have in the environment.
    dns_credentials_file: Option<String>,
    /// The provider's API, when it is not the usual one.
    dns_api: Option<String>,
    /// Older names of `dns_token_file` and `dns_api`.
    cloudflare_token_file: Option<String>,
    cloudflare_api: Option<String>,
    /// `dns = "exec"`: the command that publishes and removes the record.
    dns_exec: Option<Vec<String>>,
    /// `dns = "httpreq"`: the endpoint, and `user:password` for it.
    dns_httpreq: Option<String>,
    dns_httpreq_auth_file: Option<String>,
    dns_resolvers: Option<Vec<String>>,
    /// How long a published record may take to become visible, in seconds.
    dns_wait_secs: Option<u64>,
    /// Certificates not tied to one site, such as a wildcard many sites share.
    #[serde(default)]
    certificate: Vec<RawAcmeCertificate>,
    on_demand: Option<RawOnDemand>,
    /// For other services that use the certificates koru keeps.
    file_mode: Option<String>,
    group: Option<toml::Value>,
    #[serde(default)]
    hook: Vec<String>,
    notify: Option<String>,
    notify_secret_file: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawOnDemand {
    ask: String,
    #[serde(default = "default_ask_timeout")]
    ask_timeout_secs: u64,
    #[serde(default)]
    allowed_suffixes: Vec<String>,
    #[serde(default = "default_max_certificates")]
    max_certificates: usize,
    #[serde(default = "default_max_concurrent_issuance")]
    max_concurrent_issuance: usize,
    #[serde(default = "default_issue_per_hour")]
    issue_per_hour: usize,
    #[serde(default = "default_refusal_cache")]
    refusal_cache_secs: u64,
    #[serde(default = "default_challenges")]
    challenges: Vec<String>,
}


fn default_ask_timeout() -> u64 {
    3
}
fn default_max_certificates() -> usize {
    1000
}
fn default_max_concurrent_issuance() -> usize {
    4
}
fn default_issue_per_hour() -> usize {
    20
}
fn default_refusal_cache() -> u64 {
    600
}
fn default_challenges() -> Vec<String> {
    vec!["tls-alpn-01".into(), "http-01".into()]
}


impl RawOnDemand {
    fn build(self) -> Result<crate::certs::ondemand::OnDemandSettings, String> {
        let at = "server.acme.on_demand";
        if !(self.ask.starts_with("http://") || self.ask.starts_with("https://")) {
            return Err(format!("{at}.ask must be an http:// or https:// URL"));
        }
        if !(1..=30).contains(&self.ask_timeout_secs) {
            return Err(format!("{at}.ask_timeout_secs must be 1 to 30"));
        }
        if self.max_certificates == 0 || self.max_concurrent_issuance == 0 || self.issue_per_hour == 0 || self.refusal_cache_secs == 0 {
            return Err(format!("{at}: max_certificates, max_concurrent_issuance, issue_per_hour and refusal_cache_secs must be at least 1"));
        }
        let allowed_suffixes = self
            .allowed_suffixes
            .iter()
            .map(|s| crate::certs::ondemand::check_name(s.trim_start_matches('.'), &[]).map_err(|why| format!("{at}.allowed_suffixes: {s:?}: {why}")))
            .collect::<Result<Vec<_>, _>>()?;
        let challenges = self.challenges.iter().map(|c| crate::certs::ondemand::Challenge::parse(c).ok_or_else(|| format!("{at}.challenges: {c:?} is not \"tls-alpn-01\" or \"http-01\""))).collect::<Result<Vec<_>, _>>()?;
        if challenges.is_empty() {
            return Err(format!("{at}.challenges must name at least one"));
        }
        Ok(crate::certs::ondemand::OnDemandSettings {
            ask: self.ask,
            ask_timeout: Duration::from_secs(self.ask_timeout_secs),
            allowed_suffixes,
            max_certificates: self.max_certificates,
            max_concurrent_issuance: self.max_concurrent_issuance,
            issue_per_hour: self.issue_per_hour,
            refusal_cache: Duration::from_secs(self.refusal_cache_secs),
            challenges,
        })
    }
}


#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RawAcmeCertificate {
    hosts: Vec<String>,
    /// Copies of the certificate for other services.
    export: Option<crate::certs::export::RawExport>,
}


/// The DNS provider's settings: `dns` and its companions.
fn dns_settings(a: &mut RawAcme) -> Result<Option<dns01::DnsSettings>, ConfigError> {
    let resolvers = |list: Option<Vec<String>>| -> Result<Vec<std::net::SocketAddr>, ConfigError> {
        list.unwrap_or_else(|| dns01::PUBLIC_RESOLVERS.map(String::from).to_vec())
            .iter()
            .map(|r| r.parse().map_err(|_| ConfigError::Invalid(format!("server.acme.dns_resolvers: {r:?} is not an ip:port address"))))
            .collect()
    };
    // `cloudflare_token_file` and `cloudflare_api` are the older
    // names of `dns_token_file` and `dns_api`.
    if (a.cloudflare_token_file.is_some() || a.cloudflare_api.is_some()) && a.dns.as_deref() != Some("cloudflare") {
        return invalid("server.acme: cloudflare_token_file and cloudflare_api are for dns = \"cloudflare\"; other providers take dns_token_file, dns_credentials_file and dns_api");
    }
    if (a.cloudflare_token_file.is_some() && a.dns_token_file.is_some()) || (a.cloudflare_api.is_some() && a.dns_api.is_some()) {
        return invalid("server.acme: give dns_token_file or cloudflare_token_file (and dns_api or cloudflare_api), not both");
    }
    let token_file = a.dns_token_file.take().or(a.cloudflare_token_file.take());
    let api = a.dns_api.take().or(a.cloudflare_api.take()).map(|u| u.trim_end_matches('/').to_string());
    let api_keys = token_file.is_some() || a.dns_credentials_file.is_some() || api.is_some();
    let hook_keys = a.dns_exec.is_some() || a.dns_httpreq.is_some() || a.dns_httpreq_auth_file.is_some();
    for (key, file) in [("dns_token_file", &token_file), ("dns_credentials_file", &a.dns_credentials_file)] {
        if let Some(file) = file
            && !std::path::Path::new(file).is_file()
        {
            return invalid(format!("server.acme.{key}: {file} is not a file"));
        }
    }
    if api.as_deref().is_some_and(|u| !u.starts_with("https://") && !u.starts_with("http://")) {
        return invalid("server.acme.dns_api must be a URL");
    }
    if a.dns_wait_secs.is_some_and(|s| s == 0 || s > 3600) {
        return invalid("server.acme.dns_wait_secs must be from 1 to 3600");
    }
    let wait = a.dns_wait_secs.map_or(dns01::VISIBLE_WITHIN, Duration::from_secs);
    let credentials = dns01::Credentials { file: a.dns_credentials_file.take().map(Into::into), token_file: token_file.map(Into::into) };
    let name = a.dns.take();
    let dns = match name.as_deref() {
        None => {
            if api_keys || hook_keys || a.dns_resolvers.is_some() || a.dns_wait_secs.is_some() {
                return invalid("server.acme: the dns_* settings need `dns`, the name of a DNS provider");
            }
            None
        }
        Some("exec") => {
            let command = a.dns_exec.take().unwrap_or_default();
            if command.first().is_none_or(|p| p.trim().is_empty()) || api_keys || a.dns_httpreq.is_some() || a.dns_httpreq_auth_file.is_some() {
                return invalid("server.acme: dns = \"exec\" needs dns_exec = [\"/path/to/command\", …], and nothing of the other providers");
            }
            Some(dns01::DnsSettings { provider: dns01::Provider::Exec(command), api: None, credentials, resolvers: resolvers(a.dns_resolvers.take())?, wait })
        }
        Some("httpreq") => {
            let url = a.dns_httpreq.take().unwrap_or_default();
            if !(url.starts_with("http://") || url.starts_with("https://")) || api_keys || a.dns_exec.is_some() {
                return invalid("server.acme: dns = \"httpreq\" needs dns_httpreq = \"http(s)://…\", and nothing of the other providers");
            }
            if let Some(file) = &a.dns_httpreq_auth_file
                && !std::path::Path::new(file).is_file()
            {
                return invalid(format!("server.acme.dns_httpreq_auth_file: {file} is not a file"));
            }
            Some(dns01::DnsSettings { provider: dns01::Provider::HttpReq { url, auth_file: a.dns_httpreq_auth_file.take().map(Into::into) }, api: None, credentials, resolvers: resolvers(a.dns_resolvers.take())?, wait })
        }
        Some(name) => {
            let Some(provider) = dns01::Provider::named(name) else {
                return invalid(format!("server.acme.dns: {name:?} is not a supported provider (supported: {})", dns01::Provider::names().join(", ")));
            };
            if hook_keys {
                return invalid("server.acme: dns_exec and dns_httpreq are for dns = \"exec\" and \"httpreq\"");
            }
            // One token is all a provider described in a file needs; the
            // others take several secrets, by name.
            if !matches!(provider, dns01::Provider::Rest(_)) && credentials.token_file.is_some() {
                return invalid(format!("server.acme: dns = {name:?} needs more than one secret; put them in the file named by dns_credentials_file (or in the environment), not in dns_token_file"));
            }
            Some(dns01::DnsSettings { provider, api, credentials, resolvers: resolvers(a.dns_resolvers.take())?, wait })
        }
    };
    Ok(dns)
}

/// Check `[server.acme]`. With the settings come the certificates asked
/// for by themselves (`[[server.acme.certificate]]`), for [`certificates`].
pub(super) fn parse(acme: Option<RawAcme>) -> Result<Option<(AcmeSettings, Vec<RawAcmeCertificate>)>, ConfigError> {
    let Some(mut a) = acme else { return Ok(None) };
    let directory = a.directory.take().unwrap_or_else(|| LETS_ENCRYPT.to_string());
    if !directory.starts_with("https://") {
        return invalid("server.acme.directory must be an https:// URL");
    }
    if a.dir.trim().is_empty() {
        return invalid("server.acme.dir must name a directory");
    }
    let dns = dns_settings(&mut a)?;
    let certificates = std::mem::take(&mut a.certificate);
    let on_demand = a.on_demand.take().map(RawOnDemand::build).transpose().map_err(ConfigError::Invalid)?;
    let group = match &a.group {
        None => None,
        Some(toml::Value::String(g)) => Some(g.clone()),
        Some(toml::Value::Integer(n)) => Some(n.to_string()),
        Some(_) => return invalid("server.acme.group must be a group name or number"),
    };
    let files = crate::certs::acme::FilePerms::parse(a.file_mode.as_deref(), group.as_deref()).map_err(|e| ConfigError::Invalid(format!("server.acme: {e}")))?;
    if a.hook.first().is_some_and(|p| p.trim().is_empty()) {
        return invalid("server.acme.hook: the first entry is the program to run");
    }
    if a.notify.as_deref().is_some_and(|u| !(u.starts_with("http://") || u.starts_with("https://"))) {
        return invalid("server.acme.notify must be an http:// or https:// URL");
    }
    let notify_secret = match &a.notify_secret_file {
        Some(_) if a.notify.is_none() => return invalid("server.acme.notify_secret_file signs what `notify` posts; there is no `notify`"),
        Some(file) => {
            let secret = std::fs::read_to_string(file).map_err(|e| ConfigError::Invalid(format!("server.acme.notify_secret_file {file}: {e}")))?.trim().to_string();
            if secret.len() < 16 {
                return invalid(format!("server.acme.notify_secret_file {file}: a secret of at least 16 characters is needed"));
            }
            Some(secret)
        }
        None => None,
    };
    Ok(Some((AcmeSettings { dir: a.dir.into(), email: a.email, directory, root_cert: a.root_cert, dns, on_demand, files, hook: a.hook, notify: a.notify, notify_secret, exports: Vec::new() }, certificates)))
}

/// Certificates of their own: issued for these names and used by
/// whichever sites the names cover. Each is added to `tls`.
pub(super) fn certificates(certificates: &[RawAcmeCertificate], settings: &mut AcmeSettings, server: &Server, tls: &mut Vec<TlsFiles>) -> Result<(), ConfigError> {
    let dns = settings.dns.is_some();
    for (i, c) in certificates.iter().enumerate() {
        let at = format!("server.acme.certificate #{}", i + 1);
        if c.hosts.is_empty() {
            return invalid(format!("{at}: hosts must not be empty"));
        }
        if let Some(bad) = c.hosts.iter().find(|h| h.is_empty() || h.contains(['/', ' ']) || h.trim_start_matches("*.").contains('*') || *h == "*") {
            return invalid(format!("{at}: {bad:?} is not a host name"));
        }
        if !dns && c.hosts.iter().any(|h| h.contains('*')) {
            return invalid(format!("{at}: a wildcard certificate needs dns = \"cloudflare\" in [server.acme]; the HTTP challenge proves one name at a time"));
        }
        if !dns && server.listen_http.is_empty() {
            return invalid(format!("{at}: needs server.listen_http, which is where the authority checks the host (or dns = \"cloudflare\")"));
        }
        if server.listen_https.is_empty() {
            return invalid(format!("{at}: needs server.listen_https"));
        }
        let (cert, key) = settings.files_for(&c.hosts[0]);
    if let Some(export) = &c.export {
        let export = export.parse().map_err(|e| ConfigError::Invalid(format!("{at}: {e}")))?;
        if let Some((_, other)) = settings.exports.iter().find(|(_, other)| other.dir == export.dir) {
            return invalid(format!("{at}: export.dir {} is another certificate's too; each needs a directory of its own", other.dir.display()));
        }
        settings.exports.push((cert.clone(), export));
    }
        tls.push(TlsFiles { hosts: c.hosts.clone(), cert, key, acme: true });
    }
    Ok(())
}
