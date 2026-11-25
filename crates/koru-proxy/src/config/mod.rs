//! The koru configuration file (TOML): parsing and validation.
//!
//! One module per part of the file, each holding the part as written
//! (`Raw…`), as run, and the checks that turn one into the other:
//! `server` (`[server]`), `acme` (`[server.acme]`), `admin` (`[admin]`),
//! `site` (`[[site]]`). Routes, streams and ports are read by the modules
//! that run them (`web::route`, `net::stream`). This module puts the
//! parts together and checks what holds between them.

mod acme;
mod admin;
mod server;
mod site;
#[cfg(test)]
mod tests;

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use serde::Deserialize;

use crate::access::mtls::ClientCa;
use crate::access::policy::IpSet;
use crate::certs::acme::AcmeSettings;
use crate::certs::tls::TlsFiles;
pub use crate::upstreams::pool::Upstream;

pub use admin::{AdminSettings, AdminTls, OIDC_CALLBACK, OidcSettings};
pub use server::CacheSettings;
pub use site::{RawRateLimit, RawRateLimits, Site, SiteTable, normalize_host};

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("cannot read {path}: {source}")]
    Read { path: String, source: std::io::Error },
    #[error("invalid configuration")]
    Parse(#[from] toml::de::Error),
    #[error("{0}")]
    Invalid(String),
}

fn invalid<T>(msg: impl Into<String>) -> Result<T, ConfigError> {
    Err(ConfigError::Invalid(msg.into()))
}

/// What the proxy does with the engine's verdict for a site.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    /// Forward without inspecting.
    Off,
    /// Inspect and log, never block.
    #[default]
    Detect,
    /// Inspect and reject attacks.
    Block,
}

/// What to do when the engine itself fails on a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum OnError {
    #[default]
    Pass,
    Block,
}

/// What to do with a body whose declared length exceeds the inspection limit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum OversizeBody {
    /// Forward it; only the headers and URL are inspected.
    #[default]
    Pass,
    /// Reject with 413.
    Reject,
}


#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawConfig {
    server: server::RawServer,
    admin: Option<admin::RawAdmin>,
    #[serde(default)]
    site: Vec<site::RawSite>,
    #[serde(default)]
    stream: Vec<crate::net::stream::RawStream>,
    #[serde(default)]
    tcp: Vec<crate::net::stream::RawPort>,
    #[serde(default)]
    udp: Vec<crate::net::stream::RawPort>,
}


/// `tls = { cert = "…", key = "…" }` or `tls = "acme"`.
#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub(crate) enum RawTls {
    Files {
        cert: String,
        key: String,
    },
    Mode(String),
}


/// Whether a certificate entry is the admin interface's own.
fn admin_hosts_only(t: &TlsFiles, admin: &Option<AdminSettings>) -> bool {
    matches!(admin, Some(AdminSettings { tls: Some(AdminTls::Acme { cert, .. }), .. }) if *cert == t.cert)
}


/// A validated configuration.
#[derive(Debug)]
pub struct Config {
    pub listen_http: Vec<String>,
    pub listen_https: Vec<String>,
    /// Certificate files of the sites that have them.
    pub tls: Vec<TlsFiles>,
    /// Automatic certificates, when any site asks for them.
    pub acme: Option<AcmeSettings>,
    pub threads: usize,
    /// Proxies in front of koru whose `X-Forwarded-For` is believed.
    pub trusted_proxies: IpSet,
    /// Connections from these must start with a PROXY protocol header,
    /// which gives the client's address.
    pub proxy_protocol_from: IpSet,
    /// File that receives one JSON line per event; the process log if unset.
    pub event_log: Option<String>,
    /// File that receives one JSON line per request; none if unset.
    pub access_log: Option<String>,
    /// A path that answers "koru is up" on every listener and host.
    pub health_path: Option<String>,
    /// The Unix socket for upgrades without dropped connections, and how
    /// long a replaced koru finishes its connections.
    pub upgrade_socket: Option<std::path::PathBuf>,
    pub upgrade_drain: Duration,
    /// How many connections are taken, and how slow one may be.
    pub limits: crate::net::listeners::Limits,
    pub handshake_timeout: Option<Duration>,
    pub header_timeout: Option<Duration>,
    /// Where metrics are served, and to whom (the machine itself unless set).
    pub metrics_path: Option<String>,
    pub metrics_allow: IpSet,
    /// Signs the browser challenge, when the configuration names a secret.
    pub challenge_key: Option<Arc<Vec<u8>>>,
    /// Which country an address is in, when a database is configured.
    pub geoip: Option<Arc<crate::access::geo::GeoIp>>,
    pub sites: SiteTable,
    /// Site names in file order.
    pub site_names: Vec<String>,
    /// The authorities sites take client certificates from, for the HTTPS
    /// listeners to ask for; and whether every site requires one.
    pub client_cas: Vec<Arc<ClientCa>>,
    pub client_cert_required: bool,
    /// Upstream host names (not addresses), to resolve ahead of use.
    pub upstream_names: Vec<String>,
    /// Server names on the HTTPS ports that are passed through undecrypted.
    pub streams: Vec<crate::net::stream::StreamRoute>,
    /// Ports of their own forwarded whole: TCP and UDP.
    pub tcp: Vec<crate::net::stream::PortRoute>,
    pub udp: Vec<crate::net::stream::PortRoute>,
    pub admin: Option<AdminSettings>,
    /// The IP feeds declared, by name.
    pub feeds: crate::access::feeds::Feeds,
    /// Where events (and the access log, if asked) also go.
    pub syslog: Option<crate::observe::syslog::Settings>,
    /// The response cache, when there is one.
    pub cache: Option<server::CacheSettings>,
}


impl Config {
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let text = std::fs::read_to_string(path).map_err(|source| ConfigError::Read { path: path.display().to_string(), source })?;
        Self::parse(&text)
    }

    pub fn parse(text: &str) -> Result<Self, ConfigError> {
        let raw: RawConfig = toml::from_str(text)?;
        let (server, raw_acme) = server::parse(raw.server, !raw.tcp.is_empty() || !raw.udp.is_empty())?;
        if raw.site.is_empty() && raw.stream.is_empty() && raw.tcp.is_empty() && raw.udp.is_empty() {
            return invalid("at least one [[site]] is required");
        }
        use crate::net::stream::{PortRoute, Transport};
        let tcp = raw.tcp.into_iter().enumerate().map(|(i, r)| PortRoute::parse(r, Transport::Tcp).map_err(|e| ConfigError::Invalid(format!("tcp #{}: {e}", i + 1)))).collect::<Result<Vec<_>, _>>()?;
        let udp = raw.udp.into_iter().enumerate().map(|(i, r)| PortRoute::parse(r, Transport::Udp).map_err(|e| ConfigError::Invalid(format!("udp #{}: {e}", i + 1)))).collect::<Result<Vec<_>, _>>()?;
        // A TCP port is used once: by the HTTP listeners, the admin, or one [[tcp]].
        let overlaps = |a: std::net::SocketAddr, b: std::net::SocketAddr| a.port() == b.port() && (a.ip() == b.ip() || a.ip().is_unspecified() || b.ip().is_unspecified());
        let mut taken: Vec<(String, std::net::SocketAddr)> = server.listen_http.iter().chain(&server.listen_https).filter_map(|l| l.parse().ok().map(|a| (format!("listener {l}"), a))).collect();
        if let Some(a) = raw.admin.as_ref().and_then(|a| a.listen.parse().ok()) {
            taken.push(("admin.listen".into(), a));
        }
        for t in &tcp {
            if let Some((what, _)) = taken.iter().find(|(_, a)| overlaps(*a, t.listen)) {
                return invalid(format!("tcp {}: {} is already used by {what}", t.name, t.listen));
            }
            taken.push((format!("tcp {}", t.name), t.listen));
        }
        for (i, u) in udp.iter().enumerate() {
            if let Some(other) = udp[..i].iter().find(|o| overlaps(o.listen, u.listen)) {
                return invalid(format!("udp {}: {} is already used by udp {}", u.name, u.listen, other.name));
            }
        }
        let mut streams = Vec::new();
        for (i, rs) in raw.stream.into_iter().enumerate() {
            streams.push(crate::net::stream::StreamRoute::parse(rs).map_err(|e| ConfigError::Invalid(format!("stream #{}: {e}", i + 1)))?);
        }
        if !streams.is_empty() && server.listen_https.is_empty() {
            return invalid("[[stream]] needs server.listen_https: connections are told apart by the name in their TLS hello");
        }

        let mut gathered = site::Gathered { every_site_requires: true, ..Default::default() };
        let acme = match acme::parse(raw_acme)? {
            Some((mut settings, certificates)) => {
                acme::certificates(&certificates, &mut settings, &server, &mut gathered.tls)?;
                Some(settings)
            }
            None => None,
        };
        let admin = admin::parse(raw.admin, acme.as_ref(), &server, &mut gathered.tls)?;

        let detectors = koru_engine::Engine::new().detector_names();
        let world = site::World { server: &server, acme: acme.as_ref(), dns: acme.as_ref().is_some_and(|a| a.dns.is_some()), detectors: &detectors };
        let mut sites = SiteTable::default();
        let mut site_names = Vec::new();
        for (i, rs) in raw.site.into_iter().enumerate() {
            let (site, hosts) = site::build(rs, i, &world, &mut gathered)?;
            site_names.push(site.name.clone());
            sites.add(&site, &hosts)?;
        }
        let dns01 = world.dns;
        let site::Gathered { mut tls, cas: loaded_cas, every_site_requires, mut upstream_names, .. } = gathered;

        if let Some(AdminSettings { tls: Some(AdminTls::Acme { .. }), hosts, .. }) = &admin
            && let Some(h) = hosts.iter().find(|h| sites.has_host(h))
        {
            return invalid(format!("admin.hosts: {h:?} is also a site's host; give the admin interface a name of its own"));
        }
        // A stream koru ends the TLS of needs a certificate like a site.
        for (i, st) in streams.iter().enumerate() {
            let at = format!("stream #{}", i + 1);
            match &st.tls {
                None => {}
                Some(crate::net::stream::StreamTls::Files { cert, key }) => tls.push(TlsFiles { hosts: st.hosts.clone(), cert: cert.clone(), key: key.clone(), acme: false }),
                Some(crate::net::stream::StreamTls::Acme) => {
                    let Some(settings) = acme.as_ref() else {
                        return invalid(format!("{at}: tls = \"acme\" needs a [server.acme] section with `dir`"));
                    };
                    if let Some(bad) = st.hosts.iter().find(|h| h.contains('*')).filter(|_| !dns01) {
                        return invalid(format!("{at}: tls = \"acme\" cannot cover the wildcard host {bad:?}; list the names, use certificate files, or set dns = \"cloudflare\" in [server.acme]"));
                    }
                    if server.listen_http.is_empty() && !dns01 {
                        return invalid(format!("{at}: tls = \"acme\" needs server.listen_http, which is where the authority checks the host"));
                    }
                    let (cert, key) = settings.files_for(&st.hosts[0]);
                    tls.push(TlsFiles { hosts: st.hosts.clone(), cert, key, acme: true });
                }
            }
        }
        if let Some(name) = streams.iter().flat_map(|s| s.names()).find(|n| sites.has_host(n)) {
            return invalid(format!("{name:?} is both a [[stream]] host and a site's: a connection is passed through or handled here, not both"));
        }
        for name in streams.iter().filter_map(|s| s.host_name()).chain(tcp.iter().chain(&udp).filter_map(|p| p.target.host_name())) {
            if !upstream_names.iter().any(|n| n == name) {
                upstream_names.push(name.to_string());
            }
        }
        if !server.listen_https.is_empty() && streams.is_empty() && !tls.iter().any(|t| !admin_hosts_only(t, &admin)) && !sites.iter().any(|s| s.on_demand_tls) {
            return invalid("server.listen_https is set but no site has a `tls = { cert, key }`, \"acme\" or \"on-demand\" entry");
        }
        Ok(Self {
            listen_http: server.listen_http,
            listen_https: server.listen_https,
            tls,
            acme,
            threads: server.threads,
            trusted_proxies: server.trusted_proxies,
            proxy_protocol_from: server.proxy_protocol_from,
            event_log: server.event_log,
            access_log: server.access_log,
            health_path: server.health_path,
            upgrade_socket: server.upgrade_socket,
            upgrade_drain: server.upgrade_drain,
            limits: server.limits,
            handshake_timeout: server.handshake_timeout,
            header_timeout: server.header_timeout,
            metrics_path: server.metrics_path,
            metrics_allow: server.metrics_allow,
            challenge_key: server.challenge_key,
            geoip: server.geoip,
            sites,
            site_names,
            upstream_names,
            streams,
            tcp,
            udp,
            client_cert_required: every_site_requires && !loaded_cas.is_empty(),
            client_cas: loaded_cas.into_iter().map(|(_, ca)| ca).collect(),
            admin,
            feeds: server.feeds,
            syslog: server.syslog,
            cache: server.cache,
        })
    }
}
