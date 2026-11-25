//! `[server]`: the listeners and what holds for every site.

use std::sync::Arc;
use std::time::Duration;

use serde::Deserialize;

use super::acme::RawAcme;
use super::{ConfigError, invalid};
use crate::access::policy::IpSet;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RawServer {
    #[serde(default)]
    listen_http: Vec<String>,
    #[serde(default)]
    listen_https: Vec<String>,
    threads: Option<usize>,
    #[serde(default)]
    trusted_proxies: Vec<String>,
    /// Load balancers that put the PROXY protocol header on their connections.
    #[serde(default)]
    proxy_protocol_from: Vec<String>,
    event_log: Option<String>,
    access_log: Option<String>,
    health_path: Option<String>,
    /// Where a new koru asks this one for its listening sockets
    /// (`koru run --upgrade`), and how long this one then finishes its
    /// connections.
    upgrade_socket: Option<String>,
    #[serde(default = "default_upgrade_drain")]
    upgrade_drain_secs: u64,
    /// Connections open at once: in all, and from one client address.
    /// Unset or 0: no limit.
    max_connections: Option<usize>,
    max_connections_per_client: Option<usize>,
    /// How long a client may take over the TLS handshake, and over
    /// sending a request's head. 0: no limit of koru's own.
    #[serde(default = "default_handshake_timeout")]
    handshake_timeout_secs: u64,
    #[serde(default = "default_header_timeout")]
    header_timeout_secs: u64,
    /// Prometheus metrics, at this path on the listeners, for these clients.
    metrics_path: Option<String>,
    metrics_allow: Option<Vec<String>>,
    /// Signs the browser challenge's puzzles and passes; without it a key
    /// is made at each start.
    challenge_secret_file: Option<String>,
    geoip_db: Option<String>,
    /// Shown on the page a blocked visitor gets, unless a site says otherwise.
    block_contact: Option<String>,
    /// Address lists koru fetches and refreshes, for ip_deny and rules.
    #[serde(default)]
    ip_feed: Vec<crate::access::feeds::RawFeed>,
    /// Where fetched feeds are kept, to serve at the next start before
    /// they are fetched again.
    ip_feed_dir: Option<String>,
    /// Events, and the access log if asked, to syslog too.
    syslog: Option<crate::observe::syslog::RawSyslog>,
    /// The response cache: its size, shared by the sites that use it.
    cache: Option<RawCache>,
    acme: Option<RawAcme>,
}


fn default_handshake_timeout() -> u64 {
    10
}

fn default_header_timeout() -> u64 {
    30
}

fn default_upgrade_drain() -> u64 {
    300
}


/// `[server.cache]` as written.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RawCache {
    /// How much memory the cache may use, in all.
    size: crate::web::route::RawSize,
    /// The largest answer stored.
    max_object: Option<crate::web::route::RawSize>,
}

/// `[server.cache]`, checked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CacheSettings {
    pub size: usize,
    pub max_object: usize,
}

/// `[server]`, checked; `[server.acme]` is read by `acme`.
pub(super) struct Server {
    pub listen_http: Vec<String>,
    pub listen_https: Vec<String>,
    pub threads: usize,
    pub trusted_proxies: IpSet,
    pub proxy_protocol_from: IpSet,
    pub event_log: Option<String>,
    pub access_log: Option<String>,
    pub health_path: Option<String>,
    pub upgrade_socket: Option<std::path::PathBuf>,
    pub upgrade_drain: Duration,
    pub limits: crate::net::listeners::Limits,
    pub handshake_timeout: Option<Duration>,
    pub header_timeout: Option<Duration>,
    pub metrics_path: Option<String>,
    pub metrics_allow: IpSet,
    pub challenge_key: Option<Arc<Vec<u8>>>,
    pub geoip: Option<Arc<crate::access::geo::GeoIp>>,
    pub block_contact: Option<String>,
    pub feeds: crate::access::feeds::Feeds,
    pub syslog: Option<crate::observe::syslog::Settings>,
    pub cache: Option<CacheSettings>,
}

/// Check `[server]`. `has_ports`: the file has `[[tcp]]` or `[[udp]]`
/// ports, which are listeners too.
pub(super) fn parse(raw: RawServer, has_ports: bool) -> Result<(Server, Option<RawAcme>), ConfigError> {
    if raw.listen_http.is_empty() && raw.listen_https.is_empty() && !has_ports {
        return invalid("server: at least one address is required in listen_http or listen_https (or a [[tcp]] or [[udp]] port)");
    }
    for (field, list) in [("listen_http", &raw.listen_http), ("listen_https", &raw.listen_https)] {
        for addr in list {
            if addr.parse::<std::net::SocketAddr>().is_err() {
                return invalid(format!("server.{field}: {addr:?} is not an ip:port address"));
            }
        }
    }
    if let Some(dup) = raw.listen_http.iter().find(|a| raw.listen_https.contains(a)) {
        return invalid(format!("server: {dup} is listed for both HTTP and HTTPS"));
    }
    let threads = match raw.threads {
        Some(0) => return invalid("server.threads: must be at least 1"),
        Some(n) => n,
        None => std::thread::available_parallelism().map_or(1, |n| n.get()),
    };
    if let Some(p) = &raw.health_path
        && (!p.starts_with('/') || p.len() < 2 || p.contains(['?', '#', ' ', '*']))
    {
        return invalid(format!("server.health_path: {p:?} must be a path such as /healthz"));
    }
    if raw.upgrade_socket.as_deref().is_some_and(|p| !p.starts_with('/')) {
        return invalid("server.upgrade_socket must be an absolute path, such as /run/koru/upgrade.sock");
    }
    // A Unix socket's path is limited by the kernel (108 bytes on Linux,
    // fewer elsewhere).
    if raw.upgrade_socket.as_deref().is_some_and(|p| p.len() > 100) {
        return invalid("server.upgrade_socket is too long for a Unix socket: at most 100 bytes");
    }
    if raw.upgrade_drain_secs == 0 {
        return invalid("server.upgrade_drain_secs must be at least 1");
    }
    if let Some(p) = &raw.metrics_path
        && (!p.starts_with('/') || p.len() < 2 || p.contains(['?', '#', ' ', '*']) || raw.health_path.as_ref() == Some(p))
    {
        return invalid(format!("server.metrics_path: {p:?} must be a path such as /metrics, and not the health path"));
    }
    let limits = crate::net::listeners::Limits {
        total: raw.max_connections.unwrap_or(0),
        per_client: raw.max_connections_per_client.unwrap_or(0),
        exempt: IpSet::parse(&[raw.trusted_proxies.clone(), raw.proxy_protocol_from.clone()].concat()).map_err(|e| ConfigError::Invalid(format!("server: {e}")))?,
    };
    if limits.total > 0 && limits.per_client > limits.total {
        return invalid("server.max_connections_per_client is more than server.max_connections");
    }
    let seconds = |s: u64| Some(Duration::from_secs(s)).filter(|d| !d.is_zero());
    let (handshake_timeout, header_timeout) = (seconds(raw.handshake_timeout_secs), seconds(raw.header_timeout_secs));
    let challenge_key = match &raw.challenge_secret_file {
        Some(file) => {
            let secret = std::fs::read_to_string(file).map_err(|e| ConfigError::Invalid(format!("server.challenge_secret_file {file}: {e}")))?.trim().to_string();
            if secret.len() < 32 {
                return invalid(format!("server.challenge_secret_file {file}: a secret of at least 32 characters is needed (openssl rand -hex 32)"));
            }
            Some(Arc::new(secret.into_bytes()))
        }
        None => None,
    };
    let metrics_allow = IpSet::parse(raw.metrics_allow.as_deref().unwrap_or(&["127.0.0.0/8".to_string(), "::1".to_string()])).map_err(|e| ConfigError::Invalid(format!("server.metrics_allow: {e}")))?;
    let geoip = raw.geoip_db.as_deref().map(crate::access::geo::GeoIp::open).transpose().map_err(|e| ConfigError::Invalid(format!("server.geoip_db: {e}")))?.map(Arc::new);
    if let Some(dir) = &raw.ip_feed_dir
        && !std::path::Path::new(dir).is_dir()
    {
        return invalid(format!("server.ip_feed_dir {dir}: not a directory"));
    }
    let mut feeds = crate::access::feeds::Feeds::new();
    for raw_feed in &raw.ip_feed {
        let (name, source, refresh) = raw_feed.parse().map_err(|e| ConfigError::Invalid(format!("server.{e}")))?;
        if feeds.contains_key(&name) {
            return invalid(format!("server.ip_feed {name}: declared twice"));
        }
        let feed = crate::access::feeds::Feed::declare(&name, source, refresh, raw.ip_feed_dir.as_deref().map(std::path::Path::new));
        feeds.insert(name, crate::access::feeds::Declared { feed, refresh });
    }
    let trusted_proxies = IpSet::parse(&raw.trusted_proxies).map_err(|e| ConfigError::Invalid(format!("server.trusted_proxies: {e}")))?;
    let proxy_protocol_from = IpSet::parse(&raw.proxy_protocol_from).map_err(|e| ConfigError::Invalid(format!("server.proxy_protocol_from: {e}")))?;
    let server = Server {
        listen_http: raw.listen_http,
        listen_https: raw.listen_https,
        threads,
        trusted_proxies,
        proxy_protocol_from,
        event_log: raw.event_log,
        access_log: raw.access_log,
        health_path: raw.health_path,
        upgrade_socket: raw.upgrade_socket.map(Into::into),
        upgrade_drain: Duration::from_secs(raw.upgrade_drain_secs),
        limits,
        handshake_timeout,
        header_timeout,
        metrics_path: raw.metrics_path,
        metrics_allow,
        challenge_key,
        geoip,
        block_contact: raw.block_contact,
        feeds,
        syslog: raw.syslog.as_ref().map(crate::observe::syslog::RawSyslog::parse).transpose().map_err(|e| ConfigError::Invalid(format!("server.{e}")))?,
        cache: match &raw.cache {
            None => None,
            Some(c) => {
                let size = c.size.bytes().map_err(|e| ConfigError::Invalid(format!("server.cache.size: {e}")))? as usize;
                let max_object = c.max_object.as_ref().map(crate::web::route::RawSize::bytes).transpose().map_err(|e| ConfigError::Invalid(format!("server.cache.max_object: {e}")))?.map_or((8 << 20).min(size / 4), |n| n as usize);
                if size < 1 << 20 {
                    return invalid("server.cache.size must be at least 1MB");
                }
                if max_object == 0 || max_object > size / 4 {
                    return invalid("server.cache.max_object must be more than 0 and at most a quarter of server.cache.size");
                }
                Some(CacheSettings { size, max_object })
            }
        },
    };
    Ok((server, raw.acme))
}
