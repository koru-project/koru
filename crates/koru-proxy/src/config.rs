//! The koru configuration file (TOML): parsing and validation.

use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use serde::Deserialize;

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
    server: RawServer,
    #[serde(default)]
    site: Vec<RawSite>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawServer {
    listen_http: Vec<String>,
    threads: Option<usize>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSite {
    hosts: Vec<String>,
    upstreams: Vec<String>,
    #[serde(default)]
    mode: Mode,
    #[serde(default)]
    on_error: OnError,
    #[serde(default = "default_body_limit")]
    body_inspect_limit: usize,
    #[serde(default)]
    oversize_body: OversizeBody,
    #[serde(default = "default_body_timeout")]
    body_timeout_secs: u64,
    #[serde(default = "default_threshold")]
    threshold: u32,
    #[serde(default = "default_block_status")]
    block_status: u16,
}

fn default_body_limit() -> usize {
    1 << 20
}
fn default_body_timeout() -> u64 {
    10
}
fn default_block_status() -> u16 {
    403
}
fn default_threshold() -> u32 {
    5
}

/// One backend server of a site.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Upstream {
    pub host: String,
    pub port: u16,
    pub tls: bool,
}

impl Upstream {
    fn parse(s: &str) -> Result<Self, ConfigError> {
        let uri: http::Uri =
            s.parse().map_err(|e| ConfigError::Invalid(format!("upstream {s:?}: {e}")))?;
        let tls = match uri.scheme_str() {
            Some("http") => false,
            Some("https") => true,
            _ => return invalid(format!("upstream {s:?}: must start with http:// or https://")),
        };
        let Some(host) = uri.host() else {
            return invalid(format!("upstream {s:?}: missing host"));
        };
        if !matches!(uri.path(), "" | "/") || uri.query().is_some() {
            return invalid(format!("upstream {s:?}: must not contain a path or query"));
        }
        let port = uri.port_u16().unwrap_or(if tls { 443 } else { 80 });
        Ok(Self { host: host.trim_matches(['[', ']']).to_string(), port, tls })
    }
}

/// A protected site: which hosts it answers for and how it is inspected.
#[derive(Debug)]
pub struct Site {
    pub name: String,
    pub upstreams: Vec<Upstream>,
    pub mode: Mode,
    pub on_error: OnError,
    pub body_inspect_limit: usize,
    pub oversize_body: OversizeBody,
    pub body_timeout_secs: u64,
    pub threshold: u32,
    /// HTTP status sent when a request is blocked.
    pub block_status: u16,
    next: AtomicUsize,
}

impl Site {
    /// Round-robin choice of upstream.
    pub fn pick_upstream(&self) -> &Upstream {
        let i = self.next.fetch_add(1, Ordering::Relaxed);
        &self.upstreams[i % self.upstreams.len()]
    }
}

/// Host-name routing table.
#[derive(Debug, Default)]
pub struct SiteTable {
    exact: HashMap<String, Arc<Site>>,
    /// `(".example.com", site)` for a `*.example.com` entry.
    wildcard: Vec<(String, Arc<Site>)>,
    default: Option<Arc<Site>>,
}

impl SiteTable {
    /// Find the site for a `Host` header value (port and case are ignored).
    pub fn lookup(&self, host: &str) -> Option<&Arc<Site>> {
        let host = normalize_host(host);
        if let Some(s) = self.exact.get(&host) {
            return Some(s);
        }
        // Longest suffix wins so `*.a.example.com` beats `*.example.com`.
        self.wildcard
            .iter()
            .filter(|(suffix, _)| host.len() > suffix.len() && host.ends_with(suffix.as_str()))
            .max_by_key(|(suffix, _)| suffix.len())
            .map(|(_, s)| s)
            .or(self.default.as_ref())
    }

    pub fn len(&self) -> usize {
        self.exact.len() + self.wildcard.len() + usize::from(self.default.is_some())
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Lowercase a host and drop any port, keeping IPv6 literals intact.
pub fn normalize_host(host: &str) -> String {
    let host = host.trim().trim_end_matches('.');
    let without_port = if let Some(rest) = host.strip_prefix('[') {
        rest.split(']').next().unwrap_or(rest)
    } else {
        match host.rsplit_once(':') {
            Some((h, p)) if !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) => h,
            _ => host,
        }
    };
    without_port.to_ascii_lowercase()
}

/// A validated configuration.
#[derive(Debug)]
pub struct Config {
    pub listen_http: Vec<String>,
    pub threads: usize,
    pub sites: SiteTable,
}

impl Config {
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let text = std::fs::read_to_string(path)
            .map_err(|source| ConfigError::Read { path: path.display().to_string(), source })?;
        Self::parse(&text)
    }

    pub fn parse(text: &str) -> Result<Self, ConfigError> {
        let raw: RawConfig = toml::from_str(text)?;

        if raw.server.listen_http.is_empty() {
            return invalid("server.listen_http: at least one address is required");
        }
        for addr in &raw.server.listen_http {
            if addr.parse::<std::net::SocketAddr>().is_err() {
                return invalid(format!("server.listen_http: {addr:?} is not an ip:port address"));
            }
        }
        let threads = match raw.server.threads {
            Some(0) => return invalid("server.threads: must be at least 1"),
            Some(n) => n,
            None => std::thread::available_parallelism().map_or(1, |n| n.get()),
        };
        if raw.site.is_empty() {
            return invalid("at least one [[site]] is required");
        }

        let mut sites = SiteTable::default();
        for (i, rs) in raw.site.into_iter().enumerate() {
            let label = rs.hosts.first().cloned().unwrap_or_else(|| format!("#{}", i + 1));
            if rs.hosts.is_empty() {
                return invalid(format!("site {label}: hosts must not be empty"));
            }
            if rs.upstreams.is_empty() {
                return invalid(format!("site {label}: upstreams must not be empty"));
            }
            if rs.threshold == 0 {
                return invalid(format!("site {label}: threshold must be at least 1"));
            }
            if !(400..600).contains(&rs.block_status) {
                return invalid(format!("site {label}: block_status must be a 4xx or 5xx status"));
            }
            if rs.body_timeout_secs == 0 {
                return invalid(format!("site {label}: body_timeout_secs must be at least 1"));
            }
            let upstreams =
                rs.upstreams.iter().map(|u| Upstream::parse(u)).collect::<Result<Vec<_>, _>>()?;
            let site = Arc::new(Site {
                name: label.clone(),
                upstreams,
                mode: rs.mode,
                on_error: rs.on_error,
                body_inspect_limit: rs.body_inspect_limit,
                oversize_body: rs.oversize_body,
                body_timeout_secs: rs.body_timeout_secs,
                threshold: rs.threshold,
                block_status: rs.block_status,
                next: AtomicUsize::new(0),
            });
            for h in &rs.hosts {
                let dup = || ConfigError::Invalid(format!("host {h:?} is listed in more than one site"));
                if h == "*" {
                    if sites.default.replace(site.clone()).is_some() {
                        return Err(dup());
                    }
                } else if let Some(suffix) = h.strip_prefix("*.") {
                    if suffix.is_empty() || suffix.contains('*') {
                        return invalid(format!("site {label}: bad wildcard host {h:?}"));
                    }
                    let suffix = format!(".{}", suffix.to_ascii_lowercase());
                    if sites.wildcard.iter().any(|(s, _)| *s == suffix) {
                        return Err(dup());
                    }
                    sites.wildcard.push((suffix, site.clone()));
                } else {
                    if h.is_empty() || h.contains('*') || h.contains('/') {
                        return invalid(format!("site {label}: bad host {h:?}"));
                    }
                    if sites.exact.insert(normalize_host(h), site.clone()).is_some() {
                        return Err(dup());
                    }
                }
            }
        }

        Ok(Self { listen_http: raw.server.listen_http, threads, sites })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: &str = r#"
[server]
listen_http = ["127.0.0.1:8080"]

[[site]]
hosts = ["Example.com", "*.example.com"]
upstreams = ["http://127.0.0.1:9000", "https://backend.internal"]
mode = "block"

[[site]]
hosts = ["*.api.example.com"]
upstreams = ["http://[::1]:9001"]
"#;

    #[test]
    fn parses_and_routes() {
        let c = Config::parse(BASE).unwrap();
        let s = c.sites.lookup("EXAMPLE.com:8080").unwrap();
        assert_eq!(s.mode, Mode::Block);
        assert_eq!(s.threshold, 5);
        assert_eq!(s.upstreams[1], Upstream { host: "backend.internal".into(), port: 443, tls: true });
        assert_eq!(c.sites.lookup("a.example.com").unwrap().name, "Example.com");
        assert_eq!(c.sites.lookup("x.api.example.com").unwrap().name, "*.api.example.com");
        assert_eq!(c.sites.lookup("x.api.example.com").unwrap().upstreams[0].host, "::1");
        assert!(c.sites.lookup("other.org").is_none());
        assert!(c.sites.lookup("notexample.com").is_none());
    }

    #[test]
    fn default_site_catches_unknown_hosts() {
        let c = Config::parse(
            "[server]\nlisten_http=[\"127.0.0.1:1\"]\n[[site]]\nhosts=[\"*\"]\nupstreams=[\"http://a\"]\n",
        )
        .unwrap();
        let s = c.sites.lookup("anything").unwrap();
        assert_eq!(s.mode, Mode::Detect);
        assert_eq!(s.upstreams[0].port, 80);
    }

    #[test]
    fn round_robin() {
        let c = Config::parse(BASE).unwrap();
        let s = c.sites.lookup("example.com").unwrap();
        let ports: Vec<u16> = (0..3).map(|_| s.pick_upstream().port).collect();
        assert_eq!(ports, [9000, 443, 9000]);
    }

    #[test]
    fn host_normalisation() {
        assert_eq!(normalize_host("A.B:443"), "a.b");
        assert_eq!(normalize_host("[::1]:80"), "::1");
        assert_eq!(normalize_host("a.b."), "a.b");
    }

    fn err(text: &str) -> String {
        Config::parse(text).unwrap_err().to_string()
    }

    #[test]
    fn rejects_bad_configs() {
        assert!(err("[server]\nlisten_http=[]\n").contains("at least one address"));
        assert!(err("[server]\nlisten_http=[\"localhost\"]\n").contains("ip:port"));
        assert!(err("[server]\nlisten_http=[\"127.0.0.1:1\"]\n").contains("at least one [[site]]"));
        let site = |body: &str| format!("[server]\nlisten_http=[\"127.0.0.1:1\"]\n[[site]]\n{body}");
        assert!(err(&site("hosts=[\"a\"]\nupstreams=[\"ftp://a\"]\n")).contains("http://"));
        assert!(err(&site("hosts=[\"a\"]\nupstreams=[\"http://a/path\"]\n")).contains("path"));
        assert!(err(&site("hosts=[\"a\"]\nupstreams=[\"http://a\"]\nmode=\"nope\"\n")).contains("invalid configuration"));
        assert!(err(&site("hosts=[\"a\"]\nupstreams=[\"http://a\"]\ntypo=1\n")).contains("invalid configuration"));
        assert!(err(&site("hosts=[\"a\"]\nupstreams=[\"http://a\"]\nthreshold=0\n")).contains("threshold"));
        let two = format!("{}[[site]]\nhosts=[\"A\"]\nupstreams=[\"http://b\"]\n", site("hosts=[\"a\"]\nupstreams=[\"http://a\"]\n"));
        assert!(err(&two).contains("more than one site"));
    }
}
