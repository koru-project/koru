//! `[admin]`: the management API and web interface, and signing in to it.

use serde::Deserialize;

use super::server::Server;
use super::{ConfigError, RawTls, invalid};
use crate::access::mtls::ClientCa;
use crate::certs::acme::AcmeSettings;
use crate::certs::tls::TlsFiles;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RawAdmin {
    pub(super) listen: String,
    db: String,
    tls: Option<RawTls>,
    #[serde(default)]
    hosts: Vec<String>,
    #[serde(default)]
    insecure_plain_http: bool,
    client_ca: Option<String>,
    #[serde(default)]
    client_crl: Vec<String>,
    #[serde(default = "default_retention_days")]
    event_retention_days: u32,
    #[serde(default = "default_max_events")]
    max_events: u64,
    /// How many of the newest events keep their whole request (`capture`).
    #[serde(default = "default_max_captured")]
    max_captured: u64,
    oidc: Option<RawOidc>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawOidc {
    issuer: String,
    client_id: String,
    client_secret_file: Option<String>,
    redirect_url: String,
    #[serde(default = "default_scopes")]
    scopes: Vec<String>,
    #[serde(default = "default_user_claim")]
    user_claim: String,
    #[serde(default = "default_groups_claim")]
    groups_claim: String,
    #[serde(default)]
    allowed_users: Vec<String>,
    #[serde(default)]
    allowed_groups: Vec<String>,
    #[serde(default = "default_oidc_name")]
    name: String,
}

fn default_scopes() -> Vec<String> {
    ["openid", "profile", "email"].map(String::from).to_vec()
}
fn default_user_claim() -> String {
    "preferred_username".to_string()
}
fn default_groups_claim() -> String {
    "groups".to_string()
}
fn default_oidc_name() -> String {
    "single sign-on".to_string()
}

/// The path of the admin interface that the identity provider sends
/// people back to.
pub const OIDC_CALLBACK: &str = "/api/v1/auth/oidc/callback";

/// `[admin.oidc]`: sign in to the admin interface through an OpenID
/// Connect identity provider.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OidcSettings {
    /// The provider's issuer URL, without a trailing slash.
    pub issuer: String,
    pub client_id: String,
    /// Where the client secret is kept; a public client (PKCE only) without it.
    pub client_secret_file: Option<String>,
    /// This interface's callback address, as registered at the provider.
    pub redirect_url: String,
    pub scopes: Vec<String>,
    /// The claim that names the user.
    pub user_claim: String,
    pub groups_claim: String,
    /// Who may sign in: these users, or members of these groups.
    pub allowed_users: Vec<String>,
    pub allowed_groups: Vec<String>,
    /// What the sign-in button calls the provider.
    pub name: String,
}

impl OidcSettings {
    fn parse(raw: RawOidc) -> Result<Self, String> {
        let local = |url: &str| ["http://localhost", "http://127.0.0.1", "http://[::1]"].iter().any(|p| url.strip_prefix(p).is_some_and(|rest| rest.is_empty() || rest.starts_with([':', '/'])));
        let issuer = raw.issuer.trim_end_matches('/').to_string();
        if !issuer.starts_with("https://") && !local(&issuer) {
            return Err("issuer must be an https:// URL".into());
        }
        if !raw.redirect_url.starts_with("https://") && !local(&raw.redirect_url) {
            return Err("redirect_url must be an https:// URL: sign-in must not cross the network in plain text".into());
        }
        if !raw.redirect_url.ends_with(OIDC_CALLBACK) {
            return Err(format!("redirect_url must be this interface's address followed by {OIDC_CALLBACK}"));
        }
        if raw.client_id.trim().is_empty() {
            return Err("client_id must not be empty".into());
        }
        if let Some(file) = &raw.client_secret_file
            && !std::path::Path::new(file).is_file()
        {
            return Err(format!("client_secret_file: {file} is not a file"));
        }
        if !raw.scopes.iter().any(|s| s == "openid") {
            return Err("scopes must include \"openid\"".into());
        }
        if raw.allowed_users.is_empty() && raw.allowed_groups.is_empty() {
            return Err("give allowed_users or allowed_groups: without them everyone the provider knows could administer koru".into());
        }
        if raw.user_claim.is_empty() || raw.groups_claim.is_empty() || raw.name.trim().is_empty() {
            return Err("user_claim, groups_claim and name must not be empty".into());
        }
        Ok(Self { issuer, client_id: raw.client_id, client_secret_file: raw.client_secret_file, redirect_url: raw.redirect_url, scopes: raw.scopes, user_claim: raw.user_claim, groups_claim: raw.groups_claim, allowed_users: raw.allowed_users, allowed_groups: raw.allowed_groups, name: raw.name })
    }
}

fn default_retention_days() -> u32 {
    30
}
fn default_max_events() -> u64 {
    1_000_000
}
fn default_max_captured() -> u64 {
    10_000
}

/// Where the admin interface's certificate comes from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdminTls {
    /// PEM files you provide (from a public or your own authority).
    Files { cert: String, key: String },
    /// Issued and renewed over ACME, like a site's; the files live in the ACME directory.
    Acme { cert: String, key: String },
    /// Generated once by koru and kept next to the database.
    SelfSigned,
}

/// `[admin]`: the management API and web interface.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdminSettings {
    pub listen: std::net::SocketAddr,
    /// HTTPS for the admin listener; plain HTTP without it.
    pub tls: Option<AdminTls>,
    /// The names the interface is reached by (ACME and self-signed certificates).
    pub hosts: Vec<String>,
    /// Only clients with a certificate from this authority may connect.
    pub client_ca: Option<String>,
    pub client_crl: Vec<String>,
    /// SQLite database: users, sessions, events, configuration history.
    pub db: String,
    pub event_retention_days: u32,
    pub max_events: u64,
    /// Older events lose their captured request (each up to 64 KB or so).
    pub max_captured: u64,
    pub oidc: Option<OidcSettings>,
}


/// Check `[admin]`. A certificate it gets through ACME is added to `tls`.
pub(super) fn parse(admin: Option<RawAdmin>, acme: Option<&AcmeSettings>, server: &Server, tls: &mut Vec<TlsFiles>) -> Result<Option<AdminSettings>, ConfigError> {
    let Some(a) = admin else { return Ok(None) };
    let dns = acme.is_some_and(|a| a.dns.is_some());
    let listen: std::net::SocketAddr = a.listen.parse().map_err(|_| ConfigError::Invalid(format!("admin.listen: {:?} is not an ip:port address", a.listen)))?;
    if server.listen_http.iter().chain(&server.listen_https).any(|l| l.parse::<std::net::SocketAddr>().ok() == Some(listen)) {
        return invalid(format!("admin.listen: {listen} is also a proxy listener"));
    }
    if a.db.trim().is_empty() {
        return invalid("admin.db must name a file");
    }
    if a.event_retention_days == 0 || a.max_events == 0 {
        return invalid("admin: event_retention_days and max_events must be at least 1");
    }
    if let Some(bad) = a.hosts.iter().find(|h| h.is_empty() || h.contains(['/', ' ', '*'])) {
        return invalid(format!("admin.hosts: {bad:?} is not a host name"));
    }
    let admin_tls = match a.tls {
        None => {
            if !listen.ip().is_loopback() && !a.insecure_plain_http {
                return invalid("admin.listen: a non-loopback address needs admin.tls (a certificate, \"acme\" or \"self-signed\"); passwords must not cross the network in plain text");
            }
            None
        }
        Some(RawTls::Files { cert, key }) => Some(AdminTls::Files { cert, key }),
        Some(RawTls::Mode(m)) if m == "self-signed" => Some(AdminTls::SelfSigned),
        Some(RawTls::Mode(m)) if m == "acme" => {
            let Some(settings) = acme else {
                return invalid("admin.tls = \"acme\" needs a [server.acme] section with `dir`");
            };
            if a.hosts.is_empty() {
                return invalid("admin.tls = \"acme\" needs admin.hosts, the names the certificate is for");
            }
            if server.listen_http.is_empty() && !dns {
                return invalid("admin.tls = \"acme\" needs server.listen_http, which is where the authority checks the host");
            }
            let (cert, key) = settings.files_for(&a.hosts[0]);
            tls.push(TlsFiles { hosts: a.hosts.clone(), cert: cert.clone(), key: key.clone(), acme: true });
            Some(AdminTls::Acme { cert, key })
        }
        Some(RawTls::Mode(other)) => return invalid(format!("admin.tls must be \"acme\", \"self-signed\" or {{ cert = \"…\", key = \"…\" }}, not {other:?}")),
    };
    if a.client_ca.is_none() && !a.client_crl.is_empty() {
        return invalid("admin.client_crl needs admin.client_ca");
    }
    if let Some(ca) = &a.client_ca {
        if admin_tls.is_none() {
            return invalid("admin.client_ca needs admin.tls: client certificates are part of HTTPS");
        }
        ClientCa::load(ca, &a.client_crl).map_err(|e| ConfigError::Invalid(format!("admin.client_ca: {e}")))?;
    }
    if a.insecure_plain_http && admin_tls.is_some() {
        return invalid("admin: insecure_plain_http and tls contradict each other");
    }
    Ok(Some(AdminSettings { listen, tls: admin_tls, hosts: a.hosts, client_ca: a.client_ca, client_crl: a.client_crl, db: a.db, event_retention_days: a.event_retention_days, max_events: a.max_events, max_captured: a.max_captured, oidc: a.oidc.map(OidcSettings::parse).transpose().map_err(|e| ConfigError::Invalid(format!("admin.oidc: {e}")))? }))
}
