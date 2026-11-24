//! Koru reverse proxy: Pingora integration, configuration and logging.

pub mod acme;
pub mod auth;
pub mod blockpage;
pub mod client;
pub mod config;
pub mod dns01;
pub mod events;
pub mod files;
pub mod forward;
pub mod geo;
pub mod health;
pub mod mtls;
pub mod ondemand;
pub mod policy;
pub mod proxy;
pub mod proxyproto;
pub mod resolve;
pub mod route;
pub mod stream;
pub mod rules;
pub mod telemetry;
pub mod tls;
pub mod udp;
pub mod upstream;

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::SystemTime;

use async_trait::async_trait;
use pingora::server::configuration::ServerConf;
use pingora::server::{Server, ShutdownWatch};
use pingora::services::background::{BackgroundService, background_service};

use arc_swap::ArcSwap;
use serde::Serialize;
use tokio::sync::{Notify, mpsc, oneshot};

use crate::acme::{AcmeManager, Challenges};
use crate::config::Config;
use crate::proxy::{KoruProxy, Runtime, SharedRuntime};
use crate::telemetry::Telemetry;
use crate::tls::TlsFiles;
use crate::tls::{CertTable, SniResolver};

/// The outcome of the most recent reload.
#[derive(Debug, Clone, Serialize)]
pub struct ReloadStatus {
    /// Seconds since the epoch.
    pub at: u64,
    pub ok: bool,
    pub message: String,
    /// Settings that changed in the file but need a restart.
    pub warnings: Vec<String>,
}

/// The configuration text the proxy is running, as it was read.
#[derive(Debug, Clone)]
pub struct Applied {
    pub text: String,
    /// Seconds since the epoch.
    pub at: u64,
}

/// What an extension (the admin interface) can see and do while koru runs.
#[derive(Clone)]
pub struct Handles {
    pub config_path: Option<PathBuf>,
    pub runtime: SharedRuntime,
    pub telemetry: Arc<Telemetry>,
    /// Every site's certificate files, as last loaded.
    pub tls_sites: Arc<ArcSwap<Vec<TlsFiles>>>,
    /// The text of the configuration in force.
    pub applied: Arc<ArcSwap<Applied>>,
    pub last_reload: Arc<Mutex<Option<ReloadStatus>>>,
    /// For the calls an extension makes itself (an identity provider).
    pub http: Arc<client::Client>,
    /// On-demand TLS, when configured.
    pub on_demand: Option<Arc<ondemand::OnDemand>>,
    reload: Option<mpsc::Sender<oneshot::Sender<ReloadStatus>>>,
}

impl Handles {
    /// Re-read the configuration file and apply it, as SIGHUP does, and
    /// report the outcome. `None` when koru was started without a file.
    pub async fn reload(&self) -> Option<ReloadStatus> {
        let (tx, rx) = oneshot::channel();
        self.reload.as_ref()?.send(tx).await.ok()?;
        rx.await.ok()
    }
}

/// A background service started next to the proxy, given the handles.
pub type Extension = Box<dyn FnOnce(Handles) -> Box<dyn BackgroundService + Send + Sync>>;

struct Dyn(Box<dyn BackgroundService + Send + Sync>);

#[async_trait]
impl BackgroundService for Dyn {
    async fn start(&self, shutdown: ShutdownWatch) {
        self.0.start(shutdown).await;
    }
}

fn epoch_secs() -> u64 {
    SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).unwrap_or_default().as_secs()
}

/// Resolves upstream names once at start, so the first requests do not
/// wait and a name that does not resolve is reported at once.
struct WarmUp {
    resolver: Arc<resolve::Resolver>,
    names: Vec<String>,
}

#[async_trait]
impl BackgroundService for WarmUp {
    async fn start(&self, _shutdown: ShutdownWatch) {
        self.resolver.warm(self.names.clone()).await;
    }
}

/// Re-reads the configuration file on SIGHUP or on request.
struct Reloader {
    path: PathBuf,
    runtime: SharedRuntime,
    telemetry: Arc<Telemetry>,
    listeners: Vec<String>,
    admin: Option<config::AdminSettings>,
    certs: Option<Arc<SniResolver>>,
    on_demand: Option<Arc<ondemand::OnDemand>>,
    /// Which client certificates the HTTPS listeners ask for.
    client_certs: Arc<mtls::ListenerVerifier>,
    /// The sites' certificate files, as the ACME manager sees them.
    tls_sites: Arc<ArcSwap<Vec<TlsFiles>>>,
    acme_wake: Arc<Notify>,
    applied: Arc<ArcSwap<Applied>>,
    last: Arc<Mutex<Option<ReloadStatus>>>,
    requests: tokio::sync::Mutex<mpsc::Receiver<oneshot::Sender<ReloadStatus>>>,
}

impl Reloader {
    fn reload(&self) -> ReloadStatus {
        // Everything is prepared first and applied only if all of it loads:
        // a bad file must never take a running proxy down or half-apply.
        let mut warnings = Vec::new();
        let prepared = std::fs::read_to_string(&self.path)
            .map_err(|e| format!("cannot read {}: {e}", self.path.display()))
            .and_then(|text| Config::parse(&text).map(|c| (c, text)).map_err(|e| describe(&e)))
            .and_then(|(config, text)| {
                let listeners = listener_list(&config);
                if listeners != self.listeners {
                    warnings.push("listener addresses changed; they take effect on restart".to_string());
                }
                if config.admin != self.admin {
                    warnings.push("[admin] settings changed; they take effect on restart".to_string());
                }
                let certs = if self.certs.is_some() { Some(CertTable::load(&config.tls)?) } else { None };
                let on_demand_only = config.sites.iter().any(|s| s.on_demand_tls);
                match (config.acme.as_ref().and_then(|a| a.on_demand.clone()), &self.on_demand) {
                    (Some(settings), Some(od)) => od.set_settings(settings),
                    (Some(_), None) => warnings.push("[server.acme.on_demand] was added; it takes effect on restart".to_string()),
                    _ => {}
                }
                let client_cas = (config.client_cas.clone(), config.client_cert_required);
                let sites = config.sites.len();
                let tls_sites = config.tls.clone();
                Ok((Runtime::new(config, self.telemetry.clone())?, certs, sites, tls_sites, text, client_cas, on_demand_only))
            });
        let status = match prepared {
            Ok((runtime, certs, sites, tls_sites, text, client_cas, on_demand_only)) => {
                // Sites check certificates per request against their own
                // authority, so the listener may change first.
                if let Err(e) = self.client_certs.set(&client_cas.0, client_cas.1) {
                    warnings.push(format!("client certificates: {e}"));
                }
                match (&self.certs, certs) {
                    (Some(resolver), Some(table)) if !table.is_empty() || on_demand_only => resolver.replace(table),
                    (Some(_), _) => warnings.push("no certificate is loaded for the new configuration yet; keeping the current ones".to_string()),
                    _ => {}
                }
                // New `tls = "acme"` sites get their certificate now, not at the next hourly check.
                self.tls_sites.store(Arc::new(tls_sites));
                self.acme_wake.notify_one();
                self.runtime.store(Arc::new(runtime));
                self.applied.store(Arc::new(Applied { text, at: epoch_secs() }));
                for w in &warnings {
                    log::warn!("reload: {w}");
                }
                log::info!("reload: configuration applied ({sites} host entries)");
                ReloadStatus { at: epoch_secs(), ok: true, message: format!("configuration applied ({sites} host entries)"), warnings }
            }
            Err(e) => {
                log::error!("reload: keeping the current configuration: {e}");
                ReloadStatus { at: epoch_secs(), ok: false, message: e, warnings }
            }
        };
        *self.last.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = Some(status.clone());
        status
    }
}

/// A configuration error with its cause (TOML errors carry line and column).
pub fn describe(e: &config::ConfigError) -> String {
    match e {
        config::ConfigError::Parse(p) => format!("invalid configuration: {}", p.to_string().trim_end()),
        other => other.to_string(),
    }
}

#[async_trait]
impl BackgroundService for Reloader {
    async fn start(&self, mut shutdown: ShutdownWatch) {
        let mut hangup = match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup()) {
            Ok(s) => s,
            Err(e) => {
                log::error!("reload: cannot listen for SIGHUP: {e}");
                return;
            }
        };
        let mut requests = self.requests.lock().await;
        loop {
            tokio::select! {
                _ = shutdown.changed() => return,
                got = hangup.recv() => match got {
                    Some(()) => {
                        self.reload();
                    }
                    None => return,
                },
                Some(reply) = requests.recv() => {
                    let _ = reply.send(self.reload());
                }
            }
        }
    }
}

/// Every address koru listens on, as text: a change needs a restart.
fn listener_list(config: &Config) -> Vec<String> {
    let ports = config.tcp.iter().map(|t| format!("tcp {}", t.listen)).chain(config.udp.iter().map(|u| format!("udp {}", u.listen)));
    config.listen_http.iter().chain(&config.listen_https).cloned().chain(ports).collect()
}

/// Start the proxy and serve until the process is signalled. Never returns.
///
/// With `config_path`, SIGHUP re-reads that file and applies it without
/// dropping connections. `extensions` run as background services beside it.
pub fn run(config: Config, config_path: Option<PathBuf>, extensions: Vec<Extension>) -> Result<std::convert::Infallible, String> {
    // Load certificates before anything is bound, so a bad file is an
    // ordinary start-up error.
    // Also without HTTPS listeners when ACME has certificates to keep (the
    // admin interface's): the ACME manager works through the resolver.
    let certs = if config.listen_https.is_empty() && !config.tls.iter().any(|t| t.acme) { None } else { Some(Arc::new(SniResolver::new(CertTable::load(&config.tls)?))) };
    let text = match &config_path {
        Some(p) => std::fs::read_to_string(p).map_err(|e| format!("cannot read {}: {e}", p.display()))?,
        None => String::new(),
    };

    let conf = ServerConf {
        threads: config.threads,
        // On SIGTERM: stop accepting at once, then give in-flight requests
        // this long to finish. Pingora's defaults add up to several minutes.
        grace_period_seconds: Some(0),
        graceful_shutdown_timeout_seconds: Some(15),
        ..ServerConf::default()
    };
    let mut server = Server::new_with_opt_and_conf(None, conf);
    server.bootstrap();

    let listen_http = config.listen_http.clone();
    let listeners = listener_list(&config);
    let udp_routes = config.udp.clone();
    let listen_https = config.listen_https.clone();
    let admin = config.admin.clone();
    let client_cas = (config.client_cas.clone(), config.client_cert_required);
    let tls_sites = Arc::new(ArcSwap::from_pointee(config.tls.clone()));
    let acme_settings = config.acme.clone().filter(|_| config.tls.iter().any(|t| t.acme));
    let on_demand_settings = config.acme.as_ref().and_then(|a| a.on_demand.clone().map(|o| (a.clone(), o)));
    let challenges = Arc::new(Challenges::default());
    let acme_wake = Arc::new(Notify::new());
    let telemetry = Arc::new(Telemetry::default());
    let resolver = resolve::Resolver::new(Arc::new(resolve::SystemDns::new()?));
    let upstream_names = config.upstream_names.clone();
    let proxy = KoruProxy::new(Runtime::new(config, telemetry.clone())?, challenges.clone(), resolver.clone());
    let runtime = proxy.handle();
    // One handler for every listener: on the HTTPS ports it first decides
    // between pass-through (`[[stream]]`) and koru's own TLS.
    let client_certs = Arc::new(mtls::ListenerVerifier::default());
    client_certs.set(&client_cas.0, client_cas.1)?;
    let acceptor = match &certs {
        Some(resolver) if !listen_https.is_empty() => {
            // The callback keeps each client's certificate for the per-site check.
            let mut settings = pingora::listeners::tls::TlsSettings::with_callbacks(Box::new(mtls::KeepPeerCert)).map_err(|e| e.to_string())?;
            settings.set_cert_resolver(resolver.clone());
            settings.set_client_cert_verifier(client_certs.clone());
            settings.enable_h2();
            Some(settings.build())
        }
        _ => None,
    };
    let https = listen_https.iter().filter_map(|a| a.parse().ok()).collect();
    let http = Arc::new(client::Client::new(resolver.clone()));
    // On-demand TLS: certificates for names as they are asked for.
    let alpn = Arc::new(acme::AlpnChallenges::default());
    let on_demand = match (&on_demand_settings, &certs) {
        (Some((acme, settings)), Some(sni)) if !listen_https.is_empty() => {
            let issuer = acme::OnDemandIssuer {
                settings: acme.clone(),
                http: challenges.clone(),
                alpn: alpn.clone(),
                http_listening: !listen_http.is_empty(),
                https_listening: true,
                account: tokio::sync::Mutex::new(None),
            };
            // What happened goes to the event log, as `tls-…` events.
            let events = runtime.clone();
            let notify: ondemand::Notify = Arc::new(move |what: &str, name: &str, detail: &str| {
                events.load().events.write(serde_json::json!({
                    "event_id": uuid::Uuid::new_v4().simple().to_string(),
                    "action": format!("tls-{what}"),
                    "site": "on-demand",
                    "host": name,
                    "reason": if detail.is_empty() { format!("certificate {what}") } else { detail.to_string() },
                    "score": 0,
                }));
            });
            let od = ondemand::OnDemand::new(settings.clone(), &acme.dir, Arc::new(ondemand::HttpAsk(http.clone())), Arc::new(issuer), notify);
            sni.set_on_demand(od.clone());
            log::info!("on-demand TLS: names are checked with {}; certificates are kept in {}", settings.ask, acme.dir.join("on-demand").display());
            Some(od)
        }
        _ => None,
    };
    let router = stream::Router {
        http: Arc::new(pingora::proxy::http_proxy(&server.configuration, proxy)),
        https,
        acceptor,
        runtime: runtime.clone(),
        resolver: resolver.clone(),
        certs: certs.clone(),
        on_demand: on_demand.clone(),
        alpn,
        stream_tls: certs.clone().map(stream::stream_acceptor),
    };
    let mut service = pingora::services::listening::Service::new("koru".to_string(), router);
    for addr in &listen_http {
        log::info!("listening on http://{addr}");
        service.add_tcp(addr);
    }
    for addr in &listen_https {
        log::info!("listening on https://{addr}");
        service.add_tcp(addr);
    }
    for t in &runtime.load().tcp {
        log::info!("listening on tcp://{} (to {})", t.listen, t.target);
        service.add_tcp(&t.listen.to_string());
    }
    server.add_service(service);

    let applied = Arc::new(ArcSwap::from_pointee(Applied { text, at: epoch_secs() }));
    let last_reload = Arc::new(Mutex::new(None));
    let mut reload_tx = None;
    if let Some(path) = &config_path {
        let (tx, rx) = mpsc::channel(4);
        reload_tx = Some(tx);
        let listeners = listeners.clone();
        server.add_service(background_service(
            "config reload",
            Reloader {
                path: path.clone(),
                runtime: runtime.clone(),
                telemetry: telemetry.clone(),
                listeners,
                admin,
                certs: certs.clone(),
                on_demand: on_demand.clone(),
                client_certs: client_certs.clone(),
                tls_sites: tls_sites.clone(),
                acme_wake: acme_wake.clone(),
                applied: applied.clone(),
                last: last_reload.clone(),
                requests: tokio::sync::Mutex::new(rx),
            },
        ));
    }
    if let Some(od) = &on_demand {
        server.add_service(background_service("on-demand renewal", ondemand::Renewer(od.clone())));
    }
    if let (Some(settings), Some(resolver)) = (acme_settings, certs) {
        log::info!("acme: certificates from {} are kept in {}", settings.directory, settings.dir.display());
        let dns = settings.dns.clone().map(|dns| dns01::Cloudflare::new(dns, http.clone()));
        server.add_service(background_service("acme", AcmeManager { settings, sites: tls_sites.clone(), resolver, challenges, wake: acme_wake, dns, http: http.clone() }));
    }
    if !udp_routes.is_empty() {
        server.add_service(background_service("udp", udp::UdpService::bind(&udp_routes, runtime.clone(), resolver.clone())?));
    }
    server.add_service(background_service("health checks", upstream::Checker { runtime: runtime.clone(), resolver: resolver.clone() }));
    if !upstream_names.is_empty() {
        server.add_service(background_service("dns warm-up", WarmUp { resolver, names: upstream_names }));
    }
    let handles = Handles { config_path, runtime, telemetry, tls_sites, applied, last_reload, http, on_demand, reload: reload_tx };
    for ext in extensions {
        server.add_service(background_service("extension", Dyn(ext(handles.clone()))));
    }
    server.run_forever()
}
