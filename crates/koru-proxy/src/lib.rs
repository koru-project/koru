//! Koru reverse proxy: Pingora integration, configuration and logging.

pub mod acme;
pub mod auth;
pub mod balance;
pub mod ban;
pub mod blockpage;
pub mod challenge;
pub mod client;
pub mod config;
pub mod dns01;
pub mod events;
pub mod files;
pub mod forward;
pub mod geo;
pub mod health;
pub mod listeners;
pub mod mtls;
pub mod ondemand;
pub mod policy;
pub mod proxy;
pub mod proxyproto;
pub mod resolve;
pub mod retry;
pub mod route;
pub mod stream;
pub mod rules;
pub mod telemetry;
pub mod tls;
pub mod udp;
pub mod upgrade;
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
    /// Upgrades without dropped connections, when `upgrade_socket` is set:
    /// an extension with a listener of its own offers it here, and stops
    /// accepting on it when `retiring()` turns true.
    pub upgrade: Option<Arc<upgrade::Upgrades>>,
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
    /// What koru listens on: changed with the configuration.
    tcp: Arc<listeners::Bound<std::net::TcpListener>>,
    udp: Arc<listeners::Bound<std::net::UdpSocket>>,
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
                // New addresses are bound here, before anything changes: a
                // port in use refuses the whole reload.
                let tcp = self.tcp.prepare(&tcp_addresses(&config)?)?;
                let udp = self.udp.prepare(&udp_addresses(&config))?;
                if config.admin != self.admin {
                    warnings.push("[admin] settings changed; they take effect on restart".to_string());
                }
                let certs = if self.certs.is_some() { Some(CertTable::load(&config.tls)?) } else { None };
                // An empty table is right when nothing asks for a certificate
                // (or only on-demand sites do); it is a sign of trouble only
                // when certificates are expected and none could be loaded.
                let on_demand_only = config.sites.iter().any(|s| s.on_demand_tls) || config.tls.is_empty();
                match (config.acme.as_ref().and_then(|a| a.on_demand.clone()), &self.on_demand) {
                    (Some(settings), Some(od)) => od.set_settings(settings),
                    (Some(_), None) => warnings.push("[server.acme.on_demand] was added; it takes effect on restart".to_string()),
                    _ => {}
                }
                listeners::GATE.set(config.limits.clone());
                let client_cas = (config.client_cas.clone(), config.client_cert_required);
                let sites = config.sites.len();
                let tls_sites = config.tls.clone();
                Ok((Runtime::new(config, self.telemetry.clone())?, certs, sites, tls_sites, text, client_cas, on_demand_only, tcp, udp))
            });
        let status = match prepared {
            Ok((runtime, certs, sites, tls_sites, text, client_cas, on_demand_only, tcp, udp)) => {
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
                // The configuration first, so a new listener's first
                // connection already finds its site or port.
                self.tcp.commit(tcp);
                self.udp.commit(udp);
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

/// The TCP addresses a configuration listens on: HTTP, HTTPS and `[[tcp]]`.
fn tcp_addresses(config: &Config) -> Result<Vec<std::net::SocketAddr>, String> {
    let mut out = Vec::new();
    for l in config.listen_http.iter().chain(&config.listen_https) {
        out.push(l.parse().map_err(|_| format!("listener {l:?} is not an ip:port address"))?);
    }
    out.extend(config.tcp.iter().map(|t| t.listen));
    Ok(out)
}

/// The `[[udp]]` addresses a configuration listens on.
fn udp_addresses(config: &Config) -> Vec<std::net::SocketAddr> {
    config.udp.iter().map(|u| u.listen).collect()
}

/// Start the proxy and serve until the process is signalled. Never returns.
///
/// With `config_path`, SIGHUP re-reads that file and applies it without
/// dropping connections. `extensions` run as background services beside it.
pub fn run(config: Config, config_path: Option<PathBuf>, extensions: Vec<Extension>) -> Result<std::convert::Infallible, String> {
    run_with(config, config_path, extensions, None)
}

/// The same, taking over from a running koru the sockets in `inherited`
/// (`koru run --upgrade`; see `upgrade`).
pub fn run_with(config: Config, config_path: Option<PathBuf>, extensions: Vec<Extension>, inherited: Option<upgrade::Inherited>) -> Result<std::convert::Infallible, String> {
    let mut inherited = inherited.unwrap_or_default();
    // Load certificates before anything is bound, so a bad file is an
    // ordinary start-up error.
    // Always, even with no HTTPS listener yet: a reload may add one, and
    // the ACME manager works through the resolver.
    let certs = Some(Arc::new(SniResolver::new(CertTable::load(&config.tls)?)));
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
    // Bound before anything else starts, so a port in use is an ordinary
    // start-up error.
    let tcp_bound = listeners::Bound::<std::net::TcpListener>::new();
    tcp_bound.commit(tcp_bound.prepare_with(&tcp_addresses(&config)?, &mut inherited.tcp)?);
    let udp_bound = listeners::Bound::<std::net::UdpSocket>::new();
    udp_bound.commit(udp_bound.prepare_with(&udp_addresses(&config), &mut inherited.udp)?);
    // Upgrades: this koru can be taken over from in its turn, once the one
    // before it (if any) has let go of the socket.
    let connections = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let (go, may_serve) = std::sync::mpsc::channel();
    let upgrades = config.upgrade_socket.clone().map(|path| upgrade::Upgrades::new(path, config.upgrade_drain, tcp_bound.clone(), udp_bound.clone(), connections.clone()));
    if let Some(u) = upgrades.clone() {
        std::thread::Builder::new().name("koru-upgrade".into()).spawn(move || u.serve(may_serve)).map_err(|e| e.to_string())?;
    }
    let respawn = upgrades.as_ref().and_then(|_| upgrade::Respawn::capture());
    let old_koru = inherited.connection();
    let started: Box<dyn FnOnce() + Send> = Box::new(move || {
        upgrade::Inherited::finish(old_koru);
        upgrade::notify_systemd();
        let _ = go.send(());
    });
    let threads = config.threads;
    let listen_https = config.listen_https.clone();
    let admin = config.admin.clone();
    let client_cas = (config.client_cas.clone(), config.client_cert_required);
    let tls_sites = Arc::new(ArcSwap::from_pointee(config.tls.clone()));
    let acme_settings = config.acme.clone().filter(|_| config.tls.iter().any(|t| t.acme));
    // `[server.acme]` whatever uses it: configured sites, on-demand names.
    let acme_store = config.acme.clone();
    listeners::GATE.set(config.limits.clone());
    let on_demand_settings = config.acme.as_ref().and_then(|a| a.on_demand.clone().map(|o| (a.clone(), o)));
    // Challenge answers are also kept in the certificate store, for koru
    // instances that share it.
    let challenges = Arc::new(match &config.acme {
        Some(acme) => Challenges::in_store(&acme.dir),
        None => Challenges::default(),
    });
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
        Some(resolver) => {
            // The callback keeps each client's certificate for the per-site check.
            let mut settings = pingora::listeners::tls::TlsSettings::with_callbacks(Box::new(mtls::KeepPeerCert)).map_err(|e| e.to_string())?;
            settings.set_cert_resolver(resolver.clone());
            settings.set_client_cert_verifier(client_certs.clone());
            settings.enable_h2();
            Some(settings.build())
        }
        _ => None,
    };
    let http = Arc::new(client::Client::new(resolver.clone()));
    // On-demand TLS: certificates for names as they are asked for.
    let alpn = Arc::new(match &acme_store {
        Some(acme) => acme::AlpnChallenges::in_store(&acme.dir),
        None => acme::AlpnChallenges::default(),
    });
    let notifier = acme_store.as_ref().and_then(|acme| acme::Notifier::new(acme, http.clone()));
    let on_demand = match (&on_demand_settings, &certs) {
        (Some((acme, settings)), Some(sni)) if !listen_https.is_empty() => {
            let issuer = acme::OnDemandIssuer {
                settings: acme.clone(),
                http: challenges.clone(),
                alpn: alpn.clone(),
                http_listening: !listen_http.is_empty(),
                https_listening: true,
                account: tokio::sync::Mutex::new(None),
                ari: acme::Ari::default(),
            };
            // What happened goes to the event log, as `tls-…` events.
            let events = runtime.clone();
            let (notifier, store) = (notifier.clone(), acme.dir.join("on-demand"));
            let notify: ondemand::Notify = Arc::new(move |what: &str, name: &str, detail: &str| {
                // And to `notify`, what a backend shows next to a custom
                // domain: its certificate is there, renewed, gone, or failing.
                if let Some(notifier) = &notifier
                    && matches!(what, "issued" | "renewed" | "dropped" | "failed")
                {
                    let not_after = acme::validity(&store.join(format!("{name}.crt")).to_string_lossy())
                        .map(|(left, _)| std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64) + left);
                    notifier.send(serde_json::json!({ "event": what, "on_demand": true, "name": name, "hosts": [name], "not_after": not_after, "detail": detail }));
                }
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
        http: Arc::new({
            let mut http = pingora::proxy::http_proxy(&server.configuration, proxy);
            // An HTTP/2 connection with nothing on it is closed after three
            // minutes (Pingora keeps one open for ever unless told).
            let mut options = pingora::apps::HttpServerOptions::default();
            options.h2_idle_timeout = Some(std::time::Duration::from_secs(180));
            http.server_options = Some(options);
            http
        }),
        acceptor,
        runtime: runtime.clone(),
        resolver: resolver.clone(),
        certs: certs.clone(),
        on_demand: on_demand.clone(),
        alpn,
        stream_tls: certs.clone().map(stream::stream_acceptor),
    };
    // koru accepts connections itself (see `listeners`): Pingora's own
    // listening service binds once, at start, and a reload could not add
    // or remove a port.
    let mut accepting = background_service("koru", listeners::TcpService { bound: tcp_bound.clone(), app: Arc::new(router), connections, started: Mutex::new(Some(started)) });
    accepting.threads = Some(threads);
    server.add_service(accepting);

    let applied = Arc::new(ArcSwap::from_pointee(Applied { text, at: epoch_secs() }));
    let last_reload = Arc::new(Mutex::new(None));
    let mut reload_tx = None;
    if let Some(path) = &config_path {
        let (tx, rx) = mpsc::channel(4);
        reload_tx = Some(tx);
        server.add_service(background_service(
            "config reload",
            Reloader {
                path: path.clone(),
                runtime: runtime.clone(),
                telemetry: telemetry.clone(),
                tcp: tcp_bound.clone(),
                udp: udp_bound.clone(),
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
        let dns = settings.dns.clone().map(|dns| dns01::Publisher::new(dns, http.clone()));
        server.add_service(background_service("acme", AcmeManager { settings, sites: tls_sites.clone(), resolver, challenges, wake: acme_wake, dns, notifier, ari: acme::Ari::default(), account: tokio::sync::Mutex::new(None) }));
    }
    if let Some(respawn) = respawn {
        server.add_service(background_service("upgrade signal", upgrade::OnSignal(respawn)));
    }
    server.add_service(background_service("udp", udp::UdpService { bound: udp_bound, runtime: runtime.clone(), resolver: resolver.clone() }));
    server.add_service(background_service("health checks", upstream::Checker { runtime: runtime.clone(), resolver: resolver.clone() }));
    if !upstream_names.is_empty() {
        server.add_service(background_service("dns warm-up", WarmUp { resolver, names: upstream_names }));
    }
    let handles = Handles { config_path, runtime, telemetry, tls_sites, applied, last_reload, http, on_demand, upgrade: upgrades, reload: reload_tx };
    for ext in extensions {
        server.add_service(background_service("extension", Dyn(ext(handles.clone()))));
    }
    server.run_forever()
}
