//! Koru reverse proxy: Pingora integration, configuration and logging.

pub mod acme;
pub mod config;
pub mod events;
pub mod policy;
pub mod proxy;
pub mod rules;
pub mod tls;

use std::path::PathBuf;
use std::sync::Arc;

use async_trait::async_trait;
use pingora::server::configuration::ServerConf;
use pingora::server::{Server, ShutdownWatch};
use pingora::services::background::{BackgroundService, background_service};

use arc_swap::ArcSwap;
use tokio::sync::Notify;

use crate::acme::{AcmeManager, Challenges};
use crate::config::Config;
use crate::tls::TlsFiles;
use crate::proxy::{KoruProxy, Runtime, SharedRuntime};
use crate::tls::{CertTable, SniResolver};

/// Re-reads the configuration file on SIGHUP.
struct Reloader {
    path: PathBuf,
    runtime: SharedRuntime,
    listeners: Vec<String>,
    certs: Option<Arc<SniResolver>>,
    /// The sites' certificate files, as the ACME manager sees them.
    tls_sites: Arc<ArcSwap<Vec<TlsFiles>>>,
    acme_wake: Arc<Notify>,
}

impl Reloader {
    fn reload(&self) {
        // Everything is prepared first and applied only if all of it loads:
        // a bad file must never take a running proxy down or half-apply.
        let prepared = Config::load(&self.path).map_err(|e| e.to_string()).and_then(|config| {
            let listeners: Vec<String> = config.listen_http.iter().chain(&config.listen_https).cloned().collect();
            if listeners != self.listeners {
                log::warn!("reload: listener addresses changed; they only take effect on restart");
            }
            let certs = if self.certs.is_some() { Some(CertTable::load(&config.tls)?) } else { None };
            let sites = config.sites.len();
            let tls_sites = config.tls.clone();
            Ok((Runtime::new(config)?, certs, sites, tls_sites))
        });
        match prepared {
            Ok((runtime, certs, sites, tls_sites)) => {
                match (&self.certs, certs) {
                    (Some(resolver), Some(table)) if !table.is_empty() => resolver.replace(table),
                    (Some(_), _) => log::warn!("reload: no certificate is loaded for the new configuration yet; keeping the current ones"),
                    _ => {}
                }
                // New `tls = "acme"` sites get their certificate now, not at the next hourly check.
                self.tls_sites.store(Arc::new(tls_sites));
                self.acme_wake.notify_one();
                self.runtime.store(Arc::new(runtime));
                log::info!("reload: configuration applied ({sites} host entries)");
            }
            Err(e) => log::error!("reload: keeping the current configuration: {e}"),
        }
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
        loop {
            tokio::select! {
                _ = shutdown.changed() => return,
                got = hangup.recv() => match got {
                    Some(()) => self.reload(),
                    None => return,
                },
            }
        }
    }
}

/// Start the proxy and serve until the process is signalled. Never returns.
///
/// With `config_path`, SIGHUP re-reads that file and applies it without
/// dropping connections.
pub fn run(config: Config, config_path: Option<PathBuf>) -> Result<std::convert::Infallible, String> {
    // Load certificates before anything is bound, so a bad file is an
    // ordinary start-up error.
    let certs = if config.listen_https.is_empty() { None } else { Some(Arc::new(SniResolver::new(CertTable::load(&config.tls)?))) };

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
    let listen_https = config.listen_https.clone();
    let tls_sites = Arc::new(ArcSwap::from_pointee(config.tls.clone()));
    let acme_settings = config.acme.clone().filter(|_| config.tls.iter().any(|t| t.acme));
    let challenges = Arc::new(Challenges::default());
    let acme_wake = Arc::new(Notify::new());
    let proxy = KoruProxy::new(Runtime::new(config)?, challenges.clone());
    let runtime = proxy.handle();
    let mut service = pingora::proxy::http_proxy_service(&server.configuration, proxy);
    for addr in &listen_http {
        log::info!("listening on http://{addr}");
        service.add_tcp(addr);
    }
    if let Some(resolver) = &certs {
        for addr in &listen_https {
            let mut settings = pingora::listeners::tls::TlsSettings::intermediate("", "").map_err(|e| e.to_string())?;
            settings.set_cert_resolver(resolver.clone());
            settings.enable_h2();
            log::info!("listening on https://{addr}");
            service.add_tls_with_settings(addr, None, settings);
        }
    }
    server.add_service(service);
    if let Some(path) = config_path {
        let listeners = listen_http.iter().chain(&listen_https).cloned().collect();
        server.add_service(background_service(
            "config reload",
            Reloader { path, runtime, listeners, certs: certs.clone(), tls_sites: tls_sites.clone(), acme_wake: acme_wake.clone() },
        ));
    }
    if let (Some(settings), Some(resolver)) = (acme_settings, certs) {
        log::info!("acme: certificates from {} are kept in {}", settings.directory, settings.dir.display());
        server.add_service(background_service("acme", AcmeManager { settings, sites: tls_sites, resolver, challenges, wake: acme_wake }));
    }
    server.run_forever()
}
