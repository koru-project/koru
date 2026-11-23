//! Koru reverse proxy: Pingora integration, configuration and logging.

pub mod config;
pub mod policy;
pub mod proxy;

use std::path::PathBuf;
use std::sync::Arc;

use async_trait::async_trait;
use pingora::server::configuration::ServerConf;
use pingora::server::{Server, ShutdownWatch};
use pingora::services::background::{BackgroundService, background_service};

use crate::config::Config;
use crate::proxy::{KoruProxy, Runtime, SharedRuntime};

/// Re-reads the configuration file on SIGHUP.
struct Reloader {
    path: PathBuf,
    runtime: SharedRuntime,
    listen_http: Vec<String>,
}

impl Reloader {
    fn reload(&self) {
        match Config::load(&self.path) {
            Ok(config) => {
                if config.listen_http != self.listen_http {
                    log::warn!("reload: server.listen_http changed; listeners only change on restart");
                }
                let sites = config.sites.len();
                self.runtime.store(Arc::new(Runtime::new(config)));
                log::info!("reload: configuration applied ({sites} host entries)");
            }
            // A bad file must never take a running proxy down.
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
pub fn run(config: Config, config_path: Option<PathBuf>) -> ! {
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
    let proxy = KoruProxy::new(Runtime::new(config));
    let runtime = proxy.handle();
    let mut service = pingora::proxy::http_proxy_service(&server.configuration, proxy);
    for addr in &listen_http {
        log::info!("listening on http://{addr}");
        service.add_tcp(addr);
    }
    server.add_service(service);
    if let Some(path) = config_path {
        server.add_service(background_service("config reload", Reloader { path, runtime, listen_http }));
    }
    server.run_forever()
}
