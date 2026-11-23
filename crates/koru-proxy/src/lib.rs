//! Koru reverse proxy: Pingora integration, configuration and logging.

pub mod config;
pub mod proxy;

use koru_engine::Engine;
use pingora::server::Server;
use pingora::server::configuration::ServerConf;

use crate::config::Config;
use crate::proxy::{KoruProxy, Runtime};

/// Start the proxy and serve until the process is signalled. Never returns.
pub fn run(config: Config) -> ! {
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

    let proxy = KoruProxy::new(Runtime { sites: config.sites, engine: Engine::new() });
    let mut service = pingora::proxy::http_proxy_service(&server.configuration, proxy);
    for addr in &config.listen_http {
        log::info!("listening on http://{addr}");
        service.add_tcp(addr);
    }
    server.add_service(service);
    server.run_forever()
}
