//! The koru admin interface: an HTTP API and web UI served beside the
//! proxy, in the same process.
//!
//! The configuration file stays the source of truth: changes made here are
//! written back to it (keeping comments and layout) and applied by the same
//! reload SIGHUP triggers. Users, sessions, events, configuration history
//! and the audit trail live in a SQLite database.

pub mod api;
pub mod configedit;
pub mod ca;
pub mod db;
pub mod oidc;
pub mod tls;

use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, sync_channel};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use koru_proxy::config::AdminSettings;
use koru_proxy::{Extension, Handles};
use pingora::server::ShutdownWatch;
use pingora::services::background::BackgroundService;
use rusqlite::Connection;
use serde_json::Value;

/// Events waiting for the database writer; beyond this they are dropped
/// (and counted) rather than slowing the proxy down.
const QUEUE: usize = 16_384;
/// Requests kept in memory for the interface's request log.
pub const RECENT_REQUESTS: usize = 5000;
const BATCH: usize = 500;

/// What is opened before the proxy starts, so that a bad database path or a
/// busy port is an ordinary start-up error.
pub struct Prepared {
    settings: AdminSettings,
    listener: std::net::TcpListener,
    reader: Connection,
    writer: Connection,
    tls: Option<tls::Prepared>,
}

pub fn prepare(settings: &AdminSettings) -> Result<Prepared, String> {
    prepare_with(settings, None)
}

/// The same, on a listener taken over from the koru before this one
/// (`koru run --upgrade`) when there is one.
pub fn prepare_with(settings: &AdminSettings, inherited: Option<std::net::TcpListener>) -> Result<Prepared, String> {
    let reader = db::open(&settings.db)?;
    let writer = db::open(&settings.db)?;
    let tls = tls::prepare(settings).map_err(|e| format!("admin.tls: {e}"))?;
    let listener = match inherited {
        Some(l) => l,
        None => std::net::TcpListener::bind(settings.listen).map_err(|e| format!("admin.listen {}: {e}", settings.listen))?,
    };
    listener.set_nonblocking(true).map_err(|e| e.to_string())?;
    if db::user_count(&reader)? == 0 {
        log::warn!("admin: no users yet; create one with `koru admin user add <name> -c <config>`");
    }
    Ok(Prepared { settings: settings.clone(), listener, reader, writer, tls })
}

/// The admin service, to pass to `koru_proxy::run`.
pub fn extension(prepared: Prepared) -> Extension {
    Box::new(move |handles| Box::new(AdminService { inner: Mutex::new(Some((prepared, handles))) }))
}

struct AdminService {
    inner: Mutex<Option<(Prepared, Handles)>>,
}

#[async_trait]
impl BackgroundService for AdminService {
    async fn start(&self, mut shutdown: ShutdownWatch) {
        let Some((p, handles)) = self.inner.lock().unwrap_or_else(std::sync::PoisonError::into_inner).take() else { return };
        let dropped = Arc::new(AtomicU64::new(0));
        let (tx, rx) = sync_channel::<(i64, Value)>(QUEUE);
        let lost = dropped.clone();
        // The latest requests, for the interface's request log.
        handles.telemetry.keep_recent(RECENT_REQUESTS);
        handles.telemetry.set_tap(move |event| {
            if tx.try_send((db::now_millis(), event.clone())).is_err() {
                lost.fetch_add(1, Ordering::Relaxed);
            }
        });
        let settings = p.settings.clone();
        let writer = p.writer;
        if let Err(e) = std::thread::Builder::new().name("koru-events".into()).spawn(move || store_events(writer, rx, &settings)) {
            log::error!("admin: cannot start the event writer: {e}");
        }

        // For the koru that takes over from this one: its listener too, and
        // word of when to stop accepting on it.
        let mut retiring = handles.upgrade.as_ref().map(|u| u.retiring());
        if let (Some(u), Ok(again)) = (&handles.upgrade, p.listener.try_clone()) {
            u.offer("admin", p.settings.listen, again.into());
        }
        let listener = match tokio::net::TcpListener::from_std(p.listener) {
            Ok(l) => l,
            Err(e) => {
                log::error!("admin: {e}");
                return;
            }
        };
        let scheme = if p.tls.is_some() { "https" } else { "http" };
        log::info!("admin interface on {scheme}://{}", p.settings.listen);
        let admin_cert = p.tls.as_ref().map(|(_, c)| c.clone());
        let state = Arc::new(api::AppState::new(handles, p.reader, p.settings, dropped, admin_cert));
        tokio::spawn(ca::keep_crls_fresh(state.clone()));
        let app = api::router(state);
        let stop = async move {
            match retiring.as_mut() {
                Some(r) => tokio::select! {
                    _ = shutdown.changed() => {}
                    _ = r.wait_for(|retired| *retired) => {}
                },
                None => {
                    let _ = shutdown.changed().await;
                }
            }
        };
        match p.tls {
            None => {
                let app = app.into_make_service_with_connect_info::<SocketAddr>();
                if let Err(e) = axum::serve(listener, app).with_graceful_shutdown(stop).await {
                    log::error!("admin: {e}");
                }
            }
            Some((config, cert)) => {
                tokio::spawn(cert.watch());
                tokio::select! {
                    () = serve_tls(listener, config, app) => {}
                    () = stop => {}
                }
            }
        }
    }
}

/// Accept TLS connections and serve the API on each, HTTP/1.1 or HTTP/2 as
/// the client negotiated.
async fn serve_tls(listener: tokio::net::TcpListener, config: Arc<pingora::tls::ServerConfig>, app: axum::Router) {
    use axum::extract::ConnectInfo;
    let acceptor = pingora::tls::TlsAcceptor::from(config);
    loop {
        let (tcp, peer) = match listener.accept().await {
            Ok(c) => c,
            Err(e) => {
                // Out of file descriptors and the like: wait instead of spinning.
                log::warn!("admin: accept: {e}");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let acceptor = acceptor.clone();
        let app = app.clone();
        tokio::spawn(async move {
            let stream = match tokio::time::timeout(Duration::from_secs(10), acceptor.accept(tcp)).await {
                Ok(Ok(s)) => s,
                Ok(Err(e)) => {
                    log::debug!("admin: TLS handshake with {peer}: {e}");
                    return;
                }
                Err(_) => return,
            };
            let cert = stream.get_ref().1.peer_certificates().and_then(|c| koru_proxy::access::mtls::PeerCert::new(c.to_vec())).map(|p| p.subject);
            let app = app.layer(axum::Extension(ConnectInfo(peer))).layer(axum::Extension(api::Tls { client_cert: cert }));
            let service = hyper_util::service::TowerToHyperService::new(app);
            let builder = hyper_util::server::conn::auto::Builder::new(hyper_util::rt::TokioExecutor::new());
            if let Err(e) = builder.serve_connection(hyper_util::rt::TokioIo::new(stream), service).await {
                log::debug!("admin: connection from {peer}: {e}");
            }
        });
    }
}

/// The database writer: batches events into transactions and prunes old
/// events and sessions once an hour.
fn store_events(mut conn: Connection, rx: Receiver<(i64, Value)>, settings: &AdminSettings) {
    let mut batch = Vec::with_capacity(BATCH);
    let mut pruned = Instant::now() - Duration::from_secs(3600);
    loop {
        match rx.recv_timeout(Duration::from_secs(1)) {
            Ok(e) => {
                batch.push(e);
                // Whatever else is already waiting joins the same transaction.
                while batch.len() < BATCH {
                    match rx.try_recv() {
                        Ok(e) => batch.push(e),
                        Err(_) => break,
                    }
                }
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => return,
        }
        if !batch.is_empty() {
            if let Err(e) = db::insert_events(&mut conn, &batch, settings.max_captured) {
                log::error!("admin: storing {} events: {e}", batch.len());
            }
            batch.clear();
        }
        if pruned.elapsed() >= Duration::from_secs(3600) {
            pruned = Instant::now();
            match db::prune_events(&conn, settings.event_retention_days, settings.max_events) {
                Ok(0) => {}
                Ok(n) => log::info!("admin: removed {n} old events"),
                Err(e) => log::error!("admin: pruning events: {e}"),
            }
            if let Err(e) = db::prune_sessions(&conn) {
                log::error!("admin: pruning sessions: {e}");
            }
        }
    }
}
