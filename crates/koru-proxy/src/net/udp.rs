//! `[[udp]]`: a UDP port forwarded to one upstream.
//!
//! Each client address gets a session: a socket of its own towards the
//! upstream, so that the upstream's replies can be told apart and sent back
//! to the right client. A session ends after `idle_timeout` without a
//! datagram either way; at most `max_sessions` are open at once, past which
//! new clients' datagrams are dropped. `ip_allow` and `ip_deny` apply to
//! the client's address; others' datagrams are dropped without an answer.
//!
//! The upstream sees koru's address, unless `proxy_protocol = "v2"`: then
//! each datagram (or, with `proxy_protocol_framing = "first-datagram"`,
//! each session's first) carries a PROXY v2 header with the client's
//! address and the DGRAM transport, in the same datagram as the payload.
//! The HAProxy specification defines the header but not its framing on
//! UDP, hence the choice. Few UDP servers read it (coturn does not). One
//! access-log line per session.
//!
//! From a load balancer in `server.proxy_protocol_from`, datagrams carry a
//! PROXY v2 header naming the client (on each datagram, or the first of a
//! flow): the header is removed, the client it names is the one checked
//! against the IP lists, logged and passed on, and replies still go back
//! to the balancer. A first datagram from a balancer without a header is
//! dropped.
//!
//! Ports are bound by `listeners::Bound`, at start and on reload; the rest
//! of an entry (upstream, limits, lists) is read from the configuration in
//! force for each datagram.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use pingora::server::ShutdownWatch;
use pingora::services::background::BackgroundService;
use tokio::net::UdpSocket;

use crate::web::proxy::SharedRuntime;
use crate::upstreams::resolve::Resolver;
use crate::net::stream::PortRoute;

/// The largest datagram carried.
const MAX_DATAGRAM: usize = 65_535;

/// Forwards the `[[udp]]` ports koru is bound to (`listeners::Bound`).
pub struct UdpService {
    pub bound: Arc<crate::net::listeners::Bound<std::net::UdpSocket>>,
    pub runtime: SharedRuntime,
    pub resolver: Arc<Resolver>,
}

#[async_trait]
impl BackgroundService for UdpService {
    async fn start(&self, mut shutdown: ShutdownWatch) {
        use crate::net::listeners::Change;
        let Some(mut changes) = self.bound.changes() else { return };
        let mut ports: HashMap<SocketAddr, tokio::task::JoinHandle<()>> = HashMap::new();
        loop {
            tokio::select! {
                change = changes.recv() => match change {
                    Some(Change::Add(addr, socket)) => match UdpSocket::from_std(socket) {
                        Ok(sock) => {
                            ports.insert(addr, tokio::spawn(serve(Arc::new(sock), self.runtime.clone(), self.resolver.clone())));
                        }
                        Err(e) => log::error!("udp {addr}: {e}"),
                    },
                    // Ends the port's task, and with it its sessions and socket.
                    Some(Change::Remove(addr)) => {
                        if let Some(task) = ports.remove(&addr) {
                            task.abort();
                        }
                    }
                    None => break,
                },
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        break;
                    }
                }
            }
        }
        for (_, task) in ports {
            task.abort();
        }
    }
}

struct Session {
    upstream: Arc<UdpSocket>,
    /// Who the client is: the sender, or the one a balancer's header named.
    client: SocketAddr,
    /// Whether the PROXY header has gone with a datagram yet.
    header_sent: Arc<std::sync::atomic::AtomicBool>,
    /// Milliseconds since `epoch` of the last datagram either way.
    last: Arc<AtomicU64>,
    from_client: Arc<AtomicU64>,
}

/// One UDP port: datagrams from clients to their sessions.
async fn serve(listener: Arc<UdpSocket>, runtime: SharedRuntime, resolver: Arc<Resolver>) {
    let local = match listener.local_addr() {
        Ok(a) => a,
        Err(_) => return,
    };
    let epoch = Instant::now();
    let sessions: Arc<Mutex<HashMap<SocketAddr, Session>>> = Arc::default();
    // The sessions' reply tasks: ended with this task when the port is removed.
    let mut tasks = tokio::task::JoinSet::new();
    let mut buf = vec![0u8; MAX_DATAGRAM];
    loop {
        let (n, from) = match listener.recv_from(&mut buf).await {
            Ok(x) => x,
            Err(e) => {
                // ICMP errors from earlier sends surface here on some systems.
                log::debug!("udp {local}: {e}");
                continue;
            }
        };
        let rt = runtime.load_full();
        // The entry for this port, as the configuration now has it.
        let Some(route) = rt.udp.iter().find(|r| r.listens_on(local)).cloned() else { continue };
        let known = sessions.lock().unwrap_or_else(std::sync::PoisonError::into_inner).get(&from).map(|s| s.client);
        // A balancer's header: removed, and the client it names is the client.
        let (client, start) = if rt.proxy_protocol_from.contains(from.ip()) {
            match crate::net::proxyproto::parse_datagram(&buf[..n]) {
                Ok((Some(named), at)) => (named, at),
                // LOCAL or UNSPEC: the balancer itself.
                Ok((None, at)) if at > 0 => (known.unwrap_or(from), at),
                // No header: fine after the first datagram of a flow.
                Ok(_) => match known {
                    Some(c) => (c, 0),
                    None => {
                        log::debug!("udp {}: a first datagram from load balancer {from} without a PROXY header is dropped", route.name);
                        continue;
                    }
                },
                Err(e) => {
                    log::debug!("udp {}: from load balancer {from}: {e}", route.name);
                    continue;
                }
            }
        } else {
            (from, 0)
        };
        if !route.admits(Some(client.ip())) {
            continue;
        }
        let payload = &buf[start..n];
        let existing = sessions.lock().unwrap_or_else(std::sync::PoisonError::into_inner).get(&from).map(|s| (s.upstream.clone(), s.last.clone(), s.from_client.clone(), s.header_sent.clone()));
        let (upstream, last, from_client, header_sent) = match existing {
            Some(s) => s,
            None => {
                if sessions.lock().unwrap_or_else(std::sync::PoisonError::into_inner).len() >= route.max_sessions {
                    log::warn!("udp {}: {} sessions open; a datagram from {from} is dropped", route.name, route.max_sessions);
                    continue;
                }
                match open(&route, &resolver).await {
                    Ok(up) => {
                        let up = Arc::new(up);
                        let last = Arc::new(AtomicU64::new(epoch.elapsed().as_millis() as u64));
                        let from_client = Arc::new(AtomicU64::new(0));
                        let header_sent = Arc::new(std::sync::atomic::AtomicBool::new(false));
                        sessions.lock().unwrap_or_else(std::sync::PoisonError::into_inner).insert(from, Session { upstream: up.clone(), client, header_sent: header_sent.clone(), last: last.clone(), from_client: from_client.clone() });
                        while tasks.try_join_next().is_some() {}
                        tasks.spawn(replies(listener.clone(), up.clone(), from, client, route.clone(), sessions.clone(), last.clone(), from_client.clone(), epoch, runtime.clone()));
                        (up, last, from_client, header_sent)
                    }
                    Err(e) => {
                        log::warn!("udp {}: upstream {}: {e}", route.name, route.target);
                        continue;
                    }
                }
            }
        };
        last.store(epoch.elapsed().as_millis() as u64, Ordering::Relaxed);
        from_client.fetch_add(payload.len() as u64, Ordering::Relaxed);
        let sent = if route.proxy_protocol.is_some() && (route.proxy_protocol_every_datagram || !header_sent.swap(true, Ordering::Relaxed)) {
            // Header and payload in one datagram: they arrive together or not at all.
            let mut datagram = crate::net::stream::proxy_header_udp(client, local);
            datagram.extend_from_slice(payload);
            upstream.send(&datagram).await
        } else {
            upstream.send(payload).await
        };
        if let Err(e) = sent {
            log::debug!("udp {}: to {}: {e}", route.name, route.target);
        }
    }
}

/// A socket of its own towards the upstream, for one client.
async fn open(route: &PortRoute, resolver: &Arc<Resolver>) -> Result<UdpSocket, String> {
    let addr = tokio::time::timeout(route.connect_timeout, route.target.address(resolver)).await.map_err(|_| "no address in time".to_string())??;
    let any: SocketAddr = if addr.is_ipv4() { "0.0.0.0:0".parse().unwrap_or(addr) } else { "[::]:0".parse().unwrap_or(addr) };
    let sock = UdpSocket::bind(any).await.map_err(|e| e.to_string())?;
    sock.connect(addr).await.map_err(|e| e.to_string())?;
    Ok(sock)
}

/// The upstream's datagrams back to one client, until the session is idle.
#[allow(clippy::too_many_arguments)]
async fn replies(
    listener: Arc<UdpSocket>,
    upstream: Arc<UdpSocket>,
    // Where replies go (the client, or its balancer), and who the client is.
    to: SocketAddr,
    client: SocketAddr,
    route: PortRoute,
    sessions: Arc<Mutex<HashMap<SocketAddr, Session>>>,
    last: Arc<AtomicU64>,
    from_client: Arc<AtomicU64>,
    epoch: Instant,
    runtime: SharedRuntime,
) {
    let idle = route.idle_timeout.unwrap_or(Duration::from_secs(60));
    let started = Instant::now();
    let mut to_client = 0u64;
    let mut buf = vec![0u8; MAX_DATAGRAM];
    loop {
        let quiet_for = Duration::from_millis((epoch.elapsed().as_millis() as u64).saturating_sub(last.load(Ordering::Relaxed)));
        let Some(left) = idle.checked_sub(quiet_for).filter(|d| !d.is_zero()) else { break };
        match tokio::time::timeout(left, upstream.recv(&mut buf)).await {
            Ok(Ok(n)) => {
                last.store(epoch.elapsed().as_millis() as u64, Ordering::Relaxed);
                to_client += n as u64;
                let _ = listener.send_to(&buf[..n], to).await;
            }
            // Refused (no one listening upstream, as ICMP says): go on until idle.
            Ok(Err(e)) => {
                log::debug!("udp {}: from {}: {e}", route.name, route.target);
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            // Timed out: the loop checks whether the client spoke meanwhile.
            Err(_) => {}
        }
    }
    sessions.lock().unwrap_or_else(std::sync::PoisonError::into_inner).remove(&to);
    runtime.load().log_stream(serde_json::json!({
        "udp": route.name,
        "client": client.ip().to_string(),
        "upstream": route.target.to_string(),
        "bytes_from_client": from_client.load(Ordering::Relaxed),
        "bytes_to_client": to_client,
        "duration_ms": started.elapsed().as_millis() as u64,
        "error": serde_json::Value::Null,
    }));
}
