//! koru's own listeners: bound and accepted here rather than by Pingora's
//! listening service, so that a reload can add and remove them.
//!
//! Pingora binds its listeners once, when the server starts. koru already
//! does everything after `accept` itself (`stream::Router`: the PROXY
//! protocol, pass-through, TLS, then Pingora's HTTP proxy), so it takes the
//! binding and accepting too, for HTTP, HTTPS and `[[tcp]]` ports here and
//! for `[[udp]]` ports in `udp`.
//!
//! A change is made in two steps, so that a reload is all or nothing:
//! [`Bound::prepare`] binds every new address (a port in use, or one koru
//! may not bind, fails here, before anything has changed), and
//! [`Bound::commit`] hands the new sockets to the service and retires the
//! removed ones. A retired listener stops accepting; connections it
//! already accepted go on until they end.

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::os::fd::OwnedFd;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use pingora::apps::ServerApp;
use pingora::protocols::{GetSocketDigest, SocketDigest};
use pingora::server::ShutdownWatch;
use pingora::services::background::BackgroundService;
use tokio::sync::mpsc;

/// A socket koru listens on.
pub trait Bind: Sized + Send + From<OwnedFd> + Into<OwnedFd> + 'static {
    /// "tcp" or "udp", for messages.
    const KIND: &'static str;
    fn bind(addr: SocketAddr) -> std::io::Result<Self>;
    /// Another handle on the same socket: one stays here, to hand to the
    /// next koru at an upgrade.
    fn another(&self) -> std::io::Result<Self>;
    fn nonblocking(&self) -> std::io::Result<()>;
}

/// The backlog Pingora asks for.
const BACKLOG: i32 = 65_535;

impl Bind for std::net::TcpListener {
    const KIND: &'static str = "tcp";
    fn bind(addr: SocketAddr) -> std::io::Result<Self> {
        let l = std::net::TcpListener::bind(addr)?;
        // On Linux a second listen() raises the backlog std chose.
        let socket = socket2::Socket::from(l);
        socket.listen(BACKLOG)?;
        socket.set_nonblocking(true)?;
        Ok(socket.into())
    }
    fn another(&self) -> std::io::Result<Self> {
        self.try_clone()
    }
    fn nonblocking(&self) -> std::io::Result<()> {
        self.set_nonblocking(true)
    }
}

impl Bind for std::net::UdpSocket {
    const KIND: &'static str = "udp";
    fn bind(addr: SocketAddr) -> std::io::Result<Self> {
        let s = std::net::UdpSocket::bind(addr)?;
        s.set_nonblocking(true)?;
        Ok(s)
    }
    fn another(&self) -> std::io::Result<Self> {
        self.try_clone()
    }
    fn nonblocking(&self) -> std::io::Result<()> {
        self.set_nonblocking(true)
    }
}

/// What a service is told.
pub enum Change<S> {
    Add(SocketAddr, S),
    Remove(SocketAddr),
}

/// New sockets bound and waiting, and addresses to retire: the result of
/// [`Bound::prepare`]. Dropping it closes the new sockets again.
pub struct Prepared<S> {
    /// The socket to serve on, and a second handle to keep.
    add: Vec<(SocketAddr, S, S)>,
    remove: Vec<SocketAddr>,
}

impl<S> Prepared<S> {
    pub fn is_empty(&self) -> bool {
        self.add.is_empty() && self.remove.is_empty()
    }
}

/// The addresses of one kind that koru listens on now.
pub struct Bound<S> {
    /// Each address in use, with a handle on its socket.
    active: Mutex<HashMap<SocketAddr, S>>,
    /// Set when the next koru has taken over: nothing is bound again.
    retired: AtomicBool,
    tx: mpsc::UnboundedSender<Change<S>>,
    rx: Mutex<Option<mpsc::UnboundedReceiver<Change<S>>>>,
}

impl<S: Bind> Bound<S> {
    pub fn new() -> Arc<Self> {
        let (tx, rx) = mpsc::unbounded_channel();
        Arc::new(Self { active: Mutex::default(), retired: AtomicBool::new(false), tx, rx: Mutex::new(Some(rx)) })
    }

    /// Bind what `wanted` adds to the addresses in use. Nothing changes
    /// yet; on an error nothing stays bound.
    pub fn prepare(&self, wanted: &[SocketAddr]) -> Result<Prepared<S>, String> {
        self.prepare_with(wanted, &mut HashMap::new())
    }

    /// The same, using the sockets in `inherited` (taken over from the
    /// koru before this one) for their addresses rather than binding anew.
    pub fn prepare_with(&self, wanted: &[SocketAddr], inherited: &mut HashMap<SocketAddr, S>) -> Result<Prepared<S>, String> {
        if self.retired.load(Ordering::Acquire) {
            // The next koru has the listeners: a reload here binds nothing.
            return Ok(Prepared { add: vec![], remove: vec![] });
        }
        let active = self.active.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let wanted: HashSet<SocketAddr> = wanted.iter().copied().collect();
        let mut add = Vec::new();
        let mut new: Vec<&SocketAddr> = wanted.iter().filter(|a| !active.contains_key(a)).collect();
        new.sort();
        for addr in new {
            let fail = |e: std::io::Error| {
                let hint = if e.kind() == std::io::ErrorKind::PermissionDenied && addr.port() < 1024 { " (ports below 1024 need CAP_NET_BIND_SERVICE)" } else { "" };
                format!("cannot listen on {} {addr}: {e}{hint}", S::KIND)
            };
            let socket = match inherited.remove(addr) {
                Some(s) => {
                    s.nonblocking().map_err(fail)?;
                    s
                }
                None => S::bind(*addr).map_err(fail)?,
            };
            let kept = socket.another().map_err(fail)?;
            add.push((*addr, socket, kept));
        }
        let mut remove: Vec<SocketAddr> = active.keys().filter(|a| !wanted.contains(a)).copied().collect();
        remove.sort();
        Ok(Prepared { add, remove })
    }

    /// A handle on every socket in use, for the koru that takes over.
    pub fn handover(&self) -> std::io::Result<Vec<(SocketAddr, OwnedFd)>> {
        let active = self.active.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut out = Vec::new();
        for (addr, socket) in active.iter() {
            out.push((*addr, socket.another()?.into()));
        }
        out.sort_by_key(|(a, _)| *a);
        Ok(out)
    }

    /// Stop listening, for good: the next koru has the sockets.
    /// Connections already accepted go on.
    pub fn retire(&self) {
        self.retired.store(true, Ordering::Release);
        let mut active = self.active.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        for (addr, _) in active.drain() {
            let _ = self.tx.send(Change::Remove(addr));
        }
    }

    /// Put a prepared change in force.
    pub fn commit(&self, prepared: Prepared<S>) {
        let mut active = self.active.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        // Retire first: a listener moved between addresses that overlap
        // (0.0.0.0 and one address) must not answer twice.
        for addr in prepared.remove {
            active.remove(&addr);
            log::info!("no longer listening on {} {addr}", S::KIND);
            let _ = self.tx.send(Change::Remove(addr));
        }
        for (addr, socket, kept) in prepared.add {
            active.insert(addr, kept);
            log::info!("listening on {} {addr}", S::KIND);
            let _ = self.tx.send(Change::Add(addr, socket));
        }
    }

    /// The changes, for the one service that acts on them.
    pub fn changes(&self) -> Option<mpsc::UnboundedReceiver<Change<S>>> {
        self.rx.lock().unwrap_or_else(std::sync::PoisonError::into_inner).take()
    }

    pub fn addresses(&self) -> Vec<SocketAddr> {
        let mut v: Vec<SocketAddr> = self.active.lock().unwrap_or_else(std::sync::PoisonError::into_inner).keys().copied().collect();
        v.sort();
        v
    }
}

/// Accepts TCP connections on koru's listeners and gives each to `app`.
pub struct TcpService<A> {
    pub bound: Arc<Bound<std::net::TcpListener>>,
    pub app: Arc<A>,
    /// Connections open now: what a retiring koru waits for.
    pub connections: Arc<AtomicUsize>,
    /// Called once the first listeners are accepting: an upgrade tells the
    /// koru before this one that it may stop.
    pub started: Mutex<Option<Box<dyn FnOnce() + Send>>>,
}

/// Counts one open connection for as long as it lives.
struct Open(Arc<AtomicUsize>);

impl Drop for Open {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

#[async_trait]
impl<A: ServerApp + Send + Sync + 'static> BackgroundService for TcpService<A> {
    async fn start(&self, mut shutdown: ShutdownWatch) {
        let Some(mut changes) = self.bound.changes() else { return };
        let mut loops: HashMap<SocketAddr, tokio::task::JoinHandle<()>> = HashMap::new();
        let for_loops = shutdown.clone();
        let apply = |change: Change<std::net::TcpListener>, loops: &mut HashMap<SocketAddr, tokio::task::JoinHandle<()>>| match change {
            Change::Add(addr, listener) => match tokio::net::TcpListener::from_std(listener) {
                Ok(l) => {
                    loops.insert(addr, tokio::spawn(accept_loop(l, self.app.clone(), for_loops.clone(), self.connections.clone())));
                }
                Err(e) => log::error!("listener {addr}: {e}"),
            },
            // Stops accepting and closes the socket; connections already
            // accepted run in tasks of their own.
            Change::Remove(addr) => {
                if let Some(task) = loops.remove(&addr) {
                    task.abort();
                }
            }
        };
        // What was bound before the server started; then, accepting, say so.
        while let Ok(change) = changes.try_recv() {
            apply(change, &mut loops);
        }
        if let Some(started) = self.started.lock().unwrap_or_else(std::sync::PoisonError::into_inner).take() {
            tokio::task::spawn_blocking(started);
        }
        loop {
            tokio::select! {
                change = changes.recv() => match change {
                    Some(change) => apply(change, &mut loops),
                    None => break,
                },
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        break;
                    }
                }
            }
        }
        for (_, task) in loops {
            task.abort();
        }
        self.app.cleanup().await;
    }
}

/// One listener: every connection in a task of its own, served until the
/// application is done with it (each `process_new` is one request on a
/// kept-alive connection).
async fn accept_loop<A: ServerApp + Send + Sync + 'static>(listener: tokio::net::TcpListener, app: Arc<A>, shutdown: ShutdownWatch, connections: Arc<AtomicUsize>) {
    use std::os::unix::io::AsRawFd;
    loop {
        match listener.accept().await {
            Ok((tcp, peer)) => {
                let _ = tcp.set_nodelay(true);
                let mut stream = pingora::protocols::l4::stream::Stream::from(tcp);
                let digest = SocketDigest::from_raw_fd(stream.as_raw_fd());
                let _ = digest.peer_addr.set(Some(peer.into()));
                stream.set_socket_digest(digest);
                let (app, shutdown) = (app.clone(), shutdown.clone());
                connections.fetch_add(1, Ordering::Relaxed);
                let open = Open(connections.clone());
                tokio::spawn(async move {
                    let _open = open;
                    let mut io: pingora::protocols::Stream = Box::new(stream);
                    while let Some(next) = app.process_new(io, &shutdown).await {
                        io = next;
                    }
                });
            }
            Err(e) => {
                // Out of file descriptors, most likely: give connections a
                // moment to end rather than spin.
                log::warn!("accept: {e}");
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn free() -> SocketAddr {
        std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap()
    }

    #[test]
    fn changes_are_all_or_nothing() {
        let bound = Bound::<std::net::TcpListener>::new();
        let (a, b) = (free(), free());
        let first = bound.prepare(&[a, b]).unwrap();
        assert_eq!((first.add.len(), first.remove.len()), (2, 0));
        bound.commit(first);
        assert_eq!(bound.addresses().len(), 2);
        // Nothing to do when nothing changed.
        assert!(bound.prepare(&[b, a]).unwrap().is_empty());

        // A port in use: the change is refused whole, and what it had bound
        // on the way is closed again.
        let c = free();
        let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let busy = taken.local_addr().unwrap();
        let err = bound.prepare(&[a, c, busy]).err().unwrap();
        assert!(err.contains(&format!("cannot listen on tcp {busy}")), "{err}");
        assert_eq!(bound.addresses().len(), 2, "unchanged");
        assert!(std::net::TcpListener::bind(c).is_ok(), "c was released");

        // Add one, drop one.
        let change = bound.prepare(&[a, c]).unwrap();
        assert_eq!((change.add.len(), change.remove.clone()), (1, vec![b]));
        bound.commit(change);
        assert_eq!(bound.addresses(), { let mut v = vec![a, c]; v.sort(); v });

        // An upgrade: the next koru is handed every socket, uses them
        // without binding, and this one retires.
        let handed = bound.handover().unwrap();
        assert_eq!(handed.len(), 2);
        let next = Bound::<std::net::TcpListener>::new();
        let mut inherited: HashMap<SocketAddr, std::net::TcpListener> = handed.into_iter().map(|(addr, fd)| (addr, fd.into())).collect();
        let d = free();
        let taken = next.prepare_with(&[a, c, d], &mut inherited).unwrap();
        assert!(inherited.is_empty(), "both were used");
        next.commit(taken);
        assert_eq!(next.addresses().len(), 3, "a and c while this one still has them, and d bound fresh");
        bound.retire();
        assert!(bound.addresses().is_empty());
        assert!(bound.prepare(&[a, b]).unwrap().is_empty(), "a retired koru binds nothing, whatever a reload says");
    }
}
