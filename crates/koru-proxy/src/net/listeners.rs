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
use std::net::{IpAddr, SocketAddr};
use std::os::fd::OwnedFd;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};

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

/// How many connections koru keeps open: in all, and for one client.
/// Zero: no limit.
#[derive(Debug, Clone, Default)]
pub struct Limits {
    pub total: usize,
    pub per_client: usize,
    /// Peers whose connections carry other people's requests (load
    /// balancers, trusted proxies): not held to the limit for one client.
    pub exempt: crate::access::policy::IpSet,
}

/// Why a connection was not taken.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refused {
    Total,
    Client,
}

/// Decides at accept time, before any TLS or parsing is spent on it,
/// whether a connection is taken. A client that opens connections without
/// end (to hold them idle, or to tie up handshakes) is stopped at its own
/// limit and costs the others nothing. Counted by the peer's address: /64
/// for IPv6, where one customer has that many addresses to come from.
#[derive(Default)]
pub struct Gate {
    limits: arc_swap::ArcSwap<Limits>,
    open: AtomicUsize,
    by_client: Mutex<HashMap<IpAddr, usize>>,
    pub refused_total: AtomicU64,
    pub refused_client: AtomicU64,
    /// Connections ended for being too slow: the TLS handshake, the request head.
    pub slow_handshake: AtomicU64,
    pub slow_head: AtomicU64,
    warned: Mutex<Option<Instant>>,
}

/// The one gate of the process: every TCP listener's connections pass it.
pub static GATE: LazyLock<Gate> = LazyLock::new(Gate::default);

/// One admitted connection; gives its place back when dropped.
pub struct Admitted<'a> {
    gate: &'a Gate,
    client: Option<IpAddr>,
}

impl Drop for Admitted<'_> {
    fn drop(&mut self) {
        self.gate.open.fetch_sub(1, Ordering::Relaxed);
        if let Some(client) = self.client {
            let mut by_client = self.gate.by_client.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(n) = by_client.get_mut(&client) {
                *n -= 1;
                if *n == 0 {
                    by_client.remove(&client);
                }
            }
        }
    }
}

impl Gate {
    /// New limits, from a reload. Connections already open stay.
    pub fn set(&self, limits: Limits) {
        self.limits.store(Arc::new(limits));
    }

    pub fn open(&self) -> usize {
        self.open.load(Ordering::Relaxed)
    }

    fn key(peer: IpAddr) -> IpAddr {
        match peer {
            IpAddr::V4(_) => peer,
            IpAddr::V6(a) => match a.to_ipv4_mapped() {
                Some(v4) => IpAddr::V4(v4),
                None => {
                    let s = a.segments();
                    IpAddr::V6(std::net::Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0))
                }
            },
        }
    }

    pub fn admit(&self, peer: IpAddr) -> Result<Admitted<'_>, Refused> {
        let limits = self.limits.load();
        if limits.total > 0 && self.open.load(Ordering::Relaxed) >= limits.total {
            self.refused_total.fetch_add(1, Ordering::Relaxed);
            self.warn(Refused::Total, peer, limits.total);
            return Err(Refused::Total);
        }
        let client = (limits.per_client > 0 && !limits.exempt.contains(peer)).then(|| Self::key(peer));
        if let Some(client) = client {
            let mut by_client = self.by_client.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            let n = by_client.entry(client).or_insert(0);
            if *n >= limits.per_client {
                drop(by_client);
                self.refused_client.fetch_add(1, Ordering::Relaxed);
                self.warn(Refused::Client, peer, limits.per_client);
                return Err(Refused::Client);
            }
            *n += 1;
        }
        self.open.fetch_add(1, Ordering::Relaxed);
        Ok(Admitted { gate: self, client })
    }

    /// Said once in ten seconds at most: a flood must not flood the log.
    fn warn(&self, why: Refused, peer: IpAddr, limit: usize) {
        let mut warned = self.warned.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if warned.is_some_and(|t| t.elapsed() < Duration::from_secs(10)) {
            return;
        }
        *warned = Some(Instant::now());
        match why {
            Refused::Total => log::warn!("connections refused: {limit} are open (server.max_connections); the latest from {peer}"),
            Refused::Client => log::warn!("connections refused: {peer} has {limit} open (server.max_connections_per_client)"),
        }
    }

    /// For the metrics page.
    pub fn prometheus(&self) -> String {
        let n = |c: &AtomicU64| c.load(Ordering::Relaxed);
        format!(
            "# HELP koru_connections Client connections open now.\n# TYPE koru_connections gauge\nkoru_connections {}\n\
             # HELP koru_connections_refused_total Connections not taken, by the limit that was reached.\n# TYPE koru_connections_refused_total counter\n\
             koru_connections_refused_total{{limit=\"total\"}} {}\nkoru_connections_refused_total{{limit=\"client\"}} {}\n\
             # HELP koru_connections_slow_total Connections ended for being too slow, by what they were slow at.\n# TYPE koru_connections_slow_total counter\n\
             koru_connections_slow_total{{phase=\"handshake\"}} {}\nkoru_connections_slow_total{{phase=\"head\"}} {}\n",
            self.open(),
            n(&self.refused_total),
            n(&self.refused_client),
            n(&self.slow_handshake),
            n(&self.slow_head),
        )
    }
}

tokio::task_local! {
    /// How many times the connection of this task has been given to the
    /// application: none yet means its first request is still to come.
    pub static HANDED_OVER: std::cell::Cell<u32>;
}

/// Whether the connection being served in this task is new: nothing has
/// been read from it as a request yet. Counts the asking.
pub fn first_request() -> bool {
    HANDED_OVER.try_with(|n| n.replace(n.get() + 1) == 0).unwrap_or(false)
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
                // Over a limit: closed here, before anything is spent on it.
                let Ok(admitted) = GATE.admit(peer.ip()) else { continue };
                let _ = tcp.set_nodelay(true);
                let mut stream = pingora::protocols::l4::stream::Stream::from(tcp);
                let digest = SocketDigest::from_raw_fd(stream.as_raw_fd());
                let _ = digest.peer_addr.set(Some(peer.into()));
                stream.set_socket_digest(digest);
                let (app, shutdown) = (app.clone(), shutdown.clone());
                connections.fetch_add(1, Ordering::Relaxed);
                let open = Open(connections.clone());
                tokio::spawn(HANDED_OVER.scope(std::cell::Cell::new(0), async move {
                    let (_open, _admitted) = (open, admitted);
                    let mut io: pingora::protocols::Stream = Box::new(stream);
                    while let Some(next) = app.process_new(io, &shutdown).await {
                        io = next;
                    }
                }));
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

    #[test]
    fn the_gate() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let gate = Gate::default();
        // No limits: everyone is taken.
        let free: Vec<_> = (0..50).map(|_| gate.admit(ip("192.0.2.1")).unwrap()).collect();
        assert_eq!(gate.open(), 50);
        drop(free);
        assert_eq!(gate.open(), 0);

        gate.set(Limits { total: 5, per_client: 2, exempt: crate::access::policy::IpSet::parse(&["10.0.0.0/8".to_string()]).unwrap() });
        let a1 = gate.admit(ip("192.0.2.1")).unwrap();
        let _a2 = gate.admit(ip("192.0.2.1")).unwrap();
        assert_eq!(gate.admit(ip("192.0.2.1")).err(), Some(Refused::Client));
        // Another client is not affected; one that left makes room.
        let _b = gate.admit(ip("192.0.2.2")).unwrap();
        drop(a1);
        let _a3 = gate.admit(ip("192.0.2.1")).unwrap();
        // IPv6: one /64 is one client; an IPv4 address written as IPv6 is itself.
        let _c1 = gate.admit(ip("2001:db8:1:2::1")).unwrap();
        assert!(gate.admit(ip("::ffff:192.0.2.1")).is_err());
        // In all: with one more, five are open.
        let _d = gate.admit(ip("192.0.2.3")).unwrap();
        assert_eq!(gate.open(), 5);
        assert_eq!(gate.admit(ip("198.51.100.1")).err(), Some(Refused::Total));
        assert_eq!((gate.refused_client.load(Ordering::Relaxed), gate.refused_total.load(Ordering::Relaxed)), (2, 1));

        // A load balancer's connections are not one client's.
        gate.set(Limits { total: 0, per_client: 2, exempt: crate::access::policy::IpSet::parse(&["10.0.0.0/8".to_string()]).unwrap() });
        let lb: Vec<_> = (0..10).map(|_| gate.admit(ip("10.0.0.5")).unwrap()).collect();
        assert_eq!(lb.len(), 10);
        let _c2 = gate.admit(ip("2001:db8:1:2:ffff::9")).unwrap();
        assert_eq!(gate.admit(ip("2001:db8:1:2::7")).err(), Some(Refused::Client));
        assert!(gate.admit(ip("2001:db8:1:3::7")).is_ok());
        assert!(gate.prometheus().contains("koru_connections_refused_total{limit=\"client\"} 3"));
    }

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
