//! Upgrading koru without dropping connections: a new process takes over
//! the listening sockets of the running one, which then finishes the
//! connections it has and exits. As nginx, HAProxy, Envoy and Pingora do
//! it; the mechanism is Pingora's (sockets passed over a Unix socket), the
//! only one of them that safe Rust can express.
//!
//! The running koru listens on `server.upgrade_socket`. A new koru started
//! with `koru run --upgrade` connects to it and, step by step:
//!
//! ```text
//! new: "koru-upgrade 1"
//! old: "tcp 0.0.0.0:443" + the socket     (one message per socket:
//! new: "ok"                                 tcp, udp and the admin's)
//! old: "end"
//!      … the new koru starts, and accepts on the same sockets …
//! new: "ready"
//! old: "bye"; stops accepting, removes the upgrade socket, and drains
//! ```
//!
//! Until "ready" the old koru changes nothing: if the new one fails to
//! start, the connection just closes and the old one carries on. Between
//! "end" and "ready" both accept on the same sockets, so no connection is
//! refused at any point. After "bye" the old koru serves the connections
//! it has for up to `upgrade_drain_secs`, then exits.
//!
//! Only a process of the same user may connect (the socket is 0600 and the
//! peer's uid is checked): whoever gets the sockets gets the traffic.
//!
//! Not carried over: rate-limit counters, the in-memory request log, UDP
//! sessions (the new koru starts new ones). Certificates, events and the
//! admin database are on disk and shared.

use std::collections::HashMap;
use std::io::{IoSlice, IoSliceMut, Read, Write};
use std::mem::MaybeUninit;
use std::net::SocketAddr;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rustix::net::{RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, SendAncillaryBuffer, SendAncillaryMessage, SendFlags};

use crate::net::listeners::Bound;

const HELLO: &str = "koru-upgrade 1";
/// How long each side waits for the other's next step.
const STEP: Duration = Duration::from_secs(30);
/// How long the new koru may take from having the sockets to accepting.
const START: Duration = Duration::from_secs(120);

/// What a new koru was handed by the one before it.
#[derive(Default)]
pub struct Inherited {
    pub tcp: HashMap<SocketAddr, std::net::TcpListener>,
    pub udp: HashMap<SocketAddr, std::net::UdpSocket>,
    /// The admin interface's listener, by its address.
    pub admin: HashMap<SocketAddr, std::net::TcpListener>,
    conn: Option<UnixStream>,
}

fn send_line(conn: &mut UnixStream, line: &str) -> Result<(), String> {
    conn.write_all(format!("{line}\n").as_bytes()).map_err(|e| format!("upgrade socket: {e}"))
}

/// One line, read byte by byte: nothing of the next message is taken.
fn read_line(conn: &mut UnixStream) -> Result<String, String> {
    let mut line = Vec::new();
    let mut b = [0u8; 1];
    while line.len() < 512 {
        match conn.read(&mut b) {
            Ok(0) => return Err("the other koru closed the upgrade socket".into()),
            Ok(_) if b[0] == b'\n' => return String::from_utf8(line).map_err(|_| "upgrade socket: not text".to_string()),
            Ok(_) => line.push(b[0]),
            Err(e) => return Err(format!("upgrade socket: {e}")),
        }
    }
    Err("upgrade socket: line too long".into())
}

/// Send `line` with one socket attached.
fn send_socket(conn: &UnixStream, line: &str, fd: &OwnedFd) -> Result<(), String> {
    let text = format!("{line}\n");
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut control = SendAncillaryBuffer::new(&mut space);
    let fds = [fd.as_fd()];
    if !control.push(SendAncillaryMessage::ScmRights(&fds)) {
        return Err("upgrade socket: no room for the socket".into());
    }
    let sent = rustix::net::sendmsg(conn, &[IoSlice::new(text.as_bytes())], &mut control, SendFlags::empty()).map_err(|e| format!("upgrade socket: {e}"))?;
    if sent != text.len() {
        return Err("upgrade socket: short write".into());
    }
    Ok(())
}

/// Receive one message: its line, and the socket that came with it.
fn recv_socket(conn: &UnixStream) -> Result<(String, Option<OwnedFd>), String> {
    let mut data = [0u8; 256];
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(4))];
    let mut control = RecvAncillaryBuffer::new(&mut space);
    let got = rustix::net::recvmsg(conn, &mut [IoSliceMut::new(&mut data)], &mut control, RecvFlags::CMSG_CLOEXEC).map_err(|e| format!("upgrade socket: {e}"))?;
    if got.bytes == 0 {
        return Err("the other koru closed the upgrade socket".into());
    }
    let mut fd = None;
    for message in control.drain() {
        if let RecvAncillaryMessage::ScmRights(fds) = message {
            // One per message; any more are closed as they are dropped.
            for f in fds {
                fd.get_or_insert(f);
            }
        }
    }
    let line = std::str::from_utf8(&data[..got.bytes]).map_err(|_| "upgrade socket: not text".to_string())?;
    let line = line.strip_suffix('\n').ok_or("upgrade socket: a message without its end")?;
    Ok((line.to_string(), fd))
}

/// The new koru's side, first half: take the sockets of the koru that
/// listens on `path`. Nothing changes for that koru yet.
pub fn take(path: &Path) -> Result<Inherited, String> {
    let mut conn = UnixStream::connect(path).map_err(|e| format!("no running koru to take over from at {}: {e}", path.display()))?;
    conn.set_read_timeout(Some(STEP)).map_err(|e| e.to_string())?;
    conn.set_write_timeout(Some(STEP)).map_err(|e| e.to_string())?;
    send_line(&mut conn, HELLO)?;
    let mut inherited = Inherited::default();
    loop {
        let (line, fd) = recv_socket(&conn)?;
        if line == "end" {
            break;
        }
        if let Some(refusal) = line.strip_prefix("refused ") {
            return Err(format!("the running koru refused the upgrade: {refusal}"));
        }
        let (kind, addr) = line.split_once(' ').ok_or_else(|| format!("upgrade socket: {line:?} not understood"))?;
        let addr: SocketAddr = addr.parse().map_err(|_| format!("upgrade socket: {line:?} not understood"))?;
        let fd = fd.ok_or_else(|| format!("upgrade socket: {line:?} came without its socket"))?;
        match kind {
            "tcp" => drop(inherited.tcp.insert(addr, fd.into())),
            "udp" => drop(inherited.udp.insert(addr, fd.into())),
            "admin" => drop(inherited.admin.insert(addr, fd.into())),
            _ => return Err(format!("upgrade socket: {line:?} not understood")),
        }
        send_line(&mut conn, "ok")?;
    }
    log::info!("upgrade: took over {} TCP and {} UDP sockets from the running koru", inherited.tcp.len() + inherited.admin.len(), inherited.udp.len());
    inherited.conn = Some(conn);
    Ok(inherited)
}

impl Inherited {
    /// Second half, once this koru accepts connections: tell the old one
    /// it may stop. Returns when it has let go of the upgrade socket.
    pub fn finish(conn: Option<UnixStream>) {
        let Some(mut conn) = conn else { return };
        let done = send_line(&mut conn, "ready").and_then(|()| read_line(&mut conn));
        match done.as_deref() {
            Ok("bye") => log::info!("upgrade: the koru before this one is finishing its connections"),
            Ok(other) => log::warn!("upgrade: the old koru answered {other:?}"),
            Err(e) => log::warn!("upgrade: {e}"),
        }
    }

    /// The connection to the old koru, to finish with.
    pub fn connection(&mut self) -> Option<UnixStream> {
        self.conn.take()
    }
}

/// What a running koru needs to hand itself over.
pub struct Upgrades {
    pub path: PathBuf,
    pub drain: Duration,
    pub tcp: Arc<Bound<std::net::TcpListener>>,
    pub udp: Arc<Bound<std::net::UdpSocket>>,
    /// Listeners that are not koru-proxy's own: the admin interface's.
    extra: Mutex<Vec<(String, OwnedFd)>>,
    /// Open connections, counted by the accept loops.
    pub connections: Arc<AtomicUsize>,
    /// True once the next koru has taken over.
    retiring: tokio::sync::watch::Sender<bool>,
}

impl Upgrades {
    pub fn new(path: PathBuf, drain: Duration, tcp: Arc<Bound<std::net::TcpListener>>, udp: Arc<Bound<std::net::UdpSocket>>, connections: Arc<AtomicUsize>) -> Arc<Self> {
        Arc::new(Self { path, drain, tcp, udp, extra: Mutex::default(), connections, retiring: tokio::sync::watch::channel(false).0 })
    }

    /// Offer another listener to the next koru: `kind` is its name in the
    /// protocol ("admin"). Whoever offers must stop accepting on it when
    /// [`Self::retiring`] turns true.
    pub fn offer(&self, kind: &str, addr: SocketAddr, socket: OwnedFd) {
        self.extra.lock().unwrap_or_else(std::sync::PoisonError::into_inner).push((format!("{kind} {addr}"), socket));
    }

    /// Turns true when the next koru has taken over.
    pub fn retiring(&self) -> tokio::sync::watch::Receiver<bool> {
        self.retiring.subscribe()
    }

    /// Serve the upgrade socket until a new koru has taken over, then
    /// drain and stop this process. Run on a thread of its own; `go` is
    /// signalled when the path is free (at once, unless this koru itself
    /// is taking over from another).
    pub fn serve(self: Arc<Self>, go: std::sync::mpsc::Receiver<()>) {
        let _ = go.recv();
        let _ = std::fs::remove_file(&self.path);
        if let Some(dir) = self.path.parent() {
            let _ = std::fs::create_dir_all(dir);
        }
        let listener = match UnixListener::bind(&self.path) {
            Ok(l) => l,
            Err(e) => {
                log::error!("upgrade: cannot listen on {}: {e}; upgrades need a restart", self.path.display());
                return;
            }
        };
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&self.path, std::fs::Permissions::from_mode(0o600));
        }
        log::info!("upgrade: a new koru can take over through {}", self.path.display());
        for conn in listener.incoming() {
            let Ok(conn) = conn else { continue };
            match self.hand_over(conn) {
                Ok(true) => break,
                Ok(false) => {}
                Err(e) => log::warn!("upgrade: {e}; carrying on as before"),
            }
        }
        // The next koru is serving. The socket's path was freed before it
        // was told "bye" (in `hand_over`), and it may be listening there
        // already: removing the path again here would remove its socket,
        // and the upgrade after next would find nothing to take over from.
        drop(listener);
        let deadline = Instant::now() + self.drain;
        log::info!("upgrade: the new koru has taken over; finishing {} open connections (up to {}s)", self.connections.load(Ordering::Relaxed), self.drain.as_secs());
        while self.connections.load(Ordering::Relaxed) > 0 && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(200));
        }
        let left = self.connections.load(Ordering::Relaxed);
        if left > 0 {
            log::warn!("upgrade: {left} connections still open after {}s; closing them", self.drain.as_secs());
        }
        log::info!("upgrade: this koru is done");
        // The ordinary way out: Pingora's graceful shutdown.
        if rustix::process::kill_process(rustix::process::getpid(), rustix::process::Signal::TERM).is_err() {
            std::process::exit(0);
        }
    }

    /// One connection to the upgrade socket. `Ok(true)` when the new koru
    /// took over; `Ok(false)` when it was not one, or did not get to "ready".
    fn hand_over(&self, mut conn: UnixStream) -> Result<bool, String> {
        conn.set_read_timeout(Some(STEP)).map_err(|e| e.to_string())?;
        conn.set_write_timeout(Some(STEP)).map_err(|e| e.to_string())?;
        // The socket's mode keeps others out; this is the second lock.
        let peer = rustix::net::sockopt::socket_peercred(&conn).map_err(|e| format!("upgrade socket: {e}"))?;
        let me = rustix::process::getuid();
        if peer.uid != me && !peer.uid.is_root() {
            let _ = send_line(&mut conn, "refused not the same user");
            return Err(format!("a process of another user (uid {}) asked for the sockets", peer.uid.as_raw()));
        }
        if read_line(&mut conn)? != HELLO {
            return Ok(false);
        }
        let mut sockets: Vec<(String, OwnedFd)> = Vec::new();
        for (addr, fd) in self.tcp.handover().map_err(|e| e.to_string())? {
            sockets.push((format!("tcp {addr}"), fd));
        }
        for (addr, fd) in self.udp.handover().map_err(|e| e.to_string())? {
            sockets.push((format!("udp {addr}"), fd));
        }
        for (name, fd) in self.extra.lock().unwrap_or_else(std::sync::PoisonError::into_inner).iter() {
            sockets.push((name.clone(), fd.try_clone().map_err(|e| e.to_string())?));
        }
        log::info!("upgrade: a new koru is taking over ({} sockets)", sockets.len());
        for (name, fd) in &sockets {
            send_socket(&conn, name, fd)?;
            if read_line(&mut conn)? != "ok" {
                return Err("the new koru did not take a socket".into());
            }
        }
        send_line(&mut conn, "end")?;
        // It starts up now; both accept on the same sockets meanwhile.
        conn.set_read_timeout(Some(START)).map_err(|e| e.to_string())?;
        match read_line(&mut conn) {
            Ok(line) if line == "ready" => {}
            Ok(other) => return Err(format!("the new koru said {other:?} instead of ready")),
            Err(e) => return Err(format!("the new koru did not get to serving ({e})")),
        }
        self.tcp.retire();
        self.udp.retire();
        self.retiring.send_replace(true);
        // "bye" last, with the socket's path already free for the new koru.
        let _ = std::fs::remove_file(&self.path);
        let _ = send_line(&mut conn, "bye");
        Ok(true)
    }
}

/// How to start the koru that replaces this one: the same program and
/// arguments, with `--upgrade`. Taken when koru starts: once the binary
/// on disk has been replaced, the running process can no longer tell where
/// it came from.
#[derive(Debug, Clone)]
pub struct Respawn {
    program: PathBuf,
    args: Vec<std::ffi::OsString>,
}

impl Respawn {
    pub fn capture() -> Option<Self> {
        let program = std::env::current_exe().ok()?;
        let mut args: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
        if !args.iter().any(|a| a == "--upgrade") {
            args.push("--upgrade".into());
        }
        Some(Self { program, args })
    }

    /// Start it. It connects to the upgrade socket like any new koru; if
    /// it fails to start, nothing has changed here.
    ///
    /// Started through a go-between that exits at once (`detach`), so that
    /// the new koru is not this process's child but the service manager's:
    /// systemd waits on a stop only for a main process that is its own
    /// child, and kills any other outright.
    pub fn start(&self) -> Result<(), String> {
        let mut between = std::process::Command::new(&self.program)
            .args(&self.args)
            .env(DETACH, "1")
            .env_remove(DETACHED_FROM)
            .stdin(std::process::Stdio::null())
            .spawn()
            .map_err(|e| format!("cannot start {}: {e}", self.program.display()))?;
        match between.wait() {
            Ok(status) if status.success() => Ok(()),
            Ok(status) => Err(format!("cannot start {}: {status}", self.program.display())),
            Err(e) => Err(format!("cannot start {}: {e}", self.program.display())),
        }
    }
}

const DETACH: &str = "KORU_UPGRADE_DETACH";
const DETACHED_FROM: &str = "KORU_UPGRADE_DETACHED_FROM";

/// The go-between of `Respawn::start`, to call first thing in the program.
/// `Some(result)`: this process was the go-between, has started the real
/// koru and must exit. `None`: carry on; if this is the koru a go-between
/// started, the go-between is gone by now.
pub fn detach() -> Option<Result<(), String>> {
    if std::env::var_os(DETACH).is_some() {
        let started = std::env::current_exe().and_then(|program| {
            std::process::Command::new(program)
                .args(std::env::args_os().skip(1))
                .env_remove(DETACH)
                .env(DETACHED_FROM, std::process::id().to_string())
                .stdin(std::process::Stdio::null())
                .spawn()
        });
        return Some(started.map(|_| ()).map_err(|e| format!("cannot start the new koru: {e}")));
    }
    // Wait for the go-between to be gone: only then is this process the
    // service manager's child.
    if let Some(between) = std::env::var(DETACHED_FROM).ok().and_then(|p| p.parse::<i32>().ok()) {
        let deadline = Instant::now() + Duration::from_secs(2);
        while rustix::process::getppid().is_some_and(|p| p.as_raw_nonzero().get() == between) && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(2));
        }
    }
    None
}

/// On SIGUSR2, start the koru that takes over from this one: for service
/// managers, where the new process must be started by the old (so that it
/// stays in the service). `systemctl kill -s USR2 koru`, as with nginx.
pub struct OnSignal(pub Respawn);

#[async_trait::async_trait]
impl pingora::services::background::BackgroundService for OnSignal {
    async fn start(&self, mut shutdown: pingora::server::ShutdownWatch) {
        let Ok(mut usr2) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::user_defined2()) else { return };
        loop {
            tokio::select! {
                _ = usr2.recv() => match self.0.start() {
                    Ok(()) => log::info!("upgrade: SIGUSR2: started a new koru to take over"),
                    Err(e) => log::error!("upgrade: SIGUSR2: {e}; carrying on as before"),
                },
                _ = shutdown.changed() => return,
            }
        }
    }
}

/// Tell systemd (`Type=notify`) that this process is serving, and that it
/// is the service's main process now: after an upgrade the one systemd
/// started is about to exit. Nothing when not run by systemd.
pub fn notify_systemd() {
    use std::os::unix::net::UnixDatagram;
    let Some(path) = std::env::var_os("NOTIFY_SOCKET") else { return };
    let message = format!("READY=1\nMAINPID={}\n", std::process::id());
    let Ok(socket) = UnixDatagram::unbound() else { return };
    let path = path.to_string_lossy().into_owned();
    let sent = match path.strip_prefix('@') {
        Some(name) => {
            use std::os::linux::net::SocketAddrExt;
            std::os::unix::net::SocketAddr::from_abstract_name(name.as_bytes()).and_then(|addr| socket.send_to_addr(message.as_bytes(), &addr))
        }
        None => socket.send_to(message.as_bytes(), &path),
    };
    if let Err(e) = sent {
        log::warn!("could not tell systemd that koru is ready: {e}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_new_koru_takes_the_sockets_and_the_old_one_retires() {
        let dir = std::env::temp_dir().join(format!("koru-upgrade-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("upgrade.sock");
        let (tcp, udp) = (Bound::<std::net::TcpListener>::new(), Bound::<std::net::UdpSocket>::new());
        let free = || std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
        let (a, u) = (free(), free());
        tcp.commit(tcp.prepare(&[a]).unwrap());
        udp.commit(udp.prepare(&[u]).unwrap());
        let admin = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let admin_addr = admin.local_addr().unwrap();
        let old = Upgrades::new(path.clone(), Duration::from_secs(5), tcp.clone(), udp.clone(), Arc::new(AtomicUsize::new(0)));
        old.offer("admin", admin_addr, admin.try_clone().unwrap().into());

        // The old koru's side, without the drain and exit at the end.
        let listener = UnixListener::bind(&path).unwrap();
        let served = {
            let old = old.clone();
            std::thread::spawn(move || {
                // A new koru that dies before it is ready: nothing changes.
                let first = old.hand_over(listener.accept().unwrap().0);
                let second = old.hand_over(listener.accept().unwrap().0);
                (first, second)
            })
        };
        let gone = take(&path).unwrap();
        assert_eq!((gone.tcp.len(), gone.udp.len(), gone.admin.len()), (1, 1, 1));
        drop(gone);

        let mut inherited = take(&path).unwrap();
        assert!(inherited.tcp.contains_key(&a) && inherited.udp.contains_key(&u) && inherited.admin.contains_key(&admin_addr));
        // The same socket: a connection made now is accepted through the handed-over one.
        let client = std::net::TcpStream::connect(a).unwrap();
        let taken = inherited.tcp.remove(&a).unwrap();
        assert_eq!(taken.accept().unwrap().1, client.local_addr().unwrap());
        assert!(!*old.retiring().borrow(), "nothing changes before ready");
        Inherited::finish(inherited.connection());

        let (first, second) = served.join().unwrap();
        assert!(first.unwrap_err().contains("did not get to serving"));
        assert_eq!(second, Ok(true));
        assert!(*old.retiring().borrow() && tcp.addresses().is_empty() && udp.addresses().is_empty());
        assert!(!path.exists(), "the path is free for the new koru");
        // Still listening, in the new koru's hands only.
        assert!(std::net::TcpStream::connect(a).is_ok());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn nothing_to_take_over_from() {
        assert!(take(Path::new("/nonexistent/koru-upgrade.sock")).err().unwrap().contains("no running koru"));
    }
}
