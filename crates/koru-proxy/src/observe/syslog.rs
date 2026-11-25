//! Events and the access log to syslog, for a SIEM: RFC 5424 over UDP or
//! TCP, or the local form to a Unix socket (`/dev/log`).
//!
//! The request path never waits on the network: lines go into a bounded
//! queue that one thread sends from, and when the queue is full a line is
//! dropped and counted (`koru_syslog_dropped_total`). A TCP connection that
//! fails is opened again, waiting a little longer each time.
//!
//! The message is the same JSON as the event log's line. Over UDP and the
//! Unix socket a line larger than [`DATAGRAM_MAX`] would be cut by the
//! receiver into broken JSON; it is sent without its findings instead, and
//! marked `"truncated": true`.

use std::io::Write;
use std::net::{SocketAddr, TcpStream, ToSocketAddrs, UdpSocket};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, SyncSender, TrySendError, sync_channel};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use serde::Deserialize;

/// Lines waiting to be sent, at most.
const QUEUE: usize = 8192;
/// The largest datagram sent: rsyslog's default message size.
pub const DATAGRAM_MAX: usize = 8 * 1024;
/// The largest line sent over TCP.
const STREAM_MAX: usize = 64 * 1024;

/// What goes to syslog.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    /// The event log: attacks, refusals, bans, certificates.
    Events,
    /// The access log: every request, and TCP and UDP connections.
    Access,
}

/// `[server.syslog]` as written.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawSyslog {
    /// `udp://host:port`, `tcp://host:port` or `unix:/dev/log`.
    address: String,
    facility: Option<String>,
    #[serde(default = "default_send")]
    send: Vec<Kind>,
    /// For TCP: `octet-counting` (RFC 6587, default) or `newline`.
    framing: Option<String>,
    /// The APP-NAME; `koru` unless set.
    app_name: Option<String>,
}

fn default_send() -> Vec<Kind> {
    vec![Kind::Events]
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    Udp(String),
    Tcp(String),
    Unix(std::path::PathBuf),
}

/// `[server.syslog]`, checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    pub target: Target,
    pub facility: u8,
    pub send: Vec<Kind>,
    /// TCP lines end in a newline instead of starting with their length.
    pub newline: bool,
    pub app_name: String,
}

const FACILITIES: &[(&str, u8)] = &[
    ("kern", 0),
    ("user", 1),
    ("daemon", 3),
    ("auth", 4),
    ("syslog", 5),
    ("authpriv", 10),
    ("local0", 16),
    ("local1", 17),
    ("local2", 18),
    ("local3", 19),
    ("local4", 20),
    ("local5", 21),
    ("local6", 22),
    ("local7", 23),
];

impl RawSyslog {
    pub fn parse(&self) -> Result<Settings, String> {
        let address = self.address.trim();
        let host_port = |rest: &str| -> Result<String, String> {
            let (host, port) = rest.rsplit_once(':').ok_or_else(|| format!("syslog address {address:?}: give host:port"))?;
            if host.is_empty() || port.parse::<u16>().is_err() {
                return Err(format!("syslog address {address:?}: give host:port"));
            }
            Ok(rest.to_string())
        };
        let target = if let Some(rest) = address.strip_prefix("udp://") {
            Target::Udp(host_port(rest)?)
        } else if let Some(rest) = address.strip_prefix("tcp://") {
            Target::Tcp(host_port(rest)?)
        } else if let Some(path) = address.strip_prefix("unix:").filter(|p| p.starts_with('/')) {
            Target::Unix(path.into())
        } else {
            return Err(format!("syslog address {address:?} must be udp://host:port, tcp://host:port or unix:/path"));
        };
        let facility = match self.facility.as_deref() {
            None => 16,
            Some(name) => FACILITIES.iter().find(|(n, _)| *n == name).map(|(_, f)| *f).ok_or_else(|| format!("syslog facility {name:?}: one of {}", FACILITIES.iter().map(|(n, _)| *n).collect::<Vec<_>>().join(", ")))?,
        };
        if self.send.is_empty() {
            return Err("syslog send: name at least one of events, access".into());
        }
        let newline = match self.framing.as_deref() {
            None | Some("octet-counting") => false,
            Some("newline") => true,
            Some(other) => return Err(format!("syslog framing {other:?}: octet-counting or newline")),
        };
        if self.framing.is_some() && !matches!(target, Target::Tcp(_)) {
            return Err("syslog framing is for tcp://".into());
        }
        let app_name = self.app_name.clone().unwrap_or_else(|| "koru".into());
        if app_name.is_empty() || app_name.len() > 48 || !app_name.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(format!("syslog app_name {app_name:?}: up to 48 printable characters, no spaces"));
        }
        let mut send = self.send.clone();
        send.dedup();
        Ok(Settings { target, facility, send, newline, app_name })
    }
}

/// The sender for one set of settings; its thread ends when the last
/// handle to it is dropped.
pub struct Sender {
    pub settings: Settings,
    tx: SyncSender<(Kind, u8, String)>,
}

static DROPPED: AtomicU64 = AtomicU64::new(0);
static SENT: AtomicU64 = AtomicU64::new(0);

fn current() -> &'static Mutex<Option<Arc<Sender>>> {
    static C: OnceLock<Mutex<Option<Arc<Sender>>>> = OnceLock::new();
    C.get_or_init(Default::default)
}

/// The sender for `settings`: the running one when nothing changed, so a
/// reload keeps its connection; none without settings.
pub fn sender(settings: Option<&Settings>) -> Option<Arc<Sender>> {
    let mut slot = current().lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some(settings) = settings else {
        *slot = None;
        return None;
    };
    if let Some(s) = slot.as_ref().filter(|s| &s.settings == settings) {
        return Some(s.clone());
    }
    let (tx, rx) = sync_channel(QUEUE);
    let worker = settings.clone();
    if let Err(e) = std::thread::Builder::new().name("koru-syslog".into()).spawn(move || run(worker, rx)) {
        log::error!("syslog: cannot start its thread: {e}");
        return None;
    }
    let s = Arc::new(Sender { settings: settings.clone(), tx });
    *slot = Some(s.clone());
    Some(s)
}

impl Sender {
    /// Queue one JSON line; dropped and counted when the queue is full.
    /// `severity` is syslog's: 4 warning, 5 notice, 6 informational.
    pub fn send(&self, kind: Kind, severity: u8, line: String) {
        if !self.settings.send.contains(&kind) {
            return;
        }
        match self.tx.try_send((kind, severity, line)) {
            Ok(()) => {}
            Err(TrySendError::Full(_)) | Err(TrySendError::Disconnected(_)) => {
                DROPPED.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
}

/// The syslog lines of the metrics page.
pub fn prometheus() -> String {
    if current().lock().unwrap_or_else(std::sync::PoisonError::into_inner).is_none() {
        return String::new();
    }
    format!(
        "# HELP koru_syslog_sent_total Lines sent to syslog.\n# TYPE koru_syslog_sent_total counter\nkoru_syslog_sent_total {}\n\
         # HELP koru_syslog_dropped_total Lines not sent to syslog: the queue was full, or the line could not be sent.\n# TYPE koru_syslog_dropped_total counter\nkoru_syslog_dropped_total {}\n",
        SENT.load(Ordering::Relaxed),
        DROPPED.load(Ordering::Relaxed)
    )
}

fn hostname() -> String {
    static H: OnceLock<String> = OnceLock::new();
    H.get_or_init(|| {
        std::fs::read_to_string("/proc/sys/kernel/hostname")
            .ok()
            .or_else(|| std::fs::read_to_string("/etc/hostname").ok())
            .map(|h| h.trim().to_string())
            .filter(|h| !h.is_empty() && h.bytes().all(|b| b.is_ascii_graphic()))
            .unwrap_or_else(|| "-".into())
    })
    .clone()
}

/// A JSON line small enough for `max`: as it is, or without its findings
/// and marked truncated, or only its main fields.
pub fn fit(line: &str, max: usize) -> String {
    if line.len() <= max {
        return line.to_string();
    }
    let Ok(serde_json::Value::Object(mut map)) = serde_json::from_str::<serde_json::Value>(line) else {
        return String::new();
    };
    map.remove("findings");
    map.insert("truncated".into(), true.into());
    let shorter = serde_json::Value::Object(map.clone()).to_string();
    if shorter.len() <= max {
        return shorter;
    }
    let keep = ["time", "event_id", "action", "site", "host", "client", "reason", "status", "method", "truncated"];
    map.retain(|k, _| keep.contains(&k.as_str()));
    let least = serde_json::Value::Object(map).to_string();
    if least.len() <= max { least } else { String::new() }
}

/// One syslog message: RFC 5424 for the network, the local form
/// (`<PRI>app[pid]: msg`) for a Unix socket.
pub fn format(settings: &Settings, kind: Kind, severity: u8, json: &str) -> String {
    let pri = u16::from(settings.facility) * 8 + u16::from(severity);
    match settings.target {
        Target::Unix(_) => format!("<{pri}>{}[{}]: {json}", settings.app_name, std::process::id()),
        _ => {
            let time = crate::observe::events::rfc3339(std::time::SystemTime::now());
            let msgid = match kind {
                Kind::Events => "event",
                Kind::Access => "access",
            };
            format!("<{pri}>1 {time} {} {} {} {msgid} - {json}", hostname(), settings.app_name, std::process::id())
        }
    }
}

enum Conn {
    Udp(UdpSocket, SocketAddr),
    Tcp(TcpStream),
    Unix(std::os::unix::net::UnixDatagram, std::path::PathBuf),
}

fn connect(target: &Target) -> std::io::Result<Conn> {
    match target {
        Target::Udp(addr) => {
            let to = addr.to_socket_addrs()?.next().ok_or_else(|| std::io::Error::other(format!("{addr}: no address")))?;
            let socket = UdpSocket::bind(if to.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" })?;
            Ok(Conn::Udp(socket, to))
        }
        Target::Tcp(addr) => {
            let to = addr.to_socket_addrs()?.next().ok_or_else(|| std::io::Error::other(format!("{addr}: no address")))?;
            let stream = TcpStream::connect_timeout(&to, Duration::from_secs(5))?;
            stream.set_write_timeout(Some(Duration::from_secs(5)))?;
            stream.set_nodelay(true)?;
            Ok(Conn::Tcp(stream))
        }
        Target::Unix(path) => Ok(Conn::Unix(std::os::unix::net::UnixDatagram::unbound()?, path.clone())),
    }
}

fn run(settings: Settings, rx: Receiver<(Kind, u8, String)>) {
    let mut conn: Option<Conn> = None;
    let mut wait = Duration::from_secs(1);
    let mut said = false;
    while let Ok((kind, severity, line)) = rx.recv() {
        let max = if matches!(settings.target, Target::Tcp(_)) { STREAM_MAX } else { DATAGRAM_MAX };
        // The header takes some of the room.
        let json = fit(&line, max.saturating_sub(200));
        if json.is_empty() {
            DROPPED.fetch_add(1, Ordering::Relaxed);
            continue;
        }
        let message = format(&settings, kind, severity, &json);
        if conn.is_none() {
            match connect(&settings.target) {
                Ok(c) => {
                    if said {
                        log::info!("syslog: connected again to {:?}", settings.target);
                    }
                    conn = Some(c);
                    wait = Duration::from_secs(1);
                    said = false;
                }
                Err(e) => {
                    if !said {
                        log::warn!("syslog: cannot reach {:?}: {e}; lines are dropped until it can be", settings.target);
                        said = true;
                    }
                    DROPPED.fetch_add(1, Ordering::Relaxed);
                    // Lines that come meanwhile are dropped, not queued up.
                    std::thread::sleep(wait);
                    wait = (wait * 2).min(Duration::from_secs(30));
                    while rx.try_recv().is_ok() {
                        DROPPED.fetch_add(1, Ordering::Relaxed);
                    }
                    continue;
                }
            }
        }
        let sent = match conn.as_mut() {
            Some(Conn::Udp(socket, to)) => socket.send_to(message.as_bytes(), *to).map(|_| ()),
            Some(Conn::Unix(socket, path)) => socket.send_to(message.as_bytes(), &*path).map(|_| ()),
            Some(Conn::Tcp(stream)) => {
                let framed = if settings.newline { format!("{message}\n") } else { format!("{} {message}", message.len()) };
                stream.write_all(framed.as_bytes())
            }
            None => Ok(()),
        };
        match sent {
            Ok(()) => {
                SENT.fetch_add(1, Ordering::Relaxed);
            }
            Err(e) => {
                DROPPED.fetch_add(1, Ordering::Relaxed);
                if !said {
                    log::warn!("syslog: sending to {:?} failed: {e}", settings.target);
                    said = true;
                }
                // A stream is opened again for the next line; a datagram
                // socket stays.
                if matches!(conn, Some(Conn::Tcp(_))) {
                    conn = None;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn settings(t: &str) -> Result<Settings, String> {
        toml::from_str::<RawSyslog>(t).map_err(|e| e.to_string())?.parse()
    }

    #[test]
    fn parses() {
        let s = settings("address = 'udp://10.0.0.5:514'").unwrap();
        assert_eq!((s.target.clone(), s.facility, s.send.clone(), s.newline), (Target::Udp("10.0.0.5:514".into()), 16, vec![Kind::Events], false));
        let s = settings("address = 'tcp://siem.example:6514'\nfacility = 'local3'\nsend = ['events', 'access']\nframing = 'newline'").unwrap();
        assert_eq!((s.facility, s.send.len(), s.newline), (19, 2, true));
        assert_eq!(settings("address = 'unix:/dev/log'").unwrap().target, Target::Unix("/dev/log".into()));
        assert!(settings("address = '10.0.0.5:514'").unwrap_err().contains("must be udp://"));
        assert!(settings("address = 'udp://10.0.0.5'").unwrap_err().contains("host:port"));
        assert!(settings("address = 'udp://a:1'\nfacility = 'mail2'").unwrap_err().contains("facility"));
        assert!(settings("address = 'udp://a:1'\nframing = 'newline'").unwrap_err().contains("for tcp"));
        assert!(settings("address = 'udp://a:1'\nsend = []").unwrap_err().contains("at least one"));
        assert!(settings("address = 'udp://a:1'\nsend = ['debug']").is_err());
    }

    #[test]
    fn formats() {
        let s = settings("address = 'udp://a:1'\nfacility = 'local0'").unwrap();
        let m = format(&s, Kind::Events, 4, "{\"action\":\"block\"}");
        // local0 (16) * 8 + warning (4) = 132.
        assert!(m.starts_with("<132>1 20"), "{m}");
        assert!(m.ends_with(&format!(" koru {} event - {{\"action\":\"block\"}}", std::process::id())), "{m}");
        let local = settings("address = 'unix:/dev/log'").unwrap();
        assert_eq!(format(&local, Kind::Access, 6, "{}"), format!("<134>koru[{}]: {{}}", std::process::id()));
    }

    #[test]
    fn large_lines_are_shortened_whole() {
        let big = serde_json::json!({"event_id": "e1", "action": "block", "reason": "attack", "findings": [{"evidence": "x".repeat(20_000)}]}).to_string();
        let short = fit(&big, DATAGRAM_MAX);
        let v: serde_json::Value = serde_json::from_str(&short).unwrap();
        assert_eq!((v["event_id"].as_str(), v["truncated"].as_bool(), v.get("findings")), (Some("e1"), Some(true), None));
        assert_eq!(fit("{\"a\":1}", DATAGRAM_MAX), "{\"a\":1}");
        let huge_reason = serde_json::json!({"event_id": "e2", "reason": "r".repeat(20_000), "other": 1}).to_string();
        assert_eq!(fit(&huge_reason, DATAGRAM_MAX), "", "nothing whole fits: not sent");
    }
}
