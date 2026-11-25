//! TCP pass-through by server name. On an HTTPS port, connections whose
//! TLS hello asks for one of the `[[stream]]` names are not decrypted:
//! their bytes go straight to another server (a TURN relay, say, which
//! must share port 443 because that is all some firewalls let through).
//! Every other connection gets koru's own TLS and HTTP handling.
//!
//! Nothing is read off the connection to decide: the hello is peeked at
//! and left in place for whoever handles the connection next.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use pingora::apps::ServerApp;
use pingora::listeners::tls::Acceptor;
use pingora::protocols::Stream;
use pingora::proxy::HttpProxy;
use pingora::server::ShutdownWatch;
use serde::Deserialize;
use tokio::io::AsyncWriteExt;

use crate::web::proxy::{KoruProxy, SharedRuntime};
use crate::upstreams::resolve::Resolver;

/// How long a client has to send its TLS hello.
const HELLO_WITHIN: Duration = Duration::from_secs(10);
/// How long Pingora waits for the next request on a connection kept open.
const KEPT_OPEN: Duration = Duration::from_secs(60);

/// Connections whose next request head is awaited, by the client's address
/// and port: `head_arrived` marks one, and the wait in `Router::serve` ends.
static AWAITED: std::sync::LazyLock<std::sync::Mutex<std::collections::HashMap<SocketAddr, Arc<std::sync::atomic::AtomicBool>>>> = std::sync::LazyLock::new(Default::default);

/// A request's head has been read from this client's connection.
pub fn head_arrived(client: Option<SocketAddr>) {
    let Some(client) = client else { return };
    let mut awaited = AWAITED.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(flag) = awaited.remove(&client) {
        flag.store(true, std::sync::atomic::Ordering::Release);
    }
}

/// Takes a connection off `AWAITED` however its serving ends.
struct Awaiting(SocketAddr, Arc<std::sync::atomic::AtomicBool>);

impl Drop for Awaiting {
    fn drop(&mut self) {
        let mut awaited = AWAITED.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if awaited.get(&self.0).is_some_and(|flag| Arc::ptr_eq(flag, &self.1)) {
            awaited.remove(&self.0);
        }
    }
}
/// A TLS record is at most this long.
const MAX_RECORD: usize = 16_384 + 2_048;

/// `[[stream]]` as written in the file.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawStream {
    hosts: Vec<String>,
    upstream: String,
    proxy_protocol: Option<String>,
    #[serde(default = "default_connect_timeout")]
    connect_timeout_secs: u64,
    /// Close after this long with nothing either way; never, unless set.
    idle_timeout_secs: Option<u64>,
    /// With it, koru ends the TLS itself and forwards plain TCP: `"acme"`
    /// or `{ cert, key }`. Without it the connection is passed through.
    tls: Option<crate::config::RawTls>,
}

/// Where the certificate of a TLS-terminating stream comes from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StreamTls {
    Files { cert: String, key: String },
    Acme,
}

fn default_connect_timeout() -> u64 {
    5
}

/// `[[tcp]]` or `[[udp]]` as written in the file: a port of its own,
/// forwarded whole to one upstream.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawPort {
    listen: String,
    upstream: String,
    name: Option<String>,
    /// TCP: "v1" or "v2". UDP: "v2" only.
    proxy_protocol: Option<String>,
    /// UDP only: "every-datagram" (default) or "first-datagram".
    proxy_protocol_framing: Option<String>,
    #[serde(default = "default_connect_timeout")]
    connect_timeout_secs: u64,
    /// TCP: none unless set. UDP: 60 seconds unless set.
    idle_timeout_secs: Option<u64>,
    /// UDP only: client sessions at once.
    max_sessions: Option<usize>,
    #[serde(default)]
    ip_allow: Vec<String>,
    #[serde(default)]
    ip_deny: Vec<String>,
}

/// Where a connection is forwarded: an upstream `host:port`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    pub host: String,
    pub port: u16,
    pub ip: Option<IpAddr>,
}

impl Target {
    pub fn parse(upstream: &str) -> Result<Self, String> {
        let (host, port) = upstream.rsplit_once(':').ok_or_else(|| format!("upstream {upstream:?} must be host:port"))?;
        let port: u16 = port.parse().map_err(|_| format!("upstream {upstream:?} must be host:port"))?;
        let host = host.trim_matches(['[', ']']).to_string();
        if host.is_empty() || host.contains(['/', ' ']) || port == 0 {
            return Err(format!("upstream {upstream:?} must be host:port, without a scheme: the connection is passed on as it is"));
        }
        Ok(Self { ip: host.parse().ok(), host, port })
    }

    /// The upstream's name, when it is given as one (to resolve ahead).
    pub fn host_name(&self) -> Option<&str> {
        self.ip.is_none().then_some(self.host.as_str())
    }

    pub async fn address(&self, resolver: &Arc<Resolver>) -> Result<SocketAddr, String> {
        let ip = match self.ip {
            Some(ip) => ip,
            None => resolver.resolve(&self.host).await?,
        };
        Ok(SocketAddr::new(ip, self.port))
    }
}

impl std::fmt::Display for Target {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.host.contains(':') { write!(f, "[{}]:{}", self.host, self.port) } else { write!(f, "{}:{}", self.host, self.port) }
    }
}

/// Which protocol a `[[tcp]]` or `[[udp]]` entry forwards.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    Tcp,
    Udp,
}

/// One `[[tcp]]` or `[[udp]]`.
#[derive(Debug, Clone)]
pub struct PortRoute {
    /// For logs: `name`, or the listen address.
    pub name: String,
    pub listen: SocketAddr,
    pub target: Target,
    pub proxy_protocol: Option<ProxyProtocol>,
    /// UDP: the PROXY header on every datagram, or only a session's first.
    pub proxy_protocol_every_datagram: bool,
    pub connect_timeout: Duration,
    pub idle_timeout: Option<Duration>,
    pub max_sessions: usize,
    pub ip_allow: crate::access::policy::IpSet,
    pub ip_deny: crate::access::policy::IpSet,
}

impl PortRoute {
    pub fn parse(raw: RawPort, transport: Transport) -> Result<Self, String> {
        let listen: SocketAddr = raw.listen.parse().map_err(|_| format!("listen {:?} must be an ip:port address", raw.listen))?;
        let target = Target::parse(&raw.upstream)?;
        let proxy_protocol = match (raw.proxy_protocol.as_deref(), transport) {
            (None, _) => None,
            (Some("v1"), Transport::Udp) => return Err("proxy_protocol \"v1\" has no form for UDP; use \"v2\"".into()),
            (Some("v1"), _) => Some(ProxyProtocol::V1),
            (Some("v2"), _) => Some(ProxyProtocol::V2),
            (Some(other), _) => return Err(format!("proxy_protocol must be \"v1\" or \"v2\", not {other:?}")),
        };
        let proxy_protocol_every_datagram = match (raw.proxy_protocol_framing.as_deref(), transport) {
            (None, _) => true,
            (Some(_), Transport::Tcp) => return Err("proxy_protocol_framing is for [[udp]]".into()),
            (Some(_), _) if proxy_protocol.is_none() => return Err("proxy_protocol_framing needs proxy_protocol = \"v2\"".into()),
            (Some("every-datagram"), _) => true,
            (Some("first-datagram"), _) => false,
            (Some(other), _) => return Err(format!("proxy_protocol_framing must be \"every-datagram\" or \"first-datagram\", not {other:?}")),
        };
        if raw.max_sessions.is_some() && transport == Transport::Tcp {
            return Err("max_sessions is for [[udp]]".into());
        }
        if raw.connect_timeout_secs == 0 || raw.idle_timeout_secs == Some(0) || raw.max_sessions == Some(0) {
            return Err("connect_timeout_secs, idle_timeout_secs and max_sessions must be at least 1".into());
        }
        let idle_timeout = match transport {
            Transport::Tcp => raw.idle_timeout_secs.map(Duration::from_secs),
            Transport::Udp => Some(Duration::from_secs(raw.idle_timeout_secs.unwrap_or(60))),
        };
        Ok(Self {
            name: raw.name.filter(|n| !n.trim().is_empty()).unwrap_or_else(|| raw.listen.clone()),
            listen,
            target,
            proxy_protocol,
            proxy_protocol_every_datagram,
            connect_timeout: Duration::from_secs(raw.connect_timeout_secs),
            idle_timeout,
            max_sessions: raw.max_sessions.unwrap_or(10_000),
            ip_allow: crate::access::policy::IpSet::parse(&raw.ip_allow).map_err(|e| format!("ip_allow: {e}"))?,
            ip_deny: crate::access::policy::IpSet::parse(&raw.ip_deny).map_err(|e| format!("ip_deny: {e}"))?,
        })
    }

    /// Whether a connection that arrived on `local` is for this entry.
    pub fn listens_on(&self, local: SocketAddr) -> bool {
        self.listen.port() == local.port() && (self.listen.ip().is_unspecified() || self.listen.ip() == local.ip())
    }

    /// Whether this client may use it.
    pub fn admits(&self, client: Option<IpAddr>) -> bool {
        let Some(ip) = client else { return self.ip_allow.is_empty() };
        !self.ip_deny.contains(ip) && (self.ip_allow.is_empty() || self.ip_allow.contains(ip))
    }
}

/// Copy both ways until both sides are done, or nothing has moved either
/// way for `idle`. Returns (bytes from `a`, bytes from `b`).
pub async fn copy_both<A, B>(a: &mut A, b: &mut B, idle: Option<Duration>) -> std::io::Result<(u64, u64)>
where
    A: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    B: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    use tokio::io::AsyncReadExt;
    let Some(idle) = idle else { return tokio::io::copy_bidirectional(a, b).await };
    let (mut ar, mut aw) = tokio::io::split(a);
    let (mut br, mut bw) = tokio::io::split(b);
    let (mut abuf, mut bbuf) = (vec![0u8; 16 * 1024], vec![0u8; 16 * 1024]);
    let (mut from_a, mut from_b) = (0u64, 0u64);
    let (mut a_open, mut b_open) = (true, true);
    while a_open || b_open {
        tokio::select! {
            r = ar.read(&mut abuf), if a_open => {
                let n = r?;
                if n == 0 { a_open = false; let _ = bw.shutdown().await; } else { bw.write_all(&abuf[..n]).await?; from_a += n as u64; }
            }
            r = br.read(&mut bbuf), if b_open => {
                let n = r?;
                if n == 0 { b_open = false; let _ = aw.shutdown().await; } else { aw.write_all(&bbuf[..n]).await?; from_b += n as u64; }
            }
            () = tokio::time::sleep(idle) => return Err(std::io::Error::new(std::io::ErrorKind::TimedOut, format!("idle for {}s", idle.as_secs()))),
        }
    }
    Ok((from_a, from_b))
}

/// The header that tells the upstream who the client is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyProtocol {
    V1,
    V2,
}

/// One `[[stream]]`: server names passed through to an upstream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamRoute {
    /// Lower-case names; `.example.com` for `*.example.com`.
    exact: Vec<String>,
    suffixes: Vec<String>,
    pub host: String,
    pub port: u16,
    pub ip: Option<IpAddr>,
    pub proxy_protocol: Option<ProxyProtocol>,
    pub connect_timeout: Duration,
    pub idle_timeout: Option<Duration>,
    /// koru ends the TLS and forwards plain TCP (nginx's `stream { ssl }`).
    pub tls: Option<StreamTls>,
    /// The names as written, for the certificate.
    pub hosts: Vec<String>,
}

impl StreamRoute {
    pub fn parse(raw: RawStream) -> Result<Self, String> {
        if raw.hosts.is_empty() {
            return Err("hosts must not be empty".into());
        }
        let (mut exact, mut suffixes) = (Vec::new(), Vec::new());
        for h in &raw.hosts {
            let h = h.trim().to_ascii_lowercase();
            match h.strip_prefix("*.") {
                Some(rest) if !rest.is_empty() && !rest.contains('*') => suffixes.push(format!(".{rest}")),
                None if !h.is_empty() && !h.contains(['*', '/', ':', ' ']) => exact.push(h),
                _ => return Err(format!("{h:?} is not a host name (a name, or *.name)")),
            }
        }
        let (host, port) = raw.upstream.rsplit_once(':').ok_or_else(|| format!("upstream {:?} must be host:port", raw.upstream))?;
        let port: u16 = port.parse().map_err(|_| format!("upstream {:?} must be host:port", raw.upstream))?;
        let host = host.trim_matches(['[', ']']).to_string();
        if host.is_empty() || host.contains(['/', ' ']) || port == 0 {
            return Err(format!("upstream {:?} must be host:port, without a scheme: the connection is passed on as it is", raw.upstream));
        }
        let proxy_protocol = match raw.proxy_protocol.as_deref() {
            None => None,
            Some("v1") => Some(ProxyProtocol::V1),
            Some("v2") => Some(ProxyProtocol::V2),
            Some(other) => return Err(format!("proxy_protocol must be \"v1\" or \"v2\", not {other:?}")),
        };
        if raw.connect_timeout_secs == 0 || raw.idle_timeout_secs == Some(0) {
            return Err("connect_timeout_secs and idle_timeout_secs must be at least 1".into());
        }
        let tls = match raw.tls {
            None => None,
            Some(crate::config::RawTls::Files { cert, key }) => Some(StreamTls::Files { cert, key }),
            Some(crate::config::RawTls::Mode(m)) if m == "acme" => Some(StreamTls::Acme),
            Some(crate::config::RawTls::Mode(other)) => return Err(format!("tls must be \"acme\" or {{ cert = \"…\", key = \"…\" }}, not {other:?}")),
        };
        Ok(Self {
            exact,
            suffixes,
            ip: host.parse().ok(),
            host,
            port,
            proxy_protocol,
            connect_timeout: Duration::from_secs(raw.connect_timeout_secs),
            idle_timeout: raw.idle_timeout_secs.map(Duration::from_secs),
            tls,
            hosts: raw.hosts.iter().map(|h| h.trim().to_ascii_lowercase()).collect(),
        })
    }

    pub fn matches(&self, name: &str) -> bool {
        self.exact.iter().any(|h| h == name) || self.suffixes.iter().any(|s| name.len() > s.len() && name.ends_with(s.as_str()))
    }

    /// The exact names, for telling a clash with a site's hosts.
    pub fn names(&self) -> impl Iterator<Item = &str> {
        self.exact.iter().map(String::as_str)
    }

    /// The upstream's name, when it is given as one (to resolve ahead).
    pub fn host_name(&self) -> Option<&str> {
        self.ip.is_none().then_some(self.host.as_str())
    }
}

/// What koru needs from a ClientHello: the server name, and the ALPN
/// protocols offered.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Hello {
    /// Lower-case, without a trailing dot; `None` when absent or not a
    /// plain host name.
    pub name: Option<String>,
    pub alpn: Vec<Vec<u8>>,
}

/// The server name a ClientHello asks for, from its first TLS record.
pub fn server_name(record: &[u8]) -> Option<String> {
    parse_hello(record)?.name
}

/// The server name and ALPN list of a ClientHello, from its first TLS record.
pub fn parse_hello(record: &[u8]) -> Option<Hello> {
    fn take<'a>(buf: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
        if buf.len() < n {
            return None;
        }
        let (head, rest) = buf.split_at(n);
        *buf = rest;
        Some(head)
    }
    fn len(buf: &mut &[u8], bytes: usize) -> Option<usize> {
        Some(take(buf, bytes)?.iter().fold(0usize, |n, &b| (n << 8) | usize::from(b)))
    }
    let mut buf = record;
    // Record: handshake(22), version, length.
    if *take(&mut buf, 1)?.first()? != 22 {
        return None;
    }
    take(&mut buf, 2)?;
    let n = len(&mut buf, 2)?;
    let mut hello = take(&mut buf, n)?;
    // Handshake: client_hello(1), length.
    if *take(&mut hello, 1)?.first()? != 1 {
        return None;
    }
    let n = len(&mut hello, 3)?;
    let mut body = take(&mut hello, n)?;
    take(&mut body, 2 + 32)?; // version, random
    let n = len(&mut body, 1)?;
    take(&mut body, n)?; // session id
    let n = len(&mut body, 2)?;
    take(&mut body, n)?; // cipher suites
    let n = len(&mut body, 1)?;
    take(&mut body, n)?; // compression methods
    let mut out = Hello::default();
    // No extensions at all: a hello without a name.
    let Some(n) = len(&mut body, 2) else { return Some(out) };
    let mut extensions = take(&mut body, n)?;
    while !extensions.is_empty() {
        let kind = len(&mut extensions, 2)?;
        let n = len(&mut extensions, 2)?;
        let mut data = take(&mut extensions, n)?;
        match kind {
            // server_name: a list of (type, name); type 0 is a host name.
            0 => {
                let n = len(&mut data, 2)?;
                let mut names = take(&mut data, n)?;
                while !names.is_empty() {
                    let kind = *take(&mut names, 1)?.first()?;
                    let n = len(&mut names, 2)?;
                    let name = take(&mut names, n)?;
                    if kind == 0 {
                        let name = std::str::from_utf8(name).ok()?.trim_end_matches('.').to_ascii_lowercase();
                        out.name = (!name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')).then_some(name);
                        break;
                    }
                }
            }
            // application_layer_protocol_negotiation: a list of (length, name).
            16 => {
                let n = len(&mut data, 2)?;
                let mut list = take(&mut data, n)?;
                while !list.is_empty() {
                    let n = len(&mut list, 1)?;
                    out.alpn.push(take(&mut list, n)?.to_vec());
                }
            }
            _ => {}
        }
    }
    Some(out)
}

/// The PROXY protocol header announcing `client` (as seen by us on `local`).
pub fn proxy_header(version: ProxyProtocol, client: SocketAddr, local: SocketAddr) -> Vec<u8> {
    header(version, client, local, 0x1, None)
}

/// The same, for a connection passed through by its TLS server name: v2
/// also carries the name as an AUTHORITY TLV (0x02), "the exact copy of
/// the server_name extension".
pub fn proxy_header_for_name(version: ProxyProtocol, client: SocketAddr, local: SocketAddr, name: &str) -> Vec<u8> {
    header(version, client, local, 0x1, Some(name))
}

/// The PROXY protocol v2 header for a UDP datagram from `client` to
/// `local` (transport DGRAM: family bytes 0x12 and 0x22). Version 1 has no
/// form for UDP.
pub fn proxy_header_udp(client: SocketAddr, local: SocketAddr) -> Vec<u8> {
    header(ProxyProtocol::V2, client, local, 0x2, None)
}

/// `transport`: 0x1 for a stream (TCP), 0x2 for datagrams (UDP), as the low
/// half of the v2 family byte.
fn header(version: ProxyProtocol, client: SocketAddr, local: SocketAddr, transport: u8, authority: Option<&str>) -> Vec<u8> {
    // An IPv4 client on an IPv6 socket is an IPv4 client.
    let plain = |a: SocketAddr| match a.ip() {
        IpAddr::V6(v6) => SocketAddr::new(v6.to_ipv4_mapped().map_or(a.ip(), IpAddr::V4), a.port()),
        IpAddr::V4(_) => a,
    };
    let (client, local) = (plain(client), plain(local));
    match (version, client.ip(), local.ip()) {
        (ProxyProtocol::V1, IpAddr::V4(c), IpAddr::V4(l)) => format!("PROXY TCP4 {c} {l} {} {}\r\n", client.port(), local.port()).into_bytes(),
        (ProxyProtocol::V1, IpAddr::V6(c), IpAddr::V6(l)) => format!("PROXY TCP6 {c} {l} {} {}\r\n", client.port(), local.port()).into_bytes(),
        (ProxyProtocol::V1, _, _) => b"PROXY UNKNOWN\r\n".to_vec(),
        (ProxyProtocol::V2, c, l) => {
            let mut out = b"\r\n\r\n\0\r\nQUIT\n".to_vec();
            out.push(0x21); // version 2, command PROXY
            let mut addrs = Vec::new();
            match (c, l) {
                (IpAddr::V4(c), IpAddr::V4(l)) => {
                    out.push(0x10 | transport); // IPv4: TCP 0x11, UDP 0x12
                    addrs.extend_from_slice(&c.octets());
                    addrs.extend_from_slice(&l.octets());
                }
                (IpAddr::V6(c), IpAddr::V6(l)) => {
                    out.push(0x20 | transport); // IPv6: TCP 0x21, UDP 0x22
                    addrs.extend_from_slice(&c.octets());
                    addrs.extend_from_slice(&l.octets());
                }
                _ => {
                    // Mixed families: say only that it is proxied.
                    out.push(0x00);
                    out.extend_from_slice(&[0, 0]);
                    return out;
                }
            }
            addrs.extend_from_slice(&client.port().to_be_bytes());
            addrs.extend_from_slice(&local.port().to_be_bytes());
            if let Some(name) = authority.filter(|n| !n.is_empty() && n.len() <= 255) {
                addrs.push(crate::net::proxyproto::TLV_AUTHORITY);
                addrs.extend_from_slice(&(name.len() as u16).to_be_bytes());
                addrs.extend_from_slice(name.as_bytes());
            }
            out.extend_from_slice(&(addrs.len() as u16).to_be_bytes());
            out.extend_from_slice(&addrs);
            out
        }
    }
}

/// Decides, per connection, between pass-through and koru's own handling.
pub struct Router {
    pub http: Arc<HttpProxy<KoruProxy>>,
    /// What does the TLS of the HTTPS listeners (which ones those are is
    /// in the configuration in force: `Runtime::is_https`).
    pub acceptor: Option<Acceptor>,
    pub runtime: SharedRuntime,
    pub resolver: Arc<Resolver>,
    /// The certificates of the configuration, to tell which names need on-demand TLS.
    pub certs: Option<Arc<crate::certs::tls::SniResolver>>,
    pub on_demand: Option<Arc<crate::certs::ondemand::OnDemand>>,
    /// TLS-ALPN-01 challenges being answered.
    pub alpn: Arc<crate::certs::acme::AlpnChallenges>,
    /// The TLS of `[[stream]]` entries koru terminates: the same
    /// certificates, no ALPN list (a TURN client's own is not refused), no
    /// client certificates.
    pub stream_tls: Option<pingora::tls::TlsAcceptor>,
}

/// The TLS setup for terminated streams, from the certificate resolver.
pub fn stream_acceptor(certs: Arc<crate::certs::tls::SniResolver>) -> pingora::tls::TlsAcceptor {
    pingora::tls::install_default_crypto_provider();
    let config = pingora::tls::ServerConfig::builder().with_no_client_auth().with_cert_resolver(certs);
    pingora::tls::TlsAcceptor::from(Arc::new(config))
}

/// A fatal `unrecognized_name` TLS alert: the end of a handshake for a name
/// koru will not serve, saying nothing about what it does serve.
const UNRECOGNIZED_NAME: [u8; 7] = [0x15, 0x03, 0x01, 0x00, 0x02, 0x02, 0x70];

/// Serves one certificate, whatever the hello: a TLS-ALPN-01 challenge.
#[derive(Debug)]
struct OneCert(Arc<pingora::tls::sign::CertifiedKey>);

impl pingora::tls::ResolvesServerCert for OneCert {
    fn resolve(&self, _hello: pingora::tls::ClientHello<'_>) -> Option<Arc<pingora::tls::sign::CertifiedKey>> {
        Some(self.0.clone())
    }
}

/// Record `client` as the connection's peer, so that everything after
/// (sites, logs, limits, pass-through) sees the client, not the balancer.
fn set_peer(l4: &mut pingora::protocols::l4::stream::Stream, client: SocketAddr, local: Option<SocketAddr>) {
    use pingora::protocols::GetSocketDigest;
    use pingora::protocols::l4::socket::SocketAddr as PSocketAddr;
    use std::os::unix::io::AsRawFd;
    let digest = pingora::protocols::SocketDigest::from_raw_fd(l4.as_raw_fd());
    let _ = digest.peer_addr.set(Some(PSocketAddr::Inet(client)));
    let _ = digest.local_addr.set(local.map(PSocketAddr::Inet));
    l4.set_socket_digest(digest);
}

fn inet(addr: Option<&pingora::protocols::l4::socket::SocketAddr>) -> Option<SocketAddr> {
    addr.and_then(|a| a.as_inet()).copied()
}

impl Router {
    /// Serve HTTP on a connection, ending it if the head of its next
    /// request does not arrive in time.
    ///
    /// Pingora gives up on a read after a minute, but on each read anew: a
    /// client that sends a byte every fifty seconds holds its connection for
    /// as long as it likes, and a thousand such cost a thousand tasks and
    /// descriptors (slowloris). Here the whole head has `header_timeout`,
    /// counted from the connection's first moment; on a connection kept
    /// open, from when Pingora would have closed it idle. For HTTP/2 the
    /// time covers the connection's preface and first request; after that
    /// its own idle timeout applies.
    async fn serve(&self, session: Stream, shutdown: &ShutdownWatch) -> Option<Stream> {
        use std::sync::atomic::{AtomicBool, Ordering};
        let first = crate::net::listeners::first_request();
        let rt = self.runtime.load();
        let client = session.get_socket_digest().as_ref().and_then(|d| inet(d.peer_addr()));
        let (Some(limit), Some(client)) = (rt.header_timeout, client) else {
            return self.http.process_new(session, shutdown).await;
        };
        drop(rt);
        let limit = if first { limit } else { limit + KEPT_OPEN };
        let arrived = Arc::new(AtomicBool::new(false));
        AWAITED.lock().unwrap_or_else(std::sync::PoisonError::into_inner).insert(client, arrived.clone());
        let _awaiting = Awaiting(client, arrived.clone());
        let too_slow = async {
            tokio::time::sleep(limit).await;
            if arrived.load(Ordering::Acquire) {
                std::future::pending::<()>().await;
            }
        };
        tokio::select! {
            biased;
            next = self.http.process_new(session, shutdown) => next,
            () = too_slow => {
                crate::net::listeners::GATE.slow_head.fetch_add(1, Ordering::Relaxed);
                log::debug!("connection from {client} closed: no request head within {limit:?}");
                None
            }
        }
    }

    /// The first TLS record on the connection, left in place.
    async fn peek_hello(l4: &mut pingora::protocols::l4::stream::Stream) -> Option<Vec<u8>> {
        use pingora::protocols::Peek;
        let mut head = [0u8; 5];
        if !l4.try_peek(&mut head).await.ok()? || head[0] != 22 {
            return None;
        }
        let n = usize::from(u16::from_be_bytes([head[3], head[4]]));
        if n == 0 || n > MAX_RECORD {
            return None;
        }
        let mut record = vec![0u8; 5 + n];
        l4.try_peek(&mut record).await.ok()?.then_some(record)
    }

    /// Complete a TLS-ALPN-01 handshake with the challenge certificate,
    /// then close: the authority only looks at the certificate.
    async fn answer_challenge(l4: pingora::protocols::l4::stream::Stream, cert: Arc<pingora::tls::sign::CertifiedKey>) {
        let mut config = pingora::tls::ServerConfig::builder().with_no_client_auth().with_cert_resolver(Arc::new(OneCert(cert)));
        config.alpn_protocols = vec![crate::certs::acme::ACME_TLS_ALPN.to_vec()];
        let acceptor = pingora::tls::TlsAcceptor::from(Arc::new(config));
        if let Ok(Ok(mut tls)) = tokio::time::timeout(HELLO_WITHIN, acceptor.accept(l4)).await {
            let _ = tls.shutdown().await;
        }
    }

    /// A `[[stream]]` connection: carried both ways to its upstream, as it
    /// is or, with `tls` set, after koru has ended its TLS.
    async fn pass_through(&self, l4: pingora::protocols::l4::stream::Stream, route: &StreamRoute, name: &str, client: Option<SocketAddr>, local: Option<SocketAddr>) {
        let target = Target { host: route.host.clone(), port: route.port, ip: route.ip };
        if route.tls.is_none() {
            return self.forward(l4, "stream", name, &target, route.proxy_protocol, route.connect_timeout, route.idle_timeout, client, local, Some(name)).await;
        }
        let Some(acceptor) = &self.stream_tls else { return };
        match tokio::time::timeout(HELLO_WITHIN, acceptor.accept(l4)).await {
            Ok(Ok(tls)) => self.forward(tls, "stream", name, &target, route.proxy_protocol, route.connect_timeout, route.idle_timeout, client, local, Some(name)).await,
            Ok(Err(e)) => log::debug!("stream {name}: TLS handshake with {client:?} failed: {e}"),
            Err(_) => {}
        }
    }

    /// Carry bytes both ways between a connection and `target` until
    /// either side is done (or, with `idle`, nothing moves for that long),
    /// and write one access-log line.
    #[allow(clippy::too_many_arguments)]
    async fn forward<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
        &self,
        mut l4: S,
        kind: &str,
        name: &str,
        target: &Target,
        proxy_protocol: Option<ProxyProtocol>,
        connect_timeout: Duration,
        idle: Option<Duration>,
        client: Option<SocketAddr>,
        local: Option<SocketAddr>,
        // The TLS server name, sent as an AUTHORITY TLV with a v2 header.
        authority: Option<&str>,
    ) {
        let started = Instant::now();
        let connect = async {
            let addr = target.address(&self.resolver).await?;
            let mut up = tokio::net::TcpStream::connect(addr).await.map_err(|e| e.to_string())?;
            let _ = up.set_nodelay(true);
            if let (Some(version), Some(client), Some(local)) = (proxy_protocol, client, local) {
                let h = match authority {
                    Some(name) => proxy_header_for_name(version, client, local, name),
                    None => proxy_header(version, client, local),
                };
                up.write_all(&h).await.map_err(|e| e.to_string())?;
            }
            Ok::<_, String>(up)
        };
        let outcome = match tokio::time::timeout(connect_timeout, connect).await {
            Ok(Ok(mut up)) => copy_both(&mut l4, &mut up, idle).await.map_err(|e| e.to_string()),
            Ok(Err(e)) => Err(format!("cannot connect: {e}")),
            Err(_) => Err(format!("cannot connect: no answer in {}s", connect_timeout.as_secs())),
        };
        let (sent, received, error) = match outcome {
            Ok((from_client, to_client)) => (from_client, to_client, None),
            Err(e) => (0, 0, Some(e)),
        };
        if let Some(e) = &error
            && e.starts_with("cannot connect")
        {
            log::warn!("{kind} {name}: upstream {target}: {e}");
        }
        self.runtime.load().log_stream(serde_json::json!({
            kind: name,
            "client": client.map(|a| a.ip().to_string()),
            "upstream": target.to_string(),
            "bytes_from_client": sent,
            "bytes_to_client": received,
            "duration_ms": started.elapsed().as_millis() as u64,
            "error": error,
        }));
    }
}

#[async_trait]
impl ServerApp for Router {
    async fn process_new(self: &Arc<Self>, session: Stream, shutdown: &ShutdownWatch) -> Option<Stream> {
        // A connection coming back for its next request has its TLS already.
        if session.get_ssl_digest().is_some() {
            return self.serve(session, shutdown).await;
        }
        let digest = session.get_socket_digest();
        let local = digest.as_ref().and_then(|d| inet(d.local_addr()));
        let mut client = digest.as_ref().and_then(|d| inet(d.peer_addr()));
        let rt = self.runtime.load_full();
        let balancer = client.is_some_and(|c| rt.proxy_protocol_from.contains(c.ip()));
        let https = self.acceptor.is_some() && local.is_some_and(|l| rt.is_https(l));
        // A [[tcp]] port: forwarded whole, never HTTP.
        let tcp = local.and_then(|l| rt.tcp.iter().find(|t| t.listens_on(l)).cloned());
        if !balancer && !https && tcp.is_none() {
            return self.serve(session, shutdown).await;
        }
        // Only a plain TCP connection can be peeked at and handed on.
        let Ok(mut l4) = session.into_any().downcast::<pingora::protocols::l4::stream::Stream>() else { return None };

        if balancer {
            match tokio::time::timeout(HELLO_WITHIN, crate::net::proxyproto::read(&mut *l4)).await {
                Ok(Ok(Some(real))) => {
                    set_peer(&mut l4, real, local);
                    client = Some(real);
                }
                // The balancer's own connection (a health check): its address stays.
                Ok(Ok(None)) => {}
                Ok(Err(e)) => {
                    log::debug!("connection from load balancer {client:?} refused: {e}");
                    return None;
                }
                Err(_) => return None,
            }
        }
        if let Some(t) = tcp {
            if !t.admits(client.map(|c| c.ip())) {
                log::debug!("tcp {}: {client:?} is not allowed", t.name);
                rt.log_stream(serde_json::json!({ "tcp": t.name, "client": client.map(|a| a.ip().to_string()), "error": "client address not allowed" }));
                return None;
            }
            self.forward(*l4, "tcp", &t.name, &t.target, t.proxy_protocol, t.connect_timeout, t.idle_timeout, client, local, None).await;
            return None;
        }
        if balancer && !https {
            // Plain HTTP: its later requests come back here without a
            // header, so they are served here, not handed back.
            let mut next: Stream = l4;
            while let Some(again) = self.serve(next, shutdown).await {
                next = again;
            }
            return None;
        }
        let Some(acceptor) = &self.acceptor else { return None };

        let on_demand = self.on_demand.as_ref().filter(|_| rt.on_demand_sites);
        // Every hello is looked at before the handshake: for its JA4
        // fingerprint, and for pass-through and on-demand names. The
        // handshake's time limit covers the wait for it, so a client that
        // sends nothing is cut off at the same moment as before; with no
        // limit set, a site with pass-through or on-demand names still
        // gives it HELLO_WITHIN, as it always has.
        let deadline = rt.handshake_timeout.or_else(|| (!rt.streams.is_empty() || on_demand.is_some()).then_some(HELLO_WITHIN)).map(|d| tokio::time::Instant::now() + d);
        let record = match deadline {
            Some(at) => match tokio::time::timeout_at(at, Self::peek_hello(&mut l4)).await {
                Ok(record) => record,
                Err(_) => {
                    if rt.handshake_timeout.is_some() {
                        crate::net::listeners::GATE.slow_handshake.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    }
                    log::debug!("no TLS hello from {client:?} in time");
                    return None;
                }
            },
            None => Self::peek_hello(&mut l4).await,
        };
        let ja4 = record.as_deref().and_then(crate::net::ja4::of_record);
        if !rt.streams.is_empty() || on_demand.is_some() {
            let hello = record.as_deref().and_then(parse_hello).unwrap_or_default();
            // A certificate authority checking a TLS-ALPN-01 challenge.
            if on_demand.is_some() && hello.alpn.iter().any(|p| p == crate::certs::acme::ACME_TLS_ALPN) {
                if let Some(cert) = hello.name.as_deref().and_then(|n| self.alpn.get(n)) {
                    Self::answer_challenge(*l4, cert).await;
                }
                return None;
            }
            if let Some(name) = &hello.name
                && let Some(route) = rt.streams.iter().find(|r| r.matches(name))
            {
                self.pass_through(*l4, route, name, client, local).await;
                return None;
            }
            // A name for an on-demand site that no configured
            // certificate covers: make sure it has one before the
            // handshake, or end it.
            if let (Some(od), Some(name)) = (on_demand, &hello.name)
                && rt.sites.lookup(name).is_some_and(|s| s.on_demand_tls)
                && !self.certs.as_ref().is_some_and(|c| c.covers(name))
                && let Err(refusal) = od.prepare(name, client.map(|c| c.ip())).await
            {
                log::info!("on-demand: {name}: {refusal}");
                let _ = tokio::io::AsyncWriteExt::write_all(&mut *l4, &UNRECOGNIZED_NAME).await;
                return None;
            }
        }
        // A handshake that is opened and left costs a task and a descriptor
        // for as long as it is let. The fingerprint goes with it to the
        // callback that keeps it with the connection (`mtls::KeepPeerCert`).
        let handshake = crate::net::ja4::HELLO.scope(ja4, acceptor.tls_handshake(*l4));
        let handshake = match rt.handshake_timeout {
            Some(limit) => match tokio::time::timeout_at(deadline.unwrap_or_else(|| tokio::time::Instant::now() + limit), handshake).await {
                Ok(done) => done,
                Err(_) => {
                    crate::net::listeners::GATE.slow_handshake.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    log::debug!("TLS handshake with {client:?} not finished within {limit:?}");
                    return None;
                }
            },
            None => handshake.await,
        };
        match handshake {
            Ok(tls) => self.serve(Box::new(tls), shutdown).await,
            Err(e) => {
                log::debug!("TLS handshake with {client:?} failed: {e}");
                None
            }
        }
    }

    async fn cleanup(&self) {
        self.http.cleanup().await;
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;

    /// A minimal ClientHello record asking for `name` (none when empty).
    pub fn client_hello(name: &str) -> Vec<u8> {
        client_hello_alpn(name, &[])
    }

    /// The same, also offering these ALPN protocols.
    pub fn client_hello_alpn(name: &str, alpn: &[&[u8]]) -> Vec<u8> {
        let mut extensions = Vec::new();
        // An unrelated extension first: supported_versions.
        extensions.extend_from_slice(&[0, 43, 0, 3, 2, 3, 4]);
        if !alpn.is_empty() {
            let list: Vec<u8> = alpn.iter().flat_map(|p| std::iter::once(p.len() as u8).chain(p.iter().copied())).collect();
            extensions.extend_from_slice(&[0, 16]);
            extensions.extend_from_slice(&((list.len() + 2) as u16).to_be_bytes());
            extensions.extend_from_slice(&(list.len() as u16).to_be_bytes());
            extensions.extend_from_slice(&list);
        }
        if !name.is_empty() {
            let mut list = vec![0];
            list.extend_from_slice(&(name.len() as u16).to_be_bytes());
            list.extend_from_slice(name.as_bytes());
            extensions.extend_from_slice(&[0, 0]);
            extensions.extend_from_slice(&((list.len() + 2) as u16).to_be_bytes());
            extensions.extend_from_slice(&(list.len() as u16).to_be_bytes());
            extensions.extend_from_slice(&list);
        }
        let mut body = vec![3, 3];
        body.extend_from_slice(&[7; 32]);
        body.push(4);
        body.extend_from_slice(&[9; 4]); // session id
        body.extend_from_slice(&[0, 2, 0x13, 0x01]); // one cipher suite
        body.extend_from_slice(&[1, 0]); // no compression
        body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
        body.extend_from_slice(&extensions);
        let mut hello = vec![1, 0];
        hello.extend_from_slice(&(body.len() as u16).to_be_bytes());
        hello.extend_from_slice(&body);
        let mut record = vec![22, 3, 1];
        record.extend_from_slice(&(hello.len() as u16).to_be_bytes());
        record.extend_from_slice(&hello);
        record
    }

    fn port(toml_text: &str, t: Transport) -> Result<PortRoute, String> {
        PortRoute::parse(toml::from_str(toml_text).map_err(|e| e.to_string())?, t)
    }

    #[test]
    fn ports() {
        let p = port("listen = \"0.0.0.0:3478\"\nupstream = \"turn:3478\"\nip_deny = [\"203.0.113.0/24\"]", Transport::Tcp).unwrap();
        assert_eq!((p.name.as_str(), p.target.to_string(), p.idle_timeout), ("0.0.0.0:3478", "turn:3478".to_string(), None));
        assert!(p.listens_on("10.0.0.2:3478".parse().unwrap()) && !p.listens_on("10.0.0.2:3479".parse().unwrap()));
        assert!(p.admits(Some("198.51.100.1".parse().unwrap())) && !p.admits(Some("203.0.113.9".parse().unwrap())));
        let only = port("listen = \"127.0.0.1:25\"\nupstream = \"[2001:db8::5]:25\"\nip_allow = [\"10.0.0.0/8\"]\nname = \"smtp\"", Transport::Tcp).unwrap();
        assert_eq!((only.name.as_str(), only.target.to_string()), ("smtp", "[2001:db8::5]:25".to_string()));
        assert!(!only.admits(Some("198.51.100.1".parse().unwrap())) && only.admits(Some("10.1.2.3".parse().unwrap())) && !only.admits(None));
        assert!(!only.listens_on("127.0.0.2:25".parse().unwrap()));
        let u = port("listen = \"0.0.0.0:3478\"\nupstream = \"10.0.0.5:3478\"", Transport::Udp).unwrap();
        assert_eq!((u.idle_timeout, u.max_sessions), (Some(Duration::from_secs(60)), 10_000));
        assert!(port("listen = \"0.0.0.0:3478\"\nupstream = \"10.0.0.5:3478\"\nproxy_protocol = \"v1\"", Transport::Udp).unwrap_err().contains("no form for UDP"));
        let pp = port("listen = \"0.0.0.0:3478\"\nupstream = \"10.0.0.5:3478\"\nproxy_protocol = \"v2\"", Transport::Udp).unwrap();
        assert!(pp.proxy_protocol_every_datagram);
        let first = port("listen = \"0.0.0.0:3478\"\nupstream = \"10.0.0.5:3478\"\nproxy_protocol = \"v2\"\nproxy_protocol_framing = \"first-datagram\"", Transport::Udp).unwrap();
        assert!(!first.proxy_protocol_every_datagram);
        assert!(port("listen = \"0.0.0.0:3478\"\nupstream = \"10.0.0.5:3478\"\nproxy_protocol_framing = \"first-datagram\"", Transport::Udp).unwrap_err().contains("needs proxy_protocol"));
        assert!(port("listen = \"0.0.0.0:3478\"\nupstream = \"10.0.0.5:3478\"\nproxy_protocol_framing = \"every-datagram\"", Transport::Tcp).unwrap_err().contains("for [[udp]]"));
        assert!(port("listen = \"0.0.0.0:3478\"\nupstream = \"10.0.0.5:3478\"\nmax_sessions = 5", Transport::Tcp).unwrap_err().contains("for [[udp]]"));
        assert!(port("listen = \"3478\"\nupstream = \"10.0.0.5:3478\"", Transport::Tcp).unwrap_err().contains("ip:port"));
        assert!(port("listen = \"0.0.0.0:1\"\nupstream = \"http://x:1\"", Transport::Tcp).unwrap_err().contains("without a scheme"));
    }

    #[test]
    fn authority_tlv() {
        let h = proxy_header_for_name(ProxyProtocol::V2, "192.0.2.9:40001".parse().unwrap(), "10.0.0.2:443".parse().unwrap(), "turn.example.com");
        assert_eq!(u16::from_be_bytes([h[14], h[15]]) as usize, 12 + 3 + 16);
        assert_eq!(&h[28..31], &[0x02, 0, 16]);
        assert_eq!(&h[31..], b"turn.example.com");
        // koru reads its own header back, the TLV skipped.
        let head: [u8; 16] = h[..16].try_into().unwrap();
        assert_eq!(crate::net::proxyproto::parse_v2(&head, &h[16..]), Ok(Some("192.0.2.9:40001".parse().unwrap())));
        // v1 has no TLVs.
        assert!(!proxy_header_for_name(ProxyProtocol::V1, "192.0.2.9:1".parse().unwrap(), "10.0.0.2:2".parse().unwrap(), "x.example").ends_with(b"x.example\r\n"));
    }

    #[test]
    fn udp_header() {
        // UDP over IPv4: family/transport 0x12, 12 address bytes, 28 in all.
        let h = proxy_header_udp("192.0.2.9:40001".parse().unwrap(), "10.0.0.2:3478".parse().unwrap());
        assert_eq!(h.len(), 28);
        assert_eq!(&h[..12], b"\r\n\r\n\0\r\nQUIT\n");
        assert_eq!((h[12], h[13], u16::from_be_bytes([h[14], h[15]])), (0x21, 0x12, 12));
        assert_eq!(&h[16..20], &[192, 0, 2, 9]);
        assert_eq!(&h[20..24], &[10, 0, 0, 2]);
        assert_eq!((u16::from_be_bytes([h[24], h[25]]), u16::from_be_bytes([h[26], h[27]])), (40001, 3478));
        // UDP over IPv6: 0x22, 36 address bytes, 52 in all.
        let h = proxy_header_udp("[2001:db8::9]:5000".parse().unwrap(), "[2001:db8::2]:3478".parse().unwrap());
        assert_eq!((h.len(), h[13], u16::from_be_bytes([h[14], h[15]])), (52, 0x22, 36));
        // TCP is unchanged.
        assert_eq!(proxy_header(ProxyProtocol::V2, "192.0.2.9:1".parse().unwrap(), "10.0.0.2:2".parse().unwrap())[13], 0x11);
    }

    #[tokio::test]
    async fn copy_both_ends_when_idle() {
        let (mut a, mut a_peer) = tokio::io::duplex(64);
        let (mut b, mut b_peer) = tokio::io::duplex(64);
        let copy = tokio::spawn(async move { copy_both(&mut a_peer, &mut b_peer, Some(Duration::from_millis(200))).await });
        a.write_all(b"ping").await.unwrap();
        let mut got = [0u8; 4];
        tokio::io::AsyncReadExt::read_exact(&mut b, &mut got).await.unwrap();
        assert_eq!(&got, b"ping");
        let err = copy.await.unwrap().unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
        // Without an idle limit, both ends closing ends it with the counts.
        let (mut a, mut a_peer) = tokio::io::duplex(64);
        let (mut b, mut b_peer) = tokio::io::duplex(64);
        let copy = tokio::spawn(async move { copy_both(&mut a_peer, &mut b_peer, None).await });
        a.write_all(b"abc").await.unwrap();
        b.write_all(b"de").await.unwrap();
        a.shutdown().await.unwrap();
        b.shutdown().await.unwrap();
        let (mut at_a, mut at_b) = (Vec::new(), Vec::new());
        tokio::io::AsyncReadExt::read_to_end(&mut a, &mut at_a).await.unwrap();
        tokio::io::AsyncReadExt::read_to_end(&mut b, &mut at_b).await.unwrap();
        assert_eq!((at_a.as_slice(), at_b.as_slice()), (b"de".as_slice(), b"abc".as_slice()));
        assert_eq!(copy.await.unwrap().unwrap(), (3, 2));
    }

    #[test]
    fn reads_the_alpn_list() {
        let h = parse_hello(&client_hello_alpn("a.example", &[b"h2", b"acme-tls/1"])).unwrap();
        assert_eq!(h.name.as_deref(), Some("a.example"));
        assert_eq!(h.alpn, [b"h2".to_vec(), b"acme-tls/1".to_vec()]);
        assert_eq!(parse_hello(&client_hello("a.example")).unwrap().alpn, Vec::<Vec<u8>>::new());
        let whole = client_hello_alpn("a.example", &[b"acme-tls/1"]);
        for cut in 0..whole.len() {
            assert!(parse_hello(&whole[..cut]).is_none_or(|h| h.alpn.is_empty()), "cut at {cut}");
        }
    }

    #[test]
    fn reads_the_server_name() {
        assert_eq!(server_name(&client_hello("turn.example.com")).as_deref(), Some("turn.example.com"));
        assert_eq!(server_name(&client_hello("TURN.Example.com.")).as_deref(), Some("turn.example.com"));
        assert_eq!(server_name(&client_hello("")), None);
        assert_eq!(server_name(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n"), None);
        assert_eq!(server_name(&client_hello("bad name/..")), None);
        // Cut anywhere, it is simply not a name: nothing panics, nothing is guessed.
        let whole = client_hello("turn.example.com");
        for cut in 0..whole.len() {
            assert_eq!(server_name(&whole[..cut]), None, "cut at {cut}");
        }
        // Lengths that point past the end.
        let mut lying = whole.clone();
        lying[4] = lying[4].wrapping_add(40);
        assert_eq!(server_name(&lying), None);
    }

    #[test]
    fn routes() {
        let parse = |t: &str| StreamRoute::parse(toml::from_str(t).unwrap());
        let r = parse("hosts = ['turn.example.com', '*.Media.example.com']\nupstream = 'coturn:5349'\nproxy_protocol = 'v2'").unwrap();
        assert!(r.matches("turn.example.com") && r.matches("a.media.example.com"));
        assert!(!r.matches("media.example.com") && !r.matches("xturn.example.com") && !r.matches("example.com"));
        assert_eq!((r.host.as_str(), r.port, r.ip, r.proxy_protocol, r.host_name()), ("coturn", 5349, None, Some(ProxyProtocol::V2), Some("coturn")));
        assert_eq!(parse("hosts = ['a']\nupstream = '[::1]:3478'").unwrap().ip, Some("::1".parse().unwrap()));
        assert!(parse("hosts = []\nupstream = 'a:1'").unwrap_err().contains("hosts"));
        assert!(parse("hosts = ['*']\nupstream = 'a:1'").unwrap_err().contains("not a host name"));
        assert!(parse("hosts = ['a']\nupstream = 'https://a:1'").unwrap_err().contains("without a scheme"));
        assert!(parse("hosts = ['a']\nupstream = 'a'").unwrap_err().contains("host:port"));
        assert!(parse("hosts = ['a']\nupstream = 'a:1'\nproxy_protocol = 'v3'").unwrap_err().contains("proxy_protocol"));
    }

    #[test]
    fn proxy_protocol_headers() {
        let (c4, l4): (SocketAddr, SocketAddr) = ("203.0.113.9:51000".parse().unwrap(), "192.0.2.1:443".parse().unwrap());
        assert_eq!(proxy_header(ProxyProtocol::V1, c4, l4), b"PROXY TCP4 203.0.113.9 192.0.2.1 51000 443\r\n");
        let v2 = proxy_header(ProxyProtocol::V2, c4, l4);
        assert_eq!(&v2[..12], b"\r\n\r\n\0\r\nQUIT\n");
        assert_eq!(&v2[12..16], [0x21, 0x11, 0, 12]);
        assert_eq!(&v2[16..], [203, 0, 113, 9, 192, 0, 2, 1, 0xc7, 0x38, 0x01, 0xbb]);
        let (c6, l6): (SocketAddr, SocketAddr) = ("[2001:db8::1]:51000".parse().unwrap(), "[2001:db8::2]:443".parse().unwrap());
        assert_eq!(proxy_header(ProxyProtocol::V1, c6, l6), b"PROXY TCP6 2001:db8::1 2001:db8::2 51000 443\r\n");
        assert_eq!(proxy_header(ProxyProtocol::V2, c6, l6).len(), 16 + 36);
        // An IPv4 client that arrived on an IPv6 socket.
        let mapped: SocketAddr = "[::ffff:203.0.113.9]:51000".parse().unwrap();
        assert_eq!(proxy_header(ProxyProtocol::V1, mapped, l4), b"PROXY TCP4 203.0.113.9 192.0.2.1 51000 443\r\n");
        assert_eq!(proxy_header(ProxyProtocol::V1, c6, l4), b"PROXY UNKNOWN\r\n");
    }
}
