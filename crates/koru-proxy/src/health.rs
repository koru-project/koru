//! `koru health`: ask a running koru whether it is serving, for a
//! container's health check (the image has no shell, curl or wget).
//!
//! Reads the configuration for `server.health_path` and a listener, sends
//! one GET to it on the loopback address and expects a 200. Over an HTTPS
//! listener the certificate is not checked: the question is whether this
//! process answers, on this machine.

use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::Duration;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};

use crate::config::Config;

#[derive(Debug)]
struct AnyCertificate(Arc<rustls::crypto::CryptoProvider>);

impl ServerCertVerifier for AnyCertificate {
    fn verify_server_cert(&self, _: &CertificateDer<'_>, _: &[CertificateDer<'_>], _: &ServerName<'_>, _: &[u8], _: UnixTime) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(&self, m: &[u8], c: &CertificateDer<'_>, d: &rustls::DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(m, c, d, &self.0.signature_verification_algorithms)
    }
    fn verify_tls13_signature(&self, m: &[u8], c: &CertificateDer<'_>, d: &rustls::DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(m, c, d, &self.0.signature_verification_algorithms)
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

/// The address to ask on this machine for a listener's address.
fn local(listen: &str) -> Result<SocketAddr, String> {
    let addr: SocketAddr = listen.parse().map_err(|_| format!("listener {listen:?} is not an ip:port address"))?;
    Ok(match addr.ip() {
        IpAddr::V4(ip) if ip.is_unspecified() => SocketAddr::new(Ipv4Addr::LOCALHOST.into(), addr.port()),
        IpAddr::V6(ip) if ip.is_unspecified() => SocketAddr::new(Ipv6Addr::LOCALHOST.into(), addr.port()),
        _ => addr,
    })
}

/// Ask the koru this configuration describes. `Ok` with what was asked
/// when it answers 200.
pub fn probe(config: &Config, timeout: Duration) -> Result<String, String> {
    let path = config.health_path.as_deref().ok_or("set server.health_path (such as \"/healthz\") for `koru health` to ask")?;
    let (listen, tls) = match (config.listen_http.first(), config.listen_https.first()) {
        (Some(l), _) => (l, false),
        (None, Some(l)) => (l, true),
        (None, None) => return Err("no listen_http or listen_https address to ask".into()),
    };
    let addr = local(listen)?;
    let url = format!("{}://{addr}{path}", if tls { "https" } else { "http" });
    let io = |e: std::io::Error| format!("{url}: {e}");
    let mut tcp = TcpStream::connect_timeout(&addr, timeout).map_err(io)?;
    tcp.set_read_timeout(Some(timeout)).map_err(io)?;
    tcp.set_write_timeout(Some(timeout)).map_err(io)?;
    let request = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nUser-Agent: koru-health\r\nConnection: close\r\n\r\n");
    let mut answer = Vec::new();
    if tls {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let tls_config = rustls::ClientConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .map_err(|e| e.to_string())?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AnyCertificate(provider)))
            .with_no_client_auth();
        let name = ServerName::try_from("localhost").map_err(|e| e.to_string())?;
        let mut conn = rustls::ClientConnection::new(Arc::new(tls_config), name).map_err(|e| e.to_string())?;
        let mut stream = rustls::Stream::new(&mut conn, &mut tcp);
        stream.write_all(request.as_bytes()).map_err(io)?;
        // The status line is all that matters; a close without a TLS goodbye after it is fine.
        let _ = stream.take(1024).read_to_end(&mut answer);
    } else {
        tcp.write_all(request.as_bytes()).map_err(io)?;
        let _ = (&mut tcp).take(1024).read_to_end(&mut answer);
    }
    let line = String::from_utf8_lossy(&answer).lines().next().unwrap_or_default().to_string();
    match line.split(' ').nth(1) {
        Some("200") => Ok(url),
        Some(status) => Err(format!("{url}: status {status}")),
        None => Err(format!("{url}: no HTTP answer")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn asks_the_loopback_address() {
        assert_eq!(local("0.0.0.0:8080").unwrap().to_string(), "127.0.0.1:8080");
        assert_eq!(local("[::]:8443").unwrap().to_string(), "[::1]:8443");
        assert_eq!(local("10.0.0.5:80").unwrap().to_string(), "10.0.0.5:80");
        assert!(local("eighty").is_err());
    }
}
