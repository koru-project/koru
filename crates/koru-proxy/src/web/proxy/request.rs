//! Reading a request: its host, path, length, query, and who sent it.

use super::*;

pub(super) fn request_host(session: &Session) -> Option<&str> {
    let req = session.req_header();
    req.headers
        .get(http::header::HOST)
        .and_then(|v| v.to_str().ok())
        .or_else(|| req.uri.host())
}

/// The request's path and query string (without its `?`), as sent.
pub(super) fn path_and_query(req: &pingora::http::RequestHeader) -> (&[u8], Option<&[u8]>) {
    let raw = req.raw_path();
    if raw.first() == Some(&b'/') {
        return match raw.iter().position(|&b| b == b'?') {
            Some(i) => (&raw[..i], Some(&raw[i + 1..])),
            None => (raw, None),
        };
    }
    // `GET http://host/path` and `OPTIONS *`.
    let path = req.uri.path();
    (if path.starts_with('/') { path.as_bytes() } else { b"/" }, req.uri.query().map(str::as_bytes))
}

pub(super) fn declared_length(session: &Session) -> Option<usize> {
    session
        .req_header()
        .headers
        .get(http::header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.trim().parse().ok())
}

/// A gRPC call (`Content-Type: application/grpc…`). Its body is a stream
/// of binary messages that may never end while the client waits for
/// answers, and that the engine could not read anyway: never held back,
/// never inspected. The path and headers are, as for any request.
pub(super) fn is_grpc(session: &Session) -> bool {
    session.req_header().headers.get(http::header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).is_some_and(|t| t.trim_start().to_ascii_lowercase().starts_with("application/grpc"))
}

/// The fields of a query string, decoded.
pub(super) fn query_fields(query: &[u8]) -> std::collections::HashMap<String, String> {
    fn decode(part: &[u8]) -> String {
        let mut out = Vec::with_capacity(part.len());
        let mut i = 0;
        while i < part.len() {
            let hex = |b: u8| (b as char).to_digit(16).map(|d| d as u8);
            match part[i] {
                b'+' => out.push(b' '),
                b'%' if part.get(i + 1).copied().and_then(hex).is_some() && part.get(i + 2).copied().and_then(hex).is_some() => {
                    out.push(hex(part[i + 1]).unwrap_or(0) * 16 + hex(part[i + 2]).unwrap_or(0));
                    i += 2;
                }
                b => out.push(b),
            }
            i += 1;
        }
        String::from_utf8_lossy(&out).into_owned()
    }
    query
        .split(|&b| b == b'&')
        .filter_map(|pair| {
            let mut it = pair.splitn(2, |&b| b == b'=');
            Some((decode(it.next()?), decode(it.next().unwrap_or_default())))
        })
        .collect()
}

/// What the TLS handshake of this connection told us about the client.
pub(super) fn tls_client(session: &Session) -> Option<&crate::access::mtls::TlsClient> {
    session.digest()?.ssl_digest.as_ref()?.extension.get::<crate::access::mtls::TlsClient>()
}

/// The route a request takes on `site`: by its path, and its method,
/// headers, query and cookies where routes ask.
pub(super) fn route(site: &Site, session: &Session) -> Option<usize> {
    site.route_of(session.req_header(), request_host(session).unwrap_or_default())
}

/// The JA4 fingerprint of this connection's TLS hello; none over plain HTTP.
pub(super) fn ja4(session: &Session) -> Option<&str> {
    tls_client(session)?.ja4.as_deref()
}

/// The certificate the client presented on this connection, if any.
pub(super) fn peer_cert(session: &Session) -> Option<&crate::access::mtls::PeerCert> {
    tls_client(session)?.cert.as_ref()
}

pub(super) fn peer_ip(session: &Session) -> Option<IpAddr> {
    session.client_addr().and_then(|a| a.as_inet()).map(|a| a.ip())
}

/// The address the request really comes from, looking through trusted proxies.
pub(super) fn client_ip(session: &Session, trusted: &IpSet) -> Option<IpAddr> {
    let forwarded = session.req_header().headers.get("x-forwarded-for").and_then(|v| v.to_str().ok());
    policy::client_ip(peer_ip(session), forwarded, trusted)
}
