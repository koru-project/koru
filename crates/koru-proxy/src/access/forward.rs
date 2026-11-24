//! Forward authentication: before a request is served, ask another
//! service whether it may be. The service sees the request's headers
//! (cookies included) and answers 2xx to let it through, or anything else,
//! which is sent to the client as it is (a redirect to a sign-in page,
//! usually).

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use http::{HeaderName, HeaderValue};
use pingora::connectors::http::Connector;
use pingora::http::RequestHeader;
use pingora::upstreams::peer::HttpPeer;
use serde::Deserialize;

use crate::upstreams::resolve::Resolver;
use crate::upstreams::pool::Upstream;

/// The most of a refusal's body that is passed on to the client.
const MAX_BODY: usize = 1 << 20;

/// `[site.forward_auth]` as written in the file.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawForwardAuth {
    url: String,
    #[serde(default)]
    copy_headers: Vec<String>,
    #[serde(default = "default_timeout")]
    timeout_secs: u64,
    #[serde(default = "yes")]
    tls_verify: bool,
}

fn default_timeout() -> u64 {
    5
}
fn yes() -> bool {
    true
}

/// On a route: its own settings, or `forward_auth = false` to leave the
/// route out of the site's.
#[derive(Debug, Deserialize)]
#[serde(untagged)]
pub enum RawRouteForwardAuth {
    Switch(bool),
    Settings(RawForwardAuth),
}

/// Headers that belong to one connection and are not passed along.
const HOP: &[&str] = &["connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "proxy-connection", "te", "trailer", "transfer-encoding", "upgrade", "content-length"];

#[derive(Debug)]
pub struct ForwardAuth {
    service: Upstream,
    /// Path and query asked for.
    path: String,
    /// Headers of the service's answer that are given to the upstream.
    pub copy_headers: Vec<HeaderName>,
    timeout: Duration,
    tls_verify: bool,
}

/// What the request looked like to the client; sent as `X-Forwarded-*`.
pub struct Original<'a> {
    pub method: &'a str,
    pub proto: &'a str,
    pub host: &'a str,
    /// Path and query as received.
    pub uri: &'a [u8],
    pub client: Option<String>,
}

/// The service's decision.
#[derive(Debug)]
pub enum Verdict {
    /// Go on, with these headers added to the request for the upstream.
    Allow(Vec<(HeaderName, HeaderValue)>),
    /// Answer the client with this.
    Deny { status: u16, headers: Vec<(HeaderName, HeaderValue)>, body: Bytes },
}

impl ForwardAuth {
    pub fn parse(raw: RawForwardAuth) -> Result<Self, String> {
        let uri: http::Uri = raw.url.parse().map_err(|e| format!("url {:?}: {e}", raw.url))?;
        let (Some(scheme), Some(authority)) = (uri.scheme_str(), uri.authority()) else {
            return Err(format!("url {:?} must be a full URL such as http://auth:9091/check", raw.url));
        };
        let service = Upstream::parse(&format!("{scheme}://{authority}")).map_err(|e| format!("url: {e}"))?;
        let path = uri.path_and_query().map_or("/", |p| p.as_str()).to_string();
        let copy_headers = raw.copy_headers.iter().map(|h| h.parse::<HeaderName>().map_err(|_| format!("copy_headers: {h:?} is not a header name"))).collect::<Result<Vec<_>, _>>()?;
        if let Some(bad) = copy_headers.iter().find(|h| HOP.contains(&h.as_str()) || h.as_str() == "host") {
            return Err(format!("copy_headers: {bad} cannot be copied"));
        }
        if raw.timeout_secs == 0 {
            return Err("timeout_secs must be at least 1".into());
        }
        Ok(Self { service, path, copy_headers, timeout: Duration::from_secs(raw.timeout_secs), tls_verify: raw.tls_verify })
    }

    /// The service's host name, when it is given as one (to resolve ahead).
    pub fn host_name(&self) -> Option<&str> {
        self.service.ip.is_none().then_some(self.service.host.as_str())
    }

    /// The request sent to the service: a GET for its path carrying the
    /// client's headers, without the ones the service's answer will set
    /// (a client must not be able to supply those itself).
    fn request(&self, client: &RequestHeader, original: &Original<'_>) -> pingora::Result<RequestHeader> {
        let mut req = RequestHeader::build("GET", self.path.as_bytes(), Some(client.headers.len() + 6))?;
        for (name, value) in &client.headers {
            let n = name.as_str();
            if HOP.contains(&n) || n.starts_with("x-forwarded-") || self.copy_headers.contains(name) {
                continue;
            }
            req.append_header(name.clone(), value.clone())?;
        }
        if req.headers.get(http::header::HOST).is_none() {
            req.insert_header(http::header::HOST, original.host)?;
        }
        req.insert_header("x-forwarded-method", original.method)?;
        req.insert_header("x-forwarded-proto", original.proto)?;
        req.insert_header("x-forwarded-host", original.host)?;
        req.insert_header("x-forwarded-uri", original.uri)?;
        if let Some(client) = &original.client {
            req.insert_header("x-forwarded-for", client.as_str())?;
        }
        Ok(req)
    }

    /// Ask the service. An error means it could not be asked; the request
    /// must then be refused, not let through.
    pub async fn check(&self, connector: &Connector, resolver: &Arc<Resolver>, client: &RequestHeader, original: &Original<'_>) -> Result<Verdict, String> {
        let ip = match self.service.ip {
            Some(ip) => ip,
            None => resolver.resolve(&self.service.host).await?,
        };
        let mut peer = HttpPeer::new(SocketAddr::new(ip, self.service.port), self.service.tls, self.service.host.clone()).map_err(|e| e.to_string())?;
        peer.options.connection_timeout = Some(self.timeout);
        peer.options.total_connection_timeout = Some(self.timeout);
        peer.options.verify_cert = self.tls_verify;
        peer.options.verify_hostname = self.tls_verify;
        let req = self.request(client, original).map_err(|e| e.to_string())?;
        let exchange = async {
            let (mut session, _) = connector.get_http_session(&peer).await?;
            session.write_request_header(Box::new(req)).await?;
            session.finish_request_body().await?;
            session.read_response_header().await?;
            let (status, headers) = match session.response_header() {
                Some(h) => (h.status.as_u16(), h.headers.clone()),
                None => (0, http::HeaderMap::new()),
            };
            let mut body = BytesMut::new();
            let mut whole = true;
            while let Some(chunk) = session.read_response_body().await? {
                if body.len() + chunk.len() > MAX_BODY {
                    whole = false;
                    break;
                }
                body.extend_from_slice(&chunk);
            }
            // The connection is kept for the next check, unless part of
            // this answer is still on it.
            if whole {
                connector.release_http_session(session, &peer, Some(Duration::from_secs(60))).await;
            }
            Ok::<_, Box<pingora::Error>>((status, headers, body.freeze()))
        };
        let (status, headers, body) = match tokio::time::timeout(self.timeout, exchange).await {
            Ok(Ok(answer)) => answer,
            Ok(Err(e)) => return Err(e.to_string()),
            Err(_) => return Err(format!("no answer in {}s", self.timeout.as_secs())),
        };
        if (200..300).contains(&status) {
            let copied = self.copy_headers.iter().flat_map(|name| headers.get_all(name).iter().map(move |v| (name.clone(), v.clone()))).collect();
            return Ok(Verdict::Allow(copied));
        }
        if status == 0 {
            return Err("the service sent no answer".into());
        }
        let headers = headers.iter().filter(|(n, _)| !HOP.contains(&n.as_str())).map(|(n, v)| (n.clone(), v.clone())).collect();
        Ok(Verdict::Deny { status, headers, body })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(text: &str) -> Result<ForwardAuth, String> {
        ForwardAuth::parse(toml::from_str(text).map_err(|e| e.to_string())?)
    }

    #[test]
    fn settings() {
        let a = parse("url = 'http://account:8080/gate/check?x=1'\ncopy_headers = ['Remote-User', 'Remote-Groups']").unwrap();
        assert_eq!((a.service.host.as_str(), a.service.port, a.service.tls, a.path.as_str()), ("account", 8080, false, "/gate/check?x=1"));
        assert_eq!(a.copy_headers, ["remote-user", "remote-groups"]);
        assert_eq!((a.timeout.as_secs(), a.tls_verify, a.host_name()), (5, true, Some("account")));
        let b = parse("url = 'https://10.0.0.5'\ntls_verify = false").unwrap();
        assert_eq!((b.path.as_str(), b.service.port, b.tls_verify, b.host_name()), ("/", 443, false, None));
        assert!(parse("url = '/gate/check'").unwrap_err().contains("full URL"));
        assert!(parse("url = 'ftp://x/'").unwrap_err().contains("http://"));
        assert!(parse("url = 'http://x/'\ncopy_headers = ['bad name']").unwrap_err().contains("not a header name"));
        assert!(parse("url = 'http://x/'\ncopy_headers = ['Host']").unwrap_err().contains("cannot be copied"));
        assert!(parse("url = 'http://x/'\ntimeout_secs = 0").unwrap_err().contains("timeout_secs"));
        assert!(parse("url = 'http://x/'\ntypo = 1").is_err());
    }

    #[test]
    fn the_request_to_the_service() {
        let a = parse("url = 'http://account:8080/gate/check'\ncopy_headers = ['Remote-User']").unwrap();
        let mut client = RequestHeader::build("POST", b"/api/v3/series?page=2", None).unwrap();
        client.insert_header("Host", "sonarr.home.example").unwrap();
        client.insert_header("Cookie", "session=abc").unwrap();
        client.insert_header("Authorization", "Bearer t").unwrap();
        client.insert_header("Remote-User", "admin").unwrap();
        client.insert_header("X-Forwarded-For", "6.6.6.6").unwrap();
        client.insert_header("X-Forwarded-Host", "evil.example").unwrap();
        client.insert_header("Content-Length", "12").unwrap();
        client.insert_header("Connection", "keep-alive").unwrap();
        let original = Original { method: "POST", proto: "https", host: "sonarr.home.example", uri: b"/api/v3/series?page=2", client: Some("192.168.1.20".into()) };
        let req = a.request(&client, &original).unwrap();
        let get = |n: &str| req.headers.get(n).map(|v| v.to_str().unwrap().to_string());
        assert_eq!((req.method.as_str(), req.uri.path()), ("GET", "/gate/check"));
        assert_eq!(get("host").as_deref(), Some("sonarr.home.example"));
        assert_eq!(get("cookie").as_deref(), Some("session=abc"));
        assert_eq!(get("authorization").as_deref(), Some("Bearer t"));
        assert_eq!(get("x-forwarded-method").as_deref(), Some("POST"));
        assert_eq!(get("x-forwarded-proto").as_deref(), Some("https"));
        assert_eq!(get("x-forwarded-host").as_deref(), Some("sonarr.home.example"), "not what the client claimed");
        assert_eq!(get("x-forwarded-uri").as_deref(), Some("/api/v3/series?page=2"));
        assert_eq!(get("x-forwarded-for").as_deref(), Some("192.168.1.20"));
        assert_eq!(get("remote-user"), None, "the client cannot name itself");
        assert_eq!(get("content-length"), None);
        assert_eq!(get("connection"), None);
    }
}
