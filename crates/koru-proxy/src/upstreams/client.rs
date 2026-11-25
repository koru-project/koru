//! A small HTTP client for the few calls koru makes itself (a DNS
//! provider's API, an identity provider), on Pingora's connectors and
//! koru's own resolver.

use std::net::SocketAddr;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use http::HeaderMap;
use pingora::connectors::http::Connector;
use pingora::http::RequestHeader;
use pingora::upstreams::peer::HttpPeer;

use crate::upstreams::resolve::Resolver;
use crate::upstreams::pool::Upstream;

/// The most of an answer that is read.
const MAX_BODY: usize = 1 << 20;

pub struct Client {
    resolver: Arc<Resolver>,
    connector: OnceLock<Connector>,
}

/// An answer: status, headers and body.
#[derive(Debug)]
pub struct Answer {
    pub status: u16,
    pub headers: HeaderMap,
    pub body: Bytes,
}

impl Answer {
    pub fn json(&self) -> Result<serde_json::Value, String> {
        serde_json::from_slice(&self.body).map_err(|_| format!("status {}, not JSON", self.status))
    }
}

impl Client {
    pub fn new(resolver: Arc<Resolver>) -> Self {
        Self { resolver, connector: OnceLock::new() }
    }

    /// Send one request to an `http://` or `https://` URL. Certificates
    /// are checked against the system's roots.
    pub async fn send(&self, method: &str, url: &str, headers: &[(&str, String)], body: Option<Bytes>, timeout: Duration) -> Result<Answer, String> {
        self.exchange(method, url, headers, body, timeout, MAX_BODY, false).await
    }

    /// GET a document of up to `max` bytes, following up to three
    /// redirects. One that is larger is an error, never cut short.
    pub async fn fetch(&self, url: &str, timeout: Duration, max: usize) -> Result<Answer, String> {
        let mut url = url.to_string();
        for _ in 0..4 {
            let answer = self.exchange("GET", &url, &[], None, timeout, max, true).await?;
            let location = answer.headers.get(http::header::LOCATION).and_then(|v| v.to_str().ok());
            match (answer.status, location) {
                (301 | 302 | 303 | 307 | 308, Some(to)) => {
                    let next: http::Uri = to.parse().map_err(|_| format!("{url}: redirected to {to:?}"))?;
                    url = if next.scheme().is_some() {
                        to.to_string()
                    } else {
                        let base: http::Uri = url.parse().map_err(|e| format!("{url}: {e}"))?;
                        format!("{}://{}{}", base.scheme_str().unwrap_or("https"), base.authority().map_or("", |a| a.as_str()), to)
                    };
                }
                _ => return Ok(answer),
            }
        }
        Err(format!("{url}: too many redirects"))
    }

    #[allow(clippy::too_many_arguments)]
    async fn exchange(&self, method: &str, url: &str, headers: &[(&str, String)], body: Option<Bytes>, timeout: Duration, max: usize, strict: bool) -> Result<Answer, String> {
        let uri: http::Uri = url.parse().map_err(|e| format!("{url}: {e}"))?;
        let (Some(scheme), Some(authority)) = (uri.scheme_str(), uri.authority()) else {
            return Err(format!("{url} is not a URL"));
        };
        let service = Upstream::parse(&format!("{scheme}://{authority}"))?;
        let ip = match service.ip {
            Some(ip) => ip,
            None => self.resolver.resolve(&service.host).await?,
        };
        let mut peer = HttpPeer::new(SocketAddr::new(ip, service.port), service.tls, service.host.clone()).map_err(|e| e.to_string())?;
        peer.options.connection_timeout = Some(timeout);
        peer.options.total_connection_timeout = Some(timeout);
        let exchange = async {
            let mut req = RequestHeader::build(method, uri.path_and_query().map_or("/", |p| p.as_str()).as_bytes(), Some(headers.len() + 3))?;
            req.insert_header("Host", authority.as_str())?;
            req.insert_header("User-Agent", "koru")?;
            for (name, value) in headers {
                req.insert_header(name.to_string(), value.as_str())?;
            }
            if let Some(b) = &body {
                req.insert_header("Content-Length", b.len().to_string())?;
            }
            let connector = self.connector.get_or_init(|| Connector::new(None));
            let (mut session, _) = connector.get_http_session(&peer).await?;
            session.write_request_header(Box::new(req)).await?;
            if let Some(b) = body {
                session.write_request_body(b, true).await?;
            }
            session.finish_request_body().await?;
            session.read_response_header().await?;
            let (status, headers) = match session.response_header() {
                Some(h) => (h.status.as_u16(), h.headers.clone()),
                None => (0, HeaderMap::new()),
            };
            let mut text = BytesMut::new();
            let mut too_large = false;
            while let Some(chunk) = session.read_response_body().await? {
                if text.len() + chunk.len() > max {
                    too_large = true;
                    break;
                }
                text.extend_from_slice(&chunk);
            }
            Ok::<_, Box<pingora::Error>>((Answer { status, headers, body: text.freeze() }, too_large))
        };
        match tokio::time::timeout(timeout, exchange).await {
            Ok(Ok((_, true))) if strict => Err(format!("{url}: larger than {} bytes", max)),
            Ok(Ok((answer, _))) => Ok(answer),
            Ok(Err(e)) => Err(e.to_string()),
            Err(_) => Err(format!("no answer in {}s", timeout.as_secs())),
        }
    }
}
