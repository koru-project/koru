//! The Pingora `ProxyHttp` implementation: routing, inspection, verdicts.

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use async_trait::async_trait;
use bytes::Bytes;
use koru_engine::{Engine, Request, Verdict};
use pingora::Result;
use pingora::http::ResponseHeader;
use pingora::proxy::{ProxyHttp, Session};
use pingora::upstreams::peer::HttpPeer;

use crate::config::{Mode, OnError, OversizeBody, Site, SiteTable};

/// Everything a request needs that changes on a config reload.
pub struct Runtime {
    pub sites: SiteTable,
    pub engine: Engine,
}

pub struct KoruProxy {
    runtime: ArcSwap<Runtime>,
}

impl KoruProxy {
    pub fn new(runtime: Runtime) -> Self {
        Self { runtime: ArcSwap::from_pointee(runtime) }
    }

    /// Replace the running configuration; in-flight requests keep the old one.
    pub fn swap(&self, runtime: Runtime) {
        self.runtime.store(Arc::new(runtime));
    }
}

#[derive(Default)]
pub struct Ctx {
    site: Option<Arc<Site>>,
}

fn request_host(session: &Session) -> Option<&str> {
    let req = session.req_header();
    req.headers
        .get(http::header::HOST)
        .and_then(|v| v.to_str().ok())
        .or_else(|| req.uri.host())
}

fn declared_length(session: &Session) -> Option<usize> {
    session
        .req_header()
        .headers
        .get(http::header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.trim().parse().ok())
}

async fn respond_json(session: &mut Session, status: u16, body: String) -> Result<()> {
    let mut resp = ResponseHeader::build(status, Some(3))?;
    resp.insert_header(http::header::CONTENT_TYPE, "application/json")?;
    resp.insert_header(http::header::CONTENT_LENGTH, body.len().to_string())?;
    resp.insert_header(http::header::CACHE_CONTROL, "no-store")?;
    session.write_response_header(Box::new(resp), false).await?;
    session.write_response_body(Some(Bytes::from(body)), true).await
}

fn log_event(event_id: &str, site: &Site, session: &Session, action: &str, verdict: &Verdict) {
    let req = session.req_header();
    let findings: Vec<_> = verdict
        .findings
        .iter()
        .map(|f| {
            serde_json::json!({
                "category": f.category.as_str(),
                "severity": f.severity.score(),
                "source": f.source,
                "location": f.location,
                "decoded_via": f.decoded_via,
                "message": f.message,
                "evidence": f.evidence,
            })
        })
        .collect();
    let event = serde_json::json!({
        "event_id": event_id,
        "site": site.name,
        "action": action,
        "score": verdict.score(),
        "client": session.client_addr().map(|a| a.to_string()),
        "method": req.method.as_str(),
        "target": String::from_utf8_lossy(req.raw_path()),
        "findings": findings,
    });
    log::warn!(target: "koru::event", "{event}");
}

#[async_trait]
impl ProxyHttp for KoruProxy {
    type CTX = Ctx;

    fn new_ctx(&self) -> Self::CTX {
        Ctx::default()
    }

    /// Hold the body until `request_filter` has inspected it.
    fn early_request_body_buffer_limit(&self, session: &Session, _ctx: &Self::CTX) -> Option<usize> {
        let rt = self.runtime.load();
        let site = rt.sites.lookup(request_host(session)?)?;
        if site.mode == Mode::Off {
            return None;
        }
        let oversize = declared_length(session).is_some_and(|n| n > site.body_inspect_limit);
        if oversize && site.oversize_body == OversizeBody::Pass {
            // Forwarded unbuffered: only the URL and headers get inspected.
            return None;
        }
        Some(site.body_inspect_limit)
    }

    fn early_request_body_buffer_timeout(&self, session: &Session, _ctx: &Self::CTX) -> Option<Duration> {
        let rt = self.runtime.load();
        let secs = request_host(session)
            .and_then(|h| rt.sites.lookup(h))
            .map_or(10, |s| s.body_timeout_secs);
        Some(Duration::from_secs(secs))
    }

    async fn request_filter(&self, session: &mut Session, ctx: &mut Self::CTX) -> Result<bool> {
        let rt = self.runtime.load_full();
        let Some(site) = request_host(session).and_then(|h| rt.sites.lookup(h)).cloned() else {
            respond_json(session, 404, r#"{"error":"unknown host"}"#.to_string()).await?;
            return Ok(true);
        };
        ctx.site = Some(site.clone());
        if site.mode == Mode::Off {
            return Ok(false);
        }

        let outcome = {
            let header = session.req_header();
            let request = Request {
                method: header.method.as_str(),
                target: header.raw_path(),
                headers: header.headers.iter().map(|(n, v)| (n.as_str(), v.as_bytes())).collect(),
                body: session.get_buffered_body().map_or(&[][..], |b| b.as_ref()),
            };
            catch_unwind(AssertUnwindSafe(|| rt.engine.inspect(&request)))
        };

        let verdict = match outcome {
            Ok(v) => v,
            Err(_) => {
                let event_id = uuid::Uuid::new_v4().simple().to_string();
                log::error!(target: "koru::event", "engine panicked; event_id={event_id} site={} on_error={:?}", site.name, site.on_error);
                if site.on_error == OnError::Block && site.mode == Mode::Block {
                    let body = serde_json::json!({"error": "request could not be inspected", "event_id": event_id});
                    respond_json(session, 500, body.to_string()).await?;
                    return Ok(true);
                }
                return Ok(false);
            }
        };

        if verdict.findings.is_empty() {
            return Ok(false);
        }
        let attack = verdict.is_attack(site.threshold);
        let block = attack && site.mode == Mode::Block;
        let action = match (attack, block) {
            (_, true) => "block",
            (true, false) => "detect",
            (false, _) => "pass",
        };
        let event_id = uuid::Uuid::new_v4().simple().to_string();
        log_event(&event_id, &site, session, action, &verdict);
        if block {
            let body = serde_json::json!({"error": "blocked by koru", "event_id": event_id});
            respond_json(session, site.block_status, body.to_string()).await?;
            return Ok(true);
        }
        Ok(false)
    }

    async fn upstream_peer(&self, _session: &mut Session, ctx: &mut Self::CTX) -> Result<Box<HttpPeer>> {
        let Some(site) = ctx.site.as_ref() else {
            return pingora::Error::e_explain(pingora::ErrorType::InternalError, "no site selected");
        };
        let up = site.pick_upstream();
        Ok(Box::new(HttpPeer::new((up.host.as_str(), up.port), up.tls, up.host.clone())?))
    }
}
