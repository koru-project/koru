//! The answers koru writes itself: refusals and errors, as the site's own page, koru's block page, or JSON.

use super::*;

/// What a banned client is told.
pub(super) const BANNED: &str = "too many refused requests; try again later";

/// A stable word for what an answer of koru's own means, for clients that
/// act on it (`"code"` in the JSON body): the text in `"error"` may change.
pub(super) fn error_code(status: u16, error: &str) -> &'static str {
    // Whatever block_status says.
    if error == "blocked by koru" {
        return "blocked";
    }
    // A client can tell "load a page first" from "you may not".
    if error == "browser check required" {
        return "challengeRequired";
    }
    if error == BANNED {
        return "banned";
    }
    match status {
        401 => "unauthorized",
        403 => "forbidden",
        404 => "notFound",
        405 => "methodNotAllowed",
        413 => "bodyTooLarge",
        421 => "misdirected",
        429 => "rateLimited",
        500..=599 => "unavailable",
        _ => "refused",
    }
}

/// An answer koru writes itself: the site's own page for the status when
/// it has one; for a refusal with an event id, koru's block page to a
/// browser; a short JSON body otherwise.
pub(super) async fn answer(session: &mut Session, site: Option<&Site>, status: u16, error: &str, event_id: Option<&str>, extra: &[(http::HeaderName, String)]) -> Result<()> {
    let header = |name: http::header::HeaderName| session.req_header().headers.get(name).and_then(|v| v.to_str().ok());
    let host = request_host(session).map(crate::config::normalize_host).unwrap_or_default();
    let time = crate::observe::events::rfc3339(std::time::SystemTime::now());
    let nonce = crate::web::route::Nonce::default();
    let page = site.and_then(|s| s.error_pages.render(status, event_id.unwrap_or_default(), &host, &time));
    let (content_type, body) = match page {
        Some(page) => page,
        // A visitor blocked by mistake can send the id to whoever runs the site.
        None if status != 401 && event_id.is_some() && crate::web::blockpage::wants_html(header(http::header::ACCEPT)) => {
            let lang = crate::web::blockpage::Lang::from_accept(header(http::header::ACCEPT_LANGUAGE));
            let details = crate::web::blockpage::Details { status, event_id: event_id.unwrap_or_default(), host: &host, time: &time, contact: site.and_then(|s| s.block_contact.as_deref()) };
            let page = crate::web::blockpage::render(lang, &details);
            ("text/html; charset=utf-8", Bytes::from(match site {
                Some(site) => site.response_headers.sign_styles(page, &nonce),
                None => page,
            }))
        }
        None => {
            let mut json = serde_json::Map::new();
            json.insert("error".into(), error.into());
            json.insert("code".into(), error_code(status, error).into());
            if let Some(id) = event_id {
                json.insert("event_id".into(), id.into());
            }
            ("application/json", Bytes::from(serde_json::Value::Object(json).to_string()))
        }
    };
    let mut resp = ResponseHeader::build(status, Some(4 + extra.len()))?;
    resp.insert_header(http::header::CONTENT_TYPE, content_type)?;
    resp.insert_header(http::header::CONTENT_LENGTH, body.len().to_string())?;
    resp.insert_header(http::header::CACHE_CONTROL, "no-store")?;
    for (name, value) in extra {
        resp.insert_header(name.clone(), value.as_str())?;
    }
    // The site's response headers go on what koru says itself, too: a
    // browser must see Strict-Transport-Security on an error as on a page.
    if let Some(site) = site {
        site.response_headers.apply_response(&mut resp, &nonce)?;
    }
    session.write_response_header(Box::new(resp), false).await?;
    session.write_response_body(Some(body), true).await
}

/// Refuse a request for a policy reason (not an engine verdict).
pub(super) async fn refuse(session: &mut Session, rt: &Runtime, site: &Site, client: Option<IpAddr>, status: u16, reason: &str, retry_after: Option<u64>) -> Result<bool> {
    let event_id = new_event_id();
    log_event(rt, site, session, client, Outcome { event_id: &event_id, action: "block", reason, verdict: None, body: None });
    let extra: Vec<_> = retry_after.map(|secs| (http::header::RETRY_AFTER, secs.to_string())).into_iter().collect();
    answer(session, Some(site), status, reason, Some(&event_id), &extra).await?;
    Ok(true)
}

impl KoruProxy {
    /// The answer when proxying fails. As Pingora's own, except that an
    /// upstream that is too slow gets 504 rather than 502.
    pub(super) async fn write_failure(&self, session: &mut Session, e: &pingora::Error, ctx: &mut Ctx) -> pingora::proxy::FailToProxy {
        use pingora::{ErrorSource, ErrorType};
        let code = match (e.etype(), e.esource()) {
            (ErrorType::HTTPStatus(code), _) => *code,
            // Every upstream refused or could not be resolved.
            (ErrorType::ConnectNoRoute, _) => 502,
            (ErrorType::ConnectTimedout | ErrorType::TLSHandshakeTimedout | ErrorType::ReadTimedout | ErrorType::WriteTimedout, ErrorSource::Upstream) => 504,
            (_, ErrorSource::Upstream) => 502,
            // The client's connection is already gone, or (HTTP/2) it reset
            // the stream: there is no one to answer.
            (ErrorType::WriteError | ErrorType::ReadError | ErrorType::ConnectionClosed | ErrorType::H2Error, ErrorSource::Downstream) => 0,
            (_, ErrorSource::Downstream) => 400,
            (_, ErrorSource::Internal | ErrorSource::Unset) => 500,
        };
        // Written here rather than by Pingora, so that the site's page
        // and its response headers are on it.
        let site = ctx.site.clone();
        let host = request_host(session).map(crate::config::normalize_host).unwrap_or_default();
        let time = crate::observe::events::rfc3339(std::time::SystemTime::now());
        let (content_type, body) = match site.as_ref().and_then(|s| s.error_pages.render(code, "", &host, &time)) {
            Some(page) => (Some(page.0), page.1),
            None => (None, Bytes::new()),
        };
        let sent = if code == 0 {
            Ok(())
        } else {
            let written = async {
                let mut resp = ResponseHeader::build(code, Some(4))?;
                if let Some(content_type) = content_type {
                    resp.insert_header(http::header::CONTENT_TYPE, content_type)?;
                }
                resp.insert_header(http::header::CONTENT_LENGTH, body.len().to_string())?;
                resp.insert_header(http::header::CACHE_CONTROL, "no-store")?;
                if let Some(site) = &site {
                    site.response_headers.apply_response(&mut resp, &ctx.nonce)?;
                }
                session.set_keepalive(None);
                session.write_response_header(Box::new(resp), body.is_empty()).await?;
                if !body.is_empty() {
                    session.write_response_body(Some(body), true).await?;
                }
                Ok::<_, Box<pingora::Error>>(())
            };
            written.await
        };
        if let Err(e) = sent {
            log::error!("failed to send error response to downstream: {e}");
        }
        pingora::proxy::FailToProxy { error_code: code, can_reuse_downstream: false }
    }
}
