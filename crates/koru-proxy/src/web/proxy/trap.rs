//! Traps: answering a path nothing real answers, and noticing a key that
//! was given as bait (see `access::trap`).

use super::*;
use crate::access::trap::{Answer, HEAVY, Trap, brings_credentials};

/// Whether the request walked into a trap; it has been answered when so.
pub(super) async fn spring(session: &mut Session, rt: &Runtime, site: &Site, trap: &Trap, client: Option<IpAddr>) -> Result<bool> {
    let event_id = new_event_id();
    let (answer, reason, weight) = {
        let header = session.req_header();
        let (path, query) = path_and_query(header);
        let body = session.get_buffered_body().map_or(&[][..], |b| b.as_ref());
        // A key from bait, wherever it is shown: it opens nothing, and
        // says who read what the bait was in.
        let bait = trap.has_bait().then(|| header.headers.values().find_map(|v| trap.bait_in(v.as_bytes())).or_else(|| trap.bait_in(header.raw_path())).or_else(|| trap.bait_in(body))).flatten();
        if let Some(given_in) = bait {
            (Answer::Unauthorized, format!("bait key used (given out in event {given_in}…)"), HEAVY)
        } else if let Some(answer) = trap.at(&crate::web::route::canonical_path(path)) {
            if brings_credentials(&header.headers, query.unwrap_or_default(), body) {
                (answer, "trap, with credentials".to_string(), HEAVY)
            } else {
                (answer, "trap".to_string(), 1)
            }
        } else {
            return Ok(false);
        }
    };
    log_event(rt, site, session, client, Outcome { event_id: &event_id, action: "block", reason: &reason, verdict: None, body: None });
    if let Some(ip) = client {
        if site.has_challenge || site.maze.is_some() {
            crate::access::challenge::state().suspect(&site.name, ip, site.challenge.suspect_for);
        }
        strikes(rt, site, session, client, Offence::Trap, weight);
    }
    // Answered as an application would, not as koru refuses: nothing here
    // says that the path is a trap, or what is in front of the site.
    let host = request_host(session).map(crate::config::normalize_host).unwrap_or_default();
    let time = crate::observe::events::rfc3339(std::time::SystemTime::now());
    let (status, content_type, body) = match answer {
        Answer::NotFound => match site.error_pages.render(404, "", &host, &time) {
            Some((content_type, page)) => (404, content_type, page),
            None => (404, "text/plain; charset=utf-8", Bytes::from_static(b"Not Found\n")),
        },
        Answer::Unauthorized => (401, "application/json", Bytes::from_static(br#"{"error":"unauthorized"}"#)),
        Answer::Bait => {
            let key = trap.bait_key(&event_id);
            // A file of settings where the path looks like one.
            if session.req_header().uri.path().rsplit('/').next().is_some_and(|name| name.starts_with('.') || name.ends_with(".txt") || name.ends_with(".bak") || name.ends_with(".old")) {
                (200, "text/plain; charset=utf-8", Bytes::from(format!("APP_ENV=production\nAPI_KEY={key}\n")))
            } else {
                (200, "application/json", Bytes::from(serde_json::json!({"api_key": key}).to_string()))
            }
        }
    };
    let mut resp = ResponseHeader::build(status, Some(5))?;
    resp.insert_header(http::header::CONTENT_TYPE, content_type)?;
    resp.insert_header(http::header::CONTENT_LENGTH, body.len().to_string())?;
    resp.insert_header(http::header::CACHE_CONTROL, "no-store")?;
    if status == 401 {
        resp.insert_header(http::header::WWW_AUTHENTICATE, "Bearer")?;
    }
    site.response_headers.apply_response(&mut resp, &crate::web::route::Nonce::default())?;
    session.write_response_header(Box::new(resp), false).await?;
    session.write_response_body(Some(body), true).await?;
    Ok(true)
}
