//! The maze on the way of a request: its pages, the links put into the
//! site's own pages, and the line in robots.txt (see `access::maze`).

use super::*;
use crate::access::maze::{Maze, Show};

/// What becomes of the site's robots.txt on its way out.
pub(super) enum Robots {
    /// The upstream has one: the maze is added to it.
    Add(String),
    /// It has none: this is it.
    Whole(String),
}

/// A request for a page of the maze is answered here. Any other is looked
/// at for whether its answer gets the links, and whether it is for
/// robots.txt. True when the request has been answered.
pub(super) async fn enter(session: &mut Session, rt: &Runtime, site: &Site, maze: &Maze, client: Option<IpAddr>, ctx: &mut Ctx) -> Result<bool> {
    let Some(ip) = client else { return Ok(false) };
    let get = session.req_header().method == http::Method::GET;
    let path = session.req_header().uri.path().to_string();
    let Some(page) = maze.page(&path, ip) else {
        if get {
            ctx.robots = maze.robots && path == "/robots.txt";
            let header = |name: http::HeaderName| session.req_header().headers.get(name).and_then(|v| v.to_str().ok());
            let agent = header(http::header::USER_AGENT);
            // A search engine is never shown in, whoever says it is one:
            // a liar only loses the links.
            let shown = crate::access::challenge::crawler_domains(agent).is_none()
                && (maze.show == Show::Everyone
                    || crate::access::challenge::state().is_suspect(&site.name, ip)
                    || crate::access::maze::ai_crawler(agent)
                    || ja4(session).is_some_and(|f| crate::net::ja4::listed(f, &site.challenge.suspect_ja4)));
            if shown {
                ctx.maze_links = Some(maze.links(path.as_bytes(), ip));
            }
        }
        return Ok(false);
    };
    let state = crate::access::maze::state();
    let (status, body) = match page {
        Some(page) if get || session.req_header().method == http::Method::HEAD => {
            if !state.may_have_page(&site.name, ip) {
                (429, Bytes::from_static(b"Too Many Requests\n"))
            } else {
                // Only the client the page was made for is counted: a link
                // planted elsewhere brings visitors who never saw the site.
                if page.own && page.depth >= maze.depth {
                    crate::access::challenge::state().suspect(&site.name, ip, site.challenge.suspect_for);
                    if state.worth_an_event(&site.name, ip) {
                        let reason = format!("maze: followed hidden links {} pages deep", page.depth);
                        log_event(rt, site, session, client, Outcome { event_id: &new_event_id(), action: "log", reason: &reason, verdict: None, body: None });
                    }
                    if maze.ban {
                        strike(rt, site, session, client, Offence::Trap);
                    }
                }
                (200, Bytes::from(maze.render(&page, ip)))
            }
        }
        _ => (404, Bytes::from_static(b"Not Found\n")),
    };
    let mut resp = ResponseHeader::build(status, Some(5))?;
    resp.insert_header(http::header::CONTENT_TYPE, if status == 200 { "text/html; charset=utf-8" } else { "text/plain; charset=utf-8" })?;
    resp.insert_header(http::header::CONTENT_LENGTH, body.len().to_string())?;
    resp.insert_header(http::header::CACHE_CONTROL, "no-store")?;
    resp.insert_header("x-robots-tag", "noindex, nofollow")?;
    if status == 429 {
        resp.insert_header(http::header::RETRY_AFTER, "60")?;
    }
    site.response_headers.apply_response(&mut resp, &ctx.nonce)?;
    let head = session.req_header().method == http::Method::HEAD;
    session.write_response_header(Box::new(resp), head).await?;
    if !head {
        session.write_response_body(Some(body), true).await?;
    }
    Ok(true)
}

/// Whether the upstream is asked for an answer that is not compressed:
/// nothing can be put into a compressed body.
pub(super) fn asks_plain(ctx: &Ctx) -> bool {
    ctx.maze_links.is_some() || ctx.robots
}

/// robots.txt, from its head: the maze is added to the upstream's, or
/// stands in for the one it does not have.
pub(super) fn robots_begin(session: &Session, response: &mut ResponseHeader, ctx: &mut Ctx) -> Result<()> {
    if !std::mem::take(&mut ctx.robots) {
        return Ok(());
    }
    let Some(lines) = ctx.site.as_deref().and_then(|s| s.maze.as_ref()).map(Maze::robots_lines) else { return Ok(()) };
    let header = |name: http::HeaderName| response.headers.get(name).and_then(|v| v.to_str().ok());
    let plain = header(http::header::CONTENT_TYPE).is_none_or(|t| t.to_ascii_lowercase().starts_with("text/plain"));
    let encoded = header(http::header::CONTENT_ENCODING).is_some_and(|e| !e.eq_ignore_ascii_case("identity"));
    match response.status.as_u16() {
        200 if plain && !encoded => ctx.robots_out = Some(Robots::Add(lines)),
        404 | 410 => {
            response.set_status(200)?;
            response.insert_header(http::header::CONTENT_TYPE, "text/plain; charset=utf-8")?;
            response.remove_header(&http::header::CONTENT_ENCODING);
            response.remove_header(&http::header::ETAG);
            ctx.robots_out = Some(Robots::Whole(lines));
        }
        // Something else (a redirect, an error, a page): left as it is.
        _ => return Ok(()),
    }
    substitute::unsized_body(session, response)
}

/// One piece of robots.txt's body on its way out.
pub(super) fn robots_body(body: &mut Option<Bytes>, end_of_stream: bool, ctx: &mut Ctx) {
    match &ctx.robots_out {
        None => {}
        Some(Robots::Whole(lines)) => *body = end_of_stream.then(|| Bytes::from(lines.clone())),
        Some(Robots::Add(lines)) if end_of_stream => {
            let mut out = body.take().map(|b| b.to_vec()).unwrap_or_default();
            out.extend_from_slice(b"\n");
            out.extend_from_slice(lines.as_bytes());
            *body = Some(Bytes::from(out));
        }
        Some(Robots::Add(_)) => {}
    }
}
