//! The browser challenge on the way in: serving it, checking its answer, and checking passes.

use super::*;

/// The browser challenge (see `challenge.rs`): its own two paths, and the
/// check that a client of a challenged route holds a pass. Whether the
/// request was answered here.
pub(super) async fn challenge(session: &mut Session, rt: &Runtime, site: &Site, client: Option<IpAddr>, trusted: bool, ctx: &Ctx, resolver: &crate::upstreams::resolve::Resolver) -> Result<bool> {
    use crate::access::challenge as ch;
    let (path, query, head) = {
        let req = session.req_header();
        let (path, query) = path_and_query(req);
        (path.to_vec(), query.map(<[u8]>::to_vec), req.method == http::Method::HEAD)
    };
    let key = rt.challenge_key.as_deref().map_or(ch::state().key(), |k| k.as_slice());
    if path == ch::SCRIPT_PATH.as_bytes() {
        let mut resp = ResponseHeader::build(200, Some(4))?;
        resp.insert_header(http::header::CONTENT_TYPE, "text/javascript; charset=utf-8")?;
        resp.insert_header(http::header::CONTENT_LENGTH, ch::SCRIPT.len().to_string())?;
        resp.insert_header(http::header::CACHE_CONTROL, "public, max-age=3600")?;
        site.response_headers.apply_response(&mut resp, &ctx.nonce)?;
        session.write_response_header(Box::new(resp), head).await?;
        if !head {
            session.write_response_body(Some(Bytes::from_static(ch::SCRIPT.as_bytes())), true).await?;
        }
        return Ok(true);
    }
    let Some(ip) = client else { return Ok(false) };
    if path == ch::VERIFY_PATH.as_bytes() {
        let fields = query_fields(query.as_deref().unwrap_or_default());
        let field = |name: &str| fields.get(name).map(String::as_str).unwrap_or_default();
        let puzzle = ch::Puzzle { salt: field("salt").to_string(), expires: field("expires").parse().unwrap_or(0), difficulty: field("difficulty").parse().unwrap_or(u8::MAX), sig: field("sig").to_string() };
        return match ch::check_answer(key, &site.name, ip, &puzzle, field("nonce")) {
            Ok(difficulty) => {
                let cookie = format!("{}={}; Path=/; Max-Age={}; HttpOnly; SameSite=Lax{}", ch::COOKIE, ch::pass(key, &site.name, ip, difficulty, site.challenge.valid), site.challenge.valid.as_secs(), if ctx.tls { "; Secure" } else { "" });
                let mut resp = ResponseHeader::build(303, Some(5))?;
                resp.insert_header(http::header::LOCATION, ch::safe_target(field("to")))?;
                resp.insert_header(http::header::SET_COOKIE, cookie)?;
                resp.insert_header(http::header::CACHE_CONTROL, "no-store")?;
                resp.insert_header(http::header::CONTENT_LENGTH, "0")?;
                site.response_headers.apply_response(&mut resp, &ctx.nonce)?;
                if let Some(c) = rt.counters(site) {
                    rt.telemetry.action(c, "challenge-passed");
                }
                session.write_response_header(Box::new(resp), true).await?;
                Ok(true)
            }
            Err(why) => refuse(session, rt, site, client, 403, &format!("browser check failed: {why}"), None).await,
        };
    }
    let mode = site.challenge_mode(site.route_for(&path));
    if mode == ch::Mode::Off || trusted {
        return Ok(false);
    }
    let settings = &site.challenge;
    let state = ch::state();
    if settings.suspect_rate > 0 && state.over_rate(&site.name, ip, settings.suspect_rate) {
        state.suspect(&site.name, ip, settings.suspect_for);
    }
    // A client whose TLS library is on the site's list is suspect at once.
    let suspect = state.is_suspect(&site.name, ip) || ja4(session).is_some_and(|f| crate::net::ja4::listed(f, &settings.suspect_ja4));
    if mode == ch::Mode::Suspicious && !suspect {
        return Ok(false);
    }
    let need = settings.required(suspect);
    let header = |name: http::HeaderName| session.req_header().headers.get(name).and_then(|v| v.to_str().ok());
    if ch::cookie(header(http::header::COOKIE)).and_then(|pass| ch::check_pass(key, &site.name, ip, pass)).is_some_and(|solved| solved >= need) {
        return Ok(false);
    }
    // A search engine's crawler runs no script, and a site that shuts it
    // out drops out of the search results. Its name is not taken on trust.
    if settings.allow_crawlers
        && let Some(domains) = ch::crawler_domains(header(http::header::USER_AGENT))
        && state.is_crawler(ip, domains, resolver).await
    {
        return Ok(false);
    }
    if let Some(c) = rt.counters(site) {
        rt.telemetry.action(c, "challenge");
    }
    // A page can only be shown where a page was asked for. Anything else
    // (a script's request, an API call, a form post) is refused: a browser
    // gets its pass on the page it loads first.
    let navigation = matches!(session.req_header().method, http::Method::GET | http::Method::HEAD) && crate::web::blockpage::wants_html(header(http::header::ACCEPT));
    if !navigation {
        answer(session, Some(site), 403, "browser check required", None, &[(http::HeaderName::from_static("x-koru-challenge"), "required".to_string())]).await?;
        return Ok(true);
    }
    let lang = crate::web::blockpage::Lang::from_accept(header(http::header::ACCEPT_LANGUAGE));
    let host = request_host(session).map(crate::config::normalize_host).unwrap_or_default();
    let to = match &query {
        Some(q) => format!("{}?{}", String::from_utf8_lossy(&path), String::from_utf8_lossy(q)),
        None => String::from_utf8_lossy(&path).into_owned(),
    };
    let page = ch::page(lang, &host, &ch::puzzle(key, &site.name, ip, need), &to);
    let body = Bytes::from(site.response_headers.sign_styles(page, &ctx.nonce));
    let mut resp = ResponseHeader::build(403, Some(5))?;
    resp.insert_header(http::header::CONTENT_TYPE, "text/html; charset=utf-8")?;
    resp.insert_header(http::header::CONTENT_LENGTH, body.len().to_string())?;
    resp.insert_header(http::header::CACHE_CONTROL, "no-store")?;
    resp.insert_header(http::HeaderName::from_static("x-koru-challenge"), "required")?;
    site.response_headers.apply_response(&mut resp, &ctx.nonce)?;
    session.write_response_header(Box::new(resp), head).await?;
    if !head {
        session.write_response_body(Some(body), true).await?;
    }
    Ok(true)
}
