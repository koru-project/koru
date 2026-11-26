//! `substitute` on proxied answers: which answers are rewritten, the
//! headers that change with them, and the body as it streams through
//! (`web::rewrite`).

use super::*;

/// The texts replaced in what the upstream answers this request: the
/// route's own, or the site's. None when there are none.
pub(super) fn of(site: &Site, route: Option<usize>) -> Option<&crate::web::route::Substitute> {
    route.and_then(|i| site.routes.get(i)).and_then(|r| r.proxy_substitute.as_ref()).or(Some(&site.proxy_substitute)).filter(|s| !s.is_empty())
}

/// Ask the upstream for an answer that is not compressed: texts cannot be
/// found in a compressed body. koru compresses it again for the client
/// where the site has `compress`.
pub(super) fn ask_plain(upstream: &mut pingora::http::RequestHeader, ctx: &Ctx) -> Result<()> {
    if maze::asks_plain(ctx) || ctx.site.as_deref().is_some_and(|site| of(site, ctx.route).is_some()) {
        upstream.insert_header(http::header::ACCEPT_ENCODING, "identity")?;
        // A part of a body cannot be rewritten into the same part: the
        // whole is asked for, and the client gets the whole, rewritten.
        upstream.remove_header(&http::header::RANGE);
        upstream.remove_header(&http::header::IF_RANGE);
    }
    Ok(())
}

/// Decide, from the answer's head, whether its body is rewritten; when so,
/// make ready and change the headers a rewritten body no longer fits.
pub(super) fn begin(session: &Session, response: &mut ResponseHeader, ctx: &mut Ctx) -> Result<()> {
    let Some(site) = ctx.site.clone() else { return Ok(()) };
    let links = ctx.maze_links.take();
    let substitute = of(&site, ctx.route);
    if substitute.is_none() && links.is_none() {
        return Ok(());
    }
    let status = response.status.as_u16();
    let header = |name: http::HeaderName| response.headers.get(name).and_then(|v| v.to_str().ok());
    let encoded = header(http::header::CONTENT_ENCODING).is_some_and(|e| !e.eq_ignore_ascii_case("identity"));
    if session.req_header().method == http::Method::HEAD || matches!(status, 101 | 204 | 304) {
        return Ok(());
    }
    let content_type = header(http::header::CONTENT_TYPE);
    let substitute = substitute.filter(|_| crate::web::rewrite::rewrites(content_type, &site.substitute_types));
    // The maze's links go into pages only, and only into a page that is one.
    let links = links.filter(|_| status == 200 && crate::web::rewrite::rewrites(content_type, &["text/html".to_string()]));
    if substitute.is_none() && links.is_none() {
        return Ok(());
    }
    if encoded {
        // Asked for plain and sent compressed anyway: passed on as it is.
        log::debug!("site {}: the upstream's answer is compressed; not rewritten", site.name);
        return Ok(());
    }
    let mut pairs = substitute.map(|s| s.pairs(&ctx.nonce)).unwrap_or_default();
    if let Some(links) = links {
        for end in ["</body>", "</BODY>"] {
            pairs.push((end.as_bytes().to_vec(), format!("{links}{end}").into_bytes()));
        }
    }
    ctx.rewriter = crate::web::rewrite::Rewriter::new(pairs, substitute.is_some_and(|s| s.all));
    if ctx.rewriter.is_some() {
        unsized_body(session, response)?;
    }
    Ok(())
}

/// The headers of an answer whose body koru changes: its length is no
/// longer known, ranges no longer line up, and the bytes are not the
/// upstream's, so its strong ETag becomes a weak one.
pub(super) fn unsized_body(session: &Session, response: &mut ResponseHeader) -> Result<()> {
    response.remove_header(&http::header::CONTENT_LENGTH);
    response.remove_header(&http::header::ACCEPT_RANGES);
    if let Some(etag) = response.headers.get(http::header::ETAG).map(|v| v.as_bytes().to_vec())
        && etag.starts_with(b"\"")
    {
        response.insert_header(http::header::ETAG, [b"W/".as_slice(), &etag].concat())?;
    }
    if session.is_http2() {
        response.remove_header(&http::header::TRANSFER_ENCODING);
    } else {
        response.insert_header(http::header::TRANSFER_ENCODING, "chunked")?;
    }
    Ok(())
}

/// One piece of the body through the rewriter; at the end, what it held.
pub(super) fn body(body: &mut Option<Bytes>, end_of_stream: bool, ctx: &mut Ctx) {
    let Some(rewriter) = ctx.rewriter.as_mut() else { return };
    let piece = body.take().unwrap_or_default();
    let out = rewriter.feed(&piece, end_of_stream);
    *body = (!out.is_empty() || end_of_stream).then_some(out);
}
