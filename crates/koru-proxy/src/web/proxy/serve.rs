//! Sending files: ranges, conditional requests, listings, substitution and precompressed variants.

use super::*;

/// The largest page `substitute` reads into memory.
pub(super) const SUBSTITUTE_LIMIT: u64 = 4 * 1024 * 1024;

/// Send a file from the site's (or route's) directory.
pub(super) async fn serve_files(session: &mut Session, site: &Site, files: &Files, ctx: &Ctx) -> Result<()> {
    use crate::web::files::{Found, Range};
    let (head, path, original, query, conditions) = {
        let req = session.req_header();
        let head = match req.method {
            http::Method::GET => false,
            http::Method::HEAD => true,
            _ => {
                answer(session, Some(site), 405, "method not allowed", None, &[(http::header::ALLOW, "GET, HEAD".to_string())]).await?;
                return Ok(());
            }
        };
        let (original, query) = path_and_query(req);
        // A route may have rewritten the path (strip_prefix).
        let path = match &ctx.rewritten {
            Some(target) => target.split(|&b| b == b'?').next().unwrap_or_default().to_vec(),
            None => original.to_vec(),
        };
        let header = |name: http::HeaderName| req.headers.get(name).and_then(|v| v.to_str().ok()).map(str::to_string);
        let conditions = (header(http::header::IF_NONE_MATCH), header(http::header::IF_MODIFIED_SINCE), header(http::header::RANGE), header(http::header::IF_RANGE), header(http::header::ACCEPT_ENCODING));
        (head, path, original.to_vec(), query.map(<[u8]>::to_vec), conditions)
    };
    let entry = match files.find(&crate::web::route::canonical_path(&path)).await {
        Found::File(entry) => entry,
        Found::AddSlash => {
            // Relative links in a directory's page need the final slash.
            let mut location = crate::web::files::encode_path(&crate::web::route::canonical_path(&original));
            location.push('/');
            if let Some(q) = query.as_deref().and_then(|q| std::str::from_utf8(q).ok()) {
                location.push('?');
                location.push_str(q);
            }
            let Ok(location) = http::HeaderValue::from_str(&location) else {
                return answer(session, Some(site), 400, "bad request path", None, &[]).await;
            };
            let mut resp = ResponseHeader::build(308, Some(2))?;
            resp.insert_header(http::header::LOCATION, location)?;
            resp.insert_header(http::header::CONTENT_LENGTH, "0")?;
            site.response_headers.apply_response(&mut resp, &ctx.nonce)?;
            return session.write_response_header(Box::new(resp), true).await;
        }
        Found::Listing(entries) => {
            let body = Bytes::from(site.response_headers.sign_styles(crate::web::files::listing_page(&crate::web::route::canonical_path(&path), &entries), &ctx.nonce));
            let mut resp = ResponseHeader::build(200, Some(4))?;
            resp.insert_header(http::header::CONTENT_TYPE, "text/html; charset=utf-8")?;
            resp.insert_header(http::header::CONTENT_LENGTH, body.len().to_string())?;
            resp.insert_header(http::header::CACHE_CONTROL, "no-cache")?;
            site.response_headers.apply_response(&mut resp, &ctx.nonce)?;
            session.write_response_header(Box::new(resp), head).await?;
            if !head {
                session.write_response_body(Some(body), true).await?;
            }
            return Ok(());
        }
        Found::Nothing => return answer(session, Some(site), 404, "not found", None, &[]).await,
    };
    let content_type = crate::web::files::content_type(&entry.path);
    let route = ctx.route.and_then(|i| site.routes.get(i));

    // A page with texts to replace is made for this response alone: read
    // whole, changed, and sent with nothing that would let a cache keep it
    // or ask "has it changed?" (no ETag, no Last-Modified, no ranges, no
    // precompressed copy). Compression, if the site has it, is done on
    // the way out.
    if !files.substitute.is_empty() && content_type.starts_with("text/html") {
        if entry.len > SUBSTITUTE_LIMIT {
            log::warn!("{}: {} bytes is more than substitute reads ({SUBSTITUTE_LIMIT}); served as it is", entry.path.display(), entry.len);
        } else {
            let Ok(page) = tokio::fs::read(&entry.path).await else {
                return answer(session, Some(site), 404, "not found", None, &[]).await;
            };
            let body = Bytes::from(files.substitute.apply(page, &ctx.nonce));
            let mut resp = ResponseHeader::build(200, Some(6))?;
            resp.insert_header(http::header::CONTENT_TYPE, content_type)?;
            resp.insert_header(http::header::CONTENT_LENGTH, body.len().to_string())?;
            resp.insert_header(http::header::CACHE_CONTROL, "no-cache")?;
            site.response_headers.apply_response(&mut resp, &ctx.nonce)?;
            if let Some(route) = route {
                route.response_headers.apply_response(&mut resp, &ctx.nonce)?;
            }
            resp.remove_header(&http::header::ETAG);
            resp.remove_header(&http::header::LAST_MODIFIED);
            session.write_response_header(Box::new(resp), head).await?;
            if !head {
                session.write_response_body(Some(body), true).await?;
            }
            return Ok(());
        }
    }

    // A compressed copy beside the file, for a client that accepts it and
    // wants the whole file (a range is of the file as it is).
    let (if_none_match, if_modified_since, range, if_range, accept_encoding) = conditions;
    let (entry, encoding) = match ctx.accept_encoding.as_deref().or(accept_encoding.as_deref()) {
        Some(accepted) if files.precompressed && range.is_none() => match files.encoded(&entry, accepted).await {
            Some((copy, coding)) => (copy, Some(coding)),
            None => (entry, None),
        },
        _ => (entry, None),
    };
    let Ok(mut file) = tokio::fs::File::open(&entry.path).await else {
        return answer(session, Some(site), 404, "not found", None, &[]).await;
    };

    let etag = crate::web::files::etag(&entry);
    let modified = crate::web::files::http_date(entry.modified);
    let unchanged = crate::web::files::not_modified(if_none_match.as_deref(), if_modified_since.as_deref(), &etag, &modified);
    // A range is for the version the client already has part of.
    let range = match range {
        Some(r) if !unchanged && if_range.as_deref().is_none_or(|v| v == etag || v == modified) => crate::web::files::parse_range(&r, entry.len),
        _ => Range::Whole,
    };
    let (status, first, len) = match range {
        _ if unchanged => (304, 0, 0),
        Range::Whole => (200, 0, entry.len),
        Range::Part(first, last) => (206, first, last - first + 1),
        Range::Unsatisfiable => (416, 0, 0),
    };
    let mut resp = ResponseHeader::build(status, Some(8))?;
    resp.insert_header(http::header::ETAG, etag.as_str())?;
    resp.insert_header(http::header::LAST_MODIFIED, modified.as_str())?;
    match status {
        304 => {}
        416 => {
            resp.insert_header(http::header::CONTENT_RANGE, format!("bytes */{}", entry.len))?;
            resp.insert_header(http::header::CONTENT_LENGTH, "0")?;
        }
        _ => {
            resp.insert_header(http::header::CONTENT_TYPE, content_type)?;
            resp.insert_header(http::header::CONTENT_LENGTH, len.to_string())?;
            match encoding {
                Some(coding) => resp.insert_header(http::header::CONTENT_ENCODING, coding)?,
                None => resp.insert_header(http::header::ACCEPT_RANGES, "bytes")?,
            }
            if status == 206 {
                resp.insert_header(http::header::CONTENT_RANGE, format!("bytes {first}-{}/{}", first + len - 1, entry.len))?;
            }
        }
    }
    // Which copy is sent depends on what the client accepts: caches must
    // know.
    if files.precompressed {
        resp.insert_header(http::header::VARY, "Accept-Encoding")?;
    }
    site.response_headers.apply_response(&mut resp, &ctx.nonce)?;
    if let Some(route) = route {
        route.response_headers.apply_response(&mut resp, &ctx.nonce)?;
    }
    // Part of a file is sent as it is on disk: its offsets are meaningless
    // once compressed. A compressed copy is not compressed again.
    if (status != 200 || encoding.is_some())
        && let Some(compression) = session.downstream_modules_ctx.get_mut::<ResponseCompression>()
    {
        compression.adjust_level(0);
    }
    if head || len == 0 {
        return session.write_response_header(Box::new(resp), true).await;
    }
    session.write_response_header(Box::new(resp), false).await?;

    use tokio::io::{AsyncReadExt, AsyncSeekExt};
    let failed = |e: std::io::Error| pingora::Error::because(pingora::ErrorType::InternalError, "reading a file to serve", e);
    if first > 0 {
        file.seek(std::io::SeekFrom::Start(first)).await.map_err(failed)?;
    }
    let mut left = len;
    while left > 0 {
        let mut chunk = BytesMut::zeroed(left.min(64 * 1024) as usize);
        let n = file.read(&mut chunk).await.map_err(failed)?;
        if n == 0 {
            // The file shrank after its length was announced.
            return pingora::Error::e_explain(pingora::ErrorType::InternalError, "file changed while it was being sent");
        }
        chunk.truncate(n);
        left -= n as u64;
        session.write_response_body(Some(chunk.freeze()), left == 0).await?;
    }
    Ok(())
}
