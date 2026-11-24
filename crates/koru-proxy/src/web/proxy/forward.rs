//! Sending a request upstream: choosing an upstream, telling it who the
//! client is, and trying another when one fails.

use super::*;

impl KoruProxy {
    /// Tell the upstream who the client is. Values a client could have
    /// forged are replaced unless they arrived through a trusted proxy.
    pub(super) async fn tell_upstream(&self, session: &mut Session, upstream: &mut pingora::http::RequestHeader, ctx: &mut Ctx) -> Result<()> {
        let peer = peer_ip(session).map(|ip| ip.to_string());
        let inherited = |name: &str| if ctx.via_trusted_proxy { session.req_header().headers.get(name).and_then(|v| v.to_str().ok()).map(str::to_string) } else { None };
        if let Some(peer) = &peer {
            let chain = match inherited("x-forwarded-for") {
                Some(prev) if !prev.trim().is_empty() => format!("{prev}, {peer}"),
                _ => peer.clone(),
            };
            upstream.insert_header("x-forwarded-for", chain)?;
        }
        if let Some(client) = ctx.client {
            upstream.insert_header("x-real-ip", client.to_string())?;
        }
        let proto = inherited("x-forwarded-proto").unwrap_or_else(|| if ctx.tls { "https" } else { "http" }.to_string());
        upstream.insert_header("x-forwarded-proto", proto)?;
        // Who the client certificate says the client is; never what the
        // client itself sent under these names.
        upstream.remove_header("x-client-cert-subject");
        upstream.remove_header("x-client-cert-fingerprint");
        if let Some((subject, fingerprint)) = &ctx.client_cert {
            upstream.insert_header("x-client-cert-subject", crate::access::mtls::header_safe(subject))?;
            upstream.insert_header("x-client-cert-fingerprint", fingerprint.as_str())?;
        }
        if let Some(host) = inherited("x-forwarded-host").or_else(|| request_host(session).map(str::to_string)) {
            upstream.insert_header("x-forwarded-host", host)?;
        }
        // Who signed in, when the site asks for a password; never what the
        // client sent under this name.
        if let Some(site) = &ctx.site
            && site.basic_auth(ctx.route).is_some()
        {
            upstream.remove_header("x-remote-user");
            if let Some(user) = &ctx.user {
                upstream.insert_header("x-remote-user", crate::access::mtls::header_safe(user))?;
            }
        }
        // What the authentication service says about the user; never
        // what the client sent under these names.
        if let Some(site) = &ctx.site {
            // Also on a route that opts out of the site's check: the
            // upstream behind it may well believe these headers too.
            for auth in site.forward_auth.iter().chain(site.forward_auth(ctx.route)) {
                for name in &auth.copy_headers {
                    upstream.remove_header(name);
                }
            }
            for (name, value) in &ctx.auth_headers {
                upstream.append_header(name.clone(), value.clone())?;
            }
        }
        if let Some(target) = &ctx.rewritten {
            upstream.set_raw_path(target)?;
        }
        if let Some(site) = &ctx.site {
            site.request_headers.apply_request(upstream)?;
            if let Some(route) = ctx.route.and_then(|i| site.routes.get(i)) {
                route.request_headers.apply_request(upstream)?;
            }
        }
        Ok(())
    }

    /// An upstream's answer with a status the site retries on: turn it
    /// down and send the request to another upstream, while there is one
    /// and the request can still be sent again. The last upstream's answer
    /// goes to the client, whatever it is.
    pub(super) async fn retry_on_status(&self, session: &mut Session, response: &mut ResponseHeader, ctx: &mut Ctx) -> Result<()> {
        let (Some(site), Some(i)) = (ctx.site.as_ref(), ctx.picked) else { return Ok(()) };
        let (Some(retry), Some(pool)) = (site.retry(ctx.route), site.pool(ctx.route)) else { return Ok(()) };
        let status = response.status.as_u16();
        if !retry.on_status(status)
            || !retry.allows(&session.req_header().method)
            || session.downstream_session.retry_buffer_truncated()
            || !retry.has_more(ctx.tried.len() + 1, pool.len())
        {
            return Ok(());
        }
        log::warn!("site {}: upstream {} answered {status}; sending the request to another", site.name, pool.upstream(i));
        ctx.tried.push(i);
        ctx.picked = None;
        ctx.in_flight = None;
        ctx.retrying = true;
        let mut e = pingora::Error::explain(pingora::ErrorType::HTTPStatus(status), "the upstream's answer is retried on another upstream");
        e.set_retry(true);
        Err(e)
    }

    /// A request failed after it was sent. Pingora's own rule (send it
    /// again when the connection was a reused one that had gone stale, and
    /// the request is safe to repeat), plus the site's `retry`.
    pub(super) fn retry_on_failure(&self, peer: &HttpPeer, session: &mut Session, e: Box<pingora::Error>, ctx: &mut Ctx, client_reused: bool) -> Box<pingora::Error> {
        use pingora::{ErrorSource, ErrorType};
        let mut e = e.more_context(format!("Peer: {peer}"));
        // Nothing of an answer has reached the client, and koru still
        // holds all of the request.
        let resendable = !session.downstream_session.retry_buffer_truncated() && session.response_written().is_none();
        if std::mem::take(&mut ctx.retrying) {
            e.set_retry(resendable);
            return e;
        }
        let unanswered = matches!(e.esource(), ErrorSource::Upstream) && matches!(e.etype(), ErrorType::ReadTimedout | ErrorType::WriteTimedout | ErrorType::ConnectionClosed | ErrorType::ReadError | ErrorType::WriteError);
        if resendable
            && unanswered
            && let (Some(site), Some(i)) = (ctx.site.as_ref(), ctx.picked)
            && let (Some(retry), Some(pool)) = (site.retry(ctx.route), site.pool(ctx.route))
            && retry.timeout
            && retry.allows(&session.req_header().method)
            && retry.has_more(ctx.tried.len() + 1, pool.len())
        {
            log::warn!("site {}: upstream {} did not answer ({}); sending the request to another", site.name, pool.upstream(i), e.etype().as_str());
            ctx.tried.push(i);
            ctx.picked = None;
            ctx.in_flight = None;
            e.set_retry(true);
            return e;
        }
        if !session.req_header().method.is_idempotent() || !resendable {
            e.set_retry(false);
        } else {
            e.retry.decide_reuse(client_reused);
        }
        e
    }

    /// A connection could not be made: leave that upstream alone for a
    /// while and, when the site has another, send the request there.
    /// Nothing has been sent yet, so this is safe for any request.
    pub(super) fn connect_failed(&self, _session: &mut Session, _peer: &HttpPeer, ctx: &mut Ctx, mut e: Box<pingora::Error>) -> Box<pingora::Error> {
        ctx.in_flight = None;
        let (Some(site), Some(i)) = (ctx.site.as_ref(), ctx.picked.take()) else { return e };
        let Some(pool) = site.pool(ctx.route) else { return e };
        // A name may have moved (a recreated container): look it up again
        // and retry, once, before calling the upstream down.
        if pool.upstream(i).ip.is_none()
            && !ctx.rechecked
            && let Some(ip) = ctx.picked_ip
        {
            ctx.rechecked = true;
            ctx.recheck = Some((i, ip));
            e.set_retry(true);
            return e;
        }
        if pool.connect_failed(i) {
            log::warn!("site {}: cannot connect to upstream {} ({e}); trying it again in a while", site.name, pool.upstream(i));
        }
        ctx.tried.push(i);
        e.set_retry(ctx.tried.len() < pool.len());
        e
    }

    /// A connection was made: the upstream is in use again, whatever was
    /// thought of it.
    pub(super) fn connected(&self, peer: &HttpPeer, ctx: &mut Ctx) -> Result<()> {
        if let (Some(site), Some(i)) = (ctx.site.as_ref(), ctx.picked)
            && let Some(pool) = site.pool(ctx.route)
        {
            pool.connected(i);
        }
        ctx.upstream = Some(peer._address.to_string());
        Ok(())
    }

    pub(super) async fn choose_upstream(&self, session: &mut Session, ctx: &mut Ctx) -> Result<Box<HttpPeer>> {
        let Some(site) = ctx.site.as_ref() else {
            return pingora::Error::e_explain(pingora::ErrorType::InternalError, "no site selected");
        };
        let Some(pool) = site.pool(ctx.route) else {
            return pingora::Error::e_explain(pingora::ErrorType::InternalError, "the site has no upstream");
        };
        // After a failed connection to a name: its new address, if it has
        // one, else the next upstream.
        let mut again = None;
        if let Some((i, failed)) = ctx.recheck.take() {
            if self.resolver.recheck(&pool.upstream(i).host, failed).await {
                again = Some(i);
            } else {
                if pool.connect_failed(i) {
                    log::warn!("site {}: cannot connect to upstream {}; trying it again in a while", site.name, pool.upstream(i));
                }
                ctx.tried.push(i);
            }
        }
        // What the request brings to the choice of upstream.
        let cookie = pool.policy().cookie().and_then(|name| {
            let header = session.req_header().headers.get(http::header::COOKIE)?.to_str().ok()?;
            crate::upstreams::balance::cookie_value(Some(header), name).map(str::to_string)
        });
        let hint = crate::upstreams::balance::Hint { client: ctx.client, cookie: cookie.as_deref() };
        loop {
            let Some(i) = again.take().or_else(|| pool.pick(&ctx.tried, &hint)) else {
                return pingora::Error::e_explain(pingora::ErrorType::ConnectNoRoute, "no upstream could be reached");
            };
            let up = pool.upstream(i);
            let ip = match up.ip {
                Some(ip) => ip,
                None => match self.resolver.resolve(&up.host).await {
                    Ok(ip) => ip,
                    Err(e) => {
                        if pool.connect_failed(i) {
                            log::warn!("site {}: upstream {up}: {e}; trying it again in a while", site.name);
                        }
                        ctx.tried.push(i);
                        continue;
                    }
                },
            };
            ctx.picked = Some(i);
            ctx.picked_ip = Some(ip);
            ctx.in_flight = Some(pool.enter(i));
            // A browser without the cookie, or with one for an upstream
            // that is gone or down, is told where it is now.
            ctx.sticky = pool.policy().cookie().filter(|_| cookie.as_deref() != Some(pool.tag(i))).map(|name| crate::upstreams::balance::set_cookie(name, pool.tag(i), ctx.tls));
            // The name, not the address, is what the upstream's certificate and
            // virtual hosting expect.
            let mut peer = HttpPeer::new(std::net::SocketAddr::new(ip, up.port), up.tls, up.host.clone())?;
            if up.http2 {
                // HTTP/2 only: prior knowledge without TLS, ALPN with it.
                peer.options.set_http_version(2, 2);
            }
            peer.options.connection_timeout = Some(site.connect_timeout(ctx.route));
            peer.options.total_connection_timeout = Some(site.connect_timeout(ctx.route));
            if !site.upstream_tls_verify(ctx.route) {
                // For upstreams with a self-signed certificate: the
                // connection is encrypted, but not to a proven party.
                peer.options.verify_cert = false;
                peer.options.verify_hostname = false;
            }
            peer.options.read_timeout = site.read_timeout(ctx.route);
            peer.options.write_timeout = site.write_timeout(ctx.route);
            return Ok(Box::new(peer));
        }
    }
}
