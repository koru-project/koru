//! Everything that can refuse or answer a request before it is forwarded, in order.

use super::*;

impl KoruProxy {
    /// Everything that can refuse or answer a request before it is
    /// forwarded: access policy, redirects, rules and the engine.
    /// True when the request has been answered.
    pub(super) async fn admit(&self, session: &mut Session, ctx: &mut Ctx) -> Result<bool> {
        // The certificate authority checking that we control a host name.
        // Answered before anything else: the request comes over plain HTTP
        // from an address we cannot know in advance.
        let path = session.req_header().uri.path();
        if path.starts_with(CHALLENGE_PATH)
            && let Some(answer) = self.challenges.answer(path)
        {
            let mut resp = ResponseHeader::build(200, Some(2))?;
            resp.insert_header(http::header::CONTENT_TYPE, "application/octet-stream")?;
            resp.insert_header(http::header::CONTENT_LENGTH, answer.len().to_string())?;
            session.write_response_header(Box::new(resp), false).await?;
            session.write_response_body(Some(Bytes::from(answer)), true).await?;
            return Ok(true);
        }
        let rt = self.runtime.load_full();
        // "Is koru up?", for deploy scripts and load balancers: on every
        // listener and for every host, known or not.
        if rt.health_path.as_deref() == Some(path) {
            ctx.quiet = true;
            let body = serde_json::json!({"status": "ok", "version": env!("CARGO_PKG_VERSION"), "sites": rt.sites.iter().count(), "streams": rt.streams.len()}).to_string();
            let mut resp = ResponseHeader::build(200, Some(3))?;
            resp.insert_header(http::header::CONTENT_TYPE, "application/json")?;
            resp.insert_header(http::header::CONTENT_LENGTH, body.len().to_string())?;
            resp.insert_header(http::header::CACHE_CONTROL, "no-store")?;
            session.write_response_header(Box::new(resp), false).await?;
            session.write_response_body(Some(Bytes::from(body)), true).await?;
            return Ok(true);
        }
        // Prometheus metrics: on every listener, but only for the addresses
        // allowed (the machine itself unless set). Judged by the connection's
        // own address, never by X-Forwarded-For; anyone else gets what an
        // unknown path would.
        if rt.metrics_path.as_deref() == Some(path) && peer_ip(session).is_some_and(|ip| rt.metrics_allow.contains(ip)) {
            ctx.quiet = true;
            let mut upstreams = Vec::new();
            for site in rt.sites.iter() {
                for id in site.pool_ids() {
                    if let Some(pool) = site.pool(id) {
                        upstreams.extend(pool.status().into_iter().map(|m| (site.name.clone(), m.upstream, m.state == "up")));
                    }
                }
            }
            upstreams.sort();
            upstreams.dedup();
            let body = rt.telemetry.prometheus(&upstreams) + &crate::net::listeners::GATE.prometheus() + &crate::access::ban::prometheus() + &crate::access::feeds::prometheus(&rt.feeds) + &crate::observe::syslog::prometheus() + &cache::prometheus(rt.cache.is_some());
            let mut resp = ResponseHeader::build(200, Some(3))?;
            resp.insert_header(http::header::CONTENT_TYPE, "text/plain; version=0.0.4; charset=utf-8")?;
            resp.insert_header(http::header::CONTENT_LENGTH, body.len().to_string())?;
            resp.insert_header(http::header::CACHE_CONTROL, "no-store")?;
            session.write_response_header(Box::new(resp), false).await?;
            session.write_response_body(Some(Bytes::from(body)), true).await?;
            return Ok(true);
        }
        let Some(site) = request_host(session).and_then(|h| rt.sites.lookup(h)).cloned() else {
            answer(session, None, 404, "unknown host", None, &[]).await?;
            return Ok(true);
        };
        ctx.site = Some(site.clone());
        if let Some(c) = rt.counters(&site) {
            rt.telemetry.request(c);
        }

        // Access policy first: it is cheap and does not depend on the content.
        let client = client_ip(session, &rt.trusted_proxies);
        ctx.client = client;
        ctx.via_trusted_proxy = peer_ip(session).is_some_and(|ip| rt.trusted_proxies.contains(ip));
        ctx.tls = session.digest().is_some_and(|d| d.ssl_digest.is_some());
        let trusted = client.is_some_and(|ip| site.ip_trust.contains(ip));
        if let Some(ip) = client
            && !trusted
        {
            match site.ip_deny.matched(ip) {
                Some(Some(feed)) => return refuse(session, &rt, &site, client, 403, &format!("client address is on the {feed} feed"), None).await,
                Some(None) => return refuse(session, &rt, &site, client, 403, "client address is denied", None).await,
                None => {}
            }
            if !site.ip_allow.is_empty() && !site.ip_allow.contains(ip) {
                return refuse(session, &rt, &site, client, 403, "client address is not on the allow list", None).await;
            }
            if !site.country_deny.is_empty() || !site.country_allow.is_empty() {
                let country = rt.country(client);
                if country.as_ref().is_some_and(|c| site.country_deny.contains(c)) {
                    return refuse(session, &rt, &site, client, 403, "client country is denied", None).await;
                }
                // An address the database does not know is in no allowed country.
                if !site.country_allow.is_empty() && !country.is_some_and(|c| site.country_allow.contains(&c)) {
                    return refuse(session, &rt, &site, client, 403, "client country is not on the allow list", None).await;
                }
            }
        }
        // A banned client is refused whatever it asks for, and without a
        // line in the event log: the ban itself was the event.
        if let (Some(ip), false, Some(_)) = (client, trusted, &site.ban)
            && let Some(left) = crate::access::ban::state().banned(&site.name, ip)
        {
            if let Some(c) = rt.counters(&site) {
                rt.telemetry.action(c, "block");
            }
            answer(session, Some(&site), 403, BANNED, None, &[(http::header::RETRY_AFTER, left.as_secs().max(1).to_string())]).await?;
            return Ok(true);
        }
        // Paths nothing real answers, and keys that were given as bait.
        if let (Some(trap), false) = (&site.trap, trusted)
            && trap::spring(session, &rt, &site, trap, client).await?
        {
            return Ok(true);
        }
        if let (Some(maze), false) = (&site.maze, trusted)
            && maze::enter(session, &rt, &site, maze, client, ctx).await?
        {
            return Ok(true);
        }
        // Not the ACME challenge path: a certificate authority checking a name
        // for someone else's ACME client (a mail server behind a route here)
        // comes over plain HTTP and must reach it. koru's own challenges
        // were answered above.
        if site.https_redirect && !ctx.tls && !session.req_header().uri.path().starts_with(CHALLENGE_PATH) {
            let host = crate::config::normalize_host(request_host(session).unwrap_or_default());
            let header = session.req_header();
            let target = header.uri.path_and_query().map_or("/", |p| p.as_str());
            let location = if host.contains(':') { format!("https://[{host}]{target}") } else { format!("https://{host}{target}") };
            let mut resp = ResponseHeader::build(308, Some(3))?;
            resp.insert_header(http::header::LOCATION, location)?;
            resp.insert_header(http::header::CONTENT_LENGTH, "0")?;
            site.response_headers.apply_response(&mut resp, &ctx.nonce)?;
            session.write_response_header(Box::new(resp), true).await?;
            return Ok(true);
        }
        // On-demand certificates cover one customer's name each: a connection
        // opened for one name must not carry requests for another.
        if site.on_demand_tls
            && let Some(opened_for) = tls_client(session).and_then(|t| t.server_name.as_deref()).map(crate::config::normalize_host)
            && request_host(session).map(crate::config::normalize_host).as_deref() != Some(opened_for.as_str())
        {
            return refuse(session, &rt, &site, client, 421, "host differs from the TLS server name", None).await;
        }
        // Client certificates: checked against this site's own authority.
        if let Some(ca) = &site.client_ca {
            let verdict = match peer_cert(session) {
                Some(p) if ca.accepts(p) => Ok((p.subject.clone(), p.fingerprint.clone())),
                Some(_) => Err("client certificate not accepted"),
                None => Err("client certificate required"),
            };
            match verdict {
                Ok(identity) => ctx.client_cert = Some(identity),
                Err(reason) => {
                    // A browser may reuse a connection opened for another
                    // host (HTTP/2 coalescing), on which it offered no
                    // certificate or one for that host. 421 makes it retry on
                    // a connection of its own, where it can present the right one.
                    let opened_for = tls_client(session).and_then(|t| t.server_name.as_deref()).map(crate::config::normalize_host);
                    let host = request_host(session).map(crate::config::normalize_host);
                    let status = if opened_for.is_some() && opened_for != host { 421 } else { 403 };
                    return refuse(session, &rt, &site, client, status, reason, None).await;
                }
            }
        }
        let method = session.req_header().method.as_str();
        if !site.allowed_methods.iter().any(|m| m == method) {
            return refuse(session, &rt, &site, client, 405, "method not allowed", None).await;
        }
        if let Some(max) = site.max_body_size(route(&site, session))
            && declared_length(session).is_some_and(|n| n as u64 > max)
        {
            return refuse(session, &rt, &site, client, 413, "request body too large", None).await;
        }
        // Every limit must let the request through: by address, and by an
        // API key, say. What the key is never goes into the event.
        if !trusted {
            let limits = site.rate_limits(route(&site, session));
            let refused = limits.iter().find_map(|limit| {
                let key = limit_key(limit, session.req_header(), client)?;
                limit.check_key(key).err().map(|wait| (limit, key, wait))
            });
            if let Some((limit, key, retry)) = refused {
                // Only a refusal counted by the client's own address counts
                // towards a ban: a key may be shared by many clients, or
                // used up by someone else to get them banned.
                if !crate::access::policy::is_value_key(key) {
                    strike(&rt, &site, session, client, Offence::RateLimit);
                }
                let reason = match &limit.key {
                    crate::access::policy::LimitKey::Client => "rate limit exceeded".to_string(),
                    crate::access::policy::LimitKey::Header(n) => format!("rate limit exceeded (by header {n})"),
                    crate::access::policy::LimitKey::Cookie(n) => format!("rate limit exceeded (by cookie {n})"),
                    crate::access::policy::LimitKey::Query(n) => format!("rate limit exceeded (by query parameter {n})"),
                };
                return refuse(session, &rt, &site, client, 429, &reason, Some(retry)).await;
            }
        }
        // The browser challenge, for sites that have it somewhere.
        if site.has_challenge && challenge(session, &rt, &site, client, trusted, ctx, &self.resolver).await? {
            return Ok(true);
        }
        // Where the request goes: a redirect, or a route's upstreams and path.
        let (redirect, rewritten) = {
            let header = session.req_header();
            let (path, query) = path_and_query(header);
            ctx.route = route(&site, session);
            let route = ctx.route.map(|i| &site.routes[i]);
            let host = crate::config::normalize_host(request_host(session).unwrap_or_default());
            let host = if host.contains(':') { format!("[{host}]") } else { host };
            let target = crate::web::route::Target { scheme: if ctx.tls { "https" } else { "http" }, host: &host, path, query };
            let redirect = site.redirect.as_ref().or(route.and_then(|r| r.redirect.as_ref())).map(|r| (r.status, r.location(&target)));
            let rewritten = route.filter(|r| !r.rewrite.is_noop()).map(|r| r.rewrite.apply(path, query));
            (redirect, rewritten)
        };
        if let Some(auth) = site.basic_auth(ctx.route).cloned() {
            let header = session.req_header().headers.get(http::header::AUTHORIZATION).and_then(|v| v.to_str().ok()).map(str::to_string);
            match auth.check(header.as_deref()).await {
                crate::access::auth::Outcome::Allowed(user) => ctx.user = Some(user),
                outcome => {
                    // A browser's first request carries no password and is
                    // not worth an event; a wrong one is.
                    let event_id = match outcome {
                        crate::access::auth::Outcome::Refused(user) => {
                            let id = new_event_id();
                            let reason = format!("wrong user name or password (user {:?})", user.chars().take(64).collect::<String>());
                            log_event(&rt, &site, session, client, Outcome { event_id: &id, action: "block", reason: &reason, verdict: None, body: None });
                            if !trusted {
                                strike(&rt, &site, session, client, Offence::Auth);
                            }
                            Some(id)
                        }
                        _ => None,
                    };
                    answer(session, Some(&site), 401, "user name and password required", event_id.as_deref(), &[(http::header::WWW_AUTHENTICATE, auth.challenge.clone())]).await?;
                    return Ok(true);
                }
            }
        }
        match redirect {
            Some((status, Some(location))) => {
                let mut resp = ResponseHeader::build(status, Some(2))?;
                resp.insert_header(http::header::LOCATION, location)?;
                resp.insert_header(http::header::CONTENT_LENGTH, "0")?;
                site.response_headers.apply_response(&mut resp, &ctx.nonce)?;
                session.write_response_header(Box::new(resp), true).await?;
                return Ok(true);
            }
            Some((_, None)) => {
                answer(session, Some(&site), 400, "bad request path", None, &[]).await?;
                return Ok(true);
            }
            None => {}
        }
        match rewritten {
            Some(Some(target)) => ctx.rewritten = Some(target),
            // The path reaches the route only in an encoded form; what the
            // upstream would make of it after rewriting is anyone's guess.
            Some(None) => {
                answer(session, Some(&site), 400, "bad request path", None, &[]).await?;
                return Ok(true);
            }
            None => {}
        }
        // The site's own rules, in order; the first block or allow decides.
        if !site.rules.is_empty() && !trusted {
            let country = if site.rules.iter().any(rules::Rule::uses_country) { rt.country(client) } else { None };
            let (decision, logged) = {
                let header = session.req_header();
                let view = rules::View {
                    method: header.method.as_str(),
                    target: header.raw_path(),
                    host: request_host(session).unwrap_or_default(),
                    headers: &header.headers,
                    body: session.get_buffered_body().map_or(&[][..], |b| b.as_ref()),
                    client,
                    country: country.as_deref(),
                    ja4: ja4(session),
                };
                let mut logged = Vec::new();
                let decision = rules::evaluate(&site.rules, &view, |r| logged.push(r));
                (decision, logged)
            };
            for rule in logged {
                let reason = format!("rule: {}", rule.name);
                log_event(&rt, &site, session, client, Outcome { event_id: &new_event_id(), action: "log", reason: &reason, verdict: None, body: None });
            }
            if let Some(rule) = decision {
                let reason = format!("rule: {}", rule.name);
                match rule.action {
                    rules::Action::Block => {
                        strike(&rt, &site, session, client, Offence::Block);
                        return refuse(session, &rt, &site, client, rule.status.unwrap_or(site.block_status), &reason, None).await;
                    }
                    // Allowed requests are routine (health checks, webhooks)
                    // and are not logged; add a `log` rule to record them.
                    _ => return Ok(false),
                }
            }
        }
        if site.mode(ctx.route) == Mode::Off || trusted {
            return Ok(false);
        }

        // A body too large to hold is forwarded as a stream; its first
        // part is inspected on the way (see `request_body_filter`).
        let inspect_body = site.inspect_body(ctx.route) && !is_grpc(session);
        let buffered = session.get_buffered_body().is_some();
        let streamed = inspect_body && !buffered && declared_length(session).is_some_and(|n| n > site.body_inspect_limit);
        if streamed {
            ctx.prefix = Some(Prefix { runtime: rt.clone(), held: BytesMut::new() });
        }

        let decision = {
            let body = session.get_buffered_body().filter(|_| inspect_body).map_or(&[][..], |b| b.as_ref());
            judge(&rt, &site, session, client, body)
        };
        match decision {
            Decision::Forward => Ok(false),
            Decision::Block { status, event_id, error } => {
                ctx.prefix = None;
                answer(session, Some(&site), status, error, Some(&event_id), &[]).await?;
                Ok(true)
            }
        }
    }
}

/// The counter `limit` puts a request under: its key's value when the
/// request has one, otherwise the client's address (so a client cannot
/// escape a limit by leaving the key out). None with neither.
pub(super) fn limit_key(limit: &crate::access::policy::RateLimit, req: &pingora::http::RequestHeader, client: Option<IpAddr>) -> Option<u128> {
    use crate::access::policy::{LimitKey, RateLimit, value_key};
    let value: Option<Vec<u8>> = match &limit.key {
        LimitKey::Client => None,
        LimitKey::Header(name) => req.headers.get(name.as_str()).map(|v| v.as_bytes().to_vec()),
        LimitKey::Cookie(name) => req
            .headers
            .get_all(http::header::COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .find_map(|h| crate::upstreams::balance::cookie_value(Some(h), name))
            .map(|v| v.as_bytes().to_vec()),
        // Decoded, so that `k%65y` and `key` are one value.
        LimitKey::Query(name) => path_and_query(req).1.and_then(|q| {
            q.split(|&b| b == b'&').find_map(|pair| {
                let (n, v) = match pair.iter().position(|&b| b == b'=') {
                    Some(i) => (&pair[..i], &pair[i + 1..]),
                    None => (pair, &b""[..]),
                };
                let decode = |x: &[u8]| koru_engine::decode::url_decode(x, true).unwrap_or_else(|| x.to_vec());
                (decode(n) == name.as_bytes()).then(|| decode(v))
            })
        }),
    };
    match value.filter(|v| !v.is_empty()) {
        Some(v) => Some(value_key(&v)),
        None => client.map(RateLimit::key),
    }
}
