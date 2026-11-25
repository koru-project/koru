//! Events: what is written about a request koru had something to say about, and what is kept out of it.

use super::*;

/// One line per noteworthy request, as JSON, under the `koru::event` target.
/// What happened to a request, for the event log.
pub(super) struct Outcome<'a> {
    pub(super) event_id: &'a str,
    pub(super) action: &'a str,
    pub(super) reason: &'a str,
    pub(super) verdict: Option<&'a Verdict>,
    /// The body as inspected, for `capture`.
    pub(super) body: Option<&'a [u8]>,
}

/// What may be written about a request: its target and referer without
/// the parts the site keeps out of its logs.
pub(super) struct Logged {
    pub(super) target: String,
    pub(super) referer: Option<String>,
    /// The query string is kept out.
    pub(super) hides_query: bool,
    /// Something is kept out.
    pub(super) private: bool,
}

pub(super) const REDACTED: &str = "[redacted]";

pub(super) fn logged(site: Option<&Site>, req: &pingora::http::RequestHeader) -> Logged {
    let referer = req.headers.get(http::header::REFERER).map(|v| String::from_utf8_lossy(v.as_bytes()).into_owned());
    let (path, query) = path_and_query(req);
    let (log_query, path_stands_in) = match site {
        Some(site) => site.log_privacy_of(path),
        None => (true, None),
    };
    if log_query && path_stands_in.is_none() {
        return Logged { target: String::from_utf8_lossy(req.raw_path()).into_owned(), referer, hides_query: false, private: false };
    }
    let mut target = path_stands_in.clone().unwrap_or_else(|| String::from_utf8_lossy(path).into_owned());
    if let Some(q) = query {
        target.push('?');
        target.push_str(if log_query { std::str::from_utf8(q).unwrap_or(REDACTED) } else { REDACTED });
    }
    // The page a request came from is usually on the same site, with the
    // same kind of address.
    let referer = referer.map(|r| {
        let after_scheme = r.find("://").map_or(0, |i| i + 3);
        let cut = if path_stands_in.is_some() { r[after_scheme..].find(['/', '?', '#']) } else { r[after_scheme..].find(['?', '#']) };
        match cut {
            Some(i) => format!("{}{}", &r[..after_scheme + i], if path_stands_in.is_some() { "/" } else { "" }),
            None => r,
        }
    });
    Logged { target, referer, hides_query: !log_query, private: true }
}

/// Whether a finding's evidence may be written for a request with private
/// parts: only when it was found somewhere that is not the address (a
/// body field, a cookie, a header other than the referer).
pub(super) fn evidence_is_loggable(location: &str) -> bool {
    let (kind, name) = location.split_once(':').unwrap_or((location, ""));
    match kind {
        "header" => !name.eq_ignore_ascii_case("referer"),
        "cookie" | "form-name" | "form" | "json-key" | "json" | "xml-text" | "xml-attr" | "multipart" | "filename" | "file" | "body" => true,
        _ => false,
    }
}

pub(super) fn log_event(rt: &Runtime, site: &Site, session: &Session, client: Option<IpAddr>, outcome: Outcome<'_>) {
    let Outcome { event_id, action, reason, verdict, body } = outcome;
    let req = session.req_header();
    let logged = logged(Some(site), req);
    let findings: Vec<_> = verdict
        .map(|v| &v.findings[..])
        .unwrap_or_default()
        .iter()
        .map(|f| {
            // What a detector found in the address would put the address
            // back into the log.
            let shown = !logged.private || evidence_is_loggable(&f.location);
            let location = match f.location.split_once(':') {
                Some((kind, _)) if logged.hides_query && kind.contains("query") => kind,
                _ => f.location.as_str(),
            };
            serde_json::json!({
                "category": f.category.as_str(),
                "severity": f.severity.score(),
                "source": f.source,
                "location": location,
                "decoded_via": f.decoded_via,
                "message": f.message,
                "evidence": if shown { f.evidence.as_str() } else { REDACTED },
            })
        })
        .collect();
    let mut event = serde_json::json!({
        "event_id": event_id,
        "site": site.name,
        "host": request_host(session),
        "action": action,
        "reason": reason,
        "score": verdict.map_or(0, Verdict::score),
        "client": client.map(|a| a.to_string()),
        "country": rt.country(client),
        "method": req.method.as_str(),
        "target": logged.target,
        "client_cert": peer_cert(session).map(|p| serde_json::json!({"subject": p.subject, "fingerprint": p.fingerprint})),
        "ja4": ja4(session),
        "findings": findings,
    });
    // The whole request, where the site keeps it and the engine found something.
    if let (Some(capture), Some(v)) = (&site.capture, verdict.filter(|v| !v.findings.is_empty())) {
        let found_in: Vec<&str> = v.findings.iter().map(|f| f.location.as_str()).collect();
        event["request"] = capture.take(&crate::observe::capture::Request {
            method: req.method.as_str(),
            target: &logged.target,
            version: req.version,
            headers: &req.headers,
            referer: logged.private.then_some(logged.referer.as_deref()).flatten(),
            body: body.unwrap_or_default(),
            body_length: declared_length(session).map(|n| n as u64),
            found_in: &found_in,
        });
    }
    if let Some(c) = rt.counters(site) {
        rt.telemetry.action(c, action);
    }
    rt.record(event);
}

impl Runtime {
    /// Write an event to the event log and hand it to the admin
    /// interface. Every event goes through here, whatever it is about.
    pub fn record(&self, mut event: serde_json::Value) {
        crate::observe::events::stamp(&mut event);
        self.telemetry.tap(&event);
        self.events.write(event);
    }
}

pub(super) fn new_event_id() -> String {
    uuid::Uuid::new_v4().simple().to_string()
}

impl KoruProxy {
    /// The access log: one line per request, whatever became of it.
    pub(super) async fn log_request(&self, session: &mut Session, error: Option<&pingora::Error>, ctx: &mut Ctx) {
        let rt = self.runtime.load();
        if ctx.quiet {
            return;
        }
        // Counted for the metrics whether or not it is written anywhere.
        let cached = cache::outcome(session, ctx);
        rt.telemetry.done(
            ctx.site.as_deref().and_then(|s| rt.counters(s)),
            session.response_written().map_or(0, |r| r.status.as_u16()),
            session.body_bytes_sent() as u64,
            ctx.started.map_or(0, |t| t.elapsed().as_millis() as u64),
        );
        if rt.access.is_none() && !rt.telemetry.keeps_recent() {
            return;
        }
        let req = session.req_header();
        let logged = logged(ctx.site.as_deref(), req);
        let client = ctx.client.or_else(|| peer_ip(session));
        let header = |name: http::HeaderName| req.headers.get(name).map(|v| String::from_utf8_lossy(v.as_bytes()).into_owned());
        let mut record = serde_json::json!({
            "site": ctx.site.as_ref().map(|s| s.name.as_str()),
            "host": request_host(session),
            "client": client.map(|a| a.to_string()),
            "country": rt.country(client),
            "method": req.method.as_str(),
            "target": logged.target,
            "protocol": format!("{:?}", req.version),
            "tls": ctx.tls,
            "status": session.response_written().map_or(0, |r| r.status.as_u16()),
            "bytes": session.body_bytes_sent(),
            "duration_ms": ctx.started.map_or(0, |t| t.elapsed().as_millis() as u64),
            "upstream": ctx.upstream,
            "user_agent": header(http::header::USER_AGENT),
            "ja4": ja4(session),
            "cache": cached,
            "referer": logged.referer,
            "error": error.map(|e| e.to_string()),
        });
        crate::observe::events::stamp(&mut record);
        if let Some(log) = &rt.access {
            log.write(record.clone());
        }
        rt.telemetry.record_request(record);
    }
}
