//! Asking the engine about a request, and what follows from its verdict.

use super::*;

/// Run the engine on the request with `body`, apply the site's exclusions
/// and mode, and log the event.
/// The inspection mode for a request: its route's, or the site's.
pub(super) fn mode_of(site: &Site, session: &Session) -> Mode {
    if site.routes.is_empty() {
        return site.mode;
    }
    site.mode(route(site, session))
}

pub(super) fn judge(rt: &Runtime, site: &Site, session: &Session, client: Option<IpAddr>, body: &[u8]) -> Decision {
    let header = session.req_header();
    let mode = mode_of(site, session);
    let request = Request {
        method: header.method.as_str(),
        target: header.raw_path(),
        headers: header.headers.iter().map(|(n, v)| (n.as_str(), v.as_bytes())).collect(),
        body,
    };
    let mut verdict = match catch_unwind(AssertUnwindSafe(|| rt.engine.inspect(&request))) {
        Ok(v) => v,
        Err(_) => {
            let event_id = new_event_id();
            log::error!(target: "koru::event", "engine panicked; event_id={event_id} site={} on_error={:?}", site.name, site.on_error);
            if site.on_error == OnError::Block && mode == Mode::Block {
                return Decision::Block { status: 500, event_id, error: "request could not be inspected" };
            }
            return Decision::Forward;
        }
    };
    if verdict.findings.is_empty() {
        return Decision::Forward;
    }
    // Findings the site has chosen to ignore here.
    if !site.exclusions.is_empty() {
        let raw = header.raw_path();
        let path = raw.split(|&b| b == b'?').next().unwrap_or(raw);
        let active: Vec<_> = site.exclusions.iter().filter(|e| e.applies_to_path(path)).collect();
        if !active.is_empty() {
            verdict.findings.retain(|f| !active.iter().any(|e| e.covers(f.source, &f.location)));
            if verdict.findings.is_empty() {
                return Decision::Forward;
            }
        }
    }
    // Whoever sends what the engine finds something in is challenged from
    // now on, where the site challenges the suspicious.
    if (site.has_challenge || site.maze.is_some())
        && let Some(ip) = client
    {
        crate::access::challenge::state().suspect(&site.name, ip, site.challenge.suspect_for);
    }
    let attack = verdict.is_attack(site.threshold);
    let block = attack && mode == Mode::Block;
    let action = match (attack, block) {
        (_, true) => "block",
        (true, false) => "detect",
        (false, _) => "pass",
    };
    let event_id = new_event_id();
    let reason = if attack { "attack detected" } else { "below threshold" };
    log_event(rt, site, session, client, Outcome { event_id: &event_id, action, reason, verdict: Some(&verdict), body: Some(body) });
    if block {
        strike(rt, site, session, client, Offence::Block);
        Decision::Block { status: site.block_status, event_id, error: "blocked by koru" }
    } else {
        Decision::Forward
    }
}

/// Count a refusal towards a ban, where the site bans; the refusal that
/// brings the ban is the one event written about it.
pub(super) fn strike(rt: &Runtime, site: &Site, session: &Session, client: Option<IpAddr>, offence: Offence) {
    strikes(rt, site, session, client, offence, 1);
}

/// A refusal that weighs as `weight` of them.
pub(super) fn strikes(rt: &Runtime, site: &Site, session: &Session, client: Option<IpAddr>, offence: Offence, weight: u32) {
    let (Some(ban), Some(ip)) = (&site.ban, client) else { return };
    if !ban.count.contains(&offence) || site.ip_trust.contains(ip) {
        return;
    }
    if crate::access::ban::state().strikes(&site.name, ip, ban, weight) {
        let reason = format!("banned for {}s: refused {} times within {}s", ban.lasts.as_secs(), ban.after, ban.within.as_secs());
        log_event(rt, site, session, client, Outcome { event_id: &new_event_id(), action: "ban", reason: &reason, verdict: None, body: None });
    }
}
