//! Sending a request to another upstream when the first one fails it.
//!
//! A connection that cannot be made is always retried elsewhere: nothing
//! was sent. This module is about failures after the request went out,
//! which are only retried where the site asks for it: an answer with one
//! of the statuses named, or no answer in time.

use serde::Deserialize;

/// `[site.retry]` (and a route's) as written.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawRetry {
    /// Statuses (`502`), `"5xx"`, and `"timeout"`.
    on: Vec<RawCause>,
    /// Other upstreams tried at most; all of them when absent.
    attempts: Option<u32>,
    /// Also retry requests that may not be safe to send twice (POST, PATCH).
    #[serde(default)]
    non_idempotent: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
enum RawCause {
    Status(u16),
    Word(String),
}

/// When a request that an upstream failed is sent to another.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Retry {
    /// Upstream statuses that are retried, sorted.
    statuses: Vec<u16>,
    /// Retry when the upstream does not answer in time, or drops the
    /// connection before answering.
    pub timeout: bool,
    pub attempts: Option<u32>,
    pub non_idempotent: bool,
}

impl RawRetry {
    pub fn parse(&self) -> Result<Retry, String> {
        let mut retry = Retry { attempts: self.attempts, non_idempotent: self.non_idempotent, ..Retry::default() };
        for cause in &self.on {
            match cause {
                RawCause::Status(s) if (500..=599).contains(s) => retry.statuses.push(*s),
                RawCause::Status(s) => return Err(format!("retry.on: {s} is not a server error (500 to 599)")),
                RawCause::Word(w) if w == "5xx" => retry.statuses.extend(500..=599),
                RawCause::Word(w) if w == "timeout" => retry.timeout = true,
                RawCause::Word(w) => match w.parse::<u16>() {
                    Ok(s) if (500..=599).contains(&s) => retry.statuses.push(s),
                    _ => return Err(format!("retry.on: {w:?} is not a status from 500 to 599, \"5xx\" or \"timeout\"")),
                },
            }
        }
        retry.statuses.sort_unstable();
        retry.statuses.dedup();
        if retry.statuses.is_empty() && !retry.timeout {
            return Err("retry.on must name at least one status, \"5xx\" or \"timeout\"".into());
        }
        if self.attempts == Some(0) {
            return Err("retry.attempts must be at least 1 (leave `retry` out not to retry)".into());
        }
        Ok(retry)
    }
}

impl Retry {
    pub fn on_status(&self, status: u16) -> bool {
        self.statuses.binary_search(&status).is_ok()
    }

    /// Whether a request with this method may be sent a second time.
    pub fn allows(&self, method: &http::Method) -> bool {
        self.non_idempotent || method.is_idempotent()
    }

    /// Whether another upstream may be tried, `failed` having failed
    /// already (connection failures included) in a pool of `pool`.
    pub fn has_more(&self, failed: usize, pool: usize) -> bool {
        failed < pool && self.attempts.is_none_or(|n| failed <= n as usize)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(text: &str) -> Result<Retry, String> {
        toml::from_str::<RawRetry>(text).map_err(|e| e.to_string())?.parse()
    }

    #[test]
    fn settings() {
        let r = parse("on = [502, '503', 'timeout']").unwrap();
        assert!(r.on_status(502) && r.on_status(503) && !r.on_status(500) && r.timeout);
        assert_eq!((r.attempts, r.non_idempotent), (None, false));
        let all = parse("on = ['5xx']\nattempts = 1\nnon_idempotent = true").unwrap();
        assert!(all.on_status(500) && all.on_status(599) && !all.timeout);
        assert!(parse("on = []").unwrap_err().contains("at least one"));
        assert!(parse("on = [404]").unwrap_err().contains("not a server error"));
        assert!(parse("on = ['slow']").is_err());
        assert!(parse("on = [502]\nattempts = 0").is_err());
        assert!(parse("on = [502]\ntries = 2").is_err());
    }

    #[test]
    fn what_may_be_sent_again() {
        let careful = parse("on = [503]").unwrap();
        assert!(careful.allows(&http::Method::GET) && careful.allows(&http::Method::PUT) && careful.allows(&http::Method::DELETE));
        assert!(!careful.allows(&http::Method::POST) && !careful.allows(&http::Method::PATCH));
        assert!(parse("on = [503]\nnon_idempotent = true").unwrap().allows(&http::Method::POST));
    }

    #[test]
    fn how_many_more() {
        let all = parse("on = [503]").unwrap();
        // Three upstreams: after one failure and after two there is another; after three, none.
        assert_eq!([1, 2, 3].map(|failed| all.has_more(failed, 3)), [true, true, false]);
        let once = parse("on = [503]\nattempts = 1").unwrap();
        assert_eq!([1, 2].map(|failed| once.has_more(failed, 3)), [true, false]);
        assert!(!all.has_more(1, 1), "one upstream has no other");
    }
}
