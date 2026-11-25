//! Keeping whole requests: with `capture = "detected"`, an event about a
//! request the engine found something in carries the request itself (its
//! request line, every header and the body as inspected), so it can be
//! read, replayed and judged later.
//!
//! Credentials are masked by default (`Authorization`,
//! `Proxy-Authorization` and the values of cookies), except where a finding
//! is: what was found must stay readable. The body is kept up to `body`
//! bytes; only what koru held for inspection exists to keep. Where a site
//! keeps parts of its addresses out of its logs, the captured request
//! line and `Referer` leave them out too.

use base64::Engine as _;
use serde::Deserialize;

pub const MASKED: &str = "[masked]";
const DEFAULT_BODY: usize = 64 << 10;

/// `capture` on a site: the mode alone, or a table.
#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub enum RawCapture {
    Mode(When),
    Table(RawTable),
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawTable {
    #[serde(default = "detected")]
    when: When,
    /// How much of the body is kept.
    body: Option<crate::web::route::RawSize>,
    /// Headers whose values are masked; `cookie` masks each cookie's value.
    mask: Option<Vec<String>>,
}

fn detected() -> When {
    When::Detected
}

/// Which events carry the request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum When {
    #[default]
    Off,
    /// Those about requests the engine found something in.
    Detected,
}

/// `capture`, checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Capture {
    pub body: usize,
    /// Lower-case header names.
    pub mask: Vec<String>,
}

impl RawCapture {
    pub fn settings(&self) -> Result<Option<Capture>, String> {
        let defaults = || vec!["authorization".to_string(), "proxy-authorization".to_string(), "cookie".to_string()];
        let (when, body, mask) = match self {
            Self::Mode(w) => (*w, None, None),
            Self::Table(t) => (t.when, t.body.as_ref(), t.mask.clone()),
        };
        if when == When::Off {
            return Ok(None);
        }
        let body = body.map(crate::web::route::RawSize::bytes).transpose().map_err(|e| format!("capture.body: {e}"))?.map_or(DEFAULT_BODY, |n| n as usize);
        let mut mask: Vec<String> = mask.unwrap_or_else(defaults).iter().map(|h| h.trim().to_ascii_lowercase()).collect();
        if let Some(bad) = mask.iter().find(|h| http::HeaderName::from_bytes(h.as_bytes()).is_err()) {
            return Err(format!("capture.mask: {bad:?} is not a header name"));
        }
        mask.sort();
        mask.dedup();
        Ok(Some(Capture { body, mask }))
    }
}

/// The request as it may be kept.
pub struct Request<'a> {
    pub method: &'a str,
    /// The target as it may be logged.
    pub target: &'a str,
    pub version: http::Version,
    pub headers: &'a http::HeaderMap,
    /// The referer as it may be logged, when the site hides parts of addresses.
    pub referer: Option<&'a str>,
    pub body: &'a [u8],
    /// The body's whole length, where known.
    pub body_length: Option<u64>,
    /// Where findings were (`header:x`, `cookie:y`): those stay unmasked.
    pub found_in: &'a [&'a str],
}

impl Capture {
    pub fn take(&self, req: &Request<'_>) -> serde_json::Value {
        let found = |kind: &str, name: &str| req.found_in.iter().any(|l| l.split_once(':').is_some_and(|(k, n)| k == kind && n.eq_ignore_ascii_case(name)));
        let headers: Vec<serde_json::Value> = req
            .headers
            .iter()
            .map(|(name, value)| {
                let n = name.as_str();
                let raw = String::from_utf8_lossy(value.as_bytes());
                let shown = if n == "referer" && let Some(r) = req.referer {
                    r.to_string()
                } else if !self.mask.iter().any(|m| m == n) || found("header", n) {
                    raw.into_owned()
                } else if n == "cookie" {
                    mask_cookies(&raw, |c| found("cookie", c))
                } else {
                    MASKED.to_string()
                };
                serde_json::json!([n, shown])
            })
            .collect();
        let kept = &req.body[..req.body.len().min(self.body)];
        let (body, encoding) = match std::str::from_utf8(kept) {
            Ok(s) => (s.to_string(), "text"),
            // A cut through a character is still text.
            Err(e) if e.error_len().is_none() && kept.len() < req.body.len() => (String::from_utf8_lossy(&kept[..e.valid_up_to()]).into_owned(), "text"),
            Err(_) => (base64::engine::general_purpose::STANDARD.encode(kept), "base64"),
        };
        let length = req.body_length.unwrap_or(req.body.len() as u64).max(req.body.len() as u64);
        let mut out = serde_json::json!({
            "method": req.method,
            "target": req.target,
            "version": version(req.version),
            "headers": headers,
            "body_length": length,
        });
        if !kept.is_empty() {
            out["body"] = body.into();
            out["body_encoding"] = encoding.into();
            out["body_truncated"] = ((kept.len() as u64) < length).into();
        } else if length > 0 {
            out["body_truncated"] = true.into();
        }
        out
    }
}

fn mask_cookies(header: &str, keep: impl Fn(&str) -> bool) -> String {
    header
        .split(';')
        .map(|c| {
            let c = c.trim();
            match c.split_once('=') {
                Some((name, _)) if !keep(name.trim()) => format!("{}={MASKED}", name.trim()),
                _ => c.to_string(),
            }
        })
        .collect::<Vec<_>>()
        .join("; ")
}

fn version(v: http::Version) -> &'static str {
    match v {
        http::Version::HTTP_09 => "HTTP/0.9",
        http::Version::HTTP_10 => "HTTP/1.0",
        http::Version::HTTP_2 => "HTTP/2",
        http::Version::HTTP_3 => "HTTP/3",
        _ => "HTTP/1.1",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn capture(toml_text: &str) -> Option<Capture> {
        #[derive(Deserialize)]
        struct T {
            capture: RawCapture,
        }
        toml::from_str::<T>(toml_text).unwrap().capture.settings().unwrap()
    }

    fn headers(pairs: &[(&str, &str)]) -> http::HeaderMap {
        pairs.iter().map(|(n, v)| (http::HeaderName::from_bytes(n.as_bytes()).unwrap(), http::HeaderValue::from_str(v).unwrap())).collect()
    }

    fn take(c: &Capture, h: &http::HeaderMap, body: &[u8], length: Option<u64>, found_in: &[&str]) -> serde_json::Value {
        c.take(&Request { method: "POST", target: "/login?next=/", version: http::Version::HTTP_11, headers: h, referer: None, body, body_length: length, found_in })
    }

    #[test]
    fn settings() {
        assert_eq!(capture(r#"capture = "off""#), None);
        let c = capture(r#"capture = "detected""#).unwrap();
        assert_eq!((c.body, c.mask.len()), (64 << 10, 3));
        let c = capture("[capture]\nbody = \"1KB\"\nmask = [\"X-Api-Key\"]").unwrap();
        assert_eq!((c.body, c.mask), (1024, vec!["x-api-key".to_string()]));
        assert_eq!(capture("[capture]\nmask = []").unwrap().mask, Vec::<String>::new());
        let bad: Result<RawCapture, _> = toml::from_str::<toml::Value>(r#"capture = "everything""#).unwrap()["capture"].clone().try_into();
        assert!(bad.is_err());
    }

    #[test]
    fn masks_credentials_but_not_findings() {
        let c = capture(r#"capture = "detected""#).unwrap();
        let h = headers(&[("authorization", "Bearer secret"), ("cookie", "sid=abc; q=' or 1=1--"), ("user-agent", "curl/8")]);
        let v = take(&c, &h, b"", None, &["cookie:q"]);
        assert_eq!(v["headers"], serde_json::json!([["authorization", MASKED], ["cookie", "sid=[masked]; q=' or 1=1--"], ["user-agent", "curl/8"]]));
        let v = take(&c, &h, b"", None, &["header:authorization"]);
        assert_eq!(v["headers"][0], serde_json::json!(["authorization", "Bearer secret"]));
        let open = capture("[capture]\nmask = []").unwrap();
        assert_eq!(take(&open, &h, b"", None, &[])["headers"][1][1], "sid=abc; q=' or 1=1--");
    }

    #[test]
    fn bodies() {
        let c = capture("[capture]\nbody = 8").unwrap();
        let h = headers(&[]);
        let v = take(&c, &h, b"user=a&pass=b", None, &[]);
        assert_eq!((v["body"].as_str(), v["body_encoding"].as_str(), v["body_truncated"].as_bool(), v["body_length"].as_u64()), (Some("user=a&p"), Some("text"), Some(true), Some(13)));
        let v = take(&c, &h, b"abc", Some(3), &[]);
        assert_eq!((v["body"].as_str(), v["body_truncated"].as_bool()), (Some("abc"), Some(false)));
        let v = take(&c, &h, &[0xff, 0x00, 0x01], None, &[]);
        assert_eq!((v["body"].as_str(), v["body_encoding"].as_str()), (Some("/wAB"), Some("base64")));
        // Cut inside "é": what comes before it is text.
        let v = take(&c, &h, "abcdefgé".as_bytes(), None, &[]);
        assert_eq!((v["body"].as_str(), v["body_encoding"].as_str()), (Some("abcdefg"), Some("text")));
        // Not held for inspection: only its length is known.
        let v = take(&c, &h, b"", Some(5_000_000), &[]);
        assert_eq!((v.get("body"), v["body_truncated"].as_bool(), v["body_length"].as_u64()), (None, Some(true), Some(5_000_000)));
        assert_eq!(take(&c, &h, b"", None, &[]).get("body_truncated"), None);
    }
}
