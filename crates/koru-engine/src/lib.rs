//! Koru detection engine: request extraction, decoding, detectors and scoring.
//!
//! Pure library: no I/O and no async, so it can be fuzzed and benchmarked.
//! See `docs/design.md`.

pub mod decode;
pub mod detect;
pub mod extract;
pub mod raw;

use std::fmt;

pub use extract::Kind;

/// A borrowed view of one HTTP request, as the engine sees it.
#[derive(Debug, Clone)]
pub struct Request<'a> {
    pub method: &'a str,
    /// The request target exactly as received (path and query, undecoded).
    pub target: &'a [u8],
    /// Header names are matched case-insensitively; values are raw bytes.
    pub headers: Vec<(&'a str, &'a [u8])>,
    /// The request body, or the inspected prefix of it.
    pub body: &'a [u8],
}

impl Request<'_> {
    /// First value of a header, matched case-insensitively.
    pub fn header(&self, name: &str) -> Option<&[u8]> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| *v)
    }
}

/// Attack class of a finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Category {
    Sqli,
    Xss,
    CommandInjection,
    PathTraversal,
    Ssrf,
    Ssti,
    CodeInjection,
    Deserialization,
    Xxe,
    FileUpload,
    Protocol,
    LdapInjection,
    NoSqlInjection,
    HeaderInjection,
    Scanner,
    Rule,
}

impl Category {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Sqli => "sqli",
            Self::Xss => "xss",
            Self::CommandInjection => "command_injection",
            Self::PathTraversal => "path_traversal",
            Self::Ssrf => "ssrf",
            Self::Ssti => "ssti",
            Self::CodeInjection => "code_injection",
            Self::Deserialization => "deserialization",
            Self::Xxe => "xxe",
            Self::FileUpload => "file_upload",
            Self::Protocol => "protocol",
            Self::LdapInjection => "ldap_injection",
            Self::NoSqlInjection => "nosql_injection",
            Self::HeaderInjection => "header_injection",
            Self::Scanner => "scanner",
            Self::Rule => "rule",
        }
    }
}

impl fmt::Display for Category {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// How much a finding adds to the request's anomaly score.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn score(self) -> u32 {
        match self {
            Self::Low => 2,
            Self::Medium => 3,
            Self::High => 4,
            Self::Critical => 5,
        }
    }
}

/// One thing a detector noticed, with enough context to explain it.
#[derive(Debug, Clone)]
pub struct Finding {
    pub category: Category,
    pub severity: Severity,
    /// Name of the detector or rule id that produced this.
    pub source: &'static str,
    /// Where in the request the value came from, e.g. `query:id`.
    pub location: String,
    /// Decoders applied to reach the matching variant, outermost first.
    pub decoded_via: Vec<&'static str>,
    pub message: String,
    /// The decoded value that matched, cut to a readable length.
    pub evidence: String,
}

/// The engine's result for one request.
#[derive(Debug, Clone, Default)]
pub struct Verdict {
    pub findings: Vec<Finding>,
}

impl Verdict {
    /// Sum of finding scores across all detectors. The same observation
    /// repeated on many values (twenty JSON fields that each look slightly
    /// odd) counts once, so weak signals cannot add up to a block by volume.
    pub fn score(&self) -> u32 {
        let mut seen: Vec<(&str, &str)> = Vec::new();
        let mut total = 0;
        for f in &self.findings {
            let key = (f.source, f.message.as_str());
            if !seen.contains(&key) {
                seen.push(key);
                total += f.severity.score();
            }
        }
        total
    }

    /// Whether the score reaches the blocking threshold.
    pub fn is_attack(&self, threshold: u32) -> bool {
        self.score() >= threshold
    }
}

/// Detection logic that looks at the request as a whole (protocol checks).
pub trait Detector: Send + Sync {
    fn name(&self) -> &'static str;
    fn detect(&self, req: &Request<'_>, out: &mut Vec<Finding>);
}

/// What a value detector reports for one decoded form of one value.
#[derive(Debug, Clone)]
pub struct Hit {
    pub category: Category,
    pub severity: Severity,
    pub message: String,
}

/// Detection logic that looks at one decoded value at a time.
pub trait ValueDetector: Send + Sync {
    fn name(&self) -> &'static str;
    /// Whether values at this kind of location are worth looking at.
    fn applies(&self, kind: Kind) -> bool;
    fn detect(&self, bytes: &[u8], kind: Kind) -> Option<Hit>;
}

/// The compiled, immutable detection engine. Cheap to share across threads.
#[derive(Default)]
pub struct Engine {
    request_detectors: Vec<Box<dyn Detector>>,
    value_detectors: Vec<Box<dyn ValueDetector>>,
    limits: extract::Limits,
}

impl Engine {
    /// The engine with the standard detector set.
    pub fn new() -> Self {
        Self { request_detectors: detect::standard_request(), value_detectors: detect::standard(), ..Self::default() }
    }

    /// An engine with exactly these detectors, for tests and experiments.
    pub fn with_detectors(request: Vec<Box<dyn Detector>>, value: Vec<Box<dyn ValueDetector>>) -> Self {
        Self { request_detectors: request, value_detectors: value, limits: extract::Limits::default() }
    }

    pub fn detector_names(&self) -> Vec<&'static str> {
        let r = self.request_detectors.iter().map(|d| d.name());
        r.chain(self.value_detectors.iter().map(|d| d.name())).collect()
    }

    /// The located, decoded values the detectors would see for this request.
    pub fn extract(&self, req: &Request<'_>) -> extract::Extracted {
        extract::extract(req, &self.limits)
    }

    /// Time spent in extraction and in each value detector for one request.
    pub fn profile(&self, req: &Request<'_>) -> Vec<(&'static str, std::time::Duration)> {
        let t = std::time::Instant::now();
        let extracted = self.extract(req);
        let mut out = vec![("extract+decode", t.elapsed())];
        for d in &self.value_detectors {
            let t = std::time::Instant::now();
            for value in extracted.values.iter().filter(|v| d.applies(v.kind)) {
                for v in &value.variants {
                    std::hint::black_box(d.detect(&v.bytes, value.kind));
                }
            }
            out.push((d.name(), t.elapsed()));
        }
        out
    }

    pub fn inspect(&self, req: &Request<'_>) -> Verdict {
        let mut findings = Vec::new();
        for d in &self.request_detectors {
            d.detect(req, &mut findings);
        }
        let extracted = self.extract(req);
        for value in &extracted.values {
            for d in &self.value_detectors {
                if !d.applies(value.kind) {
                    continue;
                }
                // One finding per detector per value: the most severe
                // reading, and among equals the least-decoded one.
                let mut hit: Option<(Hit, &decode::Variant)> = None;
                for v in &value.variants {
                    if let Some(h) = d.detect(&v.bytes, value.kind)
                        && hit.as_ref().is_none_or(|(best, _)| h.severity > best.severity)
                    {
                        let done = h.severity == Severity::Critical;
                        hit = Some((h, v));
                        if done {
                            break;
                        }
                    }
                }
                if let Some((hit, variant)) = hit {
                    findings.push(Finding {
                        category: hit.category,
                        severity: hit.severity,
                        source: d.name(),
                        location: value.location(),
                        decoded_via: variant.chain.clone(),
                        message: hit.message,
                        evidence: String::from_utf8_lossy(&variant.bytes[..variant.bytes.len().min(800)]).into_owned(),
                    });
                }
            }
        }
        // On a site that is itself a `.localhost` name (a development or
        // test stack), URLs to its sibling `.localhost` names are its own
        // apps, not a way in: `?parent=https://office.localhost/…`.
        let own = |h: &str| h == "localhost" || h.ends_with(".localhost");
        let host = req.header("host").map(|h| String::from_utf8_lossy(h).to_ascii_lowercase());
        if host.as_deref().map(|h| h.rsplit_once(':').map_or(h, |(name, _)| name)).is_some_and(own) {
            findings.retain(|f| !(f.source == "ssrf" && f.message.strip_prefix("URL points at the server itself (").and_then(|m| m.strip_suffix(')')).is_some_and(own)));
        }
        // A value that holds a JSON document is inspected both whole and
        // string by string; one payload must not be scored twice.
        let nested: Vec<(usize, String)> = findings
            .iter()
            .enumerate()
            .filter(|(_, f)| f.location.starts_with("json:"))
            .map(|(i, f)| (i, f.location.clone()))
            .collect();
        let mut keep = vec![true; findings.len()];
        for (i, f) in findings.iter().enumerate() {
            let prefix = format!("json:{}", f.location);
            keep[i] = !nested.iter().any(|(j, loc)| *j != i && findings[*j].source == f.source && loc.starts_with(&prefix));
        }
        let mut keep = keep.into_iter();
        findings.retain(|_| keep.next().unwrap_or(true));
        Verdict { findings }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Always;
    impl Detector for Always {
        fn name(&self) -> &'static str {
            "always"
        }
        fn detect(&self, _req: &Request<'_>, out: &mut Vec<Finding>) {
            out.push(Finding {
                category: Category::Rule,
                severity: Severity::Critical,
                source: "always",
                location: "path".into(),
                decoded_via: vec![],
                message: format!("test {}", out.len()),
                evidence: String::new(),
            });
        }
    }

    struct Quote;
    impl ValueDetector for Quote {
        fn name(&self) -> &'static str {
            "quote"
        }
        fn applies(&self, kind: Kind) -> bool {
            kind.is_parameter()
        }
        fn detect(&self, bytes: &[u8], _kind: Kind) -> Option<Hit> {
            bytes.contains(&b'\'').then(|| Hit { category: Category::Sqli, severity: Severity::High, message: "quote".into() })
        }
    }

    #[test]
    fn value_detectors_see_decoded_variants_and_report_the_chain() {
        let e = Engine::with_detectors(vec![], vec![Box::new(Quote)]);
        // The path is not a parameter, so the detector does not apply there.
        let r = Request { method: "GET", target: b"/its?a=1&b=%2527", headers: vec![], body: b"" };
        let v = e.inspect(&r);
        assert_eq!(v.findings.len(), 1);
        assert_eq!(v.findings[0].location, "query:b");
        assert_eq!(v.findings[0].decoded_via, ["url", "url"]);
        assert_eq!(v.score(), 4);
    }

    fn req() -> Request<'static> {
        Request { method: "GET", target: b"/", headers: vec![("Host", b"a")], body: b"" }
    }

    #[test]
    fn localhost_sites_may_name_their_siblings() {
        let e = Engine::new();
        let on = |host: &'static [u8], target: &'static [u8]| e.inspect(&Request { method: "GET", target, headers: vec![("Host", host)], body: b"" }).score();
        // A test stack on *.localhost: its own apps are not a way in.
        assert_eq!(on(b"drive.localhost:8443", b"/open?parent=https://office.localhost:8443/doc"), 0);
        assert_eq!(on(b"localhost", b"/open?parent=http://localhost:3000/callback"), 0);
        // On any other site, and for loopback by address, as before.
        assert_eq!(on(b"drive.example.com", b"/open?parent=https://office.localhost:8443/doc"), 4);
        assert_eq!(on(b"drive.localhost:8443", b"/open?parent=http://127.0.0.1:8080/admin"), 4);
        assert!(on(b"drive.localhost", b"/open?u=http://169.254.169.254/latest/meta-data/") >= 5);
    }

    #[test]
    fn empty_engine_passes() {
        let v = Engine::with_detectors(vec![], vec![]).inspect(&req());
        assert_eq!(v.score(), 0);
        assert!(!v.is_attack(5));
    }

    #[test]
    fn scores_add_across_detectors() {
        let e = Engine::with_detectors(vec![Box::new(Always), Box::new(Always)], vec![]);
        let v = e.inspect(&req());
        assert_eq!(v.score(), 10);
        assert!(v.is_attack(5));
    }

    #[test]
    fn header_lookup_ignores_case() {
        assert_eq!(req().header("host"), Some(&b"a"[..]));
    }
}
