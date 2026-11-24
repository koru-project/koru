//! Attack tools that announce themselves in a request header.

use std::sync::LazyLock;

use super::util::{PhraseSet, hit};
use crate::{Category, Hit, Kind, Severity, ValueDetector};

pub struct Scanner;

static TOOLS: LazyLock<PhraseSet> = LazyLock::new(|| {
    PhraseSet::new(&[
        "sqlmap", "nikto", "nuclei", "acunetix", "openvas", "nessus", ".nasl", "wpscan", "havij", "fuzz faster u fool",
        "dirbuster", "gobuster", "feroxbuster", "masscan", "zgrab", "nmap scripting engine", "w3af", "arachni", "netsparker",
        "burpcollaborator", "burp suite", "oastify.com", "interact.sh", "appscan", "webinspect", "whatweb", "jaeles", "xray/",
        "commix", "hydra", "metasploit", "zmeu", "morfeus", "dalfox", "wfuzz", "qualys", "detectify", "skipfish", "pangolin",
    ])
});

/// Whether `start..end` lies within a run of base64-like characters that
/// looks encoded: 20 or more of them, with upper case, lower case and digits.
fn in_blob(bytes: &[u8], start: usize, end: usize) -> bool {
    let encoded = |b: &u8| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'_' | b'-');
    let from = bytes[..start].iter().rposition(|b| !encoded(b)).map_or(0, |i| i + 1);
    let to = bytes[end..].iter().position(|b| !encoded(b)).map_or(bytes.len(), |i| end + i);
    let run = &bytes[from..to];
    run.len() >= 20 && run.iter().any(u8::is_ascii_uppercase) && run.iter().any(u8::is_ascii_lowercase) && run.iter().any(u8::is_ascii_digit)
}

impl ValueDetector for Scanner {
    fn name(&self) -> &'static str {
        "scanner"
    }

    fn applies(&self, kind: Kind) -> bool {
        kind == Kind::Header
    }

    fn detect(&self, bytes: &[u8], _kind: Kind) -> Option<Hit> {
        if bytes.len() > 1024 {
            return None;
        }
        // Not inside an encoded blob: base64 in headers (tus
        // Upload-Metadata, tokens, signatures) contains short names such as
        // `zmeu` or `hydra` by chance. Tools themselves glue suffixes on
        // (`OpenVASVT`, `sqlmap/1.7`), so a plain word boundary is too strict.
        let (_, tool) = TOOLS.all(bytes).find(|(at, tool)| !in_blob(bytes, *at, at + tool.len()))?;
        hit(Category::Scanner, Severity::Critical, format!("request header names an attack tool ({tool})"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tools() {
        for v in ["sqlmap/1.7.4#stable (https://sqlmap.org)", "Nuclei - Open-source project (github.com/projectdiscovery/nuclei)", "Fuzz Faster U Fool v2.0.0", "Mozilla/5.0 [en] (X11, U; OpenVAS-VT 22.4.1)", "mercuryboard_user_agent_sql_injection.nasl'"] {
            assert!(Scanner.detect(v.as_bytes(), Kind::Header).is_some(), "{v}");
        }
        for v in ["ZmEu", "Mozilla/5.0 (compatible; Nmap Scripting Engine; https://nmap.org/book/nse.html)", "x.oastify.com", "Hydra", "Microsoft WinRM Client OpenVASVT"] {
            assert!(Scanner.detect(v.as_bytes(), Kind::Header).is_some(), "{v}");
        }
        // By chance inside base64 (a tus Upload-Metadata header from Kutup's Pass).
        for v in ["fileKeyEnvelope UzFWVVVFUkZNUUFBQVFNQUnNWZMeUZjbBQUFBQUFBQUJ3MTRp", "sig=Ab3/hydra+Kq9zXw0pLm2Rt7=="] {
            assert!(Scanner.detect(v.as_bytes(), Kind::Header).is_none(), "{v}");
        }
        for v in ["Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/114.0.0.0 Safari/537.36", "curl/8.5.0", "python-requests/2.31", "Go-http-client/1.1", "okhttp/4.9"] {
            assert!(Scanner.detect(v.as_bytes(), Kind::Header).is_none(), "{v}");
        }
    }
}
