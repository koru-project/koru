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
        let tool = TOOLS.first(bytes)?;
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
        for v in ["Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/114.0.0.0 Safari/537.36", "curl/8.5.0", "python-requests/2.31", "Go-http-client/1.1", "okhttp/4.9"] {
            assert!(Scanner.detect(v.as_bytes(), Kind::Header).is_none(), "{v}");
        }
    }
}
