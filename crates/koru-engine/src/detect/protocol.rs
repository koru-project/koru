//! Whole-request checks: things no well-behaved client sends, whatever the
//! application behind the proxy is.

use super::util::{find, has};
use crate::{Category, Detector, Finding, Request, Severity};

pub struct Protocol;

/// Extensions of editor leftovers, backups, dumps and key material.
const LEFTOVER_EXT: &[&str] = &[
    "bak", "backup", "bkp", "old", "orig", "original", "save", "sav", "swp", "swo", "tmp", "temp", "dist", "sql",
    "mdb", "sqlite", "sqlite3", "db", "key", "pem", "pfx", "p12", "jks", "keystore", "inc", "config", "csproj",
    "vbproj", "cs", "vb", "licx", "resx", "resources", "dbf", "mdf", "ldf", "dmp", "dump", "rdb", "kdbx", "ovpn",
];

fn finding(sev: Severity, location: &str, message: String, evidence: &[u8]) -> Finding {
    Finding {
        category: Category::Protocol,
        severity: sev,
        source: "protocol",
        location: location.to_string(),
        decoded_via: Vec::new(),
        message,
        evidence: super::util::excerpt(evidence),
    }
}

/// `%c0%af`, `%e0%80%af`: a character written in more bytes than it needs,
/// to slip `/` or `.` past a filter.
fn overlong_utf8(target: &[u8]) -> bool {
    let l = target.to_ascii_lowercase();
    ["%c0%", "%c1%", "%e0%80%", "%f0%80%80%", "%f8%", "%fc%"].iter().any(|p| has(&l, p))
        || target.windows(2).any(|w| matches!(w[0], 0xC0 | 0xC1) && w[1] & 0xC0 == 0x80)
}

impl Detector for Protocol {
    fn name(&self) -> &'static str {
        "protocol"
    }

    fn detect(&self, req: &Request<'_>, out: &mut Vec<Finding>) {
        let target = req.target;
        let lower = target.to_ascii_lowercase();
        if target.contains(&0) || has(&lower, "%00") {
            // Seen, rarely, from broken clients: suspicious, but not proof alone.
            out.push(finding(Severity::High, "target", "null byte in the request target".into(), target));
        }
        if overlong_utf8(target) {
            out.push(finding(Severity::Critical, "target", "overlong UTF-8 encoding in the request target".into(), target));
        }

        // Backup and working copies next to the real file.
        let path = lower.split(|&b| b == b'?').next().unwrap_or(&lower);
        let last = path.rsplit(|&b| b == b'/').next().unwrap_or(path);
        if path.split(|&b| b == b'/').any(|seg| seg.len() > 2 && seg.ends_with(b"~") && seg.contains(&b'.')) {
            out.push(finding(Severity::Critical, "path", "request for an editor backup file (~)".into(), path));
        } else if let Some(dot) = last.iter().rposition(|&b| b == b'.')
            && dot > 0
            && let Some(ext) = LEFTOVER_EXT.iter().find(|e| e.as_bytes() == &last[dot + 1..])
        {
            out.push(finding(Severity::Critical, "path", format!("request for a .{ext} file (backup, dump, source or key material)"), path));
        }

        // `shell.php.jpg`: a server-side extension hidden before a harmless
        // one, which some handler mappings still execute.
        let mut parts = last.split(|&b| b == b'.').skip(1).peekable();
        while let Some(ext) = parts.next() {
            if parts.peek().is_some() && [&b"php"[..], b"php5", b"php7", b"phtml", b"phar", b"jsp", b"jspx", b"asp", b"aspx", b"cgi"].contains(&ext) {
                out.push(finding(Severity::Critical, "path", "file name with a server-side extension before the last one".into(), path));
                break;
            }
        }

        // Content-Type: one media type, then parameters.
        let types: Vec<&[u8]> = req.headers.iter().filter(|(n, _)| n.eq_ignore_ascii_case("content-type")).map(|(_, v)| *v).collect();
        if types.len() > 1 && types.iter().any(|t| *t != types[0]) {
            out.push(finding(Severity::High, "header:content-type", "conflicting Content-Type headers".into(), types[1]));
        }
        if let Some(ct) = types.first() {
            let ct = ct.trim_ascii();
            // Proxies join repeated headers with a comma.
            let media = ct.split(|&b| b == b';' || b == b',').next().unwrap_or(ct).trim_ascii();
            let token = |t: &[u8]| !t.is_empty() && t.iter().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'+' | b'.' | b'_' | b'*' | b'!' | b'#' | b'$' | b'&' | b'^'));
            let well_formed = match media.iter().position(|&b| b == b'/') {
                Some(i) => token(&media[..i]) && token(&media[i + 1..]),
                None => false,
            };
            if !ct.is_empty() && !well_formed {
                let code = find(ct, b"%{").is_some() || find(ct, b"${").is_some() || ct.contains(&b'(');
                let sev = if code { Severity::Critical } else { Severity::High };
                out.push(finding(sev, "header:content-type", "Content-Type is not a media type".into(), ct));
            }
            let l = ct.to_ascii_lowercase();
            if l.windows(8).filter(|w| w == b"charset=").count() > 1 {
                out.push(finding(Severity::High, "header:content-type", "Content-Type declares more than one charset".into(), ct));
            }
            if has(&l, "charset=utf-7") || has(&l, "charset=\"utf-7") || has(&l, "charset=utf7") {
                out.push(finding(Severity::Critical, "header:content-type", "Content-Type declares the UTF-7 charset".into(), ct));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn score(target: &str, headers: &[(&str, &str)]) -> u32 {
        let req = Request { method: "GET", target: target.as_bytes(), headers: headers.iter().map(|(n, v)| (*n, v.as_bytes())).collect(), body: b"" };
        let mut out = Vec::new();
        Protocol.detect(&req, &mut out);
        out.iter().map(|f| f.severity.score()).max().unwrap_or(0)
    }

    #[test]
    fn violations() {
        assert_eq!(score("/?file=a.php%00.jpg", &[]), 4);
        assert_eq!(score("/?p=%c0%af", &[]), 5);
        assert_eq!(score("/index.php~", &[]), 5);
        assert_eq!(score("/site/backup.sql", &[]), 5);
        assert_eq!(score("/config.php.bak?x=1", &[]), 5);
        assert_eq!(score("/uploadfiles/apache.php.jpeg", &[]), 5);
        assert_eq!(score("/", &[("Content-Type", "%{(#nike='multipart/form-data').(#dm=@ognl.OgnlContext@DEFAULT_MEMBER_ACCESS)}")]), 5);
        assert_eq!(score("/", &[("Content-Type", "text/xml; blah")]), 0);
        assert_eq!(score("/", &[("Content-Type", "application")]), 4);
    }

    #[test]
    fn ordinary() {
        assert_eq!(score("/a/b.html?x=1&y=%20%C3%A9", &[("Content-Type", "application/json; charset=utf-8")]), 0);
        assert_eq!(score("/~user/index.html", &[]), 0);
        assert_eq!(score("/static/jquery.min.js", &[]), 0);
        assert_eq!(score("/index.php/news/article.html", &[]), 0);
        assert_eq!(score("/api/folders/~/projects", &[("Content-Type", "application/json, application/json")]), 0);
        assert_eq!(score("/v1.2/items", &[("Content-Type", "multipart/form-data; boundary=----x")]), 0);
        assert_eq!(score("/download/report.tar.gz", &[("content-type", "application/vnd.api+json")]), 0);
    }
}
