//! Line-break injection: a value that carries a line break followed by an
//! HTTP header (response splitting) or a mail protocol command.

use super::util::hit;
use crate::{Category, Hit, Kind, Severity, ValueDetector};

pub struct Crlf;

/// Response headers worth injecting.
const HEADERS: &[&str] = &[
    "set-cookie", "location", "content-type", "content-length", "content-security-policy", "refresh",
    "access-control-allow-origin", "x-xss-protection", "transfer-encoding", "content-encoding", "link",
    "x-forwarded-for", "x-forwarded-host", "host", "cache-control",
];

/// SMTP and IMAP commands, as they would start a smuggled line.
const MAIL: &[&str] = &["rcpt to:", "mail from:", "data\r", "data\n", "quit", "helo ", "ehlo ", "rset", "vrfy ", "expn ", "starttls", "auth login", "auth plain"];
const IMAP: &[&str] = &["capability", "fetch ", "login ", "select ", "list ", "logout", "examine ", "store ", "search ", "append "];

/// Line starts in `v`: after CR, LF, or the Unicode characters whose low
/// byte is CR or LF (U+560D, U+560A), which some stacks truncate.
fn line_starts(v: &[u8]) -> Vec<usize> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < v.len() && out.len() < 16 {
        let step = if v[i] == b'\r' || v[i] == b'\n' {
            1
        } else if v[i..].starts_with(&[0xe5, 0x98, 0x8d]) || v[i..].starts_with(&[0xe5, 0x98, 0x8a]) {
            3
        } else {
            i += 1;
            continue;
        };
        i += step;
        while i < v.len() && (v[i] == b'\r' || v[i] == b'\n') {
            i += 1;
        }
        out.push(i);
    }
    out
}

impl ValueDetector for Crlf {
    fn name(&self) -> &'static str {
        "crlf"
    }

    fn applies(&self, kind: Kind) -> bool {
        kind.is_parameter() || kind.is_name() || matches!(kind, Kind::Path | Kind::Header)
    }

    fn detect(&self, bytes: &[u8], kind: Kind) -> Option<Hit> {
        if bytes.len() < 5 || !bytes.iter().any(|b| matches!(b, b'\r' | b'\n' | 0xe5)) {
            return None;
        }
        let head = &bytes[..bytes.len().min(8192)];
        let lower = head.to_ascii_lowercase();
        // Text typed into a form legitimately has line breaks; a URL,
        // cookie or header value does not.
        let free_text = matches!(kind, Kind::FormValue | Kind::JsonValue | Kind::MultipartValue | Kind::XmlText);
        for start in line_starts(&lower) {
            let line = &lower[start..];
            let name_len = line.iter().take(40).take_while(|b| b.is_ascii_alphanumeric() || **b == b'-').count();
            if name_len >= 2 && line.get(name_len) == Some(&b':') {
                let name = &line[..name_len];
                let known = HEADERS.iter().any(|h| h.as_bytes() == name);
                if known && (!free_text || name == b"set-cookie") {
                    return hit(Category::HeaderInjection, Severity::Critical, format!("line break followed by a {} header", String::from_utf8_lossy(name)));
                }
                if !free_text {
                    return hit(Category::HeaderInjection, Severity::High, "line break followed by a header-like line");
                }
            }
            if !free_text && line.starts_with(b"http/1.") {
                return hit(Category::HeaderInjection, Severity::Critical, "line break followed by an HTTP status line");
            }
            if MAIL.iter().any(|c| line.starts_with(c.as_bytes())) {
                let rest_is_command = line.len() < 80 || line.iter().take(80).any(|&b| b == b'\n' || b == b'\r');
                if rest_is_command {
                    return hit(Category::HeaderInjection, Severity::Critical, "line break followed by an SMTP command");
                }
            }
            // IMAP: a tag, then a command.
            let tag = line.iter().take(12).take_while(|b| b.is_ascii_alphanumeric()).count();
            if tag >= 1 && line.get(tag) == Some(&b' ') && IMAP.iter().any(|c| line[tag + 1..].starts_with(c.as_bytes())) && line[..tag].iter().any(u8::is_ascii_digit) {
                return hit(Category::HeaderInjection, Severity::Critical, "line break followed by an IMAP command");
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn score(v: &str, kind: Kind) -> u32 {
        Crlf.detect(v.as_bytes(), kind).map_or(0, |h| h.severity.score())
    }

    #[test]
    fn injections() {
        for v in ["x\r\nSet-Cookie:crlf=injection", "\n\rSet-cookie:crlf=injection", "a\nLocation: http://evil.example/", "\u{560d}Set-cookie:crlf=injection", "x\r\n\r\nHTTP/1.1 200 OK", "\r\nV100 CAPABILITY\r\nV101 FETCH 4791", "\r\nQUIT\r\n", "\nRCPT TO: test@evil.com\n"] {
            assert_eq!(score(v, Kind::QueryValue), 5, "{v:?}");
        }
        assert_eq!(score("x\nSet-Cookie: a=b", Kind::FormValue), 5);
        assert_eq!(score("x\nX-Custom: 1", Kind::QueryValue), 4);
    }

    #[test]
    fn benign() {
        for v in ["Dear team,\nLocation: Paris\nDate: Monday", "line one\nline two", "Note: see below\nSubject: hello", "a\r\nb", "1. buy milk\n2. quit smoking is hard, as everyone who has tried it for long enough will tell you at length", "data\nmore data and so on and so forth for a long time, without any line break at all here ok"] {
            assert_eq!(score(v, Kind::FormValue), 0, "{v:?}");
        }
        assert_eq!(score("no breaks: here", Kind::QueryValue), 0);
    }
}
