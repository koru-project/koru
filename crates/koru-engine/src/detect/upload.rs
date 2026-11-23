//! Malicious file uploads: names a server would execute, and executable
//! content whatever the name says.

use std::sync::LazyLock;

use super::util::{PhraseSet, find, has, hit};
use crate::{Category, Hit, Kind, Severity, ValueDetector};

pub struct Upload;

/// Extensions a web server runs or treats as configuration.
const EXECUTABLE: &[&str] = &[
    "php", "php3", "php4", "php5", "php7", "php8", "phtml", "phar", "pht", "phps", "pgif", "inc",
    "jsp", "jspx", "jspf", "jspa", "jsw", "jsv", "jtml", "asp", "aspx", "asa", "asax", "ascx", "ashx",
    "asmx", "cer", "cdx", "cshtml", "vbhtml", "cgi", "pl", "py", "rb", "sh", "bash", "war", "jar",
    "exe", "dll", "bat", "cmd", "ps1", "vbs", "hta", "shtml", "stm", "shtm", "cfm", "cfc", "config",
    "htaccess", "htpasswd",
];

const CONFIG_NAMES: &[&str] = &[".htaccess", ".user.ini", "web.config", ".htpasswd", "php.ini"];

static CODE: LazyLock<PhraseSet> = LazyLock::new(|| {
    PhraseSet::new(&[
        "<?php", "<%@ page", "<%@page", "<jsp:", "runat=\"server\"", "runat=server", "<%eval", "<% eval",
        "<%execute", "<% execute", "addtype application/x-httpd", "addhandler ", "sethandler ",
        "php_value auto_prepend", "auto_prepend_file", "<script language=\"php\"", "<script language=php",
    ])
});

fn is_executable(ext: &[u8]) -> Option<&'static str> {
    EXECUTABLE.iter().copied().find(|e| e.as_bytes() == ext)
}

impl ValueDetector for Upload {
    fn name(&self) -> &'static str {
        "upload"
    }

    fn applies(&self, kind: Kind) -> bool {
        matches!(kind, Kind::Filename | Kind::FileContent)
    }

    fn detect(&self, bytes: &[u8], kind: Kind) -> Option<Hit> {
        let cat = Category::FileUpload;
        if kind == Kind::FileContent {
            let head = &bytes[..bytes.len().min(64 * 1024)];
            if let Some(found) = CODE.first(head) {
                return hit(cat, Severity::Critical, format!("uploaded file contains server-side code ({})", found.trim()));
            }
            // Short tags: `<?= $x ?>`, `<? system(...) ?>`, `<% ... %>`.
            if let Some(i) = find(head, b"<?=").or_else(|| find(head, b"<? ")) {
                let after = &head[i..head.len().min(i + 80)];
                if after.contains(&b'$') || after.contains(&b'(') {
                    return hit(cat, Severity::Critical, "uploaded file contains a PHP short tag with code");
                }
            }
            if let Some(i) = find(head, b"<%") {
                let after = head[i..head.len().min(i + 300)].to_ascii_lowercase();
                if ["request", "runtime", "response.write", "createobject", "execute", "eval"].iter().any(|k| has(&after, k)) {
                    return hit(cat, Severity::Critical, "uploaded file contains an ASP/JSP code block");
                }
            }
            return None;
        }

        let lower = bytes.to_ascii_lowercase();
        let base = lower.rsplit(|&b| b == b'/' || b == b'\\').next().unwrap_or(&lower);
        if base.len() != lower.len() {
            // Browsers send a bare name; a path is an attempt to pick where
            // the file lands.
            if find(&lower, b"..").is_some() {
                return hit(cat, Severity::Critical, "upload file name climbs directories");
            }
        }
        if CONFIG_NAMES.iter().any(|n| base == n.as_bytes()) {
            return hit(cat, Severity::Critical, "upload replaces a server configuration file");
        }
        // Everything a server or filesystem may drop from the end of a name.
        let cut = [find(base, b"\0"), find(base, b"%00"), find(base, b"::$"), find(base, b";")].into_iter().flatten().min();
        let truncated = cut.is_some();
        let name = &base[..cut.unwrap_or(base.len())];
        let stripped = name.iter().rposition(|b| !matches!(b, b' ' | b'.' | b'\t')).map_or(&name[..0], |e| &name[..=e]);
        let padded = stripped.len() != name.len();
        let mut parts = stripped.split(|&b| b == b'.').skip(1).map(|p| p.trim_ascii()).collect::<Vec<_>>();
        let last = parts.pop();
        if let Some(ext) = last.and_then(is_executable) {
            let how = if truncated { " hidden behind a null byte or `;`" } else if padded { " hidden behind trailing dots or spaces" } else { "" };
            return hit(cat, Severity::Critical, format!("upload of a server-executable file type (.{ext}){how}"));
        }
        if let Some(ext) = parts.iter().find_map(|p| is_executable(p)) {
            // `a.php.jpg`: servers with multi-extension handlers run it.
            return hit(cat, Severity::Critical, format!("upload file name carries an executable extension (.{ext}) before the last one"));
        }
        if truncated {
            return hit(cat, Severity::High, "upload file name contains a null byte or `;`");
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn name(v: &[u8]) -> u32 {
        Upload.detect(v, Kind::Filename).map_or(0, |h| h.severity.score())
    }
    fn content(v: &[u8]) -> u32 {
        Upload.detect(v, Kind::FileContent).map_or(0, |h| h.severity.score())
    }

    #[test]
    fn names() {
        for v in [&b"cmd.php"[..], b"Info.PHP", b"cmd.php;.jpg", b"info.php.jpg", b"111.php%00.png", b"cmd.php .jpg", b"info.php\0.jpg", b"cmd.jpg.php", b"info.php..jpg", b"a.php.", b"a.pHp5", b"shell.jsp", b"x.aspx::$DATA", b".htaccess", b"../../x.png", b"a.phtml", b"web.config"] {
            assert_eq!(name(v), 5, "{}", String::from_utf8_lossy(v));
        }
        for v in [&b"photo.jpg"[..], b"report.final.v2.pdf", b"my.photo.png", b"archive.tar.gz", b"notes.txt", b"php.png", b"data.json", b"C:\\fakepath\\photo.jpg", b"index.html"] {
            assert_eq!(name(v), 0, "{}", String::from_utf8_lossy(v));
        }
    }

    #[test]
    fn contents() {
        for v in [&b"<?php\r\nsystem($_GET[cmd]);"[..], b"GIF89a\r\n\r\n<?php\r\nphpinfo();", b"\x89PNG\r\n\r\n<?PHP eval($_POST[1]);", b"<?=`$_GET[0]`?>", b"<%eval request(\"sb\")%>", b"<%@ page import=\"java.io.*\" %>", b"AddType application/x-httpd-php .jpg", b"<% Runtime.getRuntime().exec(request.getParameter(\"c\")); %>"] {
            assert_eq!(content(v), 5, "{}", String::from_utf8_lossy(v));
        }
        for v in [&b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR"[..], b"<?xml version=\"1.0\"?><a/>", b"plain text file", b"<html><body>50% <% off</body></html>", b"%PDF-1.4"] {
            assert_eq!(content(v), 0, "{}", String::from_utf8_lossy(v));
        }
    }
}
