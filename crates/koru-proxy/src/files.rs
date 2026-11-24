//! Serving files from a directory, and the pages koru answers with itself.

use std::collections::{BTreeMap, HashMap};
use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use bytes::Bytes;

/// A directory served as a site or as part of one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Files {
    /// The directory, with symbolic links resolved.
    root: PathBuf,
    /// File names tried, in order, when a directory is asked for.
    index: Vec<String>,
    /// Served when nothing else matches (`/index.html` for a single-page app).
    fallback: Option<Vec<u8>>,
    /// List a directory that has no index file (`browse = true`).
    browse: bool,
    /// Texts replaced in its HTML pages.
    pub substitute: crate::route::Substitute,
    /// Serve `file.br`, `file.zst`, `file.gz` to clients that accept them.
    pub precompressed: bool,
}

/// Compressed copies a file may have beside it: the `Accept-Encoding` name
/// and the extension, best first.
const ENCODINGS: [(&str, &str); 3] = [("br", "br"), ("zstd", "zst"), ("gzip", "gz")];

/// Whether an `Accept-Encoding` header takes `coding` (named, and not with
/// `q=0`).
fn accepts(header: &str, coding: &str) -> bool {
    header.split(',').any(|item| {
        let mut parts = item.split(';').map(str::trim);
        parts.next().is_some_and(|name| name.eq_ignore_ascii_case(coding))
            && !parts.any(|p| p.strip_prefix("q=").or_else(|| p.strip_prefix("Q=")).is_some_and(|q| q.parse::<f32>().is_ok_and(|q| q == 0.0)))
    })
}

/// One line of a directory listing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listed {
    pub name: String,
    pub dir: bool,
    pub len: u64,
    pub modified: SystemTime,
}

/// A file to send.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub path: PathBuf,
    pub len: u64,
    pub modified: SystemTime,
}

/// What a request path leads to.
#[derive(Debug, PartialEq, Eq)]
pub enum Found {
    File(Entry),
    /// A directory asked for without its final slash.
    AddSlash,
    /// A directory without an index file, where listings are on.
    Listing(Vec<Listed>),
    Nothing,
}

fn plain_name(name: &str) -> bool {
    !name.is_empty() && !name.starts_with('.') && !name.contains(['/', '\\', '\0'])
}

impl Files {
    pub fn parse(root: &str, index: Option<&[String]>, fallback: Option<&str>) -> Result<Self, String> {
        Self::parse_with(root, index, fallback, false)
    }

    /// The same, with directory listings (`browse`) on or off.
    pub fn parse_with(root: &str, index: Option<&[String]>, fallback: Option<&str>, browse: bool) -> Result<Self, String> {
        let dir = std::fs::canonicalize(root).map_err(|e| format!("root {root:?}: {e}"))?;
        if !dir.is_dir() {
            return Err(format!("root {root:?} is not a directory"));
        }
        let index = index.map_or_else(|| vec!["index.html".to_string()], <[String]>::to_vec);
        if let Some(bad) = index.iter().find(|n| !plain_name(n)) {
            return Err(format!("index {bad:?} must be a file name such as index.html"));
        }
        if let Some(f) = fallback
            && (!f.starts_with('/') || f.ends_with('/') || f.split('/').skip(1).any(|s| !plain_name(s)))
        {
            return Err(format!("fallback {f:?} must be a file under the root, such as /index.html"));
        }
        Ok(Self { root: dir, index, fallback: fallback.map(|f| f.as_bytes().to_vec()), browse, substitute: Default::default(), precompressed: false })
    }

    pub fn with(mut self, substitute: crate::route::Substitute, precompressed: bool) -> Self {
        self.substitute = substitute;
        self.precompressed = precompressed;
        self
    }

    /// The compressed copy of a file to send to a client with this
    /// `Accept-Encoding`, and its `Content-Encoding`: `app.js.br` beside
    /// `app.js`, a file inside the root like any other.
    pub async fn encoded(&self, entry: &Entry, accept_encoding: &str) -> Option<(Entry, &'static str)> {
        for (coding, extension) in ENCODINGS {
            if !accepts(accept_encoding, coding) {
                continue;
            }
            let mut name = entry.path.clone().into_os_string();
            name.push(".");
            name.push(extension);
            let Ok(real) = tokio::fs::canonicalize(PathBuf::from(name)).await else { continue };
            if let Ok(meta) = tokio::fs::metadata(&real).await
                && meta.is_file()
                && real.starts_with(&self.root)
            {
                return Some((Entry { path: real, len: meta.len(), modified: meta.modified().unwrap_or(UNIX_EPOCH) }, coding));
            }
        }
        None
    }

    /// The file or directory a decoded, dot-free path names, if it is one
    /// we serve: inside the root (also after following links) and not hidden.
    async fn resolve(&self, path: &[u8]) -> Option<(PathBuf, std::fs::Metadata)> {
        let mut full = self.root.clone();
        for segment in path.split(|&b| b == b'/').filter(|s| !s.is_empty()) {
            // Dotfiles (.env, .git, .htpasswd) are never served.
            if (segment[0] == b'.' && segment != b".well-known") || segment.contains(&0) {
                return None;
            }
            full.push(OsStr::from_bytes(segment));
        }
        let real = tokio::fs::canonicalize(&full).await.ok()?;
        if !real.starts_with(&self.root) {
            return None;
        }
        let meta = tokio::fs::metadata(&real).await.ok()?;
        Some((real, meta))
    }

    fn entry(path: PathBuf, meta: &std::fs::Metadata) -> Found {
        Found::File(Entry { path, len: meta.len(), modified: meta.modified().unwrap_or(UNIX_EPOCH) })
    }

    /// Find what to send for a path already decoded and cleared of `..`
    /// (see [`crate::route::canonical_path`]).
    pub async fn find(&self, path: &[u8]) -> Found {
        match self.resolve(path).await {
            Some((file, meta)) if meta.is_file() => return Self::entry(file, &meta),
            Some((dir, meta)) if meta.is_dir() => {
                if !path.ends_with(b"/") {
                    return Found::AddSlash;
                }
                for name in &self.index {
                    let candidate = dir.join(name);
                    if let Ok(meta) = tokio::fs::metadata(&candidate).await
                        && meta.is_file()
                        && tokio::fs::canonicalize(&candidate).await.is_ok_and(|real| real.starts_with(&self.root))
                    {
                        return Self::entry(candidate, &meta);
                    }
                }
                if self.browse {
                    return Found::Listing(self.list(&dir).await);
                }
            }
            _ => {}
        }
        if let Some(fallback) = &self.fallback
            && let Some((file, meta)) = self.resolve(fallback).await
            && meta.is_file()
        {
            return Self::entry(file, &meta);
        }
        Found::Nothing
    }
}

impl Files {
    /// What a listing of `dir` shows: what the file server would serve from
    /// it. No dotfiles, nothing that leads outside the root, directories
    /// first, then by name.
    async fn list(&self, dir: &Path) -> Vec<Listed> {
        let mut out = Vec::new();
        let Ok(mut entries) = tokio::fs::read_dir(dir).await else { return out };
        while let Ok(Some(e)) = entries.next_entry().await {
            let Some(name) = e.file_name().to_str().map(str::to_string) else { continue };
            if name.starts_with('.') && name != ".well-known" {
                continue;
            }
            // Through links, as a request for it would go.
            let Ok(real) = tokio::fs::canonicalize(e.path()).await else { continue };
            if !real.starts_with(&self.root) {
                continue;
            }
            let Ok(meta) = tokio::fs::metadata(&real).await else { continue };
            if !meta.is_dir() && !meta.is_file() {
                continue;
            }
            out.push(Listed { name, dir: meta.is_dir(), len: meta.len(), modified: meta.modified().unwrap_or(UNIX_EPOCH) });
            if out.len() >= MAX_LISTED {
                break;
            }
        }
        out.sort_by(|a, b| b.dir.cmp(&a.dir).then_with(|| a.name.cmp(&b.name)));
        out
    }
}

/// The most entries a listing shows.
const MAX_LISTED: usize = 10_000;

/// A directory listing as a page. `path` is the directory as requested
/// (it ends in `/`). Names are the server's files, but still escaped: a
/// file name can hold any character.
pub fn listing_page(path: &[u8], entries: &[Listed]) -> String {
    let esc = crate::blockpage::escape;
    let shown = esc(&String::from_utf8_lossy(path));
    let size = |n: u64| match n {
        0..=1023 => format!("{n} B"),
        1024..=1_048_575 => format!("{:.1} KB", n as f64 / 1024.0),
        1_048_576..=1_073_741_823 => format!("{:.1} MB", n as f64 / 1_048_576.0),
        _ => format!("{:.1} GB", n as f64 / 1_073_741_824.0),
    };
    let mut rows = String::new();
    if path != b"/" {
        rows.push_str("<tr><td><a href=\"../\">../</a></td><td></td><td></td></tr>\n");
    }
    for e in entries {
        let slash = if e.dir { "/" } else { "" };
        rows.push_str(&format!(
            "<tr><td><a href=\"{}{slash}\">{}{slash}</a></td><td class=\"n\">{}</td><td class=\"d\">{}</td></tr>\n",
            esc(&encode_path(e.name.as_bytes()).replace('/', "%2F")),
            esc(&e.name),
            if e.dir { String::new() } else { size(e.len) },
            esc(&http_date(e.modified)),
        ));
    }
    format!(
        r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex">
<title>Index of {shown}</title>
<style>
:root {{ color-scheme: light dark; }}
body {{ margin: 24px auto; max-width: 880px; padding: 0 16px; font: 15px/1.5 system-ui, -apple-system, "Segoe UI", Roboto, sans-serif; }}
h1 {{ font-size: 20px; overflow-wrap: anywhere; }}
table {{ width: 100%; border-collapse: collapse; }}
td {{ padding: 4px 8px; border-bottom: 1px solid color-mix(in srgb, currentColor 15%, transparent); }}
td:first-child {{ overflow-wrap: anywhere; }}
.n, .d {{ white-space: nowrap; text-align: right; opacity: .75; font-variant-numeric: tabular-nums; }}
a {{ text-decoration: none; }} a:hover {{ text-decoration: underline; }}
</style>
</head>
<body>
<h1>Index of {shown}</h1>
<table>
{rows}</table>
</body>
</html>
"#
    )
}

/// The `Content-Type` for a file, from its extension.
pub fn content_type(path: &Path) -> &'static str {
    let ext = path.extension().and_then(OsStr::to_str).unwrap_or_default().to_ascii_lowercase();
    match ext.as_str() {
        "html" | "htm" => "text/html; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "js" | "mjs" => "text/javascript; charset=utf-8",
        "json" | "map" => "application/json",
        "webmanifest" => "application/manifest+json",
        "txt" => "text/plain; charset=utf-8",
        "md" => "text/markdown; charset=utf-8",
        "csv" => "text/csv; charset=utf-8",
        "xml" => "application/xml",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "avif" => "image/avif",
        "ico" => "image/x-icon",
        "woff" => "font/woff",
        "woff2" => "font/woff2",
        "ttf" => "font/ttf",
        "otf" => "font/otf",
        "pdf" => "application/pdf",
        "wasm" => "application/wasm",
        "mp4" => "video/mp4",
        "webm" => "video/webm",
        "mp3" => "audio/mpeg",
        "ogg" => "audio/ogg",
        "wav" => "audio/wav",
        "zip" => "application/zip",
        "gz" => "application/gzip",
        _ => "application/octet-stream",
    }
}

/// A time as HTTP writes it: `Mon, 23 Nov 2026 09:30:25 GMT`.
pub fn http_date(t: SystemTime) -> String {
    const DAYS: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
    const MONTHS: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
    let secs = t.duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
    let stamp = crate::events::rfc3339(UNIX_EPOCH + std::time::Duration::from_secs(secs));
    // `2026-11-23T09:30:25.000Z`
    let month: usize = stamp[5..7].parse().unwrap_or(1);
    format!("{}, {} {} {} {} GMT", DAYS[(secs / 86_400 % 7) as usize], &stamp[8..10], MONTHS[month - 1], &stamp[..4], &stamp[11..19])
}

/// A validator for a file's current content: changes when the file does.
pub fn etag(entry: &Entry) -> String {
    let modified = entry.modified.duration_since(UNIX_EPOCH).unwrap_or_default();
    format!("W/\"{:x}-{:x}\"", modified.as_nanos(), entry.len)
}

/// Whether the client's copy is still good (`304 Not Modified`).
pub fn not_modified(if_none_match: Option<&str>, if_modified_since: Option<&str>, etag: &str, last_modified: &str) -> bool {
    let bare = |tag: &str| tag.trim().trim_start_matches("W/").to_string();
    match if_none_match {
        Some(list) => list.trim() == "*" || list.split(',').any(|tag| bare(tag) == bare(etag)),
        None => if_modified_since.is_some_and(|since| since.trim() == last_modified),
    }
}

/// The part of a file a `Range` header asks for.
#[derive(Debug, PartialEq, Eq)]
pub enum Range {
    Whole,
    /// First and last byte, inclusive.
    Part(u64, u64),
    Unsatisfiable,
}

/// One range is honoured; anything else (several ranges, other units, bad
/// syntax) gets the whole file, as the standard allows.
pub fn parse_range(header: &str, len: u64) -> Range {
    let Some(spec) = header.trim().strip_prefix("bytes=") else { return Range::Whole };
    let Some((first, last)) = spec.split_once('-') else { return Range::Whole };
    let (first, last) = (first.trim(), last.trim());
    if spec.contains(',') || (first.is_empty() && last.is_empty()) {
        return Range::Whole;
    }
    let number = |s: &str| s.parse::<u64>().ok();
    let (start, end) = if first.is_empty() {
        // The last N bytes.
        let Some(n) = number(last) else { return Range::Whole };
        if n == 0 {
            return Range::Unsatisfiable;
        }
        (len.saturating_sub(n), len.saturating_sub(1))
    } else {
        let Some(start) = number(first) else { return Range::Whole };
        let end = if last.is_empty() { len.saturating_sub(1) } else {
            let Some(end) = number(last) else { return Range::Whole };
            end.min(len.saturating_sub(1))
        };
        (start, end)
    };
    if len == 0 || start >= len || start > end { Range::Unsatisfiable } else { Range::Part(start, end) }
}

/// A decoded path, written so it can go in a `Location` header.
pub fn encode_path(path: &[u8]) -> String {
    let mut out = String::with_capacity(path.len());
    for &b in path {
        if b.is_ascii_alphanumeric() || b"/-._~!$&'()*+,;=:@".contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// The site's own pages for the answers koru writes itself.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ErrorPages(HashMap<u16, (&'static str, Bytes)>);

impl ErrorPages {
    /// `status = "file"`; the files are read now and kept in memory.
    pub fn load(map: &BTreeMap<String, String>) -> Result<Self, String> {
        let mut pages = HashMap::new();
        for (status, file) in map {
            let code: u16 = status.parse().ok().filter(|c| (400..600).contains(c)).ok_or_else(|| format!("{status:?} is not a 4xx or 5xx status"))?;
            let body = std::fs::read(file).map_err(|e| format!("{status}: cannot read {file}: {e}"))?;
            if body.len() > 1 << 20 {
                return Err(format!("{status}: {file} is larger than 1 MB"));
            }
            pages.insert(code, (content_type(Path::new(file)), Bytes::from(body)));
        }
        Ok(Self(pages))
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The page for a status, with `{status}`, `{event_id}`, `{host}` and
    /// `{time}` filled in.
    pub fn render(&self, status: u16, event_id: &str, host: &str, time: &str) -> Option<(&'static str, Bytes)> {
        let (content_type, body) = self.0.get(&status)?;
        let text = match std::str::from_utf8(body) {
            Ok(t) if ["{status}", "{event_id}", "{host}", "{time}"].iter().any(|p| t.contains(p)) => t,
            _ => return Some((content_type, body.clone())),
        };
        // The host is the client's: escaped, so it cannot add markup. An
        // event id is hex, and the time is ours.
        let text = text.replace("{status}", &status.to_string()).replace("{event_id}", event_id).replace("{time}", time).replace("{host}", &crate::blockpage::escape(host));
        Some((content_type, Bytes::from(text)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn site() -> PathBuf {
        static N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let dir = std::env::temp_dir().join(format!("koru-files-{}-{}", std::process::id(), N.fetch_add(1, std::sync::atomic::Ordering::Relaxed)));
        std::fs::create_dir_all(dir.join("www/docs")).unwrap();
        std::fs::create_dir_all(dir.join("www/empty")).unwrap();
        std::fs::create_dir_all(dir.join("www/.git")).unwrap();
        std::fs::create_dir_all(dir.join("www/.well-known")).unwrap();
        std::fs::write(dir.join("www/index.html"), "home").unwrap();
        std::fs::write(dir.join("www/app.js"), "js").unwrap();
        std::fs::write(dir.join("www/docs/index.html"), "docs").unwrap();
        std::fs::write(dir.join("www/.env"), "SECRET").unwrap();
        std::fs::write(dir.join("www/.git/config"), "x").unwrap();
        std::fs::write(dir.join("www/.well-known/security.txt"), "x").unwrap();
        std::fs::write(dir.join("secret.txt"), "outside").unwrap();
        std::os::unix::fs::symlink(dir.join("secret.txt"), dir.join("www/link.txt")).unwrap();
        std::os::unix::fs::symlink(dir.join("www/app.js"), dir.join("www/alias.js")).unwrap();
        dir
    }

    async fn name(files: &Files, path: &str) -> String {
        match files.find(path.as_bytes()).await {
            Found::File(e) => e.path.strip_prefix(&files.root).unwrap().display().to_string(),
            Found::AddSlash => "add-slash".into(),
            Found::Listing(l) => format!("listing:{}", l.iter().map(|e| e.name.as_str()).collect::<Vec<_>>().join(",")),
            Found::Nothing => "nothing".into(),
        }
    }

    #[tokio::test]
    async fn compressed_copies() {
        let dir = site();
        let www = dir.join("www");
        std::fs::write(www.join("app.js.br"), b"br").unwrap();
        std::fs::write(www.join("app.js.gz"), b"gzip!").unwrap();
        let files = Files::parse(www.to_str().unwrap(), None, None).unwrap();
        let Found::File(entry) = files.find(b"/app.js").await else { panic!("app.js") };
        let pick = |accept: &'static str| { let (files, entry) = (files.clone(), entry.clone()); async move { files.encoded(&entry, accept).await.map(|(e, coding)| (coding, e.len)) } };
        assert_eq!(pick("gzip, deflate, br").await, Some(("br", 2)));
        assert_eq!(pick("gzip").await, Some(("gzip", 5)));
        assert_eq!(pick("GZIP;q=0.5, br;q=0").await, Some(("gzip", 5)));
        // zstd is accepted but there is no .zst; identity and unknown codings get the file.
        assert_eq!(pick("zstd").await, None);
        assert_eq!(pick("identity").await, None);
        assert_eq!(pick("").await, None);
        // A copy that leads outside the root is not one.
        std::fs::write(dir.join("outside"), b"x").unwrap();
        std::os::unix::fs::symlink(dir.join("outside"), www.join("app.js.zst")).unwrap();
        assert_eq!(pick("zstd").await, None);
        std::fs::remove_dir_all(dir).ok();
    }

    #[tokio::test]
    async fn finds_files() {
        let dir = site();
        let files = Files::parse(dir.join("www").to_str().unwrap(), None, None).unwrap();
        assert_eq!(name(&files, "/app.js").await, "app.js");
        assert_eq!(name(&files, "/").await, "index.html");
        assert_eq!(name(&files, "/docs/").await, "docs/index.html");
        assert_eq!(name(&files, "/docs").await, "add-slash");
        assert_eq!(name(&files, "/empty/").await, "nothing");
        assert_eq!(name(&files, "/missing.css").await, "nothing");
        assert_eq!(name(&files, "/app.js/").await, "app.js", "a stray slash after a file is harmless");
        // Hidden files, and links that lead out of the root, are not served.
        assert_eq!(name(&files, "/.env").await, "nothing");
        assert_eq!(name(&files, "/.git/config").await, "nothing");
        assert_eq!(name(&files, "/.well-known/security.txt").await, ".well-known/security.txt");
        assert_eq!(name(&files, "/link.txt").await, "nothing");
        assert_eq!(name(&files, "/alias.js").await, "app.js", "a link that stays inside is followed");
        assert_eq!(name(&files, "/a\0b").await, "nothing");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn fallback_for_single_page_apps() {
        let dir = site();
        let root = dir.join("www");
        let files = Files::parse(root.to_str().unwrap(), Some(&["home.html".to_string(), "index.html".to_string()]), Some("/index.html")).unwrap();
        assert_eq!(name(&files, "/users/7").await, "index.html");
        assert_eq!(name(&files, "/empty/").await, "index.html");
        assert_eq!(name(&files, "/app.js").await, "app.js");
        assert_eq!(name(&files, "/docs/").await, "docs/index.html", "the second index name is tried");
        let parse = |index: Option<&[String]>, fallback| Files::parse(root.to_str().unwrap(), index, fallback).unwrap_err();
        assert!(parse(None, Some("index.html")).contains("fallback"));
        assert!(parse(None, Some("/../x")).contains("fallback"));
        assert!(parse(Some(&["a/b".to_string()]), None).contains("index"));
        assert!(Files::parse("/nonexistent-koru", None, None).unwrap_err().contains("root"));
        assert!(Files::parse(root.join("app.js").to_str().unwrap(), None, None).unwrap_err().contains("not a directory"));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn types_and_dates() {
        assert_eq!(content_type(Path::new("/a/INDEX.HTML")), "text/html; charset=utf-8");
        assert_eq!(content_type(Path::new("a.woff2")), "font/woff2");
        assert_eq!(content_type(Path::new("a.unknown")), "application/octet-stream");
        assert_eq!(content_type(Path::new("noext")), "application/octet-stream");
        assert_eq!(http_date(UNIX_EPOCH), "Thu, 01 Jan 1970 00:00:00 GMT");
        assert_eq!(http_date(UNIX_EPOCH + Duration::from_secs(1_795_426_225)), "Mon, 23 Nov 2026 09:30:25 GMT");
        assert_eq!(http_date(UNIX_EPOCH + Duration::from_millis(951_782_400_999)), "Tue, 29 Feb 2000 00:00:00 GMT");
    }

    #[test]
    fn validators() {
        let entry = Entry { path: "x".into(), len: 5, modified: UNIX_EPOCH + Duration::from_secs(10) };
        let tag = etag(&entry);
        assert_eq!(tag, "W/\"2540be400-5\"");
        assert_ne!(tag, etag(&Entry { len: 6, ..entry.clone() }));
        let date = http_date(entry.modified);
        assert!(not_modified(Some(&tag), None, &tag, &date));
        assert!(not_modified(Some("\"other\", \"2540be400-5\""), None, &tag, &date), "weak comparison, in a list");
        assert!(not_modified(Some("*"), None, &tag, &date));
        assert!(!not_modified(Some("\"other\""), Some(&date), &tag, &date), "If-None-Match takes precedence");
        assert!(not_modified(None, Some(&date), &tag, &date));
        assert!(!not_modified(None, Some("Thu, 01 Jan 1970 00:00:00 GMT"), &tag, &date));
        assert!(!not_modified(None, None, &tag, &date));
    }

    #[test]
    fn ranges() {
        assert_eq!(parse_range("bytes=0-99", 1000), Range::Part(0, 99));
        assert_eq!(parse_range("bytes=900-", 1000), Range::Part(900, 999));
        assert_eq!(parse_range("bytes=-100", 1000), Range::Part(900, 999));
        assert_eq!(parse_range("bytes=-5000", 1000), Range::Part(0, 999));
        assert_eq!(parse_range("bytes=990-5000", 1000), Range::Part(990, 999));
        assert_eq!(parse_range("bytes=1000-", 1000), Range::Unsatisfiable);
        assert_eq!(parse_range("bytes=5-2", 1000), Range::Unsatisfiable);
        assert_eq!(parse_range("bytes=-0", 1000), Range::Unsatisfiable);
        assert_eq!(parse_range("bytes=0-", 0), Range::Unsatisfiable);
        for whole in ["bytes=0-1,5-6", "items=0-1", "bytes=a-b", "bytes=-", "bytes=5"] {
            assert_eq!(parse_range(whole, 1000), Range::Whole, "{whole}");
        }
    }

    #[test]
    fn location_encoding() {
        assert_eq!(encode_path(b"/docs/a b/\xc3\xa9\"<>"), "/docs/a%20b/%C3%A9%22%3C%3E");
        assert_eq!(encode_path(b"/a\r\nX: y"), "/a%0D%0AX:%20y");
    }

    #[tokio::test]
    async fn listings() {
        let dir = site();
        let www = dir.join("www");
        std::fs::create_dir_all(www.join("pub/sub")).unwrap();
        std::fs::write(www.join("pub/b.txt"), "bb").unwrap();
        std::fs::write(www.join("pub/a <b>&.txt"), "a").unwrap();
        std::fs::write(www.join("pub/.secret"), "x").unwrap();
        std::fs::write(dir.join("outside.txt"), "x").unwrap();
        std::os::unix::fs::symlink(dir.join("outside.txt"), www.join("pub/leak.txt")).unwrap();
        // Off unless asked for: a directory without an index is nothing.
        let off = Files::parse(www.to_str().unwrap(), None, None).unwrap();
        assert_eq!(name(&off, "/pub/").await, "nothing");
        let on = Files::parse_with(www.to_str().unwrap(), None, None, true).unwrap();
        // Directories first; no dotfiles; nothing that leads out of the root.
        assert_eq!(name(&on, "/pub/").await, "listing:sub,a <b>&.txt,b.txt");
        assert_eq!(name(&on, "/pub").await, "add-slash");
        // An index file still wins, and a file is a file.
        assert_eq!(name(&on, "/docs/").await, "docs/index.html");
        assert_eq!(name(&on, "/pub/b.txt").await, "pub/b.txt");
        let Found::Listing(entries) = on.find(b"/pub/").await else { panic!() };
        let page = listing_page(b"/pub/", &entries);
        assert!(page.contains("<a href=\"sub/\">sub/</a>") && page.contains("<a href=\"../\">"));
        assert!(page.contains("href=\"a%20%3Cb%3E&amp;.txt\"") && page.contains(">a &lt;b&gt;&amp;.txt<"), "{page}");
        assert!(!page.contains("<b>") && !page.contains("leak") && !page.contains(".secret"));
        assert!(!listing_page(b"/", &[]).contains("../"), "the root has no parent to offer");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn error_pages() {
        let dir = site();
        let page = dir.join("blocked.html");
        std::fs::write(&page, "<p>Blocked ({status}). Reference: {event_id}</p>").unwrap();
        let tpl = dir.join("429.html");
        std::fs::write(&tpl, "{host} at {time}").unwrap();
        let logo = dir.join("502.png");
        std::fs::write(&logo, [0xff, 0x00, b'{']).unwrap();
        let map = |pairs: &[(&str, &Path)]| pairs.iter().map(|(s, p)| (s.to_string(), p.display().to_string())).collect::<BTreeMap<_, _>>();
        let pages = ErrorPages::load(&map(&[("403", &page), ("502", &logo), ("429", &tpl)])).unwrap();
        let (kind, body) = pages.render(403, "abc123", "h", "t").unwrap();
        assert_eq!((kind, &body[..]), ("text/html; charset=utf-8", &b"<p>Blocked (403). Reference: abc123</p>"[..]));
        assert_eq!(pages.render(502, "x", "h", "t").unwrap().1[..], [0xff, 0x00, b'{']);
        assert_eq!(&pages.render(429, "x", "<a>.example", "2026-11-24T05:34:51Z").unwrap().1[..], b"&lt;a&gt;.example at 2026-11-24T05:34:51Z");
        assert!(pages.render(404, "x", "h", "t").is_none());
        assert!(ErrorPages::load(&map(&[("200", &page)])).unwrap_err().contains("4xx or 5xx"));
        assert!(ErrorPages::load(&map(&[("404", Path::new("/nonexistent-koru.html"))])).unwrap_err().contains("cannot read"));
        std::fs::remove_dir_all(dir).unwrap();
    }
}
