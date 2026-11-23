//! Extraction: turn a request into located values with their decodings.
//!
//! Every piece of attacker-controlled data becomes a [`Value`] that knows
//! where it came from, so a finding can name the exact parameter.

use crate::Request;
use crate::decode::{self, Limits as DecodeLimits, Variant};

/// Where a value sits in the request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Kind {
    Path,
    /// One `/`-separated piece of the path that is not a plain word:
    /// applications use these as parameters (`/user/<id>`).
    PathSegment,
    QueryName,
    QueryValue,
    Header,
    /// A query parameter of the URL in the `Referer` header.
    RefererQuery,
    CookieValue,
    FormName,
    FormValue,
    JsonKey,
    JsonValue,
    XmlText,
    XmlAttr,
    MultipartValue,
    /// The client-supplied file name of an upload.
    Filename,
    /// The bytes of an uploaded file. Not decoded.
    FileContent,
    /// The whole body as received. Not decoded.
    BodyRaw,
}

impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Path => "path",
            Self::PathSegment => "path-segment",
            Self::QueryName => "query-name",
            Self::QueryValue => "query",
            Self::Header => "header",
            Self::RefererQuery => "referer-query",
            Self::CookieValue => "cookie",
            Self::FormName => "form-name",
            Self::FormValue => "form",
            Self::JsonKey => "json-key",
            Self::JsonValue => "json",
            Self::XmlText => "xml-text",
            Self::XmlAttr => "xml-attr",
            Self::MultipartValue => "multipart",
            Self::Filename => "filename",
            Self::FileContent => "file",
            Self::BodyRaw => "body",
        }
    }

    /// Parameter-like values: user input an application would use as data.
    pub fn is_parameter(self) -> bool {
        matches!(
            self,
            Self::QueryValue
                | Self::PathSegment
                | Self::RefererQuery
                | Self::CookieValue
                | Self::FormValue
                | Self::JsonValue
                | Self::XmlText
                | Self::XmlAttr
                | Self::MultipartValue
        )
    }

    /// Names of parameters, which applications rarely use as data.
    pub fn is_name(self) -> bool {
        matches!(self, Self::QueryName | Self::FormName | Self::JsonKey)
    }
}

/// One located value and every decoding of it.
#[derive(Debug, Clone)]
pub struct Value {
    pub kind: Kind,
    /// Parameter, header or field name; empty where there is none.
    pub name: String,
    /// `variants[0]` is the value as the application would first see it.
    pub variants: Vec<Variant>,
}

impl Value {
    /// Human-readable location, e.g. `query:id` or `path`.
    pub fn location(&self) -> String {
        if self.name.is_empty() { self.kind.as_str().to_string() } else { format!("{}:{}", self.kind.as_str(), self.name) }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub max_values: usize,
    pub max_json_depth: usize,
    /// Cap on the raw body and on file contents handed to detectors.
    pub max_raw_len: usize,
    pub decode: DecodeLimits,
}

impl Default for Limits {
    fn default() -> Self {
        Self { max_values: 2000, max_json_depth: 64, max_raw_len: 256 * 1024, decode: DecodeLimits::default() }
    }
}

/// Whether a body is binary data rather than text in some encoding:
/// more than a few control characters near its start. Text has none, in
/// any encoding (UTF-16 has NULs, which are not counted), and markup with
/// control characters in it is not well-formed, so nothing that a parser
/// would accept is taken for binary.
fn looks_binary(body: &[u8]) -> bool {
    let head = &body[..body.len().min(1024)];
    let control = head.iter().filter(|&&b| matches!(b, 0x01..=0x08 | 0x0e..=0x1f | 0x7f)).count();
    control * 50 > head.len()
}

/// The result of extraction.
#[derive(Debug, Default)]
pub struct Extracted {
    pub values: Vec<Value>,
    /// Set when `max_values` was hit and the rest of the request was skipped.
    pub truncated: bool,
    /// The body claimed a structured type but did not parse as it.
    pub malformed_body: Option<&'static str>,
}

/// Headers that carry no attacker-chosen free text worth inspecting, or that
/// are handled separately.
const SKIPPED_HEADERS: &[&str] = &[
    "host", "cookie", "referer", "content-length", "connection", "keep-alive", "accept",
    "accept-encoding", "accept-language", "accept-charset", "cache-control", "pragma",
    "upgrade-insecure-requests", "if-modified-since", "if-none-match", "if-match",
    "if-unmodified-since", "if-range", "range", "te", "transfer-encoding", "dnt", "priority",
    "authorization", "proxy-authorization", "origin", "date", "expect",
];

struct Collector<'l> {
    out: Extracted,
    limits: &'l Limits,
}

fn name_of(bytes: &[u8]) -> String {
    let s = String::from_utf8_lossy(bytes);
    if s.chars().count() > 64 { s.chars().take(64).collect::<String>() + "…" } else { s.into_owned() }
}

impl Collector<'_> {
    fn full(&mut self) -> bool {
        if self.out.values.len() >= self.limits.max_values {
            self.out.truncated = true;
            return true;
        }
        false
    }

    /// Add a value and search its decodings.
    fn push(&mut self, kind: Kind, name: String, bytes: Vec<u8>, chain: Vec<&'static str>) {
        if bytes.is_empty() || self.full() {
            return;
        }
        let variants = decode::variants(bytes, chain, &self.limits.decode);
        self.nested_json(kind, &name, &variants);
        self.out.values.push(Value { kind, name, variants });
    }

    /// Add a value that is inspected exactly as received.
    fn push_raw(&mut self, kind: Kind, name: String, bytes: &[u8]) {
        if bytes.is_empty() || self.full() {
            return;
        }
        let bytes = bytes[..bytes.len().min(self.limits.max_raw_len)].to_vec();
        self.out.values.push(Value { kind, name, variants: vec![Variant { bytes, chain: vec![] }] });
    }

    /// A parameter whose value is itself a JSON document (common in form
    /// fields and cookies): extract the strings inside it as well.
    fn nested_json(&mut self, kind: Kind, name: &str, variants: &[Variant]) {
        if matches!(kind, Kind::JsonKey | Kind::JsonValue) {
            return;
        }
        for v in variants {
            let t = v.bytes.trim_ascii();
            let looks = (t.starts_with(b"{") && t.ends_with(b"}")) || (t.starts_with(b"[") && t.ends_with(b"]"));
            if !looks || t.len() < 6 {
                continue;
            }
            if let Ok(doc) = serde_json::from_slice::<serde_json::Value>(t) {
                let mut chain = v.chain.clone();
                chain.push("json");
                let prefix = format!("{}:{}", kind.as_str(), name);
                self.json(&doc, &prefix, &chain, 0);
                return;
            }
        }
    }

    fn pairs(&mut self, data: &[u8], name_kind: Kind, value_kind: Kind) {
        for pair in data.split(|&b| b == b'&') {
            if pair.is_empty() {
                continue;
            }
            let (raw_name, raw_value) = match pair.iter().position(|&b| b == b'=') {
                Some(i) => (&pair[..i], &pair[i + 1..]),
                None => (pair, &[][..]),
            };
            let decoded_name = decode::url_decode(raw_name, true);
            let name = name_of(decoded_name.as_deref().unwrap_or(raw_name));
            match decode::url_decode(raw_value, true) {
                Some(v) => self.push(value_kind, name.clone(), v, vec!["url"]),
                None => self.push(value_kind, name.clone(), raw_value.to_vec(), vec![]),
            }
            // Names are only interesting when they are not plain identifiers.
            let plain = raw_name.iter().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'[' | b']'));
            if !plain {
                match decoded_name {
                    Some(n) => self.push(name_kind, String::new(), n, vec!["url"]),
                    None => self.push(name_kind, String::new(), raw_name.to_vec(), vec![]),
                }
                // `?<svg onload=alert(1)>` arrives split at the `=`: look at
                // the pair as one piece of text too.
                if !raw_value.is_empty() {
                    let whole = decode::url_decode(pair, true);
                    self.push(name_kind, String::new(), whole.unwrap_or_else(|| pair.to_vec()), vec!["url"]);
                }
            }
        }
    }

    /// A query or form whose `&` pieces include free text was not built by
    /// a form encoder: `cmd=127.0.0.1 && ls /etc`. Look at it unsplit too.
    fn unsplit(&mut self, data: &[u8], kind: Kind) {
        let odd = data.split(|&b| b == b'&').any(|p| !p.is_empty() && !p.contains(&b'=') && p.iter().any(|b| matches!(b, b' ' | b'+' | b'%')));
        if odd && data.len() <= 8192 {
            let whole = decode::url_decode(data, true).unwrap_or_else(|| data.to_vec());
            let value = whole.iter().position(|&b| b == b'=').map_or(&whole[..], |i| &whole[i + 1..]).to_vec();
            self.push(kind, String::new(), value, vec!["url"]);
        }
    }

    fn json(&mut self, v: &serde_json::Value, path: &str, chain: &[&'static str], depth: usize) {
        if depth > self.limits.max_json_depth || self.out.truncated {
            return;
        }
        match v {
            serde_json::Value::String(s) => {
                self.push(Kind::JsonValue, path.to_string(), s.as_bytes().to_vec(), chain.to_vec());
            }
            serde_json::Value::Array(items) => {
                for (i, item) in items.iter().enumerate() {
                    self.json(item, &format!("{path}/{i}"), chain, depth + 1);
                }
            }
            serde_json::Value::Object(map) => {
                for (k, item) in map {
                    let plain = k.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'));
                    if !plain {
                        self.push(Kind::JsonKey, path.to_string(), k.as_bytes().to_vec(), chain.to_vec());
                    }
                    self.json(item, &format!("{path}/{}", name_of(k.as_bytes())), chain, depth + 1);
                }
            }
            _ => {}
        }
    }

    fn cookies(&mut self, header: &[u8]) {
        for part in header.split(|&b| b == b';') {
            let part = part.trim_ascii();
            if let Some(i) = part.iter().position(|&b| b == b'=') {
                let value = part[i + 1..].trim_ascii();
                let value = value.strip_prefix(b"\"").and_then(|v| v.strip_suffix(b"\"")).unwrap_or(value);
                self.push(Kind::CookieValue, name_of(&part[..i]), value.to_vec(), vec![]);
                // A name that is not a plain token is a payload in its own right.
                let name = &part[..i];
                if !name.iter().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'$' | b'[' | b']')) {
                    self.push(Kind::CookieValue, String::new(), part.to_vec(), vec![]);
                }
            } else if part.len() >= 4 {
                self.push(Kind::CookieValue, String::new(), part.to_vec(), vec![]);
            }
        }
    }

    fn multipart(&mut self, body: &[u8], boundary: &[u8]) -> bool {
        let mut delim = b"--".to_vec();
        delim.extend_from_slice(boundary);
        let mut parts = split_on(body, &delim);
        parts.next(); // preamble
        let mut any = false;
        for part in parts {
            if part.starts_with(b"--") {
                break; // closing delimiter
            }
            let part = part.strip_prefix(b"\r\n").or_else(|| part.strip_prefix(b"\n")).unwrap_or(part);
            let (head, content) = match find(part, b"\r\n\r\n") {
                Some(i) => (&part[..i], &part[i + 4..]),
                None => match find(part, b"\n\n") {
                    Some(i) => (&part[..i], &part[i + 2..]),
                    None => (part, &[][..]),
                },
            };
            let content = content.strip_suffix(b"\r\n").or_else(|| content.strip_suffix(b"\n")).unwrap_or(content);
            let mut field = String::new();
            let mut filename: Option<Vec<u8>> = None;
            for line in head.split(|&b| b == b'\n') {
                let line = line.trim_ascii();
                if line.len() >= 19 && line[..19].eq_ignore_ascii_case(b"content-disposition") {
                    if let Some(n) = disposition_param(line, b"name") {
                        field = name_of(&n);
                    }
                    filename = disposition_param(line, b"filename");
                }
            }
            any = true;
            match filename {
                Some(f) => {
                    self.push(Kind::Filename, field.clone(), f, vec![]);
                    self.push_raw(Kind::FileContent, field, content);
                }
                None => self.push(Kind::MultipartValue, field, content.to_vec(), vec![]),
            }
        }
        any
    }

    fn xml(&mut self, body: &[u8]) {
        let mut i = 0;
        let mut text_start = 0;
        while i < body.len() {
            if body[i] != b'<' {
                i += 1;
                continue;
            }
            let text = body[text_start..i].trim_ascii();
            if !text.is_empty() {
                self.push(Kind::XmlText, String::new(), text.to_vec(), vec![]);
            }
            let rest = &body[i..];
            if rest.starts_with(b"<![CDATA[") {
                let end = find(rest, b"]]>").unwrap_or(rest.len());
                self.push(Kind::XmlText, String::new(), rest[9.min(end)..end].to_vec(), vec![]);
                i += (end + 3).min(rest.len());
            } else if rest.starts_with(b"<!--") {
                i += find(rest, b"-->").map_or(rest.len(), |e| e + 3);
            } else {
                // A tag: walk to the closing `>`, collecting quoted attribute values.
                let mut j = 1;
                let tag_name_end = rest.iter().position(|b| b.is_ascii_whitespace() || *b == b'>').unwrap_or(rest.len());
                let tag = name_of(&rest[1..tag_name_end.max(1)]);
                while j < rest.len() && rest[j] != b'>' {
                    if (rest[j] == b'"' || rest[j] == b'\'') && rest[j - 1] == b'=' {
                        let q = rest[j];
                        let end = rest[j + 1..].iter().position(|&b| b == q).map_or(rest.len(), |e| j + 1 + e);
                        self.push(Kind::XmlAttr, tag.clone(), rest[j + 1..end].to_vec(), vec![]);
                        j = end;
                    }
                    j += 1;
                }
                i += (j + 1).min(rest.len());
            }
            text_start = i;
        }
    }
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn split_on<'a>(mut data: &'a [u8], delim: &'a [u8]) -> impl Iterator<Item = &'a [u8]> {
    let mut done = false;
    std::iter::from_fn(move || {
        if done {
            return None;
        }
        match find(data, delim) {
            Some(i) => {
                let head = &data[..i];
                data = &data[i + delim.len()..];
                Some(head)
            }
            None => {
                done = true;
                Some(data)
            }
        }
    })
}

/// A `name="value"` or `name=value` parameter of a header line. The match is
/// on a whole parameter name, so `name` does not match inside `filename`.
fn disposition_param(line: &[u8], key: &[u8]) -> Option<Vec<u8>> {
    let lower = line.to_ascii_lowercase();
    let mut from = 0;
    while let Some(i) = find(&lower[from..], key) {
        let at = from + i;
        let after = at + key.len();
        let boundary_before = at == 0 || matches!(lower[at - 1], b';' | b' ' | b'\t');
        // RFC 5987 `filename*=` is accepted as the same parameter.
        let eq = if lower.get(after) == Some(&b'*') { after + 1 } else { after };
        if boundary_before && lower.get(eq) == Some(&b'=') {
            let v = &line[eq + 1..];
            return Some(match v.first() {
                Some(b'"') => v[1..].iter().position(|&b| b == b'"').map_or(&v[1..], |e| &v[1..1 + e]).to_vec(),
                _ => v.split(|&b| b == b';').next().unwrap_or(v).trim_ascii().to_vec(),
            });
        }
        from = after;
    }
    None
}

fn boundary_of(content_type: &[u8]) -> Option<Vec<u8>> {
    disposition_param(content_type, b"boundary").filter(|b| !b.is_empty())
}

fn looks_like_form(body: &[u8]) -> bool {
    body.contains(&b'=') && body.iter().all(|b| b.is_ascii_graphic())
}

/// Extract every inspectable value from a request.
pub fn extract(req: &Request<'_>, limits: &Limits) -> Extracted {
    let mut c = Collector { out: Extracted::default(), limits };

    let (path, query) = match req.target.iter().position(|&b| b == b'?') {
        Some(i) => (&req.target[..i], &req.target[i + 1..]),
        None => (req.target, &[][..]),
    };
    match decode::url_decode(path, false) {
        Some(p) => c.push(Kind::Path, String::new(), p, vec!["url"]),
        None => c.push(Kind::Path, String::new(), path.to_vec(), vec![]),
    }
    for seg in path.split(|&b| b == b'/') {
        let plain = seg.iter().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'~'));
        // Plain short segments are route names; long ones may be encoded.
        if seg.len() >= 4 && (!plain || seg.len() >= 16) {
            match decode::url_decode(seg, false) {
                Some(v) => c.push(Kind::PathSegment, String::new(), v, vec!["url"]),
                None => c.push(Kind::PathSegment, String::new(), seg.to_vec(), vec![]),
            }
        }
    }
    c.pairs(query, Kind::QueryName, Kind::QueryValue);
    c.unsplit(query, Kind::QueryValue);

    for (name, value) in &req.headers {
        let lower = name.to_ascii_lowercase();
        match lower.as_str() {
            "cookie" => c.cookies(value),
            "referer" => {
                if let Some(i) = value.iter().position(|&b| b == b'?') {
                    let q = &value[i + 1..];
                    let q = q.split(|&b| b == b'#').next().unwrap_or(q);
                    c.pairs(q, Kind::QueryName, Kind::RefererQuery);
                }
                // A referer is a URL; anything a URL cannot hold is worth a look.
                if value.iter().any(|b| matches!(b, b'<' | b'>' | b'"' | b'\'' | b'`' | b'(' | b'{' | b' ' | b'\\') || *b < 0x20) {
                    c.push(Kind::Header, lower, value.to_vec(), vec![]);
                }
            }
            h if SKIPPED_HEADERS.contains(&h) || h.starts_with("sec-") => {
                // These have a fixed, dull grammar; a value outside it is not from a browser.
                if matches!(h, "accept" | "accept-language" | "accept-encoding" | "accept-charset" | "range" | "te" | "pragma" | "connection" | "dnt")
                    && (value.windows(2).any(|w| w == b".." || w == b"${" || w == b"{{" || w == b"$(") || value.iter().any(|b| matches!(b, b'<' | b'>' | b'\'' | b'`' | b'\\' | b'|') || *b < 0x20))
                {
                    c.push(Kind::Header, lower, value.to_vec(), vec![]);
                }
            }
            // Upload endpoints that take the file name in a header.
            "x-filename" | "x-file-name" | "x_filename" | "x.filename" => {
                c.push(Kind::Filename, lower.clone(), value.to_vec(), vec![]);
                c.push(Kind::Header, lower, value.to_vec(), vec![]);
            }
            _ => c.push(Kind::Header, lower, value.to_vec(), vec![]),
        }
    }

    let body = req.body;
    if !body.is_empty() {
        let ct = req.header("content-type").unwrap_or_default().to_ascii_lowercase();
        let has = |needle: &[u8]| find(&ct, needle).is_some();
        let trimmed = body.trim_ascii();
        let mut structured = false;

        if has(b"multipart/") {
            // Take the boundary from the header, or from the body's first
            // line if the header is missing or wrong.
            let from_header = req.header("content-type").and_then(boundary_of);
            let from_body = trimmed
                .strip_prefix(b"--")
                .map(|r| r.split(|&b| b == b'\r' || b == b'\n').next().unwrap_or(r).to_vec())
                .filter(|b| !b.is_empty());
            structured = from_header.is_some_and(|b| c.multipart(body, &b))
                || from_body.is_some_and(|b| c.multipart(body, &b));
            if !structured {
                c.out.malformed_body = Some("multipart");
            }
        } else if trimmed.starts_with(b"--") && find(body, b"form-data").is_some() && {
            // Multipart sent under another content type.
            let boundary = trimmed[2..].split(|&b| b == b'\r' || b == b'\n').next().unwrap_or_default().to_vec();
            !boundary.is_empty() && c.multipart(body, &boundary)
        } {
            structured = true;
        } else {
            let json_like = trimmed.starts_with(b"{") || trimmed.starts_with(b"[");
            if has(b"json") || json_like {
                match serde_json::from_slice::<serde_json::Value>(trimmed) {
                    Ok(doc) => {
                        c.json(&doc, "", &[], 0);
                        structured = true;
                    }
                    Err(_) if has(b"json") => c.out.malformed_body = Some("json"),
                    Err(_) => {}
                }
            }
            // Ciphertext and other binary data start with `<` one time in
            // 256; read as markup, random bytes then look like anything.
            let binary = looks_binary(trimmed);
            if !structured && (has(b"xml") || (trimmed.starts_with(b"<") && !binary)) {
                c.xml(body);
                structured = true;
                // Markup that nobody declared as XML may just as well be an
                // HTML payload; it is also read as one value.
                if !has(b"xml") && trimmed.len() <= 64 * 1024 && std::str::from_utf8(trimmed).is_ok() {
                    c.push(Kind::FormValue, String::new(), trimmed.to_vec(), vec![]);
                }
            }
            if !structured && (has(b"x-www-form-urlencoded") || (!binary && looks_like_form(trimmed))) {
                c.pairs(trimmed, Kind::FormName, Kind::FormValue);
                c.unsplit(trimmed, Kind::FormValue);
                structured = true;
            }
        }
        // Unstructured text bodies are a single parameter-like value.
        if !structured && c.out.malformed_body.is_none() && std::str::from_utf8(trimmed).is_ok() {
            c.push(Kind::FormValue, String::new(), trimmed.to_vec(), vec![]);
        }
        c.push_raw(Kind::BodyRaw, String::new(), body);
    }

    c.out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(target: &[u8], headers: Vec<(&str, &[u8])>, body: &[u8]) -> Extracted {
        extract(&Request { method: "POST", target, headers, body }, &Limits::default())
    }

    fn get<'a>(e: &'a Extracted, loc: &str) -> &'a Value {
        e.values.iter().find(|v| v.location() == loc).unwrap_or_else(|| {
            panic!("no value at {loc}; have {:?}", e.values.iter().map(Value::location).collect::<Vec<_>>())
        })
    }

    fn first(v: &Value) -> &[u8] {
        &v.variants[0].bytes
    }

    #[test]
    fn path_and_query() {
        let e = run(b"/a%2fb/c?id=1%27+or&x&y=&id=2&a%3cb=z", vec![], b"");
        assert_eq!(first(get(&e, "path")), b"/a/b/c");
        assert_eq!(first(get(&e, "query:id")), b"1' or");
        assert_eq!(get(&e, "query:id").variants[0].chain, ["url"]);
        assert_eq!(first(get(&e, "query-name")), b"a<b");
        assert_eq!(e.values.iter().filter(|v| v.location() == "query:id").count(), 2);
        assert!(!e.values.iter().any(|v| v.location() == "query:x"), "empty values are skipped");
    }

    #[test]
    fn headers_cookies_referer() {
        let e = run(
            b"/",
            vec![
                ("Host", b"h"),
                ("User-Agent", b"ua"),
                ("Cookie", b"sid=abc; theme=\"d%27k\""),
                ("Referer", b"http://x/?q=%3Cscript%3E#frag"),
                ("Sec-Fetch-Mode", b"cors"),
                ("X-Custom", b"v"),
            ],
            b"",
        );
        assert_eq!(first(get(&e, "header:user-agent")), b"ua");
        assert_eq!(first(get(&e, "header:x-custom")), b"v");
        assert_eq!(first(get(&e, "cookie:sid")), b"abc");
        assert!(get(&e, "cookie:theme").variants.iter().any(|v| v.bytes == b"d'k"));
        assert_eq!(first(get(&e, "referer-query:q")), b"<script>");
        assert!(!e.values.iter().any(|v| v.name == "host" || v.name == "sec-fetch-mode"));
    }

    #[test]
    fn form_body() {
        let e = run(b"/", vec![("Content-Type", b"application/x-www-form-urlencoded")], b"a=1+2&b=%3C");
        assert_eq!(first(get(&e, "form:a")), b"1 2");
        assert_eq!(first(get(&e, "form:b")), b"<");
        assert_eq!(first(get(&e, "body")), b"a=1+2&b=%3C");
    }

    #[test]
    fn json_body_even_with_wrong_content_type() {
        let body = br#"{"user":{"name":"a'b","tags":["x","<y>"]},"n":1,"k<":"v"}"#;
        for ct in [&b"application/json"[..], b"text/plain", b"application/x-www-form-urlencoded"] {
            let e = run(b"/", vec![("Content-Type", ct)], body);
            assert_eq!(first(get(&e, "json:/user/name")), b"a'b");
            assert_eq!(first(get(&e, "json:/user/tags/1")), b"<y>");
            assert_eq!(first(get(&e, "json-key")), b"k<");
            assert!(e.malformed_body.is_none());
        }
    }

    #[test]
    fn malformed_json_is_reported_and_still_available_raw() {
        let e = run(b"/", vec![("Content-Type", b"application/json")], b"{\"a\": 'x");
        assert_eq!(e.malformed_body, Some("json"));
        assert_eq!(first(get(&e, "body")), b"{\"a\": 'x");
    }

    #[test]
    fn json_inside_a_parameter() {
        let e = run(b"/?filter=%7B%22q%22%3A%22a%27%20or%22%7D", vec![], b"");
        let v = get(&e, "json:query:filter/q");
        assert_eq!(first(v), b"a' or");
        assert_eq!(v.variants[0].chain, ["url", "json"]);
    }

    #[test]
    fn multipart_body() {
        let body = b"--XX\r\nContent-Disposition: form-data; name=\"title\"\r\n\r\nhello\r\n--XX\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.php\"\r\nContent-Type: text/plain\r\n\r\n<?php x ?>\r\n--XX--\r\n";
        let e = run(b"/", vec![("Content-Type", b"multipart/form-data; boundary=XX")], body);
        assert_eq!(first(get(&e, "multipart:title")), b"hello");
        assert_eq!(first(get(&e, "filename:f")), b"a.php");
        assert_eq!(first(get(&e, "file:f")), b"<?php x ?>");
        // Wrong boundary in the header: recovered from the body.
        let e = run(b"/", vec![("Content-Type", b"multipart/form-data; boundary=nope")], body);
        assert_eq!(first(get(&e, "filename:f")), b"a.php");
        let e = run(b"/", vec![("Content-Type", b"multipart/form-data; boundary=XX")], b"garbage");
        assert_eq!(e.malformed_body, Some("multipart"));
    }

    #[test]
    fn binary_bodies_are_not_read_as_markup() {
        // Deterministic "ciphertext" that happens to start with `<`.
        let mut body = vec![b'<'];
        let mut x: u32 = 0x9e3779b9;
        for _ in 0..8000 {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            body.push((x >> 8) as u8);
        }
        assert!(looks_binary(&body));
        for ct in [&b"application/offset+octet-stream"[..], b"application/octet-stream", b""] {
            let e = run(b"/upload", vec![("Content-Type", ct)], &body);
            assert!(!e.values.iter().any(|v| matches!(v.kind, Kind::XmlText | Kind::XmlAttr | Kind::FormValue | Kind::FormName)), "{:?}", String::from_utf8_lossy(ct));
        }
        // Declared as XML, it is read as XML whatever it looks like.
        assert!(run(b"/", vec![("Content-Type", b"text/xml")], &body).values.iter().any(|v| v.kind == Kind::XmlText));
        // Text is text: plain, accented, UTF-16, with tabs and newlines.
        assert!(!looks_binary(b"<a>\tte\xc3\xa9xt\r\n</a>"));
        assert!(!looks_binary(b"<\0a\0>\0t\0e\0x\0t\0<\0/\0a\0>\0"));
        assert!(!looks_binary(b""));
        let undeclared = run(b"/", vec![], b"<a><b>1' or '1'='1</b></a>");
        assert!(undeclared.values.iter().any(|v| v.kind == Kind::XmlText), "undeclared markup is still read");
    }

    #[test]
    fn xml_body() {
        let body = b"<?xml version=\"1.0\"?><a id='1&apos;'><b>te&lt;xt</b><![CDATA[<raw>]]><!-- c --></a>";
        let e = run(b"/", vec![("Content-Type", b"text/xml")], body);
        assert!(get(&e, "xml-attr:a").variants.iter().any(|v| v.bytes == b"1'"));
        let texts: Vec<_> = e.values.iter().filter(|v| v.kind == Kind::XmlText).map(first).collect();
        assert!(texts.contains(&&b"te&lt;xt"[..]) && texts.contains(&&b"<raw>"[..]), "{texts:?}");
    }

    #[test]
    fn plain_text_body_is_one_value() {
        let e = run(b"/", vec![("Content-Type", b"text/plain")], b"just some text");
        assert_eq!(first(get(&e, "form")), b"just some text");
    }

    #[test]
    fn value_limit_truncates() {
        let q: String = (0..50).map(|i| format!("p{i}=v&")).collect();
        let lim = Limits { max_values: 10, ..Limits::default() };
        let e = extract(&Request { method: "GET", target: format!("/?{q}").as_bytes(), headers: vec![], body: b"" }, &lim);
        assert!(e.truncated);
        assert_eq!(e.values.len(), 10);
    }

    #[test]
    fn never_panics_on_junk() {
        let junk: Vec<&[u8]> = vec![b"", b"?", b"?&&=&=", b"<", b"<a b='", b"<![CDATA[", b"--", b"--\r\n", b"{", b"[[[[", b"\xff\xfe=\x00"];
        for j in &junk {
            for ct in [&b"multipart/form-data; boundary="[..], b"multipart/form-data", b"application/json", b"text/xml", b""] {
                let _ = run(j, vec![("Content-Type", ct), ("Cookie", j), ("Referer", j)], j);
            }
        }
    }
}
