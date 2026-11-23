//! Lenient parser for raw HTTP/1.x request bytes.
//!
//! Used by `koru inspect` and `koru bench` to feed captured requests to the
//! engine without a network round trip. It accepts what attack samples
//! contain (bare LF line endings, wrong Content-Length, odd methods) rather
//! than rejecting them: a WAF has to look at malformed requests too.

use crate::Request;

/// An owned request parsed from raw bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawRequest {
    pub method: String,
    pub target: Vec<u8>,
    pub version: String,
    pub headers: Vec<(String, Vec<u8>)>,
    pub body: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParseError {
    Empty,
    BadRequestLine,
}

impl std::fmt::Display for ParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Empty => f.write_str("empty request"),
            Self::BadRequestLine => f.write_str("malformed request line"),
        }
    }
}

impl std::error::Error for ParseError {}

impl RawRequest {
    pub fn parse(data: &[u8]) -> Result<Self, ParseError> {
        let (head, body) = split_head(data);
        let mut lines = head.split(|&b| b == b'\n').map(strip_cr);

        let line = lines.find(|l| !l.is_empty()).ok_or(ParseError::Empty)?;
        let mut parts = line.splitn(2, |&b| b == b' ');
        let method = parts.next().filter(|m| !m.is_empty()).ok_or(ParseError::BadRequestLine)?;
        let rest = parts.next().ok_or(ParseError::BadRequestLine)?;
        // The target may itself contain spaces in malformed requests; the
        // version is whatever follows the last space, if it looks like one.
        let (target, version) = match rest.iter().rposition(|&b| b == b' ') {
            Some(i) if rest[i + 1..].starts_with(b"HTTP/") => (&rest[..i], &rest[i + 1..]),
            _ => (rest, &b""[..]),
        };

        let mut headers: Vec<(String, Vec<u8>)> = Vec::new();
        for l in lines {
            if l.is_empty() {
                continue;
            }
            // Obsolete line folding: continuation of the previous header.
            if (l[0] == b' ' || l[0] == b'\t') && !headers.is_empty() {
                if let Some(last) = headers.last_mut() {
                    last.1.push(b' ');
                    last.1.extend_from_slice(l.trim_ascii());
                }
                continue;
            }
            match l.iter().position(|&b| b == b':') {
                Some(i) => headers.push((
                    String::from_utf8_lossy(l[..i].trim_ascii()).into_owned(),
                    l[i + 1..].trim_ascii().to_vec(),
                )),
                None => headers.push((String::from_utf8_lossy(l).into_owned(), Vec::new())),
            }
        }

        let chunked = headers.iter().any(|(n, v)| {
            n.eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().windows(7).any(|w| w == b"chunked")
        });
        let body = if chunked { dechunk(body).unwrap_or_else(|| body.to_vec()) } else { body.to_vec() };

        Ok(Self {
            method: String::from_utf8_lossy(method).into_owned(),
            target: target.to_vec(),
            version: String::from_utf8_lossy(version).into_owned(),
            headers,
            body,
        })
    }

    pub fn view(&self) -> Request<'_> {
        Request {
            method: &self.method,
            target: &self.target,
            headers: self.headers.iter().map(|(n, v)| (n.as_str(), v.as_slice())).collect(),
            body: &self.body,
        }
    }
}

fn strip_cr(l: &[u8]) -> &[u8] {
    l.strip_suffix(b"\r").unwrap_or(l)
}

/// Split at the first blank line, accepting CRLF or bare LF.
fn split_head(data: &[u8]) -> (&[u8], &[u8]) {
    let mut i = 0;
    while let Some(nl) = data[i..].iter().position(|&b| b == b'\n') {
        let after = i + nl + 1;
        if data[after..].starts_with(b"\r\n") {
            return (&data[..after], &data[after + 2..]);
        }
        if data[after..].starts_with(b"\n") {
            return (&data[..after], &data[after + 1..]);
        }
        i = after;
    }
    (data, &[])
}

/// Decode a chunked body. Returns `None` if the framing is not valid, in
/// which case the caller keeps the bytes as they are.
fn dechunk(mut data: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let nl = data.iter().position(|&b| b == b'\n')?;
        let line = strip_cr(&data[..nl]);
        let size_part = line.split(|&b| b == b';').next()?.trim_ascii();
        let size = usize::from_str_radix(std::str::from_utf8(size_part).ok()?, 16).ok()?;
        data = &data[nl + 1..];
        if size == 0 {
            return Some(out);
        }
        if data.len() < size {
            return None;
        }
        out.extend_from_slice(&data[..size]);
        data = &data[size..];
        data = data.strip_prefix(b"\r\n").or_else(|| data.strip_prefix(b"\n")).unwrap_or(data);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_simple_get() {
        let r = RawRequest::parse(b"GET /a?b=1 HTTP/1.1\r\nHost: x\r\nX-A:  v \r\n\r\n").unwrap();
        assert_eq!(r.method, "GET");
        assert_eq!(r.target, b"/a?b=1");
        assert_eq!(r.version, "HTTP/1.1");
        assert_eq!(r.headers, vec![("Host".into(), b"x".to_vec()), ("X-A".into(), b"v".to_vec())]);
        assert!(r.body.is_empty());
    }

    #[test]
    fn body_is_everything_after_blank_line() {
        let r = RawRequest::parse(b"POST / HTTP/1.1\r\nContent-Length: 999\r\n\r\na=1\r\n\r\nb").unwrap();
        assert_eq!(r.body, b"a=1\r\n\r\nb");
    }

    #[test]
    fn accepts_bare_lf_and_spaces_in_target() {
        let r = RawRequest::parse(b"GET /a b HTTP/1.0\nHost: x\n\nbody").unwrap();
        assert_eq!(r.target, b"/a b");
        assert_eq!(r.version, "HTTP/1.0");
        assert_eq!(r.body, b"body");
    }

    #[test]
    fn missing_version_keeps_whole_target() {
        let r = RawRequest::parse(b"GET /a b\r\n\r\n").unwrap();
        assert_eq!(r.target, b"/a b");
        assert_eq!(r.version, "");
    }

    #[test]
    fn folds_continuation_lines() {
        let r = RawRequest::parse(b"GET / HTTP/1.1\r\nX: a\r\n  b\r\n\r\n").unwrap();
        assert_eq!(r.headers[0].1, b"a b");
    }

    #[test]
    fn decodes_chunked_and_falls_back_when_invalid() {
        let r = RawRequest::parse(b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2;x=y\r\nde\r\n0\r\n\r\n").unwrap();
        assert_eq!(r.body, b"abcde");
        let r = RawRequest::parse(b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\nnot chunked").unwrap();
        assert_eq!(r.body, b"not chunked");
    }

    #[test]
    fn rejects_empty_and_methodless() {
        assert_eq!(RawRequest::parse(b""), Err(ParseError::Empty));
        assert_eq!(RawRequest::parse(b"\r\n\r\n"), Err(ParseError::Empty));
        assert_eq!(RawRequest::parse(b"GET\r\n\r\n"), Err(ParseError::BadRequestLine));
    }
}
