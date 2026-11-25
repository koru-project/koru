//! `substitute` on proxied answers: texts replaced in what an upstream
//! sends, as nginx's `sub_filter` and Caddy's `replace` do.
//!
//! The body streams through: each piece is passed on as soon as nothing in
//! it can be the start of a text still to replace, and at most one text's
//! length is held back across pieces, so a match split between two pieces
//! is still found. Nothing is buffered whole.

use aho_corasick::{AhoCorasick, MatchKind};
use bytes::Bytes;

/// The replacements for one answer.
pub struct Rewriter {
    finder: AhoCorasick,
    with: Vec<Vec<u8>>,
    /// Each text replaced once (its first occurrence), or every time.
    all: bool,
    done: Vec<bool>,
    longest: usize,
    carry: Vec<u8>,
}

impl Rewriter {
    /// `pairs`: the text to find and what to put in its place.
    pub fn new(pairs: Vec<(Vec<u8>, Vec<u8>)>, all: bool) -> Option<Self> {
        if pairs.is_empty() {
            return None;
        }
        let longest = pairs.iter().map(|(f, _)| f.len()).max().unwrap_or(1).max(1);
        let finder = AhoCorasick::builder().match_kind(MatchKind::LeftmostFirst).build(pairs.iter().map(|(f, _)| f)).ok()?;
        let n = pairs.len();
        Some(Self { finder, with: pairs.into_iter().map(|(_, w)| w).collect(), all, done: vec![false; n], longest, carry: Vec::new() })
    }

    /// Whether every text has been replaced and nothing more can change.
    fn finished(&self) -> bool {
        !self.all && self.done.iter().all(|d| *d)
    }

    /// One piece of the body in, what may be sent now out. At the end, all
    /// that was held back.
    pub fn feed(&mut self, piece: &[u8], end: bool) -> Bytes {
        if self.finished() && self.carry.is_empty() {
            return Bytes::copy_from_slice(piece);
        }
        let mut buf = std::mem::take(&mut self.carry);
        buf.extend_from_slice(piece);
        // Where a match may still begin and run on into the next piece.
        let safe = if end { buf.len() } else { buf.len().saturating_sub(self.longest - 1) };
        let mut out = Vec::with_capacity(buf.len());
        let mut pos = 0;
        for m in self.finder.find_iter(&buf) {
            if m.start() >= safe {
                break;
            }
            let i = m.pattern().as_usize();
            if !self.all && self.done[i] {
                continue;
            }
            out.extend_from_slice(&buf[pos..m.start()]);
            out.extend_from_slice(&self.with[i]);
            pos = m.end();
            self.done[i] = true;
        }
        let keep_from = pos.max(safe);
        out.extend_from_slice(&buf[pos..keep_from]);
        self.carry = buf[keep_from..].to_vec();
        Bytes::from(out)
    }
}

/// Whether an answer of this `Content-Type` is rewritten: its media type
/// is one of `types` (`text/html` unless set), `*` for any.
pub fn rewrites(content_type: Option<&str>, types: &[String]) -> bool {
    let Some(kind) = content_type.map(|t| t.split(';').next().unwrap_or_default().trim().to_ascii_lowercase()) else { return false };
    types.iter().any(|t| t == "*" || *t == kind)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(pairs: &[(&str, &str)], all: bool, pieces: &[&str]) -> String {
        let mut r = Rewriter::new(pairs.iter().map(|(f, w)| (f.as_bytes().to_vec(), w.as_bytes().to_vec())).collect(), all).unwrap();
        let mut out = Vec::new();
        for (i, p) in pieces.iter().enumerate() {
            out.extend_from_slice(&r.feed(p.as_bytes(), i + 1 == pieces.len()));
        }
        String::from_utf8(out).unwrap()
    }

    #[test]
    fn replaces_once_or_every_time() {
        assert_eq!(run(&[("old", "new")], false, &["old and old"]), "new and old");
        assert_eq!(run(&[("old", "new")], true, &["old and old"]), "new and new");
        assert_eq!(run(&[("a", "1"), ("b", "2")], true, &["abcab"]), "12c12");
        assert_eq!(run(&[("x", "y")], true, &["nothing here"]), "nothing here");
    }

    #[test]
    fn matches_split_between_pieces() {
        let pieces = ["<p>http://inter", "nal.example/a and http://internal.ex", "ample/b</p>"];
        assert_eq!(run(&[("http://internal.example", "https://example.com")], true, &pieces), "<p>https://example.com/a and https://example.com/b</p>");
        // One byte at a time.
        let text = "__NONCE__ once, __NONCE__ twice";
        let bytes: Vec<String> = text.chars().map(|c| c.to_string()).collect();
        let refs: Vec<&str> = bytes.iter().map(String::as_str).collect();
        assert_eq!(run(&[("__NONCE__", "abc123")], true, &refs), "abc123 once, abc123 twice");
        // Nothing is lost when a piece ends with what only looks like a start.
        assert_eq!(run(&[("needle", "X")], true, &["hay nee", "dl", "e? no, needles"]), "hay X? no, Xs");
        assert_eq!(run(&[("needle", "X")], true, &["the end is nee"]), "the end is nee");
        assert_eq!(run(&[("needle", "X")], true, &["the end is nee", ""]), "the end is nee");
    }

    #[test]
    fn content_types() {
        let html = vec!["text/html".to_string()];
        assert!(rewrites(Some("text/html; charset=utf-8"), &html));
        assert!(rewrites(Some("Text/HTML"), &html));
        assert!(!rewrites(Some("application/json"), &html));
        assert!(!rewrites(None, &html));
        assert!(rewrites(Some("application/json"), &["*".to_string()]));
    }
}
