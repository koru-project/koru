//! Small byte-string helpers shared by the detectors.

use crate::{Category, Hit, Severity};

pub fn hit(category: Category, severity: Severity, message: impl Into<String>) -> Option<Hit> {
    Some(Hit { category, severity, message: message.into() })
}

pub fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return None;
    }
    memchr::memmem::find(haystack, needle)
}

/// A fixed set of phrases searched in one pass, ignoring ASCII case.
pub struct PhraseSet {
    automaton: aho_corasick::AhoCorasick,
    phrases: &'static [&'static str],
}

impl PhraseSet {
    pub fn new(phrases: &'static [&'static str]) -> Self {
        let automaton = aho_corasick::AhoCorasick::builder()
            .ascii_case_insensitive(true)
            .build(phrases)
            .unwrap_or_else(|e| panic!("invalid phrase set: {e}"));
        Self { automaton, phrases }
    }

    /// The phrase that occurs earliest in `haystack`.
    pub fn first(&self, haystack: &[u8]) -> Option<&'static str> {
        self.automaton.find(haystack).map(|m| self.phrases[m.pattern().as_usize()])
    }

    /// The leftmost phrase found, with its position.
    pub fn first_at(&self, haystack: &[u8]) -> Option<(usize, &'static str)> {
        self.automaton.find(haystack).map(|m| (m.start(), self.phrases[m.pattern().as_usize()]))
    }

    /// Every occurrence of every phrase, overlapping ones included.
    pub fn all<'h>(&'h self, haystack: &'h [u8]) -> impl Iterator<Item = (usize, &'static str)> + 'h {
        self.automaton.find_overlapping_iter(haystack).map(|m| (m.start(), self.phrases[m.pattern().as_usize()]))
    }

    /// Build from the non-comment lines of an embedded word list.
    pub fn from_list(text: &'static str) -> Self {
        let lines: Vec<&'static str> = text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')).collect();
        Self::new(Box::leak(lines.into_boxed_slice()))
    }

    pub fn any(&self, haystack: &[u8]) -> bool {
        self.automaton.is_match(haystack)
    }

    /// How many different phrases occur.
    pub fn distinct(&self, haystack: &[u8]) -> usize {
        let mut seen = vec![false; self.phrases.len()];
        let mut n = 0;
        for m in self.automaton.find_overlapping_iter(haystack) {
            let i = m.pattern().as_usize();
            if !seen[i] {
                seen[i] = true;
                n += 1;
            }
        }
        n
    }
}

pub fn has(haystack: &[u8], needle: &str) -> bool {
    find(haystack, needle.as_bytes()).is_some()
}

/// The first of `needles` found in `haystack`.
pub fn first_of<'n>(haystack: &[u8], needles: &[&'n str]) -> Option<&'n str> {
    needles.iter().copied().find(|n| has(haystack, n))
}

pub fn count_of(haystack: &[u8], needles: &[&str]) -> usize {
    needles.iter().filter(|n| has(haystack, n)).count()
}

pub fn is_word(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// Find `needle` where it is not part of a longer identifier.
pub fn find_word(haystack: &[u8], needle: &str) -> Option<usize> {
    let n = needle.as_bytes();
    let mut from = 0;
    while let Some(i) = find(&haystack[from..], n) {
        let at = from + i;
        let before_ok = at == 0 || !is_word(haystack[at - 1]);
        let after_ok = haystack.get(at + n.len()).is_none_or(|b| !is_word(*b));
        if before_ok && after_ok {
            return Some(at);
        }
        from = at + 1;
    }
    None
}

pub fn has_word(haystack: &[u8], needle: &str) -> bool {
    find_word(haystack, needle).is_some()
}

/// `name` followed, after optional spaces, by `(`: a call.
pub fn find_call(haystack: &[u8], name: &str) -> Option<usize> {
    let n = name.as_bytes();
    let mut from = 0;
    while let Some(i) = find(&haystack[from..], n) {
        let at = from + i;
        let before_ok = at == 0 || !is_word(haystack[at - 1]);
        let rest = &haystack[at + n.len()..];
        let ws = rest.iter().take_while(|b| b.is_ascii_whitespace()).count();
        if before_ok && rest.get(ws) == Some(&b'(') {
            return Some(at);
        }
        from = at + 1;
    }
    None
}

/// A short printable excerpt for finding messages.
pub fn excerpt(bytes: &[u8]) -> String {
    let s = String::from_utf8_lossy(&bytes[..bytes.len().min(60)]);
    s.chars().flat_map(char::escape_debug).collect()
}
