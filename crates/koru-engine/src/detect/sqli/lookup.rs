//! Keyword / fingerprint lookup (C: `cstrcasecmp`, `bsearch_keyword_type`).

use super::data::SQL_KEYWORDS;

/// Port of the C `cstrcasecmp(a, b, n)`.
///
/// `a` is an upper-case table word (the C side is a NUL-terminated string; the
/// end of the slice stands in for the terminator), `b` is arbitrary memory of
/// length `n == b.len()`. Only `a-z` in `b` are upper-cased. The difference is
/// computed on *signed* chars, as on the reference platform, so bytes >= 0x80
/// in `b` compare below every ASCII character.
pub(super) fn cstrcasecmp(a: &[u8], b: &[u8]) -> i32 {
    for (i, &raw) in b.iter().enumerate() {
        let cb = if raw.is_ascii_lowercase() {
            raw - 0x20
        } else {
            raw
        };
        let ca = a.get(i).copied().unwrap_or(0);
        if ca != cb {
            return i32::from(ca as i8) - i32::from(cb as i8);
        } else if ca == 0 {
            // Both hit a NUL before `n` bytes were consumed.
            return -1;
        }
    }
    if a.len() == b.len() { 0 } else { 1 }
}

/// Port of `bsearch_keyword_type`: O(log n) search of the static table.
/// Returns the type character, or 0 (`CHAR_NULL`) when the key is absent.
pub fn lookup_word(key: &[u8]) -> u8 {
    let mut left = 0usize;
    let mut right = SQL_KEYWORDS.len() - 1;
    while left < right {
        let pos = (left + right) >> 1;
        if cstrcasecmp(SQL_KEYWORDS[pos].0, key) < 0 {
            left = pos + 1;
        } else {
            right = pos;
        }
    }
    if left == right && cstrcasecmp(SQL_KEYWORDS[left].0, key) == 0 {
        SQL_KEYWORDS[left].1
    } else {
        0
    }
}
