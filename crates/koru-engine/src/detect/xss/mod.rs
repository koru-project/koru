//! Cross-site scripting detection: a port of libinjection's XSS detector
//! (`libinjection_xss.c` and `libinjection_html5.c`) to safe Rust.
//!
//! The original is distributed under the BSD 3-Clause license:
//!
//! ```text
//! Copyright (c) 2012-2016, Nick Galbreath
//! Copyright (c) 2017-2024, libinjection Contributors
//! All rights reserved.
//!
//! Redistribution and use in source and binary forms, with or without
//! modification, are permitted provided that the following conditions are
//! met:
//!
//! 1. Redistributions of source code must retain the above copyright
//! notice, this list of conditions and the following disclaimer.
//!
//! 2. Redistributions in binary form must reproduce the above copyright
//! notice, this list of conditions and the following disclaimer in the
//! documentation and/or other materials provided with the distribution.
//!
//! 3. Neither the name of the copyright holder nor the names of its
//! contributors may be used to endorse or promote products derived from
//! this software without specific prior written permission.
//!
//! THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
//! "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
//! LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR
//! A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
//! HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
//! SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT
//! LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
//! DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
//! THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
//! (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
//! OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
//!
//! https://github.com/libinjection/libinjection
//! http://opensource.org/licenses/BSD-3-Clause
//! ```
//!
//! # Behaviour
//!
//! The port is deliberately faithful, quirks included: the same contexts are
//! tried in the same order and the verdict is the same as
//! `libinjection_xss()` / `libinjection_is_xss()` for every input. Inputs are
//! byte slices; they are never assumed to be UTF-8 and may contain NUL bytes.
//!
//! The C API returns a three-state result (false / true / error). The error
//! state can only arise there from NULL pointers or a corrupted tokenizer
//! struct, neither of which exists in safe Rust. The tokenizer still carries
//! the check; should it ever fire, the input is reported as a detection with
//! [`Reason::ParserError`], never as benign.

pub mod html5;
pub mod tables;

pub use html5::{Context, Token, TokenType, Tokenizer};
pub use tables::AttributeKind;

use tables::{BLACK_ATTR_EVENTS, BLACK_ATTRS, BLACK_TAGS};

/// Why an input was judged dangerous, for explainable findings.
///
/// Names carried in the variants are the raw token bytes converted lossily
/// to UTF-8 (they can contain NULs and replacement characters).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Reason {
    /// A `<!DOCTYPE` declaration.
    Doctype,
    /// A blacklisted opening tag (`<script`, `<iframe`, anything starting
    /// with `svg` or `xsl`, ...). Carries the tag name as written.
    Tag(String),
    /// An always-banned attribute that has a value: an `on*` event handler,
    /// `xmlns*`/`xlink*`, `dataformatas`, `datasrc`. Carries the attribute
    /// name as written.
    Attribute(String),
    /// A URL-taking attribute (`href`, `src`, `action`, ...) whose value,
    /// after entity decoding, starts with a dangerous scheme. Carries the
    /// matched prefix in lower case: `data`, `view-source`, `java` (which
    /// covers `javascript:`) or `vbscript`.
    UrlScheme(String),
    /// A `style` or `filter` attribute with a value.
    Style,
    /// An attribute whose value names another attribute (SVG
    /// `attributeName`), where that named attribute is itself blacklisted.
    /// Carries the value as written.
    IndirectAttribute(String),
    /// A suspicious comment or processing instruction: contains a back
    /// quote, is an IE conditional comment (`[if`), or starts with `xml`,
    /// `import` or `entity`.
    Comment,
    /// The tokenizer reported an internal error (`LIBINJECTION_RESULT_ERROR`
    /// in the C source). Unreachable as far as we know; reported as a
    /// detection so that it can never be mistaken for a benign verdict.
    ParserError,
}

/// A positive verdict: the context in which the input is dangerous and why.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct XssMatch {
    pub context: Context,
    pub reason: Reason,
}

/// Faithful libinjection behaviour (`libinjection_xss`): tries every context
/// in the reference order and returns the first match.
pub fn detect(input: &[u8]) -> Option<XssMatch> {
    Context::ALL
        .into_iter()
        .find_map(|context| detect_in(input, context))
}

/// Single-context check, mirroring `libinjection_is_xss(s, len, flags)`.
pub fn detect_in(input: &[u8], context: Context) -> Option<XssMatch> {
    is_xss(input, context).map(|reason| XssMatch { context, reason })
}

fn lossy(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// `libinjection_is_xss`.
fn is_xss(input: &[u8], context: Context) -> Option<Reason> {
    let mut h5 = Tokenizer::new(input, context);
    let mut attr = AttributeKind::None;
    let mut attr_name: &[u8] = &[];

    while let Some(token) = h5.next_token() {
        if token.kind != TokenType::AttrValue {
            attr = AttributeKind::None;
        }

        match token.kind {
            TokenType::Doctype => return Some(Reason::Doctype),
            TokenType::TagNameOpen => {
                if is_black_tag(token.bytes) {
                    return Some(Reason::Tag(lossy(token.bytes)));
                }
            }
            TokenType::AttrName => {
                attr = is_black_attr(token.bytes);
                attr_name = token.bytes;
            }
            TokenType::AttrValue => {
                // The C source has a disabled check here that would flag any
                // '<' inside an attribute value (IE6-8 reparsing,
                // html5sec.org #102). It is disabled there, so it is not
                // ported.
                match attr {
                    AttributeKind::None => {}
                    AttributeKind::Black => return Some(Reason::Attribute(lossy(attr_name))),
                    AttributeKind::Url => {
                        if let Some(scheme) = is_black_url(token.bytes) {
                            return Some(Reason::UrlScheme(scheme.to_ascii_lowercase()));
                        }
                    }
                    AttributeKind::Style => return Some(Reason::Style),
                    AttributeKind::Indirect => {
                        // an attribute name is specified in a _value_
                        if is_black_attr(token.bytes) != AttributeKind::None {
                            return Some(Reason::IndirectAttribute(lossy(token.bytes)));
                        }
                    }
                }
                attr = AttributeKind::None;
            }
            TokenType::TagComment if is_black_comment(token.bytes) => {
                return Some(Reason::Comment);
            }
            _ => {}
        }
    }

    if h5.is_error() {
        return Some(Reason::ParserError);
    }
    None
}

/// The `TAG_COMMENT` branch of `libinjection_is_xss`.
fn is_black_comment(s: &[u8]) -> bool {
    // IE uses a "`" as a tag ending char
    if s.contains(&b'`') {
        return true;
    }

    // IE conditional comment
    if s.len() > 3
        && let [a, b, c, ..] = *s
    {
        if a == b'[' && b.eq_ignore_ascii_case(&b'i') && c.eq_ignore_ascii_case(&b'f') {
            return true;
        }
        if a.eq_ignore_ascii_case(&b'x')
            && b.eq_ignore_ascii_case(&b'm')
            && c.eq_ignore_ascii_case(&b'l')
        {
            return true;
        }
    }

    // IE <?import pseudo-tag, XML Entity definition
    if s.len() > 5
        && let Some(head) = s.get(..6)
        && (cstrcasecmp_with_null(b"IMPORT", head) || cstrcasecmp_with_null(b"ENTITY", head))
    {
        return true;
    }
    false
}

/// `cstrcasecmp_with_null(a, b, n) == 0`, with `n == b.len()`.
///
/// `a` is an upper-case table entry, `b` is input. NUL bytes in `b` are
/// skipped, ASCII lower-case letters in `b` are upper-cased, and the result
/// is true only if what remains equals `a` exactly.
fn cstrcasecmp_with_null(a: &[u8], b: &[u8]) -> bool {
    let mut ai = 0;
    for &raw in b {
        if raw == 0 {
            continue;
        }
        // Reading past the end of `a` yields the C string's terminating NUL,
        // which can never equal `raw` (non-zero here).
        let ca = a.get(ai).copied().unwrap_or(0);
        ai += 1;
        let cb = if raw.is_ascii_lowercase() {
            raw - 0x20
        } else {
            raw
        };
        if ca != cb {
            return false;
        }
    }
    ai == a.len()
}

fn hex_value(ch: u8) -> Option<u32> {
    match ch {
        b'0'..=b'9' => Some(u32::from(ch - b'0')),
        b'a'..=b'f' => Some(u32::from(ch - b'a') + 10),
        b'A'..=b'F' => Some(u32::from(ch - b'A') + 10),
        _ => None,
    }
}

/// Largest code point value `html_decode_char_at` accumulates before giving
/// up and returning a literal `&`.
const DECODE_LIMIT: u32 = 0x0010_00FF;

/// `html_decode_char_at`: decodes one character at the start of `src`,
/// returning `(value, bytes consumed)`.
///
/// Numeric character references are decoded, with or without the trailing
/// `;`. Named references are not, except `&Tab;` and `&NewLine;` (exact
/// case, `;` required). `src` must not be empty; if it is, `(0, 0)` is
/// returned, which callers never rely on.
fn html_decode_char_at(src: &[u8]) -> (u32, usize) {
    let Some(&first) = src.first() else {
        return (0, 0);
    };
    let len = src.len();
    const AMP: (u32, usize) = (b'&' as u32, 1);

    let (Some(&second), Some(&third)) = (src.get(1), src.get(2)) else {
        // len < 3
        return (u32::from(first), 1);
    };
    let hex_prefix = third == b'x' || third == b'X';
    if first != b'&' || (hex_prefix && len < 4) {
        return (u32::from(first), 1);
    }

    if second != b'#' {
        if src.starts_with(b"&Tab;") {
            return (9, 5);
        }
        if src.starts_with(b"&NewLine;") {
            return (10, 9);
        }
        return AMP;
    }

    if hex_prefix {
        let Some(mut val) = src.get(3).copied().and_then(hex_value) else {
            // degenerate case '&#[?]'
            return AMP;
        };
        let mut i = 4;
        while let Some(&ch) = src.get(i) {
            if ch == b';' {
                return (val, i + 1);
            }
            let Some(digit) = hex_value(ch) else {
                return (val, i);
            };
            val = val * 16 + digit;
            if val > DECODE_LIMIT {
                return AMP;
            }
            i += 1;
        }
        (val, i)
    } else {
        if !third.is_ascii_digit() {
            return AMP;
        }
        let mut val = u32::from(third - b'0');
        let mut i = 3;
        while let Some(&ch) = src.get(i) {
            if ch == b';' {
                return (val, i + 1);
            }
            if !ch.is_ascii_digit() {
                return (val, i);
            }
            val = val * 10 + u32::from(ch - b'0');
            if val > DECODE_LIMIT {
                return AMP;
            }
            i += 1;
        }
        (val, i)
    }
}

/// `htmlencode_startswith`: does the HTML-encoded byte string `b` start with
/// the upper-case prefix `a`, case-insensitively?
///
/// Leading characters `<= 32` are ignored, as are NUL, TAB, LF and CR
/// anywhere (browsers strip those from URLs).
fn htmlencode_startswith(a: &[u8], b: &[u8]) -> bool {
    let mut ai = 0;
    let mut rest = b;
    let mut first = true;
    while !rest.is_empty() {
        let Some(&expected) = a.get(ai) else {
            return true;
        };
        let (cb, consumed) = html_decode_char_at(rest);
        // `consumed` is at least 1 for a non-empty input; `max` guards the
        // loop against any future change breaking that.
        rest = rest.get(consumed.max(1)..).unwrap_or(&[]);

        if first && cb <= 32 {
            // ignore all leading whitespace and control characters
            continue;
        }
        first = false;

        if cb == 0 || cb == 9 || cb == 10 || cb == 13 {
            // ignore nulls; browsers strip TAB, LF and CR anywhere in a URL
            continue;
        }

        if cb > 255 {
            // a reference above 0xFF is no ASCII letter
            return false;
        }

        let cb = if (u32::from(b'a')..=u32::from(b'z')).contains(&cb) {
            cb - 0x20
        } else {
            cb
        };
        if u32::from(expected) != cb {
            return false;
        }
        ai += 1;
    }
    ai == a.len()
}

/// `is_black_tag`.
fn is_black_tag(s: &[u8]) -> bool {
    let [a, b, c, ..] = *s else {
        // len < 3
        return false;
    };

    if BLACK_TAGS
        .iter()
        .any(|black| cstrcasecmp_with_null(black.as_bytes(), s))
    {
        return true;
    }

    // anything SVG related
    if a.eq_ignore_ascii_case(&b's')
        && b.eq_ignore_ascii_case(&b'v')
        && c.eq_ignore_ascii_case(&b'g')
    {
        return true;
    }

    // anything XSL(t) related
    if a.eq_ignore_ascii_case(&b'x')
        && b.eq_ignore_ascii_case(&b's')
        && c.eq_ignore_ascii_case(&b'l')
    {
        return true;
    }

    false
}

/// `is_black_attr`.
fn is_black_attr(s: &[u8]) -> AttributeKind {
    if s.len() < 2 {
        return AttributeKind::None;
    }

    if s.len() >= 5 {
        // JavaScript on.* event handlers
        if let [o, n, without_on @ ..] = s
            && o.eq_ignore_ascii_case(&b'o')
            && n.eq_ignore_ascii_case(&b'n')
        {
            for black in &BLACK_ATTR_EVENTS {
                // Compare at most the event name's length: a prefix
                // match, so "onloadfoo" is caught by "LOAD".
                let max_len = without_on.len().min(black.len());
                let head = without_on.get(..max_len).unwrap_or(without_on);
                if cstrcasecmp_with_null(black.as_bytes(), head) {
                    return AttributeKind::Black;
                }
            }
        }

        // XMLNS can be used to create arbitrary tags
        if let Some(head) = s.get(..5)
            && (cstrcasecmp_with_null(b"XMLNS", head) || cstrcasecmp_with_null(b"XLINK", head))
        {
            return AttributeKind::Black;
        }
    }

    for (name, kind) in &BLACK_ATTRS {
        if cstrcasecmp_with_null(name.as_bytes(), s) {
            return *kind;
        }
    }

    AttributeKind::None
}

/// `is_black_url`: returns the matched scheme prefix, if any.
fn is_black_url(s: &[u8]) -> Option<&'static str> {
    // covers JAVA, JAVASCRIPT, + colon; VBSCRIPT is obsolete but an
    // interesting signal. Order as in the C source.
    const SCHEMES: [&str; 4] = ["DATA", "VIEW-SOURCE", "JAVA", "VBSCRIPT"];

    // Skip whitespace. The C code tests a *signed* char with
    // `*s <= 32 || *s >= 127`, so every byte >= 0x80 is negative and is
    // skipped too (intentional: non-ASCII whitespace, ignored EUC-JP bytes).
    let skip = s.iter().take_while(|&&c| c <= 32 || c >= 127).count();
    let s = s.get(skip..).unwrap_or(&[]);

    SCHEMES
        .into_iter()
        .find(|scheme| htmlencode_startswith(scheme.as_bytes(), s))
}
