//! SQL injection detection: a faithful safe-Rust port of libinjection's SQLi
//! detector (`src/libinjection_sqli.c`), BSD-3-Clause.
//!
//! The input is tokenized as SQL in up to five contexts (as-is, inside a
//! single-quoted string, inside a double-quoted string; ANSI or MySQL comment
//! rules), the tokens are folded down to at most [`MAX_TOKENS`] and their
//! type characters form a *fingerprint* that is looked up in a table of known
//! injection fingerprints.
//!
//! Behaviour, including quirks, is kept identical to the reference; the
//! differential test in `tests/sqli_differential.rs` checks this against the
//! C library.
//!
//! ---------------------------------------------------------------------------
//! Original work:
//!
//! Copyright (c) 2012-2016, Nick Galbreath
//! Copyright (c) 2017-2024, libinjection Contributors
//! All rights reserved.
//!
//! Redistribution and use in source and binary forms, with or without
//! modification, are permitted provided that the following conditions are
//! met:
//!
//! 1. Redistributions of source code must retain the above copyright
//!    notice, this list of conditions and the following disclaimer.
//!
//! 2. Redistributions in binary form must reproduce the above copyright
//!    notice, this list of conditions and the following disclaimer in the
//!    documentation and/or other materials provided with the distribution.
//!
//! 3. Neither the name of the copyright holder nor the names of its
//!    contributors may be used to endorse or promote products derived from
//!    this software without specific prior written permission.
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
//! ---------------------------------------------------------------------------

mod data;
mod fold;
mod lookup;
mod tokenizer;

pub use lookup::lookup_word;
pub use tokenizer::{Flags, State, Token, ty};

use lookup::cstrcasecmp;
use tokenizer::memmem_from;

/// Maximum number of tokens in a fingerprint
/// (C: `LIBINJECTION_SQLI_MAX_TOKENS`). The folding window, the token vector
/// and the fingerprint buffer are all sized from this one constant.
pub const MAX_TOKENS: usize = 5;

/// Size of a token's value buffer including the terminating NUL
/// (C: `LIBINJECTION_SQLI_TOKEN_SIZE`); values are truncated to
/// `TOKEN_SIZE - 1` bytes.
pub const TOKEN_SIZE: usize = 32;

/// Slots in the token vector: the window, one look-ahead token used to decide
/// the type of the last one, and two spare (C: `tokenvec[8]`). The
/// NUL-terminated fingerprint buffer has the same size (C: `fingerprint[8]`).
const TOKENVEC_SIZE: usize = MAX_TOKENS + 3;

/// The quoting context in which the input was recognised as SQLi.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Context {
    /// The input parsed as-is.
    AsIs,
    /// The input parsed as if it started inside a single-quoted string.
    SingleQuote,
    /// The input parsed as if it started inside a double-quoted string.
    DoubleQuote,
}

/// Which comment rules were in effect for the matching parse.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CommentMode {
    /// `--x` starts a comment, `#` is an operator.
    Ansi,
    /// `--x` is two unary minuses, `#` starts a comment.
    Mysql,
}

/// Result of a positive detection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SqliMatch {
    /// The matching fingerprint, e.g. `"s&1c"`.
    pub fingerprint: String,
    /// The context in which it matched.
    pub context: Context,
    /// The comment rules in effect for the matching parse.
    pub comment_mode: CommentMode,
}

/// The contexts tried by [`detect`], in order (C: `libinjection_is_sqli`).
const ANSI: Flags = Flags(Flags::QUOTE_NONE.0 | Flags::SQL_ANSI.0);
const MYSQL: Flags = Flags(Flags::QUOTE_NONE.0 | Flags::SQL_MYSQL.0);
const SINGLE_ANSI: Flags = Flags(Flags::QUOTE_SINGLE.0 | Flags::SQL_ANSI.0);
const SINGLE_MYSQL: Flags = Flags(Flags::QUOTE_SINGLE.0 | Flags::SQL_MYSQL.0);
const DOUBLE_MYSQL: Flags = Flags(Flags::QUOTE_DOUBLE.0 | Flags::SQL_MYSQL.0);

/// Length of a NUL-terminated buffer.
fn cstr(buf: &[u8]) -> &[u8] {
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    &buf[..end]
}

impl State<'_> {
    /// The fingerprint computed by the last [`State::compute_fingerprint`]
    /// (or [`State::is_sqli`]) call.
    pub fn fingerprint(&self) -> &[u8] {
        cstr(&self.fingerprint)
    }

    /// Reset, tokenize and fold with `flags`, and compute the fingerprint
    /// (C: `libinjection_sqli_fingerprint`).
    pub fn compute_fingerprint(&mut self, flags: Flags) -> &[u8] {
        self.reset(flags);
        let tlen = self.fold();

        // PHP backquote comment: a trailing, empty, unclosed backtick
        // bareword is turned into a comment.
        if tlen > 2 {
            let last = &mut self.tokenvec[tlen - 1];
            if last.kind == ty::BAREWORD
                && last.str_open == b'`'
                && last.len == 0
                && last.str_close == 0
            {
                last.kind = ty::COMMENT;
            }
        }

        for i in 0..tlen {
            self.fingerprint[i] = self.tokenvec[i].kind;
        }
        self.fingerprint[tlen] = 0;

        // An 'X' anywhere means the input could not be parsed consistently
        // (nested comments, MySQL conditional comments, ...): the whole
        // fingerprint becomes "X".
        if cstr(&self.fingerprint).contains(&ty::EVIL) {
            self.fingerprint[..=MAX_TOKENS].fill(0);
            self.tokenvec[0].val = [0; TOKEN_SIZE];
            self.fingerprint[0] = ty::EVIL;
            self.tokenvec[0].kind = ty::EVIL;
            self.tokenvec[0].val[0] = ty::EVIL;
            self.tokenvec[1].kind = 0;
        }

        cstr(&self.fingerprint)
    }

    /// Is the current fingerprint a known SQLi fingerprint that is not
    /// whitelisted? (C: `libinjection_sqli_check_fingerprint`.)
    pub fn check_fingerprint(&self) -> bool {
        self.blacklist() && self.not_whitelist()
    }

    /// C: `libinjection_sqli_blacklist`.
    fn blacklist(&self) -> bool {
        let fp = cstr(&self.fingerprint);
        if fp.is_empty() {
            return false;
        }
        // v1 table keys: '0' followed by the upper-cased fingerprint.
        let mut key = [0u8; TOKENVEC_SIZE + 1];
        key[0] = b'0';
        for (dst, &ch) in key[1..].iter_mut().zip(fp) {
            *dst = ch.to_ascii_uppercase();
        }
        lookup_word(&key[..fp.len() + 1]) == ty::FINGERPRINT
    }

    /// C: `libinjection_sqli_not_whitelist`. Called on a blacklisted
    /// fingerprint; returns `false` for the known false-positive shapes.
    fn not_whitelist(&self) -> bool {
        let fp = cstr(&self.fingerprint);
        let tlen = fp.len();
        let t = &self.tokenvec;

        if tlen > 1 && fp[tlen - 1] == ty::COMMENT {
            // 'sp_password' anywhere hides the statement from the MS audit
            // log: always SQLi.
            if memmem_from(self.s, 0, b"sp_password").is_some() {
                return true;
            }
        }

        match tlen {
            2 => {
                // Very small fingerprints are hard to tell from normal input.
                if fp[1] == ty::UNION {
                    // A literal "1 union" (exactly two raw tokens) is not
                    // SQLi; with folding or comments involved it is.
                    return self.stats_tokens != 2;
                }
                // A '#' comment: too many false positives.
                if t[1].val[0] == b'#' {
                    return false;
                }
                // For "nc" only /* comments count.
                if t[0].kind == ty::BAREWORD && t[1].kind == ty::COMMENT && t[1].val[0] != b'/' {
                    return false;
                }
                // "1c" ending in a /* comment is SQLi.
                if t[0].kind == ty::NUMBER && t[1].kind == ty::COMMENT && t[1].val[0] == b'/' {
                    return true;
                }
                // "1c": make sure the "1" really is a number followed by the
                // comment in the *original* string (base64-ish values such
                // as "1234-ABCDEF--" also yield "1c").
                if t[0].kind == ty::NUMBER && t[1].kind == ty::COMMENT {
                    if self.stats_tokens > 2 {
                        // Folding happened: highly likely SQLi.
                        return true;
                    }
                    // C reads `s[tokenvec[0].len]` (the token *length* used
                    // as an offset) into a signed char and tests `ch <= 32`,
                    // which also accepts bytes >= 0x80. A read past the end
                    // (not reachable from the reference call paths) sees 0.
                    let at = |i: usize| self.s.get(i).copied().unwrap_or(0);
                    let ch = at(t[0].len);
                    if ch <= 32 || ch >= 0x80 {
                        return true;
                    }
                    if ch == b'/' && at(t[0].len + 1) == b'*' {
                        return true;
                    }
                    if ch == b'-' && at(t[0].len + 1) == b'-' {
                        return true;
                    }
                    return false;
                }
                // Only flag "--" when the input ends with it: "1--" but not
                // "1-- foo".
                if t[1].len > 2 && t[1].val[0] == b'-' {
                    return false;
                }
                true
            }
            3 => {
                if fp == b"sos" || fp == b"s&s" {
                    // ...foo' + 'bar...: no opening quote, no closing quote.
                    // Anything else of this shape is not SQLi.
                    return t[0].str_open == 0
                        && t[2].str_close == 0
                        && t[0].str_close == t[2].str_open;
                } else if fp == b"s&n"
                    || fp == b"n&1"
                    || fp == b"1&1"
                    || fp == b"1&v"
                    || fp == b"1&s"
                {
                    // 'sexy and 17' is not SQLi, 'sexy and 17<18' is.
                    if self.stats_tokens == 3 {
                        return false;
                    }
                } else if t[1].kind == ty::KEYWORD {
                    // Only "INTO OUTFILE" / "INTO DUMPFILE" are treated as
                    // SQLi here.
                    if t[1].len < 5 || cstrcasecmp(b"INTO", &t[1].val[..4]) != 0 {
                        return false;
                    }
                }
                true
            }
            _ => true,
        }
    }

    /// Run the full detection (C: `libinjection_is_sqli`): try each context
    /// in the reference order and stop at the first match. On return
    /// [`State::fingerprint`] holds the fingerprint of the last context
    /// tried, matching or not.
    pub fn is_sqli(&mut self) -> bool {
        self.detect_context().is_some()
    }

    fn try_flags(&mut self, flags: Flags) -> bool {
        self.compute_fingerprint(flags);
        self.check_fingerprint()
    }

    /// MySQL comment rules are only retried when the ANSI parse saw a `--x`
    /// comment or a `#` (C: `reparse_as_mysql`).
    fn reparse_as_mysql(&self) -> bool {
        self.stats_comment_ddx != 0 || self.stats_comment_hash != 0
    }

    fn detect_context(&mut self) -> Option<(Context, CommentMode)> {
        let s = self.s;
        if s.is_empty() {
            return None;
        }

        // As-is.
        if self.try_flags(ANSI) {
            return Some((Context::AsIs, CommentMode::Ansi));
        } else if self.reparse_as_mysql() && self.try_flags(MYSQL) {
            return Some((Context::AsIs, CommentMode::Mysql));
        }

        // If the input has a single quote, pretend it started with one:
        // "1' = 1" is tested as "'1' = 1".
        if s.contains(&b'\'') {
            if self.try_flags(SINGLE_ANSI) {
                return Some((Context::SingleQuote, CommentMode::Ansi));
            } else if self.reparse_as_mysql() && self.try_flags(SINGLE_MYSQL) {
                return Some((Context::SingleQuote, CommentMode::Mysql));
            }
        }

        // Same with a double quote (MySQL rules only, as in the reference).
        if s.contains(&b'"') && self.try_flags(DOUBLE_MYSQL) {
            return Some((Context::DoubleQuote, CommentMode::Mysql));
        }

        None
    }
}

/// Detect SQL injection in `input` (raw bytes; no decoding is applied).
///
/// Faithful libinjection behaviour: tries the same contexts in the same
/// order and reports the first matching fingerprint.
pub fn detect(input: &[u8]) -> Option<SqliMatch> {
    let mut state = State::new(input, Flags::NONE);
    let (context, comment_mode) = state.detect_context()?;
    Some(SqliMatch {
        fingerprint: String::from_utf8_lossy(state.fingerprint()).into_owned(),
        context,
        comment_mode,
    })
}

/// Tokenize `input` with `flags` and return every token, unfolded
/// (what `testdriver.c` prints for `test-tokens-*`).
pub fn tokenize(input: &[u8], flags: Flags) -> Vec<Token> {
    let mut state = State::new(input, flags);
    let mut out = Vec::new();
    while state.tokenize() {
        out.push(*state.current());
    }
    out
}

/// Tokenize and fold `input` with `flags` and return the folded tokens
/// (what `testdriver.c` prints for `test-folding-*`).
pub fn fold(input: &[u8], flags: Flags) -> Vec<Token> {
    let mut state = State::new(input, flags);
    let n = state.fold();
    (0..n).filter_map(|i| state.token(i).copied()).collect()
}

/// The fingerprint of `input` in the single context given by `flags`
/// (C: `libinjection_sqli_fingerprint`), whether or not it is SQLi.
pub fn fingerprint(input: &[u8], flags: Flags) -> String {
    let mut state = State::new(input, flags);
    String::from_utf8_lossy(state.compute_fingerprint(flags)).into_owned()
}
