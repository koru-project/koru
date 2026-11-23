//! SQL tokenizer (C: the `parse_*` functions and `libinjection_sqli_tokenize`).
//!
//! Everything here works on bytes. Comments of the form "C: ..." point at the
//! reference behaviour being reproduced, including its quirks.

use super::data::{CHAR_PARSE_MAP, CharParser};
use super::lookup::lookup_word;
use super::{MAX_TOKENS, TOKEN_SIZE, TOKENVEC_SIZE};

/// Token type characters (C: `sqli_token_types`). These are the characters
/// that make up a fingerprint.
pub mod ty {
    pub const NONE: u8 = 0;
    pub const KEYWORD: u8 = b'k';
    pub const UNION: u8 = b'U';
    pub const GROUP: u8 = b'B';
    pub const EXPRESSION: u8 = b'E';
    pub const SQLTYPE: u8 = b't';
    pub const FUNCTION: u8 = b'f';
    pub const BAREWORD: u8 = b'n';
    pub const NUMBER: u8 = b'1';
    pub const VARIABLE: u8 = b'v';
    pub const STRING: u8 = b's';
    pub const OPERATOR: u8 = b'o';
    pub const LOGIC_OPERATOR: u8 = b'&';
    pub const COMMENT: u8 = b'c';
    pub const COLLATE: u8 = b'A';
    pub const LEFTPARENS: u8 = b'(';
    pub const RIGHTPARENS: u8 = b')';
    pub const LEFTBRACE: u8 = b'{';
    pub const RIGHTBRACE: u8 = b'}';
    pub const DOT: u8 = b'.';
    pub const COMMA: u8 = b',';
    pub const COLON: u8 = b':';
    pub const SEMICOLON: u8 = b';';
    pub const TSQL: u8 = b'T';
    pub const UNKNOWN: u8 = b'?';
    pub const EVIL: u8 = b'X';
    pub const FINGERPRINT: u8 = b'F';
    pub const BACKSLASH: u8 = b'\\';
}

/// Parsing flags (C: `enum sqli_flags`). Combine with `|`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Flags(pub u32);

impl Flags {
    pub const NONE: Flags = Flags(0);
    pub const QUOTE_NONE: Flags = Flags(1);
    pub const QUOTE_SINGLE: Flags = Flags(2);
    pub const QUOTE_DOUBLE: Flags = Flags(4);
    pub const SQL_ANSI: Flags = Flags(8);
    pub const SQL_MYSQL: Flags = Flags(16);

    pub const fn contains(self, other: Flags) -> bool {
        self.0 & other.0 != 0
    }
}

impl std::ops::BitOr for Flags {
    type Output = Flags;
    fn bitor(self, rhs: Flags) -> Flags {
        Flags(self.0 | rhs.0)
    }
}

/// One token (C: `struct libinjection_sqli_token`).
///
/// `val` is the fixed-size, NUL-terminated value buffer of the reference:
/// values longer than `TOKEN_SIZE - 1` bytes are truncated and `len` is the
/// truncated length.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Token {
    /// Offset of the token in the input.
    pub pos: usize,
    /// Length of the (possibly truncated) value.
    pub len: usize,
    /// For variables: number of leading `@` (1 or 2).
    pub count: i32,
    /// Type character, see [`ty`].
    pub kind: u8,
    /// Opening quote of a string, or 0.
    pub str_open: u8,
    /// Closing quote of a string, or 0 when unterminated.
    pub str_close: u8,
    /// Raw value buffer; prefer [`Token::value`].
    pub val: [u8; TOKEN_SIZE],
}

impl Token {
    pub const EMPTY: Token = Token {
        pos: 0,
        len: 0,
        count: 0,
        kind: 0,
        str_open: 0,
        str_close: 0,
        val: [0; TOKEN_SIZE],
    };

    /// The value as the first `len` bytes of the buffer.
    pub fn value(&self) -> &[u8] {
        &self.val[..self.len.min(TOKEN_SIZE - 1)]
    }

    /// The value as C sees it through `%s` / `strchr` / `strcmp`: up to the
    /// first NUL byte.
    pub fn cstr(&self) -> &[u8] {
        let end = self
            .val
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(TOKEN_SIZE - 1);
        &self.val[..end]
    }

    /// C: `st_assign_char`.
    fn assign_char(&mut self, kind: u8, pos: usize, value: u8) {
        self.kind = kind;
        self.pos = pos;
        self.len = 1;
        self.val[0] = value;
        self.val[1] = 0;
    }

    /// C: `st_assign`. `value` holds at least `len` bytes on every reference
    /// call path; a shorter slice is tolerated rather than trusted.
    pub(super) fn assign(&mut self, kind: u8, pos: usize, len: usize, value: &[u8]) {
        let last = if len < TOKEN_SIZE {
            len
        } else {
            TOKEN_SIZE - 1
        };
        self.kind = kind;
        self.pos = pos;
        self.len = last;
        let n = last.min(value.len());
        self.val[..n].copy_from_slice(&value[..n]);
        self.val[last] = 0;
    }

    /// Append the token in the format of the reference `testdriver.c`
    /// (`print_token`): type, space, value (with quotes / `@` for strings and
    /// variables), newline.
    pub fn write_testdriver(&self, out: &mut Vec<u8>) {
        out.push(self.kind);
        out.push(b' ');
        if self.kind == ty::VARIABLE {
            if self.count >= 1 {
                out.push(b'@');
            }
            if self.count == 2 {
                out.push(b'@');
            }
        }
        if self.kind == ty::STRING || self.kind == ty::VARIABLE {
            if self.str_open != 0 {
                out.push(self.str_open);
            }
            out.extend_from_slice(self.cstr());
            if self.str_close != 0 {
                out.push(self.str_close);
            }
        } else {
            out.extend_from_slice(self.cstr());
        }
        out.push(b'\n');
    }
}

/// Parser state for one input (C: `struct libinjection_sqli_state`).
#[derive(Clone, Debug)]
pub struct State<'a> {
    pub(super) s: &'a [u8],
    pub(super) flags: Flags,
    pub(super) pos: usize,
    /// `MAX_TOKENS` fingerprint slots plus look-ahead slots.
    pub(super) tokenvec: [Token; TOKENVEC_SIZE],
    /// Index into `tokenvec` of the token being produced.
    pub(super) current: usize,
    /// NUL-terminated fingerprint, as in C.
    pub(super) fingerprint: [u8; TOKENVEC_SIZE],
    pub(super) stats_comment_ddx: u32,
    pub(super) stats_comment_hash: u32,
    pub(super) stats_folds: u32,
    pub(super) stats_tokens: u32,
}

/// C: `strchr(accept, ch) != NULL`. `strchr` also matches the terminating
/// NUL, so a NUL byte is a member of every set.
#[inline]
fn in_set(accept: &[u8], ch: u8) -> bool {
    ch == 0 || accept.contains(&ch)
}

/// C: `strlenspn` over `s[from..]`.
fn strlenspn(s: &[u8], from: usize, accept: &[u8]) -> usize {
    let tail = s.get(from..).unwrap_or(&[]);
    tail.iter()
        .position(|&c| !in_set(accept, c))
        .unwrap_or(tail.len())
}

/// C: `strlencspn` over `s[from..]`.
fn strlencspn(s: &[u8], from: usize, reject: &[u8]) -> usize {
    let tail = s.get(from..).unwrap_or(&[]);
    tail.iter()
        .position(|&c| in_set(reject, c))
        .unwrap_or(tail.len())
}

/// C: `char_is_white`. Includes NUL and Latin-1 NBSP (0xA0).
#[inline]
fn char_is_white(ch: u8) -> bool {
    matches!(ch, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r' | 0xa0 | 0)
}

/// `memchr` over `s[from..]`, returning an absolute index.
fn memchr_from(s: &[u8], from: usize, c: u8) -> Option<usize> {
    s.get(from..)?
        .iter()
        .position(|&b| b == c)
        .map(|i| i + from)
}

/// C: `memchr2` over `s[from..from + len]`, returning an absolute index.
fn memchr2(s: &[u8], from: usize, len: usize, c0: u8, c1: u8) -> Option<usize> {
    let end = from.checked_add(len)?.min(s.len());
    let hay = s.get(from..end)?;
    hay.windows(2)
        .position(|w| w[0] == c0 && w[1] == c1)
        .map(|i| i + from)
}

/// C: `my_memmem` over `s[from..]`, returning an absolute index.
pub(super) fn memmem_from(s: &[u8], from: usize, needle: &[u8]) -> Option<usize> {
    let hay = s.get(from..)?;
    if needle.is_empty() || hay.len() < needle.len() {
        return None;
    }
    hay.windows(needle.len())
        .position(|w| w == needle)
        .map(|i| i + from)
}

/// C: `is_backslash_escaped(end, start)` with `end == qpos - 1`: is the byte
/// at `qpos` preceded by an odd number of backslashes (not looking before
/// `start`)?
fn is_backslash_escaped(s: &[u8], qpos: usize, start: usize) -> bool {
    let mut n = 0usize;
    let mut i = qpos;
    while i > start && s.get(i - 1) == Some(&b'\\') {
        n += 1;
        i -= 1;
    }
    n & 1 == 1
}

/// Characters that end a bare word (C: `parse_word`). NUL is implied.
const WORD_STOP: &[u8] = b" []{}<>:\\?=@!#~+-*/&|^%(),';\t\n\x0b\x0c\r\"\xa0";
/// Characters that end a variable name (C: `parse_var`). NUL is implied;
/// note 0xA0 is *not* in this set.
const VAR_STOP: &[u8] = b" <>:\\?=@!#~+-*/&|^%(),';\t\n\x0b\x0c\r'`\"";
const HEX_DIGITS: &[u8] = b"0123456789ABCDEFabcdef";
const BIN_DIGITS: &[u8] = b"01";

impl<'a> State<'a> {
    /// C: `libinjection_sqli_init`. `Flags::NONE` means
    /// `QUOTE_NONE | SQL_ANSI`.
    pub fn new(input: &'a [u8], flags: Flags) -> Self {
        let flags = if flags.0 == 0 {
            Flags::QUOTE_NONE | Flags::SQL_ANSI
        } else {
            flags
        };
        State {
            s: input,
            flags,
            pos: 0,
            tokenvec: [Token::EMPTY; TOKENVEC_SIZE],
            current: 0,
            fingerprint: [0; TOKENVEC_SIZE],
            stats_comment_ddx: 0,
            stats_comment_hash: 0,
            stats_folds: 0,
            stats_tokens: 0,
        }
    }

    /// C: `libinjection_sqli_reset`.
    pub(super) fn reset(&mut self, flags: Flags) {
        *self = State::new(self.s, flags);
    }

    /// The input this state was created with.
    pub fn input(&self) -> &'a [u8] {
        self.s
    }

    /// The token most recently produced by [`State::tokenize`].
    pub fn current(&self) -> &Token {
        &self.tokenvec[self.current]
    }

    /// Token `i` of the folded vector (C: `libinjection_sqli_get_token`);
    /// valid indices are `0..=MAX_TOKENS`.
    pub fn token(&self, i: usize) -> Option<&Token> {
        if i > MAX_TOKENS {
            None
        } else {
            self.tokenvec.get(i)
        }
    }

    /// Total tokens produced since the last reset (before folding).
    pub fn stats_tokens(&self) -> u32 {
        self.stats_tokens
    }

    /// Number of tokens folded away since the last reset.
    pub fn stats_folds(&self) -> u32 {
        self.stats_folds
    }

    #[inline]
    fn cur(&mut self) -> &mut Token {
        &mut self.tokenvec[self.current]
    }

    /// `st_assign(current, kind, pos, len, cs + from)`.
    #[inline]
    fn assign(&mut self, kind: u8, pos: usize, len: usize, from: usize) {
        let value = self.s.get(from..).unwrap_or(&[]);
        self.tokenvec[self.current].assign(kind, pos, len, value);
    }

    #[inline]
    fn at(&self, i: usize) -> u8 {
        // Callers bounds-check first, as the C does; 0 is only a safety net.
        self.s.get(i).copied().unwrap_or(0)
    }

    /// Streaming tokenizer (C: `libinjection_sqli_tokenize`). Returns `true`
    /// when [`State::current`] holds a new token, `false` at end of input.
    pub fn tokenize(&mut self) -> bool {
        let slen = self.s.len();
        if slen == 0 {
            return false;
        }
        *self.cur() = Token::EMPTY;

        // At the start of the input in a quote context, pretend the input
        // began with that quote.
        if self.pos == 0
            && self
                .flags
                .contains(Flags::QUOTE_SINGLE | Flags::QUOTE_DOUBLE)
        {
            let delim = if self.flags.contains(Flags::QUOTE_SINGLE) {
                b'\''
            } else {
                b'"'
            };
            self.pos = self.parse_string_core(0, delim, 0);
            self.stats_tokens += 1;
            return true;
        }

        while self.pos < slen {
            let ch = self.s[self.pos];
            self.pos = match CHAR_PARSE_MAP[usize::from(ch)] {
                CharParser::White => self.pos + 1,
                CharParser::Operator1 => self.parse_operator1(),
                CharParser::Other => self.parse_other(),
                CharParser::Char => self.parse_char(),
                CharParser::Hash => self.parse_hash(),
                CharParser::Dash => self.parse_dash(),
                CharParser::Slash => self.parse_slash(),
                CharParser::Backslash => self.parse_backslash(),
                CharParser::Operator2 => self.parse_operator2(),
                CharParser::String => self.parse_string(),
                CharParser::Word => self.parse_word(),
                CharParser::Var => self.parse_var(),
                CharParser::Number => self.parse_number(),
                CharParser::Tick => self.parse_tick(),
                CharParser::UString => self.parse_ustring(),
                CharParser::QString => self.parse_qstring_core(0),
                CharParser::NqString => self.parse_nqstring(),
                CharParser::XString => self.parse_radix_string(HEX_DIGITS),
                CharParser::BString => self.parse_radix_string(BIN_DIGITS),
                CharParser::EString => self.parse_estring(),
                CharParser::BWord => self.parse_bword(),
                CharParser::Money => self.parse_money(),
            };
            if self.cur().kind != 0 {
                self.stats_tokens += 1;
                return true;
            }
        }
        false
    }

    fn parse_operator1(&mut self) -> usize {
        let pos = self.pos;
        let c = self.at(pos);
        self.cur().assign_char(ty::OPERATOR, pos, c);
        pos + 1
    }

    fn parse_other(&mut self) -> usize {
        let pos = self.pos;
        let c = self.at(pos);
        self.cur().assign_char(ty::UNKNOWN, pos, c);
        pos + 1
    }

    fn parse_char(&mut self) -> usize {
        let pos = self.pos;
        let c = self.at(pos);
        self.cur().assign_char(c, pos, c);
        pos + 1
    }

    fn parse_eol_comment(&mut self) -> usize {
        let slen = self.s.len();
        let pos = self.pos;
        match memchr_from(self.s, pos, b'\n') {
            None => {
                self.assign(ty::COMMENT, pos, slen - pos, pos);
                slen
            }
            Some(end) => {
                self.assign(ty::COMMENT, pos, end - pos, pos);
                end + 1
            }
        }
    }

    /// In ANSI mode `#` is an operator, in MySQL mode an EOL comment.
    fn parse_hash(&mut self) -> usize {
        self.stats_comment_hash += 1;
        if self.flags.contains(Flags::SQL_MYSQL) {
            self.stats_comment_hash += 1;
            self.parse_eol_comment()
        } else {
            let pos = self.pos;
            self.cur().assign_char(ty::OPERATOR, pos, b'#');
            pos + 1
        }
    }

    // Five cases, kept as in the C:
    //   1) --[white]     always a comment
    //   2) --[EOF]       a comment
    //   3) --[notwhite]  ANSI: a comment (counted in stats_comment_ddx)
    //   4) --[notwhite]  MySQL: two unary operators
    //   5) -[not dash]   a unary operator
    #[allow(clippy::if_same_then_else)]
    fn parse_dash(&mut self) -> usize {
        let slen = self.s.len();
        let pos = self.pos;
        if pos + 2 < slen && self.s[pos + 1] == b'-' && char_is_white(self.s[pos + 2]) {
            self.parse_eol_comment()
        } else if pos + 2 == slen && self.s[pos + 1] == b'-' {
            self.parse_eol_comment()
        } else if pos + 1 < slen && self.s[pos + 1] == b'-' && self.flags.contains(Flags::SQL_ANSI)
        {
            // --[not-white]: a comment in ANSI, two unary operators in MySQL.
            self.stats_comment_ddx += 1;
            self.parse_eol_comment()
        } else {
            self.cur().assign_char(ty::OPERATOR, pos, b'-');
            pos + 1
        }
    }

    fn parse_slash(&mut self) -> usize {
        let slen = self.s.len();
        let pos = self.pos;
        let pos1 = pos + 1;
        if pos1 == slen || self.at(pos1) != b'*' {
            return self.parse_operator1();
        }

        // Skip over the initial "/*" and look for "*/".
        let end = memchr2(self.s, pos + 2, slen - (pos + 2), b'*', b'/');
        let clen = match end {
            None => slen - pos,
            Some(p) => p + 2 - pos,
        };

        // Nested "/*" (PostgreSQL) or MySQL "/*!" conditional comments are an
        // automatic ban. C: the nested search covers `ptr - (cur + 1)` bytes
        // starting at `cur + 2`, i.e. up to and including the closing '*'.
        let mut ctype = ty::COMMENT;
        let nested = match end {
            Some(p) => memchr2(self.s, pos + 2, p - (pos + 1), b'/', b'*').is_some(),
            None => false,
        };
        if nested || (pos + 2 < slen && self.s[pos + 2] == b'!') {
            ctype = ty::EVIL;
        }

        self.assign(ctype, pos, clen, pos);
        pos + clen
    }

    fn parse_backslash(&mut self) -> usize {
        let slen = self.s.len();
        let pos = self.pos;
        // MySQL alias for NULL: "\N" (capital N only).
        if pos + 1 < slen && self.s[pos + 1] == b'N' {
            self.assign(ty::NUMBER, pos, 2, pos);
            pos + 2
        } else {
            let c = self.at(pos);
            self.cur().assign_char(ty::BACKSLASH, pos, c);
            pos + 1
        }
    }

    fn parse_operator2(&mut self) -> usize {
        let slen = self.s.len();
        let pos = self.pos;
        if pos + 1 >= slen {
            return self.parse_operator1();
        }

        if pos + 2 < slen
            && self.s[pos] == b'<'
            && self.s[pos + 1] == b'='
            && self.s[pos + 2] == b'>'
        {
            self.assign(ty::OPERATOR, pos, 3, pos);
            return pos + 3;
        }

        let ch = lookup_word(&self.s[pos..pos + 2]);
        if ch != 0 {
            self.assign(ch, pos, 2, pos);
            return pos + 2;
        }

        if self.s[pos] == b':' {
            // ':' alone is not an operator.
            self.assign(ty::COLON, pos, 1, pos);
            pos + 1
        } else {
            self.parse_operator1()
        }
    }

    /// C: `parse_string_core`. `offset` is 1 (or more) when a real opening
    /// quote precedes the content, 0 for the simulated quote of a quote
    /// context.
    fn parse_string_core(&mut self, pos: usize, delim: u8, offset: usize) -> usize {
        let s = self.s;
        let len = s.len();
        let start = pos + offset;
        let mut qpos = memchr_from(s, start, delim);

        self.cur().str_open = if offset > 0 { delim } else { 0 };

        loop {
            match qpos {
                None => {
                    // Unterminated: take everything.
                    self.assign(ty::STRING, start, len.saturating_sub(start), start);
                    self.cur().str_close = 0;
                    return len;
                }
                Some(q) => {
                    if is_backslash_escaped(s, q, start) {
                        qpos = memchr_from(s, q + 1, delim);
                    } else if q + 1 < len && s[q + 1] == s[q] {
                        // Doubled delimiter.
                        qpos = memchr_from(s, q + 2, delim);
                    } else {
                        self.assign(ty::STRING, start, q - start, start);
                        self.cur().str_close = delim;
                        return q + 1;
                    }
                }
            }
        }
    }

    /// First char is `'` or `"`.
    fn parse_string(&mut self) -> usize {
        let pos = self.pos;
        let delim = self.at(pos);
        self.parse_string_core(pos, delim, 1)
    }

    /// `E'...'` (PostgreSQL escaped string) / `N'...'` (national charset).
    fn parse_estring(&mut self) -> usize {
        let slen = self.s.len();
        let pos = self.pos;
        if pos + 2 >= slen || self.s[pos + 1] != b'\'' {
            return self.parse_word();
        }
        self.parse_string_core(pos, b'\'', 2)
    }

    /// `U&'...'`.
    fn parse_ustring(&mut self) -> usize {
        let slen = self.s.len();
        let pos = self.pos;
        if pos + 2 < slen && self.s[pos + 1] == b'&' && self.s[pos + 2] == b'\'' {
            self.pos += 2;
            let end = self.parse_string();
            let cur = self.cur();
            cur.str_open = b'u';
            if cur.str_close == b'\'' {
                cur.str_close = b'u';
            }
            end
        } else {
            self.parse_word()
        }
    }

    /// Oracle `q'X...X'` strings; `offset` is 1 for the `nq'...'` form.
    fn parse_qstring_core(&mut self, offset: usize) -> usize {
        let slen = self.s.len();
        let pos = self.pos + offset;

        if pos >= slen
            || (self.s[pos] != b'q' && self.s[pos] != b'Q')
            || pos + 2 >= slen
            || self.s[pos + 1] != b'\''
        {
            return self.parse_word();
        }

        let mut ch = self.s[pos + 2];
        // C: `if (ch < 33)` on a *signed* char, so bytes >= 0x80 are rejected
        // as well.
        if !(33..=127).contains(&ch) {
            return self.parse_word();
        }
        ch = match ch {
            b'(' => b')',
            b'[' => b']',
            b'{' => b'}',
            b'<' => b'>',
            other => other,
        };

        match memchr2(self.s, pos + 3, slen - pos - 3, ch, b'\'') {
            None => {
                self.assign(ty::STRING, pos + 3, slen - pos - 3, pos + 3);
                let cur = self.cur();
                cur.str_open = b'q';
                cur.str_close = 0;
                slen
            }
            Some(end) => {
                self.assign(ty::STRING, pos + 3, end - pos - 3, pos + 3);
                let cur = self.cur();
                cur.str_open = b'q';
                cur.str_close = b'q';
                end + 2
            }
        }
    }

    /// MySQL `N'...'` or Oracle `nq'...'`.
    fn parse_nqstring(&mut self) -> usize {
        let slen = self.s.len();
        let pos = self.pos;
        if pos + 2 < slen && self.s[pos + 1] == b'\'' {
            return self.parse_estring();
        }
        self.parse_qstring_core(1)
    }

    /// `b'0101'` and `x'beef'` literals (C: `parse_bstring`, `parse_xstring`).
    fn parse_radix_string(&mut self, digits: &[u8]) -> usize {
        let slen = self.s.len();
        let pos = self.pos;
        if pos + 2 >= slen || self.s[pos + 1] != b'\'' {
            return self.parse_word();
        }
        let wlen = strlenspn(self.s, pos + 2, digits);
        if pos + 2 + wlen >= slen || self.s[pos + 2 + wlen] != b'\'' {
            return self.parse_word();
        }
        self.assign(ty::NUMBER, pos, wlen + 3, pos);
        pos + 2 + wlen + 1
    }

    /// SQL Server `[bracketed words]`.
    fn parse_bword(&mut self) -> usize {
        let slen = self.s.len();
        let pos = self.pos;
        match memchr_from(self.s, pos, b']') {
            None => {
                self.assign(ty::BAREWORD, pos, slen - pos, pos);
                slen
            }
            Some(end) => {
                self.assign(ty::BAREWORD, pos, end - pos + 1, pos);
                end + 1
            }
        }
    }

    fn parse_word(&mut self) -> usize {
        let pos = self.pos;
        let wlen = strlencspn(self.s, pos, WORD_STOP);

        self.assign(ty::BAREWORD, pos, wlen, pos);

        // Look inside the (truncated) value for "." and "`" and see whether
        // what precedes it is a keyword: "SELECT.1", "SELECT`column`".
        let len = self.cur().len;
        for i in 0..len {
            let val = &self.tokenvec[self.current].val;
            let delim = val[i];
            if delim == b'.' || delim == b'`' {
                let ch = lookup_word(&val[..i]);
                if ch != ty::NONE && ch != ty::BAREWORD {
                    *self.cur() = Token::EMPTY;
                    self.assign(ch, pos, i, pos);
                    return pos + i;
                }
            }
        }

        // Normal lookup of the whole word (only when it was not truncated).
        if wlen < TOKEN_SIZE {
            let mut ch = lookup_word(&self.tokenvec[self.current].val[..wlen]);
            if ch == 0 {
                ch = ty::BAREWORD;
            }
            self.cur().kind = ch;
        }
        pos + wlen
    }

    /// MySQL backticks: a cross between a string and a bare word.
    fn parse_tick(&mut self) -> usize {
        let pos = self.parse_string_core(self.pos, b'`', 1);
        let ch = lookup_word(self.tokenvec[self.current].value());
        self.cur().kind = if ch == ty::FUNCTION {
            ty::FUNCTION
        } else {
            ty::BAREWORD
        };
        pos
    }

    fn parse_var(&mut self) -> usize {
        let slen = self.s.len();
        let mut pos = self.pos + 1;

        // Optional second '@'.
        if pos < slen && self.s[pos] == b'@' {
            pos += 1;
            self.cur().count = 2;
        } else {
            self.cur().count = 1;
        }

        // MySQL allows @@`version`, @'x', @"x".
        if pos < slen {
            if self.s[pos] == b'`' {
                self.pos = pos;
                let end = self.parse_tick();
                self.cur().kind = ty::VARIABLE;
                return end;
            } else if self.s[pos] == b'\'' || self.s[pos] == b'"' {
                self.pos = pos;
                let end = self.parse_string();
                self.cur().kind = ty::VARIABLE;
                return end;
            }
        }

        let xlen = strlencspn(self.s, pos, VAR_STOP);
        self.assign(ty::VARIABLE, pos, xlen, pos);
        pos + xlen
    }

    fn parse_money(&mut self) -> usize {
        let slen = self.s.len();
        let pos = self.pos;

        if pos + 1 == slen {
            self.cur().assign_char(ty::BAREWORD, pos, b'$');
            return slen;
        }

        // $1,000.00 or $1.000,00 (also $....,,,111, which is fine).
        let mut xlen = strlenspn(self.s, pos + 1, b"0123456789.,");
        if xlen == 0 {
            if self.s[pos + 1] == b'$' {
                // "$$ ... $$" string.
                match memchr2(self.s, pos + 2, slen - pos - 2, b'$', b'$') {
                    None => {
                        self.assign(ty::STRING, pos + 2, slen - (pos + 2), pos + 2);
                        let cur = self.cur();
                        cur.str_open = b'$';
                        cur.str_close = 0;
                        slen
                    }
                    Some(end) => {
                        self.assign(ty::STRING, pos + 2, end - (pos + 2), pos + 2);
                        let cur = self.cur();
                        cur.str_open = b'$';
                        cur.str_close = b'$';
                        end + 2
                    }
                }
            } else {
                // Maybe a PostgreSQL "$tag$ ... $tag$" string.
                xlen = strlenspn(
                    self.s,
                    pos + 1,
                    b"abcdefghjiklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ",
                );
                if xlen == 0 {
                    self.cur().assign_char(ty::BAREWORD, pos, b'$');
                    return pos + 1;
                }
                if pos + xlen + 1 == slen || self.s[pos + xlen + 1] != b'$' {
                    self.cur().assign_char(ty::BAREWORD, pos, b'$');
                    return pos + 1;
                }

                // Got "$foobar$"; find it again.
                let body = pos + xlen + 2;
                let tag = &self.s[pos..body];
                match memmem_from(self.s, body, tag) {
                    None => {
                        self.assign(ty::STRING, body, slen - body, body);
                        let cur = self.cur();
                        cur.str_open = b'$';
                        cur.str_close = 0;
                        slen
                    }
                    Some(end) => {
                        self.assign(ty::STRING, body, end - body, body);
                        let cur = self.cur();
                        cur.str_open = b'$';
                        cur.str_close = b'$';
                        end + xlen + 2
                    }
                }
            }
        } else if xlen == 1 && self.s[pos + 1] == b'.' {
            // "$." is parsed as a word.
            self.parse_word()
        } else {
            self.assign(ty::NUMBER, pos, 1 + xlen, pos);
            pos + 1 + xlen
        }
    }

    fn parse_number(&mut self) -> usize {
        let s = self.s;
        let slen = s.len();
        let mut pos = self.pos;
        let mut have_e = false;
        let mut have_exp = false;

        if s[pos] == b'0' && pos + 1 < slen {
            let digits: Option<&[u8]> = match s[pos + 1] {
                b'X' | b'x' => Some(HEX_DIGITS),
                b'B' | b'b' => Some(BIN_DIGITS),
                _ => None,
            };
            if let Some(digits) = digits {
                let xlen = strlenspn(s, pos + 2, digits);
                return if xlen == 0 {
                    self.assign(ty::BAREWORD, pos, 2, pos);
                    pos + 2
                } else {
                    self.assign(ty::NUMBER, pos, 2 + xlen, pos);
                    pos + 2 + xlen
                };
            }
        }

        let start = pos;
        while pos < slen && s[pos].is_ascii_digit() {
            pos += 1;
        }

        if pos < slen && s[pos] == b'.' {
            pos += 1;
            while pos < slen && s[pos].is_ascii_digit() {
                pos += 1;
            }
            if pos - start == 1 {
                // Only the '.' was read.
                self.cur().assign_char(ty::DOT, start, b'.');
                return pos;
            }
        }

        if pos < slen && (s[pos] == b'E' || s[pos] == b'e') {
            have_e = true;
            pos += 1;
            if pos < slen && (s[pos] == b'+' || s[pos] == b'-') {
                pos += 1;
            }
            while pos < slen && s[pos].is_ascii_digit() {
                have_exp = true;
                pos += 1;
            }
        }

        // Oracle's trailing float/double suffix: taken for "1.2f<eol>",
        // "1.2f ", "1.2f;" and the "1fUNION" hack; otherwise it is like
        // "123FROM" and only "123" is the number.
        if pos < slen
            && matches!(s[pos], b'd' | b'D' | b'f' | b'F')
            && (pos + 1 == slen
                || char_is_white(s[pos + 1])
                || s[pos + 1] == b';'
                || s[pos + 1] == b'u'
                || s[pos + 1] == b'U')
        {
            pos += 1;
        }

        // "1.e", "10.10E": an exponent marker without digits is ignored by
        // MySQL, so no token is produced and the text is skipped.
        if !(have_e && !have_exp) {
            self.assign(ty::NUMBER, start, pos - start, start);
        }
        pos
    }
}
