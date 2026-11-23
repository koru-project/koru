//! HTML5 tokenizer: a faithful port of `libinjection_html5.c`.
//!
//! This is not a conforming HTML5 tokenizer. It is the deliberately lenient
//! state machine libinjection uses, including its IE-era quirks (NUL bytes
//! ignored in tag names, back-quoted attribute values, `<% ... %>` comments).
//! Every state function below mirrors the C function of the same name and
//! keeps the same control flow so the two can be compared line by line.
//!
//! The input is a byte slice. It is never assumed to be UTF-8 and may
//! contain NUL bytes.

use std::ops::Range;

/// The parsing context an input is assumed to be injected into
/// (`enum html5_flags` in the C source, same order).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Context {
    /// `DATA_STATE`: between tags, e.g. `<p>INPUT</p>`.
    Data,
    /// `VALUE_NO_QUOTE`: an unquoted attribute value, e.g. `<a href=INPUT>`.
    ValueNoQuote,
    /// `VALUE_SINGLE_QUOTE`: e.g. `<a href='INPUT'>`.
    ValueSingleQuote,
    /// `VALUE_DOUBLE_QUOTE`: e.g. `<a href="INPUT">`.
    ValueDoubleQuote,
    /// `VALUE_BACK_QUOTE`: e.g. ``<a href=`INPUT`>`` (old IE).
    ValueBackQuote,
}

impl Context {
    /// All contexts, in the order `libinjection_xss` tries them.
    pub const ALL: [Context; 5] = [
        Context::Data,
        Context::ValueNoQuote,
        Context::ValueSingleQuote,
        Context::ValueDoubleQuote,
        Context::ValueBackQuote,
    ];
}

/// Token types (`enum html5_type` in the C source, same order).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TokenType {
    DataText,
    TagNameOpen,
    TagNameClose,
    TagNameSelfclose,
    /// Declared by the C header but never produced by the tokenizer.
    TagData,
    TagClose,
    AttrName,
    AttrValue,
    TagComment,
    Doctype,
}

impl TokenType {
    /// The C enumerator name, as printed by the reference test driver.
    pub fn as_str(self) -> &'static str {
        match self {
            TokenType::DataText => "DATA_TEXT",
            TokenType::TagNameOpen => "TAG_NAME_OPEN",
            TokenType::TagNameClose => "TAG_NAME_CLOSE",
            TokenType::TagNameSelfclose => "TAG_NAME_SELFCLOSE",
            TokenType::TagData => "TAG_DATA",
            TokenType::TagClose => "TAG_CLOSE",
            TokenType::AttrName => "ATTR_NAME",
            TokenType::AttrValue => "ATTR_VALUE",
            TokenType::TagComment => "TAG_COMMENT",
            TokenType::Doctype => "DOCTYPE",
        }
    }
}

/// One token: its type and the bytes it covers in the input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Token<'a> {
    pub kind: TokenType,
    /// Byte offset of the token in the tokenizer's input.
    pub start: usize,
    /// The token bytes (`token_start`/`token_len` in the C source).
    pub bytes: &'a [u8],
}

impl Token<'_> {
    /// Byte range of the token in the tokenizer's input.
    pub fn range(&self) -> Range<usize> {
        self.start..self.start + self.bytes.len()
    }
}

/// The state functions that the C code stores in `hs->state`. The other
/// state functions are only ever called directly and need no variant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Eof,
    Data,
    TagOpen,
    TagNameClose,
    SelfClosingStartTag,
    BeforeAttributeName,
    AfterAttributeName,
    BeforeAttributeValue,
    AttributeValueSingleQuote,
    AttributeValueDoubleQuote,
    AttributeValueBackQuote,
    AfterAttributeValueQuoted,
}

const CHAR_BANG: u8 = b'!';
const CHAR_DOUBLE: u8 = b'"';
const CHAR_PERCENT: u8 = b'%';
const CHAR_SINGLE: u8 = b'\'';
const CHAR_DASH: u8 = b'-';
const CHAR_SLASH: u8 = b'/';
const CHAR_LT: u8 = b'<';
const CHAR_EQUALS: u8 = b'=';
const CHAR_GT: u8 = b'>';
const CHAR_QUESTION: u8 = b'?';
const CHAR_RIGHTB: u8 = b']';
const CHAR_TICK: u8 = b'`';

/// `h5_is_white`. The C code is `strchr(" \t\n\v\f\r", ch) != NULL`, and
/// `strchr` matches the terminating NUL, so NUL counts as whitespace here.
fn h5_is_white(ch: u8) -> bool {
    matches!(ch, 0x00 | 0x20 | 0x09 | 0x0A | 0x0B | 0x0C | 0x0D)
}

/// The tokenizer (`h5_state_t` plus `libinjection_h5_init`/`_next`).
///
/// Call [`Tokenizer::next_token`] (or iterate) until it returns `None`.
#[derive(Debug, Clone)]
pub struct Tokenizer<'a> {
    s: &'a [u8],
    pos: usize,
    is_close: bool,
    state: State,
    token_start: usize,
    token_len: usize,
    token_type: TokenType,
    error: bool,
}

impl<'a> Tokenizer<'a> {
    /// `libinjection_h5_init`.
    pub fn new(input: &'a [u8], context: Context) -> Self {
        let state = match context {
            Context::Data => State::Data,
            Context::ValueNoQuote => State::BeforeAttributeName,
            Context::ValueSingleQuote => State::AttributeValueSingleQuote,
            Context::ValueDoubleQuote => State::AttributeValueDoubleQuote,
            Context::ValueBackQuote => State::AttributeValueBackQuote,
        };
        Tokenizer {
            s: input,
            pos: 0,
            is_close: false,
            state,
            token_start: 0,
            token_len: 0,
            token_type: TokenType::DataText,
            error: false,
        }
    }

    /// `libinjection_h5_next`: the next token, or `None` when the input is
    /// exhausted (or the tokenizer hit its internal error state, see
    /// [`Tokenizer::is_error`]).
    pub fn next_token(&mut self) -> Option<Token<'a>> {
        if self.error {
            return None;
        }
        let produced = match self.state {
            State::Eof => false,
            State::Data => self.state_data(),
            State::TagOpen => self.state_tag_open(),
            State::TagNameClose => self.state_tag_name_close(),
            State::SelfClosingStartTag => self.state_self_closing_start_tag(),
            State::BeforeAttributeName => self.state_before_attribute_name(),
            State::AfterAttributeName => self.state_after_attribute_name(),
            State::BeforeAttributeValue => self.state_before_attribute_value(),
            State::AttributeValueSingleQuote => self.state_attribute_value_quote(CHAR_SINGLE),
            State::AttributeValueDoubleQuote => self.state_attribute_value_quote(CHAR_DOUBLE),
            State::AttributeValueBackQuote => self.state_attribute_value_quote(CHAR_TICK),
            State::AfterAttributeValueQuoted => self.state_after_attribute_value_quoted_state(),
        };
        if !produced || self.error {
            return None;
        }
        match self
            .token_start
            .checked_add(self.token_len)
            .and_then(|end| self.s.get(self.token_start..end))
        {
            Some(bytes) => Some(Token {
                kind: self.token_type,
                start: self.token_start,
                bytes,
            }),
            None => {
                // A token outside the input would be a bug in the port;
                // fail closed instead of panicking.
                self.error = true;
                None
            }
        }
    }

    /// True if the tokenizer stopped because of an internal inconsistency
    /// (`LIBINJECTION_RESULT_ERROR` in the C source). The C code can only
    /// reach this with a corrupted state struct; the port keeps the check so
    /// that callers can fail closed instead of treating the input as benign.
    pub fn is_error(&self) -> bool {
        self.error
    }

    /// Current read offset in the input.
    pub fn offset(&self) -> usize {
        self.pos
    }

    fn len(&self) -> usize {
        self.s.len()
    }

    /// `memchr(hs->s + from, byte, hs->len - from)` as an absolute offset.
    fn memchr(&self, from: usize, byte: u8) -> Option<usize> {
        self.s
            .get(from..)?
            .iter()
            .position(|&c| c == byte)
            .map(|i| from + i)
    }

    fn set_token(&mut self, kind: TokenType, start: usize, len: usize) {
        self.token_type = kind;
        self.token_start = start;
        self.token_len = len;
    }

    /// `h5_skip_white`: skips NUL and whitespace, returns the next byte
    /// without consuming it (`None` is `CHAR_EOF`).
    fn skip_white(&mut self) -> Option<u8> {
        while let Some(&ch) = self.s.get(self.pos) {
            match ch {
                0x00 | 0x20 | 0x09 | 0x0A | 0x0B | 0x0C | 0x0D => self.pos += 1,
                _ => return Some(ch),
            }
        }
        None
    }

    fn state_data(&mut self) -> bool {
        if self.len() < self.pos {
            self.error = true;
            return false;
        }
        match self.memchr(self.pos, CHAR_LT) {
            None => {
                self.set_token(TokenType::DataText, self.pos, self.len() - self.pos);
                self.state = State::Eof;
                if self.token_len == 0 {
                    return false;
                }
            }
            Some(idx) => {
                self.set_token(TokenType::DataText, self.pos, idx - self.pos);
                self.pos = idx + 1;
                self.state = State::TagOpen;
                if self.token_len == 0 {
                    return self.state_tag_open();
                }
            }
        }
        true
    }

    /// 12.2.4.8
    fn state_tag_open(&mut self) -> bool {
        let Some(&ch) = self.s.get(self.pos) else {
            return false;
        };
        if ch == CHAR_BANG {
            self.pos += 1;
            self.state_markup_declaration_open()
        } else if ch == CHAR_SLASH {
            self.pos += 1;
            self.is_close = true;
            self.state_end_tag_open()
        } else if ch == CHAR_QUESTION {
            self.pos += 1;
            self.state_bogus_comment()
        } else if ch == CHAR_PERCENT {
            // not in spec: alternative comment format used by IE <= 9 and
            // Safari < 4.0.3
            self.pos += 1;
            self.state_bogus_comment2()
        } else if ch.is_ascii_alphabetic() || ch == 0 {
            // NUL: IE-ism, NUL characters are ignored
            self.state_tag_name()
        } else {
            // user input mistake in configuring state
            if self.pos == 0 {
                return self.state_data();
            }
            self.set_token(TokenType::DataText, self.pos - 1, 1);
            self.state = State::Data;
            true
        }
    }

    /// 12.2.4.9
    fn state_end_tag_open(&mut self) -> bool {
        let Some(&ch) = self.s.get(self.pos) else {
            return false;
        };
        if ch == CHAR_GT {
            return self.state_data();
        } else if ch.is_ascii_alphabetic() {
            return self.state_tag_name();
        }
        self.is_close = false;
        self.state_bogus_comment()
    }

    fn state_tag_name_close(&mut self) -> bool {
        self.is_close = false;
        self.set_token(TokenType::TagNameClose, self.pos, 1);
        self.pos += 1;
        self.state = if self.pos < self.len() {
            State::Data
        } else {
            State::Eof
        };
        true
    }

    /// 12.2.4.10
    fn state_tag_name(&mut self) -> bool {
        let mut pos = self.pos;
        while let Some(&ch) = self.s.get(pos) {
            if ch == 0 {
                // special non-standard case: allow NULs in tag names, some
                // old browsers apparently allow and ignore them
                pos += 1;
            } else if h5_is_white(ch) {
                self.set_token(TokenType::TagNameOpen, self.pos, pos - self.pos);
                self.pos = pos + 1;
                self.state = State::BeforeAttributeName;
                return true;
            } else if ch == CHAR_SLASH {
                self.set_token(TokenType::TagNameOpen, self.pos, pos - self.pos);
                self.pos = pos + 1;
                self.state = State::SelfClosingStartTag;
                return true;
            } else if ch == CHAR_GT {
                let start = self.pos;
                let len = pos - self.pos;
                if self.is_close {
                    self.pos = pos + 1;
                    self.is_close = false;
                    self.set_token(TokenType::TagClose, start, len);
                    self.state = State::Data;
                } else {
                    self.pos = pos;
                    self.set_token(TokenType::TagNameOpen, start, len);
                    self.state = State::TagNameClose;
                }
                return true;
            } else {
                pos += 1;
            }
        }
        self.set_token(TokenType::TagNameOpen, self.pos, self.len() - self.pos);
        self.state = State::Eof;
        true
    }

    /// 12.2.4.34
    fn state_before_attribute_name(&mut self) -> bool {
        // The loop is the C code's manual tail call (`goto tail_call`).
        loop {
            match self.skip_white() {
                None => return false,
                Some(CHAR_SLASH) => {
                    self.pos += 1;
                    if self.s.get(self.pos).is_some_and(|&c| c != CHAR_GT) {
                        continue;
                    }
                    return self.state_self_closing_start_tag();
                }
                Some(CHAR_GT) => {
                    self.state = State::Data;
                    self.set_token(TokenType::TagNameClose, self.pos, 1);
                    self.pos += 1;
                    return true;
                }
                Some(_) => return self.state_attribute_name(),
            }
        }
    }

    fn state_attribute_name(&mut self) -> bool {
        // The first byte is always part of the name, whatever it is.
        let mut pos = self.pos + 1;
        while let Some(&ch) = self.s.get(pos) {
            if h5_is_white(ch) {
                self.set_token(TokenType::AttrName, self.pos, pos - self.pos);
                self.state = State::AfterAttributeName;
                self.pos = pos + 1;
                return true;
            } else if ch == CHAR_SLASH {
                self.set_token(TokenType::AttrName, self.pos, pos - self.pos);
                self.state = State::SelfClosingStartTag;
                self.pos = pos + 1;
                return true;
            } else if ch == CHAR_EQUALS {
                self.set_token(TokenType::AttrName, self.pos, pos - self.pos);
                self.state = State::BeforeAttributeValue;
                self.pos = pos + 1;
                return true;
            } else if ch == CHAR_GT {
                self.set_token(TokenType::AttrName, self.pos, pos - self.pos);
                self.state = State::TagNameClose;
                self.pos = pos;
                return true;
            } else {
                pos += 1;
            }
        }
        // EOF
        self.set_token(
            TokenType::AttrName,
            self.pos,
            self.len().saturating_sub(self.pos),
        );
        self.state = State::Eof;
        self.pos = self.len();
        true
    }

    /// 12.2.4.36
    fn state_after_attribute_name(&mut self) -> bool {
        match self.skip_white() {
            None => false,
            Some(CHAR_SLASH) => {
                self.pos += 1;
                self.state_self_closing_start_tag()
            }
            Some(CHAR_EQUALS) => {
                self.pos += 1;
                self.state_before_attribute_value()
            }
            Some(CHAR_GT) => self.state_tag_name_close(),
            Some(_) => self.state_attribute_name(),
        }
    }

    /// 12.2.4.37
    fn state_before_attribute_value(&mut self) -> bool {
        match self.skip_white() {
            None => {
                self.state = State::Eof;
                false
            }
            Some(CHAR_DOUBLE) => self.state_attribute_value_quote(CHAR_DOUBLE),
            Some(CHAR_SINGLE) => self.state_attribute_value_quote(CHAR_SINGLE),
            // NON STANDARD IE
            Some(CHAR_TICK) => self.state_attribute_value_quote(CHAR_TICK),
            Some(_) => self.state_attribute_value_no_quote(),
        }
    }

    fn state_attribute_value_quote(&mut self, qchar: u8) -> bool {
        // Skip the initial quote in the normal case. Not done at position 0,
        // which means the tokenizer was started in a non-data state: given
        // an input of '><foo we want a zero-length attribute value.
        if self.pos > 0 {
            self.pos += 1;
        }
        match self.memchr(self.pos, qchar) {
            None => {
                self.set_token(
                    TokenType::AttrValue,
                    self.pos,
                    self.len().saturating_sub(self.pos),
                );
                self.state = State::Eof;
            }
            Some(idx) => {
                self.set_token(TokenType::AttrValue, self.pos, idx - self.pos);
                self.state = State::AfterAttributeValueQuoted;
                self.pos += self.token_len + 1;
            }
        }
        true
    }

    fn state_attribute_value_no_quote(&mut self) -> bool {
        let mut pos = self.pos;
        while let Some(&ch) = self.s.get(pos) {
            if h5_is_white(ch) {
                self.set_token(TokenType::AttrValue, self.pos, pos - self.pos);
                self.pos = pos + 1;
                self.state = State::BeforeAttributeName;
                return true;
            } else if ch == CHAR_GT {
                self.set_token(TokenType::AttrValue, self.pos, pos - self.pos);
                self.pos = pos;
                self.state = State::TagNameClose;
                return true;
            }
            pos += 1;
        }
        // EOF
        self.state = State::Eof;
        self.set_token(
            TokenType::AttrValue,
            self.pos,
            self.len().saturating_sub(self.pos),
        );
        true
    }

    /// 12.2.4.41
    fn state_after_attribute_value_quoted_state(&mut self) -> bool {
        let Some(&ch) = self.s.get(self.pos) else {
            return false;
        };
        if h5_is_white(ch) {
            self.pos += 1;
            self.state_before_attribute_name()
        } else if ch == CHAR_SLASH {
            self.pos += 1;
            self.state_self_closing_start_tag()
        } else if ch == CHAR_GT {
            self.set_token(TokenType::TagNameClose, self.pos, 1);
            self.pos += 1;
            self.state = State::Data;
            true
        } else {
            self.state_before_attribute_name()
        }
    }

    /// 12.2.4.43
    fn state_self_closing_start_tag(&mut self) -> bool {
        let Some(&ch) = self.s.get(self.pos) else {
            return false;
        };
        if ch == CHAR_GT {
            // The C code points at `pos - 1`; every caller has consumed at
            // least one byte, so this cannot underflow.
            let Some(start) = self.pos.checked_sub(1) else {
                self.error = true;
                return false;
            };
            self.set_token(TokenType::TagNameSelfclose, start, 2);
            self.state = State::Data;
            self.pos += 1;
            true
        } else {
            self.state_before_attribute_name()
        }
    }

    /// 12.2.4.44
    fn state_bogus_comment(&mut self) -> bool {
        match self.memchr(self.pos, CHAR_GT) {
            None => {
                self.set_token(
                    TokenType::TagComment,
                    self.pos,
                    self.len().saturating_sub(self.pos),
                );
                self.pos = self.len();
                self.state = State::Eof;
            }
            Some(idx) => {
                self.set_token(TokenType::TagComment, self.pos, idx - self.pos);
                self.pos = idx + 1;
                self.state = State::Data;
            }
        }
        true
    }

    /// 12.2.4.44 ALT: `<% ... %>`
    fn state_bogus_comment2(&mut self) -> bool {
        let mut pos = self.pos;
        loop {
            let idx = match self.memchr(pos, CHAR_PERCENT) {
                Some(idx) if idx + 1 < self.len() => idx,
                _ => {
                    self.set_token(
                        TokenType::TagComment,
                        self.pos,
                        self.len().saturating_sub(self.pos),
                    );
                    self.pos = self.len();
                    self.state = State::Eof;
                    return true;
                }
            };
            if self.s.get(idx + 1) != Some(&CHAR_GT) {
                pos = idx + 1;
                continue;
            }
            // ends in %>
            self.set_token(TokenType::TagComment, self.pos, idx - self.pos);
            self.pos = idx + 2;
            self.state = State::Data;
            return true;
        }
    }

    /// 8.2.4.45
    fn state_markup_declaration_open(&mut self) -> bool {
        let rest = self.s.get(self.pos..).unwrap_or(&[]);
        if rest
            .get(..7)
            .is_some_and(|p| p.eq_ignore_ascii_case(b"DOCTYPE"))
        {
            return self.state_doctype();
        } else if rest.starts_with(b"[CDATA[") {
            // upper case required
            self.pos += 7;
            return self.state_cdata();
        } else if rest.starts_with(b"--") {
            self.pos += 2;
            return self.state_comment();
        }
        self.state_bogus_comment()
    }

    /// The comment token that runs to end of input (shared by several exits
    /// of `h5_state_comment`). Note that `pos` is deliberately not advanced.
    fn comment_to_eof(&mut self) -> bool {
        self.state = State::Eof;
        self.set_token(
            TokenType::TagComment,
            self.pos,
            self.len().saturating_sub(self.pos),
        );
        true
    }

    /// 12.2.4.48 - 12.2.4.51: comments end by EOF, `-->` or `-!>`, with any
    /// NULs after the first dash ignored.
    fn state_comment(&mut self) -> bool {
        let end = self.len();
        let mut pos = self.pos;
        loop {
            // did not find anything or has less than 3 chars left
            let idx = match self.memchr(pos, CHAR_DASH) {
                Some(idx) if idx + 3 <= end => idx,
                _ => return self.comment_to_eof(),
            };
            let mut offset = 1;

            // skip all nulls
            while self.s.get(idx + offset) == Some(&0) {
                offset += 1;
            }
            let Some(&ch) = self.s.get(idx + offset) else {
                return self.comment_to_eof();
            };
            if ch != CHAR_DASH && ch != CHAR_BANG {
                pos = idx + 1;
                continue;
            }

            offset += 1;
            let Some(&ch) = self.s.get(idx + offset) else {
                return self.comment_to_eof();
            };
            if ch != CHAR_GT {
                pos = idx + 1;
                continue;
            }
            offset += 1;

            // ends in --> or -!>
            self.set_token(TokenType::TagComment, self.pos, idx - self.pos);
            self.pos = idx + offset;
            self.state = State::Data;
            return true;
        }
    }

    fn state_cdata(&mut self) -> bool {
        let mut pos = self.pos;
        loop {
            // did not find anything or has less than 3 chars left
            let idx = match self.memchr(pos, CHAR_RIGHTB) {
                Some(idx) if idx + 3 <= self.len() => idx,
                _ => {
                    self.state = State::Eof;
                    self.set_token(
                        TokenType::DataText,
                        self.pos,
                        self.len().saturating_sub(self.pos),
                    );
                    return true;
                }
            };
            if self.s.get(idx + 1) == Some(&CHAR_RIGHTB) && self.s.get(idx + 2) == Some(&CHAR_GT) {
                self.state = State::Data;
                self.set_token(TokenType::DataText, self.pos, idx - self.pos);
                self.pos = idx + 3;
                return true;
            }
            pos = idx + 1;
        }
    }

    /// 8.2.4.52
    fn state_doctype(&mut self) -> bool {
        match self.memchr(self.pos, CHAR_GT) {
            None => {
                self.state = State::Eof;
                self.set_token(
                    TokenType::Doctype,
                    self.pos,
                    self.len().saturating_sub(self.pos),
                );
            }
            Some(idx) => {
                self.state = State::Data;
                self.set_token(TokenType::Doctype, self.pos, idx - self.pos);
                self.pos = idx + 1;
            }
        }
        true
    }
}

impl<'a> Iterator for Tokenizer<'a> {
    type Item = Token<'a>;

    fn next(&mut self) -> Option<Token<'a>> {
        self.next_token()
    }
}
