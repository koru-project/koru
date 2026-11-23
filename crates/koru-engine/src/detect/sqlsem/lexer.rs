//! SQL lexer for injection analysis.
//!
//! Dialect-tolerant on purpose: it accepts the union of what MySQL,
//! PostgreSQL, SQL Server, Oracle and SQLite would tokenise, because the
//! engine does not know which database sits behind the application.

/// Where in a query the value is assumed to land.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Context {
    /// Unquoted, e.g. `WHERE id = <value>`.
    Bare,
    /// Inside a string delimited by this quote character.
    Quoted(u8),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum T {
    Num,
    /// A string literal. `closed` is false when the input ended first.
    Str { closed: bool, quote: u8 },
    /// A bare word, lowercased: keyword, function or identifier.
    Word(String),
    /// A quoted identifier: `` `x` ``, `[x]`.
    QuotedIdent,
    /// `@x`, `@@x`, `:x`, `$1`, `?`.
    Var(String),
    Op(&'static str),
    LParen,
    RParen,
    Comma,
    Semi,
    Dot,
    /// A byte that is not part of any SQL token.
    Unknown(u8),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Token {
    pub t: T,
    pub start: usize,
    pub end: usize,
}

#[derive(Debug, Default)]
pub struct Lexed {
    pub tokens: Vec<Token>,
    /// A comment ran to the end of the input, cutting off whatever the
    /// application appends after the value.
    pub trailing_comment: bool,
    /// Comments used in place of whitespace (`/**/`), an evasion habit.
    pub inline_comments: usize,
    /// MySQL executable comments (`/*!50000 ... */`) were unwrapped.
    pub executable_comment: bool,
    /// The trailing comment is `#` glued to more text (`#2 NEEDLE`), which
    /// is as likely to be a number sign as a comment.
    pub weak_comment: bool,
    /// The token budget ran out before the end of the input.
    pub truncated: bool,
}

const MAX_TOKENS: usize = 3000;

/// Operators, longest first.
const OPS: &[&str] = &[
    "<=>", "->>", "!=", "<>", "<=", ">=", "==", ":=", "||", "&&", "<<", ">>", "->", "::", "!", "=",
    "<", ">", "+", "-", "*", "/", "%", "|", "&", "^", "~",
];

pub fn is_space(b: u8) -> bool {
    // NUL, vertical tab, form feed and NBSP are whitespace to at least one
    // of the common databases.
    matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c | 0 | 0xa0)
}

fn is_word_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_' || b >= 0x80
}

fn is_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'$') || (b >= 0x80 && b != 0xa0)
}

/// End index (exclusive) of a string body starting at `i`, and whether the
/// closing quote was found. Handles doubled quotes and backslash escapes.
fn scan_string(s: &[u8], mut i: usize, quote: u8) -> (usize, bool) {
    while i < s.len() {
        let b = s[i];
        if b == b'\\' && i + 1 < s.len() {
            i += 2;
        } else if b == quote {
            if s.get(i + 1) == Some(&quote) {
                i += 2;
            } else {
                return (i + 1, true);
            }
        } else {
            i += 1;
        }
    }
    (s.len(), false)
}

/// Tokenise `s` as it would read when placed in `ctx`. Returns `None` for a
/// quoted context whose quote the value never closes: such a value cannot
/// leave the string.
pub fn lex(s: &[u8], ctx: Context) -> Option<Lexed> {
    let mut out = Lexed::default();
    let mut i = 0;
    if let Context::Quoted(q) = ctx {
        let (end, closed) = scan_string(s, 0, q);
        if !closed {
            return None;
        }
        out.tokens.push(Token { t: T::Str { closed: true, quote: q }, start: 0, end });
        i = end;
    }
    lex_into(s, i, s.len(), &mut out, 0);
    Some(out)
}

/// Tokenise `s` from `from`, reading MySQL executable comments either as
/// code (`unwrap`) or as ordinary comments.
pub fn lex_from(s: &[u8], from: usize, unwrap: bool) -> Lexed {
    let mut out = Lexed::default();
    lex_into(s, from, s.len(), &mut out, u8::from(!unwrap));
    out
}

/// Tokenise the part of `s` after a closing quote at `close`, as it reads
/// once the string the value started in has ended there.
pub fn lex_after(s: &[u8], close: usize, quote: u8) -> Lexed {
    let mut out = Lexed::default();
    out.tokens.push(Token { t: T::Str { closed: true, quote }, start: 0, end: close + 1 });
    lex_into(s, close + 1, s.len(), &mut out, 0);
    out
}

fn lex_into(s: &[u8], mut i: usize, end: usize, out: &mut Lexed, depth: u8) {
    while i < end {
        if out.tokens.len() >= MAX_TOKENS {
            out.truncated = true;
            return;
        }
        let b = s[i];
        let start = i;
        if is_space(b) {
            i += 1;
            continue;
        }
        // UTF-8 NBSP.
        if b == 0xc2 && s.get(i + 1) == Some(&0xa0) {
            i += 2;
            continue;
        }
        // Comments.
        if b == b'#' {
            i = line_comment(s, i, end, out);
            continue;
        }
        if b == b'-' && s.get(i + 1) == Some(&b'-') {
            // `--1` is arithmetic in MySQL; everywhere else, and in MySQL
            // when followed by a space, `--` starts a comment.
            let next = s.get(i + 2).copied();
            if !next.is_some_and(|n| n.is_ascii_digit() || n == b'(') {
                i = line_comment(s, i, end, out);
                continue;
            }
        }
        if b == b'/' && s.get(i + 1) == Some(&b'*') {
            let body = i + 2;
            let close = s[body.min(end)..end].windows(2).position(|w| w == b"*/").map(|p| body + p);
            let executable = s.get(body) == Some(&b'!') && depth == 0;
            match close {
                Some(c) if executable => {
                    // `/*!50000select*/`: MySQL runs the contents.
                    let mut inner = body + 1;
                    while inner < c && s[inner].is_ascii_digit() {
                        inner += 1;
                    }
                    out.executable_comment = true;
                    lex_into(s, inner, c, out, depth + 1);
                    i = c + 2;
                }
                Some(c) => {
                    out.inline_comments += 1;
                    i = c + 2;
                }
                None => {
                    out.trailing_comment = true;
                    return;
                }
            }
            continue;
        }

        let t = match b {
            b'(' => {
                i += 1;
                T::LParen
            }
            b')' => {
                i += 1;
                T::RParen
            }
            b',' => {
                i += 1;
                T::Comma
            }
            b';' => {
                i += 1;
                T::Semi
            }
            b'\'' | b'"' => {
                let (e, closed) = scan_string(s, i + 1, b);
                i = e.min(end);
                T::Str { closed: closed && e <= end, quote: b }
            }
            b'`' => {
                let e = s[i + 1..end].iter().position(|&c| c == b'`').map_or(end, |p| i + 1 + p + 1);
                i = e;
                T::QuotedIdent
            }
            b'[' => {
                // SQL Server bracketed identifier, if it closes soon.
                match s[i + 1..end].iter().take(64).position(|&c| c == b']') {
                    Some(p) if p > 0 && is_word_start(s[i + 1]) && s[i + 1..i + 1 + p].iter().all(|&c| is_word_byte(c) || c == b' ') => {
                        i += p + 2;
                        T::QuotedIdent
                    }
                    _ => {
                        i += 1;
                        T::Unknown(b)
                    }
                }
            }
            b'0'..=b'9' => {
                i = number(s, i, end);
                T::Num
            }
            b'.' if s.get(i + 1).is_some_and(u8::is_ascii_digit) => {
                i = number(s, i, end);
                T::Num
            }
            b'.' => {
                i += 1;
                T::Dot
            }
            b'@' => {
                i += 1;
                if s.get(i) == Some(&b'@') {
                    i += 1;
                }
                while i < end && (is_word_byte(s[i]) || s[i] == b'.') {
                    i += 1;
                }
                T::Var(String::from_utf8_lossy(&s[start..i]).to_ascii_lowercase())
            }
            b'?' => {
                i += 1;
                T::Var("?".into())
            }
            b'$' if s.get(i + 1).is_some_and(u8::is_ascii_digit) => {
                i += 1;
                while i < end && s[i].is_ascii_digit() {
                    i += 1;
                }
                T::Var("$n".into())
            }
            b':' if s.get(i + 1).is_some_and(|c| is_word_start(*c)) && s.get(i + 1) != Some(&b':') => {
                i += 1;
                while i < end && is_word_byte(s[i]) {
                    i += 1;
                }
                T::Var(":name".into())
            }
            _ if is_word_start(b) => {
                while i < end && is_word_byte(s[i]) {
                    i += 1;
                }
                let word = &s[start..i];
                // String introducers: N'..', X'..', B'..', E'..', _utf8'..'
                let introducer = matches!(word, b"n" | b"N" | b"x" | b"X" | b"b" | b"B" | b"e" | b"E") || word[0] == b'_';
                if introducer && i < end && s[i] == b'\'' {
                    let (e, closed) = scan_string(s, i + 1, b'\'');
                    i = e.min(end);
                    T::Str { closed: closed && e <= end, quote: b'\'' }
                } else {
                    T::Word(String::from_utf8_lossy(word).to_lowercase())
                }
            }
            _ => match OPS.iter().find(|op| s[i..end].starts_with(op.as_bytes())) {
                Some(op) => {
                    i += op.len();
                    T::Op(op)
                }
                None => {
                    i += 1;
                    T::Unknown(b)
                }
            },
        };
        out.tokens.push(Token { t, start, end: i });
    }
}

/// Skip a line comment. If it runs to the end of the input it is the
/// trailing comment; otherwise it is just whitespace up to the line break.
fn line_comment(s: &[u8], i: usize, end: usize, out: &mut Lexed) -> usize {
    match s[i..end].iter().position(|&b| b == b'\n') {
        Some(p) => {
            out.inline_comments += 1;
            i + p + 1
        }
        None => {
            out.trailing_comment = true;
            let body = &s[i..end];
            out.weak_comment = body[0] == b'#' && body.len() > 3 && body[1].is_ascii_alphanumeric();
            end
        }
    }
}

fn number(s: &[u8], mut i: usize, end: usize) -> usize {
    if s[i] == b'0' && s.get(i + 1).is_some_and(|c| c.eq_ignore_ascii_case(&b'x')) {
        let digits = s[i + 2..end].iter().take_while(|c| c.is_ascii_hexdigit()).count();
        if digits > 0 {
            return i + 2 + digits;
        }
    }
    while i < end && s[i].is_ascii_digit() {
        i += 1;
    }
    if i < end && s[i] == b'.' && s.get(i + 1).is_none_or(|c| c.is_ascii_digit() || !is_word_start(*c)) {
        i += 1;
        while i < end && s[i].is_ascii_digit() {
            i += 1;
        }
    }
    if i < end && s[i].eq_ignore_ascii_case(&b'e') {
        let mut j = i + 1;
        if j < end && matches!(s[j], b'+' | b'-') {
            j += 1;
        }
        if j < end && s[j].is_ascii_digit() {
            while j < end && s[j].is_ascii_digit() {
                j += 1;
            }
            i = j;
        }
    }
    i
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kinds(s: &str, ctx: Context) -> String {
        let l = lex(s.as_bytes(), ctx).unwrap();
        let mut out: Vec<String> = l
            .tokens
            .iter()
            .map(|t| match &t.t {
                T::Num => "1".into(),
                T::Str { closed: true, .. } => "s".into(),
                T::Str { closed: false, .. } => "s?".into(),
                T::Word(w) => w.clone(),
                T::QuotedIdent => "q".into(),
                T::Var(v) => v.clone(),
                T::Op(o) => (*o).into(),
                T::LParen => "(".into(),
                T::RParen => ")".into(),
                T::Comma => ",".into(),
                T::Semi => ";".into(),
                T::Dot => ".".into(),
                T::Unknown(b) => format!("?{}", *b as char),
            })
            .collect();
        if l.trailing_comment {
            out.push("--".into());
        }
        out.join(" ")
    }

    #[test]
    fn bare() {
        assert_eq!(kinds("1 OR 1=1", Context::Bare), "1 or 1 = 1");
        assert_eq!(kinds("1 union/**/select 0x41,'a',@@version-- x", Context::Bare), "1 union select 1 , s , @@version --");
        assert_eq!(kinds("a.b <=> .5e3 || `c` # tail", Context::Bare), "a . b <=> 1 || q --");
        assert_eq!(kinds("1/*!50000union*/ /*!select*/ 2", Context::Bare), "1 union select 1");
        assert_eq!(kinds("x -- c\n y", Context::Bare), "x y");
        assert_eq!(kinds("1--1", Context::Bare), "1 - - 1");
        assert_eq!(kinds("N'a' x'41' it's", Context::Bare), "s s it s?");
        assert_eq!(kinds("a\0b\x0bc", Context::Bare), "a b c");
        assert_eq!(kinds("f(1);{x}", Context::Bare), "f ( 1 ) ; ?{ x ?}");
        assert_eq!(kinds("[dbo].[t] a[1]", Context::Bare), "q . q a ?[ 1 ?]");
        assert_eq!(kinds("1 /* open", Context::Bare), "1 --");
    }

    #[test]
    fn quoted() {
        assert_eq!(kinds("x' or 'a'='a", Context::Quoted(b'\'')), "s or s = s?");
        assert_eq!(kinds("x'' y' -- ", Context::Quoted(b'\'')), "s --");
        assert_eq!(kinds(r"x\' y' z", Context::Quoted(b'\'')), "s z");
        assert_eq!(kinds("a\")/* j */Or\0\"1\"=\"1\"--", Context::Quoted(b'"')), "s ) or s = s --");
        assert!(lex(b"no quote here", Context::Quoted(b'\'')).is_none());
    }

    #[test]
    fn token_budget() {
        let big = "1,".repeat(5000);
        assert!(lex(big.as_bytes(), Context::Bare).unwrap().truncated);
    }
}
