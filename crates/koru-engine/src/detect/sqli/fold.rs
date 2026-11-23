//! Token folding (C: `libinjection_sqli_fold`, `syntax_merge_words`).
//!
//! Folding reduces the token stream to at most [`MAX_TOKENS`] tokens by
//! collapsing sub-expressions ("1+1" -> "1", "foo.bar" -> "foo", ...). The
//! control flow below follows the C line by line; `pos` is where the next
//! token goes, `left` is how many tokens are already final.

use super::lookup::{cstrcasecmp, lookup_word};
use super::tokenizer::{State, Token, ty};
use super::{MAX_TOKENS, TOKEN_SIZE};

/// C: `st_is_arithmetic_op`.
fn is_arithmetic_op(t: &Token) -> bool {
    t.kind == ty::OPERATOR && t.len == 1 && matches!(t.val[0], b'*' | b'/' | b'-' | b'+' | b'%')
}

/// C: `st_is_unary_op`.
fn is_unary_op(t: &Token) -> bool {
    if t.kind != ty::OPERATOR {
        return false;
    }
    match t.len {
        1 => matches!(t.val[0], b'+' | b'-' | b'!' | b'~'),
        2 => t.val[0] == b'!' && t.val[1] == b'!',
        3 => cstrcasecmp(b"NOT", &t.val[..3]) == 0,
        _ => false,
    }
}

/// Does the (truncated) token value equal `word`, ASCII case-insensitively?
/// C: `cstrcasecmp(word, t.val, t.len) == 0`.
fn value_is(t: &Token, word: &[u8]) -> bool {
    cstrcasecmp(word, t.value()) == 0
}

/// Types allowed as the first half of a merged phrase.
fn mergeable_first(k: u8) -> bool {
    matches!(
        k,
        ty::KEYWORD
            | ty::BAREWORD
            | ty::OPERATOR
            | ty::UNION
            | ty::FUNCTION
            | ty::EXPRESSION
            | ty::TSQL
            | ty::SQLTYPE
    )
}

/// Words that are functions when followed by `(` even though they are common
/// enough as column names to be tokenized as bare words.
const FUNCTION_WORDS: [&[u8]; 11] = [
    b"USER_ID",
    b"USER_NAME",
    b"DATABASE",
    b"PASSWORD",
    b"USER",
    b"CURRENT_USER",
    b"CURRENT_DATE",
    b"CURRENT_TIME",
    b"CURRENT_TIMESTAMP",
    b"LOCALTIME",
    b"LOCALTIMESTAMP",
];

impl State<'_> {
    #[inline]
    fn k(&self, i: usize) -> u8 {
        self.tokenvec[i].kind
    }

    /// C: `syntax_merge_words`. Tries to merge tokens `a` and `b` into one
    /// multi-word phrase ("UNION" + "ALL" -> "UNION ALL").
    fn syntax_merge_words(&mut self, a: usize, b: usize) -> bool {
        let ta = self.tokenvec[a];
        let tb = self.tokenvec[b];
        if !mergeable_first(ta.kind) {
            return false;
        }
        if !(mergeable_first(tb.kind) || tb.kind == ty::LOGIC_OPERATOR) {
            return false;
        }

        let sz1 = ta.len;
        let sz2 = tb.len;
        let sz3 = sz1 + sz2 + 1; // +1 for the space in the middle
        if sz3 >= TOKEN_SIZE {
            return false;
        }
        let mut tmp = [0u8; TOKEN_SIZE];
        tmp[..sz1].copy_from_slice(&ta.val[..sz1]);
        tmp[sz1] = b' ';
        tmp[sz1 + 1..sz3].copy_from_slice(&tb.val[..sz2]);

        let ch = lookup_word(&tmp[..sz3]);
        if ch != 0 {
            self.tokenvec[a].assign(ch, ta.pos, sz3, &tmp[..sz3]);
            true
        } else {
            false
        }
    }

    /// The special cases applied once the window is full. The patterns are
    /// inherently about the first five tokens; the slice pattern keeps
    /// compiling (and keeps its meaning) if [`MAX_TOKENS`] grows.
    fn full_window_is_reducible(&self) -> bool {
        use ty::{
            BAREWORD as N, COMMA, LEFTPARENS as LP, NUMBER as ONE, OPERATOR as O, RIGHTPARENS as RP,
        };
        let [t0, t1, t2, t3, t4, ..] = self.tokenvec.map(|t| t.kind);
        (t0 == ONE && (t1 == O || t1 == COMMA) && t2 == LP && t3 == ONE && t4 == RP)
            || (t0 == N && t1 == O && t2 == LP && (t3 == N || t3 == ONE) && t4 == RP)
            || (t0 == ONE && t1 == RP && t2 == COMMA && t3 == LP && t4 == ONE)
            || (t0 == N && t1 == RP && t2 == O && t3 == LP && t4 == N)
    }

    /// Read tokens into `tokenvec[pos]` until `want` unprocessed tokens are
    /// available (or input / window is exhausted). Comments are remembered in
    /// `last_comment` instead of being stored.
    fn fill(
        &mut self,
        more: &mut bool,
        pos: &mut usize,
        left: usize,
        want: usize,
        last_comment: &mut Token,
    ) {
        while *more && *pos <= MAX_TOKENS && (*pos - left) < want {
            self.current = *pos;
            *more = self.tokenize();
            if *more {
                if self.current().kind == ty::COMMENT {
                    *last_comment = *self.current();
                } else {
                    last_comment.kind = 0;
                    *pos += 1;
                }
            }
        }
    }

    /// Tokenize and fold the input (C: `libinjection_sqli_fold`). Returns the
    /// number of tokens left in the vector (at most [`MAX_TOKENS`], except for
    /// the `{ `` ` early exit, which the fingerprint step turns into "X").
    //
    // The rule chains below are kept one branch per C rule, in the C order,
    // even where neighbouring rules have identical bodies: the order is
    // significant and a 1:1 mapping is what makes the port auditable.
    #[allow(clippy::if_same_then_else)]
    pub fn fold(&mut self) -> usize {
        let mut last_comment = Token::EMPTY;
        // Where the NEXT token goes.
        let mut pos: usize = 0;
        // How many tokens are already folded / part of the fingerprint.
        let mut left: usize = 0;
        let mut more = true;

        // Skip all initial comments, left-parens, sqltypes and unary operators.
        self.current = 0;
        while more {
            more = self.tokenize();
            let cur = self.current();
            if !(cur.kind == ty::COMMENT
                || cur.kind == ty::LEFTPARENS
                || cur.kind == ty::SQLTYPE
                || is_unary_op(cur))
            {
                break;
            }
        }

        if !more {
            // Input was only comments, unary operators or '('.
            return 0;
        }
        pos += 1;

        loop {
            // Window full: a few special cases that free it up again.
            if pos >= MAX_TOKENS && self.full_window_is_reducible() {
                if pos > MAX_TOKENS {
                    self.tokenvec[1] = self.tokenvec[MAX_TOKENS];
                    pos = 2;
                } else {
                    pos = 1;
                }
                left = 0;
            }

            if !more || left >= MAX_TOKENS {
                left = pos;
                break;
            }

            // Get up to two tokens.
            self.fill(&mut more, &mut pos, left, 2, &mut last_comment);
            if pos - left < 2 {
                left = pos;
                continue;
            }

            let k0 = self.k(left);
            let k1 = self.k(left + 1);

            if k0 == ty::STRING && k1 == ty::STRING {
                // "foo" "bar" is valid SQL: ignore the second string.
                pos -= 1;
                self.stats_folds += 1;
                continue;
            } else if k0 == ty::SEMICOLON && k1 == ty::SEMICOLON {
                // Fold away repeated semicolons.
                pos -= 1;
                self.stats_folds += 1;
                continue;
            } else if (k0 == ty::OPERATOR || k0 == ty::LOGIC_OPERATOR)
                && (is_unary_op(&self.tokenvec[left + 1]) || k1 == ty::SQLTYPE)
            {
                pos -= 1;
                self.stats_folds += 1;
                left = 0;
                continue;
            } else if k0 == ty::LEFTPARENS && is_unary_op(&self.tokenvec[left + 1]) {
                pos -= 1;
                self.stats_folds += 1;
                left = left.saturating_sub(1);
                continue;
            } else if self.syntax_merge_words(left, left + 1) {
                pos -= 1;
                self.stats_folds += 1;
                left = left.saturating_sub(1);
                continue;
            } else if k0 == ty::SEMICOLON
                && k1 == ty::FUNCTION
                && matches!(self.tokenvec[left + 1].val[0], b'I' | b'i')
                && matches!(self.tokenvec[left + 1].val[1], b'F' | b'f')
            {
                // IF is normally a function, except in Transact-SQL where it
                // is a control-flow keyword after a semicolon.
                self.tokenvec[left + 1].kind = ty::TSQL;
                continue;
            } else if (k0 == ty::BAREWORD || k0 == ty::VARIABLE)
                && k1 == ty::LEFTPARENS
                && FUNCTION_WORDS
                    .iter()
                    .any(|w| value_is(&self.tokenvec[left], w))
            {
                self.tokenvec[left].kind = ty::FUNCTION;
                continue;
            } else if k0 == ty::KEYWORD
                && (value_is(&self.tokenvec[left], b"IN")
                    || value_is(&self.tokenvec[left], b"NOT IN"))
            {
                // "IN (" is an operator, a lone "IN" is nothing special.
                self.tokenvec[left].kind = if k1 == ty::LEFTPARENS {
                    ty::OPERATOR
                } else {
                    ty::BAREWORD
                };
                continue;
            } else if k0 == ty::OPERATOR
                && (value_is(&self.tokenvec[left], b"LIKE")
                    || value_is(&self.tokenvec[left], b"NOT LIKE"))
            {
                if k1 == ty::LEFTPARENS
                    && !(left > 0
                        && matches!(
                            self.k(left - 1),
                            ty::NUMBER | ty::STRING | ty::BAREWORD | ty::VARIABLE | ty::RIGHTPARENS
                        ))
                {
                    // SELECT LIKE(...: it is a function.
                    self.tokenvec[left].kind = ty::FUNCTION;
                }
            } else if k0 == ty::SQLTYPE
                && matches!(
                    k1,
                    ty::BAREWORD
                        | ty::NUMBER
                        | ty::SQLTYPE
                        | ty::LEFTPARENS
                        | ty::FUNCTION
                        | ty::VARIABLE
                        | ty::STRING
                )
            {
                self.tokenvec[left] = self.tokenvec[left + 1];
                pos -= 1;
                self.stats_folds += 1;
                left = 0;
                continue;
            } else if k0 == ty::COLLATE && k1 == ty::BAREWORD {
                // Too many collation types: a bareword with "_" is a SQLTYPE.
                if self.tokenvec[left + 1].cstr().contains(&b'_') {
                    self.tokenvec[left + 1].kind = ty::SQLTYPE;
                    left = 0;
                }
            } else if k0 == ty::BACKSLASH {
                if is_arithmetic_op(&self.tokenvec[left + 1]) {
                    // T-SQL parses '\%1' as '0 % 1'.
                    self.tokenvec[left].kind = ty::NUMBER;
                } else {
                    // ... and '\1' as '1': drop the backslash.
                    self.tokenvec[left] = self.tokenvec[left + 1];
                    pos -= 1;
                    self.stats_folds += 1;
                }
                left = 0;
                continue;
            } else if (k0 == ty::LEFTPARENS && k1 == ty::LEFTPARENS)
                || (k0 == ty::RIGHTPARENS && k1 == ty::RIGHTPARENS)
            {
                pos -= 1;
                left = 0;
                self.stats_folds += 1;
                continue;
            } else if k0 == ty::LEFTBRACE && k1 == ty::BAREWORD {
                // MySQL degenerate case "{ ``.``.id }": just blacklist "{ ``".
                if self.tokenvec[left + 1].len == 0 {
                    self.tokenvec[left + 1].kind = ty::EVIL;
                    return left + 2;
                }
                // ODBC / MySQL "{foo expr}" --> expr: strip the "{ foo" part.
                left = 0;
                pos -= 2;
                self.stats_folds += 2;
                continue;
            } else if k1 == ty::RIGHTBRACE {
                pos -= 1;
                left = 0;
                self.stats_folds += 1;
                continue;
            }

            // No two-token rule matched (or one fell through): get one more.
            self.fill(&mut more, &mut pos, left, 3, &mut last_comment);
            if pos - left < 3 {
                left = pos;
                continue;
            }

            // Re-read: the fall-through rules above may have changed types.
            let k0 = self.k(left);
            let k1 = self.k(left + 1);
            let k2 = self.k(left + 2);
            let unary1 = is_unary_op(&self.tokenvec[left + 1]);

            if k0 == ty::NUMBER && k1 == ty::OPERATOR && k2 == ty::NUMBER {
                pos -= 2;
                left = 0;
                continue;
            } else if k0 == ty::OPERATOR && k1 != ty::LEFTPARENS && k2 == ty::OPERATOR {
                left = 0;
                pos -= 2;
                continue;
            } else if k0 == ty::LOGIC_OPERATOR && k2 == ty::LOGIC_OPERATOR {
                pos -= 2;
                left = 0;
                continue;
            } else if k0 == ty::VARIABLE
                && k1 == ty::OPERATOR
                && matches!(k2, ty::VARIABLE | ty::NUMBER | ty::BAREWORD)
            {
                pos -= 2;
                left = 0;
                continue;
            } else if matches!(k0, ty::BAREWORD | ty::NUMBER)
                && k1 == ty::OPERATOR
                && matches!(k2, ty::NUMBER | ty::BAREWORD)
            {
                pos -= 2;
                left = 0;
                continue;
            } else if matches!(k0, ty::BAREWORD | ty::NUMBER | ty::VARIABLE | ty::STRING)
                && k1 == ty::OPERATOR
                && self.tokenvec[left + 1].cstr() == b"::"
                && k2 == ty::SQLTYPE
            {
                pos -= 2;
                left = 0;
                self.stats_folds += 2;
                continue;
            } else if matches!(k0, ty::BAREWORD | ty::NUMBER | ty::STRING | ty::VARIABLE)
                && k1 == ty::COMMA
                && matches!(k2, ty::NUMBER | ty::BAREWORD | ty::STRING | ty::VARIABLE)
            {
                pos -= 2;
                left = 0;
                continue;
            } else if matches!(k0, ty::EXPRESSION | ty::GROUP | ty::COMMA)
                && unary1
                && k2 == ty::LEFTPARENS
            {
                // "SELECT + (", "LIMIT + (": remove the unary operator.
                self.tokenvec[left + 1] = self.tokenvec[left + 2];
                pos -= 1;
                left = 0;
                continue;
            } else if matches!(k0, ty::KEYWORD | ty::EXPRESSION | ty::GROUP)
                && unary1
                && matches!(
                    k2,
                    ty::NUMBER | ty::BAREWORD | ty::VARIABLE | ty::STRING | ty::FUNCTION
                )
            {
                // "select - 1": remove the unary operator.
                self.tokenvec[left + 1] = self.tokenvec[left + 2];
                pos -= 1;
                left = 0;
                continue;
            } else if k0 == ty::COMMA
                && unary1
                && matches!(k2, ty::NUMBER | ty::BAREWORD | ty::VARIABLE | ty::STRING)
            {
                // ", -1" -> ",1", then back up so "1,-1" -> "1" can fold.
                // pos - left >= 3 here, so the subtraction cannot underflow.
                self.tokenvec[left + 1] = self.tokenvec[left + 2];
                left = 0;
                pos -= 3;
                continue;
            } else if k0 == ty::COMMA && unary1 && k2 == ty::FUNCTION {
                // "1,-sin(1)" -> "1,sin(1)".
                self.tokenvec[left + 1] = self.tokenvec[left + 2];
                pos -= 1;
                left = 0;
                continue;
            } else if k0 == ty::BAREWORD && k1 == ty::DOT && k2 == ty::BAREWORD {
                // databasename.table: ignore the ".n".
                pos -= 2;
                left = 0;
                continue;
            } else if k0 == ty::EXPRESSION && k1 == ty::DOT && k2 == ty::BAREWORD {
                // select . `foo` --> select `foo`
                self.tokenvec[left + 1] = self.tokenvec[left + 2];
                pos -= 1;
                left = 0;
                continue;
            } else if k0 == ty::FUNCTION
                && k1 == ty::LEFTPARENS
                && k2 != ty::RIGHTPARENS
                && value_is(&self.tokenvec[left], b"USER")
            {
                // USER() takes no arguments; "User(foo)" is not the function.
                self.tokenvec[left].kind = ty::BAREWORD;
            }

            // No folding: the left-most token is final. Keep the other two.
            left += 1;
        }

        // With room to spare, add a trailing comment back.
        if left < MAX_TOKENS && last_comment.kind == ty::COMMENT {
            self.tokenvec[left] = last_comment;
            left += 1;
        }

        // Sometimes one extra token is grabbed to decide the type of the last.
        left.min(MAX_TOKENS)
    }
}
