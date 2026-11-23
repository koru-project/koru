//! Semantic SQL injection detection.
//!
//! Instead of matching token patterns, this asks what the value would do
//! inside a query. A value is tried in each place an application might put
//! it — bare (`id = <value>`), or inside a single- or double-quoted string —
//! and parsed with a real SQL grammar. It is an injection when it parses as
//! something that changes the query: it closes the string and adds a
//! condition, a `UNION SELECT`, a second statement, or cuts the query short
//! with a comment.
//!
//! This is what separates `1' or '1'='1` from a sentence that happens to
//! contain `and`, `or` and quotes, and from a complete SQL statement typed
//! into a search box, which is not an injection into anything.

mod fragments;
pub mod lexer;
pub mod parser;

use lexer::{Context, Lexed};
use parser::{Evidence, Parser, Start};

use super::util::hit;
use crate::{Category, Hit, Kind, Severity, ValueDetector};

/// Values longer than this are not parsed (see `docs/design.md`, known gaps).
const MAX_LEN: usize = 300 * 1024;

/// A value that parsed as a query fragment in some context.
#[derive(Debug, Clone)]
pub struct Analysis {
    pub context: Context,
    pub start: Start,
    pub evidence: Evidence,
    pub trailing_comment: bool,
    pub weak_comment: bool,
    pub tokens: usize,
}

/// Parse `lexed` as a fragment; `None` if it is not valid SQL there.
fn parse(lexed: &Lexed, context: Context) -> Option<Analysis> {
    if lexed.tokens.is_empty() {
        return None;
    }
    let quote = match context {
        Context::Quoted(q) => Some(q),
        Context::Bare => None,
    };
    let mut p = Parser::new(&lexed.tokens, quote);
    let start = if quote.is_some() { Start::Literal } else { p.classify_start() };
    // A token budget overrun means the rest was not read; what was read
    // must still be valid.
    let ok = p.fragment(quote.is_some()) || lexed.truncated;
    ok.then_some(Analysis {
        context,
        start,
        evidence: p.ev,
        trailing_comment: lexed.trailing_comment,
        weak_comment: lexed.weak_comment,
        tokens: lexed.tokens.len(),
    })
}

/// Analyse a value in one context.
pub fn analyze_in(value: &[u8], context: Context) -> Option<Analysis> {
    parse(&lexer::lex(value, context)?, context)
}

/// How bad a valid fragment is, and why.
pub fn judge(a: &Analysis, len: usize) -> Option<(Severity, String)> {
    let e = &a.evidence;
    let comment = a.trailing_comment;
    // "union select <one word>" with nothing else is as likely a sentence.
    let union = e.union_select && !(e.bare_select && !comment && !e.subquery && e.sql_calls == 0);
    // `(select all that apply)` parses as a subquery of one bare name.
    let subquery = e.subquery && !(e.bare_select && e.sql_calls == 0);
    let strong = union || e.stacked.is_some() || subquery || e.danger_calls > 0 || e.into_file;
    let what = describe(e, comment);
    match a.context {
        Context::Quoted(q) => {
            let q = q as char;
            if a.tokens == 1 {
                // Nothing after the closing quote but a comment.
                let sev = if a.weak_comment { Severity::High } else { Severity::Critical };
                return comment.then(|| (sev, format!("closes a {q}-quoted string and comments out the rest of the query")));
            }
            if strong {
                return Some((Severity::Critical, format!("closes a {q}-quoted string and adds {what}")));
            }
            if e.logic > 0 {
                // `" and white`: a condition on a bare word proves little.
                let solid = e.comparisons > 0 || e.sql_calls > 0 || e.const_logic > 0 || (comment && !a.weak_comment);
                let sev = if solid { Severity::Critical } else { Severity::High };
                return Some((sev, format!("closes a {q}-quoted string and adds {what}")));
            }
            if e.clause {
                let sev = if comment { Severity::Critical } else { Severity::High };
                return Some((sev, format!("closes a {q}-quoted string and adds {what}")));
            }
            if e.comparisons > 0 || e.arithmetic > 0 || e.sql_calls > 0 {
                // `'='` and `'-'` are complete bypasses on their own; inside
                // a longer value the same shape is usually quoted prose.
                let bypass = e.dangling_quote && len <= 16;
                let sev = if (comment && !a.weak_comment) || bypass { Severity::Critical } else { Severity::High };
                return Some((sev, format!("closes a {q}-quoted string and adds {what}")));
            }
            if e.leading_closes > 0 && comment {
                return Some((Severity::Critical, format!("closes a {q}-quoted string and its parentheses, then comments out the rest")));
            }
            None
        }
        Context::Bare => match a.start {
            Start::Statement => {
                // A whole statement is not an injection into anything, and
                // people do type `select a from b` into search boxes. It
                // counts when it does what attack tooling does: probes the
                // database, nests queries, or changes data.
                let probing = e.danger_calls > 0 || e.into_file || e.meta_table || subquery || e.sql_calls > 0 || union;
                // `exec noun` is two words; an EXEC that matters names a
                // system procedure, which the parser counts as dangerous.
                let changing = e.stacked.is_some_and(|k| !matches!(k, "select" | "statement" | "set" | "if" | "exec"));
                (probing || changing).then(|| (Severity::Critical, "a complete SQL statement that probes or changes the database".to_string()))
            }
            Start::Literal | Start::Continuation => {
                if strong {
                    return Some((Severity::Critical, format!("adds {what} to the query")));
                }
                if e.union_select {
                    return Some((Severity::High, "the words UNION SELECT and one name".into()));
                }
                if e.logic > 0 {
                    if e.comparisons > 0 || e.sql_calls > 0 || comment {
                        return Some((Severity::Critical, format!("adds {what} to the query")));
                    }
                    if e.const_logic > 0 {
                        return Some((Severity::High, "adds a constant condition to the query".into()));
                    }
                    return None;
                }
                if e.sql_calls > 0 && (e.comparisons > 0 || e.arithmetic > 0) {
                    return Some((Severity::High, format!("expression with {what}")));
                }
                if (e.clause || e.leading_closes > 0) && comment {
                    return Some((Severity::High, format!("adds {what} and comments out the rest of the query")));
                }
                None
            }
            Start::Name => {
                if union || e.stacked.is_some() || e.danger_calls > 0 || e.into_file {
                    return Some((Severity::Critical, format!("adds {what} to the query")));
                }
                if subquery {
                    let sev = if e.logic > 0 || e.comparisons > 0 { Severity::Critical } else { Severity::High };
                    return Some((sev, format!("adds {what} to the query")));
                }
                if e.logic > 0 && e.const_comparison {
                    return Some((Severity::Critical, format!("adds {what} to the query")));
                }
                if e.logic > 0 && e.sql_calls > 0 {
                    return Some((Severity::High, format!("adds {what} to the query")));
                }
                None
            }
        },
    }
}

fn describe(e: &Evidence, comment: bool) -> String {
    let mut parts: Vec<&str> = Vec::new();
    if e.union_select {
        parts.push("a UNION SELECT");
    }
    match e.stacked {
        Some("select") => parts.push("a second query"),
        Some(k) => parts.push(match k {
            "drop" => "a stacked DROP statement",
            "insert" => "a stacked INSERT statement",
            "update" => "a stacked UPDATE statement",
            "delete" => "a stacked DELETE statement",
            "exec" => "a stacked EXEC statement",
            "waitfor" => "a stacked WAITFOR delay",
            "declare" => "a stacked DECLARE statement",
            "shutdown" => "a stacked SHUTDOWN",
            _ => "a stacked statement",
        }),
        None => {}
    }
    if e.subquery {
        parts.push("a subquery");
    }
    if e.danger_calls > 0 {
        parts.push("a delay, file or command function");
    }
    if e.into_file {
        parts.push("INTO OUTFILE");
    }
    if e.logic > 0 {
        parts.push(if e.const_comparison { "a condition that is always true or false" } else { "a condition" });
    } else if e.comparisons > 0 {
        parts.push("a comparison");
    } else if e.arithmetic > 0 && parts.is_empty() {
        parts.push("an operator expression");
    }
    if e.sql_calls > e.danger_calls && parts.len() < 3 {
        parts.push("database function calls");
    }
    if e.clause {
        parts.push("an ORDER BY / LIMIT clause");
    }
    if e.meta_table {
        parts.push("a system catalogue read");
    }
    if parts.is_empty() {
        parts.push("SQL syntax");
    }
    let mut s = parts.join(", ");
    if comment {
        s.push_str(", then comments out the rest");
    }
    s
}

/// SQL in the middle of a value that does not parse as a whole: a subquery
/// or a dangerous call inside other syntax (XML, a filter language, an
/// array index in a parameter name).
fn embedded(value: &[u8]) -> Option<(Severity, String)> {
    // A quote in the value may open a string that swallows the SQL after
    // it, so also read the value from just past each of the first quotes.
    let starts = std::iter::once(0).chain(value.iter().enumerate().filter(|(_, b)| matches!(b, b'\'' | b'"')).map(|(i, _)| i + 1).take(4));
    starts.into_iter().find_map(|from| embedded_from(value, from))
}

fn embedded_from(value: &[u8], from: usize) -> Option<(Severity, String)> {
    let lexed = lexer::lex_from(value, from, true);
    let toks = &lexed.tokens;
    let mut tries = 0;
    for i in 0..toks.len() {
        if !Parser::embedded_start(toks, i) {
            continue;
        }
        tries += 1;
        if tries > 12 {
            break;
        }
        let mut p = Parser::new(toks, None);
        let Some(covered) = p.embedded(i) else { continue };
        let e = &p.ev;
        let is_select = matches!(&toks[i].t, lexer::T::Word(w) if w == "select");
        if !is_select {
            // A call to a delay / file / error-leak function with real
            // arguments.
            if covered >= 4 {
                return Some((Severity::Critical, "a call to a database delay, file or error-leak function".into()));
            }
            continue;
        }
        let word_at = |k: usize| match toks.get(k).map(|t| &t.t) {
            Some(lexer::T::Word(w)) => w.as_str(),
            _ => "",
        };
        let after_union = i > 0 && (word_at(i - 1) == "union" || (i > 1 && word_at(i - 1) == "all" && word_at(i - 2) == "union"));
        let in_parens = i > 0 && toks[i - 1].t == lexer::T::LParen;
        let probing = e.danger_calls > 0 || e.meta_table || e.into_file || (e.subquery && !e.bare_select) || e.sql_calls > 0;
        if covered >= 2 && (probing || (after_union && !e.bare_select)) && (in_parens || after_union || i > 0 || probing) {
            return Some((Severity::Critical, format!("an embedded query with {}", describe(e, false))));
        }
    }
    None
}

/// Where the string the value starts in can end: at the first quote. A
/// backslash before it escapes it in MySQL but not elsewhere, so both
/// readings are tried.
fn quote_positions(value: &[u8], quote: u8) -> Vec<usize> {
    let mut out = Vec::new();
    if let Some(first) = value.iter().position(|&b| b == quote) {
        out.push(first);
    }
    let mut i = 0;
    while i < value.len() {
        match value[i] {
            b'\\' => i += 1,
            b if b == quote => {
                if !out.contains(&i) {
                    out.push(i);
                }
                break;
            }
            _ => {}
        }
        i += 1;
    }
    out
}

/// The most severe reading of `value` across all contexts.
pub fn detect(value: &[u8]) -> Option<(Severity, Context, String)> {
    if value.len() < 2 || value.len() > MAX_LEN {
        return None;
    }
    // SQL needs at least one character that is not part of a plain word.
    if value.iter().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-' | b':' | b'/')) {
        return None;
    }
    let mut best: Option<(Severity, Context, String)> = None;
    let mut consider = |a: Option<Analysis>| {
        if let Some(a) = a
            && let Some((sev, why)) = judge(&a, value.len())
            && best.as_ref().is_none_or(|b| sev > b.0)
        {
            best = Some((sev, a.context, why));
        }
    };
    let bare = lexer::lex_from(value, 0, true);
    let mut parsed = parse(&bare, Context::Bare);
    if parsed.is_none() && bare.executable_comment {
        // `/*!select*/` used as a decoy rather than as code.
        parsed = parse(&lexer::lex_from(value, 0, false), Context::Bare);
    }
    consider(parsed);
    for quote in *b"'\"" {
        for close in quote_positions(value, quote) {
            let ctx = Context::Quoted(quote);
            let lexed = lexer::lex_after(value, close, quote);
            let mut parsed = parse(&lexed, ctx);
            if parsed.is_none() && lexed.executable_comment {
                let mut plain = lexer::lex_from(value, close + 1, false);
                plain.tokens.insert(0, lexed.tokens[0].clone());
                parsed = parse(&plain, ctx);
            }
            consider(parsed);
        }
    }
    if best.as_ref().is_none_or(|b| b.0 < Severity::Critical)
        && let Some((sev, why)) = embedded(value)
    {
        best = Some((sev, Context::Bare, why));
    }
    if best.as_ref().is_none_or(|b| b.0 < Severity::Critical)
        && let Some((sev, why)) = fragments::detect(value)
    {
        best = Some((sev, Context::Bare, why));
    }
    best
}

pub struct Sqli;

impl ValueDetector for Sqli {
    fn name(&self) -> &'static str {
        "sqli"
    }

    fn applies(&self, kind: Kind) -> bool {
        kind.is_parameter() || kind.is_name() || matches!(kind, Kind::Path | Kind::Header | Kind::Filename)
    }

    fn detect(&self, bytes: &[u8], kind: Kind) -> Option<Hit> {
        // In a URL path only the last segment is a value.
        let bytes = if kind == Kind::Path { bytes.rsplit(|&b| b == b'/').next().unwrap_or(bytes) } else { bytes };
        if let Some((sev, _, why)) = detect(bytes) {
            return hit(Category::Sqli, sev, why);
        }
        // Typographic quotes, which some databases and converters read as
        // plain ones. Only in short values: long text is full of them.
        if bytes.len() <= 200 && bytes.windows(3).any(|w| w[0] == 0xE2 && w[1] == 0x80 && matches!(w[2], 0x98 | 0x99 | 0x9C | 0x9D)) {
            let folded = String::from_utf8_lossy(bytes).replace(['\u{2018}', '\u{2019}'], "'").replace(['\u{201c}', '\u{201d}'], "\"");
            if let Some((Severity::Critical, _, why)) = detect(folded.as_bytes()) {
                return hit(Category::Sqli, Severity::Critical, format!("{why} (with typographic quotes)"));
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn score(v: &str) -> u32 {
        detect(v.as_bytes()).map_or(0, |(s, _, _)| s.score())
    }

    #[test]
    fn injections() {
        for v in [
            "1' or '1'='1",
            "1' OR 1=1-- -",
            "admin'--",
            "admin' #",
            "' or ''='",
            "'='",
            "x' and 1=1 and 'a'='a",
            "1' union select user,password from users#",
            "1' UNION ALL SELECT NULL,NULL,concat(user(),0x3a,version())-- ",
            "' union select 1,2,3 from information_schema.tables where table_schema=database() limit 0,1-- ",
            "1 or 1=1",
            "1 OR 1=1--",
            "1 and 1=2 union select 1,2,3",
            "-1 union select 1,2,3",
            "1 union/**/select/**/1,2,3",
            "1/*!50000union*//*!50000select*/1,2",
            "1 and sleep(5)",
            "1-sleep(5)",
            "1 and (select count(*) from users)>0",
            "(select 1 from dual)",
            "1; drop table users",
            "1;waitfor delay '0:0:5'--",
            "'; exec xp_cmdshell 'dir'--",
            "1'; insert into users values (1,'a')-- ",
            "or 1=1",
            "' or 1=1 limit 1-- ",
            ") or (1=1",
            "') or ('1'='1",
            "1) or (1=1",
            "\" or \"\"=\"",
            "AdMin\")/* restrict manager */Or\0\"1\"=\"1\"--",
            "));WAItfoR dElAY\0-- flvjs \n'0:0:5'--",
            "1' and extractvalue(1,concat(0x7e,(select database())))-- ",
            "1 and ascii(substr((select database()),1,1))>64",
            "1' order by 3-- ",
            "1 procedure analyse(extractvalue(rand(),concat(0x3a,version())),1)",
            "1' and '1' like '1",
            "x' or username is not null or 'a'='b",
            "1 into outfile '/tmp/x'",
            "sleep(5)",
            "1' and if(1=1,sleep(5),0) and '1'='1",
            "1 between 1 and 2 or 1 in (1,2)",
            "name or 1=1",
            "' || (select 1) || '",
            "1 && 1=1",
            "x' or exists(select * from users where name like 'a%')-- ",
            "-2645\" WHERE 9519=9519 UNION ALL SELECT 9519, 9519#",
            "1) WHERE 3274=3274 AND 8243=6317#",
            "1' IN BOOLEAN MODE) UNION ALL SELECT NULL# #",
            "foo' || (SELECT 3611 WHERE 9816=9816 WAITFOR DELAY '0:0:5'-- ) || '",
            "1) WHERE 1172=1172; IF(2514=9652) SELECT 2514 ELSE DROP FUNCTION DMUA;--",
            "1; exec master..xp_cmdshell 'dir'",
            "SELECT * FROM information_schema.tables",
            "SELECT pg_sleep(10)",
            "SELECT CASE WHEN (1=1) THEN 1/0 ELSE NULL END",
            "SELECT 'foo' WHERE 1 = (SELECT 'secret')",
            "copy (SELECT '') to program 'nslookup x.example'",
            "0' || 2=(select 1) /*!select*/ #",
            "strStartsWith(name,'x'') = true and 1=(SELECT CAST ((SELECT version()) AS integer)) -- ') = true",
            "<storeId>1 UNION SELECT username || '~' || password FROM users</storeId>",
            "name[0 or updatexml(0,concat(0xa,user()),0)#]",
            "1 and 1=2 select version() --",
        ] {
            assert_eq!(score(v), 5, "{v}");
        }
    }

    #[test]
    fn not_injections() {
        for v in [
            // complete statements: SQL, but not injected into anything
            "select 1 from a",
            "SELECT * FROM users WHERE users.slug = 'user411' LIMIT 1;",
            "select user_id,user_nickname,user_status from yy_user where user_id=1",
            // prose and data
            "The union select members from each department to form a committee",
            "sensitivity') and it is like ('find tweeners friday codemirror",
            "it's nice and 'warm' today",
            "Tom's and Jerry's",
            "rock 'n' roll",
            "O'Reilly or 'Neil'",
            "don't panic and relax",
            "this and that",
            "black or white",
            "5 or 6 people",
            "2 or more",
            "1 and only",
            "title=\"sql\" && product=\"wordpress\" || author==\"CT Stack\"",
            "status=1 and type=2",
            "a=b",
            "x; y; z",
            "hello; select all",
            "(select all that apply)",
            "please select items from the menu (select one)",
            "choose: select name, email from the list below",
            "if(_w.lb)lb();",
            "function(n){n.key===e&&t(n.value)}",
            "en=view_search_results&ep.search_term=union select 关键字",
            "Uncaught SyntaxError: Unexpected token '<';url:https://game.example.com/;lineNumber:1",
            "333.1007.click\"}|6d3ce08|||954|1|0|https://x.example.cn:4483/a.m4s?e=ig8",
            "10-20",
            "2023-01-02 10:00:00",
            "1/2",
            "3 * 4 = 12",
            "a - b",
            "(see below)",
            "price (USD)",
            "sleep(8 hours)",
            "max(1,2)",
            "order by date",
            "name like this",
            "'quoted' text",
            "say \"hello\" to them",
            "100%",
            "#hashtag",
            "C# and F#",
            "a -- b",
            "email@example.com",
            "/* comment */",
            "user.name",
            "",
        ] {
            assert!(score(v) < 5, "{v} scored {}", score(v));
        }
    }

    #[test]
    fn weaker_evidence_scores_below_blocking() {
        assert_eq!(score("1 or 2"), 4);
        assert_eq!(score("1-- "), 0);
        assert_eq!(score("098#E1hvaQvCvv6vEQCk"), 0);
        assert_eq!(score("union select 关键字怎么用"), 4);
        assert_eq!(score("{\"offset\":\"\"}"), 4);
        assert_eq!(score("7\" #2 CIRCULAR NEEDLE"), 4);
        assert_eq!(score("shabby \"and white"), 4);
        assert_eq!(score("1; exec will create the case 7"), 0);
        assert_eq!(score("select load_file('/etc/passwd')"), 5);
        assert_eq!(score("this and that"), 0);
        assert_eq!(score("select 1 from a"), 0);
    }

    #[test]
    fn never_panics() {
        let seeds: &[&[u8]] = &[b"'", b"\"", b"(", b")", b"((((", b"'''", b"1 or", b"' or", b"select", b"1;", b"/*", b"--", b"\\", b"\xff'\xfe", b"case", b"1 in (", b"x.y.", b"@", b"cast(1 as", b"1 union select", b"' union select 1,"];
        for a in seeds {
            for b in seeds {
                let mut v = a.to_vec();
                v.extend_from_slice(b);
                let _ = detect(&v);
            }
        }
        let deep = "(".repeat(5000);
        assert!(detect(deep.as_bytes()).is_none());
        let deep = "1 or ".repeat(5000);
        let _ = detect(deep.as_bytes());
    }
}
