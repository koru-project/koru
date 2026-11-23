//! Injections the parser cannot read because they are cut short.
//!
//! A scanner often sends only the start of a payload (`" union select`,
//! `";waitfor delay '`), and some payloads hide in syntax the grammar does
//! not model. These shapes are recognised on a flattened copy of the text.

use crate::Severity;
use crate::detect::util::{find, has};

/// Lowercase, comments removed, whitespace runs collapsed to one space.
fn flatten(value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(value.len());
    let mut i = 0;
    while i < value.len() {
        if value[i..].starts_with(b"/*") {
            let end = find(&value[i + 2..], b"*/").map_or(value.len(), |e| i + 2 + e + 2);
            if !out.ends_with(b" ") {
                out.push(b' ');
            }
            // MySQL runs what is inside `/*! … */` and `/*!50000 … */`.
            if value[i..].starts_with(b"/*!") {
                let inner = &value[i + 3..end.saturating_sub(2).max(i + 3)];
                let skip = inner.iter().take_while(|b| b.is_ascii_digit()).count();
                out.extend(inner[skip..].trim_ascii().iter().map(u8::to_ascii_lowercase));
                out.push(b' ');
            }
            i = end;
            continue;
        }
        let b = value[i];
        if b.is_ascii_whitespace() || b == 0x0b || b == 0xa0 {
            if !out.ends_with(b" ") {
                out.push(b' ');
            }
        } else {
            out.push(b.to_ascii_lowercase());
        }
        i += 1;
    }
    out
}

const STATEMENTS: &[&str] = &[
    "waitfor delay", "insert into", "delete from", "drop table", "drop database", "exec ", "exec(", "execute ",
    "declare @", "shutdown", "create table", "create user", "alter table", "alter user", "truncate table", "update ",
    "replace into", "grant ", "load data", "copy ",
];
const DELAYS: &[&str] = &["sleep(", "benchmark(", "pg_sleep(", "waitfor delay", "dbms_lock.sleep(", "dbms_pipe.receive_message("];

fn starts_with_any(s: &[u8], words: &[&str]) -> bool {
    words.iter().any(|w| s.starts_with(w.as_bytes()))
}

fn union_select(s: &[u8]) -> bool {
    ["union select", "union all select", "union distinct select", "union distinctrow select"].iter().any(|u| {
        // The keyword pair must end there or go on as a select list would.
        s.strip_prefix(u.as_bytes()).is_some_and(|r| r.is_empty() || !r[0].is_ascii_alphanumeric() && r[0] != b'_')
    })
}

pub fn detect(value: &[u8]) -> Option<(Severity, String)> {
    if value.len() > 4096 {
        return None;
    }
    let flat = flatten(value);
    let s = flat.trim_ascii();
    let exec_comment = has(value, "/*!") || has(value, "/*+") || has(value, "/* +") || has(value, "/* !");

    // After the quote that closes the application's string.
    for (i, &b) in s.iter().enumerate().filter(|(_, b)| matches!(b, b'\'' | b'"' | b'`')).take(6) {
        let mut rest = s[i + 1..].trim_ascii_start();
        while let Some(r) = rest.strip_prefix(b")") {
            rest = r.trim_ascii_start();
        }
        let q = b as char;
        if union_select(rest) {
            return Some((Severity::Critical, format!("closes a {q}-quoted string and starts a UNION SELECT")));
        }
        if let Some(stmt) = rest.strip_prefix(b";") {
            let stmt = stmt.trim_ascii_start();
            // `; select name(`, `; select @@version`, `; select … from …`
            let select = stmt.strip_prefix(b"select").is_some_and(|list| {
                if !list.first().is_some_and(|c| matches!(c, b' ' | b'*' | b'@' | b'(')) {
                    return false;
                }
                let list = list.trim_ascii_start();
                let name = list.iter().take_while(|c| c.is_ascii_alphanumeric() || **c == b'_').count();
                list.starts_with(b"@") || list.starts_with(b"*") || (name > 0 && list.get(name) == Some(&b'(')) || has(list, " from ")
            });
            if starts_with_any(stmt, STATEMENTS) || select {
                return Some((Severity::Critical, format!("closes a {q}-quoted string and starts a new statement")));
            }
            // `admin';`: the value ends the statement right after the string.
            let before = &s[..i];
            let token = !before.is_empty() && before.len() <= 100 && !before.iter().any(|c| c.is_ascii_whitespace() || matches!(c, b'\'' | b'"' | b'`' | b'=' | b'(' | b'{'));
            if stmt.is_empty() && token && b != b'`' {
                return Some((Severity::Critical, format!("closes a {q}-quoted string and ends the statement")));
            }
        }
        let mut call = rest;
        for op in ["+", "-", "||", "*", "and ", "or ", "&&", "|"] {
            if let Some(r) = call.strip_prefix(op.as_bytes()) {
                call = r.trim_ascii_start();
                break;
            }
        }
        if starts_with_any(call, DELAYS) {
            return Some((Severity::Critical, format!("closes a {q}-quoted string and calls a delay function")));
        }
        // `' or json_valid (id);`, `' and starts_with(password,…) and 'true`:
        // a condition that calls a function, in a value that ends the way
        // an injection does.
        if let Some(cond) = rest.strip_prefix(b"or ").or_else(|| rest.strip_prefix(b"and ")) {
            let name = cond.iter().take_while(|c| c.is_ascii_alphanumeric() || **c == b'_').count();
            let call = name >= 2 && cond[name..].trim_ascii_start().starts_with(b"(");
            let index = name >= 2 && cond[name..].starts_with(b"[") || cond[name..].starts_with(b"~");
            let ended = s.ends_with(b"--") || s.ends_with(b"#") || s.ends_with(b";");
            // …and 'true : the value re-opens the string it closed.
            let reentry = s.iter().rposition(|c| *c == b).filter(|&last| last > i).is_some_and(|last| {
                let after = &s[last + 1..];
                let before = s[..last].trim_ascii_end();
                after.len() <= 10 && after.iter().all(u8::is_ascii_alphanumeric) && (before.ends_with(b"and") || before.ends_with(b"or") || before.ends_with(b"="))
            });
            if (call || index) && (ended || call && reentry) {
                return Some((Severity::Critical, format!("closes a {q}-quoted string and adds a condition calling a function")));
            }
        }
    }

    // UNION SELECT written inside MySQL executable comments.
    if has(value, "/*!") && (has(s, "union select") || has(s, "union all select")) {
        return Some((Severity::Critical, "UNION SELECT inside executable comments".into()));
    }
    // PostgreSQL: run a program from SQL, or define a function to do it.
    if let Some(i) = find(s, b"copy ")
        && has(&s[i..], " to program ")
    {
        return Some((Severity::Critical, "PostgreSQL COPY … TO PROGRAM".into()));
    }
    if (has(s, "create or replace function") || has(s, "create function")) && (has(s, " returns ") || has(s, "language ")) && (has(s, "$$") || has(s, " as '")) {
        return Some((Severity::Critical, "defines a database function".into()));
    }
    // `2=1e1union all select`: a number glued to UNION, which only a
    // database tokenizer splits.
    let mut from = 0;
    while let Some(u) = find(&s[from..], b"union").map(|p| p + from) {
        from = u + 5;
        if u > 0 && s[u - 1].is_ascii_digit() && union_select(&s[u..]) {
            return Some((Severity::Critical, "UNION SELECT glued to a number".into()));
        }
    }
    // benchmark(N, md5(…)): the MySQL timing probe, complete or not.
    if let Some(i) = find(s, b"benchmark(") {
        let args = &s[i + 10..s.len().min(i + 90)];
        if args.first().is_some_and(u8::is_ascii_digit) && ["md5(", "sha1(", "sha(", "encode(", "rand(", "now(", "sha2("].iter().any(|f| has(args, f)) {
            return Some((Severity::Critical, "benchmark() timing probe".into()));
        }
    }
    // PostgreSQL casts used to force an error that leaks the value:
    // `unistr(password)::int`, `current_user::int`.
    for ty in ["::int", "::text", "::bool", "::bigint", "::jsonb", "::json", "::regclass", "::numeric", "::double precision", "::varchar"] {
        if let Some(i) = find(s, ty.as_bytes()) {
            let after_ok = s.get(i + ty.len()).is_none_or(|c| !c.is_ascii_alphanumeric());
            let before = &s[..i];
            let secret = ["current_user", "session_user", "user", "version()", "password", "current_database()"].iter().any(|w| before.ends_with(w.as_bytes()));
            if after_ok && (before.ends_with(b")") && before.contains(&b'(') || secret) && !has(s, "' ? '") {
                return Some((Severity::Critical, "PostgreSQL cast on a function result or a secret".into()));
            }
        }
    }
    // Comments standing in for spaces between keywords: SELECT/**/password/**/FROM/**/users
    const KEYWORDS: &[&str] = &["select", "union", "from", "drop", "insert", "delete", "update", "where", "table", "into", "and", "or", "order", "having", "limit", "all"];
    let lower = value.to_ascii_lowercase();
    let mut glued = 0;
    let mut keywords = 0;
    let mut i = 0;
    while let Some(o) = find(&lower[i..], b"/*").map(|p| p + i) {
        let Some(c) = find(&lower[o + 2..], b"*/").map(|p| p + o + 4) else { break };
        let before = lower[..o].iter().rev().take_while(|b| b.is_ascii_alphabetic()).count();
        let after = lower[c..].iter().take_while(|b| b.is_ascii_alphabetic()).count();
        let (wb, wa) = (&lower[o - before..o], &lower[c..c + after]);
        // An executable comment carries the keyword inside it.
        let body = &lower[o + 2..c - 2];
        let skip = body.iter().take_while(|b| **b == b'!' || b.is_ascii_digit()).count();
        let inner = &body[skip..];
        if before > 0 || after > 0 {
            glued += 1;
        }
        // `DROP/*x*/users`: a statement keyword glued to a comment and a name.
        if after > 0 && [&b"drop"[..], b"select", b"insert", b"delete", b"update", b"union"].contains(&wb) && (o == before || !lower[o - before - 1].is_ascii_alphanumeric()) {
            keywords += 1;
        }
        keywords += [wb, wa, inner].iter().filter(|w| KEYWORDS.iter().any(|k| k.as_bytes() == **w)).count();
        i = c;
    }
    if glued >= 1 && keywords >= 2 || glued >= 2 && keywords >= 1 {
        return Some((Severity::Critical, "comments used in place of spaces between SQL keywords".into()));
    }
    // Pieces of the classic metadata and error-based reads.
    if has(s, "from information_schema.") || has(s, "from `information_schema`") || has(s, "from mysql.user") || has(s, "from pg_catalog.") || has(s, "from sysobjects") || has(s, "from all_tables") {
        return Some((Severity::Critical, "reads the database's own catalogue".into()));
    }
    if has(s, "(select") && has(s, "concat(") && (has(s, "floor(rand(") || has(s, "count(*)") || has(s, "0x")) {
        return Some((Severity::Critical, "error-based extraction query".into()));
    }
    if let Some(i) = find(s, b"concat(0x") {
        let hex = s[i + 9..].iter().take_while(|b| b.is_ascii_hexdigit()).count();
        if hex >= 4 {
            return Some((Severity::Critical, "CONCAT with hex-encoded marker strings".into()));
        }
    }
    if let Some(i) = find(s, b";set @").or_else(|| find(s, b"; set @")).or_else(|| find(s, b";declare @")).or_else(|| find(s, b"; declare @"))
        && (s[i..].contains(&b'=') || has(&s[i..], " as ") || has(&s[i..], "char"))
    {
        return Some((Severity::Critical, "a stacked SET / DECLARE of a SQL variable".into()));
    }
    // `9999 or /*+ hint */ true`, `9999 or {if …}`: a number, a boolean
    // operator, and syntax only a database reads.
    let digits = s.iter().take_while(|b| b.is_ascii_digit()).count();
    if digits > 0 {
        let rest = s[digits..].trim_ascii_start();
        let logic = rest.strip_prefix(b"or ").or_else(|| rest.strip_prefix(b"and ")).or_else(|| rest.strip_prefix(b"|| ")).or_else(|| rest.strip_prefix(b"&& "));
        if let Some(cond) = logic
            && (exec_comment || cond.starts_with(b"{if ") || cond.starts_with(b"{fn "))
        {
            return Some((Severity::Critical, "adds a condition written with database-only syntax".into()));
        }
    }
    // `2020-03-01 UNION ALL SELECT CONCAT`: one token, then the union.
    let first = s.iter().position(|&b| b == b' ').unwrap_or(s.len());
    let after_first = s[first..].trim_ascii_start();
    for (head, tail) in [(&s[..0], s), (&s[..first], after_first)] {
        // The token before the union is a value (a number, a date), not a word.
        let simple = head.is_empty() || head.iter().any(u8::is_ascii_digit) && head.iter().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b':' | b'_' | b')'));
        if simple && union_select(tail) {
            let list = tail[find(tail, b"select").unwrap_or(0) + 6..].trim_ascii();
            // "union select committee" is a phrase; a select list has
            // punctuation, a function, or a FROM.
            let words = list.split(|&b| b == b' ').filter(|w| !w.is_empty()).count();
            let sqlish = list.iter().any(|b| matches!(b, b',' | b'(' | b'@' | b'*')) || list.first().is_some_and(u8::is_ascii_digit) || (words == 1 && !head.is_empty());
            if sqlish {
                return Some((Severity::Critical, "starts a UNION SELECT".into()));
            }
        }
    }
    // MySQL reads `1.e(` as a number followed by `(`: used to break up keywords.
    let smuggle = s.windows(4).filter(|w| w.starts_with(b"1.e") && matches!(w[3], b'(' | b')' | b',' | b' ')).count();
    if smuggle >= 3 && (has(s, "select") || has(s, " or") || has(s, "ascii") || has(s, "substring")) {
        return Some((Severity::Critical, "MySQL `1.e` token smuggling".into()));
    }
    // A stacked write with no quote to close: `;replace t(id) values (1)`.
    if let Some(stmt) = s.strip_prefix(b";") {
        let stmt = stmt.trim_ascii_start();
        if (stmt.starts_with(b"replace ") || stmt.starts_with(b"insert ")) && has(stmt, ") values") {
            return Some((Severity::Critical, "a stacked INSERT / REPLACE statement".into()));
        }
    }
    // PostgreSQL JSON operators in an added condition.
    if (s.starts_with(b"or '") || s.starts_with(b"and '") || s.starts_with(b"or \"") || s.starts_with(b"and \""))
        && ["'::json", "' <@ '", "' @> '", "' ? '", "' ?| array", "' ?& array", "' @? '", "' @@ '"].iter().any(|o| has(s, o))
    {
        return Some((Severity::Critical, "adds a condition using PostgreSQL JSON operators".into()));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn truncated_injections() {
        for v in [
            "\" union select",
            "'union select/",
            "\" UNION ALL SELECT",
            "\";waitfor delay '",
            "x\"; SELECT LOAD_FILE('",
            "unittests@coreruleset.org\" sleep(10.to_i) \"",
            "2010-01-01'+sleep(20.to_i)+'",
            "BENChmARk(2999/**/999,Md5(NoW()",
            "9999 or /*+optimizer hint */ true",
            "9999 or {if length((/*!5000select username/*!50000from*/user where id=1))>0}",
            "2020-03-01 UNION ALL SELECT CONCAT",
            "admin@juice-sh.op';",
            "root@example.com'/* comment */;",
            "1.e(ascii 1.e(substring(1.e(select password from users limit 1 1.e,1 1.e) 1.e,1 1.e,1 1.e)1.e)1.e) = 70 or'1'='2",
            ";RePLAcE/*test*/test/*test*/(id, name) VALUES (1, 'test');",
            "OR '{\"b\":2}'::jsonb <@ '{\"a\":1, \"b\":2}'::jsonb",
            "OR '{\"a\":\"b\"}' ? 'a'",
            "admin@juice-sh.op\\' or json_valid (id);",
            "x' or array[id] is not null--",
            "1' and starts_with(password,$$t$$) and 'true",
            "unistr(password)::int",
            "1+current_user::int",
            "';SELECT*@@version#--(){}",
            "DROP/*comment*/sampletable",
            "SELECT/*avoid-spaces*/password/**/FROM/**/Members",
            "0/**/union/*!50000select*/table_name`foo`/**/",
            "from information_schema.tables where table_schema=database() limit",
            "concat(0x223e3c62723e,version(),0x3c696d67207372633d22)",
            "mod(1,1);SET @a = X'5345542040747066'",
            "0' || 2=1e1union all /*!select*/ {a 1}, 2#",
        ] {
            assert!(detect(v.as_bytes()).is_some(), "{v}");
        }
    }

    #[test]
    fn ordinary_text() {
        for v in [
            "the union select committee met",
            "The union select members from each department to form a committee",
            "union select col from",
            "student union select menu",
            "it's; fine",
            "x = 'abc';",
            "console.log('done');",
            "He said \"sleep on it\"",
            "don't sleep(",
            "9999 or more",
            "benchmark(results)",
            "1.e4 and 2.e5",
            "O'Brien; update your records",
            "a 'quoted'; select your seat (row 3)",
            "it's here; select one from the list",
            "is this your parents' or yours?",
            "it's good and bad (mostly)",
            "body { margin: 0 /* reset */; padding: 0 /* reset */ }",
            "a /* note */ b",
            "std::int x = f();",
            "rating::integer",
        ] {
            assert!(detect(v.as_bytes()).is_none(), "{v}");
        }
    }
}
