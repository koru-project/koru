//! NoSQL injection: MongoDB query operators and server-side JavaScript
//! smuggled in through parameters.

use super::util::{find, has, hit};
use crate::{Category, Hit, Kind, Severity, ValueDetector};

pub struct NoSql;

/// Operators that run JavaScript on the database server.
const CODE_OPS: &[&str] = &["$where", "$function", "$accumulator", "$expr"];
/// Operators that change what a filter matches.
const QUERY_OPS: &[&str] = &[
    "$ne", "$gt", "$gte", "$lt", "$lte", "$in", "$nin", "$regex", "$exists", "$or", "$and", "$nor", "$not", "$elemmatch",
    "$type", "$mod", "$all", "$size", "$options", "$lookup", "$func",
];

fn op_at(lower: &[u8]) -> Option<(&'static str, bool)> {
    let end = lower.iter().skip(1).position(|b| !b.is_ascii_alphabetic()).map_or(lower.len(), |p| p + 1);
    let word = &lower[..end];
    CODE_OPS.iter().find(|o| o.as_bytes() == word).map(|o| (*o, true)).or_else(|| QUERY_OPS.iter().find(|o| o.as_bytes() == word).map(|o| (*o, false)))
}

impl ValueDetector for NoSql {
    fn name(&self) -> &'static str {
        "nosql"
    }

    fn applies(&self, kind: Kind) -> bool {
        kind.is_parameter() || kind.is_name()
    }

    fn detect(&self, bytes: &[u8], kind: Kind) -> Option<Hit> {
        if bytes.len() < 3 || bytes.len() > 16 * 1024 {
            return None;
        }
        let cat = Category::NoSqlInjection;
        let lower = bytes.to_ascii_lowercase();
        let t = lower.trim_ascii();

        if kind == Kind::JsonKey {
            // A client-supplied JSON object key that is an operator.
            return match op_at(t).filter(|(o, _)| o.len() == t.len()) {
                Some((op, true)) => hit(cat, Severity::Critical, format!("MongoDB operator {op} that runs JavaScript, sent as a JSON key")),
                Some((op, false)) => hit(cat, Severity::Critical, format!("MongoDB query operator {op} sent as a JSON key")),
                None => None,
            };
        }
        if kind.is_name() {
            // PHP / Express bracket syntax: user[$ne]=1
            if let Some(i) = find(t, b"[$")
                && let Some((op, _)) = op_at(&t[i + 1..])
                && t[i + 1 + op.len()..].starts_with(b"]")
            {
                return hit(cat, Severity::Critical, format!("MongoDB operator {op} in a parameter name"));
            }
            return None;
        }

        // An operator written inside a string value: `', $or: [ {}, {'a':'a`
        let mut from = 0;
        while let Some(i) = find(&t[from..], b"$") {
            let at = from + i;
            from = at + 1;
            let Some((op, code)) = op_at(&t[at..]) else { continue };
            let after = t[at + op.len()..].trim_ascii_start();
            let after = after.strip_prefix(b"\"").or_else(|| after.strip_prefix(b"'")).unwrap_or(after).trim_ascii_start();
            if !after.starts_with(b":") {
                continue;
            }
            let breakout = t[..at].iter().any(|b| matches!(b, b'\'' | b'"' | b',' | b'{' | b'['));
            if code || breakout {
                return hit(cat, Severity::Critical, format!("MongoDB operator {op} injected into a value"));
            }
        }
        // Shell-style database calls and JavaScript busy loops used as a
        // timing probe.
        if t.starts_with(b"db.") && [".insert(", ".find(", ".drop(", ".remove(", ".update(", ".save(", ".aggregate(", ".findone("].iter().any(|m| has(t, m)) {
            return hit(cat, Severity::Critical, "MongoDB shell command");
        }
        if has(t, "new date") && has(t, "while(") && (has(t, "do{") || has(t, "do {") || t.contains(&b';')) {
            return hit(cat, Severity::Critical, "JavaScript busy loop used as a timing probe");
        }
        if (has(t, "sleep(") && (t.starts_with(b"';") || t.starts_with(b"\";") || t.starts_with(b"0;") || t.starts_with(b";"))) || has(t, "this.constructor") {
            return hit(cat, Severity::High, "server-side JavaScript in a value");
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn score(v: &str, kind: Kind) -> u32 {
        NoSql.detect(v.as_bytes(), kind).map_or(0, |h| h.severity.score())
    }

    #[test]
    fn operators() {
        for v in ["$where", "$ne", "$regex", "$gt"] {
            assert_eq!(score(v, Kind::JsonKey), 5, "{v}");
        }
        for v in ["user[$ne]", "password[$regex]", "a[$gt]"] {
            assert_eq!(score(v, Kind::FormName), 5, "{v}");
        }
        for v in [
            "true, $where: '99 == 88'",
            "', $or: [ {}, { 'order':'order",
            "db.injection.insert({success:1});",
            ";var date = new Date(); do{curDate = new Date();}while(curDate-date<10000)",
            "0;var date=new Date(); do{curDate = new Date();}while(curDate-date<10000)",
            "{\"$where\": \"sleep(100)\"}",
        ] {
            assert_eq!(score(v, Kind::QueryValue), 5, "{v}");
        }
    }

    #[test]
    fn benign() {
        for v in ["$name", "$id", "price", "$schema", "$ref"] {
            assert_eq!(score(v, Kind::JsonKey), 0, "{v}");
        }
        for v in ["costs $5 or more", "$or else", "a[b]", "items[0]", "user[name]", "db.example.com", "var d = new Date();", "$regex is an operator", "100$ in: cash"] {
            assert_eq!(score(v, Kind::QueryValue).max(score(v, Kind::FormName)), 0, "{v}");
        }
    }
}
