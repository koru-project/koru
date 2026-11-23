//! LDAP filter injection: a value that closes the application's filter
//! clause and adds its own.

use super::util::{has, hit};
use crate::{Category, Hit, Kind, Severity, ValueDetector};

pub struct Ldap;

impl ValueDetector for Ldap {
    fn name(&self) -> &'static str {
        "ldap"
    }

    fn applies(&self, kind: Kind) -> bool {
        kind.is_parameter()
    }

    fn detect(&self, bytes: &[u8], _kind: Kind) -> Option<Hit> {
        if bytes.len() < 4 || bytes.len() > 512 {
            return None;
        }
        let v: Vec<u8> = bytes.iter().filter(|b| !b.is_ascii_whitespace()).map(u8::to_ascii_lowercase).collect();
        // An extensible match with a matching-rule OID: attr:2.5.13.18:=x
        if let Some(i) = super::util::find(&v, b":=") {
            let oid = v[..i].rsplit(|&b| b == b':').next().unwrap_or_default();
            if oid.iter().filter(|&&b| b == b'.').count() >= 3 && oid.iter().all(|b| b.is_ascii_digit() || *b == b'.') {
                return hit(Category::LdapInjection, Severity::Critical, "LDAP extensible match with a matching-rule OID");
            }
        }
        if !v.contains(&b')') || !v.contains(&b'(') {
            return None;
        }
        // A whole filter with nested boolean operators.
        if (v.starts_with(b"(&(") || v.starts_with(b"(|(") || v.starts_with(b"(!(")) && v.ends_with(b"))") && v.contains(&b'=') {
            return hit(Category::LdapInjection, Severity::Critical, "value is a complete LDAP filter");
        }
        // A `)` with nothing open before it closes the application's clause;
        // what follows is the attacker's own: john)(sn~=smith, bar)(&), *)!(sn=*
        if let Some(close) = v.iter().position(|&b| b == b')')
            && !v[..close].contains(&b'(')
        {
            let rest = v[close + 1..].strip_prefix(b"!").or_else(|| v[close + 1..].strip_prefix(b"|")).or_else(|| v[close + 1..].strip_prefix(b"&")).unwrap_or(&v[close + 1..]);
            if let Some(clause) = rest.strip_prefix(b"(") {
                let name = clause.iter().take_while(|b| b.is_ascii_alphanumeric() || **b == b'-').count();
                let op = &clause[name..];
                let filter_op = name >= 2 && (op.starts_with(b"=") || op.starts_with(b"~=") || op.starts_with(b">=") || op.starts_with(b"<="));
                let boolean = clause.starts_with(b"&") || clause.starts_with(b"|") || clause.starts_with(b"!");
                if filter_op || boolean {
                    return hit(Category::LdapInjection, Severity::Critical, "closes an LDAP filter clause and adds another");
                }
            }
        }
        // Close a clause, then open a new one or a boolean operator.
        let breaks = ["*)(", ")(|", ")(&", ")(!", "*))", ")|(", ")&("].iter().any(|p| has(&v, p));
        let attr = v.windows(2).any(|w| w[0].is_ascii_alphanumeric() && w[1] == b'=');
        if breaks && (attr || has(&v, "*)(") || has(&v, "*))")) {
            return hit(Category::LdapInjection, Severity::Critical, "closes an LDAP filter clause and adds another");
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn score(v: &str) -> u32 {
        Ldap.detect(v.as_bytes(), Kind::QueryValue).map_or(0, |h| h.severity.score())
    }

    #[test]
    fn filters() {
        for v in ["admin*)((|userpassword=*)", "*)(uid=*))(|(uid=*", "x)(|(cn=*", "*)(&", "admin)(!(&(1=0", "(&(uid=admin)(!(&(1=0)(userPassword=q))))", "userPassword:2.5.13.18:=123"] {
            assert_eq!(score(v), 5, "{v}");
        }
        for v in ["f(x)(y)", "(a)(b)", "call(1)*(2)", "name (first) (last)", "*.txt (all)", "a=*"] {
            assert_eq!(score(v), 0, "{v}");
        }
    }
}
