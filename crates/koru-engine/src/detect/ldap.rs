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
        if bytes.len() < 4 || bytes.len() > 512 || !bytes.contains(&b')') || !bytes.contains(&b'(') {
            return None;
        }
        let v: Vec<u8> = bytes.iter().filter(|b| !b.is_ascii_whitespace()).map(u8::to_ascii_lowercase).collect();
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
        for v in ["admin*)((|userpassword=*)", "*)(uid=*))(|(uid=*", "x)(|(cn=*", "*)(&", "admin)(!(&(1=0"] {
            assert_eq!(score(v), 5, "{v}");
        }
        for v in ["f(x)(y)", "(a)(b)", "call(1)*(2)", "name (first) (last)", "*.txt (all)", "a=*"] {
            assert_eq!(score(v), 0, "{v}");
        }
    }
}
