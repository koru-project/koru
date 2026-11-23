//! Value-level wrapper around the XSS tokenizer in [`super::xss`].

use super::util::hit;
use super::sqli;
use super::xss::{self, Reason};
use crate::{Category, Hit, Kind, Severity, ValueDetector};

pub struct Xss;

impl ValueDetector for Xss {
    fn name(&self) -> &'static str {
        "xss"
    }

    fn applies(&self, kind: Kind) -> bool {
        kind.is_parameter() || kind.is_name() || matches!(kind, Kind::Path | Kind::Header | Kind::Filename)
    }

    fn detect(&self, bytes: &[u8], _kind: Kind) -> Option<Hit> {
        // Every XSS vector needs markup or an attribute assignment.
        if bytes.len() < 4 || !bytes.iter().any(|b| matches!(b, b'<' | b'=' | b'&')) {
            return None;
        }
        let m = xss::detect(bytes)?;
        let why = match &m.reason {
            Reason::Doctype => "DOCTYPE declaration".to_string(),
            Reason::Tag(t) => format!("<{t}> tag"),
            Reason::Attribute(a) => format!("{a} attribute"),
            Reason::UrlScheme(s) => format!("{s}: URL in an attribute"),
            Reason::Style => "style attribute".to_string(),
            Reason::IndirectAttribute(a) => format!("attributeName targets {a}"),
            Reason::Comment => "suspicious HTML comment".to_string(),
            Reason::ParserError => "HTML could not be tokenised".to_string(),
        };
        hit(Category::Xss, Severity::Critical, format!("{why} ({:?} context)", m.context))
    }
}

pub struct Sqli;

impl ValueDetector for Sqli {
    fn name(&self) -> &'static str {
        "sqli"
    }

    fn applies(&self, kind: Kind) -> bool {
        kind.is_parameter() || kind.is_name() || matches!(kind, Kind::Path | Kind::Header | Kind::Filename)
    }

    fn detect(&self, bytes: &[u8], _kind: Kind) -> Option<Hit> {
        if bytes.len() < 3 {
            return None;
        }
        let m = sqli::detect(bytes)?;
        hit(Category::Sqli, Severity::Critical, format!("SQL fragment, fingerprint {} ({:?} context): {}", m.fingerprint, m.context, super::util::excerpt(bytes)))
    }
}
