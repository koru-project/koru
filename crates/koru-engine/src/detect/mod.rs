//! Attack detectors. Each submodule exposes pure functions over one decoded
//! value; `crate::pipeline` decides which values and variants they see.

pub mod cmdi;
pub mod code;
pub mod crlf;
pub mod deser;
pub mod expr;
pub mod htmlxss;
pub mod ldap;
pub mod markup;
pub mod nosql;
pub mod protocol;
pub mod scanner;
pub mod signatures;
pub mod sqli;
pub mod sqlsem;
pub mod ssrf;
pub mod traversal;
pub mod upload;
pub mod util;
pub mod xss;
pub mod xxe;

use crate::{Detector, ValueDetector};

/// The whole-request detectors a default engine runs.
pub fn standard_request() -> Vec<Box<dyn Detector>> {
    vec![Box::new(protocol::Protocol), Box::new(signatures::Signatures)]
}

/// The detectors a default engine runs on every value.
pub fn standard() -> Vec<Box<dyn ValueDetector>> {
    vec![
        Box::new(sqlsem::Sqli),
        Box::new(htmlxss::Xss),
        Box::new(traversal::Traversal),
        Box::new(cmdi::CommandInjection),
        Box::new(code::CodeInjection),
        Box::new(expr::Expression),
        Box::new(deser::Deserialization),
        Box::new(xxe::Xxe),
        Box::new(ssrf::Ssrf),
        Box::new(upload::Upload),
        Box::new(ldap::Ldap),
        Box::new(nosql::NoSql),
        Box::new(crlf::Crlf),
        Box::new(scanner::Scanner),
    ]
}
