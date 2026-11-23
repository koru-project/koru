//! Attack detectors. Each submodule exposes pure functions over one decoded
//! value; `crate::pipeline` decides which values and variants they see.

pub mod cmdi;
pub mod htmlxss;
pub mod markup;
pub mod sqli;
pub mod sqlsem;
pub mod traversal;
pub mod util;
pub mod xss;

use crate::ValueDetector;

/// The detectors a default engine runs on every value.
pub fn standard() -> Vec<Box<dyn ValueDetector>> {
    vec![Box::new(sqlsem::Sqli), Box::new(htmlxss::Xss), Box::new(traversal::Traversal), Box::new(cmdi::CommandInjection)]
}
