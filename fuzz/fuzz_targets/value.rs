//! One value straight into every detector, in every kind of location, with
//! no decoding in between: reaches detector code the extractor might shield.
#![no_main]

use koru_engine::detect;
use koru_engine::extract::Kind;
use libfuzzer_sys::fuzz_target;
use std::sync::LazyLock;

static DETECTORS: LazyLock<Vec<Box<dyn koru_engine::ValueDetector>>> = LazyLock::new(detect::standard);

const KINDS: &[Kind] = &[
    Kind::Path, Kind::PathSegment, Kind::QueryName, Kind::QueryValue, Kind::Header, Kind::RefererQuery,
    Kind::CookieValue, Kind::FormName, Kind::FormValue, Kind::JsonKey, Kind::JsonValue, Kind::XmlText,
    Kind::XmlAttr, Kind::MultipartValue, Kind::Filename, Kind::FileContent, Kind::BodyRaw,
];

fuzz_target!(|data: &[u8]| {
    let Some((&pick, value)) = data.split_first() else { return };
    let kind = KINDS[pick as usize % KINDS.len()];
    for d in DETECTORS.iter() {
        if d.applies(kind) {
            let _ = d.detect(value, kind);
        }
    }
});
