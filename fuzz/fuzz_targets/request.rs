//! A whole request: the lenient raw parser, extraction of every body format,
//! decoding, and all detectors.
#![no_main]

use koru_engine::raw::RawRequest;
use koru_engine::{Engine, Request};
use libfuzzer_sys::fuzz_target;
use std::sync::LazyLock;

static ENGINE: LazyLock<Engine> = LazyLock::new(Engine::new);

fuzz_target!(|data: &[u8]| {
    if let Ok(req) = RawRequest::parse(data) {
        let _ = ENGINE.inspect(&req.view());
        return;
    }
    // Not parseable as HTTP: use the input as the pieces of a request, so
    // that every byte still reaches extraction. The first byte picks the
    // content type.
    let Some((&pick, rest)) = data.split_first() else { return };
    let cut = rest.iter().position(|&b| b == b'\n').unwrap_or(rest.len());
    let (target, body) = rest.split_at(cut);
    let content_type: &[u8] = match pick % 6 {
        0 => b"application/x-www-form-urlencoded",
        1 => b"application/json",
        2 => b"application/xml",
        3 => b"multipart/form-data; boundary=b",
        4 => b"text/plain",
        _ => b"",
    };
    let request = Request {
        method: "POST",
        target,
        headers: vec![("content-type", content_type), ("cookie", body), ("referer", target), ("x-fuzz", body)],
        body,
    };
    let _ = ENGINE.inspect(&request);
});
