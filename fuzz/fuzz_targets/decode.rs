//! The decode tree: every decoder, chained to the configured depth.
#![no_main]

use koru_engine::decode::{self, Limits};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let limits = Limits::default();
    let variants = decode::variants(data.to_vec(), Vec::new(), &limits);
    // The original is always first, and the tree respects its bounds.
    assert_eq!(variants[0].bytes, data);
    assert!(variants.len() <= limits.max_variants);
    for v in &variants {
        assert!(v.chain.len() <= limits.max_depth);
    }
});
