#![no_main]
//! Fuzz the arouteserver route-server context and IXP Manager JSON renderers:
//! raw fixture-shaped documents plus structured fixture mutations.

#[allow(dead_code)]
#[path = "../render_support.rs"]
mod support;

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    support::exercise(data);
});
