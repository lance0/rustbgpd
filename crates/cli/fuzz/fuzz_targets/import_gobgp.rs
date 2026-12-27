#![no_main]

#[path = "../structured.rs"]
mod structured;

#[allow(dead_code)]
#[path = "../importer_support.rs"]
mod support;

use libfuzzer_sys::fuzz_target;
use rustbgpctl::importer::SourceFormat;

fuzz_target!(|data: &[u8]| {
    support::exercise(SourceFormat::Gobgp, "fuzz-gobgp.toml", data);
});
