#![no_main]
//! Fuzz the daemon's TOML configuration loader: diagnostics, validation,
//! canonical persistence, and reload of the persisted document.
//!
//! External policy sources and credential files are skipped: this target
//! judges only self-contained documents, so every result depends on the
//! fuzzer input alone.

#[allow(dead_code)]
#[path = "../config_support.rs"]
mod support;

use libfuzzer_sys::fuzz_target;
use rustbgpd::config::Config;

fuzz_target!(|data: &[u8]| {
    if data.len() > support::MAX_INPUT {
        return;
    }
    let Ok(source) = std::str::from_utf8(data) else {
        return;
    };
    if support::uses_external_files(source) {
        return;
    }

    let first = Config::load_toml_with_diagnostics(source, "fuzz-config.toml");
    let second = Config::load_toml_with_diagnostics(source, "fuzz-config.toml");
    match (first, second) {
        (Ok(first), Ok(second)) => {
            assert_eq!(
                first, second,
                "config load result changed between identical calls"
            );
            support::check_roundtrip(&first);
        }
        (Err(first), Err(second)) => {
            assert_eq!(
                first, second,
                "config diagnostics changed between identical calls"
            );
        }
        (first, second) => panic!(
            "config load outcome changed between identical calls: ok={} vs ok={}",
            first.is_ok(),
            second.is_ok()
        ),
    }
});
