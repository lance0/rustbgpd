#![no_main]
//! Fuzz the daemon's TOML configuration loader: diagnostics, validation,
//! advisories, canonical persistence, and reload of the persisted document.
//!
//! Raw inputs are TOML text. Inputs starting with `RSFG1` are recipes that
//! mutate checked-in example configurations at the TOML field level, so most
//! generated documents parse and reach cross-field validation. External
//! policy sources and credential files are skipped: this target judges only
//! self-contained documents, so every result depends on the fuzzer input
//! alone. Accepted documents must agree between the string loader and the
//! on-disk loader shared by daemon startup and `--check`.

#[path = "../structured.rs"]
mod structured;

#[allow(dead_code)]
#[path = "../config_support.rs"]
mod support;

use libfuzzer_sys::fuzz_target;
use rustbgpd::config::Config;
use rustbgpd::state_fuzz::config_advisories;

fuzz_target!(|data: &[u8]| {
    if data.len() > support::MAX_INPUT {
        return;
    }
    let generated;
    let source = if let Some(payload) = structured::payload(data) {
        generated = support::structured_config(payload);
        generated.as_str()
    } else {
        let Ok(source) = std::str::from_utf8(data) else {
            return;
        };
        source
    };
    if support::uses_external_files(source) {
        return;
    }

    let first = Config::load_toml_with_diagnostics(source, "fuzz-config.toml");
    let second = Config::load_toml_with_diagnostics(source, "fuzz-config.toml");
    match (&first, &second) {
        (Ok(first), Ok(second)) => {
            assert_eq!(
                first, second,
                "config load result changed between identical calls"
            );
            // A reload logs only advisories that the running config lacks, so
            // equal configs must give equal ones.
            assert_eq!(
                config_advisories(first),
                config_advisories(second),
                "config advisories changed between identical calls"
            );
            support::check_roundtrip(first);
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
    support::check_file_loader_parity(source, &first);
});
