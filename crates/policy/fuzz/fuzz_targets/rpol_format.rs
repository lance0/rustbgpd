#![no_main]
//! Fuzz the `.rpol` canonical formatter.
//!
//! For every source the policy compiler accepts, formatting must succeed,
//! formatting its own output must reproduce the same text, and the formatted
//! source must compile to the same policy. The formatter preserves the exact
//! interleaved token-and-comment sequence behind those checks.

use libfuzzer_sys::fuzz_target;
use rustbgpd_policy::rpol::{compile_rpol, format_rpol};
use rustbgpd_policy::sets::SetStore;

fuzz_target!(|data: &[u8]| {
    let Ok(source) = std::str::from_utf8(data) else {
        return;
    };
    let mut store = SetStore::new();
    let Ok(original) = compile_rpol(source, &mut store) else {
        return;
    };

    let once = format_rpol(source).unwrap_or_else(|error| {
        panic!("compiling source failed to format:\n{error}\n--- source ---\n{source}")
    });
    let twice = format_rpol(&once).unwrap_or_else(|error| {
        panic!(
            "formatted source failed to format:\n{error}\n--- source ---\n{source}\n--- formatted ---\n{once}"
        )
    });
    assert_eq!(
        once, twice,
        "formatter is not idempotent\n--- source ---\n{source}\n--- first ---\n{once}\n--- second ---\n{twice}"
    );

    let mut store_after = SetStore::new();
    let reformatted = compile_rpol(&once, &mut store_after).unwrap_or_else(|diagnostics| {
        panic!(
            "formatted source failed to compile:\n{diagnostics:?}\n--- source ---\n{source}\n--- formatted ---\n{once}"
        )
    });
    assert_eq!(
        original, reformatted,
        "formatting changed the compiled policy\n--- source ---\n{source}\n--- formatted ---\n{once}"
    );
});
