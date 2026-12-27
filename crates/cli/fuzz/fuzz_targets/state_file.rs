#![no_main]
//! Fuzz daemon startup state files through the real readers.
//!
//! The first byte selects the surface: `fib-owned.json`, `blackhole-owned.json`,
//! `gr-restart.toml`, the v3 commit-confirm locator, the v3 commit-confirm
//! metadata, or a configuration-history file. Each probe exercises the
//! production parser and verifies the documented parsed/refused outcome and
//! writer/reader round trip.

use std::fs;
use std::os::unix::fs::PermissionsExt as _;

use libfuzzer_sys::fuzz_target;
use rustbgpd::state_fuzz::{
    StateFileOutcome, check_blackhole_owned_state, check_commit_locator, check_commit_metadata,
    check_config_history, check_fib_owned_state, check_gr_restart_marker, reseal_config_history,
};

const MAX_BODY: usize = 65_536;
const FIB_SEED: &[u8] = include_bytes!("../seeds/state_file/fib_owned");
const BLACKHOLE_SEED: &[u8] = include_bytes!("../seeds/state_file/blackhole_owned");
const MARKER_SEED: &[u8] = include_bytes!("../seeds/state_file/gr_restart");
const LOCATOR_SEED: &[u8] = include_bytes!("../seeds/state_file/commit_locator");
const METADATA_SEED: &[u8] = include_bytes!("../seeds/state_file/commit_metadata");
const HISTORY_PAYLOAD_SEED: &[u8] = include_bytes!("../seeds/state_file/config_history_v2");
const HISTORY_METADATA_SEED: &[u8] = include_bytes!("../seeds/state_file/config_history_v3");

fn private_directory() -> Result<tempfile::TempDir, String> {
    let temp = tempfile::tempdir().map_err(|error| format!("create state fixture: {error}"))?;
    fs::set_permissions(temp.path(), fs::Permissions::from_mode(0o700))
        .map_err(|error| format!("chmod state fixture dir: {error}"))?;
    Ok(temp)
}

fn write_state_file(name: &str, body: &[u8]) -> Result<tempfile::TempDir, String> {
    let temp = private_directory()?;
    let path = temp.path().join(name);
    fs::write(&path, body).map_err(|error| format!("write state fixture: {error}"))?;
    let mut permissions = fs::metadata(&path)
        .map_err(|error| format!("stat state fixture: {error}"))?
        .permissions();
    permissions.set_mode(0o600);
    fs::set_permissions(&path, permissions)
        .map_err(|error| format!("chmod state fixture: {error}"))?;
    Ok(temp)
}

fn run_file(kind: u8, body: &[u8]) -> Result<StateFileOutcome, String> {
    let (name, probe): (
        &str,
        fn(&std::path::Path) -> Result<StateFileOutcome, String>,
    ) = match kind {
        0 => ("fib-owned.json", check_fib_owned_state),
        1 => ("blackhole-owned.json", check_blackhole_owned_state),
        2 => ("gr-restart.toml", check_gr_restart_marker),
        _ => return Err(format!("unknown state file kind {kind}")),
    };
    let temp = write_state_file(name, body)?;
    probe(temp.path())
}

fn check_history(body: &[u8]) -> StateFileOutcome {
    let temp = private_directory().expect("history fixture");
    let probe =
        |bytes: &[u8]| check_config_history(temp.path(), bytes).expect("history reader invariants");
    let outcome = probe(body);
    assert_eq!(outcome, probe(body), "history outcome changed");
    let sealed = reseal_config_history(body);
    if let Some(sealed) = &sealed
        && probe(sealed) == StateFileOutcome::Accepted("payload".into())
    {
        // Each digest counts: one wrong digit refuses the file.
        for field in ["sha256", "toml_sha256", "source_sha256"] {
            let field = format!("\"{field}\":\"");
            let mut found = sealed.windows(field.len());
            let at = found.position(|text| text == field.as_bytes());
            let at = at.expect("digest field") + field.len();
            let mut wrong = sealed.clone();
            wrong[at] = if wrong[at] == b'0' { b'1' } else { b'0' };
            assert!(
                matches!(probe(&wrong), StateFileOutcome::Refused(_)),
                "accepted a wrong digest after {field}"
            );
        }
    }
    if let StateFileOutcome::Accepted(kind) = &outcome {
        // The digests and the canonical form leave one acceptable file.
        assert!(
            kind == "metadata" || sealed.as_deref() == Some(body),
            "accepted a history payload with wrong digests or form"
        );
        let cut = probe(&body[..body.len() - 1]);
        assert!(
            matches!(cut, StateFileOutcome::Refused(_)),
            "accepted a cut file"
        );
    }
    outcome
}

fuzz_target!(|data: &[u8]| {
    let Some((&kind, body)) = data.split_first() else {
        return;
    };
    if body.len() > MAX_BODY {
        return;
    }
    match kind {
        0..=2 => {
            let outcome = run_file(kind, body)
                .expect("state file runner must not violate its fixture invariants");
            if data == FIB_SEED {
                assert!(
                    matches!(&outcome, StateFileOutcome::Accepted(summary) if summary.starts_with("routes=2 ")),
                    "released FIB receipt must load its two fixture routes: {outcome:?}"
                );
            } else if data == BLACKHOLE_SEED {
                assert!(
                    matches!(&outcome, StateFileOutcome::Accepted(summary) if summary == "prefixes=1"),
                    "released BLACKHOLE receipt must load its fixture prefix: {outcome:?}"
                );
            } else if data == MARKER_SEED {
                assert!(
                    matches!(&outcome, StateFileOutcome::Accepted(summary) if summary == "version=3"),
                    "released GR marker must parse as v3: {outcome:?}"
                );
            }
        }
        3 | 4 => {
            let probe = if kind == 3 {
                check_commit_locator
            } else {
                check_commit_metadata
            };
            let first = probe(body).expect("state decoder must not violate its own invariants");
            let second = probe(body).expect("state decoder must not violate its own invariants");
            assert_eq!(
                first, second,
                "state decoder outcome changed between identical calls"
            );
            if (kind == 3 && data == LOCATOR_SEED) || (kind == 4 && data == METADATA_SEED) {
                assert!(
                    matches!(&first, StateFileOutcome::Accepted(summary) if summary.starts_with("bytes=")),
                    "released commit-confirm fixture must decode: {first:?}"
                );
            }
        }
        5 => {
            let outcome = check_history(body);
            if data == HISTORY_PAYLOAD_SEED {
                assert_eq!(outcome, StateFileOutcome::Accepted("payload".into()));
            } else if data == HISTORY_METADATA_SEED {
                assert_eq!(outcome, StateFileOutcome::Accepted("metadata".into()));
            }
        }
        _ => {}
    }
});
