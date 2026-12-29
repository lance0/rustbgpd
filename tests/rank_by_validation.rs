//! `[rpki] rank_by_validation` in a real daemon with an RTR cache and two raw
//! eBGP members (`tests/support/rank_by_validation.py`).

mod support;

fn run_with(mode: &str, rank: bool, sibling: bool) {
    let evidence = support::RetainOnPanic::new(tempfile::tempdir().unwrap());
    let mut command = std::process::Command::new("python3");
    command
        .arg(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/support/rank_by_validation.py"
        ))
        .arg("--binary")
        .arg(env!("CARGO_BIN_EXE_rustbgpd"))
        .arg("--rbgp")
        .arg(support::rbgp_binary())
        .arg("--out")
        .arg(evidence.path())
        .arg("--mode")
        .arg(mode);
    if rank {
        command.arg("--rank");
    }
    if sibling {
        command.arg("--sibling");
    }
    let output = command.output().expect("run the validation harness");
    assert!(
        output.status.success(),
        "evidence in {}\n{}\n{}",
        evidence.path().display(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

fn run(rank: bool) {
    run_with("select", rank, false);
}

#[test]
fn a_cache_moves_no_best_path_by_default() {
    run(false);
}

#[test]
fn a_valid_path_beats_a_shorter_invalid_one_when_ranking() {
    run(true);
}

#[test]
fn reload_pins_ranking_off_until_restart() {
    run_with("reload", false, false);
}

#[test]
fn reload_pins_ranking_and_sibling_on_until_restart() {
    run_with("reload", true, true);
}

#[test]
fn a_mixed_transaction_adding_ranking_is_rejected_whole() {
    run_with("transaction", false, false);
}

#[test]
fn a_mixed_transaction_removing_ranking_is_rejected_whole() {
    run_with("transaction", true, false);
}
