//! Random operator histories against the real daemon.
//!
//! Ignored: a history takes about 15 seconds. To run more of them, or to
//! repeat one, call `tests/support/config_histories.py` with its options.

mod support;

#[test]
#[ignore = "runs random operator histories for about a minute; needs python3 and grpcurl"]
fn random_operator_histories_end_in_the_saved_config() {
    let evidence = support::RetainOnPanic::new(
        tempfile::Builder::new()
            .prefix("cfh-")
            .tempdir()
            .expect("test directory"),
    );
    let output = std::process::Command::new("python3")
        .arg(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/support/config_histories.py"
        ))
        .arg("--bin")
        .arg(
            support::rbgp_binary()
                .parent()
                .expect("rbgp is in a directory"),
        )
        .arg("--work")
        .arg(evidence.path())
        .args(["--seed", "1", "--count", "12"])
        .output()
        .expect("run operator histories");
    assert!(
        output.status.success(),
        "an operator history failed: {}\n{}\n{}",
        evidence.path().display(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}
