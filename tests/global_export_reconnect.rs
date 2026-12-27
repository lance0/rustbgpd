//! Real-daemon regression for global export removal across reconnects.

mod support;

#[test]
fn global_export_removal_survives_static_and_dynamic_reconnects() {
    let evidence = support::RetainOnPanic::new(
        tempfile::Builder::new()
            .prefix("global-export-")
            .tempdir()
            .expect("test directory"),
    );
    let output = std::process::Command::new("python3")
        .arg(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/support/global_export_reconnect.py"
        ))
        .arg("--binary")
        .arg(env!("CARGO_BIN_EXE_rustbgpd"))
        .arg("--rbgp")
        .arg(support::rbgp_binary())
        .arg("--out")
        .arg(evidence.path())
        .output()
        .expect("run local BGP regression");
    assert!(
        output.status.success(),
        "global export reconnect regression failed: {}\n{}\n{}",
        evidence.path().display(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

/// A reload that starts after the signal reads the new file, whether the
/// daemon announces it for this signal or for one it had already queued.
#[test]
fn a_reload_wait_accepts_every_answer_to_its_signal() {
    let script = r#"
import sys
sys.path.insert(0, sys.argv[1])
from global_export_reconnect import *

def wait(condition, what, deadline):
    assert condition(), what

direct, follow_up = RELOAD_STARTED
queued = "SIGHUP received during a reload; one follow-up reload will re-read it"
for answer in (
    [direct, RELOAD_APPLIED],
    [queued, RELOAD_APPLIED, follow_up, RELOAD_APPLIED],
    [follow_up, RELOAD_APPLIED],
):
    for lines in (answer, answer[:-1]):
        log = [RELOAD_APPLIED]
        try:
            wait_for_sighup_reload(
                lambda: log.extend(lines), lambda at: "\n".join(log)[at:], wait, 0
            )
            done = True
        except AssertionError as error:
            done = str(error)
        assert done == (True if lines is answer else "SIGHUP completion"), (lines, done)
"#;
    let output = std::process::Command::new("python3")
        .args(["-c", script])
        .arg(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/support"))
        .output()
        .expect("run the reload wait");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}
