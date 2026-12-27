//! Human policy details must not turn conditional denies into blanket denies.
use rustbgpd_api::proto;
use std::process::Command;

#[path = "../src/test_support.rs"]
#[allow(
    dead_code,
    reason = "shared CLI mock includes services unused by this contract"
)]
mod test_support;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn policy_get_shows_numeric_guards_including_zero() {
    let server = test_support::spawn_mock_server(None).await;
    *server.state.policy_definition.lock().await = proto::PolicyDefinition {
        default_action: "permit".into(),
        statements: vec![proto::PolicyStatement {
            action: "deny".into(),
            match_as_path_length_ge: Some(3),
            match_as_path_length_le: Some(9),
            match_local_pref_ge: Some(100),
            match_local_pref_le: Some(200),
            match_med_ge: Some(0),
            match_med_le: Some(10),
            ..Default::default()
        }],
    };
    let out = Command::new(env!("CARGO_BIN_EXE_rbgp"))
        .args(["--addr", &server.addr, "policy", "get", "edge"])
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    let text = String::from_utf8(out.stdout).unwrap();
    for guard in [
        "match_as_path_length_ge=3",
        "match_as_path_length_le=9",
        "match_local_pref_ge=100",
        "match_local_pref_le=200",
        "match_med_ge=0",
        "match_med_le=10",
    ] {
        assert!(text.lines().any(|line| line.trim() == guard), "{text}");
    }
}
