//! Streamed candidates still have a single response, as do the unary fallbacks.
use prost::Message as _;
use rustbgpd_api::proto;
use std::sync::atomic::Ordering;

#[path = "../src/test_support.rs"]
#[allow(
    dead_code,
    reason = "shared CLI mock includes services unused by this contract"
)]
mod test_support;

const FOUR_MIB: usize = 4 * 1024 * 1024;

async fn run(addr: &str, args: &[&str], code: i32) -> String {
    let output = tokio::process::Command::new(env!("CARGO_BIN_EXE_rbgp"))
        .args(["--addr", addr, "config"])
        .args(args)
        .env("NO_COLOR", "1")
        .env_remove("RUSTBGPD_TOKEN_FILE")
        .output()
        .await
        .unwrap();
    assert_eq!(
        output.status.code(),
        Some(code),
        "{args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}

fn candidate() -> tempfile::NamedTempFile {
    let file = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(
        file.path(),
        "[global]\nasn = 65001\nrouter_id = \"10.0.0.1\"\n",
    )
    .unwrap();
    file
}

fn diff() -> proto::DiffRuntimeConfigResponse {
    let row = format!("description: {}\n", "d".repeat(4200));
    let response = proto::DiffRuntimeConfigResponse {
        has_any_changes: true,
        human_text: format!("{}last neighbor changed\n", row.repeat(1000)),
        ..Default::default()
    };
    assert!(response.encoded_len() > FOUR_MIB);
    response
}

fn plan() -> proto::ConfigTransactionPlanResponse {
    proto::ConfigTransactionPlanResponse {
        status: proto::ConfigTransactionPlanStatus::Committable as i32,
        runtime_snapshot_token: "kv1:planned:1".into(),
        diff: Some(diff()),
        human_text: "Neighbor changes ready.\n".into(),
        ..Default::default()
    }
}

#[tokio::test]
async fn over_4mib_diff() {
    let server = test_support::spawn_mock_server(None).await;
    *server.state.config_diff_response.lock().await = Some(diff());
    let file = candidate();
    let text = run(&server.addr, &["diff", file.path().to_str().unwrap()], 1).await;
    assert!(text.ends_with("last neighbor changed\n"));
}

#[tokio::test]
async fn over_4mib_preview() {
    let server = test_support::spawn_mock_server(None).await;
    *server.state.config_rollback_preview_response.lock().await = plan();
    let text = run(&server.addr, &["diff", "--history", "2"], 1).await;
    assert!(text.contains("last neighbor changed"));
    assert!(text.contains(&format!("next: rbgp -s {} config rollback 2", server.addr)));
}

async fn plan_candidate(stream: bool) {
    let server = test_support::spawn_mock_server(None).await;
    server
        .state
        .config_streaming_enabled
        .store(stream, Ordering::SeqCst);
    *server.state.config_plan_response.lock().await = Some(plan());
    let file = candidate();
    let text = run(&server.addr, &["plan", file.path().to_str().unwrap()], 2).await;
    assert!(text.contains("Neighbor changes ready."));
    assert_eq!(text.contains("--plan-token stream-plan-token"), stream);
}

#[tokio::test]
async fn over_4mib_plan_stream() {
    plan_candidate(true).await;
}
#[tokio::test]
async fn over_4mib_plan_unary() {
    plan_candidate(false).await;
}

fn receipt() -> proto::ConfigTransactionApplyResponse {
    let entries = (0..48_000)
        .map(|n| proto::UpdateGroupFamilyImpact {
            peer: format!("2001:db8:{n:x}::1"),
            afi: 2,
            safi: 1,
            current: "plan-group-0001".into(),
            candidate: "policy_requires_peer_context".into(),
            transition: "private_resync".into(),
            reason: "policy_requires_peer_context".into(),
            local_resync: true,
            ..Default::default()
        })
        .collect();
    let response = proto::ConfigTransactionApplyResponse {
        status: proto::ConfigTransactionPlanStatus::Committable as i32,
        runtime_snapshot_token: "kv1:committed:2".into(),
        update_group_impact: Some(proto::UpdateGroupImpactPlan {
            entries,
            ..Default::default()
        }),
        ..Default::default()
    };
    assert!(response.encoded_len() > FOUR_MIB);
    response
}

async fn apply_candidate(stream: bool) {
    let server = test_support::spawn_mock_server(None).await;
    server
        .state
        .config_streaming_enabled
        .store(stream, Ordering::SeqCst);
    *server.state.config_apply_response.lock().await = Some(receipt());
    let file = candidate();
    let mut args = vec![
        "apply",
        file.path().to_str().unwrap(),
        "--expected-runtime-snapshot-token",
        "kv1:planned:1",
    ];
    if stream {
        args.extend(["--plan-token", "stream-plan-token"]);
    }
    let text = run(&server.addr, &args, 0).await;
    assert!(text.contains("and 47990 more (--json lists all)"));
    assert_eq!(
        server
            .state
            .config_stream_apply_calls
            .load(Ordering::SeqCst),
        usize::from(stream)
    );
}

#[tokio::test]
async fn over_4mib_apply_stream() {
    apply_candidate(true).await;
}
#[tokio::test]
async fn over_4mib_apply_unary() {
    apply_candidate(false).await;
}

#[tokio::test]
async fn over_4mib_rollback() {
    let server = test_support::spawn_mock_server(None).await;
    *server.state.config_rollback_response.lock().await = Some(receipt());
    let text = run(&server.addr, &["rollback", "1"], 0).await;
    assert!(text.contains("and 47990 more (--json lists all)"));
}

fn rollback_outcome() -> String {
    use std::fmt::Write as _;
    let mut text = String::from("Reset sessions without Route Refresh:");
    for index in 0..400_000_u32 {
        write!(text, " {},", std::net::Ipv4Addr::from(0x0a00_0000 + index)).unwrap();
    }
    assert!(text.len() > FOUR_MIB);
    text
}

#[tokio::test]
async fn over_4mib_status() {
    let server = test_support::spawn_mock_server(None).await;
    *server.state.config_status_response.lock().await =
        Some(proto::ConfigTransactionStatusResponse {
            human_text: rollback_outcome(),
            ..Default::default()
        });
    let text = run(&server.addr, &["status"], 0).await;
    assert!(text.contains("10.6.26.127"));
}

#[tokio::test]
async fn over_4mib_abort() {
    let server = test_support::spawn_mock_server(None).await;
    *server.state.config_abort_response.lock().await =
        Some(proto::AbortConfigTransactionResponse {
            human_text: rollback_outcome(),
            ..Default::default()
        });
    let text = run(&server.addr, &["abort", "deploy-large"], 0).await;
    assert!(text.contains("10.6.26.127"));
}

#[tokio::test]
async fn over_64mib_apply_reports_an_unknown_outcome() {
    const LIMIT: usize = 64 * 1024 * 1024;
    let server = test_support::spawn_mock_server(None).await;
    let response = proto::ConfigTransactionApplyResponse {
        human_text: "x".repeat(LIMIT + 1),
        ..Default::default()
    };
    assert!(response.encoded_len() > LIMIT);
    *server.state.config_apply_response.lock().await = Some(response);
    let file = candidate();
    let output = tokio::process::Command::new(env!("CARGO_BIN_EXE_rbgp"))
        .args([
            "--addr",
            &server.addr,
            "config",
            "apply",
            file.path().to_str().unwrap(),
            "--expected-runtime-snapshot-token",
            "kv1:planned:1",
        ])
        .env("NO_COLOR", "1")
        .env_remove("RUSTBGPD_TOKEN_FILE")
        .output()
        .await
        .unwrap();
    let error = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(1), "{error}");
    assert!(output.stdout.is_empty(), "{error}");
    assert!(
        error.contains(
            "the daemon reply exceeds the 64 MiB limit; outcome unknown: the transaction may \
             still commit or roll back; verify with `rbgp config history`"
        ),
        "{error}"
    );
    assert_eq!(
        server.state.config_apply_calls.load(Ordering::SeqCst),
        1,
        "the daemon applied before the oversized reply"
    );
}
