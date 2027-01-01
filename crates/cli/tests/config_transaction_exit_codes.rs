//! Real-process exit codes for `config plan`, `apply`, and `rollback` across
//! the committable/committed, noop, and rejected transaction statuses, plus
//! plain/versioned output contracts for the remaining configuration documents.

// The shared mock resolves `crate::proto`.
use rustbgpd_api::proto::{self, ConfigTransactionPlanStatus as Status};
use std::process::Output;
use std::sync::atomic::Ordering;

#[path = "../src/test_support.rs"]
#[allow(
    dead_code,
    reason = "shared CLI mock includes services unused by this contract"
)]
mod test_support;

const CANDIDATE: &str = "[global]\nasn = 65001\nrouter_id = \"10.0.0.1\"\n";

async fn run(addr: &str, args: &[&str]) -> Output {
    tokio::process::Command::new(env!("CARGO_BIN_EXE_rbgp"))
        .args(["--addr", addr])
        .args(args)
        .env("NO_COLOR", "1")
        .env_remove("RUSTBGPD_TOKEN_FILE")
        .output()
        .await
        .unwrap()
}

/// A streaming-capable mock whose streamed plan answers `plan` and whose
/// apply and rollback receipts answer `receipt`.
async fn server(plan: Status, receipt: Status) -> test_support::MockServerHandle {
    let server = test_support::spawn_mock_server(None).await;
    let state = &server.state;
    state.config_streaming_enabled.store(true, Ordering::SeqCst);
    state
        .config_stream_plan_status
        .store(plan as usize, Ordering::SeqCst);
    state
        .config_apply_status
        .store(receipt as usize, Ordering::SeqCst);
    server
}

fn candidate() -> (tempfile::TempDir, String) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("candidate.toml");
    std::fs::write(&path, CANDIDATE).unwrap();
    let path = path.to_str().unwrap().to_string();
    (dir, path)
}

/// The full JSON receipt is still printed, whatever the exit code.
fn assert_json_status(output: &Output, code: i32, status: &str) {
    assert_eq!(output.status.code(), Some(code), "{output:?}");
    let json: serde_json::Value = serde_json::from_slice(&output.stdout)
        .unwrap_or_else(|error| panic!("stdout must be one JSON receipt ({error}): {output:?}"));
    assert_eq!(json["status"], status, "{json}");
    assert!(json["human_text"].is_string(), "{json}");
}

#[tokio::test]
async fn plan_exits_zero_noop_two_committable_three_rejected() {
    let (_dir, path) = candidate();
    for (status, code, label) in [
        (Status::Noop, 0, "noop"),
        (Status::Committable, 2, "committable"),
        (Status::Rejected, 3, "rejected"),
    ] {
        let server = server(status, Status::Committable).await;
        let output = run(&server.addr, &["--json", "config", "plan", &path]).await;
        assert_json_status(&output, code, label);
        let mut versioned = run(
            &server.addr,
            &["--json", "--json-version", "1", "config", "plan", &path],
        )
        .await;
        let document: serde_json::Value = serde_json::from_slice(&versioned.stdout).unwrap();
        assert_eq!(document["format_version"], "1.9");
        versioned.stdout = serde_json::to_vec(&document["data"]).unwrap();
        assert_json_status(&versioned, code, label);
    }
}

fn assert_preview_did_not_mutate(server: &test_support::MockServerHandle) {
    for calls in [
        &server.state.config_apply_calls,
        &server.state.config_stream_apply_calls,
        &server.state.config_rollback_calls,
        &server.state.config_confirm_calls,
        &server.state.config_abort_calls,
    ] {
        assert_eq!(calls.load(Ordering::SeqCst), 0);
    }
}

#[tokio::test]
async fn history_preview_prints_redacted_plan_and_exits_zero_one_or_three() {
    for (status, code, label) in [
        (Status::Noop, 0, "noop"),
        (Status::Committable, 1, "committable"),
        (Status::Rejected, 3, "rejected"),
    ] {
        let server = test_support::spawn_mock_server(None).await;
        let human_text = "Retained configuration: authentication changed (redacted).\n";
        *server.state.config_rollback_preview_response.lock().await =
            proto::ConfigTransactionPlanResponse {
                status: status as i32,
                runtime_snapshot_token: "kv1:preview:1".into(),
                supported_sections: vec!["[[neighbors]]".into()],
                human_text: human_text.into(),
                ..Default::default()
            };
        let output = run(
            &server.addr,
            &["--json", "config", "diff", "--history", "2"],
        )
        .await;
        assert_json_status(&output, code, label);
        assert!(output.stderr.is_empty(), "{output:?}");
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&output.stdout).unwrap(),
            serde_json::json!({
                "status": label,
                "runtime_snapshot_token": "kv1:preview:1",
                "diff": null,
                "supported_sections": ["[[neighbors]]"],
                "unsupported_sections": [],
                "restart_required_sections": [],
                "human_text": human_text,
                "update_group_impact": null,
                "plan_token": null,
            })
        );
        let output = run(&server.addr, &["config", "diff", "--history", "2"]).await;
        assert_eq!(output.status.code(), Some(code), "{output:?}");
        assert!(output.stderr.is_empty(), "{output:?}");
        let stdout = String::from_utf8(output.stdout).unwrap();
        assert!(stdout.starts_with(human_text), "{stdout}");
        assert!(!stdout.contains("Status:"), "{stdout}");
        assert!(stdout.contains("kv1:preview:1"), "{stdout}");
        // The daemon's text names the sections; the CLI does not repeat them.
        assert!(!stdout.contains("[[neighbors]]"), "{stdout}");
        server
            .state
            .config_rollback_preview_response
            .lock()
            .await
            .diff = Some(proto::DiffRuntimeConfigResponse {
            human_text: "~ [[neighbors]] 192.0.2.1: hold_time 90 -> 30\n".into(),
            ..Default::default()
        });
        let output = run(&server.addr, &["config", "diff", "--history", "2"]).await;
        let stdout = String::from_utf8(output.stdout).unwrap();
        let diff = "~ [[neighbors]] 192.0.2.1: hold_time 90 -> 30\n";
        if label == "committable" {
            assert_eq!(
                stdout,
                format!("{diff}next: rbgp -s {} config rollback 2\n", server.addr)
            );
            // The daemon refuses a rollback while a confirmed change is open,
            // also after that change failed to roll back.
            for state in [
                proto::ConfigTransactionConfirmationStatus::Pending,
                proto::ConfigTransactionConfirmationStatus::AbortFailed,
                proto::ConfigTransactionConfirmationStatus::AutoRevertFailed,
            ] {
                *server.state.config_status_confirmation.lock().await =
                    Some(proto::ConfigTransactionConfirmation {
                        status: state as i32,
                        confirm_id: "deploy-1".into(),
                        deadline_unix_seconds: 4_102_444_800,
                        ..Default::default()
                    });
                let output = run(&server.addr, &["config", "diff", "--history", "2"]).await;
                assert_eq!(output.status.code(), Some(1), "{output:?}");
                let stdout = String::from_utf8(output.stdout).unwrap();
                assert!(!stdout.contains("config rollback"), "{stdout}");
                // A failed undo leaves neither action valid, only the status to read.
                let pending = state == proto::ConfigTransactionConfirmationStatus::Pending;
                for verb in ["confirm", "abort"] {
                    let command = format!("rbgp -s {} config {verb} deploy-1", server.addr);
                    assert_eq!(stdout.contains(&command), pending, "{stdout}");
                }
                let status = format!("rbgp -s {} config status", server.addr);
                assert_eq!(stdout.contains(&status), !pending, "{stdout}");
            }
            // Pending without a deadline is still applying. Neither action is valid yet.
            *server.state.config_status_confirmation.lock().await =
                Some(proto::ConfigTransactionConfirmation {
                    status: proto::ConfigTransactionConfirmationStatus::Pending as i32,
                    confirm_id: "deploy-1".into(),
                    ..Default::default()
                });
            let output = run(&server.addr, &["config", "diff", "--history", "2"]).await;
            let stdout = String::from_utf8(output.stdout).unwrap();
            assert!(stdout.contains(&format!("rbgp -s {} config status", server.addr)));
            assert!(!stdout.contains("config confirm") && !stdout.contains("config abort"));
            // The preview does not depend on that status.
            *server.state.config_status_error.lock().await =
                Some((tonic::Code::Unimplemented, "older daemon".into()));
            let output = run(&server.addr, &["config", "diff", "--history", "2"]).await;
            assert_eq!(output.status.code(), Some(1), "{output:?}");
            let stdout = String::from_utf8(output.stdout).unwrap();
            assert_eq!(
                stdout,
                format!("{diff}next: rbgp -s {} config rollback 2\n", server.addr)
            );
        } else {
            assert!(
                stdout.starts_with(&format!("{diff}{human_text}")),
                "{stdout}"
            );
        }
        assert_eq!(
            server
                .state
                .last_config_rollback_preview
                .lock()
                .await
                .as_ref()
                .unwrap()
                .index,
            2
        );
        assert_eq!(server.state.config_diff_calls.load(Ordering::SeqCst), 0);
        assert_eq!(server.state.config_plan_calls.load(Ordering::SeqCst), 0);
        assert_preview_did_not_mutate(&server);
    }
}

/// `config diff` follows diff(1), like `rbgp diff advertised`: 0 no changes,
/// 1 changes, and 2 for every error, so an error never reads as "changes".
#[tokio::test]
async fn candidate_diff_exit_codes_follow_diff1() {
    let (_dir, path) = candidate();
    for (no_changes, code) in [(true, 0), (false, 1)] {
        let server = test_support::spawn_mock_server(None).await;
        server
            .state
            .config_diff_no_changes
            .store(no_changes, Ordering::SeqCst);
        for args in [
            vec!["config", "diff", &path],
            vec!["--json", "config", "diff", &path],
        ] {
            let output = run(&server.addr, &args).await;
            assert_eq!(output.status.code(), Some(code), "{args:?}: {output:?}");
            assert!(output.stderr.is_empty(), "{args:?}: {output:?}");
        }
    }

    let server = test_support::spawn_mock_server(None).await;
    *server.state.config_diff_error.lock().await = Some((
        tonic::Code::InvalidArgument,
        "candidate config invalid".into(),
    ));
    let output = run(&server.addr, &["config", "diff", &path]).await;
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    assert!(String::from_utf8_lossy(&output.stderr).contains("candidate config invalid"));

    let directory = tempfile::tempdir().unwrap();
    let absent = format!("unix://{}/absent.sock", directory.path().display());
    for args in [
        vec!["config", "diff", path.as_str()],
        vec!["config", "diff", "/nonexistent/candidate.toml"],
        vec![
            "diff",
            "advertised",
            "--against",
            "/nonexistent/snapshot.ndjson",
        ],
        // Argument validation before dispatch is an error too.
        vec!["--json-lines", "config", "diff", path.as_str()],
        vec![
            "--json-lines",
            "diff",
            "advertised",
            "--against",
            "x.ndjson",
        ],
    ] {
        let output = run(&absent, &args).await;
        assert_eq!(output.status.code(), Some(2), "{args:?}: {output:?}");
        assert!(output.stdout.is_empty(), "{args:?}: {output:?}");
    }
    // Other commands keep exit 1 for the same failures.
    let output = run(&absent, &["config", "plan", &path]).await;
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let abort = run(&absent, &["config", "abort", "missing-id"]).await;
    assert_eq!(abort.status.code(), Some(1), "{abort:?}");
}

#[tokio::test]
async fn history_preview_errors_never_fall_back_to_mutation() {
    for (code, message, prefix) in [
        (
            tonic::Code::Unimplemented,
            "",
            "not supported by this daemon",
        ),
        (
            tonic::Code::Unavailable,
            "runtime config is changing; retry the rollback preview",
            "retry the rollback preview",
        ),
        (
            tonic::Code::FailedPrecondition,
            "history row is metadata-only",
            "precondition failed",
        ),
        (
            tonic::Code::FailedPrecondition,
            "history payload is unreadable",
            "precondition failed",
        ),
        (
            tonic::Code::FailedPrecondition,
            "config history has no retained row 2",
            "precondition failed",
        ),
    ] {
        let server = test_support::spawn_mock_server(None).await;
        *server.state.config_rollback_preview_error.lock().await = Some((code, message.into()));
        for args in [
            vec!["config", "diff", "--history", "2"],
            vec!["--json", "config", "diff", "--history", "2"],
        ] {
            let output = run(&server.addr, &args).await;
            assert_eq!(output.status.code(), Some(2), "{args:?}: {output:?}");
            assert!(output.stdout.is_empty(), "{args:?}: {output:?}");
            let stderr = String::from_utf8(output.stderr).unwrap();
            assert!(stderr.contains(prefix), "{stderr}");
            assert!(stderr.contains(message), "{stderr}");
        }
        assert!(
            server
                .state
                .last_config_rollback_preview
                .lock()
                .await
                .is_some()
        );
        assert_eq!(server.state.config_plan_calls.load(Ordering::SeqCst), 0);
        assert_eq!(server.state.config_diff_calls.load(Ordering::SeqCst), 0);
        assert_preview_did_not_mutate(&server);
    }
}

#[tokio::test]
async fn history_preview_unknown_status_fails_closed() {
    let server = test_support::spawn_mock_server(None).await;
    for status in [Status::Unspecified as i32, 999] {
        server
            .state
            .config_rollback_preview_response
            .lock()
            .await
            .status = status;
        let output = run(
            &server.addr,
            &["--json", "config", "diff", "--history", "1"],
        )
        .await;
        assert_eq!(output.status.code(), Some(2), "{output:?}");
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("invalid config transaction status")
        );
        assert_preview_did_not_mutate(&server);
    }
}

async fn apply(addr: &str, path: &str, plan_token: Option<&str>) -> Output {
    let mut args = vec![
        "--json",
        "config",
        "apply",
        path,
        "--expected-runtime-snapshot-token",
        "kv1:planned:1",
    ];
    if let Some(token) = plan_token {
        args.extend(["--plan-token", token]);
    }
    run(addr, &args).await
}

#[tokio::test]
async fn apply_exits_zero_committed_or_noop_and_three_rejected() {
    let (_dir, path) = candidate();
    let apply_calls = |server: &test_support::MockServerHandle| {
        server
            .state
            .config_stream_apply_calls
            .load(Ordering::SeqCst)
    };

    // Committed: implicit committable plan, then a committable apply receipt.
    let server_committed = server(Status::Committable, Status::Committable).await;
    let output = apply(&server_committed.addr, &path, None).await;
    assert_json_status(&output, 0, "committable");
    assert_eq!(apply_calls(&server_committed), 1);

    // Noop and rejected implicit plans return without calling Apply.
    for (status, code, label) in [(Status::Noop, 0, "noop"), (Status::Rejected, 3, "rejected")] {
        let server = server(status, Status::Committable).await;
        let output = apply(&server.addr, &path, None).await;
        assert_json_status(&output, code, label);
        assert_eq!(apply_calls(&server), 0, "{label}");
    }

    // The daemon's apply-time re-plan can itself reject or find nothing to do.
    for (receipt, code, label) in [(Status::Noop, 0, "noop"), (Status::Rejected, 3, "rejected")] {
        let server = server(Status::Committable, receipt).await;
        let output = apply(&server.addr, &path, Some("reviewed-plan-token")).await;
        assert_json_status(&output, code, label);
        assert_eq!(apply_calls(&server), 1, "{label}");
    }
}

#[tokio::test]
async fn rollback_exits_zero_committed_or_noop_and_three_rejected() {
    for (receipt, code, label) in [
        (Status::Committable, 0, "committable"),
        (Status::Noop, 0, "noop"),
        (Status::Rejected, 3, "rejected"),
    ] {
        let server = server(Status::Committable, receipt).await;
        let output = run(&server.addr, &["--json", "config", "rollback", "1"]).await;
        assert_json_status(&output, code, label);
    }
}

#[tokio::test]
async fn rejected_human_receipts_print_unchanged_and_exit_three() {
    let (_dir, path) = candidate();
    let server = server(Status::Rejected, Status::Rejected).await;
    for args in [
        vec!["config", "plan", &path],
        vec![
            "config",
            "apply",
            &path,
            "--expected-runtime-snapshot-token",
            "kv1:planned:1",
        ],
        vec!["config", "rollback", "1"],
    ] {
        let output = run(&server.addr, &args).await;
        assert_eq!(output.status.code(), Some(3), "{args:?}: {output:?}");
        assert!(output.stderr.is_empty(), "{args:?}: {output:?}");
        let stdout = String::from_utf8(output.stdout).unwrap();
        assert!(
            stdout.contains("Runtime snapshot token: "),
            "{args:?}: {stdout}"
        );
        assert!(!stdout.contains("Status:"), "{args:?}: {stdout}");
    }
}

#[tokio::test]
async fn unrecognized_receipt_status_fails_closed_after_printing() {
    let (_dir, path) = candidate();
    let server = server(Status::Committable, Status::Committable).await;
    // An out-of-range value: the mock serves a stored 0 as committable.
    server
        .state
        .config_apply_status
        .store(999, Ordering::SeqCst);
    server
        .state
        .config_stream_plan_status
        .store(999, Ordering::SeqCst);
    for args in [
        vec!["--json", "config", "plan", &path],
        // An explicit token bypasses implicit planning, so this exercises
        // an unknown final apply receipt rather than an unknown plan.
        vec![
            "--json",
            "config",
            "apply",
            &path,
            "--expected-runtime-snapshot-token",
            "kv1:planned:1",
            "--plan-token",
            "reviewed-plan-token",
        ],
        vec!["--json", "config", "rollback", "1"],
    ] {
        let output = run(&server.addr, &args).await;
        assert_eq!(output.status.code(), Some(1), "{args:?}: {output:?}");
        let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(json["status"], "unspecified", "{json}");
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert!(stderr.contains("invalid"), "{args:?}: {stderr}");
    }
}

/// Nothing can be confirmed before the deadline is set.
#[tokio::test]
async fn status_names_confirm_and_abort_once_the_window_is_open() {
    let server = test_support::spawn_mock_server(None).await;
    for (json, hint) in [(false, true), (true, false)] {
        let deadline = 4_102_444_800;
        *server.state.config_status_confirmation.lock().await =
            Some(proto::ConfigTransactionConfirmation {
                status: proto::ConfigTransactionConfirmationStatus::Pending as i32,
                confirm_id: "deploy-1".to_string(),
                deadline_unix_seconds: deadline,
                ..Default::default()
            });
        let mut args = vec!["config", "status"];
        if json {
            args.push("--json");
        }
        let output = run(&server.addr, &args).await;
        assert_eq!(output.status.code(), Some(0), "{output:?}");
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert_eq!(
            stderr.contains(&format!(
                "keep before 2100-01-01T00:00:00Z: rbgp -s {} config confirm deploy-1",
                server.addr
            )) && stderr.contains(&format!(
                "undo now: rbgp -s {} config abort deploy-1",
                server.addr
            )),
            hint,
            "{stderr}"
        );
        assert_eq!(stderr.is_empty(), !hint, "{stderr}");
    }

    *server.state.config_status_confirmation.lock().await =
        Some(proto::ConfigTransactionConfirmation {
            status: proto::ConfigTransactionConfirmationStatus::Pending as i32,
            confirm_id: "deploy-1".into(),
            deadline_unix_seconds: 1800,
            human_text: "Automatic rollback is waiting for the runtime-config coordinator.".into(),
            ..Default::default()
        });
    let output = run(&server.addr, &["config", "status"]).await;
    let hint = String::from_utf8(output.stderr).unwrap();
    assert!(
        hint.contains(&format!("rbgp -s {} config status", server.addr)),
        "{hint}"
    );
    assert!(
        !hint.contains("config confirm") && !hint.contains("config abort"),
        "{hint}"
    );

    // Pending without a deadline is still applying: neither action is valid yet.
    *server.state.config_status_confirmation.lock().await =
        Some(proto::ConfigTransactionConfirmation {
            status: proto::ConfigTransactionConfirmationStatus::Pending as i32,
            confirm_id: "deploy-1".to_string(),
            human_text: "Confirmed config transaction is applying.".to_string(),
            ..Default::default()
        });
    let output = run(&server.addr, &["config", "status"]).await;
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(
        stderr.contains(&format!(
            "still applying; check rbgp -s {} config status",
            server.addr
        )),
        "{stderr}"
    );
    assert!(
        !stderr.contains("config confirm") && !stderr.contains("config abort"),
        "{stderr}"
    );

    // An ambiguous outcome keeps its ID but needs a restart, not confirm or abort.
    *server.state.config_status_confirmation.lock().await =
        Some(proto::ConfigTransactionConfirmation {
            status: proto::ConfigTransactionConfirmationStatus::None as i32,
            confirm_id: "deploy-1".to_string(),
            human_text: "Confirmed config transaction failed with an ambiguous outcome."
                .to_string(),
            ..Default::default()
        });
    let output = run(&server.addr, &["config", "status"]).await;
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(
        stderr.contains("outcome is unknown: restart rustbgpd"),
        "{stderr}"
    );
    assert!(
        !stderr.contains("config confirm") && !stderr.contains("config abort"),
        "{stderr}"
    );
}

#[tokio::test]
async fn history_distinguishes_newest_from_running_and_prompts_for_preview() {
    let server = test_support::spawn_mock_server(None).await;
    let output = run(&server.addr, &["config", "history"]).await;
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.contains("newest, not necessarily running"));
    assert!(text.contains("Row 1 is not necessarily"));
    assert!(text.contains(&format!("rbgp -s {} config diff --history N", server.addr)));
}

#[tokio::test]
async fn remaining_config_documents_preserve_plain_and_versioned_payloads() {
    let server = test_support::spawn_mock_server(None).await;
    *server.state.config_effective_toml.lock().await = Some(
        "[global]\nasn = 65001\n[future_settings]\nenabled = false\nvalues = [3, 1, 3]\n"
            .to_string(),
    );
    for command in [
        vec!["config", "confirm", "process-confirm"],
        vec!["config", "abort", "process-abort"],
        vec!["config", "history"],
        vec!["config", "effective"],
    ] {
        let mut plain_args = vec!["--json"];
        plain_args.extend_from_slice(&command);
        let plain = run(&server.addr, &plain_args).await;
        assert_eq!(plain.status.code(), Some(0), "{command:?}: {plain:?}");
        assert!(plain.stderr.is_empty(), "{command:?}: {plain:?}");
        let payload: serde_json::Value = serde_json::from_slice(&plain.stdout).unwrap();
        // Ordinary output remains the command object, without version metadata.
        assert!(payload.is_object());
        assert!(payload.get("format_version").is_none());
        match command[1] {
            "confirm" => assert_eq!(payload["confirmation"]["confirm_id"], "process-confirm"),
            "abort" => assert_eq!(payload["runtime_snapshot_token"], "kv1:rollback:3"),
            "history" => {
                assert_eq!(payload["entries"].as_array().unwrap().len(), 2);
                // The newest row names who committed it; the older row
                // predates stored principals, so the field is absent.
                assert_eq!(payload["entries"][0]["principal"], "ops@example");
                assert!(payload["entries"][1]["principal"].is_null());
            }
            "effective" => assert_eq!(
                payload,
                serde_json::json!({
                    "global": {"asn": 65001},
                    "future_settings": {"enabled": false, "values": [3, 1, 3]},
                })
            ),
            _ => unreachable!(),
        }
        let mut versioned_args = vec!["--json", "--json-version", "1"];
        versioned_args.extend_from_slice(&command);
        let versioned = run(&server.addr, &versioned_args).await;
        assert_eq!(
            versioned.status.code(),
            Some(0),
            "{command:?}: {versioned:?}"
        );
        assert!(versioned.stderr.is_empty(), "{command:?}: {versioned:?}");
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&versioned.stdout).unwrap(),
            serde_json::json!({"format": "rbgp-json", "format_version": "1.9", "data": payload})
        );
    }

    // Malformed daemon TOML cannot become a successful or partial JSON document.
    *server.state.config_effective_toml.lock().await = Some("invalid = [".to_string());
    for args in [
        vec!["--json", "config", "effective"],
        vec!["--json", "--json-version", "1", "config", "effective"],
    ] {
        let output = run(&server.addr, &args).await;
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        assert!(output.stdout.is_empty(), "{output:?}");
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("unparseable effective config TOML")
        );
    }
}

#[tokio::test]
async fn candidate_errors_and_local_arguments_exit_one() {
    let (_dir, path) = candidate();
    let directory = tempfile::tempdir().unwrap();
    let missing = directory.path().join("missing.toml");
    let missing = missing.to_str().unwrap();
    let server = test_support::spawn_mock_server(None).await;
    for args in [
        vec!["config", "plan", missing],
        vec![
            "config",
            "apply",
            missing,
            "--expected-runtime-snapshot-token",
            "kv1:planned:1",
        ],
        vec![
            "config",
            "apply",
            &path,
            "--expected-runtime-snapshot-token",
            "kv1:planned:1",
            "--confirm-id",
            "window",
            "--confirm-timeout",
            "86401",
        ],
        vec![
            "config",
            "apply",
            &path,
            "--expected-runtime-snapshot-token",
            "kv1:planned:1",
            "--plan-token",
            " ",
        ],
    ] {
        let output = run(&server.addr, &args).await;
        assert_eq!(output.status.code(), Some(1), "{args:?}: {output:?}");
        assert!(output.stdout.is_empty(), "{args:?}: {output:?}");
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("Error: "),
            "{args:?}: {output:?}"
        );
    }
    // Missing the required companion option is a parser error, not a
    // transaction validation failure like an excessive timeout above.
    let usage = run(
        &server.addr,
        &[
            "config",
            "apply",
            &path,
            "--expected-runtime-snapshot-token",
            "kv1:planned:1",
            "--confirm-timeout",
            "120",
        ],
    )
    .await;
    assert_eq!(usage.status.code(), Some(64), "{usage:?}");
    assert!(String::from_utf8_lossy(&usage.stderr).contains("--confirm-id"));
    assert_eq!(server.state.config_plan_calls.load(Ordering::SeqCst), 0);
    assert_eq!(server.state.config_apply_calls.load(Ordering::SeqCst), 0);
    assert_eq!(
        server.state.config_stream_plan_calls.load(Ordering::SeqCst),
        0
    );
    assert_eq!(
        server
            .state
            .config_stream_apply_calls
            .load(Ordering::SeqCst),
        0
    );
}

#[tokio::test]
async fn daemon_candidate_refusal_exits_one_for_plan_and_apply() {
    let (_dir, path) = candidate();
    let plan_server = test_support::spawn_mock_server(None).await;
    *plan_server.state.config_stream_plan_error.lock().await = Some((
        tonic::Code::InvalidArgument,
        "candidate config invalid".into(),
        Vec::new(),
    ));
    let output = run(&plan_server.addr, &["config", "plan", &path]).await;
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(output.stdout.is_empty(), "{output:?}");
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("candidate config invalid"),
        "{output:?}"
    );

    let apply_server = server(Status::Committable, Status::Committable).await;
    *apply_server.state.config_stream_apply_error.lock().await = Some((
        tonic::Code::InvalidArgument,
        "candidate config invalid".into(),
        Vec::new(),
    ));
    let output = run(
        &apply_server.addr,
        &[
            "--json",
            "config",
            "apply",
            &path,
            "--expected-runtime-snapshot-token",
            "kv1:planned:1",
        ],
    )
    .await;
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(output.stdout.is_empty(), "{output:?}");
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("candidate config invalid"),
        "{output:?}"
    );
}

#[tokio::test]
async fn confirm_refusal_and_invalid_id_exit_one() {
    let server = test_support::spawn_mock_server(None).await;
    *server.state.config_confirm_error.lock().await = Some((
        tonic::Code::FailedPrecondition,
        "no pending confirmation with id deploy-1".into(),
    ));
    for args in [
        vec!["config", "confirm", "deploy-1"],
        vec!["--json", "config", "confirm", "deploy-1"],
    ] {
        let output = run(&server.addr, &args).await;
        assert_eq!(output.status.code(), Some(1), "{args:?}: {output:?}");
        assert!(output.stdout.is_empty(), "{args:?}: {output:?}");
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert!(stderr.contains("precondition failed"), "{args:?}: {stderr}");
        assert!(
            stderr.contains("no pending confirmation with id deploy-1"),
            "{args:?}: {stderr}"
        );
    }
    let long_id = "x".repeat(129);
    let output = run(&server.addr, &["config", "confirm", long_id.as_str()]).await;
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(output.stdout.is_empty(), "{output:?}");
    assert!(
        String::from_utf8_lossy(&output.stderr)
            .contains("confirm_id must be at most 128 characters"),
        "{output:?}"
    );
}

#[tokio::test]
async fn abort_refusal_exits_one() {
    let server = test_support::spawn_mock_server(None).await;
    *server.state.config_abort_error.lock().await = Some((
        tonic::Code::FailedPrecondition,
        "no transaction awaiting abort with id deploy-1".into(),
    ));
    for args in [
        vec!["config", "abort", "deploy-1"],
        vec!["--json", "config", "abort", "deploy-1"],
    ] {
        let output = run(&server.addr, &args).await;
        assert_eq!(output.status.code(), Some(1), "{args:?}: {output:?}");
        assert!(output.stdout.is_empty(), "{args:?}: {output:?}");
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert!(stderr.contains("precondition failed"), "{args:?}: {stderr}");
        assert!(
            stderr.contains("no transaction awaiting abort with id deploy-1"),
            "{args:?}: {stderr}"
        );
    }
    assert_eq!(server.state.config_abort_calls.load(Ordering::SeqCst), 2);
}
