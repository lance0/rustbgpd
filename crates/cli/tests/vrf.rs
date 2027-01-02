//! End-to-end contract for `rbgp vrf` and `VrfService.ListVrfs`.
use rustbgpd_api::proto;
use std::collections::BTreeMap;
use std::process::Command;

#[path = "../src/test_support.rs"]
#[allow(
    dead_code,
    reason = "shared CLI mock includes services unused by this contract"
)]
mod test_support;

fn run(addr: &str, args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_rbgp"))
        .args(["--addr", addr])
        .args(args)
        .env("NO_COLOR", "1")
        .output()
        .expect("run rbgp")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn vrf_list_json_and_human() {
    let server = test_support::spawn_mock_server(None).await;
    *server.state.list_vrfs_response.lock().await = Some(proto::ListVrfsResponse {
        vrfs: vec![
            proto::VrfState {
                name: "red".into(),
                table_id: 1001,
                rd: "65000:100".into(),
                device: "red".into(),
                export_route_targets: vec!["65000:100".into()],
                import_route_targets: vec!["65000:100".into()],
                locator: "loc1".into(),
                functions: vec![1001],
                sid_behavior: "dt46".into(),
                sids: vec!["fd00:1::1001".into()],
                ready: true,
                reason: String::new(),
                announced_routes: 3,
                imported_routes: 4,
                installed_routes: 2,
                fib_installed_routes: None,
                waiting_routes: 1,
                rejected_routes: 1,
                waiting_reasons: BTreeMap::from([("local_route".into(), 1)]),
                rejected_reasons: BTreeMap::from([("missing_prefix_sid".into(), 1)]),
            },
            proto::VrfState {
                name: "blue".into(),
                table_id: 1002,
                rd: "65000:101".into(),
                device: "blue".into(),
                export_route_targets: vec!["65000:101".into()],
                import_route_targets: vec!["65000:101".into()],
                locator: "loc1".into(),
                functions: vec![1002],
                sid_behavior: "dt46".into(),
                sids: vec!["fd00:1::1002".into()],
                ready: false,
                reason: "VRF device is down".into(),
                announced_routes: 0,
                imported_routes: 2,
                installed_routes: 0,
                fib_installed_routes: None,
                waiting_routes: 1,
                rejected_routes: 1,
                waiting_reasons: BTreeMap::from([("sid_unreachable".into(), 1)]),
                rejected_reasons: BTreeMap::from([("unsupported_behavior".into(), 1)]),
            },
        ],
    });

    let output = run(&server.addr, &["--json", "vrf"]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let rows: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        rows,
        serde_json::json!([
            {
                "name": "red",
                "table_id": 1001,
                "rd": "65000:100",
                "device": "red",
                "export_route_targets": ["65000:100"],
                "import_route_targets": ["65000:100"],
                "locator": "loc1",
                "functions": [1001],
                "sid_behavior": "dt46",
                "sids": ["fd00:1::1001"],
                "ready": true,
                "reason": "",
                "announced_routes": 3,
                "imported_routes": 4,
                "installed_routes": 2,
                "waiting_routes": 1,
                "rejected_routes": 1,
                "waiting_reasons": {"local_route": 1},
                "rejected_reasons": {"missing_prefix_sid": 1},
            },
            {
                "name": "blue",
                "table_id": 1002,
                "rd": "65000:101",
                "device": "blue",
                "export_route_targets": ["65000:101"],
                "import_route_targets": ["65000:101"],
                "locator": "loc1",
                "functions": [1002],
                "sid_behavior": "dt46",
                "sids": ["fd00:1::1002"],
                "ready": false,
                "reason": "VRF device is down",
                "announced_routes": 0,
                "imported_routes": 2,
                "installed_routes": 0,
                "waiting_routes": 1,
                "rejected_routes": 1,
                "waiting_reasons": {"sid_unreachable": 1},
                "rejected_reasons": {"unsupported_behavior": 1},
            },
        ])
    );

    let output = run(&server.addr, &["vrf"]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let text = String::from_utf8(output.stdout).unwrap();
    let lines: Vec<_> = text.lines().collect();
    assert_eq!(lines.len(), 2, "{text}");
    assert!(lines[0].contains("name=red"), "{text}");
    assert!(lines[0].contains("sids=[fd00:1::1001]"), "{text}");
    assert!(lines[0].contains("ready=true"), "{text}");
    assert!(lines[0].contains("device=red"), "{text}");
    assert!(lines[0].contains("locator=loc1"), "{text}");
    assert!(lines[0].contains("functions=[1001]"), "{text}");
    assert!(lines[0].contains("sid-behavior=dt46"), "{text}");
    assert!(
        lines[0].contains("export-route-targets=[65000:100]"),
        "{text}"
    );
    assert!(
        lines[0].contains("import-route-targets=[65000:100]"),
        "{text}"
    );
    assert!(lines[0].contains("imported-routes=4"), "{text}");
    assert!(lines[0].contains("installed-routes=2"), "{text}");
    assert!(lines[0].contains("waiting-routes=1"), "{text}");
    assert!(lines[0].contains("rejected-routes=1"), "{text}");
    assert!(lines[0].contains("waiting-reasons=local_route:1"), "{text}");
    assert!(
        lines[0].contains("rejected-reasons=missing_prefix_sid:1"),
        "{text}"
    );
    assert!(lines[1].contains("name=blue"), "{text}");
    assert!(lines[1].contains("reason=VRF device is down"), "{text}");
    assert!(lines[1].contains("device=blue"), "{text}");
    assert!(
        lines[1].contains("export-route-targets=[65000:101]"),
        "{text}"
    );
    assert!(
        lines[1].contains("waiting-reasons=sid_unreachable:1"),
        "{text}"
    );
    assert!(
        lines[1].contains("rejected-reasons=unsupported_behavior:1"),
        "{text}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn vrf_list_without_configured_vrfs_is_empty() {
    let server = test_support::spawn_mock_server(None).await;
    let output = run(&server.addr, &["--json", "vrf"]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let rows: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(rows, serde_json::json!([]));

    let output = run(&server.addr, &["vrf"]);
    assert!(output.status.success());
    assert_eq!(
        String::from_utf8(output.stdout).unwrap(),
        "No VRFs configured\n"
    );
}
