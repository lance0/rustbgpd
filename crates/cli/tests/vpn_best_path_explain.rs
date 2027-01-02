//! `rbgp rib --prefix P --rd RD --explain` through the real CLI binary.

use std::process::Command;

use rustbgpd_api::proto;

#[path = "../src/test_support.rs"]
#[allow(
    dead_code,
    reason = "shared CLI mock includes services unused by this contract"
)]
mod test_support;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rib_explain_rd_sends_vpn_identity_and_prints_rd() {
    let server = test_support::spawn_mock_server(None).await;
    *server.state.explain_best_path_response.lock().await = Some(proto::ExplainBestPathResponse {
        route_distinguisher: "65000:1".into(),
        prefix: "10.1.0.0".into(),
        prefix_length: 24,
        best_route: Some(proto::Route {
            prefix: "10.1.0.0".into(),
            prefix_length: 24,
            next_hop: "198.51.100.2".into(),
            peer_address: "198.51.100.2".into(),
            ..Default::default()
        }),
        best_reason: "higher_local_pref".into(),
        best_reason_detail: "local_pref 200 > 100".into(),
        ..Default::default()
    });
    for json in [false, true] {
        let mut command = Command::new(env!("CARGO_BIN_EXE_rbgp"));
        command.args(["--addr", &server.addr]);
        if json {
            command.arg("--json");
        }
        let output = command
            .args([
                "rib",
                "--prefix",
                "10.1.0.0/24",
                "--rd",
                "65000:1",
                "--explain",
            ])
            .env("NO_COLOR", "1")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let text = String::from_utf8(output.stdout).unwrap();
        if json {
            let value: serde_json::Value = serde_json::from_str(&text).unwrap();
            assert_eq!(value["route_distinguisher"], "65000:1");
            assert_eq!(value["prefix"], "10.1.0.0/24");
            assert_eq!(value["best_reason"], "higher_local_pref");
        } else {
            assert!(
                text.contains("Best-path explanation for RD 65000:1 10.1.0.0/24"),
                "{text}"
            );
            assert!(
                text.contains("higher_local_pref (local_pref 200 > 100)"),
                "{text}"
            );
        }
    }
    let req = server
        .state
        .last_explain_best_path
        .lock()
        .await
        .clone()
        .expect("explain request captured");
    assert_eq!(req.rd, "65000:1");
    assert_eq!(req.prefix, "10.1.0.0");
    assert_eq!(req.prefix_length, 24);
    assert!(req.peer_address.is_empty());
}

#[test]
fn rib_explain_rd_and_explain_peer_conflict_before_connect() {
    let output = Command::new(env!("CARGO_BIN_EXE_rbgp"))
        .args([
            "rib",
            "--prefix",
            "10.1.0.0/24",
            "--rd",
            "65000:1",
            "--explain",
            "--explain-peer",
            "192.0.2.1",
        ])
        .output()
        .unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("--rd"), "{stderr}");
}
