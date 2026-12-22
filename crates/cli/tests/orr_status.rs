//! `rbgp orr` must preserve scoped peer names from ListOrrStatus.

use rustbgpd_api::proto;
use std::process::Command;

#[path = "../src/test_support.rs"]
#[allow(
    dead_code,
    reason = "shared CLI mock includes services unused by this contract"
)]
mod test_support;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn orr_output_preserves_scoped_peers_and_order_in_table_and_json() {
    let server = test_support::spawn_mock_server(None).await;
    let run = |args: &[&str]| {
        let output = Command::new(env!("CARGO_BIN_EXE_rbgp"))
            .args(["--addr", &server.addr])
            .args(args)
            .env("NO_COLOR", "1")
            .env_remove("RUSTBGPD_TOKEN_FILE")
            .output()
            .expect("run rbgp");
        assert!(output.status.success(), "{output:?}");
        String::from_utf8(output.stdout).unwrap()
    };
    let peers = ["192.0.2.1", "fe80::1%eth0", "fe80::1%eth1"];
    let table = run(&["orr"]);
    let row = table.lines().find(|s| s.starts_with("10.0.8.1 ")).unwrap();
    assert_eq!(row.split_whitespace().skip(4).collect::<Vec<_>>(), peers);
    let json: serde_json::Value = serde_json::from_str(&run(&["--json", "orr"])).unwrap();
    assert_eq!(json["vantages"][0]["peers"], serde_json::json!(peers));
}
