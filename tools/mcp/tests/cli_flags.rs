//! Command-line flag names shared with `rbgp`, and the rename tips for the
//! removed `--grpc-*` credential flags.

use std::process::{Command, Output};

const ENV_VARS: [&str; 6] = [
    "RUSTBGPD_GRPC_ADDR",
    "RUSTBGPD_GRPC_TOKEN_FILE",
    "RUSTBGPD_GRPC_TLS_CA_FILE",
    "RUSTBGPD_GRPC_TLS_CERT_FILE",
    "RUSTBGPD_GRPC_TLS_KEY_FILE",
    "RUSTBGPD_GRPC_TLS_SERVER_NAME",
];

fn run(args: &[&str]) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_rustbgpd-mcp"));
    command.args(args);
    for name in ENV_VARS {
        command.env_remove(name);
    }
    command
        .output()
        .expect("the compiled rustbgpd-mcp binary runs")
}

#[test]
fn old_tls_and_token_flags_point_to_their_new_names_without_values() {
    let secret = "credential-that-must-not-be-echoed";
    for (old, new) in [
        ("--grpc-tls-ca-file", "--tls-ca"),
        ("--grpc-tls-cert-file", "--tls-cert"),
        ("--grpc-tls-key-file", "--tls-key"),
        ("--grpc-tls-server-name", "--tls-server-name"),
        ("--grpc-token-file", "--token-file"),
    ] {
        let joined = format!("{old}={secret}");
        for args in [
            &[joined.as_str(), "--print-config"][..],
            &[old, secret, "--print-config"],
        ] {
            let output = run(args);
            assert_eq!(output.status.code(), Some(2), "{old}: {output:?}");
            assert!(output.stdout.is_empty(), "{old}: {output:?}");
            let stderr = String::from_utf8(output.stderr).expect("stderr is UTF-8");
            assert!(
                stderr.contains(&format!("`{old}` was renamed to `{new}`")),
                "{stderr}"
            );
            assert!(!stderr.contains(secret), "{stderr}");
        }
    }
}

#[test]
fn new_tls_and_token_flags_feed_print_config() {
    let output = run(&[
        "--grpc-addr",
        "https://127.0.0.1:50051",
        "--tls-ca",
        "/tmp/private-ca.pem",
        "--tls-cert",
        "/tmp/private-client.crt",
        "--tls-key",
        "/tmp/private-client.key",
        "--tls-server-name",
        "daemon.example",
        "--token-file",
        "/tmp/private-observer.token",
        "--print-config",
    ]);
    assert!(output.status.success(), "{output:?}");
    let stdout = String::from_utf8(output.stdout).expect("stdout is UTF-8");
    assert!(!stdout.contains("private-"), "{stdout}");
    let config: serde_json::Value = serde_json::from_str(&stdout).expect("print-config emits JSON");
    assert_eq!(
        config["mcpServers"]["rustbgpd"]["args"],
        serde_json::json!([
            "--grpc-addr",
            "https://127.0.0.1:50051",
            "--token-file",
            "/path/to/rustbgpd-observer.token",
            "--tls-ca",
            "/path/to/ca.pem",
            "--tls-cert",
            "/path/to/client.crt",
            "--tls-key",
            "/path/to/client.key",
            "--tls-server-name",
            "daemon.example"
        ])
    );
}
