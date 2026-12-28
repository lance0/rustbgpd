//! Real-binary contract for rustbgpd's hand-rolled invocation parser.
//!
//! Ambiguous commands must fail before loading a config or printing one-shot
//! output. Valid flag/positional interleavings remain supported.

use std::path::Path;
use std::process::{Command, Output};

fn run(args: &[&str], cwd: Option<&Path>) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_rustbgpd"));
    command.args(args).env("NO_COLOR", "1");
    if let Some(cwd) = cwd {
        command.current_dir(cwd);
    }
    command.output().expect("run rustbgpd")
}

fn assert_invalid(args: &[&str], diagnostic: &str) {
    let output = run(args, None);
    assert_eq!(output.status.code(), Some(2), "{args:?}: {output:?}");
    assert!(
        output.stdout.is_empty(),
        "{args:?}: printed one-shot output"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains(diagnostic),
        "{args:?}: missing {diagnostic:?}:\n{stderr}"
    );
}

fn starter_config() -> String {
    let output = run(&["--init-config", "lab", "--stdout"], None);
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    String::from_utf8(output.stdout).expect("starter config is UTF-8")
}

#[test]
fn diff_distinguishes_live_tcp_ao_rotation_from_a_pinned_key_edit() {
    let dir = tempfile::tempdir().unwrap();
    let old = r#"{ key = "prior", send_id = 1, recv_id = 11, algorithm = "hmac(sha256)" }"#;
    let next = r#"{ key = "successor", send_id = 2, recv_id = 12, algorithm = "hmac(sha256)" }"#;
    for (owner, field) in [
        (
            "[[neighbors]]\naddress = \"192.0.2.1\"",
            "neighbor_tcp_ao_changed",
        ),
        (
            "[peer_groups.edge]\n[[dynamic_neighbors]]\nprefix = \"192.0.2.0/24\"\npeer_group = \"edge\"",
            "dynamic_neighbor_tcp_ao_changed",
        ),
    ] {
        let write = |name: &str, keys: &str| {
            let text = format!(
                r#"[global]
asn = 65000
router_id = "192.0.2.254"
listen_port = 0
[global.telemetry]
log_format = "json"
{owner}
remote_asn = 65001
tcp_ao = [{keys}]
"#
            );
            std::fs::write(dir.path().join(name), text).unwrap();
        };
        write("current", old);
        for (keys, pinned) in [(format!("{old}, {next}"), false), (next.to_owned(), true)] {
            write("candidate", &keys);
            let args = ["current", "--diff", "candidate"];
            let output = run(&args, Some(dir.path()));
            assert_eq!(output.status.code(), Some(1), "{output:?}");
            let text = String::from_utf8(output.stdout).unwrap();
            assert_eq!(text.contains("daemon restart required"), pinned, "{text}");
            assert_eq!(text.contains(".tcp_ao rotation"), !pinned, "{text}");
            let output = run(
                &["current", "--diff", "candidate", "--json"],
                Some(dir.path()),
            );
            let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
            assert_eq!(json["summary"]["restart_required"], pinned);
            assert_eq!(json["restart_required"][field], pinned);
            assert_eq!(json["reload_applied"][field], !pinned);
        }
    }
}

#[test]
fn duplicate_paths_and_value_options_are_rejected() {
    let temp = tempfile::tempdir().expect("tempdir");
    let first = temp.path().join("first.toml");
    let second = temp.path().join("second.toml");
    let config = starter_config();
    std::fs::write(&first, &config).expect("write first config");
    std::fs::write(&second, &config).expect("write second config");
    let first = first.to_str().expect("UTF-8 path");
    let second = second.to_str().expect("UTF-8 path");

    assert_invalid(&["--check", first, second], "multiple CONFIG_PATH");
    assert_invalid(
        &[first, "--diff", second, "--diff", first],
        "--diff may only be specified once",
    );
    assert_invalid(
        &["--init-config", "lab", "--init-config", "edge", "--stdout"],
        "--init-config may only be specified once",
    );
}

#[test]
fn option_values_cannot_consume_another_flag() {
    assert_invalid(&["--diff", "--check"], "--diff requires a path argument");
    assert_invalid(
        &["--init-config", "--stdout"],
        "--init-config requires a profile name",
    );
}

#[test]
fn unknown_options_use_the_documented_invocation_exit() {
    let output = run(&["--not-an-option"], None);
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    assert!(output.stdout.is_empty(), "{output:?}");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("unknown option: --not-an-option"),
        "{stderr}"
    );
    let usage = concat!(
        "usage: rustbgpd [--runtime-state-dir DIR] [--check [--strict]] [--diff PATH] [--check-mrt FILE] [--json] ",
        "[--init-config PROFILE] [--dump-config-schema] [CONFIG_PATH]\n",
        "       rustbgpd --release-core-isolation --runtime-state-dir DIR\n",
        "       rustbgpd (--help | -h)\n",
        "       rustbgpd (--version | -V)\n",
        "       rustbgpd --man\n",
    );
    assert!(stderr.ends_with(usage), "unexpected usage:\n{stderr}");
    let normal_form = usage.lines().next().expect("normal usage form");
    for standalone in ["--help", "-h", "--version", "-V", "--man"] {
        assert!(
            !normal_form.contains(standalone),
            "standalone mode {standalone} presented as combinable: {normal_form}"
        );
    }
}

/// Exit 70 is a recoverable fail-stop, not a bug report: both help surfaces
/// must say so, and must describe the foreground/stdout runtime model.
#[test]
fn help_and_man_explain_exit_70_and_the_runtime_model() {
    for (mode, phrases) in [
        (
            "--help",
            [
                "70 Settlement fail-stop: a running daemon could not prove",
                "Restart it to\n     recover",
                "Runs in the foreground with no pidfile and logs to stdout",
                "rewrites CONFIG_PATH in canonical form",
            ],
        ),
        (
            "--man",
            [
                ".B 70\nSettlement fail\\-stop: a running daemon could not prove",
                "Restart it to recover",
                "runs in the foreground, writes no pidfile and logs to\nstdout",
                "in canonical form",
            ],
        ),
    ] {
        let output = run(&[mode], None);
        assert_eq!(output.status.code(), Some(0), "{mode}: {output:?}");
        let text = String::from_utf8(output.stdout).expect("UTF-8 help");
        assert!(!text.contains("Internal error"), "{mode}: {text}");
        for phrase in phrases {
            assert!(text.contains(phrase), "{mode}: missing {phrase:?}:\n{text}");
        }
    }
}

#[test]
fn display_modes_are_standalone() {
    for args in [
        &["--help", "--check"][..],
        &["-h", "config.toml"][..],
        &["--version", "--offline"][..],
        &["-V", "--version"][..],
        &["--man", "--dump-config-schema"][..],
    ] {
        assert_invalid(args, "must be used alone");
    }
}

#[test]
fn one_shot_modes_do_not_ignore_competing_inputs() {
    let temp = tempfile::tempdir().expect("tempdir");
    let config_path = temp.path().join("config.toml");
    std::fs::write(&config_path, starter_config()).expect("write config");
    let config_path = config_path.to_str().expect("UTF-8 path");

    assert_invalid(
        &["--init-config", "lab", "--stdout", config_path],
        "--init-config cannot be combined with CONFIG_PATH",
    );
    assert_invalid(
        &["--dump-config-schema", config_path],
        "--dump-config-schema cannot be combined with CONFIG_PATH",
    );
    assert_invalid(
        &["--check", config_path, "--diff", config_path],
        "--check cannot be combined with --diff",
    );
}

#[test]
fn valid_one_shot_interleavings_and_literal_dash_paths_still_work() {
    let temp = tempfile::tempdir().expect("tempdir");
    let config = starter_config();
    let config_path = temp.path().join("config.toml");
    std::fs::write(&config_path, &config).expect("write config");
    let config_path = config_path.to_str().expect("UTF-8 path");

    for args in [
        vec!["--check", config_path],
        vec![config_path, "--check"],
        vec!["--diff", config_path, config_path],
        vec![config_path, "--diff", config_path],
        vec!["--init-config", "edge"],
        vec!["--init-config", "edge", "--stdout"],
        vec!["--dump-config-schema"],
    ] {
        let output = run(&args, None);
        assert_eq!(output.status.code(), Some(0), "{args:?}: {output:?}");
        assert!(!output.stdout.is_empty(), "{args:?}: no one-shot output");
        assert!(output.stderr.is_empty(), "{args:?}: {output:?}");
    }

    std::fs::write(temp.path().join("-config.toml"), config).expect("write dash config");
    let output = run(&["--check", "./-config.toml"], Some(temp.path()));
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert!(output.stdout.starts_with(b"config OK:"), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
}

#[test]
fn options_without_their_argument_or_mode_are_rejected() {
    for (args, diagnostic) in [
        (vec!["--diff"], "--diff requires a path argument"),
        (
            vec!["--init-config"],
            "--init-config requires a profile name",
        ),
        (
            vec!["--runtime-state-dir", "--check"],
            "--runtime-state-dir requires a directory argument",
        ),
        (
            vec!["--runtime-state-dir", "/a", "--runtime-state-dir", "/b"],
            "--runtime-state-dir may only be specified once",
        ),
        (
            vec!["--json"],
            "--json can only be used with --diff or --check-mrt",
        ),
        (
            vec!["--stdout"],
            "--stdout can only be used with --init-config",
        ),
        (
            vec!["--init-config", "lab", "--check"],
            "--init-config cannot be combined with --check or --diff",
        ),
        (
            vec!["--dump-config-schema", "--check"],
            "--dump-config-schema cannot be combined with other modes",
        ),
    ] {
        assert_invalid(&args, diagnostic);
    }
}

/// `--diff` documents exit 2 for a config that cannot be loaded. The current
/// config (second path) shares its loader with daemon boot and `--check`,
/// which exit 1, so the diff mode must map that failure itself.
#[test]
fn diff_exits_2_when_the_current_config_cannot_be_loaded() {
    let temp = tempfile::tempdir().expect("tempdir");
    let candidate = temp.path().join("candidate.toml");
    std::fs::write(&candidate, starter_config()).expect("write candidate config");
    let candidate = candidate.to_str().expect("UTF-8 path");
    let missing = temp.path().join("missing.toml");
    let missing = missing.to_str().expect("UTF-8 path");

    let output = run(&["--diff", candidate, missing], None);
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    assert!(output.stdout.is_empty(), "{output:?}");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("error: failed to read") && stderr.contains("missing.toml"),
        "{stderr}"
    );

    // A candidate that does not load must not read as "no change" either.
    let broken = temp.path().join("broken.toml");
    std::fs::write(&broken, "not valid = [").expect("write broken candidate");
    let output = run(
        &["--diff", broken.to_str().expect("UTF-8 path"), candidate],
        None,
    );
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    assert!(output.stdout.is_empty(), "{output:?}");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("broken.toml"), "{stderr}");
}

#[test]
fn check_still_exits_1_when_the_config_cannot_be_loaded() {
    let temp = tempfile::tempdir().expect("tempdir");
    let missing = temp.path().join("missing.toml");
    let missing = missing.to_str().expect("UTF-8 path");

    let output = run(&["--check", missing], None);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(output.stdout.is_empty(), "{output:?}");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("error: failed to read") && stderr.contains("missing.toml"),
        "{stderr}"
    );
}

/// ADR-0140: the release helper takes only `--runtime-state-dir`, never
/// reads a config, fails loudly on a missing directory and succeeds on a
/// readable one without a receipt.
#[cfg(target_os = "linux")]
#[test]
fn release_core_isolation_is_a_config_free_one_shot() {
    assert_invalid(
        &["--release-core-isolation"],
        "--release-core-isolation requires --runtime-state-dir DIR",
    );
    assert_invalid(
        &[
            "--release-core-isolation",
            "--runtime-state-dir",
            "/tmp",
            "/etc/rustbgpd/config.toml",
        ],
        "--release-core-isolation takes only --runtime-state-dir DIR",
    );
    assert_invalid(
        &["--runtime-state-dir"],
        "--runtime-state-dir requires a directory argument",
    );

    let temp = tempfile::tempdir().expect("tempdir");
    let missing = temp.path().join("missing");
    let output = run(
        &[
            "--release-core-isolation",
            "--runtime-state-dir",
            missing.to_str().unwrap(),
        ],
        None,
    );
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("cannot open runtime-state directory"),
        "{output:?}"
    );

    let dir = temp.path().join("state");
    std::fs::create_dir(&dir).unwrap();
    std::fs::set_permissions(&dir, std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
    let output = run(
        &[
            "--release-core-isolation",
            "--runtime-state-dir",
            dir.to_str().unwrap(),
        ],
        None,
    );
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert!(dir.join("evpn-core-isolation-owned.json.lock").exists());
}

#[test]
fn release_core_isolation_refuses_damaged_receipt_or_lock_and_recovers() {
    use std::os::unix::fs::{PermissionsExt as _, symlink};

    const RECEIPT: &str = "evpn-core-isolation-owned.json";
    const LOCK: &str = "evpn-core-isolation-owned.json.lock";
    let valid = br#"{"schema":"rustbgpd.evpn-core-isolation-owned/v1","links":[]}"#;
    for case in [
        "empty",
        "truncated",
        "future schema",
        "wrong mode",
        "symlink",
        "lock symlink",
    ] {
        let temp = tempfile::tempdir().expect("tempdir");
        let dir = temp.path().join("state");
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let receipt = dir.join(RECEIPT);
        let target = temp.path().join("target");
        std::fs::write(&target, b"untouched target").unwrap();
        match case {
            "empty" => {
                std::fs::write(&receipt, b"").unwrap();
                std::fs::set_permissions(&receipt, std::fs::Permissions::from_mode(0o600)).unwrap();
            }
            "truncated" => {
                std::fs::write(&receipt, &valid[..valid.len() / 2]).unwrap();
                std::fs::set_permissions(&receipt, std::fs::Permissions::from_mode(0o600)).unwrap();
            }
            "future schema" => {
                std::fs::write(
                    &receipt,
                    br#"{"schema":"rustbgpd.evpn-core-isolation-owned/v2","links":[]}"#,
                )
                .unwrap();
                std::fs::set_permissions(&receipt, std::fs::Permissions::from_mode(0o600)).unwrap();
            }
            "wrong mode" => {
                std::fs::write(&receipt, valid).unwrap();
                std::fs::set_permissions(&receipt, std::fs::Permissions::from_mode(0o644)).unwrap();
            }
            "symlink" => {
                std::fs::write(&target, valid).unwrap();
                symlink(&target, &receipt).unwrap();
            }
            "lock symlink" => {
                std::fs::write(&receipt, valid).unwrap();
                std::fs::set_permissions(&receipt, std::fs::Permissions::from_mode(0o600)).unwrap();
                symlink(&target, dir.join(LOCK)).unwrap();
            }
            _ => unreachable!(),
        }
        let receipt_before = std::fs::symlink_metadata(&receipt).unwrap().file_type();
        let receipt_bytes = if receipt_before.is_file() {
            Some(std::fs::read(&receipt).unwrap())
        } else {
            None
        };
        let target_bytes = std::fs::read(&target).unwrap();
        let mut names_before: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        names_before.sort();

        let args = [
            "--release-core-isolation",
            "--runtime-state-dir",
            dir.to_str().unwrap(),
        ];
        let output = run(&args, None);
        assert_eq!(output.status.code(), Some(1), "{case}: {output:?}");
        assert!(output.stdout.is_empty(), "{case}: {output:?}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        let expected = if case == "lock symlink" {
            LOCK
        } else {
            RECEIPT
        };
        assert!(stderr.contains(expected), "{case}: {stderr}");
        if case != "lock symlink" {
            assert!(
                stderr.contains("repair or move the receipt aside"),
                "{case}: {stderr}"
            );
        }
        assert_eq!(
            std::fs::symlink_metadata(&receipt).unwrap().file_type(),
            receipt_before
        );
        if let Some(bytes) = &receipt_bytes {
            assert_eq!(&std::fs::read(&receipt).unwrap(), bytes, "{case}");
        }
        assert_eq!(std::fs::read(&target).unwrap(), target_bytes, "{case}");
        let mut names_after: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        names_after.sort();
        for name in &names_after {
            if !names_before.contains(name) {
                assert_eq!(name, LOCK, "{case}: unexpected file {name:?}");
            }
        }

        if case == "lock symlink" {
            std::fs::remove_file(dir.join(LOCK)).unwrap();
        }
        std::fs::remove_file(&receipt).unwrap();
        let output = run(&args, None);
        assert_eq!(output.status.code(), Some(0), "{case}: {output:?}");
        assert!(
            String::from_utf8_lossy(&output.stdout).contains("nothing to release"),
            "{case}: {output:?}"
        );
        assert!(dir.join(LOCK).exists(), "{case}");
        if case == "symlink" {
            assert_eq!(std::fs::read(&target).unwrap(), target_bytes, "{case}");
        }
    }
}

/// The daemon's `--runtime-state-dir` must name the config's directory.
#[test]
fn runtime_state_dir_flag_must_match_the_config() {
    let temp = tempfile::tempdir().expect("tempdir");
    let state = temp.path().join("state");
    let config = starter_config()
        .lines()
        .map(|line| {
            if line.starts_with("runtime_state_dir") {
                format!("runtime_state_dir = \"{}\"", state.display())
            } else {
                line.to_string()
            }
        })
        .collect::<Vec<_>>()
        .join("\n");
    let config_path = temp.path().join("config.toml");
    std::fs::write(&config_path, config).expect("write config");
    let config_path = config_path.to_str().unwrap();

    let same = format!("{}/", state.display());
    let output = run(
        &["--runtime-state-dir", &same, "--check", config_path],
        None,
    );
    assert_eq!(output.status.code(), Some(0), "{output:?}");

    let output = run(
        &["--runtime-state-dir", "/elsewhere", "--check", config_path],
        None,
    );
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("differs from the config"),
        "{output:?}"
    );
    assert_invalid(
        &[
            "--runtime-state-dir",
            "/x",
            "--diff",
            config_path,
            config_path,
        ],
        "--runtime-state-dir applies only to a daemon start or --check",
    );

    // A symlink to the right directory is refused at start, because the
    // release helper would refuse it at stop.
    std::fs::create_dir(&state).unwrap();
    let link = temp.path().join("state-link");
    std::os::unix::fs::symlink(&state, &link).unwrap();
    let output = run(
        &[
            "--runtime-state-dir",
            link.to_str().unwrap(),
            "--check",
            config_path,
        ],
        None,
    );
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("is a symlink"),
        "{output:?}"
    );
}

/// The first start in a container often has no config and no config directory.
#[test]
fn a_missing_config_names_the_file_and_what_to_do() {
    let temp = tempfile::tempdir().expect("tempdir");
    for path in ["config.toml", "absent/config.toml"] {
        let path = temp.path().join(path);
        let path = path.to_str().expect("UTF-8 path");
        for args in [vec![path], vec!["--check", path]] {
            let output = run(&args, None);
            assert_eq!(output.status.code(), Some(1), "{args:?}: {output:?}");
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(
                stderr.contains(&format!("error: failed to read {path}: No such file")),
                "{args:?}: {stderr}"
            );
            assert!(
                stderr.contains("hint: ") && stderr.contains("rustbgpd --init-config lab"),
                "{args:?}: {stderr}"
            );
            assert!(!stderr.contains("commit-confirm"), "{args:?}: {stderr}");
        }
    }
}
