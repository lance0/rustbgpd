//! Parser errors and semantic validation keep distinct process exit codes.

use std::process::{Command, Output};

fn run(args: &[&str]) -> Output {
    let directory = tempfile::tempdir().unwrap();
    let address = format!("unix://{}/absent.sock", directory.path().display());
    Command::new(env!("CARGO_BIN_EXE_rbgp"))
        .args(["--addr", &address, "--no-color"])
        .args(args)
        .output()
        .expect("run rbgp against an absent socket")
}

/// `EX_USAGE`: the parser's code, distinct from every detailed exit code.
const USAGE: i32 = 64;

#[test]
fn tls_global_flags_require_a_complete_identity() {
    let directory = tempfile::tempdir().unwrap();
    let ca = directory.path().join("absent.pem");
    for (first, second) in [("--tls-cert", "--tls-key"), ("--tls-key", "--tls-cert")] {
        let mut command = Command::new(env!("CARGO_BIN_EXE_rbgp"));
        command
            .env_remove("RUSTBGPD_TLS_CERT")
            .env_remove("RUSTBGPD_TLS_KEY")
            .env_remove("RUSTBGPD_TLS_CA")
            .env_remove("RUSTBGPD_TOKEN_FILE")
            .args(["--addr", "https://router:50051", first, "one.pem", "health"]);
        let missing = command.output().unwrap();
        assert_eq!(missing.status.code(), Some(USAGE), "{missing:?}");
        let paired = command
            .args([second, "two.pem", "--tls-ca"])
            .arg(&ca)
            .output()
            .unwrap();
        assert!(
            String::from_utf8_lossy(&paired.stderr)
                .contains(&format!("failed to read TLS CA bundle {}:", ca.display())),
            "{paired:?}"
        );
    }
}

#[test]
fn parser_and_neighbor_usage_errors_exit_usage_before_transport() {
    for args in [
        vec!["--unknown-flag"],
        vec!["unknown-command"],
        vec!["--addr"],
        vec!["top", "--interval", "not-a-number"],
        vec!["neighbor", "lst"],
        vec!["neighbor", "list"],
        vec!["neighbor", "lst", "delete"],
        vec!["neighbor", "999.999.999.999"],
        vec!["neighbor", "fe80::1%"],
        vec!["neighbor", "fe80::1%eth0%eth1"],
        vec!["neighbor", "192.0.2.1%eth0"],
        vec!["neighbor", "delete"],
        vec!["neighbor", "--wide", "prefix-limits"],
        vec!["summary", "refresh-out"],
        vec!["diff", "snapshots", "a", "b", "--family", "unknown"],
        vec![
            "diff",
            "snapshot",
            "from-bgp",
            "a",
            "--neighbor",
            "bad-ip",
            "--family",
            "vpnv4",
        ],
        vec![
            "diff",
            "snapshot",
            "from-bgp",
            "a",
            "--neighbor",
            "192.0.2.1",
            "--family",
            "unknown",
        ],
        vec![
            "policy",
            "test",
            "p.rpol",
            "--policy",
            "p",
            "--direction",
            "both",
        ],
    ] {
        let output = run(&args);
        assert_eq!(output.status.code(), Some(USAGE), "{args:?}: {output:?}");
        assert!(output.stdout.is_empty(), "{args:?}");
        let error = String::from_utf8(output.stderr).unwrap();
        assert!(error.contains("error:"), "{args:?}: {error}");
        assert!(
            !error.contains("cannot reach rustbgpd"),
            "{args:?}: {error}"
        );
    }
}

#[test]
fn evpn_listing_rejects_out_of_range_route_types() {
    for value in ["0", "7"] {
        let output = run(&["evpn", "--route-type", value]);
        assert_eq!(output.status.code(), Some(USAGE), "{output:?}");
    }
}

#[test]
fn show_and_monitor_suggest_reads_instead_of_similar_commands() {
    for (args, expected, misleading) in [
        (&["show"][..], ["rbgp neighbor", "rbgp rib"], "shutdown"),
        (
            &["show", "bgp", "summary"][..],
            ["rbgp neighbor", "rbgp rib"],
            "shutdown",
        ),
        (
            &["monitor"][..],
            ["rbgp watch", "rbgp events watch"],
            "doctor",
        ),
    ] {
        let output = run(args);
        assert_eq!(output.status.code(), Some(USAGE));
        assert!(output.stdout.is_empty());
        let error = String::from_utf8(output.stderr).unwrap();
        assert!(
            expected.iter().all(|command| error.contains(command)),
            "{error}"
        );
        assert!(!error.contains(misleading), "{error}");
    }
}

#[test]
fn semantic_argument_errors_keep_exit_one_before_transport() {
    for (args, message) in [
        (vec!["top", "--interval", "0"], "interval must be between"),
        (vec!["top", "--interval", "61"], "interval must be between"),
        (
            vec!["events", "watch", "--family", "ipv4_flowspec"],
            "unicast",
        ),
        (vec!["events", "watch", "--family", "linkstate"], "unicast"),
        (
            vec!["policy", "chain", "set-import", "--global"],
            "set-import requires",
        ),
        (
            vec!["policy", "chain", "set-export", "--neighbor", "10.0.0.2"],
            "set-export requires",
        ),
        (
            vec![
                "events",
                "watch",
                "--category",
                "session",
                "--backfill",
                "5",
            ],
            "--backfill requires a route-capable event stream",
        ),
        (
            vec![
                "events",
                "watch",
                "--category",
                "session",
                "--family",
                "ipv4_unicast",
            ],
            "--family and --prefix require --category route",
        ),
        (
            vec!["events", "watch", "--prefix", "not-a-prefix"],
            "not-a-prefix",
        ),
        (
            vec!["events", "--family", "ipv4_unicast", "watch"],
            "put live/history filters after `events watch`",
        ),
    ] {
        let output = run(&args);
        assert_eq!(output.status.code(), Some(1), "{args:?}: {output:?}");
        assert!(output.stdout.is_empty(), "{args:?}");
        let error = String::from_utf8(output.stderr).unwrap();
        assert!(error.contains(message), "{args:?}: {error}");
        assert!(
            !error.contains("cannot reach rustbgpd"),
            "{args:?}: {error}"
        );
    }
}

#[test]
fn evpn_history_rejects_out_of_range_route_types() {
    for value in ["0", "7"] {
        let output = run(&["events", "evpn", "--route-type", value]);
        assert_eq!(output.status.code(), Some(USAGE), "{output:?}");
    }
}

#[test]
fn valid_neighbor_addresses_and_list_mode_reach_transport() {
    for args in [
        vec!["neighbor"],
        vec!["summary"],
        vec!["neighbor", "192.0.2.1"],
        vec!["neighbor", "2001:db8::1"],
        vec!["neighbor", "fe80::1%eth0"],
        vec!["neighbor", "fe80::1%7", "reset"],
        vec!["neighbor", "swp1"],
        vec!["neighbor", "swp1", "delete"],
    ] {
        let output = run(&args);
        assert_eq!(output.status.code(), Some(1), "{args:?}: {output:?}");
        let error = String::from_utf8(output.stderr).unwrap();
        assert!(error.contains("cannot reach rustbgpd"), "{args:?}: {error}");
    }
}

/// The removed `--peer`, `--asn`, `--peer-asn`, `--address`, `--page-size`
/// and `--nexthop` spellings and the `softreset` subcommand are usage errors
/// on the commands that used to accept them, and the error names the
/// replacement.
#[test]
fn removed_flag_spellings_exit_usage_and_name_the_replacement() {
    for (args, tip) in [
        (
            vec!["gshut", "--peer", "10.0.0.2"],
            "`--peer` was removed; use `--neighbor`",
        ),
        (
            vec![
                "policy",
                "stats",
                "--peer=10.0.0.2",
                "--direction",
                "import",
            ],
            "`--peer` was removed; use `--neighbor`",
        ),
        (
            vec!["events", "--peer", "10.0.0.2"],
            "`--peer` was removed; use `--neighbor`",
        ),
        (
            vec!["neighbor", "10.0.0.2", "add", "--asn", "65001"],
            "`--asn` was removed; use `--remote-asn`",
        ),
        (
            vec![
                "dynamic-neighbor",
                "add",
                "10.0.0.0/24",
                "--peer-group",
                "edge",
                "--asn",
                "65001",
            ],
            "`--asn` was removed; use `--remote-asn`",
        ),
        (
            vec![
                "diff",
                "snapshot",
                "from-mrt",
                "dump.mrt",
                "--view",
                "adj-rib-out-capture",
                "--neighbor",
                "192.0.2.1",
                "--peer-asn",
                "64500",
            ],
            "`--peer-asn` was removed; use `--neighbor-asn`",
        ),
        (
            vec!["events", "--address", "10.0.0.2"],
            "`--address` was removed; use `--neighbor`",
        ),
        (
            vec!["events", "sessions", "--address=10.0.0.2"],
            "`--address` was removed; use `--neighbor`",
        ),
        (
            vec!["rib", "fib", "--page-size", "5"],
            "`--page-size` was removed; use `--limit`",
        ),
        (
            vec!["evpn", "received", "192.0.2.1", "--page-size", "5"],
            "`--page-size` was removed; use `--limit`",
        ),
        (
            vec!["rib", "add", "203.0.113.0/24", "--nexthop", "192.0.2.1"],
            "`--nexthop` was removed; use `--next-hop`",
        ),
        (
            vec!["neighbor", "192.0.2.1", "softreset"],
            "`softreset` was removed; use `refresh-in`",
        ),
    ] {
        let output = run(&args);
        assert_eq!(output.status.code(), Some(USAGE), "{args:?}: {output:?}");
        assert!(output.stdout.is_empty(), "{args:?}");
        let error = String::from_utf8(output.stderr).unwrap();
        assert!(error.contains(tip), "{args:?}: {error}");
    }
}

#[test]
fn bgpls_listing_rejects_zero_and_oversized_nlri_types() {
    for value in ["0", "65536"] {
        let output = run(&["rib", "bgpls", "--nlri-type", value]);
        assert_eq!(output.status.code(), Some(USAGE), "{output:?}");
    }
}

#[test]
fn help_and_man_distinguish_parsing_from_argument_validation() {
    for args in [vec!["--help"], vec!["man"]] {
        let output = run(&args);
        assert!(output.status.success(), "{args:?}: {output:?}");
        let text = String::from_utf8(output.stdout).unwrap();
        assert!(
            text.contains("1  error (argument validation,"),
            "{args:?}: {text}"
        );
        assert!(
            text.contains("64 parser or usage error"),
            "{args:?}: {text}"
        );
    }
}

/// Load-bearing: restoring "usage error (exit `2`)" in operations.md or
/// "malformed CLI input exits 2" in api.md fails this. `rustbgpd --check
/// --strict` and other daemon modes really do exit 2 and are not matched.
#[test]
fn reference_docs_give_rbgp_usage_errors_exit_64() {
    for (name, text) in [
        (
            "operations",
            include_str!("../../../docs/reference/operations.md"),
        ),
        ("api", include_str!("../../../docs/reference/api.md")),
    ] {
        let text = text.split_whitespace().collect::<Vec<_>>().join(" ");
        for stale in [
            "usage error (exit `2`)",
            "usage error (exit 2)",
            "malformed CLI input exits 2",
        ] {
            assert!(!text.contains(stale), "{name}.md still says {stale:?}");
        }
    }
}

/// A script gating on `config diff`/`plan` (2 = changes present) or `doctor`
/// (2 = red checks) must never read a renamed flag or a missing argument as
/// that outcome.
#[test]
fn usage_errors_never_exit_with_a_detailed_code() {
    for args in [
        vec!["config", "diff", "--bogus", "candidate.toml"],
        vec!["config", "diff", "--history", "not-a-number"],
        vec!["config", "plan", "--bogus", "candidate.toml"],
        vec!["config", "plan"],
        vec!["config", "apply", "--bogus", "candidate.toml"],
        vec!["config", "apply"],
        vec!["config", "confirm", "--bogus", "deploy-1"],
        vec!["config", "confirm"],
        vec!["config", "abort", "--bogus", "deploy-1"],
        vec!["config", "abort"],
        vec![
            "diff",
            "advertised",
            "--bogus",
            "--against",
            "snapshot.ndjson",
        ],
        vec!["diff", "advertised"],
        vec!["doctor", "--bogus"],
        vec!["doctor", "--output"],
    ] {
        let output = run(&args);
        assert_eq!(output.status.code(), Some(USAGE), "{args:?}: {output:?}");
        assert!(output.stdout.is_empty(), "{args:?}");
        let error = String::from_utf8(output.stderr).unwrap();
        assert!(error.contains("error:"), "{args:?}: {error}");
    }
    // Help is not an error.
    for args in [vec!["config", "plan", "--help"], vec!["doctor", "--help"]] {
        let output = run(&args);
        assert_eq!(output.status.code(), Some(0), "{args:?}: {output:?}");
    }
}

#[test]
fn transport_error_exits_one_when_the_stderr_terminal_has_hung_up() {
    let directory = tempfile::tempdir().unwrap();
    let address = format!("unix://{}/absent.sock", directory.path().display());
    // A pty whose master is closed: writes to the slave fail with EIO, as
    // they do once an SSH session drops.
    let pty = nix::pty::openpty(None, None).expect("open a pty pair");
    drop(pty.master);
    let status = Command::new(env!("CARGO_BIN_EXE_rbgp"))
        .args(["--addr", &address, "--no-color", "neighbor"])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::from(pty.slave))
        .status()
        .expect("run rbgp with a hung-up stderr");
    assert_eq!(
        status.code(),
        Some(1),
        "a lost terminal must not turn the error exit into a panic"
    );
}

#[test]
fn top_needs_a_terminal_on_stdin_and_stdout_before_transport() {
    use std::process::Stdio;

    let directory = tempfile::tempdir().unwrap();
    let address = format!("unix://{}/absent.sock", directory.path().display());
    for (case, stdin_is_tty, stdout_is_tty) in [
        ("rbgp top > file", true, false),
        ("rbgp top < /dev/null", false, true),
    ] {
        let pty = nix::pty::openpty(None, None).expect("open a pty pair");
        let tty = || Stdio::from(pty.slave.try_clone().expect("clone pty slave"));
        let output = Command::new(env!("CARGO_BIN_EXE_rbgp"))
            .args(["--addr", &address, "--no-color", "top"])
            .stdin(if stdin_is_tty { tty() } else { Stdio::null() })
            .stdout(if stdout_is_tty { tty() } else { Stdio::piped() })
            .stderr(Stdio::piped())
            .output()
            .expect("run rbgp top");
        let error = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(1), "{case}: {error}");
        assert!(
            error.contains("rbgp top needs an interactive terminal on stdin and stdout"),
            "{case}: {error}"
        );
        assert!(!error.contains("cannot reach rustbgpd"), "{case}: {error}");
        assert!(
            output.stdout.is_empty(),
            "{case}: no escape codes into a redirected stdout"
        );
        drop(pty.master);
    }
}

/// Load-bearing: deleting any `json_no_effect` arm, or warning a second
/// time in dispatch, changes the stderr comparison below.
#[test]
fn json_no_op_commands_warn_once_and_keep_stdout_and_exit() {
    use std::io::Write as _;
    use std::process::Stdio;

    let directory = tempfile::tempdir().unwrap();
    let address = format!("unix://{}/absent.sock", directory.path().display());
    let policy = "policy p {\n    term t { accept }\n}\n";
    let empty = directory.path().join("empty.capture");
    std::fs::write(&empty, b"").unwrap();
    let empty = empty.to_str().unwrap();
    let run_with = |json: bool, args: &[&str], stdin: &str| {
        let mut child = Command::new(env!("CARGO_BIN_EXE_rbgp"))
            .args(["--addr", &address, "--no-color"])
            .args(json.then_some("-j"))
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("run rbgp");
        let mut input = child.stdin.take().unwrap();
        // A command that never reads stdin may exit first; EPIPE is fine.
        let _ = input.write_all(stdin.as_bytes());
        drop(input);
        child.wait_with_output().unwrap()
    };
    for (args, stdin, target) in [
        (vec!["metrics"], "", "`metrics`"),
        (vec!["top"], "", "`top`"),
        (vec!["completions", "bash"], "", "`completions`"),
        (vec!["man"], "", "`man`"),
        (vec!["policy", "fmt", "-"], policy, "`policy fmt`"),
        (
            vec![
                "diff",
                "snapshot",
                "from-mrt",
                empty,
                "--view",
                "adj-rib-out-capture",
                "--neighbor",
                "192.0.2.1",
                "--neighbor-asn",
                "65001",
            ],
            "",
            "`diff snapshot from-mrt`",
        ),
        (
            vec!["diff", "snapshot", "from-bmp", empty],
            "",
            "`diff snapshot from-bmp`",
        ),
    ] {
        let plain = run_with(false, &args, stdin);
        let json = run_with(true, &args, stdin);
        assert_eq!(json.status.code(), plain.status.code(), "{args:?}");
        assert_eq!(json.stdout, plain.stdout, "{args:?}");
        let plain_error = String::from_utf8(plain.stderr).unwrap();
        let json_error = String::from_utf8(json.stderr).unwrap();
        assert!(!plain_error.contains("--json has no effect"), "{args:?}");
        assert_eq!(
            json_error.matches("--json has no effect").count(),
            1,
            "{args:?}: {json_error}"
        );
        let warning = format!("warning: --json has no effect on {target}");
        let rest = json_error
            .strip_prefix(&warning)
            .and_then(|rest| rest.split_once('\n'))
            .unwrap_or_else(|| panic!("{args:?}: {json_error}"))
            .1;
        assert_eq!(rest, plain_error, "{args:?}");
    }
    // A command that `-j` does change prints no warning.
    let output = run_with(true, &["neighbor"], "");
    assert!(!String::from_utf8_lossy(&output.stderr).contains("has no effect"));
}

/// Each enum value has one spelling, the one output echoes. The other case
/// spelling is a usage error that names it, before any transport is dialed.
#[test]
fn removed_case_spellings_exit_usage_and_name_the_accepted_spelling() {
    let role = |role| {
        vec![
            "rpki",
            "verify-path",
            "64500",
            "--neighbor-asn",
            "64500",
            "--role",
            role,
        ]
    };
    for (args, accepted) in [
        (vec!["rib", "--rpki-state", "not-found"], "not_found"),
        (role("route-server"), "route_server"),
        (role("route-server-client"), "route_server_client"),
        (role("rs_client"), "route_server_client"),
        (vec!["rib", "--family", "ipv4-unicast"], "`ipv4_unicast`"),
        (
            vec!["flowspec", "--family", "ipv6-flowspec"],
            "`ipv6_flowspec`",
        ),
        (vec!["rib", "bgpls", "--family", "bgp-ls"], "`bgp_ls`"),
        (
            vec!["rib", "bgpls", "--family", "linkstate-vpn"],
            "`linkstate_vpn`",
        ),
        (
            vec!["rib", "labeled", "--family", "labeled_v4"],
            "`labeled-v4`",
        ),
        (vec!["rib", "vpn", "--family", "vpn-ipv4"], "`vpn_ipv4`"),
        (
            vec!["events", "sessions", "--type", "state-changed"],
            "`state_changed`",
        ),
        // Case variants of the parser's aliases, not only the canonical names.
        (
            vec!["events", "watch", "--type", "route-best-changed"],
            "`route-best-changed` was removed; use `route_best_changed`",
        ),
        (
            vec!["events", "sessions", "--type", "session-state-changed"],
            "`session-state-changed` was removed; use `session_state_changed`",
        ),
        (
            vec![
                "diff",
                "advertised",
                "--neighbor",
                "192.0.2.1",
                "--against",
                "incumbent.ndjson",
                "--ignore-attribute",
                "as-path",
            ],
            "`as_path`",
        ),
        (
            vec![
                "diff",
                "snapshot",
                "from-mrt",
                "dump.mrt",
                "--view",
                "adj_rib_out_capture",
                "--neighbor",
                "192.0.2.1",
            ],
            "`adj-rib-out-capture`",
        ),
    ] {
        let output = run(&args);
        assert_eq!(output.status.code(), Some(USAGE), "{args:?}: {output:?}");
        assert!(output.stdout.is_empty(), "{args:?}");
        let error = String::from_utf8(output.stderr).unwrap();
        assert!(error.contains(accepted), "{args:?}: {error}");
    }
}

#[test]
fn detailed_command_failures_exit_one() {
    let dir = tempfile::tempdir().unwrap();
    let candidate = dir.path().join("candidate.toml");
    std::fs::write(
        &candidate,
        "[global]\nasn = 65001\nrouter_id = '192.0.2.1'\n",
    )
    .unwrap();
    let path = candidate.to_str().unwrap();
    // Transport errors for config; doctor can still report a down daemon,
    // but writing its bundle to a directory must fail, not report red (2).
    for args in [
        &["config", "abort", "missing"][..],
        &["config", "confirm", "missing"],
        &["config", "plan", path],
        &[
            "config",
            "apply",
            path,
            "--expected-runtime-snapshot-token",
            "kv1:planned:1",
        ],
        &["doctor", "--output", dir.path().to_str().unwrap()],
    ] {
        let output = run(args);
        assert_eq!(output.status.code(), Some(1), "{args:?}: {output:?}");
        let expected = if args[0] == "doctor" {
            "cannot write support bundle"
        } else {
            "cannot reach rustbgpd"
        };
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains(expected), "{args:?}: {stderr}");
    }
}

#[test]
fn neighbor_action_help_and_tips_put_the_address_before_the_subcommand() {
    for (args, expected) in [
        (
            vec!["neighbor", "add", "--help"],
            "Usage: rbgp neighbor <ADDRESS> add [OPTIONS] --remote-asn <ASN>",
        ),
        (
            vec!["neighbor", "delete", "--help"],
            "Usage: rbgp neighbor <ADDRESS> delete",
        ),
        (
            vec!["neighbor", "enable", "--help"],
            "Usage: rbgp neighbor <ADDRESS> enable",
        ),
        (
            vec!["neighbor", "disable", "--help"],
            "Usage: rbgp neighbor <ADDRESS> disable [OPTIONS]",
        ),
        (
            vec!["neighbor", "reset", "--help"],
            "Usage: rbgp neighbor <ADDRESS> reset [OPTIONS]",
        ),
        (
            vec!["neighbor", "refresh-in", "--help"],
            "Usage: rbgp neighbor <ADDRESS> refresh-in [OPTIONS]",
        ),
        (
            vec!["neighbor", "refresh-out", "--help"],
            "Usage: rbgp neighbor <ADDRESS> refresh-out",
        ),
        (
            vec!["neighbor", "replay-out", "--help"],
            "Usage: rbgp neighbor <ADDRESS> replay-out",
        ),
        (
            vec!["neighbor", "prefix-limits", "--help"],
            "Usage: rbgp neighbor [ADDRESS] prefix-limits [OPTIONS]",
        ),
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_rbgp"))
            .args(&args)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(0), "{args:?}: {output:?}");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(stdout.contains(expected), "{args:?}: {stdout}");
    }
    for (args, expected) in [
        (
            vec!["neighbor", "add", "10.50.0.77", "--remote-asn", "65177"],
            "the neighbor address comes before the subcommand, as in \
             `rbgp neighbor 10.50.0.77 add`",
        ),
        (
            vec![
                "neighbor",
                "add",
                "--address",
                "10.50.0.77",
                "--remote-asn",
                "65177",
            ],
            "`--address` was removed; put the neighbor address before the subcommand, \
             as in `rbgp neighbor ADDRESS add`",
        ),
        (
            vec!["neighbor", "add", "--remote-asn", "65177"],
            "this action needs an address, as in `rbgp neighbor 192.0.2.1 add`",
        ),
        // The address is right already; the second one is the error.
        (
            vec!["neighbor", "192.0.2.1", "disable", "192.0.2.2"],
            "error: unexpected argument '192.0.2.2' found\n\nUsage:",
        ),
        // An interface can have the name of the command.
        (
            vec!["neighbor", "neighbor", "disable", "192.0.2.2"],
            "error: unexpected argument '192.0.2.2' found\n\nUsage:",
        ),
        (
            vec!["summary", "summary", "disable", "192.0.2.2"],
            "error: unexpected argument '192.0.2.2' found\n\nUsage:",
        ),
        (
            vec!["neighbor", "--json", "disable", "192.0.2.1"],
            "as in `rbgp neighbor 192.0.2.1 disable`",
        ),
        (
            vec!["neighbor", "--token-file", "a", "disable", "192.0.2.1"],
            "as in `rbgp neighbor 192.0.2.1 disable`",
        ),
        (
            vec!["neighbor", "--state", "idle", "prefix-limits"],
            "--state applies only to the neighbor list",
        ),
        (
            vec!["neighbor", "--peer-group", "transit", "prefix-limits"],
            "--peer-group applies only to the neighbor list",
        ),
        (
            vec!["neighbor", "--wide", "prefix-limits"],
            "--wide applies only to the neighbor list",
        ),
    ] {
        let output = run(&args);
        assert_eq!(output.status.code(), Some(USAGE), "{args:?}: {output:?}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains(expected), "{args:?}: {stderr}");
    }
    // A stray word after a correctly placed address is not an address.
    let output = run(&["neighbor", "10.0.0.2", "disable", "maintenance"]);
    assert_eq!(output.status.code(), Some(USAGE));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!stderr.contains("comes before"), "{stderr}");
    // The removed `--address` spelling still points other commands at `--neighbor`.
    let output = run(&["events", "--address", "10.0.0.2"]);
    assert_eq!(output.status.code(), Some(USAGE));
    assert!(
        String::from_utf8_lossy(&output.stderr)
            .contains("`--address` was removed; use `--neighbor`")
    );
}
