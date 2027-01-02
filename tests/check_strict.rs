//! Exit-code contract for `rustbgpd --check` and `rustbgpd --check --strict`.
//!
//! `--check` is the last gate before a config reaches a production box, and
//! a valid-but-risky config warns there without failing — deliberately, so
//! that adding a warning never breaks a deployment that meant it. `--strict`
//! is the opt-in for gates that cannot accept that: same warnings, nonzero
//! exit. These tests pin both halves plus the rejection of `--strict` on its
//! own, because an accepted-but-ignored `--strict` would make a CI gate
//! report success for a config nobody checked.

mod support;

use std::path::PathBuf;
use std::process::Command;

/// A config with one eBGP neighbor that resolves no policy in either
/// direction — valid, and the shape `--check` warns about.
const WARNS: &str = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179
runtime_state_dir = "/tmp/rustbgpd-check-strict"
ebgp_requires_policy = false

[global.telemetry]
log_format = "json"

[global.telemetry.grpc_uds]
enabled = true
path = "/tmp/rustbgpd-check-strict/grpc.sock"
mode = 0o600
principal = "operator"

[security.grpc]
enforcement = "tier"

[security.grpc.roles]
operator = "operator"

[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002
"#;

/// The same config with both directions of that neighbor policed: valid
/// with nothing to warn about, so `--strict` must not change its exit code.
const CLEAN: &str = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179
runtime_state_dir = "/tmp/rustbgpd-check-strict"
ebgp_requires_policy = false

[global.telemetry]
log_format = "json"

[global.telemetry.grpc_uds]
enabled = true
path = "/tmp/rustbgpd-check-strict/grpc.sock"
mode = 0o600
principal = "operator"

[security.grpc]
enforcement = "tier"

[security.grpc.roles]
operator = "operator"

[policy.definitions.from-peer]
default_action = "permit"

[policy.definitions.to-peer]
default_action = "permit"

[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002
import_policy_chain = ["from-peer"]
export_policy_chain = ["to-peer"]
"#;

/// A validation-origin warning: an iBGP route-reflector client with an ORR
/// vantage and no neighbor feeding BGP-LS. The condition is detected inside
/// `Config::validate`, which runs before logging is initialized — so before
/// this was routed through the collected warning set, `--check` reported
/// nothing and `--strict` had nothing to fail on. iBGP throughout, so the
/// unpoliced-eBGP warning cannot contribute to the count.
const ORR_WARNS: &str = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179
runtime_state_dir = "/tmp/rustbgpd-check-strict"
ebgp_requires_policy = false

[global.telemetry]
log_format = "json"

[global.telemetry.grpc_uds]
enabled = true
path = "/tmp/rustbgpd-check-strict/grpc.sock"
mode = 0o600
principal = "operator"

[security.grpc]
enforcement = "tier"

[security.grpc.roles]
operator = "operator"

[[neighbors]]
address = "10.0.0.2"
remote_asn = 65001
route_reflector_client = true
orr_vantage = "192.0.2.7"
"#;

/// The pre-ADR-0064 gRPC authorization mode, removed in v0.63.0: the
/// config no longer loads at all, so `--check` fails rather than warning.
const LEGACY_GRPC_REJECTED: &str = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179
runtime_state_dir = "/tmp/rustbgpd-check-strict"
ebgp_requires_policy = false

[global.telemetry]
log_format = "json"

[security.grpc]
enforcement = "legacy"

[[neighbors]]
address = "10.0.0.2"
remote_asn = 65001
"#;

/// Two distinct warning kinds at once: an unpoliced eBGP neighbor and an
/// unresolvable ORR vantage. The count is what `--strict` gates on, so a
/// fix that surfaced each warning without summing them into one total
/// would still report the wrong number here.
const TWO_KINDS: &str = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179
runtime_state_dir = "/tmp/rustbgpd-check-strict"
ebgp_requires_policy = false

[global.telemetry]
log_format = "json"

[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002

[[neighbors]]
address = "10.0.0.3"
remote_asn = 65001
route_reflector_client = true
orr_vantage = "192.0.2.7"
"#;

/// Run the daemon binary with `args` plus a config file holding
/// `config_toml`; returns `(config_path, exit_code, stdout, stderr)`.
fn run_with_config_path(
    config_toml: &str,
    args: &[&str],
) -> (PathBuf, Option<i32>, String, String) {
    let dir = tempfile::tempdir().expect("tempdir");
    let config = dir.path().join("config.toml");
    std::fs::write(&config, config_toml).expect("write config");
    let output = Command::new(env!("CARGO_BIN_EXE_rustbgpd"))
        .args(args)
        .arg(&config)
        // Warnings are framed for a terminal; keep assertions on text.
        .env("NO_COLOR", "1")
        .output()
        .expect("run rustbgpd");
    (
        config,
        output.status.code(),
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

/// [`run_with_config_path`] without the path, for tests that only need the
/// exit code and output.
fn run(config_toml: &str, args: &[&str]) -> (Option<i32>, String, String) {
    let (_, code, stdout, stderr) = run_with_config_path(config_toml, args);
    (code, stdout, stderr)
}

/// A looking glass may run like this on purpose, so the note is not a warning
/// that `--strict` counts.
#[test]
fn check_notes_validation_state_that_nothing_uses_without_failing_strict() {
    let cache = "\n[[rpki.cache_servers]]\naddress = \"192.0.2.1:3323\"\n";
    let note = "note: RPKI caches are configured";
    let reject = r#"
[policy.definitions.reject-invalid]
[[policy.definitions.reject-invalid.statements]]
match_rpki_validation = "invalid"
action = "deny"
"#;
    let attached = r#"
[[neighbors]]
address = "10.0.0.3"
remote_asn = 65002
import_policy_chain = ["reject-invalid"]
export_policy_chain = ["to-peer"]
"#;
    for (extra, noted) in [
        (String::new(), false),
        (cache.to_owned(), true),
        (
            format!("\n[rpki]\nrank_by_validation = true\n{cache}"),
            false,
        ),
        (format!("{cache}{reject}{attached}"), false),
    ] {
        for args in [&["--check"][..], &["--check", "--strict"][..]] {
            let (code, stdout, stderr) = run(&format!("{CLEAN}{extra}"), args);
            assert_eq!(code, Some(0), "{args:?}: {stdout} {stderr}");
            assert_eq!(stdout.contains(note), noted, "{args:?}: {stdout}");
            assert!(
                stdout.contains("config OK"),
                "the note must not count as a warning: {args:?}: {stdout}"
            );
            assert!(!stderr.contains("WARNING"), "{args:?}: {stderr}");
            assert!(!stderr.contains("--strict"), "{args:?}: {stderr}");
        }
    }
}

#[cfg(target_os = "linux")]
fn assert_socket_path_rejected(path: &str, reason: &str) {
    let config = CLEAN.replace("/tmp/rustbgpd-check-strict/grpc.sock", path);
    let (code, stdout, stderr) = run(&config, &["--check", "--strict"]);
    assert_eq!(code, Some(1), "{stdout} {stderr}");
    assert!(stderr.contains(path) && stderr.contains(reason), "{stderr}");
}

#[cfg(target_os = "linux")]
#[test]
fn check_socket_path_rejects_trailing_slash() {
    assert_socket_path_rejected("/run/rustbgpd/grpc.sock/", "end with a filename");
}

#[cfg(target_os = "linux")]
#[test]
fn check_socket_path_rejects_terminal_dot() {
    assert_socket_path_rejected("/run/rustbgpd/grpc.sock/.", "end with a filename");
}

#[cfg(target_os = "linux")]
#[test]
fn check_socket_path_rejects_overlong_address() {
    assert_socket_path_rejected(
        &format!("/run/rustbgpd/{}", "x".repeat(108)),
        "invalid socket path",
    );
}

#[cfg(target_os = "linux")]
#[test]
fn check_socket_directory_is_read_only_and_rejects_shared_write() {
    use std::os::unix::fs::PermissionsExt;

    let dir = support::private_tempdir();
    let lab = dir.path().join("lab");
    std::fs::create_dir(&lab).unwrap();
    let state = lab.join("state");
    let config = CLEAN.replace("/tmp/rustbgpd-check-strict", state.to_str().unwrap());
    let mode = |path: &std::path::Path, bits| {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(bits)).unwrap();
    };
    mode(&lab, 0o755);
    let args = &["--check", "--strict"];
    assert_eq!(run(&config, args).0, Some(0));
    assert!(!state.exists());
    std::fs::create_dir(&state).unwrap();
    mode(&state, 0o700);
    assert_eq!(run(&config, args).0, Some(0));
    assert!(!state.join("grpc.sock").exists());

    for folder in [&lab, &state] {
        mode(folder, 0o775);
        for flags in [&["--check"][..], &args[..]] {
            let (code, stdout, stderr) = run(&config, flags);
            assert_eq!(code, Some(1), "{stdout} {stderr}");
            assert!(stderr.contains(folder.to_str().unwrap()), "{stderr}");
            assert!(stderr.contains("chmod go-w"), "{stderr}");
        }
        mode(folder, 0o700);
    }
    assert_eq!(run(&config, args).0, Some(0));
    assert!(!state.join("grpc.sock").exists());
}

#[cfg(target_os = "linux")]
#[test]
fn check_socket_directory_for_another_user_is_only_a_note() {
    if nix::unistd::geteuid().is_root() {
        return;
    }
    let config = CLEAN.replace("/tmp/rustbgpd-check-strict/grpc.sock", "/grpc.sock");
    let (code, stdout, stderr) = run(&config, &["--check", "--strict"]);
    assert_eq!(code, Some(0), "{stdout} {stderr}");
    assert!(stderr.contains("note: gRPC UDS /grpc.sock"), "{stderr}");
    assert!(stderr.contains("as the daemon user"), "{stderr}");
}

fn legacy_omission(config: &str) -> String {
    config.replace("ebgp_requires_policy = false\n", "")
}

fn dynamic_config(enforced: bool, policy_complete: bool) -> String {
    let group_policy = if policy_complete {
        "import_policy = [{ action = \"permit\", prefix = \"0.0.0.0/0\", le = 32 }]\n\
         export_policy = [{ action = \"permit\", prefix = \"0.0.0.0/0\", le = 32 }]"
    } else {
        ""
    };
    let mut config = format!(
        r#"
{base}
[peer_groups.ix]
{group_policy}

[[dynamic_neighbors]]
prefix = "192.0.2.0/24"
peer_group = "ix"
remote_asn = 0
"#,
        base = WARNS.replace(
            "[[neighbors]]\naddress = \"10.0.0.2\"\nremote_asn = 65002",
            ""
        )
    );
    if enforced {
        config = config.replacen(
            "ebgp_requires_policy = false",
            "ebgp_requires_policy = true",
            1,
        );
    }
    config
}

#[test]
fn check_dynamic_range_policy_warning_matrix() {
    for (enforced, consequence) in [(false, "unfiltered"), (true, "reserved deny")] {
        let config = dynamic_config(enforced, false);
        let (code, stdout, stderr) = run(&config, &["--check"]);
        assert_eq!(code, Some(0), "stdout:\n{stdout}\nstderr:\n{stderr}");
        assert!(stdout.contains("config VALID, 1 WARNING — NOT a clean check"));
        assert!(stderr.contains(consequence), "{stderr}");
        assert!(stderr.contains(
            "dynamic range 192.0.2.0/24 via peer group \"ix\" (any AS): \
             no import policy and no export policy"
        ));
        assert!(!stderr.contains("AS 0"), "{stderr}");

        let (code, stdout, stderr) = run(&config, &["--check", "--strict"]);
        assert_eq!(code, Some(1), "stdout:\n{stdout}\nstderr:\n{stderr}");
    }
    for enforced in [false, true] {
        let clean = dynamic_config(enforced, true);
        for args in [&["--check"][..], &["--check", "--strict"][..]] {
            let (code, stdout, stderr) = run(&clean, args);
            assert_eq!(code, Some(0), "stdout:\n{stdout}\nstderr:\n{stderr}");
            assert!(stdout.contains("config OK"), "{stdout}");
            assert!(!stderr.contains("WARNING"), "{stderr}");
        }
    }
}

/// Backward compatibility: warnings alone never fail a plain `--check`.
#[test]
fn check_without_strict_exits_zero_on_warnings() {
    let (code, stdout, stderr) = run(WARNS, &["--check"]);
    assert_eq!(code, Some(0), "stdout:\n{stdout}\nstderr:\n{stderr}");
    assert!(
        stdout.contains("config VALID, 1 WARNING — NOT a clean check"),
        "summary line did not report the warning:\n{stdout}"
    );
    assert!(
        stderr.contains("WARNING"),
        "warning was not framed on stderr:\n{stderr}"
    );
    assert!(stderr.contains("1 eBGP neighbor resolves no explicit policy."));
    assert!(stderr.contains("  10.0.0.2 (AS 65002): no import policy and no export policy"));
}

/// The feature: the same config, the same warnings, a failing exit code.
#[test]
fn check_strict_exits_nonzero_on_warnings() {
    let (code, stdout, stderr) = run(WARNS, &["--check", "--strict"]);
    assert_eq!(code, Some(1), "stdout:\n{stdout}\nstderr:\n{stderr}");
    // The config is still valid; only the exit code changes.
    assert!(
        stdout.contains("config VALID, 1 WARNING — NOT a clean check"),
        "summary line changed under --strict:\n{stdout}"
    );
    assert!(
        stderr.contains("--strict"),
        "stderr does not say why the check failed:\n{stderr}"
    );
}

/// `--strict` must not fail a check that had nothing to report, or it would
/// be a gate nobody can pass.
#[test]
fn check_strict_exits_zero_on_a_clean_config() {
    let (code, stdout, stderr) = run(CLEAN, &["--check", "--strict"]);
    assert_eq!(code, Some(0), "stdout:\n{stdout}\nstderr:\n{stderr}");
    assert!(
        stdout.contains("config OK"),
        "clean check did not print the OK summary:\n{stdout}"
    );
}

/// Deliberate IPv6 export suppression is valid, but it cannot pass a gate
/// that requires a warning-free configuration.
#[test]
fn ipv6_family_suppression_obeys_check_and_strict_exit_contract() {
    let suppressed = format!("{CLEAN}\nfamilies = [\"ipv4_unicast\", \"ipv6_unicast\"]\n");
    for (args, expected) in [(&["--check"][..], 0), (&["--check", "--strict"][..], 1)] {
        let (code, stdout, stderr) = run(&suppressed, args);
        assert_eq!(code, Some(expected), "stdout:\n{stdout}\nstderr:\n{stderr}");
        assert!(stdout.contains("config VALID, 1 WARNING — NOT a clean check"));
        assert!(
            stderr.contains("ipv6_unicast is configured toward eBGP neighbors on IPv4 transport"),
            "{stderr}"
        );
        assert!(stderr.contains("Neighbors: 10.0.0.2."), "{stderr}");
        assert!(stderr.contains("withheld from export"), "{stderr}");
        assert!(
            stderr.contains("bgp_export_family_suppressed_total"),
            "{stderr}"
        );
        assert!(
            stderr.contains("local_ipv6_nexthop on the neighbor or its peer group"),
            "{stderr}"
        );
    }

    for setting in [
        "local_ipv6_nexthop = \"2001:db8::1\"\n",
        "peer_group = \"edge\"\n\n[peer_groups.edge]\nlocal_ipv6_nexthop = \"2001:db8::1\"\n",
    ] {
        let configured = format!("{suppressed}{setting}");
        let (code, stdout, stderr) = run(&configured, &["--check", "--strict"]);
        assert_eq!(code, Some(0), "stdout:\n{stdout}\nstderr:\n{stderr}");
        assert!(stdout.contains("config OK"), "{stdout}");
        assert!(!stderr.contains("WARNING"), "{stderr}");
    }
}

/// IPv4 unicast toward an eBGP neighbor on IPv6 transport warns only
/// conditionally: Extended Next Hop, which `--check` cannot see, would give
/// the session an IPv6 next hop.
#[test]
fn ipv4_unicast_on_ipv6_transport_gives_a_conditional_advisory() {
    let v6 = CLEAN.replace("address = \"10.0.0.2\"", "address = \"2001:db8::2\"");
    for (args, expected) in [(&["--check"][..], 0), (&["--check", "--strict"][..], 1)] {
        let (code, stdout, stderr) = run(&v6, args);
        assert_eq!(code, Some(expected), "stdout:\n{stdout}\nstderr:\n{stderr}");
        assert!(stdout.contains("config VALID, 1 WARNING — NOT a clean check"));
        assert!(
            stderr.contains("ipv4_unicast is configured toward eBGP neighbors on IPv6 transport"),
            "{stderr}"
        );
        assert!(stderr.contains("Neighbors: 2001:db8::2."), "{stderr}");
        assert!(
            stderr.contains("If a neighbor does not negotiate Extended Next Hop"),
            "{stderr}"
        );
        assert!(stderr.contains("missing_ipv4_next_hop"), "{stderr}");
        assert!(stderr.contains("set_next_hop"), "{stderr}");
    }

    // An interface-bound link-local neighbor withholds IPv4 unicast without
    // Extended Next Hop for another reason (ipv4_requires_extended_next_hop).
    let link_local = CLEAN.replace(
        "address = \"10.0.0.2\"",
        "address = \"fe80::2\"\ninterface = \"eth0\"\nlocal_ipv6_nexthop = \"2001:db8::1\"",
    );
    for configured in [
        format!("{v6}families = [\"ipv6_unicast\"]\n"),
        format!("{v6}route_server_client = true\n"),
        link_local,
    ] {
        let (code, stdout, stderr) = run(&configured, &["--check", "--strict"]);
        assert_eq!(code, Some(0), "stdout:\n{stdout}\nstderr:\n{stderr}");
        assert!(stdout.contains("config OK"), "{stdout}");
        assert!(!stderr.contains("WARNING"), "{stderr}");
    }
}

/// A link-local eBGP neighbor that configures `ipv6_unicast` without a
/// usable IPv6 next hop withholds the family at establishment. `--check`
/// warns even though negotiation has not happened, unless the config proves
/// a way out: a next hop, capability 77, iBGP, route-server client, no
/// `ipv6_unicast`, a non-link-local session, or a deny-all export chain.
#[test]
fn link_local_ebgp_ipv6_unicast_without_next_hop_obeys_check_contract() {
    let link_local = |extra: &str| {
        CLEAN.replace(
            "[[neighbors]]\naddress = \"10.0.0.2\"\nremote_asn = 65002",
            &format!(
                "[[neighbors]]\naddress = \"fe80::2\"\ninterface = \"eth0\"\n\
                 remote_asn = 65002\n{extra}"
            ),
        )
    };
    let config = link_local("");
    for (args, expected) in [(&["--check"][..], 0), (&["--check", "--strict"][..], 1)] {
        let (code, stdout, stderr) = run(&config, args);
        assert_eq!(code, Some(expected), "stdout:\n{stdout}\nstderr:\n{stderr}");
        assert!(
            stdout.contains("config VALID, 1 WARNING — NOT a clean check"),
            "{stdout}"
        );
        assert!(stderr.contains("link-local eBGP"), "{stderr}");
        assert!(stderr.contains("Neighbors: fe80::2%eth0."), "{stderr}");
        assert!(stderr.contains("withheld") && stderr.contains("ipv6_unicast"));
        assert!(stderr.contains("local_ipv6_nexthop"), "{stderr}");
        assert!(stderr.contains("link_local_next_hop = true"), "{stderr}");
        assert!(stderr.contains("capability 77"), "{stderr}");
    }

    // The warning keeps the VRF and interface in the peer name.
    let with_vrf = format!(
        "{}\n[[vrfs]]\nname = \"blue\"\ndevice = \"vrf-blue\"\ntable_id = 4200\n",
        link_local("vrf = \"blue\"")
    );
    let (code, stdout, stderr) = run(&with_vrf, &["--check"]);
    assert_eq!(code, Some(0), "stdout:\n{stdout}\nstderr:\n{stderr}");
    assert!(
        stdout.contains("config VALID, 1 WARNING — NOT a clean check"),
        "{stdout}"
    );
    assert!(
        stderr.contains("Neighbors: vrf=blue/fe80::2%eth0."),
        "{stderr}"
    );

    let deny_all = format!(
        "{}\n[policy.definitions.deny-all]\ndefault_action = \"deny\"\n",
        link_local("").replace(
            "export_policy_chain = [\"to-peer\"]",
            "export_policy_chain = [\"deny-all\"]"
        )
    );
    let clean = [
        link_local("local_ipv6_nexthop = \"2001:db8::1\""),
        link_local("").replace("remote_asn = 65002", "remote_asn = 65001"),
        link_local("route_server_client = true"),
        link_local("link_local_next_hop = true"),
        link_local("families = [\"ipv4_unicast\"]"),
        format!(
            "{}\n[peer_groups.edge]\nlocal_ipv6_nexthop = \"2001:db8::1\"\n",
            link_local("peer_group = \"edge\"")
        ),
        deny_all,
        CLEAN.replace(
            "address = \"10.0.0.2\"",
            "address = \"2001:db8::2\"\nfamilies = [\"ipv6_unicast\"]",
        ),
    ];
    for config in clean {
        for args in [&["--check"][..], &["--check", "--strict"][..]] {
            let (code, stdout, stderr) = run(&config, args);
            assert_eq!(
                code,
                Some(0),
                "{config}\nstdout:\n{stdout}\nstderr:\n{stderr}"
            );
            assert!(stdout.contains("config OK"), "{config}\n{stdout}");
            assert!(!stderr.contains("WARNING"), "{config}\n{stderr}");
        }
    }
}

#[test]
fn check_strict_rejects_oversized_policy_caches_and_accepts_edited_config() {
    for (section, field) in [
        ("policy.explain", "cache_size"),
        ("policy.reject_retention", "capacity"),
    ] {
        let oversized = format!("{CLEAN}\n[{section}]\nenabled = false\n{field} = 2097153\n");
        let (code, stdout, stderr) = run(&oversized, &["--check", "--strict"]);
        assert_eq!(code, Some(1), "stdout:\n{stdout}\nstderr:\n{stderr}");
        assert!(stderr.contains(&format!("[{section}] {field}")), "{stderr}");
        assert!(stderr.contains("maximum 2097152"), "{stderr}");

        let edited = oversized.replace("2097153", "2097152");
        let (code, stdout, stderr) = run(&edited, &["--check", "--strict"]);
        assert_eq!(code, Some(0), "stdout:\n{stdout}\nstderr:\n{stderr}");
        assert!(stdout.contains("config OK"), "{stdout}");
    }
}

#[test]
fn check_unknown_policy_field_points_to_rpol_and_still_rejects_config() {
    let config = format!(
        "{CLEAN}\n[[policy.definitions.from-peer.statements]]\n\
         action = \"permit\"\nmatch_family = \"ipv6.unicast\"\n"
    );
    for args in [&["--check"][..], &["--check", "--strict"][..]] {
        let (code, stdout, stderr) = run(&config, args);
        assert_eq!(code, Some(1), "stdout:\n{stdout}\nstderr:\n{stderr}");
        assert!(stdout.is_empty(), "{stdout}");
        assert!(stderr.contains("unknown field `match_family`"), "{stderr}");
        assert!(stderr.contains("TOML policy"), "{stderr}");
        assert!(stderr.contains("use .rpol"), "{stderr}");
        assert!(
            stderr.contains("docs/reference/rpol-language.md"),
            "{stderr}"
        );
    }
}

#[test]
fn legacy_omission_advisory_obeys_check_and_strict_exit_contract() {
    let config = legacy_omission(CLEAN);
    let (code, stdout, stderr) = run(&config, &["--check"]);
    assert_eq!(code, Some(0), "stdout:\n{stdout}\nstderr:\n{stderr}");
    assert!(stdout.contains("config VALID, 1 WARNING — NOT a clean check"));
    assert!(stderr.contains("rfc8212_secure_default_ready"), "{stderr}");

    let (code, stdout, stderr) = run(&config, &["--check", "--strict"]);
    assert_eq!(code, Some(1), "stdout:\n{stdout}\nstderr:\n{stderr}");
    assert!(stdout.contains("config VALID, 1 WARNING — NOT a clean check"));
}

#[test]
fn unpoliced_legacy_omission_aggregates_two_independent_warnings() {
    let config = legacy_omission(WARNS);
    let (code, stdout, stderr) = run(&config, &["--check"]);
    assert_eq!(code, Some(0), "stdout:\n{stdout}\nstderr:\n{stderr}");
    assert!(stdout.contains("config VALID, 2 WARNINGS — NOT a clean check"));
    assert!(stderr.contains("rfc8212_secure_default_ready"), "{stderr}");
    assert!(stderr.contains("eBGP neighbor"), "{stderr}");
    assert_eq!(stderr.matches("WARNING:").count(), 2, "{stderr}");
}

/// A warning raised inside `Config::validate` has to reach the operator.
/// It is detected before `init_logging` runs, so logging it there wrote to
/// no subscriber: `--check` printed a clean result for a config with a
/// permanently inert ORR configuration in it.
#[test]
fn check_reports_a_validation_origin_warning() {
    let (code, stdout, stderr) = run(ORR_WARNS, &["--check"]);
    assert_eq!(code, Some(0), "stdout:\n{stdout}\nstderr:\n{stderr}");
    assert!(
        stdout.contains("config VALID, 1 WARNING — NOT a clean check"),
        "summary line did not count the validation warning:\n{stdout}"
    );
    assert!(
        stderr.contains("orr_vantage") && stderr.contains("linkstate"),
        "warning did not name the condition:\n{stderr}"
    );
    assert!(
        stderr.contains("Add \"linkstate\" or \"linkstate_vpn\" to the families"),
        "warning did not give the action:\n{stderr}"
    );
}

/// The point of routing validation diagnostics through the counted set: a
/// warning that never surfaced could never fail the gate, whatever its
/// severity.
#[test]
fn check_strict_fails_on_a_validation_origin_warning() {
    let (code, stdout, stderr) = run(ORR_WARNS, &["--check", "--strict"]);
    assert_eq!(code, Some(1), "stdout:\n{stdout}\nstderr:\n{stderr}");
    assert!(
        stdout.contains("config VALID, 1 WARNING — NOT a clean check"),
        "summary line changed under --strict:\n{stdout}"
    );
}

/// Legacy gRPC enforcement was removed in v0.63.0: `--check` (strict or
/// not) fails at load with the ordinary unknown-variant error. A restored
/// migration pointer replaces that error and makes this red.
#[test]
fn check_rejects_legacy_grpc_enforcement() {
    for args in [&["--check"][..], &["--check", "--strict"][..]] {
        let (code, stdout, stderr) = run(LEGACY_GRPC_REJECTED, args);
        assert_eq!(code, Some(1), "stdout:\n{stdout}\nstderr:\n{stderr}");
        assert!(
            stderr.contains("unknown variant `legacy`"),
            "rejection is not the plain enum error:\n{stderr}"
        );
        assert!(
            !stderr.contains("was removed in v0.63.0"),
            "rejection carries a retired migration pointer:\n{stderr}"
        );
    }
}

#[test]
fn check_locates_family_typos_on_the_declaring_record() {
    let field = r#"families = ["ipv4-unicast"]"#;
    let neighbor = format!("{CLEAN}\n{field}\n");
    let group = format!("{CLEAN}\npeer_group = \"edge\"\n[peer_groups.edge]\n{field}\n");
    for (source, record) in [(neighbor, "10.0.0.2"), (group, "peer_group.edge")] {
        let line = source.lines().position(|s| s == field).unwrap() + 1;
        let (path, code, stdout, stderr) = run_with_config_path(&source, &["--check"]);
        assert_eq!(code, Some(1), "{stderr}");
        assert!(stdout.is_empty(), "{stdout}");
        for expected in [
            format!("invalid neighbor config for {record}: families: unknown address family"),
            format!("--> {}:{line}:", path.display()),
            format!("{line} | {field}"),
        ] {
            assert!(stderr.contains(&expected), "{stderr}");
        }
        assert!(stderr.contains('^'), "{stderr}");
    }
}

#[test]
fn check_names_the_config_path_for_a_spanless_error() {
    let source = format!("{CLEAN}\n[[bfd_profiles]]\nname = \"fast\"\nmultiplier = 1\n");
    let (path, code, _, stderr) = run_with_config_path(&source, &["--check"]);
    assert_eq!(code, Some(1), "{stderr}");
    assert!(
        stderr.contains(&format!("error: {}: invalid BFD config:", path.display()))
            && stderr.contains("multiplier"),
        "{stderr}"
    );
}

/// The aggregate. `--strict` gates on the total, so every kind has to be
/// summed into the one count — the case a per-warning fix gets wrong.
#[test]
fn check_counts_every_warning_kind_together() {
    let (code, stdout, stderr) = run(TWO_KINDS, &["--check"]);
    assert_eq!(code, Some(0), "stdout:\n{stdout}\nstderr:\n{stderr}");
    assert!(
        stdout.contains("config VALID, 2 WARNINGS — NOT a clean check"),
        "the two warning kinds were not summed into one total:\n{stdout}"
    );
    for expected in ["eBGP neighbor", "orr_vantage"] {
        assert!(
            stderr.contains(expected),
            "{expected:?} missing from the framed warnings:\n{stderr}"
        );
    }
    assert_eq!(
        stderr.matches("WARNING:").count(),
        2,
        "each kind gets its own framed block:\n{stderr}"
    );

    let (code, _, _) = run(TWO_KINDS, &["--check", "--strict"]);
    assert_eq!(code, Some(1), "strict must fail the same config");
}

/// Silently accepting `--strict` without `--check` would start the daemon
/// for an invocation that meant to validate and exit.
#[test]
fn strict_without_check_is_rejected() {
    let (code, stdout, stderr) = run(CLEAN, &["--strict"]);
    assert_eq!(code, Some(2), "stdout:\n{stdout}\nstderr:\n{stderr}");
    assert!(
        stderr.contains("--strict can only be used with --check"),
        "rejection did not name the requirement:\n{stderr}"
    );
}

/// The exit-code ladder is only usable if it is written down where an
/// operator wiring a gate will look.
#[test]
fn help_documents_the_exit_codes() {
    let output = Command::new(env!("CARGO_BIN_EXE_rustbgpd"))
        .arg("--help")
        .output()
        .expect("run rustbgpd --help");
    let help = String::from_utf8_lossy(&output.stdout);
    assert!(help.contains("--strict"), "help does not list --strict");
    assert!(
        help.contains("Exit status:"),
        "help does not document exit status:\n{help}"
    );
}

// Public test-only credentials; no production trust or identity. The self-signed
// certificate also supplies the parsable trust anchor for credential staging.
const CHECK_CERT: &str = r#"-----BEGIN CERTIFICATE-----
MIIBkDCCATegAwIBAgIUWBew9zSvvaMDf6NTvWkDQhnqZMowCgYIKoZIzj0EAwIw
HTEbMBkGA1UEAwwSY2hlY2stb25seS5pbnZhbGlkMCAXDTI2MDkwNjIwNDczMVoY
DzIxMjYwODEzMjA0NzMxWjAdMRswGQYDVQQDDBJjaGVjay1vbmx5LmludmFsaWQw
WTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAAQXpxOPohjjciNp9QoIOBbMOcfcvfG8
HSDVxnJSAh7pMGExMb0MC8eZFIGxIzruHB5P4ngSmaL12b53Ulf8LzP2o1MwUTAd
BgNVHQ4EFgQUs8OQThYHP98r+3/s2vLfUNDj1TEwHwYDVR0jBBgwFoAUs8OQThYH
P98r+3/s2vLfUNDj1TEwDwYDVR0TAQH/BAUwAwEB/zAKBggqhkjOPQQDAgNHADBE
AiBArx1qm8xKbxXK30JD2jdvMVo+XFwWGNDNzwYCRfb60QIgH3Q55VHUZXHwgysl
YBFeoacrRlcf4t7VyeI4yAEG1q0=
-----END CERTIFICATE-----
"#;

const CHECK_KEY: &str = r#"-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgkjGF+oW40C122VHs
dnnXYQmOuXKiyn5YqHW6HXuPO82hRANCAAQXpxOPohjjciNp9QoIOBbMOcfcvfG8
HSDVxnJSAh7pMGExMb0MC8eZFIGxIzruHB5P4ngSmaL12b53Ulf8LzP2
-----END PRIVATE KEY-----
"#;

const CHECK_OTHER_KEY: &str = r#"-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgjeO14atCpqcNqPEa
Rtlb9nDn67rfual7vOqr+TE+LTOhRANCAARnMjqr0ixHq1wJFlwSaI8/WaZSWjWe
FWGU7BfKJXFHDCCB80GJVXFyqzevL7nVMaEClgzXRnChIMvy8A6Uzeui
-----END PRIVATE KEY-----
"#;
// These envelopes decode to bytes that are not an X.509 certificate or key.
const INVALID_CERT_DER: &str =
    "-----BEGIN CERTIFICATE-----\nbm90LWEtdGxzLWNlcnRpZmljYXRl\n-----END CERTIFICATE-----\n";
const INVALID_KEY_DER: &str =
    "-----BEGIN PRIVATE KEY-----\nbm90LWEtdGxzLXByaXZhdGUta2V5\n-----END PRIVATE KEY-----\n";

/// Private keys are owner-only, as an operator writes them; a umask-default
/// key is readable by others and `--check` warns about it.
fn write_private(path: &std::path::Path) {
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
}

fn check_tls_material(cert: &str, key: &str, ca: &str, expected_error: Option<&str>) {
    let dir = support::private_tempdir();
    let cert_file = dir.path().join("server.pem");
    let key_file = dir.path().join("server.key");
    let ca_file = dir.path().join("client-ca.pem");
    std::fs::write(&cert_file, cert).unwrap();
    std::fs::write(&key_file, key).unwrap();
    write_private(&key_file);
    std::fs::write(&ca_file, ca).unwrap();
    // A valid check must succeed even when its configured port is occupied,
    // and must not create the UDS parent or runtime state directory.
    let occupied = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let runtime_dir = dir.path().join("not-created");
    let config = format!(
        "{}\n[global.telemetry.grpc_tcp]\naddress = {:?}\n\
         tls_cert_file = {cert_file:?}\ntls_key_file = {key_file:?}\n\
         tls_client_ca_file = {ca_file:?}\n",
        CLEAN.replace("/tmp/rustbgpd-check-strict", runtime_dir.to_str().unwrap()),
        occupied.local_addr().unwrap().to_string(),
    );
    for args in [&["--check"][..], &["--check", "--strict"][..]] {
        let (code, stdout, stderr) = run(&config, args);
        if let Some(expected) = expected_error {
            assert_eq!(
                code,
                Some(1),
                "{args:?}: stdout:\n{stdout}\nstderr:\n{stderr}"
            );
            assert!(stdout.is_empty(), "{stdout}");
            assert!(stderr.contains(expected), "{stderr}");
            // Neither a parsed credential nor rejected PEM/DER is diagnostic text.
            for material in [cert, key, ca] {
                for line in material.lines().filter(|line| !line.starts_with("-----")) {
                    assert!(!stderr.contains(line), "credential content in stderr");
                }
            }
        } else {
            assert_eq!(
                code,
                Some(0),
                "{args:?}: stdout:\n{stdout}\nstderr:\n{stderr}"
            );
            assert!(stdout.contains("config OK"), "{stdout}");
            assert!(stderr.is_empty(), "{stderr}");
        }
        assert!(
            !runtime_dir.exists(),
            "check created runtime or listener state"
        );
    }
}

#[test]
fn check_tls_accepts_valid_material_without_binding() {
    check_tls_material(CHECK_CERT, CHECK_KEY, CHECK_CERT, None);
}

#[test]
fn check_tls_rejects_mismatched_certificate_and_key() {
    check_tls_material(
        CHECK_CERT,
        CHECK_OTHER_KEY,
        CHECK_CERT,
        Some("certificate/private-key"),
    );
}

#[test]
fn check_tls_rejects_invalid_certificate_der() {
    check_tls_material(
        INVALID_CERT_DER,
        CHECK_KEY,
        CHECK_CERT,
        Some("server certificate is not usable"),
    );
}

#[test]
fn check_tls_rejects_invalid_key_der() {
    check_tls_material(
        CHECK_CERT,
        INVALID_KEY_DER,
        CHECK_CERT,
        Some("certificate/private-key"),
    );
}

#[test]
fn check_tls_rejects_invalid_pem_payload() {
    check_tls_material(
        "-----BEGIN CERTIFICATE-----\nnot-valid-base64!\n-----END CERTIFICATE-----\n",
        CHECK_KEY,
        CHECK_CERT,
        Some("certificate PEM"),
    );
}

#[test]
fn check_tls_rejects_invalid_client_ca_der() {
    for ca in [
        INVALID_CERT_DER.to_string(),
        format!("{CHECK_CERT}{INVALID_CERT_DER}"),
    ] {
        check_tls_material(CHECK_CERT, CHECK_KEY, &ca, Some("client-CA"));
    }
}

// Public expired certificate signed by CHECK_KEY; no production trust or identity.
const EXPIRED_CHECK_CERT: &str = r#"-----BEGIN CERTIFICATE-----
MIIBfTCCASKgAwIBAgIBATAKBggqhkjOPQQDAjAdMRswGQYDVQQDDBJjaGVjay1v
bmx5LmludmFsaWQwHhcNOTAwMTAxMDAwMDAwWhcNMDAwMTAxMDAwMDAwWjAdMRsw
GQYDVQQDDBJjaGVjay1vbmx5LmludmFsaWQwWTATBgcqhkjOPQIBBggqhkjOPQMB
BwNCAAQXpxOPohjjciNp9QoIOBbMOcfcvfG8HSDVxnJSAh7pMGExMb0MC8eZFIGx
IzruHB5P4ngSmaL12b53Ulf8LzP2o1MwUTAdBgNVHQ4EFgQUs8OQThYHP98r+3/s
2vLfUNDj1TEwHwYDVR0jBBgwFoAUs8OQThYHP98r+3/s2vLfUNDj1TEwDwYDVR0T
AQH/BAUwAwEB/zAKBggqhkjOPQQDAgNJADBGAiEAitu0Kk47oqMvy0h5yJRWN2sq
mLQpzHQWk5jofogVaVsCIQCwIyGG8Dbh5p+RnM0ktM/TtxbZ+EDqy3UnaIrJYRsp
wQ==
-----END CERTIFICATE-----
"#;

#[test]
fn check_tls_counts_a_non_root_trust_anchor_only_with_crls() {
    // CHECK_CERT issued this intermediate and revoked it in the CRL.
    const INTERMEDIATE: &str = r#"-----BEGIN CERTIFICATE-----
MIIBgzCCASqgAwIBAgICIAAwCgYIKoZIzj0EAwIwHTEbMBkGA1UEAwwSY2hlY2st
b25seS5pbnZhbGlkMCAXDTI2MTIxNzEyNDQzOFoYDzIxMjYxMTIzMTI0NDM4WjAS
MRAwDgYDVQQDDAdDbGllbnRzMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEfqJq
W5jG1HixIcGrI8f5cRkC75GhbGivl9cYCZROgePj4OhjxaAzQ2PsZqlMdCgxY0Wd
yrHbSQvKttQkz9/C2aNjMGEwDwYDVR0TAQH/BAUwAwEB/zAOBgNVHQ8BAf8EBAMC
AQYwHQYDVR0OBBYEFL1hknKlvlBj7UYG2moy9hJc6UpeMB8GA1UdIwQYMBaAFLPD
kE4WBz/fK/t/7Nry31DQ49UxMAoGCCqGSM49BAMCA0cAMEQCIHiQofSvYUs81tBU
+a0GgBMjc2PIf7bvto143wgzhchLAiBkGvkLFDYDOVO/FzB/hsun4YZm+nHMJZIO
RdhWCJN/Kg==
-----END CERTIFICATE-----
"#;
    const CRL: &str = r#"-----BEGIN X509 CRL-----
MIHOMHYCAQEwCgYIKoZIzj0EAwIwHTEbMBkGA1UEAwwSY2hlY2stb25seS5pbnZh
bGlkFw0yNjEyMTcxMjQ0MzhaGA8yMTI2MTEyMzEyNDQzOFowFTATAgIgABcNMjYx
MjE3MTI0NDM4WqAPMA0wCwYDVR0UBAQCAhAAMAoGCCqGSM49BAMCA0gAMEUCIQCn
b/kxShwr9nWjzW3qFE1feCagaS1Taa63uMyHkTNcpAIgXKZp36RzdQnw2f8kOkuH
psYbLSJ/qj+EzqwnI1ltaBs=
-----END X509 CRL-----
"#;
    let dir = tempfile::tempdir().unwrap();
    let cert = dir.path().join("server.pem");
    let key = dir.path().join("server.key");
    let ca = dir.path().join("client-ca.pem");
    let crl = dir.path().join("client.crl");
    std::fs::write(&cert, CHECK_CERT).unwrap();
    std::fs::write(&key, CHECK_KEY).unwrap();
    write_private(&key);
    std::fs::write(&crl, CRL).unwrap();
    let base = format!(
        "{CLEAN}\n[global.telemetry.grpc_tcp]\naddress = \"127.0.0.1:50051\"\n\
         tls_cert_file = {cert:?}\ntls_key_file = {key:?}\ntls_client_ca_file = {ca:?}\n"
    );
    let checked = format!("{base}tls_client_crl_file = {crl:?}\n");
    for (extra, config, warns) in [
        ("", &checked, false),
        (INTERMEDIATE, &base, false),
        (INTERMEDIATE, &checked, true),
    ] {
        std::fs::write(&ca, format!("{CHECK_CERT}{extra}")).unwrap();
        for args in [&["--check"][..], &["--check", "--strict"][..]] {
            let (code, stdout, stderr) = run(config, args);
            let expected = i32::from(warns && args.contains(&"--strict"));
            assert_eq!(code, Some(expected), "{args:?}: {stdout}\n{stderr}");
            if warns {
                assert!(stdout.contains("config VALID, 1 WARNING"), "{stdout}");
                assert!(stderr.contains("certificate 2 (serial 20:00)"), "{stderr}");
                assert!(stderr.contains("trust anchor"), "{stderr}");
            } else {
                assert!(stdout.contains("config OK"), "{stdout}");
                assert!(stderr.is_empty(), "{stderr}");
            }
        }
    }
}

#[test]
fn check_tls_expiry_warnings_are_opt_in_and_strict_sensitive() {
    for (cert, window, expected_warning) in [
        (CHECK_CERT, Some(1), false),
        (CHECK_CERT, Some(u32::MAX), true),
        (EXPIRED_CHECK_CERT, None, false),
        (EXPIRED_CHECK_CERT, Some(0), false),
        (EXPIRED_CHECK_CERT, Some(1), true),
    ] {
        let dir = support::private_tempdir();
        let cert_file = dir.path().join("server.pem");
        let key_file = dir.path().join("server.key");
        let ca_file = dir.path().join("client-ca.pem");
        std::fs::write(&cert_file, cert).unwrap();
        std::fs::write(&key_file, CHECK_KEY).unwrap();
        write_private(&key_file);
        std::fs::write(&ca_file, cert).unwrap();
        let window_config = window.map_or_else(String::new, |seconds| {
            format!("tls_expiry_warning_seconds = {seconds}\n")
        });
        let runtime_dir = dir.path().join("not-created");
        let config = format!(
            "{}\n[global.telemetry.grpc_tcp]\naddress = \"127.0.0.1:50051\"\n\
             tls_cert_file = {cert_file:?}\ntls_key_file = {key_file:?}\n\
             tls_client_ca_file = {ca_file:?}\n{window_config}",
            CLEAN.replace("/tmp/rustbgpd-check-strict", runtime_dir.to_str().unwrap()),
        );
        for args in [&["--check"][..], &["--check", "--strict"][..]] {
            let (code, stdout, stderr) = run(&config, args);
            let expected_code = i32::from(expected_warning && args.contains(&"--strict"));
            assert_eq!(
                code,
                Some(expected_code),
                "window={window:?} {args:?}: {stdout}\n{stderr}"
            );
            if expected_warning {
                assert!(stdout.contains("config VALID, 3 WARNINGS"), "{stdout}");
                for kind in ["server_leaf", "server_bundle_min", "client_ca_bundle_min"] {
                    assert!(
                        stderr.contains(&format!("gRPC TLS {kind} notAfter")),
                        "{stderr}"
                    );
                }
                assert!(
                    stderr.contains("not effective peer path cutoffs"),
                    "{stderr}"
                );
            } else {
                assert!(stdout.contains("config OK"), "{stdout}");
                assert!(stderr.is_empty(), "{stderr}");
            }
            assert!(!runtime_dir.exists(), "check created runtime state");
        }
    }
}

/// `--check` runs every `.rpol` unit's in-language tests whether or not
/// `[policy] require_passing_tests` is set, so a pre-deploy check matches
/// what the daemon enforces with the knob on. A passing unit stays clean.
#[test]
fn check_runs_rpol_tests_with_and_without_the_knob() {
    let source = |guard: &str| {
        format!(
            "policy edge-in {{ term bogons {{ if route.prefix == {guard} {{ reject }} }} }}\n\
             test edge-in-drops-loopback {{\n\
                 route {{ prefix 127.0.0.0/8 }}\n\
                 expect edge-in == reject\n\
             }}\n"
        )
    };
    for require in [false, true] {
        for (guard, passes) in [("127.0.0.0/8", true), ("192.0.2.0/24", false)] {
            let dir = tempfile::tempdir().expect("tempdir");
            std::fs::write(dir.path().join("edge.rpol"), source(guard)).expect("write rpol");
            let config = dir.path().join("config.toml");
            std::fs::write(
                &config,
                CLEAN.replace(
                    "[policy.definitions.from-peer]",
                    &format!(
                        "[policy]\nrpol_files = [\"edge.rpol\"]\n\
                         require_passing_tests = {require}\n\n[policy.definitions.from-peer]"
                    ),
                ),
            )
            .expect("write config");
            let output = Command::new(env!("CARGO_BIN_EXE_rustbgpd"))
                .args(["--check", "--strict"])
                .arg(&config)
                .env("NO_COLOR", "1")
                .output()
                .expect("run rustbgpd");
            let stdout = String::from_utf8_lossy(&output.stdout);
            let stderr = String::from_utf8_lossy(&output.stderr);
            let context = format!("require={require} guard={guard}: {stdout}\n{stderr}");
            if passes {
                assert_eq!(output.status.code(), Some(0), "{context}");
                assert!(stdout.contains("config OK"), "{context}");
            } else {
                assert_eq!(output.status.code(), Some(1), "{context}");
                assert!(stderr.contains("edge.rpol"), "{context}");
                assert!(
                    stderr.contains("test \"edge-in-drops-loopback\""),
                    "{context}"
                );
                assert!(stderr.contains("expected reject, got accept"), "{context}");
            }
        }
    }
}

/// Load-bearing: `--check` applies the daemon's credential-file rules. A
/// private token is clean, a world-readable one is a warning that
/// `--strict` fails, and a world-writable one or a directory is rejected.
#[test]
fn check_judges_grpc_token_file_permissions() {
    use std::os::unix::fs::PermissionsExt as _;
    let dir = tempfile::tempdir().expect("tempdir");
    let token = dir.path().join("grpc.token");
    std::fs::write(&token, "check-token\n").expect("write token");
    let config = |path: &std::path::Path| {
        CLEAN.replace(
            "mode = 0o600\n",
            &format!(
                "mode = 0o600\ntoken_file = {:?}\n",
                path.display().to_string()
            ),
        )
    };
    let chmod = |mode| {
        std::fs::set_permissions(&token, std::fs::Permissions::from_mode(mode)).expect("chmod");
    };

    chmod(0o600);
    let (code, stdout, stderr) = run(&config(&token), &["--check", "--strict"]);
    assert_eq!(code, Some(0), "stdout:\n{stdout}\nstderr:\n{stderr}");

    chmod(0o644);
    let (code, stdout, stderr) = run(&config(&token), &["--check"]);
    assert_eq!(code, Some(0), "stdout:\n{stdout}\nstderr:\n{stderr}");
    assert!(
        stderr.contains("effective user and group")
            && stderr.contains("service user")
            && stderr.contains("daemon's primary group")
            && stderr.contains("mode 0644")
            && stderr.contains("chmod 600"),
        "{stderr}"
    );
    let (code, _, stderr) = run(&config(&token), &["--check", "--strict"]);
    assert_eq!(code, Some(1), "{stderr}");

    chmod(0o666);
    let (code, _, stderr) = run(&config(&token), &["--check"]);
    assert_eq!(code, Some(1), "{stderr}");
    assert!(stderr.contains("world-writable"), "{stderr}");

    let (code, _, stderr) = run(&config(dir.path()), &["--check"]);
    assert_eq!(code, Some(1), "{stderr}");
    assert!(stderr.contains("not a regular file"), "{stderr}");
}

/// Load-bearing: `--check` refuses bearer token text no request can carry and
/// names the listener field and file without printing the token.
#[test]
fn check_refuses_token_text_no_request_can_carry() {
    let dir = tempfile::tempdir().expect("tempdir");
    let token = dir.path().join("grpc.token");
    let config = CLEAN.replace(
        "mode = 0o600\n",
        &format!(
            "mode = 0o600\ntoken_file = {:?}\n",
            token.display().to_string()
        ),
    );
    for (bytes, marker) in [
        ("sécret\n".as_bytes(), "sécret"),
        (b"two\nlines\n", "two"),
        (b"control\x07token\n", "control"),
        (b"secret\xff\n", "secret"),
    ] {
        std::fs::write(&token, bytes).expect("write token");
        let (code, stdout, stderr) = run(&config, &["--check"]);
        assert_eq!(code, Some(1), "stdout:\n{stdout}\nstderr:\n{stderr}");
        assert!(stderr.contains("grpc_uds.token_file"), "{stderr}");
        assert!(stderr.contains(&token.display().to_string()), "{stderr}");
        assert!(stderr.contains("one line of printable ASCII"), "{stderr}");
        assert!(!stderr.contains(marker), "{stderr}");
    }
    std::fs::write(&token, "check-token\n").expect("write token");
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&token, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let (code, stdout, stderr) = run(&config, &["--check", "--strict"]);
    assert_eq!(code, Some(0), "stdout:\n{stdout}\nstderr:\n{stderr}");
}

#[test]
fn check_refuses_unsafe_dialout_tls_files_in_both_modes() {
    use std::os::unix::fs::PermissionsExt as _;
    let dir = tempfile::tempdir().unwrap();
    let ca = dir.path().join("ca.pem");
    std::fs::write(&ca, CHECK_CERT).unwrap();
    std::fs::set_permissions(&ca, std::fs::Permissions::from_mode(0o666)).unwrap();
    for (path, reason) in [
        (&ca, "world-writable"),
        (&dir.path().to_path_buf(), "not a regular file"),
    ] {
        let config = dir.path().join("config.toml");
        std::fs::write(&config, format!(
            "{CLEAN}\n[[gnmi_dialout.targets]]\nname = \"collector\"\naddress = \"127.0.0.1:57400\"\npaths = [\"network-instances/network-instance[name=DEFAULT]/protocols/protocol[identifier=BGP][name=BGP]/bgp/global/state/as\"]\ntls_ca_file = {path:?}\n"
        )).unwrap();
        for strict in [false, true] {
            let mut command = Command::new(env!("CARGO_BIN_EXE_rustbgpd"));
            command.arg("--check");
            if strict {
                command.arg("--strict");
            }
            let output = command.arg(&config).output().unwrap();
            assert_eq!(output.status.code(), Some(1));
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(stderr.contains(reason), "{stderr}");
        }
    }
}
