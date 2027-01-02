use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn interop_path(relative: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/interop")
        .join(relative)
}

fn repo_path(relative: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join(relative)
}

#[test]
fn m53_link_local_capability_query_failure_keeps_diagnostics_under_errexit() {
    let source =
        fs::read_to_string(interop_path("scripts/test-m53-bgp-unnumbered-frr.sh")).unwrap();
    let start = source.find("assert_link_local_capability() {").unwrap();
    let end = start + source[start..].find("\n}\n").unwrap() + 3;
    for (producer_exit, reply, success, marker) in [
        (
            "7",
            "",
            false,
            "FAIL:frr1 link-local capability query failed",
        ),
        (
            "0",
            "Link-Local Next Hop Capability: advertised link-local received link-local",
            true,
            "OK:frr1 link-local capability:",
        ),
        (
            "0",
            "Link-Local Next Hop Capability: not advertised received link-local",
            false,
            "FAIL:frr1 link-local capability state differs",
        ),
    ] {
        let output = Command::new("bash")
            .args([
                "-c",
                r#"
set -euo pipefail
eval "$HELPER"
docker() { printf '%s\n' "$REPLY"; return "$PRODUCER_EXIT"; }
ok() { printf 'OK:%s\n' "$*"; }
fail() { printf 'FAIL:%s\n' "$*"; }
dump_state_on_failure() { echo DUMP; }
assert_link_local_capability frr1 'advertised link-local received link-local'
"#,
            ])
            .env("HELPER", &source[start..end])
            .env("PRODUCER_EXIT", producer_exit)
            .env("REPLY", reply)
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert_eq!(output.status.success(), success, "{stdout}");
        assert!(
            stdout.contains(marker),
            "missing diagnostic {marker}: {stdout}"
        );
        assert_eq!(stdout.contains("DUMP"), !success, "{stdout}");
    }
}

#[test]
fn m85_gr_capability_requires_the_neighbors_family_scoped_advertisement() {
    let source = fs::read_to_string(interop_path("scripts/test-m85-rr-bird.sh")).unwrap();
    let start = source.find("bird_neighbor_gr_capability() {").unwrap();
    let end = start + source[start..].find("\n}\n").unwrap() + 3;
    let output = Command::new("bash")
        .args(["-c", r#"
set -euo pipefail
eval "$HELPER"
local_caps=$'    Local capabilities\n      Graceful restart\n        AF supported: ipv4 ipv6'
remote_gr=$'      Graceful restart\n        AF supported: ipv4 ipv6'
caps() { printf '%s\n    Neighbor capabilities\n%s\n    Session: internal\n' "$local_caps" "$1"; }
caps "$remote_gr" | bird_neighbor_gr_capability
# Local GR, MP families, helper-only GR, and LLGR families cannot satisfy it.
for remote in '' '      Route refresh' \
    $'      Multiprotocol\n        AF announced: ipv4 ipv6' \
    '      Graceful restart' \
    $'      Graceful restart\n        AF supported: ipv4' \
    $'      Graceful restart\n        AF supported: ipv6' \
    $'      Graceful restart\n      Long-lived graceful restart\n        AF supported: ipv4 ipv6'; do
    if caps "$remote" | bird_neighbor_gr_capability; then
        printf 'false neighbor capability accepted: %q\n' "$remote" >&2
        exit 1
    fi
done
valid=$(caps "$remote_gr")
for malformed in '' "$remote_gr" \
    "${valid/    Local capabilities/    Missing local boundary}" \
    "${valid/    Neighbor capabilities/    Missing neighbor boundary}" \
    "${valid/    Session: internal/    Missing session boundary}" \
    "$valid"$'\n    Neighbor capabilities' \
    "$valid"$'\n    Local capabilities'; do
    if bird_neighbor_gr_capability <<<"$malformed"; then
        echo 'malformed capability boundaries accepted' >&2
        exit 1
    fi
done
# A family list outside the capability block must not fill a missing family.
if { caps $'      Graceful restart\n        AF supported: ipv4'; printf '%s\n' "$remote_gr"; } \
    | bird_neighbor_gr_capability; then exit 1; fi
"#])
        .env("HELPER", &source[start..end])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn m14_waits_for_all_reflected_prefixes_not_the_clients_own_routes() {
    let source = fs::read_to_string(interop_path("scripts/test-m14-rr-frr.sh")).unwrap();
    assert!(source.contains(r#"wait_frr_routes "$FRR_C2" "192.168.10.0/24" "192.168.11.0/24""#));
    assert!(source.contains(r#"wait_frr_routes "$FRR_C1" "192.168.20.0/24""#));
    let start = source.find("wait_frr_routes() {").unwrap();
    let end = start + source[start..].find("\n}\n").unwrap() + 3;
    let output = Command::new("bash")
        .args([
            "-c",
            r#"
set -euo pipefail
eval "$HELPER"
log() { :; }; ok() { :; }; fail() { :; }; sleep() { :; }
docker() { printf '%s' "$reply"; return "$producer_exit"; }
producer_exit=0
reply='{"routes":{"192.168.10.0/24":[{}],"192.168.11.0/24":[{}]}}'
if wait_frr_routes client1 192.168.20.0/24; then exit 1; fi
reply='{"routes":{"192.168.20.0/24":[{}],"192.168.10.0/24":[{}]}}'
if wait_frr_routes client2 192.168.10.0/24 192.168.11.0/24; then exit 1; fi
reply='{"routes":{"192.168.20.0/24":[{}],"192.168.10.0/24":[{}],"192.168.11.0/24":[{}]}}'
wait_frr_routes client1 192.168.20.0/24
wait_frr_routes client2 192.168.10.0/24 192.168.11.0/24
producer_exit=7
if wait_frr_routes client1 192.168.20.0/24; then exit 1; fi
producer_exit=0
for reply in '' '{}' 'not json' \
    '{"routes":{"192.168.20.0/24":[]}}' \
    '{"routes":{"192.168.20.0/24":"present"}}' \
    '{"routes":{"192.168.20.0/24":{"prefix":"192.168.20.0/24"}}}'; do
    if wait_frr_routes client1 192.168.20.0/24; then exit 1; fi
done
"#,
        ])
        .env("HELPER", &source[start..end])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn m95_refresh_proof_rejects_a_request_without_a_sent_message() {
    let source = fs::read_to_string(interop_path("scripts/test-m95-rfc8212-presence.sh")).unwrap();
    let (_, tail) = source.split_once("phase2_log=$(log_since_mark)\n").unwrap();
    let (assertion, _) = tail.split_once("\nstatus=").unwrap();
    let output = Command::new("bash")
        .args([
            "-c",
            r#"
set -euo pipefail
ok() { accepted=1; }; fail() { accepted=0; }
for phase2_log in '' 'soft reset in requested' 'refreshed=[] soft reset in requested'; do
    accepted=unset
    eval "$ASSERTION"
    [[ "$accepted" == 0 ]]
done
phase2_log='sent ROUTE-REFRESH'
accepted=unset
eval "$ASSERTION"
[[ "$accepted" == 1 ]]
"#,
        ])
        .env("ASSERTION", assertion)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn m95_down_gate_requires_a_recognised_non_established_state_and_stale_routes() {
    let source = fs::read_to_string(interop_path("scripts/test-m95-rfc8212-presence.sh")).unwrap();
    let start = source.find("session_state_is_down() {").unwrap();
    let end = start + source[start..].find("\n}\n").unwrap() + 3;
    // Every SessionState the proto defines must be classified on purpose, so
    // a state added later fails here until the gate's treatment is decided.
    let proto = fs::read_to_string(repo_path("proto/rustbgpd.proto")).unwrap();
    let (_, body) = proto.split_once("enum SessionState {").unwrap();
    let (body, _) = body.split_once('}').unwrap();
    let states: Vec<&str> = body
        .split_whitespace()
        .filter(|token| token.starts_with("SESSION_STATE_"))
        .collect();
    assert!(states.contains(&"SESSION_STATE_ESTABLISHED"));
    assert!(states.contains(&"SESSION_STATE_UNSPECIFIED"));
    assert!(states.len() > 2, "{states:?}");
    let (_, tail) = source.split_once("\nretained=0\n").unwrap();
    let (gate, _) = tail.split_once("\ndone\n").unwrap();
    // The gate must go through the enum-aware predicate and the stale-only
    // count; a bare string compare or a plain per-peer count is the defect.
    assert!(gate.contains(r#"stale=$(count_stale_routes_from "$FRR_PEER")"#));
    assert!(gate.contains(r#"if session_state_is_down "$state" && [ "$stale" -gt 0 ]; then"#));
    let output = Command::new("bash")
        .args([
            "-c",
            r#"
set -euo pipefail
eval "$HELPER"
FRR_PEER=192.0.2.1
neighbor_state() { printf '%s\n' "$payload"; }
count_stale_routes_from() { printf '%s\n' "$stale_routes"; }
# A live session still announces its routes, so the plain count stays positive.
count_routes_from() { echo 3; }
ok() { :; }; sleep() { :; }; seq() { echo 1; }
gate_result() {
    payload=$1 stale_routes=$2
    retained=0
    eval "$GATE"$'\ndone'
    echo "$retained"
}
expect() {
    local got
    got=$(gate_result "$2" "$3")
    [[ "$got" == "$1" ]] || { echo "want $1, got $got: $2 stale=$3" >&2; exit 1; }
}
for state in $PROTO_STATES; do
    case "$state" in
        SESSION_STATE_ESTABLISHED | SESSION_STATE_UNSPECIFIED) want=0 ;;
        *) want=1 ;;
    esac
    expect "$want" "{\"state\":\"$state\"}" 3
done
expect 1 '{"state":"SESSION_STATE_IDLE"}' 3
expect 1 '{"state":"SESSION_STATE_ACTIVE"}' 3
# The unspecified zero value and a value no proto revision defines yet say
# nothing about the session, so neither reads as down.
expect 0 '{"state":"SESSION_STATE_UNSPECIFIED"}' 3
expect 0 '{"state":"SESSION_STATE_NOT_A_KNOWN_VALUE"}' 3
expect 0 '{"state":"SESSION_STATE_ESTABLISHED"}' 3
expect 0 '{"state":"SESSION_STATE_ESTABLISHED"}' 0
expect 0 '{}' 3
expect 0 '{"state":""}' 3
expect 0 '{"state":"ESTABLISHED"}' 3
expect 0 '{"state":"Idle"}' 3
# Down, but nothing retained as stale: the phase cannot discriminate.
expect 0 '{"state":"SESSION_STATE_IDLE"}' 0
"#,
        ])
        .env("HELPER", &source[start..end])
        .env("GATE", gate)
        .env("PROTO_STATES", states.join(" "))
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn route_server_accepted_absence_requires_successful_snapshot() {
    for script in [
        "scripts/test-m104-arouteserver-current-rs-differential.sh",
        "scripts/test-m106-rs-white-list-control-differential.sh",
    ] {
        let source = fs::read_to_string(interop_path(script)).unwrap();
        let (_, helpers) = source.split_once("rs_accepted_has()").unwrap();
        let (helpers, _) = helpers.split_once("\n\n").unwrap();
        let output = Command::new("bash")
            .args([
                "-c",
                r#"
set -euo pipefail
eval "rs_accepted_has()$HELPERS"
peer=192.0.2.1 prefix=203.0.113.0/24
# Absence matching must not turn a failed external matcher into success.
grep() { return 127; }
rs_ctl() {
    [[ "$*" == "rib received $peer" ]] || return 99
    printf '%s' "$reply"
    return "$producer_exit"
}
for producer_exit in 0 42; do
    for reply in '' '192.0.2.0/24' '203.0.113.' "$prefix"; do
        expected=$producer_exit
        if [ "$producer_exit" -eq 0 ] && [ "$reply" = "$prefix" ]; then
            expected=1
        fi
        status=0
        rs_accepted_lacks "$peer" "$prefix" || status=$?
        if [ "$status" -ne "$expected" ]; then
            printf 'producer=%s reply=%q: expected status %s, got %s\n' \
                "$producer_exit" "$reply" "$expected" "$status" >&2
            exit 1
        fi
    done
done
"#,
            ])
            .env("HELPERS", helpers)
            .output()
            .expect("run offline accepted-route absence regression");
        assert!(
            output.status.success(),
            "{script}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

fn extract_shell_function(source: &str, name: &str) -> String {
    let marker = format!("{name}() {{");
    let rest = source
        .split_once(&marker)
        .unwrap_or_else(|| panic!("{name} missing from script"))
        .1;
    let end = rest
        .find("\n}\n")
        .unwrap_or_else(|| panic!("{name} has no closing brace"))
        + 2;
    format!("{name}() {{{}", &rest[..end])
}

#[test]
fn m104_absence_predicates_require_successful_queries() {
    let source = fs::read_to_string(interop_path(
        "scripts/test-m104-arouteserver-current-rs-differential.sh",
    ))
    .unwrap();
    let helpers = [
        extract_shell_function(&source, "bird_lacks_from"),
        extract_shell_function(&source, "rs_rejected_lacks"),
    ]
    .join("\n");
    let output = Command::new("bash")
        .args([
            "-c",
            r#"
set -euo pipefail
eval "$HELPERS"
assert_status() {
    local expected=$1
    shift
    local status=0
    "$@" || status=$?
    if [ "$status" -ne "$expected" ]; then
        printf 'expected status %s, got %s for %s\n' \
            "$expected" "$status" "$*" >&2
        exit 1
    fi
}
bird_route_all() { printf '%s\n' "$reply"; return "$producer_exit"; }
producer_exit=0 reply=''
assert_status 0 bird_lacks_from 198.51.100.0/28 64500
reply='path [64500 64501]'
assert_status 1 bird_lacks_from 198.51.100.0/28 64500
reply='path [64501 ]'
assert_status 0 bird_lacks_from 198.51.100.0/28 64500
producer_exit=1 reply='BIRD 2.20.1 ready.'
reply+=$'\nNetwork not found'
assert_status 0 bird_lacks_from 198.51.100.0/28 64500
producer_exit=1 reply=''
assert_status 1 bird_lacks_from 198.51.100.0/28 64500
producer_exit=1 reply='BIRD 2.20.1 ready.'
reply+=$'\nUnable to connect to server control socket'
assert_status 1 bird_lacks_from 198.51.100.0/28 64500
producer_exit=7 reply=''
assert_status 7 bird_lacks_from 198.51.100.0/28 64500

rs_ctl() { printf '%s' "$reply"; return "$producer_exit"; }
producer_exit=0
reply='{"rejected_routes":[]}'
assert_status 0 rs_rejected_lacks 192.0.2.1 198.51.100.0/28
reply='{"rejected_routes":[{"prefix":"198.51.100.0/28","reason":"policy_reject"}]}'
assert_status 1 rs_rejected_lacks 192.0.2.1 198.51.100.0/28
reply='{"rejected_routes":[{"prefix":"198.51.100.0/28","reason":"other"}]}'
assert_status 0 rs_rejected_lacks 192.0.2.1 198.51.100.0/28
reply='not json'
if rs_rejected_lacks 192.0.2.1 198.51.100.0/28; then
    echo 'invalid JSON counted as an absence' >&2
    exit 1
fi
producer_exit=7 reply='{"rejected_routes":[]}'
assert_status 7 rs_rejected_lacks 192.0.2.1 198.51.100.0/28
"#,
        ])
        .env("HELPERS", helpers)
        .output()
        .expect("run M104 absence predicate regression");
    assert!(
        output.status.success(),
        "M104 absence predicates: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn route_server_cli_predicates_drain_output_and_preserve_errors() {
    for script in [
        "scripts/test-m102-routeserver-openbgpd92.sh",
        "scripts/test-m104-arouteserver-current-rs-differential.sh",
        "scripts/test-m106-rs-white-list-control-differential.sh",
    ] {
        let source = fs::read_to_string(interop_path(script)).unwrap();
        let line = source
            .lines()
            .find(|line| line.contains("rs_ctl ") && line.contains("| grep "))
            .expect("live route-server CLI predicate");
        let predicate = &line[line.find("rs_ctl ").unwrap()..];
        let predicate = predicate
            .split(" && ")
            .next()
            .unwrap()
            .trim_end_matches("; }");
        let output = Command::new("bash")
            .args([
                "-c",
                r#"
set -euo pipefail
FRR_ADDR=192.0.2.1 EXPORT_DENY=203.0.113.0/24
set -- "$FRR_ADDR" m102-export-to-frr
rs_ctl() {
    printf '%s\n' "$reply" || return $?
    # More than a pipe buffer after the matching first line makes early
    # consumer exit fail the producer deterministically, without sleeps.
    printf '%*s\n' 1048576 '' || return $?
    return "$producer_exit"
}
reply=m102-export-to-frr producer_exit=0
old=${PREDICATE/grep /grep -q }
if eval "$old" >/dev/null 2>&1; then
    echo 'early-closing negative control unexpectedly passed' >&2
    exit 1
fi
eval "$PREDICATE"
reply=unrelated-output
if eval "$PREDICATE"; then
    echo 'nonmatching output was accepted' >&2
    exit 1
fi
reply=m102-export-to-frr producer_exit=7
status=0
eval "$PREDICATE" || status=$?
test "$status" -eq 7
"#,
            ])
            .env("PREDICATE", predicate)
            .output()
            .expect("run offline CLI predicate regression");
        assert!(
            output.status.success(),
            "{script}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

fn topology(relative: &str) -> serde_yaml::Value {
    let path = interop_path(relative);
    let source = fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("read {}: {error}", path.display()));
    serde_yaml::from_str(&source)
        .unwrap_or_else(|error| panic!("parse {} as YAML: {error}", path.display()))
}

fn rustbgpd_image_and_exec(topology: &serde_yaml::Value) -> (&str, Vec<&str>) {
    let rustbgpd = &topology["topology"]["nodes"]["rustbgpd"];
    let image = rustbgpd["image"]
        .as_str()
        .expect("rustbgpd topology node has a string image");
    let exec = rustbgpd["exec"]
        .as_sequence()
        .expect("rustbgpd topology node has an exec sequence")
        .iter()
        .map(|command| {
            command
                .as_str()
                .expect("rustbgpd topology exec command is a string")
        })
        .collect();
    (image, exec)
}

#[test]
fn m16_ipv6_addresses_disable_dad_on_both_nodes() {
    // Destructive red proof: removing `nodad` from either node makes that
    // node's exact IPv6 address command differ and this test fail.
    let topology = topology("m16-llgr-frr.clab.yml");
    for (node, expected) in [
        ("rustbgpd", "ip -6 addr add fd00:16::1/64 dev eth1 nodad"),
        ("frr", "ip -6 addr add fd00:16::2/64 dev eth1 nodad"),
    ] {
        let ipv6_commands: Vec<_> = topology["topology"]["nodes"][node]["exec"]
            .as_sequence()
            .unwrap_or_else(|| panic!("M16 {node} exec must be a sequence"))
            .iter()
            .filter_map(serde_yaml::Value::as_str)
            .filter(|command| command.starts_with("ip -6 addr add "))
            .collect();
        assert_eq!(
            ipv6_commands,
            [expected],
            "M16 {node} must disable IPv6 DAD before starting its session",
        );
    }
}

#[test]
fn route_server_topologies_have_exact_control_plane_setup() {
    // Destructive red proof: adding either former `sysctl -w
    // net.ipv4.ip_forward=1` command makes the corresponding exact exec list
    // differ and this test fail.
    let cases = [
        (
            "m83-routeserver-multistack.clab.yml",
            vec![
                "ip addr add 10.83.1.1/24 dev eth1",
                "ip link set eth1 up",
                "ip addr add 10.83.2.1/24 dev eth2",
                "ip link set eth2 up",
                "ip addr add 10.83.3.1/24 dev eth3",
                "ip link set eth3 up",
            ],
        ),
        (
            "m101-routeserver-bird332.clab.yml",
            vec![
                "ip addr add 10.101.1.1/24 dev eth1",
                "ip link set eth1 up",
                "ip addr add 10.101.2.1/24 dev eth2",
                "ip link set eth2 up",
            ],
        ),
        (
            "m102-routeserver-openbgpd92.clab.yml",
            vec![
                // A root-owned 0600 token copy keeps `--check --strict` clean.
                "install -D -m 600 /run/rustbgpd-fixture/grpc-test-only-operator.token /run/rustbgpd/grpc-test-only-operator.token",
                "ip addr add 10.102.1.1/24 dev eth1",
                "ip -6 addr add 2001:db8:102:1::1/64 dev eth1 nodad",
                "ip link set eth1 up",
                "ip addr add 10.102.2.1/24 dev eth2",
                "ip -6 addr add 2001:db8:102:2::1/64 dev eth2 nodad",
                "ip link set eth2 up",
            ],
        ),
    ];

    for (relative, expected_exec) in cases {
        let topology = topology(relative);
        let (image, exec) = rustbgpd_image_and_exec(&topology);
        assert_eq!(image, "rustbgpd:dev", "{relative} rustbgpd image drifted");
        assert_eq!(
            exec, expected_exec,
            "{relative} rustbgpd setup must remain control-plane-only"
        );
    }
}

#[test]
fn m100_pins_released_receivers_and_exact_twenty_cell_contract() {
    let topology = topology("m100-partial-receiver.clab.yml");
    for (node, image) in [
        (
            "rustbgpd",
            "ghcr.io/lance0/rustbgpd@sha256:cc6207fe950ee15f6793ca0119d531067c7b358b6c6193b0fda929495714c9da",
        ),
        // The tree under test runs beside the frozen released receiver.
        ("rustbgpd-current", "rustbgpd:dev"),
        ("bird", "bird:v2.19.2-m100"),
        (
            "openbgpd",
            "openbgpd/openbgpd@sha256:376cbae443397809c6325e23b4292ed7cd22a297db6bc52136b4e2f74da09e9b",
        ),
        (
            "frr",
            "${FRR_IMAGE:=quay.io/frrouting/frr@sha256:e995beaa50fdc9edb35eadcfefa29b7f062cc06f2b812613789b68fa541554d2}",
        ),
        ("raw", "bmpsink:m100"),
        ("switch", "bmpsink:m100"),
    ] {
        assert_eq!(
            topology["topology"]["nodes"][node]["image"], image,
            "M100 {node} image drifted"
        );
    }

    let topology_source = fs::read_to_string(interop_path("m100-partial-receiver.clab.yml"))
        .expect("read M100 topology");
    for fixture in [
        "configs/rustbgpd-m100-receiver.toml",
        "configs/rustbgpd-m100-current-receiver.toml",
        "configs/bird-m100-receiver.conf",
        "configs/bgpd-m100-receiver.conf",
        "configs/frr-bgpd-m100-receiver.conf",
        "scripts/m100_partial_raw_peer.py",
    ] {
        assert!(
            topology_source.contains(fixture),
            "M100 topology lost `{fixture}`"
        );
    }

    let peer = fs::read_to_string(interop_path("scripts/m100_partial_raw_peer.py"))
        .expect("read M100 raw peer");
    for expected in [
        r#"("rustbgpd", "med"): "accepted""#,
        r#"("rustbgpd", "originator_id"): "accepted""#,
        r#"("rustbgpd", "cluster_list"): "accepted""#,
        r#"("rustbgpd", "mp_reach"): "reset""#,
        r#"("rustbgpd", "mp_unreach"): "reset""#,
        r#"("bird", "med"): "accepted""#,
        r#"("bird", "originator_id"): "accepted""#,
        r#"("bird", "cluster_list"): "accepted""#,
        r#"("bird", "mp_reach"): "accepted""#,
        r#"("bird", "mp_unreach"): "same_session_withdrawal""#,
        r#"("openbgpd", "med"): "reset""#,
        r#"("openbgpd", "originator_id"): "reset""#,
        r#"("openbgpd", "cluster_list"): "reset""#,
        r#"("openbgpd", "mp_reach"): "reset""#,
        r#"("openbgpd", "mp_unreach"): "reset""#,
        r#"("frr", "med"): "treat_as_withdraw""#,
        r#"("frr", "originator_id"): "treat_as_withdraw""#,
        r#"("frr", "cluster_list"): "treat_as_withdraw""#,
        r#"("frr", "mp_reach"): "reset""#,
        r#"("frr", "mp_unreach"): "reset""#,
        r#"("rustbgpd_current", "med"): "treat_as_withdraw""#,
        r#"("rustbgpd_current", "originator_id"): "attribute_discard""#,
        r#"("rustbgpd_current", "cluster_list"): "attribute_discard""#,
        r#"("rustbgpd_current", "mp_reach"): "reset""#,
        r#"("rustbgpd_current", "mp_unreach"): "reset""#,
    ] {
        assert!(peer.contains(expected), "M100 matrix lost `{expected}`");
    }
    for exact in [
        r#""med": "a0040400000064""#,
        r#""originator_id": "a00904c0000209""#,
        r#""cluster_list": "a00a04c000020a""#,
        r#""mp_reach": "a00e0d000101040a69000a0018c63364""#,
        r#""mp_unreach": "a00f0700010118c63364""#,
        "if cursor + length > attributes_end:",
        "negative flag mutation was accepted",
        "inverted outcome negative test was accepted",
        "malformed snapshot negative test was accepted",
        "M100 exact 20-cell contract verified",
        "accepted current-daemon MED negative test was accepted",
        "M100 current-daemon 5-cell contract verified",
    ] {
        assert!(peer.contains(exact), "M100 oracle lost `{exact}`");
    }

    let driver = fs::read_to_string(interop_path("scripts/test-m100-partial-receiver.sh"))
        .expect("read M100 driver");
    for required in [
        "CASES=(med originator_id cluster_list mp_reach mp_unreach)",
        "RECEIVERS=(rustbgpd bird openbgpd frr)",
        "CURRENT_RECEIVERS=(rustbgpd_current)",
        "M100 current-daemon receiver produced exactly 5 unique cells",
        "--verify-current-results",
        "M100 current-daemon observed matrix and evidence",
        "M100 produced exactly 20 unique cells",
        "--verify-results",
        "M100 exact observed matrix and evidence",
    ] {
        assert!(driver.contains(required), "M100 driver lost `{required}`");
    }
}

#[test]
fn m76_pins_gobgp410_identity_before_preserving_the_orr_contract() {
    let topology = topology("m76-orr-divergent-best-gobgp.clab.yml");
    assert_eq!(topology["name"], "m76-orr-divergent-best-gobgp");
    let nodes = topology["topology"]["nodes"].as_mapping().unwrap();
    assert_eq!(
        nodes.len(),
        6,
        "M76 must retain one RR and five GoBGP peers"
    );
    assert_eq!(nodes["rustbgpd"]["image"], "rustbgpd:dev");
    for peer in [
        "gobgp-src",
        "gobgp-pe1",
        "gobgp-pe2",
        "gobgp-c1",
        "gobgp-c2",
    ] {
        assert_eq!(
            nodes[peer]["image"], "gobgp:v4.13.0-m76",
            "M76 {peer} image drifted"
        );
    }

    let script = fs::read_to_string(interop_path("scripts/test-m76-orr-divergent-best-gobgp.sh"))
        .expect("read M76 driver");
    for required in [
        "GOBGP_IMAGE=\"gobgp:v4.13.0-m76\"",
        "GOBGP_VERSION=\"gobgp version 4.13.0\"",
        "GOBGPD_VERSION=\"gobgpd version 4.13.0\"",
        "637df98f6cfb10cc9f9a36cf031b22e706ba9ba2def0aee1808fc469fd51e30a",
        "201c6ab1fabc94a2d4fa9851b1fc5f6d8b9040e597658d6ca62530bc43601765",
        "docker image inspect -f '{{.Architecture}}' \"$GOBGP_IMAGE\"",
        "docker inspect -f '{{.Config.Image}}' \"$container\"",
        "docker inspect -f '{{.Image}}' \"$container\"",
        "docker exec \"$container\" uname -m",
        "docker exec \"$container\" gobgp --version",
        "docker exec \"$container\" gobgpd --version",
        "sha256sum /usr/local/bin/gobgp",
        "sha256sum /usr/local/bin/gobgpd",
        "assert_family_negotiated \"$GOBGP_SRC\" \"10.0.0.1\" \"ls\" \"source\"",
        "wait_topology_counts 4 4 \"square injected\"",
        "wait_vantages_resolved true \"square injected\"",
        "wait_client_best \"$GOBGP_C1\" \"$NH_X\" \"$PE1_ADDR\"",
        "wait_client_best \"$GOBGP_C2\" \"$NH_Y\" \"$PE2_ADDR\"",
        "gobgp \"$GOBGP_SRC\" global rib add -a ls $(ls_link_a_x 100)",
        "if [ \"$c2_updates_after\" = \"$c2_updates\" ]; then",
        "assert_no_flap \"$C1_ADDR\" \"$c1_flaps\" \"flip/c1\"",
        "assert_no_flap \"$C2_ADDR\" \"$c2_flaps\" \"flip/c2\"",
        "wait_topology_counts 0 0 \"square withdrawn\"",
        "wait_vantages_resolved false \"square withdrawn\"",
        "wait_client_best \"$GOBGP_C1\" \"$NH_X\" \"$PE1_ADDR\" \"c1 fallback\"",
        "wait_client_best \"$GOBGP_C2\" \"$NH_X\" \"$PE1_ADDR\" \"c2 fallback\"",
        "capture_ip_routes mpls \"$RUSTBGPD\" MPLS -M",
        "capture_ip_routes ipv4 \"$RUSTBGPD\" IPv4",
        "wait_topology_counts 4 4 \"square re-injected\"",
        "assert_no_flap \"$SRC_ADDR\" \"$src_flaps\" \"src (linkstate-only)\"",
    ] {
        assert!(script.contains(required), "M76 driver lost `{required}`");
    }
    for historical in ["gobgp:bgpls", "Dockerfile.gobgp-bgpls", "GoBGP v4.6.0"] {
        assert!(
            !script.contains(historical),
            "M76 driver regained historical seam `{historical}`"
        );
    }
    let main = script.rfind("\nmain() {").expect("M76 main exists");
    let main = &script[main..];
    let identity = main
        .find("    preflight_gobgp_identity\n")
        .expect("M76 main invokes the exact GoBGP identity preflight");
    let first_start = main
        .find("    start_gobgpd \"$GOBGP_SRC\"\n")
        .expect("M76 main starts the BGP-LS source");
    assert!(
        identity < first_start,
        "M76 must preflight exact GoBGP identity before any daemon start"
    );
}

#[test]
fn m77_pins_gobgp_identity_before_preserving_the_gr_llgr_contract() {
    let topology = topology("m77-gr-llgr-rr-gobgp.clab.yml");
    assert_eq!(topology["name"], "m77-gr-llgr-rr-gobgp");
    let nodes = topology["topology"]["nodes"].as_mapping().unwrap();
    assert_eq!(nodes["rustbgpd"]["image"], "rustbgpd:dev");
    for peer in [
        "gobgp-pe",
        "gobgp-client",
        "gobgp-ls",
        "gobgp-ibgp",
        "gobgp-ebgp",
    ] {
        assert_eq!(
            nodes[peer]["image"], "gobgp:v4.13.0-m77",
            "M77 {peer} image drifted"
        );
    }

    let script_path = interop_path("scripts/test-m77-gr-llgr-rr-gobgp.sh");
    let script = fs::read_to_string(&script_path).expect("read M77 driver");
    for required in [
        "GOBGP_IMAGE=\"gobgp:v4.13.0-m77\"",
        "GOBGP_VERSION=\"gobgp version 4.13.0\"",
        "GOBGPD_VERSION=\"gobgpd version 4.13.0\"",
        "637df98f6cfb10cc9f9a36cf031b22e706ba9ba2def0aee1808fc469fd51e30a",
        "201c6ab1fabc94a2d4fa9851b1fc5f6d8b9040e597658d6ca62530bc43601765",
        "docker image inspect -f '{{.Architecture}}' \"$GOBGP_IMAGE\"",
        "docker inspect -f '{{.Config.Image}}' \"$container\"",
        "docker inspect -f '{{.Image}}' \"$container\"",
        "docker exec \"$container\" uname -m",
        "docker exec \"$container\" gobgp --version",
        "docker exec \"$container\" gobgpd --version",
        "sha256sum /usr/local/bin/gobgp",
        "sha256sum /usr/local/bin/gobgpd",
        "--self-test-default-rtc-parser",
        "parser self-test passed (8 cases)",
    ] {
        assert!(script.contains(required), "M77 driver lost `{required}`");
    }
    assert!(
        !script.contains("gobgp:bgpls"),
        "M77 driver regained the historical source-build image"
    );
    let output = Command::new("bash")
        .arg(&script_path)
        .arg("--self-test-default-rtc-parser")
        .output()
        .expect("run M77 RTC parser self-test");
    assert!(
        output.status.success(),
        "M77 RTC parser self-test failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let main = script.rfind("\nmain() {").expect("M77 main exists");
    let main = &script[main..];
    let identity = main
        .find("    preflight_gobgp_identity\n")
        .expect("M77 main invokes the exact GoBGP identity preflight");
    let first_start = main
        .find("    start_gobgpd \"$GOBGP_PE\"\n")
        .expect("M77 main starts the PE");
    assert!(
        identity < first_start,
        "M77 must preflight exact GoBGP identity before any daemon start"
    );

    let dockerfile = fs::read_to_string(interop_path("Dockerfile.gobgp-v47"))
        .expect("read checksum-built GoBGP Dockerfile");
    let staged = dockerfile
        .find("COPY gobgp-archive/ /tmp/gobgp-archive/")
        .expect("GoBGP archive is taken from the staged build context");
    let checksum = dockerfile
        .find("echo \"${GOBGP_SHA256}  ${archive}\" | sha256sum --check --strict")
        .expect("GoBGP archive checksum is verified");
    let extract = dockerfile
        .find("tar -xzf \"${archive}\" -C /usr/local/bin gobgp gobgpd")
        .expect("GoBGP archive is extracted");
    assert!(
        staged < checksum,
        "the staged GoBGP archive must be copied in before verification"
    );
    assert!(
        checksum < extract,
        "GoBGP archive must be verified before extraction"
    );
    for required in [
        "https://github.com/osrg/gobgp/releases/download/v${GOBGP_VERSION}/",
        "gobgp_${GOBGP_VERSION}_linux_amd64.tar.gz",
        "test \"$(gobgp --version)\" = \"gobgp version ${GOBGP_VERSION}\"",
        "test \"$(gobgpd --version)\" = \"gobgpd version ${GOBGP_VERSION}\"",
    ] {
        assert!(
            dockerfile.contains(required),
            "checksum-built GoBGP image lost `{required}`"
        );
    }
}

#[test]
fn m83_pins_refreshed_incumbent_images_and_preflights_before_capture() {
    const FRR_IMAGE: &str = "quay.io/frrouting/frr@sha256:e995beaa50fdc9edb35eadcfefa29b7f062cc06f2b812613789b68fa541554d2";
    let topology = topology("m83-routeserver-multistack.clab.yml");
    assert_eq!(
        topology["topology"]["nodes"]["bird"]["image"],
        "bird:v2.20.1-m83"
    );
    assert_eq!(
        topology["topology"]["nodes"]["gobgp"]["image"],
        "gobgp:v4.13.0-m83"
    );
    assert_eq!(
        topology["topology"]["nodes"]["frr"]["image"],
        format!("${{FRR_IMAGE:={FRR_IMAGE}}}")
    );

    let frr_config =
        fs::read_to_string(interop_path("configs/frr-bgpd-m83.conf")).expect("read M83 FRR config");
    assert!(
        frr_config.starts_with("frr version 10.7.1\n"),
        "M83 FRR config must select the refreshed runtime profile"
    );

    let dockerfile =
        fs::read_to_string(interop_path("Dockerfile.bird2")).expect("read M83 BIRD Dockerfile");
    for required in [
        "ARG BIRD_VERSION=2.20.1",
        "ARG BIRD_SHA256=553dca02a9b324e3787b1d71334896d7f4afe00dad4c758c401a532bb3e86be2",
        "COPY bird3-archive/ /tmp/bird-archive/",
        "if [ ! -f \"${target}\" ]; then",
        "if [ \"${attempt}\" -ge 3 ]; then",
        "sha256sum --check --strict",
        "test \"$(bird --version 2>&1)\" = \"BIRD version ${BIRD_VERSION}\"",
    ] {
        assert!(
            dockerfile.contains(required),
            "M83 BIRD build lost `{required}`"
        );
    }
    let copy = dockerfile
        .find("COPY bird3-archive/ /tmp/bird-archive/")
        .expect("M83 copies the staged archive directory");
    let checksum = dockerfile
        .rfind("sha256sum --check --strict")
        .expect("M83 checks the staged archive");
    let extract = dockerfile
        .find("tar -xzf \"${target}\" -C /tmp/bird --strip-components=1")
        .expect("M83 extracts the checked archive");
    assert!(copy < checksum && checksum < extract);

    let script = fs::read_to_string(interop_path("scripts/test-m83-routeserver-multistack.sh"))
        .expect("read M83 script");
    for exact_version in [
        "BIRD version 2.20.1",
        "gobgp version 4.13.0",
        "gobgpd version 4.13.0",
        "FRR_VERSION_RE='^bgpd version (10\\.7\\.1(_git)?|10\\.8(\\.[0-9]+)?(_git|-dev|-rc[0-9]+)?)$'",
    ] {
        assert!(
            script.contains(exact_version),
            "missing {exact_version} preflight"
        );
    }
    for identity_seam in [
        format!("FRR_IMAGE=\"${{FRR_IMAGE:-{FRR_IMAGE}}}\""),
        "frr_image_id=$(docker image inspect -f '{{.Id}}' \"$FRR_IMAGE\")".to_owned(),
        "frr_config_image=$(docker inspect -f '{{.Config.Image}}' \"$FRR\")".to_owned(),
        "frr_container_image_id=$(docker inspect -f '{{.Image}}' \"$FRR\")".to_owned(),
        "[ \"$frr_config_image\" = \"$FRR_IMAGE\" ]".to_owned(),
        "[ \"$frr_container_image_id\" = \"$frr_image_id\" ]".to_owned(),
    ] {
        assert!(
            script.contains(&identity_seam),
            "missing M83 FRR identity preflight `{identity_seam}`"
        );
    }
    let preflight = script
        .rfind("if ! preflight_incumbent_versions; then")
        .expect("M83 main invokes exact version preflight");
    let capture = script
        .rfind("start_capture raw")
        .expect("M83 main starts raw capture");
    assert!(
        preflight < capture,
        "M83 must preflight versions before capture"
    );
}

#[test]
fn m86_pins_openbgpd_identity_and_preflights_every_daemon_start() {
    const IMAGE: &str =
        "openbgpd/openbgpd@sha256:376cbae443397809c6325e23b4292ed7cd22a297db6bc52136b4e2f74da09e9b";
    const AMD64_MANIFEST: &str =
        "sha256:3ef74ee6844de165351e6d3b21c28b88bc5621eac1a3769e140c902b0b00c888";
    const CONFIG: &str = "sha256:c99eab5e9694b719a25ea83d3b4087dc9e245e7193d84fb82f942a3d3de12617";

    // Destructive red proof: replacing either topology image with the mutable
    // `:9.3` tag makes the exact node assertions fail.
    let topology = topology("m86-rr-openbgpd.clab.yml");
    for node in ["obgp1", "obgp2"] {
        assert_eq!(
            topology["topology"]["nodes"][node]["image"], IMAGE,
            "M86 {node} must use the reviewed OpenBGPD index"
        );
    }

    let workflow_path = repo_path(".github/workflows/interop.yml");
    let workflow = fs::read_to_string(&workflow_path)
        .unwrap_or_else(|error| panic!("read {}: {error}", workflow_path.display()));
    let m86 = workflow
        .split_once("\n  m86:\n")
        .and_then(|(_, remainder)| remainder.split_once("\n  m").map(|(job, _)| job))
        .expect("interop workflow has a bounded M86 job");
    for required in [
        format!("OPENBGPD_IMAGE: {IMAGE}"),
        format!("OPENBGPD_AMD64_MANIFEST: {AMD64_MANIFEST}"),
        format!("OPENBGPD_CONFIG: {CONFIG}"),
        "docker buildx imagetools inspect --raw \"$OPENBGPD_IMAGE\"".to_owned(),
        "\"openbgpd/openbgpd@$amd64_manifest\"".to_owned(),
        "test \"$amd64_manifest\" = \"$OPENBGPD_AMD64_MANIFEST\"".to_owned(),
        "test \"$config_digest\" = \"$OPENBGPD_CONFIG\"".to_owned(),
        "docker pull \"$OPENBGPD_IMAGE\"".to_owned(),
    ] {
        assert!(m86.contains(&required), "M86 workflow lost `{required}`");
    }
    assert!(
        !m86.contains("openbgpd/openbgpd:9.3"),
        "M86 workflow must reject the mutable OpenBGPD tag"
    );

    let script_path = interop_path("scripts/test-m86-rr-openbgpd.sh");
    let script = fs::read_to_string(&script_path)
        .unwrap_or_else(|error| panic!("read {}: {error}", script_path.display()));
    for required in [
        format!("OPENBGPD_IMAGE=\"{IMAGE}\""),
        "OPENBGPD_VERSION=\"OpenBGPD 9.3\"".to_owned(),
        "OPENBGPD_IDENTITY_PREFLIGHTED=0".to_owned(),
    ] {
        assert!(script.contains(&required), "M86 driver lost `{required}`");
    }
    assert!(
        !script.contains("OPENBGPD_IMAGE=\"openbgpd/openbgpd:9.3\""),
        "M86 driver must reject the mutable OpenBGPD tag"
    );
    let preflight = script
        .split_once("preflight_openbgpd_identity() {")
        .and_then(|(_, remainder)| remainder.split_once("kill_bgpd() {").map(|(body, _)| body))
        .expect("M86 identity preflight has a bounded source section");
    for required in [
        "docker image inspect --format '{{.Id}}'",
        "docker inspect --format '{{.Config.Image}}'",
        "[ \"$configured_image\" != \"$OPENBGPD_IMAGE\" ]",
        "docker inspect --format '{{.Image}}'",
        "[ \"$local_image\" != \"$expected_local_image\" ]",
        "docker exec \"$container\" bgpd -V",
        "[ \"$version\" != \"$OPENBGPD_VERSION\" ]",
        "OPENBGPD_IDENTITY_PREFLIGHTED=1",
    ] {
        assert!(
            preflight.contains(required),
            "M86 preflight lost `{required}`"
        );
    }

    let start = script
        .split_once("start_bgpd() {")
        .and_then(|(_, remainder)| {
            remainder
                .split_once("preflight_openbgpd_identity() {")
                .map(|(body, _)| body)
        })
        .expect("M86 daemon-start helper has a bounded source section");
    let guard = start
        .find("[ \"$OPENBGPD_IDENTITY_PREFLIGHTED\" -ne 1 ]")
        .expect("M86 daemon start is identity-gated");
    let launch = start
        .find("bgpd -d -f /etc/bgpd/bgpd.conf")
        .expect("M86 daemon start retains the production launch");
    assert!(
        guard < launch,
        "M86 identity gate must precede daemon launch"
    );
    assert_eq!(
        script.matches("bgpd -d -f /etc/bgpd/bgpd.conf").count(),
        1,
        "every M86 OpenBGPD launch must use the gated helper"
    );
    assert_eq!(
        script.matches("start_bgpd \"$OBGP").count(),
        3,
        "M86 must retain its two initial starts and one controlled restart"
    );

    let main = script
        .split_once("main() {")
        .and_then(|(_, remainder)| remainder.split_once("\n}\n\nif [").map(|(body, _)| body))
        .expect("M86 main has a bounded source section");
    let preflight_call = main
        .find("preflight_openbgpd_identity || return 1")
        .expect("M86 main invokes the identity preflight");
    let first_openbgpd_start = main
        .find("start_bgpd \"$OBGP1\"")
        .expect("M86 main starts the first OpenBGPD client");
    assert!(
        preflight_call < first_openbgpd_start,
        "M86 identity preflight must complete before either initial daemon start"
    );
}

#[test]
fn m101_pins_peer_identity_and_real_wire_attribute_discard_contract() {
    const FRR_IMAGE: &str = "quay.io/frrouting/frr@sha256:e995beaa50fdc9edb35eadcfefa29b7f062cc06f2b812613789b68fa541554d2";

    let topology = topology("m101-routeserver-bird332.clab.yml");
    assert_eq!(topology["topology"]["nodes"]["bird"]["image"], "bird:m101");
    assert_eq!(
        topology["topology"]["nodes"]["frr"]["image"],
        format!("${{FRR_IMAGE:={FRR_IMAGE}}}")
    );
    for node in ["bird", "frr"] {
        assert_eq!(
            topology["topology"]["nodes"][node]["cmd"], "sleep infinity",
            "M101 {node} must remain asleep until identity preflight completes"
        );
    }

    let dockerfile = fs::read_to_string(interop_path("Dockerfile.bird-v332"))
        .expect("read M101 BIRD Dockerfile");
    for required in [
        "ARG BIRD_VERSION\n",
        "ARG BIRD_SHA256\n",
        "test -n \"${BIRD_VERSION}\"",
        "test -n \"${BIRD_SHA256}\"",
        "COPY bird3-archive/ /tmp/bird-archive/",
        "if [ ! -f \"${target}\" ]; then",
        "if [ \"${attempt}\" -ge 3 ]; then",
        "sha256sum --check --strict",
        "test \"$(bird --version 2>&1)\" = \"BIRD version ${BIRD_VERSION}\"",
    ] {
        assert!(
            dockerfile.contains(required),
            "M101 BIRD build lost `{required}`"
        );
    }
    let copy = dockerfile
        .find("COPY bird3-archive/ /tmp/bird-archive/")
        .expect("M101 copies the staged archive directory");
    let checksum = dockerfile
        .rfind("sha256sum --check --strict")
        .expect("M101 checks the staged archive");
    let extract = dockerfile
        .find("tar -xzf \"${target}\" -C /tmp/bird --strip-components=1")
        .expect("M101 extracts the checked archive");
    assert!(copy < checksum && checksum < extract);

    let bird_config =
        fs::read_to_string(interop_path("configs/bird-m101.conf")).expect("read M101 BIRD config");
    for required in [
        "attribute bgp 40 bytestring m101_bad;",
        "m101_bad = hex:00;",
        "route 198.51.100.0/24 blackhole;",
        "local role rs_client;",
        "enforce first as off;",
    ] {
        assert!(
            bird_config.contains(required),
            "M101 BIRD config lost `{required}`"
        );
    }

    let script_path = interop_path("scripts/test-m101-routeserver-bird332.sh");
    let script = fs::read_to_string(&script_path)
        .unwrap_or_else(|error| panic!("read {}: {error}", script_path.display()));
    for required in [
        format!("FRR_IMAGE=\"${{FRR_IMAGE:-{FRR_IMAGE}}}\""),
        "archive-pin.sh\" --bird3-version".to_owned(),
        "BIRD_VERSION=\"BIRD version ${BIRD_SOURCE_VERSION}\"".to_owned(),
        "FRR_VERSION_RE='^bgpd version (10\\.7\\.1(_git)?|10\\.8(\\.[0-9]+)?(_git|-dev|-rc[0-9]+)?)$'"
            .to_owned(),
        "[ \"$command\" = '[\"sleep\",\"infinity\"]' ]".to_owned(),
        "type-40 tuple mismatch".to_owned(),
        "e0280100".to_owned(),
        "counter_delta_is attribute_discard \"$M101_DISCARD_BEFORE\" 1".to_owned(),
        "counter_delta_is treat_as_withdraw \"$M101_TAW_BEFORE\" 0".to_owned(),
        "counter_delta_is session_reset \"$M101_RESET_BEFORE\" 0".to_owned(),
        "birdc disable malformed_probe".to_owned(),
        "[ \"$pass\" -ne 27 ] || [ \"$fail\" -ne 0 ]".to_owned(),
    ] {
        assert!(script.contains(&required), "M101 driver lost `{required}`");
    }
    assert_eq!(
        script.matches("        ok \"").count(),
        26,
        "M101 must retain 26 local assertions plus shared gRPC readiness"
    );

    let main = script
        .split_once("main() {")
        .and_then(|(_, remainder)| {
            remainder
                .split_once("\n}\n\nmain \"$@\"")
                .map(|(body, _)| body)
        })
        .expect("M101 main has a bounded source section");
    let identity = main
        .find("preflight_identities_and_configs")
        .expect("M101 main preflights both peer identities");
    let capture = main.find("start_capture").expect("M101 main arms capture");
    let rust_start = main
        .find("start_rustbgpd")
        .expect("M101 main starts rustbgpd");
    let frr_start = main.find("start_frr").expect("M101 main starts FRR");
    let bird_start = main.find("start_bird").expect("M101 main starts BIRD");
    assert!(
        identity < capture && capture < rust_start && capture < frr_start && capture < bird_start,
        "M101 identity preflight and capture must precede every daemon start"
    );
}

/// tshark prints "Capturing on" before dumpcap opens the interface, so a packet
/// sent right after that line is usually missed. Captures must gate on their
/// output file instead (`wait_capture_ready` in test-lib.sh).
#[test]
fn interop_captures_do_not_gate_on_tshark_capturing_on_line() {
    let scripts = interop_path("scripts");
    for entry in fs::read_dir(&scripts).expect("list interop scripts") {
        let path = entry.expect("interop script entry").path();
        if path.extension().is_none_or(|ext| ext != "sh") {
            continue;
        }
        let script = fs::read_to_string(&path).expect("read interop script");
        for (index, line) in script.lines().enumerate() {
            assert!(
                line.trim_start().starts_with('#') || !line.contains("Capturing on"),
                "{}:{} gates on tshark's \"Capturing on\" line",
                path.display(),
                index + 1
            );
        }
    }
}

/// `set +e` is shell-global: a helper that relaxes errexit and returns leaves
/// the rest of the leg running without `set -e`. A function body that runs
/// `set +e` must scope it with a `local -` placed before the first `set +e`,
/// re-enable it with a later `set -e`, or end in `exit` (an exit handler).
#[test]
fn interop_helpers_do_not_leak_relaxed_errexit() {
    let scripts = interop_path("scripts");
    let mut leaks = Vec::new();
    for entry in fs::read_dir(&scripts).expect("list interop scripts") {
        let path = entry.expect("interop script entry").path();
        if path.extension().is_none_or(|ext| ext != "sh") {
            continue;
        }
        let script = fs::read_to_string(&path).expect("read interop script");
        let lines: Vec<&str> = script.lines().collect();
        for (start, line) in lines.iter().enumerate() {
            let Some(name) = line.trim_start().strip_suffix("() {") else {
                continue;
            };
            if name.is_empty() || !name.chars().all(|c| c.is_alphanumeric() || c == '_') {
                continue;
            }
            let close = format!("{}}}", &line[..line.len() - line.trim_start().len()]);
            let Some(len) = lines[start + 1..].iter().position(|l| *l == close) else {
                continue;
            };
            let body: Vec<&str> = lines[start + 1..start + 1 + len]
                .iter()
                .map(|l| l.trim())
                .filter(|l| !l.is_empty() && !l.starts_with('#'))
                .collect();
            let is_relaxation = |l: &&str| *l == "set +e" || l.ends_with("; set +e");
            let Some(first_relaxed) = body.iter().position(is_relaxation) else {
                continue;
            };
            let relaxed = body.iter().rposition(is_relaxation).expect("found above");
            // `local -` saves the options current when it runs, so it only
            // scopes a `set +e` that comes after it.
            let scoped = body[..first_relaxed].contains(&"local -");
            let restored = body[relaxed + 1..].iter().any(|l| l.starts_with("set -e"));
            let exits = body.last().is_some_and(|l| l.starts_with("exit"));
            if !(scoped || restored || exits) {
                leaks.push(format!("{}:{} {name}", path.display(), start + 1));
            }
        }
    }
    assert!(
        leaks.is_empty(),
        "helpers leave errexit off after returning (add `local -` before `set +e`): {leaks:?}"
    );
}

#[test]
fn m105_capture_refuses_stale_resources_before_arming() {
    let script = fs::read_to_string(interop_path("scripts/test-m105-live-as-set.sh"))
        .expect("read M105 driver");
    let start_capture = script
        .split_once("start_capture() {")
        .expect("M105 start capture helper")
        .1
        .split_once("\n}")
        .expect("M105 start capture helper is bounded")
        .0;
    let cleanup = start_capture
        .find("cleanup_capture")
        .expect("M105 cleans up earlier capture resources");
    let stale_container = start_capture
        .find("docker container inspect \"$CAPTURE_CONTAINER\"")
        .expect("M105 refuses a surviving capture container");
    let stale_volume = start_capture
        .find("docker volume inspect \"$CAPTURE_VOLUME\"")
        .expect("M105 refuses a surviving capture volume");
    let refuse = start_capture
        .find("return 1")
        .expect("M105 stops when stale capture resources survive");
    let create_volume = start_capture
        .find("docker volume create --label rustbgpd.interop.milestone=M105")
        .expect("M105 creates its capture volume");
    let ready = start_capture
        .find("wait_capture_ready \"$CAPTURE_CONTAINER\" /capture/m105.pcap -")
        .expect("M105 readiness waits for the capture file");
    assert!(
        cleanup < stale_container
            && stale_container < stale_volume
            && stale_volume < refuse
            && refuse < create_volume
            && create_volume < ready,
        "M105 must refuse surviving capture resources before creating and arming the capture"
    );
}

#[test]
fn m105_bird_identity_requires_local_image_and_manifest_version() {
    let image = topology("m105-live-as-set.clab.yml")["topology"]["nodes"]["bird"]["image"]
        .as_str()
        .expect("M105 BIRD image tag")
        .to_owned();
    assert_eq!(image, "bird:m101");

    let source = fs::read_to_string(interop_path("scripts/test-m105-live-as-set.sh"))
        .expect("read M105 driver");
    let version = source
        .lines()
        .find(|line| line.starts_with("BIRD_VERSION="))
        .expect("M105 BIRD version assignment");
    let helper = |name: &str| {
        let start = source
            .find(&format!("{name}() {{"))
            .expect("M105 identity helper");
        let end = start + source[start..].find("\n}\n").expect("bounded M105 helper") + 3;
        &source[start..end]
    };
    let functions = format!(
        "{version}\n{}\n{}",
        helper("configured_image_is_local"),
        helper("bird_identity")
    );
    let output = Command::new("bash")
        .args(["-c", r#"
set -euo pipefail
SCRIPT_DIR=$DRIVER_DIR
BIRD=clab-m105-live-as-set-bird
eval "$FUNCTIONS"
expected=$("$SCRIPT_DIR/../../../.github/scripts/archive-pin.sh" --bird3-version)
[[ $BIRD_VERSION == "$expected" ]]
docker() {
    if [[ $# == 4 && $1 == inspect && $2 == -f && $4 == "$BIRD" ]]; then
        case $3 in
            '{{.Config.Image}}') printf '%s\n' "$container_tag" ;;
            '{{.Image}}') printf '%s\n' "$container_id" ;;
            *) return 2 ;;
        esac
    elif [[ $# == 5 && $1 == image && $2 == inspect && $3 == -f && $4 == '{{.Id}}' && $5 == bird:m101 ]]; then
        printf '%s\n' "$local_id"
    elif [[ $# == 4 && $1 == exec && $2 == "$BIRD" && $3 == bird && $4 == --version ]]; then
        printf 'BIRD version %s\n' "$runtime_version"
    else
        return 2
    fi
}
container_tag=$TOPOLOGY_IMAGE container_id=sha256:matching local_id=sha256:matching runtime_version=$expected
bird_identity
container_tag=bird:v3.3.2-m101
if bird_identity; then echo 'wrong container tag accepted' >&2; exit 1; fi
container_tag=$TOPOLOGY_IMAGE runtime_version=3.3.1
if bird_identity; then echo 'wrong runtime version accepted' >&2; exit 1; fi
runtime_version=$expected container_id=sha256:other
if bird_identity; then echo 'nonlocal image accepted' >&2; exit 1; fi
"#])
        .env("FUNCTIONS", functions)
        .env("DRIVER_DIR", interop_path("scripts"))
        .env("TOPOLOGY_IMAGE", image)
        .output()
        .expect("run M105 identity fixture");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn m102_pins_openbgpd92_route_server_member_contract() {
    const OPENBGPD_IMAGE: &str =
        "openbgpd/openbgpd@sha256:376cbae443397809c6325e23b4292ed7cd22a297db6bc52136b4e2f74da09e9b";
    const FRR_IMAGE: &str = "quay.io/frrouting/frr@sha256:e995beaa50fdc9edb35eadcfefa29b7f062cc06f2b812613789b68fa541554d2";
    let topology = topology("m102-routeserver-openbgpd92.clab.yml");
    assert_eq!(
        topology["topology"]["nodes"]["openbgpd"]["image"],
        OPENBGPD_IMAGE
    );
    assert_eq!(
        topology["topology"]["nodes"]["frr"]["image"],
        format!("${{FRR_IMAGE:={FRR_IMAGE}}}")
    );
    for node in ["openbgpd", "frr"] {
        assert_eq!(topology["topology"]["nodes"][node]["cmd"], "sleep infinity");
    }
    let topology_source = fs::read_to_string(interop_path("m102-routeserver-openbgpd92.clab.yml"))
        .expect("read M102 topology");
    assert_eq!(
        topology_source.matches("accept_dad=0").count(),
        4,
        "M102 peer images use their supported DAD sysctls, while rustbgpd uses nodad"
    );
    let rust_exec = topology["topology"]["nodes"]["rustbgpd"]["exec"]
        .as_sequence()
        .expect("M102 rustbgpd exec is a sequence");
    assert!(
        rust_exec.iter().all(|command| {
            command
                .as_str()
                .is_some_and(|command| !command.contains("sysctl"))
        }),
        "M102 rustbgpd startup must not depend on sysctl being installed"
    );
    assert_eq!(
        rust_exec
            .iter()
            .filter_map(|command| command.as_str())
            .filter(|command| command.contains("ip -6 addr add") && command.ends_with(" nodad"))
            .count(),
        2,
        "M102 rustbgpd must make both IPv6 addresses usable with iproute2 nodad"
    );
    let open_config = fs::read_to_string(interop_path("configs/bgpd-m102-member.conf"))
        .expect("read M102 OpenBGPD config");
    for required in [
        "AS 4200000201",
        "remote-as 4200000102",
        "announce policy enforce",
        "announce as-4byte enforce",
        "enforce neighbor-as no",
        "role rs-client",
        "announce IPv4 unicast enforce",
        "announce IPv6 unicast enforce",
    ] {
        assert!(
            open_config.contains(required),
            "M102 OpenBGPD config lost `{required}`"
        );
    }
    let rust_config = fs::read_to_string(interop_path("configs/rustbgpd-m102-rs.toml"))
        .expect("read M102 rustbgpd config");
    for required in [
        "config_epoch = 2",
        "asn = 4200000102",
        "ebgp_requires_policy = true",
        "remote_asn = 4200000201",
        "remote_asn = 4200000202",
        "strict_role = true",
        "import_policy_chain",
        "export_policy_chain",
    ] {
        assert!(
            rust_config.contains(required),
            "M102 rustbgpd config lost `{required}`"
        );
    }
    let script_path = interop_path("scripts/test-m102-routeserver-openbgpd92.sh");
    let script = fs::read_to_string(&script_path).expect("read M102 driver");
    for required in [
        "OpenBGPD 9.3",
        "bgpctl network add",
        "bgpctl network delete",
        "CAPTURE_IMAGE=bmpsink:m102",
        "CAPTURE_CONTAINER=m102-raw-capture",
        "CAPTURE_VOLUME=m102-raw-capture-data",
        "for b in docker python3 jq timeout",
        "capture tshark is not 4.4.x",
        "docker volume create --label rustbgpd.interop.milestone=M102",
        "--network \"container:$RUSTBGPD\"",
        "--cap-add=NET_ADMIN --cap-add=NET_RAW",
        "--mount \"type=volume,src=$CAPTURE_VOLUME,dst=/capture\"",
        "\"$CAPTURE_IMAGE\" tshark -p -i any",
        "wait_capture_ready \"$CAPTURE_CONTAINER\" /capture/m102.pcap -",
        "docker kill --signal=SIGINT \"$CAPTURE_CONTAINER\"",
        "timeout 10 docker wait \"$CAPTURE_CONTAINER\"",
        "/tmp/m102-rustbgpd.log",
        "mkdir -p /run/bgpd",
        "/tmp/m102-bgpd.log",
        "/tmp/m102-bgpd.pid",
        "kill -0 \"$pid\"",
        "bgpctl show",
        "bgpctl show neighbor 10.102.1.1",
        "docker top \"$FRR\"",
        "rm -f /tmp/m102-bgpd.pid /tmp/m102-bgpd.log",
        "/run/bgpd/bgpd.sock.*",
        "/run/bgpd/bgpd.rsock.*",
        "OpenBGPD startup or control-socket readiness failed",
        "start_m102_rustbgpd",
        "trap - EXIT INT TERM HUP",
        "pass=$((pass + 1))",
        "open_absent",
        "frr_absent",
        "still present or uninspectable",
        "open_session_json_valid",
        "open_route_json_valid",
        "open_absence_json_valid",
        "open_communities_json_valid",
        "rs_presence_json_valid",
        "rs_absence_json_valid",
        "frr_communities_json_valid",
        "frr_absence_json_valid",
        "neighbor_state_json_valid",
        ".config.remoteAsn == $expected_asn",
        "bgpctl -j show rib detail \"$prefix\"",
        "frr_inventory_json_valid",
        "[.[].routes | keys[]] | sort",
        "emit_session_mismatch",
        "emit_community_mismatch",
        "emit_inventory_mismatch",
        "inventory_row_matches",
        ".neighbors[0].remote_addr == \"10.102.1.1\"",
        ".rib[0].exit_nexthop == $nh",
        ".paths[0].community.string",
        ".paths[0].largeCommunity.string",
        "--self-test-openbgpd-json",
        "dump_m102_control_plane_diagnostics",
        "dump_m102_capture_diagnostics",
        "packet summary (first 80 BGP TCP packets)",
        "TCP conversation summary",
        "-z conv,tcp",
        "capture volume retained for idempotent trap cleanup",
        "0|130",
        "--mount \"type=volume,src=$CAPTURE_VOLUME,dst=/capture,readonly\"",
        "test -s /capture/m102.pcap",
        "tshark -r /capture/m102.pcap",
        "tcp.seq_raw",
        "--self-test-oracle",
        "--self-test-oracle-conflict",
        "--self-test-oracle-gap",
        "--self-test-oracle-capability",
        "--self-test-oracle-update",
        "--self-test-oracle-trailing",
        "--self-test-oracle-marker",
        "4200000201",
        "expected exactly one OpenBGPD-to-rustbgpd TCP stream",
        "conflicting TCP overlap",
        "capability 65 ASN mismatch",
        "role capability 9 mismatch",
        "exact UPDATE attributes absent",
        "BGP marker is not at stream cursor",
        "unexplained trailing partial BGP bytes",
        "2001:db8:1102::/48",
        "2001:db8:2102::/48",
        "f[1]==\"10.102.1.2\" and f[2]==\"10.102.1.1\"",
        "OpenBGPD member is Established",
        "FRR member is Established",
        "rustbgpd reports exact remote ASNs and negotiated Roles",
        "rs_loc_inventory_exact",
        "open_inventory_exact",
        "frr_inventory_exact",
        "Rust Adj-RIB-In contains OpenBGPD IPv4",
        "Rust Adj-RIB-In contains OpenBGPD IPv6",
        "Rust Loc-RIB contains OpenBGPD IPv4",
        "Rust Loc-RIB contains OpenBGPD IPv6",
        "FRR IPv4 has exact OpenBGPD AS_PATH/NEXT_HOP",
        "FRR IPv6 has exact OpenBGPD AS_PATH/NEXT_HOP",
        "OpenBGPD IPv4 has exact FRR AS_PATH/NEXT_HOP",
        "OpenBGPD IPv6 has exact FRR AS_PATH/NEXT_HOP",
        "raw OPEN uses AS_TRANS",
        "raw capability 65 carries ASN 4200000201",
        "raw capability 9 carries rs-client role",
        "raw OPEN carries exact IPv4/IPv6 MP tuples",
        "raw UPDATE has exact AS_PATH/NEXT_HOP",
        "raw UPDATE has exact standard/Large Communities",
        "standard and Large Communities survive both directions",
        "global import policy denies its prefix",
        "import explain names m102-import",
        "export-denied route remains in Loc-RIB",
        "FRR advertised view omits export deny",
        "export explain names m102-export-to-frr",
        "policy positive controls pass both directions",
        "OpenBGPD, FRR, and Rust inventories are exact with no extras",
        "OpenBGPD IPv4 leaves Rust Adj-RIB-In/Loc-RIB and FRR",
        "OpenBGPD IPv6 leaves Rust Adj-RIB-In/Loc-RIB and FRR",
        "FRR IPv4 leaves Rust Adj-RIB-In/Loc-RIB and OpenBGPD",
        "FRR IPv6 leaves Rust Adj-RIB-In/Loc-RIB and OpenBGPD",
        "OpenBGPD remains Established without a flap",
        "FRR remains Established without a flap",
        "m102-import",
        "m102-export-to-frr",
        "[ \"$pass\" -eq 32 ] && [ \"$fail\" -eq 0 ]",
    ] {
        assert!(script.contains(required), "M102 driver lost `{required}`");
    }
    for forbidden in ["sudo", "nsenter", "command -v tshark"] {
        assert!(
            !script.contains(forbidden),
            "M102 sidecar driver regained forbidden host seam `{forbidden}`"
        );
    }
    for forbidden in [
        ".neighbors|length==1 and",
        ".nexthop==",
        ".nexthop ==",
        "|tostring|contains",
        "! rs_loc",
        "! rs_received",
        "! rs_advertised",
        ".paths // []",
        "$os.remoteAsn",
        "$fs.remoteAsn",
        "..|objects|select(has(\"prefix\"))",
        "sort -u",
    ] {
        assert!(
            !script.contains(forbidden),
            "M102 JSON proof regained forbidden legacy seam `{forbidden}`"
        );
    }
    assert_eq!(
        script.matches("ok \"").count(),
        31,
        "M102 must retain 31 local assertions plus shared gRPC readiness"
    );
    let ledger_rows = [
        "OpenBGPD member is Established",
        "FRR member is Established",
        "rustbgpd reports exact remote ASNs and negotiated Roles",
        "Rust Adj-RIB-In contains OpenBGPD IPv4",
        "Rust Adj-RIB-In contains OpenBGPD IPv6",
        "Rust Loc-RIB contains OpenBGPD IPv4",
        "Rust Loc-RIB contains OpenBGPD IPv6",
        "FRR IPv4 has exact OpenBGPD AS_PATH/NEXT_HOP",
        "FRR IPv6 has exact OpenBGPD AS_PATH/NEXT_HOP",
        "OpenBGPD IPv4 has exact FRR AS_PATH/NEXT_HOP",
        "OpenBGPD IPv6 has exact FRR AS_PATH/NEXT_HOP",
        "standard and Large Communities survive both directions",
        "global import policy denies its prefix",
        "import explain names m102-import",
        "export-denied route remains in Loc-RIB",
        "FRR advertised view omits export deny",
        "export explain names m102-export-to-frr",
        "policy positive controls pass both directions",
        "raw OPEN uses AS_TRANS",
        "raw capability 65 carries ASN 4200000201",
        "raw capability 9 carries rs-client role",
        "raw OPEN carries exact IPv4/IPv6 MP tuples",
        "raw UPDATE has exact AS_PATH/NEXT_HOP",
        "raw UPDATE has exact standard/Large Communities",
        "OpenBGPD, FRR, and Rust inventories are exact with no extras",
        "OpenBGPD IPv4 leaves Rust Adj-RIB-In/Loc-RIB and FRR",
        "OpenBGPD IPv6 leaves Rust Adj-RIB-In/Loc-RIB and FRR",
        "FRR IPv4 leaves Rust Adj-RIB-In/Loc-RIB and OpenBGPD",
        "FRR IPv6 leaves Rust Adj-RIB-In/Loc-RIB and OpenBGPD",
        "OpenBGPD remains Established without a flap",
        "FRR remains Established without a flap",
    ];
    assert_eq!(ledger_rows.len(), 31);
    for row in ledger_rows {
        assert_eq!(
            script.matches(&format!("ok \"{row}\"")).count(),
            1,
            "M102 ledger row `{row}` must appear exactly once"
        );
    }
    assert_eq!(
        script.matches("\npreflight() {").count(),
        0,
        "M102 must not override the shared test-lib preflight"
    );
    assert_eq!(
        script
            .matches("\npreflight_identities_and_configs() {")
            .count(),
        1,
        "M102 must define exactly one uniquely named identity/config preflight"
    );
    let source = script
        .find("source \"$SCRIPT_DIR/test-lib.sh\"")
        .expect("M102 sources shared test-lib");
    let self_test_dispatch = script
        .find("case \"${1:-}\" in")
        .expect("M102 dispatches offline oracle self-tests");
    let capture_allocation = script
        .find("PAYLOADS=\"$(mktemp /tmp/m102.XXXXXX.tsv)\"")
        .expect("M102 allocates host payload state");
    let custom_trap = script
        .find("trap on_exit EXIT\n")
        .expect("M102 installs composed EXIT cleanup and inherits shared signal exits");
    let main_invoke = script.rfind("main \"$@\"").expect("M102 invokes main");
    assert!(
        self_test_dispatch < source
            && source < capture_allocation
            && capture_allocation < custom_trap
            && custom_trap < main_invoke,
        "M102 must dispatch offline self-tests before shared preflight, then allocate capture state and install EXIT cleanup before main"
    );
    let on_exit = script
        .split_once("on_exit() {")
        .expect("M102 composed cleanup helper")
        .1
        .split_once("\n}")
        .expect("M102 cleanup helper has a bounded source section")
        .0;
    let capture_cleanup = on_exit
        .find("cleanup_capture || capture_status=$?")
        .expect("M102 cleanup records capture status");
    let temp_cleanup = on_exit
        .find("rm -f \"$PAYLOADS\"")
        .expect("M102 cleanup removes host payload state");
    let shared_cleanup = on_exit
        .find("_cleanup_on_exit")
        .expect("M102 cleanup composes shared topology cleanup");
    let status_propagation = on_exit
        .find("[ \"$status\" -eq 0 ] && [ \"$capture_status\" -ne 0 ] && status=$capture_status")
        .expect("M102 cleanup propagates capture failure after successful main");
    let status_exit = on_exit
        .find("exit \"$status\"")
        .expect("M102 cleanup preserves final status");
    assert!(
        capture_cleanup < temp_cleanup
            && temp_cleanup < shared_cleanup
            && shared_cleanup < status_propagation
            && status_propagation < status_exit,
        "M102 must stop capture, remove temp state, run shared cleanup, propagate capture status, and preserve the final exit status"
    );
    let capture_cleanup_body = script
        .split_once("cleanup_capture() {")
        .expect("M102 cleanup capture helper")
        .1
        .split_once("\n}")
        .expect("M102 cleanup capture helper is bounded")
        .0;
    let cleanup_stop = capture_cleanup_body
        .find("stop_capture_container")
        .expect("M102 cleanup bounded-stops the sidecar");
    let cleanup_container = capture_cleanup_body
        .find("timeout 10 docker rm -f \"$CAPTURE_CONTAINER\"")
        .expect("M102 cleanup removes the sidecar");
    let cleanup_volume = capture_cleanup_body
        .find("timeout 10 docker volume rm -f \"$CAPTURE_VOLUME\"")
        .expect("M102 cleanup removes the capture volume");
    assert!(
        cleanup_stop < cleanup_container && cleanup_container < cleanup_volume,
        "M102 cleanup must stop/remove the sidecar before removing its volume"
    );
    let stop_capture_container = script
        .split_once("stop_capture_container() {")
        .expect("M102 stop capture helper")
        .1
        .split_once("\n}")
        .expect("M102 stop capture helper is bounded")
        .0;
    let signal = stop_capture_container
        .find("timeout 10 docker kill --signal=SIGINT")
        .expect("M102 sends bounded SIGINT to tshark PID 1");
    let wait = stop_capture_container
        .find("timeout 10 docker wait")
        .expect("M102 bounded-waits for tshark");
    let remove = stop_capture_container
        .find("timeout 10 docker rm -f")
        .expect("M102 removes the stopped sidecar");
    assert!(
        signal < wait && wait < remove,
        "M102 must signal, wait for, then remove the capture sidecar"
    );
    let start_capture = script
        .split_once("start_capture() {")
        .expect("M102 start capture helper")
        .1
        .split_once("\n}")
        .expect("M102 start capture helper is bounded")
        .0;
    let stale_container = start_capture
        .find("timeout 10 docker rm -f \"$CAPTURE_CONTAINER\"")
        .expect("M102 removes a stale sidecar");
    let stale_volume = start_capture
        .find("timeout 10 docker volume rm -f \"$CAPTURE_VOLUME\"")
        .expect("M102 removes a stale capture volume");
    let create_volume = start_capture
        .find("docker volume create --label rustbgpd.interop.milestone=M102")
        .expect("M102 creates a labeled capture volume");
    let run_sidecar = start_capture
        .find("docker run -d --name \"$CAPTURE_CONTAINER\"")
        .expect("M102 starts the capture sidecar");
    let ready = start_capture
        .find("wait_capture_ready \"$CAPTURE_CONTAINER\" /capture/m102.pcap -")
        .expect("M102 readiness waits for the capture file");
    assert!(
        stale_container < stale_volume
            && stale_volume < create_volume
            && create_volume < run_sidecar
            && run_sidecar < ready,
        "M102 must clean stale state, create its volume, then start and verify the sidecar"
    );
    let stop_capture = script
        .split_once("stop_capture() {")
        .expect("M102 capture decode helper")
        .1
        .split_once("\n}")
        .expect("M102 capture decode helper is bounded")
        .0;
    let stopped = stop_capture
        .find("stop_capture_container")
        .expect("M102 decode first stops and removes the sidecar");
    let readonly = stop_capture
        .find("dst=/capture,readonly")
        .expect("M102 decode mounts capture read-only");
    let nonempty_capture = stop_capture
        .find("test -s /capture/m102.pcap")
        .expect("M102 decode checks the in-container capture");
    let decode = stop_capture
        .find("tshark -r /capture/m102.pcap")
        .expect("M102 decodes with the sidecar image");
    let nonempty_payloads = stop_capture
        .find("[ -s \"$PAYLOADS\" ]")
        .expect("M102 requires decoded payload rows");
    let remove_volume = stop_capture
        .find("timeout 10 docker volume rm \"$CAPTURE_VOLUME\"")
        .expect("M102 removes the capture volume after decode");
    assert!(
        stopped < readonly
            && readonly < nonempty_capture
            && nonempty_capture < decode
            && decode < nonempty_payloads
            && nonempty_payloads < remove_volume,
        "M102 must stop, decode read-only, validate payloads, then remove its volume"
    );
    let capture_diagnostics = script
        .split_once("dump_m102_capture_diagnostics() {")
        .expect("M102 capture diagnostics helper")
        .1
        .split_once("\n}")
        .expect("M102 capture diagnostics helper is bounded")
        .0;
    let diagnostic_stop = capture_diagnostics
        .find("stop_capture_container")
        .expect("M102 diagnostics stops the capture sidecar");
    let diagnostic_readonly = capture_diagnostics
        .find("dst=/capture,readonly")
        .expect("M102 diagnostics mounts the retained capture read-only");
    let packet_summary = capture_diagnostics
        .find("packet summary (first 80 BGP TCP packets)")
        .expect("M102 diagnostics emits a bounded BGP packet summary");
    let conversation_summary = capture_diagnostics
        .find("-z conv,tcp")
        .expect("M102 diagnostics emits a TCP conversation summary");
    let retained = capture_diagnostics
        .find("capture volume retained for idempotent trap cleanup")
        .expect("M102 diagnostics leaves the volume to trap cleanup");
    assert!(
        diagnostic_stop < diagnostic_readonly
            && diagnostic_readonly < packet_summary
            && packet_summary < conversation_summary
            && conversation_summary < retained,
        "M102 failure capture must stop, decode read-only, summarize packets/conversations, then retain the volume for cleanup"
    );
    assert!(
        !capture_diagnostics.contains("raw_oracle")
            && !capture_diagnostics.contains("docker volume rm"),
        "M102 failure diagnostics must neither run the strict receipt oracle nor remove retained capture state"
    );
    let diagnostics = script
        .split_once("dump_m102_diagnostics() {")
        .expect("M102 diagnostic coordinator")
        .1
        .split_once("\n}")
        .expect("M102 diagnostic coordinator is bounded")
        .0;
    let idempotence = diagnostics
        .find("[ \"$DIAGNOSTICS_DUMPED\" -eq 0 ] || return 0")
        .expect("M102 diagnostics are idempotent");
    let control_diagnostics = diagnostics
        .find("dump_m102_control_plane_diagnostics")
        .expect("M102 emits control-plane diagnostics");
    let capture_diagnostics_call = diagnostics
        .find("dump_m102_capture_diagnostics")
        .expect("M102 emits capture diagnostics");
    assert!(
        idempotence < control_diagnostics && control_diagnostics < capture_diagnostics_call,
        "M102 must emit control-plane diagnostics before stopping and decoding its capture"
    );
    let diagnostic_die = script
        .split_once("diagnostic_die() {")
        .expect("M102 diagnostic failure helper")
        .1
        .split_once("\n}")
        .expect("M102 diagnostic failure helper is bounded")
        .0;
    assert!(
        diagnostic_die
            .find("dump_m102_diagnostics")
            .expect("M102 failure invokes diagnostics")
            < diagnostic_die
                .find("die \"$message\"")
                .expect("M102 failure exits after diagnostics"),
        "M102 failures must emit diagnostics before exiting"
    );
    let control_plane_diagnostics = script
        .split_once("dump_m102_control_plane_diagnostics() {")
        .expect("M102 control-plane diagnostic helper")
        .1
        .split_once("\n}")
        .expect("M102 control-plane diagnostic helper is bounded")
        .0;
    let open_neighbor = control_plane_diagnostics
        .find("timeout 5 docker exec \"$OPENBGPD\" bgpctl show neighbor 10.102.1.1")
        .expect("M102 captures the exact OpenBGPD neighbor view");
    let frr_process = control_plane_diagnostics
        .find("timeout 5 docker top \"$FRR\"")
        .expect("M102 captures the bounded FRR process view");
    let frr_neighbor = control_plane_diagnostics
        .find("timeout 5 docker exec \"$FRR\" vtysh")
        .expect("M102 captures the bounded FRR neighbor view");
    assert!(
        open_neighbor < frr_process && frr_process < frr_neighbor,
        "M102 control-plane diagnostics must include the exact OpenBGPD neighbor plus FRR process and neighbor views"
    );
    assert!(
        !script.contains("wait_absent()"),
        "M102 must not use a negated generic absence poll"
    );
    for helper in [
        "wait_for() {",
        "wait_open_absent() {",
        "wait_frr_absent() {",
    ] {
        let body = script
            .split_once(helper)
            .expect("M102 wait helper")
            .1
            .split_once("\n}")
            .expect("M102 wait helper is bounded")
            .0;
        assert!(
            body.contains("diagnostic_die"),
            "M102 wait helper `{helper}` must diagnose before failing"
        );
    }
    let open_absent = script
        .split_once("open_absent() {")
        .expect("M102 OpenBGPD absence inspector")
        .1
        .split_once("\n}")
        .expect("M102 OpenBGPD absence inspector is bounded")
        .0;
    let open_json = open_absent
        .find("output=$(timeout 5 docker exec")
        .expect("M102 requires a successful bounded OpenBGPD inspection");
    let full_rib = open_absent
        .find("bgpctl -j show rib)")
        .expect("M102 inspects the full OpenBGPD RIB for absence");
    let open_valid = open_absent
        .find("open_absence_json_valid \"$output\" \"$prefix\"")
        .expect("M102 delegates to the pure full-RIB absence validator");
    assert!(
        open_json <= full_rib && full_rib < open_valid,
        "M102 OpenBGPD withdrawal inspection must successfully fetch the full RIB before pure JSON validation"
    );
    assert!(
        !open_absent.contains("show rib \"$prefix\""),
        "M102 OpenBGPD absence must not query an exact-prefix view"
    );
    let open_absence_validator = script
        .split_once("open_absence_json_valid() {")
        .expect("M102 pure OpenBGPD absence validator")
        .1
        .split_once("\n}")
        .expect("M102 pure OpenBGPD absence validator is bounded")
        .0;
    for required in [
        "(type == \"object\")",
        "((keys | length) == 0)",
        "(keys == [\"rib\"])",
        "((.rib | type) == \"array\")",
        "all(.rib[];",
        "(.prefix | type) == \"string\"",
        "all(.rib[]; .prefix != $p)",
    ] {
        assert!(
            open_absence_validator.contains(required),
            "M102 pure OpenBGPD absence validator lost `{required}`"
        );
    }
    assert!(
        !open_absence_validator.contains("docker")
            && !open_absence_validator.contains("timeout")
            && !open_absence_validator.contains("bgpctl"),
        "M102 OpenBGPD absence JSON validator must remain pure"
    );
    for validator in [
        "open_session_json_valid() {",
        "open_prefix_json_valid() {",
        "open_route_json_valid() {",
        "open_absence_json_valid() {",
        "open_communities_json_valid() {",
        "rs_presence_json_valid() {",
        "rs_absence_json_valid() {",
        "frr_communities_json_valid() {",
        "frr_absence_json_valid() {",
        "neighbor_state_json_valid() {",
        "frr_inventory_json_valid() {",
    ] {
        let body = script
            .split_once(validator)
            .expect("M102 pure JSON validator")
            .1
            .split_once("\n}")
            .expect("M102 pure JSON validator is bounded")
            .0;
        for forbidden in ["docker", "bgpctl", "vtysh", "rs_ctl", "grpcurl", "timeout"] {
            assert!(
                !body.contains(forbidden),
                "M102 JSON validator `{validator}` regained live seam `{forbidden}`"
            );
        }
    }
    let open_session_validator = script
        .split_once("open_session_json_valid() {")
        .expect("M102 OpenBGPD session JSON validator")
        .1
        .split_once("\n}")
        .expect("M102 OpenBGPD session JSON validator is bounded")
        .0;
    for required in [
        "(type == \"object\")",
        "and ((.neighbors | type) == \"array\")",
        "and ((.neighbors | length) == 1)",
        "and (.neighbors[0].remote_addr == \"10.102.1.1\")",
        "and (.neighbors[0].state == \"Established\")",
    ] {
        assert!(
            open_session_validator.contains(required),
            "M102 exact OpenBGPD session validator lost `{required}`"
        );
    }
    let open_route_validator = script
        .split_once("open_route_json_valid() {")
        .expect("M102 OpenBGPD route JSON validator")
        .1
        .split_once("\n}")
        .expect("M102 OpenBGPD route JSON validator is bounded")
        .0;
    for required in [
        "and ((.rib | length) == 1)",
        "and (.rib[0].prefix == $p)",
        "and (.rib[0].valid == true)",
        "and (.rib[0].aspath == $path)",
        "and (.rib[0].exit_nexthop == $nh)",
    ] {
        assert!(
            open_route_validator.contains(required),
            "M102 exact OpenBGPD route validator lost `{required}`"
        );
    }
    assert!(
        !open_route_validator.contains(".nexthop"),
        "M102 OpenBGPD route validator must use exit_nexthop, not a nonexistent nexthop field"
    );
    let rs_presence_validator = script
        .split_once("rs_presence_json_valid() {")
        .expect("M102 rust presence JSON validator")
        .1
        .split_once("\n}")
        .expect("M102 rust presence JSON validator is bounded")
        .0;
    let rs_absence_validator = script
        .split_once("rs_absence_json_valid() {")
        .expect("M102 rust absence JSON validator")
        .1
        .split_once("\n}")
        .expect("M102 rust absence JSON validator is bounded")
        .0;
    for validator in [rs_presence_validator, rs_absence_validator] {
        for required in [
            "(type == \"array\")",
            "all(.[]; valid_row)",
            "(.prefix | type) == \"string\"",
        ] {
            assert!(
                validator.contains(required),
                "M102 rust route JSON validator lost `{required}`"
            );
        }
    }
    let open_communities_validator = script
        .split_once("open_communities_json_valid() {")
        .expect("M102 OpenBGPD community JSON validator")
        .1
        .split_once("\n}")
        .expect("M102 OpenBGPD community JSON validator is bounded")
        .0;
    for required in [
        "((.rib[0].communities | type) == \"array\")",
        "all(.rib[0].communities[]; type == \"string\")",
        "((.rib[0].communities | sort | unique) == ($standard | tokens))",
        "((.rib[0].large_communities | type) == \"array\")",
        "((.rib[0].large_communities | sort | unique) == ($large | tokens))",
    ] {
        assert!(
            open_communities_validator.contains(required),
            "M102 OpenBGPD exact-community validator lost `{required}`"
        );
    }
    let frr_communities_validator = script
        .split_once("frr_communities_json_valid() {")
        .expect("M102 FRR community JSON validator")
        .1
        .split_once("\n}")
        .expect("M102 FRR community JSON validator is bounded")
        .0;
    for required in [
        ".paths[0].community.string",
        ".paths[0].largeCommunity.string",
        "== ($standard | tokens)",
        "== ($large | tokens)",
    ] {
        assert!(
            frr_communities_validator.contains(required),
            "M102 FRR documented-community validator lost `{required}`"
        );
    }
    let neighbor_state_validator = script
        .split_once("neighbor_state_json_valid() {")
        .expect("M102 NeighborState JSON validator")
        .1
        .split_once("\n}")
        .expect("M102 NeighborState JSON validator is bounded")
        .0;
    for required in [
        "(type == \"object\")",
        "((.config | type) == \"object\")",
        "(.config.remoteAsn == $expected_asn)",
        "(.roleNegotiated == true)",
    ] {
        assert!(
            neighbor_state_validator.contains(required),
            "M102 NeighborState validator lost `{required}`"
        );
    }
    assert!(
        !neighbor_state_validator.contains("and (.remoteAsn == $expected_asn)"),
        "M102 NeighborState validator must not accept the old top-level remoteAsn seam"
    );
    let frr_inventory_validator = script
        .split_once("frr_inventory_json_valid() {")
        .expect("M102 FRR inventory JSON validator")
        .1
        .split_once("\n}")
        .expect("M102 FRR inventory JSON validator is bounded")
        .0;
    for required in [
        "(length == 2)",
        "and all(.[];",
        "((.routes | type) == \"object\")",
        "([.[].routes | keys[]] | sort)",
        "($expected | sort)",
    ] {
        assert!(
            frr_inventory_validator.contains(required),
            "M102 FRR inventory validator lost `{required}`"
        );
    }
    assert!(
        !frr_inventory_validator.contains("..") && !frr_inventory_validator.contains("sort -u"),
        "M102 FRR inventory validator must use only the two top-level routes-key multisets"
    );
    let open_community_wrapper = script
        .split_once("open_communities_exact() {")
        .expect("M102 OpenBGPD community live wrapper")
        .1
        .split_once("\n}")
        .expect("M102 OpenBGPD community live wrapper is bounded")
        .0;
    assert!(
        open_community_wrapper.contains("OPEN_COMMUNITY_OBS=$(timeout 5 docker exec \"$OPENBGPD\"")
            && open_community_wrapper.contains("bgpctl -j show rib detail \"$prefix\"")
            && open_community_wrapper.contains(") || return 1")
            && open_community_wrapper.contains("open_communities_json_valid"),
        "M102 OpenBGPD community wrapper must command-gate the exact detail view before route-level validation"
    );
    assert!(
        !open_community_wrapper.contains("bgpctl -j show rib \"$prefix\""),
        "M102 OpenBGPD community wrapper must not use the non-detail route view"
    );
    let frr_community_wrapper = script
        .split_once("frr_communities_exact() {")
        .expect("M102 FRR community live wrapper")
        .1
        .split_once("\n}")
        .expect("M102 FRR community live wrapper is bounded")
        .0;
    assert!(
        frr_community_wrapper.contains("FRR_COMMUNITY_OBS=$(frr_json")
            && frr_community_wrapper.contains(") || return 1")
            && frr_community_wrapper.contains("frr_communities_json_valid"),
        "M102 FRR community wrapper must retain a command-gated observation for projection and validation"
    );
    for (wrapper, validator) in [
        ("open_established() {", "open_session_json_valid"),
        ("open_has() {", "open_prefix_json_valid"),
        ("open_route_matches() {", "open_route_json_valid"),
        ("open_absent() {", "open_absence_json_valid"),
        ("frr_absent() {", "frr_absence_json_valid"),
        ("rs_received() {", "rs_presence_json_valid"),
        ("rs_received_absent() {", "rs_absence_json_valid"),
        ("rs_loc() {", "rs_presence_json_valid"),
        ("rs_loc_absent() {", "rs_absence_json_valid"),
        ("rs_advertised() {", "rs_presence_json_valid"),
        ("rs_advertised_absent() {", "rs_absence_json_valid"),
    ] {
        let body = script
            .split_once(wrapper)
            .expect("M102 live JSON wrapper")
            .1
            .split_once("\n}")
            .expect("M102 live JSON wrapper is bounded")
            .0;
        assert!(
            body.contains("output=$(")
                && body.contains(") || return 1")
                && body.contains(validator),
            "M102 live wrapper `{wrapper}` must fail closed before pure `{validator}` validation"
        );
    }
    let frr_absent = script
        .split_once("frr_absent() {")
        .expect("M102 FRR absence inspector")
        .1
        .split_once("\n}")
        .expect("M102 FRR absence inspector is bounded")
        .0;
    let frr_json = frr_absent
        .find("output=$(timeout 5 docker exec \"$FRR\" vtysh")
        .expect("M102 requires a successful bounded FRR inspection");
    let frr_valid = frr_absent
        .find("frr_absence_json_valid \"$output\"")
        .expect("M102 delegates to the pure FRR absence validator");
    assert!(
        frr_json < frr_valid,
        "M102 FRR withdrawal inspection must succeed before pure JSON validation"
    );
    let frr_absence_validator = script
        .split_once("frr_absence_json_valid() {")
        .expect("M102 pure FRR absence validator")
        .1
        .split_once("\n}")
        .expect("M102 pure FRR absence validator is bounded")
        .0;
    for required in [
        "(type == \"object\")",
        "((keys | length) == 0)",
        "(keys == [\"paths\"])",
        "((.paths | type) == \"array\")",
        "((.paths | length) == 0)",
    ] {
        assert!(
            frr_absence_validator.contains(required),
            "M102 pure FRR absence validator lost `{required}`"
        );
    }
    assert!(
        !frr_absence_validator.contains(".paths // []"),
        "M102 FRR absence validator must not normalize error objects into empty paths"
    );
    for (helper, inspector) in [
        ("wait_open_absent() {", "open_absent \"$prefix\" && return"),
        (
            "wait_frr_absent() {",
            "frr_absent \"$family\" \"$prefix\" && return",
        ),
    ] {
        let body = script
            .split_once(helper)
            .expect("M102 positive absence wait helper")
            .1
            .split_once("\n}")
            .expect("M102 positive absence wait helper is bounded")
            .0;
        assert!(
            body.contains(inspector) && !body.contains("do !"),
            "M102 absence wait helper `{helper}` must only accept a successful positive inspector"
        );
    }
    let open_start = script
        .split_once("start_openbgpd() {")
        .expect("M102 OpenBGPD startup helper")
        .1
        .split_once("\n}")
        .expect("M102 OpenBGPD startup helper is bounded")
        .0;
    let run_dir = open_start
        .find("mkdir -p /run/bgpd")
        .expect("M102 creates OpenBGPD runtime state");
    let stale_cleanup = open_start
        .find("rm -f /tmp/m102-bgpd.pid /tmp/m102-bgpd.log")
        .expect("M102 removes stale milestone-local OpenBGPD state");
    let log_file = open_start
        .find(": > /tmp/m102-bgpd.log")
        .expect("M102 truncates its local OpenBGPD log");
    let daemon = open_start
        .find("bgpd -d -f /etc/bgpd.conf")
        .expect("M102 starts the pinned OpenBGPD daemon");
    let pid_file = daemon
        + open_start[daemon..]
            .find("> /tmp/m102-bgpd.pid")
            .expect("M102 records the OpenBGPD PID");
    let alive = open_start
        .find("kill -0 \"$pid\"")
        .expect("M102 fail-fast checks the OpenBGPD PID");
    let control_ready = open_start
        .find("bgpctl show")
        .expect("M102 waits for the OpenBGPD control socket");
    assert!(
        run_dir < stale_cleanup
            && stale_cleanup < log_file
            && log_file < daemon
            && daemon < pid_file
            && pid_file < alive
            && alive < control_ready,
        "M102 must create runtime state, start/log/record OpenBGPD, then require process and control-socket readiness"
    );
    let cleanup_clause = &open_start[stale_cleanup..log_file];
    for required in [
        "/tmp/m102-bgpd.pid",
        "/tmp/m102-bgpd.log",
        "/run/bgpd/bgpd.sock.*",
        "/run/bgpd/bgpd.rsock",
        "/run/bgpd/bgpd.rsock.*",
    ] {
        assert!(
            cleanup_clause.contains(required),
            "M102 stale OpenBGPD cleanup lost `{required}`"
        );
    }
    assert!(
        !cleanup_clause.contains("/etc/bgpd.conf"),
        "M102 stale control-state cleanup must not touch the mounted config"
    );
    let peer_start = script
        .split_once("start_peers() {")
        .expect("M102 peer startup helper")
        .1
        .split_once("\n}")
        .expect("M102 peer startup helper is bounded")
        .0;
    assert_eq!(
        peer_start.matches("diagnostic_die").count(),
        2,
        "M102 must diagnose both FRR and OpenBGPD startup failures"
    );
    let rust_start = script
        .split_once("start_m102_rustbgpd() {")
        .expect("M102 isolated rustbgpd startup helper")
        .1
        .split_once("\n}")
        .expect("M102 isolated rustbgpd startup helper is bounded")
        .0;
    let subshell = rust_start
        .find("if ! (")
        .expect("M102 runs shared rustbgpd startup in a subshell");
    let cleared_traps = rust_start
        .find("trap - EXIT INT TERM HUP")
        .expect("M102 clears inherited cleanup traps in the startup subshell");
    let shared_start = rust_start
        .find("start_rustbgpd")
        .expect("M102 invokes the shared rustbgpd startup helper");
    let parent_diagnostics = rust_start
        .find("diagnostic_die \"rustbgpd gRPC startup failed\"")
        .expect("M102 diagnoses shared startup failure in the parent");
    let parent_ledger = rust_start
        .find("pass=$((pass + 1))")
        .expect("M102 restores the shared readiness ledger in the parent");
    assert!(
        subshell < cleared_traps
            && cleared_traps < shared_start
            && shared_start < parent_diagnostics
            && parent_diagnostics < parent_ledger,
        "M102 must isolate shared startup exits, diagnose failure in the parent, then restore the successful shared ledger increment"
    );
    assert_eq!(
        rust_start.matches("pass=$((pass + 1))").count(),
        1,
        "M102 must restore exactly one shared gRPC readiness ledger increment"
    );
    assert!(
        !rust_start.contains("ok \"") && !rust_start.contains("fail \""),
        "M102 parent ledger restoration must not duplicate shared PASS output or claims"
    );
    let session_assertion = script
        .split_once("assert_sessions() {")
        .expect("M102 combined session assertion")
        .1
        .split_once("\n}")
        .expect("M102 combined session assertion is bounded")
        .0;
    let open_state = session_assertion
        .find("os=$(rs_state \"$OPENBGPD_ADDR\" 2>/dev/null) || os_rc=$?")
        .expect("M102 command-gates the OpenBGPD NeighborState observation");
    let frr_state = session_assertion
        .find("fs=$(rs_state \"$FRR_ADDR\" 2>/dev/null) || fs_rc=$?")
        .expect("M102 command-gates the FRR NeighborState observation");
    let open_validation = session_assertion
        .find("neighbor_state_json_valid \"$os\" 4200000201")
        .expect("M102 validates the nested OpenBGPD remote ASN and Role");
    let frr_validation = session_assertion
        .find("neighbor_state_json_valid \"$fs\" 4200000202")
        .expect("M102 validates the nested FRR remote ASN and Role");
    let session_projection = session_assertion
        .find("emit_session_mismatch \"$os\" \"$fs\"")
        .expect("M102 emits a compact session mismatch projection");
    let session_fail = session_assertion
        .find("fail \"rustbgpd ASN/Role state mismatch\"")
        .expect("M102 retains the existing session ledger failure");
    assert!(
        open_state < frr_state
            && frr_state < open_validation
            && open_validation < frr_validation
            && frr_validation < session_projection
            && session_projection < session_fail,
        "M102 combined session row must command-gate, validate nested state, then project only on failure"
    );
    let community_match = script
        .split_once("community_row_matches() {")
        .expect("M102 combined community matcher")
        .1
        .split_once("\n}")
        .expect("M102 combined community matcher is bounded")
        .0;
    assert!(
        community_match.contains("frr_communities_exact")
            && community_match.contains("open_communities_exact")
            && community_match.matches("|| rc=1").count() == 2,
        "M102 combined community matcher must retain both observations even when one fails"
    );
    let reverse_assertion = script
        .split_once("assert_reverse() {")
        .expect("M102 reverse assertion helper")
        .1
        .split_once("\n}")
        .expect("M102 reverse assertion helper is bounded")
        .0;
    assert!(
        reverse_assertion.contains("if community_row_matches; then")
            && reverse_assertion.contains("emit_community_mismatch")
            && reverse_assertion.contains("fail \"bidirectional communities missing\""),
        "M102 combined community row must emit its compact projection only in the failure branch"
    );
    let inventory_match = script
        .split_once("inventory_row_matches() {")
        .expect("M102 combined inventory matcher")
        .1
        .split_once("\n}")
        .expect("M102 combined inventory matcher is bounded")
        .0;
    assert_eq!(
        inventory_match.matches("rs_inventory_exact").count(),
        8,
        "M102 combined inventory matcher must evaluate all eight rust received/advertised surfaces"
    );
    for required in [
        "rs_loc_inventory_exact",
        "open_inventory_exact",
        "frr_inventory_exact",
    ] {
        assert!(
            inventory_match.contains(required),
            "M102 combined inventory matcher lost `{required}`"
        );
    }
    for helper in [
        "rs_inventory_exact() {",
        "rs_loc_inventory_exact() {",
        "open_inventory_exact() {",
        "frr_inventory_exact() {",
    ] {
        let body = script
            .split_once(helper)
            .expect("M102 exact inventory helper")
            .1
            .split_once("\n}")
            .expect("M102 exact inventory helper is bounded")
            .0;
        assert!(
            body.contains("emit_inventory_mismatch")
                && !body.contains("ok \"")
                && !body.contains("fail \"")
                && !body.contains("dump_m102"),
            "M102 inventory helper `{helper}` must emit only its failing compact surface projection"
        );
    }
    let frr_inventory_wrapper = script
        .split_once("frr_inventory_exact() {")
        .expect("M102 FRR inventory live wrapper")
        .1
        .split_once("\n}")
        .expect("M102 FRR inventory live wrapper is bounded")
        .0;
    assert!(
        frr_inventory_wrapper.contains("output=$(timeout 10 docker exec \"$FRR\" vtysh")
            && frr_inventory_wrapper.contains("frr_inventory_json_valid \"$output\" \"$@\""),
        "M102 FRR inventory wrapper must command-gate two sequential documents before pure validation"
    );
    for helper in [
        "emit_session_mismatch() {",
        "emit_community_mismatch() {",
        "emit_inventory_mismatch() {",
    ] {
        let body = script
            .split_once(helper)
            .expect("M102 compact row projection")
            .1
            .split_once("\n}")
            .expect("M102 compact row projection is bounded")
            .0;
        assert!(
            !body.contains("ok \"")
                && !body.contains("fail \"")
                && !body.contains("dump_m102")
                && !body.contains("docker"),
            "M102 projection `{helper}` must add no ledger row or heavyweight diagnostics"
        );
    }
    let withdrawals = script
        .split_once("assert_withdrawals() {")
        .expect("M102 withdrawal assertion helper")
        .1
        .split_once("\n}")
        .expect("M102 withdrawal assertion helper is bounded")
        .0;
    assert_eq!(
        withdrawals.matches("wait_frr_absent").count(),
        2,
        "M102 must use the fail-closed FRR absence inspector for both families"
    );
    assert_eq!(
        withdrawals.matches("wait_open_absent").count(),
        2,
        "M102 must use the fail-closed OpenBGPD absence inspector for both families"
    );
    assert!(
        !withdrawals.contains("wait_absent")
            && !withdrawals.contains("! frr_has")
            && !withdrawals.contains("! rs_"),
        "M102 withdrawal proof must not regain a negated command-as-absence seam"
    );
    assert_eq!(
        withdrawals.matches("rs_received_absent").count(),
        4,
        "M102 must prove all four rust Adj-RIB-In withdrawals with positive absence validators"
    );
    assert_eq!(
        withdrawals.matches("rs_loc_absent").count(),
        4,
        "M102 must prove all four rust Loc-RIB withdrawals with positive absence validators"
    );
    let json_self_test = script
        .split_once("self_test_openbgpd_json() {")
        .expect("M102 OpenBGPD JSON offline self-test")
        .1
        .split_once("\n}")
        .expect("M102 OpenBGPD JSON offline self-test is bounded")
        .0;
    for required in [
        "session exact neighbor",
        "session wrong peer",
        "session wrong state",
        "neighbor state nested ASN ignores top-level decoy",
        "neighbor state missing config",
        "neighbor state wrong nested ASN despite top-level decoy",
        "neighbor state false role",
        "neighbor state malformed config",
        "neighbor state malformed JSON",
        "route exact tuple",
        "route nonexistent nexthop field",
        "absence missing rib",
        "absence empty rib",
        "absence unrelated route",
        "absence error-only object",
        "absence failed status object",
        "absence empty rib plus error",
        "absence arbitrary extra key",
        "absence target present",
        "absence malformed JSON",
        "rust presence exact row",
        "rust presence malformed row",
        "rust absence empty array",
        "rust absence target present",
        "FRR absence exact empty object",
        "FRR absence exact empty paths",
        "FRR absence error-only object",
        "FRR absence failed status object",
        "FRR absence empty paths plus error",
        "FRR absence arbitrary extra key",
        "FRR absence nonempty paths",
        "FRR absence malformed JSON",
        "FRR inventory exact dual documents ignores nested decoys",
        "FRR inventory one document",
        "FRR inventory three documents",
        "FRR inventory missing routes",
        "FRR inventory non-object routes",
        "FRR inventory wrong keys",
        "FRR inventory missing key",
        "FRR inventory extra key",
        "FRR inventory non-object root",
        "FRR inventory malformed JSON",
        "Open communities normalized exact sets",
        "Open communities standard extra",
        "Open communities large extra",
        "FRR communities normalized exact sets",
        "FRR communities standard extra",
        "FRR communities large extra",
    ] {
        assert!(
            json_self_test.contains(required),
            "M102 OpenBGPD JSON self-test lost fixture `{required}`"
        );
    }
    for forbidden in [
        "docker",
        "containerlab",
        "grpcurl",
        "rs_ctl",
        "mktemp",
        "/tmp/",
    ] {
        assert!(
            !json_self_test.contains(forbidden),
            "M102 OpenBGPD JSON self-test regained external seam `{forbidden}`"
        );
    }
    assert_eq!(
        script.matches("--self-test-openbgpd-json").count(),
        1,
        "M102 must expose exactly one synthetic OpenBGPD JSON self-test mode"
    );
    let main = script
        .split_once("main() {")
        .expect("M102 main")
        .1
        .split_once("\n}\ncase ")
        .expect("M102 main has a bounded source section")
        .0;
    let shared_preflight = main
        .find("preflight;")
        .expect("M102 main invokes shared preflight");
    let identity_preflight = main
        .find("preflight_identities_and_configs;")
        .expect("M102 main invokes identity/config preflight");
    let capture = main.find("start_capture").expect("M102 capture");
    let rust_start = main
        .find("start_m102_rustbgpd")
        .expect("M102 isolated rust start");
    let peers = main.find("start_peers").expect("M102 peer start");
    assert!(
        shared_preflight < identity_preflight
            && identity_preflight < capture
            && capture < rust_start
            && rust_start < peers
            && capture < peers,
        "M102 shared and identity/config preflights must precede capture and daemon starts"
    );
    for mode in [
        "--self-test-oracle",
        "--self-test-oracle-conflict",
        "--self-test-oracle-gap",
        "--self-test-oracle-capability",
        "--self-test-oracle-update",
        "--self-test-oracle-trailing",
        "--self-test-oracle-marker",
        "--self-test-openbgpd-json",
    ] {
        let output = Command::new("bash")
            .arg(&script_path)
            .arg(mode)
            .output()
            .expect("run M102 oracle self-test");
        assert!(
            output.status.success(),
            "M102 oracle self-test {mode} failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

#[test]
fn m103_gobgp48_differential_is_exact_and_reuses_m92_inputs() {
    let topology = topology("m103-gobgp-v48-rs-differential.clab.yml");
    let nodes = topology["topology"]["nodes"].as_mapping().unwrap();
    for name in ["gobgp-rs", "source1", "source2"] {
        assert_eq!(
            nodes[name]["image"].as_str(),
            Some("gobgp:v4.8.0-m103"),
            "M103 {name} image drifted"
        );
    }
    assert_eq!(nodes["target"]["image"].as_str(), Some("bird:2-bookworm"));
    assert_eq!(nodes["rustbgpd"]["image"].as_str(), Some("rustbgpd:dev"));
    for (name, config) in [
        (
            "rustbgpd",
            "./configs/rustbgpd-m92-rs.toml:/config/rustbgpd.toml:ro",
        ),
        (
            "gobgp-rs",
            "./configs/gobgp-m92-rs.toml:/config/gobgp.toml:ro",
        ),
        (
            "source1",
            "./configs/gobgp-m92-source1.toml:/config/gobgp.toml:ro",
        ),
        (
            "source2",
            "./configs/gobgp-m92-source2.toml:/config/gobgp.toml:ro",
        ),
        (
            "target",
            "./configs/bird-m92-target.conf:/config/bird.conf:ro",
        ),
    ] {
        let binds: Vec<_> = nodes[name]["binds"]
            .as_sequence()
            .unwrap()
            .iter()
            .filter_map(serde_yaml::Value::as_str)
            .collect();
        assert!(
            binds.contains(&config),
            "M103 {name} lost read-only M92 input {config}"
        );
    }

    let script_path = interop_path("scripts/test-m103-gobgp-v48-rs-differential.sh");
    let script = fs::read_to_string(&script_path).expect("read M103 driver");
    let m92_script = fs::read_to_string(interop_path(
        "scripts/test-m92-gobgp-v47-rs-differential.sh",
    ))
    .expect("read M92 driver");
    assert_eq!(
        script.matches("ok \"").count(),
        m92_script.matches("ok \"").count(),
        "M103 must preserve every M92 positive ledger row"
    );
    assert_eq!(
        script.matches("    poll ").count(),
        m92_script.matches("    poll ").count(),
        "M103 must preserve every M92 polled ledger row"
    );
    for required in [
        "gobgp version 4.8.0",
        "gobgpd version 4.8.0",
        "docker exec \"$container\" gobgp --version",
        "docker exec \"$container\" gobgpd --version",
        "BIRD version 2.0.12",
        "5bd2c6eddab475746d5257c4466f8377b3790bcf7159e18e03a9d44a1685348b",
        "710b7c28d2b83aef887cc28ae6ddcffe82f11a27e0ba263d9f747658b45f8a97",
        "ac79814f81dee293acba58dd112086c6c0eda6f83a18526d122261a509a46141",
        "957f6630f1f52d1e4030523661ba653b41253ba2a2a961c09b508fcdf99c373a",
        "gobgp-v47-m92-adjout.json",
        "gobgp-v48-m103-adjout.json",
        "gobgp-v48-m103.expected.ndjson",
        "--source m103-gobgp-v4.8-incumbent --generation 103",
        "expected_pass=56",
        "expected_pass=17",
        "M103_COMPLETENESS_NEGATIVE",
        "M103_ARTIFACT_DIR",
        "artifact-manifest.sha256",
        "identities.json",
        "ledger.json",
        "transcript.log",
        "negative-candidate-verifier.txt",
        "negative-incumbent-verifier.txt",
        "--self-test-artifact-export",
    ] {
        assert!(script.contains(required), "M103 driver lost `{required}`");
    }
    assert_eq!(
        script.matches("del(.age)").count(),
        1,
        "M103 raw comparison must delete only the one recursive age field"
    );
    for forbidden in [
        "del(.uptime)",
        "del(.timestamp)",
        "del(.best)",
        "del(.stale)",
    ] {
        assert!(
            !script.contains(forbidden),
            "M103 regained forbidden normalization `{forbidden}`"
        );
    }
    let main = script
        .split_once("main() {")
        .unwrap()
        .1
        .split_once("\n}\n\nif [ \"$SELF_TEST_MODE\"")
        .unwrap()
        .0;
    let identity = main.find("preflight_m103_identity_and_inputs").unwrap();
    let baseline = main.find("run_round baseline").unwrap();
    assert!(
        identity < baseline,
        "M103 identity/input preflight must precede daemon rounds"
    );
    let round = script
        .split_once("run_round() {")
        .unwrap()
        .1
        .split_once("run_completeness_negative() {")
        .unwrap()
        .0;
    assert!(
        round
            .find("check_capture_eor_order \"$WORK/${round}-incumbent.pdml\"")
            .unwrap()
            < round.find("if run_diff \"$round\"").unwrap(),
        "M103 must authorize the incumbent EoR before capture/diff"
    );
    let negative = script
        .split_once("run_completeness_negative() {")
        .unwrap()
        .1
        .split_once("main() {")
        .unwrap()
        .0;
    assert!(!negative.contains("run_diff"));
    assert!(!negative.contains("capture_incumbent"));
    assert!(negative.contains("v4_eor=0 v6_eor=0"));
    // A SIGINT right after the last UPDATE can end the capture before the
    // kernel hands those frames over; stop only once a later sentinel frame
    // is in the live pcap, and capture that sentinel at all.
    assert!(script.contains(
        "-w /tmp/m103.pcap 'tcp port 179 or (tcp port $SENTINEL_PORT and host $SENTINEL_ADDR)'"
    ));
    let stop = script
        .split_once("stop_capture() {")
        .unwrap()
        .1
        .split_once("export_pdml() {")
        .unwrap()
        .0;
    let sentinel = stop.find("/dev/tcp/$SENTINEL_ADDR/$SENTINEL_PORT").unwrap();
    let waited = stop.find("until capture_holds_sentinel; do").unwrap();
    let interrupt = stop.find("kill -INT").unwrap();
    assert!(
        sentinel < waited && waited < interrupt,
        "M103 must see its stop sentinel in the live pcap before interrupting tshark"
    );
    assert!(stop.contains("grep -xE 'tshark|dumpcap'"));
    let summary = main.find("print_summary").unwrap();
    let ledger = main.find("write_ledger").unwrap();
    let export = main.find("export_success_artifacts").unwrap();
    assert!(
        summary < ledger && ledger < export,
        "M103 must finish its exact ledger, record it, then export before returning to EXIT cleanup"
    );
    assert!(!main.contains("rm -rf \"$WORK\""));
    let cleanup = script
        .split_once("cleanup_m103() {")
        .unwrap()
        .1
        .split_once("write_self_test_identity() {")
        .unwrap()
        .0;
    assert!(cleanup.contains("rm -rf \"$WORK\""));
    assert!(cleanup.contains("[ -z \"$ARTIFACT_STAGE\" ] || rm -rf \"$ARTIFACT_STAGE\""));

    let output = Command::new("bash")
        .arg(&script_path)
        .arg("--self-test-artifact-export")
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()
        .expect("run M103 artifact export self-test");
    assert!(
        output.status.success(),
        "M103 artifact export self-test failed\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn m104_current_arouteserver_differential_is_exact_and_reuses_m90_inputs() {
    let topology = topology("m104-arouteserver-current-rs-differential.clab.yml");
    assert_eq!(
        topology["name"],
        "m104-arouteserver-current-rs-differential"
    );
    let nodes = topology["topology"]["nodes"].as_mapping().unwrap();
    assert_eq!(nodes["rustbgpd"]["image"], "rustbgpd:dev");
    assert_eq!(nodes["bird"]["image"], "bird:v2.20.1-m104");
    assert_eq!(
        nodes["rtr"]["image"],
        "pierky/arouteserver@sha256:1e65330ac82821004912d0fce2e2fcbe93ffd4ebbe100028c139c24e8c9142d8"
    );
    let rtr_binds: Vec<_> = nodes["rtr"]["binds"]
        .as_sequence()
        .unwrap()
        .iter()
        .filter_map(serde_yaml::Value::as_str)
        .collect();
    assert!(
        rtr_binds
            .iter()
            .any(|bind| bind.ends_with(":/opt/rtr-v2-server.py:ro")),
        "M104 rtr node must mount rtr-v2-server.py"
    );
    assert!(
        rtr_binds
            .iter()
            .any(|bind| bind.ends_with(":/opt/rtr-records.json:ro")),
        "M104 rtr node must mount the ASPA records"
    );
    for member in ["member1", "member2", "member3"] {
        assert_eq!(
            nodes[member]["image"], "gobgp:v4.13.0-m104",
            "M104 {member} image drifted"
        );
        let binds: Vec<_> = nodes[member]["binds"]
            .as_sequence()
            .unwrap()
            .iter()
            .filter_map(serde_yaml::Value::as_str)
            .collect();
        assert_eq!(binds.len(), 1, "M104 {member} must have one read-only bind");
        assert!(binds[0].ends_with(":/config/gobgp.toml:ro"));
        assert!(binds[0].contains(&format!("gobgp-m90-{member}.toml")));
    }

    let script_path = interop_path("scripts/test-m104-arouteserver-current-rs-differential.sh");
    let script = fs::read_to_string(&script_path).expect("read M104 driver");
    for required in [
        "M104_BASE_SHA=\"350eb813b7a2a71ccfae2084d033253e96419cea\"",
        "ARS_MANIFEST_DIGEST=\"sha256:ba0e9c0b541c63acf0765a08fd2e09c2bba9dc64af1f5bbdce7819e8d1c34d66\"",
        "ARS_IMAGE=\"pierky/arouteserver@$ARS_MANIFEST_DIGEST\"",
        "sha256:4a08ef740f00a119f5897b0f834da9ff172a282c93d47fdff636c3b50c9aec93",
        "ARS_VERSION=\"1.23.2\"",
        "ARS_TAG_COMMIT=\"85f24252564822556bd93cb9eba1f73d1e8268ea\"",
        "BIRD_IMAGE=\"bird:v2.20.1-m104\"",
        "BIRD_VERSION=\"BIRD version 2.20.1\"",
        "BIRD_TARGET_VERSION=\"2.16\"",
        "GOBGP_IMAGE=\"gobgp:v4.13.0-m104\"",
        "637df98f6cfb10cc9f9a36cf031b22e706ba9ba2def0aee1808fc469fd51e30a",
        "201c6ab1fabc94a2d4fa9851b1fc5f6d8b9040e597658d6ca62530bc43601765",
        "--target-version \"$BIRD_TARGET_VERSION\"",
        "bird -p -c /etc/bird/bird.conf",
        "reject-irrdb-prefix-filtered",
        "require_equal \"$pass\" 74",
        "require_equal \"$fail\" 0",
        "local exit_code=$? topo_file",
        "return \"$exit_code\"",
        "--self-test-offline-contract",
        "--preflight-arouteserver-image",
        "docker buildx imagetools inspect --raw \"$ARS_IMAGE\"",
        "ARouteServer registry config digest",
        "ARouteServer containerd descriptor digest",
        "ARouteServer containerd descriptor digest is missing",
    ] {
        assert!(script.contains(required), "M104 driver lost `{required}`");
    }
    for forbidden in ["M90_ARS_IMAGE", "M90_BIRD_TARGET_VERSION", "2.0.11"] {
        assert!(
            !script.contains(forbidden),
            "M104 driver regained historical override `{forbidden}`"
        );
    }
    for destructive_fixture in [
        "classic",
        "containerd",
        "swapped",
        "wrong_manifest",
        "ambiguous",
        "unrelated",
        "missing_descriptor",
        "missing_repo",
        "wrong_id",
        "wrong_config",
        "missing_config",
    ] {
        assert!(
            script.contains(destructive_fixture),
            "M104 identity self-test lost {destructive_fixture} representation"
        );
    }

    let main = script
        .split_once("main() {")
        .unwrap()
        .1
        .split_once("\n}\n\ncase \"$SELF_TEST_MODE\"")
        .unwrap()
        .0;
    let inputs = main.find("preflight_m104_inputs").unwrap();
    let identities = main.find("preflight_runtime_identities").unwrap();
    let bird_render = main.find("render_bird_config").unwrap();
    let rust_render = main.find("render_rustbgpd_config").unwrap();
    let start = main.find("start_daemons").unwrap();
    assert!(
        inputs < identities
            && identities < bird_render
            && bird_render < rust_render
            && rust_render < start,
        "M104 must freeze inputs and identities before render and daemon start"
    );

    let workflow =
        fs::read_to_string(repo_path(".github/workflows/interop.yml")).expect("read workflow");
    // A job runs from its header to the next line indented by exactly two
    // spaces: the next job or a comment above it.
    let job = |name: &str| {
        let (_, rest) = workflow
            .split_once(&format!("\n  {name}:\n"))
            .unwrap_or_else(|| panic!("interop workflow has a {name} job"));
        let end = rest
            .match_indices("\n  ")
            .map(|(index, _)| index)
            .find(|index| !rest[index + 3..].starts_with([' ', '\n']))
            .unwrap_or(rest.len());
        &rest[..end]
    };
    let m104 = job("m104");
    // The M90 context proof needs no lab image, so it runs in its own job
    // beside the primer; the Interop aggregate requires both jobs.
    let proof = job("ars_context_proof");
    let context = proof
        .find("Run immutable M90 context proof (exact 23/23)")
        .unwrap();
    let protobuf = proof
        .find("uses: ./.github/actions/install-protobuf")
        .unwrap();
    assert!(
        protobuf < context,
        "the M90 context proof job must install protoc before the proof"
    );
    for required in [
        "if: needs.classify_changes.outputs.run_labs == 'true'",
        "output=$(bash tests/interop/m90-differential/prove-context-ingestion.sh)",
        "grep -Fq 'PROOF PASS: 23 checks' <<<\"$output\"",
    ] {
        assert!(
            proof.contains(required),
            "M90 context proof job lost `{required}`"
        );
    }
    assert!(
        !m104.contains("prove-context-ingestion.sh"),
        "the M90 context proof must run once, in its own job"
    );
    m104.find("Run M104 (single-attempt current-daemon differential)")
        .unwrap();
    for required in [
        "needs: [prime_dev_image]",
        "uses: ./.github/actions/stage-bird3-artifact",
        "uses: ./.github/actions/stage-gobgp-artifact",
        "M104_EXPECTED_GIT_SHA: ${{ github.sha }}",
        "max_attempts: \"1\"",
        "--preflight-arouteserver-image",
    ] {
        assert!(m104.contains(required), "M104 workflow lost `{required}`");
    }
    let pull = m104.find("docker pull \"$AROUTESERVER_IMAGE\"").unwrap();
    let identity = m104.find("--preflight-arouteserver-image").unwrap();
    let package = m104.find("importlib.metadata.version").unwrap();
    assert!(
        pull < identity && identity < package,
        "M104 must validate local manifest/config identity after pull and before package use"
    );
    assert!(
        !m104.contains("docker image inspect -f '{{.Id}}' \"$AROUTESERVER_IMAGE\""),
        "M104 workflow must not conflate a store-dependent local ID with the config digest"
    );

    let output = Command::new("bash")
        .arg(&script_path)
        .arg("--self-test-offline-contract")
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()
        .expect("run M104 offline contract self-test");
    assert!(
        output.status.success(),
        "M104 offline self-test failed\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    // Second leg: ARouteServer 1.27.0 blackhole client_community differential.
    for required in [
        "ARS_127_MANIFEST_DIGEST=\"sha256:1e65330ac82821004912d0fce2e2fcbe93ffd4ebbe100028c139c24e8c9142d8\"",
        "ARS_127_IMAGE=\"pierky/arouteserver@$ARS_127_MANIFEST_DIGEST\"",
        "ARS_127_CONFIG_DIGEST=\"sha256:f50b6ada96a9b5022201727ea6b6a4d54297bd180cb5b62f367730930065ef8c\"",
        "ARS_127_VERSION=\"1.27.0\"",
        "--preflight-arouteserver-1-27-image",
        "--leg-1-27",
        "--leg-aspa",
        "--red-proof-aspa-reject",
        "RTR_RECORDS_JSON=/opt/rtr-records.json",
        "--red-proof-drop-client-community",
        "require_equal \"$pass\" 46",
    ] {
        assert!(
            script.contains(required),
            "M104 1.27.0 leg lost `{required}`"
        );
    }
    for required in [
        "AROUTESERVER_127_IMAGE: pierky/arouteserver@sha256:1e65330ac82821004912d0fce2e2fcbe93ffd4ebbe100028c139c24e8c9142d8",
        "AROUTESERVER_127_CONFIG: sha256:f50b6ada96a9b5022201727ea6b6a4d54297bd180cb5b62f367730930065ef8c",
        "--preflight-arouteserver-1-27-image",
        "Run M104 1.27.0 leg (single-attempt client_community differential)",
        "M104_LEG: \"1.27\"",
        "label: M104-1.27",
        "Run M104 ASPA leg (single-attempt upstream ASPA differential)",
        "M104_LEG: \"aspa\"",
        "label: M104-ASPA",
    ] {
        assert!(
            m104.contains(required),
            "M104 workflow leg lost `{required}`"
        );
    }
    for file in ["general.yml", "clients.yml", "bgpq4-stub.sh"] {
        let path = interop_path(&format!(
            "m104-arouteserver-current-rs-differential/site-1.27/{file}"
        ));
        assert!(
            path.is_file(),
            "missing M104 1.27.0 site file {}",
            path.display()
        );
    }
    for file in [
        "general.yml",
        "clients.yml",
        "bgpq4-stub.sh",
        "rpki_rtr_config.local",
        "rtr-records.json",
        "announcements.json",
    ] {
        let path = interop_path(&format!(
            "m104-arouteserver-current-rs-differential/site-aspa/{file}"
        ));
        assert!(
            path.is_file(),
            "missing M104 ASPA site file {}",
            path.display()
        );
    }
}

#[test]
fn m83_eor_order_rejects_same_frame_reversal() {
    // Destructive red proof: replacing tuple order with frame-only order makes
    // the script's reversed same-frame fixture pass and this test fail.
    // Capture growth also rejects an older valid OPEN and incomplete snapshots;
    // removing the bounce timestamp fence makes readiness pass too early.
    let script = interop_path("scripts/test-m83-routeserver-multistack.sh");
    let output = Command::new("bash")
        .arg(&script)
        .arg("--self-test-eor-order")
        .output()
        .unwrap_or_else(|error| panic!("run {}: {error}", script.display()));
    assert!(
        output.status.success(),
        "{} --self-test-eor-order failed\nstdout:\n{}\nstderr:\n{}",
        script.display(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn m83_reload_continuity_rejects_a_dropped_peer() {
    // Destructive red proof: replacing the production continuity oracle with
    // the former nonzero-and-unchanged connectionsEstablished predicate makes
    // the script's dropped-not-reconnected fixture pass and this test fail.
    let script = interop_path("scripts/test-m83-routeserver-multistack.sh");
    let output = Command::new("bash")
        .arg(&script)
        .arg("--self-test-session-continuity")
        .output()
        .unwrap_or_else(|error| panic!("run {}: {error}", script.display()));
    assert!(
        output.status.success(),
        "{} --self-test-session-continuity failed\nstdout:\n{}\nstderr:\n{}",
        script.display(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn m83_gobgp_readiness_is_structured_and_exact() {
    let script = interop_path("scripts/test-m83-routeserver-multistack.sh");
    let output = Command::new("bash")
        .arg(&script)
        .arg("--self-test-gobgp-readiness")
        .output()
        .unwrap_or_else(|error| panic!("run {}: {error}", script.display()));
    assert!(
        output.status.success(),
        "{} --self-test-gobgp-readiness failed\nstdout:\n{}\nstderr:\n{}",
        script.display(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    let source = fs::read_to_string(&script).expect("read M83 script");
    let wait = source
        .split_once("wait_gobgp_established() {")
        .and_then(|(_, remainder)| remainder.split_once("# Poll until").map(|(body, _)| body))
        .expect("M83 GoBGP wait helper has a bounded source section");
    assert!(wait.contains("gobgp_neighbor_established \"$RS_GOBGP_ADDR\""));
    for forbidden in ["grep", "awk", "$4 ==", "BGP state =", "state = ESTABLISHED"] {
        assert!(
            !wait.contains(forbidden),
            "structured wait contains `{forbidden}`"
        );
    }
    assert!(source.contains("docker exec \"$GOBGP\" gobgp --json neighbor \"$peer\""));
}

#[test]
fn m83_term_preserves_failure_artifacts_and_exits_nonzero() {
    // Destructive red proof: routing TERM through the EXIT-status handler
    // makes the subprocess observe status 0 and no copied sentinel, so this
    // self-test exits nonzero.
    let script = interop_path("scripts/test-m83-routeserver-multistack.sh");
    let output = Command::new("bash")
        .arg(&script)
        .arg("--self-test-signal-artifacts")
        .output()
        .unwrap_or_else(|error| panic!("run {}: {error}", script.display()));
    assert!(
        output.status.success(),
        "{} --self-test-signal-artifacts failed\nstdout:\n{}\nstderr:\n{}",
        script.display(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn m83_capture_and_reload_receipts_cannot_become_no_ops() {
    // Destructive red proof: deleting the /proc signal, pcap validation, live
    // LP mutation, or generation probe makes the matching source fence fail.
    let script = interop_path("scripts/test-m83-routeserver-multistack.sh");
    let source = fs::read_to_string(&script)
        .unwrap_or_else(|error| panic!("read {}: {error}", script.display()));

    for required in [
        "/proc/[0-9]*/comm",
        "kill -INT \"$capture_pid\"",
        "test -s \"$M83_CAPTURE_PATH\"",
        "tshark -r \"$M83_CAPTURE_PATH\" -c 1",
    ] {
        assert!(
            source.contains(required),
            "{} must retain receipt guard `{required}`",
            script.display()
        );
    }
    let main = source.split_once("main() {").expect("M83 main").1;
    let bounce = main.find("bounce_bird_session").expect("final bounce");
    let complete = main
        .find("wait_final_capture_complete")
        .expect("capture completeness wait");
    let stop = main.find("stop_capture").expect("closed capture proof");
    let wire = main.find("assert_wire").expect("final wire assertions");
    assert!(
        bounce < complete && complete < stop && stop < wire,
        "M83 must capture the latest bounce before stopping and checking the file"
    );

    let stop_capture = source
        .split_once("stop_capture() {")
        .and_then(|(_, remainder)| remainder.split_once("start_bird() {").map(|(body, _)| body))
        .expect("M83 capture stop function has a bounded source section");
    let exact_one = stop_capture
        .find("[ \"$found\" -eq 1 ]")
        .expect("capture stop must require exactly one tshark");
    let signal = stop_capture
        .find("kill -INT \"$capture_pid\"")
        .expect("capture stop must signal the selected tshark");
    // Load-bearing ordering proof: moving the signal back into the scan, before
    // exact-one validation, makes this assertion red and can kill unrelated
    // captures before the receipt notices the ambiguity.
    assert!(
        exact_one < signal,
        "M83 must validate exactly one tshark before signaling it"
    );

    let reload = source
        .split_once("assert_reload_stability() {")
        .and_then(|(_, remainder)| remainder.split_once("# Main").map(|(body, _)| body))
        .expect("M83 reload receipt function has a bounded source section");
    for required in [
        "s/^set_local_pref = 100$/set_local_pref = 110/",
        "100.67.0.0/24",
        ".policy_generation",
        "state_before=$(rs_neighbor_state \"$FRR_ADDR\")",
        "state_after=$(rs_neighbor_state \"$FRR_ADDR\")",
        "check_session_continuity",
    ] {
        assert!(
            reload.contains(required),
            "{} must retain receipt guard `{required}`",
            script.display()
        );
    }
    assert!(
        !source.contains("pkill"),
        "{} must not depend on procps or broad process signaling",
        script.display()
    );
}

#[test]
fn vrf_neighbor_withdrawal_requires_two_successful_empty_route_dumps() {
    let source = fs::read_to_string(interop_path("scripts/lab-vrf-neighbors.sh")).unwrap();
    let output = Command::new("bash")
        .args([
            "-c",
            r#"
set -euo pipefail
eval "$ROUTES"
eval "$NO_ROUTES"
rb() { "$@"; }
ip() {
    local family=v4
    if [[ $1 == -6 ]]; then family=v6; shift; fi
    [[ $* == 'route show table 1001 proto bgp' ]] || return 2
    if [[ $family == "$failed" ]]; then return 1; fi
    if [[ $family == "$present" ]]; then echo 'a remaining route'; fi
}
failed=none present=none
no_routes 1001
for family in v4 v6; do
    failed=$family present=none
    if no_routes 1001; then exit 1; fi
    failed=none present=$family
    if no_routes 1001; then exit 1; fi
done
"#,
        ])
        .env("ROUTES", extract_shell_function(&source, "routes"))
        .env("NO_ROUTES", extract_shell_function(&source, "no_routes"))
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn vrf_neighbor_recovery_and_removal_require_table_specific_evidence() {
    let source = fs::read_to_string(interop_path("scripts/lab-vrf-neighbors.sh")).unwrap();
    let helpers = [
        "established",
        "recovered",
        "no_neighbors",
        "no_blue",
        "blue_up",
    ]
    .map(|name| extract_shell_function(&source, name))
    .join("\n");
    let output = Command::new("bash")
        .args([
            "-c",
            r#"
set -euo pipefail
eval "$HELPERS"
errors=0
reject() {
    if "$@"; then echo "false pass: $* ($case)" >&2; errors=$((errors+1)); fi
}
all_routes() { return 0; } # kernel routes survived the crash
metric() {
    local prefix addr
    for prefix in '' vrf=blue/ vrf=red/; do
        for addr in 192.0.2.2 fd00:2::2; do
            [[ $prefix$addr == "$case" ]] || printf 'bgp_peer_session_established{peer="%s%s"} 1\n' "$prefix" "$addr"
        done
    done
}
case=none; recovered
for case in 192.0.2.2 fd00:2::2 vrf=blue/192.0.2.2 vrf=red/fd00:2::2; do reject recovered; done
rbgp() {
    echo red
    if [[ $case == "$1" ]]; then return 124; fi
    if [[ $case == blue ]]; then echo blue; fi
}
case=none; no_blue; no_neighbors
for case in vrf neighbor blue; do reject no_blue; done
for case in neighbor blue; do reject no_neighbors; done
rb() {
    echo '0 0 192.0.2.1:179 192.0.2.2:40000'
    echo '0 0 192.0.2.1%vrf-red:179 192.0.2.2:40001'
    echo '0 0 192.0.2.1%vrf-blue:40002 192.0.2.2:1790'
}
case=outbound
reject blue_up 192.0.2.2 ':179 '
blue_up 192.0.2.2 ':1790$'
exit "$errors"
"#,
        ])
        .env("HELPERS", helpers)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}
