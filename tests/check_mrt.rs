//! Real-binary contract for `rustbgpd --check-mrt`: exit codes, text, JSON,
//! and that a result with something undecided never looks clean.
//!
//! The fixtures were recorded by BIRD 2.19.3 and 3.3.3 with
//! `mrtdump protocols { messages }` while four scripted members on loopback
//! resent their routes.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use serde_json::Value;

const HEAD: &str = r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179
runtime_state_dir = "/nonexistent/rustbgpd-check-mrt"

[global.telemetry]
log_format = "json"

[global.telemetry.grpc_uds]
enabled = true
path = "/nonexistent/rustbgpd-check-mrt/grpc.sock"
mode = 0o600
principal = "operator"

[security.grpc]
enforcement = "tier"

[security.grpc.roles]
operator = "operator"

[policy.definitions.member-import]
default_action = "permit"

[[policy.definitions.member-import.statements]]
action = "deny"
match_community = ["65002:666"]

[policy.definitions.valid-only]
default_action = "permit"

[[policy.definitions.valid-only.statements]]
action = "deny"
match_rpki_validation = "invalid"

[[policy.definitions.valid-only.statements]]
action = "deny"
match_aspa_validation = "invalid"
"#;

const MEMBERS: &str = r#"
[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002
families = ["ipv4_unicast", "ipv6_unicast"]
route_server_client = true
next_hop_ownership = "strict_peer"
import_policy_chain = ["member-import"]

[[neighbors]]
address = "10.0.0.3"
remote_asn = 65003
import_policy_chain = ["member-import"]

[[neighbors]]
address = "10.0.0.4"
remote_asn = 65004
import_policy_chain = ["member-import"]

[neighbors.add_path]
receive = true
"#;

struct Lab {
    dir: tempfile::TempDir,
    config: PathBuf,
}

fn lab(neighbors: &str) -> Lab {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config.toml");
    std::fs::write(&config, format!("{HEAD}{neighbors}")).unwrap();
    Lab { dir, config }
}

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_rustbgpd"))
        .args(args)
        .output()
        .expect("run rustbgpd")
}

impl Lab {
    fn check(&self, file: &Path, json: bool) -> Output {
        let mut args = vec!["--check-mrt", file.to_str().unwrap()];
        if json {
            args.push("--json");
        }
        args.push(self.config.to_str().unwrap());
        run(&args)
    }

    fn json(&self, file: &Path) -> Value {
        let output = self.check(file, true);
        assert_eq!(output.status.code(), Some(0), "{output:?}");
        serde_json::from_slice(&output.stdout).expect("one JSON document")
    }

    fn write(&self, records: &[Vec<u8>]) -> PathBuf {
        let path = self.dir.path().join("messages.mrt");
        std::fs::write(&path, records.concat()).unwrap();
        path
    }
}

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/mrt")
        .join(name)
}

/// A `BGP4MP_MESSAGE_AS4` (4) or state change (5) record from 10.0.0.`host`.
fn record(subtype: u8, host: u8, asn: u32, body: &[u8]) -> Vec<u8> {
    let len = u32::try_from(20 + body.len()).unwrap();
    [
        &[0, 0, 0, 0, 0, 16, 0, subtype][..],
        &len.to_be_bytes(),
        &asn.to_be_bytes(),
        &65001u32.to_be_bytes(),
        &[0, 0, 0, 1, 10, 0, 0, host, 10, 0, 0, 1],
        body,
    ]
    .concat()
}

fn message(kind: u8, body: &[u8]) -> Vec<u8> {
    let len = u8::try_from(19 + body.len()).unwrap();
    [&[0xff; 16][..], &[0, len, kind], body].concat()
}

/// An UPDATE from 10.0.0.`host` announcing 198.51.100.`route`/32.
fn announce(host: u8, asn: u16, route: u8) -> Vec<u8> {
    let [high, low] = asn.to_be_bytes();
    let mut body = vec![0, 0, 0, 20, 0x40, 1, 1, 0];
    body.extend([0x40, 2, 6, 2, 1, 0, 0, high, low]);
    body.extend([0x40, 3, 4, 10, 0, 0, host]);
    body.extend([32, 198, 51, 100, route]);
    record(4, host, asn.into(), &message(2, &body))
}

fn withdraw(host: u8, asn: u32, route: u8) -> Vec<u8> {
    let body = [0, 5, 32, 198, 51, 100, route, 0, 0];
    record(4, host, asn, &message(2, &body))
}

fn counts(neighbor: &Value) -> (u64, u64) {
    let count = |key: &str| neighbor[key].as_u64().unwrap();
    (count("accepted"), count("rejected"))
}

fn notes(neighbor: &Value) -> String {
    neighbor["notes"].to_string()
}

#[test]
fn bird_recordings_give_the_same_verdicts_with_reasons() {
    let lab = lab(MEMBERS);
    let v2 = lab.json(&fixture("bird-2.19.3-messages.mrt"));
    let v3 = lab.json(&fixture("bird-3.3.3-messages.mrt"));
    for report in [&v2, &v3] {
        assert_eq!(report["schema"], "rustbgpd-check-mrt/1");
        assert_eq!(report["input"], "messages");
        assert_eq!(report["assumptions"].as_array().unwrap().len(), 3);
        let member = &report["neighbors"][0];
        assert_eq!(member["address"], "10.0.0.2");
        assert_eq!(member["status"], "evaluated");
        assert_eq!(member["updates"], 22);
        assert_eq!(counts(member), (2, 7), "{member:#}");
        let reasons: Vec<_> = (member["reasons"].as_array().unwrap().iter())
            .map(|reason| (reason["reason"].as_str().unwrap(), &reason["count"]))
            .collect();
        assert_eq!(
            reasons,
            [
                ("as_path_loop", &1.into()),
                ("next_hop_ownership", &2.into()),
                ("next_hop_ownership", &1.into()),
                ("policy_reject", &1.into()),
                ("treat_as_withdraw", &2.into()),
            ]
        );
        assert_eq!(member["reasons"][3]["detail"], "member-import");
        assert_eq!(member["reasons"][3]["examples"][0], "198.51.101.0/24");
        // Two paths for one prefix, recorded with path IDs.
        assert_eq!(counts(&report["neighbors"][2]), (2, 0));
        // This member has no route refresh, so nothing was recorded.
        assert_eq!(report["neighbors"][1]["status"], "no_updates");
    }
    // The fourth member is not in this config. BIRD 2 recorded nothing for
    // it: with `import table on` it does not ask the member again.
    assert_eq!(v2["unmatched_peers"], serde_json::json!([]));
    let unmatched = &v3["unmatched_peers"][0];
    assert_eq!(unmatched["address"], "10.0.0.5");
    assert_eq!(unmatched["in_dynamic_range"], false);
}

#[test]
fn text_report_names_reasons_assumptions_and_unmatched_peers() {
    let output = lab(MEMBERS).check(&fixture("bird-3.3.3-messages.mrt"), false);
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let text = String::from_utf8(output.stdout).unwrap();
    for expected in [
        "10.0.0.2: 2 accepted, 7 rejected, from 22 UPDATEs\n",
        "      1  policy_reject member-import ",
        "10.0.0.5 AS65005: ",
        "Each member offers the capabilities and role that its neighbor entry offers.",
        "The file cannot prove that it holds every route",
        "Counts are the state at the end of the file",
        "Not checked: RPKI and ASPA state, prefix limits,",
        "Accepted does not mean announced to anyone.",
    ] {
        assert!(text.contains(expected), "missing {expected:?}:\n{text}");
    }
}

/// The last UPDATE per prefix counts, and a session end removes its routes
/// whether the file shows a NOTIFICATION, a state change or a new OPEN.
#[test]
fn later_withdrawals_and_session_ends_remove_routes() {
    let lab = lab(MEMBERS);
    let mut records = vec![
        announce(2, 65002, 1),
        announce(2, 65002, 1),
        announce(2, 65002, 2),
        withdraw(2, 65002, 2),
    ];
    let member = lab.json(&lab.write(&records))["neighbors"][0].clone();
    assert_eq!(counts(&member), (1, 0));
    assert_eq!(
        (&member["updates"], &member["status"]),
        (&4.into(), &"evaluated".into())
    );

    for end in [
        record(4, 2, 65002, &message(3, &[6, 2])),
        record(4, 2, 65002, &message(1, &[0; 10])),
        record(5, 2, 65002, &[0, 6, 0, 1]),
    ] {
        records.truncate(4);
        records.extend([end, announce(2, 65002, 3)]);
        let member = lab.json(&lab.write(&records))["neighbors"][0].clone();
        assert_eq!(counts(&member), (1, 0), "stale route kept: {member:#}");
        assert_eq!(member["session_ends"], 1);
        assert_eq!(member["status"], "partial");
        assert!(notes(&member).contains("session ends in the recording: 1;"));
    }
}

/// Two recordings joined into one file, the second with another AS.
#[test]
fn another_as_for_the_same_address_is_another_session() {
    let lab = lab(&MEMBERS.replacen("remote_asn = 65002", "remote_asn = \"external\"", 1));
    let file = lab.write(&[announce(2, 65002, 1), announce(2, 65003, 2)]);
    let member = lab.json(&file)["neighbors"][0].clone();
    assert_eq!(counts(&member), (1, 0), "{member:#}");
    assert_eq!(member["session_ends"], 1);
    assert_eq!(member["status"], "partial");
}

#[test]
fn what_the_check_cannot_decide_is_noted_per_neighbor() {
    let lab = lab(r#"
[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002
families = ["ipv4_unicast", "l2vpn_evpn"]
max_prefixes = 1
import_policy_chain = ["valid-only"]

[[neighbors]]
address = "10.0.0.3"
remote_asn = 64999
import_policy_chain = ["member-import"]

[[neighbors]]
address = "10.0.0.4"
remote_asn = 65004
families = ["ipv6_unicast"]
import_policy_chain = ["member-import"]

[[neighbors]]
address = "10.0.0.6"
remote_asn = 65006
import_policy_chain = ["member-import"]

[peer_groups.fabric]

[[dynamic_neighbors]]
prefix = "10.0.0.0/28"
peer_group = "fabric"
remote_asn = 65005
"#);
    let file = lab.write(&[
        announce(2, 65002, 1),
        announce(2, 65002, 2),
        announce(3, 65003, 1),
        announce(4, 65004, 1),
        announce(5, 65005, 1),
    ]);
    let report = lab.json(&file);
    let [limited, wrong_as, wrong_family, silent] =
        report["neighbors"].as_array().unwrap().as_slice()
    else {
        panic!("{report:#}");
    };
    // The limit of one prefix is not applied, and both routes count.
    assert_eq!(counts(limited), (2, 0));
    assert_eq!(limited["status"], "partial");
    for expected in [
        "RPKI state",
        "ASPA state",
        "prefix limits",
        "other configured families",
    ] {
        assert!(notes(limited).contains(expected), "{expected}: {limited:#}");
    }
    assert_eq!(wrong_as["status"], "not_evaluated");
    assert_eq!(wrong_as["refused"]["peer_asn"], 65003);
    assert!(notes(wrong_as).contains("Bad Peer AS"), "{wrong_as:#}");
    assert_eq!(wrong_family["status"], "partial");
    assert_eq!(counts(wrong_family), (0, 0));
    assert!(notes(wrong_family).contains("1 announcements ignored"));
    assert_eq!(silent["status"], "no_updates");
    assert_eq!(report["unmatched_peers"][0]["in_dynamic_range"], true);

    let text = String::from_utf8(lab.check(&file, false).stdout).unwrap();
    for expected in [
        "10.0.0.2: 2 accepted, 0 rejected, from 2 UPDATEs (PARTIAL, see notes)",
        "10.0.0.3: NOT EVALUATED",
        "10.0.0.6: no UPDATE recorded",
        "10.0.0.5 AS65005: 1 UPDATEs, in a dynamic neighbor range",
    ] {
        assert!(text.contains(expected), "missing {expected:?}:\n{text}");
    }
}

/// An UPDATE that ends the session drops the earlier routes and is named.
#[test]
fn a_session_resetting_update_is_reported() {
    let lab = lab(MEMBERS);
    // The withdrawn-routes length runs past the message.
    let broken = record(4, 2, 65002, &message(2, &[0, 200, 0, 0]));
    let file = lab.write(&[announce(2, 65002, 1), broken, announce(2, 65002, 2)]);
    let member = lab.json(&file)["neighbors"][0].clone();
    assert_eq!(counts(&member), (1, 0), "{member:#}");
    assert_eq!(member["status"], "partial");
    assert_eq!(member["would_reset"]["updates"], 1);
    assert_eq!(member["would_reset"]["first_record"], 2);
}

#[test]
fn a_file_without_a_usable_result_exits_2() {
    let lab = lab(MEMBERS);
    let good = announce(2, 65002, 1);
    let cut = good[..good.len() - 1].to_vec();
    for (name, records, stdout, diagnostic) in [
        (
            "empty",
            vec![],
            true,
            "no UPDATE from a configured neighbor",
        ),
        (
            "only others",
            vec![announce(9, 65009, 1)],
            true,
            "no UPDATE from",
        ),
        (
            "truncated",
            vec![good.clone(), cut],
            false,
            "record 2: truncated",
        ),
        (
            "not MRT",
            vec![b"not an MRT file at all".to_vec()],
            false,
            "record 1: ",
        ),
    ] {
        let output = lab.check(&lab.write(&records), true);
        assert_eq!(output.status.code(), Some(2), "{name}: {output:?}");
        assert_eq!(!output.stdout.is_empty(), stdout, "{name}: {output:?}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains(diagnostic), "{name}: {stderr}");
    }
    let missing = lab.check(Path::new("/nonexistent/messages.mrt"), false);
    assert_eq!(missing.status.code(), Some(2), "{missing:?}");
}

#[test]
fn a_rejected_config_exits_1_and_a_bad_invocation_2() {
    let bad = lab("[[neighbors]]\naddress = \"nonsense\"\nremote_asn = 1\n");
    let output = bad.check(&fixture("bird-2.19.3-messages.mrt"), false);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    for args in [
        &["--check-mrt"][..],
        &["--check-mrt", "--json"],
        &["--check-mrt", "a", "--check-mrt", "b"],
        &["--check-mrt", "a", "--check"],
        &["--check-mrt", "a", "--diff", "b"],
        &["--check-mrt", "a", "--runtime-state-dir", "b"],
        &["--check-mrt", "a", "--dump-config-schema"],
        &["--check-mrt", "a", "--init-config", "lab"],
    ] {
        let output = run(args);
        assert_eq!(output.status.code(), Some(2), "{args:?}: {output:?}");
        assert!(output.stdout.is_empty(), "{args:?}: {output:?}");
    }
}
