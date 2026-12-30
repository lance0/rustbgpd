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
    let len = u16::try_from(19 + body.len()).unwrap();
    [&[0xff; 16][..], &len.to_be_bytes(), &[kind], body].concat()
}

/// The body of an UPDATE with `path`, any `other` attributes, and `nlri`.
fn body(path: &[u32], other: &[u8], nlri: &[u8]) -> Vec<u8> {
    let mut attributes = vec![0x40, 1, 1, 0];
    let hops = u8::try_from(path.len()).unwrap();
    attributes.extend([0x40, 2, 2 + 4 * hops, 2, hops]);
    attributes.extend(path.iter().flat_map(|asn| asn.to_be_bytes()));
    attributes.extend(other);
    let len = u16::try_from(attributes.len()).unwrap().to_be_bytes();
    [&[0, 0][..], &len, &attributes, nlri].concat()
}

fn next_hop(host: u8) -> [u8; 7] {
    [0x40, 3, 4, 10, 0, 0, host]
}

/// An UPDATE from 10.0.0.`host` announcing 198.51.100.`route`/32.
fn announce(host: u8, asn: u32, route: u8) -> Vec<u8> {
    let nlri = [32, 198, 51, 100, route];
    let body = body(&[asn], &next_hop(host), &nlri);
    record(4, host, asn, &message(2, &body))
}

/// 198.51.100.7/32 from the Add-Path member 10.0.0.4, once per path ID.
fn announce_paths(ids: &[u32]) -> Vec<u8> {
    let nlri: Vec<u8> = (ids.iter())
        .flat_map(|id| [&id.to_be_bytes()[..], &[32, 198, 51, 100, 7]].concat())
        .collect();
    let body = body(&[65004], &next_hop(4), &nlri);
    record(9, 4, 65004, &message(2, &body))
}

/// An IPv6 unicast announcement of 2001:db8::/32 from 10.0.0.`host`.
fn announce_v6(host: u8, asn: u16) -> Vec<u8> {
    let mut reach = vec![0x80, 14, 26, 0, 2, 1, 16];
    reach.extend([0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, host]);
    reach.extend([0, 32, 0x20, 1, 0x0d, 0xb8]);
    record(
        4,
        host,
        asn.into(),
        &message(2, &body(&[asn.into()], &reach, &[])),
    )
}

/// End-of-RIB for IPv4 unicast.
fn end_of_rib(host: u8, asn: u32) -> Vec<u8> {
    record(4, host, asn, &message(2, &[0; 4]))
}

/// The OPEN of a member with enhanced route refresh.
fn open(host: u8, asn: u32, graceful_restart: bool) -> Vec<u8> {
    let [high, low] = u16::try_from(asn).unwrap_or(23456).to_be_bytes();
    let mut capabilities = vec![1, 4, 0, 1, 0, 1, 2, 0, 70, 0, 65, 4];
    capabilities.extend(asn.to_be_bytes());
    if graceful_restart {
        capabilities.extend([64, 6, 0, 120, 0, 1, 1, 0]);
    }
    let len = u8::try_from(capabilities.len()).unwrap();
    let mut body = vec![4, high, low, 0, 90, 10, 0, 0, host, len + 2, 2, len];
    body.extend(capabilities);
    record(4, host, asn, &message(1, &body))
}

/// Enhanced route refresh for IPv4 unicast: 1 begins it, 2 ends it.
fn refresh_marker(host: u8, asn: u32, subtype: u8) -> Vec<u8> {
    record(4, host, asn, &message(5, &[0, 1, subtype, 1]))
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
                // An IPv6 next hop on an IPv4 session, one with a link-local
                // companion.
                ("next_hop_ownership", &3.into()),
                ("policy_reject", &1.into()),
                ("treat_as_withdraw", &2.into()),
            ]
        );
        assert_eq!(member["reasons"][1]["detail"], "foreign_next_hop");
        assert_eq!(member["reasons"][2]["detail"], "member-import");
        assert_eq!(member["reasons"][2]["examples"][0], "198.51.101.0/24");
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

/// Whether path IDs are present is fixed per family and session: another
/// encoding in the same family is another session, in another family not.
#[test]
fn another_encoding_of_a_family_is_another_session() {
    let dual = MEMBERS.replace(
        "remote_asn = 65004",
        "remote_asn = 65004\nfamilies = [\"ipv4_unicast\", \"ipv6_unicast\"]",
    );
    let lab = lab(&dual);
    let file = lab.write(&[announce_paths(&[0]), withdraw(4, 65004, 7)]);
    let member = lab.json(&file)["neighbors"][2].clone();
    assert_eq!(counts(&member), (0, 0), "phantom route: {member:#}");
    assert_eq!(member["session_ends"], 1);
    assert_eq!(member["status"], "partial");

    let file = lab.write(&[
        announce_paths(&[1, 2]),
        announce_v6(4, 65004),
        announce_paths(&[3]),
    ]);
    let member = lab.json(&file)["neighbors"][2].clone();
    assert_eq!(counts(&member), (4, 0), "{member:#}");
    assert_eq!(member["session_ends"], 0);
    assert_eq!(member["status"], "evaluated");
}

/// Concatenated captures can switch AS width without changing the peer ASN.
#[test]
fn refresh_markers_respect_the_recorded_as_width() {
    let lab = lab(MEMBERS);
    for subtype in [1, 2] {
        let file = lab.write(&[announce(2, 65002, 1), refresh_marker(2, 65002, subtype)]);
        let member = &lab.json(&file)["neighbors"][0];
        assert_eq!(counts(member), (1, 0), "{member:#}");
        assert_eq!(member["session_ends"], 0);
        assert_eq!(notes(member).contains("route refresh began"), subtype == 1);

        // BGP4MP_MESSAGE (1) carries two-octet AS numbers.
        let marker = [
            &[0, 0, 0, 0, 0, 16, 0, 1, 0, 0, 0, 39][..],
            &65002u16.to_be_bytes(),
            &65001u16.to_be_bytes(),
            &[0, 0, 0, 1, 10, 0, 0, 2, 10, 0, 0, 1],
            &message(5, &[0, 1, subtype, 1]),
        ]
        .concat();
        // A marker can also separate a recorded OPEN from its first UPDATE.
        for (between, expected, status) in [
            (vec![refresh_marker(2, 65002, subtype)], 1, "evaluated"),
            (vec![marker.clone()], 0, "partial"),
            (
                vec![marker.clone(), refresh_marker(2, 65002, 2)],
                0,
                "partial",
            ),
        ] {
            let mut records = vec![open(2, 65002, true)];
            records.extend(between);
            records.extend([
                announce(2, 65002, 1),
                refresh_marker(2, 65002, 1),
                refresh_marker(2, 65002, 2),
            ]);
            let member = &lab.json(&lab.write(&records))["neighbors"][0];
            assert_eq!(counts(member), (expected, 0), "{member:#}");
            assert_eq!(member["status"], status);
            assert_eq!(member["session_ends"], 0);
        }
        let file = lab.write(&[announce(2, 65002, 1), marker]);
        let member = &lab.json(&file)["neighbors"][0];
        assert_eq!(counts(member), (0, 0), "marker {subtype}: {member:#}");
        assert_eq!(member["session_ends"], 1);
        assert_eq!(member["status"], "partial");
        assert!(!notes(member).contains("route refresh began"));
    }
}

/// A finished enhanced refresh removes what it did not repeat, accepted or
/// rejected.
#[test]
fn a_finished_refresh_removes_routes_it_did_not_repeat() {
    let lab = lab(MEMBERS);
    let foreign = |route: u8| {
        let body = body(&[65002], &next_hop(99), &[32, 198, 51, 100, route]);
        record(4, 2, 65002, &message(2, &body))
    };
    let mut records = vec![
        announce(2, 65002, 1),
        foreign(2),
        announce(2, 65002, 3),
        foreign(4),
        end_of_rib(2, 65002),
        refresh_marker(2, 65002, 1),
        announce(2, 65002, 3),
        foreign(4),
        announce(2, 65002, 5),
    ];
    // Not finished: the first two may or may not still exist.
    let member = lab.json(&lab.write(&records))["neighbors"][0].clone();
    assert_eq!(counts(&member), (3, 2), "{member:#}");
    assert_eq!(member["status"], "partial");
    assert!(notes(&member).contains("route refresh"), "{member:#}");

    records.push(refresh_marker(2, 65002, 2));
    let member = lab.json(&lab.write(&records))["neighbors"][0].clone();
    assert_eq!(counts(&member), (2, 1), "{member:#}");
    assert_eq!(member["updates"], 8);
    assert_eq!(member["status"], "evaluated");

    // The markers carry no path IDs, whatever the family's encoding.
    let file = lab.write(&[
        announce_paths(&[1, 2]),
        end_of_rib(4, 65004),
        refresh_marker(4, 65004, 1),
        announce_paths(&[2]),
        refresh_marker(4, 65004, 2),
    ]);
    let member = lab.json(&file)["neighbors"][2].clone();
    assert_eq!(counts(&member), (1, 0), "{member:#}");
    assert_eq!(member["status"], "evaluated");
}

/// A session ignores a refresh before End-of-RIB from a peer whose OPEN has
/// graceful restart (RFC 7313 section 4). Each OPEN counts for its session.
#[test]
fn a_refresh_before_end_of_rib_follows_the_recorded_open() {
    let lab = lab(MEMBERS);
    let session = |graceful_restart, eor| {
        let mut records = vec![open(2, 65002, graceful_restart), announce(2, 65002, 1)];
        if eor {
            records.push(end_of_rib(2, 65002));
        }
        records.extend([refresh_marker(2, 65002, 1), refresh_marker(2, 65002, 2)]);
        records
    };
    for (graceful_restart, eor, kept) in [(false, false, 0), (true, true, 0), (true, false, 1)] {
        let member = lab.json(&lab.write(&session(graceful_restart, eor)))["neighbors"][0].clone();
        assert_eq!(counts(&member), (kept, 0), "{graceful_restart} {eor}");
        assert_eq!(member["status"], "evaluated", "{member:#}");
        // The same session after one with the opposite OPEN.
        let mut records = session(!graceful_restart, false);
        records.extend(session(graceful_restart, eor));
        let member = lab.json(&lab.write(&records))["neighbors"][0].clone();
        assert_eq!(counts(&member), (kept, 0), "{graceful_restart} {eor}");
        assert_eq!(member["session_ends"], 1);
    }
}

/// An OPEN says nothing about a session with another AS at the same address.
/// Its own AS number counts, not the one of its record: that can be `AS_TRANS`
/// for a number over 65535, or 0 before the recorder has read the OPEN.
#[test]
fn a_recorded_open_counts_only_for_its_own_as() {
    const WIDE: u32 = 4_200_000_001;
    let lab = lab(&MEMBERS.replacen("remote_asn = 65002", "remote_asn = \"external\"", 1));
    let check = |open: Vec<u8>, marker: Option<u32>, asn| {
        let mut records = vec![open];
        records.extend(marker.map(|asn| refresh_marker(2, asn, 1)));
        records.extend([
            announce(2, asn, 1),
            refresh_marker(2, asn, 1),
            refresh_marker(2, asn, 2),
        ]);
        let member = lab.json(&lab.write(&records))["neighbors"][0].clone();
        (counts(&member).0, member["status"].to_string())
    };
    let unknown = (0, "\"partial\"".to_owned());
    for graceful_restart in [true, false] {
        let open = || open(2, 65002, graceful_restart);
        assert_eq!(check(open(), None, 65003), unknown);
        assert_eq!(check(open(), Some(65003), 65002), unknown);
        assert_eq!(check(open(), Some(23456), 65002), unknown);
    }
    let kept = (1, "\"evaluated\"".to_owned());
    for recorded in [WIDE, 23456, 0] {
        let mut open = open(2, WIDE, true);
        open[12..16].copy_from_slice(&recorded.to_be_bytes());
        for marker in [None, Some(WIDE), Some(23456)] {
            let result = check(open.clone(), marker, WIDE);
            assert_eq!(result, kept, "{recorded} {marker:?}");
        }
    }
}

/// Without the OPEN and an End-of-RIB, the file cannot say whether a session
/// would take the refresh. That matters only if the refresh removes a route:
/// a recording that starts with a refresh, as the how-to describes, does not.
#[test]
fn a_refresh_that_a_session_may_ignore_is_partial_if_it_removes_routes() {
    let lab = lab(MEMBERS);
    let refresh = |route| {
        [
            refresh_marker(2, 65002, 1),
            announce(2, 65002, route),
            refresh_marker(2, 65002, 2),
        ]
        .concat()
    };
    for ordinary in [
        vec![refresh(1)],
        vec![refresh(1), refresh(1)],
        vec![announce(2, 65002, 1), refresh(1)],
    ] {
        let member = lab.json(&lab.write(&ordinary))["neighbors"][0].clone();
        assert_eq!(counts(&member), (1, 0));
        assert_eq!(member["status"], "evaluated", "{member:#}");
    }
    let mut records = vec![announce(2, 65002, 1), refresh(2)];
    let member = lab.json(&lab.write(&records))["neighbors"][0].clone();
    assert_eq!(counts(&member), (1, 0));
    assert_eq!(member["status"], "partial", "{member:#}");
    assert!(notes(&member).contains("End-of-RIB"), "{member:#}");
    // After an End-of-RIB the answer is known.
    records.insert(1, end_of_rib(2, 65002));
    let member = lab.json(&lab.write(&records))["neighbors"][0].clone();
    assert_eq!(member["status"], "evaluated", "{member:#}");
}

/// A path the Add-Path limit withholds is in neither count.
#[test]
fn a_withheld_path_makes_the_result_partial() {
    let lab = lab(&MEMBERS.replace(
        "[neighbors.add_path]",
        "max_prefix_action = \"block\"\n[neighbors.add_path]\nreceive_max = 1",
    ));
    let file = lab.write(&[announce_paths(&[1, 2])]);
    let member = lab.json(&file)["neighbors"][2].clone();
    assert_eq!(counts(&member), (1, 0));
    assert_eq!(member["status"], "partial");
    assert!(notes(&member).contains("withheld"), "{member:#}");
}

/// Routes of a family without an entry are counted one by one, also when the
/// UPDATE fails an earlier check. Withdrawing one changes nothing.
#[test]
fn routes_of_an_unconfigured_family_are_counted() {
    let lab = lab(&MEMBERS.replace("[\"ipv4_unicast\", \"ipv6_unicast\"]", "[\"ipv6_unicast\"]"));
    let check = |body: &[u8]| {
        let file = lab.write(&[record(4, 2, 65002, &message(2, body))]);
        lab.json(&file)["neighbors"][0].clone()
    };
    let two = [32, 198, 51, 100, 1, 32, 198, 51, 100, 2];
    for path in [&[65002][..], &[65002, 65001]] {
        let member = check(&body(path, &next_hop(2), &two));
        assert_eq!(counts(&member), (0, 0));
        assert_eq!(member["status"], "partial", "{member:#}");
        assert!(notes(&member).contains("2 announcements ignored"));
    }
    let member = check(&[0, 5, 32, 198, 51, 100, 1, 0, 0]);
    assert_eq!(member["status"], "evaluated", "{member:#}");
}

#[test]
fn inherited_group_settings_and_role_apply() {
    let lab = lab(r#"
[policy.neighbor_sets.fabric]
peer_groups = ["fabric"]

[policy.definitions.by-group]
default_action = "permit"

[[policy.definitions.by-group.statements]]
action = "deny"
match_neighbor_set = "fabric"

[peer_groups.fabric]
route_server_client = true
role = "rs"
strict_role = true
import_policy_chain = ["by-group"]
next_hop_ownership = "strict_peer"

[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002
peer_group = "fabric"
"#);
    let update = |attributes: &[u8], route: u8| {
        let body = body(&[65002], attributes, &[32, 198, 51, 100, route]);
        record(4, 2, 65002, &message(2, &body))
    };
    let otc = [&next_hop(2)[..], &[0xc0, 35, 4, 0, 0, 0xfd, 0xea]].concat();
    let file = lab.write(&[
        announce(2, 65002, 1),
        update(&next_hop(99), 2),
        update(&otc, 3),
    ]);
    let member = lab.json(&file)["neighbors"][0].clone();
    assert_eq!(counts(&member), (0, 3), "{member:#}");
    let reasons: Vec<_> = (member["reasons"].as_array().unwrap().iter())
        .map(|reason| reason["reason"].as_str().unwrap())
        .collect();
    assert_eq!(
        reasons,
        ["next_hop_ownership", "otc_route_leak", "policy_reject"]
    );
}

#[test]
fn an_extended_message_and_an_ipv6_next_hop_for_ipv4_are_judged() {
    let lab = lab(MEMBERS);
    let nlri: Vec<u8> = (0..1000u16)
        .flat_map(|route| {
            let [high, low] = route.to_be_bytes();
            [32, 198, 51, high, low]
        })
        .collect();
    let long = body(&[65003], &next_hop(3), &nlri);
    let long = record(4, 3, 65003, &message(2, &long));
    let ipv6_next_hop = |host: u8| {
        let mut reach = vec![0x80, 14, 26, 0, 1, 1, 16];
        reach.extend([0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3]);
        reach.extend([0, 32, 198, 51, 100, 3]);
        let asn = 65000 + u32::from(host);
        record(4, host, asn, &message(2, &body(&[asn], &reach, &[])))
    };
    let report = lab.json(&lab.write(&[long.clone(), ipv6_next_hop(2)]));
    assert_eq!(counts(&report["neighbors"][1]), (1000, 0));
    let member = &report["neighbors"][0];
    assert_eq!(member["reasons"][0]["reason"], "next_hop_ownership");
    // Without IPv6 unicast there is no extended next hop either.
    let report = lab.json(&lab.write(&[long, ipv6_next_hop(3)]));
    let member = &report["neighbors"][1];
    assert_eq!(member["would_reset"]["first_record"], 2, "{member:#}");
}

/// A rejection from before the session end is gone too.
#[test]
fn our_own_as_is_rejected_and_forgotten_with_its_session() {
    let lab = lab(MEMBERS);
    let looping = body(&[65002, 65001], &next_hop(2), &[32, 198, 51, 100, 1]);
    let looping = record(4, 2, 65002, &message(2, &looping));
    let accepted = announce(2, 65002, 2);
    let file = lab.write(&[looping.clone(), accepted.clone()]);
    let member = lab.json(&file)["neighbors"][0].clone();
    assert_eq!(counts(&member), (1, 1), "{member:#}");
    assert_eq!(member["reasons"][0]["reason"], "as_path_loop");
    let end = record(5, 2, 65002, &[0, 6, 0, 1]);
    let file = lab.write(&[looping, end, accepted]);
    let member = lab.json(&file)["neighbors"][0].clone();
    assert_eq!(counts(&member), (1, 0), "{member:#}");
}

#[test]
fn scoped_peer_has_no_evaluable_address_match() {
    let lab = lab(&format!(
        r#"{MEMBERS}
[[neighbors]]
address = "fe80::1"
interface = "eth0"
remote_asn = 65006
families = ["ipv6_unicast"]
import_policy_chain = ["member-import"]
"#
    ));
    // IPv6 BGP4MP_MESSAGE_AS4. The recorder's interface 7 is not a local scope.
    let link_local = [
        &[0, 0, 0, 0, 0, 16, 0, 4, 0, 0, 0, 67][..],
        &65006u32.to_be_bytes(),
        &65001u32.to_be_bytes(),
        &[0, 7, 0, 2],
        &"fe80::1".parse::<std::net::Ipv6Addr>().unwrap().octets(),
        &"fe80::2".parse::<std::net::Ipv6Addr>().unwrap().octets(),
        &message(2, &[0; 4]),
    ]
    .concat();
    let only = lab.write(std::slice::from_ref(&link_local));
    for json in [false, true] {
        let output = lab.check(&only, json);
        assert_eq!(output.status.code(), Some(2));
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert!(
            stderr.contains("no configured neighbor was evaluated"),
            "{stderr}"
        );
    }
    let file = lab.write(&[announce(2, 65002, 1), link_local, announce(9, 65009, 2)]);
    let report = lab.json(&file);
    assert_eq!(counts(&report["neighbors"][0]), (1, 0));
    let scoped = &report["neighbors"][3];
    assert_eq!(scoped["address"], "fe80::1%eth0");
    assert_eq!(scoped["status"], "not_evaluated");
    assert_eq!(scoped["updates"], 0);
    assert_eq!(report["unmatched_peers"][0]["address"], "10.0.0.9");
    assert_eq!(report["unmatched_peers"][1]["address"], "fe80::1");
    let text = String::from_utf8(lab.check(&file, false).stdout).unwrap();
    assert!(
        text.contains("Recorded peers without an evaluable address match"),
        "{text}"
    );
    assert!(text.contains("fe80::1 AS65006: 1 UPDATEs"));
    assert!(text.contains("10.0.0.9 AS65009: 1 UPDATEs"));
}

#[test]
fn peers_without_an_entry_are_listed_by_address_and_as() {
    let lab = lab(MEMBERS);
    let file = lab.write(&[
        announce(9, 65010, 1),
        announce(9, 65009, 1),
        announce(8, 65011, 1),
        announce(9, 65010, 2),
    ]);
    let output = lab.check(&file, true);
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    let peers: Vec<_> = (report["unmatched_peers"].as_array().unwrap().iter())
        .map(|peer| {
            let number = |key: &str| peer[key].as_u64().unwrap();
            (
                peer["address"].as_str().unwrap(),
                number("asn"),
                number("updates"),
            )
        })
        .collect();
    assert_eq!(
        peers,
        [
            ("10.0.0.8", 65011, 1),
            ("10.0.0.9", 65009, 1),
            ("10.0.0.9", 65010, 2),
        ]
    );
}

#[test]
fn refusal_total_covers_multiple_senders_at_one_address() {
    let lab = lab(&MEMBERS.replace("remote_asn = 65003", "remote_asn = 65001"));
    let file = lab.write(&[
        announce(3, 65002, 1),
        announce(3, 65003, 2),
        announce(2, 65002, 1),
    ]);
    let member = &lab.json(&file)["neighbors"][1];
    assert_eq!(member["status"], "not_evaluated");
    assert_eq!(member["updates"], 2);
    let refused = &member["refused"];
    assert_eq!(refused["updates"], 2);
    assert_eq!(refused["first_record"], 1);
    assert_eq!(refused["peer_asn"], 65002);
    assert_eq!(refused["reason"], "Bad Peer AS");
    let text = String::from_utf8(lab.check(&file, false).stdout).unwrap();
    let note = "2 UPDATEs not evaluated in total; first session refusal at record 1: AS65002 (Bad Peer AS)";
    assert!(text.contains(note), "{text}");
    assert!(notes(member).contains(note), "{member:#}");
}

/// The recorded paths collapse to one per prefix without Add-Path, so counts
/// over them are not what the member's session would show.
#[test]
fn an_add_path_recording_is_partial_for_a_neighbor_without_add_path() {
    let without = MEMBERS.replace("[neighbors.add_path]\nreceive = true\n", "");
    for (members, status) in [(MEMBERS, "evaluated"), (without.as_str(), "partial")] {
        let lab = lab(members);
        let report = lab.json(&lab.write(&[announce_paths(&[1, 2])]));
        let neighbor = &report["neighbors"][2];
        assert_eq!(neighbor["status"], status, "{neighbor:#}");
        assert_eq!(
            notes(neighbor).contains("recorded with Add-Path"),
            status == "partial",
            "{neighbor:#}"
        );
    }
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
            "no configured neighbor was evaluated",
        ),
        (
            "only others",
            vec![announce(9, 65009, 1)],
            true,
            "no configured neighbor was evaluated",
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

/// A recording whose only configured sender is refused evaluates no neighbor,
/// so it fails even though UPDATEs matched a configured address.
#[test]
fn a_recording_that_evaluates_no_neighbor_exits_2() {
    let lab = lab(&MEMBERS.replace("remote_asn = 65003", "remote_asn = 65001"));
    let file = lab.write(&[announce(3, 65002, 1), announce(3, 65003, 2)]);
    for json in [false, true] {
        let output = lab.check(&file, json);
        assert_eq!(output.status.code(), Some(2), "{output:?}");
        assert!(!output.stdout.is_empty(), "{output:?}");
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert!(
            stderr.contains("no configured neighbor was evaluated"),
            "{stderr}"
        );
    }
}

/// One refused neighbor does not fail the check when another neighbor was
/// evaluated.
#[test]
fn one_evaluated_neighbor_keeps_exit_zero_despite_a_refused_neighbor() {
    let lab = lab(&MEMBERS.replace("remote_asn = 65003", "remote_asn = 65001"));
    let file = lab.write(&[announce(2, 65002, 1), announce(3, 65002, 1)]);
    let output = lab.check(&file, true);
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["neighbors"][0]["status"], "evaluated");
    assert_eq!(report["neighbors"][1]["status"], "not_evaluated");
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
