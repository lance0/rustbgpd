//! Offline wire-view comparison keeps the existing 0/1/2 contract.

use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::UNIX_EPOCH;

use rustbgpd_api::proto;
use rustbgpd_bmp::codec::{encode_initiation, encode_peer_up, encode_route_monitoring};
use rustbgpd_bmp::{BmpPeerInfo, BmpPeerType, BmpVersion};
use rustbgpd_wire::{Capability, OpenMessage};
use serde_json::{Value, json};

#[path = "../src/test_support.rs"]
#[allow(
    dead_code,
    reason = "shared CLI mock includes services unused by this contract"
)]
mod test_support;

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_rbgp"))
        .args(["--addr", "unix:///absent-ribdiff-daemon.sock", "--no-color"])
        .args(args)
        .env_remove("RUSTBGPD_TOKEN_FILE")
        .output()
        .unwrap()
}

fn update(attrs: &[u8], nlri: &[u8]) -> Vec<u8> {
    let mut bytes = vec![255; 16];
    bytes.extend_from_slice(
        &u16::try_from(23 + attrs.len() + nlri.len())
            .unwrap()
            .to_be_bytes(),
    );
    bytes.extend_from_slice(&[2, 0, 0]);
    bytes.extend_from_slice(&u16::try_from(attrs.len()).unwrap().to_be_bytes());
    bytes.extend_from_slice(attrs);
    bytes.extend_from_slice(nlri);
    bytes
}

/// One reflected IPv4 route, with actual BMP framing and negotiated OPENs.
fn capture(originator: u8, cluster: u8, eor: bool) -> Vec<u8> {
    let info = BmpPeerInfo {
        peer_addr: "192.0.2.30".parse().unwrap(),
        neighbor: 1,
        peer_asn: 65001,
        peer_bgp_id: Ipv4Addr::new(192, 0, 2, 30),
        peer_type: BmpPeerType::Global,
        is_ipv6: false,
        is_post_policy: true,
        is_rib_out: true,
        is_as4: true,
        timestamp: UNIX_EPOCH,
    };
    let mut open = Vec::new();
    OpenMessage {
        version: 4,
        my_as: 65001,
        hold_time: 90,
        bgp_identifier: Ipv4Addr::new(192, 0, 2, 1),
        capabilities: vec![Capability::FourOctetAs { asn: 65001 }],
    }
    .encode(&mut open)
    .unwrap();
    let mut bytes = encode_initiation("rr", "reflection fixture", BmpVersion::V3).to_vec();
    bytes.extend(encode_peer_up(
        &info,
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
        179,
        40000,
        &open,
        &open,
        BmpVersion::V3,
    ));
    let attrs = [
        64, 1, 1, 0, // ORIGIN IGP
        64, 2, 0, // empty iBGP AS_PATH
        64, 3, 4, 192, 0, 2, 20, // unchanged NEXT_HOP
        64, 5, 4, 0, 0, 0, 100, // LOCAL_PREF
        128, 9, 4, 192, 0, 2, originator, // ORIGINATOR_ID
        128, 10, 4, 192, 0, 2, cluster, // CLUSTER_LIST
    ];
    bytes.extend(encode_route_monitoring(
        &info,
        &update(&attrs, &[24, 198, 51, 100]),
        None,
        BmpVersion::V3,
    ));
    if eor {
        bytes.extend(encode_route_monitoring(
            &info,
            &update(&[], &[]),
            None,
            BmpVersion::V3,
        ));
    }
    bytes
}

fn from_bmp(dir: &Path, name: &str, bytes: &[u8]) -> Output {
    let file = dir.join(format!("{name}.bmp"));
    std::fs::write(&file, bytes).unwrap();
    run(&[
        "diff",
        "snapshot",
        "from-bmp",
        file.to_str().unwrap(),
        "--generation",
        "7",
    ])
}

fn compare(dir: &Path, incumbent: &[u8], rustbgpd: &[u8], extra: &[&str]) -> Output {
    let left = dir.join("incumbent.ndjson");
    let right = dir.join("rustbgpd.ndjson");
    std::fs::write(&left, incumbent).unwrap();
    std::fs::write(&right, rustbgpd).unwrap();
    let mut args = vec![
        "diff",
        "snapshots",
        left.to_str().unwrap(),
        right.to_str().unwrap(),
    ];
    args.extend_from_slice(extra);
    run(&args)
}

fn baseline(dir: &Path) -> Vec<u8> {
    let output = from_bmp(dir, "baseline", &capture(20, 1, true));
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    output.stdout
}

#[test]
fn bmp_reflection_round_trip_compares_all_wire_attributes_without_a_daemon() {
    let dir = tempfile::tempdir().unwrap();
    let incumbent = baseline(dir.path());
    let golden = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/ribsnap/rr-from-bmp.expected.ndjson");
    if std::env::var_os("BLESS").is_some() {
        std::fs::write(&golden, &incumbent).unwrap();
    }
    assert_eq!(incumbent, std::fs::read(golden).unwrap());
    let identical = from_bmp(dir.path(), "identical", &capture(20, 1, true));
    assert!(identical.status.success());
    let output = compare(dir.path(), &incumbent, &identical.stdout, &["--json"]);
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["schema"], "rbgp-ribdiff/1");
    assert_eq!(report["verdict"], "in_sync");
    assert!(report.get("live_source_notes").is_none());
    assert_eq!(report["summaries"][0]["matched"], 1);

    for (originator, cluster, type_code) in [(21, 1, 9), (20, 2, 10)] {
        let changed = from_bmp(dir.path(), "changed", &capture(originator, cluster, true));
        assert!(changed.status.success());
        let output = compare(dir.path(), &incumbent, &changed.stdout, &["--json"]);
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(report["verdict"], "divergent");
        let delta = &report["entries"][0]["attribute_deltas"][0];
        assert_eq!(delta["attribute"], "unknown");
        for side in ["incumbent", "rustbgpd"] {
            let attr = delta[side]
                .as_array()
                .unwrap()
                .iter()
                .find(|a| a["type_code"] == type_code)
                .unwrap();
            assert_eq!(attr["flags"], 128);
            let last = if type_code == 9 {
                if side == "incumbent" { 20 } else { originator }
            } else if side == "incumbent" {
                1
            } else {
                cluster
            };
            assert_eq!(attr["value"], json!([192, 0, 2, last]));
        }
        let human = compare(dir.path(), &incumbent, &changed.stdout, &[]);
        let human = String::from_utf8(human.stdout).unwrap();
        assert!(human.starts_with("diff snapshots:"), "{human}");
        assert!(human.contains("unknown:"), "{human}");
        assert!(!human.contains("live-source"), "{human}");
    }

    let escaped_source = String::from_utf8(incumbent.clone())
        .unwrap()
        .replace("from-bmp/1", "\\u001b[2J\\nsource");
    let human = compare(dir.path(), &incumbent, escaped_source.as_bytes(), &[]);
    assert_eq!(human.status.code(), Some(0), "{human:?}");
    let human = String::from_utf8(human.stdout).unwrap();
    assert!(!human.contains('\u{1b}'), "{human:?}");
    assert!(human.contains("\\u{1b}[2J\\nsource"), "{human:?}");

    let next_hop = String::from_utf8(incumbent.clone())
        .unwrap()
        .replace("\"next_hop\":\"192.0.2.20\"", "\"next_hop\":\"192.0.2.21\"");
    let output = compare(dir.path(), &incumbent, next_hop.as_bytes(), &["--json"]);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        report["entries"][0]["attribute_deltas"][0]["attribute"],
        "next_hop"
    );
}

#[test]
fn snapshots_compare_the_peer_union_and_refuse_asn_conflicts() {
    let dir = tempfile::tempdir().unwrap();
    let left = String::from_utf8(baseline(dir.path())).unwrap();
    let right = left.replace("192.0.2.30", "192.0.2.31");
    let output = compare(dir.path(), left.as_bytes(), right.as_bytes(), &["--json"]);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["entries"].as_array().unwrap().len(), 2);
    assert_eq!(report["entries"][0]["class"], "incumbent_only");
    assert_eq!(report["entries"][1]["class"], "rustbgpd_only");
    let right = left.replace("\"peer_asn\":65001", "\"peer_asn\":65002");
    let output = compare(dir.path(), left.as_bytes(), right.as_bytes(), &[]);
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    assert!(String::from_utf8_lossy(&output.stderr).contains("ASN mismatch"));
}

#[test]
fn snapshots_refuse_incomplete_malformed_overlimit_or_mixed_generation_inputs() {
    let dir = tempfile::tempdir().unwrap();
    let good = String::from_utf8(baseline(dir.path())).unwrap();
    let missing_trailer = good.lines().take(2).collect::<Vec<_>>().join("\n") + "\n";
    for bad in [
        missing_trailer,
        good.replace("\"origin\":0", "\"origin\":9"),
    ] {
        for (left, right) in [(&bad, &good), (&good, &bad)] {
            let output = compare(dir.path(), left.as_bytes(), right.as_bytes(), &["--json"]);
            assert_eq!(output.status.code(), Some(2), "{output:?}");
            assert!(output.stdout.is_empty());
        }
    }
    for flags in [["--max-routes", "0"], ["--max-input-bytes", "1"]] {
        let output = compare(dir.path(), good.as_bytes(), good.as_bytes(), &flags);
        assert_eq!(output.status.code(), Some(2), "{output:?}");
        assert!(output.stdout.is_empty());
    }
    // Exercise the second input's limits after the first input was accepted.
    let rows: Vec<_> = good.lines().collect();
    let two_routes = format!(
        "{}\n{}\n{}\n{{\"record\":\"trailer\",\"routes\":2}}\n",
        rows[0], rows[1], rows[1]
    );
    let padded = good.replace("from-bmp/1", &"x".repeat(good.len()));
    for (bad, flag, bound) in [
        (two_routes, "--max-routes", "1".to_string()),
        (padded, "--max-input-bytes", good.len().to_string()),
    ] {
        let output = compare(dir.path(), good.as_bytes(), bad.as_bytes(), &[flag, &bound]);
        assert_eq!(output.status.code(), Some(2), "{output:?}");
        assert!(output.stdout.is_empty());
        assert!(String::from_utf8_lossy(&output.stderr).contains("rustbgpd.ndjson"));
    }
    let changed = good.replace("\"generation\":7", "\"generation\":8");
    let output = compare(dir.path(), good.as_bytes(), changed.as_bytes(), &["--json"]);
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["verdict"], "incomparable");
    assert!(
        report["incomparable_reasons"][0]
            .as_str()
            .unwrap()
            .contains("generation mismatch")
    );
    let output = from_bmp(dir.path(), "missing-eor", &capture(20, 1, false));
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    assert!(output.stdout.is_empty());
    assert!(String::from_utf8_lossy(&output.stderr).contains("End-of-RIB"));
}

const LIVE_PEER: &str = "192.0.2.1";
const LIVE_PEER_ASN: u32 = 64501;

fn live_neighbor() -> proto::NeighborState {
    proto::NeighborState {
        config: Some(proto::NeighborConfig {
            address: LIVE_PEER.to_string(),
            remote_asn: LIVE_PEER_ASN,
            families: vec!["ipv4_unicast".into(), "ipv6_unicast".into()],
            ..Default::default()
        }),
        state: proto::SessionState::Established as i32,
        negotiation_available: Some(true),
        negotiated_session: Some(proto::NegotiatedSessionState {
            families: vec!["ipv4_unicast".into(), "ipv6_unicast".into()],
            ..Default::default()
        }),
        ..Default::default()
    }
}

fn live_page(routes: Vec<proto::Route>) -> proto::ListRoutesResponse {
    proto::ListRoutesResponse {
        total_count: routes.len() as u64,
        routes,
        page_version: Some(proto::RoutePageVersion {
            epoch: 11,
            generation: 13,
        }),
        ..Default::default()
    }
}

fn advertised_live_route(med: Option<u32>) -> proto::Route {
    proto::Route {
        prefix: "10.0.0.0".into(),
        prefix_length: 24,
        origin: 0,
        med_attr: med,
        ..Default::default()
    }
}

fn snapshot_file(dir: &Path, name: &str, lines: &[String]) -> PathBuf {
    let path = dir.join(name);
    let mut bytes = lines.join("\n").into_bytes();
    bytes.push(b'\n');
    std::fs::write(&path, bytes).unwrap();
    path
}

async fn run_against_daemon(server: &test_support::MockServerHandle, args: &[&str]) -> Output {
    tokio::process::Command::new(env!("CARGO_BIN_EXE_rbgp"))
        .args(["--addr", &server.addr, "--no-color"])
        .args(args)
        .env_remove("RUSTBGPD_TOKEN_FILE")
        .output()
        .await
        .unwrap()
}

#[tokio::test]
async fn advertised_diff_process_exits_zero_one_two() {
    let dir = tempfile::tempdir().unwrap();
    let header =
        r#"{"record":"header","schema":"rbgp-ribsnap/2","source":"incumbent","generation":7}"#
            .to_string();
    let route = |med: Option<u32>| {
        let mut value = json!({
            "record": "route",
            "peer": LIVE_PEER,
            "peer_asn": LIVE_PEER_ASN,
            "prefix": "10.0.0.0/24",
            "origin": 0,
        });
        if let Some(med) = med {
            value["med"] = json!(med);
        }
        value.to_string()
    };
    let trailer = r#"{"record":"trailer","routes":1}"#.to_string();

    let server = test_support::spawn_mock_server(None).await;
    *server.state.list_neighbors_response.lock().await = vec![live_neighbor()];
    *server.state.list_route_pages.lock().await =
        vec![live_page(vec![advertised_live_route(None)])];

    let in_sync = snapshot_file(
        dir.path(),
        "in-sync.ndjson",
        &[header.clone(), route(None), trailer.clone()],
    );
    let output = run_against_daemon(
        &server,
        &["diff", "advertised", "--against", in_sync.to_str().unwrap()],
    )
    .await;
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert!(String::from_utf8_lossy(&output.stdout).contains("verdict: in_sync"));

    let divergent = snapshot_file(
        dir.path(),
        "divergent.ndjson",
        &[header.clone(), route(Some(10)), trailer],
    );
    *server.state.list_route_pages.lock().await =
        vec![live_page(vec![advertised_live_route(Some(20))])];
    let output = run_against_daemon(
        &server,
        &[
            "diff",
            "advertised",
            "--against",
            divergent.to_str().unwrap(),
        ],
    )
    .await;
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("verdict: divergent"), "{stdout}");
    assert!(stdout.contains("med: 10 -> 20"), "{stdout}");

    let malformed = snapshot_file(
        dir.path(),
        "malformed.ndjson",
        &[
            header,
            r#"{"record":"route","peer":"192.0.2.1""#.to_string(),
        ],
    );
    let output = run_against_daemon(
        &server,
        &[
            "diff",
            "advertised",
            "--against",
            malformed.to_str().unwrap(),
        ],
    )
    .await;
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    assert!(output.stdout.is_empty(), "{output:?}");
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("invalid JSON"),
        "{output:?}"
    );
}

#[tokio::test]
async fn malformed_snapshot_header_and_trailer_process_exit_two() {
    let dir = tempfile::tempdir().unwrap();
    let header =
        r#"{"record":"header","schema":"rbgp-ribsnap/2","source":"incumbent","generation":7}"#
            .to_string();
    let server = test_support::spawn_mock_server(None).await;

    let unknown_header = snapshot_file(
        dir.path(),
        "unknown-header.ndjson",
        &[
            r#"{"record":"header","schema":"rbgp-ribsnap/2","source":"incumbent","generation":7,"unknown":true}"#.to_string(),
            r#"{"record":"trailer","routes":0}"#.to_string(),
        ],
    );
    let output = run_against_daemon(
        &server,
        &[
            "diff",
            "advertised",
            "--against",
            unknown_header.to_str().unwrap(),
        ],
    )
    .await;
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    assert!(output.stdout.is_empty(), "{output:?}");
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("invalid header record"),
        "{output:?}"
    );

    let unknown_trailer = snapshot_file(
        dir.path(),
        "unknown-trailer.ndjson",
        &[
            header.clone(),
            r#"{"record":"trailer","routes":0,"unknown":true}"#.to_string(),
        ],
    );
    let output = run_against_daemon(
        &server,
        &[
            "diff",
            "advertised",
            "--against",
            unknown_trailer.to_str().unwrap(),
        ],
    )
    .await;
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    assert!(output.stdout.is_empty(), "{output:?}");
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("invalid trailer record"),
        "{output:?}"
    );

    let missing_trailer = snapshot_file(dir.path(), "missing-trailer.ndjson", &[header]);
    let output = run_against_daemon(
        &server,
        &[
            "diff",
            "advertised",
            "--against",
            missing_trailer.to_str().unwrap(),
        ],
    )
    .await;
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    assert!(output.stdout.is_empty(), "{output:?}");
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("missing completion trailer"),
        "{output:?}"
    );
}

// Both OPENs and KEEPALIVEs, one UPDATE per family, then all three EORs.
// The EVPN UPDATE carries types 1–5 together. Mutate fields in place so
// TCP sequence numbers and BGP length fields stay valid.
const SESSION: &str = include_str!("fixtures/ribsnap/reflector.tsv");

fn from_bgp(dir: &Path, input: &str, family: &str) -> Output {
    let file = dir.join("session.tsv");
    std::fs::write(&file, input).unwrap();
    run(&[
        "diff",
        "snapshot",
        "from-bgp",
        file.to_str().unwrap(),
        "--neighbor",
        "192.0.2.30",
        "--family",
        family,
    ])
}

#[test]
fn reflected_routes_compare_by_key_not_label() {
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    for (family, count, label, changed) in [
        ("vpnv4", 1, "70000641", "70000651"),
        ("vpnv6", 1, "98000641", "98000651"),
        ("evpn", 5, "000abc", "000abd"),
    ] {
        let snap = |input: &str| {
            let out = from_bgp(d, input, family);
            assert_eq!(out.status.code(), Some(0), "{out:?}");
            out.stdout
        };
        let left = snap(SESSION);
        let check = |right: &[u8], code| {
            let out = compare(d, &left, right, &["--family", family, "--json"]);
            assert_eq!(out.status.code(), Some(code), "{out:?}");
            serde_json::from_slice::<Value>(&out.stdout).unwrap()
        };
        assert_eq!(check(&left, 0)["summaries"][0]["matched"], count);
        let hop = match family {
            "vpnv4" => ("c00002140070", "c00002160070"),
            "vpnv6" => ("0000200098", "0000220098"),
            _ => ("c0000214000119", "c0000216000119"),
        };
        for (before, after, field) in [
            (label, changed, "labels"),
            (hop.0, hop.1, "next_hop"),
            (
                "0002fde800000064",
                "0002fde800000065",
                "extended_communities",
            ),
            ("800904c0000214", "800904c0000216", "unknown"),
            ("800a04c0000215", "800a04c0000216", "unknown"),
            ("80040400000037", "80040400000000", "med"),
            ("40050400000064", "40050400000065", "local_pref"),
            ("02010000fde9", "02010000fdea", "as_path"),
            ("c00804fde8000b", "c00804fde8000c", "communities"),
            ("c0200c0000fde8", "c0200c0000fde9", "large_communities"),
        ] {
            let right = snap(&SESSION.replace(before, after));
            let report = check(&right, 1);
            let entries = report["entries"].as_array().unwrap();
            assert_eq!(
                entries.len(),
                if family == "evpn" && field == "labels" {
                    3
                } else {
                    count
                }
            );
            for e in entries {
                assert_eq!(e["class"], "attribute_changed");
                assert_eq!(e["attribute_deltas"][0]["attribute"], field);
            }
            if family == "evpn" && field == "med" {
                let types: Vec<_> = entries.iter().map(|e| &e["nlri"]["route_type"]).collect();
                assert_eq!(json!(types), json!([1, 2, 3, 4, 5]));
            }
        }
    }
}

const VPNV4_WITHDRAWAL: &str =
    "ffffffffffffffffffffffffffffffff002c0200000015800f12000180708000000000fde8000000010a0100";

#[test]
fn client_withdrawals_are_checked_but_do_not_change_the_reflected_table() {
    let dir = tempfile::tempdir().unwrap();
    let client = SESSION.lines().nth(2).unwrap();
    let snapshot = |withdrawal: &str| {
        let input = SESSION.replace(client, &format!("{client}{withdrawal}"));
        from_bgp(dir.path(), &input, "vpnv4")
    };
    let valid = snapshot(VPNV4_WITHDRAWAL);
    assert!(valid.status.success());
    assert_eq!(valid.stdout, from_bgp(dir.path(), SESSION, "vpnv4").stdout);
    let invalid = snapshot("ffffffffffffffffffffffffffffffff0018020001210000"); // IPv4 /33
    assert_eq!(invalid.status.code(), Some(2));
    assert!(invalid.stdout.is_empty());
}

#[test]
fn actual_self_reflection_is_named_not_filtered() {
    let dir = tempfile::tempdir().unwrap();
    let session = SESSION.replace("800904c0000214", "800904c000021e");
    let own = from_bgp(dir.path(), &session, "vpnv4").stdout;
    let other = from_bgp(dir.path(), SESSION, "vpnv4").stdout;
    let out = compare(dir.path(), &own, &other, &[]);
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert!(String::from_utf8_lossy(&out.stdout).contains("own ORIGINATOR_ID 192.0.2.30"));
}

#[test]
fn post_eor_withdrawal_uses_rd_and_prefix_even_with_a_different_label() {
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    let withdrawal = VPNV4_WITHDRAWAL;
    let full = from_bgp(d, SESSION, "vpnv4").stdout;
    let empty = from_bgp(d, &format!("{}{withdrawal}\n", SESSION.trim_end()), "vpnv4").stdout;
    for (a, b, class) in [
        (&full, &empty, "incumbent_only"),
        (&empty, &full, "rustbgpd_only"),
    ] {
        let output = compare(d, a, b, &["--json"]);
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(report["entries"][0]["class"], class);
        assert_eq!(report["entries"][0]["nlri"]["rd"], "65000:1");
    }
    assert_eq!(
        compare(d, &empty, &empty, &["--family", "evpn"])
            .status
            .code(),
        Some(2)
    );
}

#[test]
fn session_refuses_incomplete_or_unsupported_families() {
    let dir = tempfile::tempdir().unwrap();
    for (family, cap, afi_safi) in [
        ("vpnv4", "010400010080", "000180"),
        ("vpnv6", "010400020080", "000280"),
        ("evpn", "010400190046", "001946"),
    ] {
        let eor = format!("ffffffffffffffffffffffffffffffff001d0200000006800f03{afi_safi}");
        for input in [
            SESSION.replacen(cap, "010400010001", 1),
            SESSION.replace(&eor, ""),
            SESSION.replace("\t56\t", "\t57\t"),
            SESSION.lines().skip(1).collect::<Vec<_>>().join("\n") + "\n",
        ] {
            let out = from_bgp(dir.path(), &input, family);
            assert_eq!(out.status.code(), Some(2), "{out:?}");
            assert!(out.stdout.is_empty());
            assert!(String::from_utf8_lossy(&out.stderr).contains("incomparable"));
        }
    }
    let old = baseline(dir.path());
    let vpn = from_bgp(dir.path(), SESSION, "vpnv4").stdout;
    let evpn = from_bgp(dir.path(), SESSION, "evpn").stdout;
    for (a, b) in [(&old, &old), (&vpn, &old), (&vpn, &evpn)] {
        let out = compare(dir.path(), a, b, &["--family", "vpnv4"]);
        assert_eq!(out.status.code(), Some(2), "{out:?}");
        assert!(String::from_utf8_lossy(&out.stderr).contains("incomparable"));
    }
    let unknown = SESSION.replace("01190000fde8", "09190000fde8");
    assert_eq!(
        from_bgp(dir.path(), &unknown, "evpn").status.code(),
        Some(2)
    );
}

/// Append one UPDATE sent by the reflector.
fn append(session: &str, attrs: &str) -> String {
    let len = attrs.len() / 2;
    format!(
        "{}{}{:04x}020000{len:04x}{attrs}\n",
        session.trim_end(),
        "f".repeat(32),
        23 + len
    )
}

#[test]
fn optional_non_transitive_attributes_are_compared() {
    let dir = tempfile::tempdir().unwrap();
    let snap = |metric: &str| {
        let attrs = format!(
            "4001010040020602010000fde940050400000064801a0b01000b00000000000000{metric}\
             800e200001800c0000000000000000c000021400700006410000fde8000000010a0100"
        );
        from_bgp(dir.path(), &append(SESSION, &attrs), "vpnv4").stdout
    };
    let out = compare(dir.path(), &snap("0a"), &snap("14"), &["--json"]);
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    let delta = &report["entries"][0]["attribute_deltas"][0];
    assert_eq!(delta["attribute"], "unknown");
    assert_eq!(delta["incumbent"][0]["type_code"], 26);
}

#[test]
fn a_partial_community_attribute_is_a_difference() {
    let dir = tempfile::tempdir().unwrap();
    let snap = |session: &str| from_bgp(dir.path(), session, "vpnv4").stdout;
    for (attribute, type_code) in [
        ("c00804fde8000b", 8),
        ("c010080002fde8", 16),
        ("c0200c0000fde8", 32),
    ] {
        assert!(SESSION.contains(attribute));
        let partial = SESSION.replace(attribute, &attribute.replacen('c', "e", 1));
        let partial = snap(&partial);
        let out = compare(dir.path(), &partial, &partial, &[]);
        assert_eq!(out.status.code(), Some(0), "{out:?}");
        let out = compare(dir.path(), &snap(SESSION), &partial, &["--json"]);
        assert_eq!(out.status.code(), Some(1), "{out:?}");
        let report: Value = serde_json::from_slice(&out.stdout).unwrap();
        let deltas = report["entries"][0]["attribute_deltas"].as_array().unwrap();
        assert_eq!(deltas.len(), 1, "{deltas:?}");
        assert_eq!(deltas[0]["attribute"], "unknown");
        let marker = json!({"type_code": type_code, "flags": 224, "value": []});
        let right = deltas[0]["rustbgpd"].as_array().unwrap();
        assert!(right.contains(&marker), "{right:?}");
    }
}

#[test]
fn mixed_capture_checks_link_local_next_hop_negotiation() {
    let dir = tempfile::tempdir().unwrap();
    // Both speakers also advertise IPv6 unicast and Link-Local Next Hop.
    let mixed = SESSION
        .replace("ff00370104", "ff003f0104")
        .replace("1a0218", "220220")
        .replace("41040000fde9", "41040000fde90104000200014d00")
        .replace("\t56\t", "\t64\t");
    let input = append(
        &mixed,
        "4001010040020602010000fde940050400000064800e1600020110fe8000000000000000000000000000010000",
    );
    let out = from_bgp(dir.path(), &input, "vpnv4");
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    assert_eq!(out.stdout, from_bgp(dir.path(), SESSION, "vpnv4").stdout);
    let one_side = input.replacen("00014d00", "00010200", 1);
    assert_eq!(
        from_bgp(dir.path(), &one_side, "vpnv4").status.code(),
        Some(2)
    );
}

#[test]
fn a_malformed_as4_capability_does_not_enable_four_octet_paths() {
    let dir = tempfile::tempdir().unwrap();
    let input = SESSION
        .replacen("ff00370104", "ff00360104", 1)
        .replacen("1a0218", "190217", 1)
        .replacen("41040000fde9", "41030000fd", 1)
        .replacen("\t56\t", "\t55\t", 1);
    let out = from_bgp(dir.path(), &input, "vpnv4");
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
}

#[test]
fn the_receiver_decides_the_message_size_limit() {
    let dir = tempfile::tempdir().unwrap();
    // An unknown optional transitive attribute of 4096 bytes.
    let attrs = format!(
        "4001010040020602010000fde9400504000000648\
         00e200001800c0000000000000000c000021400700006410000fde8000000010a0100\
         d0c81000{}",
        "00".repeat(4096)
    );
    let long = append(SESSION, &attrs);
    let advertise = |sender: &str| {
        long.lines()
            .map(|row| {
                let row = if row.starts_with(&format!("0\t{sender}\t")) {
                    row.replacen("ff00370104", "ff00390104", 1)
                        .replacen("1a0218", "1c021a", 1)
                        .replacen("41040000fde9", "41040000fde90600", 1)
                        .replacen("\t56\t", "\t58\t", 1)
                } else {
                    row.to_owned()
                };
                row + "\n"
            })
            .collect::<String>()
    };
    let (client, reflector) = ("192.0.2.30", "192.0.2.1");
    let out = from_bgp(dir.path(), &advertise(client), "vpnv4");
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    let out = from_bgp(dir.path(), &advertise(reflector), "vpnv4");
    assert_eq!(out.status.code(), Some(2), "{out:?}");
    assert!(out.stdout.is_empty());
    let malformed = advertise(client)
        .replacen("ff00390104", "ff003a0104", 1)
        .replacen("1c021a", "1d021b", 1)
        .replacen("fde90600", "fde90601ff", 1)
        .replacen("\t58\t", "\t59\t", 1);
    let out = from_bgp(dir.path(), &malformed, "vpnv4");
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
}

#[test]
fn ignored_attribute_does_not_hide_mp_end_of_rib() {
    let dir = tempfile::tempdir().unwrap();
    let eor = "ffffffffffffffffffffffffffffffff001d0200000006800f03000180";
    // AIGP is an optional non-transitive attribute the decoder skips.
    let attrs = "801a0b01000b000000000000000a800f03000180";
    let input = append(&SESSION.replace(eor, ""), attrs);
    let out = from_bgp(dir.path(), &input, "vpnv4");
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    assert!(!out.stdout.is_empty());
}

#[test]
fn invalid_mp_next_hop_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let input = SESSION.replace(
        "0001800c0000000000000000c0000214",
        "0001800c000000000000000000000000",
    );
    let out = from_bgp(dir.path(), &input, "vpnv4");
    assert_eq!(out.status.code(), Some(2), "{out:?}");
    assert!(out.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("invalid NEXT_HOP"), "{stderr}");
}

#[test]
fn ignored_evpn_withdrawal_is_not_end_of_rib() {
    let dir = tempfile::tempdir().unwrap();
    let eor = "ffffffffffffffffffffffffffffffff001d0200000006800f03001946";
    // Type 2 with MAC length 0: the decoder drops it (RFC 9135 section 9.1.1).
    let attrs = format!("800f260019460221{}", "00".repeat(33));
    let out = from_bgp(
        dir.path(),
        &append(&SESSION.replace(eor, ""), &attrs),
        "evpn",
    );
    assert_eq!(out.status.code(), Some(2), "{out:?}");
    assert!(String::from_utf8_lossy(&out.stderr).contains("End-of-RIB"));
}

#[test]
fn identical_retransmissions_are_accepted_and_conflicts_refused() {
    let dir = tempfile::tempdir().unwrap();
    let open = SESSION.lines().nth(1).unwrap();
    let repeated = SESSION.replacen(open, &format!("{open}\n{open}"), 1);
    let clean = from_bgp(dir.path(), SESSION, "evpn");
    let out = from_bgp(dir.path(), &repeated, "evpn");
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    assert_eq!(out.stdout, clean.stdout);
    let changed = open.replace("c0000201", "c0000202");
    let conflict = SESSION.replacen(open, &format!("{open}\n{changed}"), 1);
    let out = from_bgp(dir.path(), &conflict, "evpn");
    assert_eq!(out.status.code(), Some(2), "{out:?}");
}

#[test]
fn report_names_each_reflector_and_route_count() {
    let dir = tempfile::tempdir().unwrap();
    let snap = from_bgp(dir.path(), SESSION, "evpn").stdout;
    let out = compare(dir.path(), &snap, &snap, &[]);
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(
        text.contains(
            "family=evpn reflector=192.0.2.1 router_id=192.0.2.1 client=192.0.2.30 routes=5"
        ),
        "{text}"
    );
}

#[test]
fn evpn_segment_change_is_reported_as_text() {
    let dir = tempfile::tempdir().unwrap();
    let left = from_bgp(dir.path(), SESSION, "evpn").stdout;
    let type2 = "00000001000000000000000000000000006430";
    assert!(SESSION.contains(type2));
    let session = SESSION.replace(type2, "00000001030000000000000000070000006430");
    let right = from_bgp(dir.path(), &session, "evpn").stdout;
    let out = compare(dir.path(), &left, &right, &["--json"]);
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(
        report["entries"][0]["attribute_deltas"][0],
        json!({"attribute": "esi", "incumbent": "00:00:00:00:00:00:00:00:00:00",
            "rustbgpd": "03:00:00:00:00:00:00:00:00:07"})
    );
}

#[test]
fn session_framing_does_not_change_the_table() {
    let dir = tempfile::tempdir().unwrap();
    let clean = from_bgp(dir.path(), SESSION, "vpnv4").stdout;
    // Cut the last row in the middle of an UPDATE.
    let rows = SESSION.trim_end();
    let (head, payload) = rows.rsplit_once('\t').unwrap();
    let (first, second) = payload.split_at(200);
    let split = format!("{head}\t{first}\n0\t192.0.2.1\t192.0.2.30\t156\t{second}\n");
    assert_eq!(from_bgp(dir.path(), &split, "vpnv4").stdout, clean);

    let notification = format!("{rows}{}0015030602\n", "f".repeat(32));
    let second_session = format!("{SESSION}1{}\n", &SESSION.lines().next().unwrap()[1..]);
    for (input, reason) in [
        (notification, "unexpected NOTIFICATION"),
        (second_session, "multiple TCP sessions"),
    ] {
        let out = from_bgp(dir.path(), &input, "vpnv4");
        assert_eq!(out.status.code(), Some(2), "{out:?}");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains(reason), "{stderr}");
    }
}

#[test]
fn vpn_add_path_compares_paths_not_identifiers() {
    let dir = tempfile::tempdir().unwrap();
    // Both OPENs gain Add-Path send and receive for VPNv4.
    let session = SESSION
        .replace("00370104", "003d0104")
        .replace("1a0218", "20021e")
        .replace("010400190046", "010400190046450400018003")
        .replace("\t56\t", "\t62\t");
    let path = |id: u8, hop: &str| {
        format!(
            "4001010040020602010000fde94005040000006480\
             0e240001800c0000000000000000{hop}00\
             {id:08x}700006410000fde8000000010a0200"
        )
    };
    // Give the route in the fixture a path identifier too.
    let session = session
        .replacen("0084020000006d", "00880200000071", 1)
        .replacen("800e200001800c", "800e240001800c", 1)
        .replacen("00700006410000fde8", "0000000007700006410000fde8", 1);
    let snap = |a: u8, b: u8| {
        let session = append(&session, &path(a, "c0000214"));
        let session = append(&session, &path(b, "c0000215"));
        let out = from_bgp(dir.path(), &session, "vpnv4");
        assert_eq!(out.status.code(), Some(0), "{out:?}");
        out.stdout
    };
    let both = snap(1, 2);
    let swapped = snap(9, 3);
    assert_ne!(both, swapped);
    let out = compare(dir.path(), &both, &swapped, &[]);
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    // The same identifier replaces the first path instead of adding one.
    let out = compare(dir.path(), &both, &snap(1, 1), &[]);
    assert_eq!(out.status.code(), Some(1), "{out:?}");
}
