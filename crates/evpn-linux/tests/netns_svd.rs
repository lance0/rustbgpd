//! Privileged netns proof for SVD / collect-metadata VXLAN programming.
//!
//! Proves the LAN-64 programming contract against a real kernel:
//!
//! - `external` / collect-metadata VXLAN links are visible to the link
//!   inventory without a fixed VNI.
//! - A VLAN tunnel mapping (`bridge vlan ... tunnel_info id`) makes the
//!   configured L2VNI Ready.
//! - Runtime FDB programming emits `NDA_SRC_VNI` on the shared SVD ifindex.
//! - Deletes are VNI-scoped: the same MAC in another VNI survives.

#![cfg(target_os = "linux")]

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::process::Command;

use rustbgpd_evpn::{
    BridgeVlan, EthernetSegmentIdentifier, EthernetTagId, EvpnInstance, EvpnInstanceId,
    EvpnInstanceTable, MacAddress, RouteDistinguisher, RouteTarget,
};
use rustbgpd_evpn::{DataplaneIntent, RemoteMacEntry, RemoteMacSource, RemoteMacTable};
use rustbgpd_evpn_linux::{
    Dataplane, DataplaneOp, InstanceProbe, LinuxDataplane, ReapOutcome, ReconcileActor,
    ReconcileActorConfig,
};
use std::{sync::Arc, time::Duration};

fn netns_gate() -> bool {
    std::env::var("EVPN_LINUX_NETNS").as_deref() == Ok("1")
}

fn run(cmd: &str, args: &[&str]) -> std::process::Output {
    let out = Command::new(cmd).args(args).output().expect("spawn");
    if !out.status.success() {
        panic!(
            "{cmd} {args:?} failed: status={} stdout={} stderr={}",
            out.status,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr),
        );
    }
    out
}

fn try_run(cmd: &str, args: &[&str]) {
    let _ = Command::new(cmd).args(args).output();
}

struct NetnsFixture {
    name: String,
}

impl NetnsFixture {
    fn create(test_name: &str) -> Self {
        let name = format!("rustbgpd-test-{test_name}-{}", std::process::id());
        try_run("ip", &["netns", "delete", &name]);
        run("ip", &["netns", "add", &name]);
        run("ip", &["-n", &name, "link", "set", "lo", "up"]);
        Self { name }
    }

    fn exec(&self, cmd: &str, args: &[&str]) -> String {
        let mut full = vec!["netns", "exec", &self.name, cmd];
        full.extend(args);
        let out = run("ip", &full);
        String::from_utf8_lossy(&out.stdout).into_owned()
    }
}

impl Drop for NetnsFixture {
    fn drop(&mut self) {
        try_run("ip", &["netns", "delete", &self.name]);
    }
}

fn vni(raw: u32) -> EvpnInstanceId {
    EvpnInstanceId::new(raw).unwrap()
}

fn mac(b: u8) -> MacAddress {
    MacAddress::new([0x02, 0x00, 0x00, 0x00, 0x00, b])
}

fn rd_for(vni: EvpnInstanceId) -> RouteDistinguisher {
    let mut bytes = [0u8; 8];
    bytes[2..4].copy_from_slice(&65001u16.to_be_bytes());
    bytes[4..8].copy_from_slice(&vni.as_u32().to_be_bytes());
    RouteDistinguisher::new(bytes)
}

fn table_with_svd_instances() -> EvpnInstanceTable {
    let mut table = EvpnInstanceTable::new();
    for (raw_vni, vlan) in [(100, 10), (200, 20)] {
        let vni = vni(raw_vni);
        table
            .insert(
                EvpnInstance::new(
                    vni,
                    rd_for(vni),
                    vec![RouteTarget::TwoOctetAs {
                        asn: 65001,
                        value: vni.as_u32(),
                    }],
                    "10.255.0.10".parse::<IpAddr>().unwrap(),
                    Some("brvlan".to_string()),
                    false,
                )
                .expect("EvpnInstance")
                .with_bridge_vlan(Some(BridgeVlan::new(vlan).unwrap())),
            )
            .expect("insert");
    }
    table
}

fn setup_svd_topology(ns: &NetnsFixture) {
    ns.exec(
        "ip",
        &[
            "link",
            "add",
            "name",
            "brvlan",
            "type",
            "bridge",
            "vlan_filtering",
            "1",
            "vlan_default_pvid",
            "0",
        ],
    );
    ns.exec("ip", &["link", "set", "brvlan", "up"]);
    ns.exec(
        "ip",
        &[
            "link",
            "add",
            "name",
            "vxlan0",
            "type",
            "vxlan",
            "external",
            "vnifilter",
            "dstport",
            "4789",
            "nolearning",
        ],
    );
    ns.exec("ip", &["link", "set", "vxlan0", "master", "brvlan"]);
    ns.exec("ip", &["link", "set", "vxlan0", "up"]);
    ns.exec(
        "bridge",
        &["link", "set", "dev", "vxlan0", "vlan_tunnel", "on"],
    );
    for (vlan, vni) in [("10", "100"), ("20", "200")] {
        ns.exec(
            "bridge",
            &["vlan", "add", "vid", vlan, "dev", "brvlan", "self"],
        );
        ns.exec("bridge", &["vlan", "add", "vid", vlan, "dev", "vxlan0"]);
        ns.exec(
            "bridge",
            &[
                "vlan",
                "add",
                "vid",
                vlan,
                "dev",
                "vxlan0",
                "tunnel_info",
                "id",
                vni,
            ],
        );
    }
}

#[tokio::test]
async fn svd_topology_is_ready_and_programs_vni_scoped_fdb_rows() {
    if !netns_gate() {
        eprintln!("skipping: set EVPN_LINUX_NETNS=1 to run privileged netns test");
        return;
    }

    let inner_marker = std::env::var("RUSTBGPD_NETNS_INNER").ok();
    if inner_marker.as_deref() == Some("svd-fdb-vni") {
        svd_topology_is_ready_and_programs_vni_scoped_fdb_rows_inner().await;
        return;
    }

    let ns = NetnsFixture::create("svd-fdb-vni");
    setup_svd_topology(&ns);

    let exe = std::env::current_exe().expect("self-exe");
    let test_name = "svd_topology_is_ready_and_programs_vni_scoped_fdb_rows";
    let status = Command::new("ip")
        .args(["netns", "exec", &ns.name])
        .arg(&exe)
        .args(["--exact", "--nocapture", test_name])
        .env("RUSTBGPD_NETNS_INNER", "svd-fdb-vni")
        .env("EVPN_LINUX_NETNS", "1")
        .status()
        .expect("spawn inner");
    assert!(status.success(), "inner test invocation failed");
}

async fn svd_topology_is_ready_and_programs_vni_scoped_fdb_rows_inner() {
    let mut dp = LinuxDataplane::connect()
        .await
        .expect("netlink connect inside netns");
    let table = table_with_svd_instances();
    let probes = dp.probe(&table).await.expect("probe");
    for raw_vni in [100, 200] {
        match probes.get(vni(raw_vni)) {
            Some(InstanceProbe::Ready) => {}
            Some(other) => panic!("SVD VNI {raw_vni} must be Ready: {other:?}"),
            None => panic!("probe returned no result for VNI {raw_vni}"),
        }
    }

    let test_mac = mac(0x42);
    dp.apply(&DataplaneOp::AddRemoteFdb {
        vni: vni(100),
        mac: test_mac,
        vlan: Some(10),
        dst: "127.0.0.20".parse().unwrap(),
    })
    .await
    .expect("program VNI 100 SVD FDB row");
    dp.apply(&DataplaneOp::AddRemoteFdb {
        vni: vni(200),
        mac: test_mac,
        vlan: Some(20),
        dst: "127.0.0.21".parse().unwrap(),
    })
    .await
    .expect("program VNI 200 SVD FDB row for same MAC");

    let fdb_dump = run("bridge", &["-d", "fdb", "show", "dev", "vxlan0"]);
    let fdb_dump = String::from_utf8_lossy(&fdb_dump.stdout);
    assert!(
        fdb_dump.contains("src_vni 100") || fdb_dump.contains("vni 100"),
        "SVD FDB dump did not expose VNI 100 attribution:\n{fdb_dump}"
    );
    assert!(
        fdb_dump.contains("src_vni 200") || fdb_dump.contains("vni 200"),
        "SVD FDB dump did not expose VNI 200 attribution:\n{fdb_dump}"
    );

    let snapshot = dp.dump_snapshot().await.expect("dump snapshot");
    for ((row_vni, row_mac), row) in snapshot.iter_fdb() {
        let looked = dp
            .lookup_remote_fdb(row_vni, row_mac, row.vlan)
            .await
            .expect("SVD lookup_remote_fdb");
        assert_eq!(
            looked.as_ref(),
            Some(row),
            "SVD lookup_remote_fdb must match dump_snapshot for ({row_vni:?}, {:?}, {row_mac})",
            row.vlan
        );
    }
    let steady = snapshot
        .find_fdb_in_vlan(vni(100), test_mac, Some(10))
        .unwrap_or_else(|| panic!("src_vni FDB row missing from parsed snapshot: {snapshot:?}"));
    assert_eq!(steady.vlan, Some(10));
    assert_eq!(steady.dst, Some("127.0.0.20".parse().unwrap()));
    assert!(steady.flags.extern_learn);

    // An older writer removed only the VXLAN-self leg of the VNI 200 row.
    // The remaining bridge-master leg arrives without NDA_SRC_VNI; it must
    // stay visible, or a remove whose ACK was lost looks complete.
    run(
        "bridge",
        &[
            "fdb",
            "del",
            &test_mac.to_string(),
            "dev",
            "vxlan0",
            "self",
            "dst",
            "127.0.0.21",
            "vlan",
            "20",
            "src_vni",
            "200",
        ],
    );
    let snapshot = dp
        .dump_snapshot()
        .await
        .expect("dump snapshot after partial remove");
    for ((row_vni, row_mac), row) in snapshot.iter_fdb() {
        let looked = dp
            .lookup_remote_fdb(row_vni, row_mac, row.vlan)
            .await
            .expect("SVD lookup_remote_fdb after partial remove");
        assert_eq!(
            looked.as_ref(),
            Some(row),
            "SVD lookup_remote_fdb after partial remove must match dump_snapshot for ({row_vni:?}, {:?}, {row_mac})",
            row.vlan
        );
    }
    let partial = snapshot.find_fdb_in_vlan(vni(200), test_mac, Some(20));
    assert!(
        steady.flags.master && steady.flags.self_flag,
        "both SVD legs must merge onto one key: {steady:?}"
    );
    let partial = partial.expect("remaining VNI 200 bridge-master leg must be attributed");
    assert_eq!(partial.dst, None);
    assert!(partial.flags.master && partial.is_extern_learned());
    prove_svd_settlement(&table, steady, partial, vni(200)).await;

    // A two-leg reap removes both the VXLAN-self and bridge-master rows and
    // leaves the other VNI's same-MAC row alone.
    assert_eq!(
        dp.reap_remote_fdb(
            vni(100),
            Some(10),
            test_mac,
            Some("127.0.0.20".parse().unwrap()),
            || true
        )
        .await
        .unwrap(),
        ReapOutcome::Removed
    );
    let dump = raw_fdb_rows();
    assert!(
        !dump.contains(&format!("{test_mac} vlan 10"))
            && dump.contains(&format!("{test_mac} vlan 20")),
        "two-leg reap left a VNI 100 leg or removed the VNI 200 master row:\n{dump}"
    );

    // A VLAN binding identifies a master-only leftover, not its owner.
    assert_eq!(
        dp.reap_remote_fdb(vni(200), Some(20), test_mac, None, || true)
            .await
            .unwrap(),
        ReapOutcome::Replaced
    );
    assert!(raw_fdb_rows().contains(&format!("{test_mac} vlan 20")));
    // Restore the fixture's forwarding leg for the steady-state check below.
    run(
        "bridge",
        &[
            "fdb",
            "add",
            &test_mac.to_string(),
            "dev",
            "vxlan0",
            "self",
            "dst",
            "127.0.0.21",
            "src_vni",
            "200",
            "extern_learn",
            "permanent",
        ],
    );

    // A foreign master row (unmarked, VLAN without a configured binding)
    // belongs to no instance and is never deleted.
    let foreign_mac = mac(0x47);
    run("bridge", &["vlan", "add", "vid", "30", "dev", "vxlan0"]);
    run(
        "bridge",
        &["vlan", "add", "vid", "30", "dev", "brvlan", "self"],
    );
    run(
        "bridge",
        &[
            "fdb",
            "add",
            &foreign_mac.to_string(),
            "dev",
            "vxlan0",
            "master",
            "vlan",
            "30",
        ],
    );
    assert!(
        dp.dump_snapshot()
            .await
            .unwrap()
            .find_fdb_in_vlan(vni(100), foreign_mac, Some(30))
            .is_none(),
        "unbound-VLAN master row must stay unattributed"
    );
    assert_eq!(
        dp.reap_remote_fdb(vni(100), Some(30), foreign_mac, None, || true)
            .await
            .unwrap(),
        ReapOutcome::Replaced
    );
    assert!(
        raw_fdb_rows().contains(&foreign_mac.to_string()),
        "foreign master row was deleted"
    );

    prove_svd_startup_cleanup(dp, table, test_mac).await;
}

fn raw_fdb_rows() -> String {
    let rows = run("bridge", &["-d", "fdb", "show", "dev", "vxlan0"]).stdout;
    String::from_utf8(rows).unwrap()
}

fn rows_for<'a>(rows: &'a str, mac: &MacAddress) -> Vec<&'a str> {
    let prefix = mac.to_string();
    rows.lines()
        .filter(|line| line.starts_with(&prefix))
        .collect()
}

// Exercise startup cleanup on real bridge rows. The kernel does not say
// which program wrote them.
async fn prove_svd_startup_cleanup(
    mut dp: LinuxDataplane,
    table: EvpnInstanceTable,
    wanted: MacAddress,
) {
    let master_only = mac(0x45);
    let foreign = mac(0x47);
    let mixed = mac(0x46);

    for (addr, marked) in [(master_only, true), (foreign, false)] {
        let key = addr.to_string();
        let mut args = vec![
            "fdb",
            "add",
            &key,
            "dev",
            "vxlan0",
            "master",
            "vlan",
            "10",
            "permanent",
        ];
        if marked {
            args.push("extern_learn");
        }
        run("bridge", &args);
    }
    // The dynamic master is created first and must exist on its own before
    // our marked self leg joins it under the same MAC and VLAN.
    let mixed_key = mixed.to_string();
    run(
        "bridge",
        &[
            "fdb", "replace", &mixed_key, "dev", "vxlan0", "master", "vlan", "10", "dynamic",
        ],
    );
    let mixed_master_only = raw_fdb_rows();
    assert!(
        rows_for(&mixed_master_only, &mixed).iter().any(|line| {
            line.contains("vlan 10") && line.contains("master") && !line.contains("extern_learn")
        }),
        "foreign dynamic master did not exist before our marked self leg:\n{mixed_master_only}"
    );
    run(
        "bridge",
        &[
            "fdb",
            "replace",
            &mixed_key,
            "dev",
            "vxlan0",
            "self",
            "dst",
            "127.0.0.99",
            "src_vni",
            "100",
            "vlan",
            "10",
            "extern_learn",
        ],
    );
    dp.apply(&DataplaneOp::AddRemoteFdb {
        vni: vni(100),
        mac: wanted,
        vlan: Some(10),
        dst: "127.0.0.20".parse().unwrap(),
    })
    .await
    .unwrap();

    let before = raw_fdb_rows();
    assert!(
        rows_for(&before, &master_only)
            .iter()
            .any(|line| line.contains("vlan 10") && line.contains("extern_learn")),
        "fixture missing marked master-only row:\n{before}"
    );
    assert!(
        rows_for(&before, &foreign)
            .iter()
            .any(|line| line.contains("vlan 10") && line.contains("master")),
        "fixture missing foreign master row:\n{before}"
    );
    assert!(
        rows_for(&before, &mixed)
            .iter()
            .any(|line| line.contains("src_vni 100") && line.contains("127.0.0.99")),
        "fixture missing our marked self leg:\n{before}"
    );
    let dump = dp.dump_snapshot().await.unwrap();
    let row = dump
        .find_fdb_in_vlan(vni(100), master_only, Some(10))
        .expect("master leg must still be attributed");
    assert!(row.flags.master && row.dst.is_none());
    let mut macs = RemoteMacTable::builder();
    macs.insert(
        vni(200),
        wanted,
        RemoteMacEntry {
            remote_vtep_ip: "127.0.0.21".parse().unwrap(),
            mobility_sequence: None,
            alias_vtep_ips: vec![],
            alias_group_key: None,
            single_active_backup_vtep_ip: None,
            source: RemoteMacSource::EvpnRibBestPath,
        },
    )
    .unwrap();
    let mut intent = DataplaneIntent {
        generation: 1,
        instances: Arc::new(table),
        remote_macs: Arc::new(macs.build()),
        ..DataplaneIntent::empty()
    };
    let (tx, rx) = tokio::sync::watch::channel(Arc::new(intent.clone()));
    let (reports, mut report_rx) = tokio::sync::mpsc::channel(64);
    let stop = tokio_util::sync::CancellationToken::new();
    let cfg = ReconcileActorConfig {
        fdb_adoption_reap_deferral: Duration::ZERO,
        ..ReconcileActorConfig::for_tests()
    };
    let actor = tokio::spawn(ReconcileActor::new(cfg, dp, rx, reports, stop.clone()).run());
    for generation in 1..=2 {
        intent.generation = generation;
        tx.send(Arc::new(intent.clone())).unwrap();
        let report = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let report = report_rx.recv().await.unwrap();
                if report.intent_generation == generation {
                    break report;
                }
            }
        })
        .await
        .unwrap();
        assert!(report.failed.is_empty(), "{:?}", report.failed);
        if generation == 2 {
            assert!(
                report.applied.is_empty(),
                "steady MAC rewritten: {:?}",
                report.applied
            );
        }
    }
    // Read the kernel before graceful shutdown, whose drain removes every
    // row this process owns.
    let rows = raw_fdb_rows();
    stop.cancel();
    actor.await.unwrap();

    let via = |mac, fragments: &[&str]| {
        rows_for(&rows, &mac)
            .iter()
            .any(|line| fragments.iter().all(|s| line.contains(s)))
    };
    let preserved = (
        via(master_only, &["vlan 10", "master", "extern_learn"]),
        rows_for(&rows, &mixed).iter().any(|line| {
            line.contains("vlan 10") && line.contains("master") && !line.contains("extern_learn")
        }),
        via(mixed, &["src_vni 100", "127.0.0.99", "extern_learn"]),
    );
    assert_eq!(
        preserved,
        (true, true, true),
        "unstamped master, foreign dynamic master, marked self:\n{rows}"
    );
    assert!(via(foreign, &["vlan 10", "master"]), "{rows}");
    assert!(via(wanted, &["vlan 20", "master"]), "{rows}");
    assert!(via(wanted, &["src_vni 200", "127.0.0.21"]), "{rows}");
    assert_eq!(
        rows_for(&rows, &wanted).len(),
        2,
        "VNI 100 two-leg leftover survived:\n{rows}"
    );
}

// ─── review 2: foreign bridge-master leg and FDB-referenced NHG ──────
//
// An alias-group MAC is programmed as an FDB-NHG row: a VXLAN-self leg
// carrying `NDA_NH_ID`, plus the bridge-master leg the kernel derives
// from the same write. When another writer replaces just the
// bridge-master leg with an unmarked dynamic entry, the merged MAC is
// foreign, but the VXLAN-self leg still references the nexthop group.
// The actor must relinquish the MAC without deleting kernel nexthop
// objects an FDB row still references: deleting the group cascades to
// the self leg. An untouched control MAC proves ordinary withdrawal
// still tears its group, members, and row down.

fn ipa(s: &str) -> IpAddr {
    s.parse().unwrap()
}

fn alias_entry(primary: &str, alias: &str, seed: u8) -> RemoteMacEntry {
    RemoteMacEntry {
        remote_vtep_ip: ipa(primary),
        mobility_sequence: None,
        alias_vtep_ips: vec![ipa(alias)],
        alias_group_key: Some((EthernetSegmentIdentifier::new([seed; 10]), EthernetTagId(0))),
        single_active_backup_vtep_ip: None,
        source: RemoteMacSource::EvpnRibBestPath,
    }
}

fn parse_nh_id(token: &str) -> Option<u32> {
    let token = token.trim_end_matches(',');
    match token.strip_prefix("0x") {
        Some(hex) => u32::from_str_radix(hex, 16).ok(),
        None => token.parse().ok(),
    }
}

#[derive(Debug, Default)]
struct NexthopView {
    members_by_ip: BTreeMap<IpAddr, u32>,
    groups: BTreeMap<u32, Vec<u32>>,
}

fn nexthop_view() -> NexthopView {
    let out = run("ip", &["nexthop", "show"]);
    let text = String::from_utf8_lossy(&out.stdout);
    let mut view = NexthopView::default();
    for line in text.lines() {
        let tokens: Vec<&str> = line.split_whitespace().collect();
        let Some(id_pos) = tokens.iter().position(|t| *t == "id") else {
            continue;
        };
        let Some(id) = tokens.get(id_pos + 1).and_then(|t| parse_nh_id(t)) else {
            continue;
        };
        if let Some(group_pos) = tokens.iter().position(|t| *t == "group") {
            let Some(field) = tokens.get(group_pos + 1) else {
                continue;
            };
            let members: Vec<u32> = field.split('/').filter_map(parse_nh_id).collect();
            if !members.is_empty() {
                view.groups.insert(id, members);
            }
        } else if let Some(via_pos) = tokens.iter().position(|t| *t == "via")
            && let Some(ip) = tokens.get(via_pos + 1).and_then(|t| t.parse().ok())
        {
            view.members_by_ip.insert(ip, id);
        }
    }
    view
}

fn group_for(view: &NexthopView, ips: &[IpAddr]) -> u32 {
    let member_ids: Vec<u32> = ips
        .iter()
        .map(|ip| {
            *view
                .members_by_ip
                .get(ip)
                .unwrap_or_else(|| panic!("no per-VTEP nexthop for {ip}: {view:?}"))
        })
        .collect();
    view.groups
        .iter()
        .find(|(_, members)| member_ids.iter().all(|id| members.contains(id)))
        .map(|(group, _)| *group)
        .unwrap_or_else(|| panic!("no group over {member_ids:?}: {view:?}"))
}

/// The FDB row is foreign (unmarked dynamic master) but the VXLAN-self
/// leg still references `group_id`; both distinct legs, the group, and
/// every member must survive.
fn assert_nhg_survives(stage: &str, mac: MacAddress, ips: &[IpAddr], group_id: u32) {
    let view = nexthop_view();
    assert!(
        view.groups.contains_key(&group_id),
        "{stage}: FDB-referenced nexthop group {group_id} was deleted: {view:?}"
    );
    for ip in ips {
        assert!(
            view.members_by_ip.contains_key(ip),
            "{stage}: per-VTEP nexthop for {ip} was deleted: {view:?}"
        );
    }
    let rows = raw_fdb_rows();
    let lines = rows_for(&rows, &mac);
    assert!(
        lines
            .iter()
            .any(|l| l.contains(&format!("nhid {group_id}")) && l.contains("self")),
        "{stage}: owned VXLAN-self leg referencing nhid {group_id} was deleted: {lines:?}"
    );
    assert!(
        lines
            .iter()
            .any(|l| l.contains("vlan 10") && l.contains("master") && !l.contains("extern_learn")),
        "{stage}: foreign dynamic bridge-master leg was not preserved: {lines:?}"
    );
}

async fn wait_for_generation(
    rx: &mut tokio::sync::mpsc::Receiver<rustbgpd_evpn::DataplaneReport>,
    generation: u64,
) -> rustbgpd_evpn::DataplaneReport {
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let report = rx.recv().await.expect("actor report channel closed");
            if report.intent_generation >= generation {
                return report;
            }
        }
    })
    .await
    .unwrap_or_else(|_| panic!("timed out waiting for intent generation {generation}"))
}

#[tokio::test]
async fn foreign_bridge_master_leg_keeps_fdb_referenced_nexthop_group() {
    const MARKER: &str = "svd-nhg-master-foreign";
    if !netns_gate() {
        eprintln!("skipping: set EVPN_LINUX_NETNS=1 to run privileged netns test");
        return;
    }
    if std::env::var("RUSTBGPD_NETNS_INNER").as_deref() == Ok(MARKER) {
        foreign_bridge_master_leg_keeps_fdb_referenced_nexthop_group_inner().await;
        return;
    }

    let ns = NetnsFixture::create("svd-nhg-master-foreign");
    setup_svd_topology(&ns);

    let exe = std::env::current_exe().expect("self-exe");
    let test_name = "foreign_bridge_master_leg_keeps_fdb_referenced_nexthop_group";
    let status = Command::new("ip")
        .args(["netns", "exec", &ns.name])
        .arg(&exe)
        .args(["--exact", "--nocapture", test_name])
        .env("RUSTBGPD_NETNS_INNER", MARKER)
        .env("EVPN_LINUX_NETNS", "1")
        .status()
        .expect("spawn inner");
    assert!(status.success(), "inner test invocation failed");
}

async fn foreign_bridge_master_leg_keeps_fdb_referenced_nexthop_group_inner() {
    let mut dp = LinuxDataplane::connect()
        .await
        .expect("netlink connect inside netns");
    let table = table_with_svd_instances();
    let probes = dp.probe(&table).await.expect("probe");
    assert!(
        matches!(probes.get(vni(100)), Some(InstanceProbe::Ready)),
        "SVD VNI 100 must be Ready: {probes:?}"
    );

    let victim = mac(0x51);
    let control = mac(0x52);
    let victim_ips = [ipa("10.0.0.2"), ipa("10.0.0.3")];
    let control_ips = [ipa("10.0.0.4"), ipa("10.0.0.5")];

    let mut macs = RemoteMacTable::builder();
    macs.insert(vni(100), victim, alias_entry("10.0.0.2", "10.0.0.3", 7))
        .unwrap();
    macs.insert(vni(100), control, alias_entry("10.0.0.4", "10.0.0.5", 8))
        .unwrap();

    let mut intent = DataplaneIntent {
        generation: 1,
        instances: Arc::new(table),
        remote_macs: Arc::new(macs.build()),
        ..DataplaneIntent::empty()
    };
    let (tx, rx) = tokio::sync::watch::channel(Arc::new(intent.clone()));
    let (reports, mut report_rx) = tokio::sync::mpsc::channel(64);
    let stop = tokio_util::sync::CancellationToken::new();
    let cfg = ReconcileActorConfig {
        coalesce_window: Duration::ZERO,
        periodic_dump: Duration::from_secs(4),
        ..ReconcileActorConfig::for_tests()
    };
    let actor = tokio::spawn(ReconcileActor::new(cfg, dp, rx, reports, stop.clone()).run());

    let first = wait_for_generation(&mut report_rx, 1).await;
    assert!(
        first.failed.is_empty(),
        "install failed: {:?}",
        first.failed
    );

    let view = nexthop_view();
    let victim_group = group_for(&view, &victim_ips);
    let control_group = group_for(&view, &control_ips);
    assert_ne!(victim_group, control_group);
    let control_members: Vec<u32> = control_ips
        .iter()
        .map(|ip| *view.members_by_ip.get(ip).expect("control member"))
        .collect();

    let rows = raw_fdb_rows();
    assert!(
        rows_for(&rows, &victim)
            .iter()
            .any(|l| { l.contains(&format!("nhid {victim_group}")) && l.contains("self") }),
        "victim self leg missing before tamper: {rows}"
    );
    assert!(
        rows_for(&rows, &victim)
            .iter()
            .any(|l| l.contains("vlan 10") && l.contains("master") && l.contains("extern_learn")),
        "victim marked master leg missing before tamper: {rows}"
    );

    // Replace only the bridge-master leg with an unmarked dynamic entry.
    // The VXLAN-self leg keeps its nhid, so an FDB row still references
    // the group.
    let victim_key = victim.to_string();
    run(
        "bridge",
        &[
            "fdb",
            "del",
            &victim_key,
            "dev",
            "vxlan0",
            "vlan",
            "10",
            "master",
        ],
    );
    run(
        "bridge",
        &[
            "fdb",
            "add",
            &victim_key,
            "dev",
            "vxlan0",
            "vlan",
            "10",
            "master",
            "dynamic",
        ],
    );
    let rows = raw_fdb_rows();
    assert!(
        rows_for(&rows, &victim)
            .iter()
            .any(|l| l.contains(&format!("nhid {victim_group}")) && l.contains("self")),
        "tamper must retain the self nhid: {rows}"
    );
    assert_nhg_survives("after tamper", victim, &victim_ips, victim_group);

    // Convergence over the foreign MAC: relinquish must not delete the
    // group or the leg the kernel FDB row still references.
    intent.generation = 2;
    tx.send(Arc::new(intent.clone())).unwrap();
    let second = wait_for_generation(&mut report_rx, 2).await;
    assert!(
        second.failed.is_empty(),
        "converge failed: {:?}",
        second.failed
    );
    assert_nhg_survives("after convergence", victim, &victim_ips, victim_group);

    // Withdraw both MACs. The untouched control tears down completely;
    // the foreign victim keeps every dependency it still references.
    intent.generation = 3;
    intent.remote_macs = Arc::new(RemoteMacTable::new());
    tx.send(Arc::new(intent.clone())).unwrap();
    let third = wait_for_generation(&mut report_rx, 3).await;
    assert!(
        third.failed.is_empty(),
        "withdraw failed: {:?}",
        third.failed
    );

    let after_withdraw = nexthop_view();
    assert!(
        !after_withdraw.groups.contains_key(&control_group),
        "control group {control_group} not cleaned up: {after_withdraw:?}"
    );
    for id in &control_members {
        assert!(
            !after_withdraw.members_by_ip.values().any(|v| v == id),
            "control member {id} not cleaned up: {after_withdraw:?}"
        );
    }
    let rows = raw_fdb_rows();
    assert!(
        rows_for(&rows, &control).is_empty(),
        "control FDB legs not cleaned up: {rows}"
    );
    assert_nhg_survives("after withdraw", victim, &victim_ips, victim_group);
    assert_eq!(
        third.fdb_nexthops.pending_delete_held_count, 3,
        "victim group + 2 members must report held_by_reference"
    );

    // Stay referenced over several periodic intervals: nothing may be deleted.
    let held_window = std::time::Instant::now();
    while held_window.elapsed() < Duration::from_secs(9) {
        let _ = tokio::time::timeout(Duration::from_millis(200), report_rx.recv()).await;
    }
    assert_nhg_survives("after several intervals", victim, &victim_ips, victim_group);

    // Last step: once both foreign legs disappear, the next periodic reference
    // check collects the held group and both members.
    run(
        "bridge",
        &[
            "fdb",
            "del",
            &victim_key,
            "dev",
            "vxlan0",
            "vlan",
            "10",
            "master",
        ],
    );
    run(
        "bridge",
        &[
            "fdb",
            "del",
            &victim_key,
            "dev",
            "vxlan0",
            "src_vni",
            "100",
            "self",
        ],
    );
    let rows = raw_fdb_rows();
    assert!(
        rows_for(&rows, &victim).is_empty(),
        "victim legs still present: {rows}"
    );
    assert!(nexthop_view().groups.contains_key(&victim_group));

    let reclaim_window = std::time::Instant::now();
    loop {
        let _ = tokio::time::timeout(Duration::from_millis(50), report_rx.recv()).await;
        let view = nexthop_view();
        // The group and its members go in separate netlink calls.
        if view.groups.is_empty() && view.members_by_ip.is_empty() {
            break;
        }
        assert!(
            reclaim_window.elapsed() < Duration::from_secs(15),
            "held group and members were not all collected after foreign row removal: {view:?}"
        );
    }

    stop.cancel();
    actor.await.expect("actor task");
}

// Use rows from the real SVD dump; inject the missing ACK at the actor's
// dataplane boundary so write/settle ordering is deterministic.
async fn prove_svd_settlement(
    table: &EvpnInstanceTable,
    steady: &rustbgpd_evpn_linux::KernelFdbEntry,
    partial: &rustbgpd_evpn_linux::KernelFdbEntry,
    partial_vni: EvpnInstanceId,
) {
    use rustbgpd_evpn_linux::InMemoryDataplane;
    use tokio::sync::{mpsc, watch};
    let dp = InMemoryDataplane::new();
    let h = dp.handle();
    let v = vni(100);
    let dst = steady.dst.unwrap();
    let mut macs = RemoteMacTable::builder();
    macs.insert(
        v,
        steady.mac,
        RemoteMacEntry {
            remote_vtep_ip: dst,
            mobility_sequence: None,
            alias_vtep_ips: vec![],
            alias_group_key: None,
            single_active_backup_vtep_ip: None,
            source: RemoteMacSource::EvpnRibBestPath,
        },
    )
    .unwrap();
    let mut intent = DataplaneIntent {
        generation: 1,
        instances: Arc::new(table.clone()),
        remote_macs: Arc::new(macs.build()),
        ..DataplaneIntent::empty()
    };
    h.set_probe(v, InstanceProbe::Ready);
    h.set_probe(partial_vni, InstanceProbe::Ready);
    h.inject_lost_reply(
        DataplaneOp::AddRemoteFdb {
            vni: v,
            vlan: steady.vlan,
            mac: steady.mac,
            dst,
        },
        false,
    );
    h.pre_load_fdb(partial_vni, partial.clone());
    let (tx, rx) = watch::channel(Arc::new(intent.clone()));
    let (reports, mut result) = mpsc::channel(8);
    let stop = tokio_util::sync::CancellationToken::new();
    let cfg = ReconcileActorConfig {
        fdb_adoption_reap_deferral: Duration::ZERO,
        ..ReconcileActorConfig::for_tests()
    };
    let actor = tokio::spawn(ReconcileActor::new(cfg, dp, rx, reports, stop.clone()).run());
    for generation in 1..=4 {
        if generation > 1 {
            intent.generation = generation;
            if generation == 4 {
                intent.remote_macs = Arc::new(RemoteMacTable::new());
            }
            tx.send(Arc::new(intent.clone())).unwrap();
        }
        let report = wait_for_generation(&mut result, generation).await;
        if generation == 1 {
            assert_eq!(report.failed.len(), 1);
            h.pre_load_fdb(v, steady.clone());
        } else if generation < 4 {
            assert!(
                report.applied.is_empty(),
                "converged SVD MAC was rewritten: {:?}",
                report.applied
            );
            assert!(
                h.kernel_snapshot()
                    .find_fdb_in_vlan(partial_vni, partial.mac, partial.vlan)
                    .is_some(),
                "settlement must not claim the other VNI's unstamped master"
            );
        } else {
            assert!(
                h.kernel_snapshot()
                    .find_fdb_in_vlan(v, steady.mac, steady.vlan)
                    .is_none(),
                "lost add was never credited; withdrawal left the row"
            );
        }
    }
    stop.cancel();
    actor.await.unwrap();
}

// ─── wanted MAC with only a bridge row ───────────────────────────────

/// One VXLAN device for VNI 100 on a bridge without VLAN filtering.
fn setup_fixed_vni_topology(ns: &NetnsFixture) {
    for line in [
        "addr add 10.255.0.10/32 dev lo",
        "link add name brvlan type bridge",
        "link set brvlan up",
        "link add name vxlan0 type vxlan id 100 local 10.255.0.10 dstport 4789 nolearning",
        "link set vxlan0 master brvlan",
        "link set vxlan0 up",
    ] {
        ns.exec("ip", &line.split(' ').collect::<Vec<_>>());
    }
}

fn bridge(line: &str) {
    run("bridge", &line.split_whitespace().collect::<Vec<_>>());
}

/// The rows of `mac`, sorted: the bridge row and the VXLAN row.
fn rows_of(mac: MacAddress) -> Vec<String> {
    let rows = run("bridge", &["-d", "fdb", "show"]).stdout;
    let rows = String::from_utf8(rows).unwrap();
    let mut rows: Vec<_> = rows_for(&rows, &mac)
        .iter()
        .map(|row| row.trim().to_string())
        .collect();
    rows.sort();
    rows
}

/// The VXLAN row of `mac`, if there is one.
fn self_row(mac: MacAddress) -> Option<String> {
    rows_of(mac).into_iter().find(|row| row.contains(" self "))
}

/// The bridge rows of `mac`.
fn master_rows(mac: MacAddress) -> Vec<String> {
    let mut rows = rows_of(mac);
    rows.retain(|row| row.contains(" master "));
    rows
}

/// A running reconcile actor and what it reported so far.
struct Actor {
    table: EvpnInstanceTable,
    intents: tokio::sync::watch::Sender<Arc<DataplaneIntent>>,
    reports: tokio::sync::mpsc::Receiver<rustbgpd_evpn::DataplaneReport>,
    stop: tokio_util::sync::CancellationToken,
    task: tokio::task::JoinHandle<()>,
    generation: u64,
    blocked: u64,
    relinquished: u64,
}

impl Actor {
    async fn start(table: &EvpnInstanceTable) -> Self {
        Self::start_with(table, ReconcileActorConfig::for_tests()).await
    }

    async fn start_with(table: &EvpnInstanceTable, cfg: ReconcileActorConfig) -> Self {
        let dp = LinuxDataplane::connect().await.unwrap();
        let (intents, rx) = tokio::sync::watch::channel(Arc::new(DataplaneIntent::empty()));
        let (tx, reports) = tokio::sync::mpsc::channel(64);
        let stop = tokio_util::sync::CancellationToken::new();
        let task = tokio::spawn(ReconcileActor::new(cfg, dp, rx, tx, stop.clone()).run());
        Self {
            table: table.clone(),
            intents,
            reports,
            stop,
            task,
            generation: 0,
            blocked: 0,
            relinquished: 0,
        }
    }

    /// Publish the wanted MACs of VNI 100, each behind one VTEP, and wait for
    /// two passes.
    async fn want(&mut self, macs: &[(MacAddress, &str)]) {
        let single = |dst| RemoteMacEntry {
            alias_vtep_ips: vec![],
            alias_group_key: None,
            ..alias_entry(dst, dst, 1)
        };
        self.want_entries(macs.iter().map(|&(mac, dst)| (mac, single(dst))))
            .await;
    }

    async fn want_entries(&mut self, macs: impl IntoIterator<Item = (MacAddress, RemoteMacEntry)>) {
        let mut remote = RemoteMacTable::builder();
        for (mac, entry) in macs {
            remote.insert(vni(100), mac, entry).unwrap();
        }
        let remote_macs = Arc::new(remote.build());
        for _ in 0..2 {
            self.generation += 1;
            let intent = DataplaneIntent {
                generation: self.generation,
                instances: Arc::new(self.table.clone()),
                remote_macs: remote_macs.clone(),
                ..DataplaneIntent::empty()
            };
            self.intents.send(Arc::new(intent)).unwrap();
            loop {
                let report = wait_for_generation(&mut self.reports, 0).await;
                assert!(report.failed.is_empty(), "{:?}", report.failed);
                self.blocked += report.foreign_state_counters.replaces_blocked;
                self.relinquished += report.foreign_state_counters.owned_relinquished;
                if report.intent_generation == self.generation {
                    break;
                }
            }
        }
    }

    async fn stop(self) {
        self.stop.cancel();
        self.task.await.unwrap();
    }
}

#[tokio::test]
async fn vlan_bum_requires_one_action_per_ce_port() {
    const NAME: &str = "vlan_bum_requires_one_action_per_ce_port";
    if !netns_gate() {
        return;
    }
    if std::env::var("RUSTBGPD_NETNS_INNER").as_deref() == Ok(NAME) {
        return check_vlan_bum().await;
    }
    let ns = NetnsFixture::create("svd-bum");
    setup_svd_topology(&ns);
    ns.exec(
        "ip",
        &[
            "link",
            "set",
            "brvlan",
            "type",
            "bridge",
            "mcast_snooping",
            "0",
        ],
    );
    for port in ["src10", "src20", "ce", "ce20", "host"] {
        let peer = format!("{port}x");
        ns.exec(
            "ip",
            &["link", "add", port, "type", "veth", "peer", "name", &peer],
        );
        ns.exec("ip", &["link", "set", port, "master", "brvlan"]);
        ns.exec("ip", &["link", "set", port, "up"]);
        ns.exec("ip", &["link", "set", &peer, "up"]);
    }
    for vid in ["10", "20"] {
        for port in ["ce", "host", &format!("src{vid}")] {
            ns.exec("bridge", &["vlan", "add", "vid", vid, "dev", port]);
        }
        ns.exec(
            "bridge",
            &[
                "fdb",
                "replace",
                "02:00:00:00:00:99",
                "dev",
                "ce",
                "master",
                "static",
                "vlan",
                vid,
            ],
        );
    }
    ns.exec("bridge", &["vlan", "add", "vid", "1", "dev", "ce"]);
    // An upper of the managed bridge that is a port of another bridge, where
    // an operator turned flooding off.
    ns.exec("ip", &["link", "add", "foreign", "type", "bridge"]);
    ns.exec(
        "ip",
        &[
            "link", "add", "link", "brvlan", "name", "upper", "type", "vlan", "id", "10",
        ],
    );
    ns.exec("ip", &["link", "set", "upper", "master", "foreign"]);
    ns.exec(
        "bridge",
        &[
            "link",
            "set",
            "dev",
            "upper",
            "flood",
            "off",
            "mcast_flood",
            "off",
            "bcast_flood",
            "off",
        ],
    );
    ns.exec(
        "bridge",
        &[
            "fdb",
            "replace",
            "02:00:00:00:00:98",
            "dev",
            "host",
            "master",
            "static",
            "vlan",
            "10",
        ],
    );
    let status = Command::new("ip")
        .args(["netns", "exec", &ns.name])
        .arg(std::env::current_exe().unwrap())
        .args(["--exact", "--nocapture", NAME])
        .env("RUSTBGPD_NETNS_INNER", NAME)
        .status()
        .unwrap();
    assert!(status.success());
}

// The known unicast is sent last to the same egress queue. Receiving it
// proves the path works even when the three flooded frames are suppressed.
fn check_flood(vid: &str, receiver: &str, expected: &str) {
    run(
        "python3",
        &[
            "-c",
            r"
import socket, struct, sys
vid, receiver, expected = sys.argv[1:]
def packet(dev):
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
    s.bind((dev, 0))
    s.settimeout(2)
    return s
tx, rx = packet('src' + vid + 'x'), packet(receiver)
known = '020000000098' if receiver == 'hostx' else '020000000099'
destinations = ['ffffffffffff', '01005e010101', '020000000011', known]
for dst in destinations:
    tx.send(bytes.fromhex(dst + '0200000000038100') + struct.pack('!HH', int(vid), 0x88b5) + b'x'*50)
seen = []
while destinations[-1] not in seen:
    frame = rx.recv(2048)
    if frame.endswith(b'x'*50):
        seen.append(frame[:6].hex())
assert seen == (destinations if expected == 'allow' else destinations[-1:]), (vid, receiver, expected, seen)
",
            vid,
            receiver,
            expected,
        ],
    );
}

async fn check_vlan_bum() {
    use rustbgpd_evpn::{BumEnforcementReadiness, DfRole, InstanceState};

    let mut cfg = ReconcileActorConfig::for_tests();
    cfg.apply_bum_enforcement = false;
    let table = table_with_svd_instances();
    let mut actor = Actor::start_with(&table, cfg).await;
    let mut intent = DataplaneIntent {
        generation: 1,
        instances: Arc::new(table.clone()),
        ..DataplaneIntent::empty()
    };
    let esi = EthernetSegmentIdentifier::new([1; 10]);
    for raw in [100, 200] {
        Arc::make_mut(&mut intent.bum_enforcement)
            .insert(esi, vni(raw), DfRole::NonDf, "brvlan".into())
            .port = Some("ce".into());
    }
    actor.intents.send(Arc::new(intent.clone())).unwrap();
    let report = wait_for_generation(&mut actor.reports, 1).await;
    assert_eq!(report.instance_status.len(), 2);
    for row in report.instance_status {
        assert_eq!(row.state, InstanceState::Ready);
    }
    check_flood("10", "cex", "allow");
    actor.stop().await;

    // The former daemon was killed with the trunk suppressed.
    bridge("link set dev ce flood off mcast_flood off bcast_flood off");
    check_flood("20", "cex", "suppress");
    cfg.apply_bum_enforcement = true;
    let mut actor = Actor::start_with(&table, cfg).await;
    for (generation, first, second) in [
        (1, DfRole::NonDf, DfRole::Df),
        (2, DfRole::NonDf, DfRole::NonDf),
        (3, DfRole::NonDf, DfRole::Df),
        (4, DfRole::NonDf, DfRole::Df),
        (5, DfRole::Df, DfRole::NonDf),
        (6, DfRole::Df, DfRole::NonDf),
    ] {
        if generation == 4 {
            bridge("vlan del dev ce vid 20");
            bridge("vlan add dev ce20 vid 20");
            bridge("fdb replace 02:00:00:00:00:99 dev ce20 master static vlan 20");
        } else if generation == 6 {
            bridge("link set dev ce20 flood on mcast_flood on bcast_flood on");
        }
        intent.generation = generation;
        intent.bum_enforcement = Arc::default();
        for (raw, role) in [(100, first), (200, second)] {
            let port = if generation >= 4 && raw == 200 {
                "ce20"
            } else {
                "ce"
            };
            let segment = if port == "ce20" {
                EthernetSegmentIdentifier::new([2; 10])
            } else {
                esi
            };
            Arc::make_mut(&mut intent.bum_enforcement)
                .insert(segment, vni(raw), role, "brvlan".into())
                .port = Some(port.into());
        }
        actor.intents.send(Arc::new(intent.clone())).unwrap();
        let report = wait_for_generation(&mut actor.reports, generation).await;
        assert!(report.failed.is_empty(), "{:?}", report.failed);
        assert_eq!(report.instance_status.len(), 2);
        assert_eq!(report.bum_enforcement.len(), 2);
        for row in &report.instance_status {
            assert!(row.bridge_mac.is_some(), "{row:?}");
            // VLAN 20 forwards there, so only VLAN 10 is at fault.
            if matches!(generation, 1 | 3) && row.vni == vni(100) {
                assert_eq!(row.state, InstanceState::NotReady);
                assert!(row.message.as_ref().unwrap().contains("port-wide"));
            } else {
                assert_eq!(row.state, InstanceState::Ready, "{row:?}");
            }
        }
        let upper = Command::new("bridge")
            .args(["-d", "link", "show", "dev", "upper"])
            .output()
            .unwrap();
        let upper = String::from_utf8(upper.stdout).unwrap();
        for flag in [" flood off", "mcast_flood off", "bcast_flood off"] {
            assert!(upper.contains(flag), "{upper}");
        }
        for row in &report.bum_enforcement {
            assert_eq!(
                row.readiness == BumEnforcementReadiness::Ready,
                !matches!(generation, 1 | 3) || row.vni == vni(200),
                "{row:?}"
            );
        }
        match generation {
            2 => {
                check_flood("10", "cex", "suppress");
                check_flood("20", "cex", "suppress");
                check_flood("10", "hostx", "allow");
            }
            1 | 3 => {
                check_flood("10", "cex", "allow");
                check_flood("20", "cex", "allow");
            }
            4 => {
                check_flood("10", "cex", "suppress");
                check_flood("20", "ce20x", "allow");
            }
            _ => {
                check_flood("10", "cex", "allow");
                check_flood("20", "ce20x", "suppress");
            }
        }
    }
    // The suppressed port ce20 moves to a bridge that the daemon does not
    // manage, where another program keeps its flooding off. In one batch,
    // because the link events start a pass at once.
    let mut batch = Command::new("ip")
        .args(["-batch", "-"])
        .stdin(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    std::io::Write::write_all(
        batch.stdin.as_mut().unwrap(),
        b"link set ce20 master foreign\n\
          link set ce20 type bridge_slave flood off mcast_flood off bcast_flood off\n",
    )
    .unwrap();
    assert!(batch.wait_with_output().unwrap().status.success());
    let ce20_is_left_alone = || {
        let out = Command::new("bridge")
            .args(["-d", "link", "show", "dev", "ce20"])
            .output()
            .unwrap();
        let out = String::from_utf8(out.stdout).unwrap();
        for state in [
            "master foreign",
            " flood off",
            "mcast_flood off",
            "bcast_flood off",
        ] {
            assert!(out.contains(state), "{state}: {out}");
        }
    };
    intent.generation = 7;
    Arc::make_mut(&mut intent.bum_enforcement)
        .insert(esi, vni(100), DfRole::NonDf, "brvlan".into())
        .port = Some("ce".into());
    actor.intents.send(Arc::new(intent)).unwrap();
    wait_for_generation(&mut actor.reports, 7).await;
    check_flood("10", "cex", "suppress");
    ce20_is_left_alone();
    // A stop restores only the port that is still in its bridge.
    actor.stop().await;
    check_flood("10", "cex", "allow");
    ce20_is_left_alone();
}

/// A single-active segment blocks each port. Where the segment is removed, or
/// the daemon stops, a port that is still in its bridge forwards again. One
/// that has just moved to another bridge keeps the state that another program
/// gave it there.
#[tokio::test]
async fn blocked_port_is_restored_only_in_its_bridge() {
    const NAME: &str = "blocked_port_is_restored_only_in_its_bridge";
    if !netns_gate() {
        return;
    }
    if std::env::var("RUSTBGPD_NETNS_INNER").as_deref() == Ok(NAME) {
        return check_blocked_ports().await;
    }
    let ns = NetnsFixture::create("svd-gate");
    setup_fixed_vni_topology(&ns);
    for line in ["link add foreign type bridge", "link set foreign up"] {
        ns.exec("ip", &line.split(' ').collect::<Vec<_>>());
    }
    for port in ["ce1", "ce2", "ce3", "ce4"] {
        for line in [
            format!("link add {port} type veth peer name {port}x"),
            format!("link set {port} master brvlan"),
            format!("link set {port} up"),
            format!("link set {port}x up"),
        ] {
            ns.exec("ip", &line.split(' ').collect::<Vec<_>>());
        }
    }
    let status = Command::new("ip")
        .args(["netns", "exec", &ns.name])
        .arg(std::env::current_exe().unwrap())
        .args(["--exact", "--nocapture", NAME])
        .env("RUSTBGPD_NETNS_INNER", NAME)
        .status()
        .unwrap();
    assert!(status.success());
}

async fn check_blocked_ports() {
    let expect = |port: &str, state: &str| {
        let out = run("bridge", &["-d", "link", "show", "dev", port]).stdout;
        let out = String::from_utf8(out).unwrap();
        assert!(out.contains(state), "{port}, expected {state}: {out}");
    };
    // The actor runs on this thread, so it sees nothing before the next await.
    let move_away = |port: &str| {
        run("ip", &["link", "set", port, "master", "foreign"]);
        expect(port, "master foreign state forwarding");
        bridge(&format!("link set dev {port} state 0"));
    };
    let table = fixed_vni_table();
    let mut cfg = ReconcileActorConfig::for_tests();
    cfg.apply_bum_enforcement = true;
    let mut actor = Actor::start_with(&table, cfg).await;
    for (generation, blocked) in [(1, &["ce1", "ce2", "ce3", "ce4"][..]), (2, &["ce3", "ce4"])] {
        let mut intent = DataplaneIntent {
            generation,
            instances: Arc::new(table.clone()),
            ..DataplaneIntent::empty()
        };
        for port in blocked {
            Arc::make_mut(&mut intent.bum_enforcement).set_ac_gate(
                EthernetSegmentIdentifier::new([port.as_bytes()[2]; 10]),
                (*port).to_string(),
                rustbgpd_evpn::AcGateState::Blocked,
            );
        }
        if generation == 2 {
            move_away("ce1");
        }
        actor.intents.send(Arc::new(intent)).unwrap();
        wait_for_generation(&mut actor.reports, generation).await;
        for port in blocked {
            expect(port, "master brvlan state disabled");
        }
        // The daemon's own writes can start further passes.
        let quiet = Duration::from_millis(500);
        while tokio::time::timeout(quiet, actor.reports.recv())
            .await
            .is_ok()
        {}
    }
    expect("ce1", "master foreign state disabled");
    expect("ce2", "master brvlan state forwarding");
    move_away("ce3");
    actor.stop().await;
    expect("ce1", "master foreign state disabled");
    expect("ce3", "master foreign state disabled");
    expect("ce4", "master brvlan state forwarding");
}

#[tokio::test]
async fn wanted_mac_with_only_a_bridge_row_is_installed() {
    if !netns_gate() {
        eprintln!("skipping: set EVPN_LINUX_NETNS=1 to run privileged netns test");
        return;
    }
    let test_name = "wanted_mac_with_only_a_bridge_row_is_installed";
    match std::env::var("RUSTBGPD_NETNS_INNER").as_deref() {
        Ok("shared") => {
            lone_bridge_row(&table_with_svd_instances(), "vlan 10").await;
            return flushed_group_mac(&table_with_svd_instances(), "vlan 10").await;
        }
        Ok("fixed") => {
            lone_bridge_row(&fixed_vni_table(), "").await;
            return flushed_group_mac(&fixed_vni_table(), "").await;
        }
        _ => {}
    }
    for (topology, setup) in [
        ("shared", setup_svd_topology as fn(&NetnsFixture)),
        ("fixed", setup_fixed_vni_topology),
    ] {
        let ns = NetnsFixture::create(topology);
        setup(&ns);
        let status = Command::new("ip")
            .args(["netns", "exec", &ns.name])
            .arg(std::env::current_exe().unwrap())
            .args(["--exact", "--nocapture", test_name])
            .env("RUSTBGPD_NETNS_INNER", topology)
            .status()
            .unwrap();
        assert!(status.success(), "{topology}");
    }
}

fn fixed_vni_table() -> EvpnInstanceTable {
    let mut table = EvpnInstanceTable::new();
    let instance = table_with_svd_instances()
        .get(vni(100))
        .unwrap()
        .clone()
        .with_bridge_vlan(None);
    table.insert(instance).unwrap();
    table
}

/// `vlan` scopes bridge rows to the VLAN of VNI 100, if it has one.
async fn lone_bridge_row(table: &EvpnInstanceTable, vlan: &str) {
    const DST: &str = "127.0.0.20";
    const OTHER: &str = "127.0.0.99";
    let shared = !vlan.is_empty();
    let src_vni = if shared { "src_vni 100" } else { "" };
    let goes_to = |mac, dst| self_row(mac).is_some_and(|row| row.contains(dst));

    // Our own leftover: the VXLAN row is lost and repaired, then the MAC is
    // withdrawn. Only the bridge row stays.
    let ours = mac(0x51);
    let mut actor = Actor::start(table).await;
    actor.want(&[(ours, DST)]).await;
    let leftover = master_rows(ours);
    assert!(!leftover.is_empty() && goes_to(ours, DST));
    bridge(&format!(
        "fdb del {ours} dev vxlan0 self dst {DST} {src_vni}"
    ));
    assert_eq!(rows_of(ours), leftover);
    actor.want(&[(ours, DST)]).await;
    assert!(goes_to(ours, DST), "lost row was not repaired");
    actor.want(&[]).await;
    assert_eq!(rows_of(ours), leftover, "withdrawal");
    actor.want(&[(ours, DST)]).await;
    assert!(goes_to(ours, DST), "not installed again");
    actor.want(&[(ours, OTHER)]).await;
    assert!(goes_to(ours, OTHER), "new VTEP");
    assert_eq!((actor.blocked, actor.relinquished), (0, 0));
    actor.stop().await;
    assert_eq!(rows_of(ours), leftover, "shutdown");

    let mut actor = Actor::start(table).await;
    actor.want(&[(ours, DST)]).await;
    assert!(goes_to(ours, DST), "not installed after a restart");
    assert_eq!(master_rows(ours), leftover);

    // Another program's bridge row can look the same. It stays as it is.
    let theirs = mac(0x52);
    bridge(&format!(
        "fdb add {theirs} dev vxlan0 master {vlan} extern_learn"
    ));
    let before = rows_of(theirs);
    actor.want(&[(theirs, DST)]).await;
    assert!(goes_to(theirs, DST));
    assert_eq!(master_rows(theirs), before);
    actor.want(&[]).await;
    assert_eq!(rows_of(theirs), before);

    // That program then writes its own VXLAN row over ours: it wins.
    actor.want(&[(theirs, DST)]).await;
    assert_eq!((actor.blocked, actor.relinquished), (0, 0));
    bridge(&format!(
        "fdb del {theirs} dev vxlan0 self dst {DST} {src_vni}"
    ));
    bridge(&format!(
        "fdb add {theirs} dev vxlan0 self dst {OTHER} {src_vni} extern_learn permanent"
    ));
    let before = rows_of(theirs);
    assert!(goes_to(theirs, OTHER));
    assert!(
        self_row(theirs).unwrap().contains("permanent"),
        "{before:?}"
    );
    actor.want(&[(theirs, DST)]).await;
    assert_eq!(rows_of(theirs), before);
    assert_eq!(actor.relinquished, 1);
    actor.want(&[(theirs, DST)]).await;
    actor.want(&[]).await;
    actor.want(&[(theirs, DST)]).await;
    actor.want(&[]).await;
    assert_eq!(rows_of(theirs), before);

    // A static row and a row on another port block the MAC.
    run("ip", &["link", "add", "port0", "type", "dummy"]);
    run("ip", &["link", "set", "port0", "master", "brvlan", "up"]);
    if shared {
        bridge("vlan add vid 10 dev port0");
    }
    let (fixed, marked, elsewhere) = (mac(0x53), mac(0x54), mac(0x55));
    bridge(&format!("fdb add {fixed} dev vxlan0 master {vlan} static"));
    bridge(&format!(
        "fdb add {marked} dev vxlan0 master {vlan} extern_learn"
    ));
    bridge(&format!(
        "fdb replace {marked} dev vxlan0 master {vlan} static"
    ));
    bridge(&format!(
        "fdb add {elsewhere} dev port0 master {vlan} static"
    ));
    let mut blocking = vec![fixed, marked, elsewhere];
    let other_vlan = mac(0x56);
    if shared {
        bridge(&format!(
            "fdb add {other_vlan} dev vxlan0 master vlan 20 extern_learn"
        ));
    } else {
        // Without VLAN filtering our write also reaches VLAN 1.
        bridge(&format!(
            "fdb add {other_vlan} dev vxlan0 master vlan 1 extern_learn"
        ));
        blocking.push(other_vlan);
        // An operator can make the VLAN 1 copy of a marked row static.
        let pin = |mac| {
            bridge(&format!(
                "fdb replace {mac} dev vxlan0 master static vlan 1"
            ));
            assert!(master_rows(mac).iter().any(|row| row.contains("static")));
        };
        let pinned = mac(0x57);
        bridge(&format!("fdb add {pinned} dev vxlan0 master extern_learn"));
        pin(pinned);
        blocking.push(pinned);
        // That does not stop the withdrawal of our own rows: a normal pair,
        // and a VXLAN row alone.
        let (pair, alone) = (mac(0x58), mac(0x59));
        bridge(&format!("fdb add {alone} dev vxlan0 master extern_learn"));
        actor.want(&[(pair, DST), (alone, DST)]).await;
        pin(pair);
        pin(alone);
        let left = master_rows(alone);
        let counts = (actor.blocked, actor.relinquished);
        actor.want(&[]).await;
        assert_eq!(rows_of(pair), Vec::<String>::new());
        assert_eq!(rows_of(alone), left);
        assert_eq!((actor.blocked, actor.relinquished), counts);
    }
    // The same for a MAC that was ours when its VXLAN row got lost.
    let pins: &[(u8, &str)] = if shared {
        &[(0x5a, vlan)]
    } else {
        &[(0x5a, ""), (0x5b, "vlan 1")]
    };
    for &(id, scope) in pins {
        let pinned = mac(id);
        actor.want(&[(pinned, DST)]).await;
        bridge(&format!(
            "fdb replace {pinned} dev vxlan0 master static {scope}"
        ));
        bridge(&format!(
            "fdb del {pinned} dev vxlan0 self dst {DST} {src_vni}"
        ));
        let before = rows_of(pinned);
        let counts = (actor.blocked, actor.relinquished);
        actor.want(&[(pinned, DST)]).await;
        assert_eq!(rows_of(pinned), before);
        assert_eq!(
            (actor.blocked, actor.relinquished),
            (counts.0 + 1, counts.1 + 1),
            "{before:?}"
        );
    }
    for mac in blocking {
        let before = rows_of(mac);
        eprintln!("{before:?}");
        let blocked = actor.blocked;
        actor.want(&[(mac, DST)]).await;
        assert_eq!(rows_of(mac), before);
        assert_eq!(actor.blocked, blocked + 1, "{before:?}");
    }
    if shared {
        let before = rows_of(other_vlan);
        actor.want(&[(other_vlan, DST)]).await;
        assert!(goes_to(other_vlan, DST));
        actor.want(&[]).await;
        assert_eq!(rows_of(other_vlan), before);
    }
    actor.stop().await;
}

/// The same for a MAC on a nexthop group.
async fn flushed_group_mac(table: &EvpnInstanceTable, vlan: &str) {
    let entry = || alias_entry("127.0.0.20", "127.0.0.21", 1);
    let nhid = |mac| {
        let row = self_row(mac)?;
        let id = row.split("nhid ").nth(1)?.split(' ').next()?;
        Some((id.to_string(), row))
    };
    let members = |id: &str| {
        let group = run("ip", &["nexthop", "show", "id", id]).stdout;
        let group = String::from_utf8(group).unwrap();
        let ids = group.split("group ").nth(1).unwrap();
        ids.split(' ').next().unwrap().split('/').count()
    };
    let nexthops = || run("ip", &["nexthop", "show"]).stdout;

    let ours = mac(0x61);
    let mut actor = Actor::start(table).await;
    actor.want_entries([(ours, entry())]).await;
    let leftover = master_rows(ours);
    let (group, _) = nhid(ours).expect("installed on a group");
    bridge("fdb flush dev vxlan0");
    assert_eq!(rows_of(ours), leftover);
    actor.want_entries([(ours, entry())]).await;
    let (repaired, row) = nhid(ours).expect("repaired");
    assert!(
        repaired == group && row.contains("extern_learn static"),
        "{row}"
    );
    assert_eq!(master_rows(ours), leftover);

    // The group gets a third member. The row stays.
    let mut grown = entry();
    grown.alias_vtep_ips.push("127.0.0.22".parse().unwrap());
    assert_eq!(members(&group), 2);
    actor.want_entries([(ours, grown)]).await;
    assert_eq!(members(&group), 3);
    assert_eq!(nhid(ours), Some((group, row)));

    actor.want(&[]).await;
    assert_eq!(rows_of(ours), leftover, "withdrawal");
    assert!(nexthops().is_empty(), "withdrawal");

    // Wanted again, then behind one VTEP and back.
    actor.want_entries([(ours, entry())]).await;
    assert!(nhid(ours).is_some(), "not installed again");
    actor.want(&[(ours, "127.0.0.20")]).await;
    assert!(self_row(ours).unwrap().contains("dst 127.0.0.20"));
    actor.want_entries([(ours, entry())]).await;
    assert!(nhid(ours).is_some(), "not back on a group");
    assert_eq!(master_rows(ours), leftover);

    // Another program's bridge row, and its own VXLAN row later.
    let theirs = mac(0x62);
    bridge(&format!(
        "fdb add {theirs} dev vxlan0 master {vlan} extern_learn"
    ));
    let before = rows_of(theirs);
    actor
        .want_entries([(ours, entry()), (theirs, entry())])
        .await;
    assert!(nhid(theirs).is_some());
    assert_eq!(master_rows(theirs), before);
    assert_eq!((actor.blocked, actor.relinquished), (0, 0));
    actor.want_entries([(ours, entry())]).await;
    assert_eq!(rows_of(theirs), before);

    // Without VLAN filtering, a static VLAN 1 copy blocks the MAC once its
    // VXLAN row is gone. It is given up and reported once.
    if vlan.is_empty() {
        let pinned = mac(0x63);
        let wanted = || [(ours, entry()), (pinned, entry())];
        actor.want_entries(wanted()).await;
        assert!(nhid(pinned).is_some());
        bridge(&format!(
            "fdb replace {pinned} dev vxlan0 master static vlan 1"
        ));
        bridge("fdb flush dev vxlan0");
        let before = rows_of(pinned);
        for _ in 0..4 {
            actor.want_entries(wanted()).await;
        }
        assert_eq!(rows_of(pinned), before);
        assert_eq!((actor.blocked, actor.relinquished), (1, 1), "{before:?}");
        assert!(nhid(ours).is_some());
    }

    actor.stop().await;
    assert_eq!(rows_of(ours), leftover, "shutdown");
    assert!(nexthops().is_empty(), "shutdown");
    let mut actor = Actor::start(table).await;
    actor.want_entries([(ours, entry())]).await;
    let (group, _) = nhid(ours).expect("not installed after a restart");
    assert_eq!(master_rows(ours), leftover);

    // Another program makes a full pair of it, on the same group. A plain
    // replace would leave the state of our row, and so its shape, as it is.
    let src_vni = if vlan.is_empty() { "" } else { "src_vni 100" };
    bridge(&format!("fdb del {ours} dev vxlan0 self {src_vni}"));
    bridge(&format!(
        "fdb add {ours} dev vxlan0 self nhid {group} {src_vni} extern_learn permanent"
    ));
    let before = rows_of(ours);
    assert!(nhid(ours).unwrap().1.contains("permanent"), "{before:?}");
    actor.want(&[]).await;
    assert_eq!(rows_of(ours), before);
    actor.stop().await;
}

/// Another controller's nexthop group on the same MAC survives our
/// withdrawal; the expected group is not guessed from a destination.
#[tokio::test]
async fn another_controllers_nexthop_group_is_preserved_on_withdrawal() {
    if !netns_gate() {
        eprintln!("skipping: set EVPN_LINUX_NETNS=1 to run privileged netns test");
        return;
    }
    let test_name = "another_controllers_nexthop_group_is_preserved_on_withdrawal";
    let (table, shared) = match std::env::var("RUSTBGPD_NETNS_INNER").as_deref() {
        Ok("fixed") => (fixed_vni_table(), false),
        Ok("shared") => (table_with_svd_instances(), true),
        _ => {
            for (case, setup) in [
                ("fixed", setup_fixed_vni_topology as fn(&NetnsFixture)),
                ("shared", setup_svd_topology),
            ] {
                let ns = NetnsFixture::create(case);
                setup(&ns);
                let status = Command::new("ip")
                    .args(["netns", "exec", &ns.name])
                    .arg(std::env::current_exe().unwrap())
                    .args(["--exact", "--nocapture", test_name])
                    .env("RUSTBGPD_NETNS_INNER", case)
                    .status()
                    .unwrap();
                assert!(status.success(), "{case}");
            }
            return;
        }
    };
    let src_vni = if shared { "src_vni 100" } else { "" };
    let plain = mac(0x93);
    let source = mac(0x94);
    let single = |dst| RemoteMacEntry {
        alias_vtep_ips: vec![],
        alias_group_key: None,
        ..alias_entry(dst, dst, 1)
    };
    let intent = |generation, want_plain| {
        let mut remote = RemoteMacTable::builder();
        if want_plain {
            remote
                .insert(vni(100), plain, single("127.0.0.40"))
                .unwrap();
        }
        remote
            .insert(vni(100), source, alias_entry("127.0.0.41", "127.0.0.42", 9))
            .unwrap();
        Arc::new(DataplaneIntent {
            generation,
            instances: Arc::new(table.clone()),
            remote_macs: Arc::new(remote.build()),
            ..DataplaneIntent::empty()
        })
    };

    // Hold the only report slot. The initial pass can install both rows,
    // but no drift wake can start another wanted pass before withdrawal.
    let dp = LinuxDataplane::connect().await.unwrap();
    let (intents, rx) = tokio::sync::watch::channel(intent(1, true));
    let (tx, mut reports) = tokio::sync::mpsc::channel(1);
    let gate = tx.clone().try_reserve_owned().unwrap();
    let stop = tokio_util::sync::CancellationToken::new();
    let actor = ReconcileActor::new(ReconcileActorConfig::for_tests(), dp, rx, tx, stop.clone());
    let task = tokio::spawn(actor.run());
    let row = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if self_row(plain).is_some_and(|row| row.contains("dst 127.0.0.40"))
                && let Some(row) = self_row(source)
            {
                break row;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("initial destination and group not installed");
    let group = row
        .split("nhid ")
        .nth(1)
        .and_then(|s| s.split_whitespace().next())
        .expect("group id");
    let show = run("ip", &["nexthop", "show", "id", group]);
    let show = String::from_utf8(show.stdout).unwrap();
    let members = show
        .split("group ")
        .nth(1)
        .and_then(|s| s.split_whitespace().next())
        .expect("group members");
    let other = "424242";
    run(
        "ip",
        &["nexthop", "add", "id", other, "fdb", "group", members],
    );
    bridge(&format!(
        "fdb del {plain} dev vxlan0 self dst 127.0.0.40 {src_vni}"
    ));
    bridge(&format!(
        "fdb add {plain} dev vxlan0 self nhid {other} {src_vni} extern_learn permanent"
    ));
    let before = rows_of(plain);
    assert!(before.iter().any(|row| row.contains(other)), "{before:?}");
    intents.send(intent(2, false)).unwrap();
    drop(gate);
    for generation in [1, 2] {
        let report = wait_for_generation(&mut reports, generation).await;
        assert_eq!(report.intent_generation, generation);
        assert!(report.failed.is_empty(), "{:?}", report.failed);
    }
    assert_eq!(rows_of(plain), before, "withdrawal deleted the replacement");
    stop.cancel();
    drop(reports);
    task.await.unwrap();
    assert_eq!(rows_of(plain), before, "shutdown deleted the replacement");
    let _ = run("ip", &["nexthop", "del", "id", other]);
}

/// A single-destination MAC withdrawn while its VXLAN device is detached
/// loses its VXLAN row once the device is back; a wanted MAC is complete.
#[tokio::test]
async fn withdrawn_single_dst_row_of_a_detached_device_is_removed_when_it_is_back() {
    if !netns_gate() {
        eprintln!("skipping: set EVPN_LINUX_NETNS=1 to run privileged netns test");
        return;
    }
    let test_name = "withdrawn_single_dst_row_of_a_detached_device_is_removed_when_it_is_back";
    const MAPPING: &str = "bridge vlan add vid 10 dev vxlan0 tunnel_info id 100";
    const ATTACH: &str = "ip link set vxlan0 master brvlan";
    const DETACH: &str = "ip link set vxlan0 nomaster";
    let (table, detach, attach) = match std::env::var("RUSTBGPD_NETNS_INNER").as_deref() {
        Ok("fixed") => (fixed_vni_table(), DETACH, vec![ATTACH]),
        Ok("shared") => (
            table_with_svd_instances(),
            DETACH,
            vec![
                ATTACH,
                "bridge link set dev vxlan0 vlan_tunnel on",
                "bridge vlan add vid 10 dev vxlan0",
                MAPPING,
            ],
        ),
        _ => {
            for (case, setup) in [
                ("fixed", setup_fixed_vni_topology as fn(&NetnsFixture)),
                ("shared", setup_svd_topology),
            ] {
                let ns = NetnsFixture::create(case);
                setup(&ns);
                let status = Command::new("ip")
                    .args(["netns", "exec", &ns.name])
                    .arg(std::env::current_exe().unwrap())
                    .args(["--exact", "--nocapture", test_name])
                    .env("RUSTBGPD_NETNS_INNER", case)
                    .status()
                    .unwrap();
                assert!(status.success(), "{case}");
            }
            return;
        }
    };
    let sh = |line: &str| {
        let (cmd, args) = line.split_once(' ').unwrap();
        run(cmd, &args.split(' ').collect::<Vec<_>>());
    };
    let (gone, kept) = (mac(0x81), mac(0x82));
    let check = std::time::Duration::from_secs(2);
    let cfg = ReconcileActorConfig {
        periodic_dump: check,
        ..ReconcileActorConfig::for_tests()
    };
    let mut actor = Actor::start_with(&table, cfg).await;
    actor
        .want(&[(gone, "127.0.0.20"), (kept, "127.0.0.21")])
        .await;
    let complete = rows_of(kept).len();
    assert!(complete >= 2, "{:?}", rows_of(kept));

    sh(detach);
    actor.want(&[(kept, "127.0.0.21")]).await;
    tokio::time::sleep(check * 2).await;
    assert!(self_row(gone).is_some(), "{:?}", rows_of(gone));
    assert!(self_row(kept).is_some(), "{:?}", rows_of(kept));

    attach.into_iter().for_each(sh);
    let back = std::time::Instant::now();
    while !rows_of(gone).is_empty() {
        assert!(back.elapsed() < check * 2, "{:?}", rows_of(gone));
        tokio::time::sleep(check / 20).await;
    }
    assert_eq!(rows_of(kept).len(), complete, "{:?}", rows_of(kept));
    actor.stop().await;
}

/// Another controller's marked VTEP at the same MAC survives our withdrawal;
/// our own row still goes when its VTEP moved and then withdrew.
#[tokio::test]
async fn another_controllers_vtep_is_preserved_on_withdrawal() {
    if !netns_gate() {
        eprintln!("skipping: set EVPN_LINUX_NETNS=1 to run privileged netns test");
        return;
    }
    let test_name = "another_controllers_vtep_is_preserved_on_withdrawal";
    let (table, shared) = match std::env::var("RUSTBGPD_NETNS_INNER").as_deref() {
        Ok("fixed") => (fixed_vni_table(), false),
        Ok("shared") => (table_with_svd_instances(), true),
        _ => {
            for (case, setup) in [
                ("fixed", setup_fixed_vni_topology as fn(&NetnsFixture)),
                ("shared", setup_svd_topology),
            ] {
                let ns = NetnsFixture::create(case);
                setup(&ns);
                let status = Command::new("ip")
                    .args(["netns", "exec", &ns.name])
                    .arg(std::env::current_exe().unwrap())
                    .args(["--exact", "--nocapture", test_name])
                    .env("RUSTBGPD_NETNS_INNER", case)
                    .status()
                    .unwrap();
                assert!(status.success(), "{case}");
            }
            return;
        }
    };
    let src_vni = if shared { "src_vni 100" } else { "" };
    let mut actor = Actor::start(&table).await;
    let replaced = mac(0x91);
    let moved = mac(0x92);
    actor
        .want(&[(replaced, "127.0.0.30"), (moved, "127.0.0.31")])
        .await;
    bridge(&format!(
        "fdb replace {replaced} dev vxlan0 self dst 127.0.0.32 {src_vni} extern_learn permanent"
    ));
    let before = rows_of(replaced);
    assert!(
        before.iter().any(|row| row.contains("127.0.0.32")),
        "{before:?}"
    );
    actor.want(&[(moved, "127.0.0.31")]).await;
    assert_eq!(rows_of(replaced), before, "replacement was deleted");
    actor.want(&[(moved, "127.0.0.33")]).await;
    assert!(
        self_row(moved).is_some_and(|row| row.contains("127.0.0.33")),
        "{:?}",
        rows_of(moved)
    );
    actor.want(&[]).await;
    assert!(rows_of(moved).is_empty(), "{:?}", rows_of(moved));
    actor.stop().await;
    assert_eq!(
        rows_of(replaced),
        before,
        "replacement was deleted at shutdown"
    );
}

/// The VXLAN device leaves its bridge, or loses the VLAN mapping of the VNI,
/// and a MAC on a nexthop group is withdrawn meanwhile. Its VXLAN row stays in
/// the kernel until the device is back, and no longer than one drift check
/// after that. A MAC that is still wanted is complete again.
#[tokio::test]
async fn withdrawn_row_of_a_detached_device_is_removed_when_it_is_back() {
    if !netns_gate() {
        eprintln!("skipping: set EVPN_LINUX_NETNS=1 to run privileged netns test");
        return;
    }
    let test_name = "withdrawn_row_of_a_detached_device_is_removed_when_it_is_back";
    const MAPPING: &str = "bridge vlan add vid 10 dev vxlan0 tunnel_info id 100";
    const ATTACH: &str = "ip link set vxlan0 master brvlan";
    const DETACH: &str = "ip link set vxlan0 nomaster";
    let (table, detach, attach) = match std::env::var("RUSTBGPD_NETNS_INNER").as_deref() {
        Ok("fixed") => (fixed_vni_table(), DETACH, vec![ATTACH]),
        Ok("shared") => (
            table_with_svd_instances(),
            DETACH,
            vec![
                ATTACH,
                "bridge link set dev vxlan0 vlan_tunnel on",
                "bridge vlan add vid 10 dev vxlan0",
                MAPPING,
            ],
        ),
        Ok("mapping") => (
            table_with_svd_instances(),
            "bridge vlan del vid 10 dev vxlan0 tunnel_info id 100",
            vec![MAPPING],
        ),
        _ => {
            for (case, setup) in [
                ("fixed", setup_fixed_vni_topology as fn(&NetnsFixture)),
                ("shared", setup_svd_topology),
                ("mapping", setup_svd_topology),
            ] {
                let ns = NetnsFixture::create(case);
                setup(&ns);
                let status = Command::new("ip")
                    .args(["netns", "exec", &ns.name])
                    .arg(std::env::current_exe().unwrap())
                    .args(["--exact", "--nocapture", test_name])
                    .env("RUSTBGPD_NETNS_INNER", case)
                    .status()
                    .unwrap();
                assert!(status.success(), "{case}");
            }
            return;
        }
    };
    let sh = |line: &str| {
        let (cmd, args) = line.split_once(' ').unwrap();
        run(cmd, &args.split(' ').collect::<Vec<_>>());
    };
    // Each MAC has a group of its own.
    let (gone, kept) = (mac(0x71), mac(0x72));
    let gone_entry = || alias_entry("127.0.0.20", "127.0.0.21", 1);
    let kept_entry = || alias_entry("127.0.0.20", "127.0.0.22", 2);
    let check = std::time::Duration::from_secs(2);
    let cfg = ReconcileActorConfig {
        periodic_dump: check,
        ..ReconcileActorConfig::for_tests()
    };
    let mut actor = Actor::start_with(&table, cfg).await;
    actor
        .want_entries([(gone, gone_entry()), (kept, kept_entry())])
        .await;
    let complete = rows_of(kept).len();
    assert_eq!(nexthop_view().groups.len(), 2);

    sh(detach);
    actor.want_entries([(kept, kept_entry())]).await;
    tokio::time::sleep(check * 2).await;
    assert!(self_row(gone).is_some() && self_row(kept).is_some());
    assert_eq!(nexthop_view().groups.len(), 2, "a group in use was deleted");

    attach.into_iter().for_each(sh);
    let back = std::time::Instant::now();
    while !rows_of(gone).is_empty() {
        assert!(back.elapsed() < check * 2, "{:?}", rows_of(gone));
        tokio::time::sleep(check / 20).await;
    }
    // The nexthop cleanup looks at a group in use once per check, too.
    tokio::time::sleep(check * 2).await;
    assert_eq!(nexthop_view().groups.len(), 1);
    assert_eq!(rows_of(kept).len(), complete, "{:?}", rows_of(kept));
    actor.want(&[]).await;
    assert_eq!(rows_of(kept), Vec::<String>::new());
    actor.stop().await;
    assert!(nexthop_view().groups.is_empty());
}
