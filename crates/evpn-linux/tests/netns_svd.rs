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

use std::net::IpAddr;
use std::process::Command;

use rustbgpd_evpn::{
    BridgeVlan, EvpnInstance, EvpnInstanceId, EvpnInstanceTable, MacAddress, RouteDistinguisher,
    RouteTarget,
};
use rustbgpd_evpn_linux::{Dataplane, DataplaneOp, InstanceProbe, LinuxDataplane, ReapOutcome};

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
    let probes = dp.probe(&table).await;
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
            &mac_str(test_mac),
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
    let partial = snapshot.find_fdb_in_vlan(vni(200), test_mac, Some(20));
    prove_svd_settlement(&table, steady, partial, vni(200)).await;
    assert!(
        steady.flags.master && steady.flags.self_flag,
        "both SVD legs must merge onto one key: {steady:?}"
    );
    let partial = partial.expect("remaining VNI 200 bridge-master leg must be attributed");
    assert_eq!(partial.dst, None);
    assert!(partial.flags.master && partial.is_extern_learned());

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
    let dump = raw_fdb();
    assert!(
        !dump.contains(&format!("{} vlan 10", mac_str(test_mac)))
            && dump.contains(&format!("{} vlan 20", mac_str(test_mac))),
        "two-leg reap left a VNI 100 leg or removed the VNI 200 master row:\n{dump}"
    );

    // A master-only leftover is reaped with a port/VLAN delete: the kernel
    // cannot match it through the source-VNI scope.
    assert_eq!(
        dp.reap_remote_fdb(vni(200), Some(20), test_mac, None, || true)
            .await
            .unwrap(),
        ReapOutcome::Removed
    );
    let dump = raw_fdb();
    assert!(
        !dump.contains(&mac_str(test_mac)),
        "master-only reap left a kernel leg behind:\n{dump}"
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
            &mac_str(foreign_mac),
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
        raw_fdb().contains(&mac_str(foreign_mac)),
        "foreign master row was deleted"
    );
}

fn mac_str(m: MacAddress) -> String {
    let o = m.octets();
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        o[0], o[1], o[2], o[3], o[4], o[5]
    )
}

fn raw_fdb() -> String {
    String::from_utf8_lossy(&run("bridge", &["-d", "fdb", "show", "dev", "vxlan0"]).stdout)
        .into_owned()
}

// Use rows from the real SVD dump; inject the missing ACK at the actor's
// dataplane boundary so write/settle ordering is deterministic.
async fn prove_svd_settlement(
    table: &EvpnInstanceTable,
    steady: &rustbgpd_evpn_linux::KernelFdbEntry,
    partial: Option<&rustbgpd_evpn_linux::KernelFdbEntry>,
    partial_vni: EvpnInstanceId,
) {
    use rustbgpd_evpn::{DataplaneIntent, RemoteMacEntry, RemoteMacSource, RemoteMacTable};
    use rustbgpd_evpn_linux::{InMemoryDataplane, ReconcileActor, ReconcileActorConfig};
    use std::{sync::Arc, time::Duration};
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
    if let Some(row) = partial {
        h.pre_load_fdb(partial_vni, row.clone());
        h.inject_lost_reply(
            DataplaneOp::RemoveRemoteFdb {
                vni: partial_vni,
                vlan: row.vlan,
                mac: row.mac,
            },
            false,
        );
    }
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
        let report = loop {
            let r = tokio::time::timeout(Duration::from_secs(2), result.recv())
                .await
                .unwrap()
                .unwrap();
            if r.intent_generation == generation {
                break r;
            }
        };
        if generation == 1 {
            assert_eq!(report.failed.len(), 1);
            h.pre_load_fdb(v, steady.clone());
        } else if generation < 4 {
            assert!(
                report.applied.is_empty(),
                "converged SVD MAC was rewritten: {:?}",
                report.applied
            );
            let row = partial.expect("SVD master-only row missing from the dump");
            assert_eq!(
                h.kernel_snapshot()
                    .find_fdb_in_vlan(partial_vni, row.mac, row.vlan)
                    .is_some(),
                generation == 2,
                "lost reap must retry the remaining master leg"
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
