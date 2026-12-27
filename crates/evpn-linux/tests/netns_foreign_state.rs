//! Privileged netns integration tests for LAN-283 foreign-state
//! ownership protection.
//!
//! Drives the real [`ReconcileActor`] + `LinuxDataplane` inside an
//! isolated network namespace and pins, against a real kernel, that:
//!
//! 1. a foreign same-key row that REPLACES a rustbgpd-owned row is
//!    never "repaired" back over (ownership is relinquished), and
//! 2. the foreign row survives rustbgpd's withdrawal and shutdown
//!    drain — for the L2 bridge FDB row and for the Gate 9 L3 triple
//!    (VRF route, L3 neighbor, L3VXLAN FDB row).
//!
//! The in-memory equivalents live in `tests/reconcile_actor.rs`; this
//! file validates that the netlink dump surfaces (FDB flags for L2,
//! the ADR-0079 marker/foreign classification for L3) really carry
//! the ownership signals the actor's guards key on.
//!
//! ## Why gated
//!
//! Creating a netns + bridge / VRF / VXLAN devices requires
//! `CAP_NET_ADMIN`. PR-CI runners don't have it, so these tests are
//! gated by the `EVPN_LINUX_NETNS=1` environment variable and skip
//! cleanly without it.
//!
//! ```bash
//! sudo -E env EVPN_LINUX_NETNS=1 \
//!   cargo test -p rustbgpd-evpn-linux --test netns_foreign_state
//! ```

#![cfg(target_os = "linux")]

use std::net::IpAddr;
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use rustbgpd_evpn::ip_vrf::{IpVrfStatus, RemoteIpPrefixEntry, RemoteIpPrefixTable};
use rustbgpd_evpn::{
    BumEnforcementTable, DataplaneIntent, EvpnInstance, EvpnInstanceId, EvpnInstanceTable, IpVrf,
    IpVrfId, IpVrfTable, Ipv4Prefix, MacAddress, RemoteMacEntry, RemoteMacSource, RemoteMacTable,
    RouteDistinguisher, RouteTarget,
};
use rustbgpd_evpn_linux::dataplane::NexthopOps;
use rustbgpd_evpn_linux::group_state::GroupOwnedMap;
use rustbgpd_evpn_linux::{
    Dataplane, DataplaneOp, FailureClass, LinuxDataplane, OwnedEntry, OwnedSet, ReconcileActor,
    ReconcileActorConfig, compute_diff,
};
use tokio::sync::{mpsc, watch};
use tokio_util::sync::CancellationToken;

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

/// Run a command in the current (inner) netns context and capture
/// stdout.
fn shell(cmd: &str, args: &[&str]) -> String {
    String::from_utf8_lossy(&run(cmd, args).stdout).into_owned()
}

struct NetnsFixture {
    name: String,
}

impl NetnsFixture {
    fn create(test_name: &str) -> Self {
        let name = format!("rustbgpd-foreign-{test_name}-{}", std::process::id());
        try_run("ip", &["netns", "delete", &name]);
        run("ip", &["netns", "add", &name]);
        run("ip", &["-n", &name, "link", "set", "lo", "up"]);
        Self { name }
    }

    fn exec(&self, cmd: &str, args: &[&str]) -> String {
        let mut full = vec!["netns", "exec", self.name.as_str(), cmd];
        full.extend(args);
        String::from_utf8_lossy(&run("ip", &full).stdout).into_owned()
    }
}

impl Drop for NetnsFixture {
    fn drop(&mut self) {
        try_run("ip", &["netns", "delete", &self.name]);
    }
}

/// Re-exec the named test inside the netns; the inner invocation
/// opens the netlink socket in the netns context.
fn run_inner(ns: &NetnsFixture, test_name: &str) {
    let exe = std::env::current_exe().expect("self-exe");
    let status = Command::new("ip")
        .args(["netns", "exec", &ns.name])
        .arg(&exe)
        .args(["--exact", "--nocapture", test_name])
        .env("RUSTBGPD_NETNS_INNER", "1")
        .env("EVPN_LINUX_NETNS", "1")
        .status()
        .expect("spawn inner");
    assert!(status.success(), "inner test invocation failed");
}

fn is_inner() -> bool {
    std::env::var("RUSTBGPD_NETNS_INNER").is_ok()
}

type SpawnedActor = (
    watch::Sender<Arc<DataplaneIntent>>,
    mpsc::Receiver<rustbgpd_evpn::DataplaneReport>,
    CancellationToken,
    tokio::task::JoinHandle<()>,
);

async fn spawn_reconcile_actor() -> SpawnedActor {
    spawn_reconcile_actor_with(ReconcileActorConfig::for_tests()).await
}

async fn spawn_reconcile_actor_with(config: ReconcileActorConfig) -> SpawnedActor {
    let dataplane = LinuxDataplane::connect()
        .await
        .expect("netlink connect inside netns");
    let (intent_tx, intent_rx) = watch::channel(Arc::new(DataplaneIntent::empty()));
    let (report_tx, report_rx) = mpsc::channel(16);
    let shutdown = CancellationToken::new();
    let actor = ReconcileActor::new(config, dataplane, intent_rx, report_tx, shutdown.clone());
    let actor_join = tokio::spawn(actor.run());
    (intent_tx, report_rx, shutdown, actor_join)
}

/// Wait for the first report at or past `generation`. Its
/// `foreign_state_counters` are replaced by the sum over every report
/// received while waiting. The counters are per pass, and a pass woken
/// by a kernel event (for example the bridge's delayed operstate
/// `RTM_NEWLINK` after setup) can observe the test's last kernel write
/// before the pass for the next intent generation does.
async fn wait_for_report_generation(
    report_rx: &mut mpsc::Receiver<rustbgpd_evpn::DataplaneReport>,
    generation: u64,
) -> rustbgpd_evpn::DataplaneReport {
    let mut total = rustbgpd_evpn::ForeignStateCounters::default();
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let mut report = report_rx.recv().await.expect("dataplane report channel");
            let pass = report.foreign_state_counters;
            total.replaces_blocked += pass.replaces_blocked;
            total.deletes_skipped += pass.deletes_skipped;
            total.owned_relinquished += pass.owned_relinquished;
            total.nhid_range_conflicts += pass.nhid_range_conflicts;
            if report.intent_generation >= generation {
                report.foreign_state_counters = total;
                return report;
            }
        }
    })
    .await
    .expect("timed out waiting for dataplane report")
}

fn mac_str(m: MacAddress) -> String {
    let o = m.octets();
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        o[0], o[1], o[2], o[3], o[4], o[5]
    )
}

// ─────────────────────────────────────────────────────────────────
// L2: bridge FDB
// ─────────────────────────────────────────────────────────────────

const L2_VNI: u32 = 100;
const L2_LOCAL_IP: &str = "10.0.0.1";

fn l2_mac() -> MacAddress {
    MacAddress::new([0x02, 0x00, 0x00, 0x00, 0x00, 0x33])
}

fn l2_rd() -> RouteDistinguisher {
    let mut bytes = [0u8; 8];
    bytes[2..4].copy_from_slice(&65001u16.to_be_bytes());
    bytes[4..8].copy_from_slice(&L2_VNI.to_be_bytes());
    RouteDistinguisher::new(bytes)
}

fn l2_instances() -> EvpnInstanceTable {
    let mut table = EvpnInstanceTable::new();
    table
        .insert(
            EvpnInstance::new(
                EvpnInstanceId::new(L2_VNI).unwrap(),
                l2_rd(),
                vec![RouteTarget::TwoOctetAs {
                    asn: 65001,
                    value: L2_VNI,
                }],
                L2_LOCAL_IP.parse::<IpAddr>().unwrap(),
                Some("br100".to_string()),
                false,
            )
            .expect("EvpnInstance"),
        )
        .expect("insert");
    table
}

fn l2_macs(desired: bool) -> RemoteMacTable {
    let mut builder = RemoteMacTable::builder();
    if desired {
        builder
            .insert(
                EvpnInstanceId::new(L2_VNI).unwrap(),
                l2_mac(),
                RemoteMacEntry {
                    remote_vtep_ip: "10.0.0.2".parse().unwrap(),
                    mobility_sequence: None,
                    alias_vtep_ips: Vec::new(),
                    alias_group_key: None,
                    single_active_backup_vtep_ip: None,
                    source: RemoteMacSource::EvpnRibBestPath,
                },
            )
            .unwrap();
    }
    builder.build()
}

fn l2_intent(generation: u64, desired: bool) -> Arc<DataplaneIntent> {
    Arc::new(DataplaneIntent {
        generation,
        instances: Arc::new(l2_instances()),
        remote_macs: Arc::new(l2_macs(desired)),
        bum_enforcement: Arc::new(BumEnforcementTable::new()),
        ip_vrfs: Arc::new(IpVrfTable::new()),
        remote_ip_prefixes: Arc::new(RemoteIpPrefixTable::new()),
        managed_netdevs: Arc::new(rustbgpd_evpn::ManagedNetdevTable::new()),
    })
}

fn setup_l2_topology(ns: &NetnsFixture) {
    ns.exec(
        "ip",
        &["addr", "add", &format!("{L2_LOCAL_IP}/32"), "dev", "lo"],
    );
    ns.exec("ip", &["link", "add", "name", "br100", "type", "bridge"]);
    ns.exec("ip", &["link", "set", "br100", "up"]);
    ns.exec(
        "ip",
        &[
            "link",
            "add",
            "name",
            "vxlan100",
            "type",
            "vxlan",
            "id",
            "100",
            "local",
            L2_LOCAL_IP,
            "dstport",
            "4789",
            "nolearning",
        ],
    );
    ns.exec("ip", &["link", "set", "vxlan100", "master", "br100"]);
    ns.exec("ip", &["link", "set", "vxlan100", "up"]);
}

fn l2_rows_match(dump: &str, mac: &str, owned_sibling: bool) -> bool {
    let rows: Vec<_> = dump.lines().filter(|line| line.starts_with(mac)).collect();
    let has = |required: &str, forbidden: &str| {
        rows.iter().any(|row| {
            let tokens: Vec<_> = row.split_whitespace().collect();
            let required = required
                .split_whitespace()
                .all(|token| tokens.contains(&token));
            let allowed = forbidden
                .split_whitespace()
                .all(|token| !tokens.contains(&token));
            required && allowed
        })
    };
    rows.len() == 2 + usize::from(owned_sibling)
        && has("master br100 static", "vlan dst extern_learn self")
        && has("vlan 1 master br100 static", "dst extern_learn self")
        && (!owned_sibling || has("dst 10.0.0.2 self extern_learn permanent", "master vlan"))
}

fn l2_mac_rows() -> Vec<String> {
    let mut rows: Vec<_> = shell("bridge", &["fdb", "show", "br", "br100"])
        .lines()
        .filter(|row| row.starts_with(&mac_str(l2_mac())))
        .map(str::to_owned)
        .collect();
    rows.sort();
    rows
}

fn replace_l2_pvid_with_foreign() {
    let mac = mac_str(l2_mac());
    run(
        "bridge",
        &["fdb", "del", &mac, "dev", "vxlan100", "master", "vlan", "1"],
    );
    run(
        "bridge",
        &[
            "fdb", "add", &mac, "dev", "vxlan100", "master", "static", "vlan", "1",
        ],
    );
    assert!(l2_mac_rows().iter().any(|row| {
        row.contains("dev vxlan100 vlan 1 master br100 static") && !row.contains("extern_learn")
    }));
}

#[tokio::test]
async fn l2_foreign_pvid_only_row_survives_legacy_reconciliation() {
    if !netns_gate() {
        eprintln!("skipping: set EVPN_LINUX_NETNS=1 to run privileged foreign-state test");
        return;
    }
    if !is_inner() {
        let ns = NetnsFixture::create("l2-pvid-only");
        setup_l2_topology(&ns);
        ns.exec("ip", &["link", "add", "ce0", "type", "dummy"]);
        ns.exec("ip", &["link", "set", "ce0", "master", "br100"]);
        ns.exec("ip", &["link", "set", "ce0", "up"]);
        run_inner(
            &ns,
            "l2_foreign_pvid_only_row_survives_legacy_reconciliation",
        );
        return;
    }

    let mac = mac_str(l2_mac());
    run(
        "bridge",
        &[
            "fdb", "add", &mac, "dev", "ce0", "master", "static", "vlan", "1",
        ],
    );
    let before = l2_mac_rows();
    assert_eq!(before.len(), 1, "only the PVID row may exist: {before:?}");
    assert!(
        before[0].contains("dev ce0 vlan 1 master br100 static"),
        "{before:?}"
    );
    let (intent_tx, mut report_rx, shutdown, actor_join) = spawn_reconcile_actor().await;
    intent_tx.send(l2_intent(1, true)).unwrap();
    let report = wait_for_report_generation(&mut report_rx, 1).await;
    assert!(report.failed.is_empty(), "install: {:?}", report.failed);
    assert_eq!(
        l2_mac_rows(),
        before,
        "remote install must preserve the PVID-only foreign row"
    );
    assert_eq!(report.foreign_state_counters.replaces_blocked, 1);

    intent_tx.send(l2_intent(2, false)).unwrap();
    wait_for_report_generation(&mut report_rx, 2).await;
    assert_eq!(
        l2_mac_rows(),
        before,
        "withdrawal must preserve the foreign row"
    );

    // Once the foreign row is removed, ordinary programming resumes.
    run(
        "bridge",
        &["fdb", "del", &mac, "dev", "ce0", "master", "vlan", "1"],
    );
    intent_tx.send(l2_intent(3, true)).unwrap();
    let report = wait_for_report_generation(&mut report_rx, 3).await;
    assert!(report.failed.is_empty());
    assert_eq!(l2_mac_rows().len(), 3);

    // Replace only the PVID sibling; the unscoped row is still ours.
    replace_l2_pvid_with_foreign();
    let mixed = l2_mac_rows();
    intent_tx.send(l2_intent(4, true)).unwrap();
    let report = wait_for_report_generation(&mut report_rx, 4).await;
    assert_eq!(report.foreign_state_counters.owned_relinquished, 0);
    assert_eq!(
        l2_mac_rows(),
        mixed,
        "repair must preserve the foreign sibling"
    );
    intent_tx.send(l2_intent(5, false)).unwrap();
    wait_for_report_generation(&mut report_rx, 5).await;
    assert_eq!(
        l2_mac_rows(),
        mixed,
        "withdrawal must preserve all mixed rows"
    );

    run(
        "bridge",
        &["fdb", "del", &mac, "dev", "vxlan100", "master", "vlan", "1"],
    );
    intent_tx.send(l2_intent(6, false)).unwrap();
    let report = wait_for_report_generation(&mut report_rx, 6).await;
    assert!(
        report.failed.is_empty(),
        "owned cleanup: {:?}",
        report.failed
    );
    assert!(
        l2_mac_rows().is_empty(),
        "owned rows must remain tracked for cleanup"
    );

    intent_tx.send(l2_intent(7, true)).unwrap();
    wait_for_report_generation(&mut report_rx, 7).await;
    replace_l2_pvid_with_foreign();
    let mixed = l2_mac_rows();
    shutdown.cancel();
    tokio::time::timeout(Duration::from_secs(10), actor_join)
        .await
        .expect("actor shutdown timed out")
        .expect("actor panicked");
    assert_eq!(
        l2_mac_rows(),
        mixed,
        "shutdown must preserve the foreign sibling"
    );
}

#[tokio::test]
async fn l2_foreign_pvid_stale_operations_are_rechecked_before_apply() {
    if !netns_gate() {
        eprintln!("skipping: set EVPN_LINUX_NETNS=1 to run privileged foreign-state test");
        return;
    }
    if !is_inner() {
        let ns = NetnsFixture::create("l2-pvid-stale");
        setup_l2_topology(&ns);
        ns.exec("ip", &["link", "add", "ce0", "type", "dummy"]);
        ns.exec("ip", &["link", "set", "ce0", "master", "br100"]);
        ns.exec("ip", &["link", "set", "ce0", "up"]);
        run_inner(
            &ns,
            "l2_foreign_pvid_stale_operations_are_rechecked_before_apply",
        );
        return;
    }

    let mut dp = LinuxDataplane::connect().await.expect("netlink connect");
    let instances = l2_instances();
    let probes = dp.probe(&instances).await.expect("probe");
    let vni = EvpnInstanceId::new(L2_VNI).unwrap();
    let mac = mac_str(l2_mac());
    let add = compute_diff(
        &l2_macs(true),
        &dp.dump_snapshot().await.unwrap(),
        &OwnedSet::new(),
        &probes,
        &GroupOwnedMap::new(),
        &instances,
    );
    assert!(matches!(
        add.ops.as_slice(),
        [DataplaneOp::AddRemoteFdb { .. }]
    ));
    run(
        "bridge",
        &[
            "fdb", "add", &mac, "dev", "ce0", "master", "static", "vlan", "1",
        ],
    );
    let foreign = l2_mac_rows();
    let error = dp
        .apply(&add.ops[0])
        .await
        .expect_err("stale add must conflict");
    assert_eq!(error.class(), FailureClass::Conflict);
    assert_eq!(l2_mac_rows(), foreign);

    run(
        "bridge",
        &["fdb", "del", &mac, "dev", "ce0", "master", "vlan", "1"],
    );
    run(
        "bridge",
        &["fdb", "add", &mac, "dev", "ce0", "master", "dynamic"],
    );
    dp.apply(&add.ops[0])
        .await
        .expect("dynamic local mobility remains permitted");
    let mut owned = OwnedSet::new();
    owned.record_applied(
        vni,
        l2_mac(),
        OwnedEntry::single_dst("10.0.0.2".parse().unwrap(), None),
    );
    let snapshot = dp.dump_snapshot().await.unwrap();
    let remove = compute_diff(
        &RemoteMacTable::new(),
        &snapshot,
        &owned,
        &probes,
        &GroupOwnedMap::new(),
        &instances,
    );
    assert!(matches!(
        remove.ops.as_slice(),
        [DataplaneOp::RemoveRemoteFdb { .. }]
    ));
    let mut moved = l2_macs(true).get(vni, l2_mac()).unwrap().clone();
    moved.remote_vtep_ip = "10.0.0.3".parse().unwrap();
    let mut desired = RemoteMacTable::builder();
    desired.insert(vni, l2_mac(), moved).unwrap();
    let update = compute_diff(
        &desired.build(),
        &snapshot,
        &owned,
        &probes,
        &GroupOwnedMap::new(),
        &instances,
    );
    assert!(matches!(
        update.ops.as_slice(),
        [DataplaneOp::UpdateRemoteFdb { .. }]
    ));
    replace_l2_pvid_with_foreign();
    let mixed = l2_mac_rows();
    for op in [&update.ops[0], &remove.ops[0]] {
        let error = dp
            .apply(op)
            .await
            .expect_err("stale mutation must conflict");
        assert_eq!(error.class(), FailureClass::Conflict, "{op:?}: {error}");
        assert_eq!(l2_mac_rows(), mixed, "{op:?}");
    }
    let error = dp
        .install_fdb_nhg_row(vni, l2_mac(), None, 0x4000_0001)
        .await
        .expect_err("NHG install must check the same scope before mutation");
    assert_eq!(error.class(), FailureClass::Conflict);
    let error = dp
        .remove_fdb_nhg_row(vni, l2_mac(), None, Some(0x4000_0001))
        .await
        .expect_err("NHG removal must check the same scope before mutation");
    assert_eq!(error.class(), FailureClass::Conflict);
    assert_eq!(l2_mac_rows(), mixed);

    run(
        "bridge",
        &["fdb", "del", &mac, "dev", "vxlan100", "master", "vlan", "1"],
    );
    dp.apply(&update.ops[0])
        .await
        .expect("remote mobility resumes after conflict removal");
    assert!(l2_mac_rows().iter().any(|row| row.contains("dst 10.0.0.3")));
    // The old removal was planned for 10.0.0.2: it leaves the moved row alone.
    let moved_rows = l2_mac_rows();
    dp.apply(&remove.ops[0])
        .await
        .expect("a removal for the old destination is a no-op");
    assert_eq!(l2_mac_rows(), moved_rows);
    // Plan the removal again from what the daemon last wrote.
    owned.record_applied(
        vni,
        l2_mac(),
        OwnedEntry::single_dst("10.0.0.3".parse().unwrap(), None),
    );
    let snapshot = dp.dump_snapshot().await.unwrap();
    let remove = compute_diff(
        &RemoteMacTable::new(),
        &snapshot,
        &owned,
        &probes,
        &GroupOwnedMap::new(),
        &instances,
    );
    assert!(matches!(
        remove.ops.as_slice(),
        [DataplaneOp::RemoveRemoteFdb { .. }]
    ));
    dp.apply(&remove.ops[0])
        .await
        .expect("owned cleanup remains permitted");
    assert!(l2_mac_rows().is_empty());
}

/// LAN-283 L2: a foreign `static` FDB row that replaces the owned row
/// under the same `(vni, mac)` blocks repair, survives withdrawal,
/// and survives the shutdown drain.
/// LAN-2909 L-E3: FDB apply resolves the VXLAN target from the link
/// cache taken at the start of the pass. vxlan100 is deleted and a
/// different-VNI VXLAN is created with its ifindex before the apply.
/// The remote-MAC row for VNI 100 must not land on that device.
#[tokio::test]
async fn l2_foreign_vxlan_on_a_recycled_ifindex_is_not_programmed() {
    if !netns_gate() {
        eprintln!("skipping: set EVPN_LINUX_NETNS=1 to run privileged foreign-state test");
        return;
    }
    if !is_inner() {
        let ns = NetnsFixture::create("l2-recycled-vxlan");
        setup_l2_topology(&ns);
        run_inner(
            &ns,
            "l2_foreign_vxlan_on_a_recycled_ifindex_is_not_programmed",
        );
        return;
    }

    let mut dp = LinuxDataplane::connect().await.expect("netlink connect");
    let instances = l2_instances();
    let probes = dp.probe(&instances).await.expect("probe");
    let add = compute_diff(
        &l2_macs(true),
        &dp.dump_snapshot().await.unwrap(),
        &OwnedSet::new(),
        &probes,
        &GroupOwnedMap::new(),
        &instances,
    );
    assert!(matches!(
        add.ops.as_slice(),
        [DataplaneOp::AddRemoteFdb { .. }]
    ));

    let ifindex = std::fs::read_to_string("/sys/class/net/vxlan100/ifindex")
        .expect("vxlan100 ifindex")
        .trim()
        .to_string();
    run("ip", &["link", "del", "vxlan100"]);
    run(
        "ip",
        &[
            "link",
            "add",
            "name",
            "vxlan200",
            "index",
            &ifindex,
            "type",
            "vxlan",
            "id",
            "200",
            "local",
            L2_LOCAL_IP,
            "dstport",
            "4789",
            "nolearning",
        ],
    );
    run("ip", &["link", "set", "vxlan200", "master", "br100"]);
    run("ip", &["link", "set", "vxlan200", "up"]);

    let result = dp.apply(&add.ops[0]).await;
    let mac = mac_str(l2_mac());
    let rows: Vec<String> = shell("bridge", &["fdb", "show", "dev", "vxlan200"])
        .lines()
        .filter(|row| row.starts_with(&mac))
        .map(str::to_owned)
        .collect();
    assert!(
        rows.is_empty(),
        "VNI 100 row programmed on the recycled VNI 200 device ({result:?}): {rows:?}"
    );
    let err = result.expect_err("stale target must fail the op");
    assert_eq!(err.class(), FailureClass::Transient, "{err}");
}

/// LAN-2909 L-E3, SVD shape: the SVD VXLAN `vxlan0` on `brvlan` maps
/// bridge VLAN 10 to VNI 100. It is deleted, and an unrelated
/// collect-metadata VXLAN on another bridge, with no VLAN tunnel for VNI
/// 100, is created with its ifindex. A VNI 100 flood row must not be
/// written to that device.
#[tokio::test]
async fn l2_foreign_metadata_vxlan_on_a_recycled_ifindex_gets_no_svd_rows() {
    if !netns_gate() {
        eprintln!("skipping: set EVPN_LINUX_NETNS=1 to run privileged foreign-state test");
        return;
    }
    if !is_inner() {
        let ns = NetnsFixture::create("l2-recycled-svd");
        ns.exec(
            "ip",
            &["addr", "add", &format!("{L2_LOCAL_IP}/32"), "dev", "lo"],
        );
        for bridge in ["brvlan", "brother"] {
            ns.exec(
                "ip",
                &[
                    "link",
                    "add",
                    "name",
                    bridge,
                    "type",
                    "bridge",
                    "vlan_filtering",
                    "1",
                    "vlan_default_pvid",
                    "0",
                ],
            );
            ns.exec("ip", &["link", "set", bridge, "up"]);
        }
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
        ns.exec(
            "bridge",
            &["vlan", "add", "vid", "10", "dev", "brvlan", "self"],
        );
        ns.exec("bridge", &["vlan", "add", "vid", "10", "dev", "vxlan0"]);
        ns.exec(
            "bridge",
            &[
                "vlan",
                "add",
                "vid",
                "10",
                "dev",
                "vxlan0",
                "tunnel_info",
                "id",
                "100",
            ],
        );
        run_inner(
            &ns,
            "l2_foreign_metadata_vxlan_on_a_recycled_ifindex_gets_no_svd_rows",
        );
        return;
    }

    let mut instances = EvpnInstanceTable::new();
    instances
        .insert(
            EvpnInstance::new(
                EvpnInstanceId::new(L2_VNI).unwrap(),
                l2_rd(),
                vec![RouteTarget::TwoOctetAs {
                    asn: 65001,
                    value: L2_VNI,
                }],
                L2_LOCAL_IP.parse::<IpAddr>().unwrap(),
                Some("brvlan".to_string()),
                false,
            )
            .expect("EvpnInstance")
            .with_bridge_vlan(Some(rustbgpd_evpn::BridgeVlan::new(10).unwrap())),
        )
        .expect("insert");
    let mut dp = LinuxDataplane::connect().await.expect("netlink connect");
    let probes = dp.probe(&instances).await.expect("probe");
    assert_eq!(
        probes.get(EvpnInstanceId::new(L2_VNI).unwrap()),
        Some(&rustbgpd_evpn_linux::InstanceProbe::Ready)
    );

    let ifindex = std::fs::read_to_string("/sys/class/net/vxlan0/ifindex")
        .expect("vxlan0 ifindex")
        .trim()
        .to_string();
    run("ip", &["link", "del", "vxlan0"]);
    run(
        "ip",
        &[
            "link",
            "add",
            "name",
            "vxother",
            "index",
            &ifindex,
            "type",
            "vxlan",
            "external",
            "vnifilter",
            "dstport",
            "4789",
            "nolearning",
        ],
    );
    run("ip", &["link", "set", "vxother", "master", "brother"]);
    run("ip", &["link", "set", "vxother", "up"]);

    let result = dp
        .apply(&DataplaneOp::AddFloodFdb {
            vni: EvpnInstanceId::new(L2_VNI).unwrap(),
            dst: "10.0.0.2".parse().unwrap(),
        })
        .await;
    let rows: Vec<String> = shell("bridge", &["fdb", "show", "dev", "vxother"])
        .lines()
        .filter(|row| row.starts_with("00:00:00:00:00:00"))
        .map(str::to_owned)
        .collect();
    assert!(
        rows.is_empty(),
        "VNI 100 flood row written to an unrelated metadata VXLAN ({result:?}): {rows:?}"
    );
    let err = result.expect_err("stale SVD target must fail the op");
    assert_eq!(err.class(), FailureClass::Transient, "{err}");
}

/// LAN-2909 L-E3 review: vxlan100 (`nolearning`) is replaced at its
/// ifindex by a VXLAN with the same VNI but learning enabled. The FDB-NHG
/// CVE-2025-39851 guard trusts the cached learning state, so the write
/// must fail rather than accept the replacement as the cached device.
#[tokio::test]
async fn l2_foreign_learning_vxlan_on_a_recycled_ifindex_is_not_programmed() {
    if !netns_gate() {
        eprintln!("skipping: set EVPN_LINUX_NETNS=1 to run privileged foreign-state test");
        return;
    }
    if !is_inner() {
        let ns = NetnsFixture::create("l2-recycled-learning");
        setup_l2_topology(&ns);
        run_inner(
            &ns,
            "l2_foreign_learning_vxlan_on_a_recycled_ifindex_is_not_programmed",
        );
        return;
    }

    let mut dp = LinuxDataplane::connect().await.expect("netlink connect");
    let instances = l2_instances();
    let probes = dp.probe(&instances).await.expect("probe");
    let add = compute_diff(
        &l2_macs(true),
        &dp.dump_snapshot().await.unwrap(),
        &OwnedSet::new(),
        &probes,
        &GroupOwnedMap::new(),
        &instances,
    );
    assert!(matches!(
        add.ops.as_slice(),
        [DataplaneOp::AddRemoteFdb { .. }]
    ));

    let ifindex = std::fs::read_to_string("/sys/class/net/vxlan100/ifindex")
        .expect("vxlan100 ifindex")
        .trim()
        .to_string();
    run("ip", &["link", "del", "vxlan100"]);
    run(
        "ip",
        &[
            "link",
            "add",
            "name",
            "vxlan100",
            "index",
            &ifindex,
            "type",
            "vxlan",
            "id",
            "100",
            "local",
            L2_LOCAL_IP,
            "dstport",
            "4789",
            "learning",
        ],
    );
    run("ip", &["link", "set", "vxlan100", "master", "br100"]);
    run("ip", &["link", "set", "vxlan100", "up"]);

    let result = dp.apply(&add.ops[0]).await;
    let mac = mac_str(l2_mac());
    let rows: Vec<String> = shell("bridge", &["fdb", "show", "dev", "vxlan100"])
        .lines()
        .filter(|row| row.starts_with(&mac))
        .map(str::to_owned)
        .collect();
    assert!(
        rows.is_empty(),
        "row programmed on a learning-enabled replacement ({result:?}): {rows:?}"
    );
    let err = result.expect_err("changed learning state must fail the op");
    assert_eq!(err.class(), FailureClass::Transient, "{err}");
}

/// LAN-2909 L-E3 review: vxlan100 is replaced at its ifindex by a VXLAN
/// with the same VNI on a different bridge. The write carries the
/// bridge-master flag, so accepting it would program the unrelated bridge.
#[tokio::test]
async fn l2_foreign_vxlan_moved_to_another_bridge_is_not_programmed() {
    if !netns_gate() {
        eprintln!("skipping: set EVPN_LINUX_NETNS=1 to run privileged foreign-state test");
        return;
    }
    if !is_inner() {
        let ns = NetnsFixture::create("l2-recycled-bridge");
        setup_l2_topology(&ns);
        ns.exec("ip", &["link", "add", "name", "br200", "type", "bridge"]);
        ns.exec("ip", &["link", "set", "br200", "up"]);
        run_inner(
            &ns,
            "l2_foreign_vxlan_moved_to_another_bridge_is_not_programmed",
        );
        return;
    }

    let mut dp = LinuxDataplane::connect().await.expect("netlink connect");
    let instances = l2_instances();
    let probes = dp.probe(&instances).await.expect("probe");
    let add = compute_diff(
        &l2_macs(true),
        &dp.dump_snapshot().await.unwrap(),
        &OwnedSet::new(),
        &probes,
        &GroupOwnedMap::new(),
        &instances,
    );
    assert!(matches!(
        add.ops.as_slice(),
        [DataplaneOp::AddRemoteFdb { .. }]
    ));

    let ifindex = std::fs::read_to_string("/sys/class/net/vxlan100/ifindex")
        .expect("vxlan100 ifindex")
        .trim()
        .to_string();
    run("ip", &["link", "del", "vxlan100"]);
    run(
        "ip",
        &[
            "link",
            "add",
            "name",
            "vxlan100",
            "index",
            &ifindex,
            "type",
            "vxlan",
            "id",
            "100",
            "local",
            L2_LOCAL_IP,
            "dstport",
            "4789",
            "nolearning",
        ],
    );
    run("ip", &["link", "set", "vxlan100", "master", "br200"]);
    run("ip", &["link", "set", "vxlan100", "up"]);

    let result = dp.apply(&add.ops[0]).await;
    let mac = mac_str(l2_mac());
    let rows: Vec<String> = shell("bridge", &["fdb", "show", "br", "br200"])
        .lines()
        .filter(|row| row.starts_with(&mac))
        .map(str::to_owned)
        .collect();
    assert!(
        rows.is_empty(),
        "row programmed through an unrelated bridge ({result:?}): {rows:?}"
    );
    let err = result.expect_err("a VXLAN on another bridge must fail the op");
    assert_eq!(err.class(), FailureClass::Transient, "{err}");
}

/// LAN-2909 L-E3 review: the SVD VXLAN stays in place, but its VLAN 10
/// tunnel mapping to VNI 100 is removed after the link dump. The
/// target-scoped VLAN database read must see that, so a VNI 100 flood row
/// is not written with a stale `src_vni`.
#[tokio::test]
async fn l2_foreign_svd_vlan_tunnel_removed_after_the_dump_is_not_programmed() {
    if !netns_gate() {
        eprintln!("skipping: set EVPN_LINUX_NETNS=1 to run privileged foreign-state test");
        return;
    }
    if !is_inner() {
        let ns = NetnsFixture::create("l2-svd-tunnel-gone");
        ns.exec(
            "ip",
            &["addr", "add", &format!("{L2_LOCAL_IP}/32"), "dev", "lo"],
        );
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
        ns.exec(
            "bridge",
            &["vlan", "add", "vid", "10", "dev", "brvlan", "self"],
        );
        ns.exec("bridge", &["vlan", "add", "vid", "10", "dev", "vxlan0"]);
        ns.exec(
            "bridge",
            &[
                "vlan",
                "add",
                "vid",
                "10",
                "dev",
                "vxlan0",
                "tunnel_info",
                "id",
                "100",
            ],
        );
        run_inner(
            &ns,
            "l2_foreign_svd_vlan_tunnel_removed_after_the_dump_is_not_programmed",
        );
        return;
    }

    let mut instances = EvpnInstanceTable::new();
    instances
        .insert(
            EvpnInstance::new(
                EvpnInstanceId::new(L2_VNI).unwrap(),
                l2_rd(),
                vec![RouteTarget::TwoOctetAs {
                    asn: 65001,
                    value: L2_VNI,
                }],
                L2_LOCAL_IP.parse::<IpAddr>().unwrap(),
                Some("brvlan".to_string()),
                false,
            )
            .expect("EvpnInstance")
            .with_bridge_vlan(Some(rustbgpd_evpn::BridgeVlan::new(10).unwrap())),
        )
        .expect("insert");
    let mut dp = LinuxDataplane::connect().await.expect("netlink connect");
    let _ = dp.probe(&instances).await.expect("probe");
    let flood = DataplaneOp::AddFloodFdb {
        vni: EvpnInstanceId::new(L2_VNI).unwrap(),
        dst: "10.0.0.2".parse().unwrap(),
    };
    dp.apply(&flood)
        .await
        .expect("mapped SVD target accepts the row");

    run(
        "bridge",
        &[
            "vlan",
            "del",
            "vid",
            "10",
            "dev",
            "vxlan0",
            "tunnel_info",
            "id",
            "100",
        ],
    );
    let second = DataplaneOp::AddFloodFdb {
        vni: EvpnInstanceId::new(L2_VNI).unwrap(),
        dst: "10.0.0.3".parse().unwrap(),
    };
    let result = dp.apply(&second).await;
    let rows: Vec<String> = shell("bridge", &["fdb", "show", "dev", "vxlan0"])
        .lines()
        .filter(|row| row.starts_with("00:00:00:00:00:00") && row.contains("10.0.0.3"))
        .map(str::to_owned)
        .collect();
    assert!(
        rows.is_empty(),
        "flood row written after the tunnel mapping was removed ({result:?}): {rows:?}"
    );
    let err = result.expect_err("an unmapped SVD target must fail the op");
    assert_eq!(err.class(), FailureClass::Transient, "{err}");
}

#[tokio::test]
async fn l2_foreign_takeover_row_survives_withdrawal_and_shutdown() {
    if !netns_gate() {
        eprintln!("skipping: set EVPN_LINUX_NETNS=1 to run privileged foreign-state test");
        return;
    }
    if !is_inner() {
        let ns = NetnsFixture::create("l2");
        setup_l2_topology(&ns);
        run_inner(
            &ns,
            "l2_foreign_takeover_row_survives_withdrawal_and_shutdown",
        );
        return;
    }

    // ── inner: actor runs inside the netns ──
    let (intent_tx, mut report_rx, shutdown, actor_join) = spawn_reconcile_actor().await;
    let mac = mac_str(l2_mac());

    // 1. Install the remote MAC through the normal reconcile path.
    intent_tx.send(l2_intent(1, true)).unwrap();
    let report = wait_for_report_generation(&mut report_rx, 1).await;
    assert!(report.failed.is_empty(), "install: {:?}", report.failed);
    let dump = shell("bridge", &["fdb", "show", "dev", "vxlan100"]);
    assert!(
        dump.lines()
            .any(|l| l.contains(&mac) && l.contains("extern_learn")),
        "owned row missing:\n{dump}"
    );

    // 2. Foreign takeover: operator replaces the row (permanent, no
    //    extern_learn) after deleting the owned master contributor.
    run("bridge", &["fdb", "del", &mac, "dev", "vxlan100", "master"]);
    run(
        "bridge",
        &["fdb", "add", &mac, "dev", "vxlan100", "master", "static"],
    );
    let dump = shell("bridge", &["fdb", "show", "dev", "vxlan100"]);
    assert!(l2_rows_match(&dump, &mac, true), "takeover:\n{dump}");

    // 3. Re-reconcile with the MAC still desired — rustbgpd must NOT
    //    repair its row back over the foreign one.
    intent_tx.send(l2_intent(2, true)).unwrap();
    let counters = wait_for_report_generation(&mut report_rx, 2)
        .await
        .foreign_state_counters;
    assert_eq!(
        (counters.owned_relinquished, counters.replaces_blocked),
        (1, 1)
    );
    let dump = shell("bridge", &["fdb", "show", "dev", "vxlan100"]);
    assert!(
        l2_rows_match(&dump, &mac, true),
        "foreign row must not be replaced by an extern_learn repair:\n{dump}"
    );

    run(
        "bridge",
        &[
            "fdb", "del", &mac, "dev", "vxlan100", "self", "dst", "10.0.0.2",
        ],
    );
    let dump = shell("bridge", &["fdb", "show", "dev", "vxlan100"]);
    assert!(l2_rows_match(&dump, &mac, false), "cleanup:\n{dump}");
    intent_tx.send(l2_intent(3, true)).unwrap();
    let report = wait_for_report_generation(&mut report_rx, 3).await;
    assert_eq!(report.foreign_state_counters, Default::default());
    let dump = shell("bridge", &["fdb", "show", "dev", "vxlan100"]);
    assert!(l2_rows_match(&dump, &mac, false), "reconcile:\n{dump}");

    // 4. Withdraw the MAC — the foreign row must survive.
    intent_tx.send(l2_intent(4, false)).unwrap();
    let report = wait_for_report_generation(&mut report_rx, 4).await;
    assert_eq!(report.foreign_state_counters, Default::default());
    let dump = shell("bridge", &["fdb", "show", "dev", "vxlan100"]);
    assert!(l2_rows_match(&dump, &mac, false), "withdrawal:\n{dump}");

    // 5. Shutdown drain — the foreign row must survive that too.
    shutdown.cancel();
    tokio::time::timeout(Duration::from_secs(10), actor_join)
        .await
        .expect("actor shutdown timed out")
        .expect("actor panicked");
    let dump = shell("bridge", &["fdb", "show", "dev", "vxlan100"]);
    assert!(
        l2_rows_match(&dump, &mac, false),
        "foreign row must survive the shutdown drain:\n{dump}"
    );
}

/// The VXLAN self row (the encap destination) for `mac`, if any.
fn l2_self_row(mac: &str) -> Option<String> {
    shell("bridge", &["fdb", "show", "dev", "vxlan100"])
        .lines()
        .find(|line| line.starts_with(mac) && line.split_whitespace().any(|t| t == "self"))
        .map(str::to_owned)
}

fn has_tokens(row: &Option<String>, tokens: &str) -> bool {
    row.as_deref().is_some_and(|row| {
        let have: Vec<_> = row.split_whitespace().collect();
        tokens.split_whitespace().all(|t| have.contains(&t))
    })
}

/// An owned remote MAC whose VXLAN destination changes out of band.
/// The kernel keeps `extern_learn` per row:
///
/// - `bridge fdb replace ... self dst X extern_learn` keeps the marker on
///   the self row, so the next reconcile rewrites it to the route's VTEP;
/// - `bridge fdb del ... self` leaves our marked bridge master row with
///   no destination; the delete wakes the actor, which restores the row;
/// - `bridge fdb replace ... self dst X` without the marker is an
///   operator write: ownership is relinquished and the row survives
///   withdrawal and shutdown.
#[tokio::test]
async fn l2_owned_destination_drift_is_repaired_and_unmarked_rewrite_relinquished() {
    const TEST: &str = "l2_owned_destination_drift_is_repaired_and_unmarked_rewrite_relinquished";
    if !netns_gate() {
        eprintln!("skipping: set EVPN_LINUX_NETNS=1 to run privileged foreign-state test");
        return;
    }
    if !is_inner() {
        let ns = NetnsFixture::create("l2drift");
        setup_l2_topology(&ns);
        run_inner(&ns, TEST);
        return;
    }

    let (intent_tx, mut report_rx, shutdown, actor_join) = spawn_reconcile_actor().await;
    let mac = mac_str(l2_mac());
    let owned = "dst 10.0.0.2 self extern_learn";

    intent_tx.send(l2_intent(1, true)).unwrap();
    let report = wait_for_report_generation(&mut report_rx, 1).await;
    assert!(report.failed.is_empty(), "install: {:?}", report.failed);
    assert!(has_tokens(&l2_self_row(&mac), owned), "install");

    // 1. Marker-preserving destination change: repaired in one pass.
    run(
        "bridge",
        &[
            "fdb",
            "replace",
            &mac,
            "dev",
            "vxlan100",
            "self",
            "dst",
            "10.0.0.9",
            "extern_learn",
        ],
    );
    let row = l2_self_row(&mac);
    assert!(has_tokens(&row, "dst 10.0.0.9 extern_learn"), "{row:?}");
    intent_tx.send(l2_intent(2, true)).unwrap();
    let report = wait_for_report_generation(&mut report_rx, 2).await;
    assert!(report.failed.is_empty(), "repair: {:?}", report.failed);
    assert_eq!(report.foreign_state_counters, Default::default());
    let row = l2_self_row(&mac);
    assert!(has_tokens(&row, owned), "drifted dst not repaired: {row:?}");

    // 2. Self row deleted, marked master row left without a destination.
    //    The delete wakes the actor (FDB drift), and that pass restores it.
    run("bridge", &["fdb", "del", &mac, "dev", "vxlan100", "self"]);
    let report = tokio::time::timeout(Duration::from_secs(10), report_rx.recv())
        .await
        .expect("timed out waiting for the drift-wake pass")
        .expect("dataplane report channel");
    assert!(report.failed.is_empty(), "restore: {:?}", report.failed);
    let row = l2_self_row(&mac);
    assert!(has_tokens(&row, owned), "self row not restored: {row:?}");

    // 3. Marker-clearing rewrite: foreign, never repaired over.
    run(
        "bridge",
        &[
            "fdb", "replace", &mac, "dev", "vxlan100", "self", "dst", "10.0.0.9",
        ],
    );
    let row = l2_self_row(&mac);
    assert!(
        has_tokens(&row, "dst 10.0.0.9") && !has_tokens(&row, "extern_learn"),
        "{row:?}"
    );
    intent_tx.send(l2_intent(3, true)).unwrap();
    let report = wait_for_report_generation(&mut report_rx, 3).await;
    assert_eq!(report.foreign_state_counters.owned_relinquished, 1);
    let foreign = l2_self_row(&mac);
    assert_eq!(foreign, row, "foreign self row was rewritten");

    intent_tx.send(l2_intent(4, false)).unwrap();
    let report = wait_for_report_generation(&mut report_rx, 4).await;
    assert_eq!(report.foreign_state_counters.owned_relinquished, 0);
    assert_eq!(l2_self_row(&mac), foreign, "withdrawal");
    shutdown.cancel();
    tokio::time::timeout(Duration::from_secs(10), actor_join)
        .await
        .expect("actor shutdown timed out")
        .expect("actor panicked");
    assert_eq!(l2_self_row(&mac), foreign, "shutdown drain");
}

#[tokio::test]
async fn l2_foreign_masters_survive_tracked_self_repair_and_withdrawal() {
    const TEST: &str = "l2_foreign_masters_survive_tracked_self_repair_and_withdrawal";
    if !netns_gate() {
        return;
    }
    if !is_inner() {
        let ns = NetnsFixture::create("self-repair");
        setup_l2_topology(&ns);
        run_inner(&ns, TEST);
        return;
    }

    let (tx, mut reports, shutdown, actor) = spawn_reconcile_actor().await;
    let mac = mac_str(l2_mac());
    tx.send(l2_intent(1, true)).unwrap();
    wait_for_report_generation(&mut reports, 1).await;
    let masters = || {
        l2_mac_rows()
            .into_iter()
            .filter(|r| r.contains("master br100"))
            .collect::<Vec<_>>()
    };
    let before = masters();
    assert_eq!(
        before.len(),
        2,
        "expected native and VLAN 1 masters: {before:?}"
    );
    assert!(before.iter().all(|r| r.contains("extern_learn")));
    run("bridge", &["fdb", "del", &mac, "dev", "vxlan100", "self"]);
    tx.send(l2_intent(2, true)).unwrap();
    wait_for_report_generation(&mut reports, 2).await;
    assert!(has_tokens(
        &l2_self_row(&mac),
        "self extern_learn dst 10.0.0.2"
    ));
    assert_eq!(masters(), before, "repair rewrote master state");

    // A fresh observer has no record of installing this MAC. Neither
    // marked master may become claimable just because SELF was repaired.
    let mut fresh = LinuxDataplane::connect().await.unwrap();
    let instances = l2_instances();
    let probes = fresh.probe(&instances).await.expect("probe");
    let snapshot = fresh.dump_snapshot().await.unwrap();
    let plan = compute_diff(
        &l2_macs(true),
        &snapshot,
        &OwnedSet::default(),
        &probes,
        &GroupOwnedMap::default(),
        &instances,
    );
    assert!(
        plan.ops.is_empty(),
        "fresh owner attempted to claim the pair: {:?}",
        plan.ops
    );

    tx.send(l2_intent(3, false)).unwrap();
    wait_for_report_generation(&mut reports, 3).await;
    assert!(
        l2_self_row(&mac).is_none(),
        "withdrawal left our repaired SELF"
    );
    assert_eq!(masters(), before, "withdrawal changed unproven masters");
    shutdown.cancel();
    actor.await.unwrap();
    assert_eq!(masters(), before, "shutdown changed unproven masters");
}

// ─────────────────────────────────────────────────────────────────
// LAN-290: reserved NHID range single-writer contract
// ─────────────────────────────────────────────────────────────────

/// The exact ID the actor's allocator would otherwise hand out first
/// for a per-VTEP member (`VTEP_NH_TAG | 1` = 0x3000_0001) — the
/// strongest clobber proof: without quarantine, `add_nexthop_member`
/// would `NLM_F_REPLACE` the foreign object at this ID.
const FOREIGN_NHID: u32 = 0x3000_0001;

/// A MAC on a segment that 10.0.0.2 and `alias` share.
fn l2_nhg_entry(segment: u8, alias: &str) -> RemoteMacEntry {
    RemoteMacEntry {
        remote_vtep_ip: "10.0.0.2".parse().unwrap(),
        mobility_sequence: None,
        alias_vtep_ips: vec![alias.parse().unwrap()],
        alias_group_key: Some((
            rustbgpd_evpn::EthernetSegmentIdentifier::new([segment; 10]),
            rustbgpd_evpn::EthernetTagId(0),
        )),
        single_active_backup_vtep_ip: None,
        source: RemoteMacSource::EvpnRibBestPath,
    }
}

fn l2_nhg_macs(desired: bool) -> RemoteMacTable {
    let mut builder = RemoteMacTable::builder();
    if desired {
        builder
            .insert(
                EvpnInstanceId::new(L2_VNI).unwrap(),
                l2_mac(),
                l2_nhg_entry(7, "10.0.0.3"),
            )
            .unwrap();
    }
    builder.build()
}

fn l2_nhg_intent(generation: u64, desired: bool) -> Arc<DataplaneIntent> {
    Arc::new(DataplaneIntent {
        generation,
        instances: Arc::new(l2_instances()),
        remote_macs: Arc::new(l2_nhg_macs(desired)),
        bum_enforcement: Arc::new(BumEnforcementTable::new()),
        ip_vrfs: Arc::new(IpVrfTable::new()),
        remote_ip_prefixes: Arc::new(RemoteIpPrefixTable::new()),
        managed_netdevs: Arc::new(rustbgpd_evpn::ManagedNetdevTable::new()),
    })
}

#[tokio::test]
async fn l2_missing_nhg_repair_restores_mac() {
    if !netns_gate() {
        return;
    }
    if !is_inner() {
        let ns = NetnsFixture::create("lost-group");
        setup_l2_topology(&ns);
        run_inner(&ns, "l2_missing_nhg_repair_restores_mac");
        return;
    }
    let (tx, mut reports, shutdown, join) = spawn_reconcile_actor_with(ReconcileActorConfig {
        periodic_dump: Duration::from_secs(2),
        ..ReconcileActorConfig::for_tests()
    })
    .await;
    tx.send(l2_nhg_intent(1, true)).unwrap();
    let first = wait_for_report_generation(&mut reports, 1).await;
    assert!(first.failed.is_empty(), "{:?}", first.failed);
    let mac = mac_str(l2_mac());
    let before = l2_self_row(&mac).expect("initial VXLAN row");
    let id = before
        .split_once("nhid ")
        .unwrap()
        .1
        .split_whitespace()
        .next()
        .unwrap();
    run(
        "bridge",
        &["fdb", "del", &mac, "dev", "vxlan100", "self", "nhid", id],
    );
    run("bridge", &["fdb", "del", &mac, "dev", "vxlan100", "master"]);
    run("ip", &["nexthop", "del", "id", id]);
    assert!(l2_self_row(&mac).is_none());
    tx.send(l2_nhg_intent(2, true)).unwrap();
    // Linux may install the bridge leg before rejecting the VXLAN
    // write. A restored group alone is not a forwarding entry.
    let mut rejected = false;
    let mut repaired = false;
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let report = reports.recv().await.unwrap();
            rejected |= report
                .failed
                .iter()
                .any(|failure| failure.retry_in_ms == 0 && failure.error.contains("os error 22"));
            repaired |= report.fdb_nhg_drift_counters.groups_replaced > 0;
            if repaired && has_tokens(&l2_self_row(&mac), &format!("nhid {id} extern_learn")) {
                break;
            }
        }
    })
    .await
    .expect("periodic repair must restore the VXLAN row");
    assert!(rejected, "missing group did not reject the FDB write");
    shutdown.cancel();
    join.await.unwrap();
}

/// The VTEPs the kernel forwards `mac` to through its nexthop group.
fn l2_group_vteps(mac: &str) -> Vec<String> {
    let after = |text: &str, key: &str| {
        let mut words = text.split_whitespace();
        words.find(|word| *word == key)?;
        words.next().map(str::to_owned)
    };
    let nexthop = |id: &str| shell("ip", &["nexthop", "show", "id", id]);
    let Some(group) = l2_self_row(mac).and_then(|row| after(&row, "nhid")) else {
        return Vec::new();
    };
    let members = after(&nexthop(&group), "group").unwrap_or_default();
    let mut vteps: Vec<String> = members
        .split('/')
        .filter_map(|id| after(&nexthop(id), "via"))
        .collect();
    vteps.sort();
    vteps
}

/// `ip nexthop flush` removes the members too. A segment that then loses a
/// VTEP, and a new segment that shares one, both name a missing member.
#[tokio::test]
async fn l2_flushed_nexthop_members_restore_every_segment() {
    if !netns_gate() {
        return;
    }
    if !is_inner() {
        let ns = NetnsFixture::create("lost-members");
        setup_l2_topology(&ns);
        run_inner(&ns, "l2_flushed_nexthop_members_restore_every_segment");
        return;
    }
    let (tx, mut reports, shutdown, join) = spawn_reconcile_actor_with(ReconcileActorConfig {
        periodic_dump: Duration::from_secs(2),
        ..ReconcileActorConfig::for_tests()
    })
    .await;
    tx.send(l2_nhg_intent(1, true)).unwrap();
    let first = wait_for_report_generation(&mut reports, 1).await;
    assert!(first.failed.is_empty(), "{:?}", first.failed);
    let mac = mac_str(l2_mac());
    assert_eq!(l2_group_vteps(&mac), ["10.0.0.2", "10.0.0.3"]);

    run("ip", &["nexthop", "flush"]);
    assert!(l2_self_row(&mac).is_none(), "the flush kept the VXLAN row");
    let other = MacAddress::new([0x02, 0x00, 0x00, 0x00, 0x00, 0x34]);
    let mut macs = RemoteMacTable::builder();
    for (address, entry) in [
        (l2_mac(), l2_nhg_entry(7, "10.0.0.4")),
        (other, l2_nhg_entry(8, "10.0.0.3")),
    ] {
        let vni = EvpnInstanceId::new(L2_VNI).unwrap();
        macs.insert(vni, address, entry).unwrap();
    }
    let mut intent = DataplaneIntent::clone(&l2_nhg_intent(2, true));
    intent.remote_macs = Arc::new(macs.build());
    tx.send(Arc::new(intent)).unwrap();

    let other = mac_str(other);
    let mut rejected = false;
    let restored = tokio::time::timeout(Duration::from_secs(10), async {
        while l2_group_vteps(&mac) != ["10.0.0.2", "10.0.0.4"]
            || l2_group_vteps(&other) != ["10.0.0.2", "10.0.0.3"]
        {
            let report = reports.recv().await.unwrap();
            let mut errors = report.failed.iter().map(|failure| &failure.error);
            rejected |= errors.any(|error| error.contains("nexthop kernel errno 22"));
        }
    })
    .await;
    assert!(rejected, "no group write named a missing member");
    assert!(
        restored.is_ok(),
        "{mac}: {:?}, {other}: {:?}",
        l2_group_vteps(&mac),
        l2_group_vteps(&other)
    );
    shutdown.cancel();
    join.await.unwrap();
}

fn foreign_nhid_line() -> String {
    // `ip nexthop show id <id>` prints one line for the object or
    // nothing when it is absent.
    shell("ip", &["nexthop", "show", "id", &FOREIGN_NHID.to_string()])
}

/// LAN-290: a co-resident netlink writer creates a shape-conflicting
/// object (`ip nexthop add id 0x3000_0001 dev lo` — non-FDB, device
/// nexthop) inside rustbgpd's reserved per-VTEP member range before
/// the daemon starts. rustbgpd must fail closed: quarantine the ID
/// (never hand it out — its own members/groups land on other IDs),
/// never adopt it, never reap it, and spare it through withdrawal and
/// the shutdown drain.
#[tokio::test]
async fn nhid_reserved_range_foreign_object_not_clobbered_adopted_or_reaped() {
    if !netns_gate() {
        eprintln!("skipping: set EVPN_LINUX_NETNS=1 to run privileged foreign-state test");
        return;
    }
    if !is_inner() {
        let ns = NetnsFixture::create("nhid");
        setup_l2_topology(&ns);
        // Co-resident writer squats on the reserved range with a
        // shape rustbgpd never writes (no NHA_FDB, has a device).
        ns.exec(
            "ip",
            &[
                "nexthop",
                "add",
                "id",
                &FOREIGN_NHID.to_string(),
                "dev",
                "lo",
            ],
        );
        run_inner(
            &ns,
            "nhid_reserved_range_foreign_object_not_clobbered_adopted_or_reaped",
        );
        return;
    }

    // ── inner: actor runs inside the netns ──
    let (intent_tx, mut report_rx, shutdown, actor_join) = spawn_reconcile_actor().await;
    let mac = mac_str(l2_mac());

    let before = foreign_nhid_line();
    assert!(
        before.contains("dev lo"),
        "foreign in-range nexthop missing before start: {before}"
    );

    // 1. Install a multi-homed MAC (member NHs + FDB group + row)
    //    through the normal reconcile path. Startup adoption sees the
    //    foreign object and must quarantine, not adopt or delete.
    intent_tx.send(l2_nhg_intent(1, true)).unwrap();
    let report = wait_for_report_generation(&mut report_rx, 1).await;
    assert!(report.failed.is_empty(), "install: {:?}", report.failed);
    let fdb = shell("bridge", &["fdb", "show", "dev", "vxlan100"]);
    assert!(
        fdb.lines().any(|l| l.contains(&mac) && l.contains("nhid")),
        "multi-homed MAC should land as an FDB-NHG row:\n{fdb}"
    );

    // Not clobbered: still a plain `dev lo` object, no gateway, not
    // FDB — the actor's own member NHs landed on other IDs.
    let line = foreign_nhid_line();
    assert!(
        line.contains("dev lo") && !line.contains("via") && !line.contains("fdb"),
        "foreign in-range object must not be NLM_F_REPLACE-clobbered: {line}"
    );

    // 2. A second pass (post-adoption cleanup) must not reap it.
    intent_tx.send(l2_nhg_intent(2, true)).unwrap();
    let _ = wait_for_report_generation(&mut report_rx, 2).await;
    let line = foreign_nhid_line();
    assert!(
        line.contains("dev lo"),
        "foreign object must survive adoption cleanup: {line}"
    );

    // 3. Withdraw the MAC — group/member teardown must spare it.
    intent_tx.send(l2_nhg_intent(3, false)).unwrap();
    let _ = wait_for_report_generation(&mut report_rx, 3).await;
    let line = foreign_nhid_line();
    assert!(
        line.contains("dev lo"),
        "foreign object must survive withdrawal teardown: {line}"
    );

    // 4. Shutdown drain — must spare it too.
    shutdown.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(10), actor_join).await;
    let line = foreign_nhid_line();
    assert!(
        line.contains("dev lo"),
        "foreign object must survive the shutdown drain: {line}"
    );
}

// ─────────────────────────────────────────────────────────────────
// L3: VRF route + L3 neighbor + L3VXLAN FDB
// ─────────────────────────────────────────────────────────────────

const L3_TABLE_ID: u32 = 200;
const L3_VNI: u32 = 101;
const L3_LOCAL_IP: &str = "10.0.0.1";
const L3_PREFIX: &str = "198.51.100.0/24";

fn l3_router_mac() -> MacAddress {
    MacAddress::new([0x02, 0x00, 0x00, 0x00, 0x01, 0xaa])
}

fn l3_local_mac() -> MacAddress {
    MacAddress::new([0x02, 0x00, 0x00, 0x00, 0x01, 0x10])
}

fn l3_prefix() -> rustbgpd_evpn::EvpnIpPrefixValue {
    rustbgpd_evpn::EvpnIpPrefixValue::V4(Ipv4Prefix::new("198.51.100.0".parse().unwrap(), 24))
}

fn l3_ip_vrfs() -> IpVrfTable {
    l3_ip_vrfs_at(L3_LOCAL_IP)
}

fn l3_ip_vrfs_at(local_vtep: &str) -> IpVrfTable {
    let mut table = IpVrfTable::new();
    table
        .insert(
            IpVrf::new(
                "vrf-test".to_string(),
                IpVrfId::new(L3_VNI).unwrap(),
                RouteDistinguisher::new([0, 0, 0xfd, 0xe8, 0, 0, 0, 101]),
                vec!["65000:101".parse::<RouteTarget>().unwrap()],
                local_vtep.parse().unwrap(),
                l3_local_mac(),
                "vrf-test".to_string(),
                "l3vxlan-test".to_string(),
                L3_TABLE_ID,
            )
            .unwrap(),
        )
        .unwrap();
    table
}

fn l3_prefixes(desired: bool) -> RemoteIpPrefixTable {
    let mut table = RemoteIpPrefixTable::new();
    if desired {
        table.insert_resolved(
            IpVrfId::new(L3_VNI).unwrap(),
            RemoteIpPrefixEntry::single(
                l3_prefix(),
                "10.0.0.2".parse().unwrap(),
                L3_VNI,
                l3_router_mac(),
            ),
        );
    }
    table
}

fn l3_intent(generation: u64, desired: bool) -> Arc<DataplaneIntent> {
    Arc::new(DataplaneIntent {
        generation,
        instances: Arc::new(EvpnInstanceTable::new()),
        remote_macs: Arc::new(RemoteMacTable::new()),
        bum_enforcement: Arc::new(BumEnforcementTable::new()),
        ip_vrfs: Arc::new(l3_ip_vrfs()),
        remote_ip_prefixes: Arc::new(l3_prefixes(desired)),
        managed_netdevs: Arc::new(rustbgpd_evpn::ManagedNetdevTable::new()),
    })
}

fn setup_l3_topology(ns: &NetnsFixture) {
    let mac = mac_str(l3_local_mac());
    ns.exec(
        "ip",
        &["addr", "add", &format!("{L3_LOCAL_IP}/32"), "dev", "lo"],
    );
    ns.exec(
        "ip",
        &[
            "link",
            "add",
            "vrf-test",
            "type",
            "vrf",
            "table",
            &L3_TABLE_ID.to_string(),
        ],
    );
    ns.exec("ip", &["link", "set", "vrf-test", "up"]);
    ns.exec(
        "ip",
        &[
            "link",
            "add",
            "name",
            "l3vxlan-test",
            "address",
            &mac,
            "type",
            "vxlan",
            "id",
            &L3_VNI.to_string(),
            "local",
            L3_LOCAL_IP,
            "dstport",
            "4789",
            "nolearning",
        ],
    );
    ns.exec("ip", &["link", "set", "l3vxlan-test", "master", "vrf-test"]);
    ns.exec("ip", &["link", "set", "l3vxlan-test", "up"]);
}

fn assert_foreign_l3_triple_present(context: &str) {
    let routes = shell("ip", &["route", "show", "table", &L3_TABLE_ID.to_string()]);
    let route_line = routes
        .lines()
        .find(|l| l.contains(L3_PREFIX))
        .unwrap_or_else(|| panic!("{context}: foreign route missing:\n{routes}"));
    assert!(
        route_line.contains("static") && route_line.contains("10.0.0.9"),
        "{context}: foreign route must keep its proto static identity:\n{routes}"
    );

    let neigh = shell("ip", &["neigh", "show", "dev", "l3vxlan-test"]);
    let neigh_line = neigh
        .lines()
        .find(|l| l.starts_with("10.0.0.2"))
        .unwrap_or_else(|| panic!("{context}: foreign neighbor missing:\n{neigh}"));
    assert!(
        neigh_line.contains("de:ad:be:ef:00:01") && !neigh_line.contains("extern_learn"),
        "{context}: foreign neighbor must keep its identity:\n{neigh}"
    );

    let fdb = shell("bridge", &["fdb", "show", "dev", "l3vxlan-test"]);
    let mac = mac_str(l3_router_mac());
    let fdb_line = fdb
        .lines()
        .find(|l| l.contains(&mac))
        .unwrap_or_else(|| panic!("{context}: foreign FDB row missing:\n{fdb}"));
    assert!(
        fdb_line.contains("10.0.0.9") && !fdb_line.contains("extern_learn"),
        "{context}: foreign FDB row must keep its identity:\n{fdb}"
    );
}

/// A prefix, our gateway and another program's gateway, for each family.
const L3_FAMILIES: [(&str, &str, &str, &str); 2] = [
    ("-4", "198.51.100.0/24", "10.0.0.2", "10.0.0.9"),
    ("-6", "2001:db8:100::/64", "fd00::2", "fd00::9"),
];

/// Run one `ip` command line in the IP-VRF's table.
fn ip_line(line: &str) -> String {
    shell("ip", &line.split_whitespace().collect::<Vec<_>>())
}

fn l3_family_prefix(family: &str) -> rustbgpd_evpn::EvpnIpPrefixValue {
    if family == "-4" {
        return l3_prefix();
    }
    rustbgpd_evpn::EvpnIpPrefixValue::V6(rustbgpd_evpn::Ipv6Prefix::new(
        "2001:db8:100::".parse().unwrap(),
        64,
    ))
}

/// Give the L3VXLAN device a local address of this family.
fn l3_family_vtep(family: &str) -> &'static str {
    if family == "-4" {
        return L3_LOCAL_IP;
    }
    ip_line("link del l3vxlan-test");
    ip_line("addr add fd00::1/128 dev lo nodad");
    ip_line(&format!(
        "link add l3vxlan-test address {} type vxlan id {L3_VNI} local fd00::1 dstport 4789 \
         nolearning",
        mac_str(l3_local_mac())
    ));
    ip_line("link set l3vxlan-test master vrf-test up");
    "fd00::1"
}

/// Routes with our protocol and flags that another program can put in place
/// of ours. Our delete would remove some of them.
fn l3_similar_routes(ours: &str, other: &str) -> Vec<String> {
    let path = |gateway| format!("nexthop via {gateway} dev l3vxlan-test onlink");
    vec![
        "nhid 1".into(),
        "nhid 2".into(),
        "nhid 3".into(),
        format!("{} {}", path(ours), path(other)),
        format!("{} {}", path(other), path(ours)),
        format!("via {other} dev l3vxlan-test onlink"),
    ]
}

/// Nexthop 1 is our gateway, 2 the other one and 3 the group of both.
fn l3_add_nexthops(ours: &str, other: &str) {
    ip_line(&format!(
        "nexthop add id 1 via {ours} dev l3vxlan-test onlink"
    ));
    ip_line(&format!(
        "nexthop add id 2 via {other} dev l3vxlan-test onlink"
    ));
    ip_line("nexthop add id 3 group 1/2");
}

/// Wait until the VRF's routes and the L3VXLAN's neighbors read as `want`.
async fn l3_wait_for(family: &str, want: &(String, String), case: &str) {
    let mut seen = l3_rows(family);
    for _ in 0..100 {
        if seen == *want {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        seen = l3_rows(family);
    }
    panic!("{case}: {seen:?} instead of {want:?}");
}

/// Our routes in the VRF and our neighbors on the L3VXLAN device.
fn l3_rows(family: &str) -> (String, String) {
    let sorted = |text: String, only: &str| {
        let mut lines: Vec<_> = text.lines().map(str::trim).collect();
        lines.retain(|line| line.contains(only));
        lines.sort_unstable();
        lines.join("\n")
    };
    let routes = format!("{family} -o route show table {L3_TABLE_ID} proto bgp");
    let neighbors = format!("{family} neigh show dev l3vxlan-test");
    (
        sorted(ip_line(&routes), "").replace(" linkdown", ""),
        sorted(ip_line(&neighbors), "extern_learn"),
    )
}

/// The kernel drops our routes and neighbors, or an operator does. They come
/// back, and another program's route in their place stays.
#[tokio::test]
async fn l3_lost_routes_and_neighbors_come_back() {
    if !netns_gate() {
        eprintln!("skipping: set EVPN_LINUX_NETNS=1 to run privileged foreign-state test");
        return;
    }
    if !is_inner() {
        let ns = NetnsFixture::create("l3-lost");
        setup_l3_topology(&ns);
        run_inner(&ns, "l3_lost_routes_and_neighbors_come_back");
        return;
    }
    for (family, prefix, ours, other) in L3_FAMILIES {
        let local_vtep = l3_family_vtep(family);
        let single = if family == "-4" {
            rustbgpd_evpn::EvpnIpPrefixValue::V4(Ipv4Prefix::new([192, 0, 2, 0].into(), 24))
        } else {
            let address = "2001:db8:200::".parse().unwrap();
            rustbgpd_evpn::EvpnIpPrefixValue::V6(rustbgpd_evpn::Ipv6Prefix::new(address, 64))
        };
        // One route with two paths and one with a single path.
        let mut routes = RemoteIpPrefixTable::new();
        let vrf_id = IpVrfId::new(L3_VNI).unwrap();
        let (hop, other_hop): (IpAddr, IpAddr) = (ours.parse().unwrap(), other.parse().unwrap());
        let mac = l3_router_mac();
        let paths = vec![hop, other_hop];
        let multipath =
            RemoteIpPrefixEntry::all_active(l3_family_prefix(family), paths, L3_VNI, mac);
        routes.insert_resolved(vrf_id, multipath.unwrap());
        let single_mac = MacAddress::new([2, 0, 0, 0, 0, 0xe1]);
        let third = if family == "-4" {
            "10.0.0.3"
        } else {
            "fd00::3"
        };
        routes.insert_resolved(
            vrf_id,
            RemoteIpPrefixEntry::single(single, third.parse().unwrap(), L3_VNI, single_mac),
        );
        let intent = |generation, routes: &RemoteIpPrefixTable| {
            let mut intent = (*l3_intent(generation, false)).clone();
            intent.ip_vrfs = Arc::new(l3_ip_vrfs_at(local_vtep));
            intent.remote_ip_prefixes = Arc::new(routes.clone());
            Arc::new(intent)
        };

        let (intent_tx, mut report_rx, shutdown, actor_join) =
            spawn_reconcile_actor_with(ReconcileActorConfig {
                periodic_dump: std::time::Duration::from_millis(500),
                ..ReconcileActorConfig::for_tests()
            })
            .await;
        // The periodic passes must not wait for this test to take a report.
        let (wanted_tx, mut wanted_rx) = mpsc::unbounded_channel();
        let reports = tokio::spawn(async move {
            while let Some(report) = report_rx.recv().await {
                let _ = wanted_tx.send(report);
            }
        });
        intent_tx.send(intent(1, &routes)).unwrap();
        let report = loop {
            let report = wanted_rx.recv().await.unwrap();
            if report.intent_generation == 1 {
                break report;
            }
        };
        assert!(report.failed.is_empty(), "{:?}", report.failed);
        let before = l3_rows(family);
        assert!(before.0.contains(prefix), "{before:?}");
        assert_eq!(before.1.lines().count(), 3, "{before:?}");

        let flush = format!("{family} route flush table {L3_TABLE_ID} proto bgp");
        let delete = format!("{family} route del {prefix} table {L3_TABLE_ID}");
        let neighbor = format!("{family} neigh del {ours} dev l3vxlan-test");
        let mut cases = vec![
            vec![flush.as_str()],
            vec![&delete],
            vec![&neighbor],
            vec!["link set l3vxlan-test down", "link set l3vxlan-test up"],
        ];
        // Leaving the VRF takes an IPv6 address away, but not ours on `lo`.
        cases.push(vec![
            "link set l3vxlan-test nomaster",
            "link set l3vxlan-test master vrf-test",
        ]);
        cases.push(vec!["link set vrf-test down", "link set vrf-test up"]);
        // Below an MTU of 1280 the device has no IPv6 and refuses our writes.
        cases.push(vec![
            "link set l3vxlan-test mtu 1200",
            "link set l3vxlan-test mtu 1450",
        ]);
        for case in cases {
            for line in &case {
                ip_line(line);
                tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            }
            l3_wait_for(family, &before, &format!("{family} {case:?}")).await;
        }

        // Another program takes our prefix over.
        while wanted_rx.try_recv().is_ok() {}
        ip_line(&format!(
            "{family} route replace table {L3_TABLE_ID} {prefix} via {other} dev l3vxlan-test \
             onlink proto static"
        ));
        let show = format!("{family} route show table {L3_TABLE_ID} {prefix}");
        let theirs = ip_line(&show);
        assert!(theirs.contains("proto static"), "{theirs}");
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        assert_eq!(ip_line(&show), theirs);
        intent_tx
            .send(intent(2, &RemoteIpPrefixTable::new()))
            .unwrap();
        shutdown.cancel();
        actor_join.await.unwrap();
        assert_eq!(ip_line(&show), theirs);
        assert_eq!(l3_rows(family), (String::new(), String::new()), "{family}");
        reports.abort();
        ip_line(&format!("{family} route del {prefix} table {L3_TABLE_ID}"));
    }
}

/// An exclusive route create leaves whatever holds the key, ours or not.
#[tokio::test]
async fn l3_missing_route_write_replaces_nothing() {
    use rustbgpd_evpn_linux::Dataplane;

    if !netns_gate() {
        eprintln!("skipping: set EVPN_LINUX_NETNS=1 to run privileged foreign-state test");
        return;
    }
    if !is_inner() {
        let ns = NetnsFixture::create("l3-exclusive");
        setup_l3_topology(&ns);
        run_inner(&ns, "l3_missing_route_write_replaces_nothing");
        return;
    }
    let mut dp = LinuxDataplane::connect().await.unwrap();
    for (family, prefix, ours, other) in L3_FAMILIES {
        l3_family_vtep(family);
        let index = std::fs::read_to_string("/sys/class/net/l3vxlan-test/ifindex").unwrap();
        let l3vxlan_ifindex = index.trim().parse().unwrap();
        let vrf_id = IpVrfId::new(L3_VNI).unwrap();
        let (hop, other_hop): (IpAddr, IpAddr) = (ours.parse().unwrap(), other.parse().unwrap());
        let single = DataplaneOp::AddRemoteIpRoute {
            vrf_id,
            prefix: l3_family_prefix(family),
            next_hop: hop,
            table_id: L3_TABLE_ID,
            l3vxlan_ifindex,
            router_mac: l3_router_mac(),
        };
        let multipath = DataplaneOp::AddRemoteIpRouteEcmp {
            vrf_id,
            prefix: l3_family_prefix(family),
            next_hops: vec![hop, other_hop],
            table_id: L3_TABLE_ID,
            l3vxlan_ifindex,
            router_mac: l3_router_mac(),
        };
        let show = format!("{family} route show table {L3_TABLE_ID} {prefix}");
        let delete = format!("{family} route flush table {L3_TABLE_ID} {prefix}");
        for op in [&single, &multipath] {
            for foreign in [
                format!("via {other} dev l3vxlan-test onlink proto static"),
                format!("via {other} dev l3vxlan-test onlink proto bgp"),
                "unreachable".to_owned(),
            ] {
                let (kind, rest) = match foreign.as_str() {
                    "unreachable" => ("unreachable ", ""),
                    rest => ("", rest),
                };
                ip_line(&format!(
                    "{family} route add {kind}{prefix} table {L3_TABLE_ID} {rest}"
                ));
                let before = ip_line(&show);
                let case = format!("{family} {foreign} {op:?}");
                assert!(!dp.add_missing_ip_route(op).await.unwrap(), "{case}");
                assert_eq!(ip_line(&show), before, "{case}");
                ip_line(&delete);
            }
            assert!(dp.add_missing_ip_route(op).await.unwrap());
            let ours_now = ip_line(&show);
            assert!(ours_now.contains(ours), "{ours_now}");
            assert!(!dp.add_missing_ip_route(op).await.unwrap());
            assert_eq!(ip_line(&show), ours_now);
            ip_line(&delete);
        }
    }
}

/// Our own route with two paths stays ours in the next read, is adopted after
/// a restart and is removed when it is no longer wanted.
#[tokio::test]
async fn l3_own_multipath_route_is_adopted_and_withdrawn() {
    if !netns_gate() {
        eprintln!("skipping: set EVPN_LINUX_NETNS=1 to run privileged foreign-state test");
        return;
    }
    if !is_inner() {
        let ns = NetnsFixture::create("l3-multipath");
        setup_l3_topology(&ns);
        run_inner(&ns, "l3_own_multipath_route_is_adopted_and_withdrawn");
        return;
    }
    for (family, prefix, ours, other) in L3_FAMILIES {
        let local_vtep = l3_family_vtep(family);
        // A path change must reach the kernel, too.
        let third = if family == "-4" {
            "10.0.0.3"
        } else {
            "fd00::3"
        };
        let intent = |generation, paths: &[&str]| {
            let mut intent = (*l3_intent(generation, false)).clone();
            intent.ip_vrfs = Arc::new(l3_ip_vrfs_at(local_vtep));
            let mut routes = RemoteIpPrefixTable::new();
            if !paths.is_empty() {
                let entry = RemoteIpPrefixEntry::all_active(
                    l3_family_prefix(family),
                    paths
                        .iter()
                        .map(|path| path.parse().unwrap())
                        .collect::<Vec<IpAddr>>(),
                    L3_VNI,
                    l3_router_mac(),
                );
                routes.insert_resolved(IpVrfId::new(L3_VNI).unwrap(), entry.unwrap());
            }
            intent.remote_ip_prefixes = Arc::new(routes);
            Arc::new(intent)
        };
        let show = format!("{family} route show table {L3_TABLE_ID} {prefix}");

        let (intent_tx, mut report_rx, _, actor_join) = spawn_reconcile_actor().await;
        for (generation, second) in [(1, other), (2, other), (3, third)] {
            intent_tx.send(intent(generation, &[ours, second])).unwrap();
            let report = wait_for_report_generation(&mut report_rx, generation).await;
            assert!(report.failed.is_empty(), "{:?}", report.failed);
            let counters = report.foreign_state_counters;
            assert_eq!(counters.owned_relinquished, 0, "{family}");
            assert!(ip_line(&show).contains(second), "{family} {generation}");
        }
        // A crash: the rows stay.
        actor_join.abort();
        let _ = actor_join.await;

        let (intent_tx, mut report_rx, shutdown, actor_join) = spawn_reconcile_actor().await;
        intent_tx.send(intent(1, &[ours, third])).unwrap();
        let report = wait_for_report_generation(&mut report_rx, 1).await;
        assert_eq!(report.l3_adoption_counters.routes_adopted, 1, "{family}");
        intent_tx.send(intent(2, &[])).unwrap();
        let report = wait_for_report_generation(&mut report_rx, 2).await;
        assert!(report.failed.is_empty(), "{:?}", report.failed);
        assert_eq!(ip_line(&show), "", "{family}");
        shutdown.cancel();
        actor_join.await.unwrap();
    }
}

/// Another program's `proto bgp` route at our key stays when we withdraw
/// ours, whatever gateways it names.
#[tokio::test]
async fn l3_similar_foreign_routes_survive_withdrawal() {
    if !netns_gate() {
        eprintln!("skipping: set EVPN_LINUX_NETNS=1 to run privileged foreign-state test");
        return;
    }
    if !is_inner() {
        let ns = NetnsFixture::create("l3-similar");
        setup_l3_topology(&ns);
        run_inner(&ns, "l3_similar_foreign_routes_survive_withdrawal");
        return;
    }
    for (family, prefix, ours, other) in L3_FAMILIES {
        let local_vtep = l3_family_vtep(family);
        let (intent_tx, mut report_rx, shutdown, actor_join) = spawn_reconcile_actor().await;
        let mut generation = 0;
        l3_add_nexthops(ours, other);
        for route in l3_similar_routes(ours, other) {
            let mut desired = RemoteIpPrefixTable::new();
            desired.insert_resolved(
                IpVrfId::new(L3_VNI).unwrap(),
                RemoteIpPrefixEntry::single(
                    l3_family_prefix(family),
                    ours.parse().unwrap(),
                    L3_VNI,
                    l3_router_mac(),
                ),
            );
            let show = format!("{family} route show table {L3_TABLE_ID} {prefix}");
            for desired in [desired, RemoteIpPrefixTable::new()] {
                generation += 1;
                let withdrawal = desired.iter().next().is_none();
                if withdrawal {
                    assert!(ip_line(&show).contains(ours), "{family} {route}");
                    ip_line(&format!("{family} route del {prefix} table {L3_TABLE_ID}"));
                    ip_line(&format!(
                        "{family} route add {prefix} proto bgp table {L3_TABLE_ID} {route}"
                    ));
                }
                let before = ip_line(&show);
                let mut intent = (*l3_intent(generation, false)).clone();
                intent.ip_vrfs = Arc::new(l3_ip_vrfs_at(local_vtep));
                intent.remote_ip_prefixes = Arc::new(desired);
                intent_tx.send(Arc::new(intent)).unwrap();
                let report = wait_for_report_generation(&mut report_rx, generation).await;
                assert!(report.failed.is_empty(), "{route}: {:?}", report.failed);
                if withdrawal {
                    assert_eq!(ip_line(&show), before, "{family} {route}");
                    ip_line(&format!("{family} route del {prefix} table {L3_TABLE_ID}"));
                }
            }
        }
        shutdown.cancel();
        actor_join.await.unwrap();
        ip_line("nexthop flush");
    }
}

/// Another program's `proto bgp` routes are neither adopted at startup nor
/// removed at the cleanup deadline.
#[tokio::test]
async fn l3_similar_foreign_routes_survive_a_restart() {
    if !netns_gate() {
        eprintln!("skipping: set EVPN_LINUX_NETNS=1 to run privileged foreign-state test");
        return;
    }
    if !is_inner() {
        let ns = NetnsFixture::create("l3-restart");
        setup_l3_topology(&ns);
        run_inner(&ns, "l3_similar_foreign_routes_survive_a_restart");
        return;
    }
    for (family, prefix, ours, other) in L3_FAMILIES {
        let local_vtep = l3_family_vtep(family);
        l3_add_nexthops(ours, other);
        let show = format!("{family} route show table {L3_TABLE_ID} {prefix}");
        for route in l3_similar_routes(ours, other) {
            // Nothing sets these apart from a route of ours.
            if route.starts_with("via") || (family == "-6" && route.starts_with("nexthop")) {
                continue;
            }
            ip_line(&format!(
                "{family} route add {prefix} proto bgp table {L3_TABLE_ID} {route}"
            ));
            let before = ip_line(&show);
            let config = ReconcileActorConfig {
                l3_adoption_reap_deferral: Duration::ZERO,
                ..ReconcileActorConfig::for_tests()
            };
            let (intent_tx, mut report_rx, shutdown, actor_join) =
                spawn_reconcile_actor_with(config).await;
            for generation in 1..=3 {
                let mut intent = (*l3_intent(generation, false)).clone();
                intent.ip_vrfs = Arc::new(l3_ip_vrfs_at(local_vtep));
                intent_tx.send(Arc::new(intent)).unwrap();
                let report = wait_for_report_generation(&mut report_rx, generation).await;
                let adopted = report.l3_adoption_counters.routes_adopted;
                assert_eq!(adopted, 0, "{family} {route}");
            }
            shutdown.cancel();
            actor_join.await.unwrap();
            assert_eq!(ip_line(&show), before, "{family} {route}");
            ip_line(&format!("{family} route del {prefix} table {L3_TABLE_ID}"));
        }
        ip_line("nexthop flush");
    }
}

/// With a default route that rejects traffic, the kernel answers the lookup
/// of a missing route with an error. The withdrawal must still finish, and the
/// route must come back when it is announced again.
#[tokio::test]
async fn l3_route_comes_back_under_a_rejecting_default() {
    if !netns_gate() {
        eprintln!("skipping: set EVPN_LINUX_NETNS=1 to run privileged foreign-state test");
        return;
    }
    if !is_inner() {
        let ns = NetnsFixture::create("l3-reject");
        setup_l3_topology(&ns);
        run_inner(&ns, "l3_route_comes_back_under_a_rejecting_default");
        return;
    }
    for (family, prefix, ours, _) in L3_FAMILIES {
        let local_vtep = l3_family_vtep(family);
        let show = format!("{family} route show table {L3_TABLE_ID} {prefix}");
        for kind in ["unreachable", "prohibit", "blackhole"] {
            let case = format!("{family} {kind}");
            let default = format!("{kind} default metric 4278198272 table {L3_TABLE_ID}");
            ip_line(&format!("{family} route add {default}"));
            let (intent_tx, mut report_rx, shutdown, actor_join) = spawn_reconcile_actor().await;
            let intent = |generation, wanted| {
                let mut intent = (*l3_intent(generation, false)).clone();
                intent.ip_vrfs = Arc::new(l3_ip_vrfs_at(local_vtep));
                let mut routes = RemoteIpPrefixTable::new();
                if wanted {
                    let hop = ours.parse().unwrap();
                    let value = l3_family_prefix(family);
                    let entry = RemoteIpPrefixEntry::single(value, hop, L3_VNI, l3_router_mac());
                    routes.insert_resolved(IpVrfId::new(L3_VNI).unwrap(), entry);
                }
                intent.remote_ip_prefixes = Arc::new(routes);
                Arc::new(intent)
            };
            // Announced again at once, then after the withdrawal is settled.
            for (round, pause) in [(0, 0), (1, 5)] {
                intent_tx.send(intent(3 * round + 1, true)).unwrap();
                wait_for_report_generation(&mut report_rx, 3 * round + 1).await;
                assert!(ip_line(&show).contains(ours), "{case} {round}");
                ip_line(&format!("{family} route del {prefix} table {L3_TABLE_ID}"));
                intent_tx.send(intent(3 * round + 2, false)).unwrap();
                wait_for_report_generation(&mut report_rx, 3 * round + 2).await;
                tokio::time::sleep(Duration::from_secs(pause)).await;
                if pause > 0 {
                    // The neighbor stays only while the route is unconfirmed.
                    let neighbors = ip_line("neigh show dev l3vxlan-test nud permanent");
                    assert!(!neighbors.contains(ours), "{case}: {neighbors}");
                }
                intent_tx.send(intent(3 * round + 3, true)).unwrap();
                wait_for_report_generation(&mut report_rx, 3 * round + 3).await;
                assert!(ip_line(&show).contains(ours), "{case} {round}");
            }
            shutdown.cancel();
            actor_join.await.unwrap();
            assert_eq!(ip_line(&show), "", "{case}");
            ip_line(&format!("{family} route del {default}"));
        }
    }
}

/// The lookup of one row adds what a full read would have shown.
#[tokio::test]
async fn l3_row_lookup_agrees_with_the_read() {
    use rustbgpd_evpn_linux::{Dataplane, L3AdoptionDump, L3RowKey};

    if !netns_gate() {
        eprintln!("skipping: set EVPN_LINUX_NETNS=1 to run privileged foreign-state test");
        return;
    }
    if !is_inner() {
        let ns = NetnsFixture::create("l3-lookup");
        setup_l3_topology(&ns);
        run_inner(&ns, "l3_row_lookup_agrees_with_the_read");
        return;
    }

    /// Read everything, then look up each key with a read that shows nothing.
    async fn check(
        dp: &mut LinuxDataplane,
        vrfs: &IpVrfTable,
        rows: &[L3RowKey],
        case: &str,
    ) -> L3AdoptionDump {
        let mut read = dp
            .dump_l3_adoption_candidates(vrfs, &std::collections::BTreeMap::new())
            .await
            .unwrap();
        // The kernel's own multicast neighbors.
        read.foreign_neighbors
            .retain(|&key, _| rows.contains(&L3RowKey::Neighbor(key)));
        let mut live = read.clone();
        live.routes.clear();
        live.neighbors.clear();
        live.l3vxlan_fdb.clear();
        live.foreign_routes.clear();
        live.foreign_neighbors.clear();
        live.foreign_fdb.clear();
        for &row in rows {
            let settled = dp
                .lookup_l3_row(IpVrfId::new(L3_VNI).unwrap(), row, &mut live)
                .await
                .unwrap();
            // Another program's route can hide one of ours with a worse
            // metric, so its answer settles nothing.
            let foreign = matches!(row, L3RowKey::Route((_, prefix))
                if read.foreign_routes.contains(&(IpVrfId::new(L3_VNI).unwrap(), prefix)));
            assert_eq!(settled, !foreign, "{case}: {row:?}");
            assert_eq!(live.foreign_in_lookup.remove(&row), foreign, "{case}");
        }
        live.foreign_routes.clone_from(&read.foreign_routes);
        assert_eq!(live, read, "{case}");
        read
    }

    let mut dp = LinuxDataplane::connect().await.unwrap();
    let vrf_id = IpVrfId::new(L3_VNI).unwrap();
    let mac = l3_router_mac();
    for (family, prefix, ours, other) in L3_FAMILIES {
        let value = l3_family_prefix(family);
        let vrfs = l3_ip_vrfs_at(l3_family_vtep(family));
        let ifindex = ip_line("-o link show dev l3vxlan-test");
        let ifindex: u32 = ifindex.split(':').next().unwrap().parse().unwrap();
        let (hop, second) = (ours.parse().unwrap(), other.parse().unwrap());
        let rows = [
            L3RowKey::Route((L3_TABLE_ID, value)),
            L3RowKey::Neighbor((ifindex, hop)),
            L3RowKey::Fdb((ifindex, mac)),
        ];
        let empty = check(&mut dp, &vrfs, &rows, "no rows").await;
        assert!(empty.routes.is_empty() && empty.l3vxlan_fdb.is_empty());

        let add_neighbor = DataplaneOp::AddL3Neighbor {
            vrf_id,
            l3vxlan_ifindex: ifindex,
            next_hop: hop,
            router_mac: mac,
        };
        let add_fdb = DataplaneOp::AddL3VxlanFdb {
            vrf_id,
            l3vxlan_ifindex: ifindex,
            router_mac: mac,
            dst: hop.into(),
        };
        let add_route = DataplaneOp::AddRemoteIpRoute {
            vrf_id,
            prefix: value,
            table_id: L3_TABLE_ID,
            l3vxlan_ifindex: ifindex,
            next_hop: hop,
            router_mac: mac,
        };
        for op in [&add_neighbor, &add_fdb, &add_route] {
            dp.apply(op).await.unwrap();
        }
        let single = check(&mut dp, &vrfs, &rows, "single path").await;
        assert_eq!(single.routes[&(vrf_id, value)].next_hops, [hop]);
        assert_eq!((single.neighbors.len(), single.l3vxlan_fdb.len()), (1, 1));
        dp.apply(&DataplaneOp::AddRemoteIpRouteEcmp {
            vrf_id,
            prefix: value,
            table_id: L3_TABLE_ID,
            l3vxlan_ifindex: ifindex,
            next_hops: vec![hop, second],
            router_mac: mac,
        })
        .await
        .unwrap();
        let ecmp = check(&mut dp, &vrfs, &rows, "two paths").await;
        assert_eq!(
            ecmp.routes
                .get(&(vrf_id, value))
                .map(|row| row.next_hops.clone()),
            Some(vec![hop, second]),
            "{family} {ecmp:?} {}",
            ip_line(&format!(
                "{family} -d route show table {L3_TABLE_ID} {prefix}"
            ))
        );

        ip_line(&format!("{family} route del {prefix} table {L3_TABLE_ID}"));
        l3_add_nexthops(ours, other);
        for route in l3_similar_routes(ours, other) {
            ip_line(&format!(
                "{family} route add {prefix} proto bgp table {L3_TABLE_ID} {route}"
            ));
            let read = check(&mut dp, &vrfs, &rows, &route).await;
            let ours = read.routes.get(&(vrf_id, value));
            assert!(ours.is_none_or(|row| row.next_hops != [hop]), "{route}");
            ip_line(&format!("{family} route del {prefix} table {L3_TABLE_ID}"));
        }
        ip_line("nexthop flush");
        ip_line(&format!(
            "neigh replace {ours} lladdr de:ad:be:ef:00:01 dev l3vxlan-test nud permanent"
        ));
        shell(
            "bridge",
            &[
                "fdb",
                "replace",
                &mac_str(mac),
                "dev",
                "l3vxlan-test",
                "self",
                "static",
                "dst",
                other,
            ],
        );
        let foreign = check(&mut dp, &vrfs, &rows, "foreign resolution rows").await;
        assert_eq!(
            (foreign.foreign_neighbors.len(), foreign.foreign_fdb.len()),
            (1, 1)
        );
        ip_line(&format!("neigh del {ours} dev l3vxlan-test"));
        shell(
            "bridge",
            &["fdb", "del", &mac_str(mac), "dev", "l3vxlan-test", "self"],
        );
    }
}

/// LAN-283 L3: foreign rows that replace the owned route / neighbor /
/// L3VXLAN-FDB triple under the same keys block repair, survive
/// withdrawal, and survive the shutdown drain.
#[tokio::test]
async fn l3_foreign_takeover_triple_survives_withdrawal_and_shutdown() {
    if !netns_gate() {
        eprintln!("skipping: set EVPN_LINUX_NETNS=1 to run privileged foreign-state test");
        return;
    }
    if !is_inner() {
        let ns = NetnsFixture::create("l3");
        setup_l3_topology(&ns);
        run_inner(
            &ns,
            "l3_foreign_takeover_triple_survives_withdrawal_and_shutdown",
        );
        return;
    }

    // ── inner: actor runs inside the netns ──
    let (intent_tx, mut report_rx, shutdown, actor_join) = spawn_reconcile_actor().await;
    let mac = mac_str(l3_router_mac());

    // 1. Install the L3 triple through the normal reconcile path.
    intent_tx.send(l3_intent(1, true)).unwrap();
    let report = wait_for_report_generation(&mut report_rx, 1).await;
    assert!(report.failed.is_empty(), "install: {:?}", report.failed);
    assert!(
        matches!(
            report.ip_vrf_status.as_slice(),
            [row] if row.vrf_id == IpVrfId::new(L3_VNI).unwrap()
                && matches!(&row.status, IpVrfStatus::Ready { .. })
        ),
        "install: sole IP-VRF 101 must be Ready: {:?}",
        report.ip_vrf_status
    );
    let routes = shell("ip", &["route", "show", "table", &L3_TABLE_ID.to_string()]);
    assert!(routes.contains(L3_PREFIX), "owned route missing:\n{routes}");

    // 2. Foreign takeover of all three rows under the same keys.
    run(
        "ip",
        &[
            "route",
            "replace",
            L3_PREFIX,
            "via",
            "10.0.0.9",
            "dev",
            "l3vxlan-test",
            "table",
            &L3_TABLE_ID.to_string(),
            "proto",
            "static",
            "onlink",
        ],
    );
    run(
        "ip",
        &[
            "neigh",
            "replace",
            "10.0.0.2",
            "lladdr",
            "de:ad:be:ef:00:01",
            "dev",
            "l3vxlan-test",
            "nud",
            "permanent",
        ],
    );
    run(
        "bridge",
        &[
            "fdb",
            "replace",
            &mac,
            "dev",
            "l3vxlan-test",
            "self",
            "static",
            "dst",
            "10.0.0.9",
        ],
    );

    // 3. Re-reconcile with the prefix still desired — no repair over
    //    the foreign rows.
    intent_tx.send(l3_intent(2, true)).unwrap();
    let _ = wait_for_report_generation(&mut report_rx, 2).await;
    assert_foreign_l3_triple_present("after re-reconcile");

    // 4. Withdraw the prefix — every foreign row must survive.
    intent_tx.send(l3_intent(3, false)).unwrap();
    let _ = wait_for_report_generation(&mut report_rx, 3).await;
    assert_foreign_l3_triple_present("after withdrawal");

    // 5. Shutdown drain — the foreign triple must survive that too.
    shutdown.cancel();
    tokio::time::timeout(Duration::from_secs(10), actor_join)
        .await
        .expect("actor shutdown timed out")
        .expect("actor panicked");
    assert_foreign_l3_triple_present("after shutdown drain");
}

/// A bundle member can share its connected subnet with another VTEP. The
/// remote Type 5 for that subnet must not replace the local SVI route, while
/// an unrelated remote-only prefix must still install through the real actor.
#[tokio::test]
async fn l3_connected_prefix_survives_remote_import_withdraw_restore_and_shutdown() {
    if !netns_gate() {
        eprintln!("skipping: set EVPN_LINUX_NETNS=1 to run privileged foreign-state test");
        return;
    }
    if !is_inner() {
        let ns = NetnsFixture::create("l3-connected");
        setup_l3_topology(&ns);
        ns.exec("ip", &["link", "add", "local-ac", "type", "dummy"]);
        ns.exec("ip", &["link", "set", "local-ac", "master", "vrf-test"]);
        ns.exec("ip", &["link", "set", "local-ac", "up"]);
        ns.exec("ip", &["addr", "add", "198.51.100.1/24", "dev", "local-ac"]);
        run_inner(
            &ns,
            "l3_connected_prefix_survives_remote_import_withdraw_restore_and_shutdown",
        );
        return;
    }

    let connected = || {
        let routes = shell("ip", &["route", "show", "table", &L3_TABLE_ID.to_string()]);
        let rows: Vec<_> = routes
            .lines()
            .filter(|line| line.starts_with(L3_PREFIX))
            .collect();
        assert_eq!(rows.len(), 1, "connected prefix inventory: {routes}");
        assert!(
            rows[0].contains("dev local-ac proto kernel scope link src 198.51.100.1"),
            "{routes}"
        );
        let lookup = shell("ip", &["route", "get", "198.51.100.42", "vrf", "vrf-test"]);
        assert!(
            lookup.contains("dev local-ac"),
            "connected lookup changed: {lookup}"
        );
        assert!(
            !lookup.contains("via"),
            "connected lookup recursed: {lookup}"
        );
        rows[0].to_owned()
    };
    let original = connected();
    let control =
        rustbgpd_evpn::EvpnIpPrefixValue::V4(Ipv4Prefix::new("203.0.113.0".parse().unwrap(), 24));
    let (intent_tx, mut report_rx, shutdown, actor_join) = spawn_reconcile_actor().await;
    for (generation, desired) in [(1, true), (2, false), (3, true)] {
        let mut intent = l3_intent(generation, desired);
        if desired {
            Arc::get_mut(&mut Arc::get_mut(&mut intent).unwrap().remote_ip_prefixes)
                .unwrap()
                .insert_resolved(
                    IpVrfId::new(L3_VNI).unwrap(),
                    RemoteIpPrefixEntry::single(
                        control,
                        "10.0.0.2".parse().unwrap(),
                        L3_VNI,
                        l3_router_mac(),
                    ),
                );
        }
        intent_tx.send(intent).unwrap();
        let report = wait_for_report_generation(&mut report_rx, generation).await;
        assert!(
            report.failed.is_empty(),
            "actor apply failures: {:?}",
            report.failed
        );
        assert_eq!(connected(), original);
        let routes = shell("ip", &["route", "show", "table", &L3_TABLE_ID.to_string()]);
        let controls: Vec<_> = routes
            .lines()
            .filter(|line| line.starts_with("203.0.113.0/24"))
            .collect();
        assert_eq!(
            controls.len(),
            usize::from(desired),
            "control prefix: {routes}"
        );
        if desired {
            assert!(
                controls[0].contains("via 10.0.0.2 dev l3vxlan-test proto bgp"),
                "{routes}"
            );
        }
        eprintln!("generation {generation}, desired={desired}:\n{routes}");
    }
    shutdown.cancel();
    tokio::time::timeout(Duration::from_secs(10), actor_join)
        .await
        .expect("actor shutdown timed out")
        .expect("actor panicked");
    assert_eq!(connected(), original);
    let routes = shell("ip", &["route", "show", "table", &L3_TABLE_ID.to_string()]);
    assert!(
        !routes.contains("203.0.113.0/24"),
        "shutdown retained owned prefix: {routes}"
    );
}

// ─────────────────────────────────────────────────────────────────
// LAN-3831 item 2: exact-key FDB guard
//
// The guard used to dump the whole host bridge FDB for every Add,
// Update, Remove, NHG install/remove, peer-sync op and adopted reap.
// It now reads exactly the bridge keys the mutation can touch, at
// request time: one exact `RTM_GETNEIGH` per key, plus the target
// port's live bridge VLAN database when the write is unscoped. These
// tests pin, against a real kernel, that the narrow query still sees
// every foreign shape the old host dump refused to overwrite, that it
// never falls back to a host-wide dump or the pass's cached link view,
// and that the per-op work stays flat.
// ─────────────────────────────────────────────────────────────────

use rustbgpd_evpn::BridgeVlan;

const GUARD_VNI: u32 = 100;
const GUARD_LOCAL_IP: &str = "10.0.0.1";

fn guard_mac(b: u8) -> MacAddress {
    MacAddress::new([0x02, 0x00, 0x00, 0x00, 0x40, b])
}

fn guard_mac_str(mac: MacAddress) -> String {
    mac_str(mac)
}

fn guard_add(vni: EvpnInstanceId, mac: MacAddress, vlan: Option<u16>) -> DataplaneOp {
    DataplaneOp::AddRemoteFdb {
        vni,
        mac,
        vlan,
        dst: "10.0.0.2".parse().expect("vtep"),
    }
}

fn guard_update(vni: EvpnInstanceId, mac: MacAddress, vlan: Option<u16>) -> DataplaneOp {
    DataplaneOp::UpdateRemoteFdb {
        vni,
        mac,
        vlan,
        dst: "10.0.0.2".parse().expect("vtep"),
    }
}

/// Debug-build request counters, captured before one guarded write.
#[cfg(debug_assertions)]
fn guard_mark(dp: &LinuxDataplane) -> (u64, u64, u64) {
    let counts = dp.fdb_request_counts();
    (counts.host_dumps, counts.vlan_scans, counts.lookups)
}

#[cfg(not(debug_assertions))]
fn guard_mark(_: &LinuxDataplane) -> (u64, u64, u64) {
    (0, 0, 0)
}

/// Assert the write added no host-wide FDB dump, read the live VLAN
/// scope exactly `vlan_scans` times, and rechecked keys in the kernel.
#[cfg(debug_assertions)]
fn assert_guard_scope(dp: &LinuxDataplane, mark: (u64, u64, u64), vlan_scans: u64) {
    let counts = dp.fdb_request_counts();
    assert_eq!(
        counts.host_dumps, mark.0,
        "guard reverted to a host-wide FDB dump: {counts:?}"
    );
    assert_eq!(
        counts.vlan_scans - mark.1,
        vlan_scans,
        "unexpected live VLAN reads: {counts:?}"
    );
    assert!(
        counts.lookups > mark.2,
        "guard did not recheck affected keys in the kernel: {counts:?}"
    );
}

#[cfg(not(debug_assertions))]
fn assert_guard_scope(_: &LinuxDataplane, _: (u64, u64, u64), _: u64) {}

fn rows_for_bridge(bridge: &str, mac: &str) -> Vec<String> {
    let mut rows: Vec<_> = shell("bridge", &["fdb", "show", "br", bridge])
        .lines()
        .filter(|row| row.starts_with(mac))
        .map(str::to_owned)
        .collect();
    rows.sort();
    rows
}

fn guard_vlan_instance() -> EvpnInstanceTable {
    let vni = EvpnInstanceId::new(GUARD_VNI).unwrap();
    let mut table = EvpnInstanceTable::new();
    table
        .insert(
            EvpnInstance::new(
                vni,
                l2_rd(),
                vec![RouteTarget::TwoOctetAs {
                    asn: 65001,
                    value: GUARD_VNI,
                }],
                GUARD_LOCAL_IP.parse::<IpAddr>().unwrap(),
                Some("brvlan".to_string()),
                false,
            )
            .expect("EvpnInstance")
            .with_bridge_vlan(Some(BridgeVlan::new(10).unwrap())),
        )
        .expect("insert");
    table
}

fn setup_guard_vlan_topology(ns: &NetnsFixture) {
    ns.exec(
        "ip",
        &["addr", "add", &format!("{GUARD_LOCAL_IP}/32"), "dev", "lo"],
    );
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
            "vxlan100",
            "type",
            "vxlan",
            "id",
            "100",
            "local",
            GUARD_LOCAL_IP,
            "dstport",
            "4789",
            "nolearning",
        ],
    );
    ns.exec("ip", &["link", "set", "vxlan100", "master", "brvlan"]);
    ns.exec("ip", &["link", "set", "vxlan100", "up"]);
    ns.exec(
        "bridge",
        &["vlan", "add", "vid", "10", "dev", "brvlan", "self"],
    );
    ns.exec("bridge", &["vlan", "add", "vid", "10", "dev", "vxlan100"]);
    ns.exec("ip", &["link", "add", "ce0", "type", "dummy"]);
    ns.exec("ip", &["link", "set", "ce0", "master", "brvlan"]);
    ns.exec("ip", &["link", "set", "ce0", "up"]);
    ns.exec("bridge", &["vlan", "add", "vid", "10", "dev", "ce0"]);
}

fn setup_guard_svd_topology(ns: &NetnsFixture) {
    ns.exec(
        "ip",
        &["addr", "add", &format!("{GUARD_LOCAL_IP}/32"), "dev", "lo"],
    );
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

fn guard_svd_instances() -> EvpnInstanceTable {
    let mut table = EvpnInstanceTable::new();
    for (raw_vni, vlan) in [(100u32, 10u16), (200, 20)] {
        let vni = EvpnInstanceId::new(raw_vni).unwrap();
        let mut bytes = [0u8; 8];
        bytes[2..4].copy_from_slice(&65001u16.to_be_bytes());
        bytes[4..8].copy_from_slice(&raw_vni.to_be_bytes());
        table
            .insert(
                EvpnInstance::new(
                    vni,
                    RouteDistinguisher::new(bytes),
                    vec![RouteTarget::TwoOctetAs {
                        asn: 65001,
                        value: raw_vni,
                    }],
                    GUARD_LOCAL_IP.parse::<IpAddr>().unwrap(),
                    Some("brvlan".to_string()),
                    false,
                )
                .expect("EvpnInstance")
                .with_bridge_vlan(Some(BridgeVlan::new(u32::from(vlan)).unwrap())),
            )
            .expect("insert");
    }
    table
}

#[tokio::test]
async fn l2_foreign_guard_reads_live_vlans_and_cross_port_rows() {
    const TEST: &str = "l2_foreign_guard_reads_live_vlans_and_cross_port_rows";
    if !netns_gate() {
        eprintln!("skipping: set EVPN_LINUX_NETNS=1 to run privileged foreign-state test");
        return;
    }
    if !is_inner() {
        let ns = NetnsFixture::create("guard-legacy");
        setup_l2_topology(&ns);
        ns.exec("ip", &["link", "add", "ce0", "type", "dummy"]);
        ns.exec("ip", &["link", "set", "ce0", "master", "br100"]);
        ns.exec("ip", &["link", "set", "ce0", "up"]);
        run_inner(&ns, TEST);
        return;
    }

    let mut dp = LinuxDataplane::connect().await.expect("netlink connect");
    let instances = l2_instances();
    let vni = EvpnInstanceId::new(L2_VNI).unwrap();
    dp.probe(&instances).await.expect("probe");
    let _ = dp.dump_snapshot().await.expect("pass snapshot");
    let mark = guard_mark(&dp);

    // A VLAN and a foreign same-key row both appear after the pass's
    // link dump. The old host dump saw them; the narrow guard must
    // read the port's live VLAN set instead of trusting the cache.
    let m1 = guard_mac(0x41);
    let m1s = guard_mac_str(m1);
    run("bridge", &["vlan", "add", "vid", "5", "dev", "vxlan100"]);
    run("bridge", &["vlan", "add", "vid", "5", "dev", "ce0"]);
    run(
        "bridge",
        &[
            "fdb", "add", &m1s, "dev", "ce0", "master", "static", "vlan", "5",
        ],
    );
    let before = rows_for_bridge("br100", &m1s);
    let error = dp
        .apply(&guard_add(vni, m1, None))
        .await
        .expect_err("a foreign row on another port must block the unscoped write");
    assert_eq!(error.class(), FailureClass::Conflict, "{error}");
    assert_eq!(
        rows_for_bridge("br100", &m1s),
        before,
        "conflicting row was rewritten"
    );
    assert_guard_scope(&dp, mark, 2);

    // The historical veto also covered a VID only a *different* port
    // carries for this VNI, even though an unscoped write on the target
    // port never visits it. The live bridge-wide membership read keeps
    // that veto.
    let m5 = guard_mac(0x45);
    let m5s = guard_mac_str(m5);
    run("bridge", &["vlan", "add", "vid", "7", "dev", "ce0"]);
    run(
        "bridge",
        &[
            "fdb", "add", &m5s, "dev", "ce0", "master", "static", "vlan", "7",
        ],
    );
    let error = dp
        .apply(&guard_add(vni, m5, None))
        .await
        .expect_err("a foreign row at another port's VID must keep its veto");
    assert_eq!(error.class(), FailureClass::Conflict, "{error}");
    run(
        "bridge",
        &["fdb", "del", &m5s, "dev", "ce0", "master", "vlan", "7"],
    );
    dp.apply(&guard_add(vni, m5, None))
        .await
        .expect("unoccupied foreign VID clears the veto");

    // Clearing the foreign row lets the same write through, and the
    // live VLAN 5 copy must not be misread as foreign on the next op.
    run(
        "bridge",
        &["fdb", "del", &m1s, "dev", "ce0", "master", "vlan", "5"],
    );
    dp.apply(&guard_add(vni, m1, None))
        .await
        .expect("unoccupied key is programmable");
    dp.apply(&guard_update(vni, m1, None))
        .await
        .expect("our own VLAN 5 copy must not look foreign");

    // A dynamic local learn is mobility; a static sibling is not.
    let m2 = guard_mac(0x42);
    let m2s = guard_mac_str(m2);
    run(
        "bridge",
        &[
            "fdb", "add", &m2s, "dev", "ce0", "master", "dynamic", "vlan", "1",
        ],
    );
    dp.apply(&guard_add(vni, m2, None))
        .await
        .expect("dynamic local mobility stays permitted");

    let m3 = guard_mac(0x43);
    let m3s = guard_mac_str(m3);
    run(
        "bridge",
        &[
            "fdb", "add", &m3s, "dev", "ce0", "master", "static", "vlan", "1",
        ],
    );
    let error = dp
        .apply(&guard_add(vni, m3, None))
        .await
        .expect_err("a static sibling must block");
    assert_eq!(error.class(), FailureClass::Conflict, "{error}");

    // Current / prior target leg: an owned destination is replaceable,
    // an unmarked rewrite of that leg is foreign.
    let m4 = guard_mac(0x44);
    let m4s = guard_mac_str(m4);
    dp.apply(&guard_add(vni, m4, None))
        .await
        .expect("install m4");
    run(
        "bridge",
        &[
            "fdb",
            "replace",
            &m4s,
            "dev",
            "vxlan100",
            "self",
            "dst",
            "10.0.0.9",
            "extern_learn",
        ],
    );
    dp.apply(&guard_update(vni, m4, None))
        .await
        .expect("an owned prior destination is replaceable");
    run(
        "bridge",
        &[
            "fdb", "replace", &m4s, "dev", "vxlan100", "self", "dst", "10.0.0.9",
        ],
    );
    let foreign_leg = rows_for_bridge("br100", &m4s);
    let error = dp
        .apply(&guard_update(vni, m4, None))
        .await
        .expect_err("an unmarked target leg must block");
    assert_eq!(error.class(), FailureClass::Conflict, "{error}");
    assert_eq!(rows_for_bridge("br100", &m4s), foreign_leg);
}

#[tokio::test]
async fn l2_foreign_self_only_row_vetoes_peer_sync_add() {
    const TEST: &str = "l2_foreign_self_only_row_vetoes_peer_sync_add";
    if !netns_gate() {
        return;
    }
    if !is_inner() {
        let ns = NetnsFixture::create("guard-peer-sync");
        setup_l2_topology(&ns);
        ns.exec("ip", &["link", "add", "ce0", "type", "dummy"]);
        ns.exec("ip", &["link", "set", "ce0", "master", "br100"]);
        ns.exec("ip", &["link", "set", "ce0", "up"]);
        run_inner(&ns, TEST);
        return;
    }
    let mut dp = LinuxDataplane::connect().await.expect("netlink connect");
    dp.probe(&l2_instances()).await.expect("probe");
    let snapshot = dp.dump_snapshot().await.expect("pass snapshot");
    let mac = guard_mac(0x47);
    let addr = mac_str(mac);
    run(
        "bridge",
        &[
            "fdb", "add", &addr, "dev", "vxlan100", "self", "dst", "10.0.0.9",
        ],
    );
    let before = rows_for_bridge("br100", &addr);
    assert!(before.iter().any(|row| row.contains("10.0.0.9")));
    let error = dp
        .apply(&DataplaneOp::AddPeerSyncFdb {
            vni: EvpnInstanceId::new(L2_VNI).unwrap(),
            ifindex: snapshot.bridge_ports["ce0"].ifindex,
            mac,
            vlan: None,
        })
        .await
        .expect_err("a remote self-only row must block a competing local add");
    assert_eq!(error.class(), FailureClass::Conflict, "{error}");
    assert_eq!(before, rows_for_bridge("br100", &addr));
}

#[tokio::test]
async fn l2_foreign_guard_scoped_vlan_reads_the_exact_bridge_key() {
    const TEST: &str = "l2_foreign_guard_scoped_vlan_reads_the_exact_bridge_key";
    if !netns_gate() {
        eprintln!("skipping: set EVPN_LINUX_NETNS=1 to run privileged foreign-state test");
        return;
    }
    if !is_inner() {
        let ns = NetnsFixture::create("guard-vlan");
        setup_guard_vlan_topology(&ns);
        run_inner(&ns, TEST);
        return;
    }

    let mut dp = LinuxDataplane::connect().await.expect("netlink connect");
    let instances = guard_vlan_instance();
    let vni = EvpnInstanceId::new(GUARD_VNI).unwrap();
    let probes = dp.probe(&instances).await.expect("probe");
    assert_eq!(
        probes.get(vni),
        Some(&rustbgpd_evpn_linux::InstanceProbe::Ready),
        "{probes:?}"
    );
    let _ = dp.dump_snapshot().await.expect("pass snapshot");
    let mark = guard_mark(&dp);

    // The bridge key is shared across ports: a static row on ce0 at the
    // instance VLAN must be visible to the target port's key lookup.
    let m1 = guard_mac(0x51);
    let m1s = guard_mac_str(m1);
    run(
        "bridge",
        &[
            "fdb", "add", &m1s, "dev", "ce0", "master", "static", "vlan", "10",
        ],
    );
    let error = dp
        .apply(&guard_add(vni, m1, Some(10)))
        .await
        .expect_err("a foreign row on another port must block the VLAN-scoped write");
    assert_eq!(error.class(), FailureClass::Conflict, "{error}");
    assert_guard_scope(&dp, mark, 0);

    // Dynamic mobility remains permitted.
    let m2 = guard_mac(0x52);
    let m2s = guard_mac_str(m2);
    run(
        "bridge",
        &[
            "fdb", "add", &m2s, "dev", "ce0", "master", "dynamic", "vlan", "10",
        ],
    );
    dp.apply(&guard_add(vni, m2, Some(10)))
        .await
        .expect("dynamic local mobility stays permitted");

    // An unmarked VXLAN self leg at this VNI is a foreign encap leg.
    let m3 = guard_mac(0x53);
    let m3s = guard_mac_str(m3);
    run(
        "bridge",
        &[
            "fdb", "replace", &m3s, "dev", "vxlan100", "self", "dst", "10.0.0.9",
        ],
    );
    let error = dp
        .apply(&guard_add(vni, m3, Some(10)))
        .await
        .expect_err("an unmarked self leg must block");
    assert_eq!(error.class(), FailureClass::Conflict, "{error}");

    // A foreign row in a different VLAN is outside this write's key.
    let m4 = guard_mac(0x54);
    let m4s = guard_mac_str(m4);
    run(
        "bridge",
        &["vlan", "add", "vid", "20", "dev", "brvlan", "self"],
    );
    run("bridge", &["vlan", "add", "vid", "20", "dev", "ce0"]);
    run(
        "bridge",
        &[
            "fdb", "add", &m4s, "dev", "ce0", "master", "static", "vlan", "20",
        ],
    );
    dp.apply(&guard_add(vni, m4, Some(10)))
        .await
        .expect("an unrelated VLAN key must not block");
    assert!(
        rows_for_bridge("brvlan", &m4s)
            .iter()
            .any(|row| row.contains("vlan 20") && row.contains("static")),
        "unrelated foreign row was disturbed"
    );
}

#[tokio::test]
async fn l2_foreign_guard_scopes_svd_self_leg_by_vni() {
    const TEST: &str = "l2_foreign_guard_scopes_svd_self_leg_by_vni";
    if !netns_gate() {
        eprintln!("skipping: set EVPN_LINUX_NETNS=1 to run privileged foreign-state test");
        return;
    }
    if !is_inner() {
        let ns = NetnsFixture::create("guard-svd");
        setup_guard_svd_topology(&ns);
        run_inner(&ns, TEST);
        return;
    }

    let mut dp = LinuxDataplane::connect().await.expect("netlink connect");
    let instances = guard_svd_instances();
    let vni100 = EvpnInstanceId::new(100).unwrap();
    let probes = dp.probe(&instances).await.expect("probe");
    assert_eq!(
        probes.get(vni100),
        Some(&rustbgpd_evpn_linux::InstanceProbe::Ready),
        "{probes:?}"
    );
    let _ = dp.dump_snapshot().await.expect("pass snapshot");
    let mark = guard_mark(&dp);

    // An unmarked encap leg for VNI 200 must not block VNI 100, and must
    // survive the VNI-100 write.
    let m1 = guard_mac(0x61);
    let m1s = guard_mac_str(m1);
    run(
        "bridge",
        &[
            "fdb", "add", &m1s, "dev", "vxlan0", "self", "dst", "10.0.0.9", "src_vni", "200",
        ],
    );
    dp.apply(&guard_add(vni100, m1, Some(10)))
        .await
        .expect("another VNI's self leg is outside this scope");
    assert!(
        shell("bridge", &["fdb", "show", "dev", "vxlan0"])
            .lines()
            .any(|row| row.starts_with(&m1s)
                && row.contains("src_vni 200")
                && row.contains("10.0.0.9")),
        "VNI-200 self leg was clobbered"
    );

    // The same unmarked leg inside VNI 100 is foreign.
    let m2 = guard_mac(0x62);
    let m2s = guard_mac_str(m2);
    run(
        "bridge",
        &[
            "fdb", "add", &m2s, "dev", "vxlan0", "self", "dst", "10.0.0.9", "src_vni", "100",
        ],
    );
    let error = dp
        .apply(&guard_add(vni100, m2, Some(10)))
        .await
        .expect_err("a foreign self leg at this VNI must block");
    assert_eq!(error.class(), FailureClass::Conflict, "{error}");

    // A foreign bridge-master row at the instance VLAN is attributed to
    // the VNI through the SVD port's VLAN tunnel mapping.
    let m3 = guard_mac(0x63);
    let m3s = guard_mac_str(m3);
    run(
        "bridge",
        &[
            "fdb", "add", &m3s, "dev", "vxlan0", "master", "static", "vlan", "10",
        ],
    );
    let error = dp
        .apply(&guard_add(vni100, m3, Some(10)))
        .await
        .expect_err("a foreign SVD master row must block");
    assert_eq!(error.class(), FailureClass::Conflict, "{error}");
    assert_guard_scope(&dp, mark, 0);
}

#[cfg(debug_assertions)]
#[tokio::test]
async fn l2_foreign_guard_request_count_stays_flat_for_8_vs_32_ops() {
    const TEST: &str = "l2_foreign_guard_request_count_stays_flat_for_8_vs_32_ops";
    if !netns_gate() {
        eprintln!("skipping: set EVPN_LINUX_NETNS=1 to run privileged foreign-state test");
        return;
    }
    if !is_inner() {
        let ns = NetnsFixture::create("guard-count");
        setup_l2_topology(&ns);
        ns.exec("ip", &["link", "add", "ce0", "type", "dummy"]);
        ns.exec("ip", &["link", "set", "ce0", "master", "br100"]);
        ns.exec("ip", &["link", "set", "ce0", "up"]);
        run_inner(&ns, TEST);
        return;
    }

    let mut dp = LinuxDataplane::connect().await.expect("netlink connect");
    let instances = l2_instances();
    let vni = EvpnInstanceId::new(L2_VNI).unwrap();
    dp.probe(&instances).await.expect("probe");
    let _ = dp.dump_snapshot().await.expect("pass snapshot");
    // One pass, one host-wide FDB dump. Every later read is scoped.
    let pass = dp.fdb_request_counts();
    assert_eq!(pass.host_dumps, 1, "{pass:?}");

    // One targeted VLAN read for each of the two bridge ports and
    // three exact keys (native, VLAN 1, self) per unscoped add.
    for b in 0..8u8 {
        dp.apply(&guard_add(vni, guard_mac(b), None))
            .await
            .expect("unscoped add");
    }
    let after_8 = dp.fdb_request_counts();
    for b in 8..32u8 {
        dp.apply(&guard_add(vni, guard_mac(b), None))
            .await
            .expect("unscoped add");
    }
    let after_32 = dp.fdb_request_counts();

    assert_eq!(
        after_8,
        rustbgpd_evpn_linux::FdbRequestCounts {
            host_dumps: 1,
            vlan_scans: 16,
            lookups: 24,
        },
        "8-op work"
    );
    assert_eq!(
        after_32,
        rustbgpd_evpn_linux::FdbRequestCounts {
            host_dumps: 1,
            vlan_scans: 64,
            lookups: 96,
        },
        "32-op work"
    );
}

#[tokio::test]
async fn l2_foreign_guard_refuses_after_a_cached_member_port_disappears() {
    const TEST: &str = "l2_foreign_guard_refuses_after_a_cached_member_port_disappears";
    if !netns_gate() {
        return;
    }
    if !is_inner() {
        let ns = NetnsFixture::create("guard-readfail");
        setup_l2_topology(&ns);
        ns.exec("ip", &["link", "add", "ce0", "type", "dummy"]);
        ns.exec("ip", &["link", "set", "ce0", "master", "br100"]);
        ns.exec("ip", &["link", "set", "ce0", "up"]);
        run_inner(&ns, TEST);
        return;
    }
    let mut dp = LinuxDataplane::connect().await.expect("netlink connect");
    let vni = EvpnInstanceId::new(L2_VNI).unwrap();
    dp.probe(&l2_instances()).await.expect("probe");
    dp.dump_snapshot().await.expect("pass snapshot");
    // ENODEV is neither an empty VLAN list nor an unsupported read.
    run("ip", &["link", "del", "ce0"]);
    let mac = guard_mac(0x71);
    let error = dp
        .apply(&guard_add(vni, mac, None))
        .await
        .expect_err("an unreadable guard scope must refuse the write");
    assert_eq!(error.class(), FailureClass::Transient, "{error}");
    assert!(rows_for_bridge("br100", &guard_mac_str(mac)).is_empty());
}

// ─────────────────────────────────────────────────────────────────
// Writes that the kernel refuses for a while
// ─────────────────────────────────────────────────────────────────

/// An actor that checks the kernel every 500 ms, and its latest report.
struct RefusalActor {
    intent_tx: watch::Sender<Arc<DataplaneIntent>>,
    report: watch::Receiver<Option<rustbgpd_evpn::DataplaneReport>>,
    shutdown: CancellationToken,
    join: tokio::task::JoinHandle<()>,
}

impl RefusalActor {
    async fn spawn() -> Self {
        let (intent_tx, mut report_rx, shutdown, join) =
            spawn_reconcile_actor_with(ReconcileActorConfig {
                periodic_dump: Duration::from_millis(500),
                fdb_adoption_reap_deferral: Duration::from_secs(3),
                ..ReconcileActorConfig::for_tests()
            })
            .await;
        let (tx, report) = watch::channel(None);
        tokio::spawn(async move {
            while let Some(report) = report_rx.recv().await {
                tx.send_replace(Some(report));
            }
        });
        Self {
            intent_tx,
            report,
            shutdown,
            join,
        }
    }

    /// Still-refused writes of `kind`, once a pass has acted on `generation`.
    async fn refused(&mut self, generation: u64, kind: &str) -> u64 {
        let report = self.report.wait_for(|report| {
            report
                .as_ref()
                .is_some_and(|report| report.intent_generation >= generation)
        });
        let report = tokio::time::timeout(Duration::from_secs(30), report)
            .await
            .expect("no report")
            .unwrap();
        let failures = &report.as_ref().unwrap().current_apply_failures;
        let refused = failures
            .iter()
            .filter(|((_, k, class), _)| *k == kind && *class == "permanent");
        refused.map(|(_, count)| count).sum()
    }

    async fn stop(self) {
        self.shutdown.cancel();
        self.join.await.unwrap();
    }
}

/// Wait up to 12 periodic checks for `done`.
async fn after_refusal(what: &str, done: impl Fn() -> bool) {
    for _ in 0..60 {
        if done() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("{what} 12 periodic checks after the cause of the refusal is gone");
}

/// The kernel refuses the route while the remote VTEP address is a local
/// address in the VRF, and the neighbor while the L3VXLAN device has no IPv6.
/// Both come back once the cause is gone.
#[tokio::test]
async fn l3_refused_routes_come_back() {
    if !netns_gate() {
        eprintln!("skipping: set EVPN_LINUX_NETNS=1 to run privileged foreign-state test");
        return;
    }
    if !is_inner() {
        let ns = NetnsFixture::create("l3-refused");
        setup_l3_topology(&ns);
        run_inner(&ns, "l3_refused_routes_come_back");
        return;
    }
    for (family, prefix, hop, _) in L3_FAMILIES {
        let local_vtep = l3_family_vtep(family);
        if family == "-4" {
            ip_line("link add in-vrf type dummy");
            ip_line("link set in-vrf master vrf-test up");
            ip_line(&format!("addr add {hop}/32 dev in-vrf"));
        } else {
            // A device below an MTU of 1280 has no IPv6.
            ip_line("link set l3vxlan-test mtu 1200");
        }
        let mut routes = RemoteIpPrefixTable::new();
        routes.insert_resolved(
            IpVrfId::new(L3_VNI).unwrap(),
            RemoteIpPrefixEntry::single(
                l3_family_prefix(family),
                hop.parse().unwrap(),
                L3_VNI,
                l3_router_mac(),
            ),
        );
        let mut intent = (*l3_intent(1, false)).clone();
        intent.ip_vrfs = Arc::new(l3_ip_vrfs_at(local_vtep));
        intent.remote_ip_prefixes = Arc::new(routes);
        let mut actor = RefusalActor::spawn().await;
        actor.intent_tx.send(Arc::new(intent)).unwrap();
        assert_ne!(actor.refused(1, "l3").await, 0, "{family}: not refused");
        assert_eq!(l3_rows(family).0, "", "{family}");
        if family == "-4" {
            ip_line(&format!("addr del {hop}/32 dev in-vrf"));
        } else {
            ip_line("link set l3vxlan-test mtu 1450");
        }
        after_refusal(&format!("{family}: no route"), || {
            l3_rows(family).0.contains(prefix)
        })
        .await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(actor.refused(1, "l3").await, 0, "{family}");
        actor.stop().await;
    }
}

fn refused_macs_intent(
    generation: u64,
    instances: &EvpnInstanceTable,
    macs: u16,
) -> Arc<DataplaneIntent> {
    let mut table = RemoteMacTable::builder();
    for n in 0..macs {
        let entry = RemoteMacEntry {
            remote_vtep_ip: "10.0.0.2".parse().unwrap(),
            mobility_sequence: None,
            alias_vtep_ips: Vec::new(),
            alias_group_key: None,
            single_active_backup_vtep_ip: None,
            source: RemoteMacSource::EvpnRibBestPath,
        };
        let [high, low] = n.to_be_bytes();
        let mac = MacAddress::new([2, 0, 0, 0, high, low]);
        let vni = EvpnInstanceId::new(GUARD_VNI).unwrap();
        table.insert(vni, mac, entry).unwrap();
    }
    let mut intent = (*l2_intent(generation, false)).clone();
    intent.instances = Arc::new(instances.clone());
    intent.remote_macs = Arc::new(table.build());
    Arc::new(intent)
}

/// Our rows on the VXLAN device: those of the device and those of the bridge.
fn refused_mac_rows() -> (usize, usize) {
    let rows = shell("bridge", &["fdb", "show", "dev", "vxlan100"]);
    let ours = || rows.lines().filter(|row| row.contains("extern_learn"));
    (
        ours().filter(|row| row.contains(" self")).count(),
        ours().filter(|row| row.contains(" master ")).count(),
    )
}

fn vxlan_vlan(verb: &str, vid: &str) {
    run("bridge", &["vlan", verb, "vid", vid, "dev", "vxlan100"]);
}

/// The VLAN leaves the VXLAN port while a pass writes 4,000 MACs. The kernel
/// refuses the rest of them, and they come back with the VLAN.
#[tokio::test]
async fn l2_refused_macs_come_back() {
    const MACS: u16 = 4_000;
    if !netns_gate() {
        eprintln!("skipping: set EVPN_LINUX_NETNS=1 to run privileged foreign-state test");
        return;
    }
    if !is_inner() {
        let ns = NetnsFixture::create("l2-refused");
        setup_guard_vlan_topology(&ns);
        run_inner(&ns, "l2_refused_macs_come_back");
        return;
    }
    let mut actor = RefusalActor::spawn().await;
    actor
        .intent_tx
        .send(refused_macs_intent(1, &guard_vlan_instance(), MACS))
        .unwrap();
    tokio::time::timeout(Duration::from_secs(30), async {
        while refused_mac_rows().1 == 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("no MAC was installed");
    vxlan_vlan("del", "10");
    let _ = actor.refused(1, "fdb").await;
    let all = usize::from(MACS);
    assert!(refused_mac_rows().1 < all, "no write was refused");
    vxlan_vlan("add", "10");
    after_refusal("MACs still missing", || refused_mac_rows() == (all, all)).await;
    actor.stop().await;
}

/// A MAC is withdrawn while its VLAN is off the VXLAN port, so that neither of
/// its rows can be deleted. Both go once they can be attributed again: by the
/// same process, after the instance went and came back, or after a restart.
#[tokio::test]
async fn l2_refused_vlan_does_not_keep_a_withdrawn_mac() {
    if !netns_gate() {
        eprintln!("skipping: set EVPN_LINUX_NETNS=1 to run privileged foreign-state test");
        return;
    }
    if !is_inner() {
        let ns = NetnsFixture::create("l2-withdrawn");
        setup_guard_vlan_topology(&ns);
        run_inner(&ns, "l2_refused_vlan_does_not_keep_a_withdrawn_mac");
        return;
    }
    let instances = guard_vlan_instance();
    let pause = || tokio::time::sleep(Duration::from_millis(1_200));
    for case in ["VLAN back", "deleted instance", "restart"] {
        let mut actor = RefusalActor::spawn().await;
        let send = |actor: &RefusalActor, generation, instances: &EvpnInstanceTable, macs| {
            let intent = refused_macs_intent(generation, instances, macs);
            actor.intent_tx.send(intent).unwrap();
        };
        send(&actor, 1, &instances, 1);
        assert_eq!(actor.refused(1, "fdb").await, 0, "{case}");
        assert_eq!(refused_mac_rows(), (1, 1), "{case}");
        vxlan_vlan("del", "10");
        pause().await;
        send(&actor, 2, &instances, 0);
        pause().await;
        match case {
            "deleted instance" => {
                send(&actor, 3, &EvpnInstanceTable::new(), 0);
                pause().await;
            }
            "restart" => {
                actor.stop().await;
                actor = RefusalActor::spawn().await;
                send(&actor, 3, &instances, 0);
                pause().await;
            }
            _ => {}
        }
        vxlan_vlan("add", "10");
        pause().await;
        send(&actor, 4, &instances, 0);
        after_refusal(&format!("{case}: rows are still there"), || {
            refused_mac_rows() == (0, 0)
        })
        .await;
        actor.stop().await;
    }
}

// ─────────────────────────────────────────────────────────────────
// Instances that a reload deletes or moves to another VLAN or bridge
// ─────────────────────────────────────────────────────────────────

fn moved_instances(rows: &[(u32, &str, Option<u32>)]) -> EvpnInstanceTable {
    let mut table = EvpnInstanceTable::new();
    for &(raw_vni, bridge, vlan) in rows {
        let mut rd = [0u8; 8];
        rd[4..8].copy_from_slice(&raw_vni.to_be_bytes());
        let instance = EvpnInstance::new(
            EvpnInstanceId::new(raw_vni).unwrap(),
            RouteDistinguisher::new(rd),
            vec![RouteTarget::TwoOctetAs {
                asn: 65001,
                value: raw_vni,
            }],
            GUARD_LOCAL_IP.parse::<IpAddr>().unwrap(),
            Some(bridge.to_string()),
            false,
        )
        .unwrap()
        .with_bridge_vlan(vlan.map(|vlan| BridgeVlan::new(vlan).unwrap()));
        table.insert(instance).unwrap();
    }
    table
}

/// One remote MAC and one flood VTEP in VNI 100, on a nexthop group if asked.
fn moved_intent(
    generation: u64,
    instances: &EvpnInstanceTable,
    wanted: bool,
    group: bool,
) -> Arc<DataplaneIntent> {
    let mut intent = (*refused_macs_intent(generation, instances, 0)).clone();
    if wanted {
        let macs = if group {
            (*l2_nhg_intent(1, true).remote_macs).clone()
        } else {
            (*refused_macs_intent(1, instances, 1).remote_macs).clone()
        };
        let vni = EvpnInstanceId::new(GUARD_VNI).unwrap();
        let flood = [(vni, ["10.0.0.2".parse().unwrap()].into())].into();
        intent.remote_macs = Arc::new(macs.with_flood_vteps(flood));
    }
    Arc::new(intent)
}

/// Our unicast entries in the namespace: one "VLAN" per bridge row, one
/// "self" per VXLAN row and one "flood" per flood row.
fn moved_rows() -> Vec<String> {
    let rows = shell("bridge", &["fdb", "show"]);
    let mut rows: Vec<String> = rows
        .lines()
        .filter(|row| row.contains("extern_learn"))
        .map(|row| {
            let mut words = row.split_whitespace();
            if row.starts_with("00:00:00:00:00:00") {
                "flood".into()
            } else if words.any(|word| word == "vlan") {
                words.next().unwrap().into()
            } else if row.contains(" self") {
                "self".into()
            } else {
                "none".into()
            }
        })
        .collect();
    rows.sort();
    rows
}

fn setup_moved_topology(ns: &NetnsFixture) {
    setup_guard_vlan_topology(ns);
    for port in [&["brvlan", "self"][..], &["vxlan100"], &["ce0"]] {
        ns.exec(
            "bridge",
            &[&["vlan", "add", "vid", "20", "dev"], port].concat(),
        );
    }
    for line in [
        "link add br2 type bridge vlan_filtering 1 vlan_default_pvid 0",
        "link set br2 up",
        "link add marker type dummy",
    ] {
        ns.exec("ip", &line.split(' ').collect::<Vec<_>>());
    }
    for vid in ["10", "20"] {
        ns.exec("bridge", &["vlan", "add", "vid", vid, "dev", "br2", "self"]);
    }
}

/// A reload deletes an instance or moves it to another VLAN or bridge. Our
/// rows leave the old VLAN, and rows of other programs stay.
#[tokio::test]
async fn l2_moved_instance_leaves_no_rows() {
    const TEST: &str = "l2_moved_instance_leaves_no_rows";
    if !netns_gate() {
        eprintln!("skipping: set EVPN_LINUX_NETNS=1 to run privileged foreign-state test");
        return;
    }
    if !is_inner() {
        let ns = NetnsFixture::create("l2-moved");
        setup_moved_topology(&ns);
        run_inner(&ns, TEST);
        return;
    }
    type Rows = &'static [(u32, &'static str, Option<u32>)];
    const VLAN_10: Rows = &[(100, "brvlan", Some(10))];
    const VLAN_20: Rows = &[(100, "brvlan", Some(20))];
    const NO_VLAN: Rows = &[(100, "brvlan", None)];
    let other = mac_str(guard_mac(0x61));
    let shared = "02:00:00:00:00:00";
    let foreign = |mac: &str, verb| {
        run(
            "bridge",
            &[
                "fdb", verb, mac, "dev", "vxlan100", "master", "vlan", "10", "static",
            ],
        );
    };
    let foreign_left = |mac: &str| {
        let rows = shell("bridge", &["fdb", "show", "dev", "vxlan100"]);
        rows.lines()
            .any(|row| row.starts_with(mac) && row.contains("static"))
    };
    let log = std::env::temp_dir().join(format!("{TEST}-{}", std::process::id()));
    // The monitor has read every change before this one. Each `replace` of an
    // entry on the unrelated device is a new event.
    let monitor_read = |mac: &str| {
        run("bridge", &["fdb", "replace", mac, "dev", "marker"]);
        std::fs::read_to_string(&log).unwrap().contains(mac)
    };
    let (first, last) = (mac_str(guard_mac(0x62)), mac_str(guard_mac(0x63)));
    let cases: [(&str, Rows, Rows, bool, &[&str]); 9] = [
        ("deleted", VLAN_10, &[], false, &[]),
        ("deleted, MAC still wanted", VLAN_10, &[], true, &[]),
        ("VLAN changed, MAC gone", VLAN_10, VLAN_20, false, &[]),
        (
            "VLAN changed",
            VLAN_10,
            VLAN_20,
            true,
            &["20", "flood", "self"],
        ),
        ("VLAN removed", VLAN_10, NO_VLAN, false, &[]),
        (
            "VLAN added",
            NO_VLAN,
            VLAN_10,
            true,
            &["10", "flood", "self"],
        ),
        (
            "another VNI takes the VLAN",
            VLAN_10,
            &[(200, "brvlan", Some(10))],
            false,
            &[],
        ),
        (
            "another bridge",
            VLAN_10,
            &[(100, "br2", Some(20))],
            true,
            &["20", "flood", "self"],
        ),
        (
            "another bridge, same VLAN",
            VLAN_10,
            &[(100, "br2", Some(10))],
            true,
            &["10", "flood", "self"],
        ),
    ];
    for group in [false, true] {
        for (case, from, to, wanted, expected) in &cases {
            let case = format!("{case}, group {group}");
            let filtering = |rows: Rows| {
                let on = u8::from(rows.iter().all(|row| row.2.is_some()));
                ip_line(&format!("link set brvlan type bridge vlan_filtering {on}"));
            };
            filtering(from);
            let mut actor = RefusalActor::spawn().await;
            let intent = moved_intent(1, &moved_instances(from), true, group);
            actor.intent_tx.send(intent).unwrap();
            assert_eq!(actor.refused(1, "fdb").await, 0, "{case}");
            after_refusal(
                &format!("{case}: not installed: {:?}", moved_rows()),
                || moved_rows().contains(&"self".into()) && moved_rows().contains(&"flood".into()),
            )
            .await;
            foreign(&other, "add");
            let mut monitor = tokio::process::Command::new("bridge")
                .args(["monitor", "fdb"])
                .stdout(std::fs::File::create_new(&log).unwrap())
                .kill_on_drop(true)
                .spawn()
                .unwrap();
            after_refusal(&format!("{case}: silent monitor"), || monitor_read(&first)).await;
            filtering(to);
            let intent = moved_intent(2, &moved_instances(to), *wanted, group);
            actor.intent_tx.send(intent).unwrap();
            let _ = actor.refused(2, "fdb").await;
            after_refusal(&format!("{case}: slow monitor"), || monitor_read(&last)).await;
            monitor.kill().await.unwrap();
            let changes = std::fs::read_to_string(&log).unwrap();
            std::fs::remove_file(&log).unwrap();
            assert!(changes.contains("Deleted "), "{case}: {changes}");
            // The flood row of a device with one VNI doesn't depend on the VLAN.
            let kept = to
                .first()
                .is_some_and(|row| (row.0, row.1) == (100, "brvlan"))
                && *wanted;
            let deleted = changes.contains("Deleted 00:00:00:00:00:00");
            assert_eq!(deleted, !kept, "{case}: {changes}");
            let bridge = to.first().map_or("brvlan", |row| row.1);
            if bridge != "brvlan" {
                // The configured bridge doesn't have the VXLAN port yet.
                assert_eq!(moved_rows(), [""; 0], "{case}");
                ip_line("link set vxlan100 master br2");
                vxlan_vlan("add", "10");
                vxlan_vlan("add", "20");
            } else {
                assert!(foreign_left(&other), "{case}");
                foreign(&other, "del");
            }
            tokio::time::sleep(Duration::from_millis(700)).await;
            assert_eq!(moved_rows(), *expected, "{case}");
            actor.stop().await;
            assert_eq!(moved_rows(), [""; 0], "{case}: after shutdown");
            if bridge != "brvlan" {
                ip_line("link set vxlan100 master brvlan");
                vxlan_vlan("add", "10");
                vxlan_vlan("add", "20");
            }
        }
    }

    // Another program's row that replaced ours just before the reload stays.
    let actor = RefusalActor::spawn().await;
    let send = |actor: &RefusalActor, generation, rows, wanted| {
        let intent = moved_intent(generation, &moved_instances(rows), wanted, false);
        actor.intent_tx.send(intent).unwrap();
    };
    send(&actor, 1, VLAN_10, true);
    after_refusal("not installed", || moved_rows() == ["10", "flood", "self"]).await;
    let port = ["fdb", "del", shared, "dev", "vxlan100"];
    run("bridge", &[&port[..], &["master", "vlan", "10"]].concat());
    foreign(shared, "add");
    send(&actor, 2, &[], false);
    tokio::time::sleep(Duration::from_millis(1_200)).await;
    actor.stop().await;
    assert!(foreign_left(shared));
}

/// Once a pass has seen the VLAN leave the port, the VXLAN row can't be
/// attributed any more. The rest of the reload goes on, and the rows go once
/// the instance and its VLAN are back.
#[tokio::test]
async fn l2_deleted_instance_whose_vlan_left_first() {
    const TEST: &str = "l2_deleted_instance_whose_vlan_left_first";
    if !netns_gate() {
        eprintln!("skipping: set EVPN_LINUX_NETNS=1 to run privileged foreign-state test");
        return;
    }
    if !is_inner() {
        let ns = NetnsFixture::create("l2-vlan-first");
        setup_moved_topology(&ns);
        run_inner(&ns, TEST);
        return;
    }
    let vlan_10 = moved_instances(&[(100, "brvlan", Some(10))]);
    let mut actor = RefusalActor::spawn().await;
    let send = |actor: &RefusalActor, generation, instances: &EvpnInstanceTable, wanted| {
        let intent = moved_intent(generation, instances, wanted, false);
        actor.intent_tx.send(intent).unwrap();
    };
    send(&actor, 1, &vlan_10, true);
    after_refusal("not installed", || moved_rows() == ["10", "flood", "self"]).await;
    vxlan_vlan("del", "10");
    tokio::time::sleep(Duration::from_millis(1_200)).await;
    send(&actor, 2, &EvpnInstanceTable::new(), false);
    let _ = actor.refused(2, "fdb").await;
    assert_eq!(moved_rows(), ["10", "self"]);
    vxlan_vlan("add", "10");
    send(&actor, 3, &vlan_10, false);
    after_refusal("rows are still there", || moved_rows().is_empty()).await;
    actor.stop().await;
}

/// On a shared VXLAN port, the VLAN is also what leads to the port. The other
/// instance keeps its rows.
#[tokio::test]
async fn l2_deleted_svd_instance_leaves_no_rows() {
    const TEST: &str = "l2_deleted_svd_instance_leaves_no_rows";
    if !netns_gate() {
        eprintln!("skipping: set EVPN_LINUX_NETNS=1 to run privileged foreign-state test");
        return;
    }
    if !is_inner() {
        let ns = NetnsFixture::create("l2-moved-svd");
        setup_guard_svd_topology(&ns);
        run_inner(&ns, TEST);
        return;
    }
    let both = guard_svd_instances();
    let second = moved_instances(&[(200, "brvlan", Some(20))]);
    let intent = |generation, instances: &EvpnInstanceTable| {
        let mut table = RemoteMacTable::builder();
        let vnis = [100, 200].map(|vni| EvpnInstanceId::new(vni).unwrap());
        let source = refused_macs_intent(1, instances, 1);
        let entry = source.remote_macs.iter().next().unwrap().1.clone();
        for vni in vnis {
            table.insert(vni, guard_mac(0x62), entry.clone()).unwrap();
        }
        let flood = vnis.map(|vni| (vni, ["10.0.0.2".parse().unwrap()].into()));
        let macs = table.build().with_flood_vteps(flood.into());
        let mut intent = (*source).clone();
        intent.generation = generation;
        intent.remote_macs = Arc::new(macs);
        Arc::new(intent)
    };
    let actor = RefusalActor::spawn().await;
    actor.intent_tx.send(intent(1, &both)).unwrap();
    after_refusal("not installed", || {
        moved_rows() == ["10", "20", "flood", "flood", "self", "self"]
    })
    .await;
    actor.intent_tx.send(intent(2, &second)).unwrap();
    after_refusal("rows are still there", || {
        moved_rows() == ["20", "flood", "self"]
    })
    .await;
    // The port has no VLAN 30, so nothing leads to the rows once it is
    // configured.
    let unmapped = moved_instances(&[(200, "brvlan", Some(30))]);
    actor.intent_tx.send(intent(3, &unmapped)).unwrap();
    after_refusal("rows are still there", || moved_rows().is_empty()).await;
    actor.stop().await;
    assert_eq!(moved_rows(), [""; 0]);
}

/// A MAC that a multihoming peer announced is on our own port, also by VLAN.
#[tokio::test]
async fn l2_moved_instance_leaves_no_peer_sync_rows() {
    const TEST: &str = "l2_moved_instance_leaves_no_peer_sync_rows";
    if !netns_gate() {
        eprintln!("skipping: set EVPN_LINUX_NETNS=1 to run privileged foreign-state test");
        return;
    }
    if !is_inner() {
        let ns = NetnsFixture::create("l2-moved-peer");
        setup_moved_topology(&ns);
        run_inner(&ns, TEST);
        return;
    }
    let vlan = |vlan| moved_instances(&[(100, "brvlan", Some(vlan))]);
    let wanted = |generation, instances: &EvpnInstanceTable| {
        let mut intent = (*moved_intent(generation, instances, false, false)).clone();
        let mut macs = RemoteMacTable::new();
        let vni = EvpnInstanceId::new(GUARD_VNI).unwrap();
        macs.set_peer_sync_fdb(vni, guard_mac(0x63), "ce0".into());
        intent.remote_macs = Arc::new(macs);
        Arc::new(intent)
    };
    let mut actor = RefusalActor::spawn().await;
    actor.intent_tx.send(wanted(1, &vlan(10))).unwrap();
    after_refusal("not installed", || moved_rows() == ["10"]).await;
    actor.intent_tx.send(wanted(2, &vlan(20))).unwrap();
    let _ = actor.refused(2, "fdb").await;
    assert_eq!(moved_rows(), ["20"]);
    let gone = EvpnInstanceTable::new();
    actor.intent_tx.send(wanted(3, &gone)).unwrap();
    let _ = actor.refused(3, "fdb").await;
    assert_eq!(moved_rows(), [""; 0]);
    actor.stop().await;
}
