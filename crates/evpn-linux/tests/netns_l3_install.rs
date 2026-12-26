//! Privileged netns integration test for the Gate 9 slice 6c L3
//! install path.
//!
//! Exercises [`crate::LinuxDataplane`]'s `AddRemoteIpRoute`,
//! `AddL3Neighbor`, `AddL3VxlanFdb`, and their matching remove
//! ops against a real Linux kernel inside an isolated network
//! namespace. The unit tests in `l3_diff.rs` cover the pure-
//! function diff math (refcount, shape change, value drift,
//! Router-MAC conflict, partial-success cleanup); this file
//! validates that the netlink wire shape the dataplane crate
//! emits actually programs the kernel rows operators see via
//! `ip route show vrf`, `ip neigh show dev`, and
//! `bridge fdb show dev`.
//!
//! Three load-bearing assertions per test:
//!
//! 1. The IP route lands in the IP-VRF's table with
//!    `RTPROT_BGP`, `RTNH_F_ONLINK`, and the L3 VXLAN as `dev` —
//!    without `onlink` the kernel rejects routes whose
//!    next-hop isn't directly reachable via the output device,
//!    without `proto bgp` slice 6a's local-route observer would
//!    re-originate our installs.
//! 2. The L3 neighbor row carries the desired router MAC as
//!    `lladdr` with `NUD_PERMANENT` / `extern_learn` — the
//!    kernel uses `lladdr` for the inner Ethernet header during
//!    symmetric-IRB encap.
//! 3. The L3VXLAN FDB row carries the desired next-hop as `dst`
//!    with `self extern_learn` — the VXLAN driver consults this
//!    when it sees the inner DMAC.
//!
//! Plus a foreign-preservation check: an operator-pre-installed
//! `proto static` route in the same VRF table survives our
//! install + withdraw cycle (ADR-0054 §5).
//!
//! ## Why gated
//!
//! Creating a netns + VRF / L3VXLAN devices requires `CAP_NET_ADMIN`,
//! so direct `cargo test` execution is gated by the
//! `EVPN_LINUX_NETNS=1` environment variable and the caller's capabilities.
//! The Kernel Dataplane workflow runs exact tests from this binary inside a
//! capability-bearing Docker container for lab-relevant PRs,
//! non-documentation pushes to `main`, and manual dispatch. The test does not
//! attempt privilege escalation.
//!
//! ```bash
//! sudo -E env EVPN_LINUX_NETNS=1 \
//!   cargo test -p rustbgpd-evpn-linux --test netns_l3_install
//! ```

#![cfg(target_os = "linux")]

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader};
use std::net::{IpAddr, Ipv4Addr};
use std::process::Command;
use std::sync::Arc;

use rustbgpd_evpn::ip_vrf::{RemoteIpPrefixEntry, RemoteIpPrefixTable};
use rustbgpd_evpn::{
    BumEnforcementTable, DataplaneIntent, EvpnInstanceTable, IpVrf, IpVrfId, IpVrfTable,
    Ipv4Prefix, MacAddress, RemoteMacTable, RouteDistinguisher, RouteTarget,
};
use rustbgpd_evpn_linux::{
    Dataplane, DataplaneOp, LinuxDataplane, ReconcileActor, ReconcileActorConfig, RoutePresence,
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

struct NetnsFixture {
    name: String,
}

impl NetnsFixture {
    fn create(test_name: &str) -> Self {
        let name = format!("rustbgpd-l3-{test_name}-{}", std::process::id());
        try_run("ip", &["netns", "delete", &name]);
        run("ip", &["netns", "add", &name]);
        run("ip", &["-n", &name, "link", "set", "lo", "up"]);
        Self { name }
    }

    fn exec(&self, cmd: &str, args: &[&str]) -> String {
        let mut full = vec!["netns", "exec", self.name.as_str(), cmd];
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

/// Build the standard L3 IRB topology in the netns:
///
/// - VRF master device `vrf-test` bound to table `<TABLE_ID>`
/// - L3 VXLAN device `l3vxlan-test` with VNI `<L3VNI>`, local IP
///   `<LOCAL_IP>`, MAC `<router_mac>`, enslaved to the VRF
/// - Both devices `up`
///
/// Returns the L3VXLAN ifindex so the test can drive
/// `LinuxDataplane::apply` with the right key.
fn setup_topology(
    ns: &NetnsFixture,
    table_id: u32,
    l3vni: u32,
    local_ip: &str,
    router_mac: MacAddress,
) -> u32 {
    let mac_str = format_mac(router_mac);

    // Local source address for VXLAN encap.
    ns.exec("ip", &["addr", "add", local_ip, "dev", "lo"]);

    // VRF master device.
    ns.exec(
        "ip",
        &[
            "link",
            "add",
            "vrf-test",
            "type",
            "vrf",
            "table",
            &table_id.to_string(),
        ],
    );
    ns.exec("ip", &["link", "set", "vrf-test", "up"]);

    // L3 VXLAN with the operator-configured router MAC.
    ns.exec(
        "ip",
        &[
            "link",
            "add",
            "name",
            "l3vxlan-test",
            "address",
            &mac_str,
            "type",
            "vxlan",
            "id",
            &l3vni.to_string(),
            "local",
            local_ip,
            "dstport",
            "4789",
            "nolearning",
        ],
    );
    ns.exec("ip", &["link", "set", "l3vxlan-test", "master", "vrf-test"]);
    ns.exec("ip", &["link", "set", "l3vxlan-test", "up"]);

    // Read the L3VXLAN ifindex back.
    let out = ns.exec("ip", &["-o", "link", "show", "dev", "l3vxlan-test"]);
    let first = out.split(':').next().expect("ip -o link output");
    first.trim().parse::<u32>().expect("ifindex parse")
}

fn format_mac(m: MacAddress) -> String {
    let o = m.octets();
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        o[0], o[1], o[2], o[3], o[4], o[5]
    )
}

fn v4_prefix(octets: [u8; 4], len: u8) -> rustbgpd_evpn::EvpnIpPrefixValue {
    rustbgpd_evpn::EvpnIpPrefixValue::V4(Ipv4Prefix::new(Ipv4Addr::from(octets), len))
}

fn actor_ip_vrfs(local_router_mac: MacAddress) -> IpVrfTable {
    actor_ip_vrfs_with(LOCAL_VTEP.parse().unwrap(), local_router_mac)
}

/// The shared VRF fixture with a chosen local VTEP / router MAC, so
/// same-ID forwarding edits can be staged against the unchanged
/// kernel devices.
fn actor_ip_vrfs_with(local_vtep: IpAddr, local_router_mac: MacAddress) -> IpVrfTable {
    let mut table = IpVrfTable::new();
    table
        .insert(
            IpVrf::new(
                "vrf-test".to_string(),
                IpVrfId::new(L3VNI).unwrap(),
                RouteDistinguisher::new([0, 0, 0xfd, 0xe8, 0, 0, 0, 100]),
                vec!["65000:100".parse::<RouteTarget>().unwrap()],
                local_vtep,
                local_router_mac,
                "vrf-test".to_string(),
                "l3vxlan-test".to_string(),
                TABLE_ID,
            )
            .unwrap(),
        )
        .unwrap();
    table
}

fn edited_actor_vrfs(edit: impl FnOnce(&mut IpVrf)) -> IpVrfTable {
    let mut vrf = actor_ip_vrfs(MacAddress::new([0x02, 0x00, 0x00, 0x00, 0x00, 0xdd]))
        .get("vrf-test")
        .unwrap()
        .clone();
    edit(&mut vrf);
    let mut table = IpVrfTable::new();
    table.insert(vrf).unwrap();
    table
}

fn actor_all_active_prefixes(router_mac: MacAddress) -> RemoteIpPrefixTable {
    let mut table = RemoteIpPrefixTable::new();
    let entry = RemoteIpPrefixEntry::all_active(
        v4_prefix([203, 0, 113, 0], 24),
        vec!["10.0.0.2".parse().unwrap(), "10.0.0.3".parse().unwrap()],
        L3VNI,
        router_mac,
    )
    .unwrap();
    table.insert_resolved(IpVrfId::new(L3VNI).unwrap(), entry);
    table
}

fn actor_intent(
    generation: u64,
    ip_vrfs: IpVrfTable,
    remote_ip_prefixes: RemoteIpPrefixTable,
) -> Arc<DataplaneIntent> {
    Arc::new(DataplaneIntent {
        generation,
        instances: Arc::new(EvpnInstanceTable::new()),
        remote_macs: Arc::new(RemoteMacTable::new()),
        bum_enforcement: Arc::new(BumEnforcementTable::new()),
        ip_vrfs: Arc::new(ip_vrfs),
        remote_ip_prefixes: Arc::new(remote_ip_prefixes),
        managed_netdevs: Arc::new(rustbgpd_evpn::ManagedNetdevTable::new()),
    })
}

async fn wait_for_report_generation(
    report_rx: &mut mpsc::Receiver<rustbgpd_evpn::DataplaneReport>,
    generation: u64,
) -> rustbgpd_evpn::DataplaneReport {
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        loop {
            let report = report_rx.recv().await.expect("dataplane report channel");
            if report.intent_generation >= generation {
                return report;
            }
        }
    })
    .await
    .expect("timed out waiting for dataplane report")
}

const TABLE_ID: u32 = 200;
const L3VNI: u32 = 100;
const LOCAL_VTEP: &str = "10.0.0.1";
const AA_NHID_A: u32 = 805_306_369;
const AA_NHID_B: u32 = 805_306_370;
const AA_GROUP_NHID: u32 = 1_073_741_825;
const L3_AA_NHID_A: u32 = rustbgpd_evpn_linux::nh_id_alloc::L3_VTEP_NH_TAG | 1;
const L3_AA_NHID_B: u32 = rustbgpd_evpn_linux::nh_id_alloc::L3_VTEP_NH_TAG | 2;
const L3_AA_GROUP_NHID: u32 = rustbgpd_evpn_linux::nh_id_alloc::L3_NHG_TAG | 3;

/// Spawn the inner test invocation inside the netns. The outer
/// process sets up the topology and any pre-loaded foreign state;
/// the inner process opens the dataplane (which inherits the netns
/// context from `ip netns exec`) and drives the netlink ops.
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

async fn spawn_reconcile_actor(
    config: ReconcileActorConfig,
) -> (
    watch::Sender<Arc<DataplaneIntent>>,
    mpsc::Receiver<rustbgpd_evpn::DataplaneReport>,
    CancellationToken,
    tokio::task::JoinHandle<()>,
) {
    let dataplane = LinuxDataplane::connect()
        .await
        .expect("netlink connect inside netns");
    let (intent_tx, intent_rx) = watch::channel(Arc::new(DataplaneIntent::empty()));
    let (report_tx, report_rx) = mpsc::channel(8);
    let shutdown = CancellationToken::new();
    let actor = ReconcileActor::new(config, dataplane, intent_rx, report_tx, shutdown.clone());
    let actor_join = tokio::spawn(actor.run());
    (intent_tx, report_rx, shutdown, actor_join)
}

/// One full cycle: install route + neighbor + FDB via the dataplane,
/// verify each lands with the expected attributes via shell, withdraw
/// the cycle in reverse order, verify each is gone.
#[tokio::test]
async fn linux_dataplane_installs_and_withdraws_l3_triple() {
    if !netns_gate() {
        eprintln!("skipping: set EVPN_LINUX_NETNS=1 to run privileged L3 install test");
        return;
    }
    let router_mac = MacAddress::new([0x02, 0x00, 0x00, 0x00, 0x00, 0xaa]);
    let prefix = v4_prefix([198, 51, 100, 0], 24);
    let next_hop: IpAddr = "10.0.0.2".parse().unwrap();

    if !is_inner() {
        let ns = NetnsFixture::create("install");
        setup_topology(&ns, TABLE_ID, L3VNI, LOCAL_VTEP, router_mac);
        run_inner(&ns, "linux_dataplane_installs_and_withdraws_l3_triple");
        return;
    }

    // ── inner: dataplane operates inside the netns ──
    let l3vxlan_ifindex = read_l3vxlan_ifindex();
    let mut dp = LinuxDataplane::connect()
        .await
        .expect("netlink connect inside netns");

    // Phase B / C: install neighbor → FDB → route (matches the diff's
    // emission order so the netlink wire shape is consistent with
    // production).
    dp.apply(&DataplaneOp::AddL3Neighbor {
        vrf_id: rustbgpd_evpn::IpVrfId::new(L3VNI).unwrap(),
        l3vxlan_ifindex,
        next_hop,
        router_mac,
    })
    .await
    .expect("AddL3Neighbor");
    dp.apply(&DataplaneOp::AddL3VxlanFdb {
        vrf_id: rustbgpd_evpn::IpVrfId::new(L3VNI).unwrap(),
        l3vxlan_ifindex,
        router_mac,
        dst: next_hop.into(),
    })
    .await
    .expect("AddL3VxlanFdb");
    dp.apply(&DataplaneOp::AddRemoteIpRoute {
        vrf_id: rustbgpd_evpn::IpVrfId::new(L3VNI).unwrap(),
        prefix,
        table_id: TABLE_ID,
        l3vxlan_ifindex,
        next_hop,
        router_mac,
    })
    .await
    .expect("AddRemoteIpRoute");

    // ── kernel state assertions ──
    //
    // Route: `ip route show table <id>` lists every row in the VRF
    // table. Match by fields (per the review's parser-safety note),
    // not full-line equality.
    let route_dump = shell_capture("ip", &["route", "show", "table", &TABLE_ID.to_string()]);
    assert_owned_route_present(&route_dump, "198.51.100.0/24", "10.0.0.2", "l3vxlan-test");

    // Neighbor: `ip neigh show dev l3vxlan-test` must contain
    // `<next_hop> lladdr <router_mac> ... PERMANENT` with
    // extern_learn (or PERMANENT alone if the kernel collapses
    // NUD_PERMANENT + NTF_EXT_LEARNED into one displayed state).
    let neigh_dump = shell_capture("ip", &["neigh", "show", "dev", "l3vxlan-test"]);
    assert_neighbor_present(&neigh_dump, "10.0.0.2", &format_mac(router_mac));

    // FDB: `bridge fdb show dev l3vxlan-test` must contain
    // `<router_mac> dst <next_hop> self`. The "self" tag (NTF_SELF)
    // is load-bearing — without it the row wouldn't be picked up by
    // the VXLAN driver.
    let fdb_dump = shell_capture("bridge", &["fdb", "show", "dev", "l3vxlan-test"]);
    assert_fdb_present(&fdb_dump, &format_mac(router_mac), "10.0.0.2");

    // ── withdraw cycle: route → neighbor → FDB ──
    dp.apply(&DataplaneOp::RemoveRemoteIpRoute {
        vrf_id: rustbgpd_evpn::IpVrfId::new(L3VNI).unwrap(),
        prefix,
        table_id: TABLE_ID,
        l3vxlan_ifindex,
        next_hop,
    })
    .await
    .expect("RemoveRemoteIpRoute");
    dp.apply(&DataplaneOp::RemoveL3Neighbor {
        vrf_id: rustbgpd_evpn::IpVrfId::new(L3VNI).unwrap(),
        l3vxlan_ifindex,
        next_hop,
    })
    .await
    .expect("RemoveL3Neighbor");
    dp.apply(&DataplaneOp::RemoveL3VxlanFdb {
        vrf_id: rustbgpd_evpn::IpVrfId::new(L3VNI).unwrap(),
        l3vxlan_ifindex,
        router_mac,
    })
    .await
    .expect("RemoveL3VxlanFdb");

    let route_after = shell_capture("ip", &["route", "show", "table", &TABLE_ID.to_string()]);
    assert_route_absent(&route_after, "198.51.100.0/24");
    let neigh_after = shell_capture("ip", &["neigh", "show", "dev", "l3vxlan-test"]);
    assert_neighbor_absent(&neigh_after, "10.0.0.2");
    let fdb_after = shell_capture("bridge", &["fdb", "show", "dev", "l3vxlan-test"]);
    assert_fdb_absent(&fdb_after, &format_mac(router_mac));

    check_empty_scope(&mut dp, router_mac, l3vxlan_ifindex).await;
}

async fn check_empty_scope(dp: &mut LinuxDataplane, router_mac: MacAddress, ifindex: u32) {
    let vrfs = actor_ip_vrfs(router_mac);
    let id = IpVrfId::new(L3VNI).unwrap();
    let empty = dp
        .dump_l3_adoption_candidates(&vrfs, &BTreeMap::new())
        .await
        .unwrap();
    assert!(empty.is_empty());
    assert_eq!(
        empty.verified_scopes.get(&id),
        Some(&(TABLE_ID, ifindex)),
        "an empty, fully observed VRF must still have a verified scope"
    );
    check_forwarding_edits(dp, router_mac, ifindex).await;

    // The device name, VXLAN ID and ifindex still match, but the device
    // no longer belongs to this VRF. An empty result cannot prove absence.
    run("ip", &["link", "set", "l3vxlan-test", "nomaster"]);
    let detached = dp
        .dump_l3_adoption_candidates(&vrfs, &BTreeMap::new())
        .await
        .unwrap();
    assert!(detached.is_empty());
    assert!(!detached.verified_scopes.contains_key(&id));
}

/// Foreign preservation (ADR-0054 §5): an operator-pre-installed
/// route in the same VRF table survives a full install + withdraw
/// cycle on a different prefix.
#[tokio::test]
async fn linux_dataplane_foreign_route_survives_l3_cycle() {
    if !netns_gate() {
        eprintln!(
            "skipping: set EVPN_LINUX_NETNS=1 to run privileged L3 foreign-preservation test"
        );
        return;
    }
    let router_mac = MacAddress::new([0x02, 0x00, 0x00, 0x00, 0x00, 0xbb]);
    let prefix = v4_prefix([198, 51, 100, 0], 24);
    let next_hop: IpAddr = "10.0.0.2".parse().unwrap();
    let foreign_prefix = "203.0.113.0/24";
    let foreign_gw = "10.0.0.99";

    if !is_inner() {
        let ns = NetnsFixture::create("foreign");
        setup_topology(&ns, TABLE_ID, L3VNI, LOCAL_VTEP, router_mac);
        // Operator-pre-installed route in the same VRF table, with
        // `proto static` so slice 6a's classifier would also leave it
        // alone. We use the same L3 VXLAN as `dev` so the dst-side
        // shape matches our install but the prefix differs.
        ns.exec(
            "ip",
            &[
                "route",
                "add",
                foreign_prefix,
                "via",
                foreign_gw,
                "dev",
                "l3vxlan-test",
                "table",
                &TABLE_ID.to_string(),
                "proto",
                "static",
                "onlink",
            ],
        );
        run_inner(&ns, "linux_dataplane_foreign_route_survives_l3_cycle");

        // After the inner test completes, verify the foreign route
        // still exists from the outer netns context.
        let after = ns.exec("ip", &["route", "show", "table", &TABLE_ID.to_string()]);
        assert_route_present(&after, foreign_prefix, foreign_gw, "l3vxlan-test");
        return;
    }

    // ── inner: apply full install + withdraw cycle ──
    let l3vxlan_ifindex = read_l3vxlan_ifindex();
    let mut dp = LinuxDataplane::connect().await.expect("netlink connect");

    dp.apply(&DataplaneOp::AddL3Neighbor {
        vrf_id: rustbgpd_evpn::IpVrfId::new(L3VNI).unwrap(),
        l3vxlan_ifindex,
        next_hop,
        router_mac,
    })
    .await
    .expect("AddL3Neighbor");
    dp.apply(&DataplaneOp::AddL3VxlanFdb {
        vrf_id: rustbgpd_evpn::IpVrfId::new(L3VNI).unwrap(),
        l3vxlan_ifindex,
        router_mac,
        dst: next_hop.into(),
    })
    .await
    .expect("AddL3VxlanFdb");
    dp.apply(&DataplaneOp::AddRemoteIpRoute {
        vrf_id: rustbgpd_evpn::IpVrfId::new(L3VNI).unwrap(),
        prefix,
        table_id: TABLE_ID,
        l3vxlan_ifindex,
        next_hop,
        router_mac,
    })
    .await
    .expect("AddRemoteIpRoute");

    // Both routes should be in the table — the owned one with the
    // full BGP/onlink shape, the foreign one preserved verbatim.
    let with_both = shell_capture("ip", &["route", "show", "table", &TABLE_ID.to_string()]);
    assert_owned_route_present(&with_both, "198.51.100.0/24", "10.0.0.2", "l3vxlan-test");
    assert_route_present(&with_both, foreign_prefix, foreign_gw, "l3vxlan-test");

    // Withdraw our cycle.
    dp.apply(&DataplaneOp::RemoveRemoteIpRoute {
        vrf_id: rustbgpd_evpn::IpVrfId::new(L3VNI).unwrap(),
        prefix,
        table_id: TABLE_ID,
        l3vxlan_ifindex,
        next_hop,
    })
    .await
    .expect("RemoveRemoteIpRoute");
    dp.apply(&DataplaneOp::RemoveL3Neighbor {
        vrf_id: rustbgpd_evpn::IpVrfId::new(L3VNI).unwrap(),
        l3vxlan_ifindex,
        next_hop,
    })
    .await
    .expect("RemoveL3Neighbor");
    dp.apply(&DataplaneOp::RemoveL3VxlanFdb {
        vrf_id: rustbgpd_evpn::IpVrfId::new(L3VNI).unwrap(),
        l3vxlan_ifindex,
        router_mac,
    })
    .await
    .expect("RemoveL3VxlanFdb");

    // Our prefix gone; foreign survives.
    let after_withdraw = shell_capture("ip", &["route", "show", "table", &TABLE_ID.to_string()]);
    assert_route_absent(&after_withdraw, "198.51.100.0/24");
    assert_route_present(&after_withdraw, foreign_prefix, foreign_gw, "l3vxlan-test");
}

/// LAN-76 production-path proof: the reconcile actor drives the
/// all-active ESI Type 5 L3 writer against a real kernel.
///
/// Unlike [`l3vxlan_all_active_multipath_kernel_shape`], this test
/// does not hand-program the Linux objects with shell commands. It
/// feeds a [`DataplaneIntent`] through `ReconcileActor<LinuxDataplane>`
/// and asserts the same operator-visible kernel state the daemon would
/// leave in production: VRF-table ECMP, per-VTEP L3 neighbors, an
/// L3VXLAN FDB row pointing at an L3-tagged NHG, and clean withdrawal.
#[tokio::test]
async fn linux_reconcile_actor_installs_and_withdraws_all_active_l3_writer() {
    if !netns_gate() {
        eprintln!("skipping: set EVPN_LINUX_NETNS=1 to run privileged L3 actor proof");
        return;
    }
    let local_router_mac = MacAddress::new([0x02, 0x00, 0x00, 0x00, 0x00, 0xdd]);
    let remote_router_mac = MacAddress::new([0x02, 0x00, 0x00, 0x00, 0x00, 0xee]);
    let prefix = "203.0.113.0/24";
    let nh_a = "10.0.0.2";
    let nh_b = "10.0.0.3";

    if !is_inner() {
        let ns = NetnsFixture::create("actor-aa");
        setup_topology(&ns, TABLE_ID, L3VNI, LOCAL_VTEP, local_router_mac);
        run_inner(
            &ns,
            "linux_reconcile_actor_installs_and_withdraws_all_active_l3_writer",
        );
        return;
    }

    let dataplane = LinuxDataplane::connect()
        .await
        .expect("netlink connect inside netns");
    let (intent_tx, intent_rx) = watch::channel(Arc::new(DataplaneIntent::empty()));
    let (report_tx, mut report_rx) = mpsc::channel(8);
    let shutdown = CancellationToken::new();
    let actor = ReconcileActor::new(
        ReconcileActorConfig::for_tests(),
        dataplane,
        intent_rx,
        report_tx,
        shutdown.clone(),
    );
    let actor_join = tokio::spawn(actor.run());

    let ip_vrfs = actor_ip_vrfs(local_router_mac);
    let mut scalar = RemoteIpPrefixTable::new();
    scalar.insert_resolved(
        IpVrfId::new(L3VNI).unwrap(),
        RemoteIpPrefixEntry::single(
            v4_prefix([203, 0, 113, 0], 24),
            nh_a.parse().unwrap(),
            L3VNI,
            remote_router_mac,
        ),
    );
    intent_tx
        .send(actor_intent(1, ip_vrfs.clone(), scalar))
        .unwrap();
    let scalar_report = wait_for_report_generation(&mut report_rx, 1).await;
    assert!(
        scalar_report.failed.is_empty(),
        "{:?}",
        scalar_report.failed
    );
    let scalar_dump = shell_capture("bridge", &["fdb", "show", "dev", "l3vxlan-test"]);
    assert_fdb_present(&scalar_dump, &format_mac(remote_router_mac), nh_a);
    intent_tx
        .send(actor_intent(
            2,
            ip_vrfs.clone(),
            actor_all_active_prefixes(remote_router_mac),
        ))
        .expect("send install intent");
    let install_report = wait_for_report_generation(&mut report_rx, 2).await;
    assert!(
        install_report.failed.is_empty(),
        "actor install failures: {:?}",
        install_report.failed
    );

    let route_dump = shell_capture("ip", &["route", "show", "table", &TABLE_ID.to_string()]);
    assert_multipath_route_present(&route_dump, prefix, &[nh_a, nh_b], "l3vxlan-test");
    let neigh_dump = shell_capture("ip", &["neigh", "show", "dev", "l3vxlan-test"]);
    assert_neighbor_present(&neigh_dump, nh_a, &format_mac(remote_router_mac));
    assert_neighbor_present(&neigh_dump, nh_b, &format_mac(remote_router_mac));
    let nexthop_dump = shell_capture("ip", &["nexthop", "show"]);
    assert_nexthop_member_present(&nexthop_dump, L3_AA_NHID_A, nh_a);
    assert_nexthop_member_present(&nexthop_dump, L3_AA_NHID_B, nh_b);
    assert_nexthop_group_present(
        &nexthop_dump,
        L3_AA_GROUP_NHID,
        &[L3_AA_NHID_A, L3_AA_NHID_B],
    );
    let fdb_dump = shell_capture("bridge", &["fdb", "show", "dev", "l3vxlan-test"]);
    assert_fdb_nhid_present(&fdb_dump, &format_mac(remote_router_mac), L3_AA_GROUP_NHID);

    intent_tx
        .send(actor_intent(3, ip_vrfs, RemoteIpPrefixTable::new()))
        .expect("send withdraw intent");
    let withdraw_report = wait_for_report_generation(&mut report_rx, 3).await;
    assert!(
        withdraw_report.failed.is_empty(),
        "actor withdraw failures: {:?}",
        withdraw_report.failed
    );

    let route_after = shell_capture("ip", &["route", "show", "table", &TABLE_ID.to_string()]);
    assert_route_absent(&route_after, prefix);
    let neigh_after = shell_capture("ip", &["neigh", "show", "dev", "l3vxlan-test"]);
    assert_neighbor_absent(&neigh_after, nh_a);
    assert_neighbor_absent(&neigh_after, nh_b);
    let fdb_after = shell_capture("bridge", &["fdb", "show", "dev", "l3vxlan-test"]);
    assert_fdb_absent(&fdb_after, &format_mac(remote_router_mac));
    let nexthop_after = shell_capture("ip", &["nexthop", "show"]);
    assert_nexthop_absent(
        &nexthop_after,
        &[L3_AA_NHID_A, L3_AA_NHID_B, L3_AA_GROUP_NHID],
    );

    shutdown.cancel();
    tokio::time::timeout(std::time::Duration::from_secs(2), actor_join)
        .await
        .expect("actor shutdown timeout")
        .expect("actor join");
}

/// Missing single-path and ECMP routes must release ownership without
/// retrying, even when an operator removed the kernel row first.
#[tokio::test]
async fn linux_reconcile_actor_withdraws_already_absent_l3_routes() {
    if !netns_gate() {
        eprintln!("skipping: set EVPN_LINUX_NETNS=1 to run privileged L3 absent-route proof");
        return;
    }
    let local_mac = MacAddress::new([0x02, 0x00, 0x00, 0x00, 0x00, 0xdd]);
    let remote_mac = MacAddress::new([0x02, 0x00, 0x00, 0x00, 0x00, 0xee]);
    let prefix = "203.0.113.0/24";
    let foreign_prefix = "198.51.100.0/24";
    let foreign_gw = "10.0.0.99";
    if !is_inner() {
        let ns = NetnsFixture::create("absent-l3");
        setup_topology(&ns, TABLE_ID, L3VNI, LOCAL_VTEP, local_mac);
        ns.exec(
            "ip",
            &[
                "route",
                "add",
                foreign_prefix,
                "via",
                foreign_gw,
                "dev",
                "l3vxlan-test",
                "table",
                &TABLE_ID.to_string(),
                "proto",
                "static",
                "onlink",
            ],
        );
        run_inner(
            &ns,
            "linux_reconcile_actor_withdraws_already_absent_l3_routes",
        );
        return;
    }

    let vrf_id = IpVrfId::new(L3VNI).unwrap();
    let ip_vrfs = actor_ip_vrfs(local_mac);
    let (intent_tx, mut reports, shutdown, actor_join) =
        spawn_reconcile_actor(ReconcileActorConfig::for_tests()).await;
    for (base, ecmp) in [(1, false), (4, true)] {
        let mut routes = RemoteIpPrefixTable::new();
        if ecmp {
            routes = actor_all_active_prefixes(remote_mac);
        } else {
            routes.insert_resolved(
                vrf_id,
                RemoteIpPrefixEntry::single(
                    v4_prefix([203, 0, 113, 0], 24),
                    "10.0.0.2".parse().unwrap(),
                    L3VNI,
                    remote_mac,
                ),
            );
        }
        intent_tx
            .send(actor_intent(base, ip_vrfs.clone(), routes))
            .unwrap();
        let installed = wait_for_report_generation(&mut reports, base).await;
        assert!(
            installed.failed.is_empty(),
            "install: {:?}",
            installed.failed
        );
        assert_eq!(installed.ip_vrf_installed_routes.get(&vrf_id), Some(&1));

        // No await between the external deletion and the withdrawal intent:
        // the actor must observe the absent row with withdrawal already pending.
        run(
            "ip",
            &["route", "del", prefix, "table", &TABLE_ID.to_string()],
        );
        intent_tx
            .send(actor_intent(
                base + 1,
                ip_vrfs.clone(),
                RemoteIpPrefixTable::new(),
            ))
            .unwrap();
        let withdrawn = wait_for_report_generation(&mut reports, base + 1).await;
        assert!(
            withdrawn.failed.is_empty(),
            "withdraw: {:?}",
            withdrawn.failed
        );
        assert_eq!(
            withdrawn
                .ip_vrf_installed_routes
                .get(&vrf_id)
                .copied()
                .unwrap_or(0),
            0
        );

        intent_tx
            .send(actor_intent(
                base + 2,
                ip_vrfs.clone(),
                RemoteIpPrefixTable::new(),
            ))
            .unwrap();
        let settled = wait_for_report_generation(&mut reports, base + 2).await;
        assert!(settled.failed.is_empty(), "settled: {:?}", settled.failed);
        assert!(
            settled.applied.is_empty(),
            "withdrawal must not be retried: {:?}",
            settled.applied
        );
        let dump = shell_capture("ip", &["route", "show", "table", &TABLE_ID.to_string()]);
        assert_route_absent(&dump, prefix);
        assert_route_present(&dump, foreign_prefix, foreign_gw, "l3vxlan-test");
    }
    shutdown.cancel();
    tokio::time::timeout(std::time::Duration::from_secs(2), actor_join)
        .await
        .expect("actor shutdown timeout")
        .expect("actor join");
}

/// LAN-77 restart-adoption proof: a fresh actor in the same netns
/// reclaims the crash-leftover all-active L3 writer state instead of
/// treating the Router-MAC FDB-NHG row as a scalar FDB entry or
/// leaking the L3 NHID tree.
#[tokio::test]
async fn linux_reconcile_actor_restarts_and_adopts_all_active_l3_writer() {
    if !netns_gate() {
        eprintln!("skipping: set EVPN_LINUX_NETNS=1 to run privileged L3 actor proof");
        return;
    }
    let local_router_mac = MacAddress::new([0x02, 0x00, 0x00, 0x00, 0x00, 0xde]);
    let remote_router_mac = MacAddress::new([0x02, 0x00, 0x00, 0x00, 0x00, 0xef]);
    let prefix = "203.0.113.0/24";
    let nh_a = "10.0.0.2";
    let nh_b = "10.0.0.3";

    if !is_inner() {
        let ns = NetnsFixture::create("actor-aa-restart");
        setup_topology(&ns, TABLE_ID, L3VNI, LOCAL_VTEP, local_router_mac);
        run_inner(
            &ns,
            "linux_reconcile_actor_restarts_and_adopts_all_active_l3_writer",
        );
        return;
    }

    let ip_vrfs = actor_ip_vrfs(local_router_mac);
    let (intent_tx1, mut report_rx1, _shutdown1, actor_join1) =
        spawn_reconcile_actor(ReconcileActorConfig::for_tests()).await;
    intent_tx1
        .send(actor_intent(
            1,
            ip_vrfs.clone(),
            actor_all_active_prefixes(remote_router_mac),
        ))
        .expect("send lifetime-1 install intent");
    let install_report = wait_for_report_generation(&mut report_rx1, 1).await;
    assert!(
        install_report.failed.is_empty(),
        "actor install failures: {:?}",
        install_report.failed
    );
    let prior_fdb = shell_capture("bridge", &["fdb", "show", "dev", "l3vxlan-test"]);
    assert_fdb_nhid_present(&prior_fdb, &format_mac(remote_router_mac), L3_AA_GROUP_NHID);
    let prior_nexthops = shell_capture("ip", &["nexthop", "show"]);
    assert_nexthop_member_present(&prior_nexthops, L3_AA_NHID_A, nh_a);
    assert_nexthop_member_present(&prior_nexthops, L3_AA_NHID_B, nh_b);
    assert_nexthop_group_present(
        &prior_nexthops,
        L3_AA_GROUP_NHID,
        &[L3_AA_NHID_A, L3_AA_NHID_B],
    );
    actor_join1.abort();
    let _ = actor_join1.await;
    drop(intent_tx1);
    drop(report_rx1);

    let cfg = ReconcileActorConfig {
        l3_adoption_reap_deferral: std::time::Duration::ZERO,
        ..ReconcileActorConfig::for_tests()
    };
    let (intent_tx2, mut report_rx2, shutdown2, actor_join2) = spawn_reconcile_actor(cfg).await;
    intent_tx2
        .send(actor_intent(
            1,
            ip_vrfs.clone(),
            actor_all_active_prefixes(remote_router_mac),
        ))
        .expect("send lifetime-2 install intent");
    let reclaim_report = wait_for_report_generation(&mut report_rx2, 1).await;
    assert!(
        reclaim_report.failed.is_empty(),
        "restart reclaim failures: {:?}",
        reclaim_report.failed
    );
    assert_eq!(reclaim_report.l3_adoption_counters.routes_adopted, 1);
    assert_eq!(reclaim_report.l3_adoption_counters.neighbors_adopted, 2);
    assert_eq!(reclaim_report.l3_adoption_counters.l3vxlan_fdb_adopted, 1);

    let route_dump = shell_capture("ip", &["route", "show", "table", &TABLE_ID.to_string()]);
    assert_multipath_route_present(&route_dump, prefix, &[nh_a, nh_b], "l3vxlan-test");
    let fdb_dump = shell_capture("bridge", &["fdb", "show", "dev", "l3vxlan-test"]);
    assert_fdb_nhid_present(&fdb_dump, &format_mac(remote_router_mac), L3_AA_GROUP_NHID);
    let nexthop_dump = shell_capture("ip", &["nexthop", "show"]);
    assert_nexthop_member_present(&nexthop_dump, L3_AA_NHID_A, nh_a);
    assert_nexthop_member_present(&nexthop_dump, L3_AA_NHID_B, nh_b);
    assert_nexthop_group_present(
        &nexthop_dump,
        L3_AA_GROUP_NHID,
        &[L3_AA_NHID_A, L3_AA_NHID_B],
    );

    intent_tx2
        .send(actor_intent(2, ip_vrfs, RemoteIpPrefixTable::new()))
        .expect("send withdraw intent");
    let withdraw_report = wait_for_report_generation(&mut report_rx2, 2).await;
    assert!(
        withdraw_report.failed.is_empty(),
        "actor withdraw failures: {:?}",
        withdraw_report.failed
    );
    let route_after = shell_capture("ip", &["route", "show", "table", &TABLE_ID.to_string()]);
    assert_route_absent(&route_after, prefix);
    let fdb_after = shell_capture("bridge", &["fdb", "show", "dev", "l3vxlan-test"]);
    assert_fdb_absent(&fdb_after, &format_mac(remote_router_mac));
    let nexthop_after = shell_capture("ip", &["nexthop", "show"]);
    assert_nexthop_absent(
        &nexthop_after,
        &[L3_AA_NHID_A, L3_AA_NHID_B, L3_AA_GROUP_NHID],
    );

    shutdown2.cancel();
    tokio::time::timeout(std::time::Duration::from_secs(2), actor_join2)
        .await
        .expect("actor shutdown timeout")
        .expect("actor join");
}

/// Real-kernel proof: deleting either a group-backed or single-destination
/// Router-MAC FDB row on an L3VXLAN device behind the daemon's back must
/// be repaired on the next periodic drift tick without a restart,
/// membership change, or VRF readiness flap.
#[tokio::test]
async fn linux_reconcile_actor_restores_deleted_l3_router_mac_fdb_rows() {
    if !netns_gate() {
        eprintln!("skipping: set EVPN_LINUX_NETNS=1 to run privileged L3 FDB drift test");
        return;
    }
    let local_router_mac = MacAddress::new([0x02, 0x00, 0x00, 0x00, 0x00, 0xdd]);
    let single_router_mac = MacAddress::new([0x02, 0x00, 0x00, 0x00, 0x00, 0xe1]);
    let group_router_mac = MacAddress::new([0x02, 0x00, 0x00, 0x00, 0x00, 0xe2]);
    let nh_a = "10.0.0.2";
    let nh_b = "10.0.0.3";
    // A VTEP of its own: the neighbor entry of a VTEP holds one MAC.
    let nh_single = "10.0.0.4";

    if !is_inner() {
        let ns = NetnsFixture::create("l3-fdb-drift");
        setup_topology(&ns, TABLE_ID, L3VNI, LOCAL_VTEP, local_router_mac);
        run_inner(
            &ns,
            "linux_reconcile_actor_restores_deleted_l3_router_mac_fdb_rows",
        );
        return;
    }

    let dataplane = LinuxDataplane::connect()
        .await
        .expect("netlink connect inside netns");
    let (intent_tx, intent_rx) = watch::channel(Arc::new(DataplaneIntent::empty()));
    let (report_tx, mut report_rx) = mpsc::channel(16);
    let shutdown = CancellationToken::new();
    let cfg = ReconcileActorConfig {
        periodic_dump: std::time::Duration::from_millis(500),
        ..ReconcileActorConfig::for_tests()
    };
    let actor = ReconcileActor::new(cfg, dataplane, intent_rx, report_tx, shutdown.clone());
    let actor_join = tokio::spawn(actor.run());

    let ip_vrfs = actor_ip_vrfs(local_router_mac);
    let vrf_id = IpVrfId::new(L3VNI).unwrap();
    let mut prefixes = RemoteIpPrefixTable::new();
    prefixes.insert_resolved(
        vrf_id,
        RemoteIpPrefixEntry::single(
            v4_prefix([198, 51, 100, 0], 24),
            nh_single.parse().unwrap(),
            L3VNI,
            single_router_mac,
        ),
    );
    prefixes.insert_resolved(
        vrf_id,
        RemoteIpPrefixEntry::all_active(
            v4_prefix([203, 0, 113, 0], 24),
            vec![nh_a.parse().unwrap(), nh_b.parse().unwrap()],
            L3VNI,
            group_router_mac,
        )
        .expect("valid all-active entry"),
    );

    intent_tx
        .send(actor_intent(1, ip_vrfs.clone(), prefixes.clone()))
        .expect("send L3 intent");
    let install_report = wait_for_report_generation(&mut report_rx, 1).await;
    assert!(
        install_report.failed.is_empty(),
        "install failures: {:?}",
        install_report.failed
    );
    assert_eq!(
        install_report.ip_vrf_installed_routes.get(&vrf_id),
        Some(&2)
    );

    let fdb_before = shell_capture("bridge", &["fdb", "show", "dev", "l3vxlan-test"]);
    let fdb_json_before = shell_capture(
        "bridge",
        &["-j", "-d", "fdb", "show", "dev", "l3vxlan-test"],
    );
    eprintln!("=== kernel L3VXLAN FDB before delete ===\n{fdb_before}\nJSON: {fdb_json_before}");
    assert_fdb_present(&fdb_before, &format_mac(single_router_mac), nh_single);
    assert_fdb_nhid_present(&fdb_before, &format_mac(group_router_mac), L3_AA_GROUP_NHID);

    // Verify keyed RTM_GETNEIGH lookup against the real kernel for both live
    // rows before deleting them, and Absent after deletion.
    let mut probe_dp = LinuxDataplane::connect()
        .await
        .expect("probe netlink connect");
    let l3vxlan_ifindex = std::fs::read_to_string("/sys/class/net/l3vxlan-test/ifindex")
        .expect("read l3vxlan-test ifindex")
        .trim()
        .parse::<u32>()
        .expect("parse l3vxlan-test ifindex");
    assert_eq!(
        probe_dp
            .lookup_l3_vxlan_fdb(vrf_id, l3vxlan_ifindex, single_router_mac)
            .await
            .expect("keyed lookup live single-dst row"),
        rustbgpd_evpn_linux::L3VxlanFdbLookup::Owned(
            rustbgpd_evpn_linux::AdoptedL3VxlanFdbTarget::SingleDst {
                dst: Some(nh_single.parse::<IpAddr>().unwrap().into()),
            }
        )
    );
    assert_eq!(
        probe_dp
            .lookup_l3_vxlan_fdb(vrf_id, l3vxlan_ifindex, group_router_mac)
            .await
            .expect("keyed lookup live group row"),
        rustbgpd_evpn_linux::L3VxlanFdbLookup::Owned(
            rustbgpd_evpn_linux::AdoptedL3VxlanFdbTarget::NexthopGroup {
                nh_id: L3_AA_GROUP_NHID,
            }
        )
    );

    // The actor's timer keeps running, so the rows may be restored before any
    // check after the deletes. Prove the keyed lookup reports Absent with a
    // router MAC that was never installed instead.
    assert_eq!(
        probe_dp
            .lookup_l3_vxlan_fdb(
                vrf_id,
                l3vxlan_ifindex,
                MacAddress::new([0x02, 0x00, 0x00, 0x00, 0x00, 0xee]),
            )
            .await
            .expect("keyed lookup never-installed row"),
        rustbgpd_evpn_linux::L3VxlanFdbLookup::Absent
    );

    // Delete both Router-MAC FDB rows behind the daemon's back while leaving
    // the VRF routes, L3 neighbors, and nexthop group IDs intact.
    let single_mac_str = format_mac(single_router_mac);
    let group_mac_str = format_mac(group_router_mac);
    let out1 = run(
        "bridge",
        &["fdb", "del", &single_mac_str, "dev", "l3vxlan-test", "self"],
    );
    assert!(
        out1.status.success(),
        "bridge fdb del single failed: {}",
        String::from_utf8_lossy(&out1.stderr)
    );
    let out2 = run(
        "bridge",
        &["fdb", "del", &group_mac_str, "dev", "l3vxlan-test", "self"],
    );
    assert!(
        out2.status.success(),
        "bridge fdb del group failed: {}",
        String::from_utf8_lossy(&out2.stderr)
    );

    // Sum repairs until both rows are counted; reports sent before the
    // deletes carry zero repairs, so none need discarding.
    let mut repaired_total = 0u64;
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
    while repaired_total < 2 {
        let report = tokio::time::timeout_at(deadline, report_rx.recv())
            .await
            .expect("periodic drift repair report timed out")
            .expect("report channel open");
        assert_eq!(
            report.ip_vrf_installed_routes.get(&vrf_id),
            Some(&2),
            "installed route count stays 2 while Router-MAC FDB rows are repaired"
        );
        repaired_total += report.fdb_nhg_drift_counters.l3_fdb_repaired;
    }

    let fdb_after = shell_capture("bridge", &["fdb", "show", "dev", "l3vxlan-test"]);
    eprintln!("=== kernel L3VXLAN FDB after the drift repair ===\n{fdb_after}");
    assert_eq!(
        repaired_total, 2,
        "both deleted Router-MAC FDB rows must be counted in l3_fdb_repaired"
    );
    assert_fdb_present(&fdb_after, &single_mac_str, nh_single);
    assert_fdb_nhid_present(&fdb_after, &group_mac_str, L3_AA_GROUP_NHID);

    // Kind-mismatch proof on the real Linux kernel:
    // - Replace single_router_mac with an L3-tagged nexthop-group FDB row
    //   (NLM_F_REPLACE with NDA_DST returns 0 without converting it).
    // - Replace group_router_mac with a marked scalar dst row
    //   (NLM_F_REPLACE with NDA_NH_ID is refused until deleted first).
    let group_nhid_str = L3_AA_GROUP_NHID.to_string();
    // One bridge process applies all four changes so the actor's timer has
    // no window to restore a row between a delete and its replacement.
    let batch_path = std::env::temp_dir().join(format!("l3-kind-{}.batch", std::process::id()));
    std::fs::write(
        &batch_path,
        format!(
            "fdb del {single_mac_str} dev l3vxlan-test self\n\
             fdb del {group_mac_str} dev l3vxlan-test self\n\
             fdb add {single_mac_str} dev l3vxlan-test self extern_learn nhid {group_nhid_str}\n\
             fdb add {group_mac_str} dev l3vxlan-test self extern_learn dst 10.9.9.9\n"
        ),
    )
    .expect("write bridge batch");
    let batch = run("bridge", &["-batch", batch_path.to_str().unwrap()]);
    assert!(
        batch.status.success(),
        "bridge batch writing the wrong-kind rows failed: {}",
        String::from_utf8_lossy(&batch.stderr)
    );
    let _ = std::fs::remove_file(&batch_path);

    let mut kind_repaired_total = 0u64;
    let kind_deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
    while kind_repaired_total < 2 {
        let report = tokio::time::timeout_at(kind_deadline, report_rx.recv())
            .await
            .expect("kind-mismatch drift repair report timed out")
            .expect("report channel open");
        assert_eq!(report.ip_vrf_installed_routes.get(&vrf_id), Some(&2));
        kind_repaired_total += report.fdb_nhg_drift_counters.l3_fdb_repaired;
    }

    let fdb_after_kind = shell_capture("bridge", &["fdb", "show", "dev", "l3vxlan-test"]);
    eprintln!("=== kernel L3VXLAN FDB after kind-mismatch repair ===\n{fdb_after_kind}");
    assert_eq!(
        kind_repaired_total, 2,
        "both kind-mismatched rows must be repaired once"
    );
    assert_fdb_present(&fdb_after_kind, &single_mac_str, nh_single);
    assert_fdb_nhid_present(&fdb_after_kind, &group_mac_str, L3_AA_GROUP_NHID);
    assert_eq!(
        probe_dp
            .lookup_l3_vxlan_fdb(vrf_id, l3vxlan_ifindex, single_router_mac)
            .await
            .expect("keyed lookup repaired single-dst row"),
        rustbgpd_evpn_linux::L3VxlanFdbLookup::Owned(
            rustbgpd_evpn_linux::AdoptedL3VxlanFdbTarget::SingleDst {
                dst: Some(nh_single.parse::<IpAddr>().unwrap().into()),
            }
        )
    );
    assert_eq!(
        probe_dp
            .lookup_l3_vxlan_fdb(vrf_id, l3vxlan_ifindex, group_router_mac)
            .await
            .expect("keyed lookup repaired group row"),
        rustbgpd_evpn_linux::L3VxlanFdbLookup::Owned(
            rustbgpd_evpn_linux::AdoptedL3VxlanFdbTarget::NexthopGroup {
                nh_id: L3_AA_GROUP_NHID,
            }
        )
    );

    // Suppressed-prefix recovery on the real Linux kernel: delete the group
    // nexthop (Linux drops the FDB row referencing it too), immediately add a
    // second prefix behind the same router MAC while the group is absent (so
    // its InstallL3FdbNhg fails with EINVAL and enters permanent suppression),
    // then verify periodic drift re-adds the group, unblocks the suppressed
    // prefix, restores the FDB row, and lets a third prefix install cleanly.
    assert!(
        run("ip", &["nexthop", "del", "id", &group_nhid_str])
            .status
            .success(),
        "ip nexthop del group failed"
    );

    prefixes.insert_resolved(
        vrf_id,
        RemoteIpPrefixEntry::all_active(
            v4_prefix([203, 0, 114, 0], 24),
            vec![nh_a.parse().unwrap(), nh_b.parse().unwrap()],
            L3VNI,
            group_router_mac,
        )
        .expect("valid second all-active entry"),
    );
    intent_tx
        .send(actor_intent(2, ip_vrfs.clone(), prefixes.clone()))
        .expect("send second group prefix intent");
    let _ = wait_for_report_generation(&mut report_rx, 2).await;

    let recover_deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    let mut recovered = false;
    while tokio::time::Instant::now() < recover_deadline {
        let report = tokio::time::timeout_at(recover_deadline, report_rx.recv())
            .await
            .expect("group+suppressed-prefix recovery timed out")
            .expect("report channel open");
        let fdb_now = probe_dp
            .lookup_l3_vxlan_fdb(vrf_id, l3vxlan_ifindex, group_router_mac)
            .await
            .expect("keyed lookup during recovery");
        if report.ip_vrf_installed_routes.get(&vrf_id) == Some(&3)
            && fdb_now
                == rustbgpd_evpn_linux::L3VxlanFdbLookup::Owned(
                    rustbgpd_evpn_linux::AdoptedL3VxlanFdbTarget::NexthopGroup {
                        nh_id: L3_AA_GROUP_NHID,
                    },
                )
        {
            recovered = true;
            break;
        }
    }
    assert!(
        recovered,
        "group, FDB row, and suppressed second prefix must all recover on periodic drift"
    );

    prefixes.insert_resolved(
        vrf_id,
        RemoteIpPrefixEntry::all_active(
            v4_prefix([203, 0, 115, 0], 24),
            vec![nh_a.parse().unwrap(), nh_b.parse().unwrap()],
            L3VNI,
            group_router_mac,
        )
        .expect("valid third all-active entry"),
    );
    intent_tx
        .send(actor_intent(3, ip_vrfs, prefixes))
        .expect("send third group prefix intent");
    let gen3_report = wait_for_report_generation(&mut report_rx, 3).await;
    assert_eq!(
        gen3_report.ip_vrf_installed_routes.get(&vrf_id),
        Some(&4),
        "third prefix behind the recovered group must install cleanly"
    );
    assert_eq!(
        probe_dp
            .lookup_l3_vxlan_fdb(vrf_id, l3vxlan_ifindex, group_router_mac)
            .await
            .expect("keyed lookup after third prefix"),
        rustbgpd_evpn_linux::L3VxlanFdbLookup::Owned(
            rustbgpd_evpn_linux::AdoptedL3VxlanFdbTarget::NexthopGroup {
                nh_id: L3_AA_GROUP_NHID,
            }
        )
    );

    shutdown.cancel();
    tokio::time::timeout(std::time::Duration::from_secs(2), actor_join)
        .await
        .expect("actor shutdown timeout")
        .expect("actor join");
}

/// Slice 6a kernel-event wake: an `ip route add` / `ip route del`
/// in a custom IP-VRF table must wake the reconcile actor via the
/// `RTNLGRP_IPV4_ROUTE` subscription, not wait for the 60 s periodic
/// dump. We can't drive the full reconcile actor here, but we can
/// validate the kernel-event channel by polling [`Dataplane::next_event`]
/// directly. In practice the channel resolves within a few hundred
/// milliseconds; the timeout below allows 2 s to absorb scheduling
/// jitter on contended CI runners while still catching a regression
/// fast — if the wire goes back to `pending()`, the timeout fires
/// and the test fails immediately rather than blocking the suite.
#[tokio::test]
async fn linux_dataplane_route_event_wakes_within_2s() {
    if !netns_gate() {
        eprintln!("skipping: set EVPN_LINUX_NETNS=1 to run privileged route-event wake test");
        return;
    }
    let router_mac = MacAddress::new([0x02, 0x00, 0x00, 0x00, 0x00, 0xcc]);

    if !is_inner() {
        let ns = NetnsFixture::create("wake");
        setup_topology(&ns, TABLE_ID, L3VNI, LOCAL_VTEP, router_mac);
        run_inner(&ns, "linux_dataplane_route_event_wakes_within_2s");
        return;
    }

    // ── inner: dataplane operates inside the netns ──
    let mut dp = LinuxDataplane::connect()
        .await
        .expect("netlink connect inside netns");

    // Give the kernel a beat to finalize the multicast subscription
    // before we trigger the event. Practical observation: subscriptions
    // applied via setsockopt during connect are active almost
    // immediately, but a tiny sleep eliminates flakiness around the
    // very first event after socket creation.
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;

    // Fire an `ip route add` in the custom VRF table. `proto static`
    // is one of the protocols `classify_route` keeps; `onlink` is
    // required for the kernel to accept the route given that 10.0.0.99
    // is not reachable via a connected route on l3vxlan-test.
    run(
        "ip",
        &[
            "route",
            "add",
            "203.0.113.0/24",
            "via",
            "10.0.0.99",
            "dev",
            "l3vxlan-test",
            "table",
            &TABLE_ID.to_string(),
            "proto",
            "static",
            "onlink",
        ],
    );

    let evt = tokio::time::timeout(std::time::Duration::from_secs(2), dp.next_event())
        .await
        .expect("RTNLGRP_IPV4_ROUTE add must wake next_event within 2s");
    assert!(
        evt.is_some(),
        "next_event returned None on RTM_NEWROUTE — kernel-event channel closed unexpectedly"
    );

    // Drain any stray follow-up events the kernel may have batched
    // (e.g., a duplicate broadcast). Cap the drain so we don't busy-
    // loop indefinitely.
    for _ in 0..4 {
        if tokio::time::timeout(std::time::Duration::from_millis(50), dp.next_event())
            .await
            .is_err()
        {
            break;
        }
    }

    // Symmetric: `ip route del` must also wake.
    run(
        "ip",
        &[
            "route",
            "del",
            "203.0.113.0/24",
            "table",
            &TABLE_ID.to_string(),
        ],
    );

    let evt = tokio::time::timeout(std::time::Duration::from_secs(2), dp.next_event())
        .await
        .expect("RTNLGRP_IPV4_ROUTE del must wake next_event within 2s");
    assert!(
        evt.is_some(),
        "next_event returned None on RTM_DELROUTE — kernel-event channel closed unexpectedly"
    );
}

/// LAN-70 kernel-mechanism proof for future all-active RFC 9136 §4.3
/// ESI-overlay Type 5 receive work.
///
/// This is intentionally not a production dataplane round-trip yet.
/// The later ADR/dataplane slices still need to decide how rustbgpd
/// represents and owns the all-active target set. This test only pins
/// the Linux object model that decision can build on:
///
/// - a VRF-table route can carry multiple `onlink` nexthops through
///   one L3VXLAN device;
/// - duplicate single-dst FDB rows for one Router MAC collapse to one
///   destination, so they are not a multi-target resolution mechanism;
/// - a VXLAN FDB row with `nhid` works on the L3VXLAN device and can
///   be cleaned up with its nexthop members/group.
#[test]
fn l3vxlan_all_active_multipath_kernel_shape() {
    if !netns_gate() {
        eprintln!("skipping: set EVPN_LINUX_NETNS=1 to run privileged L3 multipath proof");
        return;
    }

    let link_mac = MacAddress::new([0x02, 0x00, 0x00, 0x00, 0x00, 0xdd]);
    if !is_inner() {
        let ns = NetnsFixture::create("aa-mpath");
        setup_topology(&ns, TABLE_ID, L3VNI, LOCAL_VTEP, link_mac);
        run_inner(&ns, "l3vxlan_all_active_multipath_kernel_shape");
        return;
    }

    let router_mac = "02:00:00:00:00:ee";
    let prefix = "203.0.113.0/24";
    let nh_a = "10.0.0.2";
    let nh_b = "10.0.0.3";

    run(
        "ip",
        &[
            "neigh",
            "replace",
            nh_a,
            "lladdr",
            router_mac,
            "dev",
            "l3vxlan-test",
            "nud",
            "permanent",
            "extern_learn",
        ],
    );
    run(
        "ip",
        &[
            "neigh",
            "replace",
            nh_b,
            "lladdr",
            router_mac,
            "dev",
            "l3vxlan-test",
            "nud",
            "permanent",
            "extern_learn",
        ],
    );

    // Route-level multipath works for the L3VXLAN-direct shape: the
    // kernel accepts two onlink nexthops through one L3 VXLAN device.
    run(
        "ip",
        &[
            "route",
            "replace",
            prefix,
            "table",
            &TABLE_ID.to_string(),
            "proto",
            "bgp",
            "nexthop",
            "via",
            nh_a,
            "dev",
            "l3vxlan-test",
            "onlink",
            "nexthop",
            "via",
            nh_b,
            "dev",
            "l3vxlan-test",
            "onlink",
        ],
    );
    let route_dump = shell_capture("ip", &["route", "show", "table", &TABLE_ID.to_string()]);
    assert_multipath_route_present(&route_dump, prefix, &[nh_a, nh_b], "l3vxlan-test");

    // Same-MAC duplicate single-dst FDB writes are not an all-active
    // primitive. Linux keeps one row for the Router MAC and the later
    // destination wins.
    run(
        "bridge",
        &[
            "fdb",
            "replace",
            router_mac,
            "dev",
            "l3vxlan-test",
            "self",
            "extern_learn",
            "dst",
            nh_a,
        ],
    );
    run(
        "bridge",
        &[
            "fdb",
            "replace",
            router_mac,
            "dev",
            "l3vxlan-test",
            "self",
            "extern_learn",
            "dst",
            nh_b,
        ],
    );
    let collapsed_fdb = shell_capture("bridge", &["fdb", "show", "dev", "l3vxlan-test"]);
    assert_single_dst_fdb_collapsed(&collapsed_fdb, router_mac, nh_b);

    run(
        "bridge",
        &[
            "fdb",
            "del",
            router_mac,
            "dev",
            "l3vxlan-test",
            "self",
            "dst",
            nh_b,
        ],
    );

    // FDB nexthop groups provide the multi-target FDB resolution for
    // the shared Router MAC case. The production single-active L2
    // path already uses this primitive; this proof shows it also works
    // on the L3VXLAN device needed by Type 5 recursion.
    run(
        "ip",
        &[
            "nexthop",
            "add",
            "id",
            &AA_NHID_A.to_string(),
            "via",
            nh_a,
            "fdb",
        ],
    );
    run(
        "ip",
        &[
            "nexthop",
            "add",
            "id",
            &AA_NHID_B.to_string(),
            "via",
            nh_b,
            "fdb",
        ],
    );
    run(
        "ip",
        &[
            "nexthop",
            "add",
            "id",
            &AA_GROUP_NHID.to_string(),
            "group",
            &format!("{AA_NHID_A}/{AA_NHID_B}"),
            "fdb",
        ],
    );
    run(
        "bridge",
        &[
            "fdb",
            "replace",
            router_mac,
            "dev",
            "l3vxlan-test",
            "self",
            "extern_learn",
            "nhid",
            &AA_GROUP_NHID.to_string(),
        ],
    );

    let nexthop_dump = shell_capture("ip", &["nexthop", "show"]);
    assert_nexthop_member_present(&nexthop_dump, AA_NHID_A, nh_a);
    assert_nexthop_member_present(&nexthop_dump, AA_NHID_B, nh_b);
    assert_nexthop_group_present(&nexthop_dump, AA_GROUP_NHID, &[AA_NHID_A, AA_NHID_B]);
    let nhg_fdb = shell_capture("bridge", &["fdb", "show", "dev", "l3vxlan-test"]);
    assert_fdb_nhid_present(&nhg_fdb, router_mac, AA_GROUP_NHID);

    // Replacement/collapse behavior matters for a future withdraw or
    // all-active→single-active transition: the same prefix can be
    // replaced with a single onlink nexthop, then removed cleanly.
    run(
        "ip",
        &[
            "route",
            "replace",
            prefix,
            "via",
            nh_a,
            "dev",
            "l3vxlan-test",
            "table",
            &TABLE_ID.to_string(),
            "proto",
            "bgp",
            "onlink",
        ],
    );
    let collapsed_route = shell_capture("ip", &["route", "show", "table", &TABLE_ID.to_string()]);
    assert_owned_route_present(&collapsed_route, prefix, nh_a, "l3vxlan-test");
    assert!(
        !collapsed_route.lines().any(|line| line.contains("nexthop")),
        "collapsed route should not retain multipath nexthop lines:\n{collapsed_route}",
    );

    run(
        "ip",
        &["route", "del", prefix, "table", &TABLE_ID.to_string()],
    );
    run(
        "bridge",
        &["fdb", "del", router_mac, "dev", "l3vxlan-test", "self"],
    );
    run("ip", &["nexthop", "del", "id", &AA_GROUP_NHID.to_string()]);
    run("ip", &["nexthop", "del", "id", &AA_NHID_B.to_string()]);
    run("ip", &["nexthop", "del", "id", &AA_NHID_A.to_string()]);
    run("ip", &["neigh", "del", nh_a, "dev", "l3vxlan-test"]);
    run("ip", &["neigh", "del", nh_b, "dev", "l3vxlan-test"]);

    let route_after = shell_capture("ip", &["route", "show", "table", &TABLE_ID.to_string()]);
    assert_route_absent(&route_after, prefix);
    let fdb_after = shell_capture("bridge", &["fdb", "show", "dev", "l3vxlan-test"]);
    assert_fdb_absent(&fdb_after, router_mac);
    let nexthop_after = shell_capture("ip", &["nexthop", "show"]);
    assert_nexthop_absent(&nexthop_after, &[AA_NHID_A, AA_NHID_B, AA_GROUP_NHID]);
    let neigh_after = shell_capture("ip", &["neigh", "show", "dev", "l3vxlan-test"]);
    assert_neighbor_absent(&neigh_after, nh_a);
    assert_neighbor_absent(&neigh_after, nh_b);
}

// ── shell helpers ────────────────────────────────────────────────

fn shell_capture(cmd: &str, args: &[&str]) -> String {
    let out = run(cmd, args);
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn read_l3vxlan_ifindex() -> u32 {
    let out = shell_capture("ip", &["-o", "link", "show", "dev", "l3vxlan-test"]);
    let first = out.split(':').next().expect("ip -o link");
    first.trim().parse::<u32>().expect("ifindex parse")
}

/// Match a route by destination + gateway + dev + operational
/// flags. iproute2's `ip route show` output formats each row as
/// one line of fields; we tolerate field-order variations by
/// matching fragments rather than full-line equality (per the
/// review's parser-safety guide).
///
/// Use [`assert_owned_route_present`] for routes we installed
/// (asserts the full `apply_add_ip_route` shape including
/// `proto bgp` + `onlink`), and this helper for foreign routes
/// where we only care that the destination/next-hop survived.
fn assert_route_present(dump: &str, prefix: &str, gateway: &str, dev: &str) {
    let matched = dump.lines().any(|line| {
        line.contains(prefix)
            && line.contains(&format!("via {gateway}"))
            && line.contains(&format!("dev {dev}"))
    });
    assert!(
        matched,
        "route `{prefix} via {gateway} dev {dev}` missing from dump:\n{dump}",
    );
}

/// Match a route that `apply_add_ip_route` should have installed:
/// destination + gateway + dev plus every operational flag the
/// L3 install path is documented to set on the same line —
/// `proto bgp` (RTPROT_BGP, so slice 6a's local-route observer
/// never re-originates) and `onlink` (RTNH_F_ONLINK, required
/// for the L3VXLAN-direct topology where the next-hop is not
/// reachable via a connected route on the output device).
/// Tightens review finding #4: matches the operational shape
/// the slice 6c module docs claim.
fn assert_owned_route_present(dump: &str, prefix: &str, gateway: &str, dev: &str) {
    let matched = dump.lines().any(|line| {
        line.contains(prefix)
            && line.contains(&format!("via {gateway}"))
            && line.contains(&format!("dev {dev}"))
            && line.contains("proto bgp")
            && line.contains("onlink")
    });
    assert!(
        matched,
        "owned route `{prefix} via {gateway} dev {dev} proto bgp ... onlink` \
         missing from dump:\n{dump}",
    );
}

fn assert_route_absent(dump: &str, prefix: &str) {
    assert!(
        !dump.lines().any(|line| line.starts_with(prefix)),
        "route `{prefix}` should have been withdrawn:\n{dump}",
    );
}

fn assert_multipath_route_present(dump: &str, prefix: &str, next_hops: &[&str], dev: &str) {
    assert!(
        dump.lines()
            .any(|line| line.starts_with(prefix) && line.contains("proto bgp")),
        "multipath route `{prefix} proto bgp` missing from dump:\n{dump}",
    );
    for next_hop in next_hops {
        let matched = dump.lines().any(|line| {
            line.contains("nexthop")
                && line.contains(&format!("via {next_hop}"))
                && line.contains(&format!("dev {dev}"))
                && line.contains("onlink")
        });
        assert!(
            matched,
            "multipath nexthop `{next_hop} dev {dev} onlink` missing from dump:\n{dump}",
        );
    }
}

fn assert_neighbor_present(dump: &str, addr: &str, lladdr: &str) {
    let matched = dump.lines().any(|line| {
        let lower = line.to_lowercase();
        let lladdr_l = lladdr.to_lowercase();
        line.contains(addr) && lower.contains(&lladdr_l)
    });
    assert!(
        matched,
        "neighbor `{addr} lladdr {lladdr}` missing from dump:\n{dump}",
    );
}

fn assert_neighbor_absent(dump: &str, addr: &str) {
    assert!(
        !dump
            .lines()
            .any(|line| line.contains(addr) && !line.contains("FAILED")),
        "neighbor for `{addr}` should have been removed:\n{dump}",
    );
}

fn assert_fdb_present(dump: &str, mac: &str, dst: &str) {
    let matched = dump.lines().any(|line| {
        let lower = line.to_lowercase();
        let mac_l = mac.to_lowercase();
        lower.contains(&mac_l) && line.contains(&format!("dst {dst}")) && line.contains("self")
    });
    assert!(
        matched,
        "FDB row `{mac} dst {dst} self` missing from dump:\n{dump}",
    );
}

fn assert_fdb_absent(dump: &str, mac: &str) {
    assert!(
        !dump
            .lines()
            .any(|line| line.to_lowercase().contains(&mac.to_lowercase())),
        "FDB row for `{mac}` should have been removed:\n{dump}",
    );
}

fn assert_single_dst_fdb_collapsed(dump: &str, mac: &str, expected_dst: &str) {
    let mac_l = mac.to_lowercase();
    let rows = dump
        .lines()
        .filter(|line| line.to_lowercase().contains(&mac_l))
        .collect::<Vec<_>>();
    assert_eq!(
        rows.len(),
        1,
        "single-dst FDB rows for `{mac}` should collapse to one row:\n{dump}",
    );
    let row = rows[0];
    assert!(
        row.contains(&format!("dst {expected_dst}")) && row.contains("self"),
        "collapsed FDB row should point at `{expected_dst}` with `self`:\n{dump}",
    );
}

fn assert_fdb_nhid_present(dump: &str, mac: &str, nhid: u32) {
    let mac_l = mac.to_lowercase();
    let matched = dump.lines().any(|line| {
        line.to_lowercase().contains(&mac_l)
            && line.contains(&format!("nhid {nhid}"))
            && line.contains("self")
    });
    assert!(
        matched,
        "FDB NHG row `{mac} nhid {nhid} self` missing from dump:\n{dump}",
    );
}

fn assert_nexthop_member_present(dump: &str, id: u32, via: &str) {
    let matched = dump
        .lines()
        .any(|line| line.contains(&format!("id {id}")) && line.contains(&format!("via {via}")));
    assert!(
        matched,
        "FDB nexthop member `id {id} via {via}` missing from dump:\n{dump}",
    );
}

fn assert_nexthop_group_present(dump: &str, id: u32, members: &[u32]) {
    let row = dump
        .lines()
        .find(|line| line.contains(&format!("id {id}")) && line.contains("group"))
        .unwrap_or_else(|| panic!("FDB nexthop group `id {id}` missing from dump:\n{dump}"));
    for member in members {
        assert!(
            row.contains(&member.to_string()),
            "FDB nexthop group `id {id}` missing member `{member}`:\n{dump}",
        );
    }
}

fn assert_nexthop_absent(dump: &str, ids: &[u32]) {
    for id in ids {
        assert!(
            !dump.lines().any(|line| line.contains(&format!("id {id}"))),
            "nexthop id `{id}` should have been removed:\n{dump}",
        );
    }
}

async fn probe_one(
    dp: &mut LinuxDataplane,
    vrfs: &IpVrfTable,
    id: IpVrfId,
) -> rustbgpd_evpn::ip_vrf::IpVrfStatus {
    let mut statuses = dp
        .probe_ip_vrfs(vrfs)
        .await
        .expect("complete link inventory");
    statuses.remove(&id).expect("configured VRF has a verdict")
}

async fn census_scope(
    dp: &mut LinuxDataplane,
    vrfs: &IpVrfTable,
    id: IpVrfId,
) -> Option<(u32, u32)> {
    dp.dump_l3_adoption_candidates(vrfs, &BTreeMap::new())
        .await
        .expect("complete census")
        .verified_scopes
        .get(&id)
        .copied()
}

// Forwarding edits can change readiness without changing the device
// identity used to verify a withdrawal.
async fn check_forwarding_edits(dp: &mut LinuxDataplane, old_mac: MacAddress, ifindex: u32) {
    use rustbgpd_evpn::ip_vrf::IpVrfNotReady;

    let id = IpVrfId::new(L3VNI).unwrap();
    let new_mac = MacAddress::new([0x02, 0x00, 0x00, 0x00, 0x00, 0xab]);
    let old_vtep: IpAddr = LOCAL_VTEP.parse().unwrap();
    let new_vtep: IpAddr = "10.0.0.201".parse().unwrap();
    for (mac, vtep) in [
        (new_mac, old_vtep),
        (old_mac, new_vtep),
        (new_mac, new_vtep),
    ] {
        let edited = actor_ip_vrfs_with(vtep, mac);
        let status = probe_one(dp, &edited, id).await;
        assert!(!status.is_ready());
        assert_eq!(
            status
                .reasons()
                .iter()
                .any(|r| matches!(r, IpVrfNotReady::RouterMacMismatch { .. })),
            mac != old_mac
        );
        assert_eq!(
            status
                .reasons()
                .iter()
                .any(|r| matches!(r, IpVrfNotReady::L3VxlanLocalMismatch { .. })),
            vtep != old_vtep
        );
        assert_eq!(
            census_scope(dp, &edited, id).await,
            Some((TABLE_ID, ifindex))
        );
    }
    let table_edit = edited_actor_vrfs(|vrf| vrf.table_id = TABLE_ID + 1);
    assert_eq!(census_scope(dp, &table_edit, id).await, None);
    let other_id = IpVrfId::new(L3VNI + 50).unwrap();
    let vni_edit = edited_actor_vrfs(|vrf| vrf.id = other_id);
    assert_eq!(census_scope(dp, &vni_edit, other_id).await, None);
}

/// A same-ID `router_mac` + `local_vtep_ip` edit then withdraw must
/// still remove the route, neighbor and FDB rows the daemon installed.
/// The kernel devices keep the old forwarding values, so the cleanup
/// census has to authorize the exact rows by their physical identity
/// and value rather than by the edited definition's readiness.
#[tokio::test]
async fn linux_reconcile_actor_same_id_forwarding_edit_withdraws_original_rows() {
    if !netns_gate() {
        eprintln!(
            "skipping: set EVPN_LINUX_NETNS=1 to run privileged same-ID edit withdrawal test"
        );
        return;
    }
    let old_mac = MacAddress::new([0x02, 0x00, 0x00, 0x00, 0x00, 0xaa]);
    let new_mac = MacAddress::new([0x02, 0x00, 0x00, 0x00, 0x00, 0xab]);
    let remote_mac = MacAddress::new([0x02, 0x00, 0x00, 0x00, 0x00, 0xee]);
    let new_vtep: IpAddr = "10.0.0.201".parse().unwrap();
    let prefix = "203.0.113.0/24";
    let next_hop: IpAddr = "10.0.0.2".parse().unwrap();

    if !is_inner() {
        let ns = NetnsFixture::create("same-id-withdraw");
        setup_topology(&ns, TABLE_ID, L3VNI, LOCAL_VTEP, old_mac);
        run_inner(
            &ns,
            "linux_reconcile_actor_same_id_forwarding_edit_withdraws_original_rows",
        );
        return;
    }

    let vrf_id = IpVrfId::new(L3VNI).unwrap();
    let old_vrfs = actor_ip_vrfs(old_mac);
    let (intent_tx, mut reports, shutdown, actor_join) =
        spawn_reconcile_actor(ReconcileActorConfig::for_tests()).await;

    let mut routes = RemoteIpPrefixTable::new();
    routes.insert_resolved(
        vrf_id,
        RemoteIpPrefixEntry::single(v4_prefix([203, 0, 113, 0], 24), next_hop, L3VNI, remote_mac),
    );
    intent_tx
        .send(actor_intent(1, old_vrfs, routes))
        .expect("send install intent");
    let installed = wait_for_report_generation(&mut reports, 1).await;
    assert!(
        installed.failed.is_empty(),
        "install: {:?}",
        installed.failed
    );
    let route_dump = shell_capture("ip", &["route", "show", "table", &TABLE_ID.to_string()]);
    assert_owned_route_present(&route_dump, prefix, &next_hop.to_string(), "l3vxlan-test");
    let neigh_dump = shell_capture("ip", &["neigh", "show", "dev", "l3vxlan-test"]);
    assert_neighbor_present(&neigh_dump, &next_hop.to_string(), &format_mac(remote_mac));
    let fdb_dump = shell_capture("bridge", &["fdb", "show", "dev", "l3vxlan-test"]);
    assert_fdb_present(&fdb_dump, &format_mac(remote_mac), &next_hop.to_string());

    // Same VRF id, devices, table and VNI; only forwarding values move.
    // Withdraw the prefix before any operator reprograms the kernel.
    let edited_vrfs = actor_ip_vrfs_with(new_vtep, new_mac);
    intent_tx
        .send(actor_intent(2, edited_vrfs, RemoteIpPrefixTable::new()))
        .expect("send withdraw intent");
    let withdrawn = wait_for_report_generation(&mut reports, 2).await;
    assert!(
        withdrawn.failed.is_empty(),
        "withdraw: {:?}",
        withdrawn.failed
    );
    let route_after = shell_capture("ip", &["route", "show", "table", &TABLE_ID.to_string()]);
    assert_route_absent(&route_after, prefix);
    let neigh_after = shell_capture("ip", &["neigh", "show", "dev", "l3vxlan-test"]);
    assert_neighbor_absent(&neigh_after, &next_hop.to_string());
    let fdb_after = shell_capture("bridge", &["fdb", "show", "dev", "l3vxlan-test"]);
    assert_fdb_absent(&fdb_after, &format_mac(remote_mac));

    shutdown.cancel();
    tokio::time::timeout(std::time::Duration::from_secs(5), actor_join)
        .await
        .expect("actor shutdown timeout")
        .expect("actor join");
}

#[tokio::test]
async fn linux_router_mac_withdrawal_preserves_another_marked_vtep() {
    if !netns_gate() {
        return;
    }
    let local = MacAddress::new([2, 0, 0, 0, 0, 1]);
    if !is_inner() {
        let ns = NetnsFixture::create("router-mac");
        setup_topology(&ns, TABLE_ID, L3VNI, LOCAL_VTEP, local);
        run_inner(
            &ns,
            "linux_router_mac_withdrawal_preserves_another_marked_vtep",
        );
        return;
    }
    let (tx, mut reports, stop, join) =
        spawn_reconcile_actor(ReconcileActorConfig::for_tests()).await;
    let ours = MacAddress::new([2, 0, 0, 0, 0, 2]);
    let theirs = MacAddress::new([2, 0, 0, 0, 0, 3]);
    for (generation, gateway) in [(1, "10.0.0.2"), (2, "10.0.0.3")] {
        let mut routes = RemoteIpPrefixTable::new();
        for (n, mac) in [(2, ours), (3, theirs)] {
            let nh = if mac == ours { gateway } else { "10.0.0.4" };
            routes.insert_resolved(
                IpVrfId::new(L3VNI).unwrap(),
                RemoteIpPrefixEntry::single(
                    v4_prefix([203, 0, 113, n], 32),
                    nh.parse().unwrap(),
                    L3VNI,
                    mac,
                ),
            );
        }
        tx.send(actor_intent(generation, actor_ip_vrfs(local), routes))
            .unwrap();
        wait_for_report_generation(&mut reports, generation).await;
        let before = shell_capture("bridge", &["fdb", "show", "dev", "l3vxlan-test"]);
        assert_fdb_present(&before, &format_mac(ours), gateway);
        assert_fdb_present(&before, &format_mac(theirs), "10.0.0.4");
    }
    run(
        "bridge",
        &[
            "fdb",
            "replace",
            &format_mac(theirs),
            "dev",
            "l3vxlan-test",
            "self",
            "extern_learn",
            "permanent",
            "dst",
            "10.0.0.99",
        ],
    );
    tx.send(actor_intent(
        3,
        actor_ip_vrfs(local),
        RemoteIpPrefixTable::new(),
    ))
    .unwrap();
    wait_for_report_generation(&mut reports, 3).await;
    let after = shell_capture("bridge", &["fdb", "show", "dev", "l3vxlan-test"]);
    assert_fdb_absent(&after, &format_mac(ours));
    assert_fdb_present(&after, &format_mac(theirs), "10.0.0.99");
    stop.cancel();
    join.await.unwrap();
}

/// A same-ID `router_mac` + `local_vtep_ip` edit published immediately
/// before cancellation must still drain the rows installed under the
/// old values. The edited definition is the only one available to the
/// shutdown census, whose cleanup identity is independent of those
/// forwarding values.
#[tokio::test]
async fn linux_reconcile_actor_same_id_forwarding_edit_shutdown_drains_original_rows() {
    if !netns_gate() {
        eprintln!("skipping: set EVPN_LINUX_NETNS=1 to run privileged same-ID shutdown test");
        return;
    }
    let old_mac = MacAddress::new([0x02, 0x00, 0x00, 0x00, 0x00, 0xaa]);
    let new_mac = MacAddress::new([0x02, 0x00, 0x00, 0x00, 0x00, 0xab]);
    let remote_mac = MacAddress::new([0x02, 0x00, 0x00, 0x00, 0x00, 0xee]);
    let new_vtep: IpAddr = "10.0.0.201".parse().unwrap();
    let prefix = "203.0.113.0/24";
    let next_hop: IpAddr = "10.0.0.2".parse().unwrap();

    if !is_inner() {
        let ns = NetnsFixture::create("same-id-shutdown");
        setup_topology(&ns, TABLE_ID, L3VNI, LOCAL_VTEP, old_mac);
        run_inner(
            &ns,
            "linux_reconcile_actor_same_id_forwarding_edit_shutdown_drains_original_rows",
        );
        return;
    }

    let vrf_id = IpVrfId::new(L3VNI).unwrap();
    let old_vrfs = actor_ip_vrfs(old_mac);
    let (intent_tx, mut reports, shutdown, actor_join) =
        spawn_reconcile_actor(ReconcileActorConfig::for_tests()).await;

    let mut routes = RemoteIpPrefixTable::new();
    routes.insert_resolved(
        vrf_id,
        RemoteIpPrefixEntry::single(v4_prefix([203, 0, 113, 0], 24), next_hop, L3VNI, remote_mac),
    );
    intent_tx
        .send(actor_intent(1, old_vrfs, routes))
        .expect("send install intent");
    let installed = wait_for_report_generation(&mut reports, 1).await;
    assert!(
        installed.failed.is_empty(),
        "install: {:?}",
        installed.failed
    );
    assert_eq!(
        installed.ip_vrf_installed_routes.get(&vrf_id),
        Some(&1),
        "the install must own the prefix before shutdown"
    );
    let route_before = shell_capture("ip", &["route", "show", "table", &TABLE_ID.to_string()]);
    assert_owned_route_present(&route_before, prefix, &next_hop.to_string(), "l3vxlan-test");
    let neigh_before = shell_capture("ip", &["neigh", "show", "dev", "l3vxlan-test"]);
    assert_neighbor_present(
        &neigh_before,
        &next_hop.to_string(),
        &format_mac(remote_mac),
    );
    let fdb_before = shell_capture("bridge", &["fdb", "show", "dev", "l3vxlan-test"]);
    assert_fdb_present(&fdb_before, &format_mac(remote_mac), &next_hop.to_string());

    // Publish the edited definition with the same desired prefix and
    // cancel before the actor can process it: a reconcile pass under
    // the edited definition would withdraw the route anyway, and this
    // test is about the shutdown drain of the still-owned rows.
    intent_tx
        .send(actor_intent(
            2,
            actor_ip_vrfs_with(new_vtep, new_mac),
            RemoteIpPrefixTable::new(),
        ))
        .expect("send edited intent");
    shutdown.cancel();
    tokio::time::timeout(std::time::Duration::from_secs(5), actor_join)
        .await
        .expect("actor shutdown timeout")
        .expect("actor join");

    let route_after = shell_capture("ip", &["route", "show", "table", &TABLE_ID.to_string()]);
    assert_route_absent(&route_after, prefix);
    let neigh_after = shell_capture("ip", &["neigh", "show", "dev", "l3vxlan-test"]);
    assert_neighbor_absent(&neigh_after, &next_hop.to_string());
    let fdb_after = shell_capture("bridge", &["fdb", "show", "dev", "l3vxlan-test"]);
    assert_fdb_absent(&fdb_after, &format_mac(remote_mac));
}

fn assert_adopted_triple(mac: MacAddress) {
    let route = shell_capture("ip", &["route", "show", "table", &TABLE_ID.to_string()]);
    let neighbor = shell_capture("ip", &["neigh", "show", "dev", "l3vxlan-test"]);
    let fdb = shell_capture("bridge", &["fdb", "show", "dev", "l3vxlan-test"]);
    let mac = format_mac(mac);
    assert_owned_route_present(&route, "203.0.113.0/24", "10.0.0.2", "l3vxlan-test");
    assert_neighbor_present(&neighbor, "10.0.0.2", &mac);
    assert_fdb_present(&fdb, &mac, "10.0.0.2");
}

/// A stale startup definition can adopt rows by device name before the
/// corrected VNI is Ready. Keep forwarding until that successor claims them.
/// An external delete of an L3 nexthop group, or of all nexthops, must
/// not leave a prefix permanently uninstalled: the retry backoff plus the
/// periodic group repair installs it without another route change.
#[tokio::test]
async fn linux_reconcile_actor_repairs_l3_nhg_after_external_delete() {
    if !netns_gate() {
        eprintln!("skipping: set EVPN_LINUX_NETNS=1 to run privileged L3 test");
        return;
    }
    let test_name = "linux_reconcile_actor_repairs_l3_nhg_after_external_delete";
    if !is_inner() {
        for case in ["withdraw", "flush"] {
            let ns = NetnsFixture::create(&format!("l3-nhg-{case}"));
            setup_topology(
                &ns,
                TABLE_ID,
                L3VNI,
                LOCAL_VTEP,
                MacAddress::new([0x02, 0x00, 0x00, 0x00, 0x00, 0xdd]),
            );
            let status = Command::new("ip")
                .args(["netns", "exec", &ns.name])
                .arg(std::env::current_exe().unwrap())
                .args(["--exact", "--nocapture", test_name])
                .env("RUSTBGPD_NETNS_INNER", "1")
                .env("EVPN_LINUX_NETNS", "1")
                .env("REV_CASE", case)
                .status()
                .expect("spawn inner");
            assert!(status.success(), "{case}");
        }
        return;
    }

    let case = std::env::var("REV_CASE").unwrap_or_default();
    let local_router_mac = MacAddress::new([0x02, 0x00, 0x00, 0x00, 0x00, 0xdd]);
    let group_router_mac = MacAddress::new([0x02, 0x00, 0x00, 0x00, 0x00, 0xe2]);
    let new_router_mac = MacAddress::new([0x02, 0x00, 0x00, 0x00, 0x00, 0xe3]);
    let (nh_a, nh_b) = ("10.0.0.2", "10.0.0.3");
    let dataplane = LinuxDataplane::connect()
        .await
        .expect("netlink connect inside netns");
    let (intent_tx, intent_rx) = watch::channel(Arc::new(DataplaneIntent::empty()));
    let (report_tx, mut report_rx) = mpsc::channel(16);
    let shutdown = CancellationToken::new();
    let cfg = ReconcileActorConfig {
        periodic_dump: std::time::Duration::from_secs(3),
        ..ReconcileActorConfig::for_tests()
    };
    let actor = ReconcileActor::new(cfg, dataplane, intent_rx, report_tx, shutdown.clone());
    let actor_join = tokio::spawn(actor.run());

    let ip_vrfs = actor_ip_vrfs(local_router_mac);
    let vrf_id = IpVrfId::new(L3VNI).unwrap();
    let mk = |entries: &[(u8, MacAddress)]| {
        let mut table = RemoteIpPrefixTable::new();
        for (host, mac) in entries {
            table.insert_resolved(
                vrf_id,
                RemoteIpPrefixEntry::all_active(
                    v4_prefix([203, 0, *host, 0], 24),
                    vec![nh_a.parse().unwrap(), nh_b.parse().unwrap()],
                    L3VNI,
                    *mac,
                )
                .unwrap(),
            );
        }
        table
    };
    intent_tx
        .send(actor_intent(
            1,
            ip_vrfs.clone(),
            mk(&[(1, group_router_mac)]),
        ))
        .unwrap();
    let _ = wait_for_report_generation(&mut report_rx, 1).await;

    if case == "flush" {
        assert!(run("ip", &["nexthop", "flush"]).status.success());
        intent_tx
            .send(actor_intent(
                2,
                ip_vrfs.clone(),
                mk(&[(1, group_router_mac), (2, new_router_mac)]),
            ))
            .unwrap();
    } else {
        assert!(
            run(
                "ip",
                &["nexthop", "del", "id", &L3_AA_GROUP_NHID.to_string()]
            )
            .status
            .success()
        );
        intent_tx
            .send(actor_intent(
                2,
                ip_vrfs.clone(),
                mk(&[(1, group_router_mac), (2, group_router_mac)]),
            ))
            .unwrap();
        let _ = wait_for_report_generation(&mut report_rx, 2).await;
        intent_tx
            .send(actor_intent(
                3,
                ip_vrfs.clone(),
                mk(&[(2, group_router_mac)]),
            ))
            .unwrap();
    }
    let want = if case == "flush" { 2 } else { 1 };
    // Only reports for the final intent count; an older queued report could
    // still show the original prefix as the installed route.
    let final_generation = if case == "flush" { 2 } else { 3 };
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(20);
    let mut installed = None;
    while tokio::time::Instant::now() < deadline {
        if let Ok(Some(report)) = tokio::time::timeout_at(deadline, report_rx.recv()).await {
            if report.intent_generation < final_generation {
                continue;
            }
            if let Some(count) = report.ip_vrf_installed_routes.get(&vrf_id) {
                installed = Some(*count);
                if *count == want {
                    break;
                }
            }
        } else {
            break;
        }
    }
    assert_eq!(
        installed,
        Some(want),
        "case {case}: prefix was not installed again after external nexthop delete"
    );
    shutdown.cancel();
    let _ = actor_join.await;
}

#[tokio::test]
async fn linux_reconcile_actor_rekeyed_successor_reap_waits_for_readiness() {
    if !netns_gate() {
        eprintln!("skipping: set EVPN_LINUX_NETNS=1 to run privileged successor-reap proof");
        return;
    }
    let kernel_mac = MacAddress::new([0x02, 0x00, 0x00, 0x00, 0x00, 0xde]);
    let stale_mac = MacAddress::new([0x02, 0x00, 0x00, 0x00, 0x00, 0xdd]);
    let remote_mac = MacAddress::new([0x02, 0x00, 0x00, 0x00, 0x00, 0xee]);
    let test_name = "linux_reconcile_actor_rekeyed_successor_reap_waits_for_readiness";

    if !is_inner() {
        let ns = NetnsFixture::create("rekeyed-reap");
        setup_topology(&ns, TABLE_ID, L3VNI, LOCAL_VTEP, kernel_mac);
        run_inner(&ns, test_name);
        return;
    }

    let vrf_id = IpVrfId::new(L3VNI).unwrap();
    let stale_def = edited_actor_vrfs(|v| v.id = IpVrfId::new(L3VNI + 1).unwrap());
    let not_ready = actor_ip_vrfs(stale_mac);
    let ready = actor_ip_vrfs(kernel_mac);
    let mut desired = RemoteIpPrefixTable::new();
    let prefix = v4_prefix([203, 0, 113, 0], 24);
    let next_hop = "10.0.0.2".parse().unwrap();
    desired.insert_resolved(
        vrf_id,
        RemoteIpPrefixEntry::single(prefix, next_hop, L3VNI, remote_mac),
    );

    // Lifetime 1 installs the triple under the VNI the port carries.
    let (tx1, mut rx1, _shutdown1, join1) =
        spawn_reconcile_actor(ReconcileActorConfig::for_tests()).await;
    tx1.send(actor_intent(1, ready.clone(), desired.clone()))
        .unwrap();
    let installed = wait_for_report_generation(&mut rx1, 1).await;
    assert!(installed.failed.is_empty());
    assert_adopted_triple(remote_mac);
    join1.abort();
    let _ = join1.await;

    // Restart without a graceful drain. The VXLAN port keeps its VNI and ifindex.
    let cfg = ReconcileActorConfig {
        l3_adoption_reap_deferral: std::time::Duration::ZERO,
        ..ReconcileActorConfig::for_tests()
    };
    let (intent_tx, mut reports, shutdown, actor_join) = spawn_reconcile_actor(cfg).await;

    intent_tx
        .send(actor_intent(1, stale_def, RemoteIpPrefixTable::new()))
        .unwrap();
    let adopted = wait_for_report_generation(&mut reports, 1).await;
    let counters = adopted.l3_adoption_counters;
    assert_eq!(counters.routes_adopted, 1);
    assert_eq!(counters.neighbors_adopted, 1);
    assert_eq!(counters.l3vxlan_fdb_adopted, 1);

    intent_tx
        .send(actor_intent(2, not_ready, desired.clone()))
        .unwrap();
    let held = wait_for_report_generation(&mut reports, 2).await;
    assert!(held.failed.is_empty(), "hold: {:?}", held.failed);
    assert!(
        held.ip_vrf_status
            .iter()
            .any(|s| s.vrf_id == vrf_id && !s.status.is_ready())
    );
    assert_adopted_triple(remote_mac);

    // Recovery: once Ready it claims the rows.
    intent_tx.send(actor_intent(3, ready, desired)).unwrap();
    let claimed = wait_for_report_generation(&mut reports, 3).await;
    assert!(claimed.failed.is_empty(), "claim: {:?}", claimed.failed);
    assert_eq!(claimed.ip_vrf_installed_routes.get(&vrf_id), Some(&1));
    assert_adopted_triple(remote_mac);

    shutdown.cancel();
    tokio::time::timeout(std::time::Duration::from_secs(2), actor_join)
        .await
        .expect("actor shutdown timeout")
        .expect("actor join");
}

/// Run `ip` with a space-separated argument line.
fn ip(line: &str) {
    run("ip", &line.split_whitespace().collect::<Vec<_>>());
}

/// Addressed devices for local routes in the VRF of [`setup_topology`].
fn add_vrf_ports() {
    for (device, v4, v6) in [
        ("d0", "192.0.2.1/25", "2001:db8:a::1/64"),
        ("d1", "192.0.2.129/25", "2001:db8:b::1/64"),
    ] {
        ip(&format!("link add {device} type dummy"));
        ip(&format!("link set {device} master vrf-test up"));
        ip(&format!("addr add {v4} dev {device}"));
        ip(&format!("-6 addr add {v6} dev {device} nodad"));
    }
}

/// Read the IPv4 routes of `table` and call `during` after the first message.
/// By then the kernel has filled two messages. It fills the next one only
/// when the second is taken.
fn dump_ipv4_table(table: u8, during: impl FnOnce()) -> Vec<rustbgpd_evpn::EvpnIpPrefixValue> {
    use netlink_packet_core::{NLM_F_DUMP, NLM_F_REQUEST, NetlinkMessage, NetlinkPayload};
    use netlink_packet_route::RouteNetlinkMessage;
    use netlink_packet_route::route::{RouteAddress, RouteAttribute};

    let request = rtnetlink::RouteMessageBuilder::<Ipv4Addr>::new().build();
    let mut request = NetlinkMessage::from(RouteNetlinkMessage::GetRoute(request));
    request.header.flags = NLM_F_REQUEST | NLM_F_DUMP;
    request.finalize();
    let mut bytes = vec![0; request.buffer_len()];
    request.serialize(&mut bytes);
    let socket = netlink_sys::Socket::new(netlink_sys::protocols::NETLINK_ROUTE).unwrap();
    socket.send(&bytes, 0).unwrap();

    let mut during = Some(during);
    let mut routes = Vec::new();
    loop {
        let mut buffer = Vec::with_capacity(4096);
        socket.recv(&mut buffer, 0).unwrap();
        let mut rest = &buffer[..];
        while !rest.is_empty() {
            let message = NetlinkMessage::<RouteNetlinkMessage>::deserialize(rest).unwrap();
            rest = &rest[message.header.length as usize..];
            let route = match message.payload {
                NetlinkPayload::InnerMessage(RouteNetlinkMessage::NewRoute(route)) => route,
                NetlinkPayload::Done(_) => return routes,
                other => panic!("unexpected reply {other:?}"),
            };
            for attribute in &route.attributes {
                if route.header.table == table
                    && let RouteAttribute::Destination(RouteAddress::Inet(address)) = attribute
                {
                    let length = route.header.destination_prefix_length;
                    routes.push(v4_prefix(address.octets(), length));
                }
            }
        }
        if let Some(during) = during.take() {
            during();
        }
    }
}

/// Every answer the kernel can give about a route that a read left out.
#[tokio::test]
async fn route_dump_skip_decision() {
    use RoutePresence::{Gone, Present, Unproven};

    if !netns_gate() {
        eprintln!("skipping: set EVPN_LINUX_NETNS=1 to run privileged route lookup test");
        return;
    }
    if !is_inner() {
        let ns = NetnsFixture::create("skip");
        let mac = MacAddress::new([0x02, 0, 0, 0, 0, 0xdd]);
        setup_topology(&ns, TABLE_ID, L3VNI, LOCAL_VTEP, mac);
        run_inner(&ns, "route_dump_skip_decision");
        return;
    }
    add_vrf_ports();
    let vrf_ifindex = std::fs::read_to_string("/sys/class/net/vrf-test/ifindex")
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    let l3vxlan_ifindex = read_l3vxlan_ifindex();
    let ip_vrfs = actor_ip_vrfs(MacAddress::new([0x02, 0, 0, 0, 0, 0xdd]));
    let mut dp = LinuxDataplane::connect().await.expect("netlink connect");

    let v6 = rustbgpd_evpn::Ipv6Prefix::new("2001:db8:10::".parse().unwrap(), 64);
    for (family, route, first, last, default, via, prefix) in [
        (
            "-4",
            "198.51.100.0/24",
            "198.51.100.0/32",
            "198.51.100.255/32",
            "0.0.0.0/0",
            ["192.0.2.2", "192.0.2.130"],
            v4_prefix([198, 51, 100, 0], 24),
        ),
        (
            "-6",
            "2001:db8:10::/64",
            "2001:db8:10::/128",
            "2001:db8:10:0:ffff:ffff:ffff:ffff/128",
            "::/0",
            ["2001:db8:a::2", "2001:db8:b::2"],
            rustbgpd_evpn::EvpnIpPrefixValue::V6(v6),
        ),
    ] {
        let table = |action: &str, spec: &str| {
            ip(&format!("{family} route {action} table {TABLE_ID} {spec}"));
        };
        let mut expect = async |want: RoutePresence, case: &str| {
            // As in the actor, a read comes before each lookup.
            dp.dump_ip_vrf_routes(&ip_vrfs).await.unwrap();
            let got = dp
                .lookup_ip_vrf_route(vrf_ifindex, l3vxlan_ifindex, TABLE_ID, prefix)
                .await;
            assert_eq!(got, want, "{family} {case}");
        };

        expect(Gone, "no route at all").await;
        table("add", &format!("{route} dev d0"));
        expect(Present, "same prefix").await;

        // A more specific route at the first address hides the prefix.
        table("add", &format!("{first} dev d0"));
        expect(Present, "host route at the first address").await;
        table("add", &format!("{last} dev d0"));
        expect(Unproven, "host routes at both ends").await;
        table("del", last);
        table("del", route);
        expect(Gone, "host route only").await;
        table("add", &format!("{default} dev d0"));
        expect(Gone, "host route and default route").await;
        table("add", &format!("{route} dev d0 proto bgp"));
        expect(Unproven, "host route and filtered route").await;
        table("del", route);
        table("del", first);
        expect(Gone, "default route").await;
        table("add", &format!("{route} dev d0"));
        expect(Present, "same prefix and default route").await;
        table("del", route);
        table("del", default);

        table("add", &format!("{route} dev d0 metric 100"));
        table("add", &format!("{route} dev d1 metric 200"));
        expect(Present, "two metrics").await;
        table("del", &format!("{route} metric 100"));
        expect(Present, "one of two metrics deleted").await;

        // The kernel names only the best metric. A route that the read
        // filters out can hide one that counts, so it proves nothing.
        table("add", &format!("{route} dev d0 proto bgp metric 20"));
        expect(Unproven, "hidden by a filtered route").await;
        table("del", &format!("{route} metric 200"));
        expect(Unproven, "filtered route only").await;
        table("del", route);
        table("add", &format!("{route} dev l3vxlan-test"));
        expect(Unproven, "route through the L3VXLAN device").await;
        table("del", route);

        ip(&format!("{family} nexthop add id 10 dev d0"));
        table("add", &format!("{route} nhid 10"));
        expect(Present, "nexthop object").await;
        table("del", route);
        expect(Gone, "nexthop object route deleted").await;
        ip("nexthop del id 10");

        table(
            "add",
            &format!("{route} nexthop via {} nexthop via {}", via[0], via[1]),
        );
        expect(Present, "multipath").await;
        table("del", route);
        expect(Gone, "multipath route deleted").await;

        // Another table answers: a policy rule, or the main table after the
        // VRF has no match.
        table("add", &format!("{route} dev d0"));
        ip(&format!("{family} route add {route} dev d0 table 300"));
        ip(&format!("{family} rule add priority 100 lookup 300"));
        expect(Unproven, "policy rule, route exists").await;
        table("del", route);
        expect(Unproven, "policy rule, route deleted").await;
        ip(&format!("{family} rule del priority 100"));
        expect(Gone, "policy rule removed").await;

        // An `unreachable` rule gives the same error as a table without a
        // match, and so does a `goto` past the rule that selects the VRF's
        // table. An `unreachable` rule after that one is harmless.
        table("add", &format!("{route} dev d0"));
        for action in ["unreachable", "prohibit", "blackhole", "goto 32766"] {
            ip(&format!(
                "{family} rule add priority 100 to {route} {action}"
            ));
            expect(Unproven, &format!("{action} rule, route exists")).await;
            ip(&format!("{family} rule del priority 100"));
        }
        expect(Present, "policy rules removed").await;
        table("del", route);
        ip(&format!("{family} rule add priority 2000 unreachable"));
        expect(Gone, "unreachable rule after the VRF's table").await;
        ip(&format!("{family} rule del priority 2000"));
        ip("link add up0 type dummy");
        ip("link set up0 up");
        ip(&format!("{family} route add {default} dev up0"));
        expect(Unproven, "default route in the main table").await;
        ip("link del up0");

        // Any other kernel error.
        table("add", &format!("unreachable {default} metric 4278198272"));
        expect(Unproven, "unreachable default route").await;
        table("add", &format!("{route} dev d0"));
        expect(Present, "same prefix and unreachable default route").await;
        table("del", &format!("unreachable {default} metric 4278198272"));

        ip("link set d0 down");
        expect(Gone, "device down").await;
        ip("link set d0 up");
        ip("-6 addr replace 2001:db8:a::1/64 dev d0 nodad");
    }

    // Inside one address, an IPv4 read resumes by row number. If the rows
    // before that point are deleted, it skips as many live ones.
    for metric in 1..=200 {
        ip(&format!(
            "route add 10.1.50.0/25 dev d0 table {TABLE_ID} metric {metric}"
        ));
    }
    ip(&format!("route add 10.1.50.0/24 dev d0 table {TABLE_ID}"));
    let table = u8::try_from(TABLE_ID).unwrap();
    let live = v4_prefix([10, 1, 50, 0], 24);
    assert!(dump_ipv4_table(table, || ()).contains(&live));
    let routes = dump_ipv4_table(table, || {
        ip(&format!("route flush table {TABLE_ID} exact 10.1.50.0/25"));
    });
    assert!(!routes.contains(&live), "this kernel skips no IPv4 route");
    let presence = dp
        .lookup_ip_vrf_route(vrf_ifindex, l3vxlan_ifindex, TABLE_ID, live)
        .await;
    assert_eq!(presence, Present, "route skipped by an IPv4 read");
}

/// A first install must use exclusive create, so a route that the full
/// read hid but the kernel still has is not overwritten. Covers IPv4 and
/// IPv6, one path and several paths.
#[tokio::test]
async fn linux_exclusive_create_keeps_hidden_routes() {
    if !netns_gate() {
        eprintln!("skipping: set EVPN_LINUX_NETNS=1 to run privileged L3 test");
        return;
    }
    if !is_inner() {
        let ns = NetnsFixture::create("first-exclusive");
        let mac = MacAddress::new([0x02, 0x00, 0x00, 0x00, 0x00, 0xdd]);
        setup_topology(&ns, TABLE_ID, L3VNI, LOCAL_VTEP, mac);
        run_inner(&ns, "linux_exclusive_create_keeps_hidden_routes");
        return;
    }
    let vrf_id = IpVrfId::new(L3VNI).unwrap();
    let vrf_ifindex: u32 = std::fs::read_to_string("/sys/class/net/vrf-test/ifindex")
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    let l3vxlan_ifindex = read_l3vxlan_ifindex();
    let mut dp = LinuxDataplane::connect().await.expect("netlink connect");
    ip("-6 addr add 2001:db8:a::1/64 dev l3vxlan-test");
    let table = TABLE_ID.to_string();
    let v6 = "2001:db8:20::/64";
    let cases = [
        (
            "ipv4-one",
            "198.51.100.0/24 dev l3vxlan-test proto bgp",
            "198.51.100.0/24",
            vec!["10.0.0.99".parse().unwrap()],
            v4_prefix([198, 51, 100, 0], 24),
            false,
        ),
        (
            "ipv6-one",
            "2001:db8:20::/64 dev l3vxlan-test proto bgp",
            v6,
            vec!["2001:db8:a::99".parse().unwrap()],
            rustbgpd_evpn::EvpnIpPrefixValue::V6(rustbgpd_evpn::Ipv6Prefix::new(
                v6.split('/').next().unwrap().parse().unwrap(),
                64,
            )),
            true,
        ),
        (
            "ipv4-many",
            "203.0.113.0/24 table 200 proto bgp nexthop dev l3vxlan-test nexthop dev l3vxlan-test",
            "203.0.113.0/24",
            vec!["10.0.0.98".parse().unwrap(), "10.0.0.99".parse().unwrap()],
            v4_prefix([203, 0, 113, 0], 24),
            false,
        ),
        (
            "ipv6-many",
            "2001:db8:21::/64 table 200 proto bgp nexthop via 2001:db8:a::98 dev l3vxlan-test nexthop via 2001:db8:a::99 dev l3vxlan-test",
            "2001:db8:21::/64",
            vec![
                "2001:db8:a::98".parse().unwrap(),
                "2001:db8:a::99".parse().unwrap(),
            ],
            rustbgpd_evpn::EvpnIpPrefixValue::V6(rustbgpd_evpn::Ipv6Prefix::new(
                "2001:db8:21::".parse().unwrap(),
                64,
            )),
            true,
        ),
    ];
    for (name, spec, route, hops, prefix, v6flag) in cases {
        let family = if v6flag { "-6" } else { "-4" };
        if spec.contains("table") {
            ip(&format!("{family} route add {spec}"));
        } else {
            ip(&format!("{family} route add {spec} table {table}"));
        }
        let op = if hops.len() == 1 {
            DataplaneOp::AddRemoteIpRoute {
                vrf_id,
                prefix,
                table_id: TABLE_ID,
                l3vxlan_ifindex,
                next_hop: hops[0],
                router_mac: MacAddress::new([0x02, 0x00, 0x00, 0x00, 0x00, 0xdd]),
            }
        } else {
            DataplaneOp::AddRemoteIpRouteEcmp {
                vrf_id,
                prefix,
                table_id: TABLE_ID,
                l3vxlan_ifindex,
                next_hops: hops.clone(),
                router_mac: MacAddress::new([0x02, 0x00, 0x00, 0x00, 0x00, 0xdd]),
            }
        };
        let created = dp.add_missing_ip_route(&op).await.unwrap();
        assert!(!created, "{name}: exclusive create must see EEXIST");
        let shown = shell_capture("ip", &[family, "route", "show", "table", &table]);
        assert!(shown.contains(route), "{name}: route disappeared: {shown}");
        assert!(
            shown.contains("proto bgp"),
            "{name}: route replaced: {shown}"
        );
        let mut live = rustbgpd_evpn_linux::l3_adoption::L3AdoptionDump::default();
        live.vrf_ifindexes.insert(TABLE_ID, vrf_ifindex);
        let row = rustbgpd_evpn_linux::l3_adoption::L3RowKey::Route((TABLE_ID, prefix));
        let settled = dp.lookup_l3_row(vrf_id, row, &mut live).await.unwrap();
        assert!(
            settled || live.foreign_in_lookup.contains(&row),
            "{name}: lookup unsettled"
        );
        assert!(
            live.foreign_in_lookup.contains(&row),
            "{name}: foreign route was not classified foreign"
        );
        if spec.contains("table") {
            ip(&format!("{family} route del {spec}"));
        } else {
            ip(&format!("{family} route del {spec} table {table}"));
        }
    }

    // A marked route at a better metric can hide another program's route at
    // our metric. The lookup must carry the metric so the caller can tell.
    let dual = "2001:db8:22::/64";
    ip(&format!(
        "-6 route add {dual} via 2001:db8:a::99 dev l3vxlan-test proto bgp onlink metric 100 table {table}"
    ));
    ip(&format!(
        "-6 route add {dual} via 2001:db8:a::100 dev l3vxlan-test proto static metric 1024 table {table}"
    ));
    let dual_prefix = rustbgpd_evpn::EvpnIpPrefixValue::V6(rustbgpd_evpn::Ipv6Prefix::new(
        "2001:db8:22::".parse().unwrap(),
        64,
    ));
    let op = DataplaneOp::AddRemoteIpRoute {
        vrf_id,
        prefix: dual_prefix,
        table_id: TABLE_ID,
        l3vxlan_ifindex,
        next_hop: "2001:db8:a::99".parse().unwrap(),
        router_mac: MacAddress::new([0x02, 0x00, 0x00, 0x00, 0x00, 0xdd]),
    };
    assert!(!dp.add_missing_ip_route(&op).await.unwrap());
    let mut live = rustbgpd_evpn_linux::l3_adoption::L3AdoptionDump::default();
    live.vrf_ifindexes.insert(TABLE_ID, vrf_ifindex);
    let row = rustbgpd_evpn_linux::l3_adoption::L3RowKey::Route((TABLE_ID, dual_prefix));
    assert!(dp.lookup_l3_row(vrf_id, row, &mut live).await.unwrap());
    assert_eq!(
        live.routes
            .get(&(vrf_id, dual_prefix))
            .map(|route| route.metric),
        Some(100),
        "the lookup must carry the metric of the route it found"
    );
    assert!(live.foreign_in_lookup.is_empty());
    ip(&format!(
        "-6 route del {dual} dev l3vxlan-test proto static metric 1024 table {table}"
    ));
    ip(&format!(
        "-6 route del {dual} dev l3vxlan-test proto bgp metric 100 table {table}"
    ));
}

/// Whether `report` holds `prefix` as a local route of `vrf_id`. `None` if
/// this pass has no route read.
fn advertises(
    report: &rustbgpd_evpn::DataplaneReport,
    vrf_id: IpVrfId,
    prefix: rustbgpd_evpn::EvpnIpPrefixValue,
) -> Option<bool> {
    let rows = report.ip_vrf_routes.as_ref()?.observations.get(&vrf_id)?;
    Some(rows.iter().any(|row| row.prefix == prefix))
}

/// A route of another daemon for the same prefix hides a deleted local route
/// from the lookup. The local route must still be withdrawn.
#[tokio::test]
async fn linux_reconcile_actor_withdraws_local_route_behind_filtered_route() {
    if !netns_gate() {
        eprintln!("skipping: set EVPN_LINUX_NETNS=1 to run privileged L3 actor proof");
        return;
    }
    let mac = MacAddress::new([0x02, 0, 0, 0, 0, 0xdd]);
    if !is_inner() {
        let ns = NetnsFixture::create("actor-hidden");
        setup_topology(&ns, TABLE_ID, L3VNI, LOCAL_VTEP, mac);
        run_inner(
            &ns,
            "linux_reconcile_actor_withdraws_local_route_behind_filtered_route",
        );
        return;
    }
    add_vrf_ports();
    let vrf_id = IpVrfId::new(L3VNI).unwrap();
    let v6 = rustbgpd_evpn::Ipv6Prefix::new("2001:db8:10::".parse().unwrap(), 64);
    let routes = [
        ("-4", "198.51.100.0/24", v4_prefix([198, 51, 100, 0], 24)),
        (
            "-6",
            "2001:db8:10::/64",
            rustbgpd_evpn::EvpnIpPrefixValue::V6(v6),
        ),
    ];
    for (family, route, _) in routes {
        ip(&format!(
            "{family} route add {route} dev d0 table {TABLE_ID} metric 200"
        ));
        ip(&format!(
            "{family} route add {route} dev d1 table {TABLE_ID} proto bgp metric 20"
        ));
    }
    let (intent_tx, mut reports, shutdown, actor_join) =
        spawn_reconcile_actor(ReconcileActorConfig::production()).await;
    let mut generation = 0;
    for (family, route, prefix) in routes {
        // Five reads show the local route, so it stays.
        for _ in 0..5 {
            generation += 1;
            let intent = actor_intent(generation, actor_ip_vrfs(mac), RemoteIpPrefixTable::new());
            intent_tx.send(intent).unwrap();
            let report = wait_for_report_generation(&mut reports, generation).await;
            assert_eq!(advertises(&report, vrf_id, prefix), Some(true), "{family}");
        }
        ip(&format!(
            "{family} route del {route} table {TABLE_ID} metric 200"
        ));
        let deleted = std::time::Instant::now();
        let mut kept = 0;
        loop {
            let report = tokio::time::timeout(std::time::Duration::from_secs(5), reports.recv())
                .await
                .expect("the deleted route is still advertised")
                .unwrap();
            match advertises(&report, vrf_id, prefix) {
                Some(true) => kept += 1,
                Some(false) => break,
                None => {}
            }
        }
        eprintln!("{family}: withdrawn after {:?}", deleted.elapsed());
        assert!(kept >= 2, "{family}: withdrawn before the third read");
    }
    shutdown.cancel();
    actor_join.await.unwrap();
}

/// Traffic to an ordinary Type 5 prefix and to one behind a gateway host of
/// the same VTEP. The remote namespace has the VTEP's L3VXLAN device, and a
/// VXLAN device on the L2VNI, which stands for the gateway host: it has the MAC
/// of the host and a VRF of its own. A packet with the wrong inner MAC or VNI
/// gets no answer. The kernel starts with the rows
/// that v0.90.0 wrote, and the local VRF has an interface in the subnet of the
/// gateway host.
#[tokio::test]
async fn linux_reconcile_actor_forwards_to_gateway_host_and_vtep() {
    check_gateway_traffic(&GatewayLab {
        test: "linux_reconcile_actor_forwards_to_gateway_host_and_vtep",
        local_vtep: LOCAL_VTEP,
        vtep: "10.0.0.2",
        irb: "172.16.10.1/24",
        gateway: "172.16.10.50",
        route_via: "172.16.10.50",
        client: "172.16.1.1",
        ordinary: (v4_prefix([198, 51, 100, 0], 24), "198.51.100.1"),
        behind_gateway: (v4_prefix([10, 50, 0, 0], 16), "10.50.0.1"),
    })
    .await;
}

/// The same with IPv6. Linux before 7.0 refuses the Gateway Address as next
/// hop because of the interface in its subnet.
#[tokio::test]
async fn linux_reconcile_actor_forwards_to_ipv6_gateway_host_and_vtep() {
    let prefix = |text: &str| {
        rustbgpd_evpn::EvpnIpPrefixValue::V6(rustbgpd_evpn::Ipv6Prefix::new(
            text.parse().unwrap(),
            48,
        ))
    };
    check_gateway_traffic(&GatewayLab {
        test: "linux_reconcile_actor_forwards_to_ipv6_gateway_host_and_vtep",
        local_vtep: "2001:db8:ffff::1",
        vtep: "2001:db8:ffff::2",
        irb: "2001:db8:10::1/64",
        gateway: "2001:db8:10::50",
        route_via: "fe80::ff:fe00:50",
        client: "2001:db8:1::1",
        ordinary: (prefix("2001:db8:100::"), "2001:db8:100::1"),
        behind_gateway: (prefix("2001:db8:50::"), "2001:db8:50::1"),
    })
    .await;
}

struct GatewayLab {
    test: &'static str,
    local_vtep: &'static str,
    vtep: &'static str,
    irb: &'static str,
    gateway: &'static str,
    /// Next hop of the kernel route for the gateway.
    route_via: &'static str,
    client: &'static str,
    /// Prefix, and an address in it that answers.
    ordinary: (rustbgpd_evpn::EvpnIpPrefixValue, &'static str),
    behind_gateway: (rustbgpd_evpn::EvpnIpPrefixValue, &'static str),
}

#[expect(clippy::too_many_lines, reason = "one topology and its steps")]
async fn check_gateway_traffic(lab: &GatewayLab) {
    use rustbgpd_evpn::ip_vrf::{
        ProjectedIpPrefixRoute, ProjectedOverlayIndexRoute,
        project_ip_prefix_routes_with_overlay_index,
    };
    use rustbgpd_evpn::{EthernetSegmentIdentifier, EthernetTagId, EvpnInstanceId};
    use rustbgpd_evpn_linux::{AdoptedL3VxlanFdbTarget, L3FdbDst, L3VxlanFdbLookup};

    const L2VNI: u32 = 200;
    const HOST_TABLE: u32 = 201;
    const UPLINK_LOCAL: &str = "02:00:00:00:01:01";
    const UPLINK_REMOTE: &str = "02:00:00:00:01:02";
    if !netns_gate() {
        eprintln!("skipping: set EVPN_LINUX_NETNS=1 to run the gateway traffic test");
        return;
    }
    let local_mac = MacAddress::new([0x02, 0, 0, 0, 0, 0x01]);
    let router_mac = MacAddress::new([0x02, 0, 0, 0, 0, 0x02]);
    let gateway_mac = MacAddress::new([0x02, 0, 0, 0, 0, 0x50]);
    let GatewayLab {
        local_vtep,
        vtep: vtep_text,
        irb,
        route_via,
        client,
        ordinary: (ordinary_prefix, ordinary_host),
        behind_gateway: (gateway_prefix, gateway_host),
        ..
    } = *lab;
    let vtep: IpAddr = vtep_text.parse().unwrap();
    let gateway: IpAddr = lab.gateway.parse().unwrap();

    if !is_inner() {
        let local = NetnsFixture::create("gw-local");
        let remote = NetnsFixture::create("gw-remote");
        let sh = |ns: &NetnsFixture, script: &str| ns.exec("sh", &["-ec", script]);
        setup_topology(&local, TABLE_ID, L3VNI, local_vtep, local_mac);
        setup_topology(&remote, TABLE_ID, L3VNI, vtep_text, router_mac);
        ip(&format!(
            "link add uplink netns {} address {UPLINK_LOCAL} type veth \
             peer name uplink netns {} address {UPLINK_REMOTE}",
            local.name, remote.name
        ));
        let (local_mac, router_mac, gateway_mac) = (
            format_mac(local_mac),
            format_mac(router_mac),
            format_mac(gateway_mac),
        );
        // Replies leave through the device that the requests came in on, so the
        // reverse path filter of the host does not matter.
        sh(
            &remote,
            &format!(
                "ip link set uplink up; ip route add {local_vtep} dev uplink
                 ip neigh add {local_vtep} lladdr {UPLINK_LOCAL} dev uplink nud permanent
                 ip addr add {ordinary_host} dev vrf-test
                 ip link add host-vrf type vrf table {HOST_TABLE}; ip link set host-vrf up
                 ip addr add {gateway_host} dev host-vrf
                 ip link add gateway address {gateway_mac} type vxlan id {L2VNI} \
                    local {vtep_text} dstport 4789 nolearning
                 ip link set gateway master host-vrf; ip link set gateway up
                 for link in l3vxlan-test:{TABLE_ID} gateway:{HOST_TABLE}; do
                    dev=${{link%:*}}
                    ip route add {client} via {local_vtep} dev $dev onlink table ${{link#*:}}
                    ip neigh add {local_vtep} lladdr {local_mac} dev $dev nud permanent
                    bridge fdb add {local_mac} dev $dev dst {local_vtep} vni {L3VNI} self permanent
                 done"
            ),
        );
        sh(
            &local,
            &format!(
                "ip link set uplink up; ip route add {vtep_text} dev uplink
                 ip neigh add {vtep_text} lladdr {UPLINK_REMOTE} dev uplink nud permanent
                 ip addr add {client} dev vrf-test
                 ip link add irb type dummy; ip link set irb master vrf-test
                 ip link set irb up; ip addr add {irb} dev irb
                 for prefix in {ordinary_prefix} {gateway_prefix}; do
                    ip route add $prefix via {vtep_text} dev l3vxlan-test onlink proto bgp table {TABLE_ID}
                 done
                 ip neigh add {vtep_text} lladdr {gateway_mac} dev l3vxlan-test nud permanent extern_learn protocol bgp
                 for mac in {gateway_mac} {router_mac}; do
                    bridge fdb add $mac dev l3vxlan-test dst {vtep_text} self permanent extern_learn
                 done"
            ),
        );
        run_inner(&local, lab.test);
        return;
    }

    let answers = |address: &str| {
        Command::new("ping")
            .args(["-c", "2", "-i", "0.2", "-W", "1", "-I", "vrf-test", address])
            .output()
            .unwrap()
            .status
            .success()
    };
    let assert_answers = |address: &str, when: &str| {
        if answers(address) {
            return;
        }
        let family = if vtep.is_ipv4() { "-4" } else { "-6" };
        let table = TABLE_ID.to_string();
        for (command, args) in [
            ("ip", &[family, "route", "show", "table", &table][..]),
            ("ip", &["neigh", "show", "dev", "l3vxlan-test"]),
            ("bridge", &["fdb", "show", "dev", "l3vxlan-test"]),
            ("ip", &["-s", "link", "show", "dev", "l3vxlan-test"]),
        ] {
            eprintln!("{command} {args:?}:\n{}", shell_capture(command, args));
        }
        panic!("no answer from {address} {when}");
    };
    // With the old rows, both prefixes lose their traffic.
    assert!(!answers(ordinary_host) && !answers(gateway_host));

    let l2vni = EvpnInstanceId::new(L2VNI).unwrap();
    let mut ip_vrfs = actor_ip_vrfs_with(local_vtep.parse().unwrap(), local_mac);
    ip_vrfs.mark_referenced_by_l2vni("vrf-test".to_string(), l2vni);
    let ordinary = ProjectedIpPrefixRoute {
        rd: "65000:100".parse().unwrap(),
        prefix: ordinary_prefix,
        next_hop: vtep,
        gateway: if vtep.is_ipv4() {
            std::net::Ipv4Addr::UNSPECIFIED.into()
        } else {
            std::net::Ipv6Addr::UNSPECIFIED.into()
        },
        esi: EthernetSegmentIdentifier::ZERO,
        ethernet_tag: EthernetTagId(0),
        l3vni: L3VNI,
        route_targets: vec!["65000:100".parse().unwrap()],
        router_mac: Some(router_mac),
    };
    let via_gateway = ProjectedIpPrefixRoute {
        prefix: gateway_prefix,
        gateway,
        router_mac: None,
        ..ordinary.clone()
    };
    let project = |routes: Vec<ProjectedIpPrefixRoute>| {
        project_ip_prefix_routes_with_overlay_index(
            &ip_vrfs,
            routes,
            [ProjectedOverlayIndexRoute {
                vni: l2vni,
                host_ip: gateway,
                mac: gateway_mac,
                next_hop: vtep,
                mobility_sequence: None,
                sticky: false,
            }],
        )
    };
    let (intent_tx, mut report_rx, shutdown, actor_join) =
        spawn_reconcile_actor(ReconcileActorConfig {
            periodic_dump: std::time::Duration::from_millis(500),
            ..ReconcileActorConfig::for_tests()
        })
        .await;

    let both = project(vec![ordinary.clone(), via_gateway]);
    intent_tx
        .send(actor_intent(1, ip_vrfs.clone(), both))
        .unwrap();
    let report = wait_for_report_generation(&mut report_rx, 1).await;
    assert!(report.failed.is_empty(), "{:?}", report.failed);
    assert_eq!(report.foreign_state_counters.replaces_blocked, 0);
    assert_answers(ordinary_host, "after the takeover");
    assert_answers(gateway_host, "after the takeover");

    // The kernel shows the VNI, and the regular check finds no difference.
    let vrf_id = IpVrfId::new(L3VNI).unwrap();
    let mut probe = LinuxDataplane::connect().await.unwrap();
    assert_eq!(
        probe
            .lookup_l3_vxlan_fdb(vrf_id, read_l3vxlan_ifindex(), gateway_mac)
            .await
            .unwrap(),
        L3VxlanFdbLookup::Owned(AdoptedL3VxlanFdbTarget::SingleDst {
            dst: Some(L3FdbDst {
                vtep,
                vni: Some(L2VNI)
            })
        })
    );
    let healthy = wait_for_report_generation(&mut report_rx, 1).await;
    assert_eq!(healthy.fdb_nhg_drift_counters.l3_fdb_repaired, 0);

    // A row without the VNI is written again.
    let mac = format_mac(gateway_mac);
    run(
        "bridge",
        &[
            "fdb",
            "replace",
            &mac,
            "dev",
            "l3vxlan-test",
            "dst",
            vtep_text,
            "self",
            "permanent",
            "extern_learn",
        ],
    );
    let mut repaired = 0;
    for _ in 0..10 {
        let report = wait_for_report_generation(&mut report_rx, 1).await;
        repaired += report.fdb_nhg_drift_counters.l3_fdb_repaired;
    }
    assert_eq!(repaired, 1);
    assert_answers(gateway_host, "after the repair");

    let neighbors = shell_capture("ip", &["neigh", "show", "dev", "l3vxlan-test"]);
    assert_neighbor_present(&neighbors, route_via, &mac);

    // Without the gateway prefix, only the rows of the ordinary one remain.
    intent_tx
        .send(actor_intent(2, ip_vrfs.clone(), project(vec![ordinary])))
        .unwrap();
    wait_for_report_generation(&mut report_rx, 2).await;
    assert_answers(ordinary_host, "after the withdrawal");
    let neighbors = shell_capture("ip", &["neigh", "show", "dev", "l3vxlan-test"]);
    assert_neighbor_absent(&neighbors, route_via);
    let fdb = shell_capture("bridge", &["fdb", "show", "dev", "l3vxlan-test"]);
    assert_fdb_absent(&fdb, &mac);

    shutdown.cancel();
    actor_join.await.unwrap();
}

/// While another VTEP has the MAC of a gateway host as its Router MAC, packets
/// go to the VTEP of the later, ordinary route of the prefix.
#[tokio::test]
async fn linux_reconcile_actor_uses_the_later_route_while_a_gateway_is_refused() {
    use rustbgpd_evpn::{EthernetSegmentIdentifier, EthernetTagId, EvpnInstanceId, ip_vrf};
    const TEST: &str = "linux_reconcile_actor_uses_the_later_route_while_a_gateway_is_refused";
    let [via, other, later] = ["10.0.0.2", "10.0.0.3", "10.0.0.4"];
    if !netns_gate() {
        eprintln!("skipping: set EVPN_LINUX_NETNS=1 to run the later route test");
        return;
    }
    let mac = |last| MacAddress::new([0x02, 0, 0, 0, 0, last]);
    if !is_inner() {
        let ns = NetnsFixture::create("later-route");
        setup_topology(&ns, TABLE_ID, L3VNI, LOCAL_VTEP, mac(1));
        let script = format!(
            "ip link add uplink type dummy; ip link set uplink up
             ip addr add 172.16.1.1 dev vrf-test
             for vtep in {via} {other} {later}; do
                ip route add $vtep dev uplink
                ip neigh add $vtep lladdr 02:00:00:00:01:01 dev uplink
             done"
        );
        ns.exec("sh", &["-ec", &script]);
        run_inner(&ns, TEST);
        return;
    }

    let vni = EvpnInstanceId::new(200).unwrap();
    let mut ip_vrfs = actor_ip_vrfs(mac(1));
    ip_vrfs.mark_referenced_by_l2vni("vrf-test".to_string(), vni);
    let ordinary = |prefix, vtep: &str, last| ip_vrf::ProjectedIpPrefixRoute {
        rd: "65000:100".parse().unwrap(),
        prefix: v4_prefix([10, prefix, 0, 0], 16),
        next_hop: vtep.parse().unwrap(),
        gateway: std::net::Ipv4Addr::UNSPECIFIED.into(),
        esi: EthernetSegmentIdentifier::ZERO,
        ethernet_tag: EthernetTagId(0),
        l3vni: L3VNI,
        route_targets: vec!["65000:100".parse().unwrap()],
        router_mac: Some(mac(last)),
    };
    let mut via_gateway = ordinary(50, via, 0x50);
    via_gateway.router_mac = None;
    via_gateway.gateway = "172.16.10.50".parse().unwrap();
    let hosts = [ip_vrf::ProjectedOverlayIndexRoute {
        vni,
        host_ip: via_gateway.gateway,
        mac: mac(0x50),
        next_hop: via_gateway.next_hop,
        mobility_sequence: None,
        sticky: false,
    }];
    let mut actor = spawn_reconcile_actor(ReconcileActorConfig::for_tests()).await;
    for (generation, refused) in [(1, true), (2, false), (3, true)] {
        let mut routes = vec![via_gateway.clone(), ordinary(50, later, 4)];
        let mut expected = vec![format!("10.50.0.1={}", if refused { later } else { via })];
        if refused {
            routes.push(ordinary(60, other, 0x50));
            expected.push(format!("10.60.0.1={other}"));
        }
        let table =
            ip_vrf::project_ip_prefix_routes_with_overlay_index(&ip_vrfs, routes, hosts.clone());
        let intent = actor_intent(generation, ip_vrfs.clone(), table);
        actor.0.send(intent).unwrap();
        wait_for_report_generation(&mut actor.1, generation).await;
        // It sends until its input ends.
        let script = include_str!("scripts/router-mac-traffic.py");
        let traffic = Command::new("sh")
            .args(["-c", "sleep 0.5 | python3 -c \"$@\"", "sh", script])
            .args(["4", "172.16.1.1"])
            .args(&expected)
            .output()
            .unwrap();
        let output = String::from_utf8(traffic.stdout).unwrap();
        println!("refused {refused}: host, right VTEP, wrong VTEP, gap: {output}");
        assert_eq!(output.lines().count(), 1 + expected.len());
        for line in output.lines().skip(1) {
            let fields: Vec<_> = line.split(' ').collect();
            assert!(fields[1].parse::<u32>().unwrap() > 100, "{line}");
            assert_eq!(fields[2], "0", "{line}");
        }
    }
    actor.2.cancel();
    actor.3.await.unwrap();
}

/// A prefix with an ESI and an ordinary one share a VTEP, and the kernel holds
/// the rows that v0.90.0 wrote for both. The new version refuses the ESI
/// prefix, so its route and its FDB row must go, and the ordinary rows stay.
#[tokio::test]
async fn linux_reconcile_actor_removes_old_rows_of_a_refused_prefix() {
    const VTEP: &str = "10.0.0.2";
    const REFUSED: &str = "10.50.0.0/16";
    const ORDINARY: &str = "198.51.100.0/24";
    if !netns_gate() {
        eprintln!("skipping: set EVPN_LINUX_NETNS=1 to run the refused prefix test");
        return;
    }
    let local_mac = MacAddress::new([0x02, 0, 0, 0, 0, 0x01]);
    let router_mac = MacAddress::new([0x02, 0, 0, 0, 0, 0x02]);
    let appliance_mac = MacAddress::new([0x02, 0, 0, 0, 0, 0x50]);
    let (router, appliance) = (format_mac(router_mac), format_mac(appliance_mac));
    if !is_inner() {
        let ns = NetnsFixture::create("actor-refused");
        setup_topology(&ns, TABLE_ID, L3VNI, LOCAL_VTEP, local_mac);
        let script = format!(
            "for prefix in {REFUSED} {ORDINARY}; do
                ip route add $prefix via {VTEP} dev l3vxlan-test onlink proto bgp table {TABLE_ID}
             done
             ip neigh add {VTEP} lladdr {appliance} dev l3vxlan-test nud permanent extern_learn protocol bgp
             for mac in {appliance} {router}; do
                bridge fdb add $mac dev l3vxlan-test dst {VTEP} self permanent extern_learn
             done"
        );
        ns.exec("sh", &["-ec", &script]);
        run_inner(
            &ns,
            "linux_reconcile_actor_removes_old_rows_of_a_refused_prefix",
        );
        return;
    }

    let vrf_id = IpVrfId::new(L3VNI).unwrap();
    let ordinary = RemoteIpPrefixEntry::single(
        v4_prefix([198, 51, 100, 0], 24),
        VTEP.parse().unwrap(),
        L3VNI,
        router_mac,
    );
    let mut refused = RemoteIpPrefixEntry::single(
        v4_prefix([10, 50, 0, 0], 16),
        VTEP.parse().unwrap(),
        L3VNI,
        appliance_mac,
    );
    refused.kind = rustbgpd_evpn::ip_vrf::RemoteIpPrefixKind::Esi;
    let mut prefixes = RemoteIpPrefixTable::new();
    prefixes.insert_resolved(vrf_id, ordinary);
    prefixes.insert_resolved(vrf_id, refused);

    let (intent_tx, mut report_rx, shutdown, actor_join) =
        spawn_reconcile_actor(ReconcileActorConfig {
            periodic_dump: std::time::Duration::from_millis(500),
            l3_adoption_reap_deferral: std::time::Duration::from_secs(2),
            ..ReconcileActorConfig::for_tests()
        })
        .await;
    intent_tx
        .send(actor_intent(1, actor_ip_vrfs(local_mac), prefixes))
        .unwrap();
    let report = wait_for_report_generation(&mut report_rx, 1).await;
    assert!(report.failed.is_empty(), "{:?}", report.failed);
    let table = TABLE_ID.to_string();
    let routes = || shell_capture("ip", &["route", "show", "table", &table]);
    // The other prefix may still arrive or go until the cleanup is due.
    assert_owned_route_present(&routes(), REFUSED, VTEP, "l3vxlan-test");

    for _ in 0..12 {
        wait_for_report_generation(&mut report_rx, 1).await;
        if !routes().contains(REFUSED) {
            break;
        }
    }
    assert_route_absent(&routes(), REFUSED);
    assert_owned_route_present(&routes(), ORDINARY, VTEP, "l3vxlan-test");
    let neighbors = shell_capture("ip", &["neigh", "show", "dev", "l3vxlan-test"]);
    assert_neighbor_present(&neighbors, VTEP, &router);
    let fdb = shell_capture("bridge", &["fdb", "show", "dev", "l3vxlan-test"]);
    assert_fdb_absent(&fdb, &appliance);
    assert_fdb_present(&fdb, &router, VTEP);

    shutdown.cancel();
    actor_join.await.unwrap();
}

#[tokio::test]
async fn linux_reconcile_actor_moves_router_macs_without_misdirected_ipv4_packets() {
    router_mac_moves(
        "linux_reconcile_actor_moves_router_macs_without_misdirected_ipv4_packets",
        false,
    )
    .await;
}

#[tokio::test]
async fn linux_reconcile_actor_moves_router_macs_without_misdirected_ipv6_packets() {
    router_mac_moves(
        "linux_reconcile_actor_moves_router_macs_without_misdirected_ipv6_packets",
        true,
    )
    .await;
}

/// Packets for each prefix leave while Router MACs go from one VTEP to
/// another, with the same daemon and with a new one. None may go to a wrong
/// VTEP.
async fn router_mac_moves(test: &str, v6: bool) {
    use std::process::Stdio;
    use std::time::Duration;

    /// (prefix, VTEP, Router MAC) of each route.
    type Routes = &'static [(u8, u8, u8)];
    // The last part of a case is what follows 300 ms later.
    const TAKEN: &str = "another program has taken the neighbor of the old VTEP";
    const CASES: [(&str, Routes, Routes, Option<Routes>); 5] = [
        (
            "the old VTEP gets a new MAC",
            &[(0, 0, 0), (1, 1, 1)],
            &[(0, 0, 2), (1, 1, 0)],
            None,
        ),
        (
            "swap",
            &[(0, 0, 0), (1, 1, 1)],
            &[(0, 0, 1), (1, 1, 0)],
            None,
        ),
        (
            "rotation",
            &[(0, 0, 0), (1, 1, 1), (2, 2, 2)],
            &[(0, 0, 1), (1, 1, 2), (2, 2, 0)],
            None,
        ),
        (
            "the old VTEP is announced later",
            &[(0, 0, 0), (1, 1, 1)],
            &[(1, 1, 0)],
            Some(&[(0, 0, 2), (1, 1, 0)]),
        ),
        (
            TAKEN,
            &[(0, 0, 0), (1, 1, 1)],
            &[(1, 1, 1)],
            Some(&[(1, 1, 0)]),
        ),
    ];

    if !netns_gate() {
        eprintln!("skipping: set EVPN_LINUX_NETNS=1 to run privileged L3 install test");
        return;
    }
    let local_mac = MacAddress::new([0x02, 0, 0, 0, 0, 0x01]);
    let vtep = |i: u8| match v6 {
        true => format!("2001:db8:ffff::{}", i + 2),
        false => format!("10.0.0.{}", i + 2),
    };
    let host = |i: u8| match v6 {
        true => format!("2001:db8:10{i}::1"),
        false => format!("10.5{i}.0.1"),
    };
    let (family, local, client) = match v6 {
        true => ("6", "2001:db8:ffff::1", "2001:db8:1::1"),
        false => ("4", LOCAL_VTEP, "172.16.1.1"),
    };
    if !is_inner() {
        let ns = NetnsFixture::create("mac-moves");
        setup_topology(&ns, TABLE_ID, L3VNI, local, local_mac);
        ns.exec("ip", &["link", "add", "uplink", "type", "dummy"]);
        ns.exec("ip", &["link", "set", "uplink", "up"]);
        ns.exec("ip", &["addr", "add", client, "dev", "vrf-test"]);
        for i in 0..3 {
            let (vtep, mac) = (vtep(i), format!("02:00:00:00:01:0{i}"));
            ns.exec("ip", &["route", "add", &vtep, "dev", "uplink"]);
            ns.exec(
                "ip",
                &["neigh", "add", &vtep, "lladdr", &mac, "dev", "uplink"],
            );
        }
        run_inner(&ns, test);
        return;
    }

    let ip_vrfs = actor_ip_vrfs_with(local.parse().unwrap(), local_mac);
    let intent = |generation, routes: Routes| {
        let mut table = RemoteIpPrefixTable::new();
        for &(prefix, at, mac) in routes {
            let prefix = match host(prefix).parse().unwrap() {
                IpAddr::V4(ip) => rustbgpd_evpn::EvpnIpPrefixValue::V4(Ipv4Prefix::new(ip, 32)),
                IpAddr::V6(ip) => {
                    rustbgpd_evpn::EvpnIpPrefixValue::V6(rustbgpd_evpn::Ipv6Prefix::new(ip, 128))
                }
            };
            let mac = MacAddress::new([0x02, 0, 0, 0, 0, 0x50 + mac]);
            let entry = RemoteIpPrefixEntry::single(prefix, vtep(at).parse().unwrap(), L3VNI, mac);
            table.insert_resolved(IpVrfId::new(L3VNI).unwrap(), entry);
        }
        actor_intent(generation, ip_vrfs.clone(), table)
    };
    for restart in [false, true] {
        for (name, before, after, later) in CASES {
            let context = format!("{name}, restart {restart}");
            let mut actor = spawn_reconcile_actor(ReconcileActorConfig::for_tests()).await;
            actor.0.send(intent(1, before)).unwrap();
            wait_for_report_generation(&mut actor.1, 1).await;
            let script = include_str!("scripts/router-mac-traffic.py");
            let mut traffic = Command::new("python3")
                .args(["-c", script, family, client])
                .args(
                    before
                        .iter()
                        .map(|&(p, v, _)| format!("{}={}", host(p), vtep(v))),
                )
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .unwrap();
            let mut out = BufReader::new(traffic.stdout.take().unwrap()).lines();
            assert_eq!(out.next().unwrap().unwrap(), "ready");
            tokio::time::sleep(Duration::from_millis(100)).await;
            if restart {
                actor.3.abort();
                assert!(actor.3.await.unwrap_err().is_cancelled());
                actor = spawn_reconcile_actor(ReconcileActorConfig::for_tests()).await;
            }
            for (generation, routes) in [(2, Some(after)), (3, later)] {
                let Some(routes) = routes else { continue };
                if generation == 3 {
                    tokio::time::sleep(Duration::from_millis(300)).await;
                    if name == TAKEN {
                        let (old, mac) = (vtep(0), "02:00:00:00:00:50");
                        let args = ["neigh", "replace", &old, "lladdr", mac];
                        run("ip", &[&args[..], &["dev", "l3vxlan-test"]].concat());
                    }
                }
                actor.0.send(intent(generation, routes)).unwrap();
                wait_for_report_generation(&mut actor.1, generation).await;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
            drop(traffic.stdin.take());
            for _ in before {
                let line = out.next().unwrap().unwrap();
                println!("{context}: host, right VTEP, wrong VTEP, longest gap in ms: {line}");
                let fields: Vec<_> = line.split(' ').collect();
                assert!(fields[1].parse::<u32>().unwrap() > 100, "{context}: {line}");
                assert_eq!(fields[2], "0", "{context}: {line}");
            }
            assert!(traffic.wait().unwrap().success());
            actor.2.cancel();
            actor.3.await.unwrap();
            if name == TAKEN {
                run("ip", &["neigh", "del", &vtep(0), "dev", "l3vxlan-test"]);
            }
        }
    }
}
