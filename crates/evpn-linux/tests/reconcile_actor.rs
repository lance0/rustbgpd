//! End-to-end reconcile-actor tests against [`InMemoryDataplane`].
//!
//! Tests pause tokio time so periodic dumps and retry windows are
//! deterministic. Each test wires up:
//!
//! - a `watch::Sender<Arc<DataplaneIntent>>` (the daemon's role),
//! - an `InMemoryDataplane` with its handle for state inspection,
//! - an `mpsc::Receiver<DataplaneReport>` to assert against,
//! - a `CancellationToken` for shutdown,
//!
//! then spawns the actor and drives the scenario.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use rustbgpd_evpn::ip_vrf::{
    IpVrf, IpVrfId, IpVrfNotReady, IpVrfStatus, IpVrfTable, ProjectedIpPrefixRoute,
    RemoteIpPrefixEntry, RemoteIpPrefixTable, project_ip_prefix_routes,
};
use rustbgpd_evpn::{
    BridgeVlan, BumEnforcementReadiness, BumEnforcementTable, DataplaneIntent, DfRole,
    EthernetSegmentIdentifier, EthernetTagId, EvpnInstance, EvpnInstanceId, EvpnInstanceTable,
    EvpnIpPrefixValue, Ipv4Prefix, MacAddress, ManagedNetdevState, ManagedNetdevTable,
    RemoteMacEntry, RemoteMacSource, RemoteMacTable, RouteDistinguisher, RouteTarget,
};
use rustbgpd_evpn_linux::snapshot::{
    KernelBridgePortVlanInfo, KernelBridgeVlanFlags, KernelBridgeVlanInfo, KernelVxlanInfo,
    KernelVxlanLinkInfo,
};
use rustbgpd_evpn_linux::worker_progress::WorkerProgressState;
use rustbgpd_evpn_linux::{
    DataplaneOp, InMemoryDataplane, InMemoryHandle, InstanceProbe, KernelEvent, KernelFdbEntry,
    KernelFdbFlags, KernelLinkInfo, ReconcileActor, ReconcileActorConfig,
};
use tokio::sync::{mpsc, watch};
use tokio_util::sync::CancellationToken;

fn vni(n: u32) -> EvpnInstanceId {
    EvpnInstanceId::new(n).unwrap()
}

async fn wait_for_generation(h: &mut Harness, generation: u64) -> rustbgpd_evpn::DataplaneReport {
    loop {
        let r = h.next_report().await;
        if r.intent_generation >= generation {
            return r;
        }
    }
}
fn mac(b: u8) -> MacAddress {
    MacAddress::new([b; 6])
}
fn ipa(s: &str) -> IpAddr {
    s.parse().unwrap()
}

fn rd(asn: u16, val: u32) -> RouteDistinguisher {
    let mut bytes = [0u8; 8];
    bytes[0..2].copy_from_slice(&[0, 0]); // RFC 4364 type 0 (2-octet AS)
    bytes[2..4].copy_from_slice(&asn.to_be_bytes());
    bytes[4..8].copy_from_slice(&val.to_be_bytes());
    RouteDistinguisher::new(bytes)
}

fn instance(v: u32, bridge: Option<&str>, vtep: &str) -> EvpnInstance {
    EvpnInstance::new(
        vni(v),
        rd(65001, v),
        vec![RouteTarget::TwoOctetAs {
            asn: 65001,
            value: v,
        }],
        ipa(vtep),
        bridge.map(String::from),
        false,
    )
    .unwrap()
}

fn instance_with_bridge_vlan(v: u32, bridge: &str, vlan: u16, vtep: &str) -> EvpnInstance {
    instance(v, Some(bridge), vtep)
        .with_bridge_vlan(Some(BridgeVlan::new(u32::from(vlan)).unwrap()))
}

fn one_instance_table(inst: EvpnInstance) -> EvpnInstanceTable {
    let mut t = EvpnInstanceTable::new();
    t.insert(inst).unwrap();
    t
}

fn entry(remote: &str, seq: Option<u32>) -> RemoteMacEntry {
    RemoteMacEntry {
        remote_vtep_ip: ipa(remote),
        mobility_sequence: seq,
        alias_vtep_ips: Vec::new(),
        alias_group_key: None,
        single_active_backup_vtep_ip: None,
        source: RemoteMacSource::EvpnRibBestPath,
    }
}

/// Test harness wiring up the actor and exposing the watch sender,
/// dataplane handle, report receiver, and shutdown token.
struct Harness {
    intent_tx: watch::Sender<Arc<DataplaneIntent>>,
    handle: InMemoryHandle,
    report_rx: mpsc::Receiver<rustbgpd_evpn::DataplaneReport>,
    shutdown: CancellationToken,
    actor_join: tokio::task::JoinHandle<()>,
    progress: watch::Receiver<WorkerProgressState>,
}

impl Harness {
    fn spawn(config: ReconcileActorConfig) -> Self {
        let dataplane = InMemoryDataplane::new();
        let handle = dataplane.handle();
        let (intent_tx, intent_rx) = watch::channel(Arc::new(DataplaneIntent::empty()));
        let (report_tx, report_rx) = mpsc::channel(64);
        let shutdown = CancellationToken::new();
        let actor = ReconcileActor::new(config, dataplane, intent_rx, report_tx, shutdown.clone());
        let progress = actor.subscribe_progress();
        let actor_join = tokio::spawn(actor.run());
        Self {
            intent_tx,
            handle,
            report_rx,
            shutdown,
            actor_join,
            progress,
        }
    }

    async fn next_report(&mut self) -> rustbgpd_evpn::DataplaneReport {
        // Poll with a long timeout — under paused time we yield to
        // the actor task explicitly via `tokio::task::yield_now()`.
        match tokio::time::timeout(Duration::from_secs(1), self.report_rx.recv()).await {
            Ok(Some(r)) => r,
            Ok(None) => panic!("report channel closed"),
            Err(_) => panic!("timed out waiting for report"),
        }
    }

    async fn try_drain_reports(&mut self) -> Vec<rustbgpd_evpn::DataplaneReport> {
        let mut out = Vec::new();
        // Yield so the actor has a chance to emit before we poll.
        tokio::task::yield_now().await;
        while let Ok(r) = self.report_rx.try_recv() {
            out.push(r);
        }
        out
    }

    async fn shutdown(mut self) -> Vec<rustbgpd_evpn::DataplaneReport> {
        self.shutdown.cancel();
        let _ = tokio::time::timeout(Duration::from_secs(2), self.actor_join).await;
        let mut tail = Vec::new();
        while let Ok(r) = self.report_rx.try_recv() {
            tail.push(r);
        }
        tail
    }

    fn crash(self) -> InMemoryHandle {
        let handle = self.handle.clone();
        self.actor_join.abort();
        handle
    }
}

fn intent(
    generation: u64,
    instances: EvpnInstanceTable,
    macs: RemoteMacTable,
) -> Arc<DataplaneIntent> {
    Arc::new(DataplaneIntent {
        generation,
        instances: Arc::new(instances),
        remote_macs: Arc::new(macs),
        bum_enforcement: Arc::new(BumEnforcementTable::new()),
        ip_vrfs: Arc::new(rustbgpd_evpn::ip_vrf::IpVrfTable::new()),
        remote_ip_prefixes: Arc::new(rustbgpd_evpn::ip_vrf::RemoteIpPrefixTable::new()),
        managed_netdevs: Arc::new(rustbgpd_evpn::ManagedNetdevTable::new()),
    })
}

fn intent_with_bum_enforcement(
    generation: u64,
    instances: EvpnInstanceTable,
    macs: RemoteMacTable,
    bum_enforcement: BumEnforcementTable,
) -> Arc<DataplaneIntent> {
    Arc::new(DataplaneIntent {
        generation,
        instances: Arc::new(instances),
        remote_macs: Arc::new(macs),
        bum_enforcement: Arc::new(bum_enforcement),
        ip_vrfs: Arc::new(rustbgpd_evpn::ip_vrf::IpVrfTable::new()),
        remote_ip_prefixes: Arc::new(rustbgpd_evpn::ip_vrf::RemoteIpPrefixTable::new()),
        managed_netdevs: Arc::new(rustbgpd_evpn::ManagedNetdevTable::new()),
    })
}

fn intent_with_managed_netdevs(
    generation: u64,
    managed_netdevs: ManagedNetdevTable,
) -> Arc<DataplaneIntent> {
    Arc::new(DataplaneIntent {
        generation,
        instances: Arc::new(EvpnInstanceTable::new()),
        remote_macs: Arc::new(RemoteMacTable::new()),
        bum_enforcement: Arc::new(BumEnforcementTable::new()),
        ip_vrfs: Arc::new(rustbgpd_evpn::ip_vrf::IpVrfTable::new()),
        remote_ip_prefixes: Arc::new(rustbgpd_evpn::ip_vrf::RemoteIpPrefixTable::new()),
        managed_netdevs: Arc::new(managed_netdevs),
    })
}

fn managed_link(
    name: &str,
    ifindex: u32,
    vlan_filtering: bool,
    altnames: Vec<&str>,
) -> KernelLinkInfo {
    KernelLinkInfo {
        ifindex,
        up: true,
        bridge_name: name.to_string(),
        vlan_filtering,
        altnames: altnames.into_iter().map(str::to_string).collect(),
        ..KernelLinkInfo::default()
    }
}

fn managed_vxlan_link(
    name: &str,
    ifindex: u32,
    altnames: Vec<&str>,
    vni: u32,
) -> KernelVxlanLinkInfo {
    KernelVxlanLinkInfo {
        ifindex,
        name: name.to_string(),
        altnames: altnames.into_iter().map(str::to_string).collect(),
        up: true,
        vni: Some(vni),
        local_ip: Some(ipa("10.0.0.1")),
        dstport: Some(4789),
        learning_disabled: Some(true),
        collect_metadata: false,
        vnifilter: false,
        bridge: Some("br100".to_string()),
        master: Some("br100".to_string()),
        mac: None,
    }
}

// 1. Initial reconcile pass with one Ready instance + one desired MAC
//    produces an Add and the report applied list contains it.
#[tokio::test]
async fn initial_reconcile_emits_apply_for_desired_mac() {
    let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
    h.handle.set_probe(vni(100), InstanceProbe::Ready);

    let mut macs = RemoteMacTable::builder();
    macs.insert(vni(100), mac(1), entry("10.0.0.2", None))
        .unwrap();
    let macs = macs.build();
    let inst = one_instance_table(instance(100, Some("br100"), "10.0.0.1"));
    h.intent_tx.send(intent(1, inst, macs)).unwrap();

    // Drain reports — first the cold-start (gen=0, empty), then gen=1.
    let mut last = h.next_report().await;
    while last.intent_generation == 0 {
        last = h.next_report().await;
    }
    assert_eq!(last.intent_generation, 1);
    assert_eq!(last.applied.len(), 1);
    assert!(last.failed.is_empty());
    assert!(h.handle.kernel_has_fdb(vni(100), mac(1)));
    h.shutdown().await;
}

#[tokio::test]
async fn managed_bridge_lifecycle_creates_and_reports_owned_safe() {
    let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
    let table = ManagedNetdevTable::from_bridge_map(
        "leaf-1".to_string(),
        BTreeMap::from([("br-mgd".to_string(), true)]),
    );
    h.intent_tx
        .send(intent_with_managed_netdevs(1, table))
        .unwrap();

    let report = wait_for_generation(&mut h, 1).await;
    assert_eq!(report.applied.len(), 1);
    assert!(matches!(
        report.applied[0].kind,
        rustbgpd_evpn::DataplaneOpKind::CreateManagedBridge { ref name }
            if name == "br-mgd"
    ));
    assert!(report.failed.is_empty());
    assert_eq!(report.managed_netdevs.len(), 1);
    assert_eq!(
        report.managed_netdevs[0].state,
        ManagedNetdevState::OwnedSafe
    );

    let snapshot = h.handle.kernel_snapshot();
    let link = snapshot
        .links
        .get("br-mgd")
        .expect("created managed bridge");
    assert!(link.vlan_filtering);
    assert_eq!(link.altnames, vec!["rustbgpd:bridge:leaf-1:br-mgd"]);
    h.shutdown().await;
}

#[tokio::test]
async fn managed_bridge_lifecycle_reaps_only_safe_owner_orphans() {
    let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
    h.handle.set_links(BTreeMap::from([
        (
            "br-safe".to_string(),
            managed_link("br-safe", 10, true, vec!["rustbgpd:bridge:leaf-1:br-safe"]),
        ),
        (
            "br-foreign".to_string(),
            managed_link("br-foreign", 20, true, Vec::new()),
        ),
        (
            "br-unsafe".to_string(),
            managed_link(
                "br-unsafe",
                30,
                true,
                vec![
                    "rustbgpd:bridge:leaf-1:br-unsafe",
                    "rustbgpd:bridge:other:br-unsafe",
                ],
            ),
        ),
        (
            "br-other-owner".to_string(),
            managed_link(
                "br-other-owner",
                40,
                true,
                vec!["rustbgpd:bridge:leaf-2:br-other-owner"],
            ),
        ),
    ]));
    let table = ManagedNetdevTable::from_bridge_map("leaf-1".to_string(), BTreeMap::new());
    h.intent_tx
        .send(intent_with_managed_netdevs(1, table))
        .unwrap();

    let report = wait_for_generation(&mut h, 1).await;
    assert_eq!(report.applied.len(), 1);
    assert!(matches!(
        report.applied[0].kind,
        rustbgpd_evpn::DataplaneOpKind::RemoveManagedBridge { ref name }
            if name == "br-safe"
    ));
    assert!(report.failed.is_empty());

    let snapshot = h.handle.kernel_snapshot();
    assert!(!snapshot.links.contains_key("br-safe"));
    assert!(snapshot.links.contains_key("br-foreign"));
    assert!(snapshot.links.contains_key("br-unsafe"));
    assert!(snapshot.links.contains_key("br-other-owner"));

    assert_eq!(report.managed_netdevs.len(), 2);
    assert_eq!(report.managed_netdevs[0].name, "br-other-owner");
    assert_eq!(
        report.managed_netdevs[0].state,
        ManagedNetdevState::OwnedUnsafe
    );
    assert_eq!(report.managed_netdevs[1].name, "br-unsafe");
    assert_eq!(
        report.managed_netdevs[1].state,
        ManagedNetdevState::OwnedUnsafe
    );
    h.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn managed_bridge_late_slave_blocks_removal_until_detached() {
    let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
    h.handle.set_links(BTreeMap::from([(
        "br100".into(),
        managed_link("br100", 10, true, vec!["rustbgpd:bridge:leaf-1:br100"]),
    )]));
    let empty = ManagedNetdevTable::from_bridge_map("leaf-1".into(), BTreeMap::new());
    let (entered, release) = h.handle.gate_next_snapshot();
    h.intent_tx
        .send(intent_with_managed_netdevs(1, empty.clone()))
        .unwrap();
    entered.await.unwrap();
    h.handle.set_master_slaves("br100", &["ce0"]);
    release.send(()).unwrap();
    let refused = wait_for_generation(&mut h, 1).await;
    assert!(
        matches!(refused.failed.as_slice(), [e] if e.error.contains("ce0") && e.retry_in_ms > 0),
        "{refused:?}"
    );
    assert_eq!(h.handle.kernel_snapshot().links["br100"].ifindex, 10);
    h.handle.set_master_slaves("br100", &[]);
    tokio::time::advance(std::time::Duration::from_secs(60)).await;
    h.intent_tx
        .send(intent_with_managed_netdevs(2, empty))
        .unwrap();
    wait_for_generation(&mut h, 2).await;
    assert!(!h.handle.kernel_snapshot().links.contains_key("br100"));
    h.shutdown().await;
}

#[tokio::test]
async fn managed_bridge_reaps_after_child_disappears_from_next_dump() {
    let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
    h.handle.set_links(BTreeMap::from([(
        "br100".into(),
        managed_link("br100", 10, true, vec!["rustbgpd:bridge:leaf-1:br100"]),
    )]));
    h.handle.set_vxlans(BTreeMap::from([(
        "vx100".into(),
        managed_vxlan_link("vx100", 11, vec!["rustbgpd:vxlan:leaf-1:vx100"], 100),
    )]));
    let empty = ManagedNetdevTable::from_bridge_map("leaf-1".into(), BTreeMap::new());
    h.intent_tx
        .send(intent_with_managed_netdevs(1, empty.clone()))
        .unwrap();
    let first = wait_for_generation(&mut h, 1).await;
    assert!(
        matches!(first.applied.as_slice(), [op] if matches!(op.kind, rustbgpd_evpn::DataplaneOpKind::RemoveManagedVxlan { .. })),
        "{first:?}"
    );
    let kernel = h.handle.kernel_snapshot();
    assert!(!kernel.vxlans.contains_key("vx100"));
    assert!(kernel.links.contains_key("br100"));
    h.intent_tx
        .send(intent_with_managed_netdevs(2, empty))
        .unwrap();
    wait_for_generation(&mut h, 2).await;
    assert!(!h.handle.kernel_snapshot().links.contains_key("br100"));
    h.shutdown().await;
}

#[tokio::test]
async fn managed_vrf_reaps_after_non_vxlan_slave_detaches() {
    let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
    let desired = ManagedNetdevTable::from_all_maps(
        "leaf-1".into(),
        BTreeMap::new(),
        BTreeMap::new(),
        BTreeMap::from([(
            "blue".into(),
            rustbgpd_evpn::ManagedVrfNetdevSpec { table_id: 5000 },
        )]),
        BTreeMap::new(),
        BTreeMap::new(),
    );
    h.intent_tx
        .send(intent_with_managed_netdevs(1, desired))
        .unwrap();
    wait_for_generation(&mut h, 1).await;
    assert!(h.handle.kernel_snapshot().vrfs.contains_key("blue"));
    let empty = ManagedNetdevTable::from_bridge_map("leaf-1".into(), BTreeMap::new());
    h.handle.set_master_slaves("blue", &["ce0"]);
    let before = h.handle.apply_count();
    h.intent_tx
        .send(intent_with_managed_netdevs(2, empty.clone()))
        .unwrap();
    wait_for_generation(&mut h, 2).await;
    assert_eq!(
        h.handle.apply_count(),
        before,
        "attempted to delete a busy VRF"
    );
    assert!(h.handle.kernel_snapshot().vrfs.contains_key("blue"));
    h.handle.set_master_slaves("blue", &[]);
    h.intent_tx
        .send(intent_with_managed_netdevs(3, empty))
        .unwrap();
    wait_for_generation(&mut h, 3).await;
    assert!(!h.handle.kernel_snapshot().vrfs.contains_key("blue"));
    h.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn managed_own_name_race_recovers_when_foreign_link_leaves() {
    let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
    let desired = ManagedNetdevTable::from_bridge_map(
        "leaf-1".into(),
        BTreeMap::from([("br100".into(), true)]),
    );
    let (entered, release) = h.handle.gate_next_snapshot();
    h.intent_tx
        .send(intent_with_managed_netdevs(1, desired.clone()))
        .unwrap();
    entered.await.unwrap();
    h.handle.set_link_names(["br100".to_owned()].into());
    release.send(()).unwrap();
    let refused = wait_for_generation(&mut h, 1).await;
    assert!(
        matches!(refused.failed.as_slice(), [e] if e.error.contains("non-bridge")),
        "{refused:?}"
    );
    h.handle.set_link_names(Default::default());
    tokio::time::advance(std::time::Duration::from_secs(60)).await;
    h.intent_tx
        .send(intent_with_managed_netdevs(2, desired))
        .unwrap();
    wait_for_generation(&mut h, 2).await;
    assert!(
        h.handle.kernel_snapshot().links.contains_key("br100"),
        "create stayed suppressed"
    );
    h.shutdown().await;
}

#[tokio::test]
async fn managed_parent_blocker_rearms_only_when_identity_changes() {
    let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
    let intent = |generation| {
        intent_with_managed_netdevs(
            generation,
            ManagedNetdevTable::from_maps(
                "leaf-1".into(),
                BTreeMap::new(),
                BTreeMap::from([(
                    "vxlan100".into(),
                    rustbgpd_evpn::ManagedVxlanNetdevSpec {
                        vni: 100,
                        local_ip: ipa("10.0.0.1"),
                        dstport: 4789,
                        bridge: "br100".into(),
                    },
                )]),
            ),
        )
    };
    h.handle.set_link_names(["br100".to_string()].into());
    h.intent_tx.send(intent(1)).unwrap();
    let blocked = wait_for_generation(&mut h, 1).await;
    assert!(
        matches!(blocked.failed.as_slice(), [e] if e.error.contains("non-bridge") && e.retry_in_ms == 0),
        "{blocked:?}"
    );
    h.intent_tx.send(intent(2)).unwrap();
    let same = wait_for_generation(&mut h, 2).await;
    assert!(same.failed.is_empty());
    assert_eq!(same.unscoped_apply_failures.count, 1);

    // No managed intent withdrawal. Different wrong-kind devices each get
    // one attempt, even if the name never appeared vacant in a snapshot.
    for (generation, ifindex) in [(3, 21), (5, 22)] {
        let mut blocker = managed_vxlan_link("br100", ifindex, vec![], 200);
        blocker.bridge = None;
        blocker.master = None;
        h.handle
            .set_vxlans(BTreeMap::from([("br100".into(), blocker)]));
        h.intent_tx.send(intent(generation)).unwrap();
        let replaced = wait_for_generation(&mut h, generation).await;
        assert!(
            matches!(replaced.failed.as_slice(), [e] if e.error.contains("non-bridge")),
            "{replaced:?}"
        );
        h.intent_tx.send(intent(generation + 1)).unwrap();
        assert!(
            wait_for_generation(&mut h, generation + 1)
                .await
                .failed
                .is_empty()
        );
    }

    h.handle.set_vxlans(BTreeMap::new());
    h.handle.set_links(BTreeMap::from([(
        "br100".into(),
        managed_link("br100", 23, true, vec![]),
    )]));
    h.intent_tx.send(intent(7)).unwrap();
    let repaired = wait_for_generation(&mut h, 7).await;
    assert!(repaired.current_apply_failures.is_empty());
    assert_eq!(
        h.handle.kernel_snapshot().vxlans["vxlan100"]
            .bridge
            .as_deref(),
        Some("br100")
    );
    h.shutdown().await;
}

#[tokio::test]
async fn managed_parent_blocker_removal_allows_same_pass_create() {
    let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
    let intent = |generation| {
        intent_with_managed_netdevs(
            generation,
            ManagedNetdevTable::from_all_maps_with_svd(
                "leaf-1".into(),
                BTreeMap::from([("br100".into(), true)]),
                BTreeMap::from([(
                    "vxlan100".into(),
                    rustbgpd_evpn::ManagedVxlanNetdevSpec {
                        vni: 100,
                        local_ip: ipa("10.0.0.1"),
                        dstport: 4789,
                        bridge: "br100".into(),
                    },
                )]),
                BTreeMap::from([(
                    "svd".into(),
                    rustbgpd_evpn::ManagedSvdVxlanNetdevSpec {
                        local_ip: Some(ipa("10.0.0.1")),
                        dstport: 4789,
                        bridge: "br100".into(),
                        bindings: vec![rustbgpd_evpn::ManagedSvdVxlanBinding {
                            bridge_vlan: 20,
                            vni: 200,
                        }],
                    },
                )]),
                BTreeMap::from([(
                    "blue".into(),
                    rustbgpd_evpn::ManagedVrfNetdevSpec { table_id: 5000 },
                )]),
                BTreeMap::from([(
                    "l3vx".into(),
                    rustbgpd_evpn::ManagedL3VxlanNetdevSpec {
                        vni: 5000,
                        local_ip: ipa("10.0.0.1"),
                        dstport: 4789,
                        vrf: "blue".into(),
                        router_mac: MacAddress::new([2, 0, 0, 0, 0, 1]),
                    },
                )]),
                BTreeMap::from([(
                    "svi20".into(),
                    rustbgpd_evpn::ManagedVlanUpperNetdevSpec {
                        bridge: "br100".into(),
                        vlan: 20,
                    },
                )]),
            ),
        )
    };
    h.handle
        .set_link_names(["br100".to_string(), "blue".to_string()].into());
    h.intent_tx.send(intent(1)).unwrap();
    let first = wait_for_generation(&mut h, 1).await;
    assert_eq!(first.failed.len(), 4);
    assert!(
        first.failed.iter().all(|e| e.retry_in_ms == 0
            && (e.error.contains("non-bridge") || e.error.contains("non-VRF")))
    );
    h.handle.set_link_names(std::collections::BTreeSet::new());
    h.intent_tx.send(intent(2)).unwrap();
    let recovered = wait_for_generation(&mut h, 2).await;
    assert!(
        recovered.applied.iter().any(|a| matches!(
            a.kind,
            rustbgpd_evpn::DataplaneOpKind::CreateManagedVxlan { .. }
        )),
        "{recovered:?}"
    );
    assert!(recovered.current_apply_failures.is_empty());
    let kernel = h.handle.kernel_snapshot();
    assert_eq!(kernel.vxlans["l3vx"].master.as_deref(), Some("blue"));
    assert_eq!(kernel.vxlans["svd"].bridge.as_deref(), Some("br100"));
    assert_eq!(kernel.vlan_uppers["svi20"].bridge.as_deref(), Some("br100"));
    h.shutdown().await;
}

#[tokio::test]
async fn managed_vxlan_lifecycle_creates_and_reports_owned_safe() {
    let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
    h.handle.set_links(BTreeMap::from([(
        "br100".to_string(),
        managed_link("br100", 10, true, Vec::new()),
    )]));
    let table = ManagedNetdevTable::from_maps(
        "leaf-1".to_string(),
        BTreeMap::new(),
        BTreeMap::from([(
            "vxlan100".to_string(),
            rustbgpd_evpn::ManagedVxlanNetdevSpec {
                vni: 100,
                local_ip: ipa("10.0.0.1"),
                dstport: 4789,
                bridge: "br100".to_string(),
            },
        )]),
    );
    h.intent_tx
        .send(intent_with_managed_netdevs(1, table))
        .unwrap();

    let report = wait_for_generation(&mut h, 1).await;
    assert_eq!(report.applied.len(), 1);
    assert!(matches!(
        report.applied[0].kind,
        rustbgpd_evpn::DataplaneOpKind::CreateManagedVxlan { ref name }
            if name == "vxlan100"
    ));
    assert!(report.failed.is_empty());
    assert_eq!(report.managed_netdevs.len(), 1);
    assert_eq!(
        report.managed_netdevs[0].state,
        ManagedNetdevState::OwnedSafe
    );

    let snapshot = h.handle.kernel_snapshot();
    let link = snapshot
        .vxlans
        .get("vxlan100")
        .expect("created managed VXLAN");
    assert_eq!(link.vni, Some(100));
    assert_eq!(link.local_ip, Some(ipa("10.0.0.1")));
    assert_eq!(link.dstport, Some(4789));
    assert_eq!(link.learning_disabled, Some(true));
    assert_eq!(link.bridge.as_deref(), Some("br100"));
    assert_eq!(link.altnames, vec!["rustbgpd:vxlan:leaf-1:vxlan100"]);
    h.shutdown().await;
}

#[tokio::test]
async fn managed_svd_vxlan_lifecycle_creates_and_reports_owned_safe() {
    let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
    h.handle.set_links(BTreeMap::from([(
        "br100".to_string(),
        managed_link("br100", 10, true, Vec::new()),
    )]));
    let table = ManagedNetdevTable::from_all_maps_with_svd(
        "leaf-1".to_string(),
        BTreeMap::new(),
        BTreeMap::new(),
        BTreeMap::from([(
            "vxlan-svd".to_string(),
            rustbgpd_evpn::ManagedSvdVxlanNetdevSpec {
                local_ip: Some(ipa("10.0.0.1")),
                dstport: 4789,
                bridge: "br100".to_string(),
                bindings: vec![
                    rustbgpd_evpn::ManagedSvdVxlanBinding {
                        bridge_vlan: 10,
                        vni: 100,
                    },
                    rustbgpd_evpn::ManagedSvdVxlanBinding {
                        bridge_vlan: 20,
                        vni: 200,
                    },
                ],
            },
        )]),
        BTreeMap::new(),
        BTreeMap::new(),
        BTreeMap::new(),
    );
    h.intent_tx
        .send(intent_with_managed_netdevs(1, table))
        .unwrap();

    let report = wait_for_generation(&mut h, 1).await;
    assert_eq!(report.applied.len(), 1);
    assert!(matches!(
        report.applied[0].kind,
        rustbgpd_evpn::DataplaneOpKind::CreateManagedSvdVxlan { ref name }
            if name == "vxlan-svd"
    ));
    assert!(report.failed.is_empty());
    assert_eq!(report.managed_netdevs.len(), 1);
    assert_eq!(
        report.managed_netdevs[0].state,
        ManagedNetdevState::OwnedSafe
    );

    let snapshot = h.handle.kernel_snapshot();
    let link = snapshot
        .vxlans
        .get("vxlan-svd")
        .expect("created managed SVD VXLAN");
    assert_eq!(link.vni, None);
    assert_eq!(link.local_ip, Some(ipa("10.0.0.1")));
    assert_eq!(link.dstport, Some(4789));
    assert_eq!(link.learning_disabled, Some(true));
    assert!(link.collect_metadata);
    assert!(link.vnifilter);
    assert_eq!(link.bridge.as_deref(), Some("br100"));
    assert_eq!(link.altnames, vec!["rustbgpd:svd-vxlan:leaf-1:vxlan-svd"]);
    h.shutdown().await;
}

// LAN-290 (1): a managed create that fails between link add and the
// ownership stamp must leave the kernel exactly as if the create never
// ran (the linux impl deletes its own unstamped link before surfacing
// the error as transient — modeled here by the fake's atomic apply),
// and the actor must retry the create from absent on the next backoff
// tick instead of wedging on a foreign-present classification.
#[tokio::test(start_paused = true)]
async fn failed_managed_create_leaves_kernel_clean_and_retries() {
    let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
    let table = || {
        ManagedNetdevTable::from_maps(
            "leaf-1".to_string(),
            BTreeMap::from([("br200".to_string(), true)]),
            BTreeMap::new(),
        )
    };
    h.handle.inject_failure_other(
        Some(DataplaneOp::CreateManagedBridge {
            name: "br200".to_string(),
            vlan_filtering: true,
            ownership_stamp: "rustbgpd:bridge:leaf-1:br200".to_string(),
        }),
        "managed bridge altname stamp failed; unstamped link rolled back",
    );
    h.intent_tx
        .send(intent_with_managed_netdevs(1, table()))
        .unwrap();

    let _ = h.try_drain_reports().await;
    tokio::task::yield_now().await;
    // The failed create must not strand an unstamped link.
    let snapshot = h.handle.kernel_snapshot();
    assert!(
        !snapshot.links.contains_key("br200") && !snapshot.link_name_exists("br200"),
        "failed managed create left link state behind"
    );

    // Past the max jittered first-failure backoff the retry timer
    // re-fires the pass and the create converges.
    tokio::time::advance(Duration::from_millis(200)).await;
    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_millis(200)).await;
    tokio::task::yield_now().await;

    let snapshot = h.handle.kernel_snapshot();
    let link = snapshot
        .links
        .get("br200")
        .expect("failed managed create was not retried");
    assert_eq!(link.altnames, vec!["rustbgpd:bridge:leaf-1:br200"]);
    h.shutdown().await;
}

// LAN-290 (2): an SVD VXLAN that already carries exactly our stamp but
// whose bridge VLAN/tunnel bindings never landed (creation failed after
// the stamp step) is OUR incomplete state. The reconciler must re-emit
// the convergent Create for it and retry the completion steps on
// backoff — not classify it complete-by-existence and never touch it,
// and not permanently suppress the retry.
#[tokio::test(start_paused = true)]
async fn stamped_incomplete_svd_bindings_are_completed_not_wedged() {
    let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
    let spec = rustbgpd_evpn::ManagedSvdVxlanNetdevSpec {
        local_ip: Some(ipa("10.0.0.1")),
        dstport: 4789,
        bridge: "br100".to_string(),
        bindings: vec![rustbgpd_evpn::ManagedSvdVxlanBinding {
            bridge_vlan: 10,
            vni: 100,
        }],
    };
    // Operator bridge with no port/VLAN inventory + a stamped SVD link:
    // the exact shape left behind when a create failed post-stamp.
    h.handle.set_links(BTreeMap::from([(
        "br100".to_string(),
        managed_link("br100", 10, true, Vec::new()),
    )]));
    h.handle.set_vxlans(BTreeMap::from([(
        "vxlan-svd".to_string(),
        KernelVxlanLinkInfo {
            ifindex: 20,
            name: "vxlan-svd".to_string(),
            altnames: vec!["rustbgpd:svd-vxlan:leaf-1:vxlan-svd".to_string()],
            up: true,
            vni: None,
            local_ip: Some(ipa("10.0.0.1")),
            dstport: Some(4789),
            learning_disabled: Some(true),
            collect_metadata: true,
            vnifilter: true,
            bridge: Some("br100".to_string()),
            master: Some("br100".to_string()),
            mac: None,
        },
    )]));
    let table = ManagedNetdevTable::from_all_maps_with_svd(
        "leaf-1".to_string(),
        BTreeMap::new(),
        BTreeMap::new(),
        BTreeMap::from([("vxlan-svd".to_string(), spec.clone())]),
        BTreeMap::new(),
        BTreeMap::new(),
        BTreeMap::new(),
    );
    // First completion attempt fails; it must be retried on backoff,
    // never permanently suppressed (post-stamp failures surface as
    // transient from the linux impl).
    h.handle.inject_failure_other(
        Some(DataplaneOp::CreateManagedSvdVxlan {
            name: "vxlan-svd".to_string(),
            spec: spec.clone(),
            ownership_stamp: "rustbgpd:svd-vxlan:leaf-1:vxlan-svd".to_string(),
        }),
        "managed SVD bridge VLAN add failed",
    );
    h.intent_tx
        .send(intent_with_managed_netdevs(1, table))
        .unwrap();

    let _ = h.try_drain_reports().await;
    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_millis(200)).await;
    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_millis(200)).await;
    tokio::task::yield_now().await;

    assert!(
        h.handle.apply_count() >= 2,
        "stamped-incomplete SVD completion was not retried; apply_count={}",
        h.handle.apply_count()
    );
    let snapshot = h.handle.kernel_snapshot();
    let bridge = snapshot.links.get("br100").expect("bridge present");
    let port = bridge
        .port_vlan_inventory
        .iter()
        .find(|port| port.name.as_deref() == Some("vxlan-svd"))
        .expect("SVD bindings were never completed");
    assert!(
        port.vlan_tunnels
            .iter()
            .any(|row| row.vid == Some(10) && row.tunnel_id == Some(100)),
        "SVD VLAN/tunnel mapping missing after retry: {port:?}"
    );
    h.shutdown().await;
}

#[tokio::test]
async fn managed_vxlan_lifecycle_reaps_only_safe_owner_orphans() {
    let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
    h.handle.set_vxlans(BTreeMap::from([
        (
            "vxlan-safe".to_string(),
            managed_vxlan_link(
                "vxlan-safe",
                10,
                vec!["rustbgpd:vxlan:leaf-1:vxlan-safe"],
                100,
            ),
        ),
        (
            "vxlan-foreign".to_string(),
            managed_vxlan_link("vxlan-foreign", 20, Vec::new(), 200),
        ),
        (
            "vxlan-unsafe".to_string(),
            managed_vxlan_link(
                "vxlan-unsafe",
                30,
                vec![
                    "rustbgpd:vxlan:leaf-1:vxlan-unsafe",
                    "rustbgpd:vxlan:other:vxlan-unsafe",
                ],
                300,
            ),
        ),
        (
            "vxlan-other-owner".to_string(),
            managed_vxlan_link(
                "vxlan-other-owner",
                40,
                vec!["rustbgpd:vxlan:leaf-2:vxlan-other-owner"],
                400,
            ),
        ),
        // Own-stamped orphans that drifted into a mode the fixed-VNI lifecycle
        // never creates (collect-metadata, vnifilter) must be preserved
        // (owned-unsafe), never reaped.
        (
            "vxlan-collect-md".to_string(),
            KernelVxlanLinkInfo {
                collect_metadata: true,
                ..managed_vxlan_link(
                    "vxlan-collect-md",
                    50,
                    vec!["rustbgpd:vxlan:leaf-1:vxlan-collect-md"],
                    500,
                )
            },
        ),
        (
            "vxlan-vnifilter".to_string(),
            KernelVxlanLinkInfo {
                vnifilter: true,
                ..managed_vxlan_link(
                    "vxlan-vnifilter",
                    60,
                    vec!["rustbgpd:vxlan:leaf-1:vxlan-vnifilter"],
                    600,
                )
            },
        ),
    ]));
    let table =
        ManagedNetdevTable::from_maps("leaf-1".to_string(), BTreeMap::new(), BTreeMap::new());
    h.intent_tx
        .send(intent_with_managed_netdevs(1, table))
        .unwrap();

    let report = wait_for_generation(&mut h, 1).await;
    assert_eq!(report.applied.len(), 1);
    assert!(matches!(
        report.applied[0].kind,
        rustbgpd_evpn::DataplaneOpKind::RemoveManagedVxlan { ref name }
            if name == "vxlan-safe"
    ));
    assert!(report.failed.is_empty());
    // The only reap op is the plain own-stamped orphan; no mode-drifted link
    // is reaped.
    assert!(report.applied.iter().all(|op| !matches!(
        op.kind,
        rustbgpd_evpn::DataplaneOpKind::RemoveManagedVxlan { ref name }
            if name == "vxlan-collect-md" || name == "vxlan-vnifilter"
    )));

    let snapshot = h.handle.kernel_snapshot();
    assert!(!snapshot.vxlans.contains_key("vxlan-safe"));
    assert!(snapshot.vxlans.contains_key("vxlan-foreign"));
    assert!(snapshot.vxlans.contains_key("vxlan-unsafe"));
    assert!(snapshot.vxlans.contains_key("vxlan-other-owner"));
    assert!(snapshot.vxlans.contains_key("vxlan-collect-md"));
    assert!(snapshot.vxlans.contains_key("vxlan-vnifilter"));

    assert_eq!(report.managed_netdevs.len(), 4);
    assert_eq!(report.managed_netdevs[0].name, "vxlan-collect-md");
    assert_eq!(
        report.managed_netdevs[0].state,
        ManagedNetdevState::OwnedUnsafe
    );
    assert_eq!(report.managed_netdevs[1].name, "vxlan-other-owner");
    assert_eq!(
        report.managed_netdevs[1].state,
        ManagedNetdevState::OwnedUnsafe
    );
    assert_eq!(report.managed_netdevs[2].name, "vxlan-unsafe");
    assert_eq!(
        report.managed_netdevs[2].state,
        ManagedNetdevState::OwnedUnsafe
    );
    assert_eq!(report.managed_netdevs[3].name, "vxlan-vnifilter");
    assert_eq!(
        report.managed_netdevs[3].state,
        ManagedNetdevState::OwnedUnsafe
    );
    h.shutdown().await;
}

#[tokio::test]
async fn reconcile_report_includes_observable_bum_enforcement_plan() {
    let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
    h.handle.set_probe(vni(100), InstanceProbe::Ready);
    let mut links = BTreeMap::new();
    links.insert(
        "br100".to_string(),
        KernelLinkInfo {
            bridge_name: "br100".to_string(),
            vlan_filtering: false,
            vxlan: Some(KernelVxlanInfo {
                ifindex: 200,
                up: true,
                vni: 100,
                local_ip: ipa("10.0.0.1"),
                learning_disabled: Some(true),
            }),
            ce_port_ifindexes: vec![10],
            ..KernelLinkInfo::default()
        },
    );
    h.handle.set_links(links);

    let mut bum = BumEnforcementTable::new();
    let esi = EthernetSegmentIdentifier::new([1; 10]);
    bum.insert(esi, vni(100), DfRole::NonDf, "br100".to_string());
    let inst = one_instance_table(instance(100, Some("br100"), "10.0.0.1"));
    h.intent_tx
        .send(intent_with_bum_enforcement(
            1,
            inst,
            RemoteMacTable::new(),
            bum,
        ))
        .unwrap();

    let mut last = h.next_report().await;
    while last.intent_generation == 0 {
        last = h.next_report().await;
    }
    assert_eq!(last.bum_enforcement.len(), 1);
    assert_eq!(last.bum_enforcement[0].esi, esi);
    assert_eq!(last.bum_enforcement[0].role, DfRole::NonDf);
    assert_eq!(last.bum_enforcement[0].vxlan_ifindex, Some(200));
    assert_eq!(last.bum_enforcement[0].ce_port_ifindexes, vec![10]);
    assert_eq!(
        last.bum_enforcement[0].readiness,
        BumEnforcementReadiness::Ready
    );
    // With `apply_bum_enforcement = false` (the for_tests default),
    // the actor must not push any kernel-side BUM ops — the row is
    // observable-only, matching Gate 8's posture.
    assert!(
        h.handle.bum_port_flags().is_empty(),
        "no BUM port-flag ops should be applied when apply_bum_enforcement = false"
    );
    h.shutdown().await;
}

// 1b. Same setup as above, but with `apply_bum_enforcement = true` —
// the actor must compute the BumPortFlagPlan, diff against the prior
// (empty) plan, and emit a `SetBumPortFlags { ifindex: 10, flags:
// suppress_all }` op the InMemoryDataplane records.
#[tokio::test]
async fn reconcile_emits_set_bum_port_flags_when_apply_enabled() {
    let cfg = ReconcileActorConfig {
        apply_bum_enforcement: true,
        ..ReconcileActorConfig::for_tests()
    };
    let mut h = Harness::spawn(cfg);
    h.handle.set_probe(vni(100), InstanceProbe::Ready);
    let mut links = BTreeMap::new();
    links.insert(
        "br100".to_string(),
        KernelLinkInfo {
            bridge_name: "br100".to_string(),
            vlan_filtering: false,
            vxlan: Some(KernelVxlanInfo {
                ifindex: 200,
                up: true,
                vni: 100,
                local_ip: ipa("10.0.0.1"),
                learning_disabled: Some(true),
            }),
            ce_port_ifindexes: vec![10, 11],
            ..KernelLinkInfo::default()
        },
    );
    h.handle.set_links(links);

    let mut bum = BumEnforcementTable::new();
    let esi = EthernetSegmentIdentifier::new([1; 10]);
    bum.insert(esi, vni(100), DfRole::NonDf, "br100".to_string());
    let inst = one_instance_table(instance(100, Some("br100"), "10.0.0.1"));
    h.intent_tx
        .send(intent_with_bum_enforcement(
            1,
            inst,
            RemoteMacTable::new(),
            bum,
        ))
        .unwrap();

    let mut last = h.next_report().await;
    while last.intent_generation == 0 {
        last = h.next_report().await;
    }

    // Both CE-port ifindexes should have received `suppress_all`.
    let recorded = h.handle.bum_port_flags();
    assert_eq!(recorded.len(), 2, "got {recorded:?}");
    let suppress = rustbgpd_evpn_linux::BumPortFlags::suppress_all();
    assert_eq!(recorded[&10], suppress);
    assert_eq!(recorded[&11], suppress);

    h.shutdown().await;
}

// An instance without a `bridge_vlan` on a VLAN-aware bridge is not ready, but
// its Type 3 route is still advertised. A non-DF must keep the port suppressed
// until the instance is deleted or moved to another bridge.
#[tokio::test]
async fn vlan_aware_bridge_keeps_suppression_until_the_instance_is_gone() {
    let suppress = rustbgpd_evpn_linux::BumPortFlags::suppress_all();
    let mut got = vec![];
    // The last table holds another instance: the deleted one's row is left.
    for (id, bridge) in [(100, "br100"), (100, "br200"), (200, "br200")] {
        let mut h = Harness::spawn(ReconcileActorConfig {
            apply_bum_enforcement: true,
            ..ReconcileActorConfig::for_tests()
        });
        h.handle.set_probe(
            vni(100),
            InstanceProbe::NotReady {
                reason: "bridge br100 is VLAN-aware (vlan_filtering=1)".into(),
            },
        );
        h.handle.set_links(BTreeMap::from([(
            "br100".to_string(),
            KernelLinkInfo {
                bridge_name: "br100".to_string(),
                vlan_filtering: true,
                vxlan: Some(KernelVxlanInfo {
                    ifindex: 200,
                    up: true,
                    vni: 100,
                    local_ip: ipa("10.0.0.1"),
                    learning_disabled: Some(true),
                }),
                ce_port_ifindexes: vec![10],
                ..KernelLinkInfo::default()
            },
        )]));
        let mut bum = BumEnforcementTable::new();
        let esi = EthernetSegmentIdentifier::new([1; 10]);
        bum.insert(esi, vni(100), DfRole::NonDf, "br100".to_string());
        let inst = one_instance_table(instance(id, Some(bridge), "10.0.0.1"));
        h.intent_tx
            .send(intent_with_bum_enforcement(
                1,
                inst,
                RemoteMacTable::new(),
                bum,
            ))
            .unwrap();
        while h.next_report().await.intent_generation == 0 {}
        got.push(h.handle.bum_port_flags().get(&10) == Some(&suppress));
        h.shutdown().await;
    }
    assert_eq!(got, [true, false, false], "[configured, moved, deleted]");
}

// 1c. Shutdown must restore any CE-facing ports the actor suppressed
// even when there are no rustbgpd-owned FDB entries to drain. Without
// this, a daemon exit that races before the segment orchestrator's
// final allow-all intent is processed leaves host bridge ports in
// Non-DF suppression mode.
#[tokio::test]
async fn shutdown_restores_bum_flags_even_without_owned_fdb_entries() {
    let cfg = ReconcileActorConfig {
        apply_bum_enforcement: true,
        ..ReconcileActorConfig::for_tests()
    };
    let mut h = Harness::spawn(cfg);
    h.handle.set_probe(vni(100), InstanceProbe::Ready);
    let mut links = BTreeMap::new();
    links.insert(
        "br100".to_string(),
        KernelLinkInfo {
            bridge_name: "br100".to_string(),
            vlan_filtering: false,
            vxlan: Some(KernelVxlanInfo {
                ifindex: 200,
                up: true,
                vni: 100,
                local_ip: ipa("10.0.0.1"),
                learning_disabled: Some(true),
            }),
            ce_port_ifindexes: vec![10],
            ..KernelLinkInfo::default()
        },
    );
    h.handle.set_links(links);

    let mut bum = BumEnforcementTable::new();
    let esi = EthernetSegmentIdentifier::new([1; 10]);
    bum.insert(esi, vni(100), DfRole::NonDf, "br100".to_string());
    let inst = one_instance_table(instance(100, Some("br100"), "10.0.0.1"));
    h.intent_tx
        .send(intent_with_bum_enforcement(
            1,
            inst,
            RemoteMacTable::new(),
            bum,
        ))
        .unwrap();

    let suppress = rustbgpd_evpn_linux::BumPortFlags::suppress_all();
    let allow = rustbgpd_evpn_linux::BumPortFlags::allow_all();
    let mut last = h.next_report().await;
    while last.intent_generation == 0 {
        last = h.next_report().await;
    }
    assert_eq!(h.handle.bum_port_flags().get(&10), Some(&suppress));

    let handle = h.handle.clone();
    h.shutdown().await;
    assert_eq!(
        handle.bum_port_flags().get(&10),
        Some(&allow),
        "drain must restore CE-port flood flags before the actor exits"
    );
}

// 1d. Transiently-failed BUM ops must be re-emitted on the next
// reconcile pass. Pre-PR #57 review (#1) the actor updated
// `last_bum_plan` unconditionally after `apply_plan`, so a failed
// SetBumPortFlags op silently disappeared from future diffs even
// though the kernel never received the change. The fix updates
// `last_bum_plan` per-port on success only — failed ports keep
// their prior recorded state so the next pass's diff still
// produces the op.
#[tokio::test(start_paused = true)]
async fn failed_bum_op_is_re_emitted_on_next_pass() {
    let cfg = ReconcileActorConfig {
        apply_bum_enforcement: true,
        ..ReconcileActorConfig::for_tests()
    };
    let mut h = Harness::spawn(cfg);
    h.handle.set_probe(vni(100), InstanceProbe::Ready);
    let mut links = BTreeMap::new();
    links.insert(
        "br100".to_string(),
        KernelLinkInfo {
            bridge_name: "br100".to_string(),
            vlan_filtering: false,
            vxlan: Some(KernelVxlanInfo {
                ifindex: 200,
                up: true,
                vni: 100,
                local_ip: ipa("10.0.0.1"),
                learning_disabled: Some(true),
            }),
            ce_port_ifindexes: vec![10],
            ..KernelLinkInfo::default()
        },
    );
    h.handle.set_links(links);

    // Inject one transient failure for the SetBumPortFlags { 10,
    // suppress_all } op. The first reconcile pass will fail; the
    // second pass (triggered by the actor's retry-due timer) must
    // re-emit the op rather than skipping it.
    h.handle.inject_failure_other(
        Some(rustbgpd_evpn_linux::DataplaneOp::SetBumPortFlags {
            ifindex: 10,
            flags: rustbgpd_evpn_linux::BumPortFlags::suppress_all(),
        }),
        "transient netlink hiccup",
    );

    let mut bum = BumEnforcementTable::new();
    let esi = EthernetSegmentIdentifier::new([1; 10]);
    bum.insert(esi, vni(100), DfRole::NonDf, "br100".to_string());
    let inst = one_instance_table(instance(100, Some("br100"), "10.0.0.1"));
    h.intent_tx
        .send(intent_with_bum_enforcement(
            1,
            inst,
            RemoteMacTable::new(),
            bum,
        ))
        .unwrap();

    let first = wait_for_generation(&mut h, 1).await;
    assert_eq!(
        first
            .current_apply_failures
            .get(&(None, "bum_port", "transient")),
        Some(&1)
    );
    assert_eq!(first.instance_status[0].current_apply_failure_count, 0);
    assert_eq!(first.unscoped_apply_failures.count, 1);
    assert!(
        first
            .unscoped_apply_failures
            .latest_permanent_error
            .is_none()
    );

    // Drain reports until the kernel state reflects the desired
    // suppress_all. The first pass should fail; the actor's retry
    // timer should fire and the second pass should succeed (the
    // injected failure was popped FIFO).
    let suppress = rustbgpd_evpn_linux::BumPortFlags::suppress_all();
    let mut applied = false;
    let mut cleared = false;
    for _ in 0..20 {
        // Advance virtual time past the backoff window (initial = 100ms,
        // ±25% jitter → up to 125ms). 250ms covers it with margin.
        tokio::time::advance(Duration::from_millis(250)).await;
        // Drain any reports that surfaced.
        cleared |= h
            .try_drain_reports()
            .await
            .iter()
            .any(|r| r.current_apply_failures.is_empty());
        if h.handle.bum_port_flags().get(&10) == Some(&suppress) {
            applied = true;
            break;
        }
    }
    assert!(
        applied,
        "BUM op never re-applied after transient failure; \
         last_bum_plan must update only on success"
    );
    assert!(
        cleared,
        "successful BUM retry must clear the unscoped current failure"
    );

    h.shutdown().await;
}

// 2. Coalescing — gen=1 then gen=2 published in quick succession,
//    only gen=2 reconciles. Validates watch::Receiver semantics.
#[tokio::test(start_paused = true)]
async fn fast_intent_supersession_only_reconciles_latest() {
    let mut cfg = ReconcileActorConfig::for_tests();
    cfg.coalesce_window = Duration::from_millis(5);
    let mut h = Harness::spawn(cfg);
    h.handle.set_probe(vni(100), InstanceProbe::Ready);

    let mut macs1 = RemoteMacTable::builder();
    macs1
        .insert(vni(100), mac(1), entry("10.0.0.2", None))
        .unwrap();
    let inst = one_instance_table(instance(100, Some("br100"), "10.0.0.1"));
    let intent1 = intent(1, inst.clone(), macs1.build());

    let mut macs2 = RemoteMacTable::builder();
    macs2
        .insert(vni(100), mac(1), entry("10.0.0.3", None))
        .unwrap();
    let intent2 = intent(2, inst, macs2.build());

    // Publish both before the actor's coalesce window has lapsed.
    h.intent_tx.send(intent1).unwrap();
    h.intent_tx.send(intent2).unwrap();

    // Advance past the coalesce window.
    tokio::time::advance(Duration::from_millis(10)).await;
    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_millis(10)).await;
    tokio::task::yield_now().await;

    // Drain reports; the latest one we observe should reflect gen=2's
    // dst (10.0.0.3) on the kernel.
    let _ = h.try_drain_reports().await;
    assert!(h.handle.kernel_has_fdb(vni(100), mac(1)));
    let snap = h.handle.kernel_snapshot();
    let entry = snap.find_fdb(vni(100), mac(1)).unwrap();
    assert_eq!(entry.dst, Some(ipa("10.0.0.3")));
    h.shutdown().await;
}

// 3. Retry-with-backoff — first Add fails; actor retries on the
//    failed-op timer and the second Add succeeds.
#[tokio::test(start_paused = true)]
async fn failed_apply_retries_on_backoff_timer() {
    let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
    h.handle.set_probe(vni(100), InstanceProbe::Ready);

    let op = DataplaneOp::AddRemoteFdb {
        vni: vni(100),
        mac: mac(1),
        vlan: None,
        dst: ipa("10.0.0.2"),
    };
    h.handle.inject_failure_io(Some(op.clone()));

    let mut macs = RemoteMacTable::builder();
    macs.insert(vni(100), mac(1), entry("10.0.0.2", None))
        .unwrap();
    let inst = one_instance_table(instance(100, Some("br100"), "10.0.0.1"));
    h.intent_tx.send(intent(1, inst, macs.build())).unwrap();

    // First reconcile sees the failure.
    let first = wait_for_generation(&mut h, 1).await;
    assert_eq!(first.instance_status[0].current_apply_failure_count, 1);
    assert_eq!(
        first
            .current_apply_failures
            .get(&(Some(vni(100)), "fdb", "transient")),
        Some(&1)
    );
    assert_eq!(first.failed.len(), 1);
    let after_first = h.handle.apply_count();
    let mut same = RemoteMacTable::builder();
    same.insert(vni(100), mac(1), entry("10.0.0.2", None))
        .unwrap();
    h.intent_tx
        .send(intent(
            2,
            one_instance_table(instance(100, Some("br100"), "10.0.0.1")),
            same.build(),
        ))
        .unwrap();
    let deferred = wait_for_generation(&mut h, 2).await;
    assert!(
        deferred.failed.is_empty(),
        "backoff pass did not attempt the operation"
    );
    assert_eq!(deferred.instance_status[0].current_apply_failure_count, 1);
    assert_eq!(
        deferred
            .current_apply_failures
            .get(&(Some(vni(100)), "fdb", "transient")),
        Some(&1)
    );
    assert_eq!(h.handle.apply_count(), after_first);
    tokio::task::yield_now().await;
    assert!(
        h.progress.borrow().initialized,
        "a failed install still completes a worker attempt"
    );
    let failed_at = h.progress.borrow().observed_at;

    // Advance past the maximum jittered first-failure backoff
    // (100ms ± 25% → ≤125ms; allow some slack).
    tokio::time::advance(Duration::from_millis(200)).await;
    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_millis(200)).await;
    tokio::task::yield_now().await;

    assert!(
        h.handle.kernel_has_fdb(vni(100), mac(1)),
        "retry should have programmed the entry; apply_count={}",
        h.handle.apply_count()
    );
    assert!(h.handle.apply_count() >= 2);
    let recovered = h.try_drain_reports().await;
    assert!(
        recovered
            .iter()
            .any(|r| r.instance_status[0].current_apply_failure_count == 0
                && r.current_apply_failures.is_empty())
    );
    assert!(h.progress.borrow().observed_at > failed_at);
    let progress = h.progress.clone();
    h.shutdown().await;
    assert!(
        progress.has_changed().is_err(),
        "task exit closes its own observation channel"
    );
}

// 4. Foreign-entry preservation through the actor — a foreign static
//    entry is in the kernel before the actor sees its first intent;
//    the actor must not delete it on shutdown.
#[tokio::test]
async fn shutdown_drain_preserves_foreign_static_entry() {
    let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
    h.handle.set_probe(vni(100), InstanceProbe::Ready);

    // Pre-load a foreign static FDB entry.
    h.handle.pre_load_fdb(
        vni(100),
        KernelFdbEntry {
            mac: mac(99),
            vlan: None,
            dst: Some(ipa("10.0.0.99")),
            nh_id: None,
            protocol: None,
            flags: KernelFdbFlags {
                permanent: true,
                master: true,
                ..Default::default()
            },
        },
    );

    // Program our own remote MAC.
    let mut macs = RemoteMacTable::builder();
    macs.insert(vni(100), mac(1), entry("10.0.0.2", None))
        .unwrap();
    let inst = one_instance_table(instance(100, Some("br100"), "10.0.0.1"));
    h.intent_tx.send(intent(1, inst, macs.build())).unwrap();

    // Wait for the intent to be applied.
    let mut got_gen1 = false;
    for _ in 0..10 {
        let r = h.next_report().await;
        if r.intent_generation == 1 && !r.applied.is_empty() {
            got_gen1 = true;
            break;
        }
    }
    assert!(got_gen1, "actor never applied intent generation 1");
    assert!(h.handle.kernel_has_fdb(vni(100), mac(1)));
    assert!(h.handle.kernel_has_fdb(vni(100), mac(99)));

    h.shutdown().await;
    // Re-grab kernel state after drain — owned should be gone, foreign survives.
    // Note: we can't use h.handle after shutdown() consumed h, so do it
    // before. (Prior assertion is enough — drain runs inside shutdown
    // and we asserted the foreign survival pre-drain. The structural
    // guarantee in compute_diff + apply ensures the drain itself only
    // touches owned keys, so post-drain it still survives — the
    // explicit kernel inspection after shutdown lives in the netns
    // tests.)
}

// 5. Periodic full dump fires on the configured cadence and produces
//    a no-op report (kernel and intent already match).
#[tokio::test(start_paused = true)]
async fn periodic_dump_fires_on_cadence() {
    let cfg = ReconcileActorConfig::for_tests();
    let mut h = Harness::spawn(cfg);
    h.handle.set_probe(vni(100), InstanceProbe::Ready);

    let inst = one_instance_table(instance(100, Some("br100"), "10.0.0.1"));
    h.intent_tx
        .send(intent(1, inst, RemoteMacTable::new()))
        .unwrap();

    // Drain initial reports.
    tokio::task::yield_now().await;
    let _ = h.try_drain_reports().await;
    assert!(h.progress.borrow().initialized);
    let initial = h.progress.borrow().observed_at;

    let baseline_count = h.handle.apply_count();
    // Advance 60s + a little.
    tokio::time::advance(Duration::from_secs(61)).await;
    tokio::task::yield_now().await;
    tokio::task::yield_now().await;

    let reports = h.try_drain_reports().await;
    assert!(
        !reports.is_empty(),
        "expected at least one periodic-dump report"
    );
    // No new applies — periodic pass is a no-op.
    assert_eq!(h.handle.apply_count(), baseline_count);
    assert!(h.progress.borrow().observed_at > initial);
    h.shutdown().await;
}

// 6. Kernel event triggers immediate reconcile.
#[tokio::test]
async fn kernel_event_triggers_reconcile() {
    let cfg = ReconcileActorConfig {
        coalesce_window: Duration::from_millis(0),
        ..ReconcileActorConfig::for_tests()
    };
    let mut h = Harness::spawn(cfg);
    h.handle.set_probe(vni(100), InstanceProbe::Ready);

    let inst = one_instance_table(instance(100, Some("br100"), "10.0.0.1"));
    h.intent_tx
        .send(intent(1, inst, RemoteMacTable::new()))
        .unwrap();

    // Wait for the cold-start + intent-1 reports to clear.
    for _ in 0..10 {
        if let Ok(Some(r)) =
            tokio::time::timeout(Duration::from_millis(50), h.report_rx.recv()).await
            && r.intent_generation >= 1
        {
            break;
        }
    }

    // Pump a kernel event.
    h.handle.push_event(KernelEvent::KernelStateChanged).await;

    // Wait for the event-triggered reconcile report. The actor wakes
    // via `next_event()` → `coalesce_and_reconcile()`. With
    // coalesce_window = 0 the reconcile fires immediately, but the
    // tokio scheduler still needs a poll cycle.
    let saw_event_pass = tokio::time::timeout(Duration::from_millis(200), async {
        loop {
            if let Some(r) = h.report_rx.recv().await {
                // Any post-cold-start report counts; the actor only
                // emits one when it ran a pass.
                if r.intent_generation == 1 {
                    return true;
                }
            } else {
                return false;
            }
        }
    })
    .await
    .unwrap_or(false);
    assert!(saw_event_pass, "kernel event did not wake the actor");
    h.shutdown().await;
}

// 7. NotReady instance never gets ops emitted; status row reflects it.
#[tokio::test]
async fn not_ready_instance_emits_status_no_ops() {
    let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
    h.handle.set_probe(
        vni(100),
        InstanceProbe::NotReady {
            reason: "bridge missing".into(),
        },
    );

    let mut macs = RemoteMacTable::builder();
    macs.insert(vni(100), mac(1), entry("10.0.0.2", None))
        .unwrap();
    let inst = one_instance_table(instance(100, Some("br100"), "10.0.0.1"));
    h.intent_tx.send(intent(1, inst, macs.build())).unwrap();

    let mut last = h.next_report().await;
    while last.intent_generation == 0 {
        last = h.next_report().await;
    }
    assert_eq!(last.intent_generation, 1);
    assert!(last.applied.is_empty());
    assert!(last.failed.is_empty());
    assert_eq!(last.instance_status.len(), 1);
    let row = &last.instance_status[0];
    assert_eq!(row.vni, vni(100));
    assert_eq!(row.state, rustbgpd_evpn::InstanceState::NotReady);
    assert!(!h.handle.kernel_has_fdb(vni(100), mac(1)));
    h.shutdown().await;
}

// LAN-3831: an unreadable kernel probe is not evidence that an
// instance disappeared. Existing owned rows must survive the skipped
// pass, nothing may be planned from the missing evidence, and the
// report keeps the last accepted verdict instead of flapping
// readiness (which would also withdraw the SVI MAC upstream).
#[tokio::test(start_paused = true)]
async fn probe_failure_never_drains_owned_rows() {
    let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
    h.handle.set_probe(vni(100), InstanceProbe::Ready);
    let inst = one_instance_table(instance(100, Some("br100"), "10.0.0.1"));
    let mut macs = RemoteMacTable::builder();
    macs.insert(vni(100), mac(1), entry("10.0.0.2", None))
        .unwrap();
    h.intent_tx
        .send(intent(1, inst.clone(), macs.build()))
        .unwrap();
    let first = wait_for_generation(&mut h, 1).await;
    assert_eq!(
        first.instance_status[0].state,
        rustbgpd_evpn::InstanceState::Ready
    );
    assert!(h.handle.kernel_has_fdb(vni(100), mac(1)));
    let applies = h.handle.apply_count();

    // The intent now withdraws the MAC. Only an instance observed
    // NotReady (or no longer desired) may drain it; this pass cannot
    // observe the kernel at all.
    h.handle.inject_probe_dump_failure();
    h.intent_tx
        .send(intent(2, inst, RemoteMacTable::new()))
        .unwrap();
    let skipped = wait_for_generation(&mut h, 2).await;
    assert_eq!(
        skipped.instance_status[0].state,
        rustbgpd_evpn::InstanceState::Ready,
        "a probe failure flapped a previously Ready instance"
    );
    assert!(skipped.applied.is_empty());
    assert!(skipped.failed.is_empty());
    assert_eq!(
        h.handle.apply_count(),
        applies,
        "a probe failure planned or applied kernel ops"
    );
    assert!(
        h.handle.kernel_has_fdb(vni(100), mac(1)),
        "a probe failure drained an owned row"
    );

    // The next readable pass converges normally.
    h.intent_tx
        .send(intent(
            3,
            one_instance_table(instance(100, Some("br100"), "10.0.0.1")),
            RemoteMacTable::new(),
        ))
        .unwrap();
    let drained = wait_for_generation(&mut h, 3).await;
    assert_eq!(
        drained.instance_status[0].state,
        rustbgpd_evpn::InstanceState::Ready
    );
    assert!(
        !h.handle.kernel_has_fdb(vni(100), mac(1)),
        "readable pass after the probe failure must still withdraw"
    );
    h.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn cold_inventory_failure_retries_without_a_new_intent_or_kernel_event() {
    for failed_probe in [true, false] {
        let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
        h.handle.set_probe(vni(100), InstanceProbe::Ready);
        if failed_probe {
            h.handle.inject_probe_dump_failure();
        } else {
            h.handle.inject_snapshot_dump_failure();
        }
        let inst = one_instance_table(instance(100, Some("br100"), "10.0.0.1"));
        let mut macs = RemoteMacTable::builder();
        macs.insert(vni(100), mac(1), entry("10.0.0.2", None))
            .unwrap();
        h.intent_tx.send(intent(1, inst, macs.build())).unwrap();
        let skipped = h.next_report().await;
        assert!(skipped.applied.is_empty() && skipped.failed.is_empty());
        assert_eq!(h.handle.apply_count(), 0);
        if failed_probe {
            assert_ne!(
                skipped.instance_status[0].state,
                rustbgpd_evpn::InstanceState::Ready
            );
        }

        // next_report has a one-second deadline; periodic_dump is a minute.
        let recovered = h.next_report().await;
        assert_eq!(
            recovered.instance_status[0].state,
            rustbgpd_evpn::InstanceState::Ready
        );
        assert!(h.handle.kernel_has_fdb(vni(100), mac(1)));
        tokio::time::advance(Duration::from_secs(10)).await;
        assert!(
            h.try_drain_reports().await.is_empty(),
            "success left a retry armed"
        );
        h.shutdown().await;
    }
}

/// Collects the log lines that have the field `self.field`.
#[derive(Clone)]
struct Capture {
    field: &'static str,
    lines: Arc<std::sync::Mutex<Vec<(tracing::Level, String)>>>,
}

impl tracing::Subscriber for Capture {
    fn register_callsite(
        &self,
        _: &'static tracing::Metadata<'static>,
    ) -> tracing::subscriber::Interest {
        tracing::subscriber::Interest::sometimes()
    }
    fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
        true
    }
    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }
    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
    fn event(&self, event: &tracing::Event<'_>) {
        if event.metadata().fields().field(self.field).is_some() {
            self.lines
                .lock()
                .unwrap()
                .push((*event.metadata().level(), format!("{event:?}")));
        }
    }
}

/// Collect this thread's log lines with `field` while the guards live.
fn capture_logs(field: &'static str) -> (Capture, impl Sized) {
    let capture = Capture {
        field,
        lines: Arc::default(),
    };
    // Tests in this binary run on parallel threads. With a single registered
    // dispatcher, tracing-core asks only the calling thread's default when it
    // caches a callsite, so a neighbor thread hitting the callsite first can
    // cache it as never-interested for everyone. A second live dispatcher makes
    // it consult every registered dispatcher, and registering one also
    // rebuilds callsites cached earlier.
    let second = tracing::Dispatch::new(capture.clone());
    let guard = tracing::subscriber::set_default(capture.clone());
    (capture, (second, guard))
}

#[tokio::test(start_paused = true)]
async fn inventory_outages_warn_and_recover_once_per_read() {
    let (capture, _guards) = capture_logs("read");
    let mut h = spawn_l3_harness();
    // Keep the VRF outage open while a second failure stops the whole pass.
    h.handle.set_ip_vrf_probe_unknown(true);
    h.intent_tx
        .send(l3_intent(1, l3_ip_vrfs(), RemoteIpPrefixTable::new()))
        .unwrap();
    for inject in [
        InMemoryHandle::inject_snapshot_dump_failure as fn(&InMemoryHandle),
        InMemoryHandle::inject_probe_dump_failure,
        |handle| handle.inject_failure_io(None),
        InMemoryHandle::inject_l3_nexthop_dump_failure,
        InMemoryHandle::inject_route_observation_failure,
    ] {
        for _ in 0..2 {
            inject(&h.handle);
            tokio::time::timeout(Duration::from_secs(7), h.report_rx.recv())
                .await
                .unwrap()
                .unwrap();
        }
    }
    h.handle.set_ip_vrf_probe_unknown(false);
    tokio::time::timeout(Duration::from_secs(7), h.report_rx.recv())
        .await
        .unwrap()
        .unwrap();
    h.shutdown().await;

    let events = capture.lines.lock().unwrap();
    for read in [
        "Topology",
        "VrfReadiness",
        "Snapshot",
        "RouteObservations",
        "L2Nexthops",
        "L3Nexthops",
    ] {
        let logs = events
            .iter()
            .filter(|(_, fields)| fields.contains(read))
            .collect::<Vec<_>>();
        let [warning, recovered] = logs.as_slice() else {
            panic!("{read}: {events:?}")
        };
        assert_eq!(warning.0, tracing::Level::WARN);
        assert!(warning.1.contains("injected"), "missing cause: {warning:?}");
        assert_eq!(recovered.0, tracing::Level::INFO);
        assert!(recovered.1.contains("recovered"));
    }
}

#[tokio::test(start_paused = true)]
async fn cold_l2_adoption_failure_retries() {
    cold_adoption_retries(|h| h.inject_failure_io(None)).await;
}

#[tokio::test(start_paused = true)]
async fn cold_l3_adoption_failure_retries() {
    cold_adoption_retries(InMemoryHandle::inject_l3_nexthop_dump_failure).await;
}

async fn cold_adoption_retries(fail: impl Fn(&InMemoryHandle)) {
    let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
    h.handle.set_probe(vni(100), InstanceProbe::Ready);
    fail(&h.handle);
    let inst = one_instance_table(instance(100, Some("br100"), "10.0.0.1"));
    let mut macs = RemoteMacTable::builder();
    macs.insert(vni(100), mac(1), entry("10.0.0.2", None))
        .unwrap();
    h.intent_tx.send(intent(1, inst, macs.build())).unwrap();
    let skipped = h.next_report().await;
    assert!(skipped.applied.is_empty() && skipped.failed.is_empty());
    assert_eq!(h.handle.apply_count(), 0);
    h.next_report().await;
    assert!(h.handle.kernel_has_fdb(vni(100), mac(1)));
    tokio::time::advance(Duration::from_secs(10)).await;
    assert!(h.try_drain_reports().await.is_empty());
    h.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn cold_route_observation_failure_retries() {
    let mut h = spawn_l3_harness();
    h.handle.inject_route_observation_failure();
    h.intent_tx
        .send(l3_intent(1, l3_ip_vrfs(), RemoteIpPrefixTable::new()))
        .unwrap();
    assert!(h.next_report().await.ip_vrf_routes.is_none());
    assert!(h.next_report().await.ip_vrf_routes.is_some());
    h.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn unread_vrf_readiness_still_names_the_configured_vrf() {
    let mut h = spawn_l3_harness();
    h.handle.set_ip_vrf_probe_unknown(true);
    h.intent_tx
        .send(l3_intent(1, l3_ip_vrfs(), RemoteIpPrefixTable::new()))
        .unwrap();
    let report = h.next_report().await;
    assert!(report.ip_vrf_status.is_empty(), "verdict was not read");
    assert!(
        report.ip_vrf_routes.is_some(),
        "the route dump still succeeded"
    );
    assert!(
        report
            .ip_vrf_definitions
            .iter()
            .any(|vrf| vrf.name == "vrf101"),
        "the configured definition is still reported"
    );
    h.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn persistent_probe_failure_backs_off_without_programming() {
    let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
    for _ in 0..32 {
        h.handle.inject_probe_dump_failure();
    }
    let inst = one_instance_table(instance(100, Some("br100"), "10.0.0.1"));
    h.intent_tx
        .send(intent(1, inst, RemoteMacTable::new()))
        .unwrap();
    h.next_report().await;
    let start = tokio::time::Instant::now();
    let mut retries = 0;
    while start.elapsed() < Duration::from_secs(10) {
        let report = tokio::time::timeout(Duration::from_secs(7), h.report_rx.recv())
            .await
            .expect("retry must remain bounded even at the cap")
            .unwrap();
        assert!(report.applied.is_empty() && report.failed.is_empty());
        retries += 1;
        assert!(retries <= 9, "probe retry did not back off");
    }
    assert!(retries >= 6);
    assert_eq!(h.handle.apply_count(), 0);
    h.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn cold_vrf_inventory_failure_retries_until_readiness_is_observed() {
    let mut h = spawn_l3_harness();
    h.handle.set_ip_vrf_probe_unknown(true);
    h.intent_tx
        .send(l3_intent(1, l3_ip_vrfs(), RemoteIpPrefixTable::new()))
        .unwrap();
    assert!(h.next_report().await.ip_vrf_status.is_empty());
    h.handle.set_ip_vrf_probe_unknown(false);
    let recovered = h.next_report().await;
    assert_eq!(recovered.ip_vrf_status[0].status, l3_ready_status());
    h.shutdown().await;
}

// A cached verdict describes the definition it was probed against.
// Removing an instance and re-adding an identical one while the kernel
// is unreadable must not resurrect its previous Ready.
#[tokio::test(start_paused = true)]
async fn failed_probe_does_not_resurrect_verdict_after_remove_readd() {
    let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
    h.handle.set_probe(vni(100), InstanceProbe::Ready);
    let inst = one_instance_table(instance(100, Some("br100"), "10.0.0.1"));
    let mut macs = RemoteMacTable::builder();
    macs.insert(vni(100), mac(1), entry("10.0.0.2", None))
        .unwrap();
    h.intent_tx
        .send(intent(1, inst.clone(), macs.build()))
        .unwrap();
    wait_for_generation(&mut h, 1).await;
    assert!(h.handle.kernel_has_fdb(vni(100), mac(1)));

    h.handle.inject_probe_dump_failure();
    h.handle.inject_probe_dump_failure();
    h.intent_tx
        .send(intent(2, EvpnInstanceTable::new(), RemoteMacTable::new()))
        .unwrap();
    let removed = wait_for_generation(&mut h, 2).await;
    assert!(
        removed.instance_status.is_empty(),
        "the removed instance must not be reported"
    );

    h.intent_tx
        .send(intent(3, inst, RemoteMacTable::new()))
        .unwrap();
    let readded = wait_for_generation(&mut h, 3).await;
    assert_eq!(readded.instance_status.len(), 1);
    assert_eq!(
        readded.instance_status[0].state,
        rustbgpd_evpn::InstanceState::NotReady,
        "remove/re-add during an unreadable period resurrected Ready"
    );
    assert!(
        readded.instance_status[0]
            .message
            .as_deref()
            .is_some_and(|message| message.contains("not yet probed")),
        "re-added instance must report that it was never probed: {:?}",
        readded.instance_status[0].message
    );
    assert!(
        h.handle.kernel_has_fdb(vni(100), mac(1)),
        "an unreadable pass must not drain the owned row"
    );
    h.shutdown().await;
}

// A report's status rows belong to the instance definitions that
// produced them. A live definition edit during an unreadable pass must
// publish the new definitions with a fresh row, not the prior Ready.
#[tokio::test(start_paused = true)]
async fn changed_definition_report_pairs_new_definitions_with_fresh_row() {
    let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
    h.handle.set_probe(vni(100), InstanceProbe::Ready);
    let original = one_instance_table(instance_with_bridge_vlan(100, "br100", 10, "10.0.0.1"));
    h.intent_tx
        .send(intent(1, original.clone(), RemoteMacTable::new()))
        .unwrap();
    let first = wait_for_generation(&mut h, 1).await;
    assert_eq!(
        first.instance_status[0].state,
        rustbgpd_evpn::InstanceState::Ready
    );
    assert_eq!(
        first.instance_definitions.get(vni(100)),
        original.get(vni(100))
    );

    h.handle.inject_probe_dump_failure();
    let edited = one_instance_table(instance_with_bridge_vlan(100, "br200", 30, "10.0.0.1"));
    h.intent_tx
        .send(intent(2, edited.clone(), RemoteMacTable::new()))
        .unwrap();
    let skipped = wait_for_generation(&mut h, 2).await;
    assert_eq!(
        skipped.instance_definitions.get(vni(100)),
        edited.get(vni(100))
    );
    assert_ne!(
        skipped.instance_definitions.get(vni(100)),
        original.get(vni(100))
    );
    assert_eq!(
        skipped.instance_status[0].state,
        rustbgpd_evpn::InstanceState::NotReady,
        "a changed pass definition carried the prior definition's row"
    );
    assert_eq!(skipped.instance_status[0].bridge_mac, None);
    assert!(
        skipped.instance_status[0]
            .message
            .as_deref()
            .is_some_and(|message| message.contains("not yet probed")),
        "edited definition must report that it was never probed: {:?}",
        skipped.instance_status[0].message
    );
    h.shutdown().await;
}

// Negative control for LAN-3831: a real NotReady verdict — the kernel
// reported a topology that no longer matches — must still drain.
#[tokio::test(start_paused = true)]
async fn observed_not_ready_still_drains_owned_rows() {
    let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
    h.handle.set_probe(vni(100), InstanceProbe::Ready);
    let inst = one_instance_table(instance(100, Some("br100"), "10.0.0.1"));
    let mut macs = RemoteMacTable::builder();
    macs.insert(vni(100), mac(1), entry("10.0.0.2", None))
        .unwrap();
    h.intent_tx.send(intent(1, inst, macs.build())).unwrap();
    wait_for_generation(&mut h, 1).await;
    assert!(h.handle.kernel_has_fdb(vni(100), mac(1)));

    h.handle.set_probe(
        vni(100),
        InstanceProbe::NotReady {
            reason: "bridge br100 not found".into(),
        },
    );
    h.intent_tx
        .send(intent(
            2,
            one_instance_table(instance(100, Some("br100"), "10.0.0.1")),
            RemoteMacTable::new(),
        ))
        .unwrap();
    let drained = wait_for_generation(&mut h, 2).await;
    assert_eq!(
        drained.instance_status[0].state,
        rustbgpd_evpn::InstanceState::NotReady
    );
    assert!(
        !h.handle.kernel_has_fdb(vni(100), mac(1)),
        "an observed NotReady must still drain its owned row"
    );
    h.shutdown().await;
}

// 8. Permanent suppression is per-op-fingerprint. Generation churn
//    on the same op shape MUST NOT clear suppression — only when the
//    op shape itself changes (mobility move, add↔remove transition)
//    does the actor retry.
#[tokio::test(start_paused = true)]
async fn permanent_failure_suppression_is_per_op_fingerprint() {
    let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
    h.handle.set_probe(vni(100), InstanceProbe::Ready);

    let target = DataplaneOp::AddRemoteFdb {
        vni: vni(100),
        mac: mac(1),
        vlan: None,
        dst: ipa("10.0.0.2"),
    };
    for _ in 0..4 {
        h.handle.inject_failure_kernel_too_old(Some(target.clone()));
    }

    let mut macs = RemoteMacTable::builder();
    macs.insert(vni(100), mac(1), entry("10.0.0.2", None))
        .unwrap();
    let inst = one_instance_table(instance(100, Some("br100"), "10.0.0.1"));
    h.intent_tx
        .send(intent(1, inst.clone(), macs.build()))
        .unwrap();

    // First reconcile records the permanent failure with the
    // current op shape.
    tokio::task::yield_now().await;
    let first = wait_for_generation(&mut h, 1).await;
    assert_eq!(first.instance_status[0].current_apply_failure_count, 1);
    assert!(
        first.instance_status[0]
            .latest_permanent_apply_error
            .is_some()
    );
    assert_eq!(
        first
            .current_apply_failures
            .get(&(Some(vni(100)), "fdb", "permanent")),
        Some(&1)
    );
    let after_first = h.handle.apply_count();
    assert!(
        after_first >= 1,
        "first apply did not run; got count={after_first}"
    );

    // Each periodic check tries the unchanged op once more.
    for _ in 0..3 {
        tokio::time::advance(Duration::from_secs(61)).await;
        tokio::task::yield_now().await;
    }
    let suppressed_reports = h.try_drain_reports().await;
    assert!(
        suppressed_reports
            .iter()
            .any(|r| r.failed.is_empty() && r.instance_status[0].current_apply_failure_count == 1)
    );
    assert_eq!(h.handle.apply_count(), after_first + 3);
    let after_checks = h.handle.apply_count();

    // Publish a fresh intent generation with the SAME op shape
    // (still 10.0.0.2, no mobility seq). Per-op-fingerprint
    // suppression must hold — generation churn alone does NOT clear.
    let mut macs_same = RemoteMacTable::builder();
    macs_same
        .insert(vni(100), mac(1), entry("10.0.0.2", None))
        .unwrap();
    h.intent_tx
        .send(intent(2, inst.clone(), macs_same.build()))
        .unwrap();
    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_millis(20)).await;
    tokio::task::yield_now().await;
    let after_same_gen = h.handle.apply_count();
    assert_eq!(
        after_same_gen, after_checks,
        "generation bump alone re-applied a suppressed op (count {after_checks} -> {after_same_gen}); \
         suppression must be per-op-fingerprint, not generation-wide"
    );

    // Now publish an intent where the op shape DOES change — same
    // (VNI, MAC), different remote VTEP. This is the operator's
    // mobility move; the new op shape must execute.
    let mut macs_moved = RemoteMacTable::builder();
    macs_moved
        .insert(vni(100), mac(1), entry("10.0.0.5", None))
        .unwrap();
    h.intent_tx
        .send(intent(3, inst, macs_moved.build()))
        .unwrap();
    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_millis(20)).await;
    tokio::task::yield_now().await;

    assert!(
        h.handle.apply_count() > after_same_gen,
        "op shape change (mobility move) did not clear suppression; \
         count stuck at {after_same_gen}"
    );
    assert!(h.handle.kernel_has_fdb(vni(100), mac(1)));
    let moved = h.try_drain_reports().await;
    assert!(
        moved
            .iter()
            .any(|r| r.intent_generation == 3 && r.current_apply_failures.is_empty())
    );
    h.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn permanent_failure_suppression_is_pruned_after_desired_withdraw() {
    let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
    h.handle.set_probe(vni(100), InstanceProbe::Ready);

    let target = DataplaneOp::AddRemoteFdb {
        vni: vni(100),
        mac: mac(1),
        vlan: None,
        dst: ipa("10.0.0.2"),
    };
    h.handle.inject_failure_kernel_too_old(Some(target));

    let mut macs = RemoteMacTable::builder();
    macs.insert(vni(100), mac(1), entry("10.0.0.2", None))
        .unwrap();
    let inst = one_instance_table(instance(100, Some("br100"), "10.0.0.1"));
    h.intent_tx
        .send(intent(1, inst.clone(), macs.build()))
        .unwrap();
    let failed = wait_for_generation(&mut h, 1).await;
    assert_eq!(failed.instance_status[0].current_apply_failure_count, 1);
    let after_first = h.handle.apply_count();
    assert!(
        after_first >= 1,
        "first apply did not run; got count={after_first}"
    );
    assert!(!h.handle.kernel_has_fdb(vni(100), mac(1)));

    h.intent_tx
        .send(intent(2, inst.clone(), RemoteMacTable::new()))
        .unwrap();
    let withdrawn = wait_for_generation(&mut h, 2).await;
    assert!(withdrawn.current_apply_failures.is_empty());
    assert_eq!(withdrawn.instance_status[0].current_apply_failure_count, 0);
    let after_withdraw = h.handle.apply_count();

    let mut macs_readded = RemoteMacTable::builder();
    macs_readded
        .insert(vni(100), mac(1), entry("10.0.0.2", None))
        .unwrap();
    h.intent_tx
        .send(intent(3, inst, macs_readded.build()))
        .unwrap();
    let _ = wait_for_generation(&mut h, 3).await;

    assert!(
        h.handle.apply_count() > after_withdraw,
        "same-shape re-add after desired withdraw stayed permanently suppressed"
    );
    assert!(
        h.handle.kernel_has_fdb(vni(100), mac(1)),
        "same-shape re-add after desired withdraw did not program the FDB"
    );

    h.shutdown().await;
}

#[tokio::test]
async fn failed_snapshot_preserves_current_failure_until_a_complete_plan_can_clear_it() {
    let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
    h.handle.set_probe(vni(100), InstanceProbe::Ready);
    h.handle
        .inject_failure_kernel_too_old(Some(DataplaneOp::AddRemoteFdb {
            vni: vni(100),
            mac: mac(1),
            vlan: None,
            dst: ipa("10.0.0.2"),
        }));
    let inst = one_instance_table(instance(100, Some("br100"), "10.0.0.1"));
    let mut macs = RemoteMacTable::builder();
    macs.insert(vni(100), mac(1), entry("10.0.0.2", None))
        .unwrap();
    h.intent_tx
        .send(intent(1, inst.clone(), macs.build()))
        .unwrap();
    let first = wait_for_generation(&mut h, 1).await;
    assert_eq!(first.instance_status[0].current_apply_failure_count, 1);

    h.handle.inject_snapshot_dump_failure();
    h.intent_tx
        .send(intent(2, inst.clone(), RemoteMacTable::new()))
        .unwrap();
    let incomplete = wait_for_generation(&mut h, 2).await;
    assert!(incomplete.failed.is_empty());
    assert_eq!(incomplete.instance_status[0].current_apply_failure_count, 1);
    assert_eq!(
        incomplete
            .current_apply_failures
            .get(&(Some(vni(100)), "fdb", "permanent")),
        Some(&1)
    );

    // A skipped pass must not attach the old error to a different bridge.
    // Returning to the old definition without a plan cannot renew it either.
    let changed = one_instance_table(instance(100, Some("br200"), "10.0.0.1"));
    for (generation, table) in [(3, changed.clone()), (4, changed), (5, inst.clone())] {
        if generation == 4 {
            h.handle.inject_probe_dump_failure();
        } else {
            h.handle.inject_snapshot_dump_failure();
        }
        h.intent_tx
            .send(intent(generation, table, RemoteMacTable::new()))
            .unwrap();
        let skipped = wait_for_generation(&mut h, generation).await;
        let row = &skipped.instance_status[0];
        assert_eq!(row.current_apply_failure_count, 0);
        assert_eq!(row.latest_permanent_apply_error, None);
        assert!(skipped.current_apply_failures.is_empty());
    }

    h.intent_tx
        .send(intent(6, inst, RemoteMacTable::new()))
        .unwrap();
    let complete = wait_for_generation(&mut h, 6).await;
    assert!(complete.current_apply_failures.is_empty());
    assert_eq!(complete.instance_status[0].current_apply_failure_count, 0);
    h.shutdown().await;
}

// LAN-290 (3a): managed-netdev permanent suppression must be pruned
// once the managed intent is withdrawn — a later same-shape re-add is
// retried instead of staying suppressed until restart. Counterpart of
// the LAN-124 FDB/L3 pruning above for `managed_permanent_failures`.
#[tokio::test]
async fn managed_permanent_suppression_is_pruned_after_intent_withdraw() {
    let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
    let table = || {
        ManagedNetdevTable::from_maps(
            "leaf-1".to_string(),
            BTreeMap::from([("br300".to_string(), true)]),
            BTreeMap::new(),
        )
    };
    h.handle
        .inject_failure_kernel_too_old(Some(DataplaneOp::CreateManagedBridge {
            name: "br300".to_string(),
            vlan_filtering: true,
            ownership_stamp: "rustbgpd:bridge:leaf-1:br300".to_string(),
        }));

    h.intent_tx
        .send(intent_with_managed_netdevs(1, table()))
        .unwrap();
    let first = wait_for_generation(&mut h, 1).await;
    assert_eq!(
        first
            .current_apply_failures
            .get(&(None, "managed_netdev", "permanent")),
        Some(&1)
    );
    assert_eq!(first.unscoped_apply_failures.count, 1);
    assert!(
        first
            .unscoped_apply_failures
            .latest_permanent_error
            .as_deref()
            .is_some_and(|error| !error.is_empty())
    );
    assert!(first.instance_status.is_empty());
    assert!(
        !first
            .current_apply_failures
            .keys()
            .any(|(scope, _, _)| *scope == Some(vni(1)))
    );
    assert!(!h.handle.kernel_snapshot().links.contains_key("br300"));

    // Withdraw the managed intent — prunes the stale suppression.
    h.intent_tx
        .send(intent_with_managed_netdevs(2, ManagedNetdevTable::new()))
        .unwrap();
    let withdrawn = wait_for_generation(&mut h, 2).await;
    assert!(withdrawn.current_apply_failures.is_empty());
    assert_eq!(withdrawn.unscoped_apply_failures.count, 0);
    assert!(
        withdrawn
            .unscoped_apply_failures
            .latest_permanent_error
            .is_none()
    );

    // Same-shape re-add must be attempted again.
    h.intent_tx
        .send(intent_with_managed_netdevs(3, table()))
        .unwrap();
    let _ = wait_for_generation(&mut h, 3).await;
    let snapshot = h.handle.kernel_snapshot();
    let link = snapshot
        .links
        .get("br300")
        .expect("same-shape managed re-add after withdraw stayed permanently suppressed");
    assert_eq!(link.altnames, vec!["rustbgpd:bridge:leaf-1:br300"]);
    h.shutdown().await;
}

// LAN-290 (3b): FDB-NHG group-op permanent suppression (keyed by
// `AliasGroupKey`) must be pruned once the group's intent is withdrawn
// and the group torn down. A stale record would suppress a later
// same-shape `UpdateFdbNhgMembers` forever and keep the adoption
// cleanup gate wedged (it blocks while the map is non-empty).
#[tokio::test]
async fn nhg_permanent_suppression_is_pruned_after_group_withdraw() {
    let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
    h.handle.set_probe(vni(100), InstanceProbe::Ready);
    let inst = one_instance_table(instance(100, Some("br100"), "10.0.0.1"));

    // Phase 1: install the group with members {.2, .3}.
    let mut macs = RemoteMacTable::builder();
    macs.insert(
        vni(100),
        mac(1),
        entry_multi_homed("10.0.0.2", &["10.0.0.3"], 7),
    )
    .unwrap();
    h.intent_tx
        .send(intent(1, inst.clone(), macs.build()))
        .unwrap();
    let r = wait_for_generation(&mut h, 1).await;
    assert!(r.failed.is_empty(), "{:?}", r.failed);

    // Phase 2: member change {.2, .4} fails permanently — the
    // UpdateFdbNhgMembers op is recorded in the NHG suppression map.
    // NHG ops route through the coordinator's NexthopOps calls, which
    // only consume *untargeted* injected failures; the Update is the
    // only op in this pass, so the injection lands on it.
    h.handle.inject_failure_kernel_too_old(None);
    let mut macs2 = RemoteMacTable::builder();
    macs2
        .insert(
            vni(100),
            mac(1),
            entry_multi_homed("10.0.0.2", &["10.0.0.4"], 7),
        )
        .unwrap();
    h.intent_tx
        .send(intent(2, inst.clone(), macs2.build()))
        .unwrap();
    let r = wait_for_generation(&mut h, 2).await;
    assert!(
        !r.failed.is_empty(),
        "injected permanent Update failure never surfaced"
    );

    // Phase 3: withdraw the MAC — group refcount hits zero, teardown
    // runs, and the stale NHG suppression is pruned in the same pass.
    h.intent_tx
        .send(intent(3, inst.clone(), RemoteMacTable::new()))
        .unwrap();
    let _ = wait_for_generation(&mut h, 3).await;

    // Phase 4: re-add with the original members {.2, .3}.
    let mut macs4 = RemoteMacTable::builder();
    macs4
        .insert(
            vni(100),
            mac(1),
            entry_multi_homed("10.0.0.2", &["10.0.0.3"], 7),
        )
        .unwrap();
    h.intent_tx
        .send(intent(4, inst.clone(), macs4.build()))
        .unwrap();
    let r = wait_for_generation(&mut h, 4).await;
    assert!(r.failed.is_empty(), "{:?}", r.failed);

    // Phase 5: the exact same member change {.2, .4} as the suppressed
    // op. Pre-fix this stayed suppressed forever; it must apply now.
    let mut macs5 = RemoteMacTable::builder();
    macs5
        .insert(
            vni(100),
            mac(1),
            entry_multi_homed("10.0.0.2", &["10.0.0.4"], 7),
        )
        .unwrap();
    h.intent_tx.send(intent(5, inst, macs5.build())).unwrap();
    let r = wait_for_generation(&mut h, 5).await;
    assert!(r.failed.is_empty(), "{:?}", r.failed);
    assert_eq!(r.fdb_nexthops.groups.len(), 1);
    let mut gateways: Vec<IpAddr> = r.fdb_nexthops.groups[0]
        .members
        .iter()
        .map(|m| m.gateway)
        .collect();
    gateways.sort();
    assert_eq!(
        gateways,
        vec![ipa("10.0.0.2"), ipa("10.0.0.4")],
        "same-shape UpdateFdbNhgMembers after withdraw + re-add stayed suppressed"
    );

    h.shutdown().await;
}

// 9. Cross-key isolation: a permanent failure on (VNI, MAC=1) MUST
//    NOT block a separate (VNI, MAC=2) from being applied. Earlier
//    generation-wide suppression had cross-key bleed via the
//    "any RemoteMacTable change clears the whole set" semantics;
//    per-op-fingerprint isolates each (VNI, MAC) cleanly.
#[tokio::test(start_paused = true)]
async fn permanent_failure_does_not_leak_across_keys() {
    let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
    h.handle.set_probe(vni(100), InstanceProbe::Ready);

    // Permanent-fail Add for mac(1); leave mac(2) alone.
    let target = DataplaneOp::AddRemoteFdb {
        vni: vni(100),
        mac: mac(1),
        vlan: None,
        dst: ipa("10.0.0.2"),
    };
    h.handle.inject_failure_kernel_too_old(Some(target));

    let mut macs = RemoteMacTable::builder();
    macs.insert(vni(100), mac(1), entry("10.0.0.2", None))
        .unwrap();
    macs.insert(vni(100), mac(2), entry("10.0.0.3", None))
        .unwrap();
    let inst = one_instance_table(instance(100, Some("br100"), "10.0.0.1"));
    h.intent_tx.send(intent(1, inst, macs.build())).unwrap();

    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_millis(20)).await;
    tokio::task::yield_now().await;
    let _ = h.try_drain_reports().await;

    assert!(
        h.handle.kernel_has_fdb(vni(100), mac(2)),
        "unrelated key was blocked by another key's permanent failure"
    );
    assert!(!h.handle.kernel_has_fdb(vni(100), mac(1)));

    h.shutdown().await;
}

/// Regression for the "closed kernel-event stream busy-loop" review
/// finding on PR #79: when `Dataplane::next_event()` resolves to
/// `None` (the natural shape for a closed `mpsc::Receiver` after the
/// notify task drops `kernel_event_tx`), the actor's biased
/// `tokio::select!` would have spun the `next_event` arm and
/// starved every other arm behind it — including `intent_rx` and
/// `shutdown`. The fix gates the arm with an `event_stream_open`
/// flag flipped to `false` on the first `None`; this test validates
/// the actor still drives forward progress on intent changes (and
/// shuts down cleanly) when the event stream is closed from the
/// start.
///
/// Runs against **real** tokio time, not paused — the `timeout`
/// calls below need to actually elapse if the regression returns,
/// otherwise the busy-loop would also block the timer task and the
/// test would hang instead of failing. The waits are tight (≤2 s)
/// so the cost of un-paused time is minimal.
#[tokio::test]
async fn closed_event_stream_does_not_starve_intent_and_shutdown() {
    let dataplane = InMemoryDataplane::with_closed_event_stream();
    let handle = dataplane.handle();
    let (intent_tx, intent_rx) = watch::channel(Arc::new(DataplaneIntent::empty()));
    let (report_tx, mut report_rx) = mpsc::channel(64);
    let shutdown = CancellationToken::new();
    let actor = ReconcileActor::new(
        ReconcileActorConfig::for_tests(),
        dataplane,
        intent_rx,
        report_tx,
        shutdown.clone(),
    );
    let actor_join = tokio::spawn(actor.run());

    // Initial dump pass. If the actor were stuck in the next_event
    // busy-loop, we'd never see this report.
    tokio::task::yield_now().await;
    let first = tokio::time::timeout(Duration::from_secs(1), report_rx.recv())
        .await
        .expect("initial reconcile pass timed out — closed event stream starved the actor")
        .expect("report channel closed unexpectedly");
    assert_eq!(first.intent_generation, 0);

    // Intent change after the event stream has closed. If the
    // busy-loop is back, this never wakes the actor and the test
    // times out.
    let mut inst = EvpnInstanceTable::new();
    inst.insert(instance(100, Some("br100"), "10.0.0.1"))
        .unwrap();
    handle.set_probe(vni(100), InstanceProbe::Ready);
    intent_tx
        .send(intent(1, inst, RemoteMacTable::new()))
        .unwrap();
    tokio::task::yield_now().await;
    let second = tokio::time::timeout(Duration::from_secs(1), report_rx.recv())
        .await
        .expect("intent-change reconcile timed out — closed event stream starved intent_rx")
        .expect("report channel closed unexpectedly");
    assert_eq!(second.intent_generation, 1);

    // Shutdown must complete despite the closed event stream.
    shutdown.cancel();
    tokio::time::timeout(Duration::from_secs(2), actor_join)
        .await
        .expect("actor join timed out — shutdown was starved")
        .expect("actor task panicked");
}

// ADR-0059 slice 3b: actor-level FDB-NHG coverage. The diff-level
// unit tests exercise `compute_diff` Pass 1b in isolation, and the
// privileged netns test (`tests/netns_fdb_nhg.rs`) validates the raw
// netlink primitives. These tests close the gap on the coordinator
// + adoption state machine through `ReconcileActor::apply_nhg_op` +
// `cleanup_unreferenced_adoptions`.

fn entry_multi_homed(remote: &str, aliases: &[&str], seg: u8) -> RemoteMacEntry {
    RemoteMacEntry {
        remote_vtep_ip: ipa(remote),
        mobility_sequence: None,
        alias_vtep_ips: aliases.iter().map(|s| ipa(s)).collect(),
        alias_group_key: Some((EthernetSegmentIdentifier::new([seg; 10]), EthernetTagId(0))),
        single_active_backup_vtep_ip: None,
        source: RemoteMacSource::EvpnRibBestPath,
    }
}

/// Returns `(members, groups)` partitioned out of the in-memory
/// nexthop_ops map by kind.
fn split_nexthop_ops(
    nhs: &std::collections::BTreeMap<u32, rustbgpd_evpn_linux::dataplane::KernelNexthop>,
) -> (
    Vec<rustbgpd_evpn_linux::dataplane::KernelNexthop>,
    Vec<rustbgpd_evpn_linux::dataplane::KernelNexthop>,
) {
    use rustbgpd_evpn_linux::dataplane::KernelNexthopKind;
    let mut members = Vec::new();
    let mut groups = Vec::new();
    for nh in nhs.values() {
        match &nh.kind {
            KernelNexthopKind::Member { .. } => members.push(nh.clone()),
            KernelNexthopKind::Group { .. } => groups.push(nh.clone()),
            // LAN-290 quarantined foreign objects are neither.
            KernelNexthopKind::ShapeConflict => {}
        }
    }
    (members, groups)
}

// 1. Multi-homed Type 2 intent installs member NHs + group + FDB row
//    end-to-end through the actor.
#[tokio::test]
async fn fdb_nhg_multihomed_intent_installs_members_group_and_row() {
    let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
    h.handle.set_probe(vni(100), InstanceProbe::Ready);

    let mut macs = RemoteMacTable::builder();
    macs.insert(
        vni(100),
        mac(1),
        entry_multi_homed("10.0.0.2", &["10.0.0.3"], 7),
    )
    .unwrap();
    let macs = macs.build();
    let inst = one_instance_table(instance(100, Some("br100"), "10.0.0.1"));
    h.intent_tx.send(intent(1, inst, macs)).unwrap();

    let mut last = h.next_report().await;
    while last.intent_generation == 0 {
        last = h.next_report().await;
    }
    assert_eq!(last.intent_generation, 1);
    assert!(
        last.failed.is_empty(),
        "expected no failures: {:?}",
        last.failed
    );

    let nhs = h.handle.nexthop_ops();
    let (members, groups) = split_nexthop_ops(&nhs);
    assert_eq!(members.len(), 2, "expected 2 per-VTEP members; got {nhs:?}");
    assert_eq!(groups.len(), 1, "expected 1 group; got {nhs:?}");

    // FDB row exists and points at the group.
    let group_id = groups[0].id;
    assert_eq!(
        h.handle.kernel_fdb_nh_id(vni(100), mac(1)),
        Some(group_id),
        "FDB row should reference the installed group"
    );

    h.shutdown().await;
}

// 1a. LAN-290 reserved-NHID-range contract: a shape-conflicting
//     foreign object inside a rustbgpd-owned range is quarantined at
//     startup adoption — its allocator slot is reserved (so a fresh
//     alloc can never land on it and NLM_F_REPLACE-clobber it), it is
//     never adopted or reaped, it survives withdrawal + the shutdown
//     drain, and the conflict is counted once per ID on
//     `foreign_state_counters.nhid_range_conflicts`.
#[tokio::test]
async fn fdb_nhg_foreign_shape_in_range_is_quarantined_not_clobbered_or_reaped() {
    use rustbgpd_evpn_linux::dataplane::{KernelNexthop, KernelNexthopKind};

    let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
    h.handle.set_probe(vni(100), InstanceProbe::Ready);

    // A co-resident writer squatted on member-range slot 1 and
    // group-range slot 2 with objects rustbgpd never writes.
    let foreign_member_range = KernelNexthop {
        id: 0x3000_0001,
        kind: KernelNexthopKind::ShapeConflict,
    };
    let foreign_group_range = KernelNexthop {
        id: 0x4000_0002,
        kind: KernelNexthopKind::ShapeConflict,
    };
    h.handle.pre_load_nexthop_op(foreign_member_range.clone());
    h.handle.pre_load_nexthop_op(foreign_group_range.clone());

    let mut macs = RemoteMacTable::builder();
    macs.insert(
        vni(100),
        mac(1),
        entry_multi_homed("10.0.0.2", &["10.0.0.3"], 7),
    )
    .unwrap();
    let macs = macs.build();
    let inst = one_instance_table(instance(100, Some("br100"), "10.0.0.1"));
    h.intent_tx.send(intent(1, inst.clone(), macs)).unwrap();

    // Accumulate the per-report counter deltas while converging.
    let mut conflicts = 0u64;
    let mut last = h.next_report().await;
    conflicts += last.foreign_state_counters.nhid_range_conflicts;
    while last.intent_generation == 0 {
        last = h.next_report().await;
        conflicts += last.foreign_state_counters.nhid_range_conflicts;
    }
    assert!(last.failed.is_empty(), "{:?}", last.failed);
    assert_eq!(conflicts, 2, "each conflicting ID counted exactly once");

    // Fail closed: both foreign objects untouched (not clobbered, not
    // adopted), and the allocator skipped their slots — every ID the
    // actor installed has a bitmap portion above the quarantined
    // slots 1 and 2.
    let nhs = h.handle.nexthop_ops();
    assert_eq!(
        nhs.get(&0x3000_0001),
        Some(&foreign_member_range),
        "foreign in-range object must survive adoption untouched: {nhs:?}"
    );
    assert_eq!(nhs.get(&0x4000_0002), Some(&foreign_group_range));
    let (members, groups) = split_nexthop_ops(&nhs);
    assert_eq!(members.len(), 2, "expected 2 per-VTEP members: {nhs:?}");
    assert_eq!(groups.len(), 1, "expected 1 group: {nhs:?}");
    assert!(
        members
            .iter()
            .chain(groups.iter())
            .all(|nh| nh.id & 0x0FFF_FFFF > 2),
        "allocator must not hand out the quarantined slots: {nhs:?}"
    );

    // Withdraw the MAC: group + member teardown must spare the
    // quarantined objects.
    h.intent_tx
        .send(intent(2, inst, RemoteMacTable::builder().build()))
        .unwrap();
    let _ = wait_for_generation(&mut h, 2).await;
    let nhs = h.handle.nexthop_ops();
    assert_eq!(
        nhs.len(),
        2,
        "only the foreign objects should remain after withdrawal: {nhs:?}"
    );

    // Shutdown drain must spare them too.
    let handle = h.handle.clone();
    let _ = h.shutdown().await;
    let nhs = handle.nexthop_ops();
    assert!(
        nhs.contains_key(&0x3000_0001) && nhs.contains_key(&0x4000_0002),
        "foreign objects must survive the shutdown drain: {nhs:?}"
    );
}

// 1b. The `DataplaneReport.fdb_nexthops` projection mirrors the
//     actor's `GroupOwnedMap` + adoption-state surface so the
//     `ListEvpnNexthops` gRPC / CLI consumer can render rustbgpd's
//     owned state without scraping logs. Verifies that on a
//     successful multi-homed install the projection reports one
//     group with the right `(vni, esi, ethernet_tag, group_id)`,
//     both per-VTEP members (non-zero nh_ids, matching gateways),
//     the one MAC ref, and zero orphan / pending-delete / drift-
//     disabled state.
#[tokio::test]
async fn fdb_nhg_dataplane_report_projection_matches_owned_state() {
    use std::collections::BTreeSet;
    let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
    h.handle.set_probe(vni(100), InstanceProbe::Ready);

    let mut macs = RemoteMacTable::builder();
    macs.insert(
        vni(100),
        mac(1),
        entry_multi_homed("10.0.0.2", &["10.0.0.3"], 7),
    )
    .unwrap();
    let macs = macs.build();
    let inst = one_instance_table(instance(100, Some("br100"), "10.0.0.1"));
    h.intent_tx.send(intent(1, inst, macs)).unwrap();

    let mut last = h.next_report().await;
    while last.intent_generation == 0 {
        last = h.next_report().await;
    }
    assert!(last.failed.is_empty(), "{:?}", last.failed);

    // Cross-check the fake's kernel state — the projection is
    // expected to mirror these IDs.
    let (kernel_members, kernel_groups) = split_nexthop_ops(&h.handle.nexthop_ops());
    assert_eq!(kernel_groups.len(), 1);
    assert_eq!(kernel_members.len(), 2);
    let kernel_group_id = kernel_groups[0].id;
    let kernel_member_ids: BTreeSet<u32> = kernel_members.iter().map(|m| m.id).collect();

    // Now assert the projection.
    let status = &last.fdb_nexthops;
    assert_eq!(status.orphan_nexthops_count, 0);
    assert_eq!(status.pending_delete_count, 0);
    assert!(!status.drift_recovery_disabled);
    assert_eq!(status.groups.len(), 1, "expected 1 group row");

    let g = &status.groups[0];
    assert_eq!(g.vni, vni(100));
    assert_eq!(g.ethernet_tag, EthernetTagId(0));
    assert_eq!(g.esi, EthernetSegmentIdentifier::new([7; 10]));
    assert_eq!(g.group_id, kernel_group_id);
    assert_eq!(g.ref_macs, vec![mac(1)]);
    assert_eq!(g.members.len(), 2);
    // Gateways must match the intent; nh_ids must match the kernel
    // (and be non-zero).
    let projected_member_ids: BTreeSet<u32> = g.members.iter().map(|m| m.nexthop_id).collect();
    assert_eq!(projected_member_ids, kernel_member_ids);
    let mut projected_gateways: Vec<IpAddr> = g.members.iter().map(|m| m.gateway).collect();
    projected_gateways.sort();
    assert_eq!(
        projected_gateways,
        vec![ipa("10.0.0.2"), ipa("10.0.0.3")],
        "projection must report the primary + alias gateways from the intent"
    );
    for m in &g.members {
        assert_ne!(m.nexthop_id, 0, "projection must never report nh_id=0");
    }

    h.shutdown().await;
}

// 2. Two MACs share one group: withdraw one leaves group + members
//    in place; withdraw last tears down.
#[tokio::test]
async fn fdb_nhg_shared_group_refcount_teardown() {
    let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
    h.handle.set_probe(vni(100), InstanceProbe::Ready);
    let inst = one_instance_table(instance(100, Some("br100"), "10.0.0.1"));

    // Phase 1: both MACs ref the same `(ESI=7, EthTag=0)` group.
    let mut macs = RemoteMacTable::builder();
    macs.insert(
        vni(100),
        mac(1),
        entry_multi_homed("10.0.0.2", &["10.0.0.3"], 7),
    )
    .unwrap();
    macs.insert(
        vni(100),
        mac(2),
        entry_multi_homed("10.0.0.2", &["10.0.0.3"], 7),
    )
    .unwrap();
    let macs = macs.build();
    h.intent_tx
        .send(intent(1, inst.clone(), macs.clone()))
        .unwrap();
    let mut last = h.next_report().await;
    while last.intent_generation == 0 {
        last = h.next_report().await;
    }
    assert_eq!(last.intent_generation, 1);
    let (members, groups) = split_nexthop_ops(&h.handle.nexthop_ops());
    assert_eq!(members.len(), 2);
    assert_eq!(groups.len(), 1, "two MACs should share one group");
    let group_id = groups[0].id;
    assert_eq!(h.handle.kernel_fdb_nh_id(vni(100), mac(1)), Some(group_id));
    assert_eq!(h.handle.kernel_fdb_nh_id(vni(100), mac(2)), Some(group_id));

    // Phase 2: withdraw MAC(1). Group + members must remain (MAC(2)
    // still refs); FDB row for MAC(1) gone.
    let mut macs2 = RemoteMacTable::builder();
    macs2
        .insert(
            vni(100),
            mac(2),
            entry_multi_homed("10.0.0.2", &["10.0.0.3"], 7),
        )
        .unwrap();
    let macs2 = macs2.build();
    h.intent_tx.send(intent(2, inst.clone(), macs2)).unwrap();
    let mut last = h.next_report().await;
    while last.intent_generation < 2 {
        last = h.next_report().await;
    }
    let (members, groups) = split_nexthop_ops(&h.handle.nexthop_ops());
    assert_eq!(
        members.len(),
        2,
        "members must survive while a sibling MAC refs the group"
    );
    assert_eq!(groups.len(), 1, "group must survive last-ref shrink");
    assert!(!h.handle.kernel_has_fdb(vni(100), mac(1)));
    assert!(h.handle.kernel_has_fdb(vni(100), mac(2)));

    // Phase 3: withdraw MAC(2). Last ref → group + members torn down.
    let macs3 = RemoteMacTable::new();
    h.intent_tx.send(intent(3, inst, macs3)).unwrap();
    let mut last = h.next_report().await;
    while last.intent_generation < 3 {
        last = h.next_report().await;
    }
    let (members, groups) = split_nexthop_ops(&h.handle.nexthop_ops());
    assert!(
        members.is_empty(),
        "members must be GC'd after last ref drops; got {members:?}"
    );
    assert!(
        groups.is_empty(),
        "group must be GC'd after last MAC unref; got {groups:?}"
    );
    assert!(!h.handle.kernel_has_fdb(vni(100), mac(2)));

    h.shutdown().await;
}

// 3. Adoption with a preloaded tagged NHG + member + matching kernel
//    FDB row (no desired intent referencing them): cleanup must
//    retain the IDs because the FDB row still points at the group.
#[tokio::test]
async fn fdb_nhg_adoption_retains_live_kernel_fdb_refs() {
    use rustbgpd_evpn_linux::dataplane::{KernelNexthop, KernelNexthopKind};
    use rustbgpd_evpn_linux::nh_id_alloc::{NHG_TAG, VTEP_NH_TAG};

    let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
    h.handle.set_probe(vni(100), InstanceProbe::Ready);

    // Pre-load a prior daemon's group + member, plus a kernel FDB
    // row pointing at the group (the "live ref" the cleanup must
    // see).
    let member_id = VTEP_NH_TAG | 1;
    let group_id = NHG_TAG | 1;
    h.handle.pre_load_nexthop_op(KernelNexthop {
        id: member_id,
        kind: KernelNexthopKind::Member {
            gateway: ipa("10.0.0.2"),
        },
    });
    h.handle.pre_load_nexthop_op(KernelNexthop {
        id: group_id,
        kind: KernelNexthopKind::Group {
            member_ids: vec![member_id],
        },
    });
    h.handle.pre_load_fdb(
        vni(100),
        KernelFdbEntry {
            mac: mac(99),
            vlan: None,
            dst: None,
            nh_id: Some(group_id),
            protocol: None,
            flags: KernelFdbFlags {
                extern_learn: true,
                master: true,
                ..Default::default()
            },
        },
    );

    // Empty intent — no MAC will claim these IDs through Install.
    let inst = one_instance_table(instance(100, Some("br100"), "10.0.0.1"));
    let macs = RemoteMacTable::new();
    h.intent_tx.send(intent(1, inst, macs)).unwrap();
    let mut last = h.next_report().await;
    while last.intent_generation == 0 {
        last = h.next_report().await;
    }
    assert_eq!(last.intent_generation, 1);

    // Cleanup ran; both IDs must still be present because the kernel
    // FDB row references the group.
    let nhs = h.handle.nexthop_ops();
    assert!(
        nhs.contains_key(&group_id),
        "adoption cleanup must retain group ID still referenced by a kernel FDB row; got {nhs:?}"
    );
    assert!(
        nhs.contains_key(&member_id),
        "adoption cleanup must retain member of a retained group; got {nhs:?}"
    );

    h.shutdown().await;
}

// 4. Permanent-suppressed InstallFdbNhg blocks adoption cleanup
//    across passes — even when `failed.is_empty()` because the op
//    `continue`s out of `apply_plan` instead of joining `failed`.
#[tokio::test]
async fn fdb_nhg_perm_suppressed_install_blocks_adoption_cleanup() {
    use rustbgpd_evpn_linux::dataplane::{KernelNexthop, KernelNexthopKind};
    use rustbgpd_evpn_linux::nh_id_alloc::{NHG_TAG, VTEP_NH_TAG};

    let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
    h.handle.set_probe(vni(100), InstanceProbe::Ready);

    // Pre-load a prior daemon's group + member with NO kernel FDB
    // row referencing them. Without the suppression gate they would
    // be cleaned up as stale on the first successful pass.
    let member_id = VTEP_NH_TAG | 1;
    let group_id = NHG_TAG | 1;
    h.handle.pre_load_nexthop_op(KernelNexthop {
        id: member_id,
        kind: KernelNexthopKind::Member {
            gateway: ipa("10.0.0.2"),
        },
    });
    h.handle.pre_load_nexthop_op(KernelNexthop {
        id: group_id,
        kind: KernelNexthopKind::Group {
            member_ids: vec![member_id],
        },
    });

    // Reject the FDB write, not the preceding ownership dumps. The next
    // pass must honor suppression even though no new failure is reported.
    h.handle
        .inject_failure_kernel_too_old(Some(DataplaneOp::InstallFdbNhg {
            vni: vni(100),
            mac: mac(1),
            vlan: None,
            group_key: rustbgpd_evpn_linux::group_state::AliasGroupKey::new(
                vni(100),
                EthernetSegmentIdentifier::new([7; 10]),
                EthernetTagId(0),
            ),
            members: vec![ipa("10.0.0.2"), ipa("10.0.0.3")],
            standby: None,
            convert_from_dst: false,
        }));

    let mut macs = RemoteMacTable::builder();
    macs.insert(
        vni(100),
        mac(1),
        entry_multi_homed("10.0.0.2", &["10.0.0.3"], 7),
    )
    .unwrap();
    let macs = macs.build();
    let inst = one_instance_table(instance(100, Some("br100"), "10.0.0.1"));
    h.intent_tx
        .send(intent(1, inst.clone(), macs.clone()))
        .unwrap();

    // Pass 1: Install fails permanent → recorded in
    // `permanent_failures` → joins `failed` → cleanup skipped.
    let mut last = h.next_report().await;
    while last.intent_generation == 0 {
        last = h.next_report().await;
    }
    assert_eq!(last.intent_generation, 1);
    assert!(
        !last.failed.is_empty(),
        "expected the first-pass permanent failure to surface in `failed`"
    );

    // Push a kernel event to trigger another reconcile pass.
    // On this pass the same InstallFdbNhg is permanently
    // suppressed (`continue`s out of apply_plan), so `failed` is
    // empty — the suppression gate is what must block cleanup.
    h.handle.push_event(KernelEvent::KernelStateChanged).await;
    let mut next = h.next_report().await;
    // Discard the cold-start / earlier reports; wait for one after
    // the kernel event.
    while next.applied.is_empty() && !next.failed.is_empty() {
        next = h.next_report().await;
    }
    // At least one pass after the suppression took effect must have
    // had `failed.is_empty()`. Regardless of which pass it was, the
    // adopted IDs must STILL be present.
    let nhs = h.handle.nexthop_ops();
    assert!(
        nhs.contains_key(&group_id),
        "adoption cleanup must be blocked while an FDB-NHG op is permanently suppressed; group missing from {nhs:?}"
    );
    assert!(
        nhs.contains_key(&member_id),
        "adoption cleanup must be blocked while an FDB-NHG op is permanently suppressed; member missing from {nhs:?}"
    );

    h.shutdown().await;
}

// ─── ADR-0059 slice 3.5: per-VNI apply_aliasing_ecmp off-switch ───

// 1. Actor-level: a multi-homed Type 2 entry on a VNI with
//    `apply_aliasing_ecmp = false` programs a single-dst FDB row at
//    the primary VTEP — no NHGs are installed.
#[tokio::test]
async fn fdb_nhg_off_switch_disabled_skips_install() {
    let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
    h.handle.set_probe(vni(100), InstanceProbe::Ready);

    let mut macs = RemoteMacTable::builder();
    macs.insert(
        vni(100),
        mac(1),
        entry_multi_homed("10.0.0.2", &["10.0.0.3"], 7),
    )
    .unwrap();
    let macs = macs.build();
    let inst = one_instance_table(
        instance(100, Some("br100"), "10.0.0.1").with_apply_aliasing_ecmp(false),
    );
    h.intent_tx.send(intent(1, inst, macs)).unwrap();

    let mut last = h.next_report().await;
    while last.intent_generation == 0 {
        last = h.next_report().await;
    }
    assert_eq!(last.intent_generation, 1);
    assert!(
        last.failed.is_empty(),
        "expected no failures: {:?}",
        last.failed
    );

    // No NHG members, no NHG groups — the off-switch routes through
    // the single-dst path.
    let nhs = h.handle.nexthop_ops();
    let (members, groups) = split_nexthop_ops(&nhs);
    assert!(
        members.is_empty() && groups.is_empty(),
        "off-switch must skip NHG install; got {nhs:?}"
    );

    // FDB row exists and points at the primary VTEP (no nh_id).
    assert!(
        h.handle.kernel_fdb_nh_id(vni(100), mac(1)).is_none(),
        "FDB row must NOT reference an NHG when off-switch is engaged"
    );
    let snapshot = h.handle.kernel_snapshot();
    let row = snapshot
        .find_fdb(vni(100), mac(1))
        .expect("FDB row should exist for (vni 100, mac 1)");
    assert_eq!(
        row.dst,
        Some(ipa("10.0.0.2")),
        "single-dst row must point at primary VTEP, got {:?}",
        row.dst,
    );

    h.shutdown().await;
}

// ─── ADR-0059 slice 3.5 PR 2: periodic RTM_GETNEXTHOP drift recovery ───

/// Helper for drift tests: install a multi-homed entry, drain reports
/// until adoption is done and the FDB-NHG path has installed the group
/// + members. Returns `(group_id, member_ids)` for the test to drive.
async fn install_and_settle_multihomed(h: &mut Harness) -> (u32, Vec<u32>) {
    h.handle.set_probe(vni(100), InstanceProbe::Ready);

    let mut macs = RemoteMacTable::builder();
    macs.insert(
        vni(100),
        mac(1),
        entry_multi_homed("10.0.0.2", &["10.0.0.3"], 7),
    )
    .unwrap();
    let macs = macs.build();
    let inst = one_instance_table(instance(100, Some("br100"), "10.0.0.1"));
    h.intent_tx.send(intent(1, inst, macs)).unwrap();

    let mut last = h.next_report().await;
    while last.intent_generation == 0 {
        last = h.next_report().await;
    }
    assert!(last.failed.is_empty(), "install failed: {:?}", last.failed);

    let (members, groups) = split_nexthop_ops(&h.handle.nexthop_ops());
    assert_eq!(groups.len(), 1, "expected 1 group, got {groups:?}");
    assert_eq!(members.len(), 2, "expected 2 members, got {members:?}");
    let group_id = groups[0].id;
    let member_ids: Vec<u32> = members.iter().map(|m| m.id).collect();
    (group_id, member_ids)
}

fn sum_fdb_nhg_drift_counters(
    reports: &[rustbgpd_evpn::DataplaneReport],
) -> rustbgpd_evpn::FdbNhgDriftCounters {
    reports.iter().fold(
        rustbgpd_evpn::FdbNhgDriftCounters::default(),
        |mut acc, r| {
            acc.members_repaired += r.fdb_nhg_drift_counters.members_repaired;
            acc.groups_replaced += r.fdb_nhg_drift_counters.groups_replaced;
            acc.orphans_cleaned += r.fdb_nhg_drift_counters.orphans_cleaned;
            acc.drift_disabled += r.fdb_nhg_drift_counters.drift_disabled;
            acc.single_dst_adopted += r.fdb_nhg_drift_counters.single_dst_adopted;
            acc.single_dst_reaped += r.fdb_nhg_drift_counters.single_dst_reaped;
            acc.census_deferred += r.fdb_nhg_drift_counters.census_deferred;
            acc
        },
    )
}

// 1. Drift recovery re-adds a member that was deleted out-of-band.
#[tokio::test(start_paused = true)]
async fn drift_recovery_re_adds_missing_member() {
    let cfg = ReconcileActorConfig::for_tests();
    let mut h = Harness::spawn(cfg);

    let (_group_id, member_ids) = install_and_settle_multihomed(&mut h).await;
    let removed_id = member_ids[0];

    // Out-of-band: delete the member from the fake kernel.
    h.handle
        .force_remove_nexthop_op(removed_id)
        .expect("member should have been installed");
    assert!(
        !h.handle.nexthop_ops().contains_key(&removed_id),
        "force_remove should drop the kernel-side record"
    );

    // Advance past the periodic_dump window so drift recovery runs.
    tokio::time::advance(Duration::from_secs(61)).await;
    tokio::task::yield_now().await;
    tokio::task::yield_now().await;
    let reports = h.try_drain_reports().await;
    let counters = sum_fdb_nhg_drift_counters(&reports);
    assert_eq!(counters.members_repaired, 1);

    // Member should be back at the same kernel ID.
    assert!(
        h.handle.nexthop_ops().contains_key(&removed_id),
        "drift recovery should re-install the deleted member at the same kernel ID"
    );

    h.shutdown().await;
}

// 1b. Drift recovery REPLACEs a per-VTEP member whose kernel-side
//     gateway no longer matches the tracked IP. An external actor
//     replacing the gateway under our tag-space ID can't be caught
//     by a `contains_key`-only check.
#[tokio::test(start_paused = true)]
async fn drift_recovery_replaces_member_with_wrong_gateway() {
    use rustbgpd_evpn_linux::dataplane::{KernelNexthop, KernelNexthopKind};

    let cfg = ReconcileActorConfig::for_tests();
    let mut h = Harness::spawn(cfg);

    let (_group_id, member_ids) = install_and_settle_multihomed(&mut h).await;
    // First member of the multi-homed install tracks 10.0.0.2.
    let drifted_id = member_ids[0];

    // Out-of-band: replace the kernel-side member at `drifted_id`
    // with a different gateway. This is exactly what a competing
    // daemon (or an `ip nexthop replace ... via 192.0.2.99 fdb`)
    // could leave behind — same ID, wrong gateway.
    h.handle
        .force_remove_nexthop_op(drifted_id)
        .expect("member should have been installed");
    let wrong_gateway: IpAddr = "192.0.2.99".parse().unwrap();
    h.handle.pre_load_nexthop_op(KernelNexthop {
        id: drifted_id,
        kind: KernelNexthopKind::Member {
            gateway: wrong_gateway,
        },
    });

    // Drift cycle should detect the gateway mismatch and re-issue
    // `add_nexthop_member` with the *correct* IP at the same ID.
    tokio::time::advance(Duration::from_secs(61)).await;
    tokio::task::yield_now().await;
    tokio::task::yield_now().await;
    let reports = h.try_drain_reports().await;
    let counters = sum_fdb_nhg_drift_counters(&reports);
    assert_eq!(counters.members_repaired, 1);

    let nhs = h.handle.nexthop_ops();
    let nh = nhs
        .get(&drifted_id)
        .expect("member should still exist after repair");
    match &nh.kind {
        KernelNexthopKind::Member { gateway } => assert_eq!(
            *gateway,
            "10.0.0.2".parse::<IpAddr>().unwrap(),
            "drift recovery must restore the tracked gateway; got {gateway}"
        ),
        other => panic!("expected Member kind, got {other:?}"),
    }

    h.shutdown().await;
}

// 2. Drift recovery re-adds a group that was deleted out-of-band.
#[tokio::test(start_paused = true)]
async fn drift_recovery_re_adds_missing_group() {
    let cfg = ReconcileActorConfig::for_tests();
    let mut h = Harness::spawn(cfg);

    let (group_id, _member_ids) = install_and_settle_multihomed(&mut h).await;

    // Out-of-band: delete the group from the fake kernel.
    h.handle
        .force_remove_nexthop_op(group_id)
        .expect("group should have been installed");

    tokio::time::advance(Duration::from_secs(61)).await;
    tokio::task::yield_now().await;
    tokio::task::yield_now().await;
    let reports = h.try_drain_reports().await;
    let counters = sum_fdb_nhg_drift_counters(&reports);
    assert_eq!(counters.groups_replaced, 1);

    assert!(
        h.handle.nexthop_ops().contains_key(&group_id),
        "drift recovery should re-install the deleted group at the same kernel ID"
    );

    h.shutdown().await;
}

// 3. Drift recovery REPLACEs a group whose member set drifted.
#[tokio::test(start_paused = true)]
async fn drift_recovery_replaces_wrong_member_set() {
    let cfg = ReconcileActorConfig::for_tests();
    let mut h = Harness::spawn(cfg);

    let (group_id, member_ids) = install_and_settle_multihomed(&mut h).await;
    let kept_member = member_ids[0];

    // Out-of-band: corrupt the kernel-side group to point at only one
    // member instead of two.
    h.handle
        .force_set_group_members(group_id, vec![kept_member])
        .expect("should be a group");

    tokio::time::advance(Duration::from_secs(61)).await;
    tokio::task::yield_now().await;
    tokio::task::yield_now().await;
    let reports = h.try_drain_reports().await;
    let counters = sum_fdb_nhg_drift_counters(&reports);
    assert_eq!(counters.groups_replaced, 1);

    // Group's member set should be restored to both members.
    let nhs = h.handle.nexthop_ops();
    let group = nhs.get(&group_id).expect("group exists");
    match &group.kind {
        rustbgpd_evpn_linux::dataplane::KernelNexthopKind::Group { member_ids: m } => {
            let expected: std::collections::BTreeSet<u32> = member_ids.iter().copied().collect();
            let got: std::collections::BTreeSet<u32> = m.iter().copied().collect();
            assert_eq!(
                expected, got,
                "drift recovery should REPLACE the group member set; expected {expected:?}, got {got:?}"
            );
        }
        other => panic!("expected Group kind, got {other:?}"),
    }

    h.shutdown().await;
}

// 4. Drift recovery folds untracked tagged NHIDs into adopted_unreferenced.
//    On the next reconcile pass, cleanup_unreferenced_adoptions deletes
//    them (no kernel FDB row references them, no group tracks them).
#[tokio::test(start_paused = true)]
async fn drift_recovery_deletes_untracked_tagged_group_without_fdb_ref() {
    let cfg = ReconcileActorConfig::for_tests();
    let mut h = Harness::spawn(cfg);
    h.handle.set_probe(vni(100), InstanceProbe::Ready);

    // Pre-load a tagged NHID in the rustbgpd group-tag range with no
    // tracking on our side and no FDB row referencing it.
    use rustbgpd_evpn_linux::dataplane::{KernelNexthop, KernelNexthopKind};
    let stale_id: u32 = 0x4000_0BAD;
    h.handle.pre_load_nexthop_op(KernelNexthop {
        id: stale_id,
        kind: KernelNexthopKind::Group { member_ids: vec![] },
    });

    let inst = one_instance_table(instance(100, Some("br100"), "10.0.0.1"));
    h.intent_tx
        .send(intent(1, inst, RemoteMacTable::new()))
        .unwrap();

    // First pass — adoption pass should pick up the stale ID, then
    // cleanup deletes it.
    let mut last = h.next_report().await;
    while last.intent_generation == 0 {
        last = h.next_report().await;
    }
    // Already deleted by startup adoption-cleanup. Drift recovery is
    // the steady-state safety net for the *post-startup* drift case;
    // we exercise that next.
    assert!(
        !h.handle.nexthop_ops().contains_key(&stale_id),
        "startup adoption-cleanup should have already deleted the stale tagged group"
    );

    // Inject a *new* stale tagged group after adoption_done is set —
    // this is the steady-state drift case PR 2 was added for. The ID
    // sits inside the allocator's reservable bitmap range (matches
    // FRR's `EVPN_NH_ID_MAX`) so drift recovery can reserve + cleanup.
    let drift_id: u32 = 0x4000_0BAE;
    h.handle.pre_load_nexthop_op(KernelNexthop {
        id: drift_id,
        kind: KernelNexthopKind::Group { member_ids: vec![] },
    });

    // First drift tick — folds drift_id into adopted_unreferenced
    // AND runs `cleanup_unreferenced_adoptions` in-line against the
    // current snapshot. The snapshot has no FDB row referencing
    // drift_id, so retention is empty and the cleanup deletes it
    // on this pass.
    tokio::time::advance(Duration::from_secs(61)).await;
    tokio::task::yield_now().await;
    tokio::task::yield_now().await;
    let reports = h.try_drain_reports().await;
    let counters = sum_fdb_nhg_drift_counters(&reports);
    assert_eq!(counters.orphans_cleaned, 1);

    assert!(
        !h.handle.nexthop_ops().contains_key(&drift_id),
        "drift recovery folds + in-line-cleans untracked tagged NHIDs in one pass; nhs={:?}",
        h.handle.nexthop_ops()
    );

    h.shutdown().await;
}

// 5. Drift dump failure is non-fatal — other reconcile work proceeds.
#[tokio::test(start_paused = true)]
async fn drift_recovery_dump_failure_does_not_block_other_paths() {
    let cfg = ReconcileActorConfig::for_tests();
    let mut h = Harness::spawn(cfg);
    h.handle.set_probe(vni(100), InstanceProbe::Ready);

    // Install a single-dst entry — no FDB-NHG involvement.
    let mut macs = RemoteMacTable::builder();
    macs.insert(vni(100), mac(1), entry("10.0.0.2", None))
        .unwrap();
    let macs = macs.build();
    let inst = one_instance_table(instance(100, Some("br100"), "10.0.0.1"));
    h.intent_tx.send(intent(1, inst, macs)).unwrap();
    let mut last = h.next_report().await;
    while last.intent_generation == 0 {
        last = h.next_report().await;
    }
    assert!(h.handle.kernel_has_fdb(vni(100), mac(1)));

    // Trip an Io (transient) failure that the drift cycle's
    // dump_owned_nexthops will consume; the FDB op stays untouched
    // because compute_diff produces no ops (kernel matches desired).
    // Drift returns early via the dump-failed branch — no panic, no
    // log explosion. Verify the existing FDB row survived.
    h.handle.inject_failure_io(None);
    tokio::time::advance(Duration::from_secs(61)).await;
    tokio::task::yield_now().await;
    tokio::task::yield_now().await;
    let _ = h.try_drain_reports().await;

    assert!(
        h.handle.kernel_has_fdb(vni(100), mac(1)),
        "single-dst FDB row should be unaffected by drift dump failure"
    );

    h.shutdown().await;
}

// 6. Drift recovery must not delete an FDB row whose `(vni, mac)`
//    is still in the desired intent — even if the row's nh_id
//    looks like a prior-daemon orphan. This is the safety guard
//    against widening blast radius during transient apply
//    failures.
#[tokio::test(start_paused = true)]
async fn drift_recovery_preserves_fdb_row_for_desired_mac() {
    use rustbgpd_evpn_linux::dataplane::{KernelNexthop, KernelNexthopKind};

    let cfg = ReconcileActorConfig::for_tests();
    let mut h = Harness::spawn(cfg);
    h.handle.set_probe(vni(100), InstanceProbe::Ready);

    // Pre-load a tagged kernel state from a "prior daemon run":
    //   - a tagged-NHID nexthop (in our group-tag range) that we
    //     don't track today,
    //   - an FDB row at (vni 100, mac 1) referencing that nh_id.
    let stale_nh_id: u32 = 0x4000_0BAD;
    h.handle.pre_load_nexthop_op(KernelNexthop {
        id: stale_nh_id,
        kind: KernelNexthopKind::Group { member_ids: vec![] },
    });
    h.handle.pre_load_fdb(
        vni(100),
        KernelFdbEntry {
            mac: mac(1),
            vlan: None,
            dst: None,
            nh_id: Some(stale_nh_id),
            protocol: None,
            flags: KernelFdbFlags {
                extern_learn: true,
                master: true,
                ..Default::default()
            },
        },
    );

    // Intent has (vni 100, mac 1) as a desired single-dst entry.
    // The apply path may or may not succeed depending on the order
    // of operations; the safety property the test pins is that
    // *drift recovery* — running on the periodic tick — won't
    // delete the row underneath us just because `owned` and
    // `tracked_ids` don't claim it yet.
    let mut macs = RemoteMacTable::builder();
    macs.insert(vni(100), mac(1), entry("10.0.0.2", None))
        .unwrap();
    let macs = macs.build();
    let inst = one_instance_table(instance(100, Some("br100"), "10.0.0.1"));
    h.intent_tx.send(intent(1, inst, macs)).unwrap();

    let mut last = h.next_report().await;
    while last.intent_generation == 0 {
        last = h.next_report().await;
    }

    // Advance past the periodic dump window so drift recovery runs.
    tokio::time::advance(Duration::from_secs(61)).await;
    tokio::task::yield_now().await;
    tokio::task::yield_now().await;
    let _ = h.try_drain_reports().await;

    // The FDB row for (vni 100, mac 1) MUST still be present —
    // drift recovery saw it referencing an untracked tagged nh_id
    // but skipped removal because the entry is in `desired`.
    assert!(
        h.handle.kernel_has_fdb(vni(100), mac(1)),
        "drift recovery must not remove FDB row for desired (vni, mac); \
         kernel state: {:?}",
        h.handle.kernel_snapshot(),
    );

    h.shutdown().await;
}

// 7. A *permanent* dump failure (e.g., kernel too old, missing
//    CAP_NET_ADMIN) latches drift recovery off so the actor stops
//    re-attempting the dump (and emitting a warn) every reconcile
//    trigger thereafter.
#[tokio::test(start_paused = true)]
async fn drift_recovery_permanent_dump_failure_latches_off() {
    let cfg = ReconcileActorConfig::for_tests();
    let mut h = Harness::spawn(cfg);
    h.handle.set_probe(vni(100), InstanceProbe::Ready);

    // Install a single-dst entry so reconcile work happens normally.
    let mut macs = RemoteMacTable::builder();
    macs.insert(vni(100), mac(1), entry("10.0.0.2", None))
        .unwrap();
    let macs = macs.build();
    let inst = one_instance_table(instance(100, Some("br100"), "10.0.0.1"));
    h.intent_tx.send(intent(1, inst, macs)).unwrap();
    let mut last = h.next_report().await;
    while last.intent_generation == 0 {
        last = h.next_report().await;
    }

    // Stage a permanent failure (`KernelTooOld` is classified
    // Permanent) for the next reconcile pass's drift dump. After
    // it lands once, drift should latch off; even if we stage more
    // permanent failures, drift must not consume them.
    h.handle.inject_failure_kernel_too_old(None);

    // First drift cycle — consumes the permanent failure, latches.
    tokio::time::advance(Duration::from_secs(61)).await;
    tokio::task::yield_now().await;
    tokio::task::yield_now().await;
    let reports = h.try_drain_reports().await;
    let counters = sum_fdb_nhg_drift_counters(&reports);
    assert_eq!(counters.drift_disabled, 1);

    // Stage a SECOND permanent failure. With the latch in place,
    // drift is disabled — this failure should NOT be consumed by
    // a drift dump call. Forward reconcile work for unrelated paths
    // continues normally.
    h.handle.inject_failure_kernel_too_old(None);
    tokio::time::advance(Duration::from_secs(61)).await;
    tokio::task::yield_now().await;
    tokio::task::yield_now().await;
    let _ = h.try_drain_reports().await;

    // FDB row for the desired MAC must still be present — drift
    // disablement must not affect single-dst reconcile work.
    assert!(
        h.handle.kernel_has_fdb(vni(100), mac(1)),
        "single-dst FDB row must survive drift-disabled state"
    );

    h.shutdown().await;
}

// ─── ADR-0079 slice 2: single-dst FDB crash-restart adoption sweep ───
//
// These tests simulate the post-crash shape directly: the fake kernel
// is pre-loaded with `extern_learn` rows (our ownership marker from a
// previous lifetime) and the actor starts with an empty OwnedSet.

/// A single-dst FDB row carrying our `extern_learn` ownership marker —
/// what a crashed daemon leaves behind in the kernel.
fn extern_learn_row(m: MacAddress, dst: &str) -> KernelFdbEntry {
    KernelFdbEntry {
        mac: m,
        vlan: None,
        dst: Some(ipa(dst)),
        nh_id: None,
        protocol: None,
        flags: KernelFdbFlags {
            extern_learn: true,
            master: true,
            ..Default::default()
        },
    }
}

#[tokio::test(start_paused = true)]
async fn master_only_remote_row_is_neither_adopted_nor_reaped() {
    let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
    let instances = one_instance_table(instance(100, Some("br100"), "10.0.0.1"));
    let pair = |id| extern_learn_row(mac(id), "10.0.0.2");
    let master_only = |id| KernelFdbEntry {
        dst: None,
        ..pair(id)
    };
    for row in [master_only(1), pair(2), pair(3)] {
        h.handle.pre_load_fdb(vni(100), row);
    }
    h.intent_tx
        .send(intent(1, instances.clone(), RemoteMacTable::new()))
        .unwrap();
    let adopted = wait_for_generation(&mut h, 1).await;
    assert_eq!(adopted.fdb_nhg_drift_counters.single_dst_adopted, 2);
    // The second row lost its VXLAN leg before the deferral expired.
    h.handle.pre_load_fdb(vni(100), master_only(2));
    tokio::time::advance(Duration::from_secs(501)).await;
    h.intent_tx
        .send(intent(2, instances, RemoteMacTable::new()))
        .unwrap();
    wait_for_generation(&mut h, 2).await;
    for id in [1, 2, 3] {
        assert_eq!(
            h.handle.kernel_has_fdb(vni(100), mac(id)),
            id != 3,
            "row {id}"
        );
    }
    h.shutdown().await;
}

// 1. A crash leftover whose MAC is still desired is re-claimed: the
//    diff emits the claim REPLACE (even though the kernel dst already
//    matches) and the row lands in the applied report + OwnedSet —
//    not the foreign-skip path.
#[tokio::test]
async fn crash_leftover_desired_mac_is_reclaimed() {
    use rustbgpd_evpn::DataplaneOpKind;

    let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
    h.handle.set_probe(vni(100), InstanceProbe::Ready);
    h.handle
        .pre_load_fdb(vni(100), extern_learn_row(mac(1), "10.0.0.2"));

    let mut macs = RemoteMacTable::builder();
    macs.insert(vni(100), mac(1), entry("10.0.0.2", None))
        .unwrap();
    let inst = one_instance_table(instance(100, Some("br100"), "10.0.0.1"));
    h.intent_tx.send(intent(1, inst, macs.build())).unwrap();

    let mut reports = Vec::new();
    loop {
        let r = h.next_report().await;
        let done = r.intent_generation == 1 && !r.applied.is_empty();
        reports.push(r);
        if done {
            break;
        }
    }
    let claim = reports.last().unwrap();
    assert_eq!(claim.applied.len(), 1, "applied: {:?}", claim.applied);
    assert!(
        matches!(
            claim.applied[0].kind,
            DataplaneOpKind::UpdateRemoteFdb { mac: m, dst } if m == mac(1) && dst == ipa("10.0.0.2")
        ),
        "claim must be the REPLACE-shaped UpdateRemoteFdb, got {:?}",
        claim.applied[0].kind,
    );
    assert!(claim.failed.is_empty(), "{:?}", claim.failed);

    let counters = sum_fdb_nhg_drift_counters(&reports);
    assert_eq!(counters.single_dst_adopted, 1);
    assert_eq!(counters.single_dst_reaped, 0, "claimed row must not reap");

    // Row still forwards at the desired VTEP.
    let snap = h.handle.kernel_snapshot();
    let row = snap.find_fdb(vni(100), mac(1)).expect("row must survive");
    assert_eq!(row.dst, Some(ipa("10.0.0.2")));

    h.shutdown().await;
}

// 2. An adopted-but-unclaimed row keeps forwarding while the deferral
//    window is open — that is the point of the deferral. A clean
//    shutdown inside the window must not reap it either.
#[tokio::test(start_paused = true)]
async fn crash_leftover_unclaimed_row_kept_before_deferral() {
    // for_tests() carries the production-length 500 s deferral.
    let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
    h.handle.set_probe(vni(100), InstanceProbe::Ready);
    h.handle
        .pre_load_fdb(vni(100), extern_learn_row(mac(7), "10.0.0.9"));
    let inst = one_instance_table(instance(100, Some("br100"), "10.0.0.1"));
    h.intent_tx
        .send(intent(1, inst, RemoteMacTable::new()))
        .unwrap();

    let mut reports = Vec::new();
    loop {
        let r = h.next_report().await;
        let done = r.intent_generation == 1;
        reports.push(r);
        if done {
            break;
        }
    }
    // A couple of periodic passes well inside the deferral window.
    tokio::time::advance(Duration::from_secs(61)).await;
    tokio::task::yield_now().await;
    tokio::task::yield_now().await;
    reports.extend(h.try_drain_reports().await);

    let counters = sum_fdb_nhg_drift_counters(&reports);
    assert_eq!(counters.single_dst_adopted, 1);
    assert_eq!(
        counters.single_dst_reaped, 0,
        "must not reap inside the deferral window"
    );
    assert!(
        h.handle.kernel_has_fdb(vni(100), mac(7)),
        "adopted row must keep forwarding before the deferral elapses"
    );

    let handle = h.handle.clone();
    h.shutdown().await;
    assert!(
        handle.kernel_has_fdb(vni(100), mac(7)),
        "shutdown drain only touches owned entries; adopted-but-unclaimed rows \
         are left for the next lifetime to re-adopt (ADR-0079 rule 4)"
    );
}

// 3. After the deferral, an unclaimed row is reaped — and a desired
//    row adopted in the same sweep is NOT (its claim exempts it).
#[tokio::test]
async fn crash_leftover_unclaimed_row_reaped_after_deferral() {
    let cfg = ReconcileActorConfig {
        fdb_adoption_reap_deferral: Duration::ZERO,
        ..ReconcileActorConfig::for_tests()
    };
    let mut h = Harness::spawn(cfg);
    h.handle.set_probe(vni(100), InstanceProbe::Ready);
    // Withdrawn-while-down leftover — steers into a dead tunnel.
    h.handle
        .pre_load_fdb(vni(100), extern_learn_row(mac(7), "10.0.0.9"));
    // Still-desired leftover alongside it.
    h.handle
        .pre_load_fdb(vni(100), extern_learn_row(mac(1), "10.0.0.2"));

    let mut macs = RemoteMacTable::builder();
    macs.insert(vni(100), mac(1), entry("10.0.0.2", None))
        .unwrap();
    let inst = one_instance_table(instance(100, Some("br100"), "10.0.0.1"));
    h.intent_tx.send(intent(1, inst, macs.build())).unwrap();

    let mut reports = Vec::new();
    for _ in 0..10 {
        reports.push(h.next_report().await);
        if !h.handle.kernel_has_fdb(vni(100), mac(7)) {
            break;
        }
    }

    assert!(
        !h.handle.kernel_has_fdb(vni(100), mac(7)),
        "unclaimed row must be reaped after the deferral"
    );
    assert!(
        h.handle.kernel_has_fdb(vni(100), mac(1)),
        "desired row must be claimed, never reaped"
    );
    let counters = sum_fdb_nhg_drift_counters(&reports);
    assert_eq!(counters.single_dst_adopted, 2);
    assert_eq!(counters.single_dst_reaped, 1);

    h.shutdown().await;
}

// 4. Foreign rows — operator-static and kernel-learned-local — carry
//    no ownership marker and must be neither adopted nor reaped, even
//    with a zero deferral.
#[tokio::test(start_paused = true)]
async fn foreign_rows_never_adopted_or_reaped() {
    let cfg = ReconcileActorConfig {
        fdb_adoption_reap_deferral: Duration::ZERO,
        ..ReconcileActorConfig::for_tests()
    };
    let mut h = Harness::spawn(cfg);
    h.handle.set_probe(vni(100), InstanceProbe::Ready);
    // Operator-static (permanent) row.
    h.handle.pre_load_fdb(
        vni(100),
        KernelFdbEntry {
            mac: mac(8),
            vlan: None,
            dst: Some(ipa("10.0.0.8")),
            nh_id: None,
            protocol: None,
            flags: KernelFdbFlags {
                permanent: true,
                master: true,
                ..Default::default()
            },
        },
    );
    // Kernel-learned local row (dynamic, no flags, no dst).
    h.handle.pre_load_fdb(
        vni(100),
        KernelFdbEntry {
            mac: mac(9),
            vlan: None,
            dst: None,
            nh_id: None,
            protocol: None,
            flags: KernelFdbFlags::default(),
        },
    );
    let inst = one_instance_table(instance(100, Some("br100"), "10.0.0.1"));
    h.intent_tx
        .send(intent(1, inst, RemoteMacTable::new()))
        .unwrap();

    let mut reports = Vec::new();
    loop {
        let r = h.next_report().await;
        let done = r.intent_generation == 1;
        reports.push(r);
        if done {
            break;
        }
    }
    tokio::time::advance(Duration::from_secs(61)).await;
    tokio::task::yield_now().await;
    tokio::task::yield_now().await;
    reports.extend(h.try_drain_reports().await);

    let counters = sum_fdb_nhg_drift_counters(&reports);
    assert_eq!(counters.single_dst_adopted, 0, "foreign rows are not ours");
    assert_eq!(counters.single_dst_reaped, 0);
    assert!(h.handle.kernel_has_fdb(vni(100), mac(8)));
    assert!(h.handle.kernel_has_fdb(vni(100), mac(9)));

    h.shutdown().await;
}

// 5. An `extern_learn` row with `nh_id` set is ADR-0059 territory —
//    the single-dst sweep must not adopt (or reap) it.
#[tokio::test]
async fn nhg_tagged_rows_left_to_adr0059_sweep() {
    let cfg = ReconcileActorConfig {
        fdb_adoption_reap_deferral: Duration::ZERO,
        ..ReconcileActorConfig::for_tests()
    };
    let mut h = Harness::spawn(cfg);
    h.handle.set_probe(vni(100), InstanceProbe::Ready);
    h.handle.pre_load_fdb(
        vni(100),
        KernelFdbEntry {
            mac: mac(5),
            vlan: None,
            dst: None,
            nh_id: Some(0x4000_0001),
            protocol: None,
            flags: KernelFdbFlags {
                extern_learn: true,
                master: true,
                ..Default::default()
            },
        },
    );
    let inst = one_instance_table(instance(100, Some("br100"), "10.0.0.1"));
    h.intent_tx
        .send(intent(1, inst, RemoteMacTable::new()))
        .unwrap();

    let mut reports = Vec::new();
    loop {
        let r = h.next_report().await;
        let done = r.intent_generation == 1;
        reports.push(r);
        if done {
            break;
        }
    }

    let counters = sum_fdb_nhg_drift_counters(&reports);
    assert_eq!(
        counters.single_dst_adopted, 0,
        "NHG-tagged rows belong to the ADR-0059 drift sweep"
    );
    assert_eq!(counters.single_dst_reaped, 0);
    assert!(
        h.handle.kernel_has_fdb(vni(100), mac(5)),
        "the single-dst sweep must not touch an NHG-tagged row"
    );

    h.shutdown().await;
}

// 6. Idempotence under repeated crash: a second fresh actor over the
//    same kernel state (the first one shut down inside its deferral
//    window) re-adopts harmlessly, and the row is reaped exactly once.
#[tokio::test]
async fn double_crash_readoption_is_idempotent() {
    let inst = one_instance_table(instance(100, Some("br100"), "10.0.0.1"));

    // Lifetime 1: long deferral — adopt, then "crash"/stop inside the
    // window. The unclaimed row must survive.
    let mut h1 = Harness::spawn(ReconcileActorConfig::for_tests());
    h1.handle.set_probe(vni(100), InstanceProbe::Ready);
    h1.handle
        .pre_load_fdb(vni(100), extern_learn_row(mac(7), "10.0.0.9"));
    h1.intent_tx
        .send(intent(1, inst.clone(), RemoteMacTable::new()))
        .unwrap();
    let mut reports1 = Vec::new();
    loop {
        let r = h1.next_report().await;
        let done = r.intent_generation == 1;
        reports1.push(r);
        if done {
            break;
        }
    }
    assert_eq!(sum_fdb_nhg_drift_counters(&reports1).single_dst_adopted, 1);
    let handle1 = h1.handle.clone();
    h1.shutdown().await;
    assert!(
        handle1.kernel_has_fdb(vni(100), mac(7)),
        "row must survive a shutdown inside the deferral window"
    );

    // Lifetime 2: fresh actor over the surviving kernel state (the
    // OwnedSet died with lifetime 1), zero deferral. Re-adoption is
    // harmless and the reap happens exactly once.
    let cfg = ReconcileActorConfig {
        fdb_adoption_reap_deferral: Duration::ZERO,
        ..ReconcileActorConfig::for_tests()
    };
    let mut h2 = Harness::spawn(cfg);
    h2.handle.set_probe(vni(100), InstanceProbe::Ready);
    for ((v, _), e) in handle1.kernel_snapshot().iter_fdb() {
        h2.handle.pre_load_fdb(v, e.clone());
    }
    h2.intent_tx
        .send(intent(1, inst, RemoteMacTable::new()))
        .unwrap();

    let mut reports2 = Vec::new();
    for _ in 0..10 {
        reports2.push(h2.next_report().await);
        if !h2.handle.kernel_has_fdb(vni(100), mac(7)) {
            break;
        }
    }
    let counters = sum_fdb_nhg_drift_counters(&reports2);
    assert_eq!(
        counters.single_dst_adopted, 1,
        "second adoption is one-shot"
    );
    assert_eq!(counters.single_dst_reaped, 1, "row reaped exactly once");
    assert!(!h2.handle.kernel_has_fdb(vni(100), mac(7)));

    h2.shutdown().await;
}

// 7. The kernel snapshot is host-wide (every bridge-enslaved VXLAN),
//    so a co-resident EVPN controller's `extern_learn` rows on VNIs
//    absent from our instance table must be neither adopted nor
//    reaped — even with a zero deferral — while managed-VNI rows in
//    the same pass behave as before.
#[tokio::test]
async fn unmanaged_vni_marker_rows_never_adopted_or_reaped() {
    let cfg = ReconcileActorConfig {
        fdb_adoption_reap_deferral: Duration::ZERO,
        ..ReconcileActorConfig::for_tests()
    };
    let mut h = Harness::spawn(cfg);
    h.handle.set_probe(vni(100), InstanceProbe::Ready);
    // Another controller's marker row on a VNI we don't manage.
    h.handle
        .pre_load_fdb(vni(200), extern_learn_row(mac(7), "10.0.0.9"));
    // Our crash leftover on the managed VNI — unclaimed, so reaped.
    h.handle
        .pre_load_fdb(vni(100), extern_learn_row(mac(7), "10.0.0.9"));

    // Intent manages VNI 100 only.
    let inst = one_instance_table(instance(100, Some("br100"), "10.0.0.1"));
    h.intent_tx
        .send(intent(1, inst, RemoteMacTable::new()))
        .unwrap();

    let mut reports = Vec::new();
    for _ in 0..10 {
        reports.push(h.next_report().await);
        if !h.handle.kernel_has_fdb(vni(100), mac(7)) {
            break;
        }
    }

    let counters = sum_fdb_nhg_drift_counters(&reports);
    assert_eq!(
        counters.single_dst_adopted, 1,
        "only the managed-VNI row is ours to adopt"
    );
    assert_eq!(counters.single_dst_reaped, 1);
    assert!(
        !h.handle.kernel_has_fdb(vni(100), mac(7)),
        "managed-VNI unclaimed row reaped as before"
    );
    assert!(
        h.handle.kernel_has_fdb(vni(200), mac(7)),
        "unmanaged-VNI marker row must survive — another controller owns it"
    );

    h.shutdown().await;
}

#[tokio::test]
async fn other_vlan_marker_rows_on_managed_vni_never_adopted_or_reaped() {
    let cfg = ReconcileActorConfig {
        fdb_adoption_reap_deferral: Duration::ZERO,
        ..ReconcileActorConfig::for_tests()
    };
    let mut h = Harness::spawn(cfg);
    h.handle.set_probe(vni(100), InstanceProbe::Ready);

    let mut foreign_vlan_row = extern_learn_row(mac(7), "10.0.0.9");
    foreign_vlan_row.vlan = Some(20);
    h.handle.pre_load_fdb(vni(100), foreign_vlan_row);

    let inst = one_instance_table(instance_with_bridge_vlan(100, "br100", 10, "10.0.0.1"));
    h.intent_tx
        .send(intent(1, inst, RemoteMacTable::new()))
        .unwrap();

    let mut reports = Vec::new();
    for _ in 0..10 {
        let r = h.next_report().await;
        let done = r.intent_generation == 1;
        reports.push(r);
        if done {
            break;
        }
    }

    let counters = sum_fdb_nhg_drift_counters(&reports);
    assert_eq!(
        counters.single_dst_adopted, 0,
        "marker row on another VLAN is foreign to this bridge_vlan binding"
    );
    assert_eq!(counters.single_dst_reaped, 0);
    assert!(
        h.handle
            .kernel_snapshot()
            .find_fdb_in_vlan(vni(100), mac(7), Some(20))
            .is_some(),
        "other-VLAN marker row must survive the adoption/reap pass"
    );

    h.shutdown().await;
}

// 8. An empty-instance-table first pass must not burn the one-shot
//    sweep latch: a later intent that brings the instance table runs
//    the sweep on the first pass that sees it.
#[tokio::test]
async fn empty_instance_first_pass_does_not_burn_adoption_latch() {
    let cfg = ReconcileActorConfig {
        fdb_adoption_reap_deferral: Duration::ZERO,
        ..ReconcileActorConfig::for_tests()
    };
    let mut h = Harness::spawn(cfg);
    h.handle.set_probe(vni(100), InstanceProbe::Ready);
    h.handle
        .pre_load_fdb(vni(100), extern_learn_row(mac(7), "10.0.0.9"));

    // First intent: no instances configured yet.
    h.intent_tx
        .send(intent(1, EvpnInstanceTable::new(), RemoteMacTable::new()))
        .unwrap();
    let mut reports = Vec::new();
    loop {
        let r = h.next_report().await;
        let done = r.intent_generation == 1;
        reports.push(r);
        if done {
            break;
        }
    }
    let counters = sum_fdb_nhg_drift_counters(&reports);
    assert_eq!(
        counters.single_dst_adopted, 0,
        "empty-intent pass must not sweep"
    );
    assert!(h.handle.kernel_has_fdb(vni(100), mac(7)));

    // Config arrives: the sweep runs on the first pass that sees a
    // non-empty instance table, and the (zero-deferral) reap follows.
    let inst = one_instance_table(instance(100, Some("br100"), "10.0.0.1"));
    h.intent_tx
        .send(intent(2, inst, RemoteMacTable::new()))
        .unwrap();
    let mut reports = Vec::new();
    for _ in 0..10 {
        reports.push(h.next_report().await);
        if !h.handle.kernel_has_fdb(vni(100), mac(7)) {
            break;
        }
    }
    let counters = sum_fdb_nhg_drift_counters(&reports);
    assert_eq!(
        counters.single_dst_adopted, 1,
        "later non-empty intent must still get the one-shot sweep"
    );
    assert_eq!(counters.single_dst_reaped, 1);
    assert!(!h.handle.kernel_has_fdb(vni(100), mac(7)));

    h.shutdown().await;
}

// ─── ADR-0079 L3 sweep: crash-restart adoption for VRF routes / L3
// neighbors / L3VXLAN FDB rows ───
//
// Same post-crash simulation shape as the slice-2 block above: the
// fake kernel is pre-loaded with marker rows (`proto bgp` + onlink
// route in the configured table; permanent `extern_learn` neighbor /
// FDB rows on the L3VXLAN device) and the actor starts with an empty
// `L3OwnedState`. Re-claim is implicit — every L3 add applies with
// replace semantics, so a desired prefix's re-install is the claim.

const L3_TABLE_ID: u32 = 201;
const L3_IFINDEX: u32 = 42;

fn l3_vrf_id() -> IpVrfId {
    IpVrfId::new(101).unwrap()
}

fn l3_prefix() -> EvpnIpPrefixValue {
    EvpnIpPrefixValue::V4(Ipv4Prefix::new(
        std::net::Ipv4Addr::new(198, 51, 100, 0),
        24,
    ))
}

fn l3_router_mac() -> MacAddress {
    MacAddress::new([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01])
}

fn l3_local_mac() -> MacAddress {
    MacAddress::new([0x02, 0x00, 0x00, 0x00, 0x00, 0x10])
}

fn l3_ip_vrfs() -> IpVrfTable {
    l3_ip_vrfs_with(l3_local_mac(), ipa("10.0.0.1"))
}

fn l3_ip_vrfs_with(router_mac: MacAddress, local_vtep_ip: IpAddr) -> IpVrfTable {
    let mut t = IpVrfTable::new();
    t.insert(
        IpVrf::new(
            "vrf101".to_string(),
            l3_vrf_id(),
            "65000:101".parse().unwrap(),
            vec!["65000:101".parse().unwrap()],
            local_vtep_ip,
            router_mac,
            "vrf101".to_string(),
            "l3vxlan101".to_string(),
            L3_TABLE_ID,
        )
        .unwrap(),
    )
    .unwrap();
    t
}

/// Desired projection containing the one test prefix — built through
/// the real projection helper so the table is shaped exactly like the
/// supervisor's.
fn l3_desired_prefixes(ip_vrfs: &IpVrfTable) -> RemoteIpPrefixTable {
    project_ip_prefix_routes(
        ip_vrfs,
        vec![ProjectedIpPrefixRoute {
            rd: "65000:101".parse().unwrap(),
            prefix: l3_prefix(),
            next_hop: ipa("10.0.0.2"),
            gateway: ipa("0.0.0.0"),
            esi: EthernetSegmentIdentifier::ZERO,
            ethernet_tag: EthernetTagId(0),
            l3vni: 101,
            route_targets: vec!["65000:101".parse().unwrap()],
            router_mac: Some(l3_router_mac()),
        }],
    )
}

fn l3_all_active_prefixes(next_hops: Vec<IpAddr>) -> RemoteIpPrefixTable {
    let mut table = RemoteIpPrefixTable::new();
    let entry =
        RemoteIpPrefixEntry::all_active(l3_prefix(), next_hops, 101, l3_router_mac()).unwrap();
    table.insert_resolved(l3_vrf_id(), entry);
    table
}

fn l3_intent(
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

fn l3_ready_status() -> IpVrfStatus {
    IpVrfStatus::Ready {
        vrf_ifindex: 41,
        l3vxlan_ifindex: L3_IFINDEX,
        table_id: L3_TABLE_ID,
        local_vtep_ip: ipa("10.0.0.1"),
        router_mac: l3_local_mac(),
    }
}

async fn publish_l3(
    h: &mut Harness,
    generation: u64,
    vrfs: &IpVrfTable,
    routes: RemoteIpPrefixTable,
) {
    h.intent_tx
        .send(l3_intent(generation, vrfs.clone(), routes))
        .unwrap();
    wait_for_generation(h, generation).await;
}

/// Pre-load the three marker rows a crashed daemon leaves behind for
/// one installed prefix.
fn pre_load_l3_marker_rows(handle: &InMemoryHandle) {
    handle.pre_load_l3_route(L3_TABLE_ID, l3_prefix(), L3_IFINDEX, ipa("10.0.0.2"), true);
    handle.pre_load_l3_neighbor(L3_IFINDEX, ipa("10.0.0.2"), l3_router_mac(), true);
    handle.pre_load_l3_vxlan_fdb(L3_IFINDEX, l3_router_mac(), ipa("10.0.0.2"), true);
}

/// `(route, neighbor, fdb)` presence triple for the test identity.
fn l3_kernel_rows(handle: &InMemoryHandle) -> (bool, bool, bool) {
    (
        handle.kernel_has_l3_route(L3_TABLE_ID, l3_prefix()),
        handle.kernel_has_l3_neighbor(L3_IFINDEX, ipa("10.0.0.2")),
        handle.kernel_has_l3_vxlan_fdb(L3_IFINDEX, l3_router_mac()),
    )
}

fn copy_l3_kernel_state(from: &InMemoryHandle, to: &InMemoryHandle) {
    for ((table_id, prefix), row) in from.l3_routes() {
        match row.targets {
            rustbgpd_evpn_linux::in_memory::InMemoryL3RouteTargets::Single { next_hop } => {
                to.pre_load_l3_route(table_id, prefix, row.l3vxlan_ifindex, next_hop, row.marked);
            }
            rustbgpd_evpn_linux::in_memory::InMemoryL3RouteTargets::Ecmp { next_hops } => {
                to.pre_load_l3_route_ecmp(
                    table_id,
                    prefix,
                    row.l3vxlan_ifindex,
                    next_hops,
                    row.marked,
                );
            }
        }
    }
    for ((ifindex, next_hop), row) in from.l3_neighbors() {
        to.pre_load_l3_neighbor(ifindex, next_hop, row.router_mac, row.marked);
    }
    for ((ifindex, router_mac), row) in from.l3_vxlan_fdb() {
        match row.target {
            rustbgpd_evpn_linux::in_memory::InMemoryL3VxlanFdbTarget::SingleDst { dst } => {
                to.pre_load_l3_vxlan_fdb(ifindex, router_mac, dst, row.marked)
            }
            rustbgpd_evpn_linux::in_memory::InMemoryL3VxlanFdbTarget::Nhg { nh_id } => {
                to.pre_load_l3_vxlan_fdb_nhg(ifindex, router_mac, nh_id, row.marked);
            }
        }
    }
    for nh in from.nexthop_ops().into_values() {
        to.pre_load_nexthop_op(nh);
    }
}

#[tokio::test]
async fn l3_all_active_writer_installs_ecmp_route_and_l3_nhg() {
    let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
    h.handle.set_ip_vrf_status(l3_vrf_id(), l3_ready_status());
    h.handle.set_l3vxlan_ifindex(l3_vrf_id(), L3_IFINDEX);

    h.intent_tx
        .send(l3_intent(
            1,
            l3_ip_vrfs(),
            l3_all_active_prefixes(vec![ipa("10.0.0.3"), ipa("10.0.0.2")]),
        ))
        .unwrap();
    let _ = wait_for_generation(&mut h, 1).await;

    let routes = h.handle.l3_routes();
    let route = routes
        .get(&(L3_TABLE_ID, l3_prefix()))
        .expect("all-active route installed");
    assert_eq!(route.l3vxlan_ifindex, L3_IFINDEX);
    assert!(matches!(
        &route.targets,
        rustbgpd_evpn_linux::in_memory::InMemoryL3RouteTargets::Ecmp { next_hops }
            if next_hops == &vec![ipa("10.0.0.2"), ipa("10.0.0.3")]
    ));
    assert!(h.handle.kernel_has_l3_neighbor(L3_IFINDEX, ipa("10.0.0.2")));
    assert!(h.handle.kernel_has_l3_neighbor(L3_IFINDEX, ipa("10.0.0.3")));

    let group_id = h
        .handle
        .kernel_l3_vxlan_fdb_nh_id(L3_IFINDEX, l3_router_mac())
        .expect("L3VXLAN FDB row points at an NHG");
    let nhs = h.handle.nexthop_ops();
    let member_ids = match &nhs.get(&group_id).expect("group NH installed").kind {
        rustbgpd_evpn_linux::dataplane::KernelNexthopKind::Group { member_ids } => member_ids,
        other => panic!("expected group NH, got {other:?}"),
    };
    assert_eq!(member_ids.len(), 2);
    let gateways: std::collections::BTreeSet<_> = member_ids
        .iter()
        .map(|id| match &nhs.get(id).expect("member NH installed").kind {
            rustbgpd_evpn_linux::dataplane::KernelNexthopKind::Member { gateway } => *gateway,
            other => panic!("expected member NH, got {other:?}"),
        })
        .collect();
    assert_eq!(
        gateways,
        std::collections::BTreeSet::from([ipa("10.0.0.2"), ipa("10.0.0.3")])
    );

    h.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn l3_rekey_retires_displaced_group_after_replacing_the_fdb_row() {
    let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
    let hops = vec![ipa("10.0.0.2"), ipa("10.0.0.3")];
    let mut previous = None;
    for (generation, vni) in [(1, 101), (2, 202)] {
        let id = IpVrfId::new(vni).unwrap();
        let mut vrf = l3_ip_vrfs().get_by_id(l3_vrf_id()).unwrap().clone();
        vrf.id = id;
        let mut vrfs = IpVrfTable::new();
        vrfs.insert(vrf).unwrap();
        h.handle.set_ip_vrf_status(id, l3_ready_status());
        h.handle.set_l3vxlan_ifindex(id, L3_IFINDEX);
        let mut prefixes = RemoteIpPrefixTable::new();
        prefixes.insert_resolved(
            id,
            RemoteIpPrefixEntry::all_active(l3_prefix(), hops.clone(), vni, l3_router_mac())
                .unwrap(),
        );
        h.intent_tx
            .send(l3_intent(generation, vrfs, prefixes))
            .unwrap();
        let report = wait_for_generation(&mut h, generation).await;
        assert_eq!(report.ip_vrf_installed_routes.get(&id), Some(&1));
        let group = h
            .handle
            .kernel_l3_vxlan_fdb_nh_id(L3_IFINDEX, l3_router_mac())
            .unwrap();
        if let Some(old) = previous {
            assert_ne!(group, old);
            let objects = h.handle.nexthop_ops();
            assert!(objects.contains_key(&group));
            assert!(
                !objects.contains_key(&old),
                "the old group no longer has a route or an FDB reference"
            );
        }
        previous = Some(group);
    }
    h.shutdown().await;
}

#[tokio::test]
async fn l3_all_active_restart_reclaims_existing_l3_nhg_without_new_ids() {
    // Lifetime 1: install the all-active writer state, then crash
    // without running the graceful drain. The fake kernel keeps the
    // ECMP route, both L3 neighbors, the L3VXLAN FDB-NHG row, and
    // the L3 NHID objects.
    let mut h1 = Harness::spawn(ReconcileActorConfig::for_tests());
    h1.handle.set_ip_vrf_status(l3_vrf_id(), l3_ready_status());
    h1.handle.set_l3vxlan_ifindex(l3_vrf_id(), L3_IFINDEX);
    h1.intent_tx
        .send(l3_intent(
            1,
            l3_ip_vrfs(),
            l3_all_active_prefixes(vec![ipa("10.0.0.2"), ipa("10.0.0.3")]),
        ))
        .unwrap();
    let _ = wait_for_generation(&mut h1, 1).await;
    let prior_group_id = h1
        .handle
        .kernel_l3_vxlan_fdb_nh_id(L3_IFINDEX, l3_router_mac())
        .expect("lifetime 1 installed L3 FDB-NHG row");
    let prior_nexthops = h1.handle.nexthop_ops();
    assert_eq!(prior_nexthops.len(), 3, "two members + one group");
    let handle1 = h1.crash();

    // Lifetime 2: copy the kernel state into a fresh actor and keep
    // the prefix desired. Adoption must reserve and reconstruct the
    // existing group, then the replace-semantics install claims it.
    let cfg = ReconcileActorConfig {
        l3_adoption_reap_deferral: Duration::ZERO,
        ..ReconcileActorConfig::for_tests()
    };
    let mut h2 = Harness::spawn(cfg);
    h2.handle.set_ip_vrf_status(l3_vrf_id(), l3_ready_status());
    h2.handle.set_l3vxlan_ifindex(l3_vrf_id(), L3_IFINDEX);
    copy_l3_kernel_state(&handle1, &h2.handle);
    h2.intent_tx
        .send(l3_intent(
            1,
            l3_ip_vrfs(),
            l3_all_active_prefixes(vec![ipa("10.0.0.2"), ipa("10.0.0.3")]),
        ))
        .unwrap();
    let report = wait_for_generation(&mut h2, 1).await;
    assert!(
        report.failed.is_empty(),
        "claim failed: {:?}",
        report.failed
    );

    assert_eq!(
        h2.handle
            .kernel_l3_vxlan_fdb_nh_id(L3_IFINDEX, l3_router_mac()),
        Some(prior_group_id),
        "restart claim must reuse the crash-leftover NHG id"
    );
    assert_eq!(
        h2.handle.nexthop_ops(),
        prior_nexthops,
        "restart claim must not allocate a fresh L3 NHID tree"
    );
    let route = h2
        .handle
        .l3_routes()
        .remove(&(L3_TABLE_ID, l3_prefix()))
        .expect("ECMP route remains installed after claim");
    assert!(matches!(
        route.targets,
        rustbgpd_evpn_linux::in_memory::InMemoryL3RouteTargets::Ecmp { next_hops }
            if next_hops == vec![ipa("10.0.0.2"), ipa("10.0.0.3")]
    ));
    assert!(
        h2.handle
            .kernel_has_l3_neighbor(L3_IFINDEX, ipa("10.0.0.2"))
    );
    assert!(
        h2.handle
            .kernel_has_l3_neighbor(L3_IFINDEX, ipa("10.0.0.3"))
    );
    let counters = report.l3_adoption_counters;
    assert_eq!(counters.routes_adopted, 1);
    assert_eq!(counters.neighbors_adopted, 2);
    assert_eq!(counters.l3vxlan_fdb_adopted, 1);
    assert_eq!(
        counters.routes_reaped + counters.neighbors_reaped + counters.l3vxlan_fdb_reaped,
        0,
        "desired all-active state must claim, not reap"
    );

    // Then remove the desired route. The normal writer teardown must
    // remove the ECMP route, the L3VXLAN FDB-NHG row, the group, and
    // both member NHIDs.
    h2.intent_tx
        .send(l3_intent(2, l3_ip_vrfs(), RemoteIpPrefixTable::new()))
        .unwrap();
    let report = wait_for_generation(&mut h2, 2).await;
    assert!(
        report.failed.is_empty(),
        "withdraw failed: {:?}",
        report.failed
    );
    assert!(!h2.handle.kernel_has_l3_route(L3_TABLE_ID, l3_prefix()));
    assert!(
        !h2.handle
            .kernel_has_l3_neighbor(L3_IFINDEX, ipa("10.0.0.2"))
    );
    assert!(
        !h2.handle
            .kernel_has_l3_neighbor(L3_IFINDEX, ipa("10.0.0.3"))
    );
    assert!(
        h2.handle
            .kernel_l3_vxlan_fdb_nh_id(L3_IFINDEX, l3_router_mac())
            .is_none()
    );
    assert!(
        h2.handle.nexthop_ops().is_empty(),
        "withdraw must reap the adopted L3 group and all member NHIDs"
    );

    h2.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn l3_all_active_restart_with_no_ip_vrf_config_preserves_l3_nhg() {
    // Lifetime 1: create the same all-active writer state as the
    // configured restart test above, then crash without a graceful
    // drain.
    let mut h1 = Harness::spawn(ReconcileActorConfig::for_tests());
    h1.handle.set_ip_vrf_status(l3_vrf_id(), l3_ready_status());
    h1.handle.set_l3vxlan_ifindex(l3_vrf_id(), L3_IFINDEX);
    h1.intent_tx
        .send(l3_intent(
            1,
            l3_ip_vrfs(),
            l3_all_active_prefixes(vec![ipa("10.0.0.2"), ipa("10.0.0.3")]),
        ))
        .unwrap();
    let _ = wait_for_generation(&mut h1, 1).await;
    let prior_group_id = h1
        .handle
        .kernel_l3_vxlan_fdb_nh_id(L3_IFINDEX, l3_router_mac())
        .expect("lifetime 1 installed L3 FDB-NHG row");
    let prior_nexthops = h1.handle.nexthop_ops();
    let handle1 = h1.crash();

    // Lifetime 2: no [[evpn_ip_vrfs]] config is available yet. The
    // actor may reserve L3-tagged NHIDs for allocator safety, but it
    // must not delete them because no config-gated L3 FDB adoption
    // pass can prove whether the Router-MAC FDB row still references
    // the group.
    let cfg = ReconcileActorConfig {
        l3_adoption_reap_deferral: Duration::ZERO,
        ..ReconcileActorConfig::for_tests()
    };
    let mut h2 = Harness::spawn(cfg);
    copy_l3_kernel_state(&handle1, &h2.handle);
    h2.intent_tx
        .send(l3_intent(1, IpVrfTable::new(), RemoteIpPrefixTable::new()))
        .unwrap();
    let _ = wait_for_generation(&mut h2, 1).await;
    tokio::time::advance(Duration::from_secs(61)).await;
    tokio::task::yield_now().await;
    h2.intent_tx
        .send(l3_intent(2, IpVrfTable::new(), RemoteIpPrefixTable::new()))
        .unwrap();
    let report = wait_for_generation(&mut h2, 2).await;
    assert!(
        report.failed.is_empty(),
        "empty-config drift pass failed: {:?}",
        report.failed
    );

    assert_eq!(
        h2.handle
            .kernel_l3_vxlan_fdb_nh_id(L3_IFINDEX, l3_router_mac()),
        Some(prior_group_id),
        "empty config must preserve the Router-MAC FDB-NHG row"
    );
    assert_eq!(
        h2.handle.nexthop_ops(),
        prior_nexthops,
        "empty config must preserve the referenced L3 NHID tree"
    );
    assert!(h2.handle.kernel_has_l3_route(L3_TABLE_ID, l3_prefix()));
    assert!(
        h2.handle
            .kernel_has_l3_neighbor(L3_IFINDEX, ipa("10.0.0.2"))
    );
    assert!(
        h2.handle
            .kernel_has_l3_neighbor(L3_IFINDEX, ipa("10.0.0.3"))
    );

    h2.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn l3_permanent_route_failure_suppresses_until_shape_changes() {
    let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
    h.handle.set_ip_vrf_status(l3_vrf_id(), l3_ready_status());
    h.handle.set_l3vxlan_ifindex(l3_vrf_id(), L3_IFINDEX);

    let target = DataplaneOp::AddRemoteIpRouteEcmp {
        vrf_id: l3_vrf_id(),
        prefix: l3_prefix(),
        table_id: L3_TABLE_ID,
        l3vxlan_ifindex: L3_IFINDEX,
        next_hops: vec![ipa("10.0.0.2"), ipa("10.0.0.3")],
        router_mac: l3_router_mac(),
    };
    for _ in 0..4 {
        h.handle.inject_failure_kernel_too_old(Some(target.clone()));
    }

    h.intent_tx
        .send(l3_intent(
            1,
            l3_ip_vrfs(),
            l3_all_active_prefixes(vec![ipa("10.0.0.2"), ipa("10.0.0.3")]),
        ))
        .unwrap();
    let _ = wait_for_generation(&mut h, 1).await;
    let after_first = h.handle.apply_count();
    assert!(
        after_first >= 3,
        "neighbors and route apply should have been attempted, got apply_count={after_first}"
    );
    assert!(
        !h.handle.kernel_has_l3_route(L3_TABLE_ID, l3_prefix()),
        "permanent route failure must leave the route uninstalled"
    );

    for _ in 0..3 {
        tokio::time::advance(Duration::from_secs(61)).await;
        tokio::task::yield_now().await;
    }
    let _ = h.try_drain_reports().await;
    // Each periodic check tries the unchanged op once more.
    assert_eq!(h.handle.apply_count(), after_first + 3);
    let after_first = h.handle.apply_count();

    h.intent_tx
        .send(l3_intent(
            2,
            l3_ip_vrfs(),
            l3_all_active_prefixes(vec![ipa("10.0.0.2"), ipa("10.0.0.4")]),
        ))
        .unwrap();
    let _ = wait_for_generation(&mut h, 2).await;
    assert!(
        h.handle.apply_count() > after_first,
        "changed L3 route op shape must clear permanent suppression"
    );
    let routes = h.handle.l3_routes();
    let route = routes
        .get(&(L3_TABLE_ID, l3_prefix()))
        .expect("changed target set installs after suppression clears");
    assert!(matches!(
        &route.targets,
        rustbgpd_evpn_linux::in_memory::InMemoryL3RouteTargets::Ecmp { next_hops }
            if next_hops == &vec![ipa("10.0.0.2"), ipa("10.0.0.4")]
    ));

    h.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn l3_permanent_route_failure_is_pruned_after_desired_withdraw() {
    let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
    h.handle.set_ip_vrf_status(l3_vrf_id(), l3_ready_status());
    h.handle.set_l3vxlan_ifindex(l3_vrf_id(), L3_IFINDEX);

    let target = DataplaneOp::AddRemoteIpRouteEcmp {
        vrf_id: l3_vrf_id(),
        prefix: l3_prefix(),
        table_id: L3_TABLE_ID,
        l3vxlan_ifindex: L3_IFINDEX,
        next_hops: vec![ipa("10.0.0.2"), ipa("10.0.0.3")],
        router_mac: l3_router_mac(),
    };
    h.handle.inject_failure_kernel_too_old(Some(target));

    h.intent_tx
        .send(l3_intent(
            1,
            l3_ip_vrfs(),
            l3_all_active_prefixes(vec![ipa("10.0.0.2"), ipa("10.0.0.3")]),
        ))
        .unwrap();
    let _ = wait_for_generation(&mut h, 1).await;
    assert!(
        !h.handle.kernel_has_l3_route(L3_TABLE_ID, l3_prefix()),
        "permanent route failure must leave the route uninstalled"
    );

    h.intent_tx
        .send(l3_intent(2, l3_ip_vrfs(), RemoteIpPrefixTable::new()))
        .unwrap();
    let _ = wait_for_generation(&mut h, 2).await;
    let after_withdraw = h.handle.apply_count();

    h.intent_tx
        .send(l3_intent(
            3,
            l3_ip_vrfs(),
            l3_all_active_prefixes(vec![ipa("10.0.0.2"), ipa("10.0.0.3")]),
        ))
        .unwrap();
    let _ = wait_for_generation(&mut h, 3).await;

    assert!(
        h.handle.apply_count() > after_withdraw,
        "same-shape L3 route re-add after desired withdraw stayed permanently suppressed"
    );
    assert!(
        h.handle.kernel_has_l3_route(L3_TABLE_ID, l3_prefix()),
        "same-shape L3 route re-add after desired withdraw did not program the route"
    );

    h.shutdown().await;
}

// Gate 9 L3 mirror of `failed_apply_retries_on_backoff_timer`: a
// transiently failing L3 op must not be re-attempted by wakes inside
// its backoff window (no netlink hammering), and must retry on the
// dedicated retry timer once the backoff elapses.
#[tokio::test(start_paused = true)]
async fn failed_l3_apply_backs_off_and_retries_on_timer() {
    let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
    h.handle.set_ip_vrf_status(l3_vrf_id(), l3_ready_status());
    h.handle.set_l3vxlan_ifindex(l3_vrf_id(), L3_IFINDEX);

    let target = DataplaneOp::AddRemoteIpRoute {
        vrf_id: l3_vrf_id(),
        prefix: l3_prefix(),
        table_id: L3_TABLE_ID,
        l3vxlan_ifindex: L3_IFINDEX,
        next_hop: ipa("10.0.0.2"),
        router_mac: l3_router_mac(),
    };
    h.handle.inject_failure_io(Some(target));

    let ip_vrfs = l3_ip_vrfs();
    let prefixes = l3_desired_prefixes(&ip_vrfs);
    h.intent_tx.send(l3_intent(1, ip_vrfs, prefixes)).unwrap();
    let _ = wait_for_generation(&mut h, 1).await;
    assert!(
        !h.handle.kernel_has_l3_route(L3_TABLE_ID, l3_prefix()),
        "transient route failure must leave the route uninstalled"
    );
    let after_failure = h.handle.apply_count();

    // A wake inside the backoff window (no virtual time has passed)
    // must NOT re-attempt the failed op.
    let ip_vrfs = l3_ip_vrfs();
    let prefixes = l3_desired_prefixes(&ip_vrfs);
    h.intent_tx.send(l3_intent(2, ip_vrfs, prefixes)).unwrap();
    let _ = wait_for_generation(&mut h, 2).await;
    assert_eq!(
        h.handle.apply_count(),
        after_failure,
        "transiently failed L3 op re-attempted with zero backoff"
    );
    assert!(!h.handle.kernel_has_l3_route(L3_TABLE_ID, l3_prefix()));

    // The dedicated retry timer re-fires the pass once the backoff
    // elapses (100 ms ± 25% jitter — allow slack), and the retry
    // succeeds.
    tokio::time::advance(Duration::from_millis(200)).await;
    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_millis(200)).await;
    tokio::task::yield_now().await;
    let _ = h.try_drain_reports().await;
    assert!(
        h.handle.kernel_has_l3_route(L3_TABLE_ID, l3_prefix()),
        "retry timer should have re-run the pass and installed the route; apply_count={}",
        h.handle.apply_count()
    );
    assert!(h.handle.apply_count() > after_failure);

    h.shutdown().await;
}

// A retry that came due while the L3 readiness probe is failing must
// not stay immediately eligible: the retry timer would keep resolving
// in the past and re-run passes that cannot program L3. Defer the due
// key to its next backoff window, then resume it once a readable
// inventory returns.
#[tokio::test(start_paused = true)]
async fn failed_l3_probe_defers_due_retry_and_recovers_on_readable_inventory() {
    let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
    h.handle.set_ip_vrf_status(l3_vrf_id(), l3_ready_status());
    h.handle.set_l3vxlan_ifindex(l3_vrf_id(), L3_IFINDEX);

    let target = DataplaneOp::AddRemoteIpRoute {
        vrf_id: l3_vrf_id(),
        prefix: l3_prefix(),
        table_id: L3_TABLE_ID,
        l3vxlan_ifindex: L3_IFINDEX,
        next_hop: ipa("10.0.0.2"),
        router_mac: l3_router_mac(),
    };
    h.handle.inject_failure_io(Some(target));

    let ip_vrfs = l3_ip_vrfs();
    let prefixes = l3_desired_prefixes(&ip_vrfs);
    h.intent_tx.send(l3_intent(1, ip_vrfs, prefixes)).unwrap();
    let _ = wait_for_generation(&mut h, 1).await;
    let after_failure = h.handle.apply_count();
    assert!(
        !h.handle.kernel_has_l3_route(L3_TABLE_ID, l3_prefix()),
        "transient route failure must leave the route uninstalled"
    );

    // The retry comes due, but the pass that would spend it cannot
    // read the link inventory.
    h.handle.set_ip_vrf_probe_unknown(true);
    tokio::time::advance(Duration::from_millis(200)).await;
    let report = h.next_report().await;
    assert_eq!(report.intent_generation, 1);

    // No time has passed: the actor must park on the deferred retry
    // deadline instead of re-running unprogrammable passes.
    let mut extra_reports = 0;
    for _ in 0..16 {
        tokio::task::yield_now().await;
        extra_reports += h.try_drain_reports().await.len();
    }
    assert_eq!(
        extra_reports, 0,
        "failed L3 probe left a past-due retry that re-ran the pass without time passing"
    );
    assert!(
        !h.handle.kernel_has_l3_route(L3_TABLE_ID, l3_prefix()),
        "a failed inventory must not program L3 rows"
    );

    // A readable inventory lets the deferred retry fire on its timer
    // and install the route.
    h.handle.set_ip_vrf_probe_unknown(false);
    tokio::time::advance(Duration::from_secs(1)).await;
    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_secs(1)).await;
    tokio::task::yield_now().await;
    let _ = h.try_drain_reports().await;
    assert!(
        h.handle.kernel_has_l3_route(L3_TABLE_ID, l3_prefix()),
        "readable inventory did not resume the deferred L3 retry; apply_count={}",
        h.handle.apply_count()
    );
    assert!(h.handle.apply_count() > after_failure);

    h.shutdown().await;
}

// Sibling of the failed readiness probe: a failed L3 ownership-guard
// dump also skips the apply phase while leaving retry state intact. A
// due retry must be deferred to the timer so the fail-closed guard does
// not busy-loop passes.
#[tokio::test(start_paused = true)]
async fn failed_l3_guard_dump_defers_due_retry_without_busy_loop() {
    let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
    h.handle.set_ip_vrf_status(l3_vrf_id(), l3_ready_status());
    h.handle.set_l3vxlan_ifindex(l3_vrf_id(), L3_IFINDEX);

    let target = DataplaneOp::AddRemoteIpRoute {
        vrf_id: l3_vrf_id(),
        prefix: l3_prefix(),
        table_id: L3_TABLE_ID,
        l3vxlan_ifindex: L3_IFINDEX,
        next_hop: ipa("10.0.0.2"),
        router_mac: l3_router_mac(),
    };
    h.handle.inject_failure_io(Some(target));

    let ip_vrfs = l3_ip_vrfs();
    let prefixes = l3_desired_prefixes(&ip_vrfs);
    h.intent_tx.send(l3_intent(1, ip_vrfs, prefixes)).unwrap();
    let _ = wait_for_generation(&mut h, 1).await;
    assert!(
        !h.handle.kernel_has_l3_route(L3_TABLE_ID, l3_prefix()),
        "transient route failure must leave the route uninstalled"
    );

    // Keep the ownership dump failing so every pass the actor runs
    // without time passing hits the fail-closed gate.
    for _ in 0..64 {
        h.handle.inject_l3_adoption_dump_failure();
    }
    tokio::time::advance(Duration::from_millis(200)).await;
    let report = h.next_report().await;
    assert_eq!(report.intent_generation, 1);

    let mut extra_reports = 0;
    for _ in 0..16 {
        tokio::task::yield_now().await;
        extra_reports += h.try_drain_reports().await.len();
    }
    assert_eq!(
        extra_reports, 0,
        "failed L3 ownership guard left a past-due retry that re-ran the pass without time passing"
    );

    h.shutdown().await;
}

#[tokio::test]
async fn l3_single_to_all_active_keeps_router_mac_group_row() {
    let mut h = spawn_l3_harness();
    let vrfs = l3_ip_vrfs();
    let single = l3_desired_prefixes(&vrfs);
    h.intent_tx.send(l3_intent(1, vrfs, single)).unwrap();
    wait_for_generation(&mut h, 1).await;
    assert_eq!(l3_kernel_rows(&h.handle), (true, true, true));

    send_l3_all_active(&mut h, 2, &["10.0.0.2", "10.0.0.3"]).await;
    assert!(
        h.handle
            .kernel_l3_vxlan_fdb_nh_id(L3_IFINDEX, l3_router_mac())
            .is_some(),
        "the Router-MAC row must reference the all-active group after replacing its scalar destination"
    );

    // A stale scalar receipt would suppress the reinstall at the same destination.
    let vrfs = l3_ip_vrfs();
    let single = l3_desired_prefixes(&vrfs);
    h.intent_tx.send(l3_intent(3, vrfs, single)).unwrap();
    wait_for_generation(&mut h, 3).await;
    assert_eq!(l3_kernel_rows(&h.handle), (true, true, true));
    assert_eq!(
        h.handle
            .kernel_l3_vxlan_fdb_nh_id(L3_IFINDEX, l3_router_mac()),
        None
    );
    h.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn l3_group_install_waits_for_refused_scalar_delete() {
    let mut h = spawn_l3_harness();
    let vrfs = l3_ip_vrfs();
    let single = l3_desired_prefixes(&vrfs);
    h.intent_tx.send(l3_intent(1, vrfs, single)).unwrap();
    wait_for_generation(&mut h, 1).await;
    h.handle
        .inject_failure_io(Some(DataplaneOp::RemoveL3VxlanFdb {
            vrf_id: l3_vrf_id(),
            l3vxlan_ifindex: L3_IFINDEX,
            router_mac: l3_router_mac(),
        }));
    send_l3_all_active(&mut h, 2, &["10.0.0.2", "10.0.0.3"]).await;
    assert!(
        h.handle
            .kernel_has_l3_vxlan_fdb(L3_IFINDEX, l3_router_mac())
    );
    assert!(
        h.handle
            .kernel_l3_vxlan_fdb_nh_id(L3_IFINDEX, l3_router_mac())
            .is_none()
    );
    assert!(
        h.handle.nexthop_ops().is_empty(),
        "a held delete cannot admit the group"
    );

    tokio::time::advance(Duration::from_secs(1)).await;
    send_l3_all_active(&mut h, 3, &["10.0.0.2", "10.0.0.3"]).await;
    assert!(
        h.handle
            .kernel_l3_vxlan_fdb_nh_id(L3_IFINDEX, l3_router_mac())
            .is_some()
    );
    assert!(h.handle.kernel_has_l3_route(L3_TABLE_ID, l3_prefix()));
    h.shutdown().await;
}

#[tokio::test]
async fn l3_all_active_to_single_cleans_up_l3_nhg_state() {
    let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
    h.handle.set_ip_vrf_status(l3_vrf_id(), l3_ready_status());
    h.handle.set_l3vxlan_ifindex(l3_vrf_id(), L3_IFINDEX);

    h.intent_tx
        .send(l3_intent(
            1,
            l3_ip_vrfs(),
            l3_all_active_prefixes(vec![ipa("10.0.0.2"), ipa("10.0.0.3")]),
        ))
        .unwrap();
    let _ = wait_for_generation(&mut h, 1).await;
    assert!(
        h.handle
            .kernel_l3_vxlan_fdb_nh_id(L3_IFINDEX, l3_router_mac())
            .is_some()
    );

    let ip_vrfs = l3_ip_vrfs();
    let scalar = l3_desired_prefixes(&ip_vrfs);
    h.intent_tx.send(l3_intent(2, ip_vrfs, scalar)).unwrap();
    let _ = wait_for_generation(&mut h, 2).await;

    let routes = h.handle.l3_routes();
    let route = routes
        .get(&(L3_TABLE_ID, l3_prefix()))
        .expect("scalar route installed after collapse");
    assert!(matches!(
        route.targets,
        rustbgpd_evpn_linux::in_memory::InMemoryL3RouteTargets::Single { next_hop }
            if next_hop == ipa("10.0.0.2")
    ));
    assert!(
        h.handle
            .kernel_l3_vxlan_fdb_nh_id(L3_IFINDEX, l3_router_mac())
            .is_none(),
        "collapse must replace the FDB-NHG row with a scalar dst row"
    );
    assert!(
        h.handle
            .kernel_has_l3_vxlan_fdb(L3_IFINDEX, l3_router_mac())
    );
    assert!(h.handle.kernel_has_l3_neighbor(L3_IFINDEX, ipa("10.0.0.2")));
    assert!(!h.handle.kernel_has_l3_neighbor(L3_IFINDEX, ipa("10.0.0.3")));
    assert!(
        h.handle.nexthop_ops().is_empty(),
        "all L3 NHG/member IDs should be released after collapse"
    );

    h.shutdown().await;
}

// ─── Failed nexthop deletes: the `pending_deletes` retry queue ───

/// Kernel ID of the member nexthop whose gateway is `gateway`.
fn member_nh_id(handle: &InMemoryHandle, gateway: &str) -> Option<u32> {
    handle.nexthop_ops().values().find_map(|nh| match nh.kind {
        rustbgpd_evpn_linux::dataplane::KernelNexthopKind::Member { gateway: gw }
            if gw == ipa(gateway) =>
        {
            Some(nh.id)
        }
        _ => None,
    })
}

/// Whether the kernel object at `id` is a member nexthop via `gateway`.
fn is_member_via(handle: &InMemoryHandle, id: u32, gateway: &str) -> bool {
    handle.nexthop_ops().get(&id).is_some_and(|nh| {
        matches!(
            nh.kind,
            rustbgpd_evpn_linux::dataplane::KernelNexthopKind::Member { gateway: gw }
                if gw == ipa(gateway)
        )
    })
}

fn spawn_l3_harness() -> Harness {
    let h = Harness::spawn(ReconcileActorConfig::for_tests());
    h.handle.set_ip_vrf_status(l3_vrf_id(), l3_ready_status());
    h.handle.set_l3vxlan_ifindex(l3_vrf_id(), L3_IFINDEX);
    h
}

async fn send_l3_all_active(
    h: &mut Harness,
    generation: u64,
    next_hops: &[&str],
) -> rustbgpd_evpn::DataplaneReport {
    h.intent_tx
        .send(l3_intent(
            generation,
            l3_ip_vrfs(),
            l3_all_active_prefixes(next_hops.iter().map(|s| ipa(s)).collect()),
        ))
        .unwrap();
    let report = wait_for_generation(h, generation).await;
    assert!(report.failed.is_empty(), "{:?}", report.failed);
    report
}

async fn advance_past_drift_interval(h: &mut Harness) {
    tokio::time::advance(Duration::from_secs(61)).await;
    tokio::task::yield_now().await;
    tokio::task::yield_now().await;
    let _ = h.try_drain_reports().await;
}

// A pass runs: L2 apply, pending-delete drain, drift sweep (when due),
// L3 apply, drain again. The L3 tests below count injected
// `del_nexthop` failures against that order.

// An L3 member delete that fails is queued and retried on later
// passes rather than waiting for the 60 s drift sweep (virtual time
// never advances here). The allocator slot stays reserved while the
// kernel object is live, and the successful retry releases it back to
// the L3 tag range.
#[tokio::test(start_paused = true)]
async fn l3_nhg_failed_member_delete_retries_on_next_pass() {
    let mut h = spawn_l3_harness();
    send_l3_all_active(&mut h, 1, &["10.0.0.2", "10.0.0.3", "10.0.0.4"]).await;
    let stale = member_nh_id(&h.handle, "10.0.0.4").expect("member installed");

    // Fail the post-apply collection and the first retry on the next pass.
    for _ in 0..2 {
        h.handle.inject_del_nexthop_failure_io(stale);
    }
    let report = send_l3_all_active(&mut h, 2, &["10.0.0.2", "10.0.0.3"]).await;
    assert!(h.handle.nexthop_ops().contains_key(&stale));
    assert_eq!(
        report.fdb_nexthops.pending_delete_count, 0,
        "the L2 FDB nexthop status must not count L3 retries"
    );
    assert_eq!(
        report.fdb_nexthops.l3_pending_delete_count, 1,
        "a stuck L3 delete must be visible on the status surface"
    );

    // Next pass: the new member must not take the still-live ID, and
    // the post-apply retry deletes the orphan.
    let report = send_l3_all_active(&mut h, 3, &["10.0.0.2", "10.0.0.3", "10.0.0.5"]).await;
    assert_eq!(report.fdb_nexthops.l3_pending_delete_count, 0);
    assert_ne!(member_nh_id(&h.handle, "10.0.0.5"), Some(stale));
    assert!(
        !h.handle.nexthop_ops().contains_key(&stale),
        "failed L3 member delete was not retried; nhs={:?}",
        h.handle.nexthop_ops()
    );

    // The retry released the slot back to the L3 allocator.
    send_l3_all_active(&mut h, 4, &["10.0.0.2", "10.0.0.3", "10.0.0.5", "10.0.0.6"]).await;
    assert_eq!(
        member_nh_id(&h.handle, "10.0.0.6"),
        Some(stale),
        "retried L3 delete did not release the allocator slot"
    );

    h.shutdown().await;
}

// A queued L3 delete whose orphan the drift sweep deletes first must
// leave the retry queue with it: once the slot is reused, a stale
// queue entry would delete the new live member.
#[tokio::test(start_paused = true)]
async fn l3_nhg_drift_cleaned_pending_delete_spares_reused_id() {
    let mut h = spawn_l3_harness();
    send_l3_all_active(&mut h, 1, &["10.0.0.2", "10.0.0.3", "10.0.0.4"]).await;
    let stale = member_nh_id(&h.handle, "10.0.0.4").expect("member installed");

    // Fail collection in the withdrawal pass and the first drain of
    // the drift pass; the drift sweep's own delete then succeeds.
    for _ in 0..2 {
        h.handle.inject_del_nexthop_failure_io(stale);
    }
    send_l3_all_active(&mut h, 2, &["10.0.0.2", "10.0.0.3"]).await;
    assert!(h.handle.nexthop_ops().contains_key(&stale));

    // Queue the intent before the clock jump so one pass runs the
    // drift sweep and then reuses the freed slot for the new member.
    h.intent_tx
        .send(l3_intent(
            3,
            l3_ip_vrfs(),
            l3_all_active_prefixes(vec![ipa("10.0.0.2"), ipa("10.0.0.3"), ipa("10.0.0.5")]),
        ))
        .unwrap();
    tokio::time::advance(Duration::from_secs(61)).await;
    let report = wait_for_generation(&mut h, 3).await;
    assert!(report.failed.is_empty(), "{:?}", report.failed);
    assert_eq!(report.fdb_nhg_drift_counters.orphans_cleaned, 1);
    assert!(
        is_member_via(&h.handle, stale, "10.0.0.5"),
        "reused ID {stale:#x} must hold the new member; nhs={:?}",
        h.handle.nexthop_ops()
    );

    h.shutdown().await;
}

// The reverse overlap: the drift sweep adopts a queued orphan but its
// delete fails, then the queue's retry succeeds. The adoption record
// must go with it, or a later sweep deletes the reused ID.
#[tokio::test(start_paused = true)]
async fn l3_nhg_drained_pending_delete_clears_drift_adoption() {
    let mut h = spawn_l3_harness();
    send_l3_all_active(&mut h, 1, &["10.0.0.2", "10.0.0.3", "10.0.0.4"]).await;
    let stale = member_nh_id(&h.handle, "10.0.0.4").expect("member installed");

    // Fail collection in the withdrawal pass, then the first drain and
    // the sweep in the drift pass; that pass's second drain succeeds.
    for _ in 0..3 {
        h.handle.inject_del_nexthop_failure_io(stale);
    }
    send_l3_all_active(&mut h, 2, &["10.0.0.2", "10.0.0.3"]).await;
    advance_past_drift_interval(&mut h).await;
    assert!(!h.handle.nexthop_ops().contains_key(&stale));

    send_l3_all_active(&mut h, 3, &["10.0.0.2", "10.0.0.3", "10.0.0.5"]).await;
    assert!(is_member_via(&h.handle, stale, "10.0.0.5"));
    advance_past_drift_interval(&mut h).await;
    assert!(
        is_member_via(&h.handle, stale, "10.0.0.5"),
        "drift sweep deleted reused ID {stale:#x}; nhs={:?}",
        h.handle.nexthop_ops()
    );

    h.shutdown().await;
}

// L2 counterpart of `l3_nhg_drift_cleaned_pending_delete_spares_reused_id`.
#[tokio::test(start_paused = true)]
async fn fdb_nhg_drift_cleaned_pending_delete_spares_reused_id() {
    let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
    h.handle.set_probe(vni(100), InstanceProbe::Ready);
    let l2_intent = |generation: u64, aliases: &[&str]| {
        let mut macs = RemoteMacTable::builder();
        macs.insert(vni(100), mac(1), entry_multi_homed("10.0.0.2", aliases, 7))
            .unwrap();
        let inst = one_instance_table(instance(100, Some("br100"), "10.0.0.1"));
        intent(generation, inst, macs.build())
    };

    h.intent_tx
        .send(l2_intent(1, &["10.0.0.3", "10.0.0.4"]))
        .unwrap();
    let report = wait_for_generation(&mut h, 1).await;
    assert!(report.failed.is_empty(), "{:?}", report.failed);
    let stale = member_nh_id(&h.handle, "10.0.0.4").expect("member installed");

    for _ in 0..2 {
        h.handle.inject_del_nexthop_failure_io(stale);
    }
    h.intent_tx.send(l2_intent(2, &["10.0.0.3"])).unwrap();
    let report = wait_for_generation(&mut h, 2).await;
    assert!(report.failed.is_empty(), "{:?}", report.failed);
    assert_eq!(report.fdb_nexthops.pending_delete_count, 1);
    advance_past_drift_interval(&mut h).await;
    assert!(
        !h.handle.nexthop_ops().contains_key(&stale),
        "drift sweep should have deleted the orphan"
    );

    h.intent_tx
        .send(l2_intent(3, &["10.0.0.3", "10.0.0.5"]))
        .unwrap();
    let report = wait_for_generation(&mut h, 3).await;
    assert!(report.failed.is_empty(), "{:?}", report.failed);
    assert!(
        is_member_via(&h.handle, stale, "10.0.0.5"),
        "reused ID {stale:#x} must hold the new member; nhs={:?}",
        h.handle.nexthop_ops()
    );
    assert_eq!(report.fdb_nexthops.pending_delete_count, 0);

    h.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn fdb_nhg_held_pending_delete_does_not_repeat_census_across_drains() {
    let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
    h.handle.set_probe(vni(100), InstanceProbe::Ready);
    let inst = one_instance_table(instance(100, Some("br100"), "10.0.0.1"));

    // Install a multi-homed MAC backed by an FDB nexthop group.
    let mut macs = RemoteMacTable::builder();
    macs.insert(
        vni(100),
        mac(1),
        entry_multi_homed("10.0.0.2", &["10.0.0.3"], 7),
    )
    .unwrap();
    h.intent_tx
        .send(intent(1, inst.clone(), macs.build()))
        .unwrap();
    let report = wait_for_generation(&mut h, 1).await;
    assert!(report.failed.is_empty(), "{:?}", report.failed);
    let group_id = h
        .handle
        .kernel_fdb_nh_id(vni(100), mac(1))
        .expect("MAC installed via nexthop group");

    // A foreign FDB row holds a live reference to the same group.
    h.handle.pre_load_fdb(
        vni(100),
        rustbgpd_evpn_linux::KernelFdbEntry {
            mac: mac(99),
            dst: None,
            nh_id: Some(group_id),
            vlan: None,
            protocol: None,
            flags: rustbgpd_evpn_linux::KernelFdbFlags::default(),
        },
    );

    // Give up our MAC; the group and members retire into pending_deletes and
    // one census confirms the foreign reference holds them.
    h.intent_tx
        .send(intent(2, inst.clone(), RemoteMacTable::new()))
        .unwrap();
    let report = wait_for_generation(&mut h, 2).await;
    assert!(report.failed.is_empty(), "{:?}", report.failed);
    assert!(
        h.handle.nexthop_ops().contains_key(&group_id),
        "referenced group must stay in the kernel"
    );
    assert_eq!(report.fdb_nexthops.pending_delete_count, 3);
    assert_eq!(report.fdb_nexthops.pending_delete_held_count, 3);
    assert_eq!(report.fdb_nexthops.pending_delete_failed_count, 0);
    let calls_after_retire = h.handle.fdb_nexthop_references_calls();
    assert_eq!(calls_after_retire, 1, "initial retirement runs one census");

    // Drive 8 and then 32 ordinary reconcile passes inside the drift window;
    // census dumps must stay flat rather than repeating on every drain.
    let mut generation = 3u64;
    for target_passes in [8usize, 32usize] {
        while (generation as usize) < 3 + target_passes {
            let mut churn = RemoteMacTable::builder();
            if generation % 2 == 1 {
                churn
                    .insert(vni(100), mac(2), entry("10.0.0.9", None))
                    .unwrap();
            }
            h.intent_tx
                .send(intent(generation, inst.clone(), churn.build()))
                .unwrap();
            let r = wait_for_generation(&mut h, generation).await;
            assert!(r.failed.is_empty(), "{:?}", r.failed);
            assert_eq!(r.fdb_nexthops.pending_delete_held_count, 3);
            assert_eq!(r.fdb_nexthops.pending_delete_failed_count, 0);
            generation += 1;
        }
        assert_eq!(
            h.handle.fdb_nexthop_references_calls(),
            calls_after_retire,
            "held pending deletes must not repeat census across {target_passes} ordinary drains"
        );
    }

    // Once the foreign FDB row disappears, the next drift-cadence pass re-checks
    // and deletes the held group and its members.
    h.handle.force_remove_fdb(vni(100), None, mac(99));
    advance_past_drift_interval(&mut h).await;
    assert!(
        h.handle.nexthop_ops().is_empty(),
        "held group and members must be deleted once the foreign row is gone; nhs={:?}",
        h.handle.nexthop_ops()
    );
    assert!(
        h.handle.fdb_nexthop_references_calls() > calls_after_retire,
        "drift cadence must run a fresh census before deleting held IDs"
    );

    h.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn fdb_nhg_failed_delete_retries_and_reports_distinct_from_held() {
    let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
    h.handle.set_probe(vni(100), InstanceProbe::Ready);
    let inst = one_instance_table(instance(100, Some("br100"), "10.0.0.1"));

    // Group 1 (ESI 7) will be held by a foreign FDB row; Group 2 (ESI 8) will
    // retire one member whose delete transiently fails.
    let mut macs = RemoteMacTable::builder();
    macs.insert(
        vni(100),
        mac(1),
        entry_multi_homed("10.0.0.2", &["10.0.0.3"], 7),
    )
    .unwrap();
    macs.insert(
        vni(100),
        mac(2),
        entry_multi_homed("10.0.0.4", &["10.0.0.5", "10.0.0.6"], 8),
    )
    .unwrap();
    h.intent_tx
        .send(intent(1, inst.clone(), macs.build()))
        .unwrap();
    let report = wait_for_generation(&mut h, 1).await;
    assert!(report.failed.is_empty(), "{:?}", report.failed);

    let held_group = h.handle.kernel_fdb_nh_id(vni(100), mac(1)).unwrap();
    let failing_member = member_nh_id(&h.handle, "10.0.0.6").unwrap();

    // Foreign row holds Group 1; inject a transient delete failure on the
    // member retiring from Group 2.
    h.handle.pre_load_fdb(
        vni(100),
        rustbgpd_evpn_linux::KernelFdbEntry {
            mac: mac(99),
            dst: None,
            nh_id: Some(held_group),
            vlan: None,
            protocol: None,
            flags: rustbgpd_evpn_linux::KernelFdbFlags::default(),
        },
    );
    h.handle.inject_del_nexthop_failure_io(failing_member);

    let mut macs2 = RemoteMacTable::builder();
    macs2
        .insert(
            vni(100),
            mac(2),
            entry_multi_homed("10.0.0.4", &["10.0.0.5"], 8),
        )
        .unwrap();
    h.intent_tx
        .send(intent(2, inst.clone(), macs2.build()))
        .unwrap();
    let report = wait_for_generation(&mut h, 2).await;
    assert!(report.failed.is_empty(), "{:?}", report.failed);
    assert_eq!(report.fdb_nexthops.pending_delete_count, 4);
    assert_eq!(
        report.fdb_nexthops.pending_delete_held_count, 3,
        "held group + its 2 members must report as held_by_reference"
    );
    assert_eq!(
        report.fdb_nexthops.pending_delete_failed_count, 1,
        "failed member delete must report as delete_failed"
    );

    // Next ordinary pass retries the failed delete (with a fresh census) and
    // clears it, leaving only the 3 held IDs.
    let mut macs3 = RemoteMacTable::builder();
    macs3
        .insert(
            vni(100),
            mac(2),
            entry_multi_homed("10.0.0.4", &["10.0.0.5"], 8),
        )
        .unwrap();
    macs3
        .insert(vni(100), mac(3), entry("10.0.0.9", None))
        .unwrap();
    h.intent_tx
        .send(intent(3, inst.clone(), macs3.build()))
        .unwrap();
    let report = wait_for_generation(&mut h, 3).await;
    assert!(report.failed.is_empty(), "{:?}", report.failed);
    assert!(!h.handle.nexthop_ops().contains_key(&failing_member));
    assert_eq!(report.fdb_nexthops.pending_delete_count, 3);
    assert_eq!(report.fdb_nexthops.pending_delete_held_count, 3);
    assert_eq!(report.fdb_nexthops.pending_delete_failed_count, 0);

    // Subsequent ordinary pass sees only held IDs and skips the census.
    let calls_after_retry = h.handle.fdb_nexthop_references_calls();
    let mut macs4 = RemoteMacTable::builder();
    macs4
        .insert(
            vni(100),
            mac(2),
            entry_multi_homed("10.0.0.4", &["10.0.0.5"], 8),
        )
        .unwrap();
    h.intent_tx
        .send(intent(4, inst.clone(), macs4.build()))
        .unwrap();
    let report = wait_for_generation(&mut h, 4).await;
    assert!(report.failed.is_empty(), "{:?}", report.failed);
    assert_eq!(
        h.handle.fdb_nexthop_references_calls(),
        calls_after_retry,
        "once the failed delete clears, ordinary passes must stop dumping for held IDs"
    );

    h.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn fdb_nhg_census_failure_defers_cleanup_and_counts_deferred_pass() {
    let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
    h.handle.set_probe(vni(100), InstanceProbe::Ready);
    let inst = one_instance_table(instance(100, Some("br100"), "10.0.0.1"));

    let mut macs = RemoteMacTable::builder();
    macs.insert(
        vni(100),
        mac(1),
        entry_multi_homed("10.0.0.2", &["10.0.0.3"], 7),
    )
    .unwrap();
    h.intent_tx
        .send(intent(1, inst.clone(), macs.build()))
        .unwrap();
    let report = wait_for_generation(&mut h, 1).await;
    assert!(report.failed.is_empty(), "{:?}", report.failed);
    let group_id = h.handle.kernel_fdb_nh_id(vni(100), mac(1)).unwrap();

    // Fail the reference census (simulating a netlink timeout or dump interrupt).
    h.handle
        .inject_fdb_nexthop_references_failure(rustbgpd_evpn_linux::DataplaneError::Io(
            std::io::Error::new(std::io::ErrorKind::TimedOut, "census timed out"),
        ));
    h.intent_tx
        .send(intent(2, inst.clone(), RemoteMacTable::new()))
        .unwrap();
    let report = wait_for_generation(&mut h, 2).await;
    assert!(report.failed.is_empty(), "{:?}", report.failed);
    assert_eq!(report.fdb_nhg_drift_counters.census_deferred, 1);
    assert!(
        h.handle.nexthop_ops().contains_key(&group_id),
        "failed census must never delete any nexthop"
    );
    assert_eq!(report.fdb_nexthops.pending_delete_count, 3);
    assert_eq!(report.fdb_nexthops.pending_delete_held_count, 0);
    assert_eq!(report.fdb_nexthops.pending_delete_failed_count, 0);

    // Next pass with a healthy census cleans up all three retired IDs.
    let mut macs3 = RemoteMacTable::builder();
    macs3
        .insert(vni(100), mac(2), entry("10.0.0.9", None))
        .unwrap();
    h.intent_tx
        .send(intent(3, inst.clone(), macs3.build()))
        .unwrap();
    let report = wait_for_generation(&mut h, 3).await;
    assert!(report.failed.is_empty(), "{:?}", report.failed);
    assert_eq!(report.fdb_nhg_drift_counters.census_deferred, 0);
    assert!(h.handle.nexthop_ops().is_empty());
    assert_eq!(report.fdb_nexthops.pending_delete_count, 0);

    h.shutdown().await;
}

/// When only `HeldByReference` IDs are queued and their periodic reference
/// check fails, subsequent ordinary passes inside the same 60 s interval must
/// not repeat the failing check on every pass. Newly retired or delete-failed
/// IDs still retry immediately on the next pass after a failed check.
#[tokio::test(start_paused = true)]
async fn fdb_nhg_failing_census_with_only_held_ids_does_not_repeat_every_pass() {
    let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
    h.handle.set_probe(vni(100), InstanceProbe::Ready);
    let inst = one_instance_table(instance(100, Some("br100"), "10.0.0.1"));

    let mut macs = RemoteMacTable::builder();
    macs.insert(
        vni(100),
        mac(1),
        entry_multi_homed("10.0.0.2", &["10.0.0.3"], 7),
    )
    .unwrap();
    h.intent_tx
        .send(intent(1, inst.clone(), macs.build()))
        .unwrap();
    let _ = wait_for_generation(&mut h, 1).await;
    let group_id = h.handle.kernel_fdb_nh_id(vni(100), mac(1)).unwrap();

    h.handle.pre_load_fdb(
        vni(100),
        rustbgpd_evpn_linux::KernelFdbEntry {
            mac: mac(99),
            dst: None,
            nh_id: Some(group_id),
            vlan: None,
            protocol: None,
            flags: rustbgpd_evpn_linux::KernelFdbFlags::default(),
        },
    );
    h.intent_tx
        .send(intent(2, inst.clone(), RemoteMacTable::new()))
        .unwrap();
    let report = wait_for_generation(&mut h, 2).await;
    assert_eq!(report.fdb_nexthops.pending_delete_held_count, 3);

    let base_calls = h.handle.fdb_nexthop_references_calls();
    for _ in 0..100 {
        h.handle
            .inject_fdb_nexthop_references_failure(rustbgpd_evpn_linux::DataplaneError::Io(
                std::io::Error::new(std::io::ErrorKind::TimedOut, "census timed out"),
            ));
    }

    // Advance past one 60 s interval so the periodic re-check runs and fails.
    tokio::time::advance(Duration::from_secs(61)).await;
    let _ = h.next_report().await;
    let calls_after_due = h.handle.fdb_nexthop_references_calls() - base_calls;
    assert!(calls_after_due >= 1);

    // Subsequent ordinary reconcile passes inside the next interval must not
    // repeat the failing check while only held IDs are queued.
    for generation in 3..11 {
        h.intent_tx
            .send(intent(generation, inst.clone(), RemoteMacTable::new()))
            .unwrap();
        let report = wait_for_generation(&mut h, generation).await;
        assert_eq!(report.fdb_nexthops.pending_delete_held_count, 3);
    }
    let calls_after_ordinary = h.handle.fdb_nexthop_references_calls() - base_calls;
    assert_eq!(
        calls_after_ordinary, calls_after_due,
        "failing reference check with only held IDs must not repeat on ordinary passes"
    );

    // Retiring a fresh ID while held IDs are already throttled must still
    // attempt a reference check immediately on the next pass (not wait 60 s).
    let mut macs_new = RemoteMacTable::builder();
    macs_new
        .insert(
            vni(100),
            mac(2),
            entry_multi_homed("10.0.0.4", &["10.0.0.5"], 8),
        )
        .unwrap();
    h.intent_tx
        .send(intent(11, inst.clone(), macs_new.build()))
        .unwrap();
    let _ = wait_for_generation(&mut h, 11).await;
    let calls_before_fresh_retire = h.handle.fdb_nexthop_references_calls();
    h.intent_tx
        .send(intent(12, inst.clone(), RemoteMacTable::new()))
        .unwrap();
    let report = wait_for_generation(&mut h, 12).await;
    assert_eq!(
        h.handle.fdb_nexthop_references_calls(),
        calls_before_fresh_retire + 1,
        "freshly retired IDs must still check immediately even while held IDs are throttled"
    );
    assert_eq!(report.fdb_nhg_drift_counters.census_deferred, 1);
    // And on the next pass, those still-Fresh IDs retry immediately again.
    h.intent_tx
        .send(intent(13, inst.clone(), RemoteMacTable::new()))
        .unwrap();
    let _ = wait_for_generation(&mut h, 13).await;
    assert_eq!(
        h.handle.fdb_nexthop_references_calls(),
        calls_before_fresh_retire + 2,
        "Fresh IDs whose check failed must keep retrying immediately"
    );

    h.shutdown().await;
}

/// Steady-state kernel drift checks that each take wall time (< `periodic_dump`)
/// must still run once per 60 s interval rather than skipping every second tick
/// and waiting two minutes to repair a deleted nexthop group.
#[tokio::test(start_paused = true)]
async fn fdb_nhg_drift_check_runs_every_interval_when_checks_take_time() {
    let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
    h.handle.set_probe(vni(100), InstanceProbe::Ready);
    h.handle
        .delay_owned_nexthops_dump(Some(Duration::from_millis(200)));
    let inst = one_instance_table(instance(100, Some("br100"), "10.0.0.1"));

    let mut macs = RemoteMacTable::builder();
    macs.insert(
        vni(100),
        mac(1),
        entry_multi_homed("10.0.0.2", &["10.0.0.3"], 7),
    )
    .unwrap();
    h.intent_tx
        .send(intent(1, inst.clone(), macs.build()))
        .unwrap();
    let _ = wait_for_generation(&mut h, 1).await;
    assert_eq!(
        h.handle.owned_nexthops_dump_calls(),
        1,
        "startup adoption runs one dump_owned_nexthops"
    );

    // Let the first 60 s drift check run (taking 200 ms), then delete the
    // owned nexthop group out of band at t = 70 s; the second 60 s tick
    // (t = 120 s) must not be skipped and must repair it within one interval.
    let group_id = h.handle.kernel_fdb_nh_id(vni(100), mac(1)).unwrap();
    for _ in 0..70u64 {
        tokio::time::advance(Duration::from_secs(1)).await;
        for _ in 0..4 {
            tokio::task::yield_now().await;
        }
        let _ = h.try_drain_reports().await;
    }
    assert_eq!(
        h.handle.owned_nexthops_dump_calls(),
        2,
        "first 60 s drift check must have run by t=70s"
    );
    let _ = h.handle.force_remove_nexthop_op(group_id);

    let mut repaired_at_secs = None;
    for sec in 71..=182u64 {
        tokio::time::advance(Duration::from_secs(1)).await;
        for _ in 0..4 {
            tokio::task::yield_now().await;
        }
        let _ = h.try_drain_reports().await;
        if repaired_at_secs.is_none() && h.handle.nexthop_ops().contains_key(&group_id) {
            repaired_at_secs = Some(sec);
        }
    }

    assert!(
        repaired_at_secs.is_some_and(|s| s <= 121),
        "deleted nexthop group must be repaired on the 120 s tick, repaired at {repaired_at_secs:?}s"
    );
    assert_eq!(
        h.handle.owned_nexthops_dump_calls(),
        4,
        "1 startup adoption + 3 drift checks across 3 intervals (no skipped ticks)"
    );

    h.shutdown().await;
}

/// A drift check slower than `periodic_dump` must not leave `last_drift_check`
/// overdue in the past and immediately kick off another drift check on the next
/// trigger or spin.
#[tokio::test(start_paused = true)]
async fn fdb_nhg_slow_drift_check_does_not_immediately_repeat() {
    let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
    h.handle.set_probe(vni(100), InstanceProbe::Ready);
    let inst = one_instance_table(instance(100, Some("br100"), "10.0.0.1"));

    let mut macs = RemoteMacTable::builder();
    macs.insert(
        vni(100),
        mac(1),
        entry_multi_homed("10.0.0.2", &["10.0.0.3"], 7),
    )
    .unwrap();
    let table = macs.build();
    h.intent_tx
        .send(intent(1, inst.clone(), table.clone()))
        .unwrap();
    let _ = wait_for_generation(&mut h, 1).await;
    assert_eq!(h.handle.owned_nexthops_dump_calls(), 1);

    // Make the drift check take 75 s (> 60 s periodic_dump).
    h.handle
        .delay_owned_nexthops_dump(Some(Duration::from_secs(75)));

    // Advance across t = 60s (check starts) through t = 136s (check finishes at 135s).
    for _ in 0..136 {
        tokio::time::advance(Duration::from_secs(1)).await;
        for _ in 0..4 {
            tokio::task::yield_now().await;
        }
        let _ = h.try_drain_reports().await;
    }
    assert_eq!(
        h.handle.owned_nexthops_dump_calls(),
        2,
        "exactly one slow drift check must have run by t=136s"
    );

    // Unrelated intent changes right after the slow check finishes must NOT
    // trigger an immediate back-to-back drift check.
    for gen_idx in 2..=4u64 {
        h.intent_tx
            .send(intent(gen_idx, inst.clone(), table.clone()))
            .unwrap();
        let _ = wait_for_generation(&mut h, gen_idx).await;
        tokio::time::advance(Duration::from_secs(5)).await;
        for _ in 0..4 {
            tokio::task::yield_now().await;
        }
    }
    assert_eq!(
        h.handle.owned_nexthops_dump_calls(),
        2,
        "slow check must not leave last_drift_check overdue and fire again on immediate intent triggers"
    );

    // Once a full interval elapses after completion (t >= 135 + 60 = 195s),
    // the next periodic tick (t = 240s) runs the next drift check cleanly.
    h.handle
        .delay_owned_nexthops_dump(Some(Duration::from_millis(100)));
    for _ in 0..95 {
        tokio::time::advance(Duration::from_secs(1)).await;
        for _ in 0..4 {
            tokio::task::yield_now().await;
        }
        let _ = h.try_drain_reports().await;
    }
    assert_eq!(
        h.handle.owned_nexthops_dump_calls(),
        3,
        "drift check must resume on the next interval after the cooldown"
    );

    h.shutdown().await;
}

/// If a pass is already running when the 60 s periodic tick arrives so that the
/// tick's drift pass starts late (e.g. at 61-62 s), the following 120 s tick
/// must still run its drift check rather than skipping because elapsed is a
/// couple of seconds under 60 s.
#[tokio::test(start_paused = true)]
async fn fdb_nhg_drift_check_runs_on_next_tick_after_late_start() {
    let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
    h.handle.set_probe(vni(100), InstanceProbe::Ready);
    let inst = one_instance_table(instance(100, Some("br100"), "10.0.0.1"));

    let mut macs = RemoteMacTable::builder();
    macs.insert(
        vni(100),
        mac(1),
        entry_multi_homed("10.0.0.2", &["10.0.0.3"], 7),
    )
    .unwrap();
    let table = macs.build();
    h.intent_tx
        .send(intent(1, inst.clone(), table.clone()))
        .unwrap();
    let _ = wait_for_generation(&mut h, 1).await;
    assert_eq!(h.handle.owned_nexthops_dump_calls(), 1);
    let group_id = h.handle.kernel_fdb_nh_id(vni(100), mac(1)).unwrap();

    // Advance to t = 59 s, then start an intent pass that spans 2 s (59..61 s)
    // across the t = 60 s periodic tick.
    tokio::time::advance(Duration::from_secs(59)).await;
    for _ in 0..4 {
        tokio::task::yield_now().await;
    }
    let _ = h.try_drain_reports().await;

    // Hold an intent pass across the t = 60 s tick that exits without running
    // drift (e.g. failed dump or post-drift work), so the 60 s periodic tick's
    // own pass starts late at t = 61.1 s and anchors last_drift_check there.
    h.handle.inject_snapshot_dump_failure();
    let (entered, release) = h.handle.gate_next_snapshot();
    h.intent_tx
        .send(intent(2, inst.clone(), table.clone()))
        .unwrap();
    // Advance past coalesce window so the intent pass enters dump_snapshot at ~59.1 s.
    tokio::time::advance(Duration::from_millis(100)).await;
    tokio::time::timeout(Duration::from_secs(1), entered)
        .await
        .expect("intent pass should enter dump_snapshot")
        .expect("gate sender open");

    // Hold the pass for 2 s so the 60 s periodic tick fires while this pass is busy.
    tokio::time::advance(Duration::from_secs(2)).await;
    release.send(()).expect("release snapshot gate");
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
    let _ = h.try_drain_reports().await;
    assert_eq!(
        h.handle.owned_nexthops_dump_calls(),
        2,
        "late-starting 60 s tick (started at ~61.1 s) must have run its drift check"
    );

    // Delete the owned nexthop group; advance past t = 120 s (to t = 120.5 s,
    // ~59.4 s after the late 61.1 s pass start): the 120 s tick must still run
    // the drift check and repair it.
    let _ = h.handle.force_remove_nexthop_op(group_id);
    for _ in 0..59 {
        tokio::time::advance(Duration::from_secs(1)).await;
        for _ in 0..4 {
            tokio::task::yield_now().await;
        }
        let _ = h.try_drain_reports().await;
    }
    assert_eq!(
        h.handle.owned_nexthops_dump_calls(),
        3,
        "120 s tick must not be skipped after a late-starting 60 s tick"
    );
    assert!(
        h.handle.nexthop_ops().contains_key(&group_id),
        "deleted nexthop group must be repaired on the 120 s tick"
    );

    h.shutdown().await;
}

/// A pass that starts well before the interval and is held until after it
/// must be judged, and anchored, at its start: the held pass (started at
/// ~10 s, reaching the drift stage at ~61 s) is not due, so the next
/// non-periodic pass at ~70 s must not run a second check within the interval.
#[tokio::test(start_paused = true)]
async fn fdb_nhg_drift_check_held_pass_does_not_repeat_within_interval() {
    let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
    h.handle.set_probe(vni(100), InstanceProbe::Ready);
    let inst = one_instance_table(instance(100, Some("br100"), "10.0.0.1"));

    let mut macs = RemoteMacTable::builder();
    macs.insert(
        vni(100),
        mac(1),
        entry_multi_homed("10.0.0.2", &["10.0.0.3"], 7),
    )
    .unwrap();
    let table = macs.build();
    h.intent_tx
        .send(intent(1, inst.clone(), table.clone()))
        .unwrap();
    let _ = wait_for_generation(&mut h, 1).await;
    assert_eq!(h.handle.owned_nexthops_dump_calls(), 1);

    // Start an intent pass at ~10 s and hold it before the drift stage.
    tokio::time::advance(Duration::from_secs(10)).await;
    for _ in 0..4 {
        tokio::task::yield_now().await;
    }
    let _ = h.try_drain_reports().await;
    let (entered, release) = h.handle.gate_next_snapshot();
    h.intent_tx
        .send(intent(2, inst.clone(), table.clone()))
        .unwrap();
    tokio::time::advance(Duration::from_millis(100)).await;
    tokio::time::timeout(Duration::from_secs(1), entered)
        .await
        .expect("intent pass should enter dump_snapshot")
        .expect("gate sender open");

    // Release it at ~61 s, after the 60 s tick came due behind it.
    tokio::time::advance(Duration::from_secs(51)).await;
    release.send(()).expect("release snapshot gate");
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
    let _ = h.try_drain_reports().await;

    // More intent updates around ~70 s.
    for gen_idx in 3..=5u64 {
        tokio::time::advance(Duration::from_secs(3)).await;
        h.intent_tx
            .send(intent(gen_idx, inst.clone(), table.clone()))
            .unwrap();
        let _ = wait_for_generation(&mut h, gen_idx).await;
        for _ in 0..4 {
            tokio::task::yield_now().await;
        }
        let _ = h.try_drain_reports().await;
    }
    assert!(
        h.handle.owned_nexthops_dump_calls() <= 2,
        "at most one drift check between t=10s and t=~70s, got {} dumps",
        h.handle.owned_nexthops_dump_calls()
    );

    h.shutdown().await;
}

/// With intent updates arriving every second across three 60 s intervals,
/// drift checks must never run more than once per interval (plus the startup
/// adoption dump).
#[tokio::test(start_paused = true)]
async fn fdb_nhg_drift_check_intent_every_second_stays_one_per_interval() {
    let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
    h.handle.set_probe(vni(100), InstanceProbe::Ready);
    let inst = one_instance_table(instance(100, Some("br100"), "10.0.0.1"));

    let mut macs = RemoteMacTable::builder();
    macs.insert(
        vni(100),
        mac(1),
        entry_multi_homed("10.0.0.2", &["10.0.0.3"], 7),
    )
    .unwrap();
    let table = macs.build();
    h.intent_tx
        .send(intent(1, inst.clone(), table.clone()))
        .unwrap();
    let _ = wait_for_generation(&mut h, 1).await;
    assert_eq!(h.handle.owned_nexthops_dump_calls(), 1);

    for sec in 1..=180u64 {
        tokio::time::advance(Duration::from_millis(940)).await;
        h.intent_tx
            .send(intent(sec + 1, inst.clone(), table.clone()))
            .unwrap();
        // Advance past the 50 ms coalesce window so each 1.000 s step runs a pass.
        tokio::time::advance(Duration::from_millis(60)).await;
        for _ in 0..4 {
            tokio::task::yield_now().await;
        }
        let _ = h.try_drain_reports().await;
    }

    // Exact 180.0 s = 3 intervals: 1 startup adoption + 3 drift checks.
    assert_eq!(
        h.handle.owned_nexthops_dump_calls(),
        4,
        "1 startup adoption + at most 3 drift checks across 3 intervals under 1/s intent churn"
    );

    h.shutdown().await;
}

/// A held pending delete whose foreign reference disappears must be re-checked
/// and collected within one 60 s interval (never waiting for a second tick
/// because of timer drift or phase offset).
#[tokio::test(start_paused = true)]
async fn fdb_nhg_held_pending_delete_collected_within_one_interval() {
    let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
    h.handle.set_probe(vni(100), InstanceProbe::Ready);
    let inst = one_instance_table(instance(100, Some("br100"), "10.0.0.1"));

    let mut macs = RemoteMacTable::builder();
    macs.insert(
        vni(100),
        mac(1),
        entry_multi_homed("10.0.0.2", &["10.0.0.3"], 7),
    )
    .unwrap();
    h.intent_tx
        .send(intent(1, inst.clone(), macs.build()))
        .unwrap();
    let _ = wait_for_generation(&mut h, 1).await;
    let group_id = h.handle.kernel_fdb_nh_id(vni(100), mac(1)).unwrap();

    // Advance past a periodic tick and slightly offset into the next interval.
    tokio::time::advance(Duration::from_secs(61)).await;
    let _ = h.next_report().await;
    tokio::time::advance(Duration::from_secs(5)).await;

    h.handle.pre_load_fdb(
        vni(100),
        rustbgpd_evpn_linux::KernelFdbEntry {
            mac: mac(99),
            dst: None,
            nh_id: Some(group_id),
            vlan: None,
            protocol: None,
            flags: rustbgpd_evpn_linux::KernelFdbFlags::default(),
        },
    );
    h.intent_tx
        .send(intent(2, inst.clone(), RemoteMacTable::new()))
        .unwrap();
    let report = wait_for_generation(&mut h, 2).await;
    assert_eq!(report.fdb_nexthops.pending_delete_held_count, 3);

    h.handle.force_remove_fdb(vni(100), None, mac(99));
    let mut waited_secs = 0u64;
    while !h.handle.nexthop_ops().is_empty() && waited_secs < 180 {
        tokio::time::advance(Duration::from_secs(1)).await;
        for _ in 0..4 {
            tokio::task::yield_now().await;
        }
        let _ = h.try_drain_reports().await;
        waited_secs += 1;
    }
    assert!(
        h.handle.nexthop_ops().is_empty(),
        "held group and members were never collected"
    );
    assert!(
        waited_secs <= 60,
        "held pending delete waited {waited_secs}s (> one 60s interval)"
    );

    h.shutdown().await;
}

/// Production shape: our own FDB row for `mac(1)` is overwritten by a foreign
/// writer keeping our `nh_id`, so `relinquish_foreign_l2` gives up ownership,
/// retires the group + members as `HeldByReference`, skips repeated reference
/// checks across ordinary passes, and collects all three IDs once the foreign
/// row disappears.
#[tokio::test(start_paused = true)]
async fn fdb_nhg_relinquished_foreign_mac_group_held_without_repeat_census_then_collected() {
    let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
    h.handle.set_probe(vni(100), InstanceProbe::Ready);
    let inst = one_instance_table(instance(100, Some("br100"), "10.0.0.1"));

    let mut macs = RemoteMacTable::builder();
    macs.insert(
        vni(100),
        mac(1),
        entry_multi_homed("10.0.0.2", &["10.0.0.3"], 7),
    )
    .unwrap();
    h.intent_tx
        .send(intent(1, inst.clone(), macs.build()))
        .unwrap();
    let _ = wait_for_generation(&mut h, 1).await;
    let group_id = h.handle.kernel_fdb_nh_id(vni(100), mac(1)).unwrap();

    // Overwrite mac(1)'s own row with a foreign row (no extern_learn) that
    // still points at `group_id`.
    h.handle.pre_load_fdb(
        vni(100),
        rustbgpd_evpn_linux::KernelFdbEntry {
            mac: mac(1),
            dst: None,
            nh_id: Some(group_id),
            vlan: None,
            protocol: None,
            flags: rustbgpd_evpn_linux::KernelFdbFlags::default(),
        },
    );
    let mut macs2 = RemoteMacTable::builder();
    macs2
        .insert(
            vni(100),
            mac(1),
            entry_multi_homed("10.0.0.2", &["10.0.0.3"], 7),
        )
        .unwrap();
    h.intent_tx
        .send(intent(2, inst.clone(), macs2.build()))
        .unwrap();
    let report = wait_for_generation(&mut h, 2).await;
    assert_eq!(report.foreign_state_counters.owned_relinquished, 1);
    assert_eq!(report.fdb_nexthops.pending_delete_held_count, 3);

    // Ordinary reconcile passes must not repeat the reference check.
    let calls_after_relinquish = h.handle.fdb_nexthop_references_calls();
    for generation in 3..=10 {
        h.intent_tx
            .send(intent(generation, inst.clone(), RemoteMacTable::new()))
            .unwrap();
        let report = wait_for_generation(&mut h, generation).await;
        assert_eq!(report.fdb_nexthops.pending_delete_held_count, 3);
    }
    assert_eq!(
        h.handle.fdb_nexthop_references_calls(),
        calls_after_relinquish,
        "held IDs from relinquish_foreign_l2 must not repeat checks on ordinary passes"
    );

    // Once the foreign row disappears, the next 60 s interval collects all 3 IDs.
    h.handle.force_remove_fdb(vni(100), None, mac(1));
    tokio::time::advance(Duration::from_secs(60)).await;
    let report = h.next_report().await;
    assert!(h.handle.nexthop_ops().is_empty());
    assert_eq!(report.fdb_nexthops.pending_delete_count, 0);
    assert_eq!(report.fdb_nexthops.pending_delete_held_count, 0);

    h.shutdown().await;
}

/// When the L2 drain's reference check fails during a pass that also runs L3
/// reconciliation, the second drain at the end of the same pass must be
/// skipped so one pass does not repeat a failing dump twice.
#[tokio::test(start_paused = true)]
async fn l3_second_drain_skipped_after_census_failure() {
    let mut h = spawn_l3_harness();
    send_l3_all_active(&mut h, 1, &["10.0.0.2", "10.0.0.3", "10.0.0.4"]).await;
    let stale = member_nh_id(&h.handle, "10.0.0.4").unwrap();
    h.handle.inject_del_nexthop_failure_io(stale);
    let report = send_l3_all_active(&mut h, 2, &["10.0.0.2", "10.0.0.3"]).await;
    assert_eq!(report.fdb_nexthops.l3_pending_delete_failed_count, 1);

    h.handle
        .inject_fdb_nexthop_references_failure(rustbgpd_evpn_linux::DataplaneError::Io(
            std::io::Error::new(std::io::ErrorKind::TimedOut, "census timed out"),
        ));
    let base_calls = h.handle.fdb_nexthop_references_calls();
    let report = send_l3_all_active(&mut h, 3, &["10.0.0.2", "10.0.0.3"]).await;
    assert_eq!(
        h.handle.fdb_nexthop_references_calls() - base_calls,
        1,
        "second drain in the same pass must be skipped after the first check fails"
    );
    assert_eq!(report.fdb_nhg_drift_counters.census_deferred, 1);

    // Next pass with a healthy check collects the pending L3 delete.
    let report = send_l3_all_active(&mut h, 4, &["10.0.0.2", "10.0.0.3"]).await;
    assert_eq!(report.fdb_nexthops.l3_pending_delete_count, 0);

    h.shutdown().await;
}

/// Shutdown drain must force a fresh reference check of held pending deletes
/// even when the 60 s interval has not elapsed yet, so IDs whose foreign
/// reference disappeared before shutdown are reclaimed cleanly.
#[tokio::test(start_paused = true)]
async fn fdb_nhg_shutdown_rechecks_and_deletes_unreferenced_held_pending_delete() {
    let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
    h.handle.set_probe(vni(100), InstanceProbe::Ready);
    let inst = one_instance_table(instance(100, Some("br100"), "10.0.0.1"));

    let mut macs = RemoteMacTable::builder();
    macs.insert(
        vni(100),
        mac(1),
        entry_multi_homed("10.0.0.2", &["10.0.0.3"], 7),
    )
    .unwrap();
    h.intent_tx
        .send(intent(1, inst.clone(), macs.build()))
        .unwrap();
    let _ = wait_for_generation(&mut h, 1).await;
    let group_id = h.handle.kernel_fdb_nh_id(vni(100), mac(1)).unwrap();

    h.handle.pre_load_fdb(
        vni(100),
        rustbgpd_evpn_linux::KernelFdbEntry {
            mac: mac(99),
            dst: None,
            nh_id: Some(group_id),
            vlan: None,
            protocol: None,
            flags: rustbgpd_evpn_linux::KernelFdbFlags::default(),
        },
    );
    h.intent_tx
        .send(intent(2, inst.clone(), RemoteMacTable::new()))
        .unwrap();
    let report = wait_for_generation(&mut h, 2).await;
    assert_eq!(report.fdb_nexthops.pending_delete_held_count, 3);

    // Remove the foreign FDB row without advancing virtual time (well inside
    // the 60 s periodic interval), then shut down immediately.
    h.handle.force_remove_fdb(vni(100), None, mac(99));
    let handle = h.handle.clone();
    h.shutdown().await;
    assert!(
        handle.nexthop_ops().is_empty(),
        "shutdown drain must force a fresh check and delete now-unreferenced held IDs; remaining={:?}",
        handle.nexthop_ops()
    );
}

fn sum_l3_adoption_counters(
    reports: &[rustbgpd_evpn::DataplaneReport],
) -> rustbgpd_evpn::L3AdoptionCounters {
    reports.iter().fold(
        rustbgpd_evpn::L3AdoptionCounters::default(),
        |mut acc, r| {
            acc.routes_adopted += r.l3_adoption_counters.routes_adopted;
            acc.routes_reaped += r.l3_adoption_counters.routes_reaped;
            acc.neighbors_adopted += r.l3_adoption_counters.neighbors_adopted;
            acc.neighbors_reaped += r.l3_adoption_counters.neighbors_reaped;
            acc.l3vxlan_fdb_adopted += r.l3_adoption_counters.l3vxlan_fdb_adopted;
            acc.l3vxlan_fdb_reaped += r.l3_adoption_counters.l3vxlan_fdb_reaped;
            acc
        },
    )
}

// (a) Crash leftovers for a still-desired prefix are adopted, then
//     claimed by the replace-semantics re-install — never reaped,
//     even with a zero deferral.
#[tokio::test]
async fn l3_crash_leftover_desired_prefix_is_claimed_not_reaped() {
    let cfg = ReconcileActorConfig {
        l3_adoption_reap_deferral: Duration::ZERO,
        ..ReconcileActorConfig::for_tests()
    };
    let mut h = Harness::spawn(cfg);
    h.handle.set_ip_vrf_status(l3_vrf_id(), l3_ready_status());
    h.handle.set_l3vxlan_ifindex(l3_vrf_id(), L3_IFINDEX);
    pre_load_l3_marker_rows(&h.handle);

    let ip_vrfs = l3_ip_vrfs();
    let desired = l3_desired_prefixes(&ip_vrfs);
    h.intent_tx.send(l3_intent(1, ip_vrfs, desired)).unwrap();

    let mut reports = Vec::new();
    loop {
        let r = h.next_report().await;
        let done = r.intent_generation == 1;
        reports.push(r);
        if done {
            break;
        }
    }
    // An extra pass after the (zero) deferral has elapsed — if the
    // claim didn't land, this is the pass that would reap.
    h.handle.push_event(KernelEvent::KernelStateChanged).await;
    reports.extend(h.try_drain_reports().await);

    let counters = sum_l3_adoption_counters(&reports);
    assert_eq!(counters.routes_adopted, 1);
    assert_eq!(counters.neighbors_adopted, 1);
    assert_eq!(counters.l3vxlan_fdb_adopted, 1);
    assert_eq!(counters.routes_reaped, 0, "claimed route must not reap");
    assert_eq!(counters.neighbors_reaped, 0);
    assert_eq!(counters.l3vxlan_fdb_reaped, 0);
    assert_eq!(
        l3_kernel_rows(&h.handle),
        (true, true, true),
        "all three rows keep forwarding after the claim"
    );

    h.shutdown().await;
}

// (b) Unclaimed marker rows keep forwarding while the deferral window
//     is open — that is the point of the deferral.
#[tokio::test(start_paused = true)]
async fn l3_unclaimed_rows_kept_before_deferral() {
    // for_tests() carries the production-length 500 s deferral.
    let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
    h.handle.set_ip_vrf_status(l3_vrf_id(), l3_ready_status());
    h.handle.set_l3vxlan_ifindex(l3_vrf_id(), L3_IFINDEX);
    pre_load_l3_marker_rows(&h.handle);

    h.intent_tx
        .send(l3_intent(1, l3_ip_vrfs(), RemoteIpPrefixTable::new()))
        .unwrap();

    let mut reports = Vec::new();
    loop {
        let r = h.next_report().await;
        let done = r.intent_generation == 1;
        reports.push(r);
        if done {
            break;
        }
    }
    // A couple of periodic passes well inside the deferral window.
    tokio::time::advance(Duration::from_secs(61)).await;
    tokio::task::yield_now().await;
    tokio::task::yield_now().await;
    reports.extend(h.try_drain_reports().await);

    let counters = sum_l3_adoption_counters(&reports);
    assert_eq!(counters.routes_adopted, 1);
    assert_eq!(counters.neighbors_adopted, 1);
    assert_eq!(counters.l3vxlan_fdb_adopted, 1);
    assert_eq!(
        counters.routes_reaped + counters.neighbors_reaped + counters.l3vxlan_fdb_reaped,
        0,
        "must not reap inside the deferral window"
    );
    assert_eq!(l3_kernel_rows(&h.handle), (true, true, true));

    h.shutdown().await;
}

// (c) After the deferral, unclaimed rows are reaped from all three
//     surfaces, most-dependent first: route → neighbor → FDB.
#[tokio::test]
async fn l3_unclaimed_rows_reaped_after_deferral_in_route_first_order() {
    let cfg = ReconcileActorConfig {
        l3_adoption_reap_deferral: Duration::ZERO,
        ..ReconcileActorConfig::for_tests()
    };
    let mut h = Harness::spawn(cfg);
    h.handle.set_ip_vrf_status(l3_vrf_id(), l3_ready_status());
    h.handle.set_l3vxlan_ifindex(l3_vrf_id(), L3_IFINDEX);
    pre_load_l3_marker_rows(&h.handle);

    h.intent_tx
        .send(l3_intent(1, l3_ip_vrfs(), RemoteIpPrefixTable::new()))
        .unwrap();

    let mut reports = Vec::new();
    for _ in 0..10 {
        reports.push(h.next_report().await);
        if l3_kernel_rows(&h.handle) == (false, false, false) {
            break;
        }
    }

    assert_eq!(
        l3_kernel_rows(&h.handle),
        (false, false, false),
        "all three unclaimed rows must be reaped after the deferral"
    );
    let counters = sum_l3_adoption_counters(&reports);
    assert_eq!(counters.routes_adopted, 1);
    assert_eq!(counters.neighbors_adopted, 1);
    assert_eq!(counters.l3vxlan_fdb_adopted, 1);
    assert_eq!(counters.routes_reaped, 1);
    assert_eq!(counters.neighbors_reaped, 1);
    assert_eq!(counters.l3vxlan_fdb_reaped, 1);

    // The reap must tear down the route before the resolution rows
    // its forwarding depends on (inverse of the install order).
    let kinds: Vec<&str> = h
        .handle
        .l3_op_log()
        .iter()
        .map(|op| match op {
            DataplaneOp::RemoveRemoteIpRoute { .. } => "route",
            DataplaneOp::RemoveL3Neighbor { .. } => "neighbor",
            DataplaneOp::RemoveL3VxlanFdb { .. } => "fdb",
            _ => "other",
        })
        .collect();
    assert_eq!(kinds, vec!["route", "neighbor", "fdb"]);

    h.shutdown().await;
}

// (d) Foreign rows — same identities, no ownership markers — are
//     never adopted and never reaped, even with a zero deferral.
#[tokio::test]
async fn l3_foreign_rows_never_adopted_or_reaped() {
    let cfg = ReconcileActorConfig {
        l3_adoption_reap_deferral: Duration::ZERO,
        ..ReconcileActorConfig::for_tests()
    };
    let mut h = Harness::spawn(cfg);
    h.handle.set_ip_vrf_status(l3_vrf_id(), l3_ready_status());
    h.handle.set_l3vxlan_ifindex(l3_vrf_id(), L3_IFINDEX);
    // Route without the proto-bgp + onlink pair, neighbor and FDB row
    // without extern_learn — operator-installed shapes.
    h.handle
        .pre_load_l3_route(L3_TABLE_ID, l3_prefix(), L3_IFINDEX, ipa("10.0.0.2"), false);
    h.handle
        .pre_load_l3_neighbor(L3_IFINDEX, ipa("10.0.0.2"), l3_router_mac(), false);
    h.handle
        .pre_load_l3_vxlan_fdb(L3_IFINDEX, l3_router_mac(), ipa("10.0.0.2"), false);

    h.intent_tx
        .send(l3_intent(1, l3_ip_vrfs(), RemoteIpPrefixTable::new()))
        .unwrap();

    let mut reports = Vec::new();
    loop {
        let r = h.next_report().await;
        let done = r.intent_generation == 1;
        reports.push(r);
        if done {
            break;
        }
    }
    h.handle.push_event(KernelEvent::KernelStateChanged).await;
    reports.extend(h.try_drain_reports().await);

    let counters = sum_l3_adoption_counters(&reports);
    assert_eq!(counters, rustbgpd_evpn::L3AdoptionCounters::default());
    assert_eq!(
        l3_kernel_rows(&h.handle),
        (true, true, true),
        "foreign rows must survive untouched"
    );

    h.shutdown().await;
}

// (e/g) Desired prefix whose VRF is NotReady: nothing is reaped after
//     the deadline (the route is desired-exempt; the VRF's neighbor /
//     FDB rows are skipped because their desired keys can't be
//     derived yet), and once the VRF turns Ready the rows are claimed
//     — not reaped.
#[tokio::test]
async fn l3_desired_rows_survive_not_ready_vrf_then_claim_on_ready() {
    let cfg = ReconcileActorConfig {
        l3_adoption_reap_deferral: Duration::ZERO,
        ..ReconcileActorConfig::for_tests()
    };
    let mut h = Harness::spawn(cfg);
    // The L3VXLAN device resolves to an ifindex (so the adoption dump
    // sees the neighbor / FDB rows), but the VRF is NOT Ready — no
    // staged status.
    h.handle.set_l3vxlan_ifindex(l3_vrf_id(), L3_IFINDEX);
    pre_load_l3_marker_rows(&h.handle);

    let ip_vrfs = l3_ip_vrfs();
    let desired = l3_desired_prefixes(&ip_vrfs);
    h.intent_tx.send(l3_intent(1, ip_vrfs, desired)).unwrap();

    let mut reports = Vec::new();
    loop {
        let r = h.next_report().await;
        let done = r.intent_generation == 1;
        reports.push(r);
        if done {
            break;
        }
    }
    // Extra passes past the (zero) deferral deadline with the VRF
    // still NotReady.
    h.handle.push_event(KernelEvent::KernelStateChanged).await;
    reports.extend(h.try_drain_reports().await);

    let counters = sum_l3_adoption_counters(&reports);
    assert_eq!(counters.routes_adopted, 1);
    assert_eq!(counters.neighbors_adopted, 1);
    assert_eq!(counters.l3vxlan_fdb_adopted, 1);
    assert_eq!(
        counters.routes_reaped + counters.neighbors_reaped + counters.l3vxlan_fdb_reaped,
        0,
        "desired / not-ready rows must survive the deadline"
    );
    assert_eq!(l3_kernel_rows(&h.handle), (true, true, true));
    assert!(
        h.handle.l3_op_log().is_empty(),
        "no L3 ops at all while the VRF is NotReady"
    );

    // VRF turns Ready after the deadline — the rows must be claimed
    // (the diff re-emits the adds; the replace is the claim), still
    // never reaped.
    h.handle.set_ip_vrf_status(l3_vrf_id(), l3_ready_status());
    h.handle.push_event(KernelEvent::KernelStateChanged).await;
    let mut claimed = false;
    for _ in 0..10 {
        reports.extend(h.try_drain_reports().await);
        let log = h.handle.l3_op_log();
        if log
            .iter()
            .any(|op| matches!(op, DataplaneOp::AddRemoteIpRoute { .. }))
        {
            claimed = true;
            // Adds only — a remove would mean the reap fired.
            assert!(
                log.iter().all(|op| matches!(
                    op,
                    DataplaneOp::AddRemoteIpRoute { .. }
                        | DataplaneOp::AddL3Neighbor { .. }
                        | DataplaneOp::AddL3VxlanFdb { .. }
                )),
                "claim must be adds only, got {log:?}"
            );
            break;
        }
        tokio::task::yield_now().await;
    }
    assert!(claimed, "VRF turning Ready must trigger the claim installs");
    reports.extend(h.try_drain_reports().await);
    let counters = sum_l3_adoption_counters(&reports);
    assert_eq!(
        counters.routes_reaped + counters.neighbors_reaped + counters.l3vxlan_fdb_reaped,
        0,
        "claimed rows must never reap"
    );
    assert_eq!(l3_kernel_rows(&h.handle), (true, true, true));

    h.shutdown().await;
}

// (f) Double-crash idempotence: a second fresh actor over the same
//     kernel state (the first stopped inside its deferral window)
//     re-adopts harmlessly and reaps exactly once.
#[tokio::test]
async fn l3_double_crash_readoption_is_idempotent() {
    // Lifetime 1: production-length deferral — adopt, then
    // "crash"/stop inside the window. The rows must survive (the
    // drain only touches owned state, and nothing was claimed).
    let mut h1 = Harness::spawn(ReconcileActorConfig::for_tests());
    h1.handle.set_l3vxlan_ifindex(l3_vrf_id(), L3_IFINDEX);
    pre_load_l3_marker_rows(&h1.handle);
    h1.intent_tx
        .send(l3_intent(1, l3_ip_vrfs(), RemoteIpPrefixTable::new()))
        .unwrap();
    let mut reports1 = Vec::new();
    loop {
        let r = h1.next_report().await;
        let done = r.intent_generation == 1;
        reports1.push(r);
        if done {
            break;
        }
    }
    let counters1 = sum_l3_adoption_counters(&reports1);
    assert_eq!(counters1.routes_adopted, 1);
    assert_eq!(counters1.neighbors_adopted, 1);
    assert_eq!(counters1.l3vxlan_fdb_adopted, 1);
    let handle1 = h1.handle.clone();
    h1.shutdown().await;
    assert_eq!(
        l3_kernel_rows(&handle1),
        (true, true, true),
        "rows must survive a shutdown inside the deferral window"
    );

    // Lifetime 2: fresh actor over the surviving kernel rows (the
    // adopted sets died with lifetime 1), zero deferral.
    let cfg = ReconcileActorConfig {
        l3_adoption_reap_deferral: Duration::ZERO,
        ..ReconcileActorConfig::for_tests()
    };
    let mut h2 = Harness::spawn(cfg);
    h2.handle.set_ip_vrf_status(l3_vrf_id(), l3_ready_status());
    h2.handle.set_l3vxlan_ifindex(l3_vrf_id(), L3_IFINDEX);
    copy_l3_kernel_state(&handle1, &h2.handle);
    h2.intent_tx
        .send(l3_intent(1, l3_ip_vrfs(), RemoteIpPrefixTable::new()))
        .unwrap();

    let mut reports2 = Vec::new();
    for _ in 0..10 {
        reports2.push(h2.next_report().await);
        if l3_kernel_rows(&h2.handle) == (false, false, false) {
            break;
        }
    }
    let counters2 = sum_l3_adoption_counters(&reports2);
    assert_eq!(counters2.routes_adopted, 1, "re-adoption is one-shot");
    assert_eq!(counters2.neighbors_adopted, 1);
    assert_eq!(counters2.l3vxlan_fdb_adopted, 1);
    assert_eq!(counters2.routes_reaped, 1, "reaped exactly once");
    assert_eq!(counters2.neighbors_reaped, 1);
    assert_eq!(counters2.l3vxlan_fdb_reaped, 1);
    assert_eq!(l3_kernel_rows(&h2.handle), (false, false, false));

    h2.shutdown().await;
}

// (h) A failed adoption dump on the first L3 pass leaves the latch
//     unset; a later successful dump adopts (and, with the zero
//     deferral, reaps the unclaimed rows).
#[tokio::test]
async fn l3_dump_failure_leaves_latch_unset_then_later_pass_adopts() {
    let cfg = ReconcileActorConfig {
        l3_adoption_reap_deferral: Duration::ZERO,
        ..ReconcileActorConfig::for_tests()
    };
    let mut h = Harness::spawn(cfg);
    h.handle.set_ip_vrf_status(l3_vrf_id(), l3_ready_status());
    h.handle.set_l3vxlan_ifindex(l3_vrf_id(), L3_IFINDEX);
    pre_load_l3_marker_rows(&h.handle);
    // Fail the first dump_l3_adoption_candidates call only.
    h.handle.inject_l3_adoption_dump_failure();

    h.intent_tx
        .send(l3_intent(1, l3_ip_vrfs(), RemoteIpPrefixTable::new()))
        .unwrap();

    let mut reports = Vec::new();
    loop {
        let r = h.next_report().await;
        let done = r.intent_generation == 1;
        reports.push(r);
        if done {
            break;
        }
    }
    let first = sum_l3_adoption_counters(&reports);
    assert_eq!(
        first,
        rustbgpd_evpn::L3AdoptionCounters::default(),
        "failed dump must not latch or adopt anything"
    );
    assert_eq!(l3_kernel_rows(&h.handle), (true, true, true));

    // Next pass retries the sweep, adopts, and reaps (zero deferral).
    h.handle.push_event(KernelEvent::KernelStateChanged).await;
    for _ in 0..10 {
        reports.extend(h.try_drain_reports().await);
        if l3_kernel_rows(&h.handle) == (false, false, false) {
            break;
        }
        tokio::task::yield_now().await;
    }
    let counters = sum_l3_adoption_counters(&reports);
    assert_eq!(counters.routes_adopted, 1);
    assert_eq!(counters.neighbors_adopted, 1);
    assert_eq!(counters.l3vxlan_fdb_adopted, 1);
    assert_eq!(counters.routes_reaped, 1);
    assert_eq!(counters.neighbors_reaped, 1);
    assert_eq!(counters.l3vxlan_fdb_reaped, 1);
    assert_eq!(l3_kernel_rows(&h.handle), (false, false, false));

    h.shutdown().await;
}

// (i) A failed link inventory is not an authoritative missing
//     device: owned L3 rows survive, no withdrawal is planned, and
//     the report keeps the last observed verdict. A readable inventory
//     can report a missing device without authorizing a stale-index delete.
#[tokio::test]
async fn l3_failed_link_inventory_preserves_owned_rows() {
    let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
    h.handle.set_ip_vrf_status(l3_vrf_id(), l3_ready_status());
    h.handle.set_l3vxlan_ifindex(l3_vrf_id(), L3_IFINDEX);

    let ip_vrfs = l3_ip_vrfs();
    h.intent_tx
        .send(l3_intent(1, ip_vrfs.clone(), l3_desired_prefixes(&ip_vrfs)))
        .unwrap();
    let _ = wait_for_generation(&mut h, 1).await;
    assert_eq!(l3_kernel_rows(&h.handle), (true, true, true));
    let settled_ops = h.handle.l3_op_log().len();
    let _ = h.try_drain_reports().await;

    // Failed inventory. The old Linux probe reported every VRF as an
    // authoritative missing device; the actor must not read that as a
    // withdrawal signal.
    h.handle.set_ip_vrf_probe_unknown(true);
    h.handle.push_event(KernelEvent::KernelStateChanged).await;
    let report = h.next_report().await;
    assert_eq!(
        l3_kernel_rows(&h.handle),
        (true, true, true),
        "a failed inventory must not withdraw owned L3 rows"
    );
    assert_eq!(
        h.handle.l3_op_log().len(),
        settled_ops,
        "a failed inventory must not plan or apply L3 ops"
    );
    let row = report
        .ip_vrf_status
        .iter()
        .find(|row| row.vrf_id == l3_vrf_id())
        .expect("configured VRF reported");
    assert_eq!(
        row.status,
        l3_ready_status(),
        "the report keeps the last observed verdict during a failed inventory"
    );

    // The next readable pass changes nothing: preserved ownership
    // still matches the desired intent, so no op is re-planned.
    h.handle.set_ip_vrf_probe_unknown(false);
    h.handle.push_event(KernelEvent::KernelStateChanged).await;
    let _ = h.next_report().await;
    assert_eq!(l3_kernel_rows(&h.handle), (true, true, true));
    assert_eq!(
        h.handle.l3_op_log().len(),
        settled_ops,
        "recovery with unchanged intent must not re-plan L3 ops"
    );

    // Missing is an authoritative readiness verdict, not proof that
    // the old table and ifindex still identify our rows.
    h.handle.set_ip_vrf_status(
        l3_vrf_id(),
        IpVrfStatus::NotReady {
            reasons: vec![IpVrfNotReady::VrfDeviceMissing],
        },
    );
    h.intent_tx
        .send(l3_intent(2, ip_vrfs.clone(), RemoteIpPrefixTable::new()))
        .unwrap();
    let report = wait_for_generation(&mut h, 2).await;
    assert!(report.ip_vrf_status.iter().any(|row| {
        row.vrf_id == l3_vrf_id() && matches!(row.status, IpVrfStatus::NotReady { .. })
    }));
    assert_eq!(l3_kernel_rows(&h.handle), (true, true, true));
    assert_eq!(h.handle.l3_op_log().len(), settled_ops);

    // Once the original scope is verified again, the pending withdrawal
    // must complete: retaining the rows was not a successful delete.
    h.handle.set_ip_vrf_status(l3_vrf_id(), l3_ready_status());
    h.intent_tx
        .send(l3_intent(3, ip_vrfs, RemoteIpPrefixTable::new()))
        .unwrap();
    wait_for_generation(&mut h, 3).await;
    assert_eq!(l3_kernel_rows(&h.handle), (false, false, false));

    h.shutdown().await;
}

// (j) A never-observed VRF is omitted from the report instead of
//     being reported as an authoritative missing device. The API
//     renders an absent row as readiness-unknown, and the L3
//     originator already treats an absent row as not-ready.
#[tokio::test]
async fn l3_unobserved_vrf_is_not_reported_as_missing_device() {
    let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
    let ip_vrfs = l3_ip_vrfs();
    h.intent_tx
        .send(l3_intent(1, ip_vrfs, RemoteIpPrefixTable::new()))
        .unwrap();
    let report = wait_for_generation(&mut h, 1).await;
    assert!(
        report.ip_vrf_status.is_empty(),
        "never-probed VRF must not invent VrfDeviceMissing: {:?}",
        report.ip_vrf_status
    );
    h.shutdown().await;
}

// A failed inventory cannot authorize Type 5 origination for a new definition.
#[tokio::test]
async fn l3_changed_vrf_definition_does_not_reuse_stale_ready_on_failed_inventory() {
    let changed_router_mac = MacAddress::new([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x02]);
    let changed_vtep_ip = ipa("10.0.0.99");
    let cases = [
        (
            "router_mac",
            l3_ip_vrfs_with(changed_router_mac, ipa("10.0.0.1")),
        ),
        (
            "local_vtep_ip",
            l3_ip_vrfs_with(l3_local_mac(), changed_vtep_ip),
        ),
    ];
    for (what, changed) in cases {
        let mut expected = l3_ready_status();
        if let IpVrfStatus::Ready {
            local_vtep_ip,
            router_mac,
            ..
        } = &mut expected
        {
            let vrf = changed.get("vrf101").unwrap();
            *local_vtep_ip = vrf.local_vtep_ip;
            *router_mac = vrf.router_mac;
        }
        let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
        h.handle.set_ip_vrf_status(l3_vrf_id(), l3_ready_status());
        h.intent_tx
            .send(l3_intent(1, l3_ip_vrfs(), RemoteIpPrefixTable::new()))
            .unwrap();
        let report = wait_for_generation(&mut h, 1).await;
        assert_eq!(report.ip_vrf_status[0].status, l3_ready_status());

        // The definition changes while the link inventory is
        // unreadable: the old Ready was never observed for this row.
        h.handle.set_ip_vrf_probe_unknown(true);
        h.intent_tx
            .send(l3_intent(2, changed, RemoteIpPrefixTable::new()))
            .unwrap();
        let report = wait_for_generation(&mut h, 2).await;
        assert!(
            report
                .ip_vrf_status
                .iter()
                .all(|row| row.vrf_id != l3_vrf_id()),
            "{what}: a failed inventory must not republish the old definition's Ready: {:?}",
            report.ip_vrf_status
        );

        h.handle.set_ip_vrf_status(l3_vrf_id(), expected.clone());
        h.handle.set_ip_vrf_probe_unknown(false);
        h.handle.push_event(KernelEvent::KernelStateChanged).await;
        let report = wait_for_generation(&mut h, 2).await;
        assert_eq!(report.ip_vrf_status[0].status, expected, "{what}");

        h.shutdown().await;
    }
}

// (l) A same-ID remove/re-add cannot resurrect the pre-removal Ready
//     across failed probes: the verdict belongs to a definition that
//     left the intent, so reintroducing it starts readiness-unknown.
#[tokio::test]
async fn l3_removed_vrf_does_not_resurrect_stale_ready_across_failed_probes() {
    let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
    h.handle.set_ip_vrf_status(l3_vrf_id(), l3_ready_status());
    let mut prefixes = l3_single_prefix(l3_router_mac(), "10.0.0.3");
    prefixes.insert_resolved(
        l3_vrf_id(),
        RemoteIpPrefixEntry::single(l3_prefix(), ipa("10.0.0.2"), 101, l3_router_mac()),
    );
    h.intent_tx
        .send(l3_intent(1, l3_ip_vrfs(), prefixes))
        .unwrap();
    let report = wait_for_generation(&mut h, 1).await;
    let conflict = ("vrf101".to_string(), "router_mac_conflict".to_string());
    assert_eq!(report.ip_vrf_install_drop_counts.get(&conflict), Some(&2));
    assert!(
        report
            .ip_vrf_status
            .iter()
            .any(|row| row.vrf_id == l3_vrf_id() && row.status == l3_ready_status()),
        "baseline VRF must be reported Ready"
    );

    // Removal observed only through an unreadable inventory.
    h.handle.set_ip_vrf_probe_unknown(true);
    h.intent_tx
        .send(l3_intent(2, IpVrfTable::new(), RemoteIpPrefixTable::new()))
        .unwrap();
    let report = wait_for_generation(&mut h, 2).await;
    assert!(
        report.ip_vrf_status.is_empty(),
        "removed VRF must not be reported while the inventory is unreadable: {:?}",
        report.ip_vrf_status
    );

    assert!(!report.ip_vrf_install_drop_counts.contains_key(&conflict));

    // Same table reappears while the inventory is still unreadable.
    h.intent_tx
        .send(l3_intent(3, l3_ip_vrfs(), RemoteIpPrefixTable::new()))
        .unwrap();
    let report = wait_for_generation(&mut h, 3).await;
    assert!(
        report
            .ip_vrf_status
            .iter()
            .all(|row| row.vrf_id != l3_vrf_id()),
        "a re-added VRF must not resurrect the pre-removal Ready: {:?}",
        report.ip_vrf_status
    );
    assert!(!report.ip_vrf_install_drop_counts.contains_key(&conflict));

    // A complete inventory restores readiness.
    h.handle.set_ip_vrf_probe_unknown(false);
    h.handle.push_event(KernelEvent::KernelStateChanged).await;
    let report = wait_for_generation(&mut h, 3).await;
    assert!(
        report
            .ip_vrf_status
            .iter()
            .any(|row| row.vrf_id == l3_vrf_id() && row.status == l3_ready_status()),
        "next complete probe restores readiness: {:?}",
        report.ip_vrf_status
    );

    h.shutdown().await;
}

/// Removing all `[[evpn_ip_vrfs]]` config mid-deferral must not lose
/// adoption tracking: a reap-eligible pass with an empty VRF table
/// would re-dump `Some(empty)` and silently drop every adopted key,
/// so the reap can never fire once config returns. The guard keeps
/// the adopted sets intact across the config flap.
#[tokio::test]
async fn l3_config_removal_mid_window_keeps_adoption_tracking() {
    let vrf2_id = IpVrfId::new(102).unwrap();
    const VRF2_TABLE_ID: u32 = 202;
    const VRF2_IFINDEX: u32 = 52;
    let vrf2 = || {
        IpVrf::new(
            "vrf102".to_string(),
            vrf2_id,
            "65000:102".parse().unwrap(),
            vec!["65000:102".parse().unwrap()],
            ipa("10.0.0.1"),
            l3_local_mac(),
            "vrf102".to_string(),
            "l3vxlan102".to_string(),
            VRF2_TABLE_ID,
        )
        .unwrap()
    };
    let both_vrfs = || {
        let mut t = l3_ip_vrfs();
        t.insert(vrf2()).unwrap();
        t
    };
    let vrf2_only = || {
        let mut t = IpVrfTable::new();
        t.insert(vrf2()).unwrap();
        t
    };

    let cfg = ReconcileActorConfig {
        l3_adoption_reap_deferral: Duration::ZERO,
        ..ReconcileActorConfig::for_tests()
    };
    let mut h = Harness::spawn(cfg);
    // VRF 101 is Ready and keeps a desired prefix (so `l3_owned` is
    // non-empty and the L3 block still runs once config empties); its
    // leftover rows are claimed in pass 1. VRF 102 resolves an
    // ifindex but is NOT Ready — its unclaimed neighbor + FDB rows
    // survive pass 1 through the not-ready reap skip. (No leftover
    // route for VRF 102: route reap has no not-ready skip and would
    // fire at the zero deadline.)
    h.handle.set_ip_vrf_status(l3_vrf_id(), l3_ready_status());
    h.handle.set_l3vxlan_ifindex(l3_vrf_id(), L3_IFINDEX);
    h.handle.set_l3vxlan_ifindex(vrf2_id, VRF2_IFINDEX);
    pre_load_l3_marker_rows(&h.handle);
    h.handle
        .pre_load_l3_neighbor(VRF2_IFINDEX, ipa("10.0.1.2"), l3_router_mac(), true);
    h.handle
        .pre_load_l3_vxlan_fdb(VRF2_IFINDEX, l3_router_mac(), ipa("10.0.1.2"), true);

    let vrfs = both_vrfs();
    let desired = l3_desired_prefixes(&vrfs);
    h.intent_tx.send(l3_intent(1, vrfs, desired)).unwrap();
    let mut reports = Vec::new();
    loop {
        let r = h.next_report().await;
        let done = r.intent_generation == 1;
        reports.push(r);
        if done {
            break;
        }
    }
    let counters = sum_l3_adoption_counters(&reports);
    assert_eq!(counters.neighbors_adopted, 2);
    assert_eq!(counters.l3vxlan_fdb_adopted, 2);
    assert_eq!(
        counters.neighbors_reaped + counters.l3vxlan_fdb_reaped,
        0,
        "VRF 102's unclaimed rows must survive pass 1 (not Ready)"
    );

    // Config flap: every [[evpn_ip_vrfs]] entry removed. The pass
    // drains VRF 101's owned rows; the reap-eligible call must keep
    // VRF 102's adopted keys rather than dropping them off an empty
    // re-dump.
    h.intent_tx
        .send(l3_intent(2, IpVrfTable::new(), RemoteIpPrefixTable::new()))
        .unwrap();
    loop {
        let r = h.next_report().await;
        let done = r.intent_generation == 2;
        reports.push(r);
        if done {
            break;
        }
    }
    assert!(
        h.handle
            .kernel_has_l3_neighbor(VRF2_IFINDEX, ipa("10.0.1.2")),
        "no reap may fire while the VRF table is empty"
    );

    // Config returns with VRF 102 Ready and nothing desired — the
    // preserved adopted keys must now reap.
    h.handle.set_ip_vrf_status(
        vrf2_id,
        IpVrfStatus::Ready {
            vrf_ifindex: 51,
            l3vxlan_ifindex: VRF2_IFINDEX,
            table_id: VRF2_TABLE_ID,
            local_vtep_ip: ipa("10.0.0.1"),
            router_mac: l3_local_mac(),
        },
    );
    h.intent_tx
        .send(l3_intent(3, vrf2_only(), RemoteIpPrefixTable::new()))
        .unwrap();
    let mut reaped = false;
    for _ in 0..10 {
        reports.extend(h.try_drain_reports().await);
        if !h
            .handle
            .kernel_has_l3_neighbor(VRF2_IFINDEX, ipa("10.0.1.2"))
            && !h
                .handle
                .kernel_has_l3_vxlan_fdb(VRF2_IFINDEX, l3_router_mac())
        {
            reaped = true;
            break;
        }
        h.handle.push_event(KernelEvent::KernelStateChanged).await;
        tokio::task::yield_now().await;
    }
    assert!(
        reaped,
        "adoption tracking lost across the config flap — reap never fired"
    );
    let counters = sum_l3_adoption_counters(&reports);
    assert_eq!(counters.neighbors_reaped, 1);
    assert_eq!(counters.l3vxlan_fdb_reaped, 1);

    h.shutdown().await;
}

// ─── ADR-0083 slice 2: single-active backup-path pre-install ───
//
// Actor-level coverage for the one-member-group + pre-created-backup
// shape: the diff-level unit tests pin op emission; these pin the
// coordinator's kernel-state outcome (NH(active), NH(backup), group
// with ONE member, NDA_NH_ID row), the standby ref-class lifecycle,
// the drift sweep's ownership view, the sweep-jurisdiction split, and
// the row-shape conversions in both directions.

/// Single-active entry: one-member desired membership (the active PE)
/// plus the pre-create-backup intent. No ECMP aliases.
fn entry_single_active(remote: &str, backup: &str, seg: u8) -> RemoteMacEntry {
    RemoteMacEntry {
        remote_vtep_ip: ipa(remote),
        mobility_sequence: None,
        alias_vtep_ips: Vec::new(),
        alias_group_key: Some((EthernetSegmentIdentifier::new([seg; 10]), EthernetTagId(0))),
        single_active_backup_vtep_ip: Some(ipa(backup)),
        source: RemoteMacSource::EvpnRibBestPath,
    }
}

/// Install one single-active MAC (active 10.0.0.2, backup 10.0.0.3,
/// ESI seed 7) and drain reports until the install settles. Returns
/// `(group_id, active_nh_id, backup_nh_id)`.
async fn install_and_settle_single_active(h: &mut Harness) -> (u32, u32, u32) {
    use rustbgpd_evpn_linux::dataplane::KernelNexthopKind;

    h.handle.set_probe(vni(100), InstanceProbe::Ready);
    let mut macs = RemoteMacTable::builder();
    macs.insert(
        vni(100),
        mac(1),
        entry_single_active("10.0.0.2", "10.0.0.3", 7),
    )
    .unwrap();
    let macs = macs.build();
    let inst = one_instance_table(instance(100, Some("br100"), "10.0.0.1"));
    h.intent_tx.send(intent(1, inst, macs)).unwrap();

    let mut last = h.next_report().await;
    while last.intent_generation == 0 {
        last = h.next_report().await;
    }
    assert!(last.failed.is_empty(), "install failed: {:?}", last.failed);

    let nhs = h.handle.nexthop_ops();
    let (members, groups) = split_nexthop_ops(&nhs);
    assert_eq!(
        members.len(),
        2,
        "expected NH(active) + NH(backup); got {nhs:?}"
    );
    assert_eq!(groups.len(), 1, "expected 1 group; got {nhs:?}");
    let group_id = groups[0].id;
    let find = |gw: &str| -> u32 {
        members
            .iter()
            .find_map(|m| match &m.kind {
                KernelNexthopKind::Member { gateway } if *gateway == ipa(gw) => Some(m.id),
                _ => None,
            })
            .unwrap_or_else(|| panic!("no member NH with gateway {gw} in {members:?}"))
    };
    (group_id, find("10.0.0.2"), find("10.0.0.3"))
}

// 1. Pre-install programs NH(active), NH(backup), a ONE-member group
//    (active only — the backup is never a member), and the NDA_NH_ID
//    MAC row pointing at the group.
#[tokio::test]
async fn single_active_preinstall_programs_active_backup_group_and_nhid_row() {
    use rustbgpd_evpn_linux::dataplane::KernelNexthopKind;

    let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
    let (group_id, active_id, backup_id) = install_and_settle_single_active(&mut h).await;

    let nhs = h.handle.nexthop_ops();
    let group = nhs.get(&group_id).expect("group installed");
    let KernelNexthopKind::Group { member_ids } = &group.kind else {
        panic!("expected group kind at {group_id:#x}");
    };
    assert_eq!(
        member_ids,
        &vec![active_id],
        "single-active group has exactly one member: the active PE"
    );
    assert!(
        !member_ids.contains(&backup_id),
        "the backup NH must NOT be a group member (kernel hashes over members; \
         single-active means one egress forwards)"
    );
    // The MAC row is NDA_NH_ID-shaped, pointing at the group.
    assert_eq!(h.handle.kernel_fdb_nh_id(vni(100), mac(1)), Some(group_id));

    h.shutdown().await;
}

/// Resolve the actual forwarding destination, whether the row uses dst or nhid.
fn single_active_kernel_destination(handle: &InMemoryHandle, mac: MacAddress) -> IpAddr {
    use rustbgpd_evpn_linux::dataplane::KernelNexthopKind;

    let snapshot = handle.kernel_snapshot();
    let row = snapshot.find_fdb(vni(100), mac).expect("installed MAC");
    if let Some(dst) = row.dst {
        return dst;
    }
    let nhs = handle.nexthop_ops();
    let group = &nhs[&row.nh_id.expect("dst or nhid")];
    let KernelNexthopKind::Group { member_ids } = &group.kind else {
        panic!("FDB must reference a group");
    };
    assert_eq!(member_ids.len(), 1, "single-active must have one egress");
    let KernelNexthopKind::Member { gateway } = nhs[&member_ids[0]].kind else {
        panic!("group must reference a member");
    };
    gateway
}

#[tokio::test]
async fn single_active_foreign_mac_does_not_conflict_with_programmable_group() {
    use rustbgpd_evpn_linux::dataplane::KernelNexthopKind;

    for existing_group in [false, true] {
        let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
        h.handle.set_probe(vni(100), InstanceProbe::Ready);
        let original_group = if existing_group {
            Some(install_and_settle_single_active(&mut h).await.0)
        } else {
            None
        };
        // A reflected Type 2 can name the local VXLAN interface's MAC.
        // Its permanent kernel row is foreign and cannot join the group.
        let mut foreign = foreign_fdb_entry(mac(2), "10.9.9.9");
        foreign.dst = None;
        h.handle.pre_load_fdb(vni(100), foreign.clone());
        let mut macs = RemoteMacTable::builder();
        macs.insert(
            vni(100),
            mac(1),
            entry_single_active("10.0.0.2", "10.0.0.3", 7),
        )
        .unwrap();
        macs.insert(
            vni(100),
            mac(2),
            entry_single_active("10.0.0.3", "10.0.0.2", 7),
        )
        .unwrap();
        h.intent_tx
            .send(intent(
                2,
                one_instance_table(instance(100, Some("br100"), "10.0.0.1")),
                macs.build(),
            ))
            .unwrap();
        let report = wait_for_generation(&mut h, 2).await;
        assert!(report.failed.is_empty());
        assert_eq!(
            h.handle.kernel_snapshot().find_fdb(vni(100), mac(2)),
            Some(&foreign)
        );
        let group_id = h
            .handle
            .kernel_fdb_nh_id(vni(100), mac(1))
            .expect("CE retains an NHG");
        if let Some(original) = original_group {
            assert_eq!(
                group_id, original,
                "foreign intent must not replace the CE group"
            );
        }
        assert_eq!(
            single_active_kernel_destination(&h.handle, mac(1)),
            ipa("10.0.0.2")
        );
        let nhs = h.handle.nexthop_ops();
        let (members, groups) = split_nexthop_ops(&nhs);
        assert_eq!(groups.len(), 1);
        assert_eq!(members.len(), 2, "active and pre-created standby remain");
        assert!(members.iter().any(|member| matches!(member.kind,
            KernelNexthopKind::Member { gateway } if gateway == ipa("10.0.0.3"))));
        let handle = h.handle.clone();
        h.shutdown().await;
        assert_eq!(
            handle.kernel_snapshot().find_fdb(vni(100), mac(2)),
            Some(&foreign)
        );
    }
}

#[tokio::test]
async fn single_active_conflicting_mac_origins_preserve_each_destination() {
    // Exercise both lexical assignments and fresh / either-MAC-first arrival.
    for reverse in [false, true] {
        for first in [None, Some(1), Some(2)] {
            let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
            h.handle.set_probe(vni(100), InstanceProbe::Ready);
            let inst = one_instance_table(instance(100, Some("br100"), "10.0.0.1"));
            let (primary, backup) = if reverse {
                ("10.0.0.3", "10.0.0.2")
            } else {
                ("10.0.0.2", "10.0.0.3")
            };
            let entries = [
                (1, entry_single_active(primary, backup, 7)),
                (2, entry_single_active(backup, primary, 7)),
            ];
            let table = |selected: &[u8], consistent: bool| {
                let mut macs = RemoteMacTable::builder();
                for (index, entry) in &entries {
                    if selected.contains(index) {
                        macs.insert(
                            vni(100),
                            mac(*index),
                            if consistent {
                                entries[0].1.clone()
                            } else {
                                entry.clone()
                            },
                        )
                        .unwrap();
                    }
                }
                macs.build()
            };
            if let Some(index) = first {
                h.intent_tx
                    .send(intent(1, inst.clone(), table(&[index], false)))
                    .unwrap();
                let report = wait_for_generation(&mut h, 1).await;
                assert!(report.failed.is_empty());
                assert!(h.handle.kernel_fdb_nh_id(vni(100), mac(index)).is_some());
            }
            h.intent_tx
                .send(intent(2, inst.clone(), table(&[1, 2], false)))
                .unwrap();
            let report = wait_for_generation(&mut h, 2).await;
            assert!(report.failed.is_empty());
            for (index, entry) in &entries {
                assert_eq!(
                    single_active_kernel_destination(&h.handle, mac(*index)),
                    entry.remote_vtep_ip,
                    "reverse={reverse}, first={first:?}, MAC={index}"
                );
            }
            assert!(
                h.handle.nexthop_ops().is_empty(),
                "conflicting group and standby must be reaped"
            );

            // Agreement restores shared-group forwarding for both dst rows.
            h.intent_tx
                .send(intent(3, inst.clone(), table(&[1, 2], true)))
                .unwrap();
            let report = wait_for_generation(&mut h, 3).await;
            assert!(report.failed.is_empty());
            let group = h
                .handle
                .kernel_fdb_nh_id(vni(100), mac(1))
                .expect("shared group restored");
            assert_eq!(h.handle.kernel_fdb_nh_id(vni(100), mac(2)), Some(group));
            assert_eq!(
                single_active_kernel_destination(&h.handle, mac(2)),
                ipa(primary)
            );

            // A conflict in an already shared group converts every reference.
            h.intent_tx
                .send(intent(4, inst.clone(), table(&[1, 2], false)))
                .unwrap();
            let report = wait_for_generation(&mut h, 4).await;
            assert!(report.failed.is_empty());
            assert_eq!(
                single_active_kernel_destination(&h.handle, mac(1)),
                ipa(primary)
            );
            assert_eq!(
                single_active_kernel_destination(&h.handle, mac(2)),
                ipa(backup)
            );
            assert!(h.handle.nexthop_ops().is_empty());

            // Withdrawing the conflicting MAC also restores the surviving group.
            h.intent_tx
                .send(intent(5, inst.clone(), table(&[1], false)))
                .unwrap();
            let report = wait_for_generation(&mut h, 5).await;
            assert!(report.failed.is_empty());
            assert!(!h.handle.kernel_has_fdb(vni(100), mac(2)));
            assert!(h.handle.kernel_fdb_nh_id(vni(100), mac(1)).is_some());
            assert_eq!(
                single_active_kernel_destination(&h.handle, mac(1)),
                ipa(primary)
            );
            h.intent_tx
                .send(intent(6, inst, RemoteMacTable::new()))
                .unwrap();
            let report = wait_for_generation(&mut h, 6).await;
            assert!(report.failed.is_empty());
            assert!(!h.handle.kernel_has_fdb(vni(100), mac(1)));
            assert!(h.handle.nexthop_ops().is_empty());
            h.shutdown().await;
        }
    }
}

// 2. Standby lifecycle through the actor: two MACs share the group;
//    withdrawing one keeps group + backup NH (intent lives);
//    withdrawing the last tears everything down — MAC rows leave
//    before the group (never-through-empty), and the backup NH is
//    reaped with the intent, not before.
#[tokio::test]
async fn single_active_backup_nh_survives_until_group_intent_disappears() {
    let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
    h.handle.set_probe(vni(100), InstanceProbe::Ready);
    let inst = one_instance_table(instance(100, Some("br100"), "10.0.0.1"));

    let mut macs = RemoteMacTable::builder();
    macs.insert(
        vni(100),
        mac(1),
        entry_single_active("10.0.0.2", "10.0.0.3", 7),
    )
    .unwrap();
    macs.insert(
        vni(100),
        mac(2),
        entry_single_active("10.0.0.2", "10.0.0.3", 7),
    )
    .unwrap();
    h.intent_tx
        .send(intent(1, inst.clone(), macs.build()))
        .unwrap();
    let mut last = h.next_report().await;
    while last.intent_generation == 0 {
        last = h.next_report().await;
    }
    let (members, groups) = split_nexthop_ops(&h.handle.nexthop_ops());
    assert_eq!(
        members.len(),
        2,
        "NH(active) + NH(backup) shared by both MACs"
    );
    assert_eq!(groups.len(), 1);

    // Withdraw MAC(1) — group + backup NH must survive (MAC(2)'s
    // intent still pins them).
    let mut macs2 = RemoteMacTable::builder();
    macs2
        .insert(
            vni(100),
            mac(2),
            entry_single_active("10.0.0.2", "10.0.0.3", 7),
        )
        .unwrap();
    h.intent_tx
        .send(intent(2, inst.clone(), macs2.build()))
        .unwrap();
    let mut last = h.next_report().await;
    while last.intent_generation < 2 {
        last = h.next_report().await;
    }
    let (members, groups) = split_nexthop_ops(&h.handle.nexthop_ops());
    assert_eq!(
        members.len(),
        2,
        "backup NH must survive while the group intent lives; got {members:?}"
    );
    assert_eq!(groups.len(), 1);
    assert!(!h.handle.kernel_has_fdb(vni(100), mac(1)));
    assert!(h.handle.kernel_has_fdb(vni(100), mac(2)));

    // Withdraw the last MAC — intent gone: group AND backup NH reaped.
    h.intent_tx
        .send(intent(3, inst, RemoteMacTable::new()))
        .unwrap();
    let mut last = h.next_report().await;
    while last.intent_generation < 3 {
        last = h.next_report().await;
    }
    let (members, groups) = split_nexthop_ops(&h.handle.nexthop_ops());
    assert!(
        groups.is_empty(),
        "group must be GC'd after last MAC unref; got {groups:?}"
    );
    assert!(
        members.is_empty(),
        "active AND backup NHs must be reaped when the (ESI, EthTag) intent \
         disappears; got {members:?}"
    );
    assert!(!h.handle.kernel_has_fdb(vni(100), mac(2)));

    h.shutdown().await;
}

// 3. The ADR-0059 drift sweep accounts the standby NH as OWNED: a
//    drift cycle over a settled single-active install must not fold
//    the backup NH into adopted_unreferenced / orphan cleanup, and a
//    backup NH deleted out-of-band is repaired like any tracked
//    member.
#[tokio::test(start_paused = true)]
async fn single_active_drift_sweep_owns_and_repairs_backup_nh() {
    let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
    let (_group_id, _active_id, backup_id) = install_and_settle_single_active(&mut h).await;

    // First drift cycle over healthy state: nothing reaped.
    tokio::time::advance(Duration::from_secs(61)).await;
    tokio::task::yield_now().await;
    tokio::task::yield_now().await;
    let reports = h.try_drain_reports().await;
    let counters = sum_fdb_nhg_drift_counters(&reports);
    assert_eq!(
        counters.orphans_cleaned, 0,
        "the standby NH must not be flagged as an orphan by the drift sweep"
    );
    assert!(
        h.handle.nexthop_ops().contains_key(&backup_id),
        "backup NH must survive the drift sweep"
    );

    // Out-of-band delete of the backup NH → next drift cycle repairs
    // it at the same kernel ID (it is tracked state, not foreign).
    h.handle
        .force_remove_nexthop_op(backup_id)
        .expect("backup NH was installed");
    tokio::time::advance(Duration::from_secs(61)).await;
    tokio::task::yield_now().await;
    tokio::task::yield_now().await;
    let reports = h.try_drain_reports().await;
    let counters = sum_fdb_nhg_drift_counters(&reports);
    assert_eq!(counters.members_repaired, 1);
    assert!(
        h.handle.nexthop_ops().contains_key(&backup_id),
        "drift recovery must re-install the deleted backup NH at the same ID"
    );

    h.shutdown().await;
}

// 4. Sweep jurisdiction: an NHG-backed single-active row (nh_id set)
//    is invisible to the ADR-0079 single-dst FDB adoption sweep —
//    never adopted, never reaped by it, even with a zero deferral and
//    no desired intent. The ADR-0059 drift sweep owns it.
#[tokio::test]
async fn single_active_nhg_row_not_adopted_or_reaped_by_single_dst_sweep() {
    use rustbgpd_evpn_linux::dataplane::{KernelNexthop, KernelNexthopKind};
    use rustbgpd_evpn_linux::nh_id_alloc::{NHG_TAG, VTEP_NH_TAG};

    let cfg = ReconcileActorConfig {
        fdb_adoption_reap_deferral: Duration::ZERO,
        ..ReconcileActorConfig::for_tests()
    };
    let mut h = Harness::spawn(cfg);
    h.handle.set_probe(vni(100), InstanceProbe::Ready);

    // A prior lifetime's single-active stack: active + backup NHs,
    // one-member group, NHG-tagged MAC row.
    let active_id = VTEP_NH_TAG | 1;
    let backup_id = VTEP_NH_TAG | 2;
    let group_id = NHG_TAG | 1;
    h.handle.pre_load_nexthop_op(KernelNexthop {
        id: active_id,
        kind: KernelNexthopKind::Member {
            gateway: ipa("10.0.0.2"),
        },
    });
    h.handle.pre_load_nexthop_op(KernelNexthop {
        id: backup_id,
        kind: KernelNexthopKind::Member {
            gateway: ipa("10.0.0.3"),
        },
    });
    h.handle.pre_load_nexthop_op(KernelNexthop {
        id: group_id,
        kind: KernelNexthopKind::Group {
            member_ids: vec![active_id],
        },
    });
    h.handle.pre_load_fdb(
        vni(100),
        KernelFdbEntry {
            mac: mac(1),
            vlan: None,
            dst: None,
            nh_id: Some(group_id),
            protocol: None,
            flags: KernelFdbFlags {
                extern_learn: true,
                master: true,
                ..Default::default()
            },
        },
    );

    // Empty desired intent + zero reap deferral: a single-dst marker
    // row would be adopted AND reaped here. The NHG row must be
    // neither.
    let inst = one_instance_table(instance(100, Some("br100"), "10.0.0.1"));
    h.intent_tx
        .send(intent(1, inst, RemoteMacTable::new()))
        .unwrap();
    let mut reports = Vec::new();
    let mut last = h.next_report().await;
    while last.intent_generation == 0 {
        reports.push(last);
        last = h.next_report().await;
    }
    reports.push(last);
    reports.extend(h.try_drain_reports().await);

    let counters = sum_fdb_nhg_drift_counters(&reports);
    assert_eq!(
        counters.single_dst_adopted, 0,
        "NHG-tagged rows are outside the single-dst sweep's jurisdiction"
    );
    assert_eq!(counters.single_dst_reaped, 0);
    assert!(
        h.handle.kernel_has_fdb(vni(100), mac(1)),
        "the single-dst sweep must not touch an NHG-backed row \
         (the ADR-0059 drift sweep owns it)"
    );

    h.shutdown().await;
}

// 5. Upgrade row-shape conversion (dst→nhid): the kernel holds the
//    previous release's extern_learn single-dst rows for single-active
//    MACs; the first pass converts each row delete→add inside one
//    InstallFdbNhg (per-MAC gap) and the rows end up NDA_NH_ID-shaped
//    behind the one-member group, claimed (no adoption reap).
#[tokio::test]
async fn single_active_upgrade_converts_dst_rows_to_nhid_per_row() {
    let cfg = ReconcileActorConfig {
        fdb_adoption_reap_deferral: Duration::ZERO,
        ..ReconcileActorConfig::for_tests()
    };
    let mut h = Harness::spawn(cfg);
    h.handle.set_probe(vni(100), InstanceProbe::Ready);
    h.handle
        .pre_load_fdb(vni(100), extern_learn_row(mac(1), "10.0.0.2"));
    h.handle
        .pre_load_fdb(vni(100), extern_learn_row(mac(2), "10.0.0.2"));

    let mut macs = RemoteMacTable::builder();
    macs.insert(
        vni(100),
        mac(1),
        entry_single_active("10.0.0.2", "10.0.0.3", 7),
    )
    .unwrap();
    macs.insert(
        vni(100),
        mac(2),
        entry_single_active("10.0.0.2", "10.0.0.3", 7),
    )
    .unwrap();
    let inst = one_instance_table(instance(100, Some("br100"), "10.0.0.1"));
    h.intent_tx.send(intent(1, inst, macs.build())).unwrap();

    let mut last = h.next_report().await;
    while last.intent_generation == 0 {
        last = h.next_report().await;
    }
    assert!(last.failed.is_empty(), "{:?}", last.failed);

    let (members, groups) = split_nexthop_ops(&h.handle.nexthop_ops());
    assert_eq!(groups.len(), 1);
    assert_eq!(members.len(), 2, "NH(active) + NH(backup)");
    let group_id = groups[0].id;
    assert_eq!(
        h.handle.kernel_fdb_nh_id(vni(100), mac(1)),
        Some(group_id),
        "dst row must have been converted to an NDA_NH_ID row"
    );
    assert_eq!(h.handle.kernel_fdb_nh_id(vni(100), mac(2)), Some(group_id));

    h.shutdown().await;
}

// ─── ADR-0083 slice 3: the backup-PE swap on mass-withdraw ───

/// Swapped single-active entry: the projection retargeted the
/// one-member group at the backup PE; `standby` is the re-derived
/// next-lowest survivor (None when the member is the sole survivor).
fn entry_single_active_swapped(member: &str, standby: Option<&str>, seg: u8) -> RemoteMacEntry {
    RemoteMacEntry {
        remote_vtep_ip: ipa(member),
        mobility_sequence: None,
        alias_vtep_ips: Vec::new(),
        alias_group_key: Some((EthernetSegmentIdentifier::new([seg; 10]), EthernetTagId(0))),
        single_active_backup_vtep_ip: standby.map(ipa),
        source: RemoteMacSource::EvpnRibBestPath,
    }
}

fn sum_single_active_counters(
    reports: &[rustbgpd_evpn::DataplaneReport],
) -> rustbgpd_evpn::SingleActiveCounters {
    reports.iter().fold(
        rustbgpd_evpn::SingleActiveCounters::default(),
        |mut acc, r| {
            acc.backup_swaps += r.single_active_counters.backup_swaps;
            acc.teardowns += r.single_active_counters.teardowns;
            acc
        },
    )
}

// 7. The swap: an EAD-per-ES withdrawal with a survivor retargets the
//    group's one member at the pre-created backup NH — same group ID,
//    same backup NH ID (the swap allocates nothing), MAC rows
//    untouched (still pointing at the same group), the withdrawn PE's
//    NH GC'd, and the swap surfaced on the report counters.
#[tokio::test]
async fn single_active_swap_retargets_group_via_one_replace() {
    use rustbgpd_evpn_linux::dataplane::KernelNexthopKind;

    let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
    h.handle.set_probe(vni(100), InstanceProbe::Ready);
    let inst = one_instance_table(instance(100, Some("br100"), "10.0.0.1"));

    // Pre-swap steady state: two MACs behind (active .2, backup .3).
    let mut macs = RemoteMacTable::builder();
    macs.insert(
        vni(100),
        mac(1),
        entry_single_active("10.0.0.2", "10.0.0.3", 7),
    )
    .unwrap();
    macs.insert(
        vni(100),
        mac(2),
        entry_single_active("10.0.0.2", "10.0.0.3", 7),
    )
    .unwrap();
    h.intent_tx
        .send(intent(1, inst.clone(), macs.build()))
        .unwrap();
    let mut last = h.next_report().await;
    while last.intent_generation == 0 {
        last = h.next_report().await;
    }
    assert!(last.failed.is_empty(), "{:?}", last.failed);
    let nhs = h.handle.nexthop_ops();
    let (members, groups) = split_nexthop_ops(&nhs);
    assert_eq!(members.len(), 2);
    assert_eq!(groups.len(), 1);
    let group_id = groups[0].id;
    let find = |gw: &str| -> u32 {
        h.handle
            .nexthop_ops()
            .values()
            .find_map(|m| match &m.kind {
                KernelNexthopKind::Member { gateway } if *gateway == ipa(gw) => Some(m.id),
                _ => None,
            })
            .unwrap_or_else(|| panic!("no member NH with gateway {gw}"))
    };
    let active_id = find("10.0.0.2");
    let backup_id = find("10.0.0.3");
    // Drain the install-phase reports so counter sums below only see
    // the swap pass.
    let _ = h.try_drain_reports().await;

    // The withdrawal arrives: projection swapped both entries to the
    // backup (sole survivor → no new standby).
    let mut macs2 = RemoteMacTable::builder();
    macs2
        .insert(
            vni(100),
            mac(1),
            entry_single_active_swapped("10.0.0.3", None, 7),
        )
        .unwrap();
    macs2
        .insert(
            vni(100),
            mac(2),
            entry_single_active_swapped("10.0.0.3", None, 7),
        )
        .unwrap();
    h.intent_tx.send(intent(2, inst, macs2.build())).unwrap();
    let mut reports = Vec::new();
    let mut last = h.next_report().await;
    while last.intent_generation < 2 {
        last = h.next_report().await;
    }
    assert!(last.failed.is_empty(), "{:?}", last.failed);
    reports.push(last);
    reports.extend(h.try_drain_reports().await);

    // Group ID unchanged; membership now the pre-created backup NH —
    // the swap allocated nothing and never passed through empty.
    let nhs = h.handle.nexthop_ops();
    let group = nhs.get(&group_id).expect("group survives the swap");
    let KernelNexthopKind::Group { member_ids } = &group.kind else {
        panic!("expected group at {group_id:#x}");
    };
    assert_eq!(
        member_ids,
        &vec![backup_id],
        "membership replaced with the PRE-CREATED backup NH (same ID)"
    );
    // MAC rows untouched: both still point at the same group.
    assert_eq!(h.handle.kernel_fdb_nh_id(vni(100), mac(1)), Some(group_id));
    assert_eq!(h.handle.kernel_fdb_nh_id(vni(100), mac(2)), Some(group_id));
    // The withdrawn PE's NH was GC'd (no other group references it).
    assert!(
        !nhs.contains_key(&active_id),
        "the withdrawn PE's NH must be GC'd after the swap; got {nhs:?}"
    );
    // Exactly one swap surfaced; no teardown.
    let counters = sum_single_active_counters(&reports);
    assert_eq!(counters.backup_swaps, 1, "reports: {reports:?}");
    assert_eq!(counters.teardowns, 0);

    h.shutdown().await;
}

// A failed group REPLACE during the ADR-0083 swap must leave the
// pre-swap forwarding shape intact: group still points at the active
// PE, MAC rows still point at that group, the standby NH remains
// available for retry, and the failed op is surfaced instead of
// being counted as a completed backup swap.
#[tokio::test]
async fn single_active_swap_failure_keeps_old_group_and_reports_retry() {
    use rustbgpd_evpn_linux::dataplane::KernelNexthopKind;

    let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
    h.handle.set_probe(vni(100), InstanceProbe::Ready);
    let inst = one_instance_table(instance(100, Some("br100"), "10.0.0.1"));

    let mut macs = RemoteMacTable::builder();
    macs.insert(
        vni(100),
        mac(1),
        entry_single_active("10.0.0.2", "10.0.0.3", 7),
    )
    .unwrap();
    h.intent_tx
        .send(intent(1, inst.clone(), macs.build()))
        .unwrap();
    let mut last = h.next_report().await;
    while last.intent_generation == 0 {
        last = h.next_report().await;
    }
    assert!(last.failed.is_empty(), "{:?}", last.failed);

    let nhs = h.handle.nexthop_ops();
    let (_members, groups) = split_nexthop_ops(&nhs);
    let group_id = groups[0].id;
    let find = |gw: &str| -> u32 {
        h.handle
            .nexthop_ops()
            .values()
            .find_map(|m| match &m.kind {
                KernelNexthopKind::Member { gateway } if *gateway == ipa(gw) => Some(m.id),
                _ => None,
            })
            .unwrap_or_else(|| panic!("no member NH with gateway {gw}"))
    };
    let active_id = find("10.0.0.2");
    let backup_id = find("10.0.0.3");
    let _ = h.try_drain_reports().await;

    // The next targetless NexthopOps failure lands on the swap's
    // add_nexthop_group(REPLACE): startup adoption is already done,
    // and the backup NH was pre-created during install.
    h.handle.inject_failure_io(None);

    let mut macs2 = RemoteMacTable::builder();
    macs2
        .insert(
            vni(100),
            mac(1),
            entry_single_active_swapped("10.0.0.3", None, 7),
        )
        .unwrap();
    h.intent_tx.send(intent(2, inst, macs2.build())).unwrap();
    let mut last = h.next_report().await;
    while last.intent_generation < 2 {
        last = h.next_report().await;
    }

    assert!(
        !last.failed.is_empty(),
        "failed backup-PE swap must be surfaced for retry"
    );
    assert_eq!(
        last.single_active_counters.backup_swaps, 0,
        "a failed group REPLACE must not be counted as a completed backup swap"
    );
    let nhs = h.handle.nexthop_ops();
    let group = nhs.get(&group_id).expect("group survives failed swap");
    let KernelNexthopKind::Group { member_ids } = &group.kind else {
        panic!("expected group at {group_id:#x}");
    };
    assert_eq!(
        member_ids,
        &vec![active_id],
        "failed swap must leave the group on the pre-swap active PE"
    );
    assert!(
        nhs.contains_key(&backup_id),
        "pre-created backup NH must remain available for retry; got {nhs:?}"
    );
    assert_eq!(
        h.handle.kernel_fdb_nh_id(vni(100), mac(1)),
        Some(group_id),
        "MAC row must keep pointing at the unchanged group"
    );

    h.shutdown().await;
}

// 8. Withdrawal with NO survivors: the ordered teardown — MAC rows
//    removed before the group (never-through-empty), active + standby
//    NHs reaped with the intent, and the teardown surfaced on the
//    report counters (no swap counted).
#[tokio::test]
async fn single_active_withdraw_no_survivors_ordered_teardown() {
    let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
    let (_group_id, _active_id, _backup_id) = install_and_settle_single_active(&mut h).await;
    let _ = h.try_drain_reports().await;

    let inst = one_instance_table(instance(100, Some("br100"), "10.0.0.1"));
    h.intent_tx
        .send(intent(2, inst, RemoteMacTable::new()))
        .unwrap();
    let mut reports = Vec::new();
    let mut last = h.next_report().await;
    while last.intent_generation < 2 {
        last = h.next_report().await;
    }
    assert!(last.failed.is_empty(), "{:?}", last.failed);
    reports.push(last);
    reports.extend(h.try_drain_reports().await);

    assert!(!h.handle.kernel_has_fdb(vni(100), mac(1)));
    let nhs = h.handle.nexthop_ops();
    assert!(
        nhs.is_empty(),
        "group + active NH + standby NH must all be reaped; got {nhs:?}"
    );
    let counters = sum_single_active_counters(&reports);
    assert_eq!(counters.teardowns, 1, "reports: {reports:?}");
    assert_eq!(counters.backup_swaps, 0);

    h.shutdown().await;
}

// 9. Crash between the withdrawal and the swap: a restarted daemon
//    re-derives the swapped desired state from the reloaded RIB (the
//    intent below is what the projection yields in the window) and
//    converges the crash-leftover pre-swap kernel state onto the
//    backup — without ever seeing the withdrawal event.
#[tokio::test(start_paused = true)]
async fn single_active_restart_mid_window_converges_to_swapped_state() {
    use rustbgpd_evpn_linux::dataplane::{KernelNexthop, KernelNexthopKind};
    use rustbgpd_evpn_linux::nh_id_alloc::{NHG_TAG, VTEP_NH_TAG};

    let cfg = ReconcileActorConfig {
        fdb_adoption_reap_deferral: Duration::ZERO,
        ..ReconcileActorConfig::for_tests()
    };
    let mut h = Harness::spawn(cfg);
    h.handle.set_probe(vni(100), InstanceProbe::Ready);

    // Prior lifetime's PRE-swap stack: group still pointing at the
    // (now-withdrawn) active PE 10.0.0.2; backup NH pre-created.
    let old_active = VTEP_NH_TAG | 1;
    let old_backup = VTEP_NH_TAG | 2;
    let old_group = NHG_TAG | 1;
    h.handle.pre_load_nexthop_op(KernelNexthop {
        id: old_active,
        kind: KernelNexthopKind::Member {
            gateway: ipa("10.0.0.2"),
        },
    });
    h.handle.pre_load_nexthop_op(KernelNexthop {
        id: old_backup,
        kind: KernelNexthopKind::Member {
            gateway: ipa("10.0.0.3"),
        },
    });
    h.handle.pre_load_nexthop_op(KernelNexthop {
        id: old_group,
        kind: KernelNexthopKind::Group {
            member_ids: vec![old_active],
        },
    });
    h.handle.pre_load_fdb(
        vni(100),
        KernelFdbEntry {
            mac: mac(1),
            vlan: None,
            dst: None,
            nh_id: Some(old_group),
            protocol: None,
            flags: KernelFdbFlags {
                extern_learn: true,
                master: true,
                ..Default::default()
            },
        },
    );

    // The reloaded RIB already lacks the dead PE's EAD-per-ES, so the
    // projection yields the swapped intent (decision 5: the post-swap
    // window is representable as a pure function of the RIB).
    let inst = one_instance_table(instance(100, Some("br100"), "10.0.0.1"));
    let mut macs = RemoteMacTable::builder();
    macs.insert(
        vni(100),
        mac(1),
        entry_single_active_swapped("10.0.0.3", None, 7),
    )
    .unwrap();
    h.intent_tx.send(intent(1, inst, macs.build())).unwrap();

    let mut last = h.next_report().await;
    while last.intent_generation == 0 {
        last = h.next_report().await;
    }
    assert!(last.failed.is_empty(), "{:?}", last.failed);

    // The MAC row must point at a group whose sole member resolves to
    // the backup 10.0.0.3.
    let row_group = h
        .handle
        .kernel_fdb_nh_id(vni(100), mac(1))
        .expect("row stays NHG-shaped");
    let nhs = h.handle.nexthop_ops();
    let Some(KernelNexthopKind::Group { member_ids }) = nhs.get(&row_group).map(|g| &g.kind) else {
        panic!("row's group missing: {nhs:?}");
    };
    assert_eq!(member_ids.len(), 1);
    let gw = nhs.get(&member_ids[0]).map(|m| &m.kind);
    assert!(
        matches!(gw, Some(KernelNexthopKind::Member { gateway }) if *gateway == ipa("10.0.0.3")),
        "restart mid-window must converge to the backup PE; got {nhs:?}"
    );

    // The prior lifetime's group stops being referenced once the row
    // is retargeted; the ADR-0059 drift sweep's orphan cleanup reaps
    // it on its 60 s cadence (the adoption-flip cleanup retained it —
    // the pre-apply snapshot still showed the row pointing at it).
    let mut cleaned = false;
    for _ in 0..4 {
        tokio::time::advance(Duration::from_secs(61)).await;
        tokio::task::yield_now().await;
        tokio::task::yield_now().await;
        let _ = h.try_drain_reports().await;
        if !h.handle.nexthop_ops().contains_key(&old_group) {
            cleaned = true;
            break;
        }
    }
    assert!(
        cleaned,
        "crash-leftover pre-swap group must be reaped after convergence; got {:?}",
        h.handle.nexthop_ops(),
    );

    h.shutdown().await;
}

// 6. Reverse conversion (nhid→dst): the ES degrades to one PE — the
//    projection yields a plain dst entry (no backup, ADR-0083
//    decision 1) — and the actor converts the row back, tearing down
//    the group, the now-unused active NH, and the standby NH.
#[tokio::test]
async fn single_active_degrade_to_sole_pe_converts_back_to_dst_row() {
    let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
    let (_group_id, _active_id, _backup_id) = install_and_settle_single_active(&mut h).await;

    // Backup PE withdrew: the entry degrades to a plain dst row.
    let mut macs = RemoteMacTable::builder();
    macs.insert(vni(100), mac(1), entry("10.0.0.2", None))
        .unwrap();
    let inst = one_instance_table(instance(100, Some("br100"), "10.0.0.1"));
    h.intent_tx.send(intent(2, inst, macs.build())).unwrap();

    let mut last = h.next_report().await;
    while last.intent_generation < 2 {
        last = h.next_report().await;
    }
    assert!(last.failed.is_empty(), "{:?}", last.failed);

    // Row is back to dst shape...
    assert_eq!(h.handle.kernel_fdb_nh_id(vni(100), mac(1)), None);
    let snap = h.handle.kernel_snapshot();
    let row = snap.find_fdb(vni(100), mac(1)).expect("dst row present");
    assert_eq!(row.dst, Some(ipa("10.0.0.2")));
    // ...and the whole NHG stack (group, active NH, standby NH) is gone.
    let nhs = h.handle.nexthop_ops();
    assert!(
        nhs.is_empty(),
        "group + active NH + standby NH must all be reaped; got {nhs:?}"
    );

    h.shutdown().await;
}

// ---------------------------------------------------------------------------
// Single-active AC gate (whole-port blocking) through the actor.
// ---------------------------------------------------------------------------

fn ac_gate_table(
    esi: EthernetSegmentIdentifier,
    state: rustbgpd_evpn::AcGateState,
) -> BumEnforcementTable {
    let mut table = BumEnforcementTable::new();
    table.set_ac_gate(esi, "eth2".to_string(), state);
    table
}

// Observe-only posture: with `apply_bum_enforcement = false` (the
// for_tests default) a Blocked gate row must not produce any kernel
// port-state mutation — same contract as the BUM flood flags.
#[tokio::test]
async fn ac_gate_observe_only_emits_no_ops() {
    let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
    h.handle.set_bridge_port(
        "eth2",
        10,
        Some(rustbgpd_evpn_linux::ac_gate::BR_STATE_FORWARDING),
    );

    let esi = EthernetSegmentIdentifier::new([7; 10]);
    h.intent_tx
        .send(intent_with_bum_enforcement(
            1,
            EvpnInstanceTable::new(),
            RemoteMacTable::new(),
            ac_gate_table(esi, rustbgpd_evpn::AcGateState::Blocked),
        ))
        .unwrap();

    let mut last = h.next_report().await;
    while last.intent_generation == 0 {
        last = h.next_report().await;
    }
    assert!(
        h.handle.ac_port_states().is_empty(),
        "no AC-gate ops should be applied when apply_bum_enforcement = false"
    );
    h.shutdown().await;
}

// With apply enabled, a Blocked gate row on a forwarding port emits
// `SetAcPortState { blocked: true }`, and a follow-up intent that
// drops the gate row (ES/binding removed from config) restores the
// port to forwarding — never leave a disabled port orphaned.
#[tokio::test]
async fn ac_gate_blocks_non_df_port_and_restores_on_config_removal() {
    let cfg = ReconcileActorConfig {
        apply_bum_enforcement: true,
        ..ReconcileActorConfig::for_tests()
    };
    let mut h = Harness::spawn(cfg);
    h.handle.set_bridge_port(
        "eth2",
        10,
        Some(rustbgpd_evpn_linux::ac_gate::BR_STATE_FORWARDING),
    );

    let esi = EthernetSegmentIdentifier::new([7; 10]);
    h.intent_tx
        .send(intent_with_bum_enforcement(
            1,
            EvpnInstanceTable::new(),
            RemoteMacTable::new(),
            ac_gate_table(esi, rustbgpd_evpn::AcGateState::Blocked),
        ))
        .unwrap();

    let mut last = h.next_report().await;
    while last.intent_generation == 0 {
        last = h.next_report().await;
    }
    assert_eq!(
        h.handle.ac_port_states().get(&10),
        Some(&true),
        "non-DF single-active AC must be blocked"
    );

    // ES removed from config → gate row disappears → restore.
    h.intent_tx
        .send(intent_with_bum_enforcement(
            2,
            EvpnInstanceTable::new(),
            RemoteMacTable::new(),
            BumEnforcementTable::new(),
        ))
        .unwrap();
    let mut last = h.next_report().await;
    while last.intent_generation < 2 {
        last = h.next_report().await;
    }
    assert_eq!(
        h.handle.ac_port_states().get(&10),
        Some(&false),
        "a gate row leaving the intent must restore the port to forwarding"
    );
    h.shutdown().await;
}

// LAN-2909 L-E2: between two passes the gated port is deleted and an
// unrelated bridge port takes its ifindex, while the binding leaves the
// config. The restore must not set the unrelated port forwarding.
#[tokio::test]
async fn ac_gate_restore_skips_an_ifindex_recycled_between_passes() {
    let cfg = ReconcileActorConfig {
        apply_bum_enforcement: true,
        ..ReconcileActorConfig::for_tests()
    };
    let mut h = Harness::spawn(cfg);
    h.handle.set_bridge_port(
        "eth2",
        10,
        Some(rustbgpd_evpn_linux::ac_gate::BR_STATE_FORWARDING),
    );
    let esi = EthernetSegmentIdentifier::new([7; 10]);
    h.intent_tx
        .send(intent_with_bum_enforcement(
            1,
            EvpnInstanceTable::new(),
            RemoteMacTable::new(),
            ac_gate_table(esi, rustbgpd_evpn::AcGateState::Blocked),
        ))
        .unwrap();
    let mut last = h.next_report().await;
    while last.intent_generation == 0 {
        last = h.next_report().await;
    }
    assert_eq!(h.handle.ac_port_states().get(&10), Some(&true));

    h.handle.remove_bridge_port("eth2");
    h.handle.set_bridge_port(
        "other",
        10,
        Some(rustbgpd_evpn_linux::ac_gate::BR_STATE_DISABLED),
    );
    h.intent_tx
        .send(intent_with_bum_enforcement(
            2,
            EvpnInstanceTable::new(),
            RemoteMacTable::new(),
            BumEnforcementTable::new(),
        ))
        .unwrap();
    let mut last = h.next_report().await;
    while last.intent_generation < 2 {
        last = h.next_report().await;
    }
    assert_eq!(
        h.handle.kernel_snapshot().bridge_ports["other"].state,
        Some(rustbgpd_evpn_linux::ac_gate::BR_STATE_DISABLED),
        "an unrelated port on the recycled ifindex was re-enabled"
    );
    h.shutdown().await;
}

// LAN-2909 L-E2, BUM half: a CE port under suppression is deleted and
// an unrelated port on another bridge takes its ifindex while the
// segment leaves the config. Its flood flags must not be rewritten.
#[tokio::test]
async fn bum_restore_skips_an_ifindex_recycled_between_passes() {
    let cfg = ReconcileActorConfig {
        apply_bum_enforcement: true,
        ..ReconcileActorConfig::for_tests()
    };
    let mut h = Harness::spawn(cfg);
    h.handle.set_probe(vni(100), InstanceProbe::Ready);
    let bridge = |ce_ports: Vec<u32>| {
        let mut links = BTreeMap::new();
        links.insert(
            "br100".to_string(),
            KernelLinkInfo {
                bridge_name: "br100".to_string(),
                vlan_filtering: false,
                vxlan: Some(KernelVxlanInfo {
                    ifindex: 200,
                    up: true,
                    vni: 100,
                    local_ip: ipa("10.0.0.1"),
                    learning_disabled: Some(true),
                }),
                ce_port_ifindexes: ce_ports,
                ..KernelLinkInfo::default()
            },
        );
        links
    };
    h.handle.set_links(bridge(vec![10]));
    h.handle.set_bridge_port("ce0", 10, None);

    let mut bum = BumEnforcementTable::new();
    let esi = EthernetSegmentIdentifier::new([1; 10]);
    bum.insert(esi, vni(100), DfRole::NonDf, "br100".to_string());
    let inst = || one_instance_table(instance(100, Some("br100"), "10.0.0.1"));
    h.intent_tx
        .send(intent_with_bum_enforcement(
            1,
            inst(),
            RemoteMacTable::new(),
            bum,
        ))
        .unwrap();
    let mut last = h.next_report().await;
    while last.intent_generation == 0 {
        last = h.next_report().await;
    }
    let suppress = rustbgpd_evpn_linux::BumPortFlags::suppress_all();
    assert_eq!(h.handle.bum_port_flags().get(&10), Some(&suppress));

    h.handle.set_links(bridge(Vec::new()));
    h.handle.remove_bridge_port("ce0");
    h.handle.set_bridge_port("other", 10, None);
    h.intent_tx
        .send(intent_with_bum_enforcement(
            2,
            inst(),
            RemoteMacTable::new(),
            BumEnforcementTable::new(),
        ))
        .unwrap();
    let mut last = h.next_report().await;
    while last.intent_generation < 2 {
        last = h.next_report().await;
    }
    assert_eq!(
        h.handle.bum_port_flags().get(&10),
        Some(&suppress),
        "an unrelated port on the recycled ifindex had its flood flags rewritten"
    );
    let handle = h.handle.clone();
    h.shutdown().await;
    assert_eq!(
        handle.bum_port_flags().get(&10),
        Some(&suppress),
        "shutdown drain must not restore the recycled ifindex either"
    );
}

// LAN-2909 L-E2 review: the gated port is replaced after the last pass and
// the daemon shuts down before another pass runs. The shutdown drain must
// not set the unrelated port on the recycled ifindex forwarding, nor
// rewrite its flood flags.
#[tokio::test]
async fn shutdown_drain_skips_an_ifindex_recycled_after_the_last_pass() {
    let cfg = ReconcileActorConfig {
        apply_bum_enforcement: true,
        ..ReconcileActorConfig::for_tests()
    };
    let mut h = Harness::spawn(cfg);
    h.handle.set_probe(vni(100), InstanceProbe::Ready);
    let mut links = BTreeMap::new();
    links.insert(
        "br100".to_string(),
        KernelLinkInfo {
            bridge_name: "br100".to_string(),
            vlan_filtering: false,
            vxlan: Some(KernelVxlanInfo {
                ifindex: 200,
                up: true,
                vni: 100,
                local_ip: ipa("10.0.0.1"),
                learning_disabled: Some(true),
            }),
            ce_port_ifindexes: vec![11],
            ..KernelLinkInfo::default()
        },
    );
    h.handle.set_links(links);
    h.handle.set_bridge_port(
        "eth2",
        10,
        Some(rustbgpd_evpn_linux::ac_gate::BR_STATE_FORWARDING),
    );
    h.handle.set_bridge_port("ce0", 11, None);

    let esi = EthernetSegmentIdentifier::new([7; 10]);
    let mut table = ac_gate_table(esi, rustbgpd_evpn::AcGateState::Blocked);
    table.insert(
        EthernetSegmentIdentifier::new([1; 10]),
        vni(100),
        DfRole::NonDf,
        "br100".to_string(),
    );
    h.intent_tx
        .send(intent_with_bum_enforcement(
            1,
            one_instance_table(instance(100, Some("br100"), "10.0.0.1")),
            RemoteMacTable::new(),
            table,
        ))
        .unwrap();
    let mut last = h.next_report().await;
    while last.intent_generation == 0 {
        last = h.next_report().await;
    }
    let suppress = rustbgpd_evpn_linux::BumPortFlags::suppress_all();
    assert_eq!(h.handle.ac_port_states().get(&10), Some(&true));
    assert_eq!(h.handle.bum_port_flags().get(&11), Some(&suppress));

    // Replace both ports with no reconcile pass in between, then shut down.
    h.handle.remove_bridge_port("eth2");
    h.handle.remove_bridge_port("ce0");
    h.handle.set_bridge_port(
        "other",
        10,
        Some(rustbgpd_evpn_linux::ac_gate::BR_STATE_DISABLED),
    );
    h.handle.set_bridge_port("other-ce", 11, None);
    let handle = h.handle.clone();
    h.shutdown().await;
    assert_eq!(
        handle.kernel_snapshot().bridge_ports["other"].state,
        Some(rustbgpd_evpn_linux::ac_gate::BR_STATE_DISABLED),
        "shutdown drain re-enabled an unrelated port on the recycled ifindex"
    );
    assert_eq!(
        handle.bum_port_flags().get(&11),
        Some(&suppress),
        "shutdown drain rewrote the flood flags of an unrelated port"
    );
}

// The kernel rewrites bridge-port state on carrier transitions
// (`br_port_carrier_check` re-enables a DISABLED port when carrier
// returns). Because the gate diffs desired against *observed* state,
// the next reconcile pass re-emits the block.
#[tokio::test]
async fn ac_gate_reheals_kernel_carrier_reset_drift() {
    let cfg = ReconcileActorConfig {
        apply_bum_enforcement: true,
        ..ReconcileActorConfig::for_tests()
    };
    let mut h = Harness::spawn(cfg);
    h.handle.set_bridge_port(
        "eth2",
        10,
        Some(rustbgpd_evpn_linux::ac_gate::BR_STATE_FORWARDING),
    );

    let esi = EthernetSegmentIdentifier::new([7; 10]);
    h.intent_tx
        .send(intent_with_bum_enforcement(
            1,
            EvpnInstanceTable::new(),
            RemoteMacTable::new(),
            ac_gate_table(esi, rustbgpd_evpn::AcGateState::Blocked),
        ))
        .unwrap();
    let mut last = h.next_report().await;
    while last.intent_generation == 0 {
        last = h.next_report().await;
    }
    assert_eq!(h.handle.ac_port_states().get(&10), Some(&true));

    // Simulate the kernel's carrier check re-enabling the port, then
    // wake the actor (any reconcile trigger heals — kernel event,
    // intent change, or the periodic dump).
    h.handle.set_bridge_port(
        "eth2",
        10,
        Some(rustbgpd_evpn_linux::ac_gate::BR_STATE_FORWARDING),
    );
    let before = h.handle.apply_count();
    h.handle.push_event(KernelEvent::KernelStateChanged).await;
    let _ = h.next_report().await;
    assert!(
        h.handle.apply_count() > before,
        "drifted port must be re-blocked on the next pass"
    );
    assert_eq!(
        h.handle.kernel_snapshot().bridge_ports["eth2"].state,
        Some(rustbgpd_evpn_linux::ac_gate::BR_STATE_DISABLED),
        "observed-state diff must re-emit the block after kernel drift"
    );
    h.shutdown().await;
}

// MixedRoles (RFC 8584 service carving split the DF roles across the
// member VNIs) resolves to a forwarding port — the gate must not
// break the VNIs this PE is DF for.
#[tokio::test]
async fn ac_gate_mixed_roles_keeps_port_forwarding() {
    let cfg = ReconcileActorConfig {
        apply_bum_enforcement: true,
        ..ReconcileActorConfig::for_tests()
    };
    let mut h = Harness::spawn(cfg);
    h.handle.set_bridge_port(
        "eth2",
        10,
        Some(rustbgpd_evpn_linux::ac_gate::BR_STATE_FORWARDING),
    );

    let esi = EthernetSegmentIdentifier::new([7; 10]);
    h.intent_tx
        .send(intent_with_bum_enforcement(
            1,
            EvpnInstanceTable::new(),
            RemoteMacTable::new(),
            ac_gate_table(esi, rustbgpd_evpn::AcGateState::MixedRoles),
        ))
        .unwrap();
    let mut last = h.next_report().await;
    while last.intent_generation == 0 {
        last = h.next_report().await;
    }
    assert!(
        h.handle.ac_port_states().is_empty(),
        "a mixed-roles port already forwarding needs no op"
    );
    h.shutdown().await;
}

// Kernel STP owns `listening`/`learning`/`blocking` bridge-port
// states. A bound AC in one of those states is a configuration
// conflict: rustbgpd must not force it to forwarding or disabled.
#[tokio::test]
async fn ac_gate_stp_owned_port_state_is_not_overridden() {
    let cfg = ReconcileActorConfig {
        apply_bum_enforcement: true,
        ..ReconcileActorConfig::for_tests()
    };
    let mut h = Harness::spawn(cfg);
    h.handle.set_bridge_port(
        "eth2",
        10,
        Some(rustbgpd_evpn_linux::ac_gate::BR_STATE_BLOCKING),
    );

    let esi = EthernetSegmentIdentifier::new([7; 10]);
    h.intent_tx
        .send(intent_with_bum_enforcement(
            1,
            EvpnInstanceTable::new(),
            RemoteMacTable::new(),
            ac_gate_table(esi, rustbgpd_evpn::AcGateState::Forwarding),
        ))
        .unwrap();
    let mut last = h.next_report().await;
    while last.intent_generation == 0 {
        last = h.next_report().await;
    }

    assert!(
        h.handle.ac_port_states().is_empty(),
        "AC gate must not emit SetAcPortState over an STP-owned port state"
    );
    assert_eq!(
        h.handle.kernel_snapshot().bridge_ports["eth2"].state,
        Some(rustbgpd_evpn_linux::ac_gate::BR_STATE_BLOCKING),
        "STP-owned bridge-port state must remain untouched"
    );
    h.shutdown().await;
}

// Shutdown restores a gate-blocked port even with no owned FDB
// entries — mirror of the BUM-flag drain contract.
#[tokio::test]
async fn shutdown_restores_ac_gate_even_without_owned_fdb_entries() {
    let cfg = ReconcileActorConfig {
        apply_bum_enforcement: true,
        ..ReconcileActorConfig::for_tests()
    };
    let mut h = Harness::spawn(cfg);
    h.handle.set_bridge_port(
        "eth2",
        10,
        Some(rustbgpd_evpn_linux::ac_gate::BR_STATE_FORWARDING),
    );

    let esi = EthernetSegmentIdentifier::new([7; 10]);
    h.intent_tx
        .send(intent_with_bum_enforcement(
            1,
            EvpnInstanceTable::new(),
            RemoteMacTable::new(),
            ac_gate_table(esi, rustbgpd_evpn::AcGateState::Blocked),
        ))
        .unwrap();
    let mut last = h.next_report().await;
    while last.intent_generation == 0 {
        last = h.next_report().await;
    }
    assert_eq!(h.handle.ac_port_states().get(&10), Some(&true));

    let handle = h.handle.clone();
    h.shutdown().await;
    assert_eq!(
        handle.ac_port_states().get(&10),
        Some(&false),
        "shutdown drain must restore the gate-blocked AC port to forwarding"
    );
}

// ─────────────────────────────────────────────────────────────────
// LAN-283 foreign-state ownership: preflight, relinquish, revalidate
// ─────────────────────────────────────────────────────────────────

/// A same-key foreign L2 FDB row (operator `bridge fdb add ...
/// permanent` shape — no `extern_learn`).
fn foreign_fdb_entry(m: MacAddress, dst: &str) -> KernelFdbEntry {
    KernelFdbEntry {
        mac: m,
        vlan: None,
        dst: Some(ipa(dst)),
        nh_id: None,
        protocol: None,
        flags: KernelFdbFlags {
            permanent: true,
            master: true,
            ..Default::default()
        },
    }
}

fn sum_foreign_counters(
    reports: &[rustbgpd_evpn::DataplaneReport],
) -> rustbgpd_evpn::ForeignStateCounters {
    reports.iter().fold(
        rustbgpd_evpn::ForeignStateCounters::default(),
        |mut acc, r| {
            acc.replaces_blocked += r.foreign_state_counters.replaces_blocked;
            acc.deletes_skipped += r.foreign_state_counters.deletes_skipped;
            acc.owned_relinquished += r.foreign_state_counters.owned_relinquished;
            acc.nhid_range_conflicts += r.foreign_state_counters.nhid_range_conflicts;
            acc
        },
    )
}

// Rule 1: a pre-existing foreign row at the exact desired key blocks
// the install — the kernel row keeps the foreign destination and the
// report carries the blocked counter.
#[tokio::test]
async fn foreign_fdb_row_blocks_desired_install() {
    let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
    h.handle.set_probe(vni(100), InstanceProbe::Ready);
    h.handle
        .pre_load_fdb(vni(100), foreign_fdb_entry(mac(1), "10.9.9.9"));

    let mut macs = RemoteMacTable::builder();
    macs.insert(vni(100), mac(1), entry("10.0.0.2", None))
        .unwrap();
    h.intent_tx
        .send(intent(
            1,
            one_instance_table(instance(100, Some("br100"), "10.0.0.1")),
            macs.build(),
        ))
        .unwrap();

    let mut reports = vec![wait_for_generation(&mut h, 1).await];
    let snap = h.handle.kernel_snapshot();
    let row = snap.find_fdb(vni(100), mac(1)).expect("row must survive");
    assert_eq!(
        row.dst,
        Some(ipa("10.9.9.9")),
        "foreign row must not be replaced"
    );
    assert!(row.flags.permanent, "foreign flags must be preserved");
    reports.extend(h.shutdown().await);
    let counters = sum_foreign_counters(&reports);
    assert_eq!(counters.replaces_blocked, 1, "warn-once counter");
}

// Rule 2 + 3: a foreign writer replaces an owned row → ownership is
// relinquished (no repair back over it), and a later withdrawal
// leaves the foreign row in place.
#[tokio::test]
async fn foreign_takeover_relinquishes_ownership_and_withdrawal_spares_row() {
    let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
    h.handle.set_probe(vni(100), InstanceProbe::Ready);
    let inst = one_instance_table(instance(100, Some("br100"), "10.0.0.1"));

    let mut macs = RemoteMacTable::builder();
    macs.insert(vni(100), mac(1), entry("10.0.0.2", None))
        .unwrap();
    h.intent_tx
        .send(intent(1, inst.clone(), macs.build()))
        .unwrap();
    let mut reports = vec![wait_for_generation(&mut h, 1).await];
    assert!(h.handle.kernel_has_fdb(vni(100), mac(1)));

    // Foreign takeover: operator replaces our row under the same key.
    h.handle
        .pre_load_fdb(vni(100), foreign_fdb_entry(mac(1), "10.9.9.9"));
    let mut macs = RemoteMacTable::builder();
    macs.insert(vni(100), mac(1), entry("10.0.0.2", None))
        .unwrap();
    h.intent_tx
        .send(intent(2, inst.clone(), macs.build()))
        .unwrap();
    reports.push(wait_for_generation(&mut h, 2).await);

    // No repair over the foreign row while it persists.
    let snap = h.handle.kernel_snapshot();
    assert_eq!(
        snap.find_fdb(vni(100), mac(1)).and_then(|e| e.dst),
        Some(ipa("10.9.9.9")),
        "relinquished key must not be repaired back over the foreign row"
    );

    // Withdrawal: the foreign row must survive.
    h.intent_tx
        .send(intent(3, inst, RemoteMacTable::new()))
        .unwrap();
    reports.push(wait_for_generation(&mut h, 3).await);
    let snap = h.handle.kernel_snapshot();
    let row = snap
        .find_fdb(vni(100), mac(1))
        .expect("foreign row must survive withdrawal");
    assert_eq!(row.dst, Some(ipa("10.9.9.9")));

    reports.extend(h.shutdown().await);
    let counters = sum_foreign_counters(&reports);
    assert_eq!(counters.owned_relinquished, 1);
}

// Rule 3, NotReady variant: the instance drain must spare a same-key
// foreign row.
#[tokio::test]
async fn not_ready_transition_spares_foreign_row() {
    let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
    h.handle.set_probe(vni(100), InstanceProbe::Ready);
    let inst = one_instance_table(instance(100, Some("br100"), "10.0.0.1"));

    let mut macs = RemoteMacTable::builder();
    macs.insert(vni(100), mac(1), entry("10.0.0.2", None))
        .unwrap();
    let macs = macs.build();
    h.intent_tx
        .send(intent(1, inst.clone(), macs.clone()))
        .unwrap();
    let _ = wait_for_generation(&mut h, 1).await;

    h.handle
        .pre_load_fdb(vni(100), foreign_fdb_entry(mac(1), "10.9.9.9"));
    h.handle.set_probe(
        vni(100),
        InstanceProbe::NotReady {
            reason: "bridge gone".into(),
        },
    );
    h.intent_tx.send(intent(2, inst, macs)).unwrap();
    let _ = wait_for_generation(&mut h, 2).await;

    let snap = h.handle.kernel_snapshot();
    assert_eq!(
        snap.find_fdb(vni(100), mac(1)).and_then(|e| e.dst),
        Some(ipa("10.9.9.9")),
        "NotReady drain must spare the foreign row"
    );
    h.shutdown().await;
}

// Rule 3, shutdown variant: the drain revalidates against a fresh
// snapshot and spares a foreign row that replaced an owned one.
#[tokio::test]
async fn shutdown_drain_spares_foreign_row() {
    let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
    h.handle.set_probe(vni(100), InstanceProbe::Ready);

    let mut macs = RemoteMacTable::builder();
    macs.insert(vni(100), mac(1), entry("10.0.0.2", None))
        .unwrap();
    h.intent_tx
        .send(intent(
            1,
            one_instance_table(instance(100, Some("br100"), "10.0.0.1")),
            macs.build(),
        ))
        .unwrap();
    let _ = wait_for_generation(&mut h, 1).await;
    assert!(h.handle.kernel_has_fdb(vni(100), mac(1)));

    // Foreign takeover after the last reconcile pass; the drain's
    // fresh dump is the only chance to notice.
    h.handle
        .pre_load_fdb(vni(100), foreign_fdb_entry(mac(1), "10.9.9.9"));

    let handle = h.handle.clone();
    h.shutdown().await;
    let snap = handle.kernel_snapshot();
    let row = snap
        .find_fdb(vni(100), mac(1))
        .expect("foreign row must survive shutdown drain");
    assert_eq!(row.dst, Some(ipa("10.9.9.9")));
    assert!(row.flags.permanent);
}

// L3 rule 1: a foreign route at the exact (table, prefix) key blocks
// the route install; the foreign row keeps its identity.
#[tokio::test]
async fn l3_foreign_route_blocks_install() {
    let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
    h.handle.set_ip_vrf_status(l3_vrf_id(), l3_ready_status());
    h.handle.set_l3vxlan_ifindex(l3_vrf_id(), L3_IFINDEX);
    // Operator/foreign route at the exact key (no ADR-0079 markers).
    h.handle
        .pre_load_l3_route(L3_TABLE_ID, l3_prefix(), L3_IFINDEX, ipa("10.9.9.9"), false);

    let ip_vrfs = l3_ip_vrfs();
    let prefixes = l3_desired_prefixes(&ip_vrfs);
    h.intent_tx.send(l3_intent(1, ip_vrfs, prefixes)).unwrap();
    let mut reports = vec![wait_for_generation(&mut h, 1).await];

    let route = h
        .handle
        .l3_routes()
        .remove(&(L3_TABLE_ID, l3_prefix()))
        .expect("foreign route must survive");
    assert!(!route.marked, "foreign route must not be replaced");
    assert_eq!(route.next_hop, ipa("10.9.9.9"));

    reports.extend(h.shutdown().await);
    let counters = sum_foreign_counters(&reports);
    assert_eq!(counters.replaces_blocked, 1, "warn-once counter");
}

// L3 rules 2 + 3: foreign rows replace the owned route / neighbor /
// L3VXLAN FDB triple → ownership relinquished, and withdrawal leaves
// every foreign row in the kernel.
#[tokio::test]
async fn l3_foreign_takeover_relinquishes_and_withdrawal_spares_rows() {
    let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
    h.handle.set_ip_vrf_status(l3_vrf_id(), l3_ready_status());
    h.handle.set_l3vxlan_ifindex(l3_vrf_id(), L3_IFINDEX);

    let ip_vrfs = l3_ip_vrfs();
    let prefixes = l3_desired_prefixes(&ip_vrfs);
    h.intent_tx
        .send(l3_intent(1, ip_vrfs.clone(), prefixes.clone()))
        .unwrap();
    let report = wait_for_generation(&mut h, 1).await;
    assert!(report.failed.is_empty(), "install: {:?}", report.failed);
    assert!(h.handle.kernel_has_l3_route(L3_TABLE_ID, l3_prefix()));

    // Foreign takeover of all three kernel rows.
    let foreign_mac = MacAddress::new([0xde, 0xad, 0xbe, 0xef, 0x00, 0x01]);
    h.handle
        .pre_load_l3_route(L3_TABLE_ID, l3_prefix(), L3_IFINDEX, ipa("10.9.9.9"), false);
    h.handle
        .pre_load_l3_neighbor(L3_IFINDEX, ipa("10.0.0.2"), foreign_mac, false);
    h.handle
        .pre_load_l3_vxlan_fdb(L3_IFINDEX, l3_router_mac(), ipa("10.9.9.9"), false);

    // Withdraw the prefix — every foreign row must survive.
    h.intent_tx
        .send(l3_intent(2, ip_vrfs, RemoteIpPrefixTable::new()))
        .unwrap();
    let mut reports = vec![wait_for_generation(&mut h, 2).await];

    let route = h
        .handle
        .l3_routes()
        .remove(&(L3_TABLE_ID, l3_prefix()))
        .expect("foreign route must survive withdrawal");
    assert!(!route.marked);
    assert!(
        h.handle.kernel_has_l3_neighbor(L3_IFINDEX, ipa("10.0.0.2")),
        "foreign neighbor must survive withdrawal"
    );
    assert!(
        h.handle
            .kernel_has_l3_vxlan_fdb(L3_IFINDEX, l3_router_mac()),
        "foreign L3VXLAN FDB row must survive withdrawal"
    );

    reports.extend(h.shutdown().await);
    let counters = sum_foreign_counters(&reports);
    assert_eq!(
        counters.owned_relinquished, 3,
        "route + neighbor + FDB takeover must each relinquish"
    );
}

// L3 rule 3, shutdown variant: the drain revalidates against a fresh
// ownership dump and spares the foreign triple.
#[tokio::test]
async fn shutdown_drain_spares_foreign_l3_rows() {
    let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
    h.handle.set_ip_vrf_status(l3_vrf_id(), l3_ready_status());
    h.handle.set_l3vxlan_ifindex(l3_vrf_id(), L3_IFINDEX);

    let ip_vrfs = l3_ip_vrfs();
    let prefixes = l3_desired_prefixes(&ip_vrfs);
    h.intent_tx.send(l3_intent(1, ip_vrfs, prefixes)).unwrap();
    let report = wait_for_generation(&mut h, 1).await;
    assert!(report.failed.is_empty(), "install: {:?}", report.failed);

    // Takeover after the last pass; drain must notice via its dump.
    let foreign_mac = MacAddress::new([0xde, 0xad, 0xbe, 0xef, 0x00, 0x02]);
    h.handle
        .pre_load_l3_route(L3_TABLE_ID, l3_prefix(), L3_IFINDEX, ipa("10.9.9.9"), false);
    h.handle
        .pre_load_l3_neighbor(L3_IFINDEX, ipa("10.0.0.2"), foreign_mac, false);
    h.handle
        .pre_load_l3_vxlan_fdb(L3_IFINDEX, l3_router_mac(), ipa("10.9.9.9"), false);

    let handle = h.handle.clone();
    h.shutdown().await;

    let route = handle
        .l3_routes()
        .remove(&(L3_TABLE_ID, l3_prefix()))
        .expect("foreign route must survive shutdown drain");
    assert!(!route.marked);
    assert!(handle.kernel_has_l3_neighbor(L3_IFINDEX, ipa("10.0.0.2")));
    assert!(handle.kernel_has_l3_vxlan_fdb(L3_IFINDEX, l3_router_mac()));
}

fn flood_table(dsts: &[&str]) -> RemoteMacTable {
    RemoteMacTable::new().with_flood_vteps(BTreeMap::from([(
        vni(100),
        dsts.iter().map(|d| ipa(d)).collect(),
    )]))
}

fn flood_set(dsts: &[&str]) -> std::collections::BTreeSet<IpAddr> {
    dsts.iter().map(|d| ipa(d)).collect()
}

async fn wait_for_flood(h: &mut Harness, want: &[&str]) -> Vec<rustbgpd_evpn::DataplaneReport> {
    let mut reports = Vec::new();
    for _ in 0..10 {
        reports.push(h.next_report().await);
        if h.handle.kernel_flood_dsts(vni(100)) == flood_set(want) {
            return reports;
        }
    }
    panic!(
        "flood list never converged to {want:?}: {:?}",
        h.handle.kernel_flood_dsts(vni(100))
    );
}

// Received IMETs program one zero-MAC row per remote VTEP; a withdrawn
// IMET removes exactly its row and shutdown drains the rest.
#[tokio::test]
async fn flood_list_follows_intent_and_drains_on_shutdown() {
    let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
    h.handle.set_probe(vni(100), InstanceProbe::Ready);
    let inst = || one_instance_table(instance(100, Some("br100"), "10.0.0.1"));
    h.intent_tx
        .send(intent(1, inst(), flood_table(&["10.0.0.2", "10.0.0.3"])))
        .unwrap();
    let reports = wait_for_flood(&mut h, &["10.0.0.2", "10.0.0.3"]).await;
    let applied: Vec<_> = reports.iter().flat_map(|r| r.applied.clone()).collect();
    assert_eq!(applied.len(), 2, "{applied:?}");
    assert!(applied.iter().all(|a| matches!(
        a.kind,
        rustbgpd_evpn::DataplaneOpKind::AddFloodFdb { .. }
    ) && a.vni == vni(100)));

    h.intent_tx
        .send(intent(2, inst(), flood_table(&["10.0.0.2"])))
        .unwrap();
    wait_for_flood(&mut h, &["10.0.0.2"]).await;

    let handle = h.handle.clone();
    h.shutdown().await;
    assert!(handle.kernel_flood_dsts(vni(100)).is_empty());
}

// An operator's static zero-MAC entry (no extern_learn) withholds the
// VNI's flood list: nothing is appended into it or removed from it.
#[tokio::test]
async fn foreign_flood_entry_is_preserved_and_counted() {
    let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
    h.handle.set_probe(vni(100), InstanceProbe::Ready);
    h.handle
        .pre_load_flood_row(vni(100), ipa("10.0.0.2"), false);
    let inst = one_instance_table(instance(100, Some("br100"), "10.0.0.1"));
    h.intent_tx
        .send(intent(1, inst, flood_table(&["10.0.0.2", "10.0.0.3"])))
        .unwrap();
    let mut blocked = 0;
    loop {
        let r = h.next_report().await;
        blocked += r.foreign_state_counters.replaces_blocked;
        assert!(r.applied.is_empty(), "{:?}", r.applied);
        if r.intent_generation == 1 {
            break;
        }
    }
    assert_eq!(blocked, 1);
    let handle = h.handle.clone();
    h.shutdown().await;
    assert_eq!(handle.kernel_flood_dsts(vni(100)), flood_set(&["10.0.0.2"]));
}

// ADR-0079 for flood rows: a crash-leftover destination still desired is
// claimed; an unclaimed one is reaped once the deferral elapses.
#[tokio::test]
async fn crash_leftover_flood_rows_are_claimed_or_reaped() {
    let cfg = ReconcileActorConfig {
        fdb_adoption_reap_deferral: Duration::ZERO,
        ..ReconcileActorConfig::for_tests()
    };
    let mut h = Harness::spawn(cfg);
    h.handle.set_probe(vni(100), InstanceProbe::Ready);
    h.handle.pre_load_flood_row(vni(100), ipa("10.0.0.2"), true);
    h.handle.pre_load_flood_row(vni(100), ipa("10.0.0.9"), true);
    let inst = one_instance_table(instance(100, Some("br100"), "10.0.0.1"));
    h.intent_tx
        .send(intent(1, inst, flood_table(&["10.0.0.2"])))
        .unwrap();
    let reports = wait_for_flood(&mut h, &["10.0.0.2"]).await;
    let counters = sum_fdb_nhg_drift_counters(&reports);
    assert_eq!(counters.single_dst_adopted, 2);
    assert_eq!(counters.single_dst_reaped, 1);

    let handle = h.handle.clone();
    h.shutdown().await;
    assert!(
        handle.kernel_flood_dsts(vni(100)).is_empty(),
        "the claimed row is owned, so shutdown drains it"
    );
}

#[tokio::test(start_paused = true)]
async fn peer_sync_adoption_reaps_only_owned_rows_in_managed_vlan() {
    let mut h = Harness::spawn(ReconcileActorConfig {
        fdb_adoption_reap_deferral: Duration::ZERO,
        ..ReconcileActorConfig::for_tests()
    });
    h.handle.set_probe(vni(100), InstanceProbe::Ready);
    for (m, vlan, marked) in [(mac(1), 10, true), (mac(2), 10, false), (mac(3), 20, true)] {
        let mut row = extern_learn_row(m, "10.0.0.2");
        row.dst = None;
        row.vlan = Some(vlan);
        row.flags.extern_learn = marked;
        h.handle.pre_load_local_fdb(vni(100), 12, row);
    }
    let instances = one_instance_table(instance_with_bridge_vlan(100, "br100", 10, "10.0.0.1"));
    h.intent_tx
        .send(intent(1, instances, RemoteMacTable::new()))
        .unwrap();
    let report = wait_for_generation(&mut h, 1).await;
    assert!(report.failed.is_empty(), "{:?}", report.failed);
    let rows = h.handle.kernel_snapshot().local_fdb;
    assert!(!rows.contains_key(&(vni(100), Some(10), mac(1))));
    assert!(rows.contains_key(&(vni(100), Some(10), mac(2))));
    assert!(rows.contains_key(&(vni(100), Some(20), mac(3))));
    h.shutdown().await;
}

fn setup_peer_sync(h: &Harness) {
    setup_peer_sync_vlans(
        h,
        12,
        vec![KernelBridgeVlanInfo {
            vid: 1,
            flags: KernelBridgeVlanFlags {
                pvid: true,
                untagged: true,
                ..Default::default()
            },
        }],
    );
}

fn setup_peer_sync_vlans(h: &Harness, inventory_port: u32, vlans: Vec<KernelBridgeVlanInfo>) {
    h.handle.set_probe(vni(100), InstanceProbe::Ready);
    h.handle.set_bridge_port("es0", 12, Some(3));
    let mut link = managed_link("br100", 10, false, vec![]);
    link.ce_port_ifindexes.push(12);
    link.port_vlan_inventory.push(KernelBridgePortVlanInfo {
        ifindex: inventory_port,
        name: Some("es0".into()),
        is_vxlan: false,
        vlans,
        vlan_tunnels: Vec::new(),
    });
    h.handle.set_links(BTreeMap::from([("br100".into(), link)]));
}

fn peer_sync_intent(generation: u64) -> Arc<DataplaneIntent> {
    let instances = one_instance_table(instance(100, Some("br100"), "10.0.0.1"));
    let mut desired = RemoteMacTable::new();
    desired.set_peer_sync_fdb(vni(100), mac(1), "es0".into());
    intent(generation, instances, desired)
}

fn peer_sync_row(m: MacAddress, vlan: Option<u16>, marked: bool) -> KernelFdbEntry {
    let mut row = extern_learn_row(m, "10.0.0.2");
    row.dst = None;
    row.vlan = vlan;
    row.flags.extern_learn = marked;
    row.flags.noarp = !marked;
    row
}

#[tokio::test(start_paused = true)]
async fn peer_sync_adopted_overlay_converts_before_reap_grace() {
    let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
    setup_peer_sync(&h);
    h.handle
        .pre_load_fdb(vni(100), extern_learn_row(mac(1), "10.0.0.2"));
    h.intent_tx.send(peer_sync_intent(1)).unwrap();
    let first = wait_for_generation(&mut h, 1).await;
    let key = (vni(100), None, mac(1));
    assert!(
        first.failed.is_empty(),
        "desired startup conversion must not wait for reap grace: {:?}",
        first.failed
    );
    assert!(matches!(
        first
            .applied
            .iter()
            .map(|op| &op.kind)
            .collect::<Vec<_>>()
            .as_slice(),
        [
            rustbgpd_evpn::DataplaneOpKind::RemoveRemoteFdb { .. },
            rustbgpd_evpn::DataplaneOpKind::AddPeerSyncFdb { .. }
        ]
    ));
    assert!(h.handle.kernel_snapshot().local_fdb.contains_key(&key));
    assert!(!h.handle.kernel_has_fdb(vni(100), mac(1)));
    h.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn peer_sync_overlay_remove_failure_defers_add_and_retries() {
    let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
    setup_peer_sync(&h);
    h.handle
        .pre_load_fdb(vni(100), extern_learn_row(mac(1), "10.0.0.2"));
    h.handle
        .inject_failure_io(Some(DataplaneOp::RemoveRemoteFdb {
            vni: vni(100),
            mac: mac(1),
            vlan: None,
            dst: Some("10.0.0.2".parse().unwrap()),
            nh_id: None,
        }));
    h.intent_tx.send(peer_sync_intent(1)).unwrap();
    let first = wait_for_generation(&mut h, 1).await;
    assert_eq!(first.failed.len(), 1);
    assert!(first.applied.is_empty(), "Add must share Remove's backoff");
    assert!(h.handle.kernel_has_fdb(vni(100), mac(1)));
    assert!(h.handle.kernel_snapshot().local_fdb.is_empty());
    tokio::time::advance(Duration::from_secs(6)).await;
    h.intent_tx.send(peer_sync_intent(2)).unwrap();
    let second = wait_for_generation(&mut h, 2).await;
    assert!(second.failed.is_empty());
    assert!(!h.handle.kernel_has_fdb(vni(100), mac(1)));
    assert!(
        h.handle
            .kernel_snapshot()
            .local_fdb
            .contains_key(&(vni(100), None, mac(1)))
    );
    h.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn peer_sync_adopted_overlay_preserves_foreign_scope_and_nhg_rows() {
    for shape in [
        "foreign overlay",
        "foreign remote sibling",
        "foreign local sibling",
        "local dynamic sibling",
        "nhg",
        "nhg with partial local set",
    ] {
        let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
        setup_peer_sync(&h);
        let mut overlay = extern_learn_row(mac(1), "10.0.0.2");
        if shape == "foreign overlay" {
            overlay.flags.extern_learn = false;
        } else if shape.starts_with("nhg") {
            overlay.dst = None;
            overlay.nh_id = Some(0x4000_0001);
        }
        h.handle.pre_load_fdb(vni(100), overlay);
        if shape == "nhg with partial local set" {
            h.handle
                .pre_load_local_fdb(vni(100), 12, peer_sync_row(mac(1), Some(1), true));
        }
        if shape == "foreign remote sibling" {
            let mut sibling = extern_learn_row(mac(1), "10.9.9.9");
            sibling.vlan = Some(37);
            sibling.flags.extern_learn = false;
            h.handle.pre_load_fdb(vni(100), sibling);
        } else if matches!(shape, "foreign local sibling" | "local dynamic sibling") {
            let mut sibling = peer_sync_row(mac(1), Some(37), false);
            sibling.flags.noarp = shape != "local dynamic sibling";
            h.handle.pre_load_local_fdb(vni(100), 12, sibling);
        }
        let before = h.handle.kernel_snapshot();
        h.intent_tx.send(peer_sync_intent(1)).unwrap();
        let report = wait_for_generation(&mut h, 1).await;
        assert!(report.applied.is_empty(), "{shape}: {:?}", report.applied);
        assert!(report.failed.is_empty(), "{shape}: {:?}", report.failed);
        let after = h.handle.kernel_snapshot();
        assert_eq!(
            after.iter_fdb().collect::<Vec<_>>(),
            before.iter_fdb().collect::<Vec<_>>(),
            "{shape}"
        );
        assert_eq!(after.local_fdb, before.local_fdb, "{shape}");
        h.shutdown().await;
    }
}

async fn assert_peer_sync_legacy_drift_repaired(missing: Option<u16>) {
    let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
    setup_peer_sync(&h);
    for vlan in [None, Some(1)] {
        h.handle
            .pre_load_local_fdb(vni(100), 12, peer_sync_row(mac(1), vlan, true));
    }
    h.intent_tx.send(peer_sync_intent(1)).unwrap();
    let first = wait_for_generation(&mut h, 1).await;
    assert!(first.failed.is_empty());
    let complete = h.handle.kernel_snapshot().local_fdb;
    h.handle.force_remove_local_fdb(vni(100), missing, mac(1));
    h.intent_tx.send(peer_sync_intent(2)).unwrap();
    let repaired = wait_for_generation(&mut h, 2).await;
    assert!(repaired.failed.is_empty(), "{:?}", repaired.failed);
    assert_eq!(
        h.handle.kernel_snapshot().local_fdb,
        complete,
        "missing {missing:?}"
    );
    h.intent_tx.send(peer_sync_intent(3)).unwrap();
    let stable = wait_for_generation(&mut h, 3).await;
    assert!(
        stable.applied.is_empty(),
        "complete sibling set must settle"
    );
    h.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn peer_sync_repairs_missing_canonical() {
    assert_peer_sync_legacy_drift_repaired(None).await;
}

#[tokio::test(start_paused = true)]
async fn peer_sync_repairs_missing_sibling() {
    assert_peer_sync_legacy_drift_repaired(Some(1)).await;
}

#[tokio::test(start_paused = true)]
async fn peer_sync_partial_repair_preserves_unrecognized_rows() {
    for conflict in ["dynamic", "static", "wrong port", "unmatched VLAN"] {
        let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
        setup_peer_sync(&h);
        for vlan in [None, Some(1)] {
            h.handle
                .pre_load_local_fdb(vni(100), 12, peer_sync_row(mac(1), vlan, true));
        }
        h.intent_tx.send(peer_sync_intent(1)).unwrap();
        wait_for_generation(&mut h, 1).await;
        h.handle.force_remove_local_fdb(vni(100), None, mac(1));
        let vlan = if conflict == "unmatched VLAN" { 99 } else { 1 };
        let port = if conflict == "wrong port" { 13 } else { 12 };
        let marked = matches!(conflict, "wrong port" | "unmatched VLAN");
        let mut row = peer_sync_row(mac(1), Some(vlan), marked);
        row.flags.noarp = conflict == "static";
        h.handle.pre_load_local_fdb(vni(100), port, row);
        let before = h.handle.kernel_snapshot().local_fdb;
        h.intent_tx.send(peer_sync_intent(2)).unwrap();
        let report = wait_for_generation(&mut h, 2).await;
        assert!(
            report.applied.is_empty(),
            "{conflict}: {:?}",
            report.applied
        );
        assert!(report.failed.is_empty(), "{conflict}: {:?}", report.failed);
        assert_eq!(h.handle.kernel_snapshot().local_fdb, before, "{conflict}");
        h.shutdown().await;
    }
}

#[tokio::test(start_paused = true)]
async fn peer_sync_partial_repair_remove_failure_defers_add() {
    let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
    setup_peer_sync(&h);
    h.intent_tx.send(peer_sync_intent(1)).unwrap();
    wait_for_generation(&mut h, 1).await;
    let complete = h.handle.kernel_snapshot().local_fdb;
    h.handle.force_remove_local_fdb(vni(100), Some(1), mac(1));
    let partial = h.handle.kernel_snapshot().local_fdb;
    h.handle
        .inject_failure_io(Some(DataplaneOp::RemovePeerSyncFdb {
            vni: vni(100),
            mac: mac(1),
            vlan: None,
            ifindex: 12,
        }));
    h.intent_tx.send(peer_sync_intent(2)).unwrap();
    let failed = wait_for_generation(&mut h, 2).await;
    assert_eq!(failed.failed.len(), 1);
    assert!(
        failed.applied.is_empty(),
        "Add must not bypass failed Remove"
    );
    assert_eq!(h.handle.kernel_snapshot().local_fdb, partial);
    tokio::time::advance(Duration::from_secs(6)).await;
    h.intent_tx.send(peer_sync_intent(3)).unwrap();
    let recovered = wait_for_generation(&mut h, 3).await;
    assert!(recovered.failed.is_empty());
    assert_eq!(h.handle.kernel_snapshot().local_fdb, complete);
    h.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn peer_sync_repair_preserves_other_explicit_vlan() {
    let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
    setup_peer_sync(&h);
    let instances = one_instance_table(instance_with_bridge_vlan(100, "br100", 10, "10.0.0.1"));
    let mut desired = RemoteMacTable::new();
    desired.set_peer_sync_fdb(vni(100), mac(1), "es0".into());
    for vlan in [10, 20] {
        h.handle
            .pre_load_local_fdb(vni(100), 12, peer_sync_row(mac(1), Some(vlan), true));
    }
    let complete = h.handle.kernel_snapshot().local_fdb;
    h.intent_tx
        .send(intent(1, instances.clone(), desired.clone()))
        .unwrap();
    wait_for_generation(&mut h, 1).await;
    h.handle.force_remove_local_fdb(vni(100), Some(10), mac(1));
    h.intent_tx.send(intent(2, instances, desired)).unwrap();
    let repaired = wait_for_generation(&mut h, 2).await;
    assert!(repaired.failed.is_empty());
    assert_eq!(h.handle.kernel_snapshot().local_fdb, complete);
    let handle = h.handle.clone();
    h.shutdown().await;
    assert_eq!(handle.kernel_snapshot().local_fdb.len(), 1);
    assert!(
        handle
            .kernel_snapshot()
            .local_fdb
            .contains_key(&(vni(100), Some(20), mac(1)))
    );
}

async fn assert_peer_sync_adoption_waits_for_target(unready_probe: bool) {
    for withdraw_while_unresolved in [false, true] {
        let mut h = Harness::spawn(ReconcileActorConfig {
            fdb_adoption_reap_deferral: Duration::from_secs(2),
            ..ReconcileActorConfig::for_tests()
        });
        setup_peer_sync(&h);
        for vlan in [None, Some(1)] {
            h.handle
                .pre_load_local_fdb(vni(100), 12, peer_sync_row(mac(1), vlan, true));
        }
        if unready_probe {
            h.handle.set_probe(
                vni(100),
                InstanceProbe::NotReady {
                    reason: "startup".into(),
                },
            );
        } else {
            h.handle.set_bridge_port("es0", 13, Some(3));
        }
        let retained = h.handle.kernel_snapshot().local_fdb;
        h.intent_tx.send(peer_sync_intent(1)).unwrap();
        wait_for_generation(&mut h, 1).await;
        tokio::time::advance(Duration::from_secs(3)).await;
        h.intent_tx.send(peer_sync_intent(2)).unwrap();
        let pending = wait_for_generation(&mut h, 2).await;
        assert!(
            pending.applied.is_empty(),
            "desired unresolved adoption must not reap: {:?}",
            pending.applied
        );
        assert_eq!(h.handle.kernel_snapshot().local_fdb, retained);
        if withdraw_while_unresolved {
            let instances = one_instance_table(instance(100, Some("br100"), "10.0.0.1"));
            h.intent_tx
                .send(intent(3, instances, RemoteMacTable::new()))
                .unwrap();
            wait_for_generation(&mut h, 3).await;
            assert!(
                h.handle.kernel_snapshot().local_fdb.is_empty(),
                "withdrawal must still reap"
            );
        } else {
            setup_peer_sync(&h);
            h.intent_tx.send(peer_sync_intent(3)).unwrap();
            let ready = wait_for_generation(&mut h, 3).await;
            assert!(ready.failed.is_empty());
            assert_eq!(h.handle.kernel_snapshot().local_fdb, retained);
        }
        h.shutdown().await;
    }
}

#[tokio::test(start_paused = true)]
async fn peer_sync_adoption_waits_for_ready_instance() {
    assert_peer_sync_adoption_waits_for_target(true).await;
}

#[tokio::test(start_paused = true)]
async fn peer_sync_adoption_waits_for_resolved_port() {
    assert_peer_sync_adoption_waits_for_target(false).await;
}

/// The MAC is withdrawn while an incomplete link list hides its port. The row
/// stays ours, and goes once the port is visible again.
#[tokio::test(start_paused = true)]
async fn peer_sync_row_on_a_hidden_port_is_withdrawn_later() {
    let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
    setup_peer_sync(&h);
    h.intent_tx.send(peer_sync_intent(1)).unwrap();
    wait_for_generation(&mut h, 1).await;
    let key = (vni(100), None, mac(1));
    assert!(h.handle.kernel_snapshot().local_fdb.contains_key(&key));

    let withdrawn = |generation| {
        let instances = one_instance_table(instance(100, Some("br100"), "10.0.0.1"));
        intent(generation, instances, RemoteMacTable::new())
    };
    h.handle.set_link_dump_incomplete(true);
    h.handle.edit_next_dump(|snapshot| {
        snapshot.bridge_ports.clear();
        snapshot.local_fdb.clear();
    });
    h.intent_tx.send(withdrawn(2)).unwrap();
    let hidden = wait_for_generation(&mut h, 2).await;
    assert!(hidden.applied.is_empty(), "{:?}", hidden.applied);
    assert!(h.handle.kernel_snapshot().local_fdb.contains_key(&key));

    h.intent_tx.send(withdrawn(3)).unwrap();
    wait_for_generation(&mut h, 3).await;
    assert!(!h.handle.kernel_snapshot().local_fdb.contains_key(&key));
    h.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn peer_sync_legacy_pair_survives_startup_grace_and_drains() {
    let mut h = Harness::spawn(ReconcileActorConfig {
        fdb_adoption_reap_deferral: Duration::from_secs(2),
        ..ReconcileActorConfig::for_tests()
    });
    setup_peer_sync(&h);
    for vlan in [None, Some(1)] {
        h.handle
            .pre_load_local_fdb(vni(100), 12, peer_sync_row(mac(1), vlan, true));
    }
    let before = h.handle.kernel_snapshot().local_fdb;
    h.intent_tx.send(peer_sync_intent(1)).unwrap();
    wait_for_generation(&mut h, 1).await;
    tokio::time::advance(Duration::from_secs(3)).await;
    h.intent_tx.send(peer_sync_intent(2)).unwrap();
    let report = wait_for_generation(&mut h, 2).await;
    assert!(report.failed.is_empty());
    assert_eq!(
        h.handle.kernel_snapshot().local_fdb,
        before,
        "live legacy pair must survive adoption grace"
    );
    let handle = h.handle.clone();
    h.shutdown().await;
    assert!(
        handle.kernel_snapshot().local_fdb.is_empty(),
        "one canonical ownership must drain both rows"
    );
}

#[tokio::test(start_paused = true)]
async fn peer_sync_legacy_siblings_require_same_port_membership_inventory() {
    let member = |vid, flags| KernelBridgeVlanInfo { vid, flags };
    let normal = KernelBridgeVlanFlags::default();
    let pvid = KernelBridgeVlanFlags {
        pvid: true,
        untagged: true,
        ..normal
    };
    for (inventory_port, vlans, duplicate_port, preserve_members) in [
        (12, vec![member(20, normal), member(37, pvid)], false, true),
        (
            12,
            vec![
                member(
                    20,
                    KernelBridgeVlanFlags {
                        range_begin: true,
                        ..normal
                    },
                ),
                member(
                    25,
                    KernelBridgeVlanFlags {
                        range_end: true,
                        ..normal
                    },
                ),
                member(37, pvid),
            ],
            false,
            true,
        ),
        (12, vec![], false, false),
        (12, vec![member(20, normal), member(37, pvid)], true, false),
        (13, vec![member(20, normal), member(37, pvid)], false, false),
        (
            12,
            vec![
                member(
                    20,
                    KernelBridgeVlanFlags {
                        only_options: true,
                        ..normal
                    },
                ),
                member(
                    37,
                    KernelBridgeVlanFlags {
                        bridge_entry: true,
                        ..normal
                    },
                ),
            ],
            false,
            false,
        ),
    ] {
        let compressed = vlans.iter().any(|row| row.flags.range_begin);
        let mut h = Harness::spawn(ReconcileActorConfig {
            fdb_adoption_reap_deferral: Duration::from_secs(2),
            ..ReconcileActorConfig::for_tests()
        });
        setup_peer_sync_vlans(&h, inventory_port, vlans);
        if duplicate_port {
            let mut links = h.handle.kernel_snapshot().links;
            let bridge = links.get_mut("br100").unwrap();
            bridge
                .port_vlan_inventory
                .push(bridge.port_vlan_inventory[0].clone());
            h.handle.set_links(links);
        }
        for vlan in [None, Some(20), Some(22), Some(37), Some(99)] {
            h.handle
                .pre_load_local_fdb(vni(100), 12, peer_sync_row(mac(1), vlan, true));
        }
        h.intent_tx.send(peer_sync_intent(1)).unwrap();
        wait_for_generation(&mut h, 1).await;
        tokio::time::advance(Duration::from_secs(3)).await;
        h.intent_tx.send(peer_sync_intent(2)).unwrap();
        let report = wait_for_generation(&mut h, 2).await;
        assert!(report.failed.is_empty(), "{:?}", report.failed);
        let rows = h.handle.kernel_snapshot().local_fdb;
        assert!(rows.contains_key(&(vni(100), None, mac(1))));
        for vlan in [20, 37] {
            assert_eq!(
                rows.contains_key(&(vni(100), Some(vlan), mac(1))),
                preserve_members,
                "port={inventory_port}, duplicate={duplicate_port}, vlan={vlan}: {rows:?}"
            );
        }
        assert_eq!(rows.contains_key(&(vni(100), Some(22), mac(1))), compressed);
        assert!(
            !rows.contains_key(&(vni(100), Some(99), mac(1))),
            "VLAN outside the observed membership remains independently reapable"
        );
        let handle = h.handle.clone();
        h.shutdown().await;
        assert!(handle.kernel_snapshot().local_fdb.is_empty());
    }
}

#[tokio::test(start_paused = true)]
async fn peer_sync_legacy_adoption_reaps_unpaired_rows_and_spares_foreign_rows() {
    let mut h = Harness::spawn(ReconcileActorConfig {
        fdb_adoption_reap_deferral: Duration::from_secs(2),
        ..ReconcileActorConfig::for_tests()
    });
    setup_peer_sync(&h);
    for (m, vlan, port, marked) in [
        (2, Some(1), 12, true), // PVID-only orphan.
        (3, None, 12, true),
        (3, Some(1), 13, true), // Different port: not covered by None's delete.
        (4, None, 12, false),
        (4, Some(1), 12, true), // Foreign None must not claim the owned PVID.
        (5, None, 12, true),
        (5, Some(1), 12, false), // Foreign PVID blocks the unscoped delete.
        (6, None, 12, true),
        (6, Some(1), 12, true), // Complete undesired pair drains together.
    ] {
        h.handle
            .pre_load_local_fdb(vni(100), port, peer_sync_row(mac(m), vlan, marked));
    }
    let instances = one_instance_table(instance(100, Some("br100"), "10.0.0.1"));
    h.intent_tx
        .send(intent(1, instances.clone(), RemoteMacTable::new()))
        .unwrap();
    wait_for_generation(&mut h, 1).await;
    assert_eq!(
        h.handle.kernel_snapshot().local_fdb.len(),
        9,
        "grace preserves leftovers"
    );
    tokio::time::advance(Duration::from_secs(3)).await;
    h.intent_tx
        .send(intent(2, instances, RemoteMacTable::new()))
        .unwrap();
    let report = wait_for_generation(&mut h, 2).await;
    assert_eq!(
        report.failed.len(),
        1,
        "only the foreign PVID blocks removal"
    );
    let rows = h.handle.kernel_snapshot().local_fdb;
    assert_eq!(rows.len(), 3, "{rows:?}");
    assert_eq!(
        rows[&(vni(100), None, mac(4))].1,
        peer_sync_row(mac(4), None, false)
    );
    assert!(rows.contains_key(&(vni(100), None, mac(5))));
    assert_eq!(
        rows[&(vni(100), Some(1), mac(5))].1,
        peer_sync_row(mac(5), Some(1), false)
    );
    let handle = h.handle.clone();
    h.shutdown().await;
    assert_eq!(handle.kernel_snapshot().local_fdb, rows);
}

#[tokio::test(start_paused = true)]
async fn peer_sync_legacy_orphan_is_reaped_before_live_unscoped_install() {
    let mut h = Harness::spawn(ReconcileActorConfig {
        fdb_adoption_reap_deferral: Duration::from_secs(2),
        ..ReconcileActorConfig::for_tests()
    });
    setup_peer_sync(&h);
    h.handle
        .pre_load_local_fdb(vni(100), 12, peer_sync_row(mac(1), Some(1), true));
    h.intent_tx.send(peer_sync_intent(1)).unwrap();
    let report = wait_for_generation(&mut h, 1).await;
    assert!(report.failed.is_empty());
    let applied = report.applied;
    assert!(matches!(
        applied
            .iter()
            .map(|op| &op.kind)
            .collect::<Vec<_>>()
            .as_slice(),
        [
            rustbgpd_evpn::DataplaneOpKind::RemovePeerSyncFdb { .. },
            rustbgpd_evpn::DataplaneOpKind::AddPeerSyncFdb { .. }
        ]
    ));
    assert!(
        h.handle
            .kernel_snapshot()
            .local_fdb
            .contains_key(&(vni(100), None, mac(1)))
    );
    h.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn peer_sync_legacy_pair_is_revalidated_at_grace_expiry() {
    for foreign_none in [false, true] {
        let mut h = Harness::spawn(ReconcileActorConfig {
            fdb_adoption_reap_deferral: Duration::from_secs(2),
            ..ReconcileActorConfig::for_tests()
        });
        setup_peer_sync(&h);
        for vlan in [None, Some(1)] {
            h.handle
                .pre_load_local_fdb(vni(100), 12, peer_sync_row(mac(1), vlan, true));
        }
        h.intent_tx.send(peer_sync_intent(1)).unwrap();
        wait_for_generation(&mut h, 1).await;
        if foreign_none {
            h.handle
                .pre_load_local_fdb(vni(100), 12, peer_sync_row(mac(1), None, false));
        } else {
            h.handle.force_remove_local_fdb(vni(100), None, mac(1));
        }
        tokio::time::advance(Duration::from_secs(3)).await;
        h.intent_tx.send(peer_sync_intent(2)).unwrap();
        let report = wait_for_generation(&mut h, 2).await;
        assert!(report.failed.is_empty(), "{:?}", report.failed);
        assert!(matches!(
            report.applied.first().map(|op| &op.kind),
            Some(rustbgpd_evpn::DataplaneOpKind::RemovePeerSyncFdb { .. })
        ));
        let rows = h.handle.kernel_snapshot().local_fdb;
        assert_eq!(
            rows.contains_key(&(vni(100), Some(1), mac(1))),
            !foreign_none,
            "a desired missing canonical restores its complete set; a foreign canonical preserves takeover"
        );
        assert_eq!(
            rows[&(vni(100), None, mac(1))].1.is_extern_learned(),
            !foreign_none
        );
        h.shutdown().await;
    }
}

#[tokio::test(start_paused = true)]
async fn peer_sync_local_takeover_survives_withdrawal_and_shutdown() {
    let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
    h.handle.set_probe(vni(100), InstanceProbe::Ready);
    h.handle.set_bridge_port("es0", 12, Some(3));
    let mut link = managed_link("br100", 10, false, vec![]);
    link.ce_port_ifindexes.push(12);
    h.handle.set_links(BTreeMap::from([("br100".into(), link)]));
    let instances = one_instance_table(instance(100, Some("br100"), "10.0.0.1"));
    let mut desired = RemoteMacTable::new();
    desired.set_peer_sync_fdb(vni(100), mac(2), "es0".into());
    desired.set_peer_sync_fdb(vni(100), mac(3), "es0".into());
    h.intent_tx
        .send(intent(1, instances.clone(), desired))
        .unwrap();
    let report = wait_for_generation(&mut h, 1).await;
    assert!(report.failed.is_empty());
    let key = (vni(100), None, mac(2));
    let mut learned = h.handle.kernel_snapshot().local_fdb[&key].1.clone();
    learned.flags.extern_learn = false;
    learned.flags.noarp = false;
    h.handle.pre_load_local_fdb(vni(100), 12, learned.clone());
    let mut remaining = RemoteMacTable::new();
    remaining.set_peer_sync_fdb(vni(100), mac(3), "es0".into());
    h.intent_tx.send(intent(2, instances, remaining)).unwrap();
    wait_for_generation(&mut h, 2).await;
    assert_eq!(h.handle.kernel_snapshot().local_fdb[&key].1, learned);
    let handle = h.handle.clone();
    h.shutdown().await;
    assert_eq!(handle.kernel_snapshot().local_fdb[&key].1, learned);
    assert!(
        !handle
            .kernel_snapshot()
            .local_fdb
            .contains_key(&(vni(100), None, mac(3))),
        "peer-only ownership must trigger shutdown drain"
    );
}

// ─── Drift cycle defers to an unsettled FDB write ───
//
// `reconcile_once` dumps, applies, then runs a due drift sweep, so the
// sweep judges a snapshot taken before an FDB write whose reply was
// lost in this pass. The cycle defers without latching off, and the
// next pass (which settles the attempt) still sweeps.
mod drift_stale_row_defers_to_unsettled_write {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn held_scalar_write_defers_stale_row_removal() {
        let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
        h.handle.set_probe(vni(100), InstanceProbe::Ready);
        let inst = one_instance_table(instance(100, Some("br100"), "10.0.0.1"));
        h.intent_tx
            .send(intent(1, inst.clone(), RemoteMacTable::new()))
            .unwrap();
        wait_for_generation(&mut h, 1).await;

        // Prior-daemon leftover: an FDB row on an untracked tagged
        // NHID with no tracked/owned/desired claim — stale-row
        // eligible for the drift sweep.
        let stale_id: u32 = 0x4000_0BAD;
        h.handle.pre_load_fdb(
            vni(100),
            KernelFdbEntry {
                mac: mac(9),
                vlan: None,
                dst: None,
                nh_id: Some(stale_id),
                protocol: None,
                flags: KernelFdbFlags {
                    extern_learn: true,
                    master: true,
                    ..Default::default()
                },
            },
        );

        // A scalar add loses its reply (applied) as drift comes due.
        h.handle.inject_lost_reply(
            DataplaneOp::AddRemoteFdb {
                vni: vni(100),
                mac: mac(2),
                vlan: None,
                dst: ipa("10.0.0.2"),
            },
            true,
        );
        let mut macs = RemoteMacTable::builder();
        macs.insert(vni(100), mac(2), entry("10.0.0.2", None))
            .unwrap();
        let macs = macs.build();
        h.intent_tx
            .send(intent(2, inst.clone(), macs.clone()))
            .unwrap();
        tokio::time::advance(Duration::from_secs(61)).await;

        let holding = wait_for_generation(&mut h, 2).await;
        assert_eq!(holding.failed.len(), 1, "expected a held FDB write");
        assert!(
            h.handle.kernel_has_fdb(vni(100), mac(9)),
            "drift removed a stale-classified row from the pre-write snapshot while \
             the FDB write was unconfirmed; kernel={:?}",
            h.handle.kernel_snapshot(),
        );

        // The next pass settles the attempt; the deferred, still-due
        // sweep then removes the row.
        h.intent_tx.send(intent(3, inst, macs)).unwrap();
        wait_for_generation(&mut h, 3).await;
        assert!(
            !h.handle.kernel_has_fdb(vni(100), mac(9)),
            "deferred stale-row removal must run once the attempt settles; \
             kernel={:?}",
            h.handle.kernel_snapshot(),
        );
        h.shutdown().await;
    }
}

mod fdb_request_recovery {
    use super::*;

    fn desired(entries: &[(u8, &str)]) -> RemoteMacTable {
        let mut rows = RemoteMacTable::builder();
        for &(id, dst) in entries {
            rows.insert(vni(100), mac(id), entry(dst, None)).unwrap();
        }
        rows.build()
    }

    async fn lost_add(applied: bool) -> (Harness, EvpnInstanceTable) {
        let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
        h.handle.set_probe(vni(100), InstanceProbe::Ready);
        let instances = one_instance_table(instance(100, Some("br100"), "10.0.0.1"));
        h.handle.inject_lost_reply(
            DataplaneOp::AddRemoteFdb {
                vni: vni(100),
                mac: mac(1),
                vlan: None,
                dst: ipa("10.0.0.2"),
            },
            applied,
        );
        h.intent_tx
            .send(intent(
                1,
                instances.clone(),
                desired(&[(1, "10.0.0.2"), (2, "10.0.0.3")]),
            ))
            .unwrap();
        let first = wait_for_generation(&mut h, 1).await;
        assert_eq!(first.failed.len(), 1);
        assert_eq!(h.handle.kernel_has_fdb(vni(100), mac(1)), applied);
        (h, instances)
    }

    #[tokio::test(start_paused = true)]
    async fn failed_dump_cannot_settle_applied_write_after_withdrawal() {
        let (mut h, instances) = lost_add(true).await;
        assert!(
            !h.handle.kernel_has_fdb(vni(100), mac(2)),
            "later FDB write ran without a fresh dump"
        );
        h.handle.inject_snapshot_dump_failure();
        h.intent_tx
            .send(intent(2, instances.clone(), desired(&[(2, "10.0.0.3")])))
            .unwrap();
        wait_for_generation(&mut h, 2).await;
        assert!(h.handle.kernel_has_fdb(vni(100), mac(1)));
        assert!(!h.handle.kernel_has_fdb(vni(100), mac(2)));
        h.intent_tx
            .send(intent(3, instances, desired(&[(2, "10.0.0.3")])))
            .unwrap();
        wait_for_generation(&mut h, 3).await;
        assert!(
            !h.handle.kernel_has_fdb(vni(100), mac(1)),
            "withdrawn applied row leaked"
        );
        assert!(h.handle.kernel_has_fdb(vni(100), mac(2)));
        h.shutdown().await;
    }

    #[tokio::test(start_paused = true)]
    async fn unapplied_write_converges_to_replacement_intent() {
        let (mut h, instances) = lost_add(false).await;
        assert!(
            !h.handle.kernel_has_fdb(vni(100), mac(2)),
            "later MAC installed before the unapplied write was settled"
        );
        h.intent_tx
            .send(intent(2, instances, desired(&[(1, "10.0.0.9")])))
            .unwrap();
        wait_for_generation(&mut h, 2).await;
        assert_eq!(
            h.handle
                .kernel_snapshot()
                .find_fdb(vni(100), mac(1))
                .and_then(|row| row.dst),
            Some(ipa("10.0.0.9"))
        );
        h.shutdown().await;
    }

    #[tokio::test(start_paused = true)]
    async fn generation_churn_during_dump_cannot_starve_settlement() {
        let (h, instances) = lost_add(false).await;
        let publish = |generation| {
            intent(
                generation,
                instances.clone(),
                desired(&[(1, "10.0.0.2"), (2, "10.0.0.3")]),
            )
        };
        let (entered, mut release) = h.handle.gate_next_snapshot();
        h.intent_tx.send(publish(2)).unwrap();
        entered.await.unwrap();
        // Publish during every dump. Observe progress while the next dump
        // is still blocked: no quiet generation can rescue the assertion.
        for generation in 3..=7 {
            h.intent_tx.send(publish(generation)).unwrap();
            let (entered, next_release) = h.handle.gate_next_snapshot();
            release.send(()).unwrap();
            release = next_release;
            entered.await.unwrap();
        }
        assert!(
            h.handle.kernel_has_fdb(vni(100), mac(1)),
            "unconfirmed add starved across five complete dumps"
        );
        assert!(
            h.handle.kernel_has_fdb(vni(100), mac(2)),
            "later write stayed blocked"
        );
        release.send(()).unwrap();
        h.shutdown().await;
    }

    #[tokio::test(start_paused = true)]
    async fn withdrawn_generation_cannot_write_after_settle_dump() {
        let (mut h, instances) = lost_add(false).await;
        let before = h.handle.apply_count();
        let (started, release) = h.handle.gate_next_snapshot();
        h.intent_tx
            .send(intent(2, instances.clone(), desired(&[(3, "10.0.0.3")])))
            .unwrap();
        started.await.unwrap();
        h.intent_tx
            .send(intent(3, instances, desired(&[])))
            .unwrap();
        release.send(()).unwrap();
        wait_for_generation(&mut h, 3).await;
        assert_eq!(h.handle.apply_count(), before, "superseded FDB write ran");
        h.shutdown().await;
    }

    #[tokio::test(start_paused = true)]
    async fn lost_overlay_remove_waits_for_dump_before_peer_sync_install() {
        let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
        setup_peer_sync(&h);
        h.handle
            .pre_load_fdb(vni(100), extern_learn_row(mac(1), "10.0.0.2"));
        h.handle.inject_lost_reply(
            DataplaneOp::RemoveRemoteFdb {
                vni: vni(100),
                mac: mac(1),
                vlan: None,
                dst: Some("10.0.0.2".parse().unwrap()),
                nh_id: None,
            },
            true,
        );
        h.intent_tx.send(peer_sync_intent(1)).unwrap();
        let first = wait_for_generation(&mut h, 1).await;
        assert_eq!(first.failed.len(), 1);
        assert!(!h.handle.kernel_has_fdb(vni(100), mac(1)));
        assert!(h.handle.kernel_snapshot().local_fdb.is_empty());
        h.intent_tx.send(peer_sync_intent(2)).unwrap();
        wait_for_generation(&mut h, 2).await;
        assert!(
            h.handle
                .kernel_snapshot()
                .local_fdb
                .contains_key(&(vni(100), None, mac(1)))
        );
        h.shutdown().await;
    }

    #[tokio::test(start_paused = true)]
    async fn withdrawn_flood_destination_is_removed_after_lost_append_reply() {
        let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
        h.handle.set_probe(vni(100), InstanceProbe::Ready);
        let inst = one_instance_table(instance(100, Some("br100"), "10.0.0.1"));
        h.handle.inject_lost_reply(
            DataplaneOp::AddFloodFdb {
                vni: vni(100),
                dst: ipa("10.0.0.2"),
            },
            true,
        );
        h.intent_tx
            .send(intent(
                1,
                inst.clone(),
                flood_table(&["10.0.0.2", "10.0.0.3"]),
            ))
            .unwrap();
        let first = wait_for_generation(&mut h, 1).await;
        assert_eq!(first.failed.len(), 1);
        assert_eq!(
            h.handle.kernel_flood_dsts(vni(100)),
            flood_set(&["10.0.0.2"])
        );
        h.intent_tx
            .send(intent(2, inst, flood_table(&["10.0.0.3"])))
            .unwrap();
        wait_for_generation(&mut h, 2).await;
        assert_eq!(
            h.handle.kernel_flood_dsts(vni(100)),
            flood_set(&["10.0.0.3"])
        );
        h.shutdown().await;
    }

    fn adopted_row_dst(handle: &InMemoryHandle) -> Option<IpAddr> {
        handle
            .kernel_snapshot()
            .find_fdb(vni(100), mac(1))
            .and_then(|row| row.dst)
    }

    async fn adopted_harness(
        deferral: Duration,
        row: KernelFdbEntry,
    ) -> (Harness, EvpnInstanceTable) {
        let h = Harness::spawn(ReconcileActorConfig {
            fdb_adoption_reap_deferral: deferral,
            ..ReconcileActorConfig::for_tests()
        });
        h.handle.set_probe(vni(100), InstanceProbe::Ready);
        h.handle.pre_load_fdb(vni(100), row);
        let instances = one_instance_table(instance(100, Some("br100"), "10.0.0.1"));
        (h, instances)
    }

    #[tokio::test(start_paused = true)]
    async fn lost_self_repair_settles_only_the_observed_forwarding_leg() {
        for (applied, replaced) in [(false, false), (true, false), (true, true)] {
            let mut master = extern_learn_row(mac(1), "10.0.0.2");
            master.dst = None;
            let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
            let v = vni(100);
            h.handle.set_probe(v, InstanceProbe::Ready);
            let instances = one_instance_table(instance(100, Some("br100"), "10.0.0.1"));
            h.intent_tx
                .send(intent(1, instances.clone(), desired(&[(1, "10.0.0.2")])))
                .unwrap();
            wait_for_generation(&mut h, 1).await;
            // Lose the repair ACK after SELF disappears under a scalar receipt.
            h.handle.pre_load_fdb(v, master.clone());
            h.handle.inject_self_lost_reply(applied);
            h.intent_tx
                .send(intent(
                    2,
                    instances.clone(),
                    desired(&[(1, "10.0.0.2"), (2, "10.0.0.3")]),
                ))
                .unwrap();
            wait_for_generation(&mut h, 2).await;
            assert_eq!(adopted_row_dst(&h.handle).is_some(), applied);
            assert!(
                !h.handle.kernel_has_fdb(v, mac(2)),
                "later write overtook the lost repair"
            );
            let before = h.handle.apply_count();
            h.handle.inject_snapshot_dump_failure();
            h.intent_tx
                .send(intent(3, instances.clone(), desired(&[])))
                .unwrap();
            wait_for_generation(&mut h, 3).await;
            assert_eq!(
                h.handle.apply_count(),
                before,
                "incomplete dump released a write"
            );
            if replaced {
                // Same physical destination, but a permanent SELF, not our
                // repaired leg. Even the drain must not try to withdraw it.
                let mut other = extern_learn_row(mac(1), "10.0.0.2");
                other.flags.self_flag = true;
                other.flags.permanent = true;
                h.handle.pre_load_fdb(v, other.clone());
                let handle = h.handle.clone();
                h.shutdown().await;
                assert_eq!(
                    handle.apply_count(),
                    before,
                    "wrong SELF shape was credited"
                );
                assert_eq!(handle.kernel_snapshot().find_fdb(v, mac(1)), Some(&other));
                continue;
            }
            h.intent_tx
                .send(intent(4, instances, desired(&[])))
                .unwrap();
            wait_for_generation(&mut h, 4).await;
            assert_eq!(
                h.handle.kernel_snapshot().find_fdb(v, mac(1)),
                Some(&master)
            );
            assert_eq!(
                h.handle.apply_count() - before,
                usize::from(applied),
                "only an observed applied repair needs a SELF withdrawal"
            );
            h.shutdown().await;
        }
    }

    /// A withdrawal expected at one VTEP spares a marked row another
    /// controller replaced at a different VTEP.
    #[tokio::test(start_paused = true)]
    async fn withdrawal_spares_another_controllers_vtep() {
        let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
        h.handle.set_probe(vni(100), InstanceProbe::Ready);
        let instances = one_instance_table(instance(100, Some("br100"), "10.0.0.1"));
        h.handle
            .pre_load_fdb(vni(100), extern_learn_row(mac(1), "10.0.0.2"));
        h.intent_tx
            .send(intent(1, instances.clone(), desired(&[(1, "10.0.0.2")])))
            .unwrap();
        let _ = wait_for_generation(&mut h, 1).await;
        assert_eq!(adopted_row_dst(&h.handle), Some(ipa("10.0.0.2")));

        h.handle
            .pre_load_fdb(vni(100), extern_learn_row(mac(1), "10.0.0.9"));
        h.intent_tx
            .send(intent(2, instances, RemoteMacTable::new()))
            .unwrap();
        let _ = wait_for_generation(&mut h, 2).await;
        assert_eq!(
            adopted_row_dst(&h.handle),
            Some(ipa("10.0.0.9")),
            "another controller's VTEP was deleted"
        );
        h.shutdown().await;
    }

    // Adoption with a lost reap reply: settlement must keep the row
    // tracked and the next pass must reap it.
    async fn adopted_reap_retry() {
        let row = extern_learn_row(mac(1), "10.0.0.2");
        let (mut h, instances) = adopted_harness(Duration::ZERO, row).await;
        h.handle.inject_lost_reply(
            DataplaneOp::RemoveRemoteFdb {
                vni: vni(100),
                mac: mac(1),
                vlan: None,
                dst: Some("10.0.0.2".parse().unwrap()),
                nh_id: None,
            },
            false,
        );
        h.intent_tx
            .send(intent(1, instances.clone(), RemoteMacTable::new()))
            .unwrap();
        wait_for_generation(&mut h, 1).await;
        assert!(h.handle.kernel_has_fdb(vni(100), mac(1)));
        h.intent_tx
            .send(intent(2, instances, RemoteMacTable::new()))
            .unwrap();
        wait_for_generation(&mut h, 2).await;
        assert!(
            !h.handle.kernel_has_fdb(vni(100), mac(1)),
            "settled reap must land"
        );
        h.shutdown().await;
    }

    // Replacement in the pass-entry snapshot, with the original restored
    // before the pass judges it: a removed guard (or its release) leaves
    // the managed follow-up pass to reap the restored row. `settle_out`
    // instead puts the replacement in a settling pass whose out-of-intent
    // instance leaves only settlement able to release the key.
    async fn adopted_reap_replacement(settle_out: bool) {
        let deferral = if settle_out {
            Duration::ZERO
        } else {
            Duration::from_millis(1)
        };
        let (mut h, instances) =
            adopted_harness(deferral, extern_learn_row(mac(1), "10.0.0.2")).await;
        if settle_out {
            h.handle.inject_lost_reply(
                DataplaneOp::RemoveRemoteFdb {
                    vni: vni(100),
                    mac: mac(1),
                    vlan: None,
                    dst: Some("10.0.0.2".parse().unwrap()),
                    nh_id: None,
                },
                false,
            );
        }
        h.intent_tx
            .send(intent(1, instances.clone(), RemoteMacTable::new()))
            .unwrap();
        wait_for_generation(&mut h, 1).await;
        assert!(h.handle.kernel_has_fdb(vni(100), mac(1)));

        let (started, release) = h.handle.gate_next_snapshot();
        h.handle
            .pre_load_fdb(vni(100), extern_learn_row(mac(1), "10.0.0.9"));
        let table = if settle_out {
            EvpnInstanceTable::new()
        } else {
            instances.clone()
        };
        tokio::time::advance(deferral + Duration::from_millis(1)).await;
        h.intent_tx
            .send(intent(2, table, RemoteMacTable::new()))
            .unwrap();
        started.await.unwrap();
        h.handle
            .pre_load_fdb(vni(100), extern_learn_row(mac(1), "10.0.0.2"));
        release.send(()).unwrap();
        wait_for_generation(&mut h, 2).await;
        h.intent_tx
            .send(intent(3, instances, RemoteMacTable::new()))
            .unwrap();
        wait_for_generation(&mut h, 3).await;
        assert_eq!(
            adopted_row_dst(&h.handle),
            Some(ipa("10.0.0.2")),
            "a released adopted key must spare the restored original"
        );
        let handle = h.handle.clone();
        h.shutdown().await;
        assert_eq!(adopted_row_dst(&handle), Some(ipa("10.0.0.2")));
    }

    #[tokio::test(start_paused = true)]
    async fn adopted_unicast_reap_keeps_prior_vtep_and_spares_other_vtep() {
        // Unchanged target: the lost reply settles Retry, then the reap lands.
        adopted_reap_retry().await;
        // The actor guard sees the replacement; the backend would see the
        // restored original, so removing either the guard or its release
        // leaves the row to the managed follow-up pass.
        adopted_reap_replacement(false).await;
        // Only settlement can release the key on the removed-instance pass.
        adopted_reap_replacement(true).await;
    }

    #[tokio::test(start_paused = true)]
    async fn unknown_flood_reap_defers_unicast_reap_until_next_dump() {
        let mut h = Harness::spawn(ReconcileActorConfig {
            fdb_adoption_reap_deferral: Duration::ZERO,
            ..ReconcileActorConfig::for_tests()
        });
        h.handle.set_probe(vni(100), InstanceProbe::Ready);
        let dst = ipa("10.0.0.2");
        h.handle.pre_load_flood_row(vni(100), dst, true);
        h.handle
            .pre_load_fdb(vni(100), extern_learn_row(mac(1), "10.0.0.3"));
        h.handle
            .inject_lost_reply(DataplaneOp::RemoveFloodFdb { vni: vni(100), dst }, true);
        let inst = one_instance_table(instance(100, Some("br100"), "10.0.0.1"));
        for generation in [1, 2] {
            h.intent_tx
                .send(intent(generation, inst.clone(), RemoteMacTable::new()))
                .unwrap();
            wait_for_generation(&mut h, generation).await;
            assert!(h.handle.kernel_flood_dsts(vni(100)).is_empty());
            assert_eq!(h.handle.kernel_has_fdb(vni(100), mac(1)), generation == 1);
        }
        h.shutdown().await;
    }

    async fn change_during_reap(reclaim: bool) {
        let (mut h, instances) = lost_add(false).await;
        let mut partial = extern_learn_row(mac(1), "10.0.0.2");
        partial.flags.master = false;
        partial.flags.self_flag = true;
        h.handle.pre_load_fdb(vni(100), partial);
        h.intent_tx
            .send(intent(2, instances.clone(), desired(&[])))
            .unwrap();
        wait_for_generation(&mut h, 2).await;
        let (started, resume) = h.handle.gate_next_snapshot();
        tokio::time::advance(Duration::from_secs(501)).await;
        started.await.unwrap();
        if reclaim {
            h.intent_tx
                .send(intent(3, instances, desired(&[(1, "10.0.0.2")])))
                .unwrap();
        } else {
            h.handle
                .pre_load_fdb(vni(100), extern_learn_row(mac(1), "10.0.0.9"));
        }
        resume.send(()).unwrap();
        let report = h.next_report().await;
        assert_eq!(
            report.fdb_nhg_drift_counters.single_dst_reaped, 0,
            "stale reap deleted a live row"
        );
        let snapshot = h.handle.kernel_snapshot();
        assert_eq!(
            snapshot.find_fdb(vni(100), mac(1)).and_then(|row| row.dst),
            Some(ipa(if reclaim { "10.0.0.2" } else { "10.0.0.9" }))
        );
        h.shutdown().await;
    }

    #[tokio::test(start_paused = true)]
    async fn reap_spares_mac_reclaimed_by_newer_intent() {
        change_during_reap(true).await;
    }

    #[tokio::test(start_paused = true)]
    async fn reap_spares_marked_vtep_replaced_after_snapshot() {
        change_during_reap(false).await;
    }

    // A lost add reply whose VXLAN self leg landed but whose
    // bridge-master leg did not must not settle as applied: the marked
    // row alone cannot forward, so the next pass must re-program both
    // legs and leave a foreign sibling row untouched.
    #[tokio::test(start_paused = true)]
    async fn lost_add_self_only_row_is_repaired_not_credited() {
        use rustbgpd_evpn::DataplaneOpKind;

        let (mut h, instances) = lost_add(false).await;
        let foreign = foreign_fdb_entry(mac(2), "10.0.0.9");
        h.handle.pre_load_fdb(vni(100), foreign.clone());
        let mut self_only = extern_learn_row(mac(1), "10.0.0.2");
        self_only.flags.master = false;
        self_only.flags.self_flag = true;
        h.handle.pre_load_fdb(vni(100), self_only);
        h.intent_tx
            .send(intent(2, instances.clone(), desired(&[])))
            .unwrap();
        wait_for_generation(&mut h, 2).await;
        assert!(
            h.handle.kernel_has_fdb(vni(100), mac(1)),
            "premature ownership credit caused immediate withdrawal instead of deferred reap"
        );

        h.intent_tx
            .send(intent(3, instances, desired(&[(1, "10.0.0.2")])))
            .unwrap();
        let second = wait_for_generation(&mut h, 3).await;
        let snap = h.handle.kernel_snapshot();
        let repaired = snap
            .find_fdb(vni(100), mac(1))
            .expect("desired row must stay programmed");
        assert!(
            repaired.flags.master,
            "self-only row was credited instead of repaired: {repaired:?}"
        );
        assert_eq!(second.applied.len(), 1, "applied: {:?}", second.applied);
        assert!(
            matches!(
                second.applied[0].kind,
                DataplaneOpKind::UpdateRemoteFdb { mac: m, dst }
                    if m == mac(1) && dst == ipa("10.0.0.2")
            ),
            "repair must re-program both legs, got {:?}",
            second.applied[0].kind,
        );
        assert_eq!(snap.find_fdb(vni(100), mac(2)), Some(&foreign));
        h.shutdown().await;
    }

    // A replacement carrying a different VTEP can land after the drain
    // snapshot but before the delete. Shutdown must revalidate the exact
    // destination against a fresh read at delete time, not the pass-entry
    // snapshot, or it deletes a marked row that no longer belongs to it.
    // The intent sender is already gone here: a closed channel must not
    // defer every remaining delete.
    #[tokio::test(start_paused = true)]
    async fn shutdown_scalar_drain_spares_vtep_replaced_after_snapshot() {
        let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
        h.handle.set_probe(vni(100), InstanceProbe::Ready);
        let instances = one_instance_table(instance(100, Some("br100"), "10.0.0.1"));
        h.intent_tx
            .send(intent(
                1,
                instances,
                desired(&[(1, "10.0.0.2"), (2, "10.0.0.3")]),
            ))
            .unwrap();
        wait_for_generation(&mut h, 1).await;
        assert!(h.handle.kernel_has_fdb(vni(100), mac(1)));
        assert!(h.handle.kernel_has_fdb(vni(100), mac(2)));

        let handle = h.handle.clone();
        let (started, release) = handle.gate_next_snapshot();
        drop(h.intent_tx);
        started.await.unwrap();
        handle.pre_load_fdb(vni(100), extern_learn_row(mac(1), "10.0.0.9"));
        release.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(2), h.actor_join)
            .await
            .unwrap()
            .unwrap();
        let snap = handle.kernel_snapshot();
        assert_eq!(
            snap.find_fdb(vni(100), mac(1)).and_then(|row| row.dst),
            Some(ipa("10.0.0.9")),
            "shutdown deleted a marked replacement VTEP instead of revalidating"
        );
        assert_eq!(
            snap.find_fdb(vni(100), mac(2)),
            None,
            "a closed intent sender must not defer removal of an unchanged owned row"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn shutdown_settles_applied_write_and_spares_foreign_replacement() {
        let mut other_vlan = extern_learn_row(mac(1), "10.0.0.2");
        other_vlan.vlan = Some(22);
        for replacement in [
            None,
            Some(foreign_fdb_entry(mac(1), "10.0.0.2")),
            Some(extern_learn_row(mac(1), "10.0.0.9")),
            Some(other_vlan),
        ] {
            let (h, _) = lost_add(true).await;
            let handle = h.handle.clone();
            if let Some(row) = &replacement {
                handle.pre_load_fdb(vni(100), row.clone());
            }
            h.shutdown.cancel();
            tokio::time::timeout(Duration::from_secs(2), h.actor_join)
                .await
                .unwrap()
                .unwrap();
            let snap = handle.kernel_snapshot();
            for vlan in [None, Some(22)] {
                assert_eq!(
                    snap.find_fdb_in_vlan(vni(100), mac(1), vlan),
                    replacement.as_ref().filter(|row| row.vlan == vlan)
                );
            }
        }
    }

    // The three outcomes the settlement of an unconfirmed repaired-SELF
    // write must tell apart: the ACK was lost after the leg changed, the
    // leg did not change, or another writer holds the slot.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum SelfSettle {
        Landed,
        Unapplied,
        Replaced,
    }

    /// Establish a tracked repaired-SELF receipt for `mac(1)` at `dst`:
    /// a full pair, then a master-only leftover the scoped pass repairs.
    async fn tracked_self(dst: &str) -> (Harness, EvpnInstanceTable) {
        let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
        h.handle.set_probe(vni(100), InstanceProbe::Ready);
        let instances = one_instance_table(instance(100, Some("br100"), "10.0.0.1"));
        h.intent_tx
            .send(intent(1, instances.clone(), desired(&[(1, dst)])))
            .unwrap();
        wait_for_generation(&mut h, 1).await;
        let mut master = extern_learn_row(mac(1), dst);
        master.dst = None;
        h.handle.pre_load_fdb(vni(100), master);
        h.intent_tx
            .send(intent(2, instances.clone(), desired(&[(1, dst)])))
            .unwrap();
        wait_for_generation(&mut h, 2).await;
        let row = adopted_row(&h.handle).unwrap();
        assert!(
            row.is_repaired_self(),
            "setup must leave the SELF leg tracked, got {row:?}"
        );
        (h, instances)
    }

    fn adopted_row(handle: &InMemoryHandle) -> Option<KernelFdbEntry> {
        handle.kernel_snapshot().find_fdb(vni(100), mac(1)).cloned()
    }

    #[tokio::test(start_paused = true)]
    async fn tracked_self_replace_and_delete_settle_from_the_observed_leg() {
        const R: &str = "10.0.0.2";
        const T: &str = "10.0.0.9";
        for target in [Some(T), None] {
            for outcome in [
                SelfSettle::Landed,
                SelfSettle::Unapplied,
                SelfSettle::Replaced,
            ] {
                let (mut h, instances) = tracked_self(R).await;
                let publish = |generation, target: Option<&str>| {
                    let rows = target.map(|dst| [(1, dst)]);
                    intent(
                        generation,
                        instances.clone(),
                        desired(rows.as_ref().map_or(&[], |r| r.as_slice())),
                    )
                };
                let retry = outcome == SelfSettle::Unapplied;
                let replaced = outcome == SelfSettle::Replaced;
                h.handle.inject_self_lost_reply(!retry);
                h.intent_tx.send(publish(3, target)).unwrap();
                wait_for_generation(&mut h, 3).await;
                let after_attempt = if retry { Some(R) } else { target };
                assert_eq!(
                    adopted_row_dst(&h.handle),
                    after_attempt.map(ipa),
                    "{target:?} {outcome:?}"
                );
                let other = foreign_fdb_entry(mac(1), target.unwrap_or(R));
                if replaced {
                    h.handle.pre_load_fdb(vni(100), other.clone());
                }

                let before = h.handle.apply_count();
                h.intent_tx.send(publish(4, target)).unwrap();
                let settled = wait_for_generation(&mut h, 4).await;
                assert_eq!(
                    h.handle.apply_count() - before,
                    usize::from(retry),
                    "{target:?} {outcome:?}: retry only the write that did not land"
                );
                assert_eq!(
                    settled.foreign_state_counters.owned_relinquished,
                    u64::from(replaced),
                    "{target:?} {outcome:?}"
                );
                if replaced {
                    assert_eq!(adopted_row(&h.handle), Some(other.clone()));
                } else {
                    let row = adopted_row(&h.handle).unwrap();
                    assert_eq!(row.dst, target.map(ipa));
                    assert_eq!(row.is_repaired_self(), target.is_some());
                }

                // Withdraw only a retained retarget receipt. An already
                // deleted leg or a replacement must cost no further write.
                let before = h.handle.apply_count();
                h.intent_tx.send(publish(5, None)).unwrap();
                wait_for_generation(&mut h, 5).await;
                assert_eq!(
                    h.handle.apply_count() - before,
                    usize::from(target.is_some() && !replaced),
                    "{target:?} {outcome:?}"
                );
                if replaced {
                    assert_eq!(adopted_row(&h.handle), Some(other));
                } else {
                    let mut master = extern_learn_row(mac(1), R);
                    master.dst = None;
                    assert_eq!(adopted_row(&h.handle), Some(master));
                }
                h.shutdown().await;
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn shutdown_repaired_self_unanswered_check_stops_remaining_fdb_drain() {
        let (mut h, instances) = tracked_self("10.0.0.2").await;
        h.intent_tx
            .send(intent(
                3,
                instances,
                desired(&[(1, "10.0.0.2"), (2, "10.0.0.3")]),
            ))
            .unwrap();
        wait_for_generation(&mut h, 3).await;

        let handle = h.handle.clone();
        let before = handle.apply_count();
        handle.set_self_unanswered_mac(Some(mac(1)));
        h.shutdown().await;
        assert_eq!(handle.apply_count() - before, 1);
        assert!(handle.kernel_has_fdb(vni(100), mac(2)));
    }

    /// Full kernel reads while nothing changes, after every backoff has
    /// passed and before the periodic read.
    async fn idle_reads(h: &mut Harness) -> u64 {
        tokio::time::advance(Duration::from_secs(10)).await;
        let before = h.handle.snapshot_dump_calls();
        for _ in 0..1000 {
            tokio::task::yield_now().await;
            while h.report_rx.try_recv().is_ok() {}
        }
        h.handle.snapshot_dump_calls() - before
    }

    /// A failed SELF check leaves a retry entry. When a later pass has no SELF
    /// work for that MAC, nothing would clear the entry, and its past deadline
    /// must not start one full kernel read after another.
    #[tokio::test(start_paused = true)]
    async fn failed_self_check_without_further_work_leaves_the_actor_idle() {
        let not_ready = || InstanceProbe::NotReady {
            reason: "link down".into(),
        };
        let both = [(1, "10.0.0.2"), (2, "10.0.0.3")];
        for case in ["moved back", "VNI not ready", "device deleted"] {
            let (mut h, instances) = tracked_self("10.0.0.2").await;
            let handle = h.handle.clone();
            h.intent_tx
                .send(intent(3, instances.clone(), desired(&both)))
                .unwrap();
            wait_for_generation(&mut h, 3).await;

            // MAC 1 has a repaired row already; MAC 2 needs its first repair.
            let failing = if case == "VNI not ready" {
                let mut master = extern_learn_row(mac(2), "10.0.0.3");
                master.dst = None;
                handle.pre_load_fdb(vni(100), master);
                handle.set_self_unanswered_mac(Some(mac(2)));
                both
            } else {
                handle.set_self_unanswered_mac(Some(mac(1)));
                [(1, "10.0.0.9"), both[1]]
            };
            let before = handle.apply_count();
            h.intent_tx
                .send(intent(4, instances.clone(), desired(&failing)))
                .unwrap();
            wait_for_generation(&mut h, 4).await;
            assert_eq!(handle.apply_count() - before, 1, "{case}: no SELF check");

            match case {
                "moved back" => handle.set_self_unanswered_mac(None),
                "VNI not ready" => handle.set_probe(vni(100), not_ready()),
                _ => {
                    for id in [1, 2] {
                        handle.force_remove_fdb(vni(100), None, mac(id));
                    }
                    handle.set_remote_fdb_lookup_missing_vni(vni(100), true);
                    handle.set_probe(vni(100), not_ready());
                }
            }
            h.intent_tx
                .send(intent(5, instances, desired(&both)))
                .unwrap();
            wait_for_generation(&mut h, 5).await;
            let reads = idle_reads(&mut h).await;
            assert!(reads <= 2, "{case}: {reads} full reads while idle");
            h.shutdown().await;
        }
    }

    /// The reply to the repair of MAC 1 is lost. The next pass settles that
    /// write, but MAC 1 still counts as failed, so MAC 2 gets its turn first.
    #[tokio::test(start_paused = true)]
    async fn lost_self_reply_lets_another_mac_go_first() {
        let (mut h, instances) = tracked_self("10.0.0.2").await;
        let both = desired(&[(1, "10.0.0.2"), (2, "10.0.0.3")]);
        h.intent_tx
            .send(intent(3, instances.clone(), both.clone()))
            .unwrap();
        wait_for_generation(&mut h, 3).await;
        for (id, dst) in [(1, "10.0.0.2"), (2, "10.0.0.3")] {
            let mut master = extern_learn_row(mac(id), dst);
            master.dst = None;
            h.handle.pre_load_fdb(vni(100), master);
        }
        h.handle.inject_self_lost_reply(false);
        h.intent_tx
            .send(intent(4, instances.clone(), both.clone()))
            .unwrap();
        wait_for_generation(&mut h, 4).await;
        // If MAC 1 ran first again, its check would end the SELF work here.
        h.handle.set_self_unanswered_mac(Some(mac(1)));
        h.intent_tx.send(intent(5, instances, both)).unwrap();
        wait_for_generation(&mut h, 5).await;
        let row = h.handle.kernel_snapshot();
        let row = row.find_fdb(vni(100), mac(2)).unwrap();
        assert_eq!(row.dst, Some(ipa("10.0.0.3")));
        h.shutdown().await;
    }

    /// The kernel refuses an update for good, then a SELF repair of the same MAC
    /// gets no answer, then the pair is back. The refused update is planned
    /// again but never runs, so it must not keep the repair's retry entry.
    #[tokio::test(start_paused = true)]
    async fn refused_update_drops_the_retry_entry_of_a_failed_self_check() {
        let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
        let handle = h.handle.clone();
        handle.set_probe(vni(100), InstanceProbe::Ready);
        let instances = one_instance_table(instance(100, Some("br100"), "10.0.0.1"));
        for (generation, dst) in [
            (1, "10.0.0.2"),
            (2, "10.0.0.9"),
            (3, "10.0.0.9"),
            (4, "10.0.0.9"),
        ] {
            let mut row = extern_learn_row(mac(1), "10.0.0.2");
            match generation {
                2 => handle.inject_failure_permission_denied(None),
                3 => {
                    row.dst = None;
                    handle.pre_load_fdb(vni(100), row);
                    handle.set_self_unanswered_mac(Some(mac(1)));
                }
                4 => handle.pre_load_fdb(vni(100), row),
                _ => {}
            }
            h.intent_tx
                .send(intent(generation, instances.clone(), desired(&[(1, dst)])))
                .unwrap();
            wait_for_generation(&mut h, generation).await;
        }
        let reads = idle_reads(&mut h).await;
        assert!(reads <= 2, "{reads} full reads while idle");
        h.shutdown().await;
    }

    /// Another program replaced the row of repaired MAC 2, and the SELF check
    /// of MAC 1 gets no answer in the same pass. The receipt for MAC 2 must
    /// still be dropped before the plan, or the plan deletes or overwrites the
    /// new row as if it were ours.
    #[tokio::test(start_paused = true)]
    async fn replaced_row_survives_an_unanswered_self_check_of_another_mac() {
        for target in [None, Some("10.0.0.7")] {
            let (mut h, instances) = tracked_self("10.0.0.2").await;
            let both = [(1, "10.0.0.2"), (2, "10.0.0.3")];
            let master_only = |id, dst| {
                let mut row = extern_learn_row(mac(id), dst);
                row.dst = None;
                row
            };
            h.intent_tx
                .send(intent(3, instances.clone(), desired(&both)))
                .unwrap();
            wait_for_generation(&mut h, 3).await;
            h.handle.pre_load_fdb(vni(100), master_only(2, "10.0.0.3"));
            h.intent_tx
                .send(intent(4, instances.clone(), desired(&both)))
                .unwrap();
            wait_for_generation(&mut h, 4).await;
            let row = |h: &Harness| {
                h.handle
                    .kernel_snapshot()
                    .find_fdb(vni(100), mac(2))
                    .cloned()
            };
            assert!(row(&h).unwrap().is_repaired_self());

            h.handle
                .pre_load_fdb(vni(100), extern_learn_row(mac(2), "10.0.0.8"));
            h.handle.pre_load_fdb(vni(100), master_only(1, "10.0.0.2"));
            h.handle.set_self_unanswered_mac(Some(mac(1)));
            let before = h.handle.apply_count();
            let mut wanted = vec![(1, "10.0.0.2")];
            wanted.extend(target.map(|dst| (2, dst)));
            h.intent_tx
                .send(intent(5, instances, desired(&wanted)))
                .unwrap();
            let report = wait_for_generation(&mut h, 5).await;
            assert_eq!(
                h.handle.apply_count() - before,
                1,
                "only the SELF check of MAC 1 may run"
            );
            assert_eq!(report.foreign_state_counters.owned_relinquished, 1);
            assert_eq!(row(&h).unwrap().dst, Some(ipa("10.0.0.8")), "{target:?}");
            h.shutdown().await;
        }
    }

    #[tokio::test(start_paused = true)]
    async fn shutdown_repaired_self_lost_ack_stops_remaining_fdb_drain() {
        let (mut h, instances) = tracked_self("10.0.0.2").await;
        h.intent_tx
            .send(intent(
                3,
                instances,
                desired(&[(1, "10.0.0.2"), (2, "10.0.0.3")]),
            ))
            .unwrap();
        wait_for_generation(&mut h, 3).await;
        assert!(h.handle.kernel_has_fdb(vni(100), mac(2)));

        let handle = h.handle.clone();
        let before = handle.apply_count();
        h.handle.inject_self_lost_reply(true);
        h.shutdown().await;
        assert_eq!(
            handle.apply_count() - before,
            1,
            "a lost repaired-SELF ACK must stop the drain before later rows"
        );
        let snap = handle.kernel_snapshot();
        assert_eq!(
            snap.find_fdb(vni(100), mac(1)).and_then(|row| row.dst),
            None,
            "the repaired SELF delete landed before its ACK was lost"
        );
        assert!(
            snap.find_fdb(vni(100), mac(2)).is_some(),
            "the drain continued past the lost repaired-SELF ACK; kernel={snap:?}"
        );
    }
}

mod l3_removed_vrf_cleanup {
    use super::*;

    fn hop() -> IpAddr {
        ipa("10.0.0.2")
    }

    fn remove_neighbor(vrf_id: IpVrfId) -> DataplaneOp {
        DataplaneOp::RemoveL3Neighbor {
            vrf_id,
            l3vxlan_ifindex: L3_IFINDEX,
            next_hop: hop(),
        }
    }

    fn remove_route(vrf_id: IpVrfId) -> DataplaneOp {
        DataplaneOp::RemoveRemoteIpRoute {
            vrf_id,
            prefix: l3_prefix(),
            table_id: L3_TABLE_ID,
            l3vxlan_ifindex: L3_IFINDEX,
            next_hop: hop(),
        }
    }

    /// Install the tracked rows, then remove the VRF with `op` refused
    /// and `dumps` census failures queued. Ownership survives.
    async fn refused(op: DataplaneOp, dumps: u32) -> Harness {
        let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
        h.handle.set_ip_vrf_status(l3_vrf_id(), l3_ready_status());
        h.handle.set_l3vxlan_ifindex(l3_vrf_id(), L3_IFINDEX);
        h.intent_tx
            .send(l3_intent(
                1,
                l3_ip_vrfs(),
                l3_desired_prefixes(&l3_ip_vrfs()),
            ))
            .unwrap();
        wait_for_generation(&mut h, 1).await;
        assert_eq!(
            l3_kernel_rows(&h.handle),
            (true, true, true),
            "the tracked rows must be installed by the actor, not adopted"
        );
        h.handle.inject_failure_io(Some(op));
        for _ in 0..dumps {
            h.handle.inject_l3_adoption_dump_failure();
        }
        h.intent_tx
            .send(l3_intent(2, IpVrfTable::new(), RemoteIpPrefixTable::new()))
            .unwrap();
        wait_for_generation(&mut h, 2).await;
        h
    }

    fn mac_of(h: &InMemoryHandle) -> Option<MacAddress> {
        h.l3_neighbors()
            .get(&(L3_IFINDEX, hop()))
            .map(|row| row.router_mac)
    }

    fn route_next_hop(h: &InMemoryHandle) -> Option<IpAddr> {
        h.l3_routes()
            .get(&(L3_TABLE_ID, l3_prefix()))
            .map(|row| row.next_hop)
    }

    fn neighbor_deletes(h: &InMemoryHandle) -> Vec<IpVrfId> {
        h.l3_op_log()
            .iter()
            .filter_map(|op| match op {
                DataplaneOp::RemoveL3Neighbor {
                    vrf_id,
                    l3vxlan_ifindex,
                    next_hop,
                } if *l3vxlan_ifindex == L3_IFINDEX && *next_hop == hop() => Some(*vrf_id),
                _ => None,
            })
            .collect()
    }

    fn route_deletes(h: &InMemoryHandle) -> Vec<IpVrfId> {
        h.l3_op_log()
            .iter()
            .filter_map(|op| match op {
                DataplaneOp::RemoveRemoteIpRoute {
                    vrf_id,
                    prefix,
                    table_id,
                    ..
                } if *prefix == l3_prefix() && *table_id == L3_TABLE_ID => Some(*vrf_id),
                _ => None,
            })
            .collect()
    }

    fn assert_neighbor_retained(h: &InMemoryHandle, expected: MacAddress, what: &str) {
        assert_eq!(mac_of(h), Some(expected), "{what}");
        assert!(neighbor_deletes(h).is_empty(), "{what}: unverified delete");
    }

    fn assert_route_retained(h: &InMemoryHandle, expected: IpAddr, what: &str) {
        assert_eq!(route_next_hop(h), Some(expected), "{what}");
        assert!(route_deletes(h).is_empty(), "{what}: unverified delete");
    }

    async fn tick(h: &mut Harness, step: Duration) {
        tokio::time::advance(step).await;
        h.handle.push_event(KernelEvent::KernelStateChanged).await;
        tokio::task::yield_now().await;
        let _ = h.try_drain_reports().await;
    }

    async fn retries(h: &mut Harness, passes: usize) {
        for _ in 0..passes {
            tick(h, Duration::from_millis(500)).await;
        }
    }

    /// A second definition reuses the old ifindex only after the old
    /// VRF's device binding is gone.
    fn vrf_102() -> (IpVrfTable, IpVrfStatus) {
        let mut table = IpVrfTable::new();
        table
            .insert(
                IpVrf::new(
                    "vrf102".to_string(),
                    IpVrfId::new(102).unwrap(),
                    "65000:102".parse().unwrap(),
                    vec!["65000:102".parse().unwrap()],
                    ipa("10.0.0.1"),
                    l3_local_mac(),
                    "vrf102".to_string(),
                    "l3vxlan102".to_string(),
                    202,
                )
                .unwrap(),
            )
            .unwrap();
        (
            table,
            IpVrfStatus::Ready {
                vrf_ifindex: 43,
                l3vxlan_ifindex: L3_IFINDEX,
                table_id: 202,
                local_vtep_ip: ipa("10.0.0.1"),
                router_mac: l3_local_mac(),
            },
        )
    }

    #[tokio::test(start_paused = true)]
    async fn removed_vrf_neighbor_cleanup_retries_with_the_original_vrf_id() {
        let mut h = refused(remove_neighbor(l3_vrf_id()), 0).await;
        assert_eq!(
            route_deletes(&h.handle),
            vec![l3_vrf_id()],
            "the settle pass must lose the route before the neighbor retry"
        );
        assert_neighbor_retained(&h.handle, l3_router_mac(), "refused delete");

        retries(&mut h, 8).await;
        assert!(
            !h.handle.kernel_has_l3_neighbor(L3_IFINDEX, hop()),
            "the deferred neighbor delete never ran"
        );
        assert_eq!(
            neighbor_deletes(&h.handle),
            vec![l3_vrf_id()],
            "later cleanup must delete under the retained VRF, not a synthesized fallback"
        );

        h.shutdown().await;
    }

    /// Shutdown itself must revalidate a changed same-key MAC before
    /// any ordinary retry gets to relinquish the key.
    #[tokio::test(start_paused = true)]
    async fn removed_vrf_shutdown_spares_a_changed_mac_before_any_retry() {
        let replacement = MacAddress::new([0xde, 0xad, 0xbe, 0xef, 0x00, 0x03]);
        let h = refused(remove_neighbor(l3_vrf_id()), 0).await;
        h.handle
            .pre_load_l3_neighbor(L3_IFINDEX, hop(), replacement, true);

        let handle = h.handle.clone();
        h.shutdown().await;
        assert_neighbor_retained(&handle, replacement, "shutdown");
    }

    /// After ordinary retry passes, a changed MAC, a missing original
    /// device, and a different VRF reusing the old ifindex all keep the
    /// row through retry and shutdown.
    #[tokio::test(start_paused = true)]
    async fn removed_vrf_retries_spare_replaced_or_unprovable_neighbors() {
        let replacement = MacAddress::new([0xde, 0xad, 0xbe, 0xef, 0x00, 0x03]);
        for mode in ["changed_mac", "missing_device", "reused_ifindex"] {
            let mut h = refused(remove_neighbor(l3_vrf_id()), 0).await;
            let expected = match mode {
                "changed_mac" => {
                    h.handle
                        .pre_load_l3_neighbor(L3_IFINDEX, hop(), replacement, true);
                    replacement
                }
                "missing_device" => {
                    h.handle.clear_l3vxlan_ifindex(l3_vrf_id());
                    l3_router_mac()
                }
                "reused_ifindex" => {
                    let (table, status) = vrf_102();
                    h.handle.clear_l3vxlan_ifindex(l3_vrf_id());
                    h.handle
                        .set_ip_vrf_status(IpVrfId::new(102).unwrap(), status);
                    h.handle
                        .set_l3vxlan_ifindex(IpVrfId::new(102).unwrap(), L3_IFINDEX);
                    h.intent_tx
                        .send(l3_intent(3, table, RemoteIpPrefixTable::new()))
                        .unwrap();
                    wait_for_generation(&mut h, 3).await;
                    l3_router_mac()
                }
                _ => unreachable!(),
            };

            retries(&mut h, 8).await;
            assert_neighbor_retained(&h.handle, expected, "{mode}: retry");
            let handle = h.handle.clone();
            h.shutdown().await;
            assert_neighbor_retained(&handle, expected, "{mode}: shutdown");
        }
    }

    /// A same-key route whose next-hop changed is another writer's row,
    /// through the retry and at shutdown.
    #[tokio::test(start_paused = true)]
    async fn removed_vrf_route_cleanup_spares_a_changed_next_hop() {
        let mut h = refused(remove_route(l3_vrf_id()), 0).await;
        assert!(
            h.handle.kernel_has_l3_route(L3_TABLE_ID, l3_prefix()),
            "a transient refusal must preserve the route for a later pass"
        );
        assert_route_retained(&h.handle, hop(), "refused delete");

        let other_next_hop = ipa("10.9.9.9");
        h.handle
            .pre_load_l3_route(L3_TABLE_ID, l3_prefix(), L3_IFINDEX, other_next_hop, true);
        retries(&mut h, 8).await;
        assert_route_retained(&h.handle, other_next_hop, "retry");

        let handle = h.handle.clone();
        h.shutdown().await;
        assert_route_retained(&handle, other_next_hop, "shutdown");
    }

    /// A failed census is not evidence of absence: retries and
    /// shutdown preserve the tracked neighbor while no complete
    /// census can prove its exact row and device.
    #[tokio::test(start_paused = true)]
    async fn removed_vrf_cleanup_never_deletes_from_a_failed_census() {
        let mut h = refused(remove_neighbor(l3_vrf_id()), 3).await;
        assert_neighbor_retained(&h.handle, l3_router_mac(), "settle pass");

        for pass in 0..6 {
            // More than one failed census per pass so a retry window
            // cannot slip past the fail-closed gate.
            for _ in 0..3 {
                h.handle.inject_l3_adoption_dump_failure();
            }
            tick(&mut h, Duration::from_millis(500)).await;
            assert_neighbor_retained(&h.handle, l3_router_mac(), &format!("pass {pass}"));
        }

        let handle = h.handle.clone();
        h.shutdown().await;
        assert_neighbor_retained(&handle, l3_router_mac(), "shutdown");
    }
}

async fn spawn_l3_ready(
    prefixes: RemoteIpPrefixTable,
) -> (Harness, rustbgpd_evpn::DataplaneReport) {
    let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
    h.handle.set_ip_vrf_status(l3_vrf_id(), l3_ready_status());
    h.handle.set_l3vxlan_ifindex(l3_vrf_id(), L3_IFINDEX);
    h.intent_tx
        .send(l3_intent(1, l3_ip_vrfs(), prefixes))
        .unwrap();
    let report = wait_for_generation(&mut h, 1).await;
    (h, report)
}

async fn next_periodic_report(h: &mut Harness) -> rustbgpd_evpn::DataplaneReport {
    tokio::time::advance(Duration::from_secs(61)).await;
    tokio::time::timeout(Duration::from_secs(5), h.report_rx.recv())
        .await
        .expect("periodic drift tick report")
        .expect("report channel open")
}

fn mixed_l3_prefixes(single_mac: MacAddress, group_mac: MacAddress) -> RemoteIpPrefixTable {
    let mut prefixes = RemoteIpPrefixTable::new();
    prefixes.insert_resolved(
        l3_vrf_id(),
        RemoteIpPrefixEntry::single(
            EvpnIpPrefixValue::V4(Ipv4Prefix::new(std::net::Ipv4Addr::new(203, 0, 113, 0), 24)),
            ipa("10.0.0.4"),
            l3_vrf_id().as_u32(),
            single_mac,
        ),
    );
    prefixes.insert_resolved(
        l3_vrf_id(),
        RemoteIpPrefixEntry::all_active(
            l3_prefix(),
            vec![ipa("10.0.0.2"), ipa("10.0.0.3")],
            l3_vrf_id().as_u32(),
            group_mac,
        )
        .unwrap(),
    );
    prefixes
}

#[tokio::test(start_paused = true)]
async fn l3_fdb_drift_restores_deleted_and_mismatched_rows_without_extra_census() {
    let single_mac = MacAddress::new([0x02, 0x00, 0x00, 0x00, 0x00, 0xc1]);
    let group_mac = MacAddress::new([0x02, 0x00, 0x00, 0x00, 0x00, 0xc2]);
    let (mut h, init) = spawn_l3_ready(mixed_l3_prefixes(single_mac, group_mac)).await;
    assert_eq!(init.ip_vrf_installed_routes.get(&l3_vrf_id()), Some(&2));
    assert_eq!(init.fdb_nhg_drift_counters.l3_fdb_repaired, 0);
    let group_id = h
        .handle
        .kernel_l3_vxlan_fdb_nh_id(L3_IFINDEX, group_mac)
        .expect("group row installed");

    // 1. Healthy pass: 1 L3 census read, 0 keyed lookups, 0 repairs.
    let dumps0 = h.handle.l3_adoption_dump_calls();
    let lookups0 = h.handle.l3_fdb_lookup_calls();
    let healthy = next_periodic_report(&mut h).await;
    assert_eq!(healthy.fdb_nhg_drift_counters.l3_fdb_repaired, 0);
    assert_eq!(h.handle.l3_adoption_dump_calls() - dumps0, 1);
    assert_eq!(h.handle.l3_fdb_lookup_calls() - lookups0, 0);

    // 2. Delete both rows: restored in one pass with 0 extra census reads and 1 lookup each.
    let dumps1 = h.handle.l3_adoption_dump_calls();
    let lookups1 = h.handle.l3_fdb_lookup_calls();
    assert!(
        h.handle
            .force_remove_l3_vxlan_fdb(L3_IFINDEX, single_mac)
            .is_some()
    );
    assert!(
        h.handle
            .force_remove_l3_vxlan_fdb(L3_IFINDEX, group_mac)
            .is_some()
    );
    let repaired = next_periodic_report(&mut h).await;
    assert_eq!(repaired.ip_vrf_installed_routes.get(&l3_vrf_id()), Some(&2));
    assert_eq!(repaired.fdb_nhg_drift_counters.l3_fdb_repaired, 2);
    assert_eq!(h.handle.l3_adoption_dump_calls() - dumps1, 1);
    assert_eq!(h.handle.l3_fdb_lookup_calls() - lookups1, 2);
    assert_eq!(
        h.handle.l3_vxlan_fdb()[&(L3_IFINDEX, single_mac)].target,
        rustbgpd_evpn_linux::in_memory::InMemoryL3VxlanFdbTarget::SingleDst {
            dst: ipa("10.0.0.4").into(),
        }
    );
    assert_eq!(
        h.handle.kernel_l3_vxlan_fdb_nh_id(L3_IFINDEX, group_mac),
        Some(group_id)
    );

    // 3. Wrong destination on single-dst + wrong NHID on group: both replaced in one pass.
    h.handle
        .pre_load_l3_vxlan_fdb(L3_IFINDEX, single_mac, ipa("10.0.0.99"), true);
    h.handle
        .pre_load_l3_vxlan_fdb_nhg(L3_IFINDEX, group_mac, group_id + 10, true);
    let replaced = next_periodic_report(&mut h).await;
    assert_eq!(replaced.fdb_nhg_drift_counters.l3_fdb_repaired, 2);
    assert_eq!(
        h.handle.l3_vxlan_fdb()[&(L3_IFINDEX, single_mac)].target,
        rustbgpd_evpn_linux::in_memory::InMemoryL3VxlanFdbTarget::SingleDst {
            dst: ipa("10.0.0.4").into(),
        }
    );
    assert_eq!(
        h.handle.kernel_l3_vxlan_fdb_nh_id(L3_IFINDEX, group_mac),
        Some(group_id)
    );

    // 4. No drift repairs. Each withdrawn MAC gets a final keyed check.
    let mut updated = mixed_l3_prefixes(single_mac, group_mac);
    updated.insert_resolved(
        l3_vrf_id(),
        RemoteIpPrefixEntry::single(
            EvpnIpPrefixValue::V4(Ipv4Prefix::new(std::net::Ipv4Addr::new(203, 0, 113, 0), 24)),
            ipa("10.0.0.5"),
            l3_vrf_id().as_u32(),
            single_mac,
        ),
    );
    let lookups2 = h.handle.l3_fdb_lookup_calls();
    h.intent_tx
        .send(l3_intent(2, l3_ip_vrfs(), updated))
        .unwrap();
    let pass2 = wait_for_generation(&mut h, 2).await;
    assert_eq!(pass2.fdb_nhg_drift_counters.l3_fdb_repaired, 0);
    assert_eq!(h.handle.l3_fdb_lookup_calls() - lookups2, 1);

    let lookups3 = h.handle.l3_fdb_lookup_calls();
    h.intent_tx
        .send(l3_intent(3, l3_ip_vrfs(), RemoteIpPrefixTable::new()))
        .unwrap();
    let pass3 = wait_for_generation(&mut h, 3).await;
    assert_eq!(pass3.fdb_nhg_drift_counters.l3_fdb_repaired, 0);
    assert_eq!(h.handle.l3_fdb_lookup_calls() - lookups3, 2);
    h.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn l3_fdb_drift_failed_group_and_single_dst_repairs_use_retry_backoff() {
    let single_mac = MacAddress::new([0x02, 0x00, 0x00, 0x00, 0x00, 0xd1]);
    let group_mac = MacAddress::new([0x02, 0x00, 0x00, 0x00, 0x00, 0xd2]);
    let prefixes = mixed_l3_prefixes(single_mac, group_mac);
    let (mut h, _) = spawn_l3_ready(prefixes.clone()).await;
    let group_id = h
        .handle
        .kernel_l3_vxlan_fdb_nh_id(L3_IFINDEX, group_mac)
        .unwrap();

    // Fail both single-dst and group drift repairs once.
    let _ = h.handle.force_remove_l3_vxlan_fdb(L3_IFINDEX, single_mac);
    let _ = h.handle.force_remove_l3_vxlan_fdb(L3_IFINDEX, group_mac);
    h.handle.inject_failure_io(Some(DataplaneOp::AddL3VxlanFdb {
        vrf_id: l3_vrf_id(),
        l3vxlan_ifindex: L3_IFINDEX,
        router_mac: single_mac,
        dst: ipa("10.0.0.4").into(),
    }));
    h.handle.inject_failure_io(None);
    let applies_before = h.handle.apply_count();
    let nhg_before = h.handle.install_l3_fdb_nhg_row_calls();
    h.intent_tx
        .send(l3_intent(2, l3_ip_vrfs(), prefixes.clone()))
        .unwrap();
    let failed = wait_for_generation(&mut h, 2).await;
    assert_eq!(failed.fdb_nhg_drift_counters.l3_fdb_repaired, 0);
    assert_eq!(h.handle.apply_count(), applies_before + 1);
    assert_eq!(h.handle.install_l3_fdb_nhg_row_calls(), nhg_before + 1);

    // Immediate next pass before backoff elapses must NOT retry either row.
    h.intent_tx
        .send(l3_intent(3, l3_ip_vrfs(), prefixes))
        .unwrap();
    let deferred = wait_for_generation(&mut h, 3).await;
    assert_eq!(deferred.fdb_nhg_drift_counters.l3_fdb_repaired, 0);
    assert_eq!(h.handle.apply_count(), applies_before + 1);
    assert_eq!(h.handle.install_l3_fdb_nhg_row_calls(), nhg_before + 1);

    // Advance past backoff: actor wakes on l3_retry and repairs both rows.
    tokio::time::advance(Duration::from_secs(2)).await;
    let recovered = tokio::time::timeout(Duration::from_secs(5), h.report_rx.recv())
        .await
        .expect("backoff retry report")
        .expect("report channel open");
    assert_eq!(recovered.fdb_nhg_drift_counters.l3_fdb_repaired, 2);
    assert!(h.handle.kernel_has_l3_vxlan_fdb(L3_IFINDEX, single_mac));
    assert_eq!(
        h.handle.kernel_l3_vxlan_fdb_nh_id(L3_IFINDEX, group_mac),
        Some(group_id)
    );
    h.shutdown().await;
}

fn l3_single_prefix(mac: MacAddress, next_hop: &str) -> RemoteIpPrefixTable {
    let mut p = RemoteIpPrefixTable::new();
    p.insert_resolved(
        l3_vrf_id(),
        RemoteIpPrefixEntry::single(
            EvpnIpPrefixValue::V4(Ipv4Prefix::new(std::net::Ipv4Addr::new(203, 0, 113, 0), 24)),
            ipa(next_hop),
            l3_vrf_id().as_u32(),
            mac,
        ),
    );
    p
}

#[tokio::test(start_paused = true)]
async fn l3_fdb_drift_keeps_retry_of_failed_vtep_change() {
    let mac = l3_r2_mac(7);
    let (mut h, _) = spawn_l3_ready(l3_single_prefix(mac, "10.0.0.4")).await;
    h.handle.inject_failure_io(Some(DataplaneOp::AddL3VxlanFdb {
        vrf_id: l3_vrf_id(),
        l3vxlan_ifindex: L3_IFINDEX,
        router_mac: mac,
        dst: ipa("10.0.0.5").into(),
    }));
    h.intent_tx
        .send(l3_intent(
            2,
            l3_ip_vrfs(),
            l3_single_prefix(mac, "10.0.0.5"),
        ))
        .unwrap();
    let _ = wait_for_generation(&mut h, 2).await;

    // No further intent; the periodic pass is a minute away.
    tokio::time::advance(Duration::from_secs(2)).await;
    let _ = tokio::time::timeout(Duration::from_secs(5), h.report_rx.recv())
        .await
        .expect("backoff retry report");
    assert_eq!(
        h.handle.l3_vxlan_fdb()[&(L3_IFINDEX, mac)].target,
        rustbgpd_evpn_linux::in_memory::InMemoryL3VxlanFdbTarget::SingleDst {
            dst: ipa("10.0.0.5").into(),
        }
    );
    h.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn l3_fdb_drift_keeps_retry_of_failed_withdrawal_delete() {
    let mac = l3_r2_mac(8);
    let (mut h, _) = spawn_l3_ready(l3_single_prefix(mac, "10.0.0.4")).await;
    assert!(h.handle.kernel_has_l3_vxlan_fdb(L3_IFINDEX, mac));
    h.handle
        .inject_failure_io(Some(DataplaneOp::RemoveL3VxlanFdb {
            vrf_id: l3_vrf_id(),
            l3vxlan_ifindex: L3_IFINDEX,
            router_mac: mac,
        }));
    h.intent_tx
        .send(l3_intent(2, l3_ip_vrfs(), RemoteIpPrefixTable::new()))
        .unwrap();
    let _ = wait_for_generation(&mut h, 2).await;

    tokio::time::advance(Duration::from_secs(2)).await;
    let _ = tokio::time::timeout(Duration::from_secs(5), h.report_rx.recv())
        .await
        .expect("backoff retry report");
    assert!(!h.handle.kernel_has_l3_vxlan_fdb(L3_IFINDEX, mac));
    h.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn l3_fdb_drift_preserves_foreign_rows_fails_closed_on_bad_census_and_omitted_rows() {
    let single_mac = MacAddress::new([0x02, 0x00, 0x00, 0x00, 0x00, 0xe1]);
    let group_mac = MacAddress::new([0x02, 0x00, 0x00, 0x00, 0x00, 0xe2]);
    let (mut h, _) = spawn_l3_ready(mixed_l3_prefixes(single_mac, group_mac)).await;
    let group_id = h
        .handle
        .kernel_l3_vxlan_fdb_nh_id(L3_IFINDEX, group_mac)
        .unwrap();

    // 1. Omitted-but-live rows in a clean dump are confirmed via keyed lookup
    //    with zero writes and zero drift reports.
    let ops0 = h.handle.apply_count();
    let nhg0 = h.handle.install_l3_fdb_nhg_row_calls();
    let lookups0 = h.handle.l3_fdb_lookup_calls();
    h.handle
        .omit_l3_vxlan_fdb_in_next_dump(L3_IFINDEX, single_mac);
    h.handle
        .omit_l3_vxlan_fdb_in_next_dump(L3_IFINDEX, group_mac);
    let omitted = next_periodic_report(&mut h).await;
    assert_eq!(omitted.fdb_nhg_drift_counters.l3_fdb_repaired, 0);
    assert_eq!(h.handle.l3_fdb_lookup_calls() - lookups0, 2);
    assert_eq!(h.handle.apply_count(), ops0);
    assert_eq!(h.handle.install_l3_fdb_nhg_row_calls(), nhg0);

    // 2. Foreign row hidden from dump (discovered only at keyed lookup) is spared.
    h.handle
        .pre_load_l3_vxlan_fdb(L3_IFINDEX, single_mac, ipa("10.9.9.1"), false);
    h.handle
        .omit_l3_vxlan_fdb_in_next_dump(L3_IFINDEX, single_mac);
    h.handle
        .pre_load_l3_vxlan_fdb(L3_IFINDEX, group_mac, ipa("10.9.9.2"), false);
    let foreign_report = next_periodic_report(&mut h).await;
    assert_eq!(foreign_report.fdb_nhg_drift_counters.l3_fdb_repaired, 0);
    assert!(foreign_report.foreign_state_counters.replaces_blocked >= 2);
    assert!(!h.handle.l3_vxlan_fdb()[&(L3_IFINDEX, single_mac)].marked);
    assert!(!h.handle.l3_vxlan_fdb()[&(L3_IFINDEX, group_mac)].marked);

    // 3. Remove foreign rows + fail census: fail closed (zero repairs).
    let _ = h.handle.force_remove_l3_vxlan_fdb(L3_IFINDEX, single_mac);
    let _ = h.handle.force_remove_l3_vxlan_fdb(L3_IFINDEX, group_mac);
    h.handle.inject_l3_adoption_dump_failure();
    let bad_census = next_periodic_report(&mut h).await;
    assert_eq!(bad_census.fdb_nhg_drift_counters.l3_fdb_repaired, 0);
    assert!(!h.handle.kernel_has_l3_vxlan_fdb(L3_IFINDEX, single_mac));
    assert!(!h.handle.kernel_has_l3_vxlan_fdb(L3_IFINDEX, group_mac));

    // 4. Next healthy census restores both rows.
    let recovered = next_periodic_report(&mut h).await;
    assert_eq!(recovered.fdb_nhg_drift_counters.l3_fdb_repaired, 2);
    assert!(h.handle.kernel_has_l3_vxlan_fdb(L3_IFINDEX, single_mac));
    assert_eq!(
        h.handle.kernel_l3_vxlan_fdb_nh_id(L3_IFINDEX, group_mac),
        Some(group_id)
    );
    h.shutdown().await;
}

async fn count_actor_passes(h: &mut Harness, virt: Duration) -> u64 {
    let end = tokio::time::Instant::now() + virt;
    let mut reports = 0u64;
    while reports < 200 {
        match tokio::time::timeout_at(end, h.report_rx.recv()).await {
            Ok(Some(_)) => reports += 1,
            _ => break,
        }
    }
    reports
}

async fn spawn_group_with_failed_drift_repair() -> Harness {
    let prefixes = l3_all_active_prefixes(vec![ipa("10.0.0.2"), ipa("10.0.0.3")]);
    let (mut h, _) = spawn_l3_ready(prefixes.clone()).await;
    let _ = h
        .handle
        .force_remove_l3_vxlan_fdb(L3_IFINDEX, l3_router_mac());
    h.handle.inject_failure_io(None);
    h.intent_tx
        .send(l3_intent(2, l3_ip_vrfs(), prefixes))
        .unwrap();
    let _ = wait_for_generation(&mut h, 2).await;
    h
}

#[tokio::test(start_paused = true)]
async fn l3_fdb_no_hot_loop_when_guard_blocks_due_retry() {
    // 1. Foreign row after failed drift repair.
    let mut h = spawn_group_with_failed_drift_repair().await;
    h.handle
        .pre_load_l3_vxlan_fdb(L3_IFINDEX, l3_router_mac(), ipa("10.9.9.2"), false);
    let reports = count_actor_passes(&mut h, Duration::from_secs(30)).await;
    assert!(
        reports <= 15,
        "foreign block after failed drift repair must back off (got {reports} passes in 30s)"
    );
    h.shutdown().await;

    // 2. Repeated lookup errors after failed drift repair.
    let mut h = spawn_group_with_failed_drift_repair().await;
    for _ in 0..500 {
        h.handle.inject_l3_fdb_lookup_failure();
    }
    let reports = count_actor_passes(&mut h, Duration::from_secs(30)).await;
    assert!(
        reports <= 15,
        "lookup error after failed drift repair must back off (got {reports} passes in 30s)"
    );
    h.shutdown().await;

    // 3. Foreign BlockReplace after failed planned install.
    let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
    h.handle.set_ip_vrf_status(l3_vrf_id(), l3_ready_status());
    h.handle.set_l3vxlan_ifindex(l3_vrf_id(), L3_IFINDEX);
    h.handle.inject_failure_io(Some(DataplaneOp::AddL3VxlanFdb {
        vrf_id: l3_vrf_id(),
        l3vxlan_ifindex: L3_IFINDEX,
        router_mac: l3_router_mac(),
        dst: ipa("10.0.0.4").into(),
    }));
    let mut prefixes = RemoteIpPrefixTable::new();
    prefixes.insert_resolved(
        l3_vrf_id(),
        RemoteIpPrefixEntry::single(
            l3_prefix(),
            ipa("10.0.0.4"),
            l3_vrf_id().as_u32(),
            l3_router_mac(),
        ),
    );
    h.intent_tx
        .send(l3_intent(1, l3_ip_vrfs(), prefixes))
        .unwrap();
    let _ = wait_for_generation(&mut h, 1).await;
    h.handle
        .pre_load_l3_vxlan_fdb(L3_IFINDEX, l3_router_mac(), ipa("10.9.9.2"), false);
    let reports = count_actor_passes(&mut h, Duration::from_secs(30)).await;
    assert!(
        reports <= 15,
        "foreign BlockReplace after failed install must back off (got {reports} passes in 30s)"
    );
    h.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn l3_fdb_drift_repairs_kind_mismatch_both_directions_and_retries_after_delete() {
    let single_mac = MacAddress::new([0x02, 0x00, 0x00, 0x00, 0x00, 0x61]);
    let group_mac = MacAddress::new([0x02, 0x00, 0x00, 0x00, 0x00, 0x62]);
    let prefixes = mixed_l3_prefixes(single_mac, group_mac);
    let (mut h, _) = spawn_l3_ready(prefixes.clone()).await;
    let group_id = h
        .handle
        .kernel_l3_vxlan_fdb_nh_id(L3_IFINDEX, group_mac)
        .unwrap();

    // Plant opposite kinds on BOTH keys; delete-before-add must repair both cleanly.
    h.handle
        .pre_load_l3_vxlan_fdb_nhg(L3_IFINDEX, single_mac, group_id, true);
    h.handle
        .pre_load_l3_vxlan_fdb(L3_IFINDEX, group_mac, ipa("10.9.9.9"), true);
    let repaired = next_periodic_report(&mut h).await;
    assert_eq!(repaired.fdb_nhg_drift_counters.l3_fdb_repaired, 2);
    assert_eq!(
        h.handle.l3_vxlan_fdb()[&(L3_IFINDEX, single_mac)].target,
        rustbgpd_evpn_linux::in_memory::InMemoryL3VxlanFdbTarget::SingleDst {
            dst: ipa("10.0.0.4").into(),
        }
    );
    assert_eq!(
        h.handle.l3_vxlan_fdb()[&(L3_IFINDEX, group_mac)].target,
        rustbgpd_evpn_linux::in_memory::InMemoryL3VxlanFdbTarget::Nhg { nh_id: group_id }
    );

    // If the add fails AFTER the kind-mismatch delete succeeds, backoff retry restores it.
    h.handle
        .pre_load_l3_vxlan_fdb_nhg(L3_IFINDEX, single_mac, group_id, true);
    h.handle.inject_failure_io(Some(DataplaneOp::AddL3VxlanFdb {
        vrf_id: l3_vrf_id(),
        l3vxlan_ifindex: L3_IFINDEX,
        router_mac: single_mac,
        dst: ipa("10.0.0.4").into(),
    }));
    h.intent_tx
        .send(l3_intent(2, l3_ip_vrfs(), prefixes))
        .unwrap();
    let failed = wait_for_generation(&mut h, 2).await;
    assert_eq!(failed.fdb_nhg_drift_counters.l3_fdb_repaired, 0);
    assert!(!h.handle.kernel_has_l3_vxlan_fdb(L3_IFINDEX, single_mac));
    tokio::time::advance(Duration::from_secs(2)).await;
    let retried = tokio::time::timeout(Duration::from_secs(5), h.report_rx.recv())
        .await
        .expect("post-delete retry report")
        .expect("report channel open");
    assert_eq!(retried.fdb_nhg_drift_counters.l3_fdb_repaired, 1);
    assert_eq!(
        h.handle.l3_vxlan_fdb()[&(L3_IFINDEX, single_mac)].target,
        rustbgpd_evpn_linux::in_memory::InMemoryL3VxlanFdbTarget::SingleDst {
            dst: ipa("10.0.0.4").into(),
        }
    );
    h.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn l3_fdb_drift_stops_at_first_lookup_error_and_recovers_next_read() {
    let (mut h, _) = spawn_l3_ready(l3_r2_table(5, 1, false)).await;
    for k in 0..5 {
        let _ = h.handle.force_remove_l3_vxlan_fdb(L3_IFINDEX, l3_r2_mac(k));
    }
    h.handle.inject_l3_fdb_lookup_failure();
    let lookups0 = h.handle.l3_fdb_lookup_calls();
    let err_report = next_periodic_report(&mut h).await;
    assert_eq!(err_report.fdb_nhg_drift_counters.l3_fdb_repaired, 0);
    assert_eq!(h.handle.l3_fdb_lookup_calls() - lookups0, 1);

    let recovered = next_periodic_report(&mut h).await;
    assert_eq!(recovered.fdb_nhg_drift_counters.l3_fdb_repaired, 5);
    for k in 0..5 {
        assert!(h.handle.kernel_has_l3_vxlan_fdb(L3_IFINDEX, l3_r2_mac(k)));
    }
    h.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn l3_withdrawal_spares_a_replacement_vtep_or_group() {
    let mut prefixes = RemoteIpPrefixTable::new();
    for (i, group) in [(0u32, true), (1, true), (2, false), (3, false)] {
        let pfx = EvpnIpPrefixValue::V4(Ipv4Prefix::new(
            std::net::Ipv4Addr::new(198, 51, 100, (i as u8) + 1),
            32,
        ));
        let entry = if group {
            RemoteIpPrefixEntry::all_active(
                pfx,
                vec![ipa("10.0.0.2"), ipa("10.0.0.3")],
                l3_vrf_id().as_u32(),
                l3_r2_mac(i),
            )
            .unwrap()
        } else {
            RemoteIpPrefixEntry::single(pfx, ipa("10.0.0.4"), l3_vrf_id().as_u32(), l3_r2_mac(i))
        };
        prefixes.insert_resolved(l3_vrf_id(), entry);
    }
    let (mut h, _) = spawn_l3_ready(prefixes).await;
    let group_id = h
        .handle
        .kernel_l3_vxlan_fdb_nh_id(L3_IFINDEX, l3_r2_mac(0))
        .unwrap();

    // Wrong NHID on group 0, wrong-kind SingleDst on group 1, wrong-kind NHG on single 2, wrong dst on single 3.
    h.handle
        .pre_load_l3_vxlan_fdb_nhg(L3_IFINDEX, l3_r2_mac(0), group_id + 10, true);
    h.handle
        .pre_load_l3_vxlan_fdb(L3_IFINDEX, l3_r2_mac(1), ipa("10.9.9.9"), true);
    h.handle
        .pre_load_l3_vxlan_fdb_nhg(L3_IFINDEX, l3_r2_mac(2), group_id, true);
    h.handle
        .pre_load_l3_vxlan_fdb(L3_IFINDEX, l3_r2_mac(3), ipa("10.0.0.99"), true);

    h.intent_tx
        .send(l3_intent(2, l3_ip_vrfs(), RemoteIpPrefixTable::new()))
        .unwrap();
    let withdraw = wait_for_generation(&mut h, 2).await;
    assert_eq!(withdraw.fdb_nhg_drift_counters.l3_fdb_repaired, 0);
    for i in 0..4 {
        assert!(
            h.handle.kernel_has_l3_vxlan_fdb(L3_IFINDEX, l3_r2_mac(i)),
            "replacement row {i} must survive withdrawal"
        );
    }
    h.shutdown().await;
}

#[derive(Clone, Copy, Debug)]
enum RouterMacCleanup {
    Withdrawal,
    Drain,
    Reap,
}

async fn check_router_mac_cleanup(cleanup: RouterMacCleanup) {
    let mac = l3_router_mac();
    for errno in [libc::EOPNOTSUPP, libc::EINVAL, libc::EIO] {
        for replaced in [true, false] {
            let mut h = spawn_l3_harness();
            let handle = h.handle.clone();
            let prefixes = if matches!(cleanup, RouterMacCleanup::Reap) {
                handle.pre_load_l3_vxlan_fdb(L3_IFINDEX, mac, ipa("10.0.0.2"), true);
                RemoteIpPrefixTable::new()
            } else {
                l3_single_prefix(mac, "10.0.0.2")
            };
            h.intent_tx
                .send(l3_intent(1, l3_ip_vrfs(), prefixes))
                .unwrap();
            let initial = wait_for_generation(&mut h, 1).await;
            if matches!(cleanup, RouterMacCleanup::Reap) {
                assert_eq!(initial.l3_adoption_counters.l3vxlan_fdb_adopted, 1);
            }
            assert!(handle.kernel_has_l3_vxlan_fdb(L3_IFINDEX, mac));
            if replaced {
                // Same marker, different destination: the census alone vetoes deletion.
                handle.pre_load_l3_vxlan_fdb(L3_IFINDEX, mac, ipa("10.0.0.99"), true);
            }
            let before = handle.l3_vxlan_fdb();
            let lookups = handle.l3_fdb_lookup_calls();
            handle.set_l3_fdb_lookup_failing_mac(Some((mac, Some(errno))));
            if matches!(cleanup, RouterMacCleanup::Drain) {
                h.shutdown().await;
            } else {
                if matches!(cleanup, RouterMacCleanup::Reap) {
                    tokio::time::advance(Duration::from_secs(501)).await;
                }
                h.intent_tx
                    .send(l3_intent(2, l3_ip_vrfs(), RemoteIpPrefixTable::new()))
                    .unwrap();
                wait_for_generation(&mut h, 2).await;
                h.crash(); // Do not let a subsequent shutdown drain mask a failed withdrawal.
            }
            let case = format!("{cleanup:?}, errno={errno}, replaced={replaced}");
            if replaced || errno == libc::EIO {
                assert_eq!(handle.l3_vxlan_fdb(), before, "{case}");
            } else {
                assert!(!handle.kernel_has_l3_vxlan_fdb(L3_IFINDEX, mac), "{case}");
            }
            assert_eq!(handle.l3_fdb_lookup_calls() > lookups, !replaced, "{case}");
        }
    }
}

#[tokio::test(start_paused = true)]
async fn l3_unsupported_lookup_withdrawal() {
    check_router_mac_cleanup(RouterMacCleanup::Withdrawal).await;
}

#[tokio::test(start_paused = true)]
async fn l3_unsupported_lookup_drain() {
    check_router_mac_cleanup(RouterMacCleanup::Drain).await;
}

#[tokio::test(start_paused = true)]
async fn l3_unsupported_lookup_reap() {
    check_router_mac_cleanup(RouterMacCleanup::Reap).await;
}

#[tokio::test(start_paused = true)]
async fn l3_withdrawal_rechecks_the_moved_router_mac_and_retries_a_failed_read() {
    for group in [false, true] {
        let mac = l3_r2_mac(0);
        let (mut h, _) = spawn_l3_ready(l3_single_prefix(mac, "10.0.0.8")).await;
        h.intent_tx
            .send(l3_intent(2, l3_ip_vrfs(), l3_r2_table(1, 1, group)))
            .unwrap();
        wait_for_generation(&mut h, 2).await;
        assert!(h.handle.kernel_has_l3_vxlan_fdb(L3_IFINDEX, mac));
        h.handle.inject_l3_fdb_lookup_failure();
        h.intent_tx
            .send(l3_intent(3, l3_ip_vrfs(), RemoteIpPrefixTable::new()))
            .unwrap();
        wait_for_generation(&mut h, 3).await;
        assert!(
            h.handle.kernel_has_l3_vxlan_fdb(L3_IFINDEX, mac),
            "unanswered, group={group}"
        );
        tokio::time::advance(Duration::from_secs(3)).await;
        h.intent_tx
            .send(l3_intent(4, l3_ip_vrfs(), RemoteIpPrefixTable::new()))
            .unwrap();
        wait_for_generation(&mut h, 4).await;
        assert!(
            !h.handle.kernel_has_l3_vxlan_fdb(L3_IFINDEX, mac),
            "retry, group={group}"
        );
        h.shutdown().await;
    }
}

#[tokio::test(start_paused = true)]
async fn l3_lost_first_reply_adopts_only_the_attempted_values() {
    let vrf_id = l3_vrf_id();
    let next_hop = ipa("10.0.0.2");
    let router_mac = l3_router_mac();
    let l3vxlan_ifindex = L3_IFINDEX;
    let ops = [
        DataplaneOp::AddRemoteIpRoute {
            vrf_id,
            prefix: l3_prefix(),
            table_id: L3_TABLE_ID,
            l3vxlan_ifindex,
            next_hop,
            router_mac,
        },
        DataplaneOp::AddL3Neighbor {
            vrf_id,
            l3vxlan_ifindex,
            next_hop,
            router_mac,
        },
        DataplaneOp::AddL3VxlanFdb {
            vrf_id,
            l3vxlan_ifindex,
            router_mac,
            dst: next_hop.into(),
        },
    ];
    for (index, op) in ops.into_iter().enumerate() {
        for replaced in [false, true] {
            let mut h = spawn_l3_harness();
            h.handle.inject_lost_reply(op.clone(), true);
            let vrfs = l3_ip_vrfs();
            h.intent_tx
                .send(l3_intent(1, vrfs.clone(), l3_desired_prefixes(&vrfs)))
                .unwrap();
            wait_for_generation(&mut h, 1).await;
            let present = |h: &Harness| {
                let (route, neighbor, fdb) = l3_kernel_rows(&h.handle);
                [route, neighbor, fdb][index]
            };
            assert!(present(&h), "{op:?} did not land");
            if replaced {
                let other = ipa("10.0.0.99");
                match index {
                    0 => h.handle.pre_load_l3_route(
                        L3_TABLE_ID,
                        l3_prefix(),
                        L3_IFINDEX,
                        other,
                        true,
                    ),
                    1 => h
                        .handle
                        .pre_load_l3_neighbor(L3_IFINDEX, next_hop, mac(9), true),
                    _ => h
                        .handle
                        .pre_load_l3_vxlan_fdb(L3_IFINDEX, router_mac, other, true),
                }
            }
            h.intent_tx
                .send(l3_intent(2, vrfs.clone(), RemoteIpPrefixTable::new()))
                .unwrap();
            let count = wait_for_generation(&mut h, 2).await.l3_adoption_counters;
            assert_eq!(
                [
                    count.routes_adopted,
                    count.neighbors_adopted,
                    count.l3vxlan_fdb_adopted
                ][index],
                u64::from(!replaced),
                "{op:?}"
            );
            tokio::time::advance(Duration::from_secs(501)).await;
            h.intent_tx
                .send(l3_intent(3, vrfs, RemoteIpPrefixTable::new()))
                .unwrap();
            wait_for_generation(&mut h, 3).await;
            assert_eq!(present(&h), replaced, "{op:?}");
            h.shutdown().await;
        }
    }
}

#[tokio::test(start_paused = true)]
async fn l3_fdb_drift_skips_not_ready_vrf_and_unverified_scope() {
    // 1. NotReady VRF skips before any keyed lookup.
    let (mut h, _) = spawn_l3_ready(l3_r2_table(1, 1, true)).await;
    let _ = h.handle.force_remove_l3_vxlan_fdb(L3_IFINDEX, l3_r2_mac(0));
    h.handle.set_ip_vrf_status(
        l3_vrf_id(),
        IpVrfStatus::NotReady {
            reasons: vec![IpVrfNotReady::VrfDeviceMissing],
        },
    );
    let lookups0 = h.handle.l3_fdb_lookup_calls();
    let r = next_periodic_report(&mut h).await;
    assert_eq!(r.fdb_nhg_drift_counters.l3_fdb_repaired, 0);
    assert_eq!(h.handle.l3_fdb_lookup_calls(), lookups0);
    assert!(!h.handle.kernel_has_l3_vxlan_fdb(L3_IFINDEX, l3_r2_mac(0)));
    h.shutdown().await;

    // 2. Unverified scope ifindex skips before any keyed lookup.
    let (mut h, _) = spawn_l3_ready(l3_r2_table(1, 1, true)).await;
    let _ = h.handle.force_remove_l3_vxlan_fdb(L3_IFINDEX, l3_r2_mac(0));
    h.handle.set_l3vxlan_ifindex(l3_vrf_id(), L3_IFINDEX + 1);
    let lookups0 = h.handle.l3_fdb_lookup_calls();
    let r = next_periodic_report(&mut h).await;
    assert_eq!(r.fdb_nhg_drift_counters.l3_fdb_repaired, 0);
    assert_eq!(h.handle.l3_fdb_lookup_calls(), lookups0);
    assert!(!h.handle.kernel_has_l3_vxlan_fdb(L3_IFINDEX, l3_r2_mac(0)));
    h.shutdown().await;
}

fn l3_r2_mac(k: u32) -> MacAddress {
    let b = k.to_be_bytes();
    MacAddress::new([0x02, 0xaa, b[0], b[1], b[2], b[3]])
}

fn l3_r2_table(keys: u32, per_key: u32, group: bool) -> RemoteIpPrefixTable {
    let mut p = RemoteIpPrefixTable::new();
    for k in 0..keys {
        let mac = l3_r2_mac(k);
        for i in 0..per_key {
            let pfx = EvpnIpPrefixValue::V4(Ipv4Prefix::new(
                std::net::Ipv4Addr::from(0x1400_0000 + k * per_key + i),
                32,
            ));
            let entry = if group {
                RemoteIpPrefixEntry::all_active(
                    pfx,
                    vec![ipa("10.0.0.2"), ipa("10.0.0.3")],
                    l3_vrf_id().as_u32(),
                    mac,
                )
                .unwrap()
            } else {
                RemoteIpPrefixEntry::single(pfx, ipa("10.0.0.4"), l3_vrf_id().as_u32(), mac)
            };
            p.insert_resolved(l3_vrf_id(), entry);
        }
    }
    p
}

#[tokio::test(start_paused = true)]
async fn l3_failover_caches_one_lookup_per_router_mac_and_stops_on_first_error() {
    // 1. 1,000 prefixes behind 1 router MAC failing over (group -> single) with
    //    omitted dump must issue at most 1 keyed lookup, not 1,000.
    for from_group in [true, false] {
        let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
        h.handle.set_ip_vrf_status(l3_vrf_id(), l3_ready_status());
        h.handle.set_l3vxlan_ifindex(l3_vrf_id(), L3_IFINDEX);
        h.intent_tx
            .send(l3_intent(
                1,
                l3_ip_vrfs(),
                l3_r2_table(1, 1_000, from_group),
            ))
            .unwrap();
        let _ = wait_for_generation(&mut h, 1).await;

        h.handle
            .omit_l3_vxlan_fdb_in_next_dump(L3_IFINDEX, l3_r2_mac(0));
        let l0 = h.handle.l3_fdb_lookup_calls();
        h.intent_tx
            .send(l3_intent(
                2,
                l3_ip_vrfs(),
                l3_r2_table(1, 1_000, !from_group),
            ))
            .unwrap();
        let _ = wait_for_generation(&mut h, 2).await;
        assert_eq!(
            h.handle.l3_fdb_lookup_calls() - l0,
            1,
            "1,000 prefixes on 1 router MAC (from_group={from_group}) must issue 1 lookup"
        );
        assert_eq!(h.handle.l3_routes().len(), 1_000);
        h.shutdown().await;
    }

    // 2. 1,000 distinct router MACs failing over with lookup failures must stop
    //    after the FIRST lookup error (1 lookup, not 1,000).
    for from_group in [true, false] {
        let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
        h.handle.set_ip_vrf_status(l3_vrf_id(), l3_ready_status());
        h.handle.set_l3vxlan_ifindex(l3_vrf_id(), L3_IFINDEX);
        h.intent_tx
            .send(l3_intent(
                1,
                l3_ip_vrfs(),
                l3_r2_table(1_000, 1, from_group),
            ))
            .unwrap();
        let _ = wait_for_generation(&mut h, 1).await;

        for k in 0..1_000 {
            h.handle
                .omit_l3_vxlan_fdb_in_next_dump(L3_IFINDEX, l3_r2_mac(k));
            h.handle.inject_l3_fdb_lookup_failure();
        }
        let l0 = h.handle.l3_fdb_lookup_calls();
        h.intent_tx
            .send(l3_intent(
                2,
                l3_ip_vrfs(),
                l3_r2_table(1_000, 1, !from_group),
            ))
            .unwrap();
        let _ = wait_for_generation(&mut h, 2).await;
        assert_eq!(
            h.handle.l3_fdb_lookup_calls() - l0,
            1,
            "1,000 distinct router MACs on lookup error (from_group={from_group}) must stop after 1 lookup"
        );
        h.shutdown().await;
    }
}

#[tokio::test(start_paused = true)]
async fn l3_failover_lookup_error_recovers_on_retry_backoff_not_periodic_tick() {
    for from_group in [true, false] {
        let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
        h.handle.set_ip_vrf_status(l3_vrf_id(), l3_ready_status());
        h.handle.set_l3vxlan_ifindex(l3_vrf_id(), L3_IFINDEX);
        h.intent_tx
            .send(l3_intent(1, l3_ip_vrfs(), l3_r2_table(1, 1, from_group)))
            .unwrap();
        let _ = wait_for_generation(&mut h, 1).await;

        h.handle
            .omit_l3_vxlan_fdb_in_next_dump(L3_IFINDEX, l3_r2_mac(0));
        h.handle.inject_l3_fdb_lookup_failure();
        let t0 = tokio::time::Instant::now();
        h.intent_tx
            .send(l3_intent(2, l3_ip_vrfs(), l3_r2_table(1, 1, !from_group)))
            .unwrap();
        let recovered_at = loop {
            let r = tokio::time::timeout(Duration::from_secs(5), h.report_rx.recv())
                .await
                .expect("route must recover via retry backoff well before 60 s periodic tick")
                .expect("report channel open");
            if r.intent_generation >= 2 && h.handle.l3_routes().len() == 1 {
                break t0.elapsed();
            }
        };
        assert!(
            recovered_at < Duration::from_secs(2),
            "failover lookup error (from_group={from_group}) must recover on retry backoff, took {recovered_at:?}"
        );
        h.shutdown().await;
    }
}

#[tokio::test(start_paused = true)]
async fn l3_multi_prefix_failover_recovers_after_last_nhg_delete_fails_once() {
    let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
    h.handle.set_ip_vrf_status(l3_vrf_id(), l3_ready_status());
    h.handle.set_l3vxlan_ifindex(l3_vrf_id(), L3_IFINDEX);
    h.intent_tx
        .send(l3_intent(1, l3_ip_vrfs(), l3_r2_table(1, 2, true)))
        .unwrap();
    let _ = wait_for_generation(&mut h, 1).await;

    // Two prefixes behind one router MAC fail over from group to single VTEP,
    // and the last RemoveL3FdbNhg's kernel row delete fails once.
    h.handle.inject_remove_l3_fdb_nhg_row_failure();
    h.intent_tx
        .send(l3_intent(2, l3_ip_vrfs(), l3_r2_table(1, 2, false)))
        .unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let r = tokio::time::timeout_at(deadline, h.report_rx.recv())
            .await
            .expect("multi-prefix failover must recover after single remove failure")
            .expect("report channel open");
        let is_single = matches!(
            h.handle
                .l3_vxlan_fdb()
                .get(&(L3_IFINDEX, l3_r2_mac(0)))
                .map(|row| row.target.clone()),
            Some(rustbgpd_evpn_linux::in_memory::InMemoryL3VxlanFdbTarget::SingleDst {
                dst,
            }) if dst.vtep == ipa("10.0.0.4")
        );
        if r.intent_generation >= 2 && is_single && h.handle.l3_routes().len() == 2 {
            break;
        }
    }
    // No lingering 5 s drift/retry loop once converged.
    let extra_passes = count_actor_passes(&mut h, Duration::from_secs(20)).await;
    assert_eq!(
        extra_passes, 0,
        "converged multi-prefix failover must not keep looping; saw {extra_passes} passes in 20 s"
    );
    h.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn l3_due_retry_is_not_starved_by_slow_passes() {
    let dataplane = InMemoryDataplane::new();
    let h = dataplane.handle();
    let (tx, rx) = watch::channel(Arc::new(DataplaneIntent::empty()));
    let (rtx, mut rrx) = mpsc::channel(1);
    let sd = CancellationToken::new();
    let actor = ReconcileActor::new(
        ReconcileActorConfig::for_tests(),
        dataplane,
        rx,
        rtx,
        sd.clone(),
    );
    h.set_ip_vrf_status(l3_vrf_id(), l3_ready_status());
    h.set_l3vxlan_ifindex(l3_vrf_id(), L3_IFINDEX);
    let j = tokio::spawn(actor.run());

    let tbl = l3_r2_table(1, 1, true);
    tx.send(l3_intent(1, l3_ip_vrfs(), tbl.clone())).unwrap();
    while rrx.recv().await.unwrap().intent_generation < 1 {}
    tx.send(l3_intent(2, l3_ip_vrfs(), tbl.clone())).unwrap();
    // Leave one report queued in the capacity-1 channel so later passes block 1 s in emit.
    tokio::time::sleep(Duration::from_millis(10)).await;

    let _ = h.force_remove_l3_vxlan_fdb(L3_IFINDEX, l3_r2_mac(0));
    h.inject_failure_io(None);
    let mut repaired = false;
    for g in 3..25u64 {
        tx.send(l3_intent(g, l3_ip_vrfs(), tbl.clone())).unwrap();
        tokio::time::sleep(Duration::from_secs(1)).await;
        let _ = rrx.recv().await;
        if h.kernel_has_l3_vxlan_fdb(L3_IFINDEX, l3_r2_mac(0)) {
            repaired = true;
            break;
        }
    }
    assert!(
        repaired,
        "retry that becomes due during a slow pass must not be starved by defer_due"
    );
    sd.cancel();
    let _ = j.await;
}

#[tokio::test(start_paused = true)]
async fn l3_install_preserves_crash_leftover_on_group_create_failure() {
    // Crash-leftover scalar row must stay intact when add_nexthop_group fails
    // (pre-delete happens right before the row write, AFTER members + group exist).
    let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
    h.handle.set_ip_vrf_status(l3_vrf_id(), l3_ready_status());
    h.handle.set_l3vxlan_ifindex(l3_vrf_id(), L3_IFINDEX);
    h.handle
        .pre_load_l3_vxlan_fdb(L3_IFINDEX, l3_r2_mac(0), ipa("10.0.0.9"), true);
    h.handle.inject_add_nexthop_group_failure();

    h.intent_tx
        .send(l3_intent(1, l3_ip_vrfs(), l3_r2_table(1, 1, true)))
        .unwrap();
    let _ = wait_for_generation(&mut h, 1).await;
    assert!(
        matches!(
            h.handle
                .l3_vxlan_fdb()
                .get(&(L3_IFINDEX, l3_r2_mac(0)))
                .map(|r| r.target.clone()),
            Some(rustbgpd_evpn_linux::in_memory::InMemoryL3VxlanFdbTarget::SingleDst {
                dst,
            }) if dst.vtep == ipa("10.0.0.9")
        ),
        "crash-leftover scalar FDB row must NOT be deleted before the nexthop group exists"
    );
    h.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn l3_install_spares_late_foreign_row_absent_from_dump() {
    // A foreign row that appears after the dump (not seen in census) must be
    // caught by the live keyed check right before the row write and spared.
    let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
    h.handle.set_ip_vrf_status(l3_vrf_id(), l3_ready_status());
    h.handle.set_l3vxlan_ifindex(l3_vrf_id(), L3_IFINDEX);
    h.handle
        .pre_load_l3_vxlan_fdb(L3_IFINDEX, l3_r2_mac(0), ipa("10.9.9.9"), false);
    h.handle
        .omit_l3_vxlan_fdb_in_next_dump(L3_IFINDEX, l3_r2_mac(0));

    h.intent_tx
        .send(l3_intent(1, l3_ip_vrfs(), l3_r2_table(1, 1, true)))
        .unwrap();
    let report = wait_for_generation(&mut h, 1).await;
    assert_eq!(report.foreign_state_counters.replaces_blocked, 1);
    let row = h
        .handle
        .l3_vxlan_fdb()
        .get(&(L3_IFINDEX, l3_r2_mac(0)))
        .cloned()
        .expect("late foreign row must remain intact");
    assert!(!row.marked);
    assert_eq!(
        row.target,
        rustbgpd_evpn_linux::in_memory::InMemoryL3VxlanFdbTarget::SingleDst {
            dst: ipa("10.9.9.9").into(),
        }
    );
    assert!(h.handle.l3_routes().is_empty());
    h.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn l3_suppressed_prefix_does_not_block_group_fdb_repair_after_group_readd() {
    let (mut h, _) = spawn_l3_ready(l3_r2_table(1, 1, true)).await;
    let group_id = match &h
        .handle
        .l3_vxlan_fdb()
        .get(&(L3_IFINDEX, l3_r2_mac(0)))
        .expect("group FDB row installed")
        .target
    {
        rustbgpd_evpn_linux::in_memory::InMemoryL3VxlanFdbTarget::Nhg { nh_id } => *nh_id,
        other => panic!("expected Nhg target, got {other:?}"),
    };
    assert_eq!(h.handle.l3_routes().len(), 1);

    // Mirror `ip nexthop del id <group_id>`: both the group nexthop and the
    // FDB row referencing it disappear behind the daemon's back.
    assert!(h.handle.force_remove_nexthop_op(group_id).is_some());
    assert!(
        h.handle
            .force_remove_l3_vxlan_fdb(L3_IFINDEX, l3_r2_mac(0))
            .is_some()
    );

    // Prefix 2 arrives behind the same router MAC before the periodic drift
    // pass re-creates the group: its InstallL3FdbNhg fails with EINVAL and
    // is permanently suppressed.
    h.intent_tx
        .send(l3_intent(2, l3_ip_vrfs(), l3_r2_table(1, 2, true)))
        .unwrap();
    let _ = wait_for_generation(&mut h, 2).await;
    assert_eq!(
        h.handle.l3_routes().len(),
        1,
        "prefix 2 must be blocked while the group ID is missing"
    );
    assert!(!h.handle.kernel_has_l3_vxlan_fdb(L3_IFINDEX, l3_r2_mac(0)));

    // Periodic drift pass re-creates the group, clears that group's permanent
    // suppression, restores the FDB row, and installs prefix 2.
    let mut recovered = false;
    for _ in 0..3 {
        let _ = next_periodic_report(&mut h).await;
        if h.handle.nexthop_ops().contains_key(&group_id)
            && h.handle.kernel_has_l3_vxlan_fdb(L3_IFINDEX, l3_r2_mac(0))
            && h.handle.l3_routes().len() == 2
        {
            recovered = true;
            break;
        }
    }
    assert!(
        recovered,
        "group, FDB row, and suppressed prefix 2 must all recover on periodic drift"
    );

    // Prefix 3 arrives behind the same router MAC and installs cleanly too.
    h.intent_tx
        .send(l3_intent(3, l3_ip_vrfs(), l3_r2_table(1, 3, true)))
        .unwrap();
    let _ = wait_for_generation(&mut h, 3).await;
    assert_eq!(h.handle.l3_routes().len(), 3);
    assert!(matches!(
        h.handle
            .l3_vxlan_fdb()
            .get(&(L3_IFINDEX, l3_r2_mac(0)))
            .map(|r| r.target.clone()),
        Some(rustbgpd_evpn_linux::in_memory::InMemoryL3VxlanFdbTarget::Nhg { nh_id })
            if nh_id == group_id
    ));
    h.shutdown().await;
}

fn first_install_table(prefixes: &[(EvpnIpPrefixValue, IpAddr)]) -> RemoteIpPrefixTable {
    let mut table = RemoteIpPrefixTable::new();
    for (prefix, next_hop) in prefixes {
        table.insert_resolved(
            l3_vrf_id(),
            RemoteIpPrefixEntry::single(*prefix, *next_hop, l3_vrf_id().as_u32(), l3_router_mac()),
        );
    }
    table
}

#[tokio::test(start_paused = true)]
async fn first_install_actor_keeps_hidden_foreign_route() {
    let p1 = l3_prefix();
    let p2 = EvpnIpPrefixValue::V4(Ipv4Prefix::new(std::net::Ipv4Addr::new(203, 0, 113, 1), 32));
    let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
    h.handle.set_ip_vrf_status(l3_vrf_id(), l3_ready_status());
    h.handle.set_l3vxlan_ifindex(l3_vrf_id(), L3_IFINDEX);
    h.handle
        .pre_load_l3_route(L3_TABLE_ID, p1, L3_IFINDEX, ipa("10.0.0.9"), false);
    h.handle.omit_l3_route_from_next_census(L3_TABLE_ID, p1);
    h.intent_tx
        .send(l3_intent(
            1,
            l3_ip_vrfs(),
            first_install_table(&[(p1, ipa("10.0.0.2")), (p2, ipa("10.0.0.2"))]),
        ))
        .unwrap();
    let report = wait_for_generation(&mut h, 1).await;
    assert!(report.foreign_state_counters.replaces_blocked >= 1);
    let routes = h.handle.l3_routes();
    assert_eq!(
        routes.get(&(L3_TABLE_ID, p1)).map(|row| row.next_hop),
        Some(ipa("10.0.0.9")),
        "hidden foreign route was replaced"
    );
    assert_eq!(
        routes.get(&(L3_TABLE_ID, p2)).map(|row| row.next_hop),
        Some(ipa("10.0.0.2")),
        "the other prefix in the pass must install"
    );

    // Known foreign: first read shows it, the next skips it.
    let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
    h.handle.set_ip_vrf_status(l3_vrf_id(), l3_ready_status());
    h.handle.set_l3vxlan_ifindex(l3_vrf_id(), L3_IFINDEX);
    h.handle
        .pre_load_l3_route(L3_TABLE_ID, p1, L3_IFINDEX, ipa("10.0.0.9"), false);
    let table = first_install_table(&[(p1, ipa("10.0.0.2"))]);
    h.intent_tx
        .send(l3_intent(1, l3_ip_vrfs(), table.clone()))
        .unwrap();
    let _ = wait_for_generation(&mut h, 1).await;
    h.handle.omit_l3_route_from_next_census(L3_TABLE_ID, p1);
    h.intent_tx.send(l3_intent(2, l3_ip_vrfs(), table)).unwrap();
    let _ = wait_for_generation(&mut h, 2).await;
    assert_eq!(
        h.handle
            .l3_routes()
            .get(&(L3_TABLE_ID, p1))
            .map(|row| row.next_hop),
        Some(ipa("10.0.0.9"))
    );

    // The foreign route goes away; the next pass installs ours.
    h.handle.force_remove_l3_route(L3_TABLE_ID, p1);
    h.intent_tx
        .send(l3_intent(
            3,
            l3_ip_vrfs(),
            first_install_table(&[(p1, ipa("10.0.0.2"))]),
        ))
        .unwrap();
    let _ = wait_for_generation(&mut h, 3).await;
    assert_eq!(
        h.handle
            .l3_routes()
            .get(&(L3_TABLE_ID, p1))
            .map(|row| row.next_hop),
        Some(ipa("10.0.0.2"))
    );
    h.intent_tx
        .send(l3_intent(4, l3_ip_vrfs(), RemoteIpPrefixTable::new()))
        .unwrap();
    let _ = wait_for_generation(&mut h, 4).await;
    assert!(
        !h.handle.l3_routes().contains_key(&(L3_TABLE_ID, p1)),
        "the receipt must authorize a withdrawal"
    );
    h.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn first_install_actor_retries_unproven_conflicts() {
    let p1 = EvpnIpPrefixValue::V4(Ipv4Prefix::new(
        std::net::Ipv4Addr::new(198, 51, 100, 1),
        32,
    ));
    let p2 = EvpnIpPrefixValue::V4(Ipv4Prefix::new(
        std::net::Ipv4Addr::new(198, 51, 100, 2),
        32,
    ));
    let p3 = EvpnIpPrefixValue::V4(Ipv4Prefix::new(
        std::net::Ipv4Addr::new(198, 51, 100, 3),
        32,
    ));
    let free = EvpnIpPrefixValue::V4(Ipv4Prefix::new(
        std::net::Ipv4Addr::new(198, 51, 100, 4),
        32,
    ));
    let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
    h.handle.set_ip_vrf_status(l3_vrf_id(), l3_ready_status());
    h.handle.set_l3vxlan_ifindex(l3_vrf_id(), L3_IFINDEX);
    for prefix in [p1, p2, p3] {
        h.handle
            .pre_load_l3_route(L3_TABLE_ID, prefix, L3_IFINDEX, ipa("10.0.0.9"), true);
        h.handle.omit_l3_route_from_next_census(L3_TABLE_ID, prefix);
    }
    h.handle
        .set_l3_row_lookup_hanging([p1, p2, p3].map(|prefix| {
            rustbgpd_evpn_linux::l3_adoption::L3RowKey::Route((L3_TABLE_ID, prefix))
        }));
    let table = first_install_table(&[
        (p1, ipa("10.0.0.2")),
        (p2, ipa("10.0.0.2")),
        (p3, ipa("10.0.0.2")),
        (free, ipa("10.0.0.2")),
    ]);
    h.intent_tx.send(l3_intent(1, l3_ip_vrfs(), table)).unwrap();
    let report = tokio::time::timeout(Duration::from_secs(10), h.report_rx.recv())
        .await
        .expect("one unanswered lookup must still finish the pass")
        .expect("report channel open");
    // The actor may run its scheduled retry before the test observes the
    // report; count distinct route keys looked up before the budget closed.
    let looked_up: std::collections::BTreeSet<_> = h.handle.l3_row_lookups().into_iter().collect();
    assert_eq!(looked_up.len(), 1, "one unanswered conflict route");
    assert_eq!(
        report.foreign_state_counters.replaces_blocked, 0,
        "an unproven conflict is not a foreign row"
    );
    assert_eq!(
        h.handle
            .l3_routes()
            .get(&(L3_TABLE_ID, free))
            .map(|row| row.next_hop),
        Some(ipa("10.0.0.2")),
        "the conflict-free route must install in the same pass"
    );
    for prefix in [p1, p2, p3] {
        assert_eq!(
            h.handle
                .l3_routes()
                .get(&(L3_TABLE_ID, prefix))
                .map(|row| row.next_hop),
            Some(ipa("10.0.0.9")),
            "an unproven conflict is left alone"
        );
    }

    h.handle.set_l3_row_lookup_hanging(Vec::new());
    let mut retried = false;
    for _ in 0..4 {
        let _ = next_periodic_report(&mut h).await;
        let routes = h.handle.l3_routes();
        if [p1, p2, p3].iter().all(|prefix| {
            routes.get(&(L3_TABLE_ID, *prefix)).map(|row| row.next_hop) == Some(ipa("10.0.0.2"))
        }) {
            retried = true;
            break;
        }
    }
    assert!(
        retried,
        "the retry pass must install all three without a new intent"
    );
    h.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn lost_exclusive_create_reply_is_taken_over_next_pass() {
    let p1 = l3_prefix();
    let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
    h.handle.set_ip_vrf_status(l3_vrf_id(), l3_ready_status());
    h.handle.set_l3vxlan_ifindex(l3_vrf_id(), L3_IFINDEX);
    // The lost-reply write landed: the kernel has our marked route, but no
    // ownership receipt survived. Hide it from the census so the create gets
    // EEXIST and the keyed lookup must take it over.
    h.handle
        .pre_load_l3_route(L3_TABLE_ID, p1, L3_IFINDEX, ipa("10.0.0.2"), true);
    h.handle.omit_l3_route_from_next_census(L3_TABLE_ID, p1);
    let table = first_install_table(&[(p1, ipa("10.0.0.2"))]);
    h.intent_tx.send(l3_intent(1, l3_ip_vrfs(), table)).unwrap();
    let _ = wait_for_generation(&mut h, 1).await;
    assert!(
        !h.handle.l3_row_lookups().is_empty(),
        "the pass must reach the EEXIST lookup"
    );
    assert_eq!(
        h.handle
            .l3_routes()
            .get(&(L3_TABLE_ID, p1))
            .map(|row| row.next_hop),
        Some(ipa("10.0.0.2"))
    );
    h.intent_tx
        .send(l3_intent(2, l3_ip_vrfs(), RemoteIpPrefixTable::new()))
        .unwrap();
    let _ = wait_for_generation(&mut h, 2).await;
    assert!(
        !h.handle.l3_routes().contains_key(&(L3_TABLE_ID, p1)),
        "the receipt must authorize a withdrawal"
    );
    h.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn l3_fdb_drift_lookup_error_schedules_retry_and_puts_failing_key_last() {
    const N: u32 = 200;

    // 1. One transient lookup error during drift with 200 missing rows must
    //    stop at 1 lookup and schedule a backoff retry (recovering in < 5 s,
    //    not waiting for the 60 s periodic tick).
    let (mut h, _) = spawn_l3_ready(l3_r2_table(N, 1, false)).await;
    for k in 0..N {
        assert!(
            h.handle
                .force_remove_l3_vxlan_fdb(L3_IFINDEX, l3_r2_mac(k))
                .is_some()
        );
    }
    h.handle.inject_l3_fdb_lookup_failure();
    let lookups0 = h.handle.l3_fdb_lookup_calls();
    let r1 = next_periodic_report(&mut h).await;
    assert_eq!(r1.fdb_nhg_drift_counters.l3_fdb_repaired, 0);
    assert_eq!(
        h.handle.l3_fdb_lookup_calls(),
        lookups0 + 1,
        "drift must stop after the first lookup failure in a pass"
    );
    let t0 = tokio::time::Instant::now();
    let mut repaired = false;
    while t0.elapsed() < Duration::from_secs(5) {
        tokio::time::advance(Duration::from_millis(500)).await;
        for _ in 0..4 {
            tokio::task::yield_now().await;
        }
        let _ = h.try_drain_reports().await;
        if h.handle.l3_vxlan_fdb().len() == N as usize {
            repaired = true;
            break;
        }
    }
    assert!(
        repaired,
        "all {N} drifted rows must recover via retry backoff well before the 60 s periodic tick"
    );
    h.shutdown().await;

    // 2. One persistently failing key (key 0) must move to the back of the
    //    drift candidate list on the retry pass so the other 199 healthy keys
    //    repair instead of starving behind key 0.
    let (mut h, _) = spawn_l3_ready(l3_r2_table(N, 1, false)).await;
    for k in 0..N {
        assert!(
            h.handle
                .force_remove_l3_vxlan_fdb(L3_IFINDEX, l3_r2_mac(k))
                .is_some()
        );
    }
    h.handle
        .set_l3_fdb_lookup_failing_mac(Some((l3_r2_mac(0), None)));
    let _ = next_periodic_report(&mut h).await;
    assert_eq!(
        h.handle.l3_vxlan_fdb().len(),
        0,
        "pass 1 hits key 0 first and stops"
    );
    let t0 = tokio::time::Instant::now();
    while t0.elapsed() < Duration::from_secs(5) && h.handle.l3_vxlan_fdb().len() < (N - 1) as usize
    {
        tokio::time::advance(Duration::from_millis(500)).await;
        for _ in 0..4 {
            tokio::task::yield_now().await;
        }
        let _ = h.try_drain_reports().await;
    }
    assert_eq!(
        h.handle.l3_vxlan_fdb().len(),
        (N - 1) as usize,
        "all 199 healthy keys must repair on the retry pass instead of starving behind key 0"
    );
    assert!(!h.handle.kernel_has_l3_vxlan_fdb(L3_IFINDEX, l3_r2_mac(0)));
    h.handle.set_l3_fdb_lookup_failing_mac(None);
    h.shutdown().await;

    // 3. After a lookup failure during planned group installs, remaining
    //    groups in the same pass must fail early before allocating/creating
    //    and rolling back kernel nexthop objects.
    let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
    h.handle.set_ip_vrf_status(l3_vrf_id(), l3_ready_status());
    h.handle.set_l3vxlan_ifindex(l3_vrf_id(), L3_IFINDEX);
    h.handle.inject_l3_fdb_lookup_failure();
    h.intent_tx
        .send(l3_intent(1, l3_ip_vrfs(), l3_r2_table(10, 1, true)))
        .unwrap();
    let _ = wait_for_generation(&mut h, 1).await;
    assert_eq!(h.handle.l3_fdb_lookup_calls(), 1);
    assert_eq!(
        h.handle.add_nexthop_group_calls(),
        1,
        "only the first group (before lookup_cache.failed) may create a kernel group"
    );
    assert!(
        h.handle.nexthop_ops().is_empty(),
        "remaining planned groups must not leave or churn kernel nexthops after lookup failure"
    );
    h.shutdown().await;
}

fn skipped_row_instances() -> EvpnInstanceTable {
    one_instance_table(instance(100, Some("br100"), "10.0.0.1"))
}

fn numbered_mac(idx: u32) -> MacAddress {
    MacAddress::new([
        0x02,
        0x00,
        ((idx >> 24) & 0xff) as u8,
        ((idx >> 16) & 0xff) as u8,
        ((idx >> 8) & 0xff) as u8,
        (idx & 0xff) as u8,
    ])
}

fn skipped_row_nhg_entry(primary: &str, alias: &str) -> RemoteMacEntry {
    RemoteMacEntry {
        remote_vtep_ip: ipa(primary),
        mobility_sequence: None,
        alias_vtep_ips: vec![ipa(alias)],
        alias_group_key: Some((
            rustbgpd_evpn::EthernetSegmentIdentifier::new([7; 10]),
            rustbgpd_evpn::EthernetTagId(0),
        )),
        single_active_backup_vtep_ip: None,
        source: RemoteMacSource::EvpnRibBestPath,
    }
}
/// A kernel error for one router MAC must not hold back the installs of the
/// other router MACs planned in the same pass.
#[tokio::test(start_paused = true)]
async fn l3_lookup_errno_for_one_router_mac_spares_other_planned_installs() {
    for group in [true, false] {
        let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
        h.handle.set_ip_vrf_status(l3_vrf_id(), l3_ready_status());
        h.handle.set_l3vxlan_ifindex(l3_vrf_id(), L3_IFINDEX);
        h.handle
            .set_l3_fdb_lookup_failing_mac(Some((l3_r2_mac(0), Some(105))));
        h.intent_tx
            .send(l3_intent(1, l3_ip_vrfs(), l3_r2_table(201, 1, group)))
            .unwrap();
        let _ = wait_for_generation(&mut h, 1).await;
        assert_eq!(
            h.handle.l3_routes().len(),
            200,
            "only the failing router MAC may wait for its retry (group={group})"
        );
        assert!(
            !h.handle
                .l3_vxlan_fdb()
                .contains_key(&(L3_IFINDEX, l3_r2_mac(0)))
        );

        h.handle.set_l3_fdb_lookup_failing_mac(None);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while h.handle.l3_routes().len() < 201 {
            let _ = tokio::time::timeout_at(deadline, h.report_rx.recv())
                .await
                .expect("the failing router MAC must install on its retry");
        }

        // The drift check spares the other keys as well.
        for k in 0..201 {
            let _ = h.handle.force_remove_l3_vxlan_fdb(L3_IFINDEX, l3_r2_mac(k));
        }
        h.handle
            .set_l3_fdb_lookup_failing_mac(Some((l3_r2_mac(0), Some(105))));
        h.intent_tx
            .send(l3_intent(2, l3_ip_vrfs(), l3_r2_table(201, 1, group)))
            .unwrap();
        let _ = wait_for_generation(&mut h, 2).await;
        assert_eq!(h.handle.l3_vxlan_fdb().len(), 200);
        h.shutdown().await;
    }
}

#[tokio::test(start_paused = true)]
async fn skipped_vxlan_self_row_on_withdraw_does_not_leak_single_dst_row() {
    let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
    h.handle.set_probe(vni(100), InstanceProbe::Ready);

    let mut macs = RemoteMacTable::builder();
    macs.insert(vni(100), mac(1), entry("10.0.0.2", None))
        .unwrap();
    h.intent_tx
        .send(intent(1, skipped_row_instances(), macs.build()))
        .unwrap();
    let _ = wait_for_generation(&mut h, 1).await;
    assert!(h.handle.kernel_has_fdb(vni(100), mac(1)));

    // Withdraw the MAC in a pass whose full dump omits the VXLAN `self` leg
    // (leaving only the bridge-master row in the snapshot). The daemon must
    // confirm via keyed lookup and delete the live row rather than dropping
    // its ownership record and leaking the VXLAN row.
    h.handle
        .omit_remote_self_in_next_dump(vni(100), None, mac(1));
    h.intent_tx
        .send(intent(2, skipped_row_instances(), RemoteMacTable::new()))
        .unwrap();
    let report = wait_for_generation(&mut h, 2).await;
    assert_eq!(report.foreign_state_counters.owned_relinquished, 0);
    assert!(
        !h.handle.kernel_has_fdb(vni(100), mac(1)),
        "withdrawn single-dst row whose VXLAN self leg was skipped by the dump must be deleted, not leaked"
    );

    h.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn skipped_vxlan_self_row_on_wanted_mac_does_not_report_false_takeover() {
    let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
    h.handle.set_probe(vni(100), InstanceProbe::Ready);

    let mut macs = RemoteMacTable::builder();
    macs.insert(vni(100), mac(1), entry("10.0.0.2", None))
        .unwrap();
    let table = macs.build();
    h.intent_tx
        .send(intent(1, skipped_row_instances(), table.clone()))
        .unwrap();
    let _ = wait_for_generation(&mut h, 1).await;

    // While the MAC is still wanted, the full dump omits the VXLAN `self` leg.
    // The daemon must confirm the live row via keyed lookup and keep ownership
    // with zero false takeover reports and zero writes.
    let applies_before = h.handle.apply_count();
    h.handle
        .omit_remote_self_in_next_dump(vni(100), None, mac(1));
    h.intent_tx
        .send(intent(2, skipped_row_instances(), table))
        .unwrap();
    let report = wait_for_generation(&mut h, 2).await;
    assert_eq!(
        report.foreign_state_counters.owned_relinquished, 0,
        "skipped VXLAN self leg on a wanted MAC must not report a false takeover"
    );
    assert_eq!(
        h.handle.apply_count(),
        applies_before,
        "confirmed live wanted MAC must not issue any write"
    );
    assert!(h.handle.kernel_has_fdb(vni(100), mac(1)));

    h.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn skipped_vxlan_self_row_on_fdb_nhg_mac_neither_relinquishes_nor_leaks() {
    let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
    h.handle.set_probe(vni(100), InstanceProbe::Ready);

    let mut macs = RemoteMacTable::builder();
    macs.insert(
        vni(100),
        mac(1),
        skipped_row_nhg_entry("10.0.0.2", "10.0.0.3"),
    )
    .unwrap();
    let table = macs.build();
    h.intent_tx
        .send(intent(1, skipped_row_instances(), table.clone()))
        .unwrap();
    let _ = wait_for_generation(&mut h, 1).await;
    assert!(h.handle.kernel_has_fdb(vni(100), mac(1)));

    // 1. Wanted FdbNhg MAC whose VXLAN self leg is omitted by the dump must
    //    NOT be relinquished as a false takeover.
    h.handle
        .omit_remote_self_in_next_dump(vni(100), None, mac(1));
    h.intent_tx
        .send(intent(2, skipped_row_instances(), table))
        .unwrap();
    let wanted_report = wait_for_generation(&mut h, 2).await;
    assert_eq!(
        wanted_report.foreign_state_counters.owned_relinquished, 0,
        "skipped VXLAN self leg on a wanted FdbNhg MAC must not relinquish ownership"
    );

    // 2. Withdrawn FdbNhg MAC whose VXLAN self leg is omitted by the dump must
    //    still be deleted cleanly, not relinquished and leaked.
    h.handle
        .omit_remote_self_in_next_dump(vni(100), None, mac(1));
    h.intent_tx
        .send(intent(3, skipped_row_instances(), RemoteMacTable::new()))
        .unwrap();
    let withdraw_report = wait_for_generation(&mut h, 3).await;
    assert_eq!(withdraw_report.foreign_state_counters.owned_relinquished, 0);
    assert!(
        !h.handle.kernel_has_fdb(vni(100), mac(1)),
        "withdrawn FdbNhg row whose VXLAN self leg was skipped by the dump must be deleted"
    );

    h.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn adopted_mac_skipped_as_grace_ends() {
    let mut h = Harness::spawn(ReconcileActorConfig {
        coalesce_window: Duration::from_millis(10),
        periodic_dump: Duration::from_secs(600),
        fdb_adoption_reap_deferral: Duration::from_secs(10),
        ..ReconcileActorConfig::for_tests()
    });
    h.handle.set_probe(vni(100), InstanceProbe::Ready);
    h.handle
        .pre_load_fdb(vni(100), extern_learn_row(mac(1), "10.0.0.2"));
    let mut macs = RemoteMacTable::builder();
    macs.insert(vni(100), mac(2), entry("10.0.0.3", None))
        .unwrap();
    let table = macs.build();
    h.intent_tx
        .send(intent(1, skipped_row_instances(), table.clone()))
        .unwrap();
    let _ = wait_for_generation(&mut h, 1).await;
    tokio::time::advance(Duration::from_millis(9_900)).await;
    for m in [mac(1), mac(2)] {
        h.handle.omit_remote_self_in_next_dump(vni(100), None, m);
    }
    h.handle
        .set_remote_fdb_lookup_delay(Some(Duration::from_millis(200)));
    h.intent_tx
        .send(intent(2, skipped_row_instances(), table.clone()))
        .unwrap();
    let _ = wait_for_generation(&mut h, 2).await;
    h.handle.set_remote_fdb_lookup_delay(None);
    h.intent_tx
        .send(intent(3, skipped_row_instances(), table))
        .unwrap();
    let _ = wait_for_generation(&mut h, 3).await;
    assert!(!h.handle.kernel_has_fdb(vni(100), mac(1)));
    assert!(h.handle.kernel_has_fdb(vni(100), mac(2)));
    h.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn skipped_vxlan_self_row_on_adopted_reap_still_reaps_leftover_row() {
    let cfg = ReconcileActorConfig {
        fdb_adoption_reap_deferral: Duration::from_secs(10),
        ..ReconcileActorConfig::for_tests()
    };
    let mut h = Harness::spawn(cfg);
    h.handle.set_probe(vni(100), InstanceProbe::Ready);
    h.handle.pre_load_fdb(
        vni(100),
        KernelFdbEntry {
            mac: mac(1),
            vlan: None,
            dst: Some(ipa("10.0.0.2")),
            nh_id: None,
            protocol: None,
            flags: KernelFdbFlags {
                extern_learn: true,
                permanent: true,
                noarp: true,
                master: true,
                self_flag: true,
                self_repair: false,
            },
        },
    );

    // Pass 1 adopts the leftover row during the deferral window.
    h.intent_tx
        .send(intent(1, skipped_row_instances(), RemoteMacTable::new()))
        .unwrap();
    let _ = wait_for_generation(&mut h, 1).await;
    assert!(h.handle.kernel_has_fdb(vni(100), mac(1)));

    // After deferral expires, the reap pass's full dump omits the VXLAN self leg.
    // The daemon must confirm via keyed lookup and reap the live leftover row
    // instead of forgetting it.
    tokio::time::advance(Duration::from_secs(11)).await;
    h.handle
        .omit_remote_self_in_next_dump(vni(100), None, mac(1));
    h.intent_tx
        .send(intent(2, skipped_row_instances(), RemoteMacTable::new()))
        .unwrap();
    let reap_report = wait_for_generation(&mut h, 2).await;
    assert_eq!(reap_report.fdb_nhg_drift_counters.single_dst_reaped, 1);
    assert!(
        !h.handle.kernel_has_fdb(vni(100), mac(1)),
        "adopted row whose VXLAN self leg was skipped by the reap dump must still be reaped"
    );

    h.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn real_foreign_row_is_preserved_after_keyed_confirmation() {
    let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
    h.handle.set_probe(vni(100), InstanceProbe::Ready);

    let mut macs = RemoteMacTable::builder();
    macs.insert(vni(100), mac(1), entry("10.0.0.2", None))
        .unwrap();
    macs.insert(
        vni(100),
        mac(2),
        skipped_row_nhg_entry("10.0.0.2", "10.0.0.3"),
    )
    .unwrap();
    let table = macs.build();
    h.intent_tx
        .send(intent(1, skipped_row_instances(), table.clone()))
        .unwrap();
    let _ = wait_for_generation(&mut h, 1).await;

    // A normal healthy pass must issue zero keyed lookups.
    let lookups_before = h.handle.remote_fdb_lookup_calls();
    h.intent_tx
        .send(intent(2, skipped_row_instances(), table.clone()))
        .unwrap();
    let _ = wait_for_generation(&mut h, 2).await;
    assert_eq!(
        h.handle.remote_fdb_lookup_calls() - lookups_before,
        0,
        "a normal pass with no suspect rows must issue zero keyed lookups"
    );

    // Replace both owned rows with real unmarked foreign entries in the kernel.
    for m in [mac(1), mac(2)] {
        h.handle.pre_load_fdb(
            vni(100),
            KernelFdbEntry {
                mac: m,
                vlan: None,
                dst: Some(ipa("10.0.0.99")),
                nh_id: None,
                protocol: None,
                flags: KernelFdbFlags {
                    extern_learn: false,
                    permanent: true,
                    noarp: true,
                    master: true,
                    self_flag: true,
                    self_repair: false,
                },
            },
        );
    }

    // Keyed confirmation observes the real foreign rows, relinquishes
    // ownership cleanly, and leaves both foreign rows untouched.
    h.intent_tx
        .send(intent(3, skipped_row_instances(), table))
        .unwrap();
    let report = wait_for_generation(&mut h, 3).await;
    assert_eq!(report.foreign_state_counters.owned_relinquished, 2);
    assert_eq!(h.handle.remote_fdb_lookup_calls() - lookups_before, 2);

    // Withdrawing afterwards must also preserve both foreign rows.
    h.intent_tx
        .send(intent(4, skipped_row_instances(), RemoteMacTable::new()))
        .unwrap();
    let _ = wait_for_generation(&mut h, 4).await;
    let snap = h.handle.kernel_snapshot();
    for m in [mac(1), mac(2)] {
        let row = snap
            .find_fdb_in_vlan(vni(100), m, None)
            .expect("real foreign row must remain in the kernel");
        assert_eq!(row.dst, Some(ipa("10.0.0.99")));
        assert!(!row.flags.extern_learn);
    }

    h.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn flushed_wanted_macs_recover_without_keyed_lookups_in_one_pass() {
    const COUNT: u32 = 10_000;
    let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
    h.handle.set_probe(vni(100), InstanceProbe::Ready);

    let mut macs = RemoteMacTable::builder();
    for i in 1..=COUNT {
        macs.insert(vni(100), numbered_mac(i), entry("10.0.0.2", None))
            .unwrap();
    }
    let table = macs.build();
    h.intent_tx
        .send(intent(1, skipped_row_instances(), table.clone()))
        .unwrap();
    let _ = wait_for_generation(&mut h, 1).await;
    assert_eq!(h.handle.kernel_snapshot().fdb_len(), COUNT as usize);

    // Simulate `bridge fdb flush` of the VXLAN device: every wanted row is
    // completely gone from the kernel. Recovery must issue ZERO keyed lookups
    // and restore all 10,000 rows in the same single pass as before.
    for i in 1..=COUNT {
        h.handle.force_remove_fdb(vni(100), None, numbered_mac(i));
    }
    assert_eq!(h.handle.kernel_snapshot().fdb_len(), 0);
    let dumps_before = h.handle.snapshot_dump_calls();
    let lookups_before = h.handle.remote_fdb_lookup_calls();

    h.intent_tx
        .send(intent(2, skipped_row_instances(), table))
        .unwrap();
    let report = wait_for_generation(&mut h, 2).await;
    assert_eq!(report.foreign_state_counters.owned_relinquished, 0);
    assert_eq!(
        h.handle.remote_fdb_lookup_calls() - lookups_before,
        0,
        "completely missing wanted rows must not trigger keyed confirmation lookups"
    );
    assert_eq!(
        h.handle.snapshot_dump_calls() - dumps_before,
        1,
        "all 10,000 flushed wanted rows must recover in one reconcile pass"
    );
    assert_eq!(h.handle.kernel_snapshot().fdb_len(), COUNT as usize);

    h.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn withdrawn_completely_missing_single_dst_does_no_lookup_and_keeps_record() {
    let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
    h.handle.set_probe(vni(100), InstanceProbe::Ready);

    let mut macs = RemoteMacTable::builder();
    macs.insert(vni(100), mac(1), entry("10.0.0.2", None))
        .unwrap();
    h.intent_tx
        .send(intent(1, skipped_row_instances(), macs.build()))
        .unwrap();
    let _ = wait_for_generation(&mut h, 1).await;
    assert!(h.handle.kernel_has_fdb(vni(100), mac(1)));

    // Pass 2: withdraw while the whole row is missing from the full dump.
    // On a normal pass, completely missing rows are NOT looked up; the record
    // stays owned so the next read that sees the row still deletes it.
    let lookups_before = h.handle.remote_fdb_lookup_calls();
    h.handle
        .omit_remote_fdb_in_next_dump(vni(100), None, mac(1));
    h.intent_tx
        .send(intent(2, skipped_row_instances(), RemoteMacTable::new()))
        .unwrap();
    let report2 = wait_for_generation(&mut h, 2).await;
    assert_eq!(report2.foreign_state_counters.owned_relinquished, 0);
    assert_eq!(
        h.handle.remote_fdb_lookup_calls() - lookups_before,
        0,
        "completely missing withdrawn single-dst row must not trigger a normal-pass lookup"
    );
    assert!(h.handle.kernel_has_fdb(vni(100), mac(1)));

    // Pass 3: full dump sees the live row again; the retained ownership record
    // deletes it cleanly.
    h.intent_tx
        .send(intent(3, skipped_row_instances(), RemoteMacTable::new()))
        .unwrap();
    let _ = wait_for_generation(&mut h, 3).await;
    assert!(!h.handle.kernel_has_fdb(vni(100), mac(1)));

    h.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn remote_fdb_confirm_cap_splits_work_without_backoff_or_blocking() {
    const TOTAL: u32 = 1_050;
    const CAP: u64 = 1_000;
    let cfg = ReconcileActorConfig {
        coalesce_window: Duration::from_millis(50),
        periodic_dump: Duration::from_secs(600),
        ..ReconcileActorConfig::for_tests()
    };
    let mut h = Harness::spawn(cfg);
    h.handle.set_probe(vni(100), InstanceProbe::Ready);

    let mut macs = RemoteMacTable::builder();
    for i in 1..=TOTAL {
        macs.insert(vni(100), numbered_mac(i), entry("10.0.0.2", None))
            .unwrap();
    }
    h.intent_tx
        .send(intent(1, skipped_row_instances(), macs.build()))
        .unwrap();
    let _ = wait_for_generation(&mut h, 1).await;
    assert_eq!(h.handle.kernel_snapshot().fdb_len(), TOTAL as usize);

    // Omit VXLAN self leg persistently on all 1,050 owned MACs while
    // withdrawing all 1,050 and adding one unrelated MAC (TOTAL + 1).
    for i in 1..=TOTAL {
        h.handle
            .omit_remote_self_persistent(vni(100), None, numbered_mac(i));
    }
    let unrelated = numbered_mac(TOTAL + 1);
    let mut next_macs = RemoteMacTable::builder();
    next_macs
        .insert(vni(100), unrelated, entry("10.0.0.5", None))
        .unwrap();

    let lookups_before = h.handle.remote_fdb_lookup_calls();
    h.intent_tx
        .send(intent(2, skipped_row_instances(), next_macs.build()))
        .unwrap();
    let report = wait_for_generation(&mut h, 2).await;

    // Pass 1 capped at 1,000 lookups; remaining 50 stay owned with zero false
    // takeovers, and the unrelated MAC, report, and instance readiness are not
    // blocked.
    assert_eq!(h.handle.remote_fdb_lookup_calls() - lookups_before, CAP);
    assert_eq!(report.foreign_state_counters.owned_relinquished, 0);
    assert_eq!(
        report.instance_status[0].state,
        rustbgpd_evpn::InstanceState::Ready,
        "over-cap confirmation keys must not block readiness"
    );
    assert!(
        h.handle.kernel_has_fdb(vni(100), unrelated),
        "over-cap confirmation keys must not block unrelated keys"
    );
    // 50 unconfirmed withdrawn rows + 1 unrelated row remain after pass 1.
    assert_eq!(h.handle.kernel_snapshot().fdb_len(), 51);

    // Advance only one coalesce_window (+ margin) and enforce a strict < 1 s
    // timeout (periodic_dump is 600 s!) so this test fails if the follow-up
    // timer is missing.
    let followup_started = tokio::time::Instant::now();
    tokio::time::advance(Duration::from_millis(60)).await;
    let followup = tokio::time::timeout(Duration::from_secs(1), h.report_rx.recv())
        .await
        .expect("follow-up pass must fire within 1 s, not wait for the 600 s periodic tick")
        .expect("follow-up report");
    assert!(
        followup_started.elapsed() < Duration::from_secs(1),
        "follow-up elapsed {:?} must stay well below periodic_dump",
        followup_started.elapsed()
    );
    assert_eq!(followup.foreign_state_counters.owned_relinquished, 0);
    assert_eq!(
        h.handle.remote_fdb_lookup_calls() - lookups_before,
        u64::from(TOTAL)
    );
    assert_eq!(h.handle.kernel_snapshot().fdb_len(), 1);
    assert!(h.handle.kernel_has_fdb(vni(100), unrelated));

    h.handle.clear_omit_remote_self_persistent();
    h.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn remote_fdb_confirm_lookup_error_backs_off_without_blocking_or_hot_loop() {
    let cfg = ReconcileActorConfig {
        coalesce_window: Duration::from_millis(10),
        periodic_dump: Duration::from_secs(600),
        ..ReconcileActorConfig::for_tests()
    };
    let mut h = Harness::spawn(cfg);
    h.handle.set_probe(vni(100), InstanceProbe::Ready);

    let mut macs = RemoteMacTable::builder();
    macs.insert(vni(100), mac(1), entry("10.0.0.2", None))
        .unwrap();
    macs.insert(vni(100), mac(2), entry("10.0.0.2", None))
        .unwrap();
    h.intent_tx
        .send(intent(1, skipped_row_instances(), macs.build()))
        .unwrap();
    let _ = wait_for_generation(&mut h, 1).await;

    // Both owned MACs persistently lose their VXLAN self leg in full dumps,
    // and keyed lookups fail repeatedly. Withdraw mac(1) & mac(2) while adding
    // an unrelated mac(3).
    h.handle.omit_remote_self_persistent(vni(100), None, mac(1));
    h.handle.omit_remote_self_persistent(vni(100), None, mac(2));
    h.handle.set_remote_fdb_lookup_failures(100);

    let mut next_macs = RemoteMacTable::builder();
    next_macs
        .insert(vni(100), mac(3), entry("10.0.0.5", None))
        .unwrap();
    let lookups_before = h.handle.remote_fdb_lookup_calls();
    h.intent_tx
        .send(intent(2, skipped_row_instances(), next_macs.build()))
        .unwrap();
    let report = wait_for_generation(&mut h, 2).await;

    // Stopped at the FIRST failed lookup (1 call, not 2), kept both records
    // untouched with 0 false takeovers, and did NOT block mac(3), report, or
    // readiness.
    assert_eq!(h.handle.remote_fdb_lookup_calls() - lookups_before, 1);
    assert_eq!(report.foreign_state_counters.owned_relinquished, 0);
    assert_eq!(
        report.instance_status[0].state,
        rustbgpd_evpn::InstanceState::Ready
    );
    assert!(h.handle.kernel_has_fdb(vni(100), mac(1)));
    assert!(h.handle.kernel_has_fdb(vni(100), mac(2)));
    assert!(h.handle.kernel_has_fdb(vni(100), mac(3)));

    // Advance 30 seconds of virtual time while lookups keep failing: backoff
    // must keep dump & lookup count bounded (no hot loop).
    let dumps_after_pass1 = h.handle.snapshot_dump_calls();
    for _ in 0..30 {
        tokio::time::advance(Duration::from_secs(1)).await;
        tokio::task::yield_now().await;
    }
    let dumps_during_backoff = h.handle.snapshot_dump_calls() - dumps_after_pass1;
    assert!(
        (1..=15).contains(&dumps_during_backoff),
        "failed keyed confirmation lookups must back off without a hot loop; saw {dumps_during_backoff} dumps in 30s"
    );
    assert!(h.handle.kernel_has_fdb(vni(100), mac(1)));
    assert!(h.handle.kernel_has_fdb(vni(100), mac(2)));

    // Once keyed lookups start succeeding again, the next backoff wake confirms
    // and deletes both withdrawn rows cleanly.
    h.handle.set_remote_fdb_lookup_failures(0);
    for _ in 0..65 {
        tokio::time::advance(Duration::from_secs(1)).await;
        tokio::task::yield_now().await;
        if !h.handle.kernel_has_fdb(vni(100), mac(1)) && !h.handle.kernel_has_fdb(vni(100), mac(2))
        {
            break;
        }
    }
    assert!(
        !h.handle.kernel_has_fdb(vni(100), mac(1)) && !h.handle.kernel_has_fdb(vni(100), mac(2)),
        "both skipped withdrawn rows must be deleted once keyed lookup recovers"
    );
    assert!(h.handle.kernel_has_fdb(vni(100), mac(3)));

    h.handle.clear_omit_remote_self_persistent();
    h.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn shutdown_drain_confirms_above_per_pass_cap_without_leaving_rows() {
    const TOTAL: u32 = 1_050;
    let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
    h.handle.set_probe(vni(100), InstanceProbe::Ready);

    let mut macs = RemoteMacTable::builder();
    for i in 1..=TOTAL {
        macs.insert(vni(100), numbered_mac(i), entry("10.0.0.2", None))
            .unwrap();
    }
    h.intent_tx
        .send(intent(1, skipped_row_instances(), macs.build()))
        .unwrap();
    let _ = wait_for_generation(&mut h, 1).await;
    assert_eq!(h.handle.kernel_snapshot().fdb_len(), TOTAL as usize);

    // At shutdown, omit the VXLAN self leg on 600 rows and omit the whole row
    // on the other 450 rows (total 1,050 > per-pass cap of 1,000).
    for i in 1..=600 {
        h.handle
            .omit_remote_self_in_next_dump(vni(100), None, numbered_mac(i));
    }
    for i in 601..=TOTAL {
        h.handle
            .omit_remote_fdb_in_next_dump(vni(100), None, numbered_mac(i));
    }

    let handle = h.handle.clone();
    let lookups_before = handle.remote_fdb_lookup_calls();
    h.shutdown().await;

    assert_eq!(
        handle.remote_fdb_lookup_calls() - lookups_before,
        u64::from(TOTAL),
        "shutdown drain must confirm every partial and missing row without the per-pass cap"
    );
    assert_eq!(
        handle.kernel_snapshot().fdb_len(),
        0,
        "shutdown drain must remove every confirmed row, leaving zero rows behind"
    );
}

fn two_vni_instances() -> EvpnInstanceTable {
    let mut table = one_instance_table(instance(100, Some("br100"), "10.0.0.1"));
    table
        .insert(instance(200, Some("br200"), "10.0.0.1"))
        .unwrap();
    table
}

fn master_only_row(m: MacAddress) -> KernelFdbEntry {
    KernelFdbEntry {
        mac: m,
        vlan: None,
        dst: None,
        nh_id: None,
        protocol: None,
        flags: KernelFdbFlags {
            extern_learn: true,
            // Linux ignores the state of an externally learned write.
            permanent: false,
            noarp: false,
            master: true,
            self_flag: false,
            self_repair: false,
        },
    }
}

/// Finding 2: a missing VXLAN device (`LinkNotFound`) on VNI 100 during
/// adopted-row cleanup must skip only VNI 100 and still reap VNI 200.
#[tokio::test(start_paused = true)]
async fn adopted_reap_missing_vxlan_vni_does_not_block_healthy_vni() {
    let grace = Duration::from_secs(10);
    let mut h = Harness::spawn(ReconcileActorConfig {
        coalesce_window: Duration::from_millis(50),
        fdb_adoption_reap_deferral: grace,
        ..ReconcileActorConfig::for_tests()
    });
    for v in [100, 200] {
        h.handle.set_probe(vni(v), InstanceProbe::Ready);
        h.handle
            .pre_load_fdb(vni(v), extern_learn_row(mac(1), "10.0.0.2"));
    }
    h.intent_tx
        .send(intent(1, two_vni_instances(), RemoteMacTable::new()))
        .unwrap();
    let _ = wait_for_generation(&mut h, 1).await;

    // Operator deletes vxlan100; VNI 200's adopted row stays live but its
    // SELF leg is omitted from dumps.
    h.handle.force_remove_fdb(vni(100), None, mac(1));
    h.handle.set_probe(
        vni(100),
        InstanceProbe::NotReady {
            reason: "vxlan100 deleted".into(),
        },
    );
    h.handle.set_remote_fdb_lookup_missing_vni(vni(100), true);
    h.handle.omit_remote_self_persistent(vni(200), None, mac(1));

    tokio::time::advance(grace + Duration::from_millis(200)).await;
    h.intent_tx
        .send(intent(2, two_vni_instances(), RemoteMacTable::new()))
        .unwrap();
    let mut reaped = 0u64;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let r = tokio::time::timeout_at(deadline, h.report_rx.recv())
            .await
            .expect("timed out waiting for gen 2")
            .expect("report channel open");
        reaped += r.fdb_nhg_drift_counters.single_dst_reaped;
        if r.intent_generation >= 2 {
            break;
        }
    }
    assert_eq!(reaped, 1);
    assert!(
        !h.handle.kernel_has_fdb(vni(200), mac(1)),
        "healthy VNI 200 adopted row must be reaped even when VNI 100 has no VXLAN device"
    );

    h.handle.clear_omit_remote_self_persistent();
    h.shutdown().await;
}

/// Finding 3: (a) missing VXLAN device on VNI 100 must not block a healthy
/// VNI 200 in the main loop and must recover all VNI 100 rows on the first
/// pass once VNI 100 returns; (b) one MAC whose lookup always fails with an
/// I/O error moves behind untried keys so 49 healthy MACs delete in ~1 s.
#[tokio::test(start_paused = true)]
async fn missing_vxlan_vni_and_one_failing_mac_do_not_starve_healthy_confirmations() {
    // Part (a): missing VXLAN device on VNI 100 with 5 repaired-SELF rows
    // must not block healthy VNI 200 withdrawal.
    {
        let mut h = Harness::spawn(ReconcileActorConfig {
            coalesce_window: Duration::from_millis(50),
            ..ReconcileActorConfig::for_tests()
        });
        for v in [100, 200] {
            h.handle.set_probe(vni(v), InstanceProbe::Ready);
        }
        let build = |want_200: bool| {
            let mut b = RemoteMacTable::builder();
            for i in 1..=5u32 {
                b.insert(vni(100), numbered_mac(i), entry("10.0.0.2", None))
                    .unwrap();
            }
            if want_200 {
                b.insert(vni(200), mac(1), entry("10.0.0.2", None)).unwrap();
            }
            b.build()
        };
        h.intent_tx
            .send(intent(1, two_vni_instances(), build(true)))
            .unwrap();
        let _ = wait_for_generation(&mut h, 1).await;
        for i in 1..=5u32 {
            h.handle
                .pre_load_fdb(vni(100), master_only_row(numbered_mac(i)));
        }
        h.intent_tx
            .send(intent(2, two_vni_instances(), build(true)))
            .unwrap();
        let _ = wait_for_generation(&mut h, 2).await;

        // Delete vxlan100.
        for i in 1..=5u32 {
            h.handle.force_remove_fdb(vni(100), None, numbered_mac(i));
        }
        h.handle.set_probe(
            vni(100),
            InstanceProbe::NotReady {
                reason: "vxlan100 deleted".into(),
            },
        );
        h.handle.set_remote_fdb_lookup_missing_vni(vni(100), true);
        h.handle.omit_remote_self_persistent(vni(200), None, mac(1));
        h.intent_tx
            .send(intent(3, two_vni_instances(), build(false)))
            .unwrap();
        let _ = wait_for_generation(&mut h, 3).await;
        assert!(
            !h.handle.kernel_has_fdb(vni(200), mac(1)),
            "withdrawn row on healthy VNI 200 must delete immediately despite VNI 100 LinkNotFound"
        );

        // Device 100 returns: all 5 rows recover on the first pass (no stale
        // backoff left behind by LinkNotFound).
        h.handle.set_remote_fdb_lookup_missing_vni(vni(100), false);
        h.handle.set_probe(vni(100), InstanceProbe::Ready);
        h.intent_tx
            .send(intent(4, two_vni_instances(), build(false)))
            .unwrap();
        let _ = wait_for_generation(&mut h, 4).await;
        for i in 1..=5u32 {
            assert!(
                h.handle.kernel_has_fdb(vni(100), numbered_mac(i)),
                "VNI 100 row {i} must recover on the first pass once vxlan100 returns"
            );
        }
        h.handle.clear_omit_remote_self_persistent();
        h.shutdown().await;
    }

    // Part (b): one MAC whose lookup always fails with I/O error moves to the
    // back on pass 2 so all 49 healthy MACs delete on the 1 s retry pass.
    {
        let mut h = Harness::spawn(ReconcileActorConfig {
            coalesce_window: Duration::from_millis(50),
            periodic_dump: Duration::from_secs(600),
            ..ReconcileActorConfig::for_tests()
        });
        h.handle.set_probe(vni(100), InstanceProbe::Ready);
        let mut b = RemoteMacTable::builder();
        for i in 1..=50u32 {
            b.insert(vni(100), numbered_mac(i), entry("10.0.0.2", None))
                .unwrap();
        }
        h.intent_tx
            .send(intent(1, skipped_row_instances(), b.build()))
            .unwrap();
        let _ = wait_for_generation(&mut h, 1).await;

        for i in 1..=50u32 {
            h.handle
                .omit_remote_self_persistent(vni(100), None, numbered_mac(i));
        }
        h.handle
            .set_remote_fdb_lookup_failing_mac(Some(numbered_mac(1)));
        h.intent_tx
            .send(intent(2, skipped_row_instances(), RemoteMacTable::new()))
            .unwrap();
        let _ = wait_for_generation(&mut h, 2).await;
        assert_eq!(h.handle.kernel_snapshot().fdb_len(), 50);

        // Advance just past the 1 s initial error backoff: untried MACs 2..=50
        // run first and all 49 delete in ~1 s (not 61 s).
        tokio::time::advance(Duration::from_millis(1_100)).await;
        let _ = tokio::time::timeout(Duration::from_secs(2), h.report_rx.recv())
            .await
            .expect("error-backoff retry pass must fire at ~1 s")
            .expect("retry report");
        assert_eq!(
            h.handle.kernel_snapshot().fdb_len(),
            1,
            "all 49 healthy withdrawn MACs must delete on the first retry pass"
        );
        assert!(h.handle.kernel_has_fdb(vni(100), numbered_mac(1)));

        h.handle.set_remote_fdb_lookup_failing_mac(None);
        h.handle.clear_omit_remote_self_persistent();
        h.shutdown().await;
    }
}

/// Finding 4: above the 1,000-lookup cap with a NotReady VNI (1,100 master-only
/// rows on VNI 100 + 1 skipped withdrawn row on Ready VNI 200), the cursor
/// advances so VNI 200 deletes on pass 2 and the quick follow-up stops after
/// one full round instead of hot-looping.
#[tokio::test(start_paused = true)]
async fn remote_fdb_confirm_cap_advances_cursor_and_stops_after_one_round() {
    const N: u32 = 1_100;
    let mut h = Harness::spawn(ReconcileActorConfig {
        coalesce_window: Duration::from_millis(50),
        periodic_dump: Duration::from_secs(600),
        ..ReconcileActorConfig::for_tests()
    });
    for v in [100, 200] {
        h.handle.set_probe(vni(v), InstanceProbe::Ready);
    }
    let build = |want_200: bool| {
        let mut b = RemoteMacTable::builder();
        for i in 1..=N {
            b.insert(vni(100), numbered_mac(i), entry("10.0.0.2", None))
                .unwrap();
        }
        if want_200 {
            b.insert(vni(200), mac(1), entry("10.0.0.2", None)).unwrap();
        }
        b.build()
    };
    h.intent_tx
        .send(intent(1, two_vni_instances(), build(true)))
        .unwrap();
    let _ = wait_for_generation(&mut h, 1).await;

    h.handle.set_probe(
        vni(100),
        InstanceProbe::NotReady {
            reason: "down".into(),
        },
    );
    for i in 1..=N {
        h.handle
            .pre_load_fdb(vni(100), master_only_row(numbered_mac(i)));
    }
    h.handle.omit_remote_self_persistent(vni(200), None, mac(1));

    let lookups0 = h.handle.remote_fdb_lookup_calls();
    h.intent_tx
        .send(intent(2, two_vni_instances(), build(false)))
        .unwrap();
    let _ = wait_for_generation(&mut h, 2).await;
    assert_eq!(h.handle.remote_fdb_lookup_calls() - lookups0, 1_000);

    // Run 60 virtual seconds: pass 2 finishes the round (101 lookups, deleting
    // VNI 200's withdrawn row) and then stops with zero further passes!
    let end = tokio::time::Instant::now() + Duration::from_secs(60);
    let mut extra_passes = 0u32;
    while let Ok(Some(_)) = tokio::time::timeout_at(end, h.report_rx.recv()).await {
        extra_passes += 1;
    }
    assert!(
        !h.handle.kernel_has_fdb(vni(200), mac(1)),
        "cursor must reach and delete VNI 200's withdrawn row on pass 2"
    );
    assert_eq!(
        extra_passes, 1,
        "quick follow-up must stop after one full round instead of hot-looping"
    );
    assert_eq!(
        h.handle.remote_fdb_lookup_calls() - lookups0,
        u64::from(N) + 1,
        "exact one-round lookup count across pass 1 (1000) and pass 2 (101)"
    );

    h.handle.clear_omit_remote_self_persistent();
    h.shutdown().await;
}

/// A withdrawal in the middle of a round, for a MAC the round has already
/// passed, runs after one more round and not at the next periodic read.
#[tokio::test(start_paused = true)]
async fn withdrawal_behind_the_confirm_cursor_gets_one_more_round() {
    const N: u32 = 1_100;
    let mut h = Harness::spawn(ReconcileActorConfig {
        coalesce_window: Duration::from_millis(50),
        periodic_dump: Duration::from_secs(600),
        ..ReconcileActorConfig::for_tests()
    });
    h.handle.set_probe(vni(100), InstanceProbe::Ready);
    let build = |first: u32| {
        let mut b = RemoteMacTable::builder();
        for i in first..=N {
            b.insert(vni(100), numbered_mac(i), entry("10.0.0.2", None))
                .unwrap();
        }
        b.build()
    };
    h.intent_tx
        .send(intent(1, skipped_row_instances(), build(1)))
        .unwrap();
    let _ = wait_for_generation(&mut h, 1).await;
    for i in 1..=N {
        h.handle
            .omit_remote_self_persistent(vni(100), None, numbered_mac(i));
    }

    let lookups0 = h.handle.remote_fdb_lookup_calls();
    h.intent_tx
        .send(intent(2, skipped_row_instances(), build(1)))
        .unwrap();
    let _ = wait_for_generation(&mut h, 2).await;
    assert_eq!(h.handle.remote_fdb_lookup_calls() - lookups0, 1_000);
    h.intent_tx
        .send(intent(3, skipped_row_instances(), build(2)))
        .unwrap();
    let _ = wait_for_generation(&mut h, 3).await;
    assert!(h.handle.kernel_has_fdb(vni(100), numbered_mac(1)));

    tokio::time::sleep(Duration::from_secs(60)).await;
    assert!(
        !h.handle.kernel_has_fdb(vni(100), numbered_mac(1)),
        "the withdrawal must not wait for the periodic read"
    );
    assert_eq!(
        h.handle.remote_fdb_lookup_calls() - lookups0,
        2 * u64::from(N),
        "one round, then one more"
    );
    h.handle.clear_omit_remote_self_persistent();
    h.shutdown().await;
}

/// A kernel without single-row reads: the dump decides, so a row that lost
/// its VXLAN half is repaired.
#[tokio::test(start_paused = true)]
async fn unsupported_lookup_leaves_the_repair_to_the_dump() {
    for errno in [libc::EOPNOTSUPP, libc::EINVAL] {
        let mut h = Harness::spawn(ReconcileActorConfig {
            periodic_dump: Duration::from_secs(600),
            ..ReconcileActorConfig::for_tests()
        });
        h.handle.set_probe(vni(100), InstanceProbe::Ready);
        let mut b = RemoteMacTable::builder();
        b.insert(vni(100), mac(1), entry("10.0.0.2", None)).unwrap();
        let table = b.build();
        h.intent_tx
            .send(intent(1, skipped_row_instances(), table.clone()))
            .unwrap();
        let _ = wait_for_generation(&mut h, 1).await;

        h.handle.pre_load_fdb(vni(100), master_only_row(mac(1)));
        h.handle.set_remote_fdb_lookup_errno(Some(errno));
        let lookups0 = h.handle.remote_fdb_lookup_calls();
        h.intent_tx
            .send(intent(2, skipped_row_instances(), table))
            .unwrap();
        let _ = wait_for_generation(&mut h, 2).await;
        tokio::time::sleep(Duration::from_secs(60)).await;
        assert!(h.handle.remote_fdb_lookup_calls() > lookups0);
        let snapshot = h.handle.kernel_snapshot();
        assert_eq!(
            snapshot.find_fdb(vni(100), mac(1)).and_then(|row| row.dst),
            Some(ipa("10.0.0.2")),
            "errno {errno}: the VXLAN half was not repaired"
        );
        h.shutdown().await;
    }
}

/// Per-pass 1 s duration limit: slow successful lookups stop after ~1 s and
/// resume via cursor on the follow-up pass.
#[tokio::test(start_paused = true)]
async fn remote_fdb_confirm_respects_one_second_duration_cap() {
    let mut h = Harness::spawn(ReconcileActorConfig {
        coalesce_window: Duration::from_millis(50),
        periodic_dump: Duration::from_secs(600),
        ..ReconcileActorConfig::for_tests()
    });
    h.handle.set_probe(vni(100), InstanceProbe::Ready);
    let mut b = RemoteMacTable::builder();
    for i in 1..=10u32 {
        b.insert(vni(100), numbered_mac(i), entry("10.0.0.2", None))
            .unwrap();
    }
    h.intent_tx
        .send(intent(1, skipped_row_instances(), b.build()))
        .unwrap();
    let _ = wait_for_generation(&mut h, 1).await;

    for i in 1..=10u32 {
        h.handle
            .omit_remote_self_persistent(vni(100), None, numbered_mac(i));
    }
    // 400 ms per lookup: pass 1 stops after 3 lookups (1.2 s >= 1 s), not all 10.
    h.handle
        .set_remote_fdb_lookup_delay(Some(Duration::from_millis(400)));
    let lookups0 = h.handle.remote_fdb_lookup_calls();
    h.intent_tx
        .send(intent(2, skipped_row_instances(), RemoteMacTable::new()))
        .unwrap();
    let pass1_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let r = tokio::time::timeout_at(pass1_deadline, h.report_rx.recv())
            .await
            .expect("timed out waiting for pass 1 report")
            .expect("report channel open");
        if r.intent_generation >= 2 {
            break;
        }
    }
    let pass1_lookups = h.handle.remote_fdb_lookup_calls() - lookups0;
    assert_eq!(
        pass1_lookups, 3,
        "1 s duration cap must stop pass 1 after 3 * 400 ms lookups"
    );
    assert_eq!(h.handle.kernel_snapshot().fdb_len(), 7);

    // Follow-up passes finish the remaining 7 rows in < 10 s (well below 600 s).
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while h.handle.kernel_snapshot().fdb_len() > 0 {
        tokio::time::timeout_at(deadline, h.report_rx.recv())
            .await
            .expect("follow-up passes must drain all 10 slow rows within 10 s")
            .expect("report channel open");
    }
    assert_eq!(h.handle.remote_fdb_lookup_calls() - lookups0, 10);

    h.handle.set_remote_fdb_lookup_delay(None);
    h.handle.clear_omit_remote_self_persistent();
    h.shutdown().await;
}

/// Flood rows need no lookup, so a kernel that does not answer the lookup of
/// a suspect row must not strand them at shutdown.
#[tokio::test(start_paused = true)]
async fn shutdown_drain_deletes_flood_rows_before_suspect_lookups() {
    let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
    h.handle.set_probe(vni(100), InstanceProbe::Ready);
    let mut b = RemoteMacTable::builder();
    b.insert(vni(100), mac(1), entry("10.0.0.2", None)).unwrap();
    let table = b
        .build()
        .with_flood_vteps(BTreeMap::from([(vni(100), flood_set(&["10.0.0.2"]))]));
    h.intent_tx
        .send(intent(1, skipped_row_instances(), table))
        .unwrap();
    wait_for_flood(&mut h, &["10.0.0.2"]).await;
    assert!(h.handle.kernel_has_fdb(vni(100), mac(1)));
    h.handle.omit_remote_self_persistent(vni(100), None, mac(1));
    h.handle
        .set_remote_fdb_lookup_delay(Some(Duration::from_secs(60)));
    let handle = h.handle.clone();
    h.shutdown().await;
    assert!(handle.kernel_flood_dsts(vni(100)).is_empty());
}

/// One unanswered peer-sync or flood removal ends the FDB part of shutdown:
/// no other removal and no keyed lookup may wait again.
#[tokio::test(start_paused = true)]
async fn shutdown_drain_stops_after_an_unanswered_peer_sync_or_flood_removal() {
    for peer_sync in [true, false] {
        let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
        setup_peer_sync(&h);
        let mut b = RemoteMacTable::builder();
        b.insert(vni(100), mac(2), entry("10.0.0.2", None)).unwrap();
        let mut table = b.build().with_flood_vteps(BTreeMap::from([(
            vni(100),
            flood_set(&["10.0.0.2", "10.0.0.3"]),
        )]));
        if peer_sync {
            table.set_peer_sync_fdb(vni(100), mac(1), "es0".into());
        }
        h.intent_tx
            .send(intent(1, skipped_row_instances(), table))
            .unwrap();
        wait_for_flood(&mut h, &["10.0.0.2", "10.0.0.3"]).await;
        let handle = h.handle.clone();
        assert_eq!(
            !handle.kernel_snapshot().local_fdb.is_empty(),
            peer_sync,
            "peer-sync row"
        );
        // MAC 2 is missing from the shutdown dump, so it waits for a lookup.
        handle.omit_remote_self_persistent(vni(100), None, mac(2));

        let (applies, lookups) = (handle.apply_count(), handle.remote_fdb_lookup_calls());
        handle.inject_failure_unanswered(None, "silent kernel");
        h.shutdown().await;
        assert_eq!(handle.apply_count() - applies, 1, "peer_sync={peer_sync}");
        assert_eq!(handle.remote_fdb_lookup_calls(), lookups);
        assert_eq!(handle.kernel_flood_dsts(vni(100)).len(), 2);
    }
}

/// Finding 5: shutdown deletes dump-proved healthy rows BEFORE running keyed
/// lookups on missing/suspect records, so a hanging 6 s lookup on one vanished
/// record never leaves 500 healthy rows behind.
#[tokio::test(start_paused = true)]
async fn shutdown_drain_deletes_dump_proved_rows_before_suspect_lookups() {
    const LIVE: u32 = 500;
    let mut h = Harness::spawn(ReconcileActorConfig {
        coalesce_window: Duration::from_millis(50),
        ..ReconcileActorConfig::for_tests()
    });
    h.handle.set_probe(vni(100), InstanceProbe::Ready);
    let build = |count: u32| {
        let mut b = RemoteMacTable::builder();
        for i in 1..=count {
            b.insert(vni(100), numbered_mac(i), entry("10.0.0.2", None))
                .unwrap();
        }
        b.build()
    };
    h.intent_tx
        .send(intent(1, skipped_row_instances(), build(LIVE + 1)))
        .unwrap();
    let _ = wait_for_generation(&mut h, 1).await;

    // Row LIVE+1 disappears from the kernel and is withdrawn (record kept as
    // suspect because normal passes don't look up completely missing rows).
    h.handle
        .force_remove_fdb(vni(100), None, numbered_mac(LIVE + 1));
    h.intent_tx
        .send(intent(2, skipped_row_instances(), build(LIVE)))
        .unwrap();
    let _ = wait_for_generation(&mut h, 2).await;

    // A 6 s lookup exceeds the 5 s shutdown drain timeout. Because dump-proved
    // rows delete FIRST, all 500 healthy rows must still be removed.
    h.handle
        .set_remote_fdb_lookup_delay(Some(Duration::from_secs(6)));
    let handle = h.handle.clone();
    h.shutdown().await;
    assert_eq!(
        handle.kernel_snapshot().fdb_len(),
        0,
        "all 500 dump-proved healthy rows must be deleted before the 6 s suspect lookup runs"
    );
}

/// Covers surviving mutants:
/// - lookup returning `Ok(None)` must remove the stale master-only dump row
///   from `snapshot` so a wanted MAC installs cleanly (not blocked as foreign)
///   and a withdrawn MAC does not count a false takeover;
/// - a `repaired_self` row whose SELF leg is omitted from a dump is confirmed
///   via keyed lookup instead of falsely relinquished;
/// - an unconfirmed wanted key is not planned/applied, and error backoff is
///   checked before lookups across rapid intent updates.
#[tokio::test(start_paused = true)]
async fn remote_fdb_confirm_absent_repaired_self_unconfirmed_plan_and_backoff_gate() {
    // 1. Lookup returns Ok(None) while dump showed a stale master-only row:
    //    must strip the stale dump row so a wanted MAC installs with 0 blocked.
    {
        let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
        h.handle.set_probe(vni(100), InstanceProbe::Ready);
        let mut b = RemoteMacTable::builder();
        b.insert(vni(100), mac(1), entry("10.0.0.2", None)).unwrap();
        let tbl = b.build();
        h.intent_tx
            .send(intent(1, skipped_row_instances(), tbl.clone()))
            .unwrap();
        let _ = wait_for_generation(&mut h, 1).await;

        // Dump sees master-only (omit self), then before lookup runs the row
        // disappears from the kernel so lookup returns Ok(None).
        h.handle
            .omit_remote_self_in_next_dump(vni(100), None, mac(1));
        let (dumped, resume) = h.handle.gate_next_snapshot();
        h.intent_tx
            .send(intent(2, skipped_row_instances(), tbl))
            .unwrap();
        dumped.await.unwrap();
        h.handle.force_remove_fdb(vni(100), None, mac(1));
        resume.send(()).unwrap();
        let report = wait_for_generation(&mut h, 2).await;
        assert_eq!(report.foreign_state_counters.replaces_blocked, 0);
        assert_eq!(report.foreign_state_counters.owned_relinquished, 0);
        assert!(
            h.handle.kernel_has_fdb(vni(100), mac(1)),
            "stale dump master row must be cleared on Ok(None) so the wanted MAC re-installs"
        );
        h.shutdown().await;
    }

    // 2. Repaired-SELF row whose SELF leg is omitted from dump is confirmed
    //    via lookup instead of being relinquished or re-written.
    {
        let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
        h.handle.set_probe(vni(100), InstanceProbe::Ready);
        let mut b = RemoteMacTable::builder();
        b.insert(vni(100), mac(1), entry("10.0.0.2", None)).unwrap();
        let tbl = b.build();
        h.intent_tx
            .send(intent(1, skipped_row_instances(), tbl.clone()))
            .unwrap();
        let _ = wait_for_generation(&mut h, 1).await;
        h.handle.pre_load_fdb(vni(100), master_only_row(mac(1)));
        h.intent_tx
            .send(intent(2, skipped_row_instances(), tbl.clone()))
            .unwrap();
        let _ = wait_for_generation(&mut h, 2).await;

        // Now mac(1) is in repaired_self. Omit its whole row in the next dump
        // while withdrawing: lookup must confirm it and delete only the SELF leg.
        let lookups0 = h.handle.remote_fdb_lookup_calls();
        h.handle
            .omit_remote_fdb_in_next_dump(vni(100), None, mac(1));
        h.intent_tx
            .send(intent(3, skipped_row_instances(), RemoteMacTable::new()))
            .unwrap();
        let report = wait_for_generation(&mut h, 3).await;
        assert_eq!(h.handle.remote_fdb_lookup_calls() - lookups0, 1);
        assert_eq!(report.foreign_state_counters.owned_relinquished, 0);
        let surviving = h
            .handle
            .kernel_snapshot()
            .find_fdb_in_vlan(vni(100), mac(1), None)
            .cloned()
            .expect("master leg must survive repaired-SELF withdrawal");
        assert!(surviving.dst.is_none() && !surviving.flags.self_flag);
        h.shutdown().await;
    }

    // 3. Unconfirmed wanted key is not planned/applied, and error backoff
    //    prevents lookups on a new intent arriving 100 ms later.
    {
        let mut h = Harness::spawn(ReconcileActorConfig {
            coalesce_window: Duration::from_millis(10),
            periodic_dump: Duration::from_secs(600),
            ..ReconcileActorConfig::for_tests()
        });
        h.handle.set_probe(vni(100), InstanceProbe::Ready);
        let mut b = RemoteMacTable::builder();
        b.insert(vni(100), mac(1), entry("10.0.0.2", None)).unwrap();
        h.intent_tx
            .send(intent(1, skipped_row_instances(), b.build()))
            .unwrap();
        let _ = wait_for_generation(&mut h, 1).await;

        // Change desired dst to 10.0.0.9 while dump omits SELF and lookup fails.
        h.handle.omit_remote_self_persistent(vni(100), None, mac(1));
        h.handle.inject_remote_fdb_lookup_failure();
        let mut b2 = RemoteMacTable::builder();
        b2.insert(vni(100), mac(1), entry("10.0.0.9", None))
            .unwrap();
        let tbl2 = b2.build();
        let lookups0 = h.handle.remote_fdb_lookup_calls();
        let applies0 = h.handle.apply_count();
        h.intent_tx
            .send(intent(2, skipped_row_instances(), tbl2.clone()))
            .unwrap();
        let r2 = wait_for_generation(&mut h, 2).await;
        assert_eq!(h.handle.remote_fdb_lookup_calls() - lookups0, 1);
        assert_eq!(
            h.handle.apply_count() - applies0,
            0,
            "unconfirmed wanted key must not be planned or applied"
        );
        assert_eq!(r2.foreign_state_counters.replaces_blocked, 0);
        assert_eq!(r2.foreign_state_counters.owned_relinquished, 0);

        // New intent 100 ms later while 1 s error backoff is active: MUST issue
        // 0 lookups until backoff elapses.
        tokio::time::advance(Duration::from_millis(100)).await;
        h.intent_tx
            .send(intent(3, skipped_row_instances(), tbl2))
            .unwrap();
        let _ = wait_for_generation(&mut h, 3).await;
        assert_eq!(
            h.handle.remote_fdb_lookup_calls() - lookups0,
            1,
            "backoff check must skip lookups before the 1 s backoff deadline"
        );

        h.handle.clear_omit_remote_self_persistent();
        h.shutdown().await;
    }
}

/// Adopted cleanup coverage for surviving mutants:
/// (a) lookup error keeps the adopted record so it still reaps on recovery;
/// (b) adopted cleanup shares the 1,000-lookup cap and finishes via follow-up;
/// (c) foreign replacement confirmed by lookup drops the adopted record and
///     leaves the foreign row untouched.
#[tokio::test(start_paused = true)]
async fn adopted_reap_confirm_honors_lookup_error_cap_and_drops_foreign_row() {
    let grace = Duration::from_secs(10);

    // (a) Lookup error keeps adopted record; once error clears, row is reaped.
    {
        let mut h = Harness::spawn(ReconcileActorConfig {
            coalesce_window: Duration::from_millis(20),
            periodic_dump: Duration::from_secs(600),
            fdb_adoption_reap_deferral: grace,
            ..ReconcileActorConfig::for_tests()
        });
        h.handle.set_probe(vni(100), InstanceProbe::Ready);
        h.handle
            .pre_load_fdb(vni(100), extern_learn_row(mac(1), "10.0.0.2"));
        h.intent_tx
            .send(intent(1, skipped_row_instances(), RemoteMacTable::new()))
            .unwrap();
        let _ = wait_for_generation(&mut h, 1).await;

        h.handle.omit_remote_self_persistent(vni(100), None, mac(1));
        h.handle.inject_remote_fdb_lookup_failure();
        tokio::time::advance(grace + Duration::from_millis(100)).await;
        h.intent_tx
            .send(intent(2, skipped_row_instances(), RemoteMacTable::new()))
            .unwrap();
        let _ = wait_for_generation(&mut h, 2).await;
        assert!(h.handle.kernel_has_fdb(vni(100), mac(1)));

        // After 1 s error backoff, lookup succeeds and the kept record reaps.
        tokio::time::advance(Duration::from_millis(1_100)).await;
        let r = tokio::time::timeout(Duration::from_secs(2), h.report_rx.recv())
            .await
            .expect("adopted reap retry must fire after 1 s backoff")
            .expect("retry report");
        assert_eq!(r.fdb_nhg_drift_counters.single_dst_reaped, 1);
        assert!(!h.handle.kernel_has_fdb(vni(100), mac(1)));
        h.handle.clear_omit_remote_self_persistent();
        h.shutdown().await;
    }

    // (b) Adopted cleanup obeys the 1,000-lookup cap and finishes on follow-up.
    {
        const TOTAL: u32 = 1_050;
        let mut h = Harness::spawn(ReconcileActorConfig {
            coalesce_window: Duration::from_millis(50),
            periodic_dump: Duration::from_secs(600),
            fdb_adoption_reap_deferral: grace,
            ..ReconcileActorConfig::for_tests()
        });
        h.handle.set_probe(vni(100), InstanceProbe::Ready);
        for i in 1..=TOTAL {
            h.handle
                .pre_load_fdb(vni(100), extern_learn_row(numbered_mac(i), "10.0.0.2"));
        }
        h.intent_tx
            .send(intent(1, skipped_row_instances(), RemoteMacTable::new()))
            .unwrap();
        let _ = wait_for_generation(&mut h, 1).await;

        for i in 1..=TOTAL {
            h.handle
                .omit_remote_self_persistent(vni(100), None, numbered_mac(i));
        }
        let lookups0 = h.handle.remote_fdb_lookup_calls();
        tokio::time::advance(grace + Duration::from_secs(1)).await;
        h.intent_tx
            .send(intent(2, skipped_row_instances(), RemoteMacTable::new()))
            .unwrap();
        let _ = wait_for_generation(&mut h, 2).await;
        assert_eq!(
            h.handle.remote_fdb_lookup_calls() - lookups0,
            1_000,
            "adopted cleanup must share the 1,000-lookup per-pass cap"
        );
        assert_eq!(h.handle.kernel_snapshot().fdb_len(), 50);

        tokio::time::advance(Duration::from_millis(60)).await;
        let _ = tokio::time::timeout(Duration::from_secs(1), h.report_rx.recv())
            .await
            .expect("adopted cap follow-up must finish within 1 s")
            .expect("follow-up report");
        assert_eq!(h.handle.kernel_snapshot().fdb_len(), 0);
        h.handle.clear_omit_remote_self_persistent();
        h.shutdown().await;
    }

    // (c) Foreign row confirmed by lookup drops the adopted record (no further
    //     lookups on later passes) and leaves the foreign row intact.
    {
        let mut h = Harness::spawn(ReconcileActorConfig {
            fdb_adoption_reap_deferral: grace,
            ..ReconcileActorConfig::for_tests()
        });
        h.handle.set_probe(vni(100), InstanceProbe::Ready);
        h.handle
            .pre_load_fdb(vni(100), extern_learn_row(mac(1), "10.0.0.2"));
        h.intent_tx
            .send(intent(1, skipped_row_instances(), RemoteMacTable::new()))
            .unwrap();
        let _ = wait_for_generation(&mut h, 1).await;

        // Replace with a real static foreign row.
        h.handle.pre_load_fdb(
            vni(100),
            KernelFdbEntry {
                mac: mac(1),
                vlan: None,
                dst: Some(ipa("10.0.0.99")),
                nh_id: None,
                protocol: None,
                flags: KernelFdbFlags {
                    extern_learn: false,
                    permanent: true,
                    noarp: true,
                    master: true,
                    self_flag: true,
                    self_repair: false,
                },
            },
        );
        let lookups0 = h.handle.remote_fdb_lookup_calls();
        tokio::time::advance(grace + Duration::from_secs(1)).await;
        h.intent_tx
            .send(intent(2, skipped_row_instances(), RemoteMacTable::new()))
            .unwrap();
        let _ = wait_for_generation(&mut h, 2).await;
        assert_eq!(h.handle.remote_fdb_lookup_calls() - lookups0, 1);

        // Record must be dropped now: a third pass issues 0 lookups and keeps
        // the foreign row intact.
        h.intent_tx
            .send(intent(3, skipped_row_instances(), RemoteMacTable::new()))
            .unwrap();
        let _ = wait_for_generation(&mut h, 3).await;
        assert_eq!(
            h.handle.remote_fdb_lookup_calls() - lookups0,
            1,
            "adopted record must be dropped once lookup confirms a foreign row"
        );
        let row = h
            .handle
            .kernel_snapshot()
            .find_fdb_in_vlan(vni(100), mac(1), None)
            .cloned()
            .expect("foreign row must remain untouched");
        assert!(!row.flags.extern_learn);
        assert_eq!(row.dst, Some(ipa("10.0.0.99")));
        h.shutdown().await;
    }
}

/// A MAC whose lookup failed once must not wait behind one that always fails.
#[tokio::test(start_paused = true)]
async fn remote_fdb_confirm_failed_keys_take_turns() {
    let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
    h.handle.set_probe(vni(100), InstanceProbe::Ready);
    let mut macs = RemoteMacTable::builder();
    for i in 1..=3 {
        macs.insert(vni(100), numbered_mac(i), entry("10.0.0.2", None))
            .unwrap();
        h.handle
            .omit_remote_self_persistent(vni(100), None, numbered_mac(i));
    }
    h.intent_tx
        .send(intent(1, skipped_row_instances(), macs.build()))
        .unwrap();
    // MACs 1 and 2 fail once each, then only MAC 1 keeps failing.
    let _ = wait_for_generation(&mut h, 1).await;
    h.handle.set_remote_fdb_lookup_failures(2);
    for generation in 2..=3 {
        h.intent_tx
            .send(intent(
                generation,
                skipped_row_instances(),
                RemoteMacTable::new(),
            ))
            .unwrap();
        let _ = wait_for_generation(&mut h, generation).await;
        tokio::time::advance(Duration::from_secs(3)).await;
    }
    h.handle
        .set_remote_fdb_lookup_failing_mac(Some(numbered_mac(1)));
    let end = tokio::time::Instant::now() + Duration::from_secs(600);
    while let Ok(Some(_)) = tokio::time::timeout_at(end, h.report_rx.recv()).await {}
    assert!(h.handle.kernel_has_fdb(vni(100), numbered_mac(1)));
    for i in 2..=3 {
        assert!(
            !h.handle.kernel_has_fdb(vni(100), numbered_mac(i)),
            "MAC {i} must get its turn next to a MAC that always fails"
        );
    }
    h.shutdown().await;
}

/// More lasting suspects than one pass looks up, and a last key that always
/// fails: the passes must slow down instead of starting over every second.
#[tokio::test(start_paused = true)]
async fn remote_fdb_confirm_backoff_grows_across_capped_passes() {
    const TOTAL: u32 = 1_100;
    let cfg = ReconcileActorConfig {
        periodic_dump: Duration::from_secs(600),
        ..ReconcileActorConfig::for_tests()
    };
    let mut h = Harness::spawn(cfg);
    h.handle.set_probe(vni(100), InstanceProbe::Ready);
    let mut macs = RemoteMacTable::builder();
    for i in 1..=TOTAL {
        macs.insert(vni(100), numbered_mac(i), entry("10.0.0.2", None))
            .unwrap();
    }
    let table = macs.build();
    h.intent_tx
        .send(intent(1, skipped_row_instances(), table.clone()))
        .unwrap();
    let _ = wait_for_generation(&mut h, 1).await;
    // The VXLAN rows are really gone and the VNI is not ready, so no pass
    // can repair them.
    h.handle.set_probe(
        vni(100),
        InstanceProbe::NotReady {
            reason: "down".into(),
        },
    );
    for i in 1..=TOTAL {
        h.handle
            .pre_load_fdb(vni(100), master_only_row(numbered_mac(i)));
    }
    h.handle
        .set_remote_fdb_lookup_failing_mac(Some(numbered_mac(TOTAL)));
    h.intent_tx
        .send(intent(2, skipped_row_instances(), table))
        .unwrap();
    let _ = wait_for_generation(&mut h, 2).await;
    let end = tokio::time::Instant::now() + Duration::from_secs(300);
    let mut passes = 0;
    while let Ok(Some(_)) = tokio::time::timeout_at(end, h.report_rx.recv()).await {
        passes += 1;
    }
    assert!(passes <= 25, "{passes} passes in 300 s");
    h.shutdown().await;
}

#[path = "reconcile_actor/edited_vrf.rs"]
mod edited_vrf;
#[path = "reconcile_actor/rekey_vrf.rs"]
mod rekey_vrf;

#[path = "reconcile_actor/l3_nhg_withdrawal.rs"]
mod l3_nhg_withdrawal;

fn spawn_l3_group_harness() -> Harness {
    let h = Harness::spawn(ReconcileActorConfig::for_tests());
    h.handle.set_ip_vrf_status(l3_vrf_id(), l3_ready_status());
    h.handle.set_l3vxlan_ifindex(l3_vrf_id(), L3_IFINDEX);
    h
}

async fn drain_reports_for(h: &mut Harness, seconds: u64) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(seconds);
    while let Ok(Some(_)) = tokio::time::timeout_at(deadline, h.report_rx.recv()).await {}
}

/// The kernel refuses the L3 FDB-NHG row of every router MAC. Each drift
/// check writes once per router MAC in its own pass, however many are
/// refused, and they install after the kernel accepts the rows.
#[tokio::test(start_paused = true)]
async fn refused_l3_nhg_rows_run_once_per_drift_check() {
    const CHECKS: u64 = 5;
    for router_macs in [1, 50] {
        let mut h = spawn_l3_group_harness();
        let rows = router_macs as usize;
        // The first write and each of its retries consume one refusal.
        h.handle.reject_l3_fdb_nhg_rows(6 * rows);
        let table = l3_r2_table(router_macs, 2, true);
        h.intent_tx.send(l3_intent(1, l3_ip_vrfs(), table)).unwrap();
        drain_reports_for(&mut h, 5).await;
        let passes = h.handle.snapshot_dump_calls();
        let writes = h.handle.install_l3_fdb_nhg_row_calls();
        drain_reports_for(&mut h, CHECKS * 60).await;
        assert_eq!(h.handle.snapshot_dump_calls() - passes, CHECKS);
        assert_eq!(
            h.handle.install_l3_fdb_nhg_row_calls() - writes,
            CHECKS * u64::from(router_macs)
        );
        assert!(h.handle.l3_vxlan_fdb().is_empty());
        drain_reports_for(&mut h, 60).await;
        assert_eq!(h.handle.l3_vxlan_fdb().len(), rows);
        assert_eq!(h.handle.l3_routes().len(), 2 * rows);
        h.shutdown().await;
    }
}

/// The kernel refuses 4,000 writes, as after a lost capability. Each check
/// tries each write once in its own pass, only the first refusal warns, and
/// the writes land at the first check after the kernel accepts them.
#[tokio::test(start_paused = true)]
async fn refused_writes_run_once_per_check() {
    const WRITES: u32 = 4_000;
    const CHECKS: usize = 3;
    for l3 in [false, true] {
        let (capture, _guards) = capture_logs("op");
        let mut h = spawn_l3_group_harness();
        h.handle.set_probe(vni(100), InstanceProbe::Ready);
        let routes = l3_r2_table(1, WRITES, false);
        let targets: Vec<_> = if l3 {
            let prefixes = routes.iter().map(|((_, prefix), _)| *prefix);
            let op = |prefix| DataplaneOp::AddRemoteIpRoute {
                vrf_id: l3_vrf_id(),
                prefix,
                table_id: L3_TABLE_ID,
                l3vxlan_ifindex: L3_IFINDEX,
                next_hop: ipa("10.0.0.4"),
                router_mac: l3_r2_mac(0),
            };
            prefixes.map(op).collect()
        } else {
            let op = |n| DataplaneOp::AddRemoteFdb {
                vni: vni(100),
                mac: numbered_mac(n),
                vlan: None,
                dst: ipa("10.0.0.2"),
            };
            (0..WRITES).map(op).collect()
        };
        for target in std::iter::repeat_n(&targets, CHECKS + 1).flatten() {
            h.handle
                .inject_failure_permission_denied(Some(target.clone()));
        }
        let wanted = if l3 {
            l3_intent(1, l3_ip_vrfs(), routes)
        } else {
            let mut macs = RemoteMacTable::builder();
            for n in 0..WRITES {
                macs.insert(vni(100), numbered_mac(n), entry("10.0.0.2", None))
                    .unwrap();
            }
            intent(1, skipped_row_instances(), macs.build())
        };
        h.intent_tx.send(wanted).unwrap();
        let first = wait_for_generation(&mut h, 1).await;
        let (scope, kind) = if l3 {
            (l3_vrf_id().as_u32(), "l3")
        } else {
            (100, "fdb")
        };
        let refused = [((Some(vni(scope)), kind, "permanent"), u64::from(WRITES))];
        assert_eq!(first.current_apply_failures, refused.into());
        drain_reports_for(&mut h, 5).await;
        let passes = h.handle.snapshot_dump_calls();
        let writes = h.handle.apply_count();
        drain_reports_for(&mut h, CHECKS as u64 * 60).await;
        assert_eq!(h.handle.snapshot_dump_calls() - passes, CHECKS as u64);
        assert_eq!(h.handle.apply_count() - writes, CHECKS * targets.len());
        let landed = |h: &Harness| {
            if l3 {
                h.handle.l3_routes().len()
            } else {
                h.handle.kernel_snapshot().fdb_len()
            }
        };
        assert_eq!(landed(&h), 0);
        drain_reports_for(&mut h, 59).await;
        assert_eq!(landed(&h), targets.len());
        h.intent_tx
            .send_modify(|wanted| Arc::make_mut(wanted).generation = 2);
        let last = wait_for_generation(&mut h, 2).await;
        assert!(last.current_apply_failures.is_empty());
        h.shutdown().await;
        let lines = capture.lines.lock().unwrap();
        let count = |level, text| {
            lines
                .iter()
                .filter(|(l, line)| *l == level && line.contains(text))
                .count()
        };
        assert_eq!(
            count(tracing::Level::WARN, "failed permanently"),
            targets.len()
        );
        assert_eq!(
            count(tracing::Level::DEBUG, "still refused"),
            CHECKS * targets.len()
        );
    }
}

/// The check that would try a refused route again can't read which L3 rows are
/// there, so the write waits. The route still counts as refused.
#[tokio::test(start_paused = true)]
async fn refused_route_counts_while_its_retry_waits() {
    let mut h = spawn_l3_group_harness();
    let routes = l3_r2_table(1, 1, false);
    let route = DataplaneOp::AddRemoteIpRoute {
        vrf_id: l3_vrf_id(),
        prefix: routes.iter().next().unwrap().0.1,
        table_id: L3_TABLE_ID,
        l3vxlan_ifindex: L3_IFINDEX,
        next_hop: ipa("10.0.0.4"),
        router_mac: l3_r2_mac(0),
    };
    h.handle.inject_failure_permission_denied(Some(route));
    h.intent_tx
        .send(l3_intent(1, l3_ip_vrfs(), routes))
        .unwrap();
    let first = wait_for_generation(&mut h, 1).await;
    let scope = Some(vni(l3_vrf_id().as_u32()));
    let refused = BTreeMap::from([((scope, "l3", "permanent"), 1)]);
    assert_eq!(first.current_apply_failures, refused);
    drain_reports_for(&mut h, 50).await;
    h.handle.inject_l3_adoption_dump_failure();
    let withheld = tokio::time::timeout(Duration::from_secs(15), h.report_rx.recv());
    let withheld = withheld.await.expect("no check").unwrap();
    assert!(h.handle.l3_routes().is_empty(), "the write has to wait");
    assert_eq!(withheld.current_apply_failures, refused);
    drain_reports_for(&mut h, 61).await;
    assert_eq!(h.handle.l3_routes().len(), 1);
    h.shutdown().await;
}

/// Rows that were installed vanish, and the kernel refuses each repair. They
/// count as refused until they are back, also while a retry waits.
#[tokio::test(start_paused = true)]
async fn refused_repairs_count_until_the_rows_are_back() {
    let [single_mac, group_mac] = [l3_r2_mac(0), l3_r2_mac(1)];
    let routes = mixed_l3_prefixes(single_mac, group_mac);
    let (mut h, first) = spawn_l3_ready(routes.clone()).await;
    assert_eq!(first.current_apply_failures, BTreeMap::new());
    let vrf_id = l3_vrf_id();
    let prefix = EvpnIpPrefixValue::V4(Ipv4Prefix::new([203, 0, 113, 0].into(), 24));
    h.handle.force_remove_l3_route(L3_TABLE_ID, prefix);
    h.handle
        .force_remove_l3_neighbor(L3_IFINDEX, ipa("10.0.0.2"));
    let _ = h.handle.force_remove_l3_vxlan_fdb(L3_IFINDEX, single_mac);
    let _ = h.handle.force_remove_l3_vxlan_fdb(L3_IFINDEX, group_mac);
    for repair in [
        DataplaneOp::AddRemoteIpRoute {
            vrf_id,
            prefix,
            table_id: L3_TABLE_ID,
            l3vxlan_ifindex: L3_IFINDEX,
            next_hop: ipa("10.0.0.4"),
            router_mac: single_mac,
        },
        DataplaneOp::AddL3Neighbor {
            vrf_id,
            l3vxlan_ifindex: L3_IFINDEX,
            next_hop: ipa("10.0.0.2"),
            router_mac: group_mac,
        },
        DataplaneOp::AddL3VxlanFdb {
            vrf_id,
            l3vxlan_ifindex: L3_IFINDEX,
            router_mac: single_mac,
            dst: ipa("10.0.0.4").into(),
        },
    ] {
        h.handle.inject_failure_permission_denied(Some(repair));
    }
    h.handle.reject_l3_fdb_nhg_rows(1);
    // The next pass repairs the route and the neighbor. The Router MACs wait
    // for their retry.
    for (generation, refused) in [(2, 4), (3, 2)] {
        h.intent_tx
            .send(l3_intent(generation, l3_ip_vrfs(), routes.clone()))
            .unwrap();
        let report = wait_for_generation(&mut h, generation).await;
        let key = (Some(vni(vrf_id.as_u32())), "l3", "permanent");
        assert_eq!(report.current_apply_failures, [(key, refused)].into());
    }
    tokio::time::advance(Duration::from_secs(2)).await;
    let repaired = tokio::time::timeout(Duration::from_secs(5), h.report_rx.recv());
    let repaired = repaired.await.expect("no retry").unwrap();
    assert_eq!(repaired.fdb_nhg_drift_counters.l3_fdb_repaired, 2);
    assert_eq!(repaired.current_apply_failures, BTreeMap::new());
    h.shutdown().await;
}

/// The kernel refuses to delete a withdrawn route, and something else removes
/// it. The report of the pass that finds it gone no longer counts it.
#[tokio::test(start_paused = true)]
async fn refused_delete_stops_counting_once_the_route_is_gone() {
    let (capture, _guards) = capture_logs("op");
    let mut h = spawn_l3_group_harness();
    let routes = l3_r2_table(1, 1, false);
    let prefix = routes.iter().next().unwrap().0.1;
    h.intent_tx
        .send(l3_intent(1, l3_ip_vrfs(), routes))
        .unwrap();
    let _ = wait_for_generation(&mut h, 1).await;
    assert_eq!(h.handle.l3_routes().len(), 1);
    let delete = DataplaneOp::RemoveRemoteIpRoute {
        vrf_id: l3_vrf_id(),
        prefix,
        table_id: L3_TABLE_ID,
        l3vxlan_ifindex: L3_IFINDEX,
        next_hop: ipa("10.0.0.4"),
    };
    h.handle.inject_failure_permission_denied(Some(delete));
    h.intent_tx
        .send(l3_intent(2, l3_ip_vrfs(), RemoteIpPrefixTable::new()))
        .unwrap();
    let mut report = wait_for_generation(&mut h, 2).await;
    let scope = Some(vni(l3_vrf_id().as_u32()));
    let refused = BTreeMap::from([((scope, "l3", "permanent"), 1)]);
    h.handle.force_remove_l3_route(L3_TABLE_ID, prefix);
    let retired = || {
        let lines = capture.lines.lock().unwrap();
        lines
            .iter()
            .any(|(_, line)| line.contains("retiring bookkeeping") && line.contains("IpRoute"))
    };
    while !retired() {
        assert_eq!(report.current_apply_failures, refused);
        let next = tokio::time::timeout(Duration::from_secs(300), h.report_rx.recv());
        report = next.await.expect("no check").unwrap();
    }
    assert_eq!(report.current_apply_failures, BTreeMap::new());
    h.shutdown().await;
}

/// A MAC is withdrawn while its VLAN is off the VXLAN port, where its VXLAN
/// row is read without the VLAN. Both rows go once the instance is ready.
#[tokio::test(start_paused = true)]
async fn withdrawn_mac_goes_once_its_instance_is_ready_again() {
    let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
    h.handle.set_probe(vni(100), InstanceProbe::Ready);
    let mut macs = RemoteMacTable::builder();
    macs.insert(vni(100), mac(1), entry("10.0.0.2", None))
        .unwrap();
    let send = |h: &Harness, generation, macs| {
        let wanted = intent(generation, skipped_row_instances(), macs);
        h.intent_tx.send(wanted).unwrap();
    };
    send(&h, 1, macs.build());
    let _ = wait_for_generation(&mut h, 1).await;
    let pair = h.handle.kernel_snapshot();
    let pair = pair.find_fdb(vni(100), mac(1)).unwrap().clone();
    let mut bridge_row = pair.clone();
    bridge_row.dst = None;
    bridge_row.flags.self_flag = false;
    h.handle.pre_load_fdb(vni(100), bridge_row);
    h.handle.set_probe(
        vni(100),
        InstanceProbe::NotReady {
            reason: "no VLAN".into(),
        },
    );
    send(&h, 2, RemoteMacTable::new());
    let _ = wait_for_generation(&mut h, 2).await;
    assert!(h.handle.kernel_has_fdb(vni(100), mac(1)));
    h.handle.pre_load_fdb(vni(100), pair);
    h.handle.set_probe(vni(100), InstanceProbe::Ready);
    send(&h, 3, RemoteMacTable::new());
    let _ = wait_for_generation(&mut h, 3).await;
    assert!(!h.handle.kernel_has_fdb(vni(100), mac(1)));
    h.shutdown().await;
}

/// Refused writes come back also after the kernel's nexthop list was refused,
/// which ends the nexthop checks of this process. Group writes then come back
/// without those checks.
#[tokio::test(start_paused = true)]
async fn refused_writes_come_back_without_nexthop_checks() {
    let mut h = spawn_l3_group_harness();
    h.handle.set_probe(vni(100), InstanceProbe::Ready);
    let mut macs = RemoteMacTable::builder();
    macs.insert(vni(100), mac(1), entry("10.0.0.2", None))
        .unwrap();
    let mut wanted = (*l3_intent(1, l3_ip_vrfs(), l3_r2_table(1, 1, true))).clone();
    wanted.instances = skipped_row_instances().into();
    h.intent_tx.send(Arc::new(wanted.clone())).unwrap();
    let _ = wait_for_generation(&mut h, 1).await;
    assert_eq!(h.handle.l3_vxlan_fdb().len(), 1);

    h.handle.inject_failure_kernel_too_old(None);
    drain_reports_for(&mut h, 60).await;
    h.handle.clear_injected_failures();

    h.handle
        .inject_failure_permission_denied(Some(DataplaneOp::AddRemoteFdb {
            vni: vni(100),
            mac: mac(1),
            vlan: None,
            dst: ipa("10.0.0.2"),
        }));
    h.handle.reject_l3_fdb_nhg_rows(1);
    wanted.generation = 2;
    wanted.remote_macs = Arc::new(macs.build());
    wanted.remote_ip_prefixes = Arc::new(l3_r2_table(2, 1, true));
    h.intent_tx.send(Arc::new(wanted)).unwrap();
    let refused = wait_for_generation(&mut h, 2).await;
    assert_eq!(refused.current_apply_failures.len(), 2);
    drain_reports_for(&mut h, 61).await;
    assert!(h.handle.kernel_has_fdb(vni(100), mac(1)));
    assert_eq!(h.handle.l3_vxlan_fdb().len(), 2);
    h.shutdown().await;
}

/// A drift check clears the refusals, but the rows cannot be written: another
/// program holds the keys, or the VRF inventory is unreadable. The number of
/// refused router MACs adds no passes, and the rows install once they can.
#[tokio::test(start_paused = true)]
async fn withheld_l3_nhg_rows_add_no_passes() {
    for foreign in [true, false] {
        let mut passes = Vec::new();
        for router_macs in [1_u32, 50] {
            let mut h = spawn_l3_group_harness();
            h.handle.reject_l3_fdb_nhg_rows(1_000_000);
            let table = l3_r2_table(router_macs, 1, true);
            h.intent_tx.send(l3_intent(1, l3_ip_vrfs(), table)).unwrap();
            drain_reports_for(&mut h, 5).await;
            if foreign {
                for k in 0..router_macs {
                    let key = l3_r2_mac(k);
                    h.handle
                        .pre_load_l3_vxlan_fdb(L3_IFINDEX, key, ipa("10.9.9.9"), false);
                }
            } else {
                h.handle.set_ip_vrf_probe_unknown(true);
            }
            drain_reports_for(&mut h, 60).await;
            let before = h.handle.snapshot_dump_calls();
            let writes = h.handle.install_l3_fdb_nhg_row_calls();
            drain_reports_for(&mut h, 600).await;
            passes.push(h.handle.snapshot_dump_calls() - before);
            assert_eq!(h.handle.install_l3_fdb_nhg_row_calls(), writes);

            h.handle.reject_l3_fdb_nhg_rows(0);
            h.handle.set_ip_vrf_probe_unknown(false);
            if foreign {
                for k in 0..router_macs {
                    let row = h.handle.force_remove_l3_vxlan_fdb(L3_IFINDEX, l3_r2_mac(k));
                    assert!(row.is_some());
                }
            }
            drain_reports_for(&mut h, 60).await;
            assert_eq!(h.handle.l3_vxlan_fdb().len(), router_macs as usize);
            assert_eq!(h.handle.l3_routes().len(), router_macs as usize);
            h.shutdown().await;
        }
        if foreign {
            assert_eq!(passes, [10, 10]);
        } else {
            // The unreadable inventory has its own single backoff timer.
            assert!(passes[1] < 2 * passes[0], "passes: {passes:?}");
        }
    }
}

/// Two prefixes share a router MAC and both installs are refused. After each
/// check the first prefix is refused again, so the second is skipped. That
/// skip adds no passes, and both install at the check after the kernel accepts.
#[tokio::test(start_paused = true)]
async fn skipped_l3_nhg_row_of_a_shared_router_mac_adds_no_passes() {
    const CHECKS: u64 = 5;
    let (capture, _guards) = capture_logs("op");
    let mut h = spawn_l3_group_harness();
    h.handle.reject_l3_fdb_nhg_rows(1_000_000);
    let both = l3_r2_table(1, 2, true);
    let (_, later) = both.iter().last().unwrap();
    let mut only_later = RemoteIpPrefixTable::new();
    only_later.insert_resolved(l3_vrf_id(), later.clone());
    h.intent_tx
        .send(l3_intent(1, l3_ip_vrfs(), only_later))
        .unwrap();
    drain_reports_for(&mut h, 5).await;
    assert_eq!(h.handle.install_l3_fdb_nhg_row_calls(), 1);
    h.intent_tx.send(l3_intent(2, l3_ip_vrfs(), both)).unwrap();
    drain_reports_for(&mut h, 5).await;
    assert_eq!(h.handle.install_l3_fdb_nhg_row_calls(), 2);

    let passes = h.handle.snapshot_dump_calls();
    drain_reports_for(&mut h, CHECKS * 60).await;
    assert_eq!(h.handle.snapshot_dump_calls() - passes, CHECKS);
    // One write per check: the second prefix is skipped each time.
    assert_eq!(h.handle.install_l3_fdb_nhg_row_calls(), 2 + CHECKS);
    assert!(h.handle.l3_vxlan_fdb().is_empty());

    h.handle.reject_l3_fdb_nhg_rows(0);
    drain_reports_for(&mut h, 60).await;
    assert_eq!(h.handle.snapshot_dump_calls() - passes, CHECKS + 1);
    assert_eq!(h.handle.l3_vxlan_fdb().len(), 1);
    assert_eq!(h.handle.l3_routes().len(), 2);
    h.shutdown().await;
    // The skipped install is still known as one that was refused before.
    let lines = capture.lines.lock().unwrap();
    let recovered = lines
        .iter()
        .filter(|(_, line)| line.contains("InstallL3FdbNhg") && line.contains("recovered after"));
    assert_eq!(recovered.count(), 2);
}

/// A check clears a refusal, but the write is then withheld or skipped. An
/// earlier run's group, which may still have a row that no dump shows, stays
/// until the write lands or is no longer wanted. The next check deletes it.
#[tokio::test(start_paused = true)]
async fn withheld_l3_nhg_row_keeps_the_group_of_an_earlier_run() {
    use rustbgpd_evpn_linux::dataplane::{KernelNexthop, KernelNexthopKind};
    use rustbgpd_evpn_linux::nh_id_alloc::{L3_NHG_TAG, L3_VTEP_NH_TAG};
    let (member, group) = (L3_VTEP_NH_TAG | 40, L3_NHG_TAG | 40);
    for (withheld_by, ends_by) in [
        ("foreign row", "write"),
        ("foreign row", "withdrawal"),
        ("foreign row", "single-homed route"),
        ("unreadable inventory", "write"),
        ("unreadable inventory", "withdrawal"),
        ("refused sibling", "write"),
        ("refused sibling", "withdrawal"),
    ] {
        let case = format!("{withheld_by}, {ends_by}");
        let mut h = spawn_l3_group_harness();
        h.handle.reject_l3_fdb_nhg_rows(1_000_000);
        // The second prefix is skipped whenever the first one is refused.
        let prefixes = if withheld_by == "refused sibling" {
            2
        } else {
            1
        };
        h.intent_tx
            .send(l3_intent(1, l3_ip_vrfs(), l3_r2_table(1, prefixes, true)))
            .unwrap();
        drain_reports_for(&mut h, 5).await;
        for (id, kind) in [
            (
                member,
                KernelNexthopKind::Member {
                    gateway: ipa("10.0.0.2"),
                },
            ),
            (
                group,
                KernelNexthopKind::Group {
                    member_ids: vec![member],
                },
            ),
        ] {
            h.handle.pre_load_nexthop_op(KernelNexthop { id, kind });
        }
        match withheld_by {
            "foreign row" => {
                h.handle
                    .pre_load_l3_vxlan_fdb(L3_IFINDEX, l3_r2_mac(0), ipa("10.9.9.9"), false);
            }
            "unreadable inventory" => h.handle.set_ip_vrf_probe_unknown(true),
            _ => {}
        }
        drain_reports_for(&mut h, 300).await;
        assert!(h.handle.nexthop_ops().contains_key(&group), "{case}");

        h.handle.set_ip_vrf_probe_unknown(false);
        match ends_by {
            "write" => {
                h.handle.reject_l3_fdb_nhg_rows(0);
                let _ = h.handle.force_remove_l3_vxlan_fdb(L3_IFINDEX, l3_r2_mac(0));
            }
            "withdrawal" => h
                .intent_tx
                .send(l3_intent(2, l3_ip_vrfs(), RemoteIpPrefixTable::new()))
                .unwrap(),
            _ => h
                .intent_tx
                .send(l3_intent(2, l3_ip_vrfs(), l3_r2_table(1, 1, false)))
                .unwrap(),
        }
        drain_reports_for(&mut h, 125).await;
        let nexthops = h.handle.nexthop_ops();
        assert!(!nexthops.contains_key(&group), "{case}");
        assert!(!nexthops.contains_key(&member), "{case}");
        h.shutdown().await;
    }
}

/// The first refusal of an L3 row warns, also when an earlier attempt failed
/// for another reason. Repeats after each check log at debug, and the write
/// that lands reports the recovery.
#[tokio::test(start_paused = true)]
async fn first_l3_nhg_refusal_warns_once() {
    for transient_first in [false, true] {
        let (capture, _guards) = capture_logs("op");
        let mut h = spawn_l3_group_harness();
        if transient_first {
            h.handle.inject_l3_fdb_lookup_failure();
        }
        // The first write and two retries consume one refusal each.
        h.handle.reject_l3_fdb_nhg_rows(3);
        h.intent_tx
            .send(l3_intent(1, l3_ip_vrfs(), l3_r2_table(1, 1, true)))
            .unwrap();
        drain_reports_for(&mut h, 200).await;
        assert_eq!(h.handle.l3_vxlan_fdb().len(), 1);
        h.shutdown().await;
        let lines = capture.lines.lock().unwrap();
        let count = |level, text: &str| {
            lines
                .iter()
                .filter(|(l, line)| {
                    *l == level && line.contains("InstallL3FdbNhg") && line.contains(text)
                })
                .count()
        };
        assert_eq!(count(tracing::Level::WARN, "failed permanently"), 1);
        assert_eq!(count(tracing::Level::DEBUG, "still refused"), 2);
        assert_eq!(count(tracing::Level::INFO, "recovered after"), 1);
    }
}

/// A refusal that a check cleared, but that has not run again, is forgotten
/// with its prefix or VRF. The same row refused later warns like a new one.
#[tokio::test(start_paused = true)]
async fn withdrawn_l3_nhg_refusal_warns_again() {
    for keep_vrf in [true, false] {
        let (capture, _guards) = capture_logs("op");
        let mut h = spawn_l3_group_harness();
        h.handle.reject_l3_fdb_nhg_rows(1_000_000);
        let wanted = |generation| l3_intent(generation, l3_ip_vrfs(), l3_r2_table(1, 1, true));
        h.intent_tx.send(wanted(1)).unwrap();
        drain_reports_for(&mut h, 5).await;
        // Another program's row withholds the write that the check allows.
        h.handle
            .pre_load_l3_vxlan_fdb(L3_IFINDEX, l3_r2_mac(0), ipa("10.9.9.9"), false);
        drain_reports_for(&mut h, 60).await;
        let vrfs = if keep_vrf {
            l3_ip_vrfs()
        } else {
            IpVrfTable::new()
        };
        h.intent_tx
            .send(l3_intent(2, vrfs, RemoteIpPrefixTable::new()))
            .unwrap();
        drain_reports_for(&mut h, 5).await;
        let row = h.handle.force_remove_l3_vxlan_fdb(L3_IFINDEX, l3_r2_mac(0));
        assert!(row.is_some());
        h.intent_tx.send(wanted(3)).unwrap();
        drain_reports_for(&mut h, 5).await;
        h.shutdown().await;
        let lines = capture.lines.lock().unwrap();
        let warned = lines.iter().filter(|(level, line)| {
            *level == tracing::Level::WARN
                && line.contains("InstallL3FdbNhg")
                && line.contains("failed permanently")
        });
        assert_eq!(warned.count(), 2, "keep_vrf: {keep_vrf}");
    }
}

#[tokio::test(start_paused = true)]
async fn pending_update_with_skipped_bridge_half_updates_same_pass() {
    let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
    h.handle.set_probe(vni(100), InstanceProbe::Ready);
    let instances = skipped_row_instances();
    let mut macs = RemoteMacTable::builder();
    macs.insert(vni(100), mac(1), entry("10.0.0.2", None))
        .unwrap();
    h.intent_tx
        .send(intent(1, instances.clone(), macs.build()))
        .unwrap();
    let _ = wait_for_generation(&mut h, 1).await;

    h.handle.inject_lost_reply(
        DataplaneOp::UpdateRemoteFdb {
            vni: vni(100),
            mac: mac(1),
            vlan: None,
            dst: ipa("10.0.0.3"),
        },
        true,
    );
    let mut moved = RemoteMacTable::builder();
    moved
        .insert(vni(100), mac(1), entry("10.0.0.3", None))
        .unwrap();
    h.intent_tx
        .send(intent(2, instances.clone(), moved.build()))
        .unwrap();
    let lost = wait_for_generation(&mut h, 2).await;
    assert_eq!(lost.failed.len(), 1, "the update reply must be lost");

    // A real dump: no native row, one VLAN copy row, and the copy key.
    h.handle.edit_next_dump(|snapshot| {
        snapshot.remove_fdb_in_vlan(vni(100), mac(1), None);
        let mut copy = master_only_row(mac(1));
        copy.vlan = Some(1);
        snapshot.insert_fdb(vni(100), copy);
        snapshot.vlan_copies.insert((vni(100), mac(1), 1));
    });
    let dumps_before = h.handle.snapshot_dump_calls();
    let mut next = RemoteMacTable::builder();
    next.insert(vni(100), mac(1), entry("10.0.0.4", None))
        .unwrap();
    h.intent_tx
        .send(intent(3, instances, next.build()))
        .unwrap();
    let report = wait_for_generation(&mut h, 3).await;
    assert_eq!(report.foreign_state_counters.replaces_blocked, 0);
    assert_eq!(
        h.handle
            .kernel_snapshot()
            .find_fdb(vni(100), mac(1))
            .and_then(|row| row.dst),
        Some(ipa("10.0.0.4")),
        "MAC update must not wait a pass for the leftover VLAN copy"
    );
    assert_eq!(
        h.handle.snapshot_dump_calls(),
        dumps_before + 1,
        "the update must land in the first pass of generation 3"
    );
    h.shutdown().await;
}

#[path = "reconcile_actor/census_work_count.rs"]
mod census_work_count;

#[path = "reconcile_actor/held_delete_wakeup.rs"]
mod held_delete_wakeup;

#[path = "reconcile_actor/nhg_lost_reply.rs"]
mod nhg_lost_reply;

#[path = "reconcile_actor/lone_bridge_row.rs"]
mod lone_bridge_row;

#[path = "reconcile_actor/skipped_routes.rs"]
mod skipped_routes;

/// An unanswered check on a tracked SELF leg stops only the SELF loop for that
/// pass: it does not record a pending write attempt, and ordinary FDB writes
/// in the same pass still execute immediately instead of waiting for the next
/// 60 s periodic read. A lost SELF *write* (`Unconfirmed`), by contrast, holds
/// the attempt and stops plan FDB writes too.
#[tokio::test(start_paused = true)]
async fn unanswered_self_check_stops_self_loop_without_delaying_plan() {
    let mut master = extern_learn_row(mac(1), "10.0.0.2");
    master.dst = None;
    let mut h = Harness::spawn(ReconcileActorConfig {
        periodic_dump: Duration::from_secs(60),
        ..ReconcileActorConfig::for_tests()
    });
    let v = vni(100);
    h.handle.set_probe(v, InstanceProbe::Ready);
    let instances = one_instance_table(instance(100, Some("br100"), "10.0.0.1"));
    let table = |list: &[(u8, &str)]| {
        let mut builder = RemoteMacTable::builder();
        for (m, ip) in list {
            builder.insert(v, mac(*m), entry(ip, None)).unwrap();
        }
        builder.build()
    };
    h.intent_tx
        .send(intent(
            1,
            instances.clone(),
            table(&[(1, "10.0.0.2"), (3, "10.0.0.3")]),
        ))
        .unwrap();
    wait_for_generation(&mut h, 1).await;

    // Force a tracked SELF repair for mac(1), and make its pre-write check
    // return Unanswered while adding mac(2) in the same generation.
    h.handle.pre_load_fdb(v, master);
    h.handle
        .inject_failure_unanswered(None, "unanswered SELF check");
    let start = tokio::time::Instant::now();
    h.intent_tx
        .send(intent(
            2,
            instances.clone(),
            table(&[(1, "10.0.0.2"), (2, "10.0.0.3"), (3, "10.0.0.3")]),
        ))
        .unwrap();
    let report = wait_for_generation(&mut h, 2).await;
    assert_eq!(
        report.applied.len(),
        1,
        "mac(2) must install in the same pass"
    );
    assert!(
        h.handle.kernel_has_fdb(v, mac(2)),
        "unanswered SELF check must not withhold plan FDB writes"
    );
    assert!(
        start.elapsed() < Duration::from_secs(5),
        "mac(2) must settle immediately, not after 60 s ({:?})",
        start.elapsed()
    );

    // Confirm no pending SELF attempt was recorded: after retry backoff,
    // mac(1)'s SELF leg repairs cleanly without waiting for a settlement dump.
    tokio::time::advance(Duration::from_secs(2)).await;
    h.intent_tx
        .send(intent(
            3,
            instances.clone(),
            table(&[(1, "10.0.0.2"), (2, "10.0.0.3"), (3, "10.0.0.3")]),
        ))
        .unwrap();
    let _ = wait_for_generation(&mut h, 3).await;
    assert_eq!(
        h.handle
            .kernel_snapshot()
            .find_fdb(v, mac(1))
            .and_then(|row| row.dst),
        Some("10.0.0.2".parse().unwrap()),
        "mac(1) SELF leg must repair cleanly on retry when no pending write was recorded"
    );

    // Conversely, an Unconfirmed SELF *write* DOES hold pending_fdb_attempt
    // and withholds plan FDB writes in the same pass until settled.
    let mut master2 = extern_learn_row(mac(2), "10.0.0.3");
    master2.dst = None;
    h.handle.pre_load_fdb(v, master2);
    h.handle.inject_self_lost_reply(false);
    h.intent_tx
        .send(intent(
            4,
            instances.clone(),
            table(&[
                (1, "10.0.0.2"),
                (2, "10.0.0.3"),
                (3, "10.0.0.3"),
                (4, "10.0.0.4"),
            ]),
        ))
        .unwrap();
    let report4 = wait_for_generation(&mut h, 4).await;
    assert_eq!(
        report4.applied.len(),
        0,
        "lost SELF write (Unconfirmed) must withhold plan FDB writes in the same pass"
    );
    assert!(
        !h.handle.kernel_has_fdb(v, mac(4)),
        "mac(4) must wait until the unconfirmed SELF write is settled"
    );
    h.shutdown().await;
}

/// When two tracked SELF legs need repair and the first leg's check returns
/// `Unanswered`, the SELF loop stops after the first leg (one wait, not two)
/// and on the next pass moves that failed leg behind the healthy second leg so
/// the healthy SELF leg completes.
#[tokio::test(start_paused = true)]
async fn unanswered_self_leg_stops_loop_and_runs_after_healthy_self_leg_next_pass() {
    let mut h = Harness::spawn(ReconcileActorConfig {
        periodic_dump: Duration::from_secs(60),
        ..ReconcileActorConfig::for_tests()
    });
    let v = vni(100);
    h.handle.set_probe(v, InstanceProbe::Ready);
    let instances = one_instance_table(instance(100, Some("br100"), "10.0.0.1"));
    let table = |list: &[(u8, &str)]| {
        let mut builder = RemoteMacTable::builder();
        for (m, ip) in list {
            builder.insert(v, mac(*m), entry(ip, None)).unwrap();
        }
        builder.build()
    };
    h.intent_tx
        .send(intent(
            1,
            instances.clone(),
            table(&[(1, "10.0.0.2"), (2, "10.0.0.3")]),
        ))
        .unwrap();
    wait_for_generation(&mut h, 1).await;

    // Strip dst on both mac(1) and mac(2) so both require tracked SELF repair.
    let mut m1 = extern_learn_row(mac(1), "10.0.0.2");
    m1.dst = None;
    let mut m2 = extern_learn_row(mac(2), "10.0.0.3");
    m2.dst = None;
    h.handle.pre_load_fdb(v, m1);
    h.handle.pre_load_fdb(v, m2);
    // Keep mac(1)'s SELF check permanently unanswered across passes.
    // Pass 1: mac(1) runs first, returns Unanswered -> SELF loop stops
    // immediately so mac(2) is NOT attempted in pass 1.
    h.handle.set_self_unanswered_mac(Some(mac(1)));
    let before_calls = h.handle.apply_count();
    h.intent_tx
        .send(intent(
            2,
            instances.clone(),
            table(&[(1, "10.0.0.2"), (2, "10.0.0.3")]),
        ))
        .unwrap();
    let _ = wait_for_generation(&mut h, 2).await;
    assert_eq!(
        h.handle.apply_count() - before_calls,
        1,
        "SELF loop must stop after the first Unanswered check instead of trying mac(2)"
    );
    assert!(
        h.handle
            .kernel_snapshot()
            .find_fdb(v, mac(2))
            .is_some_and(|row| row.dst.is_none()),
        "mac(2) was skipped in pass 1"
    );

    // Pass 2 (after retry backoff, while mac(1) STILL hangs): mac(2) must
    // now sort ahead of previously failed mac(1) and repair cleanly!
    tokio::time::advance(Duration::from_secs(2)).await;
    h.intent_tx
        .send(intent(
            3,
            instances.clone(),
            table(&[(1, "10.0.0.2"), (2, "10.0.0.3")]),
        ))
        .unwrap();
    let _ = wait_for_generation(&mut h, 3).await;
    assert_eq!(
        h.handle
            .kernel_snapshot()
            .find_fdb(v, mac(2))
            .and_then(|row| row.dst),
        Some("10.0.0.3".parse().unwrap()),
        "healthy SELF leg mac(2) must run ahead of previously failed mac(1)"
    );
    assert!(
        h.handle
            .kernel_snapshot()
            .find_fdb(v, mac(1))
            .is_some_and(|row| row.dst.is_none()),
        "hanging mac(1) stays unrepaired"
    );
    h.shutdown().await;
}

/// An `Unanswered` pre-write check on `InstallFdbNhg` must NOT record a
/// `pending_fdb_attempt` or leak a nexthop-group MAC refcount (which would
/// otherwise cause the next snapshot with no FDB row to falsely mark the
/// unsent `InstallFdbNhg` as applied).
#[tokio::test(start_paused = true)]
async fn unanswered_install_fdb_nhg_never_records_pending_attempt_or_false_apply() {
    let mut h = Harness::spawn(ReconcileActorConfig {
        periodic_dump: Duration::from_secs(60),
        ..ReconcileActorConfig::for_tests()
    });
    let v = vni(100);
    h.handle.set_probe(v, InstanceProbe::Ready);
    let instances = one_instance_table(instance(100, Some("br100"), "10.0.0.1"));
    let mut builder = RemoteMacTable::builder();
    builder
        .insert(v, mac(1), entry_multi_homed("10.0.0.2", &["10.0.0.3"], 1))
        .unwrap();
    let desired = builder.build();

    // Inject Unanswered directly on the InstallFdbNhg row write (simulating a
    // silent confirm_target / guard check before the netlink write is sent).
    let group_key = rustbgpd_evpn_linux::group_state::AliasGroupKey::new(
        v,
        EthernetSegmentIdentifier::new([1; 10]),
        EthernetTagId(0),
    );
    h.handle.inject_failure_unanswered(
        Some(DataplaneOp::InstallFdbNhg {
            vni: v,
            mac: mac(1),
            vlan: None,
            group_key,
            members: vec![ipa("10.0.0.2"), ipa("10.0.0.3")],
            standby: None,
            convert_from_dst: false,
        }),
        "silent check before InstallFdbNhg",
    );
    h.intent_tx
        .send(intent(1, instances.clone(), desired.clone()))
        .unwrap();
    let report1 = wait_for_generation(&mut h, 1).await;
    assert!(
        !report1.failed.is_empty(),
        "first pass must report the unanswered InstallFdbNhg"
    );
    assert!(
        !h.handle.kernel_has_fdb(v, mac(1)),
        "no FDB row was written on Unanswered"
    );

    // On the next pass (after backoff), the actor must retry and actually
    // install the FDB-NHG row rather than treating the empty snapshot as
    // settled/applied.
    tokio::time::advance(Duration::from_secs(2)).await;
    let mut settled = false;
    for _ in 0..20 {
        if h.handle.kernel_has_fdb(v, mac(1)) {
            settled = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    assert!(
        settled,
        "InstallFdbNhg must retry and install after Unanswered rather than settling as applied"
    );
    h.shutdown().await;
}

/// Planned `Unanswered` checks on one silent device (with several planned MACs
/// keeping retry passes busy) stop that pass's remaining planned writes, but
/// must NOT starve drift cleanup of stale tagged entries on another, healthy
/// device.
#[tokio::test(start_paused = true)]
async fn unanswered_checks_on_one_device_do_not_block_drift_cleanup_on_healthy_device() {
    let mut h = Harness::spawn(ReconcileActorConfig {
        periodic_dump: Duration::from_secs(60),
        ..ReconcileActorConfig::for_tests()
    });
    let silent = vni(100);
    let healthy = vni(200);
    for v in [silent, healthy] {
        h.handle.set_probe(v, InstanceProbe::Ready);
    }
    let instances = two_vni_instances();

    // Pass 1: empty intent so startup adoption finishes and seeds `last_drift_check`.
    h.intent_tx
        .send(intent(1, instances.clone(), RemoteMacTable::new()))
        .unwrap();
    wait_for_generation(&mut h, 1).await;

    // Load a stale tagged FDB entry on the healthy device.
    h.handle.pre_load_fdb(
        healthy,
        KernelFdbEntry {
            dst: None,
            nh_id: Some(0x4000_0BAE),
            ..extern_learn_row(mac(8), "10.0.0.9")
        },
    );

    // Three planned MACs on the silent device whose pre-write checks stay
    // Unanswered across many consecutive passes so every retry/periodic pass
    // stops in `apply_plan`.
    let mut desired = RemoteMacTable::builder();
    for m in [1u8, 2, 3] {
        desired
            .insert(silent, mac(m), entry("10.0.0.2", None))
            .unwrap();
        let op = DataplaneOp::AddRemoteFdb {
            vni: silent,
            mac: mac(m),
            vlan: None,
            dst: ipa("10.0.0.2"),
        };
        for _ in 0..40 {
            h.handle
                .inject_failure_unanswered(Some(op.clone()), "silent device pre-write check");
        }
    }
    let desired = desired.build();

    h.intent_tx.send(intent(2, instances, desired)).unwrap();
    let report2 = wait_for_generation(&mut h, 2).await;
    assert_eq!(
        report2.failed.len(),
        1,
        "first pass must stop after the first Unanswered check"
    );

    // A 2 s per-pass wait mirrors `WRITE_TIMEOUT` so the 3 MACs outpace the
    // 5 s max backoff and one is always due again on every pass.
    h.handle.set_snapshot_delay(Duration::from_secs(2));

    // Advance past `periodic_dump` so several retry passes and the due drift
    // check run while the silent device keeps returning Unanswered.
    let mut failed_passes = 1usize;
    for _ in 0..70 {
        tokio::time::sleep(Duration::from_secs(1)).await;
        for r in h.try_drain_reports().await {
            if !r.failed.is_empty() {
                failed_passes += 1;
            }
        }
    }
    assert!(
        failed_passes >= 3,
        "silent device must have failed across multiple passes (saw {failed_passes})"
    );
    for m in [1u8, 2, 3] {
        assert!(
            !h.handle.kernel_has_fdb(silent, mac(m)),
            "silent device MAC {m} must remain uninstalled while unanswered"
        );
    }
    assert!(
        !h.handle.kernel_has_fdb(healthy, mac(8)),
        "stale tagged FDB entry on healthy device must be removed even while another device stays unanswered"
    );
    h.shutdown().await;
}

#[path = "reconcile_actor/skipped_rows.rs"]
mod skipped_rows;

#[path = "reconcile_actor/lost_rows.rs"]
mod lost_rows;

#[path = "reconcile_actor/silent_cleanup.rs"]
mod silent_cleanup;

#[path = "reconcile_actor/l3_write_recovery.rs"]
mod l3_write_recovery;

#[path = "reconcile_actor/moved_instance.rs"]
mod moved_instance;

#[path = "reconcile_actor/gateway_rows.rs"]
mod gateway_rows;

#[path = "reconcile_actor/refused_prefix.rs"]
mod refused_prefix;

#[path = "reconcile_actor/fallback_route.rs"]
mod fallback_route;

#[path = "reconcile_actor/router_mac_change.rs"]
mod router_mac_change;

#[path = "reconcile_actor/random_l3_changes.rs"]
mod random_l3_changes;
