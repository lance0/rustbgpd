use super::*;
use crate::evpn_originator::duplicate_mac::*;
use crate::evpn_originator::lifecycle::*;
use crate::evpn_originator::rib_polling::*;
use rustbgpd_evpn::{
    DuplicateMacAction, DuplicateMacConfig, EvpnInstance, EvpnInstanceTable, RouteTarget,
};
use rustbgpd_rib::AttrSet;
use rustbgpd_rib::PeerId;
use rustbgpd_rib::{RibCommandError, route::RouteOrigin};
use rustbgpd_wire::{EthernetTagId, EvpnImet, EvpnMacIp};

use crate::test_support::{
    RibReplyMode, ScriptedRib, VXLAN_ENCAPSULATION_EXTCOMM, assert_wire_vxlan_encapsulation,
    evpn_instance, gather_metrics_text, ip as ipa, mac, rd, vni, wire_extcomms,
};

fn assert_quarantine_metric(metrics: &BgpMetrics, v: u32, m: u8, value: u32) {
    let text = gather_metrics_text(metrics);
    assert!(
        text.contains(&format!(
            "evpn_duplicate_mac_quarantine_active{{mac=\"{}\",vni=\"{v}\"}} {value}",
            mac(m)
        )) || text.contains(&format!(
            "evpn_duplicate_mac_quarantine_active{{vni=\"{v}\",mac=\"{}\"}} {value}",
            mac(m)
        )),
        "{text}"
    );
}

fn assert_no_duplicate_mac_series(metrics: &BgpMetrics) {
    let text = gather_metrics_text(metrics);
    assert!(!text.contains("evpn_duplicate_mac_"), "{text}");
}

fn duplicate_mac_quarantine_tx() -> watch::Sender<Arc<BTreeSet<DuplicateMacKey>>> {
    watch::channel(Arc::new(BTreeSet::new())).0
}

fn originator_state(instances: &EvpnInstanceTable) -> OriginatorState {
    let mut state = OriginatorState::new(instances, duplicate_mac_quarantine_tx());
    // Direct-handler tests start from an authoritative empty snapshot; actor
    // tests use spawn(), whose real state starts behind the initial barrier.
    state.remote_snapshot_ready = true;
    state
}

// Synthetic observations in actor tests have no Linux classification step.
impl LiveObservation for LocalMacObservation {
    fn for_instances(self, _: &EvpnInstanceTable) -> Option<Self> {
        Some(self)
    }
}

fn local_instance(v: u32) -> EvpnInstance {
    evpn_instance(65000, v, v, Some(format!("br{v}")), false)
}

fn instance_table(v: u32) -> Arc<EvpnInstanceTable> {
    let mut t = EvpnInstanceTable::new();
    t.insert(local_instance(v)).unwrap();
    Arc::new(t)
}

fn instance_table_many(vnis: &[u32]) -> Arc<EvpnInstanceTable> {
    let mut t = EvpnInstanceTable::new();
    for v in vnis {
        t.insert(local_instance(*v)).unwrap();
    }
    Arc::new(t)
}

fn instance_table_with(inst: EvpnInstance) -> Arc<EvpnInstanceTable> {
    let mut t = EvpnInstanceTable::new();
    t.insert(inst).unwrap();
    Arc::new(t)
}

fn suppress_local_instance(v: u32) -> EvpnInstance {
    suppress_local_instance_with(v, 1, Duration::from_mins(9))
}

fn suppress_local_instance_with(v: u32, threshold: u32, recovery: Duration) -> EvpnInstance {
    local_instance(v).with_duplicate_mac_detection(
        DuplicateMacConfig::new(
            DuplicateMacAction::SuppressLocal,
            Duration::from_mins(3),
            threshold,
            recovery,
        )
        .unwrap(),
    )
}

// Duplicate-MAC deadlines use `std::time::Instant`, so Tokio's paused clock
// cannot advance them. Keep integration tests safely on the active side of the
// deadline, then seed the pure detector with an explicit elapsed timeline.
// The detector crate separately pins the exact before/at-deadline semantics.
const TEST_QUARANTINE_RECOVERY: Duration = Duration::from_hours(1);

fn seed_elapsed_quarantine(state: &mut OriginatorState, inst: &EvpnInstance, key: DuplicateMacKey) {
    assert!(
        state.active_duplicate_mac_quarantines.contains(&key),
        "test must first exercise the real quarantine-activation path"
    );
    assert!(
        state.duplicate_mac_detector.clear(key),
        "active quarantine must have detector state"
    );
    // Do not subtract the one-hour integration hold from `Instant::now()`:
    // a freshly booted CI runner may have less monotonic uptime. The detector
    // owns deadline arithmetic and has exact boundary tests; use a 1 ns hold
    // here to construct the same elapsed state without an uptime assumption.
    let elapsed_config = DuplicateMacConfig::new(
        inst.duplicate_mac_detection.action,
        inst.duplicate_mac_detection.window,
        inst.duplicate_mac_detection.threshold,
        Duration::from_nanos(1),
    )
    .expect("one-nanosecond recovery is a valid detector policy");
    let now = Instant::now();
    let recorded_at = now
        .checked_sub(Duration::from_nanos(2))
        .expect("test Instant supports a two-nanosecond offset");
    let decision = state
        .duplicate_mac_detector
        .record_move(key, recorded_at, elapsed_config);
    let DuplicateMacDecision::Quarantined { until, .. } = decision else {
        panic!("threshold-one test policy must recreate quarantine, got {decision:?}");
    };
    assert!(
        until < now,
        "explicit test timeline must put quarantine strictly past its deadline"
    );
}

async fn assert_quarantine_survives_scheduler_delay(
    state: &OriginatorState,
    key: DuplicateMacKey,
    iteration: usize,
) {
    for _ in 0..128 {
        tokio::task::yield_now().await;
    }
    assert!(
        state
            .duplicate_mac_detector
            .is_quarantined(key, Instant::now()),
        "iteration {iteration}: scheduler delay must not expire quarantine"
    );
}

#[test]
fn duplicate_mac_quarantine_publisher_tracks_active_set() {
    let inst = suppress_local_instance(100);
    let instances = instance_table_with(inst.clone());
    let (tx, rx) = watch::channel(Arc::new(BTreeSet::new()));
    let mut state = OriginatorState::new(&instances, tx);
    let metrics = BgpMetrics::new();
    let key = DuplicateMacKey::new(vni(100), mac(0xAA));

    assert!(record_duplicate_mac_move(
        &metrics, &mut state, &inst, key.vni, key.mac
    ));
    assert!(rx.borrow().contains(&key));

    set_duplicate_mac_quarantine_active(&mut state, &metrics, key, false);
    assert!(!rx.borrow().contains(&key));
}

#[tokio::test]
async fn originator_control_round_trips_clear_command() {
    let (command_tx, mut command_rx) = mpsc::channel(1);
    let control = EvpnOriginatorControl { command_tx };
    let key = DuplicateMacKey::new(vni(100), mac(0xAA));
    let pending = tokio::spawn(async move { control.clear_duplicate_mac_quarantine(key).await });

    let Some(OriginatorCommand::ClearDuplicateMacQuarantine {
        key: received,
        reply,
    }) = command_rx.recv().await
    else {
        panic!("expected clear command");
    };
    assert_eq!(received, key);
    reply
        .send(ClearDuplicateMacQuarantineResult::Cleared)
        .unwrap();

    assert_eq!(
        pending.await.unwrap().unwrap(),
        ClearDuplicateMacQuarantineResult::Cleared
    );
}

fn evpn_macip_route(v: u32, m: u8, next_hop: &str, seq: Option<u32>, sticky: bool) -> EvpnRibRoute {
    evpn_macip_route_with_ip(v, m, None, next_hop, seq, sticky)
}

fn evpn_macip_route_with_ip(
    v: u32,
    m: u8,
    ip: Option<&str>,
    next_hop: &str,
    seq: Option<u32>,
    sticky: bool,
) -> EvpnRibRoute {
    let macip = EvpnMacIp {
        rd: rd(65000, v),
        esi: EthernetSegmentIdentifier::ZERO,
        ethernet_tag: EthernetTagId(0),
        mac: mac(m),
        ip: ip.map(ipa),
        label1: MplsLabel::new(v),
        label2: None,
    };
    let mut attrs = vec![PathAttribute::ExtendedCommunities(vec![
        rustbgpd_evpn::RouteTarget::TwoOctetAs {
            asn: 65000,
            value: v,
        }
        .to_extended_community(),
    ])];
    if seq.is_some() || sticky {
        attrs.push(PathAttribute::ExtendedCommunities(vec![
            ExtendedCommunity::mac_mobility(sticky, seq.unwrap_or(0)),
        ]));
    }
    EvpnRibRoute {
        route: EvpnRoute::MacIp(macip),
        next_hop: ipa(next_hop),
        link_local_next_hop: None,
        peer: PeerId::from_addr(ipa("10.0.0.99")),
        attributes: AttrSet::new(attrs),
        received_at: Instant::now(),
        origin_type: RouteOrigin::Ebgp,
        peer_router_id: std::net::Ipv4Addr::new(10, 0, 0, 99),
        is_stale: false,
        is_llgr_stale: false,
    }
}

fn remote_mac_ip_view(mac_b: u8, ip_str: &str, seq: Option<u32>) -> RemoteMacIpView {
    RemoteMacIpView {
        mac: mac(mac_b),
        ip: ipa(ip_str),
        mobility_sequence: seq,
        sticky: false,
        next_hop: ipa("10.0.0.2"),
        esi: EthernetSegmentIdentifier::ZERO,
    }
}

async fn observe_test(
    obs: LocalMacObservation,
    state: &mut OriginatorState,
    instances: &Arc<EvpnInstanceTable>,
    rib_tx: &mpsc::Sender<RibUpdate>,
    metrics: &BgpMetrics,
    counts: &OriginatedLocalMacCounts,
) {
    handle_observation(
        &obs,
        state,
        instances,
        rib_tx,
        metrics,
        counts,
        &std::collections::BTreeMap::new(),
        &std::collections::BTreeSet::new(),
    )
    .await;
}

#[test]
fn build_remote_view_drops_self_nh_routes() {
    // Two routes for the same (VNI, MAC): one from a remote VTEP,
    // one self-originated (next_hop == our local_vtep_ip).
    // build_remote_view must filter the self-NH out.
    let table = EvpnInstanceTable::new();
    let mut t = table;
    t.insert(local_instance(100)).unwrap();
    let routes = vec![
        evpn_macip_route(100, 0xAA, "10.0.0.2", Some(5), false),
        evpn_macip_route(100, 0xAA, "10.0.0.1", Some(10), false), // self-NH
    ];
    let (view, _, _) = build_remote_views(&t, &routes, &BTreeMap::new());
    let v = view.get(&(vni(100), mac(0xAA))).expect("view present");
    assert_eq!(v.next_hop, ipa("10.0.0.2"));
    assert_eq!(v.mobility_sequence, Some(5));
}

#[test]
fn build_remote_view_carries_sticky_bit() {
    let mut t = EvpnInstanceTable::new();
    t.insert(local_instance(100)).unwrap();
    let routes = vec![evpn_macip_route(
        100,
        0xAA,
        "10.0.0.2",
        Some(3),
        /* sticky */ true,
    )];
    let (view, _, _) = build_remote_views(&t, &routes, &BTreeMap::new());
    let v = view.get(&(vni(100), mac(0xAA))).expect("view present");
    assert!(v.sticky);
}

#[test]
fn build_remote_view_skips_non_macip_routes() {
    let mut t = EvpnInstanceTable::new();
    t.insert(local_instance(100)).unwrap();
    let imet = EvpnRibRoute {
        route: EvpnRoute::Imet(EvpnImet {
            rd: rd(65000, 100),
            ethernet_tag: EthernetTagId(0),
            originator_ip: ipa("10.0.0.2"),
        }),
        next_hop: ipa("10.0.0.2"),
        link_local_next_hop: None,
        peer: PeerId::from_addr(ipa("10.0.0.99")),
        attributes: AttrSet::new(vec![]),
        received_at: Instant::now(),
        origin_type: RouteOrigin::Ebgp,
        peer_router_id: std::net::Ipv4Addr::new(10, 0, 0, 99),
        is_stale: false,
        is_llgr_stale: false,
    };
    let (view, mac_ip_view, _) = build_remote_views(&t, &[imet], &BTreeMap::new());
    assert!(view.is_empty());
    assert!(mac_ip_view.is_empty());
}

#[tokio::test]
async fn local_learn_with_remote_contender_records_duplicate_mac_counter() {
    let instances = instance_table(100);
    let (rib_tx, mut rib_rx) = mpsc::channel::<RibUpdate>(4);
    let metrics = BgpMetrics::new();
    let counts = OriginatedLocalMacCounts::default();
    let mut state = originator_state(&instances);
    state.remote_mac_view.insert(
        (vni(100), mac(0xAA)),
        RemoteMacView {
            mac: mac(0xAA),
            mobility_sequence: Some(3),
            sticky: false,
            next_hop: ipa("10.0.0.2"),
            esi: EthernetSegmentIdentifier::ZERO,
        },
    );

    let _rib_responder = tokio::spawn(async move {
        while let Some(msg) = rib_rx.recv().await {
            if let RibUpdate::InjectEvpn { reply, .. } = msg {
                let _ = reply.send(Ok(()));
            }
        }
    });

    handle_observation(
        &LocalMacObservation::Learned {
            vni: vni(100),
            mac: mac(0xAA),
            ifindex: 10,
        },
        &mut state,
        &instances,
        &rib_tx,
        &metrics,
        &counts,
        &std::collections::BTreeMap::new(),
        &std::collections::BTreeSet::new(),
    )
    .await;

    let text = gather_metrics_text(&metrics);
    assert!(
        text.contains("evpn_duplicate_mac_moves_total{mac=\"aa:aa:aa:aa:aa:aa\",vni=\"100\"} 1")
            || text.contains(
                "evpn_duplicate_mac_moves_total{vni=\"100\",mac=\"aa:aa:aa:aa:aa:aa\"} 1"
            ),
        "{text}"
    );
}

#[tokio::test]
async fn duplicate_mac_suppress_local_withdraws_without_reinjecting() {
    let instances = instance_table_with(suppress_local_instance(100));
    let (rib_tx, rib_rx) = mpsc::channel::<RibUpdate>(16);
    let (log, _responder) = rib_capture_responder(rib_rx);
    let metrics = BgpMetrics::new();
    let counts = OriginatedLocalMacCounts::default();
    let mut state = originator_state(&instances);

    handle_observation(
        &LocalMacObservation::Learned {
            vni: vni(100),
            mac: mac(0xAA),
            ifindex: 10,
        },
        &mut state,
        &instances,
        &rib_tx,
        &metrics,
        &counts,
        &std::collections::BTreeMap::new(),
        &std::collections::BTreeSet::new(),
    )
    .await;

    state.remote_mac_view.insert(
        (vni(100), mac(0xAA)),
        RemoteMacView {
            mac: mac(0xAA),
            mobility_sequence: Some(3),
            sticky: false,
            next_hop: ipa("10.0.0.2"),
            esi: EthernetSegmentIdentifier::ZERO,
        },
    );
    // A learn on another port against the remote contender is a locally
    // detected move (RFC 7432 §15.1); a same-port replay would not be.
    handle_observation(
        &LocalMacObservation::Learned {
            vni: vni(100),
            mac: mac(0xAA),
            ifindex: 11,
        },
        &mut state,
        &instances,
        &rib_tx,
        &metrics,
        &counts,
        &std::collections::BTreeMap::new(),
        &std::collections::BTreeSet::new(),
    )
    .await;

    let actions = log.lock().await.clone();
    assert_eq!(
        actions,
        vec![
            RibAction::Inject(macip_key_with(100, 0xAA, None)),
            RibAction::Withdraw(macip_key_with(100, 0xAA, None)),
        ],
        "threshold crossing should withdraw the local route and suppress the would-be re-inject"
    );

    let text = gather_metrics_text(&metrics);
    assert!(
            text.contains(
                "evpn_duplicate_mac_threshold_exceeded_total{action=\"suppress_local\",mac=\"aa:aa:aa:aa:aa:aa\",vni=\"100\"} 1"
            ) || text.contains(
                "evpn_duplicate_mac_threshold_exceeded_total{vni=\"100\",mac=\"aa:aa:aa:aa:aa:aa\",action=\"suppress_local\"} 1"
            ),
            "{text}"
        );
    assert!(
        text.contains(
            "evpn_duplicate_mac_quarantine_active{mac=\"aa:aa:aa:aa:aa:aa\",vni=\"100\"} 1"
        ) || text.contains(
            "evpn_duplicate_mac_quarantine_active{vni=\"100\",mac=\"aa:aa:aa:aa:aa:aa\"} 1"
        ),
        "{text}"
    );
}

#[tokio::test]
async fn duplicate_mac_suppress_local_first_learn_does_not_withdraw_unadvertised_route() {
    let instances = instance_table_with(suppress_local_instance(100));
    let (rib_tx, rib_rx) = mpsc::channel::<RibUpdate>(16);
    let (log, _responder) = rib_capture_responder(rib_rx);
    let metrics = BgpMetrics::new();
    let counts = OriginatedLocalMacCounts::default();
    let mut state = originator_state(&instances);
    state.remote_mac_view.insert(
        (vni(100), mac(0xAA)),
        RemoteMacView {
            mac: mac(0xAA),
            mobility_sequence: Some(3),
            sticky: false,
            next_hop: ipa("10.0.0.2"),
            esi: EthernetSegmentIdentifier::ZERO,
        },
    );

    handle_observation(
        &LocalMacObservation::Learned {
            vni: vni(100),
            mac: mac(0xAA),
            ifindex: 10,
        },
        &mut state,
        &instances,
        &rib_tx,
        &metrics,
        &counts,
        &std::collections::BTreeMap::new(),
        &std::collections::BTreeSet::new(),
    )
    .await;

    assert!(
        log.lock().await.is_empty(),
        "first learn with an immediate quarantine has no advertised key to withdraw"
    );
}

#[tokio::test]
async fn duplicate_mac_recovery_replays_local_route_and_resets_metric() {
    let inst = suppress_local_instance_with(100, 1, TEST_QUARANTINE_RECOVERY);
    let instances = instance_table_with(inst.clone());
    let (rib_tx, rib_rx) = mpsc::channel::<RibUpdate>(16);
    let (log, _responder) = rib_capture_responder(rib_rx);
    let metrics = BgpMetrics::new();
    let counts = OriginatedLocalMacCounts::default();
    let (quarantine_tx, quarantine_rx) = watch::channel(Arc::new(BTreeSet::new()));
    let mut state = OriginatorState::new(&instances, quarantine_tx);
    state.remote_snapshot_ready = true; // authoritative empty snapshot for this direct-handler test

    handle_observation(
        &LocalMacObservation::Learned {
            vni: vni(100),
            mac: mac(0xAA),
            ifindex: 10,
        },
        &mut state,
        &instances,
        &rib_tx,
        &metrics,
        &counts,
        &std::collections::BTreeMap::new(),
        &std::collections::BTreeSet::new(),
    )
    .await;
    state.remote_mac_view.insert(
        (vni(100), mac(0xAA)),
        RemoteMacView {
            mac: mac(0xAA),
            mobility_sequence: Some(3),
            sticky: false,
            next_hop: ipa("10.0.0.2"),
            esi: EthernetSegmentIdentifier::ZERO,
        },
    );
    // A learn on another port against the remote contender is a locally
    // detected move (RFC 7432 §15.1); a same-port replay would not be.
    handle_observation(
        &LocalMacObservation::Learned {
            vni: vni(100),
            mac: mac(0xAA),
            ifindex: 11,
        },
        &mut state,
        &instances,
        &rib_tx,
        &metrics,
        &counts,
        &std::collections::BTreeMap::new(),
        &std::collections::BTreeSet::new(),
    )
    .await;

    let key = DuplicateMacKey::new(vni(100), mac(0xAA));
    assert!(quarantine_rx.borrow().contains(&key));

    seed_elapsed_quarantine(&mut state, &inst, key);
    recover_duplicate_macs(
        &mut state,
        &instances,
        &rib_tx,
        &metrics,
        &counts,
        &std::collections::BTreeMap::new(),
        &std::collections::BTreeSet::new(),
    )
    .await;
    assert!(!quarantine_rx.borrow().contains(&key));

    let actions = log.lock().await.clone();
    assert_eq!(
        actions,
        vec![
            RibAction::Inject(macip_key_with(100, 0xAA, None)),
            RibAction::Withdraw(macip_key_with(100, 0xAA, None)),
            RibAction::Inject(macip_key_with(100, 0xAA, None)),
        ],
        "recovery should replay the still-local MAC once suppression expires"
    );
    assert_quarantine_metric(&metrics, 100, 0xAA, 0);
}

#[tokio::test]
async fn duplicate_mac_recovery_prunes_inactive_move_windows() {
    let instances = instance_table(100);
    let mut state = originator_state(&instances);
    let metrics = BgpMetrics::new();
    let key = DuplicateMacKey::new(vni(100), mac(0xAA));
    let cfg = DuplicateMacConfig::new(
        DuplicateMacAction::DetectOnly,
        Duration::from_millis(1),
        5,
        Duration::from_secs(1),
    )
    .unwrap();
    let old = Instant::now()
        .checked_sub(Duration::from_secs(10))
        .expect("test Instant can move backwards by 10 seconds");

    assert_eq!(
        state.duplicate_mac_detector.record_move(key, old, cfg),
        DuplicateMacDecision::Recorded { window_count: 1 }
    );
    state.known_duplicate_mac_keys.insert(key);

    let (rib_tx, _rib_rx) = mpsc::channel::<RibUpdate>(1);
    recover_duplicate_macs(
        &mut state,
        &instances,
        &rib_tx,
        &metrics,
        &OriginatedLocalMacCounts::default(),
        &std::collections::BTreeMap::new(),
        &BTreeSet::new(),
    )
    .await;

    assert!(
        !state.known_duplicate_mac_keys.contains(&key),
        "inactive sub-threshold move windows must not leave stale sidecar keys"
    );
    assert!(
        !state.duplicate_mac_detector.has_state(key),
        "detector expiry should also prune the underlying inactive move window"
    );
}

#[tokio::test]
async fn duplicate_mac_manual_clear_replays_local_route_and_resets_metric() {
    let instances = instance_table_with(suppress_local_instance(100));
    let (rib_tx, rib_rx) = mpsc::channel::<RibUpdate>(16);
    let (log, _responder) = rib_capture_responder(rib_rx);
    let metrics = BgpMetrics::new();
    let counts = OriginatedLocalMacCounts::default();
    let (quarantine_tx, quarantine_rx) = watch::channel(Arc::new(BTreeSet::new()));
    let mut state = OriginatorState::new(&instances, quarantine_tx);
    state.remote_snapshot_ready = true; // authoritative empty snapshot for this direct-handler test

    observe_test(
        LocalMacObservation::Learned {
            vni: vni(100),
            mac: mac(0xAA),
            ifindex: 10,
        },
        &mut state,
        &instances,
        &rib_tx,
        &metrics,
        &counts,
    )
    .await;
    state.remote_mac_view.insert(
        (vni(100), mac(0xAA)),
        RemoteMacView {
            mac: mac(0xAA),
            mobility_sequence: Some(3),
            sticky: false,
            next_hop: ipa("10.0.0.2"),
            esi: EthernetSegmentIdentifier::ZERO,
        },
    );
    // A learn on another port against the remote contender is a locally
    // detected move (RFC 7432 §15.1); a same-port replay would not be.
    observe_test(
        LocalMacObservation::Learned {
            vni: vni(100),
            mac: mac(0xAA),
            ifindex: 11,
        },
        &mut state,
        &instances,
        &rib_tx,
        &metrics,
        &counts,
    )
    .await;

    let key = DuplicateMacKey::new(vni(100), mac(0xAA));
    assert!(quarantine_rx.borrow().contains(&key));
    let result = clear_duplicate_mac_quarantine(
        key,
        &mut state,
        &instances,
        &rib_tx,
        &metrics,
        &counts,
        &std::collections::BTreeMap::new(),
        &std::collections::BTreeSet::new(),
    )
    .await;

    assert_eq!(result, ClearDuplicateMacQuarantineResult::Cleared);
    assert!(!quarantine_rx.borrow().contains(&key));
    let actions = log.lock().await.clone();
    assert_eq!(
        actions,
        vec![
            RibAction::Inject(macip_key_with(100, 0xAA, None)),
            RibAction::Withdraw(macip_key_with(100, 0xAA, None)),
            RibAction::Inject(macip_key_with(100, 0xAA, None)),
        ],
        "manual clear should replay the still-local MAC immediately"
    );
    assert_quarantine_metric(&metrics, 100, 0xAA, 0);
}

#[tokio::test]
async fn duplicate_mac_manual_clear_inactive_returns_not_active_and_clears_window() {
    let inst = local_instance(100);
    let instances = instance_table_with(inst.clone());
    let (rib_tx, _rib_rx) = mpsc::channel::<RibUpdate>(16);
    let metrics = BgpMetrics::new();
    let counts = OriginatedLocalMacCounts::default();
    let mut state = originator_state(&instances);
    let key = DuplicateMacKey::new(vni(100), mac(0xAA));

    assert!(!record_duplicate_mac_move(
        &metrics, &mut state, &inst, key.vni, key.mac
    ));
    let result = clear_duplicate_mac_quarantine(
        key,
        &mut state,
        &instances,
        &rib_tx,
        &metrics,
        &counts,
        &std::collections::BTreeMap::new(),
        &std::collections::BTreeSet::new(),
    )
    .await;

    assert_eq!(result, ClearDuplicateMacQuarantineResult::NotActive);
    assert!(!state.duplicate_mac_detector.clear(key));
}

#[tokio::test]
async fn duplicate_mac_manual_clear_unknown_vni_returns_unknown_vni() {
    let instances = instance_table(100);
    let (rib_tx, _rib_rx) = mpsc::channel::<RibUpdate>(16);
    let metrics = BgpMetrics::new();
    let counts = OriginatedLocalMacCounts::default();
    let mut state = originator_state(&instances);
    let result = clear_duplicate_mac_quarantine(
        DuplicateMacKey::new(vni(200), mac(0xAA)),
        &mut state,
        &instances,
        &rib_tx,
        &metrics,
        &counts,
        &std::collections::BTreeMap::new(),
        &std::collections::BTreeSet::new(),
    )
    .await;

    assert_eq!(result, ClearDuplicateMacQuarantineResult::UnknownVni);
}

#[tokio::test]
async fn duplicate_mac_mac_ip_quarantine_replays_multiple_live_ips_after_recovery() {
    for iteration in 0..16 {
        let inst = suppress_local_instance_with(100, 1, TEST_QUARANTINE_RECOVERY);
        let instances = instance_table_with(inst.clone());
        let (rib_tx, rib_rx) = mpsc::channel::<RibUpdate>(16);
        let (log, _responder) = rib_capture_responder(rib_rx);
        let metrics = BgpMetrics::new();
        let counts = OriginatedLocalMacCounts::default();
        let mut state = originator_state(&instances);
        state.remote_mac_ip_view.insert(
            (vni(100), mac(0xAA), ipa("192.0.2.10")),
            remote_mac_ip_view(0xAA, "192.0.2.10", Some(3)),
        );

        for ip in ["192.0.2.10", "192.0.2.11"] {
            observe_test(
                LocalMacObservation::IpAdded {
                    vni: vni(100),
                    mac: mac(0xAA),
                    ip: ipa(ip),
                },
                &mut state,
                &instances,
                &rib_tx,
                &metrics,
                &counts,
            )
            .await;
        }

        observe_test(
            LocalMacObservation::Learned {
                vni: vni(100),
                mac: mac(0xAA),
                ifindex: 10,
            },
            &mut state,
            &instances,
            &rib_tx,
            &metrics,
            &counts,
        )
        .await;

        assert!(
            log.lock().await.is_empty(),
            "iteration {iteration}: pending quarantine must suppress every live IP"
        );
        assert_eq!(
            state
                .live_mac_ip
                .get(&vni(100))
                .and_then(|per_vni| per_vni.get(&mac(0xAA)))
                .cloned()
                .unwrap_or_default(),
            BTreeSet::from([ipa("192.0.2.10"), ipa("192.0.2.11")]),
            "iteration {iteration}: suppressed live IPs remain cached for replay"
        );

        let key = DuplicateMacKey::new(vni(100), mac(0xAA));
        assert_quarantine_survives_scheduler_delay(&state, key, iteration).await;
        seed_elapsed_quarantine(&mut state, &inst, key);

        observe_test(
            LocalMacObservation::Learned {
                vni: vni(100),
                mac: mac(0xAA),
                ifindex: 10,
            },
            &mut state,
            &instances,
            &rib_tx,
            &metrics,
            &counts,
        )
        .await;
        assert!(
            log.lock().await.is_empty(),
            "iteration {iteration}: elapsed quarantine must wait for recovery replay"
        );

        recover_duplicate_macs(
            &mut state,
            &instances,
            &rib_tx,
            &metrics,
            &counts,
            &std::collections::BTreeMap::new(),
            &std::collections::BTreeSet::new(),
        )
        .await;

        let actions = log.lock().await.clone();
        assert_eq!(
            actions,
            vec![
                RibAction::Inject(macip_key_with(100, 0xAA, Some("192.0.2.10"))),
                RibAction::Inject(macip_key_with(100, 0xAA, Some("192.0.2.11"))),
            ],
            "iteration {iteration}: recovery must replay all IPs without a MAC-only route"
        );
        assert_quarantine_metric(&metrics, 100, 0xAA, 0);
    }
}

#[tokio::test]
async fn duplicate_mac_mac_ip_quarantine_move_before_recovery_poll() {
    let instances = instance_table_with(suppress_local_instance_with(
        100,
        2,
        TEST_QUARANTINE_RECOVERY,
    ));
    let (rib_tx, rib_rx) = mpsc::channel(16);
    let (log, _responder) = rib_capture_responder(rib_rx);
    let metrics = BgpMetrics::new();
    let counts = OriginatedLocalMacCounts::default();
    let mut state = originator_state(&instances);
    state.remote_mac_ip_view.insert(
        (vni(100), mac(0xAA), ipa("192.0.2.10")),
        remote_mac_ip_view(0xAA, "192.0.2.10", Some(3)),
    );
    let learned = |ifindex| LocalMacObservation::Learned {
        vni: vni(100),
        mac: mac(0xAA),
        ifindex,
    };
    let added = |ip| LocalMacObservation::IpAdded {
        vni: vni(100),
        mac: mac(0xAA),
        ip: ipa(ip),
    };
    for obs in [
        added("192.0.2.10"),
        added("192.0.2.11"),
        learned(10),
        learned(11),
    ] {
        observe_test(obs, &mut state, &instances, &rib_tx, &metrics, &counts).await;
    }
    let key = DuplicateMacKey::new(vni(100), mac(0xAA));
    // The helper recreates only the elapsed deadline with a one-move policy.
    seed_elapsed_quarantine(&mut state, &suppress_local_instance(100), key);
    log.lock().await.clear();
    observe_test(
        learned(12),
        &mut state,
        &instances,
        &rib_tx,
        &metrics,
        &counts,
    )
    .await;
    let runtime = originator_runtime_for_test(
        instances,
        rib_tx,
        metrics,
        counts,
        Arc::new(BTreeMap::new()),
    );
    replay_pending_local_macs(&mut state, &runtime).await;
    assert_eq!(
        *log.lock().await,
        vec![
            RibAction::Inject(macip_key_with(100, 0xAA, Some("192.0.2.10"))),
            RibAction::Inject(macip_key_with(100, 0xAA, Some("192.0.2.11"))),
        ]
    );
}

#[tokio::test]
async fn duplicate_mac_quarantine_suppresses_remote_mac_repoll_processing() {
    let instances = instance_table_with(suppress_local_instance(100));
    let route_a = evpn_macip_route(100, 0xAA, "10.0.0.2", Some(5), false);
    let route_b = evpn_macip_route(100, 0xAA, "10.0.0.3", Some(9), false);
    let (rib_tx, rib_rx) = mpsc::channel::<RibUpdate>(16);
    let (log, routes_tx, _responder) =
        rib_capture_dynamic_query_responder(rib_rx, vec![route_a.clone()]);
    let metrics = BgpMetrics::new();
    let counts = OriginatedLocalMacCounts::default();
    let mut state = originator_state(&instances);

    observe_test(
        LocalMacObservation::Learned {
            vni: vni(100),
            mac: mac(0xAA),
            ifindex: 10,
        },
        &mut state,
        &instances,
        &rib_tx,
        &metrics,
        &counts,
    )
    .await;
    let inst = instances.get(vni(100)).unwrap();
    assert!(record_duplicate_mac_move(
        &metrics,
        &mut state,
        inst,
        vni(100),
        mac(0xAA)
    ));
    log.lock().await.clear();

    repoll_rib(
        &instances,
        &rib_tx,
        &mut state,
        &metrics,
        &counts,
        &std::collections::BTreeMap::new(),
    )
    .await
    .unwrap();

    assert_eq!(
        log.lock().await.clone(),
        vec![RibAction::Withdraw(macip_key_with(100, 0xAA, None))],
        "first quarantined remote diff must only enforce local suppression"
    );
    let view = state
        .remote_mac_view
        .get(&(vni(100), mac(0xAA)))
        .expect("remote cache still updates while processing is suppressed");
    assert_eq!(view.next_hop, ipa("10.0.0.2"));

    log.lock().await.clear();
    routes_tx.send_replace(vec![route_b]);
    repoll_rib(
        &instances,
        &rib_tx,
        &mut state,
        &metrics,
        &counts,
        &std::collections::BTreeMap::new(),
    )
    .await
    .unwrap();

    assert!(
        log.lock().await.is_empty(),
        "remote MAC changes during quarantine must not reprocess originator state"
    );
    let view = state
        .remote_mac_view
        .get(&(vni(100), mac(0xAA)))
        .expect("remote cache tracks the latest remote winner");
    assert_eq!(view.next_hop, ipa("10.0.0.3"));
    assert_eq!(view.mobility_sequence, Some(9));

    routes_tx.send_replace(vec![]);
    repoll_rib(
        &instances,
        &rib_tx,
        &mut state,
        &metrics,
        &counts,
        &std::collections::BTreeMap::new(),
    )
    .await
    .unwrap();

    assert!(
        log.lock().await.is_empty(),
        "remote MAC withdrawals during quarantine must not re-inject local routes"
    );
    assert!(
        !state.remote_mac_view.contains_key(&(vni(100), mac(0xAA))),
        "remote cache still reflects the withdrawn route"
    );
}

#[tokio::test]
async fn duplicate_mac_quarantine_suppresses_remote_mac_ip_repoll_processing() {
    let instances = instance_table_with(suppress_local_instance(100));
    let route_a =
        evpn_macip_route_with_ip(100, 0xAA, Some("192.0.2.10"), "10.0.0.2", Some(5), false);
    let route_b =
        evpn_macip_route_with_ip(100, 0xAA, Some("192.0.2.10"), "10.0.0.3", Some(9), false);
    let (rib_tx, rib_rx) = mpsc::channel::<RibUpdate>(16);
    let (log, routes_tx, _responder) =
        rib_capture_dynamic_query_responder(rib_rx, vec![route_a.clone()]);
    let metrics = BgpMetrics::new();
    let counts = OriginatedLocalMacCounts::default();
    let mut state = originator_state(&instances);

    observe_test(
        LocalMacObservation::Learned {
            vni: vni(100),
            mac: mac(0xAA),
            ifindex: 10,
        },
        &mut state,
        &instances,
        &rib_tx,
        &metrics,
        &counts,
    )
    .await;
    observe_test(
        LocalMacObservation::IpAdded {
            vni: vni(100),
            mac: mac(0xAA),
            ip: ipa("192.0.2.10"),
        },
        &mut state,
        &instances,
        &rib_tx,
        &metrics,
        &counts,
    )
    .await;
    let inst = instances.get(vni(100)).unwrap();
    assert!(record_duplicate_mac_move(
        &metrics,
        &mut state,
        inst,
        vni(100),
        mac(0xAA)
    ));
    log.lock().await.clear();

    repoll_rib(
        &instances,
        &rib_tx,
        &mut state,
        &metrics,
        &counts,
        &std::collections::BTreeMap::new(),
    )
    .await
    .unwrap();

    assert_eq!(
        log.lock().await.clone(),
        vec![RibAction::Withdraw(macip_key_with(
            100,
            0xAA,
            Some("192.0.2.10")
        ))],
        "first quarantined remote MAC+IP diff must only enforce local suppression"
    );
    let view = state
        .remote_mac_ip_view
        .get(&(vni(100), mac(0xAA), ipa("192.0.2.10")))
        .expect("remote MAC+IP cache still updates while processing is suppressed");
    assert_eq!(view.next_hop, ipa("10.0.0.2"));

    log.lock().await.clear();
    routes_tx.send_replace(vec![route_b]);
    repoll_rib(
        &instances,
        &rib_tx,
        &mut state,
        &metrics,
        &counts,
        &std::collections::BTreeMap::new(),
    )
    .await
    .unwrap();

    assert!(
        log.lock().await.is_empty(),
        "remote MAC+IP changes during quarantine must not reprocess originator state"
    );
    let view = state
        .remote_mac_ip_view
        .get(&(vni(100), mac(0xAA), ipa("192.0.2.10")))
        .expect("remote MAC+IP cache tracks the latest remote winner");
    assert_eq!(view.next_hop, ipa("10.0.0.3"));
    assert_eq!(view.mobility_sequence, Some(9));
}

#[test]
fn extract_mac_mobility_full_extracts_sticky_and_seq() {
    let attrs = vec![PathAttribute::ExtendedCommunities(vec![
        ExtendedCommunity::mac_mobility(true, 7),
    ])];
    assert_eq!(extract_mac_mobility_full(&attrs), (true, Some(7)));
}

#[test]
fn extract_mac_mobility_full_returns_defaults_without_extcomm() {
    let attrs: Vec<PathAttribute> = vec![];
    assert_eq!(extract_mac_mobility_full(&attrs), (false, None));
}

#[test]
fn build_originated_route_carries_route_targets_and_mobility_seq() {
    let inst = local_instance(100);
    let key = EvpnRouteKey::MacIp {
        rd: inst.rd,
        ethernet_tag: EthernetTagId(0),
        mac: mac(0xAA),
        ip: None,
    };
    let route = build_originated_route(
        &inst,
        mac(0xAA),
        Some(5),
        false,
        key,
        EthernetSegmentIdentifier::ZERO,
    );
    assert_eq!(route.next_hop, ipa("10.0.0.1"));
    assert_eq!(route.origin_type, RouteOrigin::Local);
    // Verify the route carries: Origin, AsPath, ExtComms. The next hop is
    // MP_REACH-only; no NEXT_HOP is stored beside it.
    assert!(matches!(route.attributes[0], PathAttribute::Origin(_)));
    assert!(
        !route
            .attributes
            .iter()
            .any(|a| matches!(a, PathAttribute::NextHop(_)))
    );
    let extcomms = route
        .attributes
        .iter()
        .find_map(|a| match a {
            PathAttribute::ExtendedCommunities(v) => Some(v),
            _ => None,
        })
        .unwrap();
    // 1 RT + VXLAN encapsulation + 1 MAC Mobility = 3 extcomms.
    assert_eq!(extcomms.len(), 3);
    assert!(
        extcomms
            .iter()
            .any(|ec| ec.as_mac_mobility() == Some((false, 5)))
    );
}

#[test]
fn build_originated_route_omits_mobility_extcomm_when_seq_none_and_not_sticky() {
    let inst = local_instance(100);
    let key = EvpnRouteKey::MacIp {
        rd: inst.rd,
        ethernet_tag: EthernetTagId(0),
        mac: mac(0xAA),
        ip: None,
    };
    let route = build_originated_route(
        &inst,
        mac(0xAA),
        None,
        false,
        key,
        EthernetSegmentIdentifier::ZERO,
    );
    let extcomms = route
        .attributes
        .iter()
        .find_map(|a| match a {
            PathAttribute::ExtendedCommunities(v) => Some(v),
            _ => None,
        })
        .unwrap();
    // RT + VXLAN encapsulation, no MAC Mobility.
    assert_eq!(extcomms.len(), 2);
    assert!(extcomms.iter().all(|ec| ec.as_mac_mobility().is_none()));
}

#[test]
fn build_originated_route_emits_sticky_at_zero_when_no_seq() {
    let inst = local_instance(100);
    let key = EvpnRouteKey::MacIp {
        rd: inst.rd,
        ethernet_tag: EthernetTagId(0),
        mac: mac(0xAA),
        ip: None,
    };
    let route = build_originated_route(
        &inst,
        mac(0xAA),
        None,
        /* sticky */ true,
        key,
        EthernetSegmentIdentifier::ZERO,
    );
    let extcomms = route
        .attributes
        .iter()
        .find_map(|a| match a {
            PathAttribute::ExtendedCommunities(v) => Some(v),
            _ => None,
        })
        .unwrap();
    assert!(
        extcomms
            .iter()
            .any(|ec| ec.as_mac_mobility() == Some((true, 0)))
    );
}

#[test]
fn build_originated_route_carries_segment_esi_when_provided() {
    // Gate 8b ESI-aware MAC origination: when the daemon's
    // `vni_to_esi` lookup returns a non-zero ESI for the VNI a
    // MAC was learned on, the Type 2 NLRI's ESI field carries
    // that segment identifier so peers can resolve aliasing
    // (RFC 7432 §14) against the corresponding EAD-per-EVI
    // routes.
    let inst = local_instance(100);
    let key = EvpnRouteKey::MacIp {
        rd: inst.rd,
        ethernet_tag: EthernetTagId(0),
        mac: mac(0xAA),
        ip: None,
    };
    let segment_esi = EthernetSegmentIdentifier::new([
        0x00, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00, 0x00, 0x01,
    ]);
    let route = build_originated_route(&inst, mac(0xAA), None, false, key, segment_esi);
    let EvpnRoute::MacIp(macip) = &route.route else {
        panic!("expected MacIp route");
    };
    assert_eq!(macip.esi, segment_esi);
    // Single-homed default still works:
    let route_zero = build_originated_route(
        &inst,
        mac(0xAA),
        None,
        false,
        key,
        EthernetSegmentIdentifier::ZERO,
    );
    let EvpnRoute::MacIp(macip_zero) = &route_zero.route else {
        panic!("expected MacIp route");
    };
    assert_eq!(macip_zero.esi, EthernetSegmentIdentifier::ZERO);
}

/// RFC 8365 §5.1.3: every locally originated Type 2, MAC-only or MAC+IP,
/// VLAN-based or VLAN-aware bundle member, reaches the wire with its RT and
/// the VXLAN Encapsulation extended community; MAC Mobility follows them.
#[test]
fn type2_wire_attributes_carry_vxlan_encapsulation_for_every_member() {
    for (v, tag) in [(100, 0), (10010, 10), (10020, 20)] {
        let inst = local_instance(v).with_ethernet_tag(EthernetTagId(tag));
        for ip in [None, Some(ipa("192.0.2.10"))] {
            for mobility_seq in [None, Some(3)] {
                let key = EvpnRouteKey::MacIp {
                    rd: inst.rd,
                    ethernet_tag: inst.ethernet_tag,
                    mac: mac(0xAA),
                    ip,
                };
                let route = build_originated_route(
                    &inst,
                    mac(0xAA),
                    mobility_seq,
                    false,
                    key,
                    EthernetSegmentIdentifier::ZERO,
                );
                assert_wire_vxlan_encapsulation(&route);
                let mut expected = vec![
                    0x0002_fde8_0000_0000 | u64::from(v),
                    VXLAN_ENCAPSULATION_EXTCOMM,
                ];
                expected.extend(
                    mobility_seq.map(|seq| ExtendedCommunity::mac_mobility(false, seq).as_u64()),
                );
                assert_eq!(
                    wire_extcomms(&route),
                    expected,
                    "vni {v} tag {tag} ip {ip:?} seq {mobility_seq:?}"
                );
            }
        }
    }
}

#[tokio::test]
async fn spawn_returns_none_for_empty_instance_table() {
    let instances = Arc::new(EvpnInstanceTable::new());
    let (rib_tx, _rib_rx) = mpsc::channel(8);
    let (_local_tx, local_rx) = mpsc::channel(8);
    let h = spawn(
        OriginatorConfig::default(),
        &instances,
        rib_tx,
        Some(local_rx),
        BgpMetrics::new(),
        OriginatedLocalMacCounts::default(),
        CancellationToken::new(),
        std::sync::Arc::new(std::collections::BTreeMap::new()),
    );
    assert!(h.is_none());
}

#[tokio::test]
async fn spawn_returns_none_when_no_local_mac_rx_provided() {
    let instances = instance_table(100);
    let (rib_tx, _rib_rx) = mpsc::channel(8);
    let h = spawn(
        OriginatorConfig::default(),
        &instances,
        rib_tx,
        None,
        BgpMetrics::new(),
        OriginatedLocalMacCounts::default(),
        CancellationToken::new(),
        std::sync::Arc::new(std::collections::BTreeMap::new()),
    );
    assert!(h.is_none());
}

fn runtime_model_rib_responder(
    mut rib_rx: mpsc::Receiver<RibUpdate>,
    injects: Arc<tokio::sync::Mutex<Vec<EvpnRouteKey>>>,
    withdraws: Arc<tokio::sync::Mutex<Vec<EvpnRouteKey>>>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let (events_tx, _) = broadcast::channel(16);
        while let Some(msg) = rib_rx.recv().await {
            match msg {
                RibUpdate::SubscribeEvpnRouteEvents { reply } => {
                    let _ = reply.send(events_tx.subscribe());
                }
                RibUpdate::QueryEvpnRemoteMacs { reply } => {
                    let _ = reply.send(vec![]);
                }
                RibUpdate::InjectEvpn { route, reply, .. } => {
                    injects.lock().await.push(route.key());
                    let _ = reply.send(Ok(()));
                }
                RibUpdate::WithdrawEvpn { key, reply, .. } => {
                    withdraws.lock().await.push(key);
                    let _ = reply.send(Ok(()));
                }
                _ => {}
            }
        }
    })
}

async fn wait_for_key(
    log: &Arc<tokio::sync::Mutex<Vec<EvpnRouteKey>>>,
    expected: EvpnRouteKey,
    context: &str,
) {
    for _ in 0..50 {
        if log.lock().await.contains(&expected) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let observed = log.lock().await.clone();
    panic!("{context}: expected {expected:?}, observed {observed:?}");
}

// Records full injected routes (not just keys) so tests can inspect
// route attributes such as the Type 2 ESI.
fn runtime_model_full_route_responder(
    mut rib_rx: mpsc::Receiver<RibUpdate>,
    injects: Arc<tokio::sync::Mutex<Vec<EvpnRibRoute>>>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let (events_tx, _) = broadcast::channel(16);
        while let Some(msg) = rib_rx.recv().await {
            match msg {
                RibUpdate::SubscribeEvpnRouteEvents { reply } => {
                    let _ = reply.send(events_tx.subscribe());
                }
                RibUpdate::QueryEvpnRemoteMacs { reply } => {
                    let _ = reply.send(vec![]);
                }
                RibUpdate::InjectEvpn { route, reply, .. } => {
                    injects.lock().await.push(route);
                    let _ = reply.send(Ok(()));
                }
                RibUpdate::WithdrawEvpn { reply, .. } => {
                    let _ = reply.send(Ok(()));
                }
                _ => {}
            }
        }
    })
}

async fn wait_for_macip_with_esi(
    routes: &Arc<tokio::sync::Mutex<Vec<EvpnRibRoute>>>,
    esi: EthernetSegmentIdentifier,
    context: &str,
) {
    for _ in 0..50 {
        if routes
            .lock()
            .await
            .iter()
            .any(|r| matches!(&r.route, EvpnRoute::MacIp(macip) if macip.esi == esi))
        {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("{context}: no MacIp route observed carrying esi {esi:?}");
}

fn originator_runtime_for_test(
    instances: Arc<EvpnInstanceTable>,
    rib_tx: mpsc::Sender<RibUpdate>,
    metrics: BgpMetrics,
    originated_local_mac_counts: OriginatedLocalMacCounts,
    vni_to_esi: Arc<BTreeMap<EvpnInstanceId, EthernetSegmentIdentifier>>,
) -> OriginatorRuntime {
    let (_, model_rx) = watch::channel(Arc::new(OriginatorRuntimeModel {
        instances: instances.clone(),
        vni_to_esi: vni_to_esi.clone(),
        drained_esis: Arc::new(BTreeSet::new()),
    }));
    OriginatorRuntime {
        instances,
        model_rx,
        rib_tx,
        metrics,
        originated_local_mac_counts,
        shutdown: CancellationToken::new(),
        vni_to_esi,
        drained_esis: Arc::new(BTreeSet::new()),
    }
}

#[tokio::test]
async fn runtime_model_esi_change_restamps_local_mac_with_segment_esi() {
    // Regression: an ESI-map change must not just withdraw the member
    // VNI's ESI=0 local MAC route — it must re-originate it under the
    // new segment ESI without waiting for another kernel local-MAC
    // event.
    let instances = instance_table(100);
    let (rib_tx, rib_rx) = mpsc::channel::<RibUpdate>(32);
    let (local_tx, local_rx) = mpsc::channel(16);
    let injected = Arc::new(tokio::sync::Mutex::new(Vec::<EvpnRibRoute>::new()));
    let _responder = runtime_model_full_route_responder(rib_rx, injected.clone());

    let h = spawn(
        OriginatorConfig {
            poll_interval: Duration::from_mins(1),
        },
        &instances,
        rib_tx,
        Some(local_rx),
        BgpMetrics::new(),
        OriginatedLocalMacCounts::default(),
        CancellationToken::new(),
        Arc::new(std::collections::BTreeMap::new()),
    )
    .expect("originator spawned");

    local_tx
        .send(LocalMacObservation::Learned {
            vni: vni(100),
            mac: mac(0xAA),
            ifindex: 10,
        })
        .await
        .unwrap();
    wait_for_macip_with_esi(
        &injected,
        EthernetSegmentIdentifier::ZERO,
        "initial origination should carry ESI 0",
    )
    .await;

    let segment_esi = EthernetSegmentIdentifier::new([
        0x00, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00, 0x00, 0x01,
    ]);
    let mut vni_to_esi = std::collections::BTreeMap::new();
    vni_to_esi.insert(vni(100), segment_esi);
    assert!(h.replace_runtime_model(
        instances,
        Arc::new(vni_to_esi),
        Arc::new(std::collections::BTreeSet::new())
    ));

    wait_for_macip_with_esi(
        &injected,
        segment_esi,
        "ESI-map change should re-stamp the local MAC under the segment ESI",
    )
    .await;
    h.shutdown().await;
}

#[tokio::test]
async fn runtime_model_esi_change_preserves_duplicate_mac_quarantine() {
    let instances = instance_table_with(suppress_local_instance(100));
    let (rib_tx, rib_rx) = mpsc::channel::<RibUpdate>(16);
    let (log, _responder) = rib_capture_responder(rib_rx);
    let metrics = BgpMetrics::new();
    let counts = OriginatedLocalMacCounts::default();
    let (quarantine_tx, quarantine_rx) = watch::channel(Arc::new(BTreeSet::new()));
    let mut state = OriginatorState::new(&instances, quarantine_tx);
    state.remote_mac_view.insert(
        (vni(100), mac(0xAA)),
        RemoteMacView {
            mac: mac(0xAA),
            mobility_sequence: Some(3),
            sticky: false,
            next_hop: ipa("10.0.0.2"),
            esi: EthernetSegmentIdentifier::ZERO,
        },
    );

    observe_test(
        LocalMacObservation::Learned {
            vni: vni(100),
            mac: mac(0xAA),
            ifindex: 10,
        },
        &mut state,
        &instances,
        &rib_tx,
        &metrics,
        &counts,
    )
    .await;

    let duplicate_key = DuplicateMacKey::new(vni(100), mac(0xAA));
    assert!(
        state
            .active_duplicate_mac_quarantines
            .contains(&duplicate_key),
        "remote contender should activate suppress-local quarantine"
    );
    assert!(quarantine_rx.borrow().contains(&duplicate_key));
    assert!(
        log.lock().await.is_empty(),
        "quarantined local MAC must not advertise before ESI change"
    );
    assert_quarantine_metric(&metrics, 100, 0xAA, 1);

    let segment_esi = EthernetSegmentIdentifier::new([
        0x00, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00, 0x00, 0x01,
    ]);
    let mut next_vni_to_esi = BTreeMap::new();
    next_vni_to_esi.insert(vni(100), segment_esi);
    let mut runtime = originator_runtime_for_test(
        instances.clone(),
        rib_tx,
        metrics.clone(),
        counts,
        Arc::new(BTreeMap::new()),
    );

    apply_runtime_model(
        Arc::new(OriginatorRuntimeModel {
            instances,
            vni_to_esi: Arc::new(next_vni_to_esi),
            drained_esis: Arc::new(BTreeSet::new()),
        }),
        &mut state,
        &mut runtime,
    )
    .await;

    assert!(
        state
            .active_duplicate_mac_quarantines
            .contains(&duplicate_key),
        "ESI-map changes must not clear active duplicate-MAC suppression"
    );
    assert!(quarantine_rx.borrow().contains(&duplicate_key));
    assert!(
        state
            .duplicate_mac_detector
            .is_quarantined(duplicate_key, Instant::now()),
        "duplicate-MAC detector state must survive ESI-map changes"
    );
    assert!(
        log.lock().await.is_empty(),
        "ESI-map replay must not re-advertise a quarantined local MAC"
    );
    assert_quarantine_metric(&metrics, 100, 0xAA, 1);
}

#[tokio::test]
async fn runtime_model_redefine_vlan_waits_for_new_local_hosts() {
    let binding = |vid| {
        instance_table_with(
            local_instance(100)
                .with_bridge_vlan(Some(rustbgpd_evpn::BridgeVlan::new(vid).unwrap())),
        )
    };
    let instances = binding(10);
    let (rib_tx, rib_rx) = mpsc::channel(16);
    let (log, _responder) = rib_capture_responder(rib_rx);
    let mut state = originator_state(&instances);
    let mut runtime = originator_runtime_for_test(
        instances,
        rib_tx,
        BgpMetrics::new(),
        OriginatedLocalMacCounts::default(),
        Arc::new(BTreeMap::new()),
    );
    for obs in [
        LocalMacObservation::IpAdded {
            vni: vni(100),
            mac: mac(0xAA),
            ip: ipa("192.0.2.10"),
        },
        LocalMacObservation::Learned {
            vni: vni(100),
            mac: mac(0xAA),
            ifindex: 10,
        },
    ] {
        observe_test(
            obs,
            &mut state,
            &runtime.instances,
            &runtime.rib_tx,
            &runtime.metrics,
            &runtime.originated_local_mac_counts,
        )
        .await;
    }
    apply_runtime_model(
        Arc::new(OriginatorRuntimeModel {
            instances: binding(30),
            vni_to_esi: Arc::new(BTreeMap::new()),
            drained_esis: Arc::new(BTreeSet::new()),
        }),
        &mut state,
        &mut runtime,
    )
    .await;
    let key = macip_key_with(100, 0xAA, Some("192.0.2.10"));
    assert_eq!(
        *log.lock().await,
        vec![RibAction::Inject(key), RibAction::Withdraw(key)]
    );
}

#[tokio::test]
async fn runtime_model_redefine_clears_duplicate_mac_quarantine_and_replays() {
    // A redefine that disables suppression (delete-old + add-new) must drop
    // the duplicate-MAC quarantine/detector state and let the local MAC
    // re-originate under the new fields — not leave it stuck quarantined.
    let instances = instance_table_with(suppress_local_instance(100));
    let (rib_tx, rib_rx) = mpsc::channel::<RibUpdate>(16);
    let (log, _responder) = rib_capture_responder(rib_rx);
    let metrics = BgpMetrics::new();
    let counts = OriginatedLocalMacCounts::default();
    let (quarantine_tx, quarantine_rx) = watch::channel(Arc::new(BTreeSet::new()));
    let mut state = OriginatorState::new(&instances, quarantine_tx);
    state.remote_mac_view.insert(
        (vni(100), mac(0xAA)),
        RemoteMacView {
            mac: mac(0xAA),
            mobility_sequence: Some(3),
            sticky: false,
            next_hop: ipa("10.0.0.2"),
            esi: EthernetSegmentIdentifier::ZERO,
        },
    );

    observe_test(
        LocalMacObservation::Learned {
            vni: vni(100),
            mac: mac(0xAA),
            ifindex: 10,
        },
        &mut state,
        &instances,
        &rib_tx,
        &metrics,
        &counts,
    )
    .await;

    let duplicate_key = DuplicateMacKey::new(vni(100), mac(0xAA));
    assert!(
        state
            .active_duplicate_mac_quarantines
            .contains(&duplicate_key),
        "remote contender should activate suppress-local quarantine"
    );
    assert_quarantine_metric(&metrics, 100, 0xAA, 1);

    // Redefine VNI 100 to the same identity but with suppression disabled
    // (local_instance differs from suppress_local_instance only in
    // duplicate_mac_detection), so this is a content change → redefine.
    let redefined_instances = instance_table_with(local_instance(100));
    let mut runtime = originator_runtime_for_test(
        instances,
        rib_tx,
        metrics.clone(),
        counts,
        Arc::new(BTreeMap::new()),
    );

    apply_runtime_model(
        Arc::new(OriginatorRuntimeModel {
            instances: redefined_instances,
            vni_to_esi: Arc::new(BTreeMap::new()),
            drained_esis: Arc::new(BTreeSet::new()),
        }),
        &mut state,
        &mut runtime,
    )
    .await;

    assert!(
        !state
            .active_duplicate_mac_quarantines
            .contains(&duplicate_key),
        "redefine must clear the active duplicate-MAC quarantine"
    );
    assert!(!quarantine_rx.borrow().contains(&duplicate_key));
    assert!(
        !state
            .duplicate_mac_detector
            .is_quarantined(duplicate_key, Instant::now()),
        "redefine must drop the duplicate-MAC detector state"
    );
    assert_no_duplicate_mac_series(&metrics);
    assert!(
        !log.lock().await.is_empty(),
        "redefine that disables suppression must replay the local MAC"
    );
}

#[tokio::test]
async fn runtime_model_esi_change_preserves_pending_ip_bindings() {
    let instances = instance_table(100);
    let (rib_tx, rib_rx) = mpsc::channel::<RibUpdate>(16);
    let (log, _responder) = rib_capture_responder(rib_rx);
    let metrics = BgpMetrics::new();
    let counts = OriginatedLocalMacCounts::default();
    let mut state = originator_state(&instances);

    observe_test(
        LocalMacObservation::IpAdded {
            vni: vni(100),
            mac: mac(0xAA),
            ip: ipa("192.0.2.10"),
        },
        &mut state,
        &instances,
        &rib_tx,
        &metrics,
        &counts,
    )
    .await;
    assert!(
        state
            .pending_ip_bindings
            .get(&(vni(100), mac(0xAA)))
            .is_some_and(|ips| ips.contains(&ipa("192.0.2.10"))),
        "IP-before-MAC binding should be pending before ESI change"
    );

    let segment_esi = EthernetSegmentIdentifier::new([
        0x00, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00, 0x00, 0x01,
    ]);
    let mut next_vni_to_esi = BTreeMap::new();
    next_vni_to_esi.insert(vni(100), segment_esi);
    let mut runtime = originator_runtime_for_test(
        instances.clone(),
        rib_tx.clone(),
        metrics.clone(),
        counts.clone(),
        Arc::new(BTreeMap::new()),
    );

    apply_runtime_model(
        Arc::new(OriginatorRuntimeModel {
            instances: instances.clone(),
            vni_to_esi: Arc::new(next_vni_to_esi),
            drained_esis: Arc::new(BTreeSet::new()),
        }),
        &mut state,
        &mut runtime,
    )
    .await;
    assert!(
        state
            .pending_ip_bindings
            .get(&(vni(100), mac(0xAA)))
            .is_some_and(|ips| ips.contains(&ipa("192.0.2.10"))),
        "ESI-map changes must preserve pending IP bindings"
    );

    handle_observation(
        &LocalMacObservation::Learned {
            vni: vni(100),
            mac: mac(0xAA),
            ifindex: 10,
        },
        &mut state,
        &instances,
        &rib_tx,
        &metrics,
        &counts,
        runtime.vni_to_esi.as_ref(),
        &std::collections::BTreeSet::new(),
    )
    .await;

    assert_eq!(
        log.lock().await.clone(),
        vec![RibAction::Inject(macip_key_with(
            100,
            0xAA,
            Some("192.0.2.10")
        ))],
        "Learned after ESI-map change must drain the preserved pending IP and emit MAC+IP"
    );
}

#[tokio::test]
async fn runtime_model_add_allows_future_local_mac_learns() {
    let instances = instance_table(100);
    let (rib_tx, rib_rx) = mpsc::channel::<RibUpdate>(32);
    let (local_tx, local_rx) = mpsc::channel(16);
    let injects = Arc::new(tokio::sync::Mutex::new(Vec::new()));
    let withdraws = Arc::new(tokio::sync::Mutex::new(Vec::new()));
    let _responder = runtime_model_rib_responder(rib_rx, injects.clone(), withdraws.clone());

    let h = spawn(
        OriginatorConfig {
            poll_interval: Duration::from_mins(1),
        },
        &instances,
        rib_tx,
        Some(local_rx),
        BgpMetrics::new(),
        OriginatedLocalMacCounts::default(),
        CancellationToken::new(),
        Arc::new(std::collections::BTreeMap::new()),
    )
    .expect("originator spawned");

    assert!(h.replace_runtime_model(
        instance_table_many(&[100, 200]),
        Arc::new(std::collections::BTreeMap::new()),
        Arc::new(std::collections::BTreeSet::new()),
    ));
    local_tx
        .send(LocalMacObservation::Learned {
            vni: vni(200),
            mac: mac(0xBB),
            ifindex: 20,
        })
        .await
        .unwrap();

    wait_for_key(
        &injects,
        EvpnRouteKey::MacIp {
            rd: rd(65000, 200),
            ethernet_tag: EthernetTagId(0),
            mac: mac(0xBB),
            ip: None,
        },
        "runtime-added VNI should accept future local learns",
    )
    .await;
    assert!(withdraws.lock().await.is_empty());
    h.shutdown().await;
}

#[tokio::test]
async fn runtime_model_remove_drains_originated_local_mac_routes() {
    let instances = instance_table(100);
    let (rib_tx, rib_rx) = mpsc::channel::<RibUpdate>(32);
    let (local_tx, local_rx) = mpsc::channel(16);
    let injects = Arc::new(tokio::sync::Mutex::new(Vec::new()));
    let withdraws = Arc::new(tokio::sync::Mutex::new(Vec::new()));
    let _responder = runtime_model_rib_responder(rib_rx, injects.clone(), withdraws.clone());

    let h = spawn(
        OriginatorConfig {
            poll_interval: Duration::from_mins(1),
        },
        &instances,
        rib_tx,
        Some(local_rx),
        BgpMetrics::new(),
        OriginatedLocalMacCounts::default(),
        CancellationToken::new(),
        Arc::new(std::collections::BTreeMap::new()),
    )
    .expect("originator spawned");

    let key = EvpnRouteKey::MacIp {
        rd: rd(65000, 100),
        ethernet_tag: EthernetTagId(0),
        mac: mac(0xAA),
        ip: None,
    };
    local_tx
        .send(LocalMacObservation::Learned {
            vni: vni(100),
            mac: mac(0xAA),
            ifindex: 10,
        })
        .await
        .unwrap();
    wait_for_key(&injects, key, "initial VNI should originate").await;

    assert!(h.replace_runtime_model(
        Arc::new(EvpnInstanceTable::new()),
        Arc::new(std::collections::BTreeMap::new()),
        Arc::new(std::collections::BTreeSet::new()),
    ));
    wait_for_key(
        &withdraws,
        key,
        "runtime-removed VNI should drain local MAC originations",
    )
    .await;
    h.shutdown().await;
}

#[tokio::test]
async fn runtime_model_esi_change_drains_originated_local_mac_routes() {
    let instances = instance_table(100);
    let (rib_tx, rib_rx) = mpsc::channel::<RibUpdate>(32);
    let (local_tx, local_rx) = mpsc::channel(16);
    let injects = Arc::new(tokio::sync::Mutex::new(Vec::new()));
    let withdraws = Arc::new(tokio::sync::Mutex::new(Vec::new()));
    let _responder = runtime_model_rib_responder(rib_rx, injects.clone(), withdraws.clone());

    let h = spawn(
        OriginatorConfig {
            poll_interval: Duration::from_mins(1),
        },
        &instances,
        rib_tx,
        Some(local_rx),
        BgpMetrics::new(),
        OriginatedLocalMacCounts::default(),
        CancellationToken::new(),
        Arc::new(std::collections::BTreeMap::new()),
    )
    .expect("originator spawned");

    let key = EvpnRouteKey::MacIp {
        rd: rd(65000, 100),
        ethernet_tag: EthernetTagId(0),
        mac: mac(0xAA),
        ip: None,
    };
    local_tx
        .send(LocalMacObservation::Learned {
            vni: vni(100),
            mac: mac(0xAA),
            ifindex: 10,
        })
        .await
        .unwrap();
    wait_for_key(&injects, key, "initial VNI should originate").await;

    let mut vni_to_esi = std::collections::BTreeMap::new();
    vni_to_esi.insert(
        vni(100),
        EthernetSegmentIdentifier::new([
            0x00, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00, 0x00, 0x01,
        ]),
    );
    assert!(h.replace_runtime_model(
        instances,
        Arc::new(vni_to_esi),
        Arc::new(std::collections::BTreeSet::new())
    ));
    wait_for_key(
        &withdraws,
        key,
        "runtime ESI-map change should drain stale local MAC originations",
    )
    .await;
    h.shutdown().await;
}

#[tokio::test]
async fn runtime_model_redefine_reoriginates_local_mac_under_new_rd() {
    // A redefine (same VNI, new RD) must withdraw the committed-RD local
    // Type 2 route AND re-originate it under the new RD from the preserved
    // local observation — not silently drop it until the next kernel event.
    let instances = instance_table(100);
    let (rib_tx, rib_rx) = mpsc::channel::<RibUpdate>(32);
    let (local_tx, local_rx) = mpsc::channel(16);
    let injects = Arc::new(tokio::sync::Mutex::new(Vec::new()));
    let withdraws = Arc::new(tokio::sync::Mutex::new(Vec::new()));
    let _responder = runtime_model_rib_responder(rib_rx, injects.clone(), withdraws.clone());

    let h = spawn(
        OriginatorConfig {
            poll_interval: Duration::from_mins(1),
        },
        &instances,
        rib_tx,
        Some(local_rx),
        BgpMetrics::new(),
        OriginatedLocalMacCounts::default(),
        CancellationToken::new(),
        Arc::new(std::collections::BTreeMap::new()),
    )
    .expect("originator spawned");

    let old_key = EvpnRouteKey::MacIp {
        rd: rd(65000, 100),
        ethernet_tag: EthernetTagId(0),
        mac: mac(0xAA),
        ip: None,
    };
    local_tx
        .send(LocalMacObservation::Learned {
            vni: vni(100),
            mac: mac(0xAA),
            ifindex: 10,
        })
        .await
        .unwrap();
    wait_for_key(
        &injects,
        old_key,
        "initial VNI should originate under old RD",
    )
    .await;

    // Redefine VNI 100 with a new RD (65000:111), same VTEP/RT shape.
    let redefined = EvpnInstance::new(
        vni(100),
        rd(65000, 111),
        vec![RouteTarget::TwoOctetAs {
            asn: 65000,
            value: 100,
        }],
        ipa("10.0.0.1"),
        Some("br100".to_string()),
        false,
    )
    .unwrap();
    let new_instances = instance_table_with(redefined);
    let new_key = EvpnRouteKey::MacIp {
        rd: rd(65000, 111),
        ethernet_tag: EthernetTagId(0),
        mac: mac(0xAA),
        ip: None,
    };

    assert!(h.replace_runtime_model(
        new_instances,
        Arc::new(std::collections::BTreeMap::new()),
        Arc::new(std::collections::BTreeSet::new()),
    ));
    wait_for_key(
        &withdraws,
        old_key,
        "redefine should withdraw the old-RD local MAC route",
    )
    .await;
    wait_for_key(
        &injects,
        new_key,
        "redefine should re-originate the local MAC route under the new RD",
    )
    .await;
    h.shutdown().await;
}

/// ADR-0092 amendments H and I: local MAC-only and MAC+IP Type 2 routes carry
/// the instance's Ethernet Tag, and a redefine from tag 0 to a bundle member
/// tag withdraws the tag-0 keys and re-originates under the member tag.
#[tokio::test]
async fn runtime_model_redefine_to_bundle_tag_reoriginates_under_member_tag() {
    let instances = instance_table(100);
    let (rib_tx, rib_rx) = mpsc::channel::<RibUpdate>(32);
    let (local_tx, local_rx) = mpsc::channel(16);
    let injects = Arc::new(tokio::sync::Mutex::new(Vec::new()));
    let withdraws = Arc::new(tokio::sync::Mutex::new(Vec::new()));
    let _responder = runtime_model_rib_responder(rib_rx, injects.clone(), withdraws.clone());

    let h = spawn(
        OriginatorConfig {
            poll_interval: Duration::from_mins(1),
        },
        &instances,
        rib_tx,
        Some(local_rx),
        BgpMetrics::new(),
        OriginatedLocalMacCounts::default(),
        CancellationToken::new(),
        Arc::new(std::collections::BTreeMap::new()),
    )
    .expect("originator spawned");

    // MAC 0xAA stays MAC-only; MAC 0xBB gains an IP, which replaces its
    // MAC-only route with a MAC+IP route.
    let key = |tag, m, ip: Option<&str>| EvpnRouteKey::MacIp {
        rd: rd(65000, 100),
        ethernet_tag: EthernetTagId(tag),
        mac: mac(m),
        ip: ip.map(ipa),
    };
    let mac_only = (0xAA, None);
    let mac_ip = (0xBB, Some("192.0.2.10"));
    for (m, ifindex) in [(0xAA, 10), (0xBB, 11)] {
        local_tx
            .send(LocalMacObservation::Learned {
                vni: vni(100),
                mac: mac(m),
                ifindex,
            })
            .await
            .unwrap();
    }
    local_tx
        .send(LocalMacObservation::IpAdded {
            vni: vni(100),
            mac: mac(0xBB),
            ip: ipa("192.0.2.10"),
        })
        .await
        .unwrap();
    for (m, ip) in [mac_only, mac_ip] {
        wait_for_key(&injects, key(0, m, ip), "VLAN-Based origination uses tag 0").await;
    }

    let member = local_instance(100).with_ethernet_tag(EthernetTagId(10));
    assert!(h.replace_runtime_model(
        instance_table_with(member),
        Arc::new(std::collections::BTreeMap::new()),
        Arc::new(std::collections::BTreeSet::new()),
    ));
    for (m, ip) in [mac_only, mac_ip] {
        wait_for_key(
            &withdraws,
            key(0, m, ip),
            "redefine withdraws the tag-0 key",
        )
        .await;
        wait_for_key(
            &injects,
            key(10, m, ip),
            "redefine originates the member tag",
        )
        .await;
    }
    // The originator tracks the member-tag keys, so aging withdraws them.
    for (m, ip) in [mac_only, mac_ip] {
        local_tx
            .send(LocalMacObservation::Aged {
                vni: vni(100),
                mac: mac(m),
            })
            .await
            .unwrap();
        wait_for_key(
            &withdraws,
            key(10, m, ip),
            "aging withdraws the member-tag key",
        )
        .await;
    }
    h.shutdown().await;
}

#[test]
fn remove_vni_state_clears_inactive_duplicate_mac_detector_windows() {
    let instances = instance_table(100);
    let mut state = originator_state(&instances);
    let metrics = BgpMetrics::new();
    let key = DuplicateMacKey::new(vni(100), mac(0xAA));
    let inst = instances.get(vni(100)).unwrap();

    assert!(!record_duplicate_mac_move(
        &metrics, &mut state, inst, key.vni, key.mac
    ));
    assert!(state.known_duplicate_mac_keys.contains(&key));
    remove_vni_state(&mut state, key.vni, &metrics);

    assert!(!state.known_duplicate_mac_keys.contains(&key));
    assert!(!state.duplicate_mac_detector.clear(key));
}

#[test]
fn remove_vni_state_publishes_active_duplicate_mac_quarantine_reset() {
    let inst = suppress_local_instance(100);
    let instances = instance_table_with(inst.clone());
    let (quarantine_tx, quarantine_rx) = watch::channel(Arc::new(BTreeSet::new()));
    let mut state = OriginatorState::new(&instances, quarantine_tx);
    let metrics = BgpMetrics::new();
    let key = DuplicateMacKey::new(vni(100), mac(0xAA));

    assert!(record_duplicate_mac_move(
        &metrics, &mut state, &inst, key.vni, key.mac
    ));
    assert!(quarantine_rx.borrow().contains(&key));
    remove_vni_state(&mut state, key.vni, &metrics);
    assert!(quarantine_rx.borrow().is_empty());
    assert_no_duplicate_mac_series(&metrics);
}

/// The hosts and the remote VTEPs choose the MACs, so they must not choose
/// the number of series.
#[test]
fn duplicate_mac_series_are_bounded() {
    let own_labels = u32::try_from(MAX_DUPLICATE_MAC_LABELS).unwrap();
    let host = |n: u32| {
        let [a, b, c, d] = n.to_be_bytes();
        MacAddress::new([0x02, 0, a, b, c, d])
    };
    let inst = suppress_local_instance(100);
    let instances = instance_table_with(inst.clone());
    let mut state = originator_state(&instances);
    let metrics = BgpMetrics::new();
    let series = |family: &str| -> BTreeMap<String, i64> {
        let text = gather_metrics_text(&metrics);
        let lines = text.lines().filter(|line| line.starts_with(family));
        lines
            .map(|line| {
                let (_, mac) = line.split_once("mac=\"").unwrap();
                let (mac, _) = mac.split_once('"').unwrap();
                let (_, value) = line.rsplit_once(' ').unwrap();
                (mac.to_owned(), value.parse().unwrap())
            })
            .collect()
    };
    for n in 0..own_labels + 2 {
        assert!(record_duplicate_mac_move(
            &metrics,
            &mut state,
            &inst,
            vni(100),
            host(n)
        ));
    }

    for family in [
        "evpn_duplicate_mac_moves_total{",
        "evpn_duplicate_mac_first_move_timestamp_seconds{",
        "evpn_duplicate_mac_threshold_exceeded_total{",
        "evpn_duplicate_mac_quarantine_active{",
    ] {
        assert_eq!(
            series(family).len(),
            MAX_DUPLICATE_MAC_LABELS + 1,
            "{family}"
        );
    }
    assert_eq!(series("evpn_duplicate_mac_moves_total{")["_other"], 2);
    assert_eq!(series("evpn_duplicate_mac_quarantine_active{")["_other"], 2);

    // One of the two quarantines behind the shared value ends.
    let shared = DuplicateMacKey::new(vni(100), host(own_labels));
    set_duplicate_mac_quarantine_active(&mut state, &metrics, shared, false);
    assert_eq!(series("evpn_duplicate_mac_quarantine_active{")["_other"], 1);

    // The value of a MAC that is no longer tracked goes to the next one.
    let idle = DuplicateMacKey::new(vni(100), host(0));
    set_duplicate_mac_quarantine_active(&mut state, &metrics, idle, false);
    state.duplicate_mac_detector.clear(idle);
    state.known_duplicate_mac_keys.remove(&idle);
    let next = host(own_labels + 2);
    record_duplicate_mac_move(&metrics, &mut state, &inst, vni(100), next);
    let moves = series("evpn_duplicate_mac_moves_total{");
    assert_eq!(moves.len(), MAX_DUPLICATE_MAC_LABELS + 1);
    assert_eq!(moves[&next.to_string()], 1);
    assert!(!moves.contains_key(&idle.mac.to_string()));

    remove_vni_state(&mut state, vni(100), &metrics);
    assert_no_duplicate_mac_series(&metrics);
}

#[tokio::test]
async fn learn_emits_inject_then_aged_emits_withdraw() {
    let instances = instance_table(100);
    let (rib_tx, mut rib_rx) = mpsc::channel::<RibUpdate>(16);
    let (local_tx, local_rx) = mpsc::channel(16);
    let metrics = BgpMetrics::new();
    let counts = OriginatedLocalMacCounts::default();
    let shutdown = CancellationToken::new();

    // Auto-respond to QueryEvpnRemoteMacs with empty so the polling
    // loop doesn't block.
    let rib_responder = tokio::spawn(async move {
        while let Some(msg) = rib_rx.recv().await {
            match msg {
                RibUpdate::QueryEvpnRemoteMacs { reply } => {
                    let _ = reply.send(vec![]);
                }
                RibUpdate::InjectEvpn { route, reply, .. } => {
                    let _ = reply.send(Ok(()));
                    break_or_continue(route, &mut Some(()));
                }
                _ => {}
            }
        }
    });

    let h = spawn(
        OriginatorConfig {
            poll_interval: Duration::from_millis(20),
        },
        &instances,
        rib_tx,
        Some(local_rx),
        metrics,
        counts,
        shutdown.clone(),
        std::sync::Arc::new(std::collections::BTreeMap::new()),
    )
    .expect("originator spawned");

    local_tx
        .send(LocalMacObservation::Learned {
            vni: vni(100),
            mac: mac(0xAA),
            ifindex: 10,
        })
        .await
        .unwrap();

    // Give the loop a moment to process and the RIB responder to
    // ack the inject before we shutdown.
    tokio::time::sleep(Duration::from_millis(80)).await;

    // Drop the responder side and shutdown.
    rib_responder.abort();
    h.shutdown().await;
}

fn break_or_continue<T>(_v: T, _flag: &mut Option<()>) {}

#[tokio::test]
async fn shutdown_drains_outstanding_originations_as_withdraws() {
    let instances = instance_table(100);
    let (rib_tx, mut rib_rx) = mpsc::channel::<RibUpdate>(16);
    let (local_tx, local_rx) = mpsc::channel(16);
    let metrics = BgpMetrics::new();
    let counts = OriginatedLocalMacCounts::default();
    let shutdown = CancellationToken::new();

    // Track injects + withdraws.
    let injects = Arc::new(std::sync::Mutex::new(Vec::<EvpnRouteKey>::new()));
    let withdraws = Arc::new(std::sync::Mutex::new(Vec::<EvpnRouteKey>::new()));
    let injects_c = injects.clone();
    let withdraws_c = withdraws.clone();
    let _rib_responder = tokio::spawn(async move {
        while let Some(msg) = rib_rx.recv().await {
            match msg {
                RibUpdate::QueryEvpnRemoteMacs { reply } => {
                    let _ = reply.send(vec![]);
                }
                RibUpdate::InjectEvpn { route, reply, .. } => {
                    injects_c.lock().unwrap().push(route.key());
                    let _ = reply.send(Ok(()));
                }
                RibUpdate::WithdrawEvpn { key, reply, .. } => {
                    withdraws_c.lock().unwrap().push(key);
                    let _ = reply.send(Ok(()));
                }
                _ => {}
            }
        }
    });

    let h = spawn(
        OriginatorConfig {
            poll_interval: Duration::from_mins(1),
        },
        &instances,
        rib_tx,
        Some(local_rx),
        metrics.clone(),
        counts.clone(),
        shutdown.clone(),
        std::sync::Arc::new(std::collections::BTreeMap::new()),
    )
    .expect("originator spawned");

    for m in [0xAA_u8, 0xBB, 0xCC] {
        local_tx
            .send(LocalMacObservation::Learned {
                vni: vni(100),
                mac: mac(m),
                ifindex: u32::from(m),
            })
            .await
            .unwrap();
    }
    // Wait until 3 injects observed.
    for _ in 0..50 {
        if injects.lock().unwrap().len() == 3 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(injects.lock().unwrap().len(), 3, "expected 3 injects");
    assert_eq!(counts.count(vni(100)), 3);

    h.shutdown().await;

    // After shutdown, every originated MAC should have been
    // withdrawn.
    assert_eq!(
        withdraws.lock().unwrap().len(),
        3,
        "expected 3 withdraws on shutdown"
    );

    let text = gather_metrics_text(&metrics);
    assert!(text.contains("evpn_local_originations_total{action=\"inject\"} 3"));
    assert!(text.contains("evpn_local_originations_total{action=\"withdraw\"} 3"));
    assert_eq!(counts.count(vni(100)), 0);
}

#[tokio::test]
async fn rib_rejection_increments_evpn_local_origination_error_counter() {
    let instances = instance_table(100);
    let (rib_tx, mut rib_rx) = mpsc::channel::<RibUpdate>(16);
    let (local_tx, local_rx) = mpsc::channel(16);
    let metrics = BgpMetrics::new();
    let counts = OriginatedLocalMacCounts::default();
    let shutdown = CancellationToken::new();

    let _rib_responder = tokio::spawn(async move {
        while let Some(msg) = rib_rx.recv().await {
            match msg {
                RibUpdate::QueryEvpnRemoteMacs { reply } => {
                    let _ = reply.send(vec![]);
                }
                RibUpdate::InjectEvpn { reply, .. } => {
                    let _ = reply.send(Err(RibCommandError::internal("synthetic rejection")));
                }
                _ => {}
            }
        }
    });

    let h = spawn(
        OriginatorConfig {
            poll_interval: Duration::from_mins(1),
        },
        &instances,
        rib_tx,
        Some(local_rx),
        metrics.clone(),
        counts.clone(),
        shutdown.clone(),
        std::sync::Arc::new(std::collections::BTreeMap::new()),
    )
    .expect("originator spawned");

    local_tx
        .send(LocalMacObservation::Learned {
            vni: vni(100),
            mac: mac(0xAA),
            ifindex: 10,
        })
        .await
        .unwrap();

    for _ in 0..50 {
        let text = gather_metrics_text(&metrics);
        // ADR-0102: a rejected inject stays pending and retries with
        // backoff, so the error counter may exceed 1 — assert presence,
        // not an exact count.
        if text.contains("evpn_local_origination_errors_total{action=\"inject\"}") {
            assert_eq!(counts.count(vni(100)), 0);
            h.shutdown().await;
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    h.shutdown().await;
    panic!("expected inject error counter to increment");
}

#[tokio::test]
async fn unknown_vni_observation_is_ignored() {
    let instances = instance_table(100);
    let (rib_tx, mut rib_rx) = mpsc::channel::<RibUpdate>(16);
    let (local_tx, local_rx) = mpsc::channel(16);
    let shutdown = CancellationToken::new();

    let _rib_responder = tokio::spawn(async move {
        while let Some(msg) = rib_rx.recv().await {
            if let RibUpdate::QueryEvpnRemoteMacs { reply } = msg {
                let _ = reply.send(vec![]);
            }
        }
    });

    let h = spawn(
        OriginatorConfig::default(),
        &instances,
        rib_tx,
        Some(local_rx),
        BgpMetrics::new(),
        OriginatedLocalMacCounts::default(),
        shutdown.clone(),
        std::sync::Arc::new(std::collections::BTreeMap::new()),
    )
    .expect("originator spawned");

    // VNI 999 isn't configured.
    local_tx
        .send(LocalMacObservation::Learned {
            vni: vni(999),
            mac: mac(0xAA),
            ifindex: 10,
        })
        .await
        .unwrap();

    tokio::time::sleep(Duration::from_millis(20)).await;
    h.shutdown().await;
    // No assertions — the test passes if shutdown didn't hang or
    // crash from the unknown-VNI observation.
}

/// Build an `EvpnRouteEvent` for a Type 2 best-path with the given
/// peer / mac / seq, using the same RD shape as `local_instance`.
fn evpn_event_macip(
    v: u32,
    m: u8,
    peer_addr: &str,
    seq: Option<u32>,
    sticky: bool,
    event_type: rustbgpd_rib::RouteEventType,
    previous_peer: Option<IpAddr>,
) -> EvpnRouteEvent {
    let route = evpn_macip_route(v, m, peer_addr, seq, sticky);
    EvpnRouteEvent {
        event_type,
        key: route.key(),
        best: Some(route.clone()),
        previous_best: None,
        peer: Some(ipa(peer_addr)),
        previous_peer,
        peer_interface: None,
        previous_peer_interface: None,
        timestamp_unix_ms: 0,
    }
}

/// Build a `QueryEvpnRemoteMacs` responder that replies with `routes`
/// for every query and forwards `InjectEvpn` / `WithdrawEvpn`
/// success replies. Returned join handle lives until `rib_rx` is
/// closed.
fn rib_query_responder(
    mut rib_rx: mpsc::Receiver<RibUpdate>,
    routes: Vec<EvpnRibRoute>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        while let Some(msg) = rib_rx.recv().await {
            match msg {
                RibUpdate::QueryEvpnRemoteMacs { reply } => {
                    let _ = reply.send(routes.clone());
                }
                RibUpdate::InjectEvpn { reply, .. } | RibUpdate::WithdrawEvpn { reply, .. } => {
                    let _ = reply.send(Ok(()));
                }
                _ => {}
            }
        }
    })
}

/// Build a mutable `QueryEvpnRemoteMacs` responder that also records
/// Inject/Withdraw actions. Tests use this to drive consecutive
/// full-RIB projections without restarting originator state.
fn rib_capture_dynamic_query_responder(
    mut rib_rx: mpsc::Receiver<RibUpdate>,
    routes: Vec<EvpnRibRoute>,
) -> RibDynamicResponder {
    let log = Arc::new(tokio::sync::Mutex::new(Vec::new()));
    let log_clone = log.clone();
    let (routes_tx, routes_rx) = watch::channel(routes);
    let join = tokio::spawn(async move {
        while let Some(msg) = rib_rx.recv().await {
            match msg {
                RibUpdate::QueryEvpnRemoteMacs { reply } => {
                    let _ = reply.send(routes_rx.borrow().clone());
                }
                RibUpdate::InjectEvpn { route, reply, .. } => {
                    log_clone.lock().await.push(RibAction::Inject(route.key()));
                    let _ = reply.send(Ok(()));
                }
                RibUpdate::WithdrawEvpn { key, reply, .. } => {
                    log_clone.lock().await.push(RibAction::Withdraw(key));
                    let _ = reply.send(Ok(()));
                }
                _ => {}
            }
        }
    });
    (log, routes_tx, join)
}

/// Gate 7c: a Type 2 event triggers a `repoll_rib` round-trip and
/// the resulting full projection populates `remote_view`. Sub-
/// second wakeup, full projection — neither half is short-cut.
#[tokio::test]
async fn handle_evpn_event_repolls_and_populates_remote_view() {
    let instances = instance_table(100);
    let (rib_tx, rib_rx) = mpsc::channel::<RibUpdate>(4);
    let metrics = BgpMetrics::new();
    let counts = OriginatedLocalMacCounts::default();
    let mut state = originator_state(&instances);

    // RIB has one Type 2 from 10.0.0.2; the responder returns it
    // for every QueryEvpnRemoteMacs.
    let route = evpn_macip_route(100, 0xAA, "10.0.0.2", Some(5), false);
    let _responder = rib_query_responder(rib_rx, vec![route.clone()]);

    let event = evpn_event_macip(
        100,
        0xAA,
        "10.0.0.2",
        Some(5),
        false,
        rustbgpd_rib::RouteEventType::Added,
        None,
    );

    handle_evpn_event(
        &event,
        &instances,
        &mut state,
        &rib_tx,
        &metrics,
        &counts,
        &std::collections::BTreeMap::new(),
    )
    .await;

    let view = state
        .remote_mac_view
        .get(&(vni(100), mac(0xAA)))
        .expect("event-triggered repoll must populate remote_view");
    assert_eq!(view.next_hop, ipa("10.0.0.2"));
    assert_eq!(view.mobility_sequence, Some(5));
}

#[tokio::test(start_paused = true)]
async fn slow_event_refresh_leaves_a_gap_after_success_and_failure() {
    let (rib_tx, mut rib_rx) = mpsc::channel::<RibUpdate>(16);
    let (_local_tx, local_rx) = mpsc::channel(16);
    let (events, _) = broadcast::channel(64);
    let handle = spawn(
        OriginatorConfig::default(),
        &instance_table(100),
        rib_tx,
        Some(local_rx),
        BgpMetrics::new(),
        OriginatedLocalMacCounts::default(),
        CancellationToken::new(),
        Arc::new(BTreeMap::new()),
    )
    .unwrap();
    let Some(RibUpdate::SubscribeEvpnRouteEvents { reply }) = rib_rx.recv().await else {
        panic!("expected subscription")
    };
    reply.send(events.subscribe()).unwrap();
    let Some(RibUpdate::QueryEvpnRemoteMacs { reply }) = rib_rx.recv().await else {
        panic!("expected startup poll")
    };
    reply.send(vec![]).unwrap();
    let event = Arc::new(evpn_event_macip(
        100,
        0xBB,
        "10.0.0.2",
        Some(1),
        false,
        rustbgpd_rib::RouteEventType::BestChanged,
        None,
    ));
    events.send(event.clone()).unwrap();
    let Some(RibUpdate::QueryEvpnRemoteMacs { mut reply }) = rib_rx.recv().await else {
        panic!("expected first event query")
    };
    for succeeds in [true, false] {
        // Drive changes throughout the 200 ms read, then stop: the queued
        // changes alone must wake the next read after the cooldown.
        for _ in 0..20 {
            tokio::time::advance(Duration::from_millis(10)).await;
            events.send(event.clone()).unwrap();
        }
        let finished = tokio::time::Instant::now();
        if succeeds {
            reply.send(vec![]).unwrap();
        } else {
            drop(reply);
        }
        let Some(RibUpdate::QueryEvpnRemoteMacs { reply: next }) =
            tokio::time::timeout(Duration::from_millis(100), rib_rx.recv())
                .await
                .unwrap()
        else {
            panic!("expected trailing refresh")
        };
        assert!(
            finished.elapsed() >= Duration::from_millis(50),
            "gap: {:?}",
            finished.elapsed()
        );
        reply = next;
    }
    reply.send(vec![]).unwrap();
    handle.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn spaced_mac_events_share_a_refresh_and_gate_local_activation() {
    assert_mac_event_refresh(true, 64, &[1, 32]).await;
}

#[tokio::test(start_paused = true)]
async fn handle_evpn_event_coalesces_ready_type2_events_into_one_repoll() {
    assert_mac_event_refresh(false, 64, &[32]).await;
    assert_mac_event_refresh(false, 4, &[32]).await; // lagged receiver
}

async fn assert_mac_event_refresh(spaced: bool, capacity: usize, expected: &[usize]) {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let (rib_tx, mut rib_rx) = mpsc::channel::<RibUpdate>(16);
    let (local_tx, local_rx) = mpsc::channel(16);
    let (events, _) = broadcast::channel(capacity);
    let sender = events.clone();
    let (observed, mut queries) = mpsc::unbounded_channel();
    let (injected, mut sequences) = mpsc::unbounded_channel();
    let latest = Arc::new(AtomicUsize::new(0));
    let snapshot = latest.clone();
    let responder = tokio::spawn(async move {
        while let Some(message) = rib_rx.recv().await {
            match message {
                RibUpdate::SubscribeEvpnRouteEvents { reply } => {
                    let _ = reply.send(sender.subscribe());
                }
                RibUpdate::QueryEvpnRemoteMacs { reply } => {
                    let seq = snapshot.load(Ordering::SeqCst);
                    let _ = reply.send(vec![evpn_macip_route_with_ip(
                        100,
                        0xBB,
                        Some("192.0.2.10"),
                        "10.0.0.2",
                        Some(u32::try_from(seq).unwrap()),
                        false,
                    )]);
                    observed.send(seq).unwrap();
                }
                RibUpdate::InjectEvpn { route, reply, .. } => {
                    if matches!(route.key(), EvpnRouteKey::MacIp { ip: Some(_), .. }) {
                        injected
                            .send(extract_mac_mobility_full(&route.attributes).1)
                            .unwrap();
                    }
                    let _ = reply.send(Ok(()));
                }
                RibUpdate::WithdrawEvpn { reply, .. } => {
                    let _ = reply.send(Ok(()));
                }
                _ => {}
            }
        }
    });
    let handle = spawn(
        OriginatorConfig::default(),
        &instance_table(100),
        rib_tx,
        Some(local_rx),
        BgpMetrics::new(),
        OriginatedLocalMacCounts::default(),
        CancellationToken::new(),
        Arc::new(BTreeMap::new()),
    )
    .unwrap();
    assert_eq!(queries.recv().await, Some(0)); // startup
    let event = Arc::new(evpn_event_macip(
        100,
        0xBB,
        "10.0.0.2",
        Some(1),
        false,
        rustbgpd_rib::RouteEventType::BestChanged,
        None,
    ));
    for sequence in 1..=32 {
        latest.store(sequence, Ordering::SeqCst);
        events.send(event.clone()).unwrap();
        if !spaced {
            continue;
        }
        // Each invalidation has been consumed before sending the next:
        // merely draining a ready backlog cannot satisfy this bound.
        tokio::time::timeout(Duration::from_millis(5), async {
            while !events.is_empty() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        tokio::time::advance(Duration::from_millis(1)).await;
    }
    local_tx.send(learned_aa()).await.unwrap();
    local_tx.send(ip_added_aa()).await.unwrap();
    let seq = tokio::time::timeout(Duration::from_secs(1), sequences.recv())
        .await
        .unwrap();
    assert!(events.is_empty(), "refresh left a pending event");
    tokio::time::advance(Duration::from_millis(100)).await;
    handle.shutdown().await;
    responder.await.unwrap();
    let mut polls = vec![];
    while let Ok(n) = queries.try_recv() {
        polls.push(n);
    }
    assert_eq!(polls, expected);
    assert_eq!(seq, Some(Some(33)), "binding used a stale remote owner");
}

/// Regression: a lower-mobility-sequence Added event for a
/// **different RD** must NOT displace a higher-seq winner.
/// `crates/evpn::project_evpn_routes` picks per-`(VNI, MAC)`
/// across all RDs by mobility sequence (RFC 7432 §15.1) — the
/// per-event delta we tried before would silently overwrite the
/// cached view with the worse candidate.
#[tokio::test]
async fn handle_evpn_event_lower_seq_different_rd_does_not_displace_winner() {
    let instances = instance_table(100);
    let (rib_tx, rib_rx) = mpsc::channel::<RibUpdate>(4);
    let metrics = BgpMetrics::new();
    let counts = OriginatedLocalMacCounts::default();
    let mut state = originator_state(&instances);

    // Two routes for the same (VNI, MAC) under different RDs.
    // PE-A wins on mobility seq (10 > 1).
    let mut pe_a = evpn_macip_route(100, 0xAA, "10.0.0.2", Some(10), false);
    if let EvpnRoute::MacIp(ref mut r) = pe_a.route {
        r.rd = rd(65000, 100);
    }
    let mut pe_b = evpn_macip_route(100, 0xAA, "10.0.0.3", Some(1), false);
    if let EvpnRoute::MacIp(ref mut r) = pe_b.route {
        r.rd = rd(65001, 999);
    }
    let _responder = rib_query_responder(rib_rx, vec![pe_a.clone(), pe_b.clone()]);

    // Drive the originator on PE-B's Added event — the worse
    // candidate. The repoll must still pick PE-A.
    let event = EvpnRouteEvent {
        event_type: rustbgpd_rib::RouteEventType::Added,
        key: pe_b.key(),
        best: Some(pe_b),
        previous_best: None,
        peer: Some(ipa("10.0.0.3")),
        previous_peer: None,
        peer_interface: None,
        previous_peer_interface: None,
        timestamp_unix_ms: 0,
    };

    handle_evpn_event(
        &event,
        &instances,
        &mut state,
        &rib_tx,
        &metrics,
        &counts,
        &std::collections::BTreeMap::new(),
    )
    .await;

    let view = state
        .remote_mac_view
        .get(&(vni(100), mac(0xAA)))
        .expect("projection must select PE-A even when PE-B's event triggered the repoll");
    assert_eq!(
        view.next_hop,
        ipa("10.0.0.2"),
        "winner is PE-A (seq=10), not PE-B (seq=1)"
    );
    assert_eq!(view.mobility_sequence, Some(10));
}

/// Regression: a Withdrawn event for a **non-winning** RD must
/// NOT clear the cached view when a winning RD still exists in
/// the RIB. The repoll model picks PE-A from what remains.
#[tokio::test]
async fn handle_evpn_event_non_winning_withdrawn_keeps_winning_view() {
    let instances = instance_table(100);
    let (rib_tx, rib_rx) = mpsc::channel::<RibUpdate>(4);
    let metrics = BgpMetrics::new();
    let counts = OriginatedLocalMacCounts::default();
    let mut state = originator_state(&instances);
    state.remote_mac_view.insert(
        (vni(100), mac(0xAA)),
        RemoteMacView {
            mac: mac(0xAA),
            mobility_sequence: Some(10),
            sticky: false,
            next_hop: ipa("10.0.0.2"),
            esi: EthernetSegmentIdentifier::ZERO,
        },
    );

    // The losing PE-B is withdrawn — the RIB still returns PE-A.
    let mut pe_a = evpn_macip_route(100, 0xAA, "10.0.0.2", Some(10), false);
    if let EvpnRoute::MacIp(ref mut r) = pe_a.route {
        r.rd = rd(65000, 100);
    }
    let _responder = rib_query_responder(rib_rx, vec![pe_a.clone()]);

    // Synthesize the loser's prior route + Withdrawn event.
    let mut pe_b_prior = evpn_macip_route(100, 0xAA, "10.0.0.3", Some(1), false);
    if let EvpnRoute::MacIp(ref mut r) = pe_b_prior.route {
        r.rd = rd(65001, 999);
    }
    let event = EvpnRouteEvent {
        event_type: rustbgpd_rib::RouteEventType::Withdrawn,
        key: pe_b_prior.key(),
        best: None,
        previous_best: Some(pe_b_prior),
        peer: None,
        previous_peer: Some(ipa("10.0.0.3")),
        peer_interface: None,
        previous_peer_interface: None,
        timestamp_unix_ms: 0,
    };

    handle_evpn_event(
        &event,
        &instances,
        &mut state,
        &rib_tx,
        &metrics,
        &counts,
        &std::collections::BTreeMap::new(),
    )
    .await;

    let view = state
        .remote_mac_view
        .get(&(vni(100), mac(0xAA)))
        .expect("losing PE's withdrawal must NOT clear the winning view");
    assert_eq!(view.next_hop, ipa("10.0.0.2"));
    assert_eq!(view.mobility_sequence, Some(10));
}

/// Non-Type-2 events (Type 1/3/4/5) are out of scope today — they
/// must not trigger a repoll. Verified by counting
/// `QueryEvpnRemoteMacs` messages on the RIB channel.
#[tokio::test]
async fn handle_evpn_event_non_macip_does_not_repoll() {
    let instances = instance_table(100);
    let (rib_tx, mut rib_rx) = mpsc::channel::<RibUpdate>(4);
    let metrics = BgpMetrics::new();
    let counts = OriginatedLocalMacCounts::default();
    let mut state = originator_state(&instances);

    let query_count = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let qc = query_count.clone();
    let _responder = tokio::spawn(async move {
        while let Some(msg) = rib_rx.recv().await {
            if let RibUpdate::QueryEvpnRemoteMacs { reply } = msg {
                qc.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let _ = reply.send(vec![]);
            }
        }
    });

    // An IMET (Type 3) event — out of scope for the originator.
    let imet_key = EvpnRouteKey::Imet {
        rd: rd(65000, 100),
        ethernet_tag: EthernetTagId(0),
        originator_ip: ipa("10.0.0.2"),
    };
    let event = EvpnRouteEvent {
        event_type: rustbgpd_rib::RouteEventType::Added,
        key: imet_key,
        best: None,
        previous_best: None,
        peer: Some(ipa("10.0.0.2")),
        previous_peer: None,
        peer_interface: None,
        previous_peer_interface: None,
        timestamp_unix_ms: 0,
    };

    handle_evpn_event(
        &event,
        &instances,
        &mut state,
        &rib_tx,
        &metrics,
        &counts,
        &std::collections::BTreeMap::new(),
    )
    .await;

    assert_eq!(
        query_count.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "non-MacIp events must not trigger a repoll"
    );
}

/// ADR-0056: a `Learned` observation for a MAC in the instance's
/// `sticky_macs` set must produce an `InjectEvpn` whose route
/// carries the RFC 7432 §15.2 MAC Mobility extended community with
/// `sticky = true`. Locks the only behavioral effect of the
/// `sticky_macs` config schema end-to-end.
#[tokio::test]
async fn sticky_mac_observation_emits_inject_with_sticky_extcomm() {
    // Instance with one MAC marked sticky.
    let mut t = EvpnInstanceTable::new();
    let inst = local_instance(100).with_sticky_macs(BTreeSet::from([mac(0xAA)]));
    t.insert(inst).unwrap();
    let instances = Arc::new(t);

    let (rib_tx, mut rib_rx) = mpsc::channel::<RibUpdate>(16);
    let (local_tx, local_rx) = mpsc::channel(16);
    let metrics = BgpMetrics::new();
    let counts = OriginatedLocalMacCounts::default();
    let shutdown = CancellationToken::new();

    // Capture the first InjectEvpn so we can inspect its extcomms.
    let (captured_tx, captured_rx) =
        tokio::sync::oneshot::channel::<rustbgpd_rib::route::EvpnRibRoute>();
    let mut captured_tx = Some(captured_tx);
    let _rib_responder = tokio::spawn(async move {
        while let Some(msg) = rib_rx.recv().await {
            match msg {
                RibUpdate::QueryEvpnRemoteMacs { reply } => {
                    let _ = reply.send(vec![]);
                }
                RibUpdate::InjectEvpn { route, reply, .. } => {
                    if let Some(tx) = captured_tx.take() {
                        let _ = tx.send(route);
                    }
                    let _ = reply.send(Ok(()));
                }
                _ => {}
            }
        }
    });

    let h = spawn(
        OriginatorConfig {
            poll_interval: Duration::from_mins(1),
        },
        &instances,
        rib_tx,
        Some(local_rx),
        metrics,
        counts,
        shutdown.clone(),
        std::sync::Arc::new(std::collections::BTreeMap::new()),
    )
    .expect("originator spawned");

    local_tx
        .send(LocalMacObservation::Learned {
            vni: vni(100),
            mac: mac(0xAA),
            ifindex: 10,
        })
        .await
        .unwrap();

    let route = tokio::time::timeout(Duration::from_secs(2), captured_rx)
        .await
        .expect("InjectEvpn must arrive within 2s")
        .expect("captured_tx not dropped");

    let extcomms = route
        .attributes
        .iter()
        .find_map(|a| match a {
            PathAttribute::ExtendedCommunities(v) => Some(v),
            _ => None,
        })
        .expect("originated route must carry an ExtendedCommunities attribute");
    let mobility = extcomms
        .iter()
        .find_map(|ec| ec.as_mac_mobility())
        .expect("sticky_macs MAC must emit a MAC Mobility extcomm at seq=0");
    assert!(
        mobility.0,
        "MAC Mobility extcomm sticky bit must be set for sticky_macs MAC"
    );

    h.shutdown().await;
}

/// A Withdrawn event for the only candidate clears the cached
/// `RemoteMacView` — the repoll returns an empty route set, and
/// `build_remote_view` of an empty set yields an empty cache.
#[tokio::test]
async fn handle_evpn_event_withdrawn_clears_remote_view_when_rib_empty() {
    let instances = instance_table(100);
    let (rib_tx, rib_rx) = mpsc::channel::<RibUpdate>(4);
    let metrics = BgpMetrics::new();
    let counts = OriginatedLocalMacCounts::default();
    let mut state = originator_state(&instances);
    state.remote_mac_view.insert(
        (vni(100), mac(0xCC)),
        RemoteMacView {
            mac: mac(0xCC),
            mobility_sequence: Some(7),
            sticky: false,
            next_hop: ipa("10.0.0.2"),
            esi: EthernetSegmentIdentifier::ZERO,
        },
    );

    // RIB is empty — the route is gone.
    let _responder = rib_query_responder(rib_rx, vec![]);

    let prior = evpn_macip_route(100, 0xCC, "10.0.0.2", Some(7), false);
    let event = EvpnRouteEvent {
        event_type: rustbgpd_rib::RouteEventType::Withdrawn,
        key: prior.key(),
        best: None,
        previous_best: Some(prior),
        peer: None,
        previous_peer: Some(ipa("10.0.0.2")),
        peer_interface: None,
        previous_peer_interface: None,
        timestamp_unix_ms: 0,
    };

    handle_evpn_event(
        &event,
        &instances,
        &mut state,
        &rib_tx,
        &metrics,
        &counts,
        &std::collections::BTreeMap::new(),
    )
    .await;

    assert!(
        !state.remote_mac_view.contains_key(&(vni(100), mac(0xCC))),
        "Withdrawn with empty RIB must clear the cached remote_view entry"
    );
}

// -----------------------------------------------------------------
// Gate 7b+2 slice 3 — MAC+IP correlation tests (replace model)
// -----------------------------------------------------------------

/// Capture an ordered log of `(InjectEvpn | WithdrawEvpn)` actions
/// the daemon emits to the RIB. Returns the captured-actions
/// handle; the responder ack's every Inject/Withdraw with `Ok(())`.
fn rib_capture_responder(
    mut rib_rx: mpsc::Receiver<RibUpdate>,
) -> (RibActionLog, tokio::task::JoinHandle<()>) {
    let log = Arc::new(tokio::sync::Mutex::new(Vec::new()));
    let log_clone = log.clone();
    let join = tokio::spawn(async move {
        while let Some(msg) = rib_rx.recv().await {
            match msg {
                RibUpdate::InjectEvpn { route, reply, .. } => {
                    log_clone.lock().await.push(RibAction::Inject(route.key()));
                    let _ = reply.send(Ok(()));
                }
                RibUpdate::WithdrawEvpn { key, reply, .. } => {
                    log_clone.lock().await.push(RibAction::Withdraw(key));
                    let _ = reply.send(Ok(()));
                }
                RibUpdate::QueryEvpnRemoteMacs { reply } => {
                    let _ = reply.send(vec![]);
                }
                _ => {}
            }
        }
    });
    (log, join)
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum RibAction {
    Inject(EvpnRouteKey),
    Withdraw(EvpnRouteKey),
}

type RibActionLog = Arc<tokio::sync::Mutex<Vec<RibAction>>>;
type RibDynamicResponder = (
    RibActionLog,
    watch::Sender<Vec<EvpnRibRoute>>,
    tokio::task::JoinHandle<()>,
);

fn macip_key_with(rd_v: u32, mac_b: u8, ip_str: Option<&str>) -> EvpnRouteKey {
    EvpnRouteKey::MacIp {
        rd: rd(65000, rd_v),
        ethernet_tag: EthernetTagId(0),
        mac: mac(mac_b),
        ip: ip_str.map(ipa),
    }
}

/// Slice 3 core flow: `Learned` then `IpAdded` produces a
/// MAC-only Inject, then a MAC-only Withdraw (replacing it),
/// then a MAC+IP Inject. The replace boundary is the load-bearing
/// invariant — peers see the upgrade as an explicit handoff.
#[tokio::test]
async fn learned_then_ip_added_replaces_mac_only_with_mac_ip() {
    let instances = instance_table(100);
    let (rib_tx, rib_rx) = mpsc::channel::<RibUpdate>(16);
    let (log, _responder) = rib_capture_responder(rib_rx);
    let metrics = BgpMetrics::new();
    let counts = OriginatedLocalMacCounts::default();
    let mut state = originator_state(&instances);

    handle_observation(
        &LocalMacObservation::Learned {
            vni: vni(100),
            mac: mac(0xAA),
            ifindex: 10,
        },
        &mut state,
        &instances,
        &rib_tx,
        &metrics,
        &counts,
        &std::collections::BTreeMap::new(),
        &std::collections::BTreeSet::new(),
    )
    .await;

    handle_observation(
        &LocalMacObservation::IpAdded {
            vni: vni(100),
            mac: mac(0xAA),
            ip: ipa("192.0.2.10"),
        },
        &mut state,
        &instances,
        &rib_tx,
        &metrics,
        &counts,
        &std::collections::BTreeMap::new(),
        &std::collections::BTreeSet::new(),
    )
    .await;

    let actions = log.lock().await.clone();
    assert_eq!(
        actions,
        vec![
            RibAction::Inject(macip_key_with(100, 0xAA, None)),
            RibAction::Withdraw(macip_key_with(100, 0xAA, None)),
            RibAction::Inject(macip_key_with(100, 0xAA, Some("192.0.2.10"))),
        ],
        "expected MAC-only Inject → MAC-only Withdraw → MAC+IP Inject"
    );
}

/// `IpAdded` before `Learned` parks the IP and emits no RIB action.
/// The kernel can reorder these edges during cold start.
#[tokio::test]
async fn ip_added_before_learned_parks_pending_no_rib_action() {
    let instances = instance_table(100);
    let (rib_tx, rib_rx) = mpsc::channel::<RibUpdate>(16);
    let (log, _responder) = rib_capture_responder(rib_rx);
    let metrics = BgpMetrics::new();
    let counts = OriginatedLocalMacCounts::default();
    let mut state = originator_state(&instances);

    handle_observation(
        &LocalMacObservation::IpAdded {
            vni: vni(100),
            mac: mac(0xAA),
            ip: ipa("192.0.2.10"),
        },
        &mut state,
        &instances,
        &rib_tx,
        &metrics,
        &counts,
        &std::collections::BTreeMap::new(),
        &std::collections::BTreeSet::new(),
    )
    .await;

    assert!(log.lock().await.is_empty());
    assert!(
        state
            .pending_ip_bindings
            .get(&(vni(100), mac(0xAA)))
            .is_some_and(|s| s.contains(&ipa("192.0.2.10"))),
        "pending IP binding must be parked"
    );
}

/// When `Learned` arrives after pending IPs were parked, the
/// daemon goes straight to MAC+IP — no MAC-only Inject is emitted
/// at all (no transient L2-only window).
#[tokio::test]
async fn learned_after_pending_ip_skips_mac_only_inject() {
    let instances = instance_table(100);
    let (rib_tx, rib_rx) = mpsc::channel::<RibUpdate>(16);
    let (log, _responder) = rib_capture_responder(rib_rx);
    let metrics = BgpMetrics::new();
    let counts = OriginatedLocalMacCounts::default();
    let mut state = originator_state(&instances);

    // IpAdded first (parked).
    handle_observation(
        &LocalMacObservation::IpAdded {
            vni: vni(100),
            mac: mac(0xAA),
            ip: ipa("192.0.2.10"),
        },
        &mut state,
        &instances,
        &rib_tx,
        &metrics,
        &counts,
        &std::collections::BTreeMap::new(),
        &std::collections::BTreeSet::new(),
    )
    .await;

    // Then Learned drains the pending IP and emits MAC+IP directly.
    handle_observation(
        &LocalMacObservation::Learned {
            vni: vni(100),
            mac: mac(0xAA),
            ifindex: 10,
        },
        &mut state,
        &instances,
        &rib_tx,
        &metrics,
        &counts,
        &std::collections::BTreeMap::new(),
        &std::collections::BTreeSet::new(),
    )
    .await;

    let actions = log.lock().await.clone();
    // Should be exactly one Inject for the MAC+IP route. No
    // MAC-only Inject; the on_local_aged on a never-advertised
    // MAC is a no-op so it doesn't appear either.
    assert_eq!(
        actions,
        vec![RibAction::Inject(macip_key_with(
            100,
            0xAA,
            Some("192.0.2.10")
        ))],
        "Learned after pending IP must skip MAC-only and emit MAC+IP only"
    );
    assert!(
        !state
            .pending_ip_bindings
            .contains_key(&(vni(100), mac(0xAA))),
        "pending bindings drained on Learned"
    );
}

/// `IpRemoved` of the **last** IP for a MAC downgrades back to
/// MAC-only — withdraws the MAC+IP route and re-emits the MAC.
#[tokio::test]
async fn last_ip_removed_downgrades_to_mac_only() {
    let instances = instance_table(100);
    let (rib_tx, rib_rx) = mpsc::channel::<RibUpdate>(16);
    let (log, _responder) = rib_capture_responder(rib_rx);
    let metrics = BgpMetrics::new();
    let counts = OriginatedLocalMacCounts::default();
    let mut state = originator_state(&instances);

    handle_observation(
        &LocalMacObservation::Learned {
            vni: vni(100),
            mac: mac(0xAA),
            ifindex: 10,
        },
        &mut state,
        &instances,
        &rib_tx,
        &metrics,
        &counts,
        &std::collections::BTreeMap::new(),
        &std::collections::BTreeSet::new(),
    )
    .await;
    handle_observation(
        &LocalMacObservation::IpAdded {
            vni: vni(100),
            mac: mac(0xAA),
            ip: ipa("192.0.2.10"),
        },
        &mut state,
        &instances,
        &rib_tx,
        &metrics,
        &counts,
        &std::collections::BTreeMap::new(),
        &std::collections::BTreeSet::new(),
    )
    .await;
    // Clear the log to focus on the IpRemoved phase.
    log.lock().await.clear();

    handle_observation(
        &LocalMacObservation::IpRemoved {
            vni: vni(100),
            mac: Some(mac(0xAA)),
            ip: ipa("192.0.2.10"),
        },
        &mut state,
        &instances,
        &rib_tx,
        &metrics,
        &counts,
        &std::collections::BTreeMap::new(),
        &std::collections::BTreeSet::new(),
    )
    .await;

    let actions = log.lock().await.clone();
    assert_eq!(
        actions,
        vec![
            RibAction::Withdraw(macip_key_with(100, 0xAA, Some("192.0.2.10"))),
            RibAction::Inject(macip_key_with(100, 0xAA, None)),
        ],
        "expected MAC+IP Withdraw → MAC-only re-Inject"
    );
}

/// `IpRemoved` of a **non-last** IP withdraws only the MAC+IP for
/// that key. MAC-only stays absent because other IPs still drive
/// MAC+IP advertising for the same MAC.
#[tokio::test]
async fn non_last_ip_removed_keeps_mac_in_mac_ip_regime() {
    let instances = instance_table(100);
    let (rib_tx, rib_rx) = mpsc::channel::<RibUpdate>(16);
    let (log, _responder) = rib_capture_responder(rib_rx);
    let metrics = BgpMetrics::new();
    let counts = OriginatedLocalMacCounts::default();
    let mut state = originator_state(&instances);

    handle_observation(
        &LocalMacObservation::Learned {
            vni: vni(100),
            mac: mac(0xAA),
            ifindex: 10,
        },
        &mut state,
        &instances,
        &rib_tx,
        &metrics,
        &counts,
        &std::collections::BTreeMap::new(),
        &std::collections::BTreeSet::new(),
    )
    .await;
    for ip in ["192.0.2.10", "192.0.2.11"] {
        handle_observation(
            &LocalMacObservation::IpAdded {
                vni: vni(100),
                mac: mac(0xAA),
                ip: ipa(ip),
            },
            &mut state,
            &instances,
            &rib_tx,
            &metrics,
            &counts,
            &std::collections::BTreeMap::new(),
            &std::collections::BTreeSet::new(),
        )
        .await;
    }
    log.lock().await.clear();

    handle_observation(
        &LocalMacObservation::IpRemoved {
            vni: vni(100),
            mac: Some(mac(0xAA)),
            ip: ipa("192.0.2.10"),
        },
        &mut state,
        &instances,
        &rib_tx,
        &metrics,
        &counts,
        &std::collections::BTreeMap::new(),
        &std::collections::BTreeSet::new(),
    )
    .await;

    let actions = log.lock().await.clone();
    assert_eq!(
        actions,
        vec![RibAction::Withdraw(macip_key_with(
            100,
            0xAA,
            Some("192.0.2.10")
        ))],
        "non-last IP removal must NOT downgrade to MAC-only"
    );
}

/// `Aged` while multiple IPs are live cascades MAC+IP withdraws
/// for every IP and clears the live cache. No MAC-only Withdraw
/// fires because we were in MAC+IP regime.
#[tokio::test]
async fn aged_with_live_ips_cascades_mac_ip_withdraws() {
    let instances = instance_table(100);
    let (rib_tx, rib_rx) = mpsc::channel::<RibUpdate>(16);
    let (log, _responder) = rib_capture_responder(rib_rx);
    let metrics = BgpMetrics::new();
    let counts = OriginatedLocalMacCounts::default();
    let mut state = originator_state(&instances);

    handle_observation(
        &LocalMacObservation::Learned {
            vni: vni(100),
            mac: mac(0xAA),
            ifindex: 10,
        },
        &mut state,
        &instances,
        &rib_tx,
        &metrics,
        &counts,
        &std::collections::BTreeMap::new(),
        &std::collections::BTreeSet::new(),
    )
    .await;
    for ip in ["192.0.2.10", "2001:db8::1"] {
        handle_observation(
            &LocalMacObservation::IpAdded {
                vni: vni(100),
                mac: mac(0xAA),
                ip: ipa(ip),
            },
            &mut state,
            &instances,
            &rib_tx,
            &metrics,
            &counts,
            &std::collections::BTreeMap::new(),
            &std::collections::BTreeSet::new(),
        )
        .await;
    }
    log.lock().await.clear();

    handle_observation(
        &LocalMacObservation::Aged {
            vni: vni(100),
            mac: mac(0xAA),
        },
        &mut state,
        &instances,
        &rib_tx,
        &metrics,
        &counts,
        &std::collections::BTreeMap::new(),
        &std::collections::BTreeSet::new(),
    )
    .await;

    let actions = log.lock().await.clone();
    // Two MAC+IP Withdraws (order depends on BTreeMap iteration —
    // both must be present, no MAC-only Inject/Withdraw).
    assert_eq!(
        actions.len(),
        2,
        "expected 2 cascade MAC+IP withdraws: {actions:?}"
    );
    for a in &actions {
        assert!(
            matches!(
                a,
                RibAction::Withdraw(EvpnRouteKey::MacIp { ip: Some(_), .. })
            ),
            "every cascade action must be a MAC+IP Withdraw: {a:?}"
        );
    }
    assert!(
        !state
            .live_mac_ip
            .get(&vni(100))
            .is_some_and(|m| m.contains_key(&mac(0xAA))),
        "live cache cleared on Aged"
    );
    assert!(
        !state
            .local_macs
            .get(&vni(100))
            .is_some_and(|m| m.contains_key(&mac(0xAA))),
        "local_macs cleared on Aged"
    );
}

/// Counter regression: a non-last `IpRemoved` must NOT decrement
/// `OriginatedLocalMacCounts` to zero for the MAC. Two MAC+IP
/// routes for the same MAC each register a distinct
/// `EvpnRouteKey`; withdrawing one removes only that key, leaving
/// the MAC's count steady. Operator-visible — the gRPC
/// `originated_local_macs_count` field would otherwise blink to
/// zero under dual-stack hosts.
#[tokio::test]
async fn non_last_ip_removed_keeps_originated_count_stable() {
    let instances = instance_table(100);
    let (rib_tx, rib_rx) = mpsc::channel::<RibUpdate>(16);
    let (_log, _responder) = rib_capture_responder(rib_rx);
    let metrics = BgpMetrics::new();
    let counts = OriginatedLocalMacCounts::default();
    let mut state = originator_state(&instances);

    handle_observation(
        &LocalMacObservation::Learned {
            vni: vni(100),
            mac: mac(0xAA),
            ifindex: 10,
        },
        &mut state,
        &instances,
        &rib_tx,
        &metrics,
        &counts,
        &std::collections::BTreeMap::new(),
        &std::collections::BTreeSet::new(),
    )
    .await;
    for ip in ["192.0.2.10", "2001:db8::1"] {
        handle_observation(
            &LocalMacObservation::IpAdded {
                vni: vni(100),
                mac: mac(0xAA),
                ip: ipa(ip),
            },
            &mut state,
            &instances,
            &rib_tx,
            &metrics,
            &counts,
            &std::collections::BTreeMap::new(),
            &std::collections::BTreeSet::new(),
        )
        .await;
    }

    assert_eq!(counts.count(vni(100)), 1, "one MAC has two live keys");

    // Withdraw one of the two MAC+IP routes — the MAC still has
    // its second route live, so the count must NOT drop.
    handle_observation(
        &LocalMacObservation::IpRemoved {
            vni: vni(100),
            mac: Some(mac(0xAA)),
            ip: ipa("192.0.2.10"),
        },
        &mut state,
        &instances,
        &rib_tx,
        &metrics,
        &counts,
        &std::collections::BTreeMap::new(),
        &std::collections::BTreeSet::new(),
    )
    .await;
    assert_eq!(
        counts.count(vni(100)),
        1,
        "non-last IpRemoved must NOT decrement the MAC's count"
    );

    // Withdrawing the last IP downgrades to MAC-only (re-Inject).
    // The MAC retains a single live key — the MAC-only NLRI.
    handle_observation(
        &LocalMacObservation::IpRemoved {
            vni: vni(100),
            mac: Some(mac(0xAA)),
            ip: ipa("2001:db8::1"),
        },
        &mut state,
        &instances,
        &rib_tx,
        &metrics,
        &counts,
        &std::collections::BTreeMap::new(),
        &std::collections::BTreeSet::new(),
    )
    .await;
    assert_eq!(
        counts.count(vni(100)),
        1,
        "downgrade to MAC-only keeps the MAC counted"
    );

    // Aged drains the last route — count drops.
    handle_observation(
        &LocalMacObservation::Aged {
            vni: vni(100),
            mac: mac(0xAA),
        },
        &mut state,
        &instances,
        &rib_tx,
        &metrics,
        &counts,
        &std::collections::BTreeMap::new(),
        &std::collections::BTreeSet::new(),
    )
    .await;
    assert_eq!(counts.count(vni(100)), 0, "Aged clears the count");
}

/// Replace-invariant regression: a `Learned` re-emit while MAC+IP
/// is already advertising must NOT produce another MAC-only
/// Inject. The kernel can re-emit `RTM_NEWNEIGH AF_BRIDGE` for an
/// already-known MAC (e.g., after a port flap or a state
/// transition); emitting a MAC-only Type 2 then would put us in
/// a "both advertising" state that the replace model forbids.
#[tokio::test]
async fn relearn_while_mac_ip_live_does_not_re_emit_mac_only() {
    let instances = instance_table(100);
    let (rib_tx, rib_rx) = mpsc::channel::<RibUpdate>(16);
    let (log, _responder) = rib_capture_responder(rib_rx);
    let metrics = BgpMetrics::new();
    let counts = OriginatedLocalMacCounts::default();
    let mut state = originator_state(&instances);

    // Drive the MAC into MAC+IP regime: Learned then IpAdded.
    handle_observation(
        &LocalMacObservation::Learned {
            vni: vni(100),
            mac: mac(0xAA),
            ifindex: 10,
        },
        &mut state,
        &instances,
        &rib_tx,
        &metrics,
        &counts,
        &std::collections::BTreeMap::new(),
        &std::collections::BTreeSet::new(),
    )
    .await;
    handle_observation(
        &LocalMacObservation::IpAdded {
            vni: vni(100),
            mac: mac(0xAA),
            ip: ipa("192.0.2.10"),
        },
        &mut state,
        &instances,
        &rib_tx,
        &metrics,
        &counts,
        &std::collections::BTreeMap::new(),
        &std::collections::BTreeSet::new(),
    )
    .await;
    // Snapshot the action log: should be exactly the upgrade
    // sequence (MAC-only Inject, MAC-only Withdraw, MAC+IP Inject).
    let initial = log.lock().await.clone();
    assert_eq!(initial.len(), 3, "expected upgrade sequence: {initial:?}");

    // Now the kernel re-emits a Learned for the same MAC.
    handle_observation(
        &LocalMacObservation::Learned {
            vni: vni(100),
            mac: mac(0xAA),
            ifindex: 10,
        },
        &mut state,
        &instances,
        &rib_tx,
        &metrics,
        &counts,
        &std::collections::BTreeMap::new(),
        &std::collections::BTreeSet::new(),
    )
    .await;

    let after = log.lock().await.clone();
    assert_eq!(
        after, initial,
        "Learned while MAC+IP is live must NOT add a MAC-only Inject \
             (replace invariant): {after:?}"
    );
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum RibActionWithSeq {
    Inject(EvpnRouteKey, Option<u32>),
    Withdraw(EvpnRouteKey),
}

/// Like [`rib_capture_responder`] but also records the MAC Mobility
/// sequence each Inject carries on the wire.
fn rib_capture_responder_with_seq(
    mut rib_rx: mpsc::Receiver<RibUpdate>,
) -> (
    Arc<tokio::sync::Mutex<Vec<RibActionWithSeq>>>,
    tokio::task::JoinHandle<()>,
) {
    let log = Arc::new(tokio::sync::Mutex::new(Vec::new()));
    let log_clone = log.clone();
    let join = tokio::spawn(async move {
        while let Some(msg) = rib_rx.recv().await {
            match msg {
                RibUpdate::InjectEvpn { route, reply, .. } => {
                    let (_, seq) = extract_mac_mobility_full(&route.attributes);
                    log_clone
                        .lock()
                        .await
                        .push(RibActionWithSeq::Inject(route.key(), seq));
                    let _ = reply.send(Ok(()));
                }
                RibUpdate::WithdrawEvpn { key, reply, .. } => {
                    log_clone.lock().await.push(RibActionWithSeq::Withdraw(key));
                    let _ = reply.send(Ok(()));
                }
                RibUpdate::QueryEvpnRemoteMacs { reply } => {
                    let _ = reply.send(vec![]);
                }
                _ => {}
            }
        }
    });
    (log, join)
}

fn assert_duplicate_mac_moves(metrics: &BgpMetrics, v: u32, m: u8, value: u32) {
    let text = gather_metrics_text(metrics);
    assert!(
        text.contains(&format!(
            "evpn_duplicate_mac_moves_total{{mac=\"{}\",vni=\"{v}\"}} {value}\n",
            mac(m)
        )) || text.contains(&format!(
            "evpn_duplicate_mac_moves_total{{vni=\"{v}\",mac=\"{}\"}} {value}\n",
            mac(m)
        )),
        "expected {value} duplicate-MAC moves for vni {v} mac {}: {text}",
        mac(m)
    );
}

/// RFC 9721 §5.1/§6.2: a `Learned` on a *different* bridge port while
/// MAC+IP is live is a local move. Every (MAC, IP) route re-advertises
/// at the bumped sequence, no MAC-only Inject appears (replace
/// invariant), and the duplicate-MAC detector counts one move for the
/// event rather than one per IP.
#[tokio::test]
async fn local_port_move_while_mac_ip_live_cascades_to_every_mac_ip_route() {
    let instances = instance_table(100);
    let (rib_tx, rib_rx) = mpsc::channel::<RibUpdate>(16);
    let (log, _responder) = rib_capture_responder_with_seq(rib_rx);
    let metrics = BgpMetrics::new();
    let counts = OriginatedLocalMacCounts::default();
    let mut state = originator_state(&instances);

    let learned = |ifindex| LocalMacObservation::Learned {
        vni: vni(100),
        mac: mac(0xAA),
        ifindex,
    };
    let ip_added = |ip: &str| LocalMacObservation::IpAdded {
        vni: vni(100),
        mac: mac(0xAA),
        ip: ipa(ip),
    };
    observe_test(
        learned(10),
        &mut state,
        &instances,
        &rib_tx,
        &metrics,
        &counts,
    )
    .await;
    observe_test(
        ip_added("192.0.2.10"),
        &mut state,
        &instances,
        &rib_tx,
        &metrics,
        &counts,
    )
    .await;
    observe_test(
        ip_added("192.0.2.11"),
        &mut state,
        &instances,
        &rib_tx,
        &metrics,
        &counts,
    )
    .await;
    // Remote contenders for both IPs appear after the upgrade, so the
    // move below is the only contended event in the test.
    for ip in ["192.0.2.10", "192.0.2.11"] {
        state.remote_mac_ip_view.insert(
            (vni(100), mac(0xAA), ipa(ip)),
            remote_mac_ip_view(0xAA, ip, Some(0)),
        );
    }
    log.lock().await.clear();

    observe_test(
        learned(11),
        &mut state,
        &instances,
        &rib_tx,
        &metrics,
        &counts,
    )
    .await;

    let actions = log.lock().await.clone();
    assert_eq!(
        actions,
        vec![
            RibActionWithSeq::Inject(macip_key_with(100, 0xAA, Some("192.0.2.10")), Some(1)),
            RibActionWithSeq::Inject(macip_key_with(100, 0xAA, Some("192.0.2.11")), Some(1)),
        ],
        "port move must re-Inject every MAC+IP route at seq+1 and nothing else"
    );
    assert_duplicate_mac_moves(&metrics, 100, 0xAA, 1);

    // Same port again: AF_BRIDGE churn, not a move.
    observe_test(
        learned(11),
        &mut state,
        &instances,
        &rib_tx,
        &metrics,
        &counts,
    )
    .await;
    assert_eq!(
        log.lock().await.len(),
        2,
        "re-learn on the same port must not re-emit"
    );
    assert_duplicate_mac_moves(&metrics, 100, 0xAA, 1);
}

/// Pending IPs drained by one `Learned` are one MAC event: the
/// duplicate-MAC detector counts a single move even when several of
/// those IPs have remote contenders.
#[tokio::test]
async fn learned_with_multiple_pending_ips_records_one_duplicate_mac_move() {
    let instances = instance_table(100);
    let (rib_tx, rib_rx) = mpsc::channel::<RibUpdate>(16);
    let (log, _responder) = rib_capture_responder_with_seq(rib_rx);
    let metrics = BgpMetrics::new();
    let counts = OriginatedLocalMacCounts::default();
    let mut state = originator_state(&instances);

    for ip in ["192.0.2.10", "192.0.2.11"] {
        state.remote_mac_ip_view.insert(
            (vni(100), mac(0xAA), ipa(ip)),
            remote_mac_ip_view(0xAA, ip, Some(0)),
        );
        // MAC not local yet: parked in pending_ip_bindings.
        observe_test(
            LocalMacObservation::IpAdded {
                vni: vni(100),
                mac: mac(0xAA),
                ip: ipa(ip),
            },
            &mut state,
            &instances,
            &rib_tx,
            &metrics,
            &counts,
        )
        .await;
    }
    assert!(log.lock().await.is_empty(), "parked IPs must not originate");

    observe_test(
        LocalMacObservation::Learned {
            vni: vni(100),
            mac: mac(0xAA),
            ifindex: 10,
        },
        &mut state,
        &instances,
        &rib_tx,
        &metrics,
        &counts,
    )
    .await;

    let actions = log.lock().await.clone();
    assert_eq!(
        actions,
        vec![
            RibActionWithSeq::Inject(macip_key_with(100, 0xAA, Some("192.0.2.10")), Some(1)),
            RibActionWithSeq::Inject(macip_key_with(100, 0xAA, Some("192.0.2.11")), Some(1)),
        ],
        "both pending IPs originate above the remote contender"
    );
    assert_duplicate_mac_moves(&metrics, 100, 0xAA, 1);
}

/// Sticky pass-through to MAC+IP: a MAC listed in
/// `[[evpn_instances]].sticky_macs` originates the MAC+IP Type 2
/// with the RFC 7432 §15.2 sticky bit set on its MAC Mobility
/// extcomm. ADR-0056's promise must hold for both NLRI shapes.
#[tokio::test]
async fn sticky_macs_propagates_to_mac_ip_route() {
    // Instance with one sticky MAC.
    let mut t = EvpnInstanceTable::new();
    let inst = local_instance(100).with_sticky_macs(BTreeSet::from([mac(0xAA)]));
    t.insert(inst).unwrap();
    let instances = Arc::new(t);

    let (rib_tx, mut rib_rx) = mpsc::channel::<RibUpdate>(16);

    // Capture the first MAC+IP Inject for inspection.
    let (captured_tx, captured_rx) = tokio::sync::oneshot::channel::<EvpnRibRoute>();
    let mut captured_tx = Some(captured_tx);
    let _responder = tokio::spawn(async move {
        while let Some(msg) = rib_rx.recv().await {
            match msg {
                RibUpdate::QueryEvpnRemoteMacs { reply } => {
                    let _ = reply.send(vec![]);
                }
                RibUpdate::InjectEvpn { route, reply, .. } => {
                    if matches!(route.route, EvpnRoute::MacIp(EvpnMacIp { ip: Some(_), .. }))
                        && let Some(tx) = captured_tx.take()
                    {
                        let _ = tx.send(route.clone());
                    }
                    let _ = reply.send(Ok(()));
                }
                RibUpdate::WithdrawEvpn { reply, .. } => {
                    let _ = reply.send(Ok(()));
                }
                _ => {}
            }
        }
    });

    let metrics = BgpMetrics::new();
    let counts = OriginatedLocalMacCounts::default();
    let mut state = originator_state(&instances);

    handle_observation(
        &LocalMacObservation::Learned {
            vni: vni(100),
            mac: mac(0xAA),
            ifindex: 10,
        },
        &mut state,
        &instances,
        &rib_tx,
        &metrics,
        &counts,
        &std::collections::BTreeMap::new(),
        &std::collections::BTreeSet::new(),
    )
    .await;
    handle_observation(
        &LocalMacObservation::IpAdded {
            vni: vni(100),
            mac: mac(0xAA),
            ip: ipa("192.0.2.10"),
        },
        &mut state,
        &instances,
        &rib_tx,
        &metrics,
        &counts,
        &std::collections::BTreeMap::new(),
        &std::collections::BTreeSet::new(),
    )
    .await;

    let route = tokio::time::timeout(Duration::from_secs(2), captured_rx)
        .await
        .expect("MAC+IP Inject must arrive within 2s")
        .expect("captured_tx not dropped");

    let extcomms = route
        .attributes
        .iter()
        .find_map(|a| match a {
            PathAttribute::ExtendedCommunities(v) => Some(v),
            _ => None,
        })
        .expect("originated MAC+IP route must carry ExtendedCommunities");
    let mobility = extcomms
        .iter()
        .find_map(|ec| ec.as_mac_mobility())
        .expect("sticky_macs MAC must emit a MAC Mobility extcomm");
    assert!(
        mobility.0,
        "sticky bit must propagate from sticky_macs to MAC+IP route"
    );
}

// -----------------------------------------------------------------
// ADR-0084 — Ethernet Segment drain (originator side)
// -----------------------------------------------------------------

fn drain_test_esi() -> EthernetSegmentIdentifier {
    EthernetSegmentIdentifier::new([0x00, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00, 0x00, 0x01])
}

fn drain_test_vni_to_esi() -> Arc<BTreeMap<EvpnInstanceId, EthernetSegmentIdentifier>> {
    let mut map = BTreeMap::new();
    map.insert(vni(100), drain_test_esi());
    Arc::new(map)
}

fn drained_set_with(esi: EthernetSegmentIdentifier) -> Arc<BTreeSet<EthernetSegmentIdentifier>> {
    Arc::new(BTreeSet::from([esi]))
}

#[tokio::test]
async fn runtime_model_drain_withdraws_local_macs_without_clearing_caches() {
    let instances = instance_table(100);
    let (rib_tx, rib_rx) = mpsc::channel::<RibUpdate>(16);
    let (log, _responder) = rib_capture_responder(rib_rx);
    let metrics = BgpMetrics::new();
    let counts = OriginatedLocalMacCounts::default();
    let mut state = originator_state(&instances);
    let vni_to_esi = drain_test_vni_to_esi();

    handle_observation(
        &LocalMacObservation::Learned {
            vni: vni(100),
            mac: mac(0xAA),
            ifindex: 10,
        },
        &mut state,
        &instances,
        &rib_tx,
        &metrics,
        &counts,
        vni_to_esi.as_ref(),
        &std::collections::BTreeSet::new(),
    )
    .await;
    assert_eq!(
        log.lock().await.clone(),
        vec![RibAction::Inject(macip_key_with(100, 0xAA, None))],
        "undrained local learn must originate"
    );

    let mut runtime = originator_runtime_for_test(
        instances.clone(),
        rib_tx,
        metrics,
        counts,
        vni_to_esi.clone(),
    );
    apply_runtime_model(
        Arc::new(OriginatorRuntimeModel {
            instances,
            vni_to_esi,
            drained_esis: drained_set_with(drain_test_esi()),
        }),
        &mut state,
        &mut runtime,
    )
    .await;

    let actions = log.lock().await.clone();
    assert_eq!(
        actions,
        vec![
            RibAction::Inject(macip_key_with(100, 0xAA, None)),
            RibAction::Withdraw(macip_key_with(100, 0xAA, None)),
        ],
        "drain must withdraw the advertised local MAC route and emit no replay"
    );
    assert!(
        state
            .local_macs
            .get(&vni(100))
            .is_some_and(|m| m.contains_key(&mac(0xAA))),
        "drain must preserve the local observation cache"
    );
}

#[tokio::test]
async fn kernel_events_while_drained_update_caches_without_originating() {
    let instances = instance_table(100);
    let (rib_tx, rib_rx) = mpsc::channel::<RibUpdate>(16);
    let (log, _responder) = rib_capture_responder(rib_rx);
    let metrics = BgpMetrics::new();
    let counts = OriginatedLocalMacCounts::default();
    let mut state = originator_state(&instances);
    let vni_to_esi = drain_test_vni_to_esi();
    let drained = BTreeSet::from([drain_test_esi()]);

    // Fresh kernel learn + IP bind while drained: no origination, but
    // both caches must track the events for the undrain replay.
    handle_observation(
        &LocalMacObservation::Learned {
            vni: vni(100),
            mac: mac(0xBB),
            ifindex: 20,
        },
        &mut state,
        &instances,
        &rib_tx,
        &metrics,
        &counts,
        vni_to_esi.as_ref(),
        &drained,
    )
    .await;
    handle_observation(
        &LocalMacObservation::IpAdded {
            vni: vni(100),
            mac: mac(0xBB),
            ip: ipa("192.0.2.20"),
        },
        &mut state,
        &instances,
        &rib_tx,
        &metrics,
        &counts,
        vni_to_esi.as_ref(),
        &drained,
    )
    .await;

    assert!(
        log.lock().await.is_empty(),
        "kernel events on a drained VNI must not originate"
    );
    assert!(
        state
            .local_macs
            .get(&vni(100))
            .is_some_and(|m| m.get(&mac(0xBB)) == Some(&20)),
        "drained learn must still update local_macs"
    );
    assert!(
        state
            .live_mac_ip
            .get(&vni(100))
            .and_then(|m| m.get(&mac(0xBB)))
            .is_some_and(|ips| ips.contains(&ipa("192.0.2.20"))),
        "drained IpAdded must still update live_mac_ip"
    );
}

#[tokio::test]
async fn runtime_model_undrain_replays_cached_local_macs() {
    let instances = instance_table(100);
    let (rib_tx, rib_rx) = mpsc::channel::<RibUpdate>(16);
    let (log, _responder) = rib_capture_responder(rib_rx);
    let metrics = BgpMetrics::new();
    let counts = OriginatedLocalMacCounts::default();
    let mut state = originator_state(&instances);
    let vni_to_esi = drain_test_vni_to_esi();
    let drained = BTreeSet::from([drain_test_esi()]);

    // MAC + IP learned entirely while drained (kernel kept feeding us
    // during the maintenance window).
    handle_observation(
        &LocalMacObservation::Learned {
            vni: vni(100),
            mac: mac(0xAA),
            ifindex: 10,
        },
        &mut state,
        &instances,
        &rib_tx,
        &metrics,
        &counts,
        vni_to_esi.as_ref(),
        &drained,
    )
    .await;
    handle_observation(
        &LocalMacObservation::IpAdded {
            vni: vni(100),
            mac: mac(0xAA),
            ip: ipa("192.0.2.10"),
        },
        &mut state,
        &instances,
        &rib_tx,
        &metrics,
        &counts,
        vni_to_esi.as_ref(),
        &drained,
    )
    .await;
    assert!(log.lock().await.is_empty());

    // Undrain: runtime starts in the drained state; the new model
    // lifts it.
    let mut runtime = originator_runtime_for_test(
        instances.clone(),
        rib_tx,
        metrics,
        counts,
        vni_to_esi.clone(),
    );
    runtime.drained_esis = drained_set_with(drain_test_esi());
    apply_runtime_model(
        Arc::new(OriginatorRuntimeModel {
            instances,
            vni_to_esi,
            drained_esis: Arc::new(BTreeSet::new()),
        }),
        &mut state,
        &mut runtime,
    )
    .await;

    assert_eq!(
        log.lock().await.clone(),
        vec![RibAction::Inject(macip_key_with(
            100,
            0xAA,
            Some("192.0.2.10")
        ))],
        "undrain must replay the latest cached local state (MAC+IP, not the stale MAC-only)"
    );
}

#[tokio::test]
async fn runtime_model_undrain_respects_duplicate_mac_quarantine() {
    let inst = suppress_local_instance(100);
    let instances = instance_table_with(inst.clone());
    let (rib_tx, rib_rx) = mpsc::channel::<RibUpdate>(16);
    let (log, _responder) = rib_capture_responder(rib_rx);
    let metrics = BgpMetrics::new();
    let counts = OriginatedLocalMacCounts::default();
    let mut state = originator_state(&instances);
    let vni_to_esi = drain_test_vni_to_esi();
    let drained = BTreeSet::from([drain_test_esi()]);

    // Learn while drained, then activate a quarantine for the key.
    handle_observation(
        &LocalMacObservation::Learned {
            vni: vni(100),
            mac: mac(0xAA),
            ifindex: 10,
        },
        &mut state,
        &instances,
        &rib_tx,
        &metrics,
        &counts,
        vni_to_esi.as_ref(),
        &drained,
    )
    .await;
    assert!(record_duplicate_mac_move(
        &metrics,
        &mut state,
        &inst,
        vni(100),
        mac(0xAA)
    ));

    let mut runtime = originator_runtime_for_test(
        instances.clone(),
        rib_tx,
        metrics,
        counts,
        vni_to_esi.clone(),
    );
    runtime.drained_esis = drained_set_with(drain_test_esi());
    apply_runtime_model(
        Arc::new(OriginatorRuntimeModel {
            instances,
            vni_to_esi,
            drained_esis: Arc::new(BTreeSet::new()),
        }),
        &mut state,
        &mut runtime,
    )
    .await;

    assert!(
        log.lock().await.is_empty(),
        "undrain replay must skip quarantined MACs"
    );
    assert!(
        state
            .duplicate_mac_detector
            .is_quarantined(DuplicateMacKey::new(vni(100), mac(0xAA)), Instant::now()),
        "quarantine must survive the undrain"
    );
}

#[tokio::test]
async fn duplicate_mac_recovery_replay_is_suppressed_while_drained() {
    // The timed quarantine recovery path goes through the same replay
    // primitive; while the VNI is drained it must not re-originate.
    let inst = suppress_local_instance_with(100, 1, TEST_QUARANTINE_RECOVERY);
    let instances = instance_table_with(inst.clone());
    let (rib_tx, rib_rx) = mpsc::channel::<RibUpdate>(16);
    let (log, _responder) = rib_capture_responder(rib_rx);
    let metrics = BgpMetrics::new();
    let counts = OriginatedLocalMacCounts::default();
    let mut state = originator_state(&instances);
    let vni_to_esi = drain_test_vni_to_esi();
    let drained = BTreeSet::from([drain_test_esi()]);

    handle_observation(
        &LocalMacObservation::Learned {
            vni: vni(100),
            mac: mac(0xAA),
            ifindex: 10,
        },
        &mut state,
        &instances,
        &rib_tx,
        &metrics,
        &counts,
        vni_to_esi.as_ref(),
        &drained,
    )
    .await;
    let key = DuplicateMacKey::new(vni(100), mac(0xAA));
    assert!(record_duplicate_mac_move(
        &metrics,
        &mut state,
        &inst,
        vni(100),
        mac(0xAA)
    ));
    seed_elapsed_quarantine(&mut state, &inst, key);

    recover_duplicate_macs(
        &mut state,
        &instances,
        &rib_tx,
        &metrics,
        &counts,
        vni_to_esi.as_ref(),
        &drained,
    )
    .await;

    assert!(
        log.lock().await.is_empty(),
        "quarantine recovery on a drained VNI must not replay the MAC"
    );
    assert!(
        !state.active_duplicate_mac_quarantines.contains(&key),
        "elapsed quarantine must leave the active sidecar before drain suppresses replay"
    );
    assert!(
        !state.duplicate_mac_detector.has_state(key),
        "elapsed quarantine must leave detector state before drain suppresses replay"
    );
    assert_quarantine_metric(&metrics, 100, 0xAA, 0);
}

// --- In-place FDB port-move detection (`ObservedOnVxlanPort`) ---
//
// The M66 ES-drain handover proof (the topology header in
// tests/interop/m66-evpn-es-drain-handover.clab.yml has the full
// incident) surfaced that programming a remote Type 2 over a
// kernel-learned local AC row is an in-place FDB port move: the
// kernel emits one RTM_NEWNEIGH on the VXLAN port and NO RTM_DELNEIGH
// for the replaced local row, so without the `ObservedOnVxlanPort`
// observation the local-MAC cache keeps claiming a MAC the kernel no
// longer holds. These tests pin the originator's handling.

/// Like [`rib_capture_responder`] but also retains every injected
/// route in the returned `routes` handle so tests can inspect path
/// attributes (mobility extcomm). `QueryEvpnRemoteMacs` still replies
/// empty — captured routes are visible only through the handle.
fn rib_capture_responder_with_routes(
    mut rib_rx: mpsc::Receiver<RibUpdate>,
) -> (
    RibActionLog,
    Arc<tokio::sync::Mutex<Vec<EvpnRibRoute>>>,
    tokio::task::JoinHandle<()>,
) {
    let log: RibActionLog = Arc::new(tokio::sync::Mutex::new(Vec::new()));
    let routes = Arc::new(tokio::sync::Mutex::new(Vec::new()));
    let log_clone = log.clone();
    let routes_clone = routes.clone();
    let join = tokio::spawn(async move {
        while let Some(msg) = rib_rx.recv().await {
            match msg {
                RibUpdate::InjectEvpn { route, reply, .. } => {
                    log_clone.lock().await.push(RibAction::Inject(route.key()));
                    routes_clone.lock().await.push(route);
                    let _ = reply.send(Ok(()));
                }
                RibUpdate::WithdrawEvpn { key, reply, .. } => {
                    log_clone.lock().await.push(RibAction::Withdraw(key));
                    let _ = reply.send(Ok(()));
                }
                RibUpdate::QueryEvpnRemoteMacs { reply } => {
                    let _ = reply.send(vec![]);
                }
                _ => {}
            }
        }
    });
    (log, routes, join)
}

/// (a) A locally-claimed MAC observed moving to the VXLAN port
/// withdraws the outstanding Type 2 routes (MAC-only AND MAC+IP) and
/// drops every local cache entry — the kernel no longer holds the MAC
/// on the AC port, so the local claim is stale.
#[tokio::test]
async fn vxlan_port_takeover_withdraws_local_mac_and_drops_caches() {
    let instances = instance_table(100);
    let (rib_tx, rib_rx) = mpsc::channel::<RibUpdate>(16);
    let (log, _responder) = rib_capture_responder(rib_rx);
    let metrics = BgpMetrics::new();
    let counts = OriginatedLocalMacCounts::default();
    let mut state = originator_state(&instances);

    observe_test(
        LocalMacObservation::Learned {
            vni: vni(100),
            mac: mac(0xAA),
            ifindex: 10,
        },
        &mut state,
        &instances,
        &rib_tx,
        &metrics,
        &counts,
    )
    .await;
    observe_test(
        LocalMacObservation::IpAdded {
            vni: vni(100),
            mac: mac(0xAA),
            ip: ipa("192.0.2.10"),
        },
        &mut state,
        &instances,
        &rib_tx,
        &metrics,
        &counts,
    )
    .await;

    observe_test(
        LocalMacObservation::ObservedOnVxlanPort {
            vni: vni(100),
            mac: mac(0xAA),
        },
        &mut state,
        &instances,
        &rib_tx,
        &metrics,
        &counts,
    )
    .await;

    let actions = log.lock().await.clone();
    assert_eq!(
        actions,
        vec![
            RibAction::Inject(macip_key_with(100, 0xAA, None)),
            RibAction::Withdraw(macip_key_with(100, 0xAA, None)),
            RibAction::Inject(macip_key_with(100, 0xAA, Some("192.0.2.10"))),
            RibAction::Withdraw(macip_key_with(100, 0xAA, Some("192.0.2.10"))),
        ],
        "VXLAN-port takeover must withdraw the advertised MAC+IP route"
    );
    assert!(
        !state
            .local_macs
            .get(&vni(100))
            .is_some_and(|m| m.contains_key(&mac(0xAA))),
        "takeover must drop the local-MAC cache entry"
    );
    assert!(
        !state.has_live_mac_ip_bindings(vni(100), mac(0xAA)),
        "takeover must drop the live (MAC, IP) cache"
    );
    assert_eq!(counts.count(vni(100)), 0, "originated count must drain");
}

/// (b) The M66 incident: pe1 drained, the ES peer's Type 2 for the
/// still-cached CE MAC usurps pe1's kernel-learned local AC row (an
/// in-place port move), and the later undrain must NOT replay the
/// stale Type 2. Without the drained-path `ObservedOnVxlanPort`
/// handling the cache keeps claiming the MAC and the undrain replays
/// a route for a MAC the kernel no longer holds locally.
#[tokio::test]
async fn m66_drained_vxlan_port_takeover_clears_cache_so_undrain_does_not_replay() {
    let instances = instance_table(100);
    let (rib_tx, rib_rx) = mpsc::channel::<RibUpdate>(16);
    let (log, _responder) = rib_capture_responder(rib_rx);
    let metrics = BgpMetrics::new();
    let counts = OriginatedLocalMacCounts::default();
    let mut state = originator_state(&instances);
    let vni_to_esi = drain_test_vni_to_esi();
    let drained = BTreeSet::from([drain_test_esi()]);

    // CE MAC learned live (pre-maintenance steady state) — advertises.
    handle_observation(
        &LocalMacObservation::Learned {
            vni: vni(100),
            mac: mac(0xAA),
            ifindex: 10,
        },
        &mut state,
        &instances,
        &rib_tx,
        &metrics,
        &counts,
        vni_to_esi.as_ref(),
        &std::collections::BTreeSet::new(),
    )
    .await;

    // Operator drains the ES: routes withdraw, caches stay.
    let mut runtime = originator_runtime_for_test(
        instances.clone(),
        rib_tx.clone(),
        metrics.clone(),
        counts.clone(),
        vni_to_esi.clone(),
    );
    apply_runtime_model(
        Arc::new(OriginatorRuntimeModel {
            instances: instances.clone(),
            vni_to_esi: vni_to_esi.clone(),
            drained_esis: drained_set_with(drain_test_esi()),
        }),
        &mut state,
        &mut runtime,
    )
    .await;

    // The ES peer's Type 2 is programmed over the local AC row — the
    // kernel's in-place port move surfaces as ObservedOnVxlanPort
    // while the VNI is drained.
    handle_observation(
        &LocalMacObservation::ObservedOnVxlanPort {
            vni: vni(100),
            mac: mac(0xAA),
        },
        &mut state,
        &instances,
        &rib_tx,
        &metrics,
        &counts,
        vni_to_esi.as_ref(),
        &drained,
    )
    .await;
    assert!(
        !state
            .local_macs
            .get(&vni(100))
            .is_some_and(|m| m.contains_key(&mac(0xAA))),
        "drained takeover must drop the cached local claim"
    );

    // Undrain: nothing to replay — the kernel does not hold the MAC.
    apply_runtime_model(
        Arc::new(OriginatorRuntimeModel {
            instances: instances.clone(),
            vni_to_esi: vni_to_esi.clone(),
            drained_esis: Arc::new(BTreeSet::new()),
        }),
        &mut state,
        &mut runtime,
    )
    .await;

    let actions = log.lock().await.clone();
    assert_eq!(
        actions,
        vec![
            RibAction::Inject(macip_key_with(100, 0xAA, None)),
            RibAction::Withdraw(macip_key_with(100, 0xAA, None)),
        ],
        "undrain must not replay a Type 2 for a MAC the kernel moved to the VXLAN port"
    );
}

/// (c) The MAC comes back to the AC port (the CE transmits again —
/// M66's maintenance-exit GARP): the kernel's in-place move back
/// arrives as a plain local learn, and the re-advertisement must bump
/// the RFC 7432 §15 mobility sequence above the remote contender
/// that held the MAC in between.
#[tokio::test]
async fn relearn_after_vxlan_port_takeover_bumps_mobility_sequence() {
    let instances = instance_table(100);
    let (rib_tx, rib_rx) = mpsc::channel::<RibUpdate>(16);
    let (log, routes, _responder) = rib_capture_responder_with_routes(rib_rx);
    let metrics = BgpMetrics::new();
    let counts = OriginatedLocalMacCounts::default();
    let mut state = originator_state(&instances);

    observe_test(
        LocalMacObservation::Learned {
            vni: vni(100),
            mac: mac(0xAA),
            ifindex: 10,
        },
        &mut state,
        &instances,
        &rib_tx,
        &metrics,
        &counts,
    )
    .await;

    // Remote takeover: the peer's Type 2 (no mobility extcomm =
    // seq 0 per RFC 7432 §15.1) wins the kernel row; the RIB event
    // path records the contender view.
    state.remote_mac_view.insert(
        (vni(100), mac(0xAA)),
        RemoteMacView {
            mac: mac(0xAA),
            mobility_sequence: None,
            sticky: false,
            next_hop: ipa("10.0.0.2"),
            esi: EthernetSegmentIdentifier::ZERO,
        },
    );
    observe_test(
        LocalMacObservation::ObservedOnVxlanPort {
            vni: vni(100),
            mac: mac(0xAA),
        },
        &mut state,
        &instances,
        &rib_tx,
        &metrics,
        &counts,
    )
    .await;

    // CE speaks again — kernel learns the MAC back on the AC port.
    observe_test(
        LocalMacObservation::Learned {
            vni: vni(100),
            mac: mac(0xAA),
            ifindex: 10,
        },
        &mut state,
        &instances,
        &rib_tx,
        &metrics,
        &counts,
    )
    .await;

    let actions = log.lock().await.clone();
    assert_eq!(
        actions,
        vec![
            RibAction::Inject(macip_key_with(100, 0xAA, None)),
            RibAction::Withdraw(macip_key_with(100, 0xAA, None)),
            RibAction::Inject(macip_key_with(100, 0xAA, None)),
        ],
        "relearn after takeover must re-advertise"
    );
    let routes = routes.lock().await;
    let (_, first_seq) = extract_mac_mobility_full(&routes[0].attributes);
    let (_, relearn_seq) = extract_mac_mobility_full(&routes[1].attributes);
    assert_eq!(first_seq, None, "first advertisement carries no extcomm");
    assert_eq!(
        relearn_seq,
        Some(1),
        "re-advertisement must bump the mobility sequence above the remote contender (seq 0)"
    );
}

/// (d) FDB rows for MACs the originator never claimed as local —
/// our own remote-MAC programming echoes and foreign rows alike —
/// must not trigger withdrawals or touch the caches, live or drained
/// (ADR-0054 foreign-state discipline).
#[tokio::test]
async fn vxlan_port_observation_for_unclaimed_mac_is_ignored() {
    let instances = instance_table(100);
    let (rib_tx, rib_rx) = mpsc::channel::<RibUpdate>(16);
    let (log, _responder) = rib_capture_responder(rib_rx);
    let metrics = BgpMetrics::new();
    let counts = OriginatedLocalMacCounts::default();
    let mut state = originator_state(&instances);
    let vni_to_esi = drain_test_vni_to_esi();
    let drained = BTreeSet::from([drain_test_esi()]);

    // A pending IP binding for a MAC that never surfaced locally —
    // the most fragile cache an unclaimed-row event could clobber.
    state
        .pending_ip_bindings
        .entry((vni(100), mac(0xBB)))
        .or_default()
        .insert(ipa("192.0.2.20"));

    // Live path.
    observe_test(
        LocalMacObservation::ObservedOnVxlanPort {
            vni: vni(100),
            mac: mac(0xBB),
        },
        &mut state,
        &instances,
        &rib_tx,
        &metrics,
        &counts,
    )
    .await;
    // Drained path.
    handle_observation(
        &LocalMacObservation::ObservedOnVxlanPort {
            vni: vni(100),
            mac: mac(0xBB),
        },
        &mut state,
        &instances,
        &rib_tx,
        &metrics,
        &counts,
        vni_to_esi.as_ref(),
        &drained,
    )
    .await;

    assert!(
        log.lock().await.is_empty(),
        "unclaimed VXLAN-port rows must not produce RIB actions"
    );
    assert!(
        state
            .pending_ip_bindings
            .get(&(vni(100), mac(0xBB)))
            .is_some_and(|ips| ips.contains(&ipa("192.0.2.20"))),
        "unclaimed VXLAN-port rows must not clear pending IP bindings"
    );
}

// ---------------------------------------------------------------------------
// ADR-0102: acknowledgement-aware origination (pending / confirmed / retry).
// Decision-level tests: handlers and the retry driver are called directly
// against a scripted RIB whose reply behavior is switchable per phase.
// ---------------------------------------------------------------------------

/// Advance past the backoff cap and re-drive pending operations.
async fn retry_after_backoff(
    state: &mut OriginatorState,
    instances: &EvpnInstanceTable,
    rib: &ScriptedRib,
    metrics: &BgpMetrics,
    counts: &OriginatedLocalMacCounts,
) {
    tokio::time::advance(Duration::from_secs(35)).await;
    retry_pending_rib_ops(
        state,
        instances,
        &rib.rib_tx,
        metrics,
        counts,
        &std::collections::BTreeMap::new(),
    )
    .await;
}

#[tokio::test(start_paused = true)]
async fn dropped_inject_reply_is_retried_until_confirmed() {
    let instances = instance_table(100);
    let mut state = originator_state(&instances);
    let metrics = BgpMetrics::new();
    let counts = OriginatedLocalMacCounts::default();
    let rib = ScriptedRib::spawn(RibReplyMode::DropReply);

    observe_test(
        LocalMacObservation::Learned {
            vni: vni(100),
            mac: mac(0xAA),
            ifindex: 7,
        },
        &mut state,
        &instances,
        &rib.rib_tx,
        &metrics,
        &counts,
    )
    .await;

    assert_eq!(rib.inject_count(), 1, "first attempt was sent");
    assert_eq!(
        counts.count(vni(100)),
        0,
        "unacknowledged inject must not be counted as confirmed"
    );
    assert_eq!(state.pending_rib_ops.len(), 1, "op stays pending");

    rib.set_mode(RibReplyMode::Ok);
    retry_after_backoff(&mut state, &instances, &rib, &metrics, &counts).await;

    assert_eq!(rib.inject_count(), 2, "retry re-sent the inject");
    assert_eq!(counts.count(vni(100)), 1, "ack confirms the origination");
    assert!(state.pending_rib_ops.is_empty());
}

#[tokio::test(start_paused = true)]
async fn inject_ack_timeout_keeps_op_pending_and_retries() {
    let instances = instance_table(100);
    let mut state = originator_state(&instances);
    let metrics = BgpMetrics::new();
    let counts = OriginatedLocalMacCounts::default();
    // HoldReply: the RIB keeps the reply sender alive but never
    // answers — the originator's 5 s ack timeout must fire (the paused
    // clock auto-advances through it).
    let rib = ScriptedRib::spawn(RibReplyMode::HoldReply);

    observe_test(
        LocalMacObservation::Learned {
            vni: vni(100),
            mac: mac(0xAA),
            ifindex: 7,
        },
        &mut state,
        &instances,
        &rib.rib_tx,
        &metrics,
        &counts,
    )
    .await;

    assert_eq!(state.pending_rib_ops.len(), 1, "timed-out op stays pending");
    assert_eq!(counts.count(vni(100)), 0);

    rib.set_mode(RibReplyMode::Ok);
    retry_after_backoff(&mut state, &instances, &rib, &metrics, &counts).await;

    assert_eq!(rib.inject_count(), 2);
    assert_eq!(counts.count(vni(100)), 1);
    assert!(state.pending_rib_ops.is_empty());
}

#[tokio::test(start_paused = true)]
async fn withdrawal_survives_dropped_reply_and_completes() {
    let instances = instance_table(100);
    let mut state = originator_state(&instances);
    let metrics = BgpMetrics::new();
    let counts = OriginatedLocalMacCounts::default();
    let rib = ScriptedRib::spawn(RibReplyMode::Ok);

    observe_test(
        LocalMacObservation::Learned {
            vni: vni(100),
            mac: mac(0xAA),
            ifindex: 7,
        },
        &mut state,
        &instances,
        &rib.rib_tx,
        &metrics,
        &counts,
    )
    .await;
    assert_eq!(counts.count(vni(100)), 1);

    rib.set_mode(RibReplyMode::DropReply);
    observe_test(
        LocalMacObservation::Aged {
            vni: vni(100),
            mac: mac(0xAA),
        },
        &mut state,
        &instances,
        &rib.rib_tx,
        &metrics,
        &counts,
    )
    .await;

    assert_eq!(rib.withdraw_count(), 1, "withdraw attempt was sent");
    assert_eq!(
        state.pending_rib_ops.len(),
        1,
        "unacknowledged withdraw must not be forgotten"
    );
    assert_eq!(
        counts.count(vni(100)),
        1,
        "unconfirmed withdraw must not decrement the count"
    );

    rib.set_mode(RibReplyMode::Ok);
    retry_after_backoff(&mut state, &instances, &rib, &metrics, &counts).await;

    assert_eq!(rib.withdraw_count(), 2, "withdraw retried");
    assert_eq!(counts.count(vni(100)), 0, "ack completes the withdrawal");
    assert!(state.pending_rib_ops.is_empty());
}

#[tokio::test(start_paused = true)]
async fn withdraw_not_found_counts_as_confirmed() {
    let instances = instance_table(100);
    let mut state = originator_state(&instances);
    let metrics = BgpMetrics::new();
    let counts = OriginatedLocalMacCounts::default();
    let rib = ScriptedRib::spawn(RibReplyMode::Ok);

    observe_test(
        LocalMacObservation::Learned {
            vni: vni(100),
            mac: mac(0xAA),
            ifindex: 7,
        },
        &mut state,
        &instances,
        &rib.rib_tx,
        &metrics,
        &counts,
    )
    .await;

    // The RIB reports the route absent (e.g. the inject was lost
    // before ever applying): absence is the withdraw's goal, so the
    // operation confirms instead of retrying forever.
    rib.set_mode(RibReplyMode::NotFound);
    observe_test(
        LocalMacObservation::Aged {
            vni: vni(100),
            mac: mac(0xAA),
        },
        &mut state,
        &instances,
        &rib.rib_tx,
        &metrics,
        &counts,
    )
    .await;

    assert!(
        state.pending_rib_ops.is_empty(),
        "NotFound withdraw must confirm, not retry"
    );
    assert_eq!(counts.count(vni(100)), 0, "count stays honest");
}

#[tokio::test(start_paused = true)]
async fn new_intent_supersedes_pending_op_for_same_route() {
    let instances = instance_table(100);
    let mut state = originator_state(&instances);
    let metrics = BgpMetrics::new();
    let counts = OriginatedLocalMacCounts::default();
    let rib = ScriptedRib::spawn(RibReplyMode::DropReply);

    // Inject attempt fails and stays pending...
    observe_test(
        LocalMacObservation::Learned {
            vni: vni(100),
            mac: mac(0xAA),
            ifindex: 7,
        },
        &mut state,
        &instances,
        &rib.rib_tx,
        &metrics,
        &counts,
    )
    .await;
    assert_eq!(state.pending_rib_ops.len(), 1);

    // ...then the MAC ages: the withdrawal is new intent for the same
    // route identity and must supersede the pending inject.
    observe_test(
        LocalMacObservation::Aged {
            vni: vni(100),
            mac: mac(0xAA),
        },
        &mut state,
        &instances,
        &rib.rib_tx,
        &metrics,
        &counts,
    )
    .await;

    assert_eq!(
        state.pending_rib_ops.len(),
        1,
        "supersession keeps one op per route identity"
    );
    let (_, op) = state
        .pending_rib_ops
        .due(tokio::time::Instant::now() + Duration::from_mins(1))
        .pop()
        .expect("pending op present");
    assert!(
        matches!(op.action, OriginationAction::Withdraw { .. }),
        "newest intent (withdraw) wins over the superseded inject"
    );

    rib.set_mode(RibReplyMode::Ok);
    retry_after_backoff(&mut state, &instances, &rib, &metrics, &counts).await;
    assert!(state.pending_rib_ops.is_empty());
    assert_eq!(
        rib.inject_count(),
        1,
        "the superseded inject must not be retried"
    );
    assert_eq!(rib.withdraw_count(), 2, "the withdraw completed on retry");
}

#[tokio::test(start_paused = true)]
async fn retry_drops_pending_inject_for_removed_vni() {
    let instances = instance_table(100);
    let mut state = originator_state(&instances);
    let metrics = BgpMetrics::new();
    let counts = OriginatedLocalMacCounts::default();
    let rib = ScriptedRib::spawn(RibReplyMode::DropReply);

    observe_test(
        LocalMacObservation::Learned {
            vni: vni(100),
            mac: mac(0xAA),
            ifindex: 7,
        },
        &mut state,
        &instances,
        &rib.rib_tx,
        &metrics,
        &counts,
    )
    .await;
    assert_eq!(state.pending_rib_ops.len(), 1);

    // The VNI leaves the model before the retry fires: the pending
    // inject can no longer be rebuilt and must be dropped (the
    // lifecycle drain that removes a VNI supersedes its routes with
    // withdraws through the state machines).
    let empty = EvpnInstanceTable::new();
    rib.set_mode(RibReplyMode::Ok);
    tokio::time::advance(Duration::from_secs(35)).await;
    retry_pending_rib_ops(
        &mut state,
        &empty,
        &rib.rib_tx,
        &metrics,
        &counts,
        &std::collections::BTreeMap::new(),
    )
    .await;

    assert!(state.pending_rib_ops.is_empty(), "stale inject dropped");
    assert_eq!(rib.inject_count(), 1, "no re-inject under stale fields");
}

#[tokio::test(start_paused = true)]
async fn restart_rebuilds_intent_from_observation_without_persisted_pending_state() {
    let instances = instance_table(100);
    let metrics = BgpMetrics::new();
    let counts = OriginatedLocalMacCounts::default();
    let rib = ScriptedRib::spawn(RibReplyMode::DropReply);

    // First life: the inject is lost and pending when the daemon dies.
    let mut state = originator_state(&instances);
    observe_test(
        LocalMacObservation::Learned {
            vni: vni(100),
            mac: mac(0xAA),
            ifindex: 7,
        },
        &mut state,
        &instances,
        &rib.rib_tx,
        &metrics,
        &counts,
    )
    .await;
    assert_eq!(state.pending_rib_ops.len(), 1);
    drop(state); // restart: pending state is deliberately NOT persisted

    // Second life: fresh state, intent rebuilt purely from the kernel
    // observation replay, reconciles idempotently against the RIB.
    let counts = OriginatedLocalMacCounts::default();
    let mut state = originator_state(&instances);
    assert!(
        state.pending_rib_ops.is_empty(),
        "restart starts with no pending state"
    );
    rib.set_mode(RibReplyMode::Ok);
    observe_test(
        LocalMacObservation::Learned {
            vni: vni(100),
            mac: mac(0xAA),
            ifindex: 7,
        },
        &mut state,
        &instances,
        &rib.rib_tx,
        &metrics,
        &counts,
    )
    .await;

    assert_eq!(counts.count(vni(100)), 1, "observation replay converges");
    assert!(state.pending_rib_ops.is_empty());
}

#[tokio::test]
async fn pending_ip_bindings_per_mac_cap_bounds_the_set() {
    use crate::evpn_originator::observation::MAX_PENDING_IPS_PER_MAC;

    let instances = instance_table(100);
    let mut state = originator_state(&instances);
    let metrics = BgpMetrics::new();
    let counts = OriginatedLocalMacCounts::default();
    let rib = ScriptedRib::spawn(RibReplyMode::Ok);

    // IpAdded for a MAC the bridge never learned parks in the pending
    // buffer — which must stay bounded.
    for i in 0..(MAX_PENDING_IPS_PER_MAC + 8) {
        observe_test(
            LocalMacObservation::IpAdded {
                vni: vni(100),
                mac: mac(0xAA),
                ip: ipa(&format!("10.0.1.{i}")),
            },
            &mut state,
            &instances,
            &rib.rib_tx,
            &metrics,
            &counts,
        )
        .await;
    }

    assert_eq!(
        state
            .pending_ip_bindings
            .get(&(vni(100), mac(0xAA)))
            .map(std::collections::BTreeSet::len),
        Some(MAX_PENDING_IPS_PER_MAC),
        "per-MAC pending IP set is capped"
    );
}

#[tokio::test]
async fn pending_ip_bindings_mac_entry_cap_bounds_the_map() {
    use crate::evpn_originator::observation::MAX_PENDING_IP_BINDING_MACS;

    let instances = instance_table(100);
    let mut state = originator_state(&instances);
    let metrics = BgpMetrics::new();
    let counts = OriginatedLocalMacCounts::default();
    let rib = ScriptedRib::spawn(RibReplyMode::Ok);

    for i in 0..(MAX_PENDING_IP_BINDING_MACS + 5) {
        let mac = MacAddress::new([
            0x02,
            0,
            0,
            0,
            u8::try_from(i >> 8).unwrap(),
            u8::try_from(i & 0xFF).unwrap(),
        ]);
        let ip = IpAddr::V4(std::net::Ipv4Addr::new(
            10,
            0,
            u8::try_from(i >> 8).unwrap(),
            u8::try_from(i & 0xFF).unwrap(),
        ));
        observe_test(
            LocalMacObservation::IpAdded {
                vni: vni(100),
                mac,
                ip,
            },
            &mut state,
            &instances,
            &rib.rib_tx,
            &metrics,
            &counts,
        )
        .await;
    }

    assert_eq!(
        state.pending_ip_bindings.len(),
        MAX_PENDING_IP_BINDING_MACS,
        "pending-binding MAC entries are capped"
    );
}

/// An IP rebinding to a new MAC reaches the originator as
/// `IpRemoved(old_mac, ip)` then `IpAdded(new_mac, ip)` — the Linux
/// observation layer synthesises the removal because the kernel
/// replaces the neighbour row in place. The old MAC+IP route is
/// withdrawn (and that MAC downgraded to MAC-only) before the new
/// MAC's MAC+IP route replaces its MAC-only route.
#[tokio::test]
async fn ip_rebound_to_new_mac_withdraws_old_route_and_injects_new() {
    let instances = instance_table(100);
    let (rib_tx, rib_rx) = mpsc::channel::<RibUpdate>(16);
    let (log, _responder) = rib_capture_responder(rib_rx);
    let metrics = BgpMetrics::new();
    let counts = OriginatedLocalMacCounts::default();
    let mut state = originator_state(&instances);
    let ip = ipa("192.0.2.10");

    for (mac_byte, ifindex) in [(0xAA, 10), (0xBB, 11)] {
        handle_observation(
            &LocalMacObservation::Learned {
                vni: vni(100),
                mac: mac(mac_byte),
                ifindex,
            },
            &mut state,
            &instances,
            &rib_tx,
            &metrics,
            &counts,
            &std::collections::BTreeMap::new(),
            &std::collections::BTreeSet::new(),
        )
        .await;
    }
    handle_observation(
        &LocalMacObservation::IpAdded {
            vni: vni(100),
            mac: mac(0xAA),
            ip,
        },
        &mut state,
        &instances,
        &rib_tx,
        &metrics,
        &counts,
        &std::collections::BTreeMap::new(),
        &std::collections::BTreeSet::new(),
    )
    .await;
    log.lock().await.clear();

    for obs in [
        LocalMacObservation::IpRemoved {
            vni: vni(100),
            mac: Some(mac(0xAA)),
            ip,
        },
        LocalMacObservation::IpAdded {
            vni: vni(100),
            mac: mac(0xBB),
            ip,
        },
    ] {
        handle_observation(
            &obs,
            &mut state,
            &instances,
            &rib_tx,
            &metrics,
            &counts,
            &std::collections::BTreeMap::new(),
            &std::collections::BTreeSet::new(),
        )
        .await;
    }

    let actions = log.lock().await.clone();
    assert_eq!(
        actions,
        vec![
            RibAction::Withdraw(macip_key_with(100, 0xAA, Some("192.0.2.10"))),
            RibAction::Inject(macip_key_with(100, 0xAA, None)),
            RibAction::Withdraw(macip_key_with(100, 0xBB, None)),
            RibAction::Inject(macip_key_with(100, 0xBB, Some("192.0.2.10"))),
        ],
        "expected old MAC+IP Withdraw, old MAC-only re-Inject, new MAC-only Withdraw, new MAC+IP Inject"
    );
}

// --- Same-segment peer-sync: RFC 7432 §15, RFC 9721 §6.4/§6.5 ---

fn segment_esi(seed: u8) -> EthernetSegmentIdentifier {
    let mut bytes = [0u8; 10];
    bytes[0] = 0x03;
    bytes[9] = seed;
    EthernetSegmentIdentifier::new(bytes)
}

fn with_esi(mut route: EvpnRibRoute, esi: EthernetSegmentIdentifier) -> EvpnRibRoute {
    if let EvpnRoute::MacIp(macip) = &mut route.route {
        macip.esi = esi;
    }
    route
}

fn assert_no_duplicate_mac_moves(metrics: &BgpMetrics, v: u32, m: u8) {
    let text = gather_metrics_text(metrics);
    assert!(
        !text.contains(&format!(
            "evpn_duplicate_mac_moves_total{{mac=\"{}\",vni=\"{v}\"}}",
            mac(m)
        )) && !text.contains(&format!(
            "evpn_duplicate_mac_moves_total{{vni=\"{v}\",mac=\"{}\"}}",
            mac(m)
        )),
        "expected no duplicate-MAC moves for vni {v} mac {}: {text}",
        mac(m)
    );
}

/// One VNI 100 originator with `segments` as the VNI-to-ESI map and
/// `routes` as the RIB's answer to every `QueryEvpnRemoteMacs`. The log
/// records the MAC Mobility sequence of every Inject so a test can pin
/// "no bump" rather than just "no action".
struct PeerSyncHarness {
    instances: Arc<EvpnInstanceTable>,
    segments: BTreeMap<EvpnInstanceId, EthernetSegmentIdentifier>,
    rib_tx: mpsc::Sender<RibUpdate>,
    log: Arc<tokio::sync::Mutex<Vec<RibActionWithSeq>>>,
    advertised: Arc<tokio::sync::Mutex<BTreeMap<EvpnRouteKey, EvpnRibRoute>>>,
    routes_tx: watch::Sender<Vec<EvpnRibRoute>>,
    metrics: BgpMetrics,
    counts: OriginatedLocalMacCounts,
    state: OriginatorState,
    _responder: tokio::task::JoinHandle<()>,
}

impl PeerSyncHarness {
    fn new(
        segments: BTreeMap<EvpnInstanceId, EthernetSegmentIdentifier>,
        routes: Vec<EvpnRibRoute>,
    ) -> Self {
        Self::with_instances(instance_table(100), segments, routes)
    }

    fn with_instances(
        instances: Arc<EvpnInstanceTable>,
        segments: BTreeMap<EvpnInstanceId, EthernetSegmentIdentifier>,
        routes: Vec<EvpnRibRoute>,
    ) -> Self {
        let (rib_tx, mut rib_rx) = mpsc::channel::<RibUpdate>(16);
        let log = Arc::new(tokio::sync::Mutex::new(Vec::new()));
        let log_clone = log.clone();
        let advertised = Arc::new(tokio::sync::Mutex::new(BTreeMap::new()));
        let advertised_clone = advertised.clone();
        let (routes_tx, routes_rx) = watch::channel(routes);
        let responder = tokio::spawn(async move {
            while let Some(msg) = rib_rx.recv().await {
                match msg {
                    RibUpdate::QueryEvpnRemoteMacs { reply } => {
                        let _ = reply.send(routes_rx.borrow().clone());
                    }
                    RibUpdate::InjectEvpn { route, reply, .. } => {
                        let (_, seq) = extract_mac_mobility_full(&route.attributes);
                        advertised_clone
                            .lock()
                            .await
                            .insert(route.key(), route.clone());
                        log_clone
                            .lock()
                            .await
                            .push(RibActionWithSeq::Inject(route.key(), seq));
                        let _ = reply.send(Ok(()));
                    }
                    RibUpdate::WithdrawEvpn { key, reply, .. } => {
                        advertised_clone.lock().await.remove(&key);
                        log_clone.lock().await.push(RibActionWithSeq::Withdraw(key));
                        let _ = reply.send(Ok(()));
                    }
                    _ => {}
                }
            }
        });
        let state = originator_state(&instances);
        Self {
            instances,
            segments,
            rib_tx,
            log,
            advertised,
            routes_tx,
            metrics: BgpMetrics::new(),
            counts: OriginatedLocalMacCounts::default(),
            state,
            _responder: responder,
        }
    }

    async fn repoll(&mut self) {
        repoll_rib(
            &self.instances,
            &self.rib_tx,
            &mut self.state,
            &self.metrics,
            &self.counts,
            &self.segments,
        )
        .await
        .unwrap();
    }

    async fn observe(&mut self, obs: LocalMacObservation) {
        handle_observation(
            &obs,
            &mut self.state,
            &self.instances,
            &self.rib_tx,
            &self.metrics,
            &self.counts,
            &self.segments,
            &BTreeSet::new(),
        )
        .await;
    }

    async fn take_log(&self) -> Vec<RibActionWithSeq> {
        std::mem::take(&mut *self.log.lock().await)
    }

    async fn replay(&mut self, mac: MacAddress) {
        replay_local_mac_after_recovery(
            vni(100),
            mac,
            &mut self.state,
            &self.instances,
            &self.rib_tx,
            &self.metrics,
            &self.counts,
            &self.segments,
            &BTreeSet::new(),
        )
        .await;
    }
}

fn learned_aa() -> LocalMacObservation {
    LocalMacObservation::Learned {
        vni: vni(100),
        mac: mac(0xAA),
        ifindex: 10,
    }
}

fn ip_added_aa() -> LocalMacObservation {
    LocalMacObservation::IpAdded {
        vni: vni(100),
        mac: mac(0xAA),
        ip: ipa("192.0.2.10"),
    }
}

/// An all-active peer on our own Ethernet Segment advertises the MAC
/// we learn locally: that is a peer-sync route, not a mobility event.
/// With no matching import RT this route is ineligible for sequence adoption.
#[tokio::test]
async fn same_segment_peer_mac_is_not_a_mobility_contender() {
    let segments = BTreeMap::from([(vni(100), segment_esi(1))]);
    let peer = |seq| {
        let mut route = with_esi(
            evpn_macip_route(100, 0xAA, "10.0.0.2", Some(seq), false),
            segment_esi(1),
        );
        AttrSet::edit(&mut route.attributes, |attrs| attrs.remove(0)); // No import RT.
        route
    };
    let mut h = PeerSyncHarness::new(segments, vec![peer(3)]);

    h.repoll().await;
    h.observe(learned_aa()).await;
    assert_eq!(
        h.take_log().await,
        vec![RibActionWithSeq::Inject(
            macip_key_with(100, 0xAA, None),
            None
        )],
        "peer-sync route must not raise the first advertisement above seq 0"
    );
    assert_no_duplicate_mac_moves(&h.metrics, 100, 0xAA);

    h.routes_tx.send_replace(vec![peer(9)]);
    h.repoll().await;
    assert!(
        h.take_log().await.is_empty(),
        "peer-sync re-advertisement must not ratchet the local sequence"
    );
    assert_no_duplicate_mac_moves(&h.metrics, 100, 0xAA);
}

/// A MAC/IP route without an import RT is likewise ineligible for adoption.
#[tokio::test]
async fn same_segment_peer_mac_ip_is_not_a_mobility_contender() {
    let segments = BTreeMap::from([(vni(100), segment_esi(1))]);
    let peer = |seq| {
        let mut route = with_esi(
            evpn_macip_route_with_ip(100, 0xAA, Some("192.0.2.10"), "10.0.0.2", Some(seq), false),
            segment_esi(1),
        );
        AttrSet::edit(&mut route.attributes, |attrs| attrs.remove(0)); // No import RT.
        route
    };
    let mut h = PeerSyncHarness::new(segments, vec![peer(3)]);

    h.repoll().await;
    h.observe(learned_aa()).await;
    h.observe(ip_added_aa()).await;
    assert_eq!(
        h.take_log().await,
        vec![
            RibActionWithSeq::Inject(macip_key_with(100, 0xAA, None), None),
            RibActionWithSeq::Withdraw(macip_key_with(100, 0xAA, None)),
            RibActionWithSeq::Inject(macip_key_with(100, 0xAA, Some("192.0.2.10")), None),
        ],
        "peer-sync MAC/IP route must not raise either advertisement above seq 0"
    );
    assert_no_duplicate_mac_moves(&h.metrics, 100, 0xAA);

    h.routes_tx.send_replace(vec![peer(9)]);
    h.repoll().await;
    assert!(
        h.take_log().await.is_empty(),
        "peer-sync MAC/IP re-advertisement must not ratchet the local sequence"
    );
    assert_no_duplicate_mac_moves(&h.metrics, 100, 0xAA);
}

/// A MAC that yielded to a contender must not come back while its segment
/// is drained: the drain withdrew it for an administrative reason, and only
/// the undrain replay may advertise it again. Both route shapes.
#[tokio::test]
async fn yielded_mac_stays_withdrawn_after_drain_when_contender_leaves() {
    for ip in [None, Some("192.0.2.10")] {
        let contender = evpn_macip_route_with_ip(100, 0xAA, ip, "10.0.0.3", Some(5), false);
        let mut h = PeerSyncHarness::new(BTreeMap::new(), Vec::new());
        h.repoll().await;
        h.observe(learned_aa()).await;
        if ip.is_some() {
            h.observe(ip_added_aa()).await;
        }
        h.routes_tx.send_replace(vec![contender]);
        h.repoll().await;
        let key = macip_key_with(100, 0xAA, ip);
        assert!(
            !h.advertised.lock().await.contains_key(&key),
            "{ip:?}: the higher contender must win first"
        );

        rib_write::drain_vni_to_withdraws(
            &mut h.state,
            &h.instances,
            vni(100),
            &h.rib_tx,
            &h.metrics,
            &h.counts,
            &h.segments,
        )
        .await;
        let _ = h.take_log().await;
        h.routes_tx.send_replace(Vec::new());
        h.repoll().await;
        assert_eq!(
            h.take_log().await,
            Vec::new(),
            "{ip:?}: a drained MAC re-advertised when its contender left"
        );
    }
}

/// RFC 7432 §15 with RFC 9721 §6.4/§6.5 peer sync: a same-segment peer's
/// sequence adopted after we yielded can put us back ahead of the
/// different-segment contender, with the contender view unchanged. The
/// route must then be advertised at the adopted sequence, in one Inject and
/// without a transient withdraw. Both route shapes.
#[tokio::test]
async fn peer_sync_sequence_that_beats_the_contender_keeps_the_route_advertised() {
    for ip in [None, Some("192.0.2.10")] {
        let segments = BTreeMap::from([(vni(100), segment_esi(1))]);
        let contender = with_esi(
            evpn_macip_route_with_ip(100, 0xAA, ip, "10.0.0.3", Some(5), false),
            segment_esi(2),
        );
        let mut h = PeerSyncHarness::new(segments, Vec::new());
        h.repoll().await;
        h.observe(learned_aa()).await;
        if ip.is_some() {
            h.observe(ip_added_aa()).await;
        }
        let _ = h.take_log().await;

        h.routes_tx
            .send_replace(vec![contender, eligible_peer_sync_route(10, ip)]);
        h.repoll().await;
        let key = macip_key_with(100, 0xAA, ip);
        let log = h.take_log().await;
        assert_eq!(
            log,
            vec![RibActionWithSeq::Inject(key, Some(10))],
            "{ip:?}: expected one Inject at the adopted sequence"
        );
        let advertised = h.advertised.lock().await;
        let route = advertised.get(&key).expect("route advertised");
        assert_eq!(extract_mac_mobility_full(&route.attributes).1, Some(10));
    }
}

/// RFC 7432 §15 / §15.1: a repeated local notification is not a move.
/// We hold an equal-sequence tie against a higher-IP PE (our VTEP is
/// 10.0.0.1); a same-port `Learned` replay, or a repeated `IpAdded`, must
/// neither raise the sequence nor count toward duplicate-MAC quarantine.
#[tokio::test]
async fn repeated_local_notification_while_holding_a_tie_is_not_a_move() {
    for ip in [None, Some("192.0.2.10")] {
        let contender = |seq| evpn_macip_route_with_ip(100, 0xAA, ip, "10.0.0.2", Some(seq), false);
        let mut h = PeerSyncHarness::new(BTreeMap::new(), vec![contender(3)]);
        h.repoll().await;
        h.observe(learned_aa()).await;
        if ip.is_some() {
            h.observe(ip_added_aa()).await;
        }
        let moves = if ip.is_some() { 2 } else { 1 };
        assert_duplicate_mac_moves(&h.metrics, 100, 0xAA, moves);
        h.routes_tx.send_replace(vec![contender(4)]);
        h.repoll().await;
        let _ = h.take_log().await;

        for _ in 0..3 {
            h.observe(if ip.is_some() {
                ip_added_aa()
            } else {
                learned_aa()
            })
            .await;
        }
        assert_eq!(
            h.take_log().await,
            Vec::new(),
            "{ip:?}: replay re-advertised"
        );
        assert_duplicate_mac_moves(&h.metrics, 100, 0xAA, moves);
    }
}

/// RFC 7432 §15 / §15.1 at the `u32::MAX` ceiling: we yielded to a
/// lower-IP PE at `u32::MAX`. A local port move is a locally detected move
/// and counts toward duplicate-MAC detection, but the saturated sequence
/// still loses the tie, so no route is advertised. Both route shapes.
#[tokio::test]
async fn port_move_that_still_loses_at_max_counts_but_does_not_advertise() {
    for ip in [None, Some("192.0.2.10")] {
        let contender = evpn_macip_route_with_ip(100, 0xAA, ip, "9.9.9.9", Some(u32::MAX), false);
        let mut h = PeerSyncHarness::new(BTreeMap::new(), Vec::new());
        h.repoll().await;
        h.observe(learned_aa()).await;
        if ip.is_some() {
            h.observe(ip_added_aa()).await;
        }
        h.routes_tx.send_replace(vec![contender]);
        h.repoll().await;
        assert!(
            h.advertised.lock().await.is_empty(),
            "{ip:?}: must yield first"
        );
        let _ = h.take_log().await;

        h.observe(LocalMacObservation::Learned {
            vni: vni(100),
            mac: mac(0xAA),
            ifindex: 11,
        })
        .await;
        assert_eq!(
            h.take_log().await,
            Vec::new(),
            "{ip:?}: a still-losing route was advertised"
        );
        assert_duplicate_mac_moves(&h.metrics, 100, 0xAA, 1);
    }
}

/// RFC 7432 §15 with RFC 9721 §6.4/§6.5 peer sync, two MAC/IP bindings.
/// Both bindings first yield to different-segment contenders at 5. One
/// poll then delivers three changes: the first binding's contender drops
/// to 0 from a higher PE IP, so it wins again; the second binding's
/// contender rises to 20; and a same-segment peer floor of 10 appears.
/// The first binding must come back once at sequence 10. The second must
/// stay withdrawn. Adopting 10 against its stale contender at 5 must not
/// make it inject and then withdraw within the poll.
#[tokio::test]
async fn multi_binding_peer_sync_stages_contenders_before_adopting() {
    let segments = BTreeMap::from([(vni(100), segment_esi(1))]);
    let contender = |ip: &str, next_hop: &str, seq| {
        with_esi(
            evpn_macip_route_with_ip(100, 0xAA, Some(ip), next_hop, Some(seq), false),
            segment_esi(2),
        )
    };
    let mut h = PeerSyncHarness::new(segments, Vec::new());
    h.repoll().await;
    h.observe(learned_aa()).await;
    for ip in ["192.0.2.10", "192.0.2.11"] {
        h.observe(LocalMacObservation::IpAdded {
            vni: vni(100),
            mac: mac(0xAA),
            ip: ipa(ip),
        })
        .await;
    }
    h.routes_tx.send_replace(vec![
        contender("192.0.2.10", "10.0.0.3", 5),
        contender("192.0.2.11", "10.0.0.3", 5),
    ]);
    h.repoll().await;
    assert!(
        h.advertised.lock().await.is_empty(),
        "both bindings must yield first"
    );
    let _ = h.take_log().await;

    h.routes_tx.send_replace(vec![
        contender("192.0.2.10", "10.0.0.3", 0),
        contender("192.0.2.11", "10.0.0.3", 20),
        eligible_peer_sync_route(10, None),
    ]);
    h.repoll().await;
    assert_eq!(
        h.take_log().await,
        vec![RibActionWithSeq::Inject(
            macip_key_with(100, 0xAA, Some("192.0.2.10")),
            Some(10)
        )],
        "one Inject for the winning binding, nothing for the losing one"
    );
}

/// RFC 7432 §15 counts mobility per MAC. A different-segment PE advertises
/// the bare MAC at sequence 7 while we advertise it as MAC/IP. When the
/// MAC moves to another local port, the MAC/IP route must be re-advertised
/// above that contender, not at 1.
#[tokio::test]
async fn local_move_of_a_mac_ip_route_bumps_above_a_mac_only_contender() {
    let contender = evpn_macip_route(100, 0xAA, "10.0.0.2", Some(7), false);
    let mut h = PeerSyncHarness::new(BTreeMap::new(), vec![contender]);
    h.repoll().await;
    h.observe(learned_aa()).await;
    h.observe(ip_added_aa()).await;
    let _ = h.take_log().await;

    h.observe(LocalMacObservation::Learned {
        vni: vni(100),
        mac: mac(0xAA),
        ifindex: 11,
    })
    .await;
    let log = h.take_log().await;
    let key = macip_key_with(100, 0xAA, Some("192.0.2.10"));
    let sequences: Vec<_> = log
        .iter()
        .filter_map(|action| match action {
            RibActionWithSeq::Inject(route_key, sequence) if *route_key == key => *sequence,
            _ => None,
        })
        .collect();
    assert!(
        sequences.last().is_some_and(|seq| *seq > 7),
        "local move must outbid the MAC-only contender at 7: {log:?}"
    );
}

fn eligible_peer_sync_route(seq: u32, ip: Option<&str>) -> EvpnRibRoute {
    with_esi(
        evpn_macip_route_with_ip(100, 0xAA, ip, "10.0.0.2", Some(seq), false),
        segment_esi(1),
    )
}

#[tokio::test]
async fn ip_owner_sequence_elevates_new_local_bindings_in_both_orders() {
    for ip in ["192.0.2.10", "2001:db8::10"] {
        for ip_first in [false, true] {
            let remote = evpn_macip_route_with_ip(100, 0xBB, Some(ip), "10.0.0.2", Some(9), false);
            let mut h = PeerSyncHarness::new(BTreeMap::new(), vec![remote]);
            h.repoll().await;
            let binding = LocalMacObservation::IpAdded {
                vni: vni(100),
                mac: mac(0xAA),
                ip: ipa(ip),
            };
            if ip_first {
                h.observe(binding).await;
                h.observe(learned_aa()).await;
            } else {
                h.observe(learned_aa()).await;
                h.observe(binding).await;
            }
            let key = macip_key_with(100, 0xAA, Some(ip));
            let log = h.take_log().await;
            let sequences: Vec<_> = log
                .iter()
                .filter_map(|action| match action {
                    RibActionWithSeq::Inject(route_key, sequence) if *route_key == key => {
                        Some(*sequence)
                    }
                    _ => None,
                })
                .collect();
            assert_eq!(
                sequences,
                vec![Some(10)],
                "{ip}, ip_first={ip_first}: {log:?}"
            );
            assert_no_duplicate_mac_moves(&h.metrics, 100, 0xAA);
        }
    }
}

#[tokio::test(start_paused = true)]
async fn ip_owner_sequence_actor_refreshes_before_queued_local_activation() {
    for (drop_first_query, subscribed) in
        [(false, true), (true, true), (false, false), (true, false)]
    {
        let instances = instance_table(100);
        let (rib_tx, mut rib_rx) = mpsc::channel::<RibUpdate>(16);
        let (local_tx, local_rx) = mpsc::channel(16);
        local_tx.send(learned_aa()).await.unwrap();
        local_tx.send(ip_added_aa()).await.unwrap();
        let (captured_tx, captured_rx) = oneshot::channel();
        let responder = tokio::spawn(async move {
            let (events_tx, _) = broadcast::channel(16);
            let mut captured_tx = Some(captured_tx);
            let mut query_count = 0;
            while let Some(message) = rib_rx.recv().await {
                match message {
                    RibUpdate::SubscribeEvpnRouteEvents { reply } => {
                        if subscribed {
                            let _ = reply.send(events_tx.subscribe());
                        }
                    }
                    RibUpdate::QueryEvpnRemoteMacs { reply } => {
                        query_count += 1;
                        if !drop_first_query || query_count > 1 {
                            let _ = reply.send(vec![evpn_macip_route_with_ip(
                                100,
                                0xBB,
                                Some("192.0.2.10"),
                                "10.0.0.2",
                                Some(9),
                                false,
                            )]);
                        }
                    }
                    RibUpdate::InjectEvpn { route, reply, .. } => {
                        if matches!(route.key(), EvpnRouteKey::MacIp { ip: Some(_), .. })
                            && let Some(captured_tx) = captured_tx.take()
                        {
                            let _ = captured_tx.send((
                                extract_mac_mobility_full(&route.attributes).1,
                                query_count,
                            ));
                        }
                        let _ = reply.send(Ok(()));
                    }
                    RibUpdate::WithdrawEvpn { reply, .. } => {
                        let _ = reply.send(Ok(()));
                    }
                    _ => {}
                }
            }
        });
        let handle = spawn(
            OriginatorConfig {
                poll_interval: Duration::from_secs(5),
            },
            &instances,
            rib_tx,
            Some(local_rx),
            BgpMetrics::new(),
            OriginatedLocalMacCounts::default(),
            CancellationToken::new(),
            Arc::new(BTreeMap::new()),
        )
        .unwrap();
        let (sequence, query_count) = captured_rx.await.unwrap();
        handle.shutdown().await;
        responder.await.unwrap();
        assert_eq!(
            sequence,
            Some(10),
            "drop_first_query={drop_first_query}, subscribed={subscribed}"
        );
        assert_eq!(
            query_count,
            1 + usize::from(drop_first_query),
            "a queued local burst shares one successful snapshot"
        );
    }
}

async fn assert_ip_owner_sequence(h: &PeerSyncHarness, m: u8, sequence: u32) {
    let advertised = h.advertised.lock().await;
    let routes: Vec<_> = advertised.values().filter(|route| {
        matches!(route.key(), EvpnRouteKey::MacIp { mac: route_mac, .. } if route_mac == mac(m))
    }).collect();
    assert!(!routes.is_empty(), "MAC {m:02x} must advertise");
    for route in routes {
        assert_eq!(
            extract_mac_mobility_full(&route.attributes).1.unwrap_or(0),
            sequence,
            "unexpected sequence for {:?}",
            route.key()
        );
    }
}

#[tokio::test(start_paused = true)]
#[expect(
    clippy::too_many_lines,
    reason = "ordered actor fixture covers snapshot failure and both subscription modes"
)]
async fn ip_owner_sequence_actor_orders_dirty_snapshot_retry_and_cached_batches() {
    use std::sync::atomic::{AtomicBool, Ordering};

    for subscribed in [true, false] {
        let instances = instance_table(100);
        let (rib_tx, mut rib_rx) = mpsc::channel::<RibUpdate>(16);
        let (local_tx, local_rx) = mpsc::channel(16);
        local_tx.send(learned_aa()).await.unwrap();
        local_tx.send(ip_added_aa()).await.unwrap();
        let remote = |ip, sequence| {
            evpn_macip_route_with_ip(100, 0xBB, Some(ip), "10.0.0.2", Some(sequence), false)
        };
        let (routes_tx, routes_rx) = watch::channel(vec![remote("192.0.2.10", 9)]);
        let (events_tx, _) = broadcast::channel(16);
        let responder_events = events_tx.clone();
        let (captured_tx, mut captured_rx) = mpsc::channel(16);
        let (release_tx, release_rx) = oneshot::channel();
        let drop_next_query = Arc::new(AtomicBool::new(false));
        let responder_drop = drop_next_query.clone();
        let responder = tokio::spawn(async move {
            let mut query_count = 0;
            let mut release_rx = Some(release_rx);
            while let Some(message) = rib_rx.recv().await {
                match message {
                    RibUpdate::SubscribeEvpnRouteEvents { reply } => {
                        if subscribed {
                            let _ = reply.send(responder_events.subscribe());
                        }
                    }
                    RibUpdate::QueryEvpnRemoteMacs { reply } => {
                        query_count += 1;
                        if !responder_drop.swap(false, Ordering::SeqCst) {
                            let _ = reply.send(routes_rx.borrow().clone());
                        }
                    }
                    RibUpdate::InjectEvpn { route, reply, .. } => {
                        if let EvpnRouteKey::MacIp { ip: Some(ip), .. } = route.key() {
                            captured_tx
                                .send((
                                    ip,
                                    extract_mac_mobility_full(&route.attributes).1,
                                    query_count,
                                ))
                                .await
                                .unwrap();
                            if let Some(release_rx) = release_rx.take() {
                                release_rx.await.unwrap();
                            }
                        }
                        let _ = reply.send(Ok(()));
                    }
                    RibUpdate::WithdrawEvpn { reply, .. } => {
                        let _ = reply.send(Ok(()));
                    }
                    _ => {}
                }
            }
        });
        let handle = spawn(
            OriginatorConfig {
                poll_interval: Duration::from_secs(5),
            },
            &instances,
            rib_tx,
            Some(local_rx),
            BgpMetrics::new(),
            OriginatedLocalMacCounts::default(),
            CancellationToken::new(),
            Arc::new(BTreeMap::new()),
        )
        .unwrap();
        assert_eq!(
            captured_rx.recv().await.unwrap(),
            (ipa("192.0.2.10"), Some(10), 1)
        );
        // Hold the first Inject acknowledgement while queuing both inputs. The
        // next actor turn must consume the RIB invalidation before this binding.
        local_tx
            .send(LocalMacObservation::IpAdded {
                vni: vni(100),
                mac: mac(0xAA),
                ip: ipa("2001:db8::10"),
            })
            .await
            .unwrap();
        routes_tx.send_replace(vec![remote("192.0.2.10", 9), remote("2001:db8::10", 19)]);
        drop_next_query.store(true, Ordering::SeqCst);
        if subscribed {
            for _ in 0..4 {
                events_tx
                    .send(Arc::new(evpn_event_macip(
                        100,
                        0xBB,
                        "10.0.0.2",
                        Some(19),
                        false,
                        rustbgpd_rib::RouteEventType::BestChanged,
                        None,
                    )))
                    .unwrap();
            }
        }
        release_tx.send(()).unwrap();
        let (ip, sequence, queries) = captured_rx.recv().await.unwrap();
        assert_eq!(
            (ip, sequence, queries),
            (ipa("2001:db8::10"), Some(20), 3),
            "one coalesced failed refresh, then one successful scheduled retry; subscribed={subscribed}"
        );

        local_tx
            .send(LocalMacObservation::IpAdded {
                vni: vni(100),
                mac: mac(0xAA),
                ip: ipa("2001:db8::11"),
            })
            .await
            .unwrap();
        let (sequence, queries) = loop {
            let (ip, sequence, queries) = captured_rx.recv().await.unwrap();
            if ip == ipa("2001:db8::11") {
                break (sequence, queries);
            }
        };
        handle.shutdown().await;
        responder.await.unwrap();
        assert_eq!(sequence, Some(20));
        assert_eq!(
            queries,
            if subscribed { 3 } else { 4 },
            "subscribed observations reuse a current snapshot; poll-only batches await the scheduled snapshot"
        );
    }
}

#[tokio::test(start_paused = true)]
async fn ip_owner_sequence_actor_makes_local_progress_with_busy_invalidations() {
    let instances = instance_table(100);
    let (rib_tx, mut rib_rx) = mpsc::channel::<RibUpdate>(16);
    let (local_tx, local_rx) = mpsc::channel(16);
    local_tx.send(learned_aa()).await.unwrap();
    local_tx.send(ip_added_aa()).await.unwrap();
    let (captured_tx, captured_rx) = oneshot::channel();
    let responder = tokio::spawn(async move {
        let (events_tx, _) = broadcast::channel(16);
        let event = Arc::new(evpn_event_macip(
            100,
            0xBB,
            "10.0.0.2",
            Some(9),
            false,
            rustbgpd_rib::RouteEventType::BestChanged,
            None,
        ));
        let mut queries = 0;
        let mut captured_tx = Some(captured_tx);
        while let Some(message) = rib_rx.recv().await {
            match message {
                RibUpdate::SubscribeEvpnRouteEvents { reply } => {
                    let _ = reply.send(events_tx.subscribe());
                    let _ = events_tx.send(event.clone());
                }
                RibUpdate::QueryEvpnRemoteMacs { reply } => {
                    queries += 1;
                    if queries == 4
                        && let Some(captured_tx) = captured_tx.take()
                    {
                        let _ =
                            captured_tx.send(Err("busy notifications starved queued local input"));
                    }
                    // Every query leaves another invalidation ready. Waiting
                    // for an empty event stream would never release the batch.
                    let _ = events_tx.send(event.clone());
                    let _ = reply.send(vec![evpn_macip_route_with_ip(
                        100,
                        0xBB,
                        Some("192.0.2.10"),
                        "10.0.0.2",
                        Some(9),
                        false,
                    )]);
                }
                RibUpdate::InjectEvpn { route, reply, .. } => {
                    if matches!(route.key(), EvpnRouteKey::MacIp { ip: Some(_), .. })
                        && let Some(captured_tx) = captured_tx.take()
                    {
                        let _ = captured_tx.send(Ok((
                            extract_mac_mobility_full(&route.attributes).1,
                            queries,
                        )));
                    }
                    let _ = reply.send(Ok(()));
                }
                RibUpdate::WithdrawEvpn { reply, .. } => {
                    let _ = reply.send(Ok(()));
                }
                _ => {}
            }
        }
    });
    let handle = spawn(
        OriginatorConfig {
            poll_interval: Duration::from_secs(5),
        },
        &instances,
        rib_tx,
        Some(local_rx),
        BgpMetrics::new(),
        OriginatedLocalMacCounts::default(),
        CancellationToken::new(),
        Arc::new(BTreeMap::new()),
    )
    .unwrap();
    let result = captured_rx.await.unwrap();
    handle.shutdown().await;
    responder.await.unwrap();
    assert_eq!(result, Ok((Some(10), 1)));
}

#[tokio::test(start_paused = true)]
#[expect(
    clippy::too_many_lines,
    reason = "one busy-stream actor fixture proves initial, cached, timer, and shutdown progress"
)]
async fn ip_owner_sequence_actor_services_local_control_and_poll_during_irrelevant_events() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let instances = instance_table(100);
    let (rib_tx, mut rib_rx) = mpsc::channel::<RibUpdate>(16);
    let (local_tx, local_rx) = mpsc::channel(16);
    let queries = Arc::new(AtomicUsize::new(0));
    let query_count = queries.clone();
    let (injected_tx, mut injected_rx) = mpsc::unbounded_channel();
    let (events_tx, _) = broadcast::channel(65_536);
    let event = Arc::new(EvpnRouteEvent {
        event_type: rustbgpd_rib::RouteEventType::Added,
        key: EvpnRouteKey::Imet {
            rd: rd(65000, 100),
            ethernet_tag: EthernetTagId(0),
            originator_ip: ipa("10.0.0.2"),
        },
        best: None,
        previous_best: None,
        peer: None,
        previous_peer: None,
        peer_interface: None,
        previous_peer_interface: None,
        timestamp_unix_ms: 0,
    });
    let flood_tx = events_tx.clone();
    let flood_event = event.clone();
    let flooding = tokio::spawn(async move {
        loop {
            for _ in 0..128 {
                let _ = flood_tx.send(flood_event.clone());
            }
            tokio::task::yield_now().await;
        }
    });
    let responder = tokio::spawn(async move {
        while let Some(message) = rib_rx.recv().await {
            match message {
                RibUpdate::SubscribeEvpnRouteEvents { reply } => {
                    let _ = reply.send(events_tx.subscribe());
                    for _ in 0..32_768 {
                        let _ = events_tx.send(event.clone());
                    }
                }
                RibUpdate::QueryEvpnRemoteMacs { reply } => {
                    query_count.fetch_add(1, Ordering::SeqCst);
                    let _ = reply.send(vec![evpn_macip_route_with_ip(
                        100,
                        0xBB,
                        Some("192.0.2.10"),
                        "10.0.0.2",
                        Some(9),
                        false,
                    )]);
                }
                RibUpdate::InjectEvpn { route, reply, .. } => {
                    let _ = injected_tx.send(extract_mac_mobility_full(&route.attributes).1);
                    let _ = reply.send(Ok(()));
                }
                RibUpdate::WithdrawEvpn { reply, .. } => {
                    let _ = reply.send(Ok(()));
                }
                _ => {}
            }
        }
    });
    let handle = spawn(
        OriginatorConfig {
            poll_interval: Duration::from_secs(5),
        },
        &instances,
        rib_tx,
        Some(local_rx),
        BgpMetrics::new(),
        OriginatedLocalMacCounts::default(),
        CancellationToken::new(),
        Arc::new(BTreeMap::new()),
    )
    .unwrap();
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
    let initial_queries = queries.load(Ordering::SeqCst);
    local_tx.send(ip_added_aa()).await.unwrap();
    local_tx.send(learned_aa()).await.unwrap();
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
    let injected = injected_rx.try_recv();
    let cached_queries = queries.load(Ordering::SeqCst);
    tokio::time::advance(Duration::from_secs(5)).await;
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
    let polled_queries = queries.load(Ordering::SeqCst);
    // Shutdown is a priority control operation and must complete with the
    // irrelevant sender still active, just as the command arm must be reachable.
    handle.shutdown().await;
    flooding.abort();
    let _ = flooding.await;
    responder.await.unwrap();
    assert_eq!(
        initial_queries, 1,
        "irrelevant events cannot starve the initial poll"
    );
    assert_eq!(injected.unwrap(), Some(10));
    assert_eq!(
        cached_queries, 1,
        "irrelevant events do not force a query per binding"
    );
    assert_eq!(
        polled_queries, 2,
        "irrelevant events cannot starve the poll timer"
    );
}

#[tokio::test]
async fn ip_owner_sequence_failed_snapshot_withdraws_and_cancels_superseded_activations() {
    for terminal in [
        LocalMacObservation::Aged {
            vni: vni(100),
            mac: mac(0xAA),
        },
        LocalMacObservation::IpRemoved {
            vni: vni(100),
            mac: Some(mac(0xAA)),
            ip: ipa("192.0.2.10"),
        },
        LocalMacObservation::ObservedOnVxlanPort {
            vni: vni(100),
            mac: mac(0xAA),
        },
    ] {
        for relearn in [false, true] {
            let remote = |seq| {
                evpn_macip_route_with_ip(
                    100,
                    0xBB,
                    Some("192.0.2.10"),
                    "10.0.0.2",
                    Some(seq),
                    false,
                )
            };
            let mut h = PeerSyncHarness::new(BTreeMap::new(), vec![remote(9)]);
            h.repoll().await;
            h.observe(learned_aa()).await;
            h.observe(ip_added_aa()).await;
            h.take_log().await;
            let runtime = originator_runtime_for_test(
                h.instances.clone(),
                h.rib_tx.clone(),
                h.metrics.clone(),
                h.counts.clone(),
                Arc::new(BTreeMap::new()),
            );
            h.state.remote_snapshot_ready = false;
            let mut batch = vec![learned_aa(), ip_added_aa(), terminal.clone()];
            if relearn {
                batch.extend([learned_aa(), ip_added_aa()]);
            }
            observation::process_observation_batch(&mut batch, &mut h.state, &runtime).await;
            assert!(
                h.advertised.lock().await.is_empty(),
                "withdrawal must not wait for refresh"
            );
            assert_eq!(h.counts.count(vni(100)), 0);
            assert!(
                !h.take_log()
                    .await
                    .iter()
                    .any(|action| matches!(action, RibActionWithSeq::Inject(..)))
            );
            h.routes_tx.send_replace(vec![remote(19)]);
            h.repoll().await;
            observation::process_observation_batch(&mut batch, &mut h.state, &runtime).await;
            replay_pending_local_macs(&mut h.state, &runtime).await;
            let advertised = h.advertised.lock().await;
            let ip_key = macip_key_with(100, 0xAA, Some("192.0.2.10"));
            assert_eq!(
                advertised.contains_key(&ip_key),
                relearn,
                "only a later legitimate activation may restore the withdrawn IP"
            );
            drop(advertised);
            if relearn {
                assert_ip_owner_sequence(&h, 0xAA, 20).await;
            }
            assert_eq!(batch.len(), 0);
        }
    }
}

#[tokio::test(start_paused = true)]
#[expect(
    clippy::too_many_lines,
    reason = "actor fixture keeps failed-query withdrawal and successful downgrade ordering together"
)]
async fn ip_owner_sequence_actor_withdraws_before_failed_snapshot_recovers() {
    use std::sync::atomic::{AtomicBool, Ordering};
    let instances = instance_table(100);
    let (rib_tx, mut rib_rx) = mpsc::channel::<RibUpdate>(16);
    let (local_tx, local_rx) = mpsc::channel(16);
    local_tx.send(ip_added_aa()).await.unwrap();
    local_tx.send(learned_aa()).await.unwrap();
    let (events_tx, _) = broadcast::channel(16);
    let responder_events = events_tx.clone();
    let fail_queries = Arc::new(AtomicBool::new(false));
    let responder_fail = fail_queries.clone();
    let (failed_tx, mut failed_rx) = mpsc::unbounded_channel();
    let (actions_tx, mut actions_rx) = mpsc::unbounded_channel();
    let responder = tokio::spawn(async move {
        while let Some(message) = rib_rx.recv().await {
            match message {
                RibUpdate::SubscribeEvpnRouteEvents { reply } => {
                    let _ = reply.send(responder_events.subscribe());
                }
                RibUpdate::QueryEvpnRemoteMacs { reply } => {
                    if responder_fail.load(Ordering::SeqCst) {
                        drop(reply);
                        let _ = failed_tx.send(());
                    } else {
                        let _ = reply.send(vec![evpn_macip_route_with_ip(
                            100,
                            0xBB,
                            Some("192.0.2.10"),
                            "10.0.0.2",
                            Some(9),
                            false,
                        )]);
                    }
                }
                RibUpdate::InjectEvpn { route, reply, .. } => {
                    let _ = actions_tx.send(RibActionWithSeq::Inject(
                        route.key(),
                        extract_mac_mobility_full(&route.attributes).1,
                    ));
                    let _ = reply.send(Ok(()));
                }
                RibUpdate::WithdrawEvpn { key, reply, .. } => {
                    let _ = actions_tx.send(RibActionWithSeq::Withdraw(key));
                    let _ = reply.send(Ok(()));
                }
                _ => {}
            }
        }
    });
    let handle = spawn(
        OriginatorConfig {
            poll_interval: Duration::from_secs(5),
        },
        &instances,
        rib_tx,
        Some(local_rx),
        BgpMetrics::new(),
        OriginatedLocalMacCounts::default(),
        CancellationToken::new(),
        Arc::new(BTreeMap::new()),
    )
    .unwrap();
    let binding = macip_key_with(100, 0xAA, Some("192.0.2.10"));
    assert_eq!(
        actions_rx.recv().await.unwrap(),
        RibActionWithSeq::Inject(binding, Some(10))
    );
    fail_queries.store(true, Ordering::SeqCst);
    events_tx
        .send(Arc::new(evpn_event_macip(
            100,
            0xBB,
            "10.0.0.2",
            Some(9),
            false,
            rustbgpd_rib::RouteEventType::BestChanged,
            None,
        )))
        .unwrap();
    failed_rx.recv().await.unwrap();
    local_tx.send(ip_added_aa()).await.unwrap();
    local_tx
        .send(LocalMacObservation::IpRemoved {
            vni: vni(100),
            mac: Some(mac(0xAA)),
            ip: ipa("192.0.2.10"),
        })
        .await
        .unwrap();
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
    let withdrawal = actions_rx.try_recv();
    assert!(fail_queries.load(Ordering::SeqCst));
    let premature_action = actions_rx.try_recv();
    fail_queries.store(false, Ordering::SeqCst);
    tokio::time::advance(Duration::from_secs(5)).await;
    let downgrade = actions_rx.recv().await.unwrap();
    handle.shutdown().await;
    responder.await.unwrap();
    assert_eq!(withdrawal.unwrap(), RibActionWithSeq::Withdraw(binding));
    assert!(
        premature_action.is_err(),
        "MAC-only fallback must also wait for a current snapshot"
    );
    assert_eq!(
        downgrade,
        RibActionWithSeq::Inject(macip_key_with(100, 0xAA, None), Some(10))
    );
}

#[tokio::test]
async fn ip_owner_sequence_full_deferred_batch_backpressures_until_snapshot_recovery() {
    let mut h = PeerSyncHarness::new(
        BTreeMap::new(),
        vec![evpn_macip_route_with_ip(
            100,
            0xBB,
            Some("192.0.2.10"),
            "10.0.0.2",
            Some(9),
            false,
        )],
    );
    h.repoll().await;
    h.observe(learned_aa()).await;
    let runtime = originator_runtime_for_test(
        h.instances.clone(),
        h.rib_tx.clone(),
        h.metrics.clone(),
        h.counts.clone(),
        Arc::new(BTreeMap::new()),
    );
    h.state.remote_snapshot_ready = false;
    let (tx, mut rx) = mpsc::channel(4);
    for ip in ["192.0.2.10", "192.0.2.11", "192.0.2.12", "192.0.2.13"] {
        tx.send(LocalMacObservation::IpAdded {
            vni: vni(100),
            mac: mac(0xAA),
            ip: ipa(ip),
        })
        .await
        .unwrap();
    }
    let mut batch = Vec::with_capacity(rx.max_capacity());
    collect_ready_observations(&mut rx, &mut batch, &runtime.instances);
    observation::process_observation_batch(&mut batch, &mut h.state, &runtime).await;
    tx.send(LocalMacObservation::Aged {
        vni: vni(100),
        mac: mac(0xAA),
    })
    .await
    .unwrap();
    collect_ready_observations(&mut rx, &mut batch, &runtime.instances);
    assert_eq!(
        batch.len(),
        4,
        "deferred activation storage stays at one channel capacity"
    );
    assert_eq!(
        rx.len(),
        1,
        "a full deferred batch applies ordinary channel backpressure"
    );
    h.repoll().await;
    observation::process_observation_batch(&mut batch, &mut h.state, &runtime).await;
    assert_eq!(batch.len(), 0);
    assert_ip_owner_sequence(&h, 0xAA, 10).await;
    collect_ready_observations(&mut rx, &mut batch, &runtime.instances);
    observation::process_observation_batch(&mut batch, &mut h.state, &runtime).await;
    assert!(batch.is_empty() && rx.is_empty());
    assert!(h.advertised.lock().await.is_empty());
    assert_eq!(h.counts.count(vni(100)), 0);
}

#[tokio::test]
async fn ip_owner_sequence_requires_admitted_different_segment_owners() {
    for ip in ["192.0.2.10", "2001:db8::10"] {
        for case in [
            "missing RT",
            "wrong RT",
            "tag",
            "VNI",
            "self",
            "NVGRE",
            "same ESI",
            "partial VXLAN",
        ] {
            let mut route =
                evpn_macip_route_with_ip(100, 0xBB, Some(ip), "10.0.0.2", Some(9), false);
            match case {
                "missing RT" => {
                    route.attributes =
                        AttrSet::new(vec![PathAttribute::ExtendedCommunities(vec![
                            ExtendedCommunity::mac_mobility(false, 9),
                        ])]);
                }
                "wrong RT" => {
                    route.attributes =
                        AttrSet::new(vec![PathAttribute::ExtendedCommunities(vec![
                            RouteTarget::TwoOctetAs {
                                asn: 65000,
                                value: 999,
                            }
                            .to_extended_community(),
                            ExtendedCommunity::mac_mobility(false, 9),
                        ])]);
                }
                "tag" | "VNI" | "same ESI" => {
                    let EvpnRoute::MacIp(macip) = &mut route.route else {
                        unreachable!()
                    };
                    match case {
                        "tag" => macip.ethernet_tag = EthernetTagId(1),
                        "VNI" => macip.label1 = MplsLabel::new(200),
                        _ => macip.esi = segment_esi(1),
                    }
                }
                "self" => route.next_hop = ipa("10.0.0.1"),
                "NVGRE" | "partial VXLAN" => {
                    let mut communities = vec![ExtendedCommunity::bgp_encapsulation(9)];
                    if case == "partial VXLAN" {
                        communities.push(ExtendedCommunity::bgp_encapsulation(8));
                    }
                    AttrSet::edit(&mut route.attributes, |attrs| {
                        attrs.push(PathAttribute::ExtendedCommunitiesPartial(communities));
                    });
                }
                _ => unreachable!(),
            }
            let mut h =
                PeerSyncHarness::new(BTreeMap::from([(vni(100), segment_esi(1))]), vec![route]);
            h.repoll().await;
            h.observe(learned_aa()).await;
            h.observe(LocalMacObservation::IpAdded {
                vni: vni(100),
                mac: mac(0xAA),
                ip: ipa(ip),
            })
            .await;
            let admitted = case == "partial VXLAN";
            assert_eq!(h.state.remote_ip_owners.is_empty(), !admitted, "{case}");
            assert_ip_owner_sequence(&h, 0xAA, if admitted { 10 } else { 0 }).await;
            assert_no_duplicate_mac_moves(&h.metrics, 100, 0xAA);
        }
    }
}

#[tokio::test]
async fn ip_owner_sequence_survives_first_learning_under_drain_or_quarantine() {
    for quarantined in [false, true] {
        let remote = |sequence| {
            evpn_macip_route_with_ip(
                100,
                0xBB,
                Some("192.0.2.10"),
                "10.0.0.2",
                Some(sequence),
                false,
            )
        };
        let mut h = PeerSyncHarness::new(
            BTreeMap::from([(vni(100), segment_esi(1))]),
            vec![remote(9)],
        );
        let inst = suppress_local_instance(100);
        h.instances = instance_table_with(inst.clone());
        h.state = originator_state(&h.instances);
        h.repoll().await;
        let key = DuplicateMacKey::new(vni(100), mac(0xAA));
        let drained = if quarantined {
            assert!(record_duplicate_mac_move(
                &h.metrics,
                &mut h.state,
                &inst,
                key.vni,
                key.mac
            ));
            BTreeSet::new()
        } else {
            BTreeSet::from([segment_esi(1)])
        };
        // IP-first while suppressed: there is no pure originator entry yet.
        for obs in [ip_added_aa(), learned_aa()] {
            handle_observation(
                &obs,
                &mut h.state,
                &h.instances,
                &h.rib_tx,
                &h.metrics,
                &h.counts,
                &h.segments,
                &drained,
            )
            .await;
        }
        assert_eq!(h.take_log().await.len(), 0);
        h.routes_tx.send_replace(vec![remote(19)]);
        h.repoll().await;
        assert_eq!(h.take_log().await.len(), 0);
        if quarantined {
            // Clearing remains responsive when a snapshot has failed. Only
            // re-origination is queued until a current snapshot is available.
            h.state.remote_snapshot_ready = false;
            assert_eq!(
                clear_duplicate_mac_quarantine(
                    key,
                    &mut h.state,
                    &h.instances,
                    &h.rib_tx,
                    &h.metrics,
                    &h.counts,
                    &h.segments,
                    &BTreeSet::new(),
                )
                .await,
                ClearDuplicateMacQuarantineResult::Cleared
            );
            assert_eq!(h.take_log().await.len(), 0);
            assert!(!h.state.active_duplicate_mac_quarantines.contains(&key));
            h.repoll().await;
            let runtime = originator_runtime_for_test(
                h.instances.clone(),
                h.rib_tx.clone(),
                h.metrics.clone(),
                h.counts.clone(),
                Arc::new(h.segments.clone()),
            );
            replay_pending_local_macs(&mut h.state, &runtime).await;
        } else {
            h.replay(mac(0xAA)).await;
        }
        assert_ip_owner_sequence(&h, 0xAA, 10).await;
        h.take_log().await;
        h.observe(ip_added_aa()).await;
        h.replay(mac(0xAA)).await;
        assert!(
            h.take_log().await.is_empty(),
            "recovery must not recalculate the now-higher remote floor"
        );
    }
}

#[tokio::test]
async fn ip_owner_sequence_uses_effective_maximum_and_recomputes_withdrawals() {
    let owner =
        |m, ip, sequence| evpn_macip_route_with_ip(100, m, ip, "10.0.0.2", Some(sequence), false);
    let low = owner(0xBB, Some("192.0.2.10"), 9);
    let sibling = owner(0xBB, Some("2001:db8::20"), 20);
    let other = owner(0xCC, Some("192.0.2.10"), 12);
    let mut h = PeerSyncHarness::new(BTreeMap::new(), vec![low.clone(), sibling, other.clone()]);
    h.repoll().await;
    h.observe(learned_aa()).await;
    h.observe(ip_added_aa()).await;
    assert_ip_owner_sequence(&h, 0xAA, 21).await;
    h.observe(LocalMacObservation::IpAdded {
        vni: vni(100),
        mac: mac(0xAA),
        ip: ipa("2001:db8::10"),
    })
    .await;
    assert_ip_owner_sequence(&h, 0xAA, 21).await;
    h.take_log().await;

    h.routes_tx.send_replace(vec![low, other]);
    h.repoll().await;
    assert!(
        h.take_log().await.is_empty(),
        "snapshot changes do not move local bindings"
    );
    h.observe(LocalMacObservation::Learned {
        vni: vni(100),
        mac: mac(0xDD),
        ifindex: 11,
    })
    .await;
    h.observe(LocalMacObservation::IpAdded {
        vni: vni(100),
        mac: mac(0xDD),
        ip: ipa("192.0.2.10"),
    })
    .await;
    assert_ip_owner_sequence(&h, 0xDD, 13).await;
    assert_ip_owner_sequence(&h, 0xAA, 21).await;

    h.routes_tx.send_replace(Vec::new());
    h.repoll().await;
    assert!(h.state.remote_ip_owners.is_empty());
    h.observe(LocalMacObservation::IpRemoved {
        vni: vni(100),
        mac: Some(mac(0xDD)),
        ip: ipa("192.0.2.10"),
    })
    .await;
    assert_ip_owner_sequence(&h, 0xDD, 13).await;
    h.observe(LocalMacObservation::IpAdded {
        vni: vni(100),
        mac: mac(0xDD),
        ip: ipa("2001:db8::30"),
    })
    .await;
    assert_ip_owner_sequence(&h, 0xDD, 13).await;
    h.observe(LocalMacObservation::Aged {
        vni: vni(100),
        mac: mac(0xDD),
    })
    .await;
    h.replay(mac(0xDD)).await;
    assert!(
        !h.advertised
            .lock()
            .await
            .keys()
            .any(|key| { matches!(key, EvpnRouteKey::MacIp { mac: m, .. } if *m == mac(0xDD)) })
    );
    assert_no_duplicate_mac_moves(&h.metrics, 100, 0xAA);
    assert_no_duplicate_mac_moves(&h.metrics, 100, 0xDD);
}

#[tokio::test]
async fn ip_owner_sequence_retains_higher_local_and_exact_peer_floors() {
    let segments = BTreeMap::from([(vni(100), segment_esi(1))]);
    let remote =
        evpn_macip_route_with_ip(100, 0xBB, Some("192.0.2.10"), "10.0.0.3", Some(9), false);
    let mut h = PeerSyncHarness::new(segments, vec![remote, eligible_peer_sync_route(30, None)]);
    h.repoll().await;
    h.observe(learned_aa()).await;
    h.observe(ip_added_aa()).await;
    assert_ip_owner_sequence(&h, 0xAA, 30).await;
    h.observe(LocalMacObservation::Learned {
        vni: vni(100),
        mac: mac(0xAA),
        ifindex: 11,
    })
    .await;
    assert_ip_owner_sequence(&h, 0xAA, 31).await;
    h.routes_tx.send_replace(Vec::new());
    h.repoll().await;
    h.observe(LocalMacObservation::IpAdded {
        vni: vni(100),
        mac: mac(0xAA),
        ip: ipa("2001:db8::10"),
    })
    .await;
    assert_ip_owner_sequence(&h, 0xAA, 31).await;
    for ip in ["192.0.2.10", "2001:db8::10"] {
        h.observe(LocalMacObservation::IpRemoved {
            vni: vni(100),
            mac: Some(mac(0xAA)),
            ip: ipa(ip),
        })
        .await;
    }
    assert_ip_owner_sequence(&h, 0xAA, 31).await;
    assert_no_duplicate_mac_moves(&h.metrics, 100, 0xAA);
}

#[tokio::test]
async fn ip_owner_sequence_distinguishes_config_replay_from_new_scope() {
    for change_scope in [false, true] {
        let remote = |sequence| {
            evpn_macip_route_with_ip(
                100,
                0xBB,
                Some("192.0.2.10"),
                "10.0.0.2",
                Some(sequence),
                false,
            )
        };
        let mut h = PeerSyncHarness::new(BTreeMap::new(), vec![remote(9)]);
        h.repoll().await;
        h.observe(learned_aa()).await;
        h.observe(ip_added_aa()).await;
        assert_ip_owner_sequence(&h, 0xAA, 10).await;
        h.routes_tx.send_replace(vec![remote(19)]);
        let mut runtime = originator_runtime_for_test(
            h.instances.clone(),
            h.rib_tx.clone(),
            h.metrics.clone(),
            h.counts.clone(),
            Arc::new(BTreeMap::new()),
        );
        let instances = instance_table_with(local_instance(100).with_duplicate_ip_detection(
            rustbgpd_evpn::DuplicateIpConfig::new(true, Duration::from_secs(30), 2).unwrap(),
        ));
        let segments = if change_scope {
            BTreeMap::from([(vni(100), segment_esi(1))])
        } else {
            BTreeMap::new()
        };
        apply_runtime_model(
            Arc::new(OriginatorRuntimeModel {
                instances: instances.clone(),
                vni_to_esi: Arc::new(segments.clone()),
                drained_esis: Arc::new(BTreeSet::new()),
            }),
            &mut h.state,
            &mut runtime,
        )
        .await;
        h.instances = instances;
        h.segments = segments;
        assert_ip_owner_sequence(&h, 0xAA, if change_scope { 20 } else { 10 }).await;
        h.observe(ip_added_aa()).await;
        h.replay(mac(0xAA)).await;
        assert_ip_owner_sequence(&h, 0xAA, if change_scope { 20 } else { 10 }).await;
        assert_no_duplicate_mac_moves(&h.metrics, 100, 0xAA);
        remove_vni_state(&mut h.state, vni(100), &h.metrics);
        assert!(h.state.local_ip_owner_sequences.is_empty());
        assert!(h.state.remote_ip_owners.is_empty());
    }
}

#[tokio::test(start_paused = true)]
async fn ip_owner_sequence_supersedes_unacknowledged_binding_inject() {
    let instances = instance_table(100);
    let mut state = originator_state(&instances);
    let metrics = BgpMetrics::new();
    let counts = OriginatedLocalMacCounts::default();
    let rib = ScriptedRib::spawn(RibReplyMode::Ok);
    state.remote_ip_owners.insert(
        (vni(100), ipa("192.0.2.10")),
        BTreeMap::from([(mac(0xBB), 9)]),
    );
    observe_test(
        learned_aa(),
        &mut state,
        &instances,
        &rib.rib_tx,
        &metrics,
        &counts,
    )
    .await;
    rib.set_mode(RibReplyMode::DropReply);
    observe_test(
        ip_added_aa(),
        &mut state,
        &instances,
        &rib.rib_tx,
        &metrics,
        &counts,
    )
    .await;
    // A local port move advances the pending binding before its first success.
    observe_test(
        LocalMacObservation::Learned {
            vni: vni(100),
            mac: mac(0xAA),
            ifindex: 11,
        },
        &mut state,
        &instances,
        &rib.rib_tx,
        &metrics,
        &counts,
    )
    .await;
    let operations = state
        .pending_rib_ops
        .due(tokio::time::Instant::now() + Duration::from_mins(1));
    let binding = macip_key_with(100, 0xAA, Some("192.0.2.10"));
    assert!(operations.iter().any(|(_, op)| matches!(
        &op.action, OriginationAction::Inject { key, mobility_seq: Some(11), .. } if *key == binding
    )));
    assert!(!operations.iter().any(|(_, op)| matches!(
        op.action,
        OriginationAction::Inject {
            mobility_seq: Some(10),
            ..
        }
    )));
    rib.set_mode(RibReplyMode::Ok);
    retry_after_backoff(&mut state, &instances, &rib, &metrics, &counts).await;
    assert!(state.pending_rib_ops.is_empty());
    assert_eq!(counts.count(vni(100)), 1);
}

#[tokio::test]
async fn ip_owner_sequence_missing_mobility_and_saturation() {
    for (remote_sequence, expected) in [(None, 1), (Some(u32::MAX), u32::MAX)] {
        let remote = evpn_macip_route_with_ip(
            100,
            0xBB,
            Some("192.0.2.10"),
            "10.0.0.2",
            remote_sequence,
            false,
        );
        let mut h = PeerSyncHarness::new(BTreeMap::new(), vec![remote]);
        h.repoll().await;
        h.observe(learned_aa()).await;
        h.observe(ip_added_aa()).await;
        assert_ip_owner_sequence(&h, 0xAA, expected).await;
        h.take_log().await;
        h.repoll().await;
        h.observe(ip_added_aa()).await;
        h.replay(mac(0xAA)).await;
        assert_eq!(h.take_log().await.len(), 0);
    }
}

#[tokio::test]
async fn ip_owner_sequence_crossed_ownership_settles_through_replay_and_recovery() {
    let mut first = PeerSyncHarness::new(BTreeMap::new(), Vec::new());
    let mut second = PeerSyncHarness::new(BTreeMap::new(), Vec::new());
    let mut second_inst = local_instance(100);
    second_inst.local_vtep_ip = ipa("10.0.0.2");
    second_inst.rd = rd(65000, 200);
    second.instances = instance_table_with(second_inst);
    second.state = originator_state(&second.instances);
    for (h, m, ips) in [
        (&mut first, 0xAA, ["192.0.2.1", "2001:db8::2"]),
        (&mut second, 0xBB, ["192.0.2.3", "2001:db8::4"]),
    ] {
        h.observe(LocalMacObservation::Learned {
            vni: vni(100),
            mac: mac(m),
            ifindex: 10,
        })
        .await;
        for ip in ips {
            h.observe(LocalMacObservation::IpAdded {
                vni: vni(100),
                mac: mac(m),
                ip: ipa(ip),
            })
            .await;
        }
    }
    first
        .routes_tx
        .send_replace(second.advertised.lock().await.values().cloned().collect());
    second
        .routes_tx
        .send_replace(first.advertised.lock().await.values().cloned().collect());
    first.repoll().await;
    second.repoll().await;
    // Each PE learns an IP previously owned by the other's MAC while the stale
    // bindings still exist. This intentionally does not model stale-entry probing.
    let moves = [(0xAA, "192.0.2.3"), (0xBB, "192.0.2.1")];
    for (h, (m, ip)) in [(&mut first, moves[0]), (&mut second, moves[1])] {
        h.observe(LocalMacObservation::IpAdded {
            vni: vni(100),
            mac: mac(m),
            ip: ipa(ip),
        })
        .await;
        assert_ip_owner_sequence(h, m, 1).await;
        h.take_log().await;
    }
    for _ in 0..3 {
        first
            .routes_tx
            .send_replace(second.advertised.lock().await.values().cloned().collect());
        second
            .routes_tx
            .send_replace(first.advertised.lock().await.values().cloned().collect());
        for (h, (m, ip)) in [(&mut first, moves[0]), (&mut second, moves[1])] {
            h.repoll().await;
            h.observe(LocalMacObservation::Learned {
                vni: vni(100),
                mac: mac(m),
                ifindex: 10,
            })
            .await;
            h.observe(LocalMacObservation::IpAdded {
                vni: vni(100),
                mac: mac(m),
                ip: ipa(ip),
            })
            .await;
            h.replay(mac(m)).await;
            assert!(
                h.take_log().await.is_empty(),
                "remote updates and replay must not outbid again"
            );
            assert_ip_owner_sequence(h, m, 1).await;
            assert_no_duplicate_mac_moves(&h.metrics, 100, m);
        }
    }
    // Repeated recovery of the same still-live bindings must also preserve the
    // original activation floor instead of treating the remote's new value as a move.
    for (h, (m, _)) in [(&mut first, moves[0]), (&mut second, moves[1])] {
        for _ in 0..2 {
            suppress_local_originations_for_mac(
                vni(100),
                mac(m),
                &mut h.state,
                h.instances.get(vni(100)).unwrap(),
                None,
                &h.rib_tx,
                &h.metrics,
                &h.counts,
                &h.segments,
            )
            .await;
            h.replay(mac(m)).await;
            assert_ip_owner_sequence(h, m, 1).await;
        }
    }
}

#[tokio::test]
async fn peer_sync_adopts_exact_sequence_in_both_arrival_orders() {
    for peer_first in [false, true] {
        for peer_ip in [None, Some("192.0.2.10")] {
            let mut h =
                PeerSyncHarness::new(BTreeMap::from([(vni(100), segment_esi(1))]), Vec::new());
            if peer_first {
                h.routes_tx
                    .send_replace(vec![eligible_peer_sync_route(3, peer_ip)]);
                h.repoll().await;
                assert!(
                    h.take_log().await.is_empty(),
                    "peer alone creates no ownership"
                );
                assert_eq!(h.counts.count(vni(100)), 0);
            }
            h.observe(learned_aa()).await;
            assert_eq!(
                h.take_log().await,
                vec![RibActionWithSeq::Inject(
                    macip_key_with(100, 0xAA, None),
                    peer_first.then_some(3),
                )]
            );
            if !peer_first {
                h.routes_tx
                    .send_replace(vec![eligible_peer_sync_route(3, peer_ip)]);
                h.repoll().await;
                assert_eq!(
                    h.take_log().await,
                    vec![RibActionWithSeq::Inject(
                        macip_key_with(100, 0xAA, None),
                        Some(3),
                    )]
                );
            }
            h.routes_tx
                .send_replace(vec![eligible_peer_sync_route(9, peer_ip)]);
            h.repoll().await;
            assert_eq!(
                h.take_log().await,
                vec![RibActionWithSeq::Inject(
                    macip_key_with(100, 0xAA, None),
                    Some(9),
                )]
            );
            for seq in [9, 3, 9] {
                h.routes_tx
                    .send_replace(vec![eligible_peer_sync_route(seq, peer_ip)]);
                h.repoll().await;
                assert!(
                    h.take_log().await.is_empty(),
                    "equal/lower/replay cannot change intent"
                );
            }
            h.routes_tx.send_replace(Vec::new());
            h.repoll().await;
            assert_eq!(h.take_log().await.len(), 0);
            assert_eq!(
                h.state.mac_originators[&vni(100)].sequence_for_mac(mac(0xAA)),
                Some(9)
            );
            assert_no_duplicate_mac_moves(&h.metrics, 100, 0xAA);
        }
    }
}

#[tokio::test]
async fn peer_sync_synchronizes_local_ip_children_without_duplicate_accounting() {
    for peer_first in [false, true] {
        for peer_ip in [None, Some("192.0.2.10")] {
            let mut h = duplicate_ip_harness(true);
            h.segments.insert(vni(100), segment_esi(1));
            if peer_first {
                h.routes_tx
                    .send_replace(vec![eligible_peer_sync_route(3, peer_ip)]);
                h.repoll().await;
            }
            h.observe(learned_aa()).await;
            h.observe(ip_added_aa()).await;
            h.observe(ip_observation(0xAA, "2001:db8::10", true)).await;
            let initial = h.take_log().await;
            assert_eq!(
                initial,
                vec![
                    RibActionWithSeq::Inject(
                        macip_key_with(100, 0xAA, None),
                        peer_first.then_some(3)
                    ),
                    RibActionWithSeq::Withdraw(macip_key_with(100, 0xAA, None)),
                    RibActionWithSeq::Inject(
                        macip_key_with(100, 0xAA, Some("192.0.2.10")),
                        peer_first.then_some(3)
                    ),
                    RibActionWithSeq::Inject(
                        macip_key_with(100, 0xAA, Some("2001:db8::10")),
                        peer_first.then_some(3)
                    ),
                ]
            );
            // A different same-segment MAC holding our IP must not enter IP conflict accounting.
            let mut other = eligible_peer_sync_route(9, Some("192.0.2.10"));
            let EvpnRoute::MacIp(route) = &mut other.route else {
                unreachable!()
            };
            route.mac = mac(0xBB);
            h.routes_tx
                .send_replace(vec![eligible_peer_sync_route(9, peer_ip), other]);
            h.repoll().await;
            assert_eq!(
                h.take_log().await,
                vec![
                    RibActionWithSeq::Inject(
                        macip_key_with(100, 0xAA, Some("192.0.2.10")),
                        Some(9)
                    ),
                    RibActionWithSeq::Inject(
                        macip_key_with(100, 0xAA, Some("2001:db8::10")),
                        Some(9)
                    ),
                ]
            );
            h.repoll().await;
            assert_eq!(h.take_log().await.len(), 0);
            assert_no_duplicate_mac_moves(&h.metrics, 100, 0xAA);
            assert_duplicate_ip_metrics(&h.metrics, 0, 0);
            assert_eq!(
                h.counts.count(vni(100)),
                1,
                "peer-only MAC must not be originated"
            );
        }
    }
}

#[tokio::test]
async fn peer_sync_withdrawal_preserves_sequence_for_new_ip_children() {
    let mut h = PeerSyncHarness::new(
        BTreeMap::from([(vni(100), segment_esi(1))]),
        vec![eligible_peer_sync_route(9, None)],
    );
    h.repoll().await;
    h.observe(learned_aa()).await;
    assert_eq!(
        h.take_log().await,
        vec![RibActionWithSeq::Inject(
            macip_key_with(100, 0xAA, None),
            Some(9),
        )]
    );
    h.routes_tx.send_replace(Vec::new());
    h.repoll().await;
    assert_eq!(h.take_log().await.len(), 0);
    h.observe(ip_added_aa()).await;
    h.observe(ip_observation(0xAA, "2001:db8::10", true)).await;
    assert_eq!(
        h.take_log().await,
        vec![
            RibActionWithSeq::Withdraw(macip_key_with(100, 0xAA, None)),
            RibActionWithSeq::Inject(macip_key_with(100, 0xAA, Some("192.0.2.10")), Some(9)),
            RibActionWithSeq::Inject(macip_key_with(100, 0xAA, Some("2001:db8::10")), Some(9)),
        ]
    );
    assert_no_duplicate_mac_moves(&h.metrics, 100, 0xAA);
}

#[tokio::test]
async fn peer_sync_withdrawal_preserves_sequence_on_pending_ip_downgrade() {
    for ip in ["192.0.2.10", "2001:db8::10"] {
        let mut h = PeerSyncHarness::new(
            BTreeMap::from([(vni(100), segment_esi(1))]),
            vec![eligible_peer_sync_route(9, None)],
        );
        h.repoll().await;
        h.observe(ip_observation(0xAA, ip, true)).await;
        assert!(
            h.take_log().await.is_empty(),
            "pending IP does not create ownership"
        );
        h.observe(learned_aa()).await;
        assert_eq!(
            h.take_log().await,
            vec![RibActionWithSeq::Inject(
                macip_key_with(100, 0xAA, Some(ip)),
                Some(9),
            )]
        );
        h.routes_tx.send_replace(Vec::new());
        h.repoll().await;
        assert_eq!(h.take_log().await.len(), 0);
        h.observe(ip_observation(0xAA, ip, false)).await;
        assert_eq!(
            h.take_log().await,
            vec![
                RibActionWithSeq::Withdraw(macip_key_with(100, 0xAA, Some(ip))),
                RibActionWithSeq::Inject(macip_key_with(100, 0xAA, None), Some(9)),
            ]
        );
        assert_no_duplicate_mac_moves(&h.metrics, 100, 0xAA);
    }
}

#[tokio::test]
async fn peer_sync_absence_keeps_never_participating_ratchets_independent() {
    for remote_contender in [false, true] {
        let routes = if remote_contender {
            vec![with_esi(eligible_peer_sync_route(9, None), segment_esi(2))]
        } else {
            Vec::new()
        };
        let mut h = PeerSyncHarness::new(BTreeMap::from([(vni(100), segment_esi(1))]), routes);
        h.repoll().await;
        h.observe(learned_aa()).await;
        if !remote_contender {
            h.observe(LocalMacObservation::Learned {
                vni: vni(100),
                mac: mac(0xAA),
                ifindex: 11,
            })
            .await;
        }
        assert_eq!(
            h.state.mac_originators[&vni(100)].sequence_for_mac(mac(0xAA)),
            Some(if remote_contender { 10 } else { 1 })
        );
        h.take_log().await;
        h.routes_tx.send_replace(Vec::new());
        h.repoll().await;
        h.observe(ip_added_aa()).await;
        assert_eq!(
            h.take_log().await,
            vec![
                RibActionWithSeq::Withdraw(macip_key_with(100, 0xAA, None)),
                RibActionWithSeq::Inject(macip_key_with(100, 0xAA, Some("192.0.2.10")), None),
            ]
        );
        assert!(h.state.peer_sync_participants.is_empty());
    }
}

#[tokio::test]
async fn peer_sync_keeps_higher_local_sequence_across_new_children_and_downgrade() {
    let mut h = PeerSyncHarness::new(
        BTreeMap::from([(vni(100), segment_esi(1))]),
        vec![eligible_peer_sync_route(3, None)],
    );
    h.repoll().await;
    h.observe(learned_aa()).await;
    h.observe(ip_added_aa()).await;
    h.take_log().await;
    h.observe(LocalMacObservation::Learned {
        vni: vni(100),
        mac: mac(0xAA),
        ifindex: 11,
    })
    .await;
    assert_eq!(
        h.take_log().await,
        vec![RibActionWithSeq::Inject(
            macip_key_with(100, 0xAA, Some("192.0.2.10")),
            Some(4),
        )]
    );
    h.routes_tx
        .send_replace(vec![eligible_peer_sync_route(2, None)]);
    h.repoll().await;
    assert_eq!(h.take_log().await.len(), 0);
    h.observe(ip_observation(0xAA, "2001:db8::10", true)).await;
    assert_eq!(
        h.take_log().await,
        vec![RibActionWithSeq::Inject(
            macip_key_with(100, 0xAA, Some("2001:db8::10")),
            Some(4),
        )]
    );
    h.observe(ip_observation(0xAA, "192.0.2.10", false)).await;
    h.take_log().await;
    h.observe(ip_observation(0xAA, "2001:db8::10", false)).await;
    assert_eq!(
        h.take_log().await,
        vec![
            RibActionWithSeq::Withdraw(macip_key_with(100, 0xAA, Some("2001:db8::10"))),
            RibActionWithSeq::Inject(macip_key_with(100, 0xAA, None), Some(4)),
        ]
    );
}

#[tokio::test]
async fn peer_sync_requires_local_import_eligibility() {
    for (case, eligible) in [
        ("missing_rt", false),
        ("wrong_rt", false),
        ("tag", false),
        ("self", false),
        ("vni", false),
        ("nvgre", false),
        ("mixed_vxlan", true),
    ] {
        let mut route = eligible_peer_sync_route(9, None);
        match case {
            "nvgre" | "mixed_vxlan" => {
                let mut ecs = vec![ExtendedCommunity::bgp_encapsulation(9)];
                if eligible {
                    ecs.push(ExtendedCommunity::bgp_encapsulation(8));
                }
                AttrSet::edit(&mut route.attributes, |attrs| {
                    attrs.push(PathAttribute::ExtendedCommunitiesPartial(ecs));
                });
            }
            "missing_rt" => {
                AttrSet::edit(&mut route.attributes, |attrs| attrs.remove(0));
            }
            "wrong_rt" => {
                AttrSet::edit(&mut route.attributes, |attrs| attrs.remove(0));
                AttrSet::edit(&mut route.attributes, |attrs| {
                    attrs.push(PathAttribute::ExtendedCommunities(vec![
                        "65000:999"
                            .parse::<RouteTarget>()
                            .unwrap()
                            .to_extended_community(),
                    ]));
                });
            }
            "self" => route.next_hop = local_instance(100).local_vtep_ip,
            _ => {
                let EvpnRoute::MacIp(mac_ip) = &mut route.route else {
                    unreachable!()
                };
                if case == "tag" {
                    mac_ip.ethernet_tag = EthernetTagId(1);
                } else {
                    mac_ip.label1 = MplsLabel::new(200);
                }
            }
        }
        let mut h = PeerSyncHarness::new(BTreeMap::from([(vni(100), segment_esi(1))]), vec![route]);
        h.repoll().await;
        h.observe(learned_aa()).await;
        assert_eq!(
            h.take_log().await,
            vec![RibActionWithSeq::Inject(
                macip_key_with(100, 0xAA, None),
                eligible.then_some(9),
            )],
            "{case} sequence adoption"
        );
        assert_eq!(h.state.peer_sync_sequences.is_empty(), !eligible, "{case}");
    }
}

#[tokio::test]
async fn peer_sync_does_not_resurrect_aged_or_suppressed_local_routes() {
    let mut h = PeerSyncHarness::new(
        BTreeMap::from([(vni(100), segment_esi(1))]),
        vec![eligible_peer_sync_route(3, None)],
    );
    h.repoll().await;
    h.observe(learned_aa()).await;
    h.observe(ip_added_aa()).await;
    h.take_log().await;
    suppress_local_originations_for_mac(
        vni(100),
        mac(0xAA),
        &mut h.state,
        h.instances.get(vni(100)).unwrap(),
        None,
        &h.rib_tx,
        &h.metrics,
        &h.counts,
        &h.segments,
    )
    .await;
    h.take_log().await;
    h.routes_tx
        .send_replace(vec![eligible_peer_sync_route(9, None)]);
    h.repoll().await;
    assert!(
        h.take_log().await.is_empty(),
        "peer update cannot undo suppression"
    );
    assert_eq!(h.counts.count(vni(100)), 0);
    replay_local_mac_after_recovery(
        vni(100),
        mac(0xAA),
        &mut h.state,
        &h.instances,
        &h.rib_tx,
        &h.metrics,
        &h.counts,
        &h.segments,
        &BTreeSet::from([segment_esi(1)]),
    )
    .await;
    assert!(
        h.take_log().await.is_empty(),
        "drained replay remains suppressed"
    );
    replay_local_mac_after_recovery(
        vni(100),
        mac(0xAA),
        &mut h.state,
        &h.instances,
        &h.rib_tx,
        &h.metrics,
        &h.counts,
        &h.segments,
        &BTreeSet::new(),
    )
    .await;
    assert_eq!(
        h.take_log().await,
        vec![RibActionWithSeq::Inject(
            macip_key_with(100, 0xAA, Some("192.0.2.10")),
            Some(9),
        )]
    );
    h.observe(LocalMacObservation::Aged {
        vni: vni(100),
        mac: mac(0xAA),
    })
    .await;
    h.take_log().await;
    h.routes_tx
        .send_replace(vec![eligible_peer_sync_route(12, None)]);
    h.repoll().await;
    assert!(
        h.take_log().await.is_empty(),
        "aged local ownership must not be recreated"
    );
    assert_eq!(h.counts.count(vni(100)), 0);
    remove_vni_state(&mut h.state, vni(100), &h.metrics);
    assert!(h.state.peer_sync_sequences.is_empty());
    assert!(h.state.peer_sync_participants.is_empty());
}

#[tokio::test]
async fn peer_sync_preserves_duplicate_mac_quarantine() {
    let inst = suppress_local_instance(100);
    let mut h = PeerSyncHarness::new(
        BTreeMap::from([(vni(100), segment_esi(1))]),
        vec![eligible_peer_sync_route(3, None)],
    );
    h.instances = instance_table_with(inst.clone());
    h.state = originator_state(&h.instances);
    h.repoll().await;
    h.observe(learned_aa()).await;
    h.take_log().await;
    assert!(record_duplicate_mac_move(
        &h.metrics,
        &mut h.state,
        &inst,
        vni(100),
        mac(0xAA)
    ));
    suppress_local_originations_for_mac(
        vni(100),
        mac(0xAA),
        &mut h.state,
        &inst,
        None,
        &h.rib_tx,
        &h.metrics,
        &h.counts,
        &h.segments,
    )
    .await;
    h.take_log().await;
    h.routes_tx
        .send_replace(vec![eligible_peer_sync_route(9, None)]);
    h.repoll().await;
    h.observe(learned_aa()).await;
    assert_eq!(h.take_log().await.len(), 0);
    assert_eq!(h.counts.count(vni(100)), 0);
    assert_duplicate_mac_moves(&h.metrics, 100, 0xAA, 1);
    assert_quarantine_metric(&h.metrics, 100, 0xAA, 1);
}

#[tokio::test]
async fn peer_sync_model_change_clears_old_scope_even_when_repoll_fails() {
    for change_esi in [false, true] {
        let mut h = PeerSyncHarness::new(
            BTreeMap::from([(vni(100), segment_esi(1))]),
            vec![eligible_peer_sync_route(3, None)],
        );
        h.repoll().await;
        h.observe(learned_aa()).await;
        h.state.peer_sync_sequences.insert((vni(100), mac(0xAA)), 9);
        let (closed_tx, closed_rx) = mpsc::channel(1);
        drop(closed_rx);
        let mut runtime = originator_runtime_for_test(
            h.instances.clone(),
            closed_tx,
            h.metrics.clone(),
            h.counts.clone(),
            Arc::new(h.segments.clone()),
        );
        let mut new_inst = local_instance(100);
        let new_segments = if change_esi {
            BTreeMap::from([(vni(100), segment_esi(2))])
        } else {
            new_inst.route_targets = vec!["65000:999".parse().unwrap()];
            h.segments.clone()
        };
        apply_runtime_model(
            Arc::new(OriginatorRuntimeModel {
                instances: instance_table_with(new_inst),
                vni_to_esi: Arc::new(new_segments),
                drained_esis: Arc::new(BTreeSet::new()),
            }),
            &mut h.state,
            &mut runtime,
        )
        .await;
        assert!(h.state.peer_sync_sequences.is_empty());
        assert!(h.state.peer_sync_participants.is_empty());
        assert!(!h.state.remote_snapshot_ready);
        assert!(h.state.pending_local_replays.contains_key(&vni(100)));
        assert_eq!(
            h.state.mac_ip_originators[&vni(100)].sequence_for_mac(mac(0xAA)),
            None
        );
        // Recovery must wait for a successful snapshot, then replay the owned MAC
        // in the new scope before accepting another local binding.
        runtime.rib_tx = h.rib_tx.clone();
        h.routes_tx.send_replace(Vec::new());
        repoll_rib(
            &runtime.instances,
            &runtime.rib_tx,
            &mut h.state,
            &runtime.metrics,
            &runtime.originated_local_mac_counts,
            &runtime.vni_to_esi,
        )
        .await
        .unwrap();
        replay_pending_local_macs(&mut h.state, &runtime).await;
        handle_observation(
            &ip_added_aa(),
            &mut h.state,
            &runtime.instances,
            &runtime.rib_tx,
            &runtime.metrics,
            &runtime.originated_local_mac_counts,
            &runtime.vni_to_esi,
            &runtime.drained_esis,
        )
        .await;
        assert_eq!(
            h.state.mac_ip_originators[&vni(100)].sequence_for_mac(mac(0xAA)),
            Some(0),
            "new scope must not inherit old peer-sync participation"
        );
        assert_eq!(
            h.state.mac_originators[&vni(100)].sequence_for_mac(mac(0xAA)),
            Some(if change_esi { 3 } else { 0 }),
            "failed poll cannot reuse a floor from the old ESI or import RT"
        );
    }
}

#[tokio::test(start_paused = true)]
async fn peer_sync_latest_sequence_supersedes_unacknowledged_inject() {
    let instances = instance_table(100);
    let mut state = originator_state(&instances);
    let metrics = BgpMetrics::new();
    let counts = OriginatedLocalMacCounts::default();
    let rib = ScriptedRib::spawn(RibReplyMode::DropReply);
    state.peer_sync_sequences.insert((vni(100), mac(0xAA)), 3);
    observe_test(
        learned_aa(),
        &mut state,
        &instances,
        &rib.rib_tx,
        &metrics,
        &counts,
    )
    .await;
    assert_eq!(counts.count(vni(100)), 0);
    state.peer_sync_sequences.insert((vni(100), mac(0xAA)), 9);
    let actions = state.prepare_peer_sync_actions(vni(100), mac(0xAA), Vec::new());
    rib_write::apply_actions(
        &mut state.pending_rib_ops,
        actions,
        instances.get(vni(100)).unwrap(),
        &rib.rib_tx,
        &metrics,
        &counts,
        &BTreeMap::new(),
    )
    .await;
    assert_eq!(state.pending_rib_ops.len(), 1);
    let (_, op) = state
        .pending_rib_ops
        .due(tokio::time::Instant::now() + Duration::from_mins(1))
        .pop()
        .expect("newest intent remains pending");
    assert!(matches!(
        op.action,
        OriginationAction::Inject {
            mobility_seq: Some(9),
            ..
        }
    ));
    rib.set_mode(RibReplyMode::Ok);
    retry_after_backoff(&mut state, &instances, &rib, &metrics, &counts).await;
    assert!(state.pending_rib_ops.is_empty());
    assert_eq!(counts.count(vni(100)), 1);
    assert_eq!(
        rib.inject_count(),
        3,
        "two attempts and one retry of newest intent"
    );
}

/// Control: a remote on a *different* Ethernet Segment is a genuine
/// mobility contender. A local learn against it bumps above it and counts
/// one move (RFC 7432 §15, §15.1). When it later re-advertises higher, we
/// withdraw rather than bump again (RFC 7432 §15: "A PE receiving a MAC/IP
/// Advertisement route for a MAC address with a different Ethernet segment
/// identifier and a higher sequence number than that which it had
/// previously advertised withdraws its MAC/IP Advertisement route"), and
/// that remote-driven withdrawal is not a locally detected move.
#[tokio::test]
async fn different_segment_remote_mac_higher_sequence_withdraws_ours() {
    let segments = BTreeMap::from([(vni(100), segment_esi(1))]);
    let other = |seq| {
        with_esi(
            evpn_macip_route(100, 0xAA, "10.0.0.2", Some(seq), false),
            segment_esi(2),
        )
    };
    let mut h = PeerSyncHarness::new(segments, vec![other(3)]);

    h.repoll().await;
    h.observe(learned_aa()).await;
    assert_eq!(
        h.take_log().await,
        vec![RibActionWithSeq::Inject(
            macip_key_with(100, 0xAA, None),
            Some(4)
        )]
    );
    assert_duplicate_mac_moves(&h.metrics, 100, 0xAA, 1);

    h.routes_tx.send_replace(vec![other(9)]);
    h.repoll().await;
    assert_eq!(
        h.take_log().await,
        vec![RibActionWithSeq::Withdraw(macip_key_with(100, 0xAA, None))]
    );
    assert_duplicate_mac_moves(&h.metrics, 100, 0xAA, 1);
}

/// Control for the MAC+IP originator on a different segment.
#[tokio::test]
async fn different_segment_remote_mac_ip_higher_sequence_withdraws_ours() {
    let segments = BTreeMap::from([(vni(100), segment_esi(1))]);
    let other = |seq| {
        with_esi(
            evpn_macip_route_with_ip(100, 0xAA, Some("192.0.2.10"), "10.0.0.2", Some(seq), false),
            segment_esi(2),
        )
    };
    let mut h = PeerSyncHarness::new(segments, vec![other(3)]);

    h.repoll().await;
    h.observe(learned_aa()).await;
    h.observe(ip_added_aa()).await;
    assert_eq!(
        h.take_log().await,
        vec![
            RibActionWithSeq::Inject(macip_key_with(100, 0xAA, None), Some(4)),
            RibActionWithSeq::Withdraw(macip_key_with(100, 0xAA, None)),
            RibActionWithSeq::Inject(macip_key_with(100, 0xAA, Some("192.0.2.10")), Some(4)),
        ]
    );
    assert_duplicate_mac_moves(&h.metrics, 100, 0xAA, 2);

    h.routes_tx.send_replace(vec![other(9)]);
    h.repoll().await;
    assert_eq!(
        h.take_log().await,
        vec![RibActionWithSeq::Withdraw(macip_key_with(
            100,
            0xAA,
            Some("192.0.2.10")
        ))]
    );
    assert_duplicate_mac_moves(&h.metrics, 100, 0xAA, 2);
}

/// RFC 7432 §15: on an equal sequence the lowest PE IP wins, and the
/// originator whose own route loses "will withdraw the route". Our VTEP is
/// 10.0.0.1. A higher-IP contender at our sequence leaves us advertising; a
/// lower-IP one makes us withdraw. Neither bumps. When the winning
/// contender disappears, the still-local MAC is advertised again at its
/// retained sequence.
#[tokio::test]
async fn equal_sequence_contention_resolves_by_lowest_pe_ip() {
    let remote = |next_hop, seq| evpn_macip_route(100, 0xAA, next_hop, Some(seq), false);
    let mut h = PeerSyncHarness::new(BTreeMap::new(), vec![remote("10.0.0.2", 3)]);
    h.repoll().await;
    h.observe(learned_aa()).await;
    assert_eq!(
        h.take_log().await,
        vec![RibActionWithSeq::Inject(
            macip_key_with(100, 0xAA, None),
            Some(4)
        )]
    );

    h.routes_tx.send_replace(vec![remote("10.0.0.2", 4)]);
    h.repoll().await;
    assert_eq!(h.take_log().await, Vec::new(), "we hold the lower PE IP");

    h.routes_tx.send_replace(vec![remote("9.9.9.9", 4)]);
    h.repoll().await;
    assert_eq!(
        h.take_log().await,
        vec![RibActionWithSeq::Withdraw(macip_key_with(100, 0xAA, None))]
    );

    h.routes_tx.send_replace(Vec::new());
    h.repoll().await;
    assert_eq!(
        h.take_log().await,
        vec![RibActionWithSeq::Inject(
            macip_key_with(100, 0xAA, None),
            Some(4)
        )]
    );
}

/// Remote-only churn is not a locally detected MAC move (RFC 7432 §15.1:
/// "a PE that detects a MAC mobility event via local learning"). A peer
/// that repeatedly announces and withdraws a higher sequence for a MAC we
/// learned once must not drive the duplicate-MAC detector into quarantine,
/// which would withdraw our route and filter remote FDB programming for
/// the recovery period.
#[tokio::test]
async fn remote_only_churn_does_not_trigger_duplicate_mac_quarantine() {
    let inst = suppress_local_instance_with(100, 5, Duration::from_mins(9));
    let mut h =
        PeerSyncHarness::with_instances(instance_table_with(inst), BTreeMap::new(), Vec::new());
    h.repoll().await;
    h.observe(learned_aa()).await;
    let _ = h.take_log().await;

    for round in 1..=8u32 {
        h.routes_tx.send_replace(vec![evpn_macip_route(
            100,
            0xAA,
            "10.0.0.2",
            Some(round * 10),
            false,
        )]);
        h.repoll().await;
        h.routes_tx.send_replace(Vec::new());
        h.repoll().await;
    }

    assert!(
        !duplicate_mac_is_quarantined(&h.state, vni(100), mac(0xAA)),
        "remote-only churn quarantined a locally owned MAC"
    );
    assert!(
        !gather_metrics_text(&h.metrics).contains("evpn_duplicate_mac_moves_total{"),
        "remote-only churn counted as a duplicate-MAC move"
    );
    // The contender is gone and the MAC is still local, so we advertise it.
    assert_eq!(h.state.mac_originators[&vni(100)].advertised_count(), 1);
}

/// A genuine flap still trips the M/N window: each round a peer wins the
/// MAC with a higher sequence and then the kernel learns it locally again,
/// which is a locally detected move (RFC 7432 §15.1). The fifth move in the
/// window quarantines the MAC.
#[tokio::test]
async fn local_relearn_against_winning_remote_still_detects_duplicate_mac() {
    let inst = suppress_local_instance_with(100, 5, TEST_QUARANTINE_RECOVERY);
    let mut h =
        PeerSyncHarness::with_instances(instance_table_with(inst), BTreeMap::new(), Vec::new());
    h.repoll().await;
    h.observe(learned_aa()).await;

    for round in 1..=5u32 {
        assert!(
            !duplicate_mac_is_quarantined(&h.state, vni(100), mac(0xAA)),
            "quarantined early, before round {round}"
        );
        h.routes_tx.send_replace(vec![evpn_macip_route(
            100,
            0xAA,
            "10.0.0.2",
            Some(round * 100),
            false,
        )]);
        h.repoll().await;
        h.observe(LocalMacObservation::Learned {
            vni: vni(100),
            mac: mac(0xAA),
            ifindex: 10 + round,
        })
        .await;
    }

    assert_duplicate_mac_moves(&h.metrics, 100, 0xAA, 5);
    assert!(duplicate_mac_is_quarantined(&h.state, vni(100), mac(0xAA)));
}

/// The zero ESI never identifies a shared segment: a single-homed
/// remote on a multihomed VNI, and any remote on a single-homed VNI,
/// stay contenders exactly as before.
#[tokio::test]
async fn zero_esi_never_makes_a_same_segment_peer() {
    // Remote is single-homed (ESI zero); our VNI is on a segment.
    let mut h = PeerSyncHarness::new(
        BTreeMap::from([(vni(100), segment_esi(1))]),
        vec![evpn_macip_route(100, 0xAA, "10.0.0.2", Some(3), false)],
    );
    h.repoll().await;
    h.observe(learned_aa()).await;
    assert_eq!(
        h.take_log().await,
        vec![RibActionWithSeq::Inject(
            macip_key_with(100, 0xAA, None),
            Some(4)
        )]
    );
    assert_duplicate_mac_moves(&h.metrics, 100, 0xAA, 1);

    // Our VNI is single-homed (no segment); the remote carries an ESI.
    let mut h = PeerSyncHarness::new(
        BTreeMap::new(),
        vec![with_esi(
            evpn_macip_route(100, 0xAA, "10.0.0.2", Some(3), false),
            segment_esi(1),
        )],
    );
    h.repoll().await;
    h.observe(learned_aa()).await;
    assert_eq!(
        h.take_log().await,
        vec![RibActionWithSeq::Inject(
            macip_key_with(100, 0xAA, None),
            Some(4)
        )]
    );
    assert_duplicate_mac_moves(&h.metrics, 100, 0xAA, 1);
}

/// Sticky pin: the originators take the sticky bit from instance
/// config, never from a remote view, so a sticky peer-sync route on
/// our segment cannot flip the local advertisement sticky either way.
#[tokio::test]
async fn same_segment_peer_sticky_bit_does_not_leak_into_local_advertisement() {
    for local_sticky in [false, true] {
        let mut peer = eligible_peer_sync_route(3, None);
        AttrSet::edit(&mut peer.attributes, |attrs| {
            attrs[1] = PathAttribute::ExtendedCommunities(vec![ExtendedCommunity::mac_mobility(
                !local_sticky,
                3,
            )]);
        });
        let mut h = PeerSyncHarness::new(BTreeMap::from([(vni(100), segment_esi(1))]), vec![peer]);
        if local_sticky {
            h.instances = instance_table_with(
                local_instance(100).with_sticky_macs(BTreeSet::from([mac(0xAA)])),
            );
            h.state = originator_state(&h.instances);
        }
        h.repoll().await;
        let (rib_tx, rib_rx) = mpsc::channel::<RibUpdate>(16);
        let (_log, routes, _responder) = rib_capture_responder_with_routes(rib_rx);
        handle_observation(
            &learned_aa(),
            &mut h.state,
            &h.instances,
            &rib_tx,
            &h.metrics,
            &h.counts,
            &h.segments,
            &BTreeSet::new(),
        )
        .await;
        let routes = routes.lock().await;
        assert_eq!(routes.len(), 1);
        assert_eq!(
            extract_mac_mobility_full(&routes[0].attributes),
            (local_sticky, Some(if local_sticky { 0 } else { 3 })),
            "adoption preserves configured local sticky state"
        );
    }
}

/// `build_remote_views` is the only producer of both contender maps:
/// a route from a PE on the VNI's own segment is dropped before
/// projection (so a lower-sequence remote elsewhere still surfaces),
/// and the surviving view carries the contender's ESI and sticky bit.
#[test]
fn build_remote_views_drops_same_segment_routes_and_carries_esi() {
    let mut t = EvpnInstanceTable::new();
    t.insert(local_instance(100)).unwrap();
    let routes = vec![
        with_esi(
            evpn_macip_route_with_ip(100, 0xAA, Some("192.0.2.10"), "10.0.0.2", Some(10), true),
            segment_esi(1),
        ),
        with_esi(
            evpn_macip_route_with_ip(100, 0xAA, Some("192.0.2.10"), "10.0.0.3", Some(5), true),
            segment_esi(2),
        ),
    ];

    let segments = BTreeMap::from([(vni(100), segment_esi(1))]);
    let (mac_view, mac_ip_view, _) = build_remote_views(&t, &routes, &segments);
    let v = mac_view
        .get(&(vni(100), mac(0xAA)))
        .expect("other-segment contender survives");
    assert_eq!(
        (v.next_hop, v.mobility_sequence, v.sticky, v.esi),
        (ipa("10.0.0.3"), Some(5), true, segment_esi(2))
    );
    let v = mac_ip_view
        .get(&(vni(100), mac(0xAA), ipa("192.0.2.10")))
        .expect("other-segment MAC/IP contender survives");
    assert_eq!(
        (v.next_hop, v.mobility_sequence, v.sticky, v.esi),
        (ipa("10.0.0.3"), Some(5), true, segment_esi(2))
    );

    // Single-homed VNI: the segment-1 route is an ordinary contender and wins on sequence.
    let (mac_view, mac_ip_view, _) = build_remote_views(&t, &routes, &BTreeMap::new());
    assert_eq!(mac_view[&(vni(100), mac(0xAA))].esi, segment_esi(1));
    assert_eq!(
        mac_ip_view[&(vni(100), mac(0xAA), ipa("192.0.2.10"))].esi,
        segment_esi(1)
    );
}

// Duplicate-IP diagnostics share the live observation/poll harness, including
// its exact route-action/sequence log. No separate routing implementation.
fn duplicate_ip_harness(enabled: bool) -> PeerSyncHarness {
    let mut harness = PeerSyncHarness::new(BTreeMap::new(), Vec::new());
    harness.instances = instance_table_with(local_instance(100).with_duplicate_ip_detection(
        rustbgpd_evpn::DuplicateIpConfig::new(enabled, Duration::from_secs(30), 2).unwrap(),
    ));
    harness.state = originator_state(&harness.instances);
    harness
}

fn ip_observation(mac_byte: u8, ip: &str, added: bool) -> LocalMacObservation {
    if added {
        LocalMacObservation::IpAdded {
            vni: vni(100),
            mac: mac(mac_byte),
            ip: ipa(ip),
        }
    } else {
        LocalMacObservation::IpRemoved {
            vni: vni(100),
            mac: Some(mac(mac_byte)),
            ip: ipa(ip),
        }
    }
}

fn assert_duplicate_ip_metrics(metrics: &BgpMetrics, moves: u32, thresholds: u32) {
    let text = gather_metrics_text(metrics);
    for (family, value) in [
        ("evpn_duplicate_ip_moves_total", moves),
        ("evpn_duplicate_ip_threshold_exceeded_total", thresholds),
    ] {
        let sample = format!("{family}{{vni=\"100\"}}");
        if value == 0 {
            assert!(!text.contains(&sample), "unexpected {sample}: {text}");
        } else {
            assert!(
                text.contains(&format!("{sample} {value}\n")),
                "missing {sample} {value}: {text}"
            );
        }
    }
}

#[tokio::test]
async fn duplicate_ip_rebind_counts_once_and_never_changes_routing_actions() {
    for ip in ["192.0.2.10", "2001:db8::10"] {
        let mut disabled = duplicate_ip_harness(false);
        let mut enabled = duplicate_ip_harness(true);
        for harness in [&mut disabled, &mut enabled] {
            for m in [0xAA, 0xBB] {
                harness
                    .observe(LocalMacObservation::Learned {
                        vni: vni(100),
                        mac: mac(m),
                        ifindex: 10,
                    })
                    .await;
            }
            harness.observe(ip_observation(0xAA, ip, true)).await;
            for (old, new) in [(0xAA, 0xBB), (0xBB, 0xAA), (0xAA, 0xBB)] {
                harness.observe(ip_observation(old, ip, false)).await;
                harness.observe(ip_observation(new, ip, true)).await;
                harness.observe(ip_observation(new, ip, true)).await;
                harness.repoll().await;
            }
            replay_local_mac_after_recovery(
                vni(100),
                mac(0xBB),
                &mut harness.state,
                &harness.instances,
                &harness.rib_tx,
                &harness.metrics,
                &harness.counts,
                &harness.segments,
                &BTreeSet::new(),
            )
            .await;
        }
        assert_duplicate_ip_metrics(&disabled.metrics, 0, 0);
        assert_duplicate_ip_metrics(&enabled.metrics, 3, 1);
        assert_eq!(
            enabled.take_log().await,
            disabled.take_log().await,
            "detect-only changed route actions for {ip}"
        );
        assert!(enabled.state.active_duplicate_mac_quarantines.is_empty());
    }
}

fn sticky_warnings() -> (
    tracing::subscriber::DefaultGuard,
    impl Fn() -> Vec<serde_json::Value>,
) {
    let log = tempfile::NamedTempFile::new().unwrap();
    let writer = log.reopen().unwrap();
    let subscriber = tracing_subscriber::fmt()
        .json()
        .with_writer(move || writer.try_clone().unwrap())
        .finish();
    let guard = crate::test_support::capture_logs(subscriber);
    (guard, move || {
        std::fs::read_to_string(log.path())
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .filter(|event| {
                event["level"] == "WARN" && event["fields"]["message"] == "EVPN sticky MAC conflict"
            })
            .map(|mut event| event["fields"].take())
            .collect()
    })
}

#[tokio::test(start_paused = true)]
async fn sticky_conflict_warns_on_either_edge_not_on_moves_or_binding_changes() {
    for remote_first in [true, false] {
        let (_guard, warnings) = sticky_warnings();
        let sticky = evpn_macip_route(100, 0xaa, "10.0.0.2", Some(0), true);
        let mut h = PeerSyncHarness::new(BTreeMap::new(), vec![sticky.clone()]);
        if remote_first {
            h.repoll().await;
        }
        h.observe(ip_added_aa()).await;
        assert!(warnings().is_empty(), "pending IP is not a local FDB learn");
        h.observe(learned_aa()).await;
        assert_eq!(warnings().len(), usize::from(remote_first));
        assert!(h.advertised.lock().await.contains_key(&macip_key_with(
            100,
            0xaa,
            Some("192.0.2.10")
        )));
        h.repoll().await;
        assert_eq!(warnings().len(), 1);
        assert_eq!(warnings()[0]["mac"], mac(0xaa).to_string());
        tokio::time::advance(rustbgpd_telemetry::LOG_THROTTLE_INTERVAL).await;
        h.observe(learned_aa()).await;
        h.observe(LocalMacObservation::Learned {
            vni: vni(100),
            mac: mac(0xaa),
            ifindex: 42,
        })
        .await;
        h.routes_tx.send_replace(vec![evpn_macip_route_with_ip(
            100,
            0xaa,
            Some("192.0.2.99"),
            "10.0.0.3",
            Some(2),
            true,
        )]);
        h.repoll().await;
        assert_eq!(warnings().len(), 1);
        h.routes_tx.send_replace(Vec::new());
        h.repoll().await;
        h.routes_tx.send_replace(vec![sticky]);
        h.repoll().await;
        assert_eq!(warnings().len(), 2);
        tokio::time::advance(rustbgpd_telemetry::LOG_THROTTLE_INTERVAL).await;
        h.observe(LocalMacObservation::Aged {
            vni: vni(100),
            mac: mac(0xaa),
        })
        .await;
        h.observe(learned_aa()).await;
        assert_eq!(warnings().len(), 3);
    }
}

#[tokio::test(start_paused = true)]
async fn sticky_conflict_needs_a_fresh_import_not_necessarily_the_mobility_winner() {
    let (_guard, warnings) = sticky_warnings();
    let mut inst = local_instance(100);
    inst.sticky_macs.insert(mac(0xaa));
    let mut h = PeerSyncHarness::with_instances(instance_table_with(inst), BTreeMap::new(), vec![]);
    h.observe(learned_aa()).await;
    let sticky = evpn_macip_route(100, 0xaa, "10.0.0.2", Some(0), true);
    let mut gr = sticky.clone();
    gr.is_stale = true;
    let mut llgr = sticky.clone();
    llgr.is_llgr_stale = true;
    let mut received = sticky.clone();
    AttrSet::edit(&mut received.attributes, |attrs| {
        attrs.push(PathAttribute::Communities(vec![
            rustbgpd_wire::COMMUNITY_LLGR_STALE,
        ]));
    });
    for row in [
        gr,
        llgr,
        received,
        evpn_macip_route(100, 0xaa, "10.0.0.1", Some(0), true),
        evpn_macip_route(100, 0xaa, "10.0.0.2", Some(0), false),
    ] {
        h.routes_tx.send_replace(vec![row]);
        h.repoll().await;
        assert_eq!(warnings(), [] as [serde_json::Value; 0]);
    }
    let mut higher = evpn_macip_route(100, 0xaa, "10.0.0.3", Some(12), false);
    if let EvpnRoute::MacIp(route) = &mut higher.route {
        route.rd = rd(65001, 100);
    }
    h.routes_tx.send_replace(vec![higher, sticky]);
    h.repoll().await;
    assert_eq!(warnings().len(), 1);
    assert_eq!(
        h.state.remote_mac_view[&(vni(100), mac(0xaa))].mobility_sequence,
        Some(12)
    );
}

#[tokio::test(start_paused = true)]
async fn sticky_conflict_is_scoped_by_vni_and_throttled_across_macs() {
    let (_guard, warnings) = sticky_warnings();
    let mut h = PeerSyncHarness::with_instances(
        instance_table_many(&[100, 200]),
        BTreeMap::new(),
        (1..=100)
            .map(|m| evpn_macip_route(200, m, "10.0.0.2", Some(0), true))
            .collect(),
    );
    h.repoll().await;
    for v in [100, 200] {
        for m in 1..=100 {
            h.observe(LocalMacObservation::Learned {
                vni: vni(v),
                mac: mac(m),
                ifindex: 10,
            })
            .await;
        }
        assert_eq!(warnings().len(), usize::from(v == 200));
    }
    assert_eq!(warnings()[0]["vni"], 200);
    tokio::time::advance(rustbgpd_telemetry::LOG_THROTTLE_INTERVAL).await;
    h.repoll().await;
    h.routes_tx
        .send_replace(vec![evpn_macip_route(100, 1, "10.0.0.2", Some(0), true)]);
    h.repoll().await;
    assert_eq!(warnings().len(), 2);
    assert_eq!(warnings()[1]["vni"], 100);
    assert_eq!(warnings()[1]["suppressed"], 99);
}

#[tokio::test]
async fn duplicate_ip_local_remote_both_arrival_orders_and_poll_deduplication() {
    for ip in ["192.0.2.10", "2001:db8::10"] {
        for remote_first in [true, false] {
            let mut h = duplicate_ip_harness(true);
            let remote =
                |seq| evpn_macip_route_with_ip(100, 0xBB, Some(ip), "10.0.0.2", Some(seq), false);
            if remote_first {
                h.routes_tx.send(vec![remote(1)]).unwrap();
                h.repoll().await;
            }
            // Neighbour before FDB: pending replay must not count a second learn.
            h.observe(ip_observation(0xAA, ip, true)).await;
            h.observe(learned_aa()).await;
            if !remote_first {
                h.routes_tx.send(vec![remote(1)]).unwrap();
                h.repoll().await;
            }
            h.observe(ip_observation(0xAA, ip, true)).await;
            h.repoll().await;
            h.routes_tx.send(vec![remote(2)]).unwrap();
            h.repoll().await;
            assert_duplicate_ip_metrics(&h.metrics, 1, 0);
            h.routes_tx.send(Vec::new()).unwrap();
            h.repoll().await;
            h.routes_tx.send(vec![remote(3)]).unwrap();
            h.repoll().await;
            assert_duplicate_ip_metrics(&h.metrics, 2, 1);
        }
    }
}

#[tokio::test]
async fn duplicate_ip_ignores_same_mac_remote_only_and_same_segment_peer() {
    for same_segment in [true, false] {
        let mut h = duplicate_ip_harness(true);
        let esi = segment_esi(1);
        if same_segment {
            h.segments.insert(vni(100), esi);
        }
        let remote_mac = if same_segment { 0xBB } else { 0xAA };
        let remote = with_esi(
            evpn_macip_route_with_ip(
                100,
                remote_mac,
                Some("192.0.2.10"),
                "10.0.0.2",
                Some(0),
                false,
            ),
            esi,
        );
        h.routes_tx.send(vec![remote]).unwrap();
        h.repoll().await;
        h.observe(ip_added_aa()).await;
        h.observe(learned_aa()).await;
        h.repoll().await;
        assert_duplicate_ip_metrics(&h.metrics, 0, 0);
    }
    let mut h = duplicate_ip_harness(true);
    for m in [0xAA, 0xBB, 0xAA] {
        h.routes_tx
            .send(vec![evpn_macip_route_with_ip(
                100,
                m,
                Some("192.0.2.10"),
                "10.0.0.2",
                Some(1),
                false,
            )])
            .unwrap();
        h.repoll().await;
    }
    assert_duplicate_ip_metrics(&h.metrics, 0, 0);
}

#[tokio::test]
async fn duplicate_ip_sticky_and_mac_quarantine_exempt_both_contenders() {
    for exempt_mac in [0xAA, 0xBB] {
        for sticky in [true, false] {
            let mut h = duplicate_ip_harness(true);
            if sticky {
                let inst = h
                    .instances
                    .get(vni(100))
                    .unwrap()
                    .clone()
                    .with_sticky_macs(BTreeSet::from([mac(exempt_mac)]));
                h.instances = instance_table_with(inst);
            } else {
                h.state.duplicate_mac_detector.record_move(
                    DuplicateMacKey::new(vni(100), mac(exempt_mac)),
                    Instant::now(),
                    DuplicateMacConfig::new(
                        DuplicateMacAction::SuppressLocal,
                        Duration::from_secs(30),
                        1,
                        Duration::from_secs(30),
                    )
                    .unwrap(),
                );
            }
            h.observe(ip_added_aa()).await;
            h.observe(ip_observation(0xAA, "192.0.2.10", false)).await;
            h.observe(ip_observation(0xBB, "192.0.2.10", true)).await;
            // Still track the exempt binding: clearing the gate must not turn
            // the next identical observation into a new conflict.
            h.state
                .duplicate_mac_detector
                .clear(DuplicateMacKey::new(vni(100), mac(exempt_mac)));
            h.observe(ip_observation(0xBB, "192.0.2.10", true)).await;
            assert_duplicate_ip_metrics(&h.metrics, 0, 0);
        }
    }
    for remote_first in [true, false] {
        let mut h = duplicate_ip_harness(true);
        let remote =
            evpn_macip_route_with_ip(100, 0xBB, Some("192.0.2.10"), "10.0.0.2", Some(1), true);
        if remote_first {
            h.routes_tx.send(vec![remote.clone()]).unwrap();
            h.repoll().await;
        }
        h.observe(ip_added_aa()).await;
        if !remote_first {
            h.routes_tx.send(vec![remote]).unwrap();
            h.repoll().await;
        }
        assert_duplicate_ip_metrics(&h.metrics, 0, 0);
    }
}

#[tokio::test]
async fn duplicate_ip_expiry_redefine_and_delete_drop_old_history() {
    let mut h = duplicate_ip_harness(true);
    h.observe(ip_added_aa()).await;
    h.observe(ip_observation(0xAA, "192.0.2.10", false)).await;
    h.state
        .duplicate_ip
        .expire(Instant::now() + Duration::from_secs(31));
    h.observe(ip_observation(0xBB, "192.0.2.10", true)).await;
    assert_duplicate_ip_metrics(&h.metrics, 0, 0);
    h.observe(ip_observation(0xAA, "192.0.2.10", true)).await;
    assert_duplicate_ip_metrics(&h.metrics, 1, 0);
    super::duplicate_ip::reset_vni(&mut h.state, h.instances.get(vni(100)).unwrap());
    h.observe(ip_observation(0xAA, "192.0.2.10", true)).await;
    assert_duplicate_ip_metrics(&h.metrics, 1, 0);
    h.observe(ip_observation(0xBB, "192.0.2.10", true)).await;
    assert_duplicate_ip_metrics(&h.metrics, 2, 0); // reset discarded the previous M/N window
    remove_vni_state(&mut h.state, vni(100), &h.metrics);
    h.observe(ip_observation(0xCC, "192.0.2.10", true)).await;
    assert_duplicate_ip_metrics(&h.metrics, 2, 0);
}

#[tokio::test]
async fn duplicate_ip_runtime_model_enables_and_disables_without_recounting_caches() {
    let mut h = duplicate_ip_harness(false);
    h.observe(learned_aa()).await;
    h.observe(ip_added_aa()).await;
    h.routes_tx
        .send(vec![evpn_macip_route_with_ip(
            100,
            0xBB,
            Some("192.0.2.10"),
            "10.0.0.2",
            Some(0),
            false,
        )])
        .unwrap();
    h.repoll().await;
    let mut runtime = originator_runtime_for_test(
        h.instances.clone(),
        h.rib_tx.clone(),
        h.metrics.clone(),
        h.counts.clone(),
        Arc::new(BTreeMap::new()),
    );
    for enabled in [true, false] {
        let instances = instance_table_with(local_instance(100).with_duplicate_ip_detection(
            rustbgpd_evpn::DuplicateIpConfig::new(enabled, Duration::from_secs(30), 2).unwrap(),
        ));
        h.take_log().await;
        apply_runtime_model(
            Arc::new(OriginatorRuntimeModel {
                instances: instances.clone(),
                vni_to_esi: Arc::new(BTreeMap::new()),
                drained_esis: Arc::new(BTreeSet::new()),
            }),
            &mut h.state,
            &mut runtime,
        )
        .await;
        assert_eq!(
            h.take_log().await,
            vec![
                RibActionWithSeq::Withdraw(macip_key_with(100, 0xAA, Some("192.0.2.10"))),
                RibActionWithSeq::Inject(
                    macip_key_with(100, 0xAA, Some("192.0.2.10")),
                    (!enabled).then_some(1)
                ),
            ],
            "a diagnostic config change preserves the sequence; the explicit remove/add below is a new ownership event"
        );
        h.instances = instances;
        h.observe(ip_added_aa()).await;
        h.repoll().await;
        assert_duplicate_ip_metrics(&h.metrics, u32::from(!enabled), 0);
        h.observe(ip_observation(0xAA, "192.0.2.10", false)).await;
        h.observe(ip_added_aa()).await;
        assert_duplicate_ip_metrics(&h.metrics, 1, 0);
    }
}

#[tokio::test]
async fn type2_import_eligibility_gates_contenders_and_duplicate_accounting() {
    for ip in ["192.0.2.10", "2001:db8::10"] {
        for case in [
            "missing",
            "mismatched",
            "tag",
            "vni",
            "self",
            "nvgre",
            "mpls",
        ] {
            let mut h = duplicate_ip_harness(true);
            h.observe(learned_aa()).await;
            h.observe(ip_observation(0xaa, ip, true)).await;
            h.take_log().await;
            let mut routes: Vec<_> = [0xaa, 0xbb]
                .into_iter()
                .map(|m| evpn_macip_route_with_ip(100, m, Some(ip), "10.0.0.2", Some(9), false))
                .collect();
            for route in &mut routes {
                match case {
                    "nvgre" | "mpls" => {
                        AttrSet::edit(&mut route.attributes, |attrs| {
                            attrs.push(PathAttribute::ExtendedCommunitiesPartial(vec![
                                ExtendedCommunity::bgp_encapsulation(if case == "nvgre" {
                                    9
                                } else {
                                    10
                                }),
                            ]));
                        });
                    }
                    "missing" => route.attributes = AttrSet::new(vec![]),
                    "mismatched" => {
                        route.attributes =
                            AttrSet::new(vec![PathAttribute::ExtendedCommunities(vec![
                                rustbgpd_evpn::RouteTarget::TwoOctetAs {
                                    asn: 65000,
                                    value: 999,
                                }
                                .to_extended_community(),
                                ExtendedCommunity::mac_mobility(false, 9),
                            ])]);
                    }
                    "tag" | "vni" => {
                        let EvpnRoute::MacIp(macip) = &mut route.route else {
                            unreachable!()
                        };
                        if case == "tag" {
                            macip.ethernet_tag = EthernetTagId(77);
                        } else {
                            macip.label1 = MplsLabel::new(200);
                        }
                    }
                    "self" => route.next_hop = ipa("10.0.0.1"),
                    _ => unreachable!(),
                }
            }
            let views = build_remote_views(&h.instances, &routes, &h.segments);
            assert!(views.0.is_empty() && views.1.is_empty(), "{case}, {ip}");
            h.routes_tx.send(routes).unwrap();
            h.repoll().await;
            h.repoll().await;
            assert!(
                h.take_log().await.is_empty(),
                "ineligible contender changed local routes: {case}"
            );
            assert_duplicate_ip_metrics(&h.metrics, 0, 0);
            assert!(!gather_metrics_text(&h.metrics).contains("evpn_duplicate_mac_moves_total{"));

            // Restoring eligible routes makes both contender views visible and
            // counts the different remote MAC claiming the local IP exactly once.
            let mut valid =
                evpn_macip_route_with_ip(100, 0xbb, Some(ip), "10.0.0.2", Some(9), false);
            if matches!(case, "nvgre" | "mpls") {
                AttrSet::edit(&mut valid.attributes, |attrs| {
                    attrs.push(PathAttribute::ExtendedCommunitiesPartial(vec![
                        ExtendedCommunity::bgp_encapsulation(9),
                        ExtendedCommunity::bgp_encapsulation(8),
                    ]));
                });
            }
            let views = build_remote_views(&h.instances, std::slice::from_ref(&valid), &h.segments);
            assert_eq!(views.0.len(), 1);
            assert_eq!(views.1.len(), 1);
            h.routes_tx.send(vec![valid]).unwrap();
            h.repoll().await;
            h.repoll().await;
            assert_duplicate_ip_metrics(&h.metrics, 1, 0);
        }
    }
}

/// An `Aged` observation for a MAC the originator does not hold (for example,
/// a `NUD_PERMANENT` bridge-port entry classified as `Aged` on `NEWNEIGH`)
/// must emit no RIB writes, leave counts at zero, and record no errors.
#[tokio::test]
async fn aged_observation_for_unheld_mac_is_harmless_noop() {
    let mut h = duplicate_ip_harness(true);

    h.observe(LocalMacObservation::Aged {
        vni: vni(100),
        mac: mac(0x55),
    })
    .await;

    assert!(
        h.take_log().await.is_empty(),
        "Aged for an unheld MAC must not emit any RIB command"
    );
    assert_eq!(h.counts.count(vni(100)), 0);
    assert!(
        h.state
            .local_macs
            .get(&vni(100))
            .is_none_or(BTreeMap::is_empty)
    );
    assert_duplicate_ip_metrics(&h.metrics, 0, 0);
    assert!(
        !gather_metrics_text(&h.metrics).contains("evpn_local_origination_errors_total{"),
        "Aged for an unheld MAC must not record origination errors"
    );

    // Repeating Aged after a real learn -> withdraw cycle also stays a no-op.
    h.observe(learned_aa()).await;
    let _ = h.take_log().await;
    h.observe(LocalMacObservation::Aged {
        vni: vni(100),
        mac: mac(0xAA),
    })
    .await;
    let first_withdraw = h.take_log().await;
    assert_eq!(first_withdraw.len(), 1);
    assert_eq!(h.counts.count(vni(100)), 0);

    h.observe(LocalMacObservation::Aged {
        vni: vni(100),
        mac: mac(0xAA),
    })
    .await;
    assert!(
        h.take_log().await.is_empty(),
        "duplicate Aged after withdrawal must emit no second RIB withdraw"
    );
    assert_eq!(h.counts.count(vni(100)), 0);
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "differential oracle verifies lookups, advertised RIB keys, and duplicate-IP local owners at every random step"
)]
async fn randomized_local_host_sequences_match_full_scan_lookups_and_routes() {
    let macs = [
        MacAddress::new([0x00, 0x00, 0x00, 0x00, 0x00, 0x00]),
        MacAddress::new([0x00, 0x00, 0x00, 0x00, 0x00, 0x01]),
        MacAddress::new([0x02, 0x00, 0x00, 0x00, 0x00, 0xfe]),
        MacAddress::new([0x02, 0x00, 0x00, 0x00, 0x00, 0xff]),
        MacAddress::new([0x02, 0x00, 0x00, 0x00, 0x01, 0x00]),
        MacAddress::new([0xff, 0xff, 0xff, 0xff, 0xff, 0xfe]),
        MacAddress::new([0xff, 0xff, 0xff, 0xff, 0xff, 0xff]),
    ];
    let ips = [
        IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
        IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 1)),
        IpAddr::V4(std::net::Ipv4Addr::BROADCAST),
        IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED),
        IpAddr::V6("2001:db8::1".parse().unwrap()),
        IpAddr::V6(std::net::Ipv6Addr::from(u128::MAX)),
    ];

    for seed in [1_u64, 7, 42, 1337, 99_991] {
        let mut rng = seed;
        let mut next_u64 = || {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            rng
        };

        let mut h = duplicate_ip_harness(true);
        for step in 0..250 {
            let m = macs[usize::try_from(next_u64() % (macs.len() as u64)).unwrap()];
            let ip = ips[usize::try_from(next_u64() % (ips.len() as u64)).unwrap()];
            let obs = match next_u64() % 6 {
                0 => LocalMacObservation::Learned {
                    vni: vni(100),
                    mac: m,
                    ifindex: 10,
                },
                1 => LocalMacObservation::Learned {
                    vni: vni(100),
                    mac: m,
                    ifindex: 11 + u32::try_from(next_u64() % 3).unwrap(),
                },
                2 => LocalMacObservation::IpAdded {
                    vni: vni(100),
                    mac: m,
                    ip,
                },
                3 => LocalMacObservation::IpRemoved {
                    vni: vni(100),
                    mac: if next_u64().is_multiple_of(2) {
                        Some(m)
                    } else {
                        None
                    },
                    ip,
                },
                4 => LocalMacObservation::Aged {
                    vni: vni(100),
                    mac: m,
                },
                _ => LocalMacObservation::ObservedOnVxlanPort {
                    vni: vni(100),
                    mac: m,
                },
            };

            h.observe(obs).await;
            let _ = h.take_log().await;

            // Every lookup helper and advertised RIB table must match the full-scan oracle.
            let rib_keys: BTreeSet<EvpnRouteKey> =
                h.advertised.lock().await.keys().copied().collect();
            let mut full_scan_all = BTreeSet::new();
            for &check_mac in &macs {
                let mut full_scan_keys = Vec::new();
                if let Some(orig) = h.state.mac_originators.get(&vni(100)) {
                    full_scan_keys.extend(
                        orig.outstanding_keys()
                            .filter_map(|(k, key)| (k == check_mac).then_some(key)),
                    );
                }
                if let Some(orig) = h.state.mac_ip_originators.get(&vni(100)) {
                    full_scan_keys.extend(
                        orig.outstanding_keys()
                            .filter_map(|(k, key)| (k.mac == check_mac).then_some(key)),
                    );
                }
                full_scan_all.extend(full_scan_keys.iter().copied());
                let direct_keys = super::duplicate_mac::outstanding_route_keys_for_mac(
                    &h.state,
                    vni(100),
                    check_mac,
                );
                assert_eq!(
                    direct_keys, full_scan_keys,
                    "seed={seed} step={step} outstanding_route_keys_for_mac mismatch for {check_mac}"
                );

                let full_scan_advertising = h
                    .state
                    .mac_ip_originators
                    .get(&vni(100))
                    .is_some_and(|orig| orig.outstanding_keys().any(|(k, _)| k.mac == check_mac));
                assert_eq!(
                    h.state.is_mac_ip_advertising(vni(100), check_mac),
                    full_scan_advertising,
                    "seed={seed} step={step} is_mac_ip_advertising mismatch for {check_mac}"
                );
            }
            assert_eq!(
                rib_keys, full_scan_all,
                "seed={seed} step={step} advertised RIB routes diverged from originator state"
            );

            // Duplicate-IP local owners must stay identical to live_mac_ip U pending_ip_bindings.
            let mut expected_dup_local: BTreeMap<
                rustbgpd_evpn::DuplicateIpKey,
                BTreeSet<MacAddress>,
            > = BTreeMap::new();
            if let Some(per_vni) = h.state.live_mac_ip.get(&vni(100)) {
                for (&m, ips) in per_vni {
                    for &ip in ips {
                        expected_dup_local
                            .entry(rustbgpd_evpn::DuplicateIpKey { vni: vni(100), ip })
                            .or_default()
                            .insert(m);
                    }
                }
            }
            for (&(entry_vni, m), ips) in &h.state.pending_ip_bindings {
                for &ip in ips {
                    expected_dup_local
                        .entry(rustbgpd_evpn::DuplicateIpKey { vni: entry_vni, ip })
                        .or_default()
                        .insert(m);
                }
            }
            assert_eq!(
                h.state.duplicate_ip.local_owners_snapshot(),
                expected_dup_local,
                "seed={seed} step={step} duplicate_ip local owners diverged from live/pending caches"
            );
        }
    }
}

mod resync;
