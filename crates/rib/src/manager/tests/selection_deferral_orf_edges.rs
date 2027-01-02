use super::*;
use crate::update::OutboundRouteUpdate;

const V4: (Afi, Safi) = (Afi::Ipv4, Safi::Unicast);
const V6: (Afi, Safi) = (Afi::Ipv6, Safi::Unicast);
const SOURCE_ADDR: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 91);
const TARGET_ADDR: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 92);
const SOURCE_SESSION: u64 = 11;
const TARGET_SESSION: u64 = 32;

fn ordinary_v4() -> Prefix {
    Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24))
}

fn ordinary_v6(last: u16) -> Prefix {
    Prefix::V6(Ipv6Prefix::new(
        Ipv6Addr::new(0x2001, 0xdb8, last, 0, 0, 0, 0, 0),
        48,
    ))
}

fn connect(
    manager: &mut RibManager,
    peer: PeerId,
    session_id: u64,
    restarting: bool,
    receive_orf: &[(Afi, Safi)],
    capacity: usize,
) -> mpsc::Receiver<OutboundRouteUpdate> {
    connect_as(
        manager,
        peer,
        session_id,
        restarting,
        true,
        receive_orf,
        capacity,
    )
}

fn connect_as(
    manager: &mut RibManager,
    peer: PeerId,
    session_id: u64,
    restarting: bool,
    helper: bool,
    receive_orf: &[(Afi, Safi)],
    capacity: usize,
) -> mpsc::Receiver<OutboundRouteUpdate> {
    manager.handle_update(RibUpdate::SetPeerGracefulRestartContext {
        peer,
        session_id,
        peer_restart_state: restarting,
        peer_gr_helper: helper,
        peer_restart_time: 120,
        peer_gr_families: preserved([V4, V6]),
        peer_enhanced_refresh: true,
        peer_llgr_families: vec![],
        local_llgr_stale_time: 0,
    });
    let (outbound_tx, outbound_rx) = mpsc::channel(capacity);
    manager.handle_update(RibUpdate::PeerUp {
        supersedes: None,
        peer,
        session_id,
        peer_asn: 65000,
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        outbound_tx,
        export_policy: None,
        sendable_families: vec![V4, V6],
        is_ebgp: true,
        route_reflector_client: false,
        sole_neighbor: false,
        orr_vantage: None,
        per_client_best: false,
        interpret_rfc1997: true,
        add_path_send_families: vec![],
        negotiated_orf_recv: receive_orf.to_vec(),
        negotiated_llgr_families: vec![],
    });
    outbound_rx
}

fn receive(manager: &mut RibManager, prefixes: &[Prefix]) {
    let announced = prefixes
        .iter()
        .map(|prefix| {
            let mut route = match prefix {
                Prefix::V4(prefix) => make_route(*prefix, SOURCE_ADDR),
                Prefix::V6(prefix) => {
                    make_v6_route(*prefix, Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1))
                }
            };
            set_peer(&mut route, peer_v4(SOURCE_ADDR));
            route
        })
        .collect();
    manager.handle_update(RibUpdate::RoutesReceived {
        peer: peer_v4(SOURCE_ADDR),
        session_id: SOURCE_SESSION,
        announced,
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    });
    drain_route_chunks(manager);
}

fn setup(
    receive_orf: &[(Afi, Safi)],
    capacity: usize,
    restarting: bool,
) -> (
    RibManager,
    mpsc::Receiver<OutboundRouteUpdate>,
    mpsc::Receiver<OutboundRouteUpdate>,
) {
    let source = peer_v4(SOURCE_ADDR);
    let target = peer_v4(TARGET_ADDR);
    let (_tx, rx) = mpsc::channel(8);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
        .with_selection_deferral(SelectionDeferralConfig {
            timeout: Duration::from_secs(60),
            waiters: vec![SelectionDeferralWaiterConfig {
                peer: source.into(),
                families: vec![V4],
            }],
        });
    let source_rx = connect(&mut manager, source, SOURCE_SESSION, false, &[], 64);
    receive(&mut manager, &[ordinary_v4(), ordinary_v6(0x100)]);
    assert!(manager.selection_convergence_held(V4));
    assert!(!manager.selection_convergence_held(V6));
    assert!(manager.loc_rib.get(&ordinary_v4()).is_none());
    assert!(manager.loc_rib.get(&ordinary_v6(0x100)).is_some());

    if restarting {
        let mut previous_rx = connect(&mut manager, target, 31, false, &[], 64);
        while previous_rx.try_recv().map(delivered).is_ok() {}
        manager.handle_update(RibUpdate::PeerGracefulRestart {
            peer: target,
            session_id: 31,
            restart_time: 120,
            stale_routes_time: 360,
            gr_families: vec![V4, V6],
            peer_notification_gr: false,
            peer_llgr_capable: false,
            peer_llgr_families: vec![],
            llgr_stale_time: 0,
        });
        assert!(manager.gr_peers.contains_key(&target));
    }
    let target_rx = connect(
        &mut manager,
        target,
        TARGET_SESSION,
        restarting,
        receive_orf,
        capacity,
    );
    assert!(manager.grouped_member_of(target).is_none());
    (manager, source_rx, target_rx)
}

fn release_v4(manager: &mut RibManager) {
    manager.handle_update(RibUpdate::EndOfRib {
        peer: peer_v4(SOURCE_ADDR),
        session_id: SOURCE_SESSION,
        afi: V4.0,
        safi: V4.1,
    });
    assert!(!manager.selection_convergence_held(V4));
    assert!(manager.loc_rib.get(&ordinary_v4()).is_some());
}

fn refresh(manager: &mut RibManager, family: (Afi, Safi)) {
    manager.handle_update(RibUpdate::RouteRefreshRequest {
        queued: Arc::default(),
        peer: peer_v4(TARGET_ADDR),
        session_id: TARGET_SESSION,
        afi: family.0,
        safi: family.1,
    });
}

fn observe(
    receiver: &mut mpsc::Receiver<OutboundRouteUpdate>,
    v4_open: bool,
    seen: &mut BTreeSet<Prefix>,
    eors: &mut HashMap<(Afi, Safi), usize>,
) -> usize {
    let mut updates = 0;
    while let Ok(update) = receiver.try_recv().map(delivered) {
        updates += 1;
        assert_eq!(
            update.unicast_withdrawals().copied().collect::<Vec<_>>(),
            [] as [(Prefix, u32); 0]
        );
        for &(afi, safi, _) in &update.refresh_markers {
            assert!(
                v4_open || (afi, safi) != V4,
                "IPv4 refresh demarcation must wait for its own ORF refresh"
            );
        }
        for route in update.announce.iter() {
            assert_eq!(route.peer, peer_v4(SOURCE_ADDR));
            assert_eq!(route.path_id, 0);
            assert!(
                v4_open || route.prefix != ordinary_v4(),
                "IPv4 table must remain behind its ORF gate"
            );
            seen.insert(route.prefix);
        }
        for family in update.end_of_rib {
            assert!(
                v4_open || family != V4,
                "IPv4 initial EoR must wait for IPv4's own ORF refresh"
            );
            let required = match family {
                V4 => ordinary_v4(),
                V6 => ordinary_v6(0x100),
                _ => panic!("unexpected End-of-RIB family: {family:?}"),
            };
            assert!(
                seen.contains(&required),
                "family table must precede its EoR"
            );
            let count = eors.entry(family).or_default();
            *count += 1;
            assert_eq!(*count, 1, "each family owes exactly one initial EoR");
        }
    }
    updates
}

fn assert_completed(manager: &mut RibManager, receiver: &mut mpsc::Receiver<OutboundRouteUpdate>) {
    let target = peer_v4(TARGET_ADDR);
    assert!(manager.eor_pending(target).is_empty());
    assert!(manager.eor_behind_orf_table(target).is_empty());
    assert!(!manager.peer_orf_pending.contains_key(&target));
    assert!(!manager.dirty_peers.contains(&target));
    manager.settle_eor_now(target);
    assert!(
        receiver.try_recv().map(delivered).is_err(),
        "initial markers are consumed once"
    );
}

#[test]
fn selection_release_does_not_flush_an_orf_held_initial_eor() {
    let (mut manager, _source_rx, mut target_rx) = setup(&[V4, V6], 64, true);
    let target = peer_v4(TARGET_ADDR);
    assert!(!manager.dirty_peers.contains(&target));
    assert!(target_rx.try_recv().map(delivered).is_err());
    assert!(manager.peer_orf_pending[&target].contains(&V4));
    let mut seen = BTreeSet::new();
    let mut eors = HashMap::new();

    release_v4(&mut manager);
    observe(&mut target_rx, false, &mut seen, &mut eors);
    assert!(manager.eor_pending(target).contains(&V4));
    refresh(&mut manager, V6);
    assert!(observe(&mut target_rx, false, &mut seen, &mut eors) > 0);
    assert_eq!(eors, HashMap::from([(V6, 1)]));
    assert_eq!(seen, BTreeSet::from([ordinary_v6(0x100)]));
    assert!(manager.eor_pending(target).contains(&V4));
    assert!(manager.peer_orf_pending[&target].contains(&V4));

    refresh(&mut manager, V4);
    assert!(observe(&mut target_rx, true, &mut seen, &mut eors) > 0);
    assert_eq!(eors, HashMap::from([(V4, 1), (V6, 1)]));
    assert_eq!(seen, BTreeSet::from([ordinary_v4(), ordinary_v6(0x100)]));
    assert_completed(&mut manager, &mut target_rx);
}

#[test]
fn dirty_ipv6_retry_does_not_piggyback_an_orf_held_ipv4_initial_eor() {
    let (mut manager, _source_rx, mut target_rx) = setup(&[V4], 2, true);
    let target = peer_v4(TARGET_ADDR);
    assert_eq!(manager.outbound_peers[&target].capacity(), 0);
    assert!(!manager.dirty_peers.contains(&target));
    receive(&mut manager, &[ordinary_v6(0x101)]);
    // Private admission may owe keys; this case requires dirty recovery.
    manager.mark_outbound_dirty(target);
    assert!(
        manager.dirty_peers.contains(&target),
        "dirty recovery is required for the missed IPv6 admission"
    );

    // Main queues the selection-release EoR after distribution: retain the
    // genuine full channel through release, then free space for its retry.
    release_v4(&mut manager);
    assert!(manager.dirty_peers.contains(&target));
    assert!(manager.eor_pending(target).contains(&V4));
    assert!(manager.peer_orf_pending[&target].contains(&V4));
    let mut seen = BTreeSet::new();
    let mut eors = HashMap::new();
    assert_eq!(observe(&mut target_rx, false, &mut seen, &mut eors), 2);
    assert_eq!(eors, HashMap::from([(V6, 1)]));
    assert_eq!(seen, BTreeSet::from([ordinary_v6(0x100)]));

    let commits = manager.dirty_resync_commits;
    manager.distribute_resync_request();
    assert!(observe(&mut target_rx, false, &mut seen, &mut eors) > 0);
    assert!(manager.dirty_resync_commits > commits);
    assert!(
        seen.contains(&ordinary_v6(0x101)),
        "the missed IPv6 row recovered"
    );
    assert_eq!(eors, HashMap::from([(V6, 1)]));
    assert!(manager.eor_pending(target).contains(&V4));
    assert!(manager.peer_orf_pending[&target].contains(&V4));

    refresh(&mut manager, V4);
    assert!(observe(&mut target_rx, true, &mut seen, &mut eors) > 0);
    assert_eq!(eors, HashMap::from([(V4, 1), (V6, 1)]));
    assert_eq!(
        seen,
        BTreeSet::from([ordinary_v4(), ordinary_v6(0x100), ordinary_v6(0x101)])
    );
    assert_completed(&mut manager, &mut target_rx);
}

#[test]
fn non_restarting_orf_peer_keeps_backpressured_honest_empty_initial_eor() {
    let (_tx, rx) = mpsc::channel(8);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let _source_rx = connect(
        &mut manager,
        peer_v4(SOURCE_ADDR),
        SOURCE_SESSION,
        false,
        &[],
        64,
    );
    receive(&mut manager, &[ordinary_v4(), ordinary_v6(0x100)]);
    let target = peer_v4(TARGET_ADDR);
    let mut target_rx = connect(&mut manager, target, TARGET_SESSION, false, &[V4], 1);
    assert_eq!(manager.outbound_peers[&target].capacity(), 0);
    assert!(manager.dirty_peers.contains(&target));
    assert!(manager.eor_pending(target).contains(&V4));
    assert!(manager.eor_pending(target).contains(&V6));
    assert!(manager.eor_behind_orf_table(target).is_empty());

    let initial = target_rx.try_recv().map(delivered).unwrap();
    assert_eq!(
        initial
            .announce
            .iter()
            .map(|route| route.prefix)
            .collect::<Vec<_>>(),
        [ordinary_v6(0x100)]
    );
    assert_eq!(initial.end_of_rib, [] as [(Afi, Safi); 0]);
    manager.distribute_resync_request();
    let completed = target_rx.try_recv().map(delivered).unwrap();
    assert_eq!(completed.announce.len(), 0);
    assert_eq!(
        completed.unicast_withdrawals().copied().collect::<Vec<_>>(),
        [] as [(Prefix, u32); 0]
    );
    assert_eq!(completed.end_of_rib.len(), 2);
    assert_eq!(
        completed.end_of_rib.into_iter().collect::<HashSet<_>>(),
        HashSet::from([V4, V6]),
        "backpressure must preserve the fresh peer's honest-empty completion"
    );
    assert!(manager.peer_orf_pending[&target].contains(&V4));
    assert!(manager.eor_pending(target).is_empty());
    assert!(manager.eor_behind_orf_table(target).is_empty());
    assert!(!manager.dirty_peers.contains(&target));
    manager.settle_eor_now(target);
    assert!(
        target_rx.try_recv().map(delivered).is_err(),
        "initial completion is sent once"
    );
}

#[test]
fn dirty_ipv6_recovery_does_not_piggyback_an_orf_held_ipv4_initial_eor() {
    let (mut manager, _source_rx, mut target_rx) = setup(&[V4], 2, true);
    let target = peer_v4(TARGET_ADDR);
    assert_eq!(manager.outbound_peers[&target].capacity(), 0);
    assert!(!manager.dirty_peers.contains(&target));
    assert!(manager.eor_behind_orf_table(target).contains(&V4));

    // The real initial IPv6 table and its EoR occupy both writer slots.
    receive(&mut manager, &[ordinary_v6(0x101)]);
    // Private admission may owe keys; this case requires dirty recovery.
    manager.mark_outbound_dirty(target);
    assert!(
        manager.dirty_peers.contains(&target),
        "dirty recovery is required for the missed IPv6 admission"
    );
    let mut seen = BTreeSet::new();
    let mut eors = HashMap::new();
    assert_eq!(observe(&mut target_rx, false, &mut seen, &mut eors), 2);
    assert_eq!(eors, HashMap::from([(V6, 1)]));
    assert_eq!(seen, BTreeSet::from([ordinary_v6(0x100)]));

    let commits = manager.dirty_resync_commits;
    release_v4(&mut manager);
    // Retry dirty recovery after selection release.
    manager.distribute_resync_request();
    assert!(observe(&mut target_rx, false, &mut seen, &mut eors) > 0);
    assert!(manager.dirty_resync_commits > commits);
    assert!(
        seen.contains(&ordinary_v6(0x101)),
        "the missed IPv6 row recovered"
    );
    assert_eq!(eors, HashMap::from([(V6, 1)]));
    assert!(manager.eor_pending(target).contains(&V4));
    assert!(manager.eor_behind_orf_table(target).contains(&V4));
    assert!(manager.peer_orf_pending[&target].contains(&V4));

    refresh(&mut manager, V4);
    assert!(observe(&mut target_rx, true, &mut seen, &mut eors) > 0);
    assert_eq!(eors, HashMap::from([(V4, 1), (V6, 1)]));
    assert_eq!(
        seen,
        BTreeSet::from([ordinary_v4(), ordinary_v6(0x100), ordinary_v6(0x101)])
    );
    assert_completed(&mut manager, &mut target_rx);
}

#[test]
fn non_restarting_dirty_peer_keeps_orf_initial_eor_held_during_selection_release() {
    let (mut manager, _source_rx, mut target_rx) = setup(&[V4], 2, false);
    let target = peer_v4(TARGET_ADDR);
    assert_eq!(manager.outbound_peers[&target].capacity(), 0);
    assert!(!manager.dirty_peers.contains(&target));
    assert!(!manager.gr_peers.contains_key(&target));

    // The real initial IPv6 table and its EoR occupy both writer slots.
    receive(&mut manager, &[ordinary_v6(0x101)]);
    // Private admission may owe keys; this case requires dirty recovery.
    manager.mark_outbound_dirty(target);
    assert!(
        manager.dirty_peers.contains(&target),
        "dirty recovery is required for the missed IPv6 admission"
    );
    let mut seen = BTreeSet::new();
    let mut eors = HashMap::new();
    assert_eq!(observe(&mut target_rx, false, &mut seen, &mut eors), 2);
    assert_eq!(eors, HashMap::from([(V6, 1)]));
    assert_eq!(seen, BTreeSet::from([ordinary_v6(0x100)]));

    let commits = manager.dirty_resync_commits;
    release_v4(&mut manager);
    // Retry dirty recovery after selection release.
    manager.distribute_resync_request();
    assert!(observe(&mut target_rx, false, &mut seen, &mut eors) > 0);
    assert!(manager.dirty_resync_commits > commits);
    assert!(
        seen.contains(&ordinary_v6(0x101)),
        "the missed IPv6 row recovered"
    );
    assert_eq!(eors, HashMap::from([(V6, 1)]));
    assert!(manager.eor_pending(target).contains(&V4));
    assert!(manager.eor_behind_orf_table(target).contains(&V4));
    assert!(manager.peer_orf_pending[&target].contains(&V4));

    refresh(&mut manager, V4);
    assert!(observe(&mut target_rx, true, &mut seen, &mut eors) > 0);
    assert_eq!(eors, HashMap::from([(V4, 1), (V6, 1)]));
    assert_eq!(
        seen,
        BTreeSet::from([ordinary_v4(), ordinary_v6(0x100), ordinary_v6(0x101)])
    );
    assert_completed(&mut manager, &mut target_rx);
}

fn connect_withheld_v6(
    manager: &mut RibManager,
    helper: bool,
    capacity: usize,
) -> mpsc::Receiver<OutboundRouteUpdate> {
    let target = peer_v4(TARGET_ADDR);
    manager.handle_update(RibUpdate::SetPeerGracefulRestartContext {
        peer: target,
        session_id: TARGET_SESSION,
        peer_restart_state: false,
        peer_gr_helper: helper,
        peer_restart_time: 120,
        peer_gr_families: vec![],
        peer_enhanced_refresh: true,
        peer_llgr_families: vec![],
        local_llgr_stale_time: 0,
    });
    manager.handle_update(RibUpdate::SetPeerWithheldFamilies {
        peer: target,
        session_id: TARGET_SESSION,
        families: vec![(V6, crate::update::ExactExportErrorCode::MissingIpv6NextHop)],
    });
    let (outbound_tx, target_rx) = mpsc::channel(capacity);
    manager.handle_update(RibUpdate::PeerUp {
        supersedes: None,
        peer: target,
        session_id: TARGET_SESSION,
        peer_asn: 65001,
        peer_router_id: TARGET_ADDR,
        outbound_tx,
        export_policy: None,
        sendable_families: vec![V4],
        is_ebgp: true,
        route_reflector_client: false,
        sole_neighbor: false,
        orr_vantage: None,
        per_client_best: false,
        interpret_rfc1997: true,
        add_path_send_families: vec![],
        negotiated_orf_recv: vec![V6],
        negotiated_llgr_families: vec![],
    });
    target_rx
}

fn setup_withheld_v6() -> (
    RibManager,
    mpsc::Receiver<OutboundRouteUpdate>,
    mpsc::Receiver<OutboundRouteUpdate>,
) {
    let source = peer_v4(SOURCE_ADDR);
    let target = peer_v4(TARGET_ADDR);
    let (_tx, rx) = mpsc::channel(8);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
        .with_selection_deferral(SelectionDeferralConfig {
            timeout: Duration::from_secs(60),
            waiters: vec![SelectionDeferralWaiterConfig {
                peer: source.into(),
                families: vec![V6],
            }],
        });
    let source_rx = connect(&mut manager, source, SOURCE_SESSION, false, &[], 64);
    receive(&mut manager, &[ordinary_v4(), ordinary_v6(0x100)]);
    assert!(manager.selection_convergence_held(V6));
    assert!(!manager.selection_convergence_held(V4));

    let target_rx = connect_withheld_v6(&mut manager, false, 2);
    assert!(!manager.gr_peers.contains_key(&target));
    assert_eq!(manager.outbound_peers[&target].capacity(), 0);
    assert!(manager.eor_pending(target).contains(&V6));
    (manager, source_rx, target_rx)
}

#[test]
fn withheld_family_unlock_keeps_orf_initial_eor_held_during_selection_release() {
    let (mut manager, _source_rx, mut target_rx) = setup_withheld_v6();
    let source = peer_v4(SOURCE_ADDR);
    let target = peer_v4(TARGET_ADDR);
    manager.handle_update(RibUpdate::PeerFamilySendable {
        peer: target,
        session_id: TARGET_SESSION,
        family: V6,
        add_path_send_limit: None,
    });
    assert!(manager.peer_sendable_families[&target].contains(&V6));
    assert_eq!(manager.registered_withheld_families(target), []);
    assert!(manager.peer_orf_pending[&target].contains(&V6));
    assert!(manager.dirty_peers.contains(&target));

    // The actual IPv4 initial data and EoR filled both writer slots.
    let initial = target_rx.try_recv().map(delivered).unwrap();
    assert_eq!(initial.announce.len(), 1);
    assert_eq!(initial.announce[0].prefix, ordinary_v4());
    assert_eq!(initial.end_of_rib, [] as [(Afi, Safi); 0]);
    let completed_v4 = target_rx.try_recv().map(delivered).unwrap();
    assert_eq!(completed_v4.announce.len(), 0);
    assert_eq!(completed_v4.end_of_rib, [V4]);
    let mut seen = BTreeSet::from([ordinary_v4()]);
    let mut eors = HashMap::from([(V4, 1)]);

    manager.handle_update(RibUpdate::EndOfRib {
        peer: source,
        session_id: SOURCE_SESSION,
        afi: V6.0,
        safi: V6.1,
    });
    assert!(!manager.selection_convergence_held(V6));
    assert!(manager.loc_rib.get(&ordinary_v6(0x100)).is_some());
    manager.distribute_resync_request();
    while let Ok(update) = target_rx.try_recv().map(delivered) {
        assert_eq!(
            update.unicast_withdrawals().copied().collect::<Vec<_>>(),
            [] as [(Prefix, u32); 0]
        );
        assert!(
            update
                .announce
                .iter()
                .all(|route| route.prefix != ordinary_v6(0x100)),
            "IPv6 table must wait for its own ORF refresh after becoming sendable"
        );
        assert!(
            !update.end_of_rib.contains(&V6),
            "IPv6 initial EoR must wait for its own ORF refresh after becoming sendable"
        );
        assert_eq!(update.end_of_rib, [] as [(Afi, Safi); 0]);
        seen.extend(update.announce.iter().map(|route| route.prefix));
    }
    assert_eq!(seen, BTreeSet::from([ordinary_v4()]));
    assert!(manager.eor_pending(target).contains(&V6));
    assert!(manager.peer_orf_pending[&target].contains(&V6));

    refresh(&mut manager, V6);
    assert!(observe(&mut target_rx, true, &mut seen, &mut eors) > 0);
    assert_eq!(seen, BTreeSet::from([ordinary_v4(), ordinary_v6(0x100)]));
    assert_eq!(eors, HashMap::from([(V4, 1), (V6, 1)]));
    assert_completed(&mut manager, &mut target_rx);
}

#[test]
fn still_withheld_orf_family_keeps_fresh_empty_completion_on_selection_release() {
    let (mut manager, _source_rx, mut target_rx) = setup_withheld_v6();
    let source = peer_v4(SOURCE_ADDR);
    let target = peer_v4(TARGET_ADDR);
    let missed = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24));
    // A real runnable-family miss makes recovery necessary; IPv6 stays withheld.
    receive(&mut manager, &[missed]);
    // Private admission may owe keys; this case requires dirty recovery.
    manager.mark_outbound_dirty(target);
    assert!(manager.dirty_peers.contains(&target));
    assert!(!manager.peer_sendable_families[&target].contains(&V6));
    assert_eq!(
        manager.registered_withheld_families(target),
        [(V6, crate::update::ExactExportErrorCode::MissingIpv6NextHop)]
    );
    let mut seen = BTreeSet::new();
    let mut eors = HashMap::new();
    assert_eq!(observe(&mut target_rx, true, &mut seen, &mut eors), 2);
    assert_eq!(seen, BTreeSet::from([ordinary_v4()]));
    assert_eq!(eors, HashMap::from([(V4, 1)]));

    manager.handle_update(RibUpdate::EndOfRib {
        peer: source,
        session_id: SOURCE_SESSION,
        afi: V6.0,
        safi: V6.1,
    });
    manager.distribute_resync_request();
    while let Ok(update) = target_rx.try_recv().map(delivered) {
        assert_eq!(
            update.unicast_withdrawals().copied().collect::<Vec<_>>(),
            [] as [(Prefix, u32); 0]
        );
        for route in update.announce.iter() {
            assert_ne!(route.prefix, ordinary_v6(0x100));
            seen.insert(route.prefix);
        }
        for family in update.end_of_rib {
            *eors.entry(family).or_default() += 1;
        }
    }
    assert_eq!(seen, BTreeSet::from([ordinary_v4(), missed]));
    assert_eq!(eors, HashMap::from([(V4, 1), (V6, 1)]));
    assert!(manager.peer_orf_pending[&target].contains(&V6));
    assert!(manager.eor_pending(target).is_empty());
    assert!(manager.eor_behind_orf_table(target).is_empty());
    assert!(!manager.dirty_peers.contains(&target));
    manager.settle_eor_now(target);
    assert!(target_rx.try_recv().map(delivered).is_err());
}

#[tokio::test(start_paused = true)]
async fn withheld_family_unlock_keeps_orf_initial_eor_held_after_grace_release() {
    for replay_complete in [false, true] {
        let source = peer_v4(SOURCE_ADDR);
        let target = peer_v4(TARGET_ADDR);
        // Shorter than the ORF cap the unlock arms, so the grace release
        // alone is under test.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
        let (_tx, rx) = mpsc::channel(8);
        let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
            .with_eor_grace(crate::EorGraceConfig {
                peers: vec![crate::EorGracePeerConfig {
                    peer: target.into(),
                    deadline,
                    families: vec![V4, V6],
                }],
                replay_owners: vec!["controller".into()],
            });
        let _source_rx = connect(&mut manager, source, SOURCE_SESSION, false, &[], 64);
        receive(&mut manager, &[ordinary_v4(), ordinary_v6(0x100)]);
        assert!(!manager.selection_convergence_held(V6));
        let mut target_rx = connect_withheld_v6(&mut manager, true, 64);
        assert!(!manager.gr_peers.contains_key(&target));
        assert!(manager.eor_grace_held(target, V6));
        assert!(manager.eor_pending(target).contains(&V6));
        let mut seen = BTreeSet::new();
        let mut eors = HashMap::new();
        assert_eq!(observe(&mut target_rx, true, &mut seen, &mut eors), 1);
        assert_eq!(seen, BTreeSet::from([ordinary_v4()]));
        assert_eq!(eors, HashMap::new());

        manager.handle_update(RibUpdate::PeerFamilySendable {
            peer: target,
            session_id: TARGET_SESSION,
            family: V6,
            add_path_send_limit: None,
        });
        assert!(target_rx.try_recv().map(delivered).is_err());
        if replay_complete {
            let (reply, mut response) = oneshot::channel();
            manager.handle_update(RibUpdate::MarkReplayComplete {
                owner: "controller".into(),
                incarnation: manager.injection_leases.incarnation(),
                reply,
            });
            assert_eq!(
                response.try_recv().unwrap(),
                Ok(crate::ReplayComplete::Released)
            );
        } else {
            tokio::time::advance(Duration::from_secs(30)).await;
            manager.expire_eor_holds(deadline);
        }
        assert!(!manager.eor_grace_held(target, V6));
        observe(&mut target_rx, true, &mut seen, &mut eors);
        assert_eq!(seen, BTreeSet::from([ordinary_v4()]));
        assert_eq!(eors, HashMap::from([(V4, 1)]));
        assert!(manager.eor_pending(target).contains(&V6));
        assert!(manager.peer_orf_pending[&target].contains(&V6));

        // A complete refresh for the runnable family cannot discharge IPv6.
        refresh(&mut manager, V4);
        let mut refreshed = BTreeSet::new();
        let mut refresh_eors = HashMap::new();
        observe(&mut target_rx, true, &mut refreshed, &mut refresh_eors);
        assert_eq!(refreshed, BTreeSet::from([ordinary_v4()]));
        assert_eq!(refresh_eors, HashMap::from([(V4, 1)]));
        assert!(manager.eor_pending(target).contains(&V6));
        assert!(manager.eor_behind_orf_table(target).contains(&V6));
        assert!(manager.peer_orf_pending[&target].contains(&V6));

        refresh(&mut manager, V6);
        observe(&mut target_rx, true, &mut seen, &mut eors);
        assert_eq!(seen, BTreeSet::from([ordinary_v4(), ordinary_v6(0x100)]));
        assert_eq!(eors, HashMap::from([(V4, 1), (V6, 1)]));
        assert_completed(&mut manager, &mut target_rx);
    }
}

#[test]
fn still_withheld_orf_family_completes_on_clean_selection_release() {
    let (mut manager, _source_rx, mut target_rx) = setup_withheld_v6();
    let source = peer_v4(SOURCE_ADDR);
    let target = peer_v4(TARGET_ADDR);
    // Drain the real IPv4 table and EoR: the peer is clean and owes only the
    // selection-held marker of its withheld IPv6 family.
    let mut seen = BTreeSet::new();
    let mut eors = HashMap::new();
    assert_eq!(observe(&mut target_rx, true, &mut seen, &mut eors), 2);
    assert_eq!(seen, BTreeSet::from([ordinary_v4()]));
    assert_eq!(eors, HashMap::from([(V4, 1)]));
    assert!(!manager.dirty_peers.contains(&target));
    assert!(!manager.peer_sendable_families[&target].contains(&V6));
    assert!(manager.peer_orf_pending[&target].contains(&V6));

    manager.handle_update(RibUpdate::EndOfRib {
        peer: source,
        session_id: SOURCE_SESSION,
        afi: V6.0,
        safi: V6.1,
    });
    assert!(!manager.selection_convergence_held(V6));
    let mut released = Vec::new();
    while let Ok(update) = target_rx.try_recv().map(delivered) {
        assert_eq!(
            update.unicast_withdrawals().copied().collect::<Vec<_>>(),
            [] as [(Prefix, u32); 0]
        );
        assert_eq!(update.announce.len(), 0, "a withheld family sends no table");
        released.extend(update.end_of_rib.iter().copied());
    }
    assert_eq!(
        released,
        [V6],
        "a withheld family's empty EoR must not wait for the peer's refresh"
    );
    assert!(manager.peer_orf_pending[&target].contains(&V6));
    assert!(manager.eor_pending(target).is_empty());
    assert!(manager.eor_behind_orf_table(target).is_empty());
    assert!(!manager.dirty_peers.contains(&target));
}

/// The peer refreshes its withheld ORF family while selection holds it.
/// A withheld family has no table for its marker to follow, so the refresh
/// does not put the marker behind one: the release sends it, and the
/// answer that follows carries its `BoRR` and `EoRR`.
#[test]
fn withheld_orf_family_refreshed_under_selection_keeps_its_refresh_markers() {
    let (mut manager, _source_rx, mut target_rx) = setup_withheld_v6();
    let source = peer_v4(SOURCE_ADDR);
    let target = peer_v4(TARGET_ADDR);
    let mut seen = BTreeSet::new();
    let mut eors = HashMap::new();
    assert_eq!(observe(&mut target_rx, true, &mut seen, &mut eors), 2);
    assert!(!manager.dirty_peers.contains(&target));
    refresh(&mut manager, V6);
    assert!(manager.eor_behind_orf_table(target).is_empty());

    manager.handle_update(RibUpdate::EndOfRib {
        peer: source,
        session_id: SOURCE_SESSION,
        afi: V6.0,
        safi: V6.1,
    });
    for _ in 0..4 {
        manager.resync_dirty_peers_bounded();
    }
    let mut wire = Vec::new();
    while let Ok(update) = target_rx.try_recv().map(delivered) {
        assert_eq!(update.announce.len(), 0, "a withheld family sends no table");
        wire.push((update.end_of_rib.clone(), update.refresh_markers.clone()));
    }
    assert_eq!(
        wire,
        [
            (vec![V6], vec![]),
            (
                vec![],
                vec![
                    (V6.0, V6.1, rustbgpd_wire::RouteRefreshSubtype::BoRR),
                    (V6.0, V6.1, rustbgpd_wire::RouteRefreshSubtype::EoRR),
                ]
            ),
        ]
    );
    assert!(manager.eor_pending(target).is_empty());
    assert!(!manager.pending_refresh.contains_key(&target));
}

/// Drain the writer, then run the dirty-resync retry until the target settles.
fn pump(
    manager: &mut RibManager,
    receiver: &mut mpsc::Receiver<OutboundRouteUpdate>,
    announced: &mut Vec<Prefix>,
    eors: &mut Vec<(Afi, Safi)>,
) {
    for _ in 0..16 {
        while let Ok(update) = receiver.try_recv().map(delivered) {
            assert_eq!(
                update.unicast_withdrawals().copied().collect::<Vec<_>>(),
                [] as [(Prefix, u32); 0]
            );
            announced.extend(update.announce.iter().map(|route| route.prefix));
            eors.extend(update.end_of_rib.iter().copied());
        }
        if !manager.dirty_peers.contains(&peer_v4(TARGET_ADDR)) {
            return;
        }
        manager.distribute_resync_request();
    }
    panic!("target never settled");
}

#[test]
fn withheld_orf_family_unlock_completion_ignores_writer_capacity() {
    for capacity in [1, 64] {
        let (_tx, rx) = mpsc::channel(8);
        let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
        let _source_rx = connect(
            &mut manager,
            peer_v4(SOURCE_ADDR),
            SOURCE_SESSION,
            false,
            &[],
            64,
        );
        receive(&mut manager, &[ordinary_v4(), ordinary_v6(0x100)]);
        let target = peer_v4(TARGET_ADDR);
        let mut target_rx = connect_withheld_v6(&mut manager, false, capacity);
        assert!(!manager.gr_peers.contains_key(&target));
        assert!(!manager.eor_withheld(target, V6));
        assert_eq!(
            !manager.eor_pending(target).is_empty(),
            capacity == 1,
            "capacity {capacity}: only the one-slot writer defers the PeerUp markers"
        );

        // Unlock IPv6 while any backpressured PeerUp marker is still queued.
        let mut announced = Vec::new();
        let mut eors = Vec::new();
        while let Ok(update) = target_rx.try_recv().map(delivered) {
            announced.extend(update.announce.iter().map(|route| route.prefix));
            eors.extend(update.end_of_rib.iter().copied());
        }
        manager.handle_update(RibUpdate::PeerFamilySendable {
            peer: target,
            session_id: TARGET_SESSION,
            family: V6,
            add_path_send_limit: None,
        });
        pump(&mut manager, &mut target_rx, &mut announced, &mut eors);
        eors.sort_unstable_by_key(|&(afi, safi)| (afi as u16, safi as u8));
        assert_eq!(announced, [ordinary_v4()], "capacity {capacity}");
        assert_eq!(
            eors,
            [V4, V6],
            "capacity {capacity}: one honest-empty IPv6 EoR, not held for the refresh"
        );
        assert!(manager.peer_orf_pending[&target].contains(&V6));
        assert!(manager.eor_pending(target).is_empty());
        assert!(manager.eor_behind_orf_table(target).is_empty());

        // The peer's own refresh brings the table with its ordinary response
        // marker; no initial marker is left over for it.
        refresh(&mut manager, V6);
        let mut refreshed = Vec::new();
        let mut refresh_eors = Vec::new();
        pump(
            &mut manager,
            &mut target_rx,
            &mut refreshed,
            &mut refresh_eors,
        );
        assert_eq!(refreshed, [ordinary_v6(0x100)], "capacity {capacity}");
        assert_eq!(refresh_eors, [V6], "capacity {capacity}");
        assert!(!manager.peer_orf_pending.contains_key(&target));
        assert!(manager.eor_pending(target).is_empty());
        assert!(manager.eor_behind_orf_table(target).is_empty());
    }
}

fn push_v4_orf(manager: &mut RibManager, when: WhenToRefresh) {
    let (reply, mut response) = oneshot::channel();
    manager.handle_update(RibUpdate::PeerOrfUpdate {
        peer: peer_v4(TARGET_ADDR),
        session_id: TARGET_SESSION,
        afi: V4.0,
        safi: V4.1,
        when,
        groups: vec![vec![AddressPrefixOrf {
            action: OrfAction::Add,
            match_: OrfMatch::Permit,
            sequence: 1,
            min_len: 0,
            max_len: 32,
            prefix: Some(Prefix::V4(Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0))),
        }]],
        reply,
    });
    response
        .try_recv()
        .expect("synchronous ORF reply")
        .expect("ORF update accepted");
}

/// The ORF gate kept this receiver out of the incremental release batches.
/// Its first IPv4 announcement must be the complete resync, before its marker.
fn check_orf_release(
    manager: &mut RibManager,
    output: &mut mpsc::Receiver<OutboundRouteUpdate>,
    expected: &[Prefix],
) {
    drain_unicast_release(manager);
    drain_resync_ticks(manager);
    let mut tables = 0;
    let mut markers = 0;
    while let Ok(update) = output.try_recv().map(delivered) {
        assert_eq!(update.refresh_markers, []);
        assert!(update.unicast_withdrawals().next().is_none());
        // A forced resync may repeat the unrelated IPv6 table too.
        let rows: BTreeSet<_> = update
            .announce
            .iter()
            .map(|route| route.prefix)
            .filter(|prefix| matches!(prefix, Prefix::V4(_)))
            .collect();
        if !rows.is_empty() {
            assert_eq!(markers, 0, "resync after initial End-of-RIB");
            assert_eq!(rows.len(), expected.len(), "partial ORF resync");
            assert_eq!(rows, expected.iter().copied().collect());
            tables += 1;
        }
        if update.end_of_rib.contains(&V4) {
            assert_eq!(tables, 1, "End-of-RIB overtook the forced ORF table");
            markers += 1;
        }
    }
    assert_eq!(
        (tables, markers),
        (1, 1),
        "expected one ORF table then one End-of-RIB"
    );
    assert_completed(manager, output);
}

#[test]
fn immediate_orf_mid_release_waits_for_the_complete_table() {
    let (mut manager, _source, mut output) = setup(&[V4], 64, false);
    let mut expected: Vec<_> = (0..2048)
        .map(|n| make_indexed_route(n, SOURCE_ADDR).prefix)
        .collect();
    receive(&mut manager, &expected);
    expected.push(ordinary_v4());
    // Consume the initial IPv6 table and its End-of-RIB.
    observe(
        &mut output,
        false,
        &mut BTreeSet::new(),
        &mut HashMap::new(),
    );

    manager.handle_update(RibUpdate::EndOfRib {
        peer: peer_v4(SOURCE_ADDR),
        session_id: SOURCE_SESSION,
        afi: V4.0,
        safi: V4.1,
    });
    manager.advance_unicast_release();
    assert!(manager.unicast_release_in_progress(V4.0));
    assert!(!manager.release_delivery_pending());
    let selected = manager.loc_rib.family_lens().unicast[0];
    assert!(selected > 0 && selected < expected.len());
    push_v4_orf(&mut manager, WhenToRefresh::Immediate);
    manager.resync_dirty_peers_bounded();
    assert!(
        output.is_empty(),
        "ORF sent a partial table with only {selected} IPv4 rows selected"
    );
    check_orf_release(&mut manager, &mut output, &expected);
}

/// The table goes out once and before its End-of-RIB, whether or not a tick
/// runs before the hold ends.
#[test]
fn immediate_orf_mid_stage_is_handed_to_the_resync_tick() {
    immediate_orf_mid_stage(false);
    immediate_orf_mid_stage(true);
}

fn immediate_orf_mid_stage(tick: bool) {
    use crate::outbound_credit::CHUNK_ROWS;

    let waiter = peer_v4(Ipv4Addr::new(192, 0, 2, 93));
    let target = peer_v4(TARGET_ADDR);
    let (_tx, rx) = mpsc::channel(8);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
        .with_selection_deferral(SelectionDeferralConfig {
            timeout: Duration::from_mins(2),
            waiters: vec![SelectionDeferralWaiterConfig {
                peer: waiter.into(),
                families: vec![V4],
            }],
        });
    manager.test_force_ungrouped = true;
    register_test_peer(&mut manager, peer_v4(SOURCE_ADDR), SOURCE_SESSION);
    let expected: Vec<_> = (0..u32::try_from(CHUNK_ROWS).unwrap())
        .map(|n| make_indexed_route(n, SOURCE_ADDR).prefix)
        .collect();
    // One pre-arm key, then a full batch counting it. The last key's duplicate
    // in the deferred/announcer merge leaves a poll after the last delivery.
    // A further delivery would itself mark the forced receiver dirty, and only
    // the end of the Stage is to do that here.
    receive(&mut manager, &expected[..1]);
    let _survivor = connect(&mut manager, waiter, 1, false, &[], 64);
    let _replacement = connect(&mut manager, waiter, 2, false, &[], 64);
    receive(&mut manager, &expected[1..]);
    let mut output = connect(&mut manager, target, TARGET_SESSION, false, &[V4], 64);
    while let Ok(update) = output.try_recv() {
        assert!(update.announce.is_empty() && !update.end_of_rib.contains(&V4));
    }
    // Expire only the ORF marker hold. Selection still holds the marker,
    // and opening the filter no longer makes the receiver dirty by itself.
    manager.expire_eor_holds(manager.orf_eor_hold[&target]);
    manager.handle_update(RibUpdate::PeerDown {
        peer: waiter,
        session_id: 2,
    });
    for _ in 0..128 {
        if manager.loc_rib.len() == expected.len() && !manager.release_delivery_pending() {
            break;
        }
        manager.advance_unicast_release();
    }
    assert_eq!(manager.loc_rib.len(), expected.len());
    assert!(!manager.release_delivery_pending());
    assert!(manager.unicast_release_in_progress(V4.0));
    push_v4_orf(&mut manager, WhenToRefresh::Immediate);
    drain_unicast_release(&mut manager);
    assert!(manager.selection_convergence_held(V4));
    assert!(manager.force_outbound_peers.contains(&target));
    assert!(
        manager.dirty_peers.contains(&target),
        "no tick runs the resend that waited for the Stage"
    );
    assert!(output.is_empty(), "the Stage itself sent the ORF table");
    if tick {
        drain_resync_ticks(&mut manager);
        assert!(!output.is_empty(), "the table waits for the hold");
    }
    assert!(manager.selection_convergence_held(V4));

    assert!(
        manager
            .selection_deferral_begin_route_refresh(waiter, 1, V4)
            .is_none()
    );
    let release = manager
        .selection_deferral_end_route_refresh(waiter, 1, V4)
        .unwrap();
    manager.apply_selection_deferral_transitions([release], "collision refresh completed");
    check_orf_release(&mut manager, &mut output, &expected);
}

#[test]
fn deferred_orf_update_keeps_the_initial_gate_through_selection_release() {
    let (mut manager, _source_rx, mut target_rx) = setup(&[V4], 64, true);
    let target = peer_v4(TARGET_ADDR);
    let mut seen = BTreeSet::new();
    let mut eors = HashMap::new();
    observe(&mut target_rx, false, &mut seen, &mut eors);
    assert_eq!(seen, BTreeSet::from([ordinary_v6(0x100)]));
    assert_eq!(eors, HashMap::from([(V6, 1)]));
    assert!(manager.eor_behind_orf_table(target).contains(&V4));

    // RFC 5291 §6: DEFER installs the entries but is not the refresh that
    // opens the family.
    push_v4_orf(&mut manager, WhenToRefresh::Defer);
    assert!(
        manager
            .peer_orf_pending
            .get(&target)
            .is_some_and(|gated| gated.contains(&V4)),
        "a DEFER ORF must not lift the initial-advertisement gate"
    );
    assert!(manager.peer_orf_filters[&target].contains_key(&V4));
    assert_eq!(observe(&mut target_rx, false, &mut seen, &mut eors), 0);

    // Release must not send the IPv4 table or EoR the peer has not asked for.
    release_v4(&mut manager);
    manager.distribute_resync_request();
    observe(&mut target_rx, false, &mut seen, &mut eors);
    assert_eq!(seen, BTreeSet::from([ordinary_v6(0x100)]));
    assert!(manager.eor_behind_orf_table(target).contains(&V4));
    assert!(manager.peer_orf_pending[&target].contains(&V4));

    push_v4_orf(&mut manager, WhenToRefresh::Immediate);
    assert!(observe(&mut target_rx, true, &mut seen, &mut eors) > 0);
    assert_eq!(seen, BTreeSet::from([ordinary_v4(), ordinary_v6(0x100)]));
    assert_eq!(eors, HashMap::from([(V4, 1), (V6, 1)]));
    assert_completed(&mut manager, &mut target_rx);
}

/// The held marker of one ORF-gated family arms the cap. Another gated
/// family that selection does not hold keeps its honest-empty End-of-RIB
/// toward a peer without Graceful Restart. A helper, which may hold routes
/// from the previous process, gets that marker behind the table too.
#[test]
fn armed_cap_defers_another_gated_family_only_toward_a_helper() {
    for helper in [false, true] {
        let source = peer_v4(SOURCE_ADDR);
        let target = peer_v4(TARGET_ADDR);
        let (_tx, rx) = mpsc::channel(8);
        let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
            .with_selection_deferral(SelectionDeferralConfig {
                timeout: Duration::from_secs(60),
                waiters: vec![SelectionDeferralWaiterConfig {
                    peer: source.into(),
                    families: vec![V4],
                }],
            });
        let _source_rx = connect(&mut manager, source, SOURCE_SESSION, false, &[], 64);
        receive(&mut manager, &[ordinary_v4(), ordinary_v6(0x100)]);
        let mut target_rx = connect_as(
            &mut manager,
            target,
            TARGET_SESSION,
            false,
            helper,
            &[V4, V6],
            64,
        );
        assert!(
            manager.orf_eor_hold.contains_key(&target),
            "IPv4's held marker armed the cap"
        );
        let eors: Vec<_> = std::iter::from_fn(|| target_rx.try_recv().map(delivered).ok())
            .flat_map(|update| update.end_of_rib)
            .collect();
        let (sent, held) = if helper {
            (vec![], HashSet::from([V4, V6]))
        } else {
            (vec![V6], HashSet::from([V4]))
        };
        assert_eq!(eors, sent, "helper={helper}");
        assert_eq!(manager.eor_behind_orf_table(target), held);
    }
}

/// A replay grace window longer than the ORF cap: the cap releases the
/// unlocked family's marker into the grace hold, a refresh after the cap
/// but inside the window sends the table at once, and the End-of-RIB
/// follows at the window's end.
#[tokio::test(start_paused = true)]
async fn refresh_after_the_cap_inside_a_longer_grace_keeps_table_first() {
    let source = peer_v4(SOURCE_ADDR);
    let target = peer_v4(TARGET_ADDR);
    let grace_end = tokio::time::Instant::now() + Duration::from_secs(120);
    let (_tx, rx) = mpsc::channel(8);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
        .with_eor_grace(crate::EorGraceConfig {
            peers: vec![crate::EorGracePeerConfig {
                peer: target.into(),
                deadline: grace_end,
                families: vec![V4, V6],
            }],
            replay_owners: vec!["controller".into()],
        });
    let _source_rx = connect(&mut manager, source, SOURCE_SESSION, false, &[], 64);
    receive(&mut manager, &[ordinary_v4(), ordinary_v6(0x100)]);
    let mut target_rx = connect_withheld_v6(&mut manager, true, 64);
    let mut seen = BTreeSet::new();
    let mut eors = HashMap::new();
    observe(&mut target_rx, true, &mut seen, &mut eors);
    manager.handle_update(RibUpdate::PeerFamilySendable {
        peer: target,
        session_id: TARGET_SESSION,
        family: V6,
        add_path_send_limit: None,
    });
    let cap = manager
        .next_eor_hold_deadline()
        .expect("the unlock armed the cap");
    assert!(cap < grace_end);
    tokio::time::advance(Duration::from_secs(60)).await;
    manager.expire_eor_holds(cap);
    assert!(manager.orf_eor_cap_passed.contains(&target));
    assert!(manager.eor_pending(target).contains(&V6));
    observe(&mut target_rx, true, &mut seen, &mut eors);
    assert_eq!(eors, HashMap::new(), "grace still holds every marker");
    tokio::time::advance(Duration::from_secs(30)).await;
    let sender = manager.outbound_peers[&target].clone();
    let full = sender.try_reserve_many(sender.max_capacity()).unwrap();
    refresh(&mut manager, V6);
    assert!(manager.pending_refresh[&target].contains(&V6));
    drop(full);
    manager.resync_dirty_peers_bounded();
    observe(&mut target_rx, true, &mut seen, &mut eors);
    assert!(
        seen.contains(&ordinary_v6(0x100)),
        "the table goes out at once"
    );
    assert_eq!(eors, HashMap::new(), "its End-of-RIB waits for the window");
    tokio::time::advance(Duration::from_secs(30)).await;
    assert_eq!(manager.next_eor_hold_deadline(), Some(grace_end));
    manager.expire_eor_holds(grace_end);
    observe(&mut target_rx, true, &mut seen, &mut eors);
    assert_eq!(eors, HashMap::from([(V4, 1), (V6, 1)]));
}
