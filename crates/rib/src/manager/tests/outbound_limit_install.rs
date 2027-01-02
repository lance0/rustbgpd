use super::*;
use std::num::NonZeroU32;
use std::sync::Mutex;

use super::exportability::MockExactExportEncoder;
use super::outbound_prefix_limits::{
    advertised_prefixes, announce, apply, apply_to_wire, fill_writer, limit_config,
    outbound_limit_actor_samples, prepare, register_peer_with_families, withdraw,
};
use crate::update::ExactExportKey;

fn install_route(afi: Afi, index: u32, source: PeerId) -> Route {
    let mut route = if afi == Afi::Ipv4 {
        make_indexed_route(index, Ipv4Addr::new(192, 0, 2, 240))
    } else {
        make_v6_route(
            Ipv6Prefix::new(
                Ipv6Addr::from((0x2001_0db8_u128 << 96) | u128::from(index)),
                128,
            ),
            Ipv6Addr::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 1),
        )
    };
    route.peer = source;
    route.is_stale = index.is_multiple_of(2);
    route
}

fn install_fixture(
    selected: Afi,
    excluded: u32,
) -> (
    RibManager,
    PeerId,
    BTreeSet<Prefix>,
    mpsc::Receiver<OutboundRouteUpdate>,
) {
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let peer = peer_v4(Ipv4Addr::new(192, 0, 2, 241));
    let mut output = register_peer_with_families(&mut manager, peer, &dual_stack_sendable());
    assert!(manager.grouped_member_of(peer).is_some());
    let source = peer_v4(Ipv4Addr::new(192, 0, 2, 240));
    let rejected: Vec<_> = (0..excluded)
        .map(|index| {
            ExactExportKey::Unicast(install_route(selected, 1000 + index, source).prefix, 0)
        })
        .collect();
    let encoder = MockExactExportEncoder::accepting(1);
    encoder.set_profile(1, rejected.clone());
    manager.peer_export_encoders.insert(peer, encoder);
    let accepted: Vec<_> = [Afi::Ipv4, Afi::Ipv6]
        .into_iter()
        .flat_map(|afi| (0..4).map(move |index| install_route(afi, index, source)))
        .collect();
    let expected = accepted.iter().map(|route| route.prefix).collect();
    let mut remote = accepted;
    remote.extend((0..excluded).map(|index| install_route(selected, 1000 + index, source)));
    announce(&mut manager, source, remote);
    announce(
        &mut manager,
        peer,
        (0..excluded)
            .map(|index| install_route(selected, 2000 + index, peer))
            .collect(),
    );
    let mut wire = BTreeSet::new();
    while let Ok(update) = output.try_recv() {
        for route in update.announce.iter() {
            wire.insert(route.prefix);
        }
        for &(prefix, _) in update.unicast_withdrawals() {
            wire.remove(&prefix);
        }
    }
    assert_eq!(wire, expected);
    for key in rejected {
        assert!(manager.peer_unexportable[&peer].contains(&key));
    }
    // Absent group slots can still have retained exact-export refusals.
    for index in 0..excluded {
        let prefix = install_route(selected, 3000 + index, source).prefix;
        manager.set_exact_export_rejection(peer, ExactExportKey::Unicast(prefix, 0), true);
    }
    (manager, peer, expected, output)
}

fn selected_config(
    peer: PeerId,
    afi: Afi,
    cap: Option<u32>,
) -> crate::update::OutboundPrefixLimitConfig {
    if afi == Afi::Ipv4 {
        limit_config(&[(peer, cap, None)], &[])
    } else {
        limit_config(&[(peer, None, cap)], &[])
    }
}

fn assert_inventory(manager: &RibManager, peer: PeerId, afi: Afi, expected: &BTreeSet<Prefix>) {
    let entry = &manager.outbound_prefix_limits[&peer];
    let expected: BTreeSet<_> = expected
        .iter()
        .copied()
        .filter(|prefix| prefix_family(prefix).0 == afi)
        .collect();
    assert_eq!(entry.grouped_len(afi), expected.len());
    for prefix in expected {
        assert!(
            entry.grouped_contains(&prefix),
            "missing admitted prefix {prefix}"
        );
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "real Apply dispatch checks interior replies, its pending acknowledgement and three fenced lanes together"
)]
fn observe_apply(manager: &mut RibManager, txn: u64) -> BTreeMap<&'static str, usize> {
    let expected_count = manager.loc_rib.len();
    let before: BTreeMap<_, _> = manager
        .ribs
        .iter()
        .map(|(peer, rib)| (*peer, (rib.len(), rib.maintained_stale_route_counts())))
        .collect();
    let (query_tx, query_rx) = mpsc::channel(1);
    manager.query_rx = query_rx;
    let (reply, general) = oneshot::channel();
    query_tx
        .try_send(RibUpdate::QueryLocRibCount { reply })
        .unwrap();
    let general = Arc::new(Mutex::new(general));
    let (tx, rx) = mpsc::channel(1);
    manager.rx = rx;
    let (reply, mutation) = oneshot::channel();
    tx.try_send(RibUpdate::QueryLocRibCount { reply }).unwrap();
    let mutation = Arc::new(Mutex::new(mutation));
    let (summary_tx, summary_rx) = mpsc::channel(1);
    manager.summary_rx = Some(summary_rx);
    let (reply, summary) = oneshot::channel();
    summary_tx
        .try_send(crate::RibSummaryQuery::NeighborRibSnapshots {
            peers: Vec::new(),
            comparison: None,
            include_retained: crate::RetainedRows::All,
            reply,
        })
        .unwrap();
    let summary = Arc::new(Mutex::new(summary));
    let (readiness_tx, readiness_rx) = mpsc::channel(1);
    manager.readiness_rx = Some(readiness_rx);
    let pending = Arc::new(Mutex::new(
        None::<oneshot::Receiver<Result<usize, crate::RibReadinessError>>>,
    ));
    let stages = Arc::new(Mutex::new(BTreeMap::<&'static str, usize>::new()));
    let (reply, response) = oneshot::channel();
    let response = Arc::new(Mutex::new(response));
    manager.flush_poll_budget = Duration::ZERO;
    manager.replacement_readiness_test_hook = Some(Arc::new({
        let pending = Arc::clone(&pending);
        let stages = Arc::clone(&stages);
        let general = Arc::clone(&general);
        let mutation = Arc::clone(&mutation);
        let summary = Arc::clone(&summary);
        let response = Arc::clone(&response);
        move |stage| {
            assert!(matches!(
                general.lock().unwrap().try_recv(),
                Err(oneshot::error::TryRecvError::Empty)
            ));
            assert!(matches!(
                mutation.lock().unwrap().try_recv(),
                Err(oneshot::error::TryRecvError::Empty)
            ));
            assert!(matches!(
                summary.lock().unwrap().try_recv(),
                Err(oneshot::error::TryRecvError::Empty)
            ));
            if stage.starts_with("outbound_limit_") || stage.starts_with("grouped_") {
                assert!(
                    matches!(
                        response.lock().unwrap().try_recv(),
                        Err(oneshot::error::TryRecvError::Empty)
                    ),
                    "Apply acknowledged before its inventory work completed"
                );
            }
            if let Some(mut response) = pending.lock().unwrap().take() {
                assert_eq!(
                    response
                        .try_recv()
                        .expect("preceding actual-install checkpoint must answer readiness")
                        .unwrap(),
                    expected_count
                );
            }
            *stages.lock().unwrap().entry(stage).or_default() += 1;
            let (reply, response) = oneshot::channel();
            readiness_tx
                .try_send(crate::RibReadinessQuery::LocRibCount {
                    reply,
                    enqueued: Instant::now(),
                })
                .unwrap();
            *pending.lock().unwrap() = Some(response);
        }
    }));
    manager.handle_update(RibUpdate::ApplyOutboundPrefixLimits {
        txn,
        activate: true,
        reply,
    });
    manager.replacement_readiness_test_hook = None;
    assert_eq!(response.lock().unwrap().try_recv().unwrap(), Ok(()));
    assert_eq!(
        pending
            .lock()
            .unwrap()
            .take()
            .expect("Apply must install a readiness owner")
            .try_recv()
            .unwrap()
            .unwrap(),
        expected_count
    );
    assert_eq!(manager.loc_rib.len(), expected_count);
    assert_eq!(
        manager
            .ribs
            .iter()
            .map(|(peer, rib)| (*peer, (rib.len(), rib.maintained_stale_route_counts())))
            .collect::<BTreeMap<_, _>>(),
        before
    );
    assert_eq!(manager.primary_backlog(), 1);
    manager.drain_queries(1);
    assert_eq!(general.lock().unwrap().try_recv().unwrap(), expected_count);
    manager.drain_summary_queries();
    assert!(summary.lock().unwrap().try_recv().is_ok());
    let queued = manager.rx.try_recv().unwrap();
    manager.handle_update(queued);
    assert_eq!(mutation.lock().unwrap().try_recv().unwrap(), expected_count);
    stages.lock().unwrap().clone()
}

fn install_services_excluded_inputs(afi: Afi) {
    for excluded in [0, 8] {
        let (mut manager, peer, expected, _output) = install_fixture(afi, excluded);
        let gid = manager.grouped_member_of(peer).unwrap();
        let table_count = manager.group_ribs[&gid].table.len();
        assert_eq!(manager.grouped_advertised_count(peer), Some(expected.len()));
        prepare(&mut manager, 1, selected_config(peer, afi, Some(64))).unwrap();
        let stages = observe_apply(&mut manager, 1);
        assert_eq!(
            stages["grouped_advertised_input"], table_count,
            "both AFIs and source/rejected exclusions must checkpoint before filtering"
        );
        assert_eq!(
            stages["outbound_limit_install_inventory"], 2,
            "materialization must service allocation edges"
        );
        assert_inventory(&manager, peer, afi, &expected);
        assert_eq!(manager.outbound_limit_recovery_for(peer), Vec::<Afi>::new());
    }
}

#[test]
fn outbound_limit_install_services_excluded_inputs_ipv4() {
    install_services_excluded_inputs(Afi::Ipv4);
}

#[test]
fn outbound_limit_install_services_excluded_inputs_ipv6() {
    install_services_excluded_inputs(Afi::Ipv6);
}

fn install_reserves_unique_prefix_growth(afi: Afi) {
    const PREFIXES: u32 = 32_768;
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let peer = peer_v4(Ipv4Addr::new(192, 0, 2, 241));
    let mut output = register_peer_with_families(&mut manager, peer, &dual_stack_sendable());
    let source = peer_v4(Ipv4Addr::new(192, 0, 2, 240));
    let routes: Vec<_> = (0..PREFIXES)
        .map(|index| install_route(afi, index, source))
        .collect();
    let expected = routes.iter().map(|route| route.prefix).collect();
    for chunk in routes.chunks(256) {
        announce(&mut manager, source, chunk.to_vec());
        while output.try_recv().is_ok() {}
    }
    assert!(!manager.dirty_peers.contains(&peer));
    let gid = manager.grouped_member_of(peer).unwrap();
    // A controlled second path tests unique-prefix collection, not Add-Path grouping.
    let mut duplicate = install_route(afi, 0, source);
    duplicate.path_id = 7;
    manager
        .group_ribs
        .get_mut(&gid)
        .unwrap()
        .table
        .insert(duplicate);
    assert_eq!(
        manager.group_ribs[&gid].table.len(),
        usize::try_from(PREFIXES).unwrap() + 1
    );
    prepare(
        &mut manager,
        1,
        selected_config(peer, afi, Some(PREFIXES + 1)),
    )
    .unwrap();
    apply(&mut manager, 1, true).unwrap();
    assert_inventory(&manager, peer, afi, &expected);
    assert_eq!(manager.loc_rib.len(), usize::try_from(PREFIXES).unwrap());
    assert_eq!(
        manager.ribs[&source].len(),
        usize::try_from(PREFIXES).unwrap()
    );
}

#[test]
fn outbound_limit_install_reserves_unique_prefix_growth_ipv4() {
    install_reserves_unique_prefix_growth(Afi::Ipv4);
}

#[test]
fn outbound_limit_install_reserves_unique_prefix_growth_ipv6() {
    install_reserves_unique_prefix_growth(Afi::Ipv6);
}

/// Split horizon hides the member's own routes from its projection, so a
/// member originating most of the shared table must not retain capacity for
/// the whole table: the limit bounds the set for its lifetime.
fn install_reservation_is_bounded_by_limit(afi: Afi) {
    const ORIGINATED: u32 = 32_768;
    const LIMIT: u32 = 64;
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let member = peer_v4(Ipv4Addr::new(192, 0, 2, 241));
    let mut output = register_peer_with_families(&mut manager, member, &dual_stack_sendable());
    let other = peer_v4(Ipv4Addr::new(192, 0, 2, 240));
    let originated: Vec<_> = (0..ORIGINATED)
        .map(|index| install_route(afi, index, member))
        .collect();
    for chunk in originated.chunks(256) {
        announce(&mut manager, member, chunk.to_vec());
        while output.try_recv().is_ok() {}
    }
    let remote: Vec<_> = (0..4)
        .map(|index| install_route(afi, 100_000 + index, other))
        .collect();
    let expected = remote.iter().map(|route| route.prefix).collect();
    announce(&mut manager, other, remote);
    while output.try_recv().is_ok() {}
    let gid = manager.grouped_member_of(member).unwrap();
    assert_eq!(
        manager.group_ribs[&gid].table.unicast_prefix_count(afi),
        usize::try_from(ORIGINATED).unwrap() + 4
    );
    prepare(&mut manager, 1, selected_config(member, afi, Some(LIMIT))).unwrap();
    apply(&mut manager, 1, true).unwrap();
    assert_inventory(&manager, member, afi, &expected);
    let capacity = manager.outbound_prefix_limits[&member].grouped_capacity(afi);
    assert!(
        capacity <= 2 * LIMIT as usize,
        "retained capacity {capacity} exceeds twice the limit {LIMIT}"
    );
}

#[test]
fn outbound_limit_install_reservation_is_bounded_by_limit_ipv4() {
    install_reservation_is_bounded_by_limit(Afi::Ipv4);
}

#[test]
fn outbound_limit_install_reservation_is_bounded_by_limit_ipv6() {
    install_reservation_is_bounded_by_limit(Afi::Ipv6);
}

#[test]
fn outbound_limit_install_retires_only_removed_family_and_keeps_recovery_idempotent() {
    let (mut manager, peer, expected, mut output) = install_fixture(Afi::Ipv4, 8);
    let config = limit_config(&[(peer, Some(64), Some(64))], &[]);
    prepare(&mut manager, 1, config.clone()).unwrap();
    observe_apply(&mut manager, 1);
    for afi in [Afi::Ipv4, Afi::Ipv6] {
        assert_inventory(&manager, peer, afi, &expected);
    }
    let retry = observe_apply(&mut manager, 1);
    assert!(!retry.contains_key("outbound_limit_install_inventory"));
    assert!(!retry.contains_key("outbound_limit_inventory_retirement"));
    prepare(&mut manager, 2, config).unwrap();
    let unchanged = observe_apply(&mut manager, 2);
    assert!(!unchanged.contains_key("outbound_limit_install_inventory"));
    assert!(!unchanged.contains_key("outbound_limit_inventory_retirement"));
    prepare(
        &mut manager,
        3,
        limit_config(&[(peer, None, Some(64))], &[]),
    )
    .unwrap();
    let removed_v4 = observe_apply(&mut manager, 3);
    assert_eq!(
        removed_v4["outbound_limit_inventory_retirement"], 6,
        "four old prefixes and both allocation boundaries checkpoint"
    );
    assert_eq!(
        manager.outbound_prefix_limits[&peer].grouped_len(Afi::Ipv4),
        0
    );
    assert_inventory(&manager, peer, Afi::Ipv6, &expected);
    assert_eq!(
        manager.outbound_prefix_limits[&peer]
            .family(Afi::Ipv6)
            .unwrap()
            .limit,
        NonZeroU32::new(64)
    );
    assert!(!manager.outbound_limit_recovery_pending());
    prepare(&mut manager, 4, limit_config(&[], &[])).unwrap();
    let removed_v6 = observe_apply(&mut manager, 4);
    assert_eq!(removed_v6["outbound_limit_inventory_retirement"], 6);
    assert!(!manager.outbound_prefix_limits.contains_key(&peer));
    assert!(!manager.outbound_limit_recovery_pending());
    observe_apply(&mut manager, 4);
    assert!(!manager.outbound_limit_recovery_pending());
    assert!(output.try_recv().is_err(), "no change to advertised routes");
}

#[test]
fn outbound_limit_install_empty_inventory_still_services_allocation_and_retirement() {
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let peer = peer_v4(Ipv4Addr::new(192, 0, 2, 241));
    let _output = register_peer_with_families(&mut manager, peer, &dual_stack_sendable());
    prepare(&mut manager, 1, selected_config(peer, Afi::Ipv4, Some(1))).unwrap();
    let installed = observe_apply(&mut manager, 1);
    assert_eq!(installed["outbound_limit_install_inventory"], 2);
    assert_eq!(
        manager.outbound_prefix_limits[&peer].grouped_len(Afi::Ipv4),
        0
    );
    prepare(&mut manager, 2, limit_config(&[], &[])).unwrap();
    let removed = observe_apply(&mut manager, 2);
    assert_eq!(removed["outbound_limit_inventory_retirement"], 2);
    assert!(!manager.outbound_prefix_limits.contains_key(&peer));
    assert!(!manager.outbound_limit_recovery_pending());
}

/// Bring `peer` up on the RIB's real registration path as `session_id`,
/// replacing `supersedes` when it names a live session. Drop the replaced
/// session's receiver first, as its ended transport does: an unread initial
/// table still holds the peer's outbound credit.
fn session_up(
    manager: &mut RibManager,
    peer: PeerId,
    session_id: u64,
    supersedes: u64,
) -> mpsc::Receiver<OutboundRouteUpdate> {
    session_up_with_paths(manager, peer, session_id, supersedes, 0)
}

/// [`session_up`] with Add-Path send, which keeps the peer out of every
/// update group when `add_path_send_max` is above zero.
fn session_up_with_paths(
    manager: &mut RibManager,
    peer: PeerId,
    session_id: u64,
    supersedes: u64,
    add_path_send_max: u32,
) -> mpsc::Receiver<OutboundRouteUpdate> {
    let (outbound_tx, outbound_rx) = mpsc::channel(64);
    manager.handle_update(RibUpdate::PeerUp {
        peer,
        session_id,
        supersedes: std::num::NonZeroU64::new(supersedes),
        peer_asn: 65_000,
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        outbound_tx,
        export_policy: None,
        sendable_families: dual_stack_sendable(),
        is_ebgp: false,
        route_reflector_client: false,
        sole_neighbor: false,
        orr_vantage: None,
        per_client_best: false,
        interpret_rfc1997: true,
        add_path_send_families: if add_path_send_max > 0 {
            add_path_limits(dual_stack_sendable(), add_path_send_max)
        } else {
            vec![]
        },
        negotiated_orf_recv: vec![],
        negotiated_llgr_families: vec![],
    });
    assert_eq!(manager.outbound_session_ids.get(&peer), Some(&session_id));
    outbound_rx
}

/// A manager with four IPv4 routes to export.
fn window_fixture() -> (RibManager, BTreeSet<Prefix>) {
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let source = peer_v4(Ipv4Addr::new(192, 0, 2, 240));
    let routes: Vec<_> = (0..4)
        .map(|index| install_route(Afi::Ipv4, index, source))
        .collect();
    let expected = routes.iter().map(|route| route.prefix).collect();
    announce(&mut manager, source, routes);
    (manager, expected)
}

fn ipv4_limit(manager: &RibManager, peer: PeerId) -> Option<NonZeroU32> {
    manager
        .outbound_prefix_limits
        .get(&peer)
        .and_then(|limits| limits.family(Afi::Ipv4))
        .and_then(|family| family.limit)
}

/// A peer that first registers after Prepare never resolved against the
/// candidate there, so an Apply over Prepare's own peer list would leave it
/// unlimited for its whole session while reporting success.
#[test]
fn outbound_limit_apply_covers_a_peer_that_registers_after_prepare() {
    let (mut manager, expected) = window_fixture();
    let a = peer_v4(Ipv4Addr::new(192, 0, 2, 241));
    let b = peer_v4(Ipv4Addr::new(192, 0, 2, 242));
    let _a_output = session_up(&mut manager, a, 1, 0);
    prepare(
        &mut manager,
        1,
        limit_config(&[(a, Some(64), None), (b, Some(64), None)], &[]),
    )
    .unwrap();
    let _b_output = session_up(&mut manager, b, 2, 0);
    assert_eq!(
        ipv4_limit(&manager, b),
        None,
        "a registration must not read the prepared configuration"
    );
    apply(&mut manager, 1, true).unwrap();
    for peer in [a, b] {
        assert_eq!(ipv4_limit(&manager, peer), NonZeroU32::new(64), "{peer}");
        assert_inventory(&manager, peer, Afi::Ipv4, &expected);
    }
}

/// A session replaced after Prepare, under a new session ID or its old one,
/// takes the candidate too, on a lowering and on a raise that reopens what
/// the old limit withheld from it.
#[test]
fn outbound_limit_apply_covers_a_session_replaced_after_prepare() {
    for (old, new, session_id) in [
        (None, 64, 3),
        (Some(2), 64, 3),
        (Some(64), 8, 3),
        (None, 64, 1),
        (Some(2), 64, 1),
        (Some(64), 8, 1),
    ] {
        let (mut manager, expected) = window_fixture();
        let a = peer_v4(Ipv4Addr::new(192, 0, 2, 241));
        let b = peer_v4(Ipv4Addr::new(192, 0, 2, 242));
        prepare(&mut manager, 1, selected_config(a, Afi::Ipv4, old)).unwrap();
        apply(&mut manager, 1, true).unwrap();
        let a_output = session_up(&mut manager, a, 1, 0);
        let _b_output = session_up(&mut manager, b, 2, 0);
        prepare(
            &mut manager,
            2,
            limit_config(&[(a, Some(new), None), (b, Some(new), None)], &[]),
        )
        .unwrap();
        drop(a_output);
        let supersedes = if session_id == 1 {
            manager.handle_update(RibUpdate::PeerDown {
                peer: a,
                session_id,
            });
            0
        } else {
            1
        };
        let mut output = session_up(&mut manager, a, session_id, supersedes);
        assert_eq!(ipv4_limit(&manager, a), old.and_then(NonZeroU32::new));
        apply(&mut manager, 2, true).unwrap();
        let mut wire = BTreeSet::new();
        replay_wire(&mut output, &mut wire);
        while manager.drain_outbound_limit_recovery() {}
        for peer in [a, b] {
            assert_eq!(ipv4_limit(&manager, peer), NonZeroU32::new(new), "{peer}");
            assert_inventory(&manager, peer, Afi::Ipv4, &expected);
        }
        replay_wire(&mut output, &mut wire);
        assert_eq!(
            wire, expected,
            "limit {old:?} to {new}, session {session_id}"
        );
    }
}

/// A peer that goes down after Prepare does not fail the edit: it holds no
/// admission state, and its next session resolves the committed limits.
#[test]
fn outbound_limit_apply_ignores_a_peer_that_went_down_after_prepare() {
    let (mut manager, expected) = window_fixture();
    let down = peer_v4(Ipv4Addr::new(192, 0, 2, 241));
    let live = peer_v4(Ipv4Addr::new(192, 0, 2, 242));
    let down_output = session_up(&mut manager, down, 1, 0);
    let _live_output = session_up(&mut manager, live, 2, 0);
    prepare(
        &mut manager,
        1,
        limit_config(&[(down, Some(64), None), (live, Some(64), None)], &[]),
    )
    .unwrap();
    drop(down_output);
    manager.handle_update(RibUpdate::PeerDown {
        peer: down,
        session_id: 1,
    });
    apply(&mut manager, 1, true).unwrap();
    assert!(!manager.outbound_prefix_limits.contains_key(&down));
    assert_inventory(&manager, live, Afi::Ipv4, &expected);
    let _down_output = session_up(&mut manager, down, 3, 0);
    assert_eq!(ipv4_limit(&manager, down), NonZeroU32::new(64));
    assert_inventory(&manager, down, Afi::Ipv4, &expected);
    for peer in [down, live] {
        assert_eq!(manager.outbound_limit_recovery_for(peer), Vec::<Afi>::new());
    }
}

pub(super) fn replay_wire(
    output: &mut mpsc::Receiver<OutboundRouteUpdate>,
    wire: &mut BTreeSet<Prefix>,
) {
    while let Ok(update) = output.try_recv() {
        for &(prefix, _) in update.unicast_withdrawals() {
            wire.remove(&prefix);
        }
        wire.extend(update.announce.iter().map(|route| route.prefix));
    }
}

/// A session that registered after Prepare, under no limit or a higher one,
/// and already holds more than its new limit takes it without failing the
/// edit, which is persisted by then: what it was sent stays, net-new prefixes
/// are withheld, and dropping below the limit recovers them.
#[test]
fn outbound_limit_apply_installs_on_a_late_session_above_the_limit() {
    for (add_path_send_max, old) in [(0, None), (2, None), (0, Some(64))] {
        let (mut manager, mut expected) = window_fixture();
        let source = peer_v4(Ipv4Addr::new(192, 0, 2, 240));
        let a = peer_v4(Ipv4Addr::new(192, 0, 2, 241));
        let b = peer_v4(Ipv4Addr::new(192, 0, 2, 242));
        let _a_output = session_up(&mut manager, a, 1, 0);
        let config = |b_limit| limit_config(&[(a, Some(64), None), (b, b_limit, None)], &[]);
        prepare(&mut manager, 1, config(old)).unwrap();
        apply(&mut manager, 1, true).unwrap();
        prepare(&mut manager, 2, config(Some(2))).unwrap();
        let mut output = session_up_with_paths(&mut manager, b, 2, 0, add_path_send_max);
        assert_eq!(
            manager.grouped_member_of(b).is_some(),
            add_path_send_max == 0
        );
        let mut wire = BTreeSet::new();
        replay_wire(&mut output, &mut wire);
        assert_eq!(wire, expected);

        let captured = Arc::new(Mutex::new(Vec::new()));
        let subscriber = CaptureSubscriber {
            level: tracing::Level::WARN,
            events: Arc::clone(&captured),
        }
        .scoped();
        apply(&mut manager, 2, true).unwrap();
        drop(subscriber);
        let events = std::mem::take(&mut *captured.lock().unwrap());
        let [warning] = &events[..] else {
            panic!("expected one warning: {events:?}");
        };
        for (field, value) in [
            ("peer", b.label().clone()),
            ("family", "ipv4_unicast".to_string()),
            ("usage", "4".to_string()),
            ("limit", "2".to_string()),
        ] {
            assert_eq!(warning.0.get(field), Some(&value), "{events:?}");
        }
        assert_eq!(ipv4_limit(&manager, a), NonZeroU32::new(64));
        let row = |manager: &RibManager| {
            let row = manager.outbound_prefix_limit_rows(b).swap_remove(0);
            (row.usage, row.limit, row.headroom, row.blocking)
        };
        assert_eq!(row(&manager), (4, Some(2), Some(0), true));
        assert_eq!(manager.outbound_limit_recovery_for(b), Vec::<Afi>::new());

        // A later edit that keeps this limit is not refused for the usage.
        prepare(&mut manager, 3, config(Some(2))).unwrap();
        apply(&mut manager, 3, true).unwrap();
        assert_eq!(row(&manager), (4, Some(2), Some(0), true));

        // A net-new prefix is withheld; an admitted one still updates.
        let withheld = install_route(Afi::Ipv4, 4, source);
        let mut changed = install_route(Afi::Ipv4, 0, source);
        changed.next_hop = Ipv4Addr::new(192, 0, 2, 250).into();
        announce(&mut manager, source, vec![withheld.clone(), changed]);
        let mut updated = BTreeSet::new();
        replay_wire(&mut output, &mut updated);
        assert_eq!(
            updated,
            BTreeSet::from([install_route(Afi::Ipv4, 0, source).prefix])
        );
        assert_eq!(row(&manager), (4, Some(2), Some(0), true));

        // A lowering is still refused for the usage. A raise never is, even
        // one that stays below it: the session goes on blocking.
        let refused = prepare(&mut manager, 4, config(Some(1))).unwrap_err();
        assert_eq!((refused[0].peer, refused[0].usage), (b, 4));
        prepare(&mut manager, 5, config(Some(3))).unwrap();
        apply(&mut manager, 5, true).unwrap();
        while manager.drain_outbound_limit_recovery() {}
        replay_wire(&mut output, &mut wire);
        assert_eq!(wire, expected);
        assert_eq!(row(&manager), (4, Some(3), Some(0), true));

        // At the limit after one withdrawal, below it after a second.
        for (gone, usage) in [(0..1, 3), (1..2, 2)] {
            let gone: Vec<_> = gone
                .map(|index| (install_route(Afi::Ipv4, index, source).prefix, 0))
                .collect();
            for (prefix, _) in &gone {
                expected.remove(prefix);
            }
            withdraw(&mut manager, source, gone);
            replay_wire(&mut output, &mut wire);
            assert_eq!(wire, expected);
            assert_eq!(row(&manager).0, usage);
        }
        assert_eq!(manager.outbound_limit_recovery_for(b), [Afi::Ipv4]);
        while manager.drain_outbound_limit_recovery() {}
        expected.insert(withheld.prefix);
        replay_wire(&mut output, &mut wire);
        assert_eq!(wire, expected);
        assert_eq!(row(&manager), (3, Some(3), Some(0), false));
    }
}

/// A raise that stays below usage leaves nothing to recover, even when
/// nothing has been withheld yet: the family goes on blocking and no recovery
/// is logged or counted until usage drops below the limit.
#[test]
fn outbound_limit_raise_below_usage_is_not_a_recovery() {
    for (add_path_send_max, behind) in [(0, false), (0, true), (2, false), (2, true)] {
        let (mut manager, expected) = window_fixture();
        let source = peer_v4(Ipv4Addr::new(192, 0, 2, 240));
        let late = peer_v4(Ipv4Addr::new(192, 0, 2, 241));
        let config = |limit| limit_config(&[(late, Some(limit), None)], &[]);
        prepare(&mut manager, 1, config(2)).unwrap();
        let mut output = session_up_with_paths(&mut manager, late, 1, 0, add_path_send_max);
        apply(&mut manager, 1, true).unwrap();
        let mut wire = BTreeSet::new();
        replay_wire(&mut output, &mut wire);
        assert_eq!(wire, expected);
        let row = |manager: &RibManager| {
            let row = manager.outbound_prefix_limit_rows(late).swap_remove(0);
            (row.usage, row.limit, row.headroom, row.blocking)
        };
        assert_eq!(row(&manager), (4, Some(2), Some(0), true));

        let captured = Arc::new(Mutex::new(Vec::new()));
        let _subscriber = CaptureSubscriber {
            level: tracing::Level::INFO,
            events: Arc::clone(&captured),
        }
        .scoped();
        let recoveries = |manager: &RibManager| {
            let logged = captured
                .lock()
                .unwrap()
                .iter()
                .filter(|event| format!("{event:?}").contains("outbound prefix limit recovered"))
                .count();
            let counted = outbound_limit_actor_samples(&manager.metrics)["recovery"];
            (logged, counted)
        };
        prepare(&mut manager, 2, config(3)).unwrap();
        apply(&mut manager, 2, true).unwrap();
        if behind {
            // The resync takes over the recovery and withholds nothing.
            manager.mark_outbound_dirty(late);
            manager.distribute_changes_without_stale_flush(None);
            replay_wire(&mut output, &mut wire);
            assert_eq!(wire, expected);
            assert!(!manager.dirty_peers.contains(&late));
            assert!(!manager.outbound_limit_recovery_pending());
        }
        while manager.drain_outbound_limit_recovery() {}
        assert_eq!(row(&manager), (4, Some(3), Some(0), true));
        assert_eq!(recoveries(&manager), (0, 0));

        let gone = [0, 1].map(|index| (install_route(Afi::Ipv4, index, source).prefix, 0));
        withdraw(&mut manager, source, gone.to_vec());
        while manager.drain_outbound_limit_recovery() {}
        assert_eq!(row(&manager), (2, Some(3), Some(1), false));
        assert_eq!(recoveries(&manager), (1, 1));
    }
}

/// A grouped member above its limit keeps its advertised state in step with
/// what the peer holds when it answers a route refresh, when its writer falls
/// behind, and when it leaves its group, behind or not: every prefix it was
/// sent is withdrawn once its route goes.
///
/// [`check_dirty_limit_move`] covers a member at or below its limit that is
/// behind when it leaves its group.
#[test]
fn outbound_limit_member_above_its_limit_tracks_its_wire() {
    for (behind, leaves_group) in [(true, false), (false, true), (true, true)] {
        let (mut manager, expected) = window_fixture();
        let source = peer_v4(Ipv4Addr::new(192, 0, 2, 240));
        let late = peer_v4(Ipv4Addr::new(192, 0, 2, 241));
        let config = limit_config(&[(late, Some(2), None)], &[]);
        prepare(&mut manager, 1, config).unwrap();
        let mut output = session_up(&mut manager, late, 1, 0);
        apply(&mut manager, 1, true).unwrap();
        assert_eq!(ipv4_limit(&manager, late), NonZeroU32::new(2));
        let mut wire = std::collections::HashSet::new();
        apply_to_wire(&mut output, &mut wire);
        assert_eq!(wire.iter().copied().collect::<BTreeSet<_>>(), expected);

        manager.handle_update(RibUpdate::RouteRefreshRequest {
            peer: late,
            session_id: 1,
            afi: Afi::Ipv4,
            safi: Safi::Unicast,
            queued: Arc::default(),
        });
        let mut refreshed = std::collections::HashSet::new();
        apply_to_wire(&mut output, &mut refreshed);
        assert_eq!(refreshed, wire);

        let mut remaining: Vec<u32> = (0..4).collect();
        let mut held = Vec::new();
        if behind {
            held = fill_writer(&manager, late);
            let gone = install_route(Afi::Ipv4, remaining.remove(0), source).prefix;
            withdraw(&mut manager, source, vec![(gone, 0)]);
            let added = install_route(Afi::Ipv4, 4, source);
            announce(&mut manager, source, vec![added]);
            remaining.push(4);
            assert!(manager.dirty_peers.contains(&late));
        }
        if leaves_group {
            manager.test_force_ungrouped = true;
            manager.recompute_update_group(late);
            assert!(manager.grouped_member_of(late).is_none());
        }
        drop(held);
        while manager.resync_dirty_peers_bounded() {}
        while manager.drain_outbound_limit_recovery() {}
        apply_to_wire(&mut output, &mut wire);
        assert_eq!(
            wire,
            advertised_prefixes(&mut manager, late),
            "behind={behind} leaves_group={leaves_group}"
        );

        for index in remaining {
            let gone = install_route(Afi::Ipv4, index, source).prefix;
            withdraw(&mut manager, source, vec![(gone, 0)]);
        }
        while manager.resync_dirty_peers_bounded() {}
        while manager.drain_outbound_limit_recovery() {}
        apply_to_wire(&mut output, &mut wire);
        assert!(wire.is_empty(), "stale after withdrawal: {wire:?}");
    }
}

#[derive(Debug, Clone, Copy)]
enum PrivateMove {
    Slow,
    Policy,
    Family,
}

#[test]
fn limited_dirty_slow_peer_keeps_its_admissions() {
    check_dirty_limit_move(PrivateMove::Slow);
}

#[test]
fn limited_dirty_policy_change_keeps_its_admissions() {
    check_dirty_limit_move(PrivateMove::Policy);
}

#[test]
fn limited_dirty_family_unlock_keeps_its_admissions() {
    check_dirty_limit_move(PrivateMove::Family);
}

fn settle_limit_move(
    manager: &mut RibManager,
    peer: PeerId,
    output: &mut mpsc::Receiver<OutboundRouteUpdate>,
    wire: &mut std::collections::HashMap<(Prefix, u32), Route>,
) {
    while manager.resync_dirty_peers_bounded() {}
    while manager.drain_outbound_limit_recovery() {}
    super::selection_deferral_dirty_rtbh::apply_wire(output, wire);
    let sent = wire
        .keys()
        .map(|key| key.0)
        .collect::<std::collections::HashSet<_>>();
    assert_eq!(sent, advertised_prefixes(manager, peer));
    assert!(!manager.dirty_peers.contains(&peer));
}

fn check_dirty_limit_move(trigger: PrivateMove) {
    use super::selection_deferral_dirty_rtbh::{apply_wire, private_policy};
    for afi in [Afi::Ipv4, Afi::Ipv6] {
        for initial in [2, 1] {
            let (_tx, rx) = mpsc::channel(1);
            let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
            let source = peer_v4(Ipv4Addr::new(192, 0, 2, 240));
            let peer = peer_v4(Ipv4Addr::new(192, 0, 2, 241));
            let mut output =
                register_peer_with_families(&mut manager, peer, &[(afi, Safi::Unicast)]);
            assert!(manager.grouped_member_of(peer).is_some());
            prepare(&mut manager, 1, selected_config(peer, afi, Some(2))).unwrap();
            apply(&mut manager, 1, true).unwrap();
            let mut wire = std::collections::HashMap::new();
            let routes = |n| {
                (0..n)
                    .map(|i| install_route(afi, i, source))
                    .collect::<Vec<_>>()
            };
            announce(&mut manager, source, routes(initial));
            apply_wire(&mut output, &mut wire);
            assert_eq!(wire.len(), initial as usize);
            let original = wire.keys().copied().collect::<Vec<_>>();
            let held = fill_writer(&manager, peer);
            let mut replacements = routes(10);
            let next_hop = if afi == Afi::Ipv4 {
                "192.0.2.228".parse().unwrap()
            } else {
                "2001:db8::228".parse().unwrap()
            };
            for route in &mut replacements {
                route.next_hop = next_hop;
            }
            announce(&mut manager, source, replacements);
            assert!(manager.dirty_peers.contains(&peer));
            drop(held);
            let slow = |slow| RibUpdate::PeerSlowState {
                peer,
                session_id: 0,
                slow,
            };
            let policy = |manager: &mut RibManager, export_policy| {
                let (reply, mut result) = oneshot::channel();
                manager.handle_update(RibUpdate::ReplacePeerExportPolicy {
                    expected_registration: None,
                    peer,
                    export_policy,
                    reply,
                });
                result.try_recv().unwrap().unwrap();
            };
            match trigger {
                PrivateMove::Slow => manager.handle_update(slow(true)),
                PrivateMove::Policy => policy(&mut manager, Some(private_policy(None))),
                PrivateMove::Family => manager.handle_update(RibUpdate::PeerFamilySendable {
                    peer,
                    session_id: 0,
                    family: (
                        if afi == Afi::Ipv4 {
                            Afi::Ipv6
                        } else {
                            Afi::Ipv4
                        },
                        Safi::Unicast,
                    ),
                    add_path_send_limit: Some(2),
                }),
            }
            assert!(manager.grouped_member_of(peer).is_none(), "{trigger:?}");
            settle_limit_move(&mut manager, peer, &mut output, &mut wire);
            assert_eq!(wire.len(), 2);
            for key in original {
                assert_eq!(wire[&key].next_hop, next_hop);
            }
            match trigger {
                PrivateMove::Slow => manager.handle_update(slow(false)),
                PrivateMove::Policy => policy(&mut manager, None),
                PrivateMove::Family => {}
            }
            if !matches!(trigger, PrivateMove::Family) {
                assert!(manager.grouped_member_of(peer).is_some());
                settle_limit_move(&mut manager, peer, &mut output, &mut wire);
                assert_eq!(wire.len(), 2);
            }
            withdraw(
                &mut manager,
                source,
                routes(10).iter().map(|r| (r.prefix, 0)).collect(),
            );
            settle_limit_move(&mut manager, peer, &mut output, &mut wire);
            assert!(wire.is_empty());
        }
    }
}

/// A limited member that misses an IPv6 route behind a full writer and then
/// leaves its group, still dirty. It holds `held` IPv4 prefixes, indexes from
/// zero, under an IPv4 limit of two.
struct DirtyLeaver {
    manager: RibManager,
    source: PeerId,
    peer: PeerId,
    output: mpsc::Receiver<OutboundRouteUpdate>,
    wire: std::collections::HashMap<(Prefix, u32), Route>,
    occupied: Vec<mpsc::OwnedPermit<OutboundRouteUpdate>>,
}

impl DirtyLeaver {
    fn new(held: u32, refuse_proofs: bool) -> Self {
        let (_tx, rx) = mpsc::channel(1);
        let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
        if refuse_proofs {
            manager.pending_group_admitted =
                crate::manager::update_groups::admitted_recovery::AdmittedRecovery::with_test_limits(
                    0,
                    512 * 1024 * 1024,
                );
        }
        let source = peer_v4(Ipv4Addr::new(192, 0, 2, 240));
        let peer = peer_v4(Ipv4Addr::new(192, 0, 2, 241));
        let output = register_peer_with_families(&mut manager, peer, &dual_stack_sendable());
        prepare(&mut manager, 1, selected_config(peer, Afi::Ipv4, Some(2))).unwrap();
        apply(&mut manager, 1, true).unwrap();
        let mut leaver = Self {
            manager,
            source,
            peer,
            output,
            wire: std::collections::HashMap::new(),
            occupied: Vec::new(),
        };
        leaver.announce(Afi::Ipv4, 0..held);
        super::selection_deferral_dirty_rtbh::apply_wire(&mut leaver.output, &mut leaver.wire);
        assert_eq!(leaver.held(), (0..held).collect());
        leaver.occupied = fill_writer(&leaver.manager, peer);
        leaver.announce(Afi::Ipv6, 0..1);
        assert!(leaver.manager.dirty_peers.contains(&peer));
        leaver.set_slow(true);
        assert!(leaver.manager.grouped_member_of(peer).is_none());
        assert!(leaver.manager.dirty_peers.contains(&peer));
        assert_eq!(
            leaver.manager.pending_group_admitted.get(&peer).is_none(),
            refuse_proofs
        );
        leaver
    }

    fn set_slow(&mut self, slow: bool) {
        self.manager.handle_update(RibUpdate::PeerSlowState {
            peer: self.peer,
            session_id: 0,
            slow,
        });
    }

    fn announce(&mut self, afi: Afi, indexes: std::ops::Range<u32>) {
        let routes = indexes
            .map(|index| install_route(afi, index, self.source))
            .collect();
        announce(&mut self.manager, self.source, routes);
    }

    fn withdraw(&mut self, index: u32) {
        let gone = install_route(Afi::Ipv4, index, self.source).prefix;
        withdraw(&mut self.manager, self.source, vec![(gone, 0)]);
    }

    fn ipv4_usage(&self) -> u64 {
        self.manager.outbound_prefix_limit_rows(self.peer)[0].usage
    }

    /// Free the writer, finish every resync, and return the IPv4 indexes the
    /// peer then holds. Its wire must equal its Adj-RIB-Out.
    fn settle(&mut self) -> BTreeSet<u32> {
        self.occupied.clear();
        settle_limit_move(
            &mut self.manager,
            self.peer,
            &mut self.output,
            &mut self.wire,
        );
        self.held()
    }

    fn held(&self) -> BTreeSet<u32> {
        (0..16)
            .filter(|&index| {
                let prefix = install_route(Afi::Ipv4, index, self.source).prefix;
                self.wire.contains_key(&(prefix, 0))
            })
            .collect()
    }
}

/// Explain reads the set that admission reads. Reading the empty private table
/// instead reports a prefix the peer holds as withheld by its limit.
#[test]
fn limited_dirty_leaver_explains_its_held_prefixes() {
    let mut leaver = DirtyLeaver::new(2, false);
    leaver.announce(Afi::Ipv4, 2..3);
    for (index, expected) in [
        (0, crate::update::ExplainDecision::Advertise),
        (1, crate::update::ExplainDecision::Advertise),
        (2, crate::update::ExplainDecision::Deny),
    ] {
        let prefix = install_route(Afi::Ipv4, index, leaver.source).prefix;
        let explained =
            super::outbound_prefix_limits::explain_export(&mut leaver.manager, leaver.peer, prefix);
        assert_eq!(
            explained.decision, expected,
            "{prefix}: {:?}",
            explained.reasons
        );
    }
}

/// The private table is empty until the resync, while the peer still holds
/// its rows. The list must refuse rather than report that nothing was sent.
#[test]
fn limited_dirty_leaver_list_refuses_until_its_resync() {
    for (refuse_proofs, rejoin) in [(false, false), (false, true), (true, false), (true, true)] {
        let case = format!("refuse_proofs={refuse_proofs} rejoin={rejoin}");
        let mut leaver = DirtyLeaver::new(2, refuse_proofs);
        if rejoin {
            leaver.set_slow(false);
        }
        assert_eq!(leaver.wire.len(), 2, "{case}");
        let prefix = install_route(Afi::Ipv4, 0, leaver.source).prefix;
        let listed = |leaver: &mut DirtyLeaver| {
            super::export_explain::grouped_resync_views(&mut leaver.manager, leaver.peer, prefix)
                .1
                .map(|rows| rows.len())
        };
        assert_eq!(listed(&mut leaver), None, "{case}");
        leaver.settle();
        assert_eq!(listed(&mut leaver), Some(leaver.wire.len()), "{case}");
    }
}

/// The neighbor row counts what the peer holds, not its empty private table.
#[test]
fn limited_dirty_leaver_reports_its_held_usage() {
    for refuse_proofs in [false, true] {
        let mut leaver = DirtyLeaver::new(2, refuse_proofs);
        assert_eq!(leaver.ipv4_usage(), 2, "refuse_proofs={refuse_proofs}");
        assert_eq!(leaver.settle(), BTreeSet::from([0, 1]));
        assert_eq!(leaver.ipv4_usage(), 2, "refuse_proofs={refuse_proofs}");
    }
}

/// A commit during recovery moves the set, so the next one counts the
/// prefixes it admitted. Raising the limit queues a recovery of this one
/// family, which commits before the resync of the whole table.
#[test]
fn limited_dirty_leaver_counts_prefixes_admitted_during_recovery() {
    for refuse_proofs in [false, true] {
        let mut leaver = DirtyLeaver::new(2, refuse_proofs);
        leaver.announce(Afi::Ipv4, 2..8);
        let raised = selected_config(leaver.peer, Afi::Ipv4, Some(3));
        prepare(&mut leaver.manager, 2, raised).unwrap();
        apply(&mut leaver.manager, 2, true).unwrap();
        leaver.occupied.clear();
        while leaver.manager.drain_outbound_limit_recovery() {}
        super::selection_deferral_dirty_rtbh::apply_wire(&mut leaver.output, &mut leaver.wire);
        assert!(leaver.manager.dirty_peers.contains(&leaver.peer));
        assert_eq!(leaver.ipv4_usage(), 3, "refuse_proofs={refuse_proofs}");
        let held = leaver.settle();
        assert_eq!(held.len(), 3, "refuse_proofs={refuse_proofs}: {held:?}");
        assert!(held.is_superset(&BTreeSet::from([0, 1])));
    }
}

/// Without a proof, the set alone shows that a withdrawal frees a slot.
#[test]
fn limited_dirty_leaver_without_a_proof_reuses_a_freed_slot() {
    let mut leaver = DirtyLeaver::new(2, true);
    leaver.announce(Afi::Ipv4, 2..5);
    leaver.withdraw(0);
    let held = leaver.settle();
    assert_eq!(held.len(), 2, "{held:?}");
    assert!(held.contains(&1));
}

/// A peer that rejoins a group before its private resync keeps its set. The
/// private table it would otherwise seed from is still empty.
#[test]
fn limited_dirty_leaver_keeps_its_held_prefixes_on_rejoin() {
    for refuse_proofs in [false, true] {
        let mut leaver = DirtyLeaver::new(2, refuse_proofs);
        leaver.announce(Afi::Ipv4, 2..5);
        leaver.set_slow(false);
        assert!(leaver.manager.grouped_member_of(leaver.peer).is_some());
        assert_eq!(leaver.ipv4_usage(), 2, "refuse_proofs={refuse_proofs}");
        assert_eq!(leaver.settle(), BTreeSet::from([0, 1]));
    }
}

/// A prepared session that grows past its new limit before Apply still
/// rejects the whole edit, including for a peer that registered since.
#[test]
fn outbound_limit_apply_rejects_a_prepared_session_that_grew_past_the_limit() {
    let (mut manager, _) = window_fixture();
    let source = peer_v4(Ipv4Addr::new(192, 0, 2, 240));
    let a = peer_v4(Ipv4Addr::new(192, 0, 2, 241));
    let b = peer_v4(Ipv4Addr::new(192, 0, 2, 242));
    let a_output = session_up(&mut manager, a, 1, 0);
    prepare(
        &mut manager,
        1,
        limit_config(&[(a, Some(4), None), (b, Some(64), None)], &[]),
    )
    .unwrap();
    let _b_output = session_up(&mut manager, b, 2, 0);
    announce(
        &mut manager,
        source,
        vec![install_route(Afi::Ipv4, 4, source)],
    );
    let error = apply(&mut manager, 1, true).unwrap_err();
    assert!(error.contains("192.0.2.241"), "{error}");
    drop(a_output);
    let _a_output = session_up(&mut manager, a, 3, 1);
    for peer in [a, b] {
        assert_eq!(
            ipv4_limit(&manager, peer),
            None,
            "a rejected edit keeps the running configuration: {peer}"
        );
    }
}

/// A reconnect in the same transport task keeps its session ID and replaces
/// only the writer. It never had the preflight either, so it takes the limit
/// above its new table, where the session Prepare measured rejects the edit.
#[test]
fn outbound_limit_apply_treats_a_same_id_reconnect_as_a_late_session() {
    for (add_path_send_max, reconnects) in [(0, true), (2, true), (0, false), (2, false)] {
        let case = format!("add_path={add_path_send_max} reconnects={reconnects}");
        let (mut manager, mut expected) = window_fixture();
        let source = peer_v4(Ipv4Addr::new(192, 0, 2, 240));
        let peer = peer_v4(Ipv4Addr::new(192, 0, 2, 241));
        let mut output = session_up_with_paths(&mut manager, peer, 1, 0, add_path_send_max);
        let mut wire = BTreeSet::new();
        replay_wire(&mut output, &mut wire);
        assert_eq!(wire, expected, "{case}");
        prepare(&mut manager, 1, limit_config(&[(peer, Some(4), None)], &[])).unwrap();
        if reconnects {
            manager.handle_update(RibUpdate::PeerDown {
                peer,
                session_id: 1,
            });
            while output.try_recv().is_ok() {}
            assert!(
                matches!(
                    output.try_recv(),
                    Err(mpsc::error::TryRecvError::Disconnected)
                ),
                "{case}: the prepared transaction must not hold the old writer open"
            );
        }
        let grown = install_route(Afi::Ipv4, 4, source);
        expected.insert(grown.prefix);
        announce(&mut manager, source, vec![grown]);
        if reconnects {
            output = session_up_with_paths(&mut manager, peer, 1, 0, add_path_send_max);
            wire.clear();
        }
        replay_wire(&mut output, &mut wire);
        assert_eq!(wire, expected, "{case}");

        let applied = apply(&mut manager, 1, true);
        if !reconnects {
            let error = applied.unwrap_err();
            assert!(error.contains("192.0.2.241"), "{case}: {error}");
            assert_eq!(ipv4_limit(&manager, peer), None, "{case}");
            continue;
        }
        applied.unwrap_or_else(|error| panic!("{case}: {error}"));
        announce(
            &mut manager,
            source,
            vec![install_route(Afi::Ipv4, 5, source)],
        );
        replay_wire(&mut output, &mut wire);
        assert_eq!(wire, expected, "{case}: a net-new prefix is withheld");
        let row = manager.outbound_prefix_limit_rows(peer).swap_remove(0);
        assert_eq!(
            (row.usage, row.limit, row.headroom, row.blocking),
            (5, Some(4), Some(0), true),
            "{case}"
        );
    }
}

/// Every persisted transaction runs Prepare and Apply, whatever it edits, so
/// a flap in the window must not fail one that changes no limit.
#[test]
fn outbound_limit_apply_accepts_a_flap_when_no_limit_changes() {
    for cap in [None, Some(4)] {
        let (mut manager, expected) = window_fixture();
        let a = peer_v4(Ipv4Addr::new(192, 0, 2, 241));
        let mut output = session_up(&mut manager, a, 1, 0);
        for txn in [1, 2] {
            prepare(&mut manager, txn, selected_config(a, Afi::Ipv4, cap)).unwrap();
            drop(output);
            manager.handle_update(RibUpdate::PeerDown {
                peer: a,
                session_id: txn,
            });
            output = session_up(&mut manager, a, txn + 1, 0);
            apply(&mut manager, txn, true).unwrap();
            assert_eq!(ipv4_limit(&manager, a), cap.and_then(NonZeroU32::new));
            let mut wire = BTreeSet::new();
            replay_wire(&mut output, &mut wire);
            assert_eq!(wire, expected);
        }
    }
}

#[test]
fn outbound_limit_install_rejects_prepared_epoch_drift_without_partial_publication() {
    let (mut manager, peer, expected, _output) = install_fixture(Afi::Ipv4, 8);
    prepare(&mut manager, 1, selected_config(peer, Afi::Ipv4, Some(32))).unwrap();
    apply(&mut manager, 1, true).unwrap();
    prepare(
        &mut manager,
        2,
        limit_config(&[(peer, Some(16), Some(64))], &[]),
    )
    .unwrap();
    manager.outbound_limit_control.advance_epoch_for_test();
    assert!(
        apply(&mut manager, 2, true)
            .unwrap_err()
            .contains("epoch advanced")
    );
    assert_inventory(&manager, peer, Afi::Ipv4, &expected);
    assert_eq!(
        manager.outbound_prefix_limits[&peer]
            .family(Afi::Ipv4)
            .unwrap()
            .limit,
        NonZeroU32::new(32)
    );
    assert_eq!(
        manager.outbound_prefix_limits[&peer]
            .family(Afi::Ipv6)
            .unwrap()
            .limit,
        None
    );
    assert_eq!(
        manager.outbound_prefix_limits[&peer].grouped_len(Afi::Ipv6),
        0
    );
    assert_eq!(manager.outbound_limit_recovery_for(peer), Vec::<Afi>::new());
    manager.install_registration_outbound_limits(peer);
    assert_eq!(
        manager.outbound_prefix_limits[&peer]
            .family(Afi::Ipv4)
            .unwrap()
            .limit,
        NonZeroU32::new(32),
        "the refused transaction must not replace the running resolver tables"
    );
    assert_eq!(
        manager.outbound_prefix_limits[&peer]
            .family(Afi::Ipv6)
            .unwrap()
            .limit,
        None
    );
}
