use super::*;
use crate::PeerId;
use rustbgpd_bmp::BmpReplay;

fn manager() -> RibManager {
    let (_tx, rx) = mpsc::channel(8);
    RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
}

fn register_peer(
    manager: &mut RibManager,
    peer: PeerId,
    families: Vec<(Afi, Safi)>,
    add_path: bool,
    capacity: usize,
) -> mpsc::Receiver<OutboundRouteUpdate> {
    let (outbound_tx, outbound_rx) = mpsc::channel(capacity);
    manager.handle_update(RibUpdate::PeerUp {
        supersedes: None,
        peer,
        session_id: 7,
        peer_asn: 65_000,
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        outbound_tx,
        export_policy: None,
        sendable_families: families,
        is_ebgp: false,
        route_reflector_client: false,
        sole_neighbor: false,
        orr_vantage: None,
        per_client_best: false,
        interpret_rfc1997: true,
        add_path_send_families: if add_path {
            add_path_limits(ipv4_sendable(), 2)
        } else {
            vec![]
        },
        negotiated_orf_recv: vec![],
        negotiated_llgr_families: vec![],
    });
    outbound_rx
}

fn receive_routes(manager: &mut RibManager, routes: Vec<Route>) {
    let source = routes[0].peer;
    manager.handle_update(registering_peer_up(source, 0));
    manager.handle_update(RibUpdate::RoutesReceived {
        peer: source,
        session_id: 0,
        announced: routes,
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    });
    drain_route_chunks(manager);
}

fn drain(receiver: &mut mpsc::Receiver<OutboundRouteUpdate>) -> Vec<OutboundRouteUpdate> {
    let mut updates = Vec::new();
    while let Ok(update) = receiver.try_recv().map(delivered) {
        updates.push(update);
    }
    updates
}

fn request(
    manager: &mut RibManager,
    peer: PeerId,
    session_id: u64,
    families: Vec<(Afi, Safi)>,
    replay: &Arc<BmpReplay>,
) -> Result<(), crate::RibCommandError> {
    let (ack, mut response) = oneshot::channel();
    manager.handle_update(RibUpdate::ReplayPeerOutbound {
        peer,
        session_id,
        families,
        replay: Arc::clone(replay),
        reply: ack,
    });
    response
        .try_recv()
        .expect("synchronous scheduling response")
}

/// A table replay whose caller has gone certifies nothing.
#[test]
fn a_replay_without_its_caller_is_canceled() {
    let mut manager = manager();
    let peer = PeerId::from_addr("10.0.0.1".parse().unwrap());
    let mut outbound = register_peer(&mut manager, peer, ipv4_sendable(), false, 16);
    drain(&mut outbound);
    let (replay, _enrolled) = BmpReplay::new(Duration::from_secs(60));
    let (answer, caller) = oneshot::channel();
    drop(caller);
    manager.handle_update(RibUpdate::ReplayPeerOutbound {
        peer,
        session_id: 7,
        families: ipv4_sendable(),
        replay: Arc::clone(&replay),
        reply: answer,
    });
    assert!(!replay.is_valid());
}

#[test]
fn explicit_replay_preserves_private_grouped_and_add_path_inventory() {
    for (force_private, add_path) in [(true, false), (false, false), (false, true)] {
        let mut manager = manager();
        manager.test_force_ungrouped = force_private;
        let prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
        receive_routes(
            &mut manager,
            vec![make_route_with_lp(prefix, Ipv4Addr::new(192, 0, 2, 1), 200)],
        );
        receive_routes(
            &mut manager,
            vec![make_route_with_lp(prefix, Ipv4Addr::new(192, 0, 2, 2), 100)],
        );
        let peer = PeerId::from_addr("10.0.0.1".parse().unwrap());
        let sibling = PeerId::from_addr("10.0.0.2".parse().unwrap());
        let mut outbound = register_peer(&mut manager, peer, ipv4_sendable(), add_path, 16);
        let mut other = register_peer(&mut manager, sibling, ipv4_sendable(), add_path, 16);
        let baseline = drain(&mut outbound);
        let expected: Vec<_> = baseline.iter().flat_map(|u| u.announce.iter()).collect();
        assert_eq!(expected.len(), if add_path { 2 } else { 1 });
        drain(&mut other);
        let group = manager.grouped_member_of(peer);
        if !add_path {
            assert_eq!(group.is_some(), !force_private);
        }
        let (replay, _enrolled) = BmpReplay::new(Duration::from_secs(5));
        request(&mut manager, peer, 7, ipv4_sendable(), &replay).unwrap();
        let updates = drain(&mut outbound);
        assert!(
            updates.len() >= 2,
            "routes must precede a dedicated terminal envelope"
        );
        let terminal = updates.last().unwrap();
        assert_eq!(terminal.end_of_rib, ipv4_sendable());
        assert!(terminal.announce.is_empty());
        assert!(Arc::ptr_eq(terminal.replay.as_ref().unwrap(), &replay));
        let routes: Vec<_> = updates.iter().flat_map(|u| u.announce.iter()).collect();
        assert_eq!(routes.len(), expected.len());
        for expected in expected {
            let actual = routes
                .iter()
                .find(|route| route.path_id == expected.path_id)
                .unwrap();
            assert_eq!(actual.prefix, expected.prefix);
            assert_eq!(actual.peer, expected.peer);
            assert_eq!(actual.next_hop, expected.next_hop);
            assert_eq!(actual.attributes, expected.attributes);
        }
        if add_path {
            let ids: BTreeSet<_> = routes.iter().map(|route| route.path_id).collect();
            assert_eq!(ids.len(), 2);
        }
        for update in &updates[..updates.len() - 1] {
            assert_eq!(update.end_of_rib.len(), 0);
            assert!(update.replay.is_none());
        }
        assert!(
            updates
                .iter()
                .all(|update| update.refresh_markers.is_empty())
        );
        assert!(
            other.try_recv().map(delivered).is_err(),
            "replay must stay on the named peer"
        );
        assert_eq!(manager.grouped_member_of(peer), group);
        assert!(replay.is_valid());
    }
}

#[test]
fn explicit_replay_completes_empty_negotiated_unsendable_ipv6() {
    let mut manager = manager();
    let peer = PeerId::from_addr("10.0.0.1".parse().unwrap());
    let mut outbound = register_peer(&mut manager, peer, ipv4_sendable(), false, 16);
    drain(&mut outbound);
    let (replay, _enrolled) = BmpReplay::new(Duration::from_secs(5));
    request(&mut manager, peer, 7, dual_stack_sendable(), &replay).unwrap();
    let updates = drain(&mut outbound);
    assert!(
        updates
            .iter()
            .all(|u| u.announce.is_empty() && u.refresh_markers.is_empty())
    );
    let terminal = updates
        .last()
        .expect("even empty families need terminal EoRs");
    assert_eq!(terminal.end_of_rib, dual_stack_sendable());
    assert!(Arc::ptr_eq(terminal.replay.as_ref().unwrap(), &replay));
    assert!(
        updates[..updates.len() - 1]
            .iter()
            .all(|u| u.end_of_rib.is_empty())
    );
}

#[test]
fn explicit_replay_rejects_stale_session_and_orf_gate_without_output() {
    let mut manager = manager();
    let peer = PeerId::from_addr("10.0.0.1".parse().unwrap());
    let mut outbound = register_peer(&mut manager, peer, ipv4_sendable(), false, 16);
    drain(&mut outbound);
    let (stale, _enrolled) = BmpReplay::new(Duration::from_secs(5));
    assert!(request(&mut manager, peer, 6, ipv4_sendable(), &stale).is_err());
    assert!(!stale.is_valid());
    assert!(outbound.try_recv().map(delivered).is_err());

    manager
        .peer_orf_pending
        .entry(peer)
        .or_default()
        .insert((Afi::Ipv4, Safi::Unicast));
    let (gated, _enrolled) = BmpReplay::new(Duration::from_secs(5));
    assert!(request(&mut manager, peer, 7, ipv4_sendable(), &gated).is_err());
    assert!(!gated.is_valid());
    assert!(manager.peer_orf_pending[&peer].contains(&(Afi::Ipv4, Safi::Unicast)));
    assert!(outbound.try_recv().map(delivered).is_err());
    assert!(!manager.pending_refresh.contains_key(&peer));
}

#[test]
fn explicit_replay_rejects_selection_deferral_without_releasing_gate() {
    let peer = PeerId::from_addr("10.0.0.1".parse().unwrap());
    let mut manager = manager().with_selection_deferral(crate::SelectionDeferralConfig {
        timeout: Duration::from_secs(60),
        waiters: vec![crate::SelectionDeferralWaiterConfig {
            peer: PeerId::from_addr("192.0.2.1".parse().unwrap()).into(),
            families: ipv4_sendable(),
        }],
    });
    super::arm_selection_waiter(
        &mut manager,
        PeerId::from_addr("192.0.2.1".parse().unwrap()),
        &ipv4_sendable(),
    );
    let mut outbound = register_peer(&mut manager, peer, ipv4_sendable(), false, 16);
    assert!(outbound.try_recv().map(delivered).is_err());
    let (replay, _enrolled) = BmpReplay::new(Duration::from_secs(5));
    assert!(request(&mut manager, peer, 7, ipv4_sendable(), &replay).is_err());
    assert!(!replay.is_valid());
    assert!(outbound.try_recv().map(delivered).is_err());
    assert!(!manager.pending_refresh.contains_key(&peer));
}

#[test]
fn explicit_replay_full_channel_cancels_without_terminal_or_refresh_retry() {
    let mut manager = manager();
    let peer = PeerId::from_addr("10.0.0.1".parse().unwrap());
    let mut outbound = register_peer(&mut manager, peer, ipv4_sendable(), false, 1);
    // Keep the initial EoR queued to fill the sole channel slot.
    let (replay, _enrolled) = BmpReplay::new(Duration::from_secs(5));
    assert!(request(&mut manager, peer, 7, ipv4_sendable(), &replay).is_err());
    assert!(!replay.is_valid());
    let initial = outbound.try_recv().map(delivered).unwrap();
    assert!(initial.replay.is_none());
    assert!(outbound.try_recv().map(delivered).is_err());
    assert!(!manager.pending_refresh.contains_key(&peer));
}

/// T3: a replay is accepted as one operation. With room for the family but
/// not its terminal, it is refused before anything is sent, so no family is
/// half-published. Red proof: admitting each family on its own sends the
/// route replay into the sole slot and then fails the terminal.
#[test]
fn explicit_replay_without_room_for_its_terminal_sends_nothing() {
    let mut manager = manager();
    let peer = PeerId::from_addr("10.0.0.1".parse().unwrap());
    let mut outbound = register_peer(&mut manager, peer, ipv4_sendable(), false, 1);
    drain(&mut outbound);
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
    receive_routes(
        &mut manager,
        vec![make_route(prefix, Ipv4Addr::new(192, 0, 2, 1))],
    );
    assert_eq!(
        outbound.try_recv().map(delivered).unwrap().announce.len(),
        1
    );
    let (replay, _enrolled) = BmpReplay::new(Duration::from_secs(5));
    assert!(request(&mut manager, peer, 7, ipv4_sendable(), &replay).is_err());
    assert!(!replay.is_valid());
    assert!(
        outbound.try_recv().is_err(),
        "a refused replay publishes no family"
    );
    assert!(!manager.pending_refresh.contains_key(&peer));
    assert!(!manager.dirty_peers.contains(&peer));
}

/// The session holds its BMP copies until this answer, so a replay whose
/// first family outruns the build of its second must already be answered.
#[test]
fn explicit_replay_is_answered_before_its_first_table() {
    struct Queued(std::sync::Mutex<(mpsc::Receiver<OutboundRouteUpdate>, Option<usize>)>);
    impl std::task::Wake for Queued {
        fn wake(self: Arc<Self>) {
            let mut state = self.0.lock().unwrap();
            state.1 = Some(state.0.len());
        }
    }

    let mut manager = manager().with_outbound_row_credit(8);
    manager.test_force_ungrouped = true;
    let peer = PeerId::from_addr("10.0.0.1".parse().unwrap());
    let mut outbound = register_peer(&mut manager, peer, dual_stack_sendable(), false, 16);
    drain(&mut outbound);
    let credit = manager.outbound_credit_handle(peer);
    let charge = crate::outbound_credit::OutboundCharge::new(&credit, 8);
    let v4 = make_route(
        Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24),
        Ipv4Addr::new(192, 0, 2, 1),
    );
    let mut v6 = crate::test_support::make_v6_route(
        rustbgpd_wire::Ipv6Prefix::new("2001:db8::".parse().unwrap(), 48),
        "2001:db8::1".parse().unwrap(),
    );
    v6.peer = v4.peer;
    let expected = [v4.prefix, v6.prefix];
    receive_routes(&mut manager, vec![v4, v6]);
    drop(charge);
    assert_eq!(manager.owed_absorptions(peer, &dual_stack_sendable()), 2);
    // The second family cannot yet be absorbed. Refusing it must not
    // consume the first family's keys or send an envelope.
    let v6 = (Afi::Ipv6, Safi::Unicast);
    manager.set_owed_release_open(v6, true);
    let (refused, _enrolled) = BmpReplay::new(Duration::from_secs(5));
    assert!(request(&mut manager, peer, 7, dual_stack_sendable(), &refused).is_err());
    assert!(outbound.is_empty());
    assert_eq!(manager.owed_absorptions(peer, &dual_stack_sendable()), 2);
    manager.set_owed_release_open(v6, false);
    let queued = Arc::new(Queued(std::sync::Mutex::new((outbound, None))));
    let waker = Arc::clone(&queued).into();
    let mut context = std::task::Context::from_waker(&waker);
    let (replay, _enrolled) = BmpReplay::new(Duration::from_secs(5));
    let (ack, response) = oneshot::channel();
    let mut response = std::pin::pin!(response);
    assert!(response.as_mut().poll(&mut context).is_pending());
    manager.handle_update(RibUpdate::ReplayPeerOutbound {
        peer,
        session_id: 7,
        families: dual_stack_sendable(),
        replay,
        reply: ack,
    });
    let (outbound, at_answer) = &mut *queued.0.lock().unwrap();
    assert_eq!(*at_answer, Some(0), "envelopes queued before the answer");
    let updates = drain(outbound);
    for (index, prefix) in expected.into_iter().enumerate() {
        assert_eq!(updates[index].announce[0].prefix, prefix, "owed");
        assert_eq!(updates[index + 2].announce[0].prefix, prefix, "table");
    }
    assert_eq!(updates.last().unwrap().end_of_rib, dual_stack_sendable());
}

/// A table replay whose closing marker finds no room in the queue is
/// canceled, so its receiver never waits for it.
#[test]
fn a_replay_without_room_for_its_closing_marker_is_canceled() {
    let mut manager = manager();
    let peer = PeerId::from_addr("10.0.0.1".parse().unwrap());
    let mut outbound = register_peer(&mut manager, peer, ipv4_sendable(), false, 2);
    drain(&mut outbound);
    let families = ipv4_sendable();
    let absorbed = manager.owed_absorptions(peer, &families);
    let owes_eor = families
        .iter()
        .any(|&family| manager.eor.owes(peer, family));
    manager.test_replay_slots_after_accept =
        Some(families.len() + absorbed + usize::from(owes_eor));
    let (replay, _enrolled) = BmpReplay::new(Duration::from_secs(60));
    request(&mut manager, peer, 7, families, &replay).unwrap();
    assert!(!replay.is_valid());
    assert!(
        drain(&mut outbound)
            .iter()
            .all(|update| update.replay.is_none())
    );
}
