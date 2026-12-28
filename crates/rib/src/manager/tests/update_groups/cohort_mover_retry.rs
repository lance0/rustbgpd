use super::*;

/// Fill `peer`'s writer, withdraw `missed` from the fixture source so the
/// member owes that withdrawal, then drain only the fillers.
fn owe_withdrawal(
    manager: &mut RibManager,
    peer: PeerId,
    receiver: &mut mpsc::Receiver<OutboundRouteUpdate>,
    missed: Prefix,
) {
    let sender = manager.outbound_peers[&peer].clone();
    let mut fillers = 0;
    while sender.try_send(OutboundRouteUpdate::default()).is_ok() {
        fillers += 1;
    }
    manager.handle_update(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: peer_v4(Ipv4Addr::new(192, 0, 2, 42)),
        announced: vec![],
        withdrawn: vec![(missed, 0)],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    });
    while manager.process_next_route_chunk() {}
    assert!(
        manager.dirty_peers.contains(&peer),
        "{peer} missed the withdrawal"
    );
    for _ in 0..fillers {
        receiver.try_recv().expect("filler");
    }
    assert!(
        receiver.try_recv().is_err(),
        "the full writer took nothing else"
    );
}

/// Withdrawn keys, and announced prefixes with their communities.
type Wire = (Vec<(Prefix, u32)>, Vec<(Prefix, Vec<u32>)>);

/// The withdrawals and announcements (with communities) a receiver holds now.
fn drain_wire(receiver: &mut mpsc::Receiver<OutboundRouteUpdate>) -> Wire {
    let (mut withdrawn, mut announced) = (Vec::new(), Vec::new());
    while let Ok(update) = receiver.try_recv().map(delivered) {
        withdrawn.extend(update.unicast_withdrawals().copied());
        announced.extend(
            update
                .announce
                .iter()
                .map(|route| (route.prefix, route.communities().to_vec())),
        );
    }
    (withdrawn, announced)
}

#[test]
fn small_controlled_pcb_handback_preserves_a_missed_withdrawal() {
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let old = community_chain(0xFDE8_2101);
    let new = community_chain(0xFDE8_2102);
    let peers = [1, 2].map(|i| peer_v4(Ipv4Addr::new(10, 42, 0, i)));
    let mut receivers = peers.map(|peer| {
        manager.handle_update(RibUpdate::SetPeerRsControl {
            peer,
            session_id: 0,
            rs_control_asn: Some(64_500),
        });
        register_direct_pcb_peer_capacity(
            &mut manager,
            peer,
            Some(old.clone()),
            Arc::new(CohortExactEncoder {
                owner: if peer == peers[0] { 1 } else { 2 },
                profile: 23,
                max_len: 4_096,
                generation: AtomicUsize::new(0),
                advance_generation: false,
                probes: Arc::default(),
                reuses: Arc::default(),
            }),
            8,
        )
    });
    let missed = Prefix::V4(fixture_prefix(0));
    let kept = Prefix::V4(fixture_prefix(1));
    distribute_direct_routes(
        &mut manager,
        Ipv4Addr::new(192, 0, 2, 42),
        [fixture_prefix(0), fixture_prefix(1)],
    );
    for receiver in &mut receivers {
        assert!(drain_wire(receiver).1.iter().any(|(p, _)| *p == missed));
    }

    // The source tombstone is the only remaining proof of the withdrawal.
    let mover = peers[0];
    manager.pending_group_admitted.set_test_peer_limit(0);
    owe_withdrawal(&mut manager, mover, &mut receivers[0], missed);
    assert!(manager.admission_proof_refused(mover));
    assert_eq!(drain_wire(&mut receivers[1]).0, [(missed, 0)]);
    let source = manager.grouped_member_of(mover).unwrap();
    let (reply, mut response) = oneshot::channel();
    manager.handle_update(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
        replacements: batch_replacements(&peers, &new),
        reply,
    });
    let pending = response.try_recv().unwrap().unwrap();
    assert_eq!(pending, [mover]);
    assert_eq!(manager.grouped_member_of(mover), Some(source));
    assert_eq!(manager.export_policy_for(mover), Some(&old));
    assert_eq!(manager.export_policy_for(peers[1]), Some(&new));
    assert!(receivers[0].try_recv().is_err());
    finish_paced_replacements(&mut manager, pending, &new);
    manager.resync_dirty_peers_bounded();
    let (withdrawn, announced) = drain_wire(&mut receivers[0]);
    assert_eq!(withdrawn, [(missed, 0)]);
    assert!(
        announced
            .iter()
            .any(|(p, c)| *p == kept && c.contains(&0xFDE8_2102))
    );
    assert!(!manager.dirty_peers.contains(&mover));
}

/// A clean cohort admits only clean members, so its commit can never meet a
/// dirty mover. A member that owes a withdrawal sends the cohort to the
/// authoritative path before anything is emitted. That path moves the member
/// with its shared cohort and retries it before replying, with no tick.
#[test]
fn a_dirty_member_reaches_the_authoritative_path_and_heals_before_reply() {
    let (mut manager, peers, mut receivers) = direct_clean_transition_manager(2, 2, None);
    let mover = peers[0];
    let missed = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(198, 51, 0, 0), 24));
    let kept = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(198, 51, 1, 0), 24));
    owe_withdrawal(&mut manager, mover, &mut receivers[0], missed);
    while receivers[1].try_recv().is_ok() {}

    let policy = community_chain(0xFDE8_2102);
    let _cohort = start_clean_transition(&mut manager, &peers, &policy);
    loop {
        let (_, outcome) = step_parked_transition(&mut manager);
        if outcome == "fallback" {
            break;
        }
        assert_eq!(
            outcome, "continue",
            "a dirty member must not reach the commit"
        );
    }
    assert!(manager.dirty_peers.contains(&mover));
    for receiver in &mut receivers {
        assert!(
            receiver.try_recv().is_err(),
            "nothing is emitted before the fallback"
        );
    }

    let (reply, mut response) = oneshot::channel();
    manager.handle_update(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
        replacements: batch_replacements(&peers, &policy),
        reply,
    });
    assert_eq!(response.try_recv().unwrap().unwrap(), Vec::<PeerId>::new());
    let receipt = manager.authoritative_transition_receipts.last().unwrap();
    assert_eq!(
        (receipt.shared_members, receipt.lagging_members),
        (2, 1),
        "the dirty member moved with its shared cohort"
    );
    assert!(
        !manager.dirty_peers.contains(&mover),
        "the authoritative batch must retry its dirty mover before replying"
    );
    let (withdrawn, announced) = drain_wire(&mut receivers[0]);
    assert_eq!(withdrawn, [(missed, 0)]);
    assert!(
        announced
            .iter()
            .any(|(prefix, communities)| *prefix == kept && communities.contains(&0xFDE8_2102)),
        "the mover holds the new policy's route: {announced:?}"
    );
}

/// A peer that joins a group keeps what it was sent before, with its next-hop
/// override and with an older record that is not settled yet, so rows that
/// the group lacks are still withdrawn.
#[test]
fn joining_a_group_keeps_a_record_of_the_rows_sent_before() {
    use crate::manager::update_groups::{GroupMembership, RegroupBaseline};
    let (mut manager, peers, _receivers) = direct_clean_transition_manager(1, 1, None);
    let gid = manager.grouped_member_of(peers[0]).unwrap();
    let mover = peer_v4(Ipv4Addr::new(10, 42, 0, 99));
    let _output = register_direct_peer_with_policy(&mut manager, mover, Some(peer_context_chain()));
    let row = |index| make_route_with_lp(fixture_prefix(index), Ipv4Addr::new(192, 0, 2, 42), 100);
    let next_hop = rustbgpd_policy::NextHopAction::Self_;
    manager
        .adj_ribs_out
        .entry(mover)
        .or_insert_with(|| crate::adj_rib_out::AdjRibOut::with_hint(mover, 1))
        .insert_with_next_hop(row(7), Some(next_hop.clone()), &mut || {});
    let mut older = RegroupBaseline::default();
    older.unicast.insert((row(8).prefix, 0), row(8));
    manager.pending_regroup_baseline.insert(mover, older);
    manager.dirty_peers.insert(mover);
    manager.recompute_update_group_inner(mover, false, GroupMembership::Grouped(gid));
    let baseline = &manager.pending_regroup_baseline[&mover];
    assert!(baseline.unicast.contains_key(&(row(8).prefix, 0)));
    let sent = (row(7).prefix, 0);
    assert!(baseline.unicast.contains_key(&sent));
    assert_eq!(baseline.next_hop_overrides.get(&sent), Some(&next_hop));
}

/// A peer that leaves its group keeps which rows came from local routes, on
/// which its exemption from a selection hold rests.
#[test]
fn leaving_a_group_keeps_the_local_origin_of_its_rows() {
    use crate::manager::update_groups::GroupMembership;
    let (mut manager, peers, _receivers) = direct_clean_transition_manager(1, 1, None);
    let peer = peers[0];
    let gid = manager.grouped_member_of(peer).unwrap();
    let prefix = Prefix::V4(fixture_prefix(5));
    let source = crate::adj_rib_out::LocalExportSource {
        path_id: 0,
        deferral_exempt: true,
    };
    let table = &mut manager.group_ribs.get_mut(&gid).unwrap().table;
    table.insert(make_route_with_lp(
        fixture_prefix(5),
        Ipv4Addr::new(192, 0, 2, 42),
        100,
    ));
    table.set_local_export_source((prefix, 0), Some(source));
    manager.adj_ribs_out.remove(&peer);
    manager.recompute_update_group_inner(peer, false, GroupMembership::SlowPeer);
    assert_eq!(manager.grouped_member_of(peer), None);
    let copied = manager.adj_ribs_out[&peer].local_export_source(&prefix, 0);
    assert!(copied.is_some_and(|copied| copied.deferral_exempt));
}
