//! The unfenced prestage builds a memberless destination's RFC 7947 control
//! index, so the first rs-control member of a clean commit does not index the
//! whole table inside the fence.

use super::commit_source_retirement::{
    RS_ASN, commit_fenced, one_prefix_chain, rs_fixture, source_route,
};
use super::*;

/// The work-count regression: the first rs-control member indexes no row in
/// the fence at any table size, and installs the prestaged index as built.
#[test]
fn fenced_commit_indexes_no_control_row() {
    for rows in [8_u8, 32] {
        let (mut manager, peers, _receivers) = rs_fixture(2, rows);
        let next = one_prefix_chain(0xFDE8_2102);
        let (_, destination) = complete_prestage(&mut manager, peers[0], &next);
        assert!(
            !manager.group_ribs[&destination].prestaged_rs_index_current(),
            "only the fenced take marks the index exact"
        );
        let fenced = commit_fenced(&mut manager, &peers, &next);
        assert_eq!(
            fenced.get("pcb_rs_index_keys").copied().unwrap_or(0),
            0,
            "{rows} rows: {fenced:?}"
        );
        let group = &manager.group_ribs[&destination];
        assert!(
            !group.prestaged_rs_index_current(),
            "the first member consumed it"
        );
        assert_eq!(
            group.rs_index_rows().len(),
            2,
            "both tagged rows are indexed"
        );
        assert_eq!(group.rs_index_rows(), group.fresh_rs_index_rows());
    }
}

#[derive(Clone, Copy, Debug)]
enum Writer {
    None,
    /// `apply_delta`: a new row carrying the suppression form.
    AnnounceTagged,
    /// `apply_delta`: a tagged row withdrawn.
    WithdrawTagged,
    /// `apply_delta`: an untagged row replaced by a tagged one.
    TagWithChange,
    /// `apply_delta`: a tagged row replaced by an untagged one.
    UntagWithChange,
    /// `commit_rs_transitions`: the staged row is unchanged and only its
    /// source-control input gains the tag.
    TagOnly,
    /// `commit_rs_transitions`: the source-control input loses the tag.
    UntagOnly,
}

fn write(manager: &mut RibManager, writer: Writer) {
    let (announced, withdrawn) = match writer {
        Writer::None => return,
        Writer::AnnounceTagged => (vec![source_route(200, 100, true)], vec![]),
        Writer::WithdrawTagged => (vec![], vec![Prefix::V4(fixture_prefix(1))]),
        Writer::TagWithChange => (vec![source_route(3, 300, true)], vec![]),
        Writer::UntagWithChange => (vec![source_route(2, 300, false)], vec![]),
        Writer::TagOnly => (vec![source_route(4, 100, true)], vec![]),
        Writer::UntagOnly => (vec![source_route(1, 100, false)], vec![]),
    };
    churn_fixture_source(manager, announced, withdrawn);
}

/// The oracle: the control index the prestage walk builds, re-indexed for
/// every logged key at the take, equals a fresh in-fence build of the same
/// table, for churn by each writer that can change an index input, landing
/// both mid-walk and after the walk. The commit then installs it as built.
#[test]
fn prestaged_control_index_matches_fresh_build_under_each_writer() {
    for writer in [
        Writer::None,
        Writer::AnnounceTagged,
        Writer::WithdrawTagged,
        Writer::TagWithChange,
        Writer::UntagWithChange,
        Writer::TagOnly,
        Writer::UntagOnly,
    ] {
        for mid_walk in [true, false] {
            let what = format!("{writer:?}, mid-walk {mid_walk}");
            let (mut manager, peers, _receivers) = rs_fixture(2, 8);
            let next = one_prefix_chain(0xFDE8_2102);
            let source = manager.grouped_member_of(peers[0]).unwrap();
            let (reply, mut response) = oneshot::channel();
            manager.begin_destination_prestage(peers[0], Some(&next), reply);
            let destination = manager
                .pending_destination_prestage
                .as_ref()
                .unwrap()
                .destination;
            // One-route slices: each advance is one walk step.
            let mut walked = 0;
            while manager.pending_destination_prestage.is_some() {
                manager.advance_destination_prestage();
                if manager.prestaged_inventory.is_some() {
                    walked += 1;
                    if mid_walk && walked == 4 {
                        write(&mut manager, writer);
                    }
                }
            }
            response.try_recv().unwrap().unwrap();
            if !mid_walk {
                write(&mut manager, writer);
            }
            let fenced = commit_fenced(&mut manager, &peers, &next);
            assert!(
                fenced.get("pcb_rs_index_keys").copied().unwrap_or(0) <= 2,
                "{what}: only logged keys are re-indexed in the fence: {fenced:?}"
            );
            assert!(!manager.group_ribs.contains_key(&source), "{what}");
            let group = &manager.group_ribs[&destination];
            assert_eq!(group.rs_index_rows(), group.fresh_rs_index_rows(), "{what}");
        }
    }
}

/// A write after the take, or a fallback after it, withdraws the index's
/// claim to be exact: a later first member rebuilds it as before.
#[test]
fn prestaged_control_index_is_invalidated_by_a_later_write_or_a_fallback() {
    let (mut manager, peers, _receivers) = rs_fixture(2, 8);
    let next = one_prefix_chain(0xFDE8_2102);
    let (source, destination) = complete_prestage(&mut manager, peers[0], &next);
    assert!(matches!(
        manager.take_prestaged_transition_inventory(source, destination, &[RS_ASN]),
        super::super::super::update_groups::PrestagedInventoryOutcome::Ready(..)
    ));
    assert!(manager.group_ribs[&destination].prestaged_rs_index_current());
    write(&mut manager, Writer::TagWithChange);
    assert!(!manager.group_ribs[&destination].prestaged_rs_index_current());

    // A Validate fallback after the take: a member's encoder changed owner.
    let (mut manager, peers, _receivers) = rs_fixture(2, 8);
    let (_, destination) = complete_prestage(&mut manager, peers[0], &next);
    let _response = start_clean_transition(&mut manager, &peers, &next);
    while manager
        .pending_clean_policy_transition
        .as_ref()
        .unwrap()
        .poll_kind()
        .as_str()
        != "finalize"
    {
        assert_eq!(step_parked_transition(&mut manager).1, "continue");
    }
    assert!(manager.group_ribs[&destination].prestaged_rs_index_current());
    manager.peer_export_encoders.insert(
        peers[0],
        Arc::new(CohortExactEncoder {
            owner: 99,
            profile: 42,
            max_len: 65_535,
            generation: AtomicUsize::new(0),
            advance_generation: false,
            probes: Arc::new(AtomicUsize::new(0)),
            reuses: Arc::new(AtomicUsize::new(0)),
        }),
    );
    assert_eq!(step_parked_transition(&mut manager).1, "fallback");
    // The fallback discards the memberless destination with its index.
    assert!(!manager.group_ribs.contains_key(&destination));
}

/// Register `peer` as an rs-control session of AS `peer_asn` under `policy`,
/// the way a session establishes: control context first, then `PeerUp`.
fn rs_control_peer_up(
    manager: &mut RibManager,
    peer: PeerId,
    peer_asn: u32,
    policy: &PolicyChain,
) -> mpsc::Receiver<OutboundRouteUpdate> {
    manager.handle_update(RibUpdate::SetPeerRsControl {
        peer,
        session_id: 7,
        rs_control_asn: Some(RS_ASN),
    });
    let (outbound_tx, outbound_rx) = mpsc::channel(64);
    manager.handle_update(RibUpdate::PeerUp {
        supersedes: None,
        peer,
        session_id: 7,
        peer_asn,
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        outbound_tx,
        export_policy: Some(policy.clone()),
        sendable_families: ipv4_sendable(),
        is_ebgp: false,
        route_reflector_client: true,
        orr_vantage: None,
        per_client_best: false,
        interpret_rfc1997: true,
        add_path_send_families: vec![],
        add_path_send_max: 0,
        negotiated_orf_recv: vec![],
        negotiated_llgr_families: vec![],
    });
    while manager.process_next_route_chunk() {}
    outbound_rx
}

/// Every prefix the peer's outbound channel announced, as its writer would
/// encode it: the shared rows minus the peer's own-source exclusion.
fn announced_prefixes(receiver: &mut mpsc::Receiver<OutboundRouteUpdate>) -> Vec<Prefix> {
    let mut prefixes = Vec::new();
    while let Ok(update) = receiver.try_recv().map(delivered) {
        prefixes.extend(
            update
                .announce
                .iter()
                .filter(|route| Some(route.peer) != update.announce_source_exclusion)
                .map(|route| route.prefix),
        );
    }
    prefixes.sort_unstable();
    prefixes.dedup();
    prefixes
}

/// Regression: a cohort with no rs-control member seals the prestaged
/// index, and nothing consumes the mark. A member's later leave empties
/// the index (`remove_rs_member` clears it while no rs-control member is
/// left). The next rs-control member must then build the index, not install
/// the empty one: the peer the suppression form names gets neither the
/// tagged rows on its wire nor a count that includes them.
#[test]
fn cleared_prestaged_control_index_is_rebuilt_for_the_next_rs_member() {
    let (mut manager, peers, mut receivers) =
        direct_clean_transition_fixture(&one_prefix_chain(0xFDE8_2101), 2, 8, None, None);
    churn_fixture_source(
        &mut manager,
        (0..8)
            .map(|index| source_route(index, 100, matches!(index, 1 | 2)))
            .collect(),
        vec![],
    );
    for receiver in &mut receivers {
        while receiver.try_recv().map(delivered).is_ok() {}
    }
    // An rs-control peer configured elsewhere makes the walk index.
    manager
        .peer_rs_control
        .insert(peer_v4(Ipv4Addr::new(10, 42, 0, 200)), RS_ASN);
    let next = one_prefix_chain(0xFDE8_2102);
    let (_, destination) = complete_prestage(&mut manager, peers[0], &next);
    commit_fenced(&mut manager, &peers, &next);
    assert_eq!(manager.grouped_member_of(peers[0]), Some(destination));
    assert!(
        manager.group_ribs[&destination].prestaged_rs_index_current(),
        "premise: no rs-control member consumed the mark"
    );
    assert_eq!(manager.group_ribs[&destination].rs_index_rows().len(), 2);

    manager.handle_update(RibUpdate::PeerDown {
        peer: peers[1],
        session_id: 0,
    });
    while manager.process_next_route_chunk() {}
    assert_eq!(manager.group_ribs[&destination].rs_index_rows(), vec![]);

    // AS 65001 is the peer `0:65001` names.
    let denied = peer_v4(Ipv4Addr::new(10, 42, 0, 101));
    let mut wire = rs_control_peer_up(&mut manager, denied, 65_001, &next);
    assert_eq!(manager.grouped_member_of(denied), Some(destination));
    let announced = announced_prefixes(&mut wire);
    for index in [1, 2] {
        assert!(
            !announced.contains(&Prefix::V4(fixture_prefix(index))),
            "the suppressed row {index} reached the named peer's wire: {announced:?}"
        );
    }
    assert_eq!(announced.len(), 6, "{announced:?}");
    assert_eq!(
        manager.grouped_advertised_unicast_lens(denied),
        Some([announced.len(), 0]),
        "the advertised count matches the wire"
    );
    let group = &manager.group_ribs[&destination];
    assert_eq!(group.rs_index_rows(), group.fresh_rs_index_rows());
}

/// Membership churn after the seal keeps the index exact: an rs-control
/// member leaves and returns as the peer the suppression form names, which
/// then gets neither tagged row.
#[test]
fn prestaged_control_index_stays_exact_under_membership_churn() {
    let (mut manager, peers, _receivers) = rs_fixture(2, 8);
    let next = one_prefix_chain(0xFDE8_2102);
    let (_, destination) = complete_prestage(&mut manager, peers[0], &next);
    commit_fenced(&mut manager, &peers, &next);
    manager.handle_update(RibUpdate::PeerDown {
        peer: peers[1],
        session_id: 0,
    });
    while manager.process_next_route_chunk() {}
    let group = &manager.group_ribs[&destination];
    assert_eq!(group.rs_index_rows(), group.fresh_rs_index_rows());
    // The member returns as the peer the suppression form names.
    let mut wire = rs_control_peer_up(&mut manager, peers[1], 65_001, &next);
    assert_eq!(manager.grouped_member_of(peers[1]), Some(destination));
    let group = &manager.group_ribs[&destination];
    assert_eq!(group.rs_index_rows(), group.fresh_rs_index_rows());
    let announced = announced_prefixes(&mut wire);
    assert!(!announced.contains(&Prefix::V4(fixture_prefix(1))));
    assert!(!announced.contains(&Prefix::V4(fixture_prefix(2))));
}

fn tagged(route: Route, community: u32) -> Route {
    let mut route = route;
    AttrSet::edit(&mut route.attributes, |attrs| {
        attrs.push(PathAttribute::Communities(vec![community]));
    });
    route
}

/// Rows 2 and 4 come from the first mover. Row 4 also suppresses AS 65000:
/// split horizon already excludes it for its source, but its same-ASN peers
/// need a negative correction. Row 1 is suppressed for everyone.
fn same_asn_fleet() -> FleetWithViews {
    let (mut manager, peers, mut receivers) =
        direct_clean_transition_fixture(&one_prefix_chain(0xFDE8_2101), 3, 0, None, Some(RS_ASN));
    let source = Ipv4Addr::new(192, 0, 2, 42);
    churn_fixture_source(
        &mut manager,
        vec![
            make_route_with_lp(fixture_prefix(0), source, 100),
            tagged(make_route_with_lp(fixture_prefix(1), source, 100), 65_000),
            tagged(
                make_route_with_lp(fixture_prefix(3), source, 100),
                (RS_ASN << 16) | 0xFDE8,
            ),
        ],
        vec![],
    );
    let IpAddr::V4(own_source) = peers[0].addr() else {
        unreachable!("IPv4 fixture")
    };
    manager.handle_update(super::super::lifecycle::test_routes_received(
        peers[0],
        vec![
            make_route_with_lp(fixture_prefix(2), own_source, 100),
            tagged(
                make_route_with_lp(fixture_prefix(4), own_source, 100),
                65_000,
            ),
        ],
    ));
    while manager.process_next_route_chunk() {}
    let initial = receivers.iter_mut().map(wire_view).collect();
    (manager, peers, receivers, initial)
}

/// The finalized clean inventory proves equal key sets, winners, source
/// control and OTC verdicts for the pair, so it opts the members into the
/// count carry; the commit then sends each member exactly its own rows and
/// advertises the authoritative count. The peers share AS 65000 and differ
/// only by `PeerId` and own source, so an ASN-keyed carry would be wrong.
#[test]
fn same_asn_peers_carry_independent_counts_and_exclude_own_rows() {
    use crate::manager::update_groups::PrestagedInventoryOutcome;

    let next = one_prefix_chain(0xFDE8_2102);
    let (mut manager, peers, _receivers, _initial) = same_asn_fleet();
    let source = manager.grouped_member_of(peers[0]).unwrap();
    let (_, destination) = complete_prestage(&mut manager, peers[0], &next);
    let PrestagedInventoryOutcome::Ready(builder, _) =
        manager.take_prestaged_transition_inventory(source, destination, &[RS_ASN])
    else {
        panic!("the clean pair is equivalent");
    };
    assert!(
        builder.finish(&mut |_| {}).rs_count_equivalent,
        "the finalized clean proof must cover equal counts"
    );

    let (mut manager, peers, mut receivers, initial) = same_asn_fleet();
    let (_, destination) = complete_prestage(&mut manager, peers[0], &next);
    commit_fenced(&mut manager, &peers, &next);
    let group = &manager.group_ribs[&destination];
    let expected = [
        vec![fixture_prefix(0), fixture_prefix(3)],
        vec![fixture_prefix(0), fixture_prefix(2), fixture_prefix(3)],
        vec![fixture_prefix(0), fixture_prefix(2), fixture_prefix(3)],
    ];
    for (index, peer) in peers.iter().enumerate() {
        assert_eq!(
            group.rs_count_adjust_for_test(*peer),
            [if index == 0 { -1 } else { -2 }, 0],
            "a same-ASN sibling must not inherit the source's correction"
        );
        assert_eq!(
            group.family_counts_for(*peer),
            vec![((Afi::Ipv4, Safi::Unicast), expected[index].len() as u64)],
            "member {index} count"
        );
        assert_eq!(
            manager.grouped_advertised_unicast_lens(*peer),
            Some([expected[index].len(), 0]),
            "member {index} advertised lens"
        );
        let mut view = initial[index].clone();
        absorb(&mut receivers[index], &mut view);
        assert_eq!(
            view,
            expected[index]
                .iter()
                .copied()
                .map(Prefix::V4)
                .collect::<BTreeSet<_>>(),
            "member {index} final view"
        );
    }
}
