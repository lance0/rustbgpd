//! `bgp_rib_paced_fallback_total{job="authoritative_cohort"}`: a refused
//! shared cohort is attributed once, to the guarded input that stopped it.

use super::commit_source_retirement::one_prefix_chain;
use super::*;
use crate::manager::initial_member_replay::PacedFallbackCause;

/// An RFC 7947 control administrator distinct from `community_chain`'s
/// 65000-administered tags, so only the injected row is control-tagged.
const CONTROL_ASN: u32 = 64_500;

pub(super) fn refusal_count(manager: &RibManager, cause: &str) -> f64 {
    counter_metric_value(
        &manager.metrics,
        "bgp_rib_paced_fallback_total",
        &[("job", "authoritative_cohort"), ("cause", cause)],
    )
}

/// Two movers of a three-member rs-control fleet go to `next_policy` and,
/// after `between` runs, return to the incumbent's group. Returns the
/// refusals the return trip counted (`inventory_rejected`,
/// `rs_control_changed`), the members it shared, the receipt's emits
/// (succeeded, degraded), and the members it handed to their own resync
/// (`rs_control_member`).
fn return_trip(
    between: impl FnOnce(&mut RibManager, usize, &[PeerId]),
) -> (f64, f64, usize, (usize, usize), f64) {
    let old_policy = community_chain(0xFDE8_0001);
    let next_policy = community_chain(0xFDE8_0002);
    let (mut manager, peers, mut receivers) =
        direct_clean_transition_fixture(&old_policy, 3, 4, None, Some(CONTROL_ASN));
    let movers = &peers[..2];
    // Move two members away, leaving the old group owned by the incumbent.
    manager
        .apply_export_policy_replacements_synchronously(batch_replacements(movers, &next_policy))
        .unwrap();
    for receiver in &mut receivers {
        while receiver.try_recv().map(delivered).is_ok() {}
    }
    let gid = manager.grouped_member_of(movers[0]).unwrap();
    between(&mut manager, gid, movers);
    for receiver in &mut receivers {
        while receiver.try_recv().map(delivered).is_ok() {}
    }
    let rejected = refusal_count(&manager, "inventory_rejected");
    let changed = refusal_count(&manager, "rs_control_changed");
    let member = refusal_count(&manager, "rs_control_member");
    let shared = manager
        .policy_transition_stats
        .batched_authoritative_shared_members;
    manager
        .apply_export_policy_replacements_synchronously(batch_replacements(movers, &old_policy))
        .unwrap();
    (
        refusal_count(&manager, "inventory_rejected") - rejected,
        refusal_count(&manager, "rs_control_changed") - changed,
        manager
            .policy_transition_stats
            .batched_authoritative_shared_members
            - shared,
        manager
            .authoritative_transition_receipts
            .last()
            .map(|receipt| (receipt.emits_succeeded, receipt.emits_degraded))
            .unwrap(),
        refusal_count(&manager, "rs_control_member") - member,
    )
}

fn tagged_churn(manager: &mut RibManager) {
    let mut route = make_route_with_lp(fixture_prefix(9), OVERLAP_SOURCE, 100);
    AttrSet::edit(&mut route.attributes, |attrs| {
        attrs.push(PathAttribute::Communities(vec![(CONTROL_ASN << 16) | 1]));
    });
    churn_fixture_source(manager, vec![route], vec![]);
}

/// A changed row carrying a control community rides the shared cohort
/// under its rule class instead of refusing the inventory.
#[test]
fn a_tagged_changed_row_rides_the_shared_cohort() {
    let outcome = return_trip(|manager, _, _| tagged_churn(manager));
    assert_eq!(outcome, (0.0, 0.0, 2, (2, 0), 0.0));
}

/// The reserved-refusal clear reads the raw rows only, so a mover holding
/// an exact-export refusal takes its own resync under rule classes while
/// the other mover rides the shared delta.
#[test]
fn a_mover_with_a_refused_key_resyncs_under_rule_classes() {
    let outcome = return_trip(|manager, _, movers| {
        tagged_churn(manager);
        let refused = ExactExportKey::Unicast(Prefix::V4(fixture_prefix(1)), 0);
        manager.set_exact_export_rejection(movers[0], refused, true);
    });
    assert_eq!(outcome, (0.0, 0.0, 2, (1, 1), 1.0));
}

/// A key whose two groups hold different source control sets cannot ride
/// the shared cohort, since member verdicts may flip: the batch refuses it
/// with its own cause. Production stages both groups from the same Loc-RIB
/// route, so the stale set is written directly into the movers' group.
#[test]
fn a_changed_source_control_set_counts_rs_control_changed() {
    let outcome = return_trip(|manager, gid, _| {
        manager
            .group_ribs
            .get_mut(&gid)
            .unwrap()
            .set_source_attrs_for_test(
                (Prefix::V4(fixture_prefix(0)), 0),
                AttrSet::new(vec![PathAttribute::Communities(vec![
                    (CONTROL_ASN << 16) | 1,
                ])]),
            );
    });
    assert_eq!(outcome.0, 0.0);
    assert_eq!((outcome.1, outcome.2), (1.0, 0));
}

/// A held member's projection reads the raw rows without their rule
/// classes, and it still sends a selection-exempt local route at once. A
/// held rs-control mover therefore takes its own resync, counted once per
/// member, and no row its RFC 7947 verdict suppresses reaches it.
#[test]
fn a_held_rs_control_mover_resyncs_without_suppressed_rows() {
    const FAMILY: (Afi, Safi) = (Afi::Ipv4, Safi::Unicast);
    let old_policy = community_chain(0xFDE8_0001);
    let next_policy = community_chain(0xFDE8_0002);
    let (mut manager, peers, mut receivers) =
        direct_clean_transition_fixture(&old_policy, 3, 4, None, Some(CONTROL_ASN));
    let movers = &peers[..2];
    let host = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 9), 32);
    let suppressed = Prefix::V4(host);
    // The rows a member actually sends, after its rule and source exclusions.
    let sent = |receiver: &mut mpsc::Receiver<OutboundRouteUpdate>| {
        let mut prefixes = Vec::new();
        while let Ok(update) = receiver.try_recv().map(delivered) {
            for (index, route) in update.announce.iter().enumerate() {
                let excluded = update
                    .announce_rule_exclusion
                    .as_deref()
                    .is_some_and(|exclusion| exclusion.excludes(update.announce_rule(index)));
                if !excluded && Some(route.peer) != update.announce_source_exclusion {
                    prefixes.push(route.prefix);
                }
            }
        }
        prefixes
    };
    manager
        .apply_export_policy_replacements_synchronously(batch_replacements(movers, &next_policy))
        .unwrap();
    // A local host route is exempt from selection deferral. Its `0:peer-as`
    // community suppresses it toward every member, all in AS 65000.
    let mut route = make_route(host, OVERLAP_SOURCE);
    set_peer(&mut route, PeerId::LOCAL);
    route.origin_type = crate::route::RouteOrigin::Local;
    route.attributes = AttrSet::new(vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath { segments: vec![] }),
        PathAttribute::Communities(vec![65_000]),
    ]);
    let (reply, mut result) = oneshot::channel();
    manager.handle_update(RibUpdate::InjectRoute { route, reply });
    result.try_recv().unwrap().unwrap();
    for receiver in &mut receivers {
        assert!(!sent(receiver).contains(&suppressed));
    }

    let waiter = Ipv4Addr::new(192, 0, 2, 83);
    let config = crate::SelectionDeferralConfig {
        timeout: Duration::from_secs(60),
        waiters: vec![crate::SelectionDeferralWaiterConfig {
            peer: peer_v4(waiter).into(),
            families: vec![FAMILY],
        }],
    };
    let (_, rx) = mpsc::channel(1);
    let other = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    manager = std::mem::replace(&mut manager, other).with_selection_deferral(config);
    let _waiter =
        super::super::selection_deferral_dirty_rtbh::connect(&mut manager, waiter, 64, true, false);
    assert!(manager.selection_deferred(FAMILY));
    let member = refusal_count(&manager, "rs_control_member");
    manager
        .apply_export_policy_replacements_synchronously(batch_replacements(movers, &old_policy))
        .unwrap();
    let receipt = manager.authoritative_transition_receipts.last().unwrap();
    assert_eq!(receipt.held_policy_members[0], 2);
    assert_eq!(
        receipt.held_without_admitted_list, 0,
        "both movers are held"
    );
    assert_eq!((receipt.emits_succeeded, receipt.emits_degraded), (0, 2));
    assert_eq!(refusal_count(&manager, "rs_control_member") - member, 2.0);

    manager.expire_selection_deferral();
    let mut resent = [Vec::new(), Vec::new()];
    for _ in 0..64 {
        for (rows, receiver) in resent.iter_mut().zip(&mut receivers) {
            rows.extend(sent(receiver));
        }
        if manager.unicast_release_runnable() {
            manager.advance_unicast_release();
        } else if manager.next_late_release_join().is_some() {
            manager.recover_late_release_join();
        } else if manager.resync_tick_pending() {
            manager.resync_dirty_peers_bounded();
        } else {
            break;
        }
    }
    assert!(!manager.selection_deferred(FAMILY));
    assert!(
        movers
            .iter()
            .all(|peer| !manager.dirty_peers.contains(peer))
    );
    for (rows, receiver) in resent.iter_mut().zip(&mut receivers) {
        rows.extend(sent(receiver));
        assert!(rows.contains(&Prefix::V4(fixture_prefix(0))), "{rows:?}");
        assert!(!rows.contains(&suppressed), "{rows:?}");
    }
}

/// A mover whose writer is full builds its private rows before its reserve
/// fails. It resyncs alone and releases those rows one route per
/// checkpoint, as the clean transition's fallback does.
#[test]
fn a_member_that_cannot_reserve_retires_its_private_rows_in_slices() {
    const ROWS: u8 = 64;
    let old_policy = community_chain(0xFDE8_0001);
    let next_policy = community_chain(0xFDE8_0002);
    let (mut manager, peers, mut receivers) =
        direct_clean_transition_fixture(&old_policy, 3, 4, None, Some(CONTROL_ASN));
    let movers = &peers[..2];
    manager
        .apply_export_policy_replacements_synchronously(batch_replacements(movers, &next_policy))
        .unwrap();
    // A prepend toward AS 65000, every member's, differs from the generic
    // verdict, so each mover takes these rows privately.
    let routes = (0..ROWS)
        .map(|index| {
            let prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, index, 0), 24);
            let mut route = make_route_with_lp(prefix, OVERLAP_SOURCE, 100);
            AttrSet::edit(&mut route.attributes, |attrs| {
                attrs.push(PathAttribute::LargeCommunities(vec![
                    rustbgpd_wire::LargeCommunity::new(CONTROL_ASN, 101, 65_000),
                ]));
            });
            route
        })
        .collect();
    churn_fixture_source(&mut manager, routes, vec![]);
    for receiver in &mut receivers {
        while receiver.try_recv().is_ok() {}
    }
    let full = manager.outbound_peers[&movers[0]].clone();
    while full.try_send(OutboundRouteUpdate::default()).is_ok() {}
    let work = super::super::work_scaling::checkpoints_in(|| {
        manager
            .apply_export_policy_replacements_synchronously(batch_replacements(movers, &old_policy))
            .unwrap();
    });
    let receipt = manager.authoritative_transition_receipts.last().unwrap();
    assert_eq!((receipt.emits_succeeded, receipt.emits_degraded), (1, 1));
    let retired = work.get("rs_rule_retirement").copied().unwrap_or(0);
    assert!(
        retired > usize::from(ROWS),
        "{retired} retirement checkpoints for {ROWS} private rows: {work:?}"
    );
}

#[test]
fn an_absent_source_group_is_unpublished_table_not_slot_busy() {
    let mut fleet = batched_pcb_fleet(Some(&community_chain(0xFDE8_0001)));
    let gid = fleet.manager.grouped_member_of(fleet.members[0]).unwrap();
    // Present, but the locked shape is the refusal.
    assert_eq!(
        fleet.manager.uncertain_policy_destination_refusal(gid),
        Some(PacedFallbackCause::IneligibleShape)
    );
    // A held slot is contention.
    fleet.manager.paced_policy_destination = Some(usize::MAX);
    assert_eq!(
        fleet.manager.uncertain_policy_destination_refusal(gid),
        Some(PacedFallbackCause::SlotBusy)
    );
    fleet.manager.paced_policy_destination = None;
    // An absent source table is its own cause, never slot contention.
    assert!(fleet.manager.group_ribs.remove(&gid).is_some());
    assert_eq!(
        fleet.manager.uncertain_policy_destination_refusal(gid),
        Some(PacedFallbackCause::UnpublishedTable)
    );
}

/// Intern the destination key a real batch would classify, without building
/// or publishing its table.
fn prospective_destination(manager: &mut RibManager, peer: PeerId, policy: &PolicyChain) -> usize {
    match manager.compute_update_group_membership_for_policy(peer, Some(policy), None) {
        crate::manager::update_groups::GroupMembership::Grouped(gid) => gid,
        other => panic!("prospective destination must group, got {other:?}"),
    }
}

/// Reach the private shared-cohort transition as its batch caller does.
fn apply_cohort(
    manager: &mut RibManager,
    source: usize,
    destination: usize,
    members: &[PeerId],
) -> (bool, usize) {
    manager.apply_batched_group_transition_for_test(source, destination, members)
}

/// Three Customer-role members on a shared table, plus one source route
/// carrying OTC. RFC 9234 egress enforcement leaves that route as group
/// OTC residue instead of staging it.
fn customer_role_cohort() -> (
    RibManager,
    Vec<PeerId>,
    Vec<mpsc::Receiver<OutboundRouteUpdate>>,
) {
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let probes = Arc::new(AtomicUsize::new(0));
    let reuses = Arc::new(AtomicUsize::new(0));
    let mut peers = Vec::new();
    let mut receivers = Vec::new();
    for index in 0..3 {
        let peer = peer_v4(Ipv4Addr::new(10, 88, 0, u8::try_from(index + 1).unwrap()));
        manager.handle_update(RibUpdate::SetPeerExportContext {
            peer,
            session_id: 0,
            local_role: Some(rustbgpd_wire::BgpRole::Customer),
        });
        receivers.push(register_direct_exact_peer(
            &mut manager,
            peer,
            Arc::new(CohortExactEncoder {
                owner: u64::try_from(index + 1).unwrap(),
                profile: 77,
                max_len: 65_535,
                generation: AtomicUsize::new(0),
                advance_generation: false,
                probes: Arc::clone(&probes),
                reuses: Arc::clone(&reuses),
            }),
        ));
        peers.push(peer);
    }
    let source = Ipv4Addr::new(192, 0, 2, 88);
    register_test_peer(&mut manager, peer_v4(source), 0);
    let mut route = crate::test_support::make_route(
        Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24),
        source,
    );
    AttrSet::edit(&mut route.attributes, |attrs| {
        attrs.push(PathAttribute::OnlyToCustomer(64_512));
    });
    manager.handle_update(RibUpdate::RoutesReceived {
        peer: peer_v4(source),
        session_id: 0,
        announced: vec![route],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    });
    while manager.process_next_route_chunk() {}
    for receiver in &mut receivers {
        while receiver.try_recv().map(delivered).is_ok() {}
    }
    (manager, peers, receivers)
}

#[test]
fn an_unqualified_destination_key_counts_ineligible_shape() {
    let old_policy = community_chain(0xFDE8_0001);
    let (mut manager, peers, _receivers) =
        direct_clean_transition_fixture(&old_policy, 3, 4, None, None);
    let source = manager.grouped_member_of(peers[0]).unwrap();
    let before = refusal_count(&manager, "ineligible_shape");
    // No interned key can satisfy the unicast-only, same-profile gate.
    let (applied, destination_ensures) =
        apply_cohort(&mut manager, source, usize::MAX, &[peers[0]]);
    assert!(
        !applied,
        "an unqualified destination must refuse the cohort"
    );
    assert_eq!(
        refusal_count(&manager, "ineligible_shape") - before,
        1.0,
        "the call-site key gate must attribute IneligibleShape"
    );
    assert_eq!(
        destination_ensures, 0,
        "the key gate must not ensure a destination table"
    );
}

#[test]
fn an_occupied_build_slot_counts_slot_busy_at_the_call_site() {
    let old_policy = community_chain(0xFDE8_0001);
    let next_policy = community_chain(0xFDE8_0002);
    let (mut manager, peers, _receivers) =
        direct_clean_transition_fixture(&old_policy, 3, 4, None, None);
    let source = manager.grouped_member_of(peers[0]).unwrap();
    let destination = prospective_destination(&mut manager, peers[0], &next_policy);
    assert!(!manager.group_ribs.contains_key(&destination));
    manager.paced_policy_destination = Some(usize::MAX);
    let before = refusal_count(&manager, "slot_busy");
    let (applied, destination_ensures) =
        apply_cohort(&mut manager, source, destination, &[peers[0]]);
    assert!(!applied, "a foreign build slot must refuse the cohort");
    assert_eq!(
        refusal_count(&manager, "slot_busy") - before,
        1.0,
        "the occupied-slot gate must attribute SlotBusy"
    );
    assert_eq!(
        destination_ensures, 0,
        "the occupied-slot gate must not ensure a destination table"
    );
    assert_eq!(
        manager.paced_policy_destination,
        Some(usize::MAX),
        "the refusal must not take the foreign slot"
    );
}

#[test]
fn an_absent_source_after_destination_adoption_counts_unpublished_table() {
    let old_policy = community_chain(0xFDE8_0001);
    let next_policy = community_chain(0xFDE8_0002);
    let (mut manager, peers, mut receivers) =
        direct_clean_transition_fixture(&old_policy, 3, 4, None, None);
    // Build and publish the destination through the ordinary batch path, so a
    // late source lookup is the only remaining refusal.
    manager
        .apply_export_policy_replacements_synchronously(batch_replacements(
            &[peers[2]],
            &next_policy,
        ))
        .unwrap();
    for receiver in &mut receivers {
        while receiver.try_recv().map(delivered).is_ok() {}
    }
    let source = manager.grouped_member_of(peers[0]).unwrap();
    let destination = manager.grouped_member_of(peers[2]).unwrap();
    assert_ne!(source, destination);
    assert!(manager.group_ribs.remove(&source).is_some());
    let before = refusal_count(&manager, "unpublished_table");
    let (applied, destination_ensures) =
        apply_cohort(&mut manager, source, destination, &[peers[0]]);
    assert!(!applied, "an absent source must refuse the cohort");
    assert_eq!(
        refusal_count(&manager, "unpublished_table") - before,
        1.0,
        "the late source lookup must attribute UnpublishedTable"
    );
    assert_eq!(
        destination_ensures, 0,
        "an adopted destination must not be rebuilt before the source lookup"
    );
}

#[test]
fn a_speculative_destination_keeps_each_guarded_cause() {
    let next_policy = community_chain(0xFDE8_0002);
    // A per-client-best source with a blocking role and OTC residue cannot
    // use the shared path, so an unowned destination is speculative. The
    // cause order keeps the per-client-best refusal ahead of the residue.
    let (mut manager, peers, _receivers) = customer_role_cohort();
    let source = manager.grouped_member_of(peers[0]).unwrap();
    assert!(
        !manager.group_ribs[&source]
            .otc_blocked_for_member(peers[0], None)
            .is_empty(),
        "fixture must leave source OTC residue"
    );
    manager.group_ribs.get_mut(&source).unwrap().per_client_best = true;
    let destination = prospective_destination(&mut manager, peers[0], &next_policy);
    assert!(!manager.group_ribs.contains_key(&destination));
    let before_ineligible = refusal_count(&manager, "ineligible_shape");
    let before_rejected = refusal_count(&manager, "inventory_rejected");
    let (applied, destination_ensures) =
        apply_cohort(&mut manager, source, destination, &[peers[0]]);
    assert_eq!(
        refusal_count(&manager, "ineligible_shape") - before_ineligible,
        1.0,
        "the speculative lookup must preserve the per-client-best cause"
    );
    assert_eq!(
        refusal_count(&manager, "inventory_rejected") - before_rejected,
        0.0,
        "the per-client-best cause precedes OTC residue"
    );
    assert!(
        !applied,
        "a speculative locked shape must refuse the cohort"
    );
    assert_eq!(
        destination_ensures, 0,
        "the speculative lookup must refuse before ensuring a destination"
    );
    assert!(manager.paced_policy_destination.is_none());

    // OTC residue on an otherwise eligible source is a different guarded
    // input and must keep its own cause.
    let (mut manager, peers, _receivers) = customer_role_cohort();
    let source = manager.grouped_member_of(peers[0]).unwrap();
    assert!(
        !manager.group_ribs[&source]
            .otc_blocked_for_member(peers[0], None)
            .is_empty(),
        "fixture must leave source OTC residue"
    );
    let destination = prospective_destination(&mut manager, peers[0], &next_policy);
    assert!(!manager.group_ribs.contains_key(&destination));
    let before_rejected = refusal_count(&manager, "inventory_rejected");
    let before_ineligible = refusal_count(&manager, "ineligible_shape");
    let (applied, destination_ensures) =
        apply_cohort(&mut manager, source, destination, &[peers[0]]);
    assert_eq!(
        refusal_count(&manager, "inventory_rejected") - before_rejected,
        1.0,
        "the speculative lookup must attribute OTC residue to InventoryRejected"
    );
    assert_eq!(
        refusal_count(&manager, "ineligible_shape") - before_ineligible,
        0.0,
        "OTC residue is not an ineligible shape"
    );
    assert!(!applied, "OTC residue must refuse the cohort");
    assert_eq!(
        destination_ensures, 0,
        "the speculative lookup must refuse before ensuring a destination"
    );
    assert!(manager.paced_policy_destination.is_none());
}

/// A winner flip and an OTC pass/block change with identical bodies keep
/// the accepted authoritative wire delta but turn `rs_count_equivalent`
/// off. Changed source control is already pinned as `rs_control_changed`
/// by `a_changed_source_control_set_counts_rs_control_changed`; an
/// equal-size key replacement is pinned end-to-end by the both-family test.
#[test]
fn rs_count_equivalent_accepts_the_delta_but_rejects_unequal_pairs() {
    #[derive(Clone, Copy, Debug)]
    enum Case {
        WinnerFlip,
        OtcBackstop,
    }

    for case in [Case::WinnerFlip, Case::OtcBackstop] {
        let old = community_chain(0xFDE8_0001);
        // The OTC case needs equal staged bodies on both sides, so its
        // destination chain removes an absent community instead of adding a
        // different tag.
        let new = if matches!(case, Case::OtcBackstop) {
            same_body_chain(0xFDE8_0001, 0xDEAD)
        } else {
            community_chain(0xFDE8_0002)
        };
        let (mut manager, peers, _receivers) =
            direct_clean_transition_fixture(&old, 3, 4, None, Some(CONTROL_ASN));
        let (source, destination) = complete_prestage(&mut manager, peers[0], &new);
        assert_ne!(source, destination, "{case:?}: the chains form two groups");
        let key = {
            let route = manager.group_ribs[&destination]
                .table
                .iter()
                .next()
                .unwrap();
            (route.prefix, route.path_id)
        };
        match case {
            Case::WinnerFlip => {
                let mut row = manager.group_ribs[&destination]
                    .table
                    .get(&key.0, key.1)
                    .unwrap()
                    .clone();
                crate::test_support::set_peer(&mut row, peer_v4(Ipv4Addr::new(10, 42, 0, 200)));
                manager
                    .group_ribs
                    .get_mut(&destination)
                    .unwrap()
                    .table
                    .insert(row);
            }
            Case::OtcBackstop => {
                // Equal bodies, unchanged rows: only the OTC egress verdict
                // differs, so the proof must read the backstop on both sides.
                for gid in [source, destination] {
                    let mut route = manager.group_ribs[&gid]
                        .table
                        .get(&key.0, key.1)
                        .unwrap()
                        .clone();
                    AttrSet::edit(&mut route.attributes, |attrs| {
                        attrs.push(PathAttribute::OnlyToCustomer(CONTROL_ASN));
                    });
                    manager
                        .group_ribs
                        .get_mut(&gid)
                        .unwrap()
                        .table
                        .insert(route);
                }
                manager.group_ribs.get_mut(&destination).unwrap().local_role =
                    Some(rustbgpd_wire::BgpRole::Customer);
            }
        }
        let inventory = RibManager::batched_transition_inventory(
            &manager.group_ribs[&source],
            &manager.group_ribs[&destination],
            &[CONTROL_ASN],
            false,
            |_| {},
            &mut |_| {},
        )
        .unwrap_or_else(|(cause, _)| panic!("{case:?}: accepted delta, got {cause:?}"));
        assert!(
            !inventory.rs_count_equivalent,
            "{case:?}: the pair cannot carry its counts"
        );
        if matches!(case, Case::WinnerFlip) {
            assert!(
                inventory
                    .announce
                    .iter()
                    .any(|route| route.prefix == key.0 && route.path_id == key.1),
                "{case:?}: the winner change rides the shared announce"
            );
        }
    }
}

fn tagged(route: Route, community: u32) -> Route {
    let mut route = route;
    AttrSet::edit(&mut route.attributes, |attrs| {
        attrs.push(PathAttribute::Communities(vec![community]));
    });
    route
}

fn prefix_only_chain(prefix: Prefix) -> PolicyChain {
    let mut allow = deny_statement(Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0));
    allow.prefix = Some(prefix);
    allow.action = PolicyAction::Permit;
    let mut deny = deny_statement(Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0));
    deny.prefix = None;
    deny.action = PolicyAction::Deny;
    PolicyChain::new(vec![Policy {
        entries: vec![allow, deny],
        default_action: PolicyAction::Deny,
    }])
}

/// `community_chain(community)` plus a removal that matches nothing, so the
/// staged route body is identical while the chain still differs.
fn same_body_chain(community: u32, absent: u32) -> PolicyChain {
    let mut statement = deny_statement(Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0));
    statement.prefix = None;
    statement.action = PolicyAction::Permit;
    statement.modifications.communities_add.push(community);
    statement.modifications.communities_remove.push(absent);
    PolicyChain::new(vec![Policy {
        entries: vec![statement],
        default_action: PolicyAction::Deny,
    }])
}

/// Stage the destination group and return the pair, without requiring a
/// clean inventory: a deliberately unequal key set has a destination but no
/// prestaged proof to seal.
fn stage_destination(
    manager: &mut RibManager,
    peer: PeerId,
    policy: &PolicyChain,
) -> (usize, usize) {
    let source = manager.grouped_member_of(peer).unwrap();
    let (reply, mut response) = oneshot::channel();
    manager.begin_destination_prestage(peer, Some(policy), reply);
    let destination = manager
        .pending_destination_prestage
        .as_ref()
        .unwrap()
        .destination;
    while manager.pending_destination_prestage.is_some() {
        manager.advance_destination_prestage();
    }
    response.try_recv().unwrap().unwrap();
    (source, destination)
}

/// A two-member fleet that sends both unicast families: one suppressed v4
/// row toward the shared AS 65000 and one v6 row from a v6 source.
fn both_families_fleet(old_policy: &PolicyChain) -> FleetWithViews {
    let (mut manager, peers, mut receivers) = direct_clean_transition_fixture_with_families(
        old_policy,
        2,
        0,
        None,
        Some(CONTROL_ASN),
        &[(Afi::Ipv4, Safi::Unicast), (Afi::Ipv6, Safi::Unicast)],
    );
    let v4_source = Ipv4Addr::new(192, 0, 2, 42);
    manager.handle_update(super::super::lifecycle::test_routes_received(
        peer_v4(v4_source),
        vec![tagged(
            make_route_with_lp(fixture_prefix(0), v4_source, 100),
            65_000,
        )],
    ));
    let v6 = Ipv6Prefix::new("2001:db8:1::".parse().unwrap(), 48);
    let v6_next_hop = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
    let v6_source = PeerId::from_addr(IpAddr::V6(v6_next_hop));
    crate::manager::tests::register_test_peer(&mut manager, v6_source, 0);
    let mut v6_route = crate::test_support::make_v6_route(v6, v6_next_hop);
    AttrSet::edit(&mut v6_route.attributes, |attrs| {
        attrs.push(PathAttribute::LargeCommunities(vec![
            rustbgpd_wire::LargeCommunity {
                global_admin: CONTROL_ASN,
                local_data1: 0,
                local_data2: 0,
            },
            rustbgpd_wire::LargeCommunity {
                global_admin: CONTROL_ASN,
                local_data1: 1,
                local_data2: 65_000,
            },
        ]));
    });
    manager.handle_update(super::super::lifecycle::test_routes_received(
        v6_source,
        vec![v6_route],
    ));
    while manager.process_next_route_chunk() {}
    let initial = receivers.iter_mut().map(wire_view).collect();
    (manager, peers, receivers, initial)
}

fn recount_visits() -> usize {
    crate::manager::slice_timing::group_work()
        .get("rs_member_install")
        .copied()
        .unwrap_or(0)
}

/// Both families are covered by one pair-level proof: fully equal groups
/// carry both family corrections, while an equal-size key replacement
/// (v4 in the source, v6 in the destination) keeps the accepted wire delta
/// but forces the exact recount of both families.
#[test]
fn rs_count_carry_covers_both_families_and_recounts_both_on_a_mismatch() {
    // Equivalent pair: both rows stay staged, the v4 row is suppressed
    // toward every member, and the v6 row reaches each one.
    let (mut manager, peers, mut receivers, initial) =
        both_families_fleet(&community_chain(0xFDE8_0001));
    let new = community_chain(0xFDE8_0002);
    let (source, destination) = stage_destination(&mut manager, peers[0], &new);
    let inventory = RibManager::batched_transition_inventory(
        &manager.group_ribs[&source],
        &manager.group_ribs[&destination],
        &[CONTROL_ASN],
        false,
        |_| {},
        &mut |_| {},
    )
    .unwrap_or_else(|(cause, _)| panic!("equivalent pair: accepted delta, got {cause:?}"));
    assert!(
        inventory.rs_count_equivalent,
        "equal pair carries both families"
    );
    manager
        .apply_export_policy_replacements_synchronously(batch_replacements(&peers, &new))
        .unwrap();
    for (index, peer) in peers.iter().enumerate() {
        let group = &manager.group_ribs[&destination];
        assert_eq!(
            group.family_counts_for(*peer),
            vec![((Afi::Ipv6, Safi::Unicast), 1)],
            "member {index}: only the unsuppressed v6 row"
        );
        let mut view = initial[index].clone();
        absorb(&mut receivers[index], &mut view);
        assert_eq!(
            view,
            BTreeSet::from([Prefix::V6(Ipv6Prefix::new(
                "2001:db8:1::".parse().unwrap(),
                48
            ))]),
            "member {index} final view"
        );
    }

    // Equal size, different keys: OLD stages the suppressed v4 row, NEW the
    // v6 row. The authoritative delta is accepted with the proof off, and
    // both family corrections are recounted.
    let v4_only = prefix_only_chain(Prefix::V4(fixture_prefix(0)));
    let v6 = Ipv6Prefix::new("2001:db8:1::".parse().unwrap(), 48);
    let v6_only = prefix_only_chain(Prefix::V6(v6));
    let (mut manager, peers, mut receivers, initial) = both_families_fleet(&v4_only);
    let (source, destination) = stage_destination(&mut manager, peers[0], &v6_only);
    let inventory = RibManager::batched_transition_inventory(
        &manager.group_ribs[&source],
        &manager.group_ribs[&destination],
        &[CONTROL_ASN],
        false,
        |_| {},
        &mut |_| {},
    )
    .unwrap_or_else(|(cause, _)| panic!("key replacement: accepted delta, got {cause:?}"));
    assert!(
        !inventory.rs_count_equivalent,
        "different keys cannot carry either family"
    );
    let before = recount_visits();
    manager
        .apply_export_policy_replacements_synchronously(batch_replacements(&peers, &v6_only))
        .unwrap();
    assert!(
        recount_visits() > before,
        "a false pair proof must recount both families"
    );
    for (index, peer) in peers.iter().enumerate() {
        let group = &manager.group_ribs[&destination];
        assert_eq!(
            group.family_counts_for(*peer),
            vec![((Afi::Ipv6, Safi::Unicast), 1)],
            "member {index}: the replacement v6 row only"
        );
        let mut view = initial[index].clone();
        absorb(&mut receivers[index], &mut view);
        assert_eq!(
            view,
            BTreeSet::from([Prefix::V6(v6)]),
            "member {index} final view"
        );
    }
}

#[test]
fn authoritative_move_drops_the_correction_for_a_source_only_key() {
    let (mut manager, peers, mut receivers, mut views) =
        both_families_fleet(&community_chain(0xFDE8_0001));
    let v6 = Prefix::V6(Ipv6Prefix::new("2001:db8:1::".parse().unwrap(), 48));
    let source = manager.grouped_member_of(peers[0]).unwrap();
    for peer in &peers {
        assert_eq!(
            manager.group_ribs[&source].rs_count_adjust_for_test(*peer),
            [-1, 0]
        );
    }

    // The destination walk sees only matching keys. Its missing v4 row
    // contributed -1 in OLD and must no longer count against NEW.
    manager
        .apply_export_policy_replacements_synchronously(batch_replacements(
            &peers,
            &prefix_only_chain(v6),
        ))
        .unwrap();
    assert_eq!(
        manager
            .policy_transition_stats
            .batched_authoritative_shared_members,
        peers.len()
    );
    for (index, peer) in peers.iter().enumerate() {
        let group = &manager.group_ribs[&manager.grouped_member_of(*peer).unwrap()];
        assert_eq!(
            group.rs_count_adjust_for_test(*peer),
            [0, 0],
            "member {index} adjust"
        );
        assert_eq!(
            group.family_counts_for(*peer),
            vec![((Afi::Ipv6, Safi::Unicast), 1)]
        );
        absorb(&mut receivers[index], &mut views[index]);
        assert_eq!(views[index], BTreeSet::from([v6]));
    }
}

#[test]
fn authoritative_move_recounts_when_the_suppressed_winner_changes_peer() {
    let (mut manager, peers, mut receivers) = direct_clean_transition_fixture(
        &community_chain(0xFDE8_0001),
        2,
        0,
        None,
        Some(CONTROL_ASN),
    );
    let prefix = fixture_prefix(0);
    let IpAddr::V4(own) = peers[0].addr() else {
        unreachable!("IPv4 fixture")
    };
    let route = |sender| tagged(make_route_with_lp(prefix, sender, 100), 65_000);
    manager.handle_update(super::super::lifecycle::test_routes_received(
        peers[0],
        vec![route(own)],
    ));
    while manager.process_next_route_chunk() {}
    let source = manager.grouped_member_of(peers[0]).unwrap();
    assert_eq!(
        manager.group_ribs[&source].rs_count_adjust_for_test(peers[0]),
        [0, 0]
    );
    let mut view = wire_view(&mut receivers[0]);
    assert!(
        view.is_empty(),
        "split horizon excludes the receiver's own route"
    );

    // Exercise different winners in two coherent group tables: keep OLD's
    // installed row, then build NEW from the newly selected Loc-RIB winner.
    let replacement = route(OVERLAP_SOURCE);
    assert!(
        manager
            .loc_rib
            .recompute(Prefix::V4(prefix), std::iter::once(&replacement))
    );
    manager
        .apply_export_policy_replacements_synchronously(batch_replacements(
            &peers,
            &community_chain(0xFDE8_0002),
        ))
        .unwrap();
    assert_eq!(
        manager
            .policy_transition_stats
            .batched_authoritative_shared_members,
        peers.len()
    );
    let group = &manager.group_ribs[&manager.grouped_member_of(peers[0]).unwrap()];
    assert_eq!(
        group.table.get(&Prefix::V4(prefix), 0).unwrap().peer,
        replacement.peer
    );
    assert_eq!(
        group.rs_count_adjust_for_test(peers[0]),
        [-1, 0],
        "NEW needs the suppression correction"
    );
    assert_eq!(group.family_counts_for(peers[0]), Vec::new());
    absorb(&mut receivers[0], &mut view);
    assert!(view.is_empty(), "the replacement winner is suppressed");
}

/// A full writer does not hold the membership move: both members install
/// into the destination. Only the refused emitter is marked dirty and takes
/// the exact recount; the qualified peer still carries its count.
#[test]
fn held_writer_mover_recounts_in_the_destination() {
    let old = one_prefix_chain(0xFDE8_2101);
    let new = one_prefix_chain(0xFDE8_2102);
    let (mut manager, peers, mut receivers) =
        direct_clean_transition_fixture(&old, 2, 4, None, Some(CONTROL_ASN));
    // Old and new chains change only prefix 0; one row is suppressed toward
    // the members' shared AS 65000, so the exact count is non-trivial.
    churn_fixture_source(
        &mut manager,
        vec![tagged(
            make_route_with_lp(fixture_prefix(1), Ipv4Addr::new(192, 0, 2, 42), 100),
            65_000,
        )],
        vec![],
    );
    for receiver in &mut receivers {
        while receiver.try_recv().map(delivered).is_ok() {}
    }
    let full = manager.outbound_peers[&peers[0]].clone();
    while full.try_send(OutboundRouteUpdate::default()).is_ok() {}
    let before = recount_visits();
    manager
        .apply_export_policy_replacements_synchronously(batch_replacements(&peers, &new))
        .unwrap();
    let receipt = manager.authoritative_transition_receipts.last().unwrap();
    assert_eq!(
        (receipt.emits_succeeded, receipt.emits_degraded),
        (1, 1),
        "one emitter is refused"
    );
    let destination = manager.grouped_member_of(peers[0]).unwrap();
    for peer in &peers {
        assert_eq!(
            manager.grouped_member_of(*peer),
            Some(destination),
            "a refused emitter still moves"
        );
    }
    assert!(
        manager.dirty_peers.contains(&peers[0])
            && manager.group_ribs[&destination]
                .dirty_members
                .contains(&peers[0]),
        "the refused peer keeps its dirty duty in the destination"
    );
    let recount = recount_visits() - before;
    assert_eq!(
        recount, 2,
        "exactly the refused peer's one tagged install (posting + adjust)"
    );
    let group = &manager.group_ribs[&destination];
    for peer in &peers {
        assert_eq!(
            group.family_counts_for(*peer),
            vec![((Afi::Ipv4, Safi::Unicast), 3)],
            "the suppression is counted in the destination"
        );
    }
    assert_eq!(
        wire_view(&mut receivers[1]),
        BTreeSet::from([Prefix::V4(fixture_prefix(0))]),
        "the accepted peer receives only the changed row"
    );
}
