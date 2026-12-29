use rustbgpd_wire::BgpRole;

use super::*;
use crate::loc_rib::REGISTRATION_PAGE_SIZE;
use crate::manager::distribution::otc_role_blocks;
use crate::manager::{slice_timing, tests::grouped_move_work::measured};

fn member(index: u8) -> PeerId {
    peer_v4(Ipv4Addr::new(10, 72, 0, index))
}

fn fleet(k: u8, rows: u32) -> (RibManager, Vec<mpsc::Receiver<OutboundRouteUpdate>>) {
    fleet_with(k, rows, &[])
}

fn join(
    m: &mut RibManager,
    i: u8,
    entries: Vec<PolicyStatement>,
) -> mpsc::Receiver<OutboundRouteUpdate> {
    let (tx, rx) = mpsc::channel(32);
    let mut up = registration_with_sender(member(i), 1, tx);
    if let RibUpdate::PeerUp {
        peer_asn,
        sendable_families,
        export_policy,
        ..
    } = &mut up
    {
        *peer_asn = 65001 + u32::from(i);
        *sendable_families = ipv4_sendable();
        *export_policy = Some(PolicyChain::new(vec![Policy {
            entries,
            default_action: PolicyAction::Permit,
        }]));
    }
    m.handle_update(up);
    rx
}

fn fleet_with(
    k: u8,
    rows: u32,
    entries: &[PolicyStatement],
) -> (RibManager, Vec<mpsc::Receiver<OutboundRouteUpdate>>) {
    fleet_as(None, k, rows, entries)
}

/// Every other route already carries the RFC 9234 attribute, unless the role
/// would withhold it.
fn fleet_as(
    role: Option<BgpRole>,
    k: u8,
    rows: u32,
    entries: &[PolicyStatement],
) -> (RibManager, Vec<mpsc::Receiver<OutboundRouteUpdate>>) {
    let (_tx, rx) = mpsc::channel(1);
    let mut m = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    m.initial_member_replays.min_routes = Some(1);
    let mut writers = vec![];
    for i in 1..=k {
        m.handle_update(RibUpdate::SetPeerExportContext {
            peer: member(i),
            session_id: 1,
            local_role: role,
        });
        let mut rx = join(&mut m, i, entries.to_vec());
        assert_eq!(
            rx.try_recv().map(delivered).unwrap().end_of_rib,
            ipv4_sendable()
        );
        writers.push(rx);
    }
    for start in (0..rows).step_by(512) {
        let routes = (start..rows.min(start + 512))
            .map(|n| {
                let mut route = make_route_with_lp(overlap_prefix(n), OVERLAP_SOURCE, 100);
                if n % 2 == 1 && !otc_role_blocks(role) {
                    AttrSet::edit(&mut route.attributes, |attrs| {
                        attrs.push(PathAttribute::OnlyToCustomer(65_099));
                    });
                }
                route
            })
            .collect();
        churn_fixture_source(&mut m, routes, vec![]);
    }
    let gid = m.grouped_member_of(member(1)).unwrap();
    assert_eq!(m.group_ribs[&gid].members.len(), usize::from(k));
    for rx in &mut writers[1..] {
        while rx.try_recv().map(delivered).is_ok() {}
    }
    (m, writers)
}

fn signal(slow: bool) -> RibUpdate {
    RibUpdate::PeerSlowState {
        peer: member(1),
        session_id: 1,
        slow,
    }
}

fn finish(m: &mut RibManager) -> usize {
    let mut slots = 0;
    let mut polls = 0;
    while m.slow_handoff_runnable() {
        crate::manager::private_departure::take_retired_work();
        crate::test_support::GROWING_SLAB_SLOTS.set(0);
        let before = slice_timing::checkpoint_count();
        let ((), work) = measured(|| m.advance_slow_handoff());
        assert!(crate::test_support::GROWING_SLAB_SLOTS.get() <= REGISTRATION_PAGE_SIZE);
        assert!(work.total("next-hop flag initialization") <= REGISTRATION_PAGE_SIZE);
        assert_eq!(work.total("next-hop flag relocation"), 0);
        let visits = work.total("handoff slots");
        let retired = crate::manager::private_departure::take_retired_work();
        assert!(visits + work.total("handoff repairs") + retired <= REGISTRATION_PAGE_SIZE);
        // FamilyPrefixMap::retire_prefix_batch checkpoints discovery, removal
        // and drop for each charged trie key. No other table walk is owed.
        let checks = slice_timing::checkpoint_count() - before;
        assert!(
            checks <= retired * 3 + 128,
            "{checks} checkpoints, {retired} retired"
        );
        slots += visits;
        polls += 1;
        assert!(polls < 128, "handoff didn't settle");
    }
    slots
}

fn drain(rx: &mut mpsc::Receiver<OutboundRouteUpdate>) -> usize {
    let mut n = 0;
    while let Ok(update) = rx.try_recv().map(delivered) {
        assert!(update.unicast_withdrawals().next().is_none() && update.end_of_rib.is_empty());
        n += update.announce.len();
    }
    n
}

#[test]
fn clean_handoff_bounds_both_directions() {
    for k in [8, 32] {
        for rows in [4097, 8193] {
            let (mut m, mut writers) = fleet(k, rows);
            let peer = member(1);
            let gid = m.grouped_member_of(peer).unwrap();
            for slow in [true, false] {
                assert!(!m.dirty_peers.contains(&peer));
                assert!(m.owing(peer).is_none());
                assert_eq!(m.actual_unicast_advertised_count(peer), rows as usize);
                let before = slice_timing::checkpoint_count();
                let ((), work) = measured(|| m.handle_update(signal(slow)));
                assert!(slice_timing::checkpoint_count() - before <= REGISTRATION_PAGE_SIZE);
                assert_eq!(
                    work.total("baseline table rows") + work.total("resync table rows"),
                    0
                );
                assert_eq!(m.grouped_member_of(peer), slow.then_some(gid));
                assert_eq!(finish(&mut m), rows as usize);
                assert_eq!(m.grouped_member_of(peer), (!slow).then_some(gid));
                assert_eq!(
                    m.adj_ribs_out[&peer].len(),
                    if slow { rows as usize } else { 0 }
                );
                assert_eq!(drain(&mut writers[0]), if slow { rows as usize } else { 0 });
                assert!(writers.iter().all(mpsc::Receiver::is_empty));
            }
        }
    }
}

// Isolation changes who owns the rows, so a role that withholds none of them
// makes no difference. A role that does keeps its private record of them.
#[test]
fn a_role_that_withholds_nothing_moves_in_pages() {
    const ROWS: u32 = 4_097;
    for (role, paged) in [
        (BgpRole::RouteServer, true),
        (BgpRole::Provider, true),
        (BgpRole::RouteServerClient, false),
        (BgpRole::Customer, false),
        (BgpRole::Peer, false),
    ] {
        let (mut m, mut writers) = fleet_as(Some(role), 2, ROWS, &[]);
        let peer = member(1);
        let gid = m.grouped_member_of(peer).unwrap();
        drain(&mut writers[0]);
        for slow in [true, false] {
            let held = m.actual_unicast_advertised_count(peer);
            m.handle_update(signal(slow));
            assert_eq!(m.slow_handoff_runnable(), paged, "{role:?} slow={slow}");
            finish(&mut m);
            assert_eq!(m.grouped_member_of(peer), (!slow).then_some(gid));
            assert_eq!(m.actual_unicast_advertised_count(peer), held);
            assert_eq!(held, ROWS as usize);
            if paged {
                assert!(writers.iter().all(mpsc::Receiver::is_empty), "{role:?}");
            }
        }
    }
}

// The paced copy carries only unicast. A mixed session must keep its
// private advertisements so a later withdrawal still reaches its writer.
fn mixed_family_move(slow: bool) {
    let (_tx, rx) = mpsc::channel(1);
    let mut m = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    m.initial_member_replays.min_routes = Some(1);
    let mut writers = [1, 2].map(|i| {
        let (tx, mut rx) = mpsc::channel(32);
        let mut up = registration_with_sender(member(i), 1, tx);
        let RibUpdate::PeerUp {
            sendable_families, ..
        } = &mut up
        else {
            unreachable!()
        };
        *sendable_families = ipv4_sendable();
        sendable_families.extend(ipv4_flowspec_sendable());
        sendable_families.extend(bgpls_sendable());
        m.handle_update(up);
        assert_eq!(delivered(rx.try_recv().unwrap()).end_of_rib.len(), 3);
        rx
    });
    let peer = member(1);
    let gid = m.grouped_member_of(member(2)).unwrap();
    assert_eq!(m.grouped_member_of(peer), Some(gid));
    // Below the replay threshold even an eligible peer moves synchronously.
    let rows = m.initial_member_replay_min_routes();
    let routes = (0..u32::try_from(rows).unwrap())
        .map(|n| make_route_with_lp(overlap_prefix(n), OVERLAP_SOURCE, 100))
        .collect();
    churn_fixture_source(&mut m, routes, vec![]);
    let writer = &mut writers[0];
    assert_eq!(drain(writer), rows);
    if !slow {
        // Advertise only after isolation to exercise rejoin independently.
        m.handle_update(signal(true));
        finish(&mut m);
        assert_eq!(m.grouped_member_of(peer), None);
    }

    let rule = make_flowspec_route(OVERLAP_SOURCE);
    let flow = rule.selection_key();
    let (reply, mut result) = oneshot::channel();
    m.handle_inject_flowspec(rule, reply);
    result.try_recv().unwrap().unwrap();
    let ls = make_bgpls_route(OVERLAP_SOURCE, 31, 100);
    let key = ls.key();
    m.handle_bgpls_routes_received(ls.peer, vec![ls], vec![]);
    assert_eq!(
        delivered(writer.try_recv().unwrap()).flowspec_announce[0].selection_key(),
        flow
    );
    assert_eq!(
        delivered(writer.try_recv().unwrap()).bgpls_announce[0].key(),
        key
    );
    assert!(writer.is_empty());

    m.handle_update(signal(slow));
    finish(&mut m);
    assert_eq!(m.grouped_member_of(peer), (!slow).then_some(gid));
    assert_eq!(m.actual_unicast_advertised_count(peer), rows);
    let private = &m.adj_ribs_out[&peer];
    let retained = (
        private.get_flowspec(&flow).is_some(),
        private.get_bgpls(&key).is_some(),
    );
    // The ordinary regroup can refresh advertisements. Neither route
    // should be withdrawn until its source removes it.
    while let Ok(update) = writer.try_recv().map(delivered) {
        assert_eq!(update.flowspec_withdraw, []);
        assert_eq!(update.bgpls_withdraw, []);
    }

    let (reply, mut result) = oneshot::channel();
    m.handle_withdraw_flowspec(flow.clone(), false, "", false, None, reply);
    assert!(result.try_recv().unwrap().unwrap().removed);
    m.handle_bgpls_routes_received(peer_v4(OVERLAP_SOURCE), vec![], vec![key.clone()]);
    let mut flows = Vec::new();
    let mut links = Vec::new();
    while let Ok(update) = writer.try_recv().map(delivered) {
        flows.extend(update.flowspec_withdraw);
        links.extend(update.bgpls_withdraw);
    }
    assert_eq!(
        (retained, flows, links),
        ((true, true), vec![flow], vec![key])
    );
}

#[test]
fn mixed_family_isolation_preserves_withdrawals() {
    mixed_family_move(true);
}

#[test]
fn mixed_family_rejoin_preserves_withdrawals() {
    mixed_family_move(false);
}

#[test]
fn late_next_hop_self_does_not_grow_a_whole_table_in_one_page() {
    let last = overlap_prefix(8192);
    let mut permit = deny_statement(last);
    permit.action = PolicyAction::Permit;
    permit.modifications.set_next_hop = Some(rustbgpd_policy::NextHopAction::Self_);
    let (mut m, _writers) = fleet_with(2, 8193, &[permit]);
    m.handle_update(signal(true));
    assert_eq!(finish(&mut m), 8193);
    assert_eq!(
        m.adj_ribs_out[&member(1)].next_hop_override(&Prefix::V4(last), 0),
        Some(&rustbgpd_policy::NextHopAction::Self_)
    );
}

fn cold_founder(m: &mut RibManager) -> mpsc::Receiver<OutboundRouteUpdate> {
    m.first_group_build_min_routes = 1;
    let (tx, rx) = mpsc::channel(32);
    let mut up = registration_with_sender(member(4), 1, tx);
    if let RibUpdate::PeerUp {
        sendable_families, ..
    } = &mut up
    {
        *sendable_families = ipv4_sendable();
    }
    m.handle_update(up);
    assert!(m.first_group_build.is_some());
    rx
}

#[test]
fn queued_rejoin_passes_unrelated_cold_registration() {
    let (mut m, _feeds) = fleet(3, 4097);
    m.handle_update(signal(true));
    finish(&mut m);
    m.handle_update(RibUpdate::PeerSlowState {
        peer: member(2),
        session_id: 1,
        slow: true,
    });
    m.handle_update(signal(false));
    let _joining = cold_founder(&mut m);
    finish(&mut m);
    assert_eq!(
        m.grouped_member_of(member(1)),
        m.grouped_member_of(member(3))
    );
}

#[test]
fn queued_rejoin_reuses_a_policy_founders_table() {
    let (mut m, _feeds) = fleet(3, 4097);
    isolated_with_policy(&mut m, Some(deny_default_prefix_chain()));
    m.handle_update(RibUpdate::PeerSlowState {
        peer: member(2),
        session_id: 1,
        slow: true,
    });
    m.handle_update(signal(false));
    m.first_group_build_min_routes = 1;
    let (tx, _joining) = mpsc::channel(32);
    let mut up = registration_with_sender(member(4), 1, tx);
    if let RibUpdate::PeerUp {
        sendable_families,
        export_policy,
        ..
    } = &mut up
    {
        *sendable_families = ipv4_sendable();
        *export_policy = Some(deny_default_prefix_chain());
    }
    m.handle_update(up);
    assert!(m.first_group_build.is_some());
    for _ in 0..32 {
        if m.slow_handoff.is_none() {
            break;
        }
        m.advance_slow_handoff();
    }
    assert!(
        !m.slow_handoff_runnable(),
        "recovery must not race a private build of the same policy"
    );
    for _ in 0..32 {
        if m.first_group_build.is_none() {
            break;
        }
        m.advance_first_group_build();
    }
    assert!(m.slow_handoff_runnable());
    assert_eq!(finish(&mut m), 4097);
    assert_eq!(
        m.grouped_member_of(member(1)),
        m.grouped_member_of(member(4))
    );
}

fn isolated_with_policy(m: &mut RibManager, export_policy: Option<PolicyChain>) {
    m.handle_update(signal(true));
    finish(m);
    let (reply, mut ack) = oneshot::channel();
    m.handle_update(RibUpdate::ReplacePeerExportPolicy {
        expected_registration: None,
        peer: member(1),
        export_policy,
        reply,
    });
    assert_eq!(ack.try_recv().unwrap(), Ok(()));
}

#[test]
fn queued_rejoin_gets_the_slot_when_a_conflicting_founder_cannot_catch_up() {
    use crate::manager::first_group_build::BEHIND_TURNS_BEFORE_SEAL;
    let (mut m, mut feeds) = fleet(3, 4097);
    isolated_with_policy(&mut m, None);
    m.handle_update(RibUpdate::PeerSlowState {
        peer: member(2),
        session_id: 1,
        slow: true,
    });
    m.handle_update(signal(false));
    let _joining = cold_founder(&mut m);
    finish(&mut m);
    assert!(m.grouped_member_of(member(1)).is_none());
    for turn in 0..BEHIND_TURNS_BEFORE_SEAL {
        let rows = (0..2049)
            .map(|n| make_route_with_lp(overlap_prefix(n), OVERLAP_SOURCE, 101 + u32::from(turn)))
            .collect();
        churn_fixture_source(&mut m, rows, vec![]);
        for feed in &mut feeds {
            drain(feed);
        }
        assert!(m.loc_rib.registration_scan_behind());
        m.advance_first_group_build();
    }
    // Only retirement remains. No further quiet period for discovery.
    assert_paced_fallbacks_where(
        &m.metrics,
        |job| job == "first_group_build",
        &[("first_group_build", "lag", 1.0)],
    );
    for _ in 0..32 {
        if m.slow_handoff_runnable() {
            break;
        }
        m.advance_first_group_build();
    }
    assert!(m.slow_handoff_runnable());
    // Primary intake can run between the last retirement page and the
    // queued rejoin. A fresh founder must not reset the wait budget.
    let (tx, _rx) = mpsc::channel(32);
    m.handle_update(crate::manager::tests::lifecycle::test_peer_up(
        member(5),
        1,
        tx,
    ));
    assert!(m.slow_handoff_runnable(), "a second founder took the slot");
    settle_fallback(&mut m);
    assert!(m.grouped_member_of(member(1)).is_some());
    assert_eq!(m.actual_unicast_advertised_count(member(1)), 4097);
}

#[test]
fn reserved_recovery_joins_at_publication_during_another_peers_copy() {
    let (mut m, _feeds) = fleet(3, 4097);
    isolated_with_policy(&mut m, None);
    let _joining = cold_founder(&mut m);
    m.handle_update(RibUpdate::PeerSlowState {
        peer: member(2),
        session_id: 1,
        slow: true,
    });
    assert!(m.slow_handoff.is_some());
    m.handle_update(signal(false));
    assert!(m.first_group_pending_writer().is_some());
    for _ in 0..64 {
        if m.first_group_pending_writer().is_none() {
            break;
        }
        m.advance_first_group_build();
    }
    assert!(m.first_group_pending_writer().is_none());
    assert!(m.grouped_member_of(member(1)).is_some());
}

#[test]
fn simultaneous_moves_share_one_slot_and_keep_only_live_intent() {
    let (mut m, mut writers) = fleet(5, 4097);
    drain(&mut writers[0]);
    m.handle_update(signal(true));
    m.advance_slow_handoff();
    for (index, slow) in [(2, true), (2, true), (3, true), (4, true), (3, false)] {
        m.handle_update(RibUpdate::PeerSlowState {
            peer: member(index),
            session_id: 1,
            slow,
        });
        assert!(m.grouped_member_of(member(index)).is_some());
    }
    m.handle_update(RibUpdate::PeerDown {
        peer: member(4),
        session_id: 1,
    });
    assert_eq!(finish(&mut m), 4097 * 2 - REGISTRATION_PAGE_SIZE);
    for i in [1, 2] {
        assert!(m.grouped_member_of(member(i)).is_none());
        assert_eq!(m.adj_ribs_out[&member(i)].len(), 4097);
    }
    assert!(m.grouped_member_of(member(3)).is_some());
    assert!(!m.slow_isolated_peers.contains(&member(4)));
    assert!(writers.iter().all(mpsc::Receiver::is_empty));
    assert_paced_fallbacks(&m.metrics, &[]);
}

#[test]
fn last_member_releases_the_failed_copy_before_resync() {
    let (mut m, mut writers) = fleet(2, 4097);
    drain(&mut writers[0]);
    m.handle_update(signal(true));
    for _ in 0..5 {
        m.advance_slow_handoff();
    }
    m.handle_update(RibUpdate::PeerDown {
        peer: member(2),
        session_id: 1,
    });
    let mut retired = 0;
    for _ in 0..32 {
        if m.slow_handoff.is_none() {
            break;
        }
        crate::manager::private_departure::take_retired_work();
        m.advance_slow_handoff();
        let page = crate::manager::private_departure::take_retired_work();
        assert!(page <= REGISTRATION_PAGE_SIZE);
        retired += page;
        assert!(
            m.grouped_member_of(member(1)).is_some(),
            "started resync with live scratch"
        );
    }
    assert!(retired >= 4097);
    settle_fallback(&mut m);
    assert!(m.grouped_member_of(member(1)).is_none());
    assert_eq!(m.adj_ribs_out[&member(1)].len(), 4097);
    assert!(writers[0].is_empty());
}

#[tokio::test(start_paused = true)]
async fn joining_client_gets_a_replay_page_before_another_clients_retirement_finishes() {
    use crate::manager::private_departure::take_retired_work;
    use std::future::Future;
    use std::task::{Context, Waker};
    let (mut m, _writers) = fleet(2, 8193);
    m.handle_update(signal(true));
    finish(&mut m);
    m.handle_update(signal(false));
    for _ in 0..10 {
        m.advance_slow_handoff();
    }
    assert!(m.grouped_member_of(member(1)).is_some());
    let (_tx, rx) = mpsc::channel(1);
    m.rx = rx;
    let mut joining = join(&mut m, 3, vec![]);
    // Count only progress made while the actor owns both jobs.
    drain(&mut joining);
    let mut actor = std::pin::pin!(m.run_actor());
    let mut replayed = false;
    for _ in 0..48 {
        take_retired_work();
        assert!(
            actor
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
        if take_retired_work() > 0 && replayed {
            return;
        }
        if let Ok(update) = joining.try_recv().map(delivered) {
            assert!(!update.announce.is_empty() && update.announce.len() < 8193);
            assert_eq!(update.end_of_rib, []);
            replayed = true;
        }
    }
    panic!("initial replay waited for the entire retirement");
}

#[test]
fn both_transfers_repair_changes_and_reused_slots_behind_the_cursor() {
    let (mut m, mut writers) = fleet(2, 4097);
    let peer = member(1);
    let gid = m.grouped_member_of(peer).unwrap();
    drain(&mut writers[0]);
    for (round, slow) in [true, false].into_iter().enumerate() {
        let table = &m.group_ribs[&gid].table;
        let gone = table.unicast_slot(0).unwrap().prefix;
        let Prefix::V4(changed) = table.unicast_slot(1).unwrap().prefix else {
            unreachable!()
        };
        let round = u32::try_from(round).unwrap();
        let new = overlap_prefix(9000 + round);
        let mut replacement = make_route_with_lp(changed, OVERLAP_SOURCE, 300 + round);
        replacement.next_hop = IpAddr::V4(Ipv4Addr::from(0xc000_0201 + round));
        m.handle_update(signal(slow));
        m.advance_slow_handoff();
        churn_fixture_source(&mut m, vec![], vec![gone]);
        churn_fixture_source(
            &mut m,
            vec![make_route_with_lp(new, OVERLAP_SOURCE, 100), replacement],
            vec![],
        );
        for writer in &mut writers {
            let update = writer.try_recv().map(delivered).unwrap();
            assert!(update.unicast_withdrawals().copied().eq([(gone, 0)]));
            assert_eq!(drain(writer), 2);
        }
        finish(&mut m);
        assert_eq!(m.grouped_member_of(peer), (!slow).then_some(gid));
        assert!(writers.iter().all(mpsc::Receiver::is_empty));
        let group = &m.group_ribs[&gid].table;
        let live = if slow { &m.adj_ribs_out[&peer] } else { group };
        assert_eq!(live.len(), 4097);
        assert!(live.get(&gone, 0).is_none());
        assert!(live.get(&Prefix::V4(new), 0).is_some());
        for route in group.iter() {
            let admitted = live.get(&route.prefix, 0).unwrap();
            assert_eq!(admitted.attributes, route.attributes);
            assert_eq!(admitted.next_hop, route.next_hop);
            assert_eq!(admitted.peer, route.peer);
        }
    }
}

/// During isolation and rejoin, compare both receivers with the source's
/// latest routes. A stale copy can look right until the next withdrawal.
#[test]
fn random_histories_of_slow_handoff_match_the_source() {
    use crate::manager::tests::orr_and_held_first_table::{PageSizeGuard, Rng, setting};
    use std::collections::BTreeMap;

    let _pages = PageSizeGuard::set(3, 12);
    for seed in 0..setting("SLOW_HANDOFF_HISTORIES", 32) {
        let (mut m, mut writers) = fleet(2, 24);
        assert_eq!(drain(&mut writers[0]), 24);
        let mut expected: BTreeMap<_, _> = (0..24)
            .map(|n| (Prefix::V4(overlap_prefix(n)), 100))
            .collect();
        let mut held = [expected.clone(), expected.clone()];
        let mut rng = Rng::new(seed);
        for slow in [true, false] {
            m.handle_update(signal(slow));
            m.advance_slow_handoff();
            assert!(m.slow_handoff_runnable(), "seed {seed}");
            for turn in 0..10 {
                let key = overlap_prefix(u32::try_from(rng.next(30)).unwrap());
                if turn == 9 || rng.next(3) == 0 {
                    expected.remove(&Prefix::V4(key));
                    churn_fixture_source(&mut m, vec![], vec![Prefix::V4(key)]);
                } else {
                    let pref = 100 + u32::try_from(rng.next(50)).unwrap();
                    expected.insert(Prefix::V4(key), pref);
                    let row = make_route_with_lp(key, OVERLAP_SOURCE, pref);
                    churn_fixture_source(&mut m, vec![row], vec![]);
                }
                if turn == 8 {
                    finish(&mut m);
                } else if turn < 8 && rng.next(2) == 0 {
                    m.advance_slow_handoff();
                }
            }
            assert_eq!(
                m.grouped_member_of(member(1)).is_none(),
                slow,
                "seed {seed}"
            );
            for (i, (rx, view)) in writers.iter_mut().zip(&mut held).enumerate() {
                while let Ok(update) = rx.try_recv().map(delivered) {
                    for (key, _) in update.unicast_withdrawals() {
                        view.remove(key);
                    }
                    for row in update.announce.iter() {
                        view.insert(row.prefix, row.local_pref());
                    }
                }
                assert_eq!(*view, expected, "seed {seed} slow={slow} client {i}");
            }
        }
    }
}

// A fallback still owes the original move. It can run the ordinary resync,
// but must never start a second round of discovery.
fn settle_fallback(m: &mut RibManager) {
    for _ in 0..32 {
        if !m.slow_handoff_runnable() {
            return;
        }
        m.advance_slow_handoff();
    }
    panic!("handoff didn't settle after fallback");
}

#[test]
fn reload_after_page_one_cannot_publish_the_previous_policy() {
    let (mut m, mut writers) = fleet(2, 2049);
    drain(&mut writers[0]);
    m.handle_update(signal(true));
    m.advance_slow_handoff();
    let peer = member(1);
    let denied = overlap_prefix(20);
    let (reply, mut response) = oneshot::channel();
    m.handle_update(RibUpdate::ReplacePeerExportPolicy {
        expected_registration: None,
        peer,
        export_policy: Some(deny_chain(denied)),
        reply,
    });
    assert_eq!(response.try_recv().unwrap(), Ok(()));
    settle_fallback(&mut m);
    assert!(m.grouped_member_of(peer).is_none());
    assert_eq!(m.adj_ribs_out[&peer].len(), 2048);
    assert!(m.adj_ribs_out[&peer].get(&Prefix::V4(denied), 0).is_none());
    assert_eq!(
        drain_unicast_withdrawals(&mut writers[0]),
        [(Prefix::V4(denied), 0)]
    );
    assert!(writers[1].is_empty());
}

#[test]
fn overflow_uses_the_latest_table_once() {
    let (mut m, mut writers) = fleet(2, 2049);
    drain(&mut writers[0]);
    m.handle_update(signal(true));
    m.advance_slow_handoff();
    let additional = u32::try_from(crate::loc_rib::REGISTRATION_REPAIR_LIMIT + 1).unwrap();
    let rows = (0..additional)
        .map(|n| make_route_with_lp(overlap_prefix(8192 + n), OVERLAP_SOURCE, 100))
        .collect();
    churn_fixture_source(&mut m, rows, vec![]);
    for rx in &mut writers {
        assert_eq!(drain(rx), additional as usize);
    }
    settle_fallback(&mut m);
    assert_paced_fallbacks(&m.metrics, &[("grouped_resync", "scan_repair_limit", 1.0)]);
    assert!(m.grouped_member_of(member(1)).is_none());
    assert_eq!(m.adj_ribs_out[&member(1)].len(), 2049 + additional as usize);
    assert!(writers.iter().all(mpsc::Receiver::is_empty));
}

#[test]
fn a_private_only_key_still_gets_withdrawn_on_rejoin() {
    let (mut m, mut writers) = fleet(2, 4097);
    let peer = member(1);
    drain(&mut writers[0]);
    m.handle_update(signal(true));
    finish(&mut m);
    let extra = overlap_prefix(16_000);
    m.adj_ribs_out
        .get_mut(&peer)
        .unwrap()
        .insert(make_route_with_lp(extra, OVERLAP_SOURCE, 100));
    m.handle_update(signal(false));
    settle_fallback(&mut m);
    assert_eq!(m.grouped_member_of(peer), m.grouped_member_of(member(2)));
    assert_eq!(
        drain_unicast_withdrawals(&mut writers[0]),
        [(Prefix::V4(extra), 0)]
    );
    assert!(writers[1].is_empty());
    assert_paced_fallbacks(
        &m.metrics,
        &[("grouped_resync", "change_outside_scan", 1.0)],
    );
}

#[test]
fn refusal_during_copy_does_not_publish_an_unsent_row() {
    let (mut m, mut feeds) = fleet(2, 2049);
    drain(&mut feeds[0]);
    m.handle_update(signal(true));
    m.advance_slow_handoff();
    let tx = m.outbound_peers[&member(1)].clone();
    let permits = tx.try_reserve_many(tx.max_capacity()).unwrap();
    let key = overlap_prefix(8192);
    churn_fixture_source(
        &mut m,
        vec![make_route_with_lp(key, OVERLAP_SOURCE, 100)],
        vec![],
    );
    assert_eq!(drain(&mut feeds[1]), 1);
    assert!(feeds[0].is_empty());
    drop(permits);
    settle_fallback(&mut m);
    assert!(m.grouped_member_of(member(1)).is_none());
    let updates = std::iter::from_fn(|| feeds[0].try_recv().map(delivered).ok());
    assert_eq!(
        updates
            .map(|u| u
                .announce
                .iter()
                .filter(|r| r.prefix == Prefix::V4(key))
                .count())
            .sum::<usize>(),
        1
    );
}

#[tokio::test(start_paused = true)]
async fn a_live_update_and_neighbor_snapshot_finish_before_each_switch() {
    use crate::manager::tests::lifecycle::test_routes_received;
    use std::future::Future;
    use std::task::{Context, Waker};
    for slow in [true, false] {
        let (mut m, mut feeds) = fleet(2, 8193);
        drain(&mut feeds[0]);
        if !slow {
            m.handle_update(signal(true));
            finish(&mut m);
        }
        let peer = member(1);
        let before = m.peer_outbound_state(peer).update_group;
        let (tx, rx) = mpsc::channel(1);
        let (queries, summary) = mpsc::channel(1);
        m.rx = rx;
        m = m.with_summary_queries(summary);
        m.handle_update(signal(slow));
        m.advance_slow_handoff();
        let witness = make_route_with_lp(overlap_prefix(10000), OVERLAP_SOURCE, 100);
        tx.try_send(test_routes_received(peer_v4(OVERLAP_SOURCE), vec![witness]))
            .unwrap();
        let mut actor = Box::pin(m.run_actor());
        let mut step = || {
            assert!(
                actor
                    .as_mut()
                    .poll(&mut Context::from_waker(Waker::noop()))
                    .is_pending()
            );
        };
        for _ in 0..5 {
            step();
            if !feeds[1].is_empty() {
                break;
            }
        }
        for rx in &mut feeds {
            let answer = rx.try_recv().map(delivered).unwrap();
            assert_eq!(answer.announce[0].prefix, Prefix::V4(overlap_prefix(10000)));
        }
        let (reply, mut response) = oneshot::channel();
        queries
            .try_send(crate::RibSummaryQuery::NeighborRibSnapshots {
                peers: vec![peer],
                comparison: None,
                include_retained: crate::RetainedRows::None,
                reply,
            })
            .unwrap();
        step();
        let view = response.try_recv().unwrap();
        assert_eq!(view.snapshots[0].advertised_count, 8194);
        assert_eq!(view.snapshots[0].outbound.update_group, before);
    }
}

#[test]
fn reversal_and_teardown_discard_partial_tables_without_switching() {
    for down in [false, true] {
        let (mut m, mut writers) = fleet(2, 4097);
        let peer = member(1);
        let gid = m.grouped_member_of(peer).unwrap();
        drain(&mut writers[0]);
        m.handle_update(signal(true));
        m.advance_slow_handoff();
        m.advance_slow_handoff();
        m.handle_update(signal(true));
        m.handle_update(if down {
            RibUpdate::PeerDown {
                peer,
                session_id: 1,
            }
        } else {
            signal(false)
        });
        assert_eq!(finish(&mut m), 0);
        assert!(!m.slow_isolated_peers.contains(&peer));
        assert_eq!(m.grouped_member_of(peer), (!down).then_some(gid));
        assert!(m.group_ribs[&gid].table.handoff.is_none());
        assert!(writers.iter().all(mpsc::Receiver::is_empty));
    }
}

/// A copy for a slow member that changes faster than it is repaired gives up
/// and resyncs the member once.
#[test]
fn a_slow_handoff_with_too_many_repairs_falls_back_to_a_resync() {
    const ROWS: u32 = 1_025;
    let (mut m, _writers) = fleet(2, ROWS);
    let peer = member(1);
    let gid = m.grouped_member_of(peer).unwrap();
    m.handle_update(signal(true));
    m.advance_slow_handoff();
    m.advance_slow_handoff();
    let page = u32::try_from(crate::loc_rib::registration_page_rows()).unwrap();
    for round in 0..5 {
        let table = &mut m.group_ribs.get_mut(&gid).unwrap().table;
        let scan = table.handoff.as_mut().unwrap();
        for index in 0..page {
            let changed = overlap_prefix(40_000 + round * page + index);
            scan.record(Prefix::V4(changed), None);
        }
        m.advance_slow_handoff();
    }
    settle_fallback(&mut m);
    assert_paced_fallbacks(&m.metrics, &[("grouped_resync", "scan_repair_limit", 1.0)]);
    assert_eq!(m.grouped_member_of(peer), None);
    assert_eq!(m.adj_ribs_out[&peer].len(), ROWS as usize);
}

/// A recovered member whose group vanished while it rejoined is resynced and
/// not left isolated.
#[test]
fn a_rejoin_whose_group_vanished_falls_back_to_a_resync() {
    let (mut m, _writers) = fleet(2, 4_097);
    let peer = member(1);
    let gid = m.grouped_member_of(peer).unwrap();
    m.handle_update(signal(true));
    finish(&mut m);
    m.handle_update(signal(false));
    m.advance_slow_handoff();
    assert!(m.slow_handoff.is_some());
    m.handle_update(RibUpdate::PeerDown {
        peer: member(2),
        session_id: 1,
    });
    assert!(!m.group_ribs.contains_key(&gid));
    settle_fallback(&mut m);
    assert_paced_fallbacks(&m.metrics, &[("grouped_resync", "group_changed", 1.0)]);
    assert!(m.adj_ribs_out[&peer].handoff.is_none());
    assert!(!m.slow_isolated_peers.contains(&peer));
    assert!(!m.slow_handoff_runnable());
}
