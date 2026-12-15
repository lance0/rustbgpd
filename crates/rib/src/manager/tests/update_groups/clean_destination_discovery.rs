//! Discovery counts physical Loc-RIB probes, including empty buckets.
use super::*;
use crate::loc_rib::{REGISTRATION_PAGE_SIZE, REGISTRATION_VISITS};
use commit_source_retirement::{RS_ASN, commit_fenced, drain_retirement, one_prefix_chain};

fn visits() -> usize {
    let (buckets, repairs) = REGISTRATION_VISITS.get();
    buckets + repairs
}

fn seed(
    manager: &mut RibManager,
    receivers: &mut [mpsc::Receiver<OutboundRouteUpdate>],
    rows: u32,
) {
    for first in (1..rows).step_by(128) {
        let routes = (first..(first + 128).min(rows))
            .map(|i| make_route_with_lp(overlap_prefix(i), OVERLAP_SOURCE, 100))
            .collect();
        churn_fixture_source(manager, routes, vec![]);
        for rx in &mut *receivers {
            while rx.try_recv().map(delivered).is_ok() {}
        }
    }
    assert_eq!(manager.loc_rib.len(), rows as usize);
}

fn counted_turn(turn: impl FnOnce(), max: &mut usize) {
    let before = visits();
    turn();
    let delta = visits() - before;
    *max = (*max).max(delta);
    assert!(delta <= REGISTRATION_PAGE_SIZE, "{delta} physical probes");
}

fn expect_marker(feeds: &mut [mpsc::Receiver<OutboundRouteUpdate>], tag: u32) {
    for rx in feeds {
        let update = rx.try_recv().map(delivered).unwrap();
        assert!(update.unicast_withdrawals().next().is_none());
        assert_eq!(update.announce.len(), 1);
        assert_eq!(update.announce[0].prefix, Prefix::V4(fixture_prefix(0)));
        assert_eq!(update.announce[0].communities(), [tag]);
        assert!(rx.try_recv().is_err());
    }
}

#[test]
fn cold_discovery_is_paged_on_prepare_and_fenced_rollback() {
    let old = one_prefix_chain(0xFDE8_2101);
    let next = one_prefix_chain(0xFDE8_2102);
    for members in [8, 32] {
        for rows in [2048, 4096] {
            let (mut manager, peers, mut feeds) =
                direct_clean_transition_fixture(&old, members, 1, None, Some(RS_ASN));
            seed(&mut manager, &mut feeds, rows);
            manager.flush_poll_budget = Duration::MAX;
            let (reply, mut response) = oneshot::channel();
            let before = visits();
            manager.begin_destination_prestage(peers[0], Some(&next), reply);
            let prestage = manager.pending_destination_prestage.as_ref().unwrap();
            let buffered = prestage.buffered_prefixes();
            assert_eq!(buffered, 0, "prefixes copied during Prepare admission");
            assert_eq!(visits(), before);
            let destination = prestage.destination;
            assert!(manager.group_ribs[&destination].table.is_empty());

            let mut prepare_max = 0;
            while manager.pending_destination_prestage.is_some() {
                counted_turn(|| manager.advance_destination_prestage(), &mut prepare_max);
            }
            assert_eq!(
                response.try_recv().unwrap(),
                Ok(crate::update::DestinationPreparation::Staged)
            );
            assert!(visits() - before >= rows as usize);
            assert_eq!(manager.group_ribs[&destination].table.len(), rows as usize);

            let before = visits();
            commit_fenced(&mut manager, &peers, &next);
            assert_eq!(
                visits(),
                before,
                "maintained destination needs no discovery"
            );
            expect_marker(&mut feeds, 0xFDE8_2102);
            drain_retirement(&mut manager);
            let mut rollback = start_clean_transition(&mut manager, &peers, &old);
            let mut fenced_max = 0;
            while manager.pending_clean_policy_transition.is_some() {
                counted_turn(
                    || {
                        assert_ne!(step_parked_transition(&mut manager).1, "fallback");
                    },
                    &mut fenced_max,
                );
            }
            assert_eq!(
                rollback.try_recv().unwrap().unwrap(),
                crate::update::ExportPolicyCohortOutcome::Committed
            );
            assert!(visits() - before >= rows as usize);
            assert_eq!(
                (prepare_max, fenced_max),
                (REGISTRATION_PAGE_SIZE, REGISTRATION_PAGE_SIZE)
            );
            eprintln!(
                "members={members} rows={rows} Prepare admission keys={buffered} max physical probes prepare={prepare_max} fenced={fenced_max}"
            );
            expect_marker(&mut feeds, 0xFDE8_2101);
        }
    }
}

/// A page is a cooperative yield, not a fresh grant of the whole primary
/// work budget. Preserve the read seam and the physical probe bound.
#[tokio::test(start_paused = true)]
async fn cold_prestage_keeps_its_unspent_turn_across_discovery_pages() {
    use crate::manager::tests::lifecycle::test_routes_received;
    use std::future::Future;
    use std::task::{Context, Waker};

    for members in [8, 32] {
        let (mut manager, peers, mut feeds) = direct_clean_transition_manager(members, 1, None);
        seed(&mut manager, &mut feeds, 4096);
        manager.flush_poll_budget = Duration::MAX;
        let (tx, rx) = mpsc::channel(1);
        let (queries, query_rx) = mpsc::channel(1);
        manager.rx = rx;
        manager.query_rx = query_rx;
        let (reply, mut prepared) = oneshot::channel();
        manager.begin_destination_prestage(peers[0], Some(&community_chain(0xFDE8_2102)), reply);
        let mut actor = Box::pin(manager.run_actor());
        let mut step = || {
            let before = visits();
            assert!(
                actor
                    .as_mut()
                    .poll(&mut Context::from_waker(Waker::noop()))
                    .is_pending()
            );
            visits() - before
        };
        assert_eq!(step(), REGISTRATION_PAGE_SIZE);

        let fresh = make_route_with_lp(overlap_prefix(5000), OVERLAP_SOURCE, 100);
        tx.try_send(test_routes_received(peer_v4(OVERLAP_SOURCE), vec![fresh]))
            .unwrap();
        let (reply, mut count) = oneshot::channel();
        queries
            .try_send(RibUpdate::QueryLocRibCount { reply })
            .unwrap();
        let next_page = step();
        assert_eq!(
            count.try_recv().unwrap(),
            4096,
            "read before the queued UPDATE"
        );
        assert_eq!(
            tx.capacity(),
            0,
            "primary work took the next discovery page"
        );

        assert_eq!(next_page, REGISTRATION_PAGE_SIZE, "members={members}");
        for _ in 0..64 {
            if tx.capacity() == 1 && !prepared.is_empty() {
                break;
            }
            assert!(step() <= REGISTRATION_PAGE_SIZE);
        }
        assert_eq!(
            prepared.try_recv().unwrap(),
            Ok(crate::update::DestinationPreparation::Staged)
        );
        assert_eq!(tx.capacity(), 1);
        for feed in &mut feeds {
            let update = feed.try_recv().map(delivered).unwrap();
            assert_eq!(update.announce[0].prefix, Prefix::V4(overlap_prefix(5000)));
        }
    }
}

#[tokio::test(start_paused = true)]
async fn discovery_deadline_does_not_restart_at_each_yield() {
    use crate::manager::tests::lifecycle::test_routes_received;
    use std::future::Future;
    use std::task::{Context, Waker};

    let (mut manager, peers, mut feeds) = direct_clean_transition_manager(8, 1, None);
    seed(&mut manager, &mut feeds, 4096);
    manager.flush_poll_budget = Duration::from_secs(1);
    let (tx, rx) = mpsc::channel(1);
    manager.rx = rx;
    let (reply, mut prepared) = oneshot::channel();
    manager.begin_destination_prestage(peers[0], Some(&community_chain(0xFDE8_2102)), reply);
    let mut actor = Box::pin(manager.run_actor());
    let mut step = || {
        assert!(
            actor
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
    };
    step();
    let routes = (5000..6025)
        .map(|i| make_route_with_lp(overlap_prefix(i), OVERLAP_SOURCE, 100))
        .collect();
    tx.try_send(test_routes_received(peer_v4(OVERLAP_SOURCE), routes))
        .unwrap();
    for _ in 0..2 {
        tokio::time::advance(Duration::from_millis(300)).await;
        let before = visits();
        step();
        assert_eq!(visits() - before, REGISTRATION_PAGE_SIZE);
        assert_eq!(tx.capacity(), 0);
    }

    // The UPDATE wins at the original deadline, not one second after
    // the latest yield. Both chunks must precede the next scan page.
    tokio::time::advance(Duration::from_millis(400)).await;
    let before = visits();
    for _ in 0..8 {
        step();
        if visits() > before {
            break;
        }
    }
    assert_eq!(visits() - before, REGISTRATION_PAGE_SIZE);
    assert_eq!(tx.capacity(), 1);
    for rx in &mut feeds {
        let mut received = 0;
        while let Ok(update) = rx.try_recv().map(delivered) {
            received += update.announce.len();
        }
        assert_eq!(received, 1025);
    }
    for _ in 0..64 {
        if !prepared.is_empty() {
            break;
        }
        step();
    }
    assert_eq!(
        prepared.try_recv().unwrap(),
        Ok(crate::update::DestinationPreparation::Staged)
    );
}

/// Force a service cut after every inventory and probe chunk. Each short
/// return must serve a read, not give primary work another full turn.
#[tokio::test(start_paused = true)]
async fn service_cuts_share_one_inventory_and_probe_allowance() {
    use crate::manager::tests::lifecycle::test_routes_received;
    use std::future::Future;
    use std::task::{Context, Waker};

    const ROWS: usize = 8;
    // Leave reads outstanding even if a regression also serves extra reads
    // between a queued UPDATE and its route chunk.
    const READS: usize = 128;
    let mut waves = Vec::new();
    for members in [8, 32] {
        let (mut manager, peers, _feeds) = direct_clean_transition_manager(members, ROWS, None);
        let (tx, rx) = mpsc::channel(1);
        let (queries, query_rx) = mpsc::channel(READS);
        manager.rx = rx;
        manager.query_rx = query_rx;
        manager.flush_poll_budget = Duration::from_secs(1);
        let (reply, mut prepared) = oneshot::channel();
        manager.begin_destination_prestage(peers[0], Some(&community_chain(0xFDE8_2102)), reply);
        // Interrupt discovery after one row so the first actor poll
        // finishes the page and yields before retiring the memo.
        manager.service_deadline = Some(tokio::time::Instant::now());
        manager.advance_destination_prestage();
        let mut actor = Box::pin(manager.run_actor());
        let mut step = || {
            assert!(
                actor
                    .as_mut()
                    .poll(&mut Context::from_waker(Waker::noop()))
                    .is_pending()
            );
        };
        step();
        tokio::time::advance(crate::manager::FLUSH_POLL_BUDGET).await;
        // Outstanding reads keep the service deadline due. The actor
        // serves one per poll and returns after one chunk of staging.
        let mut reads = (0..READS)
            .map(|_| {
                let (reply, read) = oneshot::channel();
                queries
                    .try_send(RibUpdate::QueryLocRibCount { reply })
                    .unwrap();
                read
            })
            .collect::<Vec<_>>()
            .into_iter();
        step(); // Start inventory.
        assert_eq!(reads.next().unwrap().try_recv().unwrap(), ROWS);
        let enqueue = || {
            let route = make_route_with_lp(overlap_prefix(5000), OVERLAP_SOURCE, 100);
            tx.try_send(test_routes_received(peer_v4(OVERLAP_SOURCE), vec![route]))
                .unwrap();
        };
        enqueue();
        let mut short = 0;
        let mut admitted = 0;
        for mut read in reads.by_ref().take(2 * ROWS - 1) {
            tokio::time::advance(Duration::from_millis(50)).await;
            step();
            read.try_recv().unwrap();
            assert!(
                prepared.is_empty(),
                "K={members} cuts={short} admissions={admitted}"
            );
            short += 1;
            if tx.capacity() == 1 {
                admitted += 1;
                enqueue();
            }
        }
        waves.push((short, admitted));
        // The original deadline expires before the final probe chunk,
        // not a second after the latest read or the start of probing.
        tokio::time::advance(Duration::from_millis(250)).await;
        step();
        assert_eq!(tx.capacity(), 1);
        for _ in 0..4 {
            if !prepared.is_empty() {
                break;
            }
            step();
        }
        assert_eq!(
            prepared.try_recv().unwrap(),
            Ok(crate::update::DestinationPreparation::Staged)
        );
    }
    assert_eq!(waves, [(2 * ROWS - 1, 0); 2]);
}

/// Even if service catches up, the time between admission and the first
/// stride still belongs to the original slice.
#[tokio::test(start_paused = true)]
async fn resumed_inventory_charges_time_after_admission() {
    let (mut manager, peers, _feeds) = direct_clean_transition_manager(8, 8, None);
    let next = community_chain(0xFDE8_2102);
    commit_fenced(&mut manager, &peers[..2], &next);
    manager.flush_poll_budget = Duration::from_secs(60);
    let (reply, mut prepared) = oneshot::channel();
    manager.begin_destination_prestage(peers[2], Some(&next), reply);
    manager.service_deadline = Some(tokio::time::Instant::now());
    manager.advance_destination_prestage();
    manager.service_deadline = None;
    assert!(manager.continue_prestage_slice());

    tokio::time::advance(manager.flush_poll_budget).await;
    manager.advance_destination_prestage();
    assert!(prepared.is_empty(), "resumed with a fresh budget");
    assert_eq!(
        manager.prestaged_inventory.as_ref().unwrap().announce.len(),
        2,
        "only one indivisible stride beyond the original deadline"
    );
    assert!(!manager.continue_prestage_slice());
    manager.advance_destination_prestage();
    assert_eq!(
        prepared.try_recv().unwrap(),
        Ok(crate::update::DestinationPreparation::Staged)
    );
}

#[tokio::test(start_paused = true)]
async fn retired_inventory_does_not_take_another_turn_ahead_of_an_update() {
    use crate::manager::tests::lifecycle::test_routes_received;
    use std::future::Future;
    use std::task::{Context, Waker};

    for abandon in [true, false] {
        let (mut manager, peers, _feeds) = direct_clean_transition_manager(8, 8, None);
        let next = community_chain(0xFDE8_2102);
        commit_fenced(&mut manager, &peers[..2], &next);
        let destination = manager.grouped_member_of(peers[0]).unwrap();
        let (tx, rx) = mpsc::channel(1);
        manager.rx = rx;
        manager.flush_poll_budget = Duration::from_secs(1);
        let (reply, prepared) = oneshot::channel();
        manager.begin_destination_prestage(peers[2], Some(&next), reply);
        manager.service_deadline = Some(tokio::time::Instant::now());
        manager.advance_destination_prestage();
        assert_eq!(
            manager.prestaged_inventory.as_ref().unwrap().announce.len(),
            1
        );
        if abandon {
            drop(prepared);
        } else {
            // The two last incumbents leave the borrowed table during
            // service. Its partial inventory now needs retirement.
            for &peer in &peers[..2] {
                manager.handle_peer_slow_state(peer, true);
            }
            assert!(!manager.group_ribs.contains_key(&destination));
            assert!(prepared.is_empty());
        }
        let route = make_route_with_lp(overlap_prefix(5000), OVERLAP_SOURCE, 100);
        tx.try_send(test_routes_received(peer_v4(OVERLAP_SOURCE), vec![route]))
            .unwrap();
        let mut actor = Box::pin(manager.run_actor());
        assert!(
            actor
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
        assert_eq!(
            tx.capacity(),
            1,
            "cleanup preempted the UPDATE: abandon={abandon}"
        );
    }
}

/// Compare everything either writer emitted in this phase, including path IDs,
/// source exclusions, next-hop overrides and withdrawals. Packet grouping is free.
fn compare_exports(
    feeds: &mut [mpsc::Receiver<OutboundRouteUpdate>],
    controls: &mut [mpsc::Receiver<OutboundRouteUpdate>],
    announcements: usize,
    withdrawals: usize,
) {
    let drain = |rx: &mut mpsc::Receiver<OutboundRouteUpdate>| {
        let mut announced = BTreeMap::new();
        let mut withdrawn = BTreeSet::new();
        while let Ok(update) = rx.try_recv().map(delivered) {
            assert!(update.end_of_rib.is_empty() && update.refresh_markers.is_empty());
            for key in update.unicast_withdrawals() {
                assert!(withdrawn.insert(*key));
            }
            for (i, row) in update.announce.iter().enumerate() {
                if update.announce_source_exclusion != Some(row.peer) {
                    let action = update.next_hop_override.get(i).cloned().flatten();
                    assert!(
                        announced
                            .insert((row.prefix, row.path_id), (row.clone(), action))
                            .is_none()
                    );
                }
            }
        }
        (announced, withdrawn)
    };
    for (actual, expected) in feeds.iter_mut().zip(controls) {
        let (rows, withdrawn) = drain(actual);
        let (control, removed) = drain(expected);
        assert_eq!(rows.len(), announcements);
        assert_eq!(withdrawn.len(), withdrawals);
        assert_eq!(rows.len(), control.len());
        assert_eq!(withdrawn, removed);
        for (key, (row, action)) in rows {
            let (other, control_action) = &control[&key];
            assert!(
                crate::manager::helpers::routes_equal(&row, other),
                "{key:?}"
            );
            assert_eq!(row.peer_router_id, other.peer_router_id);
            assert_eq!(row.origin_type, other.origin_type);
            assert_eq!(action.as_ref(), control_action.as_ref());
        }
    }
}

#[test]
fn edits_behind_discovery_match_synchronous_exports_forward_and_back() {
    const ROWS: u32 = 2048;
    let old = community_chain(0xFDE8_2101);
    let next = community_chain(0xFDE8_2102);
    let (mut manager, peers, mut feeds) =
        direct_clean_transition_manager_with_policy(&old, 2, 1, None);
    let (mut control, members, mut controls) =
        direct_clean_transition_manager_with_policy(&old, 2, 1, None);
    seed(&mut manager, &mut feeds, ROWS);
    seed(&mut control, &mut controls, ROWS);
    manager.flush_poll_budget = Duration::MAX;
    let (reply, mut response) = oneshot::channel();
    manager.begin_destination_prestage(peers[0], Some(&next), reply);
    manager.advance_destination_prestage();
    let gid = manager
        .pending_destination_prestage
        .as_ref()
        .unwrap()
        .destination;
    let (replaced, withdrawn) = {
        let mut staged = manager.group_ribs[&gid].table.iter().map(|r| r.prefix);
        let Prefix::V4(replaced) = staged.next().unwrap() else {
            unreachable!()
        };
        (replaced, staged.next().unwrap())
    };
    let fresh = (ROWS..ROWS * 16)
        .map(overlap_prefix)
        .find(|prefix| manager.loc_rib.behind_discovery_cursor(Prefix::V4(*prefix)))
        .unwrap();
    for actor in [&mut manager, &mut control] {
        churn_fixture_source(
            actor,
            vec![
                make_route_with_lp(replaced, OVERLAP_SOURCE, 211),
                make_route_with_lp(fresh, OVERLAP_SOURCE, 312),
            ],
            vec![withdrawn],
        );
    }
    assert!(manager.loc_rib.behind_discovery_cursor(Prefix::V4(fresh)));
    assert_eq!(
        manager.group_ribs[&gid]
            .table
            .get(&Prefix::V4(fresh), 0)
            .unwrap()
            .local_pref(),
        312
    );
    compare_exports(&mut feeds, &mut controls, 2, 1);
    assert_eq!(
        manager.group_ribs[&gid]
            .table
            .get(&Prefix::V4(replaced), 0)
            .unwrap()
            .local_pref(),
        211
    );
    assert!(manager.group_ribs[&gid].table.get(&withdrawn, 0).is_none());
    while manager.pending_destination_prestage.is_some() {
        manager.advance_destination_prestage();
    }
    assert_eq!(
        response.try_recv().unwrap(),
        Ok(crate::update::DestinationPreparation::Staged)
    );
    for policy in [&next, &old] {
        commit_fenced(&mut manager, &peers, policy);
        control
            .apply_export_policy_replacements_synchronously(batch_replacements(&members, policy))
            .unwrap();
        compare_exports(&mut feeds, &mut controls, ROWS as usize, 0);
        let gid = manager.grouped_member_of(peers[0]).unwrap();
        assert_eq!(manager.group_ribs[&gid].members.len(), peers.len());
        for &peer in &peers {
            assert_eq!(manager.grouped_member_of(peer), Some(gid));
        }
        drain_retirement(&mut manager);
    }
}

#[test]
fn cancelled_or_superseded_discovery_releases_only_its_destination() {
    let old = community_chain(0xFDE8_2101);
    let abandoned = community_chain(0xFDE8_2102);
    let next = community_chain(0xFDE8_2103);
    for cancel in [true, false] {
        let (mut manager, peers, mut feeds) =
            direct_clean_transition_manager_with_policy(&old, 2, 32, None);
        let (mut control, members, mut controls) =
            direct_clean_transition_manager_with_policy(&old, 2, 32, None);
        let (reply, response) = oneshot::channel();
        manager.begin_destination_prestage(peers[0], Some(&abandoned), reply);
        let partial = manager
            .pending_destination_prestage
            .as_ref()
            .unwrap()
            .destination;
        manager.advance_destination_prestage();
        assert_eq!(manager.group_ribs[&partial].table.len(), 1);
        if cancel {
            drop(response);
            manager.advance_destination_prestage();
            assert!(manager.optional_destination_retirement_active());
            drain_retirement(&mut manager);
        }
        commit_fenced(&mut manager, &peers, &next);
        control
            .apply_export_policy_replacements_synchronously(batch_replacements(&members, &next))
            .unwrap();
        compare_exports(&mut feeds, &mut controls, 32, 0);
        assert!(!manager.group_ribs.contains_key(&partial));
        let gid = manager.grouped_member_of(peers[0]).unwrap();
        assert_eq!(manager.group_ribs[&gid].members.len(), peers.len());
        assert_eq!(manager.group_ribs[&gid].table.len(), 32);
    }
}

#[test]
fn exhausted_rewind_budget_hands_off_to_paged_retirement_and_fenced_discovery() {
    use crate::manager::first_group_build::BEHIND_TURNS_BEFORE_SEAL;

    let old = one_prefix_chain(0xFDE8_2101);
    let next = one_prefix_chain(0xFDE8_2102);
    let (mut manager, peers, mut feeds) =
        direct_clean_transition_fixture(&old, 2, 1, None, Some(RS_ASN));
    seed(&mut manager, &mut feeds, 4096);
    manager.flush_poll_budget = Duration::MAX;
    let (reply, mut response) = oneshot::channel();
    manager.begin_destination_prestage(peers[0], Some(&next), reply);
    let gid = manager
        .pending_destination_prestage
        .as_ref()
        .unwrap()
        .destination;
    manager
        .loc_rib
        .set_policy_discovery_rewinds(gid, BEHIND_TURNS_BEFORE_SEAL - 1);
    while manager.group_ribs[&gid].table.len() <= REGISTRATION_PAGE_SIZE {
        manager.advance_destination_prestage();
        assert!(manager.pending_destination_prestage.is_some());
    }
    manager
        .loc_rib
        .set_policy_discovery_rewinds(gid, BEHIND_TURNS_BEFORE_SEAL);
    manager.advance_destination_prestage();
    assert!(
        response
            .try_recv()
            .unwrap()
            .unwrap_err()
            .contains("displaced")
    );
    crate::manager::tests::assert_paced_fallbacks(
        &manager.metrics,
        &[("destination_prestage", "lag", 1.0)],
    );
    assert!(manager.pending_destination_prestage.is_none());
    assert!(!manager.group_ribs.contains_key(&gid));
    assert_eq!(
        manager.advance_optional_destination_retirement(),
        REGISTRATION_PAGE_SIZE
    );
    assert!(manager.optional_destination_retirement_active());
    drain_retirement(&mut manager);
    commit_fenced(&mut manager, &peers, &next);
    expect_marker(&mut feeds, 0xFDE8_2102);
}

/// Retags one prefix, and changes only the next hop of `hops`.
fn next_hop_edit(hops: [Ipv4Prefix; 2]) -> PolicyChain {
    let mut entries: Vec<_> = hops
        .map(|prefix| {
            let mut entry = deny_statement(prefix);
            entry.action = PolicyAction::Permit;
            entry.modifications.set_next_hop = Some(rustbgpd_policy::NextHopAction::Self_);
            entry
        })
        .into();
    entries.extend(
        one_prefix_chain(0xFDE8_2102).policies[0]
            .entries
            .iter()
            .cloned(),
    );
    PolicyChain::new(vec![Policy {
        entries,
        default_action: PolicyAction::Permit,
    }])
}

fn assert_stopped_row_recheck(rows: usize, clear: bool, add: bool) {
    let old = one_prefix_chain(0xFDE8_2101);
    let [stopped, joined] = [5000, 5001].map(overlap_prefix);
    let next = next_hop_edit([stopped, joined]);
    let fenced_rows = || {
        crate::manager::slice_timing::checkpoints()
            .get("shared_inventory")
            .copied()
            .unwrap_or(0)
    };
    let case = format!("rows={rows} clear={clear} add={add}");
    let fixture = || {
        let (mut manager, peers, mut feeds) =
            direct_clean_transition_manager_with_policy(&old, 8, 1, None);
        seed(&mut manager, &mut feeds, u32::try_from(rows).unwrap() - 1);
        churn_fixture_source(
            &mut manager,
            vec![make_route_with_lp(stopped, OVERLAP_SOURCE, 100)],
            vec![],
        );
        for feed in &mut feeds {
            while feed.try_recv().map(delivered).is_ok() {}
        }
        assert_eq!(manager.loc_rib.len(), rows);
        (manager, peers, feeds)
    };
    let (mut manager, peers, mut feeds) = fixture();
    let (mut control, members, mut controls) = fixture();
    manager.flush_poll_budget = Duration::MAX;
    let (reply, mut response) = oneshot::channel();
    manager.begin_destination_prestage(peers[0], Some(&next), reply);
    while manager.pending_destination_prestage.is_some() {
        manager.advance_destination_prestage();
    }
    assert_eq!(
        response.try_recv().unwrap(),
        Ok(crate::update::DestinationPreparation::InventoryRejected),
        "{case}"
    );
    for actor in [&mut manager, &mut control] {
        churn_fixture_source(
            actor,
            add.then(|| make_route_with_lp(joined, OVERLAP_SOURCE, 100))
                .into_iter()
                .collect(),
            clear.then_some(Prefix::V4(stopped)).into_iter().collect(),
        );
    }
    compare_exports(
        &mut feeds,
        &mut controls,
        usize::from(add),
        usize::from(clear),
    );

    let before = fenced_rows();
    let _reply = start_clean_transition(&mut manager, &peers, &next);
    let outcome = loop {
        match step_parked_transition(&mut manager).1 {
            "continue" => {}
            outcome => break outcome,
        }
    };
    let walked = fenced_rows() - before;
    let fallbacks: &[_] = if clear {
        assert!(walked >= rows - 1, "{case}: {walked}");
        &[("policy_inventory", "inventory_incomplete", 1.0)]
    } else {
        assert_eq!(walked, 0, "{case}");
        &[]
    };
    crate::manager::tests::assert_paced_fallbacks(&manager.metrics, fallbacks);
    assert!(manager.prestaged_inventory.is_none(), "{case}");
    if clear && !add {
        assert_eq!(outcome, "committed", "{case}");
    } else {
        assert_eq!(outcome, "fallback", "{case}");
        manager
            .apply_export_policy_replacements_synchronously(batch_replacements(&peers, &next))
            .unwrap();
    }
    control
        .apply_export_policy_replacements_synchronously(batch_replacements(&members, &next))
        .unwrap();
    let changed = 1 + usize::from(!clear) + usize::from(add);
    compare_exports(&mut feeds, &mut controls, changed, 0);
    let table = |manager: &RibManager| {
        let gid = manager.grouped_member_of(peers[0]).unwrap();
        let group = &manager.group_ribs[&gid];
        assert_eq!(group.members.len(), peers.len(), "{case}");
        group
            .table
            .iter()
            .map(|route| {
                let key = (route.prefix, route.path_id);
                let tags = route.communities().to_vec();
                (key, (route.local_pref(), tags, group.nh_override(key)))
            })
            .collect::<BTreeMap<_, _>>()
    };
    assert_eq!(table(&manager), table(&control), "{case}");
}

/// Prepare stops at the first row that cannot ride the shared transition.
/// Commit rechecks that row alone: it copies no keys and walks no rows while
/// the failure stands, and walks both tables once churn has cleared it.
#[test]
fn commit_rechecks_only_the_row_that_stopped_prepare() {
    for rows in [2048, 4096] {
        // Whether churn after Prepare clears the failure and adds another.
        for (clear, add) in [(false, false), (false, true), (true, true), (true, false)] {
            assert_stopped_row_recheck(rows, clear, add);
        }
    }
}

/// Checkpointed work from commit to the fallback answer when half the table
/// changed after a Prepare that stopped early.
fn stopped_row_commit_work(rows: u32) -> usize {
    let old = one_prefix_chain(0xFDE8_2101);
    let [stopped, joined] = [5000, 5001].map(overlap_prefix);
    let next = next_hop_edit([stopped, joined]);
    let (mut manager, peers, mut feeds) =
        direct_clean_transition_manager_with_policy(&old, 8, 1, None);
    seed(&mut manager, &mut feeds, rows - 1);
    churn_fixture_source(
        &mut manager,
        vec![make_route_with_lp(stopped, OVERLAP_SOURCE, 100)],
        vec![],
    );
    manager.flush_poll_budget = Duration::MAX;
    let (reply, mut response) = oneshot::channel();
    manager.begin_destination_prestage(peers[0], Some(&next), reply);
    while manager.pending_destination_prestage.is_some() {
        manager.advance_destination_prestage();
    }
    assert_eq!(
        response.try_recv().unwrap(),
        Ok(crate::update::DestinationPreparation::InventoryRejected)
    );
    for first in (1..rows / 2).step_by(128) {
        let routes = (first..(first + 128).min(rows / 2))
            .map(|i| make_route_with_lp(overlap_prefix(i), OVERLAP_SOURCE, 200))
            .collect();
        churn_fixture_source(&mut manager, routes, vec![]);
        for feed in &mut feeds {
            while feed.try_recv().map(delivered).is_ok() {}
        }
    }
    let source = manager.grouped_member_of(peers[0]).unwrap();
    let changed = manager.group_ribs[&source]
        .inventory_log
        .as_ref()
        .unwrap()
        .len();
    assert_eq!(changed, rows as usize / 2 - 1);

    let destination = manager.prepared_destination.unwrap();
    let before = crate::manager::slice_timing::checkpoint_count();
    let outcome = manager.take_prestaged_transition_inventory(source, destination, &[]);
    let work = crate::manager::slice_timing::checkpoint_count() - before;
    assert!(matches!(
        outcome,
        crate::manager::update_groups::PrestagedInventoryOutcome::Degraded(_)
    ));
    work
}

#[test]
fn churn_after_a_stopped_prepare_costs_the_commit_nothing() {
    let [small, large] = [2048, 4096].map(stopped_row_commit_work);
    assert_eq!(small, large);
    assert!(large < 64, "{large}");
}
