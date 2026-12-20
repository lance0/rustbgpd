//! A small amount of churn after Prepare must not revisit the whole payload.
use super::*;
use crate::manager::distribution::CleanPolicyTransitionAdvance;
use crate::manager::slice_timing::group_work;
use crate::update::{
    ExportPolicyCohortOutcome, ExportPolicyRestoreOutcome, PeerExportPolicyRestoreReceipt,
};
use commit_source_retirement::{RS_ASN, commit_fenced, drain_retirement};

fn visits() -> usize {
    group_work()
        .get("fenced_compaction_visits")
        .copied()
        .unwrap_or(0)
}

fn clear_feeds(feeds: &mut [mpsc::Receiver<OutboundRouteUpdate>]) {
    for feed in feeds {
        while feed.try_recv().map(delivered).is_ok() {}
    }
}

fn commit_work(manager: &mut RibManager, peers: &[PeerId], policy: &PolicyChain) -> (usize, usize) {
    let start = visits();
    let mut reply = start_clean_transition(manager, peers, policy);
    let mut peak = visits() - start;
    loop {
        let before = visits();
        let (phase, outcome) = step_parked_transition(manager);
        peak = peak.max(visits() - before);
        match outcome {
            "continue" => {}
            "committed" => break,
            other => panic!("{phase} reached {other}"),
        }
    }
    assert_eq!(
        reply.try_recv().unwrap(),
        Ok(crate::update::ExportPolicyCohortOutcome::Committed)
    );
    let total = visits() - start;
    (peak, total)
}

fn ipv4_slot(manager: &RibManager, dest: usize, index: usize) -> Ipv4Prefix {
    let Prefix::V4(prefix) = manager.group_ribs[&dest]
        .table
        .unicast_slot(index)
        .unwrap()
        .prefix
    else {
        unreachable!("IPv4 fixture");
    };
    prefix
}

fn measure(members: usize, rows: u32) -> Vec<(usize, usize)> {
    let tags = [0xFDE8_2101, 0xFDE8_2102];
    let (mut manager, peers, mut feeds) =
        direct_clean_transition_fixture(&community_chain(tags[0]), members, 0, None, Some(RS_ASN));
    let mut expected: BTreeMap<_, _> = (0..rows)
        .map(|i| (Prefix::V4(overlap_prefix(i)), 100))
        .collect();
    for start in (0..rows).step_by(256) {
        let routes = (start..(start + 256).min(rows))
            .map(|i| make_route_with_lp(overlap_prefix(i), OVERLAP_SOURCE, 100))
            .collect();
        churn_fixture_source(&mut manager, routes, vec![]);
        clear_feeds(&mut feeds);
    }
    let mut measured = Vec::new();
    let added = overlap_prefix(rows);
    // Run both policy directions. Select interior rows by slab slot so
    // randomized prefix insertion order cannot change the exercised position.
    for (turn, case) in [
        "unchanged",
        "replace",
        "grow",
        "shrink",
        "recycle",
        "replace_moved_tail",
    ]
    .into_iter()
    .enumerate()
    {
        let tag = tags[(turn + 1) % 2];
        let policy = community_chain(tag);
        let (source, dest) = complete_prestage(&mut manager, peers[0], &policy);
        let prior_count = manager.prestaged_inventory.as_ref().unwrap().announce.len();
        assert_eq!(prior_count, expected.len());
        let interior = ipv4_slot(&manager, dest, 49);
        let (changes, withdrawn) = match case {
            "unchanged" => (None, None),
            "replace" => (Some((interior, 200)), None),
            "grow" => (Some((added, 300)), None),
            "shrink" => (None, Some(interior)),
            "recycle" => (Some((overlap_prefix(rows + 1), 400)), Some(interior)),
            "replace_moved_tail" => {
                let table = &manager.group_ribs[&dest].table;
                let tail = ipv4_slot(&manager, dest, table.unicast_slot_count() - 1);
                (Some((tail, 500)), Some(interior))
            }
            _ => unreachable!(),
        };
        if let Some(removed) = withdrawn {
            let removed = Prefix::V4(removed);
            assert!(expected.remove(&removed).is_some());
            churn_fixture_source(&mut manager, vec![], vec![removed]);
        }
        if let Some((prefix, pref)) = changes {
            expected.insert(Prefix::V4(prefix), pref);
            churn_fixture_source(
                &mut manager,
                vec![make_route_with_lp(prefix, OVERLAP_SOURCE, pref)],
                vec![],
            );
        }
        if case == "grow" {
            assert!(prior_count > 0);
            assert_eq!(expected.len(), prior_count + 1);
        } else if case == "shrink" {
            assert_eq!(expected.len() + 1, prior_count);
        }
        clear_feeds(&mut feeds);
        let dirty = usize::from(changes.is_some()) + usize::from(withdrawn.is_some());
        for gid in [source, dest] {
            assert_eq!(
                manager.group_ribs[&gid]
                    .inventory_log
                    .as_ref()
                    .unwrap()
                    .len(),
                dirty
            );
        }

        let (peak, total) = commit_work(&mut manager, &peers, &policy);
        eprintln!(
            "members={members} rows={rows} case={case} dirty={dirty} peak_visits={peak} total_visits={total}"
        );
        measured.push((peak, total));
        for feed in &mut feeds {
            let mut actual = BTreeMap::new();
            while let Ok(update) = feed.try_recv().map(delivered) {
                assert!(
                    update.unicast_withdrawals().next().is_none() && update.end_of_rib.is_empty()
                );
                for route in update.announce.iter() {
                    assert_eq!(route.communities(), [tag]);
                    assert_eq!(route.peer, peer_v4(OVERLAP_SOURCE));
                    assert_eq!(route.path_id, 0);
                    assert!(actual.insert(route.prefix, route.local_pref()).is_none());
                }
            }
            assert_eq!(actual, expected);
        }
        drain_retirement(&mut manager);
    }
    measured
}

#[test]
fn two_production_pages_of_replacements_bound_each_repair_poll() {
    let page = crate::manager::POLICY_TRANSITION_PRODUCTION_ROUTE_SLICE;
    let rows = u32::try_from(2 * page).unwrap();
    for members in [8, 32] {
        let old = community_chain(0xFDE8_2101);
        let new = community_chain(0xFDE8_2102);
        let (mut manager, peers, mut feeds) =
            direct_clean_transition_fixture(&old, members, 0, None, Some(RS_ASN));
        let mut write = |manager: &mut RibManager, pref| {
            for start in (0..rows).step_by(256) {
                let routes = (start..start + 256)
                    .map(|i| make_route_with_lp(overlap_prefix(i), OVERLAP_SOURCE, pref))
                    .collect();
                churn_fixture_source(manager, routes, vec![]);
                clear_feeds(&mut feeds);
            }
        };
        write(&mut manager, 100);
        complete_prestage(&mut manager, peers[0], &new);
        write(&mut manager, 200);
        let (peak, total) = commit_work(&mut manager, &peers, &new);
        // A pure replacement reads the original position and rewrites it.
        assert_eq!(total, 2 * rows as usize);
        assert!(peak <= 2 * page, "{members} members: {peak} row accesses");
        assert!(peak <= 2 * crate::manager::POLICY_TRANSITION_ROUTE_SLICE);
        for feed in &mut feeds {
            let update = feed.try_recv().map(delivered).unwrap();
            assert_eq!(update.announce.len(), rows as usize);
            assert!(update.announce.iter().all(|r| r.local_pref() == 200));
        }
    }
}

#[test]
fn dense_churn_pages_fenced_repairs_before_publication() {
    let old = community_chain(0xFDE8_2101);
    let new = community_chain(0xFDE8_2102);
    for members in [8, 32] {
        let (mut manager, peers, mut feeds) =
            direct_clean_transition_fixture(&old, members, 0, None, Some(RS_ASN));
        let rows = |range: std::ops::Range<u32>, pref| {
            range
                .map(|i| make_route_with_lp(overlap_prefix(i), OVERLAP_SOURCE, pref))
                .collect()
        };
        churn_fixture_source(&mut manager, rows(0..128, 100), vec![]);
        clear_feeds(&mut feeds);
        let (source, _) = complete_prestage(&mut manager, peers[0], &new);
        churn_fixture_source(
            &mut manager,
            rows(32..160, 200),
            (0..32).map(|i| Prefix::V4(overlap_prefix(i))).collect(),
        );
        clear_feeds(&mut feeds);
        manager.flush_poll_budget = Duration::from_millis(25);
        let asn_scans = || {
            group_work()
                .get("inventory_rs_asn_scans")
                .copied()
                .unwrap_or(0)
        };
        let before_scans = asn_scans();
        let mut reply = start_clean_transition(&mut manager, &peers, &new);
        let mut peak = 0;
        let mut total = 0;
        loop {
            let before = visits();
            let (_, outcome) = step_parked_transition(&mut manager);
            let touched = visits() - before;
            peak = peak.max(touched);
            total += touched;
            if outcome == "committed" {
                break;
            }
            assert_eq!(outcome, "continue");
            if touched > 0 {
                assert!(feeds.iter().all(mpsc::Receiver::is_empty));
                assert!(
                    peers
                        .iter()
                        .all(|&p| manager.grouped_member_of(p) == Some(source))
                );
                assert!(reply.try_recv().is_err());
            }
        }
        assert_eq!(
            reply.try_recv().unwrap(),
            Ok(ExportPolicyCohortOutcome::Committed)
        );
        for feed in &mut feeds {
            let mut expected: BTreeSet<_> =
                (32..160).map(|i| Prefix::V4(overlap_prefix(i))).collect();
            while let Ok(update) = feed.try_recv().map(delivered) {
                assert_eq!(update.unicast_withdrawals().count(), 0);
                for route in update.announce.iter() {
                    assert!(expected.remove(&route.prefix));
                    assert_eq!(route.local_pref(), 200);
                    assert_eq!(route.communities(), [0xFDE8_2102]);
                }
            }
            assert!(expected.is_empty());
        }
        eprintln!("members={members} peak={peak} total={total}");
        assert_eq!(asn_scans() - before_scans, members, "one cohort scan");
        assert!(total >= 96, "the completed walk was repaired, not rebuilt");
        assert!(peak <= 3 * crate::manager::POLICY_TRANSITION_ROUTE_SLICE);
    }
}

#[test]
fn net_growth_moves_retained_rows_in_pages() {
    let (mut manager, peers, mut feeds) = direct_clean_transition_manager(2, 64, None);
    let policy = community_chain(0xFDE8_2102);
    let (source, dest) = complete_prestage(&mut manager, peers[0], &policy);
    churn_fixture_source(
        &mut manager,
        (160..176)
            .map(|i| {
                crate::test_support::make_route(fixture_prefix(i), Ipv4Addr::new(192, 0, 2, 42))
            })
            .collect(),
        vec![],
    );
    clear_feeds(&mut feeds);
    let expected = fenced_inventory(&mut manager, source, dest, &[]).unwrap();
    let mut peak = 0;
    let start = visits();
    let result = loop {
        let before = visits();
        let outcome = manager.poll_prestaged_transition_inventory(source, dest, &[]);
        peak = peak.max(visits() - before);
        if let Some(result) = outcome {
            break result;
        }
    };
    let crate::manager::update_groups::PrestagedInventoryOutcome::Ready(rows, None) = result else {
        panic!("growth beyond the suffix must discard the partial proof");
    };
    let rows = rows.finish(&mut |_| {});
    assert_eq!(rows.announce.len(), 80);
    assert_inventories_equal(&expected, &rows);
    assert!(visits() - start >= 64);
    assert!(peak <= crate::manager::POLICY_TRANSITION_ROUTE_SLICE);
}

#[tokio::test(start_paused = true)]
async fn lag_during_repair_keeps_the_source_and_discards_partial_rows() {
    let (mut manager, peers, mut feeds) = direct_clean_transition_manager(2, 64, None);
    let policy = community_chain(0xFDE8_2102);
    let (source, dest) = complete_prestage(&mut manager, peers[0], &policy);
    churn_fixture_source(
        &mut manager,
        (1..32)
            .map(|i| make_route_with_lp(fixture_prefix(i), Ipv4Addr::new(192, 0, 2, 42), 200))
            .collect(),
        vec![],
    );
    clear_feeds(&mut feeds);
    let before = visits();
    let _reply = start_clean_transition(&mut manager, &peers, &policy);
    while visits() == before {
        assert_eq!(step_parked_transition(&mut manager).1, "continue");
    }
    assert!(manager.prestaged_inventory.is_some());
    tokio::time::advance(crate::manager::MAX_PRECOMMIT_POLICY_TRANSITION_OWNERSHIP).await;
    assert_eq!(step_parked_transition(&mut manager).1, "fallback");
    assert!(manager.prestaged_inventory.is_none());
    assert!(manager.group_ribs[&source].inventory_log.is_none());
    assert!(!manager.group_ribs.contains_key(&dest));
    assert!(
        peers
            .iter()
            .all(|&p| manager.grouped_member_of(p) == Some(source))
    );
    assert!(feeds.iter().all(mpsc::Receiver::is_empty));
    drain_retirement(&mut manager);
    commit_work(&mut manager, &peers, &policy);
}

#[tokio::test(start_paused = true)]
async fn lag_during_growth_retires_unmoved_rows_in_pages() {
    let (mut manager, peers, mut feeds) = direct_clean_transition_manager(2, 0, None);
    let policy = community_chain(0xFDE8_2102);
    let rows = |range: std::ops::Range<u32>| {
        range
            .map(|i| make_route_with_lp(overlap_prefix(i), OVERLAP_SOURCE, i + 100))
            .collect()
    };
    for start in (0..2048).step_by(256) {
        churn_fixture_source(&mut manager, rows(start..start + 256), vec![]);
        clear_feeds(&mut feeds);
    }
    let (source, dest) = complete_prestage(&mut manager, peers[0], &policy);
    let saved = &manager.prestaged_inventory.as_ref().unwrap().announce;
    assert_eq!(saved.len(), 2048);
    let tail = Arc::downgrade(&saved.last().unwrap().attributes);
    churn_fixture_source(&mut manager, rows(2048..2064), vec![]);
    clear_feeds(&mut feeds);
    let before = visits();
    let _reply = start_clean_transition(&mut manager, &peers, &policy);
    while visits() == before {
        assert_eq!(step_parked_transition(&mut manager).1, "continue");
    }
    assert_eq!(
        manager.prestaged_inventory.as_ref().unwrap().announce.len(),
        1
    );
    let refs = tail.strong_count();
    tokio::time::advance(crate::manager::MAX_PRECOMMIT_POLICY_TRANSITION_OWNERSHIP).await;
    assert_eq!(
        step_parked_transition(&mut manager),
        ("bounded", "fallback")
    );
    assert!(manager.optional_destination_retirement_active());
    assert!(!manager.group_ribs.contains_key(&dest));
    assert!(
        peers
            .iter()
            .all(|&p| manager.grouped_member_of(p) == Some(source))
    );
    assert!(feeds.iter().all(mpsc::Receiver::is_empty));
    assert_eq!(
        manager.advance_optional_destination_retirement(),
        crate::loc_rib::REGISTRATION_PAGE_SIZE
    );
    assert_eq!(
        tail.strong_count(),
        refs,
        "growth tail must survive the first page"
    );
    drain_retirement(&mut manager);
    assert!(tail.strong_count() < refs);
}

#[test]
fn vanished_group_during_repair_refuses_the_inventory() {
    use crate::manager::initial_member_replay::PacedFallbackCause;
    use crate::manager::update_groups::PrestagedInventoryOutcome;

    for remove_source in [false, true] {
        let (mut manager, peers, _feeds) = direct_clean_transition_manager(2, 16, None);
        let (source, dest) =
            complete_prestage(&mut manager, peers[0], &community_chain(0xFDE8_2102));
        churn_fixture_source(
            &mut manager,
            (1..8)
                .map(|i| make_route_with_lp(fixture_prefix(i), OVERLAP_SOURCE, 200))
                .collect(),
            vec![],
        );
        assert!(
            manager
                .poll_prestaged_transition_inventory(source, dest, &[])
                .is_none()
        );
        manager
            .group_ribs
            .remove(&if remove_source { source } else { dest });
        assert!(matches!(
            manager.poll_prestaged_transition_inventory(source, dest, &[]),
            Some(PrestagedInventoryOutcome::Degraded(
                PacedFallbackCause::GroupChanged
            ))
        ));
        manager.discard_transition_inventory(&mut Some(dest));
        assert!(manager.prestaged_inventory.is_none());
        assert!(!manager.group_ribs.contains_key(&dest));
        drain_retirement(&mut manager);
    }
}

#[test]
fn sparse_churn_bounds_fenced_payload_work() {
    let mut observed = Vec::new();
    for members in [8, 32] {
        for rows in [2048, 4096] {
            let work = measure(members, rows);
            assert_eq!(work[0], (0, 0), "unchanged prestage");
            assert!(
                work[1].1 > 0 && work[3].1 > 0,
                "old rows were replaced and removed"
            );
            observed.extend(work.into_iter().zip([0, 1, 1, 1, 2, 2]));
        }
    }
    // Bound the whole operation as well as its largest poll. Paging a full
    // scan would still hold ordinary UPDATEs behind the fence for every page.
    assert!(
        observed
            .iter()
            .all(|&((peak, total), dirty)| peak <= 4 * dirty && total <= 4 * dirty),
        "physical visits ((peak, total), dirty keys): {observed:?}"
    );
}

#[test]
fn dirty_prefixes_swapping_visited_and_unvisited_slots_match_fenced_inventory() {
    let (mut manager, peers, _feeds) = direct_clean_transition_manager(2, 130, None);
    let policy = community_chain(0xFDE8_2102);
    let source = manager.grouped_member_of(peers[0]).unwrap();
    let (reply, mut response) = oneshot::channel();
    manager.begin_destination_prestage(peers[0], Some(&policy), reply);
    let dest = manager
        .pending_destination_prestage
        .as_ref()
        .unwrap()
        .destination;
    while manager
        .prestaged_inventory
        .as_ref()
        .is_none_or(|inventory| inventory.announce.len() < 65)
    {
        manager.advance_destination_prestage();
    }
    let visited = ipv4_slot(&manager, dest, 0);
    let unvisited = ipv4_slot(&manager, dest, 129);
    let temporary = fixture_prefix(250);
    let erase =
        |m: &mut RibManager, prefix| churn_fixture_source(m, vec![], vec![Prefix::V4(prefix)]);
    let add = |m: &mut RibManager, prefix, pref| {
        churn_fixture_source(
            m,
            vec![make_route_with_lp(prefix, OVERLAP_SOURCE, pref)],
            vec![],
        );
    };
    erase(&mut manager, visited);
    add(&mut manager, temporary, 150);
    erase(&mut manager, unvisited);
    add(&mut manager, visited, 200);
    assert_eq!(ipv4_slot(&manager, dest, 0), temporary);
    assert_eq!(ipv4_slot(&manager, dest, 129), visited);
    while manager.pending_destination_prestage.is_some() {
        manager.advance_destination_prestage();
    }
    response.try_recv().unwrap().unwrap();

    erase(&mut manager, temporary);
    add(&mut manager, unvisited, 300);
    add(&mut manager, visited, 400);
    assert_eq!(ipv4_slot(&manager, dest, 0), unvisited);
    let fenced = fenced_inventory(&mut manager, source, dest, &[]).unwrap();
    let crate::manager::update_groups::PrestagedInventoryOutcome::Ready(prestaged, _) =
        manager.take_prestaged_transition_inventory(source, dest, &[])
    else {
        panic!("clean pair");
    };
    let prestaged = prestaged.finish(&mut |_| {});
    assert_inventories_equal(&fenced, &prestaged);
    assert_eq!(prestaged.announce.len(), 130);
}

#[tokio::test]
async fn append_after_the_initial_slab_end_does_not_extend_the_walk() {
    let (mut manager, peers, _feeds) = direct_clean_transition_manager(2, 64, None);
    let policy = community_chain(0xFDE8_2102);
    let source = manager.grouped_member_of(peers[0]).unwrap();
    let (reply, mut response) = oneshot::channel();
    manager.begin_destination_prestage(peers[0], Some(&policy), reply);
    let dest = manager
        .pending_destination_prestage
        .as_ref()
        .unwrap()
        .destination;
    while manager
        .prestaged_inventory
        .as_ref()
        .is_none_or(|i| i.announce.len() < 63)
    {
        manager.advance_destination_prestage();
    }
    let appended = fixture_prefix(250);
    let (tx, rx) = mpsc::channel(1);
    assert!(manager.rx.is_empty());
    manager.rx = rx;
    tx.try_send(RibUpdate::RoutesReceived {
        peer: peer_v4(OVERLAP_SOURCE),
        session_id: 0,
        announced: vec![make_route_with_lp(appended, OVERLAP_SOURCE, 321)],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .unwrap();
    while manager.drain_ready_updates().await {}
    assert_eq!(ipv4_slot(&manager, dest, 64), appended);

    // One inventory slot remains. With one-route test slices, the next
    // poll after that slot must already be probing the original payload.
    manager.advance_destination_prestage();
    manager.advance_destination_prestage();
    let inventory = manager.prestaged_inventory.as_ref().unwrap();
    assert_eq!(inventory.announce.len(), 64);
    assert!(inventory.probe.as_ref().is_some_and(|p| p.cursor == 1));
    while manager.pending_destination_prestage.is_some() {
        manager.advance_destination_prestage();
    }
    assert_eq!(
        response.try_recv().unwrap(),
        Ok(crate::update::DestinationPreparation::Staged)
    );
    let fenced = fenced_inventory(&mut manager, source, dest, &[]).unwrap();
    let crate::manager::update_groups::PrestagedInventoryOutcome::Ready(prestaged, Some(probe)) =
        manager.take_prestaged_transition_inventory(source, dest, &[])
    else {
        panic!("expected a complete inventory and exact probe");
    };
    let prestaged = prestaged.finish(&mut |_| {});
    assert_inventories_equal(&fenced, &prestaged);
    assert_eq!(prestaged.announce.len(), 65);
    assert_eq!(probe.cursor, 65);
    assert_eq!(probe.encoded_lengths.len(), 65);
    let added = prestaged
        .announce
        .iter()
        .find(|route| route.prefix == Prefix::V4(appended))
        .unwrap();
    assert_eq!(
        (added.peer, added.local_pref()),
        (peer_v4(OVERLAP_SOURCE), 321)
    );
}

#[test]
fn modified_tail_length_follows_the_row_through_an_interior_removal() {
    let (mut manager, peers, _feeds) = direct_clean_transition_manager(2, 5, None);
    let (source, dest) = complete_prestage(&mut manager, peers[0], &community_chain(0xFDE8_2102));
    let before = manager.prestaged_inventory.as_ref().unwrap();
    let removed = before.announce[1].prefix;
    let Prefix::V4(tail) = before.announce.last().unwrap().prefix else {
        unreachable!("IPv4 fixture")
    };
    assert_eq!(before.probe.as_ref().unwrap().encoded_lengths, [64; 5]);

    // The existing cohort encoder returns 192/256 bytes for a marked route.
    let mut replacement = make_route_with_lp(tail, OVERLAP_SOURCE, 500);
    let mut attrs = replacement.attributes.iter().cloned().collect::<Vec<_>>();
    attrs.push(PathAttribute::Communities(vec![0xFDE8_0002]));
    replacement.attributes = AttrSet::new(attrs);
    churn_fixture_source(&mut manager, vec![replacement], vec![removed]);
    let crate::manager::update_groups::PrestagedInventoryOutcome::Ready(rows, Some(proof)) =
        manager.take_prestaged_transition_inventory(source, dest, &[])
    else {
        panic!("expected the exact proof of the reconciled inventory");
    };
    let rows = rows.finish(&mut |_| {});
    assert_eq!(proof.encoded_lengths.len(), 4);
    let index = rows
        .announce
        .iter()
        .position(|route| route.prefix == Prefix::V4(tail))
        .unwrap();
    let mut expected = [64; 4];
    expected[index] = if tail.addr.octets()[2].is_multiple_of(2) {
        256
    } else {
        192
    };
    assert_eq!(proof.encoded_lengths, expected);
    assert_eq!(proof.maximum_length(), expected[index]);
    assert_eq!(rows.announce[index].local_pref(), 500);
    assert!(rows.announce[index].communities().contains(&0xFDE8_0002));
    assert!(rows.announce.iter().all(|route| route.prefix != removed));
}

/// One unfenced Prepare walk, then the clean Restore's take; never a fenced rebuild.
#[test]
fn occupied_destination_prepare_walks_once_and_the_clean_restore_takes_it() {
    let old = community_chain(0xFDE8_2101);
    let new = community_chain(0xFDE8_2102);
    for members in [8usize, 32] {
        let (mut manager, peers, _feeds) =
            direct_clean_transition_fixture(&old, members * 2, 0, None, None);
        churn_fixture_source(
            &mut manager,
            (0..64)
                .map(|index| make_route_with_lp(overlap_prefix(index), OVERLAP_SOURCE, 100))
                .collect(),
            vec![],
        );
        let (incumbents, movers) = peers.split_at(members);
        // Occupy the destination through the ordinary memberless prestage.
        let (_, destination) = complete_prestage(&mut manager, incumbents[0], &new);
        let _ = commit_fenced(&mut manager, incumbents, &new);
        let slots = manager.group_ribs[&destination].table.unicast_slot_count();
        assert_eq!(slots, 64, "dense quiet destination");
        let before = shared_inventory_visits();
        prepare_walk(&mut manager, movers[0], &new);
        let prepare_visits = shared_inventory_visits() - before;
        assert_eq!(
            prepare_visits, slots,
            "members={members}: one unfenced walk over every destination slot"
        );

        let before = shared_inventory_visits();
        let fenced = visits();
        let (reply, _response) = oneshot::channel();
        manager.handle_update(RibUpdate::RestorePeerExportPolicies {
            replacements: batch_replacements(movers, &new),
            reply,
        });
        settle(&mut manager, movers).expect("clean restore commits");
        let fenced_visits = shared_inventory_visits() - before;
        assert!(
            fenced_visits <= 1,
            "members={members}: {fenced_visits} fenced inventory checkpoints over {slots} slots"
        );
        assert_eq!(visits(), fenced, "no fenced row compaction");
        assert_eq!(
            inventory_missing(&manager),
            0.0,
            "members={members}: a proven take records no inventory_missing"
        );
        eprintln!(
            "members={members} slots={slots} prepare={prepare_visits} fenced={fenced_visits}"
        );
    }
}

fn shared_inventory_visits() -> usize {
    crate::manager::slice_timing::checkpoints()
        .get("shared_inventory")
        .copied()
        .unwrap_or(0)
}

fn inventory_missing(manager: &RibManager) -> f64 {
    counter_metric_value(
        &manager.metrics,
        "bgp_rib_paced_fallback_total",
        &[("job", "policy_inventory"), ("cause", "inventory_missing")],
    )
}

fn prepare_walk(manager: &mut RibManager, peer: PeerId, policy: &PolicyChain) {
    let (reply, mut response) = oneshot::channel();
    manager.begin_destination_prestage(peer, Some(policy), reply);
    while manager.pending_destination_prestage.is_some() {
        manager.advance_destination_prestage();
    }
    assert_eq!(
        response.try_recv().unwrap(),
        Ok(crate::update::DestinationPreparation::Staged)
    );
}

/// Drive the parked transition to its commit, retire its inputs, and send the
/// typed terminal reply. A handoff or a deferred member fails the cell.
fn settle(manager: &mut RibManager, peers: &[PeerId]) -> Result<(), String> {
    let mut done = loop {
        let Some(pending) = manager.pending_clean_policy_transition.take() else {
            return Err("command parked no clean transition".into());
        };
        match manager.advance_clean_policy_transition(pending) {
            CleanPolicyTransitionAdvance::Continue(next) => {
                manager.pending_clean_policy_transition = Some(next);
            }
            CleanPolicyTransitionAdvance::Committed(done) => break done,
            CleanPolicyTransitionAdvance::Fallback(mut failed, cause) => {
                let cleanup = failed.discard_uncommitted_transition(manager);
                return Err(format!("handed off ({cause:?}): {cleanup:?}"));
            }
        }
    };
    let elapsed = done.elapsed();
    let deferred = std::mem::take(&mut done.deferred);
    let restore = done.take_restore_commit(manager);
    let reply = done.take_reply();
    manager.with_replacement_readiness_age(elapsed, |manager| done.retire_inputs(manager));
    if !deferred.is_empty() {
        return Err(format!("deferred members {deferred:?}"));
    }
    match (restore, reply) {
        (Some((sender, result)), None) => {
            let restored = matches!(&result, Ok(ExportPolicyRestoreOutcome::Committed(receipts)) if receipts.len() == peers.len() && receipts.iter().all(|receipt| matches!(receipt, PeerExportPolicyRestoreReceipt::Restored { .. })));
            let _ = sender.send(result);
            restored
                .then_some(())
                .ok_or_else(|| "restore outcome is not fully restored".to_owned())
        }
        (None, Some(sender)) => sender
            .send(Ok(ExportPolicyCohortOutcome::Committed))
            .map_err(|_| "forward reply dropped".to_owned()),
        _ => Err("transition terminal shape mismatch".into()),
    }
}
