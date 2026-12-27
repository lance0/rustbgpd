use super::*;
use crate::manager::slice_timing;
use crate::manager::tests::exportability::MockExactExportEncoder;
use crate::update::ExactExportKey;

fn replace_admitted_route(
    manager: &mut RibManager,
    rx: &mut mpsc::Receiver<OutboundRouteUpdate>,
    held: OutboundRouteUpdate,
    prefix: Prefix,
) -> OutboundRouteUpdate {
    manager.handle_update(test_routes_received(
        peer_v4(SOURCE),
        vec![route(prefix, SOURCE, 200)],
    ));
    drain_route_chunks(manager);
    drop(held);
    manager.wake_initial_member_replay();
    manager.advance_pending_initial_registration();
    rx.try_recv().expect("ordered replay change")
}

fn retained_refusal_prior_visits(rows: u16) -> usize {
    let (mut manager, _tx, _) = fixture(rows);
    manager.initial_member_replays.min_routes = Some(1);
    let peer = receiver(1);
    let mut rx = member(&mut manager, peer, 1, false, false);
    let first = first_page(&mut manager, &mut rx);
    let refused = first.announce[0].prefix;
    let accepted = first.announce[1].prefix;
    let refused_key = ExactExportKey::Unicast(refused, 0);
    let encoder = MockExactExportEncoder::accepting(1);
    encoder.set_profile(2, [refused_key.clone()]);
    manager.peer_export_encoders.insert(peer, encoder.clone());

    let withdrawal = replace_admitted_route(&mut manager, &mut rx, first, refused);
    assert!(withdrawal.announce.is_empty());
    assert_eq!(
        withdrawal
            .unicast_withdrawals()
            .copied()
            .collect::<Vec<_>>(),
        [(refused, 0)]
    );
    assert!(manager.peer_unexportable[&peer].contains(&refused_key));

    let visits = || {
        slice_timing::group_work()
            .get("exact_export_prior_visits")
            .copied()
            .unwrap_or(0)
    };
    let before = visits();
    let announcement = replace_admitted_route(&mut manager, &mut rx, withdrawal, accepted);
    assert_eq!(announcement.unicast_withdrawals().count(), 0);
    assert_eq!(announcement.announce.len(), 1);
    assert_eq!(announcement.announce[0].prefix, accepted);
    assert_eq!(announcement.announce[0].local_pref(), 200);
    assert_eq!(
        encoder.probed(),
        [refused_key.clone(), ExactExportKey::Unicast(accepted, 0)]
    );
    assert!(manager.peer_unexportable[&peer].contains(&refused_key));
    assert!(manager.is_initial_member_replay(peer));
    visits() - before
}

#[tokio::test(start_paused = true)]
async fn retained_exact_refusal_only_reconciles_the_current_replay_candidate() {
    let small = retained_refusal_prior_visits(1024);
    let large = retained_refusal_prior_visits(4096);
    eprintln!("prior visits for one candidate: 1024 routes={small}, 4096 routes={large}");
    assert_eq!(
        small, large,
        "one candidate must cost the same at both table sizes"
    );
    assert!(
        (1..=8).contains(&large),
        "visited {large} keys for one replay candidate"
    );
}

// After the change log overflows, a change to an admitted key coalesces into
// its scan repair. When the repair page probes that key's current row and the
// exact export refuses it, the receiver must lose the advertised route even
// though the group row still exists, and no later page may offer it again.
#[tokio::test(start_paused = true)]
async fn coalesced_admitted_key_refused_by_exact_export_is_withdrawn() {
    let (mut manager, tx, mut expected) = replay_fixture();
    let peer = receiver(1);
    let mut rx = member(&mut manager, peer, 1, false, false);
    let first = first_page(&mut manager, &mut rx);
    let refused = first.announce[0].prefix;
    let refused_key = ExactExportKey::Unicast(refused, 0);
    let others: Vec<_> = first
        .announce
        .iter()
        .skip(1)
        .map(|row| row.prefix)
        .collect();
    let mut state: Inventory = first
        .announce
        .iter()
        .map(|row| (row.prefix, (row.peer, row.local_pref())))
        .collect();
    let encoder = MockExactExportEncoder::accepting(1);
    encoder.set_profile(2, [refused_key.clone()]);
    manager.peer_export_encoders.insert(peer, encoder.clone());

    // Overflow the log with the other admitted keys, then change the refused
    // key, whose change now joins its repair instead of the log.
    let rounds = u32::try_from(1024 / others.len() + 2).unwrap();
    for round in 1..=rounds {
        manager.handle_update(test_routes_received(
            peer_v4(OTHER),
            others
                .iter()
                .map(|&key| route(key, OTHER, 100 + 100 * round))
                .collect(),
        ));
        drain_route_chunks(&mut manager);
    }
    manager.handle_update(test_routes_received(
        peer_v4(OTHER),
        vec![route(refused, OTHER, 900)],
    ));
    drain_route_chunks(&mut manager);
    assert!(manager.is_initial_member_replay(peer));
    assert!(encoder.probed().iter().all(|key| *key != refused_key));
    let builds = manager.adj_rib_out_commit_stats.resync_builds;
    drop(first);
    let actor = tokio::spawn(manager.run_actor());
    let mut refused_events = Vec::new();
    tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            let page = rx.recv().await.unwrap();
            for &(prefix, _) in page.unicast_withdrawals() {
                assert!(state.remove(&prefix).is_some(), "withdrew unsent {prefix}");
                if prefix == refused {
                    refused_events.push(false);
                }
            }
            for row in page.announce.iter() {
                state.insert(row.prefix, (row.peer, row.local_pref()));
                if row.prefix == refused {
                    refused_events.push(true);
                }
            }
            if !page.end_of_rib.is_empty() {
                assert_eq!(page.end_of_rib, [FAMILY]);
                break;
            }
        }
    })
    .await
    .expect("End-of-RIB");
    drop(tx);
    let manager = actor.await.unwrap();
    assert_eq!(
        refused_events,
        [false],
        "one withdrawal and no re-announcement"
    );
    assert_eq!(
        encoder
            .probed()
            .iter()
            .filter(|key| **key == refused_key)
            .count(),
        1,
        "the refused key was probed again"
    );
    assert!(manager.peer_unexportable[&peer].contains(&refused_key));
    let last = 100 + 100 * rounds;
    for &key in &others {
        expected.insert(key, (peer_v4(OTHER), last));
    }
    expected.remove(&refused);
    assert_eq!(state, expected);
    assert_eq!(
        manager.actual_unicast_advertised_count(peer),
        expected.len()
    );
    assert_eq!(manager.adj_rib_out_commit_stats.resync_builds, builds);
    assert!(!manager.dirty_peers.contains(&peer));
    assert!(rx.is_empty());
}

// Two changes of a route wait in the log while the writer is full: a version
// that can't be sent, then its withdrawal. The withdrawal's own cleanup runs
// before the log offers the refused version, so the refusal ends with the
// page that visits each logged key after the log.
#[tokio::test(start_paused = true)]
async fn a_logged_route_that_is_gone_again_does_not_stay_refused() {
    let (mut manager, _tx, _) = fixture(V4_ROWS);
    manager.initial_member_replays.min_routes = Some(1);
    let peer = receiver(1);
    let mut rx = member(&mut manager, peer, 1, false, false);
    let first = first_page(&mut manager, &mut rx);
    let sent = first.announce[0].prefix;
    let new = prefixes(V4_ROWS + 1)[0];
    let stays = first.announce[1].prefix;
    let encoder = MockExactExportEncoder::accepting(1);
    let keys = [sent, new, stays].map(|prefix| ExactExportKey::Unicast(prefix, 0));
    encoder.set_profile(2, keys.clone());
    manager.peer_export_encoders.insert(peer, encoder.clone());

    let changed = [sent, new, stays].map(|prefix| route(prefix, SOURCE, 200));
    manager.handle_update(test_routes_received(peer_v4(SOURCE), changed.to_vec()));
    drain_route_chunks(&mut manager);
    let mut gone = test_routes_received(peer_v4(SOURCE), vec![]);
    if let RibUpdate::RoutesReceived { withdrawn, .. } = &mut gone {
        *withdrawn = vec![(sent, 0), (new, 0)];
    }
    manager.handle_update(gone);
    drain_route_chunks(&mut manager);
    assert!(manager.is_initial_member_replay(peer));
    assert!(encoder.probed().is_empty(), "the log has not been sent");

    drop(first);
    let mut withdrawn = BTreeSet::new();
    let mut last = false;
    for _ in 0..1024 {
        manager.wake_initial_member_replay();
        manager.advance_pending_initial_registration();
        while let Ok(page) = rx.try_recv() {
            withdrawn.extend(page.unicast_withdrawals().map(|(prefix, _)| *prefix));
            last |= !page.end_of_rib.is_empty();
        }
        if last {
            break;
        }
    }
    assert!(last, "no End-of-RIB");
    assert_eq!(withdrawn, BTreeSet::from([sent, stays]));
    assert!(keys.iter().all(|key| encoder.probed().contains(key)));
    assert_eq!(
        manager.peer_unexportable[&peer],
        HashSet::from([keys[2].clone()])
    );
}

/// A sent route is refused in a new form and then withdrawn, and the pages
/// start over before the repair of that change. The refusal ends all the
/// same, so the next one is counted.
#[tokio::test(start_paused = true)]
async fn a_refusal_of_a_withdrawn_route_ends_when_the_pages_start_over() {
    use crate::manager::tests::exportability::message_too_long_rejections;

    let (mut manager, _tx, _) = replay_fixture();
    let peer = receiver(1);
    let mut rx = member(&mut manager, peer, 1, false, false);
    let first = first_page(&mut manager, &mut rx);
    let prefix = first.announce[0].prefix;
    let key = ExactExportKey::Unicast(prefix, 0);
    let encoder = MockExactExportEncoder::accepting(1);
    encoder.set_profile(2, [key.clone()]);
    manager.peer_export_encoders.insert(peer, encoder);
    let rejections = |m: &RibManager| message_too_long_rejections(m, peer, "ipv4_unicast");
    let replace = || test_routes_received(peer_v4(SOURCE), vec![route(prefix, SOURCE, 200)]);

    manager.handle_update(replace());
    drain_route_chunks(&mut manager);
    let mut gone = test_routes_received(peer_v4(SOURCE), vec![]);
    let RibUpdate::RoutesReceived { withdrawn, .. } = &mut gone else {
        unreachable!()
    };
    withdrawn.push((prefix, 0));
    manager.handle_update(gone);
    drain_route_chunks(&mut manager);

    // Commit the logged refusal, then force a rescan before its repair turn.
    drop(first);
    manager.wake_initial_member_replay();
    manager.advance_pending_initial_registration();
    let held = rx.try_recv().expect("withdrawal of admitted route");
    assert!(held.unicast_withdrawals().copied().eq([(prefix, 0)]));
    assert!(manager.peer_unexportable[&peer].contains(&key));
    assert!((rejections(&manager) - 1.0).abs() < f64::EPSILON);
    let (reply, result) = oneshot::channel();
    manager.handle_update(RibUpdate::RefreshPeerOutbound {
        peer,
        reply,
        done: None,
    });
    assert!(manager.is_initial_member_replay(peer));
    drop(held);
    let mut last = false;
    for _ in 0..1024 {
        manager.wake_initial_member_replay();
        manager.advance_pending_initial_registration();
        while let Ok(page) = rx.try_recv() {
            assert!(page.announce.iter().all(|row| row.prefix != prefix));
            last |= page.end_of_rib.contains(&FAMILY);
        }
        if last {
            break;
        }
    }
    assert!(last, "no End-of-RIB after forced refresh");
    result.await.unwrap().unwrap();
    let stale = manager
        .peer_unexportable
        .get(&peer)
        .is_some_and(|keys| keys.contains(&key));
    manager.handle_update(replace());
    drain_route_chunks(&mut manager);
    let count = rejections(&manager);
    assert!(
        !stale && (count - 2.0).abs() < f64::EPSILON,
        "stale refusal at End-of-RIB: {stale}; expected two distinct rejections, got {count}"
    );
}

#[tokio::test(start_paused = true)]
async fn restarting_pages_retires_more_than_a_page_of_absent_refusals() {
    use crate::manager::tests::exportability::message_too_long_rejections;

    let (mut manager, _tx, _) = replay_fixture();
    let peer = receiver(1);
    let mut rx = member(&mut manager, peer, 1, false, false);
    let first = first_page(&mut manager, &mut rx);
    // State after the encoder refused these routes and their source withdrew
    // them, before the pending repairs could retire their marks.
    let keys = (3000..4025).map(|i| ExactExportKey::Unicast(prefixes(i)[0], 0));
    let encoder = MockExactExportEncoder::accepting(1);
    encoder.set_profile(2, keys.clone());
    manager.peer_export_encoders.insert(peer, encoder);
    for key in keys {
        manager.set_exact_export_rejection(peer, key, true);
    }
    let (reply, result) = oneshot::channel();
    manager.handle_update(RibUpdate::RefreshPeerOutbound {
        peer,
        reply,
        done: None,
    });
    drop(first);
    for _ in 0..1024 {
        manager.wake_initial_member_replay();
        let before = slice_timing::group_work()
            .get("initial_member_replay_visits")
            .copied()
            .unwrap_or(0);
        manager.advance_pending_initial_registration();
        let after = slice_timing::group_work()
            .get("initial_member_replay_visits")
            .copied()
            .unwrap_or(0);
        assert!(after - before <= 1024);
        while rx.try_recv().is_ok() {}
        if !manager.is_initial_member_replay(peer) {
            break;
        }
    }
    assert!(!manager.is_initial_member_replay(peer));
    result.await.unwrap().unwrap();
    let stale = manager.peer_unexportable.get(&peer).map_or(0, HashSet::len);
    manager.handle_update(test_routes_received(
        peer_v4(SOURCE),
        vec![route(prefixes(3000)[0], SOURCE, 200)],
    ));
    drain_route_chunks(&mut manager);
    let count = message_too_long_rejections(&manager, peer, "ipv4_unicast");
    assert!(
        stale == 0 && (count - 1.0).abs() < f64::EPSILON,
        "stale {stale}, new refusals {count}"
    );
}

// A logged change that exact export refuses already ended the key's trial
// for this replay. The scan that later reaches it must not probe it again.
#[tokio::test(start_paused = true)]
async fn a_logged_exact_refusal_is_not_probed_again_by_the_scan() {
    let (mut manager, tx, expected) = replay_fixture();
    let peer = receiver(1);
    let mut rx = member(&mut manager, peer, 64, false, false);
    let first = first_page(&mut manager, &mut rx);
    let seen: BTreeSet<_> = first.announce.iter().map(|row| row.prefix).collect();
    let target = *expected
        .keys()
        .find(|prefix| !seen.contains(*prefix))
        .expect("a prefix behind the first page");
    let key = ExactExportKey::Unicast(target, 0);
    let encoder = MockExactExportEncoder::accepting(1);
    encoder.set_profile(2, [key.clone()]);
    manager.peer_export_encoders.insert(peer, encoder.clone());
    manager.handle_update(test_routes_received(
        peer_v4(OTHER),
        vec![route(target, OTHER, 400)],
    ));
    drain_route_chunks(&mut manager);
    assert!(manager.is_initial_member_replay(peer));
    assert!(manager.initial_member_replay_has_ordered_change(peer));
    drop(first);

    let mut last = false;
    for _ in 0..1024 {
        manager.wake_initial_member_replay();
        manager.advance_pending_initial_registration();
        while let Ok(page) = rx.try_recv() {
            assert!(page.announce.iter().all(|row| row.prefix != target));
            last |= !page.end_of_rib.is_empty();
        }
        if last {
            break;
        }
    }
    assert!(last, "no End-of-RIB");
    let probes = encoder
        .probed()
        .iter()
        .filter(|probed| **probed == key)
        .count();
    assert_eq!(probes, 1, "the scan probed the refused logged route again");
    drop(tx);
}
