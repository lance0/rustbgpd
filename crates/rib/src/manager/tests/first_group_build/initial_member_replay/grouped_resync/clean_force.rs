mod family;
mod version;

use super::*;
use std::future::{Future, poll_fn};
use tokio::sync::oneshot::error::TryRecvError;

fn settled(
    pages: u16,
) -> (
    RibManager,
    mpsc::Sender<RibUpdate>,
    mpsc::Receiver<OutboundRouteUpdate>,
    Inventory,
) {
    let rows = pages * u16::try_from(REGISTRATION_PAGE_SIZE).unwrap();
    let (mut manager, tx, expected) = fixture(rows / 2);
    manager.first_group_build_min_routes = usize::MAX;
    let mut rx = join(&mut manager, receiver(1), 1, &DUAL);
    let mut announced = 0;
    while let Ok(page) = rx.try_recv() {
        announced += page.announce.len();
    }
    assert_eq!(announced, expected.len());
    manager.initial_member_replays.min_routes = Some(1);
    (manager, tx, rx, expected)
}

#[test]
fn small_ipv6_force_skips_the_ipv4_table() {
    let (mut manager, _tx, _) = fixture(1);
    manager.first_group_build_min_routes = usize::MAX;
    let ipv4 = (1..=16_384)
        .map(|i| route(prefixes(i)[0], SOURCE, 100))
        .collect();
    manager.handle_update(test_routes_received(peer_v4(SOURCE), ipv4));
    drain_route_chunks(&mut manager);
    let peer = receiver(1);
    let mut rx = join(&mut manager, peer, 1, &DUAL[1..]);
    while rx.try_recv().is_ok() {}
    manager.initial_member_replays.min_routes = None;
    let before = work("initial_member_replay_visits");
    let mut done = request(&mut manager, peer);
    let mut sent = Vec::new();
    for _ in 0..256 {
        while let Ok(page) = rx.try_recv() {
            sent.extend(page.announce.iter().map(|row| row.prefix));
        }
        if done.try_recv() == Err(TryRecvError::Closed) {
            break;
        }
        manager.wake_initial_member_replay();
        manager.advance_pending_initial_registration();
    }
    assert_eq!(sent, [prefixes(0)[1]]);
    assert!(!manager.is_initial_member_replay(peer));
    assert_eq!(work("initial_member_replay_visits") - before, 0);
}

#[tokio::test(start_paused = true)]
async fn clean_force_bounds_each_actor_poll_from_8_to_32_pages() {
    let mut peak = 0;
    for pages in [8, 32] {
        let (manager, tx, mut rx, mut expected) = settled(pages);
        let (reply, mut response) = oneshot::channel();
        let (done, mut completion) = oneshot::channel();
        tx.try_send(RibUpdate::RefreshPeerOutbound {
            peer: receiver(1),
            reply,
            done: Some(done),
        })
        .unwrap();
        let mut tx = Some(tx);
        let mut actor = Box::pin(manager.run_actor());
        let before = work("capture_mask_words");
        let keys = work("capture_pool_keys");
        let mut peak_rows = 0;
        let mut peak_visits = 0;
        let run = poll_fn(|cx| {
            let visits = work("initial_member_replay_visits");
            let result = actor.as_mut().poll(cx);
            peak_visits = peak_visits.max(work("initial_member_replay_visits") - visits);
            let mut sent = 0;
            while let Ok(page) = rx.try_recv() {
                assert_eq!(page.end_of_rib, []);
                assert!(page.unicast_withdrawals().next().is_none());
                for row in page.announce.iter() {
                    assert_eq!(
                        expected.remove(&row.prefix),
                        Some((row.peer, row.local_pref()))
                    );
                    sent += 1;
                }
            }
            peak_rows = peak_rows.max(sent);
            if tx.is_some() && completion.try_recv() == Err(TryRecvError::Closed) {
                response.try_recv().unwrap().unwrap();
                assert!(
                    expected.is_empty(),
                    "refresher released before the final row"
                );
                drop(tx.take());
                cx.waker().wake_by_ref();
            }
            result
        });
        let manager = tokio::time::timeout(Duration::from_secs(30), run)
            .await
            .unwrap();
        assert!(tx.is_none());
        let words = work("capture_mask_words") - before;
        let keys = work("capture_pool_keys") - keys;
        eprintln!(
            "pages={pages} capture keys={keys} words={words} peak rows={peak_rows} peak visits={peak_visits}"
        );
        assert_eq!(keys, usize::from(pages) * REGISTRATION_PAGE_SIZE);
        assert_eq!(
            words,
            (usize::from(pages) * REGISTRATION_PAGE_SIZE).div_ceil(64)
        );
        assert!(!manager.pending_group_admitted.contains_key(&receiver(1)));
        peak = peak.max(peak_rows).max(peak_visits);
    }
    assert!(peak <= REGISTRATION_PAGE_SIZE, "peak per poll {peak}");
}

pub(super) fn request(manager: &mut RibManager, peer: PeerId) -> oneshot::Receiver<()> {
    let (reply, mut response) = oneshot::channel();
    let (done, completion) = oneshot::channel();
    manager.handle_update(RibUpdate::RefreshPeerOutbound {
        peer,
        reply,
        done: Some(done),
    });
    response
        .try_recv()
        .expect("accepted before any page")
        .unwrap();
    completion
}

// The background worker paces on the replay, not on command acceptance.
#[test]
fn clean_force_releases_the_next_client_at_each_exit() {
    use crate::manager::initial_member_replay::PacedFallbackCause;

    enum Exit {
        Complete,
        Teardown,
        Full,
        Fallback,
    }
    for exit in [Exit::Complete, Exit::Teardown, Exit::Full, Exit::Fallback] {
        let (mut manager, _tx, mut rx, expected) = settled(4);
        let peer = receiver(1);
        let next = receiver(2);
        manager.initial_member_replays.min_routes = Some(usize::MAX);
        let mut other = join(&mut manager, next, 1, &DUAL);
        while other.try_recv().is_ok() {}
        manager.initial_member_replays.min_routes = Some(1);
        let mut done = request(&mut manager, peer);
        let page = first_page(&mut manager, &mut rx);
        manager.advance_pending_initial_registration();
        assert!(matches!(done.try_recv(), Err(TryRecvError::Empty)));
        assert!(other.is_empty());
        let mut sent = page.announce.len();
        drop(page);
        manager.wake_initial_member_replay();
        let mut held = Vec::new();
        match exit {
            Exit::Complete => {
                for _ in 0..100 {
                    manager.advance_pending_initial_registration();
                    while let Ok(page) = rx.try_recv() {
                        sent += page.announce.len();
                    }
                    manager.wake_initial_member_replay();
                    if !manager.is_initial_member_replay(peer) {
                        break;
                    }
                    assert!(matches!(done.try_recv(), Err(TryRecvError::Empty)));
                }
                assert_eq!(sent, expected.len());
            }
            Exit::Teardown => {
                manager.handle_update(RibUpdate::PeerDown {
                    peer,
                    session_id: 1,
                });
                drain_source_departure(&mut manager);
                assert!(!manager.force_outbound_peers.contains(&peer));
            }
            Exit::Full => {
                let sender = &manager.outbound_peers[&peer];
                held.extend(std::iter::from_fn(|| {
                    sender.clone().try_reserve_owned().ok()
                }));
                manager.advance_pending_initial_registration();
                assert!(manager.is_initial_member_replay(peer));
            }
            Exit::Fallback => {
                assert!(
                    !manager.recover_initial_member_replay(peer, PacedFallbackCause::MissingProof)
                );
                assert!(manager.force_outbound_peers.contains(&peer));
                assert!(manager.dirty_peers.contains(&peer));
            }
        }
        assert_eq!(done.try_recv(), Err(TryRecvError::Closed));
        let _next_done = request(&mut manager, next);
        assert!(manager.is_initial_member_replay(next));
        let _page = first_page(&mut manager, &mut other);
        assert!(rx.is_empty());
    }
}

/// The only source of a held route withdraws it after the request and
/// before the first page.
#[test]
fn withdrawal_before_the_first_page() {
    let (mut m, _tx, _) = fixture(V4_ROWS);
    m.first_group_build_min_routes = usize::MAX;
    let peer = receiver(1);
    let mut rx = join(&mut m, peer, 1, &DUAL);
    while rx.try_recv().is_ok() {}
    m.initial_member_replays.min_routes = Some(1);
    let mut done = request(&mut m, peer);
    let key = prefixes(77)[0];
    let mut update = test_routes_received(peer_v4(SOURCE), vec![]);
    let RibUpdate::RoutesReceived { withdrawn, .. } = &mut update else {
        unreachable!()
    };
    withdrawn.push((key, 0));
    m.handle_update(update);
    drain_route_chunks(&mut m);
    let mut gone = 0;
    for _ in 0..64 {
        while let Ok(page) = rx.try_recv() {
            gone += page
                .unicast_withdrawals()
                .filter(|(p, _)| *p == key)
                .count();
        }
        m.wake_initial_member_replay();
        m.advance_pending_initial_registration();
    }
    assert_eq!(done.try_recv(), Err(TryRecvError::Closed));
    assert_eq!(gone, 1, "withdrawals of the departed route");
}

/// A reload moves the client to a warm group while the refresher waits.
#[test]
fn paced_policy_move_keeps_the_pacing_signal() {
    let (mut m, _tx, _) = replay_fixture();
    let peer = receiver(1);
    m.first_group_build_min_routes = usize::MAX;
    m.initial_member_replays.min_routes = Some(usize::MAX);
    let mut rx = member(&mut m, peer, 64, false, false);
    let mut stay = member(&mut m, receiver(3), 64, false, false);
    let mut warm = member(&mut m, receiver(2), 64, true, false);
    while rx.try_recv().is_ok() || stay.try_recv().is_ok() || warm.try_recv().is_ok() {}
    m.initial_member_replays.min_routes = Some(1);
    let mut done = request(&mut m, peer);
    let first = first_page(&mut m, &mut rx);
    let (reply, mut result) = oneshot::channel();
    m.handle_update(RibUpdate::ApplyPacedExportPolicies {
        replacements: vec![crate::update::PeerExportPolicyReplacement {
            original_registration: None,
            peer,
            export_policy: Some(community_chain(TAG)),
        }],
        cost: None,
        reply,
    });
    assert!(result.try_recv().expect("policy answered").is_ok());
    assert_eq!(done.try_recv(), Err(TryRecvError::Empty));
    drop(first);
    let mut rows = BTreeMap::new();
    for _ in 0..256 {
        while let Ok(page) = rx.try_recv() {
            for row in page.announce.iter() {
                rows.insert(row.prefix, row.communities().to_vec());
            }
        }
        m.wake_initial_member_replay();
        m.advance_pending_initial_registration();
        m.resync_dirty_peers_bounded();
    }
    assert_eq!(done.try_recv(), Err(TryRecvError::Closed));
    assert_eq!(rows.len(), usize::from(V4_ROWS));
    assert!(rows.values().all(|c| c[..] == [TAG]));
}

// A dropped pacing receiver (the daemon timeout) cannot cancel the job.
// Even a full cohort of stalled refresh writers must leave a join slot.
#[test]
fn stalled_refreshes_leave_room_for_a_new_session() {
    use crate::manager::peer_lifecycle::MAX_JOIN_COHORT;
    let cap = u8::try_from(MAX_JOIN_COHORT).unwrap();
    let (mut m, _tx, expected) = fixture(1024);
    m.first_group_build_min_routes = usize::MAX;
    let mut feeds: Vec<_> = (1..=cap)
        .map(|i| {
            let mut rx = join(&mut m, receiver(i), 1, &DUAL);
            while rx.try_recv().is_ok() {}
            rx
        })
        .collect();
    m.initial_member_replays.min_routes = Some(1);
    let before = whole_table_units(&m);
    let mut held = Vec::new();
    for i in 1..=cap {
        let peer = receiver(i);
        drop(request(&mut m, peer));
        let feed = &mut feeds[usize::from(i - 1)];
        if m.is_initial_member_replay(peer) {
            held.push(first_page(&mut m, feed));
            m.advance_pending_initial_registration();
        } else {
            held.push(feed.try_recv().unwrap());
        }
    }
    let mut remaining = expected;
    let total = remaining.len();
    let mut ends = Vec::new();
    let before_join = whole_table_units(&m);
    let mut joining = join(&mut m, receiver(cap + 1), 1, &DUAL);
    for _ in 0..64 {
        m.wake_initial_member_replay();
        m.advance_pending_initial_registration();
        while let Ok(page) = joining.try_recv() {
            assert!(page.announce.len() <= REGISTRATION_PAGE_SIZE);
            for row in page.announce.iter() {
                assert_eq!(
                    remaining.remove(&row.prefix),
                    Some((row.peer, row.local_pref()))
                );
            }
            ends.extend(page.end_of_rib);
        }
        if ends.len() == DUAL.len() {
            break;
        }
    }
    assert_eq!(remaining.len(), 0, "join waited behind stalled writers");
    assert_eq!(ends, DUAL);
    assert_eq!(whole_table_units(&m), before_join);
    assert_eq!(before_join[1..], before[1..]);
    assert!(
        held[..held.len() - 1]
            .iter()
            .all(|page| page.announce.len() <= REGISTRATION_PAGE_SIZE)
    );
    assert_eq!(held.last().unwrap().announce.len(), total);
    assert_paced_fallbacks(&m.metrics, &[("grouped_resync", "replay_cap", 1.0)]);
    let first = held.swap_remove(0).announce.len();
    let mut sent = first;
    for _ in 0..64 {
        m.wake_initial_member_replay();
        m.advance_pending_initial_registration();
        while let Ok(page) = feeds[0].try_recv() {
            sent += page.announce.len();
        }
    }
    assert_eq!(sent, total);
    assert!(!m.is_initial_member_replay(receiver(1)));
}

#[test]
fn direct_refresh_leaves_proof_room_for_a_join() {
    use crate::manager::update_groups::admitted_recovery::PEER_LIMIT_BYTES;
    let (mut m, _tx, mut rx, expected) = settled(2);
    let peer = receiver(1);
    // Room for this capture but less than one full peer charge afterwards.
    let ledger = &mut m.pending_group_admitted;
    ledger.set_test_daemon_limit(ledger.bytes() + PEER_LIMIT_BYTES + 4096);
    assert!(ledger.has_full_replay_room());
    let mut done = request(&mut m, peer);
    assert_eq!(done.try_recv(), Err(TryRecvError::Closed));
    let held = rx.try_recv().unwrap();
    assert_eq!(held.announce.len(), expected.len());
    assert!(!m.is_initial_member_replay(peer));
    assert!(m.pending_group_admitted.has_full_replay_room());
    assert!(!m.pending_group_admitted.contains_key(&peer));
    assert_paced_fallbacks(&m.metrics, &[("grouped_resync", "proof_budget", 1.0)]);
}

#[derive(Clone, Copy, Debug)]
enum CloseAt {
    Before,
    Mid,
    Sweep,
    Restarted,
}

fn close_during_force(at: CloseAt) {
    let (mut m, _tx, mut rx, expected) = settled(12);
    m.initial_member_replays.min_routes = None;
    let peer = receiver(1);
    let mut done = request(&mut m, peer);
    // Keep the first envelope's latch live. There is room behind it.
    let page = matches!(at, CloseAt::Mid).then(|| first_page(&mut m, &mut rx));
    if matches!(at, CloseAt::Sweep) {
        for _ in 0..128 {
            m.advance_pending_initial_registration();
            while rx.try_recv().is_ok() {}
            m.wake_initial_member_replay();
            if m.initial_member_replay_sweeping(peer) {
                break;
            }
        }
        assert!(m.initial_member_replay_sweeping(peer));
    }
    let mut keys = vec![prefixes(77)[1]];
    if let Some(page) = &page {
        keys[0] = page.announce[0].prefix;
        keys.push(
            *expected
                .keys()
                .find(|key| !page.announce.iter().any(|row| row.prefix == **key))
                .unwrap(),
        );
    }
    let mut update = test_routes_received(peer_v4(SOURCE), vec![]);
    let RibUpdate::RoutesReceived { withdrawn, .. } = &mut update else {
        unreachable!()
    };
    withdrawn.extend(keys.iter().map(|&key| (key, 0)));
    m.handle_update(update);
    drain_route_chunks(&mut m);
    assert!(rx.is_empty());
    assert!(m.is_initial_member_replay(peer));
    let (reply, mut ack) = oneshot::channel();
    m.handle_update(RibUpdate::BeginClose { reply });
    ack.try_recv().unwrap();
    assert!(
        m.is_initial_member_replay(peer),
        "close finished the resend"
    );
    let mut gone = Vec::new();
    while let Ok(batch) = rx.try_recv() {
        assert!(batch.announce.is_empty() && batch.end_of_rib.is_empty());
        gone.extend(batch.unicast_withdrawals().copied());
    }
    keys.sort_unstable();
    gone.sort_unstable();
    assert_eq!(
        gone,
        keys.into_iter().map(|key| (key, 0)).collect::<Vec<_>>()
    );
    // Credit returns while the daemon is still draining other work.
    drop(page);
    for _ in 0..128 {
        m.wake_initial_member_replay();
        m.advance_pending_initial_registration();
        assert!(rx.is_empty(), "resend continued after BeginClose");
    }
    assert_eq!(done.try_recv(), Err(TryRecvError::Closed));
}

#[test]
fn begin_close_before_first_forced_page() {
    close_during_force(CloseAt::Before);
}

#[test]
fn begin_close_mid_forced_replay() {
    close_during_force(CloseAt::Mid);
}

#[test]
fn begin_close_during_forced_sweep() {
    close_during_force(CloseAt::Sweep);
}

// A small forced resend must not change the ordinary shutdown guarantee.
#[tokio::test(start_paused = true)]
async fn below_threshold_close_after_a_missed_withdrawal() {
    let close = |force: bool, full: bool| {
        let (mut m, _tx, _) = fixture(80);
        m.first_group_build_min_routes = usize::MAX;
        m.initial_member_replays.min_routes = None;
        let peer = receiver(1);
        let mut rx = join(&mut m, peer, 1, &DUAL);
        let key = prefixes(77)[0];
        let sent = |rx: &mut mpsc::Receiver<OutboundRouteUpdate>| {
            let mut found = false;
            while let Ok(page) = rx.try_recv() {
                found |= page.announce.iter().any(|row| row.prefix == key);
            }
            found
        };
        assert!(sent(&mut rx));
        if force {
            drop(request(&mut m, peer));
            assert!(sent(&mut rx));
        }
        let sender = m.outbound_peers[&peer].clone();
        let permits = full.then(|| sender.try_reserve_many(sender.capacity()).unwrap());
        let mut update = test_routes_received(peer_v4(SOURCE), vec![]);
        let RibUpdate::RoutesReceived { withdrawn, .. } = &mut update else {
            unreachable!()
        };
        withdrawn.push((key, 0));
        m.handle_update(update);
        drain_route_chunks(&mut m);
        assert_eq!(m.dirty_peers.contains(&peer), full);
        drop(permits);
        let _end = run_shutdown(m, ShutdownSignal::BeginClose, vec![]);
        let mut gone = 0;
        while let Ok(page) = rx.try_recv() {
            gone += page
                .unicast_withdrawals()
                .filter(|(p, _)| *p == key)
                .count();
        }
        gone
    };
    for full in [false, true] {
        let ordinary = close(false, full);
        // Shutdown doesn't run a dirty peer's unicast resync, even when
        // the channel has reopened (rib-lifecycle.md, Shutdown).
        assert_eq!(ordinary, usize::from(!full));
        assert_eq!(close(true, full), ordinary);
    }
}

#[test]
fn acceptance_does_not_wait_for_a_session_holding_its_first_page() {
    for one_turn in [true, false] {
        let (mut m, _tx, mut rx, _) = settled(8);
        m.initial_member_replays.resync_in_one_turn = one_turn;
        // `request` requires acceptance before the first page.
        let mut done = request(&mut m, receiver(1));
        // The synchronous control emits the entire table in one envelope.
        let mut held = None;
        for _ in 0..16 {
            if held.is_none() {
                held = rx.try_recv().ok();
            }
            m.wake_initial_member_replay();
            m.advance_pending_initial_registration();
            m.resync_dirty_peers_bounded();
        }
        assert!(held.is_some());
        let expected = if one_turn {
            TryRecvError::Closed
        } else {
            TryRecvError::Empty
        };
        assert_eq!(done.try_recv(), Err(expected), "one_turn={one_turn}");
    }
}

#[tokio::test(start_paused = true)]
async fn pacing_signal_follows_rewinds_and_ends_with_the_writer_or_manager() {
    enum Exit {
        SecondForce,
        Lag,
        WriterGone,
        Close,
    }
    for exit in [Exit::SecondForce, Exit::Lag, Exit::WriterGone, Exit::Close] {
        let (mut m, _tx, mut rx, _) = settled(4);
        let peer = receiver(1);
        let mut done = request(&mut m, peer);
        let page = first_page(&mut m, &mut rx);
        assert_eq!(done.try_recv(), Err(TryRecvError::Empty));
        match exit {
            Exit::SecondForce => {
                let mut second = request(&mut m, peer);
                assert_eq!(second.try_recv(), Err(TryRecvError::Closed));
                assert_eq!(done.try_recv(), Err(TryRecvError::Empty));
                drop(page);
                for _ in 0..64 {
                    while rx.try_recv().is_ok() {}
                    m.wake_initial_member_replay();
                    m.advance_pending_initial_registration();
                    if !m.is_initial_member_replay(peer) {
                        break;
                    }
                }
                assert!(!m.is_initial_member_replay(peer));
            }
            Exit::Lag => {
                drop(page);
                for _ in 0..64 {
                    if !m.is_initial_member_replay(peer) {
                        break;
                    }
                    drop(request(&mut m, peer));
                    while rx.try_recv().is_ok() {}
                    m.wake_initial_member_replay();
                    m.advance_pending_initial_registration();
                }
                assert_paced_fallbacks(
                    &m.metrics,
                    &[
                        ("grouped_resync", "forced_resync", 8.0),
                        ("grouped_resync", "lag", 1.0),
                    ],
                );
            }
            Exit::WriterGone => {
                drop(rx);
                drop(page);
                m.wake_initial_member_replay();
                m.advance_pending_initial_registration();
            }
            Exit::Close => {
                let end = run_shutdown(m, ShutdownSignal::BeginClose, vec![]);
                drop(page);
                drop(end);
            }
        }
        assert_eq!(done.try_recv(), Err(TryRecvError::Closed));
    }
}

/// A neighbor that keeps routes across the restart must not keep one that
/// left, or that a replacement made too large to send, just before the close
/// or while sessions still drain after it.
#[test]
fn close_withdraws_a_route_the_stopped_resend_can_no_longer_send() {
    use crate::manager::initial_member_replay::PacedFallbackCause;
    use crate::manager::tests::exportability::MockExactExportEncoder;
    use crate::update::ExactExportKey;

    let close = |at: CloseAt, late: bool, too_large: bool, key: Prefix| {
        let (mut m, _tx, mut rx, _) = settled(12);
        let peer = receiver(1);
        let encoder = MockExactExportEncoder::accepting(1);
        m.peer_export_encoders.insert(peer, encoder.clone());
        let _done = request(&mut m, peer);
        let page = matches!(at, CloseAt::Mid).then(|| first_page(&mut m, &mut rx));
        if matches!(at, CloseAt::Sweep | CloseAt::Restarted) {
            for _ in 0..128 {
                if m.initial_member_replay_sweeping(peer) {
                    break;
                }
                while rx.try_recv().is_ok() {}
                m.wake_initial_member_replay();
                m.advance_pending_initial_registration();
            }
            assert!(m.initial_member_replay_sweeping(peer));
            while rx.try_recv().is_ok() {}
        }
        let change = |m: &mut RibManager| {
            let update = if too_large {
                encoder.set_profile(1, [ExactExportKey::Unicast(key, 0)]);
                test_routes_received(peer_v4(SOURCE), vec![route(key, SOURCE, 125)])
            } else {
                let mut update = test_routes_received(peer_v4(SOURCE), vec![]);
                let RibUpdate::RoutesReceived { withdrawn, .. } = &mut update else {
                    unreachable!()
                };
                withdrawn.push((key, 0));
                update
            };
            m.handle_update(update);
            drain_route_chunks(m);
        };
        if !late {
            change(&mut m);
        }
        if matches!(at, CloseAt::Restarted) {
            assert!(m.recover_initial_member_replay(peer, PacedFallbackCause::ScanRepairLimit));
        }
        let (reply, mut ack) = oneshot::channel();
        m.handle_update(RibUpdate::BeginClose { reply });
        ack.try_recv().unwrap();
        if late {
            assert!(m.is_initial_member_replay(peer));
            assert!(rx.is_empty());
            change(&mut m);
        }
        drop(page);
        let mut gone = Vec::new();
        for _ in 0..16 {
            while let Ok(batch) = rx.try_recv() {
                assert!(batch.announce.is_empty() && batch.end_of_rib.is_empty());
                gone.extend(batch.unicast_withdrawals().copied());
            }
            m.wake_initial_member_replay();
            m.advance_pending_initial_registration();
        }
        gone == [(key, 0)]
    };
    let mut kept = Vec::new();
    for at in [
        CloseAt::Before,
        CloseAt::Mid,
        CloseAt::Sweep,
        CloseAt::Restarted,
    ] {
        for late in [false, true] {
            for too_large in [false, true] {
                for key in prefixes(77) {
                    if !close(at, late, too_large, key) {
                        kept.push((at, late, too_large, key));
                    }
                }
            }
        }
    }
    assert!(kept.is_empty(), "(at, late, too large, key): {kept:?}");
}

/// A release of IPv6 routes restarts an IPv4 client's resend once per page.
/// Pages that follow the close must not use up its restarts: the client would
/// wait for a resync that never runs and miss each later withdrawal.
#[test]
fn a_release_after_the_close_keeps_a_stopped_resend_reachable() {
    const V4: (Afi, Safi) = (Afi::Ipv4, Safi::Unicast);
    const V6: (Afi, Safi) = (Afi::Ipv6, Safi::Unicast);
    let waiter = peer_v4(Ipv4Addr::new(192, 0, 2, 9));
    let rows = 16 * u16::try_from(REGISTRATION_PAGE_SIZE).unwrap();
    let (m, _tx, _) = fixture(0);
    let mut m = m.with_selection_deferral(crate::SelectionDeferralConfig {
        timeout: Duration::from_secs(30),
        waiters: vec![crate::SelectionDeferralWaiterConfig {
            peer: waiter.into(),
            families: vec![V6],
        }],
    });
    m.handle_update(RibUpdate::SetPeerGracefulRestartContext {
        peer: waiter,
        session_id: 1,
        peer_restart_state: false,
        peer_gr_helper: true,
        peer_restart_time: 120,
        peer_gr_families: vec![V6],
        peer_enhanced_refresh: true,
        peer_llgr_families: vec![],
        local_llgr_stale_time: 0,
    });
    register_test_peer(&mut m, waiter, 1);
    let table = (0..rows).flat_map(prefixes);
    m.handle_update(test_routes_received(
        peer_v4(SOURCE),
        table.map(|prefix| route(prefix, SOURCE, 100)).collect(),
    ));
    drain_route_chunks(&mut m);
    assert!(m.selection_deferred(V6));
    m.first_group_build_min_routes = usize::MAX;
    let peer = receiver(1);
    m.initial_member_replays.min_routes = Some(usize::MAX);
    let mut rx = join(&mut m, peer, 1, &[V4]);
    assert!(!m.is_initial_member_replay(peer));
    while rx.try_recv().is_ok() {}
    m.initial_member_replays.min_routes = Some(1);
    let _done = request(&mut m, peer);
    assert!(m.is_initial_member_replay(peer));

    m.handle_update(RibUpdate::EndOfRib {
        peer: waiter,
        session_id: 1,
        afi: V6.0,
        safi: V6.1,
    });
    let before = work("release_fanout");
    let restarts = || work("release_fanout") - before;
    let limit = usize::from(crate::manager::initial_member_replay::MAX_REARMS);
    for _ in 0..10_000 {
        if restarts() == limit {
            break;
        }
        while rx.try_recv().is_ok() {}
        m.wake_initial_member_replay();
        m.advance_pending_initial_registration();
        m.advance_unicast_release();
    }
    assert!(restarts() == limit && m.unicast_release_runnable());
    // The resend takes the last restart before the close.
    m.advance_pending_initial_registration();
    let (reply, mut ack) = oneshot::channel();
    m.handle_update(RibUpdate::BeginClose { reply });
    ack.try_recv().unwrap();
    for _ in 0..10_000 {
        if !m.unicast_release_runnable() {
            break;
        }
        m.advance_unicast_release();
    }
    assert!(!m.unicast_release_runnable());
    while rx.try_recv().is_ok() {}
    let key = prefixes(77)[0];
    let mut update = test_routes_received(peer_v4(SOURCE), vec![]);
    let RibUpdate::RoutesReceived { withdrawn, .. } = &mut update else {
        unreachable!()
    };
    withdrawn.push((key, 0));
    m.handle_update(update);
    drain_route_chunks(&mut m);
    let gone: Vec<_> = std::iter::from_fn(|| rx.try_recv().ok())
        .flat_map(|batch| batch.unicast_withdrawals().copied().collect::<Vec<_>>())
        .collect();
    assert_eq!(gone, [(key, 0)]);
}
