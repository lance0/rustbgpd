use super::*;
use crate::ingest_budget::IngestBudget;
use crate::manager::tests::lifecycle::test_routes_received;
use crate::update::PeerExportPolicyReplacement;

async fn admit_policy(
    manager: &mut RibManager,
    primary: &mpsc::Sender<RibUpdate>,
    general: &mpsc::Sender<RibUpdate>,
    on_general: bool,
    update: RibUpdate,
) {
    if on_general {
        general.try_send(update).unwrap();
        manager.drain_queries(1);
    } else {
        primary.try_send(update).unwrap();
        assert!(manager.drain_ready_updates().await);
    }
}

// Check the entire prefix stream, including a forbidden announce followed by a withdrawal.
fn assert_marker(
    receiver: &mut mpsc::Receiver<OutboundRouteUpdate>,
    expected: &Route,
    announcements: usize,
) {
    let mut seen = 0;
    while let Ok(update) = receiver.try_recv().map(delivered) {
        assert!(
            update
                .unicast_withdrawals()
                .all(|(prefix, _)| *prefix != expected.prefix)
        );
        for (i, row) in update.announce.iter().enumerate() {
            if row.prefix == expected.prefix && update.announce_source_exclusion != Some(row.peer) {
                assert_eq!(row.peer, expected.peer);
                assert_eq!(row.path_id, expected.path_id);
                assert_eq!(row.next_hop, expected.next_hop);
                assert_eq!(row.attributes, expected.attributes);
                assert!(update.next_hop_override.get(i).is_none_or(Option::is_none));
                seen += 1;
            }
        }
    }
    assert_eq!(seen, announcements);
}

#[tokio::test]
async fn routes_pass_an_optional_prepare_and_follow_an_effective_policy_on_either_lane() {
    for restore in [false, true] {
        let (mut manager, peers, mut receivers) = rs_fixture(2, 8);
        let (primary, rx) = mpsc::channel(16);
        manager.rx = rx;
        let (general, rx) = mpsc::channel(16);
        manager.query_rx = rx;
        let active = one_prefix_chain(0xFDE8_2102);
        let (source, _) = complete_prestage(&mut manager, peers[0], &active);
        commit_fenced(&mut manager, &peers, &active);
        let (reply, mut prepared) = oneshot::channel();
        admit_policy(
            &mut manager,
            &primary,
            &general,
            !restore,
            RibUpdate::PrepareExportPolicyDestination {
                preparation: None,
                peer: peers[0],
                export_policy: Some(one_prefix_chain(0xFDE8_2101)),
                reply,
            },
        )
        .await;
        let before = source_route(40, 137, false);
        // The reload's deferred refresh replies put EoR on the primary FIFO.
        // Its source differs from the pending Prepare target.
        primary
            .try_send(RibUpdate::EndOfRib {
                peer: peers[1],
                session_id: 0,
                afi: Afi::Ipv4,
                safi: Safi::Unicast,
            })
            .unwrap();
        primary
            .try_send(test_routes_received(before.peer, vec![before.clone()]))
            .unwrap();
        assert!(
            manager.drain_ready_updates().await,
            "the unrelated EoR was held"
        );
        assert!(
            manager.drain_ready_updates().await,
            "the marker waited behind the EoR"
        );
        drain_route_chunks(&mut manager);
        for receiver in &mut receivers {
            assert_marker(receiver, &before, 1);
        }
        assert_eq!(manager.transition_source_retiring(), Some(source));
        assert!(matches!(
            prepared.try_recv(),
            Err(oneshot::error::TryRecvError::Empty)
        ));

        let after = source_route(41, 181, false);
        let deny = deny_chain(fixture_prefix(41));
        let replacements = vec![PeerExportPolicyReplacement {
            original_registration: None,
            peer: peers[0],
            export_policy: Some(deny.clone()),
        }];
        let (reply, response) = oneshot::channel();
        let policy = if restore {
            RibUpdate::RestorePacedExportPolicies {
                replacements,
                cost: None,
                reply,
            }
        } else {
            RibUpdate::ApplyPacedExportPolicies {
                replacements,
                cost: None,
                reply,
            }
        };
        // A restore remains mandatory when the caller leaves.
        let forward = (!restore).then_some(response);
        admit_policy(&mut manager, &primary, &general, restore, policy).await;
        let later_eor = RibUpdate::EndOfRib {
            peer: peers[1],
            session_id: 0,
            afi: Afi::Ipv4,
            safi: Safi::Unicast,
        };
        primary.try_send(later_eor).unwrap();
        primary
            .try_send(test_routes_received(after.peer, vec![after.clone()]))
            .unwrap();
        assert!(
            !manager.drain_ready_updates().await,
            "an effective policy orders the later EoR"
        );
        drain_route_chunks(&mut manager);
        let actor = tokio::spawn(manager.run_actor());
        let manager = finish_actor(primary, actor).await;
        if let Some(response) = forward {
            assert_eq!(response.await.unwrap().unwrap().applied, 1);
        }
        assert_eq!(manager.export_policy_for(peers[0]), Some(&deny));
        assert_marker(&mut receivers[0], &after, 0);
        assert_marker(&mut receivers[1], &after, 1);
    }
}

// Poll the real actor once at a time. Record both the RIB's selected marker
// and the first copy of each announced prefix on an established receiver.
fn observe_retirement_input(
    mut manager: RibManager,
    receivers: &mut [mpsc::Receiver<OutboundRouteUpdate>],
    marker: &Route,
    permits: &[(Prefix, Arc<IngestBudget>)],
) -> Vec<(Prefix, usize, usize, Option<usize>)> {
    use std::future::Future;
    use std::sync::{
        Mutex,
        atomic::{AtomicUsize, Ordering},
    };
    use std::task::{Context, Waker};

    let (general, queries) = mpsc::channel(4);
    manager.query_rx = queries;
    let mut applied = None;
    let poll = Arc::new(AtomicUsize::new(0));
    let dispatches = Arc::new(Mutex::new(Vec::new()));
    manager.test_primary_update_hook = Some(Arc::new({
        let poll = Arc::clone(&poll);
        let dispatches = Arc::clone(&dispatches);
        move |update| {
            let announced = match update {
                RibUpdate::RoutesReceived { announced, .. } => announced,
                RibUpdate::WireRoutesReceived(batch) => &batch.announced,
                _ => return,
            };
            dispatches
                .lock()
                .unwrap()
                .push((announced[0].prefix, poll.load(Ordering::Relaxed)));
        }
    }));
    let mut actor = Box::pin(manager.run_actor());
    let mut sent = std::collections::HashMap::new();
    let mut finished = std::collections::HashMap::new();
    for turn in 1..=100 {
        let (reply, mut best) = oneshot::channel();
        general
            .try_send(RibUpdate::LookupBestPath {
                prefix: marker.prefix,
                reply,
            })
            .unwrap();
        poll.store(turn, Ordering::Relaxed);
        assert!(
            actor
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
        let selected = best
            .try_recv()
            .expect("general query served at every primary seam")
            .expect("preseeded prefix")
            .best
            .expect("installed best");
        assert_eq!(selected.peer, marker.peer);
        if selected.local_pref() == marker.local_pref() {
            applied.get_or_insert(turn);
        }
        for receiver in receivers.iter_mut() {
            while let Ok(update) = receiver.try_recv().map(delivered) {
                for row in update.announce.iter() {
                    if update.announce_source_exclusion != Some(row.peer) {
                        sent.entry(row.prefix).or_insert(turn);
                    }
                }
            }
        }
        for (key, budget) in permits {
            if budget.unfinished() == 0 {
                finished.entry(*key).or_insert(turn);
            }
        }
        if applied.is_some() {
            break;
        }
    }
    // Units share a poll within the flush budget, and a poll's query is
    // answered at its first unit seam: it reads the marker one poll after the
    // poll that applied it.
    assert_eq!(
        applied,
        Some(finished[&marker.prefix] + 1),
        "RIB application"
    );
    dispatches
        .lock()
        .unwrap()
        .iter()
        .map(|(key, turn)| (*key, *turn, finished[key], sent.get(key).copied()))
        .collect()
}

/// Populate every replying session before committing the new policy. A normal
/// refresh repeats the identical values. The changed-input control must also
/// distribute its new value on the matching receiver.
fn seeded_refresh_replies(
    manager: &mut RibManager,
    receivers: &mut [mpsc::Receiver<OutboundRouteUpdate>],
    answers: u8,
    unchanged: bool,
) -> Vec<Vec<Route>> {
    (0..answers)
        .map(|i| {
            let peer = peer_v4(Ipv4Addr::new(192, 0, 2, 80 + i));
            register_test_peer(manager, peer, 0);
            let first = 40 + 17 * i;
            let make = |lp| {
                (first..first + 17)
                    .map(|k| {
                        let mut route = source_route(k, lp, false);
                        set_peer(&mut route, peer);
                        if lp == 150 {
                            AttrSet::edit(&mut route.attributes, |attrs| {
                                attrs.push(PathAttribute::Communities(vec![0xFE4C_0011]));
                            });
                        }
                        route
                    })
                    .collect::<Vec<_>>()
            };
            let seed = make(100);
            manager.handle_update(test_routes_received(peer, seed.clone()));
            drain_route_chunks(manager);
            for receiver in receivers.iter_mut() {
                while receiver.try_recv().map(delivered).is_ok() {}
            }
            if unchanged { seed } else { make(150) }
        })
        .collect()
}

fn send_metered_answer(
    tx: &mpsc::Sender<RibUpdate>,
    rows: Vec<Route>,
    history: bool,
) -> (Prefix, Arc<IngestBudget>) {
    let first = rows.first().unwrap();
    let (peer, key, count) = (first.peer, first.prefix, rows.len());
    let update = test_routes_received(peer, rows);
    let update = if history {
        RibUpdate::WireRoutesReceived(crate::update::WireRoutesReceived::new(update, 0))
    } else {
        update
    };
    let permit = IngestBudget::new();
    tx.try_send(update.metered(&permit)).unwrap();
    assert_eq!(permit.unfinished(), count);
    (key, permit)
}

#[tokio::test(start_paused = true)]
async fn a_ready_refresh_answer_applies_its_first_chunk_before_yielding_for_optional_retirement() {
    let mut measured = Vec::new();
    for (answers, strict_fifo, history, unchanged) in [
        (1, false, false, true),
        (8, false, false, true),
        (8, true, false, true),
        (8, false, true, false),
        (8, false, false, false),
    ] {
        let (mut manager, peers, mut receivers) = rs_fixture(2, 32);
        manager.parked.strict_fifo = strict_fifo;
        let replies = seeded_refresh_replies(&mut manager, &mut receivers, answers, unchanged);
        let other = peer_v4(Ipv4Addr::new(192, 0, 2, 43));
        register_test_peer(&mut manager, other, 0);
        let mut seed = source_route(220, 100, false);
        set_peer(&mut seed, other);
        manager.handle_update(test_routes_received(seed.peer, vec![seed]));
        drain_route_chunks(&mut manager);
        let active = one_prefix_chain(0xFDE8_2102);
        complete_prestage(&mut manager, peers[0], &active);
        commit_fenced(&mut manager, &peers, &active);
        assert!(manager.transition_source_retiring().is_some());
        // Give the populated OLD owner's primary sequence its normal optional
        // service slot, independent of machine speed.
        manager.flush_poll_budget = std::time::Duration::MAX;
        for rx in &mut receivers {
            while rx.try_recv().map(delivered).is_ok() {}
        }
        let (tx, rx) = mpsc::channel(32);
        manager.rx = rx;
        let mut permits = Vec::new();
        for rows in replies {
            let peer = rows[0].peer;
            permits.push(send_metered_answer(&tx, rows, history));
            tx.try_send(RibUpdate::EndOfRib {
                peer,
                session_id: 0,
                afi: Afi::Ipv4,
                safi: Safi::Unicast,
            })
            .unwrap();
        }
        let mut marker = source_route(220, 150, false);
        set_peer(&mut marker, other);
        AttrSet::edit(&mut marker.attributes, |attrs| {
            attrs.push(PathAttribute::Communities(vec![0xFE4C_0012]));
        });
        permits.push(send_metered_answer(&tx, vec![marker.clone()], history));
        let observations = observe_retirement_input(manager, &mut receivers, &marker, &permits);
        let (last, _, marker_poll, emitted) = *observations.last().unwrap();
        assert_eq!(last, marker.prefix);
        // Changed replies applied in the same poll fill the fixture's
        // eight-slot receivers first, so the marker's emission waits for
        // the resync timer, which this paused poll loop never advances.
        if unchanged {
            assert_eq!(emitted, Some(marker_poll));
        }
        assert_eq!(observations.len(), permits.len());
        let mut lag = Vec::new();
        for ((key, started, finished, emitted), (expected, budget)) in
            observations[..usize::from(answers)].iter().zip(&permits)
        {
            assert_eq!(key, expected);
            assert_eq!(budget.unfinished(), 0);
            assert_eq!(*emitted, (!unchanged).then_some(*finished));
            lag.push(finished - started);
        }
        eprintln!(
            "post-commit replies={answers} strict_fifo={strict_fifo} wire_history={history} unchanged={unchanged} marker_poll={marker_poll} dispatch_to_settle={lag:?}"
        );
        measured.push((answers, lag, marker_poll));
    }
    for (answers, lag, marker_poll) in measured {
        assert_eq!(
            lag,
            vec![0; usize::from(answers)],
            "the admitted FIFO replies each finish their chunk before yielding"
        );
        assert_eq!(
            marker_poll, 1,
            "replies, EoRs and the marker share one poll within the flush budget"
        );
    }
}

fn queue_retirement_batch_and_successor(
    manager: &mut RibManager,
    tx: &mpsc::Sender<RibUpdate>,
    rows: usize,
    follows_with_eor: bool,
    closes_prior_window: bool,
) -> Ipv4Prefix {
    if closes_prior_window {
        manager.distribution_window_limits.messages = 2;
        tx.try_send(test_routes_received(peer_v4(SOURCE), vec![]))
            .unwrap();
        manager.handle_update(test_routes_received(
            peer_v4(SOURCE),
            vec![source_route(219, 100, false)],
        ));
        assert!(manager.process_next_route_chunk());
        assert_eq!(manager.distribution_window.messages, 1);
        assert_eq!(manager.pending_route_batches.len(), 1);
    }
    let sentinel = fixture_prefix(230);
    let source = if rows > crate::manager::ROUTES_RECEIVED_CHUNK_SIZE {
        register_test_peer(manager, peer_v4(OVERLAP_RESTARTER), 0);
        seed_overlap_restart(manager, sentinel);
        OVERLAP_RESTARTER
    } else {
        SOURCE
    };
    let routes = (0..u32::try_from(rows).unwrap())
        .map(|i| {
            let prefix = Ipv4Prefix::new(Ipv4Addr::from(0xc612_8000 + i), 32);
            crate::test_support::make_route_with_lp(prefix, source, 100)
        })
        .collect();
    tx.try_send(test_routes_received(peer_v4(source), routes))
        .unwrap();
    let next = if follows_with_eor {
        retirement_eor(peer_v4(source))
    } else {
        test_routes_received(peer_v4(SOURCE), vec![source_route(221, 100, false)])
    };
    tx.try_send(next).unwrap();
    sentinel
}

#[tokio::test(start_paused = true)]
async fn optional_retirement_keeps_query_seams_and_one_chunk_per_unit() {
    use std::future::Future;
    use std::task::{Context, Waker};
    let limit = crate::manager::ROUTES_RECEIVED_CHUNK_SIZE;
    // A following ordinary UPDATE keeps its existing coalescing opportunity;
    // a large preceding batch keeps each full chunk in a separate unit. Units
    // share a poll within the flush budget, and a poll's query is answered at
    // its first unit seam, so the second poll's query reads the rest.
    for (rows, follows_with_eor, closes_prior_window, increments) in [
        (limit, true, false, vec![limit, 0]),
        (573, true, false, vec![573, 0]),
        (limit + 1, true, false, vec![limit, 0]),
        (17, false, false, vec![0, 18]),
        (17, true, true, vec![0, 17]),
    ] {
        let (mut manager, peers, _receivers) = rs_fixture(2, 4);
        let active = one_prefix_chain(0xFDE8_2102);
        complete_prestage(&mut manager, peers[0], &active);
        commit_fenced(&mut manager, &peers, &active);
        assert!(manager.transition_source_retiring().is_some());
        manager.flush_poll_budget = std::time::Duration::MAX;
        crate::manager::tests::distribution_window::untimed_window(&mut manager);
        let (tx, rx) = mpsc::channel(4);
        manager.rx = rx;
        let (general, queries) = mpsc::channel(4);
        manager.query_rx = queries;
        let sentinel = queue_retirement_batch_and_successor(
            &mut manager,
            &tx,
            rows,
            follows_with_eor,
            closes_prior_window,
        );
        let mut last_count = manager.loc_rib.len();
        let mut actor = Box::pin(manager.run_actor());
        for (poll, expected) in increments.into_iter().enumerate() {
            let (reply, mut count) = oneshot::channel();
            general
                .try_send(RibUpdate::QueryLocRibCount { reply })
                .unwrap();
            let (reply, mut stale) = oneshot::channel();
            if rows > limit {
                general
                    .try_send(RibUpdate::LookupBestPath {
                        prefix: Prefix::V4(sentinel),
                        reply,
                    })
                    .unwrap();
            }
            let before = group_work();
            assert!(
                actor
                    .as_mut()
                    .poll(&mut Context::from_waker(Waker::noop()))
                    .is_pending()
            );
            // An independent general query served after this poll's route work.
            let received = count
                .try_recv()
                .expect("query answered in each service unit");
            assert_eq!(
                received - last_count,
                expected,
                "rows={rows}, following EoR={follows_with_eor}"
            );
            // Retirement pages wait for the queued units: at most the one
            // page after the drain shares the first poll.
            assert!(work_since(&before, "optional_retirement_pages") <= 1);
            if rows > limit {
                let best = stale.try_recv().unwrap();
                if poll == 0 {
                    assert!(
                        best.unwrap().best.unwrap().is_stale,
                        "queued EoR must leave the stale route installed"
                    );
                } else {
                    // The second chunk added one row and the EoR after it
                    // retired exactly the unrefreshed sentinel.
                    assert!(best.is_none());
                }
            }
            last_count = received;
        }
    }
}

fn retirement_input_fixture() -> (
    RibManager,
    mpsc::Sender<RibUpdate>,
    Vec<mpsc::Receiver<OutboundRouteUpdate>>,
) {
    let (mut manager, peers, receivers) = rs_fixture(2, 4);
    let policy = one_prefix_chain(0xFDE8_2102);
    complete_prestage(&mut manager, peers[0], &policy);
    commit_fenced(&mut manager, &peers, &policy);
    assert!(manager.transition_source_retiring().is_some());
    crate::manager::tests::distribution_window::untimed_window(&mut manager);
    let (tx, rx) = mpsc::channel(8);
    manager.rx = rx;
    (manager, tx, receivers)
}

fn retirement_eor(peer: PeerId) -> RibUpdate {
    RibUpdate::EndOfRib {
        peer,
        session_id: 0,
        afi: Afi::Ipv4,
        safi: Safi::Unicast,
    }
}

#[tokio::test(start_paused = true)]
async fn retirement_chunk_start_leaves_a_passed_session_end_at_the_head() {
    let (mut manager, tx, _receivers) = retirement_input_fixture();
    let other = peer_v4(OVERLAP_RESTARTER);
    register_test_peer(&mut manager, other, 0);
    tx.try_send(RibUpdate::PeerDown {
        peer: other,
        session_id: 0,
    })
    .unwrap();
    let (key, permit) = send_metered_answer(&tx, vec![source_route(210, 200, false)], false);
    assert!(manager.drain_primary_unit(true).await);
    assert_eq!(
        crate::manager::tests::inbound_overtake::overtakes(&manager),
        [("drain".to_owned(), 1.0)]
    );
    assert!(
        matches!(manager.parked.peek(&mut manager.rx), Some(RibUpdate::PeerDown { peer, .. }) if *peer == other)
    );
    assert!(manager.loc_rib.get(&key).is_none());
    assert_eq!(permit.unfinished(), 1);
    assert!(manager.drain_primary_unit(true).await);
    assert_eq!(permit.unfinished(), 0);
    assert!(manager.loc_rib.get(&key).is_some());
}

#[tokio::test(start_paused = true)]
async fn retirement_chunk_start_leaves_a_successor_beyond_the_expiry_cutoff_unread() {
    let (mut manager, tx, _receivers) = retirement_input_fixture();
    let (key, permit) = send_metered_answer(&tx, vec![source_route(210, 200, false)], false);
    let now = tokio::time::Instant::now();
    let timer = crate::manager::ExpiryTimer::GrStale;
    manager
        .expiry_cutoffs
        .observe(timer, Some(now), now, manager.primary_backlog());
    tx.try_send(retirement_eor(peer_v4(SOURCE))).unwrap();
    // The ordinary expiry drain also disables combined work at its caller.
    assert!(manager.drain_primary_unit(true).await);
    assert_eq!(manager.expiry_cutoffs.remaining(timer), 0);
    assert_eq!((manager.parked.len(), manager.rx.len()), (0, 1));
    assert!(manager.loc_rib.get(&key).is_none());
    assert_eq!(permit.unfinished(), 1);
    assert!(manager.drain_primary_unit(true).await);
    assert_eq!(permit.unfinished(), 0);
    assert!(manager.loc_rib.get(&key).is_some());
}

#[tokio::test(start_paused = true)]
async fn retirement_chunk_start_defers_a_previously_indexed_fifo_head() {
    let (mut manager, tx, _receivers) = retirement_input_fixture();
    let other = peer_v4(OVERLAP_RESTARTER);
    register_test_peer(&mut manager, other, 0);
    let wide = |start: u8| {
        (start..start + 17)
            .map(|i| source_route(i, 200, false))
            .collect()
    };
    let (first_key, first) = send_metered_answer(&tx, wide(40), false);
    let (key, second) = send_metered_answer(&tx, wide(70), false);
    let mut row = source_route(210, 200, false);
    set_peer(&mut row, other);
    let (small_key, small) = send_metered_answer(&tx, vec![row], false);
    tx.try_send(retirement_eor(peer_v4(SOURCE))).unwrap();
    assert!(manager.drain_primary_unit(true).await);
    assert_eq!(
        crate::manager::tests::inbound_overtake::overtakes(&manager),
        [("drain".to_owned(), 1.0)]
    );
    assert!(manager.drain_primary_unit(true).await);
    // The small chunk opened the window and admitted the first wide input.
    assert!(manager.loc_rib.get(&small_key).is_some());
    assert!(manager.loc_rib.get(&first_key).is_none());
    assert_eq!((small.unfinished(), first.unfinished()), (1, 17));
    assert_eq!(manager.pending_route_batches.len(), 1);
    assert_eq!(
        (manager.parked.len(), manager.parked.indexed_rows()),
        (1, 17)
    );
    assert!(manager.drain_primary_unit(true).await);
    assert!(manager.loc_rib.get(&first_key).is_some());
    assert_eq!((small.unfinished(), first.unfinished()), (0, 0));
    assert_eq!(
        (manager.parked.len(), manager.parked.indexed_rows()),
        (1, 17)
    );
    assert!(manager.pending_route_batches.is_empty());
    assert!(manager.drain_primary_unit(true).await);
    assert_eq!(second.unfinished(), 17);
    assert!(manager.loc_rib.get(&key).is_none());
    assert!(manager.drain_primary_unit(true).await);
    assert_eq!(second.unfinished(), 0);
    assert!(manager.loc_rib.get(&key).is_some());
}

#[tokio::test(start_paused = true)]
async fn retirement_chunk_start_requires_at_most_one_parked_head_before_and_after_admission() {
    for context_first in [false, true] {
        let (mut manager, tx, _receivers) = retirement_input_fixture();
        // Staging for a session that has not registered changes nothing.
        let context = || RibUpdate::SetPeerExportPolicyCounters {
            peer: peer_v4(SOURCE),
            session_id: 1,
            counters: crate::update::ExportPolicyCounters::default(),
        };
        if context_first {
            tx.try_send(context()).unwrap();
        }
        let rows = (40..57).map(|i| source_route(i, 200, false)).collect();
        let (key, permit) = send_metered_answer(&tx, rows, false);
        if !context_first {
            tx.try_send(context()).unwrap();
        }
        tx.try_send(retirement_eor(peer_v4(SOURCE))).unwrap();
        if context_first {
            assert!(manager.drain_primary_unit(true).await);
            assert_eq!(
                (manager.parked.len(), manager.parked.indexed_rows()),
                (2, 0)
            );
        }
        assert!(manager.drain_primary_unit(true).await);
        assert_eq!(manager.parked.len(), if context_first { 1 } else { 2 });
        assert_eq!(permit.unfinished(), 17);
        assert!(manager.loc_rib.get(&key).is_none());
        assert!(manager.drain_primary_unit(true).await);
        assert!(manager.loc_rib.get(&key).is_some());
        assert_eq!(permit.unfinished(), 0);
    }
}

/// Optional retirement drains primary intake one unit per actor loop pass.
/// A deep queue of small unchanged UPDATEs must not cost one executor yield
/// each: under a saturated runtime every yield waits behind every runnable
/// outbound task, so a later changed UPDATE would wait in proportion to the
/// queue ahead of it. Within the flush poll budget the units share one poll.
fn polls_until_a_queued_change_is_selected(unchanged: usize) -> usize {
    use std::future::Future;
    use std::task::{Context, Waker};
    let (mut manager, peers, _receivers) = rs_fixture(2, 4);
    let other = peer_v4(Ipv4Addr::new(192, 0, 2, 43));
    register_test_peer(&mut manager, other, 0);
    let mut seed = source_route(220, 100, false);
    set_peer(&mut seed, other);
    manager.handle_update(test_routes_received(other, vec![seed.clone()]));
    drain_route_chunks(&mut manager);
    let active = one_prefix_chain(0xFDE8_2102);
    complete_prestage(&mut manager, peers[0], &active);
    commit_fenced(&mut manager, &peers, &active);
    assert!(manager.optional_destination_retirement_active());
    manager.flush_poll_budget = crate::manager::FLUSH_POLL_BUDGET;
    let (tx, rx) = mpsc::channel(unchanged + 1);
    manager.rx = rx;
    let (general, queries) = mpsc::channel(1);
    manager.query_rx = queries;
    for _ in 0..unchanged {
        tx.try_send(test_routes_received(other, vec![seed.clone()]))
            .unwrap();
    }
    let mut probe = source_route(220, 150, false);
    set_peer(&mut probe, other);
    tx.try_send(test_routes_received(other, vec![probe.clone()]))
        .unwrap();
    let mut actor = Box::pin(manager.run_actor());
    for poll in 1..=unchanged + 8 {
        let (reply, mut best) = oneshot::channel();
        general
            .try_send(RibUpdate::LookupBestPath {
                prefix: probe.prefix,
                reply,
            })
            .unwrap();
        assert!(
            actor
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
        let selected = best
            .try_recv()
            .expect("general query served at every primary seam")
            .expect("preseeded prefix")
            .best
            .expect("installed best");
        assert_eq!(selected.peer, probe.peer);
        if selected.local_pref() == probe.local_pref() {
            return poll;
        }
    }
    panic!("{unchanged} unchanged UPDATEs: the change was never selected");
}

#[tokio::test(start_paused = true)]
async fn optional_retirement_intake_polls_stay_flat_in_queued_unchanged_updates() {
    let mut polls = Vec::new();
    for unchanged in [64, 256] {
        polls.push((
            unchanged,
            polls_until_a_queued_change_is_selected(unchanged),
        ));
    }
    eprintln!("unchanged UPDATEs ahead of the change -> actor polls: {polls:?}");
    // The flush poll budget, not the queue depth, bounds the polls.
    for (unchanged, count) in polls {
        assert!(
            count <= 4,
            "{unchanged} unchanged UPDATEs took {count} polls"
        );
    }
}
