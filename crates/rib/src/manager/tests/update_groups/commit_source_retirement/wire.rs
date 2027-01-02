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
        // The marker can pass this other session's EoR. Finish its route
        // chunk whichever admission it wins, before queuing the policy.
        for _ in 0..2 {
            assert!(manager.drain_ready_updates().await, "EoR or marker held");
            drain_route_chunks(&mut manager);
        }
        assert_eq!(manager.primary_backlog(), 0);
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

#[tokio::test(start_paused = true)]
async fn retained_prepare_allows_unicast_past_a_wide_vpn_head() {
    Box::pin(check_wide_vpn_head(false)).await;
}

#[tokio::test(start_paused = true)]
async fn retained_prepare_then_apply_keeps_unicast_behind_a_wide_vpn_head() {
    Box::pin(check_wide_vpn_head(true)).await;
}

/// The VPN head is too large for the small-head shortcut, even on its old
/// definition. Only the retained intents differ between these two orders.
async fn check_wide_vpn_head(apply: bool) {
    use crate::manager::parked_primaries::OVERTAKE_ROWS;

    let (mut manager, peers, mut receivers) = rs_fixture(2, 4);
    let vpn = Ipv4Addr::new(192, 0, 2, 99);
    register_test_peer(&mut manager, peer_v4(vpn), 0);
    let new = one_prefix_chain(0xFDE8_2102);
    complete_prestage(&mut manager, peers[0], &new);
    commit_fenced(&mut manager, &peers, &new);
    let (tx, rx) = mpsc::channel(8);
    manager.rx = rx;
    let (reply, prepared) = oneshot::channel();
    tx.try_send(RibUpdate::PrepareExportPolicyDestination {
        preparation: None,
        peer: peers[0],
        export_policy: Some(one_prefix_chain(0xFDE8_2101)),
        reply,
    })
    .unwrap();
    assert!(manager.drain_ready_updates().await);
    assert!(manager.source_retirement_holds_policy());
    let marker = source_route(42, 100, false);
    let (reply, applied) = oneshot::channel();
    if apply {
        tx.try_send(RibUpdate::ApplyPacedExportPolicies {
            replacements: vec![PeerExportPolicyReplacement {
                original_registration: None,
                peer: peers[0],
                export_policy: Some(deny_chain(fixture_prefix(42))),
            }],
            cost: None,
            reply,
        })
        .unwrap();
        assert!(manager.drain_ready_updates().await);
        assert_eq!(manager.first_group_deferred_intents.len(), 2);
    }
    tx.try_send(RibUpdate::VpnRoutesReceived {
        peer: peer_v4(vpn),
        session_id: 0,
        announced: (0..=u8::try_from(OVERTAKE_ROWS).unwrap())
            .map(|i| make_vpn_rib_route(vpn, i, 100, 100))
            .collect(),
        withdrawn: vec![],
    })
    .unwrap();
    tx.try_send(test_routes_received(marker.peer, vec![marker.clone()]))
        .unwrap();

    assert_eq!(manager.drain_ready_updates().await, !apply);
    drain_route_chunks(&mut manager);
    assert!(manager.transition_source_retiring().is_some());
    assert_eq!(manager.loc_rib.vpn_len(), 0);
    if apply {
        // Even reading ahead would take the marker out of its mailbox.
        assert_eq!(manager.rx.len(), 1);
    }
    for receiver in &mut receivers {
        assert_marker(receiver, &marker, usize::from(!apply));
    }
    drop(tx);
    let end = Box::pin(manager.run_actor()).await;
    assert_eq!(end.loc_rib.vpn_len(), OVERTAKE_ROWS + 1);
    if apply {
        // The effective replacement discards the unfinished preparation.
        assert_eq!(applied.await.unwrap().unwrap().applied, 1);
        assert!(prepared.await.is_err());
    } else {
        prepared.await.unwrap().unwrap();
    }
    assert_marker(&mut receivers[0], &marker, 0);
    assert_marker(&mut receivers[1], &marker, usize::from(apply));
}

// Poll the real actor once at a time. Record both the RIB's selected marker
// and the first copy of each announced prefix on an established receiver.
// Stop once the marker is emitted and a read has seen it.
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
    let mut actor = std::pin::pin!(manager.run_actor());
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
        if sent.contains_key(&marker.prefix) && applied.is_some() {
            break;
        }
    }
    // A read is answered at the first unit seam of its poll, so the read in
    // the emission poll can predate the marker. No earlier read sees it, and
    // the next one does.
    let emitted = sent[&marker.prefix];
    assert!(
        applied.is_some_and(|turn| turn == emitted || turn == emitted + 1),
        "RIB application {applied:?} and emission {emitted}"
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
    // The fixture's writers hold eight messages and this harness drains them
    // only between polls. Changed replies each send one message, so seven of
    // them leave room for the marker in the same poll; an eighth would push
    // it to the writer's backlog retry.
    for (answers, strict_fifo, history, unchanged) in [
        (1, false, false, true),
        (8, false, false, true),
        (8, true, false, true),
        (7, false, true, false),
        (7, false, false, false),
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
        let mut observations = observe_retirement_input(manager, &mut receivers, &marker, &permits);
        assert_eq!(observations.len(), permits.len());
        // The marker's prefix is in no replying peer's table, so it may pass
        // the queued replies and their End-of-RIBs. The replies keep their
        // arrival order.
        let place = (observations.iter())
            .position(|(key, ..)| *key == marker.prefix)
            .unwrap();
        assert_eq!(place, if strict_fifo { usize::from(answers) } else { 0 });
        let (_, _, marker_poll, emitted) = observations.remove(place);
        assert_eq!(emitted, Some(marker_poll));
        let mut polls = Vec::new();
        for ((key, started, finished, emitted), (expected, budget)) in
            observations.iter().zip(&permits)
        {
            assert_eq!(key, expected);
            assert_eq!(budget.unfinished(), 0);
            assert_eq!(*emitted, (!unchanged).then_some(*finished));
            polls.push((*started, *finished));
        }
        eprintln!(
            "post-commit replies={answers} strict_fifo={strict_fifo} wire_history={history} unchanged={unchanged} marker_place={place} marker_poll={marker_poll} dispatch_and_settle={polls:?}"
        );
        measured.push((answers, polls, marker_poll));
    }
    // With an unspent budget every reply settles in the first poll, so this
    // cannot tell whether an admission started its own chunk. The unit-level
    // `optional_retirement_keeps_query_seams_and_one_chunk_per_unit` and the
    // `retirement_chunk_start_*` cases pin that rule.
    for (answers, polls, marker_poll) in measured {
        assert_eq!(
            polls,
            vec![(1, 1); usize::from(answers)],
            "each reply settles in the poll that dispatched it, and the \
             backlog drains within one unspent flush budget"
        );
        assert_eq!(marker_poll, 1, "replies={answers}");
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
    let limit = crate::manager::ROUTES_RECEIVED_CHUNK_SIZE;
    // A following ordinary UPDATE keeps its existing coalescing opportunity;
    // a large preceding batch keeps each full chunk in a separate unit. The
    // caller yields on the flush budget, not per unit.
    for (rows, follows_with_eor, closes_prior_window, increments) in [
        (limit, true, false, vec![limit]),
        (573, true, false, vec![573]),
        (limit + 1, true, false, vec![limit, 1]),
        (17, false, false, vec![0, 17, 1]),
        (17, true, true, vec![0, 17]),
    ] {
        let (mut manager, peers, _receivers) = rs_fixture(2, 4);
        let active = one_prefix_chain(0xFDE8_2102);
        complete_prestage(&mut manager, peers[0], &active);
        commit_fenced(&mut manager, &peers, &active);
        assert!(manager.transition_source_retiring().is_some());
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
        for expected in increments {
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
            assert!(manager.drain_primary_unit(true).is_some());
            // An independent general query served after this unit's route work.
            let received = count
                .try_recv()
                .expect("query answered in each service unit");
            assert_eq!(
                received - last_count,
                expected,
                "rows={rows}, following EoR={follows_with_eor}"
            );
            assert_eq!(work_since(&before, "optional_retirement_pages"), 0);
            if rows > limit {
                assert!(
                    stale.try_recv().unwrap().unwrap().best.unwrap().is_stale,
                    "queued EoR must leave the stale route installed"
                );
            }
            last_count = received;
        }
        if rows > limit {
            // The first two reads saw 1,024 and one new row respectively.
            // An early EoR would also have removed the unrefreshed sentinel.
            let (reply, mut count) = oneshot::channel();
            general
                .try_send(RibUpdate::QueryLocRibCount { reply })
                .unwrap();
            let (reply, mut stale) = oneshot::channel();
            general
                .try_send(RibUpdate::LookupBestPath {
                    prefix: Prefix::V4(sentinel),
                    reply,
                })
                .unwrap();
            assert!(manager.drain_primary_unit(true).is_some());
            // The large table leaves the sentinel to a page. Reads wait for it.
            assert!(stale.try_recv().is_err());
            drain_source_departure(&mut manager);
            manager.drain_queries(2);
            assert!(stale.try_recv().unwrap().is_none());
            assert_eq!(
                count.try_recv().unwrap(),
                last_count - 1,
                "EoR retires exactly the stale sentinel in unit three"
            );
        }
    }
}

/// While OLD retires, queued primary units yield on the flush budget, not
/// once per unit: the branch's yields stay flat as the backlog grows, and a
/// unit that spends the budget still yields.
#[tokio::test(start_paused = true)]
async fn optional_retirement_drain_yields_on_the_flush_budget() {
    use crate::manager::PRESTAGE_DRAIN_YIELDS;
    use std::future::Future;
    use std::task::{Context, Waker};
    let count = |general: &mpsc::Sender<RibUpdate>| {
        let (reply, count) = oneshot::channel();
        general
            .try_send(RibUpdate::QueryLocRibCount { reply })
            .unwrap();
        count
    };
    for backlog in [8_u8, 32] {
        let (mut manager, _, _receivers) = retirement_input_fixture();
        let (tx, rx) = mpsc::channel(usize::from(backlog));
        manager.rx = rx;
        let (general, queries) = mpsc::channel(4);
        manager.query_rx = queries;
        manager.flush_poll_budget = std::time::Duration::MAX;
        for index in 0..backlog {
            tx.try_send(test_routes_received(
                peer_v4(SOURCE),
                vec![source_route(40 + index, 200, false)],
            ))
            .unwrap();
        }
        let before = manager.loc_rib.len();
        PRESTAGE_DRAIN_YIELDS.set(0);
        let mut actor = std::pin::pin!(manager.run_actor());
        let mut polls = 0;
        while tx.capacity() < tx.max_capacity() {
            polls += 1;
            assert!(polls <= usize::from(backlog), "backlog={backlog}");
            assert!(
                actor
                    .as_mut()
                    .poll(&mut Context::from_waker(Waker::noop()))
                    .is_pending()
            );
        }
        assert_eq!(
            (polls, PRESTAGE_DRAIN_YIELDS.get()),
            (1, 0),
            "backlog={backlog}: one poll, no per-unit yield"
        );
        // The next poll serves a read from its retirement page seam.
        let mut after = count(&general);
        assert!(
            actor
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
        assert_eq!(
            after.try_recv().unwrap() - before,
            usize::from(backlog),
            "every queued unit applied"
        );
    }

    // A spent budget still yields after the unit that spent it: each poll
    // applies one chunk of a batch that was already pending.
    let (mut manager, _tx, _receivers) = retirement_input_fixture();
    let (general, queries) = mpsc::channel(4);
    manager.query_rx = queries;
    let chunk = crate::manager::ROUTES_RECEIVED_CHUNK_SIZE;
    let routes = (0..u32::try_from(3 * chunk).unwrap())
        .map(|i| {
            let prefix = Ipv4Prefix::new(Ipv4Addr::from(0xc612_8000 + i), 32);
            crate::test_support::make_route_with_lp(prefix, SOURCE, 100)
        })
        .collect();
    manager.handle_update(test_routes_received(peer_v4(SOURCE), routes));
    assert_eq!(manager.pending_route_batches.len(), 1);
    manager.flush_poll_budget = std::time::Duration::ZERO;
    let before = manager.loc_rib.len();
    PRESTAGE_DRAIN_YIELDS.set(0);
    let mut actor = std::pin::pin!(manager.run_actor());
    for poll in 1..=3 {
        let mut applied = count(&general);
        assert!(
            actor
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
        assert_eq!(applied.try_recv().unwrap() - before, poll * chunk);
        assert_eq!(
            PRESTAGE_DRAIN_YIELDS.get(),
            poll,
            "one yield per spent budget"
        );
    }
}

fn test_joiner_peer_up(
    peer: PeerId,
    policy: PolicyChain,
    sendable_families: Vec<(Afi, Safi)>,
    per_client_best: bool,
) -> (RibUpdate, mpsc::Receiver<OutboundRouteUpdate>) {
    let (outbound_tx, outbound_rx) = mpsc::channel(8);
    (
        RibUpdate::PeerUp {
            supersedes: None,
            peer,
            session_id: 0,
            peer_asn: 65_000,
            peer_router_id: Ipv4Addr::UNSPECIFIED,
            outbound_tx,
            export_policy: Some(policy),
            sendable_families,
            is_ebgp: false,
            route_reflector_client: true,
            sole_neighbor: false,
            orr_vantage: None,
            per_client_best,
            interpret_rfc1997: true,
            add_path_send_families: vec![],
            negotiated_orf_recv: vec![],
            negotiated_llgr_families: vec![],
        },
        outbound_rx,
    )
}

/// Primary units drained in one poll must never stack directly into
/// `advance_destination_prestage`, `advance_optional_destination_retirement`,
/// or `advance_pending_initial_registration` in that same poll: yield once
/// first so the paced page starts on a fresh poll.
#[tokio::test(start_paused = true)]
async fn primary_drain_yields_before_optional_retirement_and_prestage() {
    use crate::manager::PRESTAGE_DRAIN_YIELDS;
    use crate::manager::slice_timing::group_work;
    use std::future::Future;
    use std::task::{Context, Waker};

    let retirement_pages = || {
        group_work()
            .get("optional_retirement_pages")
            .copied()
            .unwrap_or(0)
    };
    let mut cx = Context::from_waker(Waker::noop());

    // 1. Optional destination retirement must not run in the poll that drained primary units.
    {
        let (mut manager, _, _receivers) = retirement_input_fixture();
        let (tx, rx) = mpsc::channel(8);
        manager.rx = rx;
        manager.flush_poll_budget = std::time::Duration::MAX;
        for index in 0..8_u8 {
            tx.try_send(test_routes_received(
                peer_v4(SOURCE),
                vec![source_route(40 + index, 200, false)],
            ))
            .unwrap();
        }
        let pages_before = retirement_pages();
        PRESTAGE_DRAIN_YIELDS.set(0);
        let mut actor = std::pin::pin!(manager.run_actor());
        assert!(actor.as_mut().poll(&mut cx).is_pending());
        assert_eq!(tx.capacity(), tx.max_capacity());
        assert_eq!(PRESTAGE_DRAIN_YIELDS.get(), 0);
        assert_eq!(
            retirement_pages() - pages_before,
            0,
            "optional retirement must not stack into the poll that drained primary units"
        );
        assert!(actor.as_mut().poll(&mut cx).is_pending());
        assert_eq!(retirement_pages() - pages_before, 1);
    }

    // 2a. Active destination prestage must not run in the poll that drained primary units.
    {
        let (mut manager, peers, _receivers) = rs_fixture(2, 4);
        let (tx, rx) = mpsc::channel(8);
        manager.rx = rx;
        manager.flush_poll_budget = std::time::Duration::MAX;
        let policy = one_prefix_chain(0xFDE8_2102);
        let (prestage_tx, mut prestage_rx) = oneshot::channel();
        manager.begin_destination_prestage(peers[0], Some(&policy), prestage_tx);
        for index in 0..4_u8 {
            tx.try_send(test_routes_received(
                peer_v4(SOURCE),
                vec![source_route(60 + index, 200, false)],
            ))
            .unwrap();
        }
        let mut actor = std::pin::pin!(manager.run_actor());
        assert!(actor.as_mut().poll(&mut cx).is_pending());
        assert_eq!(tx.capacity(), tx.max_capacity());
        assert!(
            matches!(
                prestage_rx.try_recv(),
                Err(oneshot::error::TryRecvError::Empty)
            ),
            "advance_destination_prestage must not stack into the poll that drained primary units"
        );
        assert!(actor.as_mut().poll(&mut cx).is_pending());
        assert!(prestage_rx.try_recv().is_ok());
    }

    // 2b. PrepareExportPolicyDestination received via select! must yield once before
    // running advance_destination_prestage.
    {
        let (mut manager, peers, _receivers) = rs_fixture(2, 4);
        let (tx, rx) = mpsc::channel(8);
        manager.rx = rx;
        manager.flush_poll_budget = std::time::Duration::MAX;
        let policy = one_prefix_chain(0xFDE8_2102);
        let (prestage_tx, mut prestage_rx) = oneshot::channel();
        tx.try_send(RibUpdate::PrepareExportPolicyDestination {
            preparation: None,
            peer: peers[0],
            export_policy: Some(policy),
            reply: prestage_tx,
        })
        .unwrap();
        let mut actor = std::pin::pin!(manager.run_actor());
        assert!(actor.as_mut().poll(&mut cx).is_pending());
        assert_eq!(tx.capacity(), tx.max_capacity());
        assert!(
            matches!(
                prestage_rx.try_recv(),
                Err(oneshot::error::TryRecvError::Empty)
            ),
            "select! primary unit must yield before advance_destination_prestage"
        );
        assert!(actor.as_mut().poll(&mut cx).is_pending());
        assert!(prestage_rx.try_recv().is_ok());
    }
}

#[tokio::test(start_paused = true)]
async fn primary_drain_yields_before_optional_pending_registration() {
    use crate::manager::slice_timing::group_work;
    use std::future::Future;
    use std::task::{Context, Waker};

    let retirement_pages = || {
        group_work()
            .get("optional_retirement_pages")
            .copied()
            .unwrap_or(0)
    };
    let mut cx = Context::from_waker(Waker::noop());

    // Pending initial registration inside the optional-retirement block must not stack
    // into a poll that drained primary units.
    let (mut manager, peers, mut receivers) = rs_fixture(2, 4);
    let policy = one_prefix_chain(0xFDE8_2102);
    let extra = crate::loc_rib::REGISTRATION_PAGE_SIZE * 2;
    for start in (0..extra).step_by(256) {
        churn_fixture_source(
            &mut manager,
            (start..(start + 256).min(extra))
                .map(|i| {
                    let prefix = Ipv4Prefix::new(
                        Ipv4Addr::from(0xc612_9000 + u32::try_from(i).unwrap()),
                        32,
                    );
                    crate::test_support::make_route_with_lp(prefix, SOURCE, 100)
                })
                .collect(),
            vec![],
        );
        for rx in &mut receivers {
            while rx.try_recv().map(delivered).is_ok() {}
        }
    }
    complete_prestage(&mut manager, peers[0], &policy);
    commit_fenced(&mut manager, &peers, &policy);
    for rx in &mut receivers {
        while rx.try_recv().map(delivered).is_ok() {}
    }
    assert!(manager.optional_destination_retirement_active());
    crate::manager::tests::distribution_window::untimed_window(&mut manager);
    let (tx, rx) = mpsc::channel(8);
    manager.rx = rx;
    manager.flush_poll_budget = std::time::Duration::MAX;
    manager.initial_dump_defer_min_routes = 1;
    let mut actor = std::pin::pin!(manager.run_actor());
    // Poll 1: empty queue runs one optional retirement page and arms optional_registration_due,
    // leaving optional retirement still active across multiple pages.
    let pages_before = retirement_pages();
    assert!(actor.as_mut().poll(&mut cx).is_pending());
    assert_eq!(retirement_pages() - pages_before, 1);

    // Non-paced (per_client_best + IPv6-only) joiner defers behind the queued routes
    // and runs its initial table turn on the first `advance_pending_initial_registration` call.
    let (peer_up, _joiner_rx) = test_joiner_peer_up(
        peer_v4(Ipv4Addr::new(10, 42, 0, 99)),
        policy,
        vec![(Afi::Ipv6, Safi::Unicast)],
        true,
    );
    tx.try_send(peer_up).unwrap();
    for index in 0..3_u8 {
        tx.try_send(test_routes_received(
            peer_v4(SOURCE),
            vec![source_route(80 + index, 200, false)],
        ))
        .unwrap();
    }
    let pages_mid = retirement_pages();
    let initial_turns = || {
        group_work()
            .get("initial_table_turns")
            .copied()
            .unwrap_or(0)
    };
    let turns_before = initial_turns();
    assert!(actor.as_mut().poll(&mut cx).is_pending());
    assert_eq!(tx.capacity(), tx.max_capacity());
    assert_eq!(
        initial_turns() - turns_before,
        0,
        "pending registration must not stack into the poll that drained primary units"
    );
    assert_eq!(retirement_pages() - pages_mid, 0);
    assert!(actor.as_mut().poll(&mut cx).is_pending());
    assert_eq!(
        initial_turns() - turns_before,
        1,
        "next poll advances pending initial registration"
    );
    assert_eq!(retirement_pages() - pages_mid, 0);
}

#[tokio::test(start_paused = true)]
async fn select_primary_yields_before_pending_initial_registration() {
    use crate::manager::slice_timing::group_work;
    use std::future::Future;
    use std::task::{Context, Waker};

    let mut cx = Context::from_waker(Waker::noop());
    let (tx, rx) = mpsc::channel(8);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    crate::manager::tests::distribution_window::untimed_window(&mut manager);
    register_test_peer(&mut manager, peer_v4(SOURCE), 0);
    let extra = crate::loc_rib::REGISTRATION_PAGE_SIZE + 16;
    for start in (0..extra).step_by(256) {
        churn_fixture_source(
            &mut manager,
            (start..(start + 256).min(extra))
                .map(|i| {
                    let prefix = Ipv4Prefix::new(
                        Ipv4Addr::from(0xc612_a000 + u32::try_from(i).unwrap()),
                        32,
                    );
                    crate::test_support::make_route_with_lp(prefix, SOURCE, 100)
                })
                .collect(),
            vec![],
        );
    }
    assert!(manager.pending_initial_registrations.is_empty());
    manager.flush_poll_budget = std::time::Duration::MAX;
    manager.initial_dump_defer_min_routes = 1;
    manager.first_group_build_min_routes = 1;
    manager.initial_member_replays.min_routes = Some(usize::MAX);
    let (peer_up, mut joiner_rx) = test_joiner_peer_up(
        peer_v4(Ipv4Addr::new(10, 42, 0, 100)),
        community_chain(0xFDE8_2199),
        ipv4_sendable(),
        false,
    );
    let build_checkpoints = || {
        group_work()
            .get("group_build_checkpoints")
            .copied()
            .unwrap_or(0)
    };
    let staged_keys = || group_work().get("group_staged_key").copied().unwrap_or(0);
    let sync_builds = || {
        group_work()
            .get("synchronous_group_builds")
            .copied()
            .unwrap_or(0)
    };
    let cp_before = build_checkpoints();
    let staged_before = staged_keys();
    let sync_before = sync_builds();
    tx.try_send(peer_up).unwrap();
    let mut actor = std::pin::pin!(manager.run_actor());
    // Poll 1: select! admits PeerUp and defers the cold group; must yield before any build page.
    assert!(actor.as_mut().poll(&mut cx).is_pending());
    assert_eq!(tx.capacity(), tx.max_capacity());
    assert_eq!(
        (
            build_checkpoints() - cp_before,
            staged_keys() - staged_before
        ),
        (0, 0),
        "paced first-group build must not stack into the select! poll that ran PeerUp"
    );
    assert!(joiner_rx.try_recv().is_err());

    // Poll 2: runs the first paced page without finishing the >1-page table synchronously.
    assert!(actor.as_mut().poll(&mut cx).is_pending());
    let cp_after_page1 = build_checkpoints();
    let staged_after_page1 = staged_keys();
    assert!(
        cp_after_page1 > cp_before && staged_after_page1 > staged_before,
        "poll 2 must advance the first paced build page"
    );
    assert_eq!(
        sync_builds() - sync_before,
        0,
        "cold group must build via paced pages, not synchronously"
    );
    assert!(
        joiner_rx.try_recv().is_err(),
        "a multi-page first-group build must not finish in a single page"
    );

    // Subsequent polls advance remaining build pages and emit the joiner's initial dump/EoR.
    let mut delivered_initial = false;
    for _ in 0..16 {
        assert!(actor.as_mut().poll(&mut cx).is_pending());
        if joiner_rx.try_recv().is_ok() {
            delivered_initial = true;
            break;
        }
    }
    assert!(
        delivered_initial,
        "following polls finish the paced first-group build and replay"
    );
    assert_eq!(sync_builds() - sync_before, 0);
}

/// When `drain_before_expiry` seals the writer frontier synchronously without
/// suspending (e.g., a queued `BeginClose` held behind optional eviction
/// retirement after primary work armed a due GR deadline in the same poll),
/// the actor must still yield once before running the sealed retirement page.
#[tokio::test(start_paused = true)]
async fn synchronous_expiry_frontier_seal_yields_before_optional_retirement() {
    use crate::manager::slice_timing::{TimedActor, group_work};
    use std::future::Future;
    use std::task::{Context, Waker};

    let retirement_pages = || {
        group_work()
            .get("optional_retirement_pages")
            .copied()
            .unwrap_or(0)
    };
    let mut cx = Context::from_waker(Waker::noop());
    let (mut manager, peers, _receivers) = rs_fixture(2, 4);
    let policy = one_prefix_chain(0xFDE8_2102);
    complete_prestage(&mut manager, peers[0], &policy);
    // Discarding the prepared destination starts an optional eviction retirement
    // (`optional_retirement_orders_intake() == true`), which holds `BeginClose`.
    manager.discard_prepared_export_destination();
    assert!(manager.optional_destination_retirement_active());
    assert!(manager.optional_retirement_orders_intake());

    // Put SOURCE into Graceful Restart with restart_time=10s (not yet due) and
    // stale_routes_time=0s so a re-establishing PeerUp immediately arms a due GR
    // deadline (`now + 0s`) inside the same poll.
    let source = peer_v4(SOURCE);
    manager.handle_update(RibUpdate::PeerGracefulRestart {
        peer: source,
        session_id: 0,
        restart_time: 10,
        stale_routes_time: 0,
        gr_families: ipv4_sendable(),
        peer_notification_gr: false,
        peer_llgr_capable: false,
        peer_llgr_families: vec![],
        llgr_stale_time: 0,
    });

    let (tx, rx) = mpsc::channel(8);
    manager.rx = rx;
    manager.flush_poll_budget = std::time::Duration::MAX;
    let (source_out_tx, _source_out_rx) = mpsc::channel(8);
    tx.try_send(RibUpdate::PeerUp {
        supersedes: None,
        peer: source,
        session_id: 1,
        peer_asn: 65_001,
        peer_router_id: SOURCE,
        outbound_tx: source_out_tx,
        export_policy: None,
        sendable_families: vec![],
        is_ebgp: true,
        route_reflector_client: false,
        sole_neighbor: false,
        orr_vantage: None,
        per_client_best: false,
        interpret_rfc1997: true,
        add_path_send_families: vec![],
        negotiated_orf_recv: vec![],
        negotiated_llgr_families: vec![],
    })
    .unwrap();
    tx.try_send(RibUpdate::test_begin_close()).unwrap();

    let metrics = manager.metrics.rib_actor_slice_recorder();
    let suspended = Arc::clone(&manager.actor_suspended);
    let pages_before = retirement_pages();
    let mut actor = std::pin::pin!(TimedActor::new(manager.run_actor(), metrics, suspended));

    // Poll 1: drains PeerUp (arming the due GR deadline), enters drain_before_expiry(GrStale),
    // peeks BeginClose and seals the frontier synchronously without suspending. Must yield
    // before entering first_group_turn's advance_optional_destination_retirement.
    assert!(actor.as_mut().poll(&mut cx).is_pending());
    assert_eq!(
        retirement_pages() - pages_before,
        0,
        "synchronous expiry frontier seal must not let optional retirement stack in the primary poll"
    );

    // Poll 2: after actual suspension, first_group_turn advances optional retirement.
    assert!(actor.as_mut().poll(&mut cx).is_pending());
    assert_eq!(
        retirement_pages() - pages_before,
        1,
        "poll 2 runs the sealed optional retirement page"
    );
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
    assert!(manager.drain_primary_unit(true).is_some());
    assert_eq!(
        crate::manager::tests::inbound_overtake::overtakes(&manager),
        [("drain".to_owned(), 1.0)]
    );
    assert!(
        matches!(manager.parked.peek(&mut manager.rx), Some(RibUpdate::PeerDown { peer, .. }) if *peer == other)
    );
    assert!(manager.loc_rib.get(&key).is_none());
    assert_eq!(permit.unfinished(), 1);
    assert!(manager.drain_primary_unit(true).is_some());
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
    assert!(manager.drain_primary_unit(true).is_some());
    assert_eq!(manager.expiry_cutoffs.remaining(timer), 0);
    assert_eq!((manager.parked.len(), manager.rx.len()), (0, 1));
    assert!(manager.loc_rib.get(&key).is_none());
    assert_eq!(permit.unfinished(), 1);
    assert!(manager.drain_primary_unit(true).is_some());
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
    assert!(manager.drain_primary_unit(true).is_some());
    assert_eq!(
        crate::manager::tests::inbound_overtake::overtakes(&manager),
        [("drain".to_owned(), 1.0)]
    );
    assert!(manager.drain_primary_unit(true).is_some());
    // The small chunk opened the window and admitted the first wide input.
    assert!(manager.loc_rib.get(&small_key).is_some());
    assert!(manager.loc_rib.get(&first_key).is_none());
    assert_eq!((small.unfinished(), first.unfinished()), (1, 17));
    assert_eq!(manager.pending_route_batches.len(), 1);
    assert_eq!(
        (manager.parked.len(), manager.parked.indexed_rows()),
        (1, 17)
    );
    assert!(manager.drain_primary_unit(true).is_some());
    assert!(manager.loc_rib.get(&first_key).is_some());
    assert_eq!((small.unfinished(), first.unfinished()), (0, 0));
    assert_eq!(
        (manager.parked.len(), manager.parked.indexed_rows()),
        (1, 17)
    );
    assert!(manager.pending_route_batches.is_empty());
    assert!(manager.drain_primary_unit(true).is_some());
    assert_eq!(second.unfinished(), 17);
    assert!(manager.loc_rib.get(&key).is_none());
    assert!(manager.drain_primary_unit(true).is_some());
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
            assert!(manager.drain_primary_unit(true).is_some());
            assert_eq!(
                (manager.parked.len(), manager.parked.indexed_rows()),
                (2, 0)
            );
        }
        assert!(manager.drain_primary_unit(true).is_some());
        assert_eq!(manager.parked.len(), if context_first { 1 } else { 2 });
        assert_eq!(permit.unfinished(), 17);
        assert!(manager.loc_rib.get(&key).is_none());
        assert!(manager.drain_primary_unit(true).is_some());
        assert!(manager.loc_rib.get(&key).is_some());
        assert_eq!(permit.unfinished(), 0);
    }
}

// Combined admission is a retirement-only rule. An ordinary drain keeps its
// one-message-per-unit seam: admitting a route batch must leave its chunk to
// the next unit even when that chunk is already the only queued work.
#[tokio::test(start_paused = true)]
async fn ordinary_drain_starts_no_chunk_on_admission() {
    let (mut manager, _peers, _receivers) = rs_fixture(2, 8);
    assert!(manager.transition_source_retiring().is_none());
    assert!(manager.pending_route_batches.is_empty());
    let (tx, rx) = mpsc::channel(4);
    manager.rx = rx;
    let rows = (40..57).map(|i| source_route(i, 200, false)).collect();
    let (key, permit) = send_metered_answer(&tx, rows, false);
    tx.try_send(retirement_eor(peer_v4(SOURCE))).unwrap();
    assert!(manager.drain_primary_unit(false).is_some());
    assert_eq!(
        permit.unfinished(),
        17,
        "the admission must not consume its own chunk"
    );
    assert!(manager.loc_rib.get(&key).is_none());
    assert!(manager.drain_primary_unit(false).is_some());
    assert_eq!(permit.unfinished(), 0);
    assert!(manager.loc_rib.get(&key).is_some());
}
const RELEASE_STALE: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 43);
const RELEASE_FAMILY: (Afi, Safi) = (Afi::Ipv4, Safi::Unicast);

/// A clean commit while the source family has release pages pending must fall
/// back before adopting its prepared destination: the shared old-to-new delta
/// cannot represent a partial initial table, so `owed_release_open` in
/// `shared_policy_transition_ready_but_replay` refuses it. The control
/// completes the same release first and commits.
fn prepared_release(release_mid: bool) -> &'static str {
    let (manager, peers, _receivers) = rs_fixture(2, 8);
    let stale = peer_v4(RELEASE_STALE);
    let mut manager = manager.with_selection_deferral(SelectionDeferralConfig {
        timeout: std::time::Duration::from_mins(1),
        waiters: vec![SelectionDeferralWaiterConfig {
            peer: stale.into(),
            families: vec![RELEASE_FAMILY],
        }],
    });
    let next = one_prefix_chain(0xFDE8_2102);
    let (reply, mut response) = oneshot::channel();
    manager.handle_update(RibUpdate::PrepareExportPolicyDestination {
        preparation: None,
        peer: peers[0],
        export_policy: Some(next.clone()),
        reply,
    });
    while manager.pending_destination_prestage.is_some() {
        manager.advance_destination_prestage();
    }
    assert_eq!(
        response.try_recv().unwrap().unwrap(),
        crate::update::DestinationPreparation::Staged
    );
    for update in receive_only_waiter(stale, 7, &[RELEASE_FAMILY]) {
        manager.handle_update(update);
    }
    let held: Vec<_> = (0..4_096_u32)
        .map(|index| {
            let prefix = if index == 0 {
                fixture_prefix(0)
            } else {
                Ipv4Prefix::new(Ipv4Addr::from(0xc612_0000 + index), 32)
            };
            crate::test_support::make_route_with_lp(prefix, RELEASE_STALE, 100)
        })
        .collect();
    manager.handle_update(RibUpdate::RoutesReceived {
        session_id: 7,
        peer: stale,
        announced: held,
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    });
    while manager.process_next_route_chunk() {}
    manager.handle_update(RibUpdate::EndOfRib {
        peer: stale,
        session_id: 7,
        afi: RELEASE_FAMILY.0,
        safi: RELEASE_FAMILY.1,
    });
    if release_mid {
        manager.advance_unicast_release();
        assert!(manager.unicast_release_runnable(), "release pages pending");
    } else {
        while manager.unicast_release_runnable() {
            manager.advance_unicast_release();
        }
    }
    let _response = super::super::start_clean_transition(&mut manager, &peers, &next);
    let mut outcome = "continue";
    while outcome == "continue" {
        (_, outcome) = super::super::step_parked_transition(&mut manager);
    }
    outcome
}

#[tokio::test(start_paused = true)]
async fn clean_commit_with_pending_release_pages_falls_back() {
    assert_eq!(prepared_release(true), "fallback");
    assert_eq!(prepared_release(false), "committed");
}
