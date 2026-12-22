use super::*;
use rustbgpd_telemetry::reason_labels::PacedFallbackCause as Cause;

/// The member's replay is in exactly one queue, or is over.
fn owned(lagged: &Lagged) -> bool {
    lagged
        .manager
        .initial_member_replay_owner(lagged.peer)
        .is_none_or(|(_, ready, blocked)| ready + blocked == 1)
}

fn drive(lagged: &mut Lagged) {
    for _ in 0..2_000 {
        if !lagged.reconciling() && !lagged.manager.dirty_peers.contains(&lagged.peer) {
            break;
        }
        lagged.tick();
        lagged.turn();
    }
}

fn assert_converged(lagged: &mut Lagged) {
    lagged.read();
    assert!(owned(lagged), "the replay is live with no queue");
    assert!(!lagged.reconciling(), "the replay did not end");
    assert_eq!(lagged.state, lagged.expected(), "the member's table");
    assert_eq!(lagged.markers, 1, "End-of-RIB count");
}

#[derive(Clone, Copy, Debug)]
enum Event {
    OperatorRefresh,
    RouteRefresh,
    Reevaluate,
    PolicyReload,
    FullWriterChurn,
}

fn send(lagged: &mut Lagged, event: Event) {
    let peer = lagged.peer;
    match event {
        Event::OperatorRefresh => {
            let (reply, mut response) = oneshot::channel();
            lagged
                .manager
                .handle_update(RibUpdate::RefreshPeerOutbound {
                    peer,
                    reply,
                    done: None,
                });
            response.try_recv().unwrap().unwrap();
        }
        Event::RouteRefresh => lagged
            .manager
            .handle_update(RibUpdate::RouteRefreshRequest {
                queued: Arc::default(),
                peer,
                session_id: 7,
                afi: FAMILY.0,
                safi: FAMILY.1,
            }),
        Event::Reevaluate => {
            let (reply, mut response) = oneshot::channel();
            lagged
                .manager
                .handle_update(RibUpdate::ReevaluatePeerExportPolicies {
                    peers: vec![peer],
                    swaps: None,
                    reply,
                });
            response.try_recv().unwrap().unwrap();
        }
        Event::PolicyReload => {
            let (reply, mut response) = oneshot::channel();
            lagged
                .manager
                .handle_update(RibUpdate::ReplacePeerExportPolicy {
                    peer,
                    expected_registration: None,
                    export_policy: Some(community_chain(TAG)),
                    reply,
                });
            response.try_recv().unwrap().unwrap();
        }
        Event::FullWriterChurn => {
            let sender = lagged.manager.outbound_peers[&peer].clone();
            let full: Vec<_> =
                std::iter::from_fn(|| sender.clone().try_reserve_owned().ok()).collect();
            for i in 0..60 {
                lagged.set(1_000 + i, OTHER, Some(300));
            }
            drop(full);
        }
    }
}

/// A lagged member whose tick enrolled a reconcile: the rewind is pending.
fn enrolled() -> Lagged {
    let mut lagged = Lagged::new(V4_ROWS, 2, 30);
    lagged.read();
    lagged.tick();
    assert_eq!(
        lagged.manager.initial_member_replay_owner(lagged.peer),
        Some((true, 1, 0)),
        "the rewind waits for the replay's turn"
    );
    assert!(!lagged.manager.dirty_peers.contains(&lagged.peer));
    lagged
}

#[test]
fn a_replay_keeps_its_place() {
    for mark in [false, true] {
        let mut lagged = enrolled();
        if mark {
            assert!(lagged.manager.mark_outbound_dirty(lagged.peer));
        }
        lagged.turn();
        assert!(owned(&lagged), "the replay left both queues");
        drive(&mut lagged);
        assert_converged(&mut lagged);
    }
}

#[tokio::test(start_paused = true)]
async fn the_actor_converges_a_marked_replay() {
    let mut lagged = enrolled();
    assert!(lagged.manager.mark_outbound_dirty(lagged.peer));
    lagged.turn();
    let (idle_tx, idle) = mpsc::channel(1);
    let spare = RibManager::new(idle, dummy_query_rx(), None, None, BgpMetrics::new());
    let tx = std::mem::replace(&mut lagged.tx, idle_tx);
    lagged.manager.actor_turn_check = Some(RibManager::assert_initial_member_replay_queues);
    let actor = tokio::spawn(std::mem::replace(&mut lagged.manager, spare).run_actor());
    let added = prefixes(V4_ROWS + 600)[0];
    let removed = prefixes(902)[0];
    lagged.model.insert(added, BTreeMap::from([(OTHER, 100)]));
    lagged.model.remove(&removed);
    tx.send(test_routes_received(
        peer_v4(OTHER),
        vec![route(added, OTHER, 100)],
    ))
    .await
    .unwrap();
    let mut update = test_routes_received(peer_v4(SOURCE), Vec::new());
    let RibUpdate::RoutesReceived { withdrawn, .. } = &mut update else {
        unreachable!()
    };
    withdrawn.push((removed, 0));
    tx.send(update).await.unwrap();
    for _ in 0..3_600 {
        tokio::time::sleep(Duration::from_secs(1)).await;
        for _ in 0..64 {
            lagged.read();
            tokio::task::yield_now().await;
        }
    }
    drop(tx);
    lagged.manager = actor.await.unwrap();
    assert_converged(&mut lagged);
}

/// Every real event lands between enrollment and the replay's first turn.
#[test]
fn real_events_before_the_turn() {
    let cases: &[&[Event]] = &[
        &[Event::OperatorRefresh, Event::OperatorRefresh],
        &[Event::Reevaluate, Event::Reevaluate],
        &[Event::RouteRefresh],
        &[Event::FullWriterChurn],
        &[Event::PolicyReload],
    ];
    for events in cases {
        let mut lagged = enrolled();
        for &event in *events {
            send(&mut lagged, event);
            assert!(owned(&lagged), "{event:?} lost the queue place");
        }
        lagged.turn();
        drive(&mut lagged);
        assert_converged(&mut lagged);
    }
}

#[test]
fn session_replacement_while_the_rewind_is_pending() {
    let mut lagged = enrolled();
    let peer = lagged.peer;
    lagged.manager.handle_update(RibUpdate::PeerDown {
        peer,
        session_id: 7,
    });
    drain_source_departure(&mut lagged.manager);
    lagged.manager.first_group_build_min_routes = 1;
    let mut fresh = member(&mut lagged.manager, peer, 64, false, false);
    let expected = lagged.expected();
    let (mut table, mut markers) = (Inventory::new(), 0);
    for _ in 0..20_000 {
        lagged.manager.wake_initial_member_replay();
        lagged.manager.advance_pending_initial_registration();
        while let Ok(page) = fresh.try_recv() {
            for row in page.announce.iter() {
                table.insert(row.prefix, (row.peer, row.local_pref()));
            }
            markers += page.end_of_rib.len();
        }
        if markers > 0 {
            break;
        }
    }
    assert_eq!((table, markers), (expected, 1));
    assert!(lagged.rx.try_recv().is_err(), "the old writer got a page");
}

#[test]
fn a_spent_tick_budget_does_not_reach_the_dirty_replay() {
    let mut lagged = enrolled();
    let lower = peer_v4(Ipv4Addr::new(198, 51, 100, 0));
    let _lower_rx = member(&mut lagged.manager, lower, 4_096, false, false);
    assert!(lagged.manager.mark_outbound_dirty(lower));
    assert!(lagged.manager.mark_outbound_dirty(lagged.peer));
    lagged.manager.flush_poll_budget = Duration::ZERO;
    lagged.manager.resync_dirty_peers_bounded();
    assert!(owned(&lagged), "the tick lost the replay's queue place");
    assert!(
        lagged.manager.dirty_peers.contains(&lagged.peer),
        "reached replay"
    );
}

#[test]
fn one_owed_end_of_rib_after_the_rewind() {
    let mut lagged = enrolled();
    lagged.manager.owe_eor(lagged.peer, FAMILY);
    assert!(lagged.manager.mark_outbound_dirty(lagged.peer));
    lagged.turn();
    drive(&mut lagged);
    lagged.read();
    assert_eq!(lagged.markers, 2, "one owed End-of-RIB");
    assert_eq!(lagged.state, lagged.expected());
    assert!(owned(&lagged));
}

#[test]
fn every_recovery_cause_keeps_one_queue_place() {
    let causes = [
        Cause::ScanRepairLimit,
        Cause::CohortLag,
        Cause::ChangeOutsideScan,
        Cause::ReleaseFanout,
        Cause::SelectionRelease,
        Cause::AlreadyDirty,
        Cause::ForcedResync,
    ];
    let mut lost = Vec::new();
    for cause in causes {
        let mut lagged = enrolled();
        // Take the replay out of `ready` as the service turn does.
        assert!(lagged.manager.take_initial_member_replay_ready(lagged.peer));
        assert_eq!(
            lagged.manager.initial_member_replay_owner(lagged.peer),
            Some((true, 0, 0)),
            "{cause:?}: the replay left its queue for the turn"
        );
        lagged
            .manager
            .recover_initial_member_replay(lagged.peer, cause);
        if lagged
            .manager
            .initial_member_replay_owner(lagged.peer)
            .is_none_or(|(_, ready, blocked)| ready + blocked != 1)
        {
            lost.push(cause);
        }
    }
    assert!(lost.is_empty(), "causes that lost the queue: {lost:?}");
}
