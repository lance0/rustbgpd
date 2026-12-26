use super::super::super::outbound_prefix_limits::limit_config;
use super::*;
use crate::manager::source_departure::departure_page_in_progress;
use std::cell::Cell;

fn input_visits() -> usize {
    let counts = slice_timing::checkpoints();
    ["peer_down_key_collection", "peer_adj_in_retirement"]
        .into_iter()
        .map(|stage| counts.get(stage).copied().unwrap_or(0))
        .sum()
}

#[tokio::test(start_paused = true)]
async fn a_lost_source_reselects_a_page_at_a_time() {
    let mut peaks = Vec::new();
    // `both`: the source has as many routes of the family that waits.
    for both in [false, true] {
        for (clients, rows) in [(8, 2_048), (8, 4_096), (32, 2_048), (32, 4_096)] {
            let (mut m, tx, mut outputs) = setup(clients, rows);
            if both {
                let mut held = v6_rows(rows.try_into().unwrap());
                for route in &mut held {
                    set_peer(route, peer_v4(SOURCE));
                }
                m.handle_update(update(SOURCE, held));
                drain_route_chunks(&mut m);
            }
            let mut tables = initial(&mut outputs);
            tx.try_send(down(SOURCE)).unwrap();
            let mut actor = std::pin::pin!(m.run_actor());
            let mut peak = 0;
            let start = input_visits();
            let input = rows as usize * (usize::from(both) + 1);
            for _ in 0..10_000 {
                let before = input_visits();
                step(actor.as_mut());
                peak = peak.max(input_visits() - before);
                for (t, rx) in tables.iter_mut().zip(&mut outputs) {
                    t.read(rx, true);
                }
                if tables.iter().all(|t| t.rows.is_empty()) && input_visits() - start >= input {
                    break;
                }
                tokio::task::yield_now().await;
            }
            assert!(tables.iter().all(|t| t.rows.is_empty()));
            assert!(input_visits() - start >= input);
            peaks.push((clients, rows, both, peak));
        }
    }
    eprintln!("source input visits per poll: {peaks:?}");
    assert!(
        peaks
            .iter()
            .all(|&(.., n)| n <= crate::manager::ROUTES_RECEIVED_CHUNK_SIZE)
    );
}

#[tokio::test(start_paused = true)]
async fn the_last_waiters_own_table_leaves_in_pages_before_the_release() {
    let (mut m, _tx, mut outputs) = setup(CLIENTS, ROWS);
    let mut tables = initial(&mut outputs);
    m.handle_update(update(V6_WAITER, v6_rows(2_048)));
    drain_route_chunks(&mut m);
    m.handle_update(down(V6_WAITER));
    while m.source_departure.is_some() {
        assert!(m.selection_deferred(V6));
        m.advance_source_departure();
    }
    assert!(!m.selection_deferred(V6));
    assert_paced_fallbacks_where(&m.metrics, |job| job == "source_departure", &[]);
    drain_unicast_release(&mut m);
    let want = fresh(ROWS, None, false);
    for (t, rx) in tables.iter_mut().zip(&mut outputs) {
        t.read(rx, false);
        assert_eq!(t.markers, [V4, V6]);
        assert_eq!(t.rows, want.rows);
    }
}

/// Its pages end the hold, even if it only had live routes.
#[tokio::test(start_paused = true)]
async fn the_last_waiter_with_live_routes_leaves_in_pages_before_the_release() {
    let (mut m, tx, mut outputs) = setup(CLIENTS, ROWS);
    let mut tables = initial(&mut outputs);
    let rows = (ROWS..2 * ROWS).map(|n| make_indexed_route(n, V6_WAITER));
    m.handle_update(update(V6_WAITER, rows.collect()));
    drain_route_chunks(&mut m);
    m.handle_update(RibUpdate::RoutesReceived {
        peer: peer_v4(V6_WAITER),
        session_id: 1,
        announced: vec![],
        withdrawn: v6_rows(7).iter().map(|r| (r.prefix, r.path_id)).collect(),
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    });
    drain_route_chunks(&mut m);
    let metrics = m.metrics.clone();
    let mut actor = std::pin::pin!(m.run_actor());
    finish(
        Event::Leave,
        tx,
        actor.as_mut(),
        &mut outputs,
        &mut tables,
        ROWS,
        None,
    )
    .await;
    assert_paced_fallbacks_where(&metrics, |job| job == "source_departure", &[]);
}

#[tokio::test(start_paused = true)]
async fn loss_finishes_before_the_waiting_familys_release() {
    for event in [
        Event::End,
        Event::Deadline,
        Event::Leave,
        Event::ChangeAgain,
    ] {
        let (m, tx, mut outputs) = setup(CLIENTS, ROWS);
        approach_deadline(&m, event).await;
        let mut tables = initial(&mut outputs);
        tx.try_send(down(SOURCE)).unwrap();
        let mut actor = std::pin::pin!(m.run_actor());
        let start = input_visits();
        for _ in 0..100 {
            step(actor.as_mut());
            if input_visits() > start {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert!((1..ROWS as usize).contains(&(input_visits() - start)));
        for (t, rx) in tables.iter_mut().zip(&mut outputs) {
            t.read(rx, true);
        }
        finish(
            event,
            tx,
            actor.as_mut(),
            &mut outputs,
            &mut tables,
            0,
            None,
        )
        .await;
    }
}

thread_local! {
    /// Turns that left messages in the queue for an open page.
    static WAITED: Cell<usize> = const { Cell::new(0) };
}

/// From its group's stage to its last client, a page of a lost source is the
/// actor's only work: a policy move in between could take a client whose sent
/// routes are as many as its group's, but not the same.
#[tokio::test(start_paused = true)]
async fn nothing_else_runs_in_an_open_page() {
    let (mut m, tx, mut outputs) = setup(CLIENTS, ROWS);
    let mut tables = initial(&mut outputs);
    // A page can end, and a message rightly run, within one turn.
    m.test_primary_update_hook = Some(Arc::new(|_| {
        assert!(
            !departure_page_in_progress(),
            "a message ran in an open page"
        );
    }));
    m.actor_turn_check = Some(|m| {
        let waits = m.departure_page_open() && m.primary_backlog() > 0;
        WAITED.set(WAITED.get() + usize::from(waits));
    });
    tx.try_send(down(SOURCE)).unwrap();
    let mut actor = std::pin::pin!(m.run_actor());
    for _ in 0..100 {
        step(actor.as_mut());
        if departure_page_in_progress() {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert!(departure_page_in_progress(), "no turn ended in a page");
    let peer = peer_v4(client(0));
    tx.try_send(RibUpdate::RefreshPeerOutbound {
        peer,
        reply: oneshot::channel().0,
        done: None,
    })
    .unwrap();
    tx.try_send(RibUpdate::PrepareOutboundPrefixLimits {
        txn: 1,
        config: limit_config(&[(peer, Some(4_000), None)], &[]),
        reply: oneshot::channel().0,
    })
    .unwrap();
    tx.try_send(RibUpdate::ApplyOutboundPrefixLimits {
        txn: 1,
        activate: true,
        reply: oneshot::channel().0,
    })
    .unwrap();
    // This sends the policy move and the release into the same page.
    finish(
        Event::ChangeAgain,
        tx,
        actor.as_mut(),
        &mut outputs,
        &mut tables,
        0,
        None,
    )
    .await;
    assert!(WAITED.get() > 0, "no message waited for a page");
}

/// Each selected page records its keys for the hold under a handoff of its
/// own, although the page itself keeps its worker.
#[tokio::test(start_paused = true)]
async fn departure_handoffs_beside_a_hold_do_not_grow_with_its_pages() {
    let mut seen = Vec::new();
    for rows in [4_096, 8_192] {
        let (mut m, _tx, mut outputs) = setup(CLIENTS, rows);
        let _tables = initial(&mut outputs);
        let before = crate::manager::executor_handoffs().0;
        m.handle_update(down(SOURCE));
        let mut turns = 0;
        while m.source_departure.is_some() {
            m.poll_source_departure_turn();
            for rx in &mut outputs {
                while rx.try_recv().is_ok() {}
            }
            turns += 1;
        }
        assert!(turns > 3, "{turns}");
        seen.push(crate::manager::executor_handoffs().0 - before);
    }
    assert_eq!(seen[0], seen[1], "handoffs for 4,096 and 8,192 rows");
}
