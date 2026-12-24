use super::*;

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
    for clients in [8, 32] {
        for rows in [2_048, 4_096] {
            let (m, tx, mut outputs) = setup(clients, rows);
            let mut tables = initial(&mut outputs);
            tx.try_send(down(SOURCE)).unwrap();
            let mut actor = std::pin::pin!(m.run_actor());
            let mut peak = 0;
            let start = input_visits();
            for _ in 0..10_000 {
                let before = input_visits();
                step(actor.as_mut());
                peak = peak.max(input_visits() - before);
                for (t, rx) in tables.iter_mut().zip(&mut outputs) {
                    t.read(rx, true);
                }
                if tables.iter().all(|t| t.rows.is_empty()) {
                    break;
                }
                tokio::task::yield_now().await;
            }
            assert!(tables.iter().all(|t| t.rows.is_empty()));
            assert!(input_visits() - start >= rows as usize);
            peaks.push((clients, rows, peak));
        }
    }
    eprintln!("source input visits per poll: {peaks:?}");
    assert!(
        peaks
            .iter()
            .all(|&(_, _, n)| n <= crate::manager::ROUTES_RECEIVED_CHUNK_SIZE)
    );
}

#[tokio::test(start_paused = true)]
async fn the_last_waiters_own_table_is_still_removed_before_release() {
    let (mut m, _tx, mut outputs) = setup(CLIENTS, ROWS);
    let mut tables = initial(&mut outputs);
    m.handle_update(update(V6_WAITER, v6_rows(2_048)));
    drain_route_chunks(&mut m);
    m.handle_update(down(V6_WAITER));
    assert_paced_fallbacks_where(
        &m.metrics,
        |job| job == "source_departure",
        &[("source_departure", "selection_release", 1.0)],
    );
    drain_unicast_release(&mut m);
    let want = fresh(ROWS, None, false);
    for (t, rx) in tables.iter_mut().zip(&mut outputs) {
        t.read(rx, false);
        assert_eq!(t.markers, [V4, V6]);
        assert_eq!(t.rows, want.rows);
    }
}

/// Its loss ends the hold in the same turn, even if it only had live routes.
#[tokio::test(start_paused = true)]
async fn the_last_waiter_with_live_routes_is_removed_before_release() {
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
    assert_paced_fallbacks_where(
        &metrics,
        |job| job == "source_departure",
        &[("source_departure", "selection_release", 1.0)],
    );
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
