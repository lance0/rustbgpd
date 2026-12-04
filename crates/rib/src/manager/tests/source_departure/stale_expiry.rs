use super::*;

/// Drive the timer arm, not a synthetic `PeerDown`. Record physical visits and
/// selection submissions across the *whole* expiry, including the firing poll.
#[tokio::test(start_paused = true)]
async fn terminal_gr_expiry_bounds_selection_through_receiver_withdrawals() {
    let mut results = Vec::new();
    for count in [8, 32] {
        for rows in [4096, 8192] {
            let (tx, rx) = mpsc::channel(16);
            let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
            manager.outbound_row_credit_override = None;
            for source in [SOURCE, OTHER] {
                register_test_peer(&mut manager, peer_v4(source), 0);
            }
            let mut receivers: Vec<_> = (0..count)
                .map(|i| join(&mut manager, i, Shape::Grouped))
                .collect();
            seed(&mut manager, Shape::Grouped, rows);
            for rx in &mut receivers {
                assert_initial(rx, Shape::Grouped, rows);
            }
            manager.handle_update(super::super::timer_cutoffs::restart(SOURCE, 0, 2, 60));
            // Stale marking is a separate event; expiry starts with every
            // receiver still advertising the source's retained routes.
            for rx in &mut receivers {
                while let Ok(update) = rx.try_recv().map(delivered) {
                    assert!(update.unicast_withdrawals().next().is_none());
                }
            }
            tokio::time::advance(Duration::from_secs(2)).await;
            observe_input_work(&mut manager);
            WINNER_DURING_DEPARTURE.set(false);
            manager.actor_turn_check = Some(observe_winner);
            let mut actor = Box::pin(manager.run_actor());
            let mut streams: Vec<Vec<_>> = (0..count).map(|_| Vec::new()).collect();
            let mut sender = Some(tx);
            let mut peak = [0; 2];
            let mut total = [0; 2];
            // Report other dimensions separately: a prefix submission is
            // not a bound on candidate comparisons or receiver delivery.
            let mut checkpoints = crate::manager::slice_timing::checkpoints();
            let mut hottest = (0, "", 0);
            let mut receiver_peak = [0; 2];
            take_receiver_rows();
            let end = poll_fn(|cx| {
                let result = actor.as_mut().poll(cx);
                let after = crate::manager::slice_timing::checkpoints();
                let deltas = after.iter().map(|(&stage, &n)| {
                    (
                        stage,
                        n - checkpoints.get(stage).copied().unwrap_or_default(),
                    )
                });
                let sum = deltas.clone().map(|(_, n)| n).sum();
                if sum > hottest.0 {
                    let (stage, n) = deltas.max_by_key(|(_, n)| *n).unwrap();
                    hottest = (sum, stage, n);
                }
                checkpoints = after;
                receiver_peak[0] = receiver_peak[0].max(take_receiver_rows());
                let mut emitted = 0;
                for (i, n) in INPUT_WORK.replace([0; 2]).into_iter().enumerate() {
                    peak[i] = peak[i].max(n);
                    total[i] += n;
                }
                for (rx, stream) in receivers.iter_mut().zip(&mut streams) {
                    for update in std::iter::from_fn(|| rx.try_recv().ok().map(delivered)) {
                        emitted += update.unicast_withdrawals().count();
                        stream.push(update);
                    }
                }
                receiver_peak[1] = receiver_peak[1].max(emitted);
                if let Some(tx) = sender.take() {
                    tx.try_send(announce(OTHER, probe_prefix())).unwrap();
                }
                result
            })
            .await;
            assert!(total[1] >= rows as usize, "selection witness: {total:?}");
            let interleaved = streams
                .iter()
                .map(|updates| assert_departed(updates, Shape::Grouped, rows))
                .fold(false, |any, here| any | here);
            eprintln!(
                "GR expiry K={count} D={rows} peak visits/selection={peak:?} total={total:?} disjoint_during={} interleaved={interleaved}",
                WINNER_DURING_DEPARTURE.get()
            );
            eprintln!(
                "GR expiry K={count} D={rows} peak checkpoints/top stage/count={hottest:?} peak receiver visits/withdrawals={receiver_peak:?}"
            );
            results.push((
                peak,
                total[0] >= rows as usize,
                WINNER_DURING_DEPARTURE.get() && interleaved,
            ));
            assert!(!end.ribs.contains_key(&peer_v4(SOURCE)));
        }
    }
    assert!(
        results.iter().all(|(peak, visited, interleaved)| *visited
            && *interleaved
            && peak.iter().all(|&n| n <= ROUTES_RECEIVED_CHUNK_SIZE)),
        "GR expiry physical-poll peaks: {results:?}"
    );
}

#[tokio::test(start_paused = true)]
async fn deferred_collision_successor_waits_for_predecessor_withdrawals_and_keeps_wait_age() {
    for failback in [false, true] {
        let (tx, rx) = mpsc::channel(8);
        let mut m = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
        let p = peer_v4(SOURCE);
        let mut observer = join(&mut m, 0, Shape::Grouped);
        let (writer, mut successor) = mpsc::channel(128);
        let mut writer = Some(writer);
        if failback {
            m.handle_update(test_peer_up(p, 2, writer.take().unwrap()));
        }
        register_deferred_test_peer(&mut m, &tx, p, 0);
        while successor.try_recv().is_ok() {}
        seed(&mut m, Shape::Grouped, 2048);
        assert_initial(&mut observer, Shape::Grouped, 2048);
        register_test_peer(&mut m, peer_v4(OTHER), 0);
        m.handle_update(announce(OTHER, probe_prefix()));
        drain_route_chunks(&mut m);
        while observer.try_recv().is_ok() {}
        if failback {
            m.handle_update(down(SOURCE));
        } else {
            m.handle_update(test_peer_up(p, 2, writer.take().unwrap()));
        }
        assert!(m.source_departure.is_some());
        assert!(!m.outbound_peers.contains_key(&p));
        assert!(successor.try_recv().is_err());

        // Keep the real registration pending *after* predecessor cleanup.
        let (reply, _barrier) = oneshot::channel();
        tx.try_send(RibUpdate::QueryLocRibCount { reply }).unwrap();
        m.initial_dump_defer_min_routes = 0;
        tokio::time::advance(Duration::from_secs(3)).await;
        let mut withdrawn = BTreeSet::new();
        while m.source_departure.is_some() {
            assert!(successor.try_recv().is_err());
            m.advance_source_departure();
            while let Ok(update) = observer.try_recv().map(delivered) {
                for &(prefix, _) in update.unicast_withdrawals() {
                    assert!(withdrawn.insert(prefix));
                }
            }
        }
        assert_eq!(withdrawn, expected_rows(2048));
        m.sample_outbound_registration_wait();
        assert_eq!(
            gauge_metric_value(
                &m.metrics,
                "bgp_rib_outbound_registration_pending_oldest_seconds",
                &[]
            ),
            3.0
        );
        assert!(!m.outbound_peers.contains_key(&p));
        assert!(matches!(
            m.rx.try_recv(),
            Ok(RibUpdate::QueryLocRibCount { .. })
        ));
        m.advance_pending_initial_registration();
        assert_eq!(m.outbound_session_ids.get(&p), Some(&2));
        let mut updates: Vec<_> = std::iter::from_fn(|| successor.try_recv().ok())
            .map(delivered)
            .collect();
        assert_eq!(
            updates
                .iter()
                .filter(|u| u.request_refresh_all_negotiated)
                .count(),
            usize::from(failback)
        );
        assert_eq!(
            updates
                .iter()
                .flat_map(|u| u.announce.iter().map(|r| r.prefix))
                .collect::<Vec<_>>(),
            [Prefix::V4(probe_prefix())]
        );
        assert!(
            updates
                .pop()
                .unwrap()
                .end_of_rib
                .contains(&(Afi::Ipv4, Safi::Unicast))
        );
        assert_paced_fallbacks(&m.metrics, &[]);
    }
}

#[tokio::test]
async fn deleted_retained_source_keeps_handle_until_withdrawals_before_release_and_new_ingress() {
    let (tx, rx) = mpsc::channel(16);
    let mut m = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let endpoint = crate::PeerEndpoint::new(IpAddr::V4(SOURCE), None);
    let old = PeerId::allocate(endpoint.clone());
    let mut observer = join(&mut m, 0, Shape::Grouped);
    register_test_peer(&mut m, old, 0);
    let routes = (0..2048)
        .map(|row| {
            let mut r = make_route(prefix(row), SOURCE);
            r.peer = old;
            r
        })
        .collect();
    m.handle_update(test_routes_received(old, routes));
    drain_route_chunks(&mut m);
    let mut restart = super::super::timer_cutoffs::restart(SOURCE, 0, 120, 360);
    let RibUpdate::PeerGracefulRestart { peer, .. } = &mut restart else {
        unreachable!()
    };
    *peer = old;
    m.handle_update(restart);
    assert!(m.retention_owner.contains_key(&old));
    while observer.try_recv().is_ok() {}
    m.handle_update(RibUpdate::PeerDeleted {
        peer: old,
        label: None,
        keep_series: false,
    });
    assert!(m.source_departure.is_some());
    tx.try_send(RibUpdate::PeerDeleted {
        peer: old,
        label: None,
        keep_series: false,
    })
    .unwrap();
    tx.try_send(RibUpdate::ReleasePeer { peer: old }).unwrap();
    tx.try_send(registering_peer_up(old, 1)).unwrap();
    let new = PeerId::allocate(endpoint);
    tx.try_send(registering_peer_up(new, 1)).unwrap();
    let mut route = make_route(probe_prefix(), SOURCE);
    route.peer = new;
    tx.try_send(super::super::lifecycle::test_session_routes_received(
        new,
        1,
        vec![route],
    ))
    .unwrap();
    drop(tx);
    let mut actor = Box::pin(m.run_actor());
    let mut withdrawn = BTreeSet::new();
    let mut new_row = false;
    let end = poll_fn(|cx| {
        let state = actor.as_mut().poll(cx);
        while let Ok(update) = observer.try_recv().map(delivered) {
            for &(prefix, _) in update.unicast_withdrawals() {
                assert!(withdrawn.insert(prefix));
            }
            for r in update.announce.iter() {
                assert_eq!(
                    withdrawn.len(),
                    2048,
                    "successor before incumbent retirement"
                );
                assert_eq!((r.peer, r.prefix), (new, Prefix::V4(probe_prefix())));
                new_row = true;
            }
        }
        if withdrawn.len() < 2048 {
            assert!(old.is_live(), "release passed incumbent retirement");
        }
        state
    })
    .await;
    assert!(new_row && !old.is_live() && new.is_live());
    assert!(!end.ribs.contains_key(&old) && end.ribs.contains_key(&new));
    assert_paced_fallbacks(&end.metrics, &[]);
    assert!(new.release());
}

/// The predecessor is a readable receiver until its replacement's input
/// reset has selected and distributed the alternate. Treating it like an
/// ordinary detached source would silently omit that final advertisement.
#[tokio::test]
async fn registered_replacement_delivers_alternate_to_old_writer_before_new_eor() {
    let (_tx, rx) = mpsc::channel(16);
    let mut m = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let p = peer_v4(SOURCE);
    let (tx, mut old) = mpsc::channel(128);
    m.handle_update(test_peer_up(p, 0, tx));
    register_test_peer(&mut m, peer_v4(OTHER), 0);
    seed(&mut m, Shape::Grouped, 2048);
    m.handle_update(announce(OTHER, prefix(0)));
    drain_route_chunks(&mut m);
    assert_eq!(m.loc_rib.get(&Prefix::V4(prefix(0))).unwrap().peer, p);
    while old.try_recv().is_ok() {}
    let (new_tx, mut new) = mpsc::channel(128);
    m.handle_update(test_peer_up(p, 1, new_tx));
    assert!(m.source_departure.is_none());
    for receiver in [&mut old, &mut new] {
        let mut offered = Vec::new();
        while let Ok(update) = receiver.try_recv().map(delivered) {
            offered.extend(update.announce.iter().map(|r| (r.prefix, r.peer)));
        }
        assert_eq!(offered, [(Prefix::V4(prefix(0)), peer_v4(OTHER))]);
    }
    assert_paced_fallbacks(&m.metrics, &[("source_departure", "ineligible_shape", 1.0)]);
}
