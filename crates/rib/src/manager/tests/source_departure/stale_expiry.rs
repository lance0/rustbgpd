use super::*;
use crate::adj_rib_in::AdjRibIn;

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
            drain_source_departure(&mut manager);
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
        // Predecessor cleanup left one survivor in a multi-page table.
        // Registration installs the session before replay sends its marker.
        let mut updates = Vec::new();
        for _ in 0..10 {
            updates.extend(std::iter::from_fn(|| successor.try_recv().ok()).map(delivered));
            if !m.is_initial_member_replay(p) {
                break;
            }
            m.wake_initial_member_replay();
            m.service_initial_member_replay();
        }
        assert!(!m.is_initial_member_replay(p));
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
    let endpoint = crate::PeerEndpoint::new(IpAddr::V4(SOURCE), None, None);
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
    drain_source_departure(&mut m);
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

/// More physical slots than one departure page holds.
const PAGED_ROWS: u32 = 2048;

/// Fewer slots than one departure page, but more receiver keys than the
/// small-departure threshold allows in one fan-out turn.
const SMALL_PURGE_ROWS: u32 = 512;

/// A GR source returning before its End-of-RIB, short of an installed writer.
#[derive(Clone, Copy, Debug)]
enum Returning {
    /// `PeerUp` installed the live record; queued work defers the writer.
    DeferredPeerUp,
    /// Establishment staged session context ahead of its `PeerUp`.
    StagedContext,
}

fn gr_source_with_observer(
    manager: &mut RibManager,
    rows: u32,
) -> mpsc::Receiver<OutboundRouteUpdate> {
    register_test_peer(manager, peer_v4(SOURCE), 0);
    let mut observer = join(manager, 0, Shape::Grouped);
    seed(manager, Shape::Grouped, rows);
    assert_initial(&mut observer, Shape::Grouped, rows);
    manager.handle_update(super::super::timer_cutoffs::restart(SOURCE, 0, 2, 60));
    drain_source_departure(manager);
    while observer.try_recv().is_ok() {}
    observer
}

/// Withdrawn prefixes; any announcement must be `allowed`.
fn withdrawn_rows(
    observer: &mut mpsc::Receiver<OutboundRouteUpdate>,
    allowed: Option<Prefix>,
) -> BTreeSet<Prefix> {
    let mut withdrawn = BTreeSet::new();
    while let Ok(update) = observer.try_recv().map(delivered) {
        for route in update.announce.iter() {
            assert_eq!(Some(route.prefix), allowed, "unexpected announcement");
            assert_eq!(route.peer, peer_v4(SOURCE));
        }
        for &(prefix, _) in update.unicast_withdrawals() {
            assert!(withdrawn.insert(prefix), "duplicate withdrawal of {prefix}");
        }
    }
    withdrawn
}

/// A configuration purge is a terminal session end, not a timer expiry.
/// Bound its first turn too; paging only the receiver fanout is too late.
#[tokio::test]
async fn retained_source_purge_pages_input_and_withdraws_every_row() {
    let (_tx, rx) = mpsc::channel(8);
    let mut m = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let mut observer = gr_source_with_observer(&mut m, PAGED_ROWS);
    observe_input_work(&mut m);
    m.handle_update(down(SOURCE));
    let mut withdrawn = BTreeSet::new();
    loop {
        let work = INPUT_WORK.replace([0; 2]);
        assert!(
            work.iter().all(|&n| n <= ROUTES_RECEIVED_CHUNK_SIZE),
            "retained source purge exceeded one page: {work:?}"
        );
        for row in withdrawn_rows(&mut observer, None) {
            assert!(withdrawn.insert(row), "duplicate withdrawal of {row}");
        }
        if m.source_departure.is_none() {
            break;
        }
        m.advance_source_departure();
    }
    assert_eq!(withdrawn, expected_rows(PAGED_ROWS));
}

/// A GR peer's terminal purge with no live registration is an ordinary
/// departure: with an outbound prefix limit configured its input still pages,
/// and nothing counts as a fallback.
#[tokio::test]
async fn gr_terminal_purge_pages_with_an_outbound_prefix_limit() {
    use super::super::outbound_prefix_limits::{apply, limit_config, prepare};
    let (_tx, rx) = mpsc::channel(8);
    let mut m = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    register_test_peer(&mut m, peer_v4(SOURCE), 0);
    seed(&mut m, Shape::Grouped, PAGED_ROWS);
    m.handle_update(super::super::timer_cutoffs::restart(SOURCE, 0, 2, 60));
    drain_source_departure(&mut m);
    assert!(m.gr_peers.contains_key(&peer_v4(SOURCE)));
    prepare(
        &mut m,
        1,
        limit_config(&[(peer_v4(OTHER), Some(3), None)], &[]),
    )
    .unwrap();
    apply(&mut m, 1, true).unwrap();
    observe_input_work(&mut m);
    m.handle_update(down(SOURCE));
    assert_eq!(INPUT_WORK.get(), [0; 2], "the purge must select in pages");
    drain_source_departure(&mut m);
    assert!(m.ribs.is_empty(), "the retained purge is terminal");
    assert_paced_fallbacks(&m.metrics, &[]);
}

#[derive(Clone, Copy, Debug)]
enum TerminalEnd {
    BeforeEor,
    LlgrOnly,
    PartlyRefreshed,
    NothingRetained,
}

#[tokio::test(start_paused = true)]
async fn terminal_disconnect_before_eor_pages_before_reconnect() {
    terminal_disconnect(TerminalEnd::BeforeEor).await;
}

#[tokio::test(start_paused = true)]
async fn terminal_disconnect_with_only_llgr_stale_routes() {
    terminal_disconnect(TerminalEnd::LlgrOnly).await;
}

#[tokio::test(start_paused = true)]
async fn terminal_disconnect_with_refreshed_and_stale_routes() {
    terminal_disconnect(TerminalEnd::PartlyRefreshed).await;
}

#[tokio::test(start_paused = true)]
async fn terminal_disconnect_when_restart_retains_no_family() {
    terminal_disconnect(TerminalEnd::NothingRetained).await;
}

async fn terminal_disconnect(end: TerminalEnd) {
    use super::super::gr_llgr::gr_gauges;
    let (tx, rx) = mpsc::channel(8);
    let mut m = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let peer = peer_v4(SOURCE);
    let mut observer = if matches!(end, TerminalEnd::LlgrOnly) {
        gr_llgr_source_with_observer(&mut m, PAGED_ROWS)
    } else {
        gr_source_with_observer(&mut m, PAGED_ROWS)
    };
    let (old, _old_rx) = mpsc::channel(32);
    m.handle_update(test_peer_up(peer, 1, old));
    assert_eq!(m.current_session_id(peer), Some(1));
    assert!(m.gr_peers.contains_key(&peer));
    if matches!(end, TerminalEnd::LlgrOnly) {
        assert_eq!(
            m.ribs[&peer].retained_family_len(V4, true),
            PAGED_ROWS as usize
        );
        assert!(m.next_llgr_deadline().is_some());
    }
    let fresh = matches!(end, TerminalEnd::PartlyRefreshed);
    if fresh {
        m.handle_update(refresh_first_row(1));
        drain_route_chunks(&mut m);
        assert!(!m.loc_rib.get(&Prefix::V4(prefix(0))).unwrap().is_stale);
    }
    assert_eq!(
        gr_gauges(&m, peer),
        (1.0, f64::from(PAGED_ROWS - u32::from(fresh)))
    );
    assert!(withdrawn_rows(&mut observer, Some(Prefix::V4(prefix(0)))).is_empty());

    Box::pin(check_terminal_departure(m, tx, observer, end)).await;
}

async fn check_terminal_departure(
    mut m: RibManager,
    tx: mpsc::Sender<RibUpdate>,
    mut observer: mpsc::Receiver<OutboundRouteUpdate>,
    end: TerminalEnd,
) {
    use super::super::gr_llgr::gr_gauges;
    let peer = peer_v4(SOURCE);
    let terminal = if matches!(end, TerminalEnd::NothingRetained) {
        let mut restart = super::super::timer_cutoffs::restart(SOURCE, 1, 120, 360);
        if let RibUpdate::PeerGracefulRestart { gr_families, .. } = &mut restart {
            gr_families.clear();
        }
        restart
    } else {
        RibUpdate::PeerDown {
            peer,
            session_id: 1,
        }
    };
    observe_input_work(&mut m);
    m.handle_update(terminal);
    let mut peak = INPUT_WORK.replace([0; 2]);
    assert_eq!(m.current_session_id(peer), None);
    assert_eq!(gr_gauges(&m, peer), (0.0, 0.0));
    assert!(m.next_gr_deadline().is_none() && m.next_llgr_deadline().is_none());
    assert!(!m.ribs.contains_key(&peer));
    let paged = m.source_departure.is_some();

    // A new session advertising the very same NLRI must follow every
    // withdrawal, even if it arrives before the first page is delivered.
    let (writer, mut new) = mpsc::channel(32);
    tx.try_send(test_peer_up(peer, 2, writer)).unwrap();
    tx.try_send(refresh_first_row(2)).unwrap();
    drop(tx);
    let mut actor = Box::pin(m.run_actor());
    let mut remaining = expected_rows(PAGED_ROWS);
    let mut announcements = 0;
    let mut markers = 0;
    let m = poll_fn(|cx| {
        let state = actor.as_mut().poll(cx);
        for (n, work) in peak.iter_mut().zip(INPUT_WORK.replace([0; 2])) {
            *n = (*n).max(work);
        }
        while let Ok(update) = observer.try_recv().map(delivered) {
            assert!(update.end_of_rib.is_empty() && update.refresh_markers.is_empty());
            for &(key, path) in update.unicast_withdrawals() {
                assert!(remaining.remove(&key), "unexpected withdrawal {key}");
                assert_eq!(path, 0);
            }
            for row in update.announce.iter() {
                assert!(remaining.is_empty());
                assert_eq!((row.peer, row.prefix), (peer, Prefix::V4(prefix(0))));
                assert!(!row.is_stale && !row.status.is_llgr_stale());
                announcements += 1;
            }
        }
        while let Ok(update) = new.try_recv().map(delivered) {
            assert!(remaining.is_empty());
            assert!(update.announce.is_empty() && update.unicast_withdrawals().next().is_none());
            markers += update.end_of_rib.len();
        }
        state
    })
    .await;
    assert!(remaining.is_empty());
    assert_eq!((announcements, markers), (1, 1));
    assert_eq!(m.current_session_id(peer), Some(2));
    assert_eq!((m.ribs[&peer].len(), m.loc_rib.len()), (1, 1));
    assert_eq!(gr_gauges(&m, peer), (0.0, 0.0));
    assert!(
        paged
            && peak
                .iter()
                .all(|n| (1..=ROUTES_RECEIVED_CHUNK_SIZE).contains(n)),
        "{end:?}: paged={paged} peak={peak:?}"
    );
}

/// A terminal purge too small to page its input still pages the receiver
/// fan-out, and counts no fallback for the fan-out it paced.
#[tokio::test]
async fn gr_terminal_purge_pages_a_small_receiver_fanout() {
    let (_tx, rx) = mpsc::channel(8);
    let mut m = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let mut observer = gr_source_with_observer(&mut m, SMALL_PURGE_ROWS);
    assert_eq!(m.outbound_peers.len(), 1);
    m.handle_update(down(SOURCE));
    assert!(
        m.source_departure.is_some(),
        "the fan-out must page even when the input fits one turn"
    );
    let mut withdrawn = BTreeSet::new();
    while m.source_departure.is_some() {
        m.advance_source_departure();
    }
    for row in withdrawn_rows(&mut observer, None) {
        assert!(withdrawn.insert(row), "duplicate withdrawal of {row}");
    }
    assert_eq!(withdrawn, expected_rows(SMALL_PURGE_ROWS));
    assert_paced_fallbacks(&m.metrics, &[]);
}

/// A terminal purge during the LLGR phase takes the same detached
/// departure: the input retires by page and every retained row is
/// withdrawn exactly once on the wire.
#[tokio::test]
async fn llgr_phase_terminal_purge_withdraws_every_retained_row() {
    let (_tx, rx) = mpsc::channel(8);
    let mut m = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let mut observer = gr_llgr_source_with_observer(&mut m, PAGED_ROWS);
    observe_input_work(&mut m);
    m.handle_update(down(SOURCE));
    let mut withdrawn = BTreeSet::new();
    loop {
        let work = INPUT_WORK.replace([0; 2]);
        assert!(
            work.iter().all(|&n| n <= ROUTES_RECEIVED_CHUNK_SIZE),
            "LLGR terminal purge exceeded one page: {work:?}"
        );
        for row in withdrawn_rows(&mut observer, None) {
            assert!(withdrawn.insert(row), "duplicate withdrawal of {row}");
        }
        if m.source_departure.is_none() {
            break;
        }
        m.advance_source_departure();
    }
    assert_eq!(withdrawn, expected_rows(PAGED_ROWS));
    assert_paced_fallbacks(&m.metrics, &[]);
}

/// A GR source that negotiated LLGR, retained `rows` routes and had its GR
/// timer promote them to the LLGR phase. The observer negotiates LLGR too,
/// so the retained rows stay on its wire until the terminal purge.
fn gr_llgr_source_with_observer(
    manager: &mut RibManager,
    rows: u32,
) -> mpsc::Receiver<OutboundRouteUpdate> {
    let observer = peer_v4(Ipv4Addr::from(0xc000_0201));
    manager.handle_update(RibUpdate::SetPeerExportEncoder {
        peer: observer,
        session_id: 1,
        encoder: ReusableExactExportEncoder::new(1, 1),
    });
    let (out_tx, mut observer_rx) = mpsc::channel(256);
    let mut up = test_peer_up(observer, 1, out_tx);
    if let RibUpdate::PeerUp {
        negotiated_llgr_families,
        ..
    } = &mut up
    {
        *negotiated_llgr_families = ipv4_sendable();
    }
    manager.handle_update(up);
    register_test_peer(manager, peer_v4(SOURCE), 0);
    seed(manager, Shape::Grouped, rows);
    assert_initial(&mut observer_rx, Shape::Grouped, rows);
    let mut restart = super::super::timer_cutoffs::restart(SOURCE, 0, 2, 60);
    if let RibUpdate::PeerGracefulRestart {
        peer_llgr_capable,
        peer_llgr_families,
        llgr_stale_time,
        ..
    } = &mut restart
    {
        *peer_llgr_capable = true;
        *peer_llgr_families = vec![rustbgpd_wire::LlgrFamily {
            afi: Afi::Ipv4,
            safi: Safi::Unicast,
            forwarding_preserved: true,
            stale_time: 10,
        }];
        *llgr_stale_time = 10;
    }
    manager.handle_update(restart);
    drain_source_departure(manager);
    assert_eq!(manager.current_session_id(peer_v4(SOURCE)), None);
    while observer_rx.try_recv().is_ok() {}
    manager.sweep_gr_stale(peer_v4(SOURCE));
    drain_source_departure(manager);
    assert!(manager.llgr_peers.contains_key(&peer_v4(SOURCE)));
    // Promotion may re-send a prefix more than once with different
    // attributes; what matters is that every retained prefix stays on the
    // wire as LLGR-stale, so the later purge owns its sole withdrawal.
    let mut promoted = BTreeSet::new();
    while let Ok(update) = observer_rx.try_recv().map(delivered) {
        assert!(update.unicast_withdrawals().next().is_none());
        for route in update
            .announce
            .iter()
            .filter(|route| route.status.is_llgr_stale())
        {
            promoted.insert(route.prefix);
        }
    }
    assert_eq!(promoted, expected_rows(rows));
    observer_rx
}

/// GR expiry before the returning session's End-of-RIB, at a size that
/// would otherwise page. A deferred registration has no outbound writer
/// yet and a staged session has no live record, so neither shows up as an
/// installed predecessor; the whole-source departure must still not start.
#[tokio::test]
async fn gr_expiry_before_eor_keeps_a_returning_session_above_the_page_size() {
    for returning in [Returning::DeferredPeerUp, Returning::StagedContext] {
        let (tx, rx) = mpsc::channel(8);
        let mut m = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
        let p = peer_v4(SOURCE);
        let mut observer = gr_source_with_observer(&mut m, PAGED_ROWS);
        match returning {
            Returning::DeferredPeerUp => register_deferred_test_peer(&mut m, &tx, p, 1),
            Returning::StagedContext => {
                m.handle_update(RibUpdate::SetPeerPolicyContext {
                    peer: p,
                    session_id: 1,
                    peer_group: Some("edge".to_string()),
                });
                assert!(m.live_sessions.get(&p).is_none_or(Vec::is_empty));
                assert!(m.staged_peer_session_present(p));
            }
        }
        // Every other detached-input gate passes.
        assert!(m.can_detach_reset_input(p), "{returning:?}");

        m.sweep_gr_stale(p);

        assert!(
            m.source_departure.is_none(),
            "{returning:?}: a returning session must not start a departure"
        );
        assert_eq!(
            withdrawn_rows(&mut observer, None),
            expected_rows(PAGED_ROWS),
            "{returning:?}"
        );
        match returning {
            Returning::DeferredPeerUp => {
                assert_eq!(m.ribs.get(&p).map(AdjRibIn::len), Some(0));
                assert!(m.peer_asn.contains_key(&p));
                assert_eq!(m.current_session_id(p), Some(1));
                assert!(m.pending_initial_registrations.contains(&p));
                m.advance_pending_initial_registration();
                assert!(m.outbound_peers.contains_key(&p));
            }
            Returning::StagedContext => {
                assert!(m.staged_peer_session_present(p));
                m.handle_update(registering_peer_up(p, 1));
                assert_eq!(m.current_session_id(p), Some(1));
                assert_eq!(m.peer_group.get(&p).map(String::as_str), Some("edge"));
            }
        }
    }
}

/// The same expiry after the deferred session re-advertised one row: that
/// row stays on the wire and exactly the other stale rows are withdrawn.
#[tokio::test]
async fn gr_expiry_keeps_a_row_refreshed_by_a_deferred_session_above_the_page_size() {
    let (tx, rx) = mpsc::channel(8);
    let mut m = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let p = peer_v4(SOURCE);
    let mut observer = gr_source_with_observer(&mut m, PAGED_ROWS);
    register_deferred_test_peer(&mut m, &tx, p, 1);
    m.handle_update(super::super::lifecycle::test_session_routes_received(
        p,
        1,
        vec![make_route(prefix(0), SOURCE)],
    ));
    drain_route_chunks(&mut m);

    m.sweep_gr_stale(p);

    assert!(m.source_departure.is_none());
    let refreshed = Prefix::V4(prefix(0));
    let mut stale = expected_rows(PAGED_ROWS);
    stale.remove(&refreshed);
    assert_eq!(withdrawn_rows(&mut observer, Some(refreshed)), stale);
    let best = m.loc_rib.get(&refreshed).expect("refreshed row kept");
    assert_eq!(best.peer, p);
    assert!(!best.is_stale);
    assert_eq!(m.ribs.get(&p).map(AdjRibIn::len), Some(1));
    m.advance_pending_initial_registration();
    assert!(m.outbound_peers.contains_key(&p));
}

fn refresh_first_row(session: u64) -> RibUpdate {
    super::super::lifecycle::test_session_routes_received(
        peer_v4(SOURCE),
        session,
        vec![make_route(prefix(0), SOURCE)],
    )
}

fn second_restart(m: &mut RibManager, refresh: bool) {
    let p = peer_v4(SOURCE);
    m.handle_update(registering_peer_up(p, 1));
    if refresh {
        m.handle_update(refresh_first_row(1));
        drain_route_chunks(m);
    }
    let mut second = gr_with_llgr(p, 100, ipv4_sendable(), ipv4_sendable(), 20);
    if let RibUpdate::PeerGracefulRestart { session_id, .. } = &mut second {
        *session_id = 1;
    }
    m.handle_update(second);
    drain_source_departure(m);
    let family = (Afi::Ipv4, Safi::Unicast);
    assert_eq!(m.ribs[&p].gr_stale_family_len(family), usize::from(refresh));
    assert_eq!(
        m.ribs[&p].retained_family_len(family, true),
        PAGED_ROWS as usize - usize::from(refresh)
    );
}

/// The second restart cannot outlive the original LLST, with or without
/// refreshed rows. Events arriving during the purge follow its withdrawals.
#[tokio::test(start_paused = true)]
async fn llgr_expiry_during_a_second_restart_pages_before_session_events() {
    for reconnect in [false, true] {
        let (tx, rx) = mpsc::channel(8);
        let mut m = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
        let p = peer_v4(SOURCE);
        let mut observer = gr_llgr_source_with_observer(&mut m, PAGED_ROWS);
        second_restart(&mut m, reconnect);
        while observer.try_recv().is_ok() {}
        tokio::time::advance(Duration::from_secs(10)).await;
        observe_input_work(&mut m);
        m.sweep_expired_llgr_stale(tokio::time::Instant::now());
        assert!(m.source_departure.is_some());
        assert_eq!(m.next_gr_deadline(), None);
        assert_eq!(m.next_llgr_deadline(), None);

        let mut withdrawn = BTreeSet::new();
        let mut sender = Some(tx);
        let mut actor = Box::pin(m.run_actor());
        let mut announced = false;
        let end = poll_fn(|cx| {
            let state = actor.as_mut().poll(cx);
            let work = INPUT_WORK.replace([0; 2]);
            assert!(
                work.iter().all(|&n| n <= ROUTES_RECEIVED_CHUNK_SIZE),
                "{work:?}"
            );
            while let Ok(update) = observer.try_recv().map(delivered) {
                for &(key, _) in update.unicast_withdrawals() {
                    assert!(withdrawn.insert(key), "duplicate withdrawal");
                }
                for row in update.announce.iter() {
                    assert_eq!(withdrawn.len(), PAGED_ROWS as usize);
                    assert_eq!(row.prefix, Prefix::V4(prefix(0)));
                    assert!(!row.is_stale && !row.status.is_llgr_stale());
                    announced = true;
                }
            }
            if !withdrawn.is_empty()
                && let Some(tx) = sender.take()
            {
                assert!(withdrawn.len() < PAGED_ROWS as usize);
                if reconnect {
                    tx.try_send(registering_peer_up(p, 2)).unwrap();
                    tx.try_send(refresh_first_row(2)).unwrap();
                    tx.try_send(RibUpdate::EndOfRib {
                        peer: p,
                        session_id: 2,
                        afi: Afi::Ipv4,
                        safi: Safi::Unicast,
                    })
                    .unwrap();
                } else {
                    tx.try_send(RibUpdate::PeerDeleted {
                        peer: p,
                        label: None,
                        keep_series: false,
                    })
                    .unwrap();
                }
                tx.try_send(RibUpdate::LateSessionEnd(Box::new(
                    super::super::timer_cutoffs::restart(SOURCE, 1, 100, 360),
                )))
                .unwrap();
            }
            state
        })
        .await;
        assert_eq!(withdrawn, expected_rows(PAGED_ROWS));
        assert_eq!(announced, reconnect);
        assert_eq!(end.current_session_id(p), reconnect.then_some(2));
        assert_eq!(
            end.ribs.get(&p).map_or(0, AdjRibIn::len),
            usize::from(reconnect)
        );
        assert_eq!(end.loc_rib.get(&Prefix::V4(prefix(0))).is_some(), reconnect);
        assert!(!end.gr_peers.contains_key(&p));
        assert_eq!(end.llgr_stale_deadlines.for_peer(p), []);
        assert_paced_fallbacks(&end.metrics, &[]);
    }
}

/// A paged endpoint rebind withdraws under the old endpoint: every
/// withdrawal event names it, and the handle moves only after the last page.
#[tokio::test]
async fn paged_rebind_names_the_old_endpoint_until_the_last_withdrawal() {
    let (_tx, rx) = mpsc::channel(8);
    let mut m = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let old = crate::PeerEndpoint::new(IpAddr::V4(SOURCE), None, None);
    let new_ip: IpAddr = "192.0.2.9".parse().unwrap();
    let new = crate::PeerEndpoint::new(new_ip, None, None);
    let p = PeerId::allocate(old.clone());
    let mut observer = join(&mut m, 0, Shape::Grouped);
    m.handle_update(registering_peer_up(p, 1));
    let routes = (0..PAGED_ROWS)
        .map(|row| {
            let mut route = make_route(prefix(row), SOURCE);
            route.peer = p;
            route
        })
        .collect();
    m.handle_update(super::super::lifecycle::test_session_routes_received(
        p, 1, routes,
    ));
    drain_route_chunks(&mut m);
    let mut restart = super::super::timer_cutoffs::restart(SOURCE, 1, 120, 360);
    let RibUpdate::PeerGracefulRestart { peer, .. } = &mut restart else {
        unreachable!()
    };
    *peer = p;
    m.handle_update(restart);
    drain_source_departure(&mut m);
    while observer.try_recv().is_ok() {}

    m.handle_update(RibUpdate::RebindPeer {
        peer: p,
        endpoint: new.clone(),
    });
    assert!(m.source_departure.is_some(), "the rebind must page");
    let mut withdrawn = BTreeSet::new();
    loop {
        while let Ok(update) = observer.try_recv().map(delivered) {
            assert!(update.announce.is_empty());
            for &(prefix, _) in update.unicast_withdrawals() {
                assert!(withdrawn.insert(prefix));
            }
        }
        if m.source_departure.is_none() {
            break;
        }
        assert_eq!(
            p.endpoint(),
            Some(old.clone()),
            "rebound after {} of {PAGED_ROWS} withdrawals",
            withdrawn.len()
        );
        m.advance_source_departure();
    }
    assert_eq!(withdrawn, expected_rows(PAGED_ROWS));
    assert_eq!(p.endpoint(), Some(new));
    let withdrawals: Vec<_> = m
        .route_event_history
        .iter()
        .filter(|event| event.event_type == RouteEventType::Withdrawn)
        .map(|event| (event.peer, event.previous_peer))
        .collect();
    assert_eq!(withdrawals.len(), PAGED_ROWS as usize);
    assert!(
        withdrawals
            .iter()
            .all(|&named| named == (None, Some(IpAddr::V4(SOURCE)))),
        "a withdrawal event named another endpoint"
    );
    assert!(
        !m.route_event_history
            .iter()
            .any(|event| event.involves(new_ip, None))
    );
    assert_eq!(m.ribs.get(&p).map_or(0, AdjRibIn::len), 0);
    assert_paced_fallbacks(&m.metrics, &[]);
    assert!(p.is_live(), "a rebind keeps the handle");
    drop(m);
    assert!(p.release());
}

/// Session events for the expiring source and an export-policy reload,
/// queued after the first withdrawal reaches a receiver. A paged expiry
/// holds them until its last withdrawal; then they apply in FIFO order,
/// leaving the same streams as a one-turn sweep.
#[tokio::test(start_paused = true)]
async fn events_queued_mid_gr_expiry_apply_after_the_last_withdrawal() {
    let mut tails = Vec::new();
    for rows in [1000, PAGED_ROWS] {
        let (tx, rx) = mpsc::channel(16);
        let mut m = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
        m.outbound_row_credit_override = None;
        register_test_peer(&mut m, peer_v4(SOURCE), 0);
        let mut receivers: Vec<_> = (0..2).map(|i| join(&mut m, i, Shape::Grouped)).collect();
        seed(&mut m, Shape::Grouped, rows);
        for rx in &mut receivers {
            assert_initial(rx, Shape::Grouped, rows);
        }
        m.handle_update(super::super::timer_cutoffs::restart(SOURCE, 0, 2, 60));
        drain_source_departure(&mut m);
        for rx in &mut receivers {
            while rx.try_recv().is_ok() {}
        }
        tokio::time::advance(Duration::from_secs(2)).await;
        SAW_DEPARTURE.set(false);
        m.actor_turn_check = Some(observe_winner);
        let (source_tx, _source_rx) = mpsc::channel(256);
        let (reply, mut reloaded) = oneshot::channel();
        let mut queued = Some((
            tx,
            [
                test_peer_up(peer_v4(SOURCE), 1, source_tx),
                super::super::lifecycle::test_session_routes_received(
                    peer_v4(SOURCE),
                    1,
                    vec![make_route(prefix(0), SOURCE)],
                ),
                RibUpdate::ReplacePeerExportPolicy {
                    peer: peer_v4(Ipv4Addr::from(0xc000_0201)),
                    expected_registration: None,
                    export_policy: Some(super::super::update_groups_oracle::deny_prefix_chain(
                        prefix(0),
                    )),
                    reply,
                },
            ],
        ));
        // Per receiver: (prefix, announcing peer or None for a withdrawal).
        let mut streams: Vec<Vec<(Prefix, Option<PeerId>)>> = vec![Vec::new(); 2];
        let mut injected_after = None;
        let mut actor = Box::pin(m.run_actor());
        let end = poll_fn(|cx| {
            let state = actor.as_mut().poll(cx);
            for (rx, stream) in receivers.iter_mut().zip(&mut streams) {
                while let Ok(update) = rx.try_recv().map(delivered) {
                    stream.extend(update.unicast_withdrawals().map(|&(p, _)| (p, None)));
                    stream.extend(update.announce.iter().map(|r| (r.prefix, Some(r.peer))));
                }
            }
            if !streams[0].is_empty()
                && let Some((tx, updates)) = queued.take()
            {
                injected_after = Some((streams[0].len(), SAW_DEPARTURE.get()));
                for update in updates {
                    tx.try_send(update).unwrap();
                }
            }
            state
        })
        .await;
        let (seen, departing) = injected_after.expect("expiry reached the receivers");
        if rows > 1024 {
            assert!(departing && seen < rows as usize, "not mid-page: {seen}");
        } else {
            assert!(!departing);
        }
        assert_eq!(reloaded.try_recv().unwrap(), Ok(()));
        let mut tail = Vec::new();
        for stream in &streams {
            let (expired, rest) = stream.split_at(rows as usize);
            assert!(expired.iter().all(|(_, peer)| peer.is_none()));
            assert_eq!(
                expired.iter().map(|&(p, _)| p).collect::<BTreeSet<_>>(),
                expected_rows(rows)
            );
            tail.push(rest.to_vec());
        }
        let best = end.loc_rib.get(&Prefix::V4(prefix(0))).unwrap();
        assert_eq!(best.peer, peer_v4(SOURCE));
        assert_eq!(end.ribs.get(&peer_v4(SOURCE)).map(AdjRibIn::len), Some(1));
        tails.push(tail);
    }
    let refreshed = Prefix::V4(prefix(0));
    let source = Some(peer_v4(SOURCE));
    assert_eq!(
        tails[0],
        [
            vec![(refreshed, source), (refreshed, None)],
            vec![(refreshed, source)]
        ]
    );
    assert_eq!(tails[1], tails[0], "paged order differs from one turn");
}

type KeyEvents = BTreeMap<Prefix, Vec<(u32, Option<PeerId>)>>;

/// Decoded per-key events. Pages may reorder keys, never one key's events.
fn key_events(receiver: &mut mpsc::Receiver<OutboundRouteUpdate>, events: &mut KeyEvents) {
    while let Ok(update) = receiver.try_recv().map(delivered) {
        for &(prefix, id) in update.unicast_withdrawals() {
            events.entry(prefix).or_default().push((id, None));
        }
        for route in update.announce.iter() {
            events
                .entry(route.prefix)
                .or_default()
                .push((route.path_id, Some(route.peer)));
        }
    }
}

/// GR expiry seen by a single-best and an Add-Path receiver while `OTHER`
/// holds a retained alternate for every fourth prefix. Also reports whether the
/// expiry paged.
fn alternate_expiry(rows: u32) -> (bool, [KeyEvents; 2]) {
    let (_tx, rx) = mpsc::channel(8);
    let mut m = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    for source in [SOURCE, OTHER] {
        register_test_peer(&mut m, peer_v4(source), 0);
    }
    let mut single = join(&mut m, 0, Shape::Grouped);
    let (tx, mut add_path) = mpsc::channel(1024);
    let mut up = test_peer_up(peer_v4(Ipv4Addr::new(192, 0, 2, 200)), 1, tx);
    let RibUpdate::PeerUp {
        add_path_send_families,
        ..
    } = &mut up
    else {
        unreachable!()
    };
    *add_path_send_families = add_path_limits(ipv4_sendable(), 2);
    m.handle_update(up);
    seed(&mut m, Shape::Grouped, rows);
    let alternates = (0..rows)
        .step_by(4)
        .map(|row| make_route(prefix(row), OTHER))
        .collect();
    m.handle_update(test_routes_received(peer_v4(OTHER), alternates));
    drain_route_chunks(&mut m);
    // Retain both sources. The address tie-break lasts until expiry.
    m.handle_update(super::super::timer_cutoffs::restart(OTHER, 0, 2, 600));
    drain_source_departure(&mut m);
    m.handle_update(super::super::timer_cutoffs::restart(SOURCE, 0, 2, 60));
    drain_source_departure(&mut m);
    // Initial advertisements and stale marking are not part of the expiry.
    let mut before = [KeyEvents::new(), KeyEvents::new()];
    for (rx, events) in [&mut single, &mut add_path].into_iter().zip(&mut before) {
        key_events(rx, events);
    }
    let mut streams = [KeyEvents::new(), KeyEvents::new()];

    m.sweep_gr_stale(peer_v4(SOURCE));

    let paged = m.source_departure.is_some();
    loop {
        for (rx, events) in [&mut single, &mut add_path].into_iter().zip(&mut streams) {
            key_events(rx, events);
        }
        if m.source_departure.is_none() {
            break;
        }
        m.advance_source_departure();
    }
    assert_eq!(m.ribs.get(&peer_v4(SOURCE)).map_or(0, AdjRibIn::len), 0);
    (paged, streams)
}

/// Wire parity with alternate winners and an Add-Path receiver: the paged
/// expiry sends each key exactly what the one-turn sweep sends. The control
/// stays under one page; above its size each key matches its class.
#[tokio::test]
async fn paged_gr_expiry_matches_one_turn_streams_with_alternates_and_add_path() {
    const SYNC_ROWS: u32 = 1000;
    let (paged_run, paged) = alternate_expiry(PAGED_ROWS);
    let (sync_run, sync) = alternate_expiry(SYNC_ROWS);
    assert!(paged_run && !sync_run);
    let other = Some(peer_v4(OTHER));
    for (receiver, (paged, sync)) in ["single-best", "add-path"]
        .into_iter()
        .zip(paged.iter().zip(&sync))
    {
        assert_eq!(sync.len(), SYNC_ROWS as usize, "{receiver}");
        assert_eq!(paged.len(), PAGED_ROWS as usize, "{receiver}");
        for row in 0..PAGED_ROWS {
            let control = if row < SYNC_ROWS { row } else { row % 4 };
            assert_eq!(
                paged.get(&Prefix::V4(prefix(row))),
                sync.get(&Prefix::V4(prefix(control))),
                "{receiver} row {row}"
            );
        }
        // A key without an alternate is withdrawn once.
        for row in 1..4 {
            assert!(matches!(
                sync[&Prefix::V4(prefix(row))].as_slice(),
                [(_, None)]
            ));
        }
        // The single-best receiver moves to the alternate; the Add-Path
        // receiver loses only the departing path and keeps the alternate's.
        let alternate = sync[&Prefix::V4(prefix(0))].as_slice();
        if receiver == "single-best" {
            assert_eq!(alternate, [(0, other)]);
        } else {
            assert!(matches!(alternate, [(_, None)]), "{alternate:?}");
        }
    }
}
