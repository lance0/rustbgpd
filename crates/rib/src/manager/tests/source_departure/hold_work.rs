use super::private_retirement_work::{
    down_member, fill_private, member, member_addr, recorded_pages,
};
use super::*;
use crate::manager::source_departure::{
    RECEIVER_ROWS_PER_POLL, take_departure_pages, take_receiver_rows,
};

const TIMED: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 50);
const DROPPED: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 51);
const PAGE: u32 = 1024;
const PRESSURED_GROUP_KEYS: u32 = 256;

fn timer_prefix() -> Ipv4Prefix {
    Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 253), 32)
}

fn witness_prefix() -> Ipv4Prefix {
    Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 250), 32)
}

fn steady_prefix(index: u32) -> Ipv4Prefix {
    Ipv4Prefix::new(Ipv4Addr::from(0x0b00_0000 + index), 32)
}

fn late_prefix() -> Ipv4Prefix {
    Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 249), 32)
}

fn expected_input_pages(rows: u32) -> u64 {
    let slot_pages = rows.div_ceil(PAGE);
    let prefix_pages = if rows.is_multiple_of(PAGE) {
        rows / PAGE + 1
    } else {
        rows.div_ceil(PAGE)
    };
    u64::from(slot_pages + prefix_pages)
}

fn expected_key_pages(rows: u32) -> usize {
    // Every paged test size is a multiple of 1,024: each slot page releases
    // 1,024 keys and a pressured grouped page takes 256 keys. Prefix-index
    // pages retire conflict identities without opening a key page.
    let keyed_input_pages = usize::try_from(rows.div_ceil(PAGE)).unwrap();
    let pages_per_input = usize::try_from(PAGE / PRESSURED_GROUP_KEYS).unwrap();
    keyed_input_pages * pages_per_input
}

fn expected_private_pages(rows: u32) -> u64 {
    // AdjRibOut retirement drains the route slab, then the prefix trie.
    // A full route-slab page ends with no budget to release the slab field
    // or the three empty index fields before the trie, so the next page
    // spends four units there before starting the trie.
    let route_pages = u64::from(rows.div_ceil(PAGE));
    let prefix_pages = u64::from((rows + 4).div_ceil(PAGE));
    route_pages + prefix_pages
}

struct Case {
    peak_rows: usize,
    peak_selection: usize,
}

fn drain_receivers(
    receivers: &mut [mpsc::Receiver<OutboundRouteUpdate>],
    withdrawn: &mut BTreeSet<Prefix>,
    announced: &mut BTreeSet<Prefix>,
) {
    for receiver in receivers {
        while let Ok(update) = receiver.try_recv().map(delivered) {
            for &(prefix, path_id) in update.unicast_withdrawals() {
                assert_eq!(path_id, 0);
                withdrawn.insert(prefix);
            }
            for route in update.announce.iter() {
                announced.insert(route.prefix);
            }
        }
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "one ordered scenario covers page counts, mid-job events and post-job order"
)]
async fn run_case(clients: u16, rows: u32) -> Case {
    let metrics = BgpMetrics::new();
    let (tx, rx) = mpsc::channel(1024);
    let (query_tx, query_rx) = mpsc::channel(8);
    let mut manager = RibManager::new(rx, query_rx, None, None, metrics.clone());
    manager.outbound_row_credit_override = None;
    manager.flush_poll_budget = Duration::ZERO;
    super::distribution_window::untimed_window(&mut manager);
    register_test_peer(&mut manager, peer_v4(TIMED), 0);
    register_test_peer(&mut manager, peer_v4(DROPPED), 0);
    register_test_peer(&mut manager, peer_v4(OTHER), 0);
    let _departing = join(&mut manager, 0, Shape::Private);
    let mut receivers: Vec<_> = (1..=clients)
        .map(|index| join(&mut manager, index, Shape::Grouped))
        .collect();
    manager.handle_update(test_routes_received(
        peer_v4(TIMED),
        vec![make_route(timer_prefix(), TIMED)],
    ));
    drain_route_chunks(&mut manager);
    manager.handle_update(RibUpdate::PeerGracefulRestart {
        session_id: 0,
        peer: peer_v4(TIMED),
        restart_time: 1,
        stale_routes_time: 360,
        gr_families: vec![V4],
        peer_notification_gr: false,
        peer_llgr_capable: false,
        peer_llgr_families: vec![],
        llgr_stale_time: 0,
    });
    let source_routes: Vec<_> = (0..rows)
        .map(|index| make_route(prefix(index), member_addr(0)))
        .collect();
    manager.handle_update(
        crate::manager::tests::lifecycle::test_session_routes_received(member(0), 1, source_routes),
    );
    drain_route_chunks(&mut manager);
    manager.adj_ribs_out.remove(&member(0));
    let private = fill_private(&mut manager, member(0), rows);
    let (mut withdrawn, mut announced) = (BTreeSet::new(), BTreeSet::new());
    drain_receivers(&mut receivers, &mut withdrawn, &mut announced);
    withdrawn.clear();
    announced.clear();

    let mut pre_markers = Vec::new();
    for index in 0..64_u32 {
        let pfx = if index == 0 {
            witness_prefix()
        } else {
            steady_prefix(index)
        };
        tx.try_send(test_routes_received(
            peer_v4(OTHER),
            vec![make_route(pfx, OTHER)],
        ))
        .unwrap();
        pre_markers.push(Prefix::V4(pfx));
    }
    super::observe_input_work(&mut manager);
    manager.handle_update(down_member(0, 1));
    assert!(manager.source_departure.is_some());

    let expected_input = expected_input_pages(rows);
    let expected_key = expected_key_pages(rows);
    let expected_private = expected_private_pages(rows);
    let witness = Prefix::V4(witness_prefix());
    let late = Prefix::V4(late_prefix());
    let timer = Prefix::V4(timer_prefix());
    let (read_reply, mut read_rx) = oneshot::channel();
    let mut read_reply = Some(read_reply);
    let mut read_served_during_job = false;
    let mut timer_checked = false;
    let mut session_queued = false;
    let mut late_queued = false;
    let mut witness_during_job = false;
    let mut key_pages = 0_usize;
    let mut peak_rows_waiting = 0_usize;
    let mut peak_selection_waiting = 0_usize;
    let mut steady_next = 64_u32;
    let mut loops = 0_usize;

    while manager.source_departure.is_some() {
        loops += 1;
        assert!(loops < 10_000, "source departure did not finish");
        let [input_pages, _] = recorded_pages(&metrics);
        if !timer_checked && input_pages >= 1 && !manager.departure_page_open() {
            query_tx
                .try_send(RibUpdate::QueryInstalledExportChain {
                    peer: member(1),
                    reply: read_reply.take().expect("one installed-chain read"),
                })
                .unwrap();
            tokio::time::advance(Duration::from_secs(3)).await;
            manager.service_deadline = Some(tokio::time::Instant::now());
            assert!(!manager.offer_paced_service());
            assert!(
                read_rx.try_recv().is_ok(),
                "allowed installed-chain read must be served during departure"
            );
            read_served_during_job = true;
            assert!(
                manager.loc_rib.get(&timer).is_some(),
                "GR expiry must wait for departure"
            );
            assert!(manager.stale_expiry.is_none());
            assert!(
                manager
                    .next_gr_deadline()
                    .is_some_and(|due| { due <= tokio::time::Instant::now() })
            );
            timer_checked = true;
        }
        if !session_queued && input_pages == expected_input && manager.source_departure.is_some() {
            tx.try_send(RibUpdate::PeerDown {
                peer: peer_v4(DROPPED),
                session_id: 0,
            })
            .unwrap();
            tx.try_send(test_routes_received(
                peer_v4(OTHER),
                vec![make_route(late_prefix(), OTHER)],
            ))
            .unwrap();
            session_queued = true;
            late_queued = true;
        }
        if !session_queued {
            let pfx = steady_prefix(steady_next);
            tx.try_send(test_routes_received(
                peer_v4(OTHER),
                vec![make_route(pfx, OTHER)],
            ))
            .unwrap();
            pre_markers.push(Prefix::V4(pfx));
            steady_next += 1;
        }

        let backlog_waiting = manager.primary_backlog() > 0;
        let _ = take_departure_pages();
        super::reset_selection_work();
        take_receiver_rows();
        manager.poll_source_departure_turn();
        let rows_work = take_receiver_rows();
        let selection = super::max_selection_work();
        key_pages += take_departure_pages();
        drain_receivers(&mut receivers, &mut withdrawn, &mut announced);
        if backlog_waiting {
            peak_rows_waiting = peak_rows_waiting.max(rows_work);
            peak_selection_waiting = peak_selection_waiting.max(selection);
        }
        if manager.source_departure.is_some() && manager.loc_rib.get(&witness).is_some() {
            witness_during_job = true;
        }
    }

    let [input_pages, private_pages] = recorded_pages(&metrics);
    assert_eq!(
        input_pages, expected_input,
        "K={clients} rows={rows} input pages"
    );
    assert_eq!(key_pages, expected_key, "K={clients} rows={rows} key pages");
    assert_eq!(
        private_pages, expected_private,
        "K={clients} rows={rows} private pages"
    );
    assert_eq!(private.strong_count(), 0, "private rows survived the job");
    assert!(
        witness_during_job,
        "steady input was never served between pages"
    );
    assert!(read_served_during_job);
    assert!(timer_checked);
    assert!(session_queued && late_queued);
    assert!(
        manager.current_session_id(peer_v4(DROPPED)).is_some(),
        "session event ran during departure"
    );
    assert!(
        manager.loc_rib.get(&late).is_none(),
        "late input ran during departure"
    );
    assert!(manager.stale_expiry.is_none());
    assert!(manager.loc_rib.get(&timer).is_some());
    assert!(manager.next_gr_deadline().is_some());
    // Shared group payloads do not walk each departing key per receiver;
    // when a path does inspect them, one poll stays within the row budget.
    assert!(
        peak_rows_waiting <= RECEIVER_ROWS_PER_POLL,
        "K={clients} rows={rows}: peak waiting rows {peak_rows_waiting}"
    );
    assert!(
        peak_selection_waiting > 0
            && peak_selection_waiting <= crate::manager::ROUTES_RECEIVED_CHUNK_SIZE,
        "K={clients} rows={rows}: peak waiting selection {peak_selection_waiting}"
    );

    // After the job, FIFO order is the queued steady updates, the session
    // event, the late update, and then the due timer.
    manager.parked.strict_fifo = true;
    let (mut session_applied, mut late_applied, mut late_before_session) = (false, false, false);
    for _ in 0..8_192 {
        if manager.primary_backlog() == 0 && manager.pending_route_batches.is_empty() {
            if manager.drain_ready_updates().await {
                continue;
            }
            break;
        }
        let progressed = manager.drain_ready_updates().await;
        if manager.current_session_id(peer_v4(DROPPED)).is_none() && !session_applied {
            session_applied = true;
            assert!(
                pre_markers
                    .iter()
                    .all(|prefix| manager.loc_rib.get(prefix).is_some()),
                "session event overtook queued steady input"
            );
            assert!(
                manager.loc_rib.get(&late).is_none(),
                "late input overtook the session event"
            );
        }
        if manager.loc_rib.get(&late).is_some() {
            late_applied = true;
            late_before_session |= !session_applied;
        }
        if session_applied && late_applied {
            break;
        }
        if !progressed && manager.primary_backlog() == 0 && manager.pending_route_batches.is_empty()
        {
            break;
        }
    }
    assert!(session_applied, "session event was lost");
    assert!(
        late_applied && !late_before_session,
        "late input order lost"
    );
    assert!(manager.stale_expiry.is_none());
    assert!(manager.loc_rib.get(&timer).is_some());
    assert!(manager.next_gr_deadline().is_some());

    drop(tx);
    drop(query_tx);
    let mut end = Box::pin(manager.run_actor()).await;
    assert!(end.source_departure.is_none());
    assert!(end.current_session_id(peer_v4(DROPPED)).is_none());
    assert!(end.next_gr_deadline().is_none());
    assert!(
        end.loc_rib.get(&timer).is_none(),
        "due GR timer did not run after queued work"
    );
    for prefix in pre_markers.iter().chain(std::iter::once(&late)) {
        assert!(
            end.loc_rib.get(prefix).is_some(),
            "steady input {prefix} lost"
        );
    }
    drain_receivers(&mut receivers, &mut withdrawn, &mut announced);
    let source_prefixes: BTreeSet<_> = (0..rows).map(|index| Prefix::V4(prefix(index))).collect();
    assert!(
        source_prefixes.is_subset(&withdrawn),
        "K={clients} rows={rows}: missing source withdrawals"
    );
    assert!(
        pre_markers
            .iter()
            .chain(std::iter::once(&late))
            .all(|prefix| announced.contains(prefix)),
        "K={clients} rows={rows}: steady input was not delivered"
    );

    Case {
        peak_rows: peak_rows_waiting,
        peak_selection: peak_selection_waiting,
    }
}

#[tokio::test(start_paused = true)]
async fn paged_departure_pages_match_formula_and_turn_work_is_flat() {
    for clients in [8_u16, 32] {
        let small = run_case(clients, 2_048).await;
        let large = run_case(clients, 4_096).await;
        assert!(
            large.peak_rows <= small.peak_rows,
            "K={clients}: waiting receiver work grew {} -> {}",
            small.peak_rows,
            large.peak_rows
        );
        assert!(
            large.peak_selection <= small.peak_selection,
            "K={clients}: waiting selection work grew {} -> {}",
            small.peak_selection,
            large.peak_selection
        );
    }
}
