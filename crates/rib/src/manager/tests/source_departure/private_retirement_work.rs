//! Count actual route destructors across normal actor polls with a full ingress FIFO.

use super::*;
use crate::loc_rib::REGISTRATION_PAGE_SIZE;

pub(super) fn member(index: u16) -> PeerId {
    peer_v4(member_addr(index))
}

pub(super) fn member_addr(index: u16) -> Ipv4Addr {
    Ipv4Addr::from(0xc000_0201 + u32::from(index))
}

pub(super) fn fill_private(
    manager: &mut RibManager,
    peer: PeerId,
    rows: u32,
) -> std::sync::Weak<AttrSet> {
    let mut template = make_route(prefix(0), OTHER);
    let attrs = Arc::downgrade(&template.attributes);
    let table = manager
        .adj_ribs_out
        .entry(peer)
        .or_insert_with(|| AdjRibOut::new(peer));
    for index in 0..rows {
        template.prefix = Prefix::V4(prefix(index));
        table.insert(template.clone());
    }
    drop(template);
    assert_eq!(attrs.strong_count(), rows as usize);
    attrs
}

pub(super) fn restart_member(index: u16) -> RibUpdate {
    RibUpdate::PeerGracefulRestart {
        session_id: 1,
        peer: member(index),
        restart_time: 120,
        stale_routes_time: 360,
        gr_families: vec![V4],
        peer_notification_gr: false,
        peer_llgr_capable: false,
        peer_llgr_families: vec![],
        llgr_stale_time: 0,
    }
}

#[tokio::test(start_paused = true)]
async fn gr_entry_defers_private_rows_and_keeps_the_stale_source() {
    for (receivers, rows) in [(8, 4_096), (32, 8_192), (8, 1)] {
        let (_tx, rx) = mpsc::channel(8);
        let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
        let _outputs: Vec<_> = (0..receivers)
            .map(|index| join(&mut manager, index, Shape::Private))
            .collect();
        let peer = member(0);
        manager.handle_update(
            crate::manager::tests::lifecycle::test_session_routes_received(
                peer,
                1,
                vec![make_route(probe_prefix(), member_addr(0))],
            ),
        );
        drain_route_chunks(&mut manager);
        let old = fill_private(&mut manager, peer, rows);
        manager.handle_update(restart_member(0));
        assert!(!manager.adj_ribs_out.contains_key(&peer));
        assert!(!manager.outbound_peers.contains_key(&peer));
        let deferred = rows as usize > REGISTRATION_PAGE_SIZE;
        assert_eq!(old.strong_count(), if deferred { rows as usize } else { 0 });
        assert_eq!(manager.source_departure.is_some(), deferred);
        let mut peak = rows as usize - old.strong_count();
        for _ in 0..32 {
            if manager.source_departure.is_none() {
                break;
            }
            let before = old.strong_count();
            manager.advance_source_departure();
            peak = peak.max(before - old.strong_count());
        }
        assert!(manager.source_departure.is_none());
        assert_eq!(old.strong_count(), 0);
        assert_eq!(peak, REGISTRATION_PAGE_SIZE.min(rows as usize));
        assert!(manager.gr_peers[&peer].contains(&V4));
        assert!(
            manager
                .loc_rib
                .get(&Prefix::V4(probe_prefix()))
                .unwrap()
                .is_stale
        );
    }
}

/// Recorded pages of each kind: source input, then detached private tables.
pub(super) fn recorded_pages(metrics: &BgpMetrics) -> [u64; 2] {
    let counts = histogram_sample_counts_by_label(
        metrics,
        "bgp_rib_actor_work_duration_seconds",
        "work_unit",
    );
    ["source_departure_input", "source_departure_private"].map(|unit| counts[unit])
}

pub(super) fn down_member(index: u16, session_id: u64) -> RibUpdate {
    RibUpdate::PeerDown {
        peer: member(index),
        session_id,
    }
}

thread_local! {
    static CLEANED: Cell<bool> = const { Cell::new(false) };
    static SAW_APPLIED: Cell<bool> = const { Cell::new(false) };
}

#[tokio::test(start_paused = true)]
async fn private_departure_bounds_route_drops_in_each_actor_poll_under_ingest() {
    for receivers in [8, 32] {
        for rows in [4_096, 8_192] {
            Box::pin(check_busy_departure(receivers, rows, 1)).await;
        }
    }
}

/// The job owes no unicast key, so a wide UPDATE needs no key checks. Checking
/// 16 of its rows per poll would spend 33 polls on each one.
#[tokio::test(start_paused = true)]
async fn private_departure_admits_wide_updates_without_inspecting_their_keys() {
    for rows in [4_096, 8_192] {
        HEAD_KEY_INSPECTIONS.set(0);
        Box::pin(check_busy_departure(8, rows, 528)).await;
        assert_eq!(HEAD_KEY_INSPECTIONS.get(), 0);
    }
}

async fn check_busy_departure(receivers: u16, rows: u32, width: u32) {
    let (tx, rx) = mpsc::channel(64);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    manager.parked.strict_fifo = true;
    register_test_peer(&mut manager, peer_v4(OTHER), 0);
    let _outputs: Vec<_> = (0..receivers)
        .map(|index| join(&mut manager, index, Shape::Private))
        .collect();
    let old = fill_private(&mut manager, member(0), rows);
    tx.try_send(down_member(0, 1)).unwrap();
    tx.try_send(announce(OTHER, probe_prefix())).unwrap();
    let mut producer = Some(tx);
    CLEANED.set(false);
    SAW_APPLIED.set(false);
    manager.actor_turn_check = Some(|manager| {
        if manager.current_session_id(member(0)).is_none() && manager.source_departure.is_none() {
            CLEANED.set(true);
        }
        if manager.source_departure.is_some()
            && manager.loc_rib.get(&Prefix::V4(probe_prefix())).is_some()
        {
            SAW_APPLIED.set(true);
        }
    });
    let mut actor = Box::pin(manager.run_actor());
    let (mut polls, mut peak_drops) = (0_usize, 0);
    let mut sent = 0_u32;
    let mut applied_before_last_drop = false;
    let end = poll_fn(|cx| {
        let before = old.strong_count();
        let result = actor.as_mut().poll(cx);
        let after = old.strong_count();
        applied_before_last_drop |= SAW_APPLIED.get() && after > 0;
        let dropped = before - after;
        peak_drops = peak_drops.max(dropped);
        assert!(
            dropped <= REGISTRATION_PAGE_SIZE,
            "K={receivers} rows={rows}: {dropped} detached route bodies freed in one actor poll"
        );
        polls += 1;
        if CLEANED.get() {
            producer.take();
        } else if let Some(tx) = &producer {
            // Submit new, disjoint UPDATEs faster than one can be dispatched per page.
            for _ in 0..2 {
                let routes = (0..width)
                    .map(|row| make_route(prefix(rows + sent * width + row), OTHER))
                    .collect();
                match tx.try_send(test_routes_received(peer_v4(OTHER), routes)) {
                    Ok(()) => sent += 1,
                    Err(mpsc::error::TrySendError::Full(_)) => break,
                    Err(mpsc::error::TrySendError::Closed(_)) => {
                        panic!("actor closed during retirement")
                    }
                }
            }
            assert!(
                polls <= 16 * (rows as usize).div_ceil(REGISTRATION_PAGE_SIZE) + 16,
                "continuous ingress starved detached storage"
            );
        }
        result
    })
    .await;
    assert!(
        applied_before_last_drop,
        "probe was not selected while detached route bodies were still alive"
    );
    assert!(sent >= 2);
    assert!(end.source_departure.is_none());
    assert_eq!(old.strong_count(), 0);
    assert_eq!(peak_drops, REGISTRATION_PAGE_SIZE);
    eprintln!(
        "private departure K={receivers} rows={rows} width={width} peak_route_drops={peak_drops} polls={polls} churn_updates={sent}"
    );
}

const INPUT: u32 = 2 * 1_024;
const PRIVATE: u32 = 4 * 1_024;

/// Member 0 announces `INPUT` routes. Both private survivors hold them, with
/// their initial output drained.
fn seed_large_source(manager: &mut RibManager) -> Vec<mpsc::Receiver<OutboundRouteUpdate>> {
    let mut survivors: Vec<_> = (1..=2)
        .map(|index| join(manager, index, Shape::Private))
        .collect();
    let input = (0..INPUT)
        .map(|row| make_route(prefix(row), member_addr(0)))
        .collect();
    manager.handle_update(super::super::lifecycle::test_session_routes_received(
        member(0),
        1,
        input,
    ));
    drain_route_chunks(manager);
    for survivor in &mut survivors {
        let mut announced = BTreeSet::new();
        while let Ok(update) = survivor.try_recv().map(delivered) {
            announced.extend(update.announce.iter().map(|route| route.prefix));
        }
        assert_eq!(announced, expected_rows(INPUT));
    }
    survivors
}

/// The departing peer is a large source and a large private receiver. Its one
/// job selects and delivers the input first, then frees the private rows.
#[tokio::test(start_paused = true)]
async fn departure_with_input_frees_private_rows_after_its_last_delivery() {
    let metrics = BgpMetrics::new();
    let (tx, rx) = mpsc::channel(8);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, metrics.clone());
    manager.parked.strict_fifo = true;
    manager.outbound_row_credit_override = None;
    register_test_peer(&mut manager, peer_v4(OTHER), 0);
    let _departing = join(&mut manager, 0, Shape::Private);
    let mut survivors = seed_large_source(&mut manager);
    let old = fill_private(&mut manager, member(0), PRIVATE);
    assert_eq!(recorded_pages(&metrics), [0, 0]);

    manager.handle_update(down_member(0, 1));
    assert!(!manager.adj_ribs_out.contains_key(&member(0)));
    assert_eq!(old.strong_count(), PRIVATE as usize);
    for index in 1..=2 {
        manager.owe_eor(member(index), V4);
    }
    SAW_APPLIED.set(false);
    manager.actor_turn_check = Some(|manager| {
        if manager.source_departure.is_some()
            && manager.loc_rib.get(&Prefix::V4(probe_prefix())).is_some()
        {
            SAW_APPLIED.set(true);
        }
    });
    let mut producer = Some(tx);
    let mut withdrawn = [BTreeSet::new(), BTreeSet::new()];
    let mut markers = [0; 2];
    let (mut applied_with_rows_left, mut probes) = (false, 0);
    let mut actor = Box::pin(manager.run_actor());
    let end = poll_fn(|cx| {
        let before = old.strong_count();
        let pages = recorded_pages(&metrics);
        let state = actor.as_mut().poll(cx);
        let left = old.strong_count();
        assert!(before - left <= REGISTRATION_PAGE_SIZE);
        let new_pages = recorded_pages(&metrics)[1] - pages[1];
        assert!(
            new_pages <= 1,
            "one actor poll ran {new_pages} private pages"
        );
        for (i, survivor) in survivors.iter_mut().enumerate() {
            while let Ok(update) = survivor.try_recv().map(delivered) {
                for &(prefix, id) in update.unicast_withdrawals() {
                    assert_eq!((id, markers[i]), (0, 0));
                    assert!(withdrawn[i].insert(prefix), "{prefix} withdrawn twice");
                }
                for route in update.announce.iter() {
                    assert_eq!(route.prefix, Prefix::V4(probe_prefix()));
                    probes += 1;
                }
                if update.end_of_rib.contains(&V4) {
                    assert_eq!(left, 0, "End-of-RIB preceded the last private page");
                    markers[i] += 1;
                }
            }
        }
        if new_pages > 0 || left < before {
            for rows in &withdrawn {
                assert_eq!(
                    rows.len(),
                    INPUT as usize,
                    "a private page ran before the last delivery"
                );
            }
        }
        // Arrive after the first private page, so that only a seam between
        // private pages can admit it while old rows remain.
        if left < before
            && let Some(tx) = producer.take()
        {
            tx.try_send(announce(OTHER, probe_prefix())).unwrap();
        }
        applied_with_rows_left |= SAW_APPLIED.get() && left > 0;
        state
    })
    .await;
    assert!(
        applied_with_rows_left,
        "the UPDATE waited for every private row"
    );
    assert_eq!(withdrawn, [expected_rows(INPUT), expected_rows(INPUT)]);
    assert_eq!((markers, probes), ([1, 1], 2));
    assert_eq!(old.strong_count(), 0);
    assert!(end.source_departure.is_none());
    let [input_pages, private_pages] = recorded_pages(&metrics);
    assert!(input_pages >= 2 && private_pages >= 4);
}
