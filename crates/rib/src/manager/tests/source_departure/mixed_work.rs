//! Count the executor polls and the actual staging and delivery calls separately.
use super::*;
use crate::manager::slice_timing::group_work;

async fn mixed_work(count: u16) -> [usize; 3] {
    let (tx, rx) = mpsc::channel(128);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    manager.outbound_row_credit_override = None;
    manager.parked.strict_fifo = true;
    super::super::distribution_window::untimed_window(&mut manager);
    for source in [SOURCE, OTHER] {
        register_test_peer(&mut manager, peer_v4(source), 0);
    }
    let mut receivers: Vec<_> = (0..count)
        .map(|i| {
            join(
                &mut manager,
                i,
                if i + 1 == count {
                    Shape::Private
                } else {
                    Shape::Grouped
                },
            )
        })
        .collect();
    seed(&mut manager, Shape::Mixed, 1000);
    for rx in &mut receivers {
        assert_initial(rx, Shape::Mixed, 1000);
    }
    manager.handle_update(down(SOURCE));
    assert!(manager.source_departure.is_some());
    // More independent messages than even narrow pages. No quiet turns.
    for i in 0..96 {
        tx.try_send(announce(OTHER, prefix(2000 + i))).unwrap();
    }
    drop(tx);
    let before = group_work();
    let mut polls = 0;
    let mut remaining = vec![expected_rows(1000); usize::from(count)];
    thread_local! {static ADMITTED:Cell<u32>=const {Cell::new(0)};}
    ADMITTED.set(0);
    manager.test_primary_update_hook = Some(Arc::new(|update| {
        if let RibUpdate::RoutesReceived { announced, .. } = update {
            assert!(!crate::manager::source_departure::departure_page_in_progress());
            assert_eq!(
                announced[0].prefix,
                Prefix::V4(prefix(2000 + ADMITTED.get()))
            );
            ADMITTED.set(ADMITTED.get() + 1);
        }
    }));
    let mut markers = vec![BTreeSet::new(); usize::from(count)];
    let mut actor = Box::pin(manager.run_actor());
    set_quiet_unit_costs(Some([Duration::from_micros(100); 2]));
    let end = poll_fn(|cx| {
        if !remaining[0].is_empty() || !remaining.last().unwrap().is_empty() {
            polls += 1;
        }
        let result = actor.as_mut().poll(cx);
        for (i, rx) in receivers.iter_mut().enumerate() {
            while let Ok(update) = rx.try_recv().map(delivered) {
                if i + 1 == usize::from(count) {
                    assert!(update.unicast_withdrawals().count() <= KEYS_PER_PAGE);
                }
                for (p, id) in update.unicast_withdrawals() {
                    assert_eq!(*id, 0);
                    assert!(remaining[i].remove(p));
                }
                for route in update.announce.iter() {
                    assert!(markers[i].insert(route.prefix));
                }
            }
        }
        result
    })
    .await;
    set_quiet_unit_costs(None);
    assert!(end.dirty_peers.is_empty());
    assert!(remaining.iter().all(BTreeSet::is_empty));
    assert_eq!(ADMITTED.get(), 96);
    let expected = (2000..2096)
        .map(|i| Prefix::V4(prefix(i)))
        .collect::<BTreeSet<_>>();
    for stream in markers {
        assert_eq!(stream, expected);
    }
    let after = group_work();
    let delta = |key: &str| after[key] - before.get(key).copied().unwrap_or_default();
    let counts = [polls, delta("departure_stage"), delta("departure_delivery")];
    eprintln!("mixed K={count} 1000 keys: polls/stages/deliveries {counts:?}");
    counts
}

#[tokio::test(start_paused = true)]
async fn mixed_departure_does_not_yield_between_every_pinned_step() {
    let small = Box::pin(mixed_work(8)).await;
    let large = Box::pin(mixed_work(32)).await;
    for [polls, stages, deliveries] in [small, large] {
        assert!(
            polls <= 2 * stages + deliveries,
            "{polls} polls for {stages} stages and {deliveries} deliveries"
        );
    }
}

#[tokio::test(start_paused = true)]
async fn mixed_departure_stages_plain_groups_once_per_wide_page() {
    let small = Box::pin(mixed_work(8)).await;
    let large = Box::pin(mixed_work(32)).await;
    for (members, [_, stages, deliveries]) in [(8_usize, small), (32_usize, large)] {
        let pages = 1000_usize.div_ceil(WIDE_KEYS_PER_PAGE);
        assert!(stages <= 2 * (pages + 1), "{stages} stages");
        assert!(
            deliveries
                <= 1000_usize.div_ceil(KEYS_PER_PAGE)
                    + (pages + 1) * (1 + (members - 1).div_ceil(MEMBERS_PER_PAGE)),
            "{deliveries} deliveries"
        );
    }
}

/// Count independent UPDATEs admitted by the last withdrawal and the widest
/// group delivery. Use the first receiver as sender to keep the roster at 64.
async fn mixed_admissions(private: u16) -> (usize, usize) {
    const KEYS: u32 = 4096;
    const QUEUED: usize = 200;
    let (tx, rx) = mpsc::channel(QUEUED);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    manager.outbound_row_credit_override = None;
    super::super::distribution_window::untimed_window(&mut manager);
    register_test_peer(&mut manager, peer_v4(SOURCE), 0);
    let mut receivers: Vec<_> = (0..64)
        .map(|i| {
            let shape = if i < private {
                Shape::Private
            } else {
                Shape::Grouped
            };
            join(&mut manager, i, shape)
        })
        .collect();
    seed(&mut manager, Shape::Mixed, KEYS);
    for rx in &mut receivers {
        assert_initial(rx, Shape::Mixed, KEYS);
    }
    manager.handle_update(down(SOURCE));
    let sender = Ipv4Addr::new(192, 0, 2, 1);
    for i in 0..u32::try_from(QUEUED).unwrap() {
        tx.try_send(test_session_routes_received(
            peer_v4(sender),
            1,
            vec![make_route(prefix(50_000 + i), sender)],
        ))
        .unwrap();
    }
    drop(tx);
    thread_local! {static ADMITTED: Cell<usize> = const { Cell::new(0) };}
    ADMITTED.set(0);
    manager.test_primary_update_hook = Some(Arc::new(|update| {
        if let RibUpdate::RoutesReceived { .. } = update {
            assert!(!crate::manager::source_departure::departure_page_in_progress());
            ADMITTED.set(ADMITTED.get() + 1);
        }
    }));
    let mut left = KEYS as usize * receivers.len();
    let mut during = None;
    let mut widest = 0;
    let mut actor = Box::pin(manager.run_actor());
    set_quiet_unit_costs(Some([Duration::from_micros(100); 2]));
    let end = poll_fn(|cx| {
        let result = actor.as_mut().poll(cx);
        for rx in &mut receivers {
            while let Ok(update) = rx.try_recv().map(delivered) {
                let rows = update.unicast_withdrawals().count();
                left -= rows;
                widest = widest.max(rows);
            }
        }
        if left == 0 && during.is_none() {
            during = Some(ADMITTED.get());
        }
        result
    })
    .await;
    set_quiet_unit_costs(None);
    assert!(end.dirty_peers.is_empty());
    assert_eq!(ADMITTED.get(), QUEUED);
    (during.expect("all withdrawals delivered"), widest)
}

#[tokio::test(start_paused = true)]
async fn mixed_departure_limits_private_work_between_admissions() {
    let heavy = Box::pin(mixed_admissions(63)).await;
    let light = Box::pin(mixed_admissions(1)).await;
    eprintln!("admitted and widest delivery: 63 private {heavy:?}, 1 private {light:?}");
    assert!(heavy.0 >= 180, "only {} of 200 UPDATEs admitted", heavy.0);
    assert_eq!(light.1, WIDE_KEYS_PER_PAGE);
}
