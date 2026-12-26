//! Executor handoffs of one departure. Each one moves the runtime worker to
//! another thread, so a departure must not need one per page.

use super::private_retirement_work::{
    down_member, fill_private, member, member_addr, recorded_pages,
};
use super::*;
use crate::manager::source_departure::{
    DELIVERY_UNIT_BUDGET, QUIET_UNIT_RECEIVER_KEYS, set_quiet_row_cost,
};

/// Member 0 leaves. It sent `input` routes to two survivors and was sent
/// `private` routes. Returns the turns and the executor handoffs.
fn departure(input: u32, private: u32, shape: Shape) -> (usize, usize) {
    let mut manager = RibManager::new(
        mpsc::channel(1).1,
        dummy_query_rx(),
        None,
        None,
        BgpMetrics::new(),
    );
    manager.outbound_row_credit_override = None;
    let _departing = join(&mut manager, 0, Shape::Private);
    let mut survivors: Vec<_> = (1..=2)
        .map(|index| join(&mut manager, index, shape))
        .collect();
    let mut withdrawn = [0; 2];
    let mut drain = |survivors: &mut Vec<mpsc::Receiver<OutboundRouteUpdate>>| {
        for (count, survivor) in withdrawn.iter_mut().zip(survivors) {
            while let Ok(update) = survivor.try_recv().map(delivered) {
                *count += update.unicast_withdrawals().count() + update.flowspec_withdraw.len();
            }
        }
        withdrawn
    };
    for first in (0..input).step_by(1_024) {
        let rows = first..input.min(first + 1_024);
        let mut update = test_session_routes_received(member(0), 1, Vec::new());
        let RibUpdate::RoutesReceived {
            announced,
            flowspec_announced,
            ..
        } = &mut update
        else {
            unreachable!()
        };
        if shape == Shape::FlowSpec {
            flowspec_announced.extend(rows.map(|row| {
                let mut route = make_flowspec_route(member_addr(0));
                route.rule.components = vec![FlowSpecComponent::DestinationPrefix(
                    FlowSpecPrefix::V4(prefix(row)),
                )];
                route
            }));
        } else {
            announced.extend(rows.map(|row| make_route(prefix(row), member_addr(0))));
        }
        manager.handle_update(update);
        drain_route_chunks(&mut manager);
        drain(&mut survivors);
    }
    let old = fill_private(&mut manager, member(0), private);
    let before = crate::manager::executor_handoffs().0;
    manager.handle_update(down_member(0, 1));
    let mut turns = 0;
    while manager.source_departure.is_some() {
        manager.poll_source_departure_turn();
        drain(&mut survivors);
        turns += 1;
    }
    assert_eq!(drain(&mut survivors), [input as usize; 2]);
    assert_eq!(old.strong_count(), 0);
    (turns, crate::manager::executor_handoffs().0 - before)
}

/// Private rows, selection, delivery and memo cleanup all run in pages. Twice
/// the pages must not need one handoff more.
#[test]
fn departure_handoffs_do_not_grow_with_its_pages() {
    for shape in [
        Shape::Grouped,
        Shape::Private,
        Shape::RsControl,
        Shape::FlowSpec,
    ] {
        for (input, private) in [(0, 4_096), (4_096, 0), (4_096, 4_096)] {
            let (turns, handoffs) = departure(input, private, shape);
            let (more_turns, more_handoffs) = departure(2 * input, 2 * private, shape);
            assert!(more_turns > turns + 3, "{shape:?} input={input}");
            assert_eq!(
                more_handoffs, handoffs,
                "{shape:?} input={input} private={private}: {turns} and {more_turns} turns"
            );
        }
    }
}

/// The only worker runs both the actor and the client of the readiness lane.
/// Without a handoff the client still runs after every page.
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn one_worker_answers_readiness_after_every_departure_page() {
    let metrics = BgpMetrics::new();
    let (tx, rx) = mpsc::channel(8);
    let (readiness, readiness_rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, metrics.clone())
        .with_readiness_queries(readiness_rx);
    let _departing = join(&mut manager, 0, Shape::Private);
    let old = fill_private(&mut manager, member(0), 65_536);
    let pages = move || recorded_pages(&metrics).iter().sum::<u64>();
    tx.try_send(down_member(0, 1)).unwrap();
    let client = async move {
        let (mut answers, mut longest) = (0_u64, 0);
        while old.strong_count() > 0 {
            let before = pages();
            let (reply, answer) = oneshot::channel();
            readiness
                .send(crate::RibReadinessQuery::LocRibCount {
                    reply,
                    enqueued: std::time::Instant::now(),
                })
                .await
                .unwrap();
            assert_eq!(answer.await.unwrap(), Ok(0));
            longest = longest.max(pages() - before);
            answers += 1;
        }
        drop(tx);
        (answers, longest, pages())
    };
    let client = tokio::spawn(client);
    let actor = tokio::spawn(manager.run_actor());
    let (answers, longest, pages) = client.await.unwrap();
    actor.await.unwrap();
    assert!(pages >= 64, "{pages} pages");
    assert!(longest <= 1, "an answer waited for {longest} pages");
    assert!(answers >= pages, "{answers} answers in {pages} pages");
}

/// Withdrawals in one actor poll, at most, while one departure delivers to
/// `members`. Every unit and every receiver-row costs fake time.
async fn most_withdrawals_in_a_poll(
    shape: Shape,
    members: u16,
    unit: Duration,
    row: Duration,
) -> usize {
    let (tx, manager, mut receivers, _no_exports) = fixture(shape, members, ROWS);
    tx.try_send(down(SOURCE)).unwrap();
    drop(tx);
    set_quiet_unit_costs(Some([unit; 2]));
    set_quiet_row_cost(row);
    let mut actor = Box::pin(manager.run_actor());
    let (mut most, mut withdrawn) = (0, 0);
    let end = poll_fn(|cx| {
        let state = actor.as_mut().poll(cx);
        let before = withdrawn;
        for receiver in &mut receivers {
            while let Ok(update) = receiver.try_recv().map(delivered) {
                withdrawn += update.unicast_withdrawals().count() + update.flowspec_withdraw.len();
            }
        }
        most = most.max(withdrawn - before);
        state
    })
    .await;
    set_quiet_unit_costs(None);
    set_quiet_row_cost(Duration::ZERO);
    assert!(end.source_departure.is_none());
    assert_eq!(withdrawn, usize::from(members) * ROWS as usize);
    most
}

/// Delivery to receivers with their own export policy takes the readiness
/// lane and keeps its worker. The actor yields before a second such unit would
/// pass their budget, although many of them fit the quiet budget.
#[tokio::test(start_paused = true)]
async fn the_actor_yields_after_each_delivery_to_private_receivers() {
    let unit = DELIVERY_UNIT_BUDGET / 2;
    let most = most_withdrawals_in_a_poll(Shape::Private, 64, unit, Duration::ZERO).await;
    assert_eq!(most, QUIET_UNIT_RECEIVER_KEYS);
}

/// `FlowSpec` delivery takes the readiness lane too.
#[tokio::test(start_paused = true)]
async fn the_actor_yields_after_each_flowspec_delivery() {
    let unit = DELIVERY_UNIT_BUDGET / 2;
    let most = most_withdrawals_in_a_poll(Shape::FlowSpec, 64, unit, Duration::ZERO).await;
    assert_eq!(most, QUIET_UNIT_RECEIVER_KEYS);
}

/// A receiver-key can cost a whole export policy evaluation. The unit stops
/// before the first member past its time budget, whatever its row budget.
#[tokio::test(start_paused = true)]
async fn a_wide_export_policy_does_not_hold_the_only_worker() {
    let row = Duration::from_micros(4);
    let budget = usize::try_from(DELIVERY_UNIT_BUDGET.as_nanos() / row.as_nanos()).unwrap();
    assert!(budget + WIDE_KEYS_PER_PAGE < QUIET_UNIT_RECEIVER_KEYS);
    for shape in [Shape::Private, Shape::FlowSpec] {
        let most = most_withdrawals_in_a_poll(shape, 64, Duration::ZERO, row).await;
        assert!(
            (WIDE_KEYS_PER_PAGE..budget + WIDE_KEYS_PER_PAGE).contains(&most),
            "{shape:?}: {most} withdrawals in one actor poll"
        );
    }
}
