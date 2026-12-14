//! Client teardown pages the group and OTC work it owns.

use super::private_retirement_work::{down_member, member};
use super::*;
use crate::loc_rib::REGISTRATION_PAGE_SIZE;
use crate::manager::private_departure::take_retired_work;
use crate::manager::slice_timing::checkpoint_count;
/// 1,024 page entries plus fixed actor/readiness boundary checkpoints.
const POLL_OVERHEAD: usize = 128;
const POLL_CHECKPOINTS: usize = REGISTRATION_PAGE_SIZE + POLL_OVERHEAD;
use rustbgpd_wire::BgpRole;
use std::sync::Weak;

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum Teardown {
    LastPlain,
    OneOfTwoOtc,
    LastOtc,
    PendingOtc,
}

fn shared_seed(manager: &mut RibManager, rows: u32, otc: bool) -> Weak<AttrSet> {
    let mut template = make_route(prefix(0), OTHER);
    if otc {
        AttrSet::edit(&mut template.attributes, |attrs| {
            attrs.push(PathAttribute::OnlyToCustomer(64512));
        });
    }
    let weak = Arc::downgrade(&template.attributes);
    let routes = (0..rows)
        .map(|index| {
            let mut route = template.clone();
            route.prefix = Prefix::V4(prefix(index));
            route
        })
        .collect();
    drop(template);
    manager.handle_update(test_routes_received(peer_v4(OTHER), routes));
    drain_route_chunks(manager);
    weak
}

fn client(manager: &mut RibManager, index: u16, otc: bool) -> mpsc::Receiver<OutboundRouteUpdate> {
    let peer = member(index);
    if otc {
        manager.handle_update(RibUpdate::SetPeerExportContext {
            peer,
            session_id: 1,
            local_role: Some(BgpRole::Customer),
        });
    }
    join(manager, index, Shape::Grouped)
}

fn drain(receiver: &mut mpsc::Receiver<OutboundRouteUpdate>) -> usize {
    let mut rows = 0;
    while let Ok(update) = receiver.try_recv().map(delivered) {
        rows += update.announce.len();
    }
    rows
}

fn settle(manager: &mut RibManager, receivers: &mut [mpsc::Receiver<OutboundRouteUpdate>]) {
    for _ in 0..64 {
        manager.advance_pending_initial_registration();
        manager.resync_dirty_peers_bounded();
        drain_route_chunks(manager);
        for receiver in receivers.iter_mut() {
            drain(receiver);
        }
    }
}

fn setup(
    rows: u32,
    case: Teardown,
) -> (
    RibManager,
    Weak<AttrSet>,
    Vec<mpsc::Receiver<OutboundRouteUpdate>>,
) {
    let (_tx, rx) = mpsc::channel(64);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    manager.first_group_build_min_routes = usize::MAX;
    manager.initial_dump_defer_min_routes = 0;
    register_test_peer(&mut manager, peer_v4(OTHER), 0);
    let otc = matches!(case, Teardown::OneOfTwoOtc | Teardown::LastOtc);
    let weak = shared_seed(&mut manager, rows, otc);
    let mut keep = match case {
        Teardown::LastPlain => {
            let mut receivers = vec![client(&mut manager, 0, false)];
            settle(&mut manager, &mut receivers);
            let gid = manager.grouped_member_of(member(0)).unwrap();
            assert_eq!(manager.group_ribs[&gid].table.len(), rows as usize);
            receivers
        }
        Teardown::OneOfTwoOtc => {
            let mut receivers = vec![client(&mut manager, 0, true), client(&mut manager, 1, true)];
            settle(&mut manager, &mut receivers);
            assert!(
                manager
                    .peer_otc_blocked
                    .get(&member(0))
                    .is_some_and(|m| m.len() >= rows as usize)
                    || manager
                        .pending_otc_blocked
                        .get(&member(0))
                        .is_some_and(|m| m.len() >= rows as usize)
            );
            receivers
        }
        Teardown::LastOtc => {
            let mut receivers = vec![client(&mut manager, 0, true)];
            settle(&mut manager, &mut receivers);
            assert!(
                manager
                    .peer_otc_blocked
                    .get(&member(0))
                    .is_some_and(|m| m.len() >= rows as usize)
                    || manager
                        .pending_otc_blocked
                        .get(&member(0))
                        .is_some_and(|m| m.len() >= rows as usize)
            );
            receivers
        }
        Teardown::PendingOtc => {
            let mut receivers = vec![client(&mut manager, 0, true)];
            settle(&mut manager, &mut receivers);
            let sender = manager.outbound_peers[&member(0)].clone();
            let permits =
                std::iter::from_fn(|| sender.clone().try_reserve_owned().ok()).collect::<Vec<_>>();
            assert!(!permits.is_empty());
            std::mem::forget(permits);
            let changed = (0..rows)
                .map(|index| {
                    let mut route = make_route(prefix(index), OTHER);
                    AttrSet::edit(&mut route.attributes, |attrs| {
                        attrs.push(PathAttribute::OnlyToCustomer(64512));
                    });
                    route
                })
                .collect();
            manager.handle_update(test_routes_received(peer_v4(OTHER), changed));
            drain_route_chunks(&mut manager);
            assert!(
                manager
                    .pending_otc_blocked
                    .get(&member(0))
                    .is_some_and(|m| m.len() >= rows as usize),
                "pending OTC holds every row"
            );
            receivers
        }
    };
    for receiver in &mut keep {
        drain(receiver);
    }
    (manager, weak, keep)
}

#[tokio::test(start_paused = true)]
async fn client_teardown_drops_at_most_one_page_per_actor_poll() {
    let mut failures = Vec::new();
    let mut peaks = std::collections::BTreeMap::new();
    for rows in [8_192_u32, 16_384] {
        for case in [
            Teardown::LastPlain,
            Teardown::OneOfTwoOtc,
            Teardown::LastOtc,
            Teardown::PendingOtc,
        ] {
            let (mut manager, _weak, _keep) = setup(rows, case);
            let (tx, rx) = mpsc::channel(8);
            manager.rx = rx;
            tx.try_send(down_member(0, 1)).unwrap();
            drop(tx);
            let mut actor = Box::pin(manager.run_actor());
            let mut peak = 0;
            let mut retired_peak = 0;
            let mut retired_total = 0;
            let end = poll_fn(|cx| {
                let before = checkpoint_count();
                let state = actor.as_mut().poll(cx);
                peak = peak.max(checkpoint_count() - before);
                let work = take_retired_work();
                retired_peak = retired_peak.max(work);
                retired_total += work;
                state
            })
            .await;
            peaks.insert((case, rows), peak);
            if retired_peak > REGISTRATION_PAGE_SIZE
                || peak > POLL_CHECKPOINTS
                || retired_total < rows as usize
            {
                failures.push(format!(
                    "{case:?} rows={rows}: retired_peak={retired_peak} retired_total={retired_total} checkpoints={peak}"
                ));
            }
            assert!(end.source_departure.is_none());
        }
    }
    for case in [
        Teardown::LastPlain,
        Teardown::OneOfTwoOtc,
        Teardown::LastOtc,
        Teardown::PendingOtc,
    ] {
        let small = peaks[&(case, 8_192)];
        let large = peaks[&(case, 16_384)];
        if large > small + POLL_OVERHEAD {
            failures.push(format!("{case:?}: 16K={large} 8K={small}"));
        }
    }
    assert!(failures.is_empty(), "per-poll budget: {failures:?}");
}

thread_local! {
    static CLEANED: Cell<bool> = const { Cell::new(false) };
    static SAW_UPDATE: Cell<bool> = const { Cell::new(false) };
}

#[tokio::test(start_paused = true)]
async fn unrelated_update_reaches_a_client_before_teardown_finishes() {
    let rows = 8_192;
    let (mut manager, _weak, _keep) = setup(rows, Teardown::LastPlain);
    let mut other = join(&mut manager, 9, Shape::Private);
    for _ in 0..16 {
        manager.advance_pending_initial_registration();
        drain_route_chunks(&mut manager);
        drain(&mut other);
    }
    CLEANED.set(false);
    SAW_UPDATE.set(false);
    manager.actor_turn_check = Some(|manager| {
        if manager.current_session_id(member(0)).is_none() && manager.source_departure.is_none() {
            CLEANED.set(true);
        }
    });
    let (tx, rx) = mpsc::channel(8);
    manager.rx = rx;
    tx.try_send(down_member(0, 1)).unwrap();
    tx.try_send(announce(OTHER, probe_prefix())).unwrap();
    drop(tx);
    let mut actor = Box::pin(manager.run_actor());
    let end = poll_fn(|cx| {
        let state = actor.as_mut().poll(cx);
        while let Ok(update) = other.try_recv().map(delivered) {
            if update
                .announce
                .iter()
                .any(|route| route.prefix == Prefix::V4(probe_prefix()))
                && !CLEANED.get()
            {
                SAW_UPDATE.set(true);
            }
        }
        state
    })
    .await;
    assert!(end.source_departure.is_none());
    assert!(
        SAW_UPDATE.get(),
        "the update waited until teardown was complete"
    );
}

fn collect(
    receiver: &mut mpsc::Receiver<OutboundRouteUpdate>,
) -> (std::collections::BTreeSet<Prefix>, usize, usize) {
    let mut rows = std::collections::BTreeSet::new();
    let mut markers = 0;
    let mut withdrawals = 0;
    while let Ok(update) = receiver.try_recv().map(delivered) {
        rows.extend(update.announce.iter().map(|route| route.prefix));
        markers += update.end_of_rib.len();
        withdrawals += update.unicast_withdrawals().count();
    }
    (rows, markers, withdrawals)
}

#[tokio::test(start_paused = true)]
async fn reconnect_during_teardown_gets_the_current_table_only() {
    let rows = 8_192;
    let (mut manager, _weak, _keep) = setup(rows, Teardown::LastPlain);
    manager.handle_update(down_member(0, 1));
    let mut fresh = join(&mut manager, 0, Shape::Grouped);
    let mut table = std::collections::BTreeSet::new();
    let (mut markers, mut withdrawals) = (0, 0);
    for _ in 0..256 {
        manager.advance_pending_initial_registration();
        if manager.source_departure.is_some() {
            manager.advance_source_departure();
        }
        drain_route_chunks(&mut manager);
        let (rows, marks, withdraw) = collect(&mut fresh);
        table.extend(rows);
        markers += marks;
        withdrawals += withdraw;
    }
    let expected = (0..rows).map(|index| Prefix::V4(prefix(index))).collect();
    assert_eq!(table, expected);
    assert_eq!(markers, 1);
    assert_eq!(withdrawals, 0);
    assert_eq!(manager.current_session_id(member(0)), Some(1));
}

#[tokio::test(start_paused = true)]
async fn a_new_same_policy_client_joins_during_teardown() {
    let rows = 4_096;
    let (mut manager, _weak, _keep) = setup(rows, Teardown::LastPlain);
    manager.handle_update(down_member(0, 1));
    let mut fresh = join(&mut manager, 5, Shape::Grouped);
    let mut table = std::collections::BTreeSet::new();
    let (mut markers, mut withdrawals) = (0, 0);
    for _ in 0..256 {
        manager.advance_pending_initial_registration();
        if manager.source_departure.is_some() {
            manager.advance_source_departure();
        }
        drain_route_chunks(&mut manager);
        let (rows, marks, withdraw) = collect(&mut fresh);
        table.extend(rows);
        markers += marks;
        withdrawals += withdraw;
    }
    assert_eq!(table.len(), rows as usize);
    assert_eq!(markers, 1);
    assert_eq!(withdrawals, 0);
    assert_eq!(manager.current_session_id(member(5)), Some(1));
}

#[tokio::test(start_paused = true)]
async fn a_non_last_member_leaves_the_group_table_complete() {
    let rows = 4_096;
    let (mut manager, _weak, _keep) = setup(rows, Teardown::LastPlain);
    let mut second = join(&mut manager, 1, Shape::Grouped);
    settle(&mut manager, std::slice::from_mut(&mut second));
    let gid = manager.grouped_member_of(member(1)).unwrap();
    let (tx, rx) = mpsc::channel(8);
    manager.rx = rx;
    tx.try_send(down_member(0, 1)).unwrap();
    drop(tx);
    let mut actor = Box::pin(manager.run_actor());
    let end = poll_fn(|cx| actor.as_mut().poll(cx)).await;
    assert!(end.grouped_member_of(member(1)).is_some());
    assert_eq!(end.group_ribs[&gid].table.len(), rows as usize);
}

#[tokio::test(start_paused = true)]
async fn teardown_interleaves_second_departure_reload_and_regroup() {
    for event in 0..3 {
        let (mut manager, _weak, _keep) = setup(4_096, Teardown::OneOfTwoOtc);
        let (reply, response) = oneshot::channel();
        let second = match event {
            0 => down_member(1, 1),
            1 => RibUpdate::ReplacePeerExportPolicy {
                peer: member(1),
                expected_registration: None,
                export_policy: Some(crate::manager::tests::update_groups::peer_context_chain()),
                reply,
            },
            _ => RibUpdate::PeerSlowState {
                peer: member(1),
                session_id: 1,
                slow: true,
            },
        };
        let (tx, rx) = mpsc::channel(8);
        manager.rx = rx;
        tx.try_send(down_member(0, 1)).unwrap();
        tx.try_send(second).unwrap();
        drop(tx);
        let end = Box::pin(manager.run_actor()).await;
        if event == 1 {
            let _ = response.await;
        }
        if event == 2 {
            assert!(end.slow_isolated_peers.contains(&member(1)));
        }
        assert!(end.source_departure.is_none());
    }
}

#[tokio::test(start_paused = true)]
async fn shutdown_during_teardown_ends() {
    let (mut manager, _weak, _keep) = setup(8_192, Teardown::LastPlain);
    let (tx, rx) = mpsc::channel(8);
    manager.rx = rx;
    tx.try_send(down_member(0, 1)).unwrap();
    drop(tx);
    let end = Box::pin(manager.run_actor()).await;
    assert!(end.source_departure.is_none());
}

#[tokio::test(start_paused = true)]
async fn teardown_releases_the_old_table_attributes() {
    let (_tx, rx) = mpsc::channel(8);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let _writer = join(&mut manager, 0, Shape::Private);
    let old = super::private_retirement_work::fill_private(&mut manager, member(0), 4_096);
    let (down_tx, down_rx) = mpsc::channel(8);
    manager.rx = down_rx;
    down_tx.try_send(down_member(0, 1)).unwrap();
    drop(down_tx);
    let end = Box::pin(manager.run_actor()).await;
    assert!(end.source_departure.is_none());
    assert_eq!(old.strong_count(), 0);
}
