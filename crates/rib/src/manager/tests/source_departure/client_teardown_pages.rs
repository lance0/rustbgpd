//! Client teardown pages the group and OTC work it owns.

use super::private_retirement_work::{down_member, member};
use super::*;
use crate::loc_rib::REGISTRATION_PAGE_SIZE;
use crate::manager::private_departure::take_retired_work;
use crate::manager::slice_timing::checkpoint_count;
use rustbgpd_wire::BgpRole;
use std::sync::Weak;

/// 1,024 page entries plus fixed actor/readiness boundary checkpoints.
const POLL_OVERHEAD: usize = 128;
const POLL_CHECKPOINTS: usize = REGISTRATION_PAGE_SIZE + POLL_OVERHEAD;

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
    let mut weak = shared_seed(&mut manager, rows, otc);
    let mut keep = vec![client(&mut manager, 0, case != Teardown::LastPlain)];
    if case == Teardown::OneOfTwoOtc {
        keep.push(client(&mut manager, 1, true));
    }
    settle(&mut manager, &mut keep);
    let gid = manager.grouped_member_of(member(0)).unwrap();
    if !otc {
        assert_eq!(manager.group_ribs[&gid].table.len(), rows as usize);
    }
    if case == Teardown::PendingOtc {
        // The blocked routes remain pending until the writer accepts them.
        let sender = manager.outbound_peers[&member(0)].clone();
        let _held = sender.try_reserve_many(sender.max_capacity()).unwrap();
        weak = shared_seed(&mut manager, rows, true);
        assert_eq!(manager.pending_otc_blocked[&member(0)].len(), rows as usize);
    }
    if case != Teardown::LastPlain {
        assert_eq!(manager.peer_otc_blocked[&member(0)].len(), rows as usize);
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
            let copies = match case {
                Teardown::LastPlain | Teardown::OneOfTwoOtc => 1,
                Teardown::LastOtc => 2,    // peer and group
                Teardown::PendingOtc => 3, // also the unsent diagnostics
            };
            let mut minimum = copies * rows as usize;
            if case == Teardown::PendingOtc {
                // Include holes left by the formerly permitted routes.
                let gid = manager.grouped_member_of(member(0)).unwrap();
                minimum += manager.group_ribs[&gid].table.unicast_slot_count();
            }
            take_retired_work();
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
                || retired_total < minimum
            {
                failures.push(format!(
                    "{case:?} rows={rows}: retired_peak={retired_peak} retired_total={retired_total} minimum={minimum} checkpoints={peak}"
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
        let (mut manager, _weak, mut writers) = setup(4_096, Teardown::OneOfTwoOtc);
        // Both private policies still permit plain routes. Keep one on
        // the wire across the move and add one after it.
        manager.handle_update(announce(OTHER, probe_prefix()));
        drain_route_chunks(&mut manager);
        let (mut table, _, withdrawn) = collect(&mut writers[1]);
        assert_eq!(table, BTreeSet::from([Prefix::V4(probe_prefix())]));
        assert_eq!(withdrawn, 0);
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
        tx.try_send(announce(OTHER, prefix(4096))).unwrap();
        drop(tx);
        let end = Box::pin(manager.run_actor()).await;
        assert!(end.source_departure.is_none());
        if event == 0 {
            assert!(end.current_session_id(member(1)).is_none());
            continue;
        }
        if event == 1 {
            response.await.unwrap().unwrap();
        } else {
            assert!(end.slow_isolated_peers.contains(&member(1)));
        }
        assert!(end.grouped_member_of(member(1)).is_none());
        let (added, _, withdrawn) = collect(&mut writers[1]);
        assert_eq!(withdrawn, 0);
        table.extend(added);
        assert_eq!(
            table,
            BTreeSet::from([Prefix::V4(probe_prefix()), Prefix::V4(prefix(4096))])
        );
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
    let rows = 4_096;
    for case in [Teardown::LastPlain, Teardown::LastOtc, Teardown::PendingOtc] {
        let (mut manager, old, _writer) = setup(rows, case);
        let before = old.strong_count();
        let (tx, rx) = mpsc::channel(8);
        manager.rx = rx;
        tx.try_send(down_member(0, 1)).unwrap();
        drop(tx);
        let mut end = Box::pin(manager.run_actor()).await;
        assert!(end.source_departure.is_none());
        // The source and Loc-RIB still own these attributes. Each group
        // row owns one reference, as does each pending OTC diagnostic.
        let copies = if case == Teardown::PendingOtc { 2 } else { 1 };
        assert!(
            before >= old.strong_count() + copies * rows as usize,
            "{case:?}"
        );
        let (tx, rx) = mpsc::channel(8);
        end.rx = rx;
        tx.try_send(down(OTHER)).unwrap();
        drop(tx);
        let end = Box::pin(end.run_actor()).await;
        assert!(end.loc_rib.is_empty());
        assert_eq!(old.strong_count(), 0, "{case:?}");
    }
}
