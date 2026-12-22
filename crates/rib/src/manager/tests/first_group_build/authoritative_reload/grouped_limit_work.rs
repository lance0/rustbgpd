//! Follow an authoritative handback through its ordinary paced commands, observing each actor poll.
use super::*;
use crate::manager::tests::grouped_move_work::{PollWork, measured};
use crate::manager::tests::outbound_prefix_limits::{apply, limit_config, prepare};
use std::cell::Cell;
use std::collections::BTreeSet;

fn install_limits(manager: &mut RibManager, clients: &[PeerId], txn: u64) {
    let rows: Vec<_> = clients.iter().map(|&id| (id, Some(65_535), None)).collect();
    prepare(manager, txn, limit_config(&rows, &[])).unwrap();
    apply(manager, txn, true).unwrap();
    for peer in clients {
        assert!(manager.outbound_prefix_limits.contains_key(peer));
    }
}

fn replacements(peers: &[PeerId], target: &PolicyChain) -> Vec<PeerExportPolicyReplacement> {
    peers
        .iter()
        .map(|&peer| PeerExportPolicyReplacement {
            original_registration: None,
            peer,
            export_policy: Some(target.share()),
        })
        .collect()
}

// Distinguish an acknowledged shared singleton from a whole-batch handback.
// Restore replies name both the applied and the deferred clients, newest first.
fn take_deferred(reply: &mut Reply, offered: &[PeerId], deferred: &[PeerId]) {
    match reply {
        Reply::Forward(rx) => assert_eq!(rx.try_recv().unwrap().unwrap(), deferred),
        Reply::Restore(rx, _) => {
            let expected = offered
                .iter()
                .rev()
                .map(|&peer| {
                    if deferred.contains(&peer) {
                        PeerExportPolicyRestoreReceipt::Deferred { peer }
                    } else {
                        PeerExportPolicyRestoreReceipt::Restored {
                            original_matched: false,
                            peer,
                        }
                    }
                })
                .collect::<Vec<_>>();
            assert_eq!(rx.try_recv().unwrap().unwrap(), expected);
        }
    }
}

#[derive(Copy, Clone, Debug)]
enum WriterChange {
    AlreadyLimited,
    LimitDuringPage,
    LimitAndCloseDuringPage,
    CloseDuringPage,
}

fn mixed_writer_change(change: WriterChange, restore: bool) {
    let (initial, target) = if restore { (NEW, OLD) } else { (OLD, NEW) };
    let mut fleet = Fleet::with_members(3072, false, initial, 3);
    let offered = [receiver(1), receiver(2), receiver(3)];
    let first = offered[0];
    let last = offered[2];
    // The last peer is always deferred. The first acquires a limit or closes
    // after ownership was established. The second remains eligible throughout.
    let limited: &[PeerId] = if matches!(change, WriterChange::AlreadyLimited) {
        &[first, last]
    } else {
        &[last]
    };
    install_limits(&mut fleet.manager, limited, 1);
    if matches!(change, WriterChange::AlreadyLimited) {
        fleet.feeds[0].close();
    }
    fleet.manager.first_group_build_min_routes = 1;
    let initial_work = counters();
    let mut reply = start(&mut fleet, &policy(target), restore);
    assert!(fleet.manager.accepted_reload_build(), "cold mixed pager");
    fleet.manager.advance_first_group_build();
    assert!(fleet.manager.first_group_build.is_some(), "partial page");
    match change {
        WriterChange::LimitDuringPage | WriterChange::LimitAndCloseDuringPage => {
            install_limits(&mut fleet.manager, &[first, last], 2);
            if matches!(change, WriterChange::LimitAndCloseDuringPage) {
                fleet.feeds[0].close();
            }
        }
        WriterChange::CloseDuringPage => fleet.feeds[0].close(),
        WriterChange::AlreadyLimited => {}
    }
    for _ in 0..128 {
        if fleet.manager.first_group_build.is_none() {
            break;
        }
        fleet.manager.advance_first_group_build();
    }
    // Neither a closed writer nor a newly limited one may take the
    // shared delta, even when it was the original exemplar.
    let end_work = counters();
    take_deferred(&mut reply, &offered, &[first, last]);
    assert_eq!(
        end_work.sync_rows, initial_work.sync_rows,
        "shared singleton reused the page"
    );
    assert!(end_work.staged > initial_work.staged);
    assert_eq!(
        fleet.manager.export_policy_for(offered[1]),
        Some(&policy(target))
    );
    for peer in [first, last] {
        assert_eq!(
            fleet.manager.export_policy_for(peer),
            Some(&policy(initial))
        );
    }
}

#[test]
fn mixed_singleton_keeps_paging_with_a_closed_limited_writer() {
    for restore in [false, true] {
        mixed_writer_change(WriterChange::AlreadyLimited, restore);
    }
}

#[test]
fn acquired_limit_is_rechecked_before_finishing_the_mixed_page() {
    for restore in [false, true] {
        mixed_writer_change(WriterChange::LimitDuringPage, restore);
        mixed_writer_change(WriterChange::LimitAndCloseDuringPage, restore);
    }
}

#[test]
fn closing_an_unlimited_writer_during_a_page_preserves_the_singleton_build() {
    for restore in [false, true] {
        mixed_writer_change(WriterChange::CloseDuringPage, restore);
    }
}

const UNITS: [&str; 5] = [
    "resync winner rows",
    "resync table rows",
    "resync route clones",
    "baseline table rows",
    "baseline row insertions",
];

#[derive(Default, Debug)]
struct Work {
    total: [usize; 5],
    peak: [usize; 5],
    build_count: usize,
    build_rows: usize,
    retirement_rows: usize,
    retirement_count: usize,
    peak_build: usize,
    peak_cleanup: usize,
    limited_payloads: usize,
    limited_payload_rows: usize,
}

impl Work {
    fn poll(
        &mut self,
        raw: &PollWork,
        before: &Counts,
        after: &Counts,
        builds: usize,
        retirements: usize,
    ) {
        for (n, unit) in UNITS.into_iter().enumerate() {
            let delta = raw.total(unit);
            self.total[n] += delta;
            self.peak[n] = self.peak[n].max(delta);
        }
        let rows = after.sync_rows - before.sync_rows;
        self.build_count += builds;
        self.build_rows += rows;
        self.peak_build = self.peak_build.max(rows);
        let rows = raw.at("group table retirement", "occupied slab pops");
        assert_eq!(rows, after.retired_sync - before.retired_sync);
        self.retirement_rows += rows;
        self.retirement_count += retirements;
        self.peak_cleanup = self.peak_cleanup.max(rows);
    }
}

fn events(stage: &str) -> usize {
    crate::manager::slice_timing::group_work()
        .get(stage)
        .copied()
        .unwrap_or_default()
}

#[derive(Copy, Clone, Debug)]
enum Entry {
    Authoritative,
    Ordinary,
    UnlimitedGroup,
}

// This matrix needs the initial receiver keys, but never uses a delta history
// or a private copy of each route's attributes for that initial snapshot.
fn check_initial_keys(manager: &RibManager, initial: u32, feeds: &mut [Feed]) {
    use std::collections::HashSet;

    let expected: HashSet<_> = manager
        .loc_rib
        .iter()
        .filter(|r| r.local_pref() < cutoff(initial))
        .map(|r| r.prefix)
        .collect();
    let mut actual = HashSet::with_capacity(expected.len());
    for rx in feeds {
        actual.clear();
        while let Ok(update) = rx.try_recv().map(delivered) {
            for &(prefix, path_id) in update.unicast_withdrawals() {
                assert_eq!(path_id, 0);
                actual.remove(&prefix);
            }
            for row in update.announce.iter() {
                assert_eq!(row.path_id, 0);
                actual.insert(row.prefix);
            }
        }
        assert_eq!(actual, expected);
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "the work comparison observes commands and their return values in the same actor fixture"
)]
async fn route_work(
    rows: u16,
    movers: u8,
    stayer: bool,
    restore: bool,
    entry: Entry,
    width: usize,
) -> Work {
    let (initial, target) = if restore { (NEW, OLD) } else { (OLD, NEW) };
    let (mut manager, tx, mut feeds) =
        Fleet::connect_members(rows, false, initial, movers + u8::from(stayer));
    check_initial_keys(&manager, initial, &mut feeds);
    let peers: Vec<_> = (1..=movers).map(receiver).collect();
    let source = manager.grouped_member_of(peers[0]).unwrap();
    let old_rows = manager.group_ribs[&source].table.len();
    if matches!(entry, Entry::UnlimitedGroup) {
        manager.initial_member_replays.min_routes = Some(usize::from(rows));
    } else {
        install_limits(&mut manager, &peers, 1);
    }
    manager.first_group_build_min_routes = 1;
    manager.paced_elapsed_for_test = Some(std::time::Duration::ZERO);
    manager.paced_recompute_for_test = Some(std::time::Duration::ZERO);
    let stage = Cell::new(0);
    let mut work = Work::default();
    let mut before_walk = Work::default();
    let mut actor = Box::pin(manager.run_actor());
    let drive = poll_fn(|cx| {
        let before = counters();
        let builds = events("synchronous_group_builds");
        let retires = events("synchronous_group_retirements");
        let (outcome, raw) = measured(|| actor.as_mut().poll(cx));
        let after = counters();
        let w = if stage.get() == 0 {
            &mut before_walk
        } else {
            &mut work
        };
        w.poll(
            &raw,
            &before,
            &after,
            events("synchronous_group_builds") - builds,
            events("synchronous_group_retirements") - retires,
        );
        // Observe actual per-writer payloads outside the actor's work window.
        let mut bodies = BTreeSet::new();
        let mut retained = Vec::new();
        for (i, rx) in feeds.iter_mut().enumerate() {
            while let Ok(update) = rx.try_recv().map(delivered) {
                if i < usize::from(movers) && !update.announce.is_empty() {
                    assert!(
                        bodies.insert(Arc::as_ptr(&update.announce) as usize),
                        "private send reused across limited movers"
                    );
                    w.limited_payloads += 1;
                    w.limited_payload_rows += update.announce.len();
                    retained.push(update);
                }
            }
        }
        outcome
    });
    let commands = async {
        let target = policy(target);
        let order = if restore {
            peers.iter().rev().copied().collect()
        } else {
            peers.clone()
        };
        if matches!(entry, Entry::Authoritative) {
            let (cmd, reply) = command(&target, restore, movers);
            tx.send(cmd).await.unwrap();
            match reply {
                Reply::Forward(rx) => assert_eq!(rx.await.unwrap().unwrap(), order),
                Reply::Restore(rx, _) => assert_eq!(
                    rx.await.unwrap().unwrap(),
                    order
                        .iter()
                        .map(|&peer| PeerExportPolicyRestoreReceipt::Deferred { peer })
                        .collect::<Vec<_>>()
                ),
            }
        }
        stage.set(1);
        let mut applied_commands = 0;
        let mut remaining = order.as_slice();
        while !remaining.is_empty() {
            let offered = &remaining[..width.min(remaining.len())];
            let (reply, response) = oneshot::channel();
            let replacements = replacements(offered, &target);
            let cost = (width > 1).then(crate::update::PacedMemberCost::default);
            let cmd = if restore {
                RibUpdate::RestorePacedExportPolicies {
                    replacements,
                    cost,
                    reply,
                }
            } else {
                RibUpdate::ApplyPacedExportPolicies {
                    replacements,
                    cost,
                    reply,
                }
            };
            tx.send(cmd).await.unwrap();
            let receipt = response.await.unwrap().unwrap();
            assert!(receipt.applied > 0);
            assert_eq!(receipt.pending, offered[receipt.applied..]);
            remaining = &remaining[receipt.applied..];
            assert_eq!(receipt.skipped, []);
            applied_commands += 1;
        }
        drop(tx);
        applied_commands
    };
    let (manager, applied_commands) = tokio::join!(drive, commands);
    assert_eq!(before_walk.total, [0; 5]);
    assert_eq!(before_walk.limited_payloads, 0);
    assert_eq!(before_walk.build_count, 0);
    assert_eq!(work.build_count, 1);
    assert_eq!(work.build_rows, usize::from(rows));
    assert_eq!(work.peak_build, usize::from(rows));
    let target_rows = manager
        .loc_rib
        .iter()
        .filter(|r| r.local_pref() < cutoff(target))
        .count();
    let per_peer = [0, target_rows, target_rows, old_rows, old_rows];
    assert_eq!(work.total, per_peer.map(|n| n * usize::from(movers)));
    assert_eq!(
        work.peak, per_peer,
        "one table-sized client resync per actor poll"
    );
    assert_eq!(applied_commands, usize::from(movers));
    assert_eq!(work.retirement_count, usize::from(!stayer));
    assert_eq!(work.retirement_rows, if stayer { 0 } else { old_rows });
    assert_eq!(work.peak_cleanup, work.retirement_rows);
    assert_eq!(manager.group_ribs.contains_key(&source), stayer);
    assert!(work.limited_payload_rows > 0);
    work
}

// One (rows, stayer, restore, width) cell of the route-work matrix: the
// authoritative handback and the ordinary path must do the same work for
// eight and then thirty-two movers, and the mover count must not raise the
// per-poll peak. Cells share no state (the tallies are thread-local), so the
// tests below run one cell each and the job spreads them across threads.
async fn route_work_cell(rows: u16, stayer: bool, restore: bool, width: usize) {
    let mut prior: Option<Work> = None;
    for movers in [8, 32] {
        let actual = Box::pin(route_work(
            rows,
            movers,
            stayer,
            restore,
            Entry::Authoritative,
            width,
        ))
        .await;
        let matched = Box::pin(route_work(
            rows,
            movers,
            stayer,
            restore,
            Entry::Ordinary,
            width,
        ))
        .await;
        eprintln!(
            "D={rows} K={movers} stayer={stayer} restore={restore} max_offer={width} applied=1 actual={actual:?} ordinary={matched:?}"
        );
        assert_eq!(actual.peak, matched.peak);
        assert_eq!(actual.total, matched.total);
        assert_eq!(actual.limited_payload_rows, matched.limited_payload_rows);
        if let Some(previous) = prior {
            assert_eq!(actual.peak, previous.peak);
        }
        prior = Some(actual);
    }
}

macro_rules! route_work_cells {
    ($($name:ident: ($rows:literal, $stayer:literal, $restore:literal, $width:literal),)*) => {
        $(
            #[tokio::test]
            #[ignore = "one route-work matrix cell; the scale / receipt checks run all cells"]
            async fn $name() {
                route_work_cell($rows, $stayer, $restore, $width).await;
            }
        )*
    };
}

// Name fields: rows, whether the moving members keep a stayer, whether the
// policy moves by restore or by apply, and the maximum offer width.
route_work_cells! {
    limited_route_work_cell_d12288_stayer_apply_w1: (12_288, true, false, 1),
    limited_route_work_cell_d12288_stayer_apply_w2: (12_288, true, false, 2),
    limited_route_work_cell_d12288_stayer_restore_w1: (12_288, true, true, 1),
    limited_route_work_cell_d12288_stayer_restore_w2: (12_288, true, true, 2),
    limited_route_work_cell_d12288_moving_apply_w1: (12_288, false, false, 1),
    limited_route_work_cell_d12288_moving_apply_w2: (12_288, false, false, 2),
    limited_route_work_cell_d12288_moving_restore_w1: (12_288, false, true, 1),
    limited_route_work_cell_d12288_moving_restore_w2: (12_288, false, true, 2),
    limited_route_work_cell_d24576_stayer_apply_w1: (24_576, true, false, 1),
    limited_route_work_cell_d24576_stayer_apply_w2: (24_576, true, false, 2),
    limited_route_work_cell_d24576_stayer_restore_w1: (24_576, true, true, 1),
    limited_route_work_cell_d24576_stayer_restore_w2: (24_576, true, true, 2),
    limited_route_work_cell_d24576_moving_apply_w1: (24_576, false, false, 1),
    limited_route_work_cell_d24576_moving_apply_w2: (24_576, false, false, 2),
    limited_route_work_cell_d24576_moving_restore_w1: (24_576, false, true, 1),
    limited_route_work_cell_d24576_moving_restore_w2: (24_576, false, true, 2),
}

#[tokio::test]
#[ignore = "full route-work matrix runs in the required scale / receipt checks"]
async fn limited_moves_match_ordinary_one_client_work_in_both_directions() {
    for rows in [12_288, 24_576] {
        for stayer in [false, true] {
            for restore in [false, true] {
                for width in [1, 2] {
                    route_work_cell(rows, stayer, restore, width).await;
                }
            }
        }
    }
}

#[tokio::test]
async fn paced_move_work_caps_two_offered_limited_clients_at_one_resync() {
    for restore in [false, true] {
        for width in [1, 2] {
            let actual = Box::pin(route_work(
                64,
                8,
                true,
                restore,
                Entry::Authoritative,
                width,
            ))
            .await;
            let ordinary = Box::pin(route_work(64, 8, true, restore, Entry::Ordinary, width)).await;
            assert_eq!(actual.peak, ordinary.peak);
            assert_eq!(actual.total, ordinary.total);
        }
    }
}

#[tokio::test]
async fn large_grouped_walk_limits_physical_work_even_with_a_free_estimate() {
    for restore in [false, true] {
        for movers in [8, 32] {
            // Offer the entire tail with zero estimated and measured cost.
            Box::pin(route_work(
                1536,
                movers,
                false,
                restore,
                Entry::UnlimitedGroup,
                usize::from(movers),
            ))
            .await;
        }
    }
}

#[test]
fn unchanged_clients_before_and_after_a_capped_move_do_not_consume_another_step() {
    for (rows, limited, applied) in [(64, true, 3), (1535, false, 4), (1536, false, 3)] {
        check_paced_prefix(rows, limited, applied);
    }
}

fn check_paced_prefix(rows: u16, limited: bool, applied: usize) {
    let mut fleet = Fleet::with_members(rows, false, OLD, 4);
    let peers = [1, 2, 3, 4].map(receiver);
    fleet.manager.initial_member_replays.min_routes = Some(1536);
    if limited {
        install_limits(&mut fleet.manager, &peers, 1);
    }
    fleet.manager.paced_elapsed_for_test = Some(std::time::Duration::ZERO);
    fleet.manager.paced_recompute_for_test = Some(std::time::Duration::ZERO);
    let mut offered = replacements(&peers, &policy(NEW));
    for i in [0, 2] {
        offered[i].export_policy = Some(policy(OLD));
    }
    let (outcome, work) = measured(|| {
        fleet
            .manager
            .apply_paced_export_policies(
                offered,
                Some(crate::update::PacedMemberCost::default()),
                false,
            )
            .unwrap()
    });
    assert_eq!(outcome.applied, applied);
    assert_eq!(outcome.pending, peers[applied..]);
    assert_eq!(outcome.skipped, []);
    assert_eq!(work.total("resync winner rows"), 0);
    let advertised = fleet
        .manager
        .loc_rib
        .iter()
        .filter(|route| route.local_pref() < cutoff(NEW))
        .count();
    assert_eq!(work.total("resync table rows"), advertised * (applied - 2));
}

fn one_paced(manager: &mut RibManager, peer: PeerId, target: &PolicyChain, restore: bool) {
    let (reply, mut response) = oneshot::channel();
    let replacements = replacements(&[peer], target);
    manager.handle_update(if restore {
        RibUpdate::RestorePacedExportPolicies {
            replacements,
            cost: None,
            reply,
        }
    } else {
        RibUpdate::ApplyPacedExportPolicies {
            replacements,
            cost: None,
            reply,
        }
    });
    let receipt = response.try_recv().unwrap().unwrap();
    assert_eq!(receipt.applied, 1);
    assert_eq!(receipt.pending, []);
    assert_eq!(receipt.skipped, []);
}

fn complete_preparation(
    manager: &mut RibManager,
    peer: PeerId,
    target: &PolicyChain,
    preparation: Option<u64>,
) -> usize {
    let (reply, mut response) = oneshot::channel();
    manager.handle_update(RibUpdate::PrepareExportPolicyDestination {
        preparation: preparation.and_then(std::num::NonZeroU64::new),
        peer,
        export_policy: Some(target.share()),
        reply,
    });
    assert!(manager.pending_destination_prestage.is_some());
    // Discovery can yield after a single row even with Tokio time paused.
    while manager.pending_destination_prestage.is_some() {
        manager.advance_destination_prestage();
    }
    response.try_recv().unwrap().expect("destination staged");
    let gid = manager.prepared_destination.expect("completed destination");
    assert!(manager.group_ribs[&gid].members.is_empty());
    gid
}

#[derive(Clone, Copy, Debug)]
enum Ownership {
    Prepared,
    Discarded,
    Claimed,
}

fn limited_prepare_case(restore: bool, ownership: Ownership) {
    let (initial, target) = if restore { (NEW, OLD) } else { (OLD, NEW) };
    let target = policy(target);
    let mut fleet = Fleet::with_members(512, false, initial, 3);
    let limited = [receiver(1), receiver(2)];
    let gid = complete_preparation(&mut fleet.manager, limited[0], &target, None);
    install_limits(&mut fleet.manager, &limited, 1);
    match ownership {
        Ownership::Prepared => {}
        Ownership::Discarded => {
            fleet
                .manager
                .handle_update(RibUpdate::DiscardPreparedExportPolicyDestination {
                    peer: limited[0],
                    export_policy: Some(target.share()),
                    prepared_batch: None,
                });
            while fleet.manager.optional_destination_retirement_active() {
                fleet.manager.advance_optional_destination_retirement();
            }
            assert!(!fleet.manager.group_ribs.contains_key(&gid));
        }
        Ownership::Claimed => {
            one_paced(&mut fleet.manager, receiver(3), &target, restore);
            assert_eq!(fleet.manager.grouped_member_of(receiver(3)), Some(gid));
            fleet.read();
        }
    }
    let original = fleet.manager.grouped_member_of(limited[0]).unwrap();
    let builds = events("synchronous_group_builds");
    let sync = counters().sync_rows;
    let (cmd, mut reply) = command(&target, restore, 2);
    fleet.manager.handle_update(cmd);
    take_deferred(&mut reply, &limited, &limited);
    assert!(fleet.manager.first_group_build.is_none());
    assert_eq!(events("synchronous_group_builds"), builds);
    let mut order = limited;
    if restore {
        order.reverse();
    }
    for peer in order {
        one_paced(&mut fleet.manager, peer, &target, restore);
        assert_eq!(fleet.manager.export_policy_for(peer), Some(&target));
        fleet.read();
    }
    let rebuilt = usize::from(matches!(ownership, Ownership::Discarded));
    assert_eq!(
        events("synchronous_group_builds") - builds,
        rebuilt,
        "{ownership:?}"
    );
    assert_eq!(counters().sync_rows - sync, rebuilt * 512);
    assert_eq!(
        fleet.manager.group_ribs.contains_key(&original),
        !matches!(ownership, Ownership::Claimed)
    );
    let final_gid = fleet.manager.grouped_member_of(limited[0]).unwrap();
    assert_eq!(fleet.manager.grouped_member_of(limited[1]), Some(final_gid));
    let expected = expected_table(&fleet.manager, if restore { OLD } else { NEW });
    assert_eq!(fleet.wire[0], expected);
    assert_eq!(fleet.wire[1], expected);
    if matches!(ownership, Ownership::Claimed) {
        assert_eq!(fleet.wire[2], expected);
    }
}

#[test]
fn limited_walk_reuses_owned_tables_and_rebuilds_only_after_verified_disappearance() {
    for restore in [false, true] {
        for ownership in [
            Ownership::Prepared,
            Ownership::Discarded,
            Ownership::Claimed,
        ] {
            limited_prepare_case(restore, ownership);
        }
    }
}

#[test]
fn known_full_limited_writer_keeps_its_baseline_until_recovery() {
    for restore in [false, true] {
        let (initial, target) = if restore { (NEW, OLD) } else { (OLD, NEW) };
        let mut fleet = Fleet::with_members(512, false, initial, 2);
        let limited = receiver(1);
        install_limits(&mut fleet.manager, &[limited], 1);
        let old = fleet.wire[0].clone();
        let sender = fleet.manager.outbound_peers[&limited].clone();
        let permits = sender.try_reserve_many(sender.max_capacity()).unwrap();
        assert!(fleet.manager.outbound_channel_full(limited));
        let ((), work) =
            measured(|| one_paced(&mut fleet.manager, limited, &policy(target), restore));
        assert_eq!(work.total("full writer preflight refusals"), 1);
        assert_eq!(work.total("full writer refusals"), 0);
        assert_eq!(work.total("resync table rows"), 0);
        assert!(fleet.manager.dirty_peers.contains(&limited));
        assert!(
            fleet
                .manager
                .pending_regroup_baseline
                .contains_key(&limited)
        );
        fleet.read();
        assert_eq!(fleet.wire[0], old);
        drop(permits);
        fleet.manager.resync_dirty_peers_bounded();
        fleet.read();
        assert!(!fleet.manager.dirty_peers.contains(&limited));
        assert!(
            !fleet
                .manager
                .pending_regroup_baseline
                .contains_key(&limited)
        );
        assert_eq!(fleet.wire[0], expected_table(&fleet.manager, target));
        assert_eq!(fleet.wire[1], old);
    }
}

fn prepared_owner_fleet() -> Fleet {
    let mut fleet = Fleet::with_members(0, false, OLD, 3);
    let routes = (0..2048)
        .map(|i| route(prefixes(i)[0], SOURCE, 100))
        .collect();
    fleet
        .manager
        .handle_update(test_routes_received(peer_v4(SOURCE), routes));
    drain_route_chunks(&mut fleet.manager);
    fleet.read();
    assert!(fleet.wire.iter().all(|wire| wire.len() == 2048));
    install_limits(&mut fleet.manager, &[receiver(1), receiver(2)], 1);
    fleet
}

// Admission is synchronous. Drive the real reactor through its terminal reply,
// including the local cleanup when that reply's receiver has already gone away.
async fn deferred_clean_terminal(
    fleet: &mut Fleet,
    target: &PolicyChain,
    preparation: u64,
    abandon: bool,
) -> Option<u64> {
    let peers = [receiver(1), receiver(2)];
    // Both permitted tables are complete, so an otherwise clean client could
    // share the update. A pending ordinary resync makes each limited client
    // ineligible for sharing while it still has its live writer.
    for peer in peers {
        fleet.manager.mark_outbound_dirty(peer);
        assert!(fleet.manager.dirty_peers.contains(&peer));
        assert!(fleet.manager.set_aside_limited_mover(peer, true));
    }
    let (reply, response) = oneshot::channel();
    fleet
        .manager
        .handle_update(RibUpdate::ReplacePeerExportPolicies {
            preparation: std::num::NonZeroU64::new(preparation)
                .map(crate::update::CohortPreparation::Initial),
            replacements: replacements(&peers, target),
            reply,
        });
    assert!(fleet.manager.pending_clean_policy_transition.is_some());
    let (tx, rx) = mpsc::channel(1);
    fleet.manager.rx = rx;
    let spare = fixture(0).0;
    let manager = std::mem::replace(&mut fleet.manager, spare);
    let caller = async move {
        let token = if abandon {
            drop(response);
            None
        } else {
            let result = response.await.unwrap().unwrap();
            let crate::update::ExportPolicyCohortOutcome::CommittedExcept {
                peers: deferred,
                prepared_batch,
            } = result
            else {
                panic!("unexpected partial-clean result: {result:?}")
            };
            assert_eq!(deferred, peers);
            prepared_batch.map(std::num::NonZeroU64::get)
        };
        drop(tx);
        token
    };
    let (token, manager) = tokio::join!(biased;caller,Box::pin(manager.run_actor()));
    fleet.manager = manager;
    token
}

// Replacing a completed preparation can leave its inventory retiring while the
// next table is staged. Let normal actor scheduling advance both owners.
async fn replace_preparation(
    fleet: &mut Fleet,
    target: &PolicyChain,
    preparation: u64,
    resync_first: bool,
) -> usize {
    let (tx, rx) = mpsc::channel(1);
    fleet.manager.rx = rx;
    let (reply, response) = oneshot::channel();
    tx.try_send(RibUpdate::PrepareExportPolicyDestination {
        peer: receiver(1),
        export_policy: Some(target.share()),
        preparation: std::num::NonZeroU64::new(preparation),
        reply,
    })
    .unwrap();
    let manager = std::mem::replace(&mut fleet.manager, fixture(0).0);
    let wait = async move {
        // Poll the actor first so it arms the dirty timer before we move time.
        if resync_first {
            tokio::time::advance(crate::manager::DIRTY_RESYNC_INTERVAL).await;
        }
        response.await.unwrap().expect("destination staged");
        drop(tx);
    };
    let (manager, ()) = tokio::join!(biased; Box::pin(manager.run_actor()), wait);
    fleet.manager = manager;
    let gid = fleet
        .manager
        .prepared_destination
        .expect("replacement acknowledged");
    assert!(fleet.manager.group_ribs[&gid].members.is_empty());
    gid
}

fn settle_prepared(manager: &mut RibManager, target: &PolicyChain, batch: u64) {
    manager.handle_update(RibUpdate::DiscardPreparedExportPolicyDestination {
        peer: receiver(1),
        export_policy: Some(target.share()),
        prepared_batch: std::num::NonZeroU64::new(batch),
    });
}

fn drain_owner_pages(manager: &mut RibManager) {
    let mut pages = 0;
    while manager.optional_destination_retirement_active() {
        let charged = manager.advance_optional_destination_retirement();
        assert!(charged <= PAGE);
        pages += 1;
        assert!(pages < 512);
    }
    assert!(pages > 1, "fixture must retire more than one page");
}

async fn adopt_replacement(resync_first: bool) {
    let target = community_chain(NEW);
    let mut fleet = prepared_owner_fleet();
    let gid = complete_preparation(&mut fleet.manager, receiver(1), &target, Some(10));
    assert!(fleet.manager.prestaged_inventory.is_some());
    let first = Box::pin(deferred_clean_terminal(&mut fleet, &target, 10, false))
        .await
        .unwrap();

    assert_eq!(first, 10);

    // A later Prepare of exactly the same destination reuses its group ID.
    let same = Box::pin(replace_preparation(&mut fleet, &target, 11, resync_first)).await;
    assert_eq!(same, gid);
    let second = Box::pin(deferred_clean_terminal(&mut fleet, &target, 11, false))
        .await
        .unwrap();
    assert_eq!(second, 11);
    let had_inventory = fleet.manager.prestaged_inventory.is_some();
    settle_prepared(&mut fleet.manager, &target, first);
    assert_eq!(fleet.manager.prepared_destination, Some(gid));
    assert_eq!(
        fleet.manager.prepared_clean_batch,
        std::num::NonZeroU64::new(second)
    );
    assert_eq!(fleet.manager.prestaged_inventory.is_some(), had_inventory);
    let before = events("synchronous_group_builds");
    let peer = receiver(1);
    assert_eq!(fleet.manager.outbound_operation_live(peer), resync_first);
    one_paced(&mut fleet.manager, peer, &target, false);
    settle_prepared(&mut fleet.manager, &target, second);
    assert_eq!(events("synchronous_group_builds"), before);
    assert_eq!(fleet.manager.grouped_member_of(peer), Some(gid));
    assert_eq!(fleet.manager.group_ribs[&gid].members.len(), 1);
    assert_eq!(fleet.manager.export_policy_for(peer), Some(&target));
    fleet.read();
    if resync_first {
        // The old table held the whole-table latch through the paced apply.
        // Reading it releases the latch; only the retry can send the new table.
        assert_eq!(fleet.wire[0], expected_table(&fleet.manager, OLD));
        assert!(fleet.manager.dirty_peers.contains(&peer));
        drain_resync_ticks(&mut fleet.manager);
        fleet.read();
    }
    assert!(!fleet.manager.dirty_peers.contains(&peer));
    assert_eq!(fleet.wire[0].len(), 2048);
    assert_eq!(fleet.wire[0], expected_table(&fleet.manager, NEW));
}

#[tokio::test(start_paused = true)]
async fn scoped_clean_settlement_distinguishes_adoption_replacement_and_departure() {
    Box::pin(adopt_replacement(false)).await;
    Box::pin(adopt_replacement(true)).await;

    let target = community_chain(NEW);
    let mut gone = prepared_owner_fleet();
    let gid = complete_preparation(&mut gone.manager, receiver(1), &target, Some(20));
    let batch = Box::pin(deferred_clean_terminal(&mut gone, &target, 20, false))
        .await
        .unwrap();
    assert_eq!(batch, 20);
    for peer in [receiver(1), receiver(2)] {
        gone.manager.handle_update(RibUpdate::PeerDown {
            peer,
            session_id: 1,
        });
        drain_source_departure(&mut gone.manager);
    }
    assert!(gone.manager.group_ribs[&gid].members.is_empty());
    settle_prepared(&mut gone.manager, &target, batch);
    assert!(!gone.manager.group_ribs.contains_key(&gid));
    assert!(gone.manager.prestaged_inventory.is_none());
    drain_owner_pages(&mut gone.manager);
}

#[tokio::test(start_paused = true)]
async fn dropped_clean_reply_retires_only_its_matching_completed_preparation() {
    let prepared = community_chain(NEW);
    for matches in [false, true] {
        let mut fleet = prepared_owner_fleet();
        let gid = complete_preparation(&mut fleet.manager, receiver(1), &prepared, Some(30));
        let request = if matches {
            prepared.share()
        } else {
            community_chain(NEW + 1)
        };
        let pages_before = events("optional_retirement_pages");
        assert_eq!(
            Box::pin(deferred_clean_terminal(
                &mut fleet,
                &request,
                if matches { 30 } else { 31 },
                true
            ))
            .await,
            None
        );
        if matches {
            assert!(!fleet.manager.group_ribs.contains_key(&gid));
            assert!(fleet.manager.prestaged_inventory.is_none());
            while fleet.manager.optional_destination_retirement_active() {
                assert!(fleet.manager.advance_optional_destination_retirement() <= PAGE);
            }
            assert!(events("optional_retirement_pages") - pages_before > 1);
        } else {
            assert_eq!(fleet.manager.prepared_destination, Some(gid));
            assert!(fleet.manager.group_ribs[&gid].members.is_empty());
            assert!(fleet.manager.prestaged_inventory.is_some());
        }
    }
}
