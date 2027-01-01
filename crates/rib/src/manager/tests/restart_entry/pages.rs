//! A large restarted table is re-selected in pages of a departure job: work
//! per poll, what may run between two pages, and what is refused a page.

use super::*;
use crate::adj_rib_in::PREFIX_PATHS_READ;
use crate::manager::ROUTES_RECEIVED_CHUNK_SIZE as PAGE;
use std::cell::Cell;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::Poll;

mod clear_forwarding_bit;
mod end_of_rib;
mod llst_model;

/// One row more than a table that is still re-selected in one turn.
const LARGE: u32 = 1025;
/// Enough routes that a joining client's first table goes out in pages.
const DEFERRED_ROWS: u32 = 10_240;
const _: () = assert!(DEFERRED_ROWS as usize >= crate::manager::INITIAL_DUMP_DEFER_MIN_ROUTES);
const SOURCE_JOB: &str = "source_departure";

/// What the checks read after each actor turn.
#[derive(Clone, Copy)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "each flag is an independent observation of the actor"
)]
pub(super) struct Turn {
    pub(super) paging: bool,
    /// The source's rows, those GR-stale, and those retained in all.
    rows: [usize; 3],
    /// `OTHER` has a row at the followed prefix.
    followed: bool,
    /// The unrelated prefix has a winner.
    unrelated: bool,
    /// `THIRD`'s rows.
    third: usize,
    /// Room for prefixes the source left.
    left: usize,
    /// The source's first table is on its way to it.
    joining: bool,
}

impl Turn {
    fn promoted(self) -> usize {
        self.rows[2] - self.rows[1]
    }
}

thread_local! {
    static TURN: Cell<Turn> = const {
        Cell::new(Turn {
            paging: false,
            rows: [0; 3],
            followed: false,
            unrelated: false,
            third: 0,
            left: 0,
            joining: false,
        })
    };
    static FOLLOWED: Cell<u32> = const { Cell::new(0) };
}

fn unrelated() -> Prefix {
    Prefix::V4(prefix(60_000))
}

fn observe(manager: &RibManager) {
    let rows = manager.ribs.get(&peer_v4(SOURCE)).map_or([0; 3], |rib| {
        let long_lived = rib
            .iter()
            .filter(|route| route.status.is_llgr_stale())
            .count();
        let restarting = rib.gr_stale_family_len(FAMILY);
        [rib.len(), restarting, restarting + long_lived]
    });
    let followed = Prefix::V4(prefix(FOLLOWED.get()));
    TURN.set(Turn {
        paging: manager.paging_retention(),
        rows,
        followed: manager
            .ribs
            .get(&peer_v4(OTHER))
            .is_some_and(|rib| rib.iter_prefix(&followed).next().is_some()),
        unrelated: manager.loc_rib.get(&unrelated()).is_some(),
        third: manager.ribs.get(&peer_v4(THIRD)).map_or(0, AdjRibIn::len),
        left: manager.left_prefix_capacity(),
        joining: manager.first_group_build.is_some()
            || !manager.pending_initial_registrations.is_empty()
            || manager.is_initial_member_replay(peer_v4(SOURCE)),
    });
}

/// The actor run by hand, one poll at a time.
pub(super) struct Driven {
    actor: std::pin::Pin<Box<dyn Future<Output = Box<RibManager>>>>,
    pub(super) end: Option<Box<RibManager>>,
    /// Prefixes selected, rows staged and rows promoted: most in one poll,
    /// and in all.
    peak: [usize; 3],
    total: [usize; 3],
    polls: usize,
}

impl Driven {
    pub(super) fn new(mut manager: RibManager) -> (mpsc::Sender<RibUpdate>, Self) {
        let (tx, rx) = mpsc::channel(64);
        manager.rx = rx;
        manager.actor_turn_check = Some(observe);
        observe(&manager);
        let driven = Self {
            actor: Box::pin(async move { Box::new(Box::pin(manager.run_actor()).await) }),
            end: None,
            peak: [0; 3],
            total: [0; 3],
            polls: 0,
        };
        (tx, driven)
    }

    pub(super) async fn poll(&mut self) -> Turn {
        let staged = || group_work().get("group_staged_key").copied().unwrap_or(0);
        let before = [selection_work(), staged(), TURN.get().promoted()];
        let result = std::future::poll_fn(|cx| Poll::Ready(self.actor.as_mut().poll(cx))).await;
        let after = [selection_work(), staged(), TURN.get().promoted()];
        for (index, (after, before)) in after.into_iter().zip(before).enumerate() {
            let work = after.saturating_sub(before);
            self.peak[index] = self.peak[index].max(work);
            self.total[index] += work;
        }
        self.polls += 1;
        assert!(self.polls < 20_000, "the actor did not finish");
        if let Poll::Ready(manager) = result {
            self.end = Some(manager);
        }
        TURN.get()
    }

    /// Poll until the entry's job is live, and `pages` times more.
    async fn reach_pages(&mut self, pages: usize) {
        while !self.poll().await.paging {}
        for _ in 0..pages {
            assert!(self.poll().await.paging, "the job ended early");
        }
    }

    pub(super) async fn finish(mut self) -> (Box<RibManager>, [usize; 3], [usize; 3]) {
        while self.end.is_none() {
            self.poll().await;
        }
        (self.end.unwrap(), self.peak, self.total)
    }
}

fn join_long_lived(
    manager: &mut RibManager,
    index: u32,
    long_lived: bool,
) -> mpsc::Receiver<OutboundRouteUpdate> {
    let address = client(index);
    manager.handle_update(RibUpdate::SetPeerExportEncoder {
        peer: peer_v4(address),
        session_id: 1,
        encoder: ReusableExactExportEncoder::new(u64::from(index) + 1, 1),
    });
    let (tx, rx) = mpsc::channel(4096);
    let mut up = peer_up(address, 1, Receives::Winner, tx);
    let RibUpdate::PeerUp {
        negotiated_llgr_families,
        ..
    } = &mut up
    else {
        unreachable!()
    };
    if long_lived {
        *negotiated_llgr_families = ipv4_sendable();
    }
    manager.handle_update(up);
    rx
}

fn tables(manager: &RibManager) -> Vec<String> {
    let mut rows: Vec<_> = manager.loc_rib.iter().map(seen).collect();
    for rib in manager.ribs.values() {
        rows.extend(rib.iter().map(seen));
    }
    rows.sort();
    rows
}

/// The source stays the winner of every row, over a path that is long-lived
/// stale already or with no other path. A receiver with long-lived support
/// gets each row again, tagged; the others get a withdrawal. Neither the
/// table nor the client count raises the work of one poll.
#[tokio::test(start_paused = true)]
async fn a_source_that_still_wins_is_promoted_in_pages() {
    let mut measured = Vec::new();
    for contested in [false, true] {
        for count in [4096, 16_384] {
            for clients in [8, 32] {
                let mut manager = new_manager();
                let mut out: Vec<_> = (0..clients)
                    .map(|index| join_long_lived(&mut manager, index, index % 2 == 0))
                    .collect();
                announce(&mut manager, SOURCE, rows(SOURCE, count, 100));
                if contested {
                    let other = rows(OTHER, count, 50)
                        .into_iter()
                        .map(|route| tagged(route, rustbgpd_wire::COMMUNITY_LLGR_STALE))
                        .collect();
                    announce(&mut manager, OTHER, other);
                }
                for rx in &mut out {
                    while rx.try_recv().is_ok() {}
                }
                let (tx, driven) = Driven::new(manager);
                tx.try_send(llgr_end(SOURCE)).unwrap();
                drop(tx);
                let (end, peak, total) = driven.finish().await;
                let all = count as usize;
                // `OTHER` is a receiver too, in a group of its own.
                let groups = 2 + usize::from(contested);
                assert_eq!(total, [all, groups * all, all]);
                assert!((0..count).all(|row| {
                    let winner = best(&end, row);
                    winner.peer == peer_v4(SOURCE) && winner.status.is_llgr_stale()
                }));
                for (index, rx) in out.iter_mut().enumerate() {
                    let expected = if index % 2 == 0 { [all, 0] } else { [0, all] };
                    assert_eq!(rows_sent_once(rx), expected);
                }
                assert_paced_fallbacks(&end.metrics, &[]);
                measured.push((contested, count, clients, peak));
            }
        }
    }
    assert!(
        measured.iter().all(|(.., [selected, staged, promoted])| {
            *selected <= PAGE && *staged <= 3 * PAGE && *promoted <= PAGE
        }),
        "(contested, rows, clients, peak [selected, staged, promoted]): {measured:?}"
    );
}

/// Tagged rows of the source and withdrawals, each at most once.
fn rows_sent_once(rx: &mut mpsc::Receiver<OutboundRouteUpdate>) -> [usize; 2] {
    let (mut sent, mut gone) = (BTreeSet::new(), BTreeSet::new());
    while let Ok(update) = rx.try_recv().map(delivered) {
        for (key, _) in update.unicast_withdrawals() {
            assert!(gone.insert(*key), "withdrawn twice");
        }
        for route in update.announce.iter() {
            assert_eq!(route.peer, peer_v4(SOURCE));
            assert!(
                route
                    .communities()
                    .contains(&rustbgpd_wire::COMMUNITY_LLGR_STALE)
            );
            assert!(sent.insert(route.prefix), "sent twice");
        }
    }
    [sent.len(), gone.len()]
}

/// A second restart drops the rows the first one kept, unless the ended
/// session exchanged the N bit or gave the family a Long-Lived Stale Time.
/// Their prefixes are re-selected in pages.
#[tokio::test(start_paused = true)]
async fn a_second_restart_re_selects_deleted_rows_in_pages() {
    let count = 4096;
    let run = |full: bool, n_bit: bool, llgr: bool| async move {
        let keep = n_bit || llgr;
        let mut manager = new_manager();
        manager.full_restart_entry = full;
        let mut out = join(&mut manager, 0, Receives::Winner);
        announce(&mut manager, SOURCE, rows(SOURCE, count, 100));
        announce(&mut manager, OTHER, rows(OTHER, count / 4, 50));
        manager.handle_update(restart(SOURCE, 1, 120, 360));
        drain_source_departure(&mut manager);
        manager.handle_update(registering_peer_up(peer_v4(SOURCE), 2));
        let fresh = rows(SOURCE, count, 100).into_iter().step_by(2).collect();
        manager.handle_update(received(SOURCE, 2, fresh));
        drain_route_chunks(&mut manager);
        while out.try_recv().is_ok() {}
        let mut again = restart(SOURCE, 2, 120, 360);
        if llgr {
            again = then_long_lived();
        }
        let RibUpdate::PeerGracefulRestart {
            session_id,
            peer_notification_gr,
            ..
        } = &mut again
        else {
            unreachable!()
        };
        *session_id = 2;
        *peer_notification_gr = n_bit;
        let (tx, driven) = Driven::new(manager);
        tx.try_send(again).unwrap();
        drop(tx);
        let (end, peak, _) = driven.finish().await;
        let left = if keep { count } else { count / 2 };
        assert_eq!(end.ribs[&peer_v4(SOURCE)].len(), left as usize);
        // The rows the ended session had not sent again keep their supplier.
        let inherited = end.ribs[&peer_v4(SOURCE)].inherited_len();
        assert_eq!(inherited, (left - count / 2) as usize, "full={full}");
        if !full {
            assert!(peak[0] <= PAGE && peak[1] <= PAGE, "{peak:?}");
            assert_paced_fallbacks(&end.metrics, &[]);
        }
        let mut wire = BTreeMap::new();
        while let Ok(update) = out.try_recv().map(delivered) {
            for (key, _) in update.unicast_withdrawals() {
                wire.insert(*key, None);
            }
            for route in update.announce.iter() {
                wire.insert(route.prefix, Some(route.peer));
            }
        }
        (tables(&end), wire)
    };
    for (n_bit, llgr) in [(false, false), (true, false), (false, true)] {
        let keep = n_bit || llgr;
        let reference = run(true, n_bit, llgr).await;
        let paged = run(false, n_bit, llgr).await;
        // The full entry may send a winner again that did not change.
        assert_eq!(paged.0, reference.0, "n_bit={n_bit} llgr={llgr}");
        let withdrawn = |wire: &BTreeMap<Prefix, Option<PeerId>>| {
            wire.values().filter(|winner| winner.is_none()).count()
        };
        // Every second row left, and `OTHER` has a quarter of those.
        let expected = if keep { 0 } else { count as usize * 3 / 8 };
        assert_eq!(
            [withdrawn(&paged.1), withdrawn(&reference.1)],
            [expected; 2]
        );
    }
}

/// A neighbor that returns between two pages and sends every prefix under
/// another path ID, then restarts again, keeps only the new paths.
#[tokio::test(start_paused = true)]
async fn a_return_between_pages_with_new_path_ids_keeps_only_those() {
    for end_of_rib in [false, true] {
        let mut manager = new_manager();
        manager.retention_page_rows = 16;
        let _out = join(&mut manager, 0, Receives::Winner);
        announce(&mut manager, SOURCE, rows(SOURCE, 256, 200));
        let (tx, mut driven) = Driven::new(manager);
        tx.try_send(restart(SOURCE, 1, 120, 360)).unwrap();
        driven.reach_pages(2).await;
        tx.try_send(registering_peer_up(peer_v4(SOURCE), 2))
            .unwrap();
        let renumbered = |route| Route {
            path_id: 37,
            ..route
        };
        let new = rows(SOURCE, 256, 100).into_iter().map(renumbered);
        tx.try_send(received(SOURCE, 2, new.collect())).unwrap();
        tx.try_send(restart(SOURCE, 2, 120, 360)).unwrap();
        if end_of_rib {
            tx.try_send(registering_peer_up(peer_v4(SOURCE), 3))
                .unwrap();
            let one = renumbered(make_route(prefix(0), SOURCE));
            tx.try_send(received(SOURCE, 3, vec![one])).unwrap();
            tx.try_send(RibUpdate::EndOfRib {
                peer: peer_v4(SOURCE),
                session_id: 3,
                afi: FAMILY.0,
                safi: FAMILY.1,
            })
            .unwrap();
        }
        drop(tx);
        let (manager, ..) = driven.finish().await;
        let rib = &manager.ribs[&peer_v4(SOURCE)];
        assert_eq!(rib.len(), if end_of_rib { 1 } else { 256 });
        let kept = |route: &Route| route.path_id == 37 && route.is_stale != end_of_rib;
        assert!(rib.iter().all(kept));
    }
}

/// A small table is promoted in the first turn, also when the session's own
/// advertised-route table is large and leaves a job that frees it.
#[tokio::test(start_paused = true)]
async fn a_small_table_is_promoted_beside_a_large_private_table() {
    let mut manager = new_manager();
    let (outbound, _rx) = mpsc::channel(4096);
    manager.handle_update(peer_up(SOURCE, 1, Receives::AddPath, outbound));
    announce(&mut manager, OTHER, rows(OTHER, 8192, 100));
    announce(&mut manager, SOURCE, rows(SOURCE, 8, 200));
    manager.handle_update(llgr_end(SOURCE));
    assert!(manager.source_departure.is_some() && !manager.paging_retention());
    assert_eq!(
        manager.ribs[&peer_v4(SOURCE)]
            .iter()
            .filter(|route| route.status.is_llgr_stale())
            .count(),
        8
    );
    assert!((0..8).all(|row| best(&manager, row).peer == peer_v4(OTHER)));
    drain_source_departure(&mut manager);
}

/// A restart that promotes when its timer ends.
pub(super) fn then_long_lived() -> RibUpdate {
    let mut end = llgr_end(SOURCE);
    let RibUpdate::PeerGracefulRestart {
        restart_time,
        gr_families,
        ..
    } = &mut end
    else {
        unreachable!()
    };
    *restart_time = 60;
    *gr_families = ipv4_sendable();
    end
}

/// The restart timer promotes in pages while the source is away. Once the
/// source has a session again, the job would leave it out as a receiver, so
/// the table is promoted in one turn, and counted.
#[tokio::test(start_paused = true)]
async fn the_restart_timer_promotes_in_pages_while_the_source_is_away() {
    for returned in [false, true] {
        let mut manager = new_manager();
        let _out = join(&mut manager, 0, Receives::Winner);
        announce(&mut manager, SOURCE, rows(SOURCE, 4096, 100));
        manager.handle_update(then_long_lived());
        drain_source_departure(&mut manager);
        if returned {
            manager.handle_update(registering_peer_up(peer_v4(SOURCE), 2));
        }
        let (tx, mut driven) = Driven::new(manager);
        assert_eq!(driven.poll().await.rows, [4096, 4096, 4096]);
        // The return replaced the restart time with the wait for End-of-RIB.
        let wait = if returned { 361 } else { 61 };
        tokio::time::advance(Duration::from_secs(wait)).await;
        while driven.poll().await.rows[1] != 0 {}
        assert_eq!(TURN.get().promoted(), 4096);
        drop(tx);
        let (end, peak, _) = driven.finish().await;
        assert!((0..4096).all(|row| best(&end, row).status.is_llgr_stale()));
        let deadline = (peer_v4(SOURCE), Afi::Ipv4, Safi::Unicast);
        assert!(end.llgr_stale_deadlines.contains_key(&deadline));
        if returned {
            assert_eq!(peak[2], 4096);
            let counted = [(SOURCE_JOB, "ineligible_shape", 1.0)];
            assert_paced_fallbacks(&end.metrics, &counted);
        } else {
            assert!(peak[0] <= PAGE && peak[2] <= PAGE, "{peak:?}");
            assert_paced_fallbacks(&end.metrics, &[]);
        }
    }
}

/// Timers that fall due between two pages run after the last page: the
/// long-lived stale time of the entry itself, and another peer's restart.
#[tokio::test(start_paused = true)]
async fn a_timer_due_between_pages_waits_for_the_last_page() {
    let mut manager = new_manager();
    let _out = join(&mut manager, 0, Receives::Winner);
    announce(&mut manager, SOURCE, rows(SOURCE, 8192, 100));
    announce(&mut manager, THIRD, vec![make_route(prefix(60_000), THIRD)]);
    manager.handle_update(restart(THIRD, 1, 1, 360));
    let (tx, mut driven) = Driven::new(manager);
    tx.try_send(llgr_end(SOURCE)).unwrap();
    driven.reach_pages(3).await;
    tokio::time::advance(Duration::from_secs(20)).await;
    loop {
        let turn = driven.poll().await;
        if !turn.paging {
            break;
        }
        assert_eq!(turn.rows[0], 8192, "swept between two pages");
        assert!(turn.unrelated, "another peer expired between two pages");
    }
    loop {
        let turn = driven.poll().await;
        if turn.rows[0] == 0 && !turn.unrelated {
            break;
        }
    }
    drop(tx);
    let (end, ..) = driven.finish().await;
    assert_eq!(end.loc_rib.len(), 0);
}

/// The source's row at the prefix an UPDATE shares.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Row {
    Kept,
    /// Tagged `NO_LLGR`: its page removes it.
    Tagged,
    /// Left stale by an earlier restart: the first turn removes it.
    StaleBefore,
}

/// An UPDATE for a prefix the source has nothing on runs between two pages.
/// One that shares a prefix waits for the whole job, whether the page of
/// that prefix is past or to come, and also when the entry removed the row,
/// in its page or in the first turn.
/// A later UPDATE of the same peer waits behind it. One of another peer does
/// not.
#[tokio::test(start_paused = true)]
async fn an_update_runs_between_pages_unless_it_shares_a_prefix() {
    let count = 8192;
    for conflict in [None, Some(0), Some(2047), Some(count - 1)] {
        for state in [Row::Kept, Row::Tagged, Row::StaleBefore] {
            FOLLOWED.set(conflict.unwrap_or(0));
            let mut manager = new_manager();
            let _out = join(&mut manager, 0, Receives::Winner);
            let mut routes = rows(SOURCE, count, 100);
            if let (Some(row), Row::Tagged) = (conflict, state) {
                let row = &mut routes[row as usize];
                *row = tagged(row.clone(), rustbgpd_wire::COMMUNITY_NO_LLGR);
            }
            announce(&mut manager, SOURCE, routes.clone());
            let mut end = llgr_end(SOURCE);
            if state == Row::StaleBefore {
                manager.handle_update(restart(SOURCE, 1, 120, 360));
                drain_source_departure(&mut manager);
                manager.handle_update(registering_peer_up(peer_v4(SOURCE), 2));
                if let Some(row) = conflict {
                    routes.remove(row as usize);
                }
                manager.handle_update(received(SOURCE, 2, routes));
                drain_route_chunks(&mut manager);
                let RibUpdate::PeerGracefulRestart { session_id, .. } = &mut end else {
                    unreachable!()
                };
                *session_id = 2;
            }
            for other in [OTHER, THIRD] {
                register_test_peer(&mut manager, peer_v4(other), 1);
            }
            let (tx, mut driven) = Driven::new(manager);
            tx.try_send(end).unwrap();
            // The pages of the first two rows are over, the last is to come.
            while driven.poll().await.promoted() < 4 * PAGE {}
            assert!(TURN.get().paging && TURN.get().promoted() < 7 * PAGE);
            for row in conflict.into_iter().chain([60_000]) {
                let route = make_route(prefix(row), OTHER);
                tx.try_send(received(OTHER, 1, vec![route])).unwrap();
            }
            let route = make_route(prefix(60_001), THIRD);
            tx.try_send(received(THIRD, 1, vec![route])).unwrap();
            drop(tx);
            let (mut overtook, mut third_overtook) = (false, false);
            while driven.end.is_none() {
                let turn = driven.poll().await;
                overtook |= turn.paging && turn.unrelated;
                third_overtook |= turn.paging && turn.third > 0;
                assert!(
                    !(turn.paging && turn.followed),
                    "row {conflict:?} {state:?} changed before the last page"
                );
            }
            assert_eq!(overtook, conflict.is_none(), "{conflict:?} {state:?}");
            assert!(third_overtook, "{conflict:?} {state:?}");
            let end = driven.end.unwrap();
            for row in conflict.into_iter().chain([60_000]) {
                assert_eq!(best(&end, row).peer, peer_v4(OTHER));
            }
        }
    }
}

/// A queue that never runs empty does not hold the pages back.
#[tokio::test(start_paused = true)]
async fn sustained_updates_do_not_hold_the_pages_back() {
    let mut taken = Vec::new();
    for busy in [false, true] {
        let mut manager = new_manager();
        let _out = join(&mut manager, 0, Receives::Winner);
        announce(&mut manager, SOURCE, rows(SOURCE, 16_384, 100));
        announce(&mut manager, OTHER, rows(OTHER, 16_384, 50));
        let (tx, mut driven) = Driven::new(manager);
        tx.try_send(restart(SOURCE, 1, 120, 360)).unwrap();
        driven.reach_pages(0).await;
        let first = driven.polls;
        let mut accepted = 0;
        let mut turn = TURN.get();
        while turn.paging {
            let update = |accepted: u32| {
                let route = make_route(prefix(20_000 + accepted % 1000), OTHER);
                received(OTHER, 1, vec![route])
            };
            while busy && tx.try_send(update(accepted)).is_ok() {
                accepted += 1;
            }
            turn = driven.poll().await;
        }
        taken.push(driven.polls - first);
        assert_eq!(accepted > 64, busy, "updates run between the pages");
        drop(tx);
        driven.finish().await;
    }
    // One seam admits one UPDATE, which takes a few polls of its own.
    assert!(taken[1] <= 8 * taken[0], "polls [idle, busy]: {taken:?}");
}

/// A read of the restarting family waits for the last page and then sees all
/// of it. A read of another family does not wait.
#[tokio::test(start_paused = true)]
async fn a_read_of_the_family_waits_for_the_last_page() {
    let mut manager = new_manager();
    let (queries, query_rx) = mpsc::channel(8);
    manager.query_rx = query_rx;
    let _out = join(&mut manager, 0, Receives::Winner);
    announce(&mut manager, SOURCE, rows(SOURCE, 8192, 100));
    let (tx, mut driven) = Driven::new(manager);
    tx.try_send(llgr_end(SOURCE)).unwrap();
    driven.reach_pages(2).await;
    let lookup = |prefix| {
        let (reply, response) = oneshot::channel();
        queries
            .try_send(RibUpdate::LookupBestPath { prefix, reply })
            .unwrap();
        response
    };
    let v6 = Prefix::V6(Ipv6Prefix::new("2001:db8::".parse().unwrap(), 32));
    let mut other = lookup(v6);
    let mut held = lookup(Prefix::V4(prefix(8191)));
    let (reply, mut list) = oneshot::channel();
    queries
        .try_send(RibUpdate::QueryBestRoutes {
            deadline: tokio::time::Instant::now() + Duration::from_secs(60),
            reply,
        })
        .unwrap();
    let mut early = false;
    while driven.poll().await.paging {
        // Reads are offered by the clock.
        tokio::time::advance(Duration::from_millis(5)).await;
        early |= other.try_recv().is_ok();
        assert!(held.try_recv().is_err() && list.try_recv().is_err());
    }
    assert!(early, "an IPv6 lookup waited for an IPv4 restart");
    let (mut found, mut listed) = (None, None);
    while found.is_none() || listed.is_none() {
        found = found.or_else(|| held.try_recv().ok());
        listed = listed.or_else(|| list.try_recv().ok());
        driven.poll().await;
    }
    assert!(found.unwrap().is_some());
    let listed = listed.unwrap();
    assert_eq!(listed.len(), 8192);
    assert!(listed.iter().all(|route| route.status.is_llgr_stale()));
    drop((tx, queries));
    driven.finish().await;
}

/// A receiver that takes nothing does not hold the job, and catches up.
#[tokio::test(start_paused = true)]
async fn a_stalled_receiver_catches_up_after_the_pages() {
    fn read(rx: &mut mpsc::Receiver<OutboundRouteUpdate>, held: &mut BTreeSet<Prefix>) -> usize {
        while let Ok(update) = rx.try_recv().map(delivered) {
            for (key, _) in update.unicast_withdrawals() {
                held.remove(key);
            }
            held.extend(update.announce.iter().map(|route| route.prefix));
        }
        held.len()
    }
    let mut manager = new_manager();
    let _reads = join(&mut manager, 0, Receives::Winner);
    let (outbound, mut stalled) = mpsc::channel(1);
    manager.handle_update(peer_up(client(1), 1, Receives::Winner, outbound));
    while stalled.try_recv().is_ok() {}
    announce(&mut manager, SOURCE, rows(SOURCE, 8192, 100));
    let (tx, mut driven) = Driven::new(manager);
    let mut held = BTreeSet::new();
    while read(&mut stalled, &mut held) != 8192 {
        driven.poll().await;
        tokio::time::advance(Duration::from_millis(50)).await;
    }
    tx.try_send(llgr_end(SOURCE)).unwrap();
    driven.reach_pages(0).await;
    while driven.poll().await.paging {}
    assert_ne!(read(&mut stalled, &mut held), 0, "one message was queued");
    while read(&mut stalled, &mut held) != 0 {
        driven.poll().await;
        tokio::time::advance(Duration::from_millis(50)).await;
    }
    drop(tx);
    driven.finish().await;
}

/// Shutdown that begins between two pages answers after the last one, with
/// every withdrawal queued.
#[tokio::test(start_paused = true)]
async fn shutdown_between_pages_finishes_them() {
    let mut manager = new_manager();
    let mut out = join(&mut manager, 0, Receives::Winner);
    announce(&mut manager, SOURCE, rows(SOURCE, 8192, 100));
    while out.try_recv().is_ok() {}
    let (tx, mut driven) = Driven::new(manager);
    tx.try_send(llgr_end(SOURCE)).unwrap();
    driven.reach_pages(2).await;
    let (reply, mut closed) = oneshot::channel();
    tx.try_send(RibUpdate::BeginClose { reply }).unwrap();
    while driven.poll().await.paging {
        assert!(closed.try_recv().is_err(), "closed between two pages");
    }
    while closed.try_recv().is_err() {
        driven.poll().await;
    }
    assert_eq!(rows_sent_once(&mut out), [0, 8192]);
    drop(tx);
    driven.finish().await;
}

/// Loc-RIB monitoring reports each winner's staleness, so the pages re-select
/// every row and report as much as the full entry does.
#[tokio::test(start_paused = true)]
async fn loc_rib_monitoring_gets_every_row_from_the_pages() {
    let run = |full: bool| async move {
        let mut manager = new_manager();
        manager.full_restart_entry = full;
        announce(&mut manager, SOURCE, rows(SOURCE, 4096, 100));
        let (monitor, mut events) = mpsc::channel(8192);
        manager.bmp_tx = Some(monitor);
        let (tx, driven) = Driven::new(manager);
        tx.try_send(restart(SOURCE, 1, 120, 360)).unwrap();
        drop(tx);
        let (_end, peak, total) = driven.finish().await;
        assert_eq!(total[0], 4096);
        assert_eq!(peak[0], if full { 4096 } else { PAGE });
        std::iter::from_fn(|| events.try_recv().ok()).count()
    };
    let (reference, paged) = (run(true).await, run(false).await);
    assert!(reference >= 4096, "{reference}");
    assert_eq!(paged, reference);
}

/// Enter retention with `end` and check how it is counted: a large table
/// that `cause` keeps out of the pages once, and any other table never.
fn check_counted(name: &str, mut manager: RibManager, end: RibUpdate, cause: Option<&str>) {
    let count = manager.ribs[&peer_v4(SOURCE)].unicast_lens()[0];
    manager.handle_update(end);
    let paged = manager.paging_retention();
    assert_eq!(paged, cause.is_none() && count > PAGE, "{name}");
    drain_source_departure(&mut manager);
    let stale = manager.ribs[&peer_v4(SOURCE)].gr_stale_family_len(FAMILY);
    assert_eq!(stale, count, "{name}");
    let counted: Vec<_> = cause
        .map(|cause| (SOURCE_JOB, cause, 1.0))
        .into_iter()
        .collect();
    assert_paced_fallbacks(&manager.metrics, &counted);
}

/// `manager` with `count` rows of the source.
fn holding(mut manager: RibManager, count: u32) -> RibManager {
    manager.outbound_row_credit_override = None;
    announce(&mut manager, SOURCE, rows(SOURCE, count, 100));
    manager
}

#[tokio::test(start_paused = true)]
async fn a_large_table_in_one_turn_is_counted_once() {
    let end = || restart(SOURCE, 1, 120, 360);
    check_counted("one page", holding(new_manager(), LARGE - 1), end(), None);
    check_counted("pages", holding(new_manager(), LARGE), end(), None);

    // The pages select nothing, so a selection hold does not keep them out.
    let held = super::super::selection_deferral_dirty_rtbh::manager_with_dormant_waiter;
    check_counted("selection hold", holding(held(), LARGE), end(), None);
    // With Loc-RIB monitoring they do.
    let mut monitored = holding(held(), LARGE);
    let (monitor, _events) = mpsc::channel(8192);
    monitored.bmp_tx = Some(monitor);
    let cause = Some("selection_release");
    check_counted("monitored selection hold", monitored, end(), cause);

    let cause = Some("ineligible_shape");
    let definitions = crate::ConditionalAdvertisementSet {
        definitions: vec![super::super::conditional_advertisement::absent_if(
            Duration::from_secs(1),
        )],
        attachments: BTreeMap::new(),
    };
    let conditional = new_manager().with_conditional_advertisements(definitions);
    check_counted("conditional", holding(conditional, LARGE), end(), cause);
    let validation = new_manager().with_flowspec_validation(65_000);
    check_counted("validation", holding(validation, LARGE), end(), cause);

    let mut flowspec = holding(new_manager(), LARGE);
    let mut update = received(SOURCE, 1, Vec::new());
    let RibUpdate::RoutesReceived {
        flowspec_announced, ..
    } = &mut update
    else {
        unreachable!()
    };
    flowspec_announced.push(make_flowspec_route(SOURCE));
    flowspec.handle_update(update);
    drain_route_chunks(&mut flowspec);
    check_counted("another table", flowspec, end(), cause);

    let mut leaves = holding(new_manager(), LARGE);
    let v6 = Route {
        prefix: Prefix::V6(Ipv6Prefix::new("2001:db8::".parse().unwrap(), 32)),
        ..make_route(prefix(0), SOURCE)
    };
    leaves.handle_update(received(SOURCE, 1, vec![v6]));
    drain_route_chunks(&mut leaves);
    check_counted("a family that leaves", leaves, end(), cause);
}

/// An entry that also ends or promotes routes selects their prefixes again,
/// which a selection hold keeps in one turn: a restart time of zero, and a
/// second restart that deletes what the first one kept.
#[tokio::test(start_paused = true)]
async fn an_entry_that_selects_beside_a_hold_is_counted_once() {
    let held = || {
        let manager = super::super::selection_deferral_dirty_rtbh::manager_with_dormant_waiter();
        holding(manager, LARGE)
    };
    let counted = [(SOURCE_JOB, "selection_release", 1.0)];

    let mut promoted = held();
    promoted.handle_update(llgr_end(SOURCE));
    assert!(!promoted.paging_retention());
    assert!((0..LARGE).all(|row| best(&promoted, row).status.is_llgr_stale()));
    assert_paced_fallbacks(&promoted.metrics, &counted);

    for keep in [false, true] {
        let mut again = held();
        again.handle_update(restart(SOURCE, 1, 120, 360));
        drain_source_departure(&mut again);
        again.handle_update(registering_peer_up(peer_v4(SOURCE), 2));
        let mut end = restart(SOURCE, 2, 120, 360);
        let RibUpdate::PeerGracefulRestart {
            peer_notification_gr,
            ..
        } = &mut end
        else {
            unreachable!()
        };
        *peer_notification_gr = keep;
        again.handle_update(end);
        assert_eq!(again.paging_retention(), keep);
        drain_source_departure(&mut again);
        let left = if keep { LARGE as usize } else { 0 };
        assert_eq!(again.loc_rib.len(), left);
        assert_paced_fallbacks(&again.metrics, if keep { &[] } else { &counted });
    }
}

/// The two entries the job cannot take: one inside a registration, and one
/// that finds the job at work. The queue keeps a second entry behind the
/// first, so the last check calls the handler directly.
#[tokio::test(start_paused = true)]
async fn a_replacement_and_a_busy_job_are_counted_once() {
    let mut replaced = holding(new_manager(), LARGE);
    replaced.handle_update(restart(SOURCE, 1, 120, 360));
    drain_source_departure(&mut replaced);
    replaced.handle_update(registering_peer_up(peer_v4(SOURCE), 2));
    replaced.handle_update(received(SOURCE, 2, rows(SOURCE, LARGE, 100)));
    drain_route_chunks(&mut replaced);
    let mut replacement = registering_peer_up(peer_v4(SOURCE), 3);
    let RibUpdate::PeerUp { supersedes, .. } = &mut replacement else {
        unreachable!()
    };
    *supersedes = std::num::NonZero::new(2);
    let cause = Some("ineligible_shape");
    check_counted("a replacement", replaced, replacement, cause);

    let mut busy = holding(new_manager(), LARGE);
    announce(&mut busy, OTHER, rows(OTHER, LARGE, 50));
    busy.handle_update(restart(OTHER, 1, 120, 360));
    assert!(busy.paging_retention());
    busy.handle_update(restart(SOURCE, 1, 120, 360));
    assert_paced_fallbacks(&busy.metrics, &[(SOURCE_JOB, "slot_busy", 1.0)]);
    let owner = busy.source_departure.as_ref().unwrap().source;
    assert_eq!(owner, peer_v4(OTHER));
    drain_source_departure(&mut busy);
    for source in [SOURCE, OTHER] {
        let stale = busy.ribs[&peer_v4(source)].gr_stale_family_len(FAMILY);
        assert_eq!(stale, LARGE as usize);
    }
    assert!((0..LARGE).all(|row| best(&busy, row).is_stale));
}

/// A page counts paths, not prefixes. A prefix goes to the next page if the
/// rest of this one cannot take it whole, and one that lost a path counts
/// those it still has. Only a prefix larger than a page exceeds it, alone.
#[tokio::test(start_paused = true)]
async fn a_page_counts_every_path_of_its_prefixes() {
    let paths = |row: u32, ids: std::ops::Range<u32>| {
        ids.map(move |path_id| Route {
            path_id,
            ..make_route_with_lp(prefix(row), SOURCE, 100)
        })
    };
    let mut measured = Vec::new();
    for (many, lost, longest) in [(900, false, PAGE), (1500, false, 1500), (3, true, PAGE)] {
        let mut manager = new_manager();
        let _out = join(&mut manager, 0, Receives::Winner);
        let mut end = llgr_end(SOURCE);
        let routes: Vec<_> = if lost {
            // Both restarts keep path 0, which only the first session sent.
            // It asks not to be kept long-lived, so the promotion removes it.
            let path_0 = rows(SOURCE, 4096, 100)
                .into_iter()
                .map(|route| tagged(route, rustbgpd_wire::COMMUNITY_NO_LLGR));
            announce(&mut manager, SOURCE, path_0.collect());
            manager.handle_update(restart(SOURCE, 1, 120, 360));
            drain_source_departure(&mut manager);
            manager.handle_update(registering_peer_up(peer_v4(SOURCE), 2));
            let RibUpdate::PeerGracefulRestart { session_id, .. } = &mut end else {
                unreachable!()
            };
            *session_id = 2;
            (0..4096).flat_map(|row| paths(row, 1..1 + many)).collect()
        } else {
            register_test_peer(&mut manager, peer_v4(SOURCE), 1);
            (0..2047)
                .flat_map(|row| paths(row, 0..if row == 1023 { many } else { 1 }))
                .collect()
        };
        let expected = routes.len();
        manager.handle_update(received(SOURCE, 1 + u64::from(lost), routes));
        drain_route_chunks(&mut manager);
        let (tx, driven) = Driven::new(manager);
        tx.try_send(end).unwrap();
        drop(tx);
        let (end, peak, total) = driven.finish().await;
        assert_eq!(end.ribs[&peer_v4(SOURCE)].len(), expected);
        assert_eq!(total[2], expected, "many={many} lost={lost}");
        assert_paced_fallbacks(&end.metrics, &[]);
        measured.push((many, lost, peak[2], longest));
    }
    assert!(
        measured.iter().all(|(.., most, longest)| most <= longest),
        "(paths, second restart, most promoted in one poll, allowed): {measured:?}"
    );
}

/// Rejected routes of every receiver that one session end reads again.
async fn rejections_read(clients: u32, full: bool, end: RibUpdate) -> usize {
    let mut manager = new_manager();
    manager.full_restart_entry = full;
    let _out: Vec<_> = (0..clients)
        .map(|index| join(&mut manager, index, Receives::Winner))
        .collect();
    announce(&mut manager, SOURCE, rows(SOURCE, 4096, 100));
    let rejected: Vec<_> = (10_000..11_500)
        .map(|row| make_route(prefix(row), OTHER))
        .collect();
    let keys: Vec<_> = rejected
        .iter()
        .map(|route| crate::update::ExactExportKey::Unicast(route.prefix, 0))
        .collect();
    announce(&mut manager, OTHER, rejected);
    for index in 0..clients {
        for key in &keys {
            manager.set_exact_export_rejection(peer_v4(client(index)), key.clone(), true);
        }
    }
    let read = Arc::new(AtomicUsize::new(0));
    manager.replacement_readiness_test_hook = Some(Arc::new({
        let read = Arc::clone(&read);
        move |stage| {
            let step = usize::from(stage == "exact_rejection_retirement");
            read.fetch_add(step, Ordering::Relaxed);
        }
    }));
    let (tx, driven) = Driven::new(manager);
    tx.try_send(end).unwrap();
    drop(tx);
    let (end, ..) = driven.finish().await;
    let held = |index| end.peer_unexportable[&peer_v4(client(index))].len();
    assert!((0..clients).all(|index| held(index) == keys.len()));
    read.load(Ordering::Relaxed)
}

/// A restart keeps its routes, so its last turn leaves the rejected routes
/// of the receivers alone, as an entry in one turn does. The sweep that ends
/// the retention reads them.
#[tokio::test(start_paused = true)]
async fn the_last_page_reads_no_rejected_route() {
    let mut read = Vec::new();
    for clients in [8, 32] {
        for full in [true, false] {
            for end in [restart(SOURCE, 1, 120, 360), llgr_end(SOURCE)] {
                read.push(rejections_read(clients, full, end).await);
            }
        }
        let down = RibUpdate::PeerDown {
            peer: peer_v4(SOURCE),
            session_id: 1,
        };
        eprintln!(
            "session down, {clients} clients: {}",
            rejections_read(clients, false, down).await
        );
    }
    assert_eq!(read, [0; 8], "(8, 32 clients) x (one turn, pages)");
}

/// A page that has no room for a prefix does not read its paths to find out.
#[tokio::test(start_paused = true)]
async fn a_prefix_left_for_the_next_page_is_not_read() {
    const MANY: u32 = 3000;
    let mut manager = new_manager();
    let _out = join(&mut manager, 0, Receives::Winner);
    announce(&mut manager, SOURCE, rows(SOURCE, 2048, 100));
    manager.handle_update(restart(SOURCE, 1, 120, 360));
    drain_source_departure(&mut manager);
    manager.handle_update(registering_peer_up(peer_v4(SOURCE), 2));
    // Path 0 is not sent again, so the second restart removes it everywhere.
    let routes = (0..2048).flat_map(|row| {
        let last = if row == 1000 { MANY } else { 1 };
        (1..=last).map(move |path_id| Route {
            path_id,
            ..make_route_with_lp(prefix(row), SOURCE, 100)
        })
    });
    manager.handle_update(received(SOURCE, 2, routes.collect()));
    drain_route_chunks(&mut manager);
    let (tx, mut driven) = Driven::new(manager);
    tx.try_send(restart(SOURCE, 2, 120, 360)).unwrap();
    drop(tx);
    let mut read = Vec::new();
    while driven.end.is_none() {
        let before = PREFIX_PATHS_READ.get();
        driven.poll().await;
        read.push(PREFIX_PATHS_READ.get() - before);
    }
    read.retain(|&paths| paths >= MANY as usize);
    assert_eq!(
        read.len(),
        1,
        "only its own page reads the prefix: {read:?}"
    );
}

/// The list of prefixes the source left takes its room once, so no page
/// moves the entries of those before it, and none if no route leaves.
#[tokio::test(start_paused = true)]
async fn the_list_of_left_prefixes_never_grows() {
    let count = 8192;
    for tagged_from in [0, count] {
        let mut manager = new_manager();
        let _out = join(&mut manager, 0, Receives::Winner);
        let routes = rows(SOURCE, count, 100).into_iter().enumerate();
        let routes = routes.map(|(row, route)| {
            if row >= tagged_from as usize {
                tagged(route, rustbgpd_wire::COMMUNITY_NO_LLGR)
            } else {
                route
            }
        });
        announce(&mut manager, SOURCE, routes.collect());
        let (tx, mut driven) = Driven::new(manager);
        tx.try_send(llgr_end(SOURCE)).unwrap();
        drop(tx);
        let mut room = BTreeSet::new();
        while driven.end.is_none() {
            let turn = driven.poll().await;
            if turn.paging && turn.left != 0 {
                room.insert(turn.left);
            }
        }
        let expected = if tagged_from == 0 {
            vec![count as usize]
        } else {
            vec![]
        };
        assert_eq!(Vec::from_iter(room), expected);
    }
}

/// The turn that takes a restart neither marks nor deletes the table. Both
/// happen in the pages, also when a second restart deletes everything the
/// first one kept, whatever the table, the clients and the backup paths.
#[tokio::test(start_paused = true)]
async fn a_restart_marks_and_deletes_rows_in_pages() {
    let mut measured = Vec::new();
    for second in [false, true] {
        for backup in [false, true] {
            for (count, clients) in [(4096, 8), (4096, 32), (16_384, 8)] {
                let mut manager = new_manager();
                let _out: Vec<_> = (0..clients)
                    .map(|index| join(&mut manager, index, Receives::Winner))
                    .collect();
                announce(&mut manager, SOURCE, rows(SOURCE, count, 200));
                if backup {
                    announce(&mut manager, OTHER, rows(OTHER, count, 100));
                }
                if second {
                    manager.handle_update(restart(SOURCE, 1, 120, 360));
                    drain_source_departure(&mut manager);
                    manager.handle_update(registering_peer_up(peer_v4(SOURCE), 2));
                }
                let visits = Arc::new(AtomicUsize::new(0));
                manager.replacement_readiness_test_hook = Some(Arc::new({
                    let visits = Arc::clone(&visits);
                    move |stage| {
                        let step = usize::from(stage.starts_with("gr_"));
                        visits.fetch_add(step, Ordering::Relaxed);
                    }
                }));
                let (tx, mut driven) = Driven::new(manager);
                let end = restart(SOURCE, 1 + u64::from(second), 120, 360);
                tx.try_send(end).unwrap();
                drop(tx);
                let (mut visited, mut marked, mut deleted) = (0, 0, 0);
                while driven.end.is_none() {
                    let before = TURN.get().rows;
                    let rows = driven.poll().await.rows;
                    visited = visited.max(visits.swap(0, Ordering::Relaxed));
                    marked = marked.max(rows[1].saturating_sub(before[1]));
                    deleted = deleted.max(before[0] - rows[0]);
                }
                let end = driven.end.unwrap();
                let left = if second { 0 } else { count as usize };
                assert_eq!(end.ribs[&peer_v4(SOURCE)].gr_stale_family_len(FAMILY), left);
                assert_eq!(end.retained_stale_count(peer_v4(SOURCE)), left as u64);
                let supplied = end.stale_suppliers.contains_key(&peer_v4(SOURCE));
                assert_eq!(supplied, left != 0, "second={second}");
                measured.push((second, backup, count, clients, visited, marked, deleted));
            }
        }
    }
    assert!(
        measured.iter().all(|&(.., visited, marked, deleted)| {
            visited <= 8 * PAGE && marked <= PAGE && deleted <= PAGE
        }),
        "most in one poll (second restart, backup, rows, clients, visits, marked, deleted): \
         {measured:?}"
    );
}

/// A table that held many routes and has none left starts no pages. The turn
/// that takes the restart then does what their end would.
#[tokio::test(start_paused = true)]
async fn an_emptied_table_starts_no_pages() {
    let mut manager = new_manager();
    announce(&mut manager, SOURCE, rows(SOURCE, 4096, 100));
    manager.handle_update(restart(SOURCE, 1, 120, 360));
    drain_source_departure(&mut manager);
    manager.handle_update(registering_peer_up(peer_v4(SOURCE), 2));
    let mut gone = received(SOURCE, 2, Vec::new());
    let RibUpdate::RoutesReceived { withdrawn, .. } = &mut gone else {
        unreachable!()
    };
    withdrawn.extend((0..4096).map(|row| (Prefix::V4(prefix(row)), 0)));
    manager.handle_update(gone);
    drain_route_chunks(&mut manager);
    assert!(manager.needs_paged_retention(peer_v4(SOURCE)));
    manager.handle_update(restart(SOURCE, 2, 120, 360));
    assert!(!manager.paging_retention());
    assert!(!manager.stale_suppliers.contains_key(&peer_v4(SOURCE)));
}

/// Which lane a read behind the restart takes.
#[derive(Clone, Copy, Debug, PartialEq)]
enum ReadLane {
    None,
    /// The queue of the updates, where a read keeps its place.
    Updates,
    /// The queue of its own that operator reads take.
    Own,
}

/// An UPDATE with no prefix of the source reaches a per-client-best client
/// within a flat number of polls, unless a read in the queue of the updates
/// is ahead of it. Such a read waits for the last page, and nothing behind it
/// may pass it.
#[tokio::test(start_paused = true)]
async fn only_a_read_among_the_updates_holds_them_for_the_whole_job() {
    let mut waited = Vec::new();
    for lane in [ReadLane::None, ReadLane::Own, ReadLane::Updates] {
        for count in [4096, DEFERRED_ROWS] {
            let mut manager = new_manager();
            let (queries, query_rx) = mpsc::channel(8);
            manager.query_rx = query_rx;
            let mut out: Vec<_> = (0..8)
                .map(|index| join(&mut manager, index, Receives::ClientBest))
                .collect();
            announce(&mut manager, SOURCE, rows(SOURCE, count, 100));
            register_test_peer(&mut manager, peer_v4(OTHER), 1);
            let (tx, mut driven) = Driven::new(manager);
            tx.try_send(llgr_end(SOURCE)).unwrap();
            let (reply, _answer) = oneshot::channel();
            let read = RibUpdate::QueryLocRibCount { reply };
            match lane {
                ReadLane::None => {}
                ReadLane::Updates => tx.try_send(read).unwrap(),
                ReadLane::Own => queries.try_send(read).unwrap(),
            }
            let route = make_route(prefix(60_000), OTHER);
            tx.try_send(received(OTHER, 1, vec![route])).unwrap();
            driven.reach_pages(0).await;
            let first = driven.polls;
            let mut arrived = None;
            while driven.poll().await.paging {
                for rx in &mut out {
                    while let Ok(update) = rx.try_recv().map(delivered) {
                        if update
                            .announce
                            .iter()
                            .any(|route| route.prefix == unrelated())
                        {
                            arrived.get_or_insert(driven.polls - first);
                        }
                    }
                }
            }
            waited.push((lane, count, arrived, driven.polls - first));
            drop((tx, queries));
            driven.finish().await;
        }
    }
    eprintln!("(lane, rows, polls before it arrived, polls of the job): {waited:?}");
    for &(lane, _, arrived, polls) in &waited {
        if lane == ReadLane::Updates {
            assert_eq!(arrived, None, "{waited:?}");
        } else {
            assert!(
                arrived.is_some_and(|arrived| arrived < polls / 4),
                "{waited:?}"
            );
        }
    }
    assert_eq!(waited[0].2, waited[1].2, "{waited:?}");
}

/// Paged, a second restart decides per family too: IPv4 has a Long-Lived Stale
/// Time and keeps its rows, IPv6 has none and loses them.
/// Mutation-red: a page that keeps every family once one is kept.
#[tokio::test(start_paused = true)]
async fn a_paged_second_restart_decides_each_family() {
    const V6: (Afi, Safi) = (Afi::Ipv6, Safi::Unicast);
    let mut manager = new_manager();
    let _out = join(&mut manager, 0, Receives::Winner);
    let source = peer_v4(SOURCE);
    let mut table = rows(SOURCE, 4096, 100);
    for index in 0..8u16 {
        let network = std::net::Ipv6Addr::new(0x2001, 0xdb8, index, 0, 0, 0, 0, 0);
        let mut route = make_v6_route(Ipv6Prefix::new(network, 48), network);
        set_peer(&mut route, source);
        table.push(route);
    }
    announce(&mut manager, SOURCE, table);
    for (id, left) in [(1, [4096, 8]), (2, [4096, 0])] {
        if id == 2 {
            manager.handle_update(registering_peer_up(source, 2));
        }
        let mut end = then_long_lived();
        let RibUpdate::PeerGracefulRestart {
            session_id,
            gr_families,
            ..
        } = &mut end
        else {
            unreachable!()
        };
        *session_id = id;
        gr_families.push(V6);
        manager.handle_update(end);
        assert!(manager.source_departure.is_some(), "the end is paged");
        drain_source_departure(&mut manager);
        let rib = &manager.ribs[&source];
        let stale = [FAMILY, V6].map(|family| rib.gr_stale_family_len(family));
        assert_eq!(stale, left, "session {id}");
    }
}

/// A page fills its row and candidate budgets exactly, and rejects the next
/// prefix; the first prefix is always taken even if it alone exceeds them.
#[test]
fn retention_page_takes_prefixes_up_to_exact_row_and_candidate_budgets() {
    use crate::manager::graceful_restart::{EndOfRibSweep, RetentionPages};

    struct Reset(usize);
    impl Drop for Reset {
        fn drop(&mut self) {
            crate::loc_rib::TEST_PAGE_CANDIDATES.set(self.0);
        }
    }

    let source = peer_v4(SOURCE);
    let sweep = EndOfRibSweep {
        family: FAMILY,
        gr: true,
        llgr: false,
        expiry: false,
    };
    let expected: std::collections::HashSet<_> =
        [Prefix::V4(prefix(0)), Prefix::V4(prefix(1))].into();
    for (page_rows, candidates) in [(2, crate::loc_rib::PAGE_CANDIDATE_BUDGET), (16, 2)] {
        let mut manager = new_manager();
        announce(&mut manager, SOURCE, rows(SOURCE, 2, 100));
        manager.retention_page_rows = page_rows;
        let _ = manager.ribs.get_mut(&source).unwrap().mark_stale(FAMILY);
        let _reset = Reset(crate::loc_rib::TEST_PAGE_CANDIDATES.replace(candidates));
        let mut work = RetentionPages::for_end_of_rib(sweep, true);
        let affected = manager.retention_page(source, &mut work, &mut || {});
        assert!(work.done, "rows={page_rows} candidates={candidates}");
        assert_eq!(
            affected, expected,
            "rows={page_rows} candidates={candidates}"
        );
        assert_eq!(
            manager.ribs[&source].len(),
            0,
            "rows={page_rows} candidates={candidates}"
        );
    }
}

/// Once the page removed the only GR-stale route, a GR-only End-of-RIB is
/// done even though fresh prefixes and LLGR-stale paths remain in the table.
#[test]
fn an_end_of_rib_page_ends_once_no_stale_route_is_owed() {
    use crate::manager::graceful_restart::{EndOfRibSweep, RetentionPages};

    let mut manager = new_manager();
    announce(&mut manager, SOURCE, rows(SOURCE, 8, 100));
    let source = peer_v4(SOURCE);
    let stale = Prefix::V4(prefix(0));
    let long_lived = Prefix::V4(prefix(1));
    let rib = manager.ribs.get_mut(&source).unwrap();
    rib.mark_prefix_stale(&stale, true, None, &mut |_| {}, &mut || {});
    rib.mark_prefix_stale(&long_lived, true, None, &mut |_| {}, &mut || {});
    let mut intern = crate::attr_intern::AttrInternTable::new();
    assert!(rib.promote_prefix_to_llgr_stale(&long_lived, &mut intern, &mut |_| {}, &mut || {}));
    manager.retention_page_rows = 1;
    let sweep = EndOfRibSweep {
        family: FAMILY,
        gr: true,
        llgr: false,
        expiry: false,
    };
    let mut work = RetentionPages::for_end_of_rib(sweep, true);
    let affected = manager.retention_page(source, &mut work, &mut || {});
    assert_eq!(affected, std::collections::HashSet::from([stale]));
    assert!(
        work.done,
        "fresh prefixes and LLGR-stale paths do not owe a GR-only End-of-RIB"
    );
    assert_eq!(
        manager.ribs[&source].len(),
        7,
        "fresh prefixes and the LLGR-stale path stay"
    );
    assert!(
        manager.ribs[&source]
            .get(&long_lived, 0)
            .is_some_and(|route| route.status.is_llgr_stale() && !route.is_stale)
    );
}

/// Removing the first prefix of a large table reserves the left list once;
/// later pages neither grow nor move it.
#[test]
fn the_left_prefix_list_reserves_its_room_on_the_first_page() {
    let count = 32;
    let mut manager = new_manager();
    let _out = join(&mut manager, 0, Receives::Winner);
    let routes = rows(SOURCE, count, 100)
        .into_iter()
        .map(|route| tagged(route, rustbgpd_wire::COMMUNITY_NO_LLGR))
        .collect();
    announce(&mut manager, SOURCE, routes);
    manager.retention_page_rows = 1;
    manager.handle_update(llgr_end(SOURCE));
    let mut capacities = BTreeSet::new();
    while manager.source_departure.is_some() {
        manager.advance_source_departure();
        let capacity = manager.left_prefix_capacity();
        if capacity != 0 {
            capacities.insert(capacity);
        }
    }
    assert_eq!(
        capacities.len(),
        1,
        "one reservation for the left list: {capacities:?}"
    );
    assert!(
        capacities
            .iter()
            .all(|&capacity| capacity >= count as usize)
    );
}

#[tokio::test(start_paused = true)]
async fn retention_captures_a_due_timer_before_the_next_page() {
    let mut manager = new_manager();
    announce(&mut manager, SOURCE, rows(SOURCE, 8, 100));
    manager.retention_page_rows = 1;
    manager.handle_update(restart(SOURCE, 1, 120, 360));
    manager.arm_gr_timer(peer_v4(OTHER), 60, 1);
    tokio::time::advance(Duration::from_secs(1)).await;
    assert!(manager.poll_source_departure_turn());
    assert_eq!(
        manager.expiry_cutoffs.captured_at(ExpiryTimer::GrStale),
        Some(tokio::time::Instant::now()),
    );
}

/// A paged restart that only sets stale flags still wakes FIB readers.
#[test]
fn a_paged_status_only_restart_wakes_fib_candidates() {
    let mut manager = new_manager();
    announce(&mut manager, SOURCE, rows(SOURCE, 2, 100));
    manager.retention_page_rows = 1;
    let mut wake = manager.subscribe_fib_candidate_changes();
    manager.handle_update(restart(SOURCE, 1, 120, 360));
    drain_source_departure(&mut manager);
    assert!(
        fib_candidate_changes(&mut wake).contains(&None),
        "a status-only restart asks for full recovery"
    );
    assert!((0..2).all(|row| best(&manager, row).is_stale));
}
