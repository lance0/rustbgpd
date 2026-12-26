//! Clients that join while route changes never stop. Each gets its End-of-RIB
//! after a limited number of turns, and holds the table of that moment.
use std::rc::Rc;

use super::*;
use crate::loc_rib::{REGISTRATION_REPAIR_LIMIT, TEST_PAGE_ROWS};

/// Input that is always there: messages of `per` routes that walk over the
/// first `hot` prefixes of the table and change every route they meet. Each lap
/// has a higher local preference than the one before.
#[derive(Clone, Copy, Debug)]
struct Feed {
    hot: usize,
    per: usize,
    pref: u32,
    sent: usize,
    /// Input slots that an unfinished catch-up took.
    borrowed: usize,
}

impl Feed {
    /// Routes that win against the table's.
    fn new(hot: usize, per: usize) -> Self {
        Self {
            hot,
            per,
            pref: 200,
            sent: 0,
            borrowed: 0,
        }
    }

    fn message(&mut self) -> RibUpdate {
        let first = self.sent * self.per;
        self.sent += 1;
        let rows = (first..first + self.per).map(|i| {
            let lap = u32::try_from(i / self.hot).unwrap();
            let key = prefixes(u16::try_from(i % self.hot).unwrap())[0];
            route(key, OTHER, self.pref + lap)
        });
        test_routes_received(peer_v4(OTHER), rows.collect())
    }

    /// The local preferences that all messages so far leave behind.
    fn last(&self) -> HashMap<Prefix, u32> {
        let sent = self.sent * self.per;
        (sent.saturating_sub(self.hot)..sent)
            .map(|i| {
                let lap = u32::try_from(i / self.hot).unwrap();
                (
                    prefixes(u16::try_from(i % self.hot).unwrap())[0],
                    self.pref + lap,
                )
            })
            .collect()
    }

    /// One pass of the actor: a unit of input, unless a client borrows its
    /// slot, and then a turn of the clients.
    fn pass(&mut self, manager: &mut RibManager) {
        if manager.catch_up_unfinished() {
            self.borrowed += 1;
        } else if !manager.process_next_route_chunk() {
            let message = self.message();
            manager.handle_update(message);
        }
        turn(manager);
        if !manager.dirty_peers.is_empty() {
            manager.resync_dirty_peers_bounded();
        }
    }
}

/// A client's table by source and local preference.
struct Joiner {
    n: u8,
    rx: mpsc::Receiver<OutboundRouteUpdate>,
    table: HashMap<Prefix, (PeerId, u32)>,
    /// The routes, by local preference, that had gone out to the clients or
    /// were queued for them when the RIB had read the table once for this one.
    queued: Option<Rc<[(Prefix, u32)]>>,
    ended: bool,
    /// The table when End-of-RIB came, without what followed it.
    at_end: HashMap<Prefix, (PeerId, u32)>,
    envelopes: usize,
}

impl Joiner {
    fn new(n: u8, rx: mpsc::Receiver<OutboundRouteUpdate>) -> Self {
        Self {
            n,
            rx,
            table: HashMap::new(),
            queued: None,
            ended: false,
            at_end: HashMap::new(),
            envelopes: 0,
        }
    }

    /// Read all that the writer holds.
    fn read(&mut self) {
        while let Ok(update) = self.rx.try_recv() {
            self.envelopes += 1;
            for (prefix, _) in update.unicast_withdrawals() {
                self.table.remove(prefix);
            }
            for row in update
                .announce
                .iter()
                .filter(|row| update.announce_source_exclusion != Some(row.peer))
            {
                let value = (row.peer, row.local_pref());
                self.table.insert(row.prefix, value);
            }
            if !update.end_of_rib.is_empty() {
                assert!(!self.ended, "client {}", self.n);
                self.ended = true;
                self.at_end = self.table.clone();
            }
        }
    }

    /// The table that all the input so far gives this client.
    fn rows<'a>(&self, manager: &'a RibManager) -> Box<dyn Iterator<Item = &'a Route> + 'a> {
        let group = manager.grouped_member_of(receiver(self.n)).unwrap();
        if manager.group_ribs[&group].per_client_best {
            // The best path is kept from every client of these tests.
            Box::new(manager.ribs[&peer_v4(OTHER)].iter())
        } else {
            Box::new(manager.loc_rib.iter())
        }
    }

    /// The client has exactly that table.
    fn check(&self, manager: &RibManager) {
        let live = self
            .rows(manager)
            .map(|row| (row.prefix, (row.peer, row.local_pref())));
        assert!(self.table == live.collect(), "client {}", self.n);
    }

    /// At End-of-RIB the client has each of the `queued` routes, or a later one.
    fn check_queued(&self) {
        let queued = self.queued.as_ref().expect("the RIB read the table");
        let old = queued
            .iter()
            .filter(|(prefix, pref)| self.at_end.get(prefix).is_none_or(|row| row.1 < *pref))
            .count();
        assert_eq!(
            old, 0,
            "client {}: End-of-RIB before queued changes",
            self.n
        );
    }
}

struct Joined {
    published: Published,
    clients: Vec<Joiner>,
}

fn joined(rows: usize, clients: u8, room: usize) -> Joined {
    let mut published = published_with(rows);
    let manager = &mut published.manager;
    // Only the page count ends a turn, however slow the host is.
    manager.flush_poll_budget = std::time::Duration::MAX;
    let clients = (1..=clients)
        .map(|n| Joiner::new(n, client(manager, n, room, None, &V4)))
        .collect();
    Joined { published, clients }
}

impl Joined {
    fn ended(&self) -> usize {
        self.clients.iter().filter(|client| client.ended).count()
    }

    /// Passes until every client has its End-of-RIB. No turn takes more than
    /// eight pages, and none sends more than eight envelopes and the marker.
    fn passes(&mut self, limit: usize, mut pass: impl FnMut(&mut RibManager)) -> usize {
        let manager = &mut self.published.manager;
        let mut queued: Rc<[_]> = Rc::default();
        for passes in 0..limit {
            if self.clients.iter().all(|client| client.ended) {
                return passes;
            }
            // An open batch is not queued for the clients yet. The scan can end
            // now only if its first reader lacks no more than a turn sends and
            // the repair log holds.
            let missing = 8 * (TEST_PAGE_ROWS.get() + 32) + REGISTRATION_REPAIR_LIMIT;
            let near = manager.loc_rib.len().saturating_sub(missing);
            if manager.pending_route_batches.is_empty()
                && self.clients.iter().any(|client| client.queued.is_none())
                && let Some(client) = self
                    .clients
                    .iter()
                    .filter(|client| manager.grouped_member_of(receiver(client.n)).is_some())
                    .find(|client| client.table.len() >= near)
            {
                let rows = client.rows(manager);
                queued = rows.map(|row| (row.prefix, row.local_pref())).collect();
            }
            let units = work("initial_member_replay_units");
            pass(manager);
            let lagged = !manager.dirty_peers.is_empty();
            let units = work("initial_member_replay_units") - units;
            // The last key of a page can read a few fallback rows more.
            assert!(units <= 8 * (TEST_PAGE_ROWS.get() + 32), "{units} units");
            while self.published.founder.try_recv().is_ok() {}
            for client in &mut self.clients {
                let (before, ended) = (client.envelopes, client.ended);
                client.read();
                let peer = receiver(client.n);
                let replays = manager.is_initial_member_replay(peer);
                if replays && !manager.replay_table_read(peer) {
                    // Not yet, or the client starts over.
                    client.queued = None;
                } else if client.queued.is_none() {
                    client.queued = Some(Rc::clone(&queued));
                }
                if client.ended != ended {
                    let rows = manager.loc_rib.len();
                    assert_eq!(client.at_end.len(), rows, "client {}", client.n);
                    client.check_queued();
                    // While the replay goes on, later changes are on their way.
                    if !replays {
                        client.check(manager);
                    }
                    assert!(lagged || client.envelopes - before <= 9);
                }
            }
        }
        panic!("{} of {} clients ended", self.ended(), self.clients.len());
    }

    fn fallbacks(&self, cause: &str) -> f64 {
        crate::manager::tests::counter_metric_value(
            &self.published.manager.metrics,
            "bgp_rib_paced_fallback_total",
            &[("job", "initial_replay"), ("cause", cause)],
        )
    }
}

// One replay turn for each unit of input, for a client alone and for
// cohorts. A message of one chunk is admitted in one unit and distributed in
// the next, so with an even number of clients the same half always meets an
// open batch. The changed prefixes fit the repair log, so no scan overflows:
// without the catch-up turns no client ever finishes.
#[test]
fn every_client_ends_while_changes_go_on() {
    const ROWS: usize = 8 * REGISTRATION_PAGE_SIZE;
    for (clients, per) in [
        (1, 2_048),
        (8, 1_024),
        (8, 2_048),
        (9, 1_024),
        (32, 100),
        (32, 1_024),
    ] {
        let mut feed = Feed::new(4_096, per);
        let mut joined = joined(ROWS, clients, 64);
        let passes = joined.passes(20 * usize::from(clients) + 100, |manager| {
            feed.pass(manager);
        });
        assert_eq!(joined.fallbacks("lag"), 0.0, "{clients}, {per}: {passes}");
    }
}

// The first riders can stay at the log tail after their own pass ends.
// Later riders must still get the whole table and the changes owed at
// End-of-RIB, without leaving the shared scan for a private one.
fn late_clients(clients: u8, room: usize, per: usize) -> usize {
    let mut feed = Feed::new(4_096, per);
    let mut joined = joined(4_096, clients, room);
    let rows = || work("initial_member_replay_visits") + work("initial_member_replay_units");
    let before = rows();
    let passes = joined.passes(2_560, |manager| feed.pass(manager));
    let per_client = (rows() - before) / usize::from(clients);
    eprintln!(
        "{clients} clients, {room} slots, {per} changes: {passes} passes, {per_client} rows/client"
    );
    assert_paced_fallbacks_where(
        &joined.published.manager.metrics,
        |job| job == "initial_replay",
        &[],
    );
    per_client
}

#[test]
fn late_clients_finish_the_shared_pass_during_steady_changes() {
    late_clients(64, 1, 64);
    late_clients(32, 1, 2_048);
    late_clients(64, 4, 2_048);
}

// End-of-RIB does not end a replay: the client keeps its slot until nothing is
// left to repair. With writers that are never full it must get there while
// changes go on, whatever pages the other clients took for it. Every third
// turn runs out of time after its first page.
#[test]
fn every_replay_ends_behind_its_marker_while_changes_go_on() {
    const CLIENTS: usize = 64;
    let mut feed = Feed::new(4_096, 2_048);
    let mut joined = joined(4_096, 0, 64);
    let mut marker = 0;
    for pass in 0..8_000 {
        let manager = &mut joined.published.manager;
        if joined.clients.len() < CLIENTS {
            let n = u8::try_from(joined.clients.len() + 1).unwrap();
            let rx = client(manager, n, 64, None, &V4);
            joined.clients.push(Joiner::new(n, rx));
        }
        manager.flush_poll_budget = if pass % 3 == 0 {
            std::time::Duration::ZERO
        } else {
            std::time::Duration::MAX
        };
        feed.pass(manager);
        while joined.published.founder.try_recv().is_ok() {}
        for client in &mut joined.clients {
            let ended = client.ended;
            client.read();
            if client.ended && !ended {
                marker = pass;
            }
        }
        let live = |client: &&Joiner| manager.is_initial_member_replay(receiver(client.n));
        let live = joined.clients.iter().filter(live).count();
        if joined.clients.len() == CLIENTS && live == 0 && joined.ended() == CLIENTS {
            assert_eq!(joined.fallbacks("lag"), 0.0);
            return;
        }
        assert!(
            joined.ended() < CLIENTS || pass < marker + 500,
            "{live} replays go on 500 passes behind the last marker at {marker}"
        );
    }
    panic!("{} of {CLIENTS} clients ended", joined.ended());
}

#[test]
fn shared_pass_work_per_client_stays_flat_during_steady_changes() {
    // Keep the input per round of clients fixed. At a fixed message size
    // four times as many clients would have four times as much to repair.
    let small = late_clients(8, 1, 2_048 / 8);
    let large = late_clients(32, 1, 2_048 / 32);
    assert!(large <= small + small / 4, "{small} vs {large}");
}

// Changed rows are worked out once per page of repairs, whatever the clients.
// Every round gives each client one turn and then changes a page of the first
// 4,096 prefixes: all of them in turn, or a mixed choice, so that a prefix
// often changes again while an earlier page still holds it. Route-server
// clients send no change in order first, which each client does on its own.
#[test]
fn a_page_of_repairs_is_resolved_once_for_all_clients() {
    const HOT: u32 = 4_096;
    let mut counts = Vec::new();
    for mixed in [false, true] {
        for clients in [8_u8, 32] {
            let mut joined = joined(8 * REGISTRATION_PAGE_SIZE, 0, 64);
            joined.clients = (1..=clients)
                .map(|n| Joiner::new(n, rs_client(&mut joined.published.manager, n, 64)))
                .collect();
            let count = || {
                [
                    work("cohort_page_resolves"),
                    // Rows that a client resolved on its own.
                    work("initial_member_replay_units") - work("cohort_shared_rows"),
                ]
            };
            let before = count();
            let (mut turns, mut rounds) = (0, 0_u32);
            joined.passes(60 * usize::from(clients), |manager| {
                turns += 1;
                if turns % usize::from(clients) == 0 {
                    let page = u32::try_from(REGISTRATION_PAGE_SIZE).unwrap();
                    let changed = (rounds * page..(rounds + 1) * page).map(|i| {
                        let index = if mixed {
                            i.wrapping_mul(0x9e37_79b1).rotate_left(13)
                        } else {
                            i
                        };
                        let key = prefixes(u16::try_from(index % HOT).unwrap())[0];
                        route(key, OTHER, 200 + rounds)
                    });
                    let changed = test_routes_received(peer_v4(OTHER), changed.collect());
                    rounds += 1;
                    manager.handle_update(changed);
                    drain_route_chunks(manager);
                }
                turn(manager);
            });
            assert_eq!(joined.fallbacks("lag"), 0.0, "{clients} clients");
            let after = count();
            let per_round = (after[0] - before[0]) / usize::try_from(rounds).unwrap();
            counts.push((mixed, clients, per_round, after[1] - before[1]));
        }
    }
    eprintln!("mixed, clients, rows resolved per round, rows per client alone: {counts:?}");
    for pair in counts.chunks(2) {
        assert!(pair[1].2 <= pair[0].2 * 3 / 2, "{counts:?}");
        for (_, clients, _, alone) in pair {
            // Parts of the pass whose other keys the client has as repairs.
            let most = usize::from(*clients) * 2 * REGISTRATION_PAGE_SIZE;
            assert!(*alone <= most, "{counts:?}");
        }
    }
}

// Every client starts over with most of the table sent, so its sweep is far
// longer than four pages of repairs or eight catch-up turns. The changes fill
// more than half of the repair log while the sweep runs.
#[test]
fn a_client_that_starts_over_ends_after_its_sweep_while_changes_go_on() {
    use crate::manager::initial_member_replay::PacedFallbackCause::ChangeOutsideScan;
    const ROWS: usize = 60 * REGISTRATION_PAGE_SIZE;
    for clients in [1, 4] {
        let mut feed = Feed::new(4_096, 2_048);
        let mut joined = joined(ROWS, clients, 64);
        let manager = &mut joined.published.manager;
        while joined
            .clients
            .iter()
            .any(|client| client.table.len() < ROWS * 5 / 6)
        {
            turn(manager);
            joined.clients.iter_mut().for_each(Joiner::read);
        }
        for n in 1..=clients {
            assert!(manager.recover_initial_member_replay(receiver(n), ChangeOutsideScan));
        }
        joined.passes(3_000, |manager| feed.pass(manager));
        for cause in ["scan_repair_limit", "lag"] {
            assert_eq!(joined.fallbacks(cause), 0.0, "{clients} clients: {cause}");
        }
    }
}

// A writer with room for the last page but not for the End-of-RIB behind it,
// and one that is read in every third pass only. Neither is charged, and
// both have the exact table once the input stops.
#[test]
fn a_small_writer_ends_while_changes_go_on() {
    for (room, per, every) in [
        (2, 100, 1),
        (3, 1_024, 1),
        (4, 1_024, 1),
        (5, 1_024, 1),
        (6, 1_024, 3),
        (64, 1_024, 3),
    ] {
        let mut feed = Feed::new(4_096, per);
        let mut joined = joined(4_096, 3, room);
        let Joined { published, clients } = &mut joined;
        let mut passes = 0;
        while clients.iter().any(|client| !client.ended) {
            feed.pass(&mut published.manager);
            passes += 1;
            assert!(passes < 100, "room {room}, read every {every}");
            if passes % every == 0 {
                while published.founder.try_recv().is_ok() {}
                for client in clients.iter_mut() {
                    client.read();
                }
            }
        }
        let manager = &mut published.manager;
        drain_route_chunks(manager);
        drain_resync_ticks(manager);
        // Changes behind an End-of-RIB can still wait for the writer.
        for _ in 0..100 {
            turn(manager);
            clients.iter_mut().for_each(Joiner::read);
        }
        for client in clients {
            assert!(!manager.is_initial_member_replay(receiver(client.n)));
            client.check(manager);
        }
        assert_eq!(joined.fallbacks("lag"), 0.0, "room {room}: {passes}");
    }
}

// A release starts the clients over while they have a part of the table. Until
// the scan reaches a row, changes of it go out beside the scan's pages when the
// writer has two free slots. The page that then finds only current rows must
// not keep the last slot from the marker.
#[test]
fn a_release_beside_a_small_writer_ends_while_changes_go_on() {
    use crate::manager::initial_member_replay::PacedFallbackCause::ReleaseFanout;
    const ROWS: usize = 8 * REGISTRATION_PAGE_SIZE;
    let mut direct_behind = 0;
    for (room, per, every) in [
        (2, 100, 1),
        (2, 1_024, 3),
        (3, 1_024, 1),
        (3, 100, 3),
        (4, 1_024, 2),
        (64, 1_024, 3),
    ] {
        let mut feed = Feed::new(4_096, per);
        let mut joined = joined(ROWS, 3, room);
        let Joined { published, clients } = &mut joined;
        while clients.iter().any(|client| client.table.len() < ROWS / 2) {
            turn(&mut published.manager);
            clients.iter_mut().for_each(Joiner::read);
        }
        for n in 1..=3 {
            let manager = &mut published.manager;
            assert!(manager.recover_initial_member_replay(receiver(n), ReleaseFanout));
        }
        let mut passes = 0;
        while clients.iter().any(|client| !client.ended) {
            feed.pass(&mut published.manager);
            passes += 1;
            assert!(passes < 400, "room {room}, read every {every}");
            if passes % every == 0 {
                while published.founder.try_recv().is_ok() {}
                clients.iter_mut().for_each(Joiner::read);
            }
            direct_behind += clients
                .iter()
                .filter(|client| client.ended)
                .filter(|client| published.manager.replay_takes_change(receiver(client.n)))
                .count();
        }
        // A client that fell behind after its marker catches up as it reads.
        let manager = &mut published.manager;
        drain_route_chunks(manager);
        for _ in 0..100 {
            manager.wake_initial_member_replay();
            manager.service_initial_member_replay();
            manager.resync_dirty_peers_bounded();
            clients.iter_mut().for_each(Joiner::read);
        }
        for client in clients {
            client.check(manager);
        }
        assert_eq!(joined.fallbacks("lag"), 0.0, "room {room}: {passes}");
    }
    // Changes went out beside the pages behind End-of-RIB too.
    assert_ne!(direct_behind, 0);
}

// Clients that start over for a release take changes directly. Then their
// writers have few free slots or none, and changes fill more than half of the
// repair log or all of it, or start the scan over first. The catch-up turns
// begin at any place of the scan and the sweep. No turn may keep a slot that it did not use, or park
// a client whose writer has room. In every third run one client leaves among
// these turns and comes back.
#[test]
fn catch_up_turns_after_a_release_keep_no_slot() {
    use crate::manager::initial_member_replay::PacedFallbackCause::ReleaseFanout;
    const ROWS: usize = 6 * REGISTRATION_PAGE_SIZE;
    const ROOM: usize = 32;
    for (free, bursts) in [
        (0, &[3][..]),
        (1, &[3]),
        (2, &[3]),
        (3, &[3]),
        (1, &[4]),
        (9, &[4]),
        (1, &[6, 4]),
        (2, &[6, 4]),
        (ROOM, &[3]),
    ] {
        let (mut catch_ups, mut overflows, mut left) = (0, 0.0, 0);
        for turns in 1..24 {
            let mut joined = joined(ROWS, 2, ROOM);
            let Joined { published, clients } = &mut joined;
            let manager = &mut published.manager;
            while clients.iter().any(|client| client.table.len() < ROWS / 2) {
                turn(manager);
                clients.iter_mut().for_each(Joiner::read);
            }
            for peer in [1, 2].map(receiver) {
                assert!(manager.recover_initial_member_replay(peer, ReleaseFanout));
                assert!(manager.replay_takes_change(peer));
            }
            // This one goes out beside the pages.
            manager.handle_update(Feed::new(ROWS, 1).message());
            drain_route_chunks(manager);
            assert!(clients.iter().all(|client| client.rx.len() == 1));
            clients.iter_mut().for_each(Joiner::read);
            for _ in 0..turns {
                turn(manager);
                clients.iter_mut().for_each(Joiner::read);
            }
            let writers = [1, 2].map(|n| manager.outbound_peers[&receiver(n)].clone());
            let mut taken = writers.each_ref().map(|writer| {
                let permits = writer.try_reserve_many(ROOM - free).unwrap();
                (ROOM - free, Some(permits))
            });
            let mut feed = Feed::new(ROWS, REGISTRATION_PAGE_SIZE);
            for pages in bursts {
                for _ in 0..*pages {
                    manager.handle_update(feed.message());
                    drain_route_chunks(manager);
                }
                if *pages > 4 {
                    turn(manager);
                    turn(manager);
                    clients.iter_mut().for_each(Joiner::read);
                }
            }
            let before = work("initial_replay_catch_ups");
            let mut leaves = turns % 3 == 0;
            for pass in 0.. {
                let run = format!("{free} free, {bursts:?} pages, {turns} turns, pass {pass}");
                assert!(pass < 200, "{run}");
                manager.wake_initial_member_replay();
                manager.advance_pending_initial_registration();
                for (client, (held, _)) in clients.iter().zip(&taken) {
                    let writer = &manager.outbound_peers[&receiver(client.n)];
                    let used = client.rx.len() + held;
                    assert_eq!(writer.capacity() + used, ROOM, "{run}");
                }
                assert!(!manager.wake_initial_member_replay(), "{run}");
                clients.iter_mut().for_each(Joiner::read);
                if clients.iter().all(|client| client.ended) {
                    break;
                }
                if leaves && work("initial_replay_catch_ups") != before {
                    leaves = false;
                    left += 1;
                    manager.handle_update(RibUpdate::PeerDown {
                        peer: receiver(1),
                        session_id: 1,
                    });
                    taken[0] = (0, None);
                    clients[0] = Joiner::new(1, client(manager, 1, ROOM, None, &V4));
                }
                if pass == 40 {
                    taken = [(0, None), (0, None)];
                }
            }
            catch_ups += work("initial_replay_catch_ups") - before;
            drop(taken);
            drain_resync_ticks(manager);
            for client in clients {
                client.read();
                client.check(manager);
            }
            overflows += joined.fallbacks("scan_repair_limit");
            assert_eq!(joined.fallbacks("lag"), 0.0, "{free}, {bursts:?}, {turns}");
        }
        assert!(catch_ups != 0 && left != 0, "{free} free, {bursts:?} pages");
        assert_eq!(
            overflows != 0.0,
            bursts[0] > 4,
            "{free} free, {bursts:?} pages"
        );
    }
}

/// One client with `room` in its writer, in a per-client-best group that keeps
/// the best of the `paths` of each prefix from it, and the input that changes
/// 2,048 of the 4,096 prefixes in every pass.
fn crowded(paths: u32, room: usize) -> (Joined, Feed) {
    const KEYS: u16 = 4_096;
    let (mut manager, tx, _) = fixture(0);
    super::super::super::pcb_work::seed_crowded_prefixes(&mut manager, KEYS, paths, 64_601);
    let founder = shaped_client(&mut manager, 200, 1 << 14, Some(RS_ASN), &V4, true);
    settle(&mut manager);
    manager.initial_member_replays.min_routes = Some(1);
    manager.initial_dump_defer_min_routes = 0;
    manager.flush_poll_budget = std::time::Duration::MAX;
    tx.try_send(test_routes_received(peer_v4(SOURCE), vec![]))
        .unwrap();
    let rx = shaped_client(&mut manager, 1, room, Some(RS_ASN), &V4, true);
    let joined = Joined {
        published: Published {
            manager,
            tx,
            founder,
            _dual_founder: None,
        },
        clients: vec![Joiner::new(1, rx)],
    };
    let feed = Feed {
        pref: 101,
        ..Feed::new(KEYS.into(), 2_048)
    };
    (joined, feed)
}

// A per-client-best group whose best paths are all kept from the client, so
// each changed key also reads its other paths. With two of them, one turn has
// room for all the repairs. With more, turns end unfinished and borrow input
// slots, also when the writer has room for just the eight pages of a turn. If
// they are too many, the last one hands the client to the one-turn resync.
#[test]
fn many_fallback_rows_take_several_catch_up_turns() {
    for (paths, room, unfinished, lag) in [
        (2, 64, false, 0.0),
        (8, 64, true, 0.0),
        (32, 64, true, 1.0),
        (4, 8, true, 0.0),
    ] {
        let (mut joined, mut feed) = crowded(paths, room);
        joined.passes(300, |manager| feed.pass(manager));
        // The replay can go on behind End-of-RIB, but not for long.
        let manager = &mut joined.published.manager;
        for _ in 0..50 {
            if manager.is_initial_member_replay(receiver(1)) {
                feed.pass(manager);
                joined.clients[0].read();
            }
        }
        let context = format!("{paths} paths, room {room}");
        assert!(!manager.is_initial_member_replay(receiver(1)), "{context}");
        assert_eq!(feed.borrowed != 0, unfinished, "{context}");
        assert_eq!(joined.fallbacks("lag"), lag, "{context}");
    }
}

// The same clients with writers that fill before a turn is over: such a turn
// is not counted, and the changes come faster than the writer takes them. They
// get End-of-RIB behind the changes that were queued when the pass ended, and
// the later ones once the input stops, without a resync.
#[test]
fn a_writer_slower_than_the_changes_gets_its_end_of_rib() {
    for (paths, room) in [(4, 7), (2, 2), (2, 1)] {
        let (mut joined, mut feed) = crowded(paths, room);
        let passes = joined.passes(200, |manager| feed.pass(manager));
        let manager = &mut joined.published.manager;
        let context = format!("{paths} paths, room {room}, {passes} passes");
        assert!(manager.is_initial_member_replay(receiver(1)), "{context}");
        for _ in 0..200 {
            while manager.process_next_route_chunk() {}
            turn(manager);
            joined.clients[0].read();
        }
        assert!(!manager.is_initial_member_replay(receiver(1)), "{context}");
        joined.clients[0].check(manager);
        assert_eq!(joined.fallbacks("lag"), 0.0, "{context}");
    }
}

/// A client reads one page while two pages change. It starts over from the
/// shared scan right before its End-of-RIB. The pages and changes it then
/// waits for are those of its own new scan.
#[test]
fn a_restart_right_before_end_of_rib_counts_the_changes_again() {
    use crate::manager::initial_member_replay::PacedFallbackCause::ReleaseFanout;

    let run = |restart: Option<usize>| {
        let mut feed = Feed::new(2_048, 2 * TEST_PAGE_ROWS.get());
        let mut joined = joined(8 * REGISTRATION_PAGE_SIZE, 1, 1);
        let mut pass = 0;
        let passes = joined.passes(200, |manager| {
            if restart == Some(pass) {
                assert!(manager.recover_initial_member_replay(receiver(1), ReleaseFanout));
            }
            pass += 1;
            feed.pass(manager);
        });
        assert_eq!(joined.fallbacks("lag"), 0.0, "{restart:?}");
        passes
    };
    let ended = run(None);
    for before in 1..=3 {
        assert!(run(Some(ended - before)) > ended, "{before} before {ended}");
    }
}

// The end of another hold can come with routes. After it, End-of-RIB waits for
// the changes queued by then, although the replay had passed that point before.
#[tokio::test(start_paused = true)]
async fn routes_from_the_end_of_another_hold_go_before_end_of_rib() {
    use crate::manager::tests::eor_grace::grace;
    let (Joined { published, clients }, mut feed) = crowded(2, 1);
    // Room for the routes that the end of the hold brings.
    feed.hot /= 2;
    let mut manager = published.manager.with_eor_grace(grace(&[receiver(1)]));
    manager.eor_grace_classify_session(receiver(1), true, false);
    let mut joined = Joined {
        published: Published {
            manager,
            ..published
        },
        clients,
    };
    let manager = &mut joined.published.manager;
    let client = &mut joined.clients[0];
    for _ in 0..200 {
        feed.pass(manager);
        client.read();
    }
    assert!(!client.ended && manager.is_initial_member_replay(receiver(1)));
    let added: Vec<_> = (0..8).map(|i| prefixes(5_000 + i)[0]).collect();
    let rows = added.iter().map(|key| route(*key, OTHER, 100)).collect();
    manager.handle_update(test_routes_received(peer_v4(OTHER), rows));
    drain_route_chunks(manager);
    let window = std::time::Duration::from_hours(1);
    manager.expire_eor_grace(tokio::time::Instant::now() + window);
    let mut passes = 0;
    while !client.ended {
        assert!(passes < 100);
        passes += 1;
        client.read();
        if !client.ended {
            feed.pass(manager);
        }
    }
    assert!(manager.is_initial_member_replay(receiver(1)));
    for cause in ["scan_repair_limit", "cohort_lag", "lag"] {
        assert_eq!(joined.fallbacks(cause), 0.0, "{cause}");
    }
    let client = &joined.clients[0];
    assert!(added.iter().all(|key| client.at_end.contains_key(key)));
}

// Sources that come and go without a pause. The clients get one turn between
// two departures.
#[test]
fn departures_one_after_another_do_not_hold_clients_back() {
    const ROUTES: u16 = 2_000;
    let mut joined = joined(8 * REGISTRATION_PAGE_SIZE, 4, 64);
    let mut departures = 0_u16;
    joined.passes(200, |manager| {
        let source = Ipv4Addr::new(10, 9, 0, 1 + u8::try_from(departures % 2).unwrap());
        let first = departures % 2 * ROUTES;
        let rows = (first..first + ROUTES).map(|index| route(prefixes(index)[0], source, 300));
        register_test_peer(manager, peer_v4(source), 0);
        manager.handle_update(test_routes_received(peer_v4(source), rows.collect()));
        drain_route_chunks(manager);
        manager.handle_update(RibUpdate::PeerDown {
            peer: peer_v4(source),
            session_id: 0,
        });
        assert!(manager.source_departure.is_some());
        drain_source_departure(manager);
        departures += 1;
        turn(manager);
    });
    for cause in ["scan_repair_limit", "lag"] {
        assert_eq!(joined.fallbacks(cause), 0.0, "{cause}");
    }
}

// The real actor with a queue that is never empty.
#[tokio::test]
async fn the_actor_ends_every_client_while_its_queue_is_never_empty() {
    for clients in [1, 8, 32] {
        let mut feed = Feed::new(4_096, 1_024);
        let Joined {
            published,
            mut clients,
        } = joined(8 * REGISTRATION_PAGE_SIZE, clients, 64);
        let Published {
            manager,
            tx,
            mut founder,
            ..
        } = published;
        let mut tx = Some(tx);
        let mut actor = std::pin::pin!(manager.run_actor());
        poll_fn(|cx| {
            if let Some(input) = &tx {
                while input.capacity() != 0 {
                    assert!(feed.sent < 4_000, "the clients never ended");
                    input.try_send(feed.message()).unwrap();
                }
            }
            let polled = actor.as_mut().poll(cx);
            while founder.try_recv().is_ok() {}
            clients.iter_mut().for_each(Joiner::read);
            if clients.iter().all(|client| client.ended) {
                tx.take();
            }
            cx.waker().wake_by_ref();
            polled
        })
        .await;
        // Changes went on behind the End-of-RIB, so compare at the end.
        let last = feed.last();
        for client in &clients {
            assert_eq!(client.table.len(), 8 * REGISTRATION_PAGE_SIZE);
            for (prefix, &(_, pref)) in &client.table {
                assert_eq!(pref, last.get(prefix).copied().unwrap_or(100));
            }
        }
    }
}
