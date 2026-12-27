//! Histories in which neighbors restart in the middle of a release: they keep
//! their routes, return, send some again, and drop again before the end. Some
//! drop for good, and some do not return before their restart time ends.
//!
//! Each runs twice, with restarts and lost tables taken in small pages and by a
//! manager that never pages one and selects every route again. Both end like a new
//! manager that is given only the final routes, also in what BMP was told, and no
//! client is sent more routes than its limit. Both end like each other if they
//! accepted the same limits and the same restart times ended.

use super::*;
use std::cell::{Cell, RefCell};

thread_local! {
    /// Turns with pages of a restart left while a family's routes are held,
    /// and while a release is on its way.
    static PAGES: Cell<[usize; 2]> = const { Cell::new([0; 2]) };
    /// The same for pages of a source whose whole table leaves.
    static LEAVING: Cell<[usize; 2]> = const { Cell::new([0; 2]) };
    /// When each neighbor's restart time ends for the manager.
    static TIMES: Cell<[Option<tokio::time::Instant>; PEERS as usize + 1]> =
        const { Cell::new([None; PEERS as usize + 1]) };
    /// Whether [`check_turn`] compares the flags of the best routes.
    static FLAGS: Cell<bool> = const { Cell::new(false) };
    static COMPARED: Cell<usize> = const { Cell::new(0) };
    /// Messages sent before this poll, and how many of them were applied when a
    /// turn last ended with none in between.
    pub(super) static SENT: Cell<usize> = const { Cell::new(0) };
    static APPLIED: Cell<usize> = const { Cell::new(0) };
    /// Clients whose pass over their first table has ended, and how many
    /// messages were applied before the turn in which it did.
    pub(super) static PASS_ENDED: RefCell<HashMap<(PeerId, Family), usize>> =
        RefCell::default();
}

pub(super) fn forget_passes() {
    APPLIED.set(0);
    PASS_ENDED.take();
}

fn note_ended_passes(manager: &RibManager) {
    let now = manager.first_tables_ended();
    PASS_ENDED.with_borrow_mut(|ended| {
        ended.retain(|pass, _| now.contains(pass));
        for pass in now {
            ended.entry(pass).or_insert(APPLIED.get());
        }
    });
    let waiting = [
        manager.parked.len(),
        manager.pending_route_batches.len(),
        usize::from(manager.waiting_validation.is_some()),
        manager.first_group_deferred_intents.len(),
        manager.release_general_reads.len(),
        manager.release_primary_reads.len(),
    ];
    if waiting == [0; 6] {
        APPLIED.set(SENT.get() - manager.rx.len());
    }
}

/// After each turn. With no hold, release or job left, every best route has the
/// stale flag of the path it came from.
pub(super) fn check_turn(manager: &RibManager) {
    live_family::records_are_complete(manager);
    let releasing = manager.release_owns_selection();
    note_ended_passes(manager);
    TIMES.set(std::array::from_fn(|n| {
        let peer = id(u8::try_from(n).unwrap());
        manager.gr_stale_deadlines.get(&peer).copied()
    }));
    let leaving = !manager.paging_retention() && manager.paging_source_input();
    for (paging, pages) in [(manager.paging_retention(), &PAGES), (leaving, &LEAVING)] {
        if paging {
            let [held, released] = pages.get();
            pages.set([
                held + usize::from(manager.selection_deferred_any()),
                released + usize::from(releasing),
            ]);
        }
    }
    if !FLAGS.get()
        || releasing
        || manager.source_departure.is_some()
        || manager.selection_deferred_any()
    {
        return;
    }
    for best in manager.loc_rib.iter() {
        let path = manager.ribs[&best.peer]
            .get(&best.prefix, best.path_id)
            .unwrap();
        assert_eq!(
            best.is_stale, path.is_stale,
            "{} {}",
            best.prefix, best.peer
        );
        COMPARED.set(COMPARED.get() + usize::from(best.is_stale));
    }
}

impl World {
    /// `n` sent or withdrew `key`: what it kept there is gone.
    pub(super) fn fresh(&mut self, n: u8, key: (Prefix, u32)) {
        if let Some(stale) = self.stale.get_mut(&n) {
            stale.remove(&key);
        }
    }

    fn forget(&mut self, n: u8, gone: Vec<(Prefix, u32)>) {
        for key in gone {
            self.input.get_mut(&n).unwrap().remove(&key);
            self.fresh(n, key);
            self.touch(key.0);
        }
    }

    /// End-of-RIB removes what a restarted neighbor did not send again.
    pub(super) fn sweep_stale(&mut self, n: u8, family: Family) {
        let stale = self.stale.get(&n).into_iter().flatten();
        let gone = stale.filter(|key| BOTH[slot_of(&key.0)] == family);
        self.forget(n, gone.copied().collect());
        self.clock += 1;
    }

    /// The session of `n` ends and its routes stay. `keep` says whether those
    /// that stayed from the session before may stay again.
    async fn restart(&mut self, n: u8, keep: bool) {
        // A refresh that is still open could remove routes of the first of two
        // sessions, which this model does not follow.
        let open = |slot| self.refreshing.contains_key(&(n, slot));
        if self.session(n).is_none() || open(0) || open(1) {
            return;
        }
        let session_id = self.session(n).unwrap();
        self.clock += 1;
        self.log(|| format!("{n} restarts, keeps {keep}"));
        let client = self.clients.iter().find(|client| client.n == n);
        let families = client.map_or(BOTH.to_vec(), |client| client.families.clone());
        self.end_client(n, false);
        if !keep {
            let gone = self.stale.remove(&n).unwrap_or_default();
            self.forget(n, gone.into_iter().collect());
        }
        let rows = self.input.get(&n).into_iter().flatten();
        self.stale.insert(n, rows.map(|(key, _)| *key).collect());
        self.restarting.insert(n, families.clone());
        // Half of the restart times can end in the history.
        let restart_time = [4_000, 5 + 5 * u16::from(n)][self.next(2)];
        let ends = tokio::time::Instant::now() + Duration::from_secs(restart_time.into());
        self.clock += 1;
        for hold in &mut self.holds {
            hold.waiters.remove(&n);
        }
        self.settle_holds();
        self.send(RibUpdate::PeerGracefulRestart {
            peer: id(n),
            session_id,
            restart_time,
            stale_routes_time: 1_000_000,
            gr_families: families,
            peer_notification_gr: keep,
            peer_llgr_capable: false,
            peer_llgr_families: vec![],
            llgr_stale_time: 0,
        })
        .await;
        self.meet_restart_time(n, Some(ends)).await;
        self.restart_ends.insert(n, ends);
    }

    /// Wait until the manager has started or stopped the restart time of `n`,
    /// as the time that then passes has no place in the message order.
    pub(super) async fn meet_restart_time(&mut self, n: u8, ends: Option<tokio::time::Instant>) {
        let soon = tokio::time::Instant::now() + Duration::from_mins(5);
        let met = |ends: Option<tokio::time::Instant>| {
            let time = TIMES.get()[usize::from(n)];
            time.filter(|time| *time < soon) == ends.filter(|time| *time < soon)
        };
        for _ in 0..200_000 {
            if met(ends) {
                return;
            }
            self.poll().await;
        }
        panic!("{}: the restart time of {n}", self.context);
    }

    /// The kept routes of a neighbor leave when its restart time ends.
    pub(super) fn end_restart_times(&mut self) {
        let now = tokio::time::Instant::now();
        let ended: Vec<_> = (self.restart_ends.iter())
            .filter(|(_, ends)| **ends <= now)
            .map(|(n, _)| *n)
            .collect();
        for n in ended {
            self.log(|| format!("the restart time of {n} ends"));
            self.restart_ends.remove(&n);
            self.restarts_ended.push(n);
            let gone = self.stale.remove(&n).unwrap_or_default();
            self.expiring.extend(gone.iter().map(|key| key.0));
            self.forget(n, gone.into_iter().collect());
            self.clock += 1;
        }
    }

    /// `n` restarts, or returns if it is away.
    async fn restart_or_return(&mut self) {
        let n = 1 + u8::try_from(self.next(PEERS.into())).unwrap();
        if self.session(n).is_some() {
            let keep = self.next(2) == 0;
            self.restart(n, keep).await;
        } else if !self.deleted.contains(&n) {
            self.join(n).await;
        }
    }

    /// Clients wait in a hold with the routes of several neighbors. In the
    /// release that follows, some of those restart, return and drop again.
    async fn restarts_in_a_release(&mut self) {
        let families = [&BOTH[..1], &BOTH[1..], &BOTH[..]];
        let clients = [5, 6, 1, 2, 3, 4].map(|n| {
            let family = if n > 4 { self.next(3) } else { 2 };
            (n, families[family])
        });
        let clients = &clients[..2 + self.next(5)];
        let batches = 1 + self.next(4);
        self.waiting_clients(clients, batches).await;
        for &(n, _) in clients {
            self.announce(n, 30).await;
        }
        if self.next(3) == 0 {
            // Before any release.
            self.restart_or_return().await;
        }
        let first = self.next(2);
        for family in [BOTH[first], BOTH[1 - first]] {
            for n in [7, 8] {
                self.end_of_rib(n, family).await;
            }
            for _ in 0..setting("HOLD_STEPS", 30) {
                for _ in 0..self.next(4) {
                    self.poll().await;
                }
                match self.next(6) {
                    0 | 1 => self.restart_or_return().await,
                    5 if self.next(4) == 0 => {
                        let wait = 5 + self.next(20);
                        self.advance(Duration::from_secs(wait.try_into().unwrap()))
                            .await;
                    }
                    2 => {
                        let n = 1 + u8::try_from(self.next(PEERS.into())).unwrap();
                        self.announce(n, 20).await;
                    }
                    _ => self.step().await,
                }
            }
        }
        // The others are still away at the end.
        for n in 1..=PEERS {
            if self.restarting.contains_key(&n) && self.next(2) == 0 {
                self.join(n).await;
                self.announce(n, 20).await;
            }
        }
        // The short restart times end before the last tables are read.
        self.advance(Duration::from_mins(1)).await;
    }
}

/// The long run is `HOLD_SEEDS=2000 cargo test --release -p rustbgpd-rib --lib
/// random_restarts_in_a_release`.
#[tokio::test(start_paused = true)]
async fn random_restarts_in_a_release_match_a_manager_that_never_pages() {
    let first = setting("HOLD_FIRST", 0);
    let count = setting("HOLD_SEEDS", 60);
    FLAGS.set(true);
    let mut causes = BTreeMap::new();
    let mut other_timing = 0;
    let (mut limited_reads, mut monitored) = (0, 0);
    for seed in first..first + count {
        let limit = [None, None, None, Some(6_000)][usize::try_from(seed % 4).unwrap()];
        let mut ends = Vec::new();
        for paged in [false, true] {
            let mut world = World::shaped(seed, limit, |shape, pick| {
                shape.page = 2 + pick(12);
                shape.failback = pick(2) == 0;
                shape.control = pick(4) == 0;
                shape.blackholes = pick(3) == 0;
                shape.local |= shape.blackholes;
                shape.deny = pick(4) == 0;
                let rows = 1 + pick(8);
                shape.monitored = pick(4) == 0;
                shape.restart_page = paged.then_some(rows);
            });
            world.restarts_in_a_release().await;
            world.finish().await;
            world.compare();
            limited_reads += world.seen.limited_reads;
            monitored += world.seen.monitored;
            if paged {
                world.fallbacks(&mut causes);
            }
            let clients = world.clients.iter();
            let tables: Vec<_> = clients.map(|client| (client.n, client.table())).collect();
            let timing = (world.limits_accepted.clone(), world.restarts_ended.clone());
            ends.push((timing, tables, world.stale.clone()));
        }
        // A limit is refused while its client holds more routes, which depends
        // on how far the release is. A restart time can end just before its
        // neighbor is back, or just after, as a reload can wait for one tick
        // more. The steps after it then differ.
        if ends[0].0 == ends[1].0 {
            assert!(ends[0] == ends[1], "seed {seed}: the two managers differ");
        } else {
            other_timing += 1;
        }
    }
    let [held, released] = PAGES.get();
    eprintln!(
        "{count} seeds; reads at a limit {limited_reads}; BMP rows {monitored}; turns with pages \
         left [in a hold, in a release] {:?}; stale best routes \
         compared {}; histories with other timing {other_timing}; fallbacks {causes:?}",
        [held, released],
        COMPARED.get()
    );
    assert!(
        released > 10 * usize::try_from(count).unwrap(),
        "{released}"
    );
    assert!(held > 0 && COMPARED.get() > 0);
    assert!(limited_reads > 0 && monitored > 0);
    assert!(
        10 * other_timing <= count,
        "{other_timing} are not compared"
    );
    let [held, released] = LEAVING.get();
    eprintln!(
        "turns with pages of a lost table left {:?}",
        [held, released]
    );
    assert!(held > 0 && released > usize::try_from(count).unwrap());
}
