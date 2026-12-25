//! Clients connect while a release runs, and get the rest of their tables in
//! pages behind it. Routes, limits, policies and sessions change and a second
//! hold starts and ends between any two of those pages.

use super::*;

fn work(name: &str) -> usize {
    let work = crate::manager::slice_timing::group_work();
    work.get(name).copied().unwrap_or(0)
}

impl World {
    /// Only neighbor 8 is awaited. The release of one family or of both is
    /// under way when clients 1 to 4 connect.
    async fn late_clients(&mut self, busy: usize, holds: bool) {
        self.join(8).await;
        self.join(7).await;
        for n in [5, 6] {
            let policy = (n == 6).then(|| community_chain(0x0002_0000));
            let policy = policy.filter(|_| self.shape.kind(n) == Kind::Plain);
            self.connect(n, &BOTH, policy).await;
        }
        // Enough rows that a release takes several turns.
        self.keys = 8 * KEYS;
        for _ in 0..8 {
            for n in [7, 8] {
                self.announce(n, 150).await;
            }
        }
        for _ in 0..40 {
            self.poll().await;
        }
        if self.shape.blackholes {
            for _ in 0..6 {
                self.local().await;
            }
        }
        // 0: the other family waits on. 1: it is out. 2: it goes out beside.
        let other = if holds { 2 } else { self.next(3) };
        let family = self.next(2);
        self.context = format!("{} late, family {family}, other {other}", self.context);
        // With a refresh the rows go out while End-of-RIB still waits, and a
        // second hold can start in the middle.
        let staged = holds || (self.shape.failback && self.next(2) == 0);
        if staged {
            self.failback(8).await;
            for _ in 0..3 {
                self.announce(8, 60).await;
            }
        } else {
            if other == 1 {
                self.end_of_rib(8, BOTH[1 - family]).await;
                self.pass(100).await;
            }
            self.end_of_rib(8, BOTH[family]).await;
            if other == 2 {
                self.end_of_rib(8, BOTH[1 - family]).await;
            }
        }
        for n in [1, 2, 3, 4] {
            for _ in 0..self.next(3) {
                self.poll().await;
            }
            // `control` asks for both families.
            if !self.shape.blackholes && self.next(3) == 0 {
                self.join(n).await;
            } else {
                self.start_first_table(n).await;
            }
        }
        for step in 0..60 {
            for _ in 0..=self.next(6) {
                self.poll().await;
            }
            if self.next(2) == 0 {
                self.advance(Duration::from_millis(10)).await;
            }
            if step == 40 && staged && !holds {
                for family in BOTH {
                    self.end_refresh(8, family).await;
                }
            }
            if self.next(8) >= busy {
                continue;
            }
            self.late_event(holds).await;
        }
    }

    /// One change of routes, limits, policies or sessions.
    async fn late_event(&mut self, holds: bool) {
        let n = 7 + u8::try_from(self.next(2)).unwrap();
        let client = 1 + u8::try_from(self.next(CLIENTS.into())).unwrap();
        let event = self.next(20);
        // The awaited neighbor returns, and ends its refresh, much more often.
        let event = match event {
            0..=2 if holds => 14,
            3..=5 if holds => 19,
            _ => event,
        };
        match event {
            0..=6 => {
                let count = [1, 1, 3, 20][self.next(4)];
                self.announce(n, count).await;
            }
            7..=10 => {
                let count = [1, 1, 3, 20][self.next(4)];
                self.withdraw(n, count).await;
            }
            11 => {
                if let Some(client) = self.clients.iter_mut().find(|c| c.n == client) {
                    client.parked ^= true;
                    client.was_parked = true;
                }
            }
            12 => self.reload(Some(client)).await,
            13 if self.next(2) == 0 => self.reload(None).await,
            14 if self.shape.failback => self.failback(8).await,
            15 | 16 if client < 5 => {
                self.leave(client, false).await;
                if self.shape.blackholes {
                    self.start_first_table(client).await;
                } else {
                    self.join(client).await;
                }
            }
            17 if self.next(2) == 0 => self.resend(client).await,
            18 if self.shape.limits => {
                let limit = [None, Some(20), Some(200)][self.next(3)];
                self.limit(BTreeMap::from([(client, [limit; 2])])).await;
            }
            19 => {
                for family in BOTH {
                    if self.refreshing.contains_key(&(8, slot(family))) {
                        self.end_refresh(8, family).await;
                    } else {
                        self.end_of_rib(8, family).await;
                    }
                }
            }
            _ => {}
        }
        if self.shape.blackholes {
            self.control(client).await;
        }
    }

    /// Nothing of the wait stays behind.
    async fn settled(&mut self) {
        self.tx = mpsc::channel(1).0;
        let manager = tokio::time::timeout(Duration::from_secs(9), &mut self.actor).await;
        let manager = manager.expect("the actor ends with its input");
        for client in &self.clients {
            let peer = id(client.n);
            let context = format!("{}: client {}", self.context, client.n);
            assert!(!manager.is_initial_member_replay(peer), "{context} replays");
            assert!(!manager.dirty_peers.contains(&peer), "{context} dirty");
            assert!(
                !manager.retain_initial_group_admitted(peer),
                "{context} kept"
            );
            assert!(
                manager.pending_group_admitted.get(&peer).is_none(),
                "{context} record"
            );
            for family in BOTH {
                assert!(
                    !manager.late_release_join_pending(peer, family),
                    "{context}"
                );
                assert!(!manager.eor.owes(peer, family), "{context} owes a marker");
            }
        }
    }
}

async fn late(controls: bool, holds: bool) {
    let first = setting("HOLD_FIRST", 0);
    let before = work("paged_late_joins");
    for seed in first..first + setting("HOLD_SEEDS", 8) {
        let limit = [None, None, None, Some(6_000)][usize::try_from(seed % 4).unwrap()];
        let mut busy = 0;
        let mut world = World::shaped(seed, limit, |shape, pick| {
            shape.kinds = match pick(4) {
                0 | 1 => [Kind::Plain; 3],
                2 => [Kind::PerClientBest; 3],
                _ => [Kind::Plain, Kind::PerClientBest, Kind::Plain],
            };
            shape.late_hold = true;
            shape.defer = if seed % 8 == 7 { 0 } else { usize::MAX };
            shape.reflector = false;
            shape.threshold = 1;
            shape.build = [1, usize::MAX][pick(2)];
            shape.page = 2 + pick(8);
            shape.limits = pick(3) == 0;
            shape.failback |= holds;
            shape.blackholes = controls;
            shape.rs = controls && pick(3) == 0;
            shape.otc = controls && pick(4) == 0;
            shape.reject = controls && pick(3) == 0;
            shape.deny = controls && pick(2) == 0;
            busy = 1 + pick(8);
        });
        world.late_clients(busy, holds).await;
        world.finish().await;
        world.compare();
        world.settled().await;
    }
    assert!(work("paged_late_joins") > before);
}

/// The seeds in `chosen`, or a long run that the environment asks for:
/// `HOLD_FIRST=1000 HOLD_SEEDS=300`.
fn seeds(chosen: &[u64]) -> Vec<u64> {
    let first = setting("HOLD_FIRST", 0);
    match setting("HOLD_SEEDS", 0) {
        0 => chosen.to_vec(),
        count => (first..first + count).collect(),
    }
}

#[tokio::test(start_paused = true)]
async fn random_late_clients_match_a_new_manager() {
    late(false, false).await;
}

#[tokio::test(start_paused = true)]
async fn random_late_clients_with_route_controls_match_a_new_manager() {
    late(true, false).await;
}

/// A second hold of either family starts and ends while the clients still wait
/// for their rows, or get them.
#[tokio::test(start_paused = true)]
async fn random_late_clients_between_two_holds_match_a_new_manager() {
    late(false, true).await;
}

/// Four clients connect while a release runs. They read nothing more, and one
/// or two of them get their pages. With `returns`, the neighbor comes back
/// before the walk of either family is over, and IPv6 waits again.
async fn slow_late_clients(seed: u64, returns: bool) -> World {
    let mut world = World::shaped(seed, None, |shape, pick| {
        shape.kinds = [Kind::Plain; 3];
        shape.late_hold = true;
        shape.defer = usize::MAX;
        shape.reflector = false;
        shape.local = false;
        shape.limits = false;
        shape.failback = returns;
        shape.source_wait = false;
        shape.threshold = 1;
        shape.build = usize::MAX;
        shape.page = 2 + pick(8);
    });
    world.join(8).await;
    world.join(7).await;
    world.connect(5, &BOTH, None).await;
    let policy = Some(community_chain(0x0002_0000));
    world.connect(6, &BOTH, policy).await;
    world.keys = 4 * KEYS;
    for _ in 0..6 {
        world.announce(7, 120).await;
        world.announce(8, 60).await;
    }
    if returns {
        world.failback(8).await;
        for _ in 0..world.next(4) {
            world.poll().await;
        }
        let session = world.take_over(8, 0).await;
        world.senders.insert(8, session);
        world.announce(8, 60).await;
        world.end_of_rib(8, BOTH[0]).await;
    } else {
        let both = world.next(2) == 0;
        let first = world.next(2);
        world.end_of_rib(8, BOTH[first]).await;
        if both {
            world.end_of_rib(8, BOTH[1 - first]).await;
        }
        for _ in 0..world.next(6) {
            world.poll().await;
        }
    }
    for n in [1, 2, 3, 4] {
        world.start_first_table(n).await;
    }
    if !returns {
        for _ in 0..8 {
            world.poll().await;
        }
    }
    for client in world.clients.iter_mut().filter(|client| client.n < 5) {
        client.parked = true;
        client.was_parked = true;
    }
    let started = work("paged_late_joins");
    for _ in 0..3_000 {
        if work("paged_late_joins") > started + 1 {
            break;
        }
        world.poll().await;
        world.advance(Duration::from_millis(1)).await;
    }
    world
}

/// Histories in which the second release finds a client in the middle of pages
/// that skipped the family.
const SKIPPED: [u64; 5] = [156, 180, 276, 350, 420];

/// The pages of a slow client skip the rows of the family that waits again.
/// That family goes out while the pages still run, so they have to start over.
#[tokio::test(start_paused = true)]
async fn a_second_release_reaches_a_client_whose_pages_skipped_the_family() {
    for seed in seeds(&SKIPPED) {
        let mut world = slow_late_clients(seed, true).await;
        for _ in 0..world.next(600) {
            let at = world.next(world.clients.len());
            let was = std::mem::replace(&mut world.clients[at].parked, false);
            world.poll().await;
            world.clients[at].parked = was;
            world.advance(Duration::from_millis(3)).await;
        }
        if seed % 3 == 2 {
            world.announce(7, 20).await;
            world.withdraw(7, 20).await;
        }
        world.end_of_rib(8, BOTH[1]).await;
        for _ in 0..60 + world.next(100) {
            world.poll().await;
            world.advance(Duration::from_millis(5)).await;
        }
        world.finish().await;
        world.compare();
        let mut causes = BTreeMap::new();
        world.fallbacks(&mut causes);
        let again = causes.contains_key("selection_release/initial_replay");
        assert!(again || !SKIPPED.contains(&seed), "seed {seed}: {causes:?}");
        world.settled().await;
    }
}

/// Histories in which a reload moves a client in the middle of its pages.
const MOVED: [u64; 6] = [10, 19, 22, 26, 34, 52];

/// A slow client is in the middle of its pages when a reload moves it to
/// another group, when it is sent everything again, and when routes change.
/// It starts over in pages in its new group, not with the whole table at once.
#[tokio::test(start_paused = true)]
async fn a_live_page_job_of_a_late_client_moves_and_starts_over() {
    let mut causes = BTreeMap::new();
    for seed in seeds(&MOVED) {
        let mut world = slow_late_clients(seed, false).await;
        for _ in 0..12 {
            let n = 1 + u8::try_from(world.next(4)).unwrap();
            let at = world.clients.iter().position(|c| c.n == n).unwrap();
            match world.next(6) {
                0 | 1 if world.clients[at].policy.is_some() => {
                    world.drop_policy(n, Move::Paced).await;
                }
                2 => world.resend(n).await,
                3 => world.announce(7, 20).await,
                4 => world.withdraw(7, 20).await,
                _ => {
                    // The client takes one or two messages.
                    world.clients[at].parked = false;
                    world.poll().await;
                    world.clients[at].parked = true;
                }
            }
            for _ in 0..world.next(12) {
                world.poll().await;
                world.advance(Duration::from_millis(3)).await;
            }
        }
        world.finish().await;
        world.compare();
        world.fallbacks(&mut causes);
        world.settled().await;
    }
    assert!(
        !causes.contains_key("group_changed/initial_replay"),
        "{causes:?}"
    );
    // Other histories need not move a client.
    let moved = causes.contains_key("group_changed/grouped_resync");
    assert!(moved || seeds(&MOVED) != MOVED, "{causes:?}");
}
