//! Clients come and go between any two pages of the second family's release,
//! beside changes, policy moves, injected routes and full writers.

use super::*;

fn work(name: &str) -> usize {
    let work = crate::manager::slice_timing::group_work();
    work.get(name).copied().unwrap_or(0)
}

pub(super) fn joins() -> [usize; 3] {
    ["late_join_none", "late_join_one", "late_join_two"].map(work)
}

#[tokio::test(start_paused = true)]
async fn random_flaps_during_a_release_match_a_new_manager() {
    let first = setting("HOLD_FIRST", 0);
    let mut causes = BTreeMap::new();
    let names = ["late_join_none", "late_join_one", "late_join_two"];
    let before = names.map(work);
    let mut flaps = 0;
    for seed in first..first + setting("HOLD_SEEDS", 40) {
        let limit = [None, Some(4_000), Some(9_000), Some(14_000), Some(20_000)]
            [usize::try_from(seed / 2 % 5).unwrap()];
        let mut world = World::shaped(seed, limit, |shape, pick| {
            if pick(3) != 0 {
                shape.kinds = [Kind::Plain; 3];
                shape.reflector = false;
            }
            shape.threshold = [1, 1, 40][pick(3)];
            shape.build = [1, 1, 60][pick(3)];
            shape.page = 2 + pick(7);
            shape.late_hold = pick(4) != 0;
            shape.defer = if pick(4) == 0 { 0 } else { usize::MAX };
            shape.failback = pick(4) == 0;
            shape.control = pick(4) == 0;
            shape.blackholes = pick(2) == 0;
            shape.local |= shape.blackholes;
            shape.deny = pick(3) == 0;
            shape.reject = pick(5) == 0;
        });
        let one = [&BOTH[..1], &BOTH[1..], &BOTH[..], &BOTH[..]];
        let clients = [5, 6, 1, 2, 3, 4].map(|n| {
            let family = if n > 4 { world.next(4) } else { 2 };
            (n, one[family])
        });
        let clients = &clients[..2 + world.next(4)];
        let batches = 2 + world.next(4);
        world.keys = [1, 4, 8][world.next(3)] * KEYS;
        world.waiting_clients(clients, batches).await;
        for _ in 0..4 {
            for n in [7, 8] {
                world.announce(n, 150).await;
            }
        }
        for _ in 0..world.next(4) {
            world.local().await;
        }
        let [one, two] = if seed.is_multiple_of(2) {
            [V4, V6]
        } else {
            [V6, V4]
        };
        // Both releases run at once in one history of four.
        let together = world.next(4) == 0;
        let steps = world.next(8);
        for n in [7, 8] {
            world.end_of_rib(n, one).await;
        }
        if !together {
            // Some come and go before the second release starts.
            for _ in 0..steps {
                for _ in 0..world.next(12) {
                    world.poll().await;
                }
                world.flap(&mut flaps).await;
            }
            for _ in 0..2_000 {
                world.poll().await;
            }
        }
        for n in [7, 8] {
            world.end_of_rib(n, two).await;
        }
        for _ in 0..setting("HOLD_STEPS", 70) {
            for _ in 0..world.next(3) {
                world.poll().await;
            }
            match world.next(12) {
                0..=5 => world.flap(&mut flaps).await,
                6 => {
                    let n = [7, 8][world.next(2)];
                    world.announce(n, 12).await;
                }
                7 => {
                    let n = [7, 8][world.next(2)];
                    world.withdraw(n, 8).await;
                }
                8 => {
                    let only = (world.next(2) == 0)
                        .then_some(1 + u8::try_from(world.next(CLIENTS.into())).unwrap());
                    world.reload(only).await;
                }
                9 if world.shape.local => world.local().await,
                10 => {
                    let at = world.next(6);
                    if let Some(client) = world.clients.get_mut(at) {
                        client.parked ^= true;
                        client.was_parked = true;
                    }
                }
                _ => world.step().await,
            }
        }
        world.finish().await;
        world.compare();
        world.fallbacks(&mut causes);
        if seed.is_multiple_of(4) {
            world.empty().await;
        }
    }
    let joins = names.map(work);
    let joins: Vec<_> = (0..3).map(|at| joins[at] - before[at]).collect();
    eprintln!("{flaps} flaps, joins of no, one, two lists {joins:?}; fallbacks {causes:?}");
}

impl World {
    /// One client leaves, comes back or does both at once.
    async fn flap(&mut self, flaps: &mut usize) {
        let n = 1 + u8::try_from(self.next(CLIENTS.into())).unwrap();
        if self.deleted.contains(&n) {
            return;
        }
        if self.session(n).is_some() {
            self.leave(n, false).await;
            if self.next(4) == 0 {
                return;
            }
            for _ in 0..self.next(3) {
                self.poll().await;
            }
        }
        *flaps += 1;
        self.join(n).await;
    }
}
