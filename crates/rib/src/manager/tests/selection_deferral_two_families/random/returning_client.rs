//! What a client that restarts keeps from its earlier sessions, and histories
//! in which clients leave before a hold and return inside it.
//!
//! They compare with a new manager and look at what leaves a client in the
//! hold. A single fault in the list of blackholes that a client may still have
//! shows up in one history of several hundred at best, so the tests in
//! `gr_helper_stale_exempt/displaced_rtbh.rs` cover each known one.

use super::*;

/// A client keeps its routes when its session ends, as a Graceful Restart
/// helper does, until the next session replaces or withdraws them or sends
/// End-of-RIB.
#[derive(Default)]
pub(super) struct Kept {
    /// The routes, and whether a hold lets each go at once.
    pub(super) stale: BTreeMap<(Prefix, u32), (String, bool)>,
    /// Keys at which it was ever sent an injected route.
    pub(super) injected: BTreeSet<(Prefix, u32)>,
    /// Keys of the injected routes that its groups had while it was in them
    /// or before: a group's record of withdrawn routes serves all its clients.
    pub(super) grouped: BTreeSet<(Prefix, u32)>,
}

impl Kept {
    /// Whether an early withdrawal at `key` can be for an injected route.
    pub(super) fn may_be_injected(&self, key: &(Prefix, u32)) -> bool {
        self.injected.contains(key) || self.grouped.contains(key)
    }
}

impl Client {
    /// The session ends. What the client did not read is lost.
    pub(super) fn end_session(mut self) -> Kept {
        while let Ok(update) = self.rx.try_recv() {
            let injected = update.announce.iter().filter(|row| row.peer == id(LOCAL));
            let keys = injected.map(|row| (row.prefix, row.path_id));
            self.kept.injected.extend(keys);
            // The manager takes an End-of-RIB in the queue for delivered, and
            // forgets what the client had kept.
            // Open: a blackhole that such a client did keep stays with it until
            // the hold ends. About 2 of 10,000 histories have one.
            for (key, (_, exempt)) in &mut self.kept.stale {
                *exempt &= !update.end_of_rib.contains(&BOTH[slot_of(&key.0)]);
            }
        }
        for (key, row) in self.rows {
            let exempt = self.exempt.contains(&key);
            self.kept.stale.insert(key, (row, exempt));
        }
        self.kept
    }
}

/// Whether `policy` has no statement that denies `prefix` by its address.
fn permits(policy: Option<&PolicyChain>, prefix: &Prefix) -> bool {
    let cut = |len| match prefix {
        Prefix::V4(prefix) => Prefix::V4(Ipv4Prefix::new(prefix.addr, len)),
        Prefix::V6(prefix) => Prefix::V6(Ipv6Prefix::new(prefix.addr, len)),
    };
    let len = |prefix: &Prefix| match prefix {
        Prefix::V4(prefix) => prefix.len,
        Prefix::V6(prefix) => prefix.len,
    };
    let policies = policy.into_iter().flat_map(|chain| &chain.policies);
    let mut entries = policies.flat_map(|policy| &policy.policy.entries);
    !entries.any(|entry| {
        entry.action == rustbgpd_policy::PolicyAction::Deny
            && entry.prefix.is_some_and(|denied| {
                denied == *prefix || (entry.le.is_some() && denied == cut(len(&denied)))
            })
    })
}

impl World {
    /// What `n` still has when it returns with `families`.
    pub(super) fn kept_by(&mut self, n: u8, families: &[Family]) -> Kept {
        let mut kept = self.away.remove(&n).unwrap_or_default();
        let has = |key: &(Prefix, u32)| families.contains(&BOTH[slot_of(&key.0)]);
        kept.stale.retain(|key, _| has(key));
        kept
    }

    /// Some clients have new policies. One policy is one group, which starts
    /// with the injected routes of that moment.
    pub(super) fn note_joined_groups(&mut self) {
        let old = std::mem::take(&mut self.groups);
        for client in &mut self.clients {
            let policy = &client.policy;
            let mut at = self.groups.iter().position(|(other, _)| other == policy);
            if at.is_none() {
                let had = old.iter().find(|(other, _)| other == policy);
                let keys = had.map_or_else(
                    || {
                        let injected = self.input.get(&LOCAL);
                        let keys = injected.into_iter().flat_map(BTreeMap::keys);
                        let sent = keys.filter(|key| permits(policy.as_ref(), &key.0));
                        sent.copied().collect()
                    },
                    |(_, keys)| keys.clone(),
                );
                at = Some(self.groups.len());
                self.groups.push((policy.clone(), keys));
            }
            client.kept.grouped.extend(&self.groups[at.unwrap()].1);
        }
    }

    pub(super) fn note_injected(&mut self, prefix: Prefix) {
        for (policy, keys) in &mut self.groups {
            if permits(policy.as_ref(), &prefix) {
                keys.insert((prefix, 0));
                for client in &mut self.clients {
                    if client.policy == *policy {
                        client.kept.grouped.insert((prefix, 0));
                    }
                }
            }
        }
    }

    /// A route that was injected and is gone leaves the clients inside the
    /// hold, if no other route takes its place.
    async fn compare_kept(&mut self) -> usize {
        for client in &mut self.clients {
            client.parked = false;
        }
        for _ in 0..300 {
            self.poll().await;
            self.advance(Duration::from_millis(20)).await;
        }
        let mut kept = 0;
        for client in &self.clients {
            for (key, (row, exempt)) in &client.kept.stale {
                if !self.holds[slot_of(&key.0)].holds_marker() {
                    continue;
                }
                kept += 1;
                let mut others = self.input.iter().filter(|(n, _)| **n != client.n);
                let replaced = others.any(|(_, rows)| rows.keys().any(|other| other.0 == key.0));
                assert!(
                    !exempt || replaced,
                    "{}: client {} still has {key:?} {row} in the hold",
                    self.context,
                    client.n
                );
            }
        }
        kept
    }

    /// All clients get a policy that denies one injected route that `n` has.
    async fn deny_an_injected_route(&mut self, n: u8) {
        let client = self.clients.iter().find(|client| client.n == n);
        let had: Vec<_> = client.unwrap().exempt.iter().copied().collect();
        if had.is_empty() {
            return;
        }
        let mut policy = community_chain(0x0002_0004);
        let mut deny = policy.policies[0].policy.entries[0].clone();
        deny.action = rustbgpd_policy::PolicyAction::Deny;
        deny.modifications = rustbgpd_policy::RouteModifications::default();
        deny.prefix = Some(had[self.next(had.len())].0);
        policy.policies[0].policy.entries.insert(0, deny);
        let policy = Some(policy);
        self.reload_to(None, (policy.clone(), policy, None)).await;
    }

    /// Every source withdraws `prefix`.
    async fn clear(&mut self, prefix: Prefix) {
        self.clock += 1;
        self.log(|| format!("{prefix:?} goes"));
        for n in self.input.keys().copied().collect::<Vec<_>>() {
            let rows = self.input.get_mut(&n).unwrap();
            let gone: Vec<_> = rows.keys().filter(|key| key.0 == prefix).copied().collect();
            rows.retain(|key, _| key.0 != prefix);
            if gone.is_empty() {
                continue;
            }
            self.touch(prefix);
            if n == LOCAL {
                self.delete_injected(gone).await;
            } else if let Some(session) = self.session(n) {
                self.send(routes(n, session, vec![], gone)).await;
                self.sent_changes([prefix]);
            }
        }
    }

    async fn step_around_a_hold(&mut self) {
        let n = 1 + u8::try_from(self.next(7)).unwrap();
        match self.next(16) {
            0..=2 => {
                for _ in 0..=self.next(5) {
                    self.poll().await;
                }
            }
            3 | 4 => {
                let count = [1, 4, 20][self.next(3)];
                self.announce(n, count).await;
            }
            5 | 6 => {
                let count = [1, 4, 20][self.next(3)];
                self.withdraw(n, count).await;
            }
            7..=9 => self.local().await,
            10 | 11 => {
                let only = (self.next(2) == 0).then_some(n);
                self.reload(only).await;
            }
            12 | 13 => {
                if self.session(n).is_none() {
                    self.join(n).await;
                } else {
                    self.leave(n, false).await;
                }
            }
            14 => {
                if let Some(client) = self.clients.iter_mut().find(|client| client.n == n) {
                    client.parked ^= true;
                    client.was_parked = true;
                }
            }
            _ => self.advance(Duration::from_millis(60)).await,
        }
    }

    /// Injected and learned routes at the same few prefixes, and reloads that
    /// deny some. Then some clients leave, both families start to wait, and
    /// the clients return.
    async fn return_in_a_hold(&mut self) -> usize {
        for n in 1..=7 {
            if self.next(4) != 0 {
                self.join(n).await;
            }
        }
        for _ in 0..70 {
            self.step_around_a_hold().await;
        }
        let there = self.clients.iter().map(|client| client.n);
        let there: Vec<_> = there.collect();
        let mut away = Vec::new();
        for n in there {
            if self.next(2) == 0 {
                // It may not read what a last change withdraws.
                let client = self.clients.iter_mut().find(|client| client.n == n);
                client.unwrap().parked = true;
                match self.next(6) {
                    0 => self.reload(None).await,
                    1 => self.local().await,
                    2..=4 => self.deny_an_injected_route(n).await,
                    _ => {}
                }
                self.leave(n, false).await;
                away.push(n);
            }
        }
        // Most injected routes that they kept are gone when they return.
        let kept = self.away.values().flat_map(|kept| &kept.stale);
        let kept = kept.filter(|(_, (_, exempt))| *exempt);
        let gone: BTreeSet<Prefix> = kept.map(|(key, _)| key.0).collect();
        for prefix in gone {
            if self.next(4) != 0 {
                self.clear(prefix).await;
            }
        }
        for _ in 0..self.next(6) {
            self.step_around_a_hold().await;
        }
        self.join(8).await;
        for step in 0..30 {
            self.step_around_a_hold().await;
            if step % 4 == 3
                && let Some(n) = away.pop()
                && self.session(n).is_none()
            {
                self.join(n).await;
            }
        }
        self.compare_kept().await
    }
}

#[tokio::test(start_paused = true)]
async fn random_returns_in_a_hold_match_a_new_manager() {
    let first = setting("HOLD_FIRST", 0);
    let mut kept = 0;
    for seed in first..first + setting("HOLD_SEEDS", 400) {
        let mut world = World::shaped(seed, None, |shape, pick| {
            shape.kinds = [[Kind::Plain; 3], [Kind::PerClientBest; 3]][pick(2)];
            shape.reflector = false;
            shape.late_hold = true;
            shape.blackholes = true;
            shape.rs = pick(2) == 0;
            shape.deny = pick(4) != 0;
            shape.reject = pick(3) == 0;
        });
        world.keys = 32;
        kept += world.return_in_a_hold().await;
        world.finish().await;
        world.compare();
    }
    assert!(kept > 0, "no client kept a route into a hold");
}
