//! Policy moves and lost sources in the live family while the other one
//! waits with an empty table, so that both may go in pages. Everything that
//! can come in the middle does: the release, the timer, a lost waiter, a
//! blackhole route of the waiting family, a client that stops reading or
//! connects again, and the lost source itself.

use super::*;
use crate::manager::update_groups::admitted_recovery::AdmittedRecovery;

/// More rows than one page of a lost source's table holds.
const BULK: usize = crate::manager::ROUTES_RECEIVED_CHUNK_SIZE + 60;

#[derive(Debug, Default)]
struct Reached {
    moves: usize,
    losses: usize,
}

fn bulk_prefix(family: Family, at: usize) -> Prefix {
    let at = u16::try_from(at).unwrap();
    if family == V4 {
        let [c, d] = at.to_be_bytes();
        Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(172, 16, c, d), 32))
    } else {
        let address = Ipv6Addr::new(0x2001, 0xdb8, 0xffff, 0, 0, 0, 0, at);
        Prefix::V6(Ipv6Prefix::new(address, 128))
    }
}

thread_local! {
    /// Clients with a record of sent routes that a move could take.
    static RECORDED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    /// Turns with linked key lists, the links after the last turn, and how
    /// often a list went with its last client and left the other one.
    pub(super) static LINKS: std::cell::Cell<[usize; 3]> = const { std::cell::Cell::new([0; 3]) };
}

fn lists_are_accounted(records: &AdmittedRecovery) {
    records.check_accounting();
    assert_eq!(records.keys_noted_twice(), 0);
    let [turns, had, left] = LINKS.get();
    let links = records.linked_lists();
    let alone = links < had && records.replay_universes() > links;
    LINKS.set([
        turns + usize::from(links > 0),
        links,
        left + usize::from(alone),
    ]);
}

/// A client that a shared move may take beside the hold lacks no live route
/// of its group and has none of the waiting family, by its record of sent
/// routes. The counts kept for that record are right too.
///
/// An open page of a lost source may have changed the group but not reached
/// the client yet. No move runs before the page ends
/// (`loss::nothing_else_runs_in_an_open_page`), so the check waits as well.
pub(super) fn records_are_complete(manager: &RibManager) {
    lists_are_accounted(&manager.pending_group_admitted);
    if !manager.selection_deferred_any() {
        return;
    }
    for &peer in manager.outbound_peers.keys() {
        let Some(record) = manager.initial_group_admitted(peer) else {
            continue;
        };
        if let Some(counts) = manager.initial_group_admitted_counts(peer) {
            let mut sent = [0; 2];
            for key in record.iter() {
                if let ExactExportKey::Unicast(prefix, _) = key {
                    sent[slot_of(&prefix)] += 1;
                }
            }
            assert_eq!(counts[..2], sent, "{peer} counts");
        }
        if !manager.departure_page_open() && manager.clean_policy_transition_peer_ready(peer) {
            RECORDED.set(RECORDED.get() + 1);
            let group = &manager.group_ribs[&manager.grouped_member_of(peer).unwrap()];
            let rows = group.table.iter().filter(|row| row.peer != peer);
            let rows: BTreeSet<_> = rows.map(|row| (row.prefix, row.path_id)).collect();
            assert_eq!(rows.len(), record.len(), "{peer} record");
            for (prefix, path_id) in rows {
                assert!(!manager.selection_deferred(BOTH[slot_of(&prefix)]));
                assert!(record.contains(&ExactExportKey::Unicast(prefix, path_id)));
            }
        }
    }
}

impl World {
    async fn announce_all(&mut self, n: u8, prefixes: Vec<Prefix>) {
        let Some(session) = self.session(n) else {
            return;
        };
        self.clock += 1;
        let mut rows = Vec::new();
        for prefix in prefixes {
            let row = self.row(n, prefix);
            self.touch(prefix);
            let table = self.input.entry(n).or_default();
            table.insert((prefix, row.path_id), row.clone());
            rows.push(row);
        }
        self.send(routes(n, session, rows, vec![])).await;
    }

    /// A source with nothing but the live family can be lost in pages.
    async fn announce_live(&mut self, n: u8, live: usize, count: usize) {
        let prefixes: BTreeSet<_> = (0..count)
            .map(|_| key(self.next(KEYS)))
            .filter(|prefix| slot_of(prefix) == live)
            .collect();
        self.announce_all(n, prefixes.into_iter().collect()).await;
    }

    fn input_pages(&self) -> u64 {
        let name = "bgp_rib_actor_work_duration_seconds";
        histogram_sample_counts_by_label(&self.metrics, name, "work_unit")["source_departure_input"]
    }

    /// `n` connects, sends the live family and its End-of-RIB.
    async fn bulk_source(&mut self, n: u8, live: usize) {
        if self.session(n).is_none() {
            self.join(n).await;
        }
        self.end_of_rib(n, BOTH[live]).await;
        let prefixes = (0..BULK).map(|at| bulk_prefix(BOTH[live], at));
        self.announce_all(n, prefixes.collect()).await;
        let session = self.session(n).unwrap();
        // The empty slots stay: the table is still retired in pages.
        self.clock += 1;
        let keep = self.next(120);
        let table = self.input.get_mut(&n).unwrap();
        let bulk = |key: &(Prefix, u32)| match key.0 {
            Prefix::V4(prefix) => prefix.addr.octets()[0] == 172,
            Prefix::V6(prefix) => prefix.addr.segments()[2] == 0xffff,
        };
        let gone: Vec<_> = table.keys().copied().filter(bulk).skip(keep).collect();
        table.retain(|key, _| !gone.contains(key));
        for key in &gone {
            self.touch(key.0);
        }
        self.send(routes(n, session, vec![], gone)).await;
    }

    /// A small change, or now and then what ends the hold.
    async fn event(&mut self, held: usize) {
        let client = 1 + u8::try_from(self.next(CLIENTS.into())).unwrap();
        match self.next(16) {
            0 | 1 => self.announce_live(8, 1 - held, 10).await,
            2 => self.withdraw(8, 5).await,
            3 => self.announce(7, 5).await,
            4 => self.leave(8, false).await,
            5 => self.withdraw(7, 5).await,
            6 => {
                let at = self.next(2);
                if let Some(client) = self.clients.iter_mut().find(|c| c.n == client) {
                    client.parked = !client.parked && at == 0;
                    client.was_parked = true;
                }
            }
            7 if self.shape.local => self.local().await,
            8 => self.leave(client, false).await,
            9 => self.announce(client, 3).await,
            10 if self.next(3) == 0 => {
                for n in [2, 3, 7] {
                    self.leave(n, false).await;
                }
            }
            11 if self.next(3) == 0 => {
                for n in 1..=PEERS {
                    self.end_of_rib(n, BOTH[held]).await;
                }
            }
            12 if self.next(4) == 0 => {
                let left = Duration::from_mins(2).saturating_sub(self.started.elapsed());
                self.advance(left).await;
            }
            13 => self.resend(client).await,
            _ => {}
        }
    }

    /// A reload as in [`World::reload`], with events behind its command.
    async fn move_beside(&mut self, held: usize, reached: &mut Reached) {
        self.clock += 1;
        let (mut policy, other, _) = self.next_policies();
        if self.next(4) >= usize::from(self.shape.deny) * 2 {
            // Another tag on every route, so all clients can move together.
            let tag = 0x0003_0000 + u32::try_from(self.clock).unwrap();
            policy = Some(community_chain(tag));
        }
        let two = self.next(8) == 0;
        // Mostly the clients of one group, as only those can move together.
        let at = self.next(self.clients.len().max(1));
        let like = (self.next(4) != 0).then(|| self.clients.get(at)).flatten();
        let like = like.map(|client| (client.families.clone(), client.policy.clone()));
        let mut replacements = Vec::new();
        for client in &mut self.clients {
            if (like.as_ref())
                .is_some_and(|like| *like != (client.families.clone(), client.policy.clone()))
            {
                continue;
            }
            let policy = if two && client.n % 2 == 1 {
                &other
            } else {
                &policy
            };
            client.policy.clone_from(policy);
            client.changed = true;
            replacements.push(PeerExportPolicyReplacement {
                peer: id(client.n),
                export_policy: policy.clone(),
                original_registration: None,
            });
        }
        if replacements.is_empty() {
            return;
        }
        let waits = self.holds[held].holds_rows();
        let (reply, response) = oneshot::channel();
        self.log(|| "move".to_owned());
        self.send(RibUpdate::ReplacePeerExportPolicies {
            preparation: None,
            replacements: replacements.clone(),
            reply,
        })
        .await;
        let mut pending = None;
        for _ in 0..self.next(4) {
            for _ in 0..self.next(8) {
                self.poll().await;
            }
            self.event(held).await;
        }
        let outcome = self.answer(response).await;
        let outcome = outcome.unwrap_or_else(|error| panic!("{}: {error}", self.context));
        self.log(|| format!("moved: {outcome:?}"));
        match outcome {
            ExportPolicyCohortOutcome::Committed => reached.moves += usize::from(waits),
            ExportPolicyCohortOutcome::CommittedExcept { peers, .. } => {
                reached.moves += usize::from(waits && peers.len() < replacements.len());
                pending = Some(peers);
            }
            ExportPolicyCohortOutcome::RequiresAuthoritativePerPeerApply { .. } => {
                pending = Some(replacements.iter().map(|r| r.peer).collect());
            }
            ExportPolicyCohortOutcome::Yielded { .. } => unreachable!("not prepared"),
        }
        let Some(pending) = pending else {
            return;
        };
        // A client that left takes its policy when it connects again.
        let clients: Vec<_> = self.clients.iter().map(|client| id(client.n)).collect();
        replacements.retain(|r| pending.contains(&r.peer) && clients.contains(&r.peer));
        if replacements.is_empty() {
            return;
        }
        let (reply, response) = oneshot::channel();
        self.send(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
            replacements: replacements.clone(),
            reply,
        })
        .await;
        for _ in 0..self.next(3) {
            for _ in 0..self.next(8) {
                self.poll().await;
            }
            self.event(held).await;
        }
        let pending = self.answer(response).await.unwrap();
        self.log(|| format!("left: {pending:?}"));
        let clients: Vec<_> = self.clients.iter().map(|client| id(client.n)).collect();
        let pending = pending.into_iter().filter(|peer| clients.contains(peer));
        let pending = pending.collect();
        self.apply_paced(&replacements, pending).await;
    }

    async fn work_beside_an_empty_hold(&mut self, reached: &mut Reached) {
        let held = self.next(2);
        let live = 1 - held;
        let mut source = 8;
        self.context = format!("{} held {held}", self.context);
        if self.next(2) == 0 {
            // Already connected when the hold starts, with a live table.
            for n in [5, 6] {
                self.connect(n, &BOTH, None).await;
            }
            self.announce_live(5, live, 60).await;
        }
        if self.next(4) == 0 {
            // Only one family waits. The other may begin to, with neighbor 7.
            source = 5;
            let waiter = 3 - u8::from(held == 0);
            self.connect(waiter, &BOTH[held..=held], None).await;
        } else {
            self.join(7).await;
            self.end_of_rib(7, BOTH[live]).await;
        }
        self.bulk_source(source, live).await;
        if self.next(4) == 0 {
            self.announce(source, 20).await;
        }
        for n in 1..=CLIENTS {
            if (source == 8 || roster(n).is_empty())
                && self.session(n).is_none()
                && self.next(5) != 0
            {
                self.join(n).await;
                self.end_of_rib(n, BOTH[live]).await;
            }
        }
        self.announce(7, 60).await;
        self.announce_live(source, live, 60).await;
        for _ in 0..40 {
            for _ in 0..self.next(30) {
                self.poll().await;
            }
            match self.next(8) {
                0..=2 => self.move_beside(held, reached).await,
                3 => {
                    let before = self.input_pages();
                    self.leave(source, false).await;
                    for _ in 0..self.next(4) {
                        self.poll().await;
                    }
                    let waits = self.holds[held].holds_rows();
                    reached.losses += usize::from(waits && self.input_pages() > before);
                    for _ in 0..self.next(3) {
                        for _ in 0..self.next(4) {
                            self.poll().await;
                        }
                        self.event(held).await;
                    }
                    if self.next(2) == 0 {
                        self.bulk_source(source, live).await;
                    }
                }
                4 => {
                    let n = 1 + u8::try_from(self.next(PEERS.into())).unwrap();
                    if self.session(n).is_none() {
                        self.join(n).await;
                        self.end_of_rib(n, BOTH[live]).await;
                    }
                }
                _ => self.event(held).await,
            }
        }
    }
}

#[tokio::test(start_paused = true)]
async fn random_work_beside_an_empty_hold_matches_a_new_manager() {
    let first = setting("HOLD_FIRST", 0);
    let mut reached = Reached::default();
    let mut causes = BTreeMap::new();
    for seed in first..first + setting("HOLD_SEEDS", 10) {
        let limit = [None, None, None, Some(4_000)][usize::try_from(seed % 4).unwrap()];
        let mut world = World::shaped(seed, limit, |shape, pick| {
            shape.kinds = match pick(8) {
                0..=5 => [Kind::Plain; 3],
                6 => [Kind::Plain, Kind::PerClientBest, Kind::Plain],
                _ => [Kind::Plain, Kind::AddPath, Kind::Plain],
            };
            shape.blackholes = true;
            shape.control = pick(6) == 0;
            shape.rs = pick(6) == 0 && !shape.reflector;
            shape.otc = pick(6) == 0 && !shape.reflector;
            shape.reject = pick(6) == 0;
            shape.deny = pick(2) == 0;
            shape.limits = false;
            shape.threshold = 1;
            shape.page = [3, 20, 200][pick(3)];
        });
        // A client that did not read during several moves waits longer.
        world.quiet = 1_000;
        world.work_beside_an_empty_hold(&mut reached).await;
        world.finish().await;
        world.compare();
        world.fallbacks(&mut causes);
        world.compare_denials().await;
    }
    let recorded = RECORDED.get();
    eprintln!("{reached:?}, {recorded} records; fallbacks {causes:?}");
    assert!(reached.moves > 0 && reached.losses > 0 && recorded > 0);
}
