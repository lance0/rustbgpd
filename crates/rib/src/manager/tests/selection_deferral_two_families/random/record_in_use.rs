//! Policy moves after the release of a hold's routes, while its End-of-RIB
//! still waits for the refresh of a neighbor. The clients' records of sent
//! routes are in use until then, and no shared move may leave them wrong.

use super::*;

#[derive(Clone, Copy, Debug, PartialEq)]
enum How {
    Prepared,
    Batch,
    Paced,
    Single,
}

/// Permits every route, or denies those of `10.0.0.0/13` and `2001:db8::/45`.
fn chain(tag: u32, deny: bool) -> PolicyChain {
    let mut chain = community_chain(tag);
    if deny {
        let entries = &mut chain.policies[0].policy.entries;
        for (prefix, le) in [
            (
                Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 13)),
                32,
            ),
            (
                Prefix::V6(Ipv6Prefix::new(
                    Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0),
                    45,
                )),
                128,
            ),
        ] {
            let mut entry = entries.last().unwrap().clone();
            entry.action = rustbgpd_policy::PolicyAction::Deny;
            entry.prefix = Some(prefix);
            entry.le = Some(le);
            entries.insert(0, entry);
        }
    }
    chain
}

async fn poll(world: &mut World, turns: usize) {
    for _ in 0..turns {
        world.poll().await;
    }
}

async fn client_joins(world: &mut World, n: u8, families: &[Family], policy: PolicyChain) {
    world.clock += 1;
    world.sessions += 1;
    let (out, rx) = mpsc::channel(64);
    let mut client = Client::new(n, world.sessions, rx, families);
    client.policy = Some(policy.clone());
    client.joined = world.clock;
    world.session_up(n, families, false);
    world.settle_holds();
    for (slot, hold) in world.holds.iter().enumerate() {
        client.quiet_rows[slot] = hold.holds_rows();
        client.quiet_marker[slot] = hold.holds_marker();
        client.waited[slot] = hold.holds_marker();
    }
    world.clients.push(client);
    let session = world.sessions;
    for message in registration(n, session, out, world.shape, families, Some(policy), true) {
        world.send(message).await;
    }
    poll(world, 20).await;
}

/// The moves of a reload that no shared one took.
async fn finish_moves(
    world: &mut World,
    replacements: &[PeerExportPolicyReplacement],
    mut left: Vec<PeerId>,
) {
    while !left.is_empty() {
        let (reply, response) = oneshot::channel();
        let rest = replacements.iter().filter(|r| left.contains(&r.peer));
        world
            .send(RibUpdate::ApplyPacedExportPolicies {
                replacements: rest.cloned().collect(),
                cost: None,
                reply,
            })
            .await;
        left = world.answer(response).await.unwrap().pending;
    }
}

/// Give both clients `policy`. Whether one shared move took them all.
async fn change_policy(world: &mut World, policy: &PolicyChain, how: How) -> bool {
    world.clock += 1;
    let mut replacements = Vec::new();
    for client in &mut world.clients {
        client.policy = Some(policy.clone());
        client.changed = true;
        replacements.push(PeerExportPolicyReplacement {
            peer: id(client.n),
            export_policy: Some(policy.clone()),
            original_registration: None,
        });
    }
    let mut left: Vec<_> = replacements.iter().map(|r| r.peer).collect();
    if how == How::Single {
        for replacement in replacements {
            let (reply, response) = oneshot::channel();
            world
                .send(RibUpdate::ReplacePeerExportPolicy {
                    peer: replacement.peer,
                    expected_registration: None,
                    export_policy: replacement.export_policy,
                    reply,
                })
                .await;
            world.answer(response).await.unwrap();
        }
        return false;
    }
    if how == How::Prepared {
        let (reply, response) = oneshot::channel();
        world
            .send(RibUpdate::ReplacePeerExportPolicies {
                preparation: None,
                replacements: replacements.clone(),
                reply,
            })
            .await;
        if let ExportPolicyCohortOutcome::Committed = world.answer(response).await.unwrap() {
            left.clear();
        }
    }
    if how != How::Paced && !left.is_empty() {
        let (reply, response) = oneshot::channel();
        world
            .send(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
                replacements: replacements.clone(),
                reply,
            })
            .await;
        left = world.answer(response).await.unwrap();
    }
    let shared = left.is_empty();
    finish_moves(world, &replacements, left).await;
    shared
}

/// A policy that allows more routes, or fewer, reaches two clients between the
/// release of the routes and of End-of-RIB. Then the first one, which is their
/// source, withdraws some routes and sends others. `known`: the second one had
/// its End-of-RIB before the hold too. Whether a record was refused for lack of room, and the move shared.
async fn change_before_the_marker(
    how: How,
    kind: Kind,
    known: bool,
    allow: bool,
    room: Option<usize>,
) -> (bool, bool) {
    let mut world = World::new(4, room, false);
    world.shape.kinds = [kind; 3];
    world.context = format!("{how:?} {kind:?} known {known} allow {allow} room {room:?}");
    let old = chain(0x0002_0002, allow);
    client_joins(&mut world, 5, &BOTH, old.clone()).await;
    world.announce(5, 60).await;
    if known {
        client_joins(&mut world, 6, &BOTH, old.clone()).await;
        assert!(world.clients.iter().all(|client| client.ends.len() == 2));
    }
    world.join(7).await;
    assert!(world.holds[0].holds_rows(), "{}", world.context);
    if !known {
        client_joins(&mut world, 6, &BOTH, old).await;
    }
    world.failback(7).await;
    for family in BOTH {
        world.end_of_rib(7, family).await;
    }
    poll(&mut world, 200).await;
    for hold in &world.holds {
        assert!(
            !hold.holds_rows() && hold.holds_marker(),
            "{}",
            world.context
        );
    }
    let shared = change_policy(&mut world, &chain(0x0002_0003, !allow), how).await;
    poll(&mut world, 50).await;
    for _ in 0..2 {
        world.withdraw(5, 30).await;
        world.announce(5, 10).await;
    }
    world.finish().await;
    world.compare();
    assert_eq!(world.seen.tables, 2);
    let refused = world.metrics.registry().gather().iter().any(|family| {
        family.name() == "bgp_update_group_recovery_fallback_total"
            && (family.get_metric().iter()).any(|metric| metric.get_counter().get_value() > 0.0)
    });
    (refused, shared)
}

/// One restart as the daemon can have it: End-of-RIB goes out to a few clients
/// per turn. `count` clients that nobody waits for connect before the awaited
/// neighbor, which starts the hold, or after it. `turns` actor turns after the
/// last End-of-RIB that the hold waits for, a policy that allows more routes
/// reaches all of them, and their source then withdraws some. Whether one
/// shared move took them all.
async fn change_between_the_markers(how: How, count: u8, known: bool, turns: usize) -> bool {
    let mut world = World::new(4, None, false);
    world.shape.kinds = [Kind::Plain; 3];
    world.context = format!("{how:?}, {count} clients, known {known}, {turns} turns");
    let families = &BOTH[..1];
    let old = chain(0x0002_0002, true);
    client_joins(&mut world, 5, families, old.clone()).await;
    world.announce(5, 60).await;
    if !known {
        client_joins(&mut world, 2, families, old.clone()).await;
    }
    for n in 10..10 + count {
        client_joins(&mut world, n, families, old.clone()).await;
    }
    if known {
        poll(&mut world, 100).await;
        assert!(world.clients.iter().all(|client| client.ends.len() == 1));
        client_joins(&mut world, 2, families, old).await;
    }
    assert!(world.holds[0].holds_rows(), "{}", world.context);
    world.end_of_rib(5, V4).await;
    world.end_of_rib(2, V4).await;
    poll(&mut world, turns).await;
    let shared = change_policy(&mut world, &chain(0x0002_0003, false), how).await;
    world.withdraw(5, 30).await;
    world.finish().await;
    world.compare();
    shared
}

/// While End-of-RIB goes out each client moves by itself, and later together.
async fn moves_between_the_markers(how: How, known: bool) {
    for (turns, together) in [(8, false), (16, false), (200, true)] {
        let shared = change_between_the_markers(how, 100, known, turns).await;
        assert_eq!(shared, together, "{how:?} after {turns} turns");
    }
}

#[tokio::test(start_paused = true)]
async fn a_prepared_policy_move_between_the_markers_keeps_the_records() {
    moves_between_the_markers(How::Prepared, true).await;
}

#[tokio::test(start_paused = true)]
async fn a_shared_policy_move_between_the_markers_keeps_the_records() {
    moves_between_the_markers(How::Batch, false).await;
}

#[tokio::test(start_paused = true)]
async fn a_policy_move_before_the_marker_keeps_the_records_of_sent_routes() {
    for how in [How::Prepared, How::Batch, How::Paced, How::Single] {
        for kind in [Kind::Plain, Kind::PerClientBest] {
            for known in [false, true] {
                for allow in [false, true] {
                    let (refused, shared) =
                        change_before_the_marker(how, kind, known, allow, None).await;
                    assert!(!refused && !shared);
                }
            }
        }
    }
}

// A record that has no room for the new routes goes, and never stays wrong.
#[tokio::test(start_paused = true)]
async fn a_policy_move_before_the_marker_drops_a_record_without_room() {
    let mut refused = BTreeSet::new();
    for room in (0..6_000).step_by(250) {
        for known in [false, true] {
            if change_before_the_marker(How::Batch, Kind::Plain, known, true, Some(room))
                .await
                .0
            {
                refused.insert(room);
            }
        }
    }
    assert!(
        refused.contains(&0) && !refused.contains(&5_750),
        "{refused:?}"
    );
}

impl World {
    /// With one family held and every client reading, wait until nothing moves
    /// and compare the tables of the other family. How many it compared.
    /// `records`: a client may have a record. A policy change in a hold needs
    /// it afterward, so if it is full, even the released family waits. Without
    /// one, no table is built again once nothing moves. A client with a maximum
    /// has as many of its routes as that allows.
    async fn compare_released(&mut self, records: bool) -> usize {
        for client in &mut self.clients {
            client.parked = false;
        }
        let messages = |world: &Self| -> usize {
            let clients = world.clients.iter();
            clients.map(|client| client.messages).sum()
        };
        let (mut quiet, mut built) = (0, 0);
        for _ in 0..20_000 {
            let [v4, v6] = [0, 1].map(|slot| self.holds[slot].holds_rows());
            if v4 == v6 {
                return 0;
            }
            // First tables can take longer to build, and nothing goes out then.
            let family = BOTH[usize::from(v4)];
            let ended = |client: &Client| {
                !client.families.contains(&family) || client.ends.contains(&family)
            };
            if quiet > 1_000 || (quiet > 200 && self.clients.iter().all(ended)) {
                break;
            }
            let before = messages(self);
            self.poll().await;
            self.advance(Duration::from_millis(20)).await;
            quiet = if before == messages(self) {
                quiet + 1
            } else {
                0
            };
            if quiet <= 100 {
                built = self.resync_rows;
            }
        }
        assert!(quiet > 200, "{}: never quiet", self.context);
        let again = self.resync_rows - built;
        assert!(
            records || again == 0,
            "{}: {again} rows read again",
            self.context
        );
        let released = usize::from(self.holds[0].holds_rows());
        if self.refreshing.keys().any(|key| key.1 == released) {
            return 0;
        }
        let clients: Vec<_> = self
            .clients
            .iter()
            .map(|client| (client.n, client.families.clone(), client.policy.clone()))
            .collect();
        let expected = reference(&self.input, self.shape, &clients);
        let mut compared = 0;
        for (client, mut expected) in self.clients.iter().zip(expected) {
            if records && client.changed {
                continue;
            }
            compared += 1;
            let mut got = client.table();
            got.retain(|prefix, _| slot_of(prefix) == released);
            expected.retain(|prefix, _| slot_of(prefix) == released);
            let limit = self.limits.get(&client.n).and_then(|both| both[released]);
            if let Some(most) = limit {
                let most = expected.len().min(most as usize);
                assert_eq!(got.len(), most, "{}: client {}", self.context, client.n);
                expected.retain(|prefix, _| got.contains_key(prefix));
            }
            let keys = expected.keys().chain(got.keys());
            let wrong: BTreeMap<_, _> = keys
                .filter(|key| got.get(key) != expected.get(key))
                .map(|key| (key, (got.get(key), expected.get(key))))
                .collect();
            assert!(
                wrong.is_empty(),
                "{}: step {}: client {}, whose other family is held: got, expected {wrong:?}",
                self.context,
                self.clock,
                client.n,
            );
        }
        compared
    }
}

/// A client whose record of sent routes has no room follows a released family
/// while the other one is held, whatever came before: joins, policy moves,
/// full writers, refreshes, and a release that is taken back. In the first four
/// named histories the RIB once held back the whole resync of such a client. In
/// the last one, a first table takes long to build.
#[tokio::test(start_paused = true)]
async fn random_released_families_follow_beside_a_hold_without_record_room() {
    let first = setting("HOLD_FIRST", 0);
    let (mut compared, mut restarted) = (0, 0);
    let named = [44, 164, 192, 242, 675];
    let seeds = first..first + setting("HOLD_SEEDS", 30);
    let named = named.map(|seed| (seed, false)).into_iter();
    for (seed, limits) in named.chain(seeds.map(|seed| (seed, seed % 8 > 3))) {
        let room = [0, 400, 1_500, 4_000][usize::try_from(seed % 4).unwrap()];
        let mut world = World::shaped(seed, Some(room), |shape, pick| {
            shape.limits = limits;
            shape.deny = pick(2) == 0;
        });
        world.start().await;
        for step in 0..160 {
            world.step().await;
            let n = u8::try_from(step / 20 % 7).unwrap() + 1;
            if seed % 8 == 0
                && step % 10 == 3
                && let Some(session_id) = world.session(n)
            {
                // A client leaves its group as slow, and comes back.
                let slow = step % 20 == 3;
                let peer = id(n);
                world
                    .send(RibUpdate::PeerSlowState {
                        peer,
                        session_id,
                        slow,
                    })
                    .await;
            }
            if step % 8 == 7 {
                compared += world.compare_released(room > 0).await;
            }
        }
        world.finish().await;
        world.compare();
        restarted += world.seen.restarted_holds;
    }
    eprintln!("compared {compared} tables, {restarted} holds started again");
    assert!(compared > 0 && restarted > 0);
}
