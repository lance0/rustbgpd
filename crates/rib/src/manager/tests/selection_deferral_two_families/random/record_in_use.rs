//! Policy moves after the release of a hold's routes, while its End-of-RIB is
//! still going out to the clients. A client's record of sent routes is in use
//! until then, and no shared move may leave it wrong.

use super::*;

#[derive(Clone, Copy, Debug, PartialEq)]
enum How {
    Prepared,
    Batch,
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
    if !left.is_empty() {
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

/// One restart as the daemon can have it: End-of-RIB goes out to a few clients
/// per turn. `count` clients that nobody waits for connect before the awaited
/// neighbor, which starts the hold, or after it. `turns` actor turns after the
/// last End-of-RIB that the hold waits for, a policy that allows more routes
/// reaches all of them, and their source then withdraws some. Whether one
/// shared move took them all.
async fn change_between_the_markers(how: How, count: u8, known: bool, turns: usize) -> bool {
    let mut world = World::new(4, None);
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
