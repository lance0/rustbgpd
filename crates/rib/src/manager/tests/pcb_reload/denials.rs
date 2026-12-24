//! Every client keeps its own record of the paths its policy denies, written
//! in the turn that moves it.
use super::*;
use crate::manager::slice_timing::checkpoint_count;

/// Paths of this preference are denied by one policy and not by the other.
const DENIED: u32 = 1000;

fn source(s: u8) -> PeerId {
    peer_v4(Ipv4Addr::new(203, 0, 113, s))
}

fn records(manager: &RibManager, peer: PeerId) -> HashSet<(PeerId, Prefix)> {
    let keys = retained_policy_rejection_keys(manager, peer);
    keys.iter()
        .map(|key| (key.source_peer, key.prefix))
        .collect()
}

/// Clients that no control community addresses.
const TRANSPARENT: Profile = Profile {
    per_client_best: true,
    control: false,
};

struct Reload {
    /// Records written or removed by the shared move and by each client's own
    /// step after it.
    steps: Vec<usize>,
    visits: usize,
    per_client: usize,
    handed_back: usize,
}

/// `clients` under `old`, with a path of every source for every route.
fn installed(
    profile: Profile,
    clients: u8,
    rows: u16,
    sources: u8,
    deny: fn(u16, u8) -> bool,
    old: &PolicyChain,
) -> Exchange {
    let ids: Vec<u8> = (1..=clients).collect();
    let mut exchange = Exchange::with_clients(old, &ids, profile);
    announce(&mut exchange, rows, sources, deny);
    exchange
}

fn announce(exchange: &mut Exchange, rows: u16, sources: u8, deny: fn(u16, u8) -> bool) {
    for s in 1..=sources {
        register_test_peer(&mut exchange.manager, source(s), 0);
        let routes = (0..rows).map(|i| {
            let pref = u32::from(s) + if deny(i, s) { DENIED } else { 100 };
            make_route_with_lp(prefix(i), Ipv4Addr::new(203, 0, 113, s), pref)
        });
        let update = test_routes_received(source(s), routes.collect());
        exchange.manager.handle_update(update);
        drain_route_chunks(&mut exchange.manager);
        exchange.read();
    }
}

fn changed(before: &[usize], after: &[usize]) -> usize {
    let each = before.iter().zip(after);
    each.map(|(before, after)| before.abs_diff(*after)).sum()
}

/// Move `clients` to or from a policy that denies the paths `deny` selects
/// and compare each of them with the first, which always shares. Transparent
/// clients take a small table, which the command builds in its own turn.
fn reload(
    profile: Profile,
    clients: u8,
    rows: u16,
    sources: u8,
    deny: fn(u16, u8) -> bool,
    on: bool,
) -> Reload {
    let (plain, denying) = (
        community_chain(OLD),
        denying(NEW, |entry| entry.match_local_pref_ge = Some(DENIED)),
    );
    let (old, new) = if on {
        (plain, denying)
    } else {
        (denying, plain)
    };
    let mut exchange = installed(profile, clients, rows, sources, deny, &old);
    let members = exchange.members.clone();
    let counters = |manager: &RibManager| -> Vec<_> {
        let count = |peer| manager.export_policy_counters[peer].snapshot();
        members.iter().map(count).collect()
    };
    let written = |manager: &RibManager| -> Vec<usize> {
        let count = |&peer| records(manager, peer).len();
        members.iter().map(count).collect()
    };
    let (counted, mut before) = (counters(&exchange.manager), written(&exchange.manager));
    let manager = &mut exchange.manager;
    if profile.control {
        manager.first_group_build_min_routes = 1;
    }
    let (reply, mut response) = oneshot::channel();
    let start = checkpoint_count();
    manager.handle_update(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
        replacements: batch_replacements(&members, &new),
        reply,
    });
    let mut visits = checkpoint_count() - start;
    assert_eq!(manager.first_group_build.is_some(), profile.control);
    while manager.first_group_build.is_some() {
        assert_eq!(written(manager), before);
        let start = checkpoint_count();
        manager.advance_first_group_build();
        visits = checkpoint_count() - start;
    }
    let mut pending = response.try_recv().unwrap().unwrap();
    let handed_back = pending.len();
    assert_eq!(pending, members[members.len() - handed_back..]);
    let mut steps = Vec::new();
    loop {
        let after = written(manager);
        steps.push(changed(&before, &after));
        before = after;
        while manager.optional_destination_retirement_active() {
            manager.advance_optional_destination_retirement();
        }
        if pending.is_empty() {
            break;
        }
        let replacements = batch_replacements(&pending, &new);
        let outcome = manager.apply_paced_export_policies(replacements, None, false);
        pending = outcome.unwrap().pending;
    }
    assert!(manager.dirty_peers.is_empty());
    let handed: &[_] = &[(
        "authoritative_cohort",
        "ineligible_shape",
        f64::from(u32::try_from(handed_back).unwrap()),
    )];
    assert_paced_fallbacks_where(
        &manager.metrics,
        |job| job == "authoritative_cohort",
        if handed_back == 0 { &[] } else { handed },
    );
    let expected: HashSet<_> = (0..rows)
        .flat_map(|i| (1..=sources).map(move |s| (i, s)))
        .filter(|&(i, s)| deny(i, s) && on)
        .map(|(i, s)| (source(s), Prefix::V4(prefix(i))))
        .collect();
    let counts: Vec<_> = counters(manager)
        .iter()
        .zip(&counted)
        .map(|(now, before)| {
            (
                now.export_policy_routes_permitted - before.export_policy_routes_permitted,
                now.export_policy_routes_denied - before.export_policy_routes_denied,
            )
        })
        .collect();
    for (ix, &member) in members.iter().enumerate() {
        assert_eq!(records(manager, member), expected, "client {ix}");
        assert_eq!(counts[ix], counts[0], "client {ix}");
    }
    exchange.read();
    for (ix, wire) in exchange.wire.iter().enumerate() {
        assert_eq!(wire.len(), usize::from(rows), "client {ix}");
        assert_eq!(wire, &exchange.wire[0], "client {ix}");
    }
    Reload {
        steps,
        visits,
        per_client: (0..rows)
            .map(|i| (1..=sources).filter(|&s| deny(i, s)).count())
            .sum(),
        handed_back,
    }
}

/// With more denied paths than routes, one turn writes one client's records
/// however many clients move, and the others take a step each. Forgetting
/// records is cheap, so a policy that stops denying moves everybody at once.
#[test]
fn a_step_writes_the_denied_paths_of_one_client() {
    // Each client's 6 * ROWS denied paths must be more than the routes and
    // more than a page, or no client is handed back.
    const ROWS: u16 = 192;
    const { assert!(6 * ROWS as usize > crate::loc_rib::REGISTRATION_PAGE_SIZE) };
    for profile in [PER_CLIENT_BEST, TRANSPARENT] {
        let [few, many] = [8, 32].map(|clients| {
            let work = reload(profile, clients, ROWS, 8, |_, s| s > 2, true);
            eprintln!(
                "{profile:?} clients={clients} steps={:?} {}",
                work.steps, work.visits
            );
            assert_eq!(work.per_client, 6 * usize::from(ROWS));
            assert_eq!(work.steps, vec![work.per_client; usize::from(clients)]);
            let forget = reload(profile, clients, ROWS, 8, |_, s| s > 2, false);
            eprintln!(
                "clients={clients} forget={:?} {}",
                forget.steps, forget.visits
            );
            assert_eq!(forget.steps, [work.per_client * usize::from(clients)]);
            work.visits
        });
        assert!(many <= few + few / 10, "{few} {many}");
    }
}

/// A few percent of denied paths hand no client back, however many share.
#[test]
fn a_few_denied_paths_leave_every_client_sharing() {
    for (profile, clients) in [PER_CLIENT_BEST, TRANSPARENT]
        .into_iter()
        .flat_map(|profile| [8, 128].map(|clients| (profile, clients)))
    {
        for on in [true, false] {
            let few = |i: u16, s: u8| (u32::from(i) * 31 + u32::from(s) * 17) % 100 < 3;
            let work = reload(profile, clients, 2048, 8, few, on);
            eprintln!(
                "{profile:?} on={on} clients={clients} per client={} handed back={} visits={}",
                work.per_client, work.handed_back, work.visits
            );
            assert_eq!(work.handed_back, 0);
        }
    }
}

/// The first client's records count too. Its 1,536 leave no room for as many
/// under the 2,048 rows of both tables.
#[test]
fn the_first_client_uses_up_the_limit() {
    let deny = |i: u16, s: u8| s == 3 || (s == 4 && i.is_multiple_of(2));
    for profile in [PER_CLIENT_BEST, TRANSPARENT] {
        let work = reload(profile, 2, 1024, 4, deny, true);
        assert_eq!(work.steps, [1536, 1536], "{profile:?}");
    }
}

/// A client that finished its first table during the build may not be the
/// only one to move. Listed first, it must leave the room to a client that
/// was there before, or nobody would use the new table.
#[test]
fn a_new_client_does_not_take_the_only_place() {
    let mut exchange = Exchange::with_clients(&community_chain(OLD), &[], PER_CLIENT_BEST);
    let join = |exchange: &mut Exchange, n: u8| {
        let ([control, mut up], feed) = client_up(n, 0, &community_chain(OLD), PER_CLIENT_BEST);
        let RibUpdate::PeerUp {
            peer,
            export_policy,
            ..
        } = &mut up
        else {
            unreachable!()
        };
        // Without a policy, a joining client gets its table in pages.
        *export_policy = None;
        exchange.members.push(*peer);
        exchange.feeds.push(feed);
        exchange.wire.push(Wire::new());
        exchange.manager.handle_update(control);
        exchange.manager.handle_update(up);
    };
    for n in 2..=4 {
        join(&mut exchange, n);
    }
    announce(&mut exchange, 1024, 8, |_, s| s > 2);
    crate::loc_rib::TEST_PAGE_ROWS.set(128);
    exchange.manager.initial_member_replays.min_routes = Some(1);
    exchange.manager.first_group_build_min_routes = 1;
    join(&mut exchange, 1);
    let joiner = exchange.members.pop().unwrap();
    assert!(exchange.manager.is_initial_member_replay(joiner));
    let ready = exchange.members.clone();
    let policy = denying(NEW, |entry| entry.match_local_pref_ge = Some(DENIED));
    let (reply, mut response) = oneshot::channel();
    let members = [&[joiner], &ready[..]].concat();
    exchange
        .manager
        .handle_update(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
            replacements: batch_replacements(&members, &policy),
            reply,
        });
    let manager = &mut exchange.manager;
    assert!(manager.accepted_reload_build() && manager.reload_joining(joiner));
    let mut full = Wire::new();
    while manager.is_initial_member_replay(joiner) {
        manager.wake_initial_member_replay();
        manager.service_initial_member_replay();
        read_feed(exchange.feeds.last_mut().unwrap(), &mut full);
    }
    assert_eq!(full.len(), 1024);
    exchange.wire[3] = full;
    while manager.first_group_build.is_some() {
        manager.advance_first_group_build();
    }
    let pending = response.try_recv().unwrap().unwrap();
    let handed_back = [joiner, ready[1], ready[2]];
    assert_eq!(
        HashSet::from_iter(pending.clone()),
        HashSet::from(handed_back)
    );
    assert_paced_fallbacks_where(
        &manager.metrics,
        |job| job == "authoritative_cohort",
        &[("authoritative_cohort", "ineligible_shape", 3.0)],
    );
    while manager.optional_destination_retirement_active() {
        manager.advance_optional_destination_retirement();
    }
    finish_paced_replacements(manager, pending, &policy);
    assert!(manager.dirty_peers.is_empty());
    for &member in &members {
        assert_eq!(records(manager, member).len(), 6 * 1024);
    }
    exchange.read();
    assert_eq!(exchange.wire[0].len(), 1024);
    assert!(exchange.wire.iter().all(|wire| wire == &exchange.wire[0]));
}

/// A client that still owes a resync moves and resyncs in the shared turn of
/// a small table. Its records count like any other client's, so with many of
/// them it stays under the old policy until its own step.
#[test]
fn many_denied_paths_hand_a_lagging_client_back() {
    for (sources, moved) in [(1..=8, 1), (1..=2, 3)] {
        let old = community_chain(OLD);
        let mut exchange = installed(TRANSPARENT, 3, 1024, 8, |_, s| s > 2, &old);
        let members = exchange.members.clone();
        let manager = &mut exchange.manager;
        manager.mark_outbound_dirty(members[1]);
        let policy = denying(NEW, |entry| entry.match_local_pref_ge = Some(DENIED));
        for s in (1..=8).filter(|s| !sources.contains(s)) {
            let mut gone = test_routes_received(source(s), vec![]);
            let RibUpdate::RoutesReceived { withdrawn, .. } = &mut gone else {
                unreachable!()
            };
            withdrawn.extend((0..1024).map(|i| (Prefix::V4(prefix(i)), 0)));
            manager.handle_update(gone);
            drain_route_chunks(manager);
        }
        let (reply, mut response) = oneshot::channel();
        manager.handle_update(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
            replacements: batch_replacements(&members, &policy),
            reply,
        });
        let pending = response.try_recv().unwrap().unwrap();
        assert_eq!(members.len() - pending.len(), moved);
        assert_eq!(pending.contains(&members[1]), moved == 1);
        finish_paced_replacements(manager, pending, &policy);
        assert!(manager.dirty_peers.is_empty());
        let expected = records(manager, members[0]);
        assert_eq!(expected.len(), if moved == 1 { 6 * 1024 } else { 0 });
        for &member in &members {
            assert_eq!(records(manager, member), expected);
        }
        exchange.read();
        assert!(exchange.wire.iter().all(|wire| wire == &exchange.wire[0]));
        assert_eq!(exchange.wire[0].len(), 1024);
    }
}
