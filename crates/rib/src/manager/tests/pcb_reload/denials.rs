//! Every client keeps its own record of the paths its policy denies, written
//! in pages after the turn that moves it.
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
    /// Records written or removed by the turn that moved the clients and by
    /// each page after it.
    steps: Vec<usize>,
    /// Visits of the turn that moved the clients.
    commit: usize,
    per_client: usize,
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

/// Move `clients` to or from a policy that denies the paths `deny` selects,
/// all of them at once. Transparent clients take a small table, which the
/// command builds in its own turn.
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
        let record = |peer| manager.policy_filtered_routes.get(peer);
        let count = |peer| {
            record(peer).map_or(0, |rows| {
                rows.values().map(|paths| paths.iter().count()).sum()
            })
        };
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
    let mut commit = checkpoint_count() - start;
    assert_eq!(manager.first_group_build.is_some(), profile.control);
    while manager.first_group_build.is_some() {
        assert_eq!(written(manager), before);
        let start = checkpoint_count();
        manager.advance_first_group_build();
        commit = checkpoint_count() - start;
    }
    assert_eq!(response.try_recv().unwrap().unwrap(), []);
    assert!(manager.dirty_peers.is_empty());
    assert_paced_fallbacks_where(&manager.metrics, |job| job == "authoritative_cohort", &[]);
    let mut steps = Vec::new();
    loop {
        let after = written(manager);
        steps.push(changed(&before, &after));
        before = after;
        if !manager.advance_denial_records() {
            break;
        }
    }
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
        commit,
        per_client: (0..rows)
            .map(|i| (1..=sources).filter(|&s| deny(i, s)).count())
            .sum(),
    }
}

/// However many paths the policy denies and however many clients share the
/// move, no turn writes more than a page of records.
#[test]
fn denied_paths_are_recorded_in_pages() {
    let most: fn(u16, u8) -> bool = |_, s| s > 2;
    let few = |i: u16, s: u8| (u32::from(i) * 31 + u32::from(s) * 17) % 100 < 3;
    for profile in [PER_CLIENT_BEST, TRANSPARENT] {
        for deny in [most, few] {
            for on in [true, false] {
                let [eight, all] = [8, 32].map(|clients| {
                    let work = reload(profile, clients, 1024, 8, deny, on);
                    let total = work.per_client * usize::from(clients);
                    let longest = *work.steps.iter().max().unwrap();
                    eprintln!(
                        "{profile:?} on={on} clients={clients} per client={} pages={} \
                         longest={longest} commit={}",
                        work.per_client,
                        work.steps.len(),
                        work.commit
                    );
                    assert_eq!(work.steps.iter().sum::<usize>(), total);
                    assert!(longest <= 1024, "{longest}");
                    // A page leaves less room unused than one route needs.
                    assert!(work.steps.len() <= total / 1000 + 2);
                    work.commit
                });
                assert!(all <= eight + eight / 10, "{eight} {all}");
            }
        }
    }
}

/// A route with more denied paths than a page has room for is written whole,
/// in a page of its own.
#[test]
fn a_route_with_more_denied_paths_than_a_page_is_recorded_whole() {
    let old = community_chain(OLD);
    let mut exchange = installed(TRANSPARENT, 2, 16, 8, |_, s| s > 2, &old);
    let members = exchange.members.clone();
    let manager = &mut exchange.manager;
    crate::loc_rib::TEST_PAGE_ROWS.set(4);
    let policy = denying(NEW, |entry| entry.match_local_pref_ge = Some(DENIED));
    let (reply, mut response) = oneshot::channel();
    manager.handle_update(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
        replacements: batch_replacements(&members, &policy),
        reply,
    });
    assert_eq!(response.try_recv().unwrap().unwrap(), []);
    // The turn that moved the clients wrote the first route.
    for page in 1..=32 {
        let written = members.iter().map(|&peer| records(manager, peer).len());
        assert_eq!(written.sum::<usize>(), 6 * page);
        assert_eq!(manager.advance_denial_records(), page < 32);
    }
}

/// A client that still owes a resync moves with the others. Its resync writes
/// its record, and no page does.
#[test]
fn a_lagging_client_records_its_denied_paths_with_its_resync() {
    let old = community_chain(OLD);
    let mut exchange = installed(TRANSPARENT, 3, 1024, 8, |_, s| s > 2, &old);
    let members = exchange.members.clone();
    let manager = &mut exchange.manager;
    manager.mark_outbound_dirty(members[1]);
    let policy = denying(NEW, |entry| entry.match_local_pref_ge = Some(DENIED));
    let (reply, mut response) = oneshot::channel();
    manager.handle_update(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
        replacements: batch_replacements(&members, &policy),
        reply,
    });
    assert_eq!(response.try_recv().unwrap().unwrap(), []);
    assert!(!manager.denial_record_pending(members[1]));
    assert!(manager.denial_record_pending(members[2]));
    assert_eq!(records(manager, members[1]).len(), 6 * 1024);
    while manager.advance_denial_records() {}
    assert!(manager.dirty_peers.is_empty());
    for &member in &members {
        assert_eq!(records(manager, member), records(manager, members[0]));
    }
    exchange.read();
    assert!(exchange.wire.iter().all(|wire| wire == &exchange.wire[0]));
    assert_eq!(exchange.wire[0].len(), 1024);
}

/// Clients that finished their first tables during the build may move only
/// along with one that was there before. Listed first, they never take the
/// place of such a client: denied paths no longer limit who moves, and the
/// limit on private corrections, here the need of one client, serves the
/// clients that were there first.
#[test]
fn new_clients_listed_first_leave_the_older_ones_their_place() {
    for corrections in [false, true] {
        let mut exchange = Exchange::with_clients(&community_chain(OLD), &[], PER_CLIENT_BEST);
        for n in [3, 4, 6] {
            join(&mut exchange, n);
        }
        if corrections {
            // Everybody needs the losing path of every route.
            for (n, tags) in [(1, vec![]), (2, vec![RS])] {
                register_test_peer(&mut exchange.manager, source(n), 0);
                let routes = (0..1024).map(|i| {
                    let addr = Ipv4Addr::new(203, 0, 113, n);
                    let mut route = make_route_with_lp(prefix(i), addr, 100 + u32::from(n));
                    AttrSet::edit(&mut route.attributes, |attrs| {
                        attrs.push(PathAttribute::Communities(tags.clone()));
                    });
                    route
                });
                let update = test_routes_received(source(n), routes.collect());
                exchange.manager.handle_update(update);
                drain_route_chunks(&mut exchange.manager);
            }
            exchange.read();
        } else {
            announce(&mut exchange, 1024, 8, |_, s| s > 2);
        }
        let older = exchange.members.clone();
        crate::loc_rib::TEST_PAGE_ROWS.set(128);
        exchange.manager.initial_member_replays.min_routes = Some(1);
        exchange.manager.first_group_build_min_routes = 1;
        for n in 1..=2 {
            join(&mut exchange, n);
        }
        let joiners = exchange.members[3..].to_vec();
        let members = [&joiners[..], &older[..]].concat();
        let policy = denying(NEW, |entry| entry.match_local_pref_ge = Some(DENIED));
        let (reply, mut response) = oneshot::channel();
        let manager = &mut exchange.manager;
        manager.handle_update(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
            replacements: batch_replacements(&members, &policy),
            reply,
        });
        assert!(manager.accepted_reload_build());
        assert!(joiners.iter().all(|&peer| manager.reload_joining(peer)));
        while joiners
            .iter()
            .any(|&peer| manager.is_initial_member_replay(peer))
        {
            manager.wake_initial_member_replay();
            manager.service_initial_member_replay();
            for (feed, wire) in exchange.feeds.iter_mut().zip(&mut exchange.wire) {
                read_feed(feed, wire);
            }
        }
        crate::loc_rib::TEST_PAGE_ROWS.set(1024);
        while manager.first_group_build.is_some() {
            manager.advance_first_group_build();
        }
        let pending = response.try_recv().unwrap().unwrap();
        let moved: Vec<_> = members
            .iter()
            .filter(|peer| !pending.contains(peer))
            .collect();
        let expected: &[(&str, &str, f64)] = if corrections {
            assert_eq!(moved, [&older[0]]);
            &[("authoritative_cohort", "rs_control_member", 4.0)]
        } else {
            assert_eq!(moved, members.iter().collect::<Vec<_>>());
            &[]
        };
        let cohort = |job: &str| job == "authoritative_cohort";
        assert_paced_fallbacks_where(&manager.metrics, cohort, expected);
        while manager.optional_destination_retirement_active() {
            manager.advance_optional_destination_retirement();
        }
        finish_paced_replacements(manager, pending, &policy);
        while manager.advance_denial_records() {}
        assert!(manager.dirty_peers.is_empty());
        let denied = if corrections { 0 } else { 6 * 1024 };
        for &member in &members {
            assert_eq!(records(manager, member).len(), denied);
        }
        exchange.read();
        assert_eq!(exchange.wire[0].len(), 1024);
        assert!(exchange.wire.iter().all(|wire| wire == &exchange.wire[0]));
    }
}

/// Add client `n`. Without a policy, it gets a first table in pages.
fn join(exchange: &mut Exchange, n: u8) {
    let ([control, mut up], feed) = client_up(n, 0, &community_chain(OLD), PER_CLIENT_BEST);
    let RibUpdate::PeerUp {
        peer,
        export_policy,
        ..
    } = &mut up
    else {
        unreachable!()
    };
    *export_policy = None;
    exchange.members.push(*peer);
    exchange.feeds.push(feed);
    exchange.wire.push(Wire::new());
    exchange.manager.handle_update(control);
    exchange.manager.handle_update(up);
}
