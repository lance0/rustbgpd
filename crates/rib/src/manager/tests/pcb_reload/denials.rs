//! Every client keeps its own record of the paths its policy denies, written
//! in pages after the turn that moves it.
use super::*;
use crate::manager::slice_timing::{checkpoint_count, group_work};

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

/// Move every client of `exchange` in pages. The records after the first page
/// stay owed. Returns the visits of the turn that moved the clients.
fn move_in_pages(exchange: &mut Exchange, policy: &PolicyChain) -> usize {
    let manager = &mut exchange.manager;
    manager.first_group_build_min_routes = 1;
    let (reply, mut response) = oneshot::channel();
    manager.handle_update(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
        replacements: batch_replacements(&exchange.members, policy),
        reply,
    });
    assert!(manager.first_group_build.is_some());
    let mut commit = 0;
    while manager.first_group_build.is_some() {
        let before = checkpoint_count();
        manager.advance_first_group_build();
        commit = checkpoint_count() - before;
    }
    assert_eq!(response.try_recv().unwrap().unwrap(), []);
    exchange.read();
    commit
}

/// The old policy denies every path. The new one accepts the best two of each
/// route and looks at no other until one of them goes. Denying the others is
/// then a new event, whether or not the client's record still has the old
/// one. The departure of a session replaces that many denials in pages of its
/// own.
#[test]
fn a_denial_after_the_reload_accepted_the_route_is_a_new_event() {
    const SOURCES: u8 = 150;
    const ROUTES: u16 = 2;
    for departure in [false, true] {
        for drain in [false, true] {
            let old = denying(OLD, |entry| entry.match_local_pref_ge = Some(1));
            let best: fn(u16, u8) -> bool = |_, s| s >= SOURCES - 1;
            let mut exchange = installed(PER_CLIENT_BEST, 3, ROUTES, SOURCES, best, &old);
            let client = exchange.members[2];
            let events = |manager: &RibManager| {
                let mut count = HashMap::new();
                for event in &manager.route_event_history {
                    if event.event_type == RouteEventType::PolicyFiltered
                        && event.target_peer == Some(client.addr())
                        && event.peer < Some(source(SOURCES - 1).addr())
                    {
                        *count.entry((event.peer, event.prefix)).or_insert(0) += 1;
                    }
                }
                assert_eq!(count.len(), usize::from(ROUTES) * usize::from(SOURCES - 2));
                count.into_values().collect::<HashSet<_>>()
            };
            assert_eq!(events(&exchange.manager), HashSet::from([1]));
            crate::loc_rib::TEST_PAGE_ROWS.set(16);
            let new = denying(NEW, |entry| entry.match_local_pref_le = Some(DENIED));
            move_in_pages(&mut exchange, &new);
            assert_eq!(exchange.wire[2].len(), usize::from(ROUTES));
            let manager = &mut exchange.manager;
            assert!(manager.denial_record_pending(client));
            if drain {
                while manager.advance_denial_records() {}
                assert_eq!(records(manager, client).len(), 0);
            }
            if departure {
                let session_id = manager.current_session_id(source(SOURCES)).unwrap();
                manager.handle_update(RibUpdate::PeerDown {
                    peer: source(SOURCES),
                    session_id,
                });
                while manager.source_departure.is_some() {
                    manager.advance_source_departure();
                }
            } else {
                let mut update = test_routes_received(source(SOURCES), vec![]);
                let RibUpdate::RoutesReceived { withdrawn, .. } = &mut update else {
                    unreachable!()
                };
                withdrawn.extend((0..ROUTES).map(|i| (Prefix::V4(prefix(i)), 0)));
                manager.handle_update(update);
                drain_route_chunks(manager);
            }
            while manager.advance_denial_records() {}
            let context = format!("departure={departure} drain={drain}");
            assert_eq!(events(manager), HashSet::from([2]), "{context}");
            for &member in &exchange.members {
                let denied = usize::from(ROUTES) * usize::from(SOURCES - 2);
                assert_eq!(records(&exchange.manager, member).len(), denied);
            }
            exchange.read();
            for wire in &exchange.wire {
                let second = source(SOURCES - 1);
                assert!(wire.values().all(|(peer, ..)| *peer == second));
                assert_eq!(wire.len(), usize::from(ROUTES), "{context}");
            }
            crate::loc_rib::TEST_PAGE_ROWS.set(1024);
        }
    }
}

fn entries() -> usize {
    let work = group_work();
    work.get("denial_record_entries").copied().unwrap_or(0)
}

/// Have one page of records before the message and before each of its chunks,
/// as the actor does. Returns how many pages there were.
fn send_between_pages(exchange: &mut Exchange, update: RibUpdate) -> usize {
    let manager = &mut exchange.manager;
    let page = |manager: &mut RibManager| {
        let before = entries();
        let more = manager.advance_denial_records();
        let read = entries() - before;
        assert!(read <= crate::loc_rib::registration_page_rows(), "{read}");
        usize::from(more)
    };
    let mut pages = page(manager);
    manager.handle_update(update);
    while !manager.pending_route_batches.is_empty() {
        pages += page(manager);
        manager.process_next_route_chunk();
    }
    exchange.read();
    pages
}

fn paths(rows: std::ops::Range<u16>, pref: u32) -> RibUpdate {
    let address = Ipv4Addr::new(203, 0, 113, 1);
    let routes = rows.map(|i| make_route_with_lp(prefix(i), address, pref));
    test_routes_received(source(1), routes.collect())
}

/// The list of denied routes is complete when the clients move. Input that
/// denies more, always ahead of the page, or that permits all of it, changes
/// neither the number of pages nor what one page reads.
#[test]
fn input_adds_no_page_of_records() {
    const ROUTES: u16 = 2048;
    const BATCH: u16 = 384;
    let single_best = Profile {
        per_client_best: false,
        control: true,
    };
    for (profile, clients) in [
        (PER_CLIENT_BEST, 8),
        (PER_CLIENT_BEST, 32),
        (single_best, 8),
    ] {
        for input in ["none", "ascending", "permitted"] {
            let context = format!("{profile:?} clients={clients} input={input}");
            let old = community_chain(OLD);
            let mut exchange = installed(profile, clients, ROUTES, 1, |_, _| true, &old);
            crate::loc_rib::TEST_PAGE_ROWS.set(256);
            let new = denying(NEW, |entry| entry.match_local_pref_ge = Some(DENIED));
            move_in_pages(&mut exchange, &new);
            // The move wrote the first page.
            let mut pages = 1;
            let mut denied = ROUTES;
            let mut at = 0;
            // One for each entry and one for each client, with nothing
            // denied or recorded any more. A path that is denied and
            // recorded counts twice.
            let most = (usize::from(ROUTES) * usize::from(clients)).div_ceil(255 / 2) + 1;
            while exchange.manager.denial_records_runnable() {
                let update = match input {
                    "ascending" => {
                        denied += BATCH;
                        paths(denied - BATCH..denied, DENIED)
                    }
                    "permitted" => {
                        at = (at + BATCH) % ROUTES;
                        paths(at..ROUTES.min(at + BATCH), 100)
                    }
                    _ => paths(0..0, DENIED),
                };
                pages += send_between_pages(&mut exchange, update);
                assert!(pages <= most, "{context}: {pages} of {most}");
            }
            if input == "ascending" {
                let recorded = records(&exchange.manager, exchange.members[0]).len();
                assert_eq!(recorded, usize::from(denied), "{context}");
            }
            for &member in &exchange.members {
                let first = records(&exchange.manager, exchange.members[0]);
                assert_eq!(records(&exchange.manager, member), first, "{context}");
            }
            crate::loc_rib::TEST_PAGE_ROWS.set(1024);
        }
    }
}

/// Neither the size of the table nor the number of denied routes counts for
/// the turn that moves the clients, if both policies deny the same.
#[test]
fn the_moving_turn_does_not_read_the_denied_routes() {
    let commit = [2048, 8192].map(|rows| {
        let deny = |tag| denying(tag, |entry| entry.match_local_pref_ge = Some(DENIED));
        let mut exchange = installed(PER_CLIENT_BEST, 3, rows, 1, |_, _| true, &deny(OLD));
        let commit = move_in_pages(&mut exchange, &deny(NEW));
        assert!(exchange.manager.denial_records_runnable());
        while exchange.manager.advance_denial_records() {}
        for &member in &exchange.members {
            assert_eq!(records(&exchange.manager, member).len(), usize::from(rows));
        }
        commit
    });
    assert!(commit[1] <= commit[0] + commit[0] / 10, "{commit:?}");
}

/// How the clients get their second new policy.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Second {
    Paged,
    /// In the turn that takes the command.
    AtOnce,
    /// Each client on its own.
    Alone,
}

/// The first reload permits every route. The second one denies one of them
/// again, before the clients' records show that it was permitted: a new event
/// for each client. A reload of the group waits for the records, while route
/// input and reads go on.
#[test]
fn a_second_reload_waits_for_the_records_of_the_first() {
    const ROUTES: u16 = 1024;
    let key = Prefix::V4(prefix(44));
    for second in [Second::Paged, Second::AtOnce, Second::Alone] {
        let deny = denying(OLD, |entry| entry.match_local_pref_ge = Some(DENIED));
        let mut exchange = installed(PER_CLIENT_BEST, 8, ROUTES, 1, |_, _| true, &deny);
        crate::loc_rib::TEST_PAGE_ROWS.set(256);
        move_in_pages(&mut exchange, &community_chain(NEW));
        let members = exchange.members.clone();
        let manager = &mut exchange.manager;
        while manager.optional_destination_retirement_active() {
            manager.advance_optional_destination_retirement();
        }
        assert!(manager.denial_record_pending(members[7]), "{second:?}");
        assert!(exchange.wire[7].contains_key(&(key, 0)));
        let mut policies = community_chain(OLD).policies;
        let entries = &mut policies[0].policy.entries;
        entries.insert(0, deny_statement(prefix(44)));
        let policy = PolicyChain::from_named(policies);
        let start = manager.next_route_event_id;
        let mut waited = 0;
        if second == Second::Alone {
            for &peer in &members {
                let new = Some(policy.clone());
                let moved = manager.replace_peer_export_policy_synchronously(peer, new);
                assert!(moved.is_ok());
            }
        } else {
            let paged = second == Second::Paged;
            manager.first_group_build_min_routes = if paged { 1 } else { usize::MAX };
            let (reply, mut response) = oneshot::channel();
            manager.handle_update(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
                replacements: batch_replacements(&members, &policy),
                reply,
            });
            while manager.held_for_denial_records().is_some() {
                assert!(manager.first_group_build.is_none());
                assert!(manager.can_receive_first_group_general());
                waited += 1;
                assert!(waited < 100);
                let row = ROUTES + waited;
                let update = paths(row..row + 1, 100);
                assert!(matches!(
                    manager.first_group_primary_intake(&update),
                    crate::manager::first_group_order::Intake::Apply
                ));
                manager.handle_update(update);
                drain_route_chunks(manager);
                assert!(manager.loc_rib.get(&Prefix::V4(prefix(row))).is_some());
                manager.advance_denial_records();
            }
            assert!(waited > 16, "{waited}");
            run_held_reload(manager);
            assert_eq!(manager.first_group_build.is_some(), paged);
            while manager.first_group_build.is_some() {
                manager.advance_first_group_build();
            }
            assert_eq!(response.try_recv().unwrap().unwrap(), []);
            assert_paced_fallbacks_where(&manager.metrics, |job| job == "reload_build", &[]);
        }
        while manager.advance_denial_records() {}
        let mut told: Vec<_> = manager
            .route_event_history
            .iter()
            .filter(|event| {
                event.event_id >= start && event.event_type == RouteEventType::PolicyFiltered
            })
            .map(|event| (event.target_peer.unwrap(), event.prefix))
            .collect();
        told.sort_unstable();
        let mut expected: Vec<_> = members.iter().map(|peer| (peer.addr(), key)).collect();
        expected.sort_unstable();
        assert_eq!(told, expected, "{second:?}");
        exchange.read();
        for (ix, &member) in members.iter().enumerate() {
            let denied = HashSet::from([(source(1), key)]);
            assert_eq!(records(&exchange.manager, member), denied, "{second:?}");
            assert_eq!(exchange.wire[ix].len(), usize::from(ROUTES + waited) - 1);
        }
        crate::loc_rib::TEST_PAGE_ROWS.set(1024);
    }
}

/// Clients that part and meet again owe the records of one move at most.
#[test]
fn a_client_owes_the_records_of_one_move() {
    let deny = |tag| denying(tag, |entry| entry.match_local_pref_ge = Some(DENIED));
    let mut exchange = installed(TRANSPARENT, 8, 1024, 1, |_, _| true, &deny(OLD));
    let members = exchange.members.clone();
    let manager = &mut exchange.manager;
    for _ in 0..4 {
        for (moving, tag) in [(0..8, OLD + 1), (0..4, OLD + 2), (4..8, OLD + 2)] {
            let (reply, mut response) = oneshot::channel();
            manager.handle_update(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
                replacements: batch_replacements(&members[moving], &deny(tag)),
                reply,
            });
            run_held_reload(manager);
            assert_eq!(response.try_recv().unwrap().unwrap(), []);
            assert!(manager.denial_records_runnable());
            for &member in &members {
                let jobs = manager.denial_records.iter();
                let owed = jobs.filter(|job| job.owes(member)).count();
                assert!(owed <= 1, "{owed}");
            }
        }
    }
    while manager.advance_denial_records() {}
    for &member in &members {
        assert_eq!(records(manager, member).len(), 1024);
    }
}

/// Input that lets a reload's new policy see paths which the old one denied
/// reads each record of such a route once, not once for every path.
#[test]
fn renewed_denials_of_a_route_read_each_record_once() {
    const SOURCES: u8 = 128;
    const ROUTES: u16 = 8;
    let visits = || {
        group_work()
            .get("renewed_denial_visits")
            .copied()
            .unwrap_or(0)
    };
    let old = denying(OLD, |entry| entry.match_local_pref_ge = Some(1));
    let best: fn(u16, u8) -> bool = |_, s| s >= SOURCES - 1;
    let mut exchange = installed(PER_CLIENT_BEST, 8, ROUTES, SOURCES, best, &old);
    crate::loc_rib::TEST_PAGE_ROWS.set(1);
    let new = denying(NEW, |entry| entry.match_local_pref_le = Some(DENIED));
    move_in_pages(&mut exchange, &new);
    let before = visits();
    let mut update = test_routes_received(source(SOURCES), vec![]);
    let RibUpdate::RoutesReceived { withdrawn, .. } = &mut update else {
        unreachable!()
    };
    withdrawn.extend((0..ROUTES).map(|i| (Prefix::V4(prefix(i)), 0)));
    exchange.manager.handle_update(update);
    drain_route_chunks(&mut exchange.manager);
    let (read, most) = (
        visits() - before,
        8 * usize::from(ROUTES) * usize::from(SOURCES),
    );
    assert!(read > most / 2 && read <= most, "{read} of {most}");
    crate::loc_rib::TEST_PAGE_ROWS.set(1024);
}

/// The record of a session, finished or not, does not serve the next one, not
/// even if graceful restart keeps the client's routes.
#[test]
fn a_record_ends_with_its_session() {
    for unfinished in [false, true] {
        let deny = denying(OLD, |entry| entry.match_local_pref_ge = Some(DENIED));
        let mut exchange = installed(PER_CLIENT_BEST, 3, 1024, 1, |_, _| true, &deny);
        crate::loc_rib::TEST_PAGE_ROWS.set(64);
        let new = denying(NEW, |entry| entry.match_local_pref_ge = Some(DENIED));
        move_in_pages(&mut exchange, &new);
        let client = exchange.members[2];
        let manager = &mut exchange.manager;
        while !unfinished && manager.advance_denial_records() {}
        assert_eq!(manager.denial_record_pending(client), unfinished);
        manager.handle_update(RibUpdate::PeerGracefulRestart {
            peer: client,
            session_id: manager.current_session_id(client).unwrap(),
            restart_time: 120,
            stale_routes_time: 360,
            gr_families: vec![(Afi::Ipv4, Safi::Unicast)],
            peer_notification_gr: false,
            peer_llgr_capable: false,
            peer_llgr_families: vec![],
            llgr_stale_time: 0,
        });
        assert!(manager.in_graceful_restart(client));
        assert!(!manager.denial_record_pending(client));
        assert!(!manager.policy_filtered_routes.contains_key(&client));
        crate::loc_rib::TEST_PAGE_ROWS.set(1024);
    }
}

/// A denied path that input permits or withdraws before its page is not an
/// event. Every other one is, once.
#[test]
fn a_path_that_is_gone_before_its_page_is_no_event() {
    let old = community_chain(OLD);
    let mut exchange = installed(PER_CLIENT_BEST, 3, 96, 1, |_, _| true, &old);
    let client = exchange.members[2];
    crate::loc_rib::TEST_PAGE_ROWS.set(16);
    let new = denying(NEW, |entry| entry.match_local_pref_ge = Some(DENIED));
    move_in_pages(&mut exchange, &new);
    assert!(exchange.manager.denial_record_pending(client));
    let mut update = paths(94..95, 100);
    let RibUpdate::RoutesReceived { withdrawn, .. } = &mut update else {
        unreachable!()
    };
    withdrawn.push((Prefix::V4(prefix(95)), 0));
    exchange.manager.handle_update(update);
    drain_route_chunks(&mut exchange.manager);
    while exchange.manager.advance_denial_records() {}
    let history = exchange.manager.route_event_history.iter();
    let mut events: Vec<_> = history
        .filter(|event| {
            event.event_type == RouteEventType::PolicyFiltered
                && event.target_peer == Some(client.addr())
        })
        .map(|event| event.prefix)
        .collect();
    events.sort_unstable();
    let expected: Vec<_> = (0..94).map(|i| Prefix::V4(prefix(i))).collect();
    assert_eq!(events, expected);
    assert_eq!(records(&exchange.manager, client).len(), 94);
    crate::loc_rib::TEST_PAGE_ROWS.set(1024);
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

/// Readiness does not wait for the end of a page, however long that is.
#[test]
fn a_page_answers_readiness_before_it_ends() {
    let old = community_chain(OLD);
    let exchange = installed(TRANSPARENT, 2, 1, 200, |_, _| true, &old);
    let members = exchange.members.clone();
    let (queries, readiness) = mpsc::channel(1);
    let mut manager = exchange.manager.with_readiness_queries(readiness);
    crate::loc_rib::TEST_PAGE_ROWS.set(4);
    let policy = denying(NEW, |entry| entry.match_local_pref_ge = Some(DENIED));
    let (reply, _response) = oneshot::channel();
    manager.handle_update(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
        replacements: batch_replacements(&members, &policy),
        reply,
    });
    let (reply, mut answer) = oneshot::channel();
    queries
        .try_send(crate::update::RibReadinessQuery::LocRibCount {
            reply,
            enqueued: std::time::Instant::now(),
        })
        .unwrap();
    assert!(manager.advance_denial_records());
    assert_eq!(answer.try_recv().unwrap(), Ok(1));
    assert_eq!(records(&manager, members[1]).len(), 200);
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

/// The next reload, which removes the policy, reaches a client's session
/// before the RIB. A resync or a refresh in between still sends the table of
/// the group that the client is in and counts its denials. The pages of the
/// last reload's records can still be on their way.
#[test]
fn a_resync_beside_the_pages_counts_the_denials_of_the_group() {
    const ROUTES: u16 = 512;
    let run = |removed: bool, drained: bool, refresh: bool| {
        let deny: fn(u16, u8) -> bool = |_, s| s > 1;
        let mut exchange = installed(PER_CLIENT_BEST, 3, ROUTES, 2, deny, &community_chain(OLD));
        let client = exchange.members[2];
        crate::loc_rib::TEST_PAGE_ROWS.set(64);
        let start = exchange.manager.next_route_event_id;
        let policy = denying(NEW, |entry| entry.match_local_pref_ge = Some(DENIED));
        move_in_pages(&mut exchange, &policy);
        if drained {
            while exchange.manager.advance_denial_records() {}
        }
        let manager = &mut exchange.manager;
        assert_eq!(manager.denial_record_pending(client), !drained);
        manager.initial_member_replays.min_routes = Some(1);
        if removed {
            manager.handle_update(RibUpdate::SetPeerSessionExportPolicy {
                peer: client,
                session_id: manager.outbound_session_ids[&client],
                export_policy: None,
            });
        }
        let before = manager.export_policy_counters[&client].snapshot();
        if refresh {
            let (reply, mut accepted) = oneshot::channel();
            manager.handle_update(RibUpdate::RefreshPeerOutbound {
                peer: client,
                reply,
                done: None,
            });
            accepted.try_recv().unwrap().unwrap();
        } else {
            assert!(manager.mark_outbound_dirty(client));
        }
        manager.resync_dirty_peers_bounded();
        while manager.is_initial_member_replay(client) {
            manager.advance_denial_records();
            manager.wake_initial_member_replay();
            manager.advance_pending_initial_registration();
        }
        while manager.advance_denial_records() {}
        assert!(manager.dirty_peers.is_empty());
        let after = manager.export_policy_counters[&client].snapshot();
        let told = manager.route_event_history.iter().filter(|event| {
            event.event_id >= start
                && event.event_type == RouteEventType::PolicyFiltered
                && event.target_peer == Some(client.addr())
        });
        let told = told.count();
        let denied = records(manager, client);
        exchange.read();
        crate::loc_rib::TEST_PAGE_ROWS.set(1024);
        (
            after.export_policy_routes_permitted - before.export_policy_routes_permitted,
            after.export_policy_routes_denied - before.export_policy_routes_denied,
            denied,
            told,
            exchange.wire.swap_remove(2),
        )
    };
    for refresh in [false, true] {
        let expected = run(false, true, refresh);
        assert_eq!((expected.0, expected.1, expected.3), (512, 512, 512));
        assert_eq!((expected.2.len(), expected.4.len()), (512, 512));
        for (removed, drained) in [(false, false), (true, true), (true, false)] {
            assert!(
                run(removed, drained, refresh) == expected,
                "removed={removed} drained={drained} refresh={refresh}"
            );
        }
    }
}

/// One stream of updates that takes more than a turn reaches the Loc-RIB before
/// the old table hears of its last routes. A page of the reload that runs in
/// between compares such a prefix while the old policy has not denied it yet.
/// The clients leave that policy, so their records must forget its denial.
/// Otherwise a later policy that denies the path has nothing new to tell.
fn denied_by_the_old_policy_between_pages(per_client_best: bool, between: bool) {
    const FIRST: u16 = 8;
    const LAST: u16 = 1200;
    let profile = Profile {
        per_client_best,
        control: per_client_best,
    };
    let old = denying(OLD, |entry| entry.match_local_pref_ge = Some(DENIED));
    let mut exchange = installed(profile, 3, FIRST, 1, |_, _| false, &old);
    let members = exchange.members.clone();
    let manager = &mut exchange.manager;
    manager.first_group_build_min_routes = 1;
    let (reply, mut response) = oneshot::channel();
    manager.handle_update(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
        replacements: batch_replacements(&members, &community_chain(NEW)),
        reply,
    });
    assert!(manager.first_group_build.is_some());
    manager.handle_update(paths(FIRST..LAST, DENIED));
    assert!(manager.process_next_route_chunk());
    if between {
        for _ in 0..8 {
            manager.advance_first_group_build();
        }
    }
    drain_route_chunks(manager);
    while manager.first_group_build.is_some() {
        manager.advance_first_group_build();
    }
    assert_eq!(response.try_recv().unwrap().unwrap(), []);
    assert_paced_fallbacks(&manager.metrics, &[]);
    while manager.advance_denial_records() {}
    for &member in &members {
        assert_eq!(records(manager, member).len(), 0);
    }
    // Clients that did not read their updates would not move together.
    exchange.read();
    while exchange.manager.optional_destination_retirement_active() {
        exchange.manager.advance_optional_destination_retirement();
    }
    let again = denying(OLD + 7, |entry| entry.match_local_pref_ge = Some(DENIED));
    let start = exchange.manager.next_route_event_id;
    move_in_pages(&mut exchange, &again);
    let manager = &mut exchange.manager;
    while manager.advance_denial_records() {}
    let denied = usize::from(LAST - FIRST) * members.len();
    let history = manager.route_event_history.iter();
    let events = history.filter(|event| {
        event.event_id >= start && event.event_type == RouteEventType::PolicyFiltered
    });
    assert_eq!(events.count(), denied);
    for &member in &members {
        assert_eq!(records(manager, member).len(), usize::from(LAST - FIRST));
    }
}

fn log(
    manager: &mut RibManager,
    gid: usize,
) -> &mut Option<crate::fast_hash::ShardedMap<(Prefix, u32), Option<u32>>> {
    &mut manager.group_ribs.get_mut(&gid).unwrap().inventory_log
}

/// The log of an open comparison takes one entry for a path that is denied for
/// the first time, and none for one that stays denied. Per-client best logs
/// every prefix that input touches anyway. A log that another job opened on
/// the same table gets nothing.
#[test]
fn a_comparison_logs_a_denied_path_once() {
    const FIRST: u16 = 64;
    const ROWS: u16 = 8192;
    for per_client_best in [false, true] {
        let old = denying(OLD, |entry| entry.match_local_pref_ge = Some(DENIED));
        let profile = Profile {
            per_client_best,
            control: per_client_best,
        };
        let mut exchange = installed(profile, 3, 8, 1, |_, _| false, &old);
        let members = exchange.members.clone();
        let manager = &mut exchange.manager;
        let gid = manager.grouped_member_of(members[0]).unwrap();
        let logged = |manager: &mut RibManager, rows, pref| {
            manager.handle_update(paths(rows, pref));
            drain_route_chunks(manager);
            log(manager, gid).as_ref().unwrap().len()
        };
        *log(manager, gid) = Some(crate::fast_hash::ShardedMap::default());
        let other = logged(manager, 8..FIRST, DENIED);
        *log(manager, gid) = None;
        manager.first_group_build_min_routes = 1;
        let (reply, _response) = oneshot::channel();
        manager.handle_update(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
            replacements: batch_replacements(&members, &community_chain(NEW)),
            reply,
        });
        let entries = [DENIED, DENIED + 1].map(|pref| {
            *log(manager, gid) = Some(crate::fast_hash::ShardedMap::default());
            logged(manager, FIRST..FIRST + ROWS, pref)
        });
        let all = usize::from(ROWS);
        if per_client_best {
            assert_eq!(entries, [all, all]);
        } else {
            assert_eq!((other, entries), (0, [all, 0]));
        }
    }
}

#[test]
fn a_denial_between_pages_leaves_with_its_policy() {
    for per_client_best in [false, true] {
        for between in [false, true] {
            denied_by_the_old_policy_between_pages(per_client_best, between);
        }
    }
}
