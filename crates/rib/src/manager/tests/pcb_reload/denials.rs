//! The clients of a reload are told of the paths that their new policy denies
//! in pages after the turn that moves them.
use super::pages::reload_command;
use super::*;
use crate::manager::slice_timing::checkpoint_count;

mod bounds;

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

/// The client, the source and the prefix of one event.
type Denied = (std::net::IpAddr, std::net::IpAddr, Prefix);

/// The denials that were told since the last call.
fn told(manager: &mut RibManager) -> Vec<Denied> {
    let events = std::mem::take(&mut manager.route_event_history);
    assert!(events.len() < 4096, "events were lost");
    events
        .iter()
        .filter(|event| event.event_type == RouteEventType::PolicyFiltered)
        .map(|event| {
            let target = event.target_peer.unwrap();
            (target, event.peer.unwrap(), event.prefix)
        })
        .collect()
}

struct Reload {
    /// Events of the turn that moved the clients and of each page after it.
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
    while exchange.manager.advance_denial_scans() {}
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
    let counted = counters(&exchange.manager);
    exchange.manager.route_event_history.clear();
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
        assert_eq!(told(manager), []);
        let start = checkpoint_count();
        manager.advance_first_group_build();
        commit = checkpoint_count() - start;
    }
    assert_eq!(response.try_recv().unwrap().unwrap(), []);
    assert!(manager.dirty_peers.is_empty());
    assert_paced_fallbacks_where(&manager.metrics, |job| job == "authoritative_cohort", &[]);
    let mut steps = Vec::new();
    loop {
        steps.push(told(manager).len());
        if !manager.advance_denial_scans() {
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
            .map(|i| (1..=sources).filter(|&s| on && deny(i, s)).count())
            .sum(),
    }
}

/// However many paths the policy denies and however many clients share the
/// move, no turn tells more than a page of them.
#[test]
fn denied_paths_are_told_in_pages() {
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
                    // A page leaves less room unused than one route needs,
                    // and each route of the table takes one entry. The pages
                    // free each path of the old table.
                    let old = (0..1024).flat_map(|i| (1..=8).map(move |s| (i, s)));
                    let freed = old.filter(|&(i, s)| !on && deny(i, s)).count();
                    assert!(work.steps.len() <= (total + 1024 + freed) / 830 + 2);
                    work.commit
                });
                // Each of the 24 further clients adds no more than this.
                assert!(all <= eight + 24 * 64, "{eight} {all}");
            }
        }
    }
}

/// Move every client of `exchange` in pages. The denials after the first page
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

/// How many denied prefixes the pages have read on this thread.
fn rows_read() -> usize {
    let work = crate::manager::slice_timing::group_work();
    work.get("denial_scan_rows").copied().unwrap_or(0)
}

/// The first table of a source comes in many small messages and the policy
/// denies all of it. The pages read a few rows for each message, not a page,
/// however large the table gets.
#[tokio::test(start_paused = true)]
async fn a_load_in_small_messages_reads_each_denied_row_a_few_times() {
    const CLIENTS: u8 = 3;
    const ROUTES_PER_MESSAGE: u16 = 10;
    for messages in [400, 1600] {
        let policy = denying(OLD, |entry| entry.match_local_pref_ge = Some(DENIED));
        let mut exchange = installed(TRANSPARENT, CLIENTS, 1, 1, |_, _| true, &policy);
        super::super::distribution_window::untimed_window(&mut exchange.manager);
        exchange.manager.flush_poll_budget = std::time::Duration::ZERO;
        let mut events = exchange.manager.route_events_tx.subscribe();
        let primary = exchange.primary;
        let actor = tokio::spawn(exchange.manager.run_actor());
        let start = rows_read();
        let (mut sent, mut denied) = (0, 0);
        let all = usize::from(messages * ROUTES_PER_MESSAGE) * usize::from(CLIENTS);
        while denied < all {
            while sent < messages {
                let first = 1 + sent * ROUTES_PER_MESSAGE;
                let update = paths(first..first + ROUTES_PER_MESSAGE, DENIED);
                if primary.try_send(update).is_err() {
                    break;
                }
                sent += 1;
            }
            tokio::task::yield_now().await;
            while !events.is_empty() {
                let event = events.try_recv().expect("events were lost");
                denied += usize::from(event.event_type == RouteEventType::PolicyFiltered);
            }
        }
        assert_eq!(denied, all);
        let rows = rows_read() - start;
        assert!(rows > 0, "no page was needed");
        let most = 4 * usize::from(messages * ROUTES_PER_MESSAGE);
        assert!(rows <= most, "{messages} messages: {rows} of {most} rows");
        drop(primary);
        actor.await.unwrap();
    }
}

/// While the queue is never empty, the running manager goes on with both the
/// updates and the pages. A page waits for one distribution window at most, so
/// the last denial is out after as many windows as there are pages.
#[tokio::test(start_paused = true)]
async fn a_busy_queue_and_the_pages_take_turns() {
    const ROUTES: u16 = 1024;
    const CLIENTS: u8 = 4;
    let old = community_chain(OLD);
    let mut exchange = installed(PER_CLIENT_BEST, CLIENTS, ROUTES, 1, |_, _| true, &old);
    exchange.manager.route_event_history.clear();
    crate::loc_rib::TEST_PAGE_ROWS.set(64);
    let new = denying(NEW, |entry| entry.match_local_pref_ge = Some(DENIED));
    move_in_pages(&mut exchange, &new);
    let mut denied = told(&mut exchange.manager).len();
    let all = usize::from(ROUTES) * usize::from(CLIENTS);
    let pages = (all - denied) / 64;
    exchange.manager.flush_poll_budget = std::time::Duration::ZERO;
    super::super::distribution_window::untimed_window(&mut exchange.manager);
    let most = (pages + 2) * exchange.manager.distribution_window_limits.messages;
    let mut events = exchange.manager.route_events_tx.subscribe();
    let (primary, mut feeds) = (exchange.primary, exchange.feeds);
    let actor = tokio::spawn(exchange.manager.run_actor());
    let (mut sent, mut applied, mut turns) = (0, 0, 0);
    while denied < all {
        while primary
            .try_send(paths(ROUTES..ROUTES + 1, 100 + sent % 2))
            .is_ok()
        {
            sent += 1;
        }
        tokio::task::yield_now().await;
        turns += 1;
        assert!(turns <= most, "{denied} of {all} after {turns} turns");
        while let Ok(event) = events.try_recv() {
            if event.event_type == RouteEventType::PolicyFiltered {
                denied += 1;
            } else {
                applied += 1;
            }
        }
        for feed in &mut feeds {
            while feed.try_recv().is_ok() {}
        }
    }
    assert_eq!(denied, all);
    assert!(
        applied > pages / 4,
        "{applied} updates beside {pages} pages"
    );
    assert!(
        applied <= most,
        "{applied} of {most} updates before the end"
    );
    drop(primary);
    actor.await.unwrap();
}

/// The old policy denies every path. The new one accepts the best two of each
/// route and looks at no other until one of them goes. Denying the others is
/// then a new event. The departure of a session replaces that many denials in pages of its
/// own.
#[test]
fn a_denial_after_the_reload_accepted_the_route_is_a_new_event() {
    const SOURCES: u8 = 150;
    const ROUTES: u16 = 2;
    for departure in [false, true] {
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
        assert!(!manager.owes_denials(client));
        assert_eq!(records(manager, client).len(), 0);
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
        while manager.advance_denial_scans() {}
        let context = format!("departure={departure}");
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

/// Have one page before the message and before each of its chunks, as the
/// actor does. Returns how many pages there were.
fn send_between_pages(
    exchange: &mut Exchange,
    update: RibUpdate,
    events: &mut Vec<Denied>,
) -> usize {
    let manager = &mut exchange.manager;
    let mut page = |manager: &mut RibManager| {
        events.extend(told(manager));
        let more = manager.advance_denial_scans();
        let page = told(manager);
        assert!(page.len() <= crate::loc_rib::registration_page_rows());
        events.extend(page);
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

/// Input that denies more, always ahead of the page and too much to tell at
/// once, or that permits and denies the paths of the reload again, does not
/// keep the clients from hearing of what the reload denied. Every denial that
/// lasts is told once.
#[test]
fn input_does_not_delay_the_pages() {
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
            exchange.manager.route_event_history.clear();
            crate::loc_rib::TEST_PAGE_ROWS.set(256);
            let new = denying(NEW, |entry| entry.match_local_pref_ge = Some(DENIED));
            move_in_pages(&mut exchange, &new);
            let of_the_reload = |events: &[Denied]| {
                let last = Prefix::V4(prefix(ROUTES));
                let paths: HashSet<_> = events.iter().filter(|event| event.2 < last).collect();
                paths.len()
            };
            let all = usize::from(ROUTES) * usize::from(clients);
            // The move told the first page.
            let mut pages = 1;
            let mut events = told(&mut exchange.manager);
            let (mut denied, mut at) = (ROUTES, 0);
            let room = 256 / (usize::from(clients) + 1);
            let most = usize::from(ROUTES).div_ceil(room) + 1;
            while of_the_reload(&events) < all {
                let update = match input {
                    "ascending" => {
                        denied += BATCH;
                        paths(denied - BATCH..denied, DENIED)
                    }
                    "permitted" => {
                        let rows = at..ROUTES.min(at + BATCH);
                        at = ROUTES.min(at + BATCH);
                        pages += send_between_pages(
                            &mut exchange,
                            paths(rows.clone(), 100),
                            &mut events,
                        );
                        paths(rows, DENIED)
                    }
                    _ => paths(0..0, DENIED),
                };
                pages += send_between_pages(&mut exchange, update, &mut events);
                // Each of these paths is denied again once, some of them
                // before the page: the next pass tells those.
                let passes = if input == "permitted" { 3 } else { 1 };
                assert!(pages <= passes * most, "{context}: {pages} of {most}");
            }
            while exchange.manager.advance_denial_scans() {
                events.extend(told(&mut exchange.manager));
            }
            events.extend(told(&mut exchange.manager));
            if input != "permitted" {
                let unique: HashSet<_> = events.iter().collect();
                assert_eq!(events.len(), unique.len(), "{context}");
                assert_eq!(unique.len(), usize::from(denied) * usize::from(clients));
            }
            for &member in &exchange.members {
                let denied = records(&exchange.manager, member).len();
                let table = exchange.manager.grouped_member_of(member).unwrap();
                let table = &exchange.manager.group_ribs[&table];
                assert_eq!(denied, table.denials_after(0, None).count(), "{context}");
            }
            crate::loc_rib::TEST_PAGE_ROWS.set(1024);
        }
    }
}

/// Neither the size of the table nor the number of denied routes counts for
/// the turn that moves the clients, if both policies deny the same. The
/// clients are told of nothing again.
#[test]
fn the_moving_turn_does_not_read_the_denied_routes() {
    let commit = [2048, 8192].map(|rows| {
        let deny = |tag| denying(tag, |entry| entry.match_local_pref_ge = Some(DENIED));
        let mut exchange = installed(PER_CLIENT_BEST, 3, rows, 1, |_, _| true, &deny(OLD));
        exchange.manager.route_event_history.clear();
        let commit = move_in_pages(&mut exchange, &deny(NEW));
        assert!(!exchange.manager.denial_scans_runnable());
        assert_eq!(told(&mut exchange.manager), []);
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
/// again: a new event for each client, once.
#[test]
fn a_second_reload_tells_what_the_first_permitted() {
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
        assert_eq!(records(manager, members[7]).len(), 0, "{second:?}");
        assert!(exchange.wire[7].contains_key(&(key, 0)));
        let mut policies = community_chain(OLD).policies;
        let entries = &mut policies[0].policy.entries;
        entries.insert(0, deny_statement(prefix(44)));
        let policy = PolicyChain::from_named(policies);
        let start = manager.next_route_event_id;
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
            assert_eq!(manager.first_group_build.is_some(), paged);
            while manager.first_group_build.is_some() {
                manager.advance_first_group_build();
            }
            assert_eq!(response.try_recv().unwrap().unwrap(), []);
            assert_paced_fallbacks_where(&manager.metrics, |job| job == "reload_build", &[]);
        }
        while manager.advance_denial_scans() {}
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
            assert_eq!(exchange.wire[ix].len(), usize::from(ROUTES) - 1);
        }
        crate::loc_rib::TEST_PAGE_ROWS.set(1024);
    }
}

/// Clients that move hear nothing again of what both policies deny, not even
/// one after the other or if the new group denied another path in between.
#[test]
fn clients_that_move_hear_of_no_denial_again() {
    const ROUTES: u16 = 500;
    let deny = |tag| denying(tag, |entry| entry.match_local_pref_ge = Some(DENIED));
    for changed in [false, true] {
        let mut exchange = installed(TRANSPARENT, 8, ROUTES, 1, |_, _| true, &deny(OLD));
        let members = exchange.members.clone();
        let manager = &mut exchange.manager;
        let mut denied = ROUTES;
        for _ in 0..4 {
            for (moving, tag) in [(0..8, OLD + 1), (0..4, OLD + 2), (4..8, OLD + 2)] {
                if changed && moving.start == 4 {
                    manager.handle_update(paths(denied..denied + 1, DENIED));
                    drain_route_chunks(manager);
                    denied += 1;
                }
                while manager.advance_denial_scans() {}
                manager.route_event_history.clear();
                let (command, mut answer) = reload_command(&members[moving], &deny(tag));
                manager.handle_update(command);
                assert_eq!(answer.try_recv().unwrap().unwrap(), []);
                while manager.advance_denial_scans() {}
                assert_eq!(told(manager), []);
                assert_eq!(manager.left_denials(), 0);
                for &member in &members {
                    assert_eq!(records(manager, member).len(), usize::from(denied));
                }
            }
        }
    }
}

/// A client remembers the last two tables that it left before its pass ended.
/// Its third move can repeat events, but loses none. The denied paths of no
/// more than two tables stay, and only until the pass ends.
#[test]
fn a_third_move_before_the_pages_end_can_repeat_events() {
    const ROUTES: u16 = 3000;
    let rows = usize::from(ROUTES);
    let deny = |tag| denying(tag, |entry| entry.match_local_pref_ge = Some(DENIED));
    for moves in 1..=5 {
        let mut exchange = installed(TRANSPARENT, 1, ROUTES, 1, |_, _| true, &deny(OLD));
        let peer = exchange.members[0];
        let manager = &mut exchange.manager;
        manager.route_event_history.clear();
        for n in 1..=moves {
            let old = manager.grouped_member_of(peer).unwrap();
            let new = Some(deny(OLD + n));
            let moved = manager.replace_peer_export_policy_synchronously(peer, new);
            assert!(moved.is_ok());
            assert!(!manager.group_ribs.contains_key(&old));
            // The next page frees the third table.
            assert!(n <= 2 || manager.advance_denial_scans());
            let needed = manager.needed_left_denials();
            assert_eq!(needed, rows * usize::try_from(n.min(2)).unwrap());
        }
        while manager.advance_denial_scans() {}
        let events = told(manager);
        assert_eq!(events.len(), if moves > 2 { rows } else { 0 }, "{moves}");
        assert_eq!(records(manager, peer).len(), rows);
        assert_eq!(manager.left_denials(), 0);
    }
}

/// The old group permits a path before the client that left it got to that
/// path in its new table. The client can hear of the path again.
#[test]
fn a_path_that_the_old_group_permits_before_its_page_can_be_told_again() {
    let over = |tag, pref| denying(tag, |entry| entry.match_local_pref_ge = Some(pref));
    let mut exchange = installed(TRANSPARENT, 2, 8, 1, |_, _| true, &over(OLD, DENIED));
    let peer = exchange.members[0];
    let manager = &mut exchange.manager;
    manager.route_event_history.clear();
    let new = Some(over(NEW, DENIED / 2));
    let moved = manager.replace_peer_export_policy_synchronously(peer, new);
    assert!(moved.is_ok());
    manager.handle_update(paths(3..4, DENIED / 2));
    drain_route_chunks(manager);
    while manager.advance_denial_scans() {}
    let again = (peer.addr(), source(1).addr(), Prefix::V4(prefix(3)));
    assert_eq!(told(manager), [again]);
    assert_eq!(records(manager, peer).len(), 8);
}

/// A client without a group has its own record. When it joins one, it hears
/// only of what the record lacks.
#[test]
fn a_client_that_gets_a_group_back_hears_of_no_denial_again() {
    let deny = denying(OLD, |entry| entry.match_local_pref_ge = Some(DENIED));
    let mut exchange = installed(TRANSPARENT, 2, 8, 1, |_, _| true, &deny);
    let peer = exchange.members[0];
    let manager = &mut exchange.manager;
    manager.route_event_history.clear();
    manager.handle_peer_slow_state(peer, true);
    assert_eq!(manager.grouped_member_of(peer), None);
    assert_eq!(records(manager, peer).len(), 8);
    manager.handle_peer_slow_state(peer, false);
    assert!(manager.grouped_member_of(peer).is_some());
    while manager.advance_denial_scans() {}
    assert_eq!(told(manager), []);
    assert_eq!(manager.left_denials(), 0);
    assert_eq!(records(manager, peer).len(), 8);
}

/// A client moves while a table for its new policy is prepared in pages. The
/// move throws that table away and builds another one.
#[test]
fn a_move_that_discards_a_prepared_table_tells_nothing_again() {
    let profile = Profile {
        per_client_best: false,
        control: true,
    };
    let deny = |tag| denying(tag, |entry| entry.match_local_pref_ge = Some(DENIED));
    let mut exchange = installed(profile, 1, 3000, 1, |_, _| true, &deny(OLD));
    let peer = exchange.members[0];
    let manager = &mut exchange.manager;
    manager.route_event_history.clear();
    let new = deny(NEW);
    let batch = std::num::NonZeroU64::new(1);
    let (reply, _answer) = oneshot::channel();
    manager.prepare_export_policy_destination(batch, peer, Some(&new), reply);
    manager.advance_destination_prestage();
    assert!(manager.pending_destination_prestage.is_some());
    let moved = manager.replace_peer_export_policy_synchronously(peer, Some(new));
    assert!(moved.is_ok());
    assert!(manager.pending_destination_prestage.is_none());
    while manager.advance_denial_scans() {}
    assert_eq!(told(manager), []);
    assert_eq!(records(manager, peer).len(), 3000);
}

/// Clients leave a group one after the other. In between, the old group
/// permits a path that the new one goes on denying: that ended the denial for
/// the clients that are still there, so they hear of it when they move.
#[test]
fn a_denial_that_ended_before_the_move_is_told_again() {
    let over = |tag, pref| denying(tag, |entry| entry.match_local_pref_ge = Some(pref));
    for clients in [2, 3] {
        let old = over(OLD, DENIED);
        let mut exchange = installed(TRANSPARENT, clients, 8, 1, |_, _| true, &old);
        let members = exchange.members.clone();
        exchange.manager.route_event_history.clear();
        let new = over(NEW, DENIED / 2);
        for (n, &peer) in members.iter().enumerate() {
            let manager = &mut exchange.manager;
            let moved = manager.replace_peer_export_policy_synchronously(peer, Some(new.share()));
            assert!(moved.is_ok());
            while manager.advance_denial_scans() {}
            let events = told(manager);
            // The first client keeps what it was told.
            let expected: &[_] = if n == 0 {
                manager.handle_update(paths(3..4, DENIED / 2));
                drain_route_chunks(manager);
                assert_eq!(told(manager), []);
                &[]
            } else {
                &[(peer.addr(), source(1).addr(), Prefix::V4(prefix(3)))]
            };
            for event in expected {
                assert!(events.contains(event), "{events:?}");
            }
            assert!(!expected.is_empty() || events.is_empty(), "{events:?}");
            assert_eq!(records(manager, peer).len(), 8);
        }
        exchange.read();
        assert!(exchange.wire.iter().all(Wire::is_empty));
    }
}

/// A reload before the clients were told of all that the last one denied tells
/// the rest and what only the new policy denies. The page goes on where it
/// was. Nothing is told twice.
#[test]
fn a_reload_between_the_pages_goes_on_with_them() {
    const ROUTES: u16 = 1000;
    for paged in [false, true] {
        let old = community_chain(OLD);
        let mut exchange = installed(PER_CLIENT_BEST, 3, ROUTES, 1, |_, _| true, &old);
        exchange.manager.route_event_history.clear();
        crate::loc_rib::TEST_PAGE_ROWS.set(64);
        // Every reload also denies the routes below another limit.
        let deny = |tag, low: u16| {
            let mut policies = denying(tag, |entry| entry.match_local_pref_ge = Some(DENIED));
            if low != 0 {
                let mut entry = deny_statement(prefix(0));
                entry.prefix = None;
                entry.match_local_pref_le = Some(u32::from(low));
                policies.policies[0].policy.entries.insert(0, entry);
            }
            policies
        };
        let mut events = Vec::new();
        for (tag, extra) in [(NEW, 0), (OLD + 3, 100), (OLD + 4, 100), (OLD + 5, 100)] {
            if paged || tag == NEW {
                move_in_pages(&mut exchange, &deny(tag, extra));
            } else {
                exchange.manager.first_group_build_min_routes = usize::MAX;
                let (command, mut answer) = reload_command(&exchange.members, &deny(tag, extra));
                exchange.manager.handle_update(command);
                assert_eq!(answer.try_recv().unwrap().unwrap(), []);
                exchange.read();
            }
            assert!(exchange.manager.owes_denials(exchange.members[0]));
            exchange.manager.advance_denial_scans();
            events.extend(told(&mut exchange.manager));
            while exchange.manager.optional_destination_retirement_active() {
                exchange.manager.advance_optional_destination_retirement();
            }
        }
        while exchange.manager.advance_denial_scans() {
            events.extend(told(&mut exchange.manager));
        }
        events.extend(told(&mut exchange.manager));
        let unique: HashSet<_> = events.iter().collect();
        assert_eq!(unique.len(), usize::from(ROUTES) * 3, "paged={paged}");
        assert_eq!(events.len(), unique.len(), "paged={paged}");
        crate::loc_rib::TEST_PAGE_ROWS.set(1024);
    }
}

/// What one session was told does not serve the next one, not even if graceful
/// restart keeps the client's routes.
#[test]
fn what_a_client_was_told_ends_with_its_session() {
    for unfinished in [false, true] {
        let old = community_chain(OLD);
        let mut exchange = installed(PER_CLIENT_BEST, 3, 1024, 1, |_, _| true, &old);
        crate::loc_rib::TEST_PAGE_ROWS.set(64);
        let new = denying(NEW, |entry| entry.match_local_pref_ge = Some(DENIED));
        move_in_pages(&mut exchange, &new);
        let client = exchange.members[2];
        let manager = &mut exchange.manager;
        while !unfinished && manager.advance_denial_scans() {}
        assert_eq!(manager.owes_denials(client), unfinished);
        assert!(!records(manager, client).is_empty());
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
        assert!(!manager.owes_denials(client));
        assert!(records(manager, client).is_empty());
        crate::loc_rib::TEST_PAGE_ROWS.set(1024);
    }
}

/// A path is denied, permitted and denied again while the pages of the first
/// denial are still on their way, before or after they passed its prefix. No
/// client hears of a denial that is over, and each hears of the last one.
#[test]
fn a_path_denied_again_between_the_pages_is_told_in_order() {
    const ROUTES: u16 = 96;
    for (row, batch) in [(2, 1), (95, 1), (2, 40), (56, 40)] {
        let old = community_chain(OLD);
        let mut exchange = installed(PER_CLIENT_BEST, 3, ROUTES, 1, |_, _| true, &old);
        exchange.manager.route_event_history.clear();
        crate::loc_rib::TEST_PAGE_ROWS.set(32);
        let new = denying(NEW, |entry| entry.match_local_pref_ge = Some(DENIED));
        move_in_pages(&mut exchange, &new);
        let passed = Prefix::V4(prefix(row));
        let of_it = |events: &[Denied]| events.iter().filter(|event| event.2 == passed).count();
        let context = format!("row={row} batch={batch}");
        let first = of_it(&told(&mut exchange.manager));
        assert_eq!(first, if row == 2 { 3 } else { 0 }, "{context}");
        let send = |exchange: &mut Exchange, pref| {
            exchange
                .manager
                .handle_update(paths(row..row + batch, pref));
            drain_route_chunks(&mut exchange.manager);
            exchange.read();
        };
        send(&mut exchange, 100);
        exchange.manager.advance_denial_scans();
        assert_eq!(of_it(&told(&mut exchange.manager)), 0, "{context}");
        assert!(
            exchange
                .wire
                .iter()
                .all(|wire| wire.contains_key(&(passed, 0)))
        );
        send(&mut exchange, DENIED);
        let live = of_it(&told(&mut exchange.manager));
        // Three events fit a page, and are told at once.
        assert_eq!(live, if batch == 1 { 3 } else { 0 }, "{context}");
        let mut later = 0;
        while exchange.manager.advance_denial_scans() {
            later += of_it(&told(&mut exchange.manager));
        }
        assert_eq!(live + later, 3, "{context}");
        for &member in &exchange.members {
            assert_eq!(
                records(&exchange.manager, member).len(),
                usize::from(ROUTES)
            );
        }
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
    assert!(exchange.manager.owes_denials(client));
    let mut update = paths(94..95, 100);
    let RibUpdate::RoutesReceived { withdrawn, .. } = &mut update else {
        unreachable!()
    };
    withdrawn.push((Prefix::V4(prefix(95)), 0));
    exchange.manager.handle_update(update);
    drain_route_chunks(&mut exchange.manager);
    while exchange.manager.advance_denial_scans() {}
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

/// A route with more denied paths than a page has room for is told whole, one
/// client in each page.
#[test]
fn a_route_with_more_denied_paths_than_a_page_is_told_whole() {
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
    // The turn that moved the clients told the first one.
    for page in 1..=32 {
        let written = members.iter().map(|&peer| records(manager, peer).len());
        assert_eq!(written.sum::<usize>(), 6 * page);
        assert_eq!(manager.advance_denial_scans(), page < 32);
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
    assert!(manager.advance_denial_scans());
    assert_eq!(answer.try_recv().unwrap(), Ok(1));
    assert_eq!(records(&manager, members[1]).len(), 200);
}

/// A client that still owes a resync moves with the others, and is told of the
/// denied paths with them. Its resync tells it of none again.
#[test]
fn a_lagging_client_is_told_with_the_others() {
    let old = community_chain(OLD);
    let mut exchange = installed(TRANSPARENT, 3, 1024, 8, |_, s| s > 2, &old);
    let members = exchange.members.clone();
    let manager = &mut exchange.manager;
    manager.route_event_history.clear();
    manager.mark_outbound_dirty(members[1]);
    let policy = denying(NEW, |entry| entry.match_local_pref_ge = Some(DENIED));
    let (reply, mut response) = oneshot::channel();
    manager.handle_update(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
        replacements: batch_replacements(&members, &policy),
        reply,
    });
    assert_eq!(response.try_recv().unwrap().unwrap(), []);
    assert!(members.iter().all(|&peer| manager.owes_denials(peer)));
    let mut events = told(manager).len();
    while manager.advance_denial_scans() {
        events += told(manager).len();
    }
    assert_eq!(events, 3 * 6 * 1024);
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
        while manager.advance_denial_scans() {}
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
/// last reload's denials can still be on their way.
#[test]
fn a_resync_beside_the_pages_counts_the_denials_of_the_group() {
    const ROUTES: u16 = 512;
    let run = |removed: bool, drained: bool, refresh: bool, one_turn: bool| {
        let deny: fn(u16, u8) -> bool = |_, s| s > 1;
        let mut exchange = installed(PER_CLIENT_BEST, 3, ROUTES, 2, deny, &community_chain(OLD));
        let client = exchange.members[2];
        crate::loc_rib::TEST_PAGE_ROWS.set(64);
        let start = exchange.manager.next_route_event_id;
        let policy = denying(NEW, |entry| entry.match_local_pref_ge = Some(DENIED));
        move_in_pages(&mut exchange, &policy);
        if drained {
            while exchange.manager.advance_denial_scans() {}
        }
        let manager = &mut exchange.manager;
        assert_eq!(manager.owes_denials(client), !drained);
        manager.initial_member_replays.min_routes = Some(1);
        manager.initial_member_replays.resync_in_one_turn = one_turn;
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
        assert_ne!(manager.is_initial_member_replay(client), one_turn);
        for turn in 0.. {
            assert!(turn < 10_000, "the resync did not end");
            exchange.read();
            let manager = &mut exchange.manager;
            if !manager.is_initial_member_replay(client) {
                break;
            }
            manager.advance_denial_scans();
            manager.wake_initial_member_replay();
            manager.advance_pending_initial_registration();
        }
        let manager = &mut exchange.manager;
        while manager.advance_denial_scans() {}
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
        let expected = run(false, true, refresh, true);
        assert_eq!((expected.0, expected.1, expected.3), (512, 512, 512));
        assert_eq!((expected.2.len(), expected.4.len()), (512, 512));
        for (removed, drained) in [(false, true), (false, false), (true, true), (true, false)] {
            assert!(
                run(removed, drained, refresh, false) == expected,
                "removed={removed} drained={drained} refresh={refresh}"
            );
        }
    }
}

/// One stream of updates that takes more than a turn reaches the Loc-RIB before
/// the old table hears of its last routes. A page of the reload that runs in
/// between compares such a prefix while the old policy has not denied it yet.
/// The clients leave that policy, so its denial must not count as told.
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
    while manager.advance_denial_scans() {}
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
    while manager.advance_denial_scans() {}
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
