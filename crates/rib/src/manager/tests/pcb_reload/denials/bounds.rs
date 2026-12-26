//! Bounds of the work and of the waits of the pages.
use super::*;
use crate::manager::slice_timing::group_work;
use crate::{SelectionDeferralConfig, SelectionDeferralWaiterConfig};

fn work(unit: &str) -> usize {
    group_work().get(unit).copied().unwrap_or_default()
}

fn deny(tag: u32) -> PolicyChain {
    denying(tag, |entry| entry.match_local_pref_ge = Some(DENIED))
}

/// The turn that moves many clients out of groups of their own looks once at
/// the tables that they leave, for all of them, and so does each page.
#[test]
fn moving_many_groups_at_once_checks_their_tables_once() {
    for clients in [16_u8, 64] {
        let mut exchange = installed(TRANSPARENT, clients, 64, 1, |_, _| true, &deny(OLD));
        let members = exchange.members.clone();
        let manager = &mut exchange.manager;
        for (&peer, tag) in members.iter().zip(OLD + 100..) {
            let moved = manager.replace_peer_export_policy_synchronously(peer, Some(deny(tag)));
            assert!(moved.is_ok());
            while manager.advance_denial_scans() {}
        }
        assert_eq!(manager.left_denials(), 0);
        manager.route_event_history.clear();
        let before = work("left_table_checks");
        let (command, mut answer) = reload_command(&members, &deny(NEW));
        manager.handle_update(command);
        assert_eq!(answer.try_recv().unwrap().unwrap(), []);
        let checks = work("left_table_checks") - before;
        assert!(checks <= 2 * usize::from(clients), "{checks} in the turn");
        assert_eq!(manager.needed_left_denials(), 64 * usize::from(clients));
        loop {
            let before = work("left_table_checks");
            let more = manager.advance_denial_scans();
            let checks = work("left_table_checks") - before;
            assert!(checks <= 2 * usize::from(clients), "{checks} in a page");
            if !more {
                break;
            }
        }
        assert_eq!(told(manager), []);
        assert_eq!(manager.left_denials(), 0);
    }
}

/// A page looks at no more denied paths than other pages at candidate paths,
/// also if the client was told of all of them.
#[test]
fn a_page_bounds_the_denied_paths_that_it_looks_at() {
    const ROWS: u16 = 1024;
    const SOURCES: u8 = 48;
    let budget = crate::loc_rib::page_candidate_budget();
    let mut exchange = installed(TRANSPARENT, 1, ROWS, SOURCES, |_, _| true, &deny(OLD));
    let peer = exchange.members[0];
    let manager = &mut exchange.manager;
    manager.route_event_history.clear();
    let moved = manager.replace_peer_export_policy_synchronously(peer, Some(deny(NEW)));
    assert!(moved.is_ok());
    let start = work("denial_paths_looked_at");
    loop {
        let before = work("denial_paths_looked_at");
        if !manager.advance_denial_scans() {
            break;
        }
        let looked_at = work("denial_paths_looked_at") - before;
        assert!(looked_at <= budget, "{looked_at} of {budget}");
    }
    let all = usize::from(ROWS) * usize::from(SOURCES);
    assert_eq!(work("denial_paths_looked_at") - start, all);
    assert_eq!(told(manager), []);
}

/// The session of client `n` ends and comes back.
fn reconnect(exchange: &mut Exchange, n: u8, session: u64) {
    let peer = exchange.members[usize::from(n) - 1];
    let manager = &mut exchange.manager;
    let gid = manager.grouped_member_of(peer);
    manager.handle_update(RibUpdate::PeerDown {
        peer,
        session_id: manager.current_session_id(peer).unwrap(),
    });
    let ([control, up], feed) = client_up(n, session, &deny(NEW), TRANSPARENT);
    manager.handle_update(control);
    manager.handle_update(up);
    exchange.feeds[usize::from(n) - 1] = feed;
    assert_eq!(manager.grouped_member_of(peer), gid);
    assert!(manager.owes_denials(peer));
}

/// A client in the middle of its pass goes on, although new sessions of
/// another client start at the beginning again and again.
#[test]
fn new_sessions_do_not_hold_back_the_pass_of_another_client() {
    const ROWS: u16 = 1024;
    let mut exchange = installed(TRANSPARENT, 3, ROWS, 1, |_, _| true, &community_chain(OLD));
    crate::loc_rib::TEST_PAGE_ROWS.set(64);
    let waiting = exchange.members[0];
    let (command, mut answer) = reload_command(&exchange.members, &deny(NEW));
    exchange.manager.handle_update(command);
    assert_eq!(answer.try_recv().unwrap().unwrap(), []);
    // Three clients read together at first: a row and three events each.
    let pass = usize::from(ROWS) * 4 / 64;
    let mut pages = 0;
    while exchange.manager.owes_denials(waiting) {
        if pages % 12 == 11 {
            reconnect(&mut exchange, 3, 100 + pages as u64);
        }
        exchange.manager.advance_denial_scans();
        pages += 1;
        assert!(pages <= 2 * pass + 2, "{pages} pages, {pass} for a pass");
    }
    assert_eq!(records(&exchange.manager, waiting).len(), usize::from(ROWS));
    crate::loc_rib::TEST_PAGE_ROWS.set(1024);
}

/// Many clients reconnect one after another, faster than the pages can tell
/// each of them on its own. The first one does not wait for the last.
#[test]
fn clients_that_reconnect_one_after_another_are_all_told() {
    const ROWS: u16 = 512;
    const CLIENTS: u8 = 24;
    let mut exchange = installed(TRANSPARENT, CLIENTS, ROWS, 1, |_, _| true, &deny(NEW));
    crate::loc_rib::TEST_PAGE_ROWS.set(64);
    // A row and an event each.
    let pass = usize::from(ROWS) * 2 / 64 + 1;
    let mut waiting = Vec::new();
    let mut done = Vec::new();
    let mut next = 1;
    for page in 0.. {
        if next <= CLIENTS && page % 6 == 0 {
            reconnect(&mut exchange, next, 100);
            waiting.push(exchange.members[usize::from(next) - 1]);
            next += 1;
        }
        if waiting.is_empty() && next > CLIENTS {
            break;
        }
        exchange.manager.advance_denial_scans();
        waiting.retain(|&peer| {
            let waits = exchange.manager.owes_denials(peer);
            if !waits {
                done.push((peer, page));
            }
            waits
        });
    }
    let first = done[0];
    assert_eq!(first.0, exchange.members[0]);
    assert!(first.1 <= 2 * pass, "{first:?}, {pass} pages for a pass");
    // No page is wasted on the way.
    let last = done.last().unwrap();
    assert!(last.1 <= usize::from(CLIENTS) * pass, "{last:?}");
    for &member in &exchange.members {
        assert_eq!(records(&exchange.manager, member).len(), usize::from(ROWS));
    }
    crate::loc_rib::TEST_PAGE_ROWS.set(1024);
}

/// Input that goes on denying more IPv4 paths than a page can tell does not
/// keep the denied paths of IPv6 back.
#[test]
fn one_family_does_not_hold_back_the_other() {
    const CLIENTS: u8 = 3;
    const ROWS: u16 = 128;
    let mut exchange = installed(TRANSPARENT, CLIENTS, 1, 1, |_, _| true, &deny(OLD));
    crate::loc_rib::TEST_PAGE_ROWS.set(64);
    exchange.manager.route_event_history.clear();
    let send = |exchange: &mut Exchange, update| {
        exchange.manager.handle_update(update);
        drain_route_chunks(&mut exchange.manager);
        exchange.read();
    };
    send(&mut exchange, paths(1..1 + ROWS, DENIED));
    let routes = (0..ROWS).map(|i| {
        let mut route = make_route_with_lp(prefix(i), Ipv4Addr::new(203, 0, 113, 1), DENIED);
        route.prefix = path_key(2 * i + 1);
        route
    });
    send(
        &mut exchange,
        test_routes_received(source(1), routes.collect()),
    );
    let all = usize::from(ROWS) * usize::from(CLIENTS);
    // The pass that goes on, and the next one over both families, each with a
    // row and three events for each path.
    let most = 3 * usize::from(ROWS) * 4 / 64 * 2;
    let (mut events, mut turns) = (0, 0);
    while events < all {
        assert!(turns <= most, "{events} of {all} after {turns} turns");
        // Every turn denies 128 paths again that the turn before permitted.
        send(&mut exchange, paths(1..1 + ROWS, 100));
        send(&mut exchange, paths(1..1 + ROWS, DENIED));
        exchange.manager.advance_denial_scans();
        let new = told(&mut exchange.manager);
        events += new.iter().filter(|e| matches!(e.2, Prefix::V6(_))).count();
        turns += 1;
    }
    crate::loc_rib::TEST_PAGE_ROWS.set(1024);
}

/// Input that denies more than a page in every turn does not keep a denial
/// that lasts from being told, before or behind the table's other rows.
#[test]
fn sustained_input_does_not_hold_back_a_lasting_denial() {
    const ROWS: u16 = 1024;
    const LAST: u16 = 2047;
    for (lasting, clients) in [(LAST, 3), (0, 3), (LAST, 16), (0, 16)] {
        let old = |i: u16, _| (1..=ROWS).contains(&i);
        let mut exchange = installed(TRANSPARENT, clients, LAST + 1, 1, old, &deny(OLD));
        crate::loc_rib::TEST_PAGE_ROWS.set(64);
        exchange.manager.route_event_history.clear();
        let send = |exchange: &mut Exchange, rows: std::ops::Range<u16>, pref| {
            exchange.manager.handle_update(paths(rows, pref));
            drain_route_chunks(&mut exchange.manager);
            exchange.read();
        };
        // Every turn denies 128 routes and permits those of the turn before.
        let mut at = 0;
        let mut turn = |exchange: &mut Exchange| {
            let rows = |n: u16| 1100 + n % 6 * 128..1100 + n % 6 * 128 + 128;
            send(exchange, rows(at), DENIED);
            send(exchange, rows(at + 5), 100);
            at += 1;
            exchange.manager.advance_denial_scans();
        };
        for _ in 0..5 {
            turn(&mut exchange);
        }
        told(&mut exchange.manager);
        send(&mut exchange, lasting..lasting + 1, DENIED);
        let key = Prefix::V4(prefix(lasting));
        let mut turns = 0;
        let mut events = 0;
        while events < usize::from(clients) {
            assert!(turns <= 1_000, "{events} of {clients} after {turns} turns");
            turn(&mut exchange);
            turns += 1;
            let new = told(&mut exchange.manager);
            events += new.iter().filter(|event| event.2 == key).count();
        }
        // Two passes over all rows, and the events of the denials under way.
        let room = 64 / usize::from(clients);
        let most = 2 * (usize::from(ROWS) / 64 + 256_usize.div_ceil(room) + 4);
        assert!(turns <= most, "{turns} of {most}");
        crate::loc_rib::TEST_PAGE_ROWS.set(1024);
    }
}

/// A client is told only of paths of the families that its session carries.
#[test]
fn a_client_hears_of_no_family_that_it_did_not_negotiate() {
    let mut exchange = Exchange::with_clients(&deny(OLD), &[1], TRANSPARENT);
    let ([control, mut up], feed) = client_up(9, 0, &deny(OLD), TRANSPARENT);
    let RibUpdate::PeerUp {
        peer,
        sendable_families,
        ..
    } = &mut up
    else {
        unreachable!()
    };
    let peer = *peer;
    sendable_families.retain(|family| family.0 == Afi::Ipv4);
    exchange.members.push(peer);
    exchange.feeds.push(feed);
    exchange.wire.push(Wire::new());
    exchange.manager.handle_update(control);
    exchange.manager.handle_update(up);
    register_test_peer(&mut exchange.manager, source(1), 0);
    let routes = (0..10).map(|i| {
        let mut route = make_route_with_lp(prefix(i), Ipv4Addr::new(203, 0, 113, 1), DENIED);
        route.prefix = path_key(i);
        route
    });
    let update = test_routes_received(source(1), routes.collect());
    exchange.manager.handle_update(update);
    drain_route_chunks(&mut exchange.manager);
    while exchange.manager.advance_denial_scans() {}
    let events = told(&mut exchange.manager);
    let of = |peer: PeerId| events.iter().filter(|event| event.0 == peer.addr()).count();
    assert_eq!([of(exchange.members[0]), of(peer)], [10, 5]);
}

/// A page waits for one open distribution window at most while the input never
/// stops, also with a client that reads nothing, during a second reload, and
/// when messages of a session that ended come between.
#[tokio::test(start_paused = true)]
async fn each_window_of_endless_input_lets_a_page_go() {
    const ROUTES: u16 = 1024;
    const CLIENTS: u8 = 4;
    for case in ["plain", "full writer", "second reload", "sessions"] {
        let old = community_chain(OLD);
        let mut exchange = installed(TRANSPARENT, CLIENTS, ROUTES, 1, |_, _| true, &old);
        exchange.manager.route_event_history.clear();
        register_test_peer(&mut exchange.manager, source(2), 0);
        crate::loc_rib::TEST_PAGE_ROWS.set(64);
        let (command, _moved) = reload_command(&exchange.members, &deny(NEW));
        exchange.manager.handle_update(command);
        let mut denied = told(&mut exchange.manager).len();
        let all = usize::from(ROUTES) * usize::from(CLIENTS);
        let pages = (all - denied).div_ceil(64) + usize::from(ROUTES) / 64 * 2;
        exchange.manager.flush_poll_budget = std::time::Duration::ZERO;
        super::super::super::distribution_window::untimed_window(&mut exchange.manager);
        let most = (2 * pages + 8) * exchange.manager.distribution_window_limits.messages;
        let mut events = exchange.manager.route_events_tx.subscribe();
        let members = exchange.members.clone();
        let (primary, mut feeds) = (exchange.primary, exchange.feeds);
        let actor = tokio::spawn(exchange.manager.run_actor());
        let (mut sent, mut turns, mut reloaded) = (0_u32, 0, None);
        while denied < all {
            loop {
                let update = if case == "second reload" && sent == 3_000 {
                    let (command, answer) = reload_command(&members, &deny(NEW + 1));
                    reloaded = Some(answer);
                    command
                } else if case == "sessions" && sent % 700 == 699 {
                    RibUpdate::PeerDown {
                        peer: source(2),
                        session_id: 0,
                    }
                } else {
                    paths(ROUTES..ROUTES + 1, 100 + sent % 2)
                };
                if primary.try_send(update).is_err() {
                    break;
                }
                sent += 1;
            }
            tokio::task::yield_now().await;
            turns += 1;
            assert!(turns <= most, "{case}: {denied} of {all} in {turns} turns");
            while let Ok(event) = events.try_recv() {
                denied += usize::from(event.event_type == RouteEventType::PolicyFiltered);
            }
            for feed in feeds.iter_mut().skip(usize::from(case == "full writer")) {
                while feed.try_recv().is_ok() {}
            }
        }
        assert_eq!(denied, all, "{case}");
        assert!(case != "second reload" || reloaded.is_some(), "too early");
        drop((primary, feeds));
        actor.await.unwrap();
        crate::loc_rib::TEST_PAGE_ROWS.set(1024);
    }
}

/// A client of a group hears of a denial that comes and ends while its writer
/// is full. The record of a client without a group follows its writer.
#[test]
fn a_full_client_hears_of_a_short_denial_only_in_a_group() {
    let mut heard = Vec::new();
    for alone in [false, true] {
        let mut exchange = installed(TRANSPARENT, 3, 8, 1, |_, _| false, &deny(OLD));
        let peer = exchange.members[1];
        let manager = &mut exchange.manager;
        manager.handle_peer_slow_state(peer, alone);
        assert_eq!(manager.grouped_member_of(peer).is_none(), alone);
        manager.route_event_history.clear();
        let writer = manager.outbound_peers[&peer].clone();
        while writer.try_send(OutboundRouteUpdate::default()).is_ok() {}
        for pref in [DENIED, 100] {
            manager.handle_update(paths(3..4, pref));
            drain_route_chunks(manager);
            while manager.advance_denial_scans() {}
        }
        let events = told(manager);
        heard.push([exchange.members[0], peer].map(|peer| {
            let of_peer = events.iter().filter(|event| event.0 == peer.addr());
            of_peer.count()
        }));
    }
    assert_eq!(heard, [[1, 1], [1, 0]]);
}

/// Clients of one group that move together again and again while a selection
/// hold keeps their events back need the last two tables that they left. The
/// hold keeps back all but local paths, so those are the denied ones.
#[tokio::test(start_paused = true)]
async fn a_hold_keeps_no_table_that_no_client_needs() {
    const CLIENTS: u8 = 8;
    const ROWS: u16 = 64;
    let family = (Afi::Ipv4, Safi::Unicast);
    for hold in [false, true] {
        let mut exchange = installed(TRANSPARENT, CLIENTS, ROWS, 1, |_, _| true, &deny(OLD));
        let members = exchange.members.clone();
        if hold {
            let (_, rx) = mpsc::channel(1);
            let empty = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
            let manager = std::mem::replace(&mut exchange.manager, empty);
            exchange.manager = manager.with_selection_deferral(SelectionDeferralConfig {
                timeout: std::time::Duration::from_mins(2),
                waiters: vec![SelectionDeferralWaiterConfig {
                    peer: source(9).into(),
                    families: vec![family],
                }],
            });
            for message in receive_only_waiter(source(9), 1, &[family]) {
                exchange.manager.handle_update(message);
            }
        }
        for i in 0..ROWS {
            let route = local_route(Prefix::V4(prefix(ROWS + i)), DENIED);
            inject_local(&mut exchange.manager, route);
        }
        drain_route_chunks(&mut exchange.manager);
        let manager = &mut exchange.manager;
        assert_eq!(manager.held_unicast(), [hold, false]);
        while manager.advance_denial_scans() {}
        let mut kept = Vec::new();
        for n in 1..=12 {
            let (command, mut answer) = reload_command(&members, &deny(OLD + n));
            manager.handle_update(command);
            assert_eq!(answer.try_recv().unwrap().unwrap(), []);
            // As many turns as the pages want.
            while manager.advance_denial_scans() {}
            kept.push(manager.left_denials());
        }
        // The first table that they left has twice as many rows as the others.
        let most = if hold { 3 * usize::from(ROWS) } else { 0 };
        assert!(
            kept.iter().all(|&rows| rows <= most),
            "hold {hold}: {kept:?}"
        );
    }
}

/// The pages that free old tables also go on with the events.
#[test]
fn old_tables_are_freed_beside_the_events() {
    const CLIENTS: u8 = 8;
    const ROWS: u16 = 1024;
    let mut exchange = installed(TRANSPARENT, CLIENTS, ROWS, 1, |_, _| true, &deny(OLD));
    let members = exchange.members.clone();
    let manager = &mut exchange.manager;
    for (&peer, tag) in members.iter().zip(OLD + 100..) {
        let moved = manager.replace_peer_export_policy_synchronously(peer, Some(deny(tag)));
        assert!(moved.is_ok());
        while manager.advance_denial_scans() {}
    }
    crate::loc_rib::TEST_PAGE_ROWS.set(64);
    let (command, mut answer) = reload_command(&members, &deny(NEW));
    manager.handle_update(command);
    assert_eq!(answer.try_recv().unwrap().unwrap(), []);
    let mut pages = 0;
    while members.iter().any(|&peer| manager.owes_denials(peer)) {
        assert!(manager.advance_denial_scans());
        pages += 1;
    }
    // Each client reads the table on its own, and its old one has as many rows.
    let pass = usize::from(ROWS) / 64 + 1;
    assert!(pages <= usize::from(CLIENTS) * pass, "{pages} pages");
    while manager.advance_denial_scans() {}
    assert_eq!(manager.left_denials(), 0);
    crate::loc_rib::TEST_PAGE_ROWS.set(1024);
}

/// Input that denies a page or more of higher prefixes in every turn does not
/// keep a pass from ending: the next pass tells of the other family and of a
/// lower prefix. The old table goes too, also after a move during the pass.
#[test]
fn a_pass_ends_while_input_denies_higher_prefixes() {
    const ROWS: u16 = 256;
    const CLIENTS: u8 = 3;
    let free = |manager: &mut RibManager| {
        while manager.optional_destination_retirement_active() {
            manager.advance_optional_destination_retirement();
        }
    };
    for moves in [false, true] {
        let old = |i, _| i != 0;
        let mut exchange = installed(PER_CLIENT_BEST, CLIENTS, ROWS, 1, old, &deny(OLD));
        let members = exchange.members.clone();
        move_in_pages(&mut exchange, &community_chain(OLD + 1));
        free(&mut exchange.manager);
        while exchange.manager.advance_denial_scans() {}
        crate::loc_rib::TEST_PAGE_ROWS.set(64);
        move_in_pages(&mut exchange, &deny(NEW));
        assert!(exchange.manager.owes_denials(members[0]));
        let send = |exchange: &mut Exchange, update| {
            exchange.manager.handle_update(update);
            drain_route_chunks(&mut exchange.manager);
            exchange.read();
        };
        let mut next = ROWS;
        let mut turn = |exchange: &mut Exchange| {
            send(exchange, paths(next..next + 64, DENIED));
            next += 64;
            exchange.manager.advance_denial_scans();
        };
        turn(&mut exchange);
        // More events than one page, so none of them is told at once.
        let six: Vec<_> = (0..32).map(|i| path_key(2 * i + 1)).collect();
        let routes = six.iter().map(|&key| {
            let mut route = make_route_with_lp(prefix(0), Ipv4Addr::new(203, 0, 113, 1), DENIED);
            route.prefix = key;
            route
        });
        send(
            &mut exchange,
            test_routes_received(source(1), routes.collect()),
        );
        send(&mut exchange, paths(0..1, DENIED));
        if moves {
            free(&mut exchange.manager);
            move_in_pages(&mut exchange, &deny(NEW + 1));
            // The clients keep their numbers and go on with the pass.
            assert_eq!(exchange.manager.needed_left_denials(), 0);
            assert!(exchange.manager.owes_denials(members[0]));
        }
        let all = (six.len() + 1) * usize::from(CLIENTS);
        let lasting: HashSet<_> = six.into_iter().chain([Prefix::V4(prefix(0))]).collect();
        let (mut events, mut turns) = (0, 0);
        while events < all {
            turn(&mut exchange);
            turns += 1;
            assert!(turns <= 200, "moves {moves}: {events} of {all}");
            let new = told(&mut exchange.manager);
            events += new
                .iter()
                .filter(|event| lasting.contains(&event.2))
                .count();
        }

        assert_eq!(events, all);
        assert_eq!(exchange.manager.needed_left_denials(), 0);
        crate::loc_rib::TEST_PAGE_ROWS.set(1024);
    }
}

/// A page that frees an old table frees no more denied paths than it has room
/// for, however many one prefix has.
#[test]
fn a_page_bounds_the_denied_paths_that_it_frees() {
    const ROWS: u16 = 64;
    const SOURCES: u8 = 48;
    let mut exchange = installed(TRANSPARENT, 1, ROWS, SOURCES, |_, _| true, &deny(OLD));
    let peer = exchange.members[0];
    let manager = &mut exchange.manager;
    let moved = manager.replace_peer_export_policy_synchronously(peer, Some(deny(NEW)));
    assert!(moved.is_ok());
    crate::loc_rib::TEST_PAGE_ROWS.set(32);
    let mut left = manager.left_denials();
    assert_eq!(left, usize::from(ROWS) * usize::from(SOURCES));
    while manager.advance_denial_scans() {
        let freed = left - manager.left_denials();
        assert!(freed <= 32, "{freed} paths in a page");
        left -= freed;
    }
    assert_eq!(left, 0);
    crate::loc_rib::TEST_PAGE_ROWS.set(1024);
}

/// Readiness gets a turn at each denied path, also if the client was told of
/// all of them before.
#[test]
fn a_page_answers_readiness_between_the_paths_that_it_skips() {
    const SOURCES: u8 = 200;
    let mut exchange = installed(TRANSPARENT, 1, 1, SOURCES, |_, _| true, &deny(OLD));
    let peer = exchange.members[0];
    let manager = &mut exchange.manager;
    let moved = manager.replace_peer_export_policy_synchronously(peer, Some(deny(NEW)));
    assert!(moved.is_ok());
    manager.route_event_history.clear();
    let before = checkpoint_count();
    assert!(manager.advance_denial_scans());
    let checkpoints = checkpoint_count() - before;
    assert_eq!(told(manager), []);
    assert!(checkpoints >= usize::from(SOURCES), "{checkpoints}");
}
