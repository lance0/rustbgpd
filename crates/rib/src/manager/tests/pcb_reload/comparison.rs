//! The old and new tables of a reload, compared while the new one is built.
//! Every move that a test commits this way is also checked against the walk
//! of both tables that it replaces.
use super::pages::Pending;
use super::*;
use crate::loc_rib::TEST_PAGE_ROWS;
use crate::manager::slice_timing::{checkpoint_count, group_work};

fn compared() -> [usize; 2] {
    ["reload_compared_rows", "reload_old_slots"]
        .map(|stage| group_work().get(stage).copied().unwrap_or(0))
}

/// The path of `source` for row `i`, best from the lowest source on.
fn path(i: u16, source: u8, med: u32) -> Route {
    let pref = 400 - 50 * u32::from(source);
    let mut route = make_route_with_lp(prefix(i), source_address(source), pref);
    AttrSet::edit(&mut route.attributes, |attrs| {
        attrs.push(PathAttribute::Med(med));
    });
    route
}

fn send(exchange: &mut Exchange, source: u8, rows: std::ops::Range<u16>, med: u32) {
    let routes = rows.map(|i| path(i, source, med)).collect();
    let peer = peer_v4(source_address(source));
    let update = test_routes_received(peer, routes);
    exchange.manager.handle_update(update);
    drain_route_chunks(&mut exchange.manager);
}

/// `clients` and a paged reload of all of them that has not staged a row.
fn reloading(clients: u8, rows: u16) -> (Exchange, Pending) {
    let mut exchange = installed(clients, rows);
    let response = start_reload(&mut exchange, NEW);
    (exchange, response)
}

fn installed(clients: u8, rows: u16) -> Exchange {
    let ids: Vec<u8> = (1..=clients).collect();
    let mut exchange = Exchange::with_clients(&community_chain(OLD), &ids, PER_CLIENT_BEST);
    for source in 1..=3 {
        send(&mut exchange, source, 0..rows, 0);
        exchange.read();
    }
    exchange.manager.first_group_build_min_routes = 1;
    exchange
}

fn start_reload(exchange: &mut Exchange, tag: u32) -> Pending {
    let (command, response) = pages::reload_command(&exchange.members, &community_chain(tag));
    exchange.manager.handle_update(command);
    assert!(exchange.manager.first_group_build.is_some());
    response
}

fn finish(exchange: &mut Exchange) {
    while exchange.manager.first_group_build.is_some() {
        exchange.manager.advance_first_group_build();
    }
    exchange.read();
}

/// The best path's own source holds the second one. A change that only it
/// sees, on rows that were compared already, still reaches it.
#[test]
fn a_second_path_that_changes_between_pages_reaches_its_client() {
    TEST_PAGE_ROWS.set(256);
    let (mut exchange, mut response) = reloading(3, 2048);
    for med in 1..=12 {
        exchange.manager.advance_first_group_build();
        send(&mut exchange, 2, 0..200, med);
    }
    assert!(exchange.manager.first_group_build.is_some());
    // The last path of client 1 is gone, and another gets the third best.
    let mut gone = test_routes_received(peer_v4(source_address(2)), vec![]);
    let RibUpdate::RoutesReceived { withdrawn, .. } = &mut gone else {
        unreachable!()
    };
    withdrawn.extend((0..50).map(|i| (Prefix::V4(prefix(i)), 0)));
    exchange.manager.handle_update(gone);
    drain_route_chunks(&mut exchange.manager);
    finish(&mut exchange);
    assert_eq!(response.try_recv().unwrap().unwrap(), []);
    assert_paced_fallbacks(&exchange.manager.metrics, &[]);
    assert_eq!(exchange.wire[0].len(), 2048);
    for i in 0..2048 {
        let (source, attributes, _) = &exchange.wire[0][&(Prefix::V4(prefix(i)), 0)];
        let (expected, med) = match i {
            0..50 => (3, 0),
            50..200 => (2, 12),
            _ => (2, 0),
        };
        assert_eq!(*source, peer_v4(source_address(expected)), "row {i}");
        assert!(attributes.contains(&PathAttribute::Med(med)), "row {i}");
        let communities = |attr: &PathAttribute| matches!(attr, PathAttribute::Communities(tags) if tags.contains(&NEW));
        assert!(attributes.iter().any(communities), "row {i}");
    }
}

/// A comparison that loses its old table with changed rows still unread must
/// not hold the build: no page can compare those rows any more.
#[test]
fn a_comparison_whose_old_table_is_gone_retires_with_rows_pending() {
    TEST_PAGE_ROWS.set(256);
    let (mut exchange, _response) = reloading(3, 2048);
    let old = exchange
        .manager
        .grouped_member_of(exchange.members[0])
        .unwrap();
    for source in 1..=3 {
        send(&mut exchange, source, 0..600, 1);
    }
    let logged = exchange.manager.group_ribs[&old]
        .inventory_log
        .as_ref()
        .map_or(0, crate::fast_hash::ShardedMap::len);
    assert!(logged > 256, "{logged}");
    // This turn moves the log into the comparison and compares one page,
    // leaving the rest for later turns.
    exchange.manager.advance_first_group_build();
    assert!(exchange.manager.first_group_build.is_some());
    for peer in exchange.members.clone() {
        exchange.manager.handle_update(RibUpdate::PeerDown {
            peer,
            session_id: 0,
        });
    }
    assert!(!exchange.manager.group_ribs.contains_key(&old));
    let mut turns = 0;
    while exchange.manager.first_group_build.is_some() {
        turns += 1;
        assert!(turns < 512, "the build never retired");
        exchange.manager.advance_first_group_build();
    }
}

/// Input keeps writing to the old table for as long as its clients stay on
/// it. An abandoned build must not leave it a log that nobody reads.
#[test]
fn an_abandoned_comparison_leaves_no_log_behind() {
    TEST_PAGE_ROWS.set(256);
    for turns in [0, 1, 5] {
        let (mut exchange, mut response) = reloading(3, 2048);
        let old = exchange.manager.grouped_member_of(exchange.members[0]);
        let old = old.unwrap();
        for _ in 0..turns {
            exchange.manager.advance_first_group_build();
        }
        assert!(exchange.manager.group_ribs[&old].inventory_log.is_some());
        exchange.manager.vrp_table = Some(Arc::new(rustbgpd_rpki::VrpTable::new(vec![])));
        while exchange.manager.first_group_retiring_slots().is_none() {
            assert!(exchange.manager.group_ribs[&old].inventory_log.is_some());
            exchange.manager.advance_first_group_build();
        }
        assert!(exchange.manager.group_ribs[&old].inventory_log.is_none());
        finish(&mut exchange);
        assert!(response.try_recv().unwrap().is_ok());
        assert_paced_fallbacks_where(
            &exchange.manager.metrics,
            |job| job == "reload_build",
            &[("reload_build", "source_changed", 1.0)],
        );
    }
}

/// A source that leaves during the build has no row in the new table, but
/// its corrections stay in a comparison that is refused, empty or not. Pages
/// release them with the rest, and also the control rules, here one for every
/// other row.
#[test]
fn a_refused_move_releases_all_it_holds_in_pages() {
    const ROWS: u16 = 4096;
    TEST_PAGE_ROWS.set(256);
    // The new policy denies the paths of source 1, and the next best path of
    // those rows has other control communities. One such row leaves the
    // comparison current. More than a page of them stop it, and then nothing
    // removes what it holds.
    for refused in [1, 1536] {
        let ids = [1, 2, 3, 4];
        let mut exchange = Exchange::with_clients(&community_chain(OLD), &ids, PER_CLIENT_BEST);
        let routes = (0..refused).map(|i| {
            let mut route = path(i, 1, 0);
            AttrSet::edit(&mut route.attributes, |attrs| {
                attrs.push(PathAttribute::Communities(vec![64601]));
            });
            route
        });
        let update = test_routes_received(peer_v4(source_address(1)), routes.collect());
        exchange.manager.handle_update(update);
        drain_route_chunks(&mut exchange.manager);
        send(&mut exchange, 2, 0..refused, 0);
        for source in [3, 4] {
            let routes = (refused..ROWS).map(|i| {
                let mut route = path(i, source, 0);
                AttrSet::edit(&mut route.attributes, |attrs| {
                    attrs.push(PathAttribute::Communities(vec![100 + u32::from(i)]));
                });
                route
            });
            let update = test_routes_received(peer_v4(source_address(source)), routes.collect());
            exchange.manager.handle_update(update);
            drain_route_chunks(&mut exchange.manager);
            exchange.read();
        }
        let new = denying(NEW, |entry| entry.match_local_pref_ge = Some(350));
        let manager = &mut exchange.manager;
        manager.first_group_build_min_routes = 1;
        let (reply, mut response) = oneshot::channel();
        manager.handle_update(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
            replacements: batch_replacements(&exchange.members, &new),
            reply,
        });
        // Read the whole table, so that source 3 has its corrections.
        for _ in 0..ROWS.next_power_of_two() / 256 {
            manager.advance_first_group_build();
        }
        assert!(manager.first_group_build.is_some());
        let mut gone = test_routes_received(peer_v4(source_address(3)), vec![]);
        let RibUpdate::RoutesReceived { withdrawn, .. } = &mut gone else {
            unreachable!()
        };
        withdrawn.extend((refused..ROWS).map(|i| (Prefix::V4(prefix(i)), 0)));
        manager.handle_update(gone);
        drain_route_chunks(manager);
        while manager.first_group_build.is_some() {
            manager.advance_first_group_build();
        }
        assert_eq!(response.try_recv().unwrap().unwrap(), exchange.members);
        assert!(manager.refused_inventory_rows_remaining().is_some());
        let mut last = manager.refused_rules_remaining();
        assert!(last > 256, "{last}");
        while manager.optional_destination_retirement_active() {
            let page = manager.advance_optional_destination_retirement();
            assert!((1..=256).contains(&page), "{page}");
            let left = manager.refused_rules_remaining();
            assert!(last - left <= 256, "{last} {left}");
            last = left;
        }
        assert_eq!(last, 0);
    }
}

/// The turn that moves the clients compares its own last page and nothing
/// again. No turn compares more than one page of staged rows, one of changed
/// rows and one of the old table, however many clients move.
#[test]
fn every_row_is_compared_once_in_its_page() {
    const ROWS: u16 = 8192;
    let work = [8, 32].map(|clients| {
        let (mut exchange, mut response) = reloading(clients, ROWS);
        let manager = &mut exchange.manager;
        let (mut most, mut last) = (0, [0; 2]);
        let start = compared();
        while manager.first_group_build.is_some() {
            let (before, visits) = (compared(), checkpoint_count());
            manager.advance_first_group_build();
            let after = compared();
            last = [after[0] - before[0], after[1] - before[1]];
            assert!(last[0] <= 2 * 1024 && last[1] <= 1024, "{last:?}");
            if manager.first_group_build.is_some() {
                most = most.max(checkpoint_count() - visits);
            }
        }
        assert_eq!(response.try_recv().unwrap().unwrap(), []);
        eprintln!("clients={clients} longest page={most} last turn={last:?}");
        assert!(last[0] <= 1024, "{last:?}");
        assert!(most <= 8192, "{most}");
        let total = compared();
        [total[0] - start[0], total[1] - start[1], most]
    });
    assert_eq!(work[0], work[1]);
    assert_eq!(work[0][0], usize::from(ROWS));
}

/// No page hashes again what the pages before it collected: not the control
/// rules, one for every route here and more that input brings during the
/// build, and not the routes to withdraw or those with a denied path, which a
/// denial of all of them makes of the whole table. Those sets split once, and
/// then a page grows one part of each. For the rules, this bounds the hashes,
/// not the entries that a page moves when their index grows: it moves all.
#[test]
fn no_page_hashes_again_what_the_others_collected() {
    const ROWS: u16 = 30 * 1024;
    let send = |exchange: &mut Exchange, rows: std::ops::Range<u16>| {
        let routes = rows.map(|i| {
            let mut route = path(i, 3, 0);
            AttrSet::edit(&mut route.attributes, |attrs| {
                attrs.push(PathAttribute::Communities(vec![100 + u32::from(i)]));
            });
            route
        });
        let update = test_routes_received(peer_v4(source_address(3)), routes.collect());
        exchange.manager.handle_update(update);
        drain_route_chunks(&mut exchange.manager);
        exchange.read();
    };
    let deny_all = denying(NEW, |entry| entry.match_local_pref_ge = Some(1));
    let denied_before = denying(OLD, |entry| entry.match_local_pref_ge = Some(1));
    for (old, policy, denies) in [
        (community_chain(OLD), community_chain(NEW), false),
        (community_chain(OLD), deny_all.clone(), true),
        (denied_before, deny_all, true),
    ] {
        let mut exchange = Exchange::with_clients(&old, &[1, 2], PER_CLIENT_BEST);
        for start in (0..ROWS).step_by(1024) {
            send(&mut exchange, start..start + 1024);
        }
        exchange.manager.first_group_build_min_routes = 1;
        let (reply, mut response) = oneshot::channel();
        exchange
            .manager
            .handle_update(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
                replacements: batch_replacements(&exchange.members, &policy),
                reply,
            });
        let hashed = || {
            let rules = group_work().get("rule_hashes").copied().unwrap_or(0);
            [rules, crate::test_support::REHASHED_KEYS.get()]
        };
        let mut rows = ROWS;
        let mut pages = 0;
        while exchange.manager.first_group_build.is_some() {
            let before = hashed();
            exchange.manager.advance_first_group_build();
            if exchange.manager.first_group_build.is_none() {
                break;
            }
            let after = hashed();
            // A page stages its rows, and compares a page of changed ones.
            assert!(after[0] - before[0] <= 2 * 1024, "{before:?} {after:?}");
            // Without rows in the new table, only its denials and these sets
            // grow, by 512 a page. All have split after page 32. One that did
            // not would move 28,672 entries later.
            pages += 1;
            let moved = after[1] - before[1];
            assert!(
                !denies || pages <= 32 || moved <= 16 * 1024,
                "page {pages}: {moved}"
            );
            if rows < ROWS + 4 * 768 {
                send(&mut exchange, rows..rows + 768);
                rows += 768;
            }
        }
        assert_eq!(rows, ROWS + 4 * 768);
        assert_eq!(response.try_recv().unwrap().unwrap(), []);
        assert_paced_fallbacks_where(&exchange.manager.metrics, |job| job == "reload_build", &[]);
    }
}

/// A client that keeps its policy can have the best path of a route, and be
/// kept from the next best one. The move of the others is still compared.
#[test]
fn a_client_that_stays_can_own_the_best_path() {
    let clients = [1, 2, 3];
    let mut exchange = Exchange::with_clients(&community_chain(OLD), &clients, PER_CLIENT_BEST);
    for source in [1, 2] {
        let mut route = path(1, source, 0);
        if source == 2 {
            AttrSet::edit(&mut route.attributes, |attrs| {
                attrs.push(PathAttribute::Communities(vec![64601]));
            });
        }
        let peer = peer_v4(source_address(source));
        let update = test_routes_received(peer, vec![route]);
        exchange.manager.handle_update(update);
        drain_route_chunks(&mut exchange.manager);
        exchange.read();
    }
    let manager = &mut exchange.manager;
    manager.first_group_build_min_routes = 1;
    let (reply, mut response) = oneshot::channel();
    manager.handle_update(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
        replacements: batch_replacements(&exchange.members[1..], &community_chain(NEW)),
        reply,
    });
    assert!(manager.first_group_build.is_some());
    finish(&mut exchange);
    assert_eq!(response.try_recv().unwrap().unwrap(), []);
    assert!(exchange.wire[0].is_empty());
    for wire in &exchange.wire[1..] {
        let (_, attrs, _) = &wire[&(Prefix::V4(prefix(1)), 0)];
        assert!(attrs.iter().any(|attr| {
            matches!(attr, PathAttribute::Communities(tags) if tags.contains(&NEW))
        }));
    }
}

/// Whatever the number of clients, no turn encodes more than the rows of its
/// own pages, or moves the rows of the pages before it to a larger list. The
/// last one copies no client's own rows. A new policy can also give every
/// best path to a source that had none, and input can add routes meanwhile.
#[test]
fn no_turn_encodes_or_moves_what_other_pages_did() {
    const ADDED: u16 = 512;
    let work = || {
        ["encoded_rows", "reload_rows_moved", "own_row_copies"]
            .map(|stage| group_work().get(stage).copied().unwrap_or(0))
    };
    let deny_best = denying(NEW, |entry| entry.match_local_pref_ge = Some(350));
    for (rows, policy, batches) in [
        (8 * 1024, community_chain(NEW), 0),
        (32 * 1024, community_chain(NEW), 0),
        (8 * 1024, deny_best, 0),
        (8 * 1024, community_chain(NEW), 4),
    ] {
        let most = [8, 32].map(|clients| {
            let mut exchange = installed(clients, rows);
            let (command, mut response) = pages::reload_command(&exchange.members, &policy);
            exchange.manager.handle_update(command);
            let mut most = [0; 3];
            let mut added = (rows..).step_by(ADDED.into()).take(batches);
            let start = work();
            while exchange.manager.first_group_build.is_some() {
                let before = work();
                exchange.manager.advance_first_group_build();
                let after = work();
                most = [0, 1, 2].map(|i| most[i].max(after[i] - before[i]));
                if let Some(first) = added.next() {
                    for source in 1..=3 {
                        send(&mut exchange, source, first..first + ADDED, 0);
                    }
                }
            }
            assert_eq!(added.next(), None);
            assert_eq!(response.try_recv().unwrap().unwrap(), []);
            assert_paced_fallbacks_where(
                &exchange.manager.metrics,
                |job| job == "reload_build",
                &[],
            );
            // Each row once for all clients and once for its own source.
            if batches == 0 {
                assert_eq!(work()[0] - start[0], 2 * usize::from(rows));
            }
            most
        });
        eprintln!("rows={rows} batches={batches} most in a turn={most:?}");
        assert_eq!(most[0], most[1]);
        assert!(most[0][0] <= 4 * 1024, "{most:?}");
        assert_eq!(most[0][1..], [0, 0], "{most:?}");
    }
}

const SHORT: usize = 4096;
const LONG: usize = 65535;

/// Give every client the limit that `limits` has for it, and all of them
/// paths that are as long as their MED.
fn limit_messages(exchange: &mut Exchange, limits: &[usize]) -> Vec<Arc<LengthEncoder>> {
    let encoders: Vec<_> = (1..)
        .zip(limits)
        .map(|(owner, &limit)| LengthEncoder::new(owner, limit))
        .collect();
    for (&member, encoder) in exchange.members.iter().zip(&encoders) {
        let encoders = &mut exchange.manager.peer_export_encoders;
        encoders.insert(member, Arc::clone(encoder) as _);
    }
    encoders
}

#[track_caller]
fn assert_reload_fallbacks(exchange: &Exchange, expected: &[(&str, &str, f64)]) {
    let metrics = &exchange.manager.metrics;
    assert_paced_fallbacks_where(metrics, |job| job == "reload_build", expected);
}

/// A page compares row 7 while the path of `source` is `med` bytes long. Later
/// input can change it. Only clients that cannot take a row of their own at
/// the end are refused. A longest message that does not fit someone costs
/// one more check of the table, however many clients it does not fit.
#[test]
fn a_long_message_refuses_only_whom_it_does_not_fit() {
    const ROWS: u16 = 2048;
    TEST_PAGE_ROWS.set(256);
    let long_first = [LONG, SHORT, LONG, SHORT];
    let short_first = [SHORT, LONG, LONG, LONG];
    // Source 1 is client 1 and has all best paths. Source 2 has the paths
    // that client 1 gets instead. `checks` counts whole tables.
    for (limits, source, med, later, refused, checks) in [
        (long_first, 1, 4096, None, &[][..], 0),
        (long_first, 1, 4097, None, &[1, 3], 1),
        (long_first, 1, 5000, Some(100), &[], 1),
        (long_first, 1, 70_000, None, &[0, 1, 2, 3], 1),
        (long_first, 1, 70_000, Some(100), &[], 1),
        // Another client's own row.
        (long_first, 2, 5000, None, &[], 1),
        (long_first, 2, 70_000, None, &[0], 1),
        // No client gets the third path.
        (long_first, 3, 70_000, None, &[], 0),
        (short_first, 1, 5000, None, &[0], 2),
        (short_first, 2, 5000, None, &[0], 1),
        (short_first, 2, 5000, Some(100), &[], 1),
        // It becomes too long behind the scan.
        (long_first, 1, 100, Some(5000), &[1, 3], 1),
        (long_first, 2, 100, Some(5000), &[], 1),
    ] {
        let context = format!("{limits:?} {source} {med} {later:?}");
        let mut exchange = installed(4, ROWS);
        limit_messages(&mut exchange, &limits);
        send(&mut exchange, source, 7..8, med);
        exchange.read();
        let mut response = start_reload(&mut exchange, NEW);
        for _ in 0..9 {
            exchange.manager.advance_first_group_build();
        }
        assert!(exchange.manager.first_group_build.is_some(), "{context}");
        if let Some(med) = later {
            send(&mut exchange, source, 7..8, med);
            exchange.read();
        }
        let old = exchange.wire.clone();
        let encoded = || group_work().get("encoded_rows").copied().unwrap_or(0);
        let mut before = encoded();
        while exchange.manager.first_group_build.is_some() {
            before = encoded();
            exchange.manager.advance_first_group_build();
        }
        let work = encoded() - before;
        let pending = response.try_recv().unwrap().unwrap();
        let refused: Vec<_> = refused
            .iter()
            .map(|&n: &usize| exchange.members[n])
            .collect();
        assert_eq!(pending, refused, "{context}");
        let counted = [("reload_build", "proof_state", 1.0)];
        assert_reload_fallbacks(&exchange, if checks == 0 { &[] } else { &counted });
        // Client 1 can have its own rows checked one by one after that.
        let table = usize::from(ROWS);
        assert!(work >= checks * table, "{context}: {work}");
        assert!(work <= (checks + 1) * table + 1024, "{context}: {work}");
        exchange.read();
        for (n, wire) in exchange.wire.iter().enumerate() {
            let moved = !refused.contains(&exchange.members[n]);
            for (_, attributes, _) in wire.values() {
                let has = |attr: &PathAttribute| match attr {
                    PathAttribute::Med(med) => !moved || *med as usize <= limits[n],
                    PathAttribute::Communities(tags) => tags.contains(&NEW) == moved,
                    _ => true,
                };
                assert!(attributes.iter().all(has), "{context} client {n}");
            }
            // A row can have been too long for it under the old policy too.
            let rows = if moved { table } else { old[n].len() };
            assert_eq!(wire.len(), rows, "{context} client {n}");
        }
    }
}

/// The encoder of the pages, client 1's, takes every row. What client 2 gets
/// instead of its own best path is too long for client 2.
#[test]
fn a_long_path_for_one_client_refuses_that_client() {
    let mut exchange = installed(3, 512);
    limit_messages(&mut exchange, &[LONG, SHORT, LONG]);
    let mut gone = test_routes_received(exchange.members[0], vec![]);
    let RibUpdate::RoutesReceived { withdrawn, .. } = &mut gone else {
        unreachable!()
    };
    withdrawn.push((Prefix::V4(prefix(7)), 0));
    exchange.manager.handle_update(gone);
    send(&mut exchange, 3, 7..8, 5000);
    exchange.read();
    let mut response = start_reload(&mut exchange, NEW);
    finish(&mut exchange);
    let pending = response.try_recv().unwrap().unwrap();
    assert_eq!(pending, [exchange.members[1]]);
    assert_reload_fallbacks(&exchange, &[("reload_build", "proof_state", 1.0)]);
}

/// The longest message belongs to one build. Neither the build that starts
/// over after an overflow nor the next reload knows a row that is gone.
#[test]
fn a_new_build_forgets_the_longest_message() {
    const ROWS: u16 = 8192;
    TEST_PAGE_ROWS.set(1024);
    for overflow in [false, true] {
        let mut exchange = installed(2, ROWS);
        limit_messages(&mut exchange, &[LONG, SHORT]);
        send(&mut exchange, 1, 0..ROWS, 5000);
        exchange.read();
        let mut response = start_reload(&mut exchange, NEW);
        for _ in 0..4 {
            exchange.manager.advance_first_group_build();
        }
        // More than 4,096 changes that wait for repair start the scan over.
        for rows in [0..ROWS / 2, ROWS / 2..ROWS] {
            send(&mut exchange, 1, rows, 100);
            for _ in 0..if overflow { 0 } else { 8 } {
                exchange.manager.advance_first_group_build();
            }
        }
        finish(&mut exchange);
        assert_eq!(response.try_recv().unwrap().unwrap(), []);
        let cause = if overflow {
            "scan_repair_limit"
        } else {
            "proof_state"
        };
        let counted = [("reload_build", cause, 1.0)];
        assert_reload_fallbacks(&exchange, &counted);
        while exchange.manager.optional_destination_retirement_active() {
            exchange.manager.advance_optional_destination_retirement();
        }
        let mut response = start_reload(&mut exchange, OLD);
        finish(&mut exchange);
        assert_eq!(response.try_recv().unwrap().unwrap(), []);
        assert_reload_fallbacks(&exchange, &counted);
    }
}

/// Clients whose sessions change their encoding during the build are checked
/// against the rows, once for all that encode alike. The others are not.
#[test]
fn a_client_that_encodes_in_another_way_is_checked_apart() {
    const ROWS: u16 = 2048;
    TEST_PAGE_ROWS.set(256);
    // Each row takes eight bytes more in the other encoding.
    for (med, refused) in [(4088, &[][..]), (4089, &[2, 3])] {
        let mut exchange = installed(5, ROWS);
        let encoders = limit_messages(&mut exchange, &[SHORT; 5]);
        send(&mut exchange, 1, 7..8, med);
        exchange.read();
        let mut response = start_reload(&mut exchange, NEW);
        for _ in 0..4 {
            exchange.manager.advance_first_group_build();
        }
        encoders[2].change(SHORT, true);
        encoders[3].change(SHORT, true);
        finish(&mut exchange);
        let refused: Vec<_> = refused
            .iter()
            .map(|&n: &usize| exchange.members[n])
            .collect();
        assert_eq!(response.try_recv().unwrap().unwrap(), refused, "{med}");
        assert_reload_fallbacks(&exchange, &[]);
    }
}

/// A page of refused rows that later agree again is compared to the end.
/// The refusal limit is crossed only past a full page of them.
#[test]
fn a_page_of_refused_rows_that_are_repaired_still_moves() {
    const REFUSED: usize = crate::loc_rib::REGISTRATION_PAGE_SIZE;
    let rows = u16::try_from(REFUSED).unwrap();
    // One page serves every key, so the refusals reach the limit together.
    TEST_PAGE_ROWS.set(4096);
    let ids = [1, 2, 3, 4];
    let mut exchange = Exchange::with_clients(&community_chain(OLD), &ids, PER_CLIENT_BEST);
    let tagged: Vec<_> = (0..rows)
        .map(|i| {
            let mut route = path(i, 1, 0);
            AttrSet::edit(&mut route.attributes, |attrs| {
                attrs.push(PathAttribute::Communities(vec![64601]));
            });
            route
        })
        .collect();
    let update = test_routes_received(peer_v4(source_address(1)), tagged);
    exchange.manager.handle_update(update);
    drain_route_chunks(&mut exchange.manager);
    send(&mut exchange, 2, 0..rows, 0);
    exchange.read();
    exchange.manager.first_group_build_min_routes = 1;
    let policy = denying(NEW, |entry| entry.match_local_pref_ge = Some(350));
    let (command, mut response) = pages::reload_command(&exchange.members, &policy);
    exchange.manager.handle_update(command);
    assert!(exchange.manager.first_group_build.is_some());
    // Hold the commit while the page of refusals is compared.
    let held = test_routes_received(peer_v4(source_address(3)), vec![]);
    exchange.manager.handle_update(held);
    exchange.manager.advance_first_group_build();
    assert!(exchange.manager.first_group_build.is_some());
    drain_route_chunks(&mut exchange.manager);
    // Withdrawing the denied paths makes both tables agree on the row.
    let mut gone = test_routes_received(peer_v4(source_address(1)), vec![]);
    let RibUpdate::RoutesReceived { withdrawn, .. } = &mut gone else {
        unreachable!()
    };
    withdrawn.extend((0..rows).map(|i| (Prefix::V4(prefix(i)), 0)));
    exchange.manager.handle_update(gone);
    drain_route_chunks(&mut exchange.manager);
    finish(&mut exchange);
    assert_eq!(response.try_recv().unwrap().unwrap(), []);
    assert_paced_fallbacks_where(&exchange.manager.metrics, |job| job == "reload_build", &[]);
}

/// Two pages of distinct control rules on rows that stay in the new table
/// reach its size plus one page of unused rules and still commit.
#[test]
fn a_page_of_unused_control_rules_still_commits() {
    const ROWS: u16 = 32;
    const PAGE: usize = 32;
    TEST_PAGE_ROWS.set(PAGE);
    let mut exchange = Exchange::with_clients(&community_chain(OLD), &[1, 2, 3], PER_CLIENT_BEST);
    for source in 1..=3 {
        send(&mut exchange, source, 0..ROWS, 0);
        exchange.read();
    }
    exchange.manager.first_group_build_min_routes = 1;
    let (command, mut response) = pages::reload_command(&exchange.members, &community_chain(NEW));
    exchange.manager.handle_update(command);
    assert!(exchange.manager.first_group_build.is_some());
    // Hold the commit while discovery and every retag page run.
    let held = test_routes_received(peer_v4(source_address(3)), vec![]);
    exchange.manager.handle_update(held);
    let mut turns = 0;
    while exchange.manager.loc_rib.registration_scan_status()
        != crate::loc_rib::RegistrationScanStatus::Ready
    {
        turns += 1;
        assert!(turns < 256, "discovery never finished");
        exchange.manager.advance_first_group_build();
    }
    for batch in 0..2u32 {
        let routes: Vec<_> = (0..ROWS)
            .map(|i| {
                let control = 64601 + batch * u32::from(ROWS) + u32::from(i);
                let mut route = path(i, 1, 0);
                AttrSet::edit(&mut route.attributes, |attrs| {
                    attrs.push(PathAttribute::Communities(vec![control]));
                });
                route
            })
            .collect();
        let update = test_routes_received(peer_v4(source_address(1)), routes);
        exchange.manager.handle_update(update);
        drain_route_chunks(&mut exchange.manager);
        let held = test_routes_received(peer_v4(source_address(3)), vec![]);
        exchange.manager.handle_update(held);
        exchange.manager.advance_first_group_build();
    }
    drain_route_chunks(&mut exchange.manager);
    finish(&mut exchange);
    assert_eq!(response.try_recv().unwrap().unwrap(), []);
    assert_paced_fallbacks_where(&exchange.manager.metrics, |job| job == "reload_build", &[]);
}
