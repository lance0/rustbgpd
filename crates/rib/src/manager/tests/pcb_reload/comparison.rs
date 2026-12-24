//! The old and new tables of a reload, compared while the new one is built.
//! Every move that a test commits this way is also checked against the walk
//! of both tables that it replaces.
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
fn reloading(
    clients: u8,
    rows: u16,
) -> (
    Exchange,
    oneshot::Receiver<Result<Vec<PeerId>, crate::RibCommandError>>,
) {
    let ids: Vec<u8> = (1..=clients).collect();
    let mut exchange = Exchange::with_clients(&community_chain(OLD), &ids, PER_CLIENT_BEST);
    for source in 1..=3 {
        send(&mut exchange, source, 0..rows, 0);
        exchange.read();
    }
    let manager = &mut exchange.manager;
    manager.first_group_build_min_routes = 1;
    let (reply, response) = oneshot::channel();
    manager.handle_update(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
        replacements: batch_replacements(&exchange.members, &community_chain(NEW)),
        reply,
    });
    assert!(manager.first_group_build.is_some());
    (exchange, response)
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
