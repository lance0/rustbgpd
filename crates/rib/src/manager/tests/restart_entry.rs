//! Ordinary graceful restart leaves every retained path in its normal rank.
//!
//! `full_restart_entry` re-selects and distributes every retained key, which
//! is the reference these tests compare with.

use super::exportability::{MockExactExportEncoder, ReusableExactExportEncoder};
use super::lifecycle::test_peer_up;
use super::source_departure::selection_work;
use super::timer_cutoffs::{llgr_end, received, restart};
use super::*;
use crate::manager::slice_timing::group_work;
use rustbgpd_rpki::{VrpEntry, VrpTable};

mod during_release;
mod families;
mod limits;
mod oracle;
mod pages;
mod refusals;

const SOURCE: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 1);
const OTHER: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 2);
const THIRD: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 3);
const FAMILY: (Afi, Safi) = (Afi::Ipv4, Safi::Unicast);

fn prefix(row: u32) -> Ipv4Prefix {
    Ipv4Prefix::new(Ipv4Addr::from(0x0a00_0000 + (row << 8)), 24)
}

/// The IPv6 prefix that a source with both families sends beside `prefix`.
fn ipv6_of(prefix: Prefix) -> Prefix {
    let Prefix::V4(prefix) = prefix else {
        unreachable!()
    };
    let address = Ipv6Addr::from(0x2001_0db8 << 96 | u128::from(u32::from(prefix.addr)) << 64);
    Prefix::V6(Ipv6Prefix::new(address, 64))
}

fn ipv6_route(route: &Route) -> Route {
    let IpAddr::V4(next_hop) = route.next_hop else {
        unreachable!()
    };
    Route {
        prefix: ipv6_of(route.prefix),
        next_hop: IpAddr::V6(next_hop.to_ipv6_mapped()),
        ..route.clone()
    }
}

fn with_ipv6(mut routes: Vec<Route>) -> Vec<Route> {
    let twins: Vec<_> = routes.iter().map(ipv6_route).collect();
    routes.extend(twins);
    routes
}

fn client(index: u32) -> Ipv4Addr {
    Ipv4Addr::from(0xc000_0201 + index)
}

/// Every field a read or a receiver can see.
fn seen(route: &Route) -> String {
    format!(
        "{} {} {} {} {:?} stale={} llgr={} {:?} {:?}",
        route.prefix,
        route.peer,
        route.path_id,
        route.next_hop,
        route.attributes.iter().collect::<Vec<_>>(),
        route.is_stale,
        route.status.is_llgr_stale(),
        route.validation_state,
        route.aspa_state,
    )
}

/// How a receiver's advertisements are chosen.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Receives {
    Winner,
    AddPath,
    ClientBest,
}

fn peer_up(
    address: Ipv4Addr,
    session_id: u64,
    receives: Receives,
    outbound: mpsc::Sender<OutboundRouteUpdate>,
) -> RibUpdate {
    let mut up = test_peer_up(peer_v4(address), session_id, outbound);
    let RibUpdate::PeerUp {
        per_client_best,
        add_path_send_families,
        ..
    } = &mut up
    else {
        unreachable!()
    };
    match receives {
        Receives::Winner => {}
        Receives::AddPath => *add_path_send_families = add_path_limits(ipv4_sendable(), 2),
        Receives::ClientBest => *per_client_best = true,
    }
    up
}

fn new_manager() -> RibManager {
    let (_tx, rx) = mpsc::channel(16);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    manager.outbound_row_credit_override = None;
    super::distribution_window::untimed_window(&mut manager);
    manager
}

fn join(
    manager: &mut RibManager,
    index: u32,
    receives: Receives,
) -> mpsc::Receiver<OutboundRouteUpdate> {
    let address = client(index);
    manager.handle_update(RibUpdate::SetPeerExportEncoder {
        peer: peer_v4(address),
        session_id: 1,
        encoder: ReusableExactExportEncoder::new(u64::from(index) + 1, 1),
    });
    let (tx, rx) = mpsc::channel(4096);
    manager.handle_update(peer_up(address, 1, receives, tx));
    rx
}

fn announce(manager: &mut RibManager, source: Ipv4Addr, routes: Vec<Route>) {
    register_test_peer(manager, peer_v4(source), 1);
    manager.handle_update(received(source, 1, routes));
    drain_route_chunks(manager);
}

fn rows(source: Ipv4Addr, count: u32, preference: u32) -> Vec<Route> {
    (0..count)
        .map(|row| make_route_with_lp(prefix(row), source, preference))
        .collect()
}

fn tagged(mut route: Route, community: u32) -> Route {
    let mut attributes: Vec<_> = route.attributes.iter().cloned().collect();
    attributes.push(PathAttribute::Communities(vec![community]));
    route.attributes = AttrSet::new(attributes);
    route
}

/// Prefixes re-selected and rows staged by `work`.
fn entry_work(work: impl FnOnce()) -> [usize; 2] {
    let staged = || group_work().get("group_staged_key").copied().unwrap_or(0);
    let before = [selection_work(), staged()];
    work();
    [selection_work() - before[0], staged() - before[1]]
}

fn best(manager: &RibManager, row: u32) -> &Route {
    manager.loc_rib.get(&Prefix::V4(prefix(row))).unwrap()
}

#[test]
fn a_status_only_restart_wakes_fib_readers_without_a_selection_pass() {
    let mut manager = new_manager();
    announce(&mut manager, SOURCE, rows(SOURCE, 1, 100));
    let mut wake = manager.subscribe_fib_candidate_changes();
    let work = entry_work(|| manager.handle_update(restart(SOURCE, 1, 120, 360)));
    assert!(best(&manager, 0).is_stale);
    assert_eq!(work, [0, 0]);
    assert_eq!(
        fib_candidate_changes(&mut wake),
        [None],
        "a status-only restart asks for full recovery"
    );
}

/// Neither the table nor the client count buys any selection or staging.
#[test]
fn unchanged_rows_cost_no_selection_and_no_staging() {
    let mut measured = Vec::new();
    for other_wins in [false, true] {
        for count in [4096, 16_384] {
            for clients in [8, 32] {
                let mut manager = new_manager();
                let mut out: Vec<_> = (0..clients)
                    .map(|index| join(&mut manager, index, Receives::Winner))
                    .collect();
                announce(&mut manager, SOURCE, rows(SOURCE, count, 100));
                if other_wins {
                    announce(&mut manager, OTHER, rows(OTHER, count, 200));
                }
                for rx in &mut out {
                    while rx.try_recv().is_ok() {}
                }
                let mut wake = manager.subscribe_fib_candidate_changes();

                let work = entry_work(|| {
                    manager.handle_update(restart(SOURCE, 1, 120, 360));
                    drain_source_departure(&mut manager);
                });
                measured.push((other_wins, count, clients, work));

                assert!(
                    !fib_candidate_changes(&mut wake).is_empty(),
                    "the FIB re-reads its candidates"
                );
                assert!(out.iter_mut().all(|rx| rx.try_recv().is_err()));
                let rib = &manager.ribs[&peer_v4(SOURCE)];
                assert_eq!(rib.gr_stale_family_len(FAMILY), count as usize);
                assert!((0..count).all(|row| best(&manager, row).is_stale != other_wins));
            }
        }
    }
    assert!(
        measured.iter().all(|(.., work)| *work == [0, 0]),
        "(another source wins, rows, clients, [selected, staged]): {measured:?}"
    );
}

/// A family that skips the restart phase is re-selected once, by its
/// promotion, and not by the mark before it. That holds for a source with
/// the only paths and for one that wins over another.
#[tokio::test(start_paused = true)]
async fn direct_long_lived_stale_selects_each_row_once() {
    let count = 4096;
    let run = |full: bool, contested: bool| {
        let mut manager = new_manager();
        manager.full_restart_entry = full;
        let _plain = join(&mut manager, 0, Receives::Winner);
        let mut routes = rows(SOURCE, count, 100);
        // The last row may not be kept past the restart (RFC 9494).
        routes.last_mut().unwrap().attributes =
            AttrSet::new(vec![PathAttribute::Communities(vec![
                rustbgpd_wire::COMMUNITY_NO_LLGR,
            ])]);
        announce(&mut manager, SOURCE, routes);
        if contested {
            announce(&mut manager, OTHER, rows(OTHER, count, 50));
        }
        let [selected, _] = entry_work(|| {
            manager.handle_update(llgr_end(SOURCE));
            drain_source_departure(&mut manager);
        });
        let source = peer_v4(SOURCE);
        let deadline = manager
            .llgr_stale_deadlines
            .get(&(source, Afi::Ipv4, Safi::Unicast))
            .copied();
        assert_eq!(
            deadline,
            Some(tokio::time::Instant::now() + Duration::from_secs(10))
        );
        assert!(!manager.gr_stale_deadlines.contains_key(&source));
        let kept = count as usize - 1;
        let promoted = |route: &&Route| route.status.is_llgr_stale() && route.peer == source;
        assert_eq!(manager.ribs[&source].iter().filter(promoted).count(), kept);
        assert_eq!(
            manager.loc_rib.iter().filter(promoted).count(),
            if contested { 0 } else { kept }
        );
        // The removed row has left the gauges too.
        let label = source.to_string();
        let gauge = |name, labels: &[_]| gauge_metric_value(&manager.metrics, name, labels);
        let stored = [("peer", label.as_str()), ("family", "ipv4_unicast")];
        let expected = f64::from(count - 1);
        assert!((gauge("bgp_rib_prefixes", &stored) - expected).abs() < 0.5);
        assert!((gauge("bgp_gr_stale_routes", &stored[..1]) - expected).abs() < 0.5);
        let mut table: Vec<_> = manager.loc_rib.iter().map(seen).collect();
        table.extend(manager.ribs[&source].iter().map(seen));
        table.sort();
        (table, selected)
    };
    for contested in [false, true] {
        let ((reference, twice), (table, once)) = (run(true, contested), run(false, contested));
        assert_eq!(table, reference);
        assert_eq!(
            [twice, once],
            [2 * count as usize, count as usize],
            "contested={contested}"
        );
    }
}

/// A replacement session ends the old one inside its own registration. A
/// received read that began before it must not continue over marked rows.
#[test]
fn a_replacement_stamps_rows_it_only_marked() {
    let source = peer_v4(SOURCE);
    let mut manager = new_manager();
    announce(&mut manager, SOURCE, rows(SOURCE, 8, 100));
    // An earlier restart puts the peer in retention; it has come back, and
    // now a new session replaces that one.
    manager.handle_update(restart(SOURCE, 1, 120, 360));
    manager.handle_update(registering_peer_up(source, 2));
    manager.handle_update(received(SOURCE, 2, rows(SOURCE, 8, 100)));
    drain_route_chunks(&mut manager);
    assert_eq!(manager.ribs[&source].gr_stale_family_len(FAMILY), 0);
    let mut replacement = registering_peer_up(source, 3);
    let RibUpdate::PeerUp { supersedes, .. } = &mut replacement else {
        unreachable!()
    };
    *supersedes = std::num::NonZero::new(2);
    let written = manager.ribs[&source].last_unicast_write;
    let [selected, _] = entry_work(|| {
        manager.handle_update(replacement);
    });
    assert_eq!(selected, 0);
    assert_eq!(manager.ribs[&source].gr_stale_family_len(FAMILY), 8);
    assert_ne!(manager.ribs[&source].last_unicast_write, written);
}

/// The three ways a stale route that was not re-selected must come back.
#[test]
fn a_skipped_loser_is_ranked_with_its_current_state() {
    let table = |manager: &RibManager| (best(manager, 0).peer, best(manager, 0).is_stale);
    let entered = || {
        let mut manager = new_manager();
        let out = join(&mut manager, 0, Receives::Winner);
        announce(&mut manager, SOURCE, rows(SOURCE, 1, 100));
        announce(&mut manager, OTHER, rows(OTHER, 1, 200));
        let work = entry_work(|| {
            manager.handle_update(restart(SOURCE, 1, 120, 360));
        });
        assert_eq!(work, [0, 0], "the loser is not re-selected");
        assert_eq!(table(&manager), (peer_v4(OTHER), false));
        (manager, out)
    };
    let sent = |out: &mut mpsc::Receiver<OutboundRouteUpdate>| {
        let mut last = None;
        while let Ok(update) = out.try_recv().map(delivered) {
            for route in update.announce.iter() {
                last = Some(route.peer);
            }
            if update.unicast_withdrawals().next().is_some() {
                last = None;
            }
        }
        last
    };

    // The winner leaves: the stale route takes over.
    let (mut manager, mut out) = entered();
    assert_eq!(sent(&mut out), Some(peer_v4(OTHER)));
    manager.handle_update(RibUpdate::PeerDown {
        peer: peer_v4(OTHER),
        session_id: 1,
    });
    drain_source_departure(&mut manager);
    assert_eq!(table(&manager), (peer_v4(SOURCE), true));
    assert_eq!(sent(&mut out), Some(peer_v4(SOURCE)));

    // The winner turns stale too: both are stale, so preference decides.
    let (mut manager, mut out) = entered();
    manager.handle_update(restart(OTHER, 1, 120, 360));
    assert_eq!(table(&manager), (peer_v4(OTHER), true));
    // Ordinary GR does not give a fresh, lower-preference path priority.
    announce(&mut manager, THIRD, rows(THIRD, 1, 50));
    assert_eq!(table(&manager), (peer_v4(OTHER), true));
    assert_eq!(sent(&mut out), Some(peer_v4(OTHER)));

    // The restarted source returns with a better path.
    let (mut manager, mut out) = entered();
    manager.handle_update(registering_peer_up(peer_v4(SOURCE), 2));
    manager.handle_update(received(SOURCE, 2, rows(SOURCE, 1, 300)));
    drain_route_chunks(&mut manager);
    assert_eq!(table(&manager), (peer_v4(SOURCE), false));
    assert_eq!(sent(&mut out), Some(peer_v4(SOURCE)));
}

/// Ranking every path does not make a status-only change a new rank.
#[test]
fn ranking_receivers_keep_their_paths_through_gr_and_replay() {
    for receives in [Receives::Winner, Receives::AddPath, Receives::ClientBest] {
        for count in [8, 32, 2048] {
            let mut manager = new_manager();
            let mut out = join(&mut manager, 0, receives);
            announce(&mut manager, SOURCE, rows(SOURCE, count, 200));
            announce(&mut manager, OTHER, rows(OTHER, count, 100));
            let mut announcements = 0;
            while let Ok(update) = out.try_recv().map(delivered) {
                announcements += update.announce.len();
            }
            assert!(announcements >= count as usize);
            let work = entry_work(|| {
                manager.handle_update(restart(SOURCE, 1, 120, 360));
                drain_source_departure(&mut manager);
                assert!((0..count).all(|row| best(&manager, row).is_stale));
                manager.handle_update(registering_peer_up(peer_v4(SOURCE), 2));
                manager.handle_update(received(SOURCE, 2, rows(SOURCE, count, 200)));
                drain_route_chunks(&mut manager);
                manager.handle_update(RibUpdate::EndOfRib {
                    peer: peer_v4(SOURCE),
                    session_id: 2,
                    afi: FAMILY.0,
                    safi: FAMILY.1,
                });
                drain_source_departure(&mut manager);
            });
            assert_eq!(work, [0, 0], "{receives:?}, {count} rows");
            assert_eq!(out.len(), 0, "{receives:?}, {count} rows");
            assert!((0..count).all(|row| {
                let winner = best(&manager, row);
                winner.peer == peer_v4(SOURCE) && !winner.is_stale
            }));
        }
    }
}

/// Loc-RIB monitoring reports the winner's staleness, so it keeps the full
/// entry.
#[test]
fn loc_rib_monitoring_keeps_the_full_entry() {
    let mut manager = new_manager();
    announce(&mut manager, SOURCE, rows(SOURCE, 8, 100));
    let (tx, mut rx) = mpsc::channel(64);
    manager.bmp_tx = Some(tx);
    let [selected, _] = entry_work(|| {
        manager.handle_update(restart(SOURCE, 1, 120, 360));
    });
    assert_eq!(selected, 8);
    assert!(rx.try_recv().is_ok());
}

/// A selection hold freezes the winners it found, and an entry does not change
/// which path wins. It selects nothing and copies the flag to the frozen
/// winners, so a read in the hold shows that their source is away.
#[tokio::test(start_paused = true)]
async fn a_selection_hold_copies_the_flag_to_the_frozen_winners() {
    use super::selection_deferral_dirty_rtbh::{WAITER, manager_with_dormant_waiter};

    let mut manager = manager_with_dormant_waiter();
    announce(&mut manager, SOURCE, rows(SOURCE, 8, 100));
    arm_selection_waiter(&mut manager, peer_v4(WAITER), &[FAMILY]);
    assert!(manager.selection_deferred(FAMILY));
    // One row changes inside the hold: its frozen winner is the old path.
    let better = make_route_with_lp(prefix(0), SOURCE, 200);
    manager.handle_update(received(SOURCE, 1, vec![better]));
    drain_route_chunks(&mut manager);
    let work = entry_work(|| {
        manager.handle_update(restart(SOURCE, 1, 120, 360));
    });
    assert_eq!(work, [0, 0]);
    assert!((0..8).all(|row| best(&manager, row).is_stale), "frozen");
    let preference = |manager: &RibManager| best(manager, 0).local_pref();
    assert_eq!(preference(&manager), 100);
    tokio::time::advance(Duration::from_secs(61)).await;
    manager.expire_selection_deferral();
    assert!(!manager.selection_deferred(FAMILY));
    assert!((0..8).all(|row| best(&manager, row).is_stale), "released");
    assert_eq!(preference(&manager), 200);
}

/// A validation update publishes in pages. An entry between two pages skips
/// the first-touch refresh of its rows; the later pages still reach them.
#[test]
fn an_entry_between_validation_pages_ends_with_every_verdict() {
    let count = 3 * u32::try_from(crate::loc_rib::REGISTRATION_PAGE_SIZE).unwrap();
    // `SOURCE` announces every row; `OTHER` half of them, winning every
    // second one while both verdicts are equal.
    let routes = |source: Ipv4Addr| -> Vec<Route> {
        (0..count)
            .filter(|row| source == SOURCE || row % 2 == 0)
            .map(|row| {
                let (origin, preference) = match source {
                    SOURCE => (65_001, 150),
                    _ if row % 4 == 0 => (65_002, 200),
                    _ => (65_002, 100),
                };
                make_multipath_route(prefix(row), source, vec![64_900, origin], preference)
            })
            .collect()
    };
    // The table turns one origin valid and the other invalid.
    let table = |origin_asn: u32| {
        Arc::new(VrpTable::new(vec![VrpEntry {
            prefix: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0)),
            prefix_len: 8,
            max_len: 32,
            origin_asn,
        }]))
    };
    for (old, new) in [(65_001, 65_002), (65_002, 65_001)] {
        for pages in [1, 2, 4] {
            let run = |full: bool| {
                let mut manager = new_manager();
                manager.full_restart_entry = full;
                let _out = join(&mut manager, 0, Receives::Winner);
                manager.handle_rpki_cache_update(table(old), None);
                for source in [SOURCE, OTHER] {
                    announce(&mut manager, source, routes(source));
                }
                manager.start_vrp_walk(table(new), None, None);
                for _ in 1..pages {
                    assert!(manager.advance_validation_walk());
                }
                assert!(manager.validation_walk.is_some(), "the walk is still open");
                let [selected, _] = entry_work(|| {
                    manager.handle_update(restart(SOURCE, 1, 120, 360));
                    drain_source_departure(&mut manager);
                });
                while manager.advance_validation_walk() {}
                let mut table: Vec<_> = manager.loc_rib.iter().map(seen).collect();
                for source in [SOURCE, OTHER] {
                    table.extend(manager.ribs[&peer_v4(source)].iter().map(seen));
                }
                table.sort();
                (table, selected)
            };
            let ((reference, all), (table, some)) = (run(true), run(false));
            assert_eq!(all, count as usize);
            assert!(some <= all / 2, "the entry skipped rows: {some} of {all}");
            assert_eq!(table, reference, "new={new} pages={pages}");
            let verdict = |row: &String, origin: u32, verdict: &str| {
                !row.contains(&origin.to_string()) || row.contains(&format!(" {verdict} "))
            };
            assert!(
                table
                    .iter()
                    .all(|row| verdict(row, new, "Valid") && verdict(row, old, "Invalid")),
                "a row kept an old verdict"
            );
        }
    }
}

/// A restart whose timer ends with no long-lived time deletes the routes. A
/// receiver that refused one of them forgets the refusal, although it never
/// held a route to withdraw, for a table of one turn and one of pages.
#[test]
fn a_restart_without_long_lived_time_forgets_refused_routes() {
    let mut kept = Vec::new();
    for case in 0..8 {
        let (private, earlier) = (case & 1 != 0, case & 2 != 0);
        let count = if case & 4 == 0 { 8 } else { 4096 };
        let mut manager = new_manager();
        let refused = crate::update::ExactExportKey::Unicast(Prefix::V4(prefix(3)), 0);
        let encoder = MockExactExportEncoder::accepting(41);
        encoder.set_profile(41, [refused.clone()]);
        manager.handle_update(RibUpdate::SetPeerExportEncoder {
            peer: peer_v4(client(0)),
            session_id: 1,
            encoder,
        });
        let (tx, mut out) = mpsc::channel(4096);
        let mut up = peer_up(client(0), 1, Receives::Winner, tx);
        let RibUpdate::PeerUp { export_policy, .. } = &mut up else {
            unreachable!()
        };
        *export_policy = private.then(super::update_groups::peer_context_chain);
        manager.handle_update(up);
        let member = manager.grouped_member_of(peer_v4(client(0)));
        assert_eq!(member.is_none(), private);
        announce(&mut manager, SOURCE, rows(SOURCE, count, 100));
        let held = HashSet::from([refused]);
        assert_eq!(manager.peer_unexportable[&peer_v4(client(0))], held);
        let end = |id| {
            let mut end = pages::then_long_lived();
            let RibUpdate::PeerGracefulRestart {
                session_id,
                peer_llgr_families,
                ..
            } = &mut end
            else {
                unreachable!()
            };
            *session_id = id;
            peer_llgr_families[0].stale_time = 0;
            end
        };
        manager.handle_update(end(1));
        drain_source_departure(&mut manager);
        if earlier {
            // The second end deletes the rows, and the timer finds none.
            manager.handle_update(registering_peer_up(peer_v4(SOURCE), 2));
            manager.handle_update(end(2));
            drain_source_departure(&mut manager);
        }
        manager.sweep_gr_stale(peer_v4(SOURCE));
        drain_source_departure(&mut manager);
        assert_eq!(manager.loc_rib.len(), 0);
        if !manager.peer_unexportable.is_empty() {
            kept.push((private, earlier, count));
        }
        let mut held = BTreeSet::new();
        while let Ok(update) = out.try_recv().map(delivered) {
            for (key, _) in update.unicast_withdrawals() {
                assert!(held.remove(key), "never held {key}");
            }
            held.extend(update.announce.iter().map(|route| route.prefix));
        }
        assert!(held.is_empty());
    }
    assert!(kept.is_empty(), "(private, second end, rows): {kept:?}");
}

/// The first client, with a policy of its own or in a group. It takes
/// long-lived stale routes and cannot encode `refused`.
fn join_refusing(
    manager: &mut RibManager,
    refused: crate::update::ExactExportKey,
    private: bool,
) -> mpsc::Receiver<OutboundRouteUpdate> {
    let client_id = peer_v4(client(0));
    let encoder = MockExactExportEncoder::accepting(41);
    encoder.set_profile(41, [refused]);
    manager.handle_update(RibUpdate::SetPeerExportEncoder {
        peer: client_id,
        session_id: 1,
        encoder,
    });
    let (tx, out) = mpsc::channel(4096);
    let mut up = peer_up(client(0), 1, Receives::Winner, tx);
    let RibUpdate::PeerUp {
        export_policy,
        negotiated_llgr_families,
        ..
    } = &mut up
    else {
        unreachable!()
    };
    *export_policy = private.then(super::update_groups::peer_context_chain);
    *negotiated_llgr_families = ipv4_sendable();
    manager.handle_update(up);
    assert_eq!(manager.grouped_member_of(client_id).is_none(), private);
    out
}

/// Without LLGR a second restart deletes the routes the source had not
/// replayed. With it, the timer promotes them, except the one that asks not
/// to be kept long-lived. The refusal of the deleted route ends with it, for
/// a table of one turn and one of pages.
#[test]
fn partial_replay_before_second_restart_retires_deleted_refusal() {
    let mut failures = vec![];
    for (private, llgr) in [(true, true), (true, false), (false, true), (false, false)] {
        // Rows replayed of rows announced; the client refused the last one.
        for (refreshed, total) in [(0, 2), (1, 2), (0, 4096), (4095, 4096)] {
            let mut manager = new_manager();
            let client_id = peer_v4(client(0));
            let source = peer_v4(SOURCE);
            let gone = Prefix::V4(prefix(total - 1));
            let refused = crate::update::ExactExportKey::Unicast(gone, 0);
            let _out = join_refusing(&mut manager, refused.clone(), private);
            for id in [1, 2] {
                let mut end = pages::then_long_lived();
                let RibUpdate::PeerGracefulRestart {
                    session_id,
                    peer_llgr_families,
                    ..
                } = &mut end
                else {
                    unreachable!()
                };
                *session_id = id;
                if llgr {
                    peer_llgr_families[0].forwarding_preserved = true;
                } else {
                    peer_llgr_families.clear();
                }
                manager.handle_update(RibUpdate::SetPeerGracefulRestartContext {
                    peer: source,
                    session_id: id,
                    peer_restart_state: id == 2,
                    peer_gr_helper: true,
                    peer_restart_time: 60,
                    peer_gr_families: preserved(ipv4_sendable()),
                    peer_enhanced_refresh: true,
                    local_llgr_stale_time: 10,
                    peer_llgr_families: peer_llgr_families.clone(),
                });
                let (tx, _source_rx) = mpsc::channel(64);
                let mut up = peer_up(SOURCE, id, Receives::Winner, tx);
                if let RibUpdate::PeerUp {
                    negotiated_llgr_families,
                    ..
                } = &mut up
                {
                    *negotiated_llgr_families = ipv4_sendable();
                }
                manager.handle_update(up);
                let count = if id == 1 { total } else { refreshed };
                if count != 0 {
                    let mut routes = rows(SOURCE, count, 100);
                    if id == 1 {
                        let last = routes.pop().unwrap();
                        routes.push(tagged(last, rustbgpd_wire::COMMUNITY_NO_LLGR));
                    }
                    manager.handle_update(received(SOURCE, id, routes));
                    drain_route_chunks(&mut manager);
                }
                assert!(manager.peer_unexportable[&client_id].contains(&refused));
                assert!(manager.loc_rib.get(&gone).is_some());
                manager.handle_update(end);
                drain_source_departure(&mut manager);
            }
            assert_eq!(manager.loc_rib.get(&gone).is_some(), llgr);
            // Without LLGR it ends with the restart, not with the timer.
            let early = !llgr
                && (manager.peer_unexportable.get(&client_id))
                    .is_some_and(|keys| keys.contains(&refused));
            let before = manager.retained_stale_count(source);
            manager.sweep_gr_stale(source);
            drain_source_departure(&mut manager);
            assert!(manager.loc_rib.get(&gone).is_none());
            let left = manager.retained_stale_count(source);
            if llgr {
                assert_eq!((before, left), (total.into(), u64::from(total) - 1));
                assert!(best(&manager, 0).status.is_llgr_stale());
            } else {
                assert_eq!((before, left), (refreshed.into(), 0));
            }
            if early
                || (manager.peer_unexportable.get(&client_id))
                    .is_some_and(|keys| keys.contains(&refused))
            {
                failures.push((private, llgr, refreshed, total));
            }
        }
    }
    assert!(
        failures.is_empty(),
        "dead refusal after timer (private, llgr, replayed, rows): {failures:?}"
    );
}

/// A restart timer that only promotes routes keeps every prefix, also when a
/// client's best path moves to a backup, so it reads no client's refusals.
#[test]
fn a_promotion_that_keeps_every_route_reads_no_refusals() {
    for backup in [false, true] {
        let mut manager = new_manager();
        let refused: HashSet<_> = (0..8)
            .map(|row| crate::update::ExactExportKey::Unicast(Prefix::V4(prefix(row)), 0))
            .collect();
        let mut out = Vec::new();
        for index in 0..4 {
            let encoder = MockExactExportEncoder::accepting(41);
            encoder.set_profile(41, refused.clone());
            manager.handle_update(RibUpdate::SetPeerExportEncoder {
                peer: peer_v4(client(index)),
                session_id: 1,
                encoder,
            });
            let (tx, rx) = mpsc::channel(4096);
            let mut up = peer_up(client(index), 1, Receives::Winner, tx);
            let RibUpdate::PeerUp {
                negotiated_llgr_families,
                ..
            } = &mut up
            else {
                unreachable!()
            };
            // Any other client is not offered a long-lived stale route.
            *negotiated_llgr_families = ipv4_sendable();
            manager.handle_update(up);
            out.push(rx);
        }
        announce(&mut manager, SOURCE, rows(SOURCE, 8, 200));
        if backup {
            announce(&mut manager, OTHER, rows(OTHER, 8, 100));
        }
        manager.handle_update(pages::then_long_lived());
        drain_source_departure(&mut manager);
        assert_eq!(manager.peer_unexportable.len(), 4);
        manager.test_exact_export_full_prune_calls = 0;
        manager.test_exact_export_liveness_reads = 0;
        manager.sweep_gr_stale(peer_v4(SOURCE));
        let stale = manager.ribs[&peer_v4(SOURCE)].retained_stale_count();
        let prunes = manager.test_exact_export_full_prune_calls;
        let reads = manager.test_exact_export_liveness_reads;
        assert_eq!((stale, prunes, reads), (8, 0, 0), "{backup}");
        for index in 0..4 {
            assert_eq!(manager.peer_unexportable[&peer_v4(client(index))], refused);
        }
    }
}

/// A client that joins during a restart is sent rows that are stale then.
/// Its listing must drop the flag when the routes are back, also when only
/// one of the source's paths carries `LLGR_STALE`.
#[test]
fn a_client_that_joined_during_a_restart_lists_fresh_routes_afterwards() {
    for receives in [Receives::Winner, Receives::AddPath, Receives::ClientBest] {
        let mut manager = new_manager();
        let paths = || {
            let mut plain = make_route_with_lp(prefix(0), SOURCE, 200);
            plain.path_id = 1;
            let mut last = tagged(plain.clone(), rustbgpd_wire::COMMUNITY_LLGR_STALE);
            last.path_id = 2;
            vec![plain, last]
        };
        announce(&mut manager, SOURCE, paths());
        manager.handle_update(restart(SOURCE, 1, 120, 360));
        let _out = join(&mut manager, 0, receives);
        let listed = |manager: &mut RibManager| {
            let (reply, mut response) = oneshot::channel();
            manager.handle_update(RibUpdate::QueryRoutesPage {
                accept_releasing: false,
                live: false,
                scope: RouteQueryScope::Advertised {
                    peer: peer_v4(client(0)),
                },
                filter: None,
                after: None,
                expected_version: None,
                page_size: 10,
                reply,
            });
            let page = response.try_recv().unwrap().unwrap();
            page.routes
                .iter()
                .map(|route| route.is_stale)
                .collect::<Vec<_>>()
        };
        // The path with the community is not sent: these clients lack LLGR.
        assert_eq!(listed(&mut manager), [true], "{receives:?}");
        manager.handle_update(registering_peer_up(peer_v4(SOURCE), 2));
        manager.handle_update(received(SOURCE, 2, paths()));
        drain_route_chunks(&mut manager);
        manager.handle_update(RibUpdate::EndOfRib {
            peer: peer_v4(SOURCE),
            session_id: 2,
            afi: FAMILY.0,
            safi: FAMILY.1,
        });
        assert_eq!(listed(&mut manager), [false], "{receives:?}");
    }
}

/// A received route names the prefix it changed, not a bare wake.
#[test]
fn a_received_route_names_its_prefix_to_fib_candidates() {
    let mut manager = new_manager();
    register_test_peer(&mut manager, peer_v4(SOURCE), 1);
    let mut wake = manager.subscribe_fib_candidate_changes();
    manager.handle_update(received(SOURCE, 1, rows(SOURCE, 1, 100)));
    drain_route_chunks(&mut manager);
    let changes = fib_candidate_changes(&mut wake);
    assert!(
        !changes.is_empty(),
        "the announced prefix must wake FIB candidates"
    );
    assert!(
        changes
            .iter()
            .all(|change| *change == Some(Prefix::V4(prefix(0)))),
        "only the changed prefix is named: {changes:?}"
    );
}

/// A lower-ranked candidate that leaves the Loc-RIB best in place still
/// names its affected prefix.
#[test]
fn a_non_best_candidate_names_its_affected_prefix() {
    let mut manager = new_manager();
    announce(&mut manager, SOURCE, rows(SOURCE, 1, 100));
    let before = manager.loc_rib.get(&Prefix::V4(prefix(0))).unwrap().peer;
    register_test_peer(&mut manager, peer_v4(OTHER), 1);
    let mut wake = manager.subscribe_fib_candidate_changes();
    manager.handle_update(received(OTHER, 1, rows(OTHER, 1, 50)));
    drain_route_chunks(&mut manager);
    assert_eq!(
        manager.loc_rib.get(&Prefix::V4(prefix(0))).unwrap().peer,
        before,
        "the lower-ranked candidate leaves the best peer in place"
    );
    let changes = fib_candidate_changes(&mut wake);
    assert!(
        !changes.is_empty()
            && changes
                .iter()
                .all(|change| *change == Some(Prefix::V4(prefix(0)))),
        "the changed candidate names its prefix: {changes:?}"
    );
}

#[test]
fn fib_candidate_batch_names_best_and_affected_once() {
    let mut manager = new_manager();
    let mut wake = manager.subscribe_fib_candidate_changes();
    let best = HashSet::from([Prefix::V4(prefix(1))]);
    let affected = HashSet::from([Prefix::V4(prefix(1)), Prefix::V4(prefix(2))]);
    manager.notify_fib_candidate_sets(&best, &affected);
    let changes = fib_candidate_changes(&mut wake);
    assert_eq!(
        changes.len(),
        2,
        "the best subset is sent once: {changes:?}"
    );
    assert!(changes.contains(&Some(Prefix::V4(prefix(1)))));
    assert!(changes.contains(&Some(Prefix::V4(prefix(2)))));
}

#[test]
fn fib_candidate_batch_over_channel_bound_sends_one_full_recovery() {
    let mut manager = new_manager();
    let mut wake = manager.subscribe_fib_candidate_changes();
    let mut affected = HashSet::with_capacity(crate::manager::FIB_CANDIDATE_CHANNEL_CAPACITY + 1);
    for index in 0..=u32::try_from(crate::manager::FIB_CANDIDATE_CHANNEL_CAPACITY).unwrap() {
        let addr = Ipv4Addr::from(0x0a00_0000 + index);
        affected.insert(Prefix::V4(Ipv4Prefix::new(addr, 32)));
    }
    manager.notify_fib_candidate_sets(&HashSet::new(), &affected);
    assert_eq!(
        fib_candidate_changes(&mut wake),
        [None],
        "an over-bound batch sends one full-recovery signal"
    );
}

#[test]
fn fib_candidate_signals_skip_absent_listeners() {
    let mut manager = new_manager();
    assert_eq!(manager.fib_candidate_changes_tx.receiver_count(), 0);
    let affected = HashSet::from([Prefix::V4(prefix(1))]);
    manager.notify_fib_candidate_sets(&affected, &affected);
    manager.notify_fib_candidate_prefixes(1, affected.iter());
    manager.wake_fib_candidates();
    let mut wake = manager.subscribe_fib_candidate_changes();
    assert!(
        fib_candidate_changes(&mut wake).is_empty(),
        "signals before a listener existed are not replayed"
    );
    manager.wake_fib_candidates();
    assert_eq!(fib_candidate_changes(&mut wake), [None]);
}
