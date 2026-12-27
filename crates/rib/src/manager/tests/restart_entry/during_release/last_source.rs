//! The last source that a family waits for leaves, restarts or sends its
//! End-of-RIB. Its pages run under the hold, and the hold ends with them.

use super::*;
use crate::manager::selection_deferral::UnicastReleases;
use std::cell::{Cell, RefCell};

type Output = mpsc::Receiver<OutboundRouteUpdate>;

/// What each client got, and the winners.
type Ends = (Vec<BTreeMap<Prefix, String>>, Vec<String>);

#[derive(Clone, Copy, Debug, PartialEq)]
enum Goes {
    /// The source drops and its routes do not stay.
    Down,
    /// The source restarts, and BMP is told about every winner.
    Monitored,
    /// The source drops again: the half it had not sent again leaves.
    SecondDrop,
    /// The source is back, and its own End-of-RIB ends the wait for IPv4.
    EndOfRib,
}

/// `SOURCE` has `count` rows in each of `families` and is the last neighbor
/// that they wait for. If it `returned`, it sent half of the rows again.
fn last_source(
    families: &[(Afi, Safi)],
    count: u32,
    clients: u32,
    returned: bool,
    monitor: Option<mpsc::Sender<rustbgpd_bmp::BmpEvent>>,
) -> (mpsc::Sender<RibUpdate>, RibManager, Vec<Output>) {
    let (tx, mut manager) = manager_waiting_for(&[
        (SOURCE, families),
        (WAITER, &[FAMILY]),
        (IPV6_WAITER, &[IPV6]),
    ]);
    if let Some(monitor) = monitor {
        manager = manager.with_bmp_tx(monitor);
    }
    let mut out = join_groups(&mut manager, clients);
    let source = peer_v4(SOURCE);
    for message in receive_only_waiter(peer_v4(IPV6_WAITER), 1, &[IPV6])
        .into_iter()
        .chain(receive_only_waiter(source, 1, families))
    {
        manager.handle_update(message);
    }
    let sent = |routes: Vec<Route>| {
        if families.contains(&IPV6) {
            with_ipv6(routes)
        } else {
            routes
        }
    };
    let all = rows(SOURCE, count, 100);
    let half = all.iter().step_by(2).cloned().collect();
    manager.handle_update(received(SOURCE, 1, sent(all)));
    drain_route_chunks(&mut manager);
    announce_others(&mut manager);
    if returned {
        manager.handle_update(source_restarts(1, families));
        drain_source_departure(&mut manager);
        for message in receive_only_waiter(source, 2, families) {
            manager.handle_update(message);
        }
        manager.handle_update(received(SOURCE, 2, sent(half)));
        drain_route_chunks(&mut manager);
    }
    end_the_wait(&mut manager);
    manager.handle_update(end_of_rib(IPV6_WAITER, 1, IPV6));
    drain_unicast_release(&mut manager);
    for &family in families {
        assert!(manager.selection_deferred(family));
    }
    assert!(manager.loc_rib.is_empty());
    while out.iter_mut().any(|rx| rx.try_recv().is_ok()) {}
    (tx, manager, out)
}

fn source_restarts(session: u64, families: &[(Afi, Safi)]) -> RibUpdate {
    let mut end = restart(SOURCE, session, 120, 360);
    if let RibUpdate::PeerGracefulRestart { gr_families, .. } = &mut end {
        *gr_families = families.to_vec();
    }
    end
}

fn end_of_rib(address: Ipv4Addr, session_id: u64, (afi, safi): (Afi, Safi)) -> RibUpdate {
    RibUpdate::EndOfRib {
        peer: peer_v4(address),
        session_id,
        afi,
        safi,
    }
}

fn down(address: Ipv4Addr, session_id: u64) -> RibUpdate {
    RibUpdate::PeerDown {
        peer: peer_v4(address),
        session_id,
    }
}

/// Pages of four rows, or the one step that these tests compare with.
fn paged(manager: &mut RibManager, pages: bool) {
    manager.full_restart_entry = !pages;
    manager.retention_page_rows = if pages { 4 } else { usize::MAX };
}

/// Each client gets a prefix once, and before the End-of-RIB of its family.
fn ends(manager: &RibManager, out: &mut [Output]) -> Ends {
    let mut tables = Vec::new();
    for rx in out {
        let (mut table, mut markers) = (BTreeMap::new(), Vec::new());
        while let Ok(update) = rx.try_recv().map(delivered) {
            assert_eq!(update.unicast_withdrawals().count(), 0);
            for route in update.announce.iter() {
                let family = crate::manager::helpers::prefix_family(&route.prefix);
                assert!(!markers.contains(&family), "End-of-RIB before a route");
                assert!(table.insert(route.prefix, seen(route)).is_none(), "twice");
            }
            markers.extend(update.end_of_rib.iter().copied());
        }
        assert!(markers.contains(&FAMILY));
        tables.push(table);
    }
    let mut winners: Vec<_> = manager.loc_rib.iter().map(seen).collect();
    winners.sort();
    (tables, winners)
}

/// The most `[selected, staged]` in one turn of the pages, the steps that the
/// selections of the release took, and how all ends.
fn goes_last(
    goes: Goes,
    families: &[(Afi, Safi)],
    count: u32,
    clients: u32,
    pages: bool,
) -> ([usize; 2], usize, Ends) {
    let (bmp, _monitor) = mpsc::channel(65_536);
    let monitor = (goes == Goes::Monitored).then_some(bmp);
    let returned = matches!(goes, Goes::SecondDrop | Goes::EndOfRib);
    let (_tx, mut manager, mut out) = last_source(families, count, clients, returned, monitor);
    paged(&mut manager, pages);
    UnicastReleases::start_step_capture();
    let mut turns = vec![entry_work(|| {
        manager.handle_update(match goes {
            Goes::Down => down(SOURCE, 1),
            Goes::Monitored => source_restarts(1, families),
            Goes::SecondDrop => source_restarts(2, families),
            Goes::EndOfRib => end_of_rib(SOURCE, 2, FAMILY),
        });
    })];
    assert_eq!(manager.paging_source_input(), pages, "{goes:?}");
    // IPv6 goes on waiting for its own End-of-RIB.
    let ending = if goes == Goes::EndOfRib {
        &families[..1]
    } else {
        families
    };
    while pages && manager.source_departure.is_some() {
        for &family in families {
            assert!(manager.selection_deferred(family), "{goes:?} {family:?}");
            assert!(!manager.unicast_release_in_progress(family.0));
        }
        assert!(manager.loc_rib.is_empty() && out.iter().all(mpsc::Receiver::is_empty));
        turns.push(entry_work(|| manager.advance_source_departure()));
    }
    for &family in ending {
        // The release starts in the turn of the last page.
        assert!(!manager.selection_deferred(family), "{goes:?} {family:?}");
        assert!(manager.unicast_release_in_progress(family.0));
    }
    drain_source_departure(&mut manager);
    drain_unicast_release(&mut manager);
    if ending != families {
        assert!(manager.selection_deferred(IPV6));
        manager.handle_update(end_of_rib(SOURCE, 2, IPV6));
        drain_source_departure(&mut manager);
        drain_unicast_release(&mut manager);
    }
    assert!(!manager.selection_deferral.as_ref().unwrap().may_hold());
    let steps = UnicastReleases::take_step_capture().iter().sum();
    let most = |index: usize| turns.iter().map(|work| work[index]).max().unwrap();
    if pages {
        assert_paced_fallbacks_where(&manager.metrics, |job| job == "source_departure", &[]);
    }
    ([most(0), most(1)], steps, ends(&manager, &mut out))
}

/// Every page has the same size, whatever the routes and the groups are. The
/// release starts with the last page and selects each prefix once, and all
/// ends as if the source had gone in one step.
#[test]
fn the_last_source_goes_in_pages_and_then_the_release_starts() {
    for goes in [
        Goes::Down,
        Goes::Monitored,
        Goes::SecondDrop,
        Goes::EndOfRib,
    ] {
        let mut peaks = Vec::new();
        for families in [&BOTH[..1], &BOTH] {
            for (count, clients) in [(32, 8), (32, 32), (128, 8), (128, 32)] {
                let shape = format!("{goes:?} {families:?} rows={count} groups={clients}");
                let (peak, steps, end) = goes_last(goes, families, count, clients, true);
                let (_, full_steps, full) = goes_last(goes, families, count, clients, false);
                assert!(end == full, "{shape}");
                assert_eq!(steps, full_steps, "{shape}");
                peaks.push((shape, peak));
            }
        }
        let one = peaks[0].1;
        assert!(
            one != [0; 2] && peaks.iter().all(|&(_, peak)| peak == one),
            "most [selected, staged] in one turn: {peaks:?}"
        );
    }
}

/// EVPN does not wait. The source's EVPN routes leave after its unicast ones,
/// and IPv4 waits for the last of their pages too.
#[test]
fn a_last_source_with_evpn_routes_goes_in_pages_too() {
    const ROWS: u8 = 32;
    let ended = [true, false].map(|pages| {
        let (_tx, mut manager, mut out) = last_source(&[FAMILY], ROWS.into(), 8, false, None);
        let mut evpn = received(SOURCE, 1, vec![]);
        let RibUpdate::RoutesReceived {
            evpn_announced: macs,
            ..
        } = &mut evpn
        else {
            unreachable!()
        };
        macs.extend((0..ROWS).map(|index| {
            super::super::super::evpn::make_evpn_macip(SOURCE, [2, 0, 0, 0, 0, index], None, false)
        }));
        manager.handle_update(evpn);
        drain_route_chunks(&mut manager);
        assert_eq!(manager.loc_rib.evpn_len(), usize::from(ROWS));
        paged(&mut manager, pages);
        let before = manager.loc_rib.evpn_len();
        manager.handle_update(down(SOURCE, 1));
        assert_eq!(manager.paging_source_input(), pages);
        let mut lengths = vec![before];
        while pages && manager.source_departure.is_some() {
            assert!(manager.selection_deferred(FAMILY));
            assert!(!manager.unicast_release_in_progress(Afi::Ipv4));
            manager.advance_source_departure();
            lengths.push(manager.loc_rib.evpn_len());
        }
        if pages {
            let most = lengths.windows(2).map(|pair| pair[0] - pair[1]).max();
            assert_eq!(most, Some(4), "EVPN routes in one page");
            assert_paced_fallbacks_where(&manager.metrics, |job| job == "source_departure", &[]);
        }
        assert_eq!(manager.loc_rib.evpn_len(), 0);
        assert!(!manager.selection_deferred(FAMILY));
        assert!(manager.unicast_release_in_progress(Afi::Ipv4));
        drain_source_departure(&mut manager);
        drain_unicast_release(&mut manager);
        ends(&manager, &mut out)
    });
    assert_eq!(ended[0], ended[1]);
}

/// What a turn left behind.
#[derive(Clone, Copy, Debug)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "each flag is an independent observation of the actor"
)]
struct Turn {
    paging: bool,
    held: bool,
    late: bool,
    /// `OTHER` still has its table.
    other: bool,
}

thread_local! {
    static TURNS: RefCell<Vec<Turn>> = const { RefCell::new(Vec::new()) };
    static DEADLINE: Cell<Option<tokio::time::Instant>> = const { Cell::new(None) };
}

fn note_turn(manager: &RibManager) {
    TURNS.with_borrow_mut(|turns| {
        turns.push(Turn {
            paging: manager.source_departure.is_some(),
            held: manager.selection_deferred(FAMILY),
            late: DEADLINE.get().unwrap() <= tokio::time::Instant::now(),
            other: manager.ribs.contains_key(&peer_v4(OTHER)),
        });
    });
}

/// The time of the hold is over between two pages of the source that it waited
/// for, and the end of another source is next in the queue, with pages of its
/// own. The hold ends with the pages that ran, and not after the next ones.
#[tokio::test(start_paused = true)]
async fn a_hold_whose_time_ends_between_pages_ends_with_the_last_one() {
    const ROWS: u32 = 256;
    for goes in [Goes::Down, Goes::Monitored] {
        let (bmp, _monitor) = mpsc::channel(65_536);
        let monitor = (goes == Goes::Monitored).then_some(bmp);
        let (tx, mut manager, mut out) = last_source(&[FAMILY], ROWS, 2, false, monitor);
        paged(&mut manager, true);
        manager.flush_poll_budget = Duration::ZERO;
        manager.actor_turn_check = Some(note_turn);
        TURNS.take();
        DEADLINE.set(manager.next_selection_deferral_deadline());
        let end = match goes {
            Goes::Down => down(SOURCE, 1),
            _ => source_restarts(1, &[FAMILY]),
        };
        tx.try_send(end).unwrap();
        tx.try_send(down(OTHER, 1)).unwrap();
        let actor = tokio::spawn(manager.run());
        let pages = || TURNS.with_borrow(|turns| turns.iter().filter(|turn| turn.paging).count());
        while pages() < 3 {
            tokio::task::yield_now().await;
        }
        tokio::time::advance(Duration::from_mins(21)).await;
        tokio::time::sleep(Duration::from_secs(1)).await;

        let turns = TURNS.take();
        let first = turns.iter().position(|turn| turn.paging).unwrap();
        let held = turns[first..].iter().take_while(|turn| turn.held).count();
        let (held, after) = turns[first..].split_at(held);
        assert!(
            held.iter().all(|turn| turn.paging && turn.other),
            "{goes:?}: held after the last page"
        );
        assert!(
            held.iter().filter(|turn| turn.late).count() > 3,
            "{goes:?}: the time ended after the pages"
        );
        assert!(after.iter().all(|turn| !turn.held), "{goes:?}: held again");
        assert!(
            after.iter().any(|turn| turn.paging && !turn.other),
            "{goes:?}: the other source has no pages"
        );
        for rx in &mut out {
            let mut markers = 0;
            while let Ok(update) = rx.try_recv().map(delivered) {
                markers += update.end_of_rib.iter().filter(|&&f| f == FAMILY).count();
            }
            assert_eq!(markers, 1, "{goes:?}");
        }
        drop(tx);
        actor.await.unwrap();
    }
}

/// After the last source, the family still waits for a refresh: of another
/// neighbor whose sessions collided, or of the source itself, if its other
/// session is live and was not registered as a receiver yet. After the pages
/// the family is selected and sent, but its End-of-RIB waits for the refresh.
#[test]
fn a_family_that_then_waits_for_a_refresh_is_selected_after_the_pages() {
    const ROWS: u32 = 64;
    for collided in [WAITER, SOURCE] {
        let mut all_ends = Vec::new();
        for pages in [false, true] {
            let waiters: [(_, &[_]); 2] = [(SOURCE, &[FAMILY]), (WAITER, &[FAMILY])];
            let (tx, mut manager) = manager_waiting_for(&waiters);
            let mut out = join_groups(&mut manager, 2);
            let sessions = [(SOURCE, 1), (WAITER, 2), (SOURCE, 2)];
            let own = collided == SOURCE;
            for (address, session) in &sessions[..if own { 3 } else { 2 }] {
                let [context, withheld, up] =
                    receive_only_waiter(peer_v4(*address), *session, &[FAMILY]);
                manager.handle_update(context);
                manager.handle_update(withheld);
                if own && *address == SOURCE {
                    register_deferred_test_peer(&mut manager, &tx, peer_v4(SOURCE), *session);
                } else {
                    manager.handle_update(up);
                }
            }
            if own {
                manager.handle_update(end_of_rib(WAITER, 2, FAMILY));
            } else {
                manager.handle_update(down(WAITER, 2));
            }
            let current = if own { 2 } else { 1 };
            manager.handle_update(received(SOURCE, current, rows(SOURCE, ROWS, 100)));
            drain_route_chunks(&mut manager);
            announce_others(&mut manager);
            assert!(manager.selection_deferred(FAMILY));

            paged(&mut manager, pages);
            manager.handle_update(down(SOURCE, current));
            assert_eq!(manager.paging_source_input(), pages, "{collided}");
            while pages && manager.source_departure.is_some() {
                assert!(manager.selection_deferred(FAMILY) && manager.loc_rib.is_empty());
                manager.advance_source_departure();
            }
            assert!(!manager.selection_deferred(FAMILY));
            drain_source_departure(&mut manager);
            drain_unicast_release(&mut manager);
            assert_eq!(manager.loc_rib.len(), OTHERS as usize);
            assert!(manager.selection_convergence_held(FAMILY));
            while manager.registration_runnable() {
                manager.advance_pending_initial_registration();
            }

            let (peer, session_id, (afi, safi)) = (peer_v4(collided), 1, FAMILY);
            manager.handle_update(RibUpdate::BeginRouteRefresh {
                peer,
                session_id,
                afi,
                safi,
            });
            manager.handle_update(received(collided, 1, rows(collided, ROWS, 100)));
            drain_route_chunks(&mut manager);
            manager.handle_update(RibUpdate::EndRouteRefresh {
                peer,
                session_id,
                afi,
                safi,
            });
            drain_unicast_release(&mut manager);
            assert!(!manager.selection_convergence_held(FAMILY), "{collided}");
            let end = ends(&manager, &mut out);
            assert_eq!(end.1.len(), (ROWS + OTHERS) as usize);
            all_ends.push(end);
        }
        assert_eq!(all_ends[0], all_ends[1], "{collided}");
    }
}

/// A walk over changed ROAs delays the first selection of a family. Before it
/// ends, a source can leave in pages: the last one that the family waited for,
/// or with `released` any one, after the hold ended behind the walk.
#[test]
fn a_source_that_leaves_before_a_validation_walk_ends_goes_in_pages() {
    for released in [false, true] {
        let mut all_ends = Vec::new();
        for pages in [false, true] {
            let (_tx, mut manager, mut out) = last_source(&[FAMILY], 2048, 2, false, None);
            manager.handle_update(RibUpdate::ValidationTables {
                update: rustbgpd_rpki::RpkiTableUpdate {
                    table: Arc::new(VrpTable::new(vec![VrpEntry {
                        prefix: Ipv4Addr::UNSPECIFIED.into(),
                        prefix_len: 0,
                        max_len: 32,
                        origin_asn: 65001,
                    }])),
                    delta: None,
                }
                .into(),
                admission: None,
            });
            assert!(manager.validation_walk.is_some());
            if released {
                manager.handle_update(end_of_rib(SOURCE, 1, FAMILY));
                assert!(manager.unicast_release_in_progress(FAMILY.0));
            }
            paged(&mut manager, pages);
            manager.handle_update(down(SOURCE, 1));
            assert_eq!(manager.paging_source_input(), pages, "released={released}");
            drain_source_departure(&mut manager);
            assert!(manager.unicast_release_in_progress(FAMILY.0));
            assert!(manager.selection_deferred(FAMILY) && manager.loc_rib.is_empty());
            while manager.advance_validation_walk() {}
            drain_unicast_release(&mut manager);
            assert_eq!(manager.loc_rib.len(), OTHERS as usize);
            all_ends.push(ends(&manager, &mut out));
        }
        assert!(all_ends[0] == all_ends[1], "released={released}");
    }
}
