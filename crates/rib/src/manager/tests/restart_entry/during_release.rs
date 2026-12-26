//! A source restarts in the middle of a selection release.

use super::pages::Driven;
use super::selection_deferral_dirty_rtbh::{WAITER, manager_with_dormant_waiter};
use super::*;
use crate::manager::ROUTES_RECEIVED_CHUNK_SIZE as PAGE;

mod last_source;

/// Rows of another source, so that no release here is small enough to finish
/// in the turn that starts it.
const OTHERS: u32 = 64;

const IPV6: (Afi, Safi) = (Afi::Ipv6, Safi::Unicast);
const BOTH: [(Afi, Safi); 2] = [FAMILY, IPV6];
const IPV6_WAITER: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 6);

/// `clients` with a policy each, so each in a group of its own, and a release
/// that has selected a few of `count` rows of the source.
fn half_released(
    count: u32,
    clients: u32,
) -> (RibManager, Vec<mpsc::Receiver<OutboundRouteUpdate>>) {
    let mut manager = manager_with_dormant_waiter();
    let out = join_groups(&mut manager, clients);
    announce(&mut manager, SOURCE, rows(SOURCE, count, 100));
    announce_others(&mut manager);
    assert_eq!(manager.loc_rib.len(), 0);
    release_half(&mut manager);
    (manager, out)
}

fn join_groups(manager: &mut RibManager, clients: u32) -> Vec<mpsc::Receiver<OutboundRouteUpdate>> {
    crate::loc_rib::TEST_PAGE_ROWS.set(4);
    super::super::distribution_window::untimed_window(manager);
    manager.outbound_row_credit_override = None;
    for message in receive_only_waiter(peer_v4(WAITER), 1, &[FAMILY]) {
        manager.handle_update(message);
    }
    (0..clients)
        .map(|index| {
            let (tx, rx) = mpsc::channel(4096);
            let mut up = peer_up(client(index), 1, Receives::Winner, tx);
            let RibUpdate::PeerUp {
                export_policy,
                sendable_families,
                ..
            } = &mut up
            else {
                unreachable!()
            };
            *sendable_families = BOTH.to_vec();
            *export_policy = Some(super::super::update_groups::community_chain(index));
            manager.handle_update(up);
            rx
        })
        .collect()
}

fn announce_others(manager: &mut RibManager) {
    let others = (1000..1000 + OTHERS).map(|row| make_route(prefix(row), OTHER));
    announce(manager, OTHER, others.collect());
}

fn release_half(manager: &mut RibManager) {
    end_the_wait(manager);
    while manager.loc_rib.len() < 4 || manager.release_delivery_pending() {
        manager.advance_unicast_release();
    }
    assert!(manager.unicast_release_in_progress(FAMILY.0));
}

fn end_the_wait(manager: &mut RibManager) {
    manager.handle_update(RibUpdate::EndOfRib {
        peer: peer_v4(WAITER),
        session_id: 1,
        afi: FAMILY.0,
        safi: FAMILY.1,
    });
}

/// The entry selects and stages nothing, whatever the source's routes and the
/// clients' policies are, in one turn and in pages.
#[test]
fn a_restart_in_a_release_selects_and_stages_nothing() {
    for page in [PAGE, 2] {
        let mut measured = Vec::new();
        for count in [8, 32] {
            for clients in [8, 32] {
                let (mut manager, mut out) = half_released(count, clients);
                assert_eq!(manager.group_ribs.len(), clients as usize + 1);
                manager.retention_page_rows = page;
                let work = entry_work(|| {
                    manager.handle_update(restart(SOURCE, 1, 120, 360));
                    assert_eq!(manager.paging_retention(), page == 2);
                    drain_source_departure(&mut manager);
                });
                measured.push((count, clients, work));
                drain_unicast_release(&mut manager);
                assert!((0..count).all(|row| best(&manager, row).is_stale));
                for rx in &mut out {
                    let mut sent = BTreeSet::new();
                    while let Ok(update) = rx.try_recv().map(delivered) {
                        assert_eq!(update.unicast_withdrawals().count(), 0);
                        for route in update.announce.iter() {
                            assert!(sent.insert(route.prefix), "sent twice");
                        }
                    }
                    assert_eq!(sent.len(), (count + OTHERS) as usize);
                }
                assert_paced_fallbacks_where(
                    &manager.metrics,
                    |job| job == "source_departure",
                    &[],
                );
            }
        }
        assert!(
            measured.iter().all(|(.., work)| *work == [0, 0]),
            "page {page} (rows, clients, [selected, staged]): {measured:?}"
        );
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Leaves {
    /// The source drops and its routes do not stay.
    Down,
    /// The source is back, and its End-of-RIB removes the half it did not
    /// send again.
    EndOfRib,
    /// The restart time ends and the routes leave.
    TimeEnds,
    /// The restart time ends and the routes become long-lived stale.
    TurnsLongLived,
    /// The source drops again: the half it had not sent again leaves.
    SecondDrop,
    /// The source restarts, and BMP is told about every winner.
    Monitored,
    /// The source is deleted while it is away.
    Deleted,
    /// The time of routes that turned long-lived stale ends.
    LongLivedEnds,
}

/// The families whose hold has not ended when the routes leave.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Waits {
    /// IPv4 is in the middle of its release.
    Ipv6Releasing,
    Ipv6,
    Both,
}

fn manager_waiting_for(
    waiters: &[(Ipv4Addr, &[(Afi, Safi)])],
) -> (mpsc::Sender<RibUpdate>, RibManager) {
    let (tx, rx) = mpsc::channel(16);
    let waiters = waiters
        .iter()
        .map(|&(address, families)| SelectionDeferralWaiterConfig {
            peer: peer_v4(address).into(),
            families: families.to_vec(),
        })
        .collect();
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
        .with_selection_deferral(SelectionDeferralConfig {
            timeout: Duration::from_mins(20),
            waiters,
        });
    (tx, manager)
}

/// A manager that waits for a neighbor for each family. Only that of IPv6 is
/// connected.
fn manager_with_two_waiters() -> (mpsc::Sender<RibUpdate>, RibManager) {
    let (tx, mut manager) = manager_waiting_for(&[(WAITER, &[FAMILY]), (IPV6_WAITER, &[IPV6])]);
    for message in receive_only_waiter(peer_v4(IPV6_WAITER), 1, &[IPV6]) {
        manager.handle_update(message);
    }
    (tx, manager)
}

/// `[selected, staged]` by the pages in total and in their longest turn, for a
/// source with `count` rows, `clients` groups and a family that waits. With
/// `both`, the source has as many IPv6 rows on its session.
#[expect(clippy::too_many_lines, reason = "one setup serves every way to leave")]
async fn leave_in_pages(
    leaves: Leaves,
    waits: Waits,
    both: bool,
    count: u32,
    clients: u32,
) -> ([usize; 2], [usize; 2]) {
    let source = peer_v4(SOURCE);
    let (_tx, mut manager) = manager_with_two_waiters();
    let (bmp, _monitor) = mpsc::channel(65_536);
    if leaves == Leaves::Monitored {
        manager = manager.with_bmp_tx(bmp);
    }
    let mut out = join_groups(&mut manager, clients);
    // Rows after the page that the release selects first.
    let source_rows = || (100..100 + count).map(|row| make_route(prefix(row), SOURCE));
    let sent = |routes: Vec<Route>| if both { with_ipv6(routes) } else { routes };
    announce(&mut manager, SOURCE, sent(source_rows().collect()));
    announce_others(&mut manager);
    let long_lived = matches!(leaves, Leaves::TurnsLongLived | Leaves::LongLivedEnds);
    let restarts = |session, restart_time| {
        let mut end = restart(SOURCE, session, restart_time, 360);
        if long_lived {
            end = llgr_end(SOURCE);
        }
        if let RibUpdate::PeerGracefulRestart {
            gr_families,
            peer_llgr_families,
            restart_time: time,
            ..
        } = &mut end
        {
            *gr_families = BOTH.to_vec();
            if let [ipv4] = peer_llgr_families[..] {
                peer_llgr_families.push(rustbgpd_wire::LlgrFamily {
                    afi: Afi::Ipv6,
                    ..ipv4
                });
            }
            *time = restart_time;
        }
        end
    };
    if !matches!(leaves, Leaves::Down | Leaves::Monitored) {
        manager.handle_update(restarts(1, 120));
        drain_source_departure(&mut manager);
    }
    if matches!(leaves, Leaves::EndOfRib | Leaves::SecondDrop) {
        manager.handle_update(registering_peer_up(source, 2));
        let half = source_rows().step_by(2).collect();
        manager.handle_update(received(SOURCE, 2, sent(half)));
        drain_route_chunks(&mut manager);
    }
    if leaves == Leaves::LongLivedEnds {
        manager.sweep_gr_stale(source);
        drain_source_departure(&mut manager);
    }
    match waits {
        Waits::Ipv6Releasing => release_half(&mut manager),
        Waits::Ipv6 => {
            end_the_wait(&mut manager);
            drain_unicast_release(&mut manager);
        }
        Waits::Both => assert!(manager.selection_deferred(FAMILY)),
    }
    let releasing = waits == Waits::Ipv6Releasing;
    assert!(manager.selection_deferred(IPV6));
    assert_eq!(manager.unicast_release_in_progress(FAMILY.0), releasing);
    while out.iter_mut().any(|rx| rx.try_recv().is_ok()) {}
    manager.retention_page_rows = 4;

    if matches!(leaves, Leaves::TimeEnds | Leaves::TurnsLongLived) {
        tokio::time::advance(Duration::from_secs(121)).await;
    }
    if leaves == Leaves::LongLivedEnds {
        tokio::time::advance(Duration::from_mins(60)).await;
    }
    let mut turns = vec![entry_work(|| match leaves {
        Leaves::Down => manager.handle_update(RibUpdate::PeerDown {
            peer: source,
            session_id: 1,
        }),
        Leaves::EndOfRib => manager.handle_update(RibUpdate::EndOfRib {
            peer: source,
            session_id: 2,
            afi: FAMILY.0,
            safi: FAMILY.1,
        }),
        Leaves::TimeEnds | Leaves::TurnsLongLived => manager.sweep_gr_stale(source),
        Leaves::SecondDrop => manager.handle_update(restarts(2, 120)),
        Leaves::Monitored => manager.handle_update(restarts(1, 120)),
        Leaves::Deleted => manager.handle_update(RibUpdate::PeerDeleted {
            peer: source,
            label: None,
            keep_series: false,
        }),
        Leaves::LongLivedEnds => {
            manager.sweep_expired_llgr_stale(tokio::time::Instant::now());
        }
    })];
    assert!(
        manager.source_departure.is_some(),
        "{leaves:?} {waits:?} both={both} is paged"
    );
    while manager.source_departure.is_some() {
        turns.push(entry_work(|| manager.advance_source_departure()));
        while out.iter_mut().any(|rx| rx.try_recv().is_ok()) {}
    }
    let sum = |index: usize| turns.iter().map(|work| work[index]).sum();
    let most = |index: usize| turns.iter().map(|work| work[index]).max().unwrap();
    assert_eq!(manager.unicast_release_in_progress(FAMILY.0), releasing);
    assert!(manager.selection_deferred(IPV6));
    assert_eq!(manager.selection_deferred(FAMILY), waits == Waits::Both);
    assert_eq!(manager.loc_rib.family_lens().unicast[1], 0);
    assert_paced_fallbacks_where(&manager.metrics, |job| job == "source_departure", &[]);
    ([sum(0), sum(1)], [most(0), most(1)])
}

/// No turn grows with the rows of the source or with the groups, however its
/// routes leave: in the middle of a release, after it, and before it. IPv6
/// routes on the same session take more turns, but no longer ones.
#[tokio::test(start_paused = true)]
async fn routes_that_leave_in_a_hold_take_turns_of_one_size() {
    for leaves in [
        Leaves::Down,
        Leaves::EndOfRib,
        Leaves::TimeEnds,
        Leaves::TurnsLongLived,
        Leaves::SecondDrop,
        Leaves::Monitored,
        Leaves::Deleted,
        Leaves::LongLivedEnds,
    ] {
        for waits in [Waits::Ipv6Releasing, Waits::Ipv6, Waits::Both] {
            let mut measured = Vec::new();
            for both in [false, true] {
                for (count, clients) in [(32, 8), (32, 32), (128, 8), (128, 32)] {
                    let (total, peak) = leave_in_pages(leaves, waits, both, count, clients).await;
                    measured.push((count, clients, both, total, peak));
                }
            }
            let (.., one) = measured[0];
            assert!(
                one != [0; 2] && measured.iter().all(|(.., peak)| *peak == one),
                "{leaves:?} {waits:?} (rows, groups, both families, [selected, staged] in all, \
                 most in one turn): {measured:?}"
            );
        }
    }
}

/// A source leaves before the first turn of the release, so its pages select the
/// first rows. The Loc-RIB has its full size from the first page on, as when the
/// release comes first, and no page copies a part of it to a larger one.
#[test]
fn pages_before_the_first_turn_of_a_release_find_room_in_the_loc_rib() {
    const ROWS: u32 = 4096;
    let mut manager = manager_with_dormant_waiter();
    let _out = join_groups(&mut manager, 2);
    announce(&mut manager, SOURCE, rows(SOURCE, ROWS, 200));
    announce(&mut manager, OTHER, rows(OTHER, ROWS, 100));
    manager.retention_page_rows = 64;
    end_the_wait(&mut manager);
    assert!(manager.unicast_release_in_progress(FAMILY.0) && manager.loc_rib.is_empty());
    manager.handle_update(RibUpdate::PeerDown {
        peer: peer_v4(SOURCE),
        session_id: 1,
    });
    assert!(manager.paging_source_input());
    let room = manager.loc_rib.physical_buckets();
    assert!(room >= ROWS as usize, "{room}");
    while manager.source_departure.is_some() {
        manager.advance_source_departure();
        assert_eq!(manager.loc_rib.physical_buckets(), room);
    }
    drain_unicast_release(&mut manager);
    assert_eq!(manager.loc_rib.len(), ROWS as usize);
    assert_eq!(manager.loc_rib.physical_buckets(), room);
}

/// The source is the last neighbor that the family waits for. The release
/// starts after the pages, with no timer and no other message.
#[tokio::test(start_paused = true)]
async fn the_last_awaited_source_restarts_and_its_family_is_released() {
    const ROWS: u32 = 4096;
    let mut manager = manager_with_dormant_waiter();
    super::super::distribution_window::untimed_window(&mut manager);
    manager.outbound_row_credit_override = None;
    let source = peer_v4(WAITER);
    for message in receive_only_waiter(source, 1, &[FAMILY]) {
        manager.handle_update(message);
    }
    let mut out = join(&mut manager, 0, Receives::Winner);
    manager.handle_update(received(WAITER, 1, rows(WAITER, ROWS, 100)));
    drain_route_chunks(&mut manager);
    assert!(manager.selection_deferred(FAMILY));

    let (tx, mut driven) = Driven::new(manager);
    tx.try_send(restart(WAITER, 1, 120, 360)).unwrap();
    let (mut sent, mut paged) = (0, 0);
    loop {
        let paging = driven.poll().await.paging;
        paged += usize::from(paging);
        let Ok(update) = out.try_recv().map(delivered) else {
            continue;
        };
        assert!(!paging, "sent beside a page");
        sent += update.announce.len();
        if update.end_of_rib.contains(&FAMILY) {
            break;
        }
    }
    assert_eq!(sent, ROWS as usize, "End-of-RIB before the last route");
    assert!(paged >= 3, "{paged}");
}

/// A page that only sets stale flags selects nothing, so the limit of paths
/// that a page may select doesn't shorten it. That holds in a release, which
/// waits for the pages, and without one. A second restart deletes the stale
/// routes and selects, so its pages stay below the limit.
#[tokio::test]
async fn pages_that_only_set_flags_hold_as_many_rows_as_fit() {
    struct Reset(usize);
    impl Drop for Reset {
        fn drop(&mut self) {
            crate::loc_rib::TEST_PAGE_CANDIDATES.set(self.0);
        }
    }
    fn pages(manager: &mut RibManager) -> usize {
        let mut pages = 0;
        while manager.source_departure.is_some() {
            pages += usize::from(manager.departure_input_page_due());
            manager.advance_source_departure();
        }
        pages
    }
    let _reset = Reset(crate::loc_rib::TEST_PAGE_CANDIDATES.replace(PAGE / 8));
    let count = 4 * PAGE;
    for releasing in [true, false] {
        let (mut manager, _out) = half_released(u32::try_from(count).unwrap(), 2);
        if !releasing {
            drain_unicast_release(&mut manager);
        }
        manager.handle_update(restart(SOURCE, 1, 120, 360));
        let first = pages(&mut manager);
        drain_unicast_release(&mut manager);
        let stale = manager.ribs[&peer_v4(SOURCE)].gr_stale_family_len(FAMILY);
        assert_eq!(stale, count);

        manager.handle_update(registering_peer_up(peer_v4(SOURCE), 2));
        manager.handle_update(restart(SOURCE, 2, 120, 360));
        let second = pages(&mut manager);
        assert!(
            first <= 5 && second >= 32,
            "releasing={releasing}: {first} pages, then {second}"
        );
    }
}

/// A source that leaves before the hold has started takes one step, with its
/// counted cause.
#[tokio::test(start_paused = true)]
async fn one_step_retirements_in_a_hold_are_counted() {
    #[derive(Debug, PartialEq)]
    enum Step {
        TimerEnds,
        Promotion,
        LongLivedEnds,
        Down,
        EndOfRib,
        FamilyNotKept,
    }
    let source = peer_v4(SOURCE);
    for (step, cause) in [
        (Step::TimerEnds, "selection_release"),
        (Step::Promotion, "selection_release"),
        (Step::LongLivedEnds, "selection_release"),
        (Step::Down, "selection_release"),
        (Step::EndOfRib, "selection_release"),
        (Step::FamilyNotKept, "selection_release"),
    ] {
        let mut manager = manager_with_dormant_waiter();
        manager.outbound_row_credit_override = None;
        announce(&mut manager, SOURCE, rows(SOURCE, 2048, 100));
        if step == Step::FamilyNotKept {
            let prefix = Ipv6Prefix::new("2001:db8::".parse().unwrap(), 48);
            let mut row = make_v6_route(prefix, SOURCE.to_ipv6_mapped());
            set_peer(&mut row, source);
            manager.handle_update(received(SOURCE, 1, vec![row]));
            drain_route_chunks(&mut manager);
        }
        let mut end = if matches!(step, Step::Promotion | Step::LongLivedEnds) {
            llgr_end(SOURCE)
        } else {
            restart(SOURCE, 1, 120, 360)
        };
        if let RibUpdate::PeerGracefulRestart {
            gr_families,
            restart_time,
            ..
        } = &mut end
        {
            *gr_families = ipv4_sendable();
            *restart_time = 120;
        }
        if step == Step::Down {
            end = RibUpdate::PeerDown {
                peer: source,
                session_id: 1,
            };
        }
        manager.handle_update(end);
        drain_source_departure(&mut manager);
        let count = |manager: &RibManager, cause| {
            let labels = [("job", "source_departure"), ("cause", cause)];
            counter_metric_value(&manager.metrics, "bgp_rib_paced_fallback_total", &labels)
        };
        let mut before = 0.0;
        match step {
            Step::TimerEnds | Step::Promotion => manager.sweep_gr_stale(source),
            Step::LongLivedEnds => {
                manager.sweep_gr_stale(source);
                before = count(&manager, cause);
                tokio::time::advance(Duration::from_mins(60)).await;
                manager.sweep_expired_llgr_stale(tokio::time::Instant::now());
                assert!(!manager.ribs.contains_key(&source));
            }
            Step::EndOfRib => {
                manager.handle_update(registering_peer_up(source, 2));
                manager.handle_update(RibUpdate::EndOfRib {
                    peer: source,
                    session_id: 2,
                    afi: FAMILY.0,
                    safi: FAMILY.1,
                });
            }
            Step::Down | Step::FamilyNotKept => {}
        }
        assert!(manager.source_departure.is_none(), "{step:?}");
        assert!(
            (count(&manager, cause) - before - 1.0).abs() < f64::EPSILON,
            "{step:?}"
        );
    }
}

/// The neighbor that a family waits for collides with itself. The family is
/// selected and sent, but its hold stays until a refresh ends, and a client at
/// its prefix limit gets no withheld route before. Pages would withdraw first
/// and leave it with fewer routes until then, so a lost source takes one step,
/// which can fill the slots it frees.
#[tokio::test]
async fn a_source_lost_while_a_hold_waits_for_a_refresh_takes_one_step() {
    let waiter = peer_v4(WAITER);
    // Before the first turn of the release, within it, and after it.
    for (least, selected) in [(0, false), (4, false), (4, true)] {
        let mut manager = manager_with_dormant_waiter();
        let _out = join_groups(&mut manager, 2);
        announce(&mut manager, SOURCE, rows(SOURCE, 2048, 100));
        announce_others(&mut manager);
        for message in receive_only_waiter(waiter, 2, &[FAMILY]) {
            manager.handle_update(message);
        }
        manager.handle_update(RibUpdate::PeerDown {
            peer: waiter,
            session_id: 2,
        });
        while manager.loc_rib.len() < least || manager.release_delivery_pending() {
            manager.advance_unicast_release();
        }
        if selected {
            drain_unicast_release(&mut manager);
        }
        assert_eq!(manager.loc_rib.is_empty(), least == 0);
        assert_eq!(manager.unicast_release_in_progress(FAMILY.0), !selected);
        assert!(manager.selection_convergence_held(FAMILY) && !manager.selection_deferred(FAMILY));

        manager.handle_update(RibUpdate::PeerDown {
            peer: peer_v4(SOURCE),
            session_id: 1,
        });
        assert!(!manager.paging_source_input(), "{least} {selected}");
        let labels = [("job", "source_departure"), ("cause", "selection_release")];
        let counted =
            counter_metric_value(&manager.metrics, "bgp_rib_paced_fallback_total", &labels);
        assert!((counted - 1.0).abs() < f64::EPSILON, "{least} {selected}");
    }
}

/// A source that withdrew most of its paths keeps their slots, so its restart
/// goes in pages although few routes are left. If it is the last neighbor that
/// the family waits for, the release is small enough for the turn that starts
/// it. It waits for the pages all the same, like a larger one.
#[tokio::test]
async fn a_small_release_waits_for_the_pages_of_a_shrunken_source() {
    // Many paths of a few prefixes, and many prefixes.
    for (prefixes, paths) in [(8, 140), (1120, 1)] {
        let mut ends = Vec::new();
        for full in [true, false] {
            let mut manager = manager_with_dormant_waiter();
            manager.full_restart_entry = full;
            let source = peer_v4(WAITER);
            for message in receive_only_waiter(source, 1, &[FAMILY]) {
                manager.handle_update(message);
            }
            let mut out = join(&mut manager, 0, Receives::Winner);
            let mut all = Vec::new();
            for path in 0..paths {
                for mut route in rows(WAITER, prefixes, 100) {
                    route.path_id = path;
                    all.push(route);
                }
            }
            let gone = all[8..].iter();
            let gone = gone.map(|route| (route.prefix, route.path_id)).collect();
            manager.handle_update(received(WAITER, 1, all));
            drain_route_chunks(&mut manager);
            let mut update = received(WAITER, 1, vec![]);
            let RibUpdate::RoutesReceived { withdrawn, .. } = &mut update else {
                unreachable!()
            };
            *withdrawn = gone;
            manager.handle_update(update);
            drain_route_chunks(&mut manager);
            assert_eq!(manager.ribs[&source].len(), 8);
            assert_ne!(manager.needs_paged_retention(source), full);

            manager.handle_update(restart(WAITER, 1, 120, 360));
            assert_eq!(manager.paging_retention(), !full);
            if !full {
                assert!(
                    manager.loc_rib.is_empty() && out.try_recv().is_err(),
                    "{prefixes} prefixes: a release beside the pages"
                );
            }
            drain_source_departure(&mut manager);
            drain_unicast_release(&mut manager);
            assert!(!manager.selection_deferral.as_ref().unwrap().may_hold());
            let mut sent = Vec::new();
            while let Ok(update) = out.try_recv().map(delivered) {
                assert_ne!(sent.last(), Some(&"End-of-RIB".to_owned()));
                sent.extend(update.announce.iter().map(|route| route.prefix.to_string()));
                sent.extend(update.end_of_rib.iter().map(|_| "End-of-RIB".to_owned()));
            }
            assert_eq!(sent.len(), 9, "{sent:?}");
            sent.sort();
            let winners: Vec<_> = (0..8).map(|row| seen(best(&manager, row))).collect();
            assert!((0..8).all(|row| best(&manager, row).is_stale));
            ends.push((sent, winners));
        }
        assert_eq!(ends[0], ends[1]);
    }
}

/// IPv6 waits, and the source that is back sends its IPv6 routes while the
/// pages of its IPv4 End-of-RIB run. They wait for the last page, like every
/// UPDATE of the source, and are sent once when IPv6 is released.
#[tokio::test(start_paused = true)]
async fn ipv6_routes_that_arrive_between_ipv4_pages_wait_for_the_last_one() {
    const ROWS: u32 = 64;
    let source = peer_v4(SOURCE);
    let (tx, mut manager) = manager_with_two_waiters();
    let mut out = join_groups(&mut manager, 2);
    announce(&mut manager, SOURCE, rows(SOURCE, ROWS, 100));
    manager.handle_update(restart(SOURCE, 1, 120, 360));
    drain_source_departure(&mut manager);
    manager.handle_update(registering_peer_up(source, 2));
    let half = rows(SOURCE, ROWS / 2, 100);
    manager.handle_update(received(SOURCE, 2, half.clone()));
    drain_route_chunks(&mut manager);
    end_the_wait(&mut manager);
    drain_unicast_release(&mut manager);
    while out.iter_mut().any(|rx| rx.try_recv().is_ok()) {}

    manager.retention_page_rows = 4;
    manager.handle_update(RibUpdate::EndOfRib {
        peer: source,
        session_id: 2,
        afi: FAMILY.0,
        safi: FAMILY.1,
    });
    let late: Vec<_> = half.iter().map(ipv6_route).collect();
    tx.try_send(received(SOURCE, 2, late.clone())).unwrap();
    let mut turns = 0;
    while manager.source_departure.is_some() {
        assert_eq!(manager.ribs[&source].unicast_lens()[1], 0);
        manager.poll_source_departure_turn();
        turns += 1;
    }
    assert!(turns > 8, "{turns}");
    let update = manager.try_recv_primary().expect("still in the queue");
    manager.handle_update(update);
    drain_route_chunks(&mut manager);
    assert_eq!(
        manager.ribs[&source].unicast_lens(),
        [ROWS as usize / 2, late.len()]
    );
    manager.handle_update(RibUpdate::EndOfRib {
        peer: peer_v4(IPV6_WAITER),
        session_id: 1,
        afi: IPV6.0,
        safi: IPV6.1,
    });
    drain_unicast_release(&mut manager);
    for rx in &mut out {
        let (mut sent, mut gone) = (Vec::new(), 0);
        while let Ok(update) = rx.try_recv().map(delivered) {
            sent.extend(update.announce.iter().map(|route| route.prefix));
            gone += update.unicast_withdrawals().count();
        }
        sent.sort();
        let want: Vec<_> = late.iter().map(|route| route.prefix).collect();
        assert_eq!((sent, gone), (want, ROWS as usize / 2));
    }
}

/// The hold's time is over when a source with both families is deleted: the
/// timer has not run yet, or it has and the release has not had its first turn.
/// The source's routes leave before the release selects any, so no client gets
/// one, and all end as if the source had left in one step.
#[tokio::test(start_paused = true)]
async fn a_source_deleted_when_the_hold_time_is_over_is_never_sent() {
    const ROWS: u32 = 64;
    let source = peer_v4(SOURCE);
    for (away, timer_ran) in [(false, false), (false, true), (true, false), (true, true)] {
        let mut ends = Vec::new();
        for paged in [false, true] {
            let (_tx, mut manager) = manager_with_two_waiters();
            let mut out = join_groups(&mut manager, 2);
            manager.full_restart_entry = !paged;
            manager.retention_page_rows = if paged { 4 } else { usize::MAX };
            announce(&mut manager, SOURCE, with_ipv6(rows(SOURCE, ROWS, 200)));
            // Another path for half of the prefixes, and prefixes of its own.
            let others = (ROWS / 2..2 * ROWS).map(|row| make_route(prefix(row), OTHER));
            announce(&mut manager, OTHER, with_ipv6(others.collect()));
            if away {
                let mut end = restart(SOURCE, 1, 1800, 3600);
                if let RibUpdate::PeerGracefulRestart { gr_families, .. } = &mut end {
                    *gr_families = BOTH.to_vec();
                }
                manager.handle_update(end);
                drain_source_departure(&mut manager);
            }
            tokio::time::advance(Duration::from_mins(21)).await;
            if timer_ran {
                manager.expire_selection_deferral();
                assert!(manager.unicast_release_in_progress(FAMILY.0));
                assert!(manager.unicast_release_in_progress(IPV6.0));
            }
            assert!(manager.loc_rib.is_empty());
            if !away {
                // A deleted neighbor's session ends first.
                manager.handle_update(RibUpdate::PeerDown {
                    peer: source,
                    session_id: 1,
                });
                assert_eq!(manager.paging_source_input(), paged);
                drain_source_departure(&mut manager);
            }
            manager.handle_update(RibUpdate::PeerDeleted {
                peer: source,
                label: None,
                keep_series: false,
            });
            assert_eq!(manager.paging_source_input(), paged && away);
            drain_source_departure(&mut manager);
            assert!(!manager.ribs.contains_key(&source));
            if !timer_ran {
                assert!(manager.loc_rib.is_empty() && out.iter().all(mpsc::Receiver::is_empty));
                manager.expire_selection_deferral();
            }
            drain_unicast_release(&mut manager);
            assert!(!manager.selection_deferral.as_ref().unwrap().may_hold());
            let mut tables = Vec::new();
            for rx in &mut out {
                let (mut table, mut markers) = (BTreeSet::new(), Vec::new());
                while let Ok(update) = rx.try_recv().map(delivered) {
                    assert_eq!(update.unicast_withdrawals().count(), 0);
                    for route in update.announce.iter() {
                        assert_eq!(route.peer, peer_v4(OTHER));
                        let family = crate::manager::helpers::prefix_family(&route.prefix);
                        assert!(!markers.contains(&family), "End-of-RIB before a route");
                        table.insert(seen(route));
                    }
                    markers.extend(update.end_of_rib.iter().copied());
                }
                markers.sort_by_key(|&(afi, _)| afi as u16);
                assert_eq!(markers, BOTH);
                assert_eq!(table.len(), 3 * ROWS as usize);
                tables.push(table);
            }
            let mut winners: Vec<_> = manager.loc_rib.iter().map(seen).collect();
            winners.sort();
            ends.push((tables, winners));
        }
        assert!(ends[0] == ends[1], "away={away} timer_ran={timer_ran}");
    }
}

/// IPv6 waits, and a source with both families drops. Between its pages, an
/// UPDATE of another source runs if it shares no prefix with the source, and
/// waits for the last page if it shares one of the family that waits.
#[tokio::test(start_paused = true)]
async fn an_update_that_shares_a_waiting_ipv6_prefix_runs_after_the_last_page() {
    const ROWS: u32 = 64;
    for (row, shares) in [(0, true), (ROWS - 1, true), (ROWS, false)] {
        let (tx, mut manager) = manager_with_two_waiters();
        let _out = join_groups(&mut manager, 2);
        announce(&mut manager, SOURCE, with_ipv6(rows(SOURCE, ROWS, 100)));
        register_test_peer(&mut manager, peer_v4(OTHER), 1);
        end_the_wait(&mut manager);
        drain_unicast_release(&mut manager);
        manager.retention_page_rows = 4;
        manager.handle_update(RibUpdate::PeerDown {
            peer: peer_v4(SOURCE),
            session_id: 1,
        });
        let route = ipv6_route(&make_route(prefix(row), OTHER));
        tx.try_send(received(OTHER, 1, vec![route])).unwrap();
        let arrived = |manager: &RibManager| {
            (manager.ribs.get(&peer_v4(OTHER))).is_some_and(|rib| rib.unicast_lens() == [0, 1])
        };
        let mut between = false;
        while manager.paging_source_input() {
            assert!(!(shares && arrived(&manager)), "row {row}");
            manager.poll_source_departure_turn();
            between |= manager.paging_source_input() && arrived(&manager);
        }
        assert_eq!(between, !shares, "row {row}");
        drain_source_departure(&mut manager);
        if let Some(update) = manager.try_recv_primary() {
            manager.handle_update(update);
        }
        drain_route_chunks(&mut manager);
        assert!(arrived(&manager) && manager.selection_deferred(IPV6));
        assert!(manager.loc_rib.is_empty());
    }
}
