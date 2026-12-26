//! A source restarts in the middle of a selection release.

use super::pages::Driven;
use super::selection_deferral_dirty_rtbh::{WAITER, manager_with_dormant_waiter};
use super::*;
use crate::manager::ROUTES_RECEIVED_CHUNK_SIZE as PAGE;

/// Rows of another source, so that no release here is small enough to finish
/// in the turn that starts it.
const OTHERS: u32 = 64;

/// `clients` with a policy each, so each in a group of its own, and a release
/// that has selected a few of `count` rows of the source.
fn half_released(
    count: u32,
    clients: u32,
) -> (RibManager, Vec<mpsc::Receiver<OutboundRouteUpdate>>) {
    crate::loc_rib::TEST_PAGE_ROWS.set(4);
    let mut manager = manager_with_dormant_waiter();
    super::super::distribution_window::untimed_window(&mut manager);
    manager.outbound_row_credit_override = None;
    for message in receive_only_waiter(peer_v4(WAITER), 1, &[FAMILY]) {
        manager.handle_update(message);
    }
    let out = (0..clients)
        .map(|index| {
            let (tx, rx) = mpsc::channel(4096);
            let mut up = peer_up(client(index), 1, Receives::Winner, tx);
            let RibUpdate::PeerUp { export_policy, .. } = &mut up else {
                unreachable!()
            };
            *export_policy = Some(super::super::update_groups::community_chain(index));
            manager.handle_update(up);
            rx
        })
        .collect();
    announce(&mut manager, SOURCE, rows(SOURCE, count, 100));
    let others = (1000..1000 + OTHERS).map(|row| make_route(prefix(row), OTHER));
    announce(&mut manager, OTHER, others.collect());
    assert_eq!(manager.loc_rib.len(), 0);
    manager.handle_update(RibUpdate::EndOfRib {
        peer: peer_v4(WAITER),
        session_id: 1,
        afi: FAMILY.0,
        safi: FAMILY.1,
    });
    while manager.loc_rib.len() < 4 || manager.release_delivery_pending() {
        manager.advance_unicast_release();
    }
    assert!(manager.unicast_release_in_progress(FAMILY.0));
    (manager, out)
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

/// What still takes one step while a family waits, with its counted cause.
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
        (Step::TimerEnds, "ineligible_shape"),
        (Step::Promotion, "selection_release"),
        (Step::LongLivedEnds, "ineligible_shape"),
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
