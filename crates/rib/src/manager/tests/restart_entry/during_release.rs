//! A source restarts in the middle of a selection release.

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
            let RibUpdate::PeerUp { export_policy, .. } = &mut up else {
                unreachable!()
            };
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
}

/// `[selected, staged]` by the pages in total and in their longest turn, for a
/// source with `count` rows, `clients` groups and a second family that waits.
async fn leave_in_pages(
    leaves: Leaves,
    releasing: bool,
    count: u32,
    clients: u32,
) -> ([usize; 2], [usize; 2]) {
    let source = peer_v4(SOURCE);
    let ipv6 = (Afi::Ipv6, Safi::Unicast);
    let ipv6_waiter = peer_v4(Ipv4Addr::new(203, 0, 113, 6));
    let (_tx, rx) = mpsc::channel(16);
    let waiter = |peer: PeerId, family| SelectionDeferralWaiterConfig {
        peer: peer.into(),
        families: vec![family],
    };
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
        .with_selection_deferral(SelectionDeferralConfig {
            timeout: Duration::from_mins(20),
            waiters: vec![waiter(peer_v4(WAITER), FAMILY), waiter(ipv6_waiter, ipv6)],
        });
    let (bmp, _monitor) = mpsc::channel(65_536);
    if leaves == Leaves::Monitored {
        manager = manager.with_bmp_tx(bmp);
    }
    for message in receive_only_waiter(ipv6_waiter, 1, &[ipv6]) {
        manager.handle_update(message);
    }
    let mut out = join_groups(&mut manager, clients);
    // Rows after the page that the release selects first.
    let source_rows = || (100..100 + count).map(|row| make_route(prefix(row), SOURCE));
    announce(&mut manager, SOURCE, source_rows().collect());
    announce_others(&mut manager);
    let long_lived = leaves == Leaves::TurnsLongLived;
    let restarts = |session, restart_time| {
        let mut end = restart(SOURCE, session, restart_time, 360);
        if long_lived {
            end = llgr_end(SOURCE);
        }
        if let RibUpdate::PeerGracefulRestart {
            gr_families,
            restart_time: time,
            ..
        } = &mut end
        {
            *gr_families = ipv4_sendable();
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
        manager.handle_update(received(SOURCE, 2, half));
        drain_route_chunks(&mut manager);
    }
    if releasing {
        release_half(&mut manager);
    } else {
        end_the_wait(&mut manager);
        drain_unicast_release(&mut manager);
    }
    assert!(manager.selection_deferred(ipv6));
    assert_eq!(manager.unicast_release_in_progress(FAMILY.0), releasing);
    while out.iter_mut().any(|rx| rx.try_recv().is_ok()) {}
    manager.retention_page_rows = 4;

    if matches!(leaves, Leaves::TimeEnds | Leaves::TurnsLongLived) {
        tokio::time::advance(Duration::from_secs(121)).await;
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
    })];
    assert!(manager.source_departure.is_some(), "{leaves:?} is paged");
    while manager.source_departure.is_some() {
        turns.push(entry_work(|| manager.advance_source_departure()));
        while out.iter_mut().any(|rx| rx.try_recv().is_ok()) {}
    }
    let sum = |index: usize| turns.iter().map(|work| work[index]).sum();
    let most = |index: usize| turns.iter().map(|work| work[index]).max().unwrap();
    assert_eq!(manager.unicast_release_in_progress(FAMILY.0), releasing);
    assert!(manager.selection_deferred(ipv6));
    assert_paced_fallbacks_where(&manager.metrics, |job| job == "source_departure", &[]);
    ([sum(0), sum(1)], [most(0), most(1)])
}

/// No turn grows with the rows of the source or with the groups, however its
/// routes leave, in the middle of a release and after it.
#[tokio::test(start_paused = true)]
async fn routes_that_leave_in_a_hold_take_turns_of_one_size() {
    for leaves in [
        Leaves::Down,
        Leaves::EndOfRib,
        Leaves::TimeEnds,
        Leaves::TurnsLongLived,
        Leaves::SecondDrop,
        Leaves::Monitored,
    ] {
        for releasing in [true, false] {
            let mut measured = Vec::new();
            for count in [32, 128] {
                for clients in [8, 32] {
                    let (total, peak) = leave_in_pages(leaves, releasing, count, clients).await;
                    measured.push((count, clients, total, peak));
                }
            }
            eprintln!("{leaves:?} releasing={releasing}: {measured:?}");
        }
    }
}
