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
    for page in [2, PAGE] {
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
