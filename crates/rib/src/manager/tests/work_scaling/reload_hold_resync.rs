//! A released cohort of private writers owes K table walks, not K in one turn.

use super::super::grouped_move_work::measured;
use super::*;

fn released_hold_work(size: usize) -> (usize, usize) {
    const OLD: u32 = 0xFC00_0001;
    const NEW: u32 = 0xFC00_0002;
    let (_tx, mut manager) = manager();
    let arm = ResidualArm::Ungrouped;
    let mut receivers = members(&mut manager, size, false, Some(&arm.chain(OLD)));
    assert!((0..size).all(|i| manager.grouped_member_of(member(i)).is_none()));
    arm.seed(&mut manager);
    assert_eq!(
        tagged_per_member(&mut receivers, |_| OLD),
        vec![RESIDUAL_ROWS; size]
    );

    let set_holds = |manager: &mut RibManager, peers| {
        let (reply, mut done) = oneshot::channel();
        manager.handle_update(RibUpdate::SetExportReloadHolds { peers, reply });
        done.try_recv().unwrap();
    };
    set_holds(
        &mut manager,
        (0..size).map(|i| member(i).endpoint().unwrap()).collect(),
    );
    // Ordinary missed UPDATEs can owe just their keys. Changing the policy
    // while held forces a private full-table resync instead.
    for index in 0..size {
        let (reply, mut installed) = oneshot::channel();
        manager.handle_update(RibUpdate::ReplacePeerExportPolicy {
            peer: member(index),
            expected_registration: None,
            export_policy: Some(arm.chain(NEW)),
            reply,
        });
        installed.try_recv().unwrap().unwrap();
    }
    assert_eq!(manager.dirty_peers.len(), size);
    assert_eq!(drain(&mut receivers), (0, 0));

    let mut peak_ingest = 0;
    let mut peak_tick = 0;
    let IpAddr::V4(source) = external().addr() else {
        unreachable!()
    };
    let mut admitted = vec![HashSet::new(); size];
    // Keep the table size fixed while a new best arrives between every
    // two ticks. No elapsed-time budget should be needed to yield.
    for round in 0..size {
        let route = make_route_with_lp(prefix(2, 0), source, 200 + u32::try_from(round).unwrap());
        let ((), work) = measured(|| {
            if round == 0 {
                set_holds(&mut manager, BTreeSet::new());
            }
            manager.handle_update(test_routes_received(external(), vec![route]));
            drain_route_chunks(&mut manager);
        });
        peak_ingest = peak_ingest.max(work.total("resync winner rows"));
        let (_, work) = measured(|| manager.resync_dirty_peers_bounded());
        peak_tick = peak_tick.max(work.total("resync winner rows"));
        for (rx, wire) in receivers.iter_mut().zip(&mut admitted) {
            while let Ok(update) = rx.try_recv() {
                assert_eq!(update.unicast_withdrawals().count(), 0);
                for route in update.announce.iter() {
                    assert!(route.communities().contains(&NEW));
                    wire.insert(route.prefix);
                }
            }
        }
    }
    assert!(manager.dirty_peers.is_empty(), "K={size}: recovery starved");
    let expected: HashSet<_> = manager.loc_rib.iter().map(|route| route.prefix).collect();
    assert_eq!(expected.len(), RESIDUAL_ROWS + 1);
    for wire in admitted {
        assert_eq!(wire, expected, "K={size}: missed a held or new route");
    }
    (peak_ingest, peak_tick)
}

#[test]
fn held_ungrouped_policy_context_resync_waits_for_the_resync_tick() {
    let peaks = [SMALL, LARGE].map(released_hold_work);
    assert_eq!(
        peaks,
        [(0, RESIDUAL_ROWS + 1); 2],
        "peak (ingest, tick) winner visits at K={SMALL}/{LARGE}"
    );
}
