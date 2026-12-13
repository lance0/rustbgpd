//! The incumbent owns the table; the inventory walk uses neither the founder's
//! private builder nor its discovery cursor.

use super::*;

#[test]
fn borrowed_walk_does_not_defer_a_cold_first_member_registration() {
    let (mut manager, peers, mut receivers) = occupied_fixture(4);
    let (source, destination, policy, view) =
        occupy_destination(&mut manager, &peers, &mut receivers);
    assert_eq!(view.len(), ROWS as usize);

    let (reply, mut response) = oneshot::channel();
    manager.begin_destination_prestage(peers[2], Some(&policy), reply);
    manager.advance_destination_prestage();
    assert!(manager.pending_destination_prestage.is_some());

    manager.first_group_build_min_routes = 1;
    let founder = peer_v4(Ipv4Addr::new(10, 43, 0, 9));
    let _founder_rx = join_overlap_founder(&mut manager, 9);
    let job = manager
        .first_group_build
        .as_ref()
        .expect("a cold founder starts beside the borrowed walk");
    assert_eq!(job.peer, founder);
    assert_ne!(job.gid, source, "the founder owns a different table");
    assert_ne!(job.gid, destination, "the founder owns a different table");
    assert!(manager.pending_destination_prestage.is_some());

    // Completing the walk while the founder's private scan runs must leave
    // the proof and both write logs intact.
    while manager.pending_destination_prestage.is_some() {
        manager.advance_destination_prestage();
    }
    assert_eq!(
        response.try_recv().unwrap(),
        Ok(crate::update::DestinationPreparation::Staged)
    );

    // Publication registers the founder and emits its own table only. The
    // borrowed proof is not its table and must not be retired with it.
    while manager.first_group_build.is_some() {
        manager.advance_first_group_build();
    }
    assert!(manager.prestaged_inventory.is_some());
    assert!(manager.group_ribs[&source].inventory_log.is_some());
    assert!(manager.group_ribs[&destination].inventory_log.is_some());

    // Nothing changed since the proof, so the cohort must take it instead of
    // rebuilding the inventory under its fence.
    for receiver in &mut receivers[2..] {
        while receiver.try_recv().map(delivered).is_ok() {}
    }
    commit_fenced(&mut manager, &peers[2..], &policy);

    let moved = manager.grouped_member_of(peers[2]).unwrap();
    assert_eq!(manager.grouped_member_of(peers[3]), Some(moved));
    assert_ne!(moved, source);
    for receiver in &mut receivers[2..] {
        let mut moved_view = BTreeMap::new();
        absorb_wire(receiver, &mut moved_view, &mut Vec::new());
        assert_eq!(moved_view, view);
    }
    assert!(
        receivers[0].try_recv().is_err(),
        "the prepare and the concurrent build must not emit to the incumbent"
    );
}
