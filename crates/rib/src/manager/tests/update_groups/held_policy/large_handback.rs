//! Only a successful reservation enrolls a held member in policy release.
use super::*;

#[expect(
    clippy::too_many_lines,
    reason = "drive one held move through the retry and release in order"
)]
fn held(full: bool, change: bool, restore: bool) -> Client {
    let mut fleet = replacement_readiness_fleet_n(&PolicyChain::new(vec![]), 5);
    let [a, b, stable] = [2, 3, 4].map(|i| fleet.members[i]);
    let big: Vec<_> = (0..1100_u32)
        .map(|i| Ipv4Prefix::new(Ipv4Addr::from(0x0b00_0000 + (i << 8)), 24))
        .collect();
    for chunk in big.chunks(64) {
        let rows = chunk
            .iter()
            .map(|p| make_route_with_lp(*p, Ipv4Addr::new(192, 0, 2, 42), 100))
            .collect();
        churn_fixture_source(&mut fleet.manager, rows, vec![]);
        for rx in &mut fleet.receivers {
            while rx.try_recv().map(delivered).is_ok() {}
        }
    }
    fleet.manager.initial_member_replays.min_routes = Some(1);
    assert!(fleet.manager.loc_rib.len() >= fleet.manager.initial_member_replay_min_routes());
    let dead = Prefix::V4(fleet.shared_prefix);
    let mut tag = deny_statement(fleet.shared_prefix);
    tag.prefix = None;
    tag.action = PolicyAction::Permit;
    tag.modifications.communities_add.push(NEW);
    let next = PolicyChain::new(vec![Policy {
        entries: vec![deny_statement(fleet.shared_prefix), tag],
        default_action: PolicyAction::Permit,
    }]);
    let old = community_chain(OLD);
    let back = fleet
        .manager
        .apply_export_policy_replacements_deferring_residual(batch_replacements(
            &fleet.members,
            &old,
        ))
        .unwrap();
    assert_eq!(back, [] as [PeerId; 0]);
    let mut clients = [Client::default(), Client::default()];
    for (c, rx) in clients.iter_mut().zip(&mut fleet.receivers[2..4]) {
        c.read(rx);
        assert!(c.routes.contains_key(&(dead, 0)));
        c.order.clear();
    }
    let back = fleet
        .manager
        .apply_export_policy_replacements_deferring_residual(batch_replacements(&[stable], &next))
        .unwrap();
    assert_eq!(back, [] as [PeerId; 0]);
    let _waiter = arm(&mut fleet);
    let m = &mut fleet.manager;
    assert!(m.selection_deferred(FAMILY));
    for p in [a, b] {
        m.owe_eor(p, FAMILY);
    }
    let gid = m.grouped_member_of(a);
    let tx = m.outbound_peers[&a].clone();
    let permits: Vec<_> = (0..if full { tx.capacity() } else { 0 })
        .map(|_| tx.clone().try_reserve_owned().unwrap())
        .collect();
    let proof = m.initial_group_admitted(a).map(|_| ());
    let replacements = batch_replacements(&[a, b], &next);
    let back = if restore {
        let (reply, mut rx) = oneshot::channel();
        m.handle_update(RibUpdate::RestorePeerExportPoliciesAuthoritatively {
            replacements,
            reply,
        });
        rx.try_recv()
            .unwrap()
            .unwrap()
            .into_iter()
            .filter(|r| {
                matches!(
                    r,
                    crate::update::PeerExportPolicyRestoreReceipt::Deferred { .. }
                )
            })
            .map(|r| r.peer())
            .collect()
    } else {
        m.apply_export_policy_replacements_deferring_residual(replacements)
            .unwrap()
    };
    assert!(m.held_policy_page(b, 0).is_some());
    assert_eq!(m.held_policy_page(a, 0).is_some(), !full);
    if !back.is_empty() {
        assert_eq!(back, [a]);
        assert_eq!(m.grouped_member_of(a), gid);
        assert!(m.held_policy_page(a, 0).is_none());
        assert_eq!(m.initial_group_admitted(a).map(|_| ()), proof);
        assert!(!m.dirty_peers.contains(&a));
    }
    assert_eq!(full, !back.is_empty());
    drop(permits);
    for (c, rx) in clients.iter_mut().zip(&mut fleet.receivers[2..4]) {
        c.read(rx);
    }
    if change {
        churn_fixture_source(
            m,
            vec![make_route_with_lp(
                big[5],
                Ipv4Addr::new(192, 0, 2, 42),
                150,
            )],
            vec![Prefix::V4(big[7])],
        );
        for (c, rx) in clients.iter_mut().zip(&mut fleet.receivers[2..4]) {
            c.read(rx);
        }
    }
    for peer in back {
        let out = m
            .apply_paced_export_policies(batch_replacements(&[peer], &next), None, restore)
            .unwrap();
        assert_eq!(out.applied, 1);
    }
    m.expire_selection_deferral();
    for _ in 0..512 {
        for (c, rx) in clients.iter_mut().zip(&mut fleet.receivers[2..4]) {
            c.read(rx);
        }
        for rx in [0, 1, 4] {
            while fleet.receivers[rx].try_recv().map(delivered).is_ok() {}
        }
        let m = &mut fleet.manager;
        if m.unicast_release_runnable() {
            m.advance_unicast_release();
        } else if m.next_late_release_join().is_some() {
            m.recover_late_release_join();
        } else if m.resync_tick_pending() {
            m.resync_dirty_peers_bounded();
            m.wake_initial_member_replay();
            m.service_initial_member_replay();
        } else if m.is_initial_member_replay(a) || m.is_initial_member_replay(b) {
            m.wake_initial_member_replay();
            m.service_initial_member_replay();
        } else {
            break;
        }
    }
    for (c, rx) in clients.iter_mut().zip(&mut fleet.receivers[2..4]) {
        c.read(rx);
    }
    assert!(fleet.manager.dirty_peers.is_empty());
    let [a, b] = clients;
    assert_eq!(b.markers, 1);
    assert_eq!(a.routes.len(), b.routes.len());
    assert!(!a.routes.contains_key(&(dead, 0)));
    assert!(
        a.routes
            .values()
            .all(|(_, t)| t.contains(&NEW) && !t.contains(&OLD)),
        "final tags"
    );
    a
}

#[test]
fn a_held_client_handed_back_ends_like_one_that_moved() {
    for change in [false, true] {
        for restore in [false, true] {
            let control = held(false, change, restore);
            let back = held(true, change, restore);
            assert_eq!(control.markers, 1);
            assert_eq!(back.markers, 1, "one End-of-RIB");
            assert_eq!(control.routes, back.routes);
        }
    }
}
