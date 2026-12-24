use super::*;

const MIDDLE: u32 = 0xfde8_0012;
const SOURCE: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 54);

fn fixture_prefixes() -> [Prefix; 4] {
    [
        Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24)),
        Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24)),
        Prefix::V6(Ipv6Prefix::new("2001:db8:54::".parse().unwrap(), 48)),
        Prefix::V6(Ipv6Prefix::new("2001:db8:55::".parse().unwrap(), 48)),
    ]
}

fn policy(tag: u32, deny: Option<Prefix>) -> PolicyChain {
    let mut statement = deny_statement(Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0));
    statement.prefix = deny;
    let mut entries = Vec::new();
    if deny.is_some() {
        entries.push(statement.clone());
    }
    statement.prefix = None;
    statement.action = PolicyAction::Permit;
    statement.modifications.communities_add.push(tag);
    entries.push(statement);
    PolicyChain::new(vec![Policy {
        entries,
        default_action: PolicyAction::Deny,
    }])
}

fn replace(manager: &mut RibManager, peers: &[PeerId], policy: &PolicyChain) {
    manager
        .apply_export_policy_replacements_synchronously(batch_replacements(peers, policy))
        .unwrap();
}

// The fleet drains its initial dump. Retag all permitted rows so each oracle
// starts from a full table delivered on the same channel used for both moves.
fn old_fleet(denied: Prefix) -> BatchedPcbFleet {
    let mut fleet = replacement_readiness_fleet(&deny_prefixes_chain(&[denied]));
    replace(
        &mut fleet.manager,
        &fleet.members,
        &policy(OLD, Some(denied)),
    );
    fleet
}

fn assert_table(client: &Client, expected: impl IntoIterator<Item = (Prefix, u32)>) {
    let mut count = 0;
    for (prefix, tag) in expected {
        let (source, tags) = client
            .routes
            .get(&(prefix, 0))
            .expect("missing client route");
        assert_eq!(*source, peer_v4(SOURCE), "{prefix:?}");
        assert_eq!(tags, &[tag], "{prefix:?}");
        count += 1;
    }
    assert_eq!(client.routes.len(), count, "unexpected client identity");
}

pub(super) fn release_turn(manager: &mut RibManager) -> bool {
    if manager.unicast_release_runnable() {
        manager.advance_unicast_release();
    } else if manager.next_late_release_join().is_some() {
        manager.recover_late_release_join();
    } else if manager.resync_tick_pending() {
        manager.resync_dirty_peers(true);
    } else {
        return false;
    }
    true
}

fn finish_release(fleet: &mut BatchedPcbFleet, client: &mut Client, index: usize) {
    for _ in 0..256 {
        let advanced = release_turn(&mut fleet.manager);
        client.read(&mut fleet.receivers[index]);
        if !advanced {
            return;
        }
    }
    panic!("release did not finish");
}

#[test]
fn two_held_moves_keep_original_rows_then_publish_only_the_latest_policy() {
    let [gone, added, v6a, v6b] = fixture_prefixes();
    let mut fleet = old_fleet(added);
    let mover = fleet.members[0];
    let middle = policy(MIDDLE, None);
    let latest = policy(NEW, Some(gone));
    replace(&mut fleet.manager, &fleet.members[2..3], &middle);
    replace(&mut fleet.manager, &fleet.members[3..4], &latest);
    let mut client = Client::default();
    client.read(&mut fleet.receivers[0]);
    assert_table(&client, [gone, v6a, v6b].map(|p| (p, OLD)));
    let _waiter = arm(&mut fleet);
    assert!(fleet.manager.selection_deferred(FAMILY));
    fleet.manager.owe_eor(mover, FAMILY);

    for (chain, tag) in [(&middle, MIDDLE), (&latest, NEW)] {
        client.order.clear();
        replace(&mut fleet.manager, &[mover], chain);
        client.read(&mut fleet.receivers[0]);
        assert_table(&client, [(gone, OLD), (v6a, tag), (v6b, tag)]);
        assert!(
            client
                .order
                .iter()
                .all(|(_, p, _)| matches!(p, Prefix::V6(_)))
        );
        assert_eq!(client.markers, 0);
    }
    fleet.manager.expire_selection_deferral();
    finish_release(&mut fleet, &mut client, 0);
    assert_table(&client, [added, v6a, v6b].map(|p| (p, NEW)));
    assert_eq!(client.markers, 1);
}

#[test]
fn move_overtaking_release_does_not_strand_a_subsequently_withdrawn_key() {
    let [k, kept, v6a, v6b] = fixture_prefixes();
    let mut fleet = old_fleet(k);
    let mover = fleet.members[0];
    let middle = policy(MIDDLE, Some(k));
    let latest = policy(NEW, None);
    replace(&mut fleet.manager, &fleet.members[2..3], &middle);
    replace(&mut fleet.manager, &fleet.members[3..4], &latest);
    let mut client = Client::default();
    client.read(&mut fleet.receivers[0]);
    let _waiter = arm(&mut fleet);
    fleet.manager.owe_eor(mover, FAMILY);
    replace(&mut fleet.manager, &[mover], &middle);
    client.read(&mut fleet.receivers[0]);
    assert_table(&client, [(kept, OLD), (v6a, MIDDLE), (v6b, MIDDLE)]);

    // Accept another policy command after the common release walk opens the
    // family, but before this client's replay. Withdraw K before its next turn.
    fleet.manager.expire_selection_deferral();
    for _ in 0..64 {
        if !fleet.manager.owed_release_open(FAMILY) {
            break;
        }
        assert!(release_turn(&mut fleet.manager));
    }
    assert!(!fleet.manager.selection_deferred(FAMILY));
    assert!(!fleet.manager.owed_release_open(FAMILY));
    client.read(&mut fleet.receivers[0]);
    assert_eq!(client.markers, 0);
    replace(&mut fleet.manager, &[mover], &latest);
    client.read(&mut fleet.receivers[0]);
    fleet.manager.handle_update(RibUpdate::RoutesReceived {
        peer: peer_v4(SOURCE),
        session_id: 0,
        announced: vec![],
        withdrawn: vec![(k, 0)],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    });
    while fleet.manager.process_next_route_chunk() {}
    finish_release(&mut fleet, &mut client, 0);
    assert_table(&client, [kept, v6a, v6b].map(|p| (p, NEW)));
    assert_eq!(client.markers, 1);
}

fn daemon_episodes(manager: &RibManager) -> f64 {
    super::super::super::counter_metric_value(
        &manager.metrics,
        "bgp_update_group_recovery_fallback_total",
        &[("cause", "daemon_limit")],
    )
}

#[test]
fn a_first_move_without_room_sends_the_live_family_and_no_held_route() {
    let [gone, kept, free, v6b] = fixture_prefixes();
    let mut fleet = old_fleet(free);
    let latest = policy(NEW, Some(gone));
    replace(&mut fleet.manager, &fleet.members[3..4], &latest);
    let mut clients: [Client; 3] = Default::default();
    // Enough OLD identities that dropping one mover's record frees the room
    // for the other mover's one new IPv6 route.
    let bulk = (0..1024).map(|i| Ipv4Prefix::new(Ipv4Addr::from(0x0ac8_0000 + i), 32));
    for chunk in bulk.clone().collect::<Vec<_>>().chunks(128) {
        distribute_direct_routes(&mut fleet.manager, SOURCE, chunk.iter().copied());
        for (client, rx) in clients.iter_mut().zip(&mut fleet.receivers) {
            client.read(rx);
        }
        while fleet.receivers[3].try_recv().map(delivered).is_ok() {}
    }
    let old = bulk.clone().map(Prefix::V4).chain([gone, kept, v6b]);
    for client in &clients {
        assert_table(client, old.clone().map(|p| (p, OLD)));
    }
    let _waiter = arm(&mut fleet);
    assert!(fleet.manager.selection_deferred(FAMILY));
    for &peer in &fleet.members[..2] {
        fleet.manager.owe_eor(peer, FAMILY);
    }
    let ledger = &mut fleet.manager.pending_group_admitted;
    ledger.set_test_daemon_limit(ledger.bytes());
    replace(&mut fleet.manager, &fleet.members[..2], &latest);
    for (client, rx) in clients.iter_mut().zip(&mut fleet.receivers) {
        client.read(rx);
        assert_eq!(client.markers, 0);
    }
    // With room for its new route or without, a mover gets the live family at
    // once and keeps the held one as it was.
    for client in &clients[..2] {
        assert_table(
            client,
            old.clone()
                .chain([free])
                .map(|p| (p, if matches!(p, Prefix::V6(_)) { NEW } else { OLD })),
        );
    }
    let refused = |i: &usize| {
        let peer = fleet.members[*i];
        fleet.manager.group_recovery_fallback(peer).is_some()
    };
    let failed: Vec<_> = (0..2).filter(refused).collect();
    assert_eq!(
        failed.len(),
        1,
        "one dropped record makes room for the other"
    );
    let failed = failed[0];
    let funded = 1 - failed;
    let current = bulk.map(Prefix::V4).chain([kept, free, v6b]);
    assert_table(&clients[2], old.clone().map(|p| (p, OLD)));
    assert_eq!(
        fleet
            .manager
            .group_recovery_fallback(fleet.members[failed])
            .unwrap()
            .as_str(),
        "daemon_limit"
    );
    for i in [funded, 2] {
        assert!(
            fleet
                .manager
                .group_recovery_fallback(fleet.members[i])
                .is_none()
        );
    }
    assert!((daemon_episodes(&fleet.manager) - 1.).abs() < f64::EPSILON);

    fleet.manager.expire_selection_deferral();
    for i in [funded, failed] {
        finish_release(&mut fleet, &mut clients[i], i);
        assert_table(&clients[i], current.clone().map(|p| (p, NEW)));
        assert_eq!(clients[i].markers, 1);
    }
    clients[2].read(&mut fleet.receivers[2]);
    assert_table(&clients[2], old.map(|p| (p, OLD)));
    assert!((daemon_episodes(&fleet.manager) - 1.).abs() < f64::EPSILON);
}
