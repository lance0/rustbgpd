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

/// After the release, a reload built in pages moves clients that still wait for
/// the sweep of their last change. The IPv4 rows are the sweep's to send. One
/// that is too long for the second client does not count against its move.
#[test]
fn a_paged_reload_leaves_the_held_rows_to_a_waiting_sweep() {
    let [gone, added, v6a, v6b] = fixture_prefixes();
    for (denied, long) in [(None, false), (Some(added), false), (None, true)] {
        let mut fleet = old_fleet(added);
        let movers = fleet.members[..2].to_vec();
        let mut clients: [Client; 2] = Default::default();
        for (client, rx) in clients.iter_mut().zip(&mut fleet.receivers) {
            client.read(rx);
        }
        let _waiter = arm(&mut fleet);
        for &peer in &movers {
            fleet.manager.owe_eor(peer, FAMILY);
        }
        replace(&mut fleet.manager, &movers, &policy(MIDDLE, Some(gone)));
        for (&peer, rx) in movers.iter().zip(&mut fleet.receivers) {
            clients[usize::from(peer == movers[1])].read(rx);
            let writer = &fleet.manager.outbound_peers[&peer];
            while writer.try_send(OutboundRouteUpdate::default()).is_ok() {}
        }
        fleet.manager.expire_selection_deferral();
        while fleet.manager.unicast_release_runnable() {
            fleet.manager.advance_unicast_release();
        }
        for (i, client) in clients.iter_mut().enumerate() {
            client.read(&mut fleet.receivers[i]);
            client.order.clear();
            assert!(fleet.manager.held_policy_pending(movers[i]));
        }

        fleet.manager.first_group_build_min_routes = 1;
        let mut latest = policy(NEW, denied);
        if long {
            let entries = &mut latest.policies[0].policy.entries;
            let mut statement = entries[0].clone();
            statement.prefix = Some(gone);
            statement.modifications.set_med = Some(5000);
            entries.insert(0, statement);
            for (&peer, (owner, limit)) in movers.iter().zip([(1, 65535), (2, 4096)]) {
                let encoder = super::super::super::pcb_reload::LengthEncoder::new(owner, limit);
                fleet.manager.peer_export_encoders.insert(peer, encoder);
            }
        }
        let (reply, mut response) = oneshot::channel();
        fleet
            .manager
            .handle_update(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
                replacements: batch_replacements(&movers, &latest),
                reply,
            });
        assert!(fleet.manager.first_group_build.is_some(), "{denied:?}");
        while fleet.manager.first_group_build.is_some() {
            fleet.manager.advance_first_group_build();
        }
        assert_eq!(response.try_recv().unwrap().unwrap(), vec![], "{denied:?}");
        assert_paced_fallbacks_where(&fleet.manager.metrics, |job| job == "reload_build", &[]);
        for (i, client) in clients.iter_mut().enumerate() {
            client.read(&mut fleet.receivers[i]);
            assert_table(client, [(gone, OLD), (v6a, NEW), (v6b, NEW)]);
        }
        if long {
            continue;
        }
        let expected: Vec<_> = [gone, added, v6a, v6b]
            .into_iter()
            .filter(|&prefix| Some(prefix) != denied)
            .map(|prefix| (prefix, NEW))
            .collect();
        for (i, client) in clients.iter_mut().enumerate() {
            finish_release(&mut fleet, client, i);
            assert_table(client, expected.iter().copied());
            assert_eq!(client.markers, 1);
        }
    }
}

/// What happens in the hold after the move whose record found no room.
#[derive(Clone, Copy, Debug, PartialEq)]
enum After {
    Nothing,
    /// A second policy that denies nothing again.
    AllowAgain,
    /// The first policy comes back, as a rolled-back transaction does.
    Undo,
    /// The source sends every denied route again, changed.
    Change,
    /// The source withdraws every denied route.
    Withdraw,
}

/// `bulk` routes of the held family were sent before the hold and are denied
/// in it, by a policy that also allows one more route of the live family and
/// denies another one.
#[expect(
    clippy::too_many_lines,
    reason = "drive one held move through each event and the release in order"
)]
fn denied_in_a_hold_without_room(bulk: u32, paged: bool, after: After) {
    let [_, kept, free, v6b] = fixture_prefixes();
    let case = format!("{bulk} {paged} {after:?}");
    let mut fleet = old_fleet(free);
    let block = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 200, 0, 0), 16));
    let mut latest = policy(NEW, Some(block));
    let entries = &mut latest.policies[0].policy.entries;
    entries[0].le = Some(32);
    let mut live = entries[0].clone();
    (live.prefix, live.le) = (Some(v6b), None);
    entries.insert(0, live);
    replace(&mut fleet.manager, &fleet.members[3..4], &latest);
    let mut clients: [Client; 3] = Default::default();
    let bulk: Vec<_> = (0..bulk)
        .map(|i| Ipv4Prefix::new(Ipv4Addr::from(0x0ac8_0000 + i), 32))
        .collect();
    for chunk in bulk.chunks(128) {
        distribute_direct_routes(&mut fleet.manager, SOURCE, chunk.iter().copied());
        for (client, rx) in clients.iter_mut().zip(&mut fleet.receivers) {
            client.read(rx);
        }
        while fleet.receivers[3].try_recv().map(delivered).is_ok() {}
    }
    let gone = fixture_prefixes()[0];
    let _waiter = arm(&mut fleet);
    if paged {
        fleet.manager.initial_member_replays.min_routes = Some(1);
    }
    let movers = fleet.members[..2].to_vec();
    for &peer in &movers {
        fleet.manager.owe_eor(peer, FAMILY);
    }
    let ledger = &mut fleet.manager.pending_group_admitted;
    ledger.set_test_daemon_limit(ledger.bytes());
    let change = |fleet: &mut BatchedPcbFleet, policy: &PolicyChain| {
        if paged {
            let left = fleet
                .manager
                .apply_export_policy_replacements_deferring_residual(batch_replacements(
                    &movers, policy,
                ))
                .unwrap();
            finish_paced_replacements(&mut fleet.manager, left, policy);
        } else {
            replace(&mut fleet.manager, &movers, policy);
        }
    };
    let read = |fleet: &mut BatchedPcbFleet, clients: &mut [Client; 3], what: &str| {
        for (i, client) in clients.iter_mut().enumerate() {
            client.order.clear();
            client.read(&mut fleet.receivers[i]);
            assert!(
                !client
                    .order
                    .iter()
                    .any(|row| matches!(row.1, Prefix::V4(_))),
                "{case}: client {i} was sent a held route {what}"
            );
            assert_eq!(client.markers, 0, "{case}");
        }
    };
    change(&mut fleet, &latest);
    read(&mut fleet, &mut clients, "by the move");
    let mut last = &latest;
    let again = policy(MIDDLE, None);
    let undo = policy(OLD, Some(free));
    match after {
        After::Nothing => {}
        After::AllowAgain => last = &again,
        After::Undo => last = &undo,
        After::Change => {
            for chunk in bulk.chunks(128) {
                distribute_direct_routes(&mut fleet.manager, SOURCE, chunk.iter().copied());
            }
        }
        After::Withdraw => {
            for chunk in bulk.chunks(128) {
                fleet.manager.handle_update(RibUpdate::RoutesReceived {
                    peer: peer_v4(SOURCE),
                    session_id: 0,
                    announced: vec![],
                    withdrawn: chunk.iter().map(|&p| (Prefix::V4(p), 0)).collect(),
                    flowspec_announced: vec![],
                    flowspec_withdrawn: vec![],
                    evpn_announced: vec![],
                    evpn_withdrawn: vec![],
                    validated_with: None,
                });
                while fleet.manager.process_next_route_chunk() {}
            }
        }
    }
    if !std::ptr::eq(last, &raw const latest) {
        change(&mut fleet, last);
    }
    read(&mut fleet, &mut clients, "by the second event");
    // A resync tick in the hold.
    for _ in 0..4 {
        fleet.manager.resync_dirty_peers(true);
    }
    read(&mut fleet, &mut clients, "by a resync");

    fleet.manager.expire_selection_deferral();
    let tag = last.policies[0].policy.entries.last().unwrap();
    let tag = tag.modifications.communities_add[0];
    let mut expected = vec![gone, kept];
    if after != After::Undo {
        expected.push(free);
    }
    if matches!(after, After::AllowAgain | After::Undo) {
        expected.push(v6b);
        expected.extend(bulk.iter().map(|&p| Prefix::V4(p)));
    }
    for (i, client) in clients[..2].iter_mut().enumerate() {
        // `Client::read` fails on a withdrawal of a route it does not hold.
        finish_release(&mut fleet, client, i);
        assert_table(client, expected.iter().map(|&p| (p, tag)));
        assert_eq!(client.markers, 1, "{case}");
    }
}

#[test]
fn routes_denied_in_a_hold_without_room_are_withdrawn_once_at_the_release() {
    for bulk in [3, 1024, 1025, 1500] {
        for paged in [false, true] {
            for after in [
                After::Nothing,
                After::AllowAgain,
                After::Undo,
                After::Change,
                After::Withdraw,
            ] {
                denied_in_a_hold_without_room(bulk, paged, after);
            }
        }
    }
}

/// A shared move in a hold sends an injected blackhole of the held family.
/// Withdrawing it is not held back either.
#[test]
fn a_blackhole_sent_by_a_shared_move_in_a_hold_can_be_withdrawn_in_it() {
    for already_sent in [false, true] {
        let [gone, _, free, _] = fixture_prefixes();
        let mut fleet = old_fleet(free);
        let hole = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 201, 0, 1), 32));
        if !already_sent {
            replace(
                &mut fleet.manager,
                &fleet.members[..3],
                &policy(OLD, Some(hole)),
            );
        }
        let latest = policy(NEW, Some(gone));
        let mut clients: [Client; 2] = Default::default();
        inject_local(&mut fleet.manager, local_route(hole, 100));
        for (client, rx) in clients.iter_mut().zip(&mut fleet.receivers) {
            client.read(rx);
            assert_eq!(client.routes.contains_key(&(hole, 0)), already_sent);
        }
        let _waiter = arm(&mut fleet);
        for &peer in &fleet.members[..2] {
            fleet.manager.owe_eor(peer, FAMILY);
        }
        replace(&mut fleet.manager, &fleet.members[..2], &latest);
        for (client, rx) in clients.iter_mut().zip(&mut fleet.receivers) {
            client.read(rx);
            assert_eq!(client.routes[&(hole, 0)].1, [NEW]);
        }
        let (reply, _) = oneshot::channel();
        fleet.manager.handle_update(RibUpdate::WithdrawInjected {
            prefix: hole,
            path_id: 0,
            allow_missing: false,
            owner: String::new(),
            override_owner: false,
            reply,
        });
        for (client, rx) in clients.iter_mut().zip(&mut fleet.receivers) {
            client.read(rx);
            assert!(
                !client.routes.contains_key(&(hole, 0)),
                "already sent {already_sent}: the withdrawal waits for the release"
            );
            assert!(client.routes.contains_key(&(gone, 0)));
        }
    }
}

/// The record of a client that is a source leaves out its own routes, and no
/// withdrawal of one goes to it.
#[test]
fn a_move_in_a_hold_does_not_record_a_clients_own_route() {
    let own = Ipv6Prefix::new("2001:db8:77::".parse().unwrap(), 48);
    let key = (Prefix::V6(own), 0);
    let mut fleet = old_fleet(key.0);
    let member = fleet.members[0];
    let mut route = make_v6_route(own, "2001:db8::54".parse().unwrap());
    set_peer(&mut route, member);
    let change = |manager: &mut RibManager, announced, withdrawn| {
        manager.handle_update(RibUpdate::RoutesReceived {
            peer: member,
            session_id: 0,
            announced,
            withdrawn,
            flowspec_announced: vec![],
            flowspec_withdrawn: vec![],
            evpn_announced: vec![],
            evpn_withdrawn: vec![],
            validated_with: None,
        });
        while manager.process_next_route_chunk() {}
    };
    change(&mut fleet.manager, vec![route], vec![]);
    let _waiter = arm(&mut fleet);
    for &peer in &fleet.members[..2] {
        fleet.manager.owe_eor(peer, FAMILY);
    }
    replace(&mut fleet.manager, &fleet.members[..2], &policy(NEW, None));
    let mut clients: [Client; 2] = Default::default();
    for (i, client) in clients.iter_mut().enumerate() {
        client.read(&mut fleet.receivers[i]);
        assert_eq!(client.routes.contains_key(&key), i == 1);
        let record = fleet.manager.initial_group_admitted(fleet.members[i]);
        assert_eq!(
            record.unwrap().contains(&ExactExportKey::Unicast(key.0, 0)),
            i == 1
        );
    }
    change(&mut fleet.manager, vec![], vec![key]);
    fleet.manager.expire_selection_deferral();
    for (i, client) in clients.iter_mut().enumerate() {
        // `Client::read` fails on a withdrawal of a route it does not hold.
        finish_release(&mut fleet, client, i);
        assert_table(client, fixture_prefixes().map(|p| (p, NEW)));
        assert_eq!(client.markers, 1);
    }
}

/// With a best path for each client, a source gets another client's route
/// behind its own. A policy that denies only that one in a hold withdraws it at
/// the release, with and without room for a record. The others keep the best.
#[test]
fn a_route_behind_a_clients_own_is_withdrawn_at_the_release() {
    withdraw_a_route_behind_a_clients_own(true);
    withdraw_a_route_behind_a_clients_own(false);
}

fn withdraw_a_route_behind_a_clients_own(room: bool) {
    // More new routes than a record has spare slots for.
    let holes: Vec<_> = (0..64)
        .map(|i| Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 201, 0, i), 32)))
        .collect();
    let block = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 201, 0, 0), 24));
    let mut old = policy(OLD, Some(block));
    old.policies[0].policy.entries[0].le = Some(32);
    let mut fleet = batched_pcb_fleet(Some(&old));
    let both = (Prefix::V4(fleet.shared_prefix), 0);
    for &hole in &holes {
        inject_local(&mut fleet.manager, local_route(hole, 100));
    }
    let mut clients: [Client; 2] = Default::default();
    for (i, client) in clients.iter_mut().enumerate() {
        let peer = fleet.members[i];
        fleet
            .manager
            .handle_route_refresh_request(peer, FAMILY.0, FAMILY.1);
        client.read(&mut fleet.receivers[i]);
        client.markers = 0;
        assert_eq!(client.routes[&both].0, fleet.members[1 - i]);
        assert!(!client.routes.contains_key(&(holes[0], 0)));
    }
    let _waiter = arm(&mut fleet);
    for &peer in &fleet.members[..2] {
        fleet.manager.owe_eor(peer, FAMILY);
    }
    if !room {
        let ledger = &mut fleet.manager.pending_group_admitted;
        ledger.set_test_daemon_limit(ledger.bytes());
    }
    // Deny what comes from the second client.
    let mut latest = policy(NEW, Some(both.0));
    latest.policies[0].policy.entries[0].prefix = None;
    latest.policies[0].policy.entries[0].match_next_hop = Some(fleet.members[1].addr());
    replace(&mut fleet.manager, &fleet.members[..2], &latest);
    for (i, client) in clients.iter_mut().enumerate() {
        client.read(&mut fleet.receivers[i]);
        let record = fleet.manager.initial_group_admitted(fleet.members[i]);
        assert_eq!(record.is_some(), room);
        assert!(holes.iter().all(|&p| client.routes[&(p, 0)].1 == [NEW]));
        assert_eq!(client.routes[&both].1, [OLD], "its withdrawal waits");
    }
    fleet.manager.expire_selection_deferral();
    for (i, client) in clients.iter_mut().enumerate() {
        finish_release(&mut fleet, client, i);
        assert_eq!(client.routes.contains_key(&both), i == 1);
        assert_eq!(
            (client.routes.len(), client.markers),
            ([2, 4][i] + holes.len(), 1)
        );
        assert!(client.routes.values().all(|(_, tags)| tags == &[NEW]));
    }
}
