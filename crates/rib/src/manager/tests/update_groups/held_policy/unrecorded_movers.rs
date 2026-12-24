use super::*;
use crate::manager::slice_timing::checkpoint_count;

const SOURCE: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 54);

const BLOCK: &str = "2001:db8:8800::";

fn add_ipv6_rows(fleet: &mut BatchedPcbFleet, block: &str, rows: usize) {
    let base = u128::from(block.parse::<Ipv6Addr>().unwrap());
    let announced: Vec<_> = (0..rows as u128)
        .map(|i| {
            let prefix = Ipv6Prefix::new(Ipv6Addr::from(base + (i << 64)), 64);
            let mut route = make_v6_route(prefix, "2001:db8::54".parse().unwrap());
            set_peer(&mut route, peer_v4(SOURCE));
            route
        })
        .collect();
    fleet.manager.handle_update(RibUpdate::RoutesReceived {
        peer: peer_v4(SOURCE),
        session_id: 0,
        announced,
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    });
    while fleet.manager.process_next_route_chunk() {}
}

/// Work of one policy change for `count` clients without a record, while IPv4
/// waits and `rows` more IPv6 routes and an injected one are live, and of the
/// release after it.
fn move_and_release(count: usize, rows: usize) -> [usize; 2] {
    let mut fleet =
        replacement_readiness_fleet_n(&deny_prefixes_chain(&[]), u8::try_from(count + 1).unwrap());
    add_ipv6_rows(&mut fleet, BLOCK, rows);
    let injected = Ipv6Prefix::new("2001:db8:9900::".parse().unwrap(), 48);
    inject_local(&mut fleet.manager, local_route(Prefix::V6(injected), 100));
    let movers = fleet.members[..count].to_vec();
    let change = |fleet: &mut BatchedPcbFleet, tag| {
        let (reply, mut answer) = oneshot::channel();
        fleet
            .manager
            .handle_update(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
                replacements: batch_replacements(&movers, &community_chain(tag)),
                reply,
            });
        assert_eq!(answer.try_recv().unwrap().unwrap(), [] as [PeerId; 0]);
    };
    change(&mut fleet, OLD);
    let mut clients: Vec<Client> = (0..count).map(|_| Client::default()).collect();
    for (client, rx) in clients.iter_mut().zip(&mut fleet.receivers) {
        client.read(rx);
        assert_eq!(client.routes.len(), rows + 5);
    }
    let _waiter = arm(&mut fleet);
    for &peer in &fleet.members[..count] {
        fleet.manager.owe_eor(peer, FAMILY);
        fleet.manager.release_group_admitted_keys(peer);
        assert!(fleet.manager.initial_group_admitted(peer).is_none());
    }

    let before = checkpoint_count();
    change(&mut fleet, NEW);
    let moved = checkpoint_count() - before;
    for (client, rx) in clients.iter_mut().zip(&mut fleet.receivers) {
        client.read(rx);
        for ((prefix, _), (_, tags)) in &client.routes {
            let live = matches!(prefix, Prefix::V6(_));
            assert_eq!(tags, &[if live { NEW } else { OLD }], "{prefix:?}");
        }
        client.order.clear();
    }

    let before = checkpoint_count();
    fleet.manager.expire_selection_deferral();
    while double_move::release_turn(&mut fleet.manager) {}
    let released = checkpoint_count() - before;
    for (client, rx) in clients.iter_mut().zip(&mut fleet.receivers) {
        client.read(rx);
        assert_eq!(client.order.len(), 2, "only the two IPv4 routes waited");
        assert_eq!((client.routes.len(), client.markers), (rows + 5, 1));
        assert!(client.routes.values().all(|(_, tags)| tags == &[NEW]));
    }
    [moved, released]
}

/// Neither the move nor the release visits a live route once for each client:
/// a client costs one step for 64 of them.
#[test]
fn moving_clients_without_a_record_does_not_visit_the_live_table_for_each() {
    const ROWS: usize = 1024;
    let growth = |count| {
        let (one, two) = (
            move_and_release(count, ROWS),
            move_and_release(count, 2 * ROWS),
        );
        [two[0] - one[0], two[1] - one[1]]
    };
    let (few, many) = (growth(8), growth(32));
    for (few, many) in few.into_iter().zip(many) {
        assert!(
            many - few <= (32 - 8) * ROWS / 16,
            "{ROWS} more rows cost {few} steps with 8 clients and {many} with 32"
        );
    }
}

/// A policy that starts to allow many live routes adds them to each record.
/// One command does that for only as many clients as the two tables have rows
/// for. The others take their own paced moves, with the same routes.
#[test]
fn one_command_records_new_routes_for_a_bounded_number_of_clients() {
    for kept in [0, 275] {
        let (few, many) = (
            move_to_many_new_routes(8, kept),
            move_to_many_new_routes(32, kept),
        );
        assert!(
            many - few <= 32 - 8,
            "{kept} routes in both tables: {few} new routes looked up with 8 clients and {many} with 32"
        );
    }
}

/// How many new routes one command looks up for `count` clients. The old
/// policy allows `kept` IPv6 routes, and the new one 1,100 more.
fn move_to_many_new_routes(count: usize, kept: usize) -> usize {
    use crate::manager::slice_timing::group_work;
    const ROWS: usize = 1100;
    let looked_up = || {
        group_work()
            .get("held_policy_missing_keys")
            .copied()
            .unwrap_or(0)
    };
    let block = Prefix::V6(Ipv6Prefix::new(BLOCK.parse().unwrap(), 40));
    let mut old = deny_prefixes_chain(&[block]);
    old.policies[0].policy.entries[0].le = Some(64);
    let new = deny_prefixes_chain(&[]);
    let mut fleet = replacement_readiness_fleet_n(&old, u8::try_from(count + 1).unwrap());
    replace_all(&mut fleet, count..count + 1, &new);
    add_ipv6_rows(&mut fleet, BLOCK, ROWS);
    add_ipv6_rows(&mut fleet, "2001:db9::", kept);
    let mut clients: Vec<Client> = (0..count).map(|_| Client::default()).collect();
    for (at, rx) in fleet.receivers[..count].iter_mut().enumerate() {
        while rx.try_recv().is_ok() {}
        for afi in [Afi::Ipv4, Afi::Ipv6] {
            fleet
                .manager
                .handle_route_refresh_request(fleet.members[at], afi, Safi::Unicast);
            clients[at].read(rx);
            clients[at].markers = 0;
        }
        assert_eq!(clients[at].routes.len(), kept + 4);
    }
    let _waiter = arm(&mut fleet);
    fleet.manager.initial_member_replays.min_routes = Some(1);
    for &peer in &fleet.members[..count] {
        fleet.manager.owe_eor(peer, FAMILY);
        fleet.manager.release_group_admitted_keys(peer);
    }
    let before = looked_up();
    let pending = replace_all(&mut fleet, 0..count, &new);
    let looked_up = looked_up() - before;
    assert_eq!(pending, fleet.members[1..count]);
    finish_paced_replacements(&mut fleet.manager, pending, &new);
    for (client, rx) in clients.iter_mut().zip(&mut fleet.receivers) {
        client.read(rx);
        assert_eq!((client.routes.len(), client.markers), (kept + ROWS + 4, 0));
    }
    fleet.manager.expire_selection_deferral();
    while double_move::release_turn(&mut fleet.manager) {}
    for (client, rx) in clients.iter_mut().zip(&mut fleet.receivers) {
        client.read(rx);
        assert_eq!((client.routes.len(), client.markers), (kept + ROWS + 4, 1));
    }
    looked_up
}

fn replace_all(
    fleet: &mut BatchedPcbFleet,
    members: std::ops::Range<usize>,
    policy: &PolicyChain,
) -> Vec<PeerId> {
    fleet
        .manager
        .apply_export_policy_replacements_deferring_residual(batch_replacements(
            &fleet.members[members],
            policy,
        ))
        .unwrap()
}

/// A client whose session cannot carry one of the routes is not recorded with
/// the others. It moves by itself, and no held route goes out in the hold.
#[test]
fn a_client_that_the_shared_move_cannot_record_moves_by_itself() {
    // `CohortExactEncoder` gives a route with this community 192 bytes.
    const LONG: u32 = 0xfde8_0002;
    let old = community_chain(OLD);
    let new = community_chain(NEW);
    let mut fleet = replacement_readiness_fleet_n(&deny_prefixes_chain(&[]), 4);
    replace_all(&mut fleet, 0..3, &old);
    let alone = fleet.members[0];
    let encoder = CohortExactEncoder {
        owner: 1,
        profile: 55,
        max_len: 128,
        generation: AtomicUsize::new(0),
        advance_generation: false,
        probes: Arc::clone(&fleet.probes),
        reuses: Arc::clone(&fleet.reuses),
    };
    let encoders = &mut fleet.manager.peer_export_encoders;
    encoders.insert(alone, Arc::new(encoder));
    let mut long = make_v6_route(
        Ipv6Prefix::new("2001:db8:9900::".parse().unwrap(), 48),
        "2001:db8::54".parse().unwrap(),
    );
    set_peer(&mut long, peer_v4(SOURCE));
    long.attributes = AttrSet::new(vec![PathAttribute::Communities(vec![LONG])]);
    fleet.manager.handle_update(RibUpdate::RoutesReceived {
        peer: peer_v4(SOURCE),
        session_id: 0,
        announced: vec![long],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    });
    while fleet.manager.process_next_route_chunk() {}
    let mut clients: Vec<Client> = (0..3).map(|_| Client::default()).collect();
    let sent = |i: usize| if i == 0 { 4 } else { 5 };
    for (i, client) in clients.iter_mut().enumerate() {
        client.read(&mut fleet.receivers[i]);
        assert_eq!(client.routes.len(), sent(i));
        client.order.clear();
    }
    let _waiter = arm(&mut fleet);
    for &peer in &fleet.members[..3] {
        fleet.manager.owe_eor(peer, FAMILY);
        fleet.manager.release_group_admitted_keys(peer);
    }
    let pending = replace_all(&mut fleet, 0..3, &new);
    assert_eq!(pending, [alone]);
    finish_paced_replacements(&mut fleet.manager, pending, &new);
    for (i, client) in clients.iter_mut().enumerate() {
        client.read(&mut fleet.receivers[i]);
        let live = |row: &(bool, Prefix, u32)| matches!(row.1, Prefix::V6(_));
        assert!(client.order.iter().all(live), "a held route went out");
        assert_eq!((client.order.len(), client.markers), (sent(i) - 2, 0));
    }
    fleet.manager.expire_selection_deferral();
    while double_move::release_turn(&mut fleet.manager) {}
    for (i, client) in clients.iter_mut().enumerate() {
        client.read(&mut fleet.receivers[i]);
        assert_eq!((client.routes.len(), client.markers), (sent(i), 1));
        assert!(client.routes.values().all(|(_, tags)| tags.contains(&NEW)));
    }
}

/// With a best path for each client and a role that keeps Only-to-Customer
/// routes back, clients of one group can lack its best route or get the next
/// one. Each record is taken from the client's own view.
#[test]
fn clients_with_an_only_to_customer_role_are_recorded_one_by_one() {
    let mut fleet = batched_pcb_fleet(None);
    let role = Some(rustbgpd_wire::BgpRole::Customer);
    let gid = fleet.manager.grouped_member_of(fleet.members[0]).unwrap();
    fleet.manager.group_ribs.get_mut(&gid).unwrap().local_role = role;
    for &peer in &fleet.members {
        fleet.manager.peer_local_roles.insert(peer, role);
    }
    let kept_back = Ipv4Prefix::new(Ipv4Addr::new(10, 202, 0, 0), 24);
    let next_best = Ipv4Prefix::new(Ipv4Addr::new(10, 203, 0, 0), 24);
    let mut best = [kept_back, next_best].map(|prefix| make_route_with_lp(prefix, SOURCE, 300));
    for route in &mut best {
        AttrSet::edit(&mut route.attributes, |attributes| {
            attributes.push(PathAttribute::OnlyToCustomer(64_512));
        });
    }
    let other = Ipv4Addr::new(192, 0, 2, 55);
    for (source, routes) in [
        (SOURCE, best.to_vec()),
        (other, vec![make_route_with_lp(next_best, other, 200)]),
    ] {
        register_test_peer(&mut fleet.manager, peer_v4(source), 0);
        fleet.manager.handle_update(RibUpdate::RoutesReceived {
            peer: peer_v4(source),
            session_id: 0,
            announced: routes,
            withdrawn: vec![],
            flowspec_announced: vec![],
            flowspec_withdrawn: vec![],
            evpn_announced: vec![],
            evpn_withdrawn: vec![],
            validated_with: None,
        });
        while fleet.manager.process_next_route_chunk() {}
    }
    let mut recorded = fleet
        .manager
        .capture_group_admitted_keys_batch(&fleet.members);
    recorded.sort_unstable();
    assert_eq!(recorded, fleet.members);
    for &peer in &fleet.members {
        let record = fleet.manager.initial_group_admitted(peer);
        let record = record
            .or(fleet.manager.pending_group_admitted.get(&peer))
            .unwrap();
        for (prefix, sent) in [(kept_back, false), (next_best, true)] {
            let key = ExactExportKey::Unicast(Prefix::V4(prefix), 0);
            assert_eq!(record.contains(&key), sent, "{peer} {prefix}");
        }
    }
}
