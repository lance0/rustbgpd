use super::exportability::ReusableExactExportEncoder;
use super::lifecycle::{test_peer_up, test_routes_received};
use super::*;

const BEST: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 1);
const LEAVING: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 2);
const THIRD: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 3);
const OBSERVER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 10);
const ROWS: u32 = 320;

type Key = (Prefix, u32);
type Inventory = BTreeMap<Key, (PeerId, IpAddr, Arc<AttrSet>)>;

fn prefix(row: u32) -> Ipv4Prefix {
    Ipv4Prefix::new(Ipv4Addr::from(0x0a00_0000 + row), 32)
}

fn input(row: u32, source: Ipv4Addr) -> Route {
    let preference = match source {
        BEST => 300,
        LEAVING => 200,
        THIRD => 100,
        _ => unreachable!(),
    };
    make_route_with_lp(prefix(row), source, preference)
}

fn insert_expected(table: &mut Inventory, row: u32, id: u32, source: Ipv4Addr) {
    let route = input(row, source);
    table.insert(
        (route.prefix, id),
        (route.peer, route.next_hop, route.attributes),
    );
}

fn seed(manager: &mut RibManager) {
    for source in [BEST, LEAVING, THIRD] {
        register_test_peer(manager, peer_v4(source), 0);
        let routes = (0..ROWS)
            .filter(|row| source != THIRD || row % 2 == 0)
            .map(|row| input(row, source))
            .collect();
        manager.handle_update(test_routes_received(peer_v4(source), routes));
        drain_route_chunks(manager);
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Client {
    Ranked,
    /// Without the family that departs.
    RankedIpv6,
    Controlled,
    Plain,
    Private,
    PrivateRanked,
    AddPath,
}

fn receiver(
    manager: &mut RibManager,
    address: Ipv4Addr,
    client: Client,
) -> mpsc::Receiver<OutboundRouteUpdate> {
    let peer = peer_v4(address);
    manager.handle_update(RibUpdate::SetPeerExportEncoder {
        peer,
        session_id: 0,
        encoder: ReusableExactExportEncoder::new(u64::from(u32::from(address)), 1),
    });
    if client == Client::Controlled {
        manager.handle_update(RibUpdate::SetPeerRsControl {
            peer,
            session_id: 0,
            rs_control_asn: Some(64_500),
        });
    }
    if client != Client::AddPath {
        manager.handle_update(RibUpdate::SetPeerExportContext {
            peer,
            session_id: 0,
            local_role: Some(rustbgpd_wire::BgpRole::RouteServer),
        });
    }
    let (tx, rx) = mpsc::channel(512);
    let mut up = test_peer_up(peer, 0, tx);
    let RibUpdate::PeerUp {
        per_client_best,
        export_policy,
        add_path_send_families,
        sendable_families,
        ..
    } = &mut up
    else {
        unreachable!()
    };
    match client {
        Client::AddPath => *add_path_send_families = add_path_limits(ipv4_sendable(), 2),
        Client::Private | Client::PrivateRanked => {
            *per_client_best = client == Client::PrivateRanked;
            *export_policy = Some(super::update_groups::peer_context_chain());
        }
        Client::RankedIpv6 => {
            *per_client_best = true;
            *sendable_families = vec![(Afi::Ipv6, Safi::Unicast)];
        }
        Client::Ranked | Client::Controlled => *per_client_best = true,
        Client::Plain => {}
    }
    manager.handle_update(up);
    rx
}

/// Fold the transport-visible rows. A shared announce can exclude its own source.
fn read(
    receiver: &mut mpsc::Receiver<OutboundRouteUpdate>,
    table: &mut Inventory,
) -> (Vec<Key>, Vec<Key>) {
    let (mut announced, mut withdrawn) = (Vec::new(), Vec::new());
    while let Ok(update) = receiver.try_recv().map(delivered) {
        for &key in update.unicast_withdrawals() {
            assert!(
                table.remove(&key).is_some(),
                "withdrawal of unadvertised {key:?}"
            );
            withdrawn.push(key);
        }
        for (index, route) in update.announce.iter().enumerate() {
            if !update.announces(index) {
                continue;
            }
            let key = (route.prefix, route.path_id);
            table.insert(
                key,
                (route.peer, route.next_hop, Arc::clone(&route.attributes)),
            );
            announced.push(key);
        }
    }
    announced.sort_unstable();
    withdrawn.sort_unstable();
    (announced, withdrawn)
}

fn depart(manager: &mut RibManager) -> usize {
    use crate::manager::source_departure::take_receiver_rows;

    take_receiver_rows();
    manager.handle_update(RibUpdate::PeerDown {
        peer: peer_v4(LEAVING),
        session_id: 0,
    });
    assert!(
        manager.source_departure.is_some(),
        "fixture must traverse the paged departure"
    );
    let mut peak = take_receiver_rows();
    while manager.source_departure.is_some() {
        manager.advance_source_departure();
        peak = peak.max(take_receiver_rows());
    }
    for row in 0..ROWS {
        assert_eq!(
            manager.loc_rib.get(&Prefix::V4(prefix(row))).unwrap().peer,
            peer_v4(BEST)
        );
    }
    peak
}

fn queued_manager() -> (mpsc::Sender<RibUpdate>, RibManager) {
    let (tx, rx) = mpsc::channel(16);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    manager.outbound_row_credit_override = None;
    super::distribution_window::untimed_window(&mut manager);
    (tx, manager)
}

fn manager() -> RibManager {
    queued_manager().1
}

#[test]
fn source_departure_grouped_per_client_best_updates_only_the_winners_exception_lane() {
    let mut manager = manager();
    let mut best_rx = receiver(&mut manager, BEST, Client::Ranked);
    let mut observer_rx = receiver(&mut manager, OBSERVER, Client::Ranked);
    let gid = manager
        .grouped_member_of(peer_v4(BEST))
        .expect("grouped PCB source");
    assert!(manager.group_ribs[&gid].per_client_best);
    assert_eq!(manager.grouped_member_of(peer_v4(OBSERVER)), Some(gid));
    seed(&mut manager);

    let (mut best, mut observer) = (Inventory::new(), Inventory::new());
    read(&mut best_rx, &mut best);
    read(&mut observer_rx, &mut observer);
    let (mut initially_best, mut always_observer) = (Inventory::new(), Inventory::new());
    let mut final_best = Inventory::new();
    let mut removed = Vec::new();
    for row in 0..ROWS {
        insert_expected(&mut initially_best, row, 0, LEAVING);
        insert_expected(&mut always_observer, row, 0, BEST);
        if row % 2 == 0 {
            insert_expected(&mut final_best, row, 0, THIRD);
        } else {
            removed.push((Prefix::V4(prefix(row)), 0));
        }
    }
    assert_eq!(best, initially_best);
    assert_eq!(observer, always_observer);

    let peak = depart(&mut manager);
    assert!(
        (1..=2 * crate::manager::source_departure::WIDE_KEYS_PER_PAGE).contains(&peak),
        "grouped PCB peak was {peak} inspected receiver rows"
    );
    let changes = read(&mut best_rx, &mut best);
    assert_eq!(changes, (final_best.keys().copied().collect(), removed));
    assert_eq!(best, final_best);
    assert_eq!(read(&mut observer_rx, &mut observer), (vec![], vec![]));
    assert_eq!(observer, always_observer);
}

#[test]
fn source_departure_add_path_replaces_or_withdraws_the_old_sender_path_id() {
    let mut manager = manager();
    let mut rx = receiver(&mut manager, OBSERVER, Client::AddPath);
    seed(&mut manager);
    let mut wire = Inventory::new();
    read(&mut rx, &mut wire);
    let (mut initial, mut final_table) = (Inventory::new(), Inventory::new());
    let (mut replacements, mut removals) = (Vec::new(), Vec::new());
    for row in 0..ROWS {
        insert_expected(&mut initial, row, 1, BEST);
        insert_expected(&mut initial, row, 2, LEAVING);
        insert_expected(&mut final_table, row, 1, BEST);
        let old = (Prefix::V4(prefix(row)), 2);
        if row % 2 == 0 {
            insert_expected(&mut final_table, row, 2, THIRD);
            replacements.push(old);
        } else {
            removals.push(old);
        }
    }
    assert_eq!(wire, initial);
    depart(&mut manager);
    assert_eq!(read(&mut rx, &mut wire), (replacements, removals));
    assert_eq!(wire, final_table);
}

/// The largest transport envelope a receiver got, in unicast rows.
fn largest_envelope(receiver: &mut mpsc::Receiver<OutboundRouteUpdate>) -> usize {
    let mut largest = 0;
    while let Ok(update) = receiver.try_recv().map(delivered) {
        largest = largest.max(update.unicast_withdrawals().count() + update.announce.len());
    }
    largest
}

#[test]
fn quiet_ranked_departure_bounds_receiver_keys_and_envelopes() {
    use crate::manager::source_departure::take_departure_pages;

    // Leave a final key for the empty-FIFO seam. At 40 members the roster
    // budget, not the 256-key ceiling, limits the page.
    let mut counts = Vec::new();
    for (members, width) in [(8, 256_u32), (32, 256), (40, 204)] {
        let total = 2 * width + 1;
        let mut m = manager();
        let mut outputs: Vec<_> = (0..members)
            .map(|i| receiver(&mut m, Ipv4Addr::from(0xc000_0201 + i), Client::Ranked))
            .collect();
        register_test_peer(&mut m, peer_v4(BEST), 0);
        let routes = (0..total).map(|row| input(row, BEST)).collect();
        m.handle_update(test_routes_received(peer_v4(BEST), routes));
        drain_route_chunks(&mut m);
        for rx in &mut outputs {
            let mut table = Inventory::new();
            read(rx, &mut table);
            assert_eq!(table.len(), total as usize);
        }
        take_departure_pages();
        depart_winner(&mut m);
        let pages = take_departure_pages();
        let mut envelopes = 0;
        let mut rows = vec![0; pages];
        for rx in &mut outputs {
            let mut keys = BTreeSet::new();
            for count in &mut rows {
                let batch = delivered(rx.try_recv().unwrap());
                envelopes += 1;
                for &key in batch.unicast_withdrawals() {
                    assert!(keys.insert(key));
                    *count += 1;
                }
            }
            assert!(rx.try_recv().is_err());
            assert_eq!(keys.len(), total as usize);
        }
        assert!(rows.iter().all(|&count| count <= 8192));
        counts.push((pages, envelopes, rows));
    }
    assert_eq!(
        counts,
        [
            (3, 24, vec![2048, 2048, 8]),
            (3, 96, vec![8192, 8192, 32]),
            (3, 120, vec![8160, 8160, 40]),
        ]
    );
}

#[test]
fn an_independent_update_waits_only_for_the_open_ranked_page() {
    let (tx, mut m) = queued_manager();
    let mut rx = receiver(&mut m, OBSERVER, Client::Ranked);
    seed(&mut m);
    let mut table = Inventory::new();
    read(&mut rx, &mut table);
    m.handle_update(RibUpdate::PeerDown {
        peer: peer_v4(BEST),
        session_id: 0,
    });
    while !m.departure_page_open() {
        assert!(m.source_departure.is_some());
        m.poll_source_departure_turn();
    }
    let probe = input(ROWS, THIRD);
    let key = probe.prefix;
    tx.try_send(test_routes_received(probe.peer, vec![probe]))
        .unwrap();
    while m.loc_rib.get(&key).is_none() {
        assert!(m.source_departure.is_some());
        m.poll_source_departure_turn();
    }
    let (changes, _) = read(&mut rx, &mut table);
    assert_eq!(changes.iter().filter(|(p, _)| *p != key).count(), 256);
    drain_source_departure(&mut m);
    read(&mut rx, &mut table);
    assert_eq!(table[&(key, 0)].0, peer_v4(THIRD));
    assert_eq!(table.len(), ROWS as usize + 1);
}

#[test]
fn a_private_receiver_keeps_the_ranked_group_narrow_in_either_order() {
    for address in [Ipv4Addr::new(192, 0, 2, 1), Ipv4Addr::new(192, 0, 2, 20)] {
        let mut m = manager();
        let mut ranked = receiver(&mut m, OBSERVER, Client::Ranked);
        let mut private = receiver(&mut m, address, Client::PrivateRanked);
        seed(&mut m);
        largest_envelope(&mut ranked);
        largest_envelope(&mut private);
        depart_winner(&mut m);
        assert_eq!(largest_envelope(&mut ranked), 16);
        assert_eq!(largest_envelope(&mut private), 16);
    }
}

fn alternatives(m: &mut RibManager, candidates: u8) {
    for index in 1..=candidates {
        let source = Ipv4Addr::new(203, 0, 113, index);
        register_test_peer(m, peer_v4(source), 0);
        let routes = (0..ROWS)
            .map(|row| {
                let preference = 200 - u32::from(index);
                let mut route = make_route_with_lp(prefix(row), source, preference);
                // 0:65000 excludes the controlled member from all but the
                // last alternate on even prefixes, and every path on odd ones.
                if index != candidates || row % 2 != 0 {
                    route.attributes = AttrSet::new(vec![
                        PathAttribute::LocalPref(preference),
                        PathAttribute::Communities(vec![65_000]),
                    ]);
                }
                route
            })
            .collect();
        m.handle_update(test_routes_received(peer_v4(source), routes));
        drain_route_chunks(m);
    }
}

#[test]
fn ranked_departure_matches_fresh_plain_and_controlled_clients() {
    for candidates in [8, 64] {
        let mut m = manager();
        register_test_peer(&mut m, peer_v4(BEST), 0);
        let routes = (0..ROWS).map(|row| input(row, BEST)).collect();
        m.handle_update(test_routes_received(peer_v4(BEST), routes));
        drain_route_chunks(&mut m);
        alternatives(&mut m, candidates);
        let clients = [(OBSERVER, Client::Controlled), (THIRD, Client::Plain)];
        let mut outputs = clients.map(|(address, kind)| {
            let mut rx = receiver(&mut m, address, kind);
            let group = m.grouped_member_of(peer_v4(address)).unwrap();
            assert_eq!(m.group_ribs[&group].per_client_best, kind != Client::Plain);
            let mut table = Inventory::new();
            read(&mut rx, &mut table);
            assert_eq!(table.len(), ROWS as usize);
            (rx, table)
        });
        depart_winner(&mut m);

        // Build fresh groups without the departed source or its history.
        let mut fresh = manager();
        alternatives(&mut fresh, candidates);
        for ((rx, table), (address, kind)) in outputs.iter_mut().zip(clients) {
            read(rx, table);
            let mut expected = Inventory::new();
            read(&mut receiver(&mut fresh, address, kind), &mut expected);
            let (count, winner) = if kind == Client::Controlled {
                (ROWS / 2, candidates)
            } else {
                (ROWS, 1)
            };
            assert_eq!(expected.len(), count as usize);
            let source = peer_v4(Ipv4Addr::new(203, 0, 113, winner));
            assert!(expected.values().all(|row| row.0 == source));
            assert_eq!(*table, expected);
        }
    }
}

#[tokio::test(start_paused = true)]
async fn ranked_departure_recovers_a_full_writer_and_fences_a_group_exit() {
    let (tx, mut m) = queued_manager();
    let peers = [
        OBSERVER,
        Ipv4Addr::new(192, 0, 2, 11),
        Ipv4Addr::new(192, 0, 2, 12),
    ];
    let mut outputs = peers.map(|address| receiver(&mut m, address, Client::Ranked));
    seed(&mut m);
    let mut tables = outputs.each_mut().map(|rx| {
        let mut table = Inventory::new();
        read(rx, &mut table);
        assert_eq!(table.len(), ROWS as usize);
        table
    });
    let stalled = peer_v4(peers[0]);
    let leaving = peer_v4(peers[1]);
    let sender = m.outbound_peers[&stalled].clone();
    let full = sender.try_reserve_many(sender.max_capacity()).unwrap();
    m.handle_update(RibUpdate::PeerDown {
        peer: peer_v4(BEST),
        session_id: 0,
    });
    while !m.departure_page_open() {
        assert!(m.source_departure.is_some());
        m.poll_source_departure_turn();
    }
    let (reply, mut applied) = oneshot::channel();
    tx.try_send(RibUpdate::ReplacePeerExportPolicy {
        expected_registration: None,
        peer: leaving,
        export_policy: Some(super::update_groups::peer_context_chain()),
        reply,
    })
    .unwrap();
    while m.source_departure.is_some() {
        m.poll_source_departure_turn();
        assert!(m.grouped_member_of(leaving).is_some());
    }
    assert!(outputs[0].is_empty());
    assert!(m.dirty_peers.contains(&stalled) || m.owing_peers.contains(&stalled));
    drop(full);
    assert!(m.drain_ready_updates().await);
    assert_eq!(applied.try_recv().unwrap(), Ok(()));
    assert!(m.grouped_member_of(leaving).is_none());
    drain_resync_ticks(&mut m);

    let mut fresh = manager();
    seed(&mut fresh);
    depart_winner(&mut fresh);
    for ((rx, table), address) in outputs.iter_mut().zip(&mut tables).zip(peers) {
        read(rx, table);
        let kind = if peer_v4(address) == leaving {
            Client::PrivateRanked
        } else {
            Client::Ranked
        };
        let mut expected = Inventory::new();
        read(&mut receiver(&mut fresh, address, kind), &mut expected);
        assert_eq!(expected.len(), ROWS as usize);
        assert_eq!(*table, expected);
    }
}

/// An Add-Path sender replaces or withdraws each old path ID. Its private
/// walks keep 16-key pages, so one page holds at most two rows per key.
#[test]
fn quiet_departure_keeps_narrow_pages_for_an_add_path_receiver() {
    let mut manager = manager();
    let mut rx = receiver(&mut manager, OBSERVER, Client::AddPath);
    seed(&mut manager);
    largest_envelope(&mut rx);
    depart(&mut manager);
    let largest = largest_envelope(&mut rx);
    assert!(
        (1..=2 * 16).contains(&largest),
        "Add-Path departure envelope of {largest} rows"
    );
}

/// The winning source leaves, so every row moves to its runner-up.
fn depart_winner(manager: &mut RibManager) {
    manager.handle_update(RibUpdate::PeerDown {
        peer: peer_v4(BEST),
        session_id: 0,
    });
    assert!(
        manager.source_departure.is_some(),
        "fixture must traverse the paged departure"
    );
    while manager.source_departure.is_some() {
        manager.advance_source_departure();
    }
}

/// A private per-client-best receiver ranks every candidate itself.
#[test]
fn quiet_departure_keeps_narrow_pages_for_a_private_per_client_best_receiver() {
    let mut manager = manager();
    let mut rx = receiver(&mut manager, OBSERVER, Client::PrivateRanked);
    assert!(manager.grouped_member_of(peer_v4(OBSERVER)).is_none());
    assert!(manager.private_per_client_best(peer_v4(OBSERVER)));
    seed(&mut manager);
    largest_envelope(&mut rx);
    depart_winner(&mut manager);
    let largest = largest_envelope(&mut rx);
    assert!(
        (1..=16).contains(&largest),
        "private per-client-best departure envelope of {largest} rows"
    );
}

/// An RFC 9107 receiver with a resolved vantage ranks candidates by its own
/// IGP view, so its quiet departure pages stay narrow.
#[test]
fn quiet_departure_keeps_narrow_pages_for_an_orr_receiver_with_a_resolved_vantage() {
    let mut manager = manager();
    let feed = Ipv4Addr::new(10, 9, 9, 9);
    manager.handle_update(super::registering_peer_up(peer_v4(feed), 0));
    manager.handle_update(RibUpdate::BgpLsRoutesReceived {
        session_id: 0,
        peer: peer_v4(feed),
        announced: crate::orr::fixtures::square_topology(feed),
        withdrawn: vec![],
    });
    let client = peer_v4(OBSERVER);
    let (tx, mut rx) = mpsc::channel(512);
    let mut up = test_peer_up(client, 0, tx);
    let RibUpdate::PeerUp {
        is_ebgp,
        route_reflector_client,
        orr_vantage,
        peer_asn,
        ..
    } = &mut up
    else {
        unreachable!()
    };
    *is_ebgp = false;
    *route_reflector_client = true;
    *orr_vantage = Some(super::vantage_at_node_a());
    *peer_asn = 65_000;
    manager.handle_update(up);
    manager.rebuild_orr_and_resync();
    assert!(manager.orr_vantage_resolved(client));
    assert!(manager.grouped_member_of(client).is_none());
    seed(&mut manager);
    largest_envelope(&mut rx);
    depart_winner(&mut manager);
    let largest = largest_envelope(&mut rx);
    assert!(
        (1..=16).contains(&largest),
        "ORR departure envelope of {largest} rows"
    );
}

fn set_policy(m: &mut RibManager, address: Ipv4Addr, policy: rustbgpd_policy::PolicyChain) {
    let (reply, mut applied) = oneshot::channel();
    m.handle_update(RibUpdate::ReplacePeerExportPolicy {
        expected_registration: None,
        peer: peer_v4(address),
        export_policy: Some(policy),
        reply,
    });
    assert_eq!(applied.try_recv().unwrap(), Ok(()));
}

/// Each ranked group ranks every key of a page for itself, so the groups share
/// the widest page. An arrival waits for all of them. A group that cannot send
/// the family ranks nothing.
#[test]
fn quiet_ranked_departure_bounds_the_keys_all_groups_rank() {
    for (groups, other_family, width) in [
        (1, 0, 256),
        (2, 0, 128),
        (4, 0, 64),
        (16, 0, 16),
        (20, 0, 16),
        (1, 15, 256),
        (4, 12, 64),
    ] {
        let mut m = manager();
        let mut outputs: Vec<_> = (0..groups + other_family)
            .map(|group: u8| {
                let address = Ipv4Addr::new(192, 0, 2, 1 + group);
                let kind = if group < groups {
                    Client::Ranked
                } else {
                    Client::RankedIpv6
                };
                let rx = receiver(&mut m, address, kind);
                let other = Ipv4Prefix::new(Ipv4Addr::new(198, 18, group, 0), 24);
                set_policy(&mut m, address, deny_prefixes_chain(&[Prefix::V4(other)]));
                rx
            })
            .collect();
        let ranked = m.group_ribs.values().filter(|group| group.per_client_best);
        assert_eq!(ranked.count(), usize::from(groups + other_family));
        seed(&mut m);
        for rx in &mut outputs {
            largest_envelope(rx);
        }
        depart_winner(&mut m);
        for (index, rx) in outputs.iter_mut().enumerate() {
            let width = if index < usize::from(groups) {
                width
            } else {
                0
            };
            assert_eq!(
                largest_envelope(rx),
                width,
                "client {index}, {groups} groups beside {other_family} of the other family"
            );
        }
    }
}

/// A plain group in the roster does not widen the page further, a private
/// single-best client keeps it narrow, and so does a client whose writer is
/// full, from the page after the one that found it.
#[test]
fn other_clients_bound_ranked_departure_pages() {
    for (other_kind, last, later) in [("plain", 20, 63), ("private", 1, 16), ("lagging", 1, 16)] {
        let mut m = manager();
        let address = Ipv4Addr::new(192, 0, 2, last);
        let kind = if other_kind == "lagging" {
            Client::Ranked
        } else {
            Client::Plain
        };
        let mut other = receiver(&mut m, address, kind);
        if other_kind == "private" {
            set_policy(&mut m, address, super::update_groups::peer_context_chain());
            assert!(m.grouped_member_of(peer_v4(address)).is_none());
        }
        let mut ranked = receiver(&mut m, OBSERVER, Client::Ranked);
        seed(&mut m);
        largest_envelope(&mut other);
        largest_envelope(&mut ranked);
        let sender = m.outbound_peers[&peer_v4(address)].clone();
        let _full = (other_kind == "lagging")
            .then(|| sender.try_reserve_many(sender.max_capacity()).unwrap());
        depart_winner(&mut m);
        let opening = delivered(ranked.try_recv().unwrap());
        let opening = opening.announce.len() + opening.unicast_withdrawals().count();
        assert_eq!(
            opening,
            if other_kind == "private" { 16 } else { 256 },
            "{other_kind}"
        );
        assert_eq!(largest_envelope(&mut ranked), later, "{other_kind}");
    }
}

/// A wide ranked page still reaches eight clients per unit.
#[test]
fn a_wide_ranked_page_keeps_narrow_member_batches() {
    let mut m = manager();
    let mut outputs: Vec<_> = (0..16)
        .map(|index| receiver(&mut m, Ipv4Addr::new(192, 0, 2, 1 + index), Client::Ranked))
        .collect();
    seed(&mut m);
    for rx in &mut outputs {
        largest_envelope(rx);
    }
    m.handle_update(RibUpdate::PeerDown {
        peer: peer_v4(BEST),
        session_id: 0,
    });
    let mut most = 0;
    while m.source_departure.is_some() {
        m.advance_source_departure();
        let sizes = outputs.iter_mut().map(largest_envelope);
        most = most.max(sizes.filter(|&rows| rows == 256).count());
    }
    assert_eq!(most, 8);
}

/// The private delivery scope and the group stage cover the same keys, even if
/// one writer refuses after accepting the first private slice of the page.
#[test]
fn mixed_add_path_departure_recovers_a_refused_member_inside_a_wide_page() {
    use crate::manager::source_departure::{KEYS_PER_PAGE, MEMBERS_PER_PAGE, take_receiver_rows};
    for mut state in [73_u32, 101, 1507] {
        let mut m = manager();
        let mut plain = receiver(&mut m, OBSERVER, Client::Plain);
        let address = |i: u8| Ipv4Addr::new(192, 0, 2, 20 + i);
        let mut private: Vec<_> = (0..12)
            .map(|i| receiver(&mut m, address(i), Client::AddPath))
            .collect();
        let mut expected = Inventory::new();
        let mut surviving = Inventory::new();
        let mut lost = BTreeSet::new();
        for source in [BEST, LEAVING] {
            register_test_peer(&mut m, peer_v4(source), 0);
            let mut routes = Vec::new();
            for row in 0..ROWS {
                state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                if source == BEST && state >> 31 == 0 {
                    continue;
                }
                routes.push(input(row, source));
                let id = if source == BEST {
                    insert_expected(&mut surviving, row, 1, BEST);
                    1
                } else {
                    let key = Prefix::V4(prefix(row));
                    let id = 1 + u32::from(surviving.contains_key(&(key, 1)));
                    lost.insert((key, id));
                    id
                };
                insert_expected(&mut expected, row, id, source);
            }
            for chunk in routes.chunks(37) {
                m.handle_update(test_routes_received(peer_v4(source), chunk.to_vec()));
                drain_route_chunks(&mut m);
            }
        }
        let mut grouped = Inventory::new();
        read(&mut plain, &mut grouped);
        assert_eq!(grouped.len(), ROWS as usize);
        let mut tables = vec![Inventory::new(); private.len()];
        for (rx, table) in private.iter_mut().zip(&mut tables) {
            read(rx, table);
            assert_eq!(*table, expected);
        }
        let refused = peer_v4(address(5));
        let fill = FillChannelOnSnapshot::install(&mut m, refused);
        m.handle_update(RibUpdate::PeerDown {
            peer: peer_v4(LEAVING),
            session_id: 0,
        });
        let mut removals = vec![BTreeSet::new(); private.len()];
        let mut armed = false;
        let mut largest = 0;
        while m.source_departure.is_some() {
            take_receiver_rows();
            m.advance_source_departure();
            let rows = take_receiver_rows();
            let (_, withdrawn) = read(&mut plain, &mut grouped);
            largest = largest.max(withdrawn.len());
            let mut reached = 0;
            for ((rx, table), removed) in private.iter_mut().zip(&mut tables).zip(&mut removals) {
                let (_, keys) = read(rx, table);
                assert!(keys.len() <= KEYS_PER_PAGE);
                reached += usize::from(!keys.is_empty());
                for key in keys {
                    assert!(removed.insert(key));
                }
            }
            if reached > 0 {
                assert!(reached <= MEMBERS_PER_PAGE && rows <= MEMBERS_PER_PAGE * KEYS_PER_PAGE);
            }
            if !armed && !removals[5].is_empty() {
                assert!(m.departure_page_open());
                fill.arm();
                armed = true;
            }
        }
        assert!(largest > KEYS_PER_PAGE);
        assert!(m.dirty_peers.contains(&refused));
        assert_eq!(grouped.len(), surviving.len());
        assert!(grouped.values().all(|value| value.0 == peer_v4(BEST)));
        fill.release();
        drain_resync_ticks(&mut m);
        assert!(m.dirty_peers.is_empty());
        for ((rx, table), mut removed) in private.iter_mut().zip(&mut tables).zip(removals) {
            for key in read(rx, table).1 {
                assert!(removed.insert(key));
            }
            assert_eq!(removed, lost);
            assert_eq!(*table, surviving);
        }
    }
}

#[tokio::test(start_paused = true)]
async fn mixed_page_fences_reconnect_reload_and_lookup_but_answers_readiness() {
    let (tx, mut m) = queued_manager();
    let (general, qr) = mpsc::channel(1);
    m.query_rx = qr;
    let (health, hr) = mpsc::channel(1);
    let mut m = m.with_readiness_queries(hr);
    let mut group = receiver(&mut m, OBSERVER, Client::Plain);
    let mut private = receiver(&mut m, Ipv4Addr::new(192, 0, 2, 12), Client::AddPath);
    seed(&mut m);
    largest_envelope(&mut private);
    largest_envelope(&mut group);
    m.handle_update(RibUpdate::PeerDown {
        peer: peer_v4(BEST),
        session_id: 0,
    });
    while private.is_empty() {
        assert!(m.source_departure.is_some());
        m.poll_source_departure_turn();
    }
    assert!(m.departure_page_open() && group.is_empty());
    let (reply, mut lookup) = oneshot::channel();
    general
        .try_send(RibUpdate::LookupBestPath {
            prefix: Prefix::V4(prefix(1)),
            reply,
        })
        .unwrap();
    let (reply, mut applied) = oneshot::channel();
    tx.try_send(RibUpdate::ReplacePeerExportPolicy {
        expected_registration: None,
        peer: peer_v4(OBSERVER),
        export_policy: Some(super::update_groups::peer_context_chain()),
        reply,
    })
    .unwrap();
    let returning = peer_v4(BEST);
    tx.try_send(RibUpdate::SetPeerExportEncoder {
        peer: returning,
        session_id: 2,
        encoder: ReusableExactExportEncoder::new(78, 1),
    })
    .unwrap();
    let (out, mut rejoined) = mpsc::channel(32);
    tx.try_send(test_peer_up(returning, 2, out)).unwrap();
    let (reply, mut ready) = oneshot::channel();
    health
        .try_send(crate::RibReadinessQuery::LocRibCount {
            reply,
            enqueued: std::time::Instant::now(),
        })
        .unwrap();
    m.drain_readiness_queries(None);
    assert_eq!(ready.try_recv().unwrap(), Ok(ROWS as usize));
    while m.source_departure.is_some() {
        assert!(!m.offer_paced_service());
        assert!(matches!(
            lookup.try_recv(),
            Err(oneshot::error::TryRecvError::Empty)
        ));
        assert!(matches!(
            applied.try_recv(),
            Err(oneshot::error::TryRecvError::Empty)
        ));
        assert!(rejoined.is_empty());
        m.poll_source_departure_turn();
    }
    assert!(largest_envelope(&mut group) > crate::manager::source_departure::KEYS_PER_PAGE);
    m.drain_queries(1);
    assert_eq!(
        lookup.try_recv().unwrap().unwrap().best.unwrap().peer,
        peer_v4(LEAVING)
    );
    drop(tx);
    drop(general);
    drop(health);
    let end = Box::pin(m.run_actor()).await;
    assert_eq!(applied.try_recv().unwrap(), Ok(()));
    assert!(end.grouped_member_of(peer_v4(OBSERVER)).is_none());
    let mut table = Inventory::new();
    read(&mut rejoined, &mut table);
    assert_eq!(table.len(), ROWS as usize);
    assert!(table.values().all(|value| value.0 == peer_v4(LEAVING)));
}

// A stalled private writer switches from individual keys to the shared
// change log after the first slice. Later slices of this same page must
// reach that cursor even though it did not exist at classification.
fn credit_runs_out_inside_mixed_page(client: Client) {
    use crate::manager::outbound_owing::OwedFamily;
    use crate::manager::source_departure::KEYS_PER_PAGE;

    let mut m = manager();
    let _grouped = receiver(&mut m, OBSERVER, Client::Plain);
    let address = Ipv4Addr::new(192, 0, 2, 20);
    let peer = peer_v4(address);
    let mut rx = receiver(&mut m, address, client);
    let source = peer_v4(LEAVING);
    register_test_peer(&mut m, source, 0);
    let routes = (0..ROWS).map(|row| input(row, LEAVING)).collect();
    m.handle_update(test_routes_received(source, routes));
    drain_route_chunks(&mut m);
    let mut held = Inventory::new();
    read(&mut rx, &mut held);
    assert_eq!(held.len(), ROWS as usize);

    m.outbound_row_credit_override = Some(KEYS_PER_PAGE);
    m.handle_update(RibUpdate::PeerDown {
        peer: source,
        session_id: 0,
    });
    while m.source_departure.is_some() && rx.is_empty() {
        m.advance_source_departure();
    }
    let first = rx.try_recv().expect("first private slice");
    assert_eq!(first.unicast_withdrawals().count(), KEYS_PER_PAGE);
    while m.departure_page_open() && !m.owes_whole(peer, OwedFamily::IPV4_UNICAST) {
        m.advance_source_departure();
    }
    assert!(m.departure_page_open());
    assert!(m.owes_whole(peer, OwedFamily::IPV4_UNICAST));
    drain_source_departure(&mut m);
    let family = (Afi::Ipv4, Safi::Unicast);
    m.owe_eor(peer, family);
    assert!(rx.is_empty());

    let mut sent = vec![delivered(first)];
    for _ in 0..64 {
        m.resync_dirty_peers_bounded();
        sent.extend(std::iter::from_fn(|| rx.try_recv().ok().map(delivered)));
        if !m.resync_tick_pending() {
            break;
        }
    }
    let mut ended = false;
    for update in sent {
        assert!(!ended, "data or duplicate marker after End-of-RIB");
        assert!(update.announce.is_empty());
        for key in update.unicast_withdrawals() {
            assert!(held.remove(key).is_some(), "unexpected withdrawal {key:?}");
        }
        if update.end_of_rib.contains(&family) {
            assert!(
                held.is_empty(),
                "{} withdrawals missing at End-of-RIB",
                held.len()
            );
            ended = true;
        }
    }
    assert!(ended, "missing End-of-RIB");
}

#[test]
fn mixed_page_private_cursor_withdraws_before_eor() {
    credit_runs_out_inside_mixed_page(Client::Private);
}

#[test]
fn mixed_page_add_path_cursor_withdraws_before_eor() {
    credit_runs_out_inside_mixed_page(Client::AddPath);
}
