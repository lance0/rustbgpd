//! Which group writes the policy-transition key log records when only the
//! paths behind the winners change.

use super::commit_source_retirement::commit_fenced;
use super::*;
use crate::manager::tests::lifecycle::{test_peer_up, test_routes_received};

const WINNER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 42);
const SECOND: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 43);
const THIRD: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 44);
const RS_ASN: u32 = 64_512;

fn row(i: u16) -> Ipv4Prefix {
    let [high, low] = i.to_be_bytes();
    Ipv4Prefix::new(Ipv4Addr::new(10, 100, high, low), 32)
}

fn path(i: u16, source: Ipv4Addr, pref: u32, med: u32, tags: Vec<u32>) -> Route {
    let mut route = crate::test_support::make_route_with_lp(row(i), source, pref);
    AttrSet::edit(&mut route.attributes, |attrs| {
        attrs.push(PathAttribute::Med(med));
        if !tags.is_empty() {
            attrs.push(PathAttribute::Communities(tags));
        }
    });
    route
}

fn announce(manager: &mut RibManager, source: Ipv4Addr, routes: Vec<Route>) {
    register_test_peer(manager, peer_v4(source), 0);
    manager.handle_update(test_routes_received(peer_v4(source), routes));
    while manager.process_next_route_chunk() {}
}

/// A client of the per-client-best group, beside the fixture's two members.
fn per_client_best_client(
    manager: &mut RibManager,
) -> (PeerId, mpsc::Receiver<OutboundRouteUpdate>) {
    let peer = peer_v4(Ipv4Addr::new(10, 42, 1, 1));
    manager.handle_update(RibUpdate::SetPeerRsControl {
        peer,
        session_id: 0,
        rs_control_asn: Some(RS_ASN),
    });
    let (out, rx) = mpsc::channel(4096);
    let mut up = test_peer_up(peer, 0, out);
    let RibUpdate::PeerUp {
        per_client_best,
        export_policy,
        ..
    } = &mut up
    else {
        unreachable!()
    };
    *per_client_best = true;
    *export_policy = Some(community_chain(0xFDE8_2101));
    manager.handle_update(up);
    (peer, rx)
}

/// A per-client-best row is also its runner-up and its ranked list. The log
/// records a change of either under an unchanged winner, with the row's slot.
#[test]
fn a_changed_alternate_logs_its_key() {
    let (mut manager, _peers, _receivers) = direct_clean_transition_manager(2, 0, None);
    let (peer, _wire) = per_client_best_client(&mut manager);
    let suppressed = vec![(RS_ASN << 16) | 1, 65_001];
    for (source, pref) in [(WINNER, 300), (SECOND, 200), (THIRD, 100)] {
        let routes = (0..3)
            .map(|i| path(i, source, pref, 0, suppressed.clone()))
            .collect();
        announce(&mut manager, source, routes);
    }
    let gid = manager.grouped_member_of(peer).unwrap();
    let group = manager.group_ribs.get_mut(&gid).unwrap();
    assert_eq!(group.table.len(), 3);
    assert!(group.per_client_best);
    group.inventory_log = Some(crate::fast_hash::ShardedMap::default());
    let slot = |manager: &RibManager, i| {
        let table = &manager.group_ribs[&gid].table;
        table.handle(&Prefix::V4(row(i)), 0)
    };
    let slots = [0, 1].map(|i| slot(&manager, i));

    // The runner-up of one row, and of another only the path behind it.
    let runner_up = path(0, SECOND, 200, 7, suppressed.clone());
    announce(&mut manager, SECOND, vec![runner_up]);
    let last = path(1, THIRD, 100, 7, suppressed);
    announce(&mut manager, THIRD, vec![last]);

    let log = manager.group_ribs[&gid].inventory_log.as_ref().unwrap();
    for (i, slot) in (0..).zip(slots) {
        assert!(slot.is_some());
        assert_eq!(log.get(&(Prefix::V4(row(i)), 0)), Some(&slot), "row {i}");
    }
    assert_eq!(log.len(), 2, "the third row did not change");
}

/// The clean transition logs only single-best groups, which have no
/// alternates: a burst of alternate changes beside it adds no key to its
/// logs and no work to its commit, and no per-client-best group is logged.
#[test]
fn a_burst_of_alternates_leaves_the_clean_transition_unchanged() {
    /// More changes than a registration repair log holds.
    const ROWS: u16 = 5000;
    let next = community_chain(0xFDE8_2102);
    let mut commits = Vec::new();
    for burst in [false, true] {
        let (mut manager, peers, mut receivers) = direct_clean_transition_manager(2, 0, None);
        let (client, _wire) = per_client_best_client(&mut manager);
        for (source, pref) in [(WINNER, 300), (SECOND, 200)] {
            let routes = (0..ROWS)
                .map(|i| path(i, source, pref, 0, vec![]))
                .collect();
            announce(&mut manager, source, routes);
        }
        let (source, destination) = complete_prestage(&mut manager, peers[0], &next);
        let alternates = manager.grouped_member_of(client).unwrap();
        let lanes = |manager: &RibManager| {
            let group = &manager.group_ribs[&alternates];
            let med = |i| {
                group
                    .adv_entry(peer_v4(WINNER), &Prefix::V4(row(i)), 0)
                    .map(|entry| (entry.route.peer, entry.route.med()))
            };
            let first = med(0);
            assert!((1..ROWS).all(|i| med(i) == first));
            first
        };
        assert_eq!(lanes(&manager), Some((peer_v4(SECOND), 0)));
        if burst {
            for med in [1, 2] {
                let routes = (0..ROWS)
                    .map(|i| path(i, SECOND, 200, med, vec![]))
                    .collect();
                announce(&mut manager, SECOND, routes);
            }
            assert_eq!(lanes(&manager), Some((peer_v4(SECOND), 2)));
        }
        for gid in [source, destination] {
            let log = manager.group_ribs[&gid].inventory_log.as_ref().unwrap();
            assert!(log.is_empty(), "burst={burst}: {} keys", log.len());
        }
        assert!(manager.group_ribs[&alternates].inventory_log.is_none());

        for receiver in &mut receivers {
            while receiver.try_recv().is_ok() {}
        }
        let work = commit_fenced(&mut manager, &peers, &next);
        let wire = receivers.iter_mut().map(|receiver| {
            let mut rows = BTreeMap::new();
            while let Ok(update) = receiver.try_recv().map(delivered) {
                assert!(update.unicast_withdrawals().next().is_none());
                for route in update.announce.iter() {
                    rows.insert(route.prefix, (route.peer, Arc::clone(&route.attributes)));
                }
            }
            assert_eq!(rows.len(), usize::from(ROWS));
            rows
        });
        commits.push((work, wire.collect::<Vec<_>>()));

        // The reload of the per-client-best group never starts such a walk.
        manager.begin_prestaged_transition_inventory(alternates, destination);
        assert!(manager.prestaged_inventory.is_none());
        assert!(manager.group_ribs[&alternates].inventory_log.is_none());
    }
    assert_eq!(commits[0].0, commits[1].0);
    assert_eq!(commits[0].1, commits[1].1);
}
