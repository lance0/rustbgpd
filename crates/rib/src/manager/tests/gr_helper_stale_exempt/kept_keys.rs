//! Keys kept for a returning helper because its End-of-RIB can be lost: they
//! never take a route that is back, nor the place of a current blackhole.

use super::*;

fn h(index: u8) -> Ipv4Prefix {
    Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, index), 32)
}

fn stale(rib: &mut PeerRib) {
    for value in rib.values_mut() {
        *value = true;
    }
}

/// The ledger is full of keys that the client dropped long ago. The
/// blackhole it still has is carried all the same.
#[test]
fn full_ledger_leaves_room_for_the_current_blackhole() {
    let mut manager = manager_with_dormant_waiter();
    let _source = connect(&mut manager, SOURCE, 64, false, false);
    let mut rib = PeerRib::new();
    let mut a = register(&mut manager, 1000, false, false);
    inject_rtbh(&mut manager, h(1));
    apply(&mut a.1, &mut rib, None);
    assert_eq!(rib.len(), 1);
    let limit = u32::try_from(super::super::super::HELPER_STALE_EXEMPT_LIMIT).unwrap();
    let old = (0..limit).map(|index| {
        let prefix = Ipv4Prefix::new(Ipv4Addr::from(0x0b00_0000 + index), 32);
        super::super::super::ExemptKey::Unicast(Prefix::V4(prefix), 0)
    });
    manager
        .hold_exempt_withdrawn
        .insert(peer_v4(OBSERVER), old.collect());
    clean_end(&mut manager, 1000);
    stale(&mut rib);
    let carried = &manager.helper_stale_exempt[&peer_v4(OBSERVER)].keys;
    assert_eq!(carried.len(), limit as usize);
    delete(&mut manager, h(1));
    let _waiter = connect(&mut manager, WAITER, 64, true, false);
    let mut b = register(&mut manager, 1001, false, false);
    for _ in 0..100 {
        manager.resync_dirty_peers_bounded();
        apply(&mut b.1, &mut rib, None);
    }
    assert!(manager.selection_deferred(FAMILY));
    assert!(rib.is_empty(), "the deleted blackhole stays: {rib:?}");
}

/// The second session's End-of-RIB is not read, so its keys stay for the
/// third. None is withdrawn whose prefix has a route again, and none twice.
#[test]
fn kept_keys_never_withdraw_a_route_that_is_back() {
    for grouped in [false, true] {
        let mut manager = manager_with_dormant_waiter();
        let _source = connect(&mut manager, SOURCE, 64, false, false);
        let mut rib = PeerRib::new();
        let mut a = register(&mut manager, 1000, grouped, false);
        // 0 stays deleted, 1 is injected again, 2 is learned while B is up,
        // 3 is learned while away, 4 is learned in the hold,
        // 5 is injected again in the hold after its withdrawal.
        for index in 0..6 {
            inject_rtbh(&mut manager, h(index));
        }
        announce(&mut manager, [h(9)]);
        manager.resync_dirty_peers_bounded();
        apply(&mut a.1, &mut rib, None);
        assert_eq!(rib.len(), 7);
        clean_end(&mut manager, 1000);
        stale(&mut rib);
        for index in 0..6 {
            delete(&mut manager, h(index));
        }
        withdraw_received(&mut manager, h(9));
        let b = register(&mut manager, 1001, grouped, false);
        for _ in 0..4 {
            manager.resync_dirty_peers_bounded();
        }
        inject_rtbh(&mut manager, h(1));
        announce(&mut manager, [h(2)]);
        for _ in 0..4 {
            manager.resync_dirty_peers_bounded();
        }
        clean_end(&mut manager, 1001);
        drop(b);
        announce(&mut manager, [h(3)]);
        let _waiter = connect(&mut manager, WAITER, 64, true, false);
        let mut c = register(&mut manager, 1002, grouped, false);
        announce(&mut manager, [h(4)]);
        let mut withdrawn: BTreeMap<Prefix, usize> = BTreeMap::new();
        let mut read = |manager: &mut RibManager, rib: &mut PeerRib| {
            for _ in 0..6 {
                manager.resync_dirty_peers_bounded();
                apply_observing(&mut c.1, rib, None, |update, _| {
                    for (prefix, _) in update.unicast_withdrawals() {
                        *withdrawn.entry(*prefix).or_default() += 1;
                    }
                });
            }
        };
        read(&mut manager, &mut rib);
        inject_rtbh(&mut manager, h(5));
        read(&mut manager, &mut rib);
        assert!(!rib.contains_key(&(Prefix::V4(h(0)), 0)), "deleted");
        for index in [1, 5] {
            assert_eq!(rib.get(&(Prefix::V4(h(index)), 0)), Some(&false), "{index}");
        }
        // An ordinary route has no carry: it waits for End-of-RIB.
        assert_eq!(rib.get(&(Prefix::V4(h(9)), 0)), Some(&true));
        manager.handle_update(RibUpdate::EndOfRib {
            peer: peer_v4(WAITER),
            session_id: u64::from(WAITER.octets()[3]),
            afi: FAMILY.0,
            safi: FAMILY.1,
        });
        read(&mut manager, &mut rib);
        let expected: PeerRib = [1, 2, 3, 4, 5]
            .map(|i| ((Prefix::V4(h(i)), 0), false))
            .into();
        assert_eq!(rib, expected);
        assert!(withdrawn.values().all(|&count| count == 1), "{withdrawn:?}");
        for index in [1, 2, 3] {
            assert!(!withdrawn.contains_key(&Prefix::V4(h(index))), "{index}");
        }
        assert!(manager.helper_stale_exempt.is_empty());
        assert!(manager.hold_exempt_withdrawn.is_empty());
    }
}
