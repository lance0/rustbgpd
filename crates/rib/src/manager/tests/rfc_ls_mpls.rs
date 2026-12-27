use super::*;

// RFC 8277 §§2.5, 3.1: labels are path data, neither a path discriminator
// nor a reason to collapse candidates that share a forwarding address.
macro_rules! binding_test {
    ($test:ident, $route:ident, $received:ident, $iter:ident) => {
        #[test]
        fn $test() {
            let (_, rx) = mpsc::channel(8);
            let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
            let a = Ipv4Addr::new(10, 0, 0, 1);
            let b = Ipv4Addr::new(10, 0, 0, 2);
            for peer in [a, b] {
                register_test_peer(&mut manager, peer_v4(peer), 0);
            }
            let path = |peer, id, label, pref| {
                let mut route = $route(peer, 31, label, pref);
                route.next_hop = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7));
                route.path_id = id;
                route
            };
            let apply = |manager: &mut RibManager, peer, announced, withdrawn| {
                manager.handle_update(RibUpdate::$received {
                    session_id: 0,
                    peer: peer_v4(peer),
                    announced,
                    withdrawn,
                });
            };
            let best = |manager: &RibManager| {
                let mut rows = manager.loc_rib.$iter();
                let winner = rows.next().unwrap();
                assert!(rows.next().is_none());
                (winner.peer, winner.path_id, winner.nlri.labels[0].label)
            };
            let first = path(a, 1, 100, 100);
            let preferred = path(a, 2, 200, 300);
            apply(&mut manager, a, vec![first, preferred.clone()], vec![]);
            assert_eq!(best(&manager), (peer_v4(a), 2, 200));

            let mut replacement = preferred;
            replacement.nlri.labels[0].label = 201;
            apply(&mut manager, a, vec![replacement.clone()], vec![]);
            assert_eq!(best(&manager), (peer_v4(a), 2, 201));
            let mut bindings: Vec<_> = manager.ribs[&peer_v4(a)]
                .$iter()
                .map(|r| (r.path_id, r.nlri.labels[0].label))
                .collect();
            bindings.sort_unstable();
            assert_eq!(bindings, [(1, 100), (2, 201)]);

            let alternate = path(b, 2, 301, 200);
            apply(&mut manager, b, vec![alternate.clone()], vec![]);
            assert_eq!(best(&manager), (peer_v4(a), 2, 201));
            assert_eq!(manager.ribs[&peer_v4(b)].$iter().count(), 1);
            apply(&mut manager, a, vec![], vec![replacement.key()]);
            assert_eq!(best(&manager), (peer_v4(b), 2, 301));
            apply(&mut manager, b, vec![], vec![alternate.key()]);
            assert_eq!(best(&manager), (peer_v4(a), 1, 100));
        }
    };
}

binding_test!(
    rfc_rule_labeled_path_bindings,
    make_labeled_rib_route,
    LabeledRoutesReceived,
    iter_labeled
);
binding_test!(
    rfc_rule_vpn_path_bindings,
    make_vpn_rib_route,
    VpnRoutesReceived,
    iter_vpn
);

#[test]
fn rfc_rule_orr_never_originates_link_state() {
    let (_, rx) = mpsc::channel(8);
    let mut manager = RibManager::new(
        rx,
        dummy_query_rx(),
        None,
        Some(Ipv4Addr::new(192, 0, 2, 254)),
        BgpMetrics::new(),
    );
    let feed = Ipv4Addr::new(10, 9, 9, 9);
    let peer = peer_v4(feed);
    register_test_peer(&mut manager, peer, 0);
    let (tx, mut out) = mpsc::channel(32);
    let mut up = registration_with_sender(peer_v4(Ipv4Addr::new(10, 0, 0, 2)), 0, tx);
    let RibUpdate::PeerUp {
        sendable_families,
        orr_vantage,
        route_reflector_client,
        is_ebgp,
        ..
    } = &mut up
    else {
        unreachable!();
    };
    *sendable_families = bgpls_sendable();
    *orr_vantage = Some(vantage_at_node_a());
    *route_reflector_client = true;
    *is_ebgp = false;
    manager.handle_update(up);
    let learned = crate::orr::fixtures::square_topology(feed);
    let keys: Vec<_> = learned.iter().map(BgpLsRibRoute::key).collect();
    manager.handle_update(RibUpdate::BgpLsRoutesReceived {
        peer,
        session_id: 0,
        announced: learned,
        withdrawn: vec![],
    });
    let _ = manager.recompute_orr_owned();
    drain_resync_ticks(&mut manager);
    assert!(manager.orr.spf.contains_key(&vantage_at_node_a()));
    let mut reflected = Vec::new();
    while let Ok(update) = out.try_recv().map(delivered) {
        for route in update.bgpls_announce {
            assert_eq!(route.peer, peer);
            reflected.push(route.key());
        }
    }
    assert_eq!(reflected.len(), keys.len());
    assert!(keys.iter().all(|key| reflected.contains(key)));

    manager.handle_update(RibUpdate::BgpLsRoutesReceived {
        peer,
        session_id: 0,
        announced: vec![],
        withdrawn: keys.clone(),
    });
    let prefix = Prefix::V4(Ipv4Prefix::new(feed, 32));
    inject_local(&mut manager, local_route(prefix, 100));
    let _ = manager.recompute_orr_owned();
    drain_resync_ticks(&mut manager);
    assert!(manager.loc_rib.get(&prefix).is_some());
    assert_eq!(manager.orr.topology.node_count(), 0);
    assert_eq!(manager.loc_rib.bgpls_len(), 0);
    let mut withdrawn = Vec::new();
    while let Ok(update) = out.try_recv().map(delivered) {
        assert!(update.bgpls_announce.is_empty());
        withdrawn.extend(update.bgpls_withdraw);
    }
    assert_eq!(withdrawn.len(), keys.len());
    assert!(keys.iter().all(|key| withdrawn.contains(key)));
}
