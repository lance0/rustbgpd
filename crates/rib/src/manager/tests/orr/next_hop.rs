//! Complete reachability snapshots, without a kernel reader.
use super::*;
use crate::best_path::{
    BestPathReason, ValidationRanking, best_path_cmp_ranked, ranked_cmp_orr,
    ranked_cmp_orr_with_reason, ranked_cmp_with_reason, selection_rank,
};
use crate::loc_rib::{LocRib, vpn_cmp_chain};
use rustbgpd_wire::{AspaValidation, COMMUNITY_LLGR_STALE};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Retention {
    Fresh,
    Gr,
    LocalLlgr,
    ReceivedLlgr,
}

impl Retention {
    fn paths(self, peer: Ipv4Addr, pref: u32) -> (Route, VpnRibRoute) {
        let mut route = make_route_with_lp(orr_prefix(), peer, pref);
        route.is_stale = matches!(self, Self::Gr | Self::LocalLlgr);
        route.status.set_llgr_stale(self == Self::LocalLlgr);
        if self == Self::ReceivedLlgr {
            AttrSet::edit(&mut route.attributes, |attrs| {
                attrs.push(PathAttribute::Communities(vec![COMMUNITY_LLGR_STALE]));
            });
        }
        let mut vpn = make_vpn_rib_route(peer, 1, pref, pref);
        vpn.is_stale = route.is_stale;
        vpn.status.set_llgr_stale(route.status.is_llgr_stale());
        vpn.attributes = route.attributes.clone();
        (route, vpn)
    }
}

/// X wins on local preference, Y wins on validation and ORR cost. Decide
/// from the inputs, without reading the packed key or the cached summary.
#[test]
fn next_hop_order_precedes_retention_and_validation() {
    use BestPathReason::{
        AspaPreference, HigherLocalPref, LlgrStaleCommunity, NextHopUnreachable, RpkiPreference,
        StalePreference,
    };
    use Retention::{Fresh, Gr, LocalLlgr, ReceivedLlgr};
    use std::cmp::Ordering::{Greater, Less};

    let states = [Fresh, Gr, LocalLlgr, ReceivedLlgr];
    for left in states {
        for right in states {
            let (mut x, mut vx) = left.paths(ORR_SRC_X, 200);
            let (mut y, mut vy) = right.paths(ORR_SRC_Y, 150);
            let key = vx.nlri.key();
            for [dx, dy] in [[false, false], [true, false], [false, true], [true, true]] {
                x.status.set_next_hop_down(dx);
                y.status.set_next_hop_down(dy);
                vx.status.set_next_hop_down(dx);
                vy.status.set_next_hop_down(dy);
                let mut loc = LocRib::new();
                let first = match (left, right) {
                    _ if dx != dy => Some((dx.cmp(&dy), NextHopUnreachable)),
                    (Fresh | Gr, LocalLlgr) => Some((Less, StalePreference)),
                    (Fresh | Gr, ReceivedLlgr) => Some((Less, LlgrStaleCommunity)),
                    (LocalLlgr, Fresh | Gr) => Some((Greater, StalePreference)),
                    (ReceivedLlgr, Fresh | Gr) => Some((Greater, LlgrStaleCommunity)),
                    _ => None,
                };
                let vpn_order = first.map_or(Less, |pair| pair.0);
                assert_eq!(
                    vpn_cmp_chain(&vx, &vy, Some((Some(10), Some(1)))),
                    vpn_order
                );
                loc.recompute_vpn(key, [&vx].into_iter());
                assert_eq!(loc.challenge_vpn(key, [&vy].into_iter()), vpn_order.is_gt());
                let vpn_peer = if vpn_order.is_lt() { vx.peer } else { vy.peer };
                assert_eq!(loc.get_vpn(&key).unwrap().peer, vpn_peer);
                loc.recompute_vpn(key, [&vy, &vx].into_iter());
                assert_eq!(loc.get_vpn(&key).unwrap().peer, vpn_peer);

                for (validation, fallback) in [
                    (ValidationRanking::Off, (Less, HigherLocalPref)),
                    (ValidationRanking::On, (Greater, RpkiPreference)),
                    (ValidationRanking::On, (Greater, AspaPreference)),
                ] {
                    let mut rib = LocRib::new();
                    rib.set_validation_ranking(validation);

                    x.validation_state = if fallback.1 == AspaPreference {
                        RpkiValidation::NotFound
                    } else {
                        RpkiValidation::Invalid
                    };
                    x.aspa_state = AspaValidation::Invalid;
                    let rank = rib.validation_ranking();
                    let (order, reason) = first.unwrap_or(fallback);
                    let fast = best_path_cmp_ranked(
                        &x,
                        selection_rank(&x, rank),
                        &y,
                        selection_rank(&y, rank),
                    );
                    assert_eq!(fast, order);
                    assert_eq!(ranked_cmp_with_reason(&x, &y, rank), (order, reason));
                    assert_eq!(ranked_cmp_orr(&x, &y, Some(10), Some(1), rank), order);
                    assert_eq!(
                        ranked_cmp_orr_with_reason(&y, &x, Some(1), Some(10), rank),
                        (order.reverse(), reason)
                    );
                    rib.recompute(x.prefix, [&y, &x].into_iter());
                    assert_eq!(
                        rib.get(&x.prefix).unwrap().peer,
                        if order.is_lt() { x.peer } else { y.peer }
                    );
                }
            }
        }
    }
}

#[test]
fn next_hop_only_checks_the_received_global_address() {
    let mut x = make_route_with_lp(orr_prefix(), ORR_SRC_X, 200);
    let y = make_route_with_lp(orr_prefix(), ORR_SRC_Y, 150);
    let ll = "fe80::1".parse::<Ipv6Addr>().unwrap();
    let v4ll = IpAddr::V4(Ipv4Addr::new(169, 254, 1, 1));
    let down = std::collections::HashSet::from([ll.into(), v4ll, orr_nh_v6_x()]);
    x.link_local_next_hop = Some(ll);
    for next_hop in [ll.into(), v4ll, orr_nh_v6_y(), orr_nh_v6_x()] {
        x.next_hop = next_hop;
        x.status.set_next_hop_down(crate::manager::next_hop_down(
            &down,
            x.origin_type,
            x.next_hop,
        ));
        let (order, _) = ranked_cmp_with_reason(&x, &y, ValidationRanking::Off);
        assert_eq!(order.is_gt(), next_hop == orr_nh_v6_x());
    }
    x.origin_type = crate::route::RouteOrigin::Local;
    assert!(!crate::manager::next_hop_down(
        &down,
        x.origin_type,
        x.next_hop
    ));
}

#[test]
fn next_hop_probes_per_full_selection() {
    let probes = || {
        crate::manager::slice_timing::group_work()
            .get("next_hop_lookups")
            .copied()
            .unwrap_or(0)
    };
    for count in [8u8, 32] {
        let peer = ORR_SRC_X;
        for enabled in [false, true] {
            let (mut manager, _tx, _) = setup_orr_pacing_manager(&[], &[], 64);
            let routes: Vec<_> = (1..=count)
                .map(|i| {
                    let mut r = make_route_with_lp(orr_prefix(), peer, u32::from(i));
                    r.path_id = u32::from(i);
                    r.next_hop = Ipv4Addr::new(192, 0, 2, i).into();
                    r
                })
                .collect();
            if enabled {
                manager.set_down_next_hops([routes.last().unwrap().next_hop]);
            }
            let before = probes();
            let prefix = routes[0].prefix;
            manager.handle_update(lifecycle::test_routes_received(
                peer_v4(peer),
                routes.clone(),
            ));
            drain_route_chunks(&mut manager);
            let after = probes();
            assert_eq!(after - before, if enabled { usize::from(count) } else { 0 });
            let winner = usize::from(count) - 1 - usize::from(enabled);
            assert_eq!(
                manager.loc_rib.get(&prefix).unwrap().path_id,
                routes[winner].path_id
            );
            manager.recompute_best(&std::collections::HashSet::from([prefix]));
            assert_eq!(probes(), after, "selection must never consult the map");
        }
    }
}

#[test]
fn next_hop_vpn_rank_preserves_labels_and_sole_down_exports() {
    use crate::route::VpnRibRouteKey;
    let (mut manager, _tx, _) = setup_orr_pacing_manager(&[], &[], 64);
    let [mut single, mut multiple] = [2, 3].map(|id| {
        let (tx, rx) = mpsc::channel(64);
        let mut up = lifecycle::test_peer_up(peer_v4(Ipv4Addr::new(10, 0, 0, id)), 0, tx);
        let RibUpdate::PeerUp {
            sendable_families,
            is_ebgp,
            route_reflector_client,
            orr_vantage,
            add_path_send_families,
            ..
        } = &mut up
        else {
            unreachable!()
        };
        *sendable_families = vec![(Afi::Ipv4, Safi::MplsVpn), (Afi::Ipv6, Safi::MplsVpn)];
        *is_ebgp = false;
        *route_reflector_client = true;
        *orr_vantage = Some(vantage_at_node_a());
        if id == 3 {
            *add_path_send_families = add_path_limits(sendable_families.iter().copied(), 2);
        }
        manager.handle_update(up);
        rx
    });
    let xs = [
        vpn_route_at(ORR_SRC_X, orr_nh_x(), 81),
        vpn6_route_at(ORR_SRC_X, orr_nh_v6_x(), 81),
    ];
    let mut ys = [
        vpn_route_at(ORR_SRC_Y, orr_nh_y(), 81),
        vpn6_route_at(ORR_SRC_Y, orr_nh_v6_y(), 81),
    ];
    for y in &mut ys {
        y.nlri.labels = vec![MplsLabelEntry::try_new(200, 0, true).unwrap()];
    }

    manager.set_down_next_hops(xs.each_ref().map(|x| x.next_hop));
    for (source, routes) in [(ORR_SRC_X, &xs), (ORR_SRC_Y, &ys)] {
        manager.handle_update(RibUpdate::VpnRoutesReceived {
            session_id: 0,
            peer: peer_v4(source),
            announced: routes.to_vec(),
            withdrawn: vec![],
        });
        drain_route_chunks(&mut manager);
        if source == ORR_SRC_X {
            let sole = drain_final_vpn(&mut single);
            for x in &xs {
                assert_eq!(manager.loc_rib.get_vpn(&x.nlri.key()).unwrap().peer, x.peer);
                assert_eq!(sole[&x.key()].next_hop, x.next_hop);
            }
        }
    }
    for recover in [false, true] {
        let (first, second) = if recover { (&xs, &ys) } else { (&ys, &xs) };
        if recover {
            manager.set_down_next_hops([]);
        }
        let one = drain_final_vpn(&mut single);
        let both = drain_final_vpn(&mut multiple);
        for (winner, other) in first.iter().zip(second) {
            let nlri_key = winner.nlri.key();
            assert_eq!(
                manager.loc_rib.get_vpn(&nlri_key).unwrap().peer,
                winner.peer
            );
            assert_eq!(one[&winner.key()].next_hop, winner.next_hop);
            for (path_id, expected) in [(1, winner), (2, other)] {
                let route = &both[&VpnRibRouteKey { nlri_key, path_id }];
                assert_eq!(route.next_hop, expected.next_hop);
                assert_eq!(route.nlri.labels, expected.nlri.labels);
            }
        }
    }
}

/// Pick the best of both paths in one UPDATE, including when the fast
/// path re-resolves the challenger to install it. No BMP full scan.
#[test]
fn next_hop_rank_decides_same_source_challenger_minima() {
    let (mut manager, _tx, _) = setup_orr_pacing_manager(&[], &[], 64);
    let up = orr_nh_x();
    let down = orr_nh_y();
    manager.set_down_next_hops([down]);
    let incumbent = [(0, 100, up)];
    let challengers = [(1, 300, down), (2, 200, up)];
    for (source, paths) in [(ORR_SRC_X, &incumbent[..]), (ORR_SRC_Y, &challengers[..])] {
        let peer = peer_v4(source);
        let mut unicast = Vec::new();
        let mut vpn = Vec::new();
        for &(path_id, pref, hop) in paths {
            let mut route = make_route_with_lp(orr_prefix(), source, pref);
            route.origin_type = crate::route::RouteOrigin::Ibgp;
            route.path_id = path_id;
            route.next_hop = hop;
            unicast.push(route);
            let mut route = make_vpn_rib_route(source, 80, 100, pref);
            route.path_id = path_id;
            route.next_hop = hop;
            vpn.push(route);
        }
        let key = vpn[0].nlri.key();
        manager.handle_update(lifecycle::test_routes_received(peer, unicast));
        manager.handle_update(RibUpdate::VpnRoutesReceived {
            session_id: 0,
            peer,
            announced: vpn,
            withdrawn: vec![],
        });
        drain_route_chunks(&mut manager);
        let expected = (peer, if source == ORR_SRC_X { 0 } else { 2 }, up);
        let best = manager.loc_rib.get(&orr_prefix_key().0).unwrap();
        assert_eq!((best.peer, best.path_id, best.next_hop), expected);
        let best = manager.loc_rib.get_vpn(&key).unwrap();
        assert_eq!((best.peer, best.path_id, best.next_hop), expected);
    }
}

/// At A the closest exit is down. Even an exit of unknown cost must
/// take its slot. The source query must return the ID actually sent.
#[test]
fn next_hop_orr_add_path_limit_omits_the_closest_down_exit() {
    use crate::update::{ExplainDecision, RouteSourceIdentity};
    let (mut manager, _tx, _) = setup_orr_pacing_manager(&[], &[], 64);
    let client = Ipv4Addr::new(10, 0, 0, 2);
    let (tx, mut out) = mpsc::channel(64);
    manager.handle_update(super::super::orr_and_held_first_table::rr_client_peer_up(
        client,
        0,
        tx,
        ipv4_sendable(),
        Some(vantage_at_node_a()),
        add_path_limits(ipv4_sendable(), 2),
        None,
    ));
    manager.set_down_next_hops([orr_nh_x()]);
    let other = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 99));
    let mut alternate = ibgp_route(orr_prefix(), ORR_SRC_X, other);
    alternate.path_id = 1;
    let x = ibgp_route(orr_prefix(), ORR_SRC_X, orr_nh_x());
    let y = ibgp_route(orr_prefix(), ORR_SRC_Y, orr_nh_y());
    for (peer, routes) in [(ORR_SRC_X, vec![x, alternate]), (ORR_SRC_Y, vec![y])] {
        manager.handle_update(lifecycle::test_routes_received(peer_v4(peer), routes));
        drain_route_chunks(&mut manager);
    }
    let sent = drain_final_unicast(&mut out);
    assert_eq!(sent.len(), 2);
    let mut explain = |source| {
        let (reply, mut response) = oneshot::channel();
        manager.handle_update(RibUpdate::ExplainAdvertisedRoute {
            peer: peer_v4(client),
            prefix: orr_prefix_key().0,
            rd: None,
            labeled: false,
            source,
            reply,
        });
        response.try_recv().unwrap().unwrap()
    };
    let winner = explain(None);
    assert_eq!(winner.next_hop, Some(orr_nh_y()));
    let ranking: Vec<_> = winner
        .orr_candidates
        .iter()
        .map(|c| (c.next_hop, c.cost))
        .collect();
    assert_eq!(
        ranking,
        [(orr_nh_y(), Some(10)), (other, None), (orr_nh_x(), Some(1))]
    );
    for (peer, path_id, hop) in [(ORR_SRC_Y, 0, orr_nh_y()), (ORR_SRC_X, 1, other)] {
        let answer = explain(Some(RouteSourceIdentity {
            peer: peer_v4(peer),
            path_id,
        }));
        assert_eq!(answer.decision, ExplainDecision::Advertise);
        let route = &sent[&(orr_prefix_key().0, answer.path_id)];
        assert_eq!((route.peer, route.next_hop), (peer_v4(peer), hop));
    }
    let excluded = explain(Some(RouteSourceIdentity {
        peer: peer_v4(ORR_SRC_X),
        path_id: 0,
    }));
    assert_eq!(excluded.decision, ExplainDecision::Deny);
    assert!(excluded.reasons.iter().any(|r| r.code == "beyond_send_max"));
}

fn receive_vpn(m: &mut RibManager, source: Ipv4Addr, announced: Vec<VpnRibRoute>) {
    m.handle_update(RibUpdate::VpnRoutesReceived {
        session_id: 0,
        peer: peer_v4(source),
        announced,
        withdrawn: vec![],
    });
    drain_route_chunks(m);
}

#[test]
fn next_hop_unchanged_winners_keep_age_but_not_old_rank() {
    let (mut manager, _tx, _) = setup_orr_pacing_manager(&[], &[], 64);
    let x = make_route_with_lp(orr_prefix(), ORR_SRC_X, 200);
    let y = make_route_with_lp(orr_prefix(), ORR_SRC_Y, 100);
    let vx = make_vpn_rib_route(ORR_SRC_X, 77, 100, 200);
    let vy = make_vpn_rib_route(ORR_SRC_Y, 77, 200, 100);
    let key = vx.nlri.key();
    let prefix = x.prefix;
    let [a, b] = [x.next_hop, y.next_hop];
    let received = (x.received_at, vx.received_at);
    manager.handle_update(lifecycle::test_routes_received(x.peer, vec![x]));
    drain_route_chunks(&mut manager);
    receive_vpn(&mut manager, ORR_SRC_X, vec![vx]);
    let age = (
        manager.loc_rib.install_time(&prefix),
        manager.loc_rib.vpn_install_time(&key),
    );
    let events = manager.route_event_history.len();
    manager.set_down_next_hops([a]);
    assert_eq!(events, manager.route_event_history.len());
    assert_eq!(
        age,
        (
            manager.loc_rib.install_time(&prefix),
            manager.loc_rib.vpn_install_time(&key)
        )
    );
    let winner = manager.loc_rib.get(&prefix).unwrap();
    let vpn = manager.loc_rib.get_vpn(&key).unwrap();
    assert_eq!(received, (winner.received_at, vpn.received_at));
    assert!(winner.status.next_hop_down() && vpn.status.next_hop_down());
    manager.handle_update(lifecycle::test_routes_received(y.peer, vec![y]));
    drain_route_chunks(&mut manager);
    receive_vpn(&mut manager, ORR_SRC_Y, vec![vy]);
    for (down, expected) in [(vec![a], b), (vec![a, b], a), (vec![a], b), (vec![], a)] {
        manager.set_down_next_hops(down);
        assert_eq!(manager.loc_rib.get(&prefix).unwrap().next_hop, expected);
        assert_eq!(manager.loc_rib.get_vpn(&key).unwrap().next_hop, expected);
    }
}

#[test]
fn next_hop_pages_keep_siblings_together_under_ingest() {
    use crate::loc_rib::REGISTRATION_PAGE_SIZE as PAGE;
    let (mut m, _tx, _) = setup_orr_pacing_manager(&[], &[], 64);
    let source = peer_v4(ORR_SRC_X);
    let mut uni = Vec::new();
    let mut vpn = Vec::new();
    for n in 0..=u32::try_from(PAGE).unwrap() {
        let prefix = Ipv4Prefix::new(Ipv4Addr::from(0x0a00_0000 + n), 32);
        uni.push(make_route_with_lp(prefix, ORR_SRC_X, 200));
        let mut v = make_vpn_rib_route(ORR_SRC_X, 1, 100, 200);
        v.nlri.prefix = VpnPrefix::v4(prefix.addr, prefix.len).unwrap();
        vpn.push(v);
    }
    let first = uni[0].prefix;
    let vpn_first = vpn[0].nlri.key();
    let last = uni.last().unwrap().prefix;
    let vpn_last = vpn.last().unwrap().nlri.key();
    let mut sibling = uni[0].clone();
    sibling.path_id = 42;
    uni.push(sibling);
    let mut sibling = vpn[0].clone();
    sibling.path_id = 42;
    vpn.push(sibling);
    m.handle_update(lifecycle::test_routes_received(source, uni));
    drain_route_chunks(&mut m);
    receive_vpn(&mut m, ORR_SRC_X, vpn);
    let down = Arc::new(HashSet::from([IpAddr::V4(ORR_SRC_X)]));
    m.handle_update(RibUpdate::NextHopSnapshot { down });
    assert!(m.validation_walk.is_some());
    assert!(
        m.ribs[&source]
            .iter_prefix(&first)
            .all(|r| r.status.next_hop_down())
    );
    assert!(!m.loc_rib.get(&last).unwrap().status.next_hop_down());
    // A real arrival into an unswept key must not face an obsolete winner.
    let Prefix::V4(p) = last else { unreachable!() };
    let y = make_route_with_lp(p, ORR_SRC_Y, 100);
    m.handle_update(lifecycle::test_routes_received(y.peer, vec![y]));
    drain_route_chunks(&mut m);
    let mut vy = make_vpn_rib_route(ORR_SRC_Y, 1, 200, 100);
    vy.nlri.prefix = VpnPrefix::v4(p.addr, p.len).unwrap();
    receive_vpn(&mut m, ORR_SRC_Y, vec![vy]);
    assert_eq!(m.loc_rib.get(&last).unwrap().peer, peer_v4(ORR_SRC_Y));
    assert_eq!(
        m.loc_rib.get_vpn(&vpn_last).unwrap().peer,
        peer_v4(ORR_SRC_Y)
    );
    // The first full VPN slot page may need several deliveries. The
    // unicast tail and final partial VPN page each take at most two turns.
    let width = m
        .vpn_departure_page_rows()
        .min(crate::manager::vrp_validation::EMPTY_PROBES_PER_PAGE / m.ribs.len());
    let max_pages = u32::try_from(PAGE.div_ceil(width) + 4).unwrap();
    let mut pages = 0;
    while m.advance_validation_walk() {
        pages += 1;
        assert!(
            pages <= max_pages,
            "new arrivals cannot extend the fixed frontier"
        );
        let bits: Vec<_> = m.ribs[&source]
            .iter_vpn_for_nlri(&vpn_first)
            .map(|r| r.status.next_hop_down())
            .collect();
        assert_eq!(bits, [bits[0]; 2]);
        let new = make_route_with_lp(
            Ipv4Prefix::new(Ipv4Addr::from(0x0b00_0000 + pages), 32),
            ORR_SRC_X,
            300,
        );
        let prefix = new.prefix;
        m.handle_update(lifecycle::test_routes_received(source, vec![new]));
        drain_route_chunks(&mut m);
        assert!(m.loc_rib.get(&prefix).unwrap().status.next_hop_down());
    }
    assert!(
        m.loc_rib
            .get_vpn(&vpn_first)
            .unwrap()
            .status
            .next_hop_down()
    );
    assert!(m.ribs[&source].iter().all(|r| r.status.next_hop_down()));
    assert!(m.ribs[&source].iter_vpn().all(|r| r.status.next_hop_down()));
}

#[test]
fn next_hop_change_does_not_count_as_a_refresh() {
    let (mut m, _tx, _) = setup_orr_pacing_manager(&[], &[], 64);
    let peer = peer_v4(ORR_SRC_X);
    let x = make_route_with_lp(orr_prefix(), ORR_SRC_X, 200);
    let v = make_vpn_rib_route(ORR_SRC_X, 5, 100, 200);
    let prefix = x.prefix;
    let key = v.nlri.key();
    m.handle_update(lifecycle::test_routes_received(peer, vec![x]));
    drain_route_chunks(&mut m);
    receive_vpn(&mut m, ORR_SRC_X, vec![v]);
    for safi in [Safi::Unicast, Safi::MplsVpn] {
        m.handle_update(RibUpdate::BeginRouteRefresh {
            peer,
            session_id: 0,
            afi: Afi::Ipv4,
            safi,
        });
    }
    m.set_down_next_hops([ORR_SRC_X.into()]);
    assert!(m.loc_rib.get(&prefix).unwrap().status.next_hop_down());
    assert!(m.loc_rib.get_vpn(&key).unwrap().status.next_hop_down());
    for safi in [Safi::Unicast, Safi::MplsVpn] {
        m.handle_update(RibUpdate::EndRouteRefresh {
            peer,
            session_id: 0,
            afi: Afi::Ipv4,
            safi,
        });
    }
    assert!(m.loc_rib.get(&prefix).is_none());
    assert!(m.loc_rib.get_vpn(&key).is_none());
}

/// PE A stays up but its loopback disappears. B has lost its BGP session
/// and exhausted ordinary GR, but its loopback still has a covering route.
#[test]
fn next_hop_reachable_llgr_exit_beats_a_live_session_with_a_down_exit() {
    let (mut manager, _tx, _) = setup_orr_pacing_manager(&[], &[], 64);
    let prefix = Prefix::V4(orr_prefix());
    let key = make_vpn_rib_route(ORR_SRC_X, 7, 100, 200).nlri.key();
    for (source, pref) in [(ORR_SRC_X, 200), (ORR_SRC_Y, 150)] {
        manager.handle_update(lifecycle::test_routes_received(
            peer_v4(source),
            vec![make_route_with_lp(orr_prefix(), source, pref)],
        ));
        drain_route_chunks(&mut manager);
        receive_vpn(
            &mut manager,
            source,
            vec![make_vpn_rib_route(source, 7, pref, pref)],
        );
    }
    let retained = peer_v4(ORR_SRC_Y);
    let families = vec![(Afi::Ipv4, Safi::Unicast), (Afi::Ipv4, Safi::MplsVpn)];
    manager.handle_update(gr_with_llgr(
        retained,
        120,
        families.clone(),
        families,
        3600,
    ));
    drain_route_chunks(&mut manager);
    manager.sweep_gr_stale(retained);
    drain_route_chunks(&mut manager);
    let live = peer_v4(ORR_SRC_X);
    assert_eq!(manager.loc_rib.get(&prefix).unwrap().peer, live);
    manager.set_down_next_hops([ORR_SRC_X.into()]);
    let best = manager.loc_rib.get(&prefix).unwrap();
    let vpn = manager.loc_rib.get_vpn(&key).unwrap();
    assert_eq!((best.peer, vpn.peer), (retained, retained));
    assert!(best.status.is_llgr_stale() && vpn.status.is_llgr_stale());
    let (reply, mut answer) = oneshot::channel();
    manager.handle_update(RibUpdate::ExplainBestPath {
        prefix,
        peer: None,
        reply,
    });
    let explain = answer.try_recv().unwrap().unwrap();
    let loser = explain
        .candidates
        .iter()
        .find(|c| c.route.peer == live)
        .unwrap();
    assert_eq!(loser.vs_best_reason, BestPathReason::NextHopUnreachable);
    manager.set_down_next_hops([ORR_SRC_X.into(), ORR_SRC_Y.into()]);
    assert_eq!(manager.loc_rib.get(&prefix).unwrap().peer, live);
    assert_eq!(manager.loc_rib.get_vpn(&key).unwrap().peer, live);
}

#[tokio::test(start_paused = true)]
async fn next_hop_census_latest_only_spacing_and_expiry_even_when_the_source_stops() {
    use crate::manager::{NEXT_HOP_EXPIRY, NextHopVerdicts};
    use tokio::time::{Instant, advance};
    let (m, _tx, _) = setup_orr_pacing_manager(&[], &[], 64);
    let (inventory, mut requested) = tokio::sync::watch::channel(Arc::default());
    let (answers, observed) = tokio::sync::watch::channel(NextHopVerdicts::default());
    let mut m = m.with_next_hop_tracking(
        vec![
            Prefix::V4(Ipv4Prefix::new(ORR_SRC_X, 24)),
            Prefix::V4(Ipv4Prefix::new(ORR_SRC_X, 32)),
            Prefix::V6(rustbgpd_wire::Ipv6Prefix::new(
                "2001:db8::".parse().unwrap(),
                64,
            )),
        ],
        inventory,
        observed,
    );
    let preferred = make_route_with_lp(orr_prefix(), ORR_SRC_X, 200);
    let alternate = make_route_with_lp(orr_prefix(), ORR_SRC_Y, 100);
    let prefix = preferred.prefix;
    let [a, b] = [preferred.next_hop, alternate.next_hop];
    for route in [preferred, alternate] {
        m.handle_update(lifecycle::test_routes_received(route.peer, vec![route]));
        drain_route_chunks(&mut m);
    }
    let mut vpn_route = make_vpn_rib_route(ORR_SRC_X, 77, 100, 200);
    vpn_route.next_hop = "2001:db8::1".parse().unwrap();
    let vpn = vpn_route.next_hop;
    receive_vpn(&mut m, ORR_SRC_X, vec![vpn_route]);
    while m.advance_validation_walk() {}
    let inventory = requested.borrow_and_update().clone();
    assert_eq!(inventory[&a].min_len, 32);
    assert_eq!(inventory[&vpn].min_len, 64);
    assert_eq!(inventory[&a].paths, 1);
    assert_eq!(inventory[&a].prefixes, [prefix]);
    assert_eq!(inventory[&vpn].paths, 1);
    let winner = |m: &RibManager| m.loc_rib.get(&prefix).unwrap().next_hop;
    assert_eq!(winner(&m), a);
    let lose = |addr| NextHopVerdicts {
        completed: Some(Instant::now()),
        down: Arc::new([addr].into()),
    };
    // A fresh publication wakes an idle actor ahead of its census timer.
    let sent = Instant::now();
    answers.send_replace(lose(a));
    m.next_hop_tracking.as_mut().unwrap().wake().await;
    assert_eq!(Instant::now(), sent);
    assert!(m.advance_validation_walk());
    assert!(m.validation_walk.is_some());
    for i in 0..10_000 {
        answers.send_replace(lose(if i % 2 == 0 { a } else { b }));
    }
    advance(Duration::from_secs(2)).await;
    while m.advance_validation_walk() {}
    assert_eq!(winner(&m), b, "first pass finishes before the next starts");
    advance(Duration::from_millis(750)).await;
    while m.advance_validation_walk() {}
    assert_eq!(winner(&m), b);
    advance(Duration::from_millis(250)).await;
    while m.advance_validation_walk() {}
    assert_eq!(winner(&m), a);
    assert!(m.down_next_hops.as_ref().unwrap().contains(&b));
    answers.send_replace(lose(a));
    drop(answers);
    advance(Duration::from_secs(1)).await;
    while m.advance_validation_walk() {}
    assert_eq!(winner(&m), b);
    // A closed sender must not keep the actor runnable.
    let idle = Instant::now();
    m.next_hop_tracking.as_mut().unwrap().wake().await;
    assert_eq!(idle.elapsed(), Duration::from_millis(250));
    advance(
        NEXT_HOP_EXPIRY
            .checked_sub(idle.elapsed() + Duration::from_secs(1))
            .unwrap(),
    )
    .await;
    while m.advance_validation_walk() {}
    assert_eq!(
        winner(&m),
        a,
        "no heartbeat: stale verdict expires in the RIB"
    );
}

/// VPN-IPv6 over an IPv4 core names its exit `::ffff:A`. Its reachability is
/// the IPv4 route to A, watched by an IPv4 range.
#[tokio::test(start_paused = true)]
async fn next_hop_ipv4_mapped_exits_follow_the_ipv4_range() {
    use crate::manager::NextHopVerdicts;
    use tokio::time::Instant;
    let (m, _tx, _) = setup_orr_pacing_manager(&[], &[], 64);
    let (inventory, requested) = tokio::sync::watch::channel(Arc::default());
    let (answers, observed) = tokio::sync::watch::channel(NextHopVerdicts::default());
    let mut m = m.with_next_hop_tracking(
        vec![Prefix::V4(Ipv4Prefix::new(ORR_SRC_X, 24))],
        inventory,
        observed,
    );
    let mut keys = Vec::new();
    for (source, pref) in [(ORR_SRC_X, 200), (ORR_SRC_Y, 100)] {
        let mut row = make_vpn_rib_route(source, 77, 100, pref);
        row.nlri.prefix = VpnPrefix::v6("2001:db8:77::".parse().unwrap(), 48).unwrap();
        row.next_hop = IpAddr::V6(source.to_ipv6_mapped());
        keys.push(row.nlri.key());
        receive_vpn(&mut m, source, vec![row]);
    }
    while m.advance_validation_walk() {}
    assert_eq!(requested.borrow()[&IpAddr::V4(ORR_SRC_X)].min_len, 24);
    answers.send_replace(NextHopVerdicts {
        completed: Some(Instant::now()),
        down: Arc::new([IpAddr::V4(ORR_SRC_X)].into()),
    });
    // A busy actor also sees a publication before its next timer tick.
    while m.advance_validation_walk() {}
    assert_eq!(
        m.loc_rib.get_vpn(&keys[0]).unwrap().peer,
        peer_v4(ORR_SRC_Y)
    );
}
