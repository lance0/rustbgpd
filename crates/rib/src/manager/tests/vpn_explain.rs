//! VPNv4/VPNv6 best-path explain: unicast reason names, compared values,
//! next-hop rank, stale tiers, and retention of SRv6-ineligible candidates.

use std::net::{IpAddr, Ipv4Addr};

use tokio::sync::{mpsc, oneshot};

use super::*;

use super::make_vpn_rib_route as vpn_route;
use crate::best_path::BestPathReason;
use crate::route::VpnRibRoute;
use crate::test_support::peer_v4;
use crate::update::{ExplainBestPath, OutboundRouteUpdate};
fn register_peer(manager: &mut RibManager, peer: Ipv4Addr) -> mpsc::Receiver<OutboundRouteUpdate> {
    let (tx, rx) = mpsc::channel(64);
    let mut up = registering_peer_up(peer_v4(peer), 0);
    if let RibUpdate::PeerUp { outbound_tx, .. } = &mut up {
        *outbound_tx = tx;
    }
    manager.handle_update(up);
    rx
}

fn announce(manager: &mut RibManager, peer: Ipv4Addr, routes: Vec<VpnRibRoute>) {
    manager.handle_update(RibUpdate::VpnRoutesReceived {
        peer: peer_v4(peer),
        session_id: 0,
        announced: routes,
        withdrawn: vec![],
    });
}

fn explain(manager: &mut RibManager, route: &VpnRibRoute) -> Option<ExplainBestPath> {
    let key = route.nlri.key();
    let (reply, mut rx) = oneshot::channel();
    manager.handle_update(RibUpdate::ExplainVpnBestPath {
        nlri_key: key,
        reply,
    });
    rx.try_recv().expect("explain replies")
}

fn manager() -> RibManager {
    let (_tx, rx) = mpsc::channel(8);
    RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
}

#[test]
fn vpn_best_path_explain_uses_unicast_reason_names_and_values() {
    let mut manager = manager();
    let better = Ipv4Addr::new(192, 0, 2, 1);
    let worse = Ipv4Addr::new(192, 0, 2, 2);
    let _better_rx = register_peer(&mut manager, better);
    let _worse_rx = register_peer(&mut manager, worse);
    let winning = vpn_route(better, 7, 100, 200);
    let losing = vpn_route(worse, 7, 200, 100);
    announce(&mut manager, better, vec![winning.clone()]);
    announce(&mut manager, worse, vec![losing]);

    let explanation = explain(&mut manager, &winning).expect("retained path");
    let best = explanation.best.expect("best route");
    assert_eq!(best.peer, peer_v4(better));
    assert_eq!(best.prefix.to_string(), "10.0.7.0/24");
    assert_eq!(best.local_pref(), 200);
    assert_eq!(
        explanation.best_reason,
        Some(BestPathReason::HigherLocalPref)
    );
    assert_eq!(explanation.best_reason_detail, "local_pref 200 > 100");
    assert_eq!(explanation.candidates.len(), 1);
    let candidate = &explanation.candidates[0];
    assert_eq!(candidate.route.peer, peer_v4(worse));
    assert_eq!(candidate.vs_best_reason, BestPathReason::HigherLocalPref);
    assert_eq!(candidate.vs_best_ordering, std::cmp::Ordering::Greater);
    assert_eq!(candidate.vs_best_detail, "local_pref 100 < 200");
    assert_eq!(candidate.advertised_path_id, 0);

    let absent = vpn_route(Ipv4Addr::new(192, 0, 2, 9), 99, 300, 100);
    assert!(explain(&mut manager, &absent).is_none());
}

#[test]
fn vpn_best_path_explain_reports_next_hop_unreachable() {
    let mut manager = manager();
    let down = Ipv4Addr::new(192, 0, 2, 1);
    let up = Ipv4Addr::new(192, 0, 2, 2);
    let _down_rx = register_peer(&mut manager, down);
    let _up_rx = register_peer(&mut manager, up);
    manager.set_down_next_hops([IpAddr::V4(down)]);
    let downed = vpn_route(down, 7, 100, 300);
    let reachable = vpn_route(up, 7, 200, 100);
    announce(&mut manager, down, vec![downed.clone()]);
    announce(&mut manager, up, vec![reachable]);

    let explanation = explain(&mut manager, &downed).expect("retained path");
    assert_eq!(
        explanation.best.as_ref().map(|route| route.peer),
        Some(peer_v4(up)),
        "a reachable lower-local-pref path beats a down next hop"
    );
    assert_eq!(
        explanation.best_reason,
        Some(BestPathReason::NextHopUnreachable)
    );
    assert_eq!(
        explanation.best_reason_detail,
        format!("next_hop {down} unreachable")
    );
    assert_eq!(explanation.candidates.len(), 1);
    assert_eq!(
        explanation.candidates[0].vs_best_reason,
        BestPathReason::NextHopUnreachable
    );
    assert_eq!(
        explanation.candidates[0].vs_best_detail,
        format!("next_hop {down} unreachable")
    );
}

#[test]
fn vpn_best_path_explain_reports_stale_tiers_and_route_flags() {
    let mut manager = manager();
    let fresh_peer = Ipv4Addr::new(192, 0, 2, 1);
    let llgr_peer = Ipv4Addr::new(192, 0, 2, 2);
    let _fresh_rx = register_peer(&mut manager, fresh_peer);
    let _llgr_rx = register_peer(&mut manager, llgr_peer);
    let fresh_route = vpn_route(fresh_peer, 8, 100, 100);
    let mut llgr_route = vpn_route(llgr_peer, 8, 200, 200);
    llgr_route.status.set_llgr_stale(true);
    llgr_route.is_stale = true;
    announce(&mut manager, llgr_peer, vec![llgr_route.clone()]);
    announce(&mut manager, fresh_peer, vec![fresh_route]);

    let explanation = explain(&mut manager, &llgr_route).expect("retained path");
    let best = explanation.best.expect("best route");
    assert_eq!(best.peer, peer_v4(fresh_peer));
    assert_eq!(
        explanation.best_reason,
        Some(BestPathReason::StalePreference)
    );
    assert_eq!(
        explanation.best_reason_detail,
        "stale_tier fresh vs llgr_stale"
    );
    let stale = &explanation.candidates[0];
    assert_eq!(stale.vs_best_reason, BestPathReason::StalePreference);
    assert_eq!(stale.route.peer, peer_v4(llgr_peer));
    assert!(
        stale.route.is_stale,
        "GR stale flag survives explain conversion"
    );
    assert!(stale.route.status.is_llgr_stale());
}

#[test]
fn vpn_best_path_explain_separates_v6_rds_and_preserves_link_local() {
    let mut m = manager();
    let peer = Ipv4Addr::new(192, 0, 2, 1);
    let _rx = register_peer(&mut m, peer);
    let mut a = vpn_route(peer, 1, 100, 100);
    a.nlri.prefix = rustbgpd_wire::VpnPrefix::v6("2001:db8:1::".parse().unwrap(), 48).unwrap();
    a.next_hop = "2001:db8::4".parse().unwrap();
    a.link_local_next_hop = Some("fe80::4".parse().unwrap());
    let mut b = a.clone();
    b.nlri.route_distinguisher.0[7] = 2;
    b.next_hop = "2001:db8::5".parse().unwrap();
    announce(&mut m, peer, vec![a.clone(), b]);
    let view = explain(&mut m, &a).unwrap();
    assert!(view.candidates.is_empty());
    let best = view.best.unwrap();
    assert_eq!(best.prefix, a.inner_prefix());
    assert_eq!(best.next_hop, a.next_hop);
    assert_eq!(best.link_local_next_hop, a.link_local_next_hop);
}

#[test]
fn vpn_best_path_explain_keeps_the_frozen_winner_until_selection_resumes() {
    let mut m = manager();
    let old = Ipv4Addr::new(192, 0, 2, 1);
    let new = Ipv4Addr::new(192, 0, 2, 2);
    let _old_rx = register_peer(&mut m, old);
    let _new_rx = register_peer(&mut m, new);
    let frozen = vpn_route(old, 7, 100, 100);
    announce(&mut m, old, vec![frozen.clone()]);

    let family = frozen.afi_safi();
    let waiter = peer_v4(Ipv4Addr::new(192, 0, 2, 3));
    m = m.with_selection_deferral(crate::SelectionDeferralConfig {
        timeout: Duration::from_secs(60),
        waiters: vec![crate::SelectionDeferralWaiterConfig {
            peer: waiter.into(),
            families: vec![family],
        }],
    });
    arm_selection_waiter(&mut m, waiter, &[family]);
    let better = vpn_route(new, 7, 200, 300);
    let first = vpn_route(new, 8, 300, 200);
    announce(&mut m, new, vec![better, first.clone()]);
    let held = explain(&mut m, &frozen).unwrap();
    assert_eq!(held.best.unwrap().peer, peer_v4(old));
    assert!(held.candidates.is_empty());
    assert!(held.best_reason.is_none());
    assert!(explain(&mut m, &first).is_none());

    m.handle_vpn_routes_received(peer_v4(old), vec![], vec![frozen.key()]);
    let held = explain(&mut m, &frozen).unwrap();
    assert_eq!(held.best.unwrap().peer, peer_v4(old));
    assert!(held.candidates.is_empty());

    m.expire_selection_deferral();
    for route in [&frozen, &first] {
        let released = explain(&mut m, route).unwrap();
        assert_eq!(released.best.unwrap().peer, peer_v4(new));
        assert!(released.candidates.is_empty());
    }
}
