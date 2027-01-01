//! Own VPNv4/VPNv6 routes (`InjectVpn`/`WithdrawVpn`) with an `SRv6` L3
//! Prefix-SID: best-path selection against received routes of the same key,
//! replacement, withdrawal, iBGP/eBGP export policy, RTC filtering, late
//! joins and the planned-restart End-of-RIB hold.

use super::*;
use crate::PeerId;
use crate::route::{LocalVpnRoute, RouteOrigin, VpnRibRouteKey};
use crate::test_support::peer_v4;
use crate::update::RibCommandError;
use crate::{EorGraceConfig, EorGracePeerConfig};
use rustbgpd_wire::{ExtendedCommunity, Srv6SidStructure, VpnRouteKey};

const V4_VPN: (Afi, Safi) = (Afi::Ipv4, Safi::MplsVpn);
const V6_VPN: (Afi, Safi) = (Afi::Ipv6, Safi::MplsVpn);
const RTC: (Afi, Safi) = (Afi::Ipv4, Safi::RtConstrain);
const STRUCTURE: Srv6SidStructure = Srv6SidStructure::with_transposition(32, 16, 16, 0, 16, 48);
const RD4: RouteDistinguisher = RouteDistinguisher([0, 0, 0xfd, 0xe8, 0, 0, 0, 4]);
const RD6: RouteDistinguisher = RouteDistinguisher([0, 0, 0xfd, 0xe8, 0, 0, 0, 6]);

fn v4_key() -> VpnRouteKey {
    VpnRouteKey {
        route_distinguisher: RD4,
        prefix: VpnPrefix::v4(Ipv4Addr::new(10, 1, 1, 0), 24).unwrap(),
    }
}

fn v6_key() -> VpnRouteKey {
    VpnRouteKey {
        route_distinguisher: RD6,
        prefix: VpnPrefix::v6(Ipv6Addr::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 0), 64).unwrap(),
    }
}

fn own_v4() -> LocalVpnRoute {
    LocalVpnRoute {
        key: v4_key(),
        next_hop: "fd00::1".parse().unwrap(),
        route_targets: vec![rt(100)],
        sid: "fd00:1:1:1::".parse().unwrap(),
        behavior: 19,
        structure: STRUCTURE,
    }
}

fn own_v6() -> LocalVpnRoute {
    LocalVpnRoute {
        key: v6_key(),
        next_hop: "fd00::2".parse().unwrap(),
        route_targets: vec![rt(200)],
        sid: "fd00:2:2:2::".parse().unwrap(),
        behavior: 18,
        structure: STRUCTURE,
    }
}

fn own_v4_prefix(host: u8, rt_value: u16) -> LocalVpnRoute {
    LocalVpnRoute {
        key: VpnRouteKey {
            route_distinguisher: RD4,
            prefix: VpnPrefix::v4(Ipv4Addr::new(10, 2, host, 0), 24).unwrap(),
        },
        next_hop: "fd00::3".parse().unwrap(),
        route_targets: vec![rt(rt_value)],
        sid: "fd00:1:1:3::".parse().unwrap(),
        behavior: 19,
        structure: STRUCTURE,
    }
}

fn inject_vpn(manager: &mut RibManager, route: LocalVpnRoute) -> Result<(), RibCommandError> {
    let (reply, mut response) = oneshot::channel();
    manager.handle_update(RibUpdate::InjectVpn {
        route: Box::new(route),
        reply,
    });
    response.try_recv().expect("InjectVpn replies")
}

fn withdraw_vpn(manager: &mut RibManager, key: VpnRouteKey) -> Result<(), RibCommandError> {
    let (reply, mut response) = oneshot::channel();
    manager.handle_update(RibUpdate::WithdrawVpn { key, reply });
    response.try_recv().expect("WithdrawVpn replies")
}

fn register_peer(
    manager: &mut RibManager,
    peer: PeerId,
    families: Vec<(Afi, Safi)>,
    is_ebgp: bool,
    export_policy: Option<rustbgpd_policy::PolicyChain>,
) -> mpsc::Receiver<OutboundRouteUpdate> {
    let (outbound_tx, outbound_rx) = mpsc::channel(64);
    manager.handle_update(RibUpdate::PeerUp {
        supersedes: None,
        peer,
        session_id: 0,
        peer_asn: 65_000,
        peer_router_id: Ipv4Addr::new(192, 0, 2, 254),
        outbound_tx,
        export_policy,
        sendable_families: families,
        is_ebgp,
        route_reflector_client: false,
        orr_vantage: None,
        per_client_best: false,
        interpret_rfc1997: true,
        add_path_send_families: vec![],
        negotiated_orf_recv: vec![],
        negotiated_llgr_families: vec![],
    });
    outbound_rx
}

fn take_updates(rx: &mut mpsc::Receiver<OutboundRouteUpdate>) -> Vec<OutboundRouteUpdate> {
    std::iter::from_fn(|| rx.try_recv().ok().map(delivered)).collect()
}

fn drain_initial_eor(rx: &mut mpsc::Receiver<OutboundRouteUpdate>) {
    let updates = take_updates(rx);
    assert!(
        updates.iter().any(|update| !update.end_of_rib.is_empty()),
        "PeerUp sends the initial End-of-RIB"
    );
}

fn vpn_announced(updates: &[OutboundRouteUpdate]) -> Vec<VpnRibRoute> {
    updates
        .iter()
        .flat_map(|update| update.vpn_announce.iter().cloned())
        .collect()
}

fn vpn_withdrawn(updates: &[OutboundRouteUpdate]) -> Vec<VpnRibRouteKey> {
    updates
        .iter()
        .flat_map(|update| update.vpn_withdraw.iter().cloned())
        .collect()
}

fn received_vpn(key: &VpnRouteKey, peer: Ipv4Addr, local_pref: u32) -> VpnRibRoute {
    VpnRibRoute {
        nlri: VpnNlri {
            labels: vec![MplsLabelEntry::try_new(300, 0, true).unwrap()],
            route_distinguisher: key.route_distinguisher,
            prefix: key.prefix,
        },
        next_hop: IpAddr::V4(peer),
        link_local_next_hop: None,
        next_hop_scope: None,
        peer: peer_v4(peer),
        attributes: AttrSet::new(vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::LocalPref(local_pref),
        ]),
        received_at: Instant::now(),
        origin_type: RouteOrigin::Ibgp,
        peer_router_id: peer,
        is_stale: false,
        status: crate::route::PathStatus::default(),
        path_id: 0,
    }
}

fn encode_attribute(attr: &PathAttribute) -> Vec<u8> {
    let mut encoded = Vec::new();
    rustbgpd_wire::attribute::encode_path_attributes(
        std::slice::from_ref(attr),
        &mut encoded,
        true,
        false,
    )
    .unwrap();
    encoded
}

/// Check the full local-route shape: RD+prefix, label from the encoder,
/// IPv6 next hop, Route Targets, and the exact c0 Prefix-SID attribute.
fn assert_own_route(
    route: &VpnRibRoute,
    key: &VpnRouteKey,
    next_hop: Ipv6Addr,
    targets: &[ExtendedCommunity],
    sid: Ipv6Addr,
    behavior: u16,
    structure: Srv6SidStructure,
) {
    let (expected_attribute, expected_label) =
        rustbgpd_wire::encode_prefix_sid_l3_service(sid, behavior, structure).unwrap();
    assert_eq!(route.nlri.key(), *key);
    assert_eq!(route.nlri.labels, vec![expected_label]);
    assert_eq!(route.next_hop, IpAddr::V6(next_hop));
    assert_eq!(route.peer, PeerId::LOCAL);
    assert_eq!(route.origin_type, RouteOrigin::Local);
    let communities: Vec<_> = route
        .attributes
        .iter()
        .filter_map(PathAttribute::extended_communities)
        .flatten()
        .copied()
        .collect();
    for target in targets {
        assert!(
            communities.contains(target),
            "Route Target {target:?} present in {communities:?}"
        );
    }
    let attr = route
        .attributes
        .iter()
        .find(|attr| attr.type_code() == 40)
        .expect("route carries PREFIX_SID");
    assert_eq!(attr.flags(), 0xc0);
    assert_eq!(
        encode_attribute(attr),
        expected_attribute.to_vec(),
        "wire Prefix-SID bytes match the encoder and carry flags c0"
    );
    let raw = attr.prefix_sid().unwrap();
    assert_eq!(raw.flags, 0xc0);
    let services = rustbgpd_wire::decode_prefix_sid_services(&raw.data).unwrap();
    let service = services
        .iter()
        .find(|service| service.tlv_type == 5)
        .expect("L3 service TLV");
    let info = &service.sids[0];
    assert_eq!(info.endpoint_behavior, behavior);
    assert_eq!(info.structures, vec![structure]);
}

fn deny_rt(global: u32, local: u32) -> rustbgpd_policy::PolicyChain {
    use rustbgpd_policy::{CommunityMatch, Policy, PolicyAction, PolicyChain, PolicyStatement};
    PolicyChain::new(vec![Policy {
        entries: vec![PolicyStatement {
            prefix: None,
            ge: None,
            le: None,
            action: PolicyAction::Deny,
            match_community: vec![CommunityMatch::RouteTarget { global, local }],
            match_as_path: None,
            match_neighbor_set: None,
            match_route_type: None,
            match_evpn_route_type: None,
            match_rpki_validation: None,
            match_aspa_validation: None,
            match_as_path_length_ge: None,
            match_as_path_length_le: None,
            match_local_pref_ge: None,
            match_local_pref_le: None,
            match_med_ge: None,
            match_med_le: None,
            match_next_hop: None,
            modifications: rustbgpd_policy::RouteModifications::default(),
        }],
        default_action: PolicyAction::Permit,
    }])
}

fn manager() -> (RibManager, mpsc::Sender<RibUpdate>) {
    let (tx, rx) = mpsc::channel(8);
    (
        RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new()),
        tx,
    )
}

/// Own VPNv4/VPNv6 routes win over an iBGP route of the same key at equal
/// `LOCAL_PREF` (locally originated effective identifier), and the received
/// route takes over when the own route is withdrawn.
#[test]
fn own_vpnv4_and_vpnv6_select_best_and_fall_back_to_received() {
    let (mut manager, _tx) = manager();
    let target = peer_v4(Ipv4Addr::new(192, 0, 2, 10));
    let mut target_rx = register_peer(&mut manager, target, vec![V4_VPN, V6_VPN], true, None);
    drain_initial_eor(&mut target_rx);

    let source_addr = Ipv4Addr::new(192, 0, 2, 1);
    let source = peer_v4(source_addr);
    manager.handle_update(registering_peer_up(source, 0));

    let keys = [v4_key(), v6_key()];
    manager.handle_update(RibUpdate::VpnRoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![
            received_vpn(&keys[0], source_addr, 100),
            received_vpn(&keys[1], source_addr, 100),
        ],
        withdrawn: vec![],
    });
    drain_route_chunks(&mut manager);
    for key in &keys {
        assert_eq!(manager.loc_rib.get_vpn(key).unwrap().peer, source);
    }
    let _ = take_updates(&mut target_rx);

    for route in [own_v4(), own_v6()] {
        inject_vpn(&mut manager, route).unwrap();
    }
    drain_route_chunks(&mut manager);
    for key in &keys {
        let best = manager.loc_rib.get_vpn(key).unwrap();
        assert_eq!(best.peer, PeerId::LOCAL, "local route wins the tie");
        assert_eq!(best.origin_type, RouteOrigin::Local);
    }
    let updates = take_updates(&mut target_rx);
    let announced = vpn_announced(&updates);
    assert_eq!(
        announced
            .iter()
            .map(VpnRibRoute::key)
            .filter(|key| key.path_id == 0)
            .map(|key| key.nlri_key)
            .collect::<BTreeSet<_>>(),
        keys.iter().copied().collect::<BTreeSet<_>>()
    );
    assert!(announced.iter().all(|route| route.peer == PeerId::LOCAL));
    assert_eq!(vpn_withdrawn(&updates), [] as [VpnRibRouteKey; 0]);

    withdraw_vpn(&mut manager, v4_key()).unwrap();
    withdraw_vpn(&mut manager, v6_key()).unwrap();
    drain_route_chunks(&mut manager);
    for key in &keys {
        assert_eq!(
            manager.loc_rib.get_vpn(key).unwrap().peer,
            source,
            "the received route is the fallback"
        );
    }
    let updates = take_updates(&mut target_rx);
    let announced = vpn_announced(&updates);
    assert_eq!(
        announced
            .iter()
            .map(|route| (route.nlri.key(), route.peer))
            .collect::<BTreeSet<_>>(),
        keys.iter()
            .map(|key| (*key, source))
            .collect::<BTreeSet<_>>()
    );
    assert_eq!(vpn_withdrawn(&updates), [] as [VpnRibRouteKey; 0]);
}

/// Re-injecting the same RD+prefix replaces the route in place: one
/// announcement with the new label, next hop, Route Targets and SID, and no
/// withdrawal. Withdrawing the key removes it and withdraws it downstream.
#[test]
fn own_vpn_replacement_reannounces_without_withdraw_and_withdrawal_removes_it() {
    let (mut manager, _tx) = manager();
    let target = peer_v4(Ipv4Addr::new(192, 0, 2, 10));
    let mut target_rx = register_peer(&mut manager, target, vec![V4_VPN], true, None);
    drain_initial_eor(&mut target_rx);

    let root = own_v4();
    let key = root.key;
    inject_vpn(&mut manager, root).unwrap();
    drain_route_chunks(&mut manager);
    let updates = take_updates(&mut target_rx);
    let announced = vpn_announced(&updates);
    assert_eq!(announced.len(), 1);
    assert_own_route(
        &announced[0],
        &key,
        "fd00::1".parse().unwrap(),
        &[rt(100)],
        "fd00:1:1:1::".parse().unwrap(),
        19,
        STRUCTURE,
    );
    assert_eq!(vpn_withdrawn(&updates), [] as [VpnRibRouteKey; 0]);

    let replacement = LocalVpnRoute {
        key,
        next_hop: "fd00::9".parse().unwrap(),
        route_targets: vec![rt(300)],
        sid: "fd00:1:1:5::".parse().unwrap(),
        behavior: 20,
        structure: STRUCTURE,
    };
    inject_vpn(&mut manager, replacement).unwrap();
    drain_route_chunks(&mut manager);
    let updates = take_updates(&mut target_rx);
    let announced = vpn_announced(&updates);
    assert_eq!(announced.len(), 1, "replacement is one announcement");
    assert!(
        vpn_withdrawn(&updates).is_empty(),
        "replacement must not withdraw"
    );
    assert_own_route(
        &announced[0],
        &key,
        "fd00::9".parse().unwrap(),
        &[rt(300)],
        "fd00:1:1:5::".parse().unwrap(),
        20,
        STRUCTURE,
    );
    assert_eq!(
        manager.loc_rib.get_vpn(&key).unwrap().next_hop,
        IpAddr::V6("fd00::9".parse().unwrap())
    );

    withdraw_vpn(&mut manager, key).unwrap();
    drain_route_chunks(&mut manager);
    let updates = take_updates(&mut target_rx);
    assert!(vpn_announced(&updates).is_empty());
    assert_eq!(
        vpn_withdrawn(&updates),
        vec![VpnRibRouteKey {
            nlri_key: key,
            path_id: 0,
        }]
    );
    assert!(manager.loc_rib.get_vpn(&key).is_none());
}

/// Own routes export to both iBGP and eBGP peers that negotiated the VPN
/// family. Normal export policy matches Route Targets: a denied target is
/// withheld, and an RT change that policy now denies withdraws the route.
#[test]
fn own_vpn_routes_reach_ibgp_and_ebgp_through_export_policy() {
    let (mut manager, _tx) = manager();
    let ibgp = peer_v4(Ipv4Addr::new(192, 0, 2, 10));
    let ebgp = peer_v4(Ipv4Addr::new(192, 0, 2, 11));
    let mut ibgp_rx = register_peer(&mut manager, ibgp, vec![V4_VPN, V6_VPN], false, None);
    let mut ebgp_rx = register_peer(
        &mut manager,
        ebgp,
        vec![V4_VPN, V6_VPN],
        true,
        Some(deny_rt(65_001, 100)),
    );
    drain_initial_eor(&mut ibgp_rx);
    drain_initial_eor(&mut ebgp_rx);

    let allowed = own_v4_prefix(1, 200);
    let denied = own_v4_prefix(2, 100);
    let allowed_key = allowed.key;
    let denied_key = denied.key;
    inject_vpn(&mut manager, allowed).unwrap();
    inject_vpn(&mut manager, denied).unwrap();
    drain_route_chunks(&mut manager);

    let ibgp_updates = take_updates(&mut ibgp_rx);
    assert_eq!(
        vpn_announced(&ibgp_updates)
            .iter()
            .map(|route| route.nlri.key())
            .collect::<BTreeSet<_>>(),
        [allowed_key, denied_key].into_iter().collect()
    );
    assert_eq!(vpn_withdrawn(&ibgp_updates), [] as [VpnRibRouteKey; 0]);

    let ebgp_updates = take_updates(&mut ebgp_rx);
    assert_eq!(
        vpn_announced(&ebgp_updates)
            .iter()
            .map(|route| route.nlri.key())
            .collect::<BTreeSet<_>>(),
        [allowed_key].into_iter().collect(),
        "policy denies RT 65001:100 only"
    );
    assert_eq!(vpn_withdrawn(&ebgp_updates), [] as [VpnRibRouteKey; 0]);

    // Replacing the allowed route with the denied Route Target withdraws it
    // from the eBGP peer and updates the iBGP peer in place.
    let now_denied = own_v4_prefix(1, 100);
    inject_vpn(&mut manager, now_denied).unwrap();
    drain_route_chunks(&mut manager);
    let ebgp_updates = take_updates(&mut ebgp_rx);
    assert!(vpn_announced(&ebgp_updates).is_empty());
    assert_eq!(
        vpn_withdrawn(&ebgp_updates),
        vec![VpnRibRouteKey {
            nlri_key: allowed_key,
            path_id: 0,
        }]
    );
    let ibgp_updates = take_updates(&mut ibgp_rx);
    assert_eq!(
        vpn_announced(&ibgp_updates)
            .iter()
            .map(|route| route.nlri.key())
            .collect::<Vec<_>>(),
        vec![allowed_key]
    );
    assert_eq!(vpn_withdrawn(&ibgp_updates), [] as [VpnRibRouteKey; 0]);
}

/// An RTC-negotiated VPN peer receives an own route only when its RT
/// membership covers the route's Route Target, for both `VPNv4` and `VPNv6`.
#[test]
fn own_vpn_routes_pass_the_rtc_membership_filter() {
    let (mut manager, _tx) = manager();
    let target_addr = Ipv4Addr::new(192, 0, 2, 20);
    let target = peer_v4(target_addr);
    let mut target_rx = register_peer(&mut manager, target, vec![V4_VPN, V6_VPN, RTC], true, None);
    let initial = take_updates(&mut target_rx);
    assert!(
        initial.iter().any(|update| !update.end_of_rib.is_empty()),
        "RTC peer receives its initial markers"
    );
    assert!(
        vpn_announced(&initial).is_empty(),
        "an empty RTC membership advertises no VPN routes"
    );

    inject_vpn(&mut manager, own_v4()).unwrap();
    inject_vpn(&mut manager, own_v6()).unwrap();
    drain_route_chunks(&mut manager);
    assert!(
        vpn_announced(&take_updates(&mut target_rx)).is_empty(),
        "no VPN route leaves before a matching RT membership"
    );

    manager.handle_update(RibUpdate::RtcRoutesReceived {
        session_id: 0,
        peer: target,
        announced: vec![make_rtc_rib_route(target_addr, 100, 100)],
        withdrawn: vec![],
    });
    drain_route_chunks(&mut manager);
    let updates = take_updates(&mut target_rx);
    assert_eq!(
        vpn_announced(&updates)
            .iter()
            .map(|route| route.nlri.key())
            .collect::<Vec<_>>(),
        vec![v4_key()],
        "membership RT 65001:100 admits only the VPNv4 route"
    );

    manager.handle_update(RibUpdate::RtcRoutesReceived {
        session_id: 0,
        peer: target,
        announced: vec![make_rtc_rib_route(target_addr, 200, 100)],
        withdrawn: vec![],
    });
    drain_route_chunks(&mut manager);
    let updates = take_updates(&mut target_rx);
    assert_eq!(
        vpn_announced(&updates)
            .iter()
            .map(|route| route.nlri.key())
            .collect::<Vec<_>>(),
        vec![v6_key()],
        "widening the membership admits the VPNv6 route with RT 65001:200"
    );
}

/// A peer that connects after the own routes were injected receives them in
/// its initial table, before its End-of-RIB.
#[test]
fn late_joining_peer_receives_own_vpn_routes_before_end_of_rib() {
    let (mut manager, _tx) = manager();
    inject_vpn(&mut manager, own_v4()).unwrap();
    inject_vpn(&mut manager, own_v6()).unwrap();
    drain_route_chunks(&mut manager);
    assert!(manager.loc_rib.get_vpn(&v4_key()).is_some());
    assert!(manager.loc_rib.get_vpn(&v6_key()).is_some());

    let late = peer_v4(Ipv4Addr::new(192, 0, 2, 30));
    let mut late_rx = register_peer(&mut manager, late, vec![V4_VPN, V6_VPN], true, None);
    let updates = take_updates(&mut late_rx);
    let announcement_at = updates
        .iter()
        .position(|update| !update.vpn_announce.is_empty())
        .expect("late peer receives the own routes");
    let eor_at = updates
        .iter()
        .position(|update| {
            update.end_of_rib.contains(&V4_VPN) && update.end_of_rib.contains(&V6_VPN)
        })
        .expect("late peer receives its VPN End-of-RIB");
    assert!(
        announcement_at < eor_at,
        "announcements precede the initial End-of-RIB"
    );
    assert_eq!(
        vpn_announced(&updates)
            .iter()
            .map(|route| route.nlri.key())
            .collect::<BTreeSet<_>>(),
        [v4_key(), v6_key()].into_iter().collect()
    );
    assert_eq!(vpn_withdrawn(&updates), [] as [VpnRibRouteKey; 0]);
    let announced = vpn_announced(&updates);
    let route = announced
        .iter()
        .find(|route| route.nlri.key() == v4_key())
        .unwrap();
    assert_own_route(
        route,
        &v4_key(),
        "fd00::1".parse().unwrap(),
        &[rt(100)],
        "fd00:1:1:1::".parse().unwrap(),
        19,
        STRUCTURE,
    );
}

/// After a planned restart, own VPN routes are fresh and remain selected; the
/// peer's End-of-RIB waits for the grace window and is not accompanied by a
/// withdrawal of the own routes.
#[tokio::test(start_paused = true)]
async fn planned_restart_releases_own_vpn_end_of_rib_without_dropping_routes() {
    const WINDOW: Duration = Duration::from_secs(10);
    let upstream = peer_v4(Ipv4Addr::new(192, 0, 2, 40));
    let start = tokio::time::Instant::now();
    let (_tx, rx) = mpsc::channel(8);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
        .with_eor_grace(EorGraceConfig {
            peers: vec![EorGracePeerConfig {
                peer: upstream.into(),
                deadline: start + WINDOW,
                families: vec![V4_VPN, V6_VPN],
            }],
            replay_owners: vec![],
        });
    manager.handle_update(RibUpdate::SetPeerGracefulRestartContext {
        peer: upstream,
        session_id: 0,
        peer_restart_state: false,
        peer_gr_helper: true,
        peer_restart_time: 120,
        peer_gr_families: vec![],
        peer_enhanced_refresh: true,
        peer_llgr_families: vec![],
        local_llgr_stale_time: 0,
    });
    let mut out_rx = register_peer(&mut manager, upstream, vec![V4_VPN, V6_VPN], false, None);
    for family in [V4_VPN, V6_VPN] {
        manager.handle_update(RibUpdate::EndOfRib {
            peer: upstream,
            session_id: 0,
            afi: family.0,
            safi: family.1,
        });
    }
    let initial = take_updates(&mut out_rx);
    assert!(
        initial
            .iter()
            .all(|update| !update.end_of_rib.contains(&V4_VPN)
                && !update.end_of_rib.contains(&V6_VPN)),
        "the planned restart holds the initial End-of-RIB"
    );

    inject_vpn(&mut manager, own_v4()).unwrap();
    inject_vpn(&mut manager, own_v6()).unwrap();
    drain_route_chunks(&mut manager);
    let updates = take_updates(&mut out_rx);
    assert_eq!(
        vpn_announced(&updates)
            .iter()
            .map(|route| route.nlri.key())
            .collect::<BTreeSet<_>>(),
        [v4_key(), v6_key()].into_iter().collect(),
        "own routes are announced inside the window"
    );
    assert!(updates.iter().all(|update| update.end_of_rib.is_empty()));
    assert_eq!(vpn_withdrawn(&updates), [] as [VpnRibRouteKey; 0]);

    tokio::time::advance(WINDOW + Duration::from_millis(1)).await;
    manager.expire_eor_holds(tokio::time::Instant::now());
    drain_route_chunks(&mut manager);
    let released = take_updates(&mut out_rx);
    assert!(
        released.iter().any(
            |update| update.end_of_rib.contains(&V4_VPN) && update.end_of_rib.contains(&V6_VPN)
        ),
        "the grace deadline releases the VPN End-of-RIB"
    );
    assert!(
        vpn_withdrawn(&released).is_empty(),
        "ending the window keeps fresh own routes"
    );
    assert!(manager.loc_rib.get_vpn(&v4_key()).is_some());
    assert!(manager.loc_rib.get_vpn(&v6_key()).is_some());
}

/// A SID the encoder refuses is rejected before any RIB state changes.
#[test]
fn invalid_own_vpn_sid_is_refused_without_storing_a_route() {
    let (mut manager, _tx) = manager();
    let target = peer_v4(Ipv4Addr::new(192, 0, 2, 70));
    let mut target_rx = register_peer(&mut manager, target, vec![V4_VPN], true, None);
    drain_initial_eor(&mut target_rx);

    let mut bad = own_v4();
    let key = bad.key;
    bad.structure = Srv6SidStructure::with_transposition(32, 16, 16, 1, 16, 48);
    assert!(inject_vpn(&mut manager, bad).is_err());
    drain_route_chunks(&mut manager);
    assert!(manager.loc_rib.get_vpn(&key).is_none());
    assert!(vpn_announced(&take_updates(&mut target_rx)).is_empty());
}

#[test]
fn invalid_replacement_leaves_the_local_path_intact() {
    let (mut manager, _tx) = manager();
    inject_vpn(&mut manager, own_v4()).unwrap();
    let original = manager
        .loc_rib
        .get_vpn(&v4_key())
        .unwrap()
        .attributes
        .clone();
    for bad in [
        LocalVpnRoute {
            behavior: 18,
            ..own_v4()
        },
        LocalVpnRoute {
            route_targets: vec![],
            ..own_v4()
        },
        LocalVpnRoute {
            route_targets: vec![ExtendedCommunity::ORIGIN_VALIDATION_VALID],
            ..own_v4()
        },
        LocalVpnRoute {
            next_hop: "fe80::1".parse().unwrap(),
            ..own_v4()
        },
        LocalVpnRoute {
            sid: Ipv6Addr::UNSPECIFIED,
            ..own_v4()
        },
        LocalVpnRoute {
            key: VpnRouteKey {
                prefix: VpnPrefix::V4 {
                    addr: Ipv4Addr::LOCALHOST,
                    len: 8,
                },
                ..v4_key()
            },
            ..own_v4()
        },
    ] {
        assert!(inject_vpn(&mut manager, bad).is_err());
        assert_eq!(
            manager.loc_rib.get_vpn(&v4_key()).unwrap().attributes,
            original
        );
    }
    assert!(withdraw_vpn(&mut manager, v6_key()).is_err());
}
