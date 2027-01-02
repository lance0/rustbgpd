//! Own VPNv4/VPNv6 routes (`InjectVpn`/`WithdrawVpn`) with an `SRv6` L3
//! Prefix-SID: best-path selection against received routes of the same key,
//! replacement, withdrawal, iBGP/eBGP export policy, RTC filtering, late
//! joins and the planned-restart End-of-RIB hold.

use super::*;
use crate::PeerId;
use crate::route::{LocalVpnRoute, RouteOrigin, VpnRibRouteKey};
use crate::test_support::peer_v4;
use crate::update::RibCommandError;
use crate::{
    EorGraceConfig, EorGracePeerConfig, SelectionDeferralConfig, SelectionDeferralWaiterConfig,
};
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
    register_peer_with(
        manager,
        peer,
        families,
        is_ebgp,
        false,
        None,
        Vec::new(),
        export_policy,
    )
}

#[expect(
    clippy::too_many_arguments,
    reason = "one registration fixture covers plain, ORR and Add-Path VPN peers"
)]
fn register_peer_with(
    manager: &mut RibManager,
    peer: PeerId,
    families: Vec<(Afi, Safi)>,
    is_ebgp: bool,
    route_reflector_client: bool,
    orr_vantage: Option<IpAddr>,
    add_path_send_families: Vec<((Afi, Safi), u32)>,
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
        route_reflector_client,
        sole_neighbor: false,
        orr_vantage,
        per_client_best: false,
        interpret_rfc1997: true,
        add_path_send_families,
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

/// A local VPN withdrawal must not wait for a selection hold: the `SRv6`
/// owner deletes its SIDs once the RIB acknowledges the withdrawal, so the
/// old local advertisement has to leave the Loc-RIB and its peers first.
#[test]
fn local_vpn_withdrawal_bypasses_selection_hold() {
    let (_tx, rx) = mpsc::channel(8);
    let waiter = peer_v4(Ipv4Addr::new(192, 0, 2, 50));
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
        .with_selection_deferral(SelectionDeferralConfig {
            timeout: Duration::from_mins(1),
            waiters: vec![SelectionDeferralWaiterConfig {
                peer: waiter.into(),
                families: vec![V4_VPN],
            }],
        });
    let target = peer_v4(Ipv4Addr::new(192, 0, 2, 10));
    let mut target_rx = register_peer(&mut manager, target, vec![V4_VPN], true, None);
    drain_initial_eor(&mut target_rx);

    inject_vpn(&mut manager, own_v4()).unwrap();
    drain_route_chunks(&mut manager);
    let announced = vpn_announced(&take_updates(&mut target_rx));
    assert_eq!(announced.len(), 1);

    super::arm_selection_waiter(&mut manager, waiter, &[V4_VPN]);
    assert!(manager.selection_deferred(V4_VPN));

    withdraw_vpn(&mut manager, v4_key()).unwrap();
    drain_route_chunks(&mut manager);
    assert!(
        manager.loc_rib.get_vpn(&v4_key()).is_none(),
        "the withdrawn local route leaves the Loc-RIB during the hold"
    );
    let updates = take_updates(&mut target_rx);
    assert!(vpn_announced(&updates).is_empty());
    assert_eq!(
        vpn_withdrawn(&updates),
        vec![VpnRibRouteKey {
            nlri_key: v4_key(),
            path_id: 0,
        }],
        "the peer stops using the deleted SID before the hold releases"
    );
}

fn deferred_vpn_manager(waiter: PeerId) -> RibManager {
    let (_tx, rx) = mpsc::channel(8);
    RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new()).with_selection_deferral(
        SelectionDeferralConfig {
            timeout: Duration::from_mins(1),
            waiters: vec![SelectionDeferralWaiterConfig {
                peer: waiter.into(),
                families: vec![V4_VPN],
            }],
        },
    )
}

/// A local withdrawal during the hold must leave a frozen remote winner
/// untouched, even when the received candidate changed or left Adj-RIB-In.
#[test]
fn local_vpn_withdrawal_keeps_frozen_remote_winner() {
    let key = v4_key();
    for remote_removed in [false, true] {
        let waiter = peer_v4(Ipv4Addr::new(192, 0, 2, 50));
        let mut manager = deferred_vpn_manager(waiter);
        let target = peer_v4(Ipv4Addr::new(192, 0, 2, 10));
        let mut target_rx = register_peer(&mut manager, target, vec![V4_VPN], true, None);
        drain_initial_eor(&mut target_rx);

        let source_addr = Ipv4Addr::new(192, 0, 2, 1);
        let source = peer_v4(source_addr);
        manager.handle_update(registering_peer_up(source, 0));
        let remote = received_vpn(&key, source_addr, 200);
        manager.handle_update(RibUpdate::VpnRoutesReceived {
            session_id: 0,
            peer: source,
            announced: vec![remote.clone()],
            withdrawn: vec![],
        });
        drain_route_chunks(&mut manager);
        assert_eq!(manager.loc_rib.get_vpn(&key).unwrap().peer, source);
        let _ = take_updates(&mut target_rx);

        inject_vpn(&mut manager, own_v4()).unwrap();
        drain_route_chunks(&mut manager);
        assert_eq!(
            manager.loc_rib.get_vpn(&key).unwrap().peer,
            source,
            "the remote route outranks the local one"
        );
        assert!(take_updates(&mut target_rx).is_empty());

        super::arm_selection_waiter(&mut manager, waiter, &[V4_VPN]);
        assert!(manager.selection_deferred(V4_VPN));

        if remote_removed {
            manager.handle_update(RibUpdate::VpnRoutesReceived {
                session_id: 0,
                peer: source,
                announced: vec![],
                withdrawn: vec![VpnRibRouteKey {
                    nlri_key: key,
                    path_id: 0,
                }],
            });
        } else {
            let mut replacement = received_vpn(&key, source_addr, 250);
            replacement.next_hop = IpAddr::V4(Ipv4Addr::new(10, 99, 0, 1));
            manager.handle_update(RibUpdate::VpnRoutesReceived {
                session_id: 0,
                peer: source,
                announced: vec![replacement],
                withdrawn: vec![],
            });
        }
        drain_route_chunks(&mut manager);

        withdraw_vpn(&mut manager, key).unwrap();
        drain_route_chunks(&mut manager);
        let frozen = manager
            .loc_rib
            .get_vpn(&key)
            .expect("frozen remote winner stays selected");
        assert_eq!(frozen.peer, source, "remote_removed={remote_removed}");
        assert_eq!(
            frozen.next_hop,
            IpAddr::V4(source_addr),
            "remote_removed={remote_removed}: never reread from Adj-RIB-In"
        );
        let updates = take_updates(&mut target_rx);
        assert!(vpn_announced(&updates).is_empty());
        assert_eq!(vpn_withdrawn(&updates), []);
    }
}

/// Add-Path peers holding a local non-best path withdraw it during the hold
/// while the frozen remote winner stays selected.
#[test]
fn add_path_peer_withdraws_local_vpn_non_best_during_hold() {
    let waiter = peer_v4(Ipv4Addr::new(192, 0, 2, 50));
    let mut manager = deferred_vpn_manager(waiter);
    let target = peer_v4(Ipv4Addr::new(192, 0, 2, 10));
    let mut target_rx = register_peer_with(
        &mut manager,
        target,
        vec![V4_VPN],
        true,
        false,
        None,
        vec![(V4_VPN, 2)],
        None,
    );
    drain_initial_eor(&mut target_rx);

    let key = v4_key();
    let source_addr = Ipv4Addr::new(192, 0, 2, 1);
    let source = peer_v4(source_addr);
    manager.handle_update(registering_peer_up(source, 0));
    manager.handle_update(RibUpdate::VpnRoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![received_vpn(&key, source_addr, 200)],
        withdrawn: vec![],
    });
    drain_route_chunks(&mut manager);
    inject_vpn(&mut manager, own_v4()).unwrap();
    drain_route_chunks(&mut manager);
    let staged = drain_final_vpn(&mut target_rx);
    assert_eq!(staged.len(), 2, "remote best and local non-best");
    assert_eq!(
        staged
            .get(&VpnRibRouteKey {
                nlri_key: key,
                path_id: 1,
            })
            .map(|route| route.peer),
        Some(source)
    );
    assert_eq!(
        staged
            .get(&VpnRibRouteKey {
                nlri_key: key,
                path_id: 2,
            })
            .map(|route| route.peer),
        Some(PeerId::LOCAL)
    );

    super::arm_selection_waiter(&mut manager, waiter, &[V4_VPN]);
    assert!(manager.selection_deferred(V4_VPN));
    withdraw_vpn(&mut manager, key).unwrap();
    drain_route_chunks(&mut manager);

    assert_eq!(
        manager.loc_rib.get_vpn(&key).unwrap().peer,
        source,
        "the frozen remote winner is unchanged"
    );
    let updates = take_updates(&mut target_rx);
    assert!(vpn_announced(&updates).is_empty());
    assert_eq!(
        vpn_withdrawn(&updates),
        vec![VpnRibRouteKey {
            nlri_key: key,
            path_id: 2,
        }],
        "only the local non-best path leaves the wire"
    );
}

/// An ORR peer whose vantage winner is the local non-best path withdraws it
/// during the hold while the frozen remote Loc-RIB winner stays selected.
#[test]
fn orr_peer_withdraws_local_vpn_non_best_during_hold() {
    let waiter = peer_v4(Ipv4Addr::new(192, 0, 2, 50));
    let (_tx, rx) = mpsc::channel(8);
    let mut manager = RibManager::new(
        rx,
        dummy_query_rx(),
        None,
        Some(Ipv4Addr::new(10, 255, 0, 1)),
        BgpMetrics::new(),
    )
    .with_selection_deferral(SelectionDeferralConfig {
        timeout: Duration::from_mins(1),
        waiters: vec![SelectionDeferralWaiterConfig {
            peer: waiter.into(),
            families: vec![V4_VPN],
        }],
    });
    let topology_peer = peer_v4(Ipv4Addr::new(10, 9, 9, 9));
    manager.handle_update(registering_peer_up(topology_peer, 0));
    manager.handle_update(RibUpdate::BgpLsRoutesReceived {
        session_id: 0,
        peer: topology_peer,
        announced: crate::orr::fixtures::square_topology(Ipv4Addr::new(10, 9, 9, 9)),
        withdrawn: vec![],
    });

    let key = v4_key();
    let target_addr = Ipv4Addr::new(192, 0, 2, 10);
    let target = peer_v4(target_addr);
    let mut target_rx = register_peer_with(
        &mut manager,
        target,
        vec![V4_VPN],
        false,
        true,
        Some(vantage_at_node_a()),
        Vec::new(),
        None,
    );
    drain_initial_eor(&mut target_rx);

    // The target's own route is the Loc-RIB best; split horizon keeps it out
    // of the target's ORR candidate set, so the local route is its winner.
    manager.handle_update(RibUpdate::VpnRoutesReceived {
        session_id: 0,
        peer: target,
        announced: vec![received_vpn(&key, target_addr, 200)],
        withdrawn: vec![],
    });
    drain_route_chunks(&mut manager);
    inject_vpn(&mut manager, own_v4()).unwrap();
    drain_route_chunks(&mut manager);
    assert_eq!(manager.loc_rib.get_vpn(&key).unwrap().peer, target);
    let staged = drain_final_vpn(&mut target_rx);
    assert_eq!(
        staged
            .get(&VpnRibRouteKey {
                nlri_key: key,
                path_id: 0,
            })
            .map(|route| route.peer),
        Some(PeerId::LOCAL),
        "the ORR vantage winner is the local non-best path"
    );

    super::arm_selection_waiter(&mut manager, waiter, &[V4_VPN]);
    assert!(manager.selection_deferred(V4_VPN));
    withdraw_vpn(&mut manager, key).unwrap();
    drain_route_chunks(&mut manager);

    assert_eq!(
        manager.loc_rib.get_vpn(&key).unwrap().peer,
        target,
        "the frozen remote winner is unchanged"
    );
    let updates = take_updates(&mut target_rx);
    assert!(vpn_announced(&updates).is_empty());
    assert_eq!(
        vpn_withdrawn(&updates),
        vec![VpnRibRouteKey {
            nlri_key: key,
            path_id: 0,
        }],
        "the ORR peer withdraws its local winner before the hold releases"
    );
}

/// The local path holds a rank above a received one, so its withdrawal
/// renumbers the received path onto the local path's ID. The hold keeps that
/// announcement back, and the peer must still lose the local path.
#[test]
fn add_path_peer_loses_a_local_vpn_path_replaced_during_hold() {
    // The local path as best of two, and as second of three.
    for (prefs, local_id) in [(vec![50], 1), (vec![200, 50], 2)] {
        let waiter = peer_v4(Ipv4Addr::new(192, 0, 2, 50));
        let mut manager = deferred_vpn_manager(waiter);
        let target = peer_v4(Ipv4Addr::new(192, 0, 2, 10));
        let mut target_rx = register_peer_with(
            &mut manager,
            target,
            vec![V4_VPN],
            true,
            false,
            None,
            vec![(V4_VPN, 3)],
            None,
        );
        drain_initial_eor(&mut target_rx);
        let key = v4_key();
        let remotes = u32::try_from(prefs.len()).unwrap();
        for (host, pref) in (1..).zip(prefs) {
            let source = Ipv4Addr::new(192, 0, 2, host);
            manager.handle_update(registering_peer_up(peer_v4(source), 0));
            manager.handle_update(RibUpdate::VpnRoutesReceived {
                session_id: 0,
                peer: peer_v4(source),
                announced: vec![received_vpn(&key, source, pref)],
                withdrawn: vec![],
            });
        }
        drain_route_chunks(&mut manager);
        inject_vpn(&mut manager, own_v4()).unwrap();
        drain_route_chunks(&mut manager);
        let staged = drain_final_vpn(&mut target_rx);
        let path = |path_id| VpnRibRouteKey {
            nlri_key: key,
            path_id,
        };
        assert_eq!(staged[&path(local_id)].peer, PeerId::LOCAL);

        let _waiter_rx = hold_vpn(&mut manager, waiter);
        withdraw_vpn(&mut manager, key).unwrap();
        let updates = settle(&mut manager, &mut target_rx);
        assert!(vpn_announced(&updates).is_empty());
        assert_eq!(
            vpn_withdrawn(&updates),
            vec![path(local_id)],
            "only the local path leaves the wire"
        );

        manager.expire_selection_deferral();
        drop(settle(&mut manager, &mut target_rx));
        let rows = &manager.adj_ribs_out[&target];
        assert_eq!(
            (1..=3)
                .filter(|&id| rows.get_vpn(&path(id)).is_some())
                .collect::<Vec<_>>(),
            (1..=remotes).collect::<Vec<_>>(),
            "the release announces every received path"
        );
    }
}

/// Run resync turns as the daemon does, for a peer that reads.
fn settle(
    manager: &mut RibManager,
    rx: &mut mpsc::Receiver<OutboundRouteUpdate>,
) -> Vec<OutboundRouteUpdate> {
    let mut seen = Vec::new();
    for _ in 0..8 {
        drain_route_chunks(manager);
        seen.extend(take_updates(rx));
        manager.resync_dirty_peers_bounded();
    }
    seen.extend(take_updates(rx));
    seen
}

/// A restarting waiter comes up and the hold of `VPNv4` begins.
fn hold_vpn(manager: &mut RibManager, waiter: PeerId) -> mpsc::Receiver<OutboundRouteUpdate> {
    manager.handle_update(RibUpdate::SetPeerGracefulRestartContext {
        peer: waiter,
        session_id: 7,
        peer_restart_state: false,
        peer_gr_helper: true,
        peer_restart_time: 120,
        peer_gr_families: super::preserved([V4_VPN]),
        peer_enhanced_refresh: false,
        peer_llgr_families: vec![],
        local_llgr_stale_time: 0,
    });
    let (tx, rx) = mpsc::channel(64);
    manager.handle_update(vpn_receiver_up(waiter, 7, tx));
    assert!(manager.selection_deferred(V4_VPN));
    rx
}

fn vpn_receiver_up(
    peer: PeerId,
    session_id: u64,
    tx: mpsc::Sender<OutboundRouteUpdate>,
) -> RibUpdate {
    let mut up = super::registration_with_sender(peer, session_id, tx);
    let RibUpdate::PeerUp {
        sendable_families, ..
    } = &mut up
    else {
        unreachable!()
    };
    *sendable_families = vec![V4_VPN];
    up
}

/// A peer that is too slow for a withdrawal gets it at the release at the
/// latest, for a received route that left before the hold and for a local one
/// that left during it. A hold alone announces nothing.
#[test]
fn slow_vpn_peer_still_gets_its_withdrawal_after_the_hold() {
    for (local, grouped) in [(false, true), (false, false), (true, true), (true, false)] {
        let case = format!("local={local} grouped={grouped}");
        let waiter = peer_v4(Ipv4Addr::new(192, 0, 2, 50));
        let mut manager = deferred_vpn_manager(waiter);
        let source = Ipv4Addr::new(192, 0, 2, 1);
        manager.handle_update(registering_peer_up(peer_v4(source), 0));
        let target = peer_v4(Ipv4Addr::new(192, 0, 2, 10));
        let (tx, mut rx) = mpsc::channel(1);
        let mut up = vpn_receiver_up(target, 0, tx);
        if !grouped
            && let RibUpdate::PeerUp {
                add_path_send_families,
                ..
            } = &mut up
        {
            *add_path_send_families = vec![(V4_VPN, 2)];
        }
        manager.handle_update(up);
        drain_initial_eor(&mut rx);
        assert_eq!(manager.vpn_grouped_member_of(target).is_some(), grouped);

        let send = |manager: &mut RibManager, announced: Vec<VpnRibRoute>, withdrawn| {
            manager.handle_update(RibUpdate::VpnRoutesReceived {
                session_id: 0,
                peer: peer_v4(source),
                announced,
                withdrawn,
            });
            drain_route_chunks(manager);
        };
        let key = v4_key();
        let route = received_vpn(&key, source, 200);
        if local {
            inject_vpn(&mut manager, own_v4()).unwrap();
            drain_route_chunks(&mut manager);
        } else {
            send(&mut manager, vec![route.clone()], vec![]);
        }
        assert_eq!(vpn_announced(&take_updates(&mut rx)).len(), 1, "{case}");
        // Another route fills the channel of the peer.
        let mut other = key;
        other.prefix = VpnPrefix::v4(Ipv4Addr::new(10, 9, 9, 0), 24).unwrap();
        send(
            &mut manager,
            vec![received_vpn(&other, source, 200)],
            vec![],
        );
        let _waiter_rx = if local {
            let rx = hold_vpn(&mut manager, waiter);
            withdraw_vpn(&mut manager, key).unwrap();
            drain_route_chunks(&mut manager);
            rx
        } else {
            send(&mut manager, vec![], vec![route.key()]);
            hold_vpn(&mut manager, waiter)
        };
        assert!(
            manager.dirty_peers.contains(&target) || manager.owes(target, V4_VPN),
            "{case}"
        );
        let queued = take_updates(&mut rx);
        assert!(vpn_withdrawn(&queued).is_empty(), "{case}");

        let mut seen = settle(&mut manager, &mut rx);
        assert!(vpn_announced(&seen).is_empty(), "{case}: held");

        manager.expire_selection_deferral();
        seen.extend(settle(&mut manager, &mut rx));
        let withdrawn: Vec<_> = (vpn_withdrawn(&seen).iter())
            .map(|key| key.nlri_key)
            .collect();
        assert_eq!(withdrawn, vec![key], "{case}");
    }
}

/// A slow peer still has a received route that left before the hold, and
/// during the hold it loses a local path with a received one behind it. Its
/// recovery leaves out the held family and stays open until the release, which
/// compares its whole table. Every route that is gone then leaves it.
#[test]
fn a_slow_vpn_peer_that_loses_a_local_path_during_hold_is_right_after_it() {
    let waiter = peer_v4(Ipv4Addr::new(192, 0, 2, 50));
    let mut manager = deferred_vpn_manager(waiter);
    let source = Ipv4Addr::new(192, 0, 2, 1);
    manager.handle_update(registering_peer_up(peer_v4(source), 0));
    let target = peer_v4(Ipv4Addr::new(192, 0, 2, 10));
    let (tx, mut rx) = mpsc::channel(1);
    let mut up = vpn_receiver_up(target, 0, tx);
    let RibUpdate::PeerUp {
        add_path_send_families,
        ..
    } = &mut up
    else {
        unreachable!()
    };
    *add_path_send_families = vec![(V4_VPN, 2)];
    manager.handle_update(up);
    drain_initial_eor(&mut rx);

    let received = |manager: &mut RibManager, announced: Vec<VpnRibRoute>, withdrawn| {
        manager.handle_update(RibUpdate::VpnRoutesReceived {
            session_id: 0,
            peer: peer_v4(source),
            announced,
            withdrawn,
        });
    };
    let key = v4_key();
    let other = |third| VpnRouteKey {
        prefix: VpnPrefix::v4(Ipv4Addr::new(10, 9, third, 0), 24).unwrap(),
        ..key
    };
    let stale = received_vpn(&other(1), source, 200);
    // The local path is the best of two.
    received(
        &mut manager,
        vec![received_vpn(&key, source, 50), stale.clone()],
        vec![],
    );
    inject_vpn(&mut manager, own_v4()).unwrap();
    drop(settle(&mut manager, &mut rx));
    let rows = &manager.adj_ribs_out[&target];
    let path = |path_id| VpnRibRouteKey {
        nlri_key: key,
        path_id,
    };
    assert_eq!(rows.get_vpn(&path(1)).unwrap().peer, PeerId::LOCAL);
    assert_eq!(rows.get_vpn(&path(2)).unwrap().peer, peer_v4(source));

    // Another route fills the channel. The withdrawal finds no room, and a
    // refresh turns it into a recovery of the whole table.
    received(
        &mut manager,
        vec![received_vpn(&other(2), source, 200)],
        vec![],
    );
    drain_route_chunks(&mut manager);
    received(&mut manager, vec![], vec![stale.key()]);
    drain_route_chunks(&mut manager);
    let (reply, _answer) = tokio::sync::oneshot::channel();
    manager.handle_update(RibUpdate::RefreshPeerOutbound {
        peer: target,
        reply,
        done: None,
    });
    assert!(manager.dirty_peers.contains(&target));
    let _waiter_rx = hold_vpn(&mut manager, waiter);
    // The peer has room again before its recovery runs.
    assert_eq!(vpn_withdrawn(&take_updates(&mut rx)), []);
    assert!(manager.dirty_peers.contains(&target));
    withdraw_vpn(&mut manager, key).unwrap();

    let held = settle(&mut manager, &mut rx);
    assert!(manager.dirty_peers.contains(&target), "not finished yet");
    assert!(vpn_announced(&held).is_empty());
    assert_eq!(
        vpn_withdrawn(&held),
        vec![path(1)],
        "the received paths stay frozen"
    );

    manager.expire_selection_deferral();
    let released = settle(&mut manager, &mut rx);
    assert!(
        vpn_withdrawn(&released)
            .iter()
            .any(|key| key.nlri_key == other(1)),
        "the peer keeps a route that no longer exists"
    );
    let rows = &manager.adj_ribs_out[&target];
    assert_eq!(rows.get_vpn(&path(1)).unwrap().peer, peer_v4(source));
    assert!(rows.get_vpn(&path(2)).is_none());
}

/// An ORR peer with another path to fall back on loses the local one too.
#[test]
fn orr_peer_loses_a_local_vpn_path_replaced_during_hold() {
    let waiter = peer_v4(Ipv4Addr::new(192, 0, 2, 50));
    let (_tx, rx) = mpsc::channel(8);
    let mut manager = RibManager::new(
        rx,
        dummy_query_rx(),
        None,
        Some(Ipv4Addr::new(10, 255, 0, 1)),
        BgpMetrics::new(),
    )
    .with_selection_deferral(SelectionDeferralConfig {
        timeout: Duration::from_mins(1),
        waiters: vec![SelectionDeferralWaiterConfig {
            peer: waiter.into(),
            families: vec![V4_VPN],
        }],
    });
    let topology_peer = peer_v4(Ipv4Addr::new(10, 9, 9, 9));
    manager.handle_update(registering_peer_up(topology_peer, 0));
    manager.handle_update(RibUpdate::BgpLsRoutesReceived {
        session_id: 0,
        peer: topology_peer,
        announced: crate::orr::fixtures::square_topology(Ipv4Addr::new(10, 9, 9, 9)),
        withdrawn: vec![],
    });

    let key = v4_key();
    let target_addr = Ipv4Addr::new(192, 0, 2, 10);
    let target = peer_v4(target_addr);
    let mut target_rx = register_peer_with(
        &mut manager,
        target,
        vec![V4_VPN],
        false,
        true,
        Some(vantage_at_node_a()),
        Vec::new(),
        None,
    );
    drain_initial_eor(&mut target_rx);

    // The target's own route is the Loc-RIB best; split horizon keeps it out
    // of the target's ORR candidate set, so the local route is its winner.
    manager.handle_update(RibUpdate::VpnRoutesReceived {
        session_id: 0,
        peer: target,
        announced: vec![received_vpn(&key, target_addr, 200)],
        withdrawn: vec![],
    });
    drain_route_chunks(&mut manager);
    let other = Ipv4Addr::new(192, 0, 2, 3);
    manager.handle_update(registering_peer_up(peer_v4(other), 0));
    manager.handle_update(RibUpdate::VpnRoutesReceived {
        session_id: 0,
        peer: peer_v4(other),
        announced: vec![received_vpn(&key, other, 50)],
        withdrawn: vec![],
    });
    inject_vpn(&mut manager, own_v4()).unwrap();
    drain_route_chunks(&mut manager);
    assert_eq!(manager.loc_rib.get_vpn(&key).unwrap().peer, target);
    let staged = drain_final_vpn(&mut target_rx);
    assert_eq!(
        staged
            .get(&VpnRibRouteKey {
                nlri_key: key,
                path_id: 0,
            })
            .map(|route| route.peer),
        Some(PeerId::LOCAL),
        "the ORR vantage winner is the local non-best path"
    );

    let _waiter_rx = hold_vpn(&mut manager, waiter);
    withdraw_vpn(&mut manager, key).unwrap();
    let updates = settle(&mut manager, &mut target_rx);
    assert_eq!(
        manager.loc_rib.get_vpn(&key).unwrap().peer,
        target,
        "the frozen remote winner is unchanged"
    );
    assert!(vpn_announced(&updates).is_empty());
    assert_eq!(
        vpn_withdrawn(&updates),
        vec![VpnRibRouteKey {
            nlri_key: key,
            path_id: 0,
        }],
        "the ORR peer withdraws its local winner before the hold releases"
    );
}
