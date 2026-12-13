//! Host-key receipt and one-path-inference regressions (LAN-3692).
//!
//! The receipt carries admitted `/32` and `/128` unicast keys beside the
//! path and prefix counts. A clean grouped capture refusal at selection-hold
//! activation must still seed exact host counts from the pre-capture
//! projected view, and the RTBH withdrawal planner must gate its
//! one-path-per-prefix inference on negotiated Add-Path send rather than on
//! incidentally equal counts.

use super::selection_deferral_dirty_rtbh::apply_wire;
use super::*;
use crate::update::OutboundRouteUpdate;

const FAMILY: (Afi, Safi) = (Afi::Ipv4, Safi::Unicast);
const FAMILY_V6: (Afi, Safi) = (Afi::Ipv6, Safi::Unicast);
const SOURCE: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 101);
const OBSERVER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 102);
const WAITER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 103);

fn v4(addr: Ipv4Addr, len: u8) -> Prefix {
    Prefix::V4(Ipv4Prefix::new(addr, len))
}

fn v6(addr: Ipv6Addr, len: u8) -> Prefix {
    Prefix::V6(Ipv6Prefix::new(addr, len))
}

fn received_route(prefix: Prefix) -> Route {
    let mut route = match prefix {
        Prefix::V4(prefix) => make_route(prefix, SOURCE),
        Prefix::V6(prefix) => {
            make_v6_route(prefix, Ipv6Addr::new(0x2001, 0xdb8, 0xff, 0, 0, 0, 0, 1))
        }
    };
    set_peer(&mut route, peer_v4(SOURCE));
    route
}

fn local_route(prefix: Prefix) -> Route {
    let mut route = received_route(prefix);
    set_peer(&mut route, crate::PeerId::LOCAL);
    route.origin_type = crate::route::RouteOrigin::Local;
    route.attributes = AttrSet::new(vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath { segments: vec![] }),
    ]);
    route
}

fn register(
    manager: &mut RibManager,
    address: Ipv4Addr,
    sendable_families: Vec<(Afi, Safi)>,
    add_path_send_limit: Option<u32>,
) -> mpsc::Receiver<OutboundRouteUpdate> {
    let peer = peer_v4(address);
    let session_id = u64::from(address.octets()[3]);
    let (outbound_tx, outbound_rx) = mpsc::channel(64);
    manager.handle_update(RibUpdate::PeerUp {
        supersedes: None,
        peer,
        session_id,
        peer_asn: 65_000,
        peer_router_id: address,
        outbound_tx,
        export_policy: None,
        sendable_families,
        is_ebgp: false,
        route_reflector_client: false,
        orr_vantage: None,
        per_client_best: false,
        interpret_rfc1997: true,
        add_path_send_families: add_path_send_limit
            .map(|limit| vec![(FAMILY, limit)])
            .unwrap_or_default(),
        add_path_send_max: add_path_send_limit.unwrap_or(0),
        negotiated_orf_recv: vec![],
        negotiated_llgr_families: vec![],
    });
    outbound_rx
}

fn receive(manager: &mut RibManager, prefixes: impl IntoIterator<Item = Prefix>) {
    manager.handle_update(RibUpdate::RoutesReceived {
        peer: peer_v4(SOURCE),
        session_id: u64::from(SOURCE.octets()[3]),
        announced: prefixes.into_iter().map(received_route).collect(),
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    });
    drain_route_chunks(manager);
}

fn inject(manager: &mut RibManager, prefix: Prefix) {
    inject_route(manager, local_route(prefix));
}

fn collect(rx: &mut mpsc::Receiver<OutboundRouteUpdate>) -> Vec<OutboundRouteUpdate> {
    std::iter::from_fn(|| rx.try_recv().ok())
        .map(delivered)
        .collect()
}

/// Apply this writer's queued updates to its actual wire map, returning the
/// updates for marker assertions.
fn apply(
    rx: &mut mpsc::Receiver<OutboundRouteUpdate>,
    wire: &mut std::collections::HashSet<(Prefix, u32)>,
) -> Vec<OutboundRouteUpdate> {
    let updates = collect(rx);
    for update in &updates {
        for key in update.unicast_withdrawals() {
            assert!(wire.remove(key), "no unknown withdrawal");
        }
        for route in update.announce.iter() {
            wire.insert((route.prefix, route.path_id));
        }
    }
    updates
}

fn connect_waiter(manager: &mut RibManager) {
    let peer = peer_v4(WAITER);
    let session_id = u64::from(WAITER.octets()[3]);
    manager.handle_update(RibUpdate::SetPeerGracefulRestartContext {
        peer,
        session_id,
        peer_restart_state: false,
        peer_gr_helper: true,
        peer_restart_time: 120,
        peer_gr_families: vec![FAMILY, FAMILY_V6],
        peer_enhanced_refresh: true,
        peer_llgr_families: vec![],
        local_llgr_stale_time: 0,
    });
    // A blocking waiter with no sendable families: the hold arms, but this
    // peer is not an admitted-projection capture candidate.
    let (outbound_tx, _outbound_rx) = mpsc::channel(8);
    manager.handle_update(RibUpdate::PeerUp {
        supersedes: None,
        peer,
        session_id,
        peer_asn: 65_000,
        peer_router_id: WAITER,
        outbound_tx,
        export_policy: None,
        sendable_families: vec![],
        is_ebgp: false,
        route_reflector_client: false,
        orr_vantage: None,
        per_client_best: false,
        interpret_rfc1997: true,
        add_path_send_families: vec![],
        add_path_send_max: 0,
        negotiated_orf_recv: vec![],
        negotiated_llgr_families: vec![],
    });
}

fn seed_dual_stack_old(manager: &mut RibManager) -> ([Prefix; 4], [Prefix; 2]) {
    let aggregates = [
        v4(Ipv4Addr::new(203, 0, 113, 0), 24),
        v4(Ipv4Addr::new(203, 0, 114, 0), 24),
        v6(Ipv6Addr::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 0), 64),
        v6(Ipv6Addr::new(0x2001, 0xdb8, 2, 0, 0, 0, 0, 0), 64),
    ];
    let hosts = [
        v4(Ipv4Addr::new(198, 51, 100, 1), 32),
        v6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1), 128),
    ];
    receive(manager, aggregates);
    for host in hosts {
        inject(manager, host);
    }
    (aggregates, hosts)
}

fn dual_stack_manager() -> RibManager {
    let (_, rx) = mpsc::channel(16);
    RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new()).with_selection_deferral(
        SelectionDeferralConfig {
            timeout: Duration::from_secs(60),
            waiters: vec![SelectionDeferralWaiterConfig {
                peer: peer_v4(WAITER).into(),
                families: vec![FAMILY, FAMILY_V6],
            }],
        },
    )
}

#[test]
fn capture_refusal_at_hold_activation_projects_exact_host_counts() {
    let mut manager = dual_stack_manager();
    let _source = register(&mut manager, SOURCE, vec![], None);
    let observer = peer_v4(OBSERVER);
    let mut observer_rx = register(&mut manager, OBSERVER, vec![FAMILY, FAMILY_V6], None);
    assert!(manager.grouped_member_of(observer).is_some());
    let mut wire = std::collections::HashSet::new();
    apply(&mut observer_rx, &mut wire);
    assert!(wire.is_empty(), "registration only sends the initial EoRs");

    let (aggregates, hosts) = seed_dual_stack_old(&mut manager);
    let old_host_v4 = hosts[0];
    apply(&mut observer_rx, &mut wire);
    let initial_keys: std::collections::HashSet<_> = aggregates
        .into_iter()
        .chain(hosts)
        .map(|p| (p, 0))
        .collect();
    assert_eq!(wire, initial_keys);
    assert!(!manager.pending_group_admitted.contains_record(observer));
    assert!(manager.initial_group_admitted_counts(observer).is_none());

    manager
        .pending_group_admitted
        .fail_next_allocation_for_test();
    connect_waiter(&mut manager);
    assert!(manager.selection_deferred(FAMILY));
    assert!(manager.selection_deferred(FAMILY_V6));
    assert_eq!(
        manager.group_recovery_fallback(observer),
        Some(crate::manager::update_groups::RecoveryFallbackCause::AllocationFailure),
        "the hold-activation capture was the refused allocation"
    );
    assert!(manager.pending_group_admitted.get(&observer).is_none());
    let counts = manager
        .initial_group_admitted_counts(observer)
        .expect("the refusal arm still freezes a receipt");
    assert_eq!(
        counts,
        [3, 3, 0, 0, 3, 3, 1, 1],
        "two received aggregates and one local host per family, host keys counted once"
    );
    let rib = &manager.adj_ribs_out[&observer];
    assert_eq!(rib.local_unicast_host_key_count(Afi::Ipv4), 1);
    assert_eq!(rib.local_unicast_host_key_count(Afi::Ipv6), 1);
    assert!(rib.local_export_source(&old_host_v4, 0).is_some());
    let activation = apply(&mut observer_rx, &mut wire);
    assert!(
        activation
            .iter()
            .all(|update| update.announce.is_empty()
                && update.unicast_withdrawals().next().is_none()),
        "refusing the capture itself sends nothing"
    );

    // Drive the dirty member's retry; incremental sends leave it to the tick.
    let new_host_v4 = v4(Ipv4Addr::new(198, 51, 100, 2), 32);
    let new_host_v6 = v6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2), 128);
    inject(&mut manager, new_host_v4);
    inject(&mut manager, new_host_v6);
    manager.distribute_scoped_resync([observer], std::collections::HashMap::new(), false);
    let updates = apply(&mut observer_rx, &mut wire);
    for update in &updates {
        assert!(
            update.end_of_rib.is_empty() && update.refresh_markers.is_empty(),
            "a proofless admission must not emit a marker or release the hold"
        );
        assert!(
            update.unicast_withdrawals().next().is_none(),
            "nothing the writer already held is withdrawn"
        );
    }
    let expected = initial_keys
        .into_iter()
        .chain([(new_host_v4, 0), (new_host_v6, 0)])
        .collect();
    assert_eq!(wire, expected, "both hosts must be admitted before release");
    assert!(manager.selection_deferred(FAMILY));
    assert!(manager.selection_deferred(FAMILY_V6));
    let counts = manager
        .initial_group_admitted_counts(observer)
        .expect("the receipt advances with the admitted keys");
    assert_eq!(
        counts,
        [4, 4, 0, 0, 4, 4, 2, 2],
        "each new host adds one path and one host key in its family"
    );
    let rib = &manager.adj_ribs_out[&observer];
    assert!(rib.local_export_source(&new_host_v4, 0).is_some());
    assert!(rib.local_export_source(&new_host_v6, 0).is_some());
    assert_eq!(rib.local_unicast_host_key_count(Afi::Ipv4), 2);
    assert_eq!(rib.local_unicast_host_key_count(Afi::Ipv6), 2);
}

#[test]
fn removal_inference_uses_negotiated_add_path_not_equal_counts() {
    // Counts are equal whether or not Add-Path is negotiated. Only the
    // negotiation decides whether the planner may treat a withdrawal as the
    // prefix's last path.
    for (limit, expected_prefix, expect_freed) in
        [(None, 1_usize, true), (Some(1_u32), usize::MAX, false)]
    {
        let (_, rx) = mpsc::channel(16);
        let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
        let peer = peer_v4(OBSERVER);
        let _outbound = register(&mut manager, OBSERVER, vec![FAMILY], limit);
        assert_eq!(
            manager.add_path_send_max_for_family(peer, FAMILY),
            limit.unwrap_or(0),
            "the registration writer installs the negotiated family limit"
        );
        let session_id = manager.outbound_session_ids[&peer];
        let record = manager
            .newest_live_session_mut(peer, session_id)
            .expect("the registration left a live session");
        record.selection_initial_pending = true;
        // One ordinary /24 plus one host /32: two paths, two prefixes, one
        // host key. Withdrawing only the ordinary prefix leaves one path.
        record.selection_initial_admitted = [2, 0, 0, 0, 2, 0, 1, 0];
        record.selection_initial_admitted_valid = true;

        let ordinary = v4(Ipv4Addr::new(203, 0, 113, 0), 24);
        let (counts, freed) =
            manager.removed_rtbh_withdrawal_counts_for_test(peer, &[(ordinary, 0)]);
        let counts = counts.expect("a valid receipt plans its removals");
        assert_eq!(counts[0], 1, "the receipt keeps the remaining path");
        assert_eq!(
            counts[4], expected_prefix,
            "limit {limit:?}: equal counts must not prove one path per prefix"
        );
        assert_eq!(counts[6], 1, "the withdrawn ordinary row is not a host key");
        assert_eq!(
            freed.contains(&ordinary),
            expect_freed,
            "limit {limit:?}: only an unnegotiated family frees the prefix"
        );
    }
}

fn local_blackhole_route(prefix: Prefix) -> Route {
    let mut route = local_route(prefix);
    route.attributes = AttrSet::new(vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath { segments: vec![] }),
        PathAttribute::LocalPref(200),
        PathAttribute::Communities(vec![rustbgpd_wire::COMMUNITY_BLACKHOLE]),
    ]);
    route
}

fn inject_route(manager: &mut RibManager, route: Route) {
    let (reply, mut result) = oneshot::channel();
    manager.handle_update(RibUpdate::InjectRoute { route, reply });
    result.try_recv().unwrap().unwrap();
    drain_route_chunks(manager);
}

/// Asymmetric receiver: every IPv4 key is local, while one received IPv6 host
/// and a local BLACKHOLE select the same IPv6 prefix. The IPv6 candidate has no
/// per-key evidence, so it must stay owed; reading the complete IPv4 receipt in
/// its place (family slot `0`) would announce the unproven body before release.
#[test]
fn asymmetric_host_receipt_keeps_same_prefix_ipv6_candidate_owed() {
    let mut manager = dual_stack_manager();
    let _source = register(&mut manager, SOURCE, vec![], None);
    let observer = peer_v4(OBSERVER);
    let mut observer_rx = register(&mut manager, OBSERVER, vec![FAMILY, FAMILY_V6], None);
    let mut wire = std::collections::HashMap::new();
    let received = v6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 5), 128);
    let local_v4 = v4(Ipv4Addr::new(198, 51, 100, 10), 32);
    receive(&mut manager, [received]);
    inject(&mut manager, local_v4);
    apply_wire(&mut observer_rx, &mut wire);
    assert_eq!(wire.len(), 2);
    assert!(wire.contains_key(&(local_v4, 0)));
    let old = wire[&(received, 0)].attributes.clone();

    manager
        .pending_group_admitted
        .fail_next_allocation_for_test();
    connect_waiter(&mut manager);
    assert!(manager.selection_deferred(FAMILY));
    assert!(manager.selection_deferred(FAMILY_V6));
    assert_eq!(
        manager.group_recovery_fallback(observer),
        Some(crate::manager::update_groups::RecoveryFallbackCause::AllocationFailure),
        "the hold-activation capture was the refused allocation"
    );
    assert!(!manager.pending_group_admitted.contains_record(observer));
    let frozen = manager
        .initial_group_admitted_counts(observer)
        .expect("the refusal arm still freezes a receipt");
    assert_eq!(
        frozen,
        [1, 1, 0, 0, 1, 1, 1, 1],
        "one path, prefix and host key per family"
    );
    apply_wire(&mut observer_rx, &mut wire);

    // The local BLACKHOLE selects the received host's prefix. Its family has a
    // received key, so the receipt cannot prove it absent; only the IPv4
    // family is complete, and it says nothing about IPv6.
    inject_route(&mut manager, local_blackhole_route(received));
    let mut updates = apply_wire(&mut observer_rx, &mut wire);
    manager.distribute_scoped_resync([observer], std::collections::HashMap::new(), false);
    updates.extend(apply_wire(&mut observer_rx, &mut wire));
    assert!(
        updates
            .iter()
            .flat_map(|update| update.announce.iter())
            .all(|route| route.prefix != received),
        "an unproven IPv6 candidate must not be announced during the hold"
    );
    assert!(
        updates
            .iter()
            .flat_map(OutboundRouteUpdate::unicast_withdrawals)
            .all(|(prefix, _)| *prefix != received),
        "the received row stays on the wire"
    );
    assert_eq!(wire.len(), 2);
    assert!(wire.contains_key(&(local_v4, 0)));
    assert_eq!(wire[&(received, 0)].attributes, old);
    assert_eq!(
        manager.initial_group_admitted_counts(observer),
        Some(frozen),
        "the refused batch advances no receipt"
    );
    assert_eq!(manager.actual_unicast_advertised_count(observer), 2);
    assert!(manager.group_recovery_fallback(observer).is_some());
    assert_eq!(
        manager.refusal_unicast_key_admitted(observer, received, 0),
        None,
        "the IPv6 candidate is owed: the IPv4 receipt proves nothing for it"
    );

    for family in [FAMILY, FAMILY_V6] {
        manager.handle_update(RibUpdate::EndOfRib {
            peer: peer_v4(WAITER),
            session_id: u64::from(WAITER.octets()[3]),
            afi: family.0,
            safi: family.1,
        });
    }
    // This observer registered before the gate armed, so its initial
    // End-of-RIB already went out; release changes bodies without replaying
    // that marker.
    drain_resync_ticks(&mut manager);
    manager.distribute_resync_request();
    apply_wire(&mut observer_rx, &mut wire);
    assert_eq!(wire.len(), 2);
    assert!(wire.contains_key(&(local_v4, 0)));
    let released = &wire[&(received, 0)];
    assert!(
        released
            .communities()
            .contains(&rustbgpd_wire::COMMUNITY_BLACKHOLE),
        "release replaces the received body with the local blackhole"
    );
    assert_eq!(manager.actual_unicast_advertised_count(observer), 2);
    if let Some(after) = manager.initial_group_admitted_counts(observer) {
        assert_eq!(after, frozen, "a retained release receipt stays exact");
    }
    assert!(manager.group_recovery_fallback(observer).is_none());
    assert!(!manager.pending_group_admitted.contains_record(observer));
    assert!(!manager.dirty_peers.contains(&observer));
    assert!(!manager.selection_deferred(FAMILY));
    assert!(!manager.selection_deferred(FAMILY_V6));
}
