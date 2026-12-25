//! A prefix whose gateway route is refused runs on a later route.

use super::*;
use rustbgpd_evpn::ip_vrf::{
    ProjectedOverlayIndexRoute, project_ip_prefix_routes_with_overlay_index,
};

const FIRST_GATEWAY: &str = "172.16.0.1";
const SECOND_GATEWAY: &str = "172.16.0.2";
const FALLBACK_VTEP: &str = "10.0.0.4";

fn gateway_mac() -> MacAddress {
    mac(0x50)
}

fn prefix(second: u8) -> EvpnIpPrefixValue {
    EvpnIpPrefixValue::V4(Ipv4Prefix::new([10, second, 0, 0].into(), 16))
}

fn vrfs() -> IpVrfTable {
    let mut vrfs = l3_ip_vrfs();
    vrfs.mark_referenced_by_l2vni("vrf101".to_string(), vni(300));
    vrfs
}

fn ordinary(prefix: EvpnIpPrefixValue, vtep: &str) -> ProjectedIpPrefixRoute {
    ProjectedIpPrefixRoute {
        rd: "65000:101".parse().unwrap(),
        prefix,
        next_hop: ipa(vtep),
        gateway: ipa("0.0.0.0"),
        esi: EthernetSegmentIdentifier::ZERO,
        ethernet_tag: EthernetTagId(0),
        l3vni: 101,
        route_targets: vec!["65000:101".parse().unwrap()],
        router_mac: Some(l3_router_mac()),
    }
}

fn over_gateway(prefix: EvpnIpPrefixValue, gateway: &str) -> ProjectedIpPrefixRoute {
    ProjectedIpPrefixRoute {
        gateway: ipa(gateway),
        router_mac: None,
        ..ordinary(prefix, "10.0.0.9")
    }
}

/// Both gateways have one MAC, behind different VTEPs. So a prefix over the
/// first and a prefix over the second refuse each other.
fn send(h: &Harness, generation: u64, routes: Vec<ProjectedIpPrefixRoute>) {
    let hosts = [(FIRST_GATEWAY, "10.0.0.2"), (SECOND_GATEWAY, "10.0.0.3")];
    let hosts = hosts.map(|(gateway, vtep)| ProjectedOverlayIndexRoute {
        vni: vni(300),
        host_ip: ipa(gateway),
        mac: gateway_mac(),
        next_hop: ipa(vtep),
        mobility_sequence: None,
        sticky: false,
    });
    let table = project_ip_prefix_routes_with_overlay_index(&vrfs(), routes, hosts);
    h.intent_tx
        .send(l3_intent(generation, vrfs(), table))
        .unwrap();
}

#[tokio::test(start_paused = true)]
async fn restart_removes_the_rows_of_a_refused_gateway() {
    let before = vec![
        over_gateway(prefix(50), FIRST_GATEWAY),
        ordinary(prefix(50), FALLBACK_VTEP),
    ];
    let mut h = spawn_l3_harness();
    send(&h, 1, before.clone());
    wait_for_generation(&mut h, 1).await;
    let old = h.crash();
    assert!(
        old.l3_neighbors()
            .contains_key(&(L3_IFINDEX, ipa(FIRST_GATEWAY)))
    );

    let mut h = Harness::spawn(ReconcileActorConfig {
        l3_adoption_reap_deferral: Duration::ZERO,
        ..ReconcileActorConfig::for_tests()
    });
    h.handle.set_ip_vrf_status(l3_vrf_id(), l3_ready_status());
    h.handle.set_l3vxlan_ifindex(l3_vrf_id(), L3_IFINDEX);
    copy_l3_kernel_state(&old, &h.handle);
    let mut after = before;
    after.push(over_gateway(prefix(60), SECOND_GATEWAY));
    send(&h, 1, after);
    wait_for_generation(&mut h, 1).await;
    for _ in 0..2 {
        next_periodic_report(&mut h).await;
    }
    assert_eq!(
        h.handle.l3_routes()[&(L3_TABLE_ID, prefix(50))].next_hop,
        ipa(FALLBACK_VTEP)
    );
    let neighbors: Vec<_> = h.handle.l3_neighbors().into_keys().collect();
    assert_eq!(neighbors, [(L3_IFINDEX, ipa(FALLBACK_VTEP))]);
    let fdb: Vec<_> = h.handle.l3_vxlan_fdb().into_keys().collect();
    assert_eq!(fdb, [(L3_IFINDEX, l3_router_mac())]);
    h.shutdown().await;
}

/// A refused write waits for the periodic check. A change of another prefix
/// must not repeat it, for the best route or for a fallback.
#[tokio::test(start_paused = true)]
async fn change_of_another_prefix_does_not_repeat_a_refused_write() {
    for on_fallback in [false, true] {
        let mut routes = vec![ordinary(prefix(50), FALLBACK_VTEP)];
        if on_fallback {
            routes.insert(0, over_gateway(prefix(50), FIRST_GATEWAY));
            routes.push(over_gateway(prefix(60), SECOND_GATEWAY));
        }
        let mut h = spawn_l3_harness();
        // Only once: another try would install the route.
        h.handle
            .inject_failure_permission_denied(Some(DataplaneOp::AddL3Neighbor {
                vrf_id: l3_vrf_id(),
                l3vxlan_ifindex: L3_IFINDEX,
                next_hop: ipa(FALLBACK_VTEP),
                router_mac: l3_router_mac(),
            }));
        send(&h, 1, routes.clone());
        wait_for_generation(&mut h, 1).await;
        routes.push(over_gateway(prefix(70), SECOND_GATEWAY));
        send(&h, 2, routes);
        wait_for_generation(&mut h, 2).await;
        let route = (L3_TABLE_ID, prefix(50));
        assert!(
            !h.handle.l3_routes().contains_key(&route),
            "on a fallback: {on_fallback}"
        );
        next_periodic_report(&mut h).await;
        assert!(h.handle.l3_routes().contains_key(&route));
        h.shutdown().await;
    }
}

/// Two PEs announce each prefix with the same gateway. The second route is no
/// other choice: both prefixes stay refused, and each counts once.
#[tokio::test(start_paused = true)]
async fn second_announcement_of_a_refused_route_is_no_fallback() {
    for copies in [1, 2] {
        let mut routes = Vec::new();
        for _ in 0..copies {
            routes.push(over_gateway(prefix(50), FIRST_GATEWAY));
            routes.push(over_gateway(prefix(60), SECOND_GATEWAY));
        }
        let mut h = spawn_l3_harness();
        send(&h, 1, routes);
        let report = wait_for_generation(&mut h, 1).await;
        let reason = ("vrf101".to_string(), "router_mac_conflict".to_string());
        assert_eq!(
            (
                h.handle.l3_routes().len(),
                report.ip_vrf_install_drop_counts.get(&reason)
            ),
            (0, Some(&2)),
            "announced {copies} times"
        );
        h.shutdown().await;
    }
}
