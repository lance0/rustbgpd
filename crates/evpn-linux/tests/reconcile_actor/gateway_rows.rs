//! Rows of Type 5 routes with a Gateway Address: takeover of the rows that
//! v0.90.0 and older wrote, and repair of a changed row.

use super::*;
use rustbgpd_evpn::EvpnInstanceId;
use rustbgpd_evpn::ip_vrf::{
    ProjectedOverlayIndexRoute, project_ip_prefix_routes_with_overlay_index,
};
use rustbgpd_evpn_linux::L3FdbDst;

const L2VNI: u32 = 100;

fn vtep() -> IpAddr {
    ipa("10.0.0.2")
}

fn gateway() -> IpAddr {
    ipa("172.16.10.50")
}

fn gateway_mac() -> MacAddress {
    mac(0x50)
}

fn gateway_dst() -> L3FdbDst {
    L3FdbDst {
        vtep: vtep(),
        vni: Some(L2VNI),
    }
}

fn gateway_prefix() -> EvpnIpPrefixValue {
    EvpnIpPrefixValue::V4(Ipv4Prefix::new([10, 50, 0, 0].into(), 24))
}

fn prefixes(with_ordinary: bool) -> RemoteIpPrefixTable {
    let l2vni = EvpnInstanceId::new(L2VNI).unwrap();
    let mut ip_vrfs = l3_ip_vrfs();
    ip_vrfs.mark_referenced_by_l2vni("vrf101".to_string(), l2vni);
    let ordinary = ProjectedIpPrefixRoute {
        rd: "65000:101".parse().unwrap(),
        prefix: l3_prefix(),
        next_hop: vtep(),
        gateway: ipa("0.0.0.0"),
        esi: EthernetSegmentIdentifier::ZERO,
        ethernet_tag: EthernetTagId(0),
        l3vni: 101,
        route_targets: vec!["65000:101".parse().unwrap()],
        router_mac: Some(l3_router_mac()),
    };
    let via_gateway = ProjectedIpPrefixRoute {
        prefix: gateway_prefix(),
        gateway: gateway(),
        router_mac: None,
        ..ordinary.clone()
    };
    project_ip_prefix_routes_with_overlay_index(
        &ip_vrfs,
        with_ordinary
            .then_some(ordinary)
            .into_iter()
            .chain([via_gateway]),
        [ProjectedOverlayIndexRoute {
            vni: l2vni,
            host_ip: gateway(),
            mac: gateway_mac(),
            next_hop: vtep(),
            mobility_sequence: None,
            sticky: false,
        }],
    )
}

/// The kernel holds exactly the rows for `prefixes(with_ordinary)`.
fn assert_rows(handle: &InMemoryHandle, with_ordinary: bool) {
    let mut hops = vec![(gateway_prefix(), gateway())];
    let mut neighbors = vec![(gateway(), gateway_mac())];
    let mut fdb = vec![(gateway_mac(), gateway_dst())];
    if with_ordinary {
        hops.push((l3_prefix(), vtep()));
        neighbors.push((vtep(), l3_router_mac()));
        fdb.push((l3_router_mac(), vtep().into()));
    }
    assert_eq!(
        handle
            .l3_routes()
            .into_iter()
            .map(|((_, prefix), row)| (prefix, row.next_hop))
            .collect::<BTreeMap<_, _>>(),
        hops.into_iter().collect()
    );
    assert_eq!(
        handle
            .l3_neighbors()
            .into_iter()
            .map(|((_, hop), row)| (hop, row.router_mac))
            .collect::<BTreeMap<_, _>>(),
        neighbors.into_iter().collect()
    );
    assert_eq!(
        handle
            .l3_vxlan_fdb()
            .into_iter()
            .map(|((_, router_mac), row)| (router_mac, row.target))
            .collect::<BTreeMap<_, _>>(),
        fdb.into_iter()
            .map(|(router_mac, dst)| (
                router_mac,
                rustbgpd_evpn_linux::in_memory::InMemoryL3VxlanFdbTarget::SingleDst { dst }
            ))
            .collect()
    );
}

/// v0.90.0 used the VTEP as next hop of both prefixes, with the gateway MAC
/// in its neighbor row, and no VNI in the FDB row.
#[tokio::test(start_paused = true)]
async fn rows_of_older_versions_are_replaced_at_startup() {
    for with_ordinary in [true, false] {
        let mut h = Harness::spawn(ReconcileActorConfig {
            l3_adoption_reap_deferral: Duration::ZERO,
            ..ReconcileActorConfig::for_tests()
        });
        h.handle.set_ip_vrf_status(l3_vrf_id(), l3_ready_status());
        h.handle.set_l3vxlan_ifindex(l3_vrf_id(), L3_IFINDEX);
        let handle = h.handle.clone();
        for prefix in [gateway_prefix()]
            .into_iter()
            .chain(with_ordinary.then(l3_prefix))
        {
            handle.pre_load_l3_route(L3_TABLE_ID, prefix, L3_IFINDEX, vtep(), true);
        }
        handle.pre_load_l3_neighbor(L3_IFINDEX, vtep(), gateway_mac(), true);
        handle.pre_load_l3_vxlan_fdb(L3_IFINDEX, gateway_mac(), vtep(), true);
        if with_ordinary {
            handle.pre_load_l3_vxlan_fdb(L3_IFINDEX, l3_router_mac(), vtep(), true);
        }

        h.intent_tx
            .send(l3_intent(1, l3_ip_vrfs(), prefixes(with_ordinary)))
            .unwrap();
        let report = wait_for_generation(&mut h, 1).await;
        assert!(report.failed.is_empty(), "{:?}", report.failed);
        next_periodic_report(&mut h).await;
        assert_rows(&h.handle, with_ordinary);
        h.shutdown().await;
    }
}

/// A row that lost its VNI, or has another one, is written again.
#[tokio::test(start_paused = true)]
async fn a_changed_vni_is_repaired() {
    let (mut h, _) = spawn_l3_ready(prefixes(true)).await;
    assert_rows(&h.handle, true);
    let healthy = next_periodic_report(&mut h).await;
    assert_eq!(healthy.fdb_nhg_drift_counters.l3_fdb_repaired, 0);
    for vni in [None, Some(L2VNI + 1)] {
        let dst = L3FdbDst { vtep: vtep(), vni };
        h.handle
            .pre_load_l3_vxlan_fdb(L3_IFINDEX, gateway_mac(), dst, true);
        let repaired = next_periodic_report(&mut h).await;
        assert_eq!(repaired.fdb_nhg_drift_counters.l3_fdb_repaired, 1);
        assert_rows(&h.handle, true);
    }
    h.shutdown().await;
}

/// A refused neighbor write for the gateway counts until the next regular
/// check tries it again. A new intent does not forget it.
#[tokio::test(start_paused = true)]
async fn a_refused_gateway_neighbor_stays_counted() {
    let mut h = Harness::spawn(ReconcileActorConfig::for_tests());
    h.handle.set_ip_vrf_status(l3_vrf_id(), l3_ready_status());
    h.handle.set_l3vxlan_ifindex(l3_vrf_id(), L3_IFINDEX);
    h.handle
        .inject_failure_permission_denied(Some(DataplaneOp::AddL3Neighbor {
            vrf_id: l3_vrf_id(),
            l3vxlan_ifindex: L3_IFINDEX,
            next_hop: gateway(),
            router_mac: gateway_mac(),
        }));
    let scope = Some(vni(l3_vrf_id().as_u32()));
    let refused = BTreeMap::from([((scope, "l3", "permanent"), 1)]);
    for generation in [1, 2] {
        h.intent_tx
            .send(l3_intent(generation, l3_ip_vrfs(), prefixes(true)))
            .unwrap();
        let report = wait_for_generation(&mut h, generation).await;
        assert_eq!(report.current_apply_failures, refused, "{generation}");
        assert!(!h.handle.kernel_has_l3_neighbor(L3_IFINDEX, gateway()));
    }
    next_periodic_report(&mut h).await;
    assert_rows(&h.handle, true);
    h.shutdown().await;
}
