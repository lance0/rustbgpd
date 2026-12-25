//! Kernel rows of a prefix that the L3 plan refuses. In one run the refusal
//! removes them; after a restart the cleanup of old rows must do the same.

use std::collections::BTreeSet;

use super::*;
use rustbgpd_evpn::ip_vrf::RemoteIpPrefixKind;
use rustbgpd_evpn_linux::dataplane::KernelNexthopKind;
use rustbgpd_evpn_linux::in_memory::{
    InMemoryL3Neighbor, InMemoryL3Route, InMemoryL3VxlanFdb, InMemoryL3VxlanFdbTarget,
};

type Rows = (
    BTreeMap<(u32, EvpnIpPrefixValue), InMemoryL3Route>,
    BTreeMap<(u32, IpAddr), InMemoryL3Neighbor>,
    BTreeMap<(u32, MacAddress), InMemoryL3VxlanFdb>,
);

fn rows(handle: &InMemoryHandle) -> Rows {
    (
        handle.l3_routes(),
        handle.l3_neighbors(),
        handle.l3_vxlan_fdb(),
    )
}

fn refused() -> EvpnIpPrefixValue {
    EvpnIpPrefixValue::V4(Ipv4Prefix::new([10, 50, 0, 0].into(), 16))
}

fn appliance_mac() -> MacAddress {
    mac(0x50)
}

fn table(entries: impl IntoIterator<Item = RemoteIpPrefixEntry>) -> RemoteIpPrefixTable {
    let mut table = RemoteIpPrefixTable::new();
    for entry in entries {
        table.insert_resolved(l3_vrf_id(), entry);
    }
    table
}

fn ordinary(prefix: EvpnIpPrefixValue, vtep: &str) -> RemoteIpPrefixEntry {
    RemoteIpPrefixEntry::single(prefix, ipa(vtep), l3_vrf_id().as_u32(), l3_router_mac())
}

fn esi(vtep: &str, router_mac: MacAddress) -> RemoteIpPrefixEntry {
    RemoteIpPrefixEntry {
        router_mac,
        kind: RemoteIpPrefixKind::Esi,
        ..ordinary(refused(), vtep)
    }
}

/// A prefix, and the one that arrives later and makes the plan refuse it.
struct Case {
    name: &'static str,
    prefix: RemoteIpPrefixEntry,
    other: RemoteIpPrefixEntry,
    other_stays: bool,
}

impl Case {
    fn before(&self) -> RemoteIpPrefixTable {
        table([self.prefix.clone()])
    }

    fn both(&self) -> RemoteIpPrefixTable {
        table([self.prefix.clone(), self.other.clone()])
    }

    /// The kernel holds the rows of the other prefix, or nothing.
    fn assert_cleaned(&self, handle: &InMemoryHandle, when: &str) {
        let (routes, neighbors, fdb) = rows(handle);
        let kept = usize::from(self.other_stays);
        assert_eq!(
            routes.keys().map(|key| key.1).collect::<Vec<_>>(),
            vec![self.other.prefix; kept],
            "{} {when}",
            self.name
        );
        assert_eq!(
            neighbors
                .into_iter()
                .map(|((_, hop), row)| (hop, row.router_mac))
                .collect::<Vec<_>>(),
            vec![(self.other.next_hop, l3_router_mac()); kept],
            "{} {when}",
            self.name
        );
        assert_eq!(
            fdb.into_iter()
                .map(|((_, router_mac), row)| (router_mac, row.target))
                .collect::<Vec<_>>(),
            vec![
                (
                    l3_router_mac(),
                    InMemoryL3VxlanFdbTarget::SingleDst {
                        dst: self.other.next_hop.into()
                    }
                );
                kept
            ],
            "{} {when}",
            self.name
        );
        assert!(handle.nexthop_ops().is_empty(), "{} {when}", self.name);
    }
}

fn cases() -> [Case; 4] {
    let ordinary_route = ordinary(l3_prefix(), "10.0.0.2");
    let both_vteps = [ipa("10.0.0.2"), ipa("10.0.0.3")];
    [
        Case {
            name: "ESI prefix that shares the neighbor of the VTEP",
            prefix: esi("10.0.0.2", appliance_mac()),
            other: ordinary_route.clone(),
            other_stays: true,
        },
        Case {
            name: "ESI prefix that shares the Router MAC",
            prefix: esi("10.0.0.3", l3_router_mac()),
            other: ordinary_route.clone(),
            other_stays: true,
        },
        Case {
            name: "ESI prefix with two active VTEPs",
            prefix: RemoteIpPrefixEntry::all_active(
                refused(),
                both_vteps,
                l3_vrf_id().as_u32(),
                appliance_mac(),
            )
            .unwrap(),
            other: ordinary_route,
            other_stays: true,
        },
        Case {
            name: "two ordinary prefixes with one Router MAC",
            prefix: ordinary(refused(), "10.0.0.2"),
            other: ordinary(l3_prefix(), "10.0.0.3"),
            other_stays: false,
        },
    ]
}

fn send(h: &Harness, generation: u64, prefixes: RemoteIpPrefixTable) {
    h.intent_tx
        .send(l3_intent(generation, l3_ip_vrfs(), prefixes))
        .unwrap();
}

/// A new actor on the rows that the previous run wrote for the prefix alone.
async fn restart(case: &Case, deferral: Duration) -> Harness {
    let (first, report) = spawn_l3_ready(case.before()).await;
    assert!(report.failed.is_empty(), "{:?}", report.failed);
    let old = first.crash();
    assert!(old.l3_routes().contains_key(&(L3_TABLE_ID, refused())));
    let h = Harness::spawn(ReconcileActorConfig {
        l3_adoption_reap_deferral: deferral,
        ..ReconcileActorConfig::for_tests()
    });
    h.handle.set_l3vxlan_ifindex(l3_vrf_id(), L3_IFINDEX);
    copy_l3_kernel_state(&old, &h.handle);
    h
}

async fn checks(h: &mut Harness, count: usize) {
    for _ in 0..count {
        next_periodic_report(h).await;
    }
}

#[tokio::test(start_paused = true)]
async fn refusal_in_a_running_daemon_removes_the_rows() {
    for case in cases() {
        let (mut h, _) = spawn_l3_ready(case.before()).await;
        assert!(h.handle.l3_routes().contains_key(&(L3_TABLE_ID, refused())));
        send(&h, 2, case.both());
        wait_for_generation(&mut h, 2).await;
        checks(&mut h, 2).await;
        case.assert_cleaned(&h.handle, "while running");
        h.shutdown().await;
    }
}

#[tokio::test(start_paused = true)]
async fn refusal_after_a_restart_removes_the_old_rows() {
    for case in cases() {
        let mut h = restart(&case, Duration::ZERO).await;
        h.handle.set_ip_vrf_status(l3_vrf_id(), l3_ready_status());
        send(&h, 1, case.both());
        wait_for_generation(&mut h, 1).await;
        checks(&mut h, 2).await;
        case.assert_cleaned(&h.handle, "after a restart");
        // The rows of the other prefix were never away.
        for op in h.handle.l3_op_log() {
            let shared = match op {
                DataplaneOp::RemoveL3Neighbor { next_hop, .. } => next_hop == case.other.next_hop,
                DataplaneOp::RemoveL3VxlanFdb { router_mac, .. } => router_mac == l3_router_mac(),
                _ => false,
            };
            assert!(!(case.other_stays && shared), "{}: {op:?}", case.name);
        }
        h.shutdown().await;
    }
}

/// Both devices exist and belong together, but the L3VXLAN device has another
/// MAC than the configured Router MAC. The cleanup can identify the old rows,
/// while the IP-VRF is not ready.
fn set_wrong_router_mac(h: &Harness) {
    let mut l3vxlan = managed_vxlan_link("l3vxlan101", L3_IFINDEX, vec![], 101);
    l3vxlan.bridge = None;
    l3vxlan.master = Some("vrf101".to_string());
    l3vxlan.mac = Some(mac(0x99));
    h.handle
        .set_vxlans(BTreeMap::from([("l3vxlan101".to_string(), l3vxlan)]));
    h.handle.set_vrfs(BTreeMap::from([(
        "vrf101".to_string(),
        rustbgpd_evpn_linux::snapshot::KernelVrfLinkInfo {
            ifindex: 41,
            name: "vrf101".to_string(),
            altnames: vec![],
            up: true,
            table_id: Some(L3_TABLE_ID),
        },
    )]));
    h.handle.set_ip_vrf_status(
        l3_vrf_id(),
        IpVrfStatus::NotReady {
            reasons: vec![IpVrfNotReady::RouterMacMismatch {
                observed: Some(mac(0x99)),
                configured: l3_local_mac(),
            }],
        },
    );
}

/// Not ready is not a refusal: the old rows stay, also of prefixes that will
/// be refused later.
#[tokio::test(start_paused = true)]
async fn old_rows_stay_while_the_ip_vrf_is_not_ready() {
    for case in cases() {
        for wrong_router_mac in [false, true] {
            let mut h = restart(&case, Duration::ZERO).await;
            if wrong_router_mac {
                set_wrong_router_mac(&h);
            }
            let old = rows(&h.handle);
            send(&h, 1, case.both());
            wait_for_generation(&mut h, 1).await;
            checks(&mut h, 3).await;
            assert_eq!(rows(&h.handle), old, "{} {wrong_router_mac}", case.name);
            h.handle.set_ip_vrf_status(l3_vrf_id(), l3_ready_status());
            checks(&mut h, 3).await;
            case.assert_cleaned(&h.handle, "once the IP-VRF is ready");
            h.shutdown().await;
        }
    }
}

/// The refusal ends before the cleanup is due: the old route is claimed and
/// never removed, neither then nor when the cleanup runs.
#[tokio::test(start_paused = true)]
async fn a_refusal_that_ends_before_the_cleanup_leaves_no_gap() {
    for case in cases() {
        let mut h = restart(&case, Duration::from_secs(150)).await;
        let old = rows(&h.handle).0[&(L3_TABLE_ID, refused())].clone();
        h.handle.set_ip_vrf_status(l3_vrf_id(), l3_ready_status());
        send(&h, 1, case.both());
        wait_for_generation(&mut h, 1).await;
        checks(&mut h, 1).await;
        assert_eq!(h.handle.l3_routes()[&(L3_TABLE_ID, refused())], old);
        send(&h, 2, case.before());
        let report = wait_for_generation(&mut h, 2).await;
        assert!(report.failed.is_empty(), "{:?}", report.failed);
        checks(&mut h, 4).await;

        let (fresh, _) = spawn_l3_ready(case.before()).await;
        assert_eq!(rows(&h.handle), rows(&fresh.handle), "{}", case.name);
        assert!(
            h.handle.l3_op_log().iter().all(|op| !matches!(
                op,
                DataplaneOp::RemoveRemoteIpRoute { prefix, .. }
                    | DataplaneOp::RemoveRemoteIpRouteEcmp { prefix, .. }
                    if *prefix == refused()
            )),
            "{}",
            case.name
        );
        fresh.shutdown().await;
        h.shutdown().await;
    }
}

/// A failed delete is tried again. Until the route is gone, the rows behind
/// it stay.
#[tokio::test(start_paused = true)]
async fn failed_deletes_are_tried_again() {
    let case = &cases()[3];
    let vrf_id = l3_vrf_id();
    let vtep = case.prefix.next_hop;
    let mut h = restart(case, Duration::ZERO).await;
    let old = rows(&h.handle);
    h.handle.set_ip_vrf_status(vrf_id, l3_ready_status());
    for op in [
        DataplaneOp::RemoveRemoteIpRoute {
            vrf_id,
            prefix: refused(),
            table_id: L3_TABLE_ID,
            l3vxlan_ifindex: L3_IFINDEX,
            next_hop: vtep,
        },
        DataplaneOp::RemoveL3Neighbor {
            vrf_id,
            l3vxlan_ifindex: L3_IFINDEX,
            next_hop: vtep,
        },
        DataplaneOp::RemoveL3VxlanFdb {
            vrf_id,
            l3vxlan_ifindex: L3_IFINDEX,
            router_mac: l3_router_mac(),
        },
    ] {
        h.handle.inject_failure_io(Some(op));
    }
    send(&h, 1, case.both());
    wait_for_generation(&mut h, 1).await;
    assert_eq!(rows(&h.handle), old, "the route delete failed");
    checks(&mut h, 1).await;
    let (routes, neighbors, fdb) = rows(&h.handle);
    assert!(routes.is_empty());
    assert_eq!((neighbors, fdb), (old.1, old.2), "their deletes failed");
    checks(&mut h, 1).await;
    case.assert_cleaned(&h.handle, "after the retries");
    h.shutdown().await;
}

/// Earlier versions installed a Type 5 route with an ESI overlay index. This
/// version never plans one, so its old rows go away after a restart. Another
/// route for the prefix replaces the old route without waiting for that
/// cleanup. The end state is that of a host without a previous version.
#[tokio::test(start_paused = true)]
async fn rows_of_an_esi_prefix_from_an_earlier_version_go_away() {
    let both_vteps = [ipa("10.0.0.2"), ipa("10.0.0.3")];
    let all_active = |router_mac| {
        RemoteIpPrefixEntry::all_active(refused(), both_vteps, l3_vrf_id().as_u32(), router_mac)
            .unwrap()
    };
    let gateway = RemoteIpPrefixEntry {
        router_mac: mac(0xaa),
        kind: RemoteIpPrefixKind::Gateway {
            route_via: ipa("192.0.2.10"),
            l2vni: vni(100),
        },
        ..ordinary(refused(), "10.0.0.2")
    };
    let other_vtep = RemoteIpPrefixEntry {
        router_mac: mac(0x04),
        ..ordinary(refused(), "10.0.0.4")
    };
    let kept = ordinary(l3_prefix(), "10.0.0.2");
    for (name, old) in [
        ("one VTEP", esi("10.0.0.2", appliance_mac())),
        ("Router MAC of the VTEP", esi("10.0.0.2", l3_router_mac())),
        ("two VTEPs", all_active(appliance_mac())),
        ("two VTEPs, one Router MAC", all_active(l3_router_mac())),
    ] {
        for new in [
            None,
            Some(ordinary(refused(), "10.0.0.2")),
            Some(other_vtep.clone()),
            Some(gateway.clone()),
        ] {
            let desired = || table([kept.clone()].into_iter().chain(new.clone()));
            let (fresh, _) = spawn_l3_ready(desired()).await;
            assert_eq!(
                fresh.handle.l3_routes().len(),
                1 + usize::from(new.is_some())
            );
            let case = Case {
                name,
                prefix: old.clone(),
                other: kept.clone(),
                other_stays: true,
            };
            let mut h = restart(&case, Duration::from_secs(150)).await;
            h.handle.set_ip_vrf_status(l3_vrf_id(), l3_ready_status());
            send(&h, 1, desired());
            wait_for_generation(&mut h, 1).await;
            checks(&mut h, 1).await;
            if new.is_some() {
                assert_eq!(
                    h.handle.l3_routes(),
                    fresh.handle.l3_routes(),
                    "{name}, before the cleanup: {new:?}"
                );
            }
            checks(&mut h, 6).await;
            assert_eq!(rows(&h.handle), rows(&fresh.handle), "{name}: {new:?}");
            assert!(h.handle.nexthop_ops().is_empty(), "{name}: {new:?}");
            fresh.shutdown().await;
            h.shutdown().await;
        }
    }
}

/// Gateways of the group behind each group row. Every object must exist.
fn group_gateways(handle: &InMemoryHandle) -> BTreeMap<(u32, MacAddress), BTreeSet<IpAddr>> {
    let nexthops = handle.nexthop_ops();
    let mut groups = BTreeMap::new();
    for (key, row) in handle.l3_vxlan_fdb() {
        let InMemoryL3VxlanFdbTarget::Nhg { nh_id } = row.target else {
            continue;
        };
        let KernelNexthopKind::Group { member_ids } = &nexthops[&nh_id].kind else {
            panic!("{nh_id:#x} is not a group");
        };
        let gateways = member_ids.iter().map(|id| match nexthops[id].kind {
            KernelNexthopKind::Member { gateway } => gateway,
            _ => panic!("{id:#x} is not a member"),
        });
        groups.insert(key, gateways.collect());
    }
    groups
}

/// An ordinary route replaces one of two old group rows. The other group
/// shares its VTEPs, or its Router MAC on another L3VNI, and stays whole until
/// the cleanup removes its row.
#[tokio::test(start_paused = true)]
async fn a_replaced_group_leaves_the_other_group_whole() {
    const OTHER_IFINDEX: u32 = L3_IFINDEX + 1;
    let other_vrf_id = IpVrfId::new(102).unwrap();
    let mut vrfs = l3_ip_vrfs();
    vrfs.insert(
        IpVrf::new(
            "vrf102".to_string(),
            other_vrf_id,
            "65000:102".parse().unwrap(),
            vec!["65000:102".parse().unwrap()],
            ipa("10.0.0.1"),
            l3_local_mac(),
            "vrf102".to_string(),
            "l3vxlan102".to_string(),
            L3_TABLE_ID + 1,
        )
        .unwrap(),
    )
    .unwrap();
    let spawn = |deferral| {
        let h = Harness::spawn(ReconcileActorConfig {
            l3_adoption_reap_deferral: deferral,
            ..ReconcileActorConfig::for_tests()
        });
        h.handle.set_ip_vrf_status(l3_vrf_id(), l3_ready_status());
        h.handle.set_l3vxlan_ifindex(l3_vrf_id(), L3_IFINDEX);
        h.handle.set_ip_vrf_status(
            other_vrf_id,
            IpVrfStatus::Ready {
                vrf_ifindex: OTHER_IFINDEX + 100,
                l3vxlan_ifindex: OTHER_IFINDEX,
                table_id: L3_TABLE_ID + 1,
                local_vtep_ip: ipa("10.0.0.1"),
                router_mac: l3_local_mac(),
            },
        );
        h.handle.set_l3vxlan_ifindex(other_vrf_id, OTHER_IFINDEX);
        h
    };
    let group = |vrf_id: IpVrfId, prefix, vteps: [&str; 2], router_mac| {
        let vteps = vteps.map(ipa);
        let entry = RemoteIpPrefixEntry::all_active(prefix, vteps, vrf_id.as_u32(), router_mac);
        (vrf_id, entry.unwrap())
    };
    let publish = |h: &Harness, entries: &[(IpVrfId, RemoteIpPrefixEntry)]| {
        let mut prefixes = RemoteIpPrefixTable::new();
        for (vrf_id, entry) in entries {
            prefixes.insert_resolved(*vrf_id, entry.clone());
        }
        h.intent_tx
            .send(l3_intent(1, vrfs.clone(), prefixes))
            .unwrap();
    };
    let vteps = ["10.0.0.2", "10.0.0.3"];
    let replaced = group(l3_vrf_id(), refused(), vteps, l3_router_mac());
    let ordinary_route = (l3_vrf_id(), ordinary(refused(), "10.0.0.2"));
    for (name, ifindex, other) in [
        (
            "both VTEPs",
            L3_IFINDEX,
            group(l3_vrf_id(), l3_prefix(), vteps, appliance_mac()),
        ),
        (
            "one VTEP",
            L3_IFINDEX,
            group(
                l3_vrf_id(),
                l3_prefix(),
                ["10.0.0.3", "10.0.0.4"],
                appliance_mac(),
            ),
        ),
        (
            "Router MAC on another L3VNI",
            OTHER_IFINDEX,
            group(other_vrf_id, refused(), vteps, l3_router_mac()),
        ),
    ] {
        let whole = BTreeMap::from([(
            (ifindex, other.1.router_mac),
            other.1.route_next_hops().iter().copied().collect(),
        )]);
        let mut first = spawn(Duration::ZERO);
        publish(&first, &[replaced.clone(), other.clone()]);
        wait_for_generation(&mut first, 1).await;
        let old = first.crash();
        assert_eq!(group_gateways(&old).len(), 2, "{name}");
        let mut h = spawn(Duration::from_secs(150));
        copy_l3_kernel_state(&old, &h.handle);
        publish(&h, std::slice::from_ref(&ordinary_route));
        wait_for_generation(&mut h, 1).await;
        checks(&mut h, 1).await;
        assert_eq!(group_gateways(&h.handle), whole, "{name}, before");
        checks(&mut h, 6).await;
        assert!(group_gateways(&h.handle).is_empty(), "{name}, after");
        assert!(h.handle.nexthop_ops().is_empty(), "{name}, after");
        h.shutdown().await;
    }
}
