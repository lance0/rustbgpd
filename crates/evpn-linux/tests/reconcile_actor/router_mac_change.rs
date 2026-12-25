//! The Router MAC of a remote VTEP changes while its next hop stays. The
//! kernel routes stay in place, whatever happens to the writes of the FDB
//! and neighbor rows.

use super::*;
use rustbgpd_evpn_linux::in_memory::InMemoryL3VxlanFdbTarget;

fn hop() -> IpAddr {
    ipa("10.0.0.2")
}

fn other_prefix() -> EvpnIpPrefixValue {
    EvpnIpPrefixValue::V4(Ipv4Prefix::new([203, 0, 113, 0].into(), 24))
}

fn prefixes(router_mac: MacAddress) -> RemoteIpPrefixTable {
    let mut table = RemoteIpPrefixTable::new();
    for prefix in [l3_prefix(), other_prefix()] {
        let vni = l3_vrf_id().as_u32();
        table.insert_resolved(
            l3_vrf_id(),
            RemoteIpPrefixEntry::single(prefix, hop(), vni, router_mac),
        );
    }
    table
}

fn write_fdb() -> DataplaneOp {
    DataplaneOp::AddL3VxlanFdb {
        vrf_id: l3_vrf_id(),
        l3vxlan_ifindex: L3_IFINDEX,
        router_mac: mac(8),
        dst: hop().into(),
    }
}

fn write_neighbor() -> DataplaneOp {
    DataplaneOp::AddL3Neighbor {
        vrf_id: l3_vrf_id(),
        l3vxlan_ifindex: L3_IFINDEX,
        next_hop: hop(),
        router_mac: mac(8),
    }
}

/// No route was removed, and the MAC in the neighbor row has an FDB row to
/// the VTEP. Returns that MAC.
fn sent_with(h: &InMemoryHandle) -> MacAddress {
    let removed = |op: &DataplaneOp| matches!(op, DataplaneOp::RemoveRemoteIpRoute { .. });
    assert!(!h.l3_op_log().iter().any(removed), "{:?}", h.l3_op_log());
    for prefix in [l3_prefix(), other_prefix()] {
        assert_eq!(h.l3_routes()[&(L3_TABLE_ID, prefix)].next_hop, hop());
    }
    let router_mac = h.l3_neighbors()[&(L3_IFINDEX, hop())].router_mac;
    assert_eq!(
        h.l3_vxlan_fdb()[&(L3_IFINDEX, router_mac)].target,
        InMemoryL3VxlanFdbTarget::SingleDst { dst: hop().into() }
    );
    router_mac
}

/// Sends the new Router MAC. Returns how many routes the report counts as
/// installed, and how many of them as still using the old MAC.
async fn change_mac(h: &mut Harness) -> (u32, u64) {
    h.intent_tx
        .send(l3_intent(2, l3_ip_vrfs(), prefixes(mac(8))))
        .unwrap();
    counts(&wait_for_generation(h, 2).await)
}

fn counts(report: &rustbgpd_evpn::DataplaneReport) -> (u32, u64) {
    let key = ("vrf101".to_string(), "router_mac_not_updated".to_string());
    let old = report.ip_vrf_install_drop_counts.get(&key);
    let installed = report.ip_vrf_installed_routes[&l3_vrf_id()];
    (installed, old.copied().unwrap_or(0))
}

/// The new MAC is in use, the old FDB row is gone, and a withdrawal still
/// removes every row.
async fn finish(mut h: Harness, generation: u64) {
    assert_eq!(sent_with(&h.handle), mac(8));
    assert_eq!(h.handle.l3_vxlan_fdb().len(), 1);
    let vrfs = l3_ip_vrfs();
    publish_l3(&mut h, generation, &vrfs, RemoteIpPrefixTable::new()).await;
    assert!(h.handle.l3_routes().is_empty());
    assert!(h.handle.l3_neighbors().is_empty());
    assert!(h.handle.l3_vxlan_fdb().is_empty());
    h.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn routes_stay_and_the_fdb_row_comes_first() {
    let (mut h, _) = spawn_l3_ready(prefixes(l3_router_mac())).await;
    let before = h.handle.l3_op_log().len();
    assert_eq!(change_mac(&mut h).await, (2, 0));
    assert_eq!(
        h.handle.l3_op_log()[before..],
        [
            write_fdb(),
            write_neighbor(),
            DataplaneOp::RemoveL3VxlanFdb {
                vrf_id: l3_vrf_id(),
                l3vxlan_ifindex: L3_IFINDEX,
                router_mac: l3_router_mac(),
            },
        ]
    );
    finish(h, 3).await;
}

/// The old rows stay in use until both new ones are written.
#[tokio::test(start_paused = true)]
async fn a_failed_row_keeps_the_old_rows_until_a_later_pass() {
    type Fail = fn(&InMemoryHandle, DataplaneOp);
    let failures: [(&str, Fail); 4] = [
        ("transient", |h, op| h.inject_failure_io(Some(op))),
        ("refused", |h, op| {
            h.inject_failure_permission_denied(Some(op));
        }),
        ("no reply, written", |h, op| h.inject_lost_reply(op, true)),
        ("no reply, not written", |h, op| {
            h.inject_lost_reply(op, false);
        }),
    ];
    for op in [write_fdb(), write_neighbor()] {
        for (name, fail) in failures {
            let (mut h, _) = spawn_l3_ready(prefixes(l3_router_mac())).await;
            fail(&h.handle, op.clone());
            assert_eq!(change_mac(&mut h).await, (2, 2), "{name}: {op:?}");
            let new = name == "no reply, written" && op == write_neighbor();
            let expected = if new { mac(8) } else { l3_router_mac() };
            assert_eq!(sent_with(&h.handle), expected, "{name}: {op:?}");
            next_periodic_report(&mut h).await;
            let report = next_periodic_report(&mut h).await;
            assert_eq!(counts(&report), (2, 0), "{name}: {op:?}");
            finish(h, 3).await;
        }
    }
}

/// Another program holds the FDB key of the new MAC. Its row stays, and the
/// old rows stay in use until it is gone.
#[tokio::test(start_paused = true)]
async fn a_foreign_fdb_row_keeps_the_old_rows() {
    let (mut h, _) = spawn_l3_ready(prefixes(l3_router_mac())).await;
    h.handle
        .pre_load_l3_vxlan_fdb(L3_IFINDEX, mac(8), ipa("10.9.9.9"), false);
    let mut report = change_mac(&mut h).await;
    for _ in 0..2 {
        assert_eq!(report, (2, 2));
        assert_eq!(sent_with(&h.handle), l3_router_mac());
        assert!(!h.handle.l3_vxlan_fdb()[&(L3_IFINDEX, mac(8))].marked);
        report = counts(&next_periodic_report(&mut h).await);
    }
    let removed = h.handle.force_remove_l3_vxlan_fdb(L3_IFINDEX, mac(8));
    assert!(removed.is_some());
    assert_eq!(counts(&next_periodic_report(&mut h).await), (2, 0));
    finish(h, 3).await;
}

/// Another program took over the neighbor entry of the VTEP. It stays, and
/// the routes are reported until it is gone.
#[tokio::test(start_paused = true)]
async fn a_foreign_neighbor_is_reported() {
    let (mut h, _) = spawn_l3_ready(prefixes(l3_router_mac())).await;
    h.handle
        .pre_load_l3_neighbor(L3_IFINDEX, hop(), mac(9), false);
    let mut report = change_mac(&mut h).await;
    for _ in 0..2 {
        assert_eq!(report, (2, 2));
        let neighbor = h.handle.l3_neighbors()[&(L3_IFINDEX, hop())];
        assert_eq!((neighbor.router_mac, neighbor.marked), (mac(9), false));
        report = counts(&next_periodic_report(&mut h).await);
    }
    h.handle.force_remove_l3_neighbor(L3_IFINDEX, hop());
    assert_eq!(counts(&next_periodic_report(&mut h).await), (2, 0));
    finish(h, 3).await;
}

/// The same with the old MAC in its row: the routes still work, so the old FDB
/// row stays too.
#[tokio::test(start_paused = true)]
async fn a_foreign_neighbor_with_the_old_mac_keeps_its_fdb_row() {
    let (mut h, _) = spawn_l3_ready(prefixes(l3_router_mac())).await;
    h.handle
        .pre_load_l3_neighbor(L3_IFINDEX, hop(), l3_router_mac(), false);
    let mut report = change_mac(&mut h).await;
    for _ in 0..2 {
        assert_eq!(report, (2, 2));
        assert_eq!(sent_with(&h.handle), l3_router_mac());
        assert!(!h.handle.l3_neighbors()[&(L3_IFINDEX, hop())].marked);
        report = counts(&next_periodic_report(&mut h).await);
    }
    h.handle.force_remove_l3_neighbor(L3_IFINDEX, hop());
    assert_eq!(counts(&next_periodic_report(&mut h).await), (2, 0));
    finish(h, 3).await;
}

/// Another program took over the key of one route. Its route stays, and the
/// other prefix changes its MAC.
#[tokio::test(start_paused = true)]
async fn a_foreign_route_is_not_replaced() {
    let (mut h, _) = spawn_l3_ready(prefixes(l3_router_mac())).await;
    let foreign = ipa("10.9.9.9");
    h.handle
        .pre_load_l3_route(L3_TABLE_ID, l3_prefix(), L3_IFINDEX, foreign, false);
    for generation in 2..4 {
        publish_l3(&mut h, generation, &l3_ip_vrfs(), prefixes(mac(8))).await;
        let routes = h.handle.l3_routes();
        assert_eq!(routes[&(L3_TABLE_ID, l3_prefix())].next_hop, foreign);
        assert!(!routes[&(L3_TABLE_ID, l3_prefix())].marked);
        assert_eq!(routes[&(L3_TABLE_ID, other_prefix())].next_hop, hop());
        let neighbor = h.handle.l3_neighbors()[&(L3_IFINDEX, hop())];
        assert_eq!(neighbor.router_mac, mac(8));
    }
    h.shutdown().await;
}

/// Another program holds the FDB rows of the new MACs, and another prefix comes
/// and goes, as in a busy table. The log warns once for each MAC, and again
/// after no route was affected. Without routes from before, they wait.
#[tokio::test(start_paused = true)]
async fn a_busy_table_does_not_repeat_the_warning() {
    for (start, message) in [
        (
            prefixes(l3_router_mac()),
            "routes still use the old Router MAC",
        ),
        (
            RemoteIpPrefixTable::new(),
            "routes wait for a missing or failed",
        ),
    ] {
        let (log, _guards) = capture_logs("routes");
        let logged = |wanted: tracing::Level| {
            let lines = log.lines.lock().unwrap();
            let same = |(level, line): &&(_, String)| *level == wanted && line.contains(message);
            lines.iter().filter(same).count()
        };
        let (mut h, _) = spawn_l3_ready(start.clone()).await;
        for new in [mac(8), mac(9)] {
            h.handle
                .pre_load_l3_vxlan_fdb(L3_IFINDEX, new, ipa("10.9.9.9"), false);
        }
        let mut generation = 1;
        for (warnings, new) in [(1, mac(8)), (2, mac(9)), (3, mac(8))] {
            for busy in 0..20 {
                let mut table = prefixes(new);
                if busy % 2 == 1 {
                    let other = EvpnIpPrefixValue::V4(Ipv4Prefix::new([10, 7, 0, 0].into(), 16));
                    let vni = l3_vrf_id().as_u32();
                    let entry = RemoteIpPrefixEntry::single(other, ipa("10.0.0.3"), vni, mac(7));
                    table.insert_resolved(l3_vrf_id(), entry);
                }
                generation += 1;
                publish_l3(&mut h, generation, &l3_ip_vrfs(), table).await;
                assert_eq!(logged(tracing::Level::WARN), warnings, "{message} {busy}");
            }
            if warnings == 2 {
                generation += 1;
                publish_l3(&mut h, generation, &l3_ip_vrfs(), start.clone()).await;
            }
        }
        assert!(logged(tracing::Level::DEBUG) >= 57);
        h.shutdown().await;
    }
}
