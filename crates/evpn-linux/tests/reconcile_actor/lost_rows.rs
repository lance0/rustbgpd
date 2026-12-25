//! The kernel loses routes and neighbors of ours, for example when the
//! L3VXLAN device goes down. The actor must install them again.

use super::*;
use rustbgpd_evpn_linux::L3RowKey;
use rustbgpd_evpn_linux::in_memory::InMemoryL3RouteTargets;

fn spawn_l3() -> Harness {
    let h = Harness::spawn(ReconcileActorConfig::for_tests());
    h.handle.set_ip_vrf_status(l3_vrf_id(), l3_ready_status());
    h.handle.set_l3vxlan_ifindex(l3_vrf_id(), L3_IFINDEX);
    h
}

fn hop() -> IpAddr {
    ipa("10.0.0.2")
}

pub(super) fn v6_prefix() -> EvpnIpPrefixValue {
    EvpnIpPrefixValue::V6(rustbgpd_evpn::Ipv6Prefix::new(
        "2001:db8:100::".parse().unwrap(),
        64,
    ))
}

/// The first next hop for `prefix`.
fn hop_of(prefix: EvpnIpPrefixValue) -> IpAddr {
    match prefix {
        EvpnIpPrefixValue::V4(_) => hop(),
        EvpnIpPrefixValue::V6(_) => ipa("fd00::2"),
    }
}

/// `prefix` behind one or two next hops.
pub(super) fn routes_to(prefix: EvpnIpPrefixValue, all_active: bool) -> RemoteIpPrefixTable {
    let entry = if all_active {
        let second = if prefix == v6_prefix() {
            "fd00::3"
        } else {
            "10.0.0.3"
        };
        let paths = vec![hop_of(prefix), ipa(second)];
        RemoteIpPrefixEntry::all_active(prefix, paths, 101, l3_router_mac()).unwrap()
    } else {
        RemoteIpPrefixEntry::single(prefix, hop_of(prefix), 101, l3_router_mac())
    };
    let mut table = RemoteIpPrefixTable::new();
    table.insert_resolved(l3_vrf_id(), entry);
    table
}

/// `count` prefixes, each behind its own next hop.
fn routes_with_own_hops(count: u16) -> RemoteIpPrefixTable {
    let mut table = RemoteIpPrefixTable::new();
    for n in 1..=count {
        let [high, low] = n.to_be_bytes();
        let prefix = Ipv4Prefix::new([203, high, low, 0].into(), 24);
        let entry = RemoteIpPrefixEntry::single(
            EvpnIpPrefixValue::V4(prefix),
            IpAddr::from([10, 1, high, low]),
            101,
            MacAddress::new([2, 0, 0, 0, high, low]),
        );
        table.insert_resolved(l3_vrf_id(), entry);
    }
    table
}

fn neighbor_writes(h: &Harness) -> Vec<DataplaneOp> {
    let mut writes = h.handle.l3_op_log();
    writes.retain(|op| matches!(op, DataplaneOp::AddL3Neighbor { .. }));
    writes
}

/// Take the reports for this long.
async fn drain_for(h: &mut Harness, secs: u64) {
    let end = tokio::time::Instant::now() + Duration::from_secs(secs);
    while let Ok(Some(_)) = tokio::time::timeout_at(end, h.report_rx.recv()).await {}
}

/// Let the actor read the kernel again, as after a kernel event.
async fn pass(
    h: &mut Harness,
    generation: u64,
    routes: &RemoteIpPrefixTable,
) -> rustbgpd_evpn::DataplaneReport {
    h.intent_tx
        .send(l3_intent(generation, l3_ip_vrfs(), routes.clone()))
        .unwrap();
    wait_for_generation(h, generation).await
}

fn installed(report: &rustbgpd_evpn::DataplaneReport) -> u32 {
    report.ip_vrf_installed_routes[&l3_vrf_id()]
}

/// The next read leaves out every route and neighbor.
fn skip_routes_and_neighbors(h: &Harness) {
    h.handle.edit_next_l3_dump(|dump| {
        dump.routes.clear();
        dump.foreign_routes.clear();
        dump.neighbors.clear();
        dump.foreign_neighbors.clear();
    });
}

#[tokio::test(start_paused = true)]
async fn lost_routes_and_neighbors_come_back() {
    for prefix in [l3_prefix(), v6_prefix()] {
        let mut vrf = l3_ip_vrfs().get("vrf101").unwrap().clone();
        if prefix == v6_prefix() {
            vrf.local_vtep_ip = ipa("fd00::1");
        }
        let mut vrfs = IpVrfTable::new();
        vrfs.insert(vrf).unwrap();
        for all_active in [false, true] {
            for loss in ["all", "route", "neighbor"] {
                let case = format!("{prefix:?} all_active={all_active} loss={loss}");
                let mut h = spawn_l3();
                let routes = routes_to(prefix, all_active);
                publish_l3(&mut h, 1, &vrfs, routes.clone()).await;
                let before = (h.handle.l3_routes(), h.handle.l3_neighbors());
                assert_eq!(before.0.len(), 1, "{case}");
                match loss {
                    "all" => h.handle.flush_l3_routes_and_neighbors(),
                    "route" => h.handle.force_remove_l3_route(L3_TABLE_ID, prefix),
                    _ => h
                        .handle
                        .force_remove_l3_neighbor(L3_IFINDEX, hop_of(prefix)),
                }
                assert_ne!((h.handle.l3_routes(), h.handle.l3_neighbors()), before);
                h.intent_tx
                    .send(l3_intent(2, vrfs.clone(), routes))
                    .unwrap();
                let report = wait_for_generation(&mut h, 2).await;
                assert_eq!(
                    (h.handle.l3_routes(), h.handle.l3_neighbors()),
                    before,
                    "{case}"
                );
                assert_eq!(installed(&report), 1, "{case}");
                assert!(report.failed.is_empty(), "{case}");
                h.shutdown().await;
            }
        }
    }
}

/// While the VRF is down, the report must not call its lost routes installed.
#[tokio::test(start_paused = true)]
async fn lost_routes_do_not_count_until_they_are_back() {
    let mut h = spawn_l3();
    let routes = l3_desired_prefixes(&l3_ip_vrfs());
    assert_eq!(installed(&pass(&mut h, 1, &routes).await), 1);

    h.handle.flush_l3_routes_and_neighbors();
    let down = IpVrfStatus::NotReady {
        reasons: vec![IpVrfNotReady::L3VxlanMissing],
    };
    h.handle.set_ip_vrf_status(l3_vrf_id(), down);
    h.handle.clear_l3vxlan_ifindex(l3_vrf_id());
    assert_eq!(installed(&pass(&mut h, 2, &routes).await), 0);

    h.handle.set_ip_vrf_status(l3_vrf_id(), l3_ready_status());
    h.handle.set_l3vxlan_ifindex(l3_vrf_id(), L3_IFINDEX);
    assert_eq!(installed(&pass(&mut h, 3, &routes).await), 1);
    assert_eq!(l3_kernel_rows(&h.handle), (true, true, true));
    h.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn a_failed_repair_is_retried() {
    let mut h = spawn_l3();
    let routes = l3_desired_prefixes(&l3_ip_vrfs());
    pass(&mut h, 1, &routes).await;
    h.handle.flush_l3_routes_and_neighbors();
    // The neighbor, then the route.
    let log = h.handle.l3_op_log();
    for op in log {
        if !matches!(op, DataplaneOp::AddL3VxlanFdb { .. }) {
            h.handle.inject_failure_io(Some(op));
        }
    }
    assert_eq!(installed(&pass(&mut h, 2, &routes).await), 0);
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(l3_kernel_rows(&h.handle), (true, true, true));
    assert_eq!(installed(&pass(&mut h, 3, &routes).await), 1);
    h.shutdown().await;
}

/// The kernel refuses the writes for now, for example while IPv6 is off on the
/// device. That must neither give the rows up nor keep the actor busy.
#[tokio::test(start_paused = true)]
async fn a_refused_repair_is_tried_in_each_pass() {
    let (log, _guards) = capture_logs("neighbors");
    for all_active in [false, true] {
        for neighbor in [true, false] {
            let case = format!("all_active={all_active} neighbor={neighbor}");
            log.lines.lock().unwrap().clear();
            let mut h = spawn_l3();
            let routes = routes_to(l3_prefix(), all_active);
            pass(&mut h, 1, &routes).await;
            let before = (h.handle.l3_routes(), h.handle.l3_neighbors());
            let writes = h.handle.l3_op_log();
            let refused: Vec<_> = writes
                .into_iter()
                .filter(|op| match op {
                    DataplaneOp::AddL3Neighbor { .. } => neighbor,
                    DataplaneOp::AddRemoteIpRoute { .. }
                    | DataplaneOp::AddRemoteIpRouteEcmp { .. } => !neighbor,
                    _ => false,
                })
                .collect();
            h.handle.flush_l3_routes_and_neighbors();
            for generation in 2..5 {
                for op in &refused {
                    h.handle.inject_failure_kernel_too_old(Some(op.clone()));
                }
                assert_eq!(installed(&pass(&mut h, generation, &routes).await), 0);
            }
            // No timer. The next pass finds the kernel willing.
            let reads = h.handle.l3_adoption_dump_calls();
            tokio::time::sleep(Duration::from_secs(30)).await;
            assert_eq!(h.handle.l3_adoption_dump_calls(), reads, "{case}");
            assert_eq!(installed(&pass(&mut h, 5, &routes).await), 1, "{case}");
            assert_eq!((h.handle.l3_routes(), h.handle.l3_neighbors()), before);
            // The refusal once, and the repair. Neighbors come back first.
            let lines = log.lines.lock().unwrap().clone();
            let refusals = lines.iter().filter(|line| line.1.contains("error: "));
            assert_eq!((refusals.count(), lines.len()), (1, 2), "{case}: {lines:?}");
            h.shutdown().await;
        }
    }
}

/// The kernel loses the neighbor or FDB row of a route and refuses it back, so
/// the route drops packets. That is a failed write, not a Router MAC change.
#[tokio::test(start_paused = true)]
async fn a_refused_repair_does_not_count_as_an_old_router_mac() {
    let (log, _guards) = capture_logs("failed");
    for neighbor in [true, false] {
        log.lines.lock().unwrap().clear();
        let mut h = spawn_l3();
        let routes = l3_desired_prefixes(&l3_ip_vrfs());
        pass(&mut h, 1, &routes).await;
        let writes = h.handle.l3_op_log().into_iter();
        let mut lost = writes.filter(|op| match op {
            DataplaneOp::AddL3Neighbor { .. } => neighbor,
            DataplaneOp::AddL3VxlanFdb { .. } => !neighbor,
            _ => false,
        });
        h.handle
            .inject_failure_permission_denied(Some(lost.next().unwrap()));
        if neighbor {
            let (ifindex, next_hop) = *h.handle.l3_neighbors().keys().next().unwrap();
            h.handle.force_remove_l3_neighbor(ifindex, next_hop);
        } else {
            let (ifindex, mac) = *h.handle.l3_vxlan_fdb().keys().next().unwrap();
            let _ = h.handle.force_remove_l3_vxlan_fdb(ifindex, mac);
        }
        let report = pass(&mut h, 2, &routes).await;
        assert_eq!(l3_kernel_rows(&h.handle), (true, !neighbor, neighbor));
        assert_eq!(report.ip_vrf_install_drop_counts, BTreeMap::new());
        let refused = (Some(vni(l3_vrf_id().as_u32())), "l3", "permanent");
        assert_eq!(report.current_apply_failures, [(refused, 1)].into());
        let lines = log.lines.lock().unwrap().clone();
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(lines[0].1.contains("drift: "), "{lines:?}");
        h.shutdown().await;
    }
}

/// The probe still finds the VRF ready, and the read right after it does not.
#[tokio::test(start_paused = true)]
async fn nothing_is_written_to_a_device_that_just_went_down() {
    let mut h = spawn_l3();
    let routes = l3_desired_prefixes(&l3_ip_vrfs());
    pass(&mut h, 1, &routes).await;
    h.handle.flush_l3_routes_and_neighbors();
    let writes = h.handle.apply_count();
    h.handle
        .edit_next_l3_dump(|dump| dump.verified_scopes.clear());
    let report = pass(&mut h, 2, &routes).await;
    assert!(report.failed.is_empty(), "{:?}", report.failed);
    assert_eq!(h.handle.apply_count(), writes);
    assert_eq!(installed(&pass(&mut h, 3, &routes).await), 1);
    h.shutdown().await;
}

/// The work of a pass that finds everything in place.
#[tokio::test(start_paused = true)]
async fn a_pass_without_losses_writes_nothing() {
    let mut h = spawn_l3();
    let mut routes = RemoteIpPrefixTable::new();
    for n in 0..1_000_u32 {
        let prefix = Ipv4Prefix::new(std::net::Ipv4Addr::from(0xcb00_0000 + (n << 8)), 24);
        let entry =
            RemoteIpPrefixEntry::single(EvpnIpPrefixValue::V4(prefix), hop(), 101, l3_router_mac());
        routes.insert_resolved(l3_vrf_id(), entry);
    }
    pass(&mut h, 1, &routes).await;
    let (writes, reads) = (h.handle.apply_count(), h.handle.l3_adoption_dump_calls());
    assert_eq!(installed(&pass(&mut h, 2, &routes).await), 1_000);
    assert_eq!(h.handle.apply_count(), writes);
    assert_eq!(h.handle.l3_adoption_dump_calls(), reads + 1);
    assert!(h.handle.l3_row_lookups().is_empty());

    // One lost route costs one write.
    let lost = EvpnIpPrefixValue::V4(Ipv4Prefix::new([203, 0, 7, 0].into(), 24));
    h.handle.force_remove_l3_route(L3_TABLE_ID, lost);
    assert_eq!(installed(&pass(&mut h, 3, &routes).await), 1_000);
    assert_eq!(h.handle.apply_count(), writes + 1);
    h.shutdown().await;
}

/// The rows are there, but no read shows them.
#[tokio::test(start_paused = true)]
async fn skipped_rows_are_neither_rewritten_nor_retried() {
    let (log, _guards) = capture_logs("neighbors");
    for all_active in [false, true] {
        let mut h = spawn_l3();
        let routes = routes_to(l3_prefix(), all_active);
        pass(&mut h, 1, &routes).await;
        let writes = h.handle.apply_count();
        let reads = h.handle.l3_adoption_dump_calls();
        for _ in 0..10 {
            skip_routes_and_neighbors(&h);
        }
        let report = pass(&mut h, 2, &routes).await;
        assert!(report.failed.is_empty());
        assert_eq!(installed(&report), 1);
        tokio::time::sleep(Duration::from_secs(30)).await;
        assert_eq!(h.handle.apply_count(), writes);
        assert_eq!(h.handle.l3_adoption_dump_calls(), reads + 1);
        h.shutdown().await;
    }
    assert!(log.lines.lock().unwrap().is_empty());
}

/// Another program's rows take the place of ours, and reads skip them.
#[tokio::test(start_paused = true)]
async fn a_repair_leaves_another_programs_rows() {
    let mut h = spawn_l3();
    let routes = l3_desired_prefixes(&l3_ip_vrfs());
    pass(&mut h, 1, &routes).await;
    let theirs = (ipa("10.0.0.9"), mac(9));
    h.handle
        .pre_load_l3_route(L3_TABLE_ID, l3_prefix(), L3_IFINDEX, theirs.0, false);
    h.handle
        .pre_load_l3_neighbor(L3_IFINDEX, hop(), theirs.1, false);
    let before = (h.handle.l3_routes(), h.handle.l3_neighbors());
    // First the neighbor looks like ours, so that the route is attempted.
    h.handle.edit_next_l3_dump(|dump| {
        dump.foreign_routes.clear();
        dump.foreign_neighbors.clear();
        dump.neighbors.insert(
            (L3_IFINDEX, hop()),
            rustbgpd_evpn_linux::AdoptedL3Neighbor {
                vrf_id: l3_vrf_id(),
                router_mac: Some(l3_router_mac()),
            },
        );
    });
    let report = pass(&mut h, 2, &routes).await;
    assert!(report.failed.is_empty());
    for generation in 3..6 {
        skip_routes_and_neighbors(&h);
        pass(&mut h, generation, &routes).await;
    }
    // The next reads show them.
    let report = pass(&mut h, 6, &routes).await;
    assert_eq!(installed(&report), 0);
    pass(&mut h, 7, &RemoteIpPrefixTable::new()).await;
    assert_eq!((h.handle.l3_routes(), h.handle.l3_neighbors()), before);
    let handle = h.handle.clone();
    h.shutdown().await;
    assert_eq!((handle.l3_routes(), handle.l3_neighbors()), before);
}

#[tokio::test(start_paused = true)]
async fn a_lost_route_can_be_withdrawn() {
    for all_active in [false, true] {
        let mut h = spawn_l3();
        pass(&mut h, 1, &routes_to(l3_prefix(), all_active)).await;
        h.handle.flush_l3_routes_and_neighbors();
        let report = pass(&mut h, 2, &RemoteIpPrefixTable::new()).await;
        assert!(report.failed.is_empty(), "{:?}", report.failed);
        assert_eq!(installed(&report), 0);
        assert_eq!(l3_kernel_rows(&h.handle), (false, false, false));
        let passes = h.handle.l3_adoption_dump_calls();
        tokio::time::sleep(Duration::from_secs(30)).await;
        assert_eq!(h.handle.l3_adoption_dump_calls(), passes);
        h.shutdown().await;
    }
}

#[tokio::test(start_paused = true)]
async fn a_lost_route_can_change_its_paths() {
    for all_active in [false, true] {
        let mut h = spawn_l3();
        pass(&mut h, 1, &routes_to(l3_prefix(), all_active)).await;
        h.handle.flush_l3_routes_and_neighbors();
        let report = pass(&mut h, 2, &routes_to(l3_prefix(), !all_active)).await;
        assert!(report.failed.is_empty(), "{:?}", report.failed);
        assert_eq!(installed(&report), 1);
        let route = &h.handle.l3_routes()[&(L3_TABLE_ID, l3_prefix())];
        assert_eq!(
            matches!(route.targets, InMemoryL3RouteTargets::Ecmp { .. }),
            !all_active
        );
        assert_eq!(
            h.handle.l3_neighbors().len(),
            if all_active { 1 } else { 2 }
        );
        h.shutdown().await;
    }
}

#[tokio::test(start_paused = true)]
async fn shutdown_works_while_routes_are_lost() {
    let mut h = spawn_l3();
    pass(&mut h, 1, &l3_desired_prefixes(&l3_ip_vrfs())).await;
    h.handle.flush_l3_routes_and_neighbors();
    let handle = h.handle.clone();
    h.shutdown().await;
    assert_eq!(l3_kernel_rows(&handle), (false, false, false));
}

/// The VRF gets another table while its routes are lost.
#[tokio::test(start_paused = true)]
async fn lost_routes_come_back_in_the_new_table() {
    let mut h = spawn_l3();
    let vrfs = l3_ip_vrfs();
    pass(&mut h, 1, &l3_desired_prefixes(&vrfs)).await;
    h.handle.flush_l3_routes_and_neighbors();
    let mut vrf = vrfs.get("vrf101").unwrap().clone();
    vrf.table_id = 301;
    let mut moved = IpVrfTable::new();
    moved.insert(vrf).unwrap();
    h.handle.set_ip_vrf_status(
        l3_vrf_id(),
        IpVrfStatus::Ready {
            vrf_ifindex: 41,
            l3vxlan_ifindex: L3_IFINDEX,
            table_id: 301,
            local_vtep_ip: ipa("10.0.0.1"),
            router_mac: l3_local_mac(),
        },
    );
    for generation in 2..5 {
        publish_l3(&mut h, generation, &moved, l3_desired_prefixes(&moved)).await;
    }
    assert_eq!(
        h.handle.l3_routes().into_keys().collect::<Vec<_>>(),
        [(301, l3_prefix())]
    );
    assert!(h.handle.kernel_has_l3_neighbor(L3_IFINDEX, hop()));
    h.shutdown().await;
}

/// One neighbor's lookup hangs each time and uses up its pass.
#[tokio::test(start_paused = true)]
async fn one_hanging_neighbor_lookup_does_not_hold_up_the_others() {
    let mut h = spawn_l3();
    let routes = routes_with_own_hops(20);
    pass(&mut h, 1, &routes).await;
    assert_eq!(h.handle.l3_routes().len(), 20);
    h.handle.flush_l3_routes_and_neighbors();
    let first = IpAddr::from([10, 1, 0, 1]);
    h.handle
        .set_l3_row_lookup_hanging(Some(L3RowKey::Neighbor((L3_IFINDEX, first))));
    h.intent_tx
        .send(l3_intent(2, l3_ip_vrfs(), routes.clone()))
        .unwrap();
    tokio::time::sleep(Duration::from_secs(10)).await;
    assert_eq!(h.handle.l3_neighbors().len(), 19);
    assert_eq!(h.handle.l3_routes().len(), 19);
    h.handle.set_l3_row_lookup_hanging(None);
    tokio::time::sleep(Duration::from_secs(10)).await;
    assert_eq!(h.handle.l3_routes().len(), 20);
    h.shutdown().await;
}

/// Several neighbors hang, or one hangs and each pass takes longer than its
/// backoff, so that it is always due again. The others still get their turn,
/// also one that the kernel refuses at first.
#[tokio::test(start_paused = true)]
async fn hanging_neighbor_lookups_come_after_the_others() {
    for (hanging, pass_time, limit) in [(12_u8, 0, 30), (1, 30, 300)] {
        let mut h = spawn_l3();
        let routes = routes_with_own_hops(20);
        pass(&mut h, 1, &routes).await;
        assert_eq!(h.handle.l3_routes().len(), 20);
        h.handle.flush_l3_routes_and_neighbors();
        h.handle.set_l3_row_lookup_hanging(
            (1..=hanging)
                .map(|last| L3RowKey::Neighbor((L3_IFINDEX, IpAddr::from([10, 1, 0, last])))),
        );
        h.handle.set_snapshot_delay(Duration::from_secs(pass_time));
        let refused = neighbor_writes(&h).pop();
        h.handle.inject_failure_kernel_too_old(refused);
        h.intent_tx
            .send(l3_intent(2, l3_ip_vrfs(), routes.clone()))
            .unwrap();
        drain_for(&mut h, limit).await;
        let healthy = 20 - usize::from(hanging);
        assert_eq!(h.handle.l3_routes().len(), healthy, "{hanging} hanging");
        h.handle.set_snapshot_delay(Duration::ZERO);
        h.shutdown().await;
    }
}

#[tokio::test(start_paused = true)]
async fn one_pass_looks_up_at_most_a_thousand_neighbors() {
    let (log, _guards) = capture_logs("neighbors");
    let mut h = spawn_l3();
    let routes = routes_with_own_hops(1_500);
    pass(&mut h, 1, &routes).await;
    h.handle.flush_l3_routes_and_neighbors();
    assert_eq!(installed(&pass(&mut h, 2, &routes).await), 1_000);
    assert_eq!(h.handle.l3_row_lookups().len(), 1_000);
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(h.handle.l3_routes().len(), 1_500);
    // Waiting for the next pass is no failure.
    let lines = log.lines.lock().unwrap().clone();
    assert!(
        lines.iter().all(|line| line.1.contains("failed: 0")),
        "{lines:?}"
    );
    h.shutdown().await;
}

/// The read skips another program's neighbor, and the lookup is refused. The
/// entry must not be replaced unseen.
#[tokio::test(start_paused = true)]
async fn no_neighbor_is_written_without_a_lookup() {
    for errno in [libc::EOPNOTSUPP, libc::EINVAL] {
        let mut h = spawn_l3();
        let routes = l3_desired_prefixes(&l3_ip_vrfs());
        pass(&mut h, 1, &routes).await;
        h.handle
            .pre_load_l3_neighbor(L3_IFINDEX, hop(), mac(9), false);
        let before = h.handle.l3_neighbors();
        h.handle.set_l3_row_lookup_answer(Some(Err(errno)));
        for generation in 2..5 {
            skip_routes_and_neighbors(&h);
            pass(&mut h, generation, &routes).await;
            assert_eq!(h.handle.l3_neighbors(), before);
        }
        h.shutdown().await;
    }
}

/// Each read skips more live neighbors than a pass looks up, all ahead of a
/// lost one.
#[tokio::test(start_paused = true)]
async fn skipped_neighbors_do_not_hold_up_a_lost_one() {
    let mut h = spawn_l3();
    let routes = routes_with_own_hops(1_100);
    pass(&mut h, 1, &routes).await;
    let all = h.handle.l3_neighbors().len();
    let last = *h.handle.l3_neighbors().keys().next_back().unwrap();
    h.handle.force_remove_l3_neighbor(last.0, last.1);
    for generation in 2..6 {
        skip_routes_and_neighbors(&h);
        pass(&mut h, generation, &routes).await;
    }
    assert_eq!(h.handle.l3_neighbors().len(), all);
    h.shutdown().await;
}

/// The kernel refuses more neighbors than a pass looks up, all ahead of one
/// that it takes.
#[tokio::test(start_paused = true)]
async fn refused_neighbors_do_not_hold_up_a_lost_one() {
    let mut h = spawn_l3();
    let routes = routes_with_own_hops(1_100);
    pass(&mut h, 1, &routes).await;
    for op in neighbor_writes(&h).iter().take(1_099) {
        for _ in 0..3 {
            h.handle.inject_failure_kernel_too_old(Some(op.clone()));
        }
    }
    h.handle.flush_l3_routes_and_neighbors();
    h.intent_tx
        .send(l3_intent(2, l3_ip_vrfs(), routes))
        .unwrap();
    drain_for(&mut h, 10).await;
    assert_eq!(h.handle.l3_neighbors().len(), 1);
    h.shutdown().await;
}

/// The lookup of one withdrawn route hangs and would use up the time for all
/// lookups at shutdown, if it came first again.
#[tokio::test(start_paused = true)]
async fn a_hanging_withdrawal_lookup_comes_last_at_shutdown() {
    let mut h = spawn_l3();
    let routes = routes_with_own_hops(20);
    pass(&mut h, 1, &routes).await;
    let stuck = *h.handle.l3_routes().keys().next().unwrap();
    h.handle
        .set_l3_row_lookup_hanging(Some(L3RowKey::Route(stuck)));
    let mut others = RemoteIpPrefixTable::new();
    for (_, entry) in routes.iter().filter(|(key, _)| key.1 != stuck.1) {
        others.insert_resolved(l3_vrf_id(), entry.clone());
    }
    skip_routes_and_neighbors(&h);
    h.intent_tx
        .send(l3_intent(2, l3_ip_vrfs(), others))
        .unwrap();
    tokio::time::sleep(Duration::from_millis(1_500)).await;
    assert_eq!(h.handle.l3_routes().len(), 20);
    skip_routes_and_neighbors(&h);
    let handle = h.handle.clone();
    h.shutdown().await;
    assert_eq!(handle.l3_routes().into_keys().collect::<Vec<_>>(), [stuck]);
}

/// The kernel refuses more neighbors than one pass looks up.
#[tokio::test(start_paused = true)]
async fn more_refused_repairs_than_lookups_do_not_keep_the_actor_busy() {
    let (log, _guards) = capture_logs("neighbors");
    let mut h = spawn_l3();
    let routes = routes_with_own_hops(1_500);
    pass(&mut h, 1, &routes).await;
    let writes = neighbor_writes(&h);
    // The same again after a read showed that all are back.
    for generation in [2, 6] {
        log.lines.lock().unwrap().clear();
        h.handle.flush_l3_routes_and_neighbors();
        for op in writes.iter().flat_map(|op| [op; 4]) {
            h.handle.inject_failure_kernel_too_old(Some(op.clone()));
        }
        // A second pass tries those that had to wait. The next event gets one
        // pass.
        let (reads, lookups) = (
            h.handle.l3_adoption_dump_calls(),
            h.handle.l3_row_lookups().len(),
        );
        for (event, passes) in [(0, 2), (1, 3)] {
            h.intent_tx
                .send(l3_intent(generation + event, l3_ip_vrfs(), routes.clone()))
                .unwrap();
            drain_for(&mut h, 10).await;
            assert_eq!(h.handle.l3_adoption_dump_calls(), reads + passes);
        }
        assert_eq!(h.handle.l3_row_lookups().len(), lookups + 3_000);
        assert_eq!(log.lines.lock().unwrap().len(), 1);
        // Now the kernel takes them, and one event is enough for all.
        h.handle.clear_injected_failures();
        pass(&mut h, generation + 2, &routes).await;
        drain_for(&mut h, 1).await;
        assert_eq!(h.handle.l3_routes().len(), 1_500);
        pass(&mut h, generation + 3, &routes).await;
    }
    h.shutdown().await;
}
