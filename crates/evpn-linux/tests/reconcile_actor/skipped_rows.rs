//! A full read can leave out a live entry. The actor must neither forget the
//! entry nor report it as another program's.

use super::*;
use std::collections::BTreeSet;

use rustbgpd_evpn::L3AdoptionCounters;
use rustbgpd_evpn_linux::in_memory::InMemoryL3RouteTargets;

const GRACE: Duration = Duration::from_secs(10);

fn config() -> ReconcileActorConfig {
    ReconcileActorConfig {
        fdb_adoption_reap_deferral: GRACE,
        l3_adoption_reap_deferral: GRACE,
        ..ReconcileActorConfig::for_tests()
    }
}

fn spawn_l3() -> Harness {
    let h = Harness::spawn(config());
    h.handle.set_ip_vrf_status(l3_vrf_id(), l3_ready_status());
    h.handle.set_l3vxlan_ifindex(l3_vrf_id(), L3_IFINDEX);
    h
}

async fn publish_l3_report(
    h: &mut Harness,
    generation: u64,
    routes: RemoteIpPrefixTable,
) -> rustbgpd_evpn::DataplaneReport {
    h.intent_tx
        .send(l3_intent(generation, l3_ip_vrfs(), routes))
        .unwrap();
    wait_for_generation(h, generation).await
}

/// The next L3 read leaves out every row.
fn skip_all_l3(h: &Harness) {
    h.handle.edit_next_l3_dump(|dump| {
        dump.routes.clear();
        dump.neighbors.clear();
        dump.l3vxlan_fdb.clear();
        dump.foreign_routes.clear();
        dump.foreign_neighbors.clear();
        dump.foreign_fdb.clear();
    });
}

/// The next read leaves out every local and flood row.
fn skip_local_and_flood(h: &Harness) {
    h.handle.edit_next_dump(|snapshot| {
        snapshot.local_fdb.clear();
        snapshot.remove_flood_row(vni(100), ipa("10.0.0.2"));
    });
}

fn bridge_100() -> EvpnInstanceTable {
    one_instance_table(instance(100, Some("br100"), "10.0.0.1"))
}

/// Publish an empty desired state.
async fn withdraw_l2(h: &mut Harness, generation: u64) -> Vec<rustbgpd_evpn::DataplaneReport> {
    h.intent_tx
        .send(intent(generation, bridge_100(), RemoteMacTable::new()))
        .unwrap();
    vec![wait_for_generation(h, generation).await]
}

async fn run_for(h: &mut Harness, time: Duration) -> Vec<rustbgpd_evpn::DataplaneReport> {
    let end = tokio::time::Instant::now() + time;
    let mut reports = Vec::new();
    while let Ok(Some(report)) = tokio::time::timeout_at(end, h.report_rx.recv()).await {
        reports.push(report);
    }
    reports
}

// IP-VRF rows

#[tokio::test(start_paused = true)]
async fn withdrawn_l3_rows_missing_from_the_read_are_removed() {
    for all_active in [false, true] {
        let mut h = spawn_l3();
        let vrfs = l3_ip_vrfs();
        let desired = if all_active {
            l3_all_active_prefixes(vec![ipa("10.0.0.2"), ipa("10.0.0.3")])
        } else {
            l3_desired_prefixes(&vrfs)
        };
        publish_l3(&mut h, 1, &vrfs, desired).await;
        assert_eq!(l3_kernel_rows(&h.handle), (true, true, true));
        skip_all_l3(&h);
        publish_l3(&mut h, 2, &vrfs, RemoteIpPrefixTable::new()).await;
        run_for(&mut h, Duration::from_mins(3)).await;
        assert_eq!(
            l3_kernel_rows(&h.handle),
            (false, false, false),
            "all_active={all_active}"
        );
        h.shutdown().await;
    }
}

#[tokio::test(start_paused = true)]
async fn adopted_l3_rows_missing_from_the_reap_read_are_removed() {
    let mut h = spawn_l3();
    pre_load_l3_marker_rows(&h.handle);
    publish_l3(&mut h, 1, &l3_ip_vrfs(), RemoteIpPrefixTable::new()).await;
    tokio::time::advance(GRACE).await;
    // The first read belongs to the pass, the second one to the reap.
    h.handle.edit_next_l3_dump(|_| {});
    skip_all_l3(&h);
    publish_l3(&mut h, 2, &l3_ip_vrfs(), RemoteIpPrefixTable::new()).await;
    run_for(&mut h, Duration::from_mins(3)).await;
    assert_eq!(l3_kernel_rows(&h.handle), (false, false, false));
    h.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn l3_rows_missing_from_the_shutdown_read_are_removed() {
    let mut h = spawn_l3();
    let vrfs = l3_ip_vrfs();
    publish_l3(&mut h, 1, &vrfs, l3_desired_prefixes(&vrfs)).await;
    skip_all_l3(&h);
    let handle = h.handle.clone();
    h.shutdown().await;
    assert_eq!(l3_kernel_rows(&handle), (false, false, false));
}

/// Like [`withdraw_skipped_l3`], and the next read shows no row either.
async fn skip_all_l3_twice_after_install(h: &mut Harness) {
    withdraw_skipped_l3(h).await;
    skip_all_l3(h);
    publish_l3(h, 3, &l3_ip_vrfs(), RemoteIpPrefixTable::new()).await;
}

/// Install the L3 rows and withdraw them with a read that shows none.
async fn withdraw_skipped_l3(h: &mut Harness) {
    let vrfs = l3_ip_vrfs();
    publish_l3(h, 1, &vrfs, l3_desired_prefixes(&vrfs)).await;
    skip_all_l3(h);
    publish_l3(h, 2, &vrfs, RemoteIpPrefixTable::new()).await;
}

#[tokio::test(start_paused = true)]
async fn a_failed_l3_lookup_keeps_the_records() {
    let mut h = spawn_l3();
    h.handle.set_l3_row_lookup_answer(Some(Err(5)));
    withdraw_skipped_l3(&mut h).await;
    assert_eq!(h.handle.l3_row_lookups().len(), 3);
    assert_eq!(l3_kernel_rows(&h.handle), (true, true, true));
    for _ in 0..20 {
        skip_all_l3(&h);
    }
    // Passes in between wait for the timer of the failed lookups.
    for generation in 3..6 {
        publish_l3(
            &mut h,
            generation,
            &l3_ip_vrfs(),
            RemoteIpPrefixTable::new(),
        )
        .await;
    }
    assert_eq!(h.handle.l3_row_lookups().len(), 3);
    run_for(&mut h, Duration::from_secs(20)).await;
    // After 1, 3, 7 and 15 seconds.
    assert_eq!(h.handle.l3_row_lookups().len(), 15);
    h.handle.set_l3_row_lookup_answer(None);
    run_for(&mut h, Duration::from_mins(3)).await;
    assert_eq!(l3_kernel_rows(&h.handle), (false, false, false));
    h.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn three_reads_decide_when_no_lookup_can() {
    let mut h = spawn_l3();
    h.handle.set_l3_row_lookup_answer(Some(Ok(false)));
    withdraw_skipped_l3(&mut h).await;
    assert_eq!(l3_kernel_rows(&h.handle), (true, true, true));
    // The next read shows the rows.
    run_for(&mut h, Duration::from_mins(3)).await;
    assert_eq!(l3_kernel_rows(&h.handle), (false, false, false));
    h.shutdown().await;

    let mut h = spawn_l3();
    h.handle.set_l3_row_lookup_answer(Some(Ok(false)));
    let vrfs = l3_ip_vrfs();
    publish_l3(&mut h, 1, &vrfs, l3_desired_prefixes(&vrfs)).await;
    for _ in 0..40 {
        skip_all_l3(&h);
    }
    publish_l3(&mut h, 2, &vrfs, RemoteIpPrefixTable::new()).await;
    run_for(&mut h, Duration::from_mins(3)).await;
    // Three rows, three reads: then the record goes without a delete.
    assert_eq!(h.handle.l3_row_lookups().len(), 9);
    assert_eq!(l3_kernel_rows(&h.handle), (true, true, true));
    h.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn a_kernel_without_lookups_needs_three_reads_too() {
    let mut h = spawn_l3();
    h.handle
        .set_l3_row_lookup_answer(Some(Err(libc::EOPNOTSUPP)));
    skip_all_l3_twice_after_install(&mut h).await;
    assert_eq!(l3_kernel_rows(&h.handle), (true, true, true));
    run_for(&mut h, Duration::from_mins(3)).await;
    assert_eq!(l3_kernel_rows(&h.handle), (false, false, false));
    h.shutdown().await;
}

fn many_prefixes(count: u32) -> Vec<EvpnIpPrefixValue> {
    (0..count)
        .map(|n| {
            let address = std::net::Ipv4Addr::from(0xcb00_0000 + (n << 8));
            EvpnIpPrefixValue::V4(Ipv4Prefix::new(address, 24))
        })
        .collect()
}

fn many_routes(count: u32) -> RemoteIpPrefixTable {
    let mut desired = RemoteIpPrefixTable::new();
    for prefix in many_prefixes(count) {
        let entry = RemoteIpPrefixEntry::single(prefix, ipa("10.0.0.2"), 101, l3_router_mac());
        desired.insert_resolved(l3_vrf_id(), entry);
    }
    desired
}

/// More adopted rows than one pass can look up, and all lookups fail.
#[tokio::test(start_paused = true)]
async fn every_failing_adopted_row_gets_its_turn() {
    let mut h = spawn_l3();
    for prefix in many_prefixes(1_500) {
        h.handle
            .pre_load_l3_route(L3_TABLE_ID, prefix, L3_IFINDEX, ipa("10.0.0.2"), true);
    }
    publish_l3(&mut h, 1, &l3_ip_vrfs(), RemoteIpPrefixTable::new()).await;
    h.handle.set_l3_row_lookup_answer(Some(Err(5)));
    for _ in 0..100 {
        skip_all_l3(&h);
    }
    tokio::time::advance(GRACE).await;
    let reads = h.handle.l3_adoption_dump_calls();
    publish_l3(&mut h, 2, &l3_ip_vrfs(), RemoteIpPrefixTable::new()).await;
    run_for(&mut h, Duration::from_secs(10)).await;
    let mut asked = h.handle.l3_row_lookups();
    asked.sort_unstable();
    asked.dedup();
    assert_eq!(asked.len(), 1_500);
    // Two reads for each pass, after 0, 1, 3 and 7 seconds.
    assert_eq!(h.handle.l3_adoption_dump_calls() - reads, 8);
    h.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn failing_lookups_share_one_timer() {
    let mut reads = Vec::new();
    for count in [4, 400] {
        let mut h = spawn_l3();
        let vrfs = l3_ip_vrfs();
        publish_l3(&mut h, 1, &vrfs, many_routes(count)).await;
        h.handle.set_l3_row_lookup_answer(Some(Err(5)));
        for _ in 0..100 {
            skip_all_l3(&h);
        }
        let before = h.handle.l3_adoption_dump_calls();
        publish_l3(&mut h, 2, &vrfs, RemoteIpPrefixTable::new()).await;
        run_for(&mut h, Duration::from_secs(10)).await;
        reads.push(h.handle.l3_adoption_dump_calls() - before);
        h.shutdown().await;
    }
    // At 0, 1, 3 and 7 seconds, however many rows there are.
    assert_eq!(reads, [4, 4]);
}

#[tokio::test(start_paused = true)]
async fn a_route_behind_an_unreachable_default_can_come_back() {
    // Announced again before or after three reads have settled the withdrawal.
    for wait in [Duration::ZERO, Duration::from_secs(5)] {
        let mut h = spawn_l3();
        h.handle.set_l3_unreachable_default();
        let vrfs = l3_ip_vrfs();
        publish_l3(&mut h, 1, &vrfs, l3_desired_prefixes(&vrfs)).await;
        // The L3VXLAN went down and up.
        h.handle.flush_l3_routes_and_neighbors();
        publish_l3(&mut h, 2, &vrfs, RemoteIpPrefixTable::new()).await;
        run_for(&mut h, wait).await;
        publish_l3(&mut h, 3, &vrfs, l3_desired_prefixes(&vrfs)).await;
        run_for(&mut h, Duration::from_secs(10)).await;
        assert_eq!(l3_kernel_rows(&h.handle), (true, true, true), "{wait:?}");
        h.shutdown().await;
    }
}

/// The read leaves out only the route, and its lookup fails.
#[tokio::test(start_paused = true)]
async fn the_rows_behind_an_unconfirmed_route_stay() {
    for (adopted, all_active) in [(false, false), (false, true), (true, false)] {
        let mut h = spawn_l3();
        let vrfs = l3_ip_vrfs();
        if adopted {
            pre_load_l3_marker_rows(&h.handle);
            publish_l3(&mut h, 1, &vrfs, RemoteIpPrefixTable::new()).await;
            tokio::time::advance(GRACE).await;
            // The first read belongs to the pass, the second one to the reap.
            h.handle.edit_next_l3_dump(|_| {});
        } else if all_active {
            let paths = l3_all_active_prefixes(vec![ipa("10.0.0.2"), ipa("10.0.0.3")]);
            publish_l3(&mut h, 1, &vrfs, paths).await;
        } else {
            publish_l3(&mut h, 1, &vrfs, l3_desired_prefixes(&vrfs)).await;
        }
        h.handle.set_l3_row_lookup_answer(Some(Err(5)));
        h.handle.edit_next_l3_dump(|dump| dump.routes.clear());
        publish_l3(&mut h, 2, &vrfs, RemoteIpPrefixTable::new()).await;
        let case = format!("adopted={adopted} all_active={all_active}");
        assert_eq!(l3_kernel_rows(&h.handle), (true, true, true), "{case}");
        // The next read shows the route.
        run_for(&mut h, Duration::from_mins(3)).await;
        assert_eq!(l3_kernel_rows(&h.handle), (false, false, false), "{case}");
        h.shutdown().await;
    }
}

/// The old shape is unconfirmed, but the new one goes in at once.
#[tokio::test(start_paused = true)]
async fn an_unconfirmed_route_can_change_its_paths() {
    let mut h = spawn_l3();
    let vrfs = l3_ip_vrfs();
    publish_l3(&mut h, 1, &vrfs, l3_desired_prefixes(&vrfs)).await;
    h.handle.set_l3_row_lookup_answer(Some(Err(5)));
    h.handle.edit_next_l3_dump(|dump| dump.routes.clear());
    let paths = vec![ipa("10.0.0.2"), ipa("10.0.0.3")];
    publish_l3(&mut h, 2, &vrfs, l3_all_active_prefixes(paths.clone())).await;
    let routes = h.handle.l3_routes();
    let InMemoryL3RouteTargets::Ecmp { next_hops } = &routes[&(L3_TABLE_ID, l3_prefix())].targets
    else {
        panic!("{routes:?}");
    };
    assert_eq!(*next_hops, paths);
    h.shutdown().await;
}

/// Earlier failures neither delay the lookups at shutdown nor use up their
/// limit.
#[tokio::test(start_paused = true)]
async fn shutdown_looks_up_rows_that_were_waiting() {
    let mut h = spawn_l3();
    let vrfs = l3_ip_vrfs();
    publish_l3(&mut h, 1, &vrfs, many_routes(900)).await;
    h.handle.set_l3_row_lookup_answer(Some(Err(5)));
    skip_all_l3(&h);
    publish_l3(&mut h, 2, &vrfs, RemoteIpPrefixTable::new()).await;
    assert_eq!(h.handle.l3_routes().len(), 900);
    h.handle.set_l3_row_lookup_answer(None);
    skip_all_l3(&h);
    let handle = h.handle.clone();
    h.shutdown().await;
    assert!(handle.l3_routes().is_empty());
}

#[tokio::test(start_paused = true)]
async fn mac_lookups_that_fill_every_pass_do_not_hold_up_l3() {
    let mut h = spawn_l3();
    h.handle.set_probe(vni(100), InstanceProbe::Ready);
    let vrfs = l3_ip_vrfs();
    let mut macs = RemoteMacTable::builder();
    for n in 1..=5 {
        macs.insert(vni(100), mac(n), entry("10.0.0.2", None))
            .unwrap();
    }
    let macs = Arc::new(macs.build());
    let instances = Arc::new(one_instance_table(instance(100, Some("br100"), "10.0.0.1")));
    let with_macs = |generation, routes| {
        Arc::new(DataplaneIntent {
            instances: Arc::clone(&instances),
            remote_macs: Arc::clone(&macs),
            ..(*l3_intent(generation, vrfs.clone(), routes)).clone()
        })
    };
    h.intent_tx
        .send(with_macs(1, l3_desired_prefixes(&vrfs)))
        .unwrap();
    wait_for_generation(&mut h, 1).await;
    assert_eq!(l3_kernel_rows(&h.handle), (true, true, true));

    // Every read skips half of each MAC, and one lookup fills a pass.
    for n in 1..=5 {
        h.handle.omit_remote_self_persistent(vni(100), None, mac(n));
    }
    h.handle
        .set_remote_fdb_lookup_delay(Some(Duration::from_secs(1)));
    for _ in 0..40 {
        skip_all_l3(&h);
    }
    h.intent_tx
        .send(with_macs(2, RemoteIpPrefixTable::new()))
        .unwrap();
    let passes = run_for(&mut h, Duration::from_secs(20)).await.len();
    // The first round takes five passes. Then only the periodic read is due.
    assert_eq!((passes, h.handle.remote_fdb_lookup_calls()), (5, 5));
    assert_eq!(l3_kernel_rows(&h.handle), (false, false, false));
    assert_eq!(h.handle.l3_row_lookups().len(), 3);
    h.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn a_lookup_that_finds_another_programs_l3_rows_leaves_them() {
    let mut h = spawn_l3();
    let vrfs = l3_ip_vrfs();
    publish_l3(&mut h, 1, &vrfs, l3_desired_prefixes(&vrfs)).await;
    let (hop, mac) = (ipa("10.0.0.2"), l3_router_mac());
    h.handle
        .pre_load_l3_route(L3_TABLE_ID, l3_prefix(), L3_IFINDEX, hop, false);
    h.handle.pre_load_l3_neighbor(L3_IFINDEX, hop, mac, false);
    h.handle.pre_load_l3_vxlan_fdb(L3_IFINDEX, mac, hop, false);
    skip_all_l3(&h);
    publish_l3(&mut h, 2, &vrfs, RemoteIpPrefixTable::new()).await;
    run_for(&mut h, Duration::from_mins(3)).await;
    assert_eq!(l3_kernel_rows(&h.handle), (true, true, true));
    h.shutdown().await;
}

/// Another program replaced our route, and the reads leave its route out. A
/// new path must not go in over it, neither at once nor in the passes before
/// the next lookup.
#[tokio::test(start_paused = true)]
async fn a_path_change_leaves_a_skipped_foreign_route_alone() {
    for to_ecmp in [true, false] {
        let mut h = spawn_l3();
        let vrfs = l3_ip_vrfs();
        let single = l3_desired_prefixes(&vrfs);
        let ecmp = l3_all_active_prefixes(vec![ipa("10.0.0.2"), ipa("10.0.0.3")]);
        let (old, new) = if to_ecmp {
            (single, ecmp)
        } else {
            (ecmp, single)
        };
        publish_l3(&mut h, 1, &vrfs, old).await;
        let other = ipa("10.0.0.9");
        h.handle
            .pre_load_l3_route(L3_TABLE_ID, l3_prefix(), L3_IFINDEX, other, false);
        for generation in 2..=4 {
            h.handle
                .edit_next_l3_dump(|dump| dump.foreign_routes.clear());
            publish_l3(&mut h, generation, &vrfs, new.clone()).await;
            let route = &h.handle.l3_routes()[&(L3_TABLE_ID, l3_prefix())];
            assert_eq!((route.next_hop, route.marked), (other, false), "{to_ecmp}");
        }
        assert_eq!(h.handle.l3_row_lookups().len(), 1);
        // The reads show it again, until the other program removes it.
        run_for(&mut h, Duration::from_mins(3)).await;
        let route = &h.handle.l3_routes()[&(L3_TABLE_ID, l3_prefix())];
        assert_eq!((route.next_hop, route.marked), (other, false), "{to_ecmp}");
        h.handle.flush_l3_routes_and_neighbors();
        run_for(&mut h, Duration::from_mins(3)).await;
        let route = &h.handle.l3_routes()[&(L3_TABLE_ID, l3_prefix())];
        assert!(route.marked, "{to_ecmp}");
        h.shutdown().await;
    }
}

/// Our own route stands behind one of another program with a better metric.
/// The lookup shows only that one, so our record stays.
#[tokio::test(start_paused = true)]
async fn a_foreign_route_found_by_lookup_does_not_end_our_claim() {
    let mut h = spawn_l3();
    let vrfs = l3_ip_vrfs();
    publish_l3(&mut h, 1, &vrfs, l3_desired_prefixes(&vrfs)).await;
    h.handle.set_l3_hidden_by_foreign();
    h.handle.edit_next_l3_dump(|dump| dump.routes.clear());
    let report = publish_l3_report(&mut h, 2, RemoteIpPrefixTable::new()).await;
    let counters = report.foreign_state_counters;
    assert_eq!(
        (counters.owned_relinquished, counters.deletes_skipped),
        (0, 0)
    );
    assert_eq!(l3_kernel_rows(&h.handle), (true, true, true));
    // The next read shows our route, and it goes.
    run_for(&mut h, Duration::from_secs(5)).await;
    assert_eq!(l3_kernel_rows(&h.handle), (false, false, false));
    h.shutdown().await;
}

/// Only the route is missing from the read at shutdown, and its lookup fails.
/// It stays, and so does everything it needs to forward.
#[tokio::test(start_paused = true)]
async fn the_rows_behind_an_unconfirmed_route_stay_at_shutdown() {
    for all_active in [false, true] {
        let mut h = spawn_l3();
        let vrfs = l3_ip_vrfs();
        let desired = if all_active {
            l3_all_active_prefixes(vec![ipa("10.0.0.2"), ipa("10.0.0.3")])
        } else {
            l3_desired_prefixes(&vrfs)
        };
        publish_l3(&mut h, 1, &vrfs, desired).await;
        let nexthops = h.handle.nexthop_ops();
        assert_eq!(nexthops.len(), if all_active { 3 } else { 0 });
        h.handle.set_l3_row_lookup_answer(Some(Err(5)));
        h.handle.edit_next_l3_dump(|dump| dump.routes.clear());
        let handle = h.handle.clone();
        let start = tokio::time::Instant::now();
        h.shutdown().await;
        assert!(start.elapsed() < Duration::from_secs(2));
        assert_eq!(l3_kernel_rows(&handle), (true, true, true), "{all_active}");
        assert_eq!(handle.nexthop_ops(), nexthops);
    }
}

#[tokio::test(start_paused = true)]
async fn one_pass_looks_up_at_most_a_thousand_rows() {
    let mut h = spawn_l3();
    let vrfs = l3_ip_vrfs();
    let mut desired = RemoteIpPrefixTable::new();
    for n in 0..1_500_u32 {
        let prefix = Ipv4Prefix::new(std::net::Ipv4Addr::from(0xcb00_0000 + (n << 8)), 24);
        let entry = RemoteIpPrefixEntry::all_active(
            EvpnIpPrefixValue::V4(prefix),
            vec![ipa("10.0.0.2"), ipa("10.0.0.3")],
            101,
            l3_router_mac(),
        );
        desired.insert_resolved(l3_vrf_id(), entry.unwrap());
    }
    publish_l3(&mut h, 1, &vrfs, desired).await;
    assert_eq!(h.handle.l3_routes().len(), 1_500);
    skip_all_l3(&h);
    publish_l3(&mut h, 2, &vrfs, RemoteIpPrefixTable::new()).await;
    assert_eq!(h.handle.l3_row_lookups().len(), 1_000);
    // The rest follows at once, not at the next periodic read.
    run_for(&mut h, Duration::from_secs(1)).await;
    assert!(h.handle.l3_routes().is_empty());
    h.shutdown().await;
}

/// The second lookup fails or settles nothing. What the first one found still
/// holds, but not once the other route is gone.
#[tokio::test(start_paused = true)]
async fn an_unsettled_lookup_does_not_forget_a_foreign_route() {
    for answer in [Err(libc::EIO), Err(libc::EOPNOTSUPP), Ok(false)] {
        let mut h = spawn_l3();
        let vrfs = l3_ip_vrfs();
        publish_l3(&mut h, 1, &vrfs, l3_desired_prefixes(&vrfs)).await;
        let other = ipa("10.0.0.9");
        h.handle
            .pre_load_l3_route(L3_TABLE_ID, l3_prefix(), L3_IFINDEX, other, false);
        for _ in 0..2 {
            h.handle
                .edit_next_l3_dump(|dump| dump.foreign_routes.clear());
        }
        let paths = l3_all_active_prefixes(vec![ipa("10.0.0.2"), ipa("10.0.0.3")]);
        publish_l3(&mut h, 2, &vrfs, paths).await;
        h.handle.set_l3_row_lookup_answer(Some(answer));
        run_for(&mut h, Duration::from_millis(1_500)).await;
        assert_eq!(h.handle.l3_row_lookups().len(), 2);
        let route = &h.handle.l3_routes()[&(L3_TABLE_ID, l3_prefix())];
        assert_eq!((route.next_hop, route.marked), (other, false), "{answer:?}");

        h.handle.force_remove_l3_route(L3_TABLE_ID, l3_prefix());
        if answer == Err(libc::EIO) {
            h.handle.set_l3_row_lookup_answer(None);
        }
        run_for(&mut h, Duration::from_mins(3)).await;
        let route = &h.handle.l3_routes()[&(L3_TABLE_ID, l3_prefix())];
        assert!(route.marked, "{answer:?}");
        h.shutdown().await;
    }
}

/// A read that cannot place the VRF says nothing about its routes either.
#[tokio::test(start_paused = true)]
async fn an_unverified_vrf_does_not_forget_a_foreign_route() {
    let mut h = spawn_l3();
    let vrfs = l3_ip_vrfs();
    publish_l3(&mut h, 1, &vrfs, l3_desired_prefixes(&vrfs)).await;
    let other = ipa("10.0.0.9");
    h.handle
        .pre_load_l3_route(L3_TABLE_ID, l3_prefix(), L3_IFINDEX, other, false);
    let paths = l3_all_active_prefixes(vec![ipa("10.0.0.2"), ipa("10.0.0.3")]);
    for (generation, verified) in [(2, true), (3, false), (4, false), (5, true)] {
        h.handle.edit_next_l3_dump(move |dump| {
            dump.foreign_routes.clear();
            if !verified {
                dump.verified_scopes.clear();
            }
        });
        publish_l3(&mut h, generation, &vrfs, paths.clone()).await;
        let route = &h.handle.l3_routes()[&(L3_TABLE_ID, l3_prefix())];
        assert_eq!(
            (route.next_hop, route.marked),
            (other, false),
            "{generation}"
        );
        // Past the wait for the next lookup.
        tokio::time::advance(Duration::from_millis(1)).await;
    }
    h.shutdown().await;
}

// Peer-sync and flood rows

async fn install_peer_sync_and_flood(h: &mut Harness) {
    setup_peer_sync(h);
    let mut desired = flood_table(&["10.0.0.2"]);
    desired.set_peer_sync_fdb(vni(100), mac(1), "es0".into());
    h.intent_tx.send(intent(1, bridge_100(), desired)).unwrap();
    wait_for_generation(h, 1).await;
    assert!(!h.handle.kernel_snapshot().local_fdb.is_empty());
    assert!(!h.handle.kernel_flood_dsts(vni(100)).is_empty());
}

fn assert_no_l2_rows(handle: &InMemoryHandle) {
    let left = handle.kernel_snapshot();
    assert!(left.local_fdb.is_empty(), "{:?}", left.local_fdb);
    assert!(handle.kernel_flood_dsts(vni(100)).is_empty());
}

#[tokio::test(start_paused = true)]
async fn withdrawn_peer_sync_and_flood_rows_missing_from_the_read_are_removed() {
    let mut h = Harness::spawn(config());
    install_peer_sync_and_flood(&mut h).await;
    skip_local_and_flood(&h);
    withdraw_l2(&mut h, 2).await;
    run_for(&mut h, Duration::from_mins(3)).await;
    assert_no_l2_rows(&h.handle);
    h.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn peer_sync_and_flood_rows_missing_from_the_shutdown_read_are_removed() {
    let mut h = Harness::spawn(config());
    install_peer_sync_and_flood(&mut h).await;
    skip_local_and_flood(&h);
    let handle = h.handle.clone();
    h.shutdown().await;
    assert_no_l2_rows(&handle);
}

/// Old rows that the first read or the one at the deadline leaves out.
async fn adopted_rows_are_removed(skip_first_read: bool) {
    let mut h = Harness::spawn(config());
    setup_peer_sync(&h);
    for vlan in [None, Some(1)] {
        h.handle
            .pre_load_local_fdb(vni(100), 12, peer_sync_row(mac(1), vlan, true));
    }
    h.handle.pre_load_flood_row(vni(100), ipa("10.0.0.2"), true);
    if skip_first_read {
        skip_local_and_flood(&h);
    }
    withdraw_l2(&mut h, 1).await;
    withdraw_l2(&mut h, 2).await;
    tokio::time::advance(GRACE).await;
    if !skip_first_read {
        skip_local_and_flood(&h);
    }
    withdraw_l2(&mut h, 3).await;
    run_for(&mut h, Duration::from_mins(3)).await;
    assert_no_l2_rows(&h.handle);
    h.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn adopted_peer_sync_and_flood_rows_missing_from_the_reap_read_are_removed() {
    adopted_rows_are_removed(false).await;
}

#[tokio::test(start_paused = true)]
async fn old_peer_sync_and_flood_rows_missing_from_the_first_read_are_removed() {
    adopted_rows_are_removed(true).await;
}

#[tokio::test(start_paused = true)]
async fn adopted_flood_row_waits_for_target_at_deadline_after_restart() {
    let mut h = Harness::spawn(config());
    h.handle.set_probe(
        vni(100),
        InstanceProbe::NotReady {
            reason: "bridge missing".into(),
        },
    );
    h.handle.set_probe_target_resolved(vni(100), false);
    h.handle.pre_load_flood_row(vni(100), ipa("10.0.0.2"), true);
    h.intent_tx
        .send(intent(1, bridge_100(), RemoteMacTable::new()))
        .unwrap();
    wait_for_generation(&mut h, 1).await;
    assert_eq!(
        h.handle.kernel_flood_dsts(vni(100)),
        BTreeSet::from([ipa("10.0.0.2")])
    );

    // The restart-time deadline arrives while the bridge/VXLAN target is
    // missing. An attempt now would fail with LinkNotFound, and the old
    // behavior forgot the adopted receipt and left the kernel row behind.
    h.handle
        .inject_failure_link_not_found(DataplaneOp::RemoveFloodFdb {
            vni: vni(100),
            dst: ipa("10.0.0.2"),
        });
    tokio::time::advance(GRACE + Duration::from_millis(200)).await;
    h.intent_tx
        .send(intent(2, bridge_100(), RemoteMacTable::new()))
        .unwrap();
    wait_for_generation(&mut h, 2).await;
    assert_eq!(
        h.handle.apply_count(),
        0,
        "no reap attempt while the probe cannot resolve the target"
    );
    assert_eq!(
        h.handle.kernel_flood_dsts(vni(100)),
        BTreeSet::from([ipa("10.0.0.2")])
    );

    // The target returns after the takeover window closed. The injected
    // LinkNotFound now fires after a probe resolved the target; the adopted
    // receipt must survive that race and a later pass must retry.
    h.handle.set_probe(vni(100), InstanceProbe::Ready);
    h.handle.set_probe_target_resolved(vni(100), true);
    h.intent_tx
        .send(intent(3, bridge_100(), RemoteMacTable::new()))
        .unwrap();
    wait_for_generation(&mut h, 3).await;
    assert_eq!(
        h.handle.apply_count(),
        1,
        "reap attempted once the target resolved"
    );
    assert_eq!(
        h.handle.kernel_flood_dsts(vni(100)),
        BTreeSet::from([ipa("10.0.0.2")]),
        "LinkNotFound after the probe keeps the adopted receipt and row"
    );

    h.handle.clear_injected_failures();
    h.intent_tx
        .send(intent(4, bridge_100(), RemoteMacTable::new()))
        .unwrap();
    wait_for_generation(&mut h, 4).await;
    assert!(
        h.handle.kernel_flood_dsts(vni(100)).is_empty(),
        "adopted flood row must be reaped once the target returns"
    );
    h.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn old_remote_mac_missing_from_the_first_read_is_removed() {
    let mut h = Harness::spawn(config());
    h.handle.set_probe(vni(100), InstanceProbe::Ready);
    h.handle
        .pre_load_fdb(vni(100), extern_learn_row(mac(1), "10.0.0.2"));
    h.handle
        .omit_remote_fdb_in_next_dump(vni(100), None, mac(1));
    withdraw_l2(&mut h, 1).await;
    withdraw_l2(&mut h, 2).await;
    run_for(&mut h, Duration::from_mins(3)).await;
    assert!(
        h.handle
            .kernel_snapshot()
            .find_fdb(vni(100), mac(1))
            .is_none()
    );
    h.shutdown().await;
}

// False reports of another program's entry

/// The next read shows the bridge's VLAN 1 copy of `m`, static if `fixed`, and
/// only one half of the entry itself: the bridge's if `bridge_half`.
fn skip_half_entry(h: &Harness, m: MacAddress, fixed: bool, bridge_half: bool) {
    h.handle.edit_next_dump(move |snapshot| {
        let mut own = snapshot.find_fdb(vni(100), m).unwrap().clone();
        own.flags.master = false;
        own.flags.self_flag = true;
        snapshot.insert_fdb(vni(100), if bridge_half { master_only_row(m) } else { own });
        let mut copy = master_only_row(m);
        copy.vlan = Some(1);
        copy.flags.noarp = fixed;
        snapshot.insert_fdb(vni(100), copy);
        snapshot.vlan_copies.insert((vni(100), m, 1));
    });
}

#[tokio::test(start_paused = true)]
async fn vlan_copy_of_our_own_entry_is_not_reported() {
    for (fixed, bridge_half) in [(false, false), (true, true), (true, false)] {
        let mut h = Harness::spawn(config());
        h.handle.set_probe(vni(100), InstanceProbe::Ready);
        let desired = |dst| {
            let mut macs = RemoteMacTable::builder();
            macs.insert(vni(100), mac(1), entry(dst, None)).unwrap();
            macs.build()
        };
        h.intent_tx
            .send(intent(1, bridge_100(), desired("10.0.0.2")))
            .unwrap();
        wait_for_generation(&mut h, 1).await;
        skip_half_entry(&h, mac(1), fixed, bridge_half);
        h.intent_tx
            .send(intent(2, bridge_100(), desired("10.0.0.3")))
            .unwrap();
        let report = wait_for_generation(&mut h, 2).await;
        assert_eq!(report.foreign_state_counters.replaces_blocked, 0);
        let dst = |h: &Harness| {
            h.handle
                .kernel_snapshot()
                .find_fdb(vni(100), mac(1))
                .and_then(|row| row.dst)
        };
        assert_eq!(dst(&h), Some(ipa("10.0.0.3")));
        skip_half_entry(&h, mac(1), fixed, bridge_half);
        let report = withdraw_l2(&mut h, 3).await.remove(0);
        assert_eq!(report.foreign_state_counters.replaces_blocked, 0);
        assert_eq!(dst(&h), None);
        h.shutdown().await;
    }
}

/// `adopted`: the first read shows the whole old entry.
async fn wanted_again_after_restart(adopted: bool) {
    let mut h = Harness::spawn(config());
    h.handle.set_probe(vni(100), InstanceProbe::Ready);
    h.handle
        .pre_load_fdb(vni(100), extern_learn_row(mac(1), "10.0.0.2"));
    if adopted {
        withdraw_l2(&mut h, 1).await;
    }
    h.handle.edit_next_dump(|snapshot| {
        snapshot.insert_fdb(vni(100), master_only_row(mac(1)));
    });
    let mut macs = RemoteMacTable::builder();
    macs.insert(vni(100), mac(1), entry("10.0.0.3", None))
        .unwrap();
    h.intent_tx
        .send(intent(2, bridge_100(), macs.build()))
        .unwrap();
    let report = wait_for_generation(&mut h, 2).await;
    assert_eq!(report.foreign_state_counters.replaces_blocked, 0);
    let row = h.handle.kernel_snapshot();
    let row = row.find_fdb(vni(100), mac(1)).unwrap();
    assert_eq!(row.dst, Some(ipa("10.0.0.3")));
    h.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn adopted_mac_wanted_again_is_claimed_without_a_report() {
    wanted_again_after_restart(true).await;
}

#[tokio::test(start_paused = true)]
async fn old_mac_wanted_from_the_start_is_claimed_without_a_report() {
    wanted_again_after_restart(false).await;
}

/// Another program's entry for VLAN 1 blocks the MAC. It is reported once,
/// and looked up once before that.
#[tokio::test(start_paused = true)]
async fn a_foreign_vlan_entry_is_looked_up_once_and_reported() {
    for noarp in [false, true] {
        let mut h = Harness::spawn(config());
        h.handle.set_probe(vni(100), InstanceProbe::Ready);
        let mut row = master_only_row(mac(1));
        row.vlan = Some(1);
        row.flags.noarp = noarp;
        h.handle.pre_load_fdb(vni(100), row);
        let mut reports = 0;
        for generation in 1..=5 {
            h.handle.edit_next_dump(|snapshot| {
                snapshot.vlan_copies.insert((vni(100), mac(1), 1));
            });
            let mut macs = RemoteMacTable::builder();
            macs.insert(vni(100), mac(1), entry("10.0.0.3", None))
                .unwrap();
            h.intent_tx
                .send(intent(generation, bridge_100(), macs.build()))
                .unwrap();
            let report = wait_for_generation(&mut h, generation).await;
            reports += report.foreign_state_counters.replaces_blocked;
        }
        let lookups = h.handle.remote_fdb_lookup_calls();
        assert_eq!((reports, lookups), (1, 1));
        assert_eq!(h.handle.kernel_snapshot().fdb_len(), 1);
        h.shutdown().await;
    }
}

#[tokio::test(start_paused = true)]
async fn a_failed_lookup_delays_the_report_and_the_write() {
    let mut h = Harness::spawn(config());
    h.handle.set_probe(vni(100), InstanceProbe::Ready);
    h.handle
        .pre_load_fdb(vni(100), extern_learn_row(mac(1), "10.0.0.2"));
    h.handle.edit_next_dump(|snapshot| {
        snapshot.insert_fdb(vni(100), master_only_row(mac(1)));
    });
    h.handle.inject_remote_fdb_lookup_failure();
    let mut macs = RemoteMacTable::builder();
    macs.insert(vni(100), mac(1), entry("10.0.0.3", None))
        .unwrap();
    h.intent_tx
        .send(intent(1, bridge_100(), macs.build()))
        .unwrap();
    let report = wait_for_generation(&mut h, 1).await;
    let dst = |h: &Harness| {
        h.handle
            .kernel_snapshot()
            .find_fdb(vni(100), mac(1))
            .unwrap()
            .dst
    };
    assert_eq!(report.foreign_state_counters.replaces_blocked, 0);
    assert_eq!(dst(&h), Some(ipa("10.0.0.2")));
    for report in run_for(&mut h, Duration::from_secs(5)).await {
        assert_eq!(report.foreign_state_counters.replaces_blocked, 0);
    }
    assert_eq!(dst(&h), Some(ipa("10.0.0.3")));
    h.shutdown().await;
}

// Adoption repeats until the cleanup deadline

/// The kernel of a daemon that crashed with an all-active route.
async fn crashed_l3_group() -> InMemoryHandle {
    let mut h = spawn_l3();
    let paths = vec![ipa("10.0.0.2"), ipa("10.0.0.3")];
    publish_l3(&mut h, 1, &l3_ip_vrfs(), l3_all_active_prefixes(paths)).await;
    h.crash()
}

/// Two reads leave the rows out, the third one shows them.
#[tokio::test(start_paused = true)]
async fn old_l3_rows_missing_from_the_first_reads_are_removed() {
    for group in [false, true] {
        // The new daemon reads the nexthops as soon as it runs.
        let old = crashed_l3_group().await;
        let mut h = spawn_l3();
        if group {
            copy_l3_kernel_state(&old, &h.handle);
        } else {
            pre_load_l3_marker_rows(&h.handle);
        }
        for generation in 1..=2 {
            skip_all_l3(&h);
            publish_l3(
                &mut h,
                generation,
                &l3_ip_vrfs(),
                RemoteIpPrefixTable::new(),
            )
            .await;
        }
        // A group that a row still uses waits for the row.
        assert_eq!(h.handle.nexthop_ops().len(), if group { 3 } else { 0 });
        publish_l3(&mut h, 3, &l3_ip_vrfs(), RemoteIpPrefixTable::new()).await;
        assert_eq!(l3_kernel_rows(&h.handle), (true, true, true));
        tokio::time::advance(GRACE).await;
        publish_l3(&mut h, 4, &l3_ip_vrfs(), RemoteIpPrefixTable::new()).await;
        assert_eq!(l3_kernel_rows(&h.handle), (false, false, false));
        run_for(&mut h, Duration::from_mins(3)).await;
        assert!(
            h.handle.nexthop_ops().is_empty(),
            "{:?}",
            h.handle.nexthop_ops()
        );
        h.shutdown().await;
    }
}

/// One MAC, one flood row and one Type 5 route, or nothing.
async fn publish_all(
    h: &mut Harness,
    generation: u64,
    wanted: bool,
) -> rustbgpd_evpn::DataplaneReport {
    let vrfs = l3_ip_vrfs();
    let mut next = l3_intent(generation, vrfs.clone(), RemoteIpPrefixTable::new());
    let intent = Arc::make_mut(&mut next);
    intent.instances = Arc::new(bridge_100());
    if wanted {
        let mut macs = RemoteMacTable::builder();
        macs.insert(vni(100), mac(1), entry("10.0.0.2", None))
            .unwrap();
        let flood = BTreeMap::from([(vni(100), flood_set(&["10.0.0.2"]))]);
        intent.remote_macs = Arc::new(macs.build().with_flood_vteps(flood));
        intent.remote_ip_prefixes = Arc::new(l3_desired_prefixes(&vrfs));
    }
    h.intent_tx.send(next).unwrap();
    wait_for_generation(h, generation).await
}

/// A late adoption neither moves the deadline nor takes a wanted row away.
#[tokio::test(start_paused = true)]
async fn rows_found_late_are_claimed_or_removed_at_the_first_deadline() {
    for wanted in [false, true] {
        let mut h = spawn_l3();
        h.handle.set_probe(vni(100), InstanceProbe::Ready);
        publish_all(&mut h, 1, false).await;
        tokio::time::advance(GRACE - Duration::from_secs(1)).await;
        h.handle
            .pre_load_fdb(vni(100), extern_learn_row(mac(1), "10.0.0.2"));
        h.handle.pre_load_flood_row(vni(100), ipa("10.0.0.2"), true);
        pre_load_l3_marker_rows(&h.handle);
        publish_all(&mut h, 2, false).await;
        publish_all(&mut h, 3, wanted).await;
        tokio::time::advance(Duration::from_secs(1)).await;
        publish_all(&mut h, 4, wanted).await;
        let kernel = h.handle.kernel_snapshot();
        assert_eq!(kernel.find_fdb(vni(100), mac(1)).is_some(), wanted);
        assert_eq!(l3_kernel_rows(&h.handle), (wanted, wanted, wanted));
        assert_eq!(h.handle.kernel_flood_dsts(vni(100)).is_empty(), !wanted);

        if !wanted {
            // No pass adopts after the deadline, or reads for it.
            let reads = h.handle.l3_adoption_dump_calls();
            h.handle
                .pre_load_fdb(vni(100), extern_learn_row(mac(1), "10.0.0.2"));
            h.handle.pre_load_flood_row(vni(100), ipa("10.0.0.2"), true);
            pre_load_l3_marker_rows(&h.handle);
            for generation in 5..8 {
                publish_all(&mut h, generation, false).await;
            }
            let kernel = h.handle.kernel_snapshot();
            assert!(kernel.find_fdb(vni(100), mac(1)).is_some());
            assert!(!h.handle.kernel_flood_dsts(vni(100)).is_empty());
            assert_eq!(l3_kernel_rows(&h.handle), (true, true, true));
            assert_eq!(h.handle.l3_adoption_dump_calls(), reads);
        }
        h.shutdown().await;
    }
}

/// Another program's rows with our marks stand where ours were. Once we gave
/// up our own, the next reads must not adopt them.
#[tokio::test(start_paused = true)]
async fn rows_that_replaced_ours_are_not_adopted() {
    for while_wanted in [false, true] {
        let mut h = spawn_l3();
        h.handle.set_probe(vni(100), InstanceProbe::Ready);
        publish_all(&mut h, 1, true).await;
        let other = ipa("10.0.0.9");
        let replace_l3 = |h: &Harness, marked| {
            let hop = ipa("10.0.0.2");
            h.handle
                .pre_load_l3_route(L3_TABLE_ID, l3_prefix(), L3_IFINDEX, other, marked);
            h.handle
                .pre_load_l3_neighbor(L3_IFINDEX, hop, l3_r2_mac(9), marked);
            h.handle
                .pre_load_l3_vxlan_fdb(L3_IFINDEX, l3_router_mac(), other, marked);
        };
        h.handle
            .pre_load_fdb(vni(100), foreign_fdb_entry(mac(1), "10.0.0.9"));
        replace_l3(&h, !while_wanted);
        publish_all(&mut h, 2, while_wanted).await;
        replace_l3(&h, true);
        publish_all(&mut h, 3, false).await;
        h.handle
            .pre_load_fdb(vni(100), extern_learn_row(mac(1), "10.0.0.9"));
        h.handle.pre_load_flood_row(vni(100), ipa("10.0.0.2"), true);
        publish_all(&mut h, 4, false).await;
        run_for(&mut h, Duration::from_mins(3)).await;
        let kernel = h.handle.kernel_snapshot();
        let row = kernel.find_fdb(vni(100), mac(1)).expect("MAC");
        assert_eq!(row.dst, Some(other));
        assert!(!h.handle.kernel_flood_dsts(vni(100)).is_empty());
        assert_eq!(l3_kernel_rows(&h.handle), (true, true, true));
        h.shutdown().await;
    }
}

/// The same when the reply to our last write there was lost, also for a key
/// at which we never had a record.
#[tokio::test(start_paused = true)]
async fn rows_that_replaced_ours_after_a_lost_reply_are_not_adopted() {
    for write in ["add peer", "remove peer", "add MAC"] {
        let mut h = Harness::spawn(config());
        h.handle.set_probe(vni(100), InstanceProbe::Ready);
        setup_peer_sync(&h);
        let (m, vlan) = (mac(1), None);
        let mut desired = RemoteMacTable::new();
        let lost = match write {
            "add MAC" => {
                let mut macs = RemoteMacTable::builder();
                macs.insert(vni(100), m, entry("10.0.0.2", None)).unwrap();
                desired = macs.build();
                DataplaneOp::AddRemoteFdb {
                    vni: vni(100),
                    mac: m,
                    vlan,
                    dst: ipa("10.0.0.2"),
                }
            }
            "add peer" => {
                desired.set_peer_sync_fdb(vni(100), m, "es0".into());
                DataplaneOp::AddPeerSyncFdb {
                    vni: vni(100),
                    mac: m,
                    vlan,
                    ifindex: 12,
                }
            }
            _ => {
                install_peer_sync_and_flood(&mut h).await;
                DataplaneOp::RemovePeerSyncFdb {
                    vni: vni(100),
                    mac: m,
                    vlan,
                    ifindex: 12,
                }
            }
        };
        h.handle.inject_lost_reply(lost, true);
        h.intent_tx.send(intent(2, bridge_100(), desired)).unwrap();
        wait_for_generation(&mut h, 2).await;
        if write == "add MAC" {
            h.handle
                .pre_load_fdb(vni(100), extern_learn_row(m, "10.0.0.9"));
        } else {
            for vlan in [None, Some(1)] {
                h.handle
                    .pre_load_local_fdb(vni(100), 13, peer_sync_row(m, vlan, true));
            }
        }
        withdraw_l2(&mut h, 3).await;
        run_for(&mut h, Duration::from_mins(3)).await;
        let kernel = h.handle.kernel_snapshot();
        if write == "add MAC" {
            assert!(kernel.find_fdb(vni(100), m).is_some());
        } else {
            assert_eq!(kernel.local_fdb.len(), 2, "{write}");
        }
        h.shutdown().await;
    }
}

#[tokio::test(start_paused = true)]
async fn own_rows_are_not_adopted() {
    let mut h = spawn_l3();
    h.handle.set_probe(vni(100), InstanceProbe::Ready);
    for generation in 1..=2 {
        let report = publish_all(&mut h, generation, true).await;
        assert_eq!(report.fdb_nhg_drift_counters.single_dst_adopted, 0);
        assert_eq!(report.l3_adoption_counters, L3AdoptionCounters::default());
    }
    h.shutdown().await;

    let mut h = spawn_l3();
    let paths = l3_all_active_prefixes(vec![ipa("10.0.0.2"), ipa("10.0.0.3")]);
    for generation in 1..=2 {
        h.intent_tx
            .send(l3_intent(generation, l3_ip_vrfs(), paths.clone()))
            .unwrap();
        let report = wait_for_generation(&mut h, generation).await;
        assert_eq!(report.l3_adoption_counters, L3AdoptionCounters::default());
    }
    h.shutdown().await;
}

// Writes without a reply

#[tokio::test(start_paused = true)]
async fn writes_without_a_reply_are_settled_by_a_read_that_skips_their_row() {
    let (m, vlan, ifindex) = (mac(1), None, 12);
    let add_peer = DataplaneOp::AddPeerSyncFdb {
        vni: vni(100),
        mac: m,
        vlan,
        ifindex,
    };
    let remove_peer = DataplaneOp::RemovePeerSyncFdb {
        vni: vni(100),
        mac: m,
        vlan,
        ifindex,
    };
    let dst = ipa("10.0.0.2");
    let add_flood = DataplaneOp::AddFloodFdb { vni: vni(100), dst };
    let remove_flood = DataplaneOp::RemoveFloodFdb { vni: vni(100), dst };
    for (op, applied, removal) in [
        (add_peer.clone(), true, false),
        (add_peer, false, false),
        (add_flood.clone(), true, false),
        (add_flood, false, false),
        (remove_peer, false, true),
        (remove_flood, false, true),
    ] {
        let mut h = Harness::spawn(config());
        if removal {
            install_peer_sync_and_flood(&mut h).await;
            h.handle.inject_lost_reply(op.clone(), applied);
            withdraw_l2(&mut h, 2).await;
        } else {
            h.handle.inject_lost_reply(op.clone(), applied);
            setup_peer_sync(&h);
            let mut desired = flood_table(&["10.0.0.2"]);
            desired.set_peer_sync_fdb(vni(100), mac(1), "es0".into());
            h.intent_tx.send(intent(1, bridge_100(), desired)).unwrap();
            // The read that settles the write skips the row.
            skip_local_and_flood(&h);
            wait_for_generation(&mut h, 1).await;
            run_for(&mut h, Duration::from_secs(30)).await;
            let wrote = h.handle.kernel_snapshot();
            assert!(!wrote.local_fdb.is_empty(), "{op:?} {applied}");
            assert!(wrote.flood(vni(100)).is_some(), "{op:?} {applied}");
        }
        for _ in 0..2 {
            skip_local_and_flood(&h);
        }
        withdraw_l2(&mut h, 3).await;
        run_for(&mut h, Duration::from_mins(3)).await;
        let left = h.handle.kernel_snapshot();
        assert!(left.local_fdb.is_empty(), "{op:?} {applied}");
        assert!(left.flood(vni(100)).is_none(), "{op:?} {applied}");
        h.shutdown().await;
    }
}

/// After the deadline nothing is adopted, so the record of the write itself
/// must lead to the row.
#[tokio::test(start_paused = true)]
async fn a_late_peer_sync_write_without_a_reply_is_removed_after_a_skipping_read() {
    let mut h = Harness::spawn(config());
    setup_peer_sync(&h);
    withdraw_l2(&mut h, 1).await;
    tokio::time::advance(GRACE + Duration::from_secs(1)).await;
    withdraw_l2(&mut h, 2).await;
    let lost = DataplaneOp::AddPeerSyncFdb {
        vni: vni(100),
        mac: mac(1),
        vlan: None,
        ifindex: 12,
    };
    h.handle.inject_lost_reply(lost, true);
    let mut desired = RemoteMacTable::new();
    desired.set_peer_sync_fdb(vni(100), mac(1), "es0".into());
    h.intent_tx.send(intent(3, bridge_100(), desired)).unwrap();
    wait_for_generation(&mut h, 3).await;
    assert!(!h.handle.kernel_snapshot().local_fdb.is_empty());
    skip_local_and_flood(&h);
    withdraw_l2(&mut h, 4).await;
    run_for(&mut h, Duration::from_mins(3)).await;
    assert_no_l2_rows(&h.handle);
    h.shutdown().await;
}

// Entries of other programs

fn flood_on_two_vnis() -> RemoteMacTable {
    let mut macs = RemoteMacTable::builder();
    macs.insert(vni(100), mac(1), entry("10.0.0.2", None))
        .unwrap();
    let dsts = flood_set(&["10.0.0.2", "10.0.0.3"]);
    let flood = [100, 200].map(|on| (vni(on), dsts.clone()));
    macs.build().with_flood_vteps(BTreeMap::from(flood))
}

/// The next read leaves out both flood entries and MAC 1.
fn skip_two_vnis(h: &Harness) {
    h.handle.edit_next_dump(|snapshot| {
        for (on, dst) in [(100, 2), (100, 3), (200, 2), (200, 3)] {
            snapshot.remove_flood_row(vni(on), ipa(&format!("10.0.0.{dst}")));
        }
    });
    h.handle
        .omit_remote_fdb_in_next_dump(vni(100), None, mac(1));
}

/// Shutdown waits once for a device that does not answer, not once per VNI,
/// destination or MAC. Either the lookup or the delete after it is silent.
#[tokio::test(start_paused = true)]
async fn shutdown_waits_once_for_flood_entries_missing_from_the_read() {
    for silent_delete in [false, true] {
        let mut h = Harness::spawn(ReconcileActorConfig {
            drain_timeout: Duration::from_mins(10),
            ..config()
        });
        for on in [100, 200] {
            h.handle.set_probe(vni(on), InstanceProbe::Ready);
        }
        h.intent_tx
            .send(intent(1, two_vni_instances(), flood_on_two_vnis()))
            .unwrap();
        wait_for_generation(&mut h, 1).await;
        skip_two_vnis(&h);
        if silent_delete {
            h.handle.inject_failure_unanswered(None, "silent device");
        } else {
            h.handle.set_silent_removals(Some((vni(100), false)));
        }
        let (applies, lookups) = (h.handle.apply_count(), h.handle.remote_fdb_lookup_calls());
        h.shutdown.cancel();
        h.actor_join.await.unwrap();
        assert_eq!(h.handle.remote_fdb_lookup_calls() - lookups, 1);
        let tried = h.handle.apply_count() - applies;
        assert_eq!(tried, usize::from(silent_delete));
        for on in [100, 200] {
            assert_eq!(h.handle.kernel_flood_dsts(vni(on)).len(), 2);
        }
    }
}

/// In a normal pass, the first lookup without an answer holds back the others.
/// The next pass starts with the VNI that has not been tried.
#[tokio::test(start_paused = true)]
async fn a_silent_flood_lookup_holds_the_other_removals_for_one_pass() {
    let mut h = Harness::spawn(config());
    for on in [100, 200] {
        h.handle.set_probe(vni(on), InstanceProbe::Ready);
    }
    let desired = flood_on_two_vnis();
    h.intent_tx
        .send(intent(1, two_vni_instances(), desired.clone()))
        .unwrap();
    wait_for_generation(&mut h, 1).await;
    h.handle.set_silent_removals(Some((vni(100), false)));
    let lookups = h.handle.remote_fdb_lookup_calls();
    for _ in 0..2 {
        skip_two_vnis(&h);
    }
    let flood = BTreeMap::new();
    h.intent_tx
        .send(intent(
            2,
            two_vni_instances(),
            desired.with_flood_vteps(flood),
        ))
        .unwrap();
    tokio::time::sleep(Duration::from_secs(29)).await;
    assert_eq!(h.handle.silent_waits().len(), 1);
    // The next pass waits again, but only after its lookup for VNI 200.
    tokio::time::sleep(Duration::from_secs(35)).await;
    assert!(h.handle.kernel_flood_dsts(vni(200)).is_empty());
    assert_eq!(h.handle.kernel_flood_dsts(vni(100)).len(), 2);
    assert_eq!(h.handle.remote_fdb_lookup_calls() - lookups, 3);
    h.handle.set_silent_removals(None);
    tokio::time::sleep(Duration::from_mins(3)).await;
    assert!(h.handle.kernel_flood_dsts(vni(100)).is_empty());
    h.shutdown().await;
}

/// The device of an old flood row goes away before the cleanup. The adopted
/// receipt is kept without attempts while the target is unresolved and the
/// row is reaped once the target returns.
#[tokio::test(start_paused = true)]
async fn a_flood_reap_without_a_device_waits_for_it_to_return() {
    let dst = ipa("10.0.0.2");
    for gone_before_read in [false, true] {
        let mut h = Harness::spawn(config());
        h.handle.pre_load_flood_row(vni(100), dst, true);
        withdraw_l2(&mut h, 1).await;
        if gone_before_read {
            h.handle.set_remote_fdb_lookup_missing_vni(vni(100), true);
            skip_local_and_flood(&h);
        } else {
            h.handle
                .inject_failure_link_not_found(DataplaneOp::RemoveFloodFdb { vni: vni(100), dst });
        }
        h.handle.set_probe(
            vni(100),
            InstanceProbe::NotReady {
                reason: "bridge missing".into(),
            },
        );
        h.handle.set_probe_target_resolved(vni(100), false);
        tokio::time::advance(GRACE).await;
        withdraw_l2(&mut h, 2).await;
        h.handle.set_remote_fdb_lookup_missing_vni(vni(100), false);
        h.handle.clear_injected_failures();
        h.handle.set_probe(vni(100), InstanceProbe::Ready);
        h.handle.set_probe_target_resolved(vni(100), true);
        h.handle.pre_load_flood_row(vni(100), dst, true);
        run_for(&mut h, Duration::from_mins(3)).await;
        assert_eq!(
            h.handle.kernel_flood_dsts(vni(100)),
            BTreeSet::new(),
            "{gone_before_read}"
        );
        h.shutdown().await;
    }
}

/// Another program's append takes over the whole flood entry. A read that
/// leaves the entry out must not lead to a delete from it.
#[tokio::test(start_paused = true)]
async fn a_replaced_flood_entry_missing_from_the_read_is_kept() {
    let both = flood_set(&["10.0.0.2", "10.0.0.9"]);
    for (adopted, shutdown) in [(true, false), (false, false), (false, true)] {
        let mut h = Harness::spawn(config());
        h.handle.set_probe(vni(100), InstanceProbe::Ready);
        if adopted {
            h.handle.pre_load_flood_row(vni(100), ipa("10.0.0.2"), true);
            withdraw_l2(&mut h, 1).await;
            tokio::time::advance(GRACE).await;
        } else {
            let desired = flood_table(&["10.0.0.2"]);
            h.intent_tx.send(intent(1, bridge_100(), desired)).unwrap();
            wait_for_generation(&mut h, 1).await;
        }
        h.handle
            .pre_load_flood_row(vni(100), ipa("10.0.0.9"), false);
        h.handle.edit_next_dump(|snapshot| {
            snapshot.remove_flood_row(vni(100), ipa("10.0.0.2"));
            snapshot.remove_flood_row(vni(100), ipa("10.0.0.9"));
        });
        let handle = h.handle.clone();
        if !shutdown {
            withdraw_l2(&mut h, 2).await;
            assert_eq!(handle.remote_fdb_lookup_calls(), 1);
            run_for(&mut h, Duration::from_mins(3)).await;
            assert_eq!(handle.kernel_flood_dsts(vni(100)), both, "{adopted}");
        }
        h.shutdown().await;
        let left = handle.kernel_flood_dsts(vni(100));
        assert_eq!(left, both, "{adopted} {shutdown}");
    }
}

/// The cleanup deadline passes while the same pass waits for another lookup.
#[tokio::test(start_paused = true)]
async fn a_replaced_flood_entry_is_kept_when_the_deadline_passes_during_lookups() {
    let mut h = Harness::spawn(config());
    h.handle.set_probe(vni(100), InstanceProbe::Ready);
    h.handle.pre_load_flood_row(vni(100), ipa("10.0.0.2"), true);
    withdraw_l2(&mut h, 1).await;
    tokio::time::advance(GRACE - Duration::from_secs(1)).await;
    h.handle
        .pre_load_flood_row(vni(100), ipa("10.0.0.9"), false);
    h.handle.edit_next_dump(|snapshot| {
        snapshot.remove_flood_row(vni(100), ipa("10.0.0.2"));
        snapshot.remove_flood_row(vni(100), ipa("10.0.0.9"));
        let mut copy = master_only_row(mac(1));
        copy.vlan = Some(1);
        snapshot.insert_fdb(vni(100), copy);
        snapshot.vlan_copies.insert((vni(100), mac(1), 1));
    });
    h.handle
        .set_remote_fdb_lookup_delay(Some(Duration::from_secs(2)));
    let mut macs = RemoteMacTable::builder();
    macs.insert(vni(100), mac(1), entry("10.0.0.3", None))
        .unwrap();
    h.intent_tx
        .send(intent(2, bridge_100(), macs.build()))
        .unwrap();
    run_for(&mut h, Duration::from_mins(3)).await;
    assert_eq!(
        h.handle.kernel_flood_dsts(vni(100)),
        flood_set(&["10.0.0.2", "10.0.0.9"])
    );
    h.shutdown().await;
}

/// Without an answer, neither the destinations nor their records go away.
#[tokio::test(start_paused = true)]
async fn a_failed_flood_lookup_delays_the_removal() {
    // ENOTSUP: a kernel without single-entry reads.
    for (adopted, errno) in [
        (true, None),
        (false, None),
        (true, Some(95)),
        (false, Some(95)),
    ] {
        let mut h = Harness::spawn(config());
        h.handle.set_probe(vni(100), InstanceProbe::Ready);
        let wanted = ["10.0.0.2", "10.0.0.3"];
        if adopted {
            for dst in wanted {
                h.handle.pre_load_flood_row(vni(100), ipa(dst), true);
            }
            withdraw_l2(&mut h, 1).await;
            tokio::time::advance(GRACE).await;
        } else {
            let desired = flood_table(&wanted);
            h.intent_tx.send(intent(1, bridge_100(), desired)).unwrap();
            wait_for_generation(&mut h, 1).await;
        }
        h.handle.set_remote_fdb_lookup_errno(errno);
        if errno.is_none() {
            h.handle.inject_remote_fdb_lookup_failure();
        }
        h.handle.edit_next_dump(move |snapshot| {
            for dst in wanted {
                snapshot.remove_flood_row(vni(100), ipa(dst));
            }
        });
        withdraw_l2(&mut h, 2).await;
        assert_eq!(h.handle.kernel_flood_dsts(vni(100)), flood_set(&wanted));
        // The next reads are complete.
        run_for(&mut h, Duration::from_mins(3)).await;
        assert!(h.handle.kernel_flood_dsts(vni(100)).is_empty());
        h.shutdown().await;
    }
}

#[tokio::test(start_paused = true)]
async fn a_flood_reap_without_a_row_in_the_read_leaves_other_destinations() {
    let mut h = Harness::spawn(config());
    h.handle.set_probe(vni(100), InstanceProbe::Ready);
    h.handle.pre_load_flood_row(vni(100), ipa("10.0.0.2"), true);
    h.intent_tx
        .send(intent(1, bridge_100(), flood_table(&[])))
        .unwrap();
    wait_for_generation(&mut h, 1).await;
    // Written by another program with the same mark, after our last look.
    h.handle.pre_load_flood_row(vni(100), ipa("10.0.0.9"), true);
    h.handle.edit_next_dump(|snapshot| {
        snapshot.remove_flood_row(vni(100), ipa("10.0.0.2"));
        snapshot.remove_flood_row(vni(100), ipa("10.0.0.9"));
    });
    tokio::time::advance(GRACE).await;
    withdraw_l2(&mut h, 2).await;
    assert_eq!(
        h.handle.kernel_flood_dsts(vni(100)),
        flood_set(&["10.0.0.9"])
    );
    h.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn peer_sync_claim_ends_with_its_port_or_another_row() {
    for port_gone in [false, true] {
        let mut h = Harness::spawn(config());
        install_peer_sync_and_flood(&mut h).await;
        if port_gone {
            h.handle.remove_bridge_port("es0");
            h.handle
                .edit_next_dump(|snapshot| snapshot.local_fdb.clear());
        } else {
            for vlan in [None, Some(1)] {
                h.handle
                    .pre_load_local_fdb(vni(100), 13, peer_sync_row(mac(1), vlan, true));
            }
        }
        let mut reports = withdraw_l2(&mut h, 2).await;
        reports.extend(withdraw_l2(&mut h, 3).await);
        reports.extend(run_for(&mut h, Duration::from_mins(3)).await);
        for report in reports {
            assert!(report.failed.is_empty(), "{:?}", report.failed);
        }
        assert_eq!(h.handle.kernel_snapshot().local_fdb.len(), 2);
        h.shutdown().await;
    }
}
