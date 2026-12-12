//! A full read can leave out a live entry. The actor must neither forget the
//! entry nor report it as another program's.

use super::*;
use rustbgpd_evpn_linux::in_memory::InMemoryL3RouteTargets;

const GRACE: Duration = Duration::from_secs(10);

fn config() -> ReconcileActorConfig {
    ReconcileActorConfig {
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

async fn run_for(h: &mut Harness, time: Duration) -> Vec<rustbgpd_evpn::DataplaneReport> {
    let end = tokio::time::Instant::now() + time;
    let mut reports = Vec::new();
    while let Ok(Some(report)) = tokio::time::timeout_at(end, h.report_rx.recv()).await {
        reports.push(report);
    }
    reports
}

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
