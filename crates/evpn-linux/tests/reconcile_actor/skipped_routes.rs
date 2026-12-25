//! A full route read can leave out a live route. The actor keeps a missing
//! route until the kernel confirms that it is gone, or three complete reads
//! in a row missed it.

use std::collections::HashMap;

use super::*;
use rustbgpd_evpn::IpVrfRouteDump;
use rustbgpd_evpn::ip_vrf::{LocalIpRouteObservation, RouteSource};
use rustbgpd_evpn_linux::RoutePresence::{Gone, Present, Unproven};
use tokio::time::Instant;

/// `count` routes 10.0.0.0/24, 10.0.1.0/24 and so on.
fn prefixes(count: u32) -> Vec<EvpnIpPrefixValue> {
    (0..count)
        .map(|i| EvpnIpPrefixValue::V4(Ipv4Prefix::new((0x0a00_0000 | i << 8).into(), 24)))
        .collect()
}

fn kernel_has(h: &Harness, prefixes: &[EvpnIpPrefixValue]) {
    kernel_has_via(h, prefixes, None);
}

fn kernel_has_via(h: &Harness, prefixes: &[EvpnIpPrefixValue], via: Option<IpAddr>) {
    let rows = prefixes
        .iter()
        .map(|&prefix| LocalIpRouteObservation {
            vrf_id: l3_vrf_id(),
            prefix,
            source: RouteSource::Static,
            via,
            metric: 0,
        })
        .collect();
    h.handle.set_ip_vrf_routes(IpVrfRouteDump {
        observations: HashMap::from([(l3_vrf_id(), rows)]),
        filter_counts: HashMap::new(),
    });
}

/// Routes in `report`, or `None` if the pass had no complete read.
fn reported(report: &rustbgpd_evpn::DataplaneReport) -> Option<usize> {
    let routes = report.ip_vrf_routes.as_ref()?;
    Some(routes.observations[&l3_vrf_id()].len())
}

/// Force a pass and return how many routes it reports.
async fn read(h: &mut Harness, generation: u64) -> Option<usize> {
    h.intent_tx
        .send(l3_intent(
            generation,
            l3_ip_vrfs(),
            RemoteIpPrefixTable::new(),
        ))
        .unwrap();
    reported(&wait_for_generation(h, generation).await)
}

/// An actor that has reported `prefixes`.
async fn harness_with(prefixes: &[EvpnIpPrefixValue]) -> Harness {
    let mut h = spawn_l3_harness();
    kernel_has(&h, prefixes);
    assert_eq!(read(&mut h, 1).await, Some(prefixes.len()));
    h
}

/// Let the actor run on its own timers until it reports no route.
async fn until_withdrawn(h: &mut Harness, limit: Duration) -> Duration {
    let start = Instant::now();
    tokio::time::timeout(limit, async {
        while reported(&h.report_rx.recv().await.unwrap()) != Some(0) {}
    })
    .await
    .expect("routes are still reported");
    start.elapsed()
}

#[tokio::test(start_paused = true)]
async fn a_lookup_decides_about_a_missing_route() {
    let mut h = harness_with(&prefixes(1)).await;
    kernel_has(&h, &[]);
    h.handle.set_route_lookup_answer(Present, Duration::ZERO);
    for generation in 2..8 {
        assert_eq!(read(&mut h, generation).await, Some(1));
    }
    h.handle.set_route_lookup_answer(Gone, Duration::ZERO);
    assert_eq!(read(&mut h, 8).await, Some(0));
    assert_eq!(h.handle.route_lookups().len(), 7);
    h.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn three_reads_in_a_row_withdraw_an_unproven_route() {
    let all = prefixes(1);
    let mut h = harness_with(&all).await;
    h.handle.set_route_lookup_answer(Unproven, Duration::ZERO);
    kernel_has(&h, &[]);
    assert_eq!(read(&mut h, 2).await, Some(1));
    assert_eq!(read(&mut h, 3).await, Some(1));
    // A read with the route starts the count again.
    kernel_has(&h, &all);
    assert_eq!(read(&mut h, 4).await, Some(1));
    kernel_has(&h, &[]);
    assert_eq!(read(&mut h, 5).await, Some(1));
    assert_eq!(read(&mut h, 6).await, Some(1));
    // A failed read is no read without the route.
    h.handle.inject_route_observation_failure();
    assert_eq!(read(&mut h, 7).await, None);
    assert_eq!(read(&mut h, 8).await, Some(0));
    h.shutdown().await;
}

/// Only reads in a row count: a route that came back, or that a lookup
/// found, starts again at zero.
#[tokio::test(start_paused = true)]
async fn the_count_starts_again_after_a_read_or_lookup_with_the_route() {
    let all = prefixes(2);
    let mut h = harness_with(&all).await;
    h.handle.set_route_lookup_answer(Unproven, Duration::ZERO);
    kernel_has(&h, &[]);
    assert_eq!(read(&mut h, 2).await, Some(2));
    assert_eq!(read(&mut h, 3).await, Some(2));
    // Route 0 is back while route 1 is still missing.
    kernel_has(&h, &all[..1]);
    assert_eq!(read(&mut h, 4).await, Some(1));
    kernel_has(&h, &[]);
    assert_eq!(read(&mut h, 5).await, Some(1));
    assert_eq!(read(&mut h, 6).await, Some(1));
    h.handle.set_route_lookup_answer(Present, Duration::ZERO);
    assert_eq!(read(&mut h, 7).await, Some(1));
    h.handle.set_route_lookup_answer(Unproven, Duration::ZERO);
    assert_eq!(read(&mut h, 8).await, Some(1));
    h.shutdown().await;
}

/// Once the open route is back, the actor owes no further read.
#[tokio::test(start_paused = true)]
async fn extra_reads_stop_when_the_route_is_back() {
    let all = prefixes(1);
    let mut h = harness_with(&all).await;
    h.handle.set_route_lookup_answer(Unproven, Duration::ZERO);
    kernel_has(&h, &[]);
    assert_eq!(read(&mut h, 2).await, Some(1));
    kernel_has(&h, &all);
    assert_eq!(read(&mut h, 3).await, Some(1));
    let reads = h.handle.route_observation_reads();
    tokio::time::sleep(Duration::from_secs(20)).await;
    assert_eq!(h.handle.route_observation_reads(), reads);
    h.shutdown().await;
}

/// The route got another gateway while a read skipped it. The old gateway
/// must not stay until the next event or periodic read.
#[tokio::test(start_paused = true)]
async fn a_route_found_by_a_lookup_is_read_again_soon() {
    let all = prefixes(1);
    let mut h = harness_with(&all).await;
    h.handle.set_route_lookup_answer(Present, Duration::ZERO);
    kernel_has(&h, &[]);
    assert_eq!(read(&mut h, 2).await, Some(1));
    let via = Some("192.0.2.9".parse().unwrap());
    kernel_has_via(&h, &all, via);
    let report = tokio::time::timeout(Duration::from_secs(1), h.report_rx.recv())
        .await
        .expect("no further read")
        .unwrap();
    let routes = report.ip_vrf_routes.unwrap();
    assert_eq!(routes.observations[&l3_vrf_id()][0].via, via);
    h.shutdown().await;
}

/// Every read skips routes that every lookup finds. They stay, and the
/// extra reads back off, also with more routes than one pass asks about.
#[tokio::test(start_paused = true)]
async fn routes_that_no_read_shows_do_not_loop() {
    for count in [1, 10_001] {
        let mut h = harness_with(&prefixes(count)).await;
        h.handle.set_route_lookup_answer(Present, Duration::ZERO);
        kernel_has(&h, &[]);
        let all = Some(count as usize);
        assert_eq!(read(&mut h, 2).await, all);
        let reads = h.handle.route_observation_reads();
        let _ = tokio::time::timeout(Duration::from_mins(1), async {
            loop {
                assert_eq!(reported(&h.report_rx.recv().await.unwrap()), all);
            }
        })
        .await;
        let reads = h.handle.route_observation_reads() - reads;
        assert!(
            (10..40).contains(&reads),
            "{count} routes: {reads} reads in one minute"
        );
        h.shutdown().await;
    }
}

/// One route is found again and again, so the reads have backed off. That
/// must not delay the withdrawal of another route.
#[tokio::test(start_paused = true)]
async fn a_found_route_does_not_delay_a_withdrawal() {
    let all = prefixes(2);
    let mut h = harness_with(&all).await;
    h.handle.set_found_route(all[0]);
    h.handle.set_route_lookup_answer(Unproven, Duration::ZERO);
    kernel_has(&h, &all[1..]);
    assert_eq!(read(&mut h, 2).await, Some(2));
    tokio::time::sleep(Duration::from_mins(1)).await;
    while h.report_rx.try_recv().is_ok() {}
    kernel_has(&h, &[]);
    assert_eq!(read(&mut h, 3).await, Some(2));
    let start = Instant::now();
    while reported(&h.report_rx.recv().await.unwrap()) != Some(1) {}
    let elapsed = start.elapsed();
    assert!(elapsed < Duration::from_secs(1), "took {elapsed:?}");
    h.shutdown().await;
}

/// Two metrics give one prefix two rows. They are one lookup and one count.
#[tokio::test(start_paused = true)]
async fn several_rows_of_one_prefix_count_once() {
    let one = prefixes(1);
    let mut h = harness_with(&[one[0]; 3]).await;
    kernel_has(&h, &[]);
    h.handle.set_route_lookup_answer(Unproven, Duration::ZERO);
    assert_eq!(read(&mut h, 2).await, Some(3));
    assert_eq!(h.handle.route_lookups(), one);
    h.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn many_deleted_routes_are_withdrawn_within_seconds() {
    let all = prefixes(50_000);
    let mut h = harness_with(&all).await;
    kernel_has(&h, &[]);
    h.handle.set_route_lookup_answer(Gone, Duration::ZERO);
    assert_eq!(read(&mut h, 2).await, Some(40_000), "lookups per pass");
    let elapsed = until_withdrawn(&mut h, Duration::from_mins(1)).await;
    assert!(elapsed < Duration::from_secs(5), "took {elapsed:?}");
    assert!(h.handle.route_lookups() == all, "one lookup for each route");
    h.shutdown().await;
}

/// Were a route over the limit counted as missed, it would be withdrawn
/// after fewer than three lookups.
#[tokio::test(start_paused = true)]
async fn routes_over_the_lookup_limit_do_not_count_as_missed() {
    let all = prefixes(25_000);
    let mut h = harness_with(&all).await;
    kernel_has(&h, &[]);
    h.handle.set_route_lookup_answer(Unproven, Duration::ZERO);
    assert_eq!(read(&mut h, 2).await, Some(all.len()));
    let elapsed = until_withdrawn(&mut h, Duration::from_mins(1)).await;
    assert!(elapsed < Duration::from_secs(5), "took {elapsed:?}");
    let lookups = h.handle.route_lookups();
    assert_eq!(lookups.len(), 3 * all.len());
    // The second pass goes on where the first one stopped.
    assert!(lookups[..all.len()] == all, "the next pass started over");
    h.shutdown().await;
}

/// No lookup gets an answer. Each pass spends one timeout, the next pass
/// asks about another route, and the passes back off.
#[tokio::test(start_paused = true)]
async fn unanswered_lookups_back_off_and_move_on() {
    let all = prefixes(5);
    let mut h = harness_with(&all).await;
    kernel_has(&h, &[]);
    h.handle
        .set_route_lookup_answer(Unproven, Duration::from_secs(1));
    let reads = h.handle.route_observation_reads();
    let intent = l3_intent(2, l3_ip_vrfs(), RemoteIpPrefixTable::new());
    h.intent_tx.send(intent).unwrap();
    let elapsed = until_withdrawn(&mut h, Duration::from_mins(5)).await;
    assert_eq!(h.handle.route_lookups(), all.repeat(3));
    assert_eq!(h.handle.route_observation_reads() - reads, 15);
    assert!(elapsed > Duration::from_secs(45), "took only {elapsed:?}");
    h.shutdown().await;
}

/// The actor still owes an open route another read when reads start to fail.
#[tokio::test(start_paused = true)]
async fn failed_reads_with_an_open_route_do_not_loop() {
    let mut h = harness_with(&prefixes(1)).await;
    kernel_has(&h, &[]);
    h.handle.set_route_lookup_answer(Unproven, Duration::ZERO);
    assert_eq!(read(&mut h, 2).await, Some(1));
    // A looping actor runs out of failures, so the test ends.
    for _ in 0..5_000 {
        h.handle.inject_route_observation_failure();
    }
    let reads = h.handle.route_observation_reads();
    let _ = tokio::time::timeout(Duration::from_mins(1), async {
        loop {
            h.report_rx.recv().await.unwrap();
        }
    })
    .await;
    let reads = h.handle.route_observation_reads() - reads;
    assert!((10..40).contains(&reads), "{reads} reads in one minute");
    h.shutdown().await;
}

/// A VRF that is not ready originates nothing, so its read counts as it is.
#[tokio::test(start_paused = true)]
async fn a_vrf_without_its_device_keeps_no_missing_route() {
    let mut h = harness_with(&prefixes(1)).await;
    kernel_has(&h, &[]);
    h.handle.set_ip_vrf_status(
        l3_vrf_id(),
        IpVrfStatus::NotReady {
            reasons: vec![rustbgpd_evpn::ip_vrf::IpVrfNotReady::VrfDeviceMissing],
        },
    );
    assert_eq!(read(&mut h, 2).await, Some(0));
    h.handle.set_ip_vrf_status(l3_vrf_id(), l3_ready_status());
    assert_eq!(read(&mut h, 3).await, Some(0));
    assert!(h.handle.route_lookups().is_empty());
    h.shutdown().await;
}

/// The routes of the old table say nothing about the new one.
#[tokio::test(start_paused = true)]
async fn a_vrf_with_a_new_table_keeps_no_missing_route() {
    let mut h = harness_with(&prefixes(1)).await;
    kernel_has(&h, &[]);
    let mut vrf = l3_ip_vrfs().get("vrf101").unwrap().clone();
    vrf.table_id = L3_TABLE_ID + 1;
    let mut table = IpVrfTable::new();
    table.insert(vrf).unwrap();
    h.intent_tx
        .send(l3_intent(2, table, RemoteIpPrefixTable::new()))
        .unwrap();
    assert_eq!(reported(&wait_for_generation(&mut h, 2).await), Some(0));
    assert!(h.handle.route_lookups().is_empty());
    h.shutdown().await;
}
