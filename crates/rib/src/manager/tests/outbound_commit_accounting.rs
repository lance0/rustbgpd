//! Every failed outbound transaction is counted under exactly one metric:
//! writer-channel loss under `bgp_outbound_route_drops_total` for every
//! family, and fail-closed refusals under `bgp_outbound_commit_refusals_total`.

use crate::PeerId;
use crate::test_support::peer_v4;
use rustbgpd_telemetry::reason_labels::OutboundCommitRefusal;

use super::*;
use crate::manager::distribution::{OutboundCommitBatch, OutboundCommitFailure};

const PEER: PeerId = peer_v4(Ipv4Addr::new(192, 0, 2, 70));
const PEER_LABEL: &str = "192.0.2.70";
const SOURCE: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);

fn drops(metrics: &BgpMetrics) -> f64 {
    counter_metric_value(
        metrics,
        "bgp_outbound_route_drops_total",
        &[("peer", PEER_LABEL)],
    )
}

fn refusals(metrics: &BgpMetrics) -> f64 {
    OutboundCommitRefusal::ALL
        .iter()
        .map(|reason| refusals_for(metrics, *reason))
        .sum()
}

fn refusals_for(metrics: &BgpMetrics, reason: OutboundCommitRefusal) -> f64 {
    counter_metric_value(
        metrics,
        "bgp_outbound_commit_refusals_total",
        &[("peer", PEER_LABEL), ("reason", reason.as_str())],
    )
}

/// A registered peer with an exact export encoder and a one-slot writer queue.
fn registered(manager: &mut RibManager) -> mpsc::Receiver<crate::OutboundRouteUpdate> {
    let (outbound_tx, outbound_rx) = mpsc::channel(1);
    manager.outbound_peers.insert(PEER, outbound_tx);
    manager
        .peer_export_encoders
        .insert(PEER, crate::manager::permissive_test_exact_export_encoder());
    outbound_rx
}

fn manager() -> RibManager {
    let (_tx, rx) = mpsc::channel(1);
    RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
}

fn unicast_batch() -> OutboundCommitBatch<'static> {
    OutboundCommitBatch::with_unicast(
        vec![make_route(
            Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24),
            SOURCE,
        )]
        .into(),
        vec![None].into(),
    )
}

fn family_batches() -> Vec<(&'static str, OutboundCommitBatch<'static>)> {
    vec![
        ("unicast", unicast_batch()),
        (
            "flowspec",
            OutboundCommitBatch {
                flowspec_announce: vec![make_flowspec_route(SOURCE)],
                ..OutboundCommitBatch::default()
            },
        ),
        (
            "evpn",
            OutboundCommitBatch {
                evpn_announce: vec![make_evpn_imet(SOURCE, 100)].into(),
                ..OutboundCommitBatch::default()
            },
        ),
        (
            "bgpls",
            OutboundCommitBatch {
                bgpls_announce: vec![make_bgpls_route(SOURCE, 1, 100)],
                ..OutboundCommitBatch::default()
            },
        ),
        (
            "vpn",
            OutboundCommitBatch {
                vpn_announce: vec![make_vpn_rib_route(SOURCE, 1, 100, 100)].into(),
                ..OutboundCommitBatch::default()
            },
        ),
        (
            "labeled",
            OutboundCommitBatch {
                labeled_announce: vec![make_labeled_rib_route(SOURCE, 1, 100, 100)],
                ..OutboundCommitBatch::default()
            },
        ),
        (
            "rtc",
            OutboundCommitBatch {
                rtc_announce: vec![make_rtc_rib_route(SOURCE, 1, 100)],
                ..OutboundCommitBatch::default()
            },
        ),
    ]
}

/// A full writer queue defers every family's transaction to dirty resync,
/// and each one is counted as a drop rather than a refusal.
#[test]
fn full_writer_channel_counts_a_drop_for_every_family() {
    for (family, batch) in family_batches() {
        let mut manager = manager();
        let _outbound_rx = registered(&mut manager);
        manager.outbound_peers[&PEER]
            .try_send(crate::OutboundRouteUpdate::default())
            .unwrap();

        assert_eq!(
            manager.try_send_and_commit_outbound_update(PEER, batch),
            Err(OutboundCommitFailure::WriterUnavailable),
            "{family}"
        );
        assert!(
            (drops(&manager.metrics) - 1.0).abs() < f64::EPSILON,
            "{family}"
        );
        assert!(refusals(&manager.metrics).abs() < f64::EPSILON, "{family}");
    }
}

/// The same families commit through an open queue without counting anything,
/// so the drop above is caused by the full queue and not by the payload.
#[test]
fn open_writer_channel_commits_every_family_without_counting() {
    for (family, batch) in family_batches() {
        let mut manager = manager();
        let mut outbound_rx = registered(&mut manager);

        assert_eq!(
            manager.try_send_and_commit_outbound_update(PEER, batch),
            Ok(()),
            "{family}"
        );
        assert!(outbound_rx.try_recv().is_ok(), "{family}");
        assert!(drops(&manager.metrics).abs() < f64::EPSILON, "{family}");
        assert!(refusals(&manager.metrics).abs() < f64::EPSILON, "{family}");
    }
}

#[test]
fn reload_hold_defers_deltas_and_whole_tables_until_release() {
    for (family, batch) in family_batches() {
        let mut manager = manager();
        let mut rx = registered(&mut manager);
        manager.export_reload_holds.insert(PEER.endpoint().unwrap());
        assert!(
            manager.begin_outbound_operation(PEER, 1).is_err(),
            "{family}"
        );
        assert_eq!(
            manager.try_send_and_commit_outbound_update(PEER, batch),
            Err(crate::manager::outbound_credit::CREDIT_REFUSAL),
            "{family}"
        );
        assert!(rx.is_empty());
        manager.export_reload_holds.clear();
        manager
            .try_send_and_commit_outbound_update(PEER, unicast_batch())
            .unwrap();
        assert_eq!(rx.try_recv().unwrap().announce.len(), 1);
    }
}

/// A held writer offers no room, so the owed-row drain does not retry it.
/// The release restores the room, wakes the resync tick at once, and marks
/// only the writers it held as part of a released cohort.
#[test]
fn reload_hold_release_wakes_the_resync_tick_for_held_writers_only() {
    const OTHER: PeerId = peer_v4(Ipv4Addr::new(192, 0, 2, 71));
    let mut manager = manager();
    let _held_rx = registered(&mut manager);
    let (other_tx, _other_rx) = mpsc::channel(1);
    manager.outbound_peers.insert(OTHER, other_tx);
    let set_holds = |manager: &mut RibManager, peers: &[PeerId]| {
        let (reply, mut done) = oneshot::channel();
        manager.handle_update(RibUpdate::SetExportReloadHolds {
            peers: peers.iter().map(|peer| peer.endpoint().unwrap()).collect(),
            reply,
        });
        done.try_recv().unwrap();
        std::pin::pin!(manager.outbound_latch_released.notified()).enable()
    };

    assert!(!set_holds(&mut manager, &[PEER]), "a hold is no wakeup");
    assert!(manager.outbound_channel_full(PEER));
    assert!(!manager.outbound_channel_full(OTHER));
    manager.mark_outbound_dirty(PEER);
    manager.mark_outbound_dirty(OTHER);

    assert!(set_holds(&mut manager, &[]), "the release wakes the tick");
    assert!(!manager.outbound_channel_full(PEER));
    assert!(manager.dirty_since[&PEER].reload_released);
    assert!(!manager.dirty_since[&OTHER].reload_released);
}

#[test]
fn closed_or_unregistered_writer_counts_a_drop() {
    let mut manager = manager();
    drop(registered(&mut manager));
    assert_eq!(
        manager.try_send_and_commit_outbound_update(PEER, unicast_batch()),
        Err(OutboundCommitFailure::WriterUnavailable)
    );
    manager.outbound_peers.remove(&PEER);
    assert_eq!(
        manager.try_send_and_commit_outbound_update(PEER, unicast_batch()),
        Err(OutboundCommitFailure::WriterUnavailable)
    );
    assert!((drops(&manager.metrics) - 2.0).abs() < f64::EPSILON);
    assert!(refusals(&manager.metrics).abs() < f64::EPSILON);
}

#[test]
fn missing_encoder_is_a_refusal_not_a_drop() {
    let mut manager = manager();
    let _outbound_rx = registered(&mut manager);
    manager.peer_export_encoders.remove(&PEER);

    assert_eq!(
        manager.try_send_and_commit_outbound_update(PEER, unicast_batch()),
        Err(OutboundCommitFailure::Refused(
            OutboundCommitRefusal::MissingEncoder
        ))
    );
    assert!(
        (refusals_for(&manager.metrics, OutboundCommitRefusal::MissingEncoder) - 1.0).abs()
            < f64::EPSILON
    );
    assert!((refusals(&manager.metrics) - 1.0).abs() < f64::EPSILON);
    assert!(drops(&manager.metrics).abs() < f64::EPSILON);
}

/// A grouped withdrawal commits the exact wire key. Local provenance is
/// sparse, so peers that have only received remote routes skip its cleanup.
#[test]
fn grouped_withdrawals_visit_only_populated_local_provenance() {
    use super::lifecycle::{test_peer_up, test_routes_received};

    let mut manager = manager();
    let (tx, mut output) = mpsc::channel(16);
    manager.handle_update(test_peer_up(PEER, 0, tx));
    assert!(manager.grouped_member_of(PEER).is_some());
    while output.try_recv().is_ok() {}
    let source = peer_v4(SOURCE);
    register_test_peer(&mut manager, source, 0);
    let remote = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 9), 32);
    manager.handle_update(test_routes_received(
        source,
        vec![make_route(remote, SOURCE)],
    ));
    drain_route_chunks(&mut manager);
    assert_eq!(
        output.try_recv().unwrap().announce[0].prefix,
        Prefix::V4(remote)
    );
    assert_eq!(manager.adj_ribs_out[&PEER].local_export_sources().len(), 0);

    let remote_key = (Prefix::V4(remote), 0);
    let mut update = test_routes_received(source, vec![]);
    let RibUpdate::RoutesReceived { withdrawn, .. } = &mut update else {
        unreachable!()
    };
    withdrawn.push(remote_key);
    let before = manager
        .adj_rib_out_commit_stats
        .local_source_withdraw_visits;
    manager.handle_update(update);
    drain_route_chunks(&mut manager);
    let removed = output.try_recv().unwrap();
    assert_eq!(removed.shared_withdraw.as_slice(), &[remote_key]);
    assert_eq!(
        manager
            .adj_rib_out_commit_stats
            .local_source_withdraw_visits
            - before,
        0
    );
    drop(removed);

    let mut gone = super::eor_grace::local_route(11);
    let mut kept = super::eor_grace::local_route(12);
    gone.path_id = 41;
    kept.path_id = 57;
    let (gone_prefix, kept_prefix) = (gone.prefix, kept.prefix);
    for route in [gone, kept] {
        let prefix = route.prefix;
        let (reply, mut response) = oneshot::channel();
        manager.handle_update(RibUpdate::InjectRoute { route, reply });
        response.try_recv().unwrap().unwrap();
        assert_eq!(output.try_recv().unwrap().announce[0].prefix, prefix);
    }
    let rib = &manager.adj_ribs_out[&PEER];
    assert_eq!(
        rib.local_export_source(&gone_prefix, 0).unwrap().path_id,
        41
    );
    let untouched = rib.local_export_source(&kept_prefix, 0).unwrap();
    assert_eq!(untouched.path_id, 57);

    let before = manager
        .adj_rib_out_commit_stats
        .local_source_withdraw_visits;
    let (reply, mut response) = oneshot::channel();
    manager.handle_update(RibUpdate::WithdrawInjected {
        prefix: gone_prefix,
        path_id: 41,
        allow_missing: false,
        owner: String::new(),
        override_owner: false,
        reply,
    });
    response.try_recv().unwrap().unwrap();
    let removed = output.try_recv().unwrap();
    assert_eq!(removed.shared_withdraw.as_slice(), &[(gone_prefix, 0)]);
    assert_eq!(
        manager
            .adj_rib_out_commit_stats
            .local_source_withdraw_visits
            - before,
        1
    );
    let rib = &manager.adj_ribs_out[&PEER];
    assert_eq!(rib.local_export_source(&gone_prefix, 0), None);
    assert_eq!(rib.local_export_source(&kept_prefix, 0), Some(untouched));
}

/// Only a local route has a local export source, so a member committing a
/// shared group emission of received routes scans none of its rows: the
/// count stays zero as membership and rows grow. A local route still
/// records its source on every member, and a later received-only flush
/// keeps it.
#[test]
fn shared_emission_without_local_routes_skips_the_local_source_scan() {
    use super::lifecycle::{test_peer_up, test_routes_received};

    fn delivered(output: &mut mpsc::Receiver<crate::OutboundRouteUpdate>) -> usize {
        std::iter::from_fn(|| output.try_recv().ok())
            .map(|update| update.announce.len())
            .sum()
    }

    for members in [8_u8, 32] {
        for rows in [4_u8, 64] {
            let mut manager = manager();
            let mut outputs = Vec::new();
            for index in 0..members {
                let peer = peer_v4(Ipv4Addr::new(192, 0, 2, 100 + index));
                let (tx, rx) = mpsc::channel(64);
                manager.handle_update(test_peer_up(peer, 0, tx));
                assert!(manager.grouped_member_of(peer).is_some());
                outputs.push((peer, rx));
            }
            register_test_peer(&mut manager, peer_v4(SOURCE), 0);
            for (_, output) in &mut outputs {
                delivered(output);
            }

            let mut local = super::eor_grace::local_route(7);
            local.path_id = 41;
            let local_prefix = local.prefix;
            let before = manager.adj_rib_out_commit_stats.local_source_scan_visits;
            let (reply, mut response) = oneshot::channel();
            manager.handle_update(RibUpdate::InjectRoute {
                route: local,
                reply,
            });
            response.try_recv().unwrap().unwrap();
            assert!(manager.adj_rib_out_commit_stats.local_source_scan_visits > before);
            for (peer, output) in &mut outputs {
                assert_eq!(delivered(output), 1);
                let source = manager.adj_ribs_out[peer].local_export_source(&local_prefix, 0);
                assert_eq!(source.map(|source| source.path_id), Some(41));
            }

            let received = (0..rows)
                .map(|octet| {
                    make_route(
                        Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, octet), 32),
                        SOURCE,
                    )
                })
                .collect();
            let before = manager.adj_rib_out_commit_stats.local_source_scan_visits;
            manager.handle_update(test_routes_received(peer_v4(SOURCE), received));
            drain_route_chunks(&mut manager);
            assert_eq!(
                manager.adj_rib_out_commit_stats.local_source_scan_visits - before,
                0,
                "{members} members, {rows} rows"
            );
            for (peer, output) in &mut outputs {
                assert_eq!(delivered(output), usize::from(rows));
                let source = manager.adj_ribs_out[peer].local_export_source(&local_prefix, 0);
                assert_eq!(source.map(|source| source.path_id), Some(41));
            }
        }
    }
}

/// An EVPN-owning update-group member with no recovery provenance cannot
/// admit an EVPN batch; the open writer queue is never charged.
#[test]
fn evpn_recovery_admission_is_a_refusal_not_a_drop() {
    let mut manager = manager();
    let (outbound_tx, mut outbound_rx) = mpsc::channel(8);
    manager.handle_update(RibUpdate::PeerUp {
        supersedes: None,
        peer: PEER,
        session_id: 7,
        peer_asn: 65000,
        peer_router_id: Ipv4Addr::new(192, 0, 2, 70),
        outbound_tx,
        export_policy: None,
        sendable_families: vec![(Afi::Ipv4, Safi::Unicast), (Afi::L2Vpn, Safi::Evpn)],
        is_ebgp: false,
        route_reflector_client: false,
        sole_neighbor: false,
        orr_vantage: None,
        per_client_best: false,
        interpret_rfc1997: true,
        add_path_send_families: vec![],
        negotiated_orf_recv: vec![],
        negotiated_llgr_families: vec![],
    });
    while outbound_rx.try_recv().is_ok() {}
    let gid = manager.grouped_member_of(PEER).unwrap();
    manager
        .group_ribs
        .get_mut(&gid)
        .unwrap()
        .set_evpn_ownership_for_test(true);
    assert!(manager.evpn_recovery_handle(PEER).is_none());

    assert_eq!(
        manager.try_send_and_commit_outbound_update(
            PEER,
            OutboundCommitBatch {
                evpn_announce: vec![make_evpn_imet(SOURCE, 100)].into(),
                ..OutboundCommitBatch::default()
            },
        ),
        Err(OutboundCommitFailure::Refused(
            OutboundCommitRefusal::EvpnRecovery
        ))
    );
    assert!(outbound_rx.try_recv().is_err());
    assert!(
        (refusals_for(&manager.metrics, OutboundCommitRefusal::EvpnRecovery) - 1.0).abs()
            < f64::EPSILON
    );
    assert!((refusals(&manager.metrics) - 1.0).abs() < f64::EPSILON);
    assert!(drops(&manager.metrics).abs() < f64::EPSILON);
}

fn dirty_resync(metrics: &BgpMetrics, outcome: &str) -> f64 {
    counter_metric_value(
        metrics,
        "bgp_rib_dirty_resync_total",
        &[("outcome", outcome)],
    )
}

fn peer_up(
    peer: PeerId,
    router_id: Ipv4Addr,
    outbound_tx: mpsc::Sender<crate::OutboundRouteUpdate>,
) -> RibUpdate {
    RibUpdate::PeerUp {
        supersedes: None,
        peer,
        session_id: 0,
        peer_asn: 65000,
        peer_router_id: router_id,
        outbound_tx,
        export_policy: None,
        sendable_families: vec![(Afi::Ipv4, Safi::Unicast)],
        is_ebgp: false,
        route_reflector_client: true,
        sole_neighbor: false,
        orr_vantage: None,
        per_client_best: false,
        interpret_rfc1997: true,
        add_path_send_families: vec![],
        negotiated_orf_recv: vec![],
        negotiated_llgr_families: vec![],
    }
}

pub(super) async fn barrier(tx: &mpsc::Sender<RibUpdate>) {
    let (reply, response) = oneshot::channel();
    tx.send(RibUpdate::QueryLocRibCount { reply })
        .await
        .unwrap();
    response.await.unwrap();
}

/// Return once the resync timer has recorded a `still_dirty` tick, after the
/// caller advanced the paused clock past its deadline.
///
/// One barrier is not enough. When the barrier and the due timer wake the
/// actor together, `select!` can serve the barrier first; if that handler
/// then outlasts the wall-clock flush budget (a preempted worker), the actor
/// yields before its due-timer check and this task resumes ahead of the
/// tick. The actor fires the tick as soon as it resumes, before it serves
/// the next barrier, so the second barrier always follows the tick.
pub(super) async fn barrier_after_still_dirty_tick(
    tx: &mpsc::Sender<RibUpdate>,
    metrics: &BgpMetrics,
) {
    for _ in 0..2 {
        barrier(tx).await;
        if dirty_resync(metrics, "still_dirty") >= 1.0 {
            return;
        }
    }
    panic!("no still_dirty resync tick after its deadline");
}

/// A message handler that drains armed resync work (here `PeerDown`) records
/// one `cleared` outcome when the loop reaches its end-of-iteration disarm.
#[tokio::test(start_paused = true)]
async fn handler_drained_resync_records_one_cleared_outcome() {
    let metrics = BgpMetrics::new();
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, metrics.clone());
    let handle = tokio::spawn(manager.run());

    // The target's one-slot queue is left full by its initial EoR.
    let (target_tx, _target_rx) = mpsc::channel(1);
    tx.send(peer_up(PEER, Ipv4Addr::new(192, 0, 2, 70), target_tx))
        .await
        .unwrap();
    let source = peer_v4(SOURCE);
    let (source_tx, _source_rx) = mpsc::channel(64);
    tx.send(peer_up(source, SOURCE, source_tx)).await.unwrap();
    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![make_route(
            Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24),
            SOURCE,
        )],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();
    barrier(&tx).await;

    // One tick finds the queue still full, so the timer re-arms.
    tokio::time::advance(Duration::from_millis(1100)).await;
    barrier_after_still_dirty_tick(&tx, &metrics).await;
    assert!(dirty_resync(&metrics, "cleared").abs() < f64::EPSILON);

    // The session closes before the next tick; its handler drains the work.
    tx.send(RibUpdate::PeerDown {
        peer: PEER,
        session_id: 0,
    })
    .await
    .unwrap();
    barrier(&tx).await;
    assert!((dirty_resync(&metrics, "cleared") - 1.0).abs() < f64::EPSILON);

    drop(tx);
    handle.await.unwrap();
}

/// The dirty-peer gauge follows the actor's dirty set: one peer whose writer
/// queue stays full reads 1 across a failed resync tick, and 0 once the
/// session's teardown drains it.
#[tokio::test(start_paused = true)]
async fn outbound_dirty_peers_gauge_tracks_dirty_set() {
    let metrics = BgpMetrics::new();
    let dirty_peers = || gauge_metric_value(&metrics, "bgp_rib_outbound_dirty_peers", &[]);
    let oldest = || gauge_metric_value(&metrics, "bgp_rib_outbound_dirty_oldest_seconds", &[]);
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, metrics.clone());
    let handle = tokio::spawn(manager.run());

    // The target's one-slot queue is left full by its initial EoR.
    let (target_tx, _target_rx) = mpsc::channel(1);
    tx.send(peer_up(PEER, Ipv4Addr::new(192, 0, 2, 70), target_tx))
        .await
        .unwrap();
    let source = peer_v4(SOURCE);
    let (source_tx, _source_rx) = mpsc::channel(64);
    tx.send(peer_up(source, SOURCE, source_tx)).await.unwrap();
    barrier(&tx).await;
    assert!(dirty_peers().abs() < f64::EPSILON);

    tx.send(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![make_route(
            Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24),
            SOURCE,
        )],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();
    barrier(&tx).await;
    assert!((dirty_peers() - 1.0).abs() < f64::EPSILON);

    // A tick that finds the queue still full leaves the peer dirty.
    tokio::time::advance(Duration::from_millis(1100)).await;
    barrier_after_still_dirty_tick(&tx, &metrics).await;
    assert!((dirty_peers() - 1.0).abs() < f64::EPSILON);
    assert!(oldest() >= 1.0);

    tx.send(RibUpdate::PeerDown {
        peer: PEER,
        session_id: 0,
    })
    .await
    .unwrap();
    barrier(&tx).await;
    assert!(dirty_peers().abs() < f64::EPSILON);
    assert!(oldest().abs() < f64::EPSILON);

    drop(tx);
    handle.await.unwrap();
}

/// The age is the oldest episode among peers still dirty: a lingering
/// `dirty_since` stamp from a finished episode does not count.
#[tokio::test(start_paused = true)]
async fn outbound_dirty_oldest_seconds_is_max_over_current_episodes() {
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let oldest = |m: &RibManager| {
        gauge_metric_value(&m.metrics, "bgp_rib_outbound_dirty_oldest_seconds", &[])
    };
    let [settled, old, young] = [70, 71, 72].map(|o| IpAddr::V4(Ipv4Addr::new(192, 0, 2, o)));
    manager.dirty_since.insert(
        PeerId::from_addr(settled),
        crate::manager::DirtyEpisode::start(),
    );
    tokio::time::advance(Duration::from_mins(15)).await;
    manager.dirty_peers.insert(PeerId::from_addr(old));
    manager.dirty_since.insert(
        PeerId::from_addr(old),
        crate::manager::DirtyEpisode::start(),
    );
    tokio::time::advance(Duration::from_secs(95)).await;
    manager.dirty_peers.insert(PeerId::from_addr(young));
    manager.dirty_since.insert(
        PeerId::from_addr(young),
        crate::manager::DirtyEpisode::start(),
    );
    tokio::time::advance(Duration::from_secs(5)).await;

    manager.sample_outbound_dirty_gauges();
    assert_eq!(oldest(&manager), 100.0);
    assert_eq!(
        gauge_metric_value(&manager.metrics, "bgp_rib_outbound_dirty_peers", &[]),
        2.0
    );

    manager.dirty_peers.remove(&PeerId::from_addr(old));
    manager.sample_outbound_dirty_gauges();
    assert_eq!(oldest(&manager), 5.0);

    manager.dirty_peers.clear();
    manager.sample_outbound_dirty_gauges();
    assert_eq!(oldest(&manager), 0.0);
}

/// The row credit in use and the live whole-table operations are published
/// summed over every peer, and a registered peer's refusal series are
/// exported at zero before any refusal, so a scrape tells a peer never
/// refused from one never sampled.
#[tokio::test]
async fn outbound_credit_gauges_sum_over_peers_and_refusals_start_at_zero() {
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let [a, b] = [80, 81].map(|o| PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(192, 0, 2, o))));
    manager.register_outbound_credit(a);
    manager.register_outbound_credit(b);
    let refusals = manager
        .metrics
        .registry()
        .gather()
        .into_iter()
        .find(|family| family.name() == "bgp_outbound_commit_refusals_total")
        .expect("refusals exported before any refusal");
    for peer in [a, b] {
        let label = peer.label();
        assert!(refusals.get_metric().iter().any(|metric| {
            let labels = metric.get_label();
            labels
                .iter()
                .any(|l| l.name() == "peer" && l.value() == label)
                && labels
                    .iter()
                    .any(|l| l.name() == "reason" && l.value() == "outbound_credit")
                && metric.get_counter().get_value() == 0.0
        }));
    }

    let rows = |m: &RibManager| gauge_metric_value(&m.metrics, "bgp_rib_outbound_credit_rows", &[]);
    let operations =
        |m: &RibManager| gauge_metric_value(&m.metrics, "bgp_rib_outbound_operations_live", &[]);
    let charge_a = crate::OutboundCharge::new(&manager.outbound_credit_handle(a), 3);
    let charge_b = crate::OutboundCharge::new(&manager.outbound_credit_handle(b), 4);
    let (sender, _receiver) = mpsc::channel(4);
    manager.outbound_peers.insert(a, sender);
    let operation = manager.begin_outbound_operation(a, 1).unwrap();
    manager.sample_outbound_dirty_gauges();
    assert_eq!(rows(&manager), 7.0);
    assert_eq!(operations(&manager), 1.0);

    drop((charge_a, operation));
    manager.sample_outbound_dirty_gauges();
    assert_eq!(rows(&manager), 4.0);
    assert_eq!(operations(&manager), 0.0);
    drop(charge_b);
    manager.sample_outbound_dirty_gauges();
    assert_eq!(rows(&manager), 0.0);
}
