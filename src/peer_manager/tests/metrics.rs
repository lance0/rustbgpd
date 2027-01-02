use super::*;
use rustbgpd_rib::PeerId;
use rustbgpd_transport::handle::ImportLimits;

/// Number of metric series in the registry whose `peer` label equals
/// `peer` (exact match), across all families.
fn peer_metric_series_count(metrics: &BgpMetrics, peer: &str) -> usize {
    metrics
        .registry()
        .gather()
        .iter()
        .flat_map(|family| family.get_metric().iter())
        .filter(|metric| {
            metric
                .get_label()
                .iter()
                .any(|label| label.name() == "peer" && label.value() == peer)
        })
        .count()
}

fn bmp_source_drop_metric(metrics: &BgpMetrics, peer: &str, reason: &str) -> Option<f64> {
    metrics
        .registry()
        .gather()
        .into_iter()
        .find(|family| family.name() == "bmp_source_drops_total")
        .and_then(|family| {
            family.get_metric().iter().find_map(|metric| {
                let has_peer = metric
                    .get_label()
                    .iter()
                    .any(|label| label.name() == "peer" && label.value() == peer);
                let has_reason = metric
                    .get_label()
                    .iter()
                    .any(|label| label.name() == "reason" && label.value() == reason);
                (has_peer && has_reason).then(|| metric.get_counter().get_value())
            })
        })
}

fn peer_identity_series_count(
    metrics: &BgpMetrics,
    family_name: &str,
    peer: &str,
    interface: &str,
) -> usize {
    metrics
        .registry()
        .gather()
        .into_iter()
        .find(|family| family.name() == family_name)
        .map_or(0, |family| {
            family
                .get_metric()
                .iter()
                .filter(|metric| {
                    let labels = metric.get_label();
                    labels
                        .iter()
                        .any(|label| label.name() == "peer" && label.value() == peer)
                        && labels
                            .iter()
                            .any(|label| label.name() == "interface" && label.value() == interface)
                })
                .count()
        })
}

fn peer_state_gauge(metrics: &BgpMetrics, peer: &str, interface: &str, state: &str) -> Option<f64> {
    metrics
        .registry()
        .gather()
        .into_iter()
        .find(|family| family.name() == "bgp_peer_session_state")
        .and_then(|family| {
            family.get_metric().iter().find_map(|metric| {
                let labels = metric.get_label();
                (labels
                    .iter()
                    .any(|label| label.name() == "peer" && label.value() == peer)
                    && labels
                        .iter()
                        .any(|label| label.name() == "interface" && label.value() == interface)
                    && labels
                        .iter()
                        .any(|label| label.name() == "state" && label.value() == state))
                .then(|| metric.get_gauge().get_value())
            })
        })
}

fn blocked_truth_observing_start_handle(
    metrics: BgpMetrics,
    peer: PeerKey,
) -> (PeerHandle, Arc<Notify>, oneshot::Receiver<()>) {
    let (commands, mut command_rx) = mpsc::channel(1);
    commands.try_send(PeerCommand::Start).unwrap();
    let gate = Arc::new(Notify::new());
    let task_gate = gate.clone();
    let (observed_tx, observed_rx) = oneshot::channel();
    let task = tokio::spawn(async move {
        task_gate.notified().await;
        let _filler = command_rx.recv().await;
        assert!(matches!(command_rx.recv().await, Some(PeerCommand::Start)));
        let label = rustbgpd_telemetry::peer_label(peer.address);
        let interface = peer.interface.as_deref().unwrap_or("");
        assert_eq!(
            peer_identity_gauge(&metrics, "bgp_peer_admin_enabled", &label, interface),
            Some(1.0)
        );
        assert_eq!(
            peer_identity_gauge(&metrics, "bgp_peer_session_established", &label, interface),
            Some(0.0)
        );
        assert_eq!(
            peer_state_gauge(&metrics, &label, interface, "idle"),
            Some(1.0)
        );
        assert_eq!(
            peer_identity_series_count(&metrics, "bgp_peer_session_state", &label, interface),
            6
        );
        metrics.set_peer_session_established(&label, interface, true);
        metrics.set_peer_session_state(&label, interface, "established");
        let _ = observed_tx.send(());
        while let Some(command) = command_rx.recv().await {
            if matches!(command, PeerCommand::Shutdown) {
                break;
            }
        }
        Ok(())
    });
    (PeerHandle::from_parts(commands, task), gate, observed_rx)
}

async fn assert_new_peer_start_truth_is_seeded(peer: PeerKey) {
    let mut mgr = test_peer_manager();
    let metrics = mgr.metrics.clone();
    let label = rustbgpd_telemetry::peer_label(peer.address);
    let interface = peer.interface.as_deref().unwrap_or("");
    let (handle, gate, observed) =
        blocked_truth_observing_start_handle(metrics.clone(), peer.clone());
    let limits = ImportLimits::default();
    let provision =
        mgr.provision_new_peer_session(&peer, true, true, handle, "test start", &limits);
    tokio::pin!(provision);
    tokio::select! {
        biased;
        _ = &mut provision => panic!("Start unexpectedly advanced through a full channel"),
        () = tokio::task::yield_now() => {}
    }
    assert_eq!(
        peer_identity_gauge(&metrics, "bgp_peer_admin_enabled", &label, interface),
        Some(1.0)
    );
    assert_eq!(
        peer_identity_gauge(&metrics, "bgp_peer_session_established", &label, interface),
        Some(0.0)
    );
    assert_eq!(
        peer_state_gauge(&metrics, &label, interface, "idle"),
        Some(1.0)
    );
    assert_eq!(
        peer_identity_series_count(&metrics, "bgp_session_down_total", &label, interface),
        6
    );
    gate.notify_one();
    let handle = provision.await.unwrap();
    observed.await.unwrap();
    assert_eq!(
        peer_identity_gauge(&metrics, "bgp_peer_session_established", &label, interface),
        Some(1.0),
        "ownership preparation must never overwrite a post-Start state"
    );
    assert_eq!(
        peer_state_gauge(&metrics, &label, interface, "established"),
        Some(1.0)
    );
    handle.shutdown().await.unwrap().unwrap();
}

#[tokio::test]
async fn new_peer_provisioning_seeds_truth_before_start_and_never_post_zeros() {
    assert_new_peer_start_truth_is_seeded(key("192.0.2.10".parse().unwrap())).await;
}

#[test]
fn truth_provisioning_seeds_increase_alert_counters_at_zero() {
    // The `increase(... > 0)` event alerts cannot see the increment
    // that creates a series, so a first event without a seeded zero
    // series never pages. Provisioning must publish
    // `counter{peer="…"} 0` for every counter in the peer manager's
    // own families, exactly as it already does for
    // bgp_session_task_crashes_total. bgp_outbound_route_drops_total is
    // RIB-written; the RIB seeds it when it binds the session's source
    // context (crates/rib), after any earlier deletion under the label.
    let mgr = test_peer_manager();
    let metrics = mgr.metrics.clone();
    let peer_key = key("192.0.2.77".parse().unwrap());
    let limits = ImportLimits {
        max_prefixes: Some(100),
        max_prefixes_received_ipv4: Some(100),
        ..ImportLimits::default()
    };
    mgr.seed_peer_truth_metrics(&peer_key, true, &limits);

    for family_name in [
        "bgp_send_hold_expirations_total",
        "bgp_max_prefix_exceeded_total",
    ] {
        assert_eq!(
            peer_counter_value(&metrics, family_name, "192.0.2.77"),
            Some(0.0),
            "{family_name} must be seeded at 0 per peer"
        );
    }
    assert_eq!(
        peer_counter_labeled_value(
            &metrics,
            "bgp_max_prefix_exceeded_total",
            "192.0.2.77",
            "aggregate",
            "accepted",
        ),
        Some(0.0),
        "the configured aggregate bound must be seeded at 0"
    );
    assert_eq!(
        peer_counter_labeled_value(
            &metrics,
            "bgp_max_prefix_exceeded_total",
            "192.0.2.77",
            "ipv4_unicast",
            "received",
        ),
        Some(0.0),
        "the configured received bound must be seeded at 0"
    );
    assert_eq!(
        peer_counter_labeled_value(
            &metrics,
            "bgp_max_prefix_exceeded_total",
            "192.0.2.77",
            "ipv6_unicast",
            "accepted",
        ),
        None,
        "an unconfigured bound must not create a zero series"
    );
    assert_eq!(
        peer_counter_value(&metrics, "bgp_outbound_route_drops_total", "192.0.2.77"),
        None,
        "the RIB writers own this family; it must not be seeded at provisioning"
    );

    // Peer removal reaps the seeded series together with their siblings.
    metrics.reap_peer_series("192.0.2.77");
    for family_name in [
        "bgp_send_hold_expirations_total",
        "bgp_max_prefix_exceeded_total",
    ] {
        assert_eq!(
            peer_counter_value(&metrics, family_name, "192.0.2.77"),
            None,
            "{family_name} must be reaped with the peer"
        );
    }
}

/// The value of one `(peer, family, stage)` counter series, or `None` when
/// the series does not exist.
pub(super) fn peer_counter_labeled_value(
    metrics: &BgpMetrics,
    family_name: &str,
    peer: &str,
    family: &str,
    stage: &str,
) -> Option<f64> {
    metrics
        .registry()
        .gather()
        .into_iter()
        .find(|family| family.name() == family_name)
        .and_then(|series| {
            series.get_metric().iter().find_map(|metric| {
                let has = |name: &str, value: &str| {
                    metric
                        .get_label()
                        .iter()
                        .any(|label| label.name() == name && label.value() == value)
                };
                (has("peer", peer) && has("family", family) && has("stage", stage))
                    .then(|| metric.get_counter().get_value())
            })
        })
}

/// The `counter{peer="…"} 0` value of one per-peer family, or `None` when
/// the series does not exist.
fn peer_counter_value(metrics: &BgpMetrics, family_name: &str, peer: &str) -> Option<f64> {
    metrics
        .registry()
        .gather()
        .into_iter()
        .find(|family| family.name() == family_name)
        .and_then(|family| {
            family.get_metric().iter().find_map(|metric| {
                metric
                    .get_label()
                    .iter()
                    .any(|label| label.name() == "peer" && label.value() == peer)
                    .then(|| metric.get_counter().get_value())
            })
        })
}

#[test]
fn static_add_routes_start_through_truth_provisioning_before_install() {
    let source = include_str!("../lifecycle.rs");
    let body = source
        .split_once("pub(super) async fn add_peer_with_admin_state")
        .unwrap()
        .1
        .split_once("pub(super) async fn reconfigure_peer")
        .unwrap()
        .0;
    assert_eq!(body.matches(".provision_new_peer_session(").count(), 1);
    assert!(
        body.find(".provision_new_peer_session(").unwrap()
            < body.find("self.peers.insert(").unwrap()
    );
    assert!(!body.contains("seed_peer_truth_metrics"));
}

#[test]
fn fresh_dynamic_accept_routes_start_through_truth_provisioning_before_install() {
    let source = include_str!("../inbound.rs");
    let body = source
        .split_once("pub(super) async fn handle_inbound")
        .unwrap()
        .1
        .split_once("pub(super) async fn resolve_collision")
        .unwrap()
        .0;
    assert_eq!(body.matches(".provision_new_peer_session(").count(), 1);
    assert!(
        body.find(".provision_new_peer_session(").unwrap()
            < body.find("self.peers.insert(").unwrap()
    );
    assert!(!body.contains("seed_peer_truth_metrics"));
}

#[tokio::test(start_paused = true)]
async fn failed_start_exact_reaps_provisional_truth_and_preserves_scoped_sibling() {
    let mut mgr = test_peer_manager();
    let metrics = mgr.metrics.clone();
    let address = "fe80::1".parse().unwrap();
    let failed = scoped_key(address, "eth0");
    let dropped = Arc::new(AtomicU32::new(0));
    let limits = ImportLimits {
        max_prefixes: Some(10),
        ..ImportLimits::default()
    };
    mgr.seed_peer_truth_metrics(&scoped_key(address, "eth1"), false, &limits);

    assert!(
        mgr.provision_new_peer_session(
            &failed,
            true,
            true,
            stalled_shutdown_peer_handle(dropped.clone()).await,
            "test failed start",
            &limits,
        )
        .await
        .is_err()
    );
    assert_eq!(
        dropped.load(Ordering::SeqCst),
        1,
        "failed provisioning must quiesce the provisional actor before returning"
    );
    for family in ["bgp_peer_admin_enabled", "bgp_peer_session_established"] {
        assert_eq!(
            peer_identity_gauge(&metrics, family, "fe80::1%eth0", "eth0"),
            None
        );
        assert_eq!(
            peer_identity_gauge(&metrics, family, "fe80::1%eth1", "eth1"),
            Some(0.0)
        );
    }
    for family in ["bgp_peer_session_state", "bgp_session_down_total"] {
        assert_eq!(
            peer_identity_series_count(&metrics, family, "fe80::1%eth0", "eth0"),
            0
        );
        assert_eq!(
            peer_identity_series_count(&metrics, family, "fe80::1%eth1", "eth1"),
            6
        );
    }

    // The provisionally seeded event counters go with the failed peer's
    // identity: a failed add must not leave zero series behind for a peer
    // that was never installed, while the scoped sibling keeps its own.
    for family in [
        "bgp_send_hold_expirations_total",
        "bgp_max_prefix_exceeded_total",
        "bgp_session_flaps_total",
        "bgp_session_established_total",
    ] {
        assert_eq!(
            peer_counter_value(&metrics, family, "fe80::1%eth0"),
            None,
            "{family} must be reaped with the failed start"
        );
        assert_eq!(
            peer_counter_value(&metrics, family, "fe80::1%eth1"),
            Some(0.0),
            "{family} must survive for the scoped sibling"
        );
    }
    for (peer, expected) in [("fe80::1%eth0", None), ("fe80::1%eth1", Some(0.0))] {
        assert_eq!(
            peer_counter_labeled_value(
                &metrics,
                "bgp_max_prefix_exceeded_total",
                peer,
                "aggregate",
                "accepted",
            ),
            expected,
            "only the sibling keeps its seeded max-prefix bound series"
        );
    }

    let source = include_str!("../lifecycle.rs");
    let body = source
        .split_once("pub(super) async fn provision_new_peer_session")
        .unwrap()
        .1
        .split_once("pub(super) async fn sync_owned_session_metrics")
        .unwrap()
        .0;
    assert_eq!(body.matches(".shutdown_handle_bounded(").count(), 1);
    assert_eq!(body.matches(".reap_peer_identity_series(").count(), 1);
    assert!(
        body.find(".shutdown_handle_bounded(").unwrap()
            < body.find(".reap_peer_identity_series(").unwrap(),
        "failed provisioning must quiesce the actor before reaping its identity series"
    );
}

/// Seed per-peer series across the emitters that own them — session,
/// RIB, BFD — all under the one canonical bare-address `peer` label.
fn seed_peer_metric_series(metrics: &BgpMetrics, peer_label: &str) {
    metrics.initialize_exact_export_rejection_series(peer_label, ["ipv4_unicast"]);
    metrics.initialize_update_malformed_series(peer_label);
    metrics.record_state_transition(peer_label, "idle", "connect");
    metrics.record_state_transition(peer_label, "open_confirm", "established");
    metrics.set_peer_admin_enabled(peer_label, "", true);
    metrics.set_max_prefix_latched(peer_label, "", false);
    metrics.set_session_crash_latched(peer_label, "", false);
    metrics.seed_session_task_crashes(peer_label, "");
    metrics.set_peer_session_established(peer_label, "", true);
    metrics.set_peer_session_state(peer_label, "", "established");
    // Direct insertion bypasses the primary's initial outbound gauge claim.
    metrics.set_peer_slow(peer_label, false);
    metrics.set_peer_outbound_queue_depth(peer_label, 0);
    metrics.record_message_sent(peer_label, "keepalive");
    metrics.set_rib_prefixes(peer_label, "ipv4_unicast", 42);
    metrics.record_bfd_state(peer_label, true, false);
    // ADR-0112: peer creation materializes both directional gauges so a
    // healthy peer has a 0 series to alert on rather than an absent one. The
    // direct-insert test helpers bypass that path, so seed them here to keep
    // the reap accounting comparable to production. The provisioning path
    // likewise seeds the peer-manager's per-peer event counters at 0 (so
    // `increase()` alerts see a first event); seed them the same way here.
    // The RIB-written bgp_outbound_route_drops_total is seeded by the RIB at
    // session source-context bind, not here.
    metrics.set_rfc8212_missing_policy(peer_label, false, false);
    metrics.seed_per_peer_alert_counters(peer_label);
}

/// Every distinct `peer` label value in the registry.
fn peer_label_values(metrics: &BgpMetrics) -> BTreeSet<String> {
    metrics
        .registry()
        .gather()
        .iter()
        .flat_map(|family| family.get_metric().iter())
        .flat_map(|metric| metric.get_label().iter())
        .filter(|label| label.name() == "peer")
        .map(|label| label.value().to_owned())
        .collect()
}

/// A link-local neighbor has one scoped `peer` value whether the series
/// comes from the peer manager (scoped key) or from another emitter
/// (session, RIB, BFD), each of which passes the same scoped value; the
/// delete and the RIB's final reap of that value remove all of it.
#[tokio::test]
async fn link_local_neighbor_series_share_one_scoped_peer_value() {
    let (_cmd_tx, cmd_rx) = mpsc::channel(16);
    let (rib_tx, mut rib_rx) = mpsc::channel(64);
    let metrics = BgpMetrics::new();
    let mut mgr = PeerManager::new(
        cmd_rx,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        metrics.clone(),
        rib_tx,
        None,
    );
    let addr: IpAddr = "fe80::1".parse().unwrap();
    let mut config = make_config(addr, 65002);
    config.interface = Some("eth0".to_string());
    config.scope_id = Some(1);
    mgr.add_peer(config).await.unwrap();
    let key = scoped_key(addr, "eth0");
    mgr.refresh_rfc8212_policy_metrics(&key);
    mgr.publish_peer_info_metric(&key);
    seed_peer_metric_series(&metrics, "fe80::1%eth0");

    assert_eq!(
        peer_label_values(&metrics),
        BTreeSet::from(["fe80::1%eth0".to_owned()])
    );
    assert_eq!(
        rustbgpd_telemetry::non_canonical_peer_labels(metrics.registry()),
        Vec::<(String, String)>::new()
    );

    mgr.delete_peer(key, false).await.unwrap();
    assert!(peer_label_values(&metrics).is_empty());
    // The RIB's teardown emission, then its final reap of the exact value
    // the delete marker carries.
    let update = rib_rx.try_recv().expect("PeerDeleted queued for the RIB");
    let RibUpdate::PeerDeleted {
        peer,
        label: Some(label),
        keep_series: false,
    } = update
    else {
        panic!("PeerDeleted with the scoped label expected");
    };
    assert_eq!((peer.addr(), &*label), (addr, "fe80::1%eth0"));
    metrics.set_rib_prefixes("fe80::1%eth0", "ipv4_unicast", 0);
    assert_eq!(
        peer_label_values(&metrics),
        BTreeSet::from(["fe80::1%eth0".to_owned()])
    );
    metrics.reap_rib_peer_series(&label);
    assert!(peer_label_values(&metrics).is_empty());
}

#[tokio::test]
async fn delete_peer_reaps_metric_series() {
    let (_cmd_tx, cmd_rx) = mpsc::channel(16);
    let (rib_tx, mut rib_rx) = mpsc::channel(64);
    let metrics = BgpMetrics::new();
    let metrics_view = metrics.clone();
    let mut mgr = PeerManager::new(
        cmd_rx,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        metrics,
        rib_tx,
        None,
    );
    let peer_addr = PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)));
    let counters = Arc::new(FakePeerCounters::default());
    insert_test_managed_peer_with_asn(
        &mut mgr,
        peer_addr.addr(),
        65002,
        fake_peer_handle(
            peer_addr.addr(),
            SessionState::Established,
            None,
            counters.clone(),
        ),
        false,
    );
    seed_peer_metric_series(&metrics_view, "10.0.0.2");
    metrics_view.record_fib_route_installed(); // process-global counter
    assert!(peer_metric_series_count(&metrics_view, "10.0.0.2") > 0);

    mgr.delete_peer(key(peer_addr.addr()), false).await.unwrap();

    // One reap clears every emitter; process-global counters are untouched.
    assert_eq!(peer_metric_series_count(&metrics_view, "10.0.0.2"), 0);
    let fib_installed = metrics_view
        .registry()
        .gather()
        .into_iter()
        .find(|family| family.name() == "bgp_fib_routes_installed_total")
        .expect("global counter family present");
    assert!((fib_installed.get_metric()[0].get_counter().get_value() - 1.0).abs() < f64::EPSILON);
    // The ordered RIB-side reap marker was queued.
    let update = rib_rx.try_recv().expect("PeerDeleted queued for the RIB");
    assert!(matches!(update, RibUpdate::PeerDeleted { peer, .. } if peer == peer_addr));
}

#[tokio::test]
async fn reconcile_changed_peer_reaps_metrics_when_replacement_add_fails() {
    let (_cmd_tx, cmd_rx) = mpsc::channel(16);
    let (rib_tx, mut rib_rx) = mpsc::channel(64);
    let metrics = BgpMetrics::new();
    let metrics_view = metrics.clone();
    let mut mgr = PeerManager::new(
        cmd_rx,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        metrics,
        rib_tx,
        None,
    );
    let addr = PeerId::from_addr(IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1)));
    let interface = "rustbgpd-test-missing0";
    let mut original = make_config(addr.addr(), 65002);
    original.interface = Some(interface.to_string());
    original.scope_id = Some(42);
    mgr.add_peer(original).await.unwrap();

    // Bare-address emitters land on the neighbor's scoped value.
    let peer_label = "fe80::1%rustbgpd-test-missing0";
    seed_peer_metric_series(&metrics_view, &rustbgpd_telemetry::peer_label(addr.addr()));
    assert!(peer_metric_series_count(&metrics_view, peer_label) > 0);

    // Reconcile with replacement missing scope_id on nonexistent interface,
    // so the reconcile's delete succeeds, but add_peer_with_admin_state
    // fails on nix::net::if_::if_nametoindex.
    let mut replacement = make_config(addr.addr(), 65002);
    replacement.interface = Some(interface.to_string());
    replacement.scope_id = None;
    replacement.hold_time = Some(30);
    let rib_peer = mgr.rib_peer_of(&scoped_key(addr.addr(), interface));

    let result = mgr
        .reconcile_peers(Vec::new(), Vec::new(), vec![replacement])
        .await;

    assert_eq!(result.failures.len(), 1);
    assert_eq!(
        result.failures[0].kind,
        rustbgpd_api::peer_types::ReconcileFailureKind::ChangeAdd
    );
    assert_eq!(
        result.effects,
        vec![
            rustbgpd_api::peer_types::PeerReconcileEffect::RemovedForFailedReplacement(scoped_key(
                addr.addr(),
                interface
            ))
        ]
    );

    // Metric series must be reaped on failed replacement
    assert_eq!(peer_metric_series_count(&metrics_view, peer_label), 0);
    // The ordered RIB-side reap marker was queued
    let update = rib_rx.try_recv().expect("PeerDeleted queued for the RIB");
    assert!(matches!(update, RibUpdate::PeerDeleted { peer, .. } if peer == rib_peer));
    assert!(matches!(
        rib_rx.try_recv(),
        Ok(RibUpdate::ReleasePeer { peer }) if peer == rib_peer
    ));
}

#[tokio::test]
async fn reconcile_changed_peer_failed_start_with_gshut_is_a_known_removal() {
    use rustbgpd_api::peer_types::{
        PeerReconcileAuthority, PeerReconcileEffect, ReconcileFailureKind,
    };

    let mut mgr = test_peer_manager();
    let addr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
    let peer = key(addr);
    let mut changed = make_config(addr, 65002);
    mgr.add_peer(changed.clone()).await.unwrap();
    mgr.set_graceful_shutdown(Some(peer.clone()), true)
        .await
        .unwrap();

    changed.hold_time = Some(30);
    mgr.fail_next_peer_start = true;
    let result = mgr
        .reconcile_peers(Vec::new(), Vec::new(), vec![changed])
        .await;

    assert!(!mgr.fail_next_peer_start);
    assert!(!mgr.peers.contains_key(&peer));
    assert_eq!(result.failures.len(), 1);
    assert_eq!(result.failures[0].kind, ReconcileFailureKind::ChangeAdd);
    assert_eq!(result.failures[0].peer, peer);
    assert_eq!(
        result.effects,
        [PeerReconcileEffect::RemovedForFailedReplacement(peer)]
    );
    assert_eq!(result.authority, PeerReconcileAuthority::Known);
}

#[tokio::test]
async fn reconcile_changed_peer_failed_replacement_preserves_scoped_sibling() {
    let (_cmd_tx, cmd_rx) = mpsc::channel(16);
    let (rib_tx, mut rib_rx) = mpsc::channel(64);
    let metrics = BgpMetrics::new();
    let metrics_view = metrics.clone();
    let mut mgr = PeerManager::new(
        cmd_rx,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        metrics,
        rib_tx,
        None,
    );
    let addr = IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1));
    for (interface, scope_id) in [("eth0", 1), ("rustbgpd-test-missing0", 42)] {
        let mut config = make_config(addr, 65002);
        config.interface = Some(interface.to_string());
        config.scope_id = Some(scope_id);
        mgr.add_peer_with_admin_state(config, false).await.unwrap();
    }

    let peer_label = rustbgpd_telemetry::peer_label(addr);
    seed_peer_metric_series(&metrics_view, &peer_label);

    // Replace rustbgpd-test-missing0 with scope_id: None so add fails
    let mut replacement = make_config(addr, 65002);
    replacement.interface = Some("rustbgpd-test-missing0".to_string());
    replacement.scope_id = None;
    let failed = mgr.rib_peer_of(&scoped_key(addr, "rustbgpd-test-missing0"));
    let sibling = mgr.rib_peer_of(&scoped_key(addr, "eth0"));
    assert_ne!(failed, sibling);

    let result = mgr
        .reconcile_peers(Vec::new(), Vec::new(), vec![replacement])
        .await;

    assert_eq!(result.failures.len(), 1);
    assert_eq!(
        result.effects,
        vec![
            rustbgpd_api::peer_types::PeerReconcileEffect::RemovedForFailedReplacement(scoped_key(
                addr,
                "rustbgpd-test-missing0"
            ))
        ]
    );

    // The failed interface's identity series are reaped
    assert_eq!(
        peer_identity_series_count(
            &metrics_view,
            "bgp_peer_session_state",
            "fe80::1%rustbgpd-test-missing0",
            "rustbgpd-test-missing0"
        ),
        0
    );
    // The surviving eth0 sibling keeps its own scoped series
    assert_eq!(
        peer_identity_series_count(
            &metrics_view,
            "bgp_peer_session_state",
            "fe80::1%eth0",
            "eth0"
        ),
        6
    );
    // Each neighbor owns its RIB handle: only the failed one is deleted.
    assert!(matches!(
        rib_rx.try_recv(),
        Ok(RibUpdate::PeerDeleted { peer, .. }) if peer == failed
    ));
    assert!(matches!(
        rib_rx.try_recv(),
        Ok(RibUpdate::ReleasePeer { peer }) if peer == failed
    ));
    assert!(rib_rx.try_recv().is_err());
}

#[tokio::test(start_paused = true)]
async fn peer_presence_idle_dynamic_release_after_shutdown_preserves_scoped_sibling() {
    let mut mgr = dynamic_test_manager();
    mgr.dynamic_ranges.clear();
    let metrics = mgr.metrics.clone();
    let address = "fe80::1".parse().unwrap();
    let stale = scoped_key(address, "eth0");
    let sibling = scoped_key(address, "eth1");
    let dropped = Arc::new(AtomicU32::new(0));
    insert_test_dynamic_managed_peer(
        &mut mgr,
        address,
        89,
        stalled_shutdown_peer_handle(dropped.clone()).await,
        false,
        "2001:db8::".parse().unwrap(),
        64,
        "ix-members",
    );
    let managed = mgr.peers.remove(&key(address)).unwrap();
    mgr.unregister_session(89);
    mgr.peers.insert(stale.clone(), managed);
    mgr.register_session(89, &stale);
    mgr.seed_peer_truth_metrics(&stale, false, &ImportLimits::default());

    let mut sibling_config = make_config(address, 65002);
    sibling_config.interface = Some("eth1".to_string());
    sibling_config.scope_id = Some(2);
    mgr.add_peer_with_admin_state(sibling_config, false)
        .await
        .unwrap();

    assert_eq!(mgr.release_unadmitted_idle_dynamic().await, 1);
    assert_eq!(dropped.load(Ordering::SeqCst), 1);
    let removed = query_session_event_history(
        &mgr,
        Some(address),
        [SessionLifecycleEventType::PeerRemoved]
            .into_iter()
            .collect(),
        0,
    )
    .await;
    assert_eq!(removed.len(), 1);
    assert_eq!(removed[0].peer_label.as_deref(), Some("fe80::1%eth0"));
    assert_eq!(
        peer_identity_gauge(
            &metrics,
            "bgp_peer_session_established",
            "fe80::1%eth0",
            "eth0"
        ),
        None
    );
    assert_eq!(
        peer_identity_gauge(&metrics, "bgp_peer_admin_enabled", "fe80::1%eth0", "eth0"),
        None
    );
    assert_eq!(
        peer_identity_gauge(&metrics, "bgp_peer_admin_enabled", "fe80::1%eth1", "eth1"),
        Some(0.0)
    );
    assert_eq!(
        peer_identity_gauge(
            &metrics,
            "bgp_peer_session_established",
            "fe80::1%eth1",
            "eth1"
        ),
        Some(0.0)
    );
    assert!(mgr.peers.contains_key(&sibling));
    mgr.delete_peer(sibling, false).await.unwrap();
}

#[tokio::test]
async fn peer_presence_scoped_siblings_remove_exactly_with_their_own_rib_handles() {
    let (_tx, rx) = mpsc::channel(16);
    let (rib_tx, mut rib_rx) = mpsc::channel(64);
    let mut mgr = PeerManager::new(
        rx,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        BgpMetrics::new(),
        rib_tx,
        None,
    );
    let address = PeerId::from_addr("fe80::1".parse().unwrap());
    let first = scoped_key(address.addr(), "eth0");
    let last = scoped_key(address.addr(), "eth1");
    for (interface, scope_id) in [("eth0", 1), ("eth1", 2)] {
        let mut config = make_config(address.addr(), 65002);
        config.interface = Some(interface.to_string());
        config.scope_id = Some(scope_id);
        mgr.add_peer_with_admin_state(config, false).await.unwrap();
    }
    let (first_rib_peer, last_rib_peer) = (mgr.rib_peer_of(&first), mgr.rib_peer_of(&last));
    assert_ne!(first_rib_peer, last_rib_peer);

    mgr.delete_peer(first, false).await.unwrap();
    assert_eq!(
        peer_identity_series_count(
            &mgr.metrics,
            "bgp_peer_session_state",
            "fe80::1%eth0",
            "eth0"
        ),
        0
    );
    assert_eq!(
        peer_identity_series_count(
            &mgr.metrics,
            "bgp_peer_session_state",
            "fe80::1%eth1",
            "eth1"
        ),
        6
    );
    assert_eq!(
        peer_identity_series_count(
            &mgr.metrics,
            "bgp_session_down_total",
            "fe80::1%eth1",
            "eth1"
        ),
        6
    );
    // Each neighbor owns its RIB handle; the survivor's is untouched.
    assert!(matches!(
        rib_rx.try_recv(),
        Ok(RibUpdate::PeerDeleted { peer, .. }) if peer == first_rib_peer
    ));
    mgr.delete_peer(last, false).await.unwrap();
    assert!(
        matches!(rib_rx.try_recv(), Ok(RibUpdate::ReleasePeer { peer }) if peer == first_rib_peer)
    );
    assert_eq!(
        peer_identity_series_count(
            &mgr.metrics,
            "bgp_peer_session_state",
            "fe80::1%eth1",
            "eth1"
        ),
        0
    );
    assert_eq!(
        peer_identity_series_count(
            &mgr.metrics,
            "bgp_session_down_total",
            "fe80::1%eth1",
            "eth1"
        ),
        0
    );
    assert!(matches!(
        rib_rx.try_recv(),
        Ok(RibUpdate::PeerDeleted { peer, .. }) if peer == last_rib_peer
    ));
    let removed = query_session_event_history(
        &mgr,
        Some(address.addr()),
        [SessionLifecycleEventType::PeerRemoved]
            .into_iter()
            .collect(),
        0,
    )
    .await;
    assert_eq!(
        removed
            .iter()
            .map(|event| event.peer_label.as_deref())
            .collect::<Vec<_>>(),
        vec![Some("fe80::1%eth0"), Some("fe80::1%eth1")]
    );
}

#[tokio::test]
async fn session_flap_does_not_reap_metric_series() {
    let (_cmd_tx, cmd_rx) = mpsc::channel(16);
    let (rib_tx, mut rib_rx) = mpsc::channel(64);
    let metrics = BgpMetrics::new();
    let metrics_view = metrics.clone();
    let mut mgr = PeerManager::new(
        cmd_rx,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        metrics,
        rib_tx,
        None,
    );
    let peer_addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    let counters = Arc::new(FakePeerCounters::default());
    insert_test_managed_peer_with_asn(
        &mut mgr,
        peer_addr,
        65002,
        fake_peer_handle(peer_addr, SessionState::Idle, None, counters.clone()),
        false,
    );
    seed_peer_metric_series(&metrics_view, "10.0.0.2");
    metrics_view.record_state_transition("10.0.0.2", "established", "idle");
    metrics_view.record_path_attribute_discarded("10.0.0.2", 4, 3);
    let before = peer_metric_series_count(&metrics_view, "10.0.0.2");

    // A static peer's session flap (BackToIdle) must keep its history.
    mgr.handle_session_notification(SessionNotification::BackToIdle {
        session_id: 1,
        role: rustbgpd_transport::SessionRole::Primary,
        peer_addr,
    })
    .await;

    assert!(mgr.peers.contains_key(&key(peer_addr)));
    assert_eq!(peer_metric_series_count(&metrics_view, "10.0.0.2"), before);
    let discard = metrics_view
        .registry()
        .gather()
        .into_iter()
        .find(|family| family.name() == "bgp_path_attribute_discarded_total")
        .expect("discard family remains registered across an ordinary reset");
    assert!((discard.get_metric()[0].get_counter().get_value() - 3.0).abs() < f64::EPSILON);
    assert!(rib_rx.try_recv().is_err(), "no PeerDeleted on a flap");
}

#[tokio::test]
async fn peer_presence_reconfigure_keeps_admin_event_but_stays_presence_silent() {
    let (_cmd_tx, cmd_rx) = mpsc::channel(16);
    let (rib_tx, mut rib_rx) = mpsc::channel(64);
    let metrics = BgpMetrics::new();
    let metrics_view = metrics.clone();
    let mut mgr = PeerManager::new(
        cmd_rx,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        metrics,
        rib_tx,
        None,
    );
    let peer_addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    let counters = Arc::new(FakePeerCounters::default());
    insert_test_managed_peer_with_asn(
        &mut mgr,
        peer_addr,
        65002,
        fake_peer_handle(peer_addr, SessionState::Established, None, counters.clone()),
        false,
    );
    seed_peer_metric_series(&metrics_view, "10.0.0.2");
    // A peer installed through the real path also carries its identity row.
    mgr.publish_peer_info_metric(&key(peer_addr));
    let before = peer_metric_series_count(&metrics_view, "10.0.0.2");

    // Reconfigure routes through the same delete primitive, but the
    // peer continues to exist — its series and history must survive, and
    // the edited description replaces the identity row in place.
    let mut new_config = make_config(peer_addr, 65002);
    new_config.description = "reshaped".to_string();
    mgr.reconfigure_peer(new_config).await.unwrap();

    assert!(mgr.peers.contains_key(&key(peer_addr)));
    assert_eq!(peer_metric_series_count(&metrics_view, "10.0.0.2"), before);
    assert_eq!(
        peer_info_series(&metrics_view, "10.0.0.2"),
        vec![peer_info_labels("65002", "reshaped", "")]
    );
    assert!(
        rib_rx.try_recv().is_err(),
        "no PeerDeleted on a reconfigure"
    );
    let presence = query_session_event_history(
        &mgr,
        Some(peer_addr),
        [
            SessionLifecycleEventType::PeerAdded,
            SessionLifecycleEventType::PeerRemoved,
        ]
        .into_iter()
        .collect(),
        0,
    )
    .await;
    assert!(presence.is_empty(), "reconfigure must be presence-silent");
    let admin = query_session_event_history(
        &mgr,
        Some(peer_addr),
        [SessionLifecycleEventType::PeerEnabled]
            .into_iter()
            .collect(),
        0,
    )
    .await;
    assert_eq!(admin.len(), 1, "reconfigure keeps its incarnation fence");
}

/// Every `bgp_peer_info` label set carrying `peer`, in label-sorted form.
fn peer_info_series(metrics: &BgpMetrics, peer: &str) -> Vec<Vec<(String, String)>> {
    metrics
        .registry()
        .gather()
        .into_iter()
        .filter(|family| family.name() == "bgp_peer_info")
        .flat_map(|family| {
            family
                .get_metric()
                .iter()
                .filter(|metric| {
                    metric
                        .get_label()
                        .iter()
                        .any(|label| label.name() == "peer" && label.value() == peer)
                })
                .map(|metric| {
                    assert!((metric.get_gauge().get_value() - 1.0).abs() < f64::EPSILON);
                    let mut labels = metric
                        .get_label()
                        .iter()
                        .map(|label| (label.name().to_owned(), label.value().to_owned()))
                        .collect::<Vec<_>>();
                    labels.sort();
                    labels
                })
                .collect::<Vec<_>>()
        })
        .collect()
}

fn peer_info_labels(
    remote_asn: &str,
    description: &str,
    peer_group: &str,
) -> Vec<(String, String)> {
    [
        ("description", description),
        ("interface", ""),
        ("peer", "10.0.0.2"),
        ("peer_group", peer_group),
        ("remote_asn", remote_asn),
    ]
    .into_iter()
    .map(|(name, value)| (name.to_owned(), value.to_owned()))
    .collect()
}

#[tokio::test(start_paused = true)]
async fn failed_start_reaps_only_the_provisional_outbound_gauges() {
    let mut mgr = test_peer_manager();
    let config = |name: &str, index| {
        let mut peer = make_config("fe80::1".parse().unwrap(), 65002);
        peer.interface = Some(name.to_owned());
        peer.scope_id = Some(index);
        peer
    };
    mgr.add_peer(config("eth1", 2)).await.unwrap();
    mgr.fail_next_peer_start = true;
    assert!(mgr.add_peer(config("eth0", 1)).await.is_err());
    assert!(!mgr.fail_next_peer_start);
    let families = mgr.metrics.registry().gather();
    for name in ["bgp_peer_slow", "bgp_peer_outbound_queue_depth"] {
        let family = families.iter().find(|f| f.name() == name).unwrap();
        let peers: Vec<_> = family
            .get_metric()
            .iter()
            .flat_map(prometheus::proto::Metric::get_label)
            .filter(|l| l.name() == "peer")
            .map(prometheus::proto::LabelPair::value)
            .collect();
        assert_eq!(peers, ["fe80::1%eth1"], "{name}");
    }
}
#[tokio::test(start_paused = true)]
async fn retention_gauge_follows_config_before_first_session() {
    let mut mgr = test_peer_manager();
    let address = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    let mut config = make_config(address, 65002);
    config.admin_down = Some("maintenance".into());
    config.retain_pre_policy = true;
    mgr.add_configured_peers(vec![config.clone()])
        .await
        .unwrap();
    let gauge = |mgr: &PeerManager| {
        mgr.metrics
            .registry()
            .gather()
            .into_iter()
            .find(|family| family.name() == "bgp_import_retained_routes")
            .and_then(|family| {
                family.get_metric().iter().find_map(|row| {
                    row.get_label()
                        .iter()
                        .any(|l| l.name() == "peer" && l.value() == "10.0.0.2")
                        .then(|| row.get_gauge().get_value())
                })
            })
    };
    assert_eq!(gauge(&mgr), Some(0.0));
    for retain in [false, true] {
        config.retain_pre_policy = retain;
        mgr.hot_update_peer(config.clone()).await.unwrap();
        assert_eq!(gauge(&mgr), retain.then_some(0.0));
    }
}

#[tokio::test(start_paused = true)]
async fn peer_info_follows_install_hot_update_and_delete() {
    let (_cmd_tx, cmd_rx) = mpsc::channel(16);
    let (rib_tx, _rib_rx) = mpsc::channel(64);
    let metrics = BgpMetrics::new();
    let metrics_view = metrics.clone();
    let mut mgr = PeerManager::new(
        cmd_rx,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        metrics,
        rib_tx,
        None,
    );
    let peer_addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    let mut config = make_config(peer_addr, 65002);
    config.description = "Example Member".to_string();
    mgr.add_peer(config).await.unwrap();

    assert_eq!(
        peer_info_series(&metrics_view, "10.0.0.2"),
        vec![peer_info_labels("65002", "Example Member", "")]
    );
    let session_id = mgr.peers[&key(peer_addr)].session_id();

    // A hot-applied description edit replaces the old identity row without
    // rebuilding the session.
    let mut renamed = make_config(peer_addr, 65002);
    renamed.description = "Renamed Member".to_string();
    mgr.hot_update_peer(renamed).await.unwrap();
    assert_eq!(mgr.peers[&key(peer_addr)].session_id(), session_id);
    assert_eq!(
        peer_info_series(&metrics_view, "10.0.0.2"),
        vec![peer_info_labels("65002", "Renamed Member", "")]
    );

    mgr.delete_peer(key(peer_addr), false).await.unwrap();
    assert_eq!(peer_info_series(&metrics_view, "10.0.0.2").len(), 0);
    assert_eq!(peer_metric_series_count(&metrics_view, "10.0.0.2"), 0);
}

#[test]
fn peer_presence_source_ordering_contracts() {
    let lifecycle = include_str!("../lifecycle.rs");
    let public_add = lifecycle
        .split_once("pub(super) async fn add_peer(")
        .unwrap()
        .1
        .split_once("pub(super) async fn runtime_create_peer")
        .unwrap()
        .0;
    let public_add = public_add.split_whitespace().collect::<Vec<_>>().join(" ");
    assert!(public_add.contains("add_peer_impl(config, enabled, true)"));
    let internal_add = lifecycle
        .split_once("pub(super) async fn add_peer_with_admin_state(")
        .unwrap()
        .1
        .split_once("async fn add_peer_impl")
        .unwrap()
        .0;
    let internal_add = internal_add
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    assert!(internal_add.contains("add_peer_impl(config, enabled, false)"));

    let reap = lifecycle
        .split_once("reap_deleted_peer_metric_series_for_key")
        .unwrap()
        .1;
    assert!(reap.find("PeerRemoved").unwrap() < reap.find("RibUpdate::PeerDeleted").unwrap());
    let deletion = lifecycle
        .split_once("pub(super) async fn delete_peer_checked")
        .unwrap()
        .1
        .split_once("pub(super) fn reap_deleted_peer_metric_series_for_key")
        .unwrap()
        .0;
    assert!(
        deletion.rfind("quiesce_retiring_session").unwrap()
            < deletion
                .find("reap_deleted_peer_metric_series_for_key")
                .unwrap()
    );
    assert!(!deletion.contains("PeerRemoved"));

    let publisher = include_str!("../events.rs")
        .split_once("pub(super) fn publish_session_event")
        .unwrap()
        .1
        .split_once("pub(super) fn publish_lifecycle_event")
        .unwrap()
        .0;
    assert!(
        publisher.find("push_back").unwrap() < publisher.find("session_events_tx.send").unwrap()
    );
}

#[tokio::test]
async fn dynamic_peer_auto_removal_reaps_metric_series() {
    let (_cmd_tx, cmd_rx) = mpsc::channel(16);
    let (rib_tx, mut rib_rx) = mpsc::channel(64);
    let metrics = BgpMetrics::new();
    let metrics_view = metrics.clone();
    let mut mgr = PeerManager::new(
        cmd_rx,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        metrics,
        rib_tx,
        None,
    );
    let peer_addr = PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)));
    let counters = Arc::new(FakePeerCounters::default());
    insert_test_managed_peer_with_asn(
        &mut mgr,
        peer_addr.addr(),
        65002,
        fake_peer_handle(peer_addr.addr(), SessionState::Idle, None, counters.clone()),
        false,
    );
    mgr.peers
        .get_mut(&key(peer_addr.addr()))
        .unwrap()
        .is_dynamic = true;
    mgr.dynamic_peer_count = 1;
    seed_peer_metric_series(&metrics_view, "10.0.0.2");

    // Auto-removal on idle is a full deletion for a dynamic peer.
    mgr.handle_session_notification(SessionNotification::BackToIdle {
        session_id: 1,
        role: rustbgpd_transport::SessionRole::Primary,
        peer_addr: peer_addr.addr(),
    })
    .await;

    assert!(mgr.peers.is_empty());
    assert_eq!(peer_metric_series_count(&metrics_view, "10.0.0.2"), 0);
    let update = rib_rx.try_recv().expect("PeerDeleted queued for the RIB");
    assert!(matches!(update, RibUpdate::PeerDeleted { peer, .. } if peer == peer_addr));
}

/// The 60s BMP stats tick sources RFC 8671 types 15/17 from the RIB's
/// per-peer Adj-RIB-Out family counts and RFC 9972 types 35/36/37 from
/// actor-owned Adj-RIB-In counters via one `QueryBmpPeerStats` round-trip.
fn rfc9972_stats_peer_handle(peer_addr: IpAddr) -> PeerHandle {
    use rustbgpd_transport::PeerCommand;

    let (session_tx, mut session_rx) = mpsc::channel::<PeerCommand>(8);
    let task = tokio::spawn(async move {
        while let Some(command) = session_rx.recv().await {
            match command {
                PeerCommand::QueryState { reply } => {
                    let mut state = policy_test_peer_state(peer_addr, SessionState::Established);
                    state.peer_asn = Some(65002);
                    state.remote_router_id = Some(Ipv4Addr::new(10, 0, 0, 2));
                    state.four_octet_as = Some(true);
                    state.prefix_count = 22;
                    state.max_prefix.prefix_count_ipv4 = 12;
                    state.max_prefix.prefix_count_ipv6 = 7;
                    state.policy_reject_counts = Some(rustbgpd_transport::PolicyRejectCounts {
                        ipv4_unicast: 2,
                        ipv6_unicast: 3,
                    });
                    state.pre_policy_route_counts =
                        Some(rustbgpd_transport::PrePolicyRouteCounts {
                            ipv4_unicast: 14,
                            ipv6_unicast: 10,
                        });
                    let mut negotiated = test_negotiated_session(true);
                    negotiated.families =
                        vec![(Afi::Ipv6, Safi::Unicast), (Afi::Ipv4, Safi::Unicast)];
                    state.negotiated_session = Some(negotiated);
                    let _ = reply.send(state);
                }
                PeerCommand::Shutdown => break,
                _ => {}
            }
        }
        Ok(())
    });
    PeerHandle::from_parts(session_tx, task)
}

#[tokio::test]
async fn periodic_bmp_stats_carry_adj_rib_out_counts() {
    let (_tx, rx) = mpsc::channel(16);
    let (rib_tx, mut rib_rx) = mpsc::channel(64);
    let (bmp_tx, mut bmp_rx) = mpsc::channel(16);
    let mut mgr = PeerManager::new(
        rx,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        BgpMetrics::new(),
        rib_tx,
        Some(bmp_tx),
    );
    let addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    insert_test_managed_peer(&mut mgr, addr, rfc9972_stats_peer_handle(addr), false);

    // Answer the single RIB-wide BMP peer-stats query.
    let rib_task = tokio::spawn(async move {
        while let Some(update) = rib_rx.recv().await {
            if let RibUpdate::QueryBmpPeerStats { reply } = update {
                let mut counts = std::collections::HashMap::new();
                counts.insert(
                    PeerId::from_addr(addr),
                    vec![
                        ((Afi::Ipv4, Safi::Unicast), 12_u64),
                        ((Afi::Ipv4, Safi::MplsVpn), 3_u64),
                    ],
                );
                let mut rpki_counts = std::collections::HashMap::new();
                rpki_counts.insert(
                    PeerId::from_addr(addr),
                    vec![(
                        (Afi::Ipv4, Safi::Unicast),
                        rustbgpd_rib::RpkiValidationCounts {
                            invalid: 2,
                            valid: 7,
                            not_found: 3,
                        },
                    )],
                );
                let _ = reply.send(rustbgpd_rib::BmpPeerStats {
                    adj_rib_out_post: counts,
                    rpki_adj_rib_in_post: Some(rpki_counts),
                });
                return;
            }
        }
        panic!("QueryBmpPeerStats never arrived");
    });

    mgr.emit_periodic_bmp_stats().await;
    rib_task.await.unwrap();

    match bmp_rx.recv().await.unwrap() {
        rustbgpd_bmp::BmpEvent::StatsReport {
            peer_info,
            adj_rib_in_routes,
            rfc9972_adj_rib_in_pre,
            rfc9972_adj_rib_in_post_total,
            rfc9972_adj_rib_in_post,
            rfc9972_policy_rejects,
            rfc9972_rpki_adj_rib_in_post,
            adj_rib_out_post,
        } => {
            assert_eq!(peer_info.peer_addr, addr);
            // The session's post-policy `prefix_count` (22) never reaches
            // the pre-policy statistics.
            assert_eq!(adj_rib_in_routes, Some(24));
            assert_eq!(rfc9972_adj_rib_in_pre, Some(vec![(1, 1, 14), (2, 1, 10)]));
            assert_eq!(rfc9972_adj_rib_in_post_total, Some(19));
            assert_eq!(rfc9972_adj_rib_in_post, Some(vec![(1, 1, 12), (2, 1, 7)]));
            assert_eq!(rfc9972_policy_rejects, Some(vec![(1, 1, 2), (2, 1, 3)]));
            assert_eq!(
                rfc9972_rpki_adj_rib_in_post,
                Some(vec![
                    (
                        1,
                        1,
                        rustbgpd_bmp::BmpRpkiValidationCounts {
                            invalid: 2,
                            valid: 7,
                            not_found: 3,
                        },
                    ),
                    (2, 1, rustbgpd_bmp::BmpRpkiValidationCounts::default(),),
                ]),
                "negotiated families include exact path counts and authoritative zero rows"
            );
            assert_eq!(
                adj_rib_out_post,
                Some(vec![(1, 1, 12), (1, 128, 3)]),
                "wire AFI/SAFI codes with AdjRibOut-derived counts"
            );
        }
        other => panic!("expected StatsReport, got {other:?}"),
    }
}

/// Types 7/18 are totals, so any negotiated family without a pre-policy count
/// removes them while the exact unicast type-19 rows stay; an absent session
/// count (retention off, eviction, `Block`, Add-Path) omits all three.
/// Break-to-red: summing only the unicast families regardless of the others
/// reports `Some(24)` in the VPN case.
#[test]
fn bmp_pre_policy_counts_emit_totals_only_for_unicast_only_sessions() {
    let addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    let mut state = policy_test_peer_state(addr, SessionState::Established);
    let mut negotiated = test_negotiated_session(true);
    negotiated.families = vec![(Afi::Ipv4, Safi::Unicast), (Afi::Ipv6, Safi::Unicast)];
    state.negotiated_session = Some(negotiated);
    assert_eq!(
        super::snapshot::bmp_pre_policy_counts(&state),
        (None, None),
        "no exact session count"
    );

    state.pre_policy_route_counts = Some(rustbgpd_transport::PrePolicyRouteCounts {
        ipv4_unicast: 14,
        ipv6_unicast: 10,
    });
    assert_eq!(
        super::snapshot::bmp_pre_policy_counts(&state),
        (Some(24), Some(vec![(1, 1, 14), (2, 1, 10)]))
    );

    let negotiated = state.negotiated_session.as_mut().unwrap();
    negotiated.families = vec![(Afi::Ipv4, Safi::Unicast)];
    assert_eq!(
        super::snapshot::bmp_pre_policy_counts(&state),
        (Some(14), Some(vec![(1, 1, 14)])),
        "only negotiated families are reported and summed"
    );

    let negotiated = state.negotiated_session.as_mut().unwrap();
    negotiated.families = vec![
        (Afi::Ipv4, Safi::Unicast),
        (Afi::Ipv6, Safi::Unicast),
        (Afi::Ipv4, Safi::MplsVpn),
    ];
    assert_eq!(
        super::snapshot::bmp_pre_policy_counts(&state),
        (None, Some(vec![(1, 1, 14), (2, 1, 10)])),
        "a VPN family has no pre-policy count, so no total"
    );

    let negotiated = state.negotiated_session.as_mut().unwrap();
    negotiated.families = vec![(Afi::Ipv4, Safi::MplsVpn)];
    assert_eq!(super::snapshot::bmp_pre_policy_counts(&state), (None, None));
}

#[tokio::test(start_paused = true)]
async fn bmp_peer_stats_admission_and_reply_share_one_deadline() {
    let (_tx, rx) = mpsc::channel(1);
    let (rib_tx, mut rib_rx) = mpsc::channel(1);
    let (blocker_reply, _blocker_rx) = tokio::sync::oneshot::channel();
    rib_tx
        .try_send(RibUpdate::QueryLocRibCount {
            reply: blocker_reply,
        })
        .unwrap();
    let mgr = PeerManager::new(
        rx,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        BgpMetrics::new(),
        rib_tx,
        None,
    );

    let actor = tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_millis(60)).await;
        assert!(matches!(
            rib_rx.recv().await,
            Some(RibUpdate::QueryLocRibCount { .. })
        ));
        let Some(RibUpdate::QueryBmpPeerStats { reply }) = rib_rx.recv().await else {
            panic!("expected the admitted BMP peer-stats query");
        };
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        drop(reply);
    });

    let started = tokio::time::Instant::now();
    assert!(mgr.query_bmp_peer_stats().await.is_none());
    assert_eq!(
        started.elapsed(),
        super::super::PEER_QUERY_TIMEOUT,
        "reply wait must consume only the admission deadline remainder"
    );
    actor.abort();
}

#[test]
fn rfc9972_stats_use_exact_unicast_counts_and_omit_for_effective_add_path() {
    let addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    let mut state = policy_test_peer_state(addr, SessionState::Established);
    state.prefix_count = 99;
    state.max_prefix.prefix_count_ipv4 = 12;
    state.max_prefix.prefix_count_ipv6 = 7;
    let mut negotiated = test_negotiated_session(true);
    negotiated.families = vec![
        (Afi::Ipv6, Safi::Unicast),
        (Afi::Ipv4, Safi::MplsVpn),
        (Afi::Ipv4, Safi::Unicast),
    ];
    state.negotiated_session = Some(negotiated);
    state.policy_reject_counts = Some(rustbgpd_transport::PolicyRejectCounts {
        ipv4_unicast: 4,
        ipv6_unicast: 5,
    });

    let counts = super::super::snapshot::rfc9972_adj_rib_in_counts(&state).unwrap();
    assert_eq!(
        counts.total, None,
        "a negotiated non-unicast family omits the global type 20 total"
    );
    assert_eq!(
        counts.per_family,
        vec![(1, 1, 12), (2, 1, 7)],
        "only exact IPv4/IPv6-unicast gauges are emitted in wire-family order"
    );
    assert_eq!(
        super::super::snapshot::rfc9972_policy_reject_counts(&state),
        Some(vec![(1, 1, 4), (2, 1, 5)]),
        "policy-reject counts follow negotiated unicast families in wire order"
    );

    state
        .negotiated_session
        .as_mut()
        .unwrap()
        .add_path_receive_families = vec![(Afi::Ipv4, Safi::MplsVpn)];
    let counts = super::super::snapshot::rfc9972_adj_rib_in_counts(&state).unwrap();
    assert_eq!(
        counts.total, None,
        "the negotiated non-unicast family still omits the global total"
    );
    assert_eq!(
        counts.per_family,
        vec![(1, 1, 12), (2, 1, 7)],
        "non-unicast Add-Path does not make the unicast gauges inexact"
    );

    state
        .negotiated_session
        .as_mut()
        .unwrap()
        .add_path_receive_families = vec![(Afi::Ipv4, Safi::Unicast)];
    assert_eq!(
        super::super::snapshot::rfc9972_adj_rib_in_counts(&state),
        None,
        "any effective unicast Add-Path receive family suppresses the whole gauge set"
    );
    assert_eq!(
        super::super::snapshot::rfc9972_policy_reject_counts(&state),
        Some(vec![(1, 1, 4), (2, 1, 5)]),
        "path-aware reject identity remains exact under Add-Path"
    );
    state.policy_reject_counts = Some(rustbgpd_transport::PolicyRejectCounts::default());
    assert_eq!(
        super::super::snapshot::rfc9972_policy_reject_counts(&state),
        Some(vec![(1, 1, 0), (2, 1, 0)]),
        "authoritative zero rows remain present"
    );
    state.negotiated_session.as_mut().unwrap().families =
        vec![(Afi::Ipv4, Safi::MplsVpn), (Afi::Ipv6, Safi::Unicast)];
    assert_eq!(
        super::super::snapshot::rfc9972_policy_reject_counts(&state),
        Some(vec![(2, 1, 0)]),
        "unnegotiated unicast families are omitted"
    );
    state.negotiated_session.as_mut().unwrap().families = vec![(Afi::Ipv4, Safi::MplsVpn)];
    assert_eq!(
        super::super::snapshot::rfc9972_policy_reject_counts(&state),
        None,
        "no negotiated IPv4/IPv6 unicast family omits type 22"
    );

    state.negotiated_session.as_mut().unwrap().families = vec![(Afi::Ipv4, Safi::Unicast)];
    state.policy_reject_counts = None;
    assert_eq!(
        super::super::snapshot::rfc9972_policy_reject_counts(&state),
        None,
        "unavailable retention authority omits type 22"
    );
}

#[test]
fn rfc9972_type_20_total_is_exact_only_for_unicast_only_sessions() {
    let addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    let mut state = policy_test_peer_state(addr, SessionState::Established);
    state.max_prefix.prefix_count_ipv4 = 12;
    state.max_prefix.prefix_count_ipv6 = 7;
    let mut negotiated = test_negotiated_session(true);
    negotiated.families = vec![(Afi::Ipv6, Safi::Unicast), (Afi::Ipv4, Safi::Unicast)];
    state.negotiated_session = Some(negotiated);

    let counts = super::super::snapshot::rfc9972_adj_rib_in_counts(&state).unwrap();
    assert_eq!(
        counts.total,
        Some(19),
        "unicast-only sessions emit the exact all-family type 20 total"
    );
    assert_eq!(counts.per_family, vec![(1, 1, 12), (2, 1, 7)]);

    state
        .negotiated_session
        .as_mut()
        .unwrap()
        .add_path_receive_families = vec![(Afi::Ipv4, Safi::Unicast)];
    assert_eq!(
        super::super::snapshot::rfc9972_adj_rib_in_counts(&state),
        None,
        "effective unicast Add-Path receive suppresses the gauge set"
    );
}

#[test]
fn rfc9972_rpki_counts_remain_exact_under_add_path_and_project_zero_rows() {
    let addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    let mut state = policy_test_peer_state(addr, SessionState::Established);
    let mut negotiated = test_negotiated_session(true);
    negotiated.families = vec![
        (Afi::Ipv6, Safi::Unicast),
        (Afi::Ipv4, Safi::MplsVpn),
        (Afi::Ipv4, Safi::Unicast),
    ];
    negotiated.add_path_receive_families = vec![(Afi::Ipv4, Safi::Unicast)];
    state.negotiated_session = Some(negotiated);

    let mut rpki = std::collections::HashMap::new();
    rpki.insert(
        PeerId::from_addr(addr),
        vec![(
            (Afi::Ipv4, Safi::Unicast),
            rustbgpd_rib::RpkiValidationCounts {
                invalid: 1,
                valid: 2,
                not_found: 3,
            },
        )],
    );
    assert_eq!(
        super::super::snapshot::rfc9972_rpki_validation_counts(
            PeerId::from_addr(addr),
            &state,
            Some(&rpki)
        ),
        Some(vec![
            (
                1,
                1,
                rustbgpd_bmp::BmpRpkiValidationCounts {
                    invalid: 1,
                    valid: 2,
                    not_found: 3,
                },
            ),
            (2, 1, rustbgpd_bmp::BmpRpkiValidationCounts::default()),
        ]),
        "path-aware RIB counters remain exact under Add-Path and project negotiated zero rows"
    );
    assert_eq!(
        super::super::snapshot::rfc9972_rpki_validation_counts(
            PeerId::from_addr(addr),
            &state,
            None
        ),
        None,
        "missing VRP authority omits types 35/36/37"
    );
}

#[tokio::test]
async fn periodic_bmp_stats_distinguish_state_timeout_from_departed_session() {
    let (_tx, rx) = mpsc::channel(16);
    let (rib_tx, mut rib_rx) = mpsc::channel(64);
    let (bmp_tx, mut bmp_rx) = mpsc::channel(16);
    let metrics = BgpMetrics::new();
    let mut mgr = PeerManager::new(
        rx,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        metrics.clone(),
        rib_tx,
        Some(bmp_tx),
    );
    let timed_out: IpAddr = "192.0.2.10".parse().unwrap();
    let departed: IpAddr = "192.0.2.11".parse().unwrap();
    insert_test_managed_peer(&mut mgr, timed_out, stalled_policy_query_handle(), false);
    insert_test_managed_peer(&mut mgr, departed, closed_peer_handle(), false);

    let rib_task = tokio::spawn(async move {
        while let Some(update) = rib_rx.recv().await {
            if let RibUpdate::QueryBmpPeerStats { reply } = update {
                let _ = reply.send(rustbgpd_rib::BmpPeerStats::default());
                return;
            }
        }
        panic!("QueryBmpPeerStats never arrived");
    });

    mgr.emit_periodic_bmp_stats().await;
    rib_task.await.unwrap();

    assert!(matches!(
        bmp_rx.try_recv(),
        Err(tokio::sync::mpsc::error::TryRecvError::Empty)
    ));
    assert_eq!(
        bmp_source_drop_metric(&metrics, "192.0.2.10", "state_query_timeout"),
        Some(1.0)
    );
    assert_eq!(
        bmp_source_drop_metric(&metrics, "192.0.2.11", "state_query_timeout"),
        None,
        "a closed session is definitive and must not be counted as a slow live peer"
    );
}

#[tokio::test]
async fn periodic_bmp_stats_channel_full_records_the_source_drop() {
    let (_tx, rx) = mpsc::channel(16);
    let (rib_tx, mut rib_rx) = mpsc::channel(64);
    let (bmp_tx, _bmp_rx) = mpsc::channel(1);
    let addr: IpAddr = "192.0.2.20".parse().unwrap();
    bmp_tx
        .try_send(BmpEvent::StatsReport {
            peer_info: rustbgpd_bmp::BmpPeerInfo {
                peer_addr: addr,
                neighbor: 1,
                peer_asn: 65002,
                peer_bgp_id: Ipv4Addr::UNSPECIFIED,
                peer_type: rustbgpd_bmp::BmpPeerType::Global,
                is_ipv6: false,
                is_post_policy: false,
                is_rib_out: false,
                is_as4: true,
                timestamp: std::time::SystemTime::now(),
            },
            adj_rib_in_routes: Some(0),
            rfc9972_adj_rib_in_pre: None,
            rfc9972_adj_rib_in_post_total: None,
            rfc9972_adj_rib_in_post: None,
            rfc9972_policy_rejects: None,
            rfc9972_rpki_adj_rib_in_post: None,
            adj_rib_out_post: None,
        })
        .unwrap();
    let metrics = BgpMetrics::new();
    let mut mgr = PeerManager::new(
        rx,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        metrics.clone(),
        rib_tx,
        Some(bmp_tx),
    );
    insert_test_managed_peer(
        &mut mgr,
        addr,
        fake_peer_handle(
            addr,
            SessionState::Established,
            Some(Ipv4Addr::new(192, 0, 2, 20)),
            Arc::new(FakePeerCounters::default()),
        ),
        false,
    );

    let rib_task = tokio::spawn(async move {
        while let Some(update) = rib_rx.recv().await {
            if let RibUpdate::QueryBmpPeerStats { reply } = update {
                let _ = reply.send(rustbgpd_rib::BmpPeerStats::default());
                return;
            }
        }
        panic!("QueryBmpPeerStats never arrived");
    });

    mgr.emit_periodic_bmp_stats().await;
    rib_task.await.unwrap();

    assert_eq!(
        bmp_source_drop_metric(&metrics, "192.0.2.20", "channel_full"),
        Some(1.0)
    );
}

/// Two neighbors on one link-local address own separate policy-routes
/// scopes: retiring one neighbor's policy reaps only its own series, and a
/// pending refresh fences only that neighbor's scope.
#[tokio::test]
async fn policy_route_reaper_keeps_same_address_siblings_separate() {
    let mut mgr = test_peer_manager();
    let metrics = mgr.metrics.clone();
    let address: IpAddr = "fe80::1425".parse().unwrap();
    let eth0 = scoped_key(address, "eth0");
    let eth1 = scoped_key(address, "eth1");
    for peer in [&eth0, &eth1] {
        insert_test_managed_peer_for_key(
            &mut mgr,
            peer,
            65002,
            acking_policy_handle(address, SessionState::Idle),
            false,
        );
        mgr.peers.get_mut(peer).unwrap().import_policy =
            Some(named_deny_policy_chain(&[Some("old-import")]));
        metrics.record_policy_routes(&peer.label(), "old-import", "import", "deny");
    }
    let prior = mgr.installed_policy_routes_reachability();

    mgr.peers.get_mut(&eth0).unwrap().import_policy =
        Some(named_deny_policy_chain(&[Some("new-import")]));
    assert_eq!(mgr.reap_retired_policy_routes(&prior), 1);
    let counter = |peer: &PeerKey| {
        policy_route_counter(&metrics, &peer.label(), "old-import", "import", "deny")
    };
    assert_eq!(counter(&eth0), None, "eth0 retired its old policy");
    assert_eq!(counter(&eth1), Some(1.0), "eth1 still runs it");

    let sibling_prior = mgr.installed_policy_routes_reachability();
    let sibling = mgr.peers.get_mut(&eth1).unwrap();
    sibling.import_policy = Some(named_deny_policy_chain(&[Some("new-import")]));
    sibling.pending_refresh = true;
    assert_eq!(mgr.reap_retired_policy_routes(&sibling_prior), 0);
    assert_eq!(
        counter(&eth1),
        Some(1.0),
        "a pending refresh fences its scope"
    );

    mgr.peers.get_mut(&eth1).unwrap().pending_refresh = false;
    assert_eq!(mgr.reap_retired_policy_routes(&sibling_prior), 1);
    assert_eq!(counter(&eth1), None);
}

/// A session can emit series under a chain it installed after its
/// acknowledgement timed out. When an acknowledged resend of the recorded
/// chain settles the scope, those series are reaped even though the
/// recorded chain did not change.
#[tokio::test]
async fn policy_route_reaper_reaps_a_late_installed_chain_once_settled() {
    let mut mgr = test_peer_manager();
    let metrics = mgr.metrics.clone();
    let address: IpAddr = "192.0.2.31".parse().unwrap();
    let peer = key(address);
    insert_test_managed_peer_for_key(
        &mut mgr,
        &peer,
        65002,
        acking_policy_handle(address, SessionState::Idle),
        false,
    );
    let managed = mgr.peers.get_mut(&peer).unwrap();
    managed.import_policy = Some(named_deny_policy_chain(&[Some("recorded")]));
    managed.import_install_unknown = true;
    metrics.record_policy_routes(&peer.label(), "recorded", "import", "deny");
    metrics.record_policy_routes(&peer.label(), "late", "import", "deny");
    let prior = mgr.installed_policy_routes_reachability();

    mgr.peers.get_mut(&peer).unwrap().import_install_unknown = false;
    assert_eq!(mgr.reap_retired_policy_routes(&prior), 1);
    let counter =
        |policy: &str| policy_route_counter(&metrics, &peer.label(), policy, "import", "deny");
    assert_eq!(counter("late"), None, "the late chain's series is reaped");
    assert_eq!(counter("recorded"), Some(1.0));
}

#[tokio::test]
async fn policy_route_reaper_heals_prior_pending_and_scopes_an_interface_move() {
    let mut mgr = test_peer_manager();
    let metrics = mgr.metrics.clone();
    let address: IpAddr = "fe80::1425".parse().unwrap();
    let eth0 = scoped_key(address, "eth0");
    insert_test_managed_peer_for_key(
        &mut mgr,
        &eth0,
        65002,
        acking_policy_handle(address, SessionState::Idle),
        true,
    );
    mgr.peers.get_mut(&eth0).unwrap().import_policy =
        Some(named_deny_policy_chain(&[Some("pending-old")]));
    metrics.record_policy_routes(&eth0.label(), "pending-old", "import", "deny");
    let pending_prior = mgr.installed_policy_routes_reachability();

    let peer = mgr.peers.get_mut(&eth0).unwrap();
    peer.import_policy = Some(named_deny_policy_chain(&[Some("settled-new")]));
    peer.pending_refresh = false;
    assert_eq!(mgr.reap_retired_policy_routes(&pending_prior), 1);
    assert_eq!(
        policy_route_counter(&metrics, &eth0.label(), "pending-old", "import", "deny"),
        None,
        "a successful clean state can retire history captured while pending"
    );

    // A replacement on another interface is its own scope: retiring the old
    // neighbor's series is the delete path's reap, never this one's.
    metrics.record_policy_routes(&eth0.label(), "settled-new", "import", "deny");
    let interface_prior = mgr.installed_policy_routes_reachability();
    mgr.peers.remove(&eth0);
    let eth9 = scoped_key(address, "eth9");
    insert_test_managed_peer_for_key(
        &mut mgr,
        &eth9,
        65002,
        acking_policy_handle(address, SessionState::Idle),
        false,
    );
    mgr.peers.get_mut(&eth9).unwrap().import_policy =
        Some(named_deny_policy_chain(&[Some("moved-new")]));
    assert_eq!(mgr.reap_retired_policy_routes(&interface_prior), 0);
}

#[test]
fn policy_route_reachability_uses_exact_bounded_policy_action_pairs() {
    use crate::peer_manager::policy::policy_routes_reachable_labels;

    let inline_permit = BTreeSet::from([("inline".to_string(), "permit".to_string())]);
    assert_eq!(policy_routes_reachable_labels(None), inline_permit);
    assert_eq!(
        policy_routes_reachable_labels(Some(&PolicyChain::new(Vec::new()))),
        inline_permit
    );

    let chain = named_deny_policy_chain(&[Some("named-deny"), None]);
    assert_eq!(
        policy_routes_reachable_labels(Some(&chain)),
        BTreeSet::from([
            ("chain_default_permit".to_string(), "permit".to_string()),
            ("inline".to_string(), "deny".to_string()),
            ("named-deny".to_string(), "deny".to_string()),
        ])
    );
}

#[test]
fn policy_route_retirement_actor_fences_are_definitive_and_staged() {
    let source = include_str!("../mod.rs");
    let arm = |start: &str, end: &str| {
        source
            .split_once(start)
            .unwrap_or_else(|| panic!("missing actor arm {start}"))
            .1
            .split_once(end)
            .unwrap_or_else(|| panic!("missing actor boundary after {start}"))
            .0
    };

    let catalog = arm(
        "PeerManagerCommand::OwnedCatalogMutation { mutation, reply } => {",
        "PeerManagerCommand::ReconfigurePeer",
    );
    assert!(catalog.contains("OwnedCatalogMutationOutcome::Success"));
    assert_eq!(catalog.matches("reap_retired_policy_routes").count(), 1);

    let sequential_group = arm(
        "PeerManagerCommand::SequentialSetPeerGroup {",
        "PeerManagerCommand::OwnedCatalogMutation { mutation, reply } => {",
    );
    assert!(sequential_group.contains("OwnedCatalogMutationOutcome::Success"));
    assert!(sequential_group.contains("installed_policy_routes_reachability"));
    assert_eq!(
        sequential_group
            .matches("reap_retired_policy_routes")
            .count(),
        1
    );

    let reconcile = arm(
        // The fields wrap outside select!, but the variant still bounds this arm.
        "PeerManagerCommand::ReconcilePeers {",
        "PeerManagerCommand::HotUpdatePeer",
    );
    assert!(reconcile.contains("result.authority == PeerReconcileAuthority::Known"));
    assert!(reconcile.contains("result.failures.is_empty()"));
    assert_eq!(reconcile.matches("reap_retired_policy_routes").count(), 1);

    let hot = arm(
        "PeerManagerCommand::HotUpdatePeer { config, reply } => {",
        "PeerManagerCommand::SyncExplainConfig",
    );
    assert!(hot.contains("OwnedHotUpdatePeerOutcome::Success"));
    assert_eq!(hot.matches("reap_retired_policy_routes").count(), 1);

    for (start, end) in [
        (
            "PeerManagerCommand::SetHonorGracefulShutdown { enabled, reply } => {",
            "PeerManagerCommand::SetHonorBlackhole",
        ),
        (
            "PeerManagerCommand::SetHonorBlackhole { enabled, reply } => {",
            "PeerManagerCommand::GetNeighborPolicyChains",
        ),
    ] {
        let honor = arm(start, end);
        assert!(honor.contains("if result.is_ok()"));
        assert_eq!(honor.matches("reap_retired_policy_routes").count(), 1);
    }

    let commit = arm(
        "PeerManagerCommand::CommitConfigSnapshotStage { reply } => {",
        "PeerManagerCommand::RuntimeConfigSnapshot",
    );
    assert!(commit.contains("staged_policy_routes_prior.take()"));
    assert_eq!(commit.matches("reap_retired_policy_routes").count(), 1);
    let stage = arm(
        "Some(InternalCommand::StageTransactionConfig {",
        "Some(InternalCommand::RestoreTransactionConfig",
    );
    assert!(stage.contains("self.staged_policy_routes_prior = None"));
    assert!(stage.contains("self.staged_policy_routes_prior = Some(policy_routes_prior)"));
    let restore = arm(
        "Some(InternalCommand::RestoreTransactionConfig {",
        "None => {}",
    );
    assert!(restore.contains("self.staged_policy_routes_prior = None"));
    assert!(!restore.contains("reap_retired_policy_routes"));
    let replace = arm(
        "Some(InternalCommand::ReplaceConfigSnapshot",
        "Some(InternalCommand::PlanAcceptedTransactionConfig",
    );
    assert!(replace.contains("self.staged_policy_routes_prior = None"));
    assert!(!replace.contains("reap_retired_policy_routes"));
    for (start, end) in [
        (
            "Some(InternalCommand::ApplyReloadGeneration { operation_id, candidate, actions, datasets, reply }) => {",
            "Some(InternalCommand::ApplyTransactionGeneration",
        ),
        (
            "Some(InternalCommand::ApplyTransactionGeneration { candidate, transaction, reply }) => {",
            "Some(InternalCommand::ReplaceConfigSnapshot",
        ),
    ] {
        let generation = arm(start, end);
        assert!(generation.contains("ReloadGenerationOutcome::Applied(_)"));
        assert_eq!(generation.matches("reap_retired_policy_routes").count(), 1);
    }
}

/// Acceptance: the policy-routes series scopes of two neighbors on one
/// link-local address carry each neighbor's own `peer` value, so retiring
/// one neighbor's policy series never touches the other's.
#[tokio::test]
async fn policy_routes_scopes_of_same_address_neighbors_stay_separate() {
    let (_cmd_tx, cmd_rx) = mpsc::channel(16);
    let (rib_tx, _rib_rx) = mpsc::channel(64);
    let mut mgr = PeerManager::new(
        cmd_rx,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        BgpMetrics::new(),
        rib_tx,
        None,
    );
    let addr: IpAddr = "fe80::1".parse().unwrap();
    for (interface, scope_id, session_id) in [("eth0", 2, 1), ("eth1", 3, 2)] {
        insert_test_scoped_managed_peer(
            &mut mgr,
            addr,
            interface,
            scope_id,
            session_id,
            fake_peer_handle(
                addr,
                SessionState::Established,
                None,
                Arc::new(FakePeerCounters::default()),
            ),
        );
    }
    let scopes = mgr.installed_policy_routes_reachability().peers();
    assert_eq!(
        scopes,
        BTreeSet::from(["fe80::1%eth0".to_owned(), "fe80::1%eth1".to_owned()])
    );
    for (_, managed) in mgr.peers.drain() {
        managed.into_parts().0.shutdown().await.unwrap().unwrap();
    }
}

#[tokio::test]
async fn bmp_peer_source_drops_seeded_only_when_bmp_configured() {
    let addr: IpAddr = "198.51.100.77".parse().unwrap();
    let label = "198.51.100.77";
    let reasons = [
        "channel_full",
        "channel_closed",
        "state_query_timeout",
        "no_stats_available",
        "encode_error",
    ];
    let rib_reasons = [
        "batch_over_limit",
        "rib_in_post_channel_full",
        "rib_in_post_channel_closed",
    ];

    // Without BMP configured: neighbor gets non-BMP alert counters, not bmp_source_drops_total.
    let (_cmd_tx, cmd_rx) = mpsc::channel(16);
    let (rib_tx, _rib_rx) = mpsc::channel(64);
    let metrics_no_bmp = BgpMetrics::new();
    let mut mgr_no_bmp = PeerManager::new(
        cmd_rx,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        metrics_no_bmp.clone(),
        rib_tx,
        None,
    );
    mgr_no_bmp.add_peer(make_config(addr, 65002)).await.unwrap();
    for reason in reasons {
        assert_eq!(
            bmp_source_drop_metric(&metrics_no_bmp, label, reason),
            None,
            "without BMP, bmp_source_drops_total ({reason}) must stay absent"
        );
    }

    // With BMP configured: neighbor gets the four session/peer-manager
    // bmp_source_drops_total series at 0; RIB reasons wait for their post-policy
    // context registration, and deleting the neighbor reaps the seeded series.
    let (_cmd_tx2, cmd_rx2) = mpsc::channel(16);
    let (rib_tx2, _rib_rx2) = mpsc::channel(64);
    let (bmp_tx, _bmp_rx) = mpsc::channel(16);
    let metrics_bmp = BgpMetrics::new();
    let mut mgr_bmp = PeerManager::new(
        cmd_rx2,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        metrics_bmp.clone(),
        rib_tx2,
        Some(bmp_tx),
    );
    mgr_bmp.add_peer(make_config(addr, 65002)).await.unwrap();
    for reason in reasons {
        assert_eq!(
            bmp_source_drop_metric(&metrics_bmp, label, reason),
            Some(0.0),
            "with BMP, bmp_source_drops_total ({reason}) must seed at 0"
        );
    }
    for reason in rib_reasons {
        assert_eq!(
            bmp_source_drop_metric(&metrics_bmp, label, reason),
            None,
            "RIB bmp_source_drops_total ({reason}) must wait for post context"
        );
    }
    mgr_bmp.delete_peer(key(addr), false).await.unwrap();
    for reason in reasons {
        assert_eq!(
            bmp_source_drop_metric(&metrics_bmp, label, reason),
            None,
            "deleting peer must reap bmp_source_drops_total ({reason})"
        );
    }
}

fn refusing_runtime_limit_handle() -> PeerHandle {
    let (commands, mut queue) = mpsc::channel::<PeerCommand>(8);
    let task = tokio::spawn(async move {
        while let Some(command) = queue.recv().await {
            match command {
                PeerCommand::UpdateRuntimeConfig { reply, .. } => {
                    let _ = reply.send(Err(
                        rustbgpd_transport::PeerCommandError::PendingRibAdmission,
                    ));
                }
                PeerCommand::Shutdown => break,
                _ => {}
            }
        }
        Ok(())
    });
    PeerHandle::from_parts(commands, task)
}

async fn hot_apply_limits(
    mgr: &mut PeerManager,
    config: PeerManagerNeighborConfig,
) -> Result<bool, rustbgpd_api::peer_types::PeerLifecycleError> {
    let change = rustbgpd_transport::ImportPolicyInstall::Change;
    let mut window = super::super::policy::CleanStateQueryWindow::default();
    mgr.hot_update_peer_in_place(
        config,
        change,
        false,
        &mut window,
        OperatorReadAdmission::Served,
    )
    .await
}

/// Removing a configured bound reaps its seeded zero series instead of
/// leaving a series that names no configured bound until deletion.
#[tokio::test]
async fn removed_max_prefix_bound_reaps_seeded_exceeded_series() {
    let mut mgr = test_peer_manager();
    let addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 8));
    mgr.add_peer_with_admin_state(make_config(addr, 65002), false)
        .await
        .unwrap();
    let count = |mgr: &PeerManager| {
        peer_counter_labeled_value(
            &mgr.metrics,
            "bgp_max_prefix_exceeded_total",
            "10.0.0.8",
            "ipv4_unicast",
            "accepted",
        )
    };
    let mut with_bound = super::admin_down::forward_config(&mgr, addr);
    with_bound.max_prefixes_ipv4 = Some(10);
    hot_apply_limits(&mut mgr, with_bound).await.unwrap();
    assert_eq!(count(&mgr), Some(0.0), "seed the bound while idle");
    mgr.metrics
        .record_max_prefix_exceeded("10.0.0.8", "ipv4_unicast", "accepted");
    let mut lower = super::admin_down::forward_config(&mgr, addr);
    lower.max_prefixes_ipv4 = Some(5);
    hot_apply_limits(&mut mgr, lower.clone()).await.unwrap();
    assert_eq!(count(&mgr), Some(1.0), "lowering retains the last count");
    let mut without_bound = super::admin_down::forward_config(&mgr, addr);
    without_bound.max_prefixes_ipv4 = None;
    hot_apply_limits(&mut mgr, without_bound).await.unwrap();
    assert_eq!(count(&mgr), None, "a removed bound leaves no series");
    hot_apply_limits(&mut mgr, lower).await.unwrap();
    assert_eq!(count(&mgr), Some(0.0), "re-adding starts a new series");
}

/// An update the session refused never applied its limit, so it must not
/// seed a zero series for the bound it did not install.
#[tokio::test]
async fn failed_max_prefix_update_does_not_seed_exceeded_series() {
    let mut mgr = test_peer_manager();
    let addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 9));
    insert_test_managed_peer(&mut mgr, addr, refusing_runtime_limit_handle(), false);
    let mut with_bound = super::admin_down::forward_config(&mgr, addr);
    with_bound.max_prefixes_ipv4 = Some(10);
    assert!(hot_apply_limits(&mut mgr, with_bound).await.is_err());
    assert_eq!(
        peer_counter_labeled_value(
            &mgr.metrics,
            "bgp_max_prefix_exceeded_total",
            "10.0.0.9",
            "ipv4_unicast",
            "accepted",
        ),
        None,
        "a refused update must not seed the unapplied bound"
    );
}
