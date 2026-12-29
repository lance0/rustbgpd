use super::notification::capture_session_logs;
use super::*;

/// Mutant: selecting Add-Path accounting from `path_id != 0`, or treating
/// absent/Send negotiation as Receive, makes at least one storage tuple differ.
#[test]
fn negotiated_receive_direction_selects_unicast_accounting_storage() {
    for (mode, expected_storage) in [
        (None, (1, 0, 0, 0)),
        (Some(AddPathMode::Send), (1, 0, 0, 0)),
        (Some(AddPathMode::Receive), (0, 2, 1, 2)),
        (Some(AddPathMode::Both), (0, 2, 1, 2)),
    ] {
        let mut session = make_test_session(65001, 65002);
        let mut negotiated = negotiated_session(65002, false);
        if let Some(mode) = mode {
            negotiated
                .add_path_families
                .insert((Afi::Ipv4, Safi::Unicast), mode);
        }
        install_test_negotiated_session(&mut session, negotiated);
        let prefix = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 24));
        assert!(session.remember_known_path(prefix, 0));
        let second_inserted = session.remember_known_path(prefix, 7);
        assert_eq!(second_inserted, expected_storage.1 == 2, "mode {mode:?}");
        assert_eq!(
            session.known_unicast_storage_counts(),
            expected_storage,
            "mode {mode:?}"
        );
        assert_eq!(session.known_prefix_count(), 1, "mode {mode:?}");
    }
}

/// Mutant: removing tuple deduplication increments the Add-Path refcount for
/// the repeated identity and makes the refcount total three instead of two.
#[test]
fn known_prefix_count_deduplicates_multiple_add_paths() {
    let mut session = make_test_session(65001, 65002);
    let mut negotiated = negotiated_session(65002, false);
    negotiated
        .add_path_families
        .insert((Afi::Ipv4, Safi::Unicast), AddPathMode::Receive);
    install_test_negotiated_session(&mut session, negotiated);
    let prefix = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 24));
    assert!(session.remember_known_path(prefix, 0));
    assert!(session.remember_known_path(prefix, 2));
    assert!(
        !session.remember_known_path(prefix, 2),
        "duplicate path announcements must not bump the refcount"
    );
    assert_eq!(session.known_unicast_storage_counts(), (0, 2, 1, 2));
    assert_eq!(session.known_prefix_count(), 1);
}

/// Mutant: deleting the per-prefix Add-Path refcount, or removing the prefix
/// on the first path withdrawal, makes the intermediate count zero.
#[test]
fn known_prefix_refcount_tracks_add_path_withdrawals() {
    let mut session = make_test_session(65001, 65002);
    let mut negotiated = negotiated_session(65002, false);
    negotiated
        .add_path_families
        .insert((Afi::Ipv4, Safi::Unicast), AddPathMode::Both);
    install_test_negotiated_session(&mut session, negotiated);
    let prefix = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 24));
    session.remember_known_path(prefix, 0);
    session.remember_known_path(prefix, 2);
    assert_eq!(session.known_prefix_count(), 1);
    assert!(session.forget_known_path(prefix, 0));
    assert_eq!(
        session.known_prefix_count(),
        1,
        "withdrawing one Add-Path path keeps the prefix counted"
    );
    assert!(
        !session.forget_known_path(prefix, 0),
        "duplicate withdrawals must not decrement the refcount"
    );
    assert_eq!(session.known_prefix_count(), 1);
    assert!(session.forget_known_path(prefix, 2));
    assert_eq!(
        session.known_prefix_count(),
        0,
        "the last path withdrawal removes the unique prefix"
    );
}

/// Mutant: counting only the plain set or only the Add-Path refcount map makes
/// this mixed-family total smaller than the two unique prefixes.
#[test]
fn mixed_family_modes_share_one_unique_prefix_count() {
    let mut session = make_test_session(65001, 65002);
    let mut negotiated = negotiated_session(65002, false);
    negotiated.negotiated_families = vec![(Afi::Ipv4, Safi::Unicast), (Afi::Ipv6, Safi::Unicast)];
    negotiated
        .add_path_families
        .insert((Afi::Ipv4, Safi::Unicast), AddPathMode::Both);
    negotiated
        .add_path_families
        .insert((Afi::Ipv6, Safi::Unicast), AddPathMode::Send);
    install_test_negotiated_session(&mut session, negotiated);

    let v4 = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 24));
    let v6 = Prefix::V6(Ipv6Prefix::new(Ipv6Addr::LOCALHOST, 128));
    assert!(session.remember_known_path(v4, 0));
    assert!(session.remember_known_path(v4, 7));
    assert!(session.remember_known_path(v6, 99));
    assert!(!session.remember_known_path(v6, 100));

    assert_eq!(session.known_unicast_storage_counts(), (1, 2, 1, 2));
    assert_eq!(session.known_prefix_count(), 2);
}

#[tokio::test]
async fn add_path_multiplicity_counts_one_prefix_for_max_prefix() {
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    let (client, _server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    while rib_rx.try_recv().is_ok() {}
    session.config.max_prefixes = Some(1);
    let mut negotiated = negotiated_session(65002, true);
    negotiated
        .add_path_families
        .insert((Afi::Ipv4, Safi::Unicast), AddPathMode::Both);
    install_test_negotiated_session(&mut session, negotiated);
    let attrs = vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath {
            segments: vec![AsPathSegment::AsSequence(vec![65002])],
        }),
        PathAttribute::NextHop(Ipv4Addr::new(10, 0, 0, 2)),
    ];
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
    let update = UpdateMessage::build(
        &[
            Ipv4NlriEntry { path_id: 1, prefix },
            Ipv4NlriEntry { path_id: 2, prefix },
        ],
        &[],
        &attrs,
        true,
        true,
        Ipv4UnicastMode::Body,
    );
    session.process_update(update).await;
    let RibUpdate::RoutesReceived { announced, .. } = rib_rx.try_recv().unwrap() else {
        panic!("expected same-prefix Add-Path routes to pass max-prefix");
    };
    assert_eq!(announced.len(), 2);
    assert_eq!(
        session.known_prefix_count(),
        1,
        "two Add-Path IDs for one prefix count as one unique prefix"
    );
    assert!(
        session.read_half.is_some(),
        "fixture must be connected before the over-limit update"
    );
    let second_prefix = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24);
    let update = UpdateMessage::build(
        &[Ipv4NlriEntry {
            path_id: 3,
            prefix: second_prefix,
        }],
        &[],
        &attrs,
        true,
        true,
        Ipv4UnicastMode::Body,
    );
    session.process_update(update).await;
    assert!(
        session.read_half.is_none(),
        "max-prefix overflow must drive the FSM teardown path"
    );
    assert_eq!(
        session.known_prefix_count(),
        0,
        "teardown must clear max-prefix accounting"
    );
}

/// Load-bearing metric proof: removing the ordinary UPDATE sync leaves the
/// announce/withdraw assertions stale; counting Add-Path IDs instead of unique
/// prefixes changes `1` to `2`; removing finite-to-unlimited child removal
/// leaves limit/headroom present after the runtime update.
#[tokio::test]
async fn max_prefix_capacity_metrics_follow_updates_and_runtime_limits() {
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    session.config.max_prefixes = Some(10);
    session.config.max_prefixes_ipv4 = Some(5);
    let (client, _server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    while rib_rx.try_recv().is_ok() {}
    install_dual_stack_session(&mut session, true);

    for scope in ["aggregate", "ipv4_unicast", "ipv6_unicast"] {
        assert_max_prefix_gauge(&session, "bgp_max_prefix_usage", scope, Some(0.0));
    }
    assert_max_prefix_gauge(&session, "bgp_max_prefix_limit", "aggregate", Some(10.0));
    assert_max_prefix_gauge(
        &session,
        "bgp_max_prefix_headroom",
        "ipv4_unicast",
        Some(5.0),
    );
    assert_max_prefix_gauge(&session, "bgp_max_prefix_limit", "ipv6_unicast", None);

    let prefix = v4_prefix(1);
    session.process_update(ipv4_announce(prefix, 1, true)).await;
    session.process_update(ipv4_announce(prefix, 2, true)).await;
    assert_max_prefix_gauge(&session, "bgp_max_prefix_usage", "aggregate", Some(1.0));
    assert_max_prefix_gauge(&session, "bgp_max_prefix_usage", "ipv4_unicast", Some(1.0));
    assert_max_prefix_gauge(
        &session,
        "bgp_max_prefix_headroom",
        "ipv4_unicast",
        Some(4.0),
    );

    session.process_update(ipv4_withdraw(prefix, 1, true)).await;
    assert_max_prefix_gauge(&session, "bgp_max_prefix_usage", "ipv4_unicast", Some(1.0));
    session.process_update(ipv4_withdraw(prefix, 2, true)).await;
    assert_max_prefix_gauge(&session, "bgp_max_prefix_usage", "aggregate", Some(0.0));
    assert_max_prefix_gauge(&session, "bgp_max_prefix_usage", "ipv4_unicast", Some(0.0));

    let (reply, done) = oneshot::channel();
    assert_eq!(
        session
            .handle_command(PeerCommand::UpdateRuntimeConfig {
                refusable: true,
                config: Box::new(crate::handle::PeerRuntimeConfigUpdate {
                    max_prefixes: None,
                    max_prefixes_ipv4: None,
                    max_prefixes_ipv6: None,
                    max_prefixes_received_ipv4: None,
                    max_prefixes_received_ipv6: None,
                    max_prefixes_family: session.config.max_prefixes_family,
                    max_prefix_action: crate::config::MaxPrefixAction::Shutdown,
                    max_prefix_warning_percent: None,
                    gr_stale_routes_time: session.config.gr_stale_routes_time,
                    gr_peer_restart_time_max: session.config.gr_peer_restart_time_max,
                    local_ipv6_nexthop: session.config.local_ipv6_nexthop,
                    remove_private_as: session.config.remove_private_as,
                    retain_pre_policy: session.config.retain_pre_policy,
                }),
                ticket: crate::CommandTicket::default(),
                reply,
            })
            .await,
        ControlFlow::Continue(())
    );
    done.await.unwrap().unwrap();
    for scope in ["aggregate", "ipv4_unicast", "ipv6_unicast"] {
        assert_max_prefix_gauge(&session, "bgp_max_prefix_usage", scope, Some(0.0));
        assert_max_prefix_gauge(&session, "bgp_max_prefix_limit", scope, None);
        assert_max_prefix_gauge(&session, "bgp_max_prefix_headroom", scope, None);
    }
}

/// Load-bearing lifecycle proof: replacing the `SessionDown` reap with zeroes
/// leaves a live series while disconnected, and removing the Established sync
/// leaves the reconnect snapshot absent rather than freshly zeroed.
#[tokio::test]
async fn max_prefix_capacity_metrics_reap_on_down_and_republish_on_reconnect() {
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    session.config.max_prefixes = Some(10);
    let (client, _server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    while rib_rx.try_recv().is_ok() {}
    session
        .process_update(ipv4_announce(v4_prefix(1), 0, false))
        .await;
    assert_max_prefix_gauge(&session, "bgp_max_prefix_usage", "aggregate", Some(1.0));

    session.drive_fsm(Event::ManualStop { reason: None }).await;
    assert_eq!(session.fsm.state(), SessionState::Idle);
    assert_max_prefix_gauge(&session, "bgp_max_prefix_usage", "aggregate", None);
    assert_max_prefix_gauge(&session, "bgp_max_prefix_limit", "aggregate", None);
    assert_max_prefix_gauge(&session, "bgp_max_prefix_headroom", "aggregate", None);

    let (client, _server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    assert_max_prefix_gauge(&session, "bgp_max_prefix_usage", "aggregate", Some(0.0));
    assert_max_prefix_gauge(&session, "bgp_max_prefix_limit", "aggregate", Some(10.0));
    assert_max_prefix_gauge(&session, "bgp_max_prefix_headroom", "aggregate", Some(10.0));
}

/// Load-bearing collision-loser proof: allowing an inbound candidate to own
/// or reap the shared label changes the primary's exact `2` usage or removes
/// it when the losing candidate drops.
#[tokio::test]
async fn collision_candidate_cannot_overwrite_or_reap_primary_capacity_metrics() {
    let metrics = BgpMetrics::new();
    let (mut primary, mut primary_rib_rx) =
        make_test_session_with_metrics_and_identity(metrics.clone(), SessionIdentity::primary(1));
    let (mut candidate, mut candidate_rib_rx) =
        make_test_session_with_metrics_and_identity(metrics, SessionIdentity::inbound_candidate(2));
    primary.config.max_prefixes_received_ipv4 = Some(10);
    candidate.config.max_prefixes_received_ipv4 = Some(10);
    let (primary_client, _primary_server) = connected_stream_pair().await;
    primary.test_install_stream(primary_client);
    establish_test_session(&mut primary, 65002).await;
    while primary_rib_rx.try_recv().is_ok() {}
    primary
        .process_update(ipv4_announce(v4_prefix(1), 0, false))
        .await;
    primary
        .process_update(ipv4_announce(v4_prefix(2), 0, false))
        .await;
    assert_eq!(
        peer_truth_gauge(
            &primary.metrics,
            "bgp_peer_session_established",
            &primary.peer_label,
            ""
        ),
        Some(1.0)
    );

    let (candidate_client, _candidate_server) = connected_stream_pair().await;
    candidate.test_install_stream(candidate_client);
    establish_test_session(&mut candidate, 65002).await;
    while candidate_rib_rx.try_recv().is_ok() {}
    candidate
        .process_update(ipv4_announce(v4_prefix(3), 0, false))
        .await;
    assert_max_prefix_gauge(&primary, "bgp_max_prefix_usage", "aggregate", Some(2.0));
    assert_max_prefix_gauge(
        &primary,
        "bgp_max_prefix_usage",
        "ipv4_unicast_received",
        Some(2.0),
    );
    assert_eq!(
        peer_truth_gauge(
            &primary.metrics,
            "bgp_peer_session_established",
            &primary.peer_label,
            ""
        ),
        Some(1.0),
        "inactive candidate must not overwrite active-primary truth"
    );

    candidate.config.max_prefixes_received_ipv4 = None;
    candidate.drop_received_tracking(Afi::Ipv4);
    assert_max_prefix_gauge(
        &primary,
        "bgp_max_prefix_usage",
        "ipv4_unicast_received",
        Some(2.0),
    );

    drop(candidate);
    assert_max_prefix_gauge(&primary, "bgp_max_prefix_usage", "aggregate", Some(2.0));
    assert_eq!(
        peer_truth_gauge(
            &primary.metrics,
            "bgp_peer_session_established",
            &primary.peer_label,
            ""
        ),
        Some(1.0),
        "dropping an inactive candidate must not zero active-primary truth"
    );
}

/// Load-bearing promoted-actor proof: removing either the activation command's
/// ownership flip or its synchronous snapshot leaves the exact `1` usage and
/// `9` headroom absent. `PeerManager` ordering is covered by its production-path
/// collision test.
#[tokio::test]
async fn promoted_collision_candidate_publishes_after_old_primary_quiesces() {
    let metrics = BgpMetrics::new();
    let (mut primary, mut primary_rib_rx) =
        make_test_session_with_metrics_and_identity(metrics.clone(), SessionIdentity::primary(1));
    let (mut candidate, mut candidate_rib_rx) =
        make_test_session_with_metrics_and_identity(metrics, SessionIdentity::inbound_candidate(2));
    let (primary_client, _primary_server) = connected_stream_pair().await;
    primary.test_install_stream(primary_client);
    establish_test_session(&mut primary, 65002).await;
    while primary_rib_rx.try_recv().is_ok() {}
    primary
        .process_update(ipv4_announce(v4_prefix(1), 0, false))
        .await;
    primary
        .process_update(ipv4_announce(v4_prefix(2), 0, false))
        .await;

    let (candidate_client, _candidate_server) = connected_stream_pair().await;
    candidate.test_install_stream(candidate_client);
    establish_test_session(&mut candidate, 65002).await;
    while candidate_rib_rx.try_recv().is_ok() {}
    candidate
        .process_update(ipv4_announce(v4_prefix(3), 0, false))
        .await;

    drop(primary);
    assert_max_prefix_gauge(&candidate, "bgp_max_prefix_usage", "aggregate", None);
    assert_eq!(
        peer_truth_gauge(
            &candidate.metrics,
            "bgp_peer_session_established",
            &candidate.peer_label,
            ""
        ),
        Some(0.0),
        "retiring primary must publish zero before ownership transfer"
    );
    let (reply, done) = oneshot::channel();
    assert_eq!(
        candidate
            .handle_command(PeerCommand::ActivateMaxPrefixMetrics {
                notification_idle_failures: 0,
                reply,
            })
            .await,
        ControlFlow::Continue(())
    );
    done.await.unwrap();
    assert_eq!(
        peer_truth_gauge(
            &candidate.metrics,
            "bgp_peer_session_established",
            &candidate.peer_label,
            ""
        ),
        Some(1.0),
        "promotion must synchronously publish the candidate FSM snapshot"
    );
    assert_max_prefix_gauge(&candidate, "bgp_max_prefix_usage", "aggregate", Some(1.0));
    assert_max_prefix_gauge(
        &candidate,
        "bgp_max_prefix_headroom",
        "aggregate",
        Some(9.0),
    );
}

/// Load-bearing refresh proof: removing the post-sweep metric sync leaves
/// usage at `2` after `EoRR` and at `2` after timeout instead of the exact `1`
/// then `0` snapshots below.
#[tokio::test(start_paused = true)]
async fn max_prefix_capacity_metrics_follow_eorr_and_timeout_reconciliation() {
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    session.config.max_prefixes = Some(10);
    session.config.max_prefixes_ipv4 = Some(5);
    let (client, _server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    while rib_rx.try_recv().is_ok() {}
    install_enhanced_refresh_session(&mut session, vec![(Afi::Ipv4, Safi::Unicast)], false);

    let replayed = v4_prefix(1);
    let omitted = v4_prefix(2);
    session
        .process_update(ipv4_announce(replayed, 0, false))
        .await;
    session
        .process_update(ipv4_announce(omitted, 0, false))
        .await;
    while rib_rx.try_recv().is_ok() {}
    session.begin_refresh_accounting(Afi::Ipv4, Safi::Unicast);
    session
        .process_update(ipv4_announce(replayed, 0, false))
        .await;
    session.end_refresh_accounting(Afi::Ipv4, Safi::Unicast);
    assert_max_prefix_gauge(&session, "bgp_max_prefix_usage", "aggregate", Some(1.0));
    assert_max_prefix_gauge(
        &session,
        "bgp_max_prefix_headroom",
        "ipv4_unicast",
        Some(4.0),
    );

    session
        .process_update(ipv4_announce(omitted, 0, false))
        .await;
    while rib_rx.try_recv().is_ok() {}
    session.begin_refresh_accounting(Afi::Ipv4, Safi::Unicast);
    tokio::time::advance(rustbgpd_rib::ERR_REFRESH_TIMEOUT).await;
    session.expire_refresh_accounting_windows().unwrap();
    assert!(matches!(
        rib_rx.try_recv(),
        Ok(RibUpdate::RouteRefreshTimeout {
            afi: Afi::Ipv4,
            safi: Safi::Unicast,
            ..
        })
    ));
    assert_max_prefix_gauge(&session, "bgp_max_prefix_usage", "aggregate", Some(0.0));
    assert_max_prefix_gauge(
        &session,
        "bgp_max_prefix_headroom",
        "ipv4_unicast",
        Some(5.0),
    );
}

/// Mutant: dropping the `max_prefixes_ipv4` check (or counting v6 into the
/// v4 budget) keeps the session up past the v4 bound; encoding the wrong
/// AFI/SAFI/bound corrupts the RFC 4486 Cease data.
#[tokio::test]
async fn per_family_max_prefix_limits_enforce_independently() {
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    let (client, mut server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    while rib_rx.try_recv().is_ok() {}
    session.config.max_prefixes_ipv4 = Some(2);
    session.config.max_prefixes_ipv6 = Some(1);
    install_dual_stack_session(&mut session, false);

    // v6 at its limit, v4 at its limit: both families full, session alive.
    session.process_update(ipv6_announce(v6_prefix(1), 0)).await;
    session
        .process_update(ipv4_announce(v4_prefix(1), 0, false))
        .await;
    session
        .process_update(ipv4_announce(v4_prefix(2), 0, false))
        .await;
    assert!(
        session.read_half.is_some(),
        "both families at their exact limits must not tear down"
    );
    assert_eq!(session.known_unicast_v4, 2);
    assert_eq!(session.known_unicast_v6, 1);

    // One more v4 route exceeds only the v4 bound.
    session
        .process_update(ipv4_announce(v4_prefix(3), 0, false))
        .await;
    assert!(
        session.read_half.is_none(),
        "exceeding the v4 bound must tear the session down"
    );
    let notif = read_until_notification(&mut server).await;
    assert_eq!(notif.code, NotificationCode::Cease);
    assert_eq!(notif.subcode, cease_subcode::MAX_PREFIXES);
    assert_eq!(
        notif.data.as_ref(),
        max_prefix_cease_data(Afi::Ipv4, Safi::Unicast, 2).as_slice(),
        "Cease/1 data must carry the exceeding family's AFI, SAFI, and bound"
    );
    assert_eq!(
        counter_value(
            &session.metrics,
            "bgp_max_prefix_exceeded_total",
            &session.peer_label,
            "ipv4_unicast",
        ),
        Some(1.0),
        "the shutdown counter names the failed accepted per-family bound"
    );
    assert_eq!(
        counter_value(
            &session.metrics,
            "bgp_max_prefix_exceeded_total",
            &session.peer_label,
            "ipv4_unicast_received",
        ),
        None,
        "the failed accepted bound must not occupy the received stage"
    );
    // Session reset clears per-family accounting like the aggregate's.
    assert_eq!(session.known_unicast_v4, 0);
    assert_eq!(session.known_unicast_v6, 0);
    assert_eq!(session.known_prefix_count(), 0);
}

/// Load-bearing proof for the max-prefix shutdown contract:
///
/// - removing `stop_requested = true` arms the reconnect timer on Idle;
/// - removing the lossless notification leaves the manager without the exact
///   generation/family/count/bound needed to latch passive paths;
/// - emitting bare Cease/1 with the N-bit retains the offending routes through
///   Notification GR instead of producing `PeerDown`;
/// - dropping RFC 8538 encapsulation loses the original Cease/1 reason/data.
#[tokio::test]
async fn max_prefix_with_notification_gr_latches_and_sends_encapsulated_hard_reset() {
    for helper_only in [false, true] {
        let mut peer_config = PeerConfig::new(65001, 65002, Ipv4Addr::new(10, 0, 0, 1));
        peer_config.connect_retry_secs = 1;
        peer_config.families = vec![(Afi::Ipv4, Safi::Unicast)];
        peer_config.graceful_restart = true;
        let mut config = TransportConfig::new(peer_config, "10.0.0.2:179".parse().unwrap());
        config.max_prefixes_ipv4 = Some(1);
        let (_cmd_tx, cmd_rx) = mpsc::channel(8);
        let (rib_tx, mut rib_rx) = mpsc::channel(64);
        let metrics = BgpMetrics::new();
        let (notify_tx, mut notify_rx) = crate::session_notification_channel(metrics.clone());
        let mut session = PeerSession::new_with_identity_and_lifecycle(
            config,
            metrics,
            cmd_rx,
            rib_tx,
            None,
            None,
            Some(notify_tx),
            None,
            None,
            None,
            None,
            false,
            SessionIdentity::primary(77),
        );
        let (client, mut server) = connected_stream_pair().await;
        session.test_install_stream(client);
        session.drive_fsm(Event::ManualStart).await;
        session
            .drive_fsm(Event::OpenReceived(notification_gr_open(helper_only)))
            .await;
        session.drive_fsm(Event::KeepaliveReceived).await;
        assert_eq!(session.fsm.state(), SessionState::Established);
        let negotiated = session.negotiated.as_ref().unwrap();
        assert_eq!(negotiated.peer_gr_capable, !helper_only);
        assert!(negotiated.peer_notification_gr);
        while rib_rx.try_recv().is_ok() {}
        while notify_rx.try_recv().is_ok() {}

        session
            .process_update(ipv4_announce(v4_prefix(1), 0, false))
            .await;
        while rib_rx.try_recv().is_ok() {}
        session
            .process_update(ipv4_announce(v4_prefix(2), 0, false))
            .await;

        assert!(
            session.stop_requested,
            "max-prefix must latch local restart off"
        );
        assert!(
            session.reconnect_timer.is_none(),
            "Idle transition must not arm deferred reconnect after max-prefix"
        );
        assert!(matches!(
            notify_rx.try_recv(),
            Ok(SessionNotification::MaxPrefixExceeded {
                session_id: 77,
                role: crate::SessionRole::Primary,
                count: 2,
                bound: 1,
                family: Some((Afi::Ipv4, Safi::Unicast)),
                ..
            })
        ));

        let notification = read_until_notification(&mut server).await;
        assert_eq!(notification.code, NotificationCode::Cease);
        assert_eq!(notification.subcode, cease_subcode::HARD_RESET);
        let mut encapsulated = vec![NotificationCode::Cease.as_u8(), cease_subcode::MAX_PREFIXES];
        encapsulated.extend_from_slice(&max_prefix_cease_data(Afi::Ipv4, Safi::Unicast, 1));
        assert_eq!(notification.data.as_ref(), encapsulated.as_slice());
        assert!(matches!(rib_rx.try_recv(), Ok(RibUpdate::PeerDown { .. })));
        assert!(
            !matches!(rib_rx.try_recv(), Ok(RibUpdate::PeerGracefulRestart { .. })),
            "Hard Reset must not retain over-limit routes through GR"
        );
    }
}

/// Mutant: charging v6 unicast routes against `max_prefixes_ipv4` (a single
/// shared counter) tears down before the v4 family used any of its budget.
#[tokio::test]
async fn one_family_cannot_consume_the_other_families_budget() {
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    let (client, mut server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    while rib_rx.try_recv().is_ok() {}
    session.config.max_prefixes_ipv4 = Some(10);
    install_dual_stack_session(&mut session, false);

    for index in 1..=10 {
        session
            .process_update(ipv6_announce(v6_prefix(index), 0))
            .await;
    }
    assert!(
        session.read_half.is_some(),
        "unlimited v6 routes must not consume the v4 budget"
    );
    for index in 1..=10 {
        session
            .process_update(ipv4_announce(v4_prefix(index), 0, false))
            .await;
    }
    assert!(
        session.read_half.is_some(),
        "v4 must retain its full headroom after 10 v6 routes"
    );
    session
        .process_update(ipv4_announce(v4_prefix(11), 0, false))
        .await;
    assert!(
        session.read_half.is_none(),
        "11th v4 route exceeds the bound"
    );
    let notif = read_until_notification(&mut server).await;
    assert_eq!(notif.subcode, cease_subcode::MAX_PREFIXES);
    assert_eq!(
        notif.data.as_ref(),
        max_prefix_cease_data(Afi::Ipv4, Safi::Unicast, 10).as_slice()
    );
}

/// Mutant: counting Add-Path multiplicity (paths instead of unique prefixes)
/// against the per-family bound diverges from the aggregate's pinned
/// unique-prefix semantics and tears down on the first UPDATE.
#[tokio::test]
async fn per_family_limit_counts_unique_prefixes_under_add_path() {
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    let (client, mut server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    while rib_rx.try_recv().is_ok() {}
    session.config.max_prefixes_ipv4 = Some(1);
    install_dual_stack_session(&mut session, true);

    let prefix = v4_prefix(1);
    session.process_update(ipv4_announce(prefix, 1, true)).await;
    session.process_update(ipv4_announce(prefix, 2, true)).await;
    assert!(
        session.read_half.is_some(),
        "two Add-Path IDs of one prefix count once against the per-family bound"
    );
    assert_eq!(session.known_unicast_v4, 1);

    session
        .process_update(ipv4_announce(v4_prefix(2), 3, true))
        .await;
    assert!(session.read_half.is_none());
    let notif = read_until_notification(&mut server).await;
    assert_eq!(notif.subcode, cease_subcode::MAX_PREFIXES);
    assert_eq!(
        notif.data.as_ref(),
        max_prefix_cease_data(Afi::Ipv4, Safi::Unicast, 1).as_slice()
    );
}

/// Mutant: double-counting a duplicate announcement, or failing to decrement
/// on withdrawal, falsely trips the bound at the boundary.
#[tokio::test]
async fn per_family_boundary_survives_duplicates_and_withdraw_reannounce() {
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    let (client, mut server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    while rib_rx.try_recv().is_ok() {}
    session.config.max_prefixes_ipv4 = Some(2);
    install_dual_stack_session(&mut session, false);

    session
        .process_update(ipv4_announce(v4_prefix(1), 0, false))
        .await;
    session
        .process_update(ipv4_announce(v4_prefix(2), 0, false))
        .await;
    // Duplicate announcement at the boundary must not double-count.
    session
        .process_update(ipv4_announce(v4_prefix(2), 0, false))
        .await;
    assert!(
        session.read_half.is_some(),
        "duplicate announcement at the bound must not tear down"
    );
    assert_eq!(session.known_unicast_v4, 2);

    // Withdrawal frees budget for a re-announcement at the boundary.
    session
        .process_update(ipv4_withdraw(v4_prefix(1), 0, false))
        .await;
    assert_eq!(session.known_unicast_v4, 1);
    session
        .process_update(ipv4_announce(v4_prefix(3), 0, false))
        .await;
    assert!(
        session.read_half.is_some(),
        "withdraw-then-announce at the bound must not tear down"
    );

    session
        .process_update(ipv4_announce(v4_prefix(4), 0, false))
        .await;
    assert!(session.read_half.is_none(), "one past the bound tears down");
    let notif = read_until_notification(&mut server).await;
    assert_eq!(notif.subcode, cease_subcode::MAX_PREFIXES);
}

/// Mutant: sweeping ERR stale plain prefixes without decrementing the
/// per-family counter leaves phantom v4 budget consumption; the post-EoRR
/// announcement then falsely exceeds `max_prefixes_ipv4`. Mirrors the
/// aggregate's `eorr_reconciles_omitted_prefix_before_later_max_prefix_check`.
#[tokio::test]
async fn eorr_reconciles_per_family_accounting_before_later_check() {
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    install_enhanced_refresh_session(&mut session, vec![(Afi::Ipv4, Safi::Unicast)], false);
    session.config.max_prefixes_ipv4 = Some(2);
    let replayed = v4_prefix(1);
    let omitted = v4_prefix(2);
    session.remember_known_path(Prefix::V4(replayed), 0);
    session.remember_known_path(Prefix::V4(omitted), 0);
    assert_eq!(session.known_unicast_v4, 2);

    buffer_route_refresh(
        &mut session,
        Afi::Ipv4,
        Safi::Unicast,
        RouteRefreshSubtype::BoRR,
    );
    session.process_read_buffer().await;
    assert!(matches!(
        rib_rx.try_recv(),
        Ok(RibUpdate::BeginRouteRefresh { .. })
    ));
    session
        .process_update(ipv4_announce(replayed, 0, false))
        .await;
    assert!(matches!(
        rib_rx.try_recv(),
        Ok(RibUpdate::RoutesReceived { .. })
    ));
    buffer_route_refresh(
        &mut session,
        Afi::Ipv4,
        Safi::Unicast,
        RouteRefreshSubtype::EoRR,
    );
    session.process_read_buffer().await;
    assert!(matches!(
        rib_rx.try_recv(),
        Ok(RibUpdate::EndRouteRefresh { .. })
    ));
    assert_eq!(
        session.known_unicast_v4, 1,
        "EoRR sweep must release the omitted prefix's per-family budget"
    );

    session
        .process_update(ipv4_announce(v4_prefix(3), 0, false))
        .await;
    assert!(
        matches!(rib_rx.try_recv(), Ok(RibUpdate::RoutesReceived { .. })),
        "post-EoRR announcement within the reconciled bound must be accepted"
    );
    assert_eq!(session.known_unicast_v4, 2);
}

/// Mutant: dropping the immediate evaluation on `UpdateRuntimeConfig` leaves
/// a quiet peer holding more routes than the operator's new per-family bound
/// until its next UPDATE.
#[tokio::test]
async fn runtime_lowering_per_family_limit_enforces_immediately() {
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    let (client, mut server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    while rib_rx.try_recv().is_ok() {}
    install_dual_stack_session(&mut session, false);
    for index in 1..=3 {
        session
            .process_update(ipv4_announce(v4_prefix(index), 0, false))
            .await;
    }
    assert!(session.read_half.is_some());

    let (reply, done) = oneshot::channel();
    assert_eq!(
        session
            .handle_command(PeerCommand::UpdateRuntimeConfig {
                refusable: true,
                config: Box::new(crate::handle::PeerRuntimeConfigUpdate {
                    max_prefixes: None,
                    max_prefixes_ipv4: Some(1),
                    max_prefixes_ipv6: None,
                    max_prefixes_received_ipv4: None,
                    max_prefixes_received_ipv6: None,
                    max_prefixes_family: session.config.max_prefixes_family,
                    max_prefix_action: crate::config::MaxPrefixAction::Shutdown,
                    max_prefix_warning_percent: None,
                    gr_stale_routes_time: 360,
                    gr_peer_restart_time_max: 4095,
                    local_ipv6_nexthop: None,
                    remove_private_as: RemovePrivateAs::Disabled,
                    retain_pre_policy: false,
                }),
                ticket: crate::CommandTicket::default(),
                reply,
            })
            .await,
        ControlFlow::Continue(())
    );
    done.await.unwrap().unwrap();
    assert!(
        session.read_half.is_none(),
        "lowering max_prefixes_ipv4 below the current count must tear down immediately"
    );
    let notif = read_until_notification(&mut server).await;
    assert_eq!(notif.code, NotificationCode::Cease);
    assert_eq!(notif.subcode, cease_subcode::MAX_PREFIXES);
    assert_eq!(
        notif.data.as_ref(),
        max_prefix_cease_data(Afi::Ipv4, Safi::Unicast, 1).as_slice()
    );
}

/// Pins the aggregate's documented hot-apply semantics (ADR-0108): lowering
/// the legacy `max_prefixes` below the current count trips on the NEXT
/// received UPDATE, not on apply.
#[tokio::test]
async fn runtime_lowering_aggregate_limit_keeps_next_update_semantics() {
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    let (client, mut server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    while rib_rx.try_recv().is_ok() {}
    install_dual_stack_session(&mut session, false);
    session
        .process_update(ipv4_announce(v4_prefix(1), 0, false))
        .await;
    session
        .process_update(ipv4_announce(v4_prefix(2), 0, false))
        .await;

    let (reply, done) = oneshot::channel();
    assert_eq!(
        session
            .handle_command(PeerCommand::UpdateRuntimeConfig {
                refusable: true,
                config: Box::new(crate::handle::PeerRuntimeConfigUpdate {
                    max_prefixes: Some(1),
                    max_prefixes_ipv4: None,
                    max_prefixes_ipv6: None,
                    max_prefixes_received_ipv4: None,
                    max_prefixes_received_ipv6: None,
                    max_prefixes_family: session.config.max_prefixes_family,
                    max_prefix_action: crate::config::MaxPrefixAction::Shutdown,
                    max_prefix_warning_percent: None,
                    gr_stale_routes_time: 360,
                    gr_peer_restart_time_max: 4095,
                    local_ipv6_nexthop: None,
                    remove_private_as: RemovePrivateAs::Disabled,
                    retain_pre_policy: false,
                }),
                ticket: crate::CommandTicket::default(),
                reply,
            })
            .await,
        ControlFlow::Continue(())
    );
    done.await.unwrap().unwrap();
    assert!(
        session.read_half.is_some(),
        "aggregate lowering must not enforce until the next UPDATE"
    );

    session
        .process_update(ipv4_announce(v4_prefix(3), 0, false))
        .await;
    assert!(session.read_half.is_none());
    let notif = read_until_notification(&mut server).await;
    assert_eq!(notif.subcode, cease_subcode::MAX_PREFIXES);
    assert!(
        notif.data.is_empty(),
        "aggregate Cease/1 keeps its historical empty data"
    );
}

/// Regression pin: with only the legacy aggregate configured, behavior is
/// unchanged — teardown at the same point, empty NOTIFICATION data.
#[test]
fn aggregate_max_prefix_alone_behaves_as_before() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let (mut session, mut server) = runtime.block_on(async {
        let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
        let (client, server) = connected_stream_pair().await;
        session.test_install_stream(client);
        establish_test_session(&mut session, 65002).await;
        while rib_rx.try_recv().is_ok() {}
        session.config.max_prefixes = Some(2);
        install_dual_stack_session(&mut session, false);
        session
            .process_update(ipv4_announce(v4_prefix(1), 0, false))
            .await;
        session.process_update(ipv6_announce(v6_prefix(1), 0)).await;
        (session, server)
    });
    assert!(session.read_half.is_some(), "at the aggregate bound: alive");
    let events = capture_session_logs(|| {
        runtime.block_on(session.process_update(ipv6_announce(v6_prefix(2), 0)));
    });
    assert!(
        session.read_half.is_none(),
        "aggregate counts across families exactly as before"
    );
    let notif = runtime.block_on(read_until_notification(&mut server));
    assert_eq!(notif.code, NotificationCode::Cease);
    assert_eq!(notif.subcode, cease_subcode::MAX_PREFIXES);
    assert!(notif.data.is_empty(), "aggregate Cease/1 data stays empty");

    let exceeded: Vec<_> = events
        .iter()
        .filter(|event| event.get("message").map(String::as_str) == Some("max prefix exceeded"))
        .collect();
    assert_eq!(exceeded.len(), 1, "{events:?}");
    let event = exceeded[0];
    assert_eq!(event.get("level").map(String::as_str), Some("WARN"));
    assert_eq!(event.get("peer").map(String::as_str), Some("10.0.0.2"));
    assert_eq!(event.get("count").map(String::as_str), Some("3"));
    assert_eq!(event.get("max").map(String::as_str), Some("2"));
}

/// Regression: max-prefix enforcement must count EVPN keys (and `FlowSpec`
/// rules) alongside unicast prefixes. Prior to the fix, `known_prefix_count`
/// only counted unique unicast prefixes, so a peer could flood arbitrary
/// EVPN routes without tripping the configured cap.
#[tokio::test]
async fn evpn_routes_counted_toward_max_prefix() {
    use rustbgpd_wire::{
        EthernetSegmentIdentifier, EthernetTagId, EvpnMacIp, EvpnRoute, MacAddress, MpReachNlri,
        MplsLabel, RouteDistinguisher,
    };
    let (mut session, _rib_rx) = make_test_session_with_rib(65001, 65001);
    let (client, _server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65001).await;
    session.config.max_prefixes = Some(2);
    let mut negotiated = NegotiatedSession::default();
    negotiated.peer_asn = 65001;
    negotiated.peer_router_id = Ipv4Addr::new(10, 0, 0, 2);
    negotiated.hold_time = 90;
    negotiated.keepalive_interval = 30;
    negotiated.four_octet_as = true;
    negotiated.negotiated_families = vec![(Afi::L2Vpn, Safi::Evpn)];
    session.negotiated = Some(Arc::new(negotiated));
    let make_route = |mac_lo: u8| -> EvpnRoute {
        EvpnRoute::MacIp(EvpnMacIp {
            rd: RouteDistinguisher([0, 0, 0xFD, 0xE8, 0, 0, 0, 100]),
            esi: EthernetSegmentIdentifier::ZERO,
            ethernet_tag: EthernetTagId(100),
            mac: MacAddress([0x02, 0x00, 0x00, 0xAA, 0xBB, mac_lo]),
            ip: None,
            label1: MplsLabel::new(10_000),
            label2: None,
        })
    };
    let send_announces = |routes: Vec<EvpnRoute>| {
        let attrs = vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath { segments: vec![] }),
            PathAttribute::MpReachNlri(Box::new(MpReachNlri {
                afi: Afi::L2Vpn,
                safi: Safi::Evpn,
                next_hop: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
                link_local_next_hop: None,
                announced: vec![],
                flowspec_announced: vec![],
                evpn_announced: routes,
                bgpls_announced: vec![],
                labeled_announced: vec![],
                vpn_announced: vec![],
                rtc_announced: vec![],
                vpn_flowspec_announced: vec![],
            })),
        ];
        UpdateMessage::build(&[], &[], &attrs, true, false, Ipv4UnicastMode::MpReach)
    };
    // Push 2 EVPN routes — at the limit, should not trip.
    session
        .process_update(send_announces(vec![make_route(0x01), make_route(0x02)]))
        .await;
    assert_eq!(
        session.known_prefix_count(),
        2,
        "EVPN routes must contribute to the prefix count"
    );
    assert!(
        session.read_half.is_some(),
        "fixture must be connected before the over-limit update"
    );
    // Push a 3rd — must exceed max_prefixes = 2.
    session
        .process_update(send_announces(vec![make_route(0x03)]))
        .await;
    assert!(
        session.read_half.is_none(),
        "max-prefix overflow must drive the FSM teardown path"
    );
    assert_eq!(
        session.known_prefix_count(),
        0,
        "teardown must clear max-prefix accounting"
    );
}

/// Max-prefix enforcement must count RTC membership NLRI alongside the
/// other families.
#[tokio::test]
async fn rtc_routes_counted_toward_max_prefix() {
    use rustbgpd_wire::{MpReachNlri, RtcNlri};
    let (mut session, _rib_rx) = make_test_session_with_rib(65001, 65001);
    let (client, _server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65001).await;
    session.config.max_prefixes = Some(2);
    let mut negotiated = NegotiatedSession::default();
    negotiated.peer_asn = 65001;
    negotiated.peer_router_id = Ipv4Addr::new(10, 0, 0, 2);
    negotiated.hold_time = 90;
    negotiated.keepalive_interval = 30;
    negotiated.four_octet_as = true;
    negotiated.negotiated_families = vec![(Afi::Ipv4, Safi::RtConstrain)];
    session.negotiated = Some(Arc::new(negotiated));
    let make_nlri = |admin: u64| RtcNlri::new(65001, 0x0002_FDE9_0000_0000 | admin, 96).unwrap();
    let send_announces = |nlris: Vec<RtcNlri>| {
        let attrs = vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath { segments: vec![] }),
            PathAttribute::MpReachNlri(Box::new(MpReachNlri {
                afi: Afi::Ipv4,
                safi: Safi::RtConstrain,
                next_hop: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
                link_local_next_hop: None,
                announced: vec![],
                flowspec_announced: vec![],
                evpn_announced: vec![],
                bgpls_announced: vec![],
                labeled_announced: vec![],
                vpn_announced: vec![],
                rtc_announced: nlris,
                vpn_flowspec_announced: vec![],
            })),
        ];
        UpdateMessage::build(&[], &[], &attrs, true, false, Ipv4UnicastMode::MpReach)
    };
    session
        .process_update(send_announces(vec![make_nlri(1), make_nlri(2)]))
        .await;
    assert_eq!(
        session.known_prefix_count(),
        2,
        "RTC routes must contribute to the prefix count"
    );
    assert!(session.read_half.is_some());
    session
        .process_update(send_announces(vec![make_nlri(3)]))
        .await;
    assert!(
        session.read_half.is_none(),
        "max-prefix overflow must drive the FSM teardown path"
    );
    assert_eq!(
        session.known_prefix_count(),
        0,
        "teardown must clear max-prefix accounting"
    );
}

/// Deny-all import policy: every announcement is a policy reject, so the
/// accepted count stays zero while the pre-policy received count grows.
fn install_deny_all_import_policy(session: &mut PeerSession) {
    session.install_import_policy(Some(PolicyChain::new(vec![Policy {
        entries: vec![],
        default_action: PolicyAction::Deny,
    }])));
}

fn received_runtime_update(
    session: &PeerSession,
    max_prefixes_received_ipv4: Option<u32>,
) -> crate::handle::PeerRuntimeConfigUpdate {
    crate::handle::PeerRuntimeConfigUpdate {
        max_prefixes: None,
        max_prefixes_ipv4: None,
        max_prefixes_ipv6: None,
        max_prefixes_received_ipv4,
        max_prefixes_received_ipv6: None,
        max_prefixes_family: session.config.max_prefixes_family,
        max_prefix_action: session.config.max_prefix_action,
        max_prefix_warning_percent: session.config.max_prefix_warning_percent,
        gr_stale_routes_time: session.config.gr_stale_routes_time,
        gr_peer_restart_time_max: session.config.gr_peer_restart_time_max,
        local_ipv6_nexthop: session.config.local_ipv6_nexthop,
        remove_private_as: session.config.remove_private_as,
        retain_pre_policy: session.config.retain_pre_policy,
    }
}

/// Mutant: counting only accepted prefixes never trips the received bound;
/// dropping `forget_rejected_path` on an explicit withdrawal keeps the
/// withdrawn slot consumed and tears down one announcement early; dropping
/// the dedupe double-counts the re-announced prefix.
#[tokio::test]
async fn received_limit_counts_rejected_prefixes_and_frees_withdrawn_ones() {
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    let (client, mut server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    while rib_rx.try_recv().is_ok() {}
    session.config.max_prefixes_received_ipv4 = Some(2);
    install_dual_stack_session(&mut session, false);
    install_deny_all_import_policy(&mut session);

    session
        .process_update(ipv4_announce(v4_prefix(1), 0, false))
        .await;
    session
        .process_update(ipv4_announce(v4_prefix(2), 0, false))
        .await;
    assert_eq!(session.known_unicast_v4, 0, "policy rejected every route");
    assert_eq!(session.received_unicast_v4(), 2);
    assert!(
        session.read_half.is_some(),
        "at the bound must not tear down"
    );
    session
        .process_update(ipv4_announce(v4_prefix(2), 0, false))
        .await;
    assert_eq!(
        session.received_unicast_v4(),
        2,
        "re-announcing a rejected prefix is free"
    );
    assert_max_prefix_gauge(
        &session,
        "bgp_max_prefix_usage",
        "ipv4_unicast_received",
        Some(2.0),
    );
    assert_max_prefix_gauge(
        &session,
        "bgp_max_prefix_limit",
        "ipv4_unicast_received",
        Some(2.0),
    );
    assert_max_prefix_gauge(
        &session,
        "bgp_max_prefix_headroom",
        "ipv4_unicast_received",
        Some(0.0),
    );
    assert_max_prefix_gauge(
        &session,
        "bgp_max_prefix_usage",
        "ipv6_unicast_received",
        None,
    );
    assert_max_prefix_gauge(&session, "bgp_max_prefix_usage", "ipv4_unicast", Some(0.0));

    session
        .process_update(ipv4_withdraw(v4_prefix(1), 0, false))
        .await;
    assert_eq!(
        session.received_unicast_v4(),
        1,
        "withdrawing a rejected prefix frees its slot"
    );
    session
        .process_update(ipv4_announce(v4_prefix(3), 0, false))
        .await;
    assert_eq!(session.received_unicast_v4(), 2);
    assert!(session.read_half.is_some());
    while rib_rx.try_recv().is_ok() {}

    session
        .process_update(ipv4_announce(v4_prefix(1), 0, false))
        .await;
    assert!(
        session.read_half.is_none(),
        "exceeding the received bound must tear the session down"
    );
    let notif = read_until_notification(&mut server).await;
    assert_eq!(notif.code, NotificationCode::Cease);
    assert_eq!(notif.subcode, cease_subcode::MAX_PREFIXES);
    assert_eq!(
        notif.data.as_ref(),
        max_prefix_cease_data(Afi::Ipv4, Safi::Unicast, 2).as_slice(),
        "Cease/1 data must carry the family and the received bound"
    );
    assert_eq!(
        session.received_unicast_v4(),
        0,
        "teardown clears received accounting"
    );
    assert!(session.rejected_plain_prefixes.is_empty());
}

/// Mutant: leaving the accepted-route bounds in the violation order ahead of
/// the received one is fine, but charging accepted routes twice (once per
/// bound) trips at two accepted prefixes; dropping the accepted side from the
/// received count lets three announced prefixes pass a bound of two.
#[tokio::test]
async fn received_limit_counts_accepted_and_rejected_prefixes_together() {
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    let (client, mut server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    while rib_rx.try_recv().is_ok() {}
    session.config.max_prefixes_received_ipv4 = Some(2);
    install_dual_stack_session(&mut session, false);

    session
        .process_update(ipv4_announce(v4_prefix(1), 0, false))
        .await;
    assert_eq!(session.known_unicast_v4, 1);
    assert_eq!(session.received_unicast_v4(), 1);
    install_deny_all_import_policy(&mut session);
    session
        .process_update(ipv4_announce(v4_prefix(2), 0, false))
        .await;
    assert_eq!(session.known_unicast_v4, 1);
    assert_eq!(session.received_unicast_v4(), 2);
    assert!(session.read_half.is_some());
    // A rejected re-announcement of the accepted prefix replaces it without
    // changing the received count.
    session
        .process_update(ipv4_announce(v4_prefix(1), 0, false))
        .await;
    assert_eq!(session.known_unicast_v4, 0);
    assert_eq!(session.received_unicast_v4(), 2);
    assert!(session.read_half.is_some());
    while rib_rx.try_recv().is_ok() {}

    session
        .process_update(ipv4_announce(v4_prefix(3), 0, false))
        .await;
    assert!(session.read_half.is_none());
    let notif = read_until_notification(&mut server).await;
    assert_eq!(notif.subcode, cease_subcode::MAX_PREFIXES);
    assert_eq!(
        notif.data.as_ref(),
        max_prefix_cease_data(Afi::Ipv4, Safi::Unicast, 2).as_slice()
    );
}

/// Mutant: counting rejected identities instead of prefixes makes the
/// received count two after the second path ID; skipping the cross-check
/// against the accepted side double counts a prefix with one accepted and
/// one rejected path, or drops it while a rejected path still exists.
#[test]
fn received_limit_add_path_identities_share_one_prefix_slot() {
    let mut session = make_test_session(65001, 65002);
    session.config.max_prefixes_received_ipv4 = Some(10);
    let mut negotiated = negotiated_session(65002, false);
    negotiated
        .add_path_families
        .insert((Afi::Ipv4, Safi::Unicast), AddPathMode::Both);
    install_test_negotiated_session(&mut session, negotiated);
    let prefix = Prefix::V4(v4_prefix(1));

    assert!(session.remember_rejected_path(prefix, 1));
    assert!(session.remember_rejected_path(prefix, 2));
    assert!(session.remember_rejected_path(prefix, 2));
    assert_eq!(session.rejected_prefix_refcounts[&prefix], 2);
    assert_eq!(
        session.received_unicast_v4(),
        1,
        "two rejected path IDs share one slot"
    );
    assert_eq!(session.known_unicast_v4, 0);

    // Path 1 becomes accepted (the inbound accept order): still one prefix.
    assert!(session.forget_rejected_path(prefix, 1));
    assert!(session.remember_known_path(prefix, 1));
    assert_eq!(session.known_unicast_v4, 1);
    assert_eq!(session.received_unicast_v4(), 1);

    // Path 1 is rejected again (the inbound reject order): still one prefix.
    assert!(session.remember_rejected_path(prefix, 1));
    assert!(session.forget_known_path(prefix, 1));
    assert_eq!(session.known_unicast_v4, 0);
    assert_eq!(session.received_unicast_v4(), 1);

    // Accept path 1 again, then withdraw it: the rejected path 2 keeps the slot.
    assert!(session.forget_rejected_path(prefix, 1));
    assert!(session.remember_known_path(prefix, 1));
    assert!(session.forget_known_path(prefix, 1));
    assert_eq!(session.known_unicast_v4, 0);
    assert_eq!(session.received_unicast_v4(), 1);

    // Withdrawing the last rejected path frees the slot.
    assert!(session.forget_rejected_path(prefix, 2));
    assert!(!session.forget_rejected_path(prefix, 2));
    assert_eq!(session.received_unicast_v4(), 0);
    assert!(session.rejected_paths.is_empty());
    assert!(session.rejected_prefix_refcounts.is_empty());
}

/// Mutant: tracking rejected identities without a configured received bound
/// retains per-peer state the operator never asked for.
#[test]
fn received_accounting_is_inert_without_a_received_bound() {
    let mut session = make_test_session(65001, 65002);
    install_test_negotiated_session(&mut session, negotiated_session(65002, false));
    let prefix = Prefix::V4(v4_prefix(1));
    assert!(session.remember_rejected_path(prefix, 0));
    assert!(session.rejected_plain_prefixes.is_empty());
    assert_eq!(session.received_unicast_v4(), 0);
    assert!(session.remember_known_path(prefix, 0));
    assert_eq!(session.received_unicast_v4(), 1);
    assert!(session.max_prefix_violation(true).is_none());
}

/// Mutant: routing loop rejections around `remember_rejected_path` lets a
/// peer announce any number of looped prefixes under a received bound.
#[tokio::test]
async fn received_limit_counts_loop_rejected_announcements() {
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    let (client, mut server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    while rib_rx.try_recv().is_ok() {}
    session.config.max_prefixes_received_ipv4 = Some(1);
    install_dual_stack_session(&mut session, false);
    let looped = |prefix: Ipv4Prefix| {
        UpdateMessage::build(
            &[Ipv4NlriEntry { path_id: 0, prefix }],
            &[],
            &[
                PathAttribute::Origin(Origin::Igp),
                PathAttribute::AsPath(AsPath {
                    segments: vec![AsPathSegment::AsSequence(vec![65002, 65001])],
                }),
                PathAttribute::NextHop(Ipv4Addr::new(10, 0, 0, 2)),
            ],
            true,
            false,
            Ipv4UnicastMode::Body,
        )
    };
    session.process_update(looped(v4_prefix(1))).await;
    assert_eq!(
        session.known_unicast_v4, 0,
        "loop detection rejects the route"
    );
    assert_eq!(session.received_unicast_v4(), 1);
    assert!(session.read_half.is_some());
    session.process_update(looped(v4_prefix(1))).await;
    assert_eq!(session.received_unicast_v4(), 1);
    assert!(session.read_half.is_some());
    while rib_rx.try_recv().is_ok() {}
    session.process_update(looped(v4_prefix(2))).await;
    assert!(session.read_half.is_none());
    let notif = read_until_notification(&mut server).await;
    assert_eq!(notif.subcode, cease_subcode::MAX_PREFIXES);
    assert_eq!(
        notif.data.as_ref(),
        max_prefix_cease_data(Afi::Ipv4, Safi::Unicast, 1).as_slice()
    );
}

/// Mutant: snapshotting only accepted identities at `BoRR` leaves the omitted
/// rejected prefix counted after `EoRR`; not marking a replayed rejection
/// sweeps it and under-counts the peer.
#[tokio::test]
async fn eorr_sweeps_rejected_identities_the_peer_did_not_replay() {
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    install_enhanced_refresh_session(&mut session, vec![(Afi::Ipv4, Safi::Unicast)], false);
    session.config.max_prefixes_received_ipv4 = Some(3);
    install_deny_all_import_policy(&mut session);
    let family = (Afi::Ipv4, Safi::Unicast);
    let accepted_stale = v4_prefix(1);
    let replayed = v4_prefix(2);
    let omitted = v4_prefix(3);
    session.remember_known_path(Prefix::V4(accepted_stale), 0);
    session
        .process_update(ipv4_announce(replayed, 0, false))
        .await;
    session
        .process_update(ipv4_announce(omitted, 0, false))
        .await;
    while rib_rx.try_recv().is_ok() {}
    assert_eq!(session.known_unicast_v4, 1);
    assert_eq!(session.received_unicast_v4(), 3);
    assert!(session.max_prefix_violation(true).is_none());

    buffer_route_refresh(
        &mut session,
        Afi::Ipv4,
        Safi::Unicast,
        RouteRefreshSubtype::BoRR,
    );
    session.process_read_buffer().await;
    assert!(matches!(
        rib_rx.try_recv(),
        Ok(RibUpdate::BeginRouteRefresh { .. })
    ));
    assert_eq!(session.refresh_accounting_stale_count(family), Some(1));
    assert_eq!(
        session.refresh_accounting_stale_rejected_count(family),
        Some(2)
    );
    session
        .process_update(ipv4_announce(replayed, 0, false))
        .await;
    assert_eq!(
        session.refresh_accounting_stale_rejected_count(family),
        Some(1),
        "a replayed rejection leaves the stale set immediately"
    );
    assert_eq!(
        session.received_unicast_v4(),
        3,
        "stale identities stay counted until the boundary"
    );
    buffer_route_refresh(
        &mut session,
        Afi::Ipv4,
        Safi::Unicast,
        RouteRefreshSubtype::EoRR,
    );
    session.process_read_buffer().await;
    while rib_rx.try_recv().is_ok() {}
    assert_eq!(
        session.known_unicast_v4, 0,
        "the omitted accepted prefix is swept"
    );
    assert_eq!(
        session.received_unicast_v4(),
        1,
        "only the replayed rejection survives the sweep"
    );
    assert_eq!(session.rejected_plain_prefixes.len(), 1);

    // The reconciled budget is real: two more rejections fit exactly.
    session
        .process_update(ipv4_announce(v4_prefix(4), 0, false))
        .await;
    session
        .process_update(ipv4_announce(v4_prefix(5), 0, false))
        .await;
    assert_eq!(session.received_unicast_v4(), 3);
    assert!(session.max_prefix_violation(true).is_none());
}

/// Mutant: skipping the route-refresh request on enable leaves the peer's
/// existing rejections uncounted forever; skipping `drop_received_tracking`
/// on disable leaves rejected identities and their metric series behind.
#[tokio::test]
async fn runtime_received_bound_enable_requests_refresh_and_disable_drops_tracking() {
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    let (client, mut server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    while rib_rx.try_recv().is_ok() {}
    let mut negotiated = negotiated_session(65002, false);
    negotiated.peer_route_refresh = true;
    install_test_negotiated_session(&mut session, negotiated);
    install_deny_all_import_policy(&mut session);
    session
        .process_update(ipv4_announce(v4_prefix(1), 0, false))
        .await;
    assert_eq!(
        session.received_unicast_v4(),
        0,
        "rejections before any bound exists are not tracked"
    );
    assert_max_prefix_gauge(
        &session,
        "bgp_max_prefix_usage",
        "ipv4_unicast_received",
        None,
    );

    let (reply, done) = oneshot::channel();
    assert_eq!(
        session
            .handle_command(PeerCommand::UpdateRuntimeConfig {
                refusable: true,
                config: Box::new(received_runtime_update(&session, Some(5))),
                ticket: crate::CommandTicket::default(),
                reply,
            })
            .await,
        ControlFlow::Continue(())
    );
    done.await.unwrap().unwrap();
    let refresh = loop {
        if let Message::RouteRefresh(rr) = read_single_bgp_message(&mut server).await {
            break rr;
        }
    };
    assert_eq!(
        refresh.subtype_raw, 0,
        "recount uses a plain RFC 2918 request"
    );
    assert_eq!(
        (refresh.afi_raw, refresh.safi_raw),
        (Afi::Ipv4 as u16, Safi::Unicast as u8)
    );
    assert_max_prefix_gauge(
        &session,
        "bgp_max_prefix_limit",
        "ipv4_unicast_received",
        Some(5.0),
    );
    // The peer replays its table; the rejection is now counted.
    session
        .process_update(ipv4_announce(v4_prefix(1), 0, false))
        .await;
    assert_eq!(session.received_unicast_v4(), 1);
    assert_max_prefix_gauge(
        &session,
        "bgp_max_prefix_headroom",
        "ipv4_unicast_received",
        Some(4.0),
    );

    let (reply, done) = oneshot::channel();
    assert_eq!(
        session
            .handle_command(PeerCommand::UpdateRuntimeConfig {
                refusable: true,
                config: Box::new(received_runtime_update(&session, None)),
                ticket: crate::CommandTicket::default(),
                reply,
            })
            .await,
        ControlFlow::Continue(())
    );
    done.await.unwrap().unwrap();
    assert!(session.rejected_plain_prefixes.is_empty());
    assert_eq!(session.received_unicast_v4(), 0);
    for name in [
        "bgp_max_prefix_usage",
        "bgp_max_prefix_limit",
        "bgp_max_prefix_headroom",
    ] {
        assert_max_prefix_gauge(&session, name, "ipv4_unicast_received", None);
    }
    assert!(
        session.read_half.is_some(),
        "toggling the bound never resets the session"
    );
}

/// Mutant: dropping the immediate evaluation on `UpdateRuntimeConfig` leaves a
/// quiet peer announcing more prefixes than the operator's new received bound.
#[tokio::test]
async fn runtime_lowering_received_limit_enforces_immediately() {
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    let (client, mut server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    while rib_rx.try_recv().is_ok() {}
    session.config.max_prefixes_received_ipv4 = Some(10);
    install_dual_stack_session(&mut session, false);
    install_deny_all_import_policy(&mut session);
    for index in 1..=3 {
        session
            .process_update(ipv4_announce(v4_prefix(index), 0, false))
            .await;
    }
    assert_eq!(session.received_unicast_v4(), 3);
    assert!(session.read_half.is_some());

    let (reply, done) = oneshot::channel();
    assert_eq!(
        session
            .handle_command(PeerCommand::UpdateRuntimeConfig {
                refusable: true,
                config: Box::new(received_runtime_update(&session, Some(2))),
                ticket: crate::CommandTicket::default(),
                reply,
            })
            .await,
        ControlFlow::Continue(())
    );
    done.await.unwrap().unwrap();
    assert!(
        session.read_half.is_none(),
        "lowering the received bound below the announced count must tear down immediately"
    );
    let notif = read_until_notification(&mut server).await;
    assert_eq!(notif.code, NotificationCode::Cease);
    assert_eq!(notif.subcode, cease_subcode::MAX_PREFIXES);
    assert_eq!(
        notif.data.as_ref(),
        max_prefix_cease_data(Afi::Ipv4, Safi::Unicast, 2).as_slice()
    );
}

/// Mutant: reporting the received violation as `received: false` makes the
/// manager's latch reason describe an accepted count the peer never reached.
#[tokio::test]
async fn received_limit_notification_marks_the_received_bound() {
    let mut peer_config = PeerConfig::new(65001, 65002, Ipv4Addr::new(10, 0, 0, 1));
    peer_config.connect_retry_secs = 1;
    peer_config.families = vec![(Afi::Ipv4, Safi::Unicast)];
    let mut config = TransportConfig::new(peer_config, "10.0.0.2:179".parse().unwrap());
    config.max_prefixes_received_ipv4 = Some(1);
    let (_cmd_tx, cmd_rx) = mpsc::channel(8);
    let (rib_tx, mut rib_rx) = mpsc::channel(64);
    let metrics = BgpMetrics::new();
    let (notify_tx, mut notify_rx) = crate::session_notification_channel(metrics.clone());
    let mut session = PeerSession::new_with_identity_and_lifecycle(
        config,
        metrics,
        cmd_rx,
        rib_tx,
        None,
        None,
        Some(notify_tx),
        None,
        None,
        None,
        None,
        false,
        SessionIdentity::primary(78),
    );
    let (client, mut server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    while rib_rx.try_recv().is_ok() {}
    while notify_rx.try_recv().is_ok() {}
    install_test_negotiated_session(&mut session, negotiated_session(65002, false));
    install_deny_all_import_policy(&mut session);

    session
        .process_update(ipv4_announce(v4_prefix(1), 0, false))
        .await;
    session
        .process_update(ipv4_announce(v4_prefix(2), 0, false))
        .await;
    assert!(
        session.stop_requested,
        "the received bound latches like the others"
    );
    assert!(matches!(
        notify_rx.try_recv(),
        Ok(SessionNotification::MaxPrefixExceeded {
            session_id: 78,
            count: 2,
            bound: 1,
            family: Some((Afi::Ipv4, Safi::Unicast)),
            received: true,
            path_limit: false,
            ..
        })
    ));
    let notification = read_until_notification(&mut server).await;
    assert_eq!(notification.subcode, cease_subcode::MAX_PREFIXES);
    assert_eq!(
        counter_value(
            &session.metrics,
            "bgp_max_prefix_exceeded_total",
            &session.peer_label,
            "ipv4_unicast_received",
        ),
        Some(1.0),
        "the shutdown counter names the failed received bound"
    );
}

pub(super) fn counter_value(
    metrics: &BgpMetrics,
    name: &str,
    peer: &str,
    scope: &str,
) -> Option<f64> {
    counter_samples(metrics, name)
        .into_iter()
        .find(|(labels, _)| {
            let (family, stage) = scope
                .strip_suffix("_received")
                .map_or((scope, "accepted"), |family| (family, "received"));
            labels.get("peer").map(String::as_str) == Some(peer)
                && labels.get("family").map(String::as_str) == Some(family)
                && labels.get("stage").map(String::as_str) == Some(stage)
        })
        .map(|(_, value)| value)
}

pub(super) fn add_path_receive_attempts(session: &PeerSession, family: &str, action: &str) -> f64 {
    counter_samples(
        &session.metrics,
        "bgp_add_path_receive_limit_attempts_total",
    )
    .into_iter()
    .find(|(labels, _)| {
        labels.get("peer").map(String::as_str) == Some(session.peer_label.as_str())
            && labels.get("family").map(String::as_str) == Some(family)
            && labels.get("action").map(String::as_str) == Some(action)
    })
    .map_or(0.0, |(_, value)| value)
}

pub(super) fn mode_runtime_update(
    session: &PeerSession,
    max_prefixes_ipv4: Option<u32>,
    max_prefix_action: crate::config::MaxPrefixAction,
) -> crate::handle::PeerRuntimeConfigUpdate {
    crate::handle::PeerRuntimeConfigUpdate {
        max_prefixes: None,
        max_prefixes_ipv4,
        max_prefixes_ipv6: None,
        max_prefixes_received_ipv4: session.config.max_prefixes_received_ipv4,
        max_prefixes_received_ipv6: None,
        max_prefixes_family: session.config.max_prefixes_family,
        max_prefix_action,
        max_prefix_warning_percent: session.config.max_prefix_warning_percent,
        gr_stale_routes_time: session.config.gr_stale_routes_time,
        gr_peer_restart_time_max: session.config.gr_peer_restart_time_max,
        local_ipv6_nexthop: session.config.local_ipv6_nexthop,
        remove_private_as: session.config.remove_private_as,
        retain_pre_policy: session.config.retain_pre_policy,
    }
}

/// Established session with the lossless notification lane attached.
pub(super) async fn notifying_session(
    config: TransportConfig,
) -> (
    PeerSession,
    mpsc::Receiver<RibUpdate>,
    crate::handle::SessionNotificationReceiver,
    TcpStream,
) {
    let (_cmd_tx, cmd_rx) = mpsc::channel(8);
    let (rib_tx, mut rib_rx) = mpsc::channel(64);
    let metrics = BgpMetrics::new();
    let (notify_tx, mut notify_rx) = crate::session_notification_channel(metrics.clone());
    let mut session = PeerSession::new_with_identity_and_lifecycle(
        config,
        metrics,
        cmd_rx,
        rib_tx,
        None,
        None,
        Some(notify_tx),
        None,
        None,
        None,
        None,
        false,
        SessionIdentity::primary(79),
    );
    let (client, server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    while rib_rx.try_recv().is_ok() {}
    while notify_rx.try_recv().is_ok() {}
    (session, rib_rx, notify_rx, server)
}

pub(super) fn mode_config(action: crate::config::MaxPrefixAction) -> TransportConfig {
    let mut peer_config = PeerConfig::new(65001, 65002, Ipv4Addr::new(10, 0, 0, 1));
    peer_config.connect_retry_secs = 1;
    peer_config.families = vec![(Afi::Ipv4, Safi::Unicast)];
    let mut config = TransportConfig::new(peer_config, "10.0.0.2:179".parse().unwrap());
    config.max_prefix_action = action;
    config
}

async fn lower_with_import(session: &mut PeerSession) {
    let mut negotiated = negotiated_session(65002, false);
    negotiated.peer_route_refresh = true;
    install_test_negotiated_session(session, negotiated);
    for index in 1..=3 {
        session
            .process_update(ipv4_announce(v4_prefix(index), 0, false))
            .await;
    }
    let mut limits = crate::handle::ImportLimits::from(&session.config);
    limits.max_prefixes_ipv4 = Some(1);
    let (reply, done) = oneshot::channel();
    let flow = session
        .handle_command(PeerCommand::UpdateImportPolicy {
            policy: Some(Box::new(PolicyChain::new(vec![Policy {
                entries: vec![],
                default_action: PolicyAction::Permit,
            }]))),
            install: crate::ImportPolicyInstall::Change,
            limits: Some(Box::new(limits)),
            ticket: crate::CommandTicket::default(),
            reply,
        })
        .await;
    assert!(flow.is_continue());
    done.await.unwrap().unwrap();
    assert_eq!(session.known_unicast_v4, 3);
    assert!(!session.stop_requested);
}

#[tokio::test]
async fn import_replay_cannot_reuse_a_drained_shutdown_slot() {
    let (mut session, _rib, mut notices, _peer) =
        notifying_session(mode_config(MaxPrefixAction::Shutdown)).await;
    lower_with_import(&mut session).await;
    session
        .process_update(ipv4_withdraw(v4_prefix(1), 0, false))
        .await;
    assert_eq!(session.known_unicast_v4, 2);
    assert!(notices.try_recv().is_err());
    session
        .process_update(ipv4_announce(v4_prefix(4), 0, false))
        .await;
    assert!(matches!(
        notices.try_recv(),
        Ok(SessionNotification::MaxPrefixExceeded {
            count: 3,
            bound: 1,
            received: false,
            ..
        })
    ));
}

#[tokio::test]
async fn import_replay_allows_unrelated_limit_edits_but_not_a_new_ipv4_limit() {
    let (mut session, _rib, mut notices, _peer) =
        notifying_session(mode_config(MaxPrefixAction::Shutdown)).await;
    lower_with_import(&mut session).await;
    for (v4, v6) in [(1, None), (1, Some(4)), (2, Some(4))] {
        let mut config = mode_runtime_update(&session, Some(v4), MaxPrefixAction::Shutdown);
        config.max_prefix_warning_percent = Some(80);
        config.max_prefixes_ipv6 = v6;
        let (reply, done) = oneshot::channel();
        let flow = session
            .handle_command(PeerCommand::UpdateRuntimeConfig {
                refusable: true,
                config: Box::new(config),
                ticket: crate::CommandTicket::default(),
                reply,
            })
            .await;
        assert!(flow.is_continue());
        done.await.unwrap().unwrap();
        assert_eq!(session.stop_requested, v4 == 2);
    }
    assert!(
        std::iter::from_fn(|| notices.try_recv().ok()).any(|notice| matches!(
            notice,
            SessionNotification::MaxPrefixExceeded {
                count: 3,
                bound: 2,
                ..
            }
        ))
    );
}

#[tokio::test(start_paused = true)]
async fn another_joint_edit_keeps_the_first_replay_deadline() {
    let (mut session, _rib, mut notices, _peer) =
        notifying_session(mode_config(MaxPrefixAction::Shutdown)).await;
    lower_with_import(&mut session).await;
    session.timers.stop_all();
    tokio::time::advance(rustbgpd_rib::ERR_REFRESH_TIMEOUT / 2).await;
    let mut limits = crate::handle::ImportLimits::from(&session.config);
    limits.max_prefixes_ipv4 = Some(2);
    let (reply, done) = oneshot::channel();
    let flow = session
        .handle_command(PeerCommand::UpdateImportPolicy {
            policy: None,
            install: crate::ImportPolicyInstall::Change,
            limits: Some(Box::new(limits)),
            ticket: crate::CommandTicket::default(),
            reply,
        })
        .await;
    assert!(flow.is_continue());
    done.await.unwrap().unwrap();
    assert!(!session.stop_requested);
    let (commands, rx) = mpsc::channel(4);
    session.commands = rx;
    let actor = tokio::spawn(async move { session.run().await });
    tokio::time::advance(rustbgpd_rib::ERR_REFRESH_TIMEOUT / 2).await;
    let notice = tokio::time::timeout(Duration::from_secs(1), notices.recv())
        .await
        .unwrap();
    assert!(matches!(
        notice,
        Some(SessionNotification::MaxPrefixExceeded {
            count: 3,
            bound: 2,
            ..
        })
    ));
    drop(commands);
    actor.await.unwrap().unwrap();
}

#[tokio::test(start_paused = true)]
async fn parked_import_replay_drains_buffered_withdrawals_but_cannot_wait_forever() {
    check_parked_replay(false, ReplayReply::Buffered).await;
    check_parked_replay(false, ReplayReply::Blocked).await;
}

#[tokio::test(start_paused = true)]
async fn import_replay_keeps_grace_for_socket_withdrawals_after_input_resumes() {
    check_parked_replay(false, ReplayReply::Socket).await;
}

#[tokio::test(start_paused = true)]
async fn import_replay_waits_for_ingest_credit_with_an_empty_backlog() {
    check_parked_replay(true, ReplayReply::Socket).await;
    check_parked_replay(true, ReplayReply::Blocked).await;
}

#[derive(PartialEq, Eq)]
enum ReplayReply {
    Buffered,
    Socket,
    Blocked,
}

async fn check_parked_replay(ingest_only: bool, reply: ReplayReply) {
    use rustbgpd_rib::ingest_budget::{INGEST_BUDGET_ROUTES, IngestBudget};
    let (mut session, mut rib, mut notices, mut peer) =
        notifying_session(mode_config(MaxPrefixAction::Shutdown)).await;
    lower_with_import(&mut session).await;
    session.timers.stop_all();
    while rib.try_recv().is_ok() {}
    if ingest_only {
        session.ingest_budget = Some(IngestBudget::new());
        let mut batch = placeholder_routes_received();
        let RibUpdate::RoutesReceived { withdrawn, .. } = &mut batch else {
            unreachable!()
        };
        withdrawn.resize(INGEST_BUDGET_ROUTES, (Prefix::V4(v4_prefix(99)), 0));
        session.deliver_routes_to_rib(batch).unwrap();
        assert!(session.ingest_gate_closed && session.rib_backlog.is_empty());
    } else {
        while session
            .rib_tx
            .try_send(placeholder_routes_received())
            .is_ok()
        {}
        session.send_to_rib(placeholder_routes_received()).unwrap();
    }
    let withdrawals = [1, 2].map(|i| {
        rustbgpd_wire::encode_message(&Message::Update(ipv4_withdraw(v4_prefix(i), 0, false)))
            .unwrap()
    });
    if reply == ReplayReply::Buffered {
        for frame in &withdrawals {
            session.read_buf.buf.extend_from_slice(frame);
        }
    }
    let (commands, rx) = mpsc::channel(4);
    session.commands = rx;
    let actor = tokio::spawn(async move { session.run().await });
    tokio::time::advance(rustbgpd_rib::ERR_REFRESH_TIMEOUT).await;
    let second = Duration::from_secs(1);
    assert!(tokio::time::timeout(second, notices.recv()).await.is_err());

    if reply == ReplayReply::Blocked {
        let notice = tokio::time::timeout(ImportAllowance::PARK_GRACE, notices.recv())
            .await
            .unwrap();
        assert!(matches!(
            notice,
            Some(SessionNotification::MaxPrefixExceeded {
                count: 3,
                bound: 1,
                ..
            })
        ));
        while rib.try_recv().is_ok() {}
    } else {
        while rib.try_recv().is_ok() {}
        if reply == ReplayReply::Socket {
            // Release at +1s. Hold the socket reply back until +2s so an
            // immediate expiry on unpark cannot lose a random select race.
            assert!(tokio::time::timeout(second, notices.recv()).await.is_err());
            tokio::time::resume();
            for frame in withdrawals {
                peer.write_all(&frame).await.unwrap();
            }
        }
        tokio::time::timeout(second, async {
            let mut withdrawn = 0;
            while withdrawn < 2 {
                if let RibUpdate::RoutesReceived {
                    withdrawn: rows, ..
                } = rib.recv().await.unwrap().unmetered()
                {
                    withdrawn += rows.len();
                }
            }
        })
        .await
        .unwrap();
        if reply == ReplayReply::Socket {
            tokio::time::pause();
        }
        tokio::time::advance(ImportAllowance::PARK_GRACE).await;
        let state = crate::PeerHandle::query_state_with(commands.clone(), second)
            .await
            .unwrap();
        assert_eq!(state.fsm_state, SessionState::Established);
        assert_eq!(state.prefix_count, 1);
        assert!(notices.try_recv().is_err());
    }
    drop(commands);
    actor.await.unwrap().unwrap();
}

#[tokio::test(start_paused = true)]
async fn silent_import_replay_still_enforces_shutdown() {
    let (mut session, _rib, mut notices, _peer) =
        notifying_session(mode_config(MaxPrefixAction::Shutdown)).await;
    lower_with_import(&mut session).await;
    // Isolate the replay timer from the shorter negotiated hold timer.
    session.timers.stop_all();
    let (commands, rx) = mpsc::channel(4);
    session.commands = rx;
    let actor = tokio::spawn(async move { session.run().await });
    let deadline = rustbgpd_rib::ERR_REFRESH_TIMEOUT;
    tokio::time::advance(deadline.checked_sub(Duration::from_secs(1)).unwrap()).await;
    let state = crate::PeerHandle::query_state_with(commands.clone(), Duration::from_secs(1))
        .await
        .unwrap();
    assert_eq!(state.fsm_state, SessionState::Established);
    tokio::time::advance(Duration::from_secs(1)).await;
    let notice = tokio::time::timeout(Duration::from_secs(1), notices.recv())
        .await
        .unwrap();
    assert!(matches!(
        notice,
        Some(SessionNotification::MaxPrefixExceeded {
            count: 3,
            bound: 1,
            received: false,
            ..
        })
    ));
    drop(commands);
    actor.await.unwrap().unwrap();
}

/// Mutant: dropping the per-scope latch warns on every UPDATE; never
/// re-arming the latch warns once per session instead of once per crossing;
/// evaluating the threshold as a teardown breaks the `read_half` assertion.
#[tokio::test]
async fn warning_threshold_warns_once_per_crossing_and_never_tears_down() {
    let mut config = mode_config(crate::config::MaxPrefixAction::Shutdown);
    config.max_prefixes_ipv4 = Some(4);
    config.max_prefix_warning_percent = Some(50);
    let (mut session, mut rib_rx, mut notify_rx, _server) = notifying_session(config).await;
    install_dual_stack_session(&mut session, false);

    session
        .process_update(ipv4_announce(v4_prefix(1), 0, false))
        .await;
    assert!(notify_rx.try_recv().is_err(), "25% is under the threshold");
    session
        .process_update(ipv4_announce(v4_prefix(2), 0, false))
        .await;
    assert!(matches!(
        notify_rx.try_recv(),
        Ok(SessionNotification::MaxPrefixWarning {
            session_id: 79,
            family: "ipv4_unicast",
            stage: "accepted",
            usage: 2,
            bound: 4,
            percent: 50,
            ..
        })
    ));
    session
        .process_update(ipv4_announce(v4_prefix(3), 0, false))
        .await;
    assert!(
        notify_rx.try_recv().is_err(),
        "staying above the threshold must not warn again"
    );
    assert_eq!(
        counter_value(
            &session.metrics,
            "bgp_max_prefix_warning_total",
            &session.peer_label,
            "ipv4_unicast"
        ),
        Some(1.0)
    );
    while rib_rx.try_recv().is_ok() {}

    session
        .process_update(ipv4_withdraw(v4_prefix(2), 0, false))
        .await;
    session
        .process_update(ipv4_withdraw(v4_prefix(3), 0, false))
        .await;
    assert_eq!(session.known_unicast_v4, 1);
    session
        .process_update(ipv4_announce(v4_prefix(2), 0, false))
        .await;
    assert!(
        matches!(
            notify_rx.try_recv(),
            Ok(SessionNotification::MaxPrefixWarning { usage: 2, .. })
        ),
        "falling under the threshold re-arms the latch"
    );
    assert_eq!(
        counter_value(
            &session.metrics,
            "bgp_max_prefix_warning_total",
            &session.peer_label,
            "ipv4_unicast"
        ),
        Some(2.0)
    );
    assert!(
        session.read_half.is_some(),
        "a warning threshold never tears down"
    );
    assert!(!session.stop_requested);
}

/// While the peer manager receives nothing, a peer oscillating around the
/// warning threshold queues one warning for the scope, which carries every
/// crossing. The next crossing after it is received queues a new one.
#[tokio::test]
async fn warning_crossings_coalesce_while_the_peer_manager_is_behind() {
    let mut config = mode_config(crate::config::MaxPrefixAction::Shutdown);
    config.max_prefixes_ipv4 = Some(4);
    config.max_prefix_warning_percent = Some(50);
    let (mut session, mut rib_rx, mut notify_rx, _server) = notifying_session(config).await;
    install_dual_stack_session(&mut session, false);
    session
        .process_update(ipv4_announce(v4_prefix(1), 0, false))
        .await;
    let oscillations: u32 = 200;
    for _ in 0..oscillations {
        // 2 of 4 crosses the 50% threshold; 1 of 4 re-arms it.
        session
            .process_update(ipv4_announce(v4_prefix(2), 0, false))
            .await;
        session
            .process_update(ipv4_withdraw(v4_prefix(2), 0, false))
            .await;
        while rib_rx.try_recv().is_ok() {}
    }
    assert_eq!(
        counter_value(
            &session.metrics,
            "bgp_max_prefix_warning_total",
            &session.peer_label,
            "ipv4_unicast"
        ),
        Some(f64::from(oscillations))
    );
    let queued: Vec<_> = std::iter::from_fn(|| notify_rx.try_recv().ok()).collect();
    assert_eq!(queued.len(), 1, "{queued:?}");
    assert!(
        matches!(
            queued[0],
            SessionNotification::MaxPrefixWarning {
                usage: 2,
                crossings,
                ..
            } if crossings == u64::from(oscillations)
        ),
        "{queued:?}"
    );
    session
        .process_update(ipv4_announce(v4_prefix(2), 0, false))
        .await;
    assert!(matches!(
        notify_rx.try_recv(),
        Ok(SessionNotification::MaxPrefixWarning { crossings: 1, .. })
    ));
}

/// Mutant: treating `warning` as `shutdown` tears down at the second
/// prefix; defaulting the threshold to 0 warns before the bound is reached.
#[tokio::test]
async fn warning_action_reports_at_the_bound_and_keeps_accepting() {
    let mut config = mode_config(crate::config::MaxPrefixAction::Warning);
    config.max_prefixes_ipv4 = Some(1);
    let (mut session, mut rib_rx, mut notify_rx, _server) = notifying_session(config).await;
    install_dual_stack_session(&mut session, false);

    session
        .process_update(ipv4_announce(v4_prefix(1), 0, false))
        .await;
    assert!(matches!(
        notify_rx.try_recv(),
        Ok(SessionNotification::MaxPrefixWarning {
            family: "ipv4_unicast",
            stage: "accepted",
            usage: 1,
            bound: 1,
            percent: 100,
            ..
        })
    ));
    session
        .process_update(ipv4_announce(v4_prefix(2), 0, false))
        .await;
    assert!(notify_rx.try_recv().is_err(), "one warning per crossing");
    assert!(
        matches!(rib_rx.try_recv(), Ok(RibUpdate::RoutesReceived { .. })),
        "the over-limit route is still accepted"
    );
    assert_eq!(session.known_unicast_v4, 2);
    assert!(session.read_half.is_some());
    assert!(!session.stop_requested);
    assert_max_prefix_gauge(&session, "bgp_max_prefix_usage", "ipv4_unicast", Some(2.0));
    assert_max_prefix_gauge(
        &session,
        "bgp_max_prefix_headroom",
        "ipv4_unicast",
        Some(0.0),
    );
}

/// Mutant: gating before withdrawals are applied blocks a prefix whose slot
/// the same UPDATE freed; forgetting the episode latch logs per prefix and
/// never publishes `blocking`; skipping the recovery refresh leaves the
/// withheld prefix unknown to the peer; admitting on `has_rejected` alone
/// lets an attribute change for an unadmitted prefix through.
#[expect(
    clippy::too_many_lines,
    reason = "one withhold, attribute-change, swap, and recovery sequence against a single session"
)]
#[tokio::test]
async fn block_action_withholds_net_new_prefixes_and_recovers_with_a_refresh() {
    let mut config = mode_config(crate::config::MaxPrefixAction::Block);
    config.max_prefixes_ipv4 = Some(2);
    let (mut session, mut rib_rx, mut notify_rx, mut server) = notifying_session(config).await;
    let mut negotiated = negotiated_session(65002, false);
    negotiated.peer_route_refresh = true;
    install_test_negotiated_session(&mut session, negotiated);

    session
        .process_update(ipv4_announce(v4_prefix(1), 0, false))
        .await;
    session
        .process_update(ipv4_announce(v4_prefix(2), 0, false))
        .await;
    while rib_rx.try_recv().is_ok() {}
    assert_eq!(session.known_unicast_v4, 2);
    assert!(!session.max_prefix_scope_blocking(MaxPrefixScope::Ipv4));

    session
        .process_update(ipv4_announce(v4_prefix(3), 0, false))
        .await;
    assert_eq!(session.known_unicast_v4, 2, "net-new prefix withheld");
    assert!(
        !matches!(
            rib_rx.try_recv(),
            Ok(RibUpdate::RoutesReceived { announced, .. }) if !announced.is_empty()
        ),
        "a withheld prefix never reaches the RIB"
    );
    assert!(session.max_prefix_scope_blocking(MaxPrefixScope::Ipv4));
    assert_max_prefix_gauge(
        &session,
        "bgp_max_prefix_blocking",
        "ipv4_unicast",
        Some(1.0),
    );
    assert_eq!(
        counter_value(
            &session.metrics,
            "bgp_max_prefix_blocked_total",
            &session.peer_label,
            "ipv4_unicast"
        ),
        Some(1.0)
    );
    assert!(session.read_half.is_some());
    assert!(
        notify_rx.try_recv().is_err(),
        "block never latches or warns"
    );

    // An attribute change for an admitted prefix passes while blocking.
    session
        .process_update(ipv4_announce(v4_prefix(1), 0, false))
        .await;
    assert!(matches!(
        rib_rx.try_recv(),
        Ok(RibUpdate::RoutesReceived { announced, .. }) if announced.len() == 1
    ));
    assert_eq!(session.known_unicast_v4, 2);

    // Withdraw + net-new in one UPDATE: the freed slot is taken.
    let swap = UpdateMessage::build(
        &[Ipv4NlriEntry {
            path_id: 0,
            prefix: v4_prefix(4),
        }],
        &[Ipv4NlriEntry {
            path_id: 0,
            prefix: v4_prefix(2),
        }],
        &[
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath {
                segments: vec![AsPathSegment::AsSequence(vec![65002])],
            }),
            PathAttribute::NextHop(Ipv4Addr::new(10, 0, 0, 2)),
        ],
        true,
        false,
        Ipv4UnicastMode::Body,
    );
    session.process_update(swap).await;
    assert!(
        session
            .known_plain_prefixes
            .contains(&Prefix::V4(v4_prefix(4)))
    );
    assert!(
        !session
            .known_plain_prefixes
            .contains(&Prefix::V4(v4_prefix(2)))
    );
    assert_eq!(session.known_unicast_v4, 2);
    assert!(
        session.max_prefix_scope_blocking(MaxPrefixScope::Ipv4),
        "usage never fell under the bound, so the episode stays open"
    );
    while rib_rx.try_recv().is_ok() {}

    // A plain withdrawal opens capacity: the episode ends with one refresh.
    session
        .process_update(ipv4_withdraw(v4_prefix(1), 0, false))
        .await;
    assert!(!session.max_prefix_scope_blocking(MaxPrefixScope::Ipv4));
    assert_max_prefix_gauge(
        &session,
        "bgp_max_prefix_blocking",
        "ipv4_unicast",
        Some(0.0),
    );
    let refresh = loop {
        if let Message::RouteRefresh(rr) = read_single_bgp_message(&mut server).await {
            break rr;
        }
    };
    assert_eq!(
        (refresh.afi_raw, refresh.safi_raw),
        (Afi::Ipv4 as u16, Safi::Unicast as u8)
    );
    // The peer replays the withheld prefix; it is admitted now.
    session
        .process_update(ipv4_announce(v4_prefix(3), 0, false))
        .await;
    assert_eq!(session.known_unicast_v4, 2);
    assert!(
        session
            .known_plain_prefixes
            .contains(&Prefix::V4(v4_prefix(3)))
    );
    assert!(!session.max_prefix_scope_blocking(MaxPrefixScope::Ipv4));
}

/// Mutant: counting Add-Path identities at the gate blocks the second path
/// of an admitted prefix; skipping `has_accepted_identity` blocks it too.
#[tokio::test]
async fn block_action_add_path_identities_share_the_admitted_slot() {
    let mut config = mode_config(crate::config::MaxPrefixAction::Block);
    config.max_prefixes_ipv4 = Some(1);
    let (mut session, mut rib_rx, _notify_rx, _server) = notifying_session(config).await;
    install_dual_stack_session(&mut session, true);

    session
        .process_update(ipv4_announce(v4_prefix(1), 1, true))
        .await;
    session
        .process_update(ipv4_announce(v4_prefix(1), 2, true))
        .await;
    assert_eq!(session.known_unicast_v4, 1);
    assert_eq!(
        session.known_paths.len(),
        2,
        "a new path ID for an admitted prefix passes"
    );
    assert!(!session.max_prefix_scope_blocking(MaxPrefixScope::Ipv4));
    while rib_rx.try_recv().is_ok() {}

    session
        .process_update(ipv4_announce(v4_prefix(2), 1, true))
        .await;
    assert_eq!(session.known_unicast_v4, 1);
    assert_eq!(session.known_paths.len(), 2);
    assert!(session.max_prefix_scope_blocking(MaxPrefixScope::Ipv4));
}

/// The advertised receive preference also caps locally retained identities.
/// Path ID zero is a real Add-Path identity, and the unique-prefix count
/// remains unchanged when the third identity is withheld.
#[tokio::test]
async fn add_path_receive_max_blocks_third_path_for_one_prefix() {
    let config = mode_config(crate::config::MaxPrefixAction::Block);
    let (mut session, mut rib_rx, _notify_rx, _server) = notifying_session(config).await;
    session.config.peer.paths_limit_receive_max = 2;
    install_dual_stack_session(&mut session, true);
    let prefix = v4_prefix(1);

    for path_id in [0, 1, 2] {
        session
            .process_update(ipv4_announce(prefix, path_id, true))
            .await;
    }

    assert_eq!(session.known_prefix_count(), 1);
    assert_eq!(session.known_prefix_refcounts[&Prefix::V4(prefix)], 2);
    assert!(!session.known_paths.contains(&(Prefix::V4(prefix), 2)));
    let mut admitted = Vec::new();
    while let Ok(RibUpdate::RoutesReceived { announced, .. }) = rib_rx.try_recv() {
        admitted.extend(announced.into_iter().map(|route| route.path_id));
    }
    assert_eq!(admitted, vec![0, 1]);
    session.process_update(ipv4_announce(prefix, 2, true)).await;
    assert!(
        (add_path_receive_attempts(&session, "ipv4_unicast", "block") - 2.0).abs() < f64::EPSILON,
        "the counter counts repeated over-limit NLRI attempts, not distinct IDs"
    );

    // Replacing an admitted identity consumes no additional slot.
    session.process_update(ipv4_announce(prefix, 0, true)).await;
    assert_eq!(session.known_prefix_refcounts[&Prefix::V4(prefix)], 2);
    session.process_update(ipv4_withdraw(prefix, 1, true)).await;
    session.process_update(ipv4_announce(prefix, 3, true)).await;
    assert_eq!(session.known_prefix_refcounts[&Prefix::V4(prefix)], 2);
    assert!(session.known_paths.contains(&(Prefix::V4(prefix), 3)));
}

/// Switching to `shutdown` applies to paths `warning` already let past
/// `receive_max`, as it does to every prefix limit.
#[tokio::test]
async fn switching_to_shutdown_enforces_the_path_limit_at_once() {
    use crate::config::MaxPrefixAction;
    let (mut session, _rib_rx, mut notify_rx, _server) =
        notifying_session(mode_config(MaxPrefixAction::Warning)).await;
    session.config.peer.paths_limit_receive_max = 2;
    install_dual_stack_session(&mut session, true);
    let prefix = v4_prefix(1);
    for path_id in 0..3 {
        session
            .process_update(ipv4_announce(prefix, path_id, true))
            .await;
    }
    assert_eq!(session.known_prefix_refcounts[&Prefix::V4(prefix)], 3);

    let update = mode_runtime_update(&session, None, MaxPrefixAction::Shutdown);
    let (reply, done) = oneshot::channel();
    let _ = session
        .handle_command(PeerCommand::UpdateRuntimeConfig {
            refusable: true,
            config: Box::new(update),
            ticket: crate::CommandTicket::default(),
            reply,
        })
        .await;
    done.await.unwrap().unwrap();
    assert!(
        matches!(
            notify_rx.try_recv(),
            Ok(SessionNotification::MaxPrefixExceeded {
                path_limit: true,
                ..
            })
        ),
        "3 paths are held with receive_max = 2 under shutdown"
    );
}

/// Without `receive_max`, a default per-prefix cap still bounds retained
/// Add-Path identities (LAN-2897). Past it the excess is withheld and counted
/// under every `max_prefix_action`: an unconfigured cap never tears the
/// session down, and `"warning"` does not leave it unbounded. Legitimate
/// paths up to the cap reach the RIB exactly.
#[tokio::test]
async fn add_path_receive_default_cap_withholds_excess_paths() {
    use crate::config::MaxPrefixAction;
    assert_eq!(
        DEFAULT_ADD_PATH_RECEIVE_MAX, 1024,
        "the documented and changelogged default"
    );
    let cap = u32::from(DEFAULT_ADD_PATH_RECEIVE_MAX);
    for action in [
        MaxPrefixAction::Shutdown,
        MaxPrefixAction::Block,
        MaxPrefixAction::Warning,
    ] {
        let (mut session, mut rib_rx, _notify_rx, _server) =
            notifying_session(mode_config(action)).await;
        install_dual_stack_session(&mut session, true);
        assert_eq!(session.config.peer.paths_limit_receive_max, 0);
        let prefix = v4_prefix(1);
        let entries: Vec<_> = (0..cap + 2)
            .map(|path_id| Ipv4NlriEntry { path_id, prefix })
            .collect();
        session
            .process_update(add_path_update(&entries, None, PEER_NEXT_HOP))
            .await;

        assert!(session.read_half.is_some(), "{action:?} must not tear down");
        assert_eq!(session.known_prefix_count(), 1);
        assert_eq!(
            session.known_prefix_refcounts[&Prefix::V4(prefix)],
            usize::from(DEFAULT_ADD_PATH_RECEIVE_MAX)
        );
        let mut admitted = Vec::new();
        while let Ok(RibUpdate::RoutesReceived { announced, .. }) = rib_rx.try_recv() {
            admitted.extend(announced.into_iter().map(|route| route.path_id));
        }
        admitted.sort_unstable();
        assert_eq!(admitted, (0..cap).collect::<Vec<_>>(), "{action:?}");
        assert!(
            (add_path_receive_attempts(&session, "ipv4_unicast", "block") - 2.0).abs()
                < f64::EPSILON,
            "{action:?}: both excess IDs are counted as withheld"
        );

        // A withdrawal releases a slot for a new ID.
        session.process_update(ipv4_withdraw(prefix, 0, true)).await;
        session
            .process_update(ipv4_announce(prefix, cap + 5, true))
            .await;
        assert!(session.known_paths.contains(&(Prefix::V4(prefix), cap + 5)));
        assert_eq!(
            session.known_prefix_refcounts[&Prefix::V4(prefix)],
            usize::from(DEFAULT_ADD_PATH_RECEIVE_MAX)
        );
    }
}

const PEER_NEXT_HOP: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);

/// One Add-Path body-NLRI UPDATE carrying `entries`, optionally tagged with
/// an extra path attribute (for example OTC).
fn add_path_update(
    entries: &[Ipv4NlriEntry],
    extra: Option<PathAttribute>,
    next_hop: Ipv4Addr,
) -> UpdateMessage {
    let mut attrs = vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath {
            segments: vec![AsPathSegment::AsSequence(vec![65002])],
        }),
        PathAttribute::NextHop(next_hop),
    ];
    attrs.extend(extra);
    UpdateMessage::build(entries, &[], &attrs, true, true, Ipv4UnicastMode::Body)
}

/// The under-cap precheck must hold for every prefix in an UPDATE, not just
/// one: a fresh prefix alongside a full one cannot reopen the full prefix.
#[tokio::test]
async fn add_path_receive_default_cap_holds_in_multi_prefix_update() {
    let cap = u32::from(DEFAULT_ADD_PATH_RECEIVE_MAX);
    let (mut session, _rib_rx, _notify_rx, _server) =
        notifying_session(mode_config(crate::config::MaxPrefixAction::Block)).await;
    install_dual_stack_session(&mut session, true);
    let full = v4_prefix(1);
    let fresh = v4_prefix(2);
    let saturating: Vec<_> = (0..cap)
        .map(|path_id| Ipv4NlriEntry {
            path_id,
            prefix: full,
        })
        .collect();
    session
        .process_update(add_path_update(&saturating, None, PEER_NEXT_HOP))
        .await;
    assert_eq!(
        session.known_prefix_refcounts[&Prefix::V4(full)],
        usize::from(DEFAULT_ADD_PATH_RECEIVE_MAX)
    );
    let mixed = [
        Ipv4NlriEntry {
            path_id: 0,
            prefix: fresh,
        },
        Ipv4NlriEntry {
            path_id: cap + 100,
            prefix: full,
        },
    ];
    session
        .process_update(add_path_update(&mixed, None, PEER_NEXT_HOP))
        .await;
    assert!(session.known_paths.contains(&(Prefix::V4(fresh), 0)));
    assert!(!session.known_paths.contains(&(Prefix::V4(full), cap + 100)));
    assert_eq!(
        session.known_prefix_refcounts[&Prefix::V4(full)],
        usize::from(DEFAULT_ADD_PATH_RECEIVE_MAX)
    );
}

/// OTC and strict-peer next-hop ownership rejections retain their IDs when a
/// received-prefix bound tracks rejected identities, so they must enter the
/// under-cap precheck: at the cap, a rejected new ID is withheld, not kept.
#[tokio::test]
async fn add_path_receive_max_bounds_otc_and_ownership_rejected_ids() {
    for gate in ["otc", "ownership"] {
        let mut config = mode_config(crate::config::MaxPrefixAction::Block);
        config.max_prefixes_received_ipv4 = Some(10);
        let (mut session, _rib_rx, _notify_rx, _server) = notifying_session(config).await;
        session.config.peer.paths_limit_receive_max = 2;
        install_dual_stack_session(&mut session, true);
        let prefix = v4_prefix(1);
        for path_id in [0, 1] {
            session
                .process_update(ipv4_announce(prefix, path_id, true))
                .await;
        }
        let entry = [Ipv4NlriEntry { path_id: 2, prefix }];
        let update = if gate == "otc" {
            session.config.peer.local_role = Some(BgpRole::RouteServer);
            add_path_update(
                &entry,
                Some(PathAttribute::OnlyToCustomer(65002)),
                PEER_NEXT_HOP,
            )
        } else {
            session.config.next_hop_ownership_strict_peer = true;
            add_path_update(&entry, None, Ipv4Addr::new(10, 0, 0, 99))
        };
        session.process_update(update).await;
        assert!(
            !session.rejected_paths.contains(&(Prefix::V4(prefix), 2)),
            "{gate}: a rejected ID past the cap is not retained"
        );
        assert_eq!(session.known_prefix_refcounts[&Prefix::V4(prefix)], 2);
        assert!(
            (add_path_receive_attempts(&session, "ipv4_unicast", "block") - 1.0).abs()
                < f64::EPSILON,
            "{gate}: the withheld rejected ID is counted"
        );
    }
}

/// `"warning"` observes a configured `receive_max` but cannot lift the safety
/// ceiling: past `max(receive_max, 1024)` the excess is withheld and counted
/// as `"block"`, and the session stays up.
#[tokio::test]
async fn add_path_receive_max_warning_still_withholds_past_the_ceiling() {
    let ceiling = u32::from(DEFAULT_ADD_PATH_RECEIVE_MAX);
    let (mut session, _rib_rx, _notify_rx, _server) =
        notifying_session(mode_config(crate::config::MaxPrefixAction::Warning)).await;
    session.config.peer.paths_limit_receive_max = 4;
    install_dual_stack_session(&mut session, true);
    let prefix = v4_prefix(1);
    let entries: Vec<_> = (0..ceiling + 2)
        .map(|path_id| Ipv4NlriEntry { path_id, prefix })
        .collect();
    session
        .process_update(add_path_update(&entries, None, PEER_NEXT_HOP))
        .await;
    assert!(session.read_half.is_some());
    assert_eq!(
        session.known_prefix_refcounts[&Prefix::V4(prefix)],
        usize::from(DEFAULT_ADD_PATH_RECEIVE_MAX)
    );
    assert!(!session.known_paths.contains(&(Prefix::V4(prefix), ceiling)));
    assert!(
        (add_path_receive_attempts(&session, "ipv4_unicast", "warning") - f64::from(ceiling - 4))
            .abs()
            < f64::EPSILON,
        "IDs 4..1024 are admitted with a warning"
    );
    assert!(
        (add_path_receive_attempts(&session, "ipv4_unicast", "block") - 2.0).abs() < f64::EPSILON,
        "IDs past the ceiling are withheld and counted as block"
    );
}

#[tokio::test]
async fn add_path_receive_max_does_not_allocate_admission_for_plain_session() {
    let config = mode_config(crate::config::MaxPrefixAction::Block);
    let (mut session, _rib_rx, _notify_rx, _server) = notifying_session(config).await;
    session.config.peer.paths_limit_receive_max = 2;
    install_dual_stack_session(&mut session, false);
    assert!(
        session
            .path_receive_admission(std::iter::once(Prefix::V4(v4_prefix(1))))
            .is_none()
    );
}

#[tokio::test]
async fn add_path_receive_max_bounds_rejected_identity_union() {
    let mut config = mode_config(crate::config::MaxPrefixAction::Block);
    config.max_prefixes_received_ipv4 = Some(10);
    let (mut session, _rib_rx, _notify_rx, _server) = notifying_session(config).await;
    session.config.peer.paths_limit_receive_max = 2;
    install_dual_stack_session(&mut session, true);
    install_deny_all_import_policy(&mut session);
    let prefix = v4_prefix(1);
    for path_id in [0, 1, 2] {
        session
            .process_update(ipv4_announce(prefix, path_id, true))
            .await;
    }
    assert_eq!(session.rejected_prefix_refcounts[&Prefix::V4(prefix)], 2);
    assert!(!session.rejected_paths.contains(&(Prefix::V4(prefix), 2)));
    assert!(session.known_paths.is_empty());
}

#[tokio::test]
async fn add_path_receive_max_preserves_slots_across_policy_transitions() {
    let mut config = mode_config(crate::config::MaxPrefixAction::Block);
    config.max_prefixes_received_ipv4 = Some(10);
    let (mut session, _rib_rx, _notify_rx, _server) = notifying_session(config).await;
    session.config.peer.paths_limit_receive_max = 2;
    install_dual_stack_session(&mut session, true);
    let prefix = v4_prefix(1);
    session.process_update(ipv4_announce(prefix, 0, true)).await;
    install_deny_all_import_policy(&mut session);
    session.process_update(ipv4_announce(prefix, 1, true)).await;
    session.process_update(ipv4_announce(prefix, 2, true)).await;
    assert_eq!(session.known_prefix_refcounts[&Prefix::V4(prefix)], 1);
    assert_eq!(session.rejected_prefix_refcounts[&Prefix::V4(prefix)], 1);
    assert!(!session.rejected_paths.contains(&(Prefix::V4(prefix), 2)));

    session.process_update(ipv4_announce(prefix, 0, true)).await;
    assert!(!session.known_paths.contains(&(Prefix::V4(prefix), 0)));
    assert_eq!(session.rejected_prefix_refcounts[&Prefix::V4(prefix)], 2);
    session.import_policy = None;
    session.process_update(ipv4_announce(prefix, 0, true)).await;
    assert_eq!(session.known_prefix_refcounts[&Prefix::V4(prefix)], 1);
    assert_eq!(session.rejected_prefix_refcounts[&Prefix::V4(prefix)], 1);
    session.process_update(ipv4_withdraw(prefix, 1, true)).await;
    session.process_update(ipv4_announce(prefix, 2, true)).await;
    assert_eq!(session.known_prefix_refcounts[&Prefix::V4(prefix)], 2);
}

#[tokio::test]
async fn add_path_receive_max_caps_treat_as_withdraw_rejections() {
    let mut config = mode_config(crate::config::MaxPrefixAction::Block);
    config.max_prefixes_received_ipv4 = Some(10);
    let (mut session, _rib_rx, _notify_rx, _server) = notifying_session(config).await;
    session.config.peer.paths_limit_receive_max = 2;
    install_dual_stack_session(&mut session, true);
    let prefix = v4_prefix(1);
    for path_id in [0, 1, 2] {
        session
            .process_update(UpdateMessage::build(
                &[Ipv4NlriEntry { path_id, prefix }],
                &[],
                &[
                    PathAttribute::Origin(Origin::Igp),
                    PathAttribute::AsPath(AsPath {
                        segments: vec![AsPathSegment::AsSequence(vec![65001])],
                    }),
                    PathAttribute::NextHop(Ipv4Addr::new(10, 0, 0, 2)),
                ],
                true,
                true,
                Ipv4UnicastMode::Body,
            ))
            .await;
    }
    assert_eq!(session.rejected_prefix_refcounts[&Prefix::V4(prefix)], 2);
    assert!(!session.rejected_paths.contains(&(Prefix::V4(prefix), 2)));
}

/// A cap alone must not enable unbounded rejected-identity bookkeeping across
/// distinct prefixes. Without received-prefix accounting, a denial frees its
/// would-be slot; only the separately bounded diagnostic cache may retain it.
#[tokio::test]
async fn add_path_receive_max_alone_does_not_track_rejected_identities() {
    let mut config = mode_config(crate::config::MaxPrefixAction::Block);
    config.reject_retention_capacity = 8;
    let (mut session, _rib_rx, _notify_rx, _server) = notifying_session(config).await;
    session.config.peer.paths_limit_receive_max = 1;
    install_dual_stack_session(&mut session, true);
    install_deny_all_import_policy(&mut session);
    for index in 1..=64 {
        session
            .process_update(ipv4_announce(v4_prefix(index), 0, true))
            .await;
    }
    assert!(session.rejected_paths.is_empty());
    assert!(session.rejected_prefix_refcounts.is_empty());
    assert!(session.known_paths.is_empty());
    assert_eq!(session.rejected_routes.len(), 8);
}

#[tokio::test]
async fn add_path_receive_max_warning_observes_but_does_not_bound() {
    let config = mode_config(crate::config::MaxPrefixAction::Warning);
    let (mut session, _rib_rx, _notify_rx, _server) = notifying_session(config).await;
    session.config.peer.paths_limit_receive_max = 2;
    install_dual_stack_session(&mut session, true);
    let prefix = v4_prefix(1);
    for path_id in [0, 1, 2] {
        session
            .process_update(ipv4_announce(prefix, path_id, true))
            .await;
    }
    assert_eq!(session.known_prefix_refcounts[&Prefix::V4(prefix)], 3);
    assert!(session.read_half.is_some());
    assert!(
        (add_path_receive_attempts(&session, "ipv4_unicast", "warning") - 1.0).abs() < f64::EPSILON
    );
    session.process_update(ipv4_announce(prefix, 2, true)).await;
    assert!(
        (add_path_receive_attempts(&session, "ipv4_unicast", "warning") - 1.0).abs() < f64::EPSILON,
        "an admitted-ID replacement consumes no slot or over-limit attempt"
    );
    session.process_update(ipv4_announce(prefix, 3, true)).await;
    assert_eq!(session.known_prefix_refcounts[&Prefix::V4(prefix)], 4);
    assert!(
        (add_path_receive_attempts(&session, "ipv4_unicast", "warning") - 2.0).abs() < f64::EPSILON,
        "another new ID beyond the cap records another attempt"
    );
}

#[tokio::test]
async fn add_path_receive_max_shutdown_latches_with_path_count() {
    let config = mode_config(crate::config::MaxPrefixAction::Shutdown);
    let (mut session, _rib_rx, mut notify_rx, mut server) = notifying_session(config).await;
    session.config.peer.paths_limit_receive_max = 2;
    install_dual_stack_session(&mut session, true);
    let prefix = v4_prefix(1);
    for path_id in [0, 1, 2] {
        session
            .process_update(ipv4_announce(prefix, path_id, true))
            .await;
    }
    assert!(session.stop_requested);
    assert!(session.read_half.is_none());
    assert!(matches!(
        notify_rx.try_recv(),
        Ok(SessionNotification::MaxPrefixExceeded {
            count: 3,
            bound: 2,
            family: Some((Afi::Ipv4, Safi::Unicast)),
            path_limit: true,
            ..
        })
    ));
    let notif = read_until_notification(&mut server).await;
    assert_eq!(notif.code, NotificationCode::Cease);
    assert_eq!(notif.subcode, cease_subcode::MAX_PREFIXES);
    assert!(
        notif.data.is_empty(),
        "a path cap is not a prefix upper bound"
    );
    assert!(
        counter_samples(&session.metrics, "bgp_max_prefix_exceeded_total")
            .iter()
            .all(|(_, value)| *value == 0.0),
        "per-prefix Add-Path receive cap must not increment bgp_max_prefix_exceeded_total"
    );
}

/// Ordinary max-prefix shutdowns count once; per-prefix Add-Path receive
/// caps still do not, including for VPN.
#[tokio::test]
async fn ordinary_max_prefix_shutdown_counts_but_path_cap_does_not() {
    let mut config = mode_config(crate::config::MaxPrefixAction::Shutdown);
    config.max_prefixes = Some(1);
    let (mut session, mut rib_rx, _notify_rx, _server) = notifying_session(config).await;
    install_dual_stack_session(&mut session, false);
    let exceeded = |session: &PeerSession| {
        counter_value(
            &session.metrics,
            "bgp_max_prefix_exceeded_total",
            &session.peer_label,
            "aggregate",
        )
        .unwrap_or(0.0)
    };
    session
        .metrics
        .sync_max_prefix_exceeded_bounds(&session.peer_label, [("aggregate", "accepted")]);
    assert_eq!(exceeded(&session), 0.0);
    session
        .process_update(ipv4_announce(v4_prefix(1), 0, false))
        .await;
    assert!(!session.stop_requested);
    while rib_rx.try_recv().is_ok() {}
    session
        .process_update(ipv4_announce(v4_prefix(2), 0, false))
        .await;
    assert!(session.stop_requested);
    assert_eq!(exceeded(&session), 1.0);
    session.reap_max_prefix_capacity_metrics();
    assert_eq!(
        exceeded(&session),
        1.0,
        "max-prefix shutdown history survives the session capacity reap"
    );

    let (mut vpn_session, _rib_rx) =
        vpn_labeled_add_path_session(crate::config::MaxPrefixAction::Shutdown, 2);
    vpn_session
        .process_update(vpn_or_labeled_update(true, 0..3))
        .await;
    assert!(vpn_session.stop_requested);
    assert!(
        counter_samples(&vpn_session.metrics, "bgp_max_prefix_exceeded_total")
            .iter()
            .all(|(_, value)| *value == 0.0),
        "a per-prefix Add-Path receive cap is not counted for VPN either"
    );
}

/// The aggregate bound counts the same prefix in VPN and labeled-unicast
/// tables separately.
#[tokio::test]
async fn aggregate_max_prefix_counts_vpn_and_labeled_paths_separately() {
    let (mut session, _rib_rx) =
        vpn_labeled_add_path_session(crate::config::MaxPrefixAction::Shutdown, 0);
    session.config.max_prefixes = Some(2);
    session
        .process_update(vpn_labeled_update(
            true,
            &[(1, 1, 0, 100)],
            &[],
            vec![65002],
        ))
        .await;
    assert_eq!(session.known_prefix_count(), 1);
    session
        .process_update(vpn_labeled_update(
            false,
            &[(0, 1, 0, 200)],
            &[],
            vec![65002],
        ))
        .await;
    assert_eq!(
        session.known_prefix_count(),
        2,
        "same prefix in VPN and labeled unicast counts separately for the aggregate"
    );
    assert!(!session.stop_requested, "at the aggregate bound");
    session
        .process_update(vpn_labeled_update(
            true,
            &[(1, 2, 0, 100)],
            &[],
            vec![65002],
        ))
        .await;
    assert!(session.stop_requested, "over the aggregate bound");
}

/// The safety ceiling only overrides `"warning"`. A configured cap at or
/// above it under `"shutdown"` still shuts the session down, and the counter
/// labels every excess attempt with the action that was actually taken.
#[tokio::test]
async fn add_path_receive_max_at_ceiling_shutdown_counts_as_shutdown() {
    let cap = u32::from(DEFAULT_ADD_PATH_RECEIVE_MAX);
    let (mut session, _rib_rx, _notify_rx, _server) =
        notifying_session(mode_config(crate::config::MaxPrefixAction::Shutdown)).await;
    session.config.peer.paths_limit_receive_max = DEFAULT_ADD_PATH_RECEIVE_MAX;
    install_dual_stack_session(&mut session, true);
    let prefix = v4_prefix(1);
    let entries: Vec<_> = (0..cap + 2)
        .map(|path_id| Ipv4NlriEntry { path_id, prefix })
        .collect();
    session
        .process_update(add_path_update(&entries, None, PEER_NEXT_HOP))
        .await;
    assert!(session.stop_requested);
    assert!(
        (add_path_receive_attempts(&session, "ipv4_unicast", "shutdown") - 2.0).abs()
            < f64::EPSILON
    );
    assert!(
        add_path_receive_attempts(&session, "ipv4_unicast", "block").abs() < f64::EPSILON,
        "no attempt is labeled block when the session shut down"
    );
}

#[tokio::test]
async fn add_path_receive_max_counts_same_update_after_withdrawal() {
    let config = mode_config(crate::config::MaxPrefixAction::Block);
    let (mut session, _rib_rx, _notify_rx, _server) = notifying_session(config).await;
    session.config.peer.paths_limit_receive_max = 2;
    install_dual_stack_session(&mut session, true);
    let prefix = v4_prefix(1);
    session.process_update(ipv4_announce(prefix, 0, true)).await;
    let update = UpdateMessage::build(
        &[
            Ipv4NlriEntry { path_id: 1, prefix },
            Ipv4NlriEntry { path_id: 2, prefix },
            Ipv4NlriEntry { path_id: 3, prefix },
        ],
        &[Ipv4NlriEntry { path_id: 0, prefix }],
        &[
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath {
                segments: vec![AsPathSegment::AsSequence(vec![65002])],
            }),
            PathAttribute::NextHop(Ipv4Addr::new(10, 0, 0, 2)),
        ],
        true,
        true,
        Ipv4UnicastMode::Body,
    );
    session.process_update(update).await;
    assert_eq!(session.known_prefix_refcounts[&Prefix::V4(prefix)], 2);
    assert!(!session.known_paths.contains(&(Prefix::V4(prefix), 0)));
    assert!(session.known_paths.contains(&(Prefix::V4(prefix), 1)));
    assert!(session.known_paths.contains(&(Prefix::V4(prefix), 2)));
    assert!(!session.known_paths.contains(&(Prefix::V4(prefix), 3)));
}

#[tokio::test]
async fn add_path_receive_max_caps_ipv6_mp_nlri() {
    let config = mode_config(crate::config::MaxPrefixAction::Block);
    let (mut session, _rib_rx, _notify_rx, _server) = notifying_session(config).await;
    session.config.peer.paths_limit_receive_max = 2;
    let mut negotiated = negotiated_session(65002, false);
    negotiated
        .negotiated_families
        .push((Afi::Ipv6, Safi::Unicast));
    negotiated
        .add_path_families
        .insert((Afi::Ipv6, Safi::Unicast), AddPathMode::Receive);
    install_test_negotiated_session(&mut session, negotiated);
    let prefix = v6_prefix(1);
    for path_id in [0, 1, 2] {
        session
            .process_update(UpdateMessage::build(
                &[],
                &[],
                &[
                    PathAttribute::Origin(Origin::Igp),
                    PathAttribute::AsPath(AsPath {
                        segments: vec![AsPathSegment::AsSequence(vec![65002])],
                    }),
                    PathAttribute::MpReachNlri(Box::new(MpReachNlri::unicast(
                        Afi::Ipv6,
                        "2001:db8::2".parse().unwrap(),
                        vec![NlriEntry {
                            path_id,
                            prefix: Prefix::V6(prefix),
                        }],
                    ))),
                ],
                true,
                true,
                Ipv4UnicastMode::Body,
            ))
            .await;
    }
    assert_eq!(session.known_prefix_refcounts[&Prefix::V6(prefix)], 2);
    assert!(!session.known_paths.contains(&(Prefix::V6(prefix), 2)));
}

#[tokio::test]
async fn add_path_receive_max_eorr_releases_omitted_identity() {
    let config = mode_config(crate::config::MaxPrefixAction::Block);
    let (mut session, mut rib_rx, _notify_rx, _server) = notifying_session(config).await;
    session.config.peer.paths_limit_receive_max = 2;
    let mut negotiated = negotiated_session(65002, false);
    negotiated.peer_route_refresh = true;
    negotiated.peer_enhanced_route_refresh = true;
    negotiated
        .add_path_families
        .insert((Afi::Ipv4, Safi::Unicast), AddPathMode::Receive);
    install_test_negotiated_session(&mut session, negotiated);
    let prefix = v4_prefix(1);
    for path_id in [0, 1] {
        session
            .process_update(ipv4_announce(prefix, path_id, true))
            .await;
    }
    while rib_rx.try_recv().is_ok() {}
    buffer_route_refresh(
        &mut session,
        Afi::Ipv4,
        Safi::Unicast,
        RouteRefreshSubtype::BoRR,
    );
    session.process_read_buffer().await;
    session.process_update(ipv4_announce(prefix, 0, true)).await;
    buffer_route_refresh(
        &mut session,
        Afi::Ipv4,
        Safi::Unicast,
        RouteRefreshSubtype::EoRR,
    );
    session.process_read_buffer().await;
    assert_eq!(session.known_prefix_refcounts[&Prefix::V4(prefix)], 1);
    session.process_update(ipv4_announce(prefix, 2, true)).await;
    assert_eq!(session.known_prefix_refcounts[&Prefix::V4(prefix)], 2);
}

/// A single UPDATE reserves each net-new prefix before considering its later
/// NLRIs, so neither accepted nor pre-policy bounds can overshoot. Add-Path
/// identities for the same prefix still share one slot.
#[tokio::test]
async fn block_action_reserves_batch_slots_per_prefix() {
    let mut config = mode_config(crate::config::MaxPrefixAction::Block);
    config.max_prefixes_ipv4 = Some(1);
    config.max_prefixes_received_ipv4 = Some(2);
    let (mut session, mut rib_rx, _notify_rx, _server) = notifying_session(config).await;
    install_dual_stack_session(&mut session, true);
    let attrs = [
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath {
            segments: vec![AsPathSegment::AsSequence(vec![65002])],
        }),
        PathAttribute::NextHop(Ipv4Addr::new(10, 0, 0, 2)),
    ];
    let update = UpdateMessage::build(
        &[
            Ipv4NlriEntry {
                path_id: 1,
                prefix: v4_prefix(1),
            },
            Ipv4NlriEntry {
                path_id: 2,
                prefix: v4_prefix(1),
            },
            Ipv4NlriEntry {
                path_id: 1,
                prefix: v4_prefix(2),
            },
            Ipv4NlriEntry {
                path_id: 2,
                prefix: v4_prefix(2),
            },
            Ipv4NlriEntry {
                path_id: 1,
                prefix: v4_prefix(3),
            },
            Ipv4NlriEntry {
                path_id: 2,
                prefix: v4_prefix(3),
            },
        ],
        &[],
        &attrs,
        true,
        true,
        Ipv4UnicastMode::Body,
    );

    session.process_update(update).await;

    let RibUpdate::RoutesReceived { announced, .. } = rib_rx.try_recv().unwrap() else {
        panic!("expected one admitted Add-Path prefix");
    };
    assert_eq!(announced.len(), 2, "both paths share the admitted slot");
    assert_eq!(session.known_unicast_v4, 1);
    assert_eq!(session.received_unicast_v4(), 2);
    assert_eq!(
        session.rejected_paths.len(),
        2,
        "all paths withheld by the accepted bound stay accounted"
    );
    assert!(session.max_prefix_scope_blocking(MaxPrefixScope::Ipv4));
    assert!(session.max_prefix_scope_blocking(MaxPrefixScope::Ipv4Received));
    for scope in ["ipv4_unicast", "ipv4_unicast_received"] {
        assert_eq!(
            counter_value(
                &session.metrics,
                "bgp_max_prefix_blocked_total",
                &session.peer_label,
                scope,
            ),
            Some(1.0),
            "one blocked prefix with two Add-Path identities counts once"
        );
    }
}

/// Mutant: recording a received-bound block as a rejected identity grows the
/// received count past the bound; skipping the gate in
/// `remember_rejected_path` lets policy rejections bypass `block`.
#[tokio::test]
async fn block_action_received_bound_drops_rejections_without_recording_them() {
    let mut config = mode_config(crate::config::MaxPrefixAction::Block);
    config.max_prefixes_received_ipv4 = Some(1);
    let (mut session, mut rib_rx, _notify_rx, _server) = notifying_session(config).await;
    install_dual_stack_session(&mut session, false);
    install_deny_all_import_policy(&mut session);

    session
        .process_update(ipv4_announce(v4_prefix(1), 0, false))
        .await;
    assert_eq!(session.received_unicast_v4(), 1);
    session
        .process_update(ipv4_announce(v4_prefix(2), 0, false))
        .await;
    assert_eq!(
        session.received_unicast_v4(),
        1,
        "withheld rejection takes no slot"
    );
    assert_eq!(session.rejected_plain_prefixes.len(), 1);
    assert!(session.max_prefix_scope_blocking(MaxPrefixScope::Ipv4Received));
    assert_eq!(
        counter_value(
            &session.metrics,
            "bgp_max_prefix_blocked_total",
            &session.peer_label,
            "ipv4_unicast_received"
        ),
        Some(1.0)
    );
    assert!(session.read_half.is_some());
    while rib_rx.try_recv().is_ok() {}

    session
        .process_update(ipv4_withdraw(v4_prefix(1), 0, false))
        .await;
    assert_eq!(session.received_unicast_v4(), 0);
    assert!(!session.max_prefix_scope_blocking(MaxPrefixScope::Ipv4Received));
}
#[tokio::test]
async fn block_action_cross_update_reannounce_deduplicates_blocked_total() {
    let mut config = mode_config(crate::config::MaxPrefixAction::Block);
    config.max_prefixes_ipv4 = Some(1);
    let (mut session, mut rib_rx, _notify_rx, _server) = notifying_session(config).await;
    install_dual_stack_session(&mut session, true);

    let blocked_total = |s: &PeerSession| {
        counter_value(
            &s.metrics,
            "bgp_max_prefix_blocked_total",
            &s.peer_label,
            "ipv4_unicast",
        )
    };

    session
        .process_update(ipv4_announce(v4_prefix(1), 1, true))
        .await;
    assert_eq!(session.known_unicast_v4, 1);
    assert_eq!(blocked_total(&session), None);
    while rib_rx.try_recv().is_ok() {}

    let attrs = [
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath {
            segments: vec![AsPathSegment::AsSequence(vec![65002])],
        }),
        PathAttribute::NextHop(Ipv4Addr::new(10, 0, 0, 2)),
    ];
    let update = UpdateMessage::build(
        &[
            Ipv4NlriEntry {
                path_id: 1,
                prefix: v4_prefix(2),
            },
            Ipv4NlriEntry {
                path_id: 2,
                prefix: v4_prefix(2),
            },
        ],
        &[],
        &attrs,
        true,
        true,
        Ipv4UnicastMode::Body,
    );
    session.process_update(update).await;
    assert_eq!(session.known_unicast_v4, 1);
    assert!(session.max_prefix_scope_blocking(MaxPrefixScope::Ipv4));
    assert_eq!(
        blocked_total(&session),
        Some(1.0),
        "multiple Add-Path paths for one blocked prefix increment blocked total once"
    );

    session
        .process_update(ipv4_announce(v4_prefix(2), 3, true))
        .await;
    assert_eq!(session.known_unicast_v4, 1);
    assert_eq!(
        blocked_total(&session),
        Some(1.0),
        "subsequent path for already-blocked prefix must not re-increment blocked total"
    );

    session
        .process_update(ipv4_announce(v4_prefix(3), 1, true))
        .await;
    assert_eq!(session.known_unicast_v4, 1);
    assert_eq!(
        blocked_total(&session),
        Some(1.0),
        "subsequent withheld prefix within active episode does not re-increment"
    );
}

#[tokio::test]
async fn block_action_add_path_received_limit_deduplicates_blocked_total() {
    let mut config = mode_config(crate::config::MaxPrefixAction::Block);
    config.max_prefixes_received_ipv4 = Some(1);
    let (mut session, mut rib_rx, _notify_rx, _server) = notifying_session(config).await;
    install_dual_stack_session(&mut session, true);
    install_deny_all_import_policy(&mut session);

    let blocked_total = |s: &PeerSession| {
        counter_value(
            &s.metrics,
            "bgp_max_prefix_blocked_total",
            &s.peer_label,
            "ipv4_unicast_received",
        )
    };

    session
        .process_update(ipv4_announce(v4_prefix(1), 1, true))
        .await;
    assert_eq!(session.received_unicast_v4(), 1);
    assert_eq!(blocked_total(&session), None);
    while rib_rx.try_recv().is_ok() {}

    let attrs = [
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath {
            segments: vec![AsPathSegment::AsSequence(vec![65002])],
        }),
        PathAttribute::NextHop(Ipv4Addr::new(10, 0, 0, 2)),
    ];
    let update = UpdateMessage::build(
        &[
            Ipv4NlriEntry {
                path_id: 1,
                prefix: v4_prefix(2),
            },
            Ipv4NlriEntry {
                path_id: 2,
                prefix: v4_prefix(2),
            },
        ],
        &[],
        &attrs,
        true,
        true,
        Ipv4UnicastMode::Body,
    );
    session.process_update(update).await;
    assert_eq!(session.received_unicast_v4(), 1);
    assert!(session.max_prefix_scope_blocking(MaxPrefixScope::Ipv4Received));
    assert_eq!(
        blocked_total(&session),
        Some(1.0),
        "multiple Add-Path paths on pre-policy limit hit increment blocked total once"
    );

    session
        .process_update(ipv4_announce(v4_prefix(2), 3, true))
        .await;
    assert_eq!(session.received_unicast_v4(), 1);
    assert_eq!(
        blocked_total(&session),
        Some(1.0),
        "subsequent path for already-blocked prefix must not re-increment blocked total"
    );

    session
        .process_update(ipv4_announce(v4_prefix(3), 1, true))
        .await;
    assert_eq!(session.received_unicast_v4(), 1);
    assert_eq!(
        blocked_total(&session),
        Some(1.0),
        "subsequent withheld prefix within active episode does not re-increment"
    );
}

#[tokio::test]
async fn block_action_episode_recovery_and_rearm_increments_blocked_total() {
    let mut config = mode_config(crate::config::MaxPrefixAction::Block);
    config.max_prefixes_ipv4 = Some(1);
    let (mut session, mut rib_rx, _notify_rx, _server) = notifying_session(config).await;
    install_dual_stack_session(&mut session, true);

    let blocked_total = |s: &PeerSession| {
        counter_value(
            &s.metrics,
            "bgp_max_prefix_blocked_total",
            &s.peer_label,
            "ipv4_unicast",
        )
    };

    // 1. Initial accepted prefix fills capacity to 1/1.
    session
        .process_update(ipv4_announce(v4_prefix(1), 1, true))
        .await;
    assert_eq!(session.known_unicast_v4, 1);
    assert_eq!(blocked_total(&session), None);
    while rib_rx.try_recv().is_ok() {}

    // 2. Over-limit prefix opens episode 1 and increments metric to 1.
    session
        .process_update(ipv4_announce(v4_prefix(2), 1, true))
        .await;
    assert!(session.max_prefix_scope_blocking(MaxPrefixScope::Ipv4));
    assert_eq!(blocked_total(&session), Some(1.0));

    // 3. Another over-limit prefix while episode 1 is active: suppressed.
    session
        .process_update(ipv4_announce(v4_prefix(3), 1, true))
        .await;
    assert_eq!(blocked_total(&session), Some(1.0));

    // 4. Withdraw accepted prefix: usage drops to 0, episode ends.
    session
        .process_update(ipv4_withdraw(v4_prefix(1), 1, true))
        .await;
    assert_eq!(session.known_unicast_v4, 0);
    assert!(!session.max_prefix_scope_blocking(MaxPrefixScope::Ipv4));
    assert_eq!(blocked_total(&session), Some(1.0));

    // 5. Admitting prefix 4 fills capacity back to 1/1.
    session
        .process_update(ipv4_announce(v4_prefix(4), 1, true))
        .await;
    assert_eq!(session.known_unicast_v4, 1);
    assert!(!session.max_prefix_scope_blocking(MaxPrefixScope::Ipv4));
    assert_eq!(blocked_total(&session), Some(1.0));

    // 6. A new flood exceeding the limit opens episode 2 and increments metric to 2.
    session
        .process_update(ipv4_announce(v4_prefix(5), 1, true))
        .await;
    assert!(session.max_prefix_scope_blocking(MaxPrefixScope::Ipv4));
    assert_eq!(
        blocked_total(&session),
        Some(2.0),
        "new blocking episode re-armed after recovery increments blocked total again"
    );

    // 7. Further dropped prefix in episode 2 is suppressed.
    session
        .process_update(ipv4_announce(v4_prefix(6), 1, true))
        .await;
    assert_eq!(blocked_total(&session), Some(2.0));
}

/// Mutant: letting `block` fall through to the violation check tears the
/// session down on a runtime lowering; skipping the re-evaluation when the
/// action returns to `shutdown` leaves an over-limit peer Established.
#[tokio::test]
async fn block_never_latches_and_switching_to_shutdown_enforces_immediately() {
    let mut config = mode_config(crate::config::MaxPrefixAction::Block);
    config.max_prefixes_ipv4 = Some(10);
    let (mut session, mut rib_rx, mut notify_rx, mut server) = notifying_session(config).await;
    install_dual_stack_session(&mut session, false);
    for index in 1..=3 {
        session
            .process_update(ipv4_announce(v4_prefix(index), 0, false))
            .await;
    }
    while rib_rx.try_recv().is_ok() {}

    let (reply, done) = oneshot::channel();
    let flow = session
        .handle_command(PeerCommand::UpdateRuntimeConfig {
            refusable: true,
            config: Box::new(mode_runtime_update(
                &session,
                Some(1),
                crate::config::MaxPrefixAction::Block,
            )),
            ticket: crate::CommandTicket::default(),
            reply,
        })
        .await;
    assert_eq!(flow, ControlFlow::Continue(()));
    done.await.unwrap().unwrap();
    assert!(
        session.read_half.is_some(),
        "lowering under block never tears down"
    );
    assert!(!session.stop_requested);
    assert!(notify_rx.try_recv().is_err());
    assert_eq!(session.known_unicast_v4, 3, "lowering never prunes");
    session
        .process_update(ipv4_announce(v4_prefix(4), 0, false))
        .await;
    assert_eq!(
        session.known_unicast_v4, 3,
        "net-new withheld while over the bound"
    );
    assert!(session.max_prefix_scope_blocking(MaxPrefixScope::Ipv4));
    let (reply, done) = oneshot::channel();
    let flow = session
        .handle_command(PeerCommand::QueryState { reply })
        .await;
    assert_eq!(flow, ControlFlow::Continue(()));
    let state = done.await.unwrap();
    let row = state
        .max_prefix
        .scopes
        .iter()
        .find(|row| (row.family, row.stage) == ("ipv4_unicast", "accepted"))
        .expect("ipv4 row");
    assert_eq!(
        (row.usage, row.limit, row.headroom, row.blocking),
        (3, 1, 0, true)
    );
    assert_eq!(
        state.max_prefix.action,
        crate::config::MaxPrefixAction::Block
    );

    let (reply, done) = oneshot::channel();
    let flow = session
        .handle_command(PeerCommand::UpdateRuntimeConfig {
            refusable: true,
            config: Box::new(mode_runtime_update(
                &session,
                Some(1),
                crate::config::MaxPrefixAction::Shutdown,
            )),
            ticket: crate::CommandTicket::default(),
            reply,
        })
        .await;
    assert_eq!(flow, ControlFlow::Continue(()));
    done.await.unwrap().unwrap();
    assert!(
        session.read_half.is_none(),
        "returning to shutdown re-evaluates the per-family bound immediately"
    );
    assert!(session.stop_requested);
    assert!(matches!(
        notify_rx.try_recv(),
        Ok(SessionNotification::MaxPrefixExceeded {
            count: 3,
            bound: 1,
            received: false,
            path_limit: false,
            ..
        })
    ));
    let notif = read_until_notification(&mut server).await;
    assert_eq!(notif.subcode, cease_subcode::MAX_PREFIXES);
}

#[tokio::test]
async fn leaving_block_clears_all_family_episodes_with_one_refresh() {
    let mut config = mode_config(crate::config::MaxPrefixAction::Block);
    config.max_prefixes_ipv4 = Some(1);
    config.max_prefixes_received_ipv4 = Some(2);
    let (mut session, mut rib_rx, _notify_rx, _server) = notifying_session(config).await;
    let mut negotiated = negotiated_session(65002, false);
    negotiated.peer_route_refresh = true;
    install_test_negotiated_session(&mut session, negotiated);
    for index in 1..=3 {
        session
            .process_update(ipv4_announce(v4_prefix(index), 0, false))
            .await;
    }
    while rib_rx.try_recv().is_ok() {}
    assert!(session.max_prefix_scope_blocking(MaxPrefixScope::Ipv4));
    assert!(session.max_prefix_scope_blocking(MaxPrefixScope::Ipv4Received));

    let (reply, done) = oneshot::channel();
    let flow = session
        .handle_command(PeerCommand::UpdateRuntimeConfig {
            refusable: true,
            config: Box::new(mode_runtime_update(
                &session,
                Some(1),
                crate::config::MaxPrefixAction::Warning,
            )),
            ticket: crate::CommandTicket::default(),
            reply,
        })
        .await;
    assert_eq!(flow, ControlFlow::Continue(()));
    done.await.unwrap().unwrap();

    assert!(!session.max_prefix_scope_blocking(MaxPrefixScope::Ipv4));
    assert!(!session.max_prefix_scope_blocking(MaxPrefixScope::Ipv4Received));
    let refreshes = counter_samples(&session.metrics, "bgp_messages_sent_total")
        .into_iter()
        .find(|(labels, _)| {
            labels.get("peer").map(String::as_str) == Some(session.peer_label.as_str())
                && labels.get("type").map(String::as_str) == Some("route_refresh")
        })
        .map(|(_, value)| value);
    assert_eq!(
        refreshes,
        Some(1.0),
        "accepted and received episodes share one family refresh"
    );
}

#[tokio::test]
async fn removing_blocked_bound_clears_episode_and_gauge() {
    let mut config = mode_config(crate::config::MaxPrefixAction::Block);
    config.max_prefixes_ipv4 = Some(1);
    let (mut session, mut rib_rx, _notify_rx, _server) = notifying_session(config).await;
    let mut negotiated = negotiated_session(65002, false);
    negotiated.peer_route_refresh = true;
    install_test_negotiated_session(&mut session, negotiated);
    session
        .process_update(ipv4_announce(v4_prefix(1), 0, false))
        .await;
    session
        .process_update(ipv4_announce(v4_prefix(2), 0, false))
        .await;
    while rib_rx.try_recv().is_ok() {}
    assert!(session.max_prefix_scope_blocking(MaxPrefixScope::Ipv4));

    let (reply, done) = oneshot::channel();
    let flow = session
        .handle_command(PeerCommand::UpdateRuntimeConfig {
            refusable: true,
            config: Box::new(mode_runtime_update(
                &session,
                None,
                crate::config::MaxPrefixAction::Block,
            )),
            ticket: crate::CommandTicket::default(),
            reply,
        })
        .await;
    assert_eq!(flow, ControlFlow::Continue(()));
    done.await.unwrap().unwrap();

    assert!(!session.max_prefix_scope_blocking(MaxPrefixScope::Ipv4));
    assert_max_prefix_gauge(&session, "bgp_max_prefix_blocking", "ipv4_unicast", None);
    let refreshes = counter_samples(&session.metrics, "bgp_messages_sent_total")
        .into_iter()
        .find(|(labels, _)| {
            labels.get("peer").map(String::as_str) == Some(session.peer_label.as_str())
                && labels.get("type").map(String::as_str) == Some("route_refresh")
        })
        .map(|(_, value)| value);
    assert_eq!(
        refreshes,
        Some(1.0),
        "bound removal requests one family refresh"
    );
}

#[tokio::test]
async fn disabling_warning_threshold_rearms_it_for_reenable() {
    let mut config = mode_config(crate::config::MaxPrefixAction::Shutdown);
    config.max_prefixes_ipv4 = Some(2);
    config.max_prefix_warning_percent = Some(50);
    let (mut session, _rib_rx, mut notify_rx, _server) = notifying_session(config).await;
    install_dual_stack_session(&mut session, false);
    session
        .process_update(ipv4_announce(v4_prefix(1), 0, false))
        .await;
    assert!(matches!(
        notify_rx.try_recv(),
        Ok(SessionNotification::MaxPrefixWarning { .. })
    ));

    let mut disabled =
        mode_runtime_update(&session, Some(2), crate::config::MaxPrefixAction::Shutdown);
    disabled.max_prefix_warning_percent = None;
    let (reply, done) = oneshot::channel();
    let flow = session
        .handle_command(PeerCommand::UpdateRuntimeConfig {
            refusable: true,
            config: Box::new(disabled),
            ticket: crate::CommandTicket::default(),
            reply,
        })
        .await;
    assert_eq!(flow, ControlFlow::Continue(()));
    done.await.unwrap().unwrap();
    assert!(!session.max_prefix_warned[MaxPrefixScope::Ipv4.index()]);

    let mut reenabled =
        mode_runtime_update(&session, Some(2), crate::config::MaxPrefixAction::Shutdown);
    reenabled.max_prefix_warning_percent = Some(50);
    let (reply, done) = oneshot::channel();
    let flow = session
        .handle_command(PeerCommand::UpdateRuntimeConfig {
            refusable: true,
            config: Box::new(reenabled),
            ticket: crate::CommandTicket::default(),
            reply,
        })
        .await;
    assert_eq!(flow, ControlFlow::Continue(()));
    done.await.unwrap().unwrap();
    assert!(matches!(
        notify_rx.try_recv(),
        Ok(SessionNotification::MaxPrefixWarning { .. })
    ));
}

/// Every bound reports the metric vocabulary: `aggregate` or a canonical
/// family, and `received` only for the two pre-policy unicast bounds.
#[test]
fn max_prefix_scopes_split_into_metric_family_and_stage() {
    let labels: Vec<_> = MaxPrefixScope::ALL
        .into_iter()
        .map(|scope| (scope.family_label(), scope.stage()))
        .collect();
    assert_eq!(
        labels,
        [
            ("aggregate", "accepted"),
            ("ipv4_unicast", "accepted"),
            ("ipv6_unicast", "accepted"),
            ("ipv4_unicast", "received"),
            ("ipv6_unicast", "received"),
            ("l3vpn_ipv4_unicast", "accepted"),
            ("l3vpn_ipv6_unicast", "accepted"),
            ("ipv4_labeled_unicast", "accepted"),
            ("ipv6_labeled_unicast", "accepted"),
            ("l2vpn_evpn", "accepted"),
            ("ipv4_flowspec", "accepted"),
            ("ipv6_flowspec", "accepted"),
            ("rtc", "accepted"),
            ("linkstate", "accepted"),
            ("linkstate_vpn", "accepted"),
        ]
    );
    for (family, _) in labels.into_iter().skip(1) {
        assert!(
            rustbgpd_wire::CONFIGURED_FAMILIES
                .iter()
                .any(|(label, _, _)| *label == family),
            "{family} is not a canonical family label"
        );
    }
}

/// A session that negotiated Add-Path receive for IPv4 VPN and IPv4
/// labeled unicast, with the given action and `receive_max`.
fn vpn_labeled_add_path_session(
    action: crate::config::MaxPrefixAction,
    receive_max: u16,
) -> (PeerSession, mpsc::Receiver<RibUpdate>) {
    let (mut session, rib_rx) = make_test_session_with_rib(65001, 65002);
    session.config.max_prefix_action = action;
    session.config.peer.paths_limit_receive_max = receive_max;
    let mut negotiated = negotiated_session(65002, true);
    negotiated.negotiated_families = vec![
        (Afi::Ipv4, Safi::MplsVpn),
        (Afi::Ipv4, Safi::LabeledUnicast),
    ];
    for family in [
        (Afi::Ipv4, Safi::MplsVpn),
        (Afi::Ipv4, Safi::LabeledUnicast),
    ] {
        negotiated
            .add_path_families
            .insert(family, AddPathMode::Both);
    }
    install_test_negotiated_session(&mut session, negotiated);
    (session, rib_rx)
}

/// An IPv4 VPN NLRI for 10.0.`octet`.0/24 under RD 65000:`rd`.
fn vpn_nlri_at(rd: u8, octet: u8, label: u32) -> rustbgpd_wire::VpnNlri {
    rustbgpd_wire::VpnNlri {
        labels: vec![MplsLabelEntry::try_new(label, 0, true).unwrap()],
        route_distinguisher: rustbgpd_wire::RouteDistinguisher([0, 0, 0xFD, 0xE8, 0, 0, 0, rd]),
        prefix: rustbgpd_wire::VpnPrefix::v4(Ipv4Addr::new(10, 0, octet, 0), 24).unwrap(),
    }
}

/// An IPv4 labeled-unicast NLRI for 10.0.`octet`.0/24.
fn labeled_nlri_at(octet: u8, label: u32) -> rustbgpd_wire::LabeledNlri {
    rustbgpd_wire::LabeledNlri {
        labels: vec![MplsLabelEntry::try_new(label, 0, true).unwrap()],
        prefix: Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, octet, 0), 24)),
    }
}

/// One VPN or labeled path: `(rd, octet, path_id, label)`. The RD is
/// ignored for labeled unicast, and reads back as 0.
type KeyedPath = (u8, u8, u32, u32);

/// The identity the cap counts: `(rd, octet, path_id)`.
type KeyedId = (u8, u8, u32);

/// One UPDATE announcing and withdrawing VPN or labeled paths. An
/// `as_path` containing the local AS makes the announcements a loop.
fn vpn_labeled_update(
    vpn: bool,
    announced: &[KeyedPath],
    withdrawn: &[KeyedPath],
    as_path: Vec<u32>,
) -> UpdateMessage {
    let safi = if vpn {
        Safi::MplsVpn
    } else {
        Safi::LabeledUnicast
    };
    let vpn_entries = |paths: &[KeyedPath]| -> Vec<rustbgpd_wire::VpnNlriEntry> {
        paths
            .iter()
            .filter(|_| vpn)
            .map(|&(rd, octet, path_id, label)| rustbgpd_wire::VpnNlriEntry {
                path_id,
                nlri: vpn_nlri_at(rd, octet, label),
            })
            .collect()
    };
    let labeled_entries = |paths: &[KeyedPath]| -> Vec<rustbgpd_wire::LabeledNlriEntry> {
        paths
            .iter()
            .filter(|_| !vpn)
            .map(
                |&(_, octet, path_id, label)| rustbgpd_wire::LabeledNlriEntry {
                    path_id,
                    nlri: labeled_nlri_at(octet, label),
                },
            )
            .collect()
    };
    let mut attrs = Vec::new();
    if !announced.is_empty() {
        attrs.push(PathAttribute::Origin(Origin::Igp));
        attrs.push(PathAttribute::AsPath(AsPath {
            segments: vec![AsPathSegment::AsSequence(as_path)],
        }));
        attrs.push(PathAttribute::MpReachNlri(Box::new(MpReachNlri {
            afi: Afi::Ipv4,
            safi,
            next_hop: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7)),
            link_local_next_hop: None,
            announced: vec![],
            flowspec_announced: vec![],
            evpn_announced: vec![],
            bgpls_announced: vec![],
            labeled_announced: labeled_entries(announced),
            vpn_announced: vpn_entries(announced),
            rtc_announced: vec![],
            vpn_flowspec_announced: vec![],
        })));
    }
    if !withdrawn.is_empty() {
        attrs.push(PathAttribute::MpUnreachNlri(Box::new(MpUnreachNlri {
            afi: Afi::Ipv4,
            safi,
            withdrawn: vec![],
            flowspec_withdrawn: vec![],
            evpn_withdrawn: vec![],
            bgpls_withdrawn: vec![],
            vpn_withdrawn: vpn_entries(withdrawn),
            labeled_withdrawn: labeled_entries(withdrawn),
            rtc_withdrawn: vec![],
            vpn_flowspec_withdrawn: vec![],
        })));
    }
    UpdateMessage::build(&[], &[], &attrs, true, true, Ipv4UnicastMode::Body)
}

/// One `MP_REACH_NLRI` UPDATE announcing `path_ids` for one VPN or labeled NLRI.
fn vpn_or_labeled_update(vpn: bool, path_ids: impl Iterator<Item = u32>) -> UpdateMessage {
    let paths: Vec<KeyedPath> = path_ids.map(|path_id| (1, 1, path_id, 4093)).collect();
    vpn_labeled_update(vpn, &paths, &[], vec![65002])
}

fn vpn_octet(prefix: rustbgpd_wire::VpnPrefix) -> u8 {
    match prefix {
        rustbgpd_wire::VpnPrefix::V4 { addr, .. } => addr.octets()[2],
        rustbgpd_wire::VpnPrefix::V6 { .. } => unreachable!("the tests use IPv4 VPN"),
    }
}

fn labeled_octet(prefix: Prefix) -> u8 {
    match prefix {
        Prefix::V4(prefix) => prefix.addr.octets()[2],
        Prefix::V6(_) => unreachable!("the tests use IPv4 labeled unicast"),
    }
}

/// Identities the RIB received as announced and as withdrawn, in order.
fn drained_vpn_labeled_paths(
    rib_rx: &mut mpsc::Receiver<RibUpdate>,
) -> (Vec<KeyedId>, Vec<KeyedId>) {
    let (mut announced_ids, mut withdrawn_ids) = (Vec::new(), Vec::new());
    while let Ok(update) = rib_rx.try_recv() {
        match update {
            RibUpdate::VpnRoutesReceived {
                announced,
                withdrawn,
                ..
            } => {
                announced_ids.extend(announced.iter().map(|route| {
                    (
                        route.nlri.route_distinguisher.0[7],
                        vpn_octet(route.nlri.prefix),
                        route.path_id,
                    )
                }));
                withdrawn_ids.extend(withdrawn.iter().map(|key| {
                    (
                        key.nlri_key.route_distinguisher.0[7],
                        vpn_octet(key.nlri_key.prefix),
                        key.path_id,
                    )
                }));
            }
            RibUpdate::LabeledRoutesReceived {
                announced,
                withdrawn,
                ..
            } => {
                announced_ids.extend(
                    announced
                        .iter()
                        .map(|route| (0, labeled_octet(route.nlri.prefix), route.path_id)),
                );
                withdrawn_ids.extend(
                    withdrawn
                        .iter()
                        .map(|key| (0, labeled_octet(key.prefix), key.path_id)),
                );
            }
            _ => {}
        }
    }
    (announced_ids, withdrawn_ids)
}

/// The VPN and labeled identities the session holds, sorted.
fn known_vpn_labeled_paths(session: &PeerSession) -> Vec<KeyedId> {
    let mut known: Vec<KeyedId> = session
        .known_vpn
        .iter()
        .map(|key| {
            (
                key.nlri_key.route_distinguisher.0[7],
                vpn_octet(key.nlri_key.prefix),
                key.path_id,
            )
        })
        .chain(
            session
                .known_labeled
                .iter()
                .map(|key| (0, labeled_octet(key.prefix), key.path_id)),
        )
        .collect();
    known.sort_unstable();
    known
}

/// Path IDs the RIB received in VPN or labeled route updates.
fn delivered_vpn_labeled_path_ids(rib_rx: &mut mpsc::Receiver<RibUpdate>) -> Vec<u32> {
    let mut ids = Vec::new();
    while let Ok(update) = rib_rx.try_recv() {
        match update {
            RibUpdate::VpnRoutesReceived { announced, .. } => {
                ids.extend(announced.iter().map(|route| route.path_id));
            }
            RibUpdate::LabeledRoutesReceived { announced, .. } => {
                ids.extend(announced.iter().map(|route| route.path_id));
            }
            _ => {}
        }
    }
    ids.sort_unstable();
    ids
}

/// The default per-key Add-Path receive cap covers VPN (SAFI 128) and
/// labeled unicast (SAFI 4), the other families Add-Path receive is
/// advertised for: past 1024 path IDs for one RD+prefix or labeled prefix
/// the excess is withheld and counted, and a withdrawal frees a slot.
#[tokio::test]
async fn add_path_receive_default_cap_covers_vpn_and_labeled() {
    let cap = u32::from(DEFAULT_ADD_PATH_RECEIVE_MAX);
    for (vpn, family) in [
        (true, "l3vpn_ipv4_unicast"),
        (false, "ipv4_labeled_unicast"),
    ] {
        let (mut session, mut rib_rx) =
            vpn_labeled_add_path_session(crate::config::MaxPrefixAction::Shutdown, 0);
        session
            .process_update(vpn_or_labeled_update(vpn, 0..cap + 2))
            .await;
        assert!(
            !session.stop_requested,
            "{family}: the default cap never tears down"
        );
        assert_eq!(
            delivered_vpn_labeled_path_ids(&mut rib_rx),
            (0..cap).collect::<Vec<_>>(),
            "{family}"
        );
        assert!(
            (add_path_receive_attempts(&session, family, "block") - 2.0).abs() < f64::EPSILON,
            "{family}: both excess IDs are counted as withheld"
        );
        // A replacement needs no slot; a withdrawal-free re-announce of an
        // admitted ID passes, and a new ID is still withheld.
        session
            .process_update(vpn_or_labeled_update(vpn, [0, cap + 9].into_iter()))
            .await;
        assert_eq!(
            delivered_vpn_labeled_path_ids(&mut rib_rx),
            vec![0],
            "{family}"
        );
        // An MP_UNREACH withdrawal frees exactly one slot.
        session
            .process_update(vpn_labeled_update(vpn, &[], &[(1, 1, 5, 4093)], vec![]))
            .await;
        let rd = u8::from(vpn);
        assert_eq!(
            drained_vpn_labeled_paths(&mut rib_rx),
            (vec![], vec![(rd, 1, 5)]),
            "{family}"
        );
        session
            .process_update(vpn_or_labeled_update(vpn, [cap + 9, cap + 10].into_iter()))
            .await;
        assert_eq!(
            delivered_vpn_labeled_path_ids(&mut rib_rx),
            vec![cap + 9],
            "{family}"
        );
        assert!(
            (add_path_receive_attempts(&session, family, "block") - 4.0).abs() < f64::EPSILON,
            "{family}: each withheld attempt is counted once"
        );
    }
}

/// A configured `receive_max` applies to VPN and labeled unicast with the
/// configured action: under `"shutdown"` the session is torn down with the
/// family named in the latch.
#[tokio::test]
async fn add_path_receive_max_shutdown_covers_vpn() {
    let (mut session, _rib_rx) =
        vpn_labeled_add_path_session(crate::config::MaxPrefixAction::Shutdown, 2);
    session
        .process_update(vpn_or_labeled_update(true, 0..3))
        .await;
    assert!(session.stop_requested);
    assert!(
        (add_path_receive_attempts(&session, "l3vpn_ipv4_unicast", "shutdown") - 1.0).abs()
            < f64::EPSILON
    );
}

/// Under `"warning"`, the hard ceiling is `max(receive_max, 1024)`: with
/// `receive_max` at 1024 the cap and ceiling coincide, so the excess is
/// withheld and counted as `"block"` and nothing is counted as a warning.
#[tokio::test]
async fn add_path_receive_warning_blocks_at_a_cap_of_the_ceiling() {
    let cap = u32::from(DEFAULT_ADD_PATH_RECEIVE_MAX);
    let (mut session, mut rib_rx) = vpn_labeled_add_path_session(
        crate::config::MaxPrefixAction::Warning,
        DEFAULT_ADD_PATH_RECEIVE_MAX,
    );
    session
        .process_update(vpn_or_labeled_update(true, 0..cap + 2))
        .await;
    assert_eq!(
        delivered_vpn_labeled_path_ids(&mut rib_rx).len(),
        cap as usize
    );
    assert!(
        (add_path_receive_attempts(&session, "l3vpn_ipv4_unicast", "block") - 2.0).abs()
            < f64::EPSILON
    );
    assert!(
        add_path_receive_attempts(&session, "l3vpn_ipv4_unicast", "warning").abs() < f64::EPSILON
    );
}

/// The VPN cap key is RD + prefix: the same /24 under two RDs counts
/// separately, and a label change replaces a path without taking a slot.
/// Labeled unicast keys on the prefix alone, so a new label for a held ID
/// is a replacement too. The log key prints the RD in `ASN:nn` form.
#[tokio::test]
async fn add_path_receive_cap_keys_vpn_by_rd_and_prefix() {
    let (mut session, mut rib_rx) =
        vpn_labeled_add_path_session(crate::config::MaxPrefixAction::Block, 2);
    // Distinct path IDs per RD, so a key that dropped the RD would withhold
    // every RD 2 path rather than pass them as already-admitted IDs.
    let both_rds = [
        (1, 1, 0, 100),
        (1, 1, 1, 101),
        (1, 1, 2, 102),
        (2, 1, 10, 100),
        (2, 1, 11, 101),
        (2, 1, 12, 102),
    ];
    session
        .process_update(vpn_labeled_update(true, &both_rds, &[], vec![65002]))
        .await;
    assert_eq!(
        drained_vpn_labeled_paths(&mut rib_rx).0,
        vec![(1, 1, 0), (1, 1, 1), (2, 1, 10), (2, 1, 11)]
    );
    session
        .process_update(vpn_labeled_update(
            true,
            &[(1, 1, 0, 999), (1, 1, 7, 999)],
            &[],
            vec![65002],
        ))
        .await;
    assert_eq!(drained_vpn_labeled_paths(&mut rib_rx).0, vec![(1, 1, 0)]);
    session
        .process_update(vpn_labeled_update(
            false,
            &[
                (0, 1, 0, 100),
                (0, 1, 1, 200),
                (0, 1, 0, 300),
                (0, 1, 2, 400),
            ],
            &[],
            vec![65002],
        ))
        .await;
    assert_eq!(
        drained_vpn_labeled_paths(&mut rib_rx).0,
        vec![(0, 1, 0), (0, 1, 1), (0, 1, 0)]
    );
    let nlri = vpn_nlri_at(1, 1, 100);
    let key = PathCapKey::Vpn(rustbgpd_wire::VpnRouteKey {
        route_distinguisher: nlri.route_distinguisher,
        prefix: nlri.prefix,
    });
    assert_eq!(key.to_string(), "65000:1 10.0.1.0/24");
}

/// Under `"warning"` with `receive_max` below 1024, IDs between the cap and
/// the 1024 ceiling are admitted and counted as warnings; one UPDATE cannot
/// carry a key past the ceiling, where the excess is withheld as `"block"`.
#[tokio::test]
async fn add_path_receive_warning_admits_up_to_the_ceiling_for_vpn_and_labeled() {
    let ceiling = u32::from(DEFAULT_ADD_PATH_RECEIVE_MAX);
    for (vpn, family) in [
        (true, "l3vpn_ipv4_unicast"),
        (false, "ipv4_labeled_unicast"),
    ] {
        let (mut session, mut rib_rx) =
            vpn_labeled_add_path_session(crate::config::MaxPrefixAction::Warning, 2);
        session
            .process_update(vpn_or_labeled_update(vpn, 0..ceiling + 6))
            .await;
        assert!(!session.stop_requested, "{family}");
        assert_eq!(
            delivered_vpn_labeled_path_ids(&mut rib_rx),
            (0..ceiling).collect::<Vec<_>>(),
            "{family}"
        );
        let warning = add_path_receive_attempts(&session, family, "warning");
        let block = add_path_receive_attempts(&session, family, "block");
        assert!(
            (warning - f64::from(ceiling - 2)).abs() < f64::EPSILON,
            "{family}: warning {warning}"
        );
        assert!(
            (block - 6.0).abs() < f64::EPSILON,
            "{family}: block {block}"
        );
        session
            .process_update(vpn_or_labeled_update(vpn, ceiling + 100..ceiling + 103))
            .await;
        assert!(
            delivered_vpn_labeled_path_ids(&mut rib_rx).is_empty(),
            "{family}"
        );
    }
}

/// Deterministic per-key cap model for VPN and labeled unicast. Random
/// announce, withdraw, label-change replacement, AS-loop treat-as-withdraw
/// and BoRR/EoRR refresh sweeps must match a reference model step by step,
/// so a sweep or withdrawal that drops an identity without releasing its
/// cap slot (or the reverse) diverges within a few hundred UPDATEs.
#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "one model loop keeps the session and reference state in step"
)]
async fn add_path_receive_cap_vpn_labeled_matches_a_per_key_model() {
    struct Lcg(u64);
    impl Lcg {
        fn below(&mut self, n: u32) -> u32 {
            self.0 = self
                .0
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            u32::try_from(self.0 >> 33).unwrap() % n
        }
        fn below_u8(&mut self, n: u8) -> u8 {
            u8::try_from(self.below(u32::from(n))).unwrap()
        }
    }
    let cap = 3usize;
    let mut updates = 0;
    let mut withheld_total = 0;
    for seed in 1..=2u64 {
        let (mut session, mut rib_rx) =
            vpn_labeled_add_path_session(crate::config::MaxPrefixAction::Block, 3);
        let mut rng = Lcg(seed);
        let mut known: std::collections::HashSet<KeyedId> = std::collections::HashSet::new();
        let mut window: [Option<std::collections::HashSet<KeyedId>>; 2] = [None, None];
        let mut withheld = [0u32; 2];
        let sorted = |set: &std::collections::HashSet<KeyedId>| {
            let mut ids: Vec<KeyedId> = set.iter().copied().collect();
            ids.sort_unstable();
            ids
        };
        for step in 0..400 {
            let vpn = rng.below(2) == 0;
            let family = usize::from(!vpn);
            let op = rng.below(20);
            if op == 0 {
                let safi = if vpn {
                    Safi::MplsVpn
                } else {
                    Safi::LabeledUnicast
                };
                if let Some(stale) = window[family].take() {
                    session.end_refresh_accounting(Afi::Ipv4, safi);
                    for id in stale {
                        known.remove(&id);
                    }
                } else {
                    session.begin_refresh_accounting(Afi::Ipv4, safi);
                    window[family] = Some(
                        known
                            .iter()
                            .copied()
                            .filter(|id| (id.0 != 0) == vpn)
                            .collect(),
                    );
                }
                assert_eq!(
                    known_vpn_labeled_paths(&session),
                    sorted(&known),
                    "seed {seed} step {step} refresh"
                );
                continue;
            }
            let looped = op <= 3;
            let pick = |rng: &mut Lcg| -> KeyedPath {
                let (rd, octet) = if vpn {
                    (1 + rng.below_u8(2), 1 + rng.below_u8(2))
                } else {
                    (0, 1 + rng.below_u8(3))
                };
                (rd, octet, rng.below(7), 16 + rng.below(1000))
            };
            let withdrawn: Vec<KeyedPath> = (0..rng.below(4)).map(|_| pick(&mut rng)).collect();
            let announced: Vec<KeyedPath> = (0..rng.below(8)).map(|_| pick(&mut rng)).collect();
            if withdrawn.is_empty() && announced.is_empty() {
                continue;
            }
            let as_path = if looped {
                vec![65002, 65001]
            } else {
                vec![65002]
            };
            session
                .process_update(vpn_labeled_update(vpn, &announced, &withdrawn, as_path))
                .await;
            assert!(!session.stop_requested);
            let (got_announced, mut got_withdrawn) = drained_vpn_labeled_paths(&mut rib_rx);

            let mut want_announced = Vec::new();
            let mut want_withdrawn: Vec<KeyedId> = withdrawn
                .iter()
                .map(|&(rd, octet, id, _)| (rd, octet, id))
                .collect();
            for id in &want_withdrawn {
                known.remove(id);
            }
            for &(rd, octet, path_id, _) in &announced {
                let id = (rd, octet, path_id);
                if looped {
                    if known.remove(&id) {
                        want_withdrawn.push(id);
                    }
                } else if known.contains(&id) {
                    want_announced.push(id);
                } else if known.iter().filter(|k| (k.0, k.1) == (rd, octet)).count() < cap {
                    known.insert(id);
                    want_announced.push(id);
                } else {
                    withheld[family] += 1;
                }
            }
            if let Some(stale) = window[family].as_mut() {
                for id in want_announced.iter().chain(&want_withdrawn) {
                    stale.remove(id);
                }
            }
            assert_eq!(
                got_announced, want_announced,
                "seed {seed} step {step} announced"
            );
            got_withdrawn.sort_unstable();
            want_withdrawn.sort_unstable();
            assert_eq!(
                got_withdrawn, want_withdrawn,
                "seed {seed} step {step} withdrawn"
            );
            assert_eq!(
                known_vpn_labeled_paths(&session),
                sorted(&known),
                "seed {seed} step {step} known"
            );
            updates += 1;
        }
        for (family, count) in [
            ("l3vpn_ipv4_unicast", withheld[0]),
            ("ipv4_labeled_unicast", withheld[1]),
        ] {
            assert!(
                (add_path_receive_attempts(&session, family, "block") - f64::from(count)).abs()
                    < f64::EPSILON,
                "seed {seed} {family}: metric vs model {count}"
            );
            withheld_total += count;
        }
    }
    assert!(
        updates > 600 && withheld_total > 30,
        "{updates} updates, {withheld_total} withheld"
    );
}

/// A policy change that also makes the bound a shutdown applies it to the
/// paths already received, in IPv6 as in IPv4.
#[tokio::test]
async fn a_policy_change_enforces_the_ipv6_path_limit() {
    let (mut session, _rib, mut notify, _server) =
        notifying_session(mode_config(MaxPrefixAction::Warning)).await;
    let family = (Afi::Ipv6, Safi::Unicast);
    let mut negotiated = negotiated_session(65002, false);
    negotiated.negotiated_families = vec![family];
    negotiated.peer_route_refresh = true;
    negotiated
        .add_path_families
        .insert(family, AddPathMode::Both);
    install_test_negotiated_session(&mut session, negotiated);
    session.config.max_prefixes_received_ipv6 = Some(10);
    session.config.peer.paths_limit_receive_max = 1;
    for path_id in 0..2 {
        let next_hop = "2001:db8::2".parse().unwrap();
        let mut reach = empty_nonunicast_reach(Afi::Ipv6, Safi::Unicast, next_hop);
        reach.announced = vec![NlriEntry {
            path_id,
            prefix: Prefix::V6(v6_prefix(1)),
        }];
        session
            .process_update(nonunicast_update(
                nonunicast_accepted_attrs(),
                reach,
                None,
                true,
            ))
            .await;
    }
    assert_eq!(session.known_prefix_refcounts[&Prefix::V6(v6_prefix(1))], 2);
    let mut limits = crate::handle::ImportLimits::from(&session.config);
    limits.max_prefix_action = MaxPrefixAction::Shutdown;
    let (reply, done) = oneshot::channel();
    let _ = session
        .handle_command(PeerCommand::UpdateImportPolicy {
            limits: Some(Box::new(limits)),
            policy: Some(Box::new(PolicyChain::new(vec![]))),
            install: crate::handle::ImportPolicyInstall::Change,
            ticket: crate::CommandTicket::default(),
            reply,
        })
        .await;
    done.await.unwrap().unwrap();
    let notice = notify.try_recv().expect("path limit shutdown notice");
    assert!(
        matches!(
            notice,
            SessionNotification::MaxPrefixExceeded {
                family: Some((Afi::Ipv6, Safi::Unicast)),
                path_limit: true,
                count: 2,
                bound: 1,
                ..
            }
        ),
        "{notice:?}"
    );
    assert_eq!(session.fsm.state(), SessionState::Idle);
}
