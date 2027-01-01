use super::*;
use crate::peer_manager::policy::{
    CleanStateQueryWindow, PolicySnapshotFailure, PolicySnapshotFailureKind,
};
use rustbgpd_api::runtime_config_settlement::RuntimeConfigPolicyFailureCode;
use rustbgpd_rib::PeerId;

#[tokio::test(start_paused = true)]
async fn gshut_toggle_does_not_wait_when_rib_reply_wedges() {
    use rustbgpd_transport::PeerCommand;

    // LAN-286: a wedged RIB (accepts RefreshPeerOutbound but never
    // replies) must not park the peer-manager actor (and the
    // reload/apply path driving the toggle). The outbound refresh runs
    // off the actor, so the toggle never waits for the RIB at all.
    let addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    let (session_tx, mut session_rx) = mpsc::channel::<PeerCommand>(8);
    let session_task = tokio::spawn(async move {
        while let Some(cmd) = session_rx.recv().await {
            if let PeerCommand::UpdateGracefulShutdown { reply, .. } = cmd {
                let _ = reply.send(Ok(()));
            }
        }
        Ok(())
    });
    let handle = PeerHandle::from_parts(session_tx, session_task);

    let (_cmd_tx, cmd_rx) = mpsc::channel(16);
    let (rib_tx, mut rib_rx) = mpsc::channel::<RibUpdate>(64);
    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Some(update) = rib_rx.recv().await {
            if let RibUpdate::RefreshPeerOutbound { reply, .. } = update {
                // Wedged RIB: hold the reply channel open, never answer.
                held.push(reply);
            }
        }
    });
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
    insert_test_managed_peer(&mut mgr, addr, handle, false);

    let started = tokio::time::Instant::now();
    mgr.set_graceful_shutdown(Some(key(addr)), true)
        .await
        .expect("the toggle does not wait for the RIB's outbound refresh");
    assert_eq!(
        started.elapsed(),
        Duration::ZERO,
        "no RIB deadline is waited out"
    );
    assert!(mgr.peers[&key(addr)].advertise_graceful_shutdown);
}

/// The single-peer inline export apply runs only inside an owned hot update,
/// whose settlement owner bounds a RIB that never answers (LAN-286's wedge).
/// A dropped reply fails the apply and keeps the export intent, so the
/// content-equal retry revisits the RIB; that retry waits out a RIB slower
/// than `RIB_REPLY_TIMEOUT` instead of failing it.
#[tokio::test(start_paused = true)]
async fn inline_export_policy_apply_retries_a_dropped_reply_and_waits_for_a_slow_rib() {
    use rustbgpd_transport::PeerCommand;

    let addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    let (session_tx, mut session_rx) = mpsc::channel::<PeerCommand>(8);
    let session_task = tokio::spawn(async move {
        while let Some(cmd) = session_rx.recv().await {
            match cmd {
                PeerCommand::UpdateImportPolicy { reply, .. }
                | PeerCommand::UpdateExportPolicy { reply, .. } => {
                    let _ = reply.send(Ok(()));
                }
                PeerCommand::QueryState { reply } => {
                    let _ = reply.send(policy_test_peer_state(addr, SessionState::Established));
                }
                _ => {}
            }
        }
        Ok(())
    });
    let handle = PeerHandle::from_parts(session_tx, session_task);

    let (_cmd_tx, cmd_rx) = mpsc::channel(16);
    let (rib_tx, mut rib_rx) = mpsc::channel::<RibUpdate>(64);
    let rib_attempts = Arc::new(AtomicU32::new(0));
    let rib_attempts_in_task = Arc::clone(&rib_attempts);
    let (held_tx, mut held_rx) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Some(update) = rib_rx.recv().await {
            if let RibUpdate::ReplacePeerExportPolicy { reply, .. } = update {
                if rib_attempts_in_task.fetch_add(1, Ordering::SeqCst) == 0 {
                    // First attempt loses its reply; the retry is slow.
                    drop(reply);
                } else {
                    let _ = held_tx.send(reply);
                }
            }
        }
    });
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
    insert_test_managed_peer(&mut mgr, addr, handle, false);

    let err = mgr
        .update_runtime_policies(addr, None, Some(deny_policy_chain()))
        .await
        .expect_err("a dropped RIB reply must fail the export apply");
    assert!(err.contains("dropped reply"), "{err}");
    assert!(
        mgr.peers.get(&key(addr)).unwrap().pending_export_apply,
        "a dropped RIB reply must retain export intent for a content-equal retry"
    );

    let started = tokio::time::Instant::now();
    let (retry, ()) = tokio::join!(
        mgr.update_runtime_policies(addr, None, Some(deny_policy_chain())),
        async {
            tokio::time::sleep(crate::peer_manager::RIB_REPLY_TIMEOUT + Duration::from_millis(1))
                .await;
            let reply = held_rx.recv().await.expect("the retry reaches the RIB");
            let _ = reply.send(Ok(()));
        }
    );
    retry.expect("content-equal retry must revisit the RIB and wait for its answer");
    assert!(started.elapsed() > crate::peer_manager::RIB_REPLY_TIMEOUT);
    assert_eq!(rib_attempts.load(Ordering::SeqCst), 2);
    assert!(!mgr.peers.get(&key(addr)).unwrap().pending_export_apply);
}

/// An owned hot update that changes a peer's export chain (as a peer-group
/// hot edit does for each member) waits for the RIB's export replacement:
/// the RIB cannot cancel it once dequeued, and a miss would report
/// divergence and fence the owner.
#[tokio::test(start_paused = true)]
async fn owned_hot_export_chain_update_waits_past_rib_reply_timeout() {
    use rustbgpd_api::peer_types::OwnedHotUpdatePeerOutcome;

    let addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    let mut mgr = test_peer_manager();
    let (rib_tx, mut rib_rx) = mpsc::channel::<RibUpdate>(64);
    mgr.rib_tx = rib_tx;
    insert_test_managed_peer(
        &mut mgr,
        addr,
        acking_counted_policy_handle(addr, Arc::new(FakePeerCounters::default())),
        false,
    );
    let mut updated = make_config(addr, 65002);
    updated.export_policy = Some(deny_policy_chain());
    let (outcome, ()) = tokio::join!(mgr.hot_update_peer_owned(updated), async {
        let reply = loop {
            if let RibUpdate::ReplacePeerExportPolicy { reply, .. } = rib_rx
                .recv()
                .await
                .expect("the export replacement reaches the RIB")
            {
                break reply;
            }
        };
        tokio::time::sleep(crate::peer_manager::RIB_REPLY_TIMEOUT + Duration::from_millis(1)).await;
        let _ = reply.send(Ok(()));
    });
    assert!(
        matches!(outcome, OwnedHotUpdatePeerOutcome::Success { .. }),
        "{outcome:?}"
    );
    assert_eq!(
        mgr.peers[&key(addr)].export_policy,
        Some(deny_policy_chain())
    );
}

/// Load-bearing error classification proof: removing the managed-peer check
/// emits a RIB command and turns an operator typo into `FAILED_PRECONDITION`;
/// changing the forwarded address or collapsing the typed RIB error makes the
/// exact-target/unavailable assertions red.
#[tokio::test]
async fn refresh_outbound_forwards_exact_peer_and_classifies_failures() {
    let (_tx, rx) = mpsc::channel(16);
    let (rib_tx, mut rib_rx) = mpsc::channel(4);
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
    let address = PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 9)));
    let peer = key(address.addr());

    let unknown = mgr.refresh_outbound(peer.clone()).await.unwrap_err();
    assert!(matches!(
        unknown,
        rustbgpd_api::peer_types::OutboundRefreshError::PeerNotFound(ref key) if key == &peer
    ));
    assert!(
        rib_rx.try_recv().is_err(),
        "an unknown peer must be rejected before the RIB"
    );

    insert_test_managed_peer(&mut mgr, address.addr(), closed_peer_handle(), false);
    let success = mgr.refresh_outbound(peer.clone());
    let respond = async {
        let RibUpdate::OperatorRefreshOutbound {
            peer: target,
            reply,
        } = rib_rx.recv().await.expect("refresh command")
        else {
            panic!("expected outbound refresh");
        };
        assert_eq!(target, address);
        let _ = reply.send(Ok(()));
    };
    let (result, ()) = tokio::join!(success, respond);
    result.unwrap();

    let unavailable = mgr.refresh_outbound(peer.clone());
    let respond = async {
        let RibUpdate::OperatorRefreshOutbound { reply, .. } =
            rib_rx.recv().await.expect("refresh command")
        else {
            panic!("expected outbound refresh");
        };
        let _ = reply.send(Err(rustbgpd_rib::RibCommandError::not_found(
            "peer not registered",
        )));
    };
    let (unavailable, ()) = tokio::join!(unavailable, respond);
    let unavailable = unavailable.unwrap_err();
    assert!(matches!(
        unavailable,
        rustbgpd_api::peer_types::OutboundRefreshError::PeerUnavailable(ref key)
            if key == &peer
    ));

    // A RIB that stopped or dropped the request is a retry, not a fault.
    drop(rib_rx);
    let candidate = toml::to_string_pretty(&mgr.current_config).unwrap();
    assert!(matches!(
        mgr.plan_config_transaction(&candidate, None, true).await,
        Err(rustbgpd_api::peer_types::RuntimeConfigTransactionPlanError::Unavailable(_))
    ));
    assert!(matches!(
        mgr.refresh_outbound(peer).await,
        Err(rustbgpd_api::peer_types::OutboundRefreshError::Unavailable(
            _
        ))
    ));
}

#[tokio::test]
async fn gshut_not_found_preserves_scoped_peer_label() {
    let (_tx, rx) = mpsc::channel(16);
    let (rib_tx, _rib_rx) = mpsc::channel(64);
    let metrics = BgpMetrics::new();
    let mut mgr = PeerManager::new(
        rx,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        metrics,
        rib_tx,
        None,
    );
    let peer = scoped_key(IpAddr::V6("fe80::2".parse().unwrap()), "eth1");

    let err = mgr
        .set_graceful_shutdown(Some(peer), true)
        .await
        .unwrap_err();

    assert_eq!(err.to_string(), "peer fe80::2%eth1 not found");
}

#[expect(
    clippy::too_many_lines,
    reason = "the hot-apply regression keeps all eBGP and iBGP peer assertions together"
)]
#[tokio::test]
async fn honor_graceful_shutdown_hot_apply_targets_ebgp_only() {
    use rustbgpd_transport::PeerCommand;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU32, Ordering};

    fn fake_established_peer(
        addr: IpAddr,
        import_updates: Arc<AtomicU32>,
        refresh_calls: Arc<AtomicU32>,
    ) -> PeerHandle {
        let (session_tx, mut session_rx) = mpsc::channel::<PeerCommand>(8);
        let task = tokio::spawn(async move {
            while let Some(cmd) = session_rx.recv().await {
                match cmd {
                    PeerCommand::UpdateImportPolicy { reply, .. } => {
                        import_updates.fetch_add(1, Ordering::SeqCst);
                        let _ = reply.send(Ok(()));
                    }
                    PeerCommand::UpdateExportPolicy { reply, .. } => {
                        let _ = reply.send(Ok(()));
                    }
                    PeerCommand::QueryState { reply } => {
                        let _ = reply.send(PeerSessionState {
                            fsm_state: SessionState::Established,
                            connection_accepted: false,
                            open_unanswered: false,
                            peer_ip: addr,
                            peer_asn: None,
                            prefix_count: 0,
                            rejected_routes_retained: 0,
                            policy_reject_counts: None,
                            pre_policy_route_counts: None,
                            max_prefix: MaxPrefixState::default(),
                            four_octet_as: Some(true),
                            remote_router_id: Some(Ipv4Addr::new(10, 0, 0, 2)),
                            negotiated_session: None,
                            local_role: None,
                            remote_role: None,
                            role_negotiated: false,
                            peer_paths_limits: Vec::new(),
                            effective_add_path_send_limits: Vec::new(),
                            updates_received: 0,
                            updates_sent: 0,
                            notifications_received: 0,
                            notifications_sent: 0,
                            messages_received: 0,
                            messages_sent: 0,
                            otc_routes_blocked: 0,
                            import_policy_routes_permitted: 0,
                            import_policy_routes_denied: 0,
                            flap_count: 0,
                            uptime_secs: 1,
                            last_error: String::new(),
                            last_error_unix_ms: 0,
                            tcp_ao_info: None,
                            tcp_ao_protected: false,
                            slow_peer: false,
                            reconnect_in_secs: 0,
                            notification_idle_failures: 0,
                        });
                    }
                    PeerCommand::SendRouteRefresh { reply, .. } => {
                        refresh_calls.fetch_add(1, Ordering::SeqCst);
                        let _ = reply.send(Ok(rustbgpd_transport::RefreshAnswer::Requested));
                    }
                    PeerCommand::Shutdown => break,
                    _ => {}
                }
            }
            Ok(())
        });
        PeerHandle::from_parts(session_tx, task)
    }

    let (_cmd_tx, cmd_rx) = mpsc::channel(16);
    let (rib_tx, mut rib_rx) = mpsc::channel::<RibUpdate>(64);
    let rib_drainer = tokio::spawn(async move {
        while let Some(update) = rib_rx.recv().await {
            if let RibUpdate::ReplacePeerExportPolicy { reply, .. } = update {
                let _ = reply.send(Ok(()));
            }
        }
    });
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

    let ebgp = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    let ibgp = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 3));
    *mgr.current_config.neighbors =
        vec![config_neighbor(ebgp, 65002), config_neighbor(ibgp, 65001)];

    let ebgp_import_updates = Arc::new(AtomicU32::new(0));
    let ebgp_refresh_calls = Arc::new(AtomicU32::new(0));
    let ibgp_import_updates = Arc::new(AtomicU32::new(0));
    let ibgp_refresh_calls = Arc::new(AtomicU32::new(0));
    insert_test_managed_peer_with_asn(
        &mut mgr,
        ebgp,
        65002,
        fake_established_peer(
            ebgp,
            ebgp_import_updates.clone(),
            ebgp_refresh_calls.clone(),
        ),
        false,
    );
    insert_test_managed_peer_with_asn(
        &mut mgr,
        ibgp,
        65001,
        fake_established_peer(
            ibgp,
            ibgp_import_updates.clone(),
            ibgp_refresh_calls.clone(),
        ),
        false,
    );

    let result = mgr.set_honor_graceful_shutdown(true, None).await;
    assert!(result.is_ok(), "hot-apply must succeed: {result:?}");
    assert!(mgr.current_config.global.honor_graceful_shutdown);
    assert_eq!(
        ebgp_import_updates.load(Ordering::SeqCst),
        1,
        "EBGP peer must receive recomputed import policy with the implicit GShut rule"
    );
    assert_eq!(
        ebgp_refresh_calls.load(Ordering::SeqCst),
        1,
        "Established EBGP peer must get route refresh after the import chain changes"
    );
    assert_eq!(
        ibgp_import_updates.load(Ordering::SeqCst),
        0,
        "iBGP peer must be exempt from RFC 8326 receiver hot-apply"
    );
    assert_eq!(
        ibgp_refresh_calls.load(Ordering::SeqCst),
        0,
        "iBGP exemption also means no route refresh"
    );

    mgr.delete_peer(key(ebgp), false).await.unwrap();
    mgr.delete_peer(key(ibgp), false).await.unwrap();
    drop(mgr);
    let _ = rib_drainer.await;
}

/// Regression for a high-severity gap in the prior code: when
/// an import policy install failed against an Established
/// peer, the warn-and-continue path then fired `soft_reset_in`
/// regardless. The session task still held the *old* import
/// policy, so Route Refresh would re-evaluate `AdjRibIn` against
/// the old policy — silently keeping forbidden routes flowing
/// on a permit→deny edit, with the daemon believing
/// the new policy was live and clearing any retry intent.
///
/// Fix and assertion: when the session-side import-policy update
/// fails AND the peer is Established AND there's a refresh
/// intent, the function must (a) leave `managed.import_policy`
/// at the prior value (so the next call's `import_changed` still
/// fires), (b) set `pending_refresh` for retry, (c) NOT call
/// `soft_reset_in`, and (d) return Err so the caller surfaces
/// the failure. The fake session here drops the import-policy
/// reply oneshot (sender side gets "session task dropped reply")
/// but answers `QueryState` with Established. This reproduces
/// the production race: the session task can drop a reply
/// mid-shutdown while the FSM is still reporting Established
/// for one more poll.
#[expect(
    clippy::too_many_lines,
    reason = "the failure regression keeps the rejected import and no-refresh receipt together"
)]
#[tokio::test]
async fn import_apply_failure_on_established_peer_bails_without_refresh() {
    use rustbgpd_policy::{Policy, PolicyAction};
    use rustbgpd_transport::PeerCommand;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU32, Ordering};

    // Fake session task: drops UpdateImportPolicy replies (induces
    // "session task dropped reply" Err on the caller side), replies
    // OK to UpdateExportPolicy, replies Established to QueryState,
    // and counts SendRouteRefresh invocations so the test can
    // assert refresh was NOT issued. Subsequent commands process
    // sequentially after the dropped import reply because we drop
    // the reply oneshot inside the same arm — no parking.
    let (tx, mut rx) = mpsc::channel::<PeerCommand>(8);
    let route_refresh_calls = Arc::new(AtomicU32::new(0));
    let route_refresh_calls_in_task = route_refresh_calls.clone();
    let task_addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    let task = tokio::spawn(async move {
        while let Some(cmd) = rx.recv().await {
            match cmd {
                PeerCommand::UpdateImportPolicy { reply, .. } => {
                    // Drop reply without responding → caller's
                    // reply_rx.await yields RecvError → the
                    // bounded variant maps that to "session task
                    // dropped reply".
                    drop(reply);
                }
                PeerCommand::UpdateExportPolicy { reply, .. } => {
                    let _ = reply.send(Ok(()));
                }
                PeerCommand::QueryState { reply } => {
                    let _ = reply.send(PeerSessionState {
                        fsm_state: SessionState::Established,
                        connection_accepted: false,
                        open_unanswered: false,
                        peer_ip: task_addr,
                        peer_asn: None,
                        prefix_count: 0,
                        rejected_routes_retained: 0,
                        policy_reject_counts: None,
                        pre_policy_route_counts: None,
                        max_prefix: MaxPrefixState::default(),
                        four_octet_as: Some(true),
                        remote_router_id: Some(Ipv4Addr::new(10, 0, 0, 2)),
                        negotiated_session: None,
                        local_role: None,
                        remote_role: None,
                        role_negotiated: false,
                        peer_paths_limits: Vec::new(),
                        effective_add_path_send_limits: Vec::new(),
                        updates_received: 0,
                        updates_sent: 0,
                        notifications_received: 0,
                        notifications_sent: 0,
                        messages_received: 0,
                        messages_sent: 0,
                        otc_routes_blocked: 0,
                        import_policy_routes_permitted: 0,
                        import_policy_routes_denied: 0,
                        flap_count: 0,
                        uptime_secs: 1,
                        last_error: String::new(),
                        last_error_unix_ms: 0,
                        tcp_ao_info: None,
                        tcp_ao_protected: false,
                        slow_peer: false,
                        reconnect_in_secs: 0,
                        notification_idle_failures: 0,
                    });
                }
                PeerCommand::SendRouteRefresh { reply, .. } => {
                    route_refresh_calls_in_task.fetch_add(1, Ordering::SeqCst);
                    let _ = reply.send(Ok(rustbgpd_transport::RefreshAnswer::Requested));
                }
                PeerCommand::Shutdown => break,
                _ => {}
            }
        }
        Ok(())
    });
    let handle = PeerHandle::from_parts(tx, task);

    let (_cmd_tx, cmd_rx) = mpsc::channel(16);
    // RIB receiver is held but never expected to receive: the bail
    // path returns Err *before* the `ReplacePeerExportPolicy`
    // send. Holding rib_rx alive prevents the
    // `RibUpdate::ReplacePeerExportPolicy` send from failing
    // spuriously if the bail logic ever regresses.
    let (rib_tx, _rib_rx) = mpsc::channel::<RibUpdate>(64);
    let metrics = BgpMetrics::new();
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
    let peer_config = make_config(task_addr, 65002);
    let transport = mgr.build_transport_config(&peer_config);
    let hold = transport.peer.hold_time;
    mgr.peers.insert(
        key(task_addr),
        ManagedPeer::new(
            handle,
            1,
            ManagedPeerState {
                admin_down: None,
                policy_known_down: false,
                import_install_unknown: false,
                export_install_unknown: false,
                remote_asn: 65002,
                description: "test".to_string(),
                peer_group: None,
                configured_local_address: None,
                configured_local_asn: None,
                configured_local_asn_mode: None,
                enabled: true,
                operator_disabled: false,
                hold_time: Some(hold),
                max_prefixes: None,
                max_prefix_restart_seconds: None,
                transport_config: transport,
                import_policy: None,
                export_policy: None,
                pending_inbound: None,
                is_dynamic: false,
                rfc8212_external: false,
                tcp_ao_protected: false,
                accepted_dynamic_range: None,
                next_dynamic_range: None,
                pending_refresh: false,
                pending_export_apply: false,
                tcp_ao_rotation: TcpAoRotationStatus::default(),
                advertise_graceful_shutdown: false,
            },
        ),
    );

    // Build a non-empty PolicyChain so import_changed flips true
    // (None → Some(...)). The chain content doesn't matter for
    // the test — only that it's distinct from the prior None.
    let chain = PolicyChain::new(vec![Policy {
        entries: Vec::new(),
        default_action: PolicyAction::Deny,
    }]);

    let result = mgr
        .update_runtime_policies(task_addr, Some(chain), None)
        .await;

    assert!(
        result.is_err(),
        "Established peer with import-changing intent must surface session-side \
         import-apply failure as Err — silently logging-and-continuing would let \
         the daemon believe the new policy is live while the session still has the \
         old one. Got: {result:?}"
    );
    let err_msg = result.unwrap_err();
    assert!(
        err_msg.contains("policy hot-apply") && err_msg.contains("import:"),
        "error message must explain the failure mode for the operator: {err_msg}"
    );

    let managed = mgr.peers.get(&key(task_addr)).expect("peer present");
    assert!(
        managed.pending_refresh,
        "pending_refresh must be set so the next update_runtime_policies call \
         retries the session-side update + Route Refresh as a unit."
    );
    assert!(
        managed.import_policy.is_none(),
        "managed.import_policy must remain at the prior value when the \
         session-side update failed — advancing it would mask the delta from \
         the next call's import_changed comparison and skip the retry. \
         Got: {:?}",
        managed.import_policy
    );

    assert_eq!(
        route_refresh_calls.load(Ordering::SeqCst),
        0,
        "soft_reset_in must NOT have run: firing Route Refresh against a session \
         that still holds the prior import policy would re-evaluate AdjRibIn \
         against the OLD policy — the silent-stale-routes regression this test pins."
    );
}

/// Non-Established variant of the import-apply failure regression.
/// The prior bail condition
/// (`is_established && import_apply_failed && needs_refresh`)
/// gated the failure surface on Established, which let an Idle /
/// Connect peer with a dropped `UpdateImportPolicy` command
/// silently return Ok. The caller (`apply_policy_change_owned`) then
/// advanced `current_config`, leaving no retry signal — if the
/// session task subsequently died before processing the queued
/// command, the peer would reach Established holding the prior
/// import policy with no record that the edit didn't land.
///
/// The fix dropped the `is_established` gate from `import_bail`
/// (Route Refresh stays gated by `soft_reset_in`'s own check —
/// the gates serve different purposes). This test pins that
/// behavior: an Idle peer with a session that drops the
/// `UpdateImportPolicy` reply must bail with Err, set
/// `pending_refresh = true`, leave `managed.import_policy` at
/// the prior value, and (because peer is Idle) NOT fire Route
/// Refresh.
#[expect(
    clippy::too_many_lines,
    reason = "the idle-peer failure regression keeps pending-refresh state and wire assertions together"
)]
#[tokio::test]
async fn import_apply_failure_on_idle_peer_bails_and_sets_pending_refresh() {
    use rustbgpd_policy::{Policy, PolicyAction};
    use rustbgpd_transport::PeerCommand;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU32, Ordering};

    let (tx, mut rx) = mpsc::channel::<PeerCommand>(8);
    let route_refresh_calls = Arc::new(AtomicU32::new(0));
    let route_refresh_calls_in_task = route_refresh_calls.clone();
    let task_addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    let task = tokio::spawn(async move {
        while let Some(cmd) = rx.recv().await {
            match cmd {
                PeerCommand::UpdateImportPolicy { reply, .. } => {
                    // Drop without replying — caller observes
                    // "session task dropped reply".
                    drop(reply);
                }
                PeerCommand::UpdateExportPolicy { reply, .. } => {
                    let _ = reply.send(Ok(()));
                }
                PeerCommand::QueryState { reply } => {
                    let _ = reply.send(PeerSessionState {
                        fsm_state: SessionState::Idle,
                        connection_accepted: false,
                        open_unanswered: false,
                        peer_ip: task_addr,
                        peer_asn: None,
                        prefix_count: 0,
                        rejected_routes_retained: 0,
                        policy_reject_counts: None,
                        pre_policy_route_counts: None,
                        max_prefix: MaxPrefixState::default(),
                        four_octet_as: None,
                        remote_router_id: None,
                        negotiated_session: None,
                        local_role: None,
                        remote_role: None,
                        role_negotiated: false,
                        peer_paths_limits: Vec::new(),
                        effective_add_path_send_limits: Vec::new(),
                        updates_received: 0,
                        updates_sent: 0,
                        notifications_received: 0,
                        notifications_sent: 0,
                        messages_received: 0,
                        messages_sent: 0,
                        otc_routes_blocked: 0,
                        import_policy_routes_permitted: 0,
                        import_policy_routes_denied: 0,
                        flap_count: 0,
                        uptime_secs: 0,
                        last_error: String::new(),
                        last_error_unix_ms: 0,
                        tcp_ao_info: None,
                        tcp_ao_protected: false,
                        slow_peer: false,
                        reconnect_in_secs: 0,
                        notification_idle_failures: 0,
                    });
                }
                PeerCommand::SendRouteRefresh { reply, .. } => {
                    route_refresh_calls_in_task.fetch_add(1, Ordering::SeqCst);
                    let _ = reply.send(Ok(rustbgpd_transport::RefreshAnswer::Requested));
                }
                PeerCommand::Shutdown => break,
                _ => {}
            }
        }
        Ok(())
    });
    let handle = PeerHandle::from_parts(tx, task);

    let (_cmd_tx, cmd_rx) = mpsc::channel(16);
    let (rib_tx, _rib_rx) = mpsc::channel::<RibUpdate>(64);
    let metrics = BgpMetrics::new();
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
    let peer_config = make_config(task_addr, 65002);
    let transport = mgr.build_transport_config(&peer_config);
    let hold = transport.peer.hold_time;
    mgr.peers.insert(
        key(task_addr),
        ManagedPeer::new(
            handle,
            1,
            ManagedPeerState {
                admin_down: None,
                policy_known_down: false,
                import_install_unknown: false,
                export_install_unknown: false,
                remote_asn: 65002,
                description: "test".to_string(),
                peer_group: None,
                configured_local_address: None,
                configured_local_asn: None,
                configured_local_asn_mode: None,
                enabled: true,
                operator_disabled: false,
                hold_time: Some(hold),
                max_prefixes: None,
                max_prefix_restart_seconds: None,
                transport_config: transport,
                import_policy: None,
                export_policy: None,
                pending_inbound: None,
                is_dynamic: false,
                rfc8212_external: false,
                tcp_ao_protected: false,
                accepted_dynamic_range: None,
                next_dynamic_range: None,
                pending_refresh: false,
                pending_export_apply: false,
                tcp_ao_rotation: TcpAoRotationStatus::default(),
                advertise_graceful_shutdown: false,
            },
        ),
    );

    let chain = PolicyChain::new(vec![Policy {
        entries: Vec::new(),
        default_action: PolicyAction::Deny,
    }]);

    let result = mgr
        .update_runtime_policies(task_addr, Some(chain), None)
        .await;

    assert!(
        result.is_err(),
        "Idle peer with import-changing intent and session-side apply failure must \
         surface as Err — silently returning Ok would let `apply_policy_change_owned` \
         advance current_config with no retry signal, so a subsequently dying \
         session task would leak the stale import policy when the peer establishes. \
         Got: {result:?}"
    );
    let err_msg = result.unwrap_err();
    assert!(
        err_msg.contains("policy hot-apply") && err_msg.contains("import:"),
        "error message must call out the import side specifically: {err_msg}"
    );

    let managed = mgr.peers.get(&key(task_addr)).expect("peer present");
    assert!(
        managed.pending_refresh,
        "pending_refresh must be set so the next update_runtime_policies call \
         retries the session-side import update."
    );
    assert!(
        managed.import_policy.is_none(),
        "managed.import_policy must remain at the prior value when the session-side \
         update failed — advancing it would mask the delta from the next call's \
         import_changed comparison and skip the retry. Got: {:?}",
        managed.import_policy
    );

    assert_eq!(
        route_refresh_calls.load(Ordering::SeqCst),
        0,
        "Route Refresh must NOT fire for an Idle peer regardless of the bail \
         outcome — that's `soft_reset_in`'s own Established gate, which is a \
         separate concern from the failure-surfacing decision."
    );
}

/// Symmetric counterpart for the export side: the prior code
/// swallowed export policy install failures, logging a
/// warning and returning Ok. That left the peer announcing
/// under the old export policy even though the daemon's
/// bookkeeping had no record that the edit didn't land.
/// Different blast radius from the import gap
/// (no Route Refresh involved), but the same silent-stale-policy
/// class — and crucially, no `is_established` gate: a session
/// that's mid-handshake can still drop policy commands, and once
/// it reaches Established the registration with the RIB
/// (`PeerUp` path) uses whatever export policy the session task
/// holds. Failure must propagate, the bookkeeping must not
/// advance, and `pending_export_apply` must be set so the next
/// call retries.
#[expect(
    clippy::too_many_lines,
    reason = "the export failure regression keeps bookkeeping and wire assertions together"
)]
#[tokio::test]
async fn export_apply_failure_bails_without_advancing_bookkeeping() {
    use rustbgpd_policy::{Policy, PolicyAction};
    use rustbgpd_transport::PeerCommand;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU32, Ordering};

    let (tx, mut rx) = mpsc::channel::<PeerCommand>(8);
    let rib_replace_calls = Arc::new(AtomicU32::new(0));
    let route_refresh_calls = Arc::new(AtomicU32::new(0));
    let route_refresh_calls_in_task = route_refresh_calls.clone();
    let task_addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    let task = tokio::spawn(async move {
        while let Some(cmd) = rx.recv().await {
            match cmd {
                PeerCommand::UpdateImportPolicy { reply, .. } => {
                    let _ = reply.send(Ok(()));
                }
                PeerCommand::UpdateExportPolicy { reply, .. } => {
                    // Drop without replying — caller observes
                    // "session task dropped reply".
                    drop(reply);
                }
                PeerCommand::QueryState { reply } => {
                    // Idle is enough: the export-side bail does
                    // not require Established. Using Idle here
                    // proves the export gap fires regardless of
                    // session state, which the prior code's
                    // warn-and-continue would have masked for
                    // every non-Established peer.
                    let _ = reply.send(PeerSessionState {
                        fsm_state: SessionState::Idle,
                        connection_accepted: false,
                        open_unanswered: false,
                        peer_ip: task_addr,
                        peer_asn: None,
                        prefix_count: 0,
                        rejected_routes_retained: 0,
                        policy_reject_counts: None,
                        pre_policy_route_counts: None,
                        max_prefix: MaxPrefixState::default(),
                        four_octet_as: None,
                        remote_router_id: None,
                        negotiated_session: None,
                        local_role: None,
                        remote_role: None,
                        role_negotiated: false,
                        peer_paths_limits: Vec::new(),
                        effective_add_path_send_limits: Vec::new(),
                        updates_received: 0,
                        updates_sent: 0,
                        notifications_received: 0,
                        notifications_sent: 0,
                        messages_received: 0,
                        messages_sent: 0,
                        otc_routes_blocked: 0,
                        import_policy_routes_permitted: 0,
                        import_policy_routes_denied: 0,
                        flap_count: 0,
                        uptime_secs: 0,
                        last_error: String::new(),
                        last_error_unix_ms: 0,
                        tcp_ao_info: None,
                        tcp_ao_protected: false,
                        slow_peer: false,
                        reconnect_in_secs: 0,
                        notification_idle_failures: 0,
                    });
                }
                PeerCommand::SendRouteRefresh { reply, .. } => {
                    route_refresh_calls_in_task.fetch_add(1, Ordering::SeqCst);
                    let _ = reply.send(Ok(rustbgpd_transport::RefreshAnswer::Requested));
                }
                PeerCommand::Shutdown => break,
                _ => {}
            }
        }
        Ok(())
    });
    let handle = PeerHandle::from_parts(tx, task);

    let (_cmd_tx, cmd_rx) = mpsc::channel(16);
    // Hold rib_rx but spawn a task to assert ReplacePeerExportPolicy
    // is never received: the bail must run *before* the RIB step.
    let (rib_tx, mut rib_rx) = mpsc::channel::<RibUpdate>(64);
    let rib_replace_calls_clone = rib_replace_calls.clone();
    let rib_drainer = tokio::spawn(async move {
        while let Some(update) = rib_rx.recv().await {
            if matches!(update, RibUpdate::ReplacePeerExportPolicy { .. }) {
                rib_replace_calls_clone.fetch_add(1, Ordering::SeqCst);
            }
        }
    });

    let metrics = BgpMetrics::new();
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
    let peer_config = make_config(task_addr, 65002);
    let transport = mgr.build_transport_config(&peer_config);
    let hold = transport.peer.hold_time;
    mgr.peers.insert(
        key(task_addr),
        ManagedPeer::new(
            handle,
            1,
            ManagedPeerState {
                admin_down: None,
                policy_known_down: false,
                import_install_unknown: false,
                export_install_unknown: false,
                remote_asn: 65002,
                description: "test".to_string(),
                peer_group: None,
                configured_local_address: None,
                configured_local_asn: None,
                configured_local_asn_mode: None,
                enabled: true,
                operator_disabled: false,
                hold_time: Some(hold),
                max_prefixes: None,
                max_prefix_restart_seconds: None,
                transport_config: transport,
                import_policy: None,
                export_policy: None,
                pending_inbound: None,
                is_dynamic: false,
                rfc8212_external: false,
                tcp_ao_protected: false,
                accepted_dynamic_range: None,
                next_dynamic_range: None,
                pending_refresh: false,
                pending_export_apply: false,
                tcp_ao_rotation: TcpAoRotationStatus::default(),
                advertise_graceful_shutdown: false,
            },
        ),
    );

    let chain = PolicyChain::new(vec![Policy {
        entries: Vec::new(),
        default_action: PolicyAction::Deny,
    }]);

    // Pass the chain on the export side; import stays None so
    // import_apply succeeds and only the export path drives the
    // bail. This isolates the export-side regression from the
    // import-side coverage already in place.
    let result = mgr
        .update_runtime_policies(task_addr, None, Some(chain))
        .await;

    assert!(
        result.is_err(),
        "Export-changing intent with session-side apply failure must propagate as \
         Err — silently logging-and-continuing would let the daemon believe the \
         new export policy is live while the session keeps announcing under the \
         prior one. Got: {result:?}"
    );
    let err_msg = result.unwrap_err();
    assert!(
        err_msg.contains("policy hot-apply") && err_msg.contains("export:"),
        "error message must call out the export side specifically so the operator \
         can diagnose: {err_msg}"
    );

    let managed = mgr.peers.get(&key(task_addr)).expect("peer present");
    assert!(
        managed.pending_export_apply,
        "pending_export_apply must be set so the next update_runtime_policies call \
         retries the session-side export update."
    );
    assert!(
        managed.export_policy.is_none(),
        "managed.export_policy must remain at the prior value when the session-side \
         update failed — advancing it would mask the delta from the next call's \
         export_changed comparison and skip the retry. Got: {:?}",
        managed.export_policy
    );

    assert_eq!(
        rib_replace_calls.load(Ordering::SeqCst),
        0,
        "RIB ReplacePeerExportPolicy must NOT fire when the session-side export \
         update failed: the RIB and session would otherwise diverge, with the RIB \
         computing routes against the new policy and the session re-applying the \
         old one on outbound."
    );
    assert_eq!(
        route_refresh_calls.load(Ordering::SeqCst),
        0,
        "Export-only failure must not trigger Route Refresh — that is import-side \
         machinery and has no business firing on an export edit."
    );

    // Drain rib_rx so the spawned task can exit cleanly when mgr drops.
    drop(mgr);
    let _ = rib_drainer.await;
}

/// Cross-side regression: import apply succeeds (advancing
/// `managed.import_policy`) but export apply fails on the same
/// call. The bail must carry forward the unfired Route Refresh
/// intent so a subsequent retry — even one that finds
/// `import_changed = false` because bookkeeping already advanced
/// — still fires `soft_reset_in`. Without this, an operator
/// applying a policy referenced by both import and export chains
/// would land the new import policy for *future* UPDATEs but
/// leave `AdjRibIn` routes accepted under the prior import
/// policy stuck, with no signal that the refresh ever needed
/// to run.
///
/// First call: fake session ACKs `UpdateImportPolicy`, drops
/// `UpdateExportPolicy` reply → bail with both `pending_refresh`
/// and `pending_export_apply` set.
///
/// Second call (same target policies): fake session ACKs both →
/// no bail, `had_pending_refresh = true` carries
/// `needs_refresh = true`, `soft_reset_in` fires.
///
/// Asserts: first call returns Err with both flags set; second
/// call returns Ok with `route_refresh_calls > 0`.
#[expect(
    clippy::too_many_lines,
    reason = "the retry regression keeps import, export failure, and refresh receipt together"
)]
#[tokio::test]
async fn import_succeeds_export_fails_then_retry_fires_refresh() {
    use rustbgpd_policy::{Policy, PolicyAction};
    use rustbgpd_transport::PeerCommand;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};

    let (tx, mut rx) = mpsc::channel::<PeerCommand>(8);
    let drop_export_replies = Arc::new(AtomicBool::new(true));
    let route_refresh_calls = Arc::new(AtomicU32::new(0));
    let drop_export_replies_in_task = drop_export_replies.clone();
    let route_refresh_calls_in_task = route_refresh_calls.clone();
    let task_addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    let task = tokio::spawn(async move {
        while let Some(cmd) = rx.recv().await {
            match cmd {
                PeerCommand::UpdateImportPolicy { reply, .. } => {
                    let _ = reply.send(Ok(()));
                }
                PeerCommand::UpdateExportPolicy { reply, .. } => {
                    if drop_export_replies_in_task.load(Ordering::SeqCst) {
                        drop(reply);
                    } else {
                        let _ = reply.send(Ok(()));
                    }
                }
                PeerCommand::QueryState { reply } => {
                    let _ = reply.send(PeerSessionState {
                        fsm_state: SessionState::Established,
                        connection_accepted: false,
                        open_unanswered: false,
                        peer_ip: task_addr,
                        peer_asn: None,
                        prefix_count: 0,
                        rejected_routes_retained: 0,
                        policy_reject_counts: None,
                        pre_policy_route_counts: None,
                        max_prefix: MaxPrefixState::default(),
                        four_octet_as: Some(true),
                        remote_router_id: Some(Ipv4Addr::new(10, 0, 0, 2)),
                        negotiated_session: None,
                        local_role: None,
                        remote_role: None,
                        role_negotiated: false,
                        peer_paths_limits: Vec::new(),
                        effective_add_path_send_limits: Vec::new(),
                        updates_received: 0,
                        updates_sent: 0,
                        notifications_received: 0,
                        notifications_sent: 0,
                        messages_received: 0,
                        messages_sent: 0,
                        otc_routes_blocked: 0,
                        import_policy_routes_permitted: 0,
                        import_policy_routes_denied: 0,
                        flap_count: 0,
                        uptime_secs: 1,
                        last_error: String::new(),
                        last_error_unix_ms: 0,
                        tcp_ao_info: None,
                        tcp_ao_protected: false,
                        slow_peer: false,
                        reconnect_in_secs: 0,
                        notification_idle_failures: 0,
                    });
                }
                PeerCommand::SendRouteRefresh { reply, .. } => {
                    route_refresh_calls_in_task.fetch_add(1, Ordering::SeqCst);
                    let _ = reply.send(Ok(rustbgpd_transport::RefreshAnswer::Requested));
                }
                PeerCommand::Shutdown => break,
                _ => {}
            }
        }
        Ok(())
    });
    let handle = PeerHandle::from_parts(tx, task);

    let (_cmd_tx, cmd_rx) = mpsc::channel(16);
    // Drain RIB so the second call's ReplacePeerExportPolicy doesn't
    // wedge waiting for a reply.
    let (rib_tx, mut rib_rx) = mpsc::channel::<RibUpdate>(64);
    let rib_drainer = tokio::spawn(async move {
        while let Some(update) = rib_rx.recv().await {
            if let RibUpdate::ReplacePeerExportPolicy { reply, .. } = update {
                let _ = reply.send(Ok(()));
            }
        }
    });

    let metrics = BgpMetrics::new();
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
    let peer_config = make_config(task_addr, 65002);
    let transport = mgr.build_transport_config(&peer_config);
    let hold = transport.peer.hold_time;
    mgr.peers.insert(
        key(task_addr),
        ManagedPeer::new(
            handle,
            1,
            ManagedPeerState {
                admin_down: None,
                policy_known_down: false,
                import_install_unknown: false,
                export_install_unknown: false,
                remote_asn: 65002,
                description: "test".to_string(),
                peer_group: None,
                configured_local_address: None,
                configured_local_asn: None,
                configured_local_asn_mode: None,
                enabled: true,
                operator_disabled: false,
                hold_time: Some(hold),
                max_prefixes: None,
                max_prefix_restart_seconds: None,
                transport_config: transport,
                import_policy: None,
                export_policy: None,
                pending_inbound: None,
                is_dynamic: false,
                rfc8212_external: false,
                tcp_ao_protected: false,
                accepted_dynamic_range: None,
                next_dynamic_range: None,
                pending_refresh: false,
                pending_export_apply: false,
                tcp_ao_rotation: TcpAoRotationStatus::default(),
                advertise_graceful_shutdown: false,
            },
        ),
    );

    let import_chain = PolicyChain::new(vec![Policy {
        entries: Vec::new(),
        default_action: PolicyAction::Deny,
    }]);
    let export_chain = PolicyChain::new(vec![Policy {
        entries: Vec::new(),
        default_action: PolicyAction::Deny,
    }]);

    // First call: import succeeds, export drops reply → bail.
    let result_1 = mgr
        .update_runtime_policies(
            task_addr,
            Some(import_chain.clone()),
            Some(export_chain.clone()),
        )
        .await;

    assert!(
        result_1.is_err(),
        "First call must fail: export apply dropped reply. Got: {result_1:?}"
    );

    let managed = mgr.peers.get(&key(task_addr)).expect("peer present");
    assert!(
        managed.import_policy.is_some(),
        "managed.import_policy must have advanced — import apply succeeded. Got: {:?}",
        managed.import_policy
    );
    assert!(
        managed.export_policy.is_none(),
        "managed.export_policy must NOT have advanced — export apply failed. Got: {:?}",
        managed.export_policy
    );
    assert!(
        managed.pending_refresh,
        "pending_refresh MUST be set even though import_bail did not trigger — \
         the refresh intent (import_changed) survives across an export-side bail. \
         Without this, the retry would see import_changed=false, no pending refresh, \
         and silently skip Route Refresh, leaving AdjRibIn stuck on prior policy."
    );
    assert!(
        managed.pending_export_apply,
        "pending_export_apply must be set so the next retry attempts export again."
    );
    assert_eq!(
        route_refresh_calls.load(Ordering::SeqCst),
        0,
        "First call must NOT have fired Route Refresh — it bailed before that step."
    );

    // Flip the fake to ACK export replies, then retry with the
    // SAME target policies. import_changed will be false on the
    // retry (bookkeeping already advanced), so the retry must
    // rely on had_pending_refresh to decide to fire refresh.
    drop_export_replies.store(false, Ordering::SeqCst);

    let result_2 = mgr
        .update_runtime_policies(task_addr, Some(import_chain), Some(export_chain))
        .await;

    assert!(
        result_2.is_ok(),
        "Second call (export now succeeds) must return Ok. Got: {result_2:?}"
    );

    let managed = mgr.peers.get(&key(task_addr)).expect("peer present");
    assert!(
        managed.export_policy.is_some(),
        "managed.export_policy must now be advanced after the successful retry."
    );
    assert!(
        !managed.pending_refresh,
        "pending_refresh must be cleared after the retry's soft_reset_in succeeded."
    );
    assert!(
        !managed.pending_export_apply,
        "pending_export_apply must be cleared after the retry's export apply succeeded."
    );

    assert!(
        route_refresh_calls.load(Ordering::SeqCst) >= 1,
        "Retry MUST have fired Route Refresh: this is the regression — without \
         carrying pending_refresh across the export bail on the first call, \
         needs_refresh would be false on retry and refresh would silently never \
         fire, leaving AdjRibIn stuck on prior import policy. \
         Got: {} refresh calls",
        route_refresh_calls.load(Ordering::SeqCst)
    );

    drop(mgr);
    let _ = rib_drainer.await;
}

/// Multi-agent quality audit caught a third partial-success
/// failure mode: session-side hot-apply succeeds (advancing
/// `managed.import_policy` AND `managed.export_policy`), the
/// peer is Established, then the RIB step fails — `rib_tx.send`
/// hits a closed channel, the reply oneshot is dropped, or the
/// RIB returns Err. The prior code returned Err via `?` without
/// re-arming `pending_refresh`, so a retry with the same target
/// would see `import_changed = false` (bookkeeping advanced)
/// and `had_pending_refresh = false`, compute `needs_refresh =
/// false`, and silently never fire `soft_reset_in`. `AdjRibIn`
/// routes accepted under the prior import policy would stay
/// stuck against a session that now had the new policy — same
/// silent-stale-routes class as the cross-side bail bug, just
/// at a different downstream step.
///
/// Fix: every RIB failure re-arms `pending_export_apply`, while
/// import-side intent independently re-arms `pending_refresh`. A
/// content-equal retry must therefore revisit the RIB, then refresh
/// Adj-RIB-In and clear both intents after success.
#[expect(
    clippy::too_many_lines,
    reason = "the RIB failure regression keeps transaction and retry state together"
)]
#[tokio::test]
async fn rib_failure_preserves_pending_refresh_for_retry() {
    use rustbgpd_policy::{Policy, PolicyAction};
    use rustbgpd_transport::PeerCommand;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU32, Ordering};

    let (tx, mut rx) = mpsc::channel::<PeerCommand>(8);
    let route_refresh_calls = Arc::new(AtomicU32::new(0));
    let route_refresh_calls_in_task = route_refresh_calls.clone();
    let task_addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    let task = tokio::spawn(async move {
        while let Some(cmd) = rx.recv().await {
            match cmd {
                PeerCommand::UpdateImportPolicy { reply, .. }
                | PeerCommand::UpdateExportPolicy { reply, .. } => {
                    let _ = reply.send(Ok(()));
                }
                PeerCommand::QueryState { reply } => {
                    let _ = reply.send(PeerSessionState {
                        fsm_state: SessionState::Established,
                        connection_accepted: false,
                        open_unanswered: false,
                        peer_ip: task_addr,
                        peer_asn: None,
                        prefix_count: 0,
                        rejected_routes_retained: 0,
                        policy_reject_counts: None,
                        pre_policy_route_counts: None,
                        max_prefix: MaxPrefixState::default(),
                        four_octet_as: Some(true),
                        remote_router_id: Some(Ipv4Addr::new(10, 0, 0, 2)),
                        negotiated_session: None,
                        local_role: None,
                        remote_role: None,
                        role_negotiated: false,
                        peer_paths_limits: Vec::new(),
                        effective_add_path_send_limits: Vec::new(),
                        updates_received: 0,
                        updates_sent: 0,
                        notifications_received: 0,
                        notifications_sent: 0,
                        messages_received: 0,
                        messages_sent: 0,
                        otc_routes_blocked: 0,
                        import_policy_routes_permitted: 0,
                        import_policy_routes_denied: 0,
                        flap_count: 0,
                        uptime_secs: 1,
                        last_error: String::new(),
                        last_error_unix_ms: 0,
                        tcp_ao_info: None,
                        tcp_ao_protected: false,
                        slow_peer: false,
                        reconnect_in_secs: 0,
                        notification_idle_failures: 0,
                    });
                }
                PeerCommand::SendRouteRefresh { reply, .. } => {
                    route_refresh_calls_in_task.fetch_add(1, Ordering::SeqCst);
                    let _ = reply.send(Ok(rustbgpd_transport::RefreshAnswer::Requested));
                }
                PeerCommand::Shutdown => break,
                _ => {}
            }
        }
        Ok(())
    });
    let handle = PeerHandle::from_parts(tx, task);

    let (_cmd_tx, cmd_rx) = mpsc::channel(16);
    // RIB drainer that rejects the first ReplacePeerExportPolicy and
    // accepts the content-equal retry.
    let (rib_tx, mut rib_rx) = mpsc::channel::<RibUpdate>(64);
    let rib_attempts = Arc::new(AtomicU32::new(0));
    let rib_attempts_in_task = Arc::clone(&rib_attempts);
    let rib_drainer = tokio::spawn(async move {
        while let Some(update) = rib_rx.recv().await {
            if let RibUpdate::ReplacePeerExportPolicy { reply, .. } = update {
                if rib_attempts_in_task.fetch_add(1, Ordering::SeqCst) == 0 {
                    let _ = reply.send(Err(rustbgpd_rib::RibCommandError::internal(
                        "simulated RIB failure",
                    )));
                } else {
                    let _ = reply.send(Ok(()));
                }
            }
        }
    });

    let metrics = BgpMetrics::new();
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
    let peer_config = make_config(task_addr, 65002);
    let transport = mgr.build_transport_config(&peer_config);
    let hold = transport.peer.hold_time;
    mgr.peers.insert(
        key(task_addr),
        ManagedPeer::new(
            handle,
            1,
            ManagedPeerState {
                admin_down: None,
                policy_known_down: false,
                import_install_unknown: false,
                export_install_unknown: false,
                remote_asn: 65002,
                description: "test".to_string(),
                peer_group: None,
                configured_local_address: None,
                configured_local_asn: None,
                configured_local_asn_mode: None,
                enabled: true,
                operator_disabled: false,
                hold_time: Some(hold),
                max_prefixes: None,
                max_prefix_restart_seconds: None,
                transport_config: transport,
                import_policy: None,
                export_policy: None,
                pending_inbound: None,
                is_dynamic: false,
                rfc8212_external: false,
                tcp_ao_protected: false,
                accepted_dynamic_range: None,
                next_dynamic_range: None,
                pending_refresh: false,
                pending_export_apply: false,
                tcp_ao_rotation: TcpAoRotationStatus::default(),
                advertise_graceful_shutdown: false,
            },
        ),
    );

    let chain = PolicyChain::new(vec![Policy {
        entries: Vec::new(),
        default_action: PolicyAction::Deny,
    }]);

    // Both sides changed; both session-side applies succeed
    // (advancing bookkeeping); RIB step fails; before fix this
    // would return Err with no `pending_refresh` set, leaving
    // the next retry to silently skip Route Refresh.
    let result = mgr
        .update_runtime_policies(task_addr, Some(chain.clone()), Some(chain.clone()))
        .await;

    assert!(
        result.is_err(),
        "RIB failure must propagate as Err. Got: {result:?}"
    );
    let err_msg = result.unwrap_err();
    assert!(
        err_msg.contains("simulated RIB failure")
            || err_msg.contains("failed to update export policy"),
        "error message must surface the RIB failure for the operator: {err_msg}"
    );

    let managed = mgr.peers.get(&key(task_addr)).expect("peer present");
    assert!(
        managed.pending_refresh,
        "pending_refresh MUST be set: bookkeeping already advanced (session-side \
         apply succeeded) so the next retry would see import_changed=false; \
         without pending_refresh the retry's needs_refresh would be false and \
         soft_reset_in would silently never fire, leaving AdjRibIn stuck on \
         the prior import policy."
    );
    assert!(
        managed.pending_export_apply,
        "pending_export_apply must re-arm on every RIB error so a content-equal retry reaches the RIB"
    );
    assert!(
        managed.import_policy.is_some(),
        "managed.import_policy correctly advanced — session ACKed the new policy."
    );
    assert!(
        managed.export_policy.is_some(),
        "managed.export_policy correctly advanced — session ACKed the new policy."
    );
    assert_eq!(
        route_refresh_calls.load(Ordering::SeqCst),
        0,
        "Route Refresh must NOT have run — the RIB-failure bail returned Err \
         before reaching the soft_reset_in step."
    );

    mgr.update_runtime_policies(task_addr, Some(chain.clone()), Some(chain))
        .await
        .expect("content-equal retry must revisit and successfully update the RIB");
    assert_eq!(
        rib_attempts.load(Ordering::SeqCst),
        2,
        "the retained export intent must drive exactly one retry"
    );
    assert_eq!(
        route_refresh_calls.load(Ordering::SeqCst),
        1,
        "the independently retained import intent must refresh after the RIB retry succeeds"
    );
    let managed = mgr.peers.get(&key(task_addr)).expect("peer present");
    assert!(!managed.pending_export_apply);
    assert!(!managed.pending_refresh);

    drop(mgr);
    let _ = rib_drainer.await;
}

#[derive(Clone, Copy, Debug)]
pub(super) enum RefreshAnswer {
    Accepted,
    /// The session does nothing for this long, then serves its queue.
    AfterStall(Duration),
    Dropped,
    Silent,
    FirstFamilyOnly,
    NotEstablished,
    Exited,
    WriterClosed,
    Unsupported,
    /// The session task ends with the request still queued.
    TaskEnds,
}

/// A session that misses its state queries while `miss` holds, and then gives
/// `answer` to a Route Refresh. `resets` counts administrative resets.
#[derive(Clone, Default)]
pub(super) struct ImportProbe {
    pub(super) miss: Arc<AtomicBool>,
    requests: Arc<AtomicUsize>,
    resets: Arc<AtomicUsize>,
}

/// Keep the channel alive even when one reply is lost. Wait for the receiver
/// to close to distinguish a real query timeout from a dropped reply.
pub(super) fn import_probe_handle(
    addr: IpAddr,
    answer: RefreshAnswer,
    probe: ImportProbe,
) -> PeerHandle {
    use rustbgpd_transport::PeerCommandError;

    let (tx, mut rx) = mpsc::channel(8);
    let task = tokio::spawn(async move {
        let mut installed = false;
        while let Some(cmd) = rx.recv().await {
            match cmd {
                PeerCommand::UpdateImportPolicy { reply, .. } => {
                    installed = true;
                    let _ = reply.send(Ok(()));
                }
                PeerCommand::UpdateExportPolicy { reply, .. } => {
                    let _ = reply.send(Ok(()));
                }
                PeerCommand::UpdateRuntimeConfig { reply, .. } => {
                    let _ = reply.send(Ok(false));
                }
                PeerCommand::QueryState { mut reply }
                    if installed && probe.miss.load(Ordering::Relaxed) =>
                {
                    match answer {
                        RefreshAnswer::AfterStall(stall) => {
                            tokio::time::sleep(stall).await;
                            probe.miss.store(false, Ordering::Relaxed);
                        }
                        RefreshAnswer::TaskEnds => {
                            tokio::time::sleep(PEER_QUERY_TIMEOUT * 2).await;
                            return Ok(());
                        }
                        _ => reply.closed().await,
                    }
                }
                PeerCommand::QueryState { reply } => {
                    let mut state = policy_test_peer_state(addr, SessionState::Established);
                    state.negotiated_session = Some(test_negotiated_session(true));
                    let _ = reply.send(state);
                }
                PeerCommand::SendRouteRefresh { mut reply, .. } => {
                    let index = probe.requests.fetch_add(1, Ordering::Relaxed);
                    let result = match answer {
                        RefreshAnswer::Accepted | RefreshAnswer::AfterStall(_) => {
                            Ok(rustbgpd_transport::RefreshAnswer::Requested)
                        }
                        RefreshAnswer::FirstFamilyOnly if index == 0 => {
                            tokio::time::sleep(Duration::from_millis(300)).await;
                            Ok(rustbgpd_transport::RefreshAnswer::Requested)
                        }
                        RefreshAnswer::Silent | RefreshAnswer::FirstFamilyOnly => {
                            reply.closed().await;
                            continue;
                        }
                        RefreshAnswer::Dropped | RefreshAnswer::TaskEnds => continue,
                        RefreshAnswer::NotEstablished => Err(PeerCommandError::NotEstablished),
                        RefreshAnswer::Exited => Err(PeerCommandError::SessionExited),
                        RefreshAnswer::WriterClosed => {
                            Err(PeerCommandError::SendFailed("closed".into()))
                        }
                        RefreshAnswer::Unsupported => {
                            Err(PeerCommandError::RouteRefreshUnsupported)
                        }
                    };
                    let _ = reply.send(result);
                }
                PeerCommand::AdministrativeReset { .. } => {
                    probe.resets.fetch_add(1, Ordering::Relaxed);
                }
                _ => {}
            }
        }
        Ok(())
    });
    PeerHandle::from_parts(tx, task)
}

/// Where a policy walk asks for the Route Refresh of a changed import.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum RefreshStep {
    /// Import only: right after the install.
    Inline,
    /// Import and export, one export pair per peer: after the peer's batch of
    /// one. The session answered every query up to it.
    AfterBatch,
    /// Import and export, one shared pair: after the cohort's transition.
    AfterCohort,
}

use RefreshStep::{AfterBatch, AfterCohort, Inline};
use rustbgpd_transport::ImportPolicyInstall::{self, Change, Restore};

struct ImportProbeWalk {
    mgr: PeerManager,
    probes: Vec<ImportProbe>,
    targets: Vec<rustbgpd_api::peer_types::ResolvedPeerPolicy>,
}

impl ImportProbeWalk {
    fn addr(index: usize) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, u8::try_from(index).unwrap() + 1))
    }

    /// One peer per answer, each moving to a deny chain. A peer that is
    /// `Accepted` answers its queries too; the others miss them from the
    /// step under test on.
    fn new(step: RefreshStep, answers: &[RefreshAnswer]) -> Self {
        let mut mgr = test_peer_manager();
        let mut probes = Vec::new();
        let mut targets = Vec::new();
        for (index, &answer) in answers.iter().enumerate() {
            let address = Self::addr(index);
            let probe = ImportProbe::default();
            let miss = step == Inline && !matches!(answer, RefreshAnswer::Accepted);
            probe.miss.store(miss, Ordering::Relaxed);
            let handle = import_probe_handle(address, answer, probe.clone());
            insert_test_managed_peer(&mut mgr, address, handle, false);
            probes.push(probe);
            targets.push(rustbgpd_api::peer_types::ResolvedPeerPolicy {
                address,
                interface: None,
                vrf: None,
                import_policy: Some(deny_policy_chain()),
                export_policy: match step {
                    Inline => None,
                    AfterBatch => Some(distinct_deny_policy_chain(index + 1)),
                    AfterCohort => Some(deny_policy_chain()),
                },
            });
        }
        let mut walk = Self {
            mgr,
            probes,
            targets,
        };
        if step != Inline {
            walk.miss_after_the_rib_step(answers);
        }
        walk
    }

    /// Answer every RIB command. A slow session starts to miss its queries
    /// with the RIB step that its deferred refresh follows.
    fn miss_after_the_rib_step(&mut self, answers: &[RefreshAnswer]) {
        let (rib_tx, mut rib_rx) = mpsc::channel::<RibUpdate>(64);
        self.mgr.rib_tx = rib_tx;
        let slow: BTreeMap<_, _> = answers
            .iter()
            .zip(&self.probes)
            .enumerate()
            .filter(|(_, (answer, _))| !matches!(answer, RefreshAnswer::Accepted))
            .map(|(index, (_, probe))| {
                (
                    PeerId::from_addr(Self::addr(index)),
                    Arc::clone(&probe.miss),
                )
            })
            .collect();
        let start_missing = move |replacements: &[rustbgpd_rib::PeerExportPolicyReplacement]| {
            for replacement in replacements {
                if let Some(miss) = slow.get(&replacement.peer) {
                    miss.store(true, Ordering::Relaxed);
                }
            }
        };
        tokio::spawn(async move {
            while let Some(update) = rib_rx.recv().await {
                match update {
                    RibUpdate::PrepareExportPolicyDestination { reply, .. } => {
                        let _ =
                            reply.send(Ok(rustbgpd_rib::update::DestinationPreparation::Staged));
                    }
                    RibUpdate::ReplacePeerExportPolicies {
                        replacements,
                        reply,
                        ..
                    } => {
                        start_missing(&replacements);
                        let _ = reply.send(Ok(rustbgpd_rib::ExportPolicyCohortOutcome::Committed));
                    }
                    RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
                        replacements,
                        reply,
                    } => {
                        start_missing(&replacements);
                        let _ = reply.send(Ok(Vec::new()));
                    }
                    RibUpdate::RestorePeerExportPoliciesAuthoritatively {
                        replacements,
                        reply,
                        ..
                    } => {
                        let _ = reply.send(Ok(replacements
                            .iter()
                            .map(|replacement| {
                                rustbgpd_rib::PeerExportPolicyRestoreReceipt::Restored {
                                    peer: replacement.peer,
                                    original_matched: false,
                                }
                            })
                            .collect()));
                    }
                    _ => {}
                }
            }
        });
    }

    async fn run(
        &mut self,
        install: ImportPolicyInstall,
    ) -> Result<Vec<PeerKey>, PolicySnapshotFailure> {
        let targets = self.targets.clone();
        if install == Restore {
            self.mgr
                .restore_resolved_policy_snapshot(targets, false, OperatorReadAdmission::Served)
                .await
                .map(|restored| restored.reset_sessions)
        } else {
            self.mgr
                .apply_resolved_policy_snapshot_classified(targets, false)
                .await
                .map(|_| Vec::new())
        }
    }

    fn requests(&self, index: usize) -> usize {
        self.probes[index].requests.load(Ordering::Relaxed)
    }

    /// Whether the peer holds its target import chain, and owes a refresh.
    fn import(&self, index: usize) -> (bool, bool) {
        let managed = &self.mgr.peers[&key(Self::addr(index))];
        (managed.import_policy.is_some(), managed.pending_refresh)
    }
}

const WALKS: [(RefreshStep, ImportPolicyInstall); 6] = [
    (Inline, Change),
    (Inline, Restore),
    (AfterBatch, Change),
    (AfterBatch, Restore),
    (AfterCohort, Change),
    (AfterCohort, Restore),
];

/// After a missed state read the refresh answer decides. An ended session
/// keeps its intent under the new chain; an answer a live session never gave
/// is a failure, after the retry from the shared allowance.
#[tokio::test(start_paused = true)]
async fn missed_state_read_does_not_mask_a_lost_refresh_reply() {
    for (answer, ending, requests) in [
        (RefreshAnswer::Dropped, false, 2),
        (RefreshAnswer::Silent, false, 2),
        (RefreshAnswer::Unsupported, false, 1),
        (RefreshAnswer::NotEstablished, true, 1),
        (RefreshAnswer::Exited, true, 1),
        (RefreshAnswer::WriterClosed, true, 1),
        (RefreshAnswer::TaskEnds, true, 0),
    ] {
        let mut walk = ImportProbeWalk::new(Inline, &[answer]);
        let start = tokio::time::Instant::now();
        let result = walk
            .mgr
            .update_runtime_policies(ImportProbeWalk::addr(0), Some(deny_policy_chain()), None)
            .await;
        assert_eq!(result.is_ok(), ending, "{answer:?}: {result:?}");
        assert_eq!(
            walk.import(0),
            (true, true),
            "{answer:?}: the acknowledged chain advances and its refresh stays owed"
        );
        assert_eq!(walk.requests(0), requests, "{answer:?}");
        if matches!(answer, RefreshAnswer::Silent) {
            assert_eq!(
                start.elapsed(),
                PEER_QUERY_TIMEOUT + PEER_LIFECYCLE_COMMAND_TIMEOUT + CLEAN_STATE_QUERY_WINDOW
            );
        }
    }
}

/// The same outcomes in a walk, where the refresh is inline or deferred past
/// the RIB step. Only an ended session is a success with the refresh owed.
#[tokio::test(start_paused = true)]
async fn missed_state_read_outcomes_match_on_the_inline_and_deferred_refresh() {
    for (step, install) in WALKS {
        for (answer, ending) in [
            (RefreshAnswer::Dropped, false),
            (RefreshAnswer::Silent, false),
            (RefreshAnswer::NotEstablished, true),
            (RefreshAnswer::Exited, true),
            (RefreshAnswer::WriterClosed, true),
            (RefreshAnswer::TaskEnds, true),
        ] {
            let mut walk = ImportProbeWalk::new(step, &[RefreshAnswer::Accepted, answer]);
            let result = walk.run(install).await;
            assert_eq!(
                result.is_ok(),
                ending,
                "{step:?} {install:?} {answer:?}: {result:?}"
            );
            // A failed change is rolled back; a restore leaves its chain.
            assert_eq!(
                walk.import(1),
                (ending || install == Restore, true),
                "{step:?} {install:?} {answer:?}"
            );
        }
    }
}

/// A session that answered Established and then refuses the refresh as down
/// is a failure: only a missed read makes that answer the first evidence.
#[tokio::test(start_paused = true)]
async fn answered_state_read_keeps_a_down_refresh_answer_fatal() {
    for (step, install) in WALKS {
        let mut walk = ImportProbeWalk::new(
            step,
            &[RefreshAnswer::Accepted, RefreshAnswer::NotEstablished],
        );
        walk.probes[1].miss.store(false, Ordering::Relaxed);
        if step != Inline {
            walk.miss_after_the_rib_step(&[]);
        }
        let failure = walk.run(install).await.unwrap_err();
        assert!(
            failure.message.contains("session not Established"),
            "{step:?} {install:?}: {failure:?}"
        );
    }
}

/// An RFC 8212 import presence change is complete only once its refresh is
/// accepted, so a session that ended instead fails it.
#[tokio::test(start_paused = true)]
async fn missed_state_read_keeps_an_rfc8212_presence_change_fatal() {
    for answer in [
        RefreshAnswer::NotEstablished,
        RefreshAnswer::Exited,
        RefreshAnswer::WriterClosed,
        RefreshAnswer::TaskEnds,
    ] {
        let mut walk = ImportProbeWalk::new(Inline, &[answer]);
        let addr = ImportProbeWalk::addr(0);
        walk.mgr.peers.get_mut(&key(addr)).unwrap().rfc8212_external = true;
        let result = walk
            .mgr
            .update_runtime_policies(
                addr,
                Some(crate::config::reserved_rfc8212_deny_chain(
                    crate::config::RFC8212_MISSING_IMPORT_POLICY,
                )),
                None,
            )
            .await;
        assert!(result.is_err(), "{answer:?}: {result:?}");
        assert_eq!(walk.import(0), (true, true), "{answer:?}");
    }
}

/// A restored peer that cannot be asked for its routes is reset, whether or
/// not its state was read first.
#[tokio::test(start_paused = true)]
async fn missed_state_read_resets_a_restored_peer_without_route_refresh() {
    for step in [Inline, AfterBatch, AfterCohort] {
        let mut walk =
            ImportProbeWalk::new(step, &[RefreshAnswer::Unsupported, RefreshAnswer::Accepted]);
        let reset = walk.run(Restore).await.unwrap();
        assert_eq!(reset, [key(ImportProbeWalk::addr(0))], "{step:?}");
        walk.probes[0].miss.store(false, Ordering::Relaxed);
        session_drained(&walk.mgr, ImportProbeWalk::addr(0)).await;
        assert_eq!(walk.probes[0].resets.load(Ordering::Relaxed), 1, "{step:?}");
        assert_eq!(walk.import(0), (true, false), "{step:?}");
        assert_eq!(walk.import(1), (true, false), "{step:?}");
    }
}

/// A restore cannot be unwound, so a peer that never answers its refresh
/// fails it, but the peers after it get their chains back first.
#[tokio::test(start_paused = true)]
async fn restore_reaches_the_peers_after_one_that_never_answers() {
    for step in [Inline, AfterBatch, AfterCohort] {
        let mut walk = ImportProbeWalk::new(
            step,
            &[
                RefreshAnswer::Accepted,
                RefreshAnswer::Silent,
                RefreshAnswer::Accepted,
            ],
        );
        let failure = walk.run(Restore).await.unwrap_err();
        assert_eq!(
            failure.kind,
            PolicySnapshotFailureKind::CompensationAmbiguous,
            "{step:?}"
        );
        assert_eq!(
            failure.code,
            RuntimeConfigPolicyFailureCode::RouteRefreshRejected
        );
        assert!(failure.message.contains("192.0.2.2"), "{}", failure.message);
        assert_eq!(walk.import(0), (true, false), "{step:?}");
        assert_eq!(walk.import(1), (true, true), "{step:?}");
        assert_eq!(walk.import(2), (true, false), "{step:?}");
        assert_eq!(walk.requests(2), 1, "{step:?}");
    }
}

/// A strict restore also checks for work its walk left behind. The refresh a
/// restored peer still owes is reported as the refresh that failed.
#[tokio::test(start_paused = true)]
async fn strict_restore_names_the_refresh_that_was_never_answered() {
    for step in [Inline, AfterBatch, AfterCohort] {
        let mut walk =
            ImportProbeWalk::new(step, &[RefreshAnswer::Silent, RefreshAnswer::Accepted]);
        // The session answers every state query as Established.
        walk.probes[0].miss.store(false, Ordering::Relaxed);
        if step != Inline {
            walk.miss_after_the_rib_step(&[]);
        }
        let failure = walk
            .mgr
            .restore_resolved_policy_snapshot(
                walk.targets.clone(),
                true,
                OperatorReadAdmission::Served,
            )
            .await
            .map(|_| ())
            .unwrap_err();
        assert_eq!(
            (failure.kind, failure.code),
            (
                PolicySnapshotFailureKind::CompensationAmbiguous,
                RuntimeConfigPolicyFailureCode::RouteRefreshRejected,
            ),
            "{step:?}: {}",
            failure.message
        );
        assert_eq!(
            failure
                .message
                .matches("route refresh to 192.0.2.1:")
                .count(),
            1,
            "{step:?}: {}",
            failure.message
        );
        assert!(
            !failure.message.contains("192.0.2.2"),
            "{step:?}: {}",
            failure.message
        );
        assert_eq!(walk.import(0), (true, true), "{step:?}");
        assert_eq!(walk.import(1), (true, false), "{step:?}");
        assert_eq!(walk.requests(1), 1, "{step:?}");
    }
}

/// A session task that ends with the request queued is an ended session, even
/// when an earlier peer left nothing of the allowance to ask it again.
#[tokio::test(start_paused = true)]
async fn an_ended_task_is_not_a_lost_reply_once_the_allowance_is_spent() {
    for step in [Inline, AfterBatch, AfterCohort] {
        let mut walk =
            ImportProbeWalk::new(step, &[RefreshAnswer::Silent, RefreshAnswer::TaskEnds]);
        let failure = walk.run(Restore).await.unwrap_err();
        assert!(failure.message.contains("192.0.2.1"), "{}", failure.message);
        assert!(
            !failure.message.contains("192.0.2.2"),
            "{step:?}: {}",
            failure.message
        );
        assert_eq!(walk.import(1), (true, true), "{step:?}");
    }
}

/// A live session that is slow after its install still gets its refresh
/// requested, on the shared retry allowance a strict state check has.
#[tokio::test(start_paused = true)]
async fn a_stalled_session_is_refreshed_within_the_shared_allowance() {
    for stall in [300, 700, 1200, 1800].map(Duration::from_millis) {
        let answers = [
            RefreshAnswer::Accepted,
            RefreshAnswer::AfterStall(stall),
            RefreshAnswer::Accepted,
        ];
        for (step, install) in WALKS {
            let mut walk = ImportProbeWalk::new(step, &answers);
            let start = tokio::time::Instant::now();
            let result = walk.run(install).await;
            assert!(result.is_ok(), "{stall:?} {step:?} {install:?}: {result:?}");
            assert_eq!(start.elapsed(), stall, "{step:?} {install:?}");
            assert!(walk.requests(1) > 0, "{stall:?} {step:?} {install:?}");
            for index in 0..answers.len() {
                assert_eq!(walk.import(index), (true, false), "{stall:?} {step:?}");
            }
        }
        for install in [Change, Restore] {
            let mut walk = ImportProbeWalk::new(Inline, &answers);
            let mut config = make_config(ImportProbeWalk::addr(1), 65002);
            config.import_policy = Some(deny_policy_chain());
            walk.mgr
                .hot_update_peer_in_place(
                    config,
                    install,
                    false,
                    &mut CleanStateQueryWindow::default(),
                    OperatorReadAdmission::Served,
                )
                .await
                .unwrap_or_else(|error| panic!("{stall:?} {install:?}: {error}"));
            assert!(walk.requests(1) > 0, "{stall:?} {install:?}");
            assert_eq!(walk.import(1), (true, false), "{stall:?} {install:?}");
        }
    }
}

/// The allowance belongs to the operation, not to each slow peer.
#[tokio::test(start_paused = true)]
async fn slow_sessions_share_one_refresh_retry_allowance() {
    const PEERS: u32 = 4;
    let attempt = PEER_QUERY_TIMEOUT + PEER_LIFECYCLE_COMMAND_TIMEOUT;
    let bound = attempt * PEERS + CLEAN_STATE_QUERY_WINDOW;
    let answers = [RefreshAnswer::Silent; PEERS as usize];

    for step in [Inline, AfterBatch, AfterCohort] {
        let mut walk = ImportProbeWalk::new(step, &answers);
        let start = tokio::time::Instant::now();
        walk.run(Restore).await.unwrap_err();
        assert_eq!(start.elapsed(), bound, "{step:?}");
        assert!((0..answers.len()).all(|index| walk.import(index) == (true, true)));
    }

    // The honor fan-out visits every eBGP peer and goes on past a failure.
    let mut walk = ImportProbeWalk::new(Inline, &answers);
    let mut config = make_dynamic_manager_config();
    config.neighbors = (0..answers.len())
        .map(|index| config_neighbor(ImportProbeWalk::addr(index), 65002))
        .collect();
    walk.mgr.replace_current_config(config);
    let start = tokio::time::Instant::now();
    walk.mgr
        .set_honor_graceful_shutdown(true, None)
        .await
        .unwrap_err();
    assert_eq!(start.elapsed(), bound);
}

/// The wait for a slow session's refresh answer is not a readiness outage.
#[tokio::test(start_paused = true)]
async fn readiness_is_answered_while_a_stalled_session_is_refreshed() {
    const READINESS_DEADLINE: Duration = Duration::from_millis(200);

    for (step, install) in WALKS {
        for stall in [580, 1800].map(Duration::from_millis) {
            let mut walk = ImportProbeWalk::new(
                step,
                &[RefreshAnswer::AfterStall(stall), RefreshAnswer::Accepted],
            );
            let (readiness_tx, readiness_rx) = mpsc::channel(8);
            walk.mgr = walk.mgr.with_readiness_queries(readiness_rx);
            let start = tokio::time::Instant::now();
            let pings = tokio::spawn(async move {
                let mut answered = 0;
                while start.elapsed() < stall {
                    let (reply, answer) = oneshot::channel();
                    readiness_tx
                        .send(PeerManagerReadinessQuery::Ping { reply })
                        .await
                        .unwrap();
                    tokio::time::timeout(READINESS_DEADLINE, answer)
                        .await
                        .expect("a ping during the stall missed its deadline")
                        .unwrap();
                    answered += 1;
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                answered
            });
            walk.run(install).await.unwrap();
            assert_eq!(start.elapsed(), stall, "{step:?} {install:?}");
            assert!(pings.await.unwrap() >= 11, "{step:?} {install:?}");
        }
    }
}

#[tokio::test(start_paused = true)]
async fn missed_probe_shares_one_refresh_deadline_across_families() {
    let mut walk = ImportProbeWalk::new(Inline, &[RefreshAnswer::FirstFamilyOnly]);
    let addr = ImportProbeWalk::addr(0);
    walk.mgr
        .peers
        .get_mut(&key(addr))
        .unwrap()
        .transport_config
        .peer
        .families
        .push((Afi::Ipv6, Safi::Unicast));
    let start = tokio::time::Instant::now();
    walk.mgr
        .update_runtime_policies(addr, Some(deny_policy_chain()), None)
        .await
        .unwrap_err();
    // Both families once, then the retry, which starts with the first again.
    assert_eq!(walk.requests(0), 3);
    assert_eq!(walk.import(0), (true, true));
    assert_eq!(
        start.elapsed(),
        PEER_QUERY_TIMEOUT + PEER_LIFECYCLE_COMMAND_TIMEOUT + CLEAN_STATE_QUERY_WINDOW
    );
}

#[tokio::test(start_paused = true)]
async fn missed_import_probes_cost_one_refresh_per_changed_peer() {
    for count in [8_u8, 32] {
        for slow in [1, count] {
            // The stall ends with the missed query, so one request is enough.
            let answers: Vec<_> = (0..count)
                .map(|index| {
                    if index < slow {
                        RefreshAnswer::AfterStall(PEER_QUERY_TIMEOUT)
                    } else {
                        RefreshAnswer::Accepted
                    }
                })
                .collect();
            let mut walk = ImportProbeWalk::new(Inline, &answers);
            let start = tokio::time::Instant::now();
            walk.run(Change).await.unwrap();
            for index in 0..answers.len() {
                assert_eq!(walk.requests(index), 1);
            }
            assert_eq!(start.elapsed(), PEER_QUERY_TIMEOUT * u32::from(slow));
        }
    }
}

/// A single scoped peer selects the exact managed handle and preserves refusals.
#[tokio::test]
async fn replay_outbound_uses_exact_managed_handle_and_classifies_refusals() {
    use rustbgpd_api::peer_types::OutboundRefreshError;
    use rustbgpd_transport::PeerCommandError;

    let (_tx, rx) = mpsc::channel(16);
    let (rib_tx, mut rib_rx) = mpsc::channel(4);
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
    let address = "fe80::2".parse().unwrap();
    let peer = scoped_key(address, "eth1");
    assert!(matches!(
        replay_outbound_result(&mut mgr, peer.clone()).await,
        Err(OutboundRefreshError::PeerNotFound(ref target)) if target == &peer
    ));
    let (commands, mut command_rx) = mpsc::channel(4);
    let task = tokio::spawn(async move {
        for response in [
            Ok(()),
            Err(PeerCommandError::NotEstablished),
            Err(PeerCommandError::ReplayUnavailable(
                "outbound replay already running".into(),
            )),
            Err(PeerCommandError::CommandFailed("writer unavailable".into())),
        ] {
            let Some(PeerCommand::ReplayOutbound { reply, .. }) = command_rx.recv().await else {
                panic!("expected outbound replay on scoped handle");
            };
            let _ = reply.send(response);
        }
        Ok(())
    });
    insert_test_managed_peer_for_key(
        &mut mgr,
        &peer,
        65002,
        PeerHandle::from_parts(commands, task),
        false,
    );
    replay_outbound_result(&mut mgr, peer.clone())
        .await
        .unwrap();
    assert!(matches!(
        replay_outbound_result(&mut mgr, peer.clone()).await,
        Err(OutboundRefreshError::PeerUnavailable(ref target)) if target == &peer
    ));
    assert!(matches!(
        replay_outbound_result(&mut mgr, peer.clone()).await,
        Err(OutboundRefreshError::Unavailable(message))
            if message == "outbound replay already running"
    ));
    assert!(matches!(
        replay_outbound_result(&mut mgr, peer).await,
        Err(OutboundRefreshError::Internal(message)) if message.contains("writer unavailable")
    ));
    assert!(
        rib_rx.try_recv().is_err(),
        "replay dispatch belongs to the exact session"
    );
}

#[tokio::test(start_paused = true)]
async fn replay_outbound_scheduling_reply_is_bounded() {
    let (_tx, rx) = mpsc::channel(16);
    let (rib_tx, _rib_rx) = mpsc::channel(4);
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
    let address = "192.0.2.1".parse().unwrap();
    insert_test_managed_peer(&mut mgr, address, stalled_policy_query_handle(), false);
    let error = replay_outbound_result(&mut mgr, key(address))
        .await
        .unwrap_err();
    let rustbgpd_api::peer_types::OutboundRefreshError::Unavailable(message) = error else {
        panic!("a timeout asks for a repeat: {error:?}");
    };
    assert!(message.contains("timed out after 5s"), "{message}");
    assert!(
        message.ends_with(
            "; the collector's view of this neighbor may be empty until a replay succeeds \
             or a new session starts; repeat the replay"
        ),
        "{message}"
    );
}

/// Dropping the API acknowledgement before scheduling must reach the exact
/// session's in-flight reply, rather than waiting for the five-second timeout.
#[tokio::test(start_paused = true)]
async fn replay_outbound_api_cancellation_closes_session_reply_before_deadline() {
    let (commands, mut session_rx) = mpsc::channel(4);
    let (forwarded_tx, forwarded_rx) = oneshot::channel();
    let (canceled_tx, canceled_rx) = oneshot::channel();
    let session_task = tokio::spawn(async move {
        let Some(PeerCommand::ReplayOutbound { mut reply }) = session_rx.recv().await else {
            panic!("expected the replay scheduling request");
        };
        forwarded_tx.send(()).unwrap();
        reply.closed().await;
        canceled_tx.send(()).unwrap();
        Ok(())
    });
    let (command_tx, command_rx) = mpsc::channel(4);
    let (rib_tx, _rib_rx) = mpsc::channel(4);
    let mut manager = PeerManager::new(
        command_rx,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        BgpMetrics::new(),
        rib_tx,
        None,
    );
    let address = "192.0.2.1".parse().unwrap();
    insert_test_managed_peer(
        &mut manager,
        address,
        PeerHandle::from_parts(commands, session_task),
        false,
    );
    let manager_task = tokio::spawn(manager.run());
    let (reply, response) = oneshot::channel();
    command_tx
        .send(PeerManagerCommand::ReplayOutbound {
            peer: key(address),
            reply,
        })
        .await
        .unwrap();
    forwarded_rx.await.unwrap();
    drop(response);
    tokio::time::timeout(Duration::from_secs(1), canceled_rx)
        .await
        .expect("API cancellation must propagate before the scheduling deadline")
        .unwrap();

    let (reply, pong) = oneshot::channel();
    command_tx
        .send(PeerManagerCommand::Ping { reply })
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(1), pong)
        .await
        .expect("canceled replay must release the manager actor")
        .unwrap();
    drop(command_tx);
    manager_task.await.unwrap();
}

#[tokio::test]
async fn replay_outbound_rejects_duplicate_addresses_before_session_dispatch() {
    use rustbgpd_api::peer_types::OutboundRefreshError;
    let (_tx, rx) = mpsc::channel(16);
    let (rib_tx, mut rib_rx) = mpsc::channel(4);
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
    let address = "fe80::2".parse().unwrap();
    let (commands, mut command_rx) = mpsc::channel(4);
    for interface in ["eth0", "eth1"] {
        let task = tokio::spawn(async { Ok(()) });
        insert_test_managed_peer_for_key(
            &mut mgr,
            &scoped_key(address, interface),
            65002,
            PeerHandle::from_parts(commands.clone(), task),
            false,
        );
    }
    let error = replay_outbound_result(&mut mgr, scoped_key(address, "eth1"))
        .await
        .unwrap_err();
    assert!(
        matches!(error, OutboundRefreshError::ReplayUnsupported(message) if message.contains("unique peer IP address"))
    );
    assert!(matches!(
        command_rx.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    ));
    assert!(rib_rx.try_recv().is_err());
}
