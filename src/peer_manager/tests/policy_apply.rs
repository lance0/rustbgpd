use super::*;
use rustbgpd_rib::PeerId;

mod retry_owner;

/// A policy-acking peer whose first `first_queries` state queries answer
/// `first_state` and every later one `subsequent_state`. `None` drops the
/// reply and produces a typed session-gone outcome.
fn sequenced_policy_state_handle(
    peer_addr: IpAddr,
    first_queries: u32,
    first_state: Option<SessionState>,
    subsequent_state: Option<SessionState>,
    old_refresh: Option<mpsc::UnboundedSender<(Afi, Safi)>>,
) -> PeerHandle {
    use rustbgpd_transport::PeerCommand;
    let (session_tx, mut session_rx) = mpsc::channel::<PeerCommand>(8);
    let state_queries = Arc::new(AtomicU32::new(0));
    let state_queries_in_task = Arc::clone(&state_queries);
    let task = tokio::spawn(async move {
        let mut restoring = false;
        while let Some(cmd) = session_rx.recv().await {
            match cmd {
                PeerCommand::QueryState { reply } => {
                    let first =
                        state_queries_in_task.fetch_add(1, Ordering::SeqCst) < first_queries;
                    let Some(state) = (if first { first_state } else { subsequent_state }) else {
                        drop(reply);
                        continue;
                    };
                    let _ = reply.send(PeerSessionState {
                        fsm_state: state,
                        connection_accepted: false,
                        open_unanswered: false,
                        peer_ip: peer_addr,
                        peer_asn: None,
                        prefix_count: 0,
                        rejected_routes_retained: 0,
                        policy_reject_counts: None,
                        pre_policy_route_counts: None,
                        max_prefix: MaxPrefixState::default(),
                        negotiated_hold_time: None,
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
                        flap_count: 1,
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
                PeerCommand::UpdateImportPolicy { install, reply, .. } => {
                    restoring = install == rustbgpd_transport::ImportPolicyInstall::Restore;
                    let _ = reply.send(Ok(()));
                }
                PeerCommand::SendRouteRefresh {
                    afi, safi, reply, ..
                } => {
                    if reply.send(Ok(())).is_ok()
                        && restoring
                        && let Some(acks) = &old_refresh
                    {
                        acks.send((afi, safi)).unwrap();
                    }
                }
                PeerCommand::UpdateExportPolicy { reply, .. } => {
                    let _ = reply.send(Ok(()));
                }
                PeerCommand::Shutdown | PeerCommand::Stop { .. } | PeerCommand::CollisionDump => {
                    break;
                }
                _ => {}
            }
        }
        Ok(())
    });
    PeerHandle::from_parts(session_tx, task)
}

/// A peer handle that accepts import-policy hot-apply but fails the first export
/// hot-apply, then accepts later export updates. This forces the transaction
/// primitive's partial-mutation path: the peer's import bookkeeping can advance
/// before export fails, and rollback must restore the same peer too.
fn export_fails_once_policy_handle(peer_addr: IpAddr, state: SessionState) -> PeerHandle {
    use rustbgpd_transport::{PeerCommand, PeerCommandError};
    let (session_tx, mut session_rx) = mpsc::channel::<PeerCommand>(8);
    let export_failed = Arc::new(AtomicBool::new(false));
    let task = tokio::spawn(async move {
        while let Some(cmd) = session_rx.recv().await {
            match cmd {
                PeerCommand::QueryState { reply } => {
                    let _ = reply.send(PeerSessionState {
                        fsm_state: state,
                        connection_accepted: false,
                        open_unanswered: false,
                        peer_ip: peer_addr,
                        peer_asn: None,
                        prefix_count: 0,
                        rejected_routes_retained: 0,
                        policy_reject_counts: None,
                        pre_policy_route_counts: None,
                        max_prefix: MaxPrefixState::default(),
                        negotiated_hold_time: None,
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
                PeerCommand::UpdateImportPolicy { reply, .. }
                | PeerCommand::SendRouteRefresh { reply, .. } => {
                    let _ = reply.send(Ok(()));
                }
                PeerCommand::UpdateExportPolicy { reply, .. } => {
                    if export_failed.swap(true, Ordering::SeqCst) {
                        let _ = reply.send(Ok(()));
                    } else {
                        let _ = reply.send(Err(PeerCommandError::CommandFailed(
                            "export apply failed once".to_string(),
                        )));
                    }
                }
                PeerCommand::Shutdown | PeerCommand::Stop { .. } | PeerCommand::CollisionDump => {
                    break;
                }
                _ => {}
            }
        }
        Ok(())
    });
    PeerHandle::from_parts(session_tx, task)
}

#[tokio::test]
async fn owned_policy_cohort_failure_reports_fully_compensated() {
    use rustbgpd_api::peer_types::{
        ConfigEvent, NamedPolicyDefinition, OwnedCatalogMutationOutcome, PolicyStatementDefinition,
    };

    let (_cmd_tx, cmd_rx) = mpsc::channel(16);
    let first = PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)));
    let failing = PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 3)));
    let (rib_tx, mut rib_rx) = mpsc::channel::<RibUpdate>(16);
    let rib_driver = tokio::spawn(async move {
        let RibUpdate::PrepareExportPolicyDestination { reply, .. } =
            recv_after_clean_restore(&mut rib_rx)
                .await
                .expect("cohort destination preflight")
        else {
            panic!("expected destination preflight");
        };
        reply.send(Err("test: prestage skipped".into())).unwrap();
        // Exact compensation is now one rollback-only batch. Keeping this
        // expectation aggregate proves the cohort failure cannot regress to
        // independently cancellable per-peer restore futures.
        let RibUpdate::RestorePeerExportPoliciesAuthoritatively {
            replacements,
            reply,
        } = recv_after_clean_restore(&mut rib_rx)
            .await
            .expect("cohort rollback RIB restore")
        else {
            panic!("expected exact rollback RIB batch");
        };
        assert_eq!(replacements.len(), 1);
        assert_eq!(replacements[0].peer, first);
        reply
            .send(Ok(vec![
                rustbgpd_rib::PeerExportPolicyRestoreReceipt::Restored {
                    original_matched: false,
                    peer: first,
                },
            ]))
            .unwrap();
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
    insert_test_managed_peer(
        &mut mgr,
        first.addr(),
        acking_policy_handle(first.addr(), SessionState::Established),
        false,
    );
    insert_test_managed_peer(
        &mut mgr,
        failing.addr(),
        export_fails_once_policy_handle(failing.addr(), SessionState::Established),
        false,
    );
    mgr.current_config.neighbors = [first, failing]
        .into_iter()
        .map(|address| {
            let mut neighbor = config_neighbor(address.addr(), 65002);
            neighbor.export_policy_chain = vec!["edge-export".into()];
            neighbor
        })
        .collect();

    let outcome = mgr
        .apply_policy_change_owned(
            ConfigEvent::SetPolicy {
                name: "edge-export".into(),
                definition: NamedPolicyDefinition {
                    default_action: "deny".into(),
                    statements: Vec::<PolicyStatementDefinition>::new(),
                },
                ack: None,
            },
            Some(keys([first.addr(), failing.addr()])),
        )
        .await;
    assert!(
        matches!(outcome, OwnedCatalogMutationOutcome::FullyCompensated(_)),
        "the failing member and acknowledged prefix must restore exactly: {outcome:?}"
    );
    assert!(!mgr.peers[&key(first.addr())].pending_export_apply);
    assert!(!mgr.peers[&key(failing.addr())].pending_export_apply);
    assert!(
        !mgr.current_config
            .policy
            .definitions
            .contains_key("edge-export")
    );
    rib_driver.await.unwrap();
}

/// A peer handle that acks policy hot-applies but rejects Route Refresh. Its
/// state answer carries no negotiated projection, so the import preflight
/// cannot predict the refusal: it drives the rollback after a refresh fails
/// at apply time. `import_recording_handle` is the coherent session without
/// the capability.
fn route_refresh_failing_handle(peer_addr: IpAddr, state: SessionState) -> PeerHandle {
    use rustbgpd_transport::{PeerCommand, PeerCommandError};
    let (session_tx, mut session_rx) = mpsc::channel::<PeerCommand>(8);
    let task = tokio::spawn(async move {
        while let Some(cmd) = session_rx.recv().await {
            match cmd {
                PeerCommand::QueryState { reply } => {
                    let _ = reply.send(PeerSessionState {
                        fsm_state: state,
                        connection_accepted: false,
                        open_unanswered: false,
                        peer_ip: peer_addr,
                        peer_asn: None,
                        prefix_count: 0,
                        rejected_routes_retained: 0,
                        policy_reject_counts: None,
                        pre_policy_route_counts: None,
                        max_prefix: MaxPrefixState::default(),
                        negotiated_hold_time: None,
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
                PeerCommand::UpdateImportPolicy { reply, .. }
                | PeerCommand::UpdateExportPolicy { reply, .. } => {
                    let _ = reply.send(Ok(()));
                }
                PeerCommand::SendRouteRefresh { reply, .. } => {
                    let _ = reply.send(Err(PeerCommandError::RouteRefreshUnsupported));
                }
                PeerCommand::Shutdown | PeerCommand::Stop { .. } | PeerCommand::CollisionDump => {
                    break;
                }
                _ => {}
            }
        }
        Ok(())
    });
    PeerHandle::from_parts(session_tx, task)
}

/// A peer handle that acks policy hot-applies, reports Established, and acks the
/// FIRST Route Refresh but fails every subsequent one. Drives the compound
/// rollback path: the forward apply succeeds (peer captured
/// `forward_completed = true`), but the refresh issued while rolling back fails,
/// exercising `RefreshFailureHandling::BestEffortRearm`.
fn route_refresh_failing_after_first_handle(peer_addr: IpAddr, state: SessionState) -> PeerHandle {
    use rustbgpd_transport::{PeerCommand, PeerCommandError};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU32, Ordering};
    let (session_tx, mut session_rx) = mpsc::channel::<PeerCommand>(8);
    let refresh_calls = Arc::new(AtomicU32::new(0));
    let task = tokio::spawn(async move {
        while let Some(cmd) = session_rx.recv().await {
            match cmd {
                PeerCommand::QueryState { reply } => {
                    let _ = reply.send(PeerSessionState {
                        fsm_state: state,
                        connection_accepted: false,
                        open_unanswered: false,
                        peer_ip: peer_addr,
                        peer_asn: None,
                        prefix_count: 0,
                        rejected_routes_retained: 0,
                        policy_reject_counts: None,
                        pre_policy_route_counts: None,
                        max_prefix: MaxPrefixState::default(),
                        negotiated_hold_time: None,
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
                PeerCommand::UpdateImportPolicy { reply, .. }
                | PeerCommand::UpdateExportPolicy { reply, .. } => {
                    let _ = reply.send(Ok(()));
                }
                PeerCommand::SendRouteRefresh { reply, .. } => {
                    if refresh_calls.fetch_add(1, Ordering::SeqCst) == 0 {
                        let _ = reply.send(Ok(()));
                    } else {
                        let _ = reply.send(Err(PeerCommandError::CommandFailed(
                            "transient route refresh failure".to_string(),
                        )));
                    }
                }
                PeerCommand::Shutdown | PeerCommand::Stop { .. } | PeerCommand::CollisionDump => {
                    break;
                }
                _ => {}
            }
        }
        Ok(())
    });
    PeerHandle::from_parts(session_tx, task)
}

#[derive(Clone, Copy)]
enum NonEstablishedRollbackRibOutcome {
    Registered,
    NotFound,
    /// LAN-2512: the session is Established again by the rollback probe, but
    /// its RIB outbound registration is still deferred, so the restore batch
    /// finds no registration. That absence is not divergence.
    EstablishedNotFound,
    SessionGoneNotFound,
    DynamicSessionGoneNotFound,
    Internal,
}

#[expect(
    clippy::too_many_lines,
    reason = "the rollback helper keeps all peer and RIB outcome assertions together"
)]
async fn assert_non_established_rollback_rib_outcome(
    rollback_outcome: NonEstablishedRollbackRibOutcome,
) {
    use rustbgpd_api::peer_types::ResolvedPeerPolicy;

    let (_cmd_tx, cmd_rx) = mpsc::channel(16);
    let (rib_tx, mut rib_rx) = mpsc::channel::<RibUpdate>(64);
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
    let flapping = PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)));
    let failing = PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 3)));
    let (old_refresh, mut old_refresh_acks) = mpsc::unbounded_channel();
    insert_test_managed_peer(
        &mut mgr,
        flapping.addr(),
        // Established for the import change's preflight qualification and
        // the forward apply's probe; the rollback probe sees the flap.
        sequenced_policy_state_handle(
            flapping.addr(),
            2,
            Some(SessionState::Established),
            match rollback_outcome {
                NonEstablishedRollbackRibOutcome::SessionGoneNotFound
                | NonEstablishedRollbackRibOutcome::DynamicSessionGoneNotFound => None,
                NonEstablishedRollbackRibOutcome::EstablishedNotFound => {
                    Some(SessionState::Established)
                }
                _ => Some(SessionState::Idle),
            },
            Some(old_refresh),
        ),
        false,
    );
    let dynamic = matches!(
        rollback_outcome,
        NonEstablishedRollbackRibOutcome::DynamicSessionGoneNotFound
    );
    mgr.peers.get_mut(&key(flapping.addr())).unwrap().is_dynamic = dynamic;
    insert_test_managed_peer(
        &mut mgr,
        failing.addr(),
        acking_policy_handle(failing.addr(), SessionState::Established),
        false,
    );

    let prior_import = validation_policy_chain(ImportValidationDependency::Rpki);
    let prior_export = validation_policy_chain(ImportValidationDependency::Aspa);
    for peer in [flapping, failing] {
        let managed = mgr.peers.get_mut(&key(peer.addr())).unwrap();
        managed.import_policy = Some(prior_import.clone());
        managed.export_policy = Some(prior_export.clone());
    }
    let next = deny_policy_chain();
    let expected_next = format!("{:?}", Some(next.clone()));
    let expected_prior = format!("{:?}", Some(prior_export.clone()));
    let rib_driver = tokio::spawn(async move {
        let RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
            replacements,
            reply,
        } = recv_after_clean_restore(&mut rib_rx).await.unwrap()
        else {
            panic!("expected flapping peer forward RIB replacement");
        };
        let replacement = sole_replacement(replacements);
        assert_eq!(replacement.peer, flapping);
        assert_eq!(format!("{:?}", replacement.export_policy), expected_next);
        reply.send(Ok(Vec::new())).unwrap();

        let RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
            replacements,
            reply,
        } = recv_after_clean_restore(&mut rib_rx).await.unwrap()
        else {
            panic!("expected failing peer forward RIB replacement");
        };
        assert_eq!(sole_replacement(replacements).peer, failing);
        reply
            .send(Err(rustbgpd_rib::RibCommandError::internal(
                "force transaction rollback",
            )))
            .unwrap();

        // Rollback now crosses the actor boundary exactly once. The supplied
        // input is original forward order; receipts below are reverse execution
        // order, so this keeps the known-down NotFound proof explicit.
        let RibUpdate::RestorePeerExportPoliciesAuthoritatively {
            replacements,
            reply,
        } = recv_after_clean_restore(&mut rib_rx).await.unwrap()
        else {
            panic!("expected exact rollback RIB batch");
        };
        assert_eq!(
            replacements
                .iter()
                .map(|replacement| replacement.peer)
                .collect::<Vec<_>>(),
            vec![flapping, failing]
        );
        assert!(
            replacements
                .iter()
                .all(|replacement| format!("{:?}", replacement.export_policy) == expected_prior)
        );
        let reply_result = match rollback_outcome {
            NonEstablishedRollbackRibOutcome::Registered => Ok(vec![
                rustbgpd_rib::PeerExportPolicyRestoreReceipt::Restored {
                    original_matched: false,
                    peer: failing,
                },
                rustbgpd_rib::PeerExportPolicyRestoreReceipt::Restored {
                    original_matched: false,
                    peer: flapping,
                },
            ]),
            NonEstablishedRollbackRibOutcome::NotFound
            | NonEstablishedRollbackRibOutcome::EstablishedNotFound
            | NonEstablishedRollbackRibOutcome::SessionGoneNotFound
            | NonEstablishedRollbackRibOutcome::DynamicSessionGoneNotFound => Ok(vec![
                rustbgpd_rib::PeerExportPolicyRestoreReceipt::Restored {
                    original_matched: false,
                    peer: failing,
                },
                rustbgpd_rib::PeerExportPolicyRestoreReceipt::NotFound { peer: flapping },
            ]),
            NonEstablishedRollbackRibOutcome::Internal => Err(
                rustbgpd_rib::RibCommandError::internal("rollback RIB transport failed"),
            ),
        };
        reply.send(reply_result).unwrap();
    });

    // Distinct export targets keep this snapshot off the LAN-462
    // import-tolerant cohort (no repeated export pair) and on the
    // authoritative transaction whose rollback this regression pins: each
    // peer is alone in its export pair and takes a batch of one.
    let result = mgr
        .apply_resolved_policy_snapshot(
            [flapping, failing]
                .into_iter()
                .enumerate()
                .map(|(index, address)| ResolvedPeerPolicy {
                    address: address.addr(),
                    interface: None,
                    import_policy: Some(next.clone()),
                    export_policy: Some(if index == 0 {
                        next.clone()
                    } else {
                        distinct_deny_policy_chain(1)
                    }),
                })
                .collect(),
        )
        .await;
    let error = result.expect_err("the second peer's forward RIB failure must abort the apply");
    rib_driver.await.unwrap();

    let managed = mgr.peers.get(&key(flapping.addr())).unwrap();
    assert_eq!(
        format!("{:?}", managed.import_policy),
        format!("{:?}", Some(prior_import)),
        "rollback must restore the flapping peer's session import policy"
    );
    assert_eq!(
        format!("{:?}", managed.export_policy),
        format!("{:?}", Some(prior_export)),
        "rollback must restore the flapping peer's session export policy"
    );
    let refresh_acknowledged = matches!(
        rollback_outcome,
        NonEstablishedRollbackRibOutcome::EstablishedNotFound
            | NonEstablishedRollbackRibOutcome::SessionGoneNotFound
            | NonEstablishedRollbackRibOutcome::DynamicSessionGoneNotFound
    );
    let observed: Vec<_> = std::iter::from_fn(|| old_refresh_acks.try_recv().ok()).collect();
    if refresh_acknowledged {
        assert_eq!(observed, [(Afi::Ipv4, Safi::Unicast)]);
    } else {
        assert!(observed.is_empty(), "known-down session cannot refresh");
    }
    assert_eq!(
        managed.pending_refresh,
        !refresh_acknowledged || dynamic,
        "a successful OLD refresh settles import unless a failed RIB restore rearms the peer"
    );
    match rollback_outcome {
        NonEstablishedRollbackRibOutcome::Registered
        | NonEstablishedRollbackRibOutcome::NotFound
        | NonEstablishedRollbackRibOutcome::EstablishedNotFound
        | NonEstablishedRollbackRibOutcome::SessionGoneNotFound => {
            assert!(
                error.contains("already-applied peers restored")
                    && !error.contains("restoring already-applied peers also failed"),
                "a completed restore or typed absence must not manufacture a compound failure: {error}"
            );
            assert!(
                !managed.pending_export_apply,
                "a restored registered object or typed absence leaves no stale RIB export work"
            );
        }
        NonEstablishedRollbackRibOutcome::Internal
        | NonEstablishedRollbackRibOutcome::DynamicSessionGoneNotFound => {
            assert!(
                error.contains("restoring already-applied peers also failed")
                    && (error.contains("policy_rollback_batch_rejected")
                        || error.contains("policy_rollback_receipt_not_found")),
                "an ambiguous rollback receipt must compose a closed code into the transaction error: {error}"
            );
            assert!(
                managed.pending_export_apply,
                "an ambiguous rollback RIB failure must retain authoritative export intent"
            );
        }
    }

    for (_, peer) in mgr.peers.drain() {
        peer.into_parts().0.shutdown().await.unwrap().unwrap();
    }
}

#[tokio::test]
async fn non_established_rollback_restores_registered_rib_entry() {
    assert_non_established_rollback_rib_outcome(NonEstablishedRollbackRibOutcome::Registered).await;
}

#[tokio::test]
async fn non_established_rollback_accepts_typed_rib_absence() {
    assert_non_established_rollback_rib_outcome(NonEstablishedRollbackRibOutcome::NotFound).await;
}

#[tokio::test]
async fn established_rollback_accepts_typed_rib_absence_of_deferred_registration() {
    assert_non_established_rollback_rib_outcome(
        NonEstablishedRollbackRibOutcome::EstablishedNotFound,
    )
    .await;
}

/// LAN-2512: a forward per-peer apply to an Established session whose RIB
/// outbound registration is still deferred gets a typed `NotFound`. The
/// session accepted the new chain, and its registration installs it, so the
/// apply succeeds without retaining export intent. The peer carries export
/// retry intent, which keeps a snapshot walk's RIB step on the per-peer
/// command; an eligible peer's batch of one skips an unregistered member
/// inside the RIB
/// (`forward_batch_of_one_commits_for_a_peer_the_rib_has_not_registered`).
#[tokio::test]
async fn forward_apply_accepts_typed_rib_absence_for_established_peer() {
    use rustbgpd_api::peer_types::ResolvedPeerPolicy;

    let (_cmd_tx, cmd_rx) = mpsc::channel(16);
    let (rib_tx, mut rib_rx) = mpsc::channel::<RibUpdate>(64);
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
    let peer = PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)));
    insert_test_managed_peer(
        &mut mgr,
        peer.addr(),
        acking_policy_handle(peer.addr(), SessionState::Established),
        false,
    );
    let import_policy = Some(validation_policy_chain(ImportValidationDependency::Rpki));
    {
        let managed = mgr.peers.get_mut(&key(peer.addr())).unwrap();
        managed.import_policy.clone_from(&import_policy);
        managed.export_policy = Some(validation_policy_chain(ImportValidationDependency::Aspa));
        managed.pending_export_apply = true;
    }
    let next = deny_policy_chain();
    let rib_driver = tokio::spawn(async move {
        let RibUpdate::ReplacePeerExportPolicy {
            peer: target,
            reply,
            ..
        } = recv_after_clean_restore(&mut rib_rx).await.unwrap()
        else {
            panic!("expected the per-peer forward RIB replacement");
        };
        assert_eq!(target, peer);
        reply
            .send(Err(rustbgpd_rib::RibCommandError::not_found(format!(
                "peer {peer} not registered for outbound updates"
            ))))
            .unwrap();
        rib_rx
    });

    let result = mgr
        .apply_resolved_policy_snapshot(vec![ResolvedPeerPolicy {
            address: peer.addr(),
            interface: None,
            import_policy,
            export_policy: Some(next.clone()),
        }])
        .await;
    let _rib_rx = rib_driver.await.unwrap();
    result.expect("a deferred registration is not a failed export apply");
    let managed = mgr.peers.get(&key(peer.addr())).unwrap();
    assert_eq!(
        format!("{:?}", managed.export_policy),
        format!("{:?}", Some(next))
    );
    assert!(
        !managed.pending_export_apply,
        "the registration installs the accepted chain; no export intent remains"
    );
}

/// A later refusal unwinds the NEW chain. Its typed absence did not complete
/// the OLD export work the peer owed before the snapshot.
#[tokio::test]
async fn forward_absence_does_not_retire_old_retry_on_rollback() {
    use super::super::policy::PolicySnapshotFailureKind;
    use rustbgpd_api::peer_types::ResolvedPeerPolicy;

    let (mut mgr, _) = rfc8212_status_manager();
    let first = AtomicBool::new(true);
    let (rib, relay) = refusing_rib_relay(move |message| {
        matches!(message, RibUpdate::ReplacePeerExportPolicy { .. })
            && first.swap(false, Ordering::SeqCst)
    });
    mgr.rib_tx = rib;
    let p = IpAddr::from([192, 0, 2, 47]);
    let q = IpAddr::from([192, 0, 2, 48]);
    insert_test_managed_peer(
        &mut mgr,
        p,
        acking_policy_handle(p, SessionState::Established),
        false,
    );
    insert_test_managed_peer(
        &mut mgr,
        q,
        export_fails_once_policy_handle(q, SessionState::Established),
        false,
    );
    let old = deny_policy_chain();
    let refused = mgr
        .update_runtime_policies(p, None, Some(old.clone()))
        .await
        .unwrap_err();
    assert!(refused.contains("replacement refused"), "{refused}");
    assert!(mgr.peers[&key(p)].pending_export_apply);
    let targets = [p, q]
        .into_iter()
        .enumerate()
        .map(|(i, address)| ResolvedPeerPolicy {
            address,
            interface: None,
            import_policy: None,
            export_policy: Some(distinct_deny_policy_chain(i + 1)),
        })
        .collect();
    let failure = mgr
        .apply_resolved_policy_snapshot_classified(targets, true)
        .await
        .unwrap_err();
    assert_eq!(
        failure.kind,
        PolicySnapshotFailureKind::FullyCompensated,
        "{}",
        failure.message()
    );
    assert!(
        failure.message().contains("export apply failed once"),
        "{}",
        failure.message()
    );
    let restored = &mgr.peers[&key(p)];
    assert_eq!(restored.export_policy.as_ref(), Some(&old));
    assert_eq!(
        (restored.pending_refresh, restored.pending_export_apply),
        (false, true)
    );
    for (_, peer) in mgr.peers.drain() {
        peer.into_parts().0.shutdown().await.unwrap().unwrap();
    }
    relay.abort();
}

/// A snapshot walk sends an eligible Established peer to the RIB as a batch
/// of one. When the real RIB holds no outbound registration for it (a
/// deferred `PeerUp`, or a session that dropped after the probe), the batch
/// skips it and the walk commits: the peer manager holds the new chain,
/// which the peer's next registration installs, and no export intent remains.
#[tokio::test]
async fn forward_batch_of_one_commits_for_a_peer_the_rib_has_not_registered() {
    use rustbgpd_api::peer_types::ResolvedPeerPolicy;

    let (_cmd_tx, cmd_rx) = mpsc::channel(16);
    let (rib_tx, rib_rx) = mpsc::channel::<RibUpdate>(64);
    let rib = tokio::spawn(
        rustbgpd_rib::RibManager::new(rib_rx, mpsc::channel(1).1, None, None, BgpMetrics::new())
            .run(),
    );
    let mut mgr = PeerManager::new(
        cmd_rx,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        BgpMetrics::new(),
        rib_tx.clone(),
        None,
    );
    let peer = PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)));
    insert_test_managed_peer(
        &mut mgr,
        peer.addr(),
        acking_policy_handle(peer.addr(), SessionState::Established),
        false,
    );
    mgr.peers.get_mut(&key(peer.addr())).unwrap().export_policy =
        Some(validation_policy_chain(ImportValidationDependency::Aspa));
    let next = deny_policy_chain();
    mgr.apply_resolved_policy_snapshot(vec![ResolvedPeerPolicy {
        address: peer.addr(),
        interface: None,
        import_policy: None,
        export_policy: Some(next.clone()),
    }])
    .await
    .expect("an unregistered member does not fail its batch");
    let managed = mgr.peers.get(&key(peer.addr())).unwrap();
    assert_eq!(
        format!("{:?}", managed.export_policy),
        format!("{:?}", Some(next))
    );
    assert!(
        !managed.pending_export_apply,
        "the registration installs the accepted chain; no export intent remains"
    );
    let (reply, installed) = oneshot::channel();
    rib_tx
        .send(RibUpdate::QueryInstalledExportChain { peer, reply })
        .await
        .unwrap();
    assert!(
        installed.await.unwrap().is_none(),
        "the batch registered nothing for the absent peer"
    );
    rib.abort();
}

#[tokio::test]
async fn session_gone_rollback_accepts_absence_for_the_acknowledged_static_peer() {
    assert_non_established_rollback_rib_outcome(
        NonEstablishedRollbackRibOutcome::SessionGoneNotFound,
    )
    .await;
}

#[tokio::test]
async fn session_gone_rollback_keeps_unproved_dynamic_absence_fatal() {
    assert_non_established_rollback_rib_outcome(
        NonEstablishedRollbackRibOutcome::DynamicSessionGoneNotFound,
    )
    .await;
}

#[tokio::test]
async fn non_established_rollback_internal_rib_failure_is_composed_and_rearmed() {
    assert_non_established_rollback_rib_outcome(NonEstablishedRollbackRibOutcome::Internal).await;
}

#[tokio::test]
async fn ordinary_export_apply_unknown_state_requires_the_concrete_rib_outcome() {
    let (_cmd_tx, cmd_rx) = mpsc::channel(16);
    let (rib_tx, mut rib_rx) = mpsc::channel::<RibUpdate>(8);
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
    let peer = PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 4)));
    insert_test_managed_peer(
        &mut mgr,
        peer.addr(),
        sequenced_policy_state_handle(peer.addr(), 0, None, None, None),
        false,
    );
    let old = deny_policy_chain();
    let new = distinct_deny_policy_chain(1);
    let absent = || Some(Err(rustbgpd_rib::RibCommandError::not_found("absent")));
    // Losing the first RIB reply creates genuine outstanding OLD work.
    // Missing state + absence of NEW must not erase it; actual Ok can.
    for (chain, response, successful, pending) in [
        (&old, None, false, true),
        (&new, absent(), true, true),
        (&new, Some(Ok(())), true, false),
        (&old, absent(), true, false),
    ] {
        let chain = Some(chain.clone());
        let apply = mgr.update_runtime_policies(peer.addr(), None, chain.clone());
        let drive_rib = async {
            let RibUpdate::ReplacePeerExportPolicy {
                peer: actual,
                export_policy,
                reply,
                ..
            } = recv_after_clean_restore(&mut rib_rx).await.unwrap()
            else {
                panic!("the non-authoritative FSM probe must not suppress the RIB operation");
            };
            assert_eq!((actual, export_policy), (peer, chain));
            if let Some(response) = response {
                reply.send(response).unwrap();
            }
        };
        let (result, ()) = tokio::join!(apply, drive_rib);
        assert_eq!(result.is_ok(), successful, "{result:?}");
        let managed = &mgr.peers[&key(peer.addr())];
        assert_eq!(
            (managed.pending_refresh, managed.pending_export_apply),
            (false, pending)
        );
    }

    mgr.delete_peer(key(peer.addr()), false).await.unwrap();
}

#[tokio::test]
async fn missed_export_probe_never_addresses_an_unassigned_or_reassigned_neighbor() {
    use rustbgpd_transport::RibPeerSlot;

    for unassigned in [true, false] {
        let (_, commands) = mpsc::channel(8);
        let (rib, mut inbox) = mpsc::channel(8);
        let mut mgr = PeerManager::new(
            commands,
            65001,
            Ipv4Addr::LOCALHOST,
            None,
            None,
            BgpMetrics::new(),
            rib,
            None,
        );
        let addr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 85));
        insert_test_managed_peer(
            &mut mgr,
            addr,
            sequenced_policy_state_handle(addr, 0, None, None, None),
            false,
        );
        let original = PeerId::allocate(addr.into());
        let successor = PeerId::allocate(addr.into());
        assert_ne!(original, successor);
        let managed = mgr.peers.get_mut(&key(addr)).unwrap();
        managed.is_dynamic |= unassigned;
        let mut config = managed.transport_config.clone();
        config.rib_peer = if unassigned {
            RibPeerSlot::allocate_after_open()
        } else {
            RibPeerSlot::assigned(original)
        };
        mgr.peers.set_transport_config(&key(addr), config);
        if !unassigned {
            mgr.rib_peers
                .insert(key(addr), RibPeerSlot::assigned(successor));
        }
        let apply = mgr.update_runtime_policies(addr, None, Some(deny_policy_chain()));
        let result = tokio::select! {
            result = apply => result,
            Some(_) = inbox.recv() => panic!("sent an export command for the wrong recipient"),
        };
        assert!(result.unwrap_err().contains("matching concrete RIB target"));
        let managed = &mgr.peers[&key(addr)];
        assert_eq!(
            (managed.pending_refresh, managed.pending_export_apply),
            (false, true)
        );
        assert!(matches!(
            inbox.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));
        assert!(original.release());
        assert!(successor.release());
        mgr.peers
            .remove(&key(addr))
            .unwrap()
            .into_parts()
            .0
            .shutdown()
            .await
            .unwrap()
            .unwrap();
    }
}

#[tokio::test]
async fn apply_resolved_policy_snapshot_captures_priors_and_applies() {
    use rustbgpd_api::peer_types::ResolvedPeerPolicy;

    let mut mgr = live_policy_test_manager();
    let a1 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    let a2 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 3));
    insert_test_managed_peer(
        &mut mgr,
        a1,
        acking_policy_handle(a1, SessionState::Idle),
        false,
    );
    insert_test_managed_peer(
        &mut mgr,
        a2,
        acking_policy_handle(a2, SessionState::Idle),
        false,
    );
    let peer_a_prior = validation_policy_chain(ImportValidationDependency::Rpki);
    mgr.peers.get_mut(&key(a1)).unwrap().import_policy = Some(peer_a_prior.clone());
    // a2 starts with no import policy (None).

    let new_chain = deny_policy_chain();
    let targets = vec![
        ResolvedPeerPolicy {
            address: a1,
            interface: None,
            import_policy: Some(new_chain.clone()),
            export_policy: None,
        },
        ResolvedPeerPolicy {
            address: a2,
            interface: None,
            import_policy: Some(new_chain.clone()),
            export_policy: None,
        },
    ];
    let priors = mgr
        .apply_resolved_policy_snapshot(targets)
        .await
        .expect("apply must succeed");

    assert_eq!(priors.len(), 2);
    assert_eq!(priors[0].address, a1);
    assert_eq!(
        format!("{:?}", priors[0].import_policy),
        format!("{:?}", Some(peer_a_prior))
    );
    assert_eq!(priors[1].address, a2);
    assert_eq!(
        format!("{:?}", priors[1].import_policy),
        format!("{:?}", Option::<PolicyChain>::None)
    );

    let expect_new = format!("{:?}", Some(new_chain));
    assert_eq!(
        format!("{:?}", mgr.peers.get(&key(a1)).unwrap().import_policy),
        expect_new,
        "peer 1 import policy must advance to the new chain"
    );
    assert_eq!(
        format!("{:?}", mgr.peers.get(&key(a2)).unwrap().import_policy),
        expect_new,
        "peer 2 import policy must advance to the new chain"
    );
}

#[tokio::test]
async fn apply_resolved_policy_snapshot_mid_fanout_failure_self_heals() {
    use rustbgpd_api::peer_types::ResolvedPeerPolicy;

    let mut mgr = live_policy_test_manager();
    let a1 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    let a2 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 3)); // its apply fails
    let a3 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 4));
    insert_test_managed_peer(
        &mut mgr,
        a1,
        acking_policy_handle(a1, SessionState::Idle),
        false,
    );
    insert_test_managed_peer(&mut mgr, a2, closed_peer_handle(), false);
    insert_test_managed_peer(
        &mut mgr,
        a3,
        acking_policy_handle(a3, SessionState::Idle),
        false,
    );
    let prior = validation_policy_chain(ImportValidationDependency::Rpki);
    for a in [a1, a2, a3] {
        mgr.peers.get_mut(&key(a)).unwrap().import_policy = Some(prior.clone());
    }

    let new_chain = deny_policy_chain();
    let targets = [a1, a2, a3]
        .into_iter()
        .map(|address| ResolvedPeerPolicy {
            address,
            interface: None,
            import_policy: Some(new_chain.clone()),
            export_policy: None,
        })
        .collect();
    let result = mgr.apply_resolved_policy_snapshot(targets).await;
    assert!(
        result.is_err(),
        "a mid-fanout per-peer failure must surface as Err: {result:?}"
    );

    let expect_prior = format!("{:?}", Some(prior));
    assert_eq!(
        format!("{:?}", mgr.peers.get(&key(a1)).unwrap().import_policy),
        expect_prior,
        "peer 1 must be restored to its prior chain after the self-heal"
    );
    assert_eq!(
        format!("{:?}", mgr.peers.get(&key(a3)).unwrap().import_policy),
        expect_prior,
        "peer 3 was never reached and must keep its prior chain"
    );
}

#[tokio::test]
async fn apply_resolved_policy_snapshot_restores_partially_mutated_failing_peer() {
    use rustbgpd_api::peer_types::ResolvedPeerPolicy;

    let (_command_tx, command_rx) = mpsc::channel(16);
    let (rib_tx, mut rib_rx) = mpsc::channel::<RibUpdate>(16);
    let mut mgr = PeerManager::new(
        command_rx,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        BgpMetrics::new(),
        rib_tx,
        None,
    );
    let address = PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)));
    insert_test_managed_peer(
        &mut mgr,
        address.addr(),
        export_fails_once_policy_handle(address.addr(), SessionState::Idle),
        false,
    );
    let import_prior = validation_policy_chain(ImportValidationDependency::Rpki);
    let export_prior = validation_policy_chain(ImportValidationDependency::Aspa);
    {
        let managed = mgr.peers.get_mut(&key(address.addr())).unwrap();
        managed.import_policy = Some(import_prior.clone());
        managed.export_policy = Some(export_prior.clone());
    }

    let new_chain = deny_policy_chain();
    let apply = mgr.apply_resolved_policy_snapshot(vec![ResolvedPeerPolicy {
        address: address.addr(),
        interface: None,
        import_policy: Some(new_chain.clone()),
        export_policy: Some(new_chain),
    }]);
    let rollback_rib = async {
        let RibUpdate::RestorePeerExportPoliciesAuthoritatively {
            replacements,
            reply,
        } = recv_after_clean_restore(&mut rib_rx).await.unwrap()
        else {
            panic!("partial session mutation must restore through the exact rollback batch");
        };
        assert_eq!(replacements.len(), 1);
        assert_eq!(replacements[0].peer, address);
        reply
            .send(Ok(vec![
                rustbgpd_rib::PeerExportPolicyRestoreReceipt::Restored {
                    original_matched: false,
                    peer: address,
                },
            ]))
            .unwrap();
    };
    let (result, ()) = tokio::join!(apply, rollback_rib);
    assert!(
        result.is_err(),
        "the one-shot export failure must surface as Err: {result:?}"
    );

    let managed = mgr.peers.get(&key(address.addr())).unwrap();
    assert_eq!(
        format!("{:?}", managed.import_policy),
        format!("{:?}", Some(import_prior)),
        "failing peer's import policy must be restored after partial mutation"
    );
    assert_eq!(
        format!("{:?}", managed.export_policy),
        format!("{:?}", Some(export_prior)),
        "failing peer's export policy must be restored too"
    );
}

#[tokio::test]
async fn apply_resolved_policy_snapshot_skips_non_live_targets() {
    use rustbgpd_api::peer_types::ResolvedPeerPolicy;

    let mut mgr = live_policy_test_manager();
    let live = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    let missing = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 9));
    insert_test_managed_peer(
        &mut mgr,
        live,
        acking_policy_handle(live, SessionState::Idle),
        false,
    );

    let new_chain = deny_policy_chain();
    let targets = vec![
        ResolvedPeerPolicy {
            address: missing,
            interface: None,
            import_policy: Some(new_chain.clone()),
            export_policy: None,
        },
        ResolvedPeerPolicy {
            address: live,
            interface: None,
            import_policy: Some(new_chain.clone()),
            export_policy: None,
        },
    ];
    let priors = mgr
        .apply_resolved_policy_snapshot(targets)
        .await
        .expect("apply must succeed");

    assert_eq!(priors.len(), 1, "non-live target must be skipped");
    assert_eq!(priors[0].address, live);
    assert_eq!(
        format!("{:?}", mgr.peers.get(&key(live)).unwrap().import_policy),
        format!("{:?}", Some(new_chain))
    );
}

#[tokio::test]
async fn actor_hot_update_reaps_only_successful_policy_identity_changes() {
    use rustbgpd_api::peer_types::OwnedHotUpdatePeerOutcome;

    let (tx, rx) = mpsc::channel(16);
    let (rib_tx, _rib_rx) = mpsc::channel(16);
    let metrics = BgpMetrics::new();
    let successful: IpAddr = "192.0.2.143".parse().unwrap();
    let divergent: IpAddr = "192.0.2.144".parse().unwrap();
    let mut manager = PeerManager::new(
        rx,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        metrics.clone(),
        rib_tx,
        None,
    );
    for address in [successful, divergent] {
        insert_test_managed_peer(
            &mut manager,
            address,
            acking_policy_handle(address, SessionState::Established),
            false,
        );
        manager.peers.get_mut(&key(address)).unwrap().import_policy =
            Some(named_deny_policy_chain(&[Some("hot-old")]));
        metrics.record_policy_routes(&address.to_string(), "hot-old", "import", "deny");
    }
    manager.inject_hot_update_failures.insert(key(divergent), 0);
    let handle = tokio::spawn(manager.run());

    for (address, expect_success) in [(successful, true), (divergent, false)] {
        let mut config = make_config(address, 65002);
        config.import_policy = Some(named_deny_policy_chain(&[Some("hot-new")]));
        let (reply_tx, reply_rx) = oneshot::channel();
        tx.send(PeerManagerCommand::HotUpdatePeer {
            config,
            reply: reply_tx,
        })
        .await
        .unwrap();
        let outcome = reply_rx.await.unwrap();
        assert_eq!(
            matches!(outcome, OwnedHotUpdatePeerOutcome::Success { .. }),
            expect_success,
            "unexpected owned hot-update outcome: {outcome:?}"
        );
    }

    assert_eq!(
        policy_route_counter(
            &metrics,
            &successful.to_string(),
            "hot-old",
            "import",
            "deny"
        ),
        None,
        "a successful actor outcome retires the old installed identity"
    );
    assert_eq!(
        policy_route_counter(
            &metrics,
            &divergent.to_string(),
            "hot-old",
            "import",
            "deny"
        ),
        Some(1.0),
        "KnownDivergence is not a definitive retirement boundary"
    );

    tx.send(PeerManagerCommand::Shutdown).await.unwrap();
    handle.await.unwrap();
}

#[tokio::test]
async fn actor_honor_toggle_reaps_clean_success_but_retains_partial_batch_history() {
    async fn run_case(
        partial: bool,
    ) -> (
        Result<(), rustbgpd_api::peer_types::HonorKnobPartial>,
        BgpMetrics,
        IpAddr,
    ) {
        let (tx, rx) = mpsc::channel(16);
        let (rib_tx, _rib_rx) = mpsc::channel(16);
        let metrics = BgpMetrics::new();
        let successful: IpAddr = if partial {
            "192.0.2.145".parse().unwrap()
        } else {
            "192.0.2.146".parse().unwrap()
        };
        let failing: IpAddr = "192.0.2.147".parse().unwrap();
        let mut manager = PeerManager::new(
            rx,
            65001,
            Ipv4Addr::new(10, 0, 0, 1),
            None,
            None,
            metrics.clone(),
            rib_tx,
            None,
        );
        let mut addresses = vec![successful];
        if partial {
            addresses.push(failing);
        }
        manager.current_config.neighbors = addresses
            .iter()
            .copied()
            .map(|address| config_neighbor(address, 65002))
            .collect();
        for address in addresses {
            let peer_handle = if partial && address == failing {
                route_refresh_failing_handle(address, SessionState::Established)
            } else {
                acking_policy_handle(address, SessionState::Established)
            };
            insert_test_managed_peer(&mut manager, address, peer_handle, false);
            manager.peers.get_mut(&key(address)).unwrap().import_policy =
                Some(named_deny_policy_chain(&[Some("honor-old")]));
            metrics.record_policy_routes(&address.to_string(), "honor-old", "import", "deny");
        }
        let handle = tokio::spawn(manager.run());
        let (reply_tx, reply_rx) = oneshot::channel();
        tx.send(PeerManagerCommand::SetHonorGracefulShutdown {
            enabled: true,
            reply: reply_tx,
        })
        .await
        .unwrap();
        let result = reply_rx.await.unwrap();
        tx.send(PeerManagerCommand::Shutdown).await.unwrap();
        handle.await.unwrap();
        (result, metrics, successful)
    }

    let (result, metrics, peer) = run_case(false).await;
    assert!(result.is_ok(), "clean toggle failed: {result:?}");
    assert_eq!(
        policy_route_counter(&metrics, &peer.to_string(), "honor-old", "import", "deny"),
        None,
        "a clean honor toggle retires the superseded identity"
    );

    let (result, metrics, peer) = run_case(true).await;
    assert!(
        result.is_err(),
        "injected partial toggle unexpectedly succeeded"
    );
    assert_eq!(
        policy_route_counter(&metrics, &peer.to_string(), "honor-old", "import", "deny"),
        Some(1.0),
        "a partial batch is not a definitive retirement boundary"
    );
}

/// A manager whose current config gives dynamic range `10.30.0.0/16` a
/// `deny` import chain, with one accepted dynamic peer of that range still
/// holding `prior`. Returns the manager, the peer and `prior`.
fn dynamic_range_policy_manager() -> (PeerManager, IpAddr, PolicyChain) {
    let mut mgr = live_policy_test_manager();
    let candidate_toml = tier_authorized_uds_test_config(
        r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
prometheus_addr = "0.0.0.0:9179"
log_format = "json"

[peer_groups.ix]
import_policy_chain = ["deny-import"]

[policy.definitions.deny-import]
default_action = "deny"

[[dynamic_neighbors]]
prefix = "10.30.0.0/16"
peer_group = "ix"
remote_asn = 65030
"#,
    );
    let candidate = crate::config::Config::load_toml_with_diagnostics(
        &candidate_toml,
        "dynamic policy candidate",
    )
    .expect("test config must parse");
    mgr.replace_current_config(candidate);

    let peer = IpAddr::V4(Ipv4Addr::new(10, 30, 0, 7));
    insert_test_managed_peer_with_asn(
        &mut mgr,
        peer,
        65030,
        acking_policy_handle(peer, SessionState::Idle),
        false,
    );
    let prior = validation_policy_chain(ImportValidationDependency::Rpki);
    {
        let managed = mgr.peers.get_mut(&key(peer)).unwrap();
        managed.is_dynamic = true;
        managed.peer_group = Some("ix".to_string());
        managed.description = "dynamic:ix".to_string();
        managed.accepted_dynamic_range = Some(AcceptedDynamicRange {
            addr: IpAddr::V4(Ipv4Addr::new(10, 30, 0, 0)),
            prefix_len: 16,
            peer_group: "ix".to_string(),
        });
        managed.import_policy = Some(prior.clone());
    }
    (mgr, peer, prior)
}

fn dynamic_range_target() -> DynamicRangeTarget {
    DynamicRangeTarget {
        addr: IpAddr::V4(Ipv4Addr::new(10, 30, 0, 0)),
        prefix_len: 16,
        peer_group: "ix".to_string(),
    }
}

/// The dynamic peer's priors were captured and the current config's `deny`
/// peer-group chain is now installed.
fn assert_dynamic_range_target_resolved(
    mgr: &PeerManager,
    peer: IpAddr,
    prior: PolicyChain,
    priors: &[rustbgpd_api::peer_types::ResolvedPeerPolicy],
) {
    assert_eq!(priors.len(), 1);
    assert_eq!(priors[0].address, peer);
    assert_eq!(
        format!("{:?}", priors[0].import_policy),
        format!("{:?}", Some(prior)),
        "rollback token must capture the peer's prior import policy"
    );
    let applied_action = mgr
        .peers
        .get(&key(peer))
        .unwrap()
        .import_policy
        .as_ref()
        .and_then(|chain| chain.policies.first())
        .map(|policy| policy.default_action);
    assert_eq!(
        applied_action,
        Some(rustbgpd_policy::PolicyAction::Deny),
        "dynamic peer must resolve the current peer-group policy"
    );
}

#[tokio::test]
async fn apply_policy_impact_snapshot_expands_dynamic_range_targets() {
    let (mut mgr, peer, prior) = dynamic_range_policy_manager();
    let priors = mgr
        .apply_policy_impact_snapshot(Vec::new(), vec![dynamic_range_target()])
        .await
        .expect("dynamic policy impact apply must succeed");
    assert_dynamic_range_target_resolved(&mgr, peer, prior, &priors);
}

/// A commit-confirmed rollback restores dynamic peers too: the restore
/// expands the ranges it is given against the staged (prior) config, the
/// same way the forward apply does.
#[tokio::test]
async fn restore_policy_impact_snapshot_expands_dynamic_range_targets() {
    let (mut mgr, peer, prior) = dynamic_range_policy_manager();
    let (reply, response) = oneshot::channel();
    let _ = Box::pin(
        mgr.dispatch_command(PeerManagerCommand::RestoreResolvedPolicySnapshot {
            priors: Vec::new(),
            dynamic_ranges: vec![dynamic_range_target()],
            reply,
        }),
    )
    .await;
    let restored = response
        .await
        .unwrap()
        .expect("dynamic policy impact restore must succeed");
    assert_dynamic_range_target_resolved(&mgr, peer, prior, &restored.priors);
    assert_eq!(restored.reset_sessions, Vec::<PeerKey>::new());
}

/// ADR-0112: an Established peer that never negotiated Route Refresh cannot
/// re-evaluate the routes it already sent, so an import chain edit for it is
/// rejected before its session is told about the candidate chain.
///
/// Load-bearing: hot-applying the candidate and rolling back after the
/// refused refresh records the candidate install, and every UPDATE the
/// session judged in between would stay accepted under it.
#[tokio::test]
async fn apply_resolved_policy_snapshot_rejects_non_route_refresh_peer_cleanly() {
    use rustbgpd_api::peer_types::ResolvedPeerPolicy;

    let (mut mgr, rib_rx) = rfc8212_status_manager();
    let rib = spawn_rfc8212_rib_stub(rib_rx, 0);
    let addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    let prior = validation_policy_chain(ImportValidationDependency::Rpki);
    let (installed, refreshes) =
        install_import_recording_peer(&mut mgr, addr, false, Some(prior.clone()));

    let err = mgr
        .apply_resolved_policy_snapshot(vec![ResolvedPeerPolicy {
            address: addr,
            interface: None,
            import_policy: Some(deny_policy_chain()),
            export_policy: None,
        }])
        .await
        .unwrap_err();

    let installs = installed.lock().unwrap().len();
    assert_eq!(
        installs, 0,
        "the session must never hold the candidate import chain ({err})"
    );
    assert!(
        err.contains("did not negotiate Route Refresh") && err.contains("disable"),
        "the rejection must name the missing capability and the remedy: {err}"
    );
    assert!(
        err.contains("no peer was modified"),
        "the rejection must come before any mutation: {err}"
    );
    assert_eq!(refreshes.load(Ordering::SeqCst), 0);
    let managed = mgr.peers.get(&key(addr)).unwrap();
    assert_eq!(managed.import_policy, Some(prior));
    assert!(
        !managed.pending_refresh && !managed.pending_export_apply,
        "a rejection before mutation must not arm retry intent"
    );

    drop(mgr);
    rib.await.unwrap();
}

/// A multi-peer import edit is all-or-nothing on the Route Refresh rule: one
/// incapable peer rejects it before the capable peer's session is touched,
/// and the same edit without it commits and refreshes. The second half keeps
/// the rule from passing by rejecting every import edit.
#[tokio::test]
async fn import_edit_preflight_rejects_the_whole_snapshot_before_any_session_mutation() {
    use rustbgpd_api::peer_types::ResolvedPeerPolicy;

    let (mut mgr, rib_rx) = rfc8212_status_manager();
    let rib = spawn_rfc8212_rib_stub(rib_rx, 0);
    let capable = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    let incapable = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 3));
    let prior = validation_policy_chain(ImportValidationDependency::Rpki);
    let (capable_installed, capable_refreshes) =
        install_import_recording_peer(&mut mgr, capable, true, Some(prior.clone()));
    let (incapable_installed, incapable_refreshes) =
        install_import_recording_peer(&mut mgr, incapable, false, Some(prior.clone()));
    let target = |address| ResolvedPeerPolicy {
        address,
        interface: None,
        import_policy: Some(deny_policy_chain()),
        export_policy: None,
    };

    let err = mgr
        .apply_resolved_policy_snapshot(vec![target(capable), target(incapable)])
        .await
        .unwrap_err();
    assert!(
        err.contains("rejected 1 of 2") && err.contains(&incapable.to_string()),
        "the rejection must name the incapable peer: {err}"
    );
    assert!(
        capable_installed.lock().unwrap().is_empty()
            && incapable_installed.lock().unwrap().is_empty(),
        "no session may hold the candidate import chain"
    );
    assert_eq!(capable_refreshes.load(Ordering::SeqCst), 0);
    assert_eq!(incapable_refreshes.load(Ordering::SeqCst), 0);
    for peer in [capable, incapable] {
        assert_eq!(mgr.peers[&key(peer)].import_policy, Some(prior.clone()));
    }

    mgr.apply_resolved_policy_snapshot(vec![target(capable)])
        .await
        .expect("a capable peer alone takes the import edit");
    assert_eq!(
        *capable_installed.lock().unwrap(),
        vec![Some(deny_policy_chain())]
    );
    assert_eq!(capable_refreshes.load(Ordering::SeqCst), 1);

    drop(mgr);
    rib.await.unwrap();
}

/// The gRPC live-policy path: an owned catalog edit that changes an incapable
/// peer's import chain is `FAILED_PRECONDITION` with nothing mutated, neither
/// the running config nor the session.
#[tokio::test]
async fn owned_import_chain_edit_for_a_peer_without_route_refresh_has_no_effect() {
    use rustbgpd_api::peer_types::{
        CatalogMutationError, ConfigEvent, NamedPolicyDefinition, OwnedCatalogMutationOutcome,
        PolicyStatementDefinition,
    };
    use rustbgpd_api::runtime_config_settlement::RuntimeConfigPolicyFailureCode;

    let (mut mgr, rib_rx) = rfc8212_status_manager();
    let rib = spawn_rfc8212_rib_stub(rib_rx, 0);
    let addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5));
    mgr.current_config.global.ebgp_requires_policy = Some(false);
    mgr.current_config.policy.import_chain.clear();
    mgr.current_config.policy.export_chain.clear();
    *mgr.current_config.neighbors = vec![config_neighbor(addr, 65002)];
    let setup = mgr
        .apply_policy_change_owned(
            ConfigEvent::SetPolicy {
                name: "edge-in".to_string(),
                definition: NamedPolicyDefinition {
                    default_action: "deny".to_string(),
                    statements: Vec::<PolicyStatementDefinition>::new(),
                },
                ack: None,
            },
            None,
        )
        .await;
    assert!(
        matches!(setup, OwnedCatalogMutationOutcome::Success),
        "policy setup failed: {setup:?}"
    );

    let (installed, refreshes) = install_import_recording_peer(&mut mgr, addr, false, None);
    let outcome = mgr
        .apply_policy_change_owned(
            ConfigEvent::SetGlobalImportChain {
                policy_names: vec!["edge-in".to_string()],
                ack: None,
            },
            None,
        )
        .await;
    let OwnedCatalogMutationOutcome::RejectedNoEffect(error) = outcome else {
        panic!("an incapable live peer must reject the owned import edit: {outcome:?}")
    };
    assert!(matches!(
        error,
        CatalogMutationError::FailedPrecondition(ref message)
            if message == RuntimeConfigPolicyFailureCode::PreflightRejected.as_str()
    ));
    assert_eq!(mgr.current_config.policy.import_chain.len(), 0);
    assert!(installed.lock().unwrap().is_empty());
    assert_eq!(refreshes.load(Ordering::SeqCst), 0);
    assert_eq!(mgr.peers[&key(addr)].import_policy, None);

    drop(mgr);
    rib.await.unwrap();
}

/// The sequential reload's in-place neighbor update: an import edit for an
/// incapable peer is refused with no effect instead of hot-applying the
/// candidate and reporting known divergence after the refused refresh.
#[tokio::test]
async fn owned_hot_update_import_edit_for_a_peer_without_route_refresh_has_no_effect() {
    use rustbgpd_api::peer_types::{OwnedHotUpdatePeerOutcome, PeerLifecycleError};

    let (mut mgr, rib_rx) = rfc8212_status_manager();
    let rib = spawn_rfc8212_rib_stub(rib_rx, 0);
    let addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    let prior = validation_policy_chain(ImportValidationDependency::Rpki);
    let (installed, refreshes) =
        install_import_recording_peer(&mut mgr, addr, false, Some(prior.clone()));
    let mut config = make_config(addr, 65002);
    config.import_policy = Some(deny_policy_chain());

    let outcome = mgr.hot_update_peer_owned(config).await;
    assert!(
        matches!(
            outcome,
            OwnedHotUpdatePeerOutcome::RejectedNoEffect(PeerLifecycleError::Precondition(ref message))
                if message.contains("did not negotiate Route Refresh")
        ),
        "an incapable peer must refuse the hot import edit with no effect: {outcome:?}"
    );
    assert!(installed.lock().unwrap().is_empty());
    assert_eq!(refreshes.load(Ordering::SeqCst), 0);
    let managed = mgr.peers.get(&key(addr)).unwrap();
    assert_eq!(managed.import_policy, Some(prior));
    assert!(!managed.pending_refresh);

    drop(mgr);
    rib.await.unwrap();
}

#[tokio::test]
async fn apply_resolved_policy_snapshot_rearms_refresh_on_compound_rollback_failure() {
    use rustbgpd_api::peer_types::ResolvedPeerPolicy;

    // Compound failure: peer A's forward apply fully succeeds (its AdjRibIn is
    // moved to the new policy via a successful Route Refresh), then peer B's
    // forward refresh fails and forces a rollback. While restoring A, its
    // rollback-time refresh also fails. Because A's forward completed, its
    // AdjRibIn is stale at the new policy, so pending_refresh must be RE-ARMED
    // (true) — whereas B never completed, so B restores its prior pending state
    // (false). Pins the RefreshFailureHandling::BestEffortRearm vs
    // BestEffortRestorePrior asymmetry under a rollback-time refresh failure.
    let (_cmd_tx, cmd_rx) = mpsc::channel(16);
    let (rib_tx, mut rib_rx) = mpsc::channel::<RibUpdate>(64);
    let rib_drainer = tokio::spawn(async move {
        while let Some(update) = recv_after_clean_restore(&mut rib_rx).await {
            match update {
                RibUpdate::ReplacePeerExportPolicy { reply, .. } => {
                    let _ = reply.send(Ok(()));
                }
                RibUpdate::RestorePeerExportPoliciesAuthoritatively {
                    replacements,
                    reply,
                } => {
                    // The compound-refresh assertions are session-side; keep
                    // RIB compensation exact and positively receipted.
                    let receipts = replacements
                        .iter()
                        .rev()
                        .map(
                            |replacement| rustbgpd_rib::PeerExportPolicyRestoreReceipt::Restored {
                                original_matched: false,
                                peer: replacement.peer,
                            },
                        )
                        .collect();
                    let _ = reply.send(Ok(receipts));
                }
                _ => {}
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

    // Peer A: forward succeeds (first refresh acked), rollback refresh fails.
    let a = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    insert_test_managed_peer(
        &mut mgr,
        a,
        route_refresh_failing_after_first_handle(a, SessionState::Established),
        false,
    );
    // Peer B: applied second; its forward refresh fails, forcing the rollback.
    let b = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 3));
    insert_test_managed_peer(
        &mut mgr,
        b,
        route_refresh_failing_handle(b, SessionState::Established),
        false,
    );
    let prior = validation_policy_chain(ImportValidationDependency::Rpki);
    for p in [a, b] {
        mgr.peers.get_mut(&key(p)).unwrap().import_policy = Some(prior.clone());
    }

    let new_chain = deny_policy_chain();
    let targets = [a, b]
        .into_iter()
        .map(|address| ResolvedPeerPolicy {
            address,
            interface: None,
            import_policy: Some(new_chain.clone()),
            export_policy: None,
        })
        .collect();
    let result = mgr.apply_resolved_policy_snapshot(targets).await;
    assert!(
        result.is_err(),
        "peer B's forward refresh failure must surface as Err: {result:?}"
    );

    let a_peer = mgr.peers.get(&key(a)).unwrap();
    assert_eq!(
        format!("{:?}", a_peer.import_policy),
        format!("{:?}", Some(prior.clone())),
        "peer A's import policy must be restored to its prior chain"
    );
    assert!(
        a_peer.pending_refresh,
        "peer A completed its forward apply, so a failed rollback refresh must re-arm pending_refresh"
    );
    assert!(
        !mgr.peers.get(&key(b)).unwrap().pending_refresh,
        "peer B never completed its forward apply, so it must restore prior pending_refresh, not re-arm"
    );
    rib_drainer.abort();
}

#[expect(
    clippy::too_many_lines,
    reason = "the regression drives both updates through one complete pending-refresh receipt"
)]
#[tokio::test]
async fn back_to_back_updates_do_not_lose_pending_refresh() {
    use rustbgpd_transport::PeerCommand;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};

    let (session_tx, mut session_rx) = mpsc::channel::<PeerCommand>(8);
    let established = Arc::new(AtomicBool::new(false));
    let refresh_calls = Arc::new(AtomicU32::new(0));
    let established_in_task = established.clone();
    let refresh_calls_in_task = refresh_calls.clone();
    let addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    let task = tokio::spawn(async move {
        while let Some(cmd) = session_rx.recv().await {
            match cmd {
                PeerCommand::UpdateImportPolicy { reply, .. }
                | PeerCommand::UpdateExportPolicy { reply, .. } => {
                    let _ = reply.send(Ok(()));
                }
                PeerCommand::QueryState { reply } => {
                    let state = if established_in_task.load(Ordering::SeqCst) {
                        SessionState::Established
                    } else {
                        SessionState::Idle
                    };
                    let _ = reply.send(PeerSessionState {
                        fsm_state: state,
                        connection_accepted: false,
                        open_unanswered: false,
                        peer_ip: addr,
                        peer_asn: None,
                        prefix_count: 0,
                        rejected_routes_retained: 0,
                        policy_reject_counts: None,
                        pre_policy_route_counts: None,
                        max_prefix: MaxPrefixState::default(),
                        negotiated_hold_time: Some(90),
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
                        uptime_secs: u64::from(state == SessionState::Established),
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
                    refresh_calls_in_task.fetch_add(1, Ordering::SeqCst);
                    let _ = reply.send(Ok(()));
                }
                PeerCommand::Shutdown => break,
                _ => {}
            }
        }
        Ok(())
    });
    let handle = PeerHandle::from_parts(session_tx, task);

    let (_cmd_tx, cmd_rx) = mpsc::channel(16);
    let (rib_tx, mut rib_rx) = mpsc::channel::<RibUpdate>(64);
    let rib_drainer = tokio::spawn(async move {
        while let Some(update) = recv_after_clean_restore(&mut rib_rx).await {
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
    insert_test_managed_peer(&mut mgr, addr, handle, true);

    let first = mgr.update_runtime_policies(addr, None, None).await;
    assert!(
        first.is_ok(),
        "first update should re-arm the pending refresh while the peer is idle: {first:?}"
    );
    assert!(
        mgr.peers.get(&key(addr)).unwrap().pending_refresh,
        "pending_refresh must survive the first back-to-back update while the peer is idle"
    );
    assert_eq!(
        refresh_calls.load(Ordering::SeqCst),
        0,
        "idle peer must not receive route refresh yet"
    );

    established.store(true, Ordering::SeqCst);
    let second = mgr.update_runtime_policies(addr, None, None).await;
    assert!(
        second.is_ok(),
        "second update should consume the carried refresh once the peer is Established: {second:?}"
    );
    assert!(
        !mgr.peers.get(&key(addr)).unwrap().pending_refresh,
        "pending_refresh must clear after the retry successfully sends Route Refresh"
    );
    assert_eq!(
        refresh_calls.load(Ordering::SeqCst),
        1,
        "second update must fire the previously carried Route Refresh exactly once"
    );

    mgr.delete_peer(key(addr), false).await.unwrap();
    drop(mgr);
    let _ = rib_drainer.await;
}

#[tokio::test]
async fn peer_deletion_after_failed_update_drops_pending_retry_cleanly() {
    use rustbgpd_transport::PeerCommand;

    let (session_tx, mut session_rx) = mpsc::channel::<PeerCommand>(8);
    let addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    let task = tokio::spawn(async move {
        while let Some(cmd) = session_rx.recv().await {
            match cmd {
                PeerCommand::UpdateImportPolicy { reply, .. } => {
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
                        peer_ip: addr,
                        peer_asn: None,
                        prefix_count: 0,
                        rejected_routes_retained: 0,
                        policy_reject_counts: None,
                        pre_policy_route_counts: None,
                        max_prefix: MaxPrefixState::default(),
                        negotiated_hold_time: Some(90),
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
                PeerCommand::Shutdown => break,
                _ => {}
            }
        }
        Ok(())
    });
    let handle = PeerHandle::from_parts(session_tx, task);

    let (_cmd_tx, cmd_rx) = mpsc::channel(16);
    let (rib_tx, _rib_rx) = mpsc::channel::<RibUpdate>(64);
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

    let failed = mgr
        .update_runtime_policies(addr, Some(deny_policy_chain()), None)
        .await;
    assert!(
        failed.is_err(),
        "first update should fail and leave pending retry intent: {failed:?}"
    );
    assert!(
        mgr.peers.get(&key(addr)).unwrap().pending_refresh,
        "failed update must set pending_refresh before deletion"
    );

    mgr.delete_peer(key(addr), false)
        .await
        .expect("peer deletion after failed update must complete");
    assert!(
        mgr.peers.is_empty(),
        "deleting the peer must drop the ManagedPeer that held pending retry state"
    );

    let retry_after_delete = mgr
        .update_runtime_policies(addr, Some(deny_policy_chain()), None)
        .await;
    assert!(
        retry_after_delete.is_ok(),
        "a queued or follow-up policy update for a peer deleted during the failure window \
         must no-op cleanly, not resurrect stale pending state: {retry_after_delete:?}"
    );
}

/// LAN-2512: a cohort member's session goes down and its actor exits as it
/// accepts the new export chain, so the real RIB sees its `PeerDown` before
/// the cohort command. The cohort commits for the registered members instead
/// of failing closed, and the member's bookkeeping holds the new chain: a
/// replacement session is spawned from `managed.export_policy`
/// (`notifications.rs`, `inbound.rs`), so it starts on the new policy.
#[expect(
    clippy::too_many_lines,
    reason = "the real-RIB registrations, the ending session and the cohort assertions form one interleaving"
)]
#[tokio::test]
async fn cohort_commits_when_a_member_session_ends_after_accepting() {
    use rustbgpd_api::peer_types::ResolvedPeerPolicy;
    use rustbgpd_transport::PeerCommand;
    use rustbgpd_wire::{Afi, Safi};

    let (_cmd_tx, cmd_rx) = mpsc::channel(16);
    let (rib_tx, rib_rx) = mpsc::channel::<RibUpdate>(64);
    let rib = tokio::spawn(
        rustbgpd_rib::RibManager::new(rib_rx, mpsc::channel(1).1, None, None, BgpMetrics::new())
            .run(),
    );
    let mut mgr = PeerManager::new(
        cmd_rx,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        BgpMetrics::new(),
        rib_tx.clone(),
        None,
    );
    let old = validation_policy_chain(ImportValidationDependency::Aspa);
    let next = deny_policy_chain();
    let peers: Vec<IpAddr> = (2..=4)
        .map(|octet| IpAddr::V4(Ipv4Addr::new(10, 0, 0, octet)))
        .collect();
    let ending = peers[2];
    let mut outbound = Vec::new();
    for (session_id, &peer) in (1..).zip(&peers) {
        let (outbound_tx, outbound_rx) = mpsc::channel(64);
        outbound.push(outbound_rx);
        rib_tx
            .send(RibUpdate::PeerUp {
                supersedes: None,
                peer: PeerId::from_addr(peer),
                session_id,
                peer_asn: 65002,
                peer_router_id: Ipv4Addr::UNSPECIFIED,
                outbound_tx,
                export_policy: Some(old.clone()),
                sendable_families: vec![(Afi::Ipv4, Safi::Unicast)],
                is_ebgp: true,
                route_reflector_client: false,
                orr_vantage: None,
                per_client_best: false,
                interpret_rfc1997: true,
                add_path_send_families: Vec::new(),
                negotiated_orf_recv: Vec::new(),
                negotiated_llgr_families: Vec::new(),
            })
            .await
            .unwrap();
        let handle = if peer == ending {
            // Report Established to the cohort probe; on the export command,
            // take the session down in the RIB, accept, and exit the actor.
            let inner = acking_policy_handle(peer, SessionState::Established);
            let (session_tx, mut session_rx) = mpsc::channel::<PeerCommand>(8);
            let down_tx = rib_tx.clone();
            let task = tokio::spawn(async move {
                let forward = inner.commands_sender();
                while let Some(cmd) = session_rx.recv().await {
                    let accepts_export = matches!(cmd, PeerCommand::UpdateExportPolicy { .. });
                    if accepts_export {
                        down_tx
                            .send(RibUpdate::PeerDown {
                                peer: PeerId::from_addr(peer),
                                session_id,
                            })
                            .await
                            .unwrap();
                    }
                    if forward.send(cmd).await.is_err() || accepts_export {
                        break;
                    }
                }
                drop(inner);
                Ok(())
            });
            PeerHandle::from_parts(session_tx, task)
        } else {
            acking_policy_handle(peer, SessionState::Established)
        };
        insert_test_managed_peer(&mut mgr, peer, handle, false);
        mgr.peers.get_mut(&key(peer)).unwrap().export_policy = Some(old.clone());
    }

    let result = mgr
        .apply_resolved_policy_snapshot(
            peers
                .iter()
                .map(|&address| ResolvedPeerPolicy {
                    address,
                    interface: None,
                    import_policy: None,
                    export_policy: Some(next.clone()),
                })
                .collect(),
        )
        .await;
    result.expect("a member that ended after accepting does not fail the cohort");
    for &peer in &peers {
        let managed = mgr.peers.get(&key(peer)).unwrap();
        assert_eq!(
            format!("{:?}", managed.export_policy),
            format!("{:?}", Some(next.clone())),
            "{peer}: bookkeeping (the replacement session's source) holds the new chain"
        );
        assert!(
            !managed.pending_export_apply,
            "{peer}: no export intent remains"
        );
    }
    drop(outbound);
    rib.abort();
}

/// The prefix the modeled remote of [`route_evaluating_session`] announces.
const WINDOW_PREFIX: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 7);

fn window_prefix() -> rustbgpd_wire::Prefix {
    rustbgpd_wire::Prefix::V4(rustbgpd_wire::Ipv4Prefix::new(WINDOW_PREFIX, 32))
}

/// How a [`route_evaluating_session`] misbehaves; the default answers every
/// command.
#[derive(Default)]
struct WindowSessionScript {
    /// Route Refreshes the session leaves unanswered before it answers
    /// again. Each one times out at the caller, as a live session that
    /// cannot keep up does.
    held_refreshes: AtomicUsize,
    /// Refuse every Route Refresh as a session that is no longer
    /// Established.
    refresh_not_established: bool,
    /// Answer this many state queries, then leave the rest unanswered.
    answered_queries: Option<usize>,
    /// Take the candidate import chain but lose the acknowledgement.
    lose_candidate_install_reply: bool,
}

/// A session that holds the import chain it was last given and evaluates the
/// one route its remote sends under it: accepted only under `candidate`. The
/// remote sends the route once, the moment the session takes `candidate` and
/// before it acknowledges that chain: an UPDATE that arrives while the
/// candidate import chain is live. Every Route Refresh the session sends makes
/// the remote send it again, which the session announces or withdraws under
/// its current chain. `script` makes it hold or refuse commands.
fn route_evaluating_session(
    peer_addr: IpAddr,
    session_id: u64,
    candidate: PolicyChain,
    rib_tx: mpsc::Sender<RibUpdate>,
    script: Arc<WindowSessionScript>,
) -> PeerHandle {
    use rustbgpd_transport::{PeerCommand, PeerCommandError};

    let evaluate = window_route_evaluation(peer_addr, session_id);
    let (session_tx, mut session_rx) = mpsc::channel::<PeerCommand>(8);
    let task = tokio::spawn(async move {
        let mut accepted = false;
        let mut answered_queries = 0usize;
        // Unanswered replies stay open, so the caller times out rather than
        // seeing a dropped reply (which reads as a session that ended).
        let mut held = Vec::new();
        let mut held_queries = Vec::new();
        while let Some(cmd) = session_rx.recv().await {
            match cmd {
                PeerCommand::QueryState { reply } => {
                    if script
                        .answered_queries
                        .is_some_and(|limit| answered_queries >= limit)
                    {
                        held_queries.push(reply);
                        continue;
                    }
                    answered_queries += 1;
                    let mut state = policy_test_peer_state(peer_addr, SessionState::Established);
                    state.negotiated_session = Some(test_negotiated_session(true));
                    let _ = reply.send(state);
                }
                PeerCommand::UpdateImportPolicy { policy, reply, .. } => {
                    accepted = policy.as_deref() == Some(&candidate);
                    if accepted {
                        rib_tx.send(evaluate(true)).await.unwrap();
                    }
                    if !(accepted && script.lose_candidate_install_reply) {
                        let _ = reply.send(Ok(()));
                    }
                }
                PeerCommand::UpdateExportPolicy { reply, .. } => {
                    let _ = reply.send(Ok(()));
                }
                PeerCommand::SendRouteRefresh { reply, .. } => {
                    if script.refresh_not_established {
                        let _ = reply.send(Err(PeerCommandError::NotEstablished));
                    } else if script
                        .held_refreshes
                        .try_update(Ordering::SeqCst, Ordering::SeqCst, |left| {
                            left.checked_sub(1)
                        })
                        .is_ok()
                    {
                        held.push(reply);
                    } else {
                        rib_tx.send(evaluate(accepted)).await.unwrap();
                        let _ = reply.send(Ok(()));
                    }
                }
                PeerCommand::Shutdown | PeerCommand::Stop { .. } | PeerCommand::CollisionDump => {
                    break;
                }
                _ => {}
            }
        }
        drop((held, held_queries));
        Ok(())
    });
    PeerHandle::from_parts(session_tx, task)
}

/// The session's evaluation of its remote's one route: announced when its
/// import chain accepts it, withdrawn otherwise.
fn window_route_evaluation(peer_addr: IpAddr, session_id: u64) -> impl Fn(bool) -> RibUpdate {
    let peer = PeerId::from_addr(peer_addr);
    let route = rustbgpd_rib::Route {
        prefix: window_prefix(),
        next_hop: peer_addr,
        link_local_next_hop: None,
        next_hop_scope: None,
        peer,
        attributes: rustbgpd_rib::AttrSet::new(vec![rustbgpd_wire::PathAttribute::Origin(
            rustbgpd_wire::Origin::Igp,
        )]),
        received_at: rustbgpd_rib::route::ReceivedAt::now(),
        origin_type: rustbgpd_rib::RouteOrigin::Ebgp,
        peer_router_id: Ipv4Addr::new(192, 0, 2, 1),
        is_stale: false,
        is_llgr_stale: false,
        path_id: 0,
        validation_state: rustbgpd_wire::RpkiValidation::NotFound,
        aspa_state: rustbgpd_wire::AspaValidation::Unknown,
        received_as_path: None,
        aspa_context: rustbgpd_rib::route::AspaContextId::DEFAULT,
    };
    move |accepted: bool| RibUpdate::RoutesReceived {
        peer,
        session_id,
        announced: if accepted {
            vec![route.clone()]
        } else {
            Vec::new()
        },
        withdrawn: if accepted {
            Vec::new()
        } else {
            vec![(window_prefix(), 0)]
        },
        flowspec_announced: Vec::new(),
        flowspec_withdrawn: Vec::new(),
        evpn_announced: Vec::new(),
        evpn_withdrawn: Vec::new(),
        validated_with: None,
    }
}

/// A real RIB behind a relay that refuses the forward export-policy RIB step
/// `refuse` selects and forwards every other command, so session-driven route
/// ingestion and the rollback's restore reach the real RIB in send order.
fn refusing_rib_relay(
    refuse: impl Fn(&RibUpdate) -> bool + Send + 'static,
) -> (mpsc::Sender<RibUpdate>, tokio::task::JoinHandle<()>) {
    let (relay_tx, mut relay_rx) = mpsc::channel::<RibUpdate>(64);
    let (real_tx, real_rx) = mpsc::channel::<RibUpdate>(64);
    tokio::spawn(
        rustbgpd_rib::RibManager::new(real_rx, mpsc::channel(1).1, None, None, BgpMetrics::new())
            .run(),
    );
    let relay = tokio::spawn(async move {
        while let Some(update) = relay_rx.recv().await {
            if !refuse(&update) {
                if real_tx.send(update).await.is_err() {
                    break;
                }
                continue;
            }
            match update {
                RibUpdate::ReplacePeerExportPolicy { reply, .. } => {
                    let _ = reply.send(Err(rustbgpd_rib::RibCommandError::internal(
                        "export replacement refused",
                    )));
                }
                RibUpdate::ReplacePeerExportPoliciesAuthoritatively { reply, .. } => {
                    let _ = reply.send(Err(rustbgpd_rib::RibCommandError::internal(
                        "export batch refused",
                    )));
                }
                RibUpdate::ReplacePeerExportPolicies { reply, .. } => {
                    let _ = reply.send(Err("export cohort refused".to_string()));
                }
                _ => unreachable!("the relay refuses only forward export-policy steps"),
            }
        }
    });
    (relay_tx, relay)
}

/// Register `peer`'s session with the RIB, as its `PeerUp` does.
pub(super) async fn register_rib_session(
    rib_tx: &mpsc::Sender<RibUpdate>,
    mgr: &PeerManager,
    peer: IpAddr,
    export_policy: Option<PolicyChain>,
) -> mpsc::Receiver<rustbgpd_rib::update::OutboundRouteUpdate> {
    register_rib_session_as(
        rib_tx,
        peer,
        mgr.peers[&key(peer)].session_id(),
        export_policy,
        &mgr.peers[&key(peer)].handle().rib_registration_state(),
        vec![(Afi::Ipv4, Safi::Unicast)],
    )
    .await
}

pub(super) async fn register_rib_session_as(
    rib_tx: &mpsc::Sender<RibUpdate>,
    peer: IpAddr,
    session_id: u64,
    export_policy: Option<PolicyChain>,
    publisher: &rustbgpd_transport::handle::RibRegistrationState,
    sendable_families: Vec<(Afi, Safi)>,
) -> mpsc::Receiver<rustbgpd_rib::update::OutboundRouteUpdate> {
    let (outbound_tx, outbound_rx) = mpsc::channel(64);
    publisher
        .send_test_lifecycle(
            rib_tx,
            RibUpdate::PeerUp {
                supersedes: None,
                peer: PeerId::from_addr(peer),
                session_id,
                peer_asn: 65002,
                peer_router_id: Ipv4Addr::new(192, 0, 2, 1),
                outbound_tx,
                export_policy,
                sendable_families,
                is_ebgp: true,
                route_reflector_client: false,
                orr_vantage: None,
                per_client_best: false,
                interpret_rfc1997: true,
                add_path_send_families: Vec::new(),
                negotiated_orf_recv: Vec::new(),
                negotiated_llgr_families: Vec::new(),
            },
        )
        .await
        .unwrap();
    outbound_rx
}

/// Whether the Loc-RIB holds `peer`'s route for [`WINDOW_PREFIX`].
async fn loc_rib_holds_window_route(rib_tx: &mpsc::Sender<RibUpdate>, peer: IpAddr) -> bool {
    let (reply, routes) = oneshot::channel();
    rib_tx
        .send(RibUpdate::QueryBestRoutes {
            deadline: tokio::time::Instant::now() + Duration::from_secs(5),
            reply,
        })
        .await
        .unwrap();
    routes
        .await
        .unwrap()
        .iter()
        .any(|route| route.peer == PeerId::from_addr(peer) && route.prefix == window_prefix())
}

/// The outcome of one snapshot over two Established peers, A and B, that
/// change import (deny-all to a permitting chain) and export, rolled back
/// after B's session took the candidate import chain and accepted a route
/// under it. Both start registered with the real RIB behind `rib_tx`; B's
/// session is a [`route_evaluating_session`] run by `script`.
struct WindowRollback {
    mgr: PeerManager,
    rib_tx: mpsc::Sender<RibUpdate>,
    relay: tokio::task::JoinHandle<()>,
    outbound: Vec<mpsc::Receiver<rustbgpd_rib::update::OutboundRouteUpdate>>,
    b: IpAddr,
    prior: (PolicyChain, PolicyChain),
    failure: super::super::policy::PolicySnapshotFailure,
}

impl WindowRollback {
    /// `cohort`: both peers share one export move, so they apply as a cohort
    /// whose RIB transition is refused. Otherwise their export targets differ,
    /// so the authoritative walk runs each as a batch of one, A's first, and
    /// B's batch is refused.
    async fn run(cohort: bool, script: &Arc<WindowSessionScript>) -> Self {
        use rustbgpd_api::peer_types::ResolvedPeerPolicy;

        let a = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
        let b = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 3));
        let (rib_tx, relay) = refusing_rib_relay(move |update| match update {
            RibUpdate::ReplacePeerExportPolicies { .. } => cohort,
            RibUpdate::ReplacePeerExportPoliciesAuthoritatively { replacements, .. } => {
                !cohort
                    && replacements
                        .iter()
                        .any(|replacement| replacement.peer == PeerId::from_addr(b))
            }
            _ => false,
        });
        let prior_import = deny_policy_chain();
        let candidate_import = validation_policy_chain(ImportValidationDependency::Rpki);
        let prior_export = distinct_deny_policy_chain(1);
        let (_cmd_tx, cmd_rx) = mpsc::channel(16);
        let mut mgr = PeerManager::new(
            cmd_rx,
            65001,
            Ipv4Addr::new(10, 0, 0, 1),
            None,
            None,
            BgpMetrics::new(),
            rib_tx.clone(),
            None,
        );
        insert_test_managed_peer(
            &mut mgr,
            a,
            acking_policy_handle(a, SessionState::Established),
            false,
        );
        let session_id = u64::try_from(mgr.peers.len()).unwrap() + 1;
        insert_test_managed_peer(
            &mut mgr,
            b,
            route_evaluating_session(
                b,
                session_id,
                candidate_import.clone(),
                rib_tx.clone(),
                Arc::clone(script),
            ),
            false,
        );
        assert_eq!(mgr.peers[&key(b)].session_id(), session_id);
        let mut outbound = Vec::new();
        for peer in [a, b] {
            let managed = mgr.peers.get_mut(&key(peer)).unwrap();
            managed.import_policy = Some(prior_import.clone());
            managed.export_policy = Some(prior_export.clone());
            outbound
                .push(register_rib_session(&rib_tx, &mgr, peer, Some(prior_export.clone())).await);
        }

        let targets = [(a, 2), (b, 3)]
            .into_iter()
            .map(|(address, depth)| ResolvedPeerPolicy {
                address,
                interface: None,
                import_policy: Some(candidate_import.clone()),
                export_policy: Some(distinct_deny_policy_chain(if cohort { 2 } else { depth })),
            })
            .collect();
        let failure = mgr
            .apply_resolved_policy_snapshot_classified(targets, true)
            .await
            .expect_err("the snapshot fails and rolls back");
        for peer in [a, b] {
            assert_eq!(
                mgr.peers[&key(peer)].import_policy.as_ref(),
                Some(&prior_import),
                "{peer} is rolled back to its prior import chain"
            );
        }
        Self {
            mgr,
            rib_tx,
            relay,
            outbound,
            b,
            prior: (prior_import, prior_export),
            failure,
        }
    }

    fn assert_failed_at(&self, step: &str) {
        assert!(
            self.failure.message().contains(step),
            "the snapshot failed at {step}: {}",
            self.failure.message()
        );
    }

    fn kind(&self) -> super::super::policy::PolicySnapshotFailureKind {
        self.failure.kind
    }

    async fn holds_window_route(&self) -> bool {
        loc_rib_holds_window_route(&self.rib_tx, self.b).await
    }

    /// The route the candidate import chain accepted is still held, the
    /// rollback is not reported exact, and B keeps its refresh obligation.
    async fn assert_obligation_kept(&self) {
        use super::super::policy::PolicySnapshotFailureKind;

        assert!(
            self.holds_window_route().await,
            "the route accepted under the candidate import chain is still held: \
             the rollback refresh that would remove it failed"
        );
        assert_eq!(
            self.kind(),
            PolicySnapshotFailureKind::CompensationAmbiguous,
            "a rollback that leaves a route the restored policy denies is not exact: {}",
            self.failure.message()
        );
        assert!(self.mgr.peers[&key(self.b)].pending_refresh);
    }

    /// Once B answers Route Refresh again, the retained obligation
    /// re-evaluates the route under the restored chain and removes it.
    async fn assert_obligation_heals(mut self, script: &WindowSessionScript) {
        script.held_refreshes.store(0, Ordering::SeqCst);
        let (prior_import, prior_export) = self.prior.clone();
        Box::pin(
            self.mgr
                .update_runtime_policies(self.b, Some(prior_import), Some(prior_export)),
        )
        .await
        .expect("the retry under the restored chains succeeds");
        assert!(
            !self.holds_window_route().await,
            "the retained refresh obligation re-evaluates the route under the restored chain"
        );
        assert!(!self.mgr.peers[&key(self.b)].pending_refresh);
        self.finish();
    }

    fn finish(self) {
        drop(self.outbound);
        drop(self.mgr);
        self.relay.abort();
    }
}

/// Every Route Refresh B is sent times out, the rollback's one retry too.
fn refresh_never_answers() -> Arc<WindowSessionScript> {
    Arc::new(WindowSessionScript {
        held_refreshes: AtomicUsize::new(usize::MAX),
        ..WindowSessionScript::default()
    })
}

/// The authoritative walk sends each export pair to the RIB as a batch. Peer
/// A's unit completes; peer B's session takes the candidate import chain and
/// accepts a route under it, then B's batch is refused and the walk rolls
/// back both peers. B's rollback Route Refresh times out, and so does its
/// retry.
#[tokio::test(start_paused = true)]
async fn failed_rollback_refresh_after_refused_batch_is_not_exact() {
    let script = refresh_never_answers();
    let rollback = WindowRollback::run(false, &script).await;
    rollback.assert_failed_at("export batch refused");
    rollback.assert_obligation_kept().await;
    rollback.assert_obligation_heals(&script).await;
}

/// Two peers share one export move and both change their import chain, so
/// they apply as a cohort: each session takes the candidate import chain
/// during setup, and peer B accepts a route under it. The cohort's RIB
/// transition is refused and the cohort rolls back. B's rollback Route
/// Refresh times out, and so does its retry.
#[tokio::test(start_paused = true)]
async fn failed_rollback_refresh_after_refused_cohort_is_not_exact() {
    let script = refresh_never_answers();
    let rollback = WindowRollback::run(true, &script).await;
    rollback.assert_failed_at("export cohort refused");
    rollback.assert_obligation_kept().await;
    rollback.assert_obligation_heals(&script).await;
}

/// B's first rollback Route Refresh times out on a live session and the
/// bounded retry is answered: the route is re-evaluated under the restored
/// chain and removed, and the rollback is exact.
///
/// Load-bearing: without the retry the first timeout fails the rollback.
#[tokio::test(start_paused = true)]
async fn rollback_refresh_retry_after_a_timeout_restores_exactly() {
    use super::super::policy::PolicySnapshotFailureKind;

    let script = Arc::new(WindowSessionScript {
        held_refreshes: AtomicUsize::new(1),
        ..WindowSessionScript::default()
    });
    let rollback = WindowRollback::run(false, &script).await;
    rollback.assert_failed_at("export batch refused");
    assert_eq!(
        rollback.kind(),
        PolicySnapshotFailureKind::FullyCompensated,
        "the retried refresh resolved the obligation: {}",
        rollback.failure.message()
    );
    assert!(!rollback.holds_window_route().await);
    assert!(!rollback.mgr.peers[&key(rollback.b)].pending_refresh);
    rollback.finish();
}

/// B's session takes the candidate import chain and accepts a route under it,
/// but its acknowledgement never arrives, so bookkeeping keeps the prior chain
/// and marks the install unknown; the walk rolls back there. B's rollback
/// Route Refresh then fails.
///
/// Load-bearing: the unknown install is the only sign that B's session ran
/// the candidate chain. Without it the rollback restores B's prior flags and
/// reports itself exact.
#[tokio::test(start_paused = true)]
async fn failed_rollback_refresh_after_unacknowledged_import_is_not_exact() {
    let script = Arc::new(WindowSessionScript {
        held_refreshes: AtomicUsize::new(usize::MAX),
        lose_candidate_install_reply: true,
        ..WindowSessionScript::default()
    });
    let rollback = WindowRollback::run(false, &script).await;
    rollback.assert_failed_at("import");
    rollback.assert_obligation_kept().await;
    rollback.assert_obligation_heals(&script).await;
}

/// B answers its forward state probe and nothing after it: the rollback's
/// probe and its retry time out, so B is not known down, and its Route
/// Refresh times out too.
///
/// Load-bearing: a timed-out probe is not proof the session is down. Treating
/// it as down skips the refresh and reports the rollback exact.
#[tokio::test(start_paused = true)]
async fn rollback_probe_timeout_does_not_skip_the_refresh_obligation() {
    let script = Arc::new(WindowSessionScript {
        held_refreshes: AtomicUsize::new(usize::MAX),
        // The import change's preflight qualification and B's forward probe;
        // the rollback probe goes unanswered.
        answered_queries: Some(2),
        ..WindowSessionScript::default()
    });
    let rollback = WindowRollback::run(false, &script).await;
    rollback.assert_failed_at("export batch refused");
    rollback.assert_obligation_kept().await;
    rollback.finish();
}

/// A refresh refusal is not a teardown receipt. The real RIB behind the
/// scripted session still holds the route accepted under NEW.
#[tokio::test(start_paused = true)]
async fn rollback_refresh_refused_without_confirmed_teardown_keeps_the_obligation() {
    let script = Arc::new(WindowSessionScript {
        refresh_not_established: true,
        ..WindowSessionScript::default()
    });
    let rollback = WindowRollback::run(false, &script).await;
    rollback.assert_failed_at("export batch refused");
    rollback.assert_obligation_kept().await;
    rollback.finish();
}

/// The preflight probe sees the peer down, and it comes up without Route
/// Refresh before its install. The session refuses the change itself, and
/// the walk reports that refusal as no mutation: no install, no retry intent,
/// no unknown-install marker.
///
/// Load-bearing: without the session's refusal the candidate is installed
/// and then rolled back after the failed refresh, leaving the window open.
#[tokio::test]
async fn import_edit_refused_by_a_session_that_came_up_after_the_preflight() {
    use rustbgpd_api::peer_types::ResolvedPeerPolicy;
    use rustbgpd_api::runtime_config_settlement::RuntimeConfigPolicyFailureCode;

    let (mut mgr, rib_rx) = rfc8212_status_manager();
    let rib = spawn_rfc8212_rib_stub(rib_rx, 0);
    let addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    let prior = validation_policy_chain(ImportValidationDependency::Rpki);
    let (installed, refreshes) =
        install_import_recording_peer_at(&mut mgr, &key(addr), false, 1, Some(prior.clone()));

    let failure = mgr
        .apply_resolved_policy_snapshot_classified(
            vec![ResolvedPeerPolicy {
                address: addr,
                interface: None,
                import_policy: Some(deny_policy_chain()),
                export_policy: None,
            }],
            false,
        )
        .await
        .expect_err("the session refuses the change");

    let installs = installed.lock().unwrap().len();
    assert_eq!(
        installs,
        0,
        "the session must never hold the candidate import chain ({})",
        failure.message()
    );
    assert_eq!(
        failure.code,
        RuntimeConfigPolicyFailureCode::PreflightRejected
    );
    assert_eq!(
        failure.kind,
        super::super::policy::PolicySnapshotFailureKind::RejectedNoEffect,
        "the refused only target changed nothing"
    );
    assert!(
        failure
            .message()
            .contains(&format!("rbgp neighbor {addr} disable")),
        "{}",
        failure.message()
    );
    assert_eq!(refreshes.load(Ordering::SeqCst), 0);
    let managed = mgr.peers.get(&key(addr)).unwrap();
    assert_eq!(managed.import_policy, Some(prior));
    assert!(
        !managed.pending_refresh
            && !managed.pending_export_apply
            && !managed.import_install_unknown,
        "a refused install owes nothing"
    );

    drop(mgr);
    rib.await.unwrap();
}

/// A scoped link-local neighbor's remedy names it as `rbgp` addresses it, so
/// the command disables that neighbor and not another one on the address.
#[tokio::test]
async fn import_refusal_remedy_names_a_scoped_neighbor() {
    use rustbgpd_api::peer_types::ResolvedPeerPolicy;

    let (mut mgr, rib_rx) = rfc8212_status_manager();
    let rib = spawn_rfc8212_rib_stub(rib_rx, 0);
    let addr: IpAddr = "fe80::1".parse().unwrap();
    let peer_key = PeerKey::new(addr, Some("eth0".to_string()));
    let (installed, _refreshes) = install_import_recording_peer_at(
        &mut mgr,
        &peer_key,
        false,
        0,
        Some(validation_policy_chain(ImportValidationDependency::Rpki)),
    );

    let err = mgr
        .apply_resolved_policy_snapshot(vec![ResolvedPeerPolicy {
            address: addr,
            interface: Some("eth0".to_string()),
            import_policy: Some(deny_policy_chain()),
            export_policy: None,
        }])
        .await
        .unwrap_err();
    assert!(
        err.contains("rbgp neighbor fe80::1%eth0 disable"),
        "the remedy must name the scoped neighbor: {err}"
    );
    assert_eq!(installed.lock().unwrap().len(), 0);

    drop(mgr);
    rib.await.unwrap();
}

/// A generation or API rollback replays captured priors. A peer that took
/// the candidate and then reconnected without Route Refresh still gets its
/// prior chain back: the restore is not qualified, and its install is a
/// restore the session never refuses. The peer cannot be asked to resend its
/// routes under that chain, so its session is reset once the chain is
/// installed, and the restore is exact.
///
/// Load-bearing: replaying the priors as a forward apply rejects the restore
/// at the preflight, and the candidate stays active after the rollback;
/// leaving the refresh failure unanswered leaves the restore ambiguous.
#[tokio::test]
async fn restore_replay_resets_a_peer_without_route_refresh() {
    use rustbgpd_api::peer_types::ResolvedPeerPolicy;

    let (mut mgr, rib_rx) = rfc8212_status_manager();
    let rib = spawn_rfc8212_rib_stub(rib_rx, 0);
    let addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    let prior = validation_policy_chain(ImportValidationDependency::Rpki);
    // The peer runs the candidate the failed generation installed.
    let (installed, _refreshes, resets) =
        install_reset_recording_peer_at(&mut mgr, &key(addr), false, 0, Some(deny_policy_chain()));

    let reset = mgr
        .restore_resolved_policy_snapshot(
            vec![ResolvedPeerPolicy {
                address: addr,
                interface: None,
                import_policy: Some(prior.clone()),
                export_policy: None,
            }],
            false,
            OperatorReadAdmission::Served,
        )
        .await
        .unwrap_or_else(|failure| panic!("the reset makes the restore exact: {failure:?}"))
        .reset_sessions;
    session_drained(&mgr, addr).await;

    assert_eq!(reset, vec![key(addr)]);
    assert_eq!(
        *installed.lock().unwrap(),
        vec![Some(prior.clone())],
        "only the prior chain is installed"
    );
    assert_eq!(
        *resets.lock().unwrap(),
        vec![1],
        "one reset, after the prior chain was installed"
    );
    let managed = &mgr.peers[&key(addr)];
    assert_eq!(managed.import_policy, Some(prior));
    assert!(!managed.pending_refresh, "the reset owes no refresh");

    drop(mgr);
    rib.await.unwrap();
}

/// A config transaction's live apply moves a peer's import chain; the peer
/// then reconnects without Route Refresh, and the transaction's publication
/// fails. The rollback command restores the prior chain on that peer: a
/// restore is not qualified, so the capability loss cannot keep the
/// candidate installed. The peer cannot be asked to resend its routes, so its
/// session is reset after the prior chain is installed, and the reply names
/// it.
///
/// The capability is lost when the forward apply's own Route Refresh is
/// answered, so the rollback always observes it. Load-bearing: rolling back
/// through the forward `ApplyPolicyImpactSnapshot` rejects the restore at
/// its preflight, and the candidate stays installed.
#[tokio::test]
async fn config_rollback_resets_the_peer_that_lost_route_refresh() {
    use rustbgpd_api::peer_types::ResolvedPeerPolicy;

    let (mut mgr, rib_rx) = rfc8212_status_manager();
    let rib = spawn_rfc8212_rib_stub(rib_rx, 0);
    let addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    let prior = validation_policy_chain(ImportValidationDependency::Rpki);
    let candidate = deny_policy_chain();
    let installed = InstalledImports::default();
    let refreshes = Arc::new(AtomicUsize::new(0));
    let resets = ResetLog::default();
    insert_test_managed_peer(
        &mut mgr,
        addr,
        import_recording_handle(
            addr,
            true,
            0,
            true,
            Some(prior.clone()),
            Arc::clone(&installed),
            Arc::clone(&refreshes),
            Arc::clone(&resets),
        ),
        false,
    );
    mgr.peers.get_mut(&key(addr)).unwrap().import_policy = Some(prior.clone());

    let (reply, response) = oneshot::channel();
    let _ = Box::pin(
        mgr.dispatch_command(PeerManagerCommand::ApplyPolicyImpactSnapshot {
            static_targets: vec![ResolvedPeerPolicy {
                address: addr,
                interface: None,
                import_policy: Some(candidate.clone()),
                export_policy: None,
            }],
            dynamic_ranges: Vec::new(),
            reply,
        }),
    )
    .await;
    let priors = response
        .await
        .unwrap()
        .expect("the forward apply takes the candidate");
    assert_eq!(refreshes.load(Ordering::SeqCst), 1);
    assert_eq!(*installed.lock().unwrap(), vec![Some(candidate.clone())]);
    assert!(
        resets.lock().unwrap().is_empty(),
        "a forward apply resets nothing"
    );

    let (reply, response) = oneshot::channel();
    let _ = Box::pin(
        mgr.dispatch_command(PeerManagerCommand::RestoreResolvedPolicySnapshot {
            priors,
            dynamic_ranges: Vec::new(),
            reply,
        }),
    )
    .await;
    let outcome = response.await.unwrap();
    session_drained(&mgr, addr).await;

    assert_eq!(
        *installed.lock().unwrap(),
        vec![Some(candidate), Some(prior.clone())],
        "the rollback reinstalls the prior chain: {outcome:?}"
    );
    assert_eq!(
        *resets.lock().unwrap(),
        vec![2],
        "one reset, after the prior chain was installed: {outcome:?}"
    );
    assert_eq!(
        outcome.map(|restored| restored.reset_sessions),
        Ok(vec![key(addr)])
    );
    assert_eq!(mgr.peers[&key(addr)].import_policy, Some(prior));

    drop(mgr);
    rib.await.unwrap();
}

/// Only a restore that owes an import re-evaluation resets a session. An
/// export-only restore on a peer without Route Refresh requests no refresh
/// and resets nothing.
#[tokio::test]
async fn export_only_restore_resets_no_session() {
    use rustbgpd_api::peer_types::ResolvedPeerPolicy;

    let (mut mgr, rib_rx) = rfc8212_status_manager();
    let rib = spawn_rfc8212_rib_stub(rib_rx, 0);
    let addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    let import = validation_policy_chain(ImportValidationDependency::Rpki);
    let (installed, _refreshes, resets) =
        install_reset_recording_peer_at(&mut mgr, &key(addr), false, 0, Some(import.clone()));

    let reset = mgr
        .restore_resolved_policy_snapshot(
            vec![ResolvedPeerPolicy {
                address: addr,
                interface: None,
                import_policy: Some(import),
                export_policy: Some(deny_policy_chain()),
            }],
            false,
            OperatorReadAdmission::Served,
        )
        .await
        .unwrap_or_else(|failure| panic!("an export-only restore completes: {failure:?}"))
        .reset_sessions;
    session_drained(&mgr, addr).await;

    assert_eq!(reset, Vec::<PeerKey>::new());
    assert!(installed.lock().unwrap().is_empty(), "no import install");
    assert!(resets.lock().unwrap().is_empty());

    drop(mgr);
    rib.await.unwrap();
}

/// A restore whose peers differ: the one with Route Refresh is refreshed, and
/// only the one without it is reset.
#[tokio::test]
async fn restore_resets_only_the_peer_without_route_refresh() {
    use rustbgpd_api::peer_types::ResolvedPeerPolicy;

    let (mut mgr, rib_rx) = rfc8212_status_manager();
    let rib = spawn_rfc8212_rib_stub(rib_rx, 0);
    let capable = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    let incapable = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 3));
    let prior = validation_policy_chain(ImportValidationDependency::Rpki);
    let (capable_installs, capable_refreshes, capable_resets) = install_reset_recording_peer_at(
        &mut mgr,
        &key(capable),
        true,
        0,
        Some(deny_policy_chain()),
    );
    let (incapable_installs, _, incapable_resets) = install_reset_recording_peer_at(
        &mut mgr,
        &key(incapable),
        false,
        0,
        Some(deny_policy_chain()),
    );

    let reset = mgr
        .restore_resolved_policy_snapshot(
            [capable, incapable]
                .into_iter()
                .map(|address| ResolvedPeerPolicy {
                    address,
                    interface: None,
                    import_policy: Some(prior.clone()),
                    export_policy: None,
                })
                .collect(),
            false,
            OperatorReadAdmission::Served,
        )
        .await
        .unwrap_or_else(|failure| panic!("the restore completes: {failure:?}"))
        .reset_sessions;
    session_drained(&mgr, capable).await;
    session_drained(&mgr, incapable).await;

    assert_eq!(reset, vec![key(incapable)]);
    assert_eq!(*capable_installs.lock().unwrap(), vec![Some(prior.clone())]);
    assert_eq!(capable_refreshes.load(Ordering::SeqCst), 1);
    assert!(
        capable_resets.lock().unwrap().is_empty(),
        "a peer with Route Refresh is refreshed, not reset"
    );
    assert_eq!(*incapable_installs.lock().unwrap(), vec![Some(prior)]);
    assert_eq!(*incapable_resets.lock().unwrap(), vec![1]);

    drop(mgr);
    rib.await.unwrap();
}

/// A forward edit is never answered with a reset: an import change for an
/// Established peer without Route Refresh is still refused by the
/// preflight, with nothing installed.
#[tokio::test]
async fn forward_import_edit_without_route_refresh_is_refused_not_reset() {
    use rustbgpd_api::peer_types::ResolvedPeerPolicy;

    let (mut mgr, rib_rx) = rfc8212_status_manager();
    let rib = spawn_rfc8212_rib_stub(rib_rx, 0);
    let addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    let (installed, _refreshes, resets) = install_reset_recording_peer_at(
        &mut mgr,
        &key(addr),
        false,
        0,
        Some(validation_policy_chain(ImportValidationDependency::Rpki)),
    );

    let error = mgr
        .apply_resolved_policy_snapshot(vec![ResolvedPeerPolicy {
            address: addr,
            interface: None,
            import_policy: Some(deny_policy_chain()),
            export_policy: None,
        }])
        .await
        .expect_err("the preflight refuses the edit");
    session_drained(&mgr, addr).await;

    assert!(
        error.contains(&format!("rbgp neighbor {addr} disable")),
        "{error}"
    );
    assert!(installed.lock().unwrap().is_empty());
    assert!(resets.lock().unwrap().is_empty(), "{error}");

    drop(mgr);
    rib.await.unwrap();
}

/// A restore whose session reset is not admitted, because the session task
/// ended after answering its refresh, stays ambiguous: the session may keep
/// what it accepted under the candidate chain.
#[tokio::test]
async fn restore_whose_reset_is_not_admitted_stays_ambiguous() {
    use super::super::policy::PolicySnapshotFailureKind;
    use rustbgpd_api::peer_types::ResolvedPeerPolicy;
    use rustbgpd_transport::{PeerCommand, PeerCommandError};

    let (mut mgr, rib_rx) = rfc8212_status_manager();
    let rib = spawn_rfc8212_rib_stub(rib_rx, 0);
    let addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    let prior = validation_policy_chain(ImportValidationDependency::Rpki);
    let (session_tx, mut session_rx) = mpsc::channel::<PeerCommand>(8);
    let task = tokio::spawn(async move {
        while let Some(command) = session_rx.recv().await {
            match command {
                PeerCommand::QueryState { reply } => {
                    let mut state = policy_test_peer_state(addr, SessionState::Established);
                    state.negotiated_session = Some(test_negotiated_session(false));
                    let _ = reply.send(state);
                }
                PeerCommand::UpdateImportPolicy { reply, .. }
                | PeerCommand::UpdateExportPolicy { reply, .. } => {
                    let _ = reply.send(Ok(()));
                }
                // The session ends after answering, so the reset finds no
                // receiver.
                PeerCommand::SendRouteRefresh { reply, .. } => {
                    let _ = reply.send(Err(PeerCommandError::RouteRefreshUnsupported));
                    break;
                }
                _ => {}
            }
        }
        Ok(())
    });
    insert_test_managed_peer(
        &mut mgr,
        addr,
        PeerHandle::from_parts(session_tx, task),
        false,
    );
    mgr.peers.get_mut(&key(addr)).unwrap().import_policy = Some(deny_policy_chain());

    let failure = mgr
        .restore_resolved_policy_snapshot(
            vec![ResolvedPeerPolicy {
                address: addr,
                interface: None,
                import_policy: Some(prior),
                export_policy: None,
            }],
            false,
            OperatorReadAdmission::Served,
        )
        .await
        .expect_err("a reset that is not admitted is not a completed restore");

    assert_eq!(
        failure.kind,
        PolicySnapshotFailureKind::CompensationAmbiguous
    );
    assert!(
        failure.message().contains("session reset"),
        "{}",
        failure.message()
    );

    drop(mgr);
    rib.await.unwrap();
}

/// A forward walk compensates a peer that took the candidate while down and
/// came up without Route Refresh: its prior chain is restored and, since it
/// cannot be asked to resend what it accepted under the candidate, its
/// session is reset. Before, a refusal by a peer without Route Refresh
/// counted as nothing remaining, and the edit reported full compensation
/// while that peer kept the routes the candidate accepted.
///
/// A is Idle for the preflight probe, its install and its own post-install
/// probe, and Established without Route Refresh from its compensation on. B
/// is Established without Route Refresh at its install, which its session
/// refuses, so the walk compensates A.
#[tokio::test]
async fn forward_compensation_resets_a_peer_that_came_up_without_route_refresh() {
    use super::super::policy::PolicySnapshotFailureKind;
    use rustbgpd_api::peer_types::ResolvedPeerPolicy;

    let (mut mgr, rib_rx) = rfc8212_status_manager();
    let rib = spawn_rfc8212_rib_stub(rib_rx, 0);
    let a = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    let b = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 3));
    let prior = validation_policy_chain(ImportValidationDependency::Rpki);
    let candidate = deny_policy_chain();
    let (a_installs, _, a_resets) =
        install_reset_recording_peer_at(&mut mgr, &key(a), false, 2, Some(prior.clone()));
    let (b_installs, _, b_resets) =
        install_reset_recording_peer_at(&mut mgr, &key(b), false, 1, Some(prior.clone()));

    let failure = mgr
        .apply_resolved_policy_snapshot_classified(
            [a, b]
                .into_iter()
                .map(|address| ResolvedPeerPolicy {
                    address,
                    interface: None,
                    import_policy: Some(candidate.clone()),
                    export_policy: None,
                })
                .collect(),
            false,
        )
        .await
        .expect_err("B refuses the candidate");
    session_drained(&mgr, a).await;
    session_drained(&mgr, b).await;

    assert_eq!(
        *a_installs.lock().unwrap(),
        vec![Some(candidate), Some(prior.clone())],
        "{}",
        failure.message()
    );
    assert_eq!(
        *a_resets.lock().unwrap(),
        vec![2],
        "A is reset after its prior chain is installed: {}",
        failure.message()
    );
    assert_eq!(failure.kind, PolicySnapshotFailureKind::FullyCompensated);
    assert!(
        failure
            .message()
            .contains(&format!("restored import policy: {a}")),
        "{}",
        failure.message()
    );
    assert!(b_installs.lock().unwrap().is_empty());
    assert!(b_resets.lock().unwrap().is_empty());
    let managed = &mgr.peers[&key(a)];
    assert_eq!(managed.import_policy, Some(prior));
    assert!(!managed.pending_refresh, "{}", failure.message());

    drop(mgr);
    rib.await.unwrap();
}

/// The owned hot update's probe sees the peer down; the session comes up
/// without Route Refresh and refuses the install. Nothing changed, so the
/// update is `RejectedNoEffect`, not known divergence that would fence a
/// sequential reload.
#[tokio::test]
async fn owned_hot_update_refused_after_its_probe_has_no_effect() {
    use rustbgpd_api::peer_types::{OwnedHotUpdatePeerOutcome, PeerLifecycleError};

    let (mut mgr, rib_rx) = rfc8212_status_manager();
    let rib = spawn_rfc8212_rib_stub(rib_rx, 0);
    let addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    let prior = validation_policy_chain(ImportValidationDependency::Rpki);
    let (installed, _refreshes) =
        install_import_recording_peer_at(&mut mgr, &key(addr), false, 1, Some(prior.clone()));
    let mut config = make_config(addr, 65002);
    config.import_policy = Some(deny_policy_chain());

    let outcome = mgr.hot_update_peer_owned(config).await;
    assert!(
        matches!(
            outcome,
            OwnedHotUpdatePeerOutcome::RejectedNoEffect(PeerLifecycleError::Precondition(ref message))
                if message.contains("did not negotiate Route Refresh")
        ),
        "a refused install must report no effect: {outcome:?}"
    );
    assert_eq!(installed.lock().unwrap().len(), 0);
    let managed = &mgr.peers[&key(addr)];
    assert_eq!(managed.import_policy, Some(prior));
    assert!(!managed.pending_refresh && !managed.import_install_unknown);

    drop(mgr);
    rib.await.unwrap();
}

/// The owned policy RPC: the walk's only target is refused by its session
/// after the preflight probe saw it down. Nothing was installed, so the
/// mutation is `RejectedNoEffect` (`FAILED_PRECONDITION`), not a compensated
/// failure that the RPC would report as INTERNAL.
#[tokio::test]
async fn owned_import_edit_refused_after_the_preflight_has_no_effect() {
    use rustbgpd_api::peer_types::{
        CatalogMutationError, ConfigEvent, NamedPolicyDefinition, OwnedCatalogMutationOutcome,
        PolicyStatementDefinition,
    };

    let (mut mgr, rib_rx) = rfc8212_status_manager();
    let rib = spawn_rfc8212_rib_stub(rib_rx, 0);
    let addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5));
    mgr.current_config.global.ebgp_requires_policy = Some(false);
    mgr.current_config.policy.import_chain.clear();
    mgr.current_config.policy.export_chain.clear();
    *mgr.current_config.neighbors = vec![config_neighbor(addr, 65002)];
    let setup = mgr
        .apply_policy_change_owned(
            ConfigEvent::SetPolicy {
                name: "edge-in".to_string(),
                definition: NamedPolicyDefinition {
                    default_action: "deny".to_string(),
                    statements: Vec::<PolicyStatementDefinition>::new(),
                },
                ack: None,
            },
            None,
        )
        .await;
    assert!(matches!(setup, OwnedCatalogMutationOutcome::Success));

    let (installed, _refreshes) =
        install_import_recording_peer_at(&mut mgr, &key(addr), false, 1, None);
    let outcome = mgr
        .apply_policy_change_owned(
            ConfigEvent::SetGlobalImportChain {
                policy_names: vec!["edge-in".to_string()],
                ack: None,
            },
            None,
        )
        .await;
    assert!(
        matches!(
            outcome,
            OwnedCatalogMutationOutcome::RejectedNoEffect(
                CatalogMutationError::FailedPrecondition(_)
            )
        ),
        "a refused only target must report no effect: {outcome:?}"
    );
    assert_eq!(installed.lock().unwrap().len(), 0);
    assert_eq!(mgr.current_config.policy.import_chain.len(), 0);

    drop(mgr);
    rib.await.unwrap();
}

/// The other half of the no-effect rule: a target refused after an earlier
/// target was changed still compensates that earlier target, and the refused
/// one is left out of the rollback it never needed.
#[tokio::test]
async fn import_edit_refused_after_an_applied_target_still_compensates() {
    use super::super::policy::PolicySnapshotFailureKind;
    use rustbgpd_api::peer_types::ResolvedPeerPolicy;

    let (mut mgr, rib_rx) = rfc8212_status_manager();
    let rib = spawn_rfc8212_rib_stub(rib_rx, 0);
    let capable = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    let racing = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 3));
    let prior = validation_policy_chain(ImportValidationDependency::Rpki);
    let (capable_installed, _) =
        install_import_recording_peer_at(&mut mgr, &key(capable), true, 0, Some(prior.clone()));
    let (racing_installed, _) =
        install_import_recording_peer_at(&mut mgr, &key(racing), false, 1, Some(prior.clone()));
    let target = |address| ResolvedPeerPolicy {
        address,
        interface: None,
        import_policy: Some(deny_policy_chain()),
        export_policy: None,
    };

    let failure = mgr
        .apply_resolved_policy_snapshot_classified(vec![target(capable), target(racing)], false)
        .await
        .expect_err("the racing peer refuses the change");
    assert_eq!(
        failure.kind,
        PolicySnapshotFailureKind::FullyCompensated,
        "{}",
        failure.message()
    );
    assert_eq!(
        *capable_installed.lock().unwrap(),
        vec![Some(deny_policy_chain()), Some(prior.clone())]
    );
    assert_eq!(racing_installed.lock().unwrap().len(), 0);
    for peer in [capable, racing] {
        assert_eq!(mgr.peers[&key(peer)].import_policy, Some(prior.clone()));
    }

    drop(mgr);
    rib.await.unwrap();
}

/// Both duties are left from one earlier update: the session accepted both
/// chains, but the RIB refused its replacement before any import refresh.
/// In the next snapshot the two directions independently stay OLD or change.
#[tokio::test(start_paused = true)]
async fn compensated_snapshot_settles_prior_work_under_the_restored_chains() {
    use super::super::policy::PolicySnapshotFailureKind;
    use rustbgpd_api::peer_types::ResolvedPeerPolicy;
    use rustbgpd_policy::{Policy, PolicyAction};

    for (change_import, change_export, can_refresh) in [
        (false, false, true),
        (true, false, true),
        (false, true, true),
        (false, false, false),
    ] {
        let (mut mgr, _unused) = rfc8212_status_manager();
        let refuse_first = AtomicBool::new(true);
        let (rib, relay) = refusing_rib_relay(move |msg| {
            matches!(msg, RibUpdate::ReplacePeerExportPolicy { .. })
                && refuse_first.swap(false, Ordering::SeqCst)
        });
        mgr.rib_tx = rib.clone();
        let p = IpAddr::from([10, 0, 0, 2]);
        let q = IpAddr::from([10, 0, 0, 3]);
        let (installed, refreshes) = install_import_recording_peer_at(
            &mut mgr,
            &key(p),
            can_refresh,
            1,
            Some(deny_policy_chain()),
        );
        let old_import = validation_policy_chain(ImportValidationDependency::Rpki);
        let old_export = PolicyChain::new(vec![Policy {
            entries: Vec::new(),
            default_action: PolicyAction::Permit,
        }]);
        mgr.update_runtime_policies(p, Some(old_import.clone()), None)
            .await
            .expect("down session accepts the import for its next establishment");
        rib.send(RibUpdate::SetPeerExportEncoder {
            peer: PeerId::from_addr(p),
            session_id: mgr.peers[&key(p)].session_id(),
            encoder: Arc::new(crate::test_support::AnyExport),
        })
        .await
        .unwrap();
        let client = register_rib_session(&rib, &mgr, p, None).await;
        let earlier = mgr
            .update_runtime_policies(p, Some(old_import.clone()), Some(old_export.clone()))
            .await
            .unwrap_err();
        assert!(earlier.contains("replacement refused"), "{earlier}");
        assert!(mgr.peers[&key(p)].pending_refresh && mgr.peers[&key(p)].pending_export_apply);
        assert_eq!(refreshes.load(Ordering::SeqCst), 0);

        let (q_installs, _) =
            install_import_recording_peer_at(&mut mgr, &key(q), false, 1, Some(old_import.clone()));
        let candidate = |changed, old: &PolicyChain| {
            Some(if changed {
                deny_policy_chain()
            } else {
                old.clone()
            })
        };
        let p_target = ResolvedPeerPolicy {
            address: p,
            interface: None,
            import_policy: candidate(change_import, &old_import),
            export_policy: candidate(change_export, &old_export),
        };
        let q_target = ResolvedPeerPolicy {
            address: q,
            interface: None,
            import_policy: Some(deny_policy_chain()),
            export_policy: None,
        };
        let failure = mgr
            .apply_resolved_policy_snapshot_classified(vec![p_target, q_target], true)
            .await
            .unwrap_err();
        assert_eq!(
            failure.kind,
            PolicySnapshotFailureKind::FullyCompensated,
            "{}",
            failure.message()
        );
        assert!(q_installs.lock().unwrap().is_empty());
        assert_eq!(mgr.peers[&key(q)].import_policy, Some(old_import.clone()));
        let managed = &mgr.peers[&key(p)];
        assert_eq!(managed.pending_refresh, !can_refresh);
        assert!(!managed.pending_export_apply);
        assert_eq!(managed.import_policy, Some(old_import.clone()));
        assert_eq!(managed.export_policy, Some(old_export.clone()));
        let old = Some(old_import);
        let expected_installs = if change_import {
            vec![old.clone(), Some(deny_policy_chain()), old]
        } else {
            vec![old]
        };
        assert_eq!(*installed.lock().unwrap(), expected_installs);
        assert_eq!(
            refreshes.load(Ordering::SeqCst),
            usize::from(can_refresh) + usize::from(change_import)
        );
        assert_prior_export_serves_client(&mgr, p, q, &old_export, client).await;
        relay.abort();
    }
}

async fn assert_prior_export_serves_client(
    mgr: &PeerManager,
    target: IpAddr,
    source: IpAddr,
    expected: &PolicyChain,
    mut client: mpsc::Receiver<rustbgpd_rib::update::OutboundRouteUpdate>,
) {
    let (reply, received) = oneshot::channel();
    mgr.rib_tx
        .send(RibUpdate::QueryInstalledExportChain {
            peer: PeerId::from_addr(target),
            reply,
        })
        .await
        .unwrap();
    assert_eq!(
        received.await.unwrap().unwrap().chain,
        Some(expected.compiled_shared())
    );

    let _source = register_rib_session(&mgr.rib_tx, mgr, source, None).await;
    let evaluate = window_route_evaluation(source, mgr.peers[&key(source)].session_id());
    mgr.rib_tx.send(evaluate(true)).await.unwrap();
    tokio::time::timeout(Duration::from_secs(2), async {
        while let Some(update) = client.recv().await {
            if update
                .announce
                .iter()
                .any(|row| row.prefix == window_prefix())
            {
                return;
            }
        }
        panic!("registered client's outbound channel closed");
    })
    .await
    .expect("OLD export permits the new prefix");
}

/// The peer table iterates in hash order; a refused edit must not depend on it.
#[tokio::test]
async fn catalog_targets_apply_in_neighbor_order() {
    let mut mgr = dynamic_test_manager();
    let peers: Vec<PeerKey> = (1..=16)
        .map(|n| PeerKey::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, n)), None))
        .collect();
    for (session_id, peer) in (1..).zip(&peers) {
        let handle = fake_peer_handle(
            peer.address,
            SessionState::Established,
            None,
            Arc::default(),
        );
        insert_test_dynamic_managed_peer(
            &mut mgr,
            peer.address,
            session_id,
            handle,
            true,
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0)),
            24,
            "ix-members",
        );
    }
    let live = mgr.peers.keys().cloned();
    let targets = mgr
        .resolve_catalog_targets(&mgr.current_config, live, None)
        .unwrap();
    let applied: Vec<_> = targets
        .iter()
        .map(|target| PeerKey::new(target.address, target.interface.clone()))
        .collect();
    assert_eq!(applied, peers);
}

/// The first of two reloads denies every route, and its events go out in
/// pages. The manager gives up on the second one while the RIB works on it.
/// The rollback waits for the end of that reload and moves the clients back.
/// Both read the table a few times, and neither waits for the events, which
/// take pages for each client.
#[expect(
    clippy::too_many_lines,
    reason = "the real RIB, its relay, both reloads and the rollback form one sequence"
)]
#[tokio::test(start_paused = true)]
async fn the_rollback_of_a_reload_does_not_wait_for_events() {
    use crate::peer_manager::policy::PolicySnapshotFailureKind;

    const ROUTES: u32 = 12 * 1024;
    let permit = |policies| {
        PolicyChain::new(vec![
            rustbgpd_policy::Policy {
                entries: Vec::new(),
                default_action: rustbgpd_policy::PolicyAction::Permit,
            };
            policies
        ])
    };
    let (real_tx, real_rx) = mpsc::channel::<RibUpdate>(64);
    // The actor yields after each page, so its polls count the pages.
    let polls = Arc::new(AtomicUsize::new(0));
    let polled = Arc::clone(&polls);
    let mut run = Box::pin(
        rustbgpd_rib::RibManager::new(real_rx, mpsc::channel(1).1, None, None, BgpMetrics::new())
            .run(),
    );
    tokio::spawn(std::future::poll_fn(move |cx| {
        polled.fetch_add(1, Ordering::SeqCst);
        run.as_mut().poll(cx)
    }));
    let (rib_tx, mut relay_rx) = mpsc::channel::<RibUpdate>(64);
    let expire = Arc::new(AtomicBool::new(false));
    let restore_at = Arc::new(AtomicUsize::new(0));
    let relay = {
        let (expire, restore_at) = (Arc::clone(&expire), Arc::clone(&restore_at));
        let polls = Arc::clone(&polls);
        tokio::spawn(async move {
            while let Some(mut update) = relay_rx.recv().await {
                if let RibUpdate::PeerUp {
                    per_client_best,
                    outbound_tx,
                    ..
                } = &mut update
                {
                    *per_client_best = true;
                    // Room for a whole table, which one turn sends.
                    let (table_tx, mut table) = mpsc::channel(4096);
                    *outbound_tx = table_tx;
                    tokio::spawn(async move { while table.recv().await.is_some() {} });
                }
                // A preparation would give the events time to go out.
                if expire.load(Ordering::SeqCst)
                    && let RibUpdate::PrepareExportPolicyDestination { reply, .. } = update
                {
                    let _ = reply.send(Err("no preparation".to_string()));
                    continue;
                }
                if matches!(update, RibUpdate::RestorePeerExportPolicies { .. }) {
                    restore_at.store(polls.load(Ordering::SeqCst), Ordering::SeqCst);
                }
                let expires = expire.load(Ordering::SeqCst)
                    && matches!(
                        update,
                        RibUpdate::ReplacePeerExportPoliciesAuthoritatively { .. }
                    );
                real_tx.send(update).await.unwrap();
                if expires {
                    tokio::task::yield_now().await;
                    tokio::time::advance(RIB_BATCH_REPLY_TIMEOUT + Duration::from_millis(1)).await;
                }
            }
        })
    };
    let (_cmd_tx, cmd_rx) = mpsc::channel(16);
    let mut mgr = PeerManager::new(
        cmd_rx,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        BgpMetrics::new(),
        rib_tx.clone(),
        None,
    );
    let clients: Vec<IpAddr> = (2..=17)
        .map(|octet| IpAddr::V4(Ipv4Addr::new(10, 0, 0, octet)))
        .collect();
    for &peer in &clients {
        let handle = acking_policy_handle(peer, SessionState::Established);
        insert_test_managed_peer(&mut mgr, peer, handle, false);
        mgr.peers.get_mut(&key(peer)).unwrap().export_policy = Some(permit(1));
        rib_tx
            .send(RibUpdate::SetPeerExportEncoder {
                peer: PeerId::from_addr(peer),
                session_id: mgr.peers[&key(peer)].session_id(),
                encoder: Arc::new(crate::test_support::AnyExport),
            })
            .await
            .unwrap();
        register_rib_session(&rib_tx, &mgr, peer, Some(permit(1))).await;
    }
    let source = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 100));
    let _source = register_rib_session_as(
        &rib_tx,
        source,
        1,
        Some(permit(1)),
        &rustbgpd_transport::handle::RibRegistrationState::default(),
        Vec::new(),
    )
    .await;
    let mut update = window_route_evaluation(source, 1)(true);
    let RibUpdate::RoutesReceived { announced, .. } = &mut update else {
        unreachable!("the evaluation announces a route");
    };
    let route = announced[0].clone();
    let routes = (0..ROUTES).map(|index| {
        let mut route = route.clone();
        let address = Ipv4Addr::from(0x1400_0000 + index);
        route.prefix = rustbgpd_wire::Prefix::V4(rustbgpd_wire::Ipv4Prefix::new(address, 32));
        route
    });
    *announced = routes.collect();
    rib_tx.send(update).await.unwrap();
    // The clock moves when the RIB has nothing left to do.
    tokio::time::sleep(Duration::from_secs(5)).await;

    let targets = |policy: &PolicyChain| {
        let target = |&address| rustbgpd_api::peer_types::ResolvedPeerPolicy {
            address,
            interface: None,
            import_policy: None,
            export_policy: Some(policy.clone()),
        };
        clients.iter().map(target).collect::<Vec<_>>()
    };
    let denying = deny_policy_chain();
    mgr.apply_resolved_policy_snapshot(targets(&denying))
        .await
        .expect("the first reload moves every client");
    let pages = clients.len() * usize::try_from(ROUTES).unwrap() / 1024;
    expire.store(true, Ordering::SeqCst);
    let failure = mgr
        .apply_resolved_policy_snapshot_classified(targets(&permit(2)), true)
        .await
        .unwrap_err();
    let answered_at = polls.load(Ordering::SeqCst);
    let waited = answered_at - restore_at.load(Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(1)).await;
    let rest = polls.load(Ordering::SeqCst) - answered_at;
    assert_eq!(
        failure.kind,
        PolicySnapshotFailureKind::FullyCompensated,
        "{}",
        failure.message()
    );
    assert!(failure.message().contains("did not reply within"));
    assert_ne!(restore_at.load(Ordering::SeqCst), 0);
    assert!(
        waited < pages / 2,
        "answered after {waited} of {pages} pages"
    );
    assert!(rest > pages / 2, "only {rest} of {pages} pages were left");
    for &peer in &clients {
        let managed = &mgr.peers[&key(peer)];
        assert_eq!(managed.export_policy.as_ref(), Some(&denying));
        assert!(!managed.pending_export_apply);
    }
    relay.abort();
}
