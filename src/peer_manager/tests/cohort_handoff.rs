use super::*;
use rustbgpd_rib::PeerId;

use rustbgpd_api::runtime_config_settlement::RuntimeConfigPolicyFailureCode;

async fn assert_session_state_query_count(counter: &AtomicUsize, expected: usize) {
    for _ in 0..3 {
        tokio::task::yield_now().await;
    }
    assert_eq!(
        counter.load(Ordering::SeqCst),
        expected,
        "expired readiness requests must not query every session"
    );
}

/// Session model for the LAN-462 import-tolerant cohort tests: acks import,
/// export, refresh, and state queries while counting each, tracks the live
/// import chain, and optionally fails one export attempt.
///
/// With `loses_route_refresh`, the session models a reconnect without Route
/// Refresh right after its first import install: every later refresh is
/// answered `RouteRefreshUnsupported`, and each administrative reset records
/// how many import chains were installed when it arrived.
#[derive(Default)]
struct CohortSessionCounters {
    import_installs: AtomicUsize,
    export_installs: AtomicUsize,
    refreshes: AtomicUsize,
    live_import: Mutex<Option<rustbgpd_policy::PolicyChain>>,
    /// The chain this session holds when it accepts a collision promotion.
    /// The manager syncs it before the claim, so this is the actual
    /// pre-activation install rather than the manager's bookkeeping.
    promotion_import: Mutex<Option<rustbgpd_policy::PolicyChain>>,
    loses_route_refresh: bool,
    resets: Mutex<Vec<usize>>,
}

fn import_tolerant_cohort_test_session(
    addr: IpAddr,
    counters: Arc<CohortSessionCounters>,
    fail_export_on_attempt: Option<usize>,
) -> PeerHandle {
    import_tolerant_cohort_test_session_with_states(addr, counters, fail_export_on_attempt, None)
}

/// Like `import_tolerant_cohort_test_session`, but the session answers
/// Established only for the first `established_queries` state queries and
/// Connect afterwards (`None` = always Established), so tests can model a
/// session that drops out of Established mid-transaction.
fn import_tolerant_cohort_test_session_with_states(
    addr: IpAddr,
    counters: Arc<CohortSessionCounters>,
    fail_export_on_attempt: Option<usize>,
    established_queries: Option<usize>,
) -> PeerHandle {
    use rustbgpd_transport::PeerCommand;

    let (session_tx, mut session_rx) = mpsc::channel::<PeerCommand>(16);
    let task = tokio::spawn(async move {
        let mut state_queries = 0usize;
        while let Some(command) = session_rx.recv().await {
            match command {
                PeerCommand::UpdateImportPolicy { policy, reply, .. } => {
                    counters.import_installs.fetch_add(1, Ordering::SeqCst);
                    *counters.live_import.lock().unwrap() = policy.map(|policy| *policy);
                    let _ = reply.send(Ok(()));
                }
                PeerCommand::ClaimCollisionPromotion { reply } => {
                    counters
                        .promotion_import
                        .lock()
                        .unwrap()
                        .clone_from(&counters.live_import.lock().unwrap());
                    let _ = reply.send(true);
                }
                PeerCommand::UpdateExportPolicy { reply, .. } => {
                    let attempt = counters.export_installs.fetch_add(1, Ordering::SeqCst) + 1;
                    let result = if fail_export_on_attempt == Some(attempt) {
                        Err(rustbgpd_transport::PeerCommandError::CommandFailed(
                            "injected export-policy apply failure".to_string(),
                        ))
                    } else {
                        Ok(())
                    };
                    let _ = reply.send(result);
                }
                PeerCommand::UpdateGracefulShutdown { reply, .. } => {
                    let _ = reply.send(Ok(()));
                }
                PeerCommand::UpdateRuntimeConfig { reply, .. } => {
                    let _ = reply.send(Ok(false));
                }
                PeerCommand::SendRouteRefresh { reply, .. } => {
                    counters.refreshes.fetch_add(1, Ordering::SeqCst);
                    let _ = reply.send(
                        if counters.loses_route_refresh
                            && counters.import_installs.load(Ordering::SeqCst) > 0
                        {
                            Err(rustbgpd_transport::PeerCommandError::RouteRefreshUnsupported)
                        } else {
                            Ok(())
                        },
                    );
                }
                PeerCommand::AdministrativeReset { .. } => {
                    let installed = counters.import_installs.load(Ordering::SeqCst);
                    counters.resets.lock().unwrap().push(installed);
                }
                PeerCommand::ActivateMaxPrefixMetrics { reply, .. } => {
                    let _ = reply.send(());
                }
                PeerCommand::QueryState { reply } => {
                    state_queries += 1;
                    let state = if established_queries.is_some_and(|limit| state_queries > limit) {
                        SessionState::Connect
                    } else {
                        SessionState::Established
                    };
                    let _ = reply.send(policy_test_peer_state(addr, state));
                }
                PeerCommand::Shutdown => break,
                _ => {}
            }
        }
        Ok(())
    });
    PeerHandle::from_parts(session_tx, task)
}

#[derive(Clone, Copy)]
enum CleanStateReplyMode {
    FirstTimeoutThenEstablished,
    FirstReplyDropped,
    NonEstablished,
    RetryExhausted,
}

fn clean_state_test_session(
    addr: IpAddr,
    mode: CleanStateReplyMode,
    queries: Arc<AtomicUsize>,
) -> PeerHandle {
    use rustbgpd_transport::PeerCommand;

    let (session_tx, mut session_rx) = mpsc::channel::<PeerCommand>(16);
    let task = tokio::spawn(async move {
        while let Some(command) = session_rx.recv().await {
            match command {
                PeerCommand::UpdateImportPolicy { reply, .. }
                | PeerCommand::UpdateExportPolicy { reply, .. }
                | PeerCommand::SendRouteRefresh { reply, .. } => {
                    let _ = reply.send(Ok(()));
                }
                PeerCommand::QueryState { reply } => {
                    let query = queries.fetch_add(1, Ordering::SeqCst) + 1;
                    let withhold = match mode {
                        CleanStateReplyMode::FirstTimeoutThenEstablished
                        | CleanStateReplyMode::FirstReplyDropped => query == 1,
                        CleanStateReplyMode::NonEstablished => false,
                        CleanStateReplyMode::RetryExhausted => query <= 2,
                    };
                    if matches!(mode, CleanStateReplyMode::FirstReplyDropped) && withhold {
                        drop(reply);
                    } else if withhold {
                        tokio::spawn(async move {
                            tokio::time::sleep(CLEAN_STATE_QUERY_WINDOW * 2).await;
                            let _ =
                                reply.send(policy_test_peer_state(addr, SessionState::Established));
                        });
                    } else {
                        let state = if matches!(mode, CleanStateReplyMode::NonEstablished) {
                            SessionState::Connect
                        } else {
                            SessionState::Established
                        };
                        let _ = reply.send(policy_test_peer_state(addr, state));
                    }
                }
                PeerCommand::Shutdown => break,
                _ => {}
            }
        }
        Ok(())
    });
    PeerHandle::from_parts(session_tx, task)
}

fn clean_state_test_manager(
    mode: CleanStateReplyMode,
) -> (
    PeerManager,
    mpsc::Receiver<RibUpdate>,
    IpAddr,
    Arc<AtomicUsize>,
) {
    let peer = IpAddr::V4(Ipv4Addr::new(10, 43, 0, 1));
    let queries = Arc::new(AtomicUsize::new(0));
    let (rib_tx, rib_rx) = mpsc::channel(16);
    let (_command_tx, command_rx) = mpsc::channel(16);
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
    insert_test_managed_peer(
        &mut manager,
        peer,
        clean_state_test_session(peer, mode, Arc::clone(&queries)),
        false,
    );
    (manager, rib_rx, peer, queries)
}

#[derive(Default)]
struct SharedCleanStateProbe {
    queries: AtomicUsize,
    import_installs: AtomicUsize,
    export_installs: AtomicUsize,
    refreshes: AtomicUsize,
    retry_started: Mutex<Option<tokio::time::Instant>>,
    rollback_query_started: Mutex<Option<tokio::time::Instant>>,
}

fn shared_clean_state_test_session(
    addr: IpAddr,
    retry_delay: Option<Duration>,
    probe: Arc<SharedCleanStateProbe>,
) -> PeerHandle {
    use rustbgpd_transport::PeerCommand;

    let (session_tx, mut session_rx) = mpsc::channel::<PeerCommand>(16);
    let task = tokio::spawn(async move {
        while let Some(command) = session_rx.recv().await {
            match command {
                PeerCommand::UpdateImportPolicy { reply, .. } => {
                    probe.import_installs.fetch_add(1, Ordering::SeqCst);
                    let _ = reply.send(Ok(()));
                }
                PeerCommand::UpdateExportPolicy { reply, .. } => {
                    probe.export_installs.fetch_add(1, Ordering::SeqCst);
                    let _ = reply.send(Ok(()));
                }
                PeerCommand::SendRouteRefresh { reply, .. } => {
                    probe.refreshes.fetch_add(1, Ordering::SeqCst);
                    let _ = reply.send(Ok(()));
                }
                PeerCommand::QueryState { reply } => {
                    let query = probe.queries.fetch_add(1, Ordering::SeqCst) + 1;
                    match query {
                        // The import change's preflight qualification and
                        // cohort admission see every member Established.
                        1 | 2 => {
                            let _ =
                                reply.send(policy_test_peer_state(addr, SessionState::Established));
                        }
                        // The deferred-refresh probe misses its ordinary
                        // per-peer deadline and enters the shared retry window.
                        3 => {
                            tokio::spawn(async move {
                                tokio::time::sleep(PEER_QUERY_TIMEOUT * 2).await;
                                let _ = reply
                                    .send(policy_test_peer_state(addr, SessionState::Established));
                            });
                        }
                        // Healthy earlier peers consume part of the shared
                        // window before replying. The final peer withholds its
                        // retry past the shared deadline.
                        4 => {
                            *probe.retry_started.lock().unwrap() =
                                Some(tokio::time::Instant::now());
                            tokio::spawn(async move {
                                tokio::time::sleep(
                                    retry_delay.unwrap_or(CLEAN_STATE_QUERY_WINDOW * 2),
                                )
                                .await;
                                let _ = reply
                                    .send(policy_test_peer_state(addr, SessionState::Established));
                            });
                        }
                        // Compensation rechecks each restored session through
                        // the ordinary typed state-query path.
                        _ => {
                            *probe.rollback_query_started.lock().unwrap() =
                                Some(tokio::time::Instant::now());
                            let _ =
                                reply.send(policy_test_peer_state(addr, SessionState::Established));
                        }
                    }
                }
                PeerCommand::Shutdown => break,
                _ => {}
            }
        }
        Ok(())
    });
    PeerHandle::from_parts(session_tx, task)
}

fn one_export_target(peer: IpAddr) -> Vec<rustbgpd_api::peer_types::ResolvedPeerPolicy> {
    vec![rustbgpd_api::peer_types::ResolvedPeerPolicy {
        address: peer,
        interface: None,
        import_policy: None,
        export_policy: Some(deny_policy_chain()),
    }]
}

#[tokio::test(start_paused = true)]
async fn clean_state_first_timeout_then_established_commits() {
    let (mut manager, mut rib_rx, peer, queries) =
        clean_state_test_manager(CleanStateReplyMode::FirstTimeoutThenEstablished);
    let apply = manager.apply_resolved_policy_snapshot_classified(one_export_target(peer), true);
    let rib = async {
        tokio::time::advance(PEER_QUERY_TIMEOUT + Duration::from_millis(1)).await;
        let RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
            replacements,
            reply,
        } = recv_after_clean_restore(&mut rib_rx).await.unwrap()
        else {
            panic!("expected forward authoritative RIB apply");
        };
        assert_eq!(sole_replacement(replacements).peer.addr(), peer);
        reply.send(Ok(Vec::new())).unwrap();
    };
    let (result, ()) = tokio::join!(apply, rib);
    assert!(
        result.is_ok(),
        "delayed Established reply must commit: {result:?}"
    );
    assert_eq!(queries.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn clean_state_session_gone_compensates_with_closed_code() {
    let (mut manager, mut rib_rx, peer, queries) =
        clean_state_test_manager(CleanStateReplyMode::FirstReplyDropped);
    let apply = manager.apply_resolved_policy_snapshot_classified(one_export_target(peer), true);
    let rib = async {
        let RibUpdate::RestorePeerExportPoliciesAuthoritatively {
            replacements,
            reply,
        } = recv_after_clean_restore(&mut rib_rx).await.unwrap()
        else {
            panic!("expected exact rollback RIB batch");
        };
        assert_eq!(replacements.len(), 1);
        reply
            .send(Ok(vec![
                rustbgpd_rib::PeerExportPolicyRestoreReceipt::Restored {
                    original_matched: false,
                    peer: PeerId::from_addr(peer),
                },
            ]))
            .unwrap();
    };
    let (result, ()) = tokio::join!(apply, rib);
    let failure = result.expect_err("SessionGone must compensate rather than commit");
    assert_eq!(
        failure.code,
        RuntimeConfigPolicyFailureCode::StateSessionGone
    );
    assert_eq!(queries.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn clean_state_non_established_carries_pending_intent_and_commits() {
    let (mut manager, mut rib_rx, peer, queries) =
        clean_state_test_manager(CleanStateReplyMode::NonEstablished);
    let apply_fut =
        manager.apply_resolved_policy_snapshot_classified(one_export_target(peer), true);
    let (result, ()) = tokio::join!(apply_fut, async {
        // No exact-rollback RIB batch may be dispatched for a positively
        // known-down member (both captures were fresh, so convergence-debt
        // must not fire either).
        assert!(
            tokio::time::timeout(Duration::from_millis(200), rib_rx.recv())
                .await
                .err()
                .is_some(),
            "no RIB command may be dispatched for a positively known-down member"
        );
    });
    result.expect("positively known-down member must commit with PeerUp-carried intent");
    let live = manager.peers.get(&key(peer)).unwrap();
    assert!(
        !live.pending_refresh && !live.pending_export_apply,
        "positively-known-down fresh export arms no retry marker (PeerUp installs it)"
    );
    assert_eq!(queries.load(Ordering::SeqCst), 1);
    let live = manager.peers.remove(&key(peer)).unwrap();
    live.into_parts().0.shutdown().await.unwrap().unwrap();
}

/// The shared clean-state retry window bounds retries, not the per-peer RIB
/// legs between them. On the authoritative walk, the first peer's retry must
/// not let its long RIB export step expire the second peer's retry. The
/// first peer carries export retry intent, so its RIB step is the per-peer
/// command, inline between the two peers' probes.
#[tokio::test(start_paused = true)]
async fn clean_state_retry_survives_long_rib_leg_between_peers() {
    use rustbgpd_api::peer_types::ResolvedPeerPolicy;

    let first = PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 43, 2, 1)));
    let second = PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 43, 2, 2)));
    let (rib_tx, mut rib_rx) = mpsc::channel(16);
    let (_command_tx, command_rx) = mpsc::channel(16);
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
    let queries = [Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0))];
    for (peer, counter) in [first, second].into_iter().zip(&queries) {
        insert_test_managed_peer(
            &mut manager,
            peer.addr(),
            clean_state_test_session(
                peer.addr(),
                CleanStateReplyMode::FirstTimeoutThenEstablished,
                Arc::clone(counter),
            ),
            false,
        );
    }
    manager
        .peers
        .get_mut(&key(first.addr()))
        .unwrap()
        .pending_export_apply = true;
    // The second peer keeps its export chain, so the batched cohort declines
    // and both peers take the per-peer authoritative walk in order.
    let targets = vec![
        ResolvedPeerPolicy {
            address: first.addr(),
            interface: None,
            import_policy: None,
            export_policy: Some(deny_policy_chain()),
        },
        ResolvedPeerPolicy {
            address: second.addr(),
            interface: None,
            import_policy: Some(deny_policy_chain()),
            export_policy: None,
        },
    ];
    let apply = manager.apply_resolved_policy_snapshot_classified(targets, true);
    let rib = async {
        let RibUpdate::ReplacePeerExportPolicy { peer, reply, .. } =
            recv_after_clean_restore(&mut rib_rx).await.unwrap()
        else {
            panic!("expected the first peer's authoritative RIB apply");
        };
        assert_eq!(peer, first);
        assert_eq!(
            queries[0].load(Ordering::SeqCst),
            2,
            "the first peer retried its missed probe before its RIB step"
        );
        tokio::time::sleep(CLEAN_STATE_QUERY_WINDOW + Duration::from_secs(1)).await;
        reply.send(Ok(())).unwrap();
    };
    let (result, ()) = tokio::join!(apply, rib);
    assert!(
        result.is_ok(),
        "the second peer's delayed Established reply must commit: {result:?}"
    );
    assert_eq!(
        queries[1].load(Ordering::SeqCst),
        2,
        "the second peer retried its missed probe after the long RIB step"
    );
    assert_eq!(
        manager.peers.get(&key(first.addr())).unwrap().export_policy,
        Some(deny_policy_chain())
    );
    assert_eq!(
        manager
            .peers
            .get(&key(second.addr()))
            .unwrap()
            .import_policy,
        Some(deny_policy_chain())
    );
}

#[tokio::test(start_paused = true)]
async fn clean_state_retry_exhaustion_compensates_with_closed_code() {
    let (mut manager, mut rib_rx, peer, queries) =
        clean_state_test_manager(CleanStateReplyMode::RetryExhausted);
    let apply = manager.apply_resolved_policy_snapshot_classified(one_export_target(peer), true);
    let rib = async {
        tokio::time::advance(PEER_QUERY_TIMEOUT + Duration::from_millis(1)).await;
        tokio::time::advance(CLEAN_STATE_QUERY_WINDOW + Duration::from_millis(1)).await;
        let RibUpdate::RestorePeerExportPoliciesAuthoritatively { reply, .. } =
            recv_after_clean_restore(&mut rib_rx).await.unwrap()
        else {
            panic!("expected exact rollback RIB batch");
        };
        reply
            .send(Ok(vec![
                rustbgpd_rib::PeerExportPolicyRestoreReceipt::Restored {
                    original_matched: false,
                    peer: PeerId::from_addr(peer),
                },
            ]))
            .unwrap();
    };
    let (result, ()) = tokio::join!(apply, rib);
    let failure = result.expect_err("retry exhaustion must compensate rather than commit");
    assert_eq!(
        failure.code,
        RuntimeConfigPolicyFailureCode::StateRetryExhausted
    );
    assert_eq!(queries.load(Ordering::SeqCst), 3);
}

#[tokio::test(start_paused = true)]
#[expect(
    clippy::too_many_lines,
    reason = "the regression keeps shared-window timing, typed failure, and exact three-peer compensation in one scenario"
)]
async fn clean_state_cohort_shares_retry_window_and_compensates_on_late_exhaustion() {
    use rustbgpd_api::peer_types::ResolvedPeerPolicy;

    let peers = [
        IpAddr::V4(Ipv4Addr::new(10, 43, 1, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 43, 1, 2)),
        IpAddr::V4(Ipv4Addr::new(10, 43, 1, 3)),
    ];
    let probes = [
        Arc::new(SharedCleanStateProbe::default()),
        Arc::new(SharedCleanStateProbe::default()),
        Arc::new(SharedCleanStateProbe::default()),
    ];
    let (rib_tx, mut rib_rx) = mpsc::channel::<RibUpdate>(16);
    let (_command_tx, command_rx) = mpsc::channel(16);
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
    for (index, peer) in peers.iter().enumerate() {
        let retry_delay = (index < 2).then_some(Duration::from_millis(650));
        insert_test_managed_peer(
            &mut manager,
            *peer,
            shared_clean_state_test_session(*peer, retry_delay, Arc::clone(&probes[index])),
            false,
        );
    }

    let changed_import = validation_policy_chain(ImportValidationDependency::Rpki);
    let changed_export = deny_policy_chain();
    let targets = peers
        .iter()
        .map(|&address| ResolvedPeerPolicy {
            address,
            interface: None,
            import_policy: Some(changed_import.clone()),
            export_policy: Some(changed_export.clone()),
        })
        .collect::<Vec<_>>();
    let apply = manager.apply_resolved_policy_snapshot_classified(targets, true);
    let drive_rib = async {
        skip_destination_prestage(&mut rib_rx).await;
        let RibUpdate::ReplacePeerExportPolicies {
            replacements,
            reply,
            ..
        } = recv_after_clean_restore(&mut rib_rx).await.unwrap()
        else {
            panic!("expected the three-peer cohort RIB transition");
        };
        assert_eq!(
            replacements
                .iter()
                .map(|replacement| replacement.peer.addr())
                .collect::<Vec<_>>(),
            peers
        );
        reply
            .send(Ok(rustbgpd_rib::ExportPolicyCohortOutcome::Committed))
            .unwrap();

        let RibUpdate::RestorePeerExportPoliciesAuthoritatively {
            replacements,
            reply,
        } = recv_after_clean_restore(&mut rib_rx).await.unwrap()
        else {
            panic!("expected exact cohort compensation after retry exhaustion");
        };
        assert_eq!(
            replacements
                .iter()
                .map(|replacement| replacement.peer.addr())
                .collect::<Vec<_>>(),
            peers
        );
        reply
            .send(Ok(replacements
                .into_iter()
                .rev()
                .map(
                    |replacement| rustbgpd_rib::PeerExportPolicyRestoreReceipt::Restored {
                        original_matched: false,
                        peer: replacement.peer,
                    },
                )
                .collect()))
            .unwrap();
    };
    let (result, ()) = tokio::join!(apply, drive_rib);

    let failure = result.expect_err("the third peer must exhaust the shared retry window");
    assert_eq!(
        failure.code,
        RuntimeConfigPolicyFailureCode::StateRetryExhausted
    );
    let first_retry_started = probes[0].retry_started.lock().unwrap().unwrap();
    let third_retry_started = probes[2].retry_started.lock().unwrap().unwrap();
    let third_rollback_query = probes[2].rollback_query_started.lock().unwrap().unwrap();
    let first_retry_budget = CLEAN_STATE_QUERY_WINDOW;
    let third_retry_budget = third_rollback_query.duration_since(third_retry_started);
    assert!(
        third_retry_started > first_retry_started,
        "later cohort members must enter the already-running shared window"
    );
    assert!(
        third_retry_budget < first_retry_budget,
        "peer 3 must inherit less retry time ({third_retry_budget:?}) than peer 1 ({first_retry_budget:?})"
    );

    for (index, peer) in peers.iter().enumerate() {
        let installed = manager.peers.get(&key(*peer)).unwrap();
        assert_eq!(
            installed.import_policy,
            None,
            "peer {} import restored",
            index + 1
        );
        assert_eq!(
            installed.export_policy,
            None,
            "peer {} export restored",
            index + 1
        );
        assert!(
            !installed.pending_refresh,
            "peer {} refresh debt",
            index + 1
        );
        assert!(
            !installed.pending_export_apply,
            "peer {} export debt",
            index + 1
        );
        assert_eq!(probes[index].queries.load(Ordering::SeqCst), 5);
        assert_eq!(probes[index].import_installs.load(Ordering::SeqCst), 2);
        assert_eq!(probes[index].export_installs.load(Ordering::SeqCst), 2);
    }
    assert_eq!(probes[0].refreshes.load(Ordering::SeqCst), 2);
    assert_eq!(probes[1].refreshes.load(Ordering::SeqCst), 2);
    assert_eq!(probes[2].refreshes.load(Ordering::SeqCst), 1);
}

/// LAN-462: a reload that moves import AND export chains must still engage the
/// batched cohort (previously the import delta disqualified every member and
/// the whole fleet fell onto the per-peer authoritative path), and each
/// import-moving member's Route Refresh must fire exactly once, only after the
/// cohort RIB commit acknowledges. Import-unchanged members get no refresh.
#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "the regression pins partition engagement, deferred-refresh ordering, and the unchanged-member exemption together"
)]
async fn import_tolerant_cohort_defers_refresh_past_committed_batch() {
    use rustbgpd_api::peer_types::ResolvedPeerPolicy;

    let first = IpAddr::V4(Ipv4Addr::new(10, 42, 0, 1));
    let second = IpAddr::V4(Ipv4Addr::new(10, 42, 0, 2));
    let export_only = IpAddr::V4(Ipv4Addr::new(10, 42, 0, 3));
    let peers = [first, second, export_only];
    let counters: Vec<Arc<CohortSessionCounters>> = peers
        .iter()
        .map(|_| Arc::new(CohortSessionCounters::default()))
        .collect();
    let (rib_tx, mut rib_rx) = mpsc::channel::<RibUpdate>(16);
    let (_command_tx, command_rx) = mpsc::channel(16);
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
    for (peer, counter) in peers.iter().zip(&counters) {
        insert_test_managed_peer(
            &mut manager,
            *peer,
            import_tolerant_cohort_test_session(*peer, Arc::clone(counter), None),
            false,
        );
    }

    let shared_export = deny_policy_chain();
    let changed_import = validation_policy_chain(ImportValidationDependency::Rpki);
    let targets = vec![
        ResolvedPeerPolicy {
            address: first,
            interface: None,
            import_policy: Some(changed_import.clone()),
            export_policy: Some(shared_export.clone()),
        },
        ResolvedPeerPolicy {
            address: second,
            interface: None,
            import_policy: Some(changed_import.clone()),
            export_policy: Some(shared_export.clone()),
        },
        ResolvedPeerPolicy {
            address: export_only,
            interface: None,
            import_policy: None,
            export_policy: Some(shared_export.clone()),
        },
    ];
    let apply = manager.apply_resolved_policy_snapshot(targets);
    let refresh_watch = counters.clone();
    let drive_rib = async {
        skip_destination_prestage(&mut rib_rx).await;
        let RibUpdate::ReplacePeerExportPolicies {
            replacements,
            reply,
            ..
        } = recv_after_clean_restore(&mut rib_rx).await.unwrap()
        else {
            panic!("expected cohort RIB command");
        };
        assert_eq!(
            replacements.len(),
            peers.len(),
            "the partition must cover the whole fleet despite import deltas"
        );
        assert!(
            refresh_watch
                .iter()
                .all(|counter| counter.refreshes.load(Ordering::SeqCst) == 0),
            "no Route Refresh may fire before the cohort RIB commit acknowledges"
        );
        reply
            .send(Ok(rustbgpd_rib::ExportPolicyCohortOutcome::Committed))
            .unwrap();
    };
    let (result, ()) = tokio::join!(apply, drive_rib);
    let priors = result.expect("import+export cohort snapshot must commit");

    assert_eq!(priors.len(), peers.len());
    assert!(
        matches!(rib_rx.try_recv(), Err(mpsc::error::TryRecvError::Empty)),
        "no per-peer authoritative RIB command may run after the committed batch"
    );
    for (peer, counter) in peers.iter().zip(&counters) {
        let expected_refreshes = usize::from(*peer != export_only);
        assert_eq!(
            counter.refreshes.load(Ordering::SeqCst),
            expected_refreshes,
            "deferred refresh fires exactly once per import-moving member ({peer})"
        );
        assert_eq!(
            counter.import_installs.load(Ordering::SeqCst),
            expected_refreshes,
            "import hot-apply runs only for import-moving members ({peer})"
        );
        assert_eq!(counter.export_installs.load(Ordering::SeqCst), 1);
        let peer_state = manager.peers.get(&key(*peer)).unwrap();
        assert_eq!(peer_state.export_policy, Some(shared_export.clone()));
        assert!(!peer_state.pending_refresh);
        assert!(!peer_state.pending_export_apply);
    }
    assert_eq!(
        manager.peers.get(&key(first)).unwrap().import_policy,
        Some(changed_import.clone())
    );
    assert_eq!(
        manager.peers.get(&key(second)).unwrap().import_policy,
        Some(changed_import)
    );
    assert_eq!(
        manager.peers.get(&key(export_only)).unwrap().import_policy,
        None
    );

    for peer in peers {
        manager.delete_peer(key(peer), false).await.unwrap();
    }
}

/// LAN-462: when the RIB batch hands the cohort back for the per-peer
/// authoritative RIB seam (`RequiresAuthoritativePerPeerApply`), the deferred
/// refresh still fires exactly once per member — after the handoff completes —
/// with no double refresh from the handoff itself.
#[tokio::test]
async fn import_tolerant_cohort_handoff_fires_deferred_refresh_once() {
    Box::pin(check_refresh_after_handoff(false, false)).await;
}

#[tokio::test]
async fn partial_clean_commit_delays_refresh_until_the_returned_client_settles() {
    Box::pin(check_refresh_after_handoff(true, false)).await;
}

#[tokio::test]
async fn partial_clean_commit_releases_its_preparation_after_success() {
    Box::pin(check_refresh_after_handoff(true, true)).await;
}

async fn prepare_for_handoff(
    rib_rx: &mut mpsc::Receiver<RibUpdate>,
    prepared: bool,
) -> Option<std::num::NonZeroU64> {
    if !prepared {
        skip_destination_prestage(rib_rx).await;
        return None;
    }
    let RibUpdate::PrepareExportPolicyDestination {
        preparation: Some(id),
        reply,
        ..
    } = recv_rib(rib_rx).await
    else {
        panic!("expected the transaction's destination preparation");
    };
    reply.send(Ok(())).unwrap();
    Some(id)
}

async fn expect_preparation_settled(
    rib_rx: &mut mpsc::Receiver<RibUpdate>,
    id: std::num::NonZeroU64,
) {
    let RibUpdate::DiscardPreparedExportPolicyDestination { prepared_batch, .. } =
        recv_rib(rib_rx).await
    else {
        panic!("expected settlement before refresh or restore");
    };
    assert_eq!(prepared_batch, Some(id));
}

#[expect(
    clippy::too_many_lines,
    reason = "the shared fixture checks refresh ordering on both cohort handoff paths"
)]
async fn check_refresh_after_handoff(partial_clean: bool, prepared: bool) {
    use rustbgpd_api::peer_types::ResolvedPeerPolicy;

    let peers = [
        IpAddr::V4(Ipv4Addr::new(10, 43, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 43, 0, 2)),
    ];
    let counters: Vec<Arc<CohortSessionCounters>> = peers
        .iter()
        .map(|_| Arc::new(CohortSessionCounters::default()))
        .collect();
    let (rib_tx, mut rib_rx) = mpsc::channel::<RibUpdate>(16);
    let (_command_tx, command_rx) = mpsc::channel(16);
    let mut manager = PeerManager::new(
        command_rx,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        BgpMetrics::new(),
        rib_tx.clone(),
        None,
    );
    for (peer, counter) in peers.iter().zip(&counters) {
        insert_test_managed_peer(
            &mut manager,
            *peer,
            import_tolerant_cohort_test_session(*peer, Arc::clone(counter), None),
            false,
        );
    }

    let shared_export = deny_policy_chain();
    let changed_import = validation_policy_chain(ImportValidationDependency::Rpki);
    let apply = manager.apply_resolved_policy_snapshot(
        peers
            .iter()
            .map(|&address| ResolvedPeerPolicy {
                address,
                interface: None,
                import_policy: Some(changed_import.clone()),
                export_policy: Some(shared_export.clone()),
            })
            .collect(),
    );
    let refresh_watch = counters.clone();
    let mut deferred_cleanup = None;
    let drive_rib = async {
        let issued = prepare_for_handoff(&mut rib_rx, prepared).await;
        let RibUpdate::ReplacePeerExportPolicies {
            replacements,
            reply,
            preparation,
        } = recv_rib(&mut rib_rx).await
        else {
            panic!("expected cohort RIB command");
        };
        assert_eq!(replacements.len(), peers.len());
        assert_eq!(preparation, issued);
        if partial_clean {
            let deferred: Vec<_> = replacements
                .iter()
                .skip(usize::from(!prepared))
                .map(|r| r.peer)
                .collect();
            reply
                .send(Ok(
                    rustbgpd_rib::ExportPolicyCohortOutcome::CommittedExcept {
                        peers: deferred.clone(),
                        prepared_batch: issued,
                    },
                ))
                .unwrap();
            let last = deferred.last().copied();
            for peer in deferred {
                let (_, reply) = expect_paced(&mut rib_rx, &[peer], &shared_export).await;
                assert!(
                    refresh_watch
                        .iter()
                        .all(|counter| counter.refreshes.load(Ordering::SeqCst) == 0)
                );
                if let Some(id) = issued.filter(|_| last == Some(peer)) {
                    for _ in 0..rib_tx.capacity() {
                        rib_tx.try_send(admission_filler(52)).unwrap();
                    }
                    assert_eq!(rib_tx.capacity(), 0);
                    deferred_cleanup = Some(id);
                }
                reply.send(Ok(paced_reply(&[], 1, 1))).unwrap();
            }
            return;
        }
        reply
            .send(Ok(
                rustbgpd_rib::ExportPolicyCohortOutcome::RequiresAuthoritativePerPeerApply,
            ))
            .unwrap();
        let RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
            replacements,
            reply,
        } = recv_rib(&mut rib_rx).await
        else {
            panic!("expected authoritative batch");
        };
        assert_eq!(replacements.len(), peers.len());
        assert!(
            refresh_watch
                .iter()
                .all(|counter| counter.refreshes.load(Ordering::SeqCst) == 0),
            "no Route Refresh may fire before the authoritative handoff completes"
        );
        reply.send(Ok(Vec::new())).unwrap();
    };
    let (result, ()) = tokio::time::timeout(Duration::from_secs(10), async {
        tokio::join!(apply, drive_rib)
    })
    .await
    .expect("the clean walk must settle with its RIB mailbox still full");
    result.expect("handoff cohort snapshot must commit");

    if let Some(id) = deferred_cleanup {
        assert_eq!(manager.deferred_rib.queue.len(), 1);
        while let Ok(message) = rib_rx.try_recv() {
            assert!(matches!(message, RibUpdate::PeerDown { .. }));
        }
        manager
            .flush_deferred_rib_updates(OperatorReadAdmission::Served)
            .await
            .unwrap();
        expect_preparation_settled(&mut rib_rx, id).await;
    }
    for counter in &counters {
        assert_eq!(
            counter.refreshes.load(Ordering::SeqCst),
            1,
            "the deferred refresh fires exactly once per member — no handoff double refresh"
        );
        assert_eq!(counter.import_installs.load(Ordering::SeqCst), 1);
        assert_eq!(counter.export_installs.load(Ordering::SeqCst), 1);
    }
    for peer in peers {
        manager.delete_peer(key(peer), false).await.unwrap();
    }
}

/// LAN-462: a cohort RIB commit failure must restore BOTH chains — the import
/// delta hot-applied during setup and the export chain — and fire no forward
/// refresh (only the rollback's post-reassert refresh), leaving no pending
/// retry intent behind after a clean restore.
#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "the rollback regression keeps both peers' session, RIB, refresh, and final policy assertions together"
)]
async fn import_tolerant_cohort_rib_failure_restores_both_chains() {
    use rustbgpd_api::peer_types::ResolvedPeerPolicy;

    let peers = [
        IpAddr::V4(Ipv4Addr::new(10, 44, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 44, 0, 2)),
    ];
    let counters: Vec<Arc<CohortSessionCounters>> = peers
        .iter()
        .map(|_| Arc::new(CohortSessionCounters::default()))
        .collect();
    let (rib_tx, mut rib_rx) = mpsc::channel::<RibUpdate>(16);
    let rib_task = tokio::spawn(async move {
        let mut singles = Vec::new();
        while let Some(update) = recv_after_clean_restore(&mut rib_rx).await {
            match update {
                RibUpdate::ReplacePeerExportPolicies { reply, .. } => {
                    let _ = reply.send(Err("injected cohort failure".to_string()));
                }
                RibUpdate::RestorePeerExportPoliciesAuthoritatively {
                    replacements,
                    reply,
                } => {
                    singles.extend(
                        replacements
                            .iter()
                            .rev()
                            .map(|replacement| replacement.peer),
                    );
                    let _ = reply.send(Ok(replacements
                        .into_iter()
                        .rev()
                        .map(
                            |replacement| rustbgpd_rib::PeerExportPolicyRestoreReceipt::Restored {
                                original_matched: false,
                                peer: replacement.peer,
                            },
                        )
                        .collect()));
                }
                _ => {}
            }
        }
        singles
    });
    let (_command_tx, command_rx) = mpsc::channel(16);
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
    for (peer, counter) in peers.iter().zip(&counters) {
        insert_test_managed_peer(
            &mut manager,
            *peer,
            import_tolerant_cohort_test_session(*peer, Arc::clone(counter), None),
            false,
        );
    }

    let shared_export = deny_policy_chain();
    let changed_import = validation_policy_chain(ImportValidationDependency::Rpki);
    let result = manager
        .apply_resolved_policy_snapshot(
            peers
                .iter()
                .map(|&address| ResolvedPeerPolicy {
                    address,
                    interface: None,
                    import_policy: Some(changed_import.clone()),
                    export_policy: Some(shared_export.clone()),
                })
                .collect(),
        )
        .await;
    assert!(
        result.as_ref().is_err_and(|error| {
            error.contains("failed to update export policy cohort: injected cohort failure")
                && error.contains("already-applied peers restored")
        }),
        "the RIB failure must surface with a successful rollback: {result:?}"
    );

    for (peer, counter) in peers.iter().zip(&counters) {
        assert_eq!(
            counter.import_installs.load(Ordering::SeqCst),
            2,
            "the session must observe the forward install and the rollback reassert ({peer})"
        );
        assert_eq!(
            *counter.live_import.lock().unwrap(),
            None,
            "the rollback must reassert the prior import chain ({peer})"
        );
        assert_eq!(counter.export_installs.load(Ordering::SeqCst), 2);
        assert_eq!(
            counter.refreshes.load(Ordering::SeqCst),
            1,
            "the rollback refresh runs only after the prior chain is reasserted ({peer})"
        );
        let peer_state = manager.peers.get(&key(*peer)).unwrap();
        assert_eq!(peer_state.import_policy, None);
        assert_eq!(peer_state.export_policy, None);
        assert!(!peer_state.pending_refresh);
        assert!(!peer_state.pending_export_apply);
    }

    for peer in peers {
        manager.delete_peer(key(peer), false).await.unwrap();
    }
    drop(manager);
    let singles = rib_task.await.unwrap();
    assert_eq!(
        singles,
        vec![PeerId::from_addr(peers[1]), PeerId::from_addr(peers[0])],
        "rollback RIB restores run newest-first"
    );
}

/// LAN-462/LAN-464: an export hot-apply failure on a member whose import
/// delta was already acknowledged must reassert that member's prior import
/// chain directly (its bookkeeping had advanced) AND fire a Route Refresh to
/// reconcile routes the session accepted under the new chain during the
/// window, while the previously captured members restore through the
/// ordinary rollback — and the failing member still gets no RIB
/// compensation, matching the export-only discipline.
#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "the cross-side regression keeps the failing member's reassertion and the captured cohort rollback in one scenario"
)]
async fn import_tolerant_cohort_export_failure_reasserts_failing_member_import() {
    use rustbgpd_api::peer_types::ResolvedPeerPolicy;

    let first = IpAddr::V4(Ipv4Addr::new(10, 45, 0, 1));
    let failing = IpAddr::V4(Ipv4Addr::new(10, 45, 0, 2));
    let first_counters = Arc::new(CohortSessionCounters::default());
    let failing_counters = Arc::new(CohortSessionCounters::default());
    let rib_single_restores = Arc::new(AtomicUsize::new(0));
    let (rib_tx, mut rib_rx) = mpsc::channel::<RibUpdate>(16);
    let restores = Arc::clone(&rib_single_restores);
    let _rib_task = tokio::spawn(async move {
        while let Some(update) = recv_after_clean_restore(&mut rib_rx).await {
            match update {
                RibUpdate::RestorePeerExportPoliciesAuthoritatively {
                    replacements,
                    reply,
                } => {
                    restores.fetch_add(replacements.len(), Ordering::SeqCst);
                    let _ = reply.send(Ok(replacements
                        .into_iter()
                        .rev()
                        .map(
                            |replacement| rustbgpd_rib::PeerExportPolicyRestoreReceipt::Restored {
                                original_matched: false,
                                peer: replacement.peer,
                            },
                        )
                        .collect()));
                }
                RibUpdate::ReplacePeerExportPolicies { .. } => {
                    panic!("the RIB batch must not run after a session-side cohort failure");
                }
                _ => {}
            }
        }
    });
    let (_command_tx, command_rx) = mpsc::channel(16);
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
    insert_test_managed_peer(
        &mut manager,
        first,
        import_tolerant_cohort_test_session(first, Arc::clone(&first_counters), None),
        false,
    );
    insert_test_managed_peer(
        &mut manager,
        failing,
        import_tolerant_cohort_test_session(failing, Arc::clone(&failing_counters), Some(1)),
        false,
    );

    let shared_export = deny_policy_chain();
    let changed_import = validation_policy_chain(ImportValidationDependency::Rpki);
    let result = manager
        .apply_resolved_policy_snapshot(
            [first, failing]
                .into_iter()
                .map(|address| ResolvedPeerPolicy {
                    address,
                    interface: None,
                    import_policy: Some(changed_import.clone()),
                    export_policy: Some(shared_export.clone()),
                })
                .collect(),
        )
        .await;
    assert!(
        result.as_ref().is_err_and(|error| {
            error.contains(&format!(
                "failed to apply resolved policy to {failing}: export:"
            )) && error.contains("already-applied peers restored")
        }),
        "the export failure must surface with a successful rollback: {result:?}"
    );

    // The failing member: forward import install + direct prior reassert, a
    // post-reassert refresh for the acked-import window, no RIB compensation.
    assert_eq!(failing_counters.import_installs.load(Ordering::SeqCst), 2);
    assert_eq!(
        *failing_counters.live_import.lock().unwrap(),
        None,
        "the failing member's prior import chain must be reasserted"
    );
    assert_eq!(failing_counters.export_installs.load(Ordering::SeqCst), 2);
    assert_eq!(
        failing_counters.refreshes.load(Ordering::SeqCst),
        1,
        "the repair must fire a refresh for routes accepted under the new import chain during the window"
    );
    // The captured member restores through the ordinary rollback: reassert,
    // RIB restore, then the conservative post-reassert refresh.
    assert_eq!(first_counters.import_installs.load(Ordering::SeqCst), 2);
    assert_eq!(*first_counters.live_import.lock().unwrap(), None);
    assert_eq!(first_counters.export_installs.load(Ordering::SeqCst), 2);
    assert_eq!(first_counters.refreshes.load(Ordering::SeqCst), 1);
    assert_eq!(
        rib_single_restores.load(Ordering::SeqCst),
        1,
        "no RIB compensation may be planned for the member whose forward apply failed"
    );
    for peer in [first, failing] {
        let peer_state = manager.peers.get(&key(peer)).unwrap();
        assert_eq!(peer_state.import_policy, None);
        assert_eq!(peer_state.export_policy, None);
        assert!(!peer_state.pending_refresh);
        assert!(!peer_state.pending_export_apply);
    }

    for peer in [first, failing] {
        manager.delete_peer(key(peer), false).await.unwrap();
    }
}

/// The failing member accepted the candidate import chain, then reconnected
/// without Route Refresh before its export hot-apply failed. Its prior import
/// chain is reasserted and, since it cannot be refreshed, its session is
/// reset after that chain is installed: the rollback completes without
/// refresh debt and the failure names the reset session.
#[tokio::test]
async fn cohort_export_failure_resets_a_failing_member_that_lost_route_refresh() {
    use rustbgpd_api::peer_types::ResolvedPeerPolicy;

    let first = IpAddr::V4(Ipv4Addr::new(10, 45, 1, 1));
    let failing = IpAddr::V4(Ipv4Addr::new(10, 45, 1, 2));
    let first_counters = Arc::new(CohortSessionCounters::default());
    let failing_counters = Arc::new(CohortSessionCounters {
        loses_route_refresh: true,
        ..CohortSessionCounters::default()
    });
    let (rib_tx, mut rib_rx) = mpsc::channel::<RibUpdate>(16);
    let _rib_task = tokio::spawn(async move {
        while let Some(update) = recv_after_clean_restore(&mut rib_rx).await {
            if let RibUpdate::RestorePeerExportPoliciesAuthoritatively {
                replacements,
                reply,
            } = update
            {
                let _ = reply.send(Ok(replacements
                    .into_iter()
                    .rev()
                    .map(
                        |replacement| rustbgpd_rib::PeerExportPolicyRestoreReceipt::Restored {
                            original_matched: false,
                            peer: replacement.peer,
                        },
                    )
                    .collect()));
            }
        }
    });
    let (_command_tx, command_rx) = mpsc::channel(16);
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
    insert_test_managed_peer(
        &mut manager,
        first,
        import_tolerant_cohort_test_session(first, Arc::clone(&first_counters), None),
        false,
    );
    insert_test_managed_peer(
        &mut manager,
        failing,
        import_tolerant_cohort_test_session(failing, Arc::clone(&failing_counters), Some(1)),
        false,
    );

    let shared_export = deny_policy_chain();
    let changed_import = validation_policy_chain(ImportValidationDependency::Rpki);
    let result = manager
        .apply_resolved_policy_snapshot(
            [first, failing]
                .into_iter()
                .map(|address| ResolvedPeerPolicy {
                    address,
                    interface: None,
                    import_policy: Some(changed_import.clone()),
                    export_policy: Some(shared_export.clone()),
                })
                .collect(),
        )
        .await;
    session_drained(&manager, failing).await;

    let error = result.expect_err("the export failure surfaces");
    assert!(
        error.contains("already-applied peers restored")
            && error.contains(&format!(
                "reset 1 session(s) that did not negotiate Route Refresh, so each resends its \
                 routes under the restored import policy: {}",
                key(failing)
            )),
        "the rollback completes and names the reset session: {error}"
    );
    assert_eq!(*failing_counters.live_import.lock().unwrap(), None);
    assert_eq!(
        *failing_counters.resets.lock().unwrap(),
        vec![2],
        "one reset, after the prior import chain was reasserted"
    );
    assert!(first_counters.resets.lock().unwrap().is_empty());
    for peer in [first, failing] {
        assert!(!manager.peers[&key(peer)].pending_refresh);
    }

    for peer in [first, failing] {
        manager.delete_peer(key(peer), false).await.unwrap();
    }
}

/// LAN-464 companion: when the failing member is no longer Established at
/// repair time, the acked-import-window reconciliation cannot refresh
/// immediately — it must arm `pending_refresh` instead so the retry pipeline
/// fires it once the session is reachable again.
#[tokio::test]
async fn cohort_export_failure_repair_arms_pending_refresh_when_not_established() {
    use rustbgpd_api::peer_types::ResolvedPeerPolicy;

    let first = IpAddr::V4(Ipv4Addr::new(10, 46, 0, 1));
    let failing = IpAddr::V4(Ipv4Addr::new(10, 46, 0, 2));
    let first_counters = Arc::new(CohortSessionCounters::default());
    let failing_counters = Arc::new(CohortSessionCounters::default());
    let (rib_tx, mut rib_rx) = mpsc::channel::<RibUpdate>(16);
    let _rib_task = tokio::spawn(async move {
        while let Some(update) = recv_after_clean_restore(&mut rib_rx).await {
            if let RibUpdate::RestorePeerExportPoliciesAuthoritatively {
                replacements,
                reply,
            } = update
            {
                let _ = reply.send(Ok(replacements
                    .into_iter()
                    .rev()
                    .map(
                        |replacement| rustbgpd_rib::PeerExportPolicyRestoreReceipt::Restored {
                            original_matched: false,
                            peer: replacement.peer,
                        },
                    )
                    .collect()));
            }
        }
    });
    let (_command_tx, command_rx) = mpsc::channel(16);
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
    insert_test_managed_peer(
        &mut manager,
        first,
        import_tolerant_cohort_test_session(first, Arc::clone(&first_counters), None),
        false,
    );
    // Established for the import change's preflight qualification and the
    // cohort-selection state query only: by the time the repair checks the
    // session again it reports Connect.
    insert_test_managed_peer(
        &mut manager,
        failing,
        import_tolerant_cohort_test_session_with_states(
            failing,
            Arc::clone(&failing_counters),
            Some(1),
            Some(2),
        ),
        false,
    );

    let shared_export = deny_policy_chain();
    let changed_import = validation_policy_chain(ImportValidationDependency::Rpki);
    let result = manager
        .apply_resolved_policy_snapshot(
            [first, failing]
                .into_iter()
                .map(|address| ResolvedPeerPolicy {
                    address,
                    interface: None,
                    import_policy: Some(changed_import.clone()),
                    export_policy: Some(shared_export.clone()),
                })
                .collect(),
        )
        .await;
    assert!(
        result.as_ref().is_err_and(|error| {
            error.contains(&format!(
                "failed to apply resolved policy to {failing}: export:"
            ))
        }),
        "the export failure must surface: {result:?}"
    );

    // The failing member: prior import chain reasserted, no immediate
    // refresh (not Established), retry intent armed instead.
    assert_eq!(failing_counters.import_installs.load(Ordering::SeqCst), 2);
    assert_eq!(*failing_counters.live_import.lock().unwrap(), None);
    assert_eq!(failing_counters.refreshes.load(Ordering::SeqCst), 0);
    let failing_state = manager.peers.get(&key(failing)).unwrap();
    assert!(
        failing_state.pending_refresh,
        "a non-Established failing member must carry the refresh intent as pending_refresh"
    );
    // The captured member still restores through the ordinary rollback.
    assert_eq!(first_counters.refreshes.load(Ordering::SeqCst), 1);
    assert!(!manager.peers.get(&key(first)).unwrap().pending_refresh);

    for peer in [first, failing] {
        manager.delete_peer(key(peer), false).await.unwrap();
    }
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "the handoff fixture scripts the full prestage + cohort + batch dialogue"
)]
async fn export_only_snapshot_handoff_batches_the_authoritative_apply() {
    use rustbgpd_api::peer_types::{PeerManagerReadinessQuery, ResolvedPeerPolicy};

    let peers = [
        IpAddr::V4(Ipv4Addr::new(10, 35, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 35, 0, 2)),
    ];
    let installs = Arc::new(AtomicUsize::new(0));
    let (rib_tx, mut rib_rx) = mpsc::channel::<RibUpdate>(16);
    let (_command_tx, command_rx) = mpsc::channel(16);
    let (readiness_tx, readiness_rx) = mpsc::channel(4);
    let mut manager = PeerManager::new(
        command_rx,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        BgpMetrics::new(),
        rib_tx,
        None,
    )
    .with_readiness_queries(readiness_rx);
    for peer in peers {
        insert_test_managed_peer(
            &mut manager,
            peer,
            established_export_policy_test_session(peer, Arc::clone(&installs), None),
            false,
        );
    }
    let next = deny_policy_chain();
    let apply = manager.apply_resolved_policy_snapshot(
        peers
            .iter()
            .map(|&address| ResolvedPeerPolicy {
                address,
                interface: None,
                import_policy: None,
                export_policy: Some(next.clone()),
            })
            .collect(),
    );
    let drive_rib = async {
        skip_destination_prestage(&mut rib_rx).await;
        let RibUpdate::ReplacePeerExportPolicies { reply, .. } =
            recv_after_clean_restore(&mut rib_rx).await.unwrap()
        else {
            panic!("expected cohort RIB command");
        };
        reply
            .send(Ok(
                rustbgpd_rib::ExportPolicyCohortOutcome::RequiresAuthoritativePerPeerApply,
            ))
            .unwrap();

        // The handoff is ONE batched command carrying the whole cohort in
        // caller order — never a serial per-peer dialogue.
        let RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
            replacements,
            reply,
        } = recv_after_clean_restore(&mut rib_rx).await.unwrap()
        else {
            panic!("expected batched authoritative RIB command");
        };
        assert_eq!(
            replacements
                .iter()
                .map(|replacement| replacement.peer.addr())
                .collect::<Vec<_>>(),
            peers.to_vec()
        );
        assert!(
            matches!(rib_rx.try_recv(), Err(mpsc::error::TryRecvError::Empty)),
            "no per-peer command may accompany the batch"
        );
        let (readiness_reply, readiness_response) = oneshot::channel();
        readiness_tx
            .send(PeerManagerReadinessQuery::Ping {
                reply: readiness_reply,
            })
            .await
            .unwrap();
        tokio::time::timeout(
            rustbgpd_api::health_probe::CORE_READINESS_DEADLINE,
            readiness_response,
        )
        .await
        .expect("readiness must remain live while the batched RIB reply is held")
        .unwrap();
        reply.send(Ok(Vec::new())).unwrap();
    };
    let (result, ()) = tokio::join!(apply, drive_rib);

    let priors = result.unwrap();
    assert_eq!(priors.len(), peers.len());
    assert_eq!(
        installs.load(Ordering::SeqCst),
        peers.len(),
        "the handoff must not hot-apply session policy a second time"
    );
    assert!(peers.iter().all(|peer| {
        manager
            .peers
            .get(&key(*peer))
            .is_some_and(|peer_state| peer_state.export_policy == Some(next.clone()))
    }));
    for peer in peers {
        manager.delete_peer(key(peer), false).await.unwrap();
    }
}

/// A peer that deregistered from the RIB between the cohort hot-apply
/// and the handoff must stay benign: the skip now happens INSIDE the
/// batched authoritative apply (the RIB logs and continues — proven at
/// the RIB seam by
/// `batched_authoritative_apply_skips_unregistered_and_degrades_dead_channels`),
/// so the peer manager observes one successful batch reply and performs
/// no rollback.
#[tokio::test]
async fn export_only_snapshot_handoff_skips_missing_peer_and_continues_without_rollback() {
    use rustbgpd_api::peer_types::{PeerManagerReadinessQuery, ResolvedPeerPolicy};

    let peers = [
        IpAddr::V4(Ipv4Addr::new(10, 35, 1, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 35, 1, 2)),
    ];
    let installs = Arc::new(AtomicUsize::new(0));
    let (rib_tx, mut rib_rx) = mpsc::channel::<RibUpdate>(16);
    let (_command_tx, command_rx) = mpsc::channel(16);
    let (readiness_tx, readiness_rx) = mpsc::channel(4);
    let mut manager = PeerManager::new(
        command_rx,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        BgpMetrics::new(),
        rib_tx,
        None,
    )
    .with_readiness_queries(readiness_rx);
    for peer in peers {
        insert_test_managed_peer(
            &mut manager,
            peer,
            established_export_policy_test_session(peer, Arc::clone(&installs), None),
            false,
        );
    }
    let next = deny_policy_chain();
    let apply = manager.apply_resolved_policy_snapshot(
        peers
            .iter()
            .map(|&address| ResolvedPeerPolicy {
                address,
                interface: None,
                import_policy: None,
                export_policy: Some(next.clone()),
            })
            .collect(),
    );
    let drive_rib = async {
        skip_destination_prestage(&mut rib_rx).await;
        let RibUpdate::ReplacePeerExportPolicies { reply, .. } =
            recv_after_clean_restore(&mut rib_rx).await.unwrap()
        else {
            panic!("expected cohort RIB command");
        };
        reply
            .send(Ok(
                rustbgpd_rib::ExportPolicyCohortOutcome::RequiresAuthoritativePerPeerApply,
            ))
            .unwrap();

        let RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
            replacements,
            reply,
        } = recv_after_clean_restore(&mut rib_rx).await.unwrap()
        else {
            panic!("expected batched authoritative RIB command");
        };
        // The departed peer still rides the batch; the RIB skips it
        // internally and the whole apply succeeds.
        assert_eq!(replacements.len(), peers.len());

        let (readiness_reply, readiness_response) = oneshot::channel();
        readiness_tx
            .send(PeerManagerReadinessQuery::Ping {
                reply: readiness_reply,
            })
            .await
            .unwrap();
        tokio::time::timeout(
            rustbgpd_api::health_probe::CORE_READINESS_DEADLINE,
            readiness_response,
        )
        .await
        .expect("readiness must remain live while the batched RIB reply is held")
        .unwrap();

        reply.send(Ok(Vec::new())).unwrap();
        tokio::task::yield_now().await;
        assert!(matches!(
            rib_rx.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));
    };
    let (result, ()) = tokio::join!(apply, drive_rib);

    assert!(
        result.is_ok(),
        "a departed-peer handoff race must be benign: {result:?}"
    );
    assert_eq!(
        installs.load(Ordering::SeqCst),
        peers.len(),
        "handoff must neither duplicate the forward session apply nor roll it back"
    );
    assert!(peers.iter().all(|peer| {
        manager
            .peers
            .get(&key(*peer))
            .is_some_and(|managed| managed.export_policy == Some(next.clone()))
    }));
    for peer in peers {
        manager.delete_peer(key(peer), false).await.unwrap();
    }
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "the handoff failure regression keeps forward ordering and complete reverse rollback together"
)]
async fn export_only_snapshot_handoff_failure_restores_every_peer_newest_first() {
    use rustbgpd_api::peer_types::ResolvedPeerPolicy;

    let peers = [
        IpAddr::V4(Ipv4Addr::new(10, 36, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 36, 0, 2)),
    ];
    let installs = Arc::new(AtomicUsize::new(0));
    let (rib_tx, mut rib_rx) = mpsc::channel::<RibUpdate>(16);
    let rib_task = tokio::spawn(async move {
        skip_destination_prestage(&mut rib_rx).await;
        let RibUpdate::ReplacePeerExportPolicies { reply, .. } =
            recv_after_clean_restore(&mut rib_rx).await.unwrap()
        else {
            panic!("expected cohort RIB command");
        };
        reply
            .send(Ok(
                rustbgpd_rib::ExportPolicyCohortOutcome::RequiresAuthoritativePerPeerApply,
            ))
            .unwrap();

        // Forward: ONE batched command for the whole cohort; its failure
        // fails the whole handoff at once.
        let RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
            replacements,
            reply,
        } = recv_after_clean_restore(&mut rib_rx).await.unwrap()
        else {
            panic!("expected batched authoritative RIB command");
        };
        assert_eq!(
            replacements
                .iter()
                .map(|replacement| replacement.peer.addr())
                .collect::<Vec<_>>(),
            peers.to_vec()
        );
        reply
            .send(Err(rustbgpd_rib::RibCommandError::internal(
                "synthetic batch failure",
            )))
            .unwrap();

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
                .map(|replacement| replacement.peer.addr())
                .collect::<Vec<_>>(),
            peers
        );
        let order = peers.into_iter().rev().collect::<Vec<_>>();
        reply
            .send(Ok(order
                .iter()
                .copied()
                .map(
                    |peer| rustbgpd_rib::PeerExportPolicyRestoreReceipt::Restored {
                        original_matched: false,
                        peer: PeerId::from_addr(peer),
                    },
                )
                .collect()))
            .unwrap();
        order
    });

    let (_command_tx, command_rx) = mpsc::channel(16);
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
    for peer in peers {
        insert_test_managed_peer(
            &mut manager,
            peer,
            established_export_policy_test_session(peer, Arc::clone(&installs), None),
            false,
        );
    }
    let next = deny_policy_chain();
    let result = manager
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
    assert!(
        result.as_ref().is_err_and(|error| {
            error.contains("synthetic batch failure")
                && error.contains("already-applied peers restored")
        }),
        "a handoff failure must surface after a complete rollback: {result:?}"
    );
    assert_eq!(
        installs.load(Ordering::SeqCst),
        peers.len() * 2,
        "handoff must avoid a second forward session apply and restore every session once"
    );
    assert_eq!(rib_task.await.unwrap(), vec![peers[1], peers[0]]);
    for peer in peers {
        let peer_state = manager.peers.get(&key(peer)).unwrap();
        assert!(peer_state.export_policy.is_none());
        assert!(!peer_state.pending_export_apply);
        assert!(!peer_state.pending_refresh);
        manager.delete_peer(key(peer), false).await.unwrap();
    }
}

#[tokio::test(start_paused = true)]
#[expect(
    clippy::too_many_lines,
    reason = "the timeout regression keeps the late forward reply and ordered rollback in one paused-time proof"
)]
async fn export_only_snapshot_handoff_timeout_restores_after_the_owned_forward_command() {
    use rustbgpd_api::peer_types::ResolvedPeerPolicy;

    let peers = [
        IpAddr::V4(Ipv4Addr::new(10, 37, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 37, 0, 2)),
    ];
    let installs = Arc::new(AtomicUsize::new(0));
    let (rib_tx, mut rib_rx) = mpsc::channel::<RibUpdate>(16);
    let (_command_tx, command_rx) = mpsc::channel(16);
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
    for peer in peers {
        insert_test_managed_peer(
            &mut manager,
            peer,
            established_export_policy_test_session(peer, Arc::clone(&installs), None),
            false,
        );
    }
    let next = deny_policy_chain();
    let apply = manager.apply_resolved_policy_snapshot(
        peers
            .iter()
            .map(|&address| ResolvedPeerPolicy {
                address,
                interface: None,
                import_policy: None,
                export_policy: Some(next.clone()),
            })
            .collect(),
    );
    let drive_rib = async {
        skip_destination_prestage(&mut rib_rx).await;
        let RibUpdate::ReplacePeerExportPolicies { reply, .. } =
            recv_after_clean_restore(&mut rib_rx).await.unwrap()
        else {
            panic!("expected cohort RIB command");
        };
        reply
            .send(Ok(
                rustbgpd_rib::ExportPolicyCohortOutcome::RequiresAuthoritativePerPeerApply,
            ))
            .unwrap();

        let RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
            replacements,
            reply: late_forward_reply,
        } = recv_after_clean_restore(&mut rib_rx).await.unwrap()
        else {
            panic!("expected batched authoritative forward command");
        };
        assert_eq!(
            replacements
                .iter()
                .map(|replacement| replacement.peer.addr())
                .collect::<Vec<_>>(),
            peers.to_vec()
        );
        assert!(
            replacements
                .iter()
                .all(|replacement| replacement.export_policy == Some(next.clone()))
        );
        assert!(matches!(
            rib_rx.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));

        tokio::task::yield_now().await;
        tokio::time::advance(RIB_BATCH_REPLY_TIMEOUT + Duration::from_millis(1)).await;
        tokio::task::yield_now().await;

        assert!(
            late_forward_reply.send(Ok(Vec::new())).is_err(),
            "the timed-out forward receiver must be gone before the RIB actor advances to rollback"
        );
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
                .map(|replacement| replacement.peer.addr())
                .collect::<Vec<_>>(),
            peers
        );
        assert!(
            replacements
                .iter()
                .all(|replacement| replacement.export_policy.is_none())
        );
        let rollback_order = peers.into_iter().rev().collect::<Vec<_>>();
        reply
            .send(Ok(rollback_order
                .iter()
                .copied()
                .map(
                    |peer| rustbgpd_rib::PeerExportPolicyRestoreReceipt::Restored {
                        original_matched: false,
                        peer: PeerId::from_addr(peer),
                    },
                )
                .collect()))
            .unwrap();
        rollback_order
    };
    let (result, rollback_order) = tokio::join!(apply, drive_rib);

    assert!(
        result.as_ref().is_err_and(|error| {
            error.contains("did not reply within")
                && error.contains("already-applied peers restored")
        }),
        "a timed-out handoff must fail only after complete rollback: {result:?}"
    );
    assert_eq!(rollback_order, vec![peers[1], peers[0]]);
    assert_eq!(installs.load(Ordering::SeqCst), peers.len() * 2);
    for peer in peers {
        let peer_state = manager.peers.get(&key(peer)).unwrap();
        assert!(peer_state.export_policy.is_none());
        assert!(!peer_state.pending_export_apply);
        assert!(!peer_state.pending_refresh);
        manager.delete_peer(key(peer), false).await.unwrap();
    }
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "the bounded-channel proof keeps registration, refresh, and later lifecycle ordering together"
)]
async fn policy_rollback_registers_every_rib_restore_before_refresh_and_lifecycle_work() {
    use rustbgpd_api::peer_types::ResolvedPeerPolicy;

    const PEER_COUNT: u8 = 160;
    let peers = (1..=PEER_COUNT)
        .map(|last| IpAddr::V4(Ipv4Addr::new(10, 40, 0, last)))
        .collect::<Vec<_>>();
    let (rib_tx, mut rib_rx) = mpsc::channel::<RibUpdate>(1);
    let lifecycle_tx = rib_tx.clone();
    let (_command_tx, command_rx) = mpsc::channel(16);
    let mut manager = PeerManager::new(
        command_rx,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        BgpMetrics::new(),
        rib_tx.clone(),
        None,
    );
    for (index, peer) in peers.iter().copied().enumerate() {
        insert_test_managed_peer(
            &mut manager,
            peer,
            rollback_ordering_policy_session(peer, rib_tx.clone(), index + 1 == peers.len(), None),
            false,
        );
    }

    let next = deny_policy_chain();
    // Distinct export targets keep this snapshot off the LAN-462
    // import-tolerant cohort (no repeated export pair) and on the
    // authoritative transaction whose rollback ordering this proof pins:
    // every peer is alone in its export pair, so each is a unit of its own:
    // its session legs, a batch of one, then its Route Refresh. The last
    // peer's session leg fails, after every earlier unit completed.
    let apply = manager.apply_resolved_policy_snapshot(
        peers
            .iter()
            .copied()
            .enumerate()
            .map(|(index, address)| ResolvedPeerPolicy {
                address,
                interface: None,
                import_policy: Some(next.clone()),
                export_policy: Some(distinct_deny_policy_chain(index)),
            })
            .collect(),
    );
    let drive_rib = async {
        for expected_peer in peers.iter().take(peers.len() - 1) {
            let RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
                replacements,
                reply,
            } = recv_after_clean_restore(&mut rib_rx).await.unwrap()
            else {
                panic!("expected forward RIB batch");
            };
            assert_eq!(
                sole_replacement(replacements).peer,
                PeerId::from_addr(*expected_peer)
            );
            reply.send(Ok(Vec::new())).unwrap();
        }

        // The 160 restores go back newest first in batches of at most 100:
        // the first is registered ahead of every refresh and lifecycle
        // command; the restore task sends the second only after the first
        // reply, so it may arrive between them.
        let restore_receipts = |batch: &[IpAddr]| {
            batch
                .iter()
                .rev()
                .map(
                    |&peer| rustbgpd_rib::PeerExportPolicyRestoreReceipt::Restored {
                        original_matched: false,
                        peer: PeerId::from_addr(peer),
                    },
                )
                .collect::<Vec<_>>()
        };
        let restore_addrs = |replacements: &[rustbgpd_rib::PeerExportPolicyReplacement]| {
            replacements
                .iter()
                .map(|replacement| replacement.peer.addr())
                .collect::<Vec<_>>()
        };
        let RibUpdate::RestorePeerExportPoliciesAuthoritatively {
            replacements,
            reply,
        } = recv_after_clean_restore(&mut rib_rx).await.unwrap()
        else {
            panic!("expected exact rollback RIB batch");
        };
        assert_eq!(restore_addrs(&replacements), peers[60..]);
        let later_tx = lifecycle_tx.clone();
        // A peer of the first restore batch, which is registered ahead of
        // this later lifecycle work.
        let recreated = PeerId::from_addr(peers[100]);
        let lifecycle_task = tokio::spawn(async move {
            later_tx
                .send(RibUpdate::PeerDeleted {
                    peer: recreated,
                    label: None,
                    keep_series: false,
                })
                .await
                .unwrap();
            let (outbound_tx, _outbound_rx) = mpsc::channel(1);
            later_tx
                .send(RibUpdate::PeerUp {
                    supersedes: None,
                    peer: recreated,
                    session_id: 99,
                    peer_asn: 65002,
                    peer_router_id: Ipv4Addr::new(192, 0, 2, 1),
                    outbound_tx,
                    export_policy: None,
                    sendable_families: vec![(Afi::Ipv4, Safi::Unicast)],
                    is_ebgp: true,
                    route_reflector_client: false,
                    orr_vantage: None,
                    per_client_best: false,
                    interpret_rfc1997: true,
                    add_path_send_families: Vec::new(),
                    add_path_send_max: 0,
                    negotiated_orf_recv: Vec::new(),
                    negotiated_llgr_families: Vec::new(),
                })
                .await
                .unwrap();
        });
        reply.send(Ok(restore_receipts(&peers[60..]))).unwrap();

        let mut refresh_markers = 0;
        let mut saw_delete = false;
        let mut saw_recreate = false;
        let mut saw_second_batch = false;
        while refresh_markers < peers.len() - 1 || !saw_delete || !saw_recreate || !saw_second_batch
        {
            match recv_after_clean_restore(&mut rib_rx).await.unwrap() {
                RibUpdate::RestorePeerExportPoliciesAuthoritatively {
                    replacements,
                    reply,
                } => {
                    assert!(!saw_second_batch, "two restore batches, not three");
                    assert_eq!(restore_addrs(&replacements), peers[..60]);
                    reply.send(Ok(restore_receipts(&peers[..60]))).unwrap();
                    saw_second_batch = true;
                }
                RibUpdate::QueryLocRibCount { reply } => {
                    // LOAD-BEARING: moving Route Refresh ahead of the
                    // restore's registration lets a marker overtake the
                    // first restore batch.
                    refresh_markers += 1;
                    reply.send(0).unwrap();
                }
                RibUpdate::PeerDeleted { peer, .. } => {
                    // LOAD-BEARING: removing reverse-order pre-registration
                    // lets this later delete overtake an unregistered restore.
                    assert_eq!(peer, PeerId::from_addr(peers[100]));
                    saw_delete = true;
                }
                RibUpdate::PeerUp {
                    peer, session_id, ..
                } => {
                    assert!(saw_delete);
                    assert_eq!(peer, PeerId::from_addr(peers[100]));
                    assert_eq!(session_id, 99);
                    saw_recreate = true;
                }
                _ => panic!("unexpected RIB command in rollback ordering proof"),
            }
        }
        lifecycle_task.await.unwrap();
    };
    let (result, ()) = tokio::join!(apply, drive_rib);

    assert!(
        result
            .as_ref()
            .is_err_and(|error| error.contains("injected final session failure")
                && error.contains("already-applied peers restored")),
        "the forced final failure must drive a complete rollback: {result:?}"
    );
}

#[tokio::test]
async fn policy_rollback_registered_rib_futures_survive_caller_cancellation() {
    use rustbgpd_api::peer_types::ResolvedPeerPolicy;

    let peers = (1..=8)
        .map(|last| IpAddr::V4(Ipv4Addr::new(10, 41, 0, last)))
        .collect::<Vec<_>>();
    let attempts = Arc::new(AtomicUsize::new(0));
    let (rib_tx, mut rib_rx) = mpsc::channel::<RibUpdate>(1);
    let (_command_tx, command_rx) = mpsc::channel(16);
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
    for (index, peer) in peers.iter().copied().enumerate() {
        insert_test_managed_peer(
            &mut manager,
            peer,
            established_export_policy_test_session(
                peer,
                Arc::clone(&attempts),
                (index + 1 == peers.len()).then_some(peers.len()),
            ),
            false,
        );
    }
    let task_peers = peers.clone();
    let apply_task = tokio::spawn(async move {
        manager
            .apply_resolved_policy_snapshot(
                task_peers
                    .iter()
                    .copied()
                    .map(|address| ResolvedPeerPolicy {
                        address,
                        interface: None,
                        import_policy: None,
                        export_policy: Some(deny_policy_chain()),
                    })
                    .collect(),
            )
            .await
    });

    skip_destination_prestage(&mut rib_rx).await;
    let RibUpdate::RestorePeerExportPoliciesAuthoritatively {
        replacements,
        reply,
    } = recv_after_clean_restore(&mut rib_rx).await.unwrap()
    else {
        panic!("expected detached exact rollback batch");
    };
    assert_eq!(
        replacements
            .iter()
            .map(|replacement| replacement.peer.addr())
            .collect::<Vec<_>>(),
        peers[..peers.len() - 1]
    );
    apply_task.abort();
    assert!(apply_task.await.unwrap_err().is_cancelled());
    let restored = peers[..peers.len() - 1]
        .iter()
        .rev()
        .copied()
        .collect::<Vec<_>>();
    assert!(
        reply
            .send(Ok(restored
                .iter()
                .copied()
                .map(
                    |peer| rustbgpd_rib::PeerExportPolicyRestoreReceipt::Restored {
                        original_matched: false,
                        peer: PeerId::from_addr(peer)
                    }
                )
                .collect()))
            .is_ok(),
        "detached rollback task must retain the late receiver"
    );
    // LOAD-BEARING: awaiting the rollback receiver directly in the caller
    // closes this aggregate on cancellation instead of preserving late repair.
    assert_eq!(
        restored,
        peers[..peers.len() - 1]
            .iter()
            .rev()
            .copied()
            .collect::<Vec<_>>()
    );
}

#[tokio::test(start_paused = true)]
async fn rollback_batch_can_complete_after_the_old_five_second_window() {
    use rustbgpd_api::peer_types::ResolvedPeerPolicy;

    let peer = PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 47, 0, 1)));
    let attempts = Arc::new(AtomicUsize::new(0));
    let (rib_tx, mut rib_rx) = mpsc::channel(16);
    let (_command_tx, command_rx) = mpsc::channel(16);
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
    insert_test_managed_peer(
        &mut manager,
        peer.addr(),
        established_export_policy_test_session(peer.addr(), attempts, Some(1)),
        false,
    );
    let apply = manager.apply_resolved_policy_snapshot(vec![ResolvedPeerPolicy {
        address: peer.addr(),
        interface: None,
        import_policy: None,
        export_policy: Some(deny_policy_chain()),
    }]);
    let rib = async {
        let RibUpdate::RestorePeerExportPoliciesAuthoritatively { reply, .. } =
            recv_after_clean_restore(&mut rib_rx).await.unwrap()
        else {
            panic!("expected exact rollback RIB batch");
        };
        tokio::time::advance(RIB_REPLY_TIMEOUT + Duration::from_secs(1)).await;
        reply
            .send(Ok(vec![
                rustbgpd_rib::PeerExportPolicyRestoreReceipt::Restored {
                    original_matched: false,
                    peer,
                },
            ]))
            .unwrap();
    };
    let (result, ()) = tokio::join!(apply, rib);
    assert!(
        result
            .as_ref()
            .is_err_and(|error| error.contains("already-applied peers restored")),
        "a six-second exact rollback remains fully compensated: {result:?}"
    );
    let peer_state = manager.peers.get(&key(peer.addr())).unwrap();
    assert!(!peer_state.pending_export_apply);
    assert!(!peer_state.pending_refresh);
}

#[tokio::test(start_paused = true)]
async fn rollback_batch_timeout_keeps_late_repair_owned_and_pending_armed() {
    use rustbgpd_api::peer_types::ResolvedPeerPolicy;

    let peer = PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 48, 0, 1)));
    let attempts = Arc::new(AtomicUsize::new(0));
    let (rib_tx, mut rib_rx) = mpsc::channel(16);
    let (_command_tx, command_rx) = mpsc::channel(16);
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
    insert_test_managed_peer(
        &mut manager,
        peer.addr(),
        established_export_policy_test_session(peer.addr(), attempts, Some(1)),
        false,
    );
    let apply_task = tokio::spawn(async move {
        let result = manager
            .apply_resolved_policy_snapshot(vec![ResolvedPeerPolicy {
                address: peer.addr(),
                interface: None,
                import_policy: None,
                export_policy: Some(deny_policy_chain()),
            }])
            .await;
        (manager, result)
    });
    let RibUpdate::RestorePeerExportPoliciesAuthoritatively {
        reply: late_reply, ..
    } = recv_after_clean_restore(&mut rib_rx).await.unwrap()
    else {
        panic!("expected exact rollback RIB batch");
    };
    tokio::time::advance(RIB_BATCH_REPLY_TIMEOUT + Duration::from_millis(1)).await;
    let (manager, result) = apply_task.await.unwrap();
    assert!(
        result
            .as_ref()
            .is_err_and(|error| error.contains("policy_rollback_batch_timeout")),
        "timeout must remain an explicit ambiguous repair: {result:?}"
    );
    let peer_state = manager.peers.get(&key(peer.addr())).unwrap();
    assert!(peer_state.pending_export_apply);
    assert!(
        late_reply
            .send(Ok(vec![
                rustbgpd_rib::PeerExportPolicyRestoreReceipt::Restored {
                    original_matched: false,
                    peer
                },
            ]))
            .is_ok(),
        "detached late receiver must remain owned after local timeout"
    );
}

#[tokio::test(start_paused = true)]
#[expect(
    clippy::too_many_lines,
    reason = "the readiness regression keeps direct-lane and complete core-probe assertions in one held transaction"
)]
async fn export_only_snapshot_services_readiness_without_admitting_mutations() {
    use rustbgpd_api::peer_types::{PeerManagerReadinessQuery, ResolvedPeerPolicy};

    let peers = (1..=16)
        .map(|last| IpAddr::V4(Ipv4Addr::new(10, 33, 0, last)))
        .collect::<Vec<_>>();
    let attempts = Arc::new(AtomicUsize::new(0));
    let (rib_tx, mut rib_rx) = mpsc::channel::<RibUpdate>(16);
    let (command_tx, command_rx) = mpsc::channel(16);
    let (readiness_tx, readiness_rx) = mpsc::channel(16);
    let mut manager = PeerManager::new(
        command_rx,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        BgpMetrics::new(),
        rib_tx,
        None,
    )
    .with_readiness_queries(readiness_rx);
    for peer in peers.iter().copied() {
        insert_test_managed_peer(
            &mut manager,
            peer,
            established_export_policy_test_session(peer, Arc::clone(&attempts), None),
            false,
        );
    }
    let manager_task = tokio::spawn(manager.run());

    let (apply_reply, mut apply_response) = oneshot::channel();
    command_tx
        .send(PeerManagerCommand::ApplyPolicyImpactSnapshot {
            static_targets: peers
                .iter()
                .copied()
                .map(|address| ResolvedPeerPolicy {
                    address,
                    interface: None,
                    import_policy: None,
                    export_policy: Some(deny_policy_chain()),
                })
                .collect(),
            dynamic_ranges: Vec::new(),
            reply: apply_reply,
        })
        .await
        .unwrap();
    skip_destination_prestage(&mut rib_rx).await;
    let RibUpdate::ReplacePeerExportPolicies {
        reply: rib_reply, ..
    } = recv_after_clean_restore(&mut rib_rx).await.unwrap()
    else {
        panic!("expected cohort RIB command");
    };

    let (mutation_reply, mut mutation_response) = oneshot::channel();
    command_tx
        .send(PeerManagerCommand::SyncExplainConfig {
            enabled: false,
            cache_size: 17,
            reject_retention_enabled: true,
            reject_retention_capacity: 1024,
            reply: mutation_reply,
        })
        .await
        .unwrap();

    for _ in 0..8 {
        let (readiness_reply, readiness_response) = oneshot::channel();
        readiness_tx
            .send(PeerManagerReadinessQuery::Ping {
                reply: readiness_reply,
            })
            .await
            .unwrap();
        tokio::time::timeout(
            rustbgpd_api::health_probe::CORE_READINESS_DEADLINE,
            readiness_response,
        )
        .await
        .expect("live readiness must stay inside the unchanged 200ms deadline")
        .unwrap();
    }
    let (health_rib_tx, mut health_rib_rx) = mpsc::channel(1);
    let probe =
        rustbgpd_api::health_probe::CoreReadinessProbe::new(command_tx.clone(), health_rib_tx)
            .with_peer_manager_readiness(readiness_tx.clone());
    let (health, ()) = tokio::join!(probe.snapshot(), async {
        let RibUpdate::QueryLocRibCount { reply } =
            health_rib_rx.recv().await.expect("core RIB query")
        else {
            panic!("core readiness must use the read-only RIB count query");
        };
        reply.send(17).unwrap();
    });
    assert_eq!(
        health
            .expect("complete core readiness must beat its unchanged deadline")
            .total_routes,
        17
    );
    assert!(
        matches!(
            mutation_response.try_recv(),
            Err(oneshot::error::TryRecvError::Empty)
        ),
        "ordinary mutation lane must stay blocked behind the policy transaction"
    );
    assert!(
        matches!(
            apply_response.try_recv(),
            Err(oneshot::error::TryRecvError::Empty)
        ),
        "readiness must not fabricate cohort completion"
    );

    // The successfully enqueued RIB transaction owns its reply. Advancing
    // beyond the ordinary per-peer five-second deadline must not start a
    // competing rollback while the forward RIB commit can still complete.
    tokio::time::advance(RIB_REPLY_TIMEOUT + Duration::from_secs(1)).await;
    for _ in 0..3 {
        tokio::task::yield_now().await;
    }
    assert_eq!(
        attempts.load(Ordering::SeqCst),
        peers.len(),
        "no session rollback may race an owned forward RIB transaction"
    );
    assert!(
        matches!(rib_rx.try_recv(), Err(mpsc::error::TryRecvError::Empty)),
        "the prior timeout would enqueue a per-peer rollback while the forward reply remained owned"
    );
    assert!(matches!(
        mutation_response.try_recv(),
        Err(oneshot::error::TryRecvError::Empty)
    ));
    assert!(matches!(
        apply_response.try_recv(),
        Err(oneshot::error::TryRecvError::Empty)
    ));

    let (late_readiness_reply, late_readiness_response) = oneshot::channel();
    readiness_tx
        .send(PeerManagerReadinessQuery::Ping {
            reply: late_readiness_reply,
        })
        .await
        .unwrap();
    tokio::time::timeout(
        rustbgpd_api::health_probe::CORE_READINESS_DEADLINE,
        late_readiness_response,
    )
    .await
    .expect("readiness must remain live beyond the former five-second cohort timeout")
    .unwrap();
    assert_eq!(attempts.load(Ordering::SeqCst), peers.len());

    rib_reply
        .send(Ok(rustbgpd_rib::ExportPolicyCohortOutcome::Committed))
        .unwrap();
    apply_response.await.unwrap().unwrap();
    mutation_response.await.unwrap();
    command_tx.send(PeerManagerCommand::Shutdown).await.unwrap();
    manager_task.await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn export_only_snapshot_services_readiness_during_stalled_session_apply() {
    use rustbgpd_api::peer_types::{PeerManagerReadinessQuery, ResolvedPeerPolicy};

    let stalled = IpAddr::V4(Ipv4Addr::new(10, 34, 0, 1));
    let responsive = IpAddr::V4(Ipv4Addr::new(10, 34, 0, 2));
    let attempts = Arc::new(AtomicUsize::new(0));
    let (rib_tx, mut rib_rx) = mpsc::channel::<RibUpdate>(16);
    let (command_tx, command_rx) = mpsc::channel(16);
    let (readiness_tx, readiness_rx) = mpsc::channel(16);
    let mut manager = PeerManager::new(
        command_rx,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        BgpMetrics::new(),
        rib_tx,
        None,
    )
    .with_readiness_queries(readiness_rx);
    let (stalled_handle, entered, release, state_queries) =
        stalled_export_policy_test_session(stalled);
    insert_test_managed_peer(&mut manager, stalled, stalled_handle, false);
    insert_test_managed_peer(
        &mut manager,
        responsive,
        established_export_policy_test_session(responsive, attempts, None),
        false,
    );
    let manager_task = tokio::spawn(manager.run());

    let (apply_reply, mut apply_response) = oneshot::channel();
    command_tx
        .send(PeerManagerCommand::ApplyPolicyImpactSnapshot {
            static_targets: [stalled, responsive]
                .into_iter()
                .map(|address| ResolvedPeerPolicy {
                    address,
                    interface: None,
                    import_policy: None,
                    export_policy: Some(deny_policy_chain()),
                })
                .collect(),
            dynamic_ranges: Vec::new(),
            reply: apply_reply,
        })
        .await
        .unwrap();
    skip_destination_prestage(&mut rib_rx).await;
    entered.await.unwrap();
    state_queries.store(0, Ordering::SeqCst);
    tokio::time::advance(std::time::Duration::from_millis(250)).await;
    tokio::task::yield_now().await;
    assert!(matches!(
        apply_response.try_recv(),
        Err(oneshot::error::TryRecvError::Empty)
    ));

    let (cancelled_reply, cancelled_response) = oneshot::channel();
    drop(cancelled_response);
    readiness_tx
        .send(PeerManagerReadinessQuery::ActivePeers {
            reply: cancelled_reply,
        })
        .await
        .unwrap();
    tokio::task::yield_now().await;
    tokio::time::advance(std::time::Duration::from_millis(100)).await;
    tokio::task::yield_now().await;

    let (readiness_reply, readiness_response) = oneshot::channel();
    readiness_tx
        .send(PeerManagerReadinessQuery::ActivePeers {
            reply: readiness_reply,
        })
        .await
        .unwrap();
    let active = tokio::time::timeout(
        rustbgpd_api::health_probe::CORE_READINESS_DEADLINE,
        readiness_response,
    )
    .await
    .expect("readiness must beat the unchanged 200ms deadline")
    .unwrap();
    assert_eq!(active, 0, "no test session publishes Established");

    release.notify_one();
    let RibUpdate::ReplacePeerExportPolicies {
        reply: rib_reply, ..
    } = recv_after_clean_restore(&mut rib_rx).await.unwrap()
    else {
        panic!("expected cohort RIB command after the stalled session resumes");
    };
    rib_reply
        .send(Ok(rustbgpd_rib::ExportPolicyCohortOutcome::Committed))
        .unwrap();
    apply_response.await.unwrap().unwrap();
    assert_session_state_query_count(&state_queries, 0).await;
    command_tx.send(PeerManagerCommand::Shutdown).await.unwrap();
    manager_task.await.unwrap();
}

#[tokio::test]
async fn export_only_snapshot_restores_newest_first_after_session_failure() {
    use rustbgpd_api::peer_types::ResolvedPeerPolicy;

    let first = IpAddr::V4(Ipv4Addr::new(10, 31, 0, 1));
    let second = IpAddr::V4(Ipv4Addr::new(10, 31, 0, 2));
    let first_attempts = Arc::new(AtomicUsize::new(0));
    let second_attempts = Arc::new(AtomicUsize::new(0));
    let rib_single_restores = Arc::new(AtomicUsize::new(0));
    let (rib_tx, mut rib_rx) = mpsc::channel::<RibUpdate>(16);
    let restores = Arc::clone(&rib_single_restores);
    let rib_task = tokio::spawn(async move {
        while let Some(update) = recv_after_clean_restore(&mut rib_rx).await {
            match update {
                RibUpdate::RestorePeerExportPoliciesAuthoritatively {
                    replacements,
                    reply,
                } => {
                    restores.fetch_add(replacements.len(), Ordering::SeqCst);
                    let _ = reply.send(Ok(replacements
                        .into_iter()
                        .rev()
                        .map(
                            |replacement| rustbgpd_rib::PeerExportPolicyRestoreReceipt::Restored {
                                original_matched: false,
                                peer: replacement.peer,
                            },
                        )
                        .collect()));
                }
                RibUpdate::ReplacePeerExportPolicies { .. } => {
                    panic!("the RIB batch must not run after a session-side cohort failure");
                }
                _ => {}
            }
        }
    });

    let (_command_tx, command_rx) = mpsc::channel(16);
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
    insert_test_managed_peer(
        &mut manager,
        first,
        established_export_policy_test_session(first, Arc::clone(&first_attempts), None),
        false,
    );
    insert_test_managed_peer(
        &mut manager,
        second,
        established_export_policy_test_session(second, Arc::clone(&second_attempts), Some(1)),
        false,
    );
    let next = deny_policy_chain();
    let result = manager
        .apply_resolved_policy_snapshot(
            [first, second]
                .into_iter()
                .map(|address| ResolvedPeerPolicy {
                    address,
                    interface: None,
                    import_policy: None,
                    export_policy: Some(next.clone()),
                })
                .collect(),
        )
        .await;
    assert!(
        result
            .as_ref()
            .is_err_and(|error| error.contains("already-applied peers restored")),
        "cohort failure must surface with an explicit successful rollback: {result:?}"
    );
    assert_eq!(first_attempts.load(Ordering::SeqCst), 2);
    assert_eq!(
        second_attempts.load(Ordering::SeqCst),
        2,
        "the failing session must have its prior chain reasserted too"
    );
    // LOAD-BEARING: planning RIB compensation for the session whose forward
    // command failed increases this to two and makes the assertion red.
    assert_eq!(rib_single_restores.load(Ordering::SeqCst), 1);
    for peer in [first, second] {
        let peer_state = manager.peers.get(&key(peer)).unwrap();
        assert!(peer_state.export_policy.is_none());
        assert!(!peer_state.pending_export_apply);
        assert!(!peer_state.pending_refresh);
    }

    for peer in [first, second] {
        manager.delete_peer(key(peer), false).await.unwrap();
    }
    drop(manager);
    rib_task.await.unwrap();
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "the ordering regression keeps the blocked batch, readiness lane, rollback receipts, and final peer state together"
)]
async fn export_only_snapshot_restores_newest_first_after_rib_batch_failure() {
    use rustbgpd_api::peer_types::{PeerManagerReadinessQuery, ResolvedPeerPolicy};

    let first = IpAddr::V4(Ipv4Addr::new(10, 32, 0, 1));
    let second = IpAddr::V4(Ipv4Addr::new(10, 32, 0, 2));
    let attempts = Arc::new(AtomicUsize::new(0));
    let (rib_tx, mut rib_rx) = mpsc::channel::<RibUpdate>(16);
    let (batch_seen_tx, batch_seen_rx) = oneshot::channel();
    let release_batch = Arc::new(tokio::sync::Notify::new());
    let task_release = Arc::clone(&release_batch);
    let rib_task = tokio::spawn(async move {
        let mut restore_order = Vec::new();
        let mut batch_seen_tx = Some(batch_seen_tx);
        while let Some(update) = recv_after_clean_restore(&mut rib_rx).await {
            match update {
                RibUpdate::ReplacePeerExportPolicies { reply, .. } => {
                    if let Some(batch_seen) = batch_seen_tx.take() {
                        let _ = batch_seen.send(());
                    }
                    task_release.notified().await;
                    drop(reply);
                }
                RibUpdate::RestorePeerExportPoliciesAuthoritatively {
                    replacements,
                    reply,
                } => {
                    restore_order.extend(
                        replacements
                            .iter()
                            .rev()
                            .map(|replacement| replacement.peer),
                    );
                    let _ = reply.send(Ok(restore_order
                        .iter()
                        .copied()
                        .map(
                            |peer| rustbgpd_rib::PeerExportPolicyRestoreReceipt::Restored {
                                original_matched: false,
                                peer,
                            },
                        )
                        .collect()));
                }
                _ => {}
            }
        }
        restore_order
    });

    let (_command_tx, command_rx) = mpsc::channel(16);
    let (readiness_tx, readiness_rx) = mpsc::channel(4);
    let mut manager = PeerManager::new(
        command_rx,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        BgpMetrics::new(),
        rib_tx,
        None,
    )
    .with_readiness_queries(readiness_rx);
    for peer in [first, second] {
        insert_test_managed_peer(
            &mut manager,
            peer,
            established_export_policy_test_session(peer, Arc::clone(&attempts), None),
            false,
        );
    }
    let next = deny_policy_chain();
    let apply = manager.apply_resolved_policy_snapshot(
        [first, second]
            .into_iter()
            .map(|address| ResolvedPeerPolicy {
                address,
                interface: None,
                import_policy: None,
                export_policy: Some(next.clone()),
            })
            .collect(),
    );
    let readiness = async {
        batch_seen_rx.await.unwrap();
        let (reply, response) = oneshot::channel();
        readiness_tx
            .send(PeerManagerReadinessQuery::Ping { reply })
            .await
            .unwrap();
        tokio::time::timeout(
            rustbgpd_api::health_probe::CORE_READINESS_DEADLINE,
            response,
        )
        .await
        .expect("readiness must remain live while the RIB batch reply is held")
        .unwrap();
        release_batch.notify_one();
    };
    let (result, ()) = tokio::join!(apply, readiness);
    assert!(
        result
            .as_ref()
            .is_err_and(|error| error.contains("RIB manager dropped cohort reply")
                && error.contains("already-applied peers restored")),
        "a dropped owned RIB reply must restore every session and RIB policy: {result:?}"
    );
    assert_eq!(attempts.load(Ordering::SeqCst), 4);
    for peer in [first, second] {
        let peer_state = manager.peers.get(&key(peer)).unwrap();
        assert!(peer_state.export_policy.is_none());
        assert!(!peer_state.pending_export_apply);
        assert!(!peer_state.pending_refresh);
    }

    for peer in [first, second] {
        manager.delete_peer(key(peer), false).await.unwrap();
    }
    drop(manager);
    assert_eq!(
        rib_task.await.unwrap(),
        vec![PeerId::from_addr(second), PeerId::from_addr(first)]
    );
}

type DispatchReply = oneshot::Sender<Result<(), rustbgpd_transport::PeerCommandError>>;
type RefreshLog = Arc<Mutex<Vec<(IpAddr, Afi, tokio::time::Instant)>>>;

#[derive(Default)]
enum FirstRefresh {
    #[default]
    Accept,
    Reject,
    Hold(oneshot::Sender<DispatchReply>),
}

/// Session model for the deferred-refresh dispatch regressions: answers every
/// command except the selected first refresh or dispatch probe. The shared
/// log records forward and rollback requests in the order the sessions see them.
fn deferred_dispatch_test_session(
    addr: IpAddr,
    refreshes: RefreshLog,
    refresh_signal: Option<Arc<Notify>>,
    mut first_refresh: FirstRefresh,
    hold_dispatch_query: Option<(Arc<Notify>, Arc<Notify>)>,
) -> PeerHandle {
    use rustbgpd_transport::{PeerCommand, PeerCommandError};

    let (session_tx, mut session_rx) = mpsc::channel::<PeerCommand>(16);
    let task = tokio::spawn(async move {
        let mut queries = 0usize;
        while let Some(command) = session_rx.recv().await {
            match command {
                PeerCommand::UpdateImportPolicy { reply, .. }
                | PeerCommand::UpdateExportPolicy { reply, .. } => {
                    let _ = reply.send(Ok(()));
                }
                PeerCommand::SendRouteRefresh { afi, reply, .. } => {
                    refreshes
                        .lock()
                        .unwrap()
                        .push((addr, afi, tokio::time::Instant::now()));
                    let result = match std::mem::take(&mut first_refresh) {
                        FirstRefresh::Accept => Ok(()),
                        FirstRefresh::Reject => Err(PeerCommandError::CommandFailed(
                            "injected route refresh rejection".to_string(),
                        )),
                        FirstRefresh::Hold(held) => {
                            held.send(reply)
                                .expect("test owns the refresh acknowledgement");
                            continue;
                        }
                    };
                    let _ = reply.send(result);
                    if let Some(signal) = &refresh_signal {
                        signal.notify_one();
                    }
                }
                PeerCommand::QueryState { reply } => {
                    queries += 1;
                    // The import change's preflight qualification and cohort
                    // admission come first; the third is the dispatch probe.
                    if queries == 3
                        && let Some((entered, release)) = &hold_dispatch_query
                    {
                        entered.notify_one();
                        release.notified().await;
                    }
                    let _ = reply.send(policy_test_peer_state(addr, SessionState::Established));
                }
                PeerCommand::Shutdown => break,
                _ => {}
            }
        }
        Ok(())
    });
    PeerHandle::from_parts(session_tx, task)
}

fn import_and_export_targets(
    peers: &[IpAddr],
) -> Vec<rustbgpd_api::peer_types::ResolvedPeerPolicy> {
    let changed_import = validation_policy_chain(ImportValidationDependency::Rpki);
    peers
        .iter()
        .map(|&address| rustbgpd_api::peer_types::ResolvedPeerPolicy {
            address,
            interface: None,
            import_policy: Some(changed_import.clone()),
            export_policy: Some(deny_policy_chain()),
        })
        .collect()
}

/// After one member rejects its refresh, keep the other issued request
/// alive until it settles. Start no further requests, then restore every
/// captured peer, including those that never received the forward refresh.
#[tokio::test(start_paused = true)]
#[expect(
    clippy::too_many_lines,
    reason = "the regression keeps the RIB model, forward order, rollback order, and restored state in one scenario"
)]
async fn deferred_refresh_dispatch_drains_issued_replies_before_compensation() {
    let peers = [
        IpAddr::V4(Ipv4Addr::new(10, 46, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 46, 0, 2)),
        IpAddr::V4(Ipv4Addr::new(10, 46, 0, 3)),
        IpAddr::V4(Ipv4Addr::new(10, 46, 0, 4)),
    ];
    let failing = peers[1];
    let rejected = Arc::new(Notify::new());
    let (hold, submitted) = oneshot::channel();
    let mut hold = Some(hold);
    let refreshes = Arc::new(Mutex::new(Vec::new()));
    let (rib_tx, mut rib_rx) = mpsc::channel::<RibUpdate>(16);
    let rib_log = Arc::clone(&refreshes);
    let restored = Arc::new(Mutex::new(Vec::new()));
    let rib_restored = Arc::clone(&restored);
    let _rib_task = tokio::spawn(async move {
        while let Some(update) = recv_after_clean_restore(&mut rib_rx).await {
            match update {
                RibUpdate::PrepareExportPolicyDestination { reply, .. } => {
                    let _ = reply.send(Err("test: prestage skipped".to_string()));
                }
                RibUpdate::ReplacePeerExportPolicies { reply, .. } => {
                    assert!(
                        rib_log.lock().unwrap().is_empty(),
                        "no deferred refresh may fire before the cohort commit"
                    );
                    let _ = reply.send(Ok(rustbgpd_rib::ExportPolicyCohortOutcome::Committed));
                }
                RibUpdate::RestorePeerExportPoliciesAuthoritatively {
                    replacements,
                    reply,
                } => {
                    let peers: Vec<PeerId> = replacements
                        .iter()
                        .map(|replacement| replacement.peer)
                        .collect();
                    rib_restored
                        .lock()
                        .unwrap()
                        .extend(peers.iter().map(|peer| peer.addr()));
                    let _ = reply.send(Ok(peers
                        .into_iter()
                        .rev()
                        .map(
                            |peer| rustbgpd_rib::PeerExportPolicyRestoreReceipt::Restored {
                                original_matched: false,
                                peer,
                            },
                        )
                        .collect()));
                }
                _ => {}
            }
        }
    });
    let (_command_tx, command_rx) = mpsc::channel(16);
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
    manager.set_deferred_refresh_issue_width(2);
    for peer in peers {
        insert_test_managed_peer(
            &mut manager,
            peer,
            deferred_dispatch_test_session(
                peer,
                Arc::clone(&refreshes),
                (peer == failing).then(|| Arc::clone(&rejected)),
                if peer == peers[0] {
                    FirstRefresh::Hold(hold.take().unwrap())
                } else if peer == failing {
                    FirstRefresh::Reject
                } else {
                    FirstRefresh::Accept
                },
                None,
            ),
            false,
        );
    }
    // The outstanding peer has another family queued. Collect its first
    // ACK after the rejection, but do not start the second family.
    manager
        .peers
        .get_mut(&key(peers[0]))
        .unwrap()
        .transport_config
        .peer
        .families
        .push((Afi::Ipv6, Safi::Unicast));

    let apply =
        manager.apply_resolved_policy_snapshot_classified(import_and_export_targets(&peers), true);
    let settle = async {
        let mut reply = submitted.await.expect("first request issued");
        rejected.notified().await;
        // Let the manager consume the rejection and cross a grant interval
        // with the first request still outstanding (paused time).
        assert!(
            tokio::time::timeout(PEER_QUERY_TIMEOUT, reply.closed())
                .await
                .is_err()
        );
        assert!(
            restored.lock().unwrap().is_empty(),
            "rollback started before settlement"
        );
        reply
            .send(Ok(()))
            .expect("manager must still consume the issued receipt");
    };
    let (result, ()) = tokio::join!(apply, settle);
    let failure = result.expect_err("a rejected deferred refresh must unwind the cohort");
    assert_eq!(
        failure.code,
        RuntimeConfigPolicyFailureCode::RouteRefreshRejected
    );
    assert!(
        failure.message().contains(&format!(
            "failed to apply resolved policy to {failing}: route refresh:"
        )) && failure.message().contains("already-applied peers restored"),
        "compensated outcome expected: {}",
        failure.message()
    );
    // Cross-peer receipt order within a grant is unspecified; compensation
    // still restores in reverse order after both issued requests settle.
    let refreshes: Vec<_> = refreshes
        .lock()
        .unwrap()
        .iter()
        .map(|&(addr, afi, _)| (addr, afi))
        .collect();
    let mut issued = refreshes[..2].to_vec();
    issued.sort_unstable_by_key(|&(addr, _)| addr);
    assert_eq!(issued, [(peers[0], Afi::Ipv4), (failing, Afi::Ipv4)]);
    assert_eq!(
        refreshes[2..],
        [
            (peers[3], Afi::Ipv4),
            (peers[2], Afi::Ipv4),
            (peers[1], Afi::Ipv4),
            (peers[0], Afi::Ipv4),
            (peers[0], Afi::Ipv6)
        ],
        "rollback refreshes run newest-first after the forward refreshes stop"
    );
    let mut restored = restored.lock().unwrap().clone();
    restored.sort();
    assert_eq!(
        restored,
        peers.to_vec(),
        "every cohort member's RIB export is restored"
    );
    for peer in peers {
        let state = manager.peers.get(&key(peer)).unwrap();
        assert_eq!(state.import_policy, None, "{peer} import restored");
        assert_eq!(state.export_policy, None, "{peer} export restored");
        assert!(!state.pending_export_apply, "{peer} export debt");
        assert!(
            !state.pending_refresh,
            "{peer} refresh debt after a delivered rollback refresh"
        );
    }
}

/// LAN-1996: a session that is slow to answer the dispatch state probe does
/// not hold the readiness lane. The second member's probe is withheld; once
/// the first member's refresh has fired the loop is waiting on that probe,
/// and a readiness query sent then must be answered before the probe's own
/// 100 ms deadline (an answer only at the next seam would come after it).
#[tokio::test(start_paused = true)]
async fn deferred_refresh_dispatch_serves_readiness_while_a_probe_is_held() {
    use rustbgpd_api::peer_types::PeerManagerReadinessQuery;

    let peers = [
        IpAddr::V4(Ipv4Addr::new(10, 47, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 47, 0, 2)),
    ];
    let refreshes = Arc::new(Mutex::new(Vec::new()));
    let entered = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let first_refreshed = Arc::new(Notify::new());
    let (rib_tx, mut rib_rx) = mpsc::channel::<RibUpdate>(16);
    let (_command_tx, command_rx) = mpsc::channel(16);
    let (readiness_tx, readiness_rx) = mpsc::channel(16);
    let mut manager = PeerManager::new(
        command_rx,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        BgpMetrics::new(),
        rib_tx,
        None,
    )
    .with_readiness_queries(readiness_rx);
    insert_test_managed_peer(
        &mut manager,
        peers[0],
        deferred_dispatch_test_session(
            peers[0],
            Arc::clone(&refreshes),
            Some(Arc::clone(&first_refreshed)),
            FirstRefresh::Accept,
            None,
        ),
        false,
    );
    insert_test_managed_peer(
        &mut manager,
        peers[1],
        deferred_dispatch_test_session(
            peers[1],
            Arc::clone(&refreshes),
            None,
            FirstRefresh::Accept,
            Some((Arc::clone(&entered), Arc::clone(&release))),
        ),
        false,
    );

    let apply =
        manager.apply_resolved_policy_snapshot_classified(import_and_export_targets(&peers), true);
    let drive = async {
        skip_destination_prestage(&mut rib_rx).await;
        let RibUpdate::ReplacePeerExportPolicies { reply, .. } =
            recv_after_clean_restore(&mut rib_rx).await.unwrap()
        else {
            panic!("expected cohort RIB command");
        };
        reply
            .send(Ok(rustbgpd_rib::ExportPolicyCohortOutcome::Committed))
            .unwrap();
        entered.notified().await;
        first_refreshed.notified().await;

        let (ping_reply, ping_response) = oneshot::channel();
        readiness_tx
            .send(PeerManagerReadinessQuery::Ping { reply: ping_reply })
            .await
            .unwrap();
        tokio::time::timeout(PEER_QUERY_TIMEOUT / 2, ping_response)
            .await
            .expect("readiness must be served while the dispatch probe is held")
            .unwrap();
        assert!(
            !refreshes
                .lock()
                .unwrap()
                .iter()
                .any(|&(addr, _, _)| addr == peers[1]),
            "the held member must not be refreshed before its probe answers"
        );
        release.notify_one();
    };
    let (result, ()) = tokio::join!(apply, drive);
    result.expect("both members answer Established, so the cohort commits");
    let seen: Vec<_> = refreshes
        .lock()
        .unwrap()
        .iter()
        .map(|&(addr, _, _)| addr)
        .collect();
    assert_eq!(seen, peers);
}

/// A peer with two eligible families consumes two grants, not one grant
/// for a whole soft reset. Each session still sees its configured order.
#[tokio::test(start_paused = true)]
async fn deferred_refresh_dispatch_charges_each_family() {
    let peers = [IpAddr::from([10, 47, 1, 1]), IpAddr::from([10, 47, 1, 2])];
    let seen = RefreshLog::default();
    let mut manager = test_peer_manager();
    manager.set_deferred_refresh_issue_width(1);
    let (tx, rx) = mpsc::channel(16);
    manager.rib_tx = tx;
    let rib = spawn_restore_rib_stub(rx, true);
    for peer in peers {
        let handle = deferred_dispatch_test_session(
            peer,
            Arc::clone(&seen),
            None,
            FirstRefresh::Accept,
            None,
        );
        insert_test_managed_peer(&mut manager, peer, handle, false);
        manager
            .peers
            .get_mut(&key(peer))
            .unwrap()
            .transport_config
            .peer
            .families
            .push((Afi::Ipv6, Safi::Unicast));
    }
    manager
        .apply_resolved_policy_snapshot_classified(import_and_export_targets(&peers), true)
        .await
        .expect("both peers refresh both families");
    assert_eq!(rib.cohort_transitions.load(Ordering::SeqCst), 1);
    let log = seen.lock().unwrap();
    for peer in peers {
        let families: Vec<_> = log
            .iter()
            .filter(|&&(addr, _, _)| addr == peer)
            .map(|&(_, afi, _)| afi)
            .collect();
        assert_eq!(families, [Afi::Ipv4, Afi::Ipv6]);
    }
    for pair in log.windows(2) {
        assert!(
            pair[1].2 - pair[0].2 >= Duration::from_millis(25),
            "a second peer/family used the first request's grant: {pair:?}"
        );
    }
}

/// The next RIB command, or a test failure if the transaction sends none: a
/// mutation that stops the walk without rolling back must fail, not hang.
async fn recv_rib(rib_rx: &mut mpsc::Receiver<RibUpdate>) -> RibUpdate {
    tokio::time::timeout(Duration::from_secs(30), recv_after_clean_restore(rib_rx))
        .await
        .expect("the transaction sent no further RIB command")
        .expect("RIB channel closed")
}

/// `count` Established peers moving to one export chain, with a RIB stub the
/// caller drives through the cohort handoff to the authoritative batch.
fn paced_handoff_fixture(
    octet: u8,
    count: u8,
) -> (
    PeerManager,
    mpsc::Receiver<RibUpdate>,
    Vec<IpAddr>,
    Arc<AtomicUsize>,
) {
    let peers: Vec<_> = (1..=count)
        .map(|last| IpAddr::V4(Ipv4Addr::new(10, octet, 0, last)))
        .collect();
    let installs = Arc::new(AtomicUsize::new(0));
    let (rib_tx, rib_rx) = mpsc::channel::<RibUpdate>(16);
    let (_command_tx, command_rx) = mpsc::channel(16);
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
    for &peer in &peers {
        insert_test_managed_peer(
            &mut manager,
            peer,
            established_export_policy_test_session(peer, Arc::clone(&installs), None),
            false,
        );
    }
    (manager, rib_rx, peers, installs)
}

fn paced_targets(
    peers: &[IpAddr],
    next: &PolicyChain,
) -> Vec<rustbgpd_api::peer_types::ResolvedPeerPolicy> {
    peers
        .iter()
        .map(|&address| rustbgpd_api::peer_types::ResolvedPeerPolicy {
            address,
            interface: None,
            import_policy: None,
            export_policy: Some(next.clone()),
        })
        .collect()
}

/// Answer the cohort with a handoff and the authoritative batch with the
/// given deferred members (by index); returns the batch's peer identities.
async fn defer_from_batch(
    rib_rx: &mut mpsc::Receiver<RibUpdate>,
    deferred: &[usize],
) -> Vec<PeerId> {
    skip_destination_prestage(rib_rx).await;
    let RibUpdate::ReplacePeerExportPolicies { reply, .. } = recv_rib(rib_rx).await else {
        panic!("expected cohort RIB command");
    };
    reply
        .send(Ok(
            rustbgpd_rib::ExportPolicyCohortOutcome::RequiresAuthoritativePerPeerApply,
        ))
        .unwrap();
    let RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
        replacements,
        reply,
    } = recv_rib(rib_rx).await
    else {
        panic!("expected batched authoritative RIB command");
    };
    let ids: Vec<_> = replacements
        .iter()
        .map(|replacement| replacement.peer)
        .collect();
    reply
        .send(Ok(deferred.iter().map(|&index| ids[index]).collect()))
        .unwrap();
    ids
}

/// The next paced command: its members (in order) and chains, and the cost
/// estimate it carries.
async fn expect_paced(
    rib_rx: &mut mpsc::Receiver<RibUpdate>,
    expected: &[PeerId],
    next: &PolicyChain,
) -> (
    Option<rustbgpd_rib::PacedMemberCost>,
    oneshot::Sender<Result<rustbgpd_rib::PacedApplyOutcome, rustbgpd_rib::RibCommandError>>,
) {
    let RibUpdate::ApplyPacedExportPolicies {
        replacements,
        cost,
        reply,
    } = recv_rib(rib_rx).await
    else {
        panic!("expected one paced RIB command for the remaining members");
    };
    assert_eq!(
        replacements.iter().map(|r| r.peer).collect::<Vec<_>>(),
        expected,
        "the walk sends the remaining members in caller order"
    );
    assert!(
        replacements
            .iter()
            .all(|r| r.export_policy.as_ref() == Some(next))
    );
    (cost, reply)
}

fn paced_reply(pending: &[PeerId], applied: usize, millis: u64) -> rustbgpd_rib::PacedApplyOutcome {
    rustbgpd_rib::PacedApplyOutcome {
        restored_sessions: Vec::new(),
        pending: pending.to_vec(),
        skipped: Vec::new(),
        applied,
        cost: Some(rustbgpd_rib::PacedMemberCost {
            recompute: Duration::from_millis(millis),
            pass_share: Duration::from_millis(millis),
        }),
    }
}

async fn answer_restore(rib_rx: &mut mpsc::Receiver<RibUpdate>, peers: &[IpAddr]) {
    let RibUpdate::RestorePeerExportPoliciesAuthoritatively {
        replacements,
        reply,
    } = recv_rib(rib_rx).await
    else {
        panic!("expected exact rollback RIB batch");
    };
    assert_eq!(
        replacements
            .iter()
            .map(|replacement| replacement.peer.addr())
            .collect::<Vec<_>>(),
        peers,
        "every captured prior is restored, applied or not"
    );
    assert!(
        replacements
            .iter()
            .all(|replacement| replacement.export_policy.is_none())
    );
    reply
        .send(Ok(replacements
            .iter()
            .rev()
            .map(
                |replacement| rustbgpd_rib::PeerExportPolicyRestoreReceipt::Restored {
                    original_matched: false,
                    peer: replacement.peer,
                },
            )
            .collect()))
        .unwrap();
}

/// The batch applied one member inline (a unicast cohort) and handed two
/// EVPN members back: the walk sends them in caller order, carrying the
/// estimate forward; one that left the RIB comes back skipped, and the
/// reload commits.
#[tokio::test]
async fn paced_handoff_walks_the_deferred_list_until_none_remain() {
    let (mut manager, mut rib_rx, peers, installs) = paced_handoff_fixture(44, 3);
    let next = deny_policy_chain();
    let apply = manager.apply_resolved_policy_snapshot(paced_targets(&peers, &next));
    let drive_rib = async {
        // The batch applied member 0 inline and handed 1 and 2 back.
        let ids = defer_from_batch(&mut rib_rx, &[1, 2]).await;
        let (cost, reply) = expect_paced(&mut rib_rx, &ids[1..2], &next).await;
        assert_eq!(cost, None, "the first command has no estimate");
        reply.send(Ok(paced_reply(&[], 1, 40))).unwrap();
        // The next command carries the remaining member and the estimate.
        let (cost, reply) = expect_paced(&mut rib_rx, &ids[2..], &next).await;
        assert_eq!(
            cost.map(|cost| cost.pass_share),
            Some(Duration::from_millis(40))
        );
        reply
            .send(Ok(rustbgpd_rib::PacedApplyOutcome {
                restored_sessions: Vec::new(),
                skipped: ids[2..].to_vec(),
                ..paced_reply(&[], 0, 40)
            }))
            .unwrap();
    };
    let (result, ()) = tokio::join!(apply, drive_rib);
    result.expect("a paced walk that the RIB finishes commits");
    assert!(
        matches!(rib_rx.try_recv(), Err(mpsc::error::TryRecvError::Empty)),
        "no restore and no repeated command after the walk"
    );
    assert_eq!(installs.load(Ordering::SeqCst), peers.len());
    for peer in peers {
        assert_eq!(
            manager.peers.get(&key(peer)).unwrap().export_policy,
            Some(next.clone())
        );
        manager.delete_peer(key(peer), false).await.unwrap();
    }
}

/// One paced command and the reply a stub RIB gives it: the members sent,
/// pending and skipped (by batch index), and the applied count.
type PacedStep<'a> = (&'a [usize], &'a [usize], &'a [usize], usize);

/// Drive a walk over `count` deferred members through `steps`; the walk must
/// refuse the last reply as not accounting for what it sent, and restore
/// every prior.
async fn assert_paced_reply_refused(octet: u8, count: u8, steps: &[PacedStep<'_>]) {
    let (mut manager, mut rib_rx, peers, _installs) = paced_handoff_fixture(octet, count);
    let next = deny_policy_chain();
    let apply = manager.apply_resolved_policy_snapshot(paced_targets(&peers, &next));
    let drive_rib = async {
        let all: Vec<usize> = (0..usize::from(count)).collect();
        let ids = defer_from_batch(&mut rib_rx, &all).await;
        let pick = |indices: &[usize]| indices.iter().map(|&index| ids[index]).collect::<Vec<_>>();
        for &(sent, pending, skipped, applied) in steps {
            let (_, reply) = expect_paced(&mut rib_rx, &pick(sent), &next).await;
            reply
                .send(Ok(rustbgpd_rib::PacedApplyOutcome {
                    restored_sessions: Vec::new(),
                    skipped: pick(skipped),
                    ..paced_reply(&pick(pending), applied, 1)
                }))
                .unwrap();
        }
        answer_restore(&mut rib_rx, &peers).await;
    };
    let (result, ()) = tokio::join!(apply, drive_rib);
    assert!(
        result.as_ref().is_err_and(|error| error
            .contains("does not account for every sent member")
            && error.contains("already-applied peers restored")),
        "{result:?}"
    );
    for peer in peers {
        manager.delete_peer(key(peer), false).await.unwrap();
    }
}

/// A reply that applied and skipped nothing would resend the same command
/// forever.
#[tokio::test]
async fn paced_handoff_refuses_a_reply_without_progress() {
    assert_paced_reply_refused(47, 3, &[(&[0], &[0], &[], 0)]).await;
}

/// The rest must come back in caller order.
#[tokio::test]
async fn paced_handoff_refuses_pending_members_out_of_caller_order() {
    assert_paced_reply_refused(
        48,
        6,
        &[
            (&[0], &[], &[], 1),
            (&[1, 2], &[], &[], 2),
            (&[3, 4, 5], &[5, 4], &[], 1),
        ],
    )
    .await;
}

/// What a command applied is a prefix of what it was sent: a member applied
/// after a pending one would commit out of caller order.
#[tokio::test]
async fn paced_handoff_refuses_a_member_applied_after_a_pending_one() {
    assert_paced_reply_refused(49, 3, &[(&[0], &[], &[], 1), (&[1, 2], &[1], &[], 1)]).await;
}

/// A sent member that is neither applied, pending nor skipped would be lost
/// from the walk.
#[tokio::test]
async fn paced_handoff_refuses_a_reply_that_drops_a_member() {
    assert_paced_reply_refused(50, 3, &[(&[0], &[], &[], 1), (&[1, 2], &[], &[], 1)]).await;
}

/// Each command offers at most twice the previous command's applied members,
/// so a member heavier than any measured yet cannot pull the whole remaining
/// list into one turn.
#[tokio::test]
async fn paced_handoff_offers_at_most_twice_the_previous_applied_members() {
    let (mut manager, mut rib_rx, peers, _installs) = paced_handoff_fixture(51, 7);
    let next = deny_policy_chain();
    let apply = manager.apply_resolved_policy_snapshot(paced_targets(&peers, &next));
    let drive_rib = async {
        let all: Vec<usize> = (0..7).collect();
        let ids = defer_from_batch(&mut rib_rx, &all).await;
        // A stub that applies everything it is sent, with a zero estimate:
        // only the window limits each command.
        for window in [&ids[..1], &ids[1..3], &ids[3..]] {
            let (_, reply) = expect_paced(&mut rib_rx, window, &next).await;
            reply.send(Ok(paced_reply(&[], window.len(), 0))).unwrap();
        }
    };
    let (result, ()) = tokio::join!(apply, drive_rib);
    result.expect("a walk the RIB finishes commits");
    for peer in peers {
        manager.delete_peer(key(peer), false).await.unwrap();
    }
}

fn admission_filler(octet: u8) -> RibUpdate {
    RibUpdate::PeerDown {
        peer: PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, octet, 0, 1))),
        session_id: 1,
    }
}

/// An expired budget admits no command and does not wait for capacity on a
/// full channel.
#[tokio::test(start_paused = true)]
async fn paced_admission_refuses_an_expired_deadline_without_waiting() {
    let (rib_tx, mut rib_rx) = mpsc::channel::<RibUpdate>(1);
    rib_tx.try_send(admission_filler(52)).unwrap();
    let deadline = tokio::time::Instant::now();
    let admitted = tokio::time::timeout(
        Duration::from_secs(1),
        crate::peer_manager::policy::admit_rib_command_before(
            &rib_tx,
            deadline,
            admission_filler(52),
        ),
    )
    .await
    .expect("an expired deadline does not wait for capacity");
    assert!(admitted.is_err());
    rib_rx.try_recv().unwrap();
    assert!(rib_rx.try_recv().is_err(), "nothing admitted");
}

/// A deadline that passes while the command waits for channel capacity
/// admits nothing once capacity frees.
#[tokio::test(start_paused = true)]
async fn paced_admission_rechecks_the_deadline_after_waiting_for_capacity() {
    let (rib_tx, mut rib_rx) = mpsc::channel::<RibUpdate>(1);
    rib_tx.try_send(admission_filler(53)).unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    let admit = tokio::spawn({
        let rib_tx = rib_tx.clone();
        async move {
            crate::peer_manager::policy::admit_rib_command_before(
                &rib_tx,
                deadline,
                admission_filler(53),
            )
            .await
        }
    });
    tokio::task::yield_now().await;
    assert!(!admit.is_finished(), "waiting for capacity");
    tokio::time::advance(Duration::from_secs(20)).await;
    recv_after_clean_restore(&mut rib_rx).await.unwrap();
    assert!(admit.await.unwrap().is_err());
    assert!(
        rib_rx.try_recv().is_err(),
        "nothing admitted after the deadline"
    );
}

/// A RIB error after a partial list fails the reload only after every
/// captured prior is restored: those already applied and those not yet.
#[tokio::test]
async fn paced_handoff_mid_walk_failure_restores_every_prior() {
    check_partial_walk_rollback(false, false).await;
}

#[tokio::test]
async fn partial_clean_commit_restores_all_clients_after_a_later_paced_failure() {
    check_partial_walk_rollback(true, false).await;
}

#[tokio::test]
async fn partial_clean_commit_releases_its_preparation_before_rollback() {
    check_partial_walk_rollback(true, true).await;
}

async fn check_partial_walk_rollback(partial_clean: bool, prepared: bool) {
    let (mut manager, mut rib_rx, peers, installs) = paced_handoff_fixture(45, 3);
    let next = deny_policy_chain();
    let apply = manager.apply_resolved_policy_snapshot(paced_targets(&peers, &next));
    let drive_rib = async {
        let mut issued = None;
        let ids = if partial_clean {
            issued = prepare_for_handoff(&mut rib_rx, prepared).await;
            let RibUpdate::ReplacePeerExportPolicies {
                replacements,
                reply,
                preparation,
            } = recv_rib(&mut rib_rx).await
            else {
                panic!("expected clean cohort");
            };
            assert_eq!(preparation, issued);
            let deferred: Vec<_> = replacements
                .iter()
                .skip(usize::from(!prepared))
                .map(|r| r.peer)
                .collect();
            reply
                .send(Ok(
                    rustbgpd_rib::ExportPolicyCohortOutcome::CommittedExcept {
                        peers: deferred.clone(),
                        prepared_batch: issued,
                    },
                ))
                .unwrap();
            deferred
        } else {
            defer_from_batch(&mut rib_rx, &[0, 1, 2]).await
        };
        // The first command applies one member; the second fails partway
        // through the list.
        let (_, reply) = expect_paced(&mut rib_rx, &ids[..1], &next).await;
        reply.send(Ok(paced_reply(&[], 1, 40))).unwrap();
        let (_, reply) = expect_paced(&mut rib_rx, &ids[1..], &next).await;
        reply
            .send(Err(rustbgpd_rib::RibCommandError::internal(
                "synthetic step failure",
            )))
            .unwrap();
        if let Some(id) = issued {
            expect_preparation_settled(&mut rib_rx, id).await;
        }
        answer_restore(&mut rib_rx, &peers).await;
    };
    let (result, ()) = tokio::join!(apply, drive_rib);
    assert!(
        result
            .as_ref()
            .is_err_and(|error| error.contains("synthetic step failure")
                && error.contains("already-applied peers restored")),
        "{result:?}"
    );
    assert_eq!(installs.load(Ordering::SeqCst), peers.len() * 2);
    for peer in peers {
        let state = manager.peers.get(&key(peer)).unwrap();
        assert!(state.export_policy.is_none());
        assert!(!state.pending_export_apply);
        manager.delete_peer(key(peer), false).await.unwrap();
    }
}

/// The cohort batch and its paced commands are bounded by a stall timeout,
/// not by a total: a batch that takes 70 s and two commands that each answer
/// 70 s after the previous one are all accepted, 210 s into the walk. The
/// next command is never answered, so the walk ends `RIB_BATCH_REPLY_TIMEOUT`
/// after the last completed command and the reload restores. A deadline
/// renewed only by the batch would refuse the second command's answer.
#[tokio::test(start_paused = true)]
async fn paced_handoff_walk_is_bounded_by_a_stall_timeout() {
    let (mut manager, mut rib_rx, peers, _installs) = paced_handoff_fixture(46, 3);
    let next = deny_policy_chain();
    let apply = manager.apply_resolved_policy_snapshot(paced_targets(&peers, &next));
    let drive_rib = async {
        skip_destination_prestage(&mut rib_rx).await;
        let RibUpdate::ReplacePeerExportPolicies { reply, .. } = recv_rib(&mut rib_rx).await else {
            panic!("expected cohort RIB command");
        };
        reply
            .send(Ok(
                rustbgpd_rib::ExportPolicyCohortOutcome::RequiresAuthoritativePerPeerApply,
            ))
            .unwrap();
        let RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
            replacements,
            reply,
        } = recv_rib(&mut rib_rx).await
        else {
            panic!("expected batched authoritative RIB command");
        };
        tokio::time::sleep(Duration::from_secs(70)).await;
        let ids: Vec<_> = replacements
            .iter()
            .map(|replacement| replacement.peer)
            .collect();
        reply.send(Ok(ids.clone())).unwrap();
        let (_, slow) = expect_paced(&mut rib_rx, &ids[..1], &next).await;
        tokio::time::sleep(Duration::from_secs(70)).await;
        assert!(
            slow.send(Ok(paced_reply(&[], 1, 1))).is_ok(),
            "a command that completes 70 s after the previous one is inside the stall timeout"
        );
        let (_, slower) = expect_paced(&mut rib_rx, &ids[1..], &next).await;
        tokio::time::sleep(Duration::from_secs(70)).await;
        assert!(
            slower.send(Ok(paced_reply(&ids[2..], 1, 1))).is_ok(),
            "each completed command renews the stall timeout"
        );
        let (_, stalled) = expect_paced(&mut rib_rx, &ids[2..], &next).await;
        tokio::time::sleep(RIB_BATCH_REPLY_TIMEOUT + Duration::from_secs(1)).await;
        assert!(
            stalled.send(Ok(paced_reply(&[], 1, 1))).is_err(),
            "the command's wait ended at the stall timeout"
        );
        answer_restore(&mut rib_rx, &peers).await;
    };
    let started = tokio::time::Instant::now();
    let apply = async {
        let result = apply.await;
        (result, started.elapsed())
    };
    let ((result, applied_after), ()) = tokio::join!(apply, drive_rib);
    assert!(
        result
            .as_ref()
            .is_err_and(|error| error.contains("policy-walk stall timeout")
                && error.contains("already-applied peers restored")),
        "{result:?}"
    );
    assert!(
        applied_after >= Duration::from_secs(210) + RIB_BATCH_REPLY_TIMEOUT
            && applied_after < Duration::from_secs(212) + RIB_BATCH_REPLY_TIMEOUT,
        "the walk ends one stall timeout after the last completed command, then waits for the restore the stub answers a second later: {applied_after:?}"
    );
    for peer in peers {
        assert!(
            manager
                .peers
                .get(&key(peer))
                .unwrap()
                .export_policy
                .is_none()
        );
        manager.delete_peer(key(peer), false).await.unwrap();
    }
}

/// The cohort walk's budget is its own: the authoritative remainder anchors
/// the transaction's forward budget at its first command, as before pacing.
/// The cohort batch replies at 100 s and its paced command 10 s later; the
/// remainder's one command replies 30 s after that, at 140 s, inside its own
/// budget. One budget shared by the cohort walk and the remainder would
/// expire at 120 s and roll the reload back.
#[tokio::test(start_paused = true)]
async fn paced_cohort_walk_does_not_spend_the_remainder_budget() {
    let (mut manager, mut rib_rx, peers, _installs) = paced_handoff_fixture(54, 4);
    let next = deny_policy_chain();
    let mut targets = paced_targets(&peers, &next);
    // A distinct chain keeps the fourth peer out of the cohort.
    targets[3].export_policy = Some(distinct_deny_policy_chain(1));
    let apply = manager.apply_resolved_policy_snapshot(targets);
    let drive_rib = async {
        skip_destination_prestage(&mut rib_rx).await;
        let RibUpdate::ReplacePeerExportPolicies { reply, .. } = recv_rib(&mut rib_rx).await else {
            panic!("expected cohort RIB command");
        };
        reply
            .send(Ok(
                rustbgpd_rib::ExportPolicyCohortOutcome::RequiresAuthoritativePerPeerApply,
            ))
            .unwrap();
        let RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
            replacements,
            reply,
        } = recv_rib(&mut rib_rx).await
        else {
            panic!("expected batched authoritative RIB command");
        };
        let ids: Vec<_> = replacements
            .iter()
            .map(|replacement| replacement.peer)
            .collect();
        assert_eq!(ids.len(), 3, "the cohort is the three shared-chain peers");
        tokio::time::sleep(Duration::from_secs(100)).await;
        reply.send(Ok(ids[2..].to_vec())).unwrap();
        let (_, reply) = expect_paced(&mut rib_rx, &ids[2..], &next).await;
        tokio::time::sleep(Duration::from_secs(10)).await;
        reply.send(Ok(paced_reply(&[], 1, 1))).unwrap();
        let RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
            replacements,
            reply,
        } = recv_rib(&mut rib_rx).await
        else {
            panic!("expected the remainder's batch of one");
        };
        assert_eq!(sole_replacement(replacements).peer.addr(), peers[3]);
        tokio::time::sleep(Duration::from_secs(30)).await;
        // A walk that already timed out dropped the reply; the result says so.
        let _ = reply.send(Ok(Vec::new()));
    };
    let (result, ()) = tokio::join!(apply, drive_rib);
    result.expect("the remainder runs on its own budget and the reload commits");
    assert!(
        matches!(rib_rx.try_recv(), Err(mpsc::error::TryRecvError::Empty)),
        "no restore after the commit"
    );
    for peer in peers {
        manager.delete_peer(key(peer), false).await.unwrap();
    }
}

/// Every chain one restore-test session was asked to install, in order,
/// and for each administrative reset the number of import chains installed
/// when it arrived.
#[derive(Default)]
struct RestoreSessionLog {
    imports: Mutex<Vec<Option<rustbgpd_policy::PolicyChain>>>,
    exports: Mutex<Vec<Option<rustbgpd_policy::PolicyChain>>>,
    refreshes: AtomicUsize,
    resets: Mutex<Vec<usize>>,
}

/// How a restore-test session answers a Route Refresh.
#[derive(Clone, Copy)]
enum RefreshAnswer {
    Sent,
    /// As a session that did not negotiate Route Refresh.
    Unsupported,
    /// Never: the reply is dropped, as by a session that is ending.
    Lost,
}

/// An Established session that records each chain it is sent. It fails its
/// first export install when `fail_export` is set, and answers a Route
/// Refresh as `refresh` says.
fn restore_recording_session(
    addr: IpAddr,
    log: Arc<RestoreSessionLog>,
    fail_export: bool,
    refresh: RefreshAnswer,
) -> PeerHandle {
    use rustbgpd_transport::{PeerCommand, PeerCommandError};

    let (session_tx, mut session_rx) = mpsc::channel::<PeerCommand>(16);
    let task = tokio::spawn(async move {
        while let Some(command) = session_rx.recv().await {
            match command {
                PeerCommand::UpdateImportPolicy { policy, reply, .. } => {
                    log.imports
                        .lock()
                        .unwrap()
                        .push(policy.map(|policy| *policy));
                    let _ = reply.send(Ok(()));
                }
                PeerCommand::UpdateExportPolicy { policy, reply } => {
                    let attempt = {
                        let mut exports = log.exports.lock().unwrap();
                        exports.push(policy.map(|policy| *policy));
                        exports.len()
                    };
                    let _ = reply.send(if fail_export && attempt == 1 {
                        Err(PeerCommandError::SessionExited)
                    } else {
                        Ok(())
                    });
                }
                PeerCommand::SendRouteRefresh { reply, .. } => {
                    log.refreshes.fetch_add(1, Ordering::SeqCst);
                    match refresh {
                        RefreshAnswer::Sent => {
                            let _ = reply.send(Ok(()));
                        }
                        RefreshAnswer::Unsupported => {
                            let _ = reply.send(Err(PeerCommandError::RouteRefreshUnsupported));
                        }
                        RefreshAnswer::Lost => drop(reply),
                    }
                }
                PeerCommand::AdministrativeReset { .. } => {
                    let installed = log.imports.lock().unwrap().len();
                    log.resets.lock().unwrap().push(installed);
                }
                PeerCommand::QueryState { reply } => {
                    let _ = reply.send(policy_test_peer_state(addr, SessionState::Established));
                }
                PeerCommand::Shutdown => break,
                _ => {}
            }
        }
        Ok(())
    });
    PeerHandle::from_parts(session_tx, task)
}

/// RIB commands one restore test observed.
#[derive(Default)]
struct RestoreRibLog {
    cohort_transitions: AtomicUsize,
    rollback_restores: AtomicUsize,
}

/// A RIB that skips the destination prestage, commits or fails the cohort
/// transition, and counts every rollback restore it is asked for.
fn spawn_restore_rib_stub(
    mut rib_rx: mpsc::Receiver<RibUpdate>,
    commit_transition: bool,
) -> Arc<RestoreRibLog> {
    let log = Arc::new(RestoreRibLog::default());
    let rib_log = Arc::clone(&log);
    tokio::spawn(async move {
        while let Some(update) = recv_after_clean_restore(&mut rib_rx).await {
            match update {
                RibUpdate::PrepareExportPolicyDestination { reply, .. } => {
                    let _ = reply.send(Err("test: prestage skipped".to_string()));
                }
                RibUpdate::ReplacePeerExportPolicies { reply, .. } => {
                    rib_log.cohort_transitions.fetch_add(1, Ordering::SeqCst);
                    let _ = reply.send(if commit_transition {
                        Ok(rustbgpd_rib::ExportPolicyCohortOutcome::Committed)
                    } else {
                        Err("injected cohort failure".to_string())
                    });
                }
                RibUpdate::RestorePeerExportPoliciesAuthoritatively {
                    replacements,
                    reply,
                } => {
                    rib_log.rollback_restores.fetch_add(1, Ordering::SeqCst);
                    let _ = reply.send(Ok(replacements
                        .into_iter()
                        .rev()
                        .map(
                            |replacement| rustbgpd_rib::PeerExportPolicyRestoreReceipt::Restored {
                                original_matched: false,
                                peer: replacement.peer,
                            },
                        )
                        .collect()));
                }
                _ => {}
            }
        }
    });
    log
}

struct FailedCohortRestore {
    outcome: Result<Vec<PeerKey>, super::super::policy::PolicySnapshotFailure>,
    manager: PeerManager,
    peers: [IpAddr; 2],
    sessions: [Arc<RestoreSessionLog>; 2],
    rib: Arc<RestoreRibLog>,
}

impl FailedCohortRestore {
    /// A two-member restore cohort: both members run the candidate import
    /// and export chains a failed transaction installed, and the restore
    /// puts back the prior permit-all chains. `fail_export` and `refresh`
    /// shape the second member's session.
    async fn run(commit_transition: bool, fail_export: bool, refresh: RefreshAnswer) -> Self {
        use rustbgpd_api::peer_types::ResolvedPeerPolicy;

        let peers = [
            IpAddr::V4(Ipv4Addr::new(10, 48, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(10, 48, 0, 2)),
        ];
        let sessions = [
            Arc::new(RestoreSessionLog::default()),
            Arc::new(RestoreSessionLog::default()),
        ];
        let (rib_tx, rib_rx) = mpsc::channel::<RibUpdate>(16);
        let rib = spawn_restore_rib_stub(rib_rx, commit_transition);
        let (_command_tx, command_rx) = mpsc::channel(16);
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
        for (index, (peer, log)) in peers.iter().zip(&sessions).enumerate() {
            let second = index == 1;
            insert_test_managed_peer(
                &mut manager,
                *peer,
                restore_recording_session(
                    *peer,
                    Arc::clone(log),
                    second && fail_export,
                    if second { refresh } else { RefreshAnswer::Sent },
                ),
                false,
            );
            // The candidate chains the failed transaction installed.
            let peer_state = manager.peers.get_mut(&key(*peer)).unwrap();
            peer_state.import_policy =
                Some(validation_policy_chain(ImportValidationDependency::Rpki));
            peer_state.export_policy = Some(deny_policy_chain());
        }

        let outcome = manager
            .restore_resolved_policy_snapshot(
                peers
                    .iter()
                    .map(|&address| ResolvedPeerPolicy {
                        address,
                        interface: None,
                        import_policy: None,
                        export_policy: None,
                    })
                    .collect(),
                false,
                OperatorReadAdmission::Served,
            )
            .await
            .map(|restored| restored.reset_sessions);
        Self {
            outcome,
            manager,
            peers,
            sessions,
            rib,
        }
    }

    /// A failed restore is ambiguous and is never unwound: no session is
    /// sent a candidate chain after its prior one, and no RIB rollback
    /// restore runs.
    fn assert_left_in_place(&self) {
        let failure = self
            .outcome
            .as_ref()
            .expect_err("the injected fault fails the restore");
        let message = failure.message();
        assert_eq!(
            failure.kind,
            super::super::policy::PolicySnapshotFailureKind::CompensationAmbiguous,
            "{message}"
        );
        for (peer, log) in self.peers.iter().zip(&self.sessions) {
            assert_eq!(
                *log.imports.lock().unwrap(),
                vec![None],
                "{peer} is sent only its prior import chain: {message}"
            );
            assert_eq!(
                *log.exports.lock().unwrap(),
                vec![None],
                "{peer} is sent only its prior export chain: {message}"
            );
            assert_eq!(self.manager.peers[&key(*peer)].import_policy, None);
        }
        assert_eq!(
            self.rib.rollback_restores.load(Ordering::SeqCst),
            0,
            "a failed restore registers no RIB rollback: {message}"
        );
    }

    async fn finish(mut self) {
        for peer in self.peers {
            self.manager.delete_peer(key(peer), false).await.unwrap();
        }
    }
}

/// The cohort RIB transition of a restore fails. The sessions already run
/// the prior chains, and they keep them: the captured priors are the
/// candidate the restore is removing, so unwinding would reinstall it.
#[tokio::test]
async fn failed_restore_rib_transition_leaves_the_prior_chains_in_place() {
    let restore = FailedCohortRestore::run(false, false, RefreshAnswer::Sent).await;

    assert_eq!(restore.rib.cohort_transitions.load(Ordering::SeqCst), 1);
    restore.assert_left_in_place();
    for peer in restore.peers {
        assert_eq!(restore.manager.peers[&key(peer)].export_policy, None);
    }
    restore.finish().await;
}

/// The second member's export install fails during the restore cohort's
/// setup. Neither member is unwound, and the failing member is not sent its
/// candidate chains inline either: its export install is left unknown.
#[tokio::test]
async fn failed_restore_cohort_setup_does_not_reassert_the_candidate() {
    let restore = FailedCohortRestore::run(true, true, RefreshAnswer::Sent).await;

    assert_eq!(
        restore.rib.cohort_transitions.load(Ordering::SeqCst),
        0,
        "a setup failure stops before the RIB transition"
    );
    restore.assert_left_in_place();
    assert_eq!(
        restore.sessions[1].refreshes.load(Ordering::SeqCst),
        0,
        "no refresh is sent under the candidate import chain"
    );
    assert!(restore.manager.peers[&key(restore.peers[1])].export_install_unknown);
    restore.finish().await;
}

/// A member takes its prior import chain and then never answers the
/// deferred refresh. Both members keep the prior chains and the restore
/// reports ambiguous, instead of returning both to the candidate.
#[tokio::test]
async fn failed_restore_deferred_refresh_leaves_the_prior_chains_in_place() {
    let restore = FailedCohortRestore::run(true, false, RefreshAnswer::Lost).await;

    assert_eq!(restore.rib.cohort_transitions.load(Ordering::SeqCst), 1);
    assert_eq!(restore.sessions[1].refreshes.load(Ordering::SeqCst), 1);
    restore.assert_left_in_place();
    restore.finish().await;
}

/// The production-shaped case: a cohort member that did not negotiate Route
/// Refresh takes its prior import chain, since a restore is never refused,
/// and cannot answer the deferred refresh. Its session is reset after the
/// chain is installed, so the peer resends its routes under it, and the
/// restore completes; the other member is refreshed.
#[tokio::test]
async fn restore_cohort_resets_a_member_without_route_refresh() {
    let restore = FailedCohortRestore::run(true, false, RefreshAnswer::Unsupported).await;
    for peer in restore.peers {
        session_drained(&restore.manager, peer).await;
    }

    assert_eq!(
        restore
            .outcome
            .as_ref()
            .map_err(super::super::policy::PolicySnapshotFailure::message),
        Ok(&vec![key(restore.peers[1])])
    );
    assert_eq!(restore.rib.cohort_transitions.load(Ordering::SeqCst), 1);
    assert_eq!(restore.sessions[0].refreshes.load(Ordering::SeqCst), 1);
    assert!(restore.sessions[0].resets.lock().unwrap().is_empty());
    assert_eq!(*restore.sessions[1].imports.lock().unwrap(), vec![None]);
    assert_eq!(
        *restore.sessions[1].resets.lock().unwrap(),
        vec![1],
        "one reset, after the prior chain was installed"
    );
    assert!(!restore.manager.peers[&key(restore.peers[1])].pending_refresh);
    restore.finish().await;
}

/// At width two, both replies are held across three
/// grant windows. The outstanding cap must stop new issues; a reply then
/// releases a slot, and the reopened window grants only its width rather than
/// replaying the three missed intervals as a catch-up burst.
#[tokio::test(start_paused = true)]
async fn deferred_refresh_holds_every_reply_at_width_two() {
    const WIDTH: usize = 2;
    let peers: Vec<IpAddr> = (1..=6)
        .map(|octet| IpAddr::V4(Ipv4Addr::new(10, 48, 0, octet)))
        .collect();
    let seen = RefreshLog::default();
    let mut manager = test_peer_manager();
    manager.set_deferred_refresh_issue_width(WIDTH);
    let (tx, rx) = mpsc::channel(16);
    manager.rib_tx = tx;
    let _rib = spawn_restore_rib_stub(rx, true);

    let (held0, held_rx0) = oneshot::channel();
    let (held1, held_rx1) = oneshot::channel();
    let mut held = [Some(held0), Some(held1)].into_iter();
    for &peer in &peers {
        let first_refresh = match held.next().flatten() {
            Some(held) => FirstRefresh::Hold(held),
            None => FirstRefresh::Accept,
        };
        let handle =
            deferred_dispatch_test_session(peer, Arc::clone(&seen), None, first_refresh, None);
        insert_test_managed_peer(&mut manager, peer, handle, false);
    }

    let apply =
        manager.apply_resolved_policy_snapshot_classified(import_and_export_targets(&peers), true);
    let observe = async {
        let first = tokio::time::timeout(Duration::from_secs(30), held_rx0)
            .await
            .expect("the apply reached the paced dispatch")
            .expect("the first grant issued its refresh");
        let second = tokio::time::timeout(Duration::from_secs(30), held_rx1)
            .await
            .expect("the apply issued the second opening-window grant")
            .expect("the second grant issued its refresh");
        // Both opening-window grants are outstanding. Serve three further
        // windows with both replies held: no further request may start.
        tokio::time::advance(rustbgpd_rib::FLUSH_POLL_BUDGET * 3u32 + Duration::from_millis(1))
            .await;
        tokio::time::sleep(Duration::from_millis(1)).await;
        assert_eq!(
            seen.lock().unwrap().len(),
            WIDTH,
            "an outstanding reply releases a slot, not a grant, so a full flight set starts nothing"
        );

        // Immediate acks in the same instant: the reopened window issues its
        // width once, not one width per missed interval.
        let released = tokio::time::Instant::now();
        first
            .send(Ok(()))
            .expect("the manager still awaits the first reply");
        second
            .send(Ok(()))
            .expect("the manager still awaits the second reply");
        // The paused runtime advances to this deadline only after runnable
        // issues and immediate acknowledgements have settled.
        tokio::time::sleep(Duration::from_millis(1)).await;
        let early = seen
            .lock()
            .unwrap()
            .iter()
            .filter(|&&(_, _, started)| started >= released)
            .filter(|&&(_, _, started)| started < released + rustbgpd_rib::FLUSH_POLL_BUDGET)
            .count();
        assert_eq!(
            early, WIDTH,
            "the reopened window must issue exactly its width, not one width per missed interval"
        );
    };
    let (result, ()) = tokio::time::timeout(Duration::from_secs(30), async {
        tokio::join!(apply, observe)
    })
    .await
    .expect("the paced dispatch settles every member");
    result.expect("every peer answers its single family refresh");
    let mut refreshed: Vec<_> = seen
        .lock()
        .unwrap()
        .iter()
        .map(|&(peer, _, _)| peer)
        .collect();
    refreshed.sort_unstable();
    let mut expected = peers.clone();
    expected.sort_unstable();
    assert_eq!(
        refreshed, expected,
        "every eligible peer is refreshed exactly once"
    );
}

/// Session model for the replaced-primary regression: answers the policy
/// legs and a state query that turns Idle exactly when the test says the
/// session fell, then accepts the retirement command. Any refresh it is
/// asked for is recorded, which is what the epoch check must prevent.
fn replaceable_primary_session(
    addr: IpAddr,
    refreshes: RefreshLog,
    established: Arc<AtomicBool>,
    dispatch_probe: (RefreshLog, Arc<Notify>),
) -> PeerHandle {
    use rustbgpd_transport::PeerCommand;

    let (session_tx, mut session_rx) = mpsc::channel::<PeerCommand>(16);
    let task = tokio::spawn(async move {
        while let Some(command) = session_rx.recv().await {
            match command {
                PeerCommand::UpdateImportPolicy { reply, .. }
                | PeerCommand::UpdateExportPolicy { reply, .. }
                | PeerCommand::UpdateGracefulShutdown { reply, .. } => {
                    let _ = reply.send(Ok(()));
                }
                PeerCommand::UpdateRuntimeConfig { reply, .. } => {
                    let _ = reply.send(Ok(false));
                }
                PeerCommand::QueryState { reply } => {
                    let state = if established.load(Ordering::SeqCst) {
                        SessionState::Established
                    } else {
                        SessionState::Idle
                    };
                    let _ = reply.send(policy_test_peer_state(addr, state));
                    // Only dispatch probes come after the first peer's refresh.
                    if !dispatch_probe.0.lock().unwrap().is_empty() {
                        dispatch_probe.1.notify_one();
                    }
                }
                PeerCommand::SendRouteRefresh { afi, reply, .. } => {
                    refreshes
                        .lock()
                        .unwrap()
                        .push((addr, afi, tokio::time::Instant::now()));
                    let _ = reply.send(Ok(()));
                }
                PeerCommand::ShutdownUnlessEstablished { reply, ticket }
                | PeerCommand::ShutdownUnlessConnected { reply, ticket } => {
                    if !ticket.claim() {
                        continue;
                    }
                    let shut_down = !established.load(Ordering::SeqCst);
                    let _ = reply.send(Ok(shut_down));
                    if shut_down {
                        break;
                    }
                }
                PeerCommand::Shutdown | PeerCommand::Stop { .. } => break,
                _ => {}
            }
        }
        Ok(())
    });
    PeerHandle::from_parts(session_tx, task)
}

enum ReplaceAt {
    BeforeProbe,
    BeforeGrant,
}

/// W=1 lets the first member hold the only slot or spend the only grant.
async fn epoch_replacement_before_issue(require_clean: bool, at: ReplaceAt) {
    let holder = IpAddr::V4(Ipv4Addr::new(10, 49, 0, 1));
    let replaced = IpAddr::V4(Ipv4Addr::new(10, 49, 0, 2));
    let candidate_session_id = 9_001;

    let holder_refreshes = RefreshLog::default();
    let primary_refreshes = RefreshLog::default();
    let established = Arc::new(AtomicBool::new(true));
    let candidate_counters = Arc::new(CohortSessionCounters::default());
    let probed = Arc::new(Notify::new());

    let mut manager = test_peer_manager();
    manager.set_deferred_refresh_issue_width(1);
    let (tx, rx) = mpsc::channel(16);
    manager.rib_tx = tx;
    let rib = spawn_restore_rib_stub(rx, true);

    let (held_tx, held_rx) = oneshot::channel();
    let holder_handle = deferred_dispatch_test_session(
        holder,
        Arc::clone(&holder_refreshes),
        None,
        FirstRefresh::Hold(held_tx),
        None,
    );
    insert_test_managed_peer(&mut manager, holder, holder_handle, false);
    insert_test_managed_peer_with_asn(
        &mut manager,
        replaced,
        65002,
        replaceable_primary_session(
            replaced,
            Arc::clone(&primary_refreshes),
            Arc::clone(&established),
            (holder_refreshes, Arc::clone(&probed)),
        ),
        false,
    );
    let primary_session_id = manager.peers[&key(replaced)].session_id();
    attach_test_pending_inbound(
        &mut manager,
        replaced,
        import_tolerant_cohort_test_session(replaced, Arc::clone(&candidate_counters), None),
        candidate_session_id,
    );

    let notify_tx = manager.session_notify_tx.clone();
    let targets = import_and_export_targets(&[holder, replaced]);
    let target_import = targets[1]
        .import_policy
        .clone()
        .expect("changed import chain");
    let apply = manager.apply_resolved_policy_snapshot_classified(targets, require_clean);
    let drive = async {
        let holder_reply = held_rx.await.unwrap();
        let outstanding = match at {
            ReplaceAt::BeforeProbe => Some(holder_reply),
            ReplaceAt::BeforeGrant => {
                holder_reply.send(Ok(())).unwrap();
                probed.notified().await;
                None
            }
        };
        established.store(false, Ordering::SeqCst);
        notify_tx
            .send(rustbgpd_transport::SessionNotification::BackToIdle {
                session_id: primary_session_id,
                role: rustbgpd_transport::SessionRole::Primary,
                peer_addr: replaced,
            })
            .expect("the session notification lane is open");
        if let Some(reply) = outstanding {
            reply.send(Ok(())).unwrap();
        }
    };
    let (result, ()) = tokio::time::timeout(Duration::from_secs(30), async {
        tokio::join!(apply, drive)
    })
    .await
    .expect("the apply settles after the session notification");
    let applied = result.expect("replacement before issue must not roll back the walk");
    assert!(applied.iter().any(|p| p.address == replaced));
    let promoted = &manager.peers[&key(replaced)];
    assert_eq!(promoted.session_id(), candidate_session_id);
    assert_eq!(promoted.import_policy.as_ref(), Some(&target_import));
    assert!(!promoted.pending_refresh && !promoted.pending_export_apply);
    assert!(primary_refreshes.lock().unwrap().is_empty());
    assert_eq!(candidate_counters.refreshes.load(Ordering::SeqCst), 0);
    assert_eq!(rib.rollback_restores.load(Ordering::SeqCst), 0);
    let sync = candidate_counters.promotion_import.lock().unwrap();
    assert_eq!(
        sync.as_ref(),
        Some(&target_import),
        "import chain the candidate held at promotion"
    );
}

/// Under clean convergence the captured primary is replaced before its
/// deferred issue. The promoted candidate already holds the committed chain,
/// so its replay converges the peer: the apply commits without a refresh and
/// without rolling back the peers that already applied.
#[tokio::test(start_paused = true)]
async fn clean_epoch_replacement_before_issue_commits_on_the_promoted_chain() {
    Box::pin(epoch_replacement_before_issue(true, ReplaceAt::BeforeProbe)).await;
}

/// Under non-clean convergence the replaced member is skipped with no
/// pending refresh armed and no refresh or debt transferred to the
/// replacement, while the snapshot still commits on the promoted chain.
#[tokio::test(start_paused = true)]
async fn non_clean_epoch_replacement_skips_without_transferring_debt() {
    Box::pin(epoch_replacement_before_issue(
        false,
        ReplaceAt::BeforeProbe,
    ))
    .await;
}

/// The replacement lands after the member's dispatch probe answered
/// Established but before its grant. The captured plan must be dropped, not
/// issued against either session: the promoted session already holds the
/// committed chain.
#[tokio::test(start_paused = true)]
async fn clean_epoch_replacement_after_probe_before_grant_drops_the_plan() {
    Box::pin(epoch_replacement_before_issue(true, ReplaceAt::BeforeGrant)).await;
}

/// The primary's third state query is the deferred dispatch probe: it reports
/// Idle so the non-clean probe arms the session's pending refresh without
/// issuing a request. Later queries are the retirement handshake, which this
/// session always concedes. Every refresh is refused by ending the session,
/// so a rearmed obligation would be visible as debt.
///
/// With `replace_on_restore`, the session models a primary that drops while
/// the rollback's restore lands: its second import install reports
/// `BackToIdle` for itself, so the replacement is promoted after the rollback
/// planned this member but before the rollback reaches its refresh.
fn probe_idle_primary_session(
    addr: IpAddr,
    refreshes: RefreshLog,
    replace_on_restore: Option<(
        rustbgpd_transport::SessionNotificationSender,
        Arc<std::sync::atomic::AtomicU64>,
    )>,
) -> PeerHandle {
    use rustbgpd_transport::PeerCommand;

    let (session_tx, mut session_rx) = mpsc::channel::<PeerCommand>(16);
    let task = tokio::spawn(async move {
        let mut queries = 0usize;
        let mut imports = 0usize;
        while let Some(command) = session_rx.recv().await {
            match command {
                PeerCommand::QueryState { reply } => {
                    queries += 1;
                    let state = if queries >= 3 {
                        SessionState::Idle
                    } else {
                        SessionState::Established
                    };
                    let _ = reply.send(policy_test_peer_state(addr, state));
                }
                PeerCommand::UpdateImportPolicy { reply, .. } => {
                    imports += 1;
                    if imports == 2
                        && let Some((notify, own_id)) = &replace_on_restore
                    {
                        let _ = notify.send(rustbgpd_transport::SessionNotification::BackToIdle {
                            session_id: own_id.load(Ordering::SeqCst),
                            role: rustbgpd_transport::SessionRole::Primary,
                            peer_addr: addr,
                        });
                    }
                    let _ = reply.send(Ok(()));
                }
                PeerCommand::UpdateExportPolicy { reply, .. }
                | PeerCommand::UpdateGracefulShutdown { reply, .. } => {
                    let _ = reply.send(Ok(()));
                }
                PeerCommand::UpdateRuntimeConfig { reply, .. } => {
                    let _ = reply.send(Ok(false));
                }
                PeerCommand::SendRouteRefresh { afi, reply, .. } => {
                    refreshes
                        .lock()
                        .unwrap()
                        .push((addr, afi, tokio::time::Instant::now()));
                    let _ = reply.send(Err(rustbgpd_transport::PeerCommandError::SessionExited));
                }
                PeerCommand::ShutdownUnlessEstablished { reply, ticket }
                | PeerCommand::ShutdownUnlessConnected { reply, ticket } => {
                    if !ticket.claim() {
                        continue;
                    }
                    let _ = reply.send(Ok(true));
                    break;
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

/// The promotion candidate: it acknowledges the sync and the claim, then
/// refuses the rollback refresh by reporting it is not Established.
fn refresh_unavailable_candidate_session(addr: IpAddr, refreshes: Arc<AtomicUsize>) -> PeerHandle {
    use rustbgpd_transport::PeerCommand;

    let (session_tx, mut session_rx) = mpsc::channel::<PeerCommand>(16);
    let task = tokio::spawn(async move {
        while let Some(command) = session_rx.recv().await {
            match command {
                PeerCommand::QueryState { reply } => {
                    let _ = reply.send(policy_test_peer_state(addr, SessionState::Established));
                }
                PeerCommand::UpdateImportPolicy { reply, .. }
                | PeerCommand::UpdateExportPolicy { reply, .. }
                | PeerCommand::UpdateGracefulShutdown { reply, .. } => {
                    let _ = reply.send(Ok(()));
                }
                PeerCommand::UpdateRuntimeConfig { reply, .. } => {
                    let _ = reply.send(Ok(false));
                }
                PeerCommand::ClaimCollisionPromotion { reply } => {
                    let _ = reply.send(true);
                }
                PeerCommand::SendRouteRefresh { reply, .. } => {
                    refreshes.fetch_add(1, Ordering::SeqCst);
                    let _ = reply.send(Err(rustbgpd_transport::PeerCommandError::NotEstablished));
                }
                PeerCommand::ShutdownUnlessEstablished { reply, ticket }
                | PeerCommand::ShutdownUnlessConnected { reply, ticket } => {
                    if !ticket.claim() {
                        continue;
                    }
                    let _ = reply.send(Ok(true));
                    break;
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

/// The RIB commands a two-member cohort rollback sends, after its forward
/// authoritative batch fails. The mock answers the clean restore with
/// `clean`, any authoritative restore with exact receipts, and records each
/// restore command in arrival order.
#[expect(
    clippy::too_many_lines,
    reason = "the mock RIB keeps the forward failure and every restore command of one rollback together"
)]
async fn cohort_rollback_restore_commands(
    clean: Result<rustbgpd_rib::ExportPolicyRestoreOutcome, String>,
) -> (
    Result<Vec<rustbgpd_api::peer_types::ResolvedPeerPolicy>, String>,
    Vec<&'static str>,
) {
    use rustbgpd_api::peer_types::ResolvedPeerPolicy;

    let peers = [
        IpAddr::V4(Ipv4Addr::new(10, 37, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 37, 0, 2)),
    ];
    let installs = Arc::new(AtomicUsize::new(0));
    let (rib_tx, mut rib_commands) = mpsc::channel::<RibUpdate>(16);
    let rib_task = tokio::spawn(async move {
        skip_destination_prestage(&mut rib_commands).await;
        let RibUpdate::ReplacePeerExportPolicies { reply, .. } = rib_commands.recv().await.unwrap()
        else {
            panic!("expected cohort RIB command");
        };
        reply
            .send(Ok(
                rustbgpd_rib::ExportPolicyCohortOutcome::RequiresAuthoritativePerPeerApply,
            ))
            .unwrap();
        let RibUpdate::ReplacePeerExportPoliciesAuthoritatively { reply, .. } =
            rib_commands.recv().await.unwrap()
        else {
            panic!("expected batched authoritative RIB command");
        };
        reply
            .send(Err(rustbgpd_rib::RibCommandError::internal(
                "synthetic batch failure",
            )))
            .unwrap();
        let mut clean = Some(clean);
        let mut seen = Vec::new();
        while let Some(command) = rib_commands.recv().await {
            match command {
                RibUpdate::RestorePeerExportPolicies {
                    replacements,
                    reply,
                } => {
                    seen.push("clean");
                    assert_eq!(
                        replacements
                            .iter()
                            .map(|replacement| replacement.peer.addr())
                            .collect::<Vec<_>>(),
                        peers,
                        "the clean restore carries the batch in forward order"
                    );
                    reply
                        .send(clean.take().expect("one clean restore per batch"))
                        .unwrap();
                }
                RibUpdate::RestorePeerExportPoliciesAuthoritatively {
                    replacements,
                    reply,
                } => {
                    seen.push("authoritative");
                    reply
                        .send(Ok(replacements
                            .iter()
                            .rev()
                            .map(|replacement| {
                                rustbgpd_rib::PeerExportPolicyRestoreReceipt::Restored {
                                    original_matched: false,
                                    peer: replacement.peer,
                                }
                            })
                            .collect()))
                        .unwrap();
                }
                RibUpdate::RestorePacedExportPolicies {
                    replacements,
                    reply,
                    ..
                } => {
                    seen.push("paced");
                    reply
                        .send(Ok(rustbgpd_rib::PacedApplyOutcome {
                            pending: Vec::new(),
                            skipped: Vec::new(),
                            applied: replacements.len(),
                            restored_sessions: Vec::new(),
                            cost: None,
                        }))
                        .unwrap();
                }
                _ => {}
            }
        }
        seen
    });

    let (_command_tx, command_rx) = mpsc::channel(16);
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
    for peer in peers {
        insert_test_managed_peer(
            &mut manager,
            peer,
            established_export_policy_test_session(peer, Arc::clone(&installs), None),
            false,
        );
    }
    let next = deny_policy_chain();
    let result = manager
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
    drop(manager);
    (result, rib_task.await.unwrap())
}

fn restored_newest_first(peers: [IpAddr; 2]) -> Vec<rustbgpd_rib::PeerExportPolicyRestoreReceipt> {
    peers
        .into_iter()
        .rev()
        .map(
            |peer| rustbgpd_rib::PeerExportPolicyRestoreReceipt::Restored {
                original_matched: false,
                peer: PeerId::from_addr(peer),
            },
        )
        .collect()
}

/// A rollback of two or more members tries the clean restore first. A
/// commit is final: no authoritative batch follows it. A handoff, which
/// comes before any member moves, is followed by the authoritative batch,
/// exactly once.
/// A failed clean restore sends nothing more and leaves the rollback
/// ambiguous.
#[tokio::test]
async fn cohort_rollback_tries_the_clean_restore_before_one_authoritative_batch() {
    use rustbgpd_rib::ExportPolicyRestoreOutcome;
    let peers = [
        IpAddr::V4(Ipv4Addr::new(10, 37, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 37, 0, 2)),
    ];
    let restored = |result: &Result<_, String>| {
        result.as_ref().is_err_and(|error| {
            error.contains("synthetic batch failure")
                && error.contains("already-applied peers restored")
        })
    };

    let (result, seen) = cohort_rollback_restore_commands(Ok(
        ExportPolicyRestoreOutcome::Committed(restored_newest_first(peers)),
    ))
    .await;
    assert!(restored(&result), "a clean commit restores: {result:?}");
    assert_eq!(seen, ["clean"], "a committed restore is never resent");

    // A member the commit hands back goes to the paced restore, not to a
    // resent batch.
    let mut handed_back = restored_newest_first(peers);
    handed_back[0] = rustbgpd_rib::PeerExportPolicyRestoreReceipt::Deferred {
        peer: PeerId::from_addr(peers[1]),
    };
    let (result, seen) =
        cohort_rollback_restore_commands(Ok(ExportPolicyRestoreOutcome::Committed(handed_back)))
            .await;
    assert!(
        restored(&result),
        "a handed-back member restores: {result:?}"
    );
    assert_eq!(seen, ["clean", "paced"], "the deferred member is paced");

    let (result, seen) = cohort_rollback_restore_commands(Ok(
        ExportPolicyRestoreOutcome::RequiresAuthoritativeRestore,
    ))
    .await;
    assert!(
        restored(&result),
        "a zero-move handoff restores: {result:?}"
    );
    assert_eq!(
        seen,
        ["clean", "authoritative"],
        "the authoritative batch follows a zero-move handoff once"
    );

    let (result, seen) =
        cohort_rollback_restore_commands(Err("fallback cleanup failed".to_string())).await;
    assert!(
        result
            .as_ref()
            .is_err_and(|error| error.contains("restoring already-applied peers also failed")),
        "a failed clean restore is ambiguous: {result:?}"
    );
    assert_eq!(seen, ["clean"], "a failed clean restore is not retried");
}

/// Session model for the post-commit rollback ordering: answers every
/// command and logs each restore step (`None` export, `Restore` import). As
/// `encoder` it holds every restore step for `encode`, the time the elected
/// encoder of a shared group spends publishing the forward generation before
/// it reads its next command (about 1.6 s at 70% tagged, 400,000 rows); as the
/// other member it rejects its first Route Refresh, the post-commit failure.
fn post_commit_rollback_test_session(
    addr: IpAddr,
    log: Arc<Mutex<Vec<String>>>,
    encode: Option<Duration>,
) -> PeerHandle {
    use rustbgpd_transport::{ImportPolicyInstall, PeerCommand, PeerCommandError};

    let (session_tx, mut session_rx) = mpsc::channel::<PeerCommand>(16);
    let task = tokio::spawn(async move {
        let mut rejected = false;
        while let Some(command) = session_rx.recv().await {
            let (restore, reply) = match command {
                PeerCommand::UpdateImportPolicy { install, reply, .. } => {
                    (install == ImportPolicyInstall::Restore, reply)
                }
                PeerCommand::UpdateExportPolicy { policy, reply } => (policy.is_none(), reply),
                PeerCommand::SendRouteRefresh { reply, .. } => {
                    let result = if encode.is_none() && !rejected {
                        rejected = true;
                        Err(PeerCommandError::CommandFailed(
                            "injected post-commit route refresh rejection".to_string(),
                        ))
                    } else {
                        Ok(())
                    };
                    let _ = reply.send(result);
                    continue;
                }
                PeerCommand::QueryState { reply } => {
                    let _ = reply.send(policy_test_peer_state(addr, SessionState::Established));
                    continue;
                }
                PeerCommand::Shutdown => break,
                _ => continue,
            };
            if restore {
                log.lock().unwrap().push(format!("session restore {addr}"));
                if let Some(encode) = encode {
                    tokio::time::sleep(encode).await;
                }
            }
            let _ = reply.send(Ok(()));
        }
        Ok(())
    });
    PeerHandle::from_parts(session_tx, task)
}

/// A non-clean probe can arm the original session's retry, and a replacement
/// can be promoted before the rollback reaches that member. The replacement
/// never inherits the original epoch's intent: restoring its prior chain is
/// enough, so a rollback refresh that reports `NotEstablished` must leave it
/// with no pending debt.
#[tokio::test]
async fn probe_armed_obligation_is_not_transferred_to_a_promoted_replacement() {
    use rustbgpd_api::peer_types::PolicySnapshotApplyError;

    let armed = IpAddr::V4(Ipv4Addr::new(10, 49, 2, 1));
    let rejected = IpAddr::V4(Ipv4Addr::new(10, 49, 2, 2));
    let candidate_session_id = 9_777;
    let armed_refreshes = RefreshLog::default();
    let rejected_refreshes = RefreshLog::default();
    let candidate_refreshes = Arc::new(AtomicUsize::new(0));

    let mut manager = test_peer_manager();
    manager.set_deferred_refresh_issue_width(1);
    let (tx, rx) = mpsc::channel(16);
    manager.rib_tx = tx;
    let rib = spawn_restore_rib_stub(rx, true);
    insert_test_managed_peer(
        &mut manager,
        armed,
        probe_idle_primary_session(armed, Arc::clone(&armed_refreshes), None),
        false,
    );
    let primary_session_id = manager.peers[&key(armed)].session_id();
    attach_test_pending_inbound(
        &mut manager,
        armed,
        refresh_unavailable_candidate_session(armed, Arc::clone(&candidate_refreshes)),
        candidate_session_id,
    );
    let (held_tx, held_rx) = oneshot::channel();
    insert_test_managed_peer(
        &mut manager,
        rejected,
        deferred_dispatch_test_session(
            rejected,
            Arc::clone(&rejected_refreshes),
            None,
            FirstRefresh::Hold(held_tx),
            None,
        ),
        false,
    );
    let notify_tx = manager.session_notify_tx.clone();
    let apply = manager
        .apply_policy_impact_snapshot(import_and_export_targets(&[armed, rejected]), Vec::new());
    let drive = async {
        // The rejected member's held request proves the dispatch already
        // probed and armed the first member.
        let held = held_rx
            .await
            .expect("the rejected member's refresh request");
        notify_tx
            .send(rustbgpd_transport::SessionNotification::BackToIdle {
                session_id: primary_session_id,
                role: rustbgpd_transport::SessionRole::Primary,
                peer_addr: armed,
            })
            .expect("the session notification lane is open");
        held.send(Err(rustbgpd_transport::PeerCommandError::NotEstablished))
            .expect("the held refresh is still awaiting release");
    };
    let (result, ()) = tokio::time::timeout(Duration::from_secs(30), async {
        tokio::join!(apply, drive)
    })
    .await
    .expect("the apply settles after the replacement and rejection");
    let failure = result.expect_err("the rejected refresh must fail the snapshot");
    assert!(
        matches!(failure, PolicySnapshotApplyError::NoEffect(_)),
        "the rollback fully compensated: {failure}"
    );
    let promoted = &manager.peers[&key(armed)];
    assert_eq!(
        promoted.session_id(),
        candidate_session_id,
        "the armed member's primary must be replaced before its rollback turn"
    );
    assert!(
        !promoted.pending_refresh,
        "the original epoch's armed retry must not transfer to the promoted replacement"
    );
    assert!(promoted.import_policy.is_none() && promoted.export_policy.is_none());
    assert!(
        candidate_refreshes.load(Ordering::SeqCst) >= 1,
        "the rollback must ask the replacement, so the guard decides its pending state"
    );
    assert!(armed_refreshes.lock().unwrap().is_empty());
    assert_eq!(rib.rollback_restores.load(Ordering::SeqCst), 1);
    drop(manager);
}

/// A primary that drops while the rollback's restore lands is promoted after
/// the rollback planned its member but before the rollback reaches its
/// refresh. The rollback saw the member go down, so it skips the refresh for
/// the replacement; the probe-armed retry, however, belongs to the replaced
/// session and must not become the replacement's pending debt.
#[tokio::test]
async fn late_promotion_during_rollback_does_not_inherit_probe_armed_refresh() {
    use rustbgpd_api::peer_types::PolicySnapshotApplyError;

    let armed = IpAddr::V4(Ipv4Addr::new(10, 49, 3, 1));
    let rejected = IpAddr::V4(Ipv4Addr::new(10, 49, 3, 2));
    let candidate_session_id = 9_778;
    let armed_refreshes = RefreshLog::default();
    let rejected_refreshes = RefreshLog::default();
    let candidate_refreshes = Arc::new(AtomicUsize::new(0));

    let mut manager = test_peer_manager();
    manager.set_deferred_refresh_issue_width(1);
    let (tx, rx) = mpsc::channel(16);
    manager.rib_tx = tx;
    let rib = spawn_restore_rib_stub(rx, true);
    let own_id = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let notify_for_primary = manager.session_notify_tx.clone();
    insert_test_managed_peer(
        &mut manager,
        armed,
        probe_idle_primary_session(
            armed,
            Arc::clone(&armed_refreshes),
            Some((notify_for_primary, Arc::clone(&own_id))),
        ),
        false,
    );
    own_id.store(manager.peers[&key(armed)].session_id(), Ordering::SeqCst);
    attach_test_pending_inbound(
        &mut manager,
        armed,
        refresh_unavailable_candidate_session(armed, Arc::clone(&candidate_refreshes)),
        candidate_session_id,
    );
    let (held_tx, held_rx) = oneshot::channel();
    insert_test_managed_peer(
        &mut manager,
        rejected,
        deferred_dispatch_test_session(
            rejected,
            Arc::clone(&rejected_refreshes),
            None,
            FirstRefresh::Hold(held_tx),
            None,
        ),
        false,
    );
    let apply = manager
        .apply_policy_impact_snapshot(import_and_export_targets(&[armed, rejected]), Vec::new());
    let drive = async {
        let held = held_rx
            .await
            .expect("the rejected member's refresh request");
        held.send(Err(rustbgpd_transport::PeerCommandError::NotEstablished))
            .expect("the held refresh is still awaiting release");
    };
    let (result, ()) = tokio::time::timeout(Duration::from_secs(30), async {
        tokio::join!(apply, drive)
    })
    .await
    .expect("the apply settles after the late promotion and rejection");
    let failure = result.expect_err("the rejected refresh must fail the snapshot");
    assert!(
        matches!(failure, PolicySnapshotApplyError::NoEffect(_)),
        "the rollback must leave no effects behind: {failure}"
    );
    let promoted = &manager.peers[&key(armed)];
    assert_eq!(
        promoted.session_id(),
        candidate_session_id,
        "the dropped primary must be replaced during the rollback"
    );
    assert!(
        !promoted.pending_refresh,
        "the replaced session's probe-armed retry must not transfer to its replacement"
    );
    assert!(
        candidate_refreshes.load(Ordering::SeqCst) == 0,
        "the rollback skips the refresh for a member it saw drop; debt alone is the bug"
    );
    assert!(armed_refreshes.lock().unwrap().is_empty());
    assert_eq!(rib.rollback_restores.load(Ordering::SeqCst), 1);
    drop(manager);
}

/// The session-side restore chain at the two-member, 70%-tagged ordering: a
/// forward cohort commits, the non-encoder member's deferred Route Refresh
/// fails, and the rollback restores newest first, so it reaches the elected
/// encoder at once, while its forward encode still runs. The encoder's
/// restore step misses the 500 ms session bound: `RollbackSessionRejected`,
/// classified `CompensationAmbiguous`, which fences.
///
/// Every session restore step runs before the RIB restore's first command,
/// and the encoder whose step failed is not in it, so a faster RIB restore
/// neither reaches nor shortens this wait within one rollback. The RIB
/// restore here is the single remaining member's authoritative batch; the
/// clean restore is not offered.
#[tokio::test(start_paused = true)]
#[expect(
    clippy::too_many_lines,
    reason = "the ordering regression keeps the RIB model, both sessions and the restore order in one scenario"
)]
async fn post_commit_rollback_encoder_restore_wait_is_ambiguous_before_any_rib_restore() {
    let encoder = IpAddr::V4(Ipv4Addr::new(10, 47, 0, 1));
    let other = IpAddr::V4(Ipv4Addr::new(10, 47, 0, 2));
    let log = Arc::new(Mutex::new(Vec::new()));
    let (rib_tx, mut rib_commands) = mpsc::channel::<RibUpdate>(16);
    let rib_log = Arc::clone(&log);
    let _rib_task = tokio::spawn(async move {
        while let Some(update) = rib_commands.recv().await {
            match update {
                RibUpdate::PrepareExportPolicyDestination { reply, .. } => {
                    let _ = reply.send(Err("test: prestage skipped".to_string()));
                }
                RibUpdate::ReplacePeerExportPolicies { reply, .. } => {
                    let _ = reply.send(Ok(rustbgpd_rib::ExportPolicyCohortOutcome::Committed));
                }
                RibUpdate::RestorePeerExportPolicies { reply, .. } => {
                    rib_log
                        .lock()
                        .unwrap()
                        .push("rib clean restore".to_string());
                    let _ = reply.send(Err("test: unexpected clean restore".to_string()));
                }
                RibUpdate::RestorePeerExportPoliciesAuthoritatively {
                    replacements,
                    reply,
                } => {
                    rib_log.lock().unwrap().push(format!(
                        "rib authoritative restore {:?}",
                        replacements
                            .iter()
                            .map(|replacement| replacement.peer.addr())
                            .collect::<Vec<_>>()
                    ));
                    let _ = reply.send(Ok(replacements
                        .iter()
                        .rev()
                        .map(
                            |replacement| rustbgpd_rib::PeerExportPolicyRestoreReceipt::Restored {
                                original_matched: false,
                                peer: replacement.peer,
                            },
                        )
                        .collect()));
                }
                _ => {}
            }
        }
    });
    let (_command_tx, command_rx) = mpsc::channel(16);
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
    insert_test_managed_peer(
        &mut manager,
        encoder,
        post_commit_rollback_test_session(
            encoder,
            Arc::clone(&log),
            Some(Duration::from_millis(1_600)),
        ),
        false,
    );
    insert_test_managed_peer(
        &mut manager,
        other,
        post_commit_rollback_test_session(other, Arc::clone(&log), None),
        false,
    );

    let failure = manager
        .apply_resolved_policy_snapshot_classified(
            import_and_export_targets(&[encoder, other]),
            true,
        )
        .await
        .expect_err("a post-commit refresh failure rolls the cohort back");
    assert_eq!(
        failure.kind,
        super::super::policy::PolicySnapshotFailureKind::CompensationAmbiguous,
        "{}",
        failure.message()
    );
    assert_eq!(
        failure.code,
        RuntimeConfigPolicyFailureCode::RollbackSessionRejected,
        "{}",
        failure.message()
    );
    let mut log = log.lock().unwrap().clone();
    // One entry per step; a member's import and export steps are one restore.
    log.dedup();
    assert_eq!(
        log,
        [
            format!("session restore {other}"),
            format!("session restore {encoder}"),
            format!("rib authoritative restore {:?}", [other]),
        ],
        "both session restore steps precede the RIB restore, which carries only the member whose step succeeded"
    );
}
