//! `bgp_peer_manager_operator_query_wait_seconds{seam}`: an operator read's
//! send-to-service wait, labelled by the current or latest completed command's policy marker.

use super::cohort_budgets::cohort_session_with_import_stats;
use super::*;

use rustbgpd_api::peer_types::{PeerManagerOperatorQuery, ResolvedPeerPolicy};

/// Sample count, sample sum, and `(upper_bound, cumulative_count)` buckets of
/// one seam series.
pub(super) fn wait_series(metrics: &BgpMetrics, seam: &str) -> (u64, f64, Vec<(f64, u64)>) {
    metrics
        .registry()
        .gather()
        .into_iter()
        .find(|family| family.name() == "bgp_peer_manager_operator_query_wait_seconds")
        .expect("operator-read wait family is registered")
        .get_metric()
        .iter()
        .find(|metric| {
            metric
                .get_label()
                .iter()
                .any(|label| label.name() == "seam" && label.value() == seam)
        })
        .map_or_else(
            || panic!("seam {seam} is pre-registered"),
            |metric| {
                let histogram = metric.get_histogram();
                (
                    histogram.get_sample_count(),
                    histogram.get_sample_sum(),
                    histogram
                        .get_bucket()
                        .iter()
                        .map(|bucket| (bucket.upper_bound(), bucket.cumulative_count()))
                        .collect(),
                )
            },
        )
}

/// Cumulative count at the 2 s caller-budget edge: the samples at or under
/// budget, so the over-budget share is a subtraction.
fn within_two_seconds(buckets: &[(f64, u64)]) -> u64 {
    // The edge is registered as the literal `2.0`, so its bit pattern is an
    // exact key; no float tolerance is involved.
    buckets
        .iter()
        .find(|(upper, _)| upper.to_bits() == 2.0_f64.to_bits())
        .map(|(_, count)| *count)
        .expect("2 s is an exact bucket edge")
}

fn manager_with_operator_lane(
    command_rx: mpsc::Receiver<PeerManagerCommand>,
    operator_rx: mpsc::Receiver<EnqueuedOperatorQuery>,
    rib_tx: mpsc::Sender<RibUpdate>,
) -> (PeerManager, BgpMetrics) {
    let metrics = BgpMetrics::new();
    let manager = PeerManager::new(
        command_rx,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        metrics.clone(),
        rib_tx,
        None,
    )
    .with_operator_queries(operator_rx);
    (manager, metrics)
}

fn export_targets(peers: &[IpAddr], next: &PolicyChain) -> Vec<ResolvedPeerPolicy> {
    peers
        .iter()
        .map(|&address| ResolvedPeerPolicy {
            address,
            interface: None,
            import_policy: None,
            export_policy: Some(next.clone()),
        })
        .collect()
}

/// Stub RIB for a cohort reload: prestage succeeds, the cohort reply is
/// `cohort`, and the rollback batch (if the cohort was rejected) is held
/// after signalling `held` until `release` fires.
fn rib_with_cohort_outcome(
    mut rib_rx: mpsc::Receiver<RibUpdate>,
    cohort: Result<rustbgpd_rib::ExportPolicyCohortOutcome, String>,
    held: oneshot::Sender<()>,
    release: oneshot::Receiver<()>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut cohort = Some(cohort);
        let mut held = Some(held);
        let mut release = Some(release);
        while let Some(update) = recv_after_clean_restore(&mut rib_rx).await {
            match update {
                RibUpdate::PrepareExportPolicyDestination { reply, .. } => {
                    let _ = reply.send(Ok(()));
                }
                RibUpdate::ReplacePeerExportPolicies { reply, .. } => {
                    let outcome = cohort.take().expect("one cohort transition");
                    if outcome.is_ok() {
                        if let Some(held) = held.take() {
                            let _ = held.send(());
                        }
                        let release = release.take();
                        tokio::spawn(async move {
                            if let Some(release) = release {
                                let _ = release.await;
                            }
                            let _ = reply.send(outcome);
                        });
                    } else {
                        let _ = reply.send(outcome);
                    }
                }
                RibUpdate::RestorePeerExportPoliciesAuthoritatively {
                    replacements,
                    reply,
                } => {
                    if let Some(held) = held.take() {
                        let _ = held.send(());
                    }
                    if let Some(release) = release.take() {
                        let _ = release.await;
                    }
                    let _ = reply.send(Ok(replacements
                        .iter()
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
    })
}

/// A read serviced by the idle normal loop lands in `unfenced` with a wait
/// of (virtually) zero; no transaction seam records a sample.
#[tokio::test(start_paused = true)]
async fn idle_loop_read_is_timed_as_unfenced() {
    let (rib_tx, _rib_rx) = mpsc::channel::<RibUpdate>(8);
    let (command_tx, command_rx) = mpsc::channel(4);
    let (operator_tx, operator_rx) = mpsc::channel(4);
    let (manager, metrics) = manager_with_operator_lane(command_rx, operator_rx, rib_tx);
    let actor = tokio::spawn(manager.run());

    let (reply, response) = oneshot::channel();
    operator_tx
        .send(PeerManagerOperatorQuery::ListPeers { reply }.into())
        .await
        .unwrap();
    assert!(response.await.unwrap().is_empty());

    let (count, sum, buckets) = wait_series(&metrics, "unfenced");
    assert_eq!(count, 1, "the idle loop records the read it served");
    assert!(sum < 0.001, "idle service is immediate, got {sum}s");
    assert_eq!(within_two_seconds(&buckets), 1);
    for seam in [
        "prestage",
        "forward_transition",
        "commit_batches",
        "rollback",
    ] {
        assert_eq!(wait_series(&metrics, seam).0, 0, "{seam} stays empty");
    }

    drop(command_tx);
    tokio::time::timeout(Duration::from_secs(5), actor)
        .await
        .expect("the actor exits once the command lane closes")
        .unwrap();
}

/// Ordinary and internal commands cannot erase a named phase while an older
/// stamped send is still waiting for channel admission or actor service.
#[tokio::test(start_paused = true)]
async fn ordinary_commands_preserve_the_last_completed_policy_seam() {
    for internal in [false, true] {
        let (rib_tx, _rib_rx) = mpsc::channel(4);
        let (command_tx, command_rx) = mpsc::channel(4);
        let (operator_tx, operator_rx) = mpsc::channel(4);
        let (internal_tx, internal_rx) = mpsc::channel(4);
        let (mut manager, metrics) = manager_with_operator_lane(command_rx, operator_rx, rib_tx);
        manager.internal_rx = Some(internal_rx);
        let config = Box::new(manager.current_config.clone());

        let (reply, response) = oneshot::channel();
        let queued = EnqueuedOperatorQuery::from(PeerManagerOperatorQuery::ListPeers { reply });
        manager.operator_read_seam = OperatorReadSeam::Rollback;
        tokio::time::advance(Duration::from_secs(3)).await;
        manager.finish_operator_seam();
        let actor = tokio::spawn(manager.run());

        let (reply, marker) = oneshot::channel();
        if internal {
            internal_tx
                .send(InternalCommand::ReplaceConfigSnapshot {
                    config,
                    deletions: Vec::new(),
                    ack: Some(reply),
                })
                .await
                .unwrap();
        } else {
            command_tx
                .send(PeerManagerCommand::Ping { reply })
                .await
                .unwrap();
        }
        marker.await.unwrap();
        operator_tx.send(queued).await.unwrap();
        assert!(response.await.unwrap().is_empty());
        assert_eq!(wait_series(&metrics, "rollback").0, 1);
        assert_eq!(within_two_seconds(&wait_series(&metrics, "rollback").2), 0);

        let (reply, response) = oneshot::channel();
        operator_tx
            .send(PeerManagerOperatorQuery::ListPeers { reply }.into())
            .await
            .unwrap();
        assert!(response.await.unwrap().is_empty());
        assert_eq!(wait_series(&metrics, "unfenced").0, 1);
        drop(command_tx);
        actor.await.unwrap();
    }
}

/// A new unmarked admitting wait must retain the policy seam that held an
/// older read, while a read sent after that policy command remains unfenced.
#[tokio::test(start_paused = true)]
async fn unmarked_refresh_wait_preserves_the_completed_policy_seam() {
    let peer = IpAddr::V4(Ipv4Addr::new(10, 44, 0, 1));
    let (rib_tx, mut rib_rx) = mpsc::channel(4);
    let (command_tx, command_rx) = mpsc::channel(4);
    let (operator_tx, operator_rx) = mpsc::channel(4);
    let (mut manager, metrics) = manager_with_operator_lane(command_rx, operator_rx, rib_tx);
    insert_test_managed_peer(
        &mut manager,
        peer,
        acking_policy_handle(peer, SessionState::Established),
        false,
    );
    let (reply, response) = oneshot::channel();
    let queued = EnqueuedOperatorQuery::from(PeerManagerOperatorQuery::HasPeerAddress {
        address: peer,
        reply,
    });
    manager.operator_read_seam = OperatorReadSeam::Rollback;
    tokio::time::advance(Duration::from_secs(3)).await;
    manager.finish_operator_seam();
    let actor = tokio::spawn(manager.run());
    let (reply, refreshed) = oneshot::channel();
    command_tx
        .send(PeerManagerCommand::RefreshOutbound {
            peer: key(peer),
            reply,
        })
        .await
        .unwrap();
    let RibUpdate::RefreshPeerOutbound { reply: held, .. } =
        recv_after_clean_restore(&mut rib_rx).await.unwrap()
    else {
        panic!("refresh must hold its RIB acknowledgement before reads arrive");
    };
    operator_tx.send(queued).await.unwrap();
    assert!(
        tokio::time::timeout(Duration::from_secs(1), response)
            .await
            .expect("the read must be admitted while refresh acknowledgement stays held")
            .unwrap()
    );
    let (count, sum, buckets) = wait_series(&metrics, "rollback");
    assert_eq!(
        count, 1,
        "an unmarked wait retains the seam that held this read"
    );
    assert!(sum >= 3.0);
    assert_eq!(within_two_seconds(&buckets), 0);
    assert_eq!(wait_series(&metrics, "unfenced").0, 0);

    let (reply, response) = oneshot::channel();
    operator_tx
        .send(
            PeerManagerOperatorQuery::HasPeerAddress {
                address: peer,
                reply,
            }
            .into(),
        )
        .await
        .unwrap();
    assert!(
        tokio::time::timeout(Duration::from_secs(1), response)
            .await
            .expect("the read must be admitted while refresh acknowledgement stays held")
            .unwrap()
    );
    assert_eq!(wait_series(&metrics, "unfenced").0, 1);
    held.send(Ok(())).unwrap();
    refreshed.await.unwrap().unwrap();
    drop(command_tx);
    actor.await.unwrap();
}

/// An import-presence preflight can reject before any destination prestage
/// or commit. Reads waiting on its retained-route proof still get a phase.
#[tokio::test(start_paused = true)]
async fn rejected_preflight_read_is_labelled_prestage() {
    let peer = IpAddr::V4(Ipv4Addr::new(10, 43, 0, 1));
    let (rib_tx, mut rib_rx) = mpsc::channel(4);
    let (command_tx, command_rx) = mpsc::channel(4);
    let (operator_tx, operator_rx) = mpsc::channel(4);
    let (mut manager, metrics) = manager_with_operator_lane(command_rx, operator_rx, rib_tx);
    insert_test_managed_peer(
        &mut manager,
        peer,
        acking_policy_handle(peer, SessionState::Idle),
        false,
    );
    manager.peers.get_mut(&key(peer)).unwrap().import_policy = Some(
        crate::config::reserved_rfc8212_deny_chain(crate::config::RFC8212_MISSING_IMPORT_POLICY),
    );
    let actor = tokio::spawn(manager.run());
    let (reply, applied) = oneshot::channel();
    command_tx
        .send(PeerManagerCommand::ApplyPolicyImpactSnapshot {
            static_targets: vec![ResolvedPeerPolicy {
                address: peer,
                interface: None,
                import_policy: Some(deny_policy_chain()),
                export_policy: None,
            }],
            dynamic_ranges: Vec::new(),
            reply,
        })
        .await
        .unwrap();
    let RibUpdate::QueryPeerRetainedStale { reply: held, .. } =
        recv_after_clean_restore(&mut rib_rx).await.unwrap()
    else {
        panic!("preflight must ask for retained routes before applying policy");
    };
    let (reply, response) = oneshot::channel();
    operator_tx
        .send(PeerManagerOperatorQuery::ListPeers { reply }.into())
        .await
        .unwrap();
    tokio::time::advance(Duration::from_secs(3)).await;
    held.send(1).unwrap();
    assert!(applied.await.unwrap().is_err());
    assert_eq!(response.await.unwrap().len(), 1);
    let (count, sum, buckets) = wait_series(&metrics, "prestage");
    assert_eq!(
        count, 1,
        "a rejected preflight retains its preparation phase"
    );
    assert!(sum >= 3.0);
    assert_eq!(within_two_seconds(&buckets), 0);
    assert_eq!(wait_series(&metrics, "unfenced").0, 0);
    assert!(
        rib_rx.try_recv().is_err(),
        "preflight must not mutate the RIB"
    );
    drop(command_tx);
    actor.await.unwrap();
}

/// A read admitted while the forward reload owner awaits the held cohort RIB
/// reply is served inside that wait and attributed to `forward_transition`.
#[tokio::test(start_paused = true)]
async fn read_admitted_during_the_cohort_transition_is_labelled_forward_transition() {
    let peers = [
        IpAddr::V4(Ipv4Addr::new(10, 39, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 39, 0, 2)),
    ];
    let (rib_tx, rib_rx) = mpsc::channel::<RibUpdate>(8);
    let (held_tx, held_rx) = oneshot::channel();
    let (release_tx, release_rx) = oneshot::channel();
    let rib = rib_with_cohort_outcome(
        rib_rx,
        Ok(rustbgpd_rib::ExportPolicyCohortOutcome::Committed),
        held_tx,
        release_rx,
    );
    let (_command_tx, command_rx) = mpsc::channel(4);
    let (operator_tx, operator_rx) = mpsc::channel(4);
    let (mut manager, metrics) = manager_with_operator_lane(command_rx, operator_rx, rib_tx);
    let installs = Arc::new(AtomicUsize::new(0));
    for peer in peers {
        insert_test_managed_peer(
            &mut manager,
            peer,
            cohort_session_with_import_stats(peer, Arc::clone(&installs), false),
            false,
        );
    }
    let targets = export_targets(&peers, &deny_policy_chain());
    let reload = tokio::spawn(async move {
        let result = manager
            .apply_resolved_policy_snapshot_with_prestage_reads(
                targets,
                false,
                OperatorReadAdmission::Served,
            )
            .await;
        (manager, result)
    });

    held_rx.await.unwrap();
    let (reply, response) = oneshot::channel();
    operator_tx
        .send(PeerManagerOperatorQuery::ListPeers { reply }.into())
        .await
        .unwrap();
    let infos = tokio::time::timeout(Duration::from_secs(1), response)
        .await
        .expect("the read is admitted while the cohort reply is held")
        .unwrap();
    assert_eq!(infos.len(), 2);

    let (count, _, buckets) = wait_series(&metrics, "forward_transition");
    assert_eq!(
        count, 1,
        "the admitted read is attributed to the transition wait"
    );
    assert_eq!(
        within_two_seconds(&buckets),
        1,
        "served within the caller budget"
    );
    assert_eq!(wait_series(&metrics, "unfenced").0, 0);
    assert_eq!(wait_series(&metrics, "prestage").0, 0);

    release_tx.send(()).unwrap();
    let (mut manager, result) = reload.await.unwrap();
    result.expect("the cohort commits once released");
    for (_, managed) in manager.peers.drain() {
        managed.into_parts().0.shutdown().await.unwrap().unwrap();
    }
    drop(manager);
    rib.await.unwrap();
}

/// A read that arrives while an explicitly fenced owner's rollback holds the lane is
/// drained only after the transaction returns to the run loop. Its wait is
/// still measured from the send, attributed to `rollback`, and lands above
/// the 2 s caller-budget edge, so the over-budget share is a bucket
/// subtraction rather than an estimate.
#[tokio::test(start_paused = true)]
async fn read_fenced_by_rollback_is_timed_when_drained_after_release() {
    const FENCED_FOR: Duration = Duration::from_secs(3);

    let peers = [
        IpAddr::V4(Ipv4Addr::new(10, 40, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 40, 0, 2)),
    ];
    let (rib_tx, rib_rx) = mpsc::channel::<RibUpdate>(8);
    let (held_tx, held_rx) = oneshot::channel();
    let (release_tx, release_rx) = oneshot::channel();
    let rib = rib_with_cohort_outcome(
        rib_rx,
        Err("test: cohort rejected".to_string()),
        held_tx,
        release_rx,
    );
    let (command_tx, command_rx) = mpsc::channel(4);
    let (operator_tx, operator_rx) = mpsc::channel(4);
    let (mut manager, metrics) = manager_with_operator_lane(command_rx, operator_rx, rib_tx);
    let installs = Arc::new(AtomicUsize::new(0));
    for peer in peers {
        insert_test_managed_peer(
            &mut manager,
            peer,
            cohort_session_with_import_stats(peer, Arc::clone(&installs), false),
            false,
        );
    }
    let (reply, apply_response) = oneshot::channel();
    let targets = export_targets(&peers, &deny_policy_chain());
    let actor = tokio::spawn(async move {
        // The production API command serves live reads. Keep this telemetry
        // case on an explicitly fenced owner to exercise the delayed drain.
        let result = manager.apply_resolved_policy_snapshot(targets).await;
        manager.finish_operator_seam();
        let _ = reply.send(result);
        Box::pin(manager.run()).await;
    });

    // The rollback batch is now held in the RIB; the operator lane is fenced.
    held_rx.await.unwrap();
    let (reply, response) = oneshot::channel();
    operator_tx
        .send(PeerManagerOperatorQuery::ListPeers { reply }.into())
        .await
        .unwrap();
    assert!(
        tokio::time::timeout(Duration::from_secs(2), response)
            .await
            .is_err(),
        "the caller times out and drops its reply receiver while fenced"
    );
    tokio::time::sleep(FENCED_FOR.checked_sub(Duration::from_secs(2)).unwrap()).await;
    assert!(
        wait_series(&metrics, "rollback").0 == 0 && wait_series(&metrics, "unfenced").0 == 0,
        "nothing is observed while the read is still fenced"
    );
    release_tx.send(()).unwrap();

    assert!(
        apply_response.await.unwrap().is_err(),
        "the reload was rejected"
    );
    // A later read proves the earlier canceled query was drained in FIFO order.
    let (reply, response) = oneshot::channel();
    operator_tx
        .send(PeerManagerOperatorQuery::ListPeers { reply }.into())
        .await
        .unwrap();
    assert_eq!(response.await.unwrap().len(), 2);

    let (count, sum, buckets) = wait_series(&metrics, "rollback");
    assert_eq!(
        count, 1,
        "the drained read is attributed to the rollback that held it"
    );
    assert!(
        sum >= FENCED_FOR.as_secs_f64(),
        "wait covers the fenced time, got {sum}s"
    );
    assert_eq!(
        within_two_seconds(&buckets),
        0,
        "the sample is over the 2 s budget edge"
    );
    assert_eq!(wait_series(&metrics, "unfenced").0, 1, "the follow-up read");
    assert_eq!(wait_series(&metrics, "forward_transition").0, 0);

    drop(command_tx);
    tokio::time::timeout(Duration::from_secs(5), actor)
        .await
        .expect("the actor exits once the command lane closes")
        .unwrap();
    rib.await.unwrap();
}

/// A read admitted while the forward reload owner awaits a held destination
/// prestage reply is served inside that wait and attributed to `prestage`.
#[tokio::test(start_paused = true)]
async fn read_admitted_during_prestage_is_labelled_prestage() {
    let peers = [
        IpAddr::V4(Ipv4Addr::new(10, 41, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 41, 0, 2)),
    ];
    let (rib_tx, mut rib_rx) = mpsc::channel::<RibUpdate>(8);
    let (held_tx, held_rx) = oneshot::channel();
    let (release_tx, release_rx) = oneshot::channel();
    let rib = tokio::spawn(async move {
        let mut held = Some(held_tx);
        let mut release = Some(release_rx);
        while let Some(update) = recv_after_clean_restore(&mut rib_rx).await {
            match update {
                RibUpdate::PrepareExportPolicyDestination { reply, .. } => {
                    if let Some(held) = held.take() {
                        let _ = held.send(());
                    }
                    let release = release.take();
                    tokio::spawn(async move {
                        if let Some(release) = release {
                            let _ = release.await;
                        }
                        let _ = reply.send(Ok(()));
                    });
                }
                RibUpdate::ReplacePeerExportPolicies { reply, .. } => {
                    let _ = reply.send(Ok(rustbgpd_rib::ExportPolicyCohortOutcome::Committed));
                }
                _ => {}
            }
        }
    });
    let (_command_tx, command_rx) = mpsc::channel(4);
    let (operator_tx, operator_rx) = mpsc::channel(4);
    let (mut manager, metrics) = manager_with_operator_lane(command_rx, operator_rx, rib_tx);
    let installs = Arc::new(AtomicUsize::new(0));
    for peer in peers {
        insert_test_managed_peer(
            &mut manager,
            peer,
            cohort_session_with_import_stats(peer, Arc::clone(&installs), false),
            false,
        );
    }
    let targets = export_targets(&peers, &deny_policy_chain());
    let reload = tokio::spawn(async move {
        let result = manager
            .apply_resolved_policy_snapshot_with_prestage_reads(
                targets,
                false,
                OperatorReadAdmission::Served,
            )
            .await;
        (manager, result)
    });

    // The prestage reply is held: no session has a new chain yet.
    held_rx.await.unwrap();
    assert_eq!(installs.load(Ordering::SeqCst), 0);
    let (reply, response) = oneshot::channel();
    operator_tx
        .send(PeerManagerOperatorQuery::ListPeers { reply }.into())
        .await
        .unwrap();
    let infos = tokio::time::timeout(Duration::from_secs(1), response)
        .await
        .expect("the read is admitted while the prestage reply is held")
        .unwrap();
    assert_eq!(infos.len(), 2);

    let (count, _, buckets) = wait_series(&metrics, "prestage");
    assert_eq!(
        count, 1,
        "the admitted read is attributed to the prestage wait"
    );
    assert_eq!(
        within_two_seconds(&buckets),
        1,
        "served within the caller budget"
    );
    assert_eq!(wait_series(&metrics, "unfenced").0, 0);
    assert_eq!(wait_series(&metrics, "forward_transition").0, 0);

    release_tx.send(()).unwrap();
    let (mut manager, result) = reload.await.unwrap();
    result.expect("the cohort commits once the prestage reply is released");
    for (_, managed) in manager.peers.drain() {
        managed.into_parts().0.shutdown().await.unwrap().unwrap();
    }
    drop(manager);
    rib.await.unwrap();
}

/// A fenced owner runs the authoritative walk, whose one peer takes a batch
/// of one. A read that arrives
/// while its RIB reply is held is drained only after the run loop resumes;
/// its wait covers the fenced time and is attributed to `commit_batches`.
#[tokio::test(start_paused = true)]
async fn read_fenced_by_the_authoritative_walk_is_timed_when_drained_after_release() {
    const FENCED_FOR: Duration = Duration::from_secs(3);

    let peer = IpAddr::V4(Ipv4Addr::new(10, 42, 0, 1));
    let (rib_tx, mut rib_rx) = mpsc::channel::<RibUpdate>(8);
    let (held_tx, held_rx) = oneshot::channel();
    let (release_tx, release_rx) = oneshot::channel();
    let rib = tokio::spawn(async move {
        let mut held = Some(held_tx);
        let mut release = Some(release_rx);
        while let Some(update) = recv_after_clean_restore(&mut rib_rx).await {
            if let RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
                replacements,
                reply,
            } = update
            {
                sole_replacement(replacements);
                if let Some(held) = held.take() {
                    let _ = held.send(());
                }
                if let Some(release) = release.take() {
                    let _ = release.await;
                }
                let _ = reply.send(Ok(Vec::new()));
            }
        }
    });
    let (command_tx, command_rx) = mpsc::channel(4);
    let (operator_tx, operator_rx) = mpsc::channel(4);
    let (mut manager, metrics) = manager_with_operator_lane(command_rx, operator_rx, rib_tx);
    let installs = Arc::new(AtomicUsize::new(0));
    insert_test_managed_peer(
        &mut manager,
        peer,
        cohort_session_with_import_stats(peer, Arc::clone(&installs), false),
        false,
    );
    let (reply, apply_response) = oneshot::channel();
    let targets = export_targets(&[peer], &deny_policy_chain());
    let actor = tokio::spawn(async move {
        // Forward owners admit reads here. Use the explicitly fenced default
        // wrapper to retain this delayed-service telemetry regression.
        let result = manager.apply_resolved_policy_snapshot(targets).await;
        manager.finish_operator_seam();
        let _ = reply.send(result);
        Box::pin(manager.run()).await;
    });

    // The walk's RIB reply is held; the operator lane is fenced.
    held_rx.await.unwrap();
    assert_eq!(installs.load(Ordering::SeqCst), 1);
    let (reply, response) = oneshot::channel();
    operator_tx
        .send(PeerManagerOperatorQuery::ListPeers { reply }.into())
        .await
        .unwrap();
    tokio::time::sleep(FENCED_FOR).await;
    assert!(
        wait_series(&metrics, "commit_batches").0 == 0 && wait_series(&metrics, "unfenced").0 == 0,
        "nothing is observed while the read is still fenced"
    );
    release_tx.send(()).unwrap();

    let infos = tokio::time::timeout(Duration::from_secs(30), response)
        .await
        .expect("the fenced read is drained once the walk releases the actor")
        .unwrap();
    assert_eq!(infos.len(), 1);
    apply_response
        .await
        .unwrap()
        .expect("the single-target walk commits once released");

    let (count, sum, buckets) = wait_series(&metrics, "commit_batches");
    assert_eq!(
        count, 1,
        "the drained read is attributed to the walk that held it"
    );
    assert!(
        sum >= FENCED_FOR.as_secs_f64(),
        "wait covers the fenced time, got {sum}s"
    );
    assert_eq!(
        within_two_seconds(&buckets),
        0,
        "the sample is over the 2 s budget edge"
    );
    assert_eq!(wait_series(&metrics, "unfenced").0, 0);
    assert_eq!(wait_series(&metrics, "forward_transition").0, 0);

    drop(command_tx);
    tokio::time::timeout(Duration::from_secs(5), actor)
        .await
        .expect("the actor exits once the command lane closes")
        .unwrap();
    rib.await.unwrap();
}

/// Spawn a session stub that answers all commands until `silent` flips true,
/// after which it parks every command (except `Shutdown`) without answering.
fn spawn_switchable_silent_session(
    addr: IpAddr,
    silent: Arc<std::sync::atomic::AtomicBool>,
    delay: Duration,
) -> PeerHandle {
    let (commands, mut receiver) = mpsc::channel::<PeerCommand>(32);
    let task = tokio::spawn(async move {
        let mut parked = Vec::new();
        while let Some(command) = receiver.recv().await {
            if matches!(command, PeerCommand::Shutdown) {
                break;
            }
            if silent.load(Ordering::SeqCst) {
                parked.push(command);
                continue;
            }
            if !delay.is_zero() {
                tokio::time::sleep(delay).await;
            }
            super::wait_sites::answer_session(command, addr, true, false);
        }
        drop(parked);
        Ok(())
    });
    PeerHandle::from_parts(commands, task)
}

/// Spawn a session handle that ignores `Stop` and `Shutdown` so `delete_peer`
/// / `reconfigure_peer` hits `PEER_LIFECYCLE_COMMAND_TIMEOUT` (500 ms) and
/// counts the timed-out delete as success.
fn spawn_silent_shutdown_session() -> PeerHandle {
    let (commands, mut receiver) = mpsc::channel::<PeerCommand>(8);
    let task = tokio::spawn(async move {
        let mut parked = Vec::new();
        while let Some(command) = receiver.recv().await {
            parked.push(command);
        }
        drop(parked);
        std::future::pending::<Result<(), rustbgpd_transport::TransportError>>().await
    });
    PeerHandle::from_parts(commands, task)
}

fn spawn_ok_rib() -> (mpsc::Sender<RibUpdate>, tokio::task::JoinHandle<()>) {
    let (rib_tx, mut rib_rx) = mpsc::channel::<RibUpdate>(64);
    let task = tokio::spawn(async move {
        while let Some(update) = rib_rx.recv().await {
            if let RibUpdate::PublishDampeningOwners { reply, .. } = update {
                let _ = reply.send(Ok(()));
            }
        }
    });
    (rib_tx, task)
}

async fn time_operator_has_peer(
    operator_tx: &mpsc::Sender<EnqueuedOperatorQuery>,
    address: IpAddr,
) -> Duration {
    let started = tokio::time::Instant::now();
    let (reply, response) = oneshot::channel();
    operator_tx
        .send(PeerManagerOperatorQuery::HasPeerAddress { address, reply }.into())
        .await
        .unwrap();
    let _ = response.await.unwrap();
    started.elapsed()
}

/// Part B — Row 2 (`restore_resolved_policies`, `policy.rs:5055`):
/// (a) Export-only rollback over `K = 20` silent sessions with `Served`:
///     peer 20 spends `500 ms` (export timeout) + `100 ms` (probe) + `2000 ms`
///     (shared clean-state retry window) = `2.6 s` while fenced, then peer 19's
///     pre-export seam (`!import_apply_failed`) drains reads at `t = 2.6 s`
///     even though peer 20 already failed rollback (`export_install_unknown`).
/// (b) Import+export rollback over `K = 20` silent sessions with `Served`:
///     every silent peer fails import first (`import_apply_failed = true`),
///     skipping the pre-export seam and running `state_reads = Fenced`, so
///     reads wait across all 20 silent peers (`3.1 s + 19 * 1.1 s = 24.0 s`).
#[tokio::test(start_paused = true)]
async fn part_b_row2_export_policy_rollback_read_wait_with_silent_sessions() {
    use std::sync::atomic::AtomicBool;

    const PEERS: usize = 20;
    let addrs: Vec<IpAddr> = (1..=PEERS)
        .map(|i| IpAddr::V4(Ipv4Addr::new(10, 42, 2, u8::try_from(i).unwrap())))
        .collect();

    let run_rollback = |with_import: bool| {
        let addrs = addrs.clone();
        async move {
            let silent = Arc::new(AtomicBool::new(false));
            let silent_on_reject = Arc::clone(&silent);
            let (rollback_entered_tx, rollback_entered_rx) = oneshot::channel();

            let (rib_tx, mut rib_rx) = mpsc::channel::<RibUpdate>(64);
            let rib = tokio::spawn(async move {
                let mut entered = Some(rollback_entered_tx);
                while let Some(update) = recv_after_clean_restore(&mut rib_rx).await {
                    match update {
                        RibUpdate::PrepareExportPolicyDestination { reply, .. } => {
                            let _ = reply.send(Ok(()));
                        }
                        RibUpdate::ReplacePeerExportPolicies { reply, .. } => {
                            // Sessions go silent right as the cohort rejection enters rollback.
                            silent_on_reject.store(true, Ordering::SeqCst);
                            if let Some(tx) = entered.take() {
                                let _ = tx.send(());
                            }
                            let _ = reply.send(Err("injected cohort rejection".to_string()));
                        }
                        RibUpdate::RestorePeerExportPoliciesAuthoritatively {
                            replacements,
                            reply,
                        } => {
                            let _ = reply.send(Ok(replacements
                                .iter()
                                .map(|r| rustbgpd_rib::PeerExportPolicyRestoreReceipt::Restored {
                                    original_matched: false,
                                    peer: r.peer,
                                })
                                .collect()));
                        }
                        _ => {}
                    }
                }
            });

            let (command_tx, command_rx) = mpsc::channel(4);
            let (operator_tx, operator_rx) = mpsc::channel(4);
            let (mut manager, _metrics) =
                manager_with_operator_lane(command_rx, operator_rx, rib_tx);
            for &addr in &addrs {
                let handle =
                    spawn_switchable_silent_session(addr, Arc::clone(&silent), Duration::ZERO);
                insert_test_managed_peer(&mut manager, addr, handle, false);
            }

            let targets: Vec<ResolvedPeerPolicy> = addrs
                .iter()
                .map(|&address| ResolvedPeerPolicy {
                    address,
                    interface: None,
                    import_policy: with_import.then(deny_policy_chain),
                    export_policy: Some(deny_policy_chain()),
                })
                .collect();
            let (done_tx, done_rx) = oneshot::channel();
            let actor = tokio::spawn(async move {
                let res = manager
                    .apply_resolved_policy_snapshot_with_prestage_reads(
                        targets,
                        true,
                        OperatorReadAdmission::Served,
                    )
                    .await;
                manager.finish_operator_seam();
                let _ = done_tx.send(res);
                Box::pin(manager.run()).await;
            });

            rollback_entered_rx.await.unwrap();
            tokio::time::sleep(Duration::from_millis(50)).await;
            let wait = time_operator_has_peer(&operator_tx, addrs[0]).await;
            let result = done_rx.await.unwrap();
            assert!(result.is_err());

            drop((command_tx, operator_tx));
            actor.await.unwrap();
            rib.await.unwrap();
            wait
        }
    };

    // (a) Export-only rollback: peer 20 spends 500 ms + 100 ms + 2000 ms (2.6 s),
    // then peer 19's pre-export seam serves the waiting read at ~2.55 s.
    let export_only_wait = run_rollback(false).await;
    assert!(
        export_only_wait >= Duration::from_millis(2400)
            && export_only_wait <= Duration::from_secs(3),
        "expected ~2.55 s wait on export-only silent rollback, got {export_only_wait:?}"
    );

    // (b) Import+export rollback: every silent peer fails import first,
    // skipping the pre-export seam and stacking 3.1 s + 19 * 1.1 s = ~24 s.
    let import_export_wait = run_rollback(true).await;
    assert!(
        import_export_wait >= Duration::from_secs(23),
        "expected ~24 s wait across 20 silent import+export rollback peers, got {import_export_wait:?}"
    );
}

/// Part B — Row 3 (`apply_peer_group_hot_change`, `policy.rs:8448` forward and
/// `:8465` undo):
/// (a) Forward loop stops on the first silent session (~500 ms, does not stack).
/// (b) Undo loop continues past all `K = 20` silent sessions (~10 s wait).
/// (c) Forward loop over `K = 20` slow-but-succeeding sessions (400 ms each)
///     stacks (~8 s wait).
#[tokio::test(start_paused = true)]
#[expect(
    clippy::too_many_lines,
    reason = "measures forward-silent, undo-silent, and forward-slow peer-group hot-change waits together"
)]
async fn part_b_row3_peer_group_hot_change_forward_and_undo_read_waits() {
    use std::sync::atomic::AtomicBool;

    const PEERS: usize = 20;
    let build_group_toml = |count: usize| {
        let mut toml = String::from(
            "[global]\nasn = 65001\nrouter_id = \"10.0.0.1\"\nlisten_port = 179\n\
             [global.telemetry]\nprometheus_addr = \"0.0.0.0:9179\"\nlog_format = \"json\"\n\
             [peer_groups.edge]\nhold_time = 90\n",
        );
        for i in 1..=count {
            use std::fmt::Write as _;
            let _ = writeln!(
                toml,
                "[[neighbors]]\naddress = \"10.42.3.{i}\"\nremote_asn = 65002\npeer_group = \"edge\""
            );
        }
        toml
    };
    let make_event = |max_prefixes: u32| {
        let mut def = rustbgpd_api::peer_types::PeerGroupDefinition {
            hold_time: Some(90),
            min_hold_time: None,
            send_hold_time: None,
            max_prefixes: Some(max_prefixes),
            max_prefix_restart_seconds: None,
            md5_password: None,
            ttl_security: None,
            ttl_security_hops: None,
            families: Vec::new(),
            required_families: Vec::new(),
            graceful_restart: None,
            gr_restart_time: None,
            gr_peer_restart_time_max: None,
            gr_stale_routes_time: None,
            llgr_stale_time: None,
            local_ipv6_nexthop: None,
            route_reflector_client: None,
            orr_vantage: None,
            route_server_client: None,
            per_client_best: None,
            remove_private_as: None,
            discard_path_attributes: Vec::new(),
            add_path: None,
            import_policy: Vec::new(),
            export_policy: Vec::new(),
            import_policy_chain: Vec::new(),
            export_policy_chain: Vec::new(),
        };
        def.max_prefixes = Some(max_prefixes);
        rustbgpd_api::peer_types::ConfigEvent::SetPeerGroup {
            name: "edge".to_string(),
            definition: def,
            ack: None,
        }
    };

    // (a) Forward loop with 20 silent sessions stops at peer 1 (~500 ms).
    {
        let cfg = Config::load_toml_with_diagnostics(&build_group_toml(PEERS), "pg-fwd").unwrap();
        let (rib_tx, rib) = spawn_ok_rib();
        let (cmd_tx, cmd_rx) = mpsc::channel(4);
        let (op_tx, op_rx) = mpsc::channel(4);
        let (internal_tx, internal_rx) = mpsc::channel(1);
        let mut manager = PeerManager::new_with_config(
            cmd_rx,
            internal_rx,
            65001,
            Ipv4Addr::new(10, 0, 0, 1),
            None,
            None,
            BgpMetrics::new(),
            rib_tx,
            None,
            None,
            cfg.clone(),
        )
        .with_operator_queries(op_rx);
        let addrs: Vec<IpAddr> = (1..=PEERS)
            .map(|i| IpAddr::V4(Ipv4Addr::new(10, 42, 3, u8::try_from(i).unwrap())))
            .collect();
        let silent = Arc::new(AtomicBool::new(true));
        for &addr in &addrs {
            insert_test_managed_peer(
                &mut manager,
                addr,
                spawn_switchable_silent_session(addr, Arc::clone(&silent), Duration::ZERO),
                false,
            );
            manager.peers.get_mut(&key(addr)).unwrap().peer_group = Some("edge".to_string());
        }
        let members: Vec<PeerKey> = addrs.iter().copied().map(key).collect();
        let actor = tokio::spawn(async move {
            let _ = manager
                .apply_peer_group_change_owned(make_event(5000), members)
                .await;
            Box::pin(manager.run()).await;
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        let wait = time_operator_has_peer(&op_tx, addrs[0]).await;
        assert!(
            wait <= Duration::from_millis(600),
            "forward silent peer-group loop must stop at peer 1, got {wait:?}"
        );
        drop((cmd_tx, op_tx, internal_tx));
        actor.await.unwrap();
        rib.await.unwrap();
    }

    // (b) Undo loop with 20 silent sessions continues past all 20 (~10 s).
    {
        let cfg =
            Config::load_toml_with_diagnostics(&build_group_toml(PEERS + 1), "pg-undo").unwrap();
        let (rib_tx, rib) = spawn_ok_rib();
        let (cmd_tx, cmd_rx) = mpsc::channel(4);
        let (op_tx, op_rx) = mpsc::channel(4);
        let (internal_tx, internal_rx) = mpsc::channel(1);
        let mut manager = PeerManager::new_with_config(
            cmd_rx,
            internal_rx,
            65001,
            Ipv4Addr::new(10, 0, 0, 1),
            None,
            None,
            BgpMetrics::new(),
            rib_tx,
            None,
            None,
            cfg.clone(),
        )
        .with_operator_queries(op_rx);
        let addrs: Vec<IpAddr> = (1..=PEERS + 1)
            .map(|i| IpAddr::V4(Ipv4Addr::new(10, 42, 3, u8::try_from(i).unwrap())))
            .collect();
        let silent = Arc::new(AtomicBool::new(false));
        for &addr in &addrs[..PEERS] {
            insert_test_managed_peer(
                &mut manager,
                addr,
                spawn_switchable_silent_session(addr, Arc::clone(&silent), Duration::ZERO),
                false,
            );
            manager.peers.get_mut(&key(addr)).unwrap().peer_group = Some("edge".to_string());
        }
        // Peer 21 refuses UpdateRuntimeConfig and flips peers 1..=20 silent for undo.
        let (p21_tx, mut p21_rx) = mpsc::channel::<PeerCommand>(8);
        let silent_flip = Arc::clone(&silent);
        let (undo_started_tx, undo_started_rx) = oneshot::channel();
        let p21_task = tokio::spawn(async move {
            let mut tx = Some(undo_started_tx);
            while let Some(cmd) = p21_rx.recv().await {
                if matches!(cmd, PeerCommand::Shutdown) {
                    break;
                }
                if let PeerCommand::UpdateRuntimeConfig { reply, .. } = cmd {
                    silent_flip.store(true, Ordering::SeqCst);
                    if let Some(t) = tx.take() {
                        let _ = t.send(());
                    }
                    let _ = reply.send(Err(
                        rustbgpd_transport::PeerCommandError::PendingRibAdmission,
                    ));
                }
            }
            Ok(())
        });
        insert_test_managed_peer(
            &mut manager,
            addrs[PEERS],
            PeerHandle::from_parts(p21_tx, p21_task),
            false,
        );
        manager
            .peers
            .get_mut(&key(addrs[PEERS]))
            .unwrap()
            .peer_group = Some("edge".to_string());

        let members: Vec<PeerKey> = addrs.iter().copied().map(key).collect();
        let actor = tokio::spawn(async move {
            let _ = manager
                .apply_peer_group_change_owned(make_event(5000), members)
                .await;
            Box::pin(manager.run()).await;
        });
        undo_started_rx.await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        let wait = time_operator_has_peer(&op_tx, addrs[0]).await;
        assert!(
            wait >= Duration::from_secs(9),
            "expected ~10 s wait across 20 silent peer-group undo peers, got {wait:?}"
        );
        drop((cmd_tx, op_tx, internal_tx));
        actor.await.unwrap();
        rib.await.unwrap();
    }

    // (c) Forward loop with 20 slow-but-succeeding sessions (400 ms each) stacks (~8 s).
    {
        let cfg = Config::load_toml_with_diagnostics(&build_group_toml(PEERS), "pg-slow").unwrap();
        let (rib_tx, rib) = spawn_ok_rib();
        let (cmd_tx, cmd_rx) = mpsc::channel(4);
        let (op_tx, op_rx) = mpsc::channel(4);
        let (internal_tx, internal_rx) = mpsc::channel(1);
        let mut manager = PeerManager::new_with_config(
            cmd_rx,
            internal_rx,
            65001,
            Ipv4Addr::new(10, 0, 0, 1),
            None,
            None,
            BgpMetrics::new(),
            rib_tx,
            None,
            None,
            cfg.clone(),
        )
        .with_operator_queries(op_rx);
        let addrs: Vec<IpAddr> = (1..=PEERS)
            .map(|i| IpAddr::V4(Ipv4Addr::new(10, 42, 3, u8::try_from(i).unwrap())))
            .collect();
        let silent = Arc::new(AtomicBool::new(false));
        for &addr in &addrs {
            insert_test_managed_peer(
                &mut manager,
                addr,
                spawn_switchable_silent_session(
                    addr,
                    Arc::clone(&silent),
                    Duration::from_millis(400),
                ),
                false,
            );
            manager.peers.get_mut(&key(addr)).unwrap().peer_group = Some("edge".to_string());
        }
        let members: Vec<PeerKey> = addrs.iter().copied().map(key).collect();
        let actor = tokio::spawn(async move {
            let _ = manager
                .apply_peer_group_change_owned(make_event(5000), members)
                .await;
            Box::pin(manager.run()).await;
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        let wait = time_operator_has_peer(&op_tx, addrs[0]).await;
        assert!(
            wait >= Duration::from_secs(7),
            "expected ~8 s wait across 20 slow peer-group forward peers, got {wait:?}"
        );
        drop((cmd_tx, op_tx, internal_tx));
        actor.await.unwrap();
        rib.await.unwrap();
    }
}

/// Part B — Row 4 (`apply_peer_reshape_snapshot_classified`, `lifecycle.rs:2497`
/// forward & `restore_peer_reshape_priors`, `:2579` undo):
/// A silent session's delete times out after 500 ms and counts as a success, so
/// both the normal forward reshape and its undo stack `K * 500 ms`.
#[tokio::test(start_paused = true)]
async fn part_b_row4_session_reshape_forward_and_undo_read_waits() {
    const PEERS: usize = 20;
    let addrs: Vec<IpAddr> = (1..=PEERS)
        .map(|i| IpAddr::V4(Ipv4Addr::new(10, 42, 4, u8::try_from(i).unwrap())))
        .collect();

    // (a) Forward reshape over 20 silent sessions (~10 s wait on the normal path).
    {
        let (rib_tx, _rib_rx) = mpsc::channel(64);
        let (cmd_tx, cmd_rx) = mpsc::channel(4);
        let (op_tx, op_rx) = mpsc::channel(4);
        let (mut manager, internal_tx) = manager_with_operator_lane(cmd_rx, op_rx, rib_tx);
        let mut targets = Vec::new();
        for &addr in &addrs {
            insert_test_managed_peer(&mut manager, addr, spawn_silent_shutdown_session(), false);
            let mut cfg = make_config(addr, 65002);
            cfg.hold_time = Some(45);
            targets.push(cfg);
        }
        let actor = tokio::spawn(async move {
            let mut ds = None;
            let _ = manager
                .apply_peer_reshape_snapshot_classified(targets, None, &mut ds, false)
                .await;
            Box::pin(manager.run()).await;
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        let wait = time_operator_has_peer(&op_tx, addrs[0]).await;
        assert!(
            wait >= Duration::from_secs(9),
            "expected ~10 s wait across 20 silent forward-reshape peers, got {wait:?}"
        );
        drop((cmd_tx, op_tx, internal_tx));
        actor.await.unwrap();
    }

    // (b) Undo (`restore_peer_reshape_priors`) over 20 silent sessions (~10 s wait).
    {
        let (rib_tx, _rib_rx) = mpsc::channel(64);
        let (cmd_tx, cmd_rx) = mpsc::channel(4);
        let (op_tx, op_rx) = mpsc::channel(4);
        let (mut manager, internal_tx) = manager_with_operator_lane(cmd_rx, op_rx, rib_tx);
        let mut priors = Vec::new();
        for &addr in &addrs {
            insert_test_managed_peer(&mut manager, addr, spawn_silent_shutdown_session(), false);
            let mut prior = make_config(addr, 65002);
            prior.restore_admin_enabled = Some(false);
            priors.push(prior);
        }
        let actor = tokio::spawn(async move {
            let _ = manager.restore_peer_reshape_priors(priors, None).await;
            Box::pin(manager.run()).await;
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        let wait = time_operator_has_peer(&op_tx, addrs[0]).await;
        assert!(
            wait >= Duration::from_secs(9),
            "expected ~10 s wait across 20 silent reshape-undo peers, got {wait:?}"
        );
        drop((cmd_tx, op_tx, internal_tx));
        actor.await.unwrap();
    }
}

/// Part B — Row 5 (`rollback_reload_generation`, `generation.rs:971`, `:976`, `:996`):
/// (a) Loop 1 (`:971`, deleting `applied.added` one by one): 20 silent sessions
///     stack `20 * 500 ms` (~10 s), whereas step 4's remove batches 64 at a time.
/// (b) Loop 2 (`:976`, re-adding `applied.removed` + gshut): freshly spawned
///     Idle sessions answer immediately (~0 ms); silent-TCP backpressure cannot
///     wedge a freshly created session here.
/// (c) Loop 3 (`:996`, restoring `applied.hot_priors`): 20 silent sessions
///     continue past failures and stack `20 * 500 ms` (~10 s).
#[tokio::test(start_paused = true)]
#[expect(
    clippy::too_many_lines,
    reason = "measures all three rollback_reload_generation loops side by side"
)]
async fn part_b_row5_reload_generation_rollback_loops_read_waits() {
    use std::sync::atomic::AtomicBool;

    const PEERS: usize = 20;
    let build_toml = |neighbors: &str| {
        format!(
            "[global]\nasn = 65001\nrouter_id = \"10.0.0.1\"\nlisten_port = 179\n\
             [global.telemetry]\nprometheus_addr = \"0.0.0.0:9179\"\nlog_format = \"json\"\n\
             [peer_groups.edge]\nhold_time = 90\n{neighbors}"
        )
    };
    let make_neighbors = |start: usize, count: usize, extra: &str| {
        let mut s = String::new();
        for i in start..start + count {
            use std::fmt::Write as _;
            let _ = writeln!(
                s,
                "[[neighbors]]\naddress = \"10.42.5.{i}\"\nremote_asn = 65002\npeer_group = \"edge\"\n{extra}"
            );
        }
        s
    };

    // (a) Loop 1 (generation.rs:971): deleting 20 silent added peers sequentially (~10 s).
    {
        let (rib_tx, _rib_rx) = mpsc::channel(64);
        let (cmd_tx, cmd_rx) = mpsc::channel(4);
        let (op_tx, op_rx) = mpsc::channel(4);
        let (mut manager, internal_tx) = manager_with_operator_lane(cmd_rx, op_rx, rib_tx);
        let addrs: Vec<IpAddr> = (1..=PEERS)
            .map(|i| IpAddr::V4(Ipv4Addr::new(10, 42, 5, u8::try_from(i).unwrap())))
            .collect();
        for &addr in &addrs {
            insert_test_managed_peer(&mut manager, addr, spawn_silent_shutdown_session(), false);
        }
        let added: Vec<PeerKey> = addrs.iter().copied().map(key).collect();
        let actor = tokio::spawn(async move {
            // Mirrors generation.rs:971's sequential `delete_peer` loop directly.
            for peer in added.into_iter().rev() {
                let _ = manager.delete_peer(peer, false).await;
            }
            Box::pin(manager.run()).await;
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        let wait = time_operator_has_peer(&op_tx, addrs[0]).await;
        assert!(
            wait >= Duration::from_secs(9),
            "expected ~10 s wait deleting 20 silent added peers sequentially, got {wait:?}"
        );
        drop((cmd_tx, op_tx, internal_tx));
        actor.await.unwrap();
    }

    // (b) Loop 2 (generation.rs:976): re-adding 20 removed peers with gshut uses
    // freshly spawned Idle sessions, so no silent-TCP stall occurs (< 100 ms).
    {
        let prior =
            Config::load_toml_with_diagnostics(&build_toml(&make_neighbors(1, PEERS, "")), "r5b")
                .unwrap();
        let candidate = Config::load_toml_with_diagnostics(
            &build_toml("[[neighbors]]\naddress = \"10.42.5.200\"\nremote_asn = 65099\n"),
            "r5b-cand",
        )
        .unwrap();
        let (rib_tx, rib) = spawn_ok_rib();
        let (cmd_tx, cmd_rx) = mpsc::channel(4);
        let (op_tx, op_rx) = mpsc::channel(4);
        let (internal_tx, internal_rx) = mpsc::channel(1);
        let mut manager = PeerManager::new_with_config(
            cmd_rx,
            internal_rx,
            65001,
            Ipv4Addr::new(10, 0, 0, 1),
            None,
            None,
            BgpMetrics::new(),
            rib_tx,
            None,
            None,
            prior.clone(),
        )
        .with_operator_queries(op_rx);
        let startup: Vec<_> = prior
            .resolved_neighbors()
            .unwrap()
            .into_iter()
            .map(|n| PeerManager::peer_manager_config_from_resolved(n, false))
            .collect();
        manager.add_configured_peers(startup).await.unwrap();
        for i in 1..=PEERS {
            let p = key(IpAddr::V4(Ipv4Addr::new(
                10,
                42,
                5,
                u8::try_from(i).unwrap(),
            )));
            manager
                .peers
                .get_mut(&p)
                .unwrap()
                .advertise_graceful_shutdown = true;
        }
        manager.fail_next_peer_start = true;
        let actor = tokio::spawn(async move {
            let actions = crate::config::plan_reload_peer_actions(&prior, &candidate).unwrap();
            let _ = manager
                .apply_reload_generation(
                    candidate,
                    actions,
                    crate::config::PreparedDatasetGeneration::default(),
                )
                .await;
            Box::pin(manager.run()).await;
        });
        let wait = time_operator_has_peer(&op_tx, IpAddr::V4(Ipv4Addr::new(10, 42, 5, 1))).await;
        assert!(
            wait < Duration::from_millis(100),
            "freshly spawned re-added sessions in generation.rs:976 must not stall, got {wait:?}"
        );
        drop((cmd_tx, op_tx, internal_tx));
        actor.await.unwrap();
        rib.await.unwrap();
    }

    // (c) Loop 3 (generation.rs:996): restoring 20 hot_priors whose sessions go
    // silent before step 6 fails continues past all 20 (~10 s).
    {
        let prior =
            Config::load_toml_with_diagnostics(&build_toml(&make_neighbors(1, PEERS, "")), "r5c")
                .unwrap();
        let candidate = Config::load_toml_with_diagnostics(
            &build_toml(&format!(
                "{}[[neighbors]]\naddress = \"10.42.5.200\"\nremote_asn = 65099\n",
                make_neighbors(1, PEERS, "max_prefixes = 5000\n")
            )),
            "r5c-cand",
        )
        .unwrap();
        let (rib_tx, rib) = spawn_ok_rib();
        let (cmd_tx, cmd_rx) = mpsc::channel(4);
        let (op_tx, op_rx) = mpsc::channel(4);
        let (internal_tx, internal_rx) = mpsc::channel(1);
        let mut manager = PeerManager::new_with_config(
            cmd_rx,
            internal_rx,
            65001,
            Ipv4Addr::new(10, 0, 0, 1),
            None,
            None,
            BgpMetrics::new(),
            rib_tx,
            None,
            None,
            prior.clone(),
        )
        .with_operator_queries(op_rx);
        let silent = Arc::new(AtomicBool::new(false));
        let silent_on_last_hot = Arc::clone(&silent);
        let (undo_tx, undo_rx) = oneshot::channel();
        let mut undo_tx = Some(undo_tx);
        for i in 1..=PEERS {
            let addr = IpAddr::V4(Ipv4Addr::new(10, 42, 5, u8::try_from(i).unwrap()));
            let handle = if i == PEERS {
                // After the 20th peer accepts the forward knob edit, flip all 20
                // silent before step 6 fails and enters generation.rs:996.
                let (tx, mut rx) = mpsc::channel::<PeerCommand>(16);
                let flip = Arc::clone(&silent_on_last_hot);
                let mut notify = undo_tx.take();
                let task = tokio::spawn(async move {
                    let mut parked = Vec::new();
                    while let Some(cmd) = rx.recv().await {
                        if matches!(cmd, PeerCommand::Shutdown) {
                            break;
                        }
                        if flip.load(Ordering::SeqCst) {
                            parked.push(cmd);
                            continue;
                        }
                        if let PeerCommand::UpdateRuntimeConfig { reply, .. } = cmd {
                            let _ = reply.send(Ok(false));
                            flip.store(true, Ordering::SeqCst);
                            if let Some(n) = notify.take() {
                                let _ = n.send(());
                            }
                        }
                    }
                    drop(parked);
                    Ok(())
                });
                PeerHandle::from_parts(tx, task)
            } else {
                spawn_switchable_silent_session(addr, Arc::clone(&silent), Duration::ZERO)
            };
            insert_test_managed_peer(&mut manager, addr, handle, false);
            manager.peers.get_mut(&key(addr)).unwrap().peer_group = Some("edge".to_string());
        }
        manager.fail_next_peer_start = true;
        let actor = tokio::spawn(async move {
            let actions = crate::config::plan_reload_peer_actions(&prior, &candidate).unwrap();
            let _ = manager
                .apply_reload_generation(
                    candidate,
                    actions,
                    crate::config::PreparedDatasetGeneration::default(),
                )
                .await;
            Box::pin(manager.run()).await;
        });
        undo_rx.await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        let wait = time_operator_has_peer(&op_tx, IpAddr::V4(Ipv4Addr::new(10, 42, 5, 1))).await;
        assert!(
            wait >= Duration::from_secs(9),
            "expected ~10 s wait restoring 20 silent hot_priors in generation.rs:996, got {wait:?}"
        );
        drop((cmd_tx, op_tx, internal_tx));
        actor.await.unwrap();
        rib.await.unwrap();
    }
}
