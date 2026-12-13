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
                    let _ = reply.send(Ok(rustbgpd_rib::update::DestinationPreparation::Staged));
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
                        let _ =
                            reply.send(Ok(rustbgpd_rib::update::DestinationPreparation::Staged));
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

/// Session stub that answers commands with optional simulated delay, and can
/// switch to silent (parking every command except `Shutdown`) or slow mode on
/// demand.
fn spawn_controlled_session(
    addr: IpAddr,
    silent: Arc<std::sync::atomic::AtomicBool>,
    delay_ms: Arc<std::sync::atomic::AtomicU64>,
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
            let ms = delay_ms.load(Ordering::SeqCst);
            if ms > 0 {
                tokio::time::sleep(Duration::from_millis(ms)).await;
            }
            super::wait_sites::answer_session(command, addr, true, false);
        }
        drop(parked);
        Ok(())
    });
    PeerHandle::from_parts(commands, task)
}

/// Session stub that ignores `Stop` and `Shutdown` so `delete_peer` /
/// `reconfigure_peer` hits `PEER_LIFECYCLE_COMMAND_TIMEOUT` (500 ms) and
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

fn build_group_toml(octet: u8, start: usize, count: usize, extra: &str) -> String {
    use std::fmt::Write as _;
    let mut toml = String::from(
        "[global]\nasn = 65001\nrouter_id = \"10.0.0.1\"\nlisten_port = 179\n\
         [global.telemetry]\nprometheus_addr = \"0.0.0.0:9179\"\nlog_format = \"json\"\n\
         [peer_groups.edge]\nhold_time = 90\n",
    );
    for i in start..start + count {
        let _ = writeln!(
            toml,
            "[[neighbors]]\naddress = \"10.42.{octet}.{i}\"\nremote_asn = 65002\npeer_group = \"edge\"\n{extra}"
        );
    }
    toml
}

fn make_peer_group_max_prefix_event(max_prefixes: u32) -> rustbgpd_api::peer_types::ConfigEvent {
    let def = rustbgpd_api::peer_types::PeerGroupDefinition {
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
    rustbgpd_api::peer_types::ConfigEvent::SetPeerGroup {
        name: "edge".to_string(),
        definition: def,
        ack: None,
    }
}

fn manager_with_config_and_operator_lane(
    cfg: Config,
    cmd_rx: mpsc::Receiver<PeerManagerCommand>,
    op_rx: mpsc::Receiver<EnqueuedOperatorQuery>,
    rib_tx: mpsc::Sender<RibUpdate>,
) -> (PeerManager, mpsc::Sender<InternalCommand>) {
    let (internal_tx, internal_rx) = mpsc::channel(1);
    let manager = PeerManager::new_with_config(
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
        cfg,
    )
    .with_operator_queries(op_rx);
    (manager, internal_tx)
}

/// Loop 1: forward session replacement (`apply_peer_reshape_snapshot_unbatched`)
/// answers a waiting operator read within one neighbor's shutdown step even when
/// every neighbor's session ignores shutdown.
#[tokio::test(start_paused = true)]
async fn loop1_reshape_forward_serves_read_within_one_neighbor_step() {
    const PEERS: usize = 20;
    let addrs: Vec<IpAddr> = (1..=PEERS)
        .map(|i| IpAddr::V4(Ipv4Addr::new(10, 42, 11, u8::try_from(i).unwrap())))
        .collect();
    let (rib_tx, _rib_rx) = mpsc::channel(64);
    let (cmd_tx, cmd_rx) = mpsc::channel(4);
    let (op_tx, op_rx) = mpsc::channel(4);
    let (mut manager, _metrics) = manager_with_operator_lane(cmd_rx, op_rx, rib_tx);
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
        wait <= Duration::from_millis(750),
        "waiting read during forward session replacement must be answered within one neighbor step, got {wait:?}"
    );
    drop((cmd_tx, op_tx));
    actor.await.unwrap();
}

/// Loop 2 (positive): clean session-replacement undo (`restore_peer_reshape_priors`)
/// answers a waiting operator read within one neighbor's shutdown step.
#[tokio::test(start_paused = true)]
async fn loop2_reshape_undo_clean_serves_read_within_one_neighbor_step() {
    const PEERS: usize = 20;
    let addrs: Vec<IpAddr> = (1..=PEERS)
        .map(|i| IpAddr::V4(Ipv4Addr::new(10, 42, 12, u8::try_from(i).unwrap())))
        .collect();
    let (rib_tx, _rib_rx) = mpsc::channel(64);
    let (cmd_tx, cmd_rx) = mpsc::channel(4);
    let (op_tx, op_rx) = mpsc::channel(4);
    let (mut manager, _metrics) = manager_with_operator_lane(cmd_rx, op_rx, rib_tx);
    let mut priors = Vec::new();
    for &addr in &addrs {
        insert_test_managed_peer(&mut manager, addr, spawn_silent_shutdown_session(), false);
        let mut prior = make_config(addr, 65002);
        prior.restore_admin_enabled = Some(false);
        priors.push(prior);
    }
    let actor = tokio::spawn(async move {
        let _ = manager
            .restore_peer_reshape_priors(priors, None, OperatorReadAdmission::Served)
            .await;
        Box::pin(manager.run()).await;
    });
    tokio::time::sleep(Duration::from_millis(50)).await;
    let wait = time_operator_has_peer(&op_tx, addrs[0]).await;
    assert!(
        wait <= Duration::from_millis(750),
        "waiting read during clean reshape undo must be answered within one neighbor step, got {wait:?}"
    );
    drop((cmd_tx, op_tx));
    actor.await.unwrap();
}

/// Loop 3: forward peer-group hot change (`apply_peer_group_hot_change`) answers
/// a waiting operator read within one slow neighbor's step.
#[tokio::test(start_paused = true)]
async fn loop3_peer_group_forward_serves_read_within_one_neighbor_step() {
    use std::sync::atomic::{AtomicBool, AtomicU64};

    const PEERS: usize = 20;
    let cfg =
        Config::load_toml_with_diagnostics(&build_group_toml(13, 1, PEERS, ""), "pg3").unwrap();
    let (rib_tx, rib) = spawn_ok_rib();
    let (cmd_tx, cmd_rx) = mpsc::channel(4);
    let (op_tx, op_rx) = mpsc::channel(4);
    let (mut manager, internal_tx) =
        manager_with_config_and_operator_lane(cfg, cmd_rx, op_rx, rib_tx);
    let addrs: Vec<IpAddr> = (1..=PEERS)
        .map(|i| IpAddr::V4(Ipv4Addr::new(10, 42, 13, u8::try_from(i).unwrap())))
        .collect();
    let silent = Arc::new(AtomicBool::new(false));
    let delay_ms = Arc::new(AtomicU64::new(400));
    for &addr in &addrs {
        insert_test_managed_peer(
            &mut manager,
            addr,
            spawn_controlled_session(addr, Arc::clone(&silent), Arc::clone(&delay_ms)),
            false,
        );
        manager.peers.get_mut(&key(addr)).unwrap().peer_group = Some("edge".to_string());
    }
    let members: Vec<PeerKey> = addrs.iter().copied().map(key).collect();
    let actor = tokio::spawn(async move {
        let _ = manager
            .apply_peer_group_change_owned(make_peer_group_max_prefix_event(5000), members)
            .await;
        Box::pin(manager.run()).await;
    });
    tokio::time::sleep(Duration::from_millis(50)).await;
    let wait = time_operator_has_peer(&op_tx, addrs[0]).await;
    assert!(
        wait <= Duration::from_millis(600),
        "waiting read during peer-group forward hot change must be answered within one neighbor step, got {wait:?}"
    );
    drop((cmd_tx, op_tx, internal_tx));
    actor.await.unwrap();
    rib.await.unwrap();
}

/// Loop 4 (positive): peer-group hot-change undo answers a waiting operator read
/// within one neighbor step when the triggering neighbor refused its first step
/// without effect and prior restores succeed.
#[tokio::test(start_paused = true)]
async fn loop4_peer_group_undo_clean_serves_read_within_one_neighbor_step() {
    use std::sync::atomic::{AtomicBool, AtomicU64};

    const PEERS: usize = 20;
    let cfg =
        Config::load_toml_with_diagnostics(&build_group_toml(14, 1, PEERS + 1, ""), "pg4").unwrap();
    let (rib_tx, rib) = spawn_ok_rib();
    let (cmd_tx, cmd_rx) = mpsc::channel(4);
    let (op_tx, op_rx) = mpsc::channel(4);
    let (mut manager, internal_tx) =
        manager_with_config_and_operator_lane(cfg, cmd_rx, op_rx, rib_tx);
    let addrs: Vec<IpAddr> = (1..=PEERS + 1)
        .map(|i| IpAddr::V4(Ipv4Addr::new(10, 42, 14, u8::try_from(i).unwrap())))
        .collect();
    let silent = Arc::new(AtomicBool::new(false));
    let delay_ms = Arc::new(AtomicU64::new(0));
    for &addr in &addrs[..PEERS] {
        insert_test_managed_peer(
            &mut manager,
            addr,
            spawn_controlled_session(addr, Arc::clone(&silent), Arc::clone(&delay_ms)),
            false,
        );
        manager.peers.get_mut(&key(addr)).unwrap().peer_group = Some("edge".to_string());
    }
    // Peer 21 refuses its first step cleanly (PendingRibAdmission -> Precondition)
    // and switches prior peers to 400 ms per undo step.
    let (p21_tx, mut p21_rx) = mpsc::channel::<PeerCommand>(8);
    let delay_flip = Arc::clone(&delay_ms);
    let (undo_tx, undo_rx) = oneshot::channel();
    let p21_task = tokio::spawn(async move {
        let mut notify = Some(undo_tx);
        while let Some(cmd) = p21_rx.recv().await {
            if matches!(cmd, PeerCommand::Shutdown) {
                break;
            }
            if let PeerCommand::UpdateRuntimeConfig { reply, .. } = cmd {
                delay_flip.store(400, Ordering::SeqCst);
                if let Some(t) = notify.take() {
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
            .apply_peer_group_change_owned(make_peer_group_max_prefix_event(5000), members)
            .await;
        Box::pin(manager.run()).await;
    });
    undo_rx.await.unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    let wait = time_operator_has_peer(&op_tx, addrs[0]).await;
    assert!(
        wait <= Duration::from_millis(600),
        "waiting read during clean peer-group undo must be answered within one neighbor step, got {wait:?}"
    );
    drop((cmd_tx, op_tx, internal_tx));
    actor.await.unwrap();
    rib.await.unwrap();
}

/// Loop 5: undoing an import+export policy change (`restore_resolved_policies`)
/// over silent sessions answers a waiting operator read once the current
/// neighbor's retry intent is recorded instead of waiting through all neighbors.
#[tokio::test(start_paused = true)]
async fn loop5_import_export_rollback_serves_read_after_neighbor_retry_recorded() {
    use std::sync::atomic::{AtomicBool, AtomicU64};

    const PEERS: usize = 20;
    let addrs: Vec<IpAddr> = (1..=PEERS)
        .map(|i| IpAddr::V4(Ipv4Addr::new(10, 42, 15, u8::try_from(i).unwrap())))
        .collect();
    let silent = Arc::new(AtomicBool::new(false));
    let silent_on_reject = Arc::clone(&silent);
    let delay_ms = Arc::new(AtomicU64::new(0));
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

    let (cmd_tx, cmd_rx) = mpsc::channel(4);
    let (op_tx, op_rx) = mpsc::channel(4);
    let (mut manager, _metrics) = manager_with_operator_lane(cmd_rx, op_rx, rib_tx);
    for &addr in &addrs {
        let handle = spawn_controlled_session(addr, Arc::clone(&silent), Arc::clone(&delay_ms));
        insert_test_managed_peer(&mut manager, addr, handle, false);
    }

    let targets: Vec<ResolvedPeerPolicy> = addrs
        .iter()
        .map(|&address| ResolvedPeerPolicy {
            address,
            interface: None,
            import_policy: Some(deny_policy_chain()),
            export_policy: Some(deny_policy_chain()),
        })
        .collect();
    let actor = tokio::spawn(async move {
        let _ = manager
            .apply_resolved_policy_snapshot_with_prestage_reads(
                targets,
                true,
                OperatorReadAdmission::Served,
            )
            .await;
        manager.finish_operator_seam();
        Box::pin(manager.run()).await;
    });

    rollback_entered_rx.await.unwrap();
    // Wait past the first silent neighbor's one-time 2 s clean-state retry window
    // (3.1 s), then queue a read during neighbor 19's 1.1 s step.
    tokio::time::sleep(Duration::from_millis(3200)).await;
    let wait = time_operator_has_peer(&op_tx, addrs[0]).await;
    assert!(
        wait <= Duration::from_millis(1300),
        "waiting read during import+export rollback must be answered within one neighbor's 1.1 s step, got {wait:?}"
    );
    drop((cmd_tx, op_tx));
    actor.await.unwrap();
    rib.await.unwrap();
}

/// Loop 6: reload generation step 3 (forward hot updates) answers a waiting
/// operator read within one slow neighbor's step.
#[tokio::test(start_paused = true)]
async fn loop6_reload_forward_hot_updates_serve_read_within_one_neighbor_step() {
    use std::sync::atomic::{AtomicBool, AtomicU64};

    const PEERS: usize = 20;
    let prior =
        Config::load_toml_with_diagnostics(&build_group_toml(16, 1, PEERS, ""), "r6p").unwrap();
    let candidate = Config::load_toml_with_diagnostics(
        &build_group_toml(16, 1, PEERS, "max_prefixes = 5000\n"),
        "r6c",
    )
    .unwrap();
    let (rib_tx, rib) = spawn_ok_rib();
    let (cmd_tx, cmd_rx) = mpsc::channel(4);
    let (op_tx, op_rx) = mpsc::channel(4);
    let (mut manager, internal_tx) =
        manager_with_config_and_operator_lane(prior.clone(), cmd_rx, op_rx, rib_tx);
    let silent = Arc::new(AtomicBool::new(false));
    let delay_ms = Arc::new(AtomicU64::new(400));
    for i in 1..=PEERS {
        let addr = IpAddr::V4(Ipv4Addr::new(10, 42, 16, u8::try_from(i).unwrap()));
        insert_test_managed_peer(
            &mut manager,
            addr,
            spawn_controlled_session(addr, Arc::clone(&silent), Arc::clone(&delay_ms)),
            false,
        );
        manager.peers.get_mut(&key(addr)).unwrap().peer_group = Some("edge".to_string());
    }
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
    tokio::time::sleep(Duration::from_millis(50)).await;
    let wait = time_operator_has_peer(&op_tx, IpAddr::V4(Ipv4Addr::new(10, 42, 16, 1))).await;
    assert!(
        wait <= Duration::from_millis(600),
        "waiting read during reload forward hot updates must be answered within one neighbor step, got {wait:?}"
    );
    drop((cmd_tx, op_tx, internal_tx));
    actor.await.unwrap();
    rib.await.unwrap();
}

/// Loop 7 (positive): reload generation hot-update undo (`unwind_reload_generation`)
/// answers a waiting operator read within one neighbor step when the reload
/// failed cleanly and every prior restore succeeds.
#[tokio::test(start_paused = true)]
async fn loop7_reload_hot_undo_clean_serves_read_within_one_neighbor_step() {
    use std::sync::atomic::{AtomicBool, AtomicU64};

    const PEERS: usize = 20;
    let prior =
        Config::load_toml_with_diagnostics(&build_group_toml(17, 1, PEERS, ""), "r7p").unwrap();
    let candidate_toml = format!(
        "{}[[neighbors]]\naddress = \"10.42.17.200\"\nremote_asn = 65099\n",
        build_group_toml(17, 1, PEERS, "max_prefixes = 5000\n")
    );
    let candidate = Config::load_toml_with_diagnostics(&candidate_toml, "r7c").unwrap();
    let (rib_tx, rib) = spawn_ok_rib();
    let (cmd_tx, cmd_rx) = mpsc::channel(4);
    let (op_tx, op_rx) = mpsc::channel(4);
    let (mut manager, internal_tx) =
        manager_with_config_and_operator_lane(prior.clone(), cmd_rx, op_rx, rib_tx);
    let silent = Arc::new(AtomicBool::new(false));
    let delay_ms = Arc::new(AtomicU64::new(0));
    let delay_flip = Arc::clone(&delay_ms);
    let (undo_tx, undo_rx) = oneshot::channel();
    let mut undo_tx = Some(undo_tx);
    for i in 1..=PEERS {
        let addr = IpAddr::V4(Ipv4Addr::new(10, 42, 17, u8::try_from(i).unwrap()));
        let handle = if i == PEERS {
            let (tx, mut rx) = mpsc::channel::<PeerCommand>(16);
            let flip = Arc::clone(&delay_flip);
            let mut notify = undo_tx.take();
            let task = tokio::spawn(async move {
                while let Some(cmd) = rx.recv().await {
                    if matches!(cmd, PeerCommand::Shutdown) {
                        break;
                    }
                    let ms = flip.load(Ordering::SeqCst);
                    if ms > 0 {
                        tokio::time::sleep(Duration::from_millis(ms)).await;
                    }
                    if let PeerCommand::UpdateRuntimeConfig { reply, .. } = cmd {
                        let _ = reply.send(Ok(false));
                        if let Some(n) = notify.take() {
                            flip.store(400, Ordering::SeqCst);
                            let _ = n.send(());
                        }
                    }
                }
                Ok(())
            });
            PeerHandle::from_parts(tx, task)
        } else {
            spawn_controlled_session(addr, Arc::clone(&silent), Arc::clone(&delay_ms))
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
    let wait = time_operator_has_peer(&op_tx, IpAddr::V4(Ipv4Addr::new(10, 42, 17, 1))).await;
    assert!(
        wait <= Duration::from_millis(600),
        "waiting read during clean reload hot-update undo must be answered within one neighbor step, got {wait:?}"
    );
    drop((cmd_tx, op_tx, internal_tx));
    actor.await.unwrap();
    rib.await.unwrap();
}

/// Loop 2 (negative / ADR-0132): session-replacement undo keeps reads fenced
/// when (a) the triggering neighbor left an ambiguous state
/// (`CompensationAmbiguous`), (b) the caller passed `Fenced`, or (c) an
/// earlier prior restore fails.
#[tokio::test(start_paused = true)]
#[expect(
    clippy::too_many_lines,
    reason = "covers ambiguous trigger, fenced caller, and failed-undo fence for reshape undo"
)]
async fn loop2_reshape_undo_keeps_reads_fenced_when_trigger_ambiguous_or_undo_fails() {
    const PEERS: usize = 20;
    let addrs: Vec<IpAddr> = (1..=PEERS)
        .map(|i| IpAddr::V4(Ipv4Addr::new(10, 42, 22, u8::try_from(i).unwrap())))
        .collect();

    // (a) Triggering neighbor fails with `CompensationAmbiguous` (link-local
    // interface absent so both add and inner restore fail). A read queued when
    // the triggering neighbor is deleted must wait until undo completes and
    // observe peer 1 back at its original hold_time (90), never mid-undo (45).
    {
        let (rib_tx, _rib_rx) = mpsc::channel(64);
        let (cmd_tx, cmd_rx) = mpsc::channel(4);
        let (op_tx, op_rx) = mpsc::channel(4);
        let (mut manager, _metrics) = manager_with_operator_lane(cmd_rx, op_rx, rib_tx);
        let mut targets = Vec::new();
        for &addr in &addrs[..5] {
            let (tx, mut rx) = mpsc::channel::<PeerCommand>(8);
            let task = tokio::spawn(async move {
                while let Some(cmd) = rx.recv().await {
                    match cmd {
                        PeerCommand::Shutdown | PeerCommand::Stop { .. } => break,
                        PeerCommand::ShutdownForReplacement { purged, .. } => {
                            let _ = purged.send(());
                            break;
                        }
                        _ => {}
                    }
                }
                Ok(())
            });
            insert_test_managed_peer(&mut manager, addr, PeerHandle::from_parts(tx, task), false);
            let mut cfg = make_config(addr, 65002);
            cfg.hold_time = Some(45);
            targets.push(cfg);
        }
        // Triggering peer: link-local IPv6 with `interface: None` so delete
        // succeeds, add fails, and inner restore also fails -> CompensationAmbiguous.
        let bad_addr = IpAddr::V6("fe80::22".parse().unwrap());
        let bad_key = key(bad_addr);
        let (bad_deleted_tx, bad_deleted_rx) = oneshot::channel();
        let (bad_tx, mut bad_rx) = mpsc::channel::<PeerCommand>(8);
        let bad_task = tokio::spawn(async move {
            let mut notify = Some(bad_deleted_tx);
            while let Some(cmd) = bad_rx.recv().await {
                match cmd {
                    PeerCommand::Shutdown | PeerCommand::Stop { .. } => {
                        if let Some(t) = notify.take() {
                            let _ = t.send(());
                        }
                        break;
                    }
                    PeerCommand::ShutdownForReplacement { purged, .. } => {
                        let _ = purged.send(());
                        if let Some(t) = notify.take() {
                            let _ = t.send(());
                        }
                        break;
                    }
                    _ => {}
                }
            }
            Ok(())
        });
        let mut bad_target = make_config(bad_addr, 65002);
        bad_target.hold_time = Some(45);
        insert_test_managed_peer_for_key(
            &mut manager,
            &bad_key,
            65002,
            PeerHandle::from_parts(bad_tx, bad_task),
            false,
        );
        targets.push(bad_target);

        let (outcome_tx, outcome_rx) = oneshot::channel();
        let actor = tokio::spawn(async move {
            let mut ds = None;
            let outcome = manager
                .apply_peer_reshape_snapshot_classified(targets, None, &mut ds, false)
                .await;
            let _ = outcome_tx.send(outcome);
            Box::pin(manager.run()).await;
        });

        bad_deleted_rx.await.unwrap();
        let (reply, response) = oneshot::channel();
        op_tx
            .send(
                PeerManagerOperatorQuery::GetPeerState {
                    peer: key(addrs[0]),
                    reply,
                }
                .into(),
            )
            .await
            .unwrap();
        let info = response
            .await
            .unwrap()
            .expect("peer 1 must exist after undo");
        assert_eq!(
            info.hold_time,
            Some(90),
            "ambiguous reshape trigger must fence reads until peer 1 is restored to 90"
        );
        let outcome = outcome_rx.await.unwrap();
        assert!(
            matches!(
                outcome,
                crate::peer_manager::lifecycle::PeerReshapeSnapshotOutcome::CompensationAmbiguous(
                    _
                )
            ),
            "expected CompensationAmbiguous"
        );
        drop((cmd_tx, op_tx));
        actor.await.unwrap();
    }

    // (b) Explicit `Fenced` admission keeps reads waiting across all 20 silent priors.
    {
        let (rib_tx, _rib_rx) = mpsc::channel(64);
        let (cmd_tx, cmd_rx) = mpsc::channel(4);
        let (op_tx, op_rx) = mpsc::channel(4);
        let (mut manager, _metrics) = manager_with_operator_lane(cmd_rx, op_rx, rib_tx);
        let mut priors = Vec::new();
        for &addr in &addrs {
            insert_test_managed_peer(&mut manager, addr, spawn_silent_shutdown_session(), false);
            let mut prior = make_config(addr, 65002);
            prior.restore_admin_enabled = Some(false);
            priors.push(prior);
        }
        let actor = tokio::spawn(async move {
            let _ = manager
                .restore_peer_reshape_priors(
                    priors,
                    None,
                    OperatorReadAdmission::Fenced {
                        reason: "test fenced reshape undo",
                    },
                )
                .await;
            Box::pin(manager.run()).await;
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        let wait = time_operator_has_peer(&op_tx, addrs[0]).await;
        assert!(
            wait >= Duration::from_secs(9),
            "fenced reshape undo must hold reads across all 20 silent priors, got {wait:?}"
        );
        drop((cmd_tx, op_tx));
        actor.await.unwrap();
    }

    // (c) `Served` admission, but the first prior in reverse order fails undo:
    // reads must stay fenced across all 19 remaining silent priors (~9.5 s).
    {
        let (rib_tx, _rib_rx) = mpsc::channel(64);
        let (cmd_tx, cmd_rx) = mpsc::channel(4);
        let (op_tx, op_rx) = mpsc::channel(4);
        let (mut manager, _metrics) = manager_with_operator_lane(cmd_rx, op_rx, rib_tx);
        let mut priors = Vec::new();
        for &addr in &addrs {
            insert_test_managed_peer(&mut manager, addr, spawn_silent_shutdown_session(), false);
            let mut prior = make_config(addr, 65002);
            prior.restore_admin_enabled = Some(false);
            priors.push(prior);
        }
        // Reverse order visits `addrs[PEERS - 1]` first; failing it must fence the rest.
        manager
            .inject_reconfigure_failures
            .insert(key(addrs[PEERS - 1]), 0);
        let actor = tokio::spawn(async move {
            let res = manager
                .restore_peer_reshape_priors(priors, None, OperatorReadAdmission::Served)
                .await;
            assert!(res.is_err());
            Box::pin(manager.run()).await;
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        let wait = time_operator_has_peer(&op_tx, addrs[0]).await;
        assert!(
            wait >= Duration::from_secs(9),
            "reshape undo must stay fenced after an undo failure, got {wait:?}"
        );
        drop((cmd_tx, op_tx));
        actor.await.unwrap();
    }
}

/// Loop 4 (negative / ADR-0132): peer-group hot-change undo keeps reads fenced
/// when (a) the triggering neighbor failed with a non-`Precondition` error, or
/// (b) an earlier prior restore fails.
#[tokio::test(start_paused = true)]
#[expect(
    clippy::too_many_lines,
    reason = "covers non-Precondition trigger and failed-undo fence for peer-group undo"
)]
async fn loop4_peer_group_undo_keeps_reads_fenced_when_trigger_not_precondition_or_undo_fails() {
    use std::sync::atomic::{AtomicBool, AtomicU64};

    const PEERS: usize = 20;

    // (a) Triggering peer 21 times out (`Internal`, not `Precondition`), then
    // 20 prior peers restore slowly (400 ms each): reads stay fenced (~8 s).
    {
        let cfg =
            Config::load_toml_with_diagnostics(&build_group_toml(24, 1, PEERS + 1, ""), "pg4a")
                .unwrap();
        let (rib_tx, rib) = spawn_ok_rib();
        let (cmd_tx, cmd_rx) = mpsc::channel(4);
        let (op_tx, op_rx) = mpsc::channel(4);
        let (mut manager, internal_tx) =
            manager_with_config_and_operator_lane(cfg, cmd_rx, op_rx, rib_tx);
        let addrs: Vec<IpAddr> = (1..=PEERS + 1)
            .map(|i| IpAddr::V4(Ipv4Addr::new(10, 42, 24, u8::try_from(i).unwrap())))
            .collect();
        let silent = Arc::new(AtomicBool::new(false));
        let delay_ms = Arc::new(AtomicU64::new(0));
        for &addr in &addrs[..PEERS] {
            insert_test_managed_peer(
                &mut manager,
                addr,
                spawn_controlled_session(addr, Arc::clone(&silent), Arc::clone(&delay_ms)),
                false,
            );
            manager.peers.get_mut(&key(addr)).unwrap().peer_group = Some("edge".to_string());
        }
        // Peer 21 drops reply -> PeerLifecycleError::Internal (not Precondition).
        let (p21_tx, mut p21_rx) = mpsc::channel::<PeerCommand>(8);
        let delay_flip = Arc::clone(&delay_ms);
        let (undo_tx, undo_rx) = oneshot::channel();
        let p21_task = tokio::spawn(async move {
            let mut notify = Some(undo_tx);
            while let Some(cmd) = p21_rx.recv().await {
                if matches!(cmd, PeerCommand::Shutdown) {
                    break;
                }
                if let PeerCommand::UpdateRuntimeConfig { reply, .. } = cmd {
                    delay_flip.store(400, Ordering::SeqCst);
                    if let Some(t) = notify.take() {
                        let _ = t.send(());
                    }
                    drop(reply);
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
                .apply_peer_group_change_owned(make_peer_group_max_prefix_event(5000), members)
                .await;
            Box::pin(manager.run()).await;
        });
        undo_rx.await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        let wait = time_operator_has_peer(&op_tx, addrs[0]).await;
        assert!(
            wait >= Duration::from_secs(7),
            "non-Precondition peer-group trigger must keep reads fenced through undo, got {wait:?}"
        );
        drop((cmd_tx, op_tx, internal_tx));
        actor.await.unwrap();
        rib.await.unwrap();
    }

    // (b) Triggering peer 21 refuses cleanly (`Precondition`), but the first
    // undo peer (`addrs[PEERS - 1]`) fails undo; remaining 19 slow priors (~7.6 s)
    // must keep reads fenced.
    {
        let cfg =
            Config::load_toml_with_diagnostics(&build_group_toml(25, 1, PEERS + 1, ""), "pg4b")
                .unwrap();
        let (rib_tx, rib) = spawn_ok_rib();
        let (cmd_tx, cmd_rx) = mpsc::channel(4);
        let (op_tx, op_rx) = mpsc::channel(4);
        let (mut manager, internal_tx) =
            manager_with_config_and_operator_lane(cfg, cmd_rx, op_rx, rib_tx);
        let addrs: Vec<IpAddr> = (1..=PEERS + 1)
            .map(|i| IpAddr::V4(Ipv4Addr::new(10, 42, 25, u8::try_from(i).unwrap())))
            .collect();
        let silent = Arc::new(AtomicBool::new(false));
        let delay_ms = Arc::new(AtomicU64::new(0));
        for &addr in &addrs[..PEERS] {
            insert_test_managed_peer(
                &mut manager,
                addr,
                spawn_controlled_session(addr, Arc::clone(&silent), Arc::clone(&delay_ms)),
                false,
            );
            manager.peers.get_mut(&key(addr)).unwrap().peer_group = Some("edge".to_string());
        }
        // Fail `addrs[PEERS - 1]` on its second call (its undo step, first in reverse).
        manager
            .inject_hot_update_failures
            .insert(key(addrs[PEERS - 1]), 1);
        let (p21_tx, mut p21_rx) = mpsc::channel::<PeerCommand>(8);
        let delay_flip = Arc::clone(&delay_ms);
        let (undo_tx, undo_rx) = oneshot::channel();
        let p21_task = tokio::spawn(async move {
            let mut notify = Some(undo_tx);
            while let Some(cmd) = p21_rx.recv().await {
                if matches!(cmd, PeerCommand::Shutdown) {
                    break;
                }
                if let PeerCommand::UpdateRuntimeConfig { reply, .. } = cmd {
                    delay_flip.store(400, Ordering::SeqCst);
                    if let Some(t) = notify.take() {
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
                .apply_peer_group_change_owned(make_peer_group_max_prefix_event(5000), members)
                .await;
            Box::pin(manager.run()).await;
        });
        undo_rx.await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        let wait = time_operator_has_peer(&op_tx, addrs[0]).await;
        assert!(
            wait >= Duration::from_secs(7),
            "peer-group undo must stay fenced after an undo failure, got {wait:?}"
        );
        drop((cmd_tx, op_tx, internal_tx));
        actor.await.unwrap();
        rib.await.unwrap();
    }
}

/// Loop 5 (negative / ADR-0132): `restore_resolved_policies` respects the
/// rollback's own `Fenced` admission setting and keeps reads waiting through
/// all silent neighbors when the caller fenced the rollback.
#[tokio::test(start_paused = true)]
async fn loop5_import_export_rollback_keeps_reads_fenced_when_admission_is_fenced() {
    use std::sync::atomic::{AtomicBool, AtomicU64};

    const PEERS: usize = 20;
    let addrs: Vec<IpAddr> = (1..=PEERS)
        .map(|i| IpAddr::V4(Ipv4Addr::new(10, 42, 26, u8::try_from(i).unwrap())))
        .collect();
    let silent = Arc::new(AtomicBool::new(false));
    let silent_on_reject = Arc::clone(&silent);
    let delay_ms = Arc::new(AtomicU64::new(0));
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
                    silent_on_reject.store(true, Ordering::SeqCst);
                    if let Some(tx) = entered.take() {
                        let _ = tx.send(());
                    }
                    let _ = reply.send(Err("injected cohort rejection".to_string()));
                }
                _ => {}
            }
        }
    });

    let (cmd_tx, cmd_rx) = mpsc::channel(4);
    let (op_tx, op_rx) = mpsc::channel(4);
    let (mut manager, _metrics) = manager_with_operator_lane(cmd_rx, op_rx, rib_tx);
    for &addr in &addrs {
        let handle = spawn_controlled_session(addr, Arc::clone(&silent), Arc::clone(&delay_ms));
        insert_test_managed_peer(&mut manager, addr, handle, false);
    }

    let targets: Vec<ResolvedPeerPolicy> = addrs
        .iter()
        .map(|&address| ResolvedPeerPolicy {
            address,
            interface: None,
            import_policy: Some(deny_policy_chain()),
            export_policy: Some(deny_policy_chain()),
        })
        .collect();
    let actor = tokio::spawn(async move {
        let _ = manager
            .apply_resolved_policy_snapshot_with_prestage_reads(
                targets,
                true,
                OperatorReadAdmission::Fenced {
                    reason: "test fenced rollback admission",
                },
            )
            .await;
        manager.finish_operator_seam();
        Box::pin(manager.run()).await;
    });

    rollback_entered_rx.await.unwrap();
    tokio::time::sleep(Duration::from_millis(3200)).await;
    let wait = time_operator_has_peer(&op_tx, addrs[0]).await;
    assert!(
        wait >= Duration::from_secs(20),
        "fenced import+export rollback must keep reads waiting across all remaining silent peers, got {wait:?}"
    );
    drop((cmd_tx, op_tx));
    actor.await.unwrap();
    rib.await.unwrap();
}

/// Loop 7 (negative / ADR-0132): reload generation hot-update undo keeps reads
/// fenced once a prior restore fails (or when an earlier unwind step failed).
#[tokio::test(start_paused = true)]
#[expect(
    clippy::too_many_lines,
    reason = "covers failed hot-prior restore and failed earlier unwind step fences"
)]
async fn loop7_reload_hot_undo_keeps_reads_fenced_when_earlier_step_or_undo_fails() {
    use std::sync::atomic::{AtomicBool, AtomicU64};

    const PEERS: usize = 20;

    // (a) First hot-prior restore fails; remaining 19 slow priors (~7.6 s) stay fenced.
    {
        let prior =
            Config::load_toml_with_diagnostics(&build_group_toml(27, 1, PEERS, ""), "r7a-p")
                .unwrap();
        let candidate_toml = format!(
            "{}[[neighbors]]\naddress = \"10.42.27.200\"\nremote_asn = 65099\n",
            build_group_toml(27, 1, PEERS, "max_prefixes = 5000\n")
        );
        let candidate = Config::load_toml_with_diagnostics(&candidate_toml, "r7a-c").unwrap();
        let (rib_tx, rib) = spawn_ok_rib();
        let (cmd_tx, cmd_rx) = mpsc::channel(4);
        let (op_tx, op_rx) = mpsc::channel(4);
        let (mut manager, internal_tx) =
            manager_with_config_and_operator_lane(prior.clone(), cmd_rx, op_rx, rib_tx);
        let silent = Arc::new(AtomicBool::new(false));
        let delay_ms = Arc::new(AtomicU64::new(0));
        let delay_flip = Arc::clone(&delay_ms);
        let (undo_tx, undo_rx) = oneshot::channel();
        let mut undo_tx = Some(undo_tx);
        for i in 1..=PEERS {
            let addr = IpAddr::V4(Ipv4Addr::new(10, 42, 27, u8::try_from(i).unwrap()));
            let handle = if i == PEERS {
                let (tx, mut rx) = mpsc::channel::<PeerCommand>(16);
                let flip = Arc::clone(&delay_flip);
                let mut notify = undo_tx.take();
                let task = tokio::spawn(async move {
                    while let Some(cmd) = rx.recv().await {
                        if matches!(cmd, PeerCommand::Shutdown) {
                            break;
                        }
                        if let PeerCommand::UpdateRuntimeConfig { reply, .. } = cmd {
                            if let Some(n) = notify.take() {
                                let _ = reply.send(Ok(false));
                                flip.store(400, Ordering::SeqCst);
                                let _ = n.send(());
                            } else {
                                // Fail the first hot-prior undo (reverse visits peer 20 first).
                                drop(reply);
                            }
                        }
                    }
                    Ok(())
                });
                PeerHandle::from_parts(tx, task)
            } else {
                spawn_controlled_session(addr, Arc::clone(&silent), Arc::clone(&delay_ms))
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
        let wait = time_operator_has_peer(&op_tx, IpAddr::V4(Ipv4Addr::new(10, 42, 27, 1))).await;
        assert!(
            wait >= Duration::from_secs(7),
            "reload hot-update undo must stay fenced after a hot-prior restore fails, got {wait:?}"
        );
        drop((cmd_tx, op_tx, internal_tx));
        actor.await.unwrap();
        rib.await.unwrap();
    }

    // (b) An earlier unwind step fails (`applied.reshape_priors` undo fails),
    // so all 20 subsequent slow hot-prior restores (~8 s) stay fenced.
    {
        let prior_toml = format!(
            "{}[[neighbors]]\naddress = \"10.42.28.100\"\nremote_asn = 65002\nhold_time = 90\nadmin_down = true\n",
            build_group_toml(28, 1, PEERS, "")
        );
        let candidate_toml = format!(
            "{}[[neighbors]]\naddress = \"10.42.28.100\"\nremote_asn = 65002\nhold_time = 45\nadmin_down = true\n\
             [[neighbors]]\naddress = \"10.42.28.200\"\nremote_asn = 65099\n",
            build_group_toml(28, 1, PEERS, "max_prefixes = 5000\n")
        );
        let prior = Config::load_toml_with_diagnostics(&prior_toml, "r7b-p").unwrap();
        let candidate = Config::load_toml_with_diagnostics(&candidate_toml, "r7b-c").unwrap();
        let (rib_tx, rib) = spawn_ok_rib();
        let (cmd_tx, cmd_rx) = mpsc::channel(4);
        let (op_tx, op_rx) = mpsc::channel(4);
        let (mut manager, internal_tx) =
            manager_with_config_and_operator_lane(prior.clone(), cmd_rx, op_rx, rib_tx);
        let silent = Arc::new(AtomicBool::new(false));
        let delay_ms = Arc::new(AtomicU64::new(0));
        for i in 1..=PEERS {
            let addr = IpAddr::V4(Ipv4Addr::new(10, 42, 28, u8::try_from(i).unwrap()));
            insert_test_managed_peer(
                &mut manager,
                addr,
                spawn_controlled_session(addr, Arc::clone(&silent), Arc::clone(&delay_ms)),
                false,
            );
            manager.peers.get_mut(&key(addr)).unwrap().peer_group = Some("edge".to_string());
        }
        // Peer 100 reshapes forward (step 5), then fails undo (pushing to `failures`
        // before step 3's 20 hot_priors restore).
        let reshaped = IpAddr::V4(Ipv4Addr::new(10, 42, 28, 100));
        let delay_flip = Arc::clone(&delay_ms);
        let (undo_tx, undo_rx) = oneshot::channel();
        let (r_tx, mut r_rx) = mpsc::channel::<PeerCommand>(8);
        let r_task = tokio::spawn(async move {
            let mut notify = Some(undo_tx);
            while let Some(cmd) = r_rx.recv().await {
                match cmd {
                    PeerCommand::Shutdown | PeerCommand::Stop { .. } => {
                        delay_flip.store(400, Ordering::SeqCst);
                        if let Some(n) = notify.take() {
                            let _ = n.send(());
                        }
                        break;
                    }
                    PeerCommand::ShutdownForReplacement { purged, .. } => {
                        let _ = purged.send(());
                        delay_flip.store(400, Ordering::SeqCst);
                        if let Some(n) = notify.take() {
                            let _ = n.send(());
                        }
                        break;
                    }
                    _ => {}
                }
            }
            Ok(())
        });
        insert_test_managed_peer(
            &mut manager,
            reshaped,
            PeerHandle::from_parts(r_tx, r_task),
            false,
        );
        // Step 5 reshapes `reshaped` (`admin_down = true`, so `should_start = false`
        // and `fail_next_peer_start` stays armed, while `inject_reconfigure_failures`
        // decrements 1 -> 0); step 6 then tries to start `10.42.28.200` and fails
        // cleanly; unwind then fails restoring `reshaped` (0 -> Err), pushing to
        // `failures` before the 20 slow hot_priors restore.
        manager.inject_reconfigure_failures.insert(key(reshaped), 1);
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
        let wait = time_operator_has_peer(&op_tx, IpAddr::V4(Ipv4Addr::new(10, 42, 28, 1))).await;
        assert!(
            wait >= Duration::from_secs(7),
            "reload hot-update undo must stay fenced after an earlier reshape unwind failed, got {wait:?}"
        );
        drop((cmd_tx, op_tx, internal_tx));
        actor.await.unwrap();
        rib.await.unwrap();
    }
}
