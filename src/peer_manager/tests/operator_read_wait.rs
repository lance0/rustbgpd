//! `bgp_peer_manager_operator_query_wait_seconds{seam}`: an operator read's
//! send-to-service wait, labelled by the current or latest completed command's policy marker.

use super::cohort_budgets::cohort_session_with_import_stats;
use super::*;

use rustbgpd_api::peer_types::{
    PeerManagerOperatorQuery, PeerManagerReadinessQuery, ResolvedPeerPolicy,
};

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
            vrf: None,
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

        if internal {
            let (reply, marker) = oneshot::channel();
            internal_tx
                .send(InternalCommand::ReplaceConfigSnapshot {
                    config,
                    deletions: Vec::new(),
                    ack: Some(reply),
                })
                .await
                .unwrap();
            marker.await.unwrap().unwrap();
        } else {
            let (reply, marker) = oneshot::channel();
            command_tx
                .send(PeerManagerCommand::Ping { reply })
                .await
                .unwrap();
            marker.await.unwrap();
        }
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
    let RibUpdate::OperatorRefreshOutbound { reply: held, .. } =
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
                vrf: None,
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

// Reads answered between finished neighbors. Every walk below takes several
// seconds over `WALK_PEERS` slow or silent sessions; a read queued early in it
// is answered within one neighbor's step when reads are served, and only after
// the walk when they are fenced.

const WALK_PEERS: usize = 20;
/// One slow session command, below the 500 ms session deadline.
const SLOW_STEP: Duration = Duration::from_millis(400);

fn walk_addr(index: usize) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(10, 42, 0, u8::try_from(index).unwrap()))
}

fn walk_addrs() -> Vec<IpAddr> {
    (1..=WALK_PEERS).map(walk_addr).collect()
}

/// How the [`spawn_controlled_session`] stubs of one walk answer: each command
/// after `delay_ms`, or not at all once `silent`. `hot_updates` counts the
/// runtime-config updates that reached them.
#[derive(Clone, Default)]
struct SessionPace {
    silent: Arc<std::sync::atomic::AtomicBool>,
    delay_ms: Arc<std::sync::atomic::AtomicU64>,
    hot_updates: Arc<AtomicUsize>,
}

impl SessionPace {
    fn slow_down(&self) {
        self.delay_ms.store(
            u64::try_from(SLOW_STEP.as_millis()).unwrap(),
            Ordering::SeqCst,
        );
    }
}

fn spawn_controlled_session(addr: IpAddr, pace: &SessionPace) -> PeerHandle {
    let (commands, mut receiver) = mpsc::channel::<PeerCommand>(32);
    let pace = pace.clone();
    let task = tokio::spawn(async move {
        let mut parked = Vec::new();
        while let Some(command) = receiver.recv().await {
            if matches!(command, PeerCommand::Shutdown) {
                break;
            }
            if matches!(command, PeerCommand::UpdateRuntimeConfig { .. }) {
                pace.hot_updates.fetch_add(1, Ordering::SeqCst);
            }
            if pace.silent.load(Ordering::SeqCst) {
                parked.push(command);
                continue;
            }
            let delay = Duration::from_millis(pace.delay_ms.load(Ordering::SeqCst));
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

/// Session stub that ignores `Stop` and `Shutdown`, so its delete costs the
/// whole 500 ms lifecycle window and then counts as done.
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

/// Session stub that ends on its first stop, as a healthy session does when it
/// is replaced, and runs `on_stop` then.
fn spawn_replaceable_session(on_stop: impl FnOnce() + Send + 'static) -> PeerHandle {
    let (commands, mut receiver) = mpsc::channel::<PeerCommand>(8);
    let task = tokio::spawn(async move {
        while let Some(command) = receiver.recv().await {
            match command {
                PeerCommand::Shutdown | PeerCommand::Stop { .. } => break,
                PeerCommand::ShutdownForReplacement { purged, .. } => {
                    let _ = purged.send(());
                    break;
                }
                _ => {}
            }
        }
        on_stop();
        Ok(())
    });
    PeerHandle::from_parts(commands, task)
}

/// Session stub that gives its runtime-config updates `answers` in turn,
/// dropping the reply for `None`. The first one slows `pace` and resolves the
/// returned receiver: the walk's undo starts next.
fn spawn_knob_session(
    pace: &SessionPace,
    answers: impl IntoIterator<
        Item = Option<Result<bool, rustbgpd_transport::PeerCommandError>>,
        IntoIter: Send + 'static,
    >,
) -> (PeerHandle, oneshot::Receiver<()>) {
    let (commands, mut receiver) = mpsc::channel::<PeerCommand>(16);
    let (first_update, undo_next) = oneshot::channel();
    let mut first_update = Some(first_update);
    let mut answers = answers.into_iter();
    let pace = pace.clone();
    let task = tokio::spawn(async move {
        while let Some(command) = receiver.recv().await {
            match command {
                PeerCommand::Shutdown => break,
                PeerCommand::UpdateRuntimeConfig { reply, .. } => {
                    if let Some(first_update) = first_update.take() {
                        pace.slow_down();
                        let _ = first_update.send(());
                    }
                    if let Some(answer) = answers.next().flatten() {
                        let _ = reply.send(answer);
                    }
                }
                _ => {}
            }
        }
        Ok(())
    });
    (PeerHandle::from_parts(commands, task), undo_next)
}

/// Answer what the hot walks ask of the RIB.
fn spawn_ok_rib() -> mpsc::Sender<RibUpdate> {
    let (rib_tx, mut rib_rx) = mpsc::channel::<RibUpdate>(64);
    tokio::spawn(async move {
        while let Some(update) = rib_rx.recv().await {
            if let RibUpdate::PublishDampeningOwners { reply, .. } = update {
                let _ = reply.send(Ok(()));
            }
        }
    });
    rib_tx
}

/// A manager running `config`, and the lanes that keep it alive.
struct WalkManager {
    manager: PeerManager,
    reads: ReadLane,
}

struct ReadLane {
    operator: mpsc::Sender<EnqueuedOperatorQuery>,
    command: mpsc::Sender<PeerManagerCommand>,
    _internal: Option<mpsc::Sender<InternalCommand>>,
}

impl WalkManager {
    fn new(config: Option<Config>, rib_tx: mpsc::Sender<RibUpdate>) -> Self {
        let (command_tx, command_rx) = mpsc::channel(4);
        let (operator_tx, operator_rx) = mpsc::channel(4);
        let (manager, internal_tx) = match config {
            None => (
                manager_with_operator_lane(command_rx, operator_rx, rib_tx).0,
                None,
            ),
            Some(config) => {
                let (internal_tx, internal_rx) = mpsc::channel(1);
                let manager = PeerManager::new_with_config(
                    command_rx,
                    internal_rx,
                    65001,
                    Ipv4Addr::new(10, 0, 0, 1),
                    None,
                    None,
                    BgpMetrics::new(),
                    rib_tx,
                    None,
                    None,
                    config,
                )
                .with_operator_queries(operator_rx);
                (manager, Some(internal_tx))
            }
        };
        Self {
            manager,
            reads: ReadLane {
                operator: operator_tx,
                command: command_tx,
                _internal: internal_tx,
            },
        }
    }

    /// Insert `handle` as the session of group member `addr`.
    fn insert_member(&mut self, addr: IpAddr, handle: PeerHandle) {
        insert_test_managed_peer(&mut self.manager, addr, handle, false);
        self.manager.peers.get_mut(&key(addr)).unwrap().peer_group = Some("edge".to_string());
    }
}

impl ReadLane {
    /// Queue a read once the running step is `into_step` old and return how
    /// long it waits. Then close the lanes and wait for `actor` to exit.
    async fn time_read(self, into_step: Duration, actor: tokio::task::JoinHandle<()>) -> Duration {
        tokio::time::sleep(into_step).await;
        let started = tokio::time::Instant::now();
        let (reply, response) = oneshot::channel();
        self.operator
            .send(
                PeerManagerOperatorQuery::HasPeerAddress {
                    address: walk_addr(1),
                    reply,
                }
                .into(),
            )
            .await
            .unwrap();
        assert!(response.await.unwrap(), "the first neighbor stays managed");
        let wait = started.elapsed();
        drop((self.operator, self.command));
        actor.await.unwrap();
        wait
    }
}

const EARLY: Duration = Duration::from_millis(50);

/// `members` neighbors of group `edge`, each with `extra` TOML lines.
fn group_toml(members: usize, extra: &str) -> String {
    use std::fmt::Write as _;
    let mut toml = String::from(
        "[global]\nasn = 65001\nrouter_id = \"10.0.0.1\"\nlisten_port = 179\n\
         [global.telemetry]\nprometheus_addr = \"0.0.0.0:9179\"\nlog_format = \"json\"\n\
         [peer_groups.edge]\nhold_time = 90\n",
    );
    for index in 1..=members {
        let _ = writeln!(
            toml,
            "[[neighbors]]\naddress = \"{}\"\nremote_asn = 65002\npeer_group = \"edge\"\n{extra}",
            walk_addr(index)
        );
    }
    toml
}

fn load(toml: &str) -> Config {
    Config::load_toml_with_diagnostics(toml, "operator-read-walk").unwrap()
}

/// Run a hot edit of group `edge` as the peer manager's command does.
fn spawn_group_edit(mut manager: PeerManager) -> tokio::task::JoinHandle<()> {
    let mut members: Vec<PeerKey> = manager.peers.keys().cloned().collect();
    members.sort();
    tokio::spawn(async move {
        let event = rustbgpd_api::peer_types::ConfigEvent::SetPeerGroup {
            name: "edge".to_string(),
            definition: rustbgpd_api::peer_types::PeerGroupDefinition {
                hold_time: Some(90),
                min_hold_time: None,
                send_hold_time: None,
                max_prefixes: Some(5000),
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
                local_address: None,
                local_asn: None,
                local_asn_mode: None,
                session_options: rustbgpd_transport::SessionOptions::default(),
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
            },
            ack: None,
        };
        let _ = manager.apply_peer_group_change_owned(event, members).await;
        Box::pin(manager.run()).await;
    })
}

fn spawn_reload(
    mut manager: PeerManager,
    prior: Config,
    candidate: Config,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let actions = crate::config::plan_reload_peer_actions(&prior, &candidate).unwrap();
        let _ = manager
            .apply_reload_generation(
                candidate,
                actions,
                crate::config::PreparedDatasetGeneration::default(),
            )
            .await;
        Box::pin(manager.run()).await;
    })
}

#[tokio::test(start_paused = true)]
async fn session_replacement_serves_reads_between_neighbors() {
    let (rib_tx, _rib_rx) = mpsc::channel(64);
    let WalkManager { mut manager, reads } = WalkManager::new(None, rib_tx);
    let mut targets = Vec::new();
    for addr in walk_addrs() {
        insert_test_managed_peer(&mut manager, addr, spawn_silent_shutdown_session(), false);
        let mut target = make_config(addr, 65002);
        target.hold_time = Some(45);
        targets.push(target);
    }
    let actor = tokio::spawn(async move {
        let _ = manager
            .apply_peer_reshape_snapshot_classified(targets, None, false, false)
            .await;
        Box::pin(manager.run()).await;
    });
    let wait = reads.time_read(EARLY, actor).await;
    assert!(wait <= Duration::from_millis(750), "got {wait:?}");
}

/// How long a read waits in a session-replacement undo over silent sessions.
/// With `first_fails`, the first neighbor it restores fails.
async fn replacement_undo_read_wait(
    operator_reads: OperatorReadAdmission,
    first_fails: bool,
) -> Duration {
    let (rib_tx, _rib_rx) = mpsc::channel(64);
    let WalkManager { mut manager, reads } = WalkManager::new(None, rib_tx);
    let mut priors = Vec::new();
    for addr in walk_addrs() {
        insert_test_managed_peer(&mut manager, addr, spawn_silent_shutdown_session(), false);
        let mut prior = make_config(addr, 65002);
        prior.restore_admin_enabled = Some(false);
        priors.push(prior);
    }
    if first_fails {
        // The undo runs in reverse order.
        manager
            .inject_reconfigure_failures
            .insert(key(walk_addr(WALK_PEERS)), 0);
    }
    let actor = tokio::spawn(async move {
        let restored = manager
            .restore_peer_reshape_priors(priors, None, operator_reads)
            .await;
        assert_eq!(restored.is_err(), first_fails);
        Box::pin(manager.run()).await;
    });
    reads.time_read(EARLY, actor).await
}

#[tokio::test(start_paused = true)]
async fn session_replacement_undo_serves_reads_until_a_restore_fails() {
    let wait = replacement_undo_read_wait(OperatorReadAdmission::Served, false).await;
    assert!(wait <= Duration::from_millis(750), "served: got {wait:?}");

    let wait = replacement_undo_read_wait(OperatorReadAdmission::Served, true).await;
    assert!(
        wait >= Duration::from_secs(9),
        "failed restore: got {wait:?}"
    );

    let fenced = OperatorReadAdmission::Fenced {
        reason: "test: the caller fenced the undo",
    };
    let wait = replacement_undo_read_wait(fenced, false).await;
    assert!(wait >= Duration::from_secs(9), "fenced: got {wait:?}");
}

/// The hold time a read queued when the failing neighbor `trigger` stops sees
/// on the first of five neighbors replaced before it: 45 in the middle of the
/// undo, 90 after it.
async fn hold_time_read_during_replacement_undo(
    trigger: IpAddr,
) -> (
    Option<u16>,
    crate::peer_manager::lifecycle::PeerReshapeSnapshotOutcome,
) {
    let (rib_tx, _rib_rx) = mpsc::channel(64);
    let WalkManager { mut manager, reads } = WalkManager::new(None, rib_tx);
    let replacement = |addr| {
        let mut target = make_config(addr, 65002);
        target.hold_time = Some(45);
        target
    };
    let mut targets = Vec::new();
    for addr in (1..=5).map(walk_addr) {
        insert_test_managed_peer(&mut manager, addr, spawn_replaceable_session(|| {}), false);
        // Disabled, so that only `trigger` starts a session.
        manager.peers.get_mut(&key(addr)).unwrap().enabled = false;
        targets.push(replacement(addr));
    }
    // Queued by the session itself: the test task could run only after the undo.
    let (reply, response) = oneshot::channel();
    let operator_tx = reads.operator.clone();
    let handle = spawn_replaceable_session(move || {
        let read = PeerManagerOperatorQuery::GetPeerState {
            peer: key(walk_addr(1)),
            reply,
        };
        assert!(operator_tx.try_send(read.into()).is_ok());
    });
    insert_test_managed_peer(&mut manager, trigger, handle, false);
    targets.push(replacement(trigger));
    manager.fail_next_peer_start = true;

    let (outcome_tx, outcome) = oneshot::channel();
    let actor = tokio::spawn(async move {
        let _ = outcome_tx.send(
            manager
                .apply_peer_reshape_snapshot_classified(targets, None, false, false)
                .await,
        );
        Box::pin(manager.run()).await;
    });
    let hold_time = response
        .await
        .unwrap()
        .expect("the neighbor stays managed")
        .hold_time;
    let outcome = outcome.await.unwrap();
    drop(reads);
    actor.await.unwrap();
    (hold_time, outcome)
}

#[tokio::test(start_paused = true)]
async fn session_replacement_undo_fences_reads_after_an_ambiguous_trigger() {
    use crate::peer_manager::lifecycle::PeerReshapeSnapshotOutcome;

    // Its replacement fails to start once, and its old session comes back.
    let (hold_time, outcome) = hold_time_read_during_replacement_undo(walk_addr(6)).await;
    assert!(matches!(
        outcome,
        PeerReshapeSnapshotOutcome::FullyCompensated(_)
    ));
    assert_eq!(hold_time, Some(45), "a clean trigger serves the undo");

    // A link-local neighbor without an interface can be neither added nor
    // restored.
    let (hold_time, outcome) =
        hold_time_read_during_replacement_undo("fe80::22".parse().unwrap()).await;
    assert!(matches!(
        outcome,
        PeerReshapeSnapshotOutcome::CompensationAmbiguous(_)
    ));
    assert_eq!(hold_time, Some(90), "an ambiguous trigger fences the undo");
}

#[tokio::test(start_paused = true)]
async fn peer_group_hot_change_serves_reads_between_neighbors() {
    let mut walk = WalkManager::new(Some(load(&group_toml(WALK_PEERS, ""))), spawn_ok_rib());
    let pace = SessionPace::default();
    pace.slow_down();
    for addr in walk_addrs() {
        walk.insert_member(addr, spawn_controlled_session(addr, &pace));
    }
    let actor = spawn_group_edit(walk.manager);
    let wait = walk.reads.time_read(EARLY, actor).await;
    assert!(wait <= Duration::from_millis(600), "got {wait:?}");
}

/// How long a read waits in the undo of a peer-group hot change whose last
/// member gives `answer`. With `first_fails`, the first restore fails.
async fn peer_group_undo_read_wait(
    answer: Option<Result<bool, rustbgpd_transport::PeerCommandError>>,
    first_fails: bool,
) -> Duration {
    let mut walk = WalkManager::new(Some(load(&group_toml(WALK_PEERS + 1, ""))), spawn_ok_rib());
    let pace = SessionPace::default();
    for addr in walk_addrs() {
        walk.insert_member(addr, spawn_controlled_session(addr, &pace));
    }
    let (trigger, undo_next) = spawn_knob_session(&pace, [answer]);
    walk.insert_member(walk_addr(WALK_PEERS + 1), trigger);
    if first_fails {
        // Its second update is its restore, the first in reverse order.
        walk.manager
            .inject_hot_update_failures
            .insert(key(walk_addr(WALK_PEERS)), 1);
    }
    let actor = spawn_group_edit(walk.manager);
    undo_next.await.unwrap();
    walk.reads.time_read(EARLY, actor).await
}

#[tokio::test(start_paused = true)]
async fn peer_group_undo_serves_reads_only_after_a_clean_refusal() {
    use rustbgpd_transport::PeerCommandError::PendingRibAdmission;

    let wait = peer_group_undo_read_wait(Some(Err(PendingRibAdmission)), false).await;
    assert!(wait <= Duration::from_millis(600), "refusal: got {wait:?}");

    let wait = peer_group_undo_read_wait(None, false).await;
    assert!(wait >= Duration::from_secs(7), "lost reply: got {wait:?}");

    let wait = peer_group_undo_read_wait(Some(Err(PendingRibAdmission)), true).await;
    assert!(
        wait >= Duration::from_secs(7),
        "failed restore: got {wait:?}"
    );
}

/// How long a read waits in the rollback of an import and export policy change
/// whose sessions all stop answering when the RIB rejects the export step.
async fn policy_rollback_read_wait(operator_reads: OperatorReadAdmission) -> Duration {
    let pace = SessionPace::default();
    let silent = Arc::clone(&pace.silent);
    let (rejected_tx, rejected) = oneshot::channel();
    let (rib_tx, mut rib_rx) = mpsc::channel::<RibUpdate>(64);
    tokio::spawn(async move {
        let mut rejected_tx = Some(rejected_tx);
        while let Some(update) = recv_after_clean_restore(&mut rib_rx).await {
            match update {
                RibUpdate::PrepareExportPolicyDestination { reply, .. } => {
                    let _ = reply.send(Ok(rustbgpd_rib::update::DestinationPreparation::Staged));
                }
                RibUpdate::ReplacePeerExportPolicies { reply, .. } => {
                    silent.store(true, Ordering::SeqCst);
                    if let Some(rejected_tx) = rejected_tx.take() {
                        let _ = rejected_tx.send(());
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
    let WalkManager { mut manager, reads } = WalkManager::new(None, rib_tx);
    let mut targets = Vec::new();
    for address in walk_addrs() {
        let handle = spawn_controlled_session(address, &pace);
        insert_test_managed_peer(&mut manager, address, handle, false);
        targets.push(ResolvedPeerPolicy {
            address,
            interface: None,
            vrf: None,
            import_policy: Some(deny_policy_chain()),
            export_policy: Some(deny_policy_chain()),
        });
    }
    let actor = tokio::spawn(async move {
        let _ = manager
            .apply_resolved_policy_snapshot_with_prestage_reads(targets, true, operator_reads)
            .await;
        manager.finish_operator_seam();
        Box::pin(manager.run()).await;
    });
    rejected.await.unwrap();
    // The first silent neighbor also spends the rollback's one retry window
    // and takes 3.1 s; every later one takes 1.1 s.
    reads.time_read(Duration::from_millis(3200), actor).await
}

#[tokio::test(start_paused = true)]
async fn import_export_rollback_serves_reads_as_its_caller_admits() {
    let wait = policy_rollback_read_wait(OperatorReadAdmission::Served).await;
    assert!(wait <= Duration::from_millis(1300), "served: got {wait:?}");

    let fenced = OperatorReadAdmission::Fenced {
        reason: "test: the caller fenced the rollback",
    };
    let wait = policy_rollback_read_wait(fenced).await;
    assert!(wait >= Duration::from_secs(20), "fenced: got {wait:?}");
}

#[tokio::test(start_paused = true)]
async fn reload_hot_updates_serve_reads_between_neighbors() {
    let prior = load(&group_toml(WALK_PEERS, ""));
    let candidate = load(&group_toml(WALK_PEERS, "max_prefixes = 5000\n"));
    let mut walk = WalkManager::new(Some(prior.clone()), spawn_ok_rib());
    let pace = SessionPace::default();
    pace.slow_down();
    for addr in walk_addrs() {
        walk.insert_member(addr, spawn_controlled_session(addr, &pace));
    }
    let actor = spawn_reload(walk.manager, prior, candidate);
    let wait = walk.reads.time_read(EARLY, actor).await;
    assert!(wait <= Duration::from_millis(600), "got {wait:?}");
}

/// A neighbor the candidate adds, whose session fails to start: the reload
/// fails without ambiguity after all its hot updates.
const FAILING_ADDITION: &str = "[[neighbors]]\naddress = \"10.42.0.200\"\nremote_asn = 65099\n";

/// How long a read waits in the undo of a reload's hot updates. `last_restore`
/// answers the last neighbor's restore, the first in reverse order.
async fn reload_hot_undo_read_wait(last_restore: Option<bool>) -> Duration {
    let prior = load(&group_toml(WALK_PEERS, ""));
    let candidate = load(&format!(
        "{}{FAILING_ADDITION}",
        group_toml(WALK_PEERS, "max_prefixes = 5000\n")
    ));
    let mut walk = WalkManager::new(Some(prior.clone()), spawn_ok_rib());
    let pace = SessionPace::default();
    for addr in (1..WALK_PEERS).map(walk_addr) {
        walk.insert_member(addr, spawn_controlled_session(addr, &pace));
    }
    let (last, undo_next) =
        spawn_knob_session(&pace, [Some(false), last_restore].map(|a| a.map(Ok)));
    walk.insert_member(walk_addr(WALK_PEERS), last);
    walk.manager.fail_next_peer_start = true;
    let actor = spawn_reload(walk.manager, prior, candidate);
    undo_next.await.unwrap();
    walk.reads.time_read(EARLY, actor).await
}

#[tokio::test(start_paused = true)]
async fn reload_hot_undo_serves_reads_until_a_restore_fails() {
    let wait = reload_hot_undo_read_wait(Some(false)).await;
    assert!(wait <= Duration::from_millis(600), "served: got {wait:?}");

    let wait = reload_hot_undo_read_wait(None).await;
    assert!(
        wait >= Duration::from_secs(7),
        "failed restore: got {wait:?}"
    );
}

#[tokio::test(start_paused = true)]
async fn reload_undo_ends_at_a_failed_replacement_undo() {
    let replaced = |hold_time: u16| {
        format!(
            "[[neighbors]]\naddress = \"10.42.0.100\"\nremote_asn = 65002\n\
             hold_time = {hold_time}\nadmin_down = true\n"
        )
    };
    let prior = load(&format!("{}{}", group_toml(WALK_PEERS, ""), replaced(90)));
    let candidate = load(&format!(
        "{}{}{FAILING_ADDITION}",
        group_toml(WALK_PEERS, "max_prefixes = 5000\n"),
        replaced(45)
    ));
    let mut walk = WalkManager::new(Some(prior.clone()), spawn_ok_rib());
    let pace = SessionPace::default();
    for addr in walk_addrs() {
        walk.insert_member(addr, spawn_controlled_session(addr, &pace));
    }
    // Its replacement succeeds and its restore fails, so the hot updates are
    // not undone and no slow session holds a read. It is down, so the injected
    // start failure is left for the added neighbor.
    let replaced = walk_addr(100);
    let (stopped_tx, stopped) = oneshot::channel();
    let undo_pace = pace.clone();
    let handle = spawn_replaceable_session(move || {
        undo_pace.slow_down();
        let _ = stopped_tx.send(());
    });
    insert_test_managed_peer(&mut walk.manager, replaced, handle, false);
    walk.manager
        .inject_reconfigure_failures
        .insert(key(replaced), 1);
    walk.manager.fail_next_peer_start = true;
    let actor = spawn_reload(walk.manager, prior, candidate);
    stopped.await.unwrap();
    let wait = walk.reads.time_read(EARLY, actor).await;
    // The actor has exited, so a restore of any session would be counted.
    assert_eq!(
        pace.hot_updates.load(Ordering::SeqCst),
        WALK_PEERS,
        "one forward update per session and no restore after the failure"
    );
    assert!(wait <= Duration::from_millis(600), "got {wait:?}");
}

const TEST_IPV6_NEXTHOP: &str = "2001:db8::1";

type ExportChainReply = oneshot::Sender<Option<rustbgpd_rib::update::InstalledExportChain>>;

fn group_toml_with_ipv6(members: usize, group_ipv6: bool, neighbor_extra: &str) -> String {
    use std::fmt::Write as _;
    let mut toml = String::from(
        "[global]\nasn = 65001\nrouter_id = \"10.0.0.1\"\nlisten_port = 179\n\
         [global.telemetry]\nprometheus_addr = \"0.0.0.0:9179\"\nlog_format = \"json\"\n\
         [peer_groups.edge]\nhold_time = 90\n",
    );
    if group_ipv6 {
        let _ = writeln!(toml, "local_ipv6_nexthop = \"{TEST_IPV6_NEXTHOP}\"");
    }
    for index in 1..=members {
        let _ = writeln!(
            toml,
            "[[neighbors]]\naddress = \"{}\"\nremote_asn = 65002\npeer_group = \"edge\"\n{neighbor_extra}",
            walk_addr(index)
        );
    }
    toml
}

/// Stub RIB that answers dampening updates and hands the first IPv6 unlock
/// pacing query's reply channel to the test so the wait stays paused until
/// released.
fn spawn_ipv6_pacing_rib() -> (mpsc::Sender<RibUpdate>, oneshot::Receiver<ExportChainReply>) {
    let (rib_tx, mut rib_rx) = mpsc::channel::<RibUpdate>(64);
    let (entered_tx, entered_rx) = oneshot::channel();
    tokio::spawn(async move {
        let mut entered_tx = Some(entered_tx);
        while let Some(update) = rib_rx.recv().await {
            match update {
                RibUpdate::PublishDampeningOwners { reply, .. } => {
                    let _ = reply.send(Ok(()));
                }
                RibUpdate::QueryInstalledExportChain { reply, .. } => {
                    if let Some(tx) = entered_tx.take() {
                        let _ = tx.send(reply);
                    } else {
                        let _ = reply.send(None);
                    }
                }
                _ => {}
            }
        }
    });
    (rib_tx, entered_rx)
}

fn spawn_group_ipv6_edit(
    mut manager: PeerManager,
    local_ipv6_nexthop: Option<String>,
) -> (tokio::task::JoinHandle<()>, oneshot::Receiver<()>) {
    let mut members: Vec<PeerKey> = manager.peers.keys().cloned().collect();
    members.sort();
    let (done_tx, done_rx) = oneshot::channel();
    let actor = tokio::spawn(async move {
        let event = rustbgpd_api::peer_types::ConfigEvent::SetPeerGroup {
            name: "edge".to_string(),
            definition: rustbgpd_api::peer_types::PeerGroupDefinition {
                hold_time: Some(90),
                min_hold_time: None,
                send_hold_time: None,
                max_prefixes: None,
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
                local_address: None,
                local_asn: None,
                local_asn_mode: None,
                session_options: rustbgpd_transport::SessionOptions::default(),
                local_ipv6_nexthop,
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
            },
            ack: None,
        };
        let _ = manager.apply_peer_group_change_owned(event, members).await;
        let _ = done_tx.send(());
        Box::pin(manager.run()).await;
    });
    (actor, done_rx)
}

async fn assert_ipv6_unlock_pacing_read(
    reads: ReadLane,
    readiness: mpsc::Sender<PeerManagerReadinessQuery>,
    pacing_entered: oneshot::Receiver<ExportChainReply>,
    mut done_rx: oneshot::Receiver<()>,
    actor: tokio::task::JoinHandle<()>,
    expect_served: bool,
    label: &str,
) {
    let pacing_reply = tokio::time::timeout(Duration::from_secs(5), pacing_entered)
        .await
        .unwrap_or_else(|_| panic!("{label}: operation did not reach pace_ipv6_unlock"))
        .unwrap();

    // Readiness health checks must stay served even when operator reads are fenced.
    let (ping_tx, ping_rx) = oneshot::channel();
    readiness
        .send(PeerManagerReadinessQuery::Ping { reply: ping_tx })
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_millis(200), ping_rx)
        .await
        .unwrap_or_else(|_| panic!("{label}: readiness ping blocked during pace_ipv6_unlock"))
        .unwrap();

    let (read_tx, mut read_rx) = oneshot::channel();
    reads
        .operator
        .send(
            PeerManagerOperatorQuery::HasPeerAddress {
                address: walk_addr(1),
                reply: read_tx,
            }
            .into(),
        )
        .await
        .unwrap();
    let mid_pacing = tokio::time::timeout(Duration::from_millis(200), &mut read_rx).await;
    if expect_served {
        assert!(
            mid_pacing.is_ok_and(|res| res.unwrap()),
            "{label}: operator read must be answered during pace_ipv6_unlock"
        );
    } else {
        assert!(
            mid_pacing.is_err(),
            "{label}: fenced pace_ipv6_unlock must block operator reads until the undo finishes"
        );
        assert!(
            done_rx.try_recv().is_err(),
            "{label}: undo must still be waiting inside pace_ipv6_unlock"
        );
    }

    let _ = pacing_reply.send(None);
    tokio::time::timeout(Duration::from_secs(5), done_rx)
        .await
        .unwrap_or_else(|_| panic!("{label}: operation did not finish after pacing release"))
        .unwrap();
    if !expect_served {
        assert!(
            tokio::time::timeout(Duration::from_secs(5), read_rx)
                .await
                .unwrap_or_else(|_| panic!("{label}: operator read not answered after undo"))
                .unwrap(),
            "{label}: first neighbor stays managed after undo"
        );
    }

    drop((reads, readiness));
    actor.await.unwrap();
}

async fn run_peer_group_ipv6_undo_pacing(
    members: usize,
    trigger_answer: Option<Result<bool, rustbgpd_transport::PeerCommandError>>,
    first_restore_fails: bool,
    expect_served: bool,
    label: &str,
) {
    let (rib_tx, pacing_entered) = spawn_ipv6_pacing_rib();
    let mut walk = WalkManager::new(Some(load(&group_toml_with_ipv6(members, true, ""))), rib_tx);
    let (readiness_tx, readiness_rx) = mpsc::channel(4);
    walk.manager = walk.manager.with_readiness_queries(readiness_rx);
    let pace = SessionPace::default();
    let ipv6: std::net::Ipv6Addr = TEST_IPV6_NEXTHOP.parse().unwrap();
    for index in 1..members {
        let addr = walk_addr(index);
        walk.insert_member(addr, spawn_controlled_session(addr, &pace));
        walk.manager
            .peers
            .get_mut(&key(addr))
            .unwrap()
            .transport_config
            .local_ipv6_nexthop = Some(ipv6);
    }
    let (trigger, _undo_next) = spawn_knob_session(&pace, [trigger_answer]);
    let trigger_addr = walk_addr(members);
    walk.insert_member(trigger_addr, trigger);
    walk.manager
        .peers
        .get_mut(&key(trigger_addr))
        .unwrap()
        .transport_config
        .local_ipv6_nexthop = Some(ipv6);
    if first_restore_fails {
        // The undo runs in reverse order: member `members - 1` restores first.
        walk.manager
            .inject_hot_update_failures
            .insert(key(walk_addr(members - 1)), 1);
    }
    let (actor, done_rx) = spawn_group_ipv6_edit(walk.manager, None);
    assert_ipv6_unlock_pacing_read(
        walk.reads,
        readiness_tx,
        pacing_entered,
        done_rx,
        actor,
        expect_served,
        label,
    )
    .await;
}

#[tokio::test(start_paused = true)]
async fn ipv6_unlock_pacing_fences_reads_on_ambiguous_or_failed_peer_group_undo() {
    use rustbgpd_transport::PeerCommandError::PendingRibAdmission;

    // Ambiguous trigger (lost reply) fences the undo's IPv6 unlock pacing wait
    // while keeping readiness health checks answered.
    run_peer_group_ipv6_undo_pacing(3, None, false, false, "ambiguous peer-group undo").await;

    // A clean refusal keeps operator reads served during IPv6 unlock pacing.
    run_peer_group_ipv6_undo_pacing(
        3,
        Some(Err(PendingRibAdmission)),
        false,
        true,
        "clean-refusal peer-group undo",
    )
    .await;

    // After a clean refusal, a failed earlier restore fences later IPv6 unlock
    // pacing waits while keeping readiness health checks answered.
    run_peer_group_ipv6_undo_pacing(
        4,
        Some(Err(PendingRibAdmission)),
        true,
        false,
        "failed-restore peer-group undo",
    )
    .await;
}

#[tokio::test(start_paused = true)]
async fn ipv6_unlock_pacing_serves_reads_on_forward_peer_group_edit() {
    let (rib_tx, pacing_entered) = spawn_ipv6_pacing_rib();
    let mut walk = WalkManager::new(Some(load(&group_toml_with_ipv6(2, false, ""))), rib_tx);
    let (readiness_tx, readiness_rx) = mpsc::channel(4);
    walk.manager = walk.manager.with_readiness_queries(readiness_rx);
    let pace = SessionPace::default();
    for index in 1..=2 {
        let addr = walk_addr(index);
        walk.insert_member(addr, spawn_controlled_session(addr, &pace));
    }
    let (actor, done_rx) = spawn_group_ipv6_edit(walk.manager, Some(TEST_IPV6_NEXTHOP.to_string()));
    assert_ipv6_unlock_pacing_read(
        walk.reads,
        readiness_tx,
        pacing_entered,
        done_rx,
        actor,
        true,
        "forward peer-group edit",
    )
    .await;
}

fn spawn_reload_with_done(
    mut manager: PeerManager,
    prior: Config,
    candidate: Config,
) -> (tokio::task::JoinHandle<()>, oneshot::Receiver<()>) {
    let (done_tx, done_rx) = oneshot::channel();
    let actor = tokio::spawn(async move {
        let actions = crate::config::plan_reload_peer_actions(&prior, &candidate).unwrap();
        let _ = manager
            .apply_reload_generation(
                candidate,
                actions,
                crate::config::PreparedDatasetGeneration::default(),
            )
            .await;
        let _ = done_tx.send(());
        Box::pin(manager.run()).await;
    });
    (actor, done_rx)
}

#[tokio::test(start_paused = true)]
async fn ipv6_unlock_pacing_respects_reload_forward_and_undo_read_admission() {
    // 1. Forward reload adding local_ipv6_nexthop serves reads during pacing.
    {
        let prior = load(&group_toml_with_ipv6(2, false, ""));
        let candidate = load(&group_toml_with_ipv6(2, true, ""));
        let (rib_tx, pacing_entered) = spawn_ipv6_pacing_rib();
        let mut walk = WalkManager::new(Some(prior.clone()), rib_tx);
        let (readiness_tx, readiness_rx) = mpsc::channel(4);
        walk.manager = walk.manager.with_readiness_queries(readiness_rx);
        let pace = SessionPace::default();
        for index in 1..=2 {
            let addr = walk_addr(index);
            walk.insert_member(addr, spawn_controlled_session(addr, &pace));
        }
        let (actor, done_rx) = spawn_reload_with_done(walk.manager, prior, candidate);
        assert_ipv6_unlock_pacing_read(
            walk.reads,
            readiness_tx,
            pacing_entered,
            done_rx,
            actor,
            true,
            "forward reload",
        )
        .await;
    }

    // 2. Clean reload undo restoring local_ipv6_nexthop serves reads; after a
    //    failed earlier unwind step it fences reads while keeping readiness served.
    for (earlier_fails, expect_served, label) in [
        (false, true, "clean reload undo"),
        (true, false, "failed-earlier-step reload undo"),
    ] {
        let replaced = |hold_time: u16| {
            format!(
                "[[neighbors]]\naddress = \"10.42.0.100\"\nremote_asn = 65002\n\
                 hold_time = {hold_time}\nadmin_down = true\n"
            )
        };
        let prior = load(&format!(
            "{}{}",
            group_toml_with_ipv6(3, true, ""),
            replaced(90)
        ));
        let candidate = load(&format!(
            "{}{}{FAILING_ADDITION}",
            group_toml_with_ipv6(3, false, ""),
            replaced(45)
        ));
        let (rib_tx, pacing_entered) = spawn_ipv6_pacing_rib();
        let mut walk = WalkManager::new(Some(prior.clone()), rib_tx);
        let (readiness_tx, readiness_rx) = mpsc::channel(4);
        walk.manager = walk.manager.with_readiness_queries(readiness_rx);
        let pace = SessionPace::default();
        let ipv6: std::net::Ipv6Addr = TEST_IPV6_NEXTHOP.parse().unwrap();
        for index in 1..=3 {
            let addr = walk_addr(index);
            walk.insert_member(addr, spawn_controlled_session(addr, &pace));
            walk.manager
                .peers
                .get_mut(&key(addr))
                .unwrap()
                .transport_config
                .local_ipv6_nexthop = Some(ipv6);
        }
        let replaced_addr = walk_addr(100);
        insert_test_managed_peer(
            &mut walk.manager,
            replaced_addr,
            spawn_replaceable_session(|| {}),
            false,
        );
        if earlier_fails {
            // The undo runs in reverse order: member 3 restores first, and
            // member 1 waits for member 2's unlock.
            walk.manager
                .inject_hot_update_failures
                .insert(key(walk_addr(3)), 1);
        }
        walk.manager.fail_next_peer_start = true;
        let (actor, done_rx) = spawn_reload_with_done(walk.manager, prior, candidate);
        assert_ipv6_unlock_pacing_read(
            walk.reads,
            readiness_tx,
            pacing_entered,
            done_rx,
            actor,
            expect_served,
            label,
        )
        .await;
    }
}

fn conditional_reload_toml(hold_time: u16, with_conditional: bool, extra: &str) -> String {
    use std::fmt::Write as _;

    let mut toml = String::from(
        "[global]\nasn = 65001\nrouter_id = \"10.0.0.1\"\nlisten_port = 179\n\
         [global.telemetry]\nprometheus_addr = \"0.0.0.0:9179\"\nlog_format = \"json\"\n",
    );
    if with_conditional {
        toml.push_str(
            "[policy.definitions.backup-routes]\ndefault_action = \"deny\"\n\
             [policy.conditional_advertisements.backup]\n\
             advertise_policy = \"backup-routes\"\n\
             advertise_if = \"absent\"\n\
             condition_prefixes = [\"0.0.0.0/0\"]\n",
        );
    }
    for index in 1..=5 {
        let _ = writeln!(
            toml,
            "[[neighbors]]\naddress = \"{}\"\nremote_asn = 65002\n\
             hold_time = {hold_time}\nadmin_down = true",
            walk_addr(index)
        );
        if with_conditional && index == 1 {
            toml.push_str("conditional_advertisements = [\"backup\"]\n");
        }
    }
    toml.push_str(extra);
    toml
}

/// By the time the final gate restore answers (or loses the reply),
/// replacement undo must already have put back the prior hold time.
async fn reload_replacement_undo_hold_time(conditional_restore_succeeds: bool) -> Option<u16> {
    let prior = load(&conditional_reload_toml(90, false, ""));
    let candidate = load(&conditional_reload_toml(45, true, FAILING_ADDITION));

    let (real_rib_tx, real_rib_rx) = mpsc::channel(32);
    let real_rib = tokio::spawn(
        rustbgpd_rib::RibManager::new(
            real_rib_rx,
            mpsc::channel(1).1,
            None,
            None,
            BgpMetrics::new(),
        )
        .run(),
    );

    let (rib_tx, mut rib_rx) = mpsc::channel::<RibUpdate>(32);
    let mut walk = WalkManager::new(Some(prior.clone()), rib_tx);
    for index in 1..=5 {
        let addr = walk_addr(index);
        insert_test_managed_peer(
            &mut walk.manager,
            addr,
            spawn_replaceable_session(|| {}),
            false,
        );
        walk.manager.peers.get_mut(&key(addr)).unwrap().enabled = false;
    }
    walk.manager.fail_next_peer_start = true;

    let (read_reply, read_response) = oneshot::channel();
    let operator_tx = walk.reads.operator.clone();
    let relay = tokio::spawn(async move {
        let mut read_reply = Some(read_reply);
        while let Some(update) = rib_rx.recv().await {
            match update {
                RibUpdate::SetExportReloadHolds { .. }
                | RibUpdate::InstallConditionalAdvertisements { .. } => {
                    let _ = real_rib_tx.send(update).await;
                }
                RibUpdate::RestoreConditionalAdvertisements { capture, reply } => {
                    if conditional_restore_succeeds {
                        let (inner_tx, inner_rx) = oneshot::channel();
                        let _ = real_rib_tx
                            .send(RibUpdate::RestoreConditionalAdvertisements {
                                capture,
                                reply: inner_tx,
                            })
                            .await;
                        let _ = inner_rx.await;
                    }
                    if let Some(reply_tx) = read_reply.take() {
                        let read = PeerManagerOperatorQuery::GetPeerState {
                            peer: key(walk_addr(1)),
                            reply: reply_tx,
                        };
                        assert!(operator_tx.try_send(read.into()).is_ok());
                    }
                    if conditional_restore_succeeds {
                        let _ = reply.send(());
                    } else {
                        drop(reply);
                    }
                }
                RibUpdate::PublishDampeningOwners { reply, .. } => {
                    let _ = reply.send(Ok(()));
                }
                _ => {}
            }
        }
    });

    let actor = spawn_reload(walk.manager, prior, candidate);
    let hold_time = tokio::time::timeout(Duration::from_secs(5), read_response)
        .await
        .expect("operator read answered")
        .unwrap()
        .expect("first neighbor stays managed")
        .hold_time;
    drop(walk.reads);
    actor.await.unwrap();
    relay.abort();
    real_rib.abort();
    hold_time
}

#[tokio::test(start_paused = true)]
async fn reload_replacement_undo_precedes_conditional_restore() {
    for acknowledged in [true, false] {
        assert_eq!(
            reload_replacement_undo_hold_time(acknowledged).await,
            Some(90)
        );
    }
}

#[tokio::test(start_paused = true)]
async fn rollback_drain_excludes_operator_read_time_from_rib_budget() {
    let addr = walk_addr(1);
    let mut walk = WalkManager::new(None, spawn_ok_rib());
    let read_delay = Duration::from_millis(80);
    let (peer_tx, mut peer_rx) = mpsc::channel::<PeerCommand>(8);
    let session = tokio::spawn(async move {
        while let Some(command) = peer_rx.recv().await {
            if matches!(command, PeerCommand::Shutdown) {
                break;
            }
            if matches!(command, PeerCommand::QueryState { .. }) {
                tokio::time::sleep(read_delay).await;
            }
            super::wait_sites::answer_session(command, addr, true, false);
        }
        Ok(())
    });
    insert_test_managed_peer(
        &mut walk.manager,
        addr,
        PeerHandle::from_parts(peer_tx, session),
        false,
    );

    let (reply, response) = oneshot::channel();
    walk.reads
        .operator
        .send(
            PeerManagerOperatorQuery::GetPeerState {
                peer: key(addr),
                reply,
            }
            .into(),
        )
        .await
        .unwrap();

    let advance = walk.manager.rollback_read_drain_budget_advance(addr).await;
    assert!(response.await.unwrap().is_some());
    assert!(
        advance >= read_delay,
        "operator read time during rollback must be excluded from the rollback RIB budget (advanced {advance:?})"
    );
}
