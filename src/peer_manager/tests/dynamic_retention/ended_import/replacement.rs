use super::*;
use rustbgpd_transport::{SessionIdentity, TransportError, handle::SessionTaskExitNotice};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Loss {
    NoReplacement,
    BeforeOld,
    DuringRemainder,
    DuringCohort,
    DynamicDuringCohort,
}

/// Keep IDs reserved for the scripted actors, like the production registrar:
/// the replacement is a real transport actor and must get a fresh ID.
fn install(mgr: &mut PeerManager, addr: IpAddr, handle: PeerHandle) -> u64 {
    let id = mgr.allocate_session_id();
    insert_test_managed_peer(mgr, addr, handle, false);
    assert_eq!(mgr.peers[&key(addr)].session_id(), id);
    id
}

fn idle_primary(
    mgr: &mut PeerManager,
    addr: IpAddr,
    mut refuse_export: bool,
    dynamic: bool,
) -> (oneshot::Sender<()>, oneshot::Receiver<()>, u64) {
    let (go, end) = oneshot::channel();
    let (reported, notice) = oneshot::channel();
    let (init, supervision) = oneshot::channel::<SessionTaskExitNotice>();
    let (tx, mut rx) = mpsc::channel(8);
    let task = tokio::spawn(async move {
        let supervisor = supervision.await.unwrap();
        tokio::pin!(end);
        loop {
            tokio::select! {
                Ok(()) = &mut end => break,
                Some(cmd) = rx.recv() => match cmd {
                    PeerCommand::QueryState { reply } => { let _ = reply.send(policy_test_peer_state(addr, SessionState::Idle)); }
                    PeerCommand::UpdateExportPolicy { reply, .. } if std::mem::take(&mut refuse_export) => {
                        let _ = reply.send(Err(PeerCommandError::CommandFailed("prior export refused".into())));
                    }
                    PeerCommand::UpdateImportPolicy { reply, .. } | PeerCommand::UpdateExportPolicy { reply, .. } => { let _ = reply.send(Ok(())); }
                    _ => {}
                },
                else => return Ok(()),
            }
        }
        drop(rx);
        let result = supervisor.finish(Err(TransportError::WriterClosed));
        reported.send(()).unwrap();
        result
    });
    let handle = PeerHandle::from_parts(tx, task);
    let id = if dynamic {
        let id = mgr.allocate_session_id();
        insert_test_dynamic_managed_peer(mgr, addr, id, handle, true, addr, 32, "ix-members");
        id
    } else {
        install(mgr, addr, handle)
    };
    init.send(SessionTaskExitNotice::new(
        Some(mgr.session_notify_tx.clone()),
        SessionIdentity::primary(id),
        addr,
    ))
    .unwrap();
    (go, notice, id)
}

async fn release(
    gate: oneshot::Sender<()>,
    exit: &mut Option<(oneshot::Sender<()>, oneshot::Receiver<()>)>,
    now: bool,
) {
    if now {
        let (end, ended) = exit.take().unwrap();
        end.send(()).unwrap();
        ended.await.unwrap();
    }
    gate.send(()).unwrap();
}

/// Observe real restore receipts, not just the choice of the optimized
/// forward path. An authoritative handoff still commits the cohort before
/// the remainder and rolls it back in a separate, later partition.
fn observe_partitions(
    mgr: &mut PeerManager,
    rib: mpsc::Sender<RibUpdate>,
) -> (mpsc::Receiver<Vec<PeerId>>, tokio::task::JoinHandle<()>) {
    let (relay, mut stream) = mpsc::channel(32);
    mgr.rib_tx = relay;
    let (completed, partitions) = mpsc::channel(2);
    let router = tokio::spawn(async move {
        while let Some(update) = stream.recv().await {
            if let RibUpdate::RestorePeerExportPoliciesAuthoritatively {
                replacements,
                reply,
            } = update
            {
                let (done, result) = oneshot::channel();
                rib.send(RibUpdate::RestorePeerExportPoliciesAuthoritatively {
                    replacements,
                    reply: done,
                })
                .await
                .unwrap();
                let result = result.await.unwrap();
                completed
                    .send(
                        result
                            .as_ref()
                            .unwrap()
                            .iter()
                            .map(rustbgpd_rib::PeerExportPolicyRestoreReceipt::peer)
                            .collect(),
                    )
                    .await
                    .unwrap();
                reply.send(result).unwrap();
            } else {
                rib.send(update).await.unwrap();
            }
        }
    });
    (partitions, router)
}

async fn register(
    mgr: &PeerManager,
    addr: IpAddr,
    session_id: u64,
    rib: &mpsc::Sender<RibUpdate>,
) -> mpsc::Receiver<OutboundRouteUpdate> {
    let (tx, rx) = mpsc::channel(8);
    send_all(
        rib,
        session(
            mgr.rib_peer_of(&key(addr)),
            session_id,
            MEMBER_ASN,
            false,
            false,
            false,
            tx,
        ),
    )
    .await;
    rx
}

async fn check_loss(loss: Loss, owed_export: bool) {
    let (mut mgr, rib, rib_task) = manager_with_rib();
    let dynamic = loss == Loss::DynamicDuringCohort;
    let addresses = [1, 2, 3, 9, 10].map(|last| IpAddr::V4(Ipv4Addr::new(127, 0, 0, last)));
    let [cohort, other, remainder, source, refusing] = addresses;
    let (gated, cohort_restore) = gate_peer(cohort, ImportPolicyInstall::Restore);
    let cohort_id = install(&mut mgr, cohort, gated);
    let other_id = install(
        &mut mgr,
        other,
        acking_policy_handle(other, SessionState::Established),
    );
    let (gated, remainder_restore) = gate_peer(remainder, ImportPolicyInstall::Restore);
    let remainder_id = install(&mut mgr, remainder, gated);
    let (end, ended, original) = idle_primary(&mut mgr, source, owed_export, dynamic);
    let (gated, forward) = gate_peer(refusing, ImportPolicyInstall::Change);
    install(&mut mgr, refusing, gated);
    arm_prior_export(&mut mgr, source, owed_export).await;
    let _outbound = [
        register(&mgr, cohort, cohort_id, &rib).await,
        register(&mgr, other, other_id, &rib).await,
        register(&mgr, remainder, remainder_id, &rib).await,
    ];
    let (mut partitions, router) = observe_partitions(&mut mgr, rib);
    let targets = addresses
        .map(|address| ResolvedPeerPolicy {
            address,
            interface: None,
            vrf: None,
            import_policy: (address != other).then(deny_policy_chain),
            export_policy: if address == remainder {
                Some(distinct_deny_policy_chain(2))
            } else {
                [cohort, other].contains(&address).then(deny_policy_chain)
            },
        })
        .into();
    let driver = async {
        let refuse = forward.await.unwrap();
        let mut exit = Some((end, ended));
        release(refuse, &mut exit, loss == Loss::BeforeOld).await;
        release(
            remainder_restore.await.unwrap(),
            &mut exit,
            loss == Loss::DuringRemainder,
        )
        .await;
        release(
            cohort_restore.await.unwrap(),
            &mut exit,
            matches!(loss, Loss::DuringCohort | Loss::DynamicDuringCohort),
        )
        .await;
    };
    let (failure, ()) = tokio::join!(
        mgr.apply_resolved_policy_snapshot_classified(targets, true),
        driver
    );
    let failure = failure.unwrap_err();
    // An exit before OLD leaves nothing that ran it: this source never
    // registered, so no teardown receipt can stand in for the
    // acknowledgement. After OLD the walk holds the exit, and the source it
    // restored settles as if it were still there.
    let unproven = loss == Loss::BeforeOld;
    assert_eq!(
        failure.kind,
        if unproven {
            PolicySnapshotFailureKind::CompensationAmbiguous
        } else {
            PolicySnapshotFailureKind::FullyCompensated
        },
        "{loss:?}: {}",
        failure.message()
    );
    if unproven {
        assert_eq!(
            failure.code.as_str(),
            "policy_rollback_pending_debt",
            "{loss:?}: {}",
            failure.message()
        );
    }
    let peer = &mgr.peers[&key(source)];
    assert_eq!(peer.session_id(), original, "{loss:?}: replaced mid-walk");
    assert_eq!((&peer.import_policy, &peer.export_policy), (&None, &None));
    assert_eq!(
        (peer.pending_refresh, peer.pending_export_apply),
        (unproven, owed_export && loss == Loss::NoReplacement),
        "{loss:?}: an import-only loss must not arm export"
    );
    if dynamic {
        assert_clean_readmission(&mut mgr, original).await;
    } else if loss != Loss::NoReplacement {
        while let Ok(notice) = mgr.session_notify_rx.try_recv() {
            mgr.handle_session_notification(notice).await;
        }
        let peer = &mgr.peers[&key(source)];
        assert_ne!(peer.session_id(), original, "{loss:?}: replaced after it");
        assert_eq!((&peer.import_policy, &peer.export_policy), (&None, &None));
    }
    assert_partitions(&mgr, &mut partitions, cohort, other, remainder);
    router.abort();
    rib_task.abort();
}

fn assert_partitions(
    mgr: &PeerManager,
    partitions: &mut mpsc::Receiver<Vec<PeerId>>,
    cohort: IpAddr,
    other: IpAddr,
    remainder: IpAddr,
) {
    let first = partitions.try_recv().unwrap();
    let mut second = partitions.try_recv().unwrap();
    let mut cohort_ids = [mgr.rib_peer_of(&key(cohort)), mgr.rib_peer_of(&key(other))];
    assert!(first.contains(&mgr.rib_peer_of(&key(remainder))));
    assert!(first.iter().all(|id| !cohort_ids.contains(id)));
    second.sort_unstable();
    cohort_ids.sort_unstable();
    assert_eq!(
        second, cohort_ids,
        "the cohort really settled after the remainder"
    );
}

#[tokio::test]
async fn import_only_exit_before_restore_during_restore_or_during_second_partition() {
    for (loss, owed_export) in [
        (Loss::BeforeOld, false),
        (Loss::DuringRemainder, false),
        (Loss::DuringCohort, false),
        (Loss::BeforeOld, true),
        (Loss::DuringRemainder, true),
        (Loss::DuringCohort, true),
        (Loss::NoReplacement, true),
        (Loss::DynamicDuringCohort, true),
    ] {
        tokio::time::timeout(Duration::from_secs(10), check_loss(loss, owed_export))
            .await
            .unwrap_or_else(|_| panic!("{loss:?}: rollback did not finish"));
    }
}

#[tokio::test]
async fn held_dynamic_exit_after_old_does_not_transfer_retired_export_retry() {
    let (mut mgr, _rib, rib_task) = manager_with_rib();
    let (end, ended, original) = idle_primary(&mut mgr, MEMBER, true, true);
    arm_prior_export(&mut mgr, MEMBER, true).await;
    let sibling = "127.0.0.1".parse().unwrap();
    let refusing = "192.0.2.3".parse().unwrap();
    let (peer, after_old) = gate_peer(sibling, ImportPolicyInstall::Restore);
    install(&mut mgr, sibling, peer);
    let (peer, forward) = gate_peer(refusing, ImportPolicyInstall::Change);
    install(&mut mgr, refusing, peer);
    let targets = [sibling, MEMBER, refusing]
        .map(|address| ResolvedPeerPolicy {
            address,
            interface: None,
            vrf: None,
            import_policy: Some(deny_policy_chain()),
            export_policy: None,
        })
        .into();
    let driver = async {
        forward.await.unwrap().send(()).unwrap();
        let release = after_old.await.unwrap();
        end.send(()).unwrap();
        ended.await.unwrap();
        release.send(()).unwrap();
    };
    let (result, ()) = tokio::join!(
        mgr.apply_resolved_policy_snapshot_classified(targets, true),
        driver
    );
    let failure = result.unwrap_err();
    assert_eq!(
        failure.kind,
        PolicySnapshotFailureKind::FullyCompensated,
        "{}",
        failure.message()
    );
    assert_clean_readmission(&mut mgr, original).await;
    rib_task.abort();
}

async fn assert_clean_readmission(mgr: &mut PeerManager, original: u64) {
    wait_until_member_leaves(mgr).await;
    let _next = accept(mgr).await;
    let next = &mgr.peers[&key(MEMBER)];
    assert_ne!(next.session_id(), original);
    assert!(
        !next.pending_export_apply,
        "new admission inherited retired export intent"
    );
}
