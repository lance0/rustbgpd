use super::*;
use rustbgpd_transport::{SessionIdentity, TransportError, handle::SessionTaskExitNotice};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Loss {
    NoReplacement,
    BeforeOld,
    DuringRemainder,
    DuringCohort,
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
    let id = install(mgr, addr, PeerHandle::from_parts(tx, task));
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

fn observe_cohort(
    mgr: &mut PeerManager,
    rib: mpsc::Sender<RibUpdate>,
) -> (oneshot::Receiver<()>, tokio::task::JoinHandle<()>) {
    let (relay, mut stream) = mpsc::channel(32);
    mgr.rib_tx = relay;
    let (committed, cohort_committed) = oneshot::channel();
    let router = tokio::spawn(async move {
        let mut committed = Some(committed);
        while let Some(update) = stream.recv().await {
            if let RibUpdate::ReplacePeerExportPolicies {
                preparation,
                replacements,
                reply,
            } = update
            {
                let (done, result) = oneshot::channel();
                rib.send(RibUpdate::ReplacePeerExportPolicies {
                    preparation,
                    replacements,
                    reply: done,
                })
                .await
                .unwrap();
                let result = result.await.unwrap();
                assert_eq!(
                    result,
                    Ok(rustbgpd_rib::ExportPolicyCohortOutcome::Committed)
                );
                committed.take().unwrap().send(()).unwrap();
                reply.send(result).unwrap();
            } else {
                rib.send(update).await.unwrap();
            }
        }
    });
    (cohort_committed, router)
}

async fn check_loss(loss: Loss, owed_export: bool) {
    let (mut mgr, rib, rib_task) = manager_with_rib();
    let addresses = [1, 2, 3, 4, 5].map(|last| IpAddr::V4(Ipv4Addr::new(127, 0, 1, last)));
    let [cohort, other, remainder, source, refusing] = addresses;
    let (gated, cohort_restore) = gate_peer(cohort, ImportPolicyInstall::Restore);
    let cohort_id = install(&mut mgr, cohort, gated);
    let other_id = install(
        &mut mgr,
        other,
        acking_policy_handle(other, SessionState::Established),
    );
    let (gated, remainder_restore) = gate_peer(remainder, ImportPolicyInstall::Restore);
    install(&mut mgr, remainder, gated);
    let (end, ended, original) = idle_primary(&mut mgr, source, owed_export);
    let (gated, forward) = gate_peer(refusing, ImportPolicyInstall::Change);
    install(&mut mgr, refusing, gated);
    arm_prior_export(&mut mgr, source, owed_export).await;
    let mut receivers = Vec::new();
    for (address, session_id) in [(cohort, cohort_id), (other, other_id)] {
        let (tx, rx) = mpsc::channel(8);
        receivers.push(rx);
        send_all(
            &rib,
            session(
                mgr.rib_peer_of(&key(address)),
                session_id,
                MEMBER_ASN,
                false,
                false,
                false,
                tx,
            ),
        )
        .await;
    }
    let (cohort_committed, router) = observe_cohort(&mut mgr, rib);
    let targets = addresses
        .map(|address| ResolvedPeerPolicy {
            address,
            interface: None,
            import_policy: (address != other).then(deny_policy_chain),
            export_policy: [cohort, other].contains(&address).then(deny_policy_chain),
        })
        .into();
    let driver = async {
        let refuse = forward.await.unwrap();
        cohort_committed.await.unwrap();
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
            loss == Loss::DuringCohort,
        )
        .await;
    };
    let (failure, ()) = tokio::join!(
        mgr.apply_resolved_policy_snapshot_classified(targets, true),
        driver
    );
    let failure = failure.unwrap_err();
    let replaced = loss != Loss::NoReplacement;
    assert_eq!(
        failure.kind,
        if replaced {
            PolicySnapshotFailureKind::CompensationAmbiguous
        } else {
            PolicySnapshotFailureKind::FullyCompensated
        },
        "{loss:?}: {}",
        failure.message()
    );
    if replaced {
        assert_eq!(
            failure.code.as_str(),
            "policy_rollback_peer_gone",
            "{loss:?}: {}",
            failure.message()
        );
    }
    let peer = &mgr.peers[&key(source)];
    assert_eq!(peer.session_id() != original, replaced);
    assert_eq!(
        (peer.pending_refresh, peer.pending_export_apply),
        (replaced, owed_export),
        "{loss:?}: an import-only loss must not arm export"
    );
    router.abort();
    rib_task.abort();
}

#[tokio::test]
async fn import_only_replacement_before_restore_during_restore_or_during_second_partition() {
    for (loss, owed_export) in [
        (Loss::BeforeOld, false),
        (Loss::DuringRemainder, false),
        (Loss::DuringCohort, false),
        (Loss::BeforeOld, true),
        (Loss::DuringRemainder, true),
        (Loss::DuringCohort, true),
        (Loss::NoReplacement, true),
    ] {
        tokio::time::timeout(Duration::from_secs(10), check_loss(loss, owed_export))
            .await
            .unwrap_or_else(|_| panic!("{loss:?}: rollback did not finish"));
    }
}
