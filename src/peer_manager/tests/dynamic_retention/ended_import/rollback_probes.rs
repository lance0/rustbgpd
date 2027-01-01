use super::*;
use crate::peer_manager::{PEER_POLICY_UPDATE_TIMEOUT, RIB_BATCH_REPLY_TIMEOUT};

fn targets(addresses: &[IpAddr]) -> Vec<ResolvedPeerPolicy> {
    addresses
        .iter()
        .map(|&address| ResolvedPeerPolicy {
            address,
            interface: None,
            vrf: None,
            import_policy: Some(deny_policy_chain()),
            export_policy: None,
        })
        .collect()
}

/// Each answer is an actual result from the RIB following the held producer's
/// `PeerDown`. Delay only its delivery; never synthesize a successful receipt.
async fn delayed_reads(
    mut updates: mpsc::Receiver<RibUpdate>,
    rib: mpsc::Sender<RibUpdate>,
    session_delay: Duration,
) -> Vec<u64> {
    let mut reads = Vec::new();
    while let Some(update) = updates.recv().await {
        if let RibUpdate::ConfirmImportRollbackTeardown {
            peer,
            session_id,
            reply,
        } = update
        {
            let (ask, answer) = oneshot::channel();
            rib.send(RibUpdate::ConfirmImportRollbackTeardown {
                peer,
                session_id,
                reply: ask,
            })
            .await
            .unwrap();
            let result = answer.await.unwrap();
            assert_eq!(
                result,
                rustbgpd_rib::ImportRollbackTeardown::Confirmed { peer, session_id }
            );
            tokio::time::sleep(
                RIB_BATCH_REPLY_TIMEOUT
                    .checked_sub(session_delay / 2)
                    .unwrap(),
            )
            .await;
            reads.push(session_id);
            let _ = reply.send(result);
            if reads.len() == 2 {
                return reads;
            }
        } else {
            rib.send(update).await.unwrap();
        }
    }
    reads
}

#[tokio::test(start_paused = true)]
async fn held_teardown_reads_share_progress_but_not_session_only_latency() {
    let (_, rib, rib_task) = manager_with_rib();
    let (tx, rx) = mpsc::channel(64);
    let mut mgr = manager_on(tx.clone());
    let delay = PEER_POLICY_UPDATE_TIMEOUT / 2;
    let reads = tokio::spawn(delayed_reads(rx, rib, delay));
    let [older, sibling, newer, refusing] =
        [1, 2, 3, 4].map(|n| IpAddr::V4(Ipv4Addr::new(127, 0, 0, n)));
    let (end1, notice1, release1) = supervised_source(&mut mgr, tx.clone(), older, 51, false).await;
    let (end2, notice2, release2) = supervised_source(&mut mgr, tx, newer, 52, false).await;
    let (handle, restore) = gate_peer(sibling, ImportPolicyInstall::Restore);
    insert_test_managed_peer(&mut mgr, sibling, handle, false);
    let (handle, forward) = gate_peer(refusing, ImportPolicyInstall::Change);
    insert_test_managed_peer(&mut mgr, refusing, handle, false);
    let driver = async {
        let refuse = forward.await.unwrap();
        end1.send(()).unwrap();
        end2.send(()).unwrap();
        notice1.await.unwrap();
        notice2.await.unwrap();
        refuse.send(()).unwrap();
        let resume = restore.await.unwrap();
        // The newer held exit's receipt has already anchored the budget.
        // This OLD command must finish within its own (much shorter) bound.
        tokio::time::sleep(delay).await;
        resume.send(()).unwrap();
    };
    let (outcome, ()) = tokio::join!(
        mgr.apply_resolved_policy_snapshot_classified(
            targets(&[older, sibling, newer, refusing]),
            true
        ),
        driver
    );
    let failure = outcome.unwrap_err();
    assert_eq!(
        failure.kind,
        PolicySnapshotFailureKind::FullyCompensated,
        "{}",
        failure.message()
    );
    assert_eq!(reads.await.unwrap(), [52, 51]);
    for address in [older, newer] {
        assert!(mgr.peers[&key(address)].import_policy.is_none());
        assert!(!mgr.peers[&key(address)].pending_refresh);
    }
    release1.send(()).unwrap();
    release2.send(()).unwrap();
    rib_task.abort();
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum Endpoints {
    Both,
    MissingPreflight,
    MissingOld,
}

/// The forward install succeeds, then both clean-state probe attempts expire.
/// The original actor remains Idle and can acknowledge OLD and answer again.
async fn missed_middle(endpoints: Endpoints) {
    let (mut mgr, _, rib_task) = manager_with_rib();
    let (commands, mut rx) = mpsc::channel(8);
    let (record, observed) = oneshot::channel();
    let task = tokio::spawn(async move {
        let mut phase = None;
        let mut installs = Vec::new();
        let mut record = Some(record);
        while let Some(cmd) = rx.recv().await {
            match cmd {
                PeerCommand::UpdateImportPolicy { install, reply, .. } => {
                    phase = Some(install);
                    installs.push(install);
                    reply.send(Ok(())).unwrap();
                }
                PeerCommand::QueryState { mut reply } => match phase {
                    Some(ImportPolicyInstall::Change) => reply.closed().await,
                    None if endpoints == Endpoints::MissingPreflight => drop(reply),
                    Some(ImportPolicyInstall::Restore) => {
                        if let Some(record) = record.take() {
                            record.send(std::mem::take(&mut installs)).unwrap();
                        }
                        if endpoints != Endpoints::MissingOld {
                            let _ = reply.send(policy_test_peer_state(MEMBER, SessionState::Idle));
                        }
                    }
                    _ => {
                        let _ = reply.send(policy_test_peer_state(MEMBER, SessionState::Idle));
                    }
                },
                PeerCommand::SendRouteRefresh { reply, .. } => {
                    let _ = reply.send(Err(PeerCommandError::NotEstablished));
                }
                _ => {}
            }
        }
        Ok(())
    });
    insert_test_managed_peer(
        &mut mgr,
        MEMBER,
        PeerHandle::from_parts(commands, task),
        false,
    );
    let result = mgr
        .apply_resolved_policy_snapshot_classified(targets(&[MEMBER]), true)
        .await
        .unwrap_err();
    assert_eq!(
        observed.await.unwrap(),
        [ImportPolicyInstall::Change, ImportPolicyInstall::Restore]
    );
    let exact = endpoints == Endpoints::Both;
    assert_eq!(
        result.kind,
        if exact {
            PolicySnapshotFailureKind::FullyCompensated
        } else {
            PolicySnapshotFailureKind::CompensationAmbiguous
        },
        "{endpoints:?}: {}",
        result.message()
    );
    if exact {
        assert_eq!(result.code.as_str(), "policy_state_retry_exhausted");
    }
    assert_eq!(mgr.peers[&key(MEMBER)].pending_refresh, !exact);
    assert!(mgr.peers[&key(MEMBER)].import_policy.is_none());
    rib_task.abort();
}

#[tokio::test(start_paused = true)]
async fn down_peer_can_compensate_its_own_failed_forward_probe_only_with_both_endpoints() {
    for endpoints in [
        Endpoints::Both,
        Endpoints::MissingPreflight,
        Endpoints::MissingOld,
    ] {
        missed_middle(endpoints).await;
    }
}
