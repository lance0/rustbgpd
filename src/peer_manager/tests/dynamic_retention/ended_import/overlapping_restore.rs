use super::*;
use crate::peer_manager::RIB_BATCH_REPLY_TIMEOUT;
use rustbgpd_rib::PeerExportPolicyRestoreReceipt;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::time::Instant;

const ACK: Duration = Duration::from_millis(400); // shorter than the 500 ms command bound
const PEERS: u16 = 305; // a successful serial refresh walk longer than the 120 s RIB bound

fn slow_refresh_peer(
    address: IpAddr,
    acks: Arc<AtomicUsize>,
    mut event: Option<impl FnOnce() + Send + 'static>,
) -> PeerHandle {
    let (tx, mut rx) = mpsc::channel(8);
    let task = tokio::spawn(async move {
        let mut restoring = false;
        while let Some(command) = rx.recv().await {
            match command {
                PeerCommand::QueryState { reply } => {
                    let mut state = policy_test_peer_state(address, SessionState::Established);
                    state.negotiated_session = Some(test_negotiated_session(true));
                    let _ = reply.send(state);
                }
                PeerCommand::UpdateImportPolicy { install, reply, .. } => {
                    restoring = install == ImportPolicyInstall::Restore;
                    let _ = reply.send(Ok(()));
                }
                PeerCommand::SendRouteRefresh { reply, .. } => {
                    if restoring {
                        tokio::time::sleep(ACK).await;
                        if let Some(event) = event.take() {
                            event();
                        }
                        acks.fetch_add(1, Ordering::Relaxed);
                    }
                    reply.send(Ok(())).unwrap();
                }
                PeerCommand::UpdateExportPolicy { reply, .. } => {
                    let _ = reply.send(Ok(()));
                }
                _ => {}
            }
        }
        Ok(())
    });
    PeerHandle::from_parts(tx, task)
}

/// A real owner-served event: retiring the pending inbound consumes its
/// shutdown timeout between two otherwise successful refreshes.
async fn retirement_event(mgr: &mut PeerManager, peer: IpAddr) -> impl FnOnce() + Send + use<> {
    insert_test_managed_peer(
        mgr,
        peer,
        acking_policy_handle(peer, SessionState::Idle),
        false,
    );
    attach_test_pending_inbound(
        mgr,
        peer,
        stalled_shutdown_peer_handle(Arc::default()).await,
        900,
    );
    let owner = mgr.peers[&key(peer)].session_id();
    let notifications = mgr.session_notify_tx.clone();
    move || {
        notifications
            .send(SessionNotification::MaxPrefixExceeded {
                session_id: owner,
                role: SessionRole::Primary,
                peer_addr: peer,
                count: 2,
                bound: 1,
                family: None,
                received: false,
                path_limit: false,
            })
            .unwrap();
    }
}

/// Forward actual RIB answers. A stalled export holds its reply open, not
/// the separate source FIFO: a wrongly dispatched read would be observable.
async fn observe(
    mut updates: mpsc::Receiver<RibUpdate>,
    rib: mpsc::Sender<RibUpdate>,
    stalled: bool,
    acks: Arc<AtomicUsize>,
    confirmed: oneshot::Sender<Duration>,
) {
    let mut confirmed = Some(confirmed);
    let mut unanswered = None;
    let mut restored = None;
    while let Some(update) = updates.recv().await {
        match update {
            RibUpdate::RestorePeerExportPoliciesAuthoritatively {
                replacements,
                reply,
            } => {
                let (tx, rx) = oneshot::channel();
                rib.send(RibUpdate::RestorePeerExportPoliciesAuthoritatively {
                    replacements,
                    reply: tx,
                })
                .await
                .unwrap();
                let result = rx.await.unwrap();
                assert_eq!(result.as_ref().unwrap().len(), 1);
                assert!(!matches!(
                    result.as_ref().unwrap()[0],
                    PeerExportPolicyRestoreReceipt::NotFound { .. }
                ));
                // The detached export completes midway through the first
                // session wait, not at a peer-manager polling boundary.
                tokio::time::sleep(ACK / 2).await;
                assert_eq!(acks.load(Ordering::Relaxed), 0);
                if stalled {
                    assert!(unanswered.replace(reply).is_none());
                } else {
                    if matches!(
                        result.as_ref().unwrap()[0],
                        PeerExportPolicyRestoreReceipt::Restored { .. }
                    ) {
                        restored = Some(Instant::now());
                    }
                    reply.send(result).unwrap();
                }
            }
            RibUpdate::RestorePacedExportPolicies {
                replacements,
                cost,
                reply,
            } => {
                let (tx, rx) = oneshot::channel();
                rib.send(RibUpdate::RestorePacedExportPolicies {
                    replacements,
                    cost,
                    reply: tx,
                })
                .await
                .unwrap();
                let result = rx.await.unwrap();
                assert_eq!(result.as_ref().unwrap().applied, 1);
                restored = Some(Instant::now());
                reply.send(result).unwrap();
            }
            RibUpdate::ConfirmImportRollbackTeardown {
                peer,
                session_id,
                reply,
            } => {
                assert!(
                    !stalled,
                    "a stalled export deadline cannot authorize another read"
                );
                assert_eq!(acks.load(Ordering::Relaxed), usize::from(PEERS));
                let age = restored.unwrap().elapsed();
                let (tx, rx) = oneshot::channel();
                rib.send(RibUpdate::ConfirmImportRollbackTeardown {
                    peer,
                    session_id,
                    reply: tx,
                })
                .await
                .unwrap();
                let answer = rx.await.unwrap();
                assert_eq!(
                    answer,
                    rustbgpd_rib::ImportRollbackTeardown::Confirmed { peer, session_id }
                );
                // Less slack than the event service alone. Leaving event
                // time on the proof clock would lose this valid answer.
                tokio::time::sleep(RIB_BATCH_REPLY_TIMEOUT.checked_sub(ACK / 4).unwrap()).await;
                let _ = reply.send(answer);
                confirmed.take().unwrap().send(age).unwrap();
            }
            other => rib.send(other).await.unwrap(),
        }
    }
}

async fn check(stalled: bool) {
    let (_, rib, rib_task) = manager_with_rib();
    let (tx, rx) = mpsc::channel(64);
    let mut mgr = manager_on(tx.clone());
    let acks = Arc::new(AtomicUsize::new(0));
    let (confirm, mut read) = oneshot::channel();
    let relay = tokio::spawn(observe(rx, rib, stalled, acks.clone(), confirm));
    let source = ready_source(&mut mgr, false).await;
    let commands = mgr.peers[&key(MEMBER)].handle().commands_sender();
    let event_peer = "192.0.2.3".parse().unwrap();
    let mut event = Some(retirement_event(&mut mgr, event_peer).await);
    let refused = "192.0.2.4".parse().unwrap();
    let mut addresses = vec![MEMBER];
    for i in 0..PEERS {
        let [hi, lo] = i.to_be_bytes();
        let address = IpAddr::V4(Ipv4Addr::new(10, 47, hi, lo));
        let event = (i == PEERS - 1).then(|| event.take().unwrap());
        let handle = slow_refresh_peer(address, acks.clone(), event);
        insert_test_managed_peer(&mut mgr, address, handle, false);
        addresses.push(address);
    }
    let exporter = addresses[1];
    let (out, _outbound) = mpsc::channel(8);
    send_all(
        &tx,
        session(
            mgr.rib_peer_of(&key(exporter)),
            mgr.peers[&key(exporter)].session_id(),
            MEMBER_ASN,
            false,
            false,
            false,
            out,
        ),
    )
    .await;
    let (handle, forward) = gate_peer(refused, ImportPolicyInstall::Change);
    insert_test_managed_peer(&mut mgr, refused, handle, false);
    addresses.push(refused);
    let candidate = validation_policy_chain(ImportValidationDependency::Rpki);
    let targets = addresses
        .into_iter()
        .map(|address| ResolvedPeerPolicy {
            address,
            interface: None,
            import_policy: Some(candidate.clone()),
            export_policy: (address == exporter).then(deny_policy_chain),
        })
        .collect();
    let driver = async {
        let refuse = forward.await.unwrap();
        drop(source);
        while PeerHandle::query_state_with(commands.clone(), Duration::from_secs(1))
            .await
            .unwrap()
            .fsm_state
            == SessionState::Established
        {}
        tokio::time::pause();
        refuse.send(()).unwrap();
    };
    let (outcome, ()) = tokio::join!(
        mgr.apply_resolved_policy_snapshot_classified(targets, true),
        driver
    );
    let failure = outcome.unwrap_err();
    assert_eq!(acks.load(Ordering::Relaxed), usize::from(PEERS));
    assert!(mgr.max_prefix_latches.contains_key(&key(event_peer)));
    if stalled {
        assert_eq!(
            failure.code.as_str(),
            "policy_rollback_batch_timeout",
            "{}",
            failure.message()
        );
        assert!(mgr.peers[&key(exporter)].pending_export_apply);
        assert_eq!(read.try_recv(), Err(oneshot::error::TryRecvError::Empty));
    } else {
        assert_eq!(
            failure.kind,
            PolicySnapshotFailureKind::FullyCompensated,
            "{}",
            failure.message()
        );
        assert!(read.await.unwrap() > RIB_BATCH_REPLY_TIMEOUT);
        assert!(!mgr.peers[&key(exporter)].pending_export_apply);
    }
    assert_eq!(mgr.peers[&key(MEMBER)].pending_refresh, stalled);
    relay.abort();
    rib_task.abort();
}

#[tokio::test]
async fn completed_export_during_refresh_does_not_bound_later_teardown_read() {
    check(false).await;
}

#[tokio::test]
async fn outstanding_stalled_export_is_not_renewed_by_healthy_session_refreshes() {
    check(true).await;
}
