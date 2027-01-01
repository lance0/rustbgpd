use super::*;
use crate::peer_manager::RIB_BATCH_REPLY_TIMEOUT;
use rustbgpd_rib::PeerExportPolicyRestoreReceipt;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::time::Instant;

const ACK: Duration = Duration::from_millis(400); // shorter than the 500 ms command bound
const PEERS: u16 = 305; // a successful serial refresh walk longer than the 120 s RIB bound

#[derive(Clone, Copy, PartialEq, Eq)]
enum ExportReply {
    Timely,
    Withheld,
    AtDeadline,
    LateThenTimely,
}

impl ExportReply {
    fn first_delay(self) -> Duration {
        match self {
            Self::Timely | Self::Withheld => ACK / 2,
            Self::AtDeadline => RIB_BATCH_REPLY_TIMEOUT,
            Self::LateThenTimely => RIB_BATCH_REPLY_TIMEOUT + Duration::from_secs(1),
        }
    }
}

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
                    reply
                        .send(Ok(rustbgpd_transport::RefreshAnswer::Requested))
                        .unwrap();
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
    mode: ExportReply,
    acks: Arc<AtomicUsize>,
    confirmed: oneshot::Sender<Duration>,
    repaired: mpsc::UnboundedSender<(PeerId, Instant)>,
) {
    let mut confirmed = Some(confirmed);
    let mut unanswered = None;
    let mut restored = None;
    let mut first = true;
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
                if std::mem::take(&mut first) {
                    tokio::time::sleep(mode.first_delay()).await;
                    if mode == ExportReply::Timely {
                        assert_eq!(acks.load(Ordering::Relaxed), 0);
                    }
                }
                if mode == ExportReply::Withheld {
                    assert!(unanswered.replace(reply).is_none());
                } else {
                    let restored_peer = result.as_ref().unwrap()[0].peer();
                    if matches!(
                        result.as_ref().unwrap()[0],
                        PeerExportPolicyRestoreReceipt::Restored { .. }
                    ) {
                        restored = Some(Instant::now());
                    }
                    reply.send(result).unwrap();
                    repaired.send((restored_peer, Instant::now())).unwrap();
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
                    mode == ExportReply::Timely,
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

async fn register_exporter(
    mgr: &PeerManager,
    tx: &mpsc::Sender<RibUpdate>,
    peer: IpAddr,
) -> mpsc::Receiver<OutboundRouteUpdate> {
    let (out, outbound) = mpsc::channel(8);
    send_all(
        tx,
        session(
            mgr.rib_peer_of(&key(peer)),
            mgr.peers[&key(peer)].session_id(),
            MEMBER_ASN,
            false,
            false,
            false,
            out,
        ),
    )
    .await;
    outbound
}

fn slow_peers(
    mgr: &mut PeerManager,
    acks: &Arc<AtomicUsize>,
    event: impl FnOnce() + Send + 'static,
) -> Vec<IpAddr> {
    let mut event = Some(event);
    let mut addresses = vec![MEMBER];
    for i in 0..PEERS {
        let [hi, lo] = i.to_be_bytes();
        let address = IpAddr::V4(Ipv4Addr::new(10, 47, hi, lo));
        let event = (i == PEERS - 1).then(|| event.take().unwrap());
        insert_test_managed_peer(
            mgr,
            address,
            slow_refresh_peer(address, acks.clone(), event),
            false,
        );
        addresses.push(address);
    }
    addresses
}

fn assert_followup_repair(repairs: &mut mpsc::UnboundedReceiver<(PeerId, Instant)>) {
    let (first, late) = repairs.try_recv().unwrap();
    let (second, timely) = repairs.try_recv().unwrap();
    assert_ne!(first, second);
    assert!(
        timely.duration_since(late) < ACK,
        "the subsequent receipt was prompt"
    );
}

async fn check(mode: ExportReply) {
    let (_, rib, rib_task) = manager_with_rib();
    let (tx, rx) = mpsc::channel(64);
    let mut mgr = manager_on(tx.clone());
    let acks = Arc::new(AtomicUsize::new(0));
    let (confirm, mut read) = oneshot::channel();
    let (repaired, mut repairs) = mpsc::unbounded_channel();
    let relay = tokio::spawn(observe(rx, rib, mode, acks.clone(), confirm, repaired));
    let source = ready_source(&mut mgr, false).await;
    let commands = mgr.peers[&key(MEMBER)].handle().commands_sender();
    let event_peer = "192.0.2.3".parse().unwrap();
    let event = retirement_event(&mut mgr, event_peer).await;
    let refused = "192.0.2.4".parse().unwrap();
    let mut addresses = slow_peers(&mut mgr, &acks, event);
    let exporter = addresses[1];
    let _outbound = register_exporter(&mgr, &tx, exporter).await;
    let second = addresses[2];
    let _second_outbound = if mode == ExportReply::LateThenTimely {
        let outbound = register_exporter(&mgr, &tx, second).await;
        // A distinct real prior forces a second restore command, which the
        // worker must still send after its first receipt missed the bound.
        mgr.update_runtime_policies(second, None, Some(distinct_deny_policy_chain(7)))
            .await
            .unwrap();
        Some(outbound)
    } else {
        None
    };
    let (handle, forward) = gate_peer(refused, ImportPolicyInstall::Change);
    insert_test_managed_peer(&mut mgr, refused, handle, false);
    addresses.push(refused);
    let candidate = validation_policy_chain(ImportValidationDependency::Rpki);
    let targets = addresses
        .into_iter()
        .map(|address| ResolvedPeerPolicy {
            address,
            interface: None,
            vrf: None,
            import_policy: Some(candidate.clone()),
            export_policy: (address == exporter
                || mode == ExportReply::LateThenTimely && address == second)
                .then(deny_policy_chain),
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
    if mode == ExportReply::Timely {
        assert_eq!(
            failure.kind,
            PolicySnapshotFailureKind::FullyCompensated,
            "{}",
            failure.message()
        );
        assert!(read.await.unwrap() > RIB_BATCH_REPLY_TIMEOUT);
        assert!(!mgr.peers[&key(exporter)].pending_export_apply);
    } else {
        assert_eq!(
            failure.code.as_str(),
            "policy_rollback_batch_timeout",
            "{}",
            failure.message()
        );
        assert!(mgr.peers[&key(exporter)].pending_export_apply);
        assert_eq!(read.try_recv(), Err(oneshot::error::TryRecvError::Empty));
        if mode == ExportReply::LateThenTimely {
            assert_followup_repair(&mut repairs);
            assert!(mgr.peers[&key(second)].pending_export_apply);
        } else if mode == ExportReply::AtDeadline {
            assert_eq!(
                repairs.try_recv().unwrap().0,
                mgr.rib_peer_of(&key(exporter))
            );
        }
    }
    assert_eq!(
        mgr.peers[&key(MEMBER)].pending_refresh,
        mode != ExportReply::Timely
    );
    relay.abort();
    rib_task.abort();
}

#[tokio::test]
async fn completed_export_during_refresh_does_not_bound_later_teardown_read() {
    check(ExportReply::Timely).await;
}

#[tokio::test]
async fn outstanding_stalled_export_is_not_renewed_by_healthy_session_refreshes() {
    check(ExportReply::Withheld).await;
}

#[tokio::test]
async fn export_completion_at_the_deadline_cannot_settle() {
    check(ExportReply::AtDeadline).await;
}

#[tokio::test]
async fn prompt_second_command_cannot_erase_a_late_first_export_receipt() {
    check(ExportReply::LateThenTimely).await;
}
