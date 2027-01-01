//! The source is a real TCP session talking to a real RIB. Two other peers
//! provide command/reply handshakes, so the connection can end on either side
//! of OLD. A failed confirmation never changes the RIB's underlying result.
use super::super::collision::{peer_update, read_bgp_message, send_bgp_message};
use super::*;
use crate::peer_manager::policy::{PolicySnapshotFailure, PolicySnapshotFailureKind};
use rustbgpd_api::peer_types::ResolvedPeerPolicy;
use rustbgpd_rib::RibCommandError;
use rustbgpd_transport::{ImportPolicyInstall, PeerCommandError};

mod overlapping_restore;
mod replacement;
mod rollback_probes;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Ending {
    LiveBeforeOld,
    ExitedBeforeOld,
    ExitedAfterOld,
    Replacement,
    MissingReceipt,
    DelayedReceipt,
    LateReceipt,
}

/// Hold a sibling's install until the driver releases it. Q refuses NEW;
/// the earlier sibling restores successfully after the source's OLD ack.
fn gate_peer(
    addr: IpAddr,
    at: ImportPolicyInstall,
) -> (PeerHandle, oneshot::Receiver<oneshot::Sender<()>>) {
    let (gate, entered) = oneshot::channel();
    let (tx, mut rx) = mpsc::channel(8);
    let task = tokio::spawn(async move {
        let mut gate = Some(gate);
        while let Some(cmd) = rx.recv().await {
            match cmd {
                PeerCommand::QueryState { reply } => {
                    let mut state = policy_test_peer_state(addr, SessionState::Established);
                    state.negotiated_session = Some(test_negotiated_session(true));
                    let _ = reply.send(state);
                }
                PeerCommand::UpdateImportPolicy { install, reply, .. } => {
                    let mut result = Ok(());
                    if install == at
                        && let Some(gate) = gate.take()
                    {
                        let (release, released) = oneshot::channel();
                        gate.send(release).unwrap();
                        released.await.unwrap();
                        if at == ImportPolicyInstall::Change {
                            result = Err(PeerCommandError::RouteRefreshUnsupported);
                        }
                    }
                    let _ = reply.send(result);
                }
                PeerCommand::SendRouteRefresh { reply, .. } => {
                    let _ = reply.send(Ok(rustbgpd_transport::RefreshAnswer::Requested));
                }
                PeerCommand::UpdateExportPolicy { reply, .. } => {
                    let _ = reply.send(Ok(()));
                }
                PeerCommand::Shutdown => break,
                _ => {}
            }
        }
        Ok(())
    });
    (PeerHandle::from_parts(tx, task), entered)
}

async fn ready_source(mgr: &mut PeerManager, owed: bool) -> TcpStream {
    let mut config = make_dynamic_manager_config();
    config.policy.definitions.insert(
        "old".into(),
        toml::from_str("[[statements]]\naction='deny'\nmatch_as_path_length_ge=0").unwrap(),
    );
    config
        .peer_groups
        .get_mut("ix-members")
        .unwrap()
        .import_policy_chain = vec!["old".into()];
    mgr.replace_current_config(config);
    let mut source = accept(mgr).await;
    if owed {
        let target = ResolvedPeerPolicy {
            address: MEMBER,
            interface: None,
            vrf: None,
            import_policy: Some(deny_policy_chain()),
            export_policy: mgr.peers[&key(MEMBER)].export_policy.clone(),
        };
        mgr.apply_resolved_policy_snapshot_classified(vec![target], true)
            .await
            .unwrap();
    }
    let mut buf = BytesMut::new();
    assert!(matches!(
        read_bgp_message(&mut source, &mut buf).await,
        Message::Open(_)
    ));
    let mut open = helper_open(MEMBER_ASN);
    open.capabilities.push(Capability::RouteRefresh);
    send_bgp_message(&mut source, &Message::Open(open)).await;
    assert!(matches!(
        read_bgp_message(&mut source, &mut buf).await,
        Message::Keepalive
    ));
    send_bgp_message(&mut source, &Message::Keepalive).await;
    session_drained(mgr, MEMBER).await;
    while !mgr.peers[&key(MEMBER)].handle().is_established() {
        tokio::task::yield_now().await;
    }
    while let Ok(notice) = mgr.session_notify_rx.try_recv() {
        mgr.handle_session_notification(notice).await;
    }
    source
}

fn relay(
    ending: Ending,
    mut rx: mpsc::Receiver<RibUpdate>,
    actual: mpsc::Sender<RibUpdate>,
    export_ack: oneshot::Sender<rustbgpd_rib::update::ExportRegistration>,
    expected_staging: bool,
) -> (tokio::task::JoinHandle<()>, oneshot::Receiver<()>) {
    let (observed, receipt) = oneshot::channel();
    let task = tokio::spawn(async move {
        let mut observed = Some(observed);
        let mut export_ack = Some(export_ack);
        while let Some(update) = rx.recv().await {
            if let RibUpdate::ConfirmImportRollbackTeardown {
                peer,
                session_id,
                reply,
            } = update
            {
                if ending != Ending::MissingReceipt {
                    if ending == Ending::Replacement {
                        let (out, _outbound) = mpsc::channel(8);
                        send_all(
                            &actual,
                            session(peer, session_id + 100, MEMBER_ASN, false, false, false, out),
                        )
                        .await;
                    }
                    let (read, answer) = oneshot::channel();
                    actual
                        .send(RibUpdate::ConfirmImportRollbackTeardown {
                            peer,
                            session_id,
                            reply: read,
                        })
                        .await
                        .unwrap();
                    let observed = answer.await.unwrap();
                    if ending == Ending::Replacement {
                        assert!(
                            matches!(observed, rustbgpd_rib::ImportRollbackTeardown::SessionPresent { session_id: successor, .. } if successor == session_id + 100)
                        );
                    } else if expected_staging {
                        assert!(matches!(
                            observed,
                            rustbgpd_rib::ImportRollbackTeardown::StagingPresent { peer: p, requested_session_id: id, .. }
                                if p == peer && id == session_id
                        ));
                    } else {
                        assert_eq!(
                            observed,
                            rustbgpd_rib::ImportRollbackTeardown::Confirmed { peer, session_id }
                        );
                    }
                    if matches!(ending, Ending::LateReceipt | Ending::DelayedReceipt) {
                        let budget = crate::peer_manager::RIB_BATCH_REPLY_TIMEOUT;
                        let delay = if ending == Ending::LateReceipt {
                            budget + Duration::from_secs(1)
                        } else {
                            budget / 2
                        };
                        tokio::time::pause();
                        tokio::time::advance(delay).await;
                        tokio::time::resume();
                    }
                    let _ = reply.send(observed);
                }
                // MissingReceipt drops the unanswered request here.
                observed
                    .take()
                    .expect("exactly one original-session read")
                    .send(())
                    .unwrap();
            } else if let RibUpdate::ReplacePeerExportPolicy {
                peer,
                expected_registration: Some(id),
                export_policy,
                reply,
            } = update
            {
                assert_eq!(export_policy, Some(deny_policy_chain()));
                let (sent, answered) = oneshot::channel();
                actual
                    .send(RibUpdate::ReplacePeerExportPolicy {
                        peer,
                        expected_registration: Some(id.clone()),
                        export_policy,
                        reply: sent,
                    })
                    .await
                    .unwrap();
                answered.await.unwrap().unwrap();
                export_ack.take().unwrap().send(id).unwrap();
                reply.send(Ok(())).unwrap();
            } else {
                actual.send(update).await.unwrap();
            }
        }
    });
    (task, receipt)
}

async fn refuse_export_in_rib(mgr: &mut PeerManager) {
    let (tx, mut rx) = mpsc::channel(1);
    let original = std::mem::replace(&mut mgr.rib_tx, tx);
    let old_import = mgr.peers[&key(MEMBER)].import_policy.clone();
    let refusal = async {
        let Some(RibUpdate::ReplacePeerExportPolicy { reply, .. }) = rx.recv().await else {
            panic!("expected the ordinary export apply")
        };
        reply
            .send(Err(RibCommandError::internal("prior export refused")))
            .unwrap();
    };
    let (attempt, ()) = tokio::join!(
        mgr.update_runtime_policies(MEMBER, old_import, Some(deny_policy_chain())),
        refusal
    );
    assert!(attempt.unwrap_err().contains("prior export refused"));
    mgr.rib_tx = original;
    assert!(mgr.peers[&key(MEMBER)].pending_export_apply);
}

#[expect(
    clippy::too_many_lines,
    reason = "one scenario drives OLD/NEW install order, the ending connection, and rollback settlement"
)]
async fn check(ending: Ending, owed: bool, owed_export: bool, leftover_staging: bool) {
    let (_, rib, rib_task) = manager_with_rib();
    let (tx, rx) = mpsc::channel(64);
    let mut mgr = manager_on(tx);
    let (export_ack, mut export_receipt) = oneshot::channel();
    let (relay, receipt) = relay(ending, rx, rib.clone(), export_ack, leftover_staging);
    let mut source = ready_source(&mut mgr, owed).await;
    if leftover_staging {
        rib.send(RibUpdate::SetPeerExportContext {
            peer: mgr.rib_peer_of(&key(MEMBER)),
            session_id: 777,
            local_role: None,
        })
        .await
        .unwrap();
    }
    if owed_export {
        refuse_export_in_rib(&mut mgr).await;
    }
    assert_eq!(mgr.peers[&key(MEMBER)].pending_refresh, owed);
    let commands = mgr.peers[&key(MEMBER)].handle().commands_sender();
    let old = mgr.peers[&key(MEMBER)].import_policy.clone();
    let source_export = mgr.peers[&key(MEMBER)].export_policy.clone();
    let member = &mgr.peers[&key(MEMBER)];
    let owner = member
        .handle()
        .capture_export_registration(mgr.rib_peer_of(&key(MEMBER)), member.session_id());
    let first = "192.0.2.1".parse().unwrap();
    let last = "192.0.2.3".parse().unwrap();
    let (before, old_ack) = gate_peer(first, ImportPolicyInstall::Restore);
    let (after, new_ack) = gate_peer(last, ImportPolicyInstall::Change);
    insert_test_managed_peer(&mut mgr, first, before, false);
    insert_test_managed_peer(&mut mgr, last, after, false);
    let candidate = validation_policy_chain(ImportValidationDependency::Rpki);
    let targets = [first, MEMBER, last]
        .map(|address| ResolvedPeerPolicy {
            address,
            interface: None,
            vrf: None,
            import_policy: Some(candidate.clone()),
            export_policy: if address == MEMBER {
                source_export.clone()
            } else {
                None
            },
        })
        .into();
    let driver = async {
        let refuse = new_ack.await.unwrap();
        if owed_export {
            let owner = owner.as_ref().unwrap();
            let committed = export_receipt.try_recv().unwrap();
            assert!(committed.names(owner.peer, owner.session_id));
            let (reply, installed) = oneshot::channel();
            rib.send(RibUpdate::QueryInstalledExportChain {
                peer: owner.peer,
                reply,
            })
            .await
            .unwrap();
            assert_eq!(
                installed.await.unwrap().unwrap().chain,
                Some(deny_policy_chain().compiled_shared())
            );
        }
        send_bgp_message(&mut source, &peer_update([198, 51, 100, 0], None)).await;
        while loc_rib_count(&rib).await != 1 {
            tokio::task::yield_now().await;
        }
        if ending == Ending::LiveBeforeOld {
            drop(source);
            while PeerHandle::query_state_with(commands.clone(), Duration::from_secs(1))
                .await
                .unwrap()
                .fsm_state
                == SessionState::Established
            {}
        } else if ending == Ending::ExitedBeforeOld {
            commands.send(PeerCommand::Shutdown).await.unwrap();
            commands.closed().await;
        }
        refuse.send(()).unwrap();
        let release = old_ack.await.unwrap();
        if !matches!(ending, Ending::LiveBeforeOld | Ending::ExitedBeforeOld) {
            commands.send(PeerCommand::Shutdown).await.unwrap();
            commands.closed().await;
        }
        release.send(()).unwrap();
    };
    let (result, ()) = tokio::join!(
        mgr.apply_resolved_policy_snapshot_classified(targets, true),
        driver
    );
    assert_settlement(
        &mgr,
        ending,
        owed,
        old.as_ref(),
        &result.unwrap_err(),
        leftover_staging,
    );
    assert_eq!(
        loc_rib_count(&rib).await,
        0,
        "the source's actual end removed the route admitted under NEW"
    );
    if ending != Ending::ExitedBeforeOld {
        receipt
            .await
            .expect("confirmation actually crossed the source's FIFO");
    }
    relay.abort();
    rib_task.abort();
}

/// A dead earlier session's staged context makes a rollback's gone-check
/// answer `StagingPresent`; without it the same run settles exactly.
#[tokio::test]
async fn staged_leftover_from_a_dead_session_fences_import_rollback() {
    check(Ending::ExitedAfterOld, false, false, false).await;
    check(Ending::ExitedAfterOld, false, false, true).await;
}

fn assert_settlement(
    mgr: &PeerManager,
    ending: Ending,
    owed: bool,
    old: Option<&PolicyChain>,
    failure: &PolicySnapshotFailure,
    leftover_staging: bool,
) {
    let exact = matches!(
        ending,
        Ending::LiveBeforeOld | Ending::ExitedAfterOld | Ending::DelayedReceipt
    );
    assert_eq!(
        failure.kind,
        if leftover_staging || !exact {
            PolicySnapshotFailureKind::CompensationAmbiguous
        } else {
            PolicySnapshotFailureKind::FullyCompensated
        },
        "{}",
        failure.message()
    );
    let peer = &mgr.peers[&key(MEMBER)];
    if ending != Ending::ExitedBeforeOld {
        assert_eq!(peer.import_policy.as_ref(), old);
    }
    assert_eq!(
        (peer.pending_refresh, peer.pending_export_apply),
        (leftover_staging || !exact || owed, false)
    );
}

#[tokio::test]
async fn ordered_end_before_and_after_the_old_acknowledgement() {
    for (ending, owed) in [
        (Ending::LiveBeforeOld, false),
        (Ending::LiveBeforeOld, true),
        (Ending::ExitedBeforeOld, false),
        (Ending::ExitedAfterOld, false),
        (Ending::Replacement, false),
        (Ending::MissingReceipt, false),
        (Ending::MissingReceipt, true),
        (Ending::DelayedReceipt, false),
        (Ending::LateReceipt, false),
    ] {
        tokio::time::timeout(
            crate::peer_manager::RIB_BATCH_REPLY_TIMEOUT + Duration::from_secs(10),
            check(ending, owed, false, false),
        )
        .await
        .unwrap();
    }
    check(Ending::LiveBeforeOld, false, true, false).await;
}

async fn await_open(
    address: IpAddr,
    commands: &mut mpsc::Receiver<PeerCommand>,
    mut open: oneshot::Receiver<()>,
) {
    loop {
        tokio::select! {
            Ok(()) = &mut open => return,
            Some(cmd) = commands.recv() => match cmd {
                PeerCommand::QueryState { reply } => { let _ = reply.send(policy_test_peer_state(address, SessionState::Idle)); }
                PeerCommand::UpdateExportPolicy { reply, .. } => {
                    let _ = reply.send(Err(PeerCommandError::CommandFailed("prior export refused".into())));
                }
                _ => {}
            }
        }
    }
}

async fn supervised_source(
    mgr: &mut PeerManager,
    events: mpsc::Sender<RibUpdate>,
    address: IpAddr,
    session_id: u64,
    owed_export: bool,
) -> (
    oneshot::Sender<()>,
    oneshot::Receiver<()>,
    oneshot::Sender<()>,
) {
    use rustbgpd_transport::handle::{RibRegistrationState, SessionTaskExitNotice};
    use rustbgpd_transport::{SessionIdentity, TransportError};
    let (init, publisher) = oneshot::channel::<(PeerId, RibRegistrationState)>();
    let (end, ending) = oneshot::channel();
    let (ready, registered) = oneshot::channel();
    let (open, opening) = oneshot::channel();
    let (release_task, task_released) = oneshot::channel();
    let (reported, notice_sent) = oneshot::channel();
    let (tx, mut rx) = mpsc::channel(8);
    let exit = SessionTaskExitNotice::new(
        Some(mgr.session_notify_tx.clone()),
        SessionIdentity::primary(session_id),
        address,
    );
    let actor = tokio::spawn(async move {
        let (id, publisher) = publisher.await.unwrap();
        let (out, _outbound) = mpsc::channel(8);
        await_open(address, &mut rx, opening).await;
        for msg in session(id, session_id, MEMBER_ASN, false, false, false, out) {
            publisher.send_test_lifecycle(&events, msg).await.unwrap();
        }
        ready.send(()).unwrap();
        tokio::pin!(ending);
        loop {
            tokio::select! {
                Ok(()) = &mut ending => break,
                cmd = rx.recv() => match cmd.unwrap() {
                    PeerCommand::QueryState { reply } => {
                        let mut state = policy_test_peer_state(address, SessionState::Established);
                        state.negotiated_session = Some(test_negotiated_session(true));
                        let _ = reply.send(state);
                    }
                    PeerCommand::UpdateImportPolicy { install, reply, .. } => {
                        if install == ImportPolicyInstall::Restore {
                            // The actor took OLD but never acknowledged it.
                            drop(reply);
                            break;
                        }
                        events.send(announce(id, session_id, [7])).await.unwrap();
                        let _ = reply.send(Ok(()));
                    }
                    PeerCommand::SendRouteRefresh { reply, .. } => {
                        let _ = reply.send(Ok(rustbgpd_transport::RefreshAnswer::Requested));
                    }
                    PeerCommand::UpdateExportPolicy { reply, .. } => { let _ = reply.send(Ok(())); }
                    _ => {}
                }
            }
        }
        publisher
            .send_test_lifecycle(
                &events,
                RibUpdate::PeerDown {
                    peer: id,
                    session_id,
                },
            )
            .await
            .unwrap();
        drop(rx);
        drop(publisher);
        let result = exit.finish(Err(TransportError::WriterClosed));
        reported.send(()).unwrap();
        task_released.await.unwrap();
        result
    });
    let handle = PeerHandle::from_parts(tx, actor);
    let publication = handle.rib_registration_state();
    insert_test_dynamic_managed_peer(
        mgr,
        address,
        session_id,
        handle,
        true,
        address,
        32,
        "ix-members",
    );
    init.send((mgr.rib_peer_of(&key(address)), publication))
        .unwrap();
    arm_prior_export(mgr, address, owed_export).await;
    open.send(()).unwrap();
    registered.await.unwrap();
    (end, notice_sent, release_task)
}

async fn arm_prior_export(mgr: &mut PeerManager, address: IpAddr, owed: bool) {
    if owed {
        let error = mgr
            .update_runtime_policies(address, None, Some(deny_policy_chain()))
            .await
            .unwrap_err();
        assert!(error.contains("prior export refused"), "{error}");
    }
    assert_eq!(mgr.peers[&key(address)].pending_export_apply, owed);
}

/// The wait-site matrix pauses the actual producer's ordered read, then
/// drops its reply. The read must be served while parked, and releasing it
/// without confirmation must still stop rollback.
pub(in crate::peer_manager::tests) async fn drive_wait_site(mgr: &mut PeerManager) {
    let (end, notice, release_task) =
        supervised_source(mgr, mgr.rib_tx.clone(), MEMBER, 50, false).await;
    let refusing = "192.0.2.33".parse().unwrap();
    let (handle, gate) = gate_peer(refusing, ImportPolicyInstall::Change);
    insert_test_managed_peer(mgr, refusing, handle, false);
    let targets = [MEMBER, refusing]
        .map(|address| ResolvedPeerPolicy {
            address,
            interface: None,
            vrf: None,
            import_policy: Some(deny_policy_chain()),
            export_policy: None,
        })
        .into();
    let driver = async {
        let refuse = gate.await.unwrap();
        end.send(()).unwrap();
        notice.await.unwrap();
        refuse.send(()).unwrap();
    };
    let (outcome, ()) = tokio::join!(
        mgr.apply_resolved_policy_snapshot_with_prestage_reads(
            targets,
            true,
            crate::peer_manager::OperatorReadAdmission::Served
        ),
        driver
    );
    release_task.send(()).unwrap();
    let failure = outcome.unwrap_err();
    assert_eq!(
        failure.kind,
        PolicySnapshotFailureKind::CompensationAmbiguous,
        "{}",
        failure.message()
    );
    assert!(mgr.peers[&key(MEMBER)].pending_refresh);
}

async fn supervised_restore(held_before_old: bool, dynamic: bool) {
    let (mut mgr, rib, task) = manager_with_rib();
    let (end, notice_sent, release_task) =
        supervised_source(&mut mgr, rib.clone(), MEMBER, 50, held_before_old).await;
    mgr.peers.get_mut(&key(MEMBER)).unwrap().is_dynamic = dynamic;
    let old_export = mgr.peers[&key(MEMBER)].export_policy.clone();
    let sibling = "192.0.2.33".parse().unwrap();
    let (last, gate) = gate_peer(sibling, ImportPolicyInstall::Change);
    insert_test_managed_peer(&mut mgr, sibling, last, false);
    let candidate = validation_policy_chain(ImportValidationDependency::Rpki);
    let targets = [MEMBER, sibling]
        .map(|address| ResolvedPeerPolicy {
            address,
            interface: None,
            vrf: None,
            import_policy: Some(candidate.clone()),
            export_policy: (held_before_old && address == MEMBER).then(deny_policy_chain),
        })
        .into();
    let driver = async {
        let refuse = gate.await.unwrap();
        assert_eq!(loc_rib_count(&rib).await, 1);
        if held_before_old {
            end.send(()).unwrap();
            notice_sent.await.unwrap();
            refuse.send(()).unwrap();
        } else {
            refuse.send(()).unwrap();
            notice_sent.await.unwrap();
        }
        assert_eq!(loc_rib_count(&rib).await, 0);
    };
    let (failure, ()) = tokio::join!(
        mgr.apply_resolved_policy_snapshot_classified(targets, true),
        driver
    );
    let failure = failure.unwrap_err();
    assert_eq!(
        failure.kind,
        if held_before_old {
            PolicySnapshotFailureKind::FullyCompensated
        } else {
            PolicySnapshotFailureKind::CompensationAmbiguous
        },
        "{}",
        failure.message()
    );
    let restored = &mgr.peers[&key(MEMBER)];
    assert!(!restored.handle().is_finished());
    assert_eq!(restored.import_policy.is_none(), held_before_old);
    assert_eq!(restored.export_policy, old_export);
    assert_eq!(
        (restored.pending_refresh, restored.pending_export_apply),
        (!held_before_old, false)
    );
    release_task.send(()).unwrap();
    if held_before_old && !dynamic {
        while let Ok(notice) = mgr.session_notify_rx.try_recv() {
            mgr.handle_session_notification(notice).await;
        }
        let successor = &mgr.peers[&key(MEMBER)];
        assert_ne!(successor.session_id(), 50, "replaced after the walk");
        assert!(successor.import_policy.is_none());
        assert_eq!(successor.export_policy, old_export);
        assert!(!successor.pending_refresh && !successor.pending_export_apply);
    } else if held_before_old {
        // The captured export bit belonged to the retired dynamic primary.
        // Both OLD chains were adopted; it does not survive as a successor's debt.
        wait_until_member_leaves(&mut mgr).await;
        assert!(!mgr.peers.contains_key(&key(MEMBER)));
    }
    task.abort();
}

/// A legitimate held notice may precede the task's return. Once an OLD
/// command has been attempted, neither that notice nor an empty RIB can
/// substitute for the missing acknowledgement.
#[tokio::test]
async fn held_exit_before_old_but_not_a_lost_old_reply_adopts_after_ordered_teardown() {
    for dynamic in [true, false] {
        supervised_restore(true, dynamic).await;
        supervised_restore(false, dynamic).await;
    }
}
