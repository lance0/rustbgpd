use super::*;

fn context() -> PolicySnapshotContext {
    PolicySnapshotContext {
        forward: LazyRibBudget::default(),
        forward_labels: BTreeMap::new(),
        preparation_timed_out: false,
        rollback: LazyRibBudget::default(),
        clean_state_window: CleanStateQueryWindow::default(),
        unrefreshed_restores: Vec::new(),
        down_imports: BTreeMap::new(),
        settled_imports: Vec::new(),
        carried_exports: Vec::new(),
        operator_reads: OperatorReadAdmission::Served,
        install: rustbgpd_transport::ImportPolicyInstall::Change,
        reset_sessions: Vec::new(),
    }
}

#[tokio::test]
async fn resume_without_a_batch_id_hands_the_suffix_back_before_prepare() {
    // Exercise exhaustion without changing the process-wide ID allocator.
    let mut manager = crate::peer_manager::tests::test_peer_manager();
    let (tx, mut rx) = tokio::sync::mpsc::channel(1);
    manager.rib_tx = tx;
    let peer = PeerId::from_ipv4(std::net::Ipv4Addr::new(192, 0, 2, 1));
    let suffix = [PeerExportPolicyReplacement {
        peer,
        export_policy: None,
        original_registration: None,
    }];
    assert_eq!(
        manager
            .resume_export_cohort(&suffix, peer, None, &mut context(), false)
            .await,
        Ok(
            ExportPolicyCohortOutcome::RequiresAuthoritativePerPeerApply {
                prepared_batch: None
            }
        )
    );
    assert!(matches!(
        rx.try_recv(),
        Err(tokio::sync::mpsc::error::TryRecvError::Empty)
    ));
}

/// Run the RIB half of a rollback: the clients of each command, and the
/// receipts.
async fn restore_by_label(
    replacements: Vec<PeerExportPolicyReplacement>,
    labels: Vec<(usize, String)>,
) -> (Vec<Vec<PeerId>>, Vec<PeerExportPolicyRestoreReceipt>) {
    let (rib_tx, mut rib_rx) = tokio::sync::mpsc::channel(1);
    let (enqueued, _enqueued) = oneshot::channel();
    let (progress, _progress) = tokio::sync::watch::channel(None);
    let task = tokio::spawn(restore_export_policies_in_rib(
        None,
        vec![rib_tx; replacements.len()],
        replacements,
        labels,
        enqueued,
        progress,
    ));
    let mut commands: Vec<Vec<PeerId>> = Vec::new();
    while let Some(update) = rib_rx.recv().await {
        let restored = |replacements: Vec<PeerExportPolicyReplacement>| {
            (replacements.iter().rev())
                .map(|row| PeerExportPolicyRestoreReceipt::Restored {
                    peer: row.peer,
                    original_matched: false,
                })
                .collect::<Vec<_>>()
        };
        let peers = |replacements: &[PeerExportPolicyReplacement]| {
            replacements.iter().map(|row| row.peer).collect()
        };
        match update {
            RibUpdate::RestorePeerExportPolicies {
                replacements,
                reply,
            } => {
                commands.push(peers(&replacements));
                let _ = reply.send(Ok(ExportPolicyRestoreOutcome::Committed(restored(
                    replacements,
                ))));
            }
            RibUpdate::RestorePeerExportPoliciesAuthoritatively {
                replacements,
                reply,
            } => {
                commands.push(peers(&replacements));
                let _ = reply.send(Ok(restored(replacements)));
            }
            _ => panic!("unexpected RIB command"),
        }
    }
    (commands, task.await.unwrap().unwrap())
}

/// A later chunk can list the groups in another order. The group whose command
/// failed there, by a refusal or without an answer, still goes back last.
#[tokio::test(start_paused = true)]
async fn failed_group_is_restored_after_the_groups_of_earlier_chunks() {
    for refused in [true, false] {
        let mut manager = crate::peer_manager::tests::test_peer_manager();
        let (rib_tx, mut rib_rx) = tokio::sync::mpsc::channel(1);
        manager.rib_tx = rib_tx;
        let rib = tokio::spawn(async move {
            let mut chunks = [["group:1", "group:2"], ["group:2", "group:1"]].into_iter();
            let mut commands = 0;
            let mut unanswered = None;
            while let Some(update) = rib_rx.recv().await {
                match update {
                    RibUpdate::QueryNeighborRibSnapshots { peers, reply, .. } => {
                        let mut response =
                            crate::peer_manager::tests::ungrouped_snapshot_response(peers);
                        for (row, label) in
                            response.snapshots.iter_mut().zip(chunks.next().unwrap())
                        {
                            row.outbound.update_group = label.to_string();
                        }
                        let _ = reply.send(response);
                    }
                    RibUpdate::ReplacePeerExportPoliciesAuthoritatively { reply, .. } => {
                        commands += 1;
                        if commands < 3 {
                            let _ = reply.send(Ok(Vec::new()));
                        } else if refused {
                            let _ = reply.send(Err(rustbgpd_rib::RibCommandError::internal(
                                "batch refused",
                            )));
                        } else {
                            unanswered = Some(reply);
                        }
                    }
                    _ => panic!("unexpected RIB command"),
                }
            }
            drop(unanswered);
            commands
        });
        let peer = |index: u8| PeerId::from_ipv4(std::net::Ipv4Addr::new(192, 0, 2, index));
        let replacements: Vec<_> = (0..4)
            .map(|index| PeerExportPolicyReplacement {
                peer: peer(index),
                export_policy: None,
                original_registration: None,
            })
            .collect();
        let keys: Vec<PeerKey> = (replacements.iter())
            .map(|row| PeerKey::new(row.peer.addr(), None, None))
            .collect();
        let mut labels = BTreeMap::new();
        let mut budget = LazyRibBudget::default();
        let mut results = Vec::new();
        for (keys, chunk) in keys.chunks(2).zip(replacements.chunks(2)) {
            results.push(
                manager
                    .apply_authoritative_batches_by_group(
                        keys,
                        chunk,
                        &mut budget,
                        OperatorReadAdmission::Served,
                        &mut labels,
                    )
                    .await
                    .is_ok(),
            );
        }
        assert_eq!(results, [true, false], "refused={refused}");
        drop(manager);
        assert_eq!(rib.await.unwrap(), 3);
        let labels = (0..4).map(|index| labels[&peer(index)].clone()).collect();
        let (commands, _) = restore_by_label(replacements, labels).await;
        assert_eq!(
            commands,
            [[peer(0), peer(3)], [peer(1), peer(2)]],
            "refused={refused}"
        );
    }
}

/// Labels only decide which clients share a command. Clients without one, in
/// no group or in a group larger than one command are each restored once, and
/// groups keep the forward order.
#[tokio::test]
async fn restore_sends_every_client_once_whatever_its_label() {
    let peer = |index: u8| PeerId::from_ipv4(std::net::Ipv4Addr::new(192, 0, 2, index));
    let labels: Vec<(usize, String)> = (0..204_u8)
        .map(|index| match index {
            0 => String::new(),
            1 => "slow_peer".to_string(),
            _ if index % 2 == 1 => "group:9".to_string(),
            _ => "group:4".to_string(),
        })
        .map(|label| (0, label))
        .collect();
    let replacements = (0..204)
        .map(|index| PeerExportPolicyReplacement {
            peer: peer(index),
            export_policy: None,
            original_registration: None,
        })
        .collect();
    let (commands, receipts) = restore_by_label(replacements, labels).await;
    // Forward order inside a command, newest clients first across commands.
    assert_eq!(
        commands,
        [
            (4..204).step_by(2).map(peer).collect::<Vec<_>>(),
            vec![peer(2)],
            (5..204).step_by(2).map(peer).collect(),
            vec![peer(3)],
            vec![peer(0), peer(1)],
        ]
    );
    assert!(
        (receipts.iter().map(PeerExportPolicyRestoreReceipt::peer)).eq((0..204).rev().map(peer))
    );
}

impl PeerManager {
    /// Compensate a successful forward walk's actual priors after the client
    /// independently observed its candidate chain. No induced failure.
    pub(in crate::peer_manager) async fn compensate_after_client_observation(
        &mut self,
        targets: Vec<ResolvedPeerPolicy>,
        observe: impl Future<Output = ()>,
    ) {
        let mut context = context();
        assert!(self.begin_owned_walk());
        // Read-only. A session that answers too late leaves no proof that it is
        // down, so ask again.
        loop {
            let started = tokio::time::Instant::now();
            self.preflight_import_transitions(
                &targets,
                &mut context.forward,
                context.operator_reads,
                Some(&mut context.down_imports),
            )
            .await
            .unwrap_or_else(|error| {
                panic!(
                    "the forward import changes did not qualify: {}",
                    error.message
                )
            });
            if started.elapsed() < super::super::PEER_QUERY_TIMEOUT {
                break;
            }
        }
        let captured = self
            .apply_resolved_policy_snapshot_authoritatively(
                targets,
                &mut context,
                true,
                &mut PolicySnapshotPhaseTimings::default(),
            )
            .await
            .expect("the forward walk succeeds");
        observe.await;
        self.restore_resolved_policies(captured, &mut context, true)
            .await
            .unwrap_or_else(|error| panic!("restore failed: {error}"));
        self.end_owned_walk();
    }

    pub(in crate::peer_manager) async fn settle_test_handoff(
        &mut self,
        key: PeerKey,
        old: PolicyChain,
        handoff: impl AsyncFnOnce(&mut PeerManager),
        exact: bool,
    ) {
        let peer = self.rib_peer_of(&key);
        assert_ne!(peer, PeerId::UNASSIGNED);
        let mut context = context();
        assert!(self.begin_owned_walk());
        let mut plan = None;
        self.update_runtime_policies_for_peer_key(
            key.clone(),
            Some(old.clone()),
            Some(old),
            RefreshFailureHandling::BestEffortRestorePrior {
                pending_refresh: false,
            },
            rustbgpd_transport::ImportPolicyInstall::Restore,
            Some((0, &mut plan)),
            false,
            &mut context.clean_state_window,
            None,
            context.operator_reads,
            None,
            None,
        )
        .await
        .unwrap_or_else(|error| panic!("session did not acknowledge OLD: {error}"));
        let plan = plan.unwrap();
        let work = self
            .register_policy_rollback_rib(std::slice::from_ref(&plan), &mut context)
            .await
            .unwrap()
            .unwrap();
        handoff(self).await;
        assert_ne!(plan.session_id, self.peers[&key].session_id());
        assert_eq!(self.rib_peer_of(&key), peer);
        assert_eq!(
            work.task.await.unwrap().unwrap(),
            [PeerExportPolicyRestoreReceipt::NotFound { peer }]
        );
        let mut code = None;
        let mut expected_refresh = false;
        assert_eq!(
            self.finish_policy_rollback_refresh(&plan, &mut expected_refresh, None, &mut context)
                .await,
            !exact
        );
        let mut expected_export = false;
        self.finish_policy_rollback_rib_success(
            &plan,
            false,
            &mut context.carried_exports,
            &mut expected_export,
            &mut code,
            &mut Vec::new(),
        );
        assert_eq!(
            code,
            (!exact).then_some(RuntimeConfigPolicyFailureCode::RollbackPeerGone)
        );
        assert_eq!(
            (
                self.peers[&key].pending_refresh,
                self.peers[&key].pending_export_apply
            ),
            (!exact, !exact)
        );
        self.end_owned_walk();
    }
}

#[test]
fn open_publishing_during_the_owner_read_supplies_the_concrete_restore_target() {
    let addr = "192.0.2.9".parse().unwrap();
    let id = PeerId::from_addr(addr);
    let slot = rustbgpd_transport::RibPeerSlot::resume_after_open(id, 65002, false);
    assert_eq!(slot.current(addr), PeerId::UNASSIGNED);
    let snapshot = freeze_rollback_target(
        || {
            slot.resolve(|| rustbgpd_rib::PeerEndpoint::new(addr, None, None), 65002);
            Some(42)
        },
        &slot,
        addr,
    );
    assert_eq!(snapshot, (Some(42), id));
}

/// Even an exact RIB reply and the same concrete neighbor handle do not
/// transfer a primary's acknowledged policies to a different session.
#[tokio::test]
async fn same_rib_handle_does_not_credit_another_sessions_acknowledgement() {
    use crate::peer_manager::tests::{make_config, test_peer_manager};
    use rustbgpd_policy::{Policy, PolicyAction};
    use rustbgpd_transport::{PeerHandle, SessionIdentity};
    use tokio::sync::mpsc;

    let mut mgr = test_peer_manager();
    let (rib, rx) = mpsc::channel(32);
    let manager = tokio::spawn(
        rustbgpd_rib::RibManager::new(rx, mpsc::channel(1).1, None, None, mgr.metrics.clone())
            .run(),
    );
    mgr.rib_tx = rib.clone();
    let key = PeerKey::new("192.0.2.17".parse().unwrap(), None, None);
    mgr.add_peer_with_admin_state(make_config(key.address, 65002), false)
        .await
        .unwrap();
    let peer = mgr.rib_peer_of(&key);
    assert_ne!(peer, PeerId::UNASSIGNED);
    let old = PolicyChain::new(vec![Policy {
        entries: Vec::new(),
        default_action: PolicyAction::Permit,
    }]);
    mgr.settle_test_handoff(
        key.clone(),
        old,
        async |mgr| {
            // Turn over the handle, as distinct primary sessions can do, without
            // starting either peer or opening a socket. This actor has never taken
            // either restore command, nor was it constructed with the OLD chains.
            let successor = mgr.allocate_session_id();
            let handle = PeerHandle::spawn_with_identity(
                mgr.peers[&key].transport_config.clone(),
                mgr.metrics.clone(),
                rib,
                None,
                None,
                None,
                None,
                None,
                None,
                false,
                SessionIdentity::primary(successor),
            );
            let (retiring, retired_id) = mgr.peers.replace_handle(&key, handle, successor).unwrap();
            assert_ne!(successor, retired_id);
            retiring.shutdown().await.unwrap().unwrap();
        },
        false,
    )
    .await;
    manager.abort();
}

#[tokio::test]
async fn disabled_notification_replacement_requires_both_restored_chains() {
    use crate::peer_manager::tests::{make_config, test_peer_manager};
    use rustbgpd_policy::{Policy, PolicyAction};
    use tokio::sync::mpsc;
    for (change_import, change_export) in [(false, false), (true, false), (false, true)] {
        let mut mgr = test_peer_manager();
        let (rib, rx) = mpsc::channel(32);
        let rib_task = tokio::spawn(
            rustbgpd_rib::RibManager::new(rx, mpsc::channel(1).1, None, None, mgr.metrics.clone())
                .run(),
        );
        mgr.rib_tx = rib;
        let key = PeerKey::new("192.0.2.17".parse().unwrap(), None, None);
        mgr.add_peer_with_admin_state(make_config(key.address, 65002), false)
            .await
            .unwrap();
        let old = PolicyChain::new(vec![Policy {
            entries: Vec::new(),
            default_action: PolicyAction::Permit,
        }]);
        mgr.settle_test_handoff(
            key.clone(),
            old,
            async |mgr| {
                let (handle, id, mut managed) = mgr.peers.remove(&key).unwrap().into_parts();
                handle.shutdown().await.unwrap().unwrap();
                if change_import {
                    managed.import_policy = None;
                }
                if change_export {
                    managed.export_policy = None;
                }
                mgr.finish_notification_replacement(&key, id, managed, None);
            },
            !change_import && !change_export,
        )
        .await;
        rib_task.abort();
    }
}

impl PeerManager {
    /// Run a single-peer no-op rollback with an armed rollback RIB budget and
    /// return how far the deadline moved (excluding operator read service).
    pub(in crate::peer_manager) async fn rollback_read_drain_budget_advance(
        &mut self,
        addr: std::net::IpAddr,
    ) -> std::time::Duration {
        let peer = PeerKey::new(addr, None, None);
        let session_id = self.peers[&peer].session_id();
        let prior = CapturedResolvedPolicy {
            policy: ResolvedPeerPolicy {
                address: addr,
                interface: None,
                vrf: None,
                import_policy: None,
                export_policy: None,
            },
            session_id,
            changed_import: None,
            work: PriorPolicyWork {
                export_owner: None,
                import: PriorDirection {
                    unchanged: true,
                    pending: false,
                },
                export: PriorDirection {
                    unchanged: true,
                    pending: false,
                },
            },
            adj_rib_in_may_have_moved: false,
            known_down: true,
        };
        let mut ctx = context();
        let before = ctx.rollback.deadline();
        self.restore_resolved_policies(vec![prior], &mut ctx, false)
            .await
            .unwrap_or_else(|error| panic!("restore failed: {error}"));
        ctx.rollback.deadline().saturating_duration_since(before)
    }
}

fn restore_replacement(peer: PeerId) -> PeerExportPolicyReplacement {
    PeerExportPolicyReplacement {
        peer,
        export_policy: None,
        original_registration: None,
    }
}

#[test]
fn a_failed_refresh_after_a_restore_makes_the_rollback_ambiguous() {
    let mut ctx = context();
    ctx.install = rustbgpd_transport::ImportPolicyInstall::Restore;
    let address: IpAddr = "192.0.2.9".parse().unwrap();
    let failure = PolicyApplyFailure {
        code: RuntimeConfigPolicyFailureCode::RouteRefreshRejected,
        message: "refresh refused".to_string(),
        refresh_delivery_began: true,
    };
    assert!(ctx.fail_unrefreshed_restores(Ok(())).is_ok());
    assert!(ctx.restored_without_refresh(address, &failure));
    assert_eq!(ctx.unrefreshed_restores.len(), 1);
    assert!(ctx.unrefreshed_restores[0].contains("192.0.2.9"));

    let error = ctx
        .fail_unrefreshed_restores(Ok::<(), PolicySnapshotFailure>(()))
        .unwrap_err();
    assert_eq!(error.kind, PolicySnapshotFailureKind::CompensationAmbiguous);
    assert_eq!(
        error.code,
        RuntimeConfigPolicyFailureCode::RouteRefreshRejected
    );
    assert!(
        error
            .message
            .contains("the Route Refresh under the restored policy failed:")
    );
    assert!(error.message.contains("192.0.2.9: refresh refused"));

    let original = PolicySnapshotFailure::rejected_code(
        RuntimeConfigPolicyFailureCode::SessionApplyRejected,
        "original failure",
    );
    let error = ctx
        .fail_unrefreshed_restores(Err::<(), PolicySnapshotFailure>(original))
        .unwrap_err();
    assert_eq!(
        error.code,
        RuntimeConfigPolicyFailureCode::SessionApplyRejected
    );
    assert_eq!(error.kind, PolicySnapshotFailureKind::RejectedNoEffect);
    assert!(
        error
            .message
            .starts_with("original failure; the Route Refresh under the restored policy failed:")
    );
}

#[tokio::test]
async fn lost_and_refused_export_restores_are_told_apart() {
    for (fault, expected) in [
        (
            "dropped at once",
            RuntimeConfigPolicyFailureCode::RollbackBatchReplyLost,
        ),
        (
            "closed",
            RuntimeConfigPolicyFailureCode::RollbackBatchUnavailable,
        ),
        (
            "dropped",
            RuntimeConfigPolicyFailureCode::RollbackBatchReplyLost,
        ),
        (
            "rejected",
            RuntimeConfigPolicyFailureCode::RollbackBatchRejected,
        ),
        (
            "extra",
            RuntimeConfigPolicyFailureCode::RollbackBatchReplyLost,
        ),
    ] {
        let peer = PeerId::from_ipv4(std::net::Ipv4Addr::new(192, 0, 2, 1));
        let extra = PeerId::from_ipv4(std::net::Ipv4Addr::new(192, 0, 2, 9));
        let (rib_tx, mut rib_rx) = tokio::sync::mpsc::channel(1);
        let responder = tokio::spawn(async move {
            let Some(RibUpdate::RestorePeerExportPoliciesAuthoritatively { reply, .. }) =
                rib_rx.recv().await
            else {
                panic!("missing authoritative restore command");
            };
            if fault == "dropped at once" {
                return;
            }
            if fault == "closed" {
                drop(rib_rx);
                let _ = reply.send(Ok(vec![PeerExportPolicyRestoreReceipt::Deferred { peer }]));
                return;
            }
            let _ = reply.send(Ok(vec![PeerExportPolicyRestoreReceipt::Deferred { peer }]));
            let Some(RibUpdate::RestorePacedExportPolicies { reply, .. }) = rib_rx.recv().await
            else {
                panic!("missing paced restore command");
            };
            match fault {
                "dropped" => drop(reply),
                "rejected" => {
                    let _ = reply.send(Err(RibCommandError::internal("paced refused")));
                }
                "extra" => {
                    let _ = reply.send(Ok(rustbgpd_rib::PacedApplyOutcome {
                        pending: Vec::new(),
                        skipped: Vec::new(),
                        applied: 1,
                        restored_sessions: vec![peer, extra],
                        cost: None,
                    }));
                }
                _ => unreachable!(),
            }
        });
        let (enqueued, _enqueued_rx) = oneshot::channel();
        let (progress, _progress_rx) = tokio::sync::watch::channel(None);
        let result = restore_export_policies_in_rib(
            None,
            vec![rib_tx],
            vec![restore_replacement(peer)],
            vec![(0, String::new())],
            enqueued,
            progress,
        )
        .await;
        match result {
            Err(code) => assert_eq!(code, expected, "{fault}"),
            Ok(receipts) => panic!("{fault}: unexpected receipts {receipts:?}"),
        }
        responder.await.unwrap();
    }
}
