//! Session acknowledgement boundaries in cohort setup. All clients are
//! already registered: these are owner/component tests, not a reconnect race.
use super::*;
use crate::peer_manager::policy::PolicySnapshotFailureKind::{
    CompensationAmbiguous, FullyCompensated,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Answer {
    Ack,
    Drop,
    Late,
    Full,
    Closed,
    Refuse,
    DropThenExit,
    DropThenRefuse,
}

type Attempts = Arc<Mutex<Vec<(IpAddr, Option<PolicyChain>)>>>;

fn session(
    address: IpAddr,
    answer: Answer,
    attempts: Attempts,
) -> (PeerHandle, Arc<GenerationSessionCounters>) {
    let (tx, mut rx) = mpsc::channel(1);
    let weak = tx.downgrade();
    let counters = Arc::new(GenerationSessionCounters::default());
    let observed = Arc::clone(&counters);
    let task = tokio::spawn(async move {
        let mut updates = 0;
        while let Some(command) = rx.recv().await {
            match command {
                PeerCommand::QueryState { reply } => {
                    let first = observed.state_queries.fetch_add(1, Ordering::SeqCst) == 0;
                    if first && answer == Answer::Full {
                        // Occupy the only mailbox slot before answering cohort selection.
                        // NEW expires waiting for capacity; OLD gets the freed slot.
                        weak.upgrade()
                            .unwrap()
                            .try_send(PeerCommand::Start)
                            .unwrap();
                    }
                    let _ = reply.send(policy_test_peer_state(address, SessionState::Established));
                    if first && answer == Answer::Closed {
                        break;
                    }
                    if first && answer == Answer::Full {
                        tokio::time::sleep(PEER_POLICY_UPDATE_TIMEOUT * 3 / 2).await;
                    }
                }
                PeerCommand::UpdateExportPolicy {
                    policy, mut reply, ..
                } => {
                    updates += 1;
                    let chain = policy.map(|p| *p);
                    attempts.lock().unwrap().push((address, chain.clone()));
                    if (updates == 1 && answer == Answer::Refuse)
                        || (updates == 2 && answer == Answer::DropThenRefuse)
                    {
                        let _ = reply.send(Err(PeerCommandError::CommandFailed(
                            "refused export".into(),
                        )));
                        continue;
                    }
                    *observed.installed_export.lock().unwrap() = chain;
                    observed.export_installs.fetch_add(1, Ordering::SeqCst);
                    if updates == 1 {
                        match answer {
                            Answer::Drop | Answer::DropThenRefuse => continue,
                            Answer::DropThenExit => break,
                            Answer::Late => {
                                // Completion came after the manager stopped waiting for NEW.
                                reply.closed().await;
                                assert!(reply.send(Ok(())).is_err());
                                continue;
                            }
                            _ => {}
                        }
                    }
                    let _ = reply.send(Ok(()));
                }
                PeerCommand::Shutdown => break,
                PeerCommand::Start => {}
                other => panic!("unexpected session command: {other:?}"),
            }
        }
        Ok(())
    });
    (PeerHandle::from_parts(tx, task), counters)
}

async fn assert_fresh_exports(rig: &mut RealRib) {
    // A different prefix learned after rollback, not a cached announcement.
    let fresh = Prefix::V4(Ipv4Prefix {
        addr: Ipv4Addr::new(192, 0, 2, 0),
        len: 24,
    });
    rig.rib_tx
        .send(RibUpdate::RoutesReceived {
            peer: PeerId::from_addr(SOURCE),
            session_id: 9001,
            announced: vec![source_route(fresh, 64500)],
            withdrawn: vec![],
            flowspec_announced: vec![],
            flowspec_withdrawn: vec![],
            evpn_announced: vec![],
            evpn_withdrawn: vec![],
            validated_with: None,
        })
        .await
        .unwrap();
    rig.read_clients().await;
    for client in rig.clients.values() {
        assert_eq!(
            client.routes,
            BTreeMap::from([(ALLOWED, Some(10)), (fresh, Some(10))])
        );
    }
}

fn targets(rig: &RealRib) -> Vec<ResolvedPeerPolicy> {
    rig.candidate(20)
        .0
        .resolved_neighbors()
        .unwrap()
        .into_iter()
        .map(|resolved| ResolvedPeerPolicy {
            address: resolved.transport_config.remote_addr.ip(),
            interface: None,
            import_policy: resolved.import_policy,
            export_policy: resolved.export_policy,
        })
        .collect()
}

async fn check(index: usize, answer: Answer) {
    let peers = PAIR.map(addr);
    let target = peers[index];
    let attempts = Attempts::default();
    let mut rig =
        RealRib::with_sessions(PAIR.map(|p| member(p, MOVED, false, true)).to_vec(), |p| {
            session(
                p,
                if p == target { answer } else { Answer::Ack },
                Arc::clone(&attempts),
            )
        })
        .await;
    let targets = targets(&rig);
    let new = targets[index].export_policy.clone();
    let old = rig.harness.mgr.peers[&key(target)].export_policy.clone();
    assert_ne!(old, new);
    let failure = rig
        .harness
        .mgr
        .apply_resolved_policy_snapshot_classified(targets, true)
        .await
        .unwrap_err();
    let ended = matches!(answer, Answer::Closed | Answer::DropThenExit);
    let failed = ended || answer == Answer::DropThenRefuse;
    assert_eq!(
        failure.kind,
        if failed {
            CompensationAmbiguous
        } else {
            FullyCompensated
        },
        "{answer:?}: {failure:?}"
    );
    let cause = match answer {
        Answer::Drop | Answer::DropThenRefuse | Answer::DropThenExit => "dropped reply",
        Answer::Late | Answer::Full => "timed out",
        Answer::Closed => "session task exited",
        Answer::Refuse => "refused export",
        Answer::Ack => unreachable!(),
    };
    assert!(failure.message.contains(cause), "{failure:?}");

    // A closed mailbox never takes either command. A full one sees OLD only.
    let mut expected: Vec<_> = peers[..index].iter().map(|&p| (p, new.clone())).collect();
    if !matches!(answer, Answer::Full | Answer::Closed) {
        expected.push((target, new.clone()));
    }
    if !ended {
        expected.push((target, old.clone()));
    }
    expected.extend(peers[..index].iter().rev().map(|&p| (p, old.clone())));
    assert_eq!(*attempts.lock().unwrap(), expected, "{answer:?}");

    // The RIB reverses each same-chain batch: a single forward-order payload
    // means exactly one newest-first repair per member whose session took OLD.
    let include = !failed && answer != Answer::Refuse;
    let members = &peers[..index + usize::from(include)];
    let commands = rig.commands.lock().unwrap().clone();
    let batch: Vec<_> = commands
        .iter()
        .filter(|(k, _)| *k == "restore")
        .map(|(_, p)| p.as_slice())
        .collect();
    assert_eq!(
        batch,
        if members.is_empty() {
            vec![]
        } else {
            vec![members]
        },
        "{answer:?}"
    );
    assert!(
        rig.policy_commands().is_empty(),
        "no forward RIB commit or separate replacement"
    );
    for p in peers {
        let managed = &rig.harness.mgr.peers[&key(p)];
        let unconfirmed = p == target && failed;
        assert_eq!(managed.export_install_unknown, unconfirmed);
        assert_eq!(
            managed.pending_export_apply,
            unconfirmed && answer != Answer::Closed
        );
        assert!(!managed.pending_refresh && !managed.import_install_unknown);
        assert_eq!(managed.export_policy, old);
    }
    if !failed {
        let wrong = rig
            .differences_from_old("after cohort rollback", |_| false)
            .await;
        assert_no_differences("after cohort rollback", &wrong);
        assert_fresh_exports(&mut rig).await;
    } else if answer != Answer::Closed {
        assert_eq!(
            *rig.harness.counters[&target]
                .installed_export
                .lock()
                .unwrap(),
            new
        );
    }
    rig.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn missing_reply_restores_each_position_once_newest_first() {
    for index in 0..PAIR.len() {
        for answer in [Answer::Drop, Answer::Late] {
            Box::pin(check(index, answer)).await;
        }
    }
}

#[tokio::test(start_paused = true)]
async fn mailbox_admission_and_definite_refusal_keep_distinct_compensation() {
    for answer in [Answer::Full, Answer::Closed, Answer::Refuse] {
        Box::pin(check(1, answer)).await;
    }
}

#[tokio::test(start_paused = true)]
async fn missing_ack_then_failed_session_restore_is_not_clean() {
    for answer in [Answer::DropThenExit, Answer::DropThenRefuse] {
        Box::pin(check(1, answer)).await;
    }
}

#[tokio::test(start_paused = true)]
async fn combined_change_is_restored_in_the_rib_with_its_import_and_refresh() {
    let mut rig = RealRib::start_with(PAIR.map(|p| member(p, MOVED, true, true)).to_vec()).await;
    let target = addr(PAIR[1]);
    let mut change = targets(&rig);
    // Only the failing member changes both directions. Its lost export reply
    // still puts it in the shared restore, which reasserts both chains.
    change[1].import_policy = Some(deny_policy_chain());
    let counters = Arc::clone(&rig.harness.counters[&target]);
    counters.late_export_acks.store(1, Ordering::SeqCst);
    let failure = rig
        .harness
        .mgr
        .apply_resolved_policy_snapshot_classified(change, true)
        .await
        .unwrap_err();
    assert_eq!(failure.kind, FullyCompensated, "{failure:?}");
    assert!(
        failure
            .message
            .contains("export: update_export_policy timed out"),
        "{failure:?}"
    );
    let commands = rig.commands.lock().unwrap().clone();
    let restored: Vec<_> = commands
        .iter()
        .filter(|(k, _)| *k == "restore")
        .map(|(_, p)| p)
        .collect();
    assert_eq!(
        restored,
        [&PAIR[..2].iter().map(|p| addr(p)).collect::<Vec<_>>()]
    );
    assert_eq!(counters.import_installs.load(Ordering::SeqCst), 2);
    assert_eq!(counters.route_refreshes.load(Ordering::SeqCst), 1);
    assert!(!rig.harness.mgr.peers[&key(target)].pending_refresh);
    let wrong = rig
        .differences_from_old("combined reassert", |_| false)
        .await;
    assert_no_differences("combined reassert", &wrong);
    rig.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn missing_ack_during_restore_never_reinstalls_the_candidate() {
    let mut rig = RealRib::start_with(PAIR.map(|p| member(p, MOVED, false, true)).to_vec()).await;
    let change = targets(&rig);
    let priors = rig
        .harness
        .mgr
        .apply_resolved_policy_snapshot_classified(change.clone(), true)
        .await
        .unwrap();
    rig.commands.lock().unwrap().clear();
    let target = addr(PAIR[1]);
    rig.harness.counters[&target]
        .late_export_acks
        .store(1, Ordering::SeqCst);
    let failure = rig
        .harness
        .mgr
        .restore_resolved_policy_snapshot(priors.clone(), true, OperatorReadAdmission::Served)
        .await
        .unwrap_err();
    assert_eq!(failure.kind, CompensationAmbiguous);
    assert!(
        failure
            .message
            .contains("restore failed and is not unwound"),
        "{failure:?}"
    );
    for (index, p) in PAIR.map(addr).into_iter().enumerate() {
        let c = &rig.harness.counters[&p];
        assert_eq!(
            c.export_installs.load(Ordering::SeqCst),
            if index < 2 { 2 } else { 1 }
        );
        let installed = if index < 2 {
            &priors[index]
        } else {
            &change[index]
        };
        assert_eq!(*c.installed_export.lock().unwrap(), installed.export_policy);
        assert_eq!(
            rig.harness.mgr.peers[&key(p)].export_install_unknown,
            p == target
        );
    }
    assert!(
        !rig.commands
            .lock()
            .unwrap()
            .iter()
            .any(|(k, _)| matches!(*k, "restore" | "replace"))
    );
    rig.shutdown().await;
}

type HeldRestore = (
    Vec<rustbgpd_rib::PeerExportPolicyRestoreReceipt>,
    oneshot::Sender<Result<Vec<rustbgpd_rib::PeerExportPolicyRestoreReceipt>, RibCommandError>>,
);

fn hold_restore_receipts(
    rig: &mut RealRib,
    expected: &'static [&'static str],
) -> (mpsc::Receiver<HeldRestore>, tokio::task::JoinHandle<()>) {
    let (tx, mut rx) = mpsc::channel(16);
    let downstream = std::mem::replace(&mut rig.harness.mgr.rib_tx, tx);
    let (held, release) = mpsc::channel(1);
    let relay = tokio::spawn(async move {
        while let Some(command) = rx.recv().await {
            if let RibUpdate::RestorePeerExportPoliciesAuthoritatively {
                replacements,
                reply,
            } = command
            {
                assert_eq!(
                    replacements
                        .iter()
                        .map(|r| r.peer.addr())
                        .collect::<Vec<_>>(),
                    expected.iter().map(|p| addr(p)).collect::<Vec<_>>()
                );
                let (to_relay, read) = oneshot::channel();
                downstream
                    .send(RibUpdate::RestorePeerExportPoliciesAuthoritatively {
                        replacements,
                        reply: to_relay,
                    })
                    .await
                    .unwrap();
                held.send((
                    read.await.unwrap().expect("the RIB handled the restore"),
                    reply,
                ))
                .await
                .unwrap();
            } else if downstream.send(command).await.is_err() {
                break;
            }
        }
    });
    (release, relay)
}

/// P resumes after missing both forward probes but before Q's OLD
/// receipt reaches the manager. A state answer isn't a Route Refresh.
#[tokio::test(start_paused = true)]
async fn recovery_before_a_siblings_restore_receipt_preserves_refresh_debt() {
    let (q, p) = (addr(PAIR[0]), addr(REFRESHED));
    let mut rig = RealRib::registered(
        vec![
            member(PAIR[0], MOVED, false, true),
            member(REFRESHED, KEPT, true, true),
        ],
        generation_session,
    )
    .await;
    let (mut held, relay) = hold_restore_receipts(&mut rig, &[PAIR[0]]);
    // Leave P owing a refresh under its installed import chain. The next
    // generation changes only Q, which sorts before the retry of P.
    rig.fail_refresh(PeerCommandError::SendFailed("writer refused".into()));
    let h = &mut rig.harness;
    let partial = h
        .mgr
        .set_honor_graceful_shutdown(true, None)
        .await
        .unwrap_err();
    assert_eq!(partial.failed.len(), 1);
    assert!(h.mgr.peers[&key(p)].pending_refresh);
    let mut candidate = h.mgr.current_config.clone();
    candidate.neighbors[0].export_policy_chain = vec!["guard".into()];
    let session = h.counters[&p].clone();
    let queries = session.state_queries.load(Ordering::SeqCst);
    let refreshes = session.route_refreshes.load(Ordering::SeqCst);
    let original = h.mgr.peers[&key(p)].handle().commands_sender();
    let (resume, wait) = oneshot::channel();
    *session.resume_state_query.lock().unwrap() = Some(wait);

    let mut apply = Box::pin(h.apply(&candidate));
    let (receipts, reply) = tokio::select! {
        result = &mut apply => panic!("settled without Q's restore: {result:?}"),
        receipt = held.recv() => receipt.unwrap(),
    };
    assert!(matches!(receipts.as_slice(),
        [rustbgpd_rib::PeerExportPolicyRestoreReceipt::Restored { peer, .. }] if peer.addr() == q));
    resume.send(()).unwrap();
    let fresh = PeerHandle::query_state_outcome_with(original.clone(), PEER_QUERY_TIMEOUT).await;
    assert!(
        matches!(fresh, rustbgpd_transport::StateQueryOutcome::State(state) if state.fsm_state == SessionState::Established)
    );
    assert_eq!(session.state_queries.load(Ordering::SeqCst), queries + 3);
    reply.send(Ok(receipts)).unwrap();
    let outcome = apply.await;
    assert!(
        matches!(&outcome, ReloadGenerationOutcome::FullyCompensated(CompensatedGeneration { error: reason, .. }) if reason.contains("policy_state_retry_exhausted")),
        "{outcome:?}"
    );
    assert_eq!(session.route_refreshes.load(Ordering::SeqCst), refreshes);
    assert!(original.same_channel(&h.mgr.peers[&key(p)].handle().commands_sender()));
    for (peer, med) in [(p, 5), (q, 10)] {
        let managed = &h.mgr.peers[&key(peer)];
        assert_eq!(
            (managed.pending_refresh, managed.pending_export_apply),
            (peer == p, false)
        );
        let client = rig.clients.get_mut(&peer).unwrap();
        client.drain();
        assert_eq!(client.routes, BTreeMap::from([(ALLOWED, Some(med))]));
    }
    assert!(rig.clients[&q].sent.contains(&(ALLOWED, Some(1))));
    rig.shutdown().await;
    relay.await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn a_late_rib_restore_receipt_cannot_turn_the_failure_clean() {
    let mut rig = RealRib::start_with(PAIR.map(|p| member(p, MOVED, false, true)).to_vec()).await;
    let change = targets(&rig);
    rig.harness.counters[&addr(PAIR[1])]
        .late_export_acks
        .store(1, Ordering::SeqCst);
    let (mut release, relay) = hold_restore_receipts(&mut rig, &PAIR[..2]);
    let failure = rig
        .harness
        .mgr
        .apply_resolved_policy_snapshot_classified(change, true)
        .await
        .unwrap_err();
    assert_eq!(failure.kind, CompensationAmbiguous);
    assert_eq!(failure.code, rustbgpd_api::runtime_config_settlement::RuntimeConfigPolicyFailureCode::RollbackBatchTimeout);
    let (receipt, reply) = release.recv().await.unwrap();
    reply
        .send(Ok(receipt))
        .expect("the detached restore still owns its reply");
    let wrong = rig
        .differences_from_old("late RIB restore", |m| PAIR[..2].contains(&m.address))
        .await;
    assert_no_differences("late RIB restore", &wrong);
    for p in PAIR.map(addr) {
        let managed = &rig.harness.mgr.peers[&key(p)];
        assert!(!managed.pending_refresh && !managed.export_install_unknown);
    }
    rig.shutdown().await;
    relay.await.unwrap();
}

/// Start the transaction with one registered writer already on NEW. This
/// tests the repair postcondition, not how registration could get there.
#[tokio::test(start_paused = true)]
async fn dropped_reply_restores_an_already_changed_writer() {
    let target = addr(PAIR[1]);
    let mut rig = RealRib::with_sessions(
        PAIR[..2]
            .iter()
            .map(|&p| member(p, MOVED, false, true))
            .collect(),
        |p| {
            session(
                p,
                if p == target {
                    Answer::Drop
                } else {
                    Answer::Ack
                },
                Attempts::default(),
            )
        },
    )
    .await;
    let change = targets(&rig);
    let new = &change[1].export_policy;
    let peer_key = key(target);
    let peer = rig.harness.mgr.rib_peer_of(&peer_key);
    let old = rig.harness.mgr.peers[&peer_key].export_policy.clone();
    assert_ne!(&old, new);
    let (reply, done) = oneshot::channel();
    rig.rib_tx
        .send(RibUpdate::ReplacePeerExportPolicy {
            peer,
            expected_registration: None,
            export_policy: new.clone(),
            reply,
        })
        .await
        .unwrap();
    done.await.unwrap().unwrap();
    rig.read_clients().await;
    assert_eq!(
        rib_installed_export_chain(&rig.rib_tx, peer).await,
        new.as_ref().map(PolicyChain::compiled_shared)
    );
    assert_eq!(
        rig.clients[&target].routes,
        BTreeMap::from([(ALLOWED, Some(20))])
    );
    assert_eq!(rig.harness.mgr.peers[&peer_key].export_policy, old);

    let failure = rig
        .harness
        .mgr
        .apply_resolved_policy_snapshot_classified(change, true)
        .await
        .unwrap_err();
    assert_eq!(failure.kind, FullyCompensated, "{failure:?}");
    assert!(failure.message.contains("dropped reply"), "{failure:?}");
    let managed = &rig.harness.mgr.peers[&peer_key];
    assert!(!managed.pending_refresh && !managed.pending_export_apply);
    assert!(!managed.export_install_unknown);
    let wrong = rig
        .differences_from_old("already changed writer", |_| false)
        .await;
    // Check both the readvertised and a newly learned prefix on the same
    // receiver; neither may still use the writer's pre-repair MED 20.
    assert_fresh_exports(&mut rig).await;
    assert_no_differences("already changed writer", &wrong);
    rig.shutdown().await;
}
