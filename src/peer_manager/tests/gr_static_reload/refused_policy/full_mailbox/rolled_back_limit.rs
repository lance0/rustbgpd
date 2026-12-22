//! A second Established session refuses its first hot edit while holding an
//! UPDATE. Only a breach of the surviving bounds may keep the first peer down.
use super::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Breach {
    DuringPolicyWalk,
    AfterWalk,
    AlreadyStopped,
    BothBounds,
    PolicyRefused,
    StrictBfd,
    FailedStart,
    Disable,
    AggregateApi,
}

fn resolved(config: &Config, index: usize) -> PeerManagerNeighborConfig {
    PeerManager::peer_manager_config_from_resolved(
        config.resolve_neighbor(&config.neighbors[index]).unwrap(),
        false,
    )
}

// Give the second TCP session a separate admission queue so we can stop
// its next UPDATE without also blocking the first session's PeerDown.
async fn refusing_session(f: &mut Retained) -> (TcpStream, mpsc::Sender<RibUpdate>) {
    let (mailbox, mut queue) = mpsc::channel(16);
    let rib = f.rib_tx.clone();
    tokio::spawn(async move {
        while let Some(update) = queue.recv().await {
            if rib.send(update).await.is_err() {
                break;
            }
        }
    });
    f.mgr.rib_tx = mailbox.clone();
    let config = resolved(&f.mgr.current_config, 1);
    f.mgr.add_peer(config, false).await.unwrap();
    let mut open = graceful_open(SOURCE_ASN);
    open.capabilities.push(Capability::RouteRefresh);
    let (session, _) = establish_peer_with(&mut f.mgr, SIBLING, open).await;
    f.mgr.rib_tx = f.rib_tx.clone();
    (session, mailbox)
}

async fn expect_cease(source: &mut TcpStream, bound: u8) {
    let mut buf = BytesMut::new();
    loop {
        if let Message::Notification(close) = read_bgp_message(source, &mut buf).await {
            assert_eq!(close.code, rustbgpd_wire::NotificationCode::Cease);
            // With notification GR, Hard Reset wraps the Cease/1.
            let data = if close.subcode == 9 {
                assert_eq!(&close.data[..2], &[6, 1]);
                &close.data[2..]
            } else {
                assert_eq!(close.subcode, 1);
                &close.data[..]
            };
            if bound == 0 {
                assert!(data.is_empty(), "aggregate Cease has no family data");
            } else {
                assert_eq!(data, &[0, 1, 1, 0, 0, 0, bound]);
            }
            break;
        }
    }
}

// The restore reaches the real session. Stop fills the last slot after it;
// only the recovery Start has to race the bounded admission deadline.
fn block_start(mgr: &mut PeerManager) -> oneshot::Sender<()> {
    let peer = key(SOURCE);
    let real = mgr.peers[&peer].handle().commands_sender();
    let (relay, mut rx) = mpsc::channel(1);
    let (release, released) = oneshot::channel();
    let task = tokio::spawn(async move {
        let mut wait = Some(released);
        while let Some(cmd) = rx.recv().await {
            let restore = matches!(&cmd, PeerCommand::UpdateRuntimeConfig { config, .. }
                if config.max_prefixes_received_ipv4 == Some(2));
            real.send(cmd).await.unwrap();
            if restore {
                let _ = wait.take().unwrap().await;
            }
        }
        Ok(())
    });
    let session = mgr.peers[&peer].session_id();
    let _real = mgr
        .peers
        .replace_handle(&peer, PeerHandle::from_parts(relay, task), session);
    release
}

async fn refuse(f: &mut Retained, case: Breach, initial: &Config) -> String {
    if case == Breach::AggregateApi {
        let mut definition =
            crate::policy_admin::config_peer_group_to_api(&initial.peer_groups["edge"]);
        definition.max_prefixes = Some(1);
        let outcome = api_pairing::set_peer_group(f, definition).await;
        let OwnedCatalogMutationOutcome::FullyCompensated(
            CatalogMutationError::FailedPrecondition(reason),
        ) = outcome
        else {
            panic!("expected clean group rollback: {outcome:?}");
        };
        return reason;
    }
    let mut candidate = initial.clone();
    candidate.neighbors[0].max_prefixes_received_ipv4_unicast = Some(1);
    if matches!(case, Breach::DuringPolicyWalk | Breach::PolicyRefused) {
        candidate.neighbors[0].import_policy_chain = vec!["deny-all".into()];
    }
    if case == Breach::PolicyRefused {
        candidate.neighbors[1].import_policy_chain = vec!["deny-all".into()];
    } else {
        candidate.neighbors[1].max_prefixes = Some(100);
    }
    let actions = plan_reload_peer_actions(initial, &candidate).unwrap();
    let outcome = f
        .mgr
        .apply_reload_generation(candidate, actions, PreparedDatasetGeneration::default())
        .await;
    let ReloadGenerationOutcome::FullyCompensated(reason) = outcome else {
        panic!("expected clean generation rollback: {outcome:?}");
    };
    reason
}

async fn check_rollback(case: Breach) {
    let mut initial = load_test_config(GROUP_RELOAD_TOML);
    initial.neighbors[0].max_prefixes_received_ipv4_unicast = Some(2);
    let (mgr, rib, task) = manager_with_rib_for(initial.clone());
    let mut open = graceful_open(SOURCE_ASN);
    open.capabilities.push(Capability::RouteRefresh);
    let (mut f, mut source) = Box::pin(established_source_on(
        mgr,
        rib,
        task,
        resolved(&initial, 0),
        open,
    ))
    .await;
    let (mut sibling, mailbox) = Box::pin(refusing_session(&mut f)).await;
    let peer = key(SOURCE);
    if case != Breach::BothBounds {
        send_bgp_message(&mut source, &peer_update(MARKER, None)).await;
        await_loc_rib_count(&f.rib_tx, 2).await;
    }
    if case == Breach::AlreadyStopped {
        send_bgp_message(&mut source, &peer_update(HELD, None)).await;
        expect_cease(&mut source, 2).await;
        f.mgr.drain_ready_session_notifications(None).await;
        assert!(!f.mgr.peers[&peer].enabled);
    }
    let prior_incident = f.mgr.max_prefix_latches.get(&peer).map(|l| l.generation);
    let (desired_tx, _desired) = watch::channel(crate::bfd_runtime::BfdRuntimeConfig::default());
    if case == Breach::StrictBfd {
        // Already established; restoring the old strict membership must
        // require a fresh BFD Up before the manager sends another Start.
        let (_states, state_rx) = crate::bfd_runtime::state_change_channel();
        f.mgr = f.mgr.with_bfd_coupling(
            desired_tx,
            state_rx,
            HashMap::from([(
                SOURCE,
                crate::peer_manager::tests::bfd::bfd_params(SOURCE, true),
            )]),
        );
    }
    let release = (case == Breach::FailedStart).then(|| block_start(&mut f.mgr));
    let (commands, rx) = mpsc::channel(1);
    f.mgr.rx = rx;
    let (reply, disabled) = oneshot::channel();
    let slots = mailbox.reserve_many(mailbox.max_capacity()).await.unwrap();
    send_bgp_message(&mut sibling, &peer_update(LATER, None)).await;
    until_held(&f.mgr, "channel_full").await;
    let gate = stop_peer_at(&mut f.mgr, SIBLING, |command| {
        matches!(
            command,
            PeerCommand::UpdateRuntimeConfig { .. } | PeerCommand::UpdateImportPolicy { .. }
        )
    });
    let (reason, ()) = tokio::join!(Box::pin(refuse(&mut f, case, &initial)), async {
        gate.reached.await.expect("second session reached its edit");
        if case == Breach::BothBounds {
            send_bgp_message(&mut source, &announce(HELD, 2)).await;
        }
        if case == Breach::AggregateApi {
            // Aggregate enforcement waits for the next UPDATE. Re-announce
            // one of the two accepted prefixes without changing the count.
            send_bgp_message(&mut source, &peer_update(MARKER, None)).await;
            expect_cease(&mut source, 0).await;
        } else if case != Breach::AlreadyStopped {
            expect_cease(&mut source, 1).await;
        }
        if case == Breach::Disable {
            commands
                .send(PeerManagerCommand::DisablePeer {
                    peer: key(SOURCE),
                    reason: None,
                    reply,
                })
                .await
                .unwrap();
        }
        gate.release.send(()).unwrap();
    });
    drop(slots);
    if let Some(release) = release {
        release.send(()).unwrap();
    }
    assert!(
        reason.contains("127.0.0.9") && reason.contains("pending RIB admission"),
        "{reason}"
    );
    assert_eq!(f.mgr.current_config, initial);
    if case == Breach::Disable {
        // Mutations queue on the actor's command lane, not the policy
        // walk's read lane. Dispatch the disable queued during rollback.
        let cmd = f.mgr.rx.try_recv().unwrap();
        let _ = Box::pin(f.mgr.dispatch_command(cmd)).await;
        disabled.await.unwrap().unwrap();
    }
    f.mgr.drain_ready_session_notifications(None).await;
    check_settlement(&mut f, case, &reason, &initial, prior_incident).await;
    f.rib_task.abort();
}

async fn check_settlement(
    f: &mut Retained,
    case: Breach,
    reason: &str,
    initial: &Config,
    prior_incident: Option<u64>,
) {
    let peer = key(SOURCE);
    let managed = &f.mgr.peers[&peer];
    assert_eq!(managed.import_policy, resolved(initial, 0).import_policy);
    assert_eq!(managed.transport_config.max_prefixes_received_ipv4, Some(2));
    let state = managed.handle().query_state().await.unwrap();
    assert!(
        state
            .max_prefix
            .scopes
            .iter()
            .any(|s| s.family == "ipv4_unicast" && s.stage == "received" && s.limit == 2)
    );
    let latch = f.mgr.max_prefix_latches.get(&peer);
    match case {
        Breach::AlreadyStopped => {
            assert_eq!(latch.unwrap().generation, prior_incident.unwrap());
            assert!(!managed.enabled);
        }
        Breach::BothBounds => {
            assert!(latch.unwrap().error.contains("3 received"));
            assert!(!managed.enabled);
        }
        Breach::StrictBfd => {
            assert!(managed.enabled && latch.is_none());
            assert!(f.mgr.bfd_withholding(&SOURCE));
            assert_eq!(state.fsm_state, SessionState::Idle);
            assert!(
                reason.contains("127.0.0.7 stopped by rolled-back limit, re-enabled pending BFD"),
                "{reason}"
            );
        }
        Breach::FailedStart => {
            assert!(!managed.enabled);
            assert!(latch.unwrap().deadline.is_none());
            assert!(
                reason.contains("127.0.0.7 settings restored")
                    && reason.contains("remains disabled")
                    && reason.contains("rbgp neighbor 127.0.0.7 enable"),
                "{reason}"
            );
        }
        Breach::Disable => {
            assert!(!managed.enabled && latch.is_none());
            assert_eq!(state.fsm_state, SessionState::Idle);
        }
        Breach::DuringPolicyWalk
        | Breach::AfterWalk
        | Breach::PolicyRefused
        | Breach::AggregateApi => {
            assert!(
                reason.contains("127.0.0.7 stopped by rolled-back limit, restart requested"),
                "{reason}"
            );
            if case == Breach::AggregateApi {
                assert_eq!(managed.transport_config.max_prefixes, None);
            }
            assert!(
                managed.enabled && latch.is_none(),
                "{case:?}: the restored limit permits both prefixes; reconnect must not require an operator enable"
            );
            let (_socket, _) = establish_source_with(&mut f.mgr, graceful_open(SOURCE_ASN)).await;
        }
    }
}

#[tokio::test]
async fn policy_walk_handles_the_notice_before_rollback() {
    Box::pin(check_rollback(Breach::DuringPolicyWalk)).await;
}

#[tokio::test]
async fn outer_loop_handles_the_notice_after_rollback() {
    Box::pin(check_rollback(Breach::AfterWalk)).await;
}

#[tokio::test]
async fn rollback_keeps_an_earlier_shutdown() {
    Box::pin(check_rollback(Breach::AlreadyStopped)).await;
}

#[tokio::test]
async fn rollback_keeps_a_shutdown_over_both_bounds() {
    Box::pin(check_rollback(Breach::BothBounds)).await;
}

#[tokio::test]
async fn policy_refusal_before_the_knob_step_restores_permission() {
    Box::pin(check_rollback(Breach::PolicyRefused)).await;
}

#[tokio::test]
async fn strict_bfd_still_holds_the_reenabled_peer() {
    Box::pin(check_rollback(Breach::StrictBfd)).await;
}

#[tokio::test]
async fn a_failed_start_reports_the_stopped_peer_without_fencing() {
    Box::pin(check_rollback(Breach::FailedStart)).await;
}

#[tokio::test]
async fn an_operator_disable_during_the_reload_wins() {
    Box::pin(check_rollback(Breach::Disable)).await;
}

#[tokio::test]
async fn set_peer_group_undoes_an_aggregate_shutdown() {
    Box::pin(check_rollback(Breach::AggregateApi)).await;
}
