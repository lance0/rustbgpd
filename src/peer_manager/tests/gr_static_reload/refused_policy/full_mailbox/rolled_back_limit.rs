//! A second Established session refuses its first hot edit while holding an
//! UPDATE. The rejection must distinguish a restart from a latched shutdown.
use super::*;
use crate::peer_manager::generation::CompensatedGeneration;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Breach {
    DuringPolicyWalk,
    AfterWalk,
    AlreadyStopped,
    QueuedBeforeCapture,
    BeforeInstall,
    BothBounds,
    PolicyRefused,
    StrictBfd,
    FailedStart,
    TimedStart,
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
    refuse_generation(f, initial, candidate).await
}

async fn refuse_generation(f: &mut Retained, initial: &Config, candidate: Config) -> String {
    let actions = plan_reload_peer_actions(initial, &candidate).unwrap();
    let outcome = f
        .mgr
        .apply_reload_generation(candidate, actions, PreparedDatasetGeneration::default())
        .await;
    let ReloadGenerationOutcome::FullyCompensated(CompensatedGeneration { error: reason, .. }) =
        outcome
    else {
        panic!("expected clean generation rollback: {outcome:?}");
    };
    reason
}

async fn sessions(initial: &Config) -> (Retained, TcpStream, TcpStream, mpsc::Sender<RibUpdate>) {
    let (mgr, rib, task) = manager_with_rib_for(initial.clone());
    let mut open = graceful_open(SOURCE_ASN);
    open.capabilities.push(Capability::RouteRefresh);
    let (mut f, source) = Box::pin(established_source_on(
        mgr,
        rib,
        task,
        resolved(initial, 0),
        open,
    ))
    .await;
    let (sibling, mailbox) = Box::pin(refusing_session(&mut f)).await;
    (f, source, sibling, mailbox)
}

/// A peer without Route Refresh already supplied both routes. A later
/// neighbor refuses the edit after the first peer replayed its kept input.
#[tokio::test]
async fn refused_generation_keeps_the_prefix_waiting_for_a_slot() {
    for received in [None, Some(1)] {
        let mut initial = load_test_config(GROUP_RELOAD_TOML);
        initial.neighbors[0].retain_pre_policy = Some(true);
        initial.neighbors[0].max_prefix_action = Some("block".into());
        initial.neighbors[0].max_prefixes_ipv4_unicast = Some(1);
        let (mgr, rib, task) = manager_with_rib_for(initial.clone());
        let (mut f, mut source) = Box::pin(established_source_on(
            mgr,
            rib,
            task,
            resolved(&initial, 0),
            graceful_open(SOURCE_ASN),
        ))
        .await;
        let (mut sibling, mailbox) = Box::pin(refusing_session(&mut f)).await;
        let commands = f.mgr.peers[&key(SOURCE)].handle().commands_sender();
        let kept = async || {
            let (reply, answer) = oneshot::channel();
            commands
                .send(PeerCommand::ListPrePolicyRoutes {
                    afi: None,
                    after: None,
                    page_size: 10,
                    reply,
                })
                .await
                .unwrap();
            answer.await.unwrap().routes.len()
        };
        send_bgp_message(&mut source, &peer_update(MARKER, None)).await;
        tokio::time::timeout(Duration::from_secs(3), async {
            while kept().await != 2 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert_eq!(loc_rib_count(&f.rib_tx).await, 1);

        let slots = mailbox.reserve_many(mailbox.max_capacity()).await.unwrap();
        send_bgp_message(&mut sibling, &peer_update(LATER, None)).await;
        until_held(&f.mgr, "channel_full").await;
        let mut next = initial.clone();
        next.neighbors[0].max_prefixes_received_ipv4_unicast = received;
        next.neighbors[0].import_policy_chain = vec!["deny-all".into()];
        next.neighbors[1].max_prefixes = Some(100);
        let actions = plan_reload_peer_actions(&initial, &next).unwrap();
        let gate = stop_peer_at(&mut f.mgr, SIBLING, |cmd| {
            matches!(cmd, PeerCommand::UpdateRuntimeConfig { .. })
        });
        let (outcome, ()) = tokio::join!(
            Box::pin(f.mgr.apply_reload_generation(
                next,
                actions,
                PreparedDatasetGeneration::default()
            )),
            async {
                gate.reached.await.unwrap();
                f.observer.await_withdrawn(prefix()).await;
                gate.release.send(()).unwrap();
            }
        );
        drop(slots);
        assert!(
            matches!(outcome, ReloadGenerationOutcome::FullyCompensated(_)),
            "{outcome:?}"
        );
        await_loc_rib_count(&f.rib_tx, 2).await;
        let remaining = kept().await;
        f.rib_task.abort();
        assert_eq!(remaining, 2, "trial cap {received:?}: {outcome:?}");
    }
}

async fn check_rollback(case: Breach) {
    let mut initial = load_test_config(GROUP_RELOAD_TOML);
    initial.neighbors[0].max_prefixes_received_ipv4_unicast = Some(2);
    if case == Breach::TimedStart {
        initial.neighbors[0].max_prefix_restart_seconds = std::num::NonZeroU32::new(30);
    }
    let (mut f, mut source, mut sibling, mailbox) = Box::pin(sessions(&initial)).await;
    let peer = key(SOURCE);
    if case != Breach::BothBounds {
        send_bgp_message(&mut source, &peer_update(MARKER, None)).await;
        await_loc_rib_count(&f.rib_tx, 2).await;
    }
    if matches!(case, Breach::AlreadyStopped | Breach::QueuedBeforeCapture) {
        send_bgp_message(&mut source, &peer_update(HELD, None)).await;
        expect_cease(&mut source, 2).await;
    }
    if case == Breach::AlreadyStopped {
        f.mgr.drain_ready_session_notifications(None).await;
        assert!(!f.mgr.peers[&peer].enabled);
    }
    let prior_incident = f.mgr.max_prefix_latches.get(&peer).map(|l| l.generation);
    let (desired_tx, _desired) = watch::channel(crate::bfd_runtime::BfdRuntimeConfig::default());
    if case == Breach::StrictBfd {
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
    let release =
        matches!(case, Breach::FailedStart | Breach::TimedStart).then(|| block_start(&mut f.mgr));
    let before_install = (case == Breach::BeforeInstall).then(|| {
        stop_peer_at(&mut f.mgr, SOURCE, |cmd| {
            matches!(cmd, PeerCommand::UpdateRuntimeConfig { .. })
        })
    });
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
    let (reason, ()) = tokio::join!(
        Box::pin(refuse(&mut f, case, &initial)),
        drive_breach(case, &mut source, before_install, gate, commands, reply)
    );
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

async fn drive_breach(
    case: Breach,
    source: &mut TcpStream,
    before_install: Option<Gate>,
    gate: Gate,
    commands: mpsc::Sender<PeerManagerCommand>,
    reply: oneshot::Sender<Result<(), rustbgpd_api::peer_types::PeerLifecycleError>>,
) {
    if let Some(first) = before_install {
        // Capture is complete but transport still enforces the old bound.
        first.reached.await.unwrap();
        send_bgp_message(source, &peer_update(HELD, None)).await;
        expect_cease(source, 2).await;
        first.release.send(()).unwrap();
    }
    gate.reached.await.expect("second session reached its edit");
    if case == Breach::BothBounds {
        send_bgp_message(source, &announce(HELD, 2)).await;
    }
    if case == Breach::AggregateApi {
        // Aggregate enforcement waits for the next UPDATE. Re-announce
        // one of the two accepted prefixes without changing the count.
        send_bgp_message(source, &peer_update(MARKER, None)).await;
        expect_cease(source, 0).await;
    } else if !matches!(
        case,
        Breach::AlreadyStopped | Breach::QueuedBeforeCapture | Breach::BeforeInstall
    ) {
        expect_cease(source, 1).await;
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
            assert!(!reason.contains("127.0.0.7 stopped"), "{reason}");
        }
        Breach::QueuedBeforeCapture | Breach::BeforeInstall | Breach::BothBounds => {
            let bound = if case == Breach::BothBounds { 1 } else { 2 };
            assert!(
                latch
                    .unwrap()
                    .error
                    .contains(&format!("3 received, bound {bound}"))
            );
            assert!(!managed.enabled);
            assert_stopped(reason, &format!("Ipv4/Unicast: 3 received, bound {bound}"));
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
        Breach::FailedStart | Breach::TimedStart => {
            assert!(!managed.enabled);
            let deadline = latch.unwrap().deadline;
            assert_eq!(deadline.is_some(), case == Breach::TimedStart);
            assert_eq!(deadline, f.mgr.max_prefix_restart_wake());
            if let Some(deadline) = deadline {
                assert!(reason.contains("timed restart still scheduled"), "{reason}");
                tokio::time::pause();
                tokio::time::advance(deadline - tokio::time::Instant::now()).await;
                f.mgr.handle_due_max_prefix_restarts().await;
                assert!(f.mgr.peers[&peer].enabled);
                assert!(!f.mgr.max_prefix_latches.contains_key(&peer));
            }
            assert_stopped(reason, "Ipv4/Unicast: 2 received, bound 1");
            assert!(reason.contains("restart failed"), "{reason}");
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

fn assert_stopped(reason: &str, detail: &str) {
    assert!(
        reason.contains("127.0.0.7 stopped by its prefix limit during this change")
            && reason.contains(detail)
            && reason.contains("remains disabled")
            && reason.contains("rbgp neighbor 127.0.0.7 enable")
            && !reason.contains("rolled-back limit"),
        "{reason}"
    );
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Widen {
    PolicyOnly,
    Joint,
    GroupAggregate,
    BothPermit,
    OldQueued,
    OldDuringChange,
}

async fn refuse_widening(f: &mut Retained, initial: &Config, case: Widen) -> String {
    if case == Widen::GroupAggregate {
        let mut definition =
            crate::policy_admin::config_peer_group_to_api(&initial.peer_groups["edge"]);
        definition.import_policy_chain = vec!["permit-all".into()];
        let outcome = api_pairing::set_peer_group(f, definition).await;
        let OwnedCatalogMutationOutcome::FullyCompensated(CatalogMutationError::Internal(reason)) =
            outcome
        else {
            panic!("expected clean group policy rollback: {outcome:?}");
        };
        assert!(reason.starts_with("policy_preflight_rejected;"), "{reason}");
        return reason;
    }
    let mut candidate = initial.clone();
    candidate.neighbors[0].import_policy_chain = vec!["permit-all".into()];
    if case == Widen::Joint {
        candidate.neighbors[0].max_prefixes_ipv4_unicast = Some(1);
    }
    candidate.neighbors[1].max_prefixes = Some(100);
    refuse_generation(f, initial, candidate).await
}

async fn answer_refresh(source: &mut TcpStream, case: Widen) {
    let mut buf = BytesMut::new();
    while !matches!(
        read_bgp_message(source, &mut buf).await,
        Message::RouteRefresh(_)
    ) {}
    // One UPDATE can cross both the new and the old limit. The
    // count alone cannot prove which routes the old policy denies.
    let response = match case {
        Widen::Joint => announce(HELD, 2),
        Widen::BothPermit => peer_update(MARKER, None),
        _ => peer_update(HELD, None),
    };
    send_bgp_message(source, &response).await;
    expect_cease(source, u8::from(case != Widen::GroupAggregate)).await;
}

async fn check_widening(case: Widen) {
    let bound = match case {
        Widen::Joint => Some(2),
        Widen::GroupAggregate => None,
        _ => Some(1),
    };
    let mut initial = import_pairing::config(bound, "shutdown", "deny-target");
    if case == Widen::GroupAggregate {
        initial.neighbors[0].max_prefixes = Some(1);
    }
    initial.neighbors[0].max_prefix_restart_seconds = std::num::NonZeroU32::new(60);
    let (mut f, mut source, mut sibling, mailbox) = Box::pin(sessions(&initial)).await;
    let peer = key(SOURCE);
    // The old policy accepts the fixture's first route but not this one.
    send_bgp_message(&mut source, &peer_update(HELD, None)).await;
    let handle = f.mgr.peers[&peer].handle();
    while handle
        .query_state()
        .await
        .unwrap()
        .import_policy_routes_denied
        == 0
    {
        tokio::task::yield_now().await;
    }
    assert_eq!(loc_rib_count(&f.rib_tx).await, 1);
    let slots = mailbox.reserve_many(mailbox.max_capacity()).await.unwrap();
    send_bgp_message(&mut sibling, &peer_update(LATER, None)).await;
    until_held(&f.mgr, "channel_full").await;
    let gate = stop_peer_at(&mut f.mgr, SIBLING, |cmd| {
        matches!(
            cmd,
            PeerCommand::UpdateRuntimeConfig { .. } | PeerCommand::UpdateImportPolicy { .. }
        )
    });
    if case == Widen::OldQueued {
        send_bgp_message(&mut source, &peer_update(MARKER, None)).await;
        expect_cease(&mut source, 1).await;
    }
    let before = (case == Widen::OldDuringChange).then(|| {
        stop_peer_at(&mut f.mgr, SOURCE, |cmd| {
            matches!(cmd, PeerCommand::UpdateImportPolicy { .. })
        })
    });
    let (reason, ()) = tokio::join!(Box::pin(refuse_widening(&mut f, &initial, case)), async {
        if let Some(before) = before {
            before.reached.await.unwrap();
            send_bgp_message(&mut source, &peer_update(MARKER, None)).await;
            expect_cease(&mut source, 1).await;
            before.release.send(()).unwrap();
        }
        gate.reached.await.unwrap();
        if !matches!(case, Widen::OldQueued | Widen::OldDuringChange) {
            answer_refresh(&mut source, case).await;
        }
        gate.release.send(()).unwrap();
    });
    drop(slots);
    assert_eq!(f.mgr.current_config, initial);
    let managed = &f.mgr.peers[&peer];
    assert_eq!(managed.import_policy, resolved(&initial, 0).import_policy);
    assert_eq!(managed.transport_config.max_prefixes_ipv4, bound);
    assert!(!managed.enabled, "{case:?}: {reason}");
    assert_eq!(
        managed.handle().query_state().await.unwrap().fsm_state,
        SessionState::Idle
    );
    let latch = &f.mgr.max_prefix_latches[&peer];
    assert!(latch.deadline.is_some());
    assert_eq!(f.mgr.max_prefix_restart_wake(), latch.deadline);
    assert_stopped(
        &reason,
        match case {
            Widen::Joint => "Ipv4/Unicast: 3 accepted, bound 1",
            Widen::GroupAggregate => "aggregate max-prefix limit exceeded: 2 accepted, bound 1",
            _ => "Ipv4/Unicast: 2 accepted, bound 1",
        },
    );
    f.rib_task.abort();
}

#[tokio::test]
async fn refused_import_widening_reports_the_shutdown_without_lifting_it() {
    for case in [
        Widen::PolicyOnly,
        Widen::Joint,
        Widen::GroupAggregate,
        Widen::BothPermit,
    ] {
        tokio::time::timeout(Duration::from_secs(8), Box::pin(check_widening(case)))
            .await
            .unwrap_or_else(|_| panic!("timed out: {case:?}"));
    }
}

#[tokio::test]
async fn old_policy_breach_is_named_without_blame_before_or_during_install() {
    for case in [Widen::OldQueued, Widen::OldDuringChange] {
        tokio::time::timeout(Duration::from_secs(8), Box::pin(check_widening(case)))
            .await
            .unwrap_or_else(|_| panic!("timed out: {case:?}"));
    }
}

// A later refusal must not use a watch left behind by a committed or
// fenced generation. Exercise the manager directly after ambiguity: in
// service the outer owner would stop the daemon rather than admit edits.
#[tokio::test]
async fn a_later_refusal_cannot_restart_a_committed_or_unsettled_breach() {
    for ambiguous in [false, true] {
        let initial = load_test_config(GROUP_RELOAD_TOML);
        let (mut f, mut source, mut sibling, mailbox) = Box::pin(sessions(&initial)).await;
        let peer = key(SOURCE);
        send_bgp_message(&mut source, &peer_update(MARKER, None)).await;
        await_loc_rib_count(&f.rib_tx, 2).await;
        let mut next = initial.clone();
        next.neighbors[0].max_prefixes_received_ipv4_unicast = Some(1);
        let slots = mailbox.reserve_many(mailbox.max_capacity()).await.unwrap();
        send_bgp_message(&mut sibling, &peer_update(LATER, None)).await;
        until_held(&f.mgr, "channel_full").await;
        if ambiguous {
            next.neighbors[1].max_prefixes = Some(100);
            f.mgr.inject_hot_update_failures.insert(peer.clone(), 1);
        }
        let actions = plan_reload_peer_actions(&initial, &next).unwrap();
        let gate = stop_peer_at(
            &mut f.mgr,
            if ambiguous { SIBLING } else { SOURCE },
            |cmd| matches!(cmd, PeerCommand::UpdateRuntimeConfig { .. }),
        );
        let (outcome, ()) = tokio::join!(
            Box::pin(f.mgr.apply_reload_generation(
                next,
                actions,
                PreparedDatasetGeneration::default()
            )),
            async {
                gate.reached.await.unwrap();
                if ambiguous {
                    expect_cease(&mut source, 1).await;
                }
                gate.release.send(()).unwrap();
            }
        );
        drop(slots);
        if ambiguous {
            assert!(
                matches!(outcome, ReloadGenerationOutcome::CompensationAmbiguous(_)),
                "{outcome:?}"
            );
        } else {
            assert!(
                matches!(outcome, ReloadGenerationOutcome::Applied(_)),
                "{outcome:?}"
            );
            expect_cease(&mut source, 1).await;
        }
        // Start the next change before handling a queued notice. A stale
        // watch from the first change must not authorize a restart here.
        let enabled = f.mgr.enabled_before_change();
        f.mgr.drain_ready_session_notifications(None).await;
        assert!(!f.mgr.peers[&peer].enabled, "{outcome:?}");
        let incident = f.mgr.max_prefix_latches[&peer].generation;
        // Another generation's clean compensation covers only its own
        // tightened peer, not the earlier owner's now-legitimate shutdown.
        let mut other = resolved(&initial, 1);
        other.max_prefixes = Some(50);
        f.mgr.capture_limit_rollback(&other);
        let mut refusal = String::from("unrelated refusal");
        Box::pin(f.mgr.finish_limit_rollback(enabled, Some(&mut refusal))).await;
        assert!(!f.mgr.peers[&peer].enabled, "{refusal}");
        assert_eq!(f.mgr.max_prefix_latches[&peer].generation, incident);
        f.rib_task.abort();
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
async fn tightening_cannot_lift_an_old_breach_queued_before_capture_or_install() {
    for case in [Breach::QueuedBeforeCapture, Breach::BeforeInstall] {
        Box::pin(check_rollback(case)).await;
    }
}

#[tokio::test]
async fn a_failed_rollback_start_preserves_the_timed_restart() {
    Box::pin(check_rollback(Breach::TimedStart)).await;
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
