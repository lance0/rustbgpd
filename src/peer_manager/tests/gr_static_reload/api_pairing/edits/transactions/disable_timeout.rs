//! A disable whose `Stop` finds no room in the session's command queue. The
//! neighbor is disabled, and the stop waits in line for the running session.
use super::*;
use crate::config::{PreparedDatasetGeneration, plan_reload_peer_actions};
use crate::peer_manager::generation::{CompensatedGeneration, ReloadGenerationOutcome};

type Disabled = Result<(), PeerLifecycleError>;

/// Hold every command slot of the session, as a busy session does.
async fn while_full<T>(commands: &mpsc::Sender<PeerCommand>, work: impl Future<Output = T>) -> T {
    let _slots = commands
        .reserve_many(commands.max_capacity())
        .await
        .unwrap();
    work.await
}

pub(super) async fn disable(peers: &mpsc::Sender<PeerManagerCommand>) -> Disabled {
    let (reply, done) = oneshot::channel();
    let command = PeerManagerCommand::DisablePeer {
        peer: key(SOURCE),
        reason: None,
        reply,
    };
    peers.send(command).await.unwrap();
    done.await.unwrap()
}

async fn delete(peers: &mpsc::Sender<PeerManagerCommand>) {
    let (reply, done) = oneshot::channel();
    let command = PeerManagerCommand::OwnedNeighborMutation {
        mutation: rustbgpd_api::peer_types::OwnedNeighborMutation::Delete(key(SOURCE)),
        reply,
    };
    peers.send(command).await.unwrap();
    assert!(matches!(
        done.await.unwrap(),
        rustbgpd_api::peer_types::OwnedNeighborMutationOutcome::Success
    ));
}

/// Whether the session ends within two seconds, four admission deadlines.
async fn ends(session: &mut TcpStream) -> bool {
    use tokio::io::AsyncReadExt as _;
    let end = async { while !matches!(session.read(&mut [0; 4096]).await, Ok(0) | Err(_)) {} };
    tokio::time::timeout(Duration::from_secs(2), end)
        .await
        .is_ok()
}

fn commands(f: &Retained) -> mpsc::Sender<PeerCommand> {
    f.mgr.peers[&key(SOURCE)].handle().commands_sender()
}

fn admin_down(mut config: Config) -> Config {
    if let Some(group) = config.peer_groups.get_mut("edge") {
        group.admin_down = Some(true);
    } else {
        config.neighbors.all_mut().next().unwrap().admin_down = Some(true);
    }
    config
}

/// A client whose disable timed out, with its queue free again.
async fn disabled_late(f: Retained) -> Daemon {
    let commands = commands(&f);
    let daemon = run(f);
    let error = while_full(&commands, disable(&daemon.peers)).await;
    let error = error.expect_err("the stop found no room");
    assert!(
        matches!(error, PeerLifecycleError::DeadlineExceeded(_)),
        "{error:?}"
    );
    daemon
}

/// Undoing `admin_down` would enable this neighbor without the operator's
/// intervening disable. Its Stop is still waiting when the command replies.
#[tokio::test]
async fn a_late_operator_stop_counts_on_abort() {
    let up = static_config(90);
    let (mut f, _socket) = Box::pin(client(&up)).await;
    let (tx, mut rx) = mpsc::unbounded_channel();
    f.mgr.test_command_hook = Some(Arc::new(move |mgr, command| {
        if let PeerManagerCommand::GetPeerState { peer, .. } = command {
            tx.send(mgr.peers[peer].handle().commands_sender()).unwrap();
        }
    }));
    let mut daemon = run(f);
    daemon
        .apply(&admin_down(up), "undo", async { true })
        .await
        .unwrap();
    assert!(!daemon.info().await.enabled);
    let queue = rx.recv().await.unwrap();
    let error = while_full(&queue, disable(&daemon.peers))
        .await
        .unwrap_err();
    assert!(
        matches!(error, PeerLifecycleError::DeadlineExceeded(_)),
        "{error:?}"
    );
    Box::pin(daemon.abort("undo")).await.unwrap();
    let restored = daemon.info().await;
    assert!(!restored.enabled);
    assert_eq!(
        restored.admin_down_reason,
        Some(rustbgpd_api::peer_types::AdminDownReason::Operator)
    );
    daemon.stop();
}

#[tokio::test]
async fn timed_out_disable_of_a_static_neighbor_ends_its_session() {
    let (f, mut socket) = Box::pin(client(&static_config(90))).await;
    let daemon = disabled_late(f).await;
    let ended = ends(&mut socket).await;
    let info = daemon.info().await;
    let sent = !ended && target_reaches(&daemon.rib_tx, &mut socket).await;
    assert!(
        ended,
        "enabled {}, reason {:?}, state {:?}, stale {}, sent a new route {sent}",
        info.enabled, info.admin_down_reason, info.state, info.stale
    );
    daemon.stop();
}

#[tokio::test]
async fn timed_out_disable_of_a_range_member_ends_its_session() {
    let (f, mut socket) = Box::pin(range_client(range_config("permit-all"))).await;
    let daemon = disabled_late(f).await;
    let ended = ends(&mut socket).await;
    let info = daemon.info().await;
    let sent = !ended && target_reaches(&daemon.rib_tx, &mut socket).await;
    assert!(
        ended,
        "enabled {}, reason {:?}, state {:?}, sent a new route {sent}",
        info.enabled, info.admin_down_reason, info.state
    );
    daemon.stop();
}

/// Stage the file; an edit that fails afterwards never publishes it.
async fn stage(events: &mut mpsc::Receiver<ConfigEvent>) {
    while let Some(event) = events.recv().await {
        if let ConfigEvent::ConfigTransactionCommitted {
            ack: Some(ConfigPersistAck::Staged { staged, commit, .. }),
            ..
        } = event
        {
            staged.send(Ok(())).unwrap();
            if let Ok(reply) = commit.await {
                let _ = reply.send(ConfigPersistCommitOutcome::PublishedDurable);
            }
        }
    }
}

/// An `admin_down` edit while the session's queue is full for `full`.
async fn admin_down_edit(config: Config, full: Duration) {
    let (f, mut socket) = Box::pin(client(&config)).await;
    let commands = commands(&f);
    let mut daemon = run(f);
    let down = admin_down(config);
    let candidate_toml = crate::config::persisted_config_document(&down).unwrap();
    let request = proto::ApplyConfigTransactionRequest {
        expected_runtime_snapshot_token: daemon.token(&candidate_toml).await,
        candidate_toml,
        ..Default::default()
    };
    let slots = commands.reserve_many(commands.max_capacity()).await;
    let started = tokio::time::Instant::now();
    let release = async {
        tokio::time::sleep(full).await;
        drop(slots);
        std::future::pending::<()>().await;
    };
    let Daemon {
        controller,
        persist,
        ..
    } = &mut daemon;
    let result = tokio::select! {
        result = controller.clone().apply(request) => result,
        () = stage(persist) => unreachable!(),
        () = release => unreachable!(),
    };
    println!("full {full:?}: after {:?}", started.elapsed());
    let status = proto::ConfigTransactionPlanStatus::Committable as i32;
    assert_eq!(result.unwrap().status, status);
    let info = daemon.info().await;
    let ended = ends(&mut socket).await;
    let after = (info.enabled, info.state, ended);
    assert_eq!(after, (false, SessionState::Idle, true), "full {full:?}");
    daemon.stop();
}

/// A transaction rebuilds the neighbor, which ends the session in time.
#[tokio::test]
async fn timed_out_admin_down_edits() {
    for config in [static_config(90), group_config(90)] {
        for full in [100, 700, 3000] {
            let edit = admin_down_edit(config.clone(), Duration::from_millis(full));
            tokio::time::timeout(Duration::from_secs(20), Box::pin(edit))
                .await
                .expect("the edit answers");
        }
    }
}

/// The same edit through a reload, on the neighbor and on its group. The
/// receipt names the neighbor whose session has not stopped yet.
#[tokio::test]
async fn timed_out_admin_down_reload() {
    let mut outcomes = Vec::new();
    for initial in [static_config(90), group_config(90)] {
        let (mut f, mut socket) = Box::pin(client(&initial)).await;
        let queue = commands(&f);
        let down = admin_down(initial);
        let actions = plan_reload_peer_actions(&f.mgr.current_config, &down).unwrap();
        let datasets = PreparedDatasetGeneration::default();
        let reload = Box::pin(f.mgr.apply_reload_generation(down, actions, datasets));
        let outcome = while_full(&queue, reload).await;
        let ReloadGenerationOutcome::Applied(receipt) = outcome else {
            panic!("{outcome:?}");
        };
        assert!(
            receipt.to_string().ends_with("stops_pending=1"),
            "{receipt}"
        );
        let enabled = f.mgr.peers[&key(SOURCE)].enabled;
        outcomes.push((receipt.stops_pending, enabled, ends(&mut socket).await));
        f.rib_task.abort();
    }
    let expected = (vec![key(SOURCE)], false, true);
    let expected = [expected.clone(), expected];
    assert_eq!(outcomes, expected, "stops pending, enabled, session ended");
}

/// The stop still arrives after a reload that does not touch the neighbor, or
/// edits it in place.
#[tokio::test]
async fn later_reloads_do_not_lose_a_late_stop() {
    for edited in [false, true] {
        let initial = static_config(90);
        let (mut f, mut socket) = Box::pin(client(&initial)).await;
        let queue = commands(&f);
        while_full(&queue, f.mgr.disable_peer(key(SOURCE), None))
            .await
            .expect_err("the stop found no room");
        let mut next = initial;
        if edited {
            let neighbor = next.neighbors.all_mut().next().unwrap();
            neighbor.description = Some("edited".into());
        }
        let actions = plan_reload_peer_actions(&f.mgr.current_config, &next).unwrap();
        assert_eq!(actions.len(), usize::from(edited));
        let reload =
            f.mgr
                .apply_reload_generation(next, actions, PreparedDatasetGeneration::default());
        let outcome = Box::pin(reload).await;
        assert!(
            matches!(outcome, ReloadGenerationOutcome::Applied(_)),
            "{outcome:?}"
        );
        assert!(!f.mgr.peers[&key(SOURCE)].enabled);
        assert!(ends(&mut socket).await, "edited {edited}");
        f.rib_task.abort();
    }
}

#[tokio::test]
async fn second_disable_after_a_timed_out_one_succeeds() {
    let (f, mut socket) = Box::pin(client(&static_config(90))).await;
    let daemon = disabled_late(f).await;
    disable(&daemon.peers).await.unwrap();
    assert!(ends(&mut socket).await);
    daemon.stop();
}

#[tokio::test]
async fn delete_after_a_timed_out_disable() {
    let (f, mut socket) = Box::pin(client(&static_config(90))).await;
    let daemon = disabled_late(f).await;
    delete(&daemon.peers).await;
    assert!(ends(&mut socket).await);
    daemon.stop();
}

/// A transaction's edit of the neighbor rebuilds it, which ends the session.
#[tokio::test]
async fn later_edits_after_a_timed_out_disable() {
    let mut ended = Vec::new();
    for rebuild in [false, true] {
        let initial = static_config(90);
        let (f, mut socket) = Box::pin(client(&initial)).await;
        let mut daemon = disabled_late(f).await;
        let mut next = initial;
        let neighbor = next.neighbors.all_mut().next().unwrap();
        if rebuild {
            neighbor.hold_time = Some(45);
        } else {
            neighbor.description = Some("edited".into());
        }
        daemon.commit(&next).await;
        ended.push((daemon.info().await.enabled, ends(&mut socket).await));
        daemon.stop();
    }
    assert_eq!(
        ended,
        [(false, true), (false, true)],
        "description, hold time"
    );
}

/// The late stop ends the session between a client's plan and its apply. The
/// apply answers `FAILED_PRECONDITION` and changes nothing, and a new plan
/// applies.
#[tokio::test]
async fn late_stop_between_plan_and_apply_asks_for_a_new_plan() {
    let mut next = static_config(90);
    let (f, mut socket) = Box::pin(client(&next)).await;
    let commands = commands(&f);
    let mut daemon = run(f);
    let slots = commands.reserve_many(commands.max_capacity()).await;
    disable(&daemon.peers)
        .await
        .expect_err("the stop found no room");
    next.neighbors.all_mut().next().unwrap().description = Some("edited".into());
    let candidate_toml = crate::config::persisted_config_document(&next).unwrap();
    let planned = daemon.token(&candidate_toml).await;

    drop(slots);
    assert!(ends(&mut socket).await);
    let deadline = Duration::from_secs(5);
    tokio::time::timeout(deadline, async {
        while daemon.token(&candidate_toml).await == planned {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the ended session changes the token");

    let apply = daemon
        .controller
        .clone()
        .apply(proto::ApplyConfigTransactionRequest {
            expected_runtime_snapshot_token: planned,
            candidate_toml,
            ..Default::default()
        });
    let refused = tokio::time::timeout(deadline, apply)
        .await
        .expect("a stale plan is answered")
        .unwrap_err()
        .into_status();
    assert_eq!(refused.code(), tonic::Code::FailedPrecondition);
    assert!(
        refused
            .message()
            .starts_with("runtime config snapshot changed"),
        "{refused:?}"
    );
    assert!(daemon.persist.try_recv().is_err(), "no file is written");
    daemon.commit(&next).await;
    daemon.stop();
}

#[tokio::test]
async fn neighbor_with_a_timed_out_disable_does_not_dial_after_a_flap() {
    let (mut mgr, _rib_tx, rib_task) = manager_with_rib();
    let listener = TcpListener::bind((SOURCE, 0)).await.unwrap();
    let (commands, _) = insert_dialing_source_with_retry(&mut mgr, &listener, 1);
    commands.send(PeerCommand::Start).await.unwrap();
    let first = dialed_handshake(&listener).await;
    await_dialed_established(&commands).await;
    while_full(&commands, mgr.disable_peer(key(SOURCE), None))
        .await
        .expect_err("the stop found no room");
    drop(first);
    let dialed = tokio::time::timeout(Duration::from_secs(4), dialed_handshake(&listener)).await;
    let again = dialed.is_ok();
    if again {
        await_dialed_established(&commands).await;
    }
    assert!(
        !again,
        "established again with enabled {}",
        mgr.peers[&key(SOURCE)].enabled
    );
    rib_task.abort();
}

/// A range member has nothing to dial, and its return is refused.
#[tokio::test]
async fn member_with_a_timed_out_disable_stays_gone_after_a_flap() {
    let (f, socket) = Box::pin(range_client(range_config("permit-all"))).await;
    let daemon = disabled_late(f).await;
    drop(socket);
    let mut state = daemon.info().await.state;
    for _ in 0..200 {
        if state == SessionState::Idle {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
        state = daemon.info().await.state;
    }
    assert_eq!(state, SessionState::Idle);
    let again = super::super::walk::Client::connect(&daemon.peers).await;
    assert!(again.is_none(), "a disabled member is not accepted");
    daemon.stop();
}

/// A session whose own work waits for the RIB still takes the stop, after
/// more state reads than its queue holds have timed out.
#[tokio::test]
async fn session_waiting_for_the_rib_takes_a_stop_in_time() {
    let (mut f, mut socket) = Box::pin(client(&static_config(90))).await;
    let queue = commands(&f);
    let _room = f.rib_tx.reserve_many(f.rib_tx.max_capacity()).await;
    for octet in 0..32 {
        send_bgp_message(&mut socket, &peer_update([198, 18, octet, 0], None)).await;
    }
    for _ in 0..3 * queue.max_capacity() {
        let (reply, _abandoned) = oneshot::channel();
        let query = PeerCommand::QueryState { reply };
        let _ = tokio::time::timeout(Duration::from_millis(100), queue.send(query)).await;
    }
    let started = tokio::time::Instant::now();
    f.mgr.disable_peer(key(SOURCE), None).await.unwrap();
    println!("stop admitted after {:?}", started.elapsed());
    assert!(ends(&mut socket).await);
    f.rib_task.abort();
}

/// The task's end does clean up: a crashed session is replaced, not started.
#[tokio::test]
async fn neighbor_with_a_timed_out_disable_stays_down_after_its_task_ends() {
    let (mut f, mut socket) = Box::pin(client(&static_config(90))).await;
    let queue = commands(&f);
    while_full(&queue, f.mgr.disable_peer(key(SOURCE), None))
        .await
        .expect_err("the stop found no room");
    let session = f.mgr.peers[&key(SOURCE)].session_id();
    f.mgr
        .handle_session_notification(SessionNotification::TaskExited {
            session_id: session,
            role: rustbgpd_transport::SessionRole::Primary,
            peer_addr: SOURCE,
            cause: "ended".into(),
        })
        .await;
    assert!(ends(&mut socket).await);
    let info = f.mgr.get_peer_info(&key(SOURCE)).await.unwrap();
    assert_eq!((info.enabled, info.state), (false, SessionState::Idle));
    f.rib_task.abort();
}

/// A dialing neighbor, Established, with every command slot held.
struct Dialing {
    mgr: PeerManager,
    listener: TcpListener,
    commands: mpsc::Sender<PeerCommand>,
    session: TcpStream,
    rib_task: tokio::task::JoinHandle<()>,
}

async fn dialing() -> Dialing {
    let (mgr, _rib_tx, rib_task) = manager_with_rib();
    dialing_on(mgr, rib_task).await
}

async fn dialing_on(mut mgr: PeerManager, rib_task: tokio::task::JoinHandle<()>) -> Dialing {
    let listener = TcpListener::bind((SOURCE, 0)).await.unwrap();
    let (commands, _) = insert_dialing_source_with_retry(&mut mgr, &listener, 1);
    commands.send(PeerCommand::Start).await.unwrap();
    let session = dialed_handshake(&listener).await;
    await_dialed_established(&commands).await;
    Dialing {
        mgr,
        listener,
        commands,
        session,
        rib_task,
    }
}

/// Set or clear the neighbor's configured `admin_down` as a reload does.
/// Returns whether the session has yet to take the stop.
async fn set_admin_down(mgr: &mut PeerManager, down: bool) -> Result<bool, PeerLifecycleError> {
    let peer = key(SOURCE);
    let mut config = PeerManager::removed_peer_config(&peer, &mgr.peers[&peer]);
    config.restore_admin_enabled = None;
    config.admin_down = down.then(String::new);
    mgr.hot_update_peer_in_place(
        config,
        rustbgpd_transport::ImportPolicyInstall::Change,
        false,
        &mut crate::peer_manager::policy::CleanStateQueryWindow::default(),
        crate::peer_manager::OperatorReadAdmission::Served,
    )
    .await
}

/// An enable that waits behind the late stop wins: the old session ends, and
/// the neighbor dials again.
#[tokio::test]
async fn enable_behind_a_late_stop_starts_the_neighbor_again() {
    for reload in [false, true] {
        let mut d = dialing().await;
        let slots = d.commands.reserve_many(d.commands.max_capacity()).await;
        if reload {
            assert!(set_admin_down(&mut d.mgr, true).await.unwrap());
        } else {
            d.mgr.disable_peer(key(SOURCE), None).await.unwrap_err();
        }
        let enable = async {
            if reload {
                set_admin_down(&mut d.mgr, false).await.map(drop)
            } else {
                d.mgr.enable_peer(key(SOURCE)).await
            }
        };
        let mut enable = Box::pin(enable);
        assert!(
            futures::poll!(&mut enable).is_pending(),
            "the queue is full"
        );
        drop(slots);
        enable.await.unwrap();
        assert!(ends(&mut d.session).await, "reload {reload}");
        let _session = dialed_handshake(&d.listener).await;
        await_dialed_established(&d.commands).await;
        assert!(d.mgr.peers[&key(SOURCE)].enabled);
        d.rib_task.abort();
    }
}

/// An enable that also finds no room leaves the neighbor disabled, and the
/// stop still arrives. The next enable starts the neighbor.
#[tokio::test]
async fn enable_that_times_out_behind_a_late_stop_leaves_the_neighbor_down() {
    let mut d = dialing().await;
    let slots = d.commands.reserve_many(d.commands.max_capacity()).await;
    d.mgr.disable_peer(key(SOURCE), None).await.unwrap_err();
    d.mgr.enable_peer(key(SOURCE)).await.unwrap_err();
    drop(slots);
    assert!(ends(&mut d.session).await);
    assert!(!d.mgr.peers[&key(SOURCE)].enabled);
    let dialed = tokio::time::timeout(Duration::from_secs(2), d.listener.accept()).await;
    assert!(dialed.is_err(), "a disabled neighbor dialed");
    d.mgr.enable_peer(key(SOURCE)).await.unwrap();
    let _session = dialed_handshake(&d.listener).await;
    await_dialed_established(&d.commands).await;
    d.rib_task.abort();
}

/// The old session's queue stays full until a newer session is up: after a
/// delete and an add, and after a transaction that rebuilds the neighbor.
#[tokio::test]
async fn a_late_stop_never_reaches_a_newer_session() {
    for rebuild in [false, true] {
        let (f, mut socket) = Box::pin(client(&static_config(90))).await;
        let commands = commands(&f);
        let mut daemon = run(f);
        let slots = commands.reserve_many(commands.max_capacity()).await;
        disable(&daemon.peers).await.unwrap_err();
        if rebuild {
            daemon.commit(&static_config(45)).await;
            assert!(!daemon.info().await.enabled, "still disabled");
            Daemon::enable(daemon.peers.clone()).await;
        } else {
            delete(&daemon.peers).await;
            daemon.commit(&static_config(45)).await;
        }
        assert!(ends(&mut socket).await, "rebuild {rebuild}");
        let mut client = super::super::walk::Client::connect(&daemon.peers)
            .await
            .expect("the enabled neighbor is accepted");
        drop(slots);
        commands.closed().await;
        assert!(client.table().await.is_some(), "rebuild {rebuild}");
        let info = daemon.info().await;
        assert_eq!(
            (info.enabled, info.state),
            (true, SessionState::Established),
            "rebuild {rebuild}"
        );
        daemon.stop();
    }
}

/// The code of the last NOTIFICATION before the session ended.
async fn last_notification(session: &mut TcpStream) -> Option<u8> {
    use tokio::io::AsyncReadExt as _;
    let mut sent = Vec::new();
    let end = session.read_to_end(&mut sent);
    let _ = tokio::time::timeout(Duration::from_secs(2), end)
        .await
        .expect("the session ends");
    let mut last = None;
    let mut rest = &sent[..];
    while let [
        _,
        _,
        _,
        _,
        _,
        _,
        _,
        _,
        _,
        _,
        _,
        _,
        _,
        _,
        _,
        _,
        high,
        low,
        kind,
        code,
        ..,
    ] = *rest
    {
        if kind == 3 {
            last = Some(code);
        }
        rest = &rest[usize::from(u16::from_be_bytes([high, low]))..];
    }
    last
}

/// Shutdown takes one session deadline at most and sends the same Cease,
/// with or without a stop in line.
#[tokio::test]
async fn shutdown_shares_its_deadline_with_a_late_stop_and_preserves_cease() {
    let mut ceases = Vec::new();
    for (disabled, released) in [
        (None, true),
        (Some(false), true),
        (Some(false), false),
        (Some(true), true),
        (Some(true), false),
    ] {
        let (mut f, mut socket) = Box::pin(client(&static_config(90))).await;
        let commands = commands(&f);
        let slots = commands.reserve_many(commands.max_capacity()).await;
        match disabled {
            Some(true) => assert!(set_admin_down(&mut f.mgr, true).await.unwrap()),
            Some(false) => {
                f.mgr.disable_peer(key(SOURCE), None).await.unwrap_err();
            }
            None => {}
        }
        let started = tokio::time::Instant::now();
        let mut shutdown = Box::pin(f.mgr.dispatch_command(PeerManagerCommand::Shutdown));
        assert!(futures::poll!(&mut shutdown).is_pending());
        let held = if released {
            drop(slots);
            None
        } else {
            Some(slots)
        };
        assert!(shutdown.await.is_break());
        let took = started.elapsed();
        assert!(took < Duration::from_millis(900), "took {took:?}");
        ceases.push(last_notification(&mut socket).await);
        drop(held);
        f.rib_task.abort();
    }
    // A session that never takes a command is aborted without a Cease, with
    // or without a stop in line.
    assert_eq!(ceases, [Some(6), Some(6), None, Some(6), None]);
}

const REMOVED: IpAddr = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 9));
const LAST: IpAddr = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 10));

/// The dialing neighbor, with one automatic restart `restart_seconds` after a
/// prefix breach, and two more neighbors for a reload to edit after it.
async fn dialing_with_restart(restart_seconds: u32) -> Dialing {
    let mut config = static_config(90);
    config
        .neighbors
        .all_mut()
        .next()
        .unwrap()
        .max_prefix_restart_seconds = std::num::NonZeroU32::new(restart_seconds);
    for address in [REMOVED, LAST] {
        let mut other = static_config(90).neighbors[0].clone();
        other.address = address.to_string();
        config.neighbors.push(other);
    }
    let (mgr, _rib_tx, rib_task) = manager_with_rib_for(config);
    let mut d = dialing_on(mgr, rib_task).await;
    let source = d.mgr.peers.get_mut(&key(SOURCE)).unwrap();
    source.max_prefix_restart_seconds = Some(restart_seconds);
    for address in [REMOVED, LAST] {
        let _ = install_reset_recording_peer_at(&mut d.mgr, &key(address), true, 0, None);
    }
    d
}

fn breach(mgr: &PeerManager) -> SessionNotification {
    SessionNotification::MaxPrefixExceeded {
        session_id: mgr.peers[&key(SOURCE)].session_id(),
        role: rustbgpd_transport::SessionRole::Primary,
        peer_addr: SOURCE,
        count: 501,
        bound: 500,
        family: Some((Afi::Ipv4, Safi::Unicast)),
        received: false,
        path_limit: false,
    }
}

/// Reload with `admin_down` on the dialing neighbor and `edit` on the others.
/// A later neighbor fails, so the reload is undone.
async fn undone_reload(mgr: &mut PeerManager, edit: impl FnOnce(&mut Config)) -> String {
    let mut next = admin_down(mgr.current_config.clone());
    edit(&mut next);
    let actions = plan_reload_peer_actions(&mgr.current_config, &next).unwrap();
    let reload = mgr.apply_reload_generation(next, actions, PreparedDatasetGeneration::default());
    match Box::pin(reload).await {
        ReloadGenerationOutcome::FullyCompensated(CompensatedGeneration {
            error: reason, ..
        }) => reason,
        outcome => panic!("{outcome:?}"),
    }
}

/// Serve the due restarts, as the run loop does, until none is armed.
async fn serve_restarts(mgr: &mut PeerManager) {
    while let Some(due) = mgr.max_prefix_restart_wake() {
        tokio::time::sleep_until(due).await;
        mgr.handle_due_max_prefix_restarts().await;
    }
}

/// An undone reload restores the countdown of an earlier breach, while its
/// stop is still in line. The restart must not overtake that stop.
#[tokio::test]
async fn restored_restart_does_not_overtake_a_late_stop() {
    for strict_bfd in [false, true] {
        let mut d = dialing_with_restart(1).await;
        d.mgr.handle_session_notification(breach(&d.mgr)).await;
        assert!(ends(&mut d.session).await);
        let armed = d.mgr.max_prefix_restart_wake().expect("a countdown");
        if strict_bfd {
            let (desired, _) = watch::channel(crate::bfd_runtime::BfdRuntimeConfig::default());
            let (_, states) = crate::bfd_runtime::state_change_channel();
            let params = crate::peer_manager::tests::bfd::bfd_params(SOURCE, true);
            d.mgr = d
                .mgr
                .with_bfd_coupling(desired, states, HashMap::from([(SOURCE, params)]));
        }

        let slots = d.commands.reserve_many(d.commands.max_capacity()).await;
        d.mgr.inject_hot_update_refusals.insert(key(LAST));
        undone_reload(&mut d.mgr, |next| {
            let last = next.neighbors.all_mut().last().unwrap();
            last.description = Some("edited".into());
        })
        .await;
        assert_eq!(d.mgr.max_prefix_restart_wake(), Some(armed));

        tokio::time::sleep_until(armed).await;
        let mut restart = Box::pin(d.mgr.handle_due_max_prefix_restarts());
        let waits = futures::poll!(&mut restart).is_pending();
        if strict_bfd {
            assert!(!waits);
            drop(restart);
            drop(slots);
            bfd_up(&mut d.mgr).await;
        } else {
            drop(slots);
            if waits {
                restart.await;
            } else {
                drop(restart);
            }
        }
        serve_restarts(&mut d.mgr).await;
        bfd_up(&mut d.mgr).await;
        assert!(d.mgr.peers[&key(SOURCE)].enabled);
        let _session = dialed_handshake(&d.listener).await;
        await_dialed_established(&d.commands).await;
        d.rib_task.abort();
    }
}

/// BFD reports the neighbor up; without BFD this does nothing.
async fn bfd_up(mgr: &mut PeerManager) {
    let Some(coupling) = &mgr.bfd_coupling else {
        return;
    };
    let up = crate::bfd_runtime::BfdStateChange {
        revision: coupling.configured[&SOURCE].revision,
        state: rustbgpd_bfd::SessionState::Up,
        diagnostic: rustbgpd_bfd::Diagnostic::None,
        ..crate::peer_manager::tests::bfd::down_ack(SOURCE)
    };
    mgr.handle_bfd_state_change(up).await;
}

/// A breach is handled while a reload has the neighbor disabled. Once the
/// reload is undone, the neighbor gets its automatic restart as before.
#[tokio::test]
async fn breach_during_an_undone_admin_down_keeps_the_automatic_restart() {
    let mut d = dialing_with_restart(1).await;
    let notice = breach(&d.mgr);
    d.mgr.session_notify_tx.send(notice).unwrap();
    d.mgr.inject_reconfigure_failures.insert(key(LAST), 0);
    let reason = undone_reload(&mut d.mgr, |next| {
        next.neighbors
            .retain(|neighbor| neighbor.address != REMOVED.to_string());
        next.neighbors.all_mut().last().unwrap().hold_time = Some(45);
    })
    .await;
    assert!(ends(&mut d.session).await);
    assert!(!d.mgr.peers[&key(SOURCE)].enabled);
    assert!(
        reason.contains("127.0.0.7 stopped by its prefix limit")
            && reason.contains("timed restart still scheduled"),
        "{reason}"
    );
    serve_restarts(&mut d.mgr).await;
    assert!(d.mgr.peers[&key(SOURCE)].enabled);
    let _session = dialed_handshake(&d.listener).await;
    await_dialed_established(&d.commands).await;
    d.rib_task.abort();
}

/// An undone reload had started a neighbor that was disabled before it. The
/// neighbor breached its limit meanwhile, and must not restart by itself.
#[tokio::test]
async fn breach_during_an_undone_enable_leaves_no_restart_behind() {
    for rebuilt in [false, true] {
        let mut d = dialing_with_restart(1).await;
        d.mgr.current_config = admin_down(d.mgr.current_config.clone());
        set_admin_down(&mut d.mgr, true).await.unwrap();
        assert!(ends(&mut d.session).await);
        if rebuilt {
            let peer = key(SOURCE);
            let mut next = PeerManager::removed_peer_config(&peer, &d.mgr.peers[&peer]);
            next.restore_admin_enabled = None;
            next.admin_down = None;
            let prior = d.mgr.reconfigure_peer(next).await.unwrap();
            assert!(d.mgr.peers[&peer].enabled);
            d.mgr.handle_session_notification(breach(&d.mgr)).await;
            d.mgr
                .restore_peer_reshape_priors(
                    vec![prior],
                    None,
                    crate::peer_manager::OperatorReadAdmission::Served,
                )
                .await
                .unwrap();
        } else {
            let notice = breach(&d.mgr);
            d.mgr.session_notify_tx.send(notice).unwrap();
            d.mgr.inject_reconfigure_failures.insert(key(LAST), 0);
            undone_reload(&mut d.mgr, |next| {
                next.neighbors.all_mut().next().unwrap().admin_down = None;
                next.neighbors
                    .retain(|neighbor| neighbor.address != REMOVED.to_string());
                next.neighbors.all_mut().last().unwrap().hold_time = Some(45);
            })
            .await;
        }
        assert!(d.mgr.max_prefix_latches.contains_key(&key(SOURCE)));
        serve_restarts(&mut d.mgr).await;
        assert!(!d.mgr.peers[&key(SOURCE)].enabled, "rebuilt: {rebuilt}");
        d.rib_task.abort();
    }
}

/// Only the undone reload configured an automatic restart, so the rejection
/// must not promise one.
#[tokio::test]
async fn breach_during_an_undone_restart_interval_promises_no_restart() {
    let mut d = dialing_with_restart(1).await;
    let peer = key(SOURCE);
    let source = d.mgr.peers.get_mut(&peer).unwrap();
    source.max_prefix_restart_seconds = None;
    let before = d.mgr.enabled_before_change();
    let mut next = PeerManager::removed_peer_config(&peer, &d.mgr.peers[&peer]);
    next.restore_admin_enabled = None;
    next.max_prefix_restart_seconds = Some(30);
    let prior = d.mgr.reconfigure_peer(next).await.unwrap();
    d.mgr.handle_session_notification(breach(&d.mgr)).await;
    let served = crate::peer_manager::OperatorReadAdmission::Served;
    let undone = d.mgr.restore_peer_reshape_priors(vec![prior], None, served);
    undone.await.unwrap();
    let mut message = String::new();
    Box::pin(d.mgr.finish_limit_rollback(before, Some(&mut message))).await;
    assert!(
        message.contains("127.0.0.7 stopped by its prefix limit")
            && !message.contains("timed restart"),
        "{message}"
    );
    assert_eq!(d.mgr.max_prefix_restart_wake(), None);
    d.rib_task.abort();
}

/// The stop leaves its place in line while the reload still edits the next
/// neighbor, so the receipt does not list it.
#[tokio::test]
async fn reload_receipt_omits_a_stop_taken_before_it_settles() {
    let mut d = dialing_with_restart(1).await;
    hold_stop(&mut d, LAST, true).await;

    let mut next = admin_down(d.mgr.current_config.clone());
    next.neighbors.all_mut().last().unwrap().max_prefixes = Some(1_000);
    let actions = plan_reload_peer_actions(&d.mgr.current_config, &next).unwrap();
    let datasets = PreparedDatasetGeneration::default();
    let outcome = Box::pin(d.mgr.apply_reload_generation(next, actions, datasets)).await;
    let ReloadGenerationOutcome::Applied(receipt) = outcome else {
        panic!("{outcome:?}");
    };
    assert_eq!(receipt.stops_pending, []);
    assert!(ends(&mut d.session).await);
    d.rib_task.abort();
}

/// Hold every command slot of the disabled session. With `taken`, free them
/// when the reload edits `next`, so the stop is taken before that edit ends.
async fn hold_stop(d: &mut Dialing, next: IpAddr, taken: bool) {
    let mut slots = Vec::new();
    for _ in 0..d.commands.max_capacity() {
        slots.push(d.commands.clone().reserve_owned().await.unwrap());
    }
    let (next_session, mut edits) = mpsc::channel(8);
    let task = tokio::spawn(async move {
        while let Some(command) = edits.recv().await {
            if let PeerCommand::UpdateRuntimeConfig { reply, .. } = command {
                if taken {
                    // The late stop is first in line, and its task runs
                    // before the manager sees this reply.
                    slots.clear();
                    tokio::task::yield_now().await;
                }
                reply.send(Ok(false)).unwrap();
            }
        }
        Ok(())
    });
    let handle = PeerHandle::from_parts(next_session, task);
    insert_test_managed_peer(&mut d.mgr, next, handle, false);
}

/// A password edit beside the disable selects the sequential route. Its
/// receipt lists the disabled neighbor exactly when the stop is still in line
/// at the end.
#[tokio::test]
async fn sequential_reload_receipt_lists_only_a_stop_still_in_line() {
    use crate::reload;

    let mut listed = Vec::new();
    for taken in [false, true] {
        let mut d = dialing_with_restart(1).await;
        hold_stop(&mut d, REMOVED, taken).await;
        let runtime = d.mgr.current_config.clone();
        let mut next = admin_down(runtime.clone());
        for neighbor in next.neighbors.all_mut() {
            if neighbor.address == REMOVED.to_string() {
                neighbor.max_prefixes = Some(1_000);
            } else if neighbor.address == LAST.to_string() {
                neighbor.md5_password = Some("new-secret".into());
            }
        }
        let (peers, rx) = mpsc::channel(16);
        let (internal, internal_rx) = mpsc::channel(4);
        d.mgr.rx = rx;
        d.mgr.internal_rx = Some(internal_rx);
        let manager = tokio::spawn(d.mgr.run());
        let trace = reload::SighupReloadTraceHandle::default();
        let outcome = Box::pin(reload::reload_config_with_tcp_ao_recorded(
            reload::SighupReloadPlan {
                baseline_runtime: runtime,
                desired: crate::config::AcceptedConfigSnapshot::from_config_for_test(next),
                honor_redrive: reload::HonorRedrive::default(),
                running_cluster_id: None,
            },
            None,
            None,
            &peers,
            Some(&internal),
            None,
            None,
            None,
            None,
            None,
            Some(Arc::clone(&trace)),
        ))
        .await;
        let reload::SighupReloadOutcome::Acknowledged(authority) = outcome else {
            panic!("{outcome:?}");
        };
        let complete = matches!(authority.completion, reload::SighupCompletion::Complete);
        assert!(complete, "{:?}", authority.completion);
        let trace = trace.lock().unwrap().clone();
        assert_eq!(trace.route, Some("sequential"));
        let unapplied: Vec<_> = (trace.planned.difference(&trace.applied))
            .map(|effect| (effect.bucket, effect.target.clone()))
            .collect();
        listed.push((taken, unapplied));
        manager.abort();
        d.rib_task.abort();
    }
    let stop = vec![("neighbors.stop", SOURCE.to_string())];
    assert_eq!(listed, [(false, stop), (true, vec![])], "taken, unapplied");
}

/// A later neighbor refuses its edit. The first session is still too busy
/// to take Stop when the old 500 ms enable deadline would have elapsed.
#[tokio::test]
async fn undone_reload_keeps_a_session_busy_for_700_ms_established() {
    use SessionLifecycleEventType::{PeerDisabled, PeerEnabled};

    for strict in [false, true] {
        let mut d = dialing_with_restart(1).await;
        let (desired, view) = watch::channel(crate::bfd_runtime::BfdRuntimeConfig::default());
        if strict {
            let (_, states) = crate::bfd_runtime::state_change_channel();
            let params = crate::peer_manager::tests::bfd::bfd_params(SOURCE, true);
            d.mgr = d
                .mgr
                .with_bfd_coupling(desired, states, HashMap::from([(SOURCE, params)]));
        }
        d.mgr.inject_hot_update_refusals.insert(key(LAST));
        tokio::time::pause();
        let slots = d
            .commands
            .reserve_many(d.commands.max_capacity())
            .await
            .unwrap();
        let release = async move {
            tokio::time::sleep(Duration::from_millis(700)).await;
            drop(slots);
        };
        let undo = undone_reload(&mut d.mgr, |next| {
            next.neighbors.all_mut().last().unwrap().description = Some("edited".into());
        });
        let ((), reason) = tokio::join!(release, undo);
        tokio::time::resume();
        assert!(reason.contains("injected hot update refusal"), "{reason}");
        if strict {
            assert!(
                view.borrow()
                    .sessions
                    .iter()
                    .any(|p| p.peer == SOURCE && p.enabled)
            );
            assert!(d.mgr.bfd_withholding(&SOURCE));
            bfd_up(&mut d.mgr).await;
            assert!(!d.mgr.bfd_withholding(&SOURCE));
        }
        let info = d.mgr.get_peer_info(&key(SOURCE)).await.unwrap();
        assert_eq!(
            (info.enabled, info.state),
            (true, SessionState::Established)
        );
        assert_eq!(
            peer_identity_gauge(
                &d.mgr.metrics,
                "bgp_peer_admin_enabled",
                &SOURCE.to_string(),
                ""
            ),
            Some(1.0)
        );
        let events = query_session_event_history(
            &d.mgr,
            Some(SOURCE),
            [PeerDisabled, PeerEnabled].into_iter().collect(),
            2,
        )
        .await;
        assert_eq!(
            events.iter().map(|e| e.event_type).collect::<Vec<_>>(),
            [PeerDisabled, PeerEnabled]
        );
        d.rib_task.abort();
    }
}

/// BFD fails while the session's queue is full, so its stop waits for a
/// retry. An undone reload that had disabled the neighbor must still end it.
#[tokio::test]
async fn undone_reload_keeps_the_stop_that_bfd_still_owes_a_busy_session() {
    let mut ended = Vec::new();
    for strict in [false, true] {
        for reload in [false, true] {
            let mut d = dialing_with_restart(1).await;
            let (desired, _view) = watch::channel(crate::bfd_runtime::BfdRuntimeConfig::default());
            let (_, states) = crate::bfd_runtime::state_change_channel();
            let params = crate::peer_manager::tests::bfd::bfd_params(SOURCE, strict);
            d.mgr = d
                .mgr
                .with_bfd_coupling(desired, states, HashMap::from([(SOURCE, params)]));
            bfd_up(&mut d.mgr).await;
            let slots = d
                .commands
                .reserve_many(d.commands.max_capacity())
                .await
                .unwrap();
            let revision = d.mgr.bfd_coupling.as_ref().unwrap().configured[&SOURCE].revision;
            let ack = crate::bfd_runtime::BfdStateChange {
                revision,
                ..crate::peer_manager::tests::bfd::down_ack(SOURCE)
            };
            let failure = crate::bfd_runtime::BfdStateChange {
                previous: Some(rustbgpd_bfd::SessionState::Up),
                diagnostic: rustbgpd_bfd::Diagnostic::ControlDetectionTimeExpired,
                ..ack.clone()
            };
            d.mgr.handle_bfd_state_change(failure).await;
            assert!(d.mgr.bfd_retry_deadline().is_some(), "the stop waits");
            if reload {
                d.mgr.inject_hot_update_refusals.insert(key(LAST));
                undone_reload(&mut d.mgr, |next| {
                    next.neighbors.all_mut().last().unwrap().description = Some("edited".into());
                })
                .await;
                assert!(d.mgr.peers[&key(SOURCE)].enabled);
            }
            // The unchanged BFD session reports its level again.
            d.mgr.handle_bfd_state_change(ack).await;
            assert!(d.mgr.bfd_withholding(&SOURCE));
            drop(slots);
            d.mgr.retry_bfd_commands(None);
            tokio::time::sleep(Duration::from_millis(300)).await;
            let info = d.mgr.get_peer_info(&key(SOURCE)).await.unwrap();
            ended.push((strict, reload, info.state != SessionState::Established));
            d.rib_task.abort();
        }
    }
    assert_eq!(
        ended,
        [
            (false, false, true),
            (false, true, true),
            (true, false, true),
            (true, true, true)
        ],
        "strict, undone reload, session ended"
    );
}

/// The link goes down while a reload has the neighbor opted out of fast
/// external failover, or disabled with its stop still waiting. The reload
/// fails later, and undoing it must end the session.
#[tokio::test]
async fn a_link_down_during_an_undone_reload_ends_the_session() {
    use crate::config::{PreparedDatasetGeneration, plan_reload_peer_actions};
    use crate::peer_manager::generation::ReloadGenerationOutcome;
    use crate::peer_manager::tests::link_failover::loopback_links;
    use rustbgpd_transport::PeerCommand;
    let mut missed = Vec::new();
    for mode in ["control", "opt-out", "disable"] {
        let mut config = static_config(90);
        for ip in [REMOVED, LAST] {
            let mut neighbor = static_config(90).neighbors[0].clone();
            neighbor.address = ip.to_string();
            config.neighbors.push(neighbor);
        }
        let (links, rx) = watch::channel(Arc::new(loopback_links(true, true)));
        let (mgr, _, task) = manager_with_rib_for(config.clone());
        let mut mgr = mgr.with_link_failover(rx);
        let listener = tokio::net::TcpListener::bind((SOURCE, 0)).await.unwrap();
        let (commands, _) = insert_dialing_source_with_retry(&mut mgr, &listener, 1);
        commands.send(PeerCommand::Start).await.unwrap();
        let _socket = dialed_handshake(&listener).await;
        await_dialed_established(&commands).await;
        let id = mgr.peers[&key(SOURCE)].session_id();
        let (held, mut received) = mpsc::channel(16);
        let handle = PeerHandle::from_parts(held, tokio::spawn(std::future::pending()));
        insert_test_managed_peer(&mut mgr, REMOVED, handle, false);
        let _ = install_reset_recording_peer_at(&mut mgr, &key(LAST), true, 0, None);
        mgr.inject_hot_update_refusals.insert(key(LAST));
        let mut next = config.clone();
        let mut neighbors = next.neighbors.all_mut();
        let first = neighbors.next().unwrap();
        match mode {
            "control" => first.description = Some("control".into()),
            "opt-out" => first.fast_external_failover = Some(false),
            _ => first.admin_down = Some(true),
        }
        neighbors.next().unwrap().max_prefixes = Some(500);
        neighbors.next().unwrap().description = Some("last".into());
        drop(neighbors);
        let actions = plan_reload_peer_actions(&config, &next).unwrap();
        let room = commands.max_capacity();
        let slots = if mode == "disable" {
            Some(commands.reserve_many(room).await.unwrap())
        } else {
            None
        };
        let mut apply = Box::pin(mgr.apply_reload_generation(
            next,
            actions,
            PreparedDatasetGeneration::default(),
        ));
        let outcome = tokio::time::timeout(Duration::from_secs(6), async {
            let mut sent = false;
            loop {
                tokio::select! {
                    result = &mut apply => break result,
                    msg = received.recv() => {
                        if let PeerCommand::UpdateRuntimeConfig { reply, .. } = msg.unwrap() {
                            if !sent {
                                sent = true;
                                links.send(Arc::new(loopback_links(false, true))).unwrap();
                                assert!(futures::poll!(&mut apply).is_pending());
                            }
                            reply.send(Ok(false)).unwrap();
                        }
                    }
                }
            }
        })
        .await
        .unwrap();
        drop(apply);
        drop(slots);
        assert!(
            matches!(outcome, ReloadGenerationOutcome::FullyCompensated(_)),
            "{mode}: {outcome:?}"
        );
        assert_eq!(mgr.link_check.handled, 1);
        assert_eq!(mgr.peers[&key(SOURCE)].session_id(), id);
        assert!(mgr.peers[&key(SOURCE)].enabled);
        assert!(
            mgr.peers[&key(SOURCE)]
                .transport_config
                .fast_external_failover
        );
        mgr.retry_link_checks();
        let state = PeerHandle::query_state_with(commands.clone(), Duration::from_secs(1))
            .await
            .unwrap()
            .fsm_state;
        task.abort();
        if state == SessionState::Established {
            missed.push(mode);
        }
    }
    assert!(
        missed.is_empty(),
        "still up on a link that is down: {missed:?}"
    );
}
