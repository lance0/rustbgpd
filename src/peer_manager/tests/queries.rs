use super::*;

#[tokio::test]
async fn closed_internal_command_lane_disables_after_first_poll() {
    // Load-bearing: removing the close-to-disabled transition leaves the
    // receiver present and makes every later receive immediately ready.
    let (internal_tx, internal_rx) = mpsc::channel(1);
    drop(internal_tx);
    let mut internal_rx = Some(internal_rx);

    assert!(
        PeerManager::receive_internal_command(&mut internal_rx)
            .await
            .is_none()
    );
    assert!(internal_rx.is_none());

    let mut second = std::pin::pin!(PeerManager::receive_internal_command(&mut internal_rx));
    assert!(matches!(
        futures::poll!(second.as_mut()),
        std::task::Poll::Pending
    ));
}

#[tokio::test]
async fn closed_internal_command_lane_keeps_public_actor_live() {
    // Load-bearing: treating private-lane closure as actor shutdown makes the
    // initial poll Ready and prevents the bounded public command round-trip.
    let (tx, rx) = mpsc::channel(16);
    let (rib_tx, _rib_rx) = mpsc::channel(64);
    let manager = PeerManager::new(
        rx,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        BgpMetrics::new(),
        rib_tx,
        None,
    );
    let mut actor = Box::pin(manager.run());
    assert!(matches!(
        futures::poll!(actor.as_mut()),
        std::task::Poll::Pending
    ));
    let handle = tokio::spawn(actor);

    let (reply_tx, reply_rx) = oneshot::channel();
    tx.send(PeerManagerCommand::ListDynamicRanges { reply: reply_tx })
        .await
        .unwrap();
    let ranges = tokio::time::timeout(Duration::from_secs(1), reply_rx)
        .await
        .expect("public command stalled after the private lane closed")
        .unwrap();
    assert!(ranges.is_empty());

    tx.send(PeerManagerCommand::Shutdown).await.unwrap();
    tokio::time::timeout(Duration::from_secs(1), handle)
        .await
        .expect("peer manager did not shut down")
        .unwrap();
}

/// A readiness ping is an actor-liveness check, not an inventory request. A
/// session command queue that cannot currently accept `QueryState` must not
/// delay either the ordinary fallback or the dedicated readiness lane.
#[tokio::test]
async fn ping_on_both_manager_lanes_does_not_query_stalled_session_state() {
    let (tx, rx) = mpsc::channel(4);
    let (readiness_tx, readiness_rx) = mpsc::channel(4);
    let (rib_tx, _rib_rx) = mpsc::channel(8);
    let mut manager = PeerManager::new(
        rx,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        BgpMetrics::new(),
        rib_tx,
        None,
    )
    .with_readiness_queries(readiness_rx);
    let peer: IpAddr = "192.0.2.1".parse().unwrap();
    let (release, release_rx) = oneshot::channel();
    let (observed, mut observations) = mpsc::unbounded_channel();
    insert_test_managed_peer(
        &mut manager,
        peer,
        blocked_snapshot_query_handle(peer, release_rx, observed),
        false,
    );
    let actor = tokio::spawn(manager.run());

    let (ordinary_reply, ordinary_response) = oneshot::channel();
    tx.send(PeerManagerCommand::Ping {
        reply: ordinary_reply,
    })
    .await
    .unwrap();
    tokio::time::timeout(Duration::from_secs(1), ordinary_response)
        .await
        .expect("ordinary ping must not wait for session state")
        .expect("ordinary ping reply");

    let (readiness_reply, readiness_response) = oneshot::channel();
    readiness_tx
        .send(PeerManagerReadinessQuery::Ping {
            reply: readiness_reply,
        })
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(1), readiness_response)
        .await
        .expect("dedicated ping must not wait for session state")
        .expect("dedicated ping reply");

    assert!(
        observations.try_recv().is_err(),
        "neither ping may fan out a session-state query"
    );

    release.send(()).unwrap();
    tx.send(PeerManagerCommand::Shutdown).await.unwrap();
    actor.await.unwrap();
    assert!(
        observations.try_recv().is_err(),
        "no delayed session-state query may outlive either ping"
    );
}

fn blocked_snapshot_query_handle(
    peer: IpAddr,
    release: oneshot::Receiver<()>,
    observed: mpsc::UnboundedSender<&'static str>,
) -> PeerHandle {
    use rustbgpd_transport::PeerCommand;

    let (commands, mut receiver) = mpsc::channel(1);
    commands
        .try_send(PeerCommand::Start)
        .expect("pre-fill the session command channel");
    let task = tokio::spawn(async move {
        let _ = release.await;
        assert!(matches!(receiver.recv().await, Some(PeerCommand::Start)));
        while let Some(command) = receiver.recv().await {
            match command {
                PeerCommand::QueryState { reply } => {
                    let _ = observed.send("state");
                    let _ = reply.send(policy_test_peer_state(peer, SessionState::Established));
                }
                PeerCommand::QueryWarmCheckpointState { reply } => {
                    let _ = observed.send("warm");
                    let _ = reply.send(eligible_warm_checkpoint_state());
                }
                PeerCommand::Shutdown | PeerCommand::Stop { .. } | PeerCommand::CollisionDump => {
                    break;
                }
                _ => {}
            }
        }
        Ok(())
    });
    PeerHandle::from_parts(commands, task)
}

async fn assert_canceled_list_peers_releases_driver(use_operator_lane: bool) {
    let (tx, rx) = mpsc::channel(1);
    let (operator_tx, operator_rx) = mpsc::channel(1);
    let (rib_tx, _rib_rx) = mpsc::channel(8);
    let manager = PeerManager::new(
        rx,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        BgpMetrics::new(),
        rib_tx,
        None,
    );
    let mut manager = if use_operator_lane {
        manager.with_operator_queries(operator_rx)
    } else {
        manager
    };
    let peer: IpAddr = "192.0.2.1".parse().unwrap();
    let (release, release_rx) = oneshot::channel();
    let (observed, mut observations) = mpsc::unbounded_channel();
    insert_test_managed_peer(
        &mut manager,
        peer,
        blocked_snapshot_query_handle(peer, release_rx, observed),
        false,
    );
    let actor = tokio::spawn(manager.run());

    let (canceled_reply, canceled_response) = oneshot::channel();
    if use_operator_lane {
        operator_tx
            .send(
                PeerManagerOperatorQuery::ListPeers {
                    reply: canceled_reply,
                }
                .into(),
            )
            .await
            .unwrap();
    } else {
        tx.send(PeerManagerCommand::ListPeers {
            reply: canceled_reply,
        })
        .await
        .unwrap();
    }
    // The bounded peer-manager/operator channel accepting another item proves
    // the actor consumed the snapshot request. Its one session query is then
    // synchronously spawned and parked behind the deliberately full channel.
    while if use_operator_lane {
        operator_tx.capacity() == 0
    } else {
        tx.capacity() == 0
    } {
        tokio::task::yield_now().await;
    }
    tokio::task::yield_now().await;

    let later_tx = tx.clone();
    let later_command = tokio::spawn(async move { subscribe_session_events(&later_tx).await });
    tokio::task::yield_now().await;
    assert!(
        !later_command.is_finished(),
        "later manager command waits behind the live snapshot"
    );
    drop(canceled_response);
    for _ in 0..10 {
        tokio::task::yield_now().await;
        if later_command.is_finished() {
            break;
        }
    }
    assert!(
        later_command.is_finished(),
        "canceling the snapshot releases the manager without advancing time"
    );
    drop(later_command.await.unwrap());

    release.send(()).unwrap();
    for _ in 0..5 {
        tokio::task::yield_now().await;
    }
    assert!(
        observations.try_recv().is_err(),
        "the canceled driver must not admit a late QueryState"
    );

    let (reply, response) = oneshot::channel();
    if use_operator_lane {
        operator_tx
            .send(PeerManagerOperatorQuery::ListPeers { reply }.into())
            .await
            .unwrap();
    } else {
        tx.send(PeerManagerCommand::ListPeers { reply })
            .await
            .unwrap();
    }
    let peers = response.await.unwrap();
    assert_eq!(peers.len(), 1);
    assert_eq!(observations.recv().await, Some("state"));
    assert!(observations.try_recv().is_err());

    tx.send(PeerManagerCommand::Shutdown).await.unwrap();
    actor.await.unwrap();
}

/// Load-bearing ordinary-lane proof: detaching the spawned `QueryState` driver
/// leaves it queued after aggregate cancellation, so freeing the slot observes
/// a late first query and the exact-one assertion fails.
#[tokio::test(start_paused = true)]
async fn canceled_ordinary_list_peers_aborts_blocked_session_driver() {
    assert_canceled_list_peers_releases_driver(false).await;
}

/// Load-bearing operator-lane proof: bypassing the shared complete-only
/// answer path or detaching its driver admits a late `QueryState` after the
/// operator caller is gone.
#[tokio::test(start_paused = true)]
async fn canceled_operator_list_peers_aborts_blocked_session_driver() {
    assert_canceled_list_peers_releases_driver(true).await;
}

/// Load-bearing warm-capture proof: detaching `QueryWarmCheckpointState` leaves
/// it queued after cancellation, so freeing the slot observes a late warm
/// query before the next all-or-nothing capture.
#[tokio::test(start_paused = true)]
async fn canceled_warm_checkpoint_aborts_blocked_session_driver() {
    let (tx, rx) = mpsc::channel(1);
    let (rib_tx, _rib_rx) = mpsc::channel(8);
    let mut manager = PeerManager::new(
        rx,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        BgpMetrics::new(),
        rib_tx,
        None,
    );
    let peer: IpAddr = "192.0.2.1".parse().unwrap();
    let (release, release_rx) = oneshot::channel();
    let (observed, mut observations) = mpsc::unbounded_channel();
    insert_test_managed_peer(
        &mut manager,
        peer,
        blocked_snapshot_query_handle(peer, release_rx, observed),
        false,
    );
    let actor = tokio::spawn(manager.run());

    let (reply, response) = oneshot::channel();
    tx.send(PeerManagerCommand::QueryWarmCheckpointCapture { reply })
        .await
        .unwrap();
    while tx.capacity() == 0 {
        tokio::task::yield_now().await;
    }
    tokio::task::yield_now().await;
    let later_tx = tx.clone();
    let later_command = tokio::spawn(async move { subscribe_session_events(&later_tx).await });
    tokio::task::yield_now().await;
    assert!(!later_command.is_finished());
    drop(response);
    for _ in 0..10 {
        tokio::task::yield_now().await;
        if later_command.is_finished() {
            break;
        }
    }
    assert!(later_command.is_finished());
    drop(later_command.await.unwrap());

    release.send(()).unwrap();
    for _ in 0..5 {
        tokio::task::yield_now().await;
    }
    assert!(observations.try_recv().is_err());

    let (reply, response) = oneshot::channel();
    tx.send(PeerManagerCommand::QueryWarmCheckpointCapture { reply })
        .await
        .unwrap();
    let capture = response.await.unwrap().unwrap();
    assert_eq!(capture.sessions.len(), 1);
    assert_eq!(observations.recv().await, Some("warm"));
    assert!(observations.try_recv().is_err());

    tx.send(PeerManagerCommand::Shutdown).await.unwrap();
    actor.await.unwrap();
}

enum HeldSnapshotReply {
    State(IpAddr, oneshot::Sender<PeerSessionState>),
    Warm(IpAddr, oneshot::Sender<WarmCheckpointSessionState>),
}

impl HeldSnapshotReply {
    fn peer(&self) -> IpAddr {
        match self {
            Self::State(peer, _) | Self::Warm(peer, _) => *peer,
        }
    }

    fn is_closed(&self) -> bool {
        match self {
            Self::State(_, reply) => reply.is_closed(),
            Self::Warm(_, reply) => reply.is_closed(),
        }
    }
}

fn held_snapshot_query_handle(
    peer: IpAddr,
    warm: bool,
    admitted: mpsc::UnboundedSender<HeldSnapshotReply>,
) -> PeerHandle {
    use rustbgpd_transport::PeerCommand;

    let (commands, mut receiver) = mpsc::channel(1);
    let task = tokio::spawn(async move {
        while let Some(command) = receiver.recv().await {
            match command {
                PeerCommand::QueryState { reply } if !warm => {
                    let _ = admitted.send(HeldSnapshotReply::State(peer, reply));
                    break;
                }
                PeerCommand::QueryWarmCheckpointState { reply } if warm => {
                    let _ = admitted.send(HeldSnapshotReply::Warm(peer, reply));
                    break;
                }
                _ => {}
            }
        }
        Ok(())
    });
    PeerHandle::from_parts(commands, task)
}

fn blocked_cohort_query_handle(
    release: oneshot::Receiver<()>,
    settled: mpsc::UnboundedSender<bool>,
) -> PeerHandle {
    use rustbgpd_transport::PeerCommand;

    let (commands, mut receiver) = mpsc::channel(1);
    commands
        .try_send(PeerCommand::Start)
        .expect("pre-fill cohort command channel");
    let task = tokio::spawn(async move {
        let _ = release.await;
        assert!(matches!(receiver.recv().await, Some(PeerCommand::Start)));
        let admitted = receiver.recv().await.is_some_and(|command| {
            matches!(
                command,
                PeerCommand::QueryState { .. } | PeerCommand::QueryWarmCheckpointState { .. }
            )
        });
        let _ = settled.send(admitted);
        Ok(())
    });
    PeerHandle::from_parts(commands, task)
}

async fn assert_canceled_snapshot_cohort_aborts_every_driver(warm: bool) {
    const PEERS: usize = 32;
    const ADMITTED: usize = 7;

    let mut manager = test_peer_manager();
    let (admitted, mut admitted_rx) = mpsc::unbounded_channel();
    let (settled, mut settled_rx) = mpsc::unbounded_channel();
    let mut releases = Vec::new();
    for index in 1..=PEERS {
        let peer = IpAddr::V4(Ipv4Addr::new(198, 51, 100, u8::try_from(index).unwrap()));
        let handle = if index <= ADMITTED {
            held_snapshot_query_handle(peer, warm, admitted.clone())
        } else {
            let (release, release_rx) = oneshot::channel();
            releases.push(release);
            blocked_cohort_query_handle(release_rx, settled.clone())
        };
        insert_test_managed_peer(&mut manager, peer, handle, false);
    }
    drop(admitted);
    drop(settled);

    let collector = tokio::spawn(async move {
        if warm {
            let _ = manager.query_warm_checkpoint_capture().await;
        } else {
            let _ = manager.list_peers().await;
        }
    });
    let mut admitted_replies = Vec::with_capacity(ADMITTED);
    for _ in 0..ADMITTED {
        admitted_replies.push(admitted_rx.recv().await.unwrap());
    }
    let admitted_peers: BTreeSet<_> = admitted_replies
        .iter()
        .map(HeldSnapshotReply::peer)
        .collect();
    assert_eq!(admitted_peers.len(), ADMITTED);

    collector.abort();
    assert!(collector.await.unwrap_err().is_cancelled());
    assert!(
        admitted_replies.iter().all(HeldSnapshotReply::is_closed),
        "every admitted session reply receiver closes synchronously"
    );

    for release in releases {
        release.send(()).unwrap();
    }
    for _ in ADMITTED..PEERS {
        assert_eq!(
            settled_rx.recv().await,
            Some(false),
            "a driver waiting for a remaining session slot must not be admitted"
        );
    }
    assert!(settled_rx.try_recv().is_err());
}

/// Load-bearing high-cardinality `QueryState` proof: plain `JoinHandles` detach
/// when the collector is canceled, so all 25 blocked drivers become admitted
/// after their slots are freed and the exact-empty assertion fails.
#[tokio::test(start_paused = true)]
async fn canceled_list_peers_cohort_aborts_admitted_and_blocked_drivers() {
    assert_canceled_snapshot_cohort_aborts_every_driver(false).await;
}

/// Load-bearing high-cardinality warm proof: plain `JoinHandles` detach when the
/// capture is canceled, so blocked `QueryWarmCheckpointState` drivers enter the
/// session channels and admitted reply senders stay open.
#[tokio::test(start_paused = true)]
async fn canceled_warm_checkpoint_cohort_aborts_admitted_and_blocked_drivers() {
    assert_canceled_snapshot_cohort_aborts_every_driver(true).await;
}

#[tokio::test]
async fn canceled_ordinary_list_peers_skips_session_queries() {
    let (tx, rx) = mpsc::channel(8);
    let (rib_tx, _rib_rx) = mpsc::channel(8);
    let mut manager = PeerManager::new(
        rx,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        BgpMetrics::new(),
        rib_tx,
        None,
    );
    let peer: IpAddr = "192.0.2.1".parse().unwrap();
    let counters = Arc::new(FakePeerCounters::default());
    insert_test_managed_peer(
        &mut manager,
        peer,
        fake_peer_handle(peer, SessionState::Established, None, counters.clone()),
        false,
    );
    let stale_peer: IpAddr = "192.0.2.2".parse().unwrap();
    let (stale_commands, stale_receiver) = mpsc::channel(1);
    let stale_task = tokio::spawn(async move {
        drop(stale_receiver);
        Ok::<(), rustbgpd_transport::TransportError>(())
    });
    insert_test_managed_peer(
        &mut manager,
        stale_peer,
        PeerHandle::from_parts(stale_commands, stale_task),
        false,
    );
    let actor = tokio::spawn(manager.run());
    tokio::task::yield_now().await;

    let (reply, receiver) = oneshot::channel();
    drop(receiver);
    tx.send(PeerManagerCommand::ListPeers { reply })
        .await
        .unwrap();

    let (reply, receiver) = oneshot::channel();
    tx.send(PeerManagerCommand::ListPeers { reply })
        .await
        .unwrap();
    let peers = receiver.await.unwrap();
    assert_eq!(peers.len(), 2);
    assert!(
        peers.iter().any(|row| row.address == peer && !row.stale),
        "live row remains fresh"
    );
    assert!(
        peers
            .iter()
            .any(|row| row.address == stale_peer && row.stale),
        "unanswered row keeps the existing stale fallback"
    );
    assert_eq!(counters.query_state.load(Ordering::SeqCst), 1);

    tx.send(PeerManagerCommand::Shutdown).await.unwrap();
    actor.await.unwrap();
}

#[tokio::test]
async fn canceled_plan_drops_rib_snapshot_and_actor_answers_later_command() {
    let config = load_test_config(
        r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
prometheus_addr = "127.0.0.1:9179"
log_format = "json"
"#,
    );
    let candidate = toml::to_string_pretty(&config).unwrap();
    let (tx, rx) = mpsc::channel(8);
    let (rib_tx, mut rib_rx) = mpsc::channel(8);
    let manager = PeerManager::new_with_config(
        rx,
        mpsc::channel(1).1,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        BgpMetrics::new(),
        rib_tx,
        None,
        None,
        config,
    );
    let actor = tokio::spawn(manager.run());

    let (plan_reply, plan_receiver) = oneshot::channel();
    tx.send(PeerManagerCommand::PlanConfigTransaction {
        candidate_toml: candidate,
        expected_runtime_snapshot_token: None,
        verify_external_inputs: true,
        operator_sources: false,
        reply: plan_reply,
    })
    .await
    .unwrap();
    let RibUpdate::QueryUpdateGroupSnapshot { mut reply } = rib_rx.recv().await.unwrap() else {
        panic!("plan did not request its RIB snapshot");
    };
    drop(plan_receiver);
    tokio::time::timeout(Duration::from_secs(1), reply.closed())
        .await
        .expect("abandoned plan kept its RIB snapshot receiver alive");

    let (policies_reply, policies_receiver) = oneshot::channel();
    tx.send(PeerManagerCommand::ListPolicies {
        reply: policies_reply,
    })
    .await
    .unwrap();
    let _ = tokio::time::timeout(Duration::from_secs(1), policies_receiver)
        .await
        .expect("actor remained blocked on the abandoned RIB snapshot")
        .unwrap();

    tx.send(PeerManagerCommand::Shutdown).await.unwrap();
    actor.await.unwrap();
}

/// Both internal planners are reads. Cancellation must release the actor
/// during RIB queue admission as well as after the snapshot request is sent.
#[tokio::test]
async fn canceled_preloaded_plans_release_actor_during_rib_admission_and_reply() {
    for accepted in [false, true] {
        for full_queue in [false, true] {
            let config = load_test_config(
                r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179
[global.telemetry]
prometheus_addr = "127.0.0.1:9179"
log_format = "json"
"#,
            );
            let (tx, rx) = mpsc::channel(8);
            let (internal_tx, internal_rx) = mpsc::channel(1);
            let (rib_tx, mut rib_rx) = mpsc::channel(1);
            let (filler_reply, _filler_receiver) = oneshot::channel();
            if full_queue {
                rib_tx
                    .send(RibUpdate::QueryUpdateGroupSnapshot {
                        reply: filler_reply,
                    })
                    .await
                    .unwrap();
            }
            let manager = PeerManager::new_with_config(
                rx,
                internal_rx,
                65001,
                Ipv4Addr::new(10, 0, 0, 1),
                None,
                None,
                BgpMetrics::new(),
                rib_tx,
                None,
                None,
                config.clone(),
            );
            let actor = tokio::spawn(manager.run());
            let (reply, receiver) = oneshot::channel();
            let command = if accepted {
                InternalCommand::PlanAcceptedTransactionConfig {
                    snapshot: crate::config::AcceptedConfigSnapshot::from_config_for_test(config),
                    expected_runtime_snapshot_token: None,
                    read_coordinator: None,
                    restore: false,
                    reply,
                }
            } else {
                InternalCommand::PlanTransactionConfig {
                    candidate: Box::new(config),
                    expected_runtime_snapshot_token: None,
                    reply,
                }
            };
            internal_tx.send(command).await.unwrap();
            // With capacity one, reserving the next slot establishes that
            // the actor consumed this plan before its receiver is dropped.
            drop(internal_tx.reserve().await.unwrap());
            let snapshot_reply = if full_queue {
                None
            } else {
                let RibUpdate::QueryUpdateGroupSnapshot { reply } = rib_rx.recv().await.unwrap()
                else {
                    panic!("preloaded plan did not request a RIB snapshot");
                };
                Some(reply)
            };
            drop(receiver);
            if let Some(mut reply) = snapshot_reply {
                tokio::time::timeout(Duration::from_secs(1), reply.closed())
                    .await
                    .expect("abandoned preloaded plan retained its snapshot receiver");
            }
            let (reply, receiver) = oneshot::channel();
            tx.send(PeerManagerCommand::ListPolicies { reply })
                .await
                .unwrap();
            tokio::time::timeout(Duration::from_secs(1), receiver)
                .await
                .expect("abandoned preloaded plan blocked later actor commands")
                .unwrap();
            tx.send(PeerManagerCommand::Shutdown).await.unwrap();
            actor.await.unwrap();
        }
    }
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "one actor fixture establishes staged refusal, compensation, retry, and closed admission"
)]
async fn rollback_preview_rejects_staged_fib_baseline_then_retries_after_compensation() {
    let mut config = load_test_config(
        r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179
[global.telemetry]
prometheus_addr = "127.0.0.1:9179"
log_format = "json"
"#,
    );
    config.fib_tables = vec![crate::test_support::basic_fib_table("main", 1001)];
    let snapshot = crate::config::AcceptedConfigSnapshot::from_config_for_test(config.clone());
    let coordinator = rustbgpd_api::server::RuntimeConfigCoordinator::new();
    let (tx, rx) = mpsc::channel(8);
    let (internal_tx, internal_rx) = mpsc::channel(1);
    let (rib_tx, mut rib_rx) = mpsc::channel(1);
    let manager = PeerManager::new_with_config(
        rx,
        internal_rx,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        BgpMetrics::new(),
        rib_tx,
        None,
        None,
        config.clone(),
    );
    let actor = tokio::spawn(manager.run());
    // FIB CRUD stages current_config before persistence without setting
    // config_snapshot_staged. The coordinator still owns this intermediate state.
    let mutation = coordinator.acquire().await.unwrap();
    let (reply, receiver) = oneshot::channel();
    tx.send(PeerManagerCommand::StageFibTables {
        tables: Vec::new(),
        reply,
    })
    .await
    .unwrap();
    receiver.await.unwrap().unwrap();
    let (reply, receiver) = oneshot::channel();
    internal_tx
        .send(InternalCommand::PlanAcceptedTransactionConfig {
            snapshot: snapshot.clone(),
            expected_runtime_snapshot_token: None,
            read_coordinator: Some(coordinator.clone()),
            restore: false,
            reply,
        })
        .await
        .unwrap();
    let error = tokio::time::timeout(Duration::from_secs(1), receiver)
        .await
        .expect("busy preview must fail without waiting for its mutation owner")
        .unwrap()
        .unwrap_err();
    assert!(matches!(
        error,
        RuntimeConfigTransactionPlanError::Unavailable(_)
    ));
    assert!(matches!(
        rib_rx.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    ));
    // Model persistence failure restoring the prior snapshot before releasing
    // ownership. A later preview must compare with that committed baseline.
    let (ack, receiver) = oneshot::channel();
    internal_tx
        .send(InternalCommand::ReplaceConfigSnapshot {
            config: Box::new(config),
            deletions: Vec::new(),
            ack: Some(ack),
        })
        .await
        .unwrap();
    receiver.await.unwrap().unwrap();
    drop(mutation);
    let (reply, receiver) = oneshot::channel();
    internal_tx
        .send(InternalCommand::PlanAcceptedTransactionConfig {
            snapshot: snapshot.clone(),
            expected_runtime_snapshot_token: None,
            read_coordinator: Some(coordinator.clone()),
            restore: false,
            reply,
        })
        .await
        .unwrap();
    let Some(RibUpdate::QueryUpdateGroupSnapshot { reply }) = rib_rx.recv().await else {
        panic!("retry must enter pure planning");
    };
    let permit = coordinator
        .try_acquire()
        .expect("preview must release coordinator before RIB wait");
    drop(permit);
    reply
        .send(rustbgpd_rib::UpdateGroupSnapshot::default())
        .unwrap();
    let plan = receiver.await.unwrap().unwrap().plan;
    assert_eq!(
        plan.status,
        rustbgpd_api::peer_types::RuntimeConfigTransactionStatus::Noop
    );
    coordinator.close();
    let (reply, receiver) = oneshot::channel();
    internal_tx
        .send(InternalCommand::PlanAcceptedTransactionConfig {
            snapshot,
            expected_runtime_snapshot_token: None,
            read_coordinator: Some(coordinator),
            restore: false,
            reply,
        })
        .await
        .unwrap();
    assert!(matches!(
        receiver.await.unwrap(),
        Err(RuntimeConfigTransactionPlanError::Unavailable(_))
    ));
    tx.send(PeerManagerCommand::Shutdown).await.unwrap();
    actor.await.unwrap();
}

#[tokio::test]
async fn staged_fib_table_colliding_with_evpn_ip_vrf_is_rejected() {
    // Runtime SetFibTable stages its candidate through
    // `validate_structure`, so a table whose table_id equals an
    // `[[evpn_ip_vrfs]]` table_id must be rejected on the same rule as
    // config load: both would install routes into the same kernel
    // table under conflicting ownership.
    let mut config = load_test_config(
        r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179
[global.telemetry]
prometheus_addr = "127.0.0.1:9179"
log_format = "json"

[[evpn_ip_vrfs]]
name = "tenant-blue"
vni = 5000
rd = "10.0.0.1:5000"
route_targets = ["65000:5000"]
local_vtep_ip = "10.0.0.1"
router_mac = "02:00:00:00:00:01"
vrf_device = "vrf-blue"
l3vxlan_device = "l3vxlan5000"
table_id = 5000
"#,
    );
    config.fib_tables = vec![crate::test_support::basic_fib_table("edge", 1000)];
    let (tx, rx) = mpsc::channel(8);
    let (_internal_tx, internal_rx) = mpsc::channel(1);
    let (rib_tx, _rib_rx) = mpsc::channel(1);
    let manager = PeerManager::new_with_config(
        rx,
        internal_rx,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        BgpMetrics::new(),
        rib_tx,
        None,
        None,
        config,
    );
    let actor = tokio::spawn(manager.run());

    // A staged table claiming the IP-VRF's table_id fails staging.
    let table = crate::test_support::basic_fib_table("colliding", 5000);
    let snapshot_table = rustbgpd_api::peer_types::FibTableSnapshot {
        name: table.name.clone(),
        table_id: table.table_id,
        metric: table.metric,
        protocol: table.protocol,
        resolve_via_table: table.resolve_via_table,
        families: table.families.clone(),
        allowed_peer_groups: table.allowed_peer_groups.clone(),
        allowed_neighbors: table.allowed_neighbors.clone(),
        max_routes: table.max_routes,
        maximum_paths: table.maximum_paths,
        maximum_paths_ebgp: table.maximum_paths_ebgp,
        maximum_paths_ibgp: table.maximum_paths_ibgp,
        policy: table.policy.clone(),
        allow_default_route: table.allow_default_route,
    };
    let (reply, receiver) = oneshot::channel();
    tx.send(PeerManagerCommand::StageFibTables {
        tables: vec![snapshot_table],
        reply,
    })
    .await
    .unwrap();
    let error = receiver
        .await
        .expect("staging must reply")
        .expect_err("a table colliding with an evpn_ip_vrfs table_id must be rejected");
    assert!(
        error.contains("collides with a [[fib_tables]] table_id"),
        "unexpected rejection reason: {error}"
    );
    assert!(error.contains("tenant-blue"), "unexpected reason: {error}");

    // A distinct table_id stages cleanly.
    let table = crate::test_support::basic_fib_table("distinct", 1001);
    let snapshot_table = rustbgpd_api::peer_types::FibTableSnapshot {
        name: table.name.clone(),
        table_id: table.table_id,
        metric: table.metric,
        protocol: table.protocol,
        resolve_via_table: table.resolve_via_table,
        families: table.families.clone(),
        allowed_peer_groups: table.allowed_peer_groups.clone(),
        allowed_neighbors: table.allowed_neighbors.clone(),
        max_routes: table.max_routes,
        maximum_paths: table.maximum_paths,
        maximum_paths_ebgp: table.maximum_paths_ebgp,
        maximum_paths_ibgp: table.maximum_paths_ibgp,
        policy: table.policy.clone(),
        allow_default_route: table.allow_default_route,
    };
    let (reply, receiver) = oneshot::channel();
    tx.send(PeerManagerCommand::StageFibTables {
        tables: vec![snapshot_table],
        reply,
    })
    .await
    .unwrap();
    receiver
        .await
        .expect("staging must reply")
        .expect("a distinct table_id must stage");

    tx.send(PeerManagerCommand::Shutdown).await.unwrap();
    actor.await.unwrap();
}

#[tokio::test]
async fn validation_policy_posture_uses_installed_static_and_dynamic_truth() {
    use rustbgpd_api::peer_types::ValidationPolicyDisposition;

    let mut manager = test_peer_manager();
    let static_peer: IpAddr = "192.0.2.10".parse().unwrap();
    insert_test_managed_peer(
        &mut manager,
        static_peer,
        stalled_policy_query_handle(),
        false,
    );
    manager
        .peers
        .get_mut(&key(static_peer))
        .unwrap()
        .import_policy = Some(validation_policy_chain(ImportValidationDependency::Rpki));
    let enforced = manager.validation_policy_posture();
    assert_eq!(
        enforced.rpki_invalid.disposition,
        ValidationPolicyDisposition::Enforced
    );

    let dynamic_peer: IpAddr = "192.0.2.20".parse().unwrap();
    insert_test_managed_peer(
        &mut manager,
        dynamic_peer,
        stalled_policy_query_handle(),
        false,
    );
    let dynamic = manager.peers.get_mut(&key(dynamic_peer)).unwrap();
    dynamic.is_dynamic = true;
    dynamic.import_policy = None;

    // The empty config catalog deliberately disagrees with the installed
    // static chain: the query must read manager-owned installed state.
    let snapshot = manager.validation_policy_posture();
    assert_eq!(snapshot.scopes.len(), 2);
    assert_eq!(snapshot.scopes[0].scope, static_peer.to_string());
    assert_eq!(snapshot.scopes[0].kind, "static_peer");
    assert_eq!(
        snapshot.scopes[0].rpki_invalid.disposition,
        ValidationPolicyDisposition::Enforced
    );
    assert_eq!(snapshot.scopes[1].kind, "dynamic_peer");
    assert_eq!(
        snapshot.scopes[1].rpki_invalid.disposition,
        ValidationPolicyDisposition::Unenforced
    );
    assert_eq!(
        snapshot.rpki_invalid.disposition,
        ValidationPolicyDisposition::Unenforced
    );
    assert!(snapshot.complete);
    assert_eq!(snapshot.omitted, 0);
}

/// `rbgp doctor` warns unless every applicable scope is enforced, so an
/// installed `.rpol` chain that rejects on a computed comparison before its
/// invalid checks must reach the posture answer as enforced.
#[tokio::test]
async fn validation_policy_posture_enforced_behind_computed_comparison() {
    use rustbgpd_api::peer_types::ValidationPolicyDisposition::{Enforced, Unknown};
    use rustbgpd_policy::{NamedPolicy, rpol::compile_rpol, sets::SetStore};

    let mut manager = test_peer_manager();
    let peer: IpAddr = "192.0.2.10".parse().unwrap();
    insert_test_managed_peer(&mut manager, peer, stalled_policy_query_handle(), false);
    for (verdict, disposition, reason) in [
        ("reject", Enforced, "invalid_route_denied"),
        ("accept", Unknown, "indeterminate_policy"),
    ] {
        let source = format!(
            "policy import {{
                 term first {{ if route.communities.len >= 100 {{ {verdict} }} }}
                 term rpki {{ if route.rpki == invalid {{ reject }} }}
                 term aspa {{ if route.aspa == invalid {{ reject }} }}
                 term rest {{ accept }}
             }}"
        );
        let policy = compile_rpol(&source, &mut SetStore::new()).unwrap();
        manager.peers.get_mut(&key(peer)).unwrap().import_policy = Some(PolicyChain::from_named(
            vec![NamedPolicy::from_rpol("import".into(), Arc::new(policy))],
        ));
        let snapshot = manager.validation_policy_posture();
        for (axis, scope) in [
            (&snapshot.rpki_invalid, &snapshot.scopes[0].rpki_invalid),
            (&snapshot.aspa_invalid, &snapshot.scopes[0].aspa_invalid),
        ] {
            assert_eq!(axis.disposition, disposition, "{verdict}");
            assert_eq!(scope.disposition, disposition, "{verdict}");
            assert_eq!(scope.reason, reason, "{verdict}");
        }
    }
}

/// The visit limit is shared by every scope. A large route server whose import
/// policy has the size of the rendered one must get an answer for each peer.
#[tokio::test]
async fn validation_policy_posture_covers_a_large_route_server() {
    use rustbgpd_api::peer_types::ValidationPolicyDisposition::Enforced;
    use rustbgpd_policy::{NamedPolicy, rpol::compile_rpol, sets::SetStore};

    let rejects = (0..15)
        .map(|n| format!("term r{n} {{ if route.med == {n} {{ reject }} }}"))
        .collect::<Vec<_>>()
        .join("\n");
    let source = format!(
        "asn-set bad {{ 64512 }}
         policy import {{
             term path {{
                 for asn in route.as-path {{
                     if route.as-path.len >= 33 {{ break }}
                     if asn in bad {{ reject }}
                 }}
             }}
             {rejects}
             term rpki {{ if route.rpki == invalid {{ reject }} }}
             term aspa {{ if route.aspa == invalid {{ reject }} }}
         }}"
    );
    let policy = Arc::new(compile_rpol(&source, &mut SetStore::new()).unwrap());
    let chain = PolicyChain::from_named(vec![NamedPolicy::from_rpol("import".into(), policy)]);
    let mut manager = test_peer_manager();
    for host in 0..2_000_u32 {
        let peer = IpAddr::V4(Ipv4Addr::from(0x0A00_0001 + host));
        insert_test_managed_peer(&mut manager, peer, stalled_policy_query_handle(), false);
        manager.peers.get_mut(&key(peer)).unwrap().import_policy = Some(chain.clone());
    }
    let snapshot = manager.validation_policy_posture();
    assert_eq!(snapshot.scopes.len(), 2_000);
    assert_eq!(snapshot.rpki_invalid.disposition, Enforced);
    assert_eq!(snapshot.aspa_invalid.disposition, Enforced);
}

/// ASPA validation does not apply to iBGP (draft-ietf-sidrops-aspa-verification-34
/// §6.2): every iBGP-learned route is `Unknown`, so an ASPA-invalid deny on an
/// iBGP session can never match. An iBGP session must not keep the ASPA posture
/// (and `rbgp doctor`'s `aspa.invalid_route_policy`) at Unenforced when every
/// eBGP session denies ASPA-invalid routes. RPKI still applies to iBGP, so its
/// posture stays Unenforced for the same peer.
#[tokio::test]
async fn aspa_posture_does_not_require_an_aspa_deny_on_ibgp_sessions() {
    use rustbgpd_api::peer_types::ValidationPolicyDisposition;

    let mut manager = test_peer_manager();
    let ebgp: IpAddr = "192.0.2.10".parse().unwrap();
    insert_test_managed_peer(&mut manager, ebgp, stalled_policy_query_handle(), false);
    manager.peers.get_mut(&key(ebgp)).unwrap().import_policy =
        Some(validation_policy_chain(ImportValidationDependency::Aspa));
    let ibgp: IpAddr = "192.0.2.20".parse().unwrap();
    insert_test_managed_peer_with_asn(
        &mut manager,
        ibgp,
        65001,
        stalled_policy_query_handle(),
        false,
    );

    let snapshot = manager.validation_policy_posture();
    assert_eq!(
        snapshot.rpki_invalid.disposition,
        ValidationPolicyDisposition::Unenforced
    );
    assert_eq!(
        snapshot.aspa_invalid.disposition,
        ValidationPolicyDisposition::Enforced,
        "an iBGP session without an ASPA deny held the ASPA posture at {:?}",
        snapshot.aspa_invalid.disposition
    );
}

#[test]
fn validation_policy_posture_resolves_prospective_ranges_and_caps_before_resolution() {
    use rustbgpd_api::peer_types::ValidationPolicyDisposition;

    let range = |prefix: &str, peer_group: &str, remote_asn| crate::config::DynamicNeighborConfig {
        prefix: prefix.to_string(),
        peer_group: peer_group.to_string(),
        remote_asn,
        description: None,
        tcp_ao: None,
        bfd: None,
    };
    let mut manager = dynamic_test_manager();
    manager.current_config.global.ebgp_requires_policy = Some(true);
    manager.current_config.dynamic_neighbors = vec![
        range("198.51.100.17/24", "ix-members", 0),
        range("198.51.100.129/25", "ix-members", 65002),
    ];
    manager.dynamic_ranges.clear();
    let snapshot = manager.validation_policy_posture();
    assert_eq!(snapshot.scopes.len(), 2);
    assert_eq!(snapshot.scopes[0].scope, "198.51.100.0/24");
    assert_eq!(snapshot.scopes[1].scope, "198.51.100.128/25");
    assert!(snapshot.scopes.iter().all(|scope| {
        scope.kind == "dynamic_range"
            && scope.rpki_invalid.disposition == ValidationPolicyDisposition::Enforced
            && scope.rpki_invalid.reason == "invalid_route_denied"
    }));

    manager.current_config.dynamic_neighbors = vec![range("203.0.113.0/24", "missing", 65002)];
    let unresolved = manager.validation_policy_posture();
    assert_eq!(
        unresolved.scopes[0].rpki_invalid.reason,
        "resolution_failed"
    );

    manager.current_config.dynamic_neighbors = (0_u32..=4096)
        .map(|index| range(&format!("2001:db8::{index:x}/128"), "missing", 65002))
        .collect();
    let capped = manager.validation_policy_posture();
    assert_eq!(capped.scopes.len(), 4096);
    assert!(!capped.complete);
    assert_eq!(capped.omitted, 1);
    assert_eq!(
        capped.rpki_invalid.disposition,
        ValidationPolicyDisposition::Unknown
    );
    assert_eq!(capped.rpki_invalid.reason, "incomplete");
}

/// A manager with both read lanes (the operator lane sets the detached-read
/// limit) and two sessions that accept `QueryState` but never answer it, so
/// a peer snapshot's fan-out runs to its whole `PEER_QUERY_TIMEOUT`, as it
/// can while sessions drain a reload's exports.
fn manager_with_held_session_state() -> (
    PeerManager,
    mpsc::Sender<PeerManagerCommand>,
    mpsc::Sender<PeerManagerReadinessQuery>,
    mpsc::Sender<EnqueuedOperatorQuery>,
) {
    let (tx, rx) = mpsc::channel(4);
    let (readiness_tx, readiness_rx) = mpsc::channel(4);
    let (operator_tx, operator_rx) = mpsc::channel(4);
    let (rib_tx, _rib_rx) = mpsc::channel(8);
    let mut manager = PeerManager::new(
        rx,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        BgpMetrics::new(),
        rib_tx,
        None,
    )
    .with_readiness_queries(readiness_rx)
    .with_operator_queries(operator_rx);
    for host in 1..=2 {
        insert_test_managed_peer(
            &mut manager,
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, host)),
            stalled_policy_query_handle(),
            false,
        );
    }
    (manager, tx, readiness_tx, operator_tx)
}

/// Core probes over a stub RIB that answers every Loc-RIB count at once.
fn core_probe(
    command_tx: &mpsc::Sender<PeerManagerCommand>,
    readiness_tx: &mpsc::Sender<PeerManagerReadinessQuery>,
) -> rustbgpd_api::health_probe::CoreReadinessProbe {
    let (rib_tx, mut rib_rx) = mpsc::channel(4);
    tokio::spawn(async move {
        while let Some(update) = rib_rx.recv().await {
            if let RibUpdate::QueryLocRibCount { reply } = update {
                let _ = reply.send(0);
            }
        }
    });
    rustbgpd_api::health_probe::CoreReadinessProbe::new(command_tx.clone(), rib_tx)
        .with_peer_manager_readiness(readiness_tx.clone())
}

/// Issue `GetHealth` and `/readyz` while every session holds `QueryState`.
/// Both must answer before a session fan-out could end: when `GetHealth`
/// counted Established peers from a `QueryState` fan-out, a runtime
/// saturated by the post-commit export burst woke that fan-out late and
/// `GetHealth` missed its 200 ms deadline.
async fn health_probes_answer_while_sessions_hold_state(
    probe: &rustbgpd_api::health_probe::CoreReadinessProbe,
) {
    let started = tokio::time::Instant::now();
    let (health, ready) = tokio::join!(probe.snapshot(), probe.check());
    ready.expect("readiness inside its deadline while sessions hold QueryState");
    let health = health.expect("GetHealth inside its deadline while sessions hold QueryState");
    assert_eq!(health.active_peers, 0, "no session is Established");
    assert!(
        started.elapsed() < PEER_QUERY_TIMEOUT,
        "the health probes waited {:?} on the held sessions",
        started.elapsed()
    );
}

#[tokio::test(start_paused = true)]
async fn health_probes_do_not_wait_on_held_sessions_in_the_run_loop() {
    let (manager, command_tx, readiness_tx, _operator_tx) = manager_with_held_session_state();
    let actor = tokio::spawn(manager.run());
    let probe = core_probe(&command_tx, &readiness_tx);

    health_probes_answer_while_sessions_hold_state(&probe).await;

    command_tx.send(PeerManagerCommand::Shutdown).await.unwrap();
    actor.await.unwrap();
}

/// The same probes while a reload's destination prestage reply is withheld:
/// the owner waits in `await_with_readiness_budget`, which serves both probes
/// while an admitted operator `ListPeers` is detached on the held sessions.
#[tokio::test(start_paused = true)]
async fn health_probes_are_not_held_behind_a_peer_snapshot_while_prestage_is_withheld() {
    let (mut manager, command_tx, readiness_tx, operator_tx) = manager_with_held_session_state();
    let probe = core_probe(&command_tx, &readiness_tx);
    let (prestage_reply, prestage_wait) = oneshot::channel::<()>();
    let (reply, peer_snapshot) = oneshot::channel();
    operator_tx
        .send(PeerManagerOperatorQuery::ListPeers { reply }.into())
        .await
        .unwrap();

    let (prestaged, ()) = tokio::join!(
        manager.await_with_readiness_budget(
            prestage_wait,
            RIB_REPLY_TIMEOUT,
            OperatorReadAdmission::Served,
        ),
        async {
            health_probes_answer_while_sessions_hold_state(&probe).await;
            prestage_reply.send(()).unwrap();
        }
    );
    assert!(
        matches!(prestaged, Some(Ok(()))),
        "the owner resumes once the prestage reply arrives"
    );
    let peers = peer_snapshot
        .await
        .expect("detached peer snapshot answered");
    assert!(peers.iter().all(|peer| peer.stale));
    for (_, managed) in manager.peers.drain() {
        let _ = managed.into_parts().0.shutdown().await;
    }
}

#[tokio::test]
async fn aspa_posture_reports_not_applicable_for_ibgp_only() {
    use rustbgpd_api::peer_types::ValidationPolicyDisposition;

    let mut manager = test_peer_manager();
    let ibgp: IpAddr = "192.0.2.20".parse().unwrap();
    insert_test_managed_peer_with_asn(
        &mut manager,
        ibgp,
        65001,
        stalled_policy_query_handle(),
        false,
    );

    let snapshot = manager.validation_policy_posture();
    assert_eq!(snapshot.scopes.len(), 1);
    assert_eq!(
        snapshot.scopes[0].aspa_invalid.reason,
        "not_applicable_ibgp"
    );
    assert_eq!(
        snapshot.scopes[0].aspa_invalid.disposition,
        ValidationPolicyDisposition::NotApplicable
    );
    assert_eq!(
        snapshot.aspa_invalid.disposition,
        ValidationPolicyDisposition::NotApplicable
    );
    assert_eq!(
        snapshot.aspa_invalid.reason, "all_scopes_not_applicable",
        "iBGP-only ASPA posture claimed every scope was enforced"
    );
    assert_eq!(
        snapshot.rpki_invalid.disposition,
        ValidationPolicyDisposition::Unenforced,
        "RPKI still applies to iBGP"
    );
}

#[tokio::test]
async fn health_counts_an_established_peer_after_a_stale_neighbor_observation() {
    let (command_tx, _command_rx) = mpsc::channel(1);
    let (readiness_tx, readiness_rx) = mpsc::channel(1);
    let mut manager = test_peer_manager().with_readiness_queries(readiness_rx);
    let probe = core_probe(&command_tx, &readiness_tx);
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let remote = listener.local_addr().unwrap();
    let peer = key(remote.ip());
    let _rib = super::events::spawn_real_primary(&mut manager, remote);
    manager.peers[&peer].handle().start().await.unwrap();
    let (mut stream, _) = listener.accept().await.unwrap();
    super::events::establish_real_session(&manager, &mut stream).await;

    // Keep the TCP session up, but leave no command slot for QueryState.
    let commands = manager.peers[&peer].handle().commands_sender();
    {
        let _held = commands.try_reserve_many(commands.max_capacity()).unwrap();
        tokio::time::pause();
        let (reply, rows) = oneshot::channel();
        manager
            .answer_operator_query(PeerManagerOperatorQuery::ListPeers { reply })
            .await;
        let rows = rows.await.unwrap();
        let [row] = rows.as_slice() else {
            panic!("expected one configured neighbor");
        };
        assert_eq!(row.address, remote.ip());
        assert!(row.stale, "the established peer did not answer QueryState");

        let health = manager
            .await_with_readiness(probe.snapshot(), OperatorReadAdmission::Served)
            .await
            .unwrap();
        assert_eq!(health.active_peers, 1);
    }
    let session = manager.peers.remove(&peer).unwrap();
    session.into_parts().0.shutdown().await.unwrap().unwrap();
}
