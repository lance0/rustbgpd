//! Deferred Route Refresh issuance pacing across a live cohort commit.
//!
//! Establish real sessions before pausing time. After the real RIB commits,
//! observe the session command replies on the grant clock and the requests
//! on TCP. The held case delays only delivery of a real reply to the manager.

use super::*;
use rustbgpd_api::peer_types::ResolvedPeerPolicy;
use rustbgpd_rib::RibManager;
use rustbgpd_transport::PeerCommandError;
use tokio::task::JoinHandle;

/// Scaled issuance width: grants per window and maximum outstanding.
const W: usize = 2;
const PROGRESS: Duration = Duration::from_secs(5);

type RefreshAck = Result<(), PeerCommandError>;
type HeldReply = (oneshot::Sender<RefreshAck>, RefreshAck);

fn pacing_open(router_id: Ipv4Addr) -> OpenMessage {
    let mut open = super::collision::mock_open(router_id);
    open.capabilities.push(Capability::RouteRefresh);
    open
}

/// Complete the BGP handshake on a real session before pausing the grant clock.
async fn establish(
    manager: &PeerManager,
    index: usize,
    prior_import: &PolicyChain,
    prior_export: &PolicyChain,
) -> (IpAddr, PeerHandle, TcpStream) {
    let address = IpAddr::V4(Ipv4Addr::new(
        127,
        0,
        0,
        u8::try_from(index + 10).expect("fixture peer address"),
    ));
    let session_id = u64::try_from(index + 1).expect("fixture session id");
    let config = manager.build_transport_config(&make_config(address, 65002));
    let (server, mut client) = super::inbound_admission::localhost_inbound_stream().await;
    let real = PeerHandle::spawn_inbound_with_identity(
        config,
        BgpMetrics::new(),
        manager.rib_tx.clone(),
        Some(prior_import.clone()),
        Some(prior_export.clone()),
        server,
        Some(manager.session_notify_tx.clone()),
        None,
        None,
        None,
        false,
        rustbgpd_transport::SessionIdentity::primary(session_id),
    );
    real.start_inbound_timeout(0, Duration::from_secs(1))
        .await
        .expect("the inbound session starts");

    let mut buffer = BytesMut::new();
    assert!(
        matches!(
            super::collision::read_bgp_message(&mut client, &mut buffer).await,
            Message::Open(_)
        ),
        "the real session sends OPEN"
    );
    super::collision::send_bgp_message(
        &mut client,
        &Message::Open(pacing_open(Ipv4Addr::new(10, 0, 0, 2))),
    )
    .await;
    super::collision::send_bgp_message(&mut client, &Message::Keepalive).await;

    // Wait for the real `PeerUp` registration, not a fabricated one.
    let registration = real.rib_registration_state();
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while registration.owner(session_id) != Some(session_id) {
        assert!(
            std::time::Instant::now() < deadline,
            "session {session_id} did not register its real PeerUp"
        );
        tokio::task::yield_now().await;
    }
    assert_eq!(
        real.query_state()
            .await
            .expect("state query answers")
            .fsm_state,
        SessionState::Established
    );
    (address, real, client)
}

/// Forward commands to the real session; hold the selected first ack.
fn command_relay(
    real: &PeerHandle,
    address: IpAddr,
    events: &mpsc::UnboundedSender<IpAddr>,
    held_tx: Option<oneshot::Sender<HeldReply>>,
) -> PeerHandle {
    let real_commands = real.commands_sender();
    let (commands, mut commands_rx) = mpsc::channel::<PeerCommand>(16);
    let events = events.clone();
    let mut held_tx = held_tx;
    let task = tokio::spawn(async move {
        while let Some(command) = commands_rx.recv().await {
            match command {
                PeerCommand::SendRouteRefresh { afi, safi, reply } => {
                    let (inner, result) = oneshot::channel();
                    real_commands
                        .send(PeerCommand::SendRouteRefresh {
                            afi,
                            safi,
                            reply: inner,
                        })
                        .await
                        .expect("live session command queue");
                    let ack = result.await.expect("local refresh reply");
                    assert!(ack.is_ok(), "real session refused refresh: {ack:?}");
                    if let Some(tx) = held_tx.take() {
                        let _ = tx.send((reply, ack));
                    } else {
                        let _ = reply.send(ack);
                    }
                    let _ = events.send(address);
                }
                other => {
                    if real_commands.send(other).await.is_err() {
                        break;
                    }
                }
            }
        }
        Ok(())
    });
    PeerHandle::from_parts(commands, task).with_test_rib_registration(real.rib_registration_state())
}

async fn witness(client: &mut TcpStream) {
    let mut buffer = BytesMut::new();
    loop {
        if let Message::RouteRefresh(_) =
            super::collision::read_bgp_message(client, &mut buffer).await
        {
            return;
        }
    }
}

/// Record the real RIB's cohort reply and replace only its reply channel.
fn spawn_rib_relay(manager: &mut PeerManager, committed: &Arc<AtomicBool>) -> JoinHandle<()> {
    let (commands, mut commands_rx) = mpsc::channel::<RibUpdate>(64);
    let real = manager.rib_tx.clone();
    let committed = Arc::clone(committed);
    let task = tokio::spawn(async move {
        while let Some(mut update) = commands_rx.recv().await {
            if let RibUpdate::ReplacePeerExportPolicies { reply, .. } = &mut update {
                let (inner_tx, inner_rx) = oneshot::channel();
                let outer = std::mem::replace(reply, inner_tx);
                real.send(update).await.expect("real RIB accepts cohort");
                let outcome = inner_rx.await.expect("real RIB replies");
                committed.store(
                    matches!(
                        &outcome,
                        Ok(rustbgpd_rib::ExportPolicyCohortOutcome::Committed)
                    ),
                    Ordering::SeqCst,
                );
                let _ = outer.send(outcome);
            } else if real.send(update).await.is_err() {
                break;
            }
        }
    });
    manager.rib_tx = commands;
    task
}

async fn check(k: usize, hold_first_reply: bool) {
    let origin = tokio::time::Instant::now();
    let (rib_tx, rib_rx) = mpsc::channel::<RibUpdate>(256);
    let (_query_tx, query_rx) = mpsc::channel(8);
    let rib = tokio::spawn(RibManager::new(rib_rx, query_rx, None, None, BgpMetrics::new()).run());

    let mut manager = test_peer_manager();
    manager.rib_tx = rib_tx;
    manager.set_deferred_refresh_issue_width(W);

    let (events_tx, mut events) = mpsc::unbounded_channel();
    let (held_tx, held_rx) = oneshot::channel();
    let committed = Arc::new(AtomicBool::new(false));
    let prior_import = validation_policy_chain(ImportValidationDependency::Rpki);
    let target_import = validation_policy_chain(ImportValidationDependency::Aspa);

    let mut clients = BTreeMap::new();
    let mut real_sessions = Vec::new();
    let mut targets = Vec::with_capacity(k);
    let mut held_tx = hold_first_reply.then_some(held_tx);
    for index in 0..k {
        let (address, real, client) =
            establish(&manager, index, &prior_import, &prior_import).await;
        let relay = command_relay(
            &real,
            address,
            &events_tx,
            if index == 0 { held_tx.take() } else { None },
        );
        insert_test_managed_peer_with_asn(&mut manager, address, 65002, relay, false);
        let state = manager.peers.get_mut(&key(address)).expect("inserted peer");
        state.import_policy = Some(prior_import.clone());
        state.export_policy = Some(prior_import.clone());
        clients.insert(address, client);
        real_sessions.push(real);
        targets.push(ResolvedPeerPolicy {
            address,
            interface: None,
            import_policy: Some(target_import.clone()),
            export_policy: Some(target_import.clone()),
        });
    }

    let rib_relay = spawn_rib_relay(&mut manager, &committed);
    super::session_wait_rounds::pause_round_clock(origin).await;
    let apply = manager.apply_resolved_policy_snapshot(targets);
    let observe = async {
        let first = events.recv().await.expect("first real refresh");
        let mut started = vec![first];
        // Give ready commands time to complete, strictly before the 25 ms
        // grant. Socket setup and wire observations are outside this window.
        tokio::time::sleep(Duration::from_millis(10)).await;
        while let Ok(peer) = events.try_recv() {
            started.push(peer);
        }
        assert!(
            committed.load(Ordering::SeqCst),
            "not a real clean RIB commit"
        );
        let first_two: Vec<_> = clients.keys().copied().take(W).collect();
        started.sort_unstable();
        assert_eq!(
            started.len(),
            W,
            "starts in first grant, K={k}, first reply held={hold_first_reply}"
        );
        assert_eq!(started, first_two, "two different eligible peers");

        // TCP delivery uses real time; never let paused-clock auto-advance
        // expire a session command while the kernel delivers its frame.
        tokio::time::resume();
        for peer in &first_two {
            witness(clients.get_mut(peer).unwrap()).await;
        }
        if hold_first_reply {
            let (reply, ack) = held_rx.await.expect("first local reply withheld");
            reply.send(ack).expect("manager still awaits first peer");
        }
        started
    };
    let (result, mut observed) =
        tokio::time::timeout(PROGRESS, Box::pin(async { tokio::join!(apply, observe) }))
            .await
            .expect("post-commit refreshes settle");
    result.expect("snapshot commits");
    while let Ok(peer) = events.try_recv() {
        observed.push(peer);
    }
    observed.sort_unstable();
    assert_eq!(
        observed,
        clients.keys().copied().collect::<Vec<_>>(),
        "each eligible peer refreshed once"
    );
    rib_relay.abort();
    rib.abort();
}

#[tokio::test]
async fn immediate_ack_starts_two_per_window_at_k8() {
    check(8, false).await;
}

#[tokio::test]
async fn held_first_reply_serves_a_second_peer_at_k8() {
    check(8, true).await;
}

#[tokio::test]
async fn immediate_ack_starts_two_per_window_at_k32() {
    check(32, false).await;
}

#[tokio::test]
async fn held_first_reply_serves_a_second_peer_at_k32() {
    check(32, true).await;
}
