//! RFC 4271 §4.2: a negotiated hold time of zero disables the BGP Hold and
//! Keepalive timers, so the session socket itself must carry the liveness
//! check. These tests read the options back from the daemon's own half of a
//! real connected loopback socket; no peer sends anything and no traffic is
//! blackholed.

use super::*;

fn peer_open(hold_time: u16) -> rustbgpd_wire::OpenMessage {
    rustbgpd_wire::OpenMessage {
        version: 4,
        my_as: 65002,
        hold_time,
        bgp_identifier: Ipv4Addr::new(10, 0, 0, 2),
        capabilities: vec![
            Capability::MultiProtocol {
                afi: Afi::Ipv4,
                safi: Safi::Unicast,
            },
            Capability::FourOctetAs { asn: 65002 },
        ],
    }
}

/// Drive `Idle` → `OpenConfirm` over a live loopback connection with the given
/// local and peer proposals. The peer half is returned so the connection
/// stays open while the test inspects the daemon's half.
async fn open_confirm_session(
    local_hold_time: u16,
    peer_hold_time: u16,
) -> (PeerSession, TcpStream) {
    let mut peer_config = PeerConfig::new(65001, 65002, Ipv4Addr::new(10, 0, 0, 1));
    peer_config.connect_retry_secs = 30;
    peer_config.hold_time = local_hold_time;
    peer_config.families = vec![(Afi::Ipv4, Safi::Unicast)];
    let mut session = make_test_session_with_peer_config(peer_config);
    let (client, server) = connected_stream_pair().await;
    session.test_install_stream(client);
    session.drive_fsm(Event::ManualStart).await;
    session
        .drive_fsm(Event::OpenReceived(peer_open(peer_hold_time)))
        .await;
    assert_eq!(
        session.fsm.state(),
        SessionState::OpenConfirm,
        "a validated OPEN must reach OpenConfirm"
    );
    (session, server)
}

fn socket_options(session: &PeerSession) -> socket2::SockRef<'_> {
    socket2::SockRef::from(
        session
            .read_half
            .as_ref()
            .expect("a session at OpenConfirm has a live TCP connection")
            .as_ref(),
    )
}

fn assert_zero_hold_liveness(session: &PeerSession) {
    let socket = socket_options(session);
    assert!(
        socket.keepalive().expect("read SO_KEEPALIVE"),
        "a zero negotiated hold time must enable SO_KEEPALIVE"
    );
    assert_eq!(
        socket.tcp_keepalive_time().expect("read TCP_KEEPIDLE"),
        Duration::from_secs(60),
    );
    assert_eq!(
        socket.tcp_keepalive_interval().expect("read TCP_KEEPINTVL"),
        Duration::from_secs(10),
    );
    assert_eq!(socket.tcp_keepalive_retries().expect("read TCP_KEEPCNT"), 6,);
}

/// The peer proposes 0 while the local side proposes the default nonzero
/// hold time: negotiated 0 (RFC 4271 §4.2) must arm TCP liveness on the
/// session socket before the session is published as `Established`.
#[tokio::test]
async fn zero_peer_hold_time_arms_tcp_liveness_before_established() {
    let (session, _server) = open_confirm_session(90, 0).await;
    assert_ne!(
        session.config.peer.hold_time, 0,
        "the local proposal is nonzero; only the peer proposed zero"
    );
    assert_eq!(session.fsm.negotiated().unwrap().hold_time, 0);
    assert_zero_hold_liveness(&session);
    assert_eq!(
        session.fsm.state(),
        SessionState::OpenConfirm,
        "options must be armed before Established is published"
    );
}

/// The options survive the transition to `Established`: a zero-hold session
/// still establishes normally and keeps its liveness check.
#[tokio::test]
async fn zero_hold_session_establishes_with_liveness_armed() {
    let (mut session, _rib_rx) = make_test_session_with_rib(65001, 65002);
    let (client, _server) = connected_stream_pair().await;
    session.test_install_stream(client);
    session.drive_fsm(Event::ManualStart).await;
    session.drive_fsm(Event::OpenReceived(peer_open(0))).await;
    session.drive_fsm(Event::KeepaliveReceived).await;
    assert_eq!(session.fsm.state(), SessionState::Established);
    assert_zero_hold_liveness(&session);
}

/// A zero local proposal also negotiates 0 and must arm the same options.
#[tokio::test]
async fn zero_local_hold_time_arms_tcp_liveness_against_a_nonzero_peer() {
    let (session, _server) = open_confirm_session(0, 90).await;
    assert_eq!(session.fsm.negotiated().unwrap().hold_time, 0);
    assert_zero_hold_liveness(&session);
}

/// A nonzero negotiation leaves TCP keepalive off.
#[tokio::test]
async fn nonzero_negotiation_leaves_tcp_liveness_to_the_bgp_timers() {
    let (session, _server) = open_confirm_session(90, 90).await;
    assert_eq!(session.fsm.negotiated().unwrap().hold_time, 90);
    assert!(
        !socket_options(&session)
            .keepalive()
            .expect("read SO_KEEPALIVE"),
        "a nonzero hold time must not enable keepalive probes"
    );
}

fn encoded_open_and_keepalive(hold_time: u16) -> Vec<u8> {
    let mut bytes = rustbgpd_wire::encode_message(&Message::Open(peer_open(hold_time))).unwrap();
    bytes.extend_from_slice(&rustbgpd_wire::encode_message(&Message::Keepalive).unwrap());
    bytes.to_vec()
}

/// Start the real session loop in `OpenSent` with the peer's OPEN and
/// KEEPALIVE already waiting in the read buffer, so the pending frames are
/// processed only when the 240 s initial hold timer fires.
async fn session_with_open_waiting_for_hold_expiry(
    local_hold_time: u16,
    peer_hold_time: u16,
) -> (
    tokio::task::JoinHandle<Result<(), crate::TransportError>>,
    mpsc::Sender<PeerCommand>,
    mpsc::Receiver<SessionLifecycleNotification>,
    TcpStream,
) {
    let mut peer_config = PeerConfig::new(65001, 65002, Ipv4Addr::new(10, 0, 0, 1));
    peer_config.connect_retry_secs = 30;
    peer_config.hold_time = local_hold_time;
    peer_config.families = vec![(Afi::Ipv4, Safi::Unicast)];
    let config = TransportConfig::new(peer_config, "10.0.0.2:179".parse().unwrap());
    let (lifecycle_tx, lifecycle_rx) = mpsc::channel(32);
    let (cmd_tx, cmd_rx) = mpsc::channel(8);
    let (rib_tx, _rib_rx) = mpsc::channel(64);
    let (local, remote) = connected_stream_pair().await;
    let mut session = PeerSession::new_with_identity_and_lifecycle(
        config,
        BgpMetrics::new(),
        cmd_rx,
        rib_tx,
        None,
        None,
        None,
        None,
        Some(lifecycle_tx),
        None,
        None,
        false,
        SessionIdentity::primary(1),
    );
    session.test_install_stream(local);
    session
        .read_buf
        .buf
        .extend_from_slice(&encoded_open_and_keepalive(peer_hold_time));
    assert_eq!(
        session.handle_command(PeerCommand::Start).await,
        ControlFlow::Continue(())
    );
    assert_eq!(session.fsm.state(), SessionState::OpenSent);
    let task = tokio::spawn(async move { session.run().await });
    (task, cmd_tx, lifecycle_rx, remote)
}

async fn wait_for_lifecycle_state(
    lifecycle_rx: &mut mpsc::Receiver<SessionLifecycleNotification>,
    want: SessionState,
) -> Vec<(SessionState, Option<String>)> {
    let mut seen = Vec::new();
    loop {
        let SessionLifecycleNotification::StateChanged {
            new,
            teardown_cause,
            ..
        } = lifecycle_rx
            .recv()
            .await
            .expect("session lifecycle channel closed");
        seen.push((new, teardown_cause));
        if new == want {
            return seen;
        }
    }
}

fn drain_lifecycle_states(
    lifecycle_rx: &mut mpsc::Receiver<SessionLifecycleNotification>,
) -> Vec<(SessionState, Option<String>)> {
    std::iter::from_fn(|| lifecycle_rx.try_recv().ok())
        .map(|notification| {
            let SessionLifecycleNotification::StateChanged {
                new,
                teardown_cause,
                ..
            } = notification;
            (new, teardown_cause)
        })
        .collect()
}

async fn assert_zero_hold_session_survives_initial_expiry(
    local_hold_time: u16,
    peer_hold_time: u16,
) {
    let (task, cmd_tx, mut lifecycle_rx, _remote) =
        session_with_open_waiting_for_hold_expiry(local_hold_time, peer_hold_time).await;
    tokio::time::advance(Duration::from_secs(240)).await;
    wait_for_lifecycle_state(&mut lifecycle_rx, SessionState::Established).await;
    // Silent peer: no KEEPALIVE or UPDATE after the handshake.
    tokio::time::advance(Duration::from_secs(360)).await;
    tokio::time::sleep(Duration::from_millis(1)).await;
    let after = drain_lifecycle_states(&mut lifecycle_rx);
    assert!(
        !after.iter().any(|(state, _)| *state == SessionState::Idle),
        "a hold_time = 0 session must stay Established for 600 s: {after:?}"
    );
    assert!(!task.is_finished(), "the session loop ended after 600 s");
    cmd_tx.send(PeerCommand::Shutdown).await.unwrap();
    task.await.unwrap().unwrap();
}

/// The peer proposes hold time 0; its OPEN waits at the 240 s `OpenSent` hold
/// expiry. Processing it must stop the hold timer for good, not re-arm 240 s.
#[tokio::test(start_paused = true)]
async fn zero_peer_hold_time_survives_initial_hold_expiry_with_pending_open() {
    assert_zero_hold_session_survives_initial_expiry(90, 0).await;
}

/// The local configuration proposes hold time 0; same expiry race.
#[tokio::test(start_paused = true)]
async fn zero_local_hold_time_survives_initial_hold_expiry_with_pending_open() {
    assert_zero_hold_session_survives_initial_expiry(0, 90).await;
}

/// The same pending-OPEN expiry with a nonzero negotiated hold time still
/// arms the 90 s timer and ends the session when the peer stays silent.
#[tokio::test(start_paused = true)]
async fn nonzero_hold_time_still_expires_without_peer_keepalives() {
    let (task, cmd_tx, mut lifecycle_rx, _remote) =
        session_with_open_waiting_for_hold_expiry(90, 90).await;
    tokio::time::advance(Duration::from_secs(240)).await;
    wait_for_lifecycle_state(&mut lifecycle_rx, SessionState::Established).await;
    tokio::time::advance(Duration::from_secs(90)).await;
    let seen = wait_for_lifecycle_state(&mut lifecycle_rx, SessionState::Idle).await;
    let (_, cause) = seen.last().expect("the state change to Idle is reported");
    let cause = cause.as_deref().expect("Established teardown has a cause");
    assert!(
        cause.contains("NOTIFICATION 4/0") && cause.contains("Hold Timer Expired"),
        "the hold timer must end the silent session, got {cause:?}"
    );
    cmd_tx.send(PeerCommand::Shutdown).await.unwrap();
    task.await.unwrap().unwrap();
}

/// A refused liveness socket option must not skip the `OpenConfirm` observers:
/// the state metric, lifecycle publication and collision notification run
/// before the connection is failed, and `Established` is never published.
#[tokio::test]
async fn refused_liveness_options_still_publish_open_confirm() {
    let (lifecycle_tx, mut lifecycle_rx) = mpsc::channel(32);
    let (notify_tx, mut notify_rx) = crate::session_notification_channel(BgpMetrics::new());
    let mut session = make_test_session_with_lifecycle(BgpMetrics::new(), Some(lifecycle_tx));
    session.session_notify_tx = Some(notify_tx);
    let (client, _server) = connected_stream_pair().await;
    session.test_install_stream(client);
    session.drive_fsm(Event::ManualStart).await;
    // The connection is gone before the negotiated zero hold time can arm the
    // socket options, so that step fails closed.
    session.read_half = None;
    session.drive_fsm(Event::OpenReceived(peer_open(0))).await;

    assert_eq!(
        session.fsm.state(),
        SessionState::Idle,
        "a refused liveness option still ends in Idle"
    );
    let first = notify_rx
        .try_recv()
        .expect("OpenConfirm's collision notification is not skipped");
    assert!(
        matches!(first, SessionNotification::OpenReceived { .. }),
        "expected OpenReceived first, got {first:?}"
    );

    let states: Vec<SessionState> = std::iter::from_fn(|| lifecycle_rx.try_recv().ok())
        .map(|SessionLifecycleNotification::StateChanged { new, .. }| new)
        .collect();
    assert_eq!(
        states
            .iter()
            .filter(|state| **state == SessionState::OpenConfirm)
            .count(),
        1,
        "OpenConfirm is published exactly once: {states:?}"
    );
    let open_confirm = states
        .iter()
        .position(|state| *state == SessionState::OpenConfirm)
        .expect("OpenConfirm must be published before the connection fails");
    assert!(!states.contains(&SessionState::Established));
    assert!(
        states[open_confirm..].contains(&SessionState::Idle),
        "the failed connection still publishes its return to Idle: {states:?}"
    );
}
