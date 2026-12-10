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
