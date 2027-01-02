//! Integration tests for the transport layer using a mock BGP peer.

use std::net::{Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

use bytes::{Bytes, BytesMut};
use rustbgpd_fsm::{PeerConfig, SessionState};
use rustbgpd_policy::{
    NeighborSetMatch, Policy, PolicyAction, PolicyChain, PolicyStatement, RouteModifications,
    RouteType,
};
use rustbgpd_rib::RibUpdate;
use rustbgpd_telemetry::BgpMetrics;
use rustbgpd_transport::{
    MaxPrefixAction, PeerCommand, PeerHandle, SessionIdentity, SessionLifecycleNotification,
    SessionNotification, SessionNotificationDirection, TransportConfig,
    session_notification_channel,
};
use rustbgpd_wire::{
    Afi, Capability, Message, NotificationMessage, OpenMessage, Safi, decode_message,
    encode_message, notification::NotificationCode, peek_message_length,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpSocket};
use tokio::sync::mpsc;

/// Local ASN for tests.
const LOCAL_ASN: u32 = 65001;
/// Remote (mock peer) ASN.
const REMOTE_ASN: u32 = 65002;

fn test_peer_config() -> PeerConfig {
    let mut config = PeerConfig::new(LOCAL_ASN, REMOTE_ASN, Ipv4Addr::new(10, 0, 0, 1));
    config.connect_retry_secs = 5;
    config.families = vec![(Afi::Ipv4, Safi::Unicast)];
    config.gr_restart_time = 120;
    config
}

fn mock_open() -> OpenMessage {
    OpenMessage {
        version: 4,
        my_as: REMOTE_ASN as u16,
        hold_time: 90,
        bgp_identifier: Ipv4Addr::new(10, 0, 0, 2),
        capabilities: vec![
            Capability::MultiProtocol {
                afi: Afi::Ipv4,
                safi: Safi::Unicast,
            },
            Capability::FourOctetAs { asn: REMOTE_ASN },
        ],
    }
}

/// Read a complete BGP message from a TCP stream.
async fn read_bgp_message(stream: &mut tokio::net::TcpStream, buf: &mut BytesMut) -> Message {
    loop {
        // Check if we have a complete message
        if let Ok(Some(len)) = peek_message_length(buf, rustbgpd_wire::MAX_MESSAGE_LEN) {
            let len = usize::from(len);
            if buf.len() >= len {
                let frame = buf.split_to(len);
                let mut bytes = frame.freeze();
                return decode_message(&mut bytes, rustbgpd_wire::MAX_MESSAGE_LEN)
                    .expect("valid message");
            }
        }
        // Need more data
        let n = stream.read_buf(buf).await.expect("TCP read");
        assert!(n > 0, "unexpected EOF from peer");
    }
}

/// Send a BGP message over a TCP stream.
async fn send_bgp_message(stream: &mut tokio::net::TcpStream, msg: &Message) {
    let encoded = encode_message(msg).expect("encode");
    stream.write_all(&encoded).await.expect("write");
    stream.flush().await.expect("flush");
}

/// Create a TransportConfig pointing at the given listener address.
fn transport_config(addr: SocketAddr) -> TransportConfig {
    TransportConfig {
        supersedes_session: None,
        quiet_connection: false,
        session_options: rustbgpd_transport::SessionOptions::default(),
        peer: test_peer_config(),
        remote_addr: addr,
        local_address: None,
        peer_interface: None,
        vrf: None,
        vrf_device: None,
        interface_only: false,
        accepted_dynamic_range: None,
        dampening_admission: None,
        peer_scope_id: None,
        connect_timeout: Duration::from_secs(5),
        max_prefixes: None,
        max_prefixes_ipv4: None,
        max_prefixes_ipv6: None,
        max_prefixes_received_ipv4: None,
        max_prefixes_received_ipv6: None,
        max_prefixes_family: rustbgpd_transport::FamilyPrefixLimits::default(),
        max_prefix_action: MaxPrefixAction::Shutdown,
        max_prefix_warning_percent: None,
        md5_password: None,
        tcp_mss: None,
        tcp_ao: None,
        ttl_security_hops: None,
        local_ipv6_nexthop: None,
        peer_group: None,
        gr_stale_routes_time: 360,
        gr_peer_restart_time_max: 4095,
        gr_eor_grace_time: 0,
        llgr_stale_time: 0,
        gr_restart_until: None,
        local_forwarding_state: None,
        route_reflector_client: false,
        sole_neighbor: false,
        orr_vantage: None,
        route_server_client: false,
        send_non_transitive_extended_communities: false,
        per_client_best: false,
        next_hop_ownership_strict_peer: false,
        interpret_rfc1997: true,
        accept_origin_validation_state: false,
        rs_control_communities: false,
        remove_private_as: rustbgpd_transport::RemovePrivateAs::Disabled,
        discard_path_attributes: std::sync::Arc::from([]),
        max_as_path_length: rustbgpd_transport::DEFAULT_MAX_AS_PATH_LENGTH,
        cluster_id: None,
        diagnostic_updates: rustbgpd_transport::config::DiagnosticUpdates::default(),
        explain_enabled: true,
        explain_cache_size: 4096,
        reject_retention_enabled: true,
        reject_retention_capacity: 1024,
        local_revalidation: false,
        retain_pre_policy: false,
        bmp_rib_out: false,
        bmp_rib_in_pre: true,
        bmp_rib_in_post: false,
        slow_peer_threshold_pct: rustbgpd_transport::DEFAULT_SLOW_PEER_THRESHOLD_PCT,
        slow_peer_duration: rustbgpd_transport::DEFAULT_SLOW_PEER_DURATION_SECS,
        slow_peer_isolation: false,
        fast_external_failover: true,
        link_state: rustbgpd_transport::LinkStateFeed::default(),
        neighbor_counters: rustbgpd_transport::NeighborCounters::default(),
        rib_peer: rustbgpd_transport::RibPeerSlot::default(),
    }
}

#[tokio::test]
async fn active_open_uses_the_configured_local_source_address() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut config = transport_config(listener.local_addr().unwrap());
    config.local_address = Some("127.0.0.2".parse().unwrap());
    let (rib_tx, _rib_rx) = mpsc::channel::<RibUpdate>(64);
    let handle = PeerHandle::spawn(
        config,
        BgpMetrics::new(),
        rib_tx,
        None,
        None,
        None,
        None,
        None,
        false,
    );
    handle.start().await.unwrap();
    let (_stream, peer) = listener.accept().await.unwrap();
    assert_eq!(peer.ip(), "127.0.0.2".parse::<std::net::IpAddr>().unwrap());
    handle.shutdown().await.unwrap().unwrap();
}

#[tokio::test]
async fn active_open_unassigned_local_address_fails_with_readable_reason_and_retries() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut config = transport_config(listener.local_addr().unwrap());
    // RFC 5737 TEST-NET-2 address not assigned on the host; no IP_FREEBIND.
    config.local_address = Some("198.51.100.254".parse().unwrap());
    config.peer.connect_retry_secs = 1;
    let (rib_tx, _rib_rx) = mpsc::channel::<RibUpdate>(64);
    let handle = PeerHandle::spawn(
        config,
        BgpMetrics::new(),
        rib_tx,
        None,
        None,
        None,
        None,
        None,
        false,
    );
    handle.start().await.unwrap();

    let state = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            if let Some(state) = handle.query_state_timeout(Duration::from_millis(100)).await
                && !state.last_error.is_empty()
            {
                return state;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("session should record bind failure as last_error");

    assert!(
        state
            .last_error
            .contains("failed to bind local_address 198.51.100.254"),
        "expected readable local_address bind error, got: {}",
        state.last_error
    );
    // Session remains alive in Active/Connect retry state rather than crashing.
    assert!(
        matches!(
            state.fsm_state,
            SessionState::Active | SessionState::Connect
        ),
        "expected retrying state, got {:?}",
        state.fsm_state
    );
    handle.shutdown().await.unwrap().unwrap();
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn active_open_with_local_address_and_gtsm_connects_from_local_address() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let listener_addr = listener.local_addr().unwrap();
    // Both ends must send TTL 255 for RFC 5082 GTSM (hops=1).
    let listener_sock = socket2::SockRef::from(&listener);
    rustbgpd_transport::set_gtsm(&listener_sock, listener_addr, std::num::NonZeroU8::MIN).unwrap();
    let mut config = transport_config(listener_addr);
    config.local_address = Some("127.0.0.2".parse().unwrap());
    config.ttl_security_hops = std::num::NonZeroU8::new(1);
    let (rib_tx, _rib_rx) = mpsc::channel::<RibUpdate>(64);
    let handle = PeerHandle::spawn(
        config,
        BgpMetrics::new(),
        rib_tx,
        None,
        None,
        None,
        None,
        None,
        false,
    );
    handle.start().await.unwrap();
    let (_stream, peer) = tokio::time::timeout(Duration::from_secs(3), listener.accept())
        .await
        .expect("GTSM active open with local_address should connect")
        .unwrap();
    assert_eq!(peer.ip(), "127.0.0.2".parse::<std::net::IpAddr>().unwrap());
    handle.shutdown().await.unwrap().unwrap();
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn active_open_with_local_address_and_md5_connects_from_local_address() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let listener_addr = listener.local_addr().unwrap();
    let local_source: std::net::IpAddr = "127.0.0.2".parse().unwrap();
    let listener_sock = socket2::SockRef::from(&listener);
    if let Err(err) = rustbgpd_transport::set_tcp_md5sig(
        &listener_sock,
        std::net::SocketAddr::new(local_source, 0),
        "local-addr-md5-secret",
    ) {
        if matches!(
            err.raw_os_error(),
            Some(libc::ENOPROTOOPT | libc::ENOENT | libc::EOPNOTSUPP)
        ) {
            return;
        }
        panic!("unexpected MD5 setsockopt error: {err}");
    }

    let mut config = transport_config(listener_addr);
    config.local_address = Some(local_source);
    config.md5_password = Some("local-addr-md5-secret".into());
    let (rib_tx, _rib_rx) = mpsc::channel::<RibUpdate>(64);
    let handle = PeerHandle::spawn(
        config,
        BgpMetrics::new(),
        rib_tx,
        None,
        None,
        None,
        None,
        None,
        false,
    );
    handle.start().await.unwrap();
    let (_stream, peer) = tokio::time::timeout(Duration::from_secs(3), listener.accept())
        .await
        .expect("TCP MD5 active open with local_address should connect")
        .unwrap();
    assert_eq!(peer.ip(), local_source);
    handle.shutdown().await.unwrap().unwrap();
}

async fn wait_for_fsm_state(handle: &PeerHandle, expected: SessionState) {
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if let Some(state) = handle.query_state_timeout(Duration::from_millis(100)).await
                && state.fsm_state == expected
            {
                return;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("FSM did not reach {expected:?} within 2s"));
}

/// A passive session dials nobody and waits in Active. The connection that the
/// neighbor opens becomes the session at once.
#[tokio::test]
async fn a_passive_session_waits_for_the_neighbor() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut config = transport_config(listener.local_addr().unwrap());
    config.peer.passive = true;
    config.peer.connect_retry_secs = 1;
    let (rib_tx, _rib_rx) = mpsc::channel::<RibUpdate>(64);
    let metrics = BgpMetrics::new();
    let waiting = PeerHandle::spawn(
        config.clone(),
        metrics.clone(),
        rib_tx.clone(),
        None,
        None,
        None,
        None,
        None,
        false,
    );
    waiting.start().await.unwrap();
    wait_for_fsm_state(&waiting, SessionState::Active).await;
    // Longer than two retry intervals.
    let dialed = tokio::time::timeout(Duration::from_millis(2500), listener.accept()).await;
    assert!(dialed.is_err(), "a passive session opened a connection");
    wait_for_fsm_state(&waiting, SessionState::Active).await;
    waiting.shutdown().await.unwrap().unwrap();

    let mut neighbor = tokio::net::TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (accepted, _) = listener.accept().await.unwrap();
    let session = PeerHandle::spawn_inbound(
        config, metrics, rib_tx, None, None, accepted, None, None, None, false,
    );
    session.start().await.unwrap();
    let open = tokio::time::timeout(
        Duration::from_secs(3),
        read_bgp_message(&mut neighbor, &mut BytesMut::new()),
    )
    .await
    .expect("the accepted connection becomes the session");
    assert!(matches!(open, Message::Open(_)), "{open:?}");
    session.shutdown().await.unwrap().unwrap();
}

#[tokio::test]
async fn full_handshake_reaches_established() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let metrics = BgpMetrics::new();

    let (rib_tx, mut rib_rx) = mpsc::channel::<RibUpdate>(64);
    let mut config = transport_config(addr);
    config.peer.remote_asn = 0;
    let accepted = rustbgpd_rib::update::AcceptedDynamicRange {
        addr: "127.0.0.0".parse().unwrap(),
        prefix_len: 8,
        peer_group: "wildcard-members".into(),
    };
    config.accepted_dynamic_range = Some(accepted.clone());
    // A neighbor accepted from a range connects; its session never dials.
    let mut peer_stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    let (stream, peer_addr) = listener.accept().await.unwrap();
    config.remote_addr = peer_addr;
    let handle = PeerHandle::spawn_inbound(
        config,
        metrics.clone(),
        rib_tx,
        None,
        None,
        stream,
        None,
        None,
        None,
        false,
    );
    handle.start().await.unwrap();

    let mut buf = BytesMut::with_capacity(4096);

    // Read the OPEN from rustbgpd
    let msg = read_bgp_message(&mut peer_stream, &mut buf).await;
    assert!(matches!(msg, Message::Open(_)));

    // Send our OPEN + KEEPALIVE
    send_bgp_message(&mut peer_stream, &Message::Open(mock_open())).await;
    send_bgp_message(&mut peer_stream, &Message::Keepalive).await;

    // Read the KEEPALIVE from rustbgpd (it sends one after receiving our OPEN)
    let msg = read_bgp_message(&mut peer_stream, &mut buf).await;
    assert!(matches!(msg, Message::Keepalive));

    wait_for_fsm_state(&handle, SessionState::Established).await;

    let mut source_session = None;
    loop {
        let update = tokio::time::timeout(Duration::from_secs(5), rib_rx.recv())
            .await
            .unwrap()
            .unwrap();
        match update {
            RibUpdate::SetPeerSourceContext {
                session_id,
                context,
                ..
            } => {
                assert_eq!(context.accepted_dynamic_range, Some(accepted.clone()));
                assert!(!context.route_server_client);
                source_session = Some(session_id);
            }
            RibUpdate::PeerUp {
                session_id,
                peer_asn,
                ..
            } => {
                assert_eq!(
                    source_session,
                    Some(session_id),
                    "source context precedes registration"
                );
                assert_eq!(
                    peer_asn, 65002,
                    "accept-any range uses the negotiated OPEN ASN"
                );
                break;
            }
            _ => {}
        }
    }

    // Clean shutdown
    handle.shutdown().await.unwrap().unwrap();
}

/// Regression: an inbound session whose peer does simultaneous-open — its OPEN
/// (and the following KEEPALIVE) are already sitting in the socket before the
/// session bootstraps — must still complete the handshake.
///
/// Before the `read_active` gate in `Session::run`, the `read_tcp` arm was live
/// on the first `select!` iteration (an inbound session is constructed with
/// `read_half` already set), so it could win the race against the queued
/// `ManualStart`. The buffered OPEN was then consumed in `Idle` (ignored),
/// `ManualStart` drove the FSM to `OpenSent` + sent our OPEN, and the buffered
/// KEEPALIVE hit the generic "unexpected event" arm in `OpenSent` → the peer
/// got an FSM-error NOTIFICATION (code 5) instead of a KEEPALIVE and the session
/// never established. This is the rustbgpd↔BIRD/bgperf2 hang reproduced in a
/// unit test. With the gate the OPEN is sent before any read, so the buffered
/// OPEN is processed in `OpenSent` and the handshake completes.
#[tokio::test]
async fn inbound_session_handshakes_when_open_already_buffered() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let metrics = BgpMetrics::new();
    let (rib_tx, _rib_rx) = mpsc::channel::<RibUpdate>(64);

    // Peer connects; rustbgpd accepts the inbound stream.
    let mut peer_stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    let (rustbgpd_stream, _) = listener.accept().await.unwrap();
    let peer_addr = rustbgpd_stream.peer_addr().unwrap();

    // Simultaneous-open: push the peer's OPEN + KEEPALIVE into the socket
    // BEFORE the session starts, so they are already waiting in rustbgpd's
    // receive buffer when `run()` first polls — the BIRD pattern.
    send_bgp_message(&mut peer_stream, &Message::Open(mock_open())).await;
    send_bgp_message(&mut peer_stream, &Message::Keepalive).await;

    let mut config = transport_config(addr);
    config.remote_addr = peer_addr;
    let handle = PeerHandle::spawn_inbound(
        config,
        metrics.clone(),
        rib_tx,
        None,
        None,
        rustbgpd_stream,
        None,
        None,
        None,
        false,
    );

    // Deterministically lose the race the buggy path lost: let the session poll
    // its `select!` once before `ManualStart` is queued. Without the gate the
    // `read_tcp` arm is live in `Idle`, so the buffered OPEN (+ KEEPALIVE) is
    // consumed and ignored here and the handshake can never complete. With the
    // gate, reads stay parked until `ManualStart` leaves `Idle`, so this delay
    // is harmless and the handshake proceeds normally.
    tokio::time::sleep(Duration::from_millis(200)).await;
    handle.start().await.unwrap();

    // rustbgpd must send OPEN then KEEPALIVE within a bounded time. A timeout
    // (stuck in OpenSent, peer OPEN already consumed) or a NOTIFICATION (FSM
    // error) here is the inbound-bootstrap regression.
    let read_to = Duration::from_secs(5);
    let mut buf = BytesMut::with_capacity(4096);
    let msg = tokio::time::timeout(read_to, read_bgp_message(&mut peer_stream, &mut buf))
        .await
        .expect("rustbgpd should send its OPEN");
    assert!(
        matches!(msg, Message::Open(_)),
        "expected OPEN, got {msg:?}"
    );
    wait_for_fsm_state(&handle, SessionState::Established).await;
    let msg = tokio::time::timeout(read_to, read_bgp_message(&mut peer_stream, &mut buf))
        .await
        .expect(
            "rustbgpd should send KEEPALIVE (handshake complete); a timeout or \
             NOTIFICATION here is the inbound-bootstrap race regression",
        );
    assert!(
        matches!(msg, Message::Keepalive),
        "expected KEEPALIVE, got {msg:?}"
    );

    handle.shutdown().await.unwrap().unwrap();
}

#[tokio::test]
async fn open_sets_gr_restart_state_during_restart_window() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let metrics = BgpMetrics::new();

    let (rib_tx, _rib_rx) = mpsc::channel::<RibUpdate>(64);
    let mut cfg = transport_config(addr);
    cfg.peer.graceful_restart = true;
    cfg.gr_restart_until = Some(Instant::now() + Duration::from_secs(30));
    let handle = PeerHandle::spawn(cfg, metrics, rib_tx, None, None, None, None, None, false);
    handle.start().await.unwrap();

    let (mut peer_stream, _) = listener.accept().await.unwrap();
    let mut buf = BytesMut::with_capacity(4096);
    let msg = read_bgp_message(&mut peer_stream, &mut buf).await;
    let Message::Open(open) = msg else {
        panic!("expected OPEN");
    };
    assert!(open.capabilities.iter().any(|cap| matches!(
        cap,
        Capability::GracefulRestart {
            restart_state: true,
            ..
        }
    )));

    drop(peer_stream);
    handle.shutdown().await.unwrap().unwrap();
}

#[tokio::test]
async fn open_clears_gr_restart_state_after_restart_window_expires() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let metrics = BgpMetrics::new();

    let (rib_tx, _rib_rx) = mpsc::channel::<RibUpdate>(64);
    let mut cfg = transport_config(addr);
    cfg.peer.graceful_restart = true;
    cfg.gr_restart_until = Some(Instant::now() - Duration::from_secs(1));
    let handle = PeerHandle::spawn(cfg, metrics, rib_tx, None, None, None, None, None, false);
    handle.start().await.unwrap();

    let (mut peer_stream, _) = listener.accept().await.unwrap();
    let mut buf = BytesMut::with_capacity(4096);
    let msg = read_bgp_message(&mut peer_stream, &mut buf).await;
    let Message::Open(open) = msg else {
        panic!("expected OPEN");
    };
    assert!(open.capabilities.iter().any(|cap| matches!(
        cap,
        Capability::GracefulRestart {
            restart_state: false,
            ..
        }
    )));

    drop(peer_stream);
    handle.shutdown().await.unwrap().unwrap();
}

/// An operator reset must reach the peer as Cease/Administrative Reset
/// carrying the shutdown communication, close the TCP connection, and the
/// same session actor must reconnect on the ordinary connect-retry schedule.
#[tokio::test]
async fn administrative_reset_sends_cease_and_reconnects() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let (rib_tx, _rib_rx) = mpsc::channel::<RibUpdate>(64);
    let handle = PeerHandle::spawn(
        transport_config(addr),
        BgpMetrics::new(),
        rib_tx,
        None,
        None,
        None,
        None,
        None,
        false,
    );
    handle.start().await.unwrap();

    let (mut peer_stream, _) = listener.accept().await.unwrap();
    let mut buf = BytesMut::with_capacity(4096);
    let msg = read_bgp_message(&mut peer_stream, &mut buf).await;
    assert!(matches!(msg, Message::Open(_)));
    send_bgp_message(&mut peer_stream, &Message::Open(mock_open())).await;
    send_bgp_message(&mut peer_stream, &Message::Keepalive).await;
    let msg = read_bgp_message(&mut peer_stream, &mut buf).await;
    assert!(matches!(msg, Message::Keepalive));
    wait_for_fsm_state(&handle, SessionState::Established).await;

    let reason = rustbgpd_wire::notification::encode_shutdown_communication("maintenance window");
    handle
        .commands_sender()
        .send_timeout(
            PeerCommand::AdministrativeReset {
                reason: Some(reason),
            },
            Duration::from_secs(1),
        )
        .await
        .unwrap();

    let notification = loop {
        match read_bgp_message(&mut peer_stream, &mut buf).await {
            Message::Notification(notification) => break notification,
            Message::Update(_) | Message::Keepalive => {}
            _ => panic!("unexpected message before the reset NOTIFICATION"),
        }
    };
    assert_eq!(notification.code, NotificationCode::Cease);
    assert_eq!(
        notification.subcode,
        rustbgpd_wire::notification::cease_subcode::ADMINISTRATIVE_RESET
    );
    assert_eq!(
        rustbgpd_wire::notification::decode_shutdown_communication(&notification.data).unwrap(),
        "maintenance window"
    );
    // The TCP connection is closed behind the NOTIFICATION.
    let mut probe = [0u8; 1];
    let closed = tokio::time::timeout(Duration::from_secs(5), peer_stream.read(&mut probe))
        .await
        .expect("peer socket must close after the reset")
        .unwrap();
    assert_eq!(closed, 0, "rustbgpd must close TCP after the NOTIFICATION");

    // The same actor reconnects on the connect-retry schedule (5s here).
    let (mut peer_stream2, _) = tokio::time::timeout(Duration::from_secs(15), listener.accept())
        .await
        .expect("reset session must reconnect")
        .unwrap();
    let mut buf2 = BytesMut::with_capacity(4096);
    let msg = read_bgp_message(&mut peer_stream2, &mut buf2).await;
    assert!(matches!(msg, Message::Open(_)));

    drop(peer_stream2);
    handle.shutdown().await.unwrap().unwrap();
}

#[tokio::test]
async fn peer_disconnect_triggers_retry() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let metrics = BgpMetrics::new();

    let (rib_tx, _rib_rx) = mpsc::channel::<RibUpdate>(64);
    let handle = PeerHandle::spawn(
        transport_config(addr),
        metrics.clone(),
        rib_tx,
        None,
        None,
        None,
        None,
        None,
        false,
    );
    handle.start().await.unwrap();

    // Accept first connection
    let (mut peer_stream, _) = listener.accept().await.unwrap();
    let mut buf = BytesMut::with_capacity(4096);

    // Read OPEN
    let msg = read_bgp_message(&mut peer_stream, &mut buf).await;
    assert!(matches!(msg, Message::Open(_)));

    // Drop the connection (simulate peer crash)
    drop(peer_stream);

    // The FSM should retry — accept the second connection
    let (mut peer_stream2, _) = tokio::time::timeout(Duration::from_secs(15), listener.accept())
        .await
        .expect("should retry connection")
        .unwrap();

    let mut buf2 = BytesMut::with_capacity(4096);
    let msg = read_bgp_message(&mut peer_stream2, &mut buf2).await;
    assert!(matches!(msg, Message::Open(_)));

    drop(peer_stream2);
    handle.shutdown().await.unwrap().unwrap();
}

#[tokio::test]
async fn notification_from_peer_tears_down() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let metrics = BgpMetrics::new();

    let (rib_tx, _rib_rx) = mpsc::channel::<RibUpdate>(64);
    let (event_tx, mut event_rx) = mpsc::channel(16);
    let handle = PeerHandle::spawn_with_identity(
        transport_config(addr),
        metrics.clone(),
        rib_tx,
        None,
        None,
        None,
        Some(event_tx),
        None,
        None,
        false,
        SessionIdentity::primary(1),
    );
    handle.start().await.unwrap();

    let (mut peer_stream, _) = listener.accept().await.unwrap();
    let mut buf = BytesMut::with_capacity(4096);

    // Read OPEN
    let msg = read_bgp_message(&mut peer_stream, &mut buf).await;
    assert!(matches!(msg, Message::Open(_)));

    // Send our OPEN
    send_bgp_message(&mut peer_stream, &Message::Open(mock_open())).await;

    // Read KEEPALIVE from rustbgpd
    let msg = read_bgp_message(&mut peer_stream, &mut buf).await;
    assert!(matches!(msg, Message::Keepalive));

    // Now send a NOTIFICATION instead of KEEPALIVE to tear down
    let notif = NotificationMessage::new(NotificationCode::Cease, 0, Bytes::new());
    send_bgp_message(&mut peer_stream, &Message::Notification(notif)).await;

    wait_for_fsm_state(&handle, SessionState::Idle).await;

    // Verify notification received metric
    let families = metrics.registry().gather();
    let notif_metric = families
        .iter()
        .find(|f| f.name() == "bgp_notifications_received_total");
    assert!(notif_metric.is_some(), "notification metric should exist");
    let event = tokio::time::timeout(Duration::from_secs(1), event_rx.recv())
        .await
        .expect("notification event timeout")
        .expect("notification event channel closed");
    assert_eq!(event.direction, SessionNotificationDirection::Received);
    assert_eq!(event.code, NotificationCode::Cease.as_u8());
    assert_eq!(event.peer_addr, addr.ip());

    handle.shutdown().await.unwrap().unwrap();
}

#[tokio::test]
async fn keepalive_exchange_in_established() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let metrics = BgpMetrics::new();

    // Use a short hold time to get frequent keepalives
    let mut config = transport_config(addr);
    config.peer.hold_time = 9; // keepalive interval = 3s

    let (rib_tx, _rib_rx) = mpsc::channel::<RibUpdate>(64);
    let handle = PeerHandle::spawn(
        config,
        metrics.clone(),
        rib_tx,
        None,
        None,
        None,
        None,
        None,
        false,
    );
    handle.start().await.unwrap();

    let (mut peer_stream, _) = listener.accept().await.unwrap();
    let mut buf = BytesMut::with_capacity(4096);

    // Complete handshake
    let msg = read_bgp_message(&mut peer_stream, &mut buf).await;
    assert!(matches!(msg, Message::Open(_)));

    let mut peer_open = mock_open();
    peer_open.hold_time = 9;
    send_bgp_message(&mut peer_stream, &Message::Open(peer_open)).await;
    send_bgp_message(&mut peer_stream, &Message::Keepalive).await;

    // Read the initial KEEPALIVE
    let msg = read_bgp_message(&mut peer_stream, &mut buf).await;
    assert!(matches!(msg, Message::Keepalive));

    // Wait for a keepalive from rustbgpd (should come within ~3 seconds)
    let msg = tokio::time::timeout(
        Duration::from_secs(5),
        read_bgp_message(&mut peer_stream, &mut buf),
    )
    .await
    .expect("should receive keepalive within interval");
    assert!(matches!(msg, Message::Keepalive));

    // Send a keepalive back to keep the session alive
    send_bgp_message(&mut peer_stream, &Message::Keepalive).await;

    handle.shutdown().await.unwrap().unwrap();
}

#[tokio::test]
async fn stop_command_sends_cease() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let metrics = BgpMetrics::new();

    let (rib_tx, _rib_rx) = mpsc::channel::<RibUpdate>(64);
    let (event_tx, mut event_rx) = mpsc::channel(16);
    let handle = PeerHandle::spawn_with_identity(
        transport_config(addr),
        metrics.clone(),
        rib_tx,
        None,
        None,
        None,
        Some(event_tx),
        None,
        None,
        false,
        SessionIdentity::primary(1),
    );
    handle.start().await.unwrap();

    let (mut peer_stream, _) = listener.accept().await.unwrap();
    let mut buf = BytesMut::with_capacity(4096);

    // Complete handshake to Established
    let msg = read_bgp_message(&mut peer_stream, &mut buf).await;
    assert!(matches!(msg, Message::Open(_)));

    send_bgp_message(&mut peer_stream, &Message::Open(mock_open())).await;
    send_bgp_message(&mut peer_stream, &Message::Keepalive).await;

    let msg = read_bgp_message(&mut peer_stream, &mut buf).await;
    assert!(matches!(msg, Message::Keepalive));

    // Give FSM time to reach Established
    tokio::time::sleep(Duration::from_millis(50)).await;

    // Send Stop command — should trigger Cease NOTIFICATION
    handle.stop(None).await.unwrap();

    // Read the NOTIFICATION from rustbgpd
    let msg = tokio::time::timeout(
        Duration::from_secs(2),
        read_bgp_message(&mut peer_stream, &mut buf),
    )
    .await
    .expect("should receive NOTIFICATION");
    match msg {
        Message::Notification(n) => {
            assert_eq!(n.code, NotificationCode::Cease);
        }
        other => panic!("expected NOTIFICATION, got {other:?}"),
    }
    let event = tokio::time::timeout(Duration::from_secs(1), event_rx.recv())
        .await
        .expect("notification event timeout")
        .expect("notification event channel closed");
    assert_eq!(event.direction, SessionNotificationDirection::Sent);
    assert_eq!(event.code, NotificationCode::Cease.as_u8());
    assert_eq!(event.peer_addr, addr.ip());

    handle.shutdown().await.unwrap().unwrap();
}

#[tokio::test]
async fn connect_failure_retries() {
    // Hold an ephemeral port with a socket that never listens: the first
    // connection attempt is refused, and no parallel test's `:0` bind can
    // be handed the port before the retry listener takes it over below.
    // (Learning a port by binding `:0` and dropping the listener reserves
    // nothing — the rebind then fails `EADDRINUSE`; see LAN-941.)
    let reservation = TcpSocket::new_v4().unwrap();
    reservation.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let addr = reservation.local_addr().unwrap();

    let metrics = BgpMetrics::new();
    let mut config = transport_config(addr);
    config.connect_timeout = Duration::from_millis(500);
    config.peer.connect_retry_secs = 1;

    let (rib_tx, _rib_rx) = mpsc::channel::<RibUpdate>(64);
    let handle = PeerHandle::spawn(
        config,
        metrics.clone(),
        rib_tx,
        None,
        None,
        None,
        None,
        None,
        false,
    );
    handle.start().await.unwrap();

    let active_deadline = Instant::now() + Duration::from_secs(2);
    loop {
        if let Some(state) = handle.query_state_timeout(Duration::from_millis(100)).await
            && state.fsm_state == SessionState::Active
        {
            break;
        }
        assert!(
            Instant::now() < active_deadline,
            "first refused connection did not reach Active within 2s"
        );
        tokio::task::yield_now().await;
    }

    // Load-bearing: without InitiateTcpConnection on Active's retry-timer
    // transition, this accept times out instead of receiving an OPEN.
    let listener = reservation.listen(1024).unwrap();
    let (mut peer_stream, _) = tokio::time::timeout(Duration::from_millis(1500), listener.accept())
        .await
        .expect("Active retry should connect within 1.5s")
        .unwrap();
    let mut buf = BytesMut::with_capacity(4096);
    let message = tokio::time::timeout(
        Duration::from_secs(2),
        read_bgp_message(&mut peer_stream, &mut buf),
    )
    .await
    .expect("retry should send OPEN within 2s");
    assert!(matches!(message, Message::Open(_)));

    handle.shutdown().await.unwrap().unwrap();
}

#[tokio::test]
async fn state_changed_uses_bounded_lifecycle_channel() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let metrics = BgpMetrics::new();

    let (notify_tx, mut notify_rx) = session_notification_channel(metrics.clone());
    let (lifecycle_tx, mut lifecycle_rx) = mpsc::channel::<SessionLifecycleNotification>(8);

    let (rib_tx, _rib_rx) = mpsc::channel::<RibUpdate>(64);
    let handle = PeerHandle::spawn_with_identity_and_lifecycle(
        transport_config(addr),
        metrics.clone(),
        rib_tx,
        None,
        None,
        Some(notify_tx),
        None,
        Some(lifecycle_tx),
        None,
        None,
        false,
        SessionIdentity::primary(42),
    );
    handle.start().await.unwrap();

    let (_peer_stream, _) = listener.accept().await.unwrap();

    let event = tokio::time::timeout(Duration::from_secs(5), lifecycle_rx.recv())
        .await
        .expect("should receive lifecycle event within timeout")
        .expect("lifecycle channel should be open");

    match event {
        SessionLifecycleNotification::StateChanged {
            session_id,
            peer_addr,
            ..
        } => {
            assert_eq!(session_id, 42);
            assert_eq!(peer_addr, addr.ip());
        }
    }

    assert!(
        notify_rx.try_recv().is_err(),
        "ordinary StateChanged events should not use the lossless collision channel"
    );

    handle.shutdown().await.unwrap().unwrap();
}

#[tokio::test]
async fn constructor_without_lifecycle_sender_keeps_state_changes_off_lossless_lane() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let metrics = BgpMetrics::new();

    let (notify_tx, mut notify_rx) = session_notification_channel(metrics.clone());
    let (rib_tx, _rib_rx) = mpsc::channel::<RibUpdate>(64);
    let handle = PeerHandle::spawn_with_identity(
        transport_config(addr),
        metrics,
        rib_tx,
        None,
        None,
        Some(notify_tx),
        None,
        None,
        None,
        false,
        SessionIdentity::primary(7),
    );
    handle.start().await.unwrap();

    let (mut peer_stream, _) = listener.accept().await.unwrap();
    let mut buf = BytesMut::with_capacity(4096);
    let message = tokio::time::timeout(
        Duration::from_secs(5),
        read_bgp_message(&mut peer_stream, &mut buf),
    )
    .await
    .expect("real FSM should send OPEN within timeout");
    assert!(matches!(message, Message::Open(_)));
    let state = handle
        .query_state_timeout(Duration::from_secs(1))
        .await
        .expect("real FSM should answer after reaching OpenSent");
    assert_eq!(state.fsm_state, SessionState::OpenSent);

    assert!(
        notify_rx.try_recv().is_err(),
        "a constructor without a lifecycle sender must not copy state changes onto the lossless lane"
    );

    handle.shutdown().await.unwrap().unwrap();
}

#[tokio::test]
async fn lifecycle_only_channel_receives_collision_adjacent_state_changes() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let metrics = BgpMetrics::new();

    let (lifecycle_tx, mut lifecycle_rx) = mpsc::channel::<SessionLifecycleNotification>(8);
    let (rib_tx, _rib_rx) = mpsc::channel::<RibUpdate>(64);
    let handle = PeerHandle::spawn_with_identity_and_lifecycle(
        transport_config(addr),
        metrics,
        rib_tx,
        None,
        None,
        None,
        None,
        Some(lifecycle_tx),
        None,
        None,
        false,
        SessionIdentity::primary(9),
    );
    handle.start().await.unwrap();

    let (mut peer_stream, _) = listener.accept().await.unwrap();
    let mut buf = BytesMut::with_capacity(4096);
    let msg = read_bgp_message(&mut peer_stream, &mut buf).await;
    assert!(matches!(msg, Message::Open(_)));
    send_bgp_message(&mut peer_stream, &Message::Open(mock_open())).await;
    let msg = read_bgp_message(&mut peer_stream, &mut buf).await;
    assert!(matches!(msg, Message::Keepalive));
    let notif = NotificationMessage::new(NotificationCode::Cease, 0, Bytes::new());
    send_bgp_message(&mut peer_stream, &Message::Notification(notif)).await;

    let mut saw_open_confirm = false;
    loop {
        let notification = tokio::time::timeout(Duration::from_secs(5), lifecycle_rx.recv())
            .await
            .expect("lifecycle notifications should arrive")
            .expect("lifecycle channel should stay open");
        match notification {
            SessionLifecycleNotification::StateChanged {
                session_id,
                new: SessionState::OpenConfirm,
                ..
            } => {
                assert_eq!(session_id, 9);
                saw_open_confirm = true;
            }
            SessionLifecycleNotification::StateChanged {
                session_id,
                new: SessionState::Idle,
                ..
            } => {
                assert_eq!(session_id, 9);
                assert!(
                    saw_open_confirm,
                    "OpenConfirm should arrive before the terminal Idle transition"
                );
                break;
            }
            SessionLifecycleNotification::StateChanged { .. } => {}
        }
    }

    handle.shutdown().await.unwrap().unwrap();
}

#[tokio::test]
async fn open_confirm_sends_session_notification() {
    // Mutation-red: narrowing the negotiated peer ASN to the OPEN's AS_TRANS
    // value makes the identity assertion below observe 23456 instead.
    // Verify that reaching OpenConfirm sends SessionNotification::OpenReceived
    // with the lossless four-octet peer identity. This exercises the fix for
    // the bug where self.negotiated (set at Established) was read instead of
    // self.fsm.negotiated() (set at OpenConfirm), and keeps collision handling
    // from falling back to a configured dynamic-neighbor wildcard.
    const FOUR_OCTET_REMOTE_ASN: u32 = 4_200_000_001;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let metrics = BgpMetrics::new();

    let (notify_tx, mut notify_rx) = session_notification_channel(metrics.clone());

    let (rib_tx, _rib_rx) = mpsc::channel::<RibUpdate>(64);
    let mut config = transport_config(addr);
    config.peer.remote_asn = FOUR_OCTET_REMOTE_ASN;
    let handle = PeerHandle::spawn(
        config,
        metrics.clone(),
        rib_tx,
        None,
        None,
        Some(notify_tx),
        None,
        None,
        false,
    );
    handle.start().await.unwrap();

    // Accept the connection from rustbgpd
    let (mut peer_stream, _) = listener.accept().await.unwrap();
    let mut buf = BytesMut::with_capacity(4096);

    // Read the OPEN from rustbgpd
    let msg = read_bgp_message(&mut peer_stream, &mut buf).await;
    assert!(matches!(msg, Message::Open(_)));

    // Send our OPEN — this should cause rustbgpd to transition to OpenConfirm
    // and send a SessionNotification::OpenReceived
    let mut open = mock_open();
    open.my_as = rustbgpd_wire::constants::AS_TRANS;
    open.capabilities = vec![Capability::FourOctetAs {
        asn: FOUR_OCTET_REMOTE_ASN,
    }];
    send_bgp_message(&mut peer_stream, &Message::Open(open)).await;

    // The OpenReceived notification should arrive before Established (no
    // KEEPALIVE sent yet). Ordinary StateChanged events use the bounded
    // lifecycle channel rather than this lossless collision channel.
    let notification = tokio::time::timeout(Duration::from_secs(5), notify_rx.recv())
        .await
        .expect("should receive notification within timeout")
        .expect("channel should not be closed");

    match notification {
        SessionNotification::OpenReceived {
            remote_router_id,
            peer_asn,
            ..
        } => {
            assert_eq!(
                remote_router_id,
                Ipv4Addr::new(10, 0, 0, 2),
                "should have remote router-id from OPEN"
            );
            assert_eq!(
                peer_asn, FOUR_OCTET_REMOTE_ASN,
                "collision notification must carry the lossless negotiated ASN"
            );
        }
        other => panic!("expected OpenReceived, got {other:?}"),
    }

    // Clean shutdown
    handle.shutdown().await.unwrap().unwrap();
}

#[tokio::test]
async fn query_state_returns_router_id_at_open_confirm() {
    // Verify that QueryState exposes remote_router_id during OpenConfirm
    // (not just after SessionEstablished). This is critical for collision
    // detection: handle_inbound() reads remote_router_id via QueryState
    // when the existing session is already in OpenConfirm.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let metrics = BgpMetrics::new();

    let (notify_tx, mut notify_rx) = session_notification_channel(metrics.clone());

    let (rib_tx, _rib_rx) = mpsc::channel::<RibUpdate>(64);
    let handle = PeerHandle::spawn(
        transport_config(addr),
        metrics.clone(),
        rib_tx,
        None,
        None,
        Some(notify_tx),
        None,
        None,
        false,
    );
    handle.start().await.unwrap();

    // Accept the connection from rustbgpd
    let (mut peer_stream, _) = listener.accept().await.unwrap();
    let mut buf = BytesMut::with_capacity(4096);

    // Read the OPEN from rustbgpd
    let msg = read_bgp_message(&mut peer_stream, &mut buf).await;
    assert!(matches!(msg, Message::Open(_)));

    // Send our OPEN — rustbgpd transitions to OpenConfirm
    send_bgp_message(&mut peer_stream, &Message::Open(mock_open())).await;

    // Wait for the OpenReceived notification to confirm we're in OpenConfirm.
    // Ordinary StateChanged events use the bounded lifecycle channel rather
    // than this lossless collision channel.
    let notification = tokio::time::timeout(Duration::from_secs(5), notify_rx.recv())
        .await
        .expect("should receive notification within timeout")
        .expect("channel should not be closed");
    assert!(matches!(
        notification,
        SessionNotification::OpenReceived { .. }
    ));

    // Now query state — remote_router_id should be available even though
    // we haven't sent KEEPALIVE yet (session is NOT Established)
    let state = handle
        .query_state()
        .await
        .expect("query_state should succeed");
    assert_eq!(
        state.remote_router_id,
        Some(Ipv4Addr::new(10, 0, 0, 2)),
        "remote_router_id should be available at OpenConfirm, not just Established"
    );
    assert_eq!(
        state.peer_asn,
        Some(REMOTE_ASN),
        "peer_asn should be available at OpenConfirm, not just Established"
    );

    // Clean shutdown
    handle.shutdown().await.unwrap().unwrap();
}

/// The session state a peer message is injected in.
#[derive(Clone, Copy)]
enum InjectionState {
    /// Our OPEN is sent; the peer has not sent its OPEN.
    OpenSent,
    /// Both OPENs are exchanged and our KEEPALIVE is read; the peer has not
    /// sent its KEEPALIVE.
    OpenConfirm,
    /// The peer has completed its KEEPALIVE handshake.
    Established,
}

/// A classic IPv4 UPDATE: ORIGIN IGP, AS_PATH [65002] (two-octet), NEXT_HOP
/// 10.0.0.2, NLRI 192.0.2.0/24.
const PRE_ESTABLISHED_UPDATE: [u8; 45] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0x00, 45, 2, // header
    0x00, 0x00, // withdrawn routes length
    0x00, 18, // path attribute length
    0x40, 0x01, 0x01, 0x00, // ORIGIN IGP
    0x40, 0x02, 0x04, 0x02, 0x01, 0xfd, 0xea, // AS_PATH AS_SEQUENCE [65002]
    0x40, 0x03, 0x04, 10, 0, 0, 2, // NEXT_HOP 10.0.0.2
    24, 192, 0, 2, // NLRI 192.0.2.0/24
];

/// IPv4 unicast End-of-RIB: an UPDATE with no withdrawals, attributes or NLRI.
const PRE_ESTABLISHED_EOR: [u8; 23] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0x00, 23, 2, 0x00, 0x00, 0x00, 0x00,
];

/// ROUTE-REFRESH for IPv4 unicast.
const PRE_ESTABLISHED_ROUTE_REFRESH: [u8; 23] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0x00, 23, 5, 0x00, 0x01, 0x00, 0x01,
];

/// Name the RIB messages that carry peer input or end it.
fn peer_input_kind(update: &RibUpdate) -> Option<&'static str> {
    match update {
        RibUpdate::RoutesReceived { .. } => Some("RoutesReceived"),
        RibUpdate::WireRoutesReceived(_) => Some("WireRoutesReceived"),
        RibUpdate::EndOfRib { .. } => Some("EndOfRib"),
        RibUpdate::RouteRefreshRequest { .. } => Some("RouteRefreshRequest"),
        RibUpdate::BeginRouteRefresh { .. } => Some("BeginRouteRefresh"),
        RibUpdate::EndRouteRefresh { .. } => Some("EndRouteRefresh"),
        RibUpdate::PeerDown { .. } => Some("PeerDown"),
        _ => None,
    }
}

/// Drive an active session to `stage`, send `pdu` as the peer, and return the
/// NOTIFICATION the session answers with plus the peer-input RIB messages it
/// queued.
///
/// The session hands a PDU's RIB messages to the channel before it drives the
/// FSM for that PDU, so once the NOTIFICATION is on the wire the channel
/// already holds everything the PDU produced.
async fn inject_at_state(
    stage: InjectionState,
    pdu: &[u8],
    import_policy: Option<PolicyChain>,
) -> (NotificationMessage, Vec<&'static str>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (rib_tx, mut rib_rx) = mpsc::channel::<RibUpdate>(64);
    let handle = PeerHandle::spawn(
        transport_config(addr),
        BgpMetrics::new(),
        rib_tx,
        import_policy,
        None,
        None,
        None,
        None,
        false,
    );
    handle.start().await.unwrap();

    let (mut peer_stream, _) = tokio::time::timeout(Duration::from_secs(5), listener.accept())
        .await
        .expect("session connects")
        .unwrap();
    let mut buf = BytesMut::with_capacity(4096);
    let msg = tokio::time::timeout(
        Duration::from_secs(5),
        read_bgp_message(&mut peer_stream, &mut buf),
    )
    .await
    .expect("session sends OPEN");
    assert!(matches!(msg, Message::Open(_)));

    if matches!(
        stage,
        InjectionState::OpenConfirm | InjectionState::Established
    ) {
        let mut open = mock_open();
        open.capabilities.push(Capability::RouteRefresh);
        send_bgp_message(&mut peer_stream, &Message::Open(open)).await;
        let msg = tokio::time::timeout(
            Duration::from_secs(5),
            read_bgp_message(&mut peer_stream, &mut buf),
        )
        .await
        .expect("session answers OPEN with KEEPALIVE");
        assert!(matches!(msg, Message::Keepalive));
    }
    if matches!(stage, InjectionState::Established) {
        send_bgp_message(&mut peer_stream, &Message::Keepalive).await;
        wait_for_fsm_state(&handle, SessionState::Established).await;
    }

    peer_stream.write_all(pdu).await.unwrap();
    peer_stream.flush().await.unwrap();

    let notification = loop {
        let msg = tokio::time::timeout(
            Duration::from_secs(5),
            read_bgp_message(&mut peer_stream, &mut buf),
        )
        .await
        .expect("session answers an unexpected message with a NOTIFICATION");
        match msg {
            Message::Notification(notification) => break notification,
            Message::Keepalive => {}
            other => panic!("unexpected message before NOTIFICATION: {other:?}"),
        }
    };
    wait_for_fsm_state(&handle, SessionState::Idle).await;

    let mut seen = Vec::new();
    while let Ok(update) = rib_rx.try_recv() {
        seen.extend(peer_input_kind(&update));
    }
    handle.shutdown().await.unwrap().unwrap();
    (notification, seen)
}

/// RFC 6608 §4 identifies the state and unexpected message type.
fn assert_fsm_error(notification: &NotificationMessage, subcode: u8, message_type: u8) {
    assert_eq!(notification.code, NotificationCode::FsmError);
    assert_eq!(notification.subcode, subcode);
    assert_eq!(notification.data.as_ref(), &[message_type]);
}

#[tokio::test]
async fn update_in_open_sent_is_an_fsm_error_and_reaches_no_rib() {
    let (notification, seen) =
        inject_at_state(InjectionState::OpenSent, &PRE_ESTABLISHED_UPDATE, None).await;
    assert!(
        seen.is_empty(),
        "pre-Established UPDATE reached the RIB: {seen:?}"
    );
    assert_fsm_error(&notification, 1, 2);
}

#[tokio::test]
async fn update_in_open_confirm_is_an_fsm_error_and_reaches_no_rib() {
    let (notification, seen) =
        inject_at_state(InjectionState::OpenConfirm, &PRE_ESTABLISHED_UPDATE, None).await;
    assert!(
        seen.is_empty(),
        "pre-Established UPDATE reached the RIB: {seen:?}"
    );
    assert_fsm_error(&notification, 2, 2);
}

#[tokio::test]
async fn end_of_rib_in_open_confirm_is_an_fsm_error_and_reaches_no_rib() {
    let (notification, seen) =
        inject_at_state(InjectionState::OpenConfirm, &PRE_ESTABLISHED_EOR, None).await;
    assert!(
        seen.is_empty(),
        "pre-Established End-of-RIB reached the RIB: {seen:?}"
    );
    assert_fsm_error(&notification, 2, 2);
}

#[tokio::test]
async fn route_refresh_in_open_confirm_is_an_fsm_error_and_reaches_no_rib() {
    let (notification, seen) = inject_at_state(
        InjectionState::OpenConfirm,
        &PRE_ESTABLISHED_ROUTE_REFRESH,
        None,
    )
    .await;
    assert!(
        seen.is_empty(),
        "pre-Established ROUTE-REFRESH reached the RIB: {seen:?}"
    );
    assert_fsm_error(&notification, 2, 5);
}

async fn check_malformed_update(state: InjectionState, subcode: u8) {
    let mut pdu = PRE_ESTABLISHED_UPDATE;
    pdu[19..21].copy_from_slice(&u16::MAX.to_be_bytes());
    let (notification, seen) = inject_at_state(state, &pdu, None).await;
    assert!(
        seen.is_empty(),
        "malformed UPDATE reached the RIB: {seen:?}"
    );
    assert_fsm_error(&notification, subcode, 2);
}

#[tokio::test]
async fn malformed_update_in_open_sent_is_an_fsm_error() {
    check_malformed_update(InjectionState::OpenSent, 1).await;
}

#[tokio::test]
async fn malformed_update_in_open_confirm_is_an_fsm_error() {
    check_malformed_update(InjectionState::OpenConfirm, 2).await;
}

#[tokio::test]
async fn keepalive_in_open_sent_names_the_unexpected_message() {
    let pdu = encode_message(&Message::Keepalive).unwrap();
    let (notification, seen) = inject_at_state(InjectionState::OpenSent, &pdu, None).await;
    assert!(seen.is_empty());
    assert_fsm_error(&notification, 1, 4);
}

#[tokio::test]
async fn open_in_open_confirm_names_the_unexpected_message() {
    let pdu = encode_message(&Message::Open(mock_open())).unwrap();
    let (notification, seen) = inject_at_state(InjectionState::OpenConfirm, &pdu, None).await;
    assert!(seen.is_empty());
    assert_fsm_error(&notification, 2, 1);
}

#[tokio::test]
async fn open_in_established_names_the_unexpected_message_and_withdraws() {
    let pdu = encode_message(&Message::Open(mock_open())).unwrap();
    let (notification, seen) = inject_at_state(InjectionState::Established, &pdu, None).await;
    assert_eq!(seen, ["PeerDown"]);
    assert_fsm_error(&notification, 3, 1);
}

#[tokio::test]
async fn malformed_update_in_established_keeps_update_error_and_withdraws() {
    let mut pdu = PRE_ESTABLISHED_UPDATE;
    pdu[19..21].copy_from_slice(&u16::MAX.to_be_bytes());
    let (notification, seen) = inject_at_state(InjectionState::Established, &pdu, None).await;
    assert_eq!(seen, ["PeerDown"]);
    assert_eq!(notification.code, NotificationCode::UpdateMessage);
    assert_eq!(notification.subcode, 1);
}

#[tokio::test]
async fn malformed_open_in_open_confirm_keeps_open_error() {
    let mut pdu = encode_message(&Message::Open(mock_open())).unwrap();
    pdu[19] = 3;
    let (notification, seen) = inject_at_state(InjectionState::OpenConfirm, &pdu, None).await;
    assert!(seen.is_empty());
    assert_eq!(notification.code, NotificationCode::OpenMessage);
    assert_eq!(notification.subcode, 1);
    assert_eq!(notification.data.as_ref(), &[0, 4]);
}

#[tokio::test]
async fn short_update_header_before_established_keeps_header_error() {
    let mut pdu = PRE_ESTABLISHED_EOR[..22].to_vec();
    pdu[17] = 22;
    for state in [InjectionState::OpenSent, InjectionState::OpenConfirm] {
        let (notification, seen) = inject_at_state(state, &pdu, None).await;
        assert!(seen.is_empty());
        assert_eq!(notification.code, NotificationCode::MessageHeader);
        assert_eq!(notification.subcode, 2);
        assert_eq!(notification.data.as_ref(), &[0, 22]);
    }
}

/// One import deny statement for an eBGP neighbor, with default permit.
fn deny_statement(
    match_neighbor_set: Option<NeighborSetMatch>,
    match_route_type: Option<RouteType>,
) -> PolicyStatement {
    PolicyStatement {
        prefix: None,
        ge: None,
        le: None,
        action: PolicyAction::Deny,
        match_community: vec![],
        match_as_path: None,
        match_neighbor_set: match_neighbor_set.map(Into::into),
        match_route_type,
        match_evpn_route_type: None,
        match_rpki_validation: None,
        match_aspa_validation: None,
        match_as_path_length_ge: None,
        match_as_path_length_le: None,
        match_local_pref_ge: None,
        match_local_pref_le: None,
        match_med_ge: None,
        match_med_le: None,
        match_next_hop: None,
        modifications: RouteModifications::default(),
    }
}

/// Before Established the session has no negotiated peer ASN, so a
/// pre-Established UPDATE was evaluated as internal with no remote ASN and
/// slipped past an eBGP deny-by-remote-ASN import policy into the RIB.
#[tokio::test]
async fn update_in_open_confirm_bypassing_ebgp_import_deny_reaches_no_rib() {
    let import_policy = PolicyChain::new(vec![Policy {
        entries: vec![
            deny_statement(
                Some(NeighborSetMatch {
                    addresses: vec![],
                    remote_asns: vec![REMOTE_ASN],
                    peer_groups: vec![],
                }),
                None,
            ),
            deny_statement(None, Some(RouteType::External)),
        ],
        default_action: PolicyAction::Permit,
    }]);
    let (notification, seen) = inject_at_state(
        InjectionState::OpenConfirm,
        &PRE_ESTABLISHED_UPDATE,
        Some(import_policy),
    )
    .await;
    assert!(
        seen.is_empty(),
        "pre-Established UPDATE bypassed the eBGP import deny: {seen:?}"
    );
    assert_fsm_error(&notification, 2, 2);
}
