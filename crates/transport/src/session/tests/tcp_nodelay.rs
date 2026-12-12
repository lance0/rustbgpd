//! BGP sessions enable `TCP_NODELAY` on both active-opened and passive-accepted
//! connections so small UPDATE/EoR frames are not held behind Nagle's algorithm
//! waiting for a peer's delayed ACK.

use super::*;

#[tokio::test]
async fn passive_accepted_session_enables_tcp_nodelay() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (client, accepted) = tokio::join!(TcpStream::connect(addr), listener.accept());
    let _peer_half = client.unwrap();
    let (accepted_stream, _) = accepted.unwrap();

    let mut peer_config = PeerConfig::new(65001, 65002, Ipv4Addr::new(10, 0, 0, 1));
    peer_config.families = vec![(Afi::Ipv4, Safi::Unicast)];
    let config = TransportConfig::new(peer_config, addr);
    let (_cmd_tx, cmd_rx) = mpsc::channel(8);
    let (rib_tx, _rib_rx) = mpsc::channel(16);

    let session = PeerSession::new_inbound_with_identity_and_lifecycle(
        config,
        BgpMetrics::new(),
        cmd_rx,
        rib_tx,
        None,
        None,
        accepted_stream,
        None,
        None,
        None,
        None,
        None,
        false,
        crate::SessionIdentity::default(),
        None,
        None,
        crate::TcpAoRotationGeneration::STARTUP,
    );
    let nodelay = session
        .read_half
        .as_ref()
        .expect("passive session owns accepted TCP stream")
        .as_ref()
        .nodelay()
        .expect("read TCP_NODELAY");
    assert!(
        nodelay,
        "passive-accepted BGP session must enable TCP_NODELAY"
    );
}

#[tokio::test]
async fn active_opened_session_enables_tcp_nodelay() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let mut peer_config = PeerConfig::new(65001, 65002, Ipv4Addr::new(10, 0, 0, 1));
    peer_config.connect_retry_secs = 30;
    peer_config.families = vec![(Afi::Ipv4, Safi::Unicast)];
    let config = TransportConfig::new(peer_config, addr);
    let (_cmd_tx, cmd_rx) = mpsc::channel(8);
    let (rib_tx, _rib_rx) = mpsc::channel(16);

    let mut session = PeerSession::new(
        config,
        BgpMetrics::new(),
        cmd_rx,
        rib_tx,
        None,
        None,
        None,
        None,
        None,
        false,
    );
    let accept_task = tokio::spawn(async move { listener.accept().await.unwrap() });
    session.drive_fsm(Event::ManualStart).await;
    let connect_result = io::poll_connect(&mut session.connect_task).await;
    session.connect_task = None;
    let (stream, tcp_ao_info) = connect_result
        .expect("connect task join")
        .expect("active TCP connect");
    let _peer_half = accept_task.await.unwrap();

    session.handle_connect_success(stream, tcp_ao_info).await;
    let nodelay = session
        .read_half
        .as_ref()
        .expect("active session owns connected TCP stream")
        .as_ref()
        .nodelay()
        .expect("read TCP_NODELAY");
    assert!(nodelay, "active-opened BGP session must enable TCP_NODELAY");
}
