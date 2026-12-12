//! Reproduction probe: stopping a session partway through registration
//! through the peer manager's retire path leaves its context staged in a
//! real RIB manager.

use super::collision::{mock_open, read_bgp_message};
use super::*;

#[tokio::test]
async fn a_session_stopped_mid_registration_leaves_staged_context() {
    let (_cmd_tx, cmd_rx) = mpsc::channel(16);
    // One slot, no consumer: the session fills it and holds its PeerUp.
    let (rib_tx, rib_rx) = mpsc::channel(1);
    let probe_tx = rib_tx.clone();
    let (_query_tx, query_rx) = mpsc::channel(4);
    let mut mgr = PeerManager::new(
        cmd_rx,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        BgpMetrics::new(),
        rib_tx,
        None,
    );
    let peer_addr = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let _ = mgr.allocate_session_id();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let listener_addr = listener.local_addr().unwrap();
    let mut transport = mgr.build_transport_config(&make_config(peer_addr, 65002));
    transport.remote_addr = listener_addr;
    let handle = PeerHandle::spawn(
        transport,
        BgpMetrics::new(),
        probe_tx.clone(),
        None,
        None,
        None,
        None,
        None,
        false,
    );
    let commands = handle.commands_sender();
    insert_test_managed_peer_with_asn(&mut mgr, peer_addr, 65002, handle, false);
    let session_id = mgr.peers[&key(peer_addr)].session_id();
    let rib_peer = mgr.peers[&key(peer_addr)]
        .transport_config
        .rib_peer
        .current(peer_addr);

    commands.send(PeerCommand::Start).await.unwrap();
    let (mut stream, _) = listener.accept().await.unwrap();
    let mut buf = BytesMut::with_capacity(4096);
    assert!(matches!(
        read_bgp_message(&mut stream, &mut buf).await,
        Message::Open(_)
    ));
    let mut bytes = encode_message(&Message::Open(mock_open(Ipv4Addr::new(10, 0, 0, 2)))).unwrap();
    bytes.extend(encode_message(&Message::Keepalive).unwrap());
    stream.write_all(&bytes).await.unwrap();

    // Handshake: the registration context fills the channel and the session
    // is Established with its PeerUp still held.
    for _ in 0..10_000 {
        let state = mgr.peers[&key(peer_addr)]
            .handle()
            .query_state()
            .await
            .unwrap()
            .fsm_state;
        if state == SessionState::Established && probe_tx.capacity() == 0 {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert_eq!(probe_tx.capacity(), 0, "the RIB queue is full");
    // Let the session finish queuing the rest of its registration so the
    // PeerUp sits held in its backlog when it is retired.
    for _ in 0..1_000 {
        tokio::task::yield_now().await;
    }

    // The peer manager's retire path stops the session with its backlog held.
    let (handle, _id, _state) = mgr.peers.remove(&key(peer_addr)).unwrap().into_parts();
    let _ = mgr
        .quiesce_retiring_session(&key(peer_addr), session_id, handle, "probe retire", false)
        .await;

    let rib = tokio::spawn(
        rustbgpd_rib::RibManager::new(rib_rx, query_rx, None, None, BgpMetrics::new()).run(),
    );
    // The hand-off task delivers the session end behind the queued context.
    // Query until the RIB has consumed both; the old head never confirms.
    let mut confirmed = None;
    for _ in 0..10_000 {
        let (reply, response) = oneshot::channel();
        probe_tx
            .send(RibUpdate::ConfirmImportRollbackTeardown {
                peer: rib_peer,
                session_id,
                reply,
            })
            .await
            .unwrap();
        let verdict = response.await.unwrap();
        if matches!(
            verdict,
            rustbgpd_rib::ImportRollbackTeardown::Confirmed { .. }
        ) {
            confirmed = Some(verdict);
            break;
        }
        tokio::task::yield_now().await;
    }
    assert_eq!(
        confirmed,
        Some(rustbgpd_rib::ImportRollbackTeardown::Confirmed {
            peer: rib_peer,
            session_id,
        })
    );
    rib.abort();
}
