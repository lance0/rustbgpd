//! A session retired partway through registration can leave its pre-`PeerUp`
//! context staged in a real RIB manager. The cleanup must end exactly that
//! session's context and leave a newer session untouched.

use super::collision::{mock_open, read_bgp_message};
use super::*;
use rustbgpd_rib::{ImportRollbackTeardown, PeerId};

struct Retired {
    rib_tx: mpsc::Sender<RibUpdate>,
    rib: tokio::task::JoinHandle<()>,
    peer: PeerId,
    old_session: u64,
}

/// Start a real session, fill the one-slot RIB channel so its `PeerUp` is
/// held, retire it through the peer manager, then run a real RIB manager.
async fn retired_mid_registration() -> Retired {
    let (_cmd_tx, cmd_rx) = mpsc::channel(16);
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
    let old_session = mgr.allocate_session_id();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let listener_addr = listener.local_addr().unwrap();
    let mut transport = mgr.build_transport_config(&make_config(peer_addr, 65002));
    transport.remote_addr = listener_addr;
    let handle = PeerHandle::spawn_with_identity(
        transport,
        BgpMetrics::new(),
        probe_tx.clone(),
        None,
        None,
        None,
        None,
        None,
        None,
        false,
        rustbgpd_transport::SessionIdentity::primary(old_session),
    );
    let commands = handle.commands_sender();
    insert_test_managed_peer_with_asn(&mut mgr, peer_addr, 65002, handle, false);
    assert_eq!(mgr.peers[&key(peer_addr)].session_id(), old_session);
    let peer = mgr.peers[&key(peer_addr)]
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
    for _ in 0..1_000 {
        tokio::task::yield_now().await;
    }

    let (handle, _id, _state) = mgr.peers.remove(&key(peer_addr)).unwrap().into_parts();
    let _ = mgr
        .quiesce_retiring_session(
            &key(peer_addr),
            old_session,
            handle,
            "staged registration test",
            false,
        )
        .await;

    let rib = tokio::spawn(
        rustbgpd_rib::RibManager::new(rib_rx, query_rx, None, None, BgpMetrics::new()).run(),
    );
    Retired {
        rib_tx: probe_tx,
        rib,
        peer,
        old_session,
    }
}

async fn confirm(
    rib_tx: &mpsc::Sender<RibUpdate>,
    peer: PeerId,
    session_id: u64,
) -> ImportRollbackTeardown {
    let (reply, response) = oneshot::channel();
    rib_tx
        .send(RibUpdate::ConfirmImportRollbackTeardown {
            peer,
            session_id,
            reply,
        })
        .await
        .unwrap();
    response.await.unwrap()
}

/// Register `session_id` for the peer with the deny export chain.
async fn register_newer(rib_tx: &mpsc::Sender<RibUpdate>, peer: PeerId, session_id: u64) {
    let (outbound, _outbound_rx) = mpsc::channel(8);
    let family = (Afi::Ipv4, Safi::Unicast);
    for update in [
        RibUpdate::SetPeerExportContext {
            peer,
            session_id,
            local_role: None,
        },
        RibUpdate::SetPeerGracefulRestartContext {
            peer,
            session_id,
            peer_restart_state: false,
            peer_gr_helper: false,
            peer_restart_time: 120,
            peer_gr_families: vec![rustbgpd_wire::GracefulRestartFamily {
                afi: family.0,
                safi: family.1,
                forwarding_preserved: true,
            }],
            peer_enhanced_refresh: true,
            peer_llgr_families: vec![],
            local_llgr_stale_time: 0,
        },
        RibUpdate::PeerUp {
            peer,
            session_id,
            supersedes: None,
            peer_asn: 65002,
            peer_router_id: Ipv4Addr::new(10, 0, 0, 2),
            outbound_tx: outbound,
            export_policy: Some(deny_policy_chain()),
            sendable_families: vec![family],
            is_ebgp: true,
            route_reflector_client: false,
            sole_neighbor: false,
            orr_vantage: None,
            per_client_best: false,
            interpret_rfc1997: true,
            add_path_send_families: vec![],
            negotiated_orf_recv: vec![],
            negotiated_llgr_families: vec![],
        },
    ] {
        rib_tx.send(update).await.unwrap();
    }
}

#[tokio::test]
async fn a_session_stopped_mid_registration_leaves_no_staged_context() {
    let Retired {
        rib_tx,
        rib,
        peer,
        old_session,
    } = retired_mid_registration().await;
    let mut confirmed = None;
    for _ in 0..10_000 {
        let verdict = confirm(&rib_tx, peer, old_session).await;
        if matches!(verdict, ImportRollbackTeardown::Confirmed { .. }) {
            confirmed = Some(verdict);
            break;
        }
        tokio::task::yield_now().await;
    }
    assert_eq!(
        confirmed,
        Some(ImportRollbackTeardown::Confirmed {
            peer,
            session_id: old_session,
        })
    );
    rib.abort();
}

/// The old session's end is handled before the newer session stages anything;
/// the real overlap is covered by `a_newer_staged_context_survives_an_old_end_after_it`.
#[tokio::test]
async fn the_old_late_end_is_handled_before_a_newer_staged_session() {
    let Retired {
        rib_tx,
        rib,
        peer,
        old_session,
    } = retired_mid_registration().await;
    let newer = old_session + 1;
    rib_tx
        .send(RibUpdate::SetPeerExportContext {
            peer,
            session_id: newer,
            local_role: None,
        })
        .await
        .unwrap();
    assert!(matches!(
        confirm(&rib_tx, peer, newer).await,
        ImportRollbackTeardown::StagingPresent {
            requested_session_id,
            ..
        } if requested_session_id == newer
    ));
    register_newer(&rib_tx, peer, newer).await;
    assert!(matches!(
        confirm(&rib_tx, peer, newer).await,
        ImportRollbackTeardown::SessionPresent { session_id, .. } if session_id == newer
    ));
    assert!(matches!(
        confirm(&rib_tx, peer, old_session).await,
        ImportRollbackTeardown::SessionPresent { session_id, .. } if session_id == newer
    ));
    let (reply, installed) = oneshot::channel();
    rib_tx
        .send(RibUpdate::QueryInstalledExportChain { peer, reply })
        .await
        .unwrap();
    assert_eq!(
        installed.await.unwrap().unwrap().chain,
        Some(deny_policy_chain().compiled_shared()),
        "the newer session's own export chain"
    );
    rib.abort();
}

/// The newer session is registered before the old session's end is queried;
/// the old leftover is already gone.
#[tokio::test]
async fn a_newer_registration_is_already_in_place_when_the_old_end_is_queried() {
    let Retired {
        rib_tx,
        rib,
        peer,
        old_session,
    } = retired_mid_registration().await;
    let newer = old_session + 1;
    register_newer(&rib_tx, peer, newer).await;
    assert!(matches!(
        confirm(&rib_tx, peer, newer).await,
        ImportRollbackTeardown::SessionPresent { session_id, .. } if session_id == newer
    ));
    assert!(matches!(
        confirm(&rib_tx, peer, old_session).await,
        ImportRollbackTeardown::SessionPresent { session_id, .. } if session_id == newer
    ));
    rib.abort();
}

/// An old session's late end removes only its own staged context, never a
/// newer session's context staged before the end was processed.
#[tokio::test]
async fn a_newer_staged_context_survives_an_old_end_after_it() {
    let (rib_tx, rib_rx) = mpsc::channel(16);
    let (_query_tx, query_rx) = mpsc::channel(4);
    let rib = tokio::spawn(
        rustbgpd_rib::RibManager::new(rib_rx, query_rx, None, None, BgpMetrics::new()).run(),
    );
    let peer = PeerId::allocate(rustbgpd_rib::PeerEndpoint::new(
        "127.0.0.1".parse().unwrap(),
        None,
        None,
    ));
    for session_id in [1, 2] {
        rib_tx
            .send(RibUpdate::SetPeerExportContext {
                peer,
                session_id,
                local_role: None,
            })
            .await
            .unwrap();
    }
    rib_tx
        .send(RibUpdate::LateSessionEnd(Box::new(RibUpdate::PeerDown {
            peer,
            session_id: 1,
        })))
        .await
        .unwrap();
    assert!(matches!(
        confirm(&rib_tx, peer, 2).await,
        ImportRollbackTeardown::StagingPresent {
            requested_session_id: 2,
            ..
        }
    ));
    rib.abort();
}

/// An operator reset leaves the session Idle while its `PeerUp` is still
/// held, so a plain inbound connection replaces it. The old staged context
/// must be ended.
#[tokio::test]
async fn a_plain_inbound_replacement_reaches_the_held_peer_up() {
    let (_cmd_tx, cmd_rx) = mpsc::channel(16);
    let (rib_tx, rib_rx) = mpsc::channel(1);
    let (_query_tx, query_rx) = mpsc::channel(4);
    let mut mgr = PeerManager::new(
        cmd_rx,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        BgpMetrics::new(),
        rib_tx.clone(),
        None,
    );
    let peer_addr = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let old_session = mgr.allocate_session_id();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let listener_addr = listener.local_addr().unwrap();
    let mut transport = mgr.build_transport_config(&make_config(peer_addr, 65002));
    transport.remote_addr = listener_addr;
    let handle = PeerHandle::spawn_with_identity(
        transport,
        BgpMetrics::new(),
        rib_tx.clone(),
        None,
        None,
        None,
        None,
        None,
        None,
        false,
        rustbgpd_transport::SessionIdentity::primary(old_session),
    );
    let commands = handle.commands_sender();
    insert_test_managed_peer_with_asn(&mut mgr, peer_addr, 65002, handle, false);
    let peer = mgr.peers[&key(peer_addr)]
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
    for want in [SessionState::Established, SessionState::Idle] {
        for _ in 0..5_000 {
            let state = mgr.peers[&key(peer_addr)]
                .handle()
                .query_state()
                .await
                .unwrap()
                .fsm_state;
            if state == want {
                break;
            }
            tokio::task::yield_now().await;
        }
        if want == SessionState::Established {
            assert_eq!(rib_tx.capacity(), 0, "the RIB queue is full");
            mgr.reset_peer(key(peer_addr), None).await.unwrap();
        }
    }
    let inbound = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let _client = TcpStream::connect(inbound.local_addr().unwrap())
        .await
        .unwrap();
    let (accepted, remote) = inbound.accept().await.unwrap();
    mgr.handle_inbound(accepted, remote, None, None).await;
    assert_ne!(mgr.peers[&key(peer_addr)].session_id(), old_session);

    let rib = tokio::spawn(
        rustbgpd_rib::RibManager::new(rib_rx, query_rx, None, None, BgpMetrics::new()).run(),
    );
    let mut confirmed = None;
    for _ in 0..10_000 {
        let verdict = confirm(&rib_tx, peer, old_session).await;
        if matches!(verdict, ImportRollbackTeardown::Confirmed { .. }) {
            confirmed = Some(verdict);
            break;
        }
        tokio::task::yield_now().await;
    }
    assert_eq!(
        confirmed,
        Some(ImportRollbackTeardown::Confirmed {
            peer,
            session_id: old_session,
        })
    );
    rib.abort();
}
