//! An administrative reset returns on admission. The next command can
//! reach the same session during its bounded outbound drain.
use super::*;
use rustbgpd_transport::{
    TcpAoAlgorithm, TcpAoConfig, TcpAoKeyring, TcpAoRotationGeneration,
    TcpAoRotationOperation as Op,
};
use rustbgpd_wire::{Ipv4Prefix, Prefix};

const ADDR: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

fn rings(op: Op) -> (TcpAoKeyring, TcpAoKeyring) {
    let key = |id| TcpAoConfig {
        key: format!("fixture-{id}").into(),
        send_id: id,
        recv_id: id,
        algorithm: TcpAoAlgorithm::HmacSha256,
        preferred: false,
        deprecated: false,
    };
    let mut old = TcpAoKeyring(vec![key(1), key(2)]);
    let mut new = old.clone();
    match op {
        Op::AddOnly => new.0.push(key(3)),
        Op::Selection => {
            new.0[0].deprecated = true;
            new.0[1].preferred = true;
        }
        Op::Delete => {
            old.0[0].deprecated = true;
            old.0[1].preferred = true;
            new = TcpAoKeyring(vec![old.0[1].clone()]);
        }
    }
    (old, new)
}

async fn pressured_session(
    mgr: &mut PeerManager,
    rib_tx: mpsc::Sender<RibUpdate>,
    rib: &mut mpsc::Receiver<RibUpdate>,
    ring: Option<TcpAoKeyring>,
) -> (TcpStream, mpsc::Sender<rustbgpd_rib::OutboundRouteUpdate>) {
    let listener = TcpListener::bind((ADDR, 0)).await.unwrap();
    let socket = tokio::net::TcpSocket::new_v4().unwrap();
    socket.set_recv_buffer_size(4096).unwrap();
    let mut remote = socket
        .connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (local, _) = listener.accept().await.unwrap();
    socket2::SockRef::from(&local)
        .set_send_buffer_size(4096)
        .unwrap();
    let mut config = mgr.build_transport_config(&make_config(ADDR, 65002));
    // Only disconnected preflight runs, after reset closes the stream.
    // No kernel key installation is needed for this dispatch test.
    config.tcp_ao = ring;
    let handle = PeerHandle::spawn_inbound_with_identity(
        config.clone(),
        BgpMetrics::new(),
        rib_tx,
        None,
        None,
        local,
        None,
        None,
        None,
        None,
        false,
        rustbgpd_transport::SessionIdentity::primary(1),
    );
    handle.start().await.unwrap();
    insert_test_managed_peer(mgr, ADDR, handle, false);
    let managed = mgr.peers.get_mut(&key(ADDR)).unwrap();
    managed.tcp_ao_protected = config.tcp_ao.is_some();
    mgr.peers.set_transport_config(&key(ADDR), config);
    establish_real_session(mgr, &mut remote).await;
    let mut snapshot = None;
    let out = loop {
        match rib.recv().await.unwrap() {
            RibUpdate::SetPeerExportEncoder { encoder, .. } => snapshot = Some(encoder.snapshot()),
            RibUpdate::PeerUp { outbound_tx, .. } => break outbound_tx,
            _ => {}
        }
    };
    let snapshot = snapshot.unwrap();
    // More than the writer byte budget plus the two socket buffers. Keep
    // the receiver open without reading and let the writer run out of credit.
    tokio::time::pause();
    for page in 0..160u32 {
        out.try_send(rustbgpd_rib::OutboundRouteUpdate {
            exact_export_snapshot: Some(snapshot.clone()),
            withdraw: (0..1024)
                .map(|offset| {
                    (
                        Prefix::V4(Ipv4Prefix::new(
                            Ipv4Addr::from(0x0a00_0000 + page * 1024 + offset),
                            32,
                        )),
                        0,
                    )
                })
                .collect(),
            ..Default::default()
        })
        .unwrap();
    }
    for _ in 0..2000 {
        tokio::task::yield_now().await;
    }
    let remaining = out.max_capacity() - out.capacity();
    assert!(
        (1..160).contains(&remaining),
        "expected a partial drain, {remaining} pages left"
    );
    (remote, out)
}

async fn during_drain<T: Send + 'static>(
    ring: Option<TcpAoKeyring>,
    command: impl FnOnce(oneshot::Sender<T>) -> PeerManagerCommand,
) -> T {
    let (tx, rx) = mpsc::channel(4);
    let (ready, readiness) = mpsc::channel(1);
    let (rib_tx, mut rib) = mpsc::channel(64);
    let mut mgr = PeerManager::new(
        rx,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        BgpMetrics::new(),
        rib_tx.clone(),
        None,
    )
    .with_readiness_queries(readiness);
    let entered = Arc::new(Notify::new());
    let started = entered.clone();
    mgr.test_command_hook = Some(Arc::new(move |_, cmd| {
        if !matches!(cmd, PeerManagerCommand::ResetPeer { .. }) {
            started.notify_one();
        }
    }));
    let (_remote, _out) = pressured_session(&mut mgr, rib_tx, &mut rib, ring).await;
    let manager = tokio::spawn(mgr.run());
    let reset = |reply| PeerManagerCommand::ResetPeer {
        peer: key(ADDR),
        reason: None,
        reply,
    };
    let (reply, reset_done) = oneshot::channel();
    tx.send(reset(reply)).await.unwrap();
    reset_done.await.unwrap().unwrap();
    let (reply, mut result) = oneshot::channel();
    tx.send(command(reply)).await.unwrap();
    entered.notified().await;
    let (reply, mut next) = oneshot::channel();
    tx.send(reset(reply)).await.unwrap();
    let (reply, ping) = oneshot::channel();
    ready
        .send(PeerManagerReadinessQuery::Ping { reply })
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_millis(200), ping)
        .await
        .expect("readiness waited for the 250 ms drain")
        .unwrap();
    assert!(matches!(
        result.try_recv(),
        Err(oneshot::error::TryRecvError::Empty)
    ));
    assert!(matches!(
        next.try_recv(),
        Err(oneshot::error::TryRecvError::Empty)
    ));
    let answer = result.await.unwrap();
    next.await.unwrap().unwrap();
    manager.abort();
    let _ = manager.await;
    answer
}

#[tokio::test]
async fn serves_readiness_during_explain() {
    let response = during_drain(None, |reply| PeerManagerCommand::ExplainImportPolicy {
        peer: key(ADDR),
        afi: Afi::Ipv4,
        safi: Safi::Unicast,
        prefix: Prefix::V4(Ipv4Prefix::new(Ipv4Addr::LOCALHOST, 32)),
        path_id: None,
        reply,
    })
    .await;
    assert!(matches!(response, Some(SessionQueryOutcome::Reply(_))));
}

#[tokio::test]
async fn serves_readiness_during_rejected_list() {
    let response = during_drain(None, |reply| PeerManagerCommand::ListRejectedRoutes {
        peer: key(ADDR),
        after: None,
        page_size: None,
        reply,
    })
    .await;
    assert!(matches!(response, Some(SessionQueryOutcome::Reply(_))));
}

#[tokio::test]
async fn serves_readiness_during_limits_edit() {
    let mut config = make_config(ADDR, 65002);
    config.max_prefixes = Some(500);
    let result = during_drain(None, |reply| PeerManagerCommand::HotUpdatePeer {
        config,
        reply,
    })
    .await;
    assert!(
        matches!(result, OwnedHotUpdatePeerOutcome::Success { .. }),
        "{result:?}"
    );
}

async fn preflight(operation: Op) {
    let (old, new) = rings(operation);
    during_drain(Some(old.clone()), |reply| {
        PeerManagerCommand::PreflightTcpAoRotation {
            operation,
            generation: TcpAoRotationGeneration::STARTUP.next().unwrap(),
            listener_keys: vec![],
            current_listener_keys: vec![],
            static_keyrings: vec![(key(ADDR), new)],
            current_static_keyrings: vec![(key(ADDR), old)],
            reply,
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn serves_readiness_during_add() {
    preflight(Op::AddOnly).await;
}
#[tokio::test]
async fn serves_readiness_during_selection() {
    preflight(Op::Selection).await;
}
#[tokio::test]
async fn serves_readiness_during_deletion() {
    preflight(Op::Delete).await;
}
