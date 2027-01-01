//! Controlled regression tests for RFC 8326 graceful-shutdown toggles across
//! reply timeouts: withdrawal on timeout, operator retry, in-time and
//! never-queued baselines, and the claimed-before-deadline boundary.

use super::*;
use crate::peer_manager::tests::collision::{mock_open, read_bgp_message, send_bgp_message};
use rustbgpd_rib::PeerId;
use rustbgpd_rib::update::ExactExportEncoder;
use rustbgpd_wire::{
    AsPath, COMMUNITY_GRACEFUL_SHUTDOWN, Ipv4Prefix, Origin, PathAttribute, Prefix,
};
use tokio::sync::watch;

const LOCAL_ASN: u32 = 65001;
const PEER_ASN: u32 = 65002;
const LOCAL_ID: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);
const PEER_ADDR: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

#[derive(Clone, Copy)]
enum Mode {
    InTime,
    LateAfterTimeout,
    NeverQueued,
}

struct RibTap {
    tx: mpsc::Sender<RibUpdate>,
    encoder: watch::Receiver<Option<Arc<dyn ExactExportEncoder>>>,
    refreshes: watch::Receiver<usize>,
    task: tokio::task::JoinHandle<()>,
}

fn spawn_rib_tap(real_tx: mpsc::Sender<RibUpdate>) -> RibTap {
    let (tx, mut tap_rx) = mpsc::channel::<RibUpdate>(64);
    let (enc_tx, encoder) = watch::channel(None);
    let (ref_tx, refreshes) = watch::channel(0usize);
    let task = tokio::spawn(async move {
        let mut staged = None;
        while let Some(mut update) = tap_rx.recv().await {
            if let RibUpdate::SetPeerExportEncoder { ref encoder, .. } = update {
                staged = Some(Arc::clone(encoder));
            }
            let is_up = matches!(update, RibUpdate::PeerUp { .. });
            if let RibUpdate::RefreshPeerOutbound { peer, reply, done } = update {
                let (rtx, rx) = oneshot::channel();
                let ref_tx = ref_tx.clone();
                tokio::spawn(async move {
                    if let Ok(res) = rx.await {
                        let _ = reply.send(res);
                    }
                    ref_tx.send_modify(|n| *n += 1);
                });
                update = RibUpdate::RefreshPeerOutbound {
                    peer,
                    reply: rtx,
                    done,
                };
            }
            if real_tx.send(update).await.is_err() {
                break;
            }
            if is_up {
                let _ = enc_tx.send(staged.clone());
            }
        }
    });
    RibTap {
        tx,
        encoder,
        refreshes,
        task,
    }
}

fn wrap_gate(
    real: &PeerHandle,
) -> (
    PeerHandle,
    mpsc::Sender<PeerCommand>,
    watch::Sender<bool>,
    watch::Receiver<bool>,
) {
    let real_tx = real.commands_sender();
    let (tx, mut rx) = mpsc::channel::<PeerCommand>(1);
    let (paused_tx, mut paused_rx) = watch::channel(false);
    let (held_tx, held_rx) = watch::channel(false);
    let task = tokio::spawn(async move {
        while let Some(cmd) = rx.recv().await {
            if *paused_rx.borrow() {
                if matches!(cmd, PeerCommand::UpdateGracefulShutdown { .. }) {
                    let _ = held_tx.send(true);
                }
                if paused_rx.wait_for(|&p| !p).await.is_err() {
                    break;
                }
            }
            if real_tx.send(cmd).await.is_err() {
                break;
            }
        }
        Ok(())
    });
    let mut handle = PeerHandle::from_parts(tx.clone(), task);
    handle.share_desired_graceful_shutdown(real);
    (handle, tx, paused_tx, held_rx)
}

async fn inject_ipv4(rib_tx: &mpsc::Sender<RibUpdate>, prefix: Ipv4Prefix) {
    let route = rustbgpd_rib::Route {
        prefix: Prefix::V4(prefix),
        next_hop: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
        link_local_next_hop: None,
        next_hop_scope: None,
        peer: PeerId::from_addr(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
        attributes: rustbgpd_rib::AttrSet::new(vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath { segments: vec![] }),
        ]),
        received_at: rustbgpd_rib::route::ReceivedAt::now(),
        origin_type: rustbgpd_rib::RouteOrigin::Local,
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        is_stale: false,
        status: rustbgpd_rib::route::PathStatus::default(),
        path_id: 0,
        validation_state: rustbgpd_wire::RpkiValidation::NotFound,
        aspa_state: rustbgpd_wire::AspaValidation::Unknown,
        received_as_path: None,
        aspa_context: rustbgpd_rib::route::AspaContextId::DEFAULT,
    };
    let (reply, rx) = oneshot::channel();
    rib_tx
        .send(RibUpdate::InjectRoute { route, reply })
        .await
        .unwrap();
    rx.await.unwrap().unwrap();
}

async fn read_updates_until(
    stream: &mut TcpStream,
    buf: &mut BytesMut,
    stop: Ipv4Prefix,
) -> Vec<(Ipv4Prefix, bool)> {
    let mut seen = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let Message::Update(update) = read_bgp_message(stream, buf).await else {
                continue;
            };
            let parsed = update.parse(true, false, &[]).expect("valid UPDATE");
            if parsed.announced.is_empty() {
                continue;
            }
            let gshut = parsed.attributes.iter().any(|a| {
                a.communities()
                    .is_some_and(|c| c.contains(&COMMUNITY_GRACEFUL_SHUTDOWN))
            });
            seen.extend(parsed.announced.iter().map(|n| (n.prefix, gshut)));
            if parsed.announced.iter().any(|n| n.prefix == stop) {
                return;
            }
        }
    })
    .await
    .expect("expected UPDATE on wire");
    seen
}

fn test_mgr(rib_tx: mpsc::Sender<RibUpdate>) -> PeerManager {
    PeerManager::new(
        mpsc::channel(4).1,
        LOCAL_ASN,
        LOCAL_ID,
        None,
        None,
        BgpMetrics::new(),
        rib_tx,
        None,
    )
}

async fn establish_inbound(
    tap_tx: mpsc::Sender<RibUpdate>,
    initial: bool,
) -> (PeerHandle, TcpStream, BytesMut) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (client, accept) = tokio::join!(
        TcpStream::connect(listener.local_addr().unwrap()),
        listener.accept()
    );
    let (mut peer_stream, (server_stream, _)) = (client.unwrap(), accept.unwrap());
    let mut cfg = rustbgpd_fsm::PeerConfig::new(LOCAL_ASN, PEER_ASN, LOCAL_ID);
    cfg.hold_time = 0;
    let handle = PeerHandle::spawn_inbound(
        TransportConfig::new(cfg, sock(PEER_ADDR)),
        BgpMetrics::new(),
        tap_tx,
        None,
        None,
        server_stream,
        None,
        None,
        None,
        initial,
    );
    handle.start().await.unwrap();
    let mut buf = BytesMut::new();
    let mut open = mock_open(Ipv4Addr::new(10, 0, 0, 2));
    open.hold_time = 0;
    send_bgp_message(&mut peer_stream, &Message::Open(open)).await;
    let _ = (
        read_bgp_message(&mut peer_stream, &mut buf).await,
        read_bgp_message(&mut peer_stream, &mut buf).await,
    );
    send_bgp_message(&mut peer_stream, &Message::Keepalive).await;
    (handle, peer_stream, buf)
}

async fn gate_barrier(gate_tx: &mpsc::Sender<PeerCommand>) {
    let (reply, rx) = oneshot::channel();
    gate_tx
        .send(PeerCommand::QueryState { reply })
        .await
        .unwrap();
    assert_eq!(rx.await.unwrap().fsm_state, SessionState::Established);
}

async fn run_never_queued(
    mgr: &mut PeerManager,
    gate_tx: &mpsc::Sender<PeerCommand>,
    paused: &watch::Sender<bool>,
    target: bool,
) {
    let _ = paused.send(true);
    let mut fillers = Vec::new();
    for _ in 0..2 {
        let (reply, rx) = oneshot::channel();
        gate_tx
            .send(PeerCommand::QueryState { reply })
            .await
            .unwrap();
        fillers.push(rx);
        tokio::task::yield_now().await;
    }
    assert_eq!(gate_tx.capacity(), 0);
    tokio::time::pause();
    let res = mgr
        .set_graceful_shutdown(Some(key(PEER_ADDR)), target)
        .await;
    tokio::time::resume();
    assert!(res.unwrap_err().to_string().contains("timed out"));
    let _ = paused.send(false);
    for rx in fillers {
        assert_eq!(rx.await.unwrap().fsm_state, SessionState::Established);
    }
}

async fn run_case(initial: bool, target: bool, mode: Mode) {
    let (p1, p2) = (
        Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24),
        Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24),
    );
    let (real_rib_tx, real_rib_rx) = mpsc::channel(64);
    let rib_task = tokio::spawn(
        rustbgpd_rib::RibManager::new(
            real_rib_rx,
            mpsc::channel(4).1,
            None,
            None,
            BgpMetrics::new(),
        )
        .run(),
    );
    let mut tap = spawn_rib_tap(real_rib_tx.clone());
    let (real_handle, mut peer_stream, mut buf) = establish_inbound(tap.tx.clone(), initial).await;
    tap.encoder.wait_for(Option::is_some).await.unwrap();

    let (gated, gate_tx, paused, mut held) = wrap_gate(&real_handle);
    let mut mgr = test_mgr(tap.tx.clone());
    insert_test_managed_peer(&mut mgr, PEER_ADDR, gated, false);
    mgr.peers
        .get_mut(&key(PEER_ADDR))
        .unwrap()
        .advertise_graceful_shutdown = initial;

    inject_ipv4(&real_rib_tx, p1).await;
    assert_eq!(
        read_updates_until(&mut peer_stream, &mut buf, p1).await,
        vec![(p1, initial)]
    );
    let profile_gen = |rx: &watch::Receiver<Option<Arc<dyn ExactExportEncoder>>>| {
        rx.borrow().as_ref().unwrap().snapshot().generation()
    };
    let gen_before = profile_gen(&tap.encoder);

    let (expected_gen, expected_refreshes, expected_post) = match mode {
        Mode::InTime => {
            mgr.set_graceful_shutdown(Some(key(PEER_ADDR)), target)
                .await
                .unwrap();
            tap.refreshes.wait_for(|&n| n >= 1).await.unwrap();
            (gen_before + 1, 1, vec![(p1, target), (p2, target)])
        }
        Mode::LateAfterTimeout => {
            let _ = paused.send(true);
            tokio::time::pause();
            let toggle = tokio::spawn(async move {
                let res = mgr
                    .set_graceful_shutdown(Some(key(PEER_ADDR)), target)
                    .await;
                (mgr, res)
            });
            held.wait_for(|&h| h).await.unwrap();
            tokio::time::advance(PEER_POLICY_UPDATE_TIMEOUT + Duration::from_millis(1)).await;
            let (returned_mgr, res) = toggle.await.unwrap();
            mgr = returned_mgr;
            tokio::time::resume();
            assert!(res.unwrap_err().to_string().contains("timed out"));
            let _ = paused.send(false);
            gate_barrier(&gate_tx).await;
            (gen_before, 0, vec![(p2, initial)])
        }
        Mode::NeverQueued => {
            run_never_queued(&mut mgr, &gate_tx, &paused, target).await;
            (gen_before, 0, vec![(p2, initial)])
        }
    };

    assert_eq!(
        (profile_gen(&tap.encoder), *tap.refreshes.borrow()),
        (expected_gen, expected_refreshes)
    );
    inject_ipv4(&real_rib_tx, p2).await;
    assert_eq!(
        read_updates_until(&mut peer_stream, &mut buf, p2).await,
        expected_post
    );

    if matches!(mode, Mode::LateAfterTimeout) {
        mgr.set_graceful_shutdown(Some(key(PEER_ADDR)), target)
            .await
            .unwrap();
        tap.refreshes.wait_for(|&n| n >= 1).await.unwrap();
        assert_eq!(
            (profile_gen(&tap.encoder), *tap.refreshes.borrow()),
            (gen_before + 1, 1)
        );
        assert!(
            read_updates_until(&mut peer_stream, &mut buf, p1)
                .await
                .contains(&(p1, target))
        );
    }
    tap.task.abort();
    rib_task.abort();
}

#[tokio::test]
async fn graceful_shutdown_timeout_withdraws_and_retry_refreshes() {
    for (initial, target) in [(false, true), (true, false)] {
        for mode in [Mode::InTime, Mode::LateAfterTimeout, Mode::NeverQueued] {
            run_case(initial, target, mode).await;
        }
    }
}

/// Manager-level boundary: session claims the ticket before the deadline
/// passes, then replies synchronously after it -> `Ok(())` and one refresh.
#[tokio::test(start_paused = true)]
async fn graceful_shutdown_claimed_at_deadline_queues_refresh() {
    let (cmd_tx, mut cmd_rx) = mpsc::channel(4);
    let (rib_tx, mut rib_rx) = mpsc::channel(4);
    let mut mgr = test_mgr(rib_tx);
    insert_test_managed_peer(
        &mut mgr,
        PEER_ADDR,
        PeerHandle::from_parts(cmd_tx, tokio::spawn(async { Ok(()) })),
        false,
    );
    let toggle = tokio::spawn(async move {
        let res = mgr.set_graceful_shutdown(Some(key(PEER_ADDR)), true).await;
        (mgr, res)
    });
    let Some(PeerCommand::UpdateGracefulShutdown { ticket, reply, .. }) = cmd_rx.recv().await
    else {
        panic!("expected UpdateGracefulShutdown");
    };
    assert!(ticket.claim());
    tokio::time::advance(PEER_POLICY_UPDATE_TIMEOUT + Duration::from_millis(1)).await;
    for _ in 0..4 {
        tokio::task::yield_now().await;
    }
    reply.send(Ok(())).unwrap();
    toggle.await.unwrap().1.expect("claimed command settles");
    let Some(RibUpdate::RefreshPeerOutbound { peer, reply, .. }) = rib_rx.recv().await else {
        panic!("expected RefreshPeerOutbound");
    };
    assert_eq!(peer, PeerId::from_addr(PEER_ADDR));
    let _ = reply.send(Ok(()));
    assert!(rib_rx.try_recv().is_err());
}

#[derive(Clone, Copy, Debug)]
enum ReconnectKind {
    TcpFlap,
    DisableEnable,
}

async fn peer_handshake(stream: &mut TcpStream, buf: &mut BytesMut) {
    let mut open = mock_open(Ipv4Addr::new(10, 0, 0, 2));
    open.hold_time = 0;
    send_bgp_message(stream, &Message::Open(open)).await;
    let _ = (
        read_bgp_message(stream, buf).await,
        read_bgp_message(stream, buf).await,
    );
    send_bgp_message(stream, &Message::Keepalive).await;
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn sequential_replacement_drains_the_first_announcement_before_replay() {
    use rustbgpd_api::peer_types::PeerReconcileAuthority;
    use std::num::NonZeroU8;
    let (tx, rx) = mpsc::channel(64);
    let rib = tokio::spawn(
        rustbgpd_rib::RibManager::new(rx, mpsc::channel(4).1, None, None, BgpMetrics::new()).run(),
    );
    let mut mgr = test_mgr(tx.clone());
    let mut changed = vec![
        make_config(PEER_ADDR, PEER_ASN),
        make_config("127.0.0.2".parse().unwrap(), PEER_ASN),
    ];
    for cfg in &mut changed {
        cfg.ttl_security_hops = Some(NonZeroU8::MIN);
        mgr.add_peer(cfg.clone()).await.unwrap();
        cfg.ttl_security_hops = NonZeroU8::new(2);
    }
    mgr.set_graceful_shutdown(Some(key(PEER_ADDR)), true)
        .await
        .unwrap();
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24);
    inject_ipv4(&tx, prefix).await;
    let listener = TcpListener::bind((PEER_ADDR, 0)).await.unwrap();
    listener.set_ttl(255).unwrap();
    let (resume, paused) = oneshot::channel();
    mgr.replacement_probe = Some((listener.local_addr().unwrap(), paused));
    let observe = async {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut buf = BytesMut::new();
        peer_handshake(&mut stream, &mut buf).await;
        let seen = read_updates_until(&mut stream, &mut buf, prefix).await;
        assert_eq!(seen, vec![(prefix, true)]);
        resume.send(()).unwrap();
        stream
    };
    let (outcome, _stream) = tokio::time::timeout(Duration::from_secs(10), async {
        tokio::join!(mgr.reconcile_peers(vec![], vec![], changed), observe)
    })
    .await
    .expect("replacement connects and advertises before replay");
    assert_eq!(outcome.failures.len(), 0, "{:?}", outcome.failures);
    assert_eq!(outcome.authority, PeerReconcileAuthority::Known);
    assert_eq!(outcome.effects.len(), 2);
    rib.abort();
}

async fn run_reconnect_case(
    initial: bool,
    target: bool,
    reconnect: ReconnectKind,
    timeout_mode: Mode,
) {
    let p1 = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24);
    let (real_rib_tx, real_rib_rx) = mpsc::channel(64);
    let rib_task = tokio::spawn(
        rustbgpd_rib::RibManager::new(
            real_rib_rx,
            mpsc::channel(4).1,
            None,
            None,
            BgpMetrics::new(),
        )
        .run(),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut cfg = rustbgpd_fsm::PeerConfig::new(LOCAL_ASN, PEER_ASN, LOCAL_ID);
    cfg.hold_time = 0;
    cfg.connect_retry_secs = 1;
    let handle = PeerHandle::spawn(
        TransportConfig::new(cfg, listener.local_addr().unwrap()),
        BgpMetrics::new(),
        real_rib_tx.clone(),
        None,
        None,
        None,
        None,
        None,
        initial,
    );
    handle.start().await.unwrap();
    let (gated, gate_tx, paused, mut held) = wrap_gate(&handle);
    let mut mgr = test_mgr(real_rib_tx.clone());
    insert_test_managed_peer(&mut mgr, PEER_ADDR, gated, true);
    mgr.peers
        .get_mut(&key(PEER_ADDR))
        .unwrap()
        .advertise_graceful_shutdown = initial;

    let (mut stream, _) = listener.accept().await.unwrap();
    let mut buf = BytesMut::new();
    peer_handshake(&mut stream, &mut buf).await;
    inject_ipv4(&real_rib_tx, p1).await;
    assert_eq!(
        read_updates_until(&mut stream, &mut buf, p1).await,
        vec![(p1, initial)]
    );

    match timeout_mode {
        Mode::LateAfterTimeout => {
            let _ = paused.send(true);
            tokio::time::pause();
            let toggle = tokio::spawn(async move {
                let res = mgr
                    .set_graceful_shutdown(Some(key(PEER_ADDR)), target)
                    .await;
                (mgr, res)
            });
            held.wait_for(|&h| h).await.unwrap();
            tokio::time::advance(PEER_POLICY_UPDATE_TIMEOUT + Duration::from_millis(1)).await;
            let (returned_mgr, res) = toggle.await.unwrap();
            mgr = returned_mgr;
            tokio::time::resume();
            assert!(res.unwrap_err().to_string().contains("timed out"));
            let _ = paused.send(false);
        }
        Mode::NeverQueued => {
            run_never_queued(&mut mgr, &gate_tx, &paused, target).await;
        }
        Mode::InTime => unreachable!("reconnect table tests timed-out toggles"),
    }
    gate_barrier(&gate_tx).await;
    assert_eq!(
        mgr.peers[&key(PEER_ADDR)].advertise_graceful_shutdown,
        target
    );

    if matches!(reconnect, ReconnectKind::DisableEnable) {
        mgr.disable_peer(key(PEER_ADDR), None).await.unwrap();
        mgr.enable_peer(key(PEER_ADDR)).await.unwrap();
    }
    drop(stream);
    let (mut stream, _) = tokio::time::timeout(Duration::from_secs(10), listener.accept())
        .await
        .expect("session dials again")
        .unwrap();
    let mut buf = BytesMut::new();
    peer_handshake(&mut stream, &mut buf).await;
    let seen = read_updates_until(&mut stream, &mut buf, p1).await;
    assert_eq!(
        seen,
        vec![(p1, target)],
        "first UPDATE after {reconnect:?} must carry desired gshut={target} without a second toggle (initial={initial})"
    );
    rib_task.abort();
}

/// A toggle whose live command timed out (queued-and-withdrawn or never queued)
/// must take effect on the first UPDATE when the same session task reconnects,
/// whether after a TCP drop with redial or after disable/enable, for both
/// enabling and clearing graceful shutdown.
#[tokio::test]
async fn graceful_shutdown_timed_out_toggle_applies_on_reconnect() {
    for (initial, target) in [(false, true), (true, false)] {
        for reconnect in [ReconnectKind::TcpFlap, ReconnectKind::DisableEnable] {
            for timeout_mode in [Mode::LateAfterTimeout, Mode::NeverQueued] {
                run_reconnect_case(initial, target, reconnect, timeout_mode).await;
            }
        }
    }
}
