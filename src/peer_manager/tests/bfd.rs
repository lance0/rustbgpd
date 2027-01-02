use super::*;
use crate::peer_manager::bfd::BfdIntent;
use rustbgpd_transport::handle::ImportLimits;

// ---------------------------------------------------------------------------
// ADR-0067 step 4 — RFC 5882 BFD/BGP coupling (non-strict). Adversarial around
// stale state changes and lifecycle drops: a deliberate disable/delete drains
// the BFD session (AdminDown) and must NOT look like a failure.
// ---------------------------------------------------------------------------

#[derive(Default)]
struct BfdCouplingCounters {
    stop: AtomicU32,
    bfd_down: AtomicU32,
    start: AtomicU32,
    check_links: AtomicU32,
}

/// Fake peer handle that counts Stop/Start without exiting (unlike
/// `fake_peer_handle`, which breaks on Stop) so a down→up cycle is observable.
fn fake_bfd_peer_handle(counters: Arc<BfdCouplingCounters>) -> PeerHandle {
    use rustbgpd_transport::PeerCommand;
    let (tx, mut rx) = mpsc::channel::<PeerCommand>(8);
    let task = tokio::spawn(async move {
        while let Some(cmd) = rx.recv().await {
            match cmd {
                PeerCommand::Stop { .. } => {
                    counters.stop.fetch_add(1, Ordering::SeqCst);
                }
                PeerCommand::BfdDown => {
                    counters.stop.fetch_add(1, Ordering::SeqCst);
                    counters.bfd_down.fetch_add(1, Ordering::SeqCst);
                }
                PeerCommand::Start => {
                    counters.start.fetch_add(1, Ordering::SeqCst);
                }
                PeerCommand::CheckLinks => {
                    counters.check_links.fetch_add(1, Ordering::SeqCst);
                }
                _ => {}
            }
        }
        Ok(())
    });
    PeerHandle::from_parts(tx, task)
}

pub(super) fn bfd_params(peer: IpAddr, strict: bool) -> crate::bfd_runtime::BfdSessionParams {
    crate::bfd_runtime::BfdSessionParams {
        revision: 0,
        peer,
        peer_label: peer.to_string(),
        peer_interface: String::new(),
        scope_id: None,
        destination: crate::bfd_runtime::bfd_destination(peer, None, false)
            .expect("global test peer destination"),
        desired_min_tx_us: 300_000,
        required_min_rx_us: 300_000,
        detect_mult: 3,
        strict,
        enabled: true,
        multihop: false,
        source: None,
    }
}

/// Build a coupled `PeerManager` with one managed peer, returning the
/// desired-set receiver so tests can inspect what `PeerManager` publishes.
fn coupled_mgr(
    peer: IpAddr,
    strict: bool,
    handle: PeerHandle,
) -> (
    PeerManager,
    watch::Receiver<crate::bfd_runtime::BfdRuntimeConfig>,
) {
    let mut mgr = test_peer_manager();
    insert_test_managed_peer(&mut mgr, peer, handle, false);
    let configured = std::collections::HashMap::from([(peer, bfd_params(peer, strict))]);
    let (desired_tx, desired_rx) = watch::channel(crate::bfd_runtime::BfdRuntimeConfig::default());
    let (_state_tx, state_rx) = crate::bfd_runtime::state_change_channel();
    let mgr = mgr.with_bfd_coupling(desired_tx, state_rx, configured);
    (mgr, desired_rx)
}

fn handshake_timeout(peer: IpAddr) -> crate::bfd_runtime::BfdStateChange {
    crate::bfd_runtime::BfdStateChange {
        previous: Some(rustbgpd_bfd::SessionState::Init),
        ..down(peer)
    }
}

/// The actor draining our own session to `AdminDown` on a local disable/delete
/// (`remote_admin_down = false`) — distinct from a remote `AdminDown`.
fn local_admin_down(peer: IpAddr) -> crate::bfd_runtime::BfdStateChange {
    crate::bfd_runtime::BfdStateChange {
        scope_permit: None,
        revision: 0,
        peer,
        state: rustbgpd_bfd::SessionState::AdminDown,
        diagnostic: rustbgpd_bfd::Diagnostic::AdministrativelyDown,
        remote_admin_down: false,
        previous: Some(rustbgpd_bfd::SessionState::Up),
    }
}

/// A reconcile "ack" (resync) re-reporting a session that is currently Up.
fn up_ack(peer: IpAddr) -> crate::bfd_runtime::BfdStateChange {
    crate::bfd_runtime::BfdStateChange {
        previous: None,
        ..up(peer)
    }
}

/// A reconcile "ack" (resync) re-reporting a session that is currently Down
/// (e.g. a freshly (re)started session) — must never tear BGP down.
pub(super) fn down_ack(peer: IpAddr) -> crate::bfd_runtime::BfdStateChange {
    crate::bfd_runtime::BfdStateChange {
        scope_permit: None,
        revision: 0,
        peer,
        state: rustbgpd_bfd::SessionState::Down,
        diagnostic: rustbgpd_bfd::Diagnostic::ControlDetectionTimeExpired,
        remote_admin_down: false,
        previous: None,
    }
}

#[tokio::test]
async fn bfd_down_then_up_tears_down_and_restores_enabled_peer() {
    let peer: IpAddr = "10.0.0.2".parse().unwrap();
    let counters = Arc::new(BfdCouplingCounters::default());
    let (mut mgr, _rx) = coupled_mgr(peer, false, fake_bfd_peer_handle(counters.clone()));

    mgr.handle_bfd_state_change(down(peer)).await;
    wait_counter(&counters.stop, 1).await; // BFD down must stop BGP
    assert_eq!(counters.bfd_down.load(Ordering::SeqCst), 1);
    // A duplicate Down while already held must not re-stop.
    mgr.handle_bfd_state_change(down(peer)).await;
    assert_eq!(counters.stop.load(Ordering::SeqCst), 1);

    mgr.handle_bfd_state_change(up(peer)).await;
    wait_counter(&counters.start, 1).await; // BFD up must restart BGP
}

#[tokio::test]
async fn bfd_up_without_prior_down_is_noop() {
    let peer: IpAddr = "10.0.0.2".parse().unwrap();
    let counters = Arc::new(BfdCouplingCounters::default());
    let (mut mgr, _rx) = coupled_mgr(peer, false, fake_bfd_peer_handle(counters.clone()));

    // Not held down → an Up must not spuriously (re)start the session.
    mgr.handle_bfd_state_change(up(peer)).await;
    assert_eq!(counters.start.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn bfd_down_ignored_for_disabled_peer() {
    let peer: IpAddr = "10.0.0.2".parse().unwrap();
    let counters = Arc::new(BfdCouplingCounters::default());
    let (mut mgr, _rx) = coupled_mgr(peer, false, fake_bfd_peer_handle(counters.clone()));
    // Operator disabled the peer; the actor's resulting AdminDown/Down must not
    // be treated as a failure.
    mgr.peers.get_mut(&key(peer)).unwrap().enabled = false;

    mgr.handle_bfd_state_change(down(peer)).await;
    assert_eq!(
        counters.stop.load(Ordering::SeqCst),
        0,
        "disabled peer Down ignored"
    );
}

/// A BFD session belongs to the neighbor of the global table. What happens to
/// a neighbor in a VRF at the same address leaves it alone.
#[tokio::test]
async fn a_neighbor_in_a_vrf_leaves_the_bfd_session_of_its_address_alone() {
    let peer = IpAddr::V4(Ipv4Addr::new(127, 24, 3, 2));
    let configured = HashMap::from([(peer, bfd_params(peer, true))]);
    let (desired_tx, desired) = watch::channel(crate::bfd_runtime::BfdRuntimeConfig::default());
    let (_state_tx, state_rx) = crate::bfd_runtime::state_change_channel();
    let mut mgr = test_peer_manager().with_bfd_coupling(desired_tx, state_rx, configured);
    mgr.add_peer(make_config(peer, 65002)).await.unwrap();
    let blue = PeerKey::new(peer, None, Some("blue".into()));
    let untouched =
        |mgr: &PeerManager| desired.borrow().sessions[0].enabled && mgr.bfd_withholding(&peer);

    let in_blue = PeerManagerNeighborConfig {
        vrf: blue.vrf.clone(),
        ..make_config(peer, 65002)
    };
    mgr.add_peer(in_blue.clone()).await.unwrap();
    assert!(untouched(&mgr));
    assert!(!mgr.bfd_withholding(&blue), "its session waits for no BFD");
    mgr.disable_peer(blue.clone(), None).await.unwrap();
    assert!(untouched(&mgr));
    mgr.delete_peer(blue.clone(), false).await.unwrap();
    assert!(untouched(&mgr));

    // The undo of a transaction that cannot start the neighbor again.
    mgr.add_peer(in_blue.clone()).await.unwrap();
    mgr.fail_next_peer_start = true;
    let _ = mgr
        .apply_peer_reshape_snapshot_classified(vec![in_blue], None, false, true)
        .await;
    assert!(!mgr.peers.contains_key(&blue), "the undo failed");
    assert!(untouched(&mgr));
}

#[tokio::test]
async fn bfd_change_ignored_for_absent_peer() {
    let peer: IpAddr = "10.0.0.2".parse().unwrap();
    let counters = Arc::new(BfdCouplingCounters::default());
    let (mut mgr, _rx) = coupled_mgr(peer, false, fake_bfd_peer_handle(counters.clone()));
    // Peer deleted; a stale state change from the draining session is ignored.
    mgr.peers.remove(&key(peer));

    mgr.handle_bfd_state_change(down(peer)).await;
    assert_eq!(counters.stop.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn nonstrict_remote_admin_down_does_not_tear_down_bgp() {
    // RFC 5882 §4.2: a remote-signaled BFD AdminDown is administrative, not a
    // liveness failure. A non-strict peer keeps its BGP session (BGP carries its
    // own hold-timer liveness).
    let peer: IpAddr = "10.0.0.2".parse().unwrap();
    let counters = Arc::new(BfdCouplingCounters::default());
    let (mut mgr, _rx) = coupled_mgr(peer, false, fake_bfd_peer_handle(counters.clone()));

    mgr.handle_bfd_state_change(remote_admin_down(peer)).await;
    assert_eq!(
        counters.stop.load(Ordering::SeqCst),
        0,
        "remote AdminDown must not tear down a non-strict BGP session"
    );

    // A genuine detection-timeout Down still tears it down (the coupling still
    // reacts to real liveness failures).
    mgr.handle_bfd_state_change(down(peer)).await;
    wait_counter(&counters.stop, 1).await;
}

#[tokio::test]
async fn strict_remote_admin_down_releases_withheld_bgp() {
    // RFC 5882 §4.1: when the remote BFD is AdminDown the adjacency MUST be
    // allowed — even in strict mode. A strict peer withheld pending BFD Up is
    // released (BGP started), never torn down, on a remote AdminDown.
    let peer: IpAddr = "10.0.0.2".parse().unwrap();
    let counters = Arc::new(BfdCouplingCounters::default());
    let (mut mgr, _rx) = coupled_mgr(peer, true, fake_bfd_peer_handle(counters.clone()));
    mgr.mark_bfd_withheld(peer);

    mgr.handle_bfd_state_change(remote_admin_down(peer)).await;
    wait_counter(&counters.start, 1).await; // released → BGP started
    assert_eq!(
        counters.stop.load(Ordering::SeqCst),
        0,
        "strict remote AdminDown must not stop BGP"
    );
    // The hold was released (RFC 5882 §4.1 — AdminDown permits BGP).
    assert!(
        !mgr.bfd_withholding(&peer),
        "remote AdminDown released the withhold"
    );
}

#[tokio::test]
async fn strict_disable_drain_reenable_does_not_leak_bgp_before_fresh_up() {
    // #2 lifecycle: a strict peer that was Up, then disabled (the actor drains
    // its session to a *local* AdminDown), then re-enabled, must NOT establish
    // BGP until a fresh BFD Up. The local drain must not be mistaken for a remote
    // AdminDown (which would permit BGP per RFC 5882 §4.1). This proves the
    // in-order lifecycle does not leak establishment before the fresh state.
    let peer: IpAddr = "10.0.0.2".parse().unwrap();
    let counters = Arc::new(BfdCouplingCounters::default());
    let (mut mgr, desired) = coupled_mgr(peer, true, fake_bfd_peer_handle(counters.clone()));

    // Strict peer reaches Up and establishes.
    mgr.mark_bfd_withheld(peer);
    mgr.handle_bfd_state_change(up(peer)).await;
    wait_counter(&counters.start, 1).await;

    // Operator disables; the actor drains the session to a local AdminDown.
    mgr.peers.get_mut(&key(peer)).unwrap().enabled = false;
    mgr.set_bfd_peer_disabled(peer, true);
    mgr.handle_bfd_state_change(local_admin_down(peer)).await; // drained, ignored

    // Re-enable: BFD has not come Up again, so strict must withhold — the local
    // drain's AdminDown must not be read as "permits BGP".
    mgr.peers.get_mut(&key(peer)).unwrap().enabled = true;
    mgr.set_bfd_peer_disabled(peer, false);
    assert!(
        mgr.bfd_should_withhold(&key(peer)),
        "strict re-enable after a local drain must withhold until fresh BFD Up"
    );
    mgr.enable_peer(key(peer)).await.unwrap();
    assert_eq!(
        peer_identity_gauge(&mgr.metrics, "bgp_peer_admin_enabled", "10.0.0.2", ""),
        Some(1.0)
    );
    assert_eq!(
        counters.start.load(Ordering::SeqCst),
        1,
        "no BGP (re)start before a fresh BFD Up"
    );

    // The fresh session comes Up on the new revision → BGP is released.
    let mut fresh_up = up(peer);
    fresh_up.revision = desired
        .borrow()
        .sessions
        .iter()
        .find(|session| session.peer == peer)
        .expect("re-enabled session published")
        .revision;
    mgr.handle_bfd_state_change(fresh_up).await;
    wait_counter(&counters.start, 2).await;
}

#[tokio::test]
async fn strict_remote_admin_down_keeps_established_bgp() {
    // A strict peer that is up and established (not held) is left alone on a
    // remote AdminDown — no stop, no spurious restart.
    let peer: IpAddr = "10.0.0.2".parse().unwrap();
    let counters = Arc::new(BfdCouplingCounters::default());
    let (mut mgr, _rx) = coupled_mgr(peer, true, fake_bfd_peer_handle(counters.clone()));
    mgr.mark_bfd_withheld(peer);
    mgr.handle_bfd_state_change(up(peer)).await; // established
    wait_counter(&counters.start, 1).await;

    mgr.handle_bfd_state_change(remote_admin_down(peer)).await;
    assert_eq!(counters.stop.load(Ordering::SeqCst), 0, "no teardown");
    assert_eq!(
        counters.start.load(Ordering::SeqCst),
        1,
        "no spurious restart of an established session"
    );
}

#[tokio::test]
async fn strict_peer_started_on_first_bfd_up_then_coupled() {
    let peer: IpAddr = "10.0.0.2".parse().unwrap();
    let counters = Arc::new(BfdCouplingCounters::default());
    let (mut mgr, _rx) = coupled_mgr(peer, true, fake_bfd_peer_handle(counters.clone()));
    assert!(mgr.bfd_should_withhold(&key(peer)));
    // add_peer marks strict peers pre-held (withheld); simulate that here.
    mgr.mark_bfd_withheld(peer);

    // First BFD Up releases the withhold → BGP starts.
    mgr.handle_bfd_state_change(up(peer)).await;
    wait_counter(&counters.start, 1).await;

    // Once up, a later BFD down couples like non-strict → teardown.
    mgr.handle_bfd_state_change(down(peer)).await;
    wait_counter(&counters.stop, 1).await;
}

#[tokio::test]
async fn strict_peer_stays_withheld_without_bfd_up() {
    let peer: IpAddr = "10.0.0.2".parse().unwrap();
    let counters = Arc::new(BfdCouplingCounters::default());
    let (mut mgr, _rx) = coupled_mgr(peer, true, fake_bfd_peer_handle(counters.clone()));
    mgr.mark_bfd_withheld(peer);

    // While withheld, a Down (or anything but Up) must not start BGP, and the
    // already-held guard means no spurious stop either.
    mgr.handle_bfd_state_change(down(peer)).await;
    assert_eq!(
        counters.start.load(Ordering::SeqCst),
        0,
        "withheld peer not started"
    );
    assert_eq!(
        counters.stop.load(Ordering::SeqCst),
        0,
        "already-held peer not re-stopped"
    );
}

#[tokio::test]
async fn strict_ack_releases_withhold_when_bfd_already_up() {
    // "BFD already Up before the peer was added" case: a strict peer is always
    // added withheld, and the actor's reconcile ack (re-reporting the session
    // already Up) releases it — no transition needed, no deadlock, and no
    // trusting of a cached state.
    let peer: IpAddr = "10.0.0.2".parse().unwrap();
    let counters = Arc::new(BfdCouplingCounters::default());
    let (mut mgr, _rx) = coupled_mgr(peer, true, fake_bfd_peer_handle(counters.clone()));
    assert!(
        mgr.bfd_should_withhold(&key(peer)),
        "strict always withholds at add/enable"
    );
    mgr.mark_bfd_withheld(peer);
    assert!(mgr.bfd_withholding(&peer));

    mgr.handle_bfd_state_change(up_ack(peer)).await;
    wait_counter(&counters.start, 1).await;
    assert!(!mgr.bfd_withholding(&peer), "ack of an Up session releases");
}

#[tokio::test]
async fn strict_enable_withholds_then_ack_or_edge_releases() {
    let peer: IpAddr = "10.0.0.2".parse().unwrap();
    let counters = Arc::new(BfdCouplingCounters::default());
    let (mut mgr, _rx) = coupled_mgr(peer, true, fake_bfd_peer_handle(counters.clone()));

    // enable_peer always withholds a strict peer; a fresh Up (edge) releases it.
    mgr.enable_peer(key(peer)).await.unwrap();
    assert_eq!(
        counters.start.load(Ordering::SeqCst),
        0,
        "withheld at enable"
    );
    assert!(mgr.bfd_withholding(&peer));
    mgr.handle_bfd_state_change(up(peer)).await;
    wait_counter(&counters.start, 1).await; // released on the Up edge

    // Re-enabling after release withholds again — never trusting a stale state —
    // and the reconcile ack (BFD still Up) releases it.
    mgr.enable_peer(key(peer)).await.unwrap();
    assert!(
        mgr.bfd_withholding(&peer),
        "re-enable re-withholds (no stale trust)"
    );
    assert_eq!(
        counters.start.load(Ordering::SeqCst),
        1,
        "not started before the ack confirms BFD"
    );
    mgr.handle_bfd_state_change(up_ack(peer)).await;
    wait_counter(&counters.start, 2).await;
}

#[tokio::test]
async fn ack_is_release_only_never_tears_down() {
    // A reconcile ack re-reporting Down (e.g. a freshly (re)started session)
    // must NOT tear BGP down — only a real Up→Down transition does.
    let peer: IpAddr = "10.0.0.2".parse().unwrap();
    let counters = Arc::new(BfdCouplingCounters::default());
    let (mut mgr, _rx) = coupled_mgr(peer, false, fake_bfd_peer_handle(counters.clone()));

    mgr.handle_bfd_state_change(down_ack(peer)).await;
    assert_eq!(
        counters.stop.load(Ordering::SeqCst),
        0,
        "ack-Down must not tear down BGP"
    );

    // A real Down transition still does.
    mgr.handle_bfd_state_change(down(peer)).await;
    wait_counter(&counters.stop, 1).await;
}

#[tokio::test]
async fn nonstrict_handshake_timeout_does_not_tear_bgp_down() {
    let peer: IpAddr = "10.0.0.2".parse().unwrap();
    let counters = Arc::new(BfdCouplingCounters::default());
    let (mut mgr, _rx) = coupled_mgr(peer, false, fake_bfd_peer_handle(counters.clone()));
    mgr.handle_bfd_state_change(crate::bfd_runtime::BfdStateChange {
        scope_permit: None,
        revision: 0,
        peer,
        state: rustbgpd_bfd::SessionState::Init,
        diagnostic: rustbgpd_bfd::Diagnostic::None,
        remote_admin_down: false,
        previous: Some(rustbgpd_bfd::SessionState::Down),
    })
    .await;
    mgr.handle_bfd_state_change(handshake_timeout(peer)).await;
    // Drain the fake session's FIFO through a marker before reading its counters.
    mgr.peers[&key(peer)]
        .handle()
        .commands_sender()
        .send(rustbgpd_transport::PeerCommand::Start)
        .await
        .unwrap();
    wait_counter(&counters.start, 1).await;
    assert_eq!(counters.stop.load(Ordering::SeqCst), 0);
    assert_eq!(counters.bfd_down.load(Ordering::SeqCst), 0);
    assert!(!mgr.bfd_withholding(&peer));
}

#[tokio::test]
async fn nonstrict_coalesced_retry_after_established_loss_holds_bgp() {
    use rustbgpd_bfd::SessionState::{Down, Init};
    let peer: IpAddr = "10.0.0.2".parse().unwrap();
    let counters = Arc::new(BfdCouplingCounters::default());
    let (mut mgr, _rx) = coupled_mgr(peer, false, fake_bfd_peer_handle(counters.clone()));
    // Up→Down and the Down→Init retry coalesce before the manager drains.
    let (tx, mut rx) = crate::bfd_runtime::state_change_channel();
    tx.send(down(peer));
    tx.send(crate::bfd_runtime::BfdStateChange {
        state: Init,
        diagnostic: rustbgpd_bfd::Diagnostic::ControlDetectionTimeExpired,
        previous: Some(Down),
        ..down(peer)
    });
    mgr.handle_bfd_state_change(rx.try_recv().expect("coalesced change"))
        .await;
    wait_counter(&counters.bfd_down, 1).await;
    assert!(mgr.bfd_withholding(&peer));

    // The retry's later handshake timeout leaves BGP held without a second stop.
    tx.send(handshake_timeout(peer));
    mgr.handle_bfd_state_change(rx.try_recv().expect("handshake timeout"))
        .await;
    // Drain the fake session's FIFO through a marker before reading its counters.
    mgr.peers[&key(peer)]
        .handle()
        .commands_sender()
        .send(rustbgpd_transport::PeerCommand::Start)
        .await
        .unwrap();
    wait_counter(&counters.start, 1).await;
    assert!(mgr.bfd_withholding(&peer));
    assert_eq!(counters.bfd_down.load(Ordering::SeqCst), 1);
}

fn initializing(peer: IpAddr) -> crate::bfd_runtime::BfdStateChange {
    crate::bfd_runtime::BfdStateChange {
        previous: Some(rustbgpd_bfd::SessionState::Down),
        state: rustbgpd_bfd::SessionState::Init,
        ..up(peer)
    }
}

async fn permitted_primary() -> (
    PeerManager,
    TcpListener,
    TcpStream,
    mpsc::Receiver<RibUpdate>,
) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let remote = listener.local_addr().unwrap();
    let peer = remote.ip();
    let mut mgr = test_peer_manager().with_bfd_coupling(
        watch::channel(crate::bfd_runtime::BfdRuntimeConfig::default()).0,
        crate::bfd_runtime::state_change_channel().1,
        HashMap::from([(peer, bfd_params(peer, true))]),
    );
    let rib = super::events::spawn_real_primary(&mut mgr, remote);
    mgr.mark_bfd_withheld(peer);
    mgr.handle_bfd_state_change(remote_admin_down(peer)).await;
    let (stream, _) = listener.accept().await.unwrap();
    (mgr, listener, stream, rib)
}

async fn expect_bfd_cease(stream: &mut TcpStream, buf: &mut BytesMut) {
    expect_cease(stream, buf, 10).await;
}

async fn expect_cease(stream: &mut TcpStream, buf: &mut BytesMut, subcode: u8) {
    let notification = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            if let Message::Notification(n) = super::collision::read_bgp_message(stream, buf).await
            {
                break n;
            }
        }
    })
    .await
    .expect("a Cease");
    let sent = (notification.code.as_u8(), notification.subcode);
    assert_eq!(sent, (6, subcode));
}

#[tokio::test]
async fn strict_init_rejects_inbound_until_up() {
    for down_first in [false, true] {
        let (mut mgr, listener, _stream, _rib) = permitted_primary().await;
        let peer = listener.local_addr().unwrap().ip();
        if down_first {
            mgr.handle_bfd_state_change(handshake_timeout(peer)).await;
        }
        mgr.handle_bfd_state_change(initializing(peer)).await;
        let (server, mut client) = super::inbound_admission::localhost_inbound_stream().await;
        mgr.handle_inbound(server, sock(peer), None, None).await;
        assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
        mgr.handle_bfd_state_change(up(peer)).await;
        let (server, mut client) = super::inbound_admission::localhost_inbound_stream().await;
        mgr.handle_inbound(server, sock(peer), None, None).await;
        assert!(matches!(
            super::collision::read_bgp_message(&mut client, &mut BytesMut::new()).await,
            Message::Open(_)
        ));
    }
}

#[tokio::test]
async fn strict_init_stops_outbound_handshakes_until_up() {
    use super::collision::{mock_open, read_bgp_message, send_bgp_message};
    for confirm in [false, true] {
        let (mut mgr, listener, mut stream, _rib) = permitted_primary().await;
        let peer = listener.local_addr().unwrap().ip();
        let mut buf = BytesMut::new();
        assert!(matches!(
            read_bgp_message(&mut stream, &mut buf).await,
            Message::Open(_)
        ));
        if confirm {
            send_bgp_message(
                &mut stream,
                &Message::Open(mock_open(Ipv4Addr::new(10, 0, 0, 2))),
            )
            .await;
            assert!(matches!(
                read_bgp_message(&mut stream, &mut buf).await,
                Message::Keepalive
            ));
        }
        mgr.handle_bfd_state_change(initializing(peer)).await;
        expect_bfd_cease(&mut stream, &mut buf).await;
        let idle = super::events::session_state_where(&mgr, |_| true).await;
        assert_eq!(
            (idle.fsm_state, idle.reconnect_in_secs),
            (SessionState::Idle, 0)
        );
        mgr.handle_bfd_state_change(up(peer)).await;
        let (mut next, _) = tokio::time::timeout(Duration::from_secs(3), listener.accept())
            .await
            .unwrap()
            .unwrap();
        super::events::establish_real_session(&mgr, &mut next).await;
    }
}

#[tokio::test]
async fn strict_init_preserves_established_but_controls_the_next_dial() {
    use super::events::{establish_real_session, session_state_where};
    for up_first in [false, true] {
        let (mut mgr, listener, mut stream, _rib) = permitted_primary().await;
        let peer = listener.local_addr().unwrap().ip();
        establish_real_session(&mgr, &mut stream).await;
        let before = session_state_where(&mgr, |_| true).await;
        if up_first {
            mgr.enable_peer(key(peer)).await.unwrap();
        }
        mgr.handle_bfd_state_change(initializing(peer)).await;
        let live = session_state_where(&mgr, |_| true).await;
        assert_eq!(live.fsm_state, SessionState::Established);
        assert_eq!(live.last_error, before.last_error);
        assert_eq!(live.flap_count, before.flap_count);
        if up_first {
            mgr.handle_bfd_state_change(up(peer)).await;
        }
        stream.shutdown().await.unwrap();
        let idle = session_state_where(&mgr, |s| s.fsm_state == SessionState::Idle).await;
        assert_eq!(idle.reconnect_in_secs > 0, up_first);
        if !up_first {
            mgr.handle_bfd_state_change(up(peer)).await;
        }
        let (mut next, _) = tokio::time::timeout(Duration::from_secs(5), listener.accept())
            .await
            .unwrap()
            .unwrap();
        establish_real_session(&mgr, &mut next).await;
    }
}

#[tokio::test]
async fn strict_init_timeout_closes_established_once() {
    let (mut mgr, listener, mut stream, _rib) = permitted_primary().await;
    let peer = listener.local_addr().unwrap().ip();
    super::events::establish_real_session(&mgr, &mut stream).await;
    mgr.handle_bfd_state_change(initializing(peer)).await;
    assert_eq!(
        super::events::session_state_where(&mgr, |_| true)
            .await
            .fsm_state,
        SessionState::Established
    );
    mgr.handle_bfd_state_change(handshake_timeout(peer)).await;
    expect_bfd_cease(&mut stream, &mut BytesMut::new()).await;
    mgr.handle_bfd_state_change(down_ack(peer)).await;
    let idle = super::events::session_state_where(&mgr, |_| true).await;
    assert_eq!(
        (idle.fsm_state, idle.flap_count, idle.reconnect_in_secs),
        (SessionState::Idle, 1, 0)
    );
}

#[tokio::test]
async fn strict_init_relaxation_releases_only_admission_not_failure() {
    let peer = "10.0.0.2".parse().unwrap();
    for failure in [false, true] {
        let (tx, mut rx) = mpsc::channel(8);
        let (mut mgr, _) = coupled_mgr(
            peer,
            true,
            PeerHandle::from_parts(tx, tokio::spawn(std::future::pending())),
        );
        mgr.mark_bfd_withheld(peer);
        mgr.handle_bfd_state_change(remote_admin_down(peer)).await;
        assert!(matches!(rx.try_recv(), Ok(PeerCommand::Start)));
        mgr.enable_peer(key(peer)).await.unwrap();
        mgr.handle_bfd_state_change(initializing(peer)).await;
        assert!(matches!(rx.try_recv(), Ok(PeerCommand::BfdWithhold)));
        if failure {
            mgr.handle_bfd_state_change(handshake_timeout(peer)).await;
            assert!(matches!(rx.try_recv(), Ok(PeerCommand::BfdDown)));
            // Neither a new handshake nor a repeated operator enable resolves
            // the failure. Relaxing strict mode removes only the admission gate.
            mgr.handle_bfd_state_change(initializing(peer)).await;
            mgr.enable_peer(key(peer)).await.unwrap();
        }
        let (reload, mut commands) = mpsc::channel::<crate::bfd_runtime::BfdReloadCommand>(1);
        mgr = mgr.with_bfd_reload(reload);
        let coupling = mgr.bfd_coupling.as_mut().unwrap();
        coupling.pending = Some(HashMap::from([(peer, bfd_params(peer, false))]));
        coupling.reloading = true;
        let actor = tokio::spawn(async move {
            let ack = crate::bfd_runtime::BfdStateChange {
                previous: None,
                ..initializing(peer)
            };
            commands
                .recv()
                .await
                .unwrap()
                .reply
                .send(vec![ack])
                .unwrap();
        });
        mgr.commit_bfd_reload(None).await.unwrap();
        actor.await.unwrap();
        assert_eq!(mgr.bfd_withholding(&peer), failure);
        if failure {
            assert!(rx.try_recv().is_err());
            mgr.handle_bfd_state_change(up(peer)).await;
        }
        assert!(matches!(rx.try_recv(), Ok(PeerCommand::Start)));
        assert!(!mgr.bfd_withholding(&peer));
    }
}

#[tokio::test]
async fn strict_init_disable_beats_permission() {
    let (mut mgr, listener, mut stream, _rib) = permitted_primary().await;
    let peer = listener.local_addr().unwrap().ip();
    super::events::establish_real_session(&mgr, &mut stream).await;
    mgr.handle_bfd_state_change(initializing(peer)).await;
    assert!(mgr.bfd_withholding(&peer));
    mgr.disable_peer(key(peer), None).await.unwrap();
    mgr.handle_bfd_state_change(up(peer)).await;
    let idle = super::events::session_state_where(&mgr, |_| true).await;
    assert_eq!(
        (idle.fsm_state, idle.reconnect_in_secs),
        (SessionState::Idle, 0)
    );
    assert!(!mgr.peers[&key(peer)].enabled);
}

#[tokio::test]
async fn strict_reenable_after_detach_clears_a_blocked_release() {
    let (mut mgr, listener, _stream, _rib) = permitted_primary().await;
    let peer = listener.local_addr().unwrap().ip();
    mgr.handle_bfd_state_change(initializing(peer)).await;
    super::events::session_state_where(&mgr, |s| s.fsm_state == SessionState::Idle).await;

    let queue = mgr.peers[&key(peer)].handle().commands_sender();
    let slots = queue.reserve_many(queue.max_capacity()).await.unwrap();
    let (tx, rx) = mpsc::channel(1);
    mgr = mgr.with_bfd_reload(tx);
    let actor = answer_reload(rx, rustbgpd_bfd::SessionState::Down);
    let coupling = mgr.bfd_coupling.as_mut().unwrap();
    coupling.pending = Some(HashMap::new());
    coupling.reloading = true;
    mgr.commit_bfd_reload(None).await.unwrap();
    assert_eq!(actor.await.unwrap().unwrap().sessions.len(), 0);
    assert!(mgr.bfd_retry_deadline().is_some());
    drop(slots);

    mgr.disable_peer(key(peer), None).await.unwrap();
    assert!(mgr.bfd_retry_deadline().is_none());
    mgr.enable_peer(key(peer)).await.unwrap();
    assert!(
        !mgr.bfd_withholding(&peer),
        "inbound still blocked without BFD"
    );
}

#[tokio::test]
async fn strict_reenable_after_disable_stops_the_session_only_once() {
    use super::events::{establish_real_session, session_state_where};
    for blocked in [false, true] {
        let (mut mgr, listener, mut stream, _rib) = permitted_primary().await;
        let peer = listener.local_addr().unwrap().ip();
        establish_real_session(&mgr, &mut stream).await;
        if blocked {
            let queue = mgr.peers[&key(peer)].handle().commands_sender();
            let _slots = queue.reserve_many(queue.max_capacity()).await.unwrap();
            mgr.disable_peer(key(peer), None).await.unwrap_err();
        } else {
            mgr.disable_peer(key(peer), None).await.unwrap();
        }
        let before = session_state_where(&mgr, |s| s.fsm_state == SessionState::Idle).await;
        mgr.drain_ready_session_lifecycle_notifications();
        mgr.enable_peer(key(peer)).await.unwrap();
        let revision = mgr.bfd_coupling.as_ref().unwrap().configured[&peer].revision;
        for mut change in [initializing(peer), handshake_timeout(peer)] {
            change.revision = revision;
            mgr.handle_bfd_state_change(change).await;
        }
        let idle = session_state_where(&mgr, |_| true).await;
        assert_eq!(idle.fsm_state, SessionState::Idle);
        assert_eq!(idle.flap_count, 1);
        expect_cease(&mut stream, &mut BytesMut::new(), 2).await;
        assert_eq!(idle.notifications_sent, before.notifications_sent);
        assert_eq!(idle.last_error, before.last_error);
        assert_eq!(idle.last_error_unix_ms, before.last_error_unix_ms);
        assert!(mgr.session_lifecycle_rx.is_empty());
    }
}

#[tokio::test]
async fn strict_reenable_after_stop_timeout_blocks_redial_on_fresh_down_ack() {
    use super::events::{establish_real_session, session_state_where};

    let (mut mgr, listener, mut stream, _rib) = permitted_primary().await;
    let peer = listener.local_addr().unwrap().ip();
    establish_real_session(&mgr, &mut stream).await;
    // The full command queue holds the disable's Stop back. The re-enable
    // waits for it.
    let queue = mgr.peers[&key(peer)].handle().commands_sender();
    let slots = queue.reserve_many(queue.max_capacity()).await.unwrap();
    mgr.disable_peer(key(peer), None).await.unwrap_err();
    drop(slots);
    mgr.drain_ready_session_lifecycle_notifications();
    mgr.enable_peer(key(peer)).await.unwrap();
    let revision = mgr.bfd_coupling.as_ref().unwrap().configured[&peer].revision;
    let mut down = down_ack(peer);
    down.revision = revision;
    mgr.handle_bfd_state_change(down).await;
    assert!(mgr.bfd_withholding(&peer));

    // No Init packet arrives. The real primary's first TCP retry is one
    // second before jitter. Observe the listener as well as the timer.
    let idle = session_state_where(&mgr, |s| s.fsm_state == SessionState::Idle).await;
    if let Ok(early) = tokio::time::timeout(Duration::from_secs(3), listener.accept()).await {
        let (mut next, _) = early.unwrap();
        establish_real_session(&mgr, &mut next).await;
        panic!(
            "redial reached Established before BFD Up: revision {revision}, reconnect_in_secs={}",
            idle.reconnect_in_secs
        );
    }
    assert_eq!(idle.reconnect_in_secs, 0);
    let mut fresh = up(peer);
    fresh.revision = revision;
    mgr.handle_bfd_state_change(fresh).await;
    let (mut next, _) = tokio::time::timeout(Duration::from_secs(3), listener.accept())
        .await
        .unwrap()
        .unwrap();
    establish_real_session(&mgr, &mut next).await;
}

#[tokio::test]
async fn strict_init_retries_only_the_last_intent() {
    let peer = "10.0.0.2".parse().unwrap();
    for latest in ["init", "up", "timeout", "up-init", "non-strict", "admin"] {
        let (tx, mut rx) = mpsc::channel(1);
        let (mut mgr, _) = coupled_mgr(
            peer,
            latest != "non-strict",
            PeerHandle::from_parts(tx, tokio::spawn(std::future::pending())),
        );
        mgr.mark_bfd_withheld(peer);
        mgr.handle_bfd_state_change(remote_admin_down(peer)).await;
        mgr.handle_bfd_state_change(if latest == "admin" {
            remote_admin_down(peer)
        } else {
            initializing(peer)
        })
        .await;
        if matches!(latest, "admin" | "non-strict") {
            assert!(!mgr.bfd_withholding(&peer));
            assert!(mgr.bfd_retry_deadline().is_none());
            continue;
        }
        assert!(mgr.bfd_withholding(&peer));
        assert!(mgr.bfd_retry_deadline().is_some());
        if latest == "timeout" {
            mgr.handle_bfd_state_change(handshake_timeout(peer)).await;
        } else if latest != "init" {
            mgr.handle_bfd_state_change(up(peer)).await;
            if latest == "up-init" {
                mgr.handle_bfd_state_change(initializing(peer)).await;
            }
        }
        assert!(matches!(rx.try_recv(), Ok(PeerCommand::Start)));
        mgr.retry_bfd_commands(None);
        let command = rx.try_recv().unwrap();
        assert_eq!(matches!(command, PeerCommand::Start), latest == "up");
        assert_eq!(matches!(command, PeerCommand::BfdDown), latest == "timeout");
        assert_eq!(
            matches!(command, PeerCommand::BfdWithhold),
            matches!(latest, "init" | "up-init")
        );
        assert_eq!(mgr.bfd_withholding(&peer), latest != "up");
        assert!(mgr.bfd_retry_deadline().is_none());
    }
}

#[tokio::test]
async fn strict_handshake_timeout_after_remote_admin_permit_restores_the_hold() {
    let peer = "10.0.0.2".parse().unwrap();
    let counters = Arc::new(BfdCouplingCounters::default());
    let (mut mgr, _) = coupled_mgr(peer, true, fake_bfd_peer_handle(counters.clone()));
    mgr.mark_bfd_withheld(peer);
    mgr.handle_bfd_state_change(remote_admin_down(peer)).await;
    wait_counter(&counters.start, 1).await;

    mgr.handle_bfd_state_change(handshake_timeout(peer)).await;
    wait_counter(&counters.bfd_down, 1).await;
    assert!(mgr.bfd_withholding(&peer));
}

#[tokio::test]
async fn strict_reenable_withholds_until_fresh_up_on_new_revision() {
    // A strict re-enable always withholds (never trusts a possibly-stale Up)
    // and advances the BFD revision: even a coalesced disable→re-enable
    // restarts BFD at the new revision (initial Down ack, then a fresh Up
    // transition), so stale pre-disable events cannot leak BGP and the fresh
    // Up releases the withhold.
    let peer: IpAddr = "10.0.0.2".parse().unwrap();
    let counters = Arc::new(BfdCouplingCounters::default());
    let (mut mgr, desired) = coupled_mgr(peer, true, fake_bfd_peer_handle(counters.clone()));

    // Established.
    mgr.mark_bfd_withheld(peer);
    mgr.handle_bfd_state_change(up(peer)).await;
    wait_counter(&counters.start, 1).await;

    // Disable then re-enable: re-enable bumps the revision so the actor
    // restarts the BFD session at the new revision.
    mgr.peers.get_mut(&key(peer)).unwrap().enabled = false;
    mgr.set_bfd_peer_disabled(peer, true);
    mgr.peers.get_mut(&key(peer)).unwrap().enabled = true;
    mgr.set_bfd_peer_disabled(peer, false);
    mgr.enable_peer(key(peer)).await.unwrap();
    assert!(
        mgr.bfd_withholding(&peer),
        "re-enable withholds — no premature start"
    );
    assert_eq!(
        counters.start.load(Ordering::SeqCst),
        1,
        "did not leak a start trusting the old Up"
    );

    // A stale ack on the pre-disable revision does not release.
    mgr.handle_bfd_state_change(up_ack(peer)).await;
    assert!(mgr.bfd_withholding(&peer));
    assert_eq!(counters.start.load(Ordering::SeqCst), 1);

    let new_revision = desired
        .borrow()
        .sessions
        .iter()
        .find(|session| session.peer == peer)
        .expect("re-enabled session published")
        .revision;
    assert_ne!(new_revision, 0);

    // Reconciling the replacement session emits a Down ack on the new revision,
    // which keeps the strict withhold without emitting BfdDown.
    let mut fresh_down_ack = down_ack(peer);
    fresh_down_ack.revision = new_revision;
    mgr.handle_bfd_state_change(fresh_down_ack).await;
    assert!(mgr.bfd_withholding(&peer));
    assert_eq!(counters.bfd_down.load(Ordering::SeqCst), 0);
    assert_eq!(counters.start.load(Ordering::SeqCst), 1);

    // Once the restarted BFD session reaches Up on the new revision, BGP starts.
    let mut fresh_up = up(peer);
    fresh_up.revision = new_revision;
    mgr.handle_bfd_state_change(fresh_up).await;
    wait_counter(&counters.start, 2).await;
    assert!(!mgr.bfd_withholding(&peer));
}

#[tokio::test]
async fn strict_bfd_drops_inbound_until_up() {
    // Regression: strict withholding must cover the passive path. A strict peer
    // whose BFD is not Up must not accept an inbound connection — accepting it
    // would start a session and establish BGP, bypassing the withhold the
    // active-open path (`add_peer` / `enable_peer`) enforces.
    let peer: IpAddr = "10.0.0.2".parse().unwrap();
    let counters = Arc::new(BfdCouplingCounters::default());
    let (mut mgr, _rx) = coupled_mgr(peer, true, fake_bfd_peer_handle(counters));
    mgr.mark_bfd_withheld(peer);
    assert!(
        mgr.bfd_should_withhold(&key(peer)),
        "strict + BFD down → withhold"
    );

    let session_id_before = mgr.peers.get(&key(peer)).unwrap().session_id();

    // A real inbound socket; the address we drive `handle_inbound` with is the
    // configured strict peer's, not the loopback the socket actually came from.
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let listener_addr = listener.local_addr().unwrap();
    let client = tokio::spawn(async move { TcpStream::connect(listener_addr).await.unwrap() });
    let (server_stream, _real_addr) = listener.accept().await.unwrap();
    let _client_stream = client.await.unwrap();

    mgr.handle_inbound(server_stream, sock(peer), None, None)
        .await;

    // The inbound was dropped: the managed session was neither replaced nor
    // given a pending collision candidate, so no BGP session started.
    let managed = mgr.peers.get(&key(peer)).unwrap();
    assert_eq!(
        managed.session_id(),
        session_id_before,
        "strict peer's session must not be replaced by an inbound while BFD is down"
    );
    assert!(
        managed.pending_inbound.is_none(),
        "no inbound collision candidate should start for a withheld strict peer"
    );
}

#[tokio::test]
async fn nonstrict_bfd_down_drops_inbound_while_held() {
    // A non-strict peer torn down by a BFD-down is held; an inbound connection
    // must be dropped while held — re-establishing BGP over a presumed-dead path
    // would undo the BFD-driven teardown. (The hold releases on the BFD-up edge,
    // which reconnects via the normal active-open path.)
    let peer: IpAddr = "10.0.0.2".parse().unwrap();
    let counters = Arc::new(BfdCouplingCounters::default());
    let (mut mgr, _rx) = coupled_mgr(peer, false, fake_bfd_peer_handle(counters.clone()));

    // BFD goes down → BGP torn down and held.
    mgr.handle_bfd_state_change(down(peer)).await;
    wait_counter(&counters.stop, 1).await;
    assert!(
        mgr.bfd_withholding(&peer),
        "non-strict peer is held while BFD is down"
    );

    let session_id_before = mgr.peers.get(&key(peer)).unwrap().session_id();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let listener_addr = listener.local_addr().unwrap();
    let client = tokio::spawn(async move { TcpStream::connect(listener_addr).await.unwrap() });
    let (server_stream, _real_addr) = listener.accept().await.unwrap();
    let _client_stream = client.await.unwrap();

    mgr.handle_inbound(server_stream, sock(peer), None, None)
        .await;

    let managed = mgr.peers.get(&key(peer)).unwrap();
    assert_eq!(
        managed.session_id(),
        session_id_before,
        "inbound must be dropped while a non-strict peer is BFD-held"
    );
    assert!(managed.pending_inbound.is_none());
}

#[tokio::test]
async fn republish_reflects_disable_and_readd() {
    let peer: IpAddr = "10.0.0.2".parse().unwrap();
    let counters = Arc::new(BfdCouplingCounters::default());
    let (mut mgr, rx) = coupled_mgr(peer, false, fake_bfd_peer_handle(counters));

    let enabled_now = |rx: &watch::Receiver<crate::bfd_runtime::BfdRuntimeConfig>| {
        rx.borrow()
            .sessions
            .iter()
            .find(|s| s.peer == peer)
            .map(|s| s.enabled)
    };

    // A configured peer is enabled by default (disabled set empty) — crucially
    // even before it is added to `self.peers`, since static peers arrive async.
    mgr.republish_bfd_desired();
    assert_eq!(
        enabled_now(&rx),
        Some(true),
        "configured peer enabled by default"
    );

    // Disable / delete → published disabled (actor drains to AdminDown).
    mgr.set_bfd_peer_disabled(peer, true);
    assert_eq!(
        enabled_now(&rx),
        Some(false),
        "disabled/deleted peer published disabled"
    );

    // Re-add (reconfigure delete→add) → re-enabled so the actor restarts it.
    mgr.set_bfd_peer_disabled(peer, false);
    assert_eq!(enabled_now(&rx), Some(true), "re-added peer re-enabled");
}

#[tokio::test]
async fn republish_preserves_link_local_scope_across_reconcile() {
    let peer: IpAddr = "fe80::2".parse().unwrap();
    let params = crate::bfd_runtime::BfdSessionParams {
        revision: 0,
        peer,
        peer_label: peer.to_string(),
        peer_interface: String::new(),
        scope_id: Some(71),
        destination: crate::bfd_runtime::bfd_destination(peer, Some(71), false)
            .expect("scoped test peer destination"),
        desired_min_tx_us: 300_000,
        required_min_rx_us: 300_000,
        detect_mult: 3,
        strict: false,
        enabled: true,
        multihop: false,
        source: None,
    };
    let configured = std::collections::HashMap::from([(peer, params)]);
    let (desired_tx, desired_rx) = watch::channel(crate::bfd_runtime::BfdRuntimeConfig::default());
    let (_state_tx, state_rx) = crate::bfd_runtime::state_change_channel();
    let mut mgr = test_peer_manager().with_bfd_coupling(desired_tx, state_rx, configured);

    mgr.republish_bfd_desired();
    let session = desired_rx
        .borrow()
        .sessions
        .iter()
        .find(|session| session.peer == peer)
        .cloned()
        .expect("configured link-local BFD session");
    assert!(session.enabled);
    assert_eq!(session.scope_id, Some(71));

    mgr.set_bfd_peer_disabled(peer, true);
    let session = desired_rx
        .borrow()
        .sessions
        .iter()
        .find(|session| session.peer == peer)
        .cloned()
        .expect("disabled session remains in desired set for actor drain");
    assert!(!session.enabled);
    assert_eq!(
        session.scope_id,
        Some(71),
        "PeerManager clone/reconcile must not erase the startup-resolved scope"
    );
}

/// Regression: a genuine BFD Down must tear down a pending inbound collision
/// candidate alongside the primary session. The candidate is a live,
/// already-started session; previously only the primary was stopped, so
/// `BackToIdle` promotion re-established BGP over the BFD-down path moments
/// after the teardown.
#[tokio::test]
async fn bfd_down_tears_down_pending_inbound_candidate() {
    let peer: IpAddr = "10.0.0.2".parse().unwrap();
    let counters = Arc::new(BfdCouplingCounters::default());
    let (mut mgr, _rx) = coupled_mgr(peer, false, fake_bfd_peer_handle(counters.clone()));
    let pending = Arc::new(FakePeerCounters::default());
    attach_test_pending_inbound(
        &mut mgr,
        peer,
        fake_peer_handle(peer, SessionState::OpenConfirm, None, pending.clone()),
        2,
    );

    mgr.handle_bfd_state_change(down(peer)).await;

    wait_counter(&pending.collision_dump, 1).await;
    assert_eq!(pending.shutdown.load(Ordering::SeqCst), 0);
    wait_counter(&counters.stop, 1).await;
    assert!(
        mgr.peers
            .get(&key(peer))
            .is_some_and(|m| m.pending_inbound.is_none()),
        "pending candidate must be gone after BFD down"
    );
    assert!(mgr.peer_key_for_session(2).is_none());
}

/// Load-bearing BFD retirement proof: the pending actor emits max-prefix only
/// while consuming BFD Down's collision dump. Removing the retirement barrier
/// loses the latch; restarting an administratively disabled peer on BFD Up
/// bypasses the explicit-Enable contract.
#[tokio::test]
async fn bfd_pending_terminal_breach_blocks_later_automatic_restart() {
    let peer: IpAddr = "10.0.0.43".parse().unwrap();
    let primary = Arc::new(BfdCouplingCounters::default());
    let (mut mgr, _rx) = coupled_mgr(peer, false, fake_bfd_peer_handle(primary.clone()));
    let pending = Arc::new(FakePeerCounters::default());
    let notify_tx = mgr.session_notify_tx.clone();
    attach_test_pending_inbound(
        &mut mgr,
        peer,
        max_prefix_on_command_peer_handle(
            peer,
            2,
            rustbgpd_transport::SessionRole::InboundCandidate,
            MaxPrefixTrigger::CollisionDump,
            notify_tx,
            pending.clone(),
        ),
        2,
    );

    mgr.handle_bfd_state_change(down(peer)).await;

    assert_eq!(pending.collision_dump.load(Ordering::SeqCst), 1);
    assert_eq!(pending.shutdown.load(Ordering::SeqCst), 0);
    let managed = mgr.peers.get(&key(peer)).unwrap();
    assert!(!managed.enabled);
    assert!(managed.pending_inbound.is_none());
    assert!(mgr.max_prefix_latches.contains_key(&key(peer)));
    assert!(mgr.retiring_sessions.is_empty());
    assert!(mgr.peer_key_for_session(2).is_none());
    let starts_before_up = primary.start.load(Ordering::SeqCst);

    mgr.handle_bfd_state_change(up(peer)).await;
    for _ in 0..3 {
        tokio::task::yield_now().await;
    }
    assert_eq!(
        primary.start.load(Ordering::SeqCst),
        starts_before_up,
        "BFD Up must not restart an administratively disabled max-prefix peer"
    );
}

/// Regression: `BackToIdle` must not promote a pending inbound collision
/// candidate while BFD is withholding the peer — the primary usually went
/// idle BECAUSE BFD tore it down, and promotion would re-establish BGP over
/// the BFD-down path. The candidate is dropped instead.
#[tokio::test]
async fn back_to_idle_drops_candidate_while_bfd_withholding() {
    let peer: IpAddr = "10.0.0.2".parse().unwrap();
    let counters = Arc::new(BfdCouplingCounters::default());
    let (mut mgr, _rx) = coupled_mgr(peer, false, fake_bfd_peer_handle(counters.clone()));

    // Enter the hold first (no candidate exists yet), then attach one —
    // exercising the promotion-time gate rather than the BFD-down teardown.
    mgr.handle_bfd_state_change(down(peer)).await;
    let pending = Arc::new(FakePeerCounters::default());
    attach_test_pending_inbound(
        &mut mgr,
        peer,
        fake_peer_handle(peer, SessionState::OpenConfirm, None, pending.clone()),
        2,
    );

    mgr.handle_session_notification(SessionNotification::BackToIdle {
        session_id: 1,
        role: rustbgpd_transport::SessionRole::Primary,
        peer_addr: peer,
    })
    .await;

    wait_counter(&pending.collision_dump, 1).await;
    assert_eq!(pending.shutdown.load(Ordering::SeqCst), 0);
    assert!(
        mgr.peers
            .get(&key(peer))
            .is_some_and(|m| m.pending_inbound.is_none()),
        "candidate must be dropped, not promoted, while BFD withholds"
    );
    assert!(mgr.peer_key_for_session(2).is_none());
}

/// A full command queue with `collision_dump = true` shares one 500 ms
/// retirement deadline across the collision dump and shutdown (not 1 s),
/// aborts and joins the stalled task, and clears its retiring/session records.
#[tokio::test(start_paused = true)]
async fn stalled_collision_dump_retirement_shares_one_500ms_deadline() {
    let peer: IpAddr = "10.0.0.2".parse().unwrap();
    let counters = Arc::new(BfdCouplingCounters::default());
    let (mut mgr, _rx) = coupled_mgr(peer, false, fake_bfd_peer_handle(counters));

    mgr.handle_bfd_state_change(down(peer)).await;
    let dropped = Arc::new(AtomicU32::new(0));
    attach_test_pending_inbound(
        &mut mgr,
        peer,
        stalled_shutdown_peer_handle(dropped.clone()).await,
        2,
    );

    let started = tokio::time::Instant::now();
    mgr.handle_session_notification(SessionNotification::BackToIdle {
        session_id: 1,
        role: rustbgpd_transport::SessionRole::Primary,
        peer_addr: peer,
    })
    .await;
    assert_eq!(
        started.elapsed(),
        PEER_LIFECYCLE_COMMAND_TIMEOUT,
        "NotificationRetirement collision dump and shutdown must share one 500 ms deadline"
    );
    assert_eq!(
        dropped.load(Ordering::SeqCst),
        1,
        "stalled candidate task must be aborted and joined"
    );
    assert!(
        mgr.peers
            .get(&key(peer))
            .is_some_and(|m| m.pending_inbound.is_none())
    );
    assert!(!mgr.retiring_sessions.contains_key(&2));
    assert!(mgr.peer_key_for_session(2).is_none());

    // Direct quiesce_retiring_session(..., collision_dump = true) must enforce
    // the same single 500 ms budget when the command queue is full.
    let direct_dropped = Arc::new(AtomicU32::new(0));
    let direct_handle = stalled_shutdown_peer_handle(direct_dropped.clone()).await;
    mgr.register_session(3, &key(peer));
    let started = tokio::time::Instant::now();
    let outcome = mgr
        .quiesce_retiring_session(&key(peer), 3, direct_handle, "test stalled quiesce", true)
        .await;
    assert_eq!(
        started.elapsed(),
        PEER_LIFECYCLE_COMMAND_TIMEOUT,
        "quiesce_retiring_session collision dump and shutdown must share one 500 ms deadline"
    );
    assert_eq!(outcome, PeerShutdownOutcome::TimedOut);
    assert_eq!(direct_dropped.load(Ordering::SeqCst), 1);
    assert!(!mgr.retiring_sessions.contains_key(&3));
    assert!(mgr.peer_key_for_session(3).is_none());
}

#[tokio::test]
async fn bfd_reload_abort_restores_nonstrict_admission_without_publishing_candidate() {
    let peer: IpAddr = "10.0.0.2".parse().unwrap();
    let counters = Arc::new(BfdCouplingCounters::default());
    let (mut mgr, mut desired) = coupled_mgr(peer, false, fake_bfd_peer_handle(counters.clone()));
    mgr.republish_bfd_desired();
    let before = desired.borrow_and_update().clone();
    let coupling = mgr.bfd_coupling.as_mut().unwrap();
    coupling.prior_held.clone_from(&coupling.held_down);
    coupling.pending = Some(HashMap::from([(peer, bfd_params(peer, true))]));
    coupling.reloading = true;
    assert!(mgr.bfd_should_withhold(&key(peer)));
    mgr.mark_bfd_withheld(peer);
    mgr.set_bfd_peer_disabled(peer, true);
    assert!(
        !desired.has_changed().unwrap(),
        "candidate must not drain live BFD"
    );
    mgr.restore_bfd_reload_lookup();
    mgr.abort_bfd_reload();
    assert!(!mgr.bfd_should_withhold(&key(peer)));
    assert!(!mgr.bfd_withholding(&peer));
    assert_eq!(*desired.borrow(), before);
    assert_eq!(counters.stop.load(Ordering::SeqCst), 0);
}

/// An aborted generation owes the `Start` its strict candidate withheld. On a
/// full session queue that `Start` is a retry, and the level acknowledgement of
/// the abort's republish must not cancel it: the peer would stay enabled,
/// unheld and Idle until BFD cycles Down and Up again.
#[tokio::test(start_paused = true)]
async fn bfd_reload_abort_keeps_an_owed_start_through_the_level_ack_when_the_queue_is_full() {
    let peer: IpAddr = "10.0.0.2".parse().unwrap();
    for ack in [down_ack, up_ack] {
        let (commands, mut receiver) = mpsc::channel(1);
        commands.try_send(PeerCommand::Start).unwrap();
        let (mut mgr, _) = coupled_mgr(
            peer,
            false,
            PeerHandle::from_parts(commands, tokio::spawn(std::future::pending())),
        );
        let coupling = mgr.bfd_coupling.as_mut().unwrap();
        coupling.prior_held.clone_from(&coupling.held_down);
        coupling.pending = Some(HashMap::from([(peer, bfd_params(peer, true))]));
        coupling.reloading = true;
        mgr.mark_bfd_withheld(peer);
        mgr.restore_bfd_reload_lookup();
        mgr.abort_bfd_reload();
        mgr.handle_bfd_state_change(ack(peer)).await;
        assert!(
            mgr.bfd_retry_deadline().is_some(),
            "owed Start still retried"
        );
        assert!(
            mgr.bfd_withholding(&peer),
            "hold kept until Start is queued"
        );
        assert!(matches!(receiver.try_recv(), Ok(PeerCommand::Start)));
        tokio::time::advance(std::time::Duration::from_millis(100)).await;
        mgr.retry_due_bfd_commands();
        assert!(matches!(receiver.try_recv(), Ok(PeerCommand::Start)));
        assert!(!mgr.bfd_withholding(&peer));
    }
}

/// A peer latched disabled while a generation suspended BFD publication (a
/// max-prefix breach or a session-crash latch served during its policy walk
/// calls `set_bfd_peer_disabled`, which a generation ignores) has its BFD
/// session drained once the generation aborts, as a commit drains it.
///
/// LOAD-BEARING: an abort that keeps the generation's stale `disabled` set
/// republishes the latched peer's BFD session as enabled.
#[tokio::test]
async fn bfd_reload_abort_drains_a_peer_disabled_during_the_generation() {
    let peer: IpAddr = "10.0.0.2".parse().unwrap();
    let counters = Arc::new(BfdCouplingCounters::default());
    let (mut mgr, desired) = coupled_mgr(peer, false, fake_bfd_peer_handle(counters));
    let coupling = mgr.bfd_coupling.as_mut().unwrap();
    coupling.prior_held.clone_from(&coupling.held_down);
    coupling.pending = Some(coupling.configured.clone());
    coupling.reloading = true;
    mgr.peers.get_mut(&key(peer)).unwrap().enabled = false;
    mgr.set_bfd_peer_disabled(peer, true);
    mgr.abort_bfd_reload();
    let published = desired.borrow().clone();
    assert_eq!(published.sessions.len(), 1);
    assert!(
        !published.sessions[0].enabled,
        "the disabled peer's BFD session is drained after the abort"
    );
}

#[tokio::test]
async fn bfd_reload_ignores_retired_session_notifications() {
    let peer: IpAddr = "10.0.0.2".parse().unwrap();
    let counters = Arc::new(BfdCouplingCounters::default());
    let (mut mgr, _) = coupled_mgr(peer, true, fake_bfd_peer_handle(counters.clone()));
    mgr.bfd_coupling
        .as_mut()
        .unwrap()
        .configured
        .get_mut(&peer)
        .unwrap()
        .revision = 1;
    mgr.mark_bfd_withheld(peer);
    mgr.handle_bfd_state_change(up_ack(peer)).await;
    assert!(
        mgr.bfd_withholding(&peer),
        "retired Up must not release replacement"
    );
    let mut current = up_ack(peer);
    current.revision = 1;
    mgr.handle_bfd_state_change(current).await;
    wait_counter(&counters.start, 1).await;
    mgr.handle_bfd_state_change(down(peer)).await;
    assert!(
        !mgr.bfd_withholding(&peer),
        "retired Down must not stop replacement"
    );
    assert_eq!(counters.stop.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn bfd_reload_commit_preserves_nonstrict_and_releases_removed_hold() {
    let peer: IpAddr = "10.0.0.2".parse().unwrap();
    let counters = Arc::new(BfdCouplingCounters::default());
    let (mut mgr, desired) = coupled_mgr(peer, false, fake_bfd_peer_handle(counters.clone()));
    let (reload_tx, mut reload_rx) = mpsc::channel::<crate::bfd_runtime::BfdReloadCommand>(1);
    mgr = mgr.with_bfd_reload(reload_tx);
    let actor = tokio::spawn(async move {
        while let Some(command) = reload_rx.recv().await {
            let states = command
                .desired
                .sessions
                .iter()
                .map(|params| {
                    let mut ack = down_ack(params.peer);
                    ack.revision = params.revision;
                    ack
                })
                .collect();
            command.reply.send(states).unwrap();
        }
    });
    let mut replacement = bfd_params(peer, false);
    replacement.revision = 1;
    let coupling = mgr.bfd_coupling.as_mut().unwrap();
    coupling.pending = Some(HashMap::from([(peer, replacement)]));
    coupling.reloading = true;
    mgr.commit_bfd_reload(None).await.unwrap();
    assert_eq!(desired.borrow().sessions[0].revision, 1);
    assert_eq!(
        counters.stop.load(Ordering::SeqCst),
        0,
        "new non-strict Down is bootstrap"
    );
    mgr.mark_bfd_withheld(peer);
    let coupling = mgr.bfd_coupling.as_mut().unwrap();
    coupling.pending = Some(HashMap::new());
    coupling.reloading = true;
    mgr.commit_bfd_reload(None).await.unwrap();
    wait_counter(&counters.start, 1).await;
    assert!(!mgr.bfd_withholding(&peer));
    assert_eq!(desired.borrow().sessions.len(), 0);
    actor.abort();
}

#[tokio::test]
async fn bfd_reload_strict_down_retains_gate_after_failed_bgp_stop() {
    let peer: IpAddr = "10.0.0.2".parse().unwrap();
    let (commands, commands_rx) = mpsc::channel(1);
    drop(commands_rx);
    let handle = PeerHandle::from_parts(commands, tokio::spawn(async { Ok(()) }));
    let (mut mgr, _) = coupled_mgr(peer, false, handle);
    let (reload_tx, mut reload_rx) = mpsc::channel::<crate::bfd_runtime::BfdReloadCommand>(1);
    mgr = mgr.with_bfd_reload(reload_tx);
    let actor = tokio::spawn(async move {
        let command = reload_rx.recv().await.unwrap();
        command.reply.send(vec![down_ack(peer)]).unwrap();
    });
    let coupling = mgr.bfd_coupling.as_mut().unwrap();
    coupling.pending = Some(HashMap::from([(peer, bfd_params(peer, true))]));
    coupling.reloading = true;
    mgr.commit_bfd_reload(None).await.unwrap();
    assert!(
        mgr.bfd_withholding(&peer),
        "failure must retain strict inbound gate"
    );
    actor.await.unwrap();
}

#[tokio::test]
async fn bfd_reload_strict_toggle_releases_bootstrap_but_preserves_failure_hold() {
    let peer: IpAddr = "10.0.0.2".parse().unwrap();
    let counters = Arc::new(BfdCouplingCounters::default());
    let (mut mgr, _) = coupled_mgr(peer, false, fake_bfd_peer_handle(counters.clone()));
    let (reload_tx, mut reload_rx) = mpsc::channel::<crate::bfd_runtime::BfdReloadCommand>(1);
    mgr = mgr.with_bfd_reload(reload_tx);
    let actor = tokio::spawn(async move {
        while let Some(command) = reload_rx.recv().await {
            command.reply.send(vec![down_ack(peer)]).unwrap();
        }
    });
    for strict in [true, false] {
        let coupling = mgr.bfd_coupling.as_mut().unwrap();
        coupling.pending = Some(HashMap::from([(peer, bfd_params(peer, strict))]));
        coupling.reloading = true;
        mgr.commit_bfd_reload(None).await.unwrap();
        assert_eq!(mgr.bfd_withholding(&peer), strict);
    }
    wait_counter(&counters.start, 1).await;
    // A genuine failure is a different hold reason, even when strict is toggled.
    for strict in [true, false] {
        let coupling = mgr.bfd_coupling.as_mut().unwrap();
        coupling.pending = Some(HashMap::from([(peer, bfd_params(peer, strict))]));
        coupling.reloading = true;
        mgr.commit_bfd_reload(None).await.unwrap();
        if strict {
            mgr.handle_bfd_state_change(down(peer)).await;
        }
        assert!(mgr.bfd_withholding(&peer));
    }
    assert_eq!(counters.start.load(Ordering::SeqCst), 1);
    actor.abort();
}

#[tokio::test]
async fn bfd_reload_rejects_incomplete_actor_acknowledgement() {
    let peer: IpAddr = "10.0.0.2".parse().unwrap();
    let counters = Arc::new(BfdCouplingCounters::default());
    let (mut mgr, _) = coupled_mgr(peer, false, fake_bfd_peer_handle(counters.clone()));
    let (reload_tx, mut reload_rx) = mpsc::channel::<crate::bfd_runtime::BfdReloadCommand>(1);
    mgr = mgr.with_bfd_reload(reload_tx);
    let actor = tokio::spawn(async move {
        reload_rx
            .recv()
            .await
            .unwrap()
            .reply
            .send(Vec::new())
            .unwrap();
    });
    let coupling = mgr.bfd_coupling.as_mut().unwrap();
    coupling.pending = Some(HashMap::from([(peer, bfd_params(peer, true))]));
    coupling.reloading = true;
    assert!(
        mgr.commit_bfd_reload(None)
            .await
            .unwrap_err()
            .contains("desired session set")
    );
    mgr.fence_bfd_reload().await;
    assert!(mgr.bfd_withholding(&peer));
    wait_counter(&counters.stop, 1).await;
    actor.await.unwrap();
}

#[tokio::test]
async fn bfd_reload_abort_preserves_prior_failure_hold_reason() {
    let peer: IpAddr = "10.0.0.2".parse().unwrap();
    let counters = Arc::new(BfdCouplingCounters::default());
    let (mut mgr, _) = coupled_mgr(peer, true, fake_bfd_peer_handle(counters));
    mgr.handle_bfd_state_change(down(peer)).await;
    let coupling = mgr.bfd_coupling.as_mut().unwrap();
    coupling.prior_held.clone_from(&coupling.held_down);
    coupling.reloading = true;
    mgr.mark_bfd_withheld(peer); // Candidate/rollback replacement starts withheld.
    mgr.abort_bfd_reload();
    let (reload_tx, mut reload_rx) = mpsc::channel::<crate::bfd_runtime::BfdReloadCommand>(1);
    mgr = mgr.with_bfd_reload(reload_tx);
    let actor = tokio::spawn(async move {
        reload_rx
            .recv()
            .await
            .unwrap()
            .reply
            .send(vec![down_ack(peer)])
            .unwrap();
    });
    let coupling = mgr.bfd_coupling.as_mut().unwrap();
    coupling.pending = Some(HashMap::from([(peer, bfd_params(peer, false))]));
    coupling.reloading = true;
    mgr.commit_bfd_reload(None).await.unwrap();
    assert!(
        mgr.bfd_withholding(&peer),
        "rollback must preserve the real failure reason"
    );
    actor.await.unwrap();
}

#[tokio::test]
async fn bfd_reload_up_ack_retains_hold_after_failed_peer_start() {
    let peer: IpAddr = "10.0.0.2".parse().unwrap();
    let (commands, commands_rx) = mpsc::channel(1);
    drop(commands_rx);
    let handle = PeerHandle::from_parts(commands, tokio::spawn(async { Ok(()) }));
    let (mut mgr, _) = coupled_mgr(peer, true, handle);
    mgr.mark_bfd_withheld(peer);
    let (reload_tx, mut reload_rx) = mpsc::channel::<crate::bfd_runtime::BfdReloadCommand>(1);
    mgr = mgr.with_bfd_reload(reload_tx);
    let actor = tokio::spawn(async move {
        let command = reload_rx.recv().await.unwrap();
        let mut ack = up_ack(peer);
        ack.revision = 1;
        command.reply.send(vec![ack]).unwrap();
    });
    let mut replacement = bfd_params(peer, true);
    replacement.revision = 1;
    let coupling = mgr.bfd_coupling.as_mut().unwrap();
    coupling.pending = Some(HashMap::from([(peer, replacement)]));
    coupling.reloading = true;
    mgr.commit_bfd_reload(None).await.unwrap();
    assert!(mgr.bfd_withholding(&peer));
    actor.await.unwrap();
}

#[tokio::test]
async fn bfd_reload_uncertain_fence_stops_pending_collision_and_ignores_old_up() {
    let peer: IpAddr = "10.0.0.2".parse().unwrap();
    let counters = Arc::new(BfdCouplingCounters::default());
    let (mut mgr, _) = coupled_mgr(peer, true, fake_bfd_peer_handle(counters.clone()));
    let pending = Arc::new(FakePeerCounters::default());
    attach_test_pending_inbound(
        &mut mgr,
        peer,
        fake_peer_handle(peer, SessionState::OpenConfirm, None, pending.clone()),
        2,
    );
    mgr.fence_bfd_reload().await;
    wait_counter(&pending.collision_dump, 1).await;
    assert_eq!(pending.shutdown.load(Ordering::SeqCst), 0);
    wait_counter(&counters.stop, 1).await;
    assert!(mgr.peers[&key(peer)].pending_inbound.is_none());
    mgr.handle_bfd_state_change(up_ack(peer)).await;
    assert!(mgr.bfd_withholding(&peer));
    assert_eq!(counters.start.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn bfd_reload_ack_wait_serves_readiness_and_operator_reads() {
    let peer: IpAddr = "10.0.0.2".parse().unwrap();
    let counters = Arc::new(BfdCouplingCounters::default());
    let (mut mgr, _) = coupled_mgr(peer, false, fake_bfd_peer_handle(counters));
    let (reload_tx, mut reload_rx) = mpsc::channel::<crate::bfd_runtime::BfdReloadCommand>(1);
    let (readiness_tx, readiness_rx) = mpsc::channel(1);
    let (operator_tx, operator_rx) = mpsc::channel(1);
    mgr = mgr
        .with_bfd_reload(reload_tx)
        .with_readiness_queries(readiness_rx)
        .with_operator_queries(operator_rx);
    let coupling = mgr.bfd_coupling.as_mut().unwrap();
    coupling.pending = Some(HashMap::from([(peer, bfd_params(peer, true))]));
    coupling.reloading = true;
    let commit = tokio::spawn(async move { mgr.commit_bfd_reload(None).await });
    let command = reload_rx.recv().await.unwrap(); // Hold the actor acknowledgement.
    let (reply, ping) = oneshot::channel();
    readiness_tx
        .send(PeerManagerReadinessQuery::Ping { reply })
        .await
        .unwrap();
    let (reply, read) = oneshot::channel();
    operator_tx
        .send(
            PeerManagerOperatorQuery::HasPeerAddress {
                address: peer,
                reply,
            }
            .into(),
        )
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_millis(250), ping)
        .await
        .unwrap()
        .unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(250), read)
            .await
            .unwrap()
            .unwrap()
    );
    assert!(
        !commit.is_finished(),
        "reads must complete while actor acknowledgement remains held"
    );
    command.reply.send(vec![down_ack(peer)]).unwrap();
    commit.await.unwrap().unwrap();
}

#[tokio::test]
async fn bfd_reload_strict_relaxation_preserves_failure_pending_during_commit() {
    assert_bfd_relaxation_ack(rustbgpd_bfd::SessionState::Up, true).await;
}

#[tokio::test]
async fn bfd_reload_strict_relaxation_releases_a_handshake_timeout_in_the_ack() {
    assert_bfd_relaxation_ack(rustbgpd_bfd::SessionState::Init, false).await;
}

async fn assert_bfd_relaxation_ack(previous: rustbgpd_bfd::SessionState, withheld: bool) {
    let peer: IpAddr = "10.0.0.2".parse().unwrap();
    let counters = Arc::new(BfdCouplingCounters::default());
    let (mut mgr, _) = coupled_mgr(peer, true, fake_bfd_peer_handle(counters.clone()));
    mgr.mark_bfd_withheld(peer);
    let (reload_tx, mut reload_rx) = mpsc::channel::<crate::bfd_runtime::BfdReloadCommand>(1);
    mgr = mgr.with_bfd_reload(reload_tx);
    let actor = tokio::spawn(async move {
        // The normal receive loop never saw this edge; the commit reply carries it.
        let ack = crate::bfd_runtime::BfdStateChange {
            previous: Some(previous),
            ..down(peer)
        };
        reload_rx
            .recv()
            .await
            .unwrap()
            .reply
            .send(vec![ack])
            .unwrap();
    });
    let coupling = mgr.bfd_coupling.as_mut().unwrap();
    coupling.pending = Some(HashMap::from([(peer, bfd_params(peer, false))]));
    coupling.reloading = true;
    mgr.commit_bfd_reload(None).await.unwrap();
    assert_eq!(mgr.bfd_withholding(&peer), withheld);
    if !withheld {
        wait_counter(&counters.start, 1).await;
    }
    assert_eq!(counters.start.load(Ordering::SeqCst), u32::from(!withheld));
    actor.await.unwrap();
}

#[tokio::test]
async fn bfd_reload_unchanged_strict_replacement_waits_for_actor_ack() {
    let peer: IpAddr = "10.0.0.2".parse().unwrap();
    let counters = Arc::new(BfdCouplingCounters::default());
    let (mut mgr, _) = coupled_mgr(peer, true, fake_bfd_peer_handle(counters.clone()));
    // Replacing only the BGP transport withholds the new peer even though its
    // BFD session parameters and incarnation have not changed.
    mgr.mark_bfd_withheld(peer);
    let (reload_tx, mut reload_rx) = mpsc::channel::<crate::bfd_runtime::BfdReloadCommand>(1);
    mgr = mgr.with_bfd_reload(reload_tx);
    let coupling = mgr.bfd_coupling.as_mut().unwrap();
    coupling.pending = Some(coupling.configured.clone());
    coupling.reloading = true;
    let commit = tokio::spawn(async move {
        let result = mgr.commit_bfd_reload(None).await;
        (mgr, result)
    });
    let command = tokio::time::timeout(Duration::from_millis(250), reload_rx.recv())
        .await
        .expect("unchanged BFD members still require actor acknowledgement")
        .expect("reload command");
    assert!(!commit.is_finished());
    assert_eq!(counters.start.load(Ordering::SeqCst), 0);
    command.reply.send(vec![up_ack(peer)]).unwrap();
    let (mgr, result) = commit.await.unwrap();
    result.unwrap();
    wait_counter(&counters.start, 1).await;
    assert!(!mgr.bfd_withholding(&peer));
}

#[tokio::test]
async fn bfd_reload_unchanged_members_reject_dead_actor() {
    let peer: IpAddr = "10.0.0.2".parse().unwrap();
    for strict in [false, true] {
        let counters = Arc::new(BfdCouplingCounters::default());
        let (mut mgr, _) = coupled_mgr(peer, strict, fake_bfd_peer_handle(counters.clone()));
        if strict {
            mgr.mark_bfd_withheld(peer);
        }
        let (reload_tx, reload_rx) = mpsc::channel::<crate::bfd_runtime::BfdReloadCommand>(1);
        drop(reload_rx);
        mgr = mgr.with_bfd_reload(reload_tx);
        let coupling = mgr.bfd_coupling.as_mut().unwrap();
        coupling.pending = Some(coupling.configured.clone());
        coupling.reloading = true;
        assert!(
            mgr.commit_bfd_reload(None)
                .await
                .unwrap_err()
                .contains("BFD actor stopped before reload")
        );
        assert_eq!(mgr.bfd_withholding(&peer), strict);
        assert_eq!(counters.start.load(Ordering::SeqCst), 0);
    }
}

#[tokio::test(start_paused = true)]
async fn bfd_reload_ack_budget_excludes_admitted_operator_read_time() {
    let peer: IpAddr = "10.0.0.2".parse().unwrap();
    let (commands, mut commands_rx) = mpsc::channel(4);
    let (state_queries, mut state_queries_rx) = mpsc::channel(1);
    let session = tokio::spawn(async move {
        while let Some(command) = commands_rx.recv().await {
            if let PeerCommand::QueryState { reply } = command {
                state_queries.send(reply).await.unwrap();
            }
        }
        Ok(())
    });
    let (mut mgr, _) = coupled_mgr(peer, false, PeerHandle::from_parts(commands, session));
    let (reload_tx, mut reload_rx) = mpsc::channel::<crate::bfd_runtime::BfdReloadCommand>(1);
    let (operator_tx, operator_rx) = mpsc::channel(1);
    mgr = mgr
        .with_bfd_reload(reload_tx)
        .with_operator_queries(operator_rx);
    let coupling = mgr.bfd_coupling.as_mut().unwrap();
    coupling.pending = Some(coupling.configured.clone());
    coupling.reloading = true;
    let commit = tokio::spawn(async move { mgr.commit_bfd_reload(None).await });
    let command = reload_rx.recv().await.unwrap();
    tokio::time::advance(Duration::from_millis(4_950)).await;
    let (reply, read) = oneshot::channel();
    operator_tx
        .send(
            PeerManagerOperatorQuery::GetPeerState {
                peer: key(peer),
                reply,
            }
            .into(),
        )
        .await
        .unwrap();
    let state_reply = state_queries_rx.recv().await.unwrap();
    // Cross the wall-clock 5 s limit while the admitted read still has
    // 25 ms remaining in its independent 100 ms session-query budget.
    tokio::time::advance(Duration::from_millis(75)).await;
    state_reply
        .send(policy_test_peer_state(peer, SessionState::Established))
        .unwrap();
    read.await.unwrap().unwrap();
    for _ in 0..3 {
        tokio::task::yield_now().await;
    }
    assert!(
        !commit.is_finished(),
        "operator servicing must not consume the actor acknowledgement budget"
    );
    command.reply.send(vec![down_ack(peer)]).unwrap();
    commit.await.unwrap().unwrap();
}

#[tokio::test(start_paused = true)]
async fn bfd_reload_busy_peer_does_not_prevent_other_peers_coupling() {
    let busy: IpAddr = "10.0.0.2".parse().unwrap();
    let healthy: IpAddr = "10.0.0.3".parse().unwrap();
    for permits_bgp in [false, true] {
        let (commands, mut commands_rx) = mpsc::channel(1);
        commands.try_send(PeerCommand::Start).unwrap();
        let task = tokio::spawn(std::future::pending());
        let (mut mgr, _) = coupled_mgr(busy, permits_bgp, PeerHandle::from_parts(commands, task));
        let counters = Arc::new(BfdCouplingCounters::default());
        insert_test_managed_peer(
            &mut mgr,
            healthy,
            fake_bfd_peer_handle(counters.clone()),
            false,
        );
        let coupling = mgr.bfd_coupling.as_mut().unwrap();
        coupling
            .configured
            .insert(healthy, bfd_params(healthy, permits_bgp));
        coupling.pending = Some(HashMap::from([
            (busy, bfd_params(busy, true)),
            (healthy, bfd_params(healthy, true)),
        ]));
        coupling.reloading = true;
        if permits_bgp {
            mgr.mark_bfd_withheld(busy);
            mgr.mark_bfd_withheld(healthy);
        }
        let (reload_tx, mut reload_rx) = mpsc::channel::<crate::bfd_runtime::BfdReloadCommand>(1);
        mgr = mgr.with_bfd_reload(reload_tx);
        let actor = tokio::spawn(async move {
            let command = reload_rx.recv().await.unwrap();
            // Busy first proves a full queue does not prevent the remaining
            // peer from receiving its lifecycle command.
            command
                .reply
                .send(if permits_bgp {
                    vec![up_ack(busy), up_ack(healthy)]
                } else {
                    vec![down_ack(busy), down_ack(healthy)]
                })
                .unwrap();
        });
        mgr.commit_bfd_reload(None)
            .await
            .expect("settled actor set remains accepted");
        assert!(mgr.bfd_withholding(&busy));
        assert!(!mgr.bfd_coupling.as_ref().unwrap().reloading);
        if permits_bgp {
            wait_counter(&counters.start, 1).await;
            assert!(!mgr.bfd_withholding(&healthy));
        } else {
            wait_counter(&counters.bfd_down, 1).await;
            assert!(mgr.bfd_withholding(&healthy));
        }
        actor.await.unwrap();
        assert!(matches!(commands_rx.recv().await, Some(PeerCommand::Start)));
        let (manager_tx, manager_rx) = mpsc::channel(4);
        mgr.rx = manager_rx;
        let manager = tokio::spawn(mgr.run());
        let retried = tokio::time::timeout(Duration::from_secs(1), commands_rx.recv())
            .await
            .expect("automatic retry deadline")
            .expect("automatic retry after queue drains");
        assert!(matches!(
            (&retried, permits_bgp),
            (PeerCommand::Start, true) | (PeerCommand::BfdDown, false)
        ));
        let (reply, ping) = oneshot::channel();
        manager_tx
            .send(PeerManagerCommand::Ping { reply })
            .await
            .unwrap();
        ping.await.unwrap();
        manager_tx.send(PeerManagerCommand::Shutdown).await.unwrap();
        manager.await.unwrap();
    }
}

#[tokio::test]
async fn bfd_reload_ack_applies_queued_genuine_down_before_returning() {
    let peer: IpAddr = "10.0.0.2".parse().unwrap();
    let counters = Arc::new(BfdCouplingCounters::default());
    let (mut mgr, _) = coupled_mgr(peer, false, fake_bfd_peer_handle(counters.clone()));
    let (reload_tx, mut reload_rx) = mpsc::channel::<crate::bfd_runtime::BfdReloadCommand>(1);
    mgr = mgr.with_bfd_reload(reload_tx);
    let coupling = mgr.bfd_coupling.as_mut().unwrap();
    coupling.pending = Some(coupling.configured.clone());
    coupling.reloading = true;
    let actor = tokio::spawn(async move {
        reload_rx
            .recv()
            .await
            .unwrap()
            .reply
            .send(vec![down(peer)])
            .unwrap();
    });
    mgr.commit_bfd_reload(None).await.unwrap();
    wait_counter(&counters.bfd_down, 1).await;
    assert!(mgr.bfd_withholding(&peer));
    // The normal notification remains queued too; consuming it later must
    // not enqueue a second stop after the acknowledgement handled the edge.
    mgr.handle_bfd_state_change(down(peer)).await;
    assert_eq!(counters.bfd_down.load(Ordering::SeqCst), 1);
    actor.await.unwrap();
}

// Exercise the permit transition too: a Start that has hit a full queue
// is no longer an initial strict hold.
async fn defer_permitted_start(mgr: &mut PeerManager, peer: IpAddr) {
    mgr.mark_bfd_withheld(peer);
    let commands = mgr.peers[&key(peer)].handle().commands_sender();
    let slots = commands
        .reserve_many(commands.max_capacity())
        .await
        .unwrap();
    mgr.handle_bfd_state_change(up_ack(peer)).await;
    assert!(mgr.bfd_retry_deadline().is_some());
    drop(slots);
}

#[tokio::test]
async fn bfd_retry_cancels_on_opposite_state_admin_and_replacement() {
    let peer: IpAddr = "10.0.0.2".parse().unwrap();
    for cancellation in ["down", "disable", "replacement", "bfd replacement"] {
        let counters = Arc::new(BfdCouplingCounters::default());
        let (mut mgr, _) = coupled_mgr(peer, true, fake_bfd_peer_handle(counters.clone()));
        defer_permitted_start(&mut mgr, peer).await;
        match cancellation {
            "down" => mgr.handle_bfd_state_change(down(peer)).await,
            "disable" => mgr.set_bfd_peer_disabled(peer, true),
            "replacement" => {
                let (handle, session_id, state) =
                    mgr.peers.remove(&key(peer)).unwrap().into_parts();
                mgr.peers
                    .insert(key(peer), ManagedPeer::new(handle, session_id + 1, state));
            }
            _ => {
                mgr.bfd_coupling
                    .as_mut()
                    .unwrap()
                    .configured
                    .get_mut(&peer)
                    .unwrap()
                    .revision += 1;
            }
        }
        mgr.retry_bfd_commands(None);
        tokio::task::yield_now().await;
        assert_eq!(counters.start.load(Ordering::SeqCst), 0, "{cancellation}");
        assert!(mgr.bfd_retry_deadline().is_none(), "{cancellation}");
        if cancellation != "disable" {
            assert!(
                mgr.bfd_withholding(&peer),
                "stale retry must not clear replacement/failure hold"
            );
        }
    }
}

#[tokio::test]
async fn bfd_retry_round_robin_reaches_peer_after_full_first_batch() {
    let first: IpAddr = "10.0.0.1".parse().unwrap();
    let (first_tx, first_rx) = mpsc::channel(1);
    first_tx.try_send(PeerCommand::Start).unwrap();
    let (mut mgr, _) = coupled_mgr(
        first,
        true,
        PeerHandle::from_parts(first_tx, tokio::spawn(std::future::pending())),
    );
    let mut full_queues = vec![first_rx];
    for suffix in 1..=32 {
        let peer = IpAddr::V4(Ipv4Addr::new(10, 0, 0, suffix));
        if suffix != 1 {
            let (commands, receiver) = mpsc::channel(1);
            commands.try_send(PeerCommand::Start).unwrap();
            full_queues.push(receiver);
            insert_test_managed_peer(
                &mut mgr,
                peer,
                PeerHandle::from_parts(commands, tokio::spawn(std::future::pending())),
                false,
            );
            mgr.bfd_coupling
                .as_mut()
                .unwrap()
                .configured
                .insert(peer, bfd_params(peer, true));
        }
        mgr.recheck_bfd_permission(peer);
        mgr.schedule_bfd_retry(peer, BfdIntent::Start);
    }
    let healthy = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 33));
    let counters = Arc::new(BfdCouplingCounters::default());
    insert_test_managed_peer(
        &mut mgr,
        healthy,
        fake_bfd_peer_handle(counters.clone()),
        false,
    );
    // A detached member still needs its previously failed Start retried.
    mgr.recheck_bfd_permission(healthy);
    mgr.schedule_bfd_retry(healthy, BfdIntent::Start);
    mgr.retry_bfd_commands(None);
    assert!(
        mgr.bfd_withholding(&healthy),
        "one turn is limited to 32 attempts"
    );
    mgr.retry_bfd_commands(None);
    wait_counter(&counters.start, 1).await;
    assert!(
        !mgr.bfd_withholding(&healthy),
        "permanently full first batch cannot starve later peers"
    );
    assert_eq!(full_queues.len(), 32);
}

#[tokio::test(start_paused = true)]
async fn bfd_busy_lifecycle_enqueue_defers_without_delaying_readiness() {
    let peer: IpAddr = "10.0.0.2".parse().unwrap();
    let (commands, _receiver) = mpsc::channel(1);
    commands.try_send(PeerCommand::Start).unwrap();
    let (mut mgr, _) = coupled_mgr(
        peer,
        false,
        PeerHandle::from_parts(commands, tokio::spawn(std::future::pending())),
    );
    let (reload_tx, mut reload_rx) = mpsc::channel::<crate::bfd_runtime::BfdReloadCommand>(1);
    let (readiness_tx, readiness_rx) = mpsc::channel(1);
    mgr = mgr
        .with_bfd_reload(reload_tx)
        .with_readiness_queries(readiness_rx);
    let coupling = mgr.bfd_coupling.as_mut().unwrap();
    coupling.pending = Some(HashMap::from([(peer, bfd_params(peer, true))]));
    coupling.reloading = true;
    let began = tokio::time::Instant::now();
    let commit = tokio::spawn(async move {
        mgr.commit_bfd_reload(None).await.unwrap();
        mgr
    });
    reload_rx
        .recv()
        .await
        .unwrap()
        .reply
        .send(vec![down_ack(peer)])
        .unwrap();
    let mut mgr = commit.await.unwrap();
    assert_eq!(
        began.elapsed(),
        Duration::ZERO,
        "full lifecycle queue must not delay the settled reload"
    );
    assert!(mgr.bfd_retry_deadline().is_some());
    let (manager_tx, manager_rx) = mpsc::channel(1);
    mgr.rx = manager_rx;
    let manager = tokio::spawn(mgr.run());
    let (reply, ping) = oneshot::channel();
    readiness_tx
        .send(PeerManagerReadinessQuery::Ping { reply })
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_millis(100), ping)
        .await
        .unwrap()
        .unwrap();
    manager_tx.send(PeerManagerCommand::Shutdown).await.unwrap();
    manager.await.unwrap();
}

#[tokio::test]
async fn bfd_retry_defers_to_queued_opposite_state() {
    let peer: IpAddr = "10.0.0.2".parse().unwrap();
    let counters = Arc::new(BfdCouplingCounters::default());
    let (mut mgr, _) = coupled_mgr(peer, true, fake_bfd_peer_handle(counters.clone()));
    defer_permitted_start(&mut mgr, peer).await;
    let (changes, mut events) = crate::bfd_runtime::state_change_channel();
    changes.send(down(peer));
    mgr.retry_bfd_commands(Some(&events));
    tokio::task::yield_now().await;
    assert_eq!(counters.start.load(Ordering::SeqCst), 0);
    assert!(mgr.bfd_withholding(&peer));
    mgr.handle_bfd_state_change(events.recv().await.unwrap())
        .await;
    mgr.retry_bfd_commands(Some(&events));
    wait_counter(&counters.bfd_down, 1).await;
    assert!(mgr.bfd_retry_deadline().is_none());
    assert_eq!(counters.start.load(Ordering::SeqCst), 0);
}

#[tokio::test(start_paused = true)]
async fn bfd_busy_strict_relaxation_retries_initial_start_unless_real_failure() {
    let peer: IpAddr = "10.0.0.2".parse().unwrap();
    for real_failure in [false, true] {
        let (commands, mut receiver) = mpsc::channel(1);
        commands.try_send(PeerCommand::Start).unwrap();
        let (mut mgr, _) = coupled_mgr(
            peer,
            true,
            PeerHandle::from_parts(commands, tokio::spawn(std::future::pending())),
        );
        mgr.mark_bfd_withheld(peer);
        let (reload_tx, mut reload_rx) = mpsc::channel::<crate::bfd_runtime::BfdReloadCommand>(1);
        mgr = mgr.with_bfd_reload(reload_tx);
        let coupling = mgr.bfd_coupling.as_mut().unwrap();
        coupling.pending = Some(HashMap::from([(peer, bfd_params(peer, false))]));
        coupling.reloading = true;
        let actor = tokio::spawn(async move {
            reload_rx
                .recv()
                .await
                .unwrap()
                .reply
                .send(vec![down_ack(peer)])
                .unwrap();
        });
        mgr.commit_bfd_reload(None).await.unwrap();
        actor.await.unwrap();
        // Neither a level ack nor a failed initial handshake revokes the
        // non-strict Start owed after the queue drains.
        mgr.handle_bfd_state_change(down_ack(peer)).await;
        mgr.handle_bfd_state_change(handshake_timeout(peer)).await;
        assert!(mgr.bfd_retry_deadline().is_some());
        if real_failure {
            mgr.handle_bfd_state_change(down(peer)).await;
        }
        assert!(matches!(receiver.recv().await, Some(PeerCommand::Start)));
        mgr.retry_bfd_commands(None);
        if real_failure {
            assert!(matches!(receiver.try_recv(), Ok(PeerCommand::BfdDown)));
            assert!(mgr.bfd_withholding(&peer));
        } else {
            assert!(matches!(receiver.try_recv(), Ok(PeerCommand::Start)));
            assert!(!mgr.bfd_withholding(&peer));
        }
    }
}

#[tokio::test(start_paused = true)]
async fn bfd_pending_stop_survives_bfd_revision_change_until_permitted() {
    let peer: IpAddr = "10.0.0.2".parse().unwrap();
    for permits_bgp in [false, true] {
        let (commands, mut receiver) = mpsc::channel(1);
        commands.try_send(PeerCommand::Start).unwrap();
        let (mut mgr, _) = coupled_mgr(
            peer,
            false,
            PeerHandle::from_parts(commands, tokio::spawn(std::future::pending())),
        );
        mgr.handle_bfd_state_change(down(peer)).await;
        assert!(mgr.bfd_retry_deadline().is_some());
        let mut replacement = bfd_params(peer, false);
        replacement.revision = 1;
        replacement.desired_min_tx_us = 500_000;
        let coupling = mgr.bfd_coupling.as_mut().unwrap();
        coupling.pending = Some(HashMap::from([(peer, replacement)]));
        coupling.reloading = true;
        let (reload_tx, mut reload_rx) = mpsc::channel::<crate::bfd_runtime::BfdReloadCommand>(1);
        mgr = mgr.with_bfd_reload(reload_tx);
        let actor = tokio::spawn(async move {
            let mut ack = if permits_bgp {
                up_ack(peer)
            } else {
                down_ack(peer)
            };
            ack.revision = 1;
            reload_rx
                .recv()
                .await
                .unwrap()
                .reply
                .send(vec![ack])
                .unwrap();
        });
        mgr.commit_bfd_reload(None).await.unwrap();
        actor.await.unwrap();
        assert!(matches!(receiver.recv().await, Some(PeerCommand::Start)));
        mgr.retry_bfd_commands(None);
        if permits_bgp {
            assert!(matches!(receiver.try_recv(), Ok(PeerCommand::Start)));
            assert!(!mgr.bfd_withholding(&peer));
        } else {
            assert!(matches!(receiver.try_recv(), Ok(PeerCommand::BfdDown)));
            assert!(mgr.bfd_withholding(&peer));
        }
    }
}

#[tokio::test(start_paused = true)]
async fn bfd_busy_down_up_down_retries_final_stop() {
    let peer: IpAddr = "10.0.0.2".parse().unwrap();
    let (commands, mut receiver) = mpsc::channel(1);
    commands.try_send(PeerCommand::Start).unwrap();
    let (mut mgr, _) = coupled_mgr(
        peer,
        false,
        PeerHandle::from_parts(commands, tokio::spawn(std::future::pending())),
    );
    mgr.handle_bfd_state_change(down(peer)).await;
    mgr.handle_bfd_state_change(up_ack(peer)).await;
    mgr.handle_bfd_state_change(down(peer)).await;
    assert!(matches!(receiver.recv().await, Some(PeerCommand::Start)));
    let deadline = mgr.bfd_retry_deadline().expect("final stop retry armed");
    let before_due = (deadline - tokio::time::Instant::now())
        .checked_sub(Duration::from_millis(1))
        .expect("retry must be scheduled in the future");
    tokio::time::advance(before_due).await;
    assert_eq!(mgr.serve_bfd_events(0).await, 0);
    assert!(
        receiver.try_recv().is_err(),
        "retry before its deadline bypassed the timer"
    );
    tokio::time::advance(Duration::from_millis(1)).await;
    assert_eq!(mgr.serve_bfd_events(0).await, 0);
    assert!(matches!(receiver.try_recv(), Ok(PeerCommand::BfdDown)));
    assert!(mgr.bfd_retry_deadline().is_none());
    assert!(mgr.bfd_withholding(&peer));
}

/// Load-bearing strict-BFD expiry proof: a hold-down that expires while
/// strict BFD withholds BGP clears the latch without a Start, so the latch
/// gauge must read 0 even though no restart was attempted. Removing the
/// publish in the BFD-withhold branch leaves it at 1.
#[tokio::test(start_paused = true)]
async fn strict_bfd_max_prefix_expiry_clears_latched_gauge_without_start() {
    let peer = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 95));
    let counters = Arc::new(BfdCouplingCounters::default());
    let (mut mgr, _desired) = coupled_mgr(peer, true, fake_bfd_peer_handle(counters.clone()));
    let managed = mgr.peers.get_mut(&key(peer)).unwrap();
    managed.enabled = false;
    managed.max_prefix_restart_seconds = Some(30);
    mgr.seed_peer_truth_metrics(&key(peer), false, &ImportLimits::default());
    assert!(mgr.install_max_prefix_latch(key(peer), 1, "max-prefix".to_string(), Some(30)));
    let latched = |mgr: &PeerManager| {
        peer_identity_gauge(&mgr.metrics, "bgp_max_prefix_latched", "10.0.0.95", "")
    };
    assert_eq!(latched(&mgr), Some(1.0));

    tokio::time::advance(Duration::from_secs(30)).await;
    mgr.handle_due_max_prefix_restarts().await;

    assert!(!mgr.max_prefix_latches.contains_key(&key(peer)));
    assert!(mgr.bfd_withholding(&peer), "BGP waits for BFD Up");
    assert_eq!(counters.start.load(Ordering::SeqCst), 0);
    assert_eq!(latched(&mgr), Some(0.0));
    assert_eq!(
        peer_identity_gauge(&mgr.metrics, "bgp_peer_admin_enabled", "10.0.0.95", ""),
        Some(1.0)
    );
}

/// Exercise the real startup registration operation, including disabled peers
/// retained by max-prefix latches. Only genuine admin changes need an immediate
/// publication; the final resync must still release newly registered strict peers.
#[tokio::test]
async fn configured_bfd_registration_batches_redundant_publications() {
    let peers: Vec<_> = (1..=12)
        .map(|host| IpAddr::V4(Ipv4Addr::new(127, 24, 0, host)))
        .collect();
    let configured: HashMap<_, _> = peers.iter().map(|&p| (p, bfd_params(p, true))).collect();
    let mut expected = configured.clone();
    let (desired_tx, mut desired) = watch::channel(crate::bfd_runtime::BfdRuntimeConfig::default());
    let (_state_tx, state_rx) = crate::bfd_runtime::state_change_channel();
    let mut mgr = test_peer_manager().with_bfd_coupling(desired_tx, state_rx, configured);
    mgr.republish_bfd_desired();
    assert_eq!(desired.borrow().sessions.len(), peers.len());
    assert!(desired.borrow().sessions.iter().all(|p| p.enabled));
    // An actor acknowledgement before registration cannot release later holds.
    mgr.handle_bfd_state_change(up_ack(peers[0])).await;
    for &peer in &peers[10..] {
        mgr.install_max_prefix_latch(key(peer), 1, "max-prefix".into(), None);
        expected.get_mut(&peer).unwrap().enabled = false;
    }
    mgr.add_configured_peers(peers.iter().map(|&p| make_config(p, 65002)).collect())
        .await
        .unwrap();
    assert_eq!(
        mgr.bfd_coupling.as_ref().unwrap().desired_publications,
        4,
        "initial + two actual disable transitions + one final registration resync"
    );
    let actual: HashMap<_, _> = desired
        .borrow()
        .sessions
        .iter()
        .cloned()
        .map(|p| (p.peer, p))
        .collect();
    assert_eq!(actual, expected);
    for (index, peer) in peers.iter().enumerate() {
        assert_eq!(mgr.peers.get(&key(*peer)).unwrap().enabled, index < 10);
        assert_eq!(mgr.bfd_withholding(peer), index < 10);
    }
    mgr.handle_bfd_state_change(up_ack(peers[0])).await;
    assert!(!mgr.bfd_withholding(&peers[0]));
    // Repeated enable outside registration still needs a fresh actor ack.
    desired.borrow_and_update();
    mgr.enable_peer(key(peers[0])).await.unwrap();
    assert!(desired.has_changed().unwrap());
    assert!(mgr.bfd_withholding(&peers[0]));
    mgr.handle_bfd_state_change(up_ack(peers[0])).await;
    assert!(!mgr.bfd_withholding(&peers[0]));
    // A disabled startup member ignores Up until explicitly enabled.
    let disabled = peers[10];
    mgr.handle_bfd_state_change(up_ack(disabled)).await;
    assert!(!mgr.peers.get(&key(disabled)).unwrap().enabled);
    mgr.enable_peer(key(disabled)).await.unwrap();
    assert!(mgr.bfd_withholding(&disabled));
    let disabled_revision = {
        let sessions = &desired.borrow().sessions;
        let session = sessions.iter().find(|p| p.peer == disabled).unwrap();
        assert!(session.enabled);
        session.revision
    };
    let mut disabled_up = up_ack(disabled);
    disabled_up.revision = disabled_revision;
    mgr.handle_bfd_state_change(disabled_up).await;
    assert!(!mgr.bfd_withholding(&disabled));
}

/// The manager's first publication must preserve the resolved administrative
/// state used to build the startup desired set, not enable every configured
/// session before `AddConfiguredPeers`.
#[tokio::test]
async fn startup_admin_down_neighbor_stays_off_in_the_first_publication() {
    let enabled_peer: IpAddr = "10.0.0.2".parse().unwrap();
    let disabled_peer: IpAddr = "10.0.0.3".parse().unwrap();
    let config: Config = toml::from_str(
        "[global]\nasn = 65001\nrouter_id = \"10.0.0.1\"\nlisten_port = 179\n\
         [global.telemetry]\nlog_format = \"json\"\n\
         [[bfd_profiles]]\nname = \"p\"\n\
         [peer_groups.down]\nadmin_down = true\n\
         [[neighbors]]\naddress = \"10.0.0.2\"\nremote_asn = 65002\n\
         bfd = { profile = \"p\" }\n\
         [[neighbors]]\naddress = \"10.0.0.3\"\nremote_asn = 65003\n\
         peer_group = \"down\"\nbfd = { profile = \"p\" }\n",
    )
    .unwrap();
    let startup = crate::bfd_runtime::BfdRuntimeConfig::from_config(&config).unwrap();
    let configured: HashMap<_, _> = startup
        .sessions
        .iter()
        .cloned()
        .map(|params| (params.peer, params))
        .collect();
    assert!(
        !configured[&disabled_peer].enabled,
        "the inherited admin_down neighbor is resolved off"
    );
    assert!(configured[&enabled_peer].enabled);

    let (desired_tx, mut desired) = watch::channel(startup);
    let (_state_tx, state_rx) = crate::bfd_runtime::state_change_channel();
    let mut mgr = test_peer_manager().with_bfd_coupling(desired_tx, state_rx, configured);
    mgr.republish_bfd_desired();
    let first = desired.borrow_and_update().clone();
    let by_peer: HashMap<_, _> = first
        .sessions
        .into_iter()
        .map(|params| (params.peer, params))
        .collect();
    assert!(!by_peer[&disabled_peer].enabled);
    assert!(by_peer[&enabled_peer].enabled);
}

#[tokio::test]
async fn configured_bfd_registration_partial_error_resyncs_and_ends_batch() {
    let first = IpAddr::V4(Ipv4Addr::new(127, 24, 1, 1));
    let later = IpAddr::V4(Ipv4Addr::new(127, 24, 1, 2));
    let configured = HashMap::from([
        (first, bfd_params(first, true)),
        (later, bfd_params(later, true)),
    ]);
    let (desired_tx, mut desired) = watch::channel(crate::bfd_runtime::BfdRuntimeConfig::default());
    let (_state_tx, state_rx) = crate::bfd_runtime::state_change_channel();
    let mut mgr = test_peer_manager().with_bfd_coupling(desired_tx, state_rx, configured);
    mgr.republish_bfd_desired();
    let original = desired.borrow_and_update().clone();
    let (index, error) = mgr
        .add_configured_peers(vec![
            make_config(first, 65002),
            make_config(first, 65002),
            make_config(later, 65002),
        ])
        .await
        .unwrap_err();
    assert_eq!(index, 1);
    assert!(matches!(
        error,
        rustbgpd_api::peer_types::PeerLifecycleError::AlreadyExists(_)
    ));
    assert!(!mgr.bfd_coupling.as_ref().unwrap().registering);
    assert_eq!(mgr.bfd_coupling.as_ref().unwrap().desired_publications, 2);
    assert_eq!(*desired.borrow(), original);
    assert!(
        desired.has_changed().unwrap(),
        "partial success still needs a fresh resync"
    );
    assert!(mgr.bfd_withholding(&first));
    assert!(!mgr.peers.contains_key(&key(later)));
    desired.borrow_and_update();
    mgr.add_peer(make_config(later, 65002)).await.unwrap();
    assert!(
        desired.has_changed().unwrap(),
        "ordinary adds must no longer be batched"
    );
    assert!(mgr.bfd_withholding(&later));
}

#[tokio::test]
async fn bfd_registration_preserves_immediate_admin_transitions() {
    let peer = IpAddr::V4(Ipv4Addr::new(127, 24, 2, 1));
    let counters = Arc::new(BfdCouplingCounters::default());
    let (mut mgr, mut desired) = coupled_mgr(peer, true, fake_bfd_peer_handle(counters));
    mgr.republish_bfd_desired();
    desired.borrow_and_update();
    mgr.bfd_coupling.as_mut().unwrap().registering = true;
    mgr.mark_bfd_withheld(peer);
    mgr.set_bfd_peer_disabled(peer, true);
    assert!(
        desired.has_changed().unwrap(),
        "a real disable cannot wait for batch end"
    );
    assert!(!desired.borrow_and_update().sessions[0].enabled);
    assert!(
        !mgr.bfd_withholding(&peer),
        "disable clears the previous hold immediately"
    );
    mgr.set_bfd_peer_disabled(peer, false);
    assert!(
        desired.has_changed().unwrap(),
        "a real re-enable cannot wait for batch end"
    );
    assert!(desired.borrow_and_update().sessions[0].enabled);
    mgr.set_bfd_peer_disabled(peer, false);
    assert!(
        !desired.has_changed().unwrap(),
        "unchanged registration membership is redundant"
    );
    mgr.bfd_coupling.as_mut().unwrap().registering = false;
    mgr.republish_bfd_desired();
}

#[tokio::test]
async fn bfd_registration_preserves_disabled_delete_and_readd() {
    let peer = IpAddr::V4(Ipv4Addr::new(127, 24, 3, 1));
    let configured = HashMap::from([(peer, bfd_params(peer, true))]);
    let (desired_tx, desired) = watch::channel(crate::bfd_runtime::BfdRuntimeConfig::default());
    let (_state_tx, state_rx) = crate::bfd_runtime::state_change_channel();
    let mut mgr = test_peer_manager().with_bfd_coupling(desired_tx, state_rx, configured);
    mgr.republish_bfd_desired();
    mgr.add_configured_peers(vec![make_config(peer, 65002)])
        .await
        .unwrap();
    mgr.disable_peer(key(peer), None).await.unwrap();
    assert!(!desired.borrow().sessions[0].enabled);
    assert!(!mgr.bfd_withholding(&peer));
    mgr.delete_peer(key(peer), false).await.unwrap();
    assert!(!desired.borrow().sessions[0].enabled);
    mgr.add_peer_with_admin_state(make_config(peer, 65002), false)
        .await
        .unwrap();
    assert!(!mgr.peers.get(&key(peer)).unwrap().enabled);
    assert!(!desired.borrow().sessions[0].enabled);
    assert!(!mgr.bfd_withholding(&peer));
    mgr.delete_peer(key(peer), false).await.unwrap();
    mgr.add_peer(make_config(peer, 65002)).await.unwrap();
    let readded_revision = {
        let session = &desired.borrow().sessions[0];
        assert!(session.enabled);
        session.revision
    };
    assert!(mgr.bfd_withholding(&peer));
    let mut readded_up = up_ack(peer);
    readded_up.revision = readded_revision;
    mgr.handle_bfd_state_change(readded_up).await;
    assert!(!mgr.bfd_withholding(&peer));
}

/// A link-local BFD peer on `interface` at scope 4 (revision 3), the link
/// monitor reporting `eth1` at index 9, and a fake BFD actor that answers
/// the next reload with `state` at whatever revision it was asked for.
fn link_local_bfd_mgr(
    interface: &str,
    strict: bool,
    handle: PeerHandle,
) -> (
    PeerManager,
    watch::Receiver<crate::bfd_runtime::BfdRuntimeConfig>,
    mpsc::Receiver<crate::bfd_runtime::BfdReloadCommand>,
) {
    let peer: IpAddr = "fe80::2".parse().unwrap();
    let mut mgr = test_peer_manager();
    let (_key, tx) =
        super::link_failover::insert_recreated_link_local_peer(&mut mgr, interface, handle);
    std::mem::forget(tx);
    let mut params = bfd_params(IpAddr::V4("192.0.2.9".parse().unwrap()), strict);
    params.peer = peer;
    params.peer_interface = interface.to_owned();
    params.scope_id = Some(4);
    params.destination = crate::bfd_runtime::bfd_destination(peer, Some(4), false).unwrap();
    params.revision = 3;
    let configured = HashMap::from([(peer, params)]);
    let (desired_tx, mut desired_rx) =
        watch::channel(crate::bfd_runtime::BfdRuntimeConfig::default());
    let (_state_tx, state_rx) = crate::bfd_runtime::state_change_channel();
    let (reload_tx, reload_rx) = mpsc::channel::<crate::bfd_runtime::BfdReloadCommand>(1);
    let mgr = mgr
        .with_bfd_coupling(desired_tx, state_rx, configured)
        .with_bfd_reload(reload_tx);
    desired_rx.mark_unchanged();
    (mgr, desired_rx, reload_rx)
}

/// Answer one reload with `state` for every desired session at its revision.
fn answer_reload(
    mut reload_rx: mpsc::Receiver<crate::bfd_runtime::BfdReloadCommand>,
    state: rustbgpd_bfd::SessionState,
) -> tokio::task::JoinHandle<Option<crate::bfd_runtime::BfdRuntimeConfig>> {
    tokio::spawn(async move {
        let command = reload_rx.recv().await?;
        let acks = command
            .desired
            .sessions
            .iter()
            .filter(|params| params.enabled)
            .map(|params| {
                let mut ack = if state == rustbgpd_bfd::SessionState::Up {
                    up_ack(params.peer)
                } else {
                    down_ack(params.peer)
                };
                ack.revision = params.revision;
                ack
            })
            .collect();
        command.reply.send(acks).unwrap();
        Some(command.desired)
    })
}

#[tokio::test]
async fn removing_strict_bfd_keeps_the_already_queued_start() {
    let peer = "fe80::2".parse().unwrap();
    let (tx, mut commands) = mpsc::channel(2);
    let handle = PeerHandle::from_parts(tx, tokio::spawn(std::future::pending()));
    let (mut mgr, _desired, reload) = link_local_bfd_mgr("eth1", true, handle);
    mgr.mark_bfd_withheld(peer);
    let owner = Arc::new(());
    let mut permit = up(peer);
    permit.revision = 3;
    permit.scope_permit = Some(rustbgpd_transport::link::BfdPermit::new(&owner));
    mgr.handle_bfd_state_change(permit).await;
    assert!(!mgr.bfd_withholding(&peer));

    let coupling = mgr.bfd_coupling.as_mut().unwrap();
    coupling.pending = Some(HashMap::new());
    coupling.reloading = true;
    drop(owner);
    let actor = answer_reload(reload, rustbgpd_bfd::SessionState::Down);
    mgr.commit_bfd_reload(None).await.unwrap();
    actor.await.unwrap().unwrap();
    assert!(matches!(commands.try_recv(), Ok(PeerCommand::Start)));
    assert!(
        commands.try_recv().is_err(),
        "no duplicate start on relaxation"
    );
    assert!(!mgr.bfd_withholding(&peer));
}

#[tokio::test]
async fn unchanged_enable_keeps_a_full_mailbox_start_held_until_fresh_ack() {
    let peer = "fe80::2".parse().unwrap();
    let (tx, mut commands) = mpsc::channel(1);
    tx.try_send(PeerCommand::Start).unwrap();
    let handle = PeerHandle::from_parts(tx, tokio::spawn(std::future::pending()));
    let (mut mgr, _desired, _reload) = link_local_bfd_mgr("eth1", true, handle);
    mgr.mark_bfd_withheld(peer);
    let owner = Arc::new(());
    let mut permit = up(peer);
    permit.revision = 3;
    permit.scope_permit = Some(rustbgpd_transport::link::BfdPermit::new(&owner));
    mgr.handle_bfd_state_change(permit.clone()).await;
    assert!(mgr.bfd_retry_deadline().is_some());

    mgr.enable_peer(PeerKey::new(peer, Some("eth1".into()), None))
        .await
        .unwrap();
    assert!(matches!(commands.try_recv(), Ok(PeerCommand::Start)));
    mgr.retry_bfd_commands(None);
    assert!(commands.try_recv().is_err(), "retry bypassed the recheck");
    assert!(mgr.bfd_withholding(&peer));
    mgr.handle_bfd_state_change(crate::bfd_runtime::BfdStateChange {
        scope_permit: None,
        previous: None,
        ..permit.clone()
    })
    .await;
    assert!(mgr.bfd_withholding(&peer), "a scoped ack needs a permit");
    permit.previous = None;
    mgr.handle_bfd_state_change(permit).await;
    assert!(!mgr.bfd_withholding(&peer));
    assert!(matches!(commands.try_recv(), Ok(PeerCommand::Start)));
}

/// BFD permitted the peer, failed and permitted it again while the session's
/// queue was full. An enable then replaces the second `Start`, so the first
/// one is still in the queue when BFD fails again and must be undone.
#[tokio::test]
async fn enable_does_not_hide_a_bfd_down_the_session_never_got() {
    let peer: IpAddr = "10.0.0.2".parse().unwrap();
    let (tx, mut commands) = mpsc::channel(1);
    let handle = PeerHandle::from_parts(tx, tokio::spawn(std::future::pending()));
    let (mut mgr, _desired) = coupled_mgr(peer, true, handle);
    mgr.mark_bfd_withheld(peer);
    for change in [up(peer), down(peer), up(peer)] {
        mgr.handle_bfd_state_change(change).await;
    }
    mgr.enable_peer(key(peer)).await.unwrap();
    assert!(matches!(commands.try_recv(), Ok(PeerCommand::Start)));
    mgr.handle_bfd_state_change(down(peer)).await;
    assert!(mgr.bfd_withholding(&peer));
    assert!(matches!(commands.try_recv(), Ok(PeerCommand::BfdDown)));
}

#[tokio::test]
async fn strict_inbound_needs_permission_on_the_arrival_scope() {
    // The transport can see a new snapshot before the manager selects its
    // link-change arm. BFD has permitted only the old scope at that point.
    let peer: IpAddr = "fe80::2".parse().unwrap();
    for (strict, current, retire) in [
        (true, 4, false),
        (false, 9, false),
        (true, 9, false),
        (true, 4, true),
    ] {
        let (mut mgr, _desired, reload) = link_local_bfd_mgr(
            "eth1",
            strict,
            acking_policy_handle(peer, SessionState::Idle),
        );
        mgr.next_session_id = 2;
        let key = PeerKey::new(peer, Some("eth1".into()), None);
        let (links, rx) = watch::channel(super::link_failover::snapshot_with("eth1", 4));
        mgr = mgr.with_link_failover(rx);
        let feed = mgr.link_state_feed(true);
        mgr.peers.get_mut(&key).unwrap().transport_config.link_state = feed;
        if strict {
            mgr.mark_bfd_withheld(peer);
        }
        let mut owner = Some(Arc::new(()));
        let mut permit = up(peer);
        permit.revision = 3;
        permit.scope_permit = owner.as_ref().map(rustbgpd_transport::link::BfdPermit::new);
        mgr.handle_bfd_state_change(permit).await;
        assert!(!mgr.bfd_withholding(&peer));

        links.send_replace(super::link_failover::snapshot_with("eth1", current));
        let arrival = format!("[fe80::2%{current}]:40000").parse().unwrap();
        let actor = answer_reload(reload, rustbgpd_bfd::SessionState::Down);
        let (server, mut client) = super::inbound_admission::localhost_inbound_stream().await;
        if retire {
            let (entered, waiting) = oneshot::channel();
            let (release, resume) = oneshot::channel();
            mgr.test_retirement_hold = Some((entered, resume));
            let revoke = async {
                waiting.await.unwrap();
                drop(owner.take());
                release.send(()).unwrap();
            };
            tokio::time::timeout(Duration::from_secs(2), async {
                tokio::join!(mgr.handle_inbound(server, arrival, None, None), revoke);
            })
            .await
            .unwrap();
        } else {
            mgr.handle_inbound(server, arrival, None, None).await;
        }
        actor.abort();
        let mut buf = BytesMut::new();
        let n = tokio::time::timeout(Duration::from_secs(2), client.read_buf(&mut buf))
            .await
            .expect("the arrival must receive OPEN or EOF")
            .unwrap();
        let opened = if n == 0 {
            false
        } else {
            let msg = tokio::time::timeout(
                Duration::from_secs(2),
                super::collision::read_bgp_message(&mut client, &mut buf),
            )
            .await
            .unwrap();
            matches!(msg, Message::Open(_))
        };
        assert_eq!(
            opened,
            !strict || (current == 4 && !retire),
            "strict={strict}, BFD Up on 4, arrival on {current}, retired={retire}"
        );
    }
}

#[cfg(target_os = "linux")]
impl PeerManager {
    fn test_scoped_bfd_manager(
        params: crate::bfd_runtime::BfdSessionParams,
        links: watch::Receiver<Arc<rustbgpd_transport::LinkSnapshot>>,
        changes: crate::bfd_runtime::BfdStateChangeReceiver,
        handle: PeerHandle,
    ) -> Self {
        let peer = params.peer;
        let mut mgr = test_peer_manager().with_link_failover(links);
        let (key, _tx) = super::link_failover::insert_recreated_link_local_peer(
            &mut mgr,
            &params.peer_interface,
            handle,
        );
        let feed = mgr.link_state_feed(true);
        let transport = &mut mgr.peers.get_mut(&key).unwrap().transport_config;
        transport.link_state = feed;
        transport.peer_scope_id = params.scope_id;
        let (desired, _rx) = watch::channel(crate::bfd_runtime::BfdRuntimeConfig::default());
        mgr = mgr.with_bfd_coupling(desired, changes, HashMap::from([(peer, params)]));
        mgr.mark_bfd_withheld(peer);
        mgr
    }

    pub(crate) async fn test_dequeued_bfd_up<F: FnOnce()>(
        params: crate::bfd_runtime::BfdSessionParams,
        links: watch::Receiver<Arc<rustbgpd_transport::LinkSnapshot>>,
        changes: crate::bfd_runtime::BfdStateChangeReceiver,
        up: crate::bfd_runtime::BfdStateChange,
        retire: impl FnOnce() -> F,
    ) {
        let (tx, mut commands) = mpsc::channel(1);
        let handle = PeerHandle::from_parts(tx, tokio::spawn(std::future::pending()));
        let peer = params.peer;
        let mut mgr = Self::test_scoped_bfd_manager(params, links, changes, handle);
        // Leave a Start queued, then force the retry path too.
        mgr.handle_bfd_state_change(up.clone()).await;
        assert!(!mgr.bfd_withholding(&peer));
        mgr.mark_bfd_withheld(peer);
        mgr.handle_bfd_state_change(up.clone()).await;
        assert!(mgr.bfd_withholding(&peer));
        let publish = retire();
        assert!(matches!(commands.try_recv(), Ok(PeerCommand::Start)));
        assert!(!up.scope_permit.as_ref().unwrap().live());
        assert_eq!(mgr.serve_bfd_events(1).await, 0);
        mgr.retry_bfd_commands(None);
        assert!(commands.try_recv().is_err(), "retired retry issued Start");
        assert!(mgr.bfd_withholding(&peer));
        mgr.handle_bfd_state_change(up.clone()).await;
        assert!(
            commands.try_recv().is_err(),
            "retired Up issued Start before publication"
        );
        assert!(mgr.bfd_withholding(&peer));
        publish();
        mgr.handle_bfd_state_change(up.clone()).await;
        assert!(commands.try_recv().is_err(), "retired Up issued Start");
        assert!(mgr.bfd_withholding(&peer));
        assert_eq!(mgr.serve_bfd_events(1).await, 1);
        // The first Start got through. Retirement must stop that session
        // even though the second Start never found room. Leave the queue
        // empty so a stale ack cannot hide a Start behind the stop.
        let retired = commands.try_recv().unwrap();
        assert!(matches!(retired, PeerCommand::BfdDown), "{retired:?}");
        // A level ack from before retirement must also be harmless after
        // AdminDown is consumed but before the replacement is acknowledged.
        mgr.handle_bfd_state_change(crate::bfd_runtime::BfdStateChange {
            previous: None,
            ..up
        })
        .await;
        assert!(commands.try_recv().is_err(), "retired ack issued Start");
        assert!(mgr.bfd_retry_deadline().is_none());
        assert!(mgr.bfd_withholding(&peer));
    }

    pub(crate) async fn test_conflicting_bfd_scope(
        params: crate::bfd_runtime::BfdSessionParams,
        links: watch::Sender<Arc<rustbgpd_transport::LinkSnapshot>>,
        changes: crate::bfd_runtime::BfdStateChangeReceiver,
        mut actor: impl FnMut(
            Option<&crate::bfd_runtime::BfdRuntimeConfig>,
        ) -> Option<crate::bfd_runtime::BfdStateChange>,
    ) {
        let peer = params.peer;
        let scope = params.scope_id.unwrap();
        let (tx, mut reload) = mpsc::channel::<crate::bfd_runtime::BfdReloadCommand>(1);
        let mut mgr = Self::test_scoped_bfd_manager(
            params,
            links.subscribe(),
            changes,
            fake_bfd_peer_handle(Arc::default()),
        )
        .with_bfd_reload(tx);
        assert_eq!(mgr.serve_bfd_events(1).await, 1);
        for conflict in [true, false] {
            if !conflict {
                links.send_replace(super::link_failover::snapshot_with("lo", scope));
                mgr.handle_links_changed();
            }
            let reconcile = async {
                let command = tokio::time::timeout(Duration::from_secs(1), reload.recv())
                    .await
                    .unwrap()
                    .unwrap();
                let state = actor(Some(&command.desired));
                command.reply.send(state.into_iter().collect()).unwrap();
                command.desired
            };
            let ((), desired) = tokio::join!(mgr.run_due_bfd_scope_refresh(), reconcile);
            assert!(mgr.bfd_withholding(&peer));
            if conflict {
                tokio::time::advance(Duration::from_secs(1)).await;
                assert_eq!(
                    actor(None),
                    None,
                    "replacement retired on the next transmit"
                );
                assert!(desired.sessions[0].waits_for_interface());
                mgr.handle_links_changed();
                mgr.run_due_bfd_scope_refresh().await;
                assert!(reload.try_recv().is_err(), "still conflicting");
            } else {
                assert_eq!(desired.sessions[0].scope_id, Some(scope));
                assert!(desired.sessions[0].enabled);
            }
        }
    }

    pub(crate) async fn test_recover_bfd_scope(
        links: watch::Receiver<Arc<rustbgpd_transport::LinkSnapshot>>,
        retired: crate::bfd_runtime::BfdStateChange,
        reconcile: impl FnOnce(crate::bfd_runtime::BfdReloadCommand),
    ) {
        let peer = retired.peer;
        let (mut mgr, _desired, mut reload) =
            link_local_bfd_mgr("eth1", true, fake_bfd_peer_handle(Arc::default()));
        let key = PeerKey::new(peer, Some("eth1".into()), None);
        mgr = mgr.with_link_failover(links);
        let feed = mgr.link_state_feed(true);
        mgr.peers.get_mut(&key).unwrap().transport_config.link_state = feed;
        mgr.mark_bfd_withheld(peer);
        mgr.handle_links_changed();
        mgr.run_due_bfd_scope_refresh().await;
        let revision = retired.revision;
        mgr.handle_bfd_state_change(retired).await;
        let actor = async {
            let command = tokio::time::timeout(Duration::from_secs(1), reload.recv())
                .await
                .expect("replacement requested")
                .unwrap();
            reconcile(command);
        };
        tokio::join!(mgr.run_due_bfd_scope_refresh(), actor);
        let mut stale = up(peer);
        stale.revision = revision;
        mgr.handle_bfd_state_change(stale).await;
        assert!(mgr.bfd_withholding(&peer));
    }
}

#[tokio::test]
async fn coalesced_rename_rechecks_the_held_session_when_the_same_scope_returns() {
    let peer: IpAddr = "fe80::2".parse().unwrap();
    let interface = "rbgp-ll-retired";
    let key = PeerKey::new(peer, Some(interface.into()), None);
    let (mut mgr, _desired, reload) =
        link_local_bfd_mgr(interface, true, fake_bfd_peer_handle(Arc::default()));
    let (links, rx) = watch::channel(super::link_failover::snapshot_with(interface, 4));
    mgr = mgr.with_link_failover(rx);
    let feed = mgr.link_state_feed(true);
    mgr.peers.get_mut(&key).unwrap().transport_config.link_state = feed.clone();
    mgr.mark_bfd_withheld(peer);
    links.send_replace(super::link_failover::snapshot_with("other", 4));
    let mut late = up(peer);
    late.revision = 3;
    mgr.handle_bfd_state_change(late).await;
    assert!(mgr.bfd_withholding(&peer));

    // No new edge if the actor stayed Up. Only its new acknowledgement
    // with the original name back at index 4 can release this hold.
    links.send_replace(super::link_failover::snapshot_with(interface, 4));
    let actor = answer_reload(reload, rustbgpd_bfd::SessionState::Up);
    mgr.handle_links_changed();
    mgr.run_due_bfd_scope_refresh().await;
    assert!(!mgr.bfd_withholding(&peer));
    assert!(feed.bfd_permits_scope(4));
    assert!(!feed.bfd_permits_scope(9));
    assert_eq!(actor.await.unwrap().unwrap().sessions[0].scope_id, Some(4));
}

#[tokio::test]
async fn renamed_interface_cannot_keep_its_old_bfd_registration() {
    // A complete monitor snapshot positively identifies the old index as
    // another interface. It is not just missing from an incomplete dump.
    let peer: IpAddr = "fe80::2".parse().unwrap();
    let interface = "rbgp-ll-retired";
    let key = PeerKey::new(peer, Some(interface.into()), None);
    let counters = Arc::new(BfdCouplingCounters::default());
    let (mut mgr, desired, reload) =
        link_local_bfd_mgr(interface, true, fake_bfd_peer_handle(counters));
    let (links, rx) = watch::channel(super::link_failover::snapshot_with(interface, 4));
    mgr = mgr.with_link_failover(rx);
    let feed = mgr.link_state_feed(true);
    mgr.peers.get_mut(&key).unwrap().transport_config.link_state = feed.clone();
    mgr.mark_bfd_withheld(peer);
    mgr.republish_bfd_desired();
    assert!(desired.borrow().sessions[0].enabled);
    let actor = answer_reload(reload, rustbgpd_bfd::SessionState::Down);

    links.send_replace(super::link_failover::snapshot_with("other", 4));
    // The state-change arm can run before the manager consumes the link event.
    let mut late = up(peer);
    late.revision = 3;
    mgr.handle_bfd_state_change(late.clone()).await;
    assert!(
        mgr.bfd_withholding(&peer),
        "old Up released the strict hold"
    );
    assert!(!feed.bfd_permits_scope(4));

    mgr.handle_links_changed();
    mgr.run_due_bfd_scope_refresh().await;
    mgr.handle_bfd_state_change(late).await;
    mgr.republish_bfd_desired();
    let active = desired
        .borrow()
        .sessions
        .iter()
        .any(|session| session.enabled && session.peer == peer && session.scope_id == Some(4));
    let held = mgr.bfd_withholding(&peer);
    assert!(
        !active && held,
        "old scope 4 belongs to other: still sending={active}, strict BGP held={held}"
    );
    let retired = actor.await.unwrap().expect("retirement was acknowledged");
    assert!(retired.sessions[0].waits_for_interface());
    assert!(!retired.sessions[0].enabled);
    let waiting = retired.sessions[0].revision;
    assert_ne!(waiting, 3);
    assert!(!feed.bfd_permits_scope(4));

    // Reappearance is another acknowledged replacement, not permission to dial.
    let (reload_tx, reload_rx) = mpsc::channel(1);
    mgr = mgr.with_bfd_reload(reload_tx);
    let actor = answer_reload(reload_rx, rustbgpd_bfd::SessionState::Down);
    links.send_replace(super::link_failover::snapshot_with(interface, 9));
    mgr.handle_links_changed();
    mgr.run_due_bfd_scope_refresh().await;
    let replacement = actor.await.unwrap().expect("replacement acknowledged");
    let params = &replacement.sessions[0];
    assert!(params.enabled);
    assert_eq!(params.scope_id, Some(9));
    assert_ne!(params.revision, waiting);
    let mut stale = up(peer);
    stale.revision = 3;
    mgr.handle_bfd_state_change(stale).await;
    assert!(mgr.bfd_withholding(&peer));
    assert!(!feed.bfd_permits_scope(9));
    let mut fresh = up(peer);
    fresh.revision = params.revision;
    mgr.handle_bfd_state_change(fresh).await;
    assert!(!mgr.bfd_withholding(&peer));
    assert!(feed.bfd_permits_scope(9));
    assert!(!feed.bfd_permits_scope(4));
}

#[tokio::test]
async fn relaxing_or_removing_strict_bfd_unpins_an_already_running_transport() {
    let peer: IpAddr = "fe80::2".parse().unwrap();
    for remove in [false, true] {
        let (mut mgr, _desired, reload) =
            link_local_bfd_mgr("eth1", true, fake_bfd_peer_handle(Arc::default()));
        let key = PeerKey::new(peer, Some("eth1".into()), None);
        let mut config = mgr.peers[&key].transport_config.clone();
        mgr.mark_bfd_withheld(peer);
        let mut permit = up(peer);
        permit.revision = 3;
        mgr.handle_bfd_state_change(permit).await;
        assert!(!mgr.bfd_withholding(&peer));
        assert!(config.refresh_link_local_scope().is_err());
        let coupling = mgr.bfd_coupling.as_mut().unwrap();
        let mut next = coupling.configured.clone();
        if remove {
            next.clear();
        } else {
            next.get_mut(&peer).unwrap().strict = false;
        }
        coupling.pending = Some(next);
        coupling.reloading = true;
        let actor = answer_reload(reload, rustbgpd_bfd::SessionState::Down);
        mgr.commit_bfd_reload(None).await.unwrap();
        actor.await.unwrap().unwrap();
        assert_eq!(config.refresh_link_local_scope(), Ok(true));
        assert_eq!(config.peer_scope_id, Some(9));
    }
}

/// A recreated interface (same name, new index) moves the link-local BFD
/// session to the new scope under a fresh revision, through the same
/// acknowledged replacement a reload uses, on the link-state change and
/// independently of any TCP dial; a missing name changes nothing.
#[tokio::test]
async fn link_local_bfd_follows_a_recreated_interface() {
    let peer: IpAddr = "fe80::2".parse().unwrap();
    for (interface, moves) in [("eth1", true), ("rbgp-ll-missing0", false)] {
        let counters = Arc::new(BfdCouplingCounters::default());
        let (mut mgr, desired_rx, reload_rx) =
            link_local_bfd_mgr(interface, false, fake_bfd_peer_handle(counters));
        let actor = answer_reload(reload_rx, rustbgpd_bfd::SessionState::Up);

        mgr.handle_links_changed();
        mgr.run_due_bfd_scope_refresh().await;

        let session = &mgr.bfd_coupling.as_ref().unwrap().configured[&peer];
        if moves {
            let desired = actor
                .await
                .unwrap()
                .expect("the actor was asked to replace it");
            assert_eq!(desired.sessions[0].scope_id, Some(9));
            assert_eq!(session.scope_id, Some(9));
            assert_eq!(
                session.destination,
                crate::bfd_runtime::bfd_destination(peer, Some(9), false).unwrap()
            );
            assert_ne!(session.revision, 3, "a fresh revision replaces the session");
            assert_eq!(desired_rx.borrow().sessions[0].scope_id, Some(9));
        } else {
            actor.abort();
            assert_eq!(session.scope_id, Some(4));
            assert_eq!(session.revision, 3);
        }
    }
}

/// A link change handled by a wait inside the run loop's own reconcile work,
/// before the loop parks, still gets its BFD scope move: nothing else wakes
/// the loop (the link monitor is live, so there is no scope poll).
///
/// LOAD-BEARING: without another loop turn the refresh stays due and the
/// BFD session keeps its old scope until some unrelated event.
#[tokio::test(start_paused = true)]
async fn link_change_handled_during_a_reconcile_wait_moves_bfd_scope() {
    let counters = Arc::new(BfdCouplingCounters::default());
    let (mut mgr, _desired_rx, reload_rx) =
        link_local_bfd_mgr("eth1", false, fake_bfd_peer_handle(counters.clone()));
    let (links, link_rx) = watch::channel(super::link_failover::snapshot_with("eth1", 9));
    mgr = mgr.with_link_failover(link_rx);
    for managed in mgr.peers.values_mut() {
        managed.transport_config.fast_external_failover = true;
    }
    // Keep the loop's channels open, and close none it would wake for.
    let (_commands, command_rx) = mpsc::channel(4);
    mgr.rx = command_rx;
    mgr.internal_rx = None;
    let (rib_tx, mut rib_rx) = mpsc::channel(4);
    mgr.rib_tx = rib_tx;
    // The loop's first turn re-installs conditional advertisements and
    // waits for the RIB's reply.
    mgr.conditional_install_uncertain = true;
    mgr.conditional_reconcile_pending = true;
    let capture = super::wait_sites::conditional_capture().await;
    let actor = answer_reload(reload_rx, rustbgpd_bfd::SessionState::Up);
    let manager = tokio::spawn(mgr.run());

    let Some(RibUpdate::InstallConditionalAdvertisements { reply, .. }) = rib_rx.recv().await
    else {
        panic!("the reconcile asks the RIB first");
    };
    links
        .send(super::link_failover::snapshot_with("eth1", 9))
        .unwrap();
    wait_counter(&counters.check_links, 1).await;
    reply.send(capture).unwrap();

    let desired = tokio::time::timeout(Duration::from_secs(60), actor)
        .await
        .expect("the scope move runs without another wakeup")
        .unwrap()
        .expect("the actor was asked to replace the session");
    assert_eq!(desired.sessions[0].scope_id, Some(9));
    manager.abort();
}

/// An unheld strict peer whose interface is recreated is held again: its BGP
/// session is stopped and admission blocked until the replacement BFD
/// session is Up.
#[tokio::test]
async fn recreated_interface_holds_an_unheld_strict_peer_until_bfd_is_up() {
    let peer: IpAddr = "fe80::2".parse().unwrap();
    let counters = Arc::new(BfdCouplingCounters::default());
    let (mut mgr, _desired_rx, reload_rx) =
        link_local_bfd_mgr("eth1", true, fake_bfd_peer_handle(counters.clone()));
    assert!(!mgr.bfd_withholding(&peer), "starts unheld");
    let actor = answer_reload(reload_rx, rustbgpd_bfd::SessionState::Down);

    mgr.handle_links_changed();
    mgr.run_due_bfd_scope_refresh().await;
    tokio::time::timeout(Duration::from_secs(2), actor)
        .await
        .expect("the replacement goes through the acknowledged reload path")
        .unwrap();

    tokio::time::timeout(Duration::from_secs(2), wait_counter(&counters.bfd_down, 1))
        .await
        .expect("the strict peer's BGP session is stopped");
    assert!(
        mgr.bfd_withholding(&peer),
        "held until the replacement is Up"
    );
    let revision = mgr.bfd_coupling.as_ref().unwrap().configured[&peer].revision;
    let mut up = up(peer);
    up.revision = revision;
    mgr.handle_bfd_state_change(up).await;
    tokio::time::timeout(Duration::from_secs(2), wait_counter(&counters.start, 1))
        .await
        .expect("BFD Up admits BGP again");
    assert!(!mgr.bfd_withholding(&peer));
}

/// A stop that could not be delivered (full BGP command queue) survives the
/// replacement and is delivered once there is room.
#[tokio::test]
async fn recreated_interface_keeps_a_pending_stop_retry() {
    let peer: IpAddr = "fe80::2".parse().unwrap();
    let (commands, mut receiver) = mpsc::channel(1);
    commands.try_send(PeerCommand::Start).unwrap();
    let (mut mgr, _desired_rx, reload_rx) = link_local_bfd_mgr(
        "eth1",
        false,
        PeerHandle::from_parts(commands, tokio::spawn(std::future::pending())),
    );
    let mut genuine_down = down(peer);
    genuine_down.revision = 3;
    mgr.handle_bfd_state_change(genuine_down).await;
    assert!(
        mgr.bfd_retry_deadline().is_some(),
        "stop waits for queue space"
    );
    let actor = answer_reload(reload_rx, rustbgpd_bfd::SessionState::Down);

    mgr.handle_links_changed();
    mgr.run_due_bfd_scope_refresh().await;
    tokio::time::timeout(Duration::from_secs(2), actor)
        .await
        .expect("the replacement goes through the acknowledged reload path")
        .unwrap();

    assert!(matches!(receiver.recv().await, Some(PeerCommand::Start)));
    mgr.retry_bfd_commands(None);
    assert!(matches!(receiver.try_recv(), Ok(PeerCommand::BfdDown)));
    assert!(mgr.bfd_withholding(&peer));
}

/// A BFD actor that never acknowledges does not delay fast external
/// failover: the link change dispatches checks at once, and a full mailbox's
/// retry is still delivered while the BFD scope move waits.
#[tokio::test(start_paused = true)]
async fn link_checks_do_not_wait_for_a_bfd_scope_move() {
    let counters = Arc::new(BfdCouplingCounters::default());
    let (mut mgr, _desired_rx, mut reload_rx) =
        link_local_bfd_mgr("eth1", false, fake_bfd_peer_handle(counters));
    let (ready_tx, mut ready_rx) = mpsc::channel(8);
    mgr_insert_peer(&mut mgr, "10.0.1.2", ready_tx);
    let (busy_tx, mut busy_rx) = mpsc::channel(1);
    busy_tx.try_send(PeerCommand::Start).unwrap();
    mgr_insert_peer(&mut mgr, "10.0.1.3", busy_tx);

    mgr.handle_links_changed();
    assert!(
        matches!(ready_rx.try_recv(), Ok(PeerCommand::CheckLinks)),
        "checks go out before any BFD work"
    );
    let refresh = tokio::spawn(async move {
        mgr.run_due_bfd_scope_refresh().await;
        mgr
    });
    let withheld = reload_rx.recv().await.expect("the move asks the actor");
    assert!(matches!(busy_rx.try_recv(), Ok(PeerCommand::Start)));
    let retried = tokio::time::timeout(Duration::from_secs(1), busy_rx.recv())
        .await
        .expect("the full-mailbox retry is delivered while BFD waits");
    assert!(matches!(retried, Some(PeerCommand::CheckLinks)));
    assert!(
        !refresh.is_finished(),
        "the BFD acknowledgement is still withheld"
    );
    drop(withheld);
    refresh.await.unwrap();
}

fn mgr_insert_peer(mgr: &mut PeerManager, address: &str, commands: mpsc::Sender<PeerCommand>) {
    let handle = PeerHandle::from_parts(commands, tokio::spawn(std::future::pending()));
    insert_test_managed_peer_with_asn(mgr, address.parse().unwrap(), 65002, handle, false);
}

/// An unacknowledged move (lost acknowledgement, or the actor gone) fails
/// closed: the strict peer is held and stopped, the move stays marked, and
/// the retry settles it once the actor answers.
#[tokio::test]
async fn an_unacknowledged_bfd_scope_move_fences_strict_and_retries() {
    let peer: IpAddr = "fe80::2".parse().unwrap();
    for send_fails in [false, true] {
        let counters = Arc::new(BfdCouplingCounters::default());
        let (mut mgr, _desired_rx, mut reload_rx) =
            link_local_bfd_mgr("eth1", true, fake_bfd_peer_handle(counters.clone()));
        if send_fails {
            reload_rx.close();
        } else {
            tokio::spawn(async move {
                // Take the command and drop its reply: a lost acknowledgement.
                drop(reload_rx.recv().await);
                reload_rx
            });
        }
        mgr.handle_links_changed();
        mgr.run_due_bfd_scope_refresh().await;

        assert!(
            mgr.bfd_withholding(&peer),
            "send_fails={send_fails}: fenced"
        );
        tokio::time::timeout(Duration::from_secs(2), wait_counter(&counters.bfd_down, 1))
            .await
            .expect("the strict peer's BGP session is stopped");
        assert!(mgr.link_check.bfd_unsettled.contains(&peer));
        assert!(mgr.link_check.bfd_retry_at.is_some(), "a retry is armed");

        // The retry re-attempts the move even though the index no longer
        // differs from what is stored; an Up acknowledgement settles it.
        let (reload_tx, reload_rx) = mpsc::channel(1);
        mgr = mgr.with_bfd_reload(reload_tx);
        let actor = answer_reload(reload_rx, rustbgpd_bfd::SessionState::Up);
        mgr.bfd_scope_retry_due();
        mgr.run_due_bfd_scope_refresh().await;
        tokio::time::timeout(Duration::from_secs(2), actor)
            .await
            .expect("the retry goes through the acknowledged reload path")
            .unwrap();
        assert!(mgr.link_check.bfd_unsettled.is_empty());
        assert!(
            !mgr.bfd_withholding(&peer),
            "the Up acknowledgement releases it"
        );
    }
}

/// A pending stop survives an unacknowledged move too: it is re-keyed to the
/// replacement revision when the move is staged, so the retry still delivers.
#[tokio::test]
async fn a_pending_stop_survives_an_unacknowledged_bfd_scope_move() {
    let peer: IpAddr = "fe80::2".parse().unwrap();
    let (commands, mut receiver) = mpsc::channel(1);
    commands.try_send(PeerCommand::Start).unwrap();
    let (mut mgr, _desired_rx, mut reload_rx) = link_local_bfd_mgr(
        "eth1",
        false,
        PeerHandle::from_parts(commands, tokio::spawn(std::future::pending())),
    );
    let mut genuine_down = down(peer);
    genuine_down.revision = 3;
    mgr.handle_bfd_state_change(genuine_down).await;
    reload_rx.close();

    mgr.handle_links_changed();
    mgr.run_due_bfd_scope_refresh().await;

    assert!(matches!(receiver.recv().await, Some(PeerCommand::Start)));
    mgr.retry_bfd_commands(None);
    assert!(matches!(receiver.try_recv(), Ok(PeerCommand::BfdDown)));
}

/// A strict peer never admits BGP while its BFD scope move awaits the actor:
/// it is held and its BGP session stopped as soon as the move is staged, and
/// nothing starts it until the replacement's Up acknowledgement.
#[tokio::test(start_paused = true)]
async fn a_strict_peer_is_held_while_its_bfd_scope_move_awaits_the_actor() {
    let peer: IpAddr = "fe80::2".parse().unwrap();
    let counters = Arc::new(BfdCouplingCounters::default());
    let (mut mgr, _desired_rx, mut reload_rx) =
        link_local_bfd_mgr("eth1", true, fake_bfd_peer_handle(counters.clone()));
    assert!(!mgr.bfd_withholding(&peer), "starts admitted");

    mgr.handle_links_changed();
    let refresh = tokio::spawn(async move {
        mgr.run_due_bfd_scope_refresh().await;
        mgr
    });
    let command = reload_rx.recv().await.expect("the move asks the actor");
    tokio::time::timeout(Duration::from_secs(1), wait_counter(&counters.bfd_down, 1))
        .await
        .expect("held and stopped before the acknowledgement");
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(
        counters.start.load(Ordering::SeqCst),
        0,
        "nothing starts BGP while the acknowledgement is pending"
    );
    assert!(!refresh.is_finished(), "still waiting on the actor");

    let acks = command
        .desired
        .sessions
        .iter()
        .map(|params| {
            let mut ack = up_ack(params.peer);
            ack.revision = params.revision;
            ack
        })
        .collect();
    command.reply.send(acks).unwrap();
    let mgr = refresh.await.unwrap();
    tokio::time::timeout(Duration::from_secs(1), wait_counter(&counters.start, 1))
        .await
        .expect("the Up acknowledgement admits BGP");
    assert!(!mgr.bfd_withholding(&peer));
}

/// Without a link monitor nothing reports a recreated interface, so a
/// configured link-local BFD session is re-resolved by name on a timer,
/// through the same acknowledged refresh. A strict peer held on the old
/// index is released once BFD is Up on the new one.
#[tokio::test(start_paused = true)]
async fn without_a_link_monitor_a_strict_link_local_peer_follows_its_interface() {
    let peer: IpAddr = "fe80::2".parse().unwrap();
    let counters = Arc::new(BfdCouplingCounters::default());
    let mut mgr = test_peer_manager();
    // The kernel resolves `lo`; the session still points at a gone index.
    let key = PeerKey::new(peer, Some("lo".to_owned()), None);
    insert_test_managed_peer_for_key(
        &mut mgr,
        &key,
        65002,
        fake_bfd_peer_handle(counters.clone()),
        false,
    );
    let stale = 4242;
    let transport = &mut mgr.peers.get_mut(&key).unwrap().transport_config;
    transport.remote_addr = format!("[fe80::2%{stale}]:179").parse().unwrap();
    transport.peer_interface = Some("lo".to_owned());
    transport.peer_scope_id = Some(stale);
    let mut params = bfd_params(IpAddr::V4("192.0.2.9".parse().unwrap()), true);
    params.peer = peer;
    params.peer_interface = "lo".to_owned();
    params.scope_id = Some(stale);
    params.destination = crate::bfd_runtime::bfd_destination(peer, Some(stale), false).unwrap();
    params.revision = 3;
    let (desired_tx, _desired_rx) = watch::channel(crate::bfd_runtime::BfdRuntimeConfig::default());
    let (_state_tx, state_rx) = crate::bfd_runtime::state_change_channel();
    let (reload_tx, reload_rx) = mpsc::channel::<crate::bfd_runtime::BfdReloadCommand>(1);
    let mut mgr = mgr
        .with_bfd_coupling(desired_tx, state_rx, HashMap::from([(peer, params)]))
        .with_bfd_reload(reload_tx);
    mgr.mark_bfd_withheld(peer);
    let lo = nix::net::if_::if_nametoindex("lo").unwrap();
    let actor = answer_reload(reload_rx, rustbgpd_bfd::SessionState::Down);

    // Mutation-red: without the poll nothing ever re-resolves the scope.
    let due = mgr
        .bfd_scope_deadline()
        .expect("re-resolved on a timer without a monitor");
    tokio::time::sleep_until(due).await;
    mgr.bfd_scope_retry_due();
    mgr.run_due_bfd_scope_refresh().await;
    let desired = actor.await.unwrap().expect("the session was replaced");
    assert_eq!(desired.sessions[0].scope_id, Some(lo));
    assert!(mgr.bfd_withholding(&peer), "held until Up on the new index");

    let mut up = up(peer);
    up.revision = mgr.bfd_coupling.as_ref().unwrap().configured[&peer].revision;
    mgr.handle_bfd_state_change(up).await;
    tokio::time::timeout(Duration::from_secs(2), wait_counter(&counters.start, 1))
        .await
        .expect("BFD Up on the new index admits BGP");
    assert!(!mgr.bfd_withholding(&peer));
}

/// The kernel finds `lo` for `lo:1`, as it finds an interface by an
/// alternative name. A monitor that is right about that index is no conflict:
/// a strict session waiting for it to agree would be held for good.
#[tokio::test]
async fn a_strict_session_runs_on_an_interface_configured_by_another_name() {
    let peer: IpAddr = "fe80::2".parse().unwrap();
    let lo = nix::net::if_::if_nametoindex("lo:1").unwrap();
    let (mgr, _desired, reload) =
        link_local_bfd_mgr("lo:1", true, fake_bfd_peer_handle(Arc::default()));
    let (_links, rx) = watch::channel(super::link_failover::snapshot_with("lo", lo));
    let mut mgr = mgr.with_link_failover(rx);
    let feed = mgr.link_state_feed(true);
    let key = PeerKey::new(peer, Some("lo:1".into()), None);
    mgr.peers.get_mut(&key).unwrap().transport_config.link_state = feed.clone();
    mgr.mark_bfd_withheld(peer);

    let actor = answer_reload(reload, rustbgpd_bfd::SessionState::Up);
    mgr.handle_links_changed();
    mgr.run_due_bfd_scope_refresh().await;
    assert!(!mgr.bfd_withholding(&peer), "BFD is Up on the interface");
    assert!(feed.bfd_permits_scope(lo));
    actor.abort();
}

/// The link monitor reports changes itself: no timer runs while it does.
#[tokio::test]
async fn a_link_monitor_needs_no_bfd_scope_poll() {
    let counters = Arc::new(BfdCouplingCounters::default());
    let (mgr, _desired_rx, _reload_rx) =
        link_local_bfd_mgr("eth1", false, fake_bfd_peer_handle(counters));
    let (_monitor, links) = watch::channel(Arc::new(rustbgpd_transport::LinkSnapshot::default()));
    let mut mgr = mgr.with_link_failover(links);
    assert_eq!(mgr.bfd_scope_deadline(), None);
}

// ---------------------------------------------------------------------------
// Runtime neighbor create and delete keep the BFD membership in step with the
// configuration snapshot, as startup and SIGHUP do.
// ---------------------------------------------------------------------------

const RUNTIME_PEER: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 9));

/// A `strict-bfd` peer group running strict BFD on the `fast` profile, and
/// no neighbor yet.
fn strict_bfd_group_config() -> Config {
    let mut config = make_dynamic_manager_config();
    config.bfd_profiles.push(crate::config::BfdProfileConfig {
        name: "fast".to_string(),
        min_tx_interval: 300,
        min_rx_interval: 300,
        multiplier: 3,
    });
    config.peer_groups.insert(
        "strict-bfd".to_string(),
        crate::config::PeerGroupConfig {
            families: vec!["ipv4_unicast".to_string()],
            bfd: Some(crate::config::BfdConfig {
                profile: "fast".to_string(),
                enabled: true,
                strict: true,
                multihop: false,
            }),
            ..Default::default()
        },
    );
    config
}

/// The `bfd_session_up{peer}` value, or `None` when the series is absent.
fn bfd_session_up_gauge(metrics: &BgpMetrics, peer: &str) -> Option<i64> {
    use prometheus::Encoder;
    let mut text = Vec::new();
    prometheus::TextEncoder::new()
        .encode(&metrics.registry().gather(), &mut text)
        .unwrap();
    let needle = format!("bfd_session_up{{peer=\"{peer}\"}}");
    String::from_utf8(text)
        .unwrap()
        .lines()
        .find_map(|line| line.strip_prefix(needle.as_str()))
        .map(|value| value.trim().parse().unwrap())
}

fn runtime_neighbor(
    peer_group: Option<&str>,
    remote_asn: u32,
) -> Box<rustbgpd_api::peer_types::PresenceAwareNeighborCreate> {
    Box::new(rustbgpd_api::peer_types::PresenceAwareNeighborCreate {
        address: Some(RUNTIME_PEER),
        interface: None,
        remote_asn,
        remote_asn_mode: rustbgpd_api::peer_types::RemoteAsnMode::Numeric,
        description: None,
        peer_group: peer_group.map(str::to_string),
        local_address: None,
        local_asn: None,
        local_asn_mode: None,
        session_options: rustbgpd_transport::SessionOptions::default(),
        hold_time: None,
        min_hold_time: None,
        send_hold_time: None,
        max_prefixes: None,
        max_prefix_restart_seconds: None,
        remove_private_as: None,
        discard_path_attributes: None,
        local_role: None,
        families: None,
        required_families: None,
        route_server_client: None,
        per_client_best: None,
        strict_role: None,
        add_path: None,
    })
}

/// A neighbor created at runtime in a strict-BFD peer group runs its BFD
/// session, opening the socket family no startup neighbor needed, and its
/// BGP session is withheld until that session reports Up.
#[tokio::test]
async fn a_runtime_neighbor_in_a_strict_bfd_group_runs_bfd_and_is_withheld() {
    let mut lab = super::dynamic_bfd::lab(strict_bfd_group_config());
    lab.mgr.bfd_coupling.as_mut().unwrap().socket_preflight =
        Some(Ok(Some(crate::bfd_runtime::PreparedRuntime::default())));

    lab.mgr
        .runtime_create_peer(runtime_neighbor(Some("strict-bfd"), 65009))
        .await
        .unwrap();

    let member = lab
        .member(RUNTIME_PEER)
        .expect("the neighbor runs BFD")
        .clone();
    assert!(member.strict, "inherited strict mode");
    assert_eq!(
        lab.published(),
        [(RUNTIME_PEER, RUNTIME_PEER.to_string(), true)]
    );
    assert!(
        lab.applied.try_recv().is_ok(),
        "the socket family opened through the acknowledged commit"
    );
    assert!(
        lab.mgr.bfd_withholding(&RUNTIME_PEER),
        "strict BGP is withheld until BFD is Up"
    );
    // The family's acknowledgement arrived before the peer was added; it
    // must not reap the session's seeded Down gauge as a deletion's.
    assert_eq!(
        bfd_session_up_gauge(&lab.mgr.metrics, &RUNTIME_PEER.to_string()),
        Some(0),
        "a withheld strict neighbor reports its Down BFD session"
    );

    lab.mgr
        .handle_bfd_state_change(crate::bfd_runtime::BfdStateChange {
            scope_permit: None,
            revision: member.revision,
            peer: RUNTIME_PEER,
            state: rustbgpd_bfd::SessionState::Up,
            diagnostic: rustbgpd_bfd::Diagnostic::None,
            remote_admin_down: false,
            previous: Some(rustbgpd_bfd::SessionState::Init),
        })
        .await;
    assert!(!lab.mgr.bfd_withholding(&RUNTIME_PEER), "BFD Up admits BGP");
}

/// When the BFD actor does not acknowledge the socket family a runtime-created
/// neighbor needs, BFD is fenced and the restored snapshot cannot settle its
/// membership: the owned create settles as ambiguous, so the API fences later
/// mutations, never as a clean compensation.
#[tokio::test]
async fn a_lost_bfd_socket_acknowledgement_makes_a_runtime_create_ambiguous() {
    let mut lab = super::dynamic_bfd::lab(strict_bfd_group_config());
    lab.mgr.bfd_coupling.as_mut().unwrap().socket_preflight =
        Some(Ok(Some(crate::bfd_runtime::PreparedRuntime::default())));
    lab.drop_next_reply.store(true, Ordering::SeqCst);

    let outcome = lab
        .mgr
        .owned_runtime_create_peer(runtime_neighbor(Some("strict-bfd"), 65009))
        .await;

    assert!(
        matches!(
            outcome,
            rustbgpd_api::peer_types::OwnedNeighborMutationOutcome::CompensationAmbiguous(_)
        ),
        "a lost BFD acknowledgement is not a clean compensation"
    );
    assert!(
        lab.applied.try_recv().is_ok(),
        "the commit reached the actor"
    );
    assert!(
        lab.mgr.bfd_coupling.as_ref().unwrap().reloading,
        "BFD is fenced"
    );
    assert!(!lab.mgr.peers.contains_key(&key(RUNTIME_PEER)), "not added");
    assert!(
        lab.mgr.current_config.neighbors.is_empty(),
        "snapshot restored"
    );
}

/// A runtime create whose BFD session cannot be derived from the installed
/// snapshot is refused with the snapshot restored, never added ungated. The
/// seam stands in for an interface scope that vanishes between
/// `resolve_neighbor` and the membership derivation.
#[tokio::test]
async fn a_runtime_create_whose_bfd_session_cannot_be_derived_is_refused() {
    let mut lab = super::dynamic_bfd::lab(strict_bfd_group_config());
    lab.mgr.bfd_coupling.as_mut().unwrap().derivation_failure =
        Some("interface scope no longer resolves".into());

    let error = lab
        .mgr
        .runtime_create_peer(runtime_neighbor(Some("strict-bfd"), 65009))
        .await
        .expect_err("a strict neighbor without its BFD session is refused");

    assert!(
        matches!(
            error,
            rustbgpd_api::peer_types::PeerLifecycleError::Precondition(_)
        ),
        "{error:?}"
    );
    assert!(!lab.mgr.peers.contains_key(&key(RUNTIME_PEER)), "not added");
    assert!(lab.mgr.current_config.neighbors.is_empty());
    assert!(lab.member(RUNTIME_PEER).is_none());
}

/// Deleting a strict-BFD neighbor and re-adding it without BFD (how the CLI
/// changes a neighbor's ASN) removes its BFD session: the re-added neighbor
/// is not held behind a session nothing configures.
#[tokio::test]
async fn re_adding_a_deleted_strict_bfd_neighbor_without_bfd_is_not_withheld() {
    let mut config = strict_bfd_group_config();
    crate::policy_admin::apply_config_event(
        &mut config,
        &ConfigEvent::PresenceAwareNeighborAdded {
            spec: runtime_neighbor(Some("strict-bfd"), 65009),
            ack: None,
        },
    )
    .unwrap();
    let startup = crate::bfd_runtime::BfdRuntimeConfig::from_config(&config).unwrap();
    let resolved = config.resolve_neighbor(&config.neighbors[0]).unwrap();
    let mut lab = super::dynamic_bfd::lab(config);
    // As startup attaches the coupling: its members and their families.
    let coupling = lab.mgr.bfd_coupling.as_mut().unwrap();
    coupling.configured = startup
        .sessions
        .iter()
        .map(|params| (params.peer, params.clone()))
        .collect();
    coupling.opened = startup;
    lab.mgr
        .add_configured_peers(vec![crate::reload::build_peer_mgr_config(&resolved)])
        .await
        .unwrap();
    assert!(lab.mgr.bfd_withholding(&RUNTIME_PEER), "strict at startup");

    lab.mgr
        .delete_peer_runtime(key(RUNTIME_PEER), true)
        .await
        .unwrap();
    lab.mgr
        .runtime_create_peer(runtime_neighbor(None, 65010))
        .await
        .unwrap();

    assert!(lab.member(RUNTIME_PEER).is_none(), "no BFD member remains");
    assert!(lab.published().is_empty(), "no BFD session runs");
    assert!(
        !lab.mgr.bfd_should_withhold(&key(RUNTIME_PEER)),
        "the re-added neighbor is not held behind a stale strict session"
    );
    assert!(!lab.mgr.bfd_withholding(&RUNTIME_PEER));
}

/// A strict peer whose session task crashed is replaced and withheld until
/// BFD confirms Up. A BFD session that stays Up sends no new edge, so the
/// restart republishes the desired state for the actor's acknowledgement,
/// which then releases the hold.
/// Red proof: withholding without the republish leaves the desired state
/// unchanged, and the replacement Idle while BFD stays Up.
#[tokio::test]
async fn a_strict_peer_restarted_after_a_session_crash_asks_bfd_for_an_ack() {
    let peer: IpAddr = "10.0.0.2".parse().unwrap();
    let (mut mgr, mut desired_rx) = coupled_mgr(peer, true, closed_peer_handle());
    let _ = desired_rx.borrow_and_update();
    let crash = super::session_crash::install_crashing_primary(&mut mgr, &key(peer));
    super::session_crash::crash_primary(&mut mgr, crash).await;

    assert!(mgr.peers[&key(peer)].enabled);
    assert!(mgr.bfd_withholding(&peer));
    assert!(
        desired_rx.has_changed().unwrap(),
        "the withheld restart asks the BFD actor to reconcile"
    );
    mgr.handle_bfd_state_change(up_ack(peer)).await;
    assert!(
        !mgr.bfd_withholding(&peer),
        "the ack of an Up session releases"
    );
}

/// The session that replaces a crashed one stays Idle while BFD holds the
/// peer. A Down level report changes nothing. An operator enable starts it
/// without strict mode; with strict mode only BFD does.
#[tokio::test]
async fn a_crash_replacement_starts_on_an_enable_or_a_permit_only() {
    use super::events::session_state_where;
    use super::session_crash::{accept_and_establish, crash_primary, install_crashing_primary};
    for strict in [false, true] {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let peer = addr.ip();
        let (mut mgr, _desired) = coupled_mgr(peer, strict, closed_peer_handle());
        let managed = mgr.peers.get_mut(&key(peer)).unwrap();
        managed.transport_config.remote_addr = addr;
        let crash = install_crashing_primary(&mut mgr, &key(peer));
        if !strict {
            mgr.handle_bfd_state_change(down(peer)).await;
        }
        crash_primary(&mut mgr, crash).await;
        mgr.handle_bfd_state_change(down_ack(peer)).await;
        if strict {
            mgr.enable_peer(key(peer)).await.unwrap();
        }
        assert!(mgr.bfd_withholding(&peer));
        let held = session_state_where(&mgr, |_| true).await;
        assert_eq!(
            (held.fsm_state, held.reconnect_in_secs),
            (SessionState::Idle, 0)
        );
        if strict {
            mgr.handle_bfd_state_change(up_ack(peer)).await;
        } else {
            mgr.enable_peer(key(peer)).await.unwrap();
        }
        assert!(!mgr.bfd_withholding(&peer));
        let _client = accept_and_establish(&listener).await;
    }
}

#[tokio::test]
async fn nonstrict_stale_local_admin_down_after_reenable_does_not_hold_bgp() {
    let peer: IpAddr = "10.0.0.2".parse().unwrap();
    let counters = Arc::new(BfdCouplingCounters::default());
    let (mut mgr, desired) = coupled_mgr(peer, false, fake_bfd_peer_handle(counters.clone()));
    let old_revision = mgr.bfd_coupling.as_ref().unwrap().configured[&peer].revision;

    // Disable without delivering the actor's resulting AdminDown yet, then
    // re-enable the peer so its fresh BGP session starts.
    mgr.disable_peer(key(peer), None).await.unwrap();
    wait_counter(&counters.stop, 1).await;
    assert_eq!(counters.bfd_down.load(Ordering::SeqCst), 0);

    mgr.enable_peer(key(peer)).await.unwrap();
    wait_counter(&counters.start, 1).await;

    let new_revision = desired
        .borrow()
        .sessions
        .iter()
        .find(|session| session.peer == peer)
        .expect("re-enabled peer published in desired set")
        .revision;

    // Late local AdminDown from the prior disable must not stop or hold the
    // re-enabled non-strict peer.
    let mut stale_drain = local_admin_down(peer);
    stale_drain.revision = old_revision;
    mgr.handle_bfd_state_change(stale_drain).await;
    assert!(
        !mgr.bfd_withholding(&peer),
        "stale local AdminDown from before enable must not hold re-enabled non-strict peer"
    );
    assert_eq!(
        counters.bfd_down.load(Ordering::SeqCst),
        0,
        "stale local AdminDown must not send BfdDown to re-enabled peer"
    );
    assert_eq!(
        counters.stop.load(Ordering::SeqCst),
        1,
        "only the operator disable should have stopped BGP"
    );

    // Control: a genuine Down on the new revision after enable still stops and
    // holds the non-strict peer, and a real Up on the new revision releases it.
    let mut fresh_down = down(peer);
    fresh_down.revision = new_revision;
    mgr.handle_bfd_state_change(fresh_down).await;
    wait_counter(&counters.bfd_down, 1).await;
    assert_eq!(counters.stop.load(Ordering::SeqCst), 2);
    assert!(mgr.bfd_withholding(&peer));

    let mut fresh_up = up(peer);
    fresh_up.revision = new_revision;
    mgr.handle_bfd_state_change(fresh_up).await;
    wait_counter(&counters.start, 2).await;
    assert!(!mgr.bfd_withholding(&peer));

    // Control: remote AdminDown on the new revision permits BGP without stop.
    let mut fresh_remote_admin = remote_admin_down(peer);
    fresh_remote_admin.revision = new_revision;
    mgr.handle_bfd_state_change(fresh_remote_admin).await;
    assert_eq!(counters.bfd_down.load(Ordering::SeqCst), 1);
    assert!(!mgr.bfd_withholding(&peer));
}

#[tokio::test]
async fn nonstrict_reenable_reconcile_ack_replaces_pending_disable_admin_down() {
    let peer: IpAddr = "10.0.0.2".parse().unwrap();
    let counters = Arc::new(BfdCouplingCounters::default());
    let (mut mgr, desired) = coupled_mgr(peer, false, fake_bfd_peer_handle(counters.clone()));
    let old_revision = mgr.bfd_coupling.as_ref().unwrap().configured[&peer].revision;
    let (tx, mut rx) = crate::bfd_runtime::state_change_channel();

    mgr.disable_peer(key(peer), None).await.unwrap();
    wait_counter(&counters.stop, 1).await;

    // Actor drains the disabled session to AdminDown on the old revision.
    let mut stale_drain = local_admin_down(peer);
    stale_drain.revision = old_revision;
    tx.send(stale_drain);

    // Operator re-enables before PeerManager drains the channel; actor starts
    // the replacement session and sends its Down level ack on the new revision.
    mgr.enable_peer(key(peer)).await.unwrap();
    wait_counter(&counters.start, 1).await;
    let new_revision = desired
        .borrow()
        .sessions
        .iter()
        .find(|session| session.peer == peer)
        .expect("re-enabled peer published in desired set")
        .revision;

    let mut fresh_ack = down_ack(peer);
    fresh_ack.revision = new_revision;
    tx.send(fresh_ack.clone());

    let delivered = rx.recv().await.expect("coalesced BFD notification");
    assert_eq!(
        delivered, fresh_ack,
        "re-enable reconcile ack must supersede the prior disable's AdminDown"
    );
    mgr.handle_bfd_state_change(delivered).await;
    assert!(!mgr.bfd_withholding(&peer));
    assert_eq!(counters.bfd_down.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn strict_reenable_ignores_stale_disable_events_and_waits_for_new_revision() {
    let peer: IpAddr = "10.0.0.2".parse().unwrap();
    let counters = Arc::new(BfdCouplingCounters::default());
    let (mut mgr, desired) = coupled_mgr(peer, true, fake_bfd_peer_handle(counters.clone()));
    let old_revision = mgr.bfd_coupling.as_ref().unwrap().configured[&peer].revision;

    mgr.mark_bfd_withheld(peer);
    mgr.handle_bfd_state_change(up(peer)).await;
    wait_counter(&counters.start, 1).await;

    mgr.disable_peer(key(peer), None).await.unwrap();
    wait_counter(&counters.stop, 1).await;
    mgr.enable_peer(key(peer)).await.unwrap();
    assert!(mgr.bfd_withholding(&peer));

    let new_revision = desired
        .borrow()
        .sessions
        .iter()
        .find(|session| session.peer == peer)
        .expect("re-enabled strict peer published in desired set")
        .revision;

    // Neither a late local AdminDown nor a stale Up from the pre-disable
    // revision may affect the re-enabled strict peer.
    let mut stale_drain = local_admin_down(peer);
    stale_drain.revision = old_revision;
    mgr.handle_bfd_state_change(stale_drain).await;
    assert_eq!(counters.bfd_down.load(Ordering::SeqCst), 0);
    assert!(mgr.bfd_withholding(&peer));

    let mut stale_up = up(peer);
    stale_up.revision = old_revision;
    mgr.handle_bfd_state_change(stale_up).await;
    assert_eq!(counters.start.load(Ordering::SeqCst), 1);
    assert!(mgr.bfd_withholding(&peer));

    // A fresh Up on the new revision releases the withhold, and a subsequent
    // Down on the new revision tears down and holds BGP.
    let mut fresh_up = up(peer);
    fresh_up.revision = new_revision;
    mgr.handle_bfd_state_change(fresh_up).await;
    wait_counter(&counters.start, 2).await;
    assert!(!mgr.bfd_withholding(&peer));

    let mut fresh_down = down(peer);
    fresh_down.revision = new_revision;
    mgr.handle_bfd_state_change(fresh_down).await;
    wait_counter(&counters.bfd_down, 1).await;
    assert!(mgr.bfd_withholding(&peer));
}

/// A config with both existing BFD profiles, so a reload can move a neighbor
/// between them while only its attachment changes.
fn bfd_reload_profile_config(profile: &str, strict: bool, admin_down: bool) -> Config {
    let admin_down = if admin_down {
        "admin_down = true\n"
    } else {
        ""
    };
    toml::from_str(&format!(
        "[global]\nasn = 65001\nrouter_id = \"10.0.0.1\"\nlisten_port = 179\n\
         [global.telemetry]\nlog_format = \"json\"\n\
         [[bfd_profiles]]\nname = \"fast\"\n\
         [[bfd_profiles]]\nname = \"slow\"\nmin_tx_interval = 500\nmin_rx_interval = 500\nmultiplier = 5\n\
         [[neighbors]]\naddress = \"10.0.0.2\"\nremote_asn = 65002\n{admin_down}\
         bfd = {{ profile = \"{profile}\", strict = {strict} }}\n"
    ))
    .unwrap()
}

#[tokio::test(start_paused = true)]
async fn bfd_failed_disable_still_drains_and_requires_a_fresh_strict_up() {
    let peer: IpAddr = "10.0.0.2".parse().unwrap();
    for closed in [false, true] {
        let (commands, mut rx) = mpsc::channel(1);
        if closed {
            rx.close();
        } else {
            commands.try_send(PeerCommand::CheckLinks).unwrap();
        }
        let handle = PeerHandle::from_parts(commands, tokio::spawn(std::future::pending()));
        let (mut mgr, mut desired) = coupled_mgr(peer, true, handle);
        mgr.republish_bfd_desired();
        let old = desired.borrow_and_update().sessions[0].revision;
        let mut disable = Box::pin(mgr.disable_peer(key(peer), None));
        if !closed {
            tokio::select! {
                result = &mut disable => panic!("Stop returned before BFD was disabled: {result:?}"),
                result = desired.changed() => result.unwrap(),
            }
        }
        let error = disable.await.unwrap_err();
        assert_eq!(
            matches!(
                error,
                rustbgpd_api::peer_types::PeerLifecycleError::DeadlineExceeded(_)
            ),
            !closed,
            "{error:?}"
        );
        assert!(!mgr.peers[&key(peer)].enabled);
        assert!(!desired.borrow().sessions[0].enabled, "closed={closed}");
        if !closed {
            assert!(matches!(rx.recv().await, Some(PeerCommand::CheckLinks)));
            assert!(matches!(rx.recv().await, Some(PeerCommand::Stop { .. })));
        }

        mgr.enable_peer(key(peer)).await.unwrap();
        let current = desired.borrow().sessions[0].revision;
        assert_ne!(current, old);
        let mut stale = up(peer);
        stale.revision = old;
        mgr.handle_bfd_state_change(stale).await;
        assert!(mgr.bfd_withholding(&peer));
        assert!(rx.try_recv().is_err());
        if !closed {
            let mut fresh = up(peer);
            fresh.revision = current;
            mgr.handle_bfd_state_change(fresh).await;
            assert!(matches!(rx.try_recv(), Ok(PeerCommand::Start)));
            assert!(!mgr.bfd_withholding(&peer));
        }
    }
}

#[tokio::test]
async fn bfd_release_on_operator_enable_applies_to_both_directions_until_next_failure() {
    for strict in [true, false] {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let remote = listener.local_addr().unwrap();
        let peer = remote.ip();
        let mut mgr = test_peer_manager().with_bfd_coupling(
            watch::channel(crate::bfd_runtime::BfdRuntimeConfig::default()).0,
            crate::bfd_runtime::state_change_channel().1,
            HashMap::from([(peer, bfd_params(peer, strict))]),
        );
        let _rib = super::events::spawn_real_primary(&mut mgr, remote);
        mgr.handle_bfd_state_change(down(peer)).await;
        mgr.enable_peer(key(peer)).await.unwrap();
        mgr.handle_bfd_state_change(down_ack(peer)).await;
        let state = mgr.peers[&key(peer)]
            .handle()
            .query_state_timeout(PEER_QUERY_TIMEOUT)
            .await
            .unwrap();
        assert_eq!(state.fsm_state == SessionState::Idle, strict);
        let (server, mut client) = super::inbound_admission::localhost_inbound_stream().await;
        mgr.handle_inbound(server, sock(peer), None, None).await;
        if strict {
            assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
        } else {
            assert!(matches!(
                super::collision::read_bgp_message(&mut client, &mut BytesMut::new()).await,
                Message::Open(_)
            ));
        }
        mgr.handle_bfd_state_change(up(peer)).await;
        mgr.handle_bfd_state_change(down(peer)).await;
        super::events::session_state_where(&mgr, |s| s.fsm_state == SessionState::Idle).await;
        let (server, mut client) = super::inbound_admission::localhost_inbound_stream().await;
        mgr.handle_inbound(server, sock(peer), None, None).await;
        assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
    }
}

#[tokio::test(start_paused = true)]
async fn bfd_release_on_operator_enable_supersedes_a_waiting_stop_only_on_success() {
    let peer = "10.0.0.2".parse().unwrap();
    let (tx, mut queue) = mpsc::channel(1);
    tx.try_send(PeerCommand::PurgeReset).unwrap();
    let handle = PeerHandle::from_parts(tx, tokio::spawn(std::future::pending()));
    let (mut mgr, _) = coupled_mgr(peer, false, handle);
    mgr.handle_bfd_state_change(down(peer)).await;
    assert!(mgr.enable_peer(key(peer)).await.is_err());
    assert!(mgr.bfd_withholding(&peer));
    assert!(mgr.bfd_retry_deadline().is_some());
    assert!(matches!(queue.try_recv(), Ok(PeerCommand::PurgeReset)));
    mgr.enable_peer(key(peer)).await.unwrap();
    assert!(matches!(queue.try_recv(), Ok(PeerCommand::Start)));
    mgr.retry_due_bfd_commands();
    assert!(queue.try_recv().is_err(), "stale BfdDown after enable");
    assert!(!mgr.bfd_withholding(&peer));
}

/// A full queue can refuse both the first stop and the following Start.
/// The session may still be up when a second failure arrives.
#[tokio::test(start_paused = true)]
async fn bfd_release_waiting_for_room_does_not_hide_a_new_failure() {
    let peer = "10.0.0.2".parse().unwrap();
    let (tx, mut queue) = mpsc::channel(1);
    tx.try_send(PeerCommand::PurgeReset).unwrap();
    let handle = PeerHandle::from_parts(tx, tokio::spawn(std::future::pending()));
    let (mut mgr, _) = coupled_mgr(peer, false, handle);
    for change in [down(peer), up(peer), down(peer)] {
        mgr.handle_bfd_state_change(change).await;
    }
    assert!(matches!(queue.try_recv(), Ok(PeerCommand::PurgeReset)));
    mgr.retry_due_bfd_commands();
    assert!(matches!(queue.try_recv(), Ok(PeerCommand::BfdDown)));
    assert!(mgr.bfd_withholding(&peer));
}

#[tokio::test]
async fn bfd_failure_holds_only_a_replacement_using_the_same_session() {
    let peer: IpAddr = "10.0.0.2".parse().unwrap();
    let counters = Arc::new(BfdCouplingCounters::default());
    let (mut mgr, _view) = coupled_mgr(peer, false, fake_bfd_peer_handle(counters));
    mgr.current_config = bfd_reload_profile_config("fast", false, false);
    mgr.handle_bfd_state_change(down(peer)).await;
    let mut removed = mgr.current_config.clone();
    removed.neighbors[0].bfd = None;
    for candidate in [removed, bfd_reload_profile_config("slow", false, false)] {
        let _prepared = mgr.prepare_bfd_reload(&candidate).unwrap();
        assert!(!mgr.bfd_failure_holds_replacement(&key(peer)));
        mgr.restore_bfd_reload_lookup();
        assert!(mgr.bfd_failure_holds_replacement(&key(peer)));
        mgr.abort_bfd_reload();
    }
}

#[tokio::test]
async fn bfd_rollback_does_not_start_a_peer_held_by_a_genuine_failure() {
    let peer: IpAddr = "10.0.0.2".parse().unwrap();
    let (tx, mut commands) = mpsc::channel(8);
    let handle = PeerHandle::from_parts(tx, tokio::spawn(std::future::pending()));
    let (mut mgr, _desired) = coupled_mgr(peer, false, handle);
    mgr.current_config = bfd_reload_profile_config("fast", false, false);
    mgr.handle_bfd_state_change(up(peer)).await;
    mgr.handle_bfd_state_change(down(peer)).await;
    assert!(matches!(commands.try_recv(), Ok(PeerCommand::BfdDown)));

    let candidate = bfd_reload_profile_config("slow", false, true);
    let _prepared = mgr.prepare_bfd_reload(&candidate).unwrap();
    mgr.disable_peer(key(peer), None).await.unwrap();
    assert!(matches!(commands.try_recv(), Ok(PeerCommand::Stop { .. })));

    // A later step fails. Compensation restores admin state before abort
    // republishes the accepted roster and the actor reports its level.
    mgr.restore_bfd_reload_lookup();
    mgr.enable_peer(key(peer)).await.unwrap();
    mgr.abort_bfd_reload();
    mgr.handle_bfd_state_change(down_ack(peer)).await;
    assert!(mgr.peers[&key(peer)].enabled);
    assert!(mgr.bfd_withholding(&peer));
    assert!(
        commands.try_recv().is_err(),
        "rollback started BGP under a failure hold"
    );
    mgr.handle_bfd_state_change(up(peer)).await;
    assert!(matches!(commands.try_recv(), Ok(PeerCommand::Start)));
    assert!(!mgr.bfd_withholding(&peer));
}

#[tokio::test]
async fn bfd_reload_disable_with_changed_profile_clears_failure_and_initial_holds() {
    let peer: IpAddr = "10.0.0.2".parse().unwrap();
    for strict in [false, true] {
        let counters = Arc::new(BfdCouplingCounters::default());
        let (mut mgr, desired) = coupled_mgr(peer, strict, fake_bfd_peer_handle(counters.clone()));
        mgr.current_config = bfd_reload_profile_config("fast", strict, false);
        let (tx, rx) = mpsc::channel(1);
        mgr = mgr.with_bfd_reload(tx);
        if strict {
            mgr.mark_bfd_withheld(peer);
        } else {
            mgr.handle_bfd_state_change(up(peer)).await;
            mgr.handle_bfd_state_change(down(peer)).await;
            wait_counter(&counters.bfd_down, 1).await;
        }
        assert!(mgr.bfd_withholding(&peer));
        let old = mgr.bfd_coupling.as_ref().unwrap().configured[&peer].revision;
        let candidate = bfd_reload_profile_config("slow", strict, true);
        let prepared = mgr.prepare_bfd_reload(&candidate).unwrap();
        mgr.current_config = candidate;
        mgr.disable_peer(key(peer), None).await.unwrap();
        let actor = answer_reload(rx, rustbgpd_bfd::SessionState::Down);
        mgr.commit_bfd_reload(prepared).await.unwrap();
        let disabled = actor.await.unwrap().unwrap();
        assert!(!disabled.sessions[0].enabled);
        assert_ne!(disabled.sessions[0].revision, old);
        assert!(!mgr.bfd_withholding(&peer), "strict={strict}");

        let mut late = local_admin_down(peer);
        late.revision = old;
        mgr.handle_bfd_state_change(late).await;
        mgr.enable_peer(key(peer)).await.unwrap();
        let revision = desired.borrow().sessions[0].revision;
        assert_ne!(revision, disabled.sessions[0].revision);
        let mut ack = down_ack(peer);
        ack.revision = revision;
        mgr.handle_bfd_state_change(ack).await;
        assert_eq!(mgr.bfd_withholding(&peer), strict, "inbound admission");
        if !strict {
            wait_counter(&counters.start, 1).await;
        }
    }
}

#[tokio::test]
async fn bfd_reload_reenabling_disabled_peer_bumps_revision_past_stale_admin_down() {
    let peer: IpAddr = "10.0.0.2".parse().unwrap();
    let counters = Arc::new(BfdCouplingCounters::default());
    let (mut mgr, _) = coupled_mgr(peer, false, fake_bfd_peer_handle(counters.clone()));
    let old_revision = mgr.bfd_coupling.as_ref().unwrap().configured[&peer].revision;
    let (reload_tx, mut reload_rx) = mpsc::channel::<crate::bfd_runtime::BfdReloadCommand>(1);
    mgr = mgr.with_bfd_reload(reload_tx);

    mgr.disable_peer(key(peer), None).await.unwrap();
    wait_counter(&counters.stop, 1).await;

    let (state_tx, mut state_rx) = crate::bfd_runtime::state_change_channel();
    let mut stale_drain = local_admin_down(peer);
    stale_drain.revision = old_revision;
    state_tx.send(stale_drain);

    let actor = tokio::spawn(async move {
        let command = reload_rx.recv().await.unwrap();
        let params = command
            .desired
            .sessions
            .iter()
            .find(|session| session.peer == peer)
            .expect("peer present in reload desired set");
        assert!(params.enabled);
        let mut ack = down_ack(peer);
        ack.revision = params.revision;
        state_tx.send(ack);
        let reported = state_rx.recv().await.expect("pending state after merge");
        command.reply.send(vec![reported]).unwrap();
    });

    // Simulate a reload that re-enables the peer without changing BFD settings.
    mgr.peers.get_mut(&key(peer)).unwrap().enabled = true;
    let coupling = mgr.bfd_coupling.as_mut().unwrap();
    coupling.pending = Some(coupling.configured.clone());
    coupling.reloading = true;
    mgr.commit_bfd_reload(None).await.unwrap();
    actor.await.unwrap();

    assert!(
        !mgr.bfd_withholding(&peer),
        "stale AdminDown from the pre-reload disable must not hold the re-enabled peer"
    );
    assert_eq!(counters.bfd_down.load(Ordering::SeqCst), 0);
    assert_ne!(
        mgr.bfd_coupling.as_ref().unwrap().configured[&peer].revision,
        old_revision,
        "re-enabling across a reload must advance the BFD revision"
    );
}

#[tokio::test]
async fn bfd_walk_seam_ignores_stale_admin_down_for_peer_reenabled_in_generation() {
    let peer: IpAddr = "10.0.0.2".parse().unwrap();
    let counters = Arc::new(BfdCouplingCounters::default());
    let mut mgr = test_peer_manager();
    insert_test_managed_peer(
        &mut mgr,
        peer,
        fake_bfd_peer_handle(counters.clone()),
        false,
    );
    let configured = HashMap::from([(peer, bfd_params(peer, false))]);
    let (desired_tx, _desired_rx) = watch::channel(crate::bfd_runtime::BfdRuntimeConfig::default());
    let (state_tx, state_rx) = crate::bfd_runtime::state_change_channel();
    let (reload_tx, mut reload_rx) = mpsc::channel::<crate::bfd_runtime::BfdReloadCommand>(1);
    mgr = mgr
        .with_bfd_coupling(desired_tx, state_rx, configured)
        .with_bfd_reload(reload_tx);
    let old_revision = mgr.bfd_coupling.as_ref().unwrap().configured[&peer].revision;

    // Peer is disabled before the reload; the actor queues its AdminDown drain.
    mgr.disable_peer(key(peer), None).await.unwrap();
    wait_counter(&counters.stop, 1).await;
    let mut stale_drain = local_admin_down(peer);
    stale_drain.revision = old_revision;
    state_tx.send(stale_drain);

    // Reload generation starts and re-enables the peer while coupling.disabled
    // still reflects the pre-generation drained set.
    let coupling = mgr.bfd_coupling.as_mut().unwrap();
    coupling.pending = Some(coupling.configured.clone());
    coupling.reloading = true;
    mgr.peers.get_mut(&key(peer)).unwrap().enabled = true;

    // A walk seam mid-generation must not serve the pre-generation disable's
    // AdminDown as a genuine Down against the re-enabled peer.
    assert_eq!(
        mgr.serve_bfd_events(16).await,
        0,
        "walk seam must ignore stale AdminDown for a pre-generation disabled peer"
    );
    assert!(
        !mgr.bfd_withholding(&peer),
        "stale AdminDown at a walk seam must not hold a peer re-enabled in the generation"
    );
    assert_eq!(counters.bfd_down.load(Ordering::SeqCst), 0);
    assert!(
        !mgr.bfd_coupling
            .as_ref()
            .unwrap()
            .prior_held
            .contains_key(&peer)
    );

    // Commit advances the revision; the new revision's Down ack supersedes the
    // queued AdminDown and leaves the re-enabled non-strict peer unheld.
    let state_tx_actor = state_tx.clone();
    let actor = tokio::spawn(async move {
        let command = reload_rx.recv().await.unwrap();
        let params = command
            .desired
            .sessions
            .iter()
            .find(|session| session.peer == peer)
            .expect("peer present in reload desired set");
        assert!(params.enabled);
        let mut ack = down_ack(peer);
        ack.revision = params.revision;
        state_tx_actor.send(ack.clone());
        command.reply.send(vec![ack]).unwrap();
    });
    mgr.commit_bfd_reload(None).await.unwrap();
    actor.await.unwrap();

    // Draining the coupling channel afterwards delivers only the new revision's
    // Down ack, keeping BGP unheld.
    assert_eq!(mgr.serve_bfd_events(16).await, 1);
    assert!(!mgr.bfd_withholding(&peer));
    assert_eq!(counters.bfd_down.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn bfd_abort_reload_bumps_revision_if_previously_disabled_peer_remains_enabled() {
    let peer: IpAddr = "10.0.0.2".parse().unwrap();
    let counters = Arc::new(BfdCouplingCounters::default());
    let (mut mgr, desired) = coupled_mgr(peer, false, fake_bfd_peer_handle(counters.clone()));
    let old_revision = mgr.bfd_coupling.as_ref().unwrap().configured[&peer].revision;

    mgr.disable_peer(key(peer), None).await.unwrap();
    wait_counter(&counters.stop, 1).await;

    // Simulate a generation that re-enabled the peer and aborted with the peer
    // still enabled in the table.
    let coupling = mgr.bfd_coupling.as_mut().unwrap();
    coupling.pending = Some(coupling.configured.clone());
    coupling.reloading = true;
    mgr.peers.get_mut(&key(peer)).unwrap().enabled = true;

    mgr.abort_bfd_reload();

    let published = desired
        .borrow()
        .sessions
        .iter()
        .find(|session| session.peer == peer)
        .cloned()
        .expect("re-enabled peer published on abort");
    assert!(published.enabled);
    assert_ne!(published.revision, old_revision);

    let mut stale_drain = local_admin_down(peer);
    stale_drain.revision = old_revision;
    mgr.handle_bfd_state_change(stale_drain).await;
    assert!(!mgr.bfd_withholding(&peer));
    assert_eq!(counters.bfd_down.load(Ordering::SeqCst), 0);
}

/// A startup placeholder (missing interface) is held until the link monitor
/// resolves the name; its acknowledgement starts BFD and releases BGP.
#[tokio::test]
async fn waiting_placeholder_starts_when_the_interface_appears() {
    let counters = Arc::new(BfdCouplingCounters::default());
    let (mut mgr, _desired_rx, reload_rx) =
        link_local_bfd_mgr("eth1", true, fake_bfd_peer_handle(counters));
    let peer: IpAddr = "fe80::2".parse().unwrap();
    let coupling = mgr.bfd_coupling.as_mut().expect("coupling");
    let params = coupling.configured.get_mut(&peer).expect("waiting session");
    params.scope_id = Some(u32::MAX);
    params.destination = crate::bfd_runtime::bfd_destination(peer, Some(u32::MAX), false).unwrap();
    params.enabled = false;
    mgr.mark_bfd_withheld(peer);
    assert!(
        mgr.bfd_withholding(&peer),
        "BGP waits before the interface exists"
    );

    mgr.handle_links_changed();
    let actor = tokio::spawn(async move {
        let mut reload_rx = reload_rx;
        let command = reload_rx
            .recv()
            .await
            .expect("scope refresh asks the actor");
        let params = command
            .desired
            .sessions
            .first()
            .expect("one session")
            .clone();
        assert_ne!(params.scope_id, Some(u32::MAX), "placeholder replaced");
        assert!(params.enabled, "real interface starts BFD");
        let mut ack = up_ack(params.peer);
        ack.revision = params.revision;
        command.reply.send(vec![ack]).expect("actor answer");
        params
    });
    mgr.run_due_bfd_scope_refresh().await;
    let params = tokio::time::timeout(Duration::from_secs(2), actor)
        .await
        .expect("refresh settles")
        .unwrap();
    assert_ne!(params.scope_id, Some(u32::MAX));
    assert!(!mgr.bfd_withholding(&peer), "BFD Up releases BGP");
    // A reload compares the whole session: a leftover `false` would replace it.
    assert!(mgr.bfd_coupling.as_ref().unwrap().configured[&peer].enabled);
}

/// The link change that reports the interface can be handled before startup has
/// added the peers. Adding them must look again, not wait for another change.
#[tokio::test]
async fn waiting_session_starts_when_the_interface_appeared_before_the_peers() {
    let counters = Arc::new(BfdCouplingCounters::default());
    let (mut mgr, _desired_rx, mut reload_rx) =
        link_local_bfd_mgr("eth1", true, fake_bfd_peer_handle(counters));
    let peer: IpAddr = "fe80::2".parse().unwrap();
    make_waiting(&mut mgr, peer);
    mgr.peers.drain();
    let (_links_tx, links) = watch::channel(super::link_failover::snapshot_with("rbgpwait0", 9));
    let mut mgr = mgr.with_link_failover(links);
    mgr.handle_links_changed();
    mgr.run_due_bfd_scope_refresh().await;
    assert!(reload_rx.try_recv().is_err(), "no peer to move yet");

    let mut config = make_config(peer, 65002);
    config.interface = Some("rbgpwait0".to_owned());
    config.scope_id = None;
    mgr.add_configured_peers(vec![config]).await.unwrap();
    let answered = answer_reload(reload_rx, rustbgpd_bfd::SessionState::Down);
    mgr.run_due_bfd_scope_refresh().await;
    assert_eq!(
        mgr.bfd_coupling.as_ref().unwrap().configured[&peer].scope_id,
        Some(9),
        "the session follows the interface that is already there"
    );
    let desired = answered.await.unwrap().expect("the actor was asked");
    assert!(desired.sessions[0].enabled);
    for (_, managed) in mgr.peers.drain() {
        let (handle, _, _) = managed.into_parts();
        let _ = handle.shutdown().await;
    }
}

fn make_waiting(mgr: &mut PeerManager, peer: IpAddr) {
    let coupling = mgr.bfd_coupling.as_mut().expect("coupling");
    let params = coupling
        .configured
        .get_mut(&peer)
        .expect("configured session");
    params.scope_id = Some(crate::bfd_runtime::WAITING_INTERFACE_SCOPE);
    params.destination = crate::bfd_runtime::bfd_destination(peer, params.scope_id, false).unwrap();
    params.enabled = false;
}

fn resolve_waiting(mgr: &mut PeerManager, peer: IpAddr, scope: u32) {
    let coupling = mgr.bfd_coupling.as_mut().expect("coupling");
    let params = coupling
        .configured
        .get_mut(&peer)
        .expect("configured session");
    params.scope_id = Some(scope);
    params.destination = crate::bfd_runtime::bfd_destination(peer, Some(scope), false).unwrap();
}

/// Every publication recomputes `enabled`; a waiting placeholder must stay
/// off with its revision unchanged, and strict BGP stays held.
#[tokio::test]
async fn waiting_placeholder_survives_republish_switched_off() {
    let counters = Arc::new(BfdCouplingCounters::default());
    let (mut mgr, mut desired, _reload_rx) =
        link_local_bfd_mgr("eth1", true, fake_bfd_peer_handle(counters));
    let peer: IpAddr = "fe80::2".parse().unwrap();
    make_waiting(&mut mgr, peer);
    mgr.mark_bfd_withheld(peer);
    let revision = mgr.bfd_coupling.as_ref().unwrap().configured[&peer].revision;

    mgr.republish_bfd_desired();
    let sent = desired.borrow_and_update().clone();
    assert_eq!(sent.sessions.len(), 1);
    assert!(!sent.sessions[0].enabled, "waiting session must stay off");
    assert_eq!(sent.sessions[0].revision, revision, "no false replacement");
    assert!(mgr.bfd_withholding(&peer), "strict BGP stays held");

    mgr.set_bfd_peer_disabled(peer, true);
    assert!(!desired.borrow_and_update().sessions[0].enabled);
    mgr.set_bfd_peer_disabled(peer, false);
    assert!(
        !desired.borrow_and_update().sessions[0].enabled,
        "enabling a peer does not start a waiting session"
    );
}

/// A reload, or another session's scope move, publishes the whole set through
/// the acknowledged path: the waiting session stays off there too.
#[tokio::test]
async fn waiting_placeholder_stays_off_across_an_acknowledged_reload() {
    let counters = Arc::new(BfdCouplingCounters::default());
    let (mut mgr, _desired, mut reload_rx) =
        link_local_bfd_mgr("eth1", true, fake_bfd_peer_handle(counters));
    let peer: IpAddr = "fe80::2".parse().unwrap();
    make_waiting(&mut mgr, peer);
    mgr.mark_bfd_withheld(peer);
    let coupling = mgr.bfd_coupling.as_mut().unwrap();
    coupling.pending = Some(coupling.configured.clone());
    coupling.reloading = true;
    let actor = tokio::spawn(async move {
        let command = reload_rx.recv().await.expect("the actor is asked");
        command.reply.send(Vec::new()).expect("actor answer");
        command.desired
    });
    mgr.commit_bfd_reload(None)
        .await
        .expect("no session is expected");
    assert!(!actor.await.unwrap().sessions[0].enabled);
    assert!(mgr.bfd_withholding(&peer), "strict BGP stays held");
}

/// A waiting non-strict peer does not withhold BGP.
#[tokio::test]
async fn waiting_placeholder_does_not_block_non_strict_bgp() {
    let counters = Arc::new(BfdCouplingCounters::default());
    let (mut mgr, mut desired, _reload_rx) =
        link_local_bfd_mgr("eth1", false, fake_bfd_peer_handle(counters));
    let peer: IpAddr = "fe80::2".parse().unwrap();
    make_waiting(&mut mgr, peer);
    mgr.republish_bfd_desired();
    assert!(!desired.borrow_and_update().sessions[0].enabled);
    assert!(!mgr.bfd_withholding(&peer));
}

/// Disabling the neighbor while waiting keeps BFD off after the interface
/// appears; enabling it then starts the session.
#[tokio::test]
async fn waiting_placeholder_honors_peer_disable_across_resolution() {
    let counters = Arc::new(BfdCouplingCounters::default());
    let (mut mgr, mut desired, _reload_rx) =
        link_local_bfd_mgr("eth1", true, fake_bfd_peer_handle(counters));
    let peer: IpAddr = "fe80::2".parse().unwrap();
    make_waiting(&mut mgr, peer);
    mgr.set_bfd_peer_disabled(peer, true);
    resolve_waiting(&mut mgr, peer, 9);
    mgr.republish_bfd_desired();
    assert!(
        !desired.borrow_and_update().sessions[0].enabled,
        "a disabled neighbor stays off"
    );
    mgr.set_bfd_peer_disabled(peer, false);
    mgr.republish_bfd_desired();
    assert!(desired.borrow_and_update().sessions[0].enabled);
}

/// One neighbor on an interface that does not exist, derived as at startup,
/// with a BFD actor that reports every session it is given as new and Down.
struct WaitingLab {
    mgr: PeerManager,
    links: watch::Sender<Arc<rustbgpd_transport::LinkSnapshot>>,
    counters: Arc<BfdCouplingCounters>,
    peer: IpAddr,
}

impl WaitingLab {
    fn config(strict: bool) -> crate::config::Config {
        toml::from_str(&format!(
            "[global]\nasn = 65001\nrouter_id = \"10.0.0.1\"\nlisten_port = 179\n\
             [global.telemetry]\nlog_format = \"json\"\n\
             [[bfd_profiles]]\nname = \"fast\"\n\
             [[neighbors]]\naddress = \"fe80::2\"\ninterface = \"rbgpwait0\"\n\
             remote_asn = 65002\nbfd = {{ profile = \"fast\", strict = {strict} }}\n"
        ))
        .unwrap()
    }

    fn new(strict: bool) -> Self {
        let counters = Arc::new(BfdCouplingCounters::default());
        let mut mgr = test_peer_manager();
        mgr.current_config = Self::config(strict);
        let (key, links) = super::link_failover::insert_recreated_link_local_peer(
            &mut mgr,
            "rbgpwait0",
            fake_bfd_peer_handle(counters.clone()),
        );
        let configured = crate::bfd_runtime::BfdRuntimeConfig::from_config(&mgr.current_config)
            .unwrap()
            .sessions
            .into_iter()
            .map(|params| (params.peer, params))
            .collect::<HashMap<_, _>>();
        assert!(configured[&key.address].waits_for_interface());
        let (desired_tx, _) = watch::channel(crate::bfd_runtime::BfdRuntimeConfig::default());
        let (_, state_rx) = crate::bfd_runtime::state_change_channel();
        let (reload_tx, mut reload_rx) = mpsc::channel::<crate::bfd_runtime::BfdReloadCommand>(1);
        let mut mgr = mgr
            .with_bfd_coupling(desired_tx, state_rx, configured)
            .with_bfd_reload(reload_tx);
        if strict {
            mgr.mark_bfd_withheld(key.address);
        }
        tokio::spawn(async move {
            while let Some(command) = reload_rx.recv().await {
                let states = command
                    .desired
                    .sessions
                    .iter()
                    .filter(|params| params.enabled)
                    .map(|params| {
                        let mut ack = down_ack(params.peer);
                        ack.revision = params.revision;
                        ack
                    })
                    .collect();
                command.reply.send(states).unwrap();
            }
        });
        Self {
            mgr,
            links,
            counters,
            peer: key.address,
        }
    }

    async fn reload(&mut self, strict: bool) {
        let candidate = Self::config(strict);
        let prepared = self.mgr.prepare_bfd_reload(&candidate).unwrap();
        self.mgr.current_config = candidate;
        self.mgr.commit_bfd_reload(prepared).await.unwrap();
    }

    fn interface_appears(&mut self) {
        self.links
            .send_replace(super::link_failover::snapshot_with("rbgpwait0", 9));
        self.mgr.handle_links_changed();
    }

    fn session(&self) -> &crate::bfd_runtime::BfdSessionParams {
        &self.mgr.bfd_coupling.as_ref().unwrap().configured[&self.peer]
    }

    /// BFD comes up on the interface: only now may BGP start.
    async fn bfd_comes_up(&mut self) {
        assert_eq!(self.session().scope_id, Some(9));
        assert!(self.mgr.bfd_withholding(&self.peer), "held until BFD is Up");
        assert_eq!(self.counters.start.load(Ordering::SeqCst), 0);
        let mut up = up(self.peer);
        up.revision = self.session().revision;
        self.mgr.handle_bfd_state_change(up).await;
        wait_counter(&self.counters.start, 1).await;
        assert!(!self.mgr.bfd_withholding(&self.peer));
    }
}

/// A reload that makes a waiting neighbor strict holds its BGP session at
/// once. The actor has no session to report, so nothing else would do so
/// before the interface appears.
#[tokio::test]
async fn a_waiting_peer_made_strict_by_a_reload_is_held_until_bfd_is_up() {
    let mut lab = WaitingLab::new(false);
    assert!(!lab.mgr.bfd_withholding(&lab.peer));

    lab.reload(true).await;
    assert!(lab.session().waits_for_interface());
    assert!(
        lab.mgr.bfd_withholding(&lab.peer),
        "strict holds BGP before the interface appears"
    );
    wait_counter(&lab.counters.bfd_down, 1).await;
    // A further reload keeps the hold and does not stop BGP again.
    lab.reload(true).await;
    assert!(lab.mgr.bfd_withholding(&lab.peer));

    lab.interface_appears();
    lab.mgr.run_due_bfd_scope_refresh().await;
    lab.bfd_comes_up().await;
    assert_eq!(lab.counters.bfd_down.load(Ordering::SeqCst), 1);
}

/// Dropping strict while the interface is still missing releases BGP, for a
/// hold taken at startup and for one a reload took.
#[tokio::test]
async fn a_waiting_peer_made_non_strict_by_a_reload_is_released() {
    for strict_at_startup in [true, false] {
        let mut lab = WaitingLab::new(strict_at_startup);
        if !strict_at_startup {
            lab.reload(true).await;
        }
        assert!(lab.mgr.bfd_withholding(&lab.peer));
        lab.reload(false).await;
        assert!(!lab.mgr.bfd_withholding(&lab.peer));
        wait_counter(&lab.counters.start, 1).await;
    }
}

/// A neighbor disabled when the reload makes it strict gets no hold; enabling
/// it installs the hold, still without an interface.
#[tokio::test]
async fn a_disabled_waiting_peer_made_strict_is_held_when_enabled() {
    let mut lab = WaitingLab::new(false);
    let key = lab.mgr.unique_peer_key_for_address(lab.peer).unwrap();
    lab.mgr.peers.get_mut(&key).unwrap().enabled = false;
    lab.mgr.set_bfd_peer_disabled(lab.peer, true);
    lab.reload(true).await;
    assert!(
        !lab.mgr.bfd_withholding(&lab.peer),
        "a disabled peer has no hold"
    );
    assert_eq!(lab.counters.bfd_down.load(Ordering::SeqCst), 0);

    lab.mgr.enable_peer(key).await.unwrap();
    assert!(lab.mgr.bfd_withholding(&lab.peer));
    lab.interface_appears();
    lab.mgr.run_due_bfd_scope_refresh().await;
    lab.bfd_comes_up().await;
}

/// A reload that fails before its commit leaves the waiting peer's hold as it
/// was, in both directions.
#[tokio::test]
async fn a_failed_reload_restores_a_waiting_peers_hold() {
    for strict in [false, true] {
        let mut lab = WaitingLab::new(strict);
        lab.mgr
            .prepare_bfd_reload(&WaitingLab::config(!strict))
            .unwrap();
        if !strict {
            // What re-adding the peer inside the generation does.
            lab.mgr.mark_bfd_withheld(lab.peer);
        }
        lab.mgr.abort_bfd_reload();
        assert_eq!(lab.mgr.bfd_withholding(&lab.peer), strict);
        assert_eq!(lab.session().strict, strict);
        assert!(lab.session().waits_for_interface());
        // Still the startup hold, not a BFD failure: dropping strict ends it.
        lab.reload(false).await;
        assert!(!lab.mgr.bfd_withholding(&lab.peer));
        wait_counter(&lab.counters.start, 1).await;
    }
}

/// The interface appears while the reload that makes the neighbor strict owns
/// BFD membership: the move waits for the reload, and finds BGP held.
#[tokio::test]
async fn a_waiting_peer_is_held_when_its_interface_appears_during_the_strict_reload() {
    let mut lab = WaitingLab::new(false);
    let candidate = WaitingLab::config(true);
    let prepared = lab.mgr.prepare_bfd_reload(&candidate).unwrap();
    lab.interface_appears();
    lab.mgr.run_due_bfd_scope_refresh().await;
    assert!(
        lab.session().waits_for_interface(),
        "the reload owns membership"
    );
    lab.mgr.current_config = candidate;
    lab.mgr.commit_bfd_reload(prepared).await.unwrap();
    assert!(
        lab.mgr.bfd_withholding(&lab.peer),
        "held before the move, which is retried later"
    );
    assert!(lab.mgr.bfd_scope_deadline().is_some());

    lab.mgr.bfd_scope_retry_due();
    lab.mgr.run_due_bfd_scope_refresh().await;
    lab.bfd_comes_up().await;
}
