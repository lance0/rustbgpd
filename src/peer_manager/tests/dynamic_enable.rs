//! Enabling a dynamic neighbor, or its timed restart after a prefix limit,
//! removes it: the daemon never dials a dynamic neighbor, so the neighbor's
//! next connection creates it again and its slot is free until then.

use super::dynamic_retention::exchange_open;
use super::*;

use rustbgpd_api::peer_types::PeerInfo;
use rustbgpd_rib::RibManager;
use rustbgpd_transport::SessionIdentity;

const PEER: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
const BOUND: Duration = Duration::from_secs(10);
/// The ASN [`insert_test_dynamic_managed_peer`] expects.
const MEMBER_ASN: u32 = 65030;

/// What ends the disabled state of the neighbor under test.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Release {
    Enable,
    TimedRestart,
}

/// The real manager loop over a real RIB, with one idle neighbor at [`PEER`]
/// whose real session would dial `listener`.
struct Lab {
    tx: mpsc::Sender<PeerManagerCommand>,
    metrics: BgpMetrics,
    listener: TcpListener,
    tasks: [tokio::task::JoinHandle<()>; 2],
    _internal_tx: mpsc::Sender<InternalCommand>,
}

macro_rules! request {
    ($lab:expr, $variant:ident { $($field:ident: $value:expr),* }) => {{
        let (reply, response) = oneshot::channel();
        $lab.tx
            .send(PeerManagerCommand::$variant { $($field: $value,)* reply })
            .await
            .unwrap();
        tokio::time::timeout(BOUND, response)
            .await
            .expect("the manager answers")
            .unwrap()
    }};
}

impl Lab {
    /// With [`Release::TimedRestart`] the neighbor is latched by a prefix
    /// limit that restarts it after one second.
    async fn start(dynamic: bool, release: Release) -> Self {
        let (tx, rx) = mpsc::channel(16);
        let (internal_tx, internal_rx) = mpsc::channel(1);
        let (rib_tx, rib_rx) = mpsc::channel(64);
        let (_query_tx, query_rx) = mpsc::channel(4);
        let rib = RibManager::new(rib_rx, query_rx, None, None, BgpMetrics::new());
        let rib = tokio::spawn(rib.run());
        let metrics = BgpMetrics::new();
        let mut config = make_dynamic_manager_config();
        config
            .peer_groups
            .get_mut("ix-members")
            .unwrap()
            .max_prefix_restart_seconds = std::num::NonZeroU32::new(1);
        let mut mgr = PeerManager::new_with_config(
            rx,
            internal_rx,
            65001,
            Ipv4Addr::new(10, 0, 0, 1),
            None,
            None,
            metrics.clone(),
            rib_tx.clone(),
            None,
            None,
            config,
        );
        let listener = TcpListener::bind((PEER, 0)).await.unwrap();
        let mut transport = mgr.build_transport_config(&make_config(PEER, MEMBER_ASN));
        transport.remote_addr = listener.local_addr().unwrap();
        // As an accept records it on the session it spawns.
        transport.accepted_dynamic_range = dynamic.then(|| AcceptedDynamicRange {
            addr: IpAddr::V4(Ipv4Addr::new(127, 0, 0, 0)),
            prefix_len: 8,
            peer_group: "ix-members".to_string(),
        });
        let session_id = mgr.allocate_session_id();
        let handle = PeerHandle::spawn_with_identity(
            transport,
            metrics.clone(),
            rib_tx,
            None,
            None,
            Some(mgr.session_notify_tx.clone()),
            None,
            None,
            None,
            false,
            SessionIdentity::primary(session_id),
        );
        if dynamic {
            insert_test_dynamic_managed_peer(
                &mut mgr,
                PEER,
                session_id,
                handle,
                true,
                IpAddr::V4(Ipv4Addr::new(127, 0, 0, 0)),
                8,
                "ix-members",
            );
        } else {
            insert_test_managed_peer(&mut mgr, PEER, handle, false);
        }
        assert_eq!(mgr.peers[&key(PEER)].session_id(), session_id);
        mgr.peers
            .get_mut(&key(PEER))
            .unwrap()
            .max_prefix_restart_seconds = Some(1);
        if release == Release::TimedRestart {
            mgr.test_install_max_prefix_latch(&key(PEER), "max-prefix".to_string(), Some(1));
        }
        Self {
            tx,
            metrics,
            listener,
            tasks: [tokio::spawn(mgr.run()), rib],
            _internal_tx: internal_tx,
        }
    }

    /// Disable and enable the neighbor, or wait out its timed restart.
    async fn release(&self, release: Release) {
        if release == Release::Enable {
            self.disable().await;
            request!(self, EnablePeer { peer: key(PEER) }).unwrap();
        }
    }

    async fn disable(&self) {
        request!(
            self,
            DisablePeer {
                peer: key(PEER),
                reason: None
            }
        )
        .unwrap();
        assert!(
            !self
                .peer()
                .await
                .expect("a disabled neighbor stays")
                .enabled
        );
    }

    async fn peer(&self) -> Option<PeerInfo> {
        request!(self, ListPeers {})
            .into_iter()
            .find(|peer| peer.address == PEER)
    }

    async fn wait_for(&self, what: &str, wanted: impl Fn(Option<&PeerInfo>) -> bool) {
        tokio::time::timeout(BOUND, async {
            while !wanted(self.peer().await.as_ref()) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("{what}"));
    }

    fn slots(&self) -> Option<f64> {
        process_global_metric(&self.metrics, "bgp_dynamic_neighbor_slots_used")
    }

    /// Hand the manager a connection from the neighbor. Returns its end.
    async fn connect(&self) -> TcpStream {
        let (stream, client) = super::inbound_admission::localhost_inbound_stream().await;
        self.tx
            .send(PeerManagerCommand::AcceptInbound {
                stream,
                peer_addr: sock(PEER),
                tcp_ao_info: None,
                tcp_ao_generation: None,
                vrf: None,
            })
            .await
            .unwrap();
        client
    }

    async fn connect_and_establish(&self) -> TcpStream {
        let mut client = self.connect().await;
        tokio::time::timeout(BOUND, exchange_open(&mut client, MEMBER_ASN))
            .await
            .expect("the neighbor's connection is accepted");
        self.wait_for("the neighbor establishes", |peer| {
            peer.is_some_and(|peer| peer.state == SessionState::Established)
        })
        .await;
        client
    }

    async fn stop(self) {
        self.tx.send(PeerManagerCommand::Shutdown).await.unwrap();
        let [manager, rib] = self.tasks;
        tokio::time::timeout(BOUND, manager)
            .await
            .expect("the manager stops")
            .unwrap();
        rib.abort();
    }
}

async fn removed_and_accepted_again(release: Release) {
    let lab = Lab::start(true, release).await;
    request!(
        lab,
        SetGracefulShutdown {
            peer: Some(key(PEER)),
            enabled: true
        }
    )
    .unwrap();
    assert_eq!(lab.slots(), Some(1.0));
    lab.release(release).await;

    let dialed = tokio::time::timeout(Duration::from_secs(2), lab.listener.accept()).await;
    assert!(dialed.is_err(), "{release:?}: the daemon dialed out");
    assert!(
        lab.peer().await.is_none(),
        "{release:?}: the member is gone"
    );
    assert_eq!(lab.slots(), Some(0.0), "{release:?}: its slot is free");

    let _client = lab.connect_and_establish().await;
    let peer = lab.peer().await.unwrap();
    assert!(peer.enabled && peer.is_dynamic);
    assert!(
        peer.graceful_shutdown_advertise_intent,
        "{release:?}: the graceful shutdown set before still applies"
    );
    assert_eq!(lab.slots(), Some(1.0));
    lab.stop().await;
}

/// Red on the parent: enable starts the session, which dials the listener.
#[tokio::test]
async fn enabling_a_disabled_member_removes_it_and_never_dials() {
    removed_and_accepted_again(Release::Enable).await;
}

/// Red on the parent: the expired hold-down starts the session, which dials
/// the listener.
#[tokio::test]
async fn the_timed_prefix_limit_restart_removes_a_member_and_never_dials() {
    removed_and_accepted_again(Release::TimedRestart).await;
}

/// Control: a configured neighbor is still dialed on both paths.
#[tokio::test]
async fn a_configured_neighbor_is_still_dialed() {
    for release in [Release::Enable, Release::TimedRestart] {
        let lab = Lab::start(false, release).await;
        lab.release(release).await;
        tokio::time::timeout(BOUND, lab.listener.accept())
            .await
            .unwrap_or_else(|_| panic!("{release:?}: the daemon dials"))
            .unwrap();
        assert!(lab.peer().await.unwrap().enabled);
        lab.stop().await;
    }
}

/// The whole cycle on accepted connections. A connection while disabled is
/// refused, and one right behind enable creates a new member in the one slot.
/// A disable and enable without a pause, while the disable still closes the
/// established session, also removes the member. Red on the parent: the old
/// member takes the connection over.
#[tokio::test]
async fn a_connection_right_behind_enable_creates_one_new_member() {
    let lab = Lab::start(true, Release::Enable).await;
    let _first = lab.connect_and_establish().await;
    lab.disable().await;
    let mut refused = lab.connect().await;
    assert_eq!(
        tokio::time::timeout(BOUND, refused.read(&mut [0; 1]))
            .await
            .expect("a disabled member refuses the connection")
            .unwrap_or(0),
        0
    );

    let mut events = subscribe_session_events(&lab.tx).await;
    let (reply, enabled) = oneshot::channel();
    lab.tx
        .send(PeerManagerCommand::EnablePeer {
            peer: key(PEER),
            reply,
        })
        .await
        .unwrap();
    let _second = lab.connect_and_establish().await;
    enabled.await.unwrap().unwrap();
    assert_eq!(lab.slots(), Some(1.0), "one slot for the one neighbor");
    let mut presence = Vec::new();
    while let Ok(event) = events.try_recv() {
        if let SessionEvent::Lifecycle(event) = event.as_ref()
            && matches!(
                event.event_type,
                SessionLifecycleEventType::PeerEnabled
                    | SessionLifecycleEventType::PeerRemoved
                    | SessionLifecycleEventType::PeerAdded
            )
        {
            presence.push(event.event_type);
        }
    }
    assert_eq!(
        presence,
        [
            SessionLifecycleEventType::PeerEnabled,
            SessionLifecycleEventType::PeerRemoved,
            SessionLifecycleEventType::PeerAdded,
        ]
    );

    lab.release(Release::Enable).await;
    lab.wait_for("the member is removed", |peer| peer.is_none())
        .await;
    assert_eq!(lab.slots(), Some(0.0));
    lab.stop().await;
}

/// Enable on a member that was never disabled leaves its session alone.
#[tokio::test]
async fn enabling_a_live_member_keeps_its_session() {
    let lab = Lab::start(true, Release::Enable).await;
    let mut client = lab.connect_and_establish().await;
    let mut events = subscribe_session_events(&lab.tx).await;
    request!(lab, EnablePeer { peer: key(PEER) }).unwrap();
    let closed = tokio::time::timeout(Duration::from_millis(500), async {
        while client.read(&mut [0; 64]).await.unwrap_or(0) > 0 {}
    });
    assert!(closed.await.is_err(), "the connection stays open");
    let peer = lab.peer().await.unwrap();
    assert!(peer.enabled && peer.state == SessionState::Established);
    while let Ok(event) = events.try_recv() {
        if let SessionEvent::Lifecycle(event) = event.as_ref() {
            assert_eq!(event.event_type, SessionLifecycleEventType::PeerEnabled);
        }
    }
    lab.stop().await;
}

/// A manager with one disabled dynamic member on `handle`.
fn disabled_member(handle: PeerHandle) -> PeerManager {
    let mut mgr = dynamic_test_manager();
    insert_test_dynamic_managed_peer(
        &mut mgr,
        PEER,
        1,
        handle,
        false,
        IpAddr::V4(Ipv4Addr::new(127, 0, 0, 0)),
        8,
        "ix-members",
    );
    mgr
}

/// [`disabled_member`] with a real session that was never started.
fn idle_member() -> PeerManager {
    let mut mgr = disabled_member(closed_peer_handle());
    let handle = PeerHandle::spawn_with_identity(
        mgr.peers[&key(PEER)].transport_config.clone(),
        BgpMetrics::new(),
        mgr.rib_tx.clone(),
        None,
        None,
        Some(mgr.session_notify_tx.clone()),
        None,
        None,
        None,
        false,
        SessionIdentity::primary(1),
    );
    mgr.peers.replace_handle(&key(PEER), handle, 1);
    mgr
}

/// A disable whose `Stop` the session never took leaves a disabled member
/// with a live session. Enable keeps that session; its own end removes the
/// member later.
#[tokio::test]
async fn enabling_a_disabled_member_with_a_live_session_keeps_it() {
    let mut mgr = disabled_member(fake_peer_handle(
        PEER,
        SessionState::Established,
        None,
        Arc::new(FakePeerCounters::default()),
    ));
    mgr.enable_peer(key(PEER)).await.unwrap();
    mgr.drain_ready_session_notifications(None).await;
    assert!(mgr.peers[&key(PEER)].enabled);
    assert_eq!(mgr.peers[&key(PEER)].session_id(), 1);
    assert_eq!(mgr.dynamic_peer_count, 1);
}

/// A disable that arrives before the removal ran wins, and the next enable
/// removes the member once.
#[tokio::test]
async fn a_disable_right_behind_enable_keeps_the_member_disabled() {
    let mut mgr = idle_member();
    mgr.enable_peer(key(PEER)).await.unwrap();
    mgr.disable_peer(key(PEER), None).await.unwrap();
    session_in(&mgr, SessionState::Idle).await;
    mgr.drain_ready_session_notifications(None).await;
    assert!(!mgr.peers[&key(PEER)].enabled);
    assert_eq!(mgr.dynamic_peer_count, 1);

    mgr.enable_peer(key(PEER)).await.unwrap();
    mgr.enable_peer(key(PEER)).await.unwrap();
    session_in(&mgr, SessionState::Idle).await;
    mgr.drain_ready_session_notifications(None).await;
    assert!(mgr.peers.is_empty());
    assert_eq!(mgr.dynamic_peer_count, 0);
}

/// A policy walk that starts before the removal ran keeps the member until
/// it ends: it captured the peer table.
#[tokio::test]
async fn the_removal_waits_for_the_walk_that_owns_the_actor() {
    let mut mgr = idle_member();
    mgr.enable_peer(key(PEER)).await.unwrap();
    session_in(&mgr, SessionState::Idle).await;
    assert!(mgr.begin_owned_walk());
    mgr.serve_owned_walk_events().await;
    assert!(mgr.peers.contains_key(&key(PEER)), "held for the walk");
    mgr.end_owned_walk();
    mgr.drain_ready_session_notifications(None).await;
    assert!(mgr.peers.is_empty());
    assert_eq!(mgr.dynamic_peer_count, 0);
}

/// A session that cannot take its `Start` fails the release: the member
/// stays latched with its one timed attempt spent, and an enable fails
/// without clearing the latch.
#[tokio::test(start_paused = true)]
async fn a_failed_release_keeps_the_latch() {
    let full = || {
        let (commands, receiver) = mpsc::channel(1);
        commands.try_send(PeerCommand::Start).unwrap();
        let task = tokio::spawn(async move {
            let _held = receiver;
            std::future::pending().await
        });
        PeerHandle::from_parts(commands, task)
    };
    for (handle, cause) in [
        (closed_peer_handle(), "session task exited"),
        (full(), "timed out"),
    ] {
        let mut mgr = disabled_member(handle);
        mgr.current_config
            .peer_groups
            .get_mut("ix-members")
            .unwrap()
            .max_prefix_restart_seconds = std::num::NonZeroU32::new(1);
        mgr.peers
            .get_mut(&key(PEER))
            .unwrap()
            .max_prefix_restart_seconds = Some(1);
        mgr.test_install_max_prefix_latch(&key(PEER), "max-prefix".to_string(), Some(1));
        tokio::time::advance(Duration::from_secs(1)).await;
        mgr.handle_due_max_prefix_restarts().await;
        let latch = &mgr.max_prefix_latches[&key(PEER)];
        assert!(latch.deadline.is_none(), "one attempt");
        assert!(
            latch.error.contains(cause) && latch.error.contains("127.0.0.1 enable"),
            "{}",
            latch.error
        );

        mgr.enable_peer(key(PEER)).await.unwrap_err();
        mgr.drain_ready_session_notifications(None).await;
        assert!(!mgr.peers[&key(PEER)].enabled);
        assert!(mgr.max_prefix_latches.contains_key(&key(PEER)));
        assert_eq!(mgr.dynamic_peer_count, 1);
    }
}

/// An Established session at [`PEER`] with a BFD session, on a real RIB. It
/// was accepted from a range; a configured neighbor's is the same session
/// without the range. Whatever it dials reaches the returned listener.
async fn established(dynamic: bool) -> (super::dynamic_bfd::Lab, TcpListener, TcpStream) {
    let mut lab = super::dynamic_bfd::lab(super::dynamic_bfd::range_bfd_config());
    lab.accept(PEER).await;
    let mgr = &mut lab.mgr;
    let listener = TcpListener::bind((PEER, 0)).await.unwrap();
    let managed = mgr.peers.get_mut(&key(PEER)).unwrap();
    managed.transport_config.remote_addr = listener.local_addr().unwrap();
    managed.transport_config.peer.connect_retry_secs = 1;
    if !dynamic {
        managed.is_dynamic = false;
        managed.accepted_dynamic_range = None;
        managed.transport_config.accepted_dynamic_range = None;
    }
    let transport = managed.transport_config.clone();
    // The accepted session would dial the BGP port: replace it by one that
    // dials the listener.
    let (stream, mut client) = super::inbound_admission::localhost_inbound_stream().await;
    let session_id = mgr.allocate_session_id();
    let handle = PeerHandle::spawn_inbound_with_identity(
        transport,
        mgr.metrics.clone(),
        mgr.rib_tx.clone(),
        None,
        None,
        stream,
        Some(mgr.session_notify_tx.clone()),
        None,
        None,
        None,
        false,
        SessionIdentity::primary(session_id),
    );
    handle.start_inbound_timeout(0, BOUND).await.unwrap();
    let (accepted, _) = mgr
        .peers
        .replace_handle(&key(PEER), handle, session_id)
        .unwrap();
    mgr.register_session(session_id, &key(PEER));
    accepted.shutdown().await.unwrap().unwrap();
    tokio::time::timeout(BOUND, exchange_open(&mut client, MEMBER_ASN))
        .await
        .unwrap();
    session_in(mgr, SessionState::Established).await;
    mgr.drain_ready_session_notifications(None).await;
    (lab, listener, client)
}

/// Wait until the session at [`PEER`] took every earlier command and is in
/// `state`, without handling its notifications.
async fn session_in(mgr: &PeerManager, state: SessionState) {
    tokio::time::timeout(BOUND, async {
        while mgr.peers[&key(PEER)]
            .handle()
            .query_state()
            .await
            .unwrap()
            .fsm_state
            != state
        {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("the session reaches {state:?}"));
}

/// Whether the daemon dials within two reconnect intervals.
async fn dials(listener: &TcpListener) -> bool {
    tokio::time::timeout(Duration::from_secs(2), listener.accept())
        .await
        .is_ok()
}

/// BFD comes Up after its Down closed the session, before the manager handled
/// that close. A configured neighbor is started again; a dynamic one is
/// removed once. Red on the parent: both are dialed.
#[tokio::test]
async fn bfd_up_ahead_of_the_close_never_dials_a_member() {
    for dynamic in [true, false] {
        let (mut lab, listener, _client) = established(dynamic).await;
        let revision = lab.member(PEER).unwrap().revision;
        lab.mgr
            .handle_bfd_state_change(crate::bfd_runtime::BfdStateChange {
                revision,
                ..down(PEER)
            })
            .await;
        session_in(&lab.mgr, SessionState::Idle).await;
        lab.mgr
            .handle_bfd_state_change(crate::bfd_runtime::BfdStateChange {
                revision,
                ..up(PEER)
            })
            .await;
        assert_eq!(dials(&listener).await, !dynamic, "dynamic: {dynamic}");
        lab.mgr.drain_ready_session_notifications(None).await;
        assert_eq!(lab.mgr.peers.contains_key(&key(PEER)), !dynamic);
        assert_eq!(lab.mgr.dynamic_peer_count, usize::from(!dynamic));
    }
}

/// The neighbor closes the connection while a policy walk owns the manager,
/// so the walk holds the close. A configured neighbor is dialed again; a
/// dynamic one waits for the walk and is removed, retained for its Graceful
/// Restart as after any lost connection. Red on the parent: its session dials
/// when the reconnect wait ends.
#[tokio::test]
async fn a_walk_that_holds_the_close_never_lets_a_member_dial() {
    for dynamic in [true, false] {
        let (mut lab, listener, client) = established(dynamic).await;
        assert!(lab.mgr.begin_owned_walk());
        drop(client);
        session_in(&lab.mgr, SessionState::Idle).await;
        lab.mgr.serve_owned_walk_events().await;
        assert!(lab.mgr.peers.contains_key(&key(PEER)), "held for the walk");
        assert_eq!(dials(&listener).await, !dynamic, "dynamic: {dynamic}");
        lab.mgr.serve_owned_walk_events().await;
        lab.mgr.end_owned_walk();
        lab.mgr.drain_ready_session_notifications(None).await;
        assert_eq!(lab.mgr.peers.contains_key(&key(PEER)), !dynamic);
        let retained = lab.mgr.retained_dynamic.contains_key(&key(PEER));
        assert_eq!(retained, dynamic);
        assert_eq!(lab.mgr.dynamic_peer_count, 1, "one slot, held once");
    }
}

/// Releasing a disabled dynamic peer also retires its pending inbound candidate
/// and unregisters both sessions.
#[tokio::test]
async fn disabled_dynamic_release_stops_pending_candidate() {
    struct DropFlag(Arc<AtomicBool>);
    impl Drop for DropFlag {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    let counters = Arc::new(FakePeerCounters::default());
    let primary = fake_peer_handle(PEER, SessionState::Idle, None, counters.clone());
    let mut mgr = disabled_member(primary);
    mgr.dynamic_ranges.clear();
    let aborted = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&aborted);
    let (pending_tx, pending_rx) = mpsc::channel(1);
    let pending_task = tokio::spawn(async move {
        let _flag = DropFlag(flag);
        let _held = pending_rx;
        std::future::pending::<Result<(), rustbgpd_transport::TransportError>>().await
    });
    attach_test_pending_inbound(
        &mut mgr,
        PEER,
        PeerHandle::from_parts(pending_tx, pending_task),
        2,
    );

    assert_eq!(mgr.release_unadmitted_idle_dynamic().await, 1);
    assert!(mgr.peers.is_empty());
    assert_eq!(mgr.dynamic_peer_count, 0);
    assert!(
        aborted.load(Ordering::SeqCst),
        "the pending candidate aborted"
    );
    assert!(mgr.session_index.is_empty());
    assert_eq!(counters.stop.load(Ordering::SeqCst), 1);
}
