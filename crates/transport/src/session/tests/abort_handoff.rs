//! A session task that is cancelled (a bounded shutdown that ran out its
//! deadline, a transport-safety abort) still retires its session in the RIB:
//! the RIB-bound messages it held, then a `PeerDown` for an Established
//! epoch it never closed, in session order.
//!
//! The RIB here is a real `RibManager` behind a relay the test forwards by
//! hand, so "the RIB mailbox is full" is a state the test holds rather than
//! a race, and the clock is paused, so the shutdown deadline is exact.
use super::run_loop::negotiate_graceful_restart;
use super::*;
use crate::{PeerHandle, PeerShutdownError};

const RELAY: usize = 64;
const SHUTDOWN_BOUND: Duration = Duration::from_millis(500);

pub(super) fn first() -> Ipv4Prefix {
    Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24)
}
fn second() -> Ipv4Prefix {
    Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24)
}

pub(super) struct GatedRib {
    pub(super) relay_tx: mpsc::Sender<RibUpdate>,
    relay_rx: mpsc::Receiver<RibUpdate>,
    pub(super) rib_tx: mpsc::Sender<RibUpdate>,
    pub(super) metrics: BgpMetrics,
    /// Session-end messages forwarded to the RIB so far, in order.
    pub(super) ends: Vec<(&'static str, u64)>,
    /// Every forwarded message from a session, as `(kind, session id)`.
    forwarded: Vec<(&'static str, u64)>,
    /// Every message forwarded through the relay other than its fillers.
    from_sessions: usize,
    /// Session ends forwarded as `LateSessionEnd`.
    pub(super) late_ends: usize,
}

impl GatedRib {
    pub(super) fn spawn() -> Self {
        let (relay_tx, relay_rx) = mpsc::channel(RELAY);
        let (rib_tx, rib_rx) = mpsc::channel(RELAY);
        let (_query_tx, query_rx) = mpsc::channel(8);
        let metrics = BgpMetrics::new();
        tokio::spawn(
            rustbgpd_rib::RibManager::new(rib_rx, query_rx, None, None, metrics.clone()).run(),
        );
        Self {
            relay_tx,
            relay_rx,
            rib_tx,
            metrics,
            ends: Vec::new(),
            forwarded: Vec::new(),
            from_sessions: 0,
            late_ends: 0,
        }
    }

    /// Stop draining: every relay slot is taken, as when the RIB actor is
    /// inside one long turn.
    pub(super) fn hold_full(&self) {
        while self
            .relay_tx
            .try_send(placeholder_routes_received())
            .is_ok()
        {}
    }

    /// Forward everything the senders can deliver. The paused clock only
    /// advances once every task is idle, so the timeout is the handshake
    /// for "nothing further is coming", not a wall-clock wait.
    pub(super) async fn release(&mut self) {
        while let Ok(Some(update)) =
            tokio::time::timeout(Duration::from_millis(10), self.relay_rx.recv()).await
        {
            let late = matches!(&update, RibUpdate::LateSessionEnd(_));
            self.late_ends += usize::from(late);
            let seen = match match &update {
                RibUpdate::LateSessionEnd(end) => end.as_ref(),
                update => update.unmetered(),
            } {
                RibUpdate::PeerUp { session_id, .. } => Some(("PeerUp", *session_id)),
                RibUpdate::PeerDown { session_id, .. } => Some(("PeerDown", *session_id)),
                RibUpdate::PeerGracefulRestart { session_id, .. } => {
                    Some(("PeerGracefulRestart", *session_id))
                }
                RibUpdate::RoutesReceived { session_id, .. } if *session_id != 0 => {
                    Some(("RoutesReceived", *session_id))
                }
                _ => None,
            };
            self.from_sessions += usize::from(!matches!(
                &update,
                RibUpdate::RoutesReceived { session_id: 0, .. }
            ));
            if let Some(seen) = seen {
                self.forwarded.push(seen);
                if seen.0 == "PeerDown" || seen.0 == "PeerGracefulRestart" {
                    self.ends.push(seen);
                }
            }
            self.rib_tx.send(update).await.unwrap();
        }
    }

    /// Free one relay slot, as a RIB that handles one message and stalls
    /// again.
    async fn forward_one(&mut self) {
        let update = self.relay_rx.recv().await.unwrap();
        self.rib_tx.send(update).await.unwrap();
    }

    /// What the sessions delivered since `mark`, as `(kind, session id)`.
    fn forwarded_since(&self, mark: usize) -> &[(&'static str, u64)] {
        &self.forwarded[mark..]
    }

    fn stale_teardowns_ignored(&self, peer: PeerId) -> f64 {
        counter_value(
            &self.metrics,
            "bgp_rib_stale_peer_down_ignored_total",
            &peer.label(),
        )
    }

    /// Loc-RIB size once the RIB has handled everything forwarded so far.
    pub(super) async fn loc_rib_count(&self) -> usize {
        let (reply, count) = oneshot::channel();
        self.rib_tx
            .send(RibUpdate::QueryLocRibCount { reply })
            .await
            .unwrap();
        count.await.unwrap()
    }

    pub(super) async fn retained_stale(&self, peer: PeerId) -> usize {
        let (reply, count) = oneshot::channel();
        self.rib_tx
            .send(RibUpdate::QueryPeerRetainedStale { peer, reply })
            .await
            .unwrap();
        count.await.unwrap()
    }

    fn failovers(&self, peer: PeerId) -> f64 {
        counter_value(
            &self.metrics,
            "bgp_rib_outbound_registration_failover_total",
            &peer.label(),
        )
    }
}

/// An Established session `id` for the one test peer, delivering to `rib`
/// through the relay.
pub(super) async fn established(
    rib: &GatedRib,
    id: u64,
) -> (PeerSession, mpsc::Sender<PeerCommand>, TcpStream) {
    established_on(rib.relay_tx.clone(), id, None).await
}

/// An Established session `id` delivering to `rib_tx`, under the neighbor's
/// allocated RIB handle when it has one.
async fn established_on(
    rib_tx: mpsc::Sender<RibUpdate>,
    id: u64,
    rib_peer: Option<PeerId>,
) -> (PeerSession, mpsc::Sender<PeerCommand>, TcpStream) {
    established_superseding(rib_tx, id, rib_peer, None).await
}

/// As [`established_on`], spawned as the replacement of the retired
/// session `supersedes`.
async fn established_superseding(
    rib_tx: mpsc::Sender<RibUpdate>,
    id: u64,
    rib_peer: Option<PeerId>,
    supersedes: Option<u64>,
) -> (PeerSession, mpsc::Sender<PeerCommand>, TcpStream) {
    established_with(rib_tx, id, rib_peer, supersedes, |_| {}, Vec::new()).await
}

/// As [`established_superseding`], with `prepare` applied before the OPEN
/// exchange and `offered` added to the peer's OPEN.
async fn established_with(
    rib_tx: mpsc::Sender<RibUpdate>,
    id: u64,
    rib_peer: Option<PeerId>,
    supersedes: Option<u64>,
    prepare: impl FnOnce(&mut PeerSession),
    offered: Vec<Capability>,
) -> (PeerSession, mpsc::Sender<PeerCommand>, TcpStream) {
    let (mut session, commands) = idle_session(rib_tx, id, rib_peer, supersedes);
    prepare(&mut session);
    let (client, server) = connected_stream_pair().await;
    session.test_install_stream(client);
    session.drive_fsm(Event::ManualStart).await;
    let mut capabilities = vec![
        Capability::MultiProtocol {
            afi: Afi::Ipv4,
            safi: Safi::Unicast,
        },
        Capability::FourOctetAs { asn: 65002 },
    ];
    capabilities.extend(offered);
    session
        .drive_fsm(Event::OpenReceived(rustbgpd_wire::OpenMessage {
            version: 4,
            my_as: 65002,
            hold_time: 90,
            bgp_identifier: Ipv4Addr::new(10, 0, 0, 2),
            capabilities,
        }))
        .await;
    session.drive_fsm(Event::KeepaliveReceived).await;
    assert_eq!(session.fsm.state(), SessionState::Established);
    (session, commands, server)
}

/// A session for the one test peer that has not connected yet.
pub(super) fn idle_session(
    rib_tx: mpsc::Sender<RibUpdate>,
    id: u64,
    rib_peer: Option<PeerId>,
    supersedes: Option<u64>,
) -> (PeerSession, mpsc::Sender<PeerCommand>) {
    let mut peer_config = PeerConfig::new(65001, 65002, Ipv4Addr::new(10, 0, 0, 1));
    peer_config.connect_retry_secs = 30;
    peer_config.families = vec![(Afi::Ipv4, Safi::Unicast)];
    peer_config.gr_restart_time = 120;
    let mut config = TransportConfig::new(peer_config, "10.0.0.2:179".parse().unwrap());
    config.supersedes_session = supersedes;
    if let Some(peer) = rib_peer {
        config.rib_peer = crate::RibPeerSlot::assigned(peer);
    }
    let (commands, command_rx) = mpsc::channel(8);
    let session = PeerSession::new_with_identity_and_lifecycle(
        config,
        BgpMetrics::new(),
        command_rx,
        rib_tx,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        false,
        SessionIdentity::primary(id),
    );
    (session, commands)
}

/// Graceful restart for IPv4 unicast with a restart time the test's clock
/// never reaches, so retention ends only by a message.
fn negotiate_restart(session: &mut PeerSession) {
    negotiate_graceful_restart(session, false);
    let mut negotiated = (*session.negotiated.clone().unwrap()).clone();
    negotiated.peer_restart_time = 120;
    session.negotiated = Some(Arc::new(negotiated));
}

pub(super) fn receive(session: &mut PeerSession, prefix: Ipv4Prefix) {
    session.read_buf.buf.extend_from_slice(
        &rustbgpd_wire::encode_message(&Message::Update(ipv4_announce(prefix, 0, false))).unwrap(),
    );
}

pub(super) async fn tcp_fails(session: &mut PeerSession) {
    session.handle_tcp_disconnect();
    session.drive_fsm(Event::TcpConnectionFails).await;
}

/// Own the session as production does: a task that runs it and drops it.
fn owned(session: PeerSession, commands: mpsc::Sender<PeerCommand>) -> PeerHandle {
    PeerHandle::from_parts(
        commands,
        tokio::spawn(async move {
            let mut session = session;
            session.run().await
        }),
    )
}

/// The bounded shutdown runs out its whole deadline, then aborts the task.
async fn shutdown_times_out(handle: PeerHandle) {
    let started = tokio::time::Instant::now();
    let outcome = handle.shutdown_timeout(SHUTDOWN_BOUND).await;
    assert!(
        matches!(outcome, Err(PeerShutdownError::TimedOut { .. })),
        "the shutdown must run out its deadline behind the full RIB: {outcome:?}"
    );
    assert_eq!(started.elapsed(), SHUTDOWN_BOUND);
}

/// The reported sequence. The RIB mailbox is full when S1's TCP fails, so
/// S1's `PeerDown` is held; the replacement path shuts S1 down within the
/// 500 ms bound, which expires and aborts the task. The RIB must still see
/// S1 end: its route is withdrawn although no replacement has established,
/// and once S2 establishes and later goes down under graceful restart, S2's
/// routes are retained as stale instead of the registration failing over to
/// the dead S1.
/// Mutation-red: with the aborted task's held messages dropped, no
/// `PeerDown{1}` arrives, S1's route stays installed, and S2's teardown
/// fails over (one failover, nothing retained).
#[tokio::test(start_paused = true)]
async fn aborted_shutdown_behind_a_full_rib_still_retires_the_session() {
    let mut rib = GatedRib::spawn();
    let (mut s1, s1_commands, _s1_peer) = established(&rib, 1).await;
    let peer = s1.rib_peer();
    receive(&mut s1, first());
    s1.process_read_buffer().await;
    rib.release().await;
    assert_eq!(rib.loc_rib_count().await, 1, "S1's route is installed");

    rib.hold_full();
    tcp_fails(&mut s1).await;
    assert!(
        matches!(
            s1.rib_backlog.back(),
            Some((RibUpdate::PeerDown { session_id: 1, .. }, _))
        ),
        "S1's PeerDown is held for the full RIB"
    );
    shutdown_times_out(owned(s1, s1_commands)).await;

    rib.release().await;
    let s1_ends = rib.ends.clone();
    assert_eq!(rib.late_ends, 1, "the hand-off marks the held end as late");
    let routes_after_s1 = rib.loc_rib_count().await;

    let (mut s2, _s2_commands, _s2_peer) = established(&rib, 2).await;
    negotiate_restart(&mut s2);
    receive(&mut s2, second());
    s2.process_read_buffer().await;
    rib.release().await;
    assert_eq!(rib.loc_rib_count().await, 1, "only S2's route is installed");
    tcp_fails(&mut s2).await;
    rib.release().await;

    assert_eq!(
        (
            s1_ends,
            routes_after_s1,
            rib.failovers(peer),
            rib.retained_stale(peer).await,
        ),
        (vec![("PeerDown", 1)], 0, 0.0, 1),
        "(S1 session ends delivered, routes left after S1 ended, \
         failovers on S2's teardown, S2 routes retained as stale)"
    );
}

/// Held route updates with no session end behind them: the session is
/// Established and parked on an UPDATE when its task is aborted without a
/// command, as the TCP-AO fail-closed path does. The held UPDATE is
/// delivered first, then the `PeerDown` the session never got to queue.
/// Mutation-red: without the hand-off neither arrives and the session stays
/// registered; a `PeerDown` delivered ahead of the held UPDATE breaks the
/// session order asserted here.
#[tokio::test(start_paused = true)]
async fn abort_while_parked_delivers_held_routes_then_closes_the_epoch() {
    let mut rib = GatedRib::spawn();
    let (mut s1, s1_commands, _s1_peer) = established(&rib, 1).await;
    rib.release().await;
    rib.hold_full();
    receive(&mut s1, first());
    s1.process_read_buffer().await;
    assert_eq!(s1.rib_backlog.len(), 1, "the UPDATE is held");
    let mark = rib.forwarded.len();

    owned(s1, s1_commands)
        .abort_for_transport_safety_and_wait()
        .await;
    rib.release().await;

    assert_eq!(
        rib.forwarded_since(mark),
        [("RoutesReceived", 1), ("PeerDown", 1)]
    );
    assert_eq!(rib.loc_rib_count().await, 0);
}

/// The same hand-off for a session that charges its routes to an ingest
/// budget, as every session outside these fixtures does: the held message
/// crosses the hand-off with its permit, reaches the RIB ahead of the
/// `PeerDown`, and the RIB returns the budget when it has finished it.
/// Mutation-red: a hand-off that drops a metered message forwards only the
/// `PeerDown`.
#[tokio::test(start_paused = true)]
async fn abort_while_parked_hands_off_metered_routes_with_their_permit() {
    let mut rib = GatedRib::spawn();
    let (mut s1, s1_commands, _s1_peer) = established(&rib, 1).await;
    let budget = rustbgpd_rib::ingest_budget::IngestBudget::new();
    s1.ingest_budget = Some(Arc::clone(&budget));
    rib.release().await;
    rib.hold_full();
    receive(&mut s1, first());
    s1.process_read_buffer().await;
    assert!(matches!(
        s1.rib_backlog.front(),
        Some((RibUpdate::SessionRoutes { .. }, _))
    ));
    assert_eq!(budget.unfinished(), 1, "held, charged");
    let mark = rib.forwarded.len();

    owned(s1, s1_commands)
        .abort_for_transport_safety_and_wait()
        .await;
    assert_eq!(budget.unfinished(), 1, "the permit crosses the hand-off");
    rib.release().await;

    assert_eq!(
        rib.forwarded_since(mark),
        [("RoutesReceived", 1), ("PeerDown", 1)]
    );
    assert_eq!(rib.loc_rib_count().await, 0);
    assert_eq!(budget.unfinished(), 0, "the RIB finished the message");
}

/// Nothing held at the abort: an idle Established session aborted with the
/// non-waiting call the TCP-AO rotation uses still closes its epoch, and
/// with room in the RIB channel it does so in the drop itself.
/// Mutation-red: without the `PeerDown` for the open epoch the aborted
/// session's route stays installed.
#[tokio::test(start_paused = true)]
async fn abort_of_an_idle_established_session_closes_its_epoch() {
    let mut rib = GatedRib::spawn();
    let (mut s1, s1_commands, _s1_peer) = established(&rib, 1).await;
    receive(&mut s1, first());
    s1.process_read_buffer().await;
    rib.release().await;
    assert_eq!(rib.loc_rib_count().await, 1);

    let metrics = s1.metrics.clone();
    let flap_counter = s1.config.neighbor_counters.clone();
    let peer_label = s1.peer_label.clone();
    let flaps_before = session_counter(
        &metrics,
        "bgp_session_flaps_total",
        &[("peer", &peer_label)],
    );
    let transitions_before = established_idle_transitions(&metrics, &peer_label);
    let operator_flaps_before = flap_counter.flaps();

    let handle = owned(s1, s1_commands);
    handle.abort_for_transport_safety();
    rib.release().await;

    assert_eq!(rib.ends, [("PeerDown", 1)]);
    assert_eq!(rib.late_ends, 1, "the drop's own PeerDown is marked late");
    assert_eq!(rib.loc_rib_count().await, 0);
    assert_eq!(
        session_counter(
            &metrics,
            "bgp_session_flaps_total",
            &[("peer", &peer_label)]
        ),
        flaps_before + 1.0,
        "an aborted Established session is one flap"
    );
    assert_eq!(
        established_idle_transitions(&metrics, &peer_label),
        transitions_before + 1.0
    );
    assert_eq!(flap_counter.flaps(), operator_flaps_before + 1);
}

fn session_counter(metrics: &BgpMetrics, family: &str, labels: &[(&str, &str)]) -> f64 {
    counter_samples(metrics, family)
        .into_iter()
        .find_map(|(row, value)| {
            labels
                .iter()
                .all(|(name, expected)| row.get(*name).map(String::as_str) == Some(*expected))
                .then_some(value)
        })
        .unwrap_or(0.0)
}

fn established_idle_transitions(metrics: &BgpMetrics, peer: &str) -> f64 {
    session_counter(
        metrics,
        "bgp_session_state_transitions_total",
        &[("peer", peer), ("from", "established"), ("to", "idle")],
    )
}

/// A session task that panics inside its run loop unwinds through the
/// session's drop without running `SessionDown`. The drop still closes the
/// open epoch, as for an abort, and with a `PeerDown`: the panic is a local
/// failure with no NOTIFICATION exchanged and no session left to resume
/// from, so the routes are withdrawn rather than retained under the peer's
/// graceful restart.
/// Mutation-red: skipping the RIB hand-off while unwinding leaves the route
/// installed and no session end delivered.
#[tokio::test(start_paused = true)]
async fn panicked_session_task_withdraws_its_routes() {
    let mut rib = GatedRib::spawn();
    let (mut s1, s1_commands, _s1_peer) = established(&rib, 1).await;
    let peer = s1.rib_peer();
    negotiate_restart(&mut s1);
    receive(&mut s1, first());
    s1.process_read_buffer().await;
    rib.release().await;
    assert_eq!(rib.loc_rib_count().await, 1);

    let metrics = s1.metrics.clone();
    let flap_counter = s1.config.neighbor_counters.clone();
    let peer_label = s1.peer_label.clone();
    let flaps_before = session_counter(
        &metrics,
        "bgp_session_flaps_total",
        &[("peer", &peer_label)],
    );
    let transitions_before = established_idle_transitions(&metrics, &peer_label);
    let operator_flaps_before = flap_counter.flaps();

    let (fail, failure) = oneshot::channel::<()>();
    let task = tokio::spawn(async move {
        let _commands = s1_commands;
        let mut session = s1;
        tokio::select! {
            biased;
            _ = session.run() => unreachable!("the run loop outlives the test"),
            _ = failure => panic!("session task panicked"),
        }
    });
    // The run loop parks on its peer before the panic is injected.
    tokio::task::yield_now().await;
    fail.send(()).unwrap();
    assert!(task.await.unwrap_err().is_panic());
    rib.release().await;

    // A crashed task never runs its SessionDown transition; the lease drop
    // counts the teardown as one flap in both the metric and the neighbor's
    // operator-facing counter.
    assert_eq!(
        session_counter(
            &metrics,
            "bgp_session_flaps_total",
            &[("peer", &peer_label)]
        ),
        flaps_before + 1.0
    );
    assert_eq!(
        established_idle_transitions(&metrics, &peer_label),
        transitions_before + 1.0
    );
    assert_eq!(flap_counter.flaps(), operator_flaps_before + 1);

    assert_eq!(rib.ends, [("PeerDown", 1)]);
    assert_eq!(rib.loc_rib_count().await, 0);
    assert_eq!(rib.retained_stale(peer).await, 0);
}

/// A graceful-restart end held at the abort is delivered as it was queued:
/// the routes are retained as the session's capabilities say, and no
/// `PeerDown` follows it to purge them.
/// Mutation-red: without the hand-off nothing is retained as stale;
/// closing the epoch again after the held end purges the retained route.
#[tokio::test(start_paused = true)]
async fn held_graceful_restart_end_is_delivered_and_retains_the_routes() {
    let mut rib = GatedRib::spawn();
    let (mut s1, s1_commands, _s1_peer) = established(&rib, 1).await;
    let peer = s1.rib_peer();
    negotiate_restart(&mut s1);
    receive(&mut s1, first());
    s1.process_read_buffer().await;
    rib.release().await;

    rib.hold_full();
    tcp_fails(&mut s1).await;
    shutdown_times_out(owned(s1, s1_commands)).await;
    rib.release().await;

    assert_eq!(rib.ends, [("PeerGracefulRestart", 1)]);
    assert_eq!(rib.retained_stale(peer).await, 1);
}

/// What the peer's OPEN offers for retention in the reconnect fixture.
#[derive(Clone, Copy)]
enum Offer {
    /// No Graceful Restart capability: the session end is a `PeerDown`.
    Nothing,
    /// Graceful Restart for IPv4 unicast.
    Restart,
    /// A Graceful Restart capability listing no family, and Long-Lived
    /// Graceful Restart for IPv4 unicast (RFC 9494 §4.2).
    LongLivedOnly,
}

impl Offer {
    fn capabilities(self) -> Vec<Capability> {
        let restart = |families| Capability::GracefulRestart {
            restart_state: false,
            notification: false,
            restart_time: 120,
            families,
        };
        match self {
            Self::Nothing => Vec::new(),
            Self::Restart => vec![restart(vec![rustbgpd_wire::GracefulRestartFamily {
                afi: Afi::Ipv4,
                safi: Safi::Unicast,
                forwarding_preserved: false,
            }])],
            Self::LongLivedOnly => vec![
                restart(Vec::new()),
                Capability::LongLivedGracefulRestart(vec![rustbgpd_wire::LlgrFamily {
                    afi: Afi::Ipv4,
                    safi: Safi::Unicast,
                    forwarding_preserved: false,
                    stale_time: 3600,
                }]),
            ],
        }
    }
}

/// Fleet rows in the reconnect fixture: a full chunk of the route burst
/// needs them all.
pub(super) const FLEET_ROWS: usize = 2 * rustbgpd_rib::ingest_budget::FLEET_BYPASS_ROWS;
/// Routes in the burst: two chunks of [`FLEET_ROWS`], each waiting for
/// rows, then a small one.
pub(super) const BURST: u8 = 80;

/// One UPDATE of `count` /24s from 10.0.0.0, larger than a free envelope.
pub(super) fn receive_burst(session: &mut PeerSession, count: u8) {
    let nlri: Vec<_> = (0..count)
        .map(|index| Ipv4NlriEntry {
            path_id: 0,
            prefix: Ipv4Prefix::new(Ipv4Addr::new(10, 0, index, 0), 24),
        })
        .collect();
    let update = UpdateMessage::build(
        &nlri,
        &[],
        &[
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath {
                segments: vec![AsPathSegment::AsSequence(vec![65002])],
            }),
            PathAttribute::NextHop(Ipv4Addr::new(10, 0, 0, 2)),
        ],
        true,
        false,
        Ipv4UnicastMode::Body,
    );
    session
        .read_buf
        .buf
        .extend_from_slice(&rustbgpd_wire::encode_message(&Message::Update(update)).unwrap());
}

/// Retention as both reconnect sessions are configured.
fn retention(session: &mut PeerSession) {
    session.config.peer.graceful_restart = true;
    session.config.llgr_stale_time = 3600;
}

/// A session aborted with its held input and session end waiting for fleet
/// rows in its hand-off.
struct ParkedEnd {
    rib: GatedRib,
    peer: PeerId,
    /// Every fleet row, taken by other sessions' input until dropped.
    others: tokio::sync::OwnedSemaphorePermit,
    /// The aborted session's RIB registration, as the peer manager keeps it
    /// through the join.
    registration: crate::handle::RibRegistrationState,
}

/// Session 1, whose OPEN offers `offer`, installs one route; its route
/// burst is then parked on the fleet-wide ingest bound (the RIB channel has
/// room) and it loses its TCP connection, so its session end queues behind
/// the burst. The replacement path's bounded shutdown runs out and aborts
/// it, so its held routes and end wait in the hand-off for fleet rows.
async fn abort_with_parked_end(offer: Offer) -> ParkedEnd {
    let mut rib = GatedRib::spawn();
    let fleet = rustbgpd_rib::ingest_budget::FleetIngest::with_rows(FLEET_ROWS);
    let (mut s1, s1_commands, _s1_peer) = established_with(
        rib.relay_tx.clone(),
        1,
        None,
        None,
        retention,
        offer.capabilities(),
    )
    .await;
    let peer = s1.rib_peer();
    s1.ingest_budget = Some(rustbgpd_rib::ingest_budget::IngestBudget::new());
    s1.set_fleet_ingest(fleet.clone());
    receive(&mut s1, first());
    s1.process_read_buffer().await;
    rib.release().await;
    assert_eq!(rib.loc_rib_count().await, 1, "S1's route is installed");

    let others = fleet
        .acquire(u32::try_from(FLEET_ROWS).unwrap())
        .await
        .unwrap();
    receive_burst(&mut s1, BURST);
    s1.process_read_buffer().await;
    assert!(
        matches!(
            s1.rib_backlog.front(),
            Some((RibUpdate::SessionRoutes { .. }, _))
        ) && s1.held_for_fleet_only(),
        "the burst is held for fleet rows with room in the RIB channel"
    );
    let registration = s1.established.registration().clone();
    tcp_fails(&mut s1).await;
    shutdown_times_out(owned(s1, s1_commands)).await;
    ParkedEnd {
        rib,
        peer,
        others,
        registration,
    }
}

/// The replacement session `id` of `previous` (session `previous_id`),
/// inheriting its RIB registration as the peer manager installs it before
/// the start, established with `offer` and left running.
async fn replacement_of(
    rib: &GatedRib,
    peer: PeerId,
    id: u64,
    previous: &crate::handle::RibRegistrationState,
    previous_id: u64,
    offer: Offer,
) -> (PeerHandle, TcpStream) {
    let (session, commands, remote) = established_with(
        rib.relay_tx.clone(),
        id,
        Some(peer),
        None,
        |session| {
            retention(session);
            session
                .established
                .registration()
                .inherit(previous, previous_id);
        },
        offer.capabilities(),
    )
    .await;
    (owned(session, commands), remote)
}

/// The replacement inherits the aborted session's registration and
/// establishes while the fleet rows are still taken; its `PeerUp` needs
/// none. Both OPENs offer `offer`. Returns `(routes installed, retained as
/// stale)` once the replacement established, then the same once the fleet
/// rows return and everything is delivered, and the session messages
/// forwarded meanwhile.
async fn replacement_while_the_end_waits_for_fleet_rows(
    offer: Offer,
) -> ((usize, usize), (usize, usize), Vec<(&'static str, u64)>) {
    let ParkedEnd {
        mut rib,
        peer,
        others,
        registration,
    } = abort_with_parked_end(offer).await;
    let mark = rib.forwarded.len();
    let _s2 = replacement_of(&rib, peer, 2, &registration, 1, offer).await;
    rib.release().await;
    let established = (rib.loc_rib_count().await, rib.retained_stale(peer).await);

    drop(others);
    rib.release().await;
    let delivered = (rib.loc_rib_count().await, rib.retained_stale(peer).await);
    (established, delivered, rib.forwarded_since(mark).to_vec())
}

/// The order the RIB must see: session 1's held routes and its end, then
/// the replacement `successor`.
fn s1_tail_then(end: &'static str, successor: u64) -> Vec<(&'static str, u64)> {
    vec![
        ("RoutesReceived", 1),
        ("RoutesReceived", 1),
        ("RoutesReceived", 1),
        (end, 1),
        ("PeerUp", successor),
    ]
}

fn s1_tail_then_s2(end: &'static str) -> Vec<(&'static str, u64)> {
    s1_tail_then(end, 2)
}

/// RFC 4724 §4.2: the routes of a peer that advertised graceful restart
/// are retained as stale when its connection ends. The replacement's
/// `PeerUp` waits for the aborted session's late end, so its earlier route
/// and the held burst are retained, not reset by the replacement.
/// Mutation-red: with the `PeerUp` sent at once it resets S1's state
/// ahead of the end, which is then discarded as superseded: nothing is
/// installed or retained.
#[tokio::test(start_paused = true)]
async fn replacement_waits_for_the_fleet_parked_restart_end() {
    let all = 1 + usize::from(BURST);
    assert_eq!(
        Box::pin(replacement_while_the_end_waits_for_fleet_rows(
            Offer::Restart
        ))
        .await,
        ((1, 0), (all, all), s1_tail_then_s2("PeerGracefulRestart")),
        "((installed, stale) once S2 established, the same after delivery, \
         session messages forwarded)"
    );
}

/// The same for a peer whose family is retained only under Long-Lived
/// Graceful Restart: the routes stay as LLGR-stale.
#[tokio::test(start_paused = true)]
async fn replacement_waits_for_the_fleet_parked_long_lived_end() {
    let all = 1 + usize::from(BURST);
    assert_eq!(
        Box::pin(replacement_while_the_end_waits_for_fleet_rows(
            Offer::LongLivedOnly
        ))
        .await,
        ((1, 0), (all, all), s1_tail_then_s2("PeerGracefulRestart")),
    );
}

/// Without graceful restart the late end is a `PeerDown` and the routes
/// are still withdrawn, in the same order.
#[tokio::test(start_paused = true)]
async fn replacement_waits_for_the_fleet_parked_peer_down() {
    assert_eq!(
        Box::pin(replacement_while_the_end_waits_for_fleet_rows(
            Offer::Nothing
        ))
        .await,
        ((1, 0), (0, 0), s1_tail_then_s2("PeerDown")),
    );
}

/// The replacement is aborted, as by its own replacement's bounded
/// shutdown, while its registration still waits for the aborted session's
/// late end. Its staged registration context waited with its `PeerUp`, so
/// the hand-off discards the whole registration. The replacement's purge
/// also ends the first session, so no rows remain and its teardown check
/// reads `Confirmed`, not a session staging. With room in the queue the
/// same shutdown already removes those routes.
/// Mutation-red: context sent ahead of the waiting `PeerUp` stays staged
/// under the replacement's id, and the check reads `StagingPresent`.
#[tokio::test(start_paused = true)]
async fn replacement_aborted_while_it_waits_leaves_nothing_staged() {
    let ParkedEnd {
        mut rib,
        peer,
        others,
        registration,
    } = abort_with_parked_end(Offer::Restart).await;
    let mark = rib.forwarded.len();
    let (s2, _s2_peer) = replacement_of(&rib, peer, 2, &registration, 1, Offer::Restart).await;
    shutdown_times_out(s2).await;

    drop(others);
    rib.release().await;
    let (reply, teardown) = oneshot::channel();
    rib.rib_tx
        .send(RibUpdate::ConfirmImportRollbackTeardown {
            peer,
            session_id: 1,
            reply,
        })
        .await
        .unwrap();
    assert_eq!(
        (
            rib.forwarded_since(mark).to_vec(),
            teardown.await.unwrap(),
            rib.retained_stale(peer).await,
        ),
        (
            {
                let mut tail = s1_tail_then("PeerGracefulRestart", 2)[..4].to_vec();
                tail.push(("PeerDown", 2));
                tail.push(("PeerDown", 1));
                tail
            },
            rustbgpd_rib::update::ImportRollbackTeardown::Confirmed {
                peer,
                session_id: 1,
            },
            0,
        ),
        "(session messages forwarded, teardown check, no rows retained)"
    );
}

/// Gates chain. Session 2 inherits the aborted session 1's pending end and
/// never connects; a reload's export policy for it is held behind the full
/// RIB mailbox when its own shutdown runs out, so its hand-off holds a gate
/// too. Session 3 inherits session 2's registration and still waits for
/// session 1's end, not only for session 2's held message.
/// Mutation-red: a hand-off gate that replaces the inherited one opens
/// with session 2's message, and session 3 resets session 1's routes.
#[tokio::test(start_paused = true)]
async fn replacement_follows_every_pending_end() {
    let ParkedEnd {
        mut rib,
        peer,
        others,
        registration,
    } = abort_with_parked_end(Offer::Restart).await;
    let (mut s2, s2_commands) = idle_session(rib.relay_tx.clone(), 2, Some(peer), None);
    s2.established.registration().inherit(&registration, 1);
    rib.hold_full();
    let (reply, _accepted) = oneshot::channel();
    let _ = s2
        .handle_command(PeerCommand::UpdateExportPolicy {
            install: crate::ImportPolicyInstall::Change,
            policy: None,
            reply,
        })
        .await;
    assert!(matches!(
        s2.rib_backlog.front(),
        Some((RibUpdate::SetPeerSessionExportPolicy { .. }, _))
    ));
    let s2_registration = s2.established.registration().clone();
    shutdown_times_out(owned(s2, s2_commands)).await;

    let mark = rib.forwarded.len();
    let _s3 = replacement_of(&rib, peer, 3, &s2_registration, 2, Offer::Restart).await;
    rib.release().await;
    let established = (rib.loc_rib_count().await, rib.retained_stale(peer).await);
    drop(others);
    rib.release().await;
    let all = 1 + usize::from(BURST);
    assert_eq!(
        (
            established,
            (rib.loc_rib_count().await, rib.retained_stale(peer).await),
            rib.forwarded_since(mark).to_vec(),
        ),
        ((1, 0), (all, all), s1_tail_then("PeerGracefulRestart", 3)),
        "((installed, stale) once S3 established, the same after delivery, \
         session messages forwarded)"
    );
}

/// A session that already ended in the RIB adds nothing when its task is
/// aborted later: its retained routes stay retained.
/// Mutation-red: a `PeerDown` on every drop, whether or not an epoch is
/// open, purges the routes graceful restart retained.
#[tokio::test(start_paused = true)]
async fn abort_after_the_session_ended_adds_no_second_end() {
    let mut rib = GatedRib::spawn();
    let (mut s1, s1_commands, _s1_peer) = established(&rib, 1).await;
    let peer = s1.rib_peer();
    negotiate_restart(&mut s1);
    receive(&mut s1, first());
    s1.process_read_buffer().await;
    tcp_fails(&mut s1).await;
    rib.release().await;
    assert_eq!(rib.retained_stale(peer).await, 1);

    owned(s1, s1_commands)
        .abort_for_transport_safety_and_wait()
        .await;
    rib.release().await;

    assert_eq!(rib.ends, [("PeerGracefulRestart", 1)]);
    assert_eq!(rib.retained_stale(peer).await, 1);
}

/// An orderly shutdown that the RIB admits in time delivers its session end
/// once: the drop that follows a returned run loop has no epoch to close.
/// Mutation-red: a `PeerDown` on every drop delivers two.
#[tokio::test(start_paused = true)]
async fn orderly_shutdown_delivers_one_session_end() {
    let mut rib = GatedRib::spawn();
    let (s1, s1_commands, _s1_peer) = established(&rib, 1).await;
    rib.release().await;

    let outcome = owned(s1, s1_commands)
        .shutdown_timeout(Duration::from_secs(5))
        .await;
    assert!(matches!(outcome, Ok(Ok(()))), "{outcome:?}");
    rib.release().await;

    assert_eq!(rib.ends, [("PeerDown", 1)]);
    assert_eq!(rib.late_ends, 0, "a session's own end is not marked late");
}

/// The replacement registers before the aborted session's held `PeerDown`
/// is admitted. The RIB prunes the old session and discards its teardown:
/// the replacement keeps its route, and its own graceful-restart end later
/// retains it instead of failing over to the dead session.
/// Mutation-red: without the hand-off the old session is never pruned, so
/// the replacement's teardown fails over and retains nothing.
#[tokio::test(start_paused = true)]
async fn late_teardown_after_the_replacement_registered_leaves_it_untouched() {
    let mut rib = GatedRib::spawn();
    let (mut s1, s1_commands, _s1_peer) = established(&rib, 1).await;
    let peer = s1.rib_peer();
    receive(&mut s1, first());
    s1.process_read_buffer().await;
    rib.release().await;
    rib.hold_full();
    tcp_fails(&mut s1).await;
    shutdown_times_out(owned(s1, s1_commands)).await;

    // The replacement's messages reach the RIB ahead of the held tail.
    let (mut s2, _s2_commands, _s2_peer) = established_on(rib.rib_tx.clone(), 2, None).await;
    negotiate_restart(&mut s2);
    receive(&mut s2, second());
    s2.process_read_buffer().await;
    assert_eq!(rib.loc_rib_count().await, 1, "only S2's route is installed");

    rib.release().await;
    assert_eq!(rib.ends, [("PeerDown", 1)]);
    assert_eq!(rib.loc_rib_count().await, 1, "S2's route is untouched");
    tcp_fails(&mut s2).await;
    assert_eq!(
        (
            rib.stale_teardowns_ignored(peer),
            rib.retained_stale(peer).await,
            rib.failovers(peer),
        ),
        (1.0, 1, 0.0),
        "(stale teardowns discarded, S2 routes retained as stale, failovers)"
    );
}

/// The neighbor is deleted and re-added while the aborted session's tail is
/// still held. The tail names the deleted neighbor's released handle, so
/// the re-added neighbor's session keeps its route and is not told of a
/// stale teardown. This pins the RIB contract the late delivery relies on;
/// on its own the hand-off cannot break it, so it is red without the
/// hand-off only at "the held tail was delivered".
#[tokio::test(start_paused = true)]
async fn late_teardown_after_the_neighbor_was_deleted_is_dropped() {
    let endpoint = || rustbgpd_rib::PeerEndpoint::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), None);
    let mut rib = GatedRib::spawn();
    let deleted = PeerId::allocate(endpoint());
    let (mut s1, s1_commands, _s1_peer) =
        established_on(rib.relay_tx.clone(), 1, Some(deleted)).await;
    receive(&mut s1, first());
    s1.process_read_buffer().await;
    rib.release().await;
    assert_eq!(rib.loc_rib_count().await, 1);
    rib.hold_full();
    tcp_fails(&mut s1).await;
    shutdown_times_out(owned(s1, s1_commands)).await;

    // The delete path's own messages, then the re-added neighbor.
    for update in [
        RibUpdate::PeerDeleted {
            peer: deleted,
            label: None,
            keep_series: false,
        },
        RibUpdate::ReleasePeer { peer: deleted },
    ] {
        rib.rib_tx.send(update).await.unwrap();
    }
    assert_eq!(
        rib.loc_rib_count().await,
        0,
        "the deletion clears the route"
    );
    let readded = PeerId::allocate(endpoint());
    let (mut s3, _s3_commands, _s3_peer) =
        established_on(rib.rib_tx.clone(), 3, Some(readded)).await;
    receive(&mut s3, second());
    s3.process_read_buffer().await;
    assert_eq!(rib.loc_rib_count().await, 1);

    rib.release().await;
    assert_eq!(rib.ends, [("PeerDown", 1)], "the held tail was delivered");
    assert_eq!(rib.loc_rib_count().await, 1, "S3's route is untouched");
    assert_eq!(rib.stale_teardowns_ignored(readded), 0.0);
}

/// One RIB slot frees while the closing session flushes, then the RIB
/// stalls again: the held UPDATE is admitted and the `PeerDown` behind it is
/// waiting for its own slot when the shutdown bound aborts the task. It is
/// still held, not lost with the cancelled wait.
/// Mutation-red: a flush that takes a message out of the backlog before its
/// slot is reserved drops the `PeerDown` with the cancelled send.
#[tokio::test(start_paused = true)]
async fn slot_freed_mid_flush_keeps_the_session_end_held() {
    let mut rib = GatedRib::spawn();
    let (mut s1, s1_commands, _s1_peer) = established(&rib, 1).await;
    rib.release().await;
    rib.hold_full();
    receive(&mut s1, first());
    s1.process_read_buffer().await;
    tcp_fails(&mut s1).await;
    assert_eq!(s1.rib_backlog.len(), 2, "the UPDATE, then PeerDown");
    let mark = rib.forwarded.len();

    let handle = owned(s1, s1_commands);
    tokio::join!(shutdown_times_out(handle), rib.forward_one());
    rib.release().await;

    assert_eq!(
        rib.forwarded_since(mark),
        [("RoutesReceived", 1), ("PeerDown", 1)]
    );
    assert_eq!(rib.loc_rib_count().await, 0);
}

/// Daemon shutdown while a hand-off is pending: once the RIB actor is gone
/// the hand-off task ends and releases its sender, instead of holding the
/// channel open behind messages nothing will read.
/// Mutation-red: a hand-off that keeps waiting after the channel closes
/// keeps its sender alive.
#[tokio::test(start_paused = true)]
async fn pending_hand_off_ends_when_the_rib_is_gone() {
    let (rib_tx, rib_rx) = mpsc::channel(RELAY);
    let (mut s1, s1_commands, _s1_peer) = established_on(rib_tx.clone(), 1, None).await;
    assert!(s1.rib_backlog.is_empty(), "PeerUp was admitted");
    while rib_tx.try_send(placeholder_routes_received()).is_ok() {}
    receive(&mut s1, first());
    s1.process_read_buffer().await;
    assert_eq!(s1.rib_backlog.len(), 1, "the UPDATE is held");
    let senders = rib_tx.downgrade();
    drop(rib_tx);

    owned(s1, s1_commands)
        .abort_for_transport_safety_and_wait()
        .await;
    assert!(
        senders.upgrade().is_some(),
        "the hand-off holds the aborted session's messages"
    );
    drop(rib_rx);
    // Paused clock: this elapses only once every task is idle.
    tokio::time::sleep(Duration::from_millis(10)).await;
    assert!(senders.upgrade().is_none(), "the hand-off task has ended");
}

/// The session established while the RIB mailbox was full, so its `PeerUp`
/// was never admitted, and a successor registered before the task was
/// aborted. The held `PeerUp` and the context staged ahead of it are dropped
/// (a late `PeerUp` would replace the successor's registration and reset the
/// route it installed); the unseen epoch still sends a late session end so
/// the context already admitted for it is discarded.
/// Mutation-red: delivering the whole backlog replaces the successor's
/// registration, and the `PeerDown` behind it then fails over.
#[tokio::test(start_paused = true)]
async fn held_peer_up_is_dropped_with_everything_behind_it() {
    let mut rib = GatedRib::spawn();
    let (mut s2, _s2_commands, _s2_peer) = established_on(rib.rib_tx.clone(), 2, None).await;
    let peer = s2.rib_peer();
    receive(&mut s2, second());
    s2.process_read_buffer().await;
    assert_eq!(rib.loc_rib_count().await, 1, "S2's route is installed");

    rib.hold_full();
    let (s1, s1_commands, _s1_peer) = established(&rib, 1).await;
    assert!(
        s1.rib_backlog
            .iter()
            .any(|(update, _)| matches!(update, RibUpdate::PeerUp { .. })),
        "S1 holds its PeerUp, with its staged context ahead of it"
    );
    assert!(
        s2.established.registered() && !s1.established.registered(),
        "only a PeerUp the RIB admitted marks its session registered"
    );
    owned(s1, s1_commands)
        .abort_for_transport_safety_and_wait()
        .await;
    rib.release().await;

    assert_eq!(
        (
            rib.from_sessions,
            rib.loc_rib_count().await,
            rib.failovers(peer),
            counter_value(
                &rib.metrics,
                "bgp_rib_outbound_registration_replaced_total",
                &peer.label(),
            ),
        ),
        (1, 1, 0.0, 0.0),
        "(messages from S1 delivered — its staged context ends with a session end, routes installed, failovers, replaced registrations)"
    );
}

/// An earlier epoch's end held ahead of a held `PeerUp` is still delivered:
/// only the epoch the RIB never saw is dropped.
/// Mutation-red: dropping the whole backlog when it holds a `PeerUp` loses
/// the earlier epoch's `PeerDown` and leaves its route installed.
#[tokio::test(start_paused = true)]
async fn end_of_an_earlier_epoch_ahead_of_a_held_peer_up_is_delivered() {
    let mut rib = GatedRib::spawn();
    let (mut s1, s1_commands, _s1_peer) = established(&rib, 1).await;
    receive(&mut s1, first());
    s1.process_read_buffer().await;
    rib.release().await;
    assert_eq!(rib.loc_rib_count().await, 1);

    rib.hold_full();
    tcp_fails(&mut s1).await;
    let (client, _s1_peer_again) = connected_stream_pair().await;
    s1.test_install_stream(client);
    establish_test_session(&mut s1, 65002).await;
    let mark = rib.forwarded.len();
    owned(s1, s1_commands)
        .abort_for_transport_safety_and_wait()
        .await;
    rib.release().await;

    assert_eq!(
        rib.forwarded_since(mark),
        [("PeerDown", 1), ("PeerDown", 1)],
        "the earlier epoch's end, then the dropped epoch's own end"
    );
    assert_eq!(rib.loc_rib_count().await, 0);
}

/// The late end for a held `PeerUp` lands after every message still held for
/// the session, including a route that did not fit in the full queue.
/// Mutation-red: pushing the end at the front delivers it before that route.
#[tokio::test(start_paused = true)]
async fn held_registration_end_follows_messages_ahead_of_the_peer_up() {
    let mut rib = GatedRib::spawn();
    let (mut s1, s1_commands, _s1_peer) = established(&rib, 1).await;
    receive(&mut s1, first());
    s1.process_read_buffer().await;
    rib.release().await;

    rib.hold_full();
    receive(&mut s1, second());
    s1.process_read_buffer().await;
    tcp_fails(&mut s1).await;
    let (client, _peer_again) = connected_stream_pair().await;
    s1.test_install_stream(client);
    establish_test_session(&mut s1, 65002).await;
    let mark = rib.forwarded.len();
    owned(s1, s1_commands)
        .abort_for_transport_safety_and_wait()
        .await;
    rib.release().await;

    let forwarded = rib.forwarded_since(mark);
    assert_eq!(
        forwarded.first().map(|(kind, _)| *kind),
        Some("RoutesReceived"),
        "the held route stays ahead of the session end: {forwarded:?}"
    );
    assert_eq!(
        forwarded.last().map(|(kind, _)| *kind),
        Some("PeerDown"),
        "the dropped epoch's end is last: {forwarded:?}"
    );
}

/// A replacement that inherits a retired registering session's tail waits
/// only for that tail: with room the registration goes straight through, and
/// with a full queue it completes once the queue drains, after the old end.
async fn replacement_after_a_held_registration_tail(queue_room: bool) {
    let mut rib = GatedRib::spawn();
    rib.hold_full();
    let (s1, s1_commands, _s1_peer) = established(&rib, 1).await;
    let peer = s1.rib_peer();
    let registration = s1.established.registration().clone();
    owned(s1, s1_commands)
        .abort_for_transport_safety_and_wait()
        .await;
    if queue_room {
        rib.release().await;
    }
    let mark = rib.forwarded.len();
    let (_replacement, _remote) =
        replacement_of(&rib, peer, 2, &registration, 1, Offer::Restart).await;
    rib.release().await;
    let registered = rib
        .forwarded_since(mark)
        .iter()
        .any(|(kind, id)| *kind == "PeerUp" && *id == 2);
    assert!(registered, "the replacement registered after the tail");
    if !queue_room {
        let forwarded = rib.forwarded_since(mark);
        let end = forwarded
            .iter()
            .position(|(kind, id)| *kind == "PeerDown" && *id == 1)
            .expect("the old session end");
        let peer_up = forwarded
            .iter()
            .position(|(kind, id)| *kind == "PeerUp" && *id == 2)
            .expect("the replacement registration");
        assert!(end < peer_up, "{forwarded:?}");
    }
}

#[tokio::test(start_paused = true)]
async fn replacement_registers_after_a_held_tail_with_room() {
    replacement_after_a_held_registration_tail(true).await;
}

#[tokio::test(start_paused = true)]
async fn replacement_registers_after_a_held_tail_when_the_queue_drains() {
    replacement_after_a_held_registration_tail(false).await;
}

/// A replacement whose inherited tail can never be delivered because the RIB
/// is gone still shuts down instead of hanging.
#[tokio::test(start_paused = true)]
async fn replacement_does_not_hang_when_the_rib_is_gone_behind_the_tail() {
    let rib = GatedRib::spawn();
    rib.hold_full();
    let (s1, s1_commands, _s1_peer) = established(&rib, 1).await;
    let peer = s1.rib_peer();
    let registration = s1.established.registration().clone();
    owned(s1, s1_commands)
        .abort_for_transport_safety_and_wait()
        .await;
    let (replacement, _remote) =
        replacement_of(&rib, peer, 2, &registration, 1, Offer::Restart).await;
    drop(rib);
    let _ = tokio::time::timeout(Duration::from_secs(1), replacement.shutdown())
        .await
        .expect("the replacement must not wait forever for a vanished RIB");
}

/// A BMP channel that never drains does not hold the teardown: the TCP fails
/// and the session end reaches the RIB without waiting for BMP room. A
/// transport-safety abort (an unacknowledged TCP-AO reset) afterwards finds
/// no open epoch and adds no second end.
/// Mutation-red: a teardown that waits for BMP room before queueing its
/// session end reaches the RIB only through the abort's drop.
#[tokio::test(start_paused = true)]
async fn full_bmp_channel_does_not_hold_the_teardown() {
    let mut rib = GatedRib::spawn();
    let (mut s1, s1_commands, _s1_peer) = established(&rib, 1).await;
    receive(&mut s1, first());
    s1.process_read_buffer().await;
    rib.release().await;
    assert_eq!(rib.loc_rib_count().await, 1);

    let (bmp_tx, _bmp_rx) = mpsc::channel(1);
    bmp_tx.try_send(s1.build_bmp_peer_up_event()).unwrap();
    s1.bmp_tx = Some(bmp_tx);
    let handle = PeerHandle::from_parts(
        s1_commands,
        tokio::spawn(async move {
            tcp_fails(&mut s1).await;
            s1.run().await
        }),
    );
    rib.release().await;
    assert_eq!(rib.ends, [("PeerDown", 1)], "the teardown reached the RIB");
    assert_eq!(rib.loc_rib_count().await, 0);

    handle.abort_for_transport_safety();
    rib.release().await;
    assert_eq!(rib.ends, [("PeerDown", 1)], "no second end");
}

/// The aborted session's end is still behind the full relay when its
/// replacement establishes and goes down under graceful restart. `named`
/// is whether the replacement was spawned naming the session it replaces.
/// Returns `(failovers, replacement routes retained after its restart end,
/// retained once the old session's late end has drained)`.
async fn replacement_ends_before_the_aborted_sessions_end(named: bool) -> (f64, usize, usize) {
    let mut rib = GatedRib::spawn();
    let (mut s1, s1_commands, _s1_peer) = established(&rib, 1).await;
    let peer = s1.rib_peer();
    receive(&mut s1, first());
    s1.process_read_buffer().await;
    rib.release().await;
    assert_eq!(rib.loc_rib_count().await, 1, "S1's route is installed");

    rib.hold_full();
    tcp_fails(&mut s1).await;
    shutdown_times_out(owned(s1, s1_commands)).await;

    // The replacement reaches the RIB while S1's end is still held.
    let (mut s2, _s2_commands, _s2_peer) =
        established_superseding(rib.rib_tx.clone(), 2, Some(peer), named.then_some(1)).await;
    negotiate_restart(&mut s2);
    receive(&mut s2, second());
    s2.process_read_buffer().await;
    assert_eq!(rib.loc_rib_count().await, 1, "only S2's route is installed");
    tcp_fails(&mut s2).await;
    let retained = rib.retained_stale(peer).await;

    rib.release().await;
    assert_eq!(rib.ends, [("PeerDown", 1)]);
    assert_eq!(rib.late_ends, 1);
    (
        rib.failovers(peer),
        retained,
        rib.retained_stale(peer).await,
    )
}

/// A replacement that names the session it supersedes is not failed over
/// to it: its routes are retained under graceful restart, and the aborted
/// session's late `PeerDown` leaves them retained.
/// Mutation-red: with the session not sending the id it was spawned with,
/// this is the unnamed case below.
#[tokio::test(start_paused = true)]
async fn named_replacement_retains_ahead_of_the_aborted_sessions_end() {
    assert_eq!(
        Box::pin(replacement_ends_before_the_aborted_sessions_end(true)).await,
        (0.0, 1, 1)
    );
}

/// Without the name the RIB cannot tell the replacement from a collision
/// and keeps the collision handling: the restart end fails over to the
/// session that is already gone and nothing is retained.
#[tokio::test(start_paused = true)]
async fn unnamed_second_session_keeps_the_collision_failover() {
    assert_eq!(
        Box::pin(replacement_ends_before_the_aborted_sessions_end(false)).await,
        (1.0, 0, 0)
    );
}

/// A `PeerUp` held behind a full RIB channel outlives the session's own
/// teardown: the session goes down while it is held, and the RIB admits it
/// afterwards, with the `PeerDown` behind it. The session did register, so
/// a replacement must name it.
/// Mutation-red: with every held admission action cleared at teardown the
/// session is never marked registered and a replacement names nothing.
#[tokio::test(start_paused = true)]
async fn peer_up_admitted_after_the_sessions_teardown_still_marks_it_registered() {
    let mut rib = GatedRib::spawn();
    rib.hold_full();
    let (mut s1, _s1_commands, _s1_peer) = established(&rib, 1).await;
    assert!(
        s1.rib_backlog
            .iter()
            .any(|(update, _)| matches!(update, RibUpdate::PeerUp { .. })),
        "S1 holds its PeerUp"
    );
    tcp_fails(&mut s1).await;
    assert!(!s1.established.registered());
    assert_eq!(s1.established.rib_registration_owner(1), None);
    let mark = rib.forwarded.len();

    tokio::join!(s1.flush_rib_backlog(), rib.release());
    assert_eq!(rib.forwarded_since(mark), [("PeerUp", 1), ("PeerDown", 1)]);
    assert!(s1.established.registered());
    assert_eq!(s1.established.rib_registration_owner(1), Some(1));
}

async fn down_read(session: &mut PeerSession) -> Option<rustbgpd_rib::ImportRollbackTeardown> {
    let (reply, confirmation) = oneshot::channel();
    let _ = session
        .handle_command(PeerCommand::ConfirmDownImport { reply })
        .await;
    confirmation.await.ok()
}

/// A joined predecessor's tail orders the read, even when the mailbox has
/// room. The successor may never register and clear its inherited ID.
#[tokio::test(start_paused = true)]
async fn down_command_waits_for_the_crashed_predecessors_queued_end() {
    let ParkedEnd {
        mut rib,
        peer,
        others,
        registration,
    } = abort_with_parked_end(Offer::Nothing).await;
    let mark = rib.forwarded.len();
    let (mut s2, _commands) = idle_session(rib.rib_tx.clone(), 2, Some(peer), None);
    s2.established.registration().inherit(&registration, 1);
    assert_eq!(s2.fsm.state(), SessionState::Idle);
    assert!(s2.rib_tx.capacity() > 0 && s2.rib_backlog.is_empty());

    assert!(s2.established.registration().pending_tail().is_some());
    assert_eq!(down_read(&mut s2).await, None);
    assert_eq!(rib.forwarded_since(mark), []);
    drop(others);
    tokio::join!(rib.release(), s2.established.registration().delivered());
    assert_eq!(rib.forwarded_since(mark), &s1_tail_then("PeerDown", 2)[..4]);
    assert_eq!(s2.established.rib_registration_owner(2), Some(1));
    assert_eq!(
        down_read(&mut s2).await,
        Some(rustbgpd_rib::ImportRollbackTeardown::Confirmed {
            peer,
            session_id: 2,
        })
    );
}

/// A crash replacement can name the predecessor without inheriting its
/// tail. The actual RIB must then refuse both before and after the GR end.
#[tokio::test(start_paused = true)]
async fn down_command_cannot_confirm_a_crashed_primary_or_its_retained_rows() {
    use rustbgpd_rib::ImportRollbackTeardown as Observation;

    let ParkedEnd {
        mut rib,
        peer,
        others,
        registration,
    } = abort_with_parked_end(Offer::Restart).await;
    let (mut s2, _commands) = idle_session(rib.rib_tx.clone(), 2, Some(peer), Some(1));
    assert!(matches!(
        down_read(&mut s2).await,
        Some(Observation::SessionPresent {
            session_id: 1,
            requested_session_id: 2,
            ..
        })
    ));
    drop(others);
    tokio::join!(rib.release(), registration.delivered());
    assert_eq!(rib.retained_stale(peer).await, 1 + usize::from(BURST));
    assert!(matches!(
        down_read(&mut s2).await,
        Some(Observation::RowsRemain {
            requested_session_id: 2,
            ..
        })
    ));
}

/// Session ends queued from the held restart end onward, that end included.
fn ends_from_restart<'a, T: 'a>(backlog: impl IntoIterator<Item = &'a (RibUpdate, T)>) -> usize {
    backlog
        .into_iter()
        .skip_while(|(u, _)| !matches!(u, RibUpdate::PeerGracefulRestart { .. }))
        .filter(|(u, _)| crate::session::inbound::session_end_id(u).is_some())
        .count()
}

/// A session keeps its id across the reconnect, so when its `PeerUp` is held
/// and its TCP fails again, the queued `PeerGracefulRestart` is the end that
/// must be delivered: a plain `PeerDown` would drop the routes GR retains.
async fn held_peer_up_retention(purge: bool) {
    let mut rib = GatedRib::spawn();
    let (mut s1, s1_commands, _s1_peer) = established(&rib, 1).await;
    let peer = s1.rib_peer();
    negotiate_graceful_restart(&mut s1, true);
    let mut negotiated = (*s1.negotiated.clone().unwrap()).clone();
    negotiated.peer_restart_time = 120;
    s1.negotiated = Some(Arc::new(negotiated));
    receive(&mut s1, first());
    s1.process_read_buffer().await;
    tcp_fails(&mut s1).await;
    rib.release().await;
    assert_eq!(rib.retained_stale(peer).await, 1);

    rib.hold_full();
    for _ in 0..3 {
        rib.forward_one().await;
    }
    let (client, _again) = connected_stream_pair().await;
    s1.test_install_stream(client);
    s1.config.peer.graceful_restart = true;
    s1.drive_fsm(Event::ManualStart).await;
    s1.drive_fsm(Event::OpenReceived(rustbgpd_wire::OpenMessage {
        version: 4,
        my_as: 65002,
        hold_time: 90,
        bgp_identifier: Ipv4Addr::new(10, 0, 0, 2),
        capabilities: vec![
            Capability::MultiProtocol {
                afi: Afi::Ipv4,
                safi: Safi::Unicast,
            },
            Capability::FourOctetAs { asn: 65002 },
            Capability::GracefulRestart {
                restart_state: true,
                notification: true,
                restart_time: 120,
                families: vec![rustbgpd_wire::GracefulRestartFamily {
                    afi: Afi::Ipv4,
                    safi: Safi::Unicast,
                    forwarding_preserved: true,
                }],
            },
        ],
    }))
    .await;
    s1.drive_fsm(Event::KeepaliveReceived).await;
    assert_eq!(s1.fsm.state(), SessionState::Established);
    negotiate_graceful_restart(&mut s1, true);
    tcp_fails(&mut s1).await;
    assert!(
        s1.rib_backlog
            .iter()
            .any(|(update, _)| matches!(update, RibUpdate::PeerGracefulRestart { .. })),
        "the restart end queues behind the held PeerUp"
    );
    if purge {
        let reset = PeerCommand::AdministrativeReset { reason: None };
        let _ = s1.handle_command(reset).await;
        let ends = ends_from_restart(&s1.rib_backlog);
        assert_eq!(ends, 2, "the reset queues its purge behind the restart");
    }
    let mark = rib.forwarded.len();
    owned(s1, s1_commands)
        .abort_for_transport_safety_and_wait()
        .await;
    rib.release().await;

    let forwarded = rib.forwarded_since(mark);
    assert!(
        forwarded
            .iter()
            .any(|(kind, id)| *kind == "PeerGracefulRestart" && *id == 1),
        "{forwarded:?}"
    );
    if purge {
        assert!(
            forwarded
                .iter()
                .any(|(kind, id)| *kind == "PeerDown" && *id == 1),
            "the owner purge is kept: {forwarded:?}"
        );
        assert_eq!(
            rib.retained_stale(peer).await,
            0,
            "the purge removes the route"
        );
    } else {
        assert!(
            !forwarded
                .iter()
                .any(|(kind, id)| *kind == "PeerDown" && *id == 1),
            "{forwarded:?}"
        );
        assert_eq!(rib.retained_stale(peer).await, 1, "the route must stay");
    }
}

#[tokio::test(start_paused = true)]
async fn a_held_peer_up_keeps_graceful_restart_retention_for_its_own_session() {
    held_peer_up_retention(false).await;
}

#[tokio::test(start_paused = true)]
async fn a_held_peer_up_keeps_a_queued_owner_route_purge() {
    held_peer_up_retention(true).await;
}

/// An export policy that arrives while two epochs of the session wait for the
/// RIB replaces the older one in the held report and the held `PeerUp`. It
/// changes no session end and adds no message, so the hand-off still delivers
/// both ends in order.
#[tokio::test(start_paused = true)]
async fn a_new_export_policy_leaves_the_held_session_ends_in_place() {
    async fn install(session: &mut PeerSession, policy: Option<rustbgpd_policy::PolicyChain>) {
        let (reply, accepted) = oneshot::channel();
        let _ = session
            .handle_command(PeerCommand::UpdateExportPolicy {
                install: crate::ImportPolicyInstall::Restore,
                policy: policy.map(Box::new),
                reply,
            })
            .await;
        assert_eq!(accepted.await.unwrap(), Ok(()));
    }
    let named = |session: &PeerSession| {
        session
            .rib_backlog
            .iter()
            .filter_map(|(held, _)| match held {
                RibUpdate::PeerUp { export_policy, .. }
                | RibUpdate::SetPeerSessionExportPolicy { export_policy, .. } => {
                    Some(export_policy.clone())
                }
                _ => None,
            })
            .collect::<Vec<_>>()
    };
    let ends = |session: &PeerSession| {
        session
            .rib_backlog
            .iter()
            .map(|(held, _)| crate::session::inbound::session_end_id(held))
            .collect::<Vec<_>>()
    };
    let old = Some(rustbgpd_policy::PolicyChain::new(Vec::new()));

    let mut rib = GatedRib::spawn();
    let (mut s1, s1_commands, _s1_peer) = established(&rib, 1).await;
    rib.release().await;
    rib.hold_full();
    tcp_fails(&mut s1).await;
    install(&mut s1, old.clone()).await;
    let (client, _s1_peer_again) = connected_stream_pair().await;
    s1.test_install_stream(client);
    establish_test_session(&mut s1, 65002).await;
    tcp_fails(&mut s1).await;
    let held_ends = ends(&s1);
    assert_eq!(held_ends.iter().flatten().count(), 2);
    assert_eq!(named(&s1), vec![old; 2], "the report and the PeerUp");

    install(&mut s1, None).await;
    assert_eq!(named(&s1), vec![None; 2]);
    assert_eq!(ends(&s1), held_ends);

    let mark = rib.forwarded.len();
    owned(s1, s1_commands)
        .abort_for_transport_safety_and_wait()
        .await;
    rib.release().await;
    let forwarded = rib.forwarded_since(mark);
    assert_eq!(
        forwarded
            .iter()
            .filter(|(kind, _)| *kind == "PeerDown")
            .count(),
        2,
        "{forwarded:?}"
    );
    assert!(
        forwarded.iter().all(|(kind, _)| *kind != "PeerUp"),
        "{forwarded:?}"
    );
}

/// A queued end that names another session is kept, and this session still
/// sends its own end so its staged context is cleared.
#[tokio::test(start_paused = true)]
async fn a_held_peer_up_keeps_another_sessions_end_and_still_ends_itself() {
    let mut rib = GatedRib::spawn();
    rib.hold_full();
    let (mut s1, s1_commands, _s1_peer) = established(&rib, 1).await;
    let peer = s1.rib_peer();
    let _ = s1.send_to_rib(crate::session::inbound::late_session_end(
        RibUpdate::PeerDown {
            peer,
            session_id: 777,
        },
    ));
    let mark = rib.forwarded.len();
    owned(s1, s1_commands)
        .abort_for_transport_safety_and_wait()
        .await;
    rib.release().await;

    let forwarded = rib.forwarded_since(mark);
    assert!(
        forwarded
            .iter()
            .any(|(kind, id)| *kind == "PeerDown" && *id == 777),
        "the other session's end is kept: {forwarded:?}"
    );
    assert_eq!(
        forwarded.last(),
        Some(&("PeerDown", 1)),
        "this session's own end follows: {forwarded:?}"
    );
    let (reply, response) = oneshot::channel();
    rib.rib_tx
        .send(RibUpdate::ConfirmImportRollbackTeardown {
            peer,
            session_id: 1,
            reply,
        })
        .await
        .unwrap();
    assert_eq!(
        response.await.unwrap(),
        rustbgpd_rib::update::ImportRollbackTeardown::Confirmed {
            peer,
            session_id: 1,
        }
    );
}

/// Session 1's routes are retained; session 2 replaces it while its `PeerUp` is
/// held by a full RIB queue. `command` runs after an optional TCP loss.
#[expect(
    clippy::too_many_lines,
    clippy::fn_params_excessive_bools,
    reason = "one fixture covers the command and queue-shape matrix"
)]
async fn predecessor_routes_after(
    command: Option<&str>,
    foreign_end: bool,
    superseded: u64,
    retain: bool,
    established_held: bool,
    room: bool,
    second_restart: bool,
) -> usize {
    let restart = || {
        vec![Capability::GracefulRestart {
            restart_state: true,
            notification: true,
            restart_time: 120,
            families: vec![rustbgpd_wire::GracefulRestartFamily {
                afi: Afi::Ipv4,
                safi: Safi::Unicast,
                forwarding_preserved: true,
            }],
        }]
    };
    let mut rib = GatedRib::spawn();
    let (mut s1, s1_commands, _p1) =
        established_with(rib.relay_tx.clone(), 1, None, None, retention, restart()).await;
    let peer = s1.rib_peer();
    negotiate_graceful_restart(&mut s1, true);
    receive(&mut s1, first());
    s1.process_read_buffer().await;
    tcp_fails(&mut s1).await;
    rib.release().await;
    assert_eq!(rib.retained_stale(peer).await, 1);

    if !room {
        rib.hold_full();
        for _ in 0..3 {
            rib.forward_one().await;
        }
    }
    let registration = s1.established.registration().clone();
    let cell = s1.gr_retained_connection.clone();
    owned(s1, s1_commands)
        .abort_for_transport_safety_and_wait()
        .await;
    let (mut s2, s2_commands, _p2) = established_with(
        rib.relay_tx.clone(),
        2,
        Some(peer),
        None,
        |s| {
            retention(s);
            s.gr_retained_connection.inherit(&cell);
            s.established
                .registration()
                .inherit(&registration, superseded);
        },
        if retain { restart() } else { Vec::new() },
    )
    .await;
    assert_eq!(s2.fsm.state(), SessionState::Established);
    let held = s2
        .rib_backlog
        .iter()
        .any(|(update, _)| matches!(update, RibUpdate::PeerUp { .. }));
    assert_eq!(held, !room, "the PeerUp hold must match the fixture");
    if retain {
        negotiate_graceful_restart(&mut s2, true);
    }
    if !established_held {
        tcp_fails(&mut s2).await;
    }
    if let Some(command) = command {
        let (purged, _ack) = oneshot::channel();
        let command = match command {
            "reset" => PeerCommand::AdministrativeReset { reason: None },
            "bfd" => PeerCommand::BfdDown,
            "stop" => PeerCommand::Stop { reason: None },
            "purgereset" => PeerCommand::PurgeReset,
            "replace" => PeerCommand::ShutdownForReplacement {
                reason: None,
                hard_reset: false,
                purged,
            },
            _ => unreachable!(),
        };
        let _ = s2.handle_command(command).await;
    }
    if second_restart {
        let _ = s2.send_to_rib(crate::session::inbound::late_session_end(
            RibUpdate::PeerGracefulRestart {
                peer,
                session_id: 2,
                restart_time: 120,
                stale_routes_time: 0,
                gr_families: vec![(Afi::Ipv4, Safi::Unicast)],
                peer_notification_gr: false,
                peer_llgr_capable: false,
                peer_llgr_families: vec![],
                llgr_stale_time: 0,
            },
        ));
    }
    if foreign_end {
        let _ = s2.send_to_rib(crate::session::inbound::late_session_end(
            RibUpdate::PeerDown {
                peer,
                session_id: 777,
            },
        ));
    }
    owned(s2, s2_commands)
        .abort_for_transport_safety_and_wait()
        .await;
    rib.release().await;
    rib.retained_stale(peer).await
}

#[tokio::test(start_paused = true)]
async fn a_held_peer_up_purges_its_predecessors_routes_for_every_command() {
    for command in ["reset", "bfd", "stop", "purgereset", "replace"] {
        assert_eq!(
            Box::pin(predecessor_routes_after(
                Some(command),
                false,
                1,
                true,
                false,
                false,
                false
            ))
            .await,
            0,
            "held {command}"
        );
        assert_eq!(
            Box::pin(predecessor_routes_after(
                Some(command),
                false,
                1,
                true,
                false,
                true,
                false
            ))
            .await,
            0,
            "room {command}"
        );
    }
}

#[tokio::test(start_paused = true)]
async fn a_lost_session_without_retention_purges_its_predecessors_routes() {
    for command in ["reset", "bfd", "stop", "purgereset", "replace"] {
        assert_eq!(
            Box::pin(predecessor_routes_after(
                Some(command),
                false,
                1,
                false,
                false,
                false,
                false
            ))
            .await,
            0,
            "held {command}"
        );
        assert_eq!(
            Box::pin(predecessor_routes_after(
                Some(command),
                false,
                1,
                false,
                false,
                true,
                false
            ))
            .await,
            0,
            "room {command}"
        );
    }
}

#[tokio::test(start_paused = true)]
async fn an_established_held_peer_up_purges_its_predecessors_routes() {
    for command in ["reset", "bfd", "stop", "purgereset", "replace"] {
        // Replacement is exercised without the GR capability so its own end
        // is a purge; with GR it deliberately retains for the re-added peer.
        let retain = command != "replace";
        assert_eq!(
            Box::pin(predecessor_routes_after(
                Some(command),
                false,
                1,
                retain,
                true,
                false,
                false
            ))
            .await,
            0,
            "held {command}"
        );
        assert_eq!(
            Box::pin(predecessor_routes_after(
                Some(command),
                false,
                1,
                retain,
                true,
                true,
                false
            ))
            .await,
            0,
            "room {command}"
        );
    }
}

#[tokio::test(start_paused = true)]
async fn a_held_peer_up_tcp_loss_alone_keeps_its_predecessors_routes() {
    assert_eq!(
        Box::pin(predecessor_routes_after(
            None, false, 1, true, false, false, false
        ))
        .await,
        1
    );
}

#[tokio::test(start_paused = true)]
async fn a_second_graceful_restart_end_does_not_purge_the_predecessor() {
    assert_eq!(
        Box::pin(predecessor_routes_after(
            None, false, 1, true, false, false, true
        ))
        .await,
        1
    );
}

#[tokio::test(start_paused = true)]
async fn an_end_for_another_session_does_not_purge_the_predecessor() {
    assert_eq!(
        Box::pin(predecessor_routes_after(
            None, true, 1, true, false, false, false
        ))
        .await,
        1
    );
}

#[tokio::test(start_paused = true)]
async fn a_predecessor_that_no_longer_owns_the_routes_changes_nothing() {
    assert_eq!(
        Box::pin(predecessor_routes_after(
            Some("reset"),
            false,
            9,
            true,
            false,
            false,
            false
        ))
        .await,
        1
    );
}

#[tokio::test(start_paused = true)]
async fn the_end_the_hand_off_adds_names_no_predecessor() {
    assert_eq!(
        Box::pin(predecessor_routes_after(
            None, false, 1, true, true, false, false
        ))
        .await,
        1
    );
}
