//! A session stops reading and processing peer input while the routes it
//! has sent to the RIB and that are not yet finished there reach its ingest
//! budget, and resumes, in stream order, once the RIB returns enough of
//! them. The tests stand in for the RIB: a route message is finished when
//! the test drops it.
//!
//! Tests that drive `run()` use real time for the reasons given in
//! `rib_park.rs`; every wait in them is a handshake on observable state.
mod orf;

use super::rib_park::counter;
use super::*;
use rustbgpd_rib::ingest_budget::{INGEST_BUDGET_ROUTES, INGEST_RESUME_ROUTES, IngestBudget};

/// Routes per burst UPDATE: one leaves the gate open, two close it, and one
/// still unfinished keeps it closed. An UPDATE this large is an Extended
/// Message, which a session accepts from any peer.
const BLOCK: usize = 1200;
const _: () = assert!(BLOCK < INGEST_BUDGET_ROUTES && 2 * BLOCK >= INGEST_BUDGET_ROUTES);
const _: () = assert!(BLOCK > INGEST_RESUME_ROUTES);

struct Metered {
    session: PeerSession,
    commands: mpsc::Sender<PeerCommand>,
    rib_rx: mpsc::Receiver<RibUpdate>,
    server: TcpStream,
    budget: Arc<IngestBudget>,
}

/// An Established session that charges its route messages to a budget, as
/// every session outside the unit-test constructors does.
async fn metered_session() -> Metered {
    let (mut session, commands, mut rib_rx) = make_test_session_with_channels(65001, 65002, 64);
    let (client, server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    while rib_rx.try_recv().is_ok() {}
    let budget = IngestBudget::new();
    session.ingest_budget = Some(Arc::clone(&budget));
    Metered {
        session,
        commands,
        rib_rx,
        server,
        budget,
    }
}

/// The `index`th prefix of `block`, `len` bits long.
fn block_prefix(block: u8, index: usize, len: u8) -> Ipv4Prefix {
    let index = u32::try_from(index).unwrap();
    let address = (u32::from(block) << 24) + (index << (32 - u32::from(len)));
    Ipv4Prefix::new(Ipv4Addr::from(address), len)
}

/// One encoded UPDATE announcing `count` prefixes of `block`.
fn block_pdu(block: u8, count: usize, len: u8) -> Vec<u8> {
    let entries: Vec<_> = (0..count)
        .map(|index| Ipv4NlriEntry {
            path_id: 0,
            prefix: block_prefix(block, index, len),
        })
        .collect();
    let update = UpdateMessage::build(
        &entries,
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
    rustbgpd_wire::encode_message_with_limit(
        &Message::Update(update),
        rustbgpd_wire::EXTENDED_MAX_MESSAGE_LEN,
    )
    .unwrap()
    .to_vec()
}

fn burst_pdu(block: u8) -> Vec<u8> {
    block_pdu(block, BLOCK, 24)
}

/// The block and route count of a session's route message, or `None` for
/// anything else (the other source's placeholder among them).
fn burst_block(update: &RibUpdate) -> Option<(u8, usize)> {
    let RibUpdate::SessionRoutes { routes, .. } = update else {
        return None;
    };
    let RibUpdate::RoutesReceived { announced, .. } = routes.as_ref() else {
        return None;
    };
    let Prefix::V4(first) = announced.first()?.prefix else {
        return None;
    };
    Some((first.addr.octets()[0], announced.len()))
}

async fn buffer_and_process(session: &mut PeerSession, pdus: &[Vec<u8>]) {
    for pdu in pdus {
        session.read_buf.buf.extend_from_slice(pdu);
    }
    session.process_read_buffer().await;
}

/// With the budget spent the session processes no further buffered PDU. The
/// gate stays closed above the resume mark, and the next PDU processed is
/// the next in the stream.
/// Red proof: without the gate in `process_read_buffer` the third UPDATE is
/// delivered at once.
#[tokio::test]
async fn spent_budget_holds_buffered_input_and_resumes_in_stream_order() {
    let Metered {
        mut session,
        mut rib_rx,
        budget,
        commands: _commands,
        server: _server,
    } = metered_session().await;
    let third = block_pdu(30, 1, 24);
    buffer_and_process(&mut session, &[burst_pdu(10), burst_pdu(20), third.clone()]).await;
    assert_eq!(budget.unfinished(), 2 * BLOCK);
    assert!(session.ingest_gate_closed);
    assert_eq!(&session.read_buf.buf[..], &third[..], "the third waits");
    let first = rib_rx.try_recv().unwrap();
    let second = rib_rx.try_recv().unwrap();
    assert_eq!(burst_block(&first), Some((10, BLOCK)));
    assert_eq!(burst_block(&second), Some((20, BLOCK)));
    assert!(rib_rx.try_recv().is_err());

    drop(first);
    session.reopen_ingest_gate().await;
    assert!(
        rib_rx.try_recv().is_err(),
        "{BLOCK} unfinished routes are above the resume mark"
    );
    drop(second);
    session.reopen_ingest_gate().await;
    assert_eq!(burst_block(&rib_rx.try_recv().unwrap()), Some((30, 1)));
    assert!(session.read_buf.buf.is_empty());
    assert!(!session.ingest_gate_closed);
}

/// The stop mark against the message size peers send most: of full
/// standard-size UPDATEs, about 1,008 routes in 4,096 bytes, two close the
/// gate, and the return of one reopens it for exactly one more. The RIB has
/// one in progress and one decoded ahead, never three.
/// Red proof: with the stop mark at two whole windows (2,048) two such
/// UPDATEs leave the gate open and the third is queued with them.
#[tokio::test]
async fn two_full_standard_updates_close_the_gate_and_one_return_admits_one_more() {
    const STANDARD: usize = 1008;
    let Metered {
        mut session,
        mut rib_rx,
        budget,
        commands: _commands,
        server: _server,
    } = metered_session().await;
    let pdus = [10, 20, 30, 40].map(|block| block_pdu(block, STANDARD, 24));
    assert!(pdus[0].len() <= usize::from(rustbgpd_wire::MAX_MESSAGE_LEN));
    assert!(block_pdu(10, STANDARD + 8, 24).len() > usize::from(rustbgpd_wire::MAX_MESSAGE_LEN));
    buffer_and_process(&mut session, &pdus).await;
    assert_eq!(rib_rx.len(), 2, "two close the gate");
    assert_eq!(budget.unfinished(), 2 * STANDARD);

    drop(rib_rx.try_recv().unwrap());
    session.reopen_ingest_gate().await;
    assert_eq!(rib_rx.len(), 2, "one returned admits one more");
    assert_eq!(budget.unfinished(), 2 * STANDARD);
    assert!(session.ingest_gate_closed);
    assert_eq!(
        session.read_buf.buf.len(),
        pdus[3].len(),
        "the fourth waits"
    );
}

/// The starvation regression, as a count: an unpaced burst source has at
/// most two messages in the RIB's queue, so another source's update is
/// dispatched after at most two of them, and the burst still arrives whole
/// and in order.
/// Red proof: without the gate all eight burst messages are queued ahead of
/// the other source's update.
#[tokio::test]
async fn unpaced_burst_leaves_at_most_two_messages_ahead_of_another_source() {
    const BURST: u8 = 8;
    let Metered {
        mut session,
        mut rib_rx,
        budget,
        commands: _commands,
        server: _server,
    } = metered_session().await;
    let burst: Vec<_> = (0..BURST).map(|block| burst_pdu(10 + block)).collect();
    // The peer wrote the whole burst before the RIB finished anything.
    buffer_and_process(&mut session, &burst).await;
    let ahead = rib_rx.len();
    // Another session's update enters the shared queue now.
    session
        .rib_tx
        .try_send(placeholder_routes_received())
        .unwrap();
    assert_eq!(ahead, 2, "burst messages ahead of the other source");

    let mut blocks = Vec::new();
    let mut other_after = None;
    let mut deepest = rib_rx.len();
    while let Ok(update) = rib_rx.try_recv() {
        match burst_block(&update) {
            Some((block, routes)) => {
                assert_eq!(routes, BLOCK);
                blocks.push(block);
            }
            None => other_after = Some(blocks.len()),
        }
        // The RIB finishes the message; the session reads on if it may.
        drop(update);
        session.reopen_ingest_gate().await;
        deepest = deepest.max(rib_rx.len());
    }
    assert_eq!(other_after, Some(2), "dispatched after two burst messages");
    assert_eq!(blocks, (10..10 + BURST).collect::<Vec<_>>(), "burst order");
    assert!(
        deepest <= 3,
        "queue depth {deepest}: two burst and the other"
    );
    assert_eq!(budget.unfinished(), 0);
    assert!(session.read_buf.buf.is_empty());
}

/// A message larger than the whole budget is admitted while the gate is
/// open, closes it, and reopens it when the RIB finishes it: input is never
/// held waiting for budget it could not get.
/// Red proof: a gate that admitted a message only when it fits the remaining
/// budget would never deliver this one.
#[tokio::test]
async fn message_larger_than_the_budget_is_admitted_and_reopens_the_gate() {
    let oversized = INGEST_BUDGET_ROUTES + 76;
    let Metered {
        mut session,
        mut rib_rx,
        budget,
        commands: _commands,
        server: _server,
    } = metered_session().await;
    buffer_and_process(
        &mut session,
        &[block_pdu(40, oversized, 16), block_pdu(30, 1, 24)],
    )
    .await;
    let big = rib_rx.try_recv().unwrap();
    assert_eq!(burst_block(&big), Some((40, oversized)));
    assert_eq!(budget.unfinished(), oversized);
    assert!(rib_rx.try_recv().is_err(), "the next UPDATE waits");
    drop(big);
    session.reopen_ingest_gate().await;
    assert_eq!(burst_block(&rib_rx.try_recv().unwrap()), Some((30, 1)));
}

/// Every route-bearing variant a session sends carries a permit, so no
/// family goes around the budget; other messages are sent as they are.
/// Red proof: wrapping only `RoutesReceived` leaves the typed families bare.
#[tokio::test]
async fn every_route_family_a_session_sends_is_charged() {
    let Metered {
        mut session,
        mut rib_rx,
        commands: _commands,
        server: _server,
        ..
    } = metered_session().await;
    let (peer, session_id) = (session.rib_peer(), session.session_identity.id);
    let route_messages = [
        placeholder_routes_received(),
        RibUpdate::BgpLsRoutesReceived {
            peer,
            session_id,
            announced: vec![],
            withdrawn: vec![],
        },
        RibUpdate::VpnRoutesReceived {
            peer,
            session_id,
            announced: vec![],
            withdrawn: vec![],
        },
        RibUpdate::LabeledRoutesReceived {
            peer,
            session_id,
            announced: vec![],
            withdrawn: vec![],
        },
        RibUpdate::RtcRoutesReceived {
            peer,
            session_id,
            announced: vec![],
            withdrawn: vec![],
        },
    ];
    for message in route_messages {
        session.deliver_routes_to_rib(message).unwrap();
        assert!(matches!(
            rib_rx.try_recv().unwrap(),
            RibUpdate::SessionRoutes { .. }
        ));
    }
    session
        .send_to_rib(RibUpdate::EndOfRib {
            peer,
            session_id,
            afi: Afi::Ipv4,
            safi: Safi::Unicast,
        })
        .unwrap();
    assert!(matches!(
        rib_rx.try_recv().unwrap(),
        RibUpdate::EndOfRib { .. }
    ));
}

/// One hold expiry as the run loop observes it. True when the session
/// survives it.
async fn hold_expiry(session: &mut PeerSession) -> bool {
    session.timers.hold = None;
    session.handle_hold_timer_expiry().await;
    session.read_half.is_some()
}

/// The peer writes `bytes`; returns once the session's socket holds at
/// least one unread byte (a peek, so the session still reads it).
async fn peer_sends(server: &mut TcpStream, session: &mut PeerSession, bytes: &[u8]) {
    server.write_all(bytes).await.unwrap();
    let mut peek = [0_u8; 1];
    let read_half = session.read_half.as_mut().unwrap();
    assert_eq!(read_half.peek(&mut peek).await.unwrap(), 1);
}

fn keepalive_pdu() -> Vec<u8> {
    rustbgpd_wire::encode_message(&Message::Keepalive)
        .unwrap()
        .to_vec()
}

/// Sent NOTIFICATIONs with `code`, as the metric counts them.
fn notifications_sent(session: &PeerSession, code: &str) -> f64 {
    counter(
        &session.metrics,
        "bgp_notifications_sent_total",
        &[("peer", &session.peer_label), ("code", code)],
    )
}

/// Fill the RIB channel with another source's messages; returns how many.
fn fill_rib_channel(session: &PeerSession) -> usize {
    let mut fillers = 0;
    while session
        .rib_tx
        .try_send(placeholder_routes_received())
        .is_ok()
    {
        fillers += 1;
    }
    fillers
}

/// A wait caused only by the gate does not use up hold deferrals: the RIB
/// channel has room, so each hold expiry admits exactly one of the peer's
/// pending frames past the gate and the hold timer restarts from it. Three
/// hold times behind the gate leave the session Established.
/// Red proof: with the full-channel policy applied to the gate, the third
/// expiry closes the session with Cease/Out of Resources and no frame is
/// processed; with the whole buffer processed on an expiry, the first
/// expiry delivers the UPDATE.
#[tokio::test]
async fn hold_expiry_behind_the_gate_admits_one_pending_frame_per_expiry() {
    let Metered {
        mut session,
        mut rib_rx,
        mut server,
        budget,
        commands: _commands,
    } = metered_session().await;
    buffer_and_process(&mut session, &[burst_pdu(10), burst_pdu(20)]).await;
    assert!(session.ingest_gate_closed);
    let _held = [rib_rx.try_recv().unwrap(), rib_rx.try_recv().unwrap()];

    // The peer's next three frames are readable, none of them read.
    let mut frames = keepalive_pdu();
    frames.extend(block_pdu(30, 1, 24));
    frames.extend(keepalive_pdu());
    let total = frames.len();
    peer_sends(&mut server, &mut session, &frames).await;
    while {
        let mut peek = vec![0_u8; total];
        session
            .read_half
            .as_mut()
            .unwrap()
            .peek(&mut peek)
            .await
            .unwrap()
            < total
    } {}

    let keepalive = keepalive_pdu().len();
    for (expiry, left) in [(1, total - keepalive), (2, keepalive), (3, 0)] {
        assert!(hold_expiry(&mut session).await, "expiry {expiry}");
        assert_eq!(session.read_buf.buf.len(), left, "one frame per expiry");
        assert!(session.timers.hold.is_some(), "the hold timer runs again");
        assert_eq!(session.fsm.state(), SessionState::Established);
        assert!(session.ingest_gate_closed, "the gate stays closed");
        // Only the second frame is an UPDATE.
        let update = rib_rx.try_recv().ok();
        assert_eq!(update.is_some(), expiry == 2, "expiry {expiry}");
        if let Some(update) = update {
            assert_eq!(burst_block(&update), Some((30, 1)));
            assert_eq!(budget.unfinished(), 2 * BLOCK + 1, "the overdraft");
        }
    }
    assert_eq!(notifications_sent(&session, "4"), 0.0);
    assert_eq!(notifications_sent(&session, "6"), 0.0);
    assert_eq!(session.parked_hold_renewals, 0, "no deferral was spent");
}

/// A hold expiry's one-frame pass is spent on the first frame it considers,
/// whether or not the gate is closed then. An expiry that finds the gate
/// open processes the buffer as any read does, and the gate that closes
/// after two UPDATEs holds the rest.
/// Red proof: a pass consumed only when the gate is closed survives the
/// first two UPDATEs and carries a third past the gate they closed.
#[tokio::test]
async fn hold_expiry_with_the_gate_open_does_not_carry_a_frame_past_a_gate_closed_mid_buffer() {
    let Metered {
        mut session,
        mut rib_rx,
        budget,
        commands: _commands,
        server: _server,
    } = metered_session().await;
    for block in [10, 20, 30, 40] {
        session.read_buf.buf.extend_from_slice(&burst_pdu(block));
    }
    assert!(!session.ingest_gate_closed);
    assert!(hold_expiry(&mut session).await);
    let delivered: Vec<_> = std::iter::from_fn(|| rib_rx.try_recv().ok()).collect();
    assert_eq!(delivered.len(), 2, "the gate closes after two UPDATEs");
    assert_eq!(budget.unfinished(), 2 * BLOCK, "no overdraft");
    assert!(session.ingest_gate_closed);
}

/// A session behind a closed gate with `keepalives` complete frames from the
/// peer buffered and unprocessed, and the messages that closed the gate,
/// which the RIB finishes when they are dropped.
async fn gated_with_buffered_keepalives(
    session: &mut PeerSession,
    rib_rx: &mut mpsc::Receiver<RibUpdate>,
    keepalives: usize,
) -> [RibUpdate; 2] {
    buffer_and_process(session, &[burst_pdu(10), burst_pdu(20)]).await;
    assert!(session.ingest_gate_closed);
    for _ in 0..keepalives {
        session.read_buf.buf.extend_from_slice(&keepalive_pdu());
    }
    [rib_rx.try_recv().unwrap(), rib_rx.try_recv().unwrap()]
}

/// Frames a peer sent before it went away are not liveness for ever. With
/// the gate never reopening, eight consecutive hold expiries each admit one
/// pending frame; the ninth admits none and the wait continues under the
/// full-channel policy, which closes the session as a local overload
/// (Cease/Out of Resources) when the peer sends nothing new.
/// Red proof: without the bound the ninth expiry admits a ninth frame, and
/// the session lasts one hold time per buffered frame.
#[tokio::test]
async fn hold_expiries_behind_a_gate_that_never_reopens_are_bounded() {
    const PENDING: usize = 20;
    let Metered {
        mut session,
        mut rib_rx,
        commands: _commands,
        server: _server,
        ..
    } = metered_session().await;
    let _held = gated_with_buffered_keepalives(&mut session, &mut rib_rx, PENDING).await;
    let keepalive = keepalive_pdu().len();
    let admitted = usize::from(MAX_GATE_HOLD_ADMISSIONS);
    assert_eq!(admitted, 8);
    for expiry in 1..=admitted {
        assert!(hold_expiry(&mut session).await, "expiry {expiry}");
        assert_eq!(
            session.read_buf.buf.len(),
            (PENDING - expiry) * keepalive,
            "one frame per expiry"
        );
        assert_eq!(session.parked_hold_renewals, 0);
    }
    assert!(hold_expiry(&mut session).await, "the wait earns a deferral");
    assert_eq!(
        session.read_buf.buf.len(),
        (PENDING - admitted) * keepalive,
        "the ninth expiry admits no frame"
    );
    assert_eq!(session.parked_hold_renewals, 1);
    assert_eq!(session.fsm.state(), SessionState::Established);
    assert_eq!(notifications_sent(&session, "4"), 0.0);
    assert_eq!(notifications_sent(&session, "6"), 0.0);

    let (metrics, peer) = (session.metrics.clone(), session.peer_label.clone());
    assert!(
        !hold_expiry(&mut session).await,
        "nothing new from the peer closes the session"
    );
    let sent = |code: &str| {
        counter(
            &metrics,
            "bgp_notifications_sent_total",
            &[("peer", &peer), ("code", code)],
        )
    };
    assert_eq!(sent("6"), 1.0, "Cease/Out of Resources");
    assert_eq!(sent("4"), 0.0, "never Hold Timer Expired");
}

/// The bound counts consecutive expiries behind one closed gate: a gate
/// that reopens in between starts the count again.
/// Red proof: with the count kept across a reopened gate, the fourth expiry
/// behind the second closed gate admits no frame.
#[tokio::test]
async fn reopened_gate_restores_the_hold_admissions() {
    let Metered {
        mut session,
        mut rib_rx,
        commands: _commands,
        server: _server,
        ..
    } = metered_session().await;
    let held = gated_with_buffered_keepalives(&mut session, &mut rib_rx, 5).await;
    for expiry in 1..=5 {
        assert!(hold_expiry(&mut session).await, "expiry {expiry}");
    }
    assert!(session.read_buf.buf.is_empty());
    assert_eq!(session.gate_hold_admissions, 5);
    drop(held);
    session.reopen_ingest_gate().await;
    assert!(!session.ingest_gate_closed);
    assert_eq!(session.gate_hold_admissions, 0);

    let pending = usize::from(MAX_GATE_HOLD_ADMISSIONS) + 1;
    let _held = gated_with_buffered_keepalives(&mut session, &mut rib_rx, pending).await;
    let keepalive = keepalive_pdu().len();
    for expiry in 1..=usize::from(MAX_GATE_HOLD_ADMISSIONS) {
        assert!(hold_expiry(&mut session).await, "expiry {expiry}");
        assert_eq!(
            session.read_buf.buf.len(),
            (pending - expiry) * keepalive,
            "expiry {expiry} behind the second closed gate admits a frame"
        );
    }
    assert!(hold_expiry(&mut session).await);
    assert_eq!(session.read_buf.buf.len(), keepalive, "then the bound");
    assert_eq!(session.parked_hold_renewals, 1);
}

/// The peer closes its side of the connection; returns once the session's
/// socket is at end of stream (a peek, so the session still reads it).
async fn peer_closes(server: &mut TcpStream, session: &mut PeerSession) {
    server.shutdown().await.unwrap();
    until_end_of_stream(session).await;
}

/// Handshake: nothing but the peer's close is left in the session's socket.
async fn until_end_of_stream(session: &mut PeerSession) {
    let mut peek = [0_u8; 1];
    let read_half = session.read_half.as_mut().unwrap();
    while read_half.peek(&mut peek).await.unwrap() != 0 {}
}

/// The session end the RIB was sent, or holds queued for a full channel.
fn session_end(session: &PeerSession, rib_rx: &mut mpsc::Receiver<RibUpdate>) -> &'static str {
    let name = |update: &RibUpdate| match update {
        RibUpdate::PeerDown { .. } => Some("PeerDown"),
        RibUpdate::PeerGracefulRestart { .. } => Some("PeerGracefulRestart"),
        _ => None,
    };
    let mut ends: Vec<_> = std::iter::from_fn(|| rib_rx.try_recv().ok())
        .filter_map(|update| name(&update))
        .collect();
    ends.extend(
        session
            .rib_backlog
            .iter()
            .filter_map(|(held, _)| name(held)),
    );
    assert_eq!(ends.len(), 1, "one session end: {ends:?}");
    ends[0]
}

/// The peer closed the connection while the gate kept the socket unread. A
/// hold expiry that finds the close ends the session as the TCP failure it
/// is: for a peer with Graceful Restart and without the RFC 8538 N bit the
/// RIB retains its routes as stale (RFC 4724 section 4.2), where a hold
/// expiry would have flushed them, and no NOTIFICATION is sent.
/// Red proof: with end of stream read as silence the session sends Hold
/// Timer Expired and the RIB gets `PeerDown`.
#[tokio::test]
async fn hold_expiry_behind_the_gate_after_the_peer_closed_is_a_tcp_failure() {
    let Metered {
        mut session,
        mut rib_rx,
        mut server,
        commands: _commands,
        ..
    } = metered_session().await;
    super::run_loop::negotiate_graceful_restart(&mut session, false);
    let _held = gated_with_buffered_keepalives(&mut session, &mut rib_rx, 0).await;
    peer_closes(&mut server, &mut session).await;
    let (metrics, peer) = (session.metrics.clone(), session.peer_label.clone());
    assert!(!hold_expiry(&mut session).await);
    assert_eq!(session_end(&session, &mut rib_rx), "PeerGracefulRestart");
    for code in ["4", "6"] {
        let labels = [("peer", peer.as_str()), ("code", code)];
        assert_eq!(
            counter(&metrics, "bgp_notifications_sent_total", &labels),
            0.0
        );
    }
}

/// Complete frames the peer sent before it closed are still admitted, one
/// per hold expiry; the close behind them is then a TCP failure.
/// Red proof: with end of stream read as silence the third expiry sends
/// Hold Timer Expired and the RIB gets `PeerDown`.
#[tokio::test]
async fn frames_before_the_peers_close_are_admitted_then_the_close_is_a_tcp_failure() {
    let Metered {
        mut session,
        mut rib_rx,
        mut server,
        commands: _commands,
        ..
    } = metered_session().await;
    super::run_loop::negotiate_graceful_restart(&mut session, false);
    let _held = gated_with_buffered_keepalives(&mut session, &mut rib_rx, 0).await;
    let frames = [keepalive_pdu(), keepalive_pdu()].concat();
    peer_sends(&mut server, &mut session, &frames).await;
    server.shutdown().await.unwrap();
    for left in [keepalive_pdu().len(), 0] {
        assert!(hold_expiry(&mut session).await);
        assert_eq!(session.read_buf.buf.len(), left, "one frame per expiry");
        assert_eq!(session.fsm.state(), SessionState::Established);
    }
    until_end_of_stream(&mut session).await;
    assert!(!hold_expiry(&mut session).await);
    assert_eq!(session_end(&session, &mut rib_rx), "PeerGracefulRestart");
    assert_eq!(notifications_sent(&session, "4"), 0.0);
}

/// The bounded policy sees a closed connection too, for a full channel and
/// after the gate's eight admissions alike: the expiry that probes the
/// socket ends the session as a TCP failure, not with Cease/Out of
/// Resources, so a restarting peer's routes are retained.
/// Red proof: with a closed connection read as no new bytes, the second
/// expiry under the policy sends the Cease and the RIB gets `PeerDown`.
#[tokio::test]
async fn bounded_hold_policy_ends_a_closed_connection_as_a_tcp_failure() {
    for full_channel in [true, false] {
        let Metered {
            mut session,
            mut rib_rx,
            mut server,
            commands: _commands,
            ..
        } = metered_session().await;
        super::run_loop::negotiate_graceful_restart(&mut session, false);
        let _held = if full_channel {
            fill_rib_channel(&session);
            buffer_and_process(&mut session, &[block_pdu(40, INGEST_BUDGET_ROUTES, 24)]).await;
            assert_eq!(session.rib_backlog.len(), 1, "held for the full channel");
            None
        } else {
            let held = gated_with_buffered_keepalives(&mut session, &mut rib_rx, 20).await;
            for _ in 0..MAX_GATE_HOLD_ADMISSIONS {
                assert!(hold_expiry(&mut session).await);
            }
            Some(held)
        };
        peer_closes(&mut server, &mut session).await;
        assert!(hold_expiry(&mut session).await, "the wait earns a deferral");
        assert_eq!(session.parked_hold_renewals, 1);
        let (metrics, peer) = (session.metrics.clone(), session.peer_label.clone());
        assert!(!hold_expiry(&mut session).await);
        let labels = [("peer", peer.as_str()), ("code", "6")];
        assert_eq!(
            counter(&metrics, "bgp_notifications_sent_total", &labels),
            0.0,
            "full channel {full_channel}: no Cease"
        );
        assert_eq!(
            session_end(&session, &mut rib_rx),
            "PeerGracefulRestart",
            "full channel {full_channel}: routes retained"
        );
    }
}

/// The bound applies to a stall, not to a budget the RIB has just returned:
/// with eight admissions spent and the run loop not yet around to reopen the
/// gate, an expiry reads the live budget and admits a frame as before.
/// Red proof: judged from the stored gate alone, this expiry spends a
/// deferral and admits nothing.
#[tokio::test]
async fn returned_budget_is_not_a_stall_at_the_hold_admission_bound() {
    let Metered {
        mut session,
        mut rib_rx,
        budget,
        commands: _commands,
        server: _server,
    } = metered_session().await;
    let held = gated_with_buffered_keepalives(&mut session, &mut rib_rx, 10).await;
    for _ in 0..MAX_GATE_HOLD_ADMISSIONS {
        assert!(hold_expiry(&mut session).await);
    }
    drop(held);
    assert_eq!(budget.unfinished(), 0);
    assert!(
        session.ingest_gate_closed,
        "the run loop has not looked yet"
    );
    assert!(hold_expiry(&mut session).await);
    assert_eq!(
        session.read_buf.buf.len(),
        keepalive_pdu().len(),
        "a ninth frame is admitted"
    );
    assert_eq!(session.parked_hold_renewals, 0, "no deferral was spent");
}

/// Behind the gate a peer with no complete frame pending has been silent
/// for the hold time: the session sends Hold Timer Expired, not a local
/// overload Cease. Half a frame is not liveness. The connection is open, so
/// this is not a TCP failure either: without the RFC 8538 N bit a
/// restart-capable peer's routes are flushed.
/// Red proof: with the full-channel policy applied to the gate, the expiry
/// is deferred; with an open, empty socket read as a closed one, the RIB
/// gets `PeerGracefulRestart` and no NOTIFICATION is sent.
#[tokio::test]
async fn hold_expiry_behind_the_gate_with_a_silent_peer_is_hold_timer_expired() {
    let Metered {
        mut session,
        mut rib_rx,
        mut server,
        commands: _commands,
        ..
    } = metered_session().await;
    super::run_loop::negotiate_graceful_restart(&mut session, false);
    let _held = gated_with_buffered_keepalives(&mut session, &mut rib_rx, 0).await;
    assert!(session.rib_backlog.is_empty(), "the RIB channel has room");
    peer_sends(&mut server, &mut session, &keepalive_pdu()[..10]).await;
    let (metrics, peer) = (session.metrics.clone(), session.peer_label.clone());
    assert!(!hold_expiry(&mut session).await, "the peer was silent");
    assert_eq!(
        session_end(&session, &mut rib_rx),
        "PeerDown",
        "a hold expiry without the N bit is not a restart"
    );
    let sent = |code: &str| {
        counter(
            &metrics,
            "bgp_notifications_sent_total",
            &[("peer", &peer), ("code", code)],
        )
    };
    assert_eq!(sent("4"), 1.0, "Hold Timer Expired");
    assert_eq!(sent("6"), 0.0);
}

/// The gate and a full RIB channel together: a message is held for the
/// channel, so the wait follows the full-channel policy unchanged. The
/// first expiry is deferred for the wait, the second for the peer's unread
/// bytes, and a third with still nothing processed closes the session as a
/// local overload (Cease/Out of Resources), not as Hold Timer Expired. No
/// frame is admitted past the gate meanwhile.
/// Red proof: with the gate's liveness rule applied while a message is
/// held, every expiry is deferred and the session is never closed.
#[tokio::test]
async fn hold_expiry_behind_the_gate_and_a_full_channel_follows_the_parked_policy() {
    let Metered {
        mut session,
        rib_rx: _rib_rx,
        mut server,
        commands: _commands,
        ..
    } = metered_session().await;
    fill_rib_channel(&session);
    buffer_and_process(&mut session, &[block_pdu(40, INGEST_BUDGET_ROUTES, 24)]).await;
    assert!(session.ingest_gate_closed);
    assert_eq!(session.rib_backlog.len(), 1, "held for the full channel");

    peer_sends(&mut server, &mut session, &keepalive_pdu()).await;
    assert!(hold_expiry(&mut session).await, "the wait itself earns one");
    assert!(
        hold_expiry(&mut session).await,
        "unread peer bytes earn one"
    );
    assert_eq!(
        session.read_buf.buf.len(),
        keepalive_pdu().len(),
        "the KEEPALIVE was probed, not processed"
    );
    assert_eq!(notifications_sent(&session, "4"), 0.0);
    assert_eq!(notifications_sent(&session, "6"), 0.0);
    assert_eq!(
        counter(
            &session.metrics,
            "bgp_hold_timer_rearmed_pending_input_total",
            &[("peer", &session.peer_label)],
        ),
        2.0
    );
    let (metrics, peer) = (session.metrics.clone(), session.peer_label.clone());
    assert!(
        !hold_expiry(&mut session).await,
        "three hold times with nothing processed close the session"
    );
    let sent = |code: &str| {
        counter(
            &metrics,
            "bgp_notifications_sent_total",
            &[("peer", &peer), ("code", code)],
        )
    };
    assert_eq!(sent("6"), 1.0, "Cease/Out of Resources");
    assert_eq!(sent("4"), 0.0, "never Hold Timer Expired");
}

/// The gate and a full RIB channel together, clearing in either order:
/// buffered input waits for both, and the deferral budget is whole again
/// once a peer PDU is processed.
/// Red proof: without the reset on a processed PDU the count stays at one;
/// a delivered backlog that ignores the gate processes the KEEPALIVE one
/// step early.
#[tokio::test]
async fn input_behind_the_gate_and_a_full_channel_waits_for_both() {
    for channel_first in [true, false] {
        let Metered {
            mut session,
            mut rib_rx,
            commands: _commands,
            server: _server,
            ..
        } = metered_session().await;
        let fillers = fill_rib_channel(&session);
        let pdus = [block_pdu(40, INGEST_BUDGET_ROUTES, 24), keepalive_pdu()];
        buffer_and_process(&mut session, &pdus).await;
        assert!(session.ingest_gate_closed && !session.rib_backlog.is_empty());
        assert!(hold_expiry(&mut session).await);
        assert_eq!(session.parked_hold_renewals, 1);
        let waiting = |session: &PeerSession| session.read_buf.buf.len() == pdus[1].len();

        // The channel frees one slot; the session delivers the held message.
        let mut filler = Some(rib_rx.try_recv().unwrap());
        if channel_first {
            session.advance_rib_backlog(Err(())).await;
            assert!(session.rib_backlog.is_empty());
            session.reopen_ingest_gate().await;
            assert!(waiting(&session), "the gate is still closed");
            for _ in 1..fillers {
                filler = rib_rx.try_recv().ok();
            }
            assert!(burst_block(&filler.take().unwrap()).is_none());
            drop(rib_rx.try_recv().unwrap());
            session.reopen_ingest_gate().await;
        } else {
            // A hand-held permit stands in for the message, so the budget
            // can return while the message is still held for the channel.
            let permit = session.ingest_budget.as_ref().unwrap().charge(0);
            let (held, then) = session.rib_backlog.pop_front().unwrap();
            let RibUpdate::SessionRoutes {
                routes,
                permit: charged,
            } = held
            else {
                panic!("a session's routes carry a permit");
            };
            drop(charged);
            session
                .rib_backlog
                .push_front((RibUpdate::SessionRoutes { permit, routes }, then));
            session.reopen_ingest_gate().await;
            assert!(!session.ingest_gate_closed);
            assert!(waiting(&session), "a message is still held");
            session.advance_rib_backlog(Err(())).await;
        }
        assert!(
            session.read_buf.buf.is_empty(),
            "the KEEPALIVE is processed"
        );
        assert_eq!(session.parked_hold_renewals, 0);
        assert_eq!(session.fsm.state(), SessionState::Established);
    }
}

/// The routes of an ended connection keep their permits on the old budget:
/// they do not pace the next connection of the same neighbor, whether the
/// session ended for good or the RIB retains its routes for a graceful
/// restart.
/// Red proof: with one budget for the session's lifetime, or kept across a
/// graceful-restart end, the gate is still closed after the session end.
#[tokio::test]
async fn session_end_starts_a_fresh_budget() {
    for graceful in [false, true] {
        let Metered {
            mut session,
            mut rib_rx,
            budget,
            commands: _commands,
            server: _server,
        } = metered_session().await;
        buffer_and_process(&mut session, &[burst_pdu(10), burst_pdu(20)]).await;
        assert!(session.ingest_gate_closed);
        if graceful {
            super::run_loop::negotiate_graceful_restart(&mut session, false);
            session.handle_tcp_read_result(Ok(0)).await;
        } else {
            session.drive_fsm(Event::ManualStop { reason: None }).await;
        }
        assert_eq!(budget.unfinished(), 2 * BLOCK, "the RIB still holds both");
        // The run loop's next turn sees the fresh budget.
        session.reopen_ingest_gate().await;
        assert!(!session.ingest_gate_closed, "graceful {graceful}");
        let mut last = None;
        while let Ok(update) = rib_rx.try_recv() {
            last = Some(update);
        }
        assert_eq!(
            matches!(last, Some(RibUpdate::PeerGracefulRestart { .. })),
            graceful,
            "graceful {graceful}: the session end is sent without waiting for budget"
        );
        assert!(graceful || matches!(last, Some(RibUpdate::PeerDown { .. })));
        assert_eq!(budget.unfinished(), 0);
    }
}

/// Handshake: `budget` holds at least `routes`. Bounded spin, so a session
/// that never reads fails instead of hanging.
async fn until_unfinished(budget: &IngestBudget, routes: usize) {
    for _ in 0..1_000_000 {
        if budget.unfinished() >= routes {
            return;
        }
        tokio::task::yield_now().await;
    }
    panic!("the session never sent {routes} routes");
}

/// Handshake: the run loop has gone around its `select!` once more.
async fn run_loop_turn(commands: &mpsc::Sender<PeerCommand>) {
    let (reply, response) = oneshot::channel();
    commands
        .send(PeerCommand::QueryState { reply })
        .await
        .unwrap();
    response.await.unwrap();
}

/// Through the run loop and a real socket: behind a closed gate the socket
/// stays unread, so the kernel receive window paces the peer, while the loop
/// keeps answering commands; when the RIB returns the budget the loop is
/// woken and reads on.
/// Red proof: a read arm that ignores the gate pulls the third UPDATE into
/// the read buffer; without the wake-up arm the third UPDATE never arrives.
#[tokio::test]
async fn run_loop_leaves_the_socket_unread_behind_the_gate_and_wakes_on_budget() {
    let Metered {
        mut session,
        mut rib_rx,
        mut server,
        commands,
        budget,
    } = metered_session().await;
    let bounded = Duration::from_secs(10);
    let held = {
        let run = session.run();
        let steps = tokio::time::timeout(bounded, async {
            server.write_all(&burst_pdu(10)).await.unwrap();
            server.write_all(&burst_pdu(20)).await.unwrap();
            until_unfinished(&budget, 2 * BLOCK).await;
            let held = [rib_rx.recv().await.unwrap(), rib_rx.recv().await.unwrap()];
            server.write_all(&block_pdu(30, 1, 24)).await.unwrap();
            // Each turn is a chance for an ungated read arm to win.
            for _ in 0..64 {
                run_loop_turn(&commands).await;
            }
            held
        });
        tokio::select! {
            result = run => panic!("run() ended behind the gate: {result:?}"),
            held = steps => held.expect("the gate closes within the bound"),
        }
    };
    assert!(
        session.read_buf.buf.is_empty(),
        "the third UPDATE stays in the socket"
    );
    assert!(rib_rx.try_recv().is_err());

    let run = session.run();
    let steps = tokio::time::timeout(bounded, async {
        // The loop is waiting with its read arm closed.
        run_loop_turn(&commands).await;
        drop(held);
        rib_rx.recv().await.unwrap()
    });
    let third = tokio::select! {
        result = run => panic!("run() ended behind the gate: {result:?}"),
        third = steps => third.expect("returned budget wakes the run loop"),
    };
    assert_eq!(burst_block(&third), Some((30, 1)));
}

/// The gate closes inside `process_read_buffer` with the stream's tail still
/// buffered, and the RIB returns the budget before the run loop next looks
/// at the gate. The peer sends nothing more; the buffered tail must still be
/// processed.
/// Red proof: a run loop that reopens the gate without processing the
/// buffer leaves the tail until the peer's next byte.
#[tokio::test]
async fn budget_returned_before_the_run_loop_looks_still_processes_the_buffered_tail() {
    let Metered {
        mut session,
        mut rib_rx,
        budget,
        commands: _commands,
        server: _server,
    } = metered_session().await;
    buffer_and_process(
        &mut session,
        &[burst_pdu(10), burst_pdu(20), block_pdu(30, 1, 24)],
    )
    .await;
    assert!(session.ingest_gate_closed, "the gate closed mid-buffer");
    assert!(
        session.read_buf.has_complete_frame(),
        "the tail is buffered"
    );
    // The RIB (another thread in production) finishes both messages now.
    drop(rib_rx.try_recv().unwrap());
    drop(rib_rx.try_recv().unwrap());
    assert_eq!(budget.unfinished(), 0);
    let run = session.run();
    let tail = tokio::time::timeout(Duration::from_secs(3), rib_rx.recv());
    let tail = tokio::select! {
        result = run => panic!("run() ended: {result:?}"),
        tail = tail => tail,
    };
    let tail = tail.expect("the buffered tail is processed once the budget returned");
    assert_eq!(burst_block(&tail.unwrap()), Some((30, 1)));
}

/// Boundary: the RIB's return lands exactly on the resume mark, with the
/// run loop already waiting behind the gate. The loop is woken, reopens the
/// gate and reads on.
/// Red proof: a wake-up only below the mark, or a gate that reopens only
/// below it, leaves the third UPDATE in the socket.
#[tokio::test]
async fn budget_returned_to_exactly_the_resume_mark_wakes_the_run_loop() {
    // Two messages of the resume mark close the gate; one returned leaves
    // the budget exactly on the mark.
    const _: () = assert!(2 * INGEST_RESUME_ROUTES >= INGEST_BUDGET_ROUTES);
    let Metered {
        mut session,
        mut rib_rx,
        mut server,
        commands,
        budget,
    } = metered_session().await;
    let run = session.run();
    let steps = tokio::time::timeout(Duration::from_secs(10), async {
        for block in [10, 20] {
            let pdu = block_pdu(block, INGEST_RESUME_ROUTES, 24);
            server.write_all(&pdu).await.unwrap();
        }
        until_unfinished(&budget, 2 * INGEST_RESUME_ROUTES).await;
        let first = rib_rx.recv().await.unwrap();
        let _second = rib_rx.recv().await.unwrap();
        server.write_all(&block_pdu(30, 1, 24)).await.unwrap();
        // The loop is waiting with its read arm closed.
        run_loop_turn(&commands).await;
        drop(first);
        assert_eq!(budget.unfinished(), INGEST_RESUME_ROUTES);
        rib_rx.recv().await.unwrap()
    });
    let third = tokio::select! {
        result = run => panic!("run() ended behind the gate: {result:?}"),
        third = steps => third.expect("a return to the resume mark wakes the run loop"),
    };
    assert_eq!(burst_block(&third), Some((30, 1)));
}

/// How a session came to leave its socket unread before the peer closed.
#[derive(Clone, Copy, Debug)]
enum Unread {
    /// A message is held for a full RIB channel.
    FullChannel,
    /// The ingest gate closed; hold expiries still admit one frame each.
    Gate,
    /// The gate stayed closed past its eight admissions.
    GateBound,
}

fn cease_pdu(subcode: u8) -> Vec<u8> {
    rustbgpd_wire::encode_message(&Message::Notification(
        rustbgpd_wire::NotificationMessage::new(NotificationCode::Cease, subcode, Bytes::new()),
    ))
    .unwrap()
    .to_vec()
}

/// What a session that had left its socket unread observed when its peer closed.
struct UnreadClose {
    /// This session's route blocks and its session end, in RIB order:
    /// what the RIB was sent, then what is held for it.
    rib: Vec<String>,
    /// The peer's NOTIFICATION was counted as received.
    received: f64,
    /// Header Error NOTIFICATIONs this session sent.
    header_errors: f64,
    /// Hold Timer Expired or Cease NOTIFICATIONs this session sent.
    sent: f64,
    /// The session end counts as a peer-side TCP loss.
    tcp_loss: bool,
}

async fn unread_close(unread: Unread, nbit: bool, frames: &[u8]) -> UnreadClose {
    let Metered {
        mut session,
        mut rib_rx,
        mut server,
        commands: _commands,
        ..
    } = metered_session().await;
    super::run_loop::negotiate_graceful_restart(&mut session, nbit);
    let _held = match unread {
        Unread::FullChannel => {
            fill_rib_channel(&session);
            buffer_and_process(&mut session, &[block_pdu(40, INGEST_BUDGET_ROUTES, 24)]).await;
            assert_eq!(session.rib_backlog.len(), 1, "held for the full channel");
            assert!(session.ingest_gate_closed);
            None
        }
        Unread::Gate => Some(gated_with_buffered_keepalives(&mut session, &mut rib_rx, 0).await),
        Unread::GateBound => {
            let held = gated_with_buffered_keepalives(&mut session, &mut rib_rx, 20).await;
            for _ in 0..MAX_GATE_HOLD_ADMISSIONS {
                assert!(hold_expiry(&mut session).await);
            }
            Some(held)
        }
    };
    if !frames.is_empty() {
        peer_sends(&mut server, &mut session, frames).await;
    }
    server.shutdown().await.unwrap();
    let (metrics, peer) = (session.metrics.clone(), session.peer_label.clone());
    let mut expiries = 0;
    loop {
        // Handshake: each expiry finds what the peer sent, or its close.
        let mut byte = [0_u8; 1];
        let _ = session.read_half.as_mut().unwrap().peek(&mut byte).await;
        if !hold_expiry(&mut session).await {
            break;
        }
        expiries += 1;
        assert!(expiries < 8, "the close ends the session");
    }
    let name = |update: &RibUpdate| match update {
        RibUpdate::PeerDown { .. } => Some("PeerDown".to_string()),
        RibUpdate::PeerGracefulRestart { .. } => Some("PeerGracefulRestart".to_string()),
        other => burst_block(other).map(|(block, _)| format!("routes {block}")),
    };
    let mut rib: Vec<_> = std::iter::from_fn(|| rib_rx.try_recv().ok())
        .filter_map(|update| name(&update))
        .collect();
    rib.extend(
        session
            .rib_backlog
            .iter()
            .filter_map(|(held, _)| name(held)),
    );
    let count = |name: &str, labels: &[(&str, &str)]| {
        let labels: Vec<_> = [("peer", peer.as_str())]
            .into_iter()
            .chain(labels.iter().copied())
            .collect();
        counter(&metrics, name, &labels)
    };
    UnreadClose {
        rib,
        received: count("bgp_notifications_received_total", &[("code", "6")]),
        header_errors: count("bgp_notifications_sent_total", &[("code", "1")]),
        sent: count("bgp_notifications_sent_total", &[("code", "4")])
            + count("bgp_notifications_sent_total", &[("code", "6")]),
        tcp_loss: session.batch_reconnect == fsm::Reconnect::TcpLoss,
    }
}

/// A peer that sends a NOTIFICATION and closes ends the session by that
/// NOTIFICATION, however long the session had left its socket unread: the
/// hold expiry that finds the close first processes every complete frame
/// buffered ahead of it, as the read arm would have before it saw the end
/// of the stream. So for a peer with Graceful Restart the RIB deletes the
/// routes (RFC 4724) unless the N bit was exchanged (RFC 8538 section 4),
/// and deletes them after a Hard Reset regardless (section 3.2). An UPDATE
/// the peer sent first reaches the RIB ahead of the session end, so routes
/// retained as stale are the peer's last advertisements. A close alone
/// stays a TCP failure, which retains the routes.
/// Red proof: with the close taken straight to the TCP failure, a held
/// session and one past its eight admissions retain the routes after every
/// NOTIFICATION and drop the UPDATE; with no frame admitted past the gate,
/// a gated session never ends.
#[tokio::test]
async fn close_found_at_hold_expiry_follows_the_frames_buffered_ahead_of_it() {
    const ADMIN_SHUTDOWN: u8 = 2;
    const HARD_RESET: u8 = 9;
    for unread in [Unread::FullChannel, Unread::Gate, Unread::GateBound] {
        for (nbit, notification, end) in [
            (false, Some(ADMIN_SHUTDOWN), "PeerDown"),
            (true, Some(HARD_RESET), "PeerDown"),
            (true, Some(ADMIN_SHUTDOWN), "PeerGracefulRestart"),
            (false, None, "PeerGracefulRestart"),
            (true, None, "PeerGracefulRestart"),
        ] {
            for update in [false, true] {
                let case = format!("{unread:?}, n bit {nbit}, {notification:?}, update {update}");
                let mut frames = Vec::new();
                if update {
                    frames.extend(block_pdu(50, 3, 24));
                }
                if let Some(subcode) = notification {
                    frames.extend(cease_pdu(subcode));
                }
                let got = unread_close(unread, nbit, &frames).await;
                let mut rib = Vec::new();
                if matches!(unread, Unread::FullChannel) {
                    rib.push("routes 40");
                }
                if update {
                    rib.push("routes 50");
                }
                rib.push(end);
                assert_eq!(got.rib, rib, "{case}");
                assert_eq!(
                    got.received,
                    f64::from(u8::from(notification.is_some())),
                    "{case}"
                );
                assert_eq!(
                    got.header_errors + got.sent,
                    0.0,
                    "{case}: nothing sent to the closed connection"
                );
                assert_eq!(got.tcp_loss, notification.is_none(), "{case}");
            }
        }
    }
}

#[tokio::test]
async fn unread_close_stops_at_a_malformed_header() {
    let mut bad_header = keepalive_pdu();
    bad_header[17] = 5; // Declared length is shorter than the header.
    let frames = [block_pdu(50, 3, 24), bad_header, block_pdu(60, 3, 24)].concat();
    for (nbit, end) in [(false, "PeerDown"), (true, "PeerGracefulRestart")] {
        let got = unread_close(Unread::FullChannel, nbit, &frames).await;
        assert_eq!(got.rib, ["routes 40", "routes 50", end]);
        assert_eq!(got.header_errors, 1.0);
        assert_eq!(got.sent, 0.0);
        assert!(!got.tcp_loss);
    }
}

#[tokio::test]
async fn unread_close_discards_an_update_after_a_notification() {
    let frames = [block_pdu(50, 3, 24), cease_pdu(2), block_pdu(60, 3, 24)].concat();
    let got = unread_close(Unread::FullChannel, false, &frames).await;
    assert_eq!(got.rib, ["routes 40", "routes 50", "PeerDown"]);
    assert_eq!(got.received, 1.0);
    assert_eq!(got.header_errors + got.sent, 0.0);
    assert!(!got.tcp_loss);
}

#[tokio::test]
async fn unread_close_with_a_partial_frame_reports_tcp_loss() {
    let mut frames = block_pdu(50, 3, 24);
    frames.extend_from_slice(&keepalive_pdu()[..10]);
    let got = unread_close(Unread::FullChannel, false, &frames).await;
    assert_eq!(got.rib, ["routes 40", "routes 50", "PeerGracefulRestart"]);
    assert_eq!(got.header_errors + got.sent, 0.0);
    assert!(got.tcp_loss);
}

/// The expiry that would close a held session with Cease/Out of Resources
/// probes the socket first, so a close that became readable only then is
/// still a TCP failure.
/// Red proof: without a probe on that expiry the session sends the Cease
/// and the RIB gets `PeerDown`.
#[tokio::test]
async fn the_expiry_that_would_close_a_held_session_probes_first() {
    let Metered {
        mut session,
        mut rib_rx,
        mut server,
        commands: _commands,
        ..
    } = metered_session().await;
    super::run_loop::negotiate_graceful_restart(&mut session, false);
    fill_rib_channel(&session);
    buffer_and_process(&mut session, &[block_pdu(40, INGEST_BUDGET_ROUTES, 24)]).await;
    peer_sends(&mut server, &mut session, &keepalive_pdu()).await;
    assert!(hold_expiry(&mut session).await, "the wait earns a deferral");
    assert!(hold_expiry(&mut session).await, "new bytes earn the last");
    assert_eq!(session.parked_hold_renewals, MAX_PARKED_HOLD_RENEWALS);
    peer_closes(&mut server, &mut session).await;
    assert!(!hold_expiry(&mut session).await);
    assert_eq!(notifications_sent(&session, "6"), 0.0);
    assert_eq!(session_end(&session, &mut rib_rx), "PeerGracefulRestart");
}

/// A read half no writer task shares, so a reset's error is left for the
/// reader (the fixture's writer otherwise takes it, and the read half sees
/// a plain end of stream). Returns the peer and the idle write half.
async fn private_reader(session: &mut PeerSession) -> (TcpStream, tokio::net::tcp::OwnedWriteHalf) {
    let (client, peer) = connected_stream_pair().await;
    let (read, write) = client.into_split();
    session.read_half = Some(read);
    (peer, write)
}

/// The peer resets the connection; returns once the session's socket
/// reports it.
async fn peer_resets(peer: TcpStream, session: &mut PeerSession) {
    socket2::SockRef::from(&peer)
        .set_linger(Some(Duration::ZERO))
        .unwrap();
    drop(peer);
    let read_half = session.read_half.as_ref().unwrap();
    while !read_half
        .ready(tokio::io::Interest::READABLE)
        .await
        .unwrap()
        .is_read_closed()
    {}
}

/// A read error found at a hold expiry is a TCP failure like an end of
/// stream, behind the gate and for a held session alike.
/// Red proof: with a read error taken for an empty socket the gated session
/// sends Hold Timer Expired and the held one the Cease; the RIB gets
/// `PeerDown` from both.
#[tokio::test]
async fn read_error_found_at_hold_expiry_is_a_tcp_failure() {
    for full_channel in [false, true] {
        let Metered {
            mut session,
            mut rib_rx,
            server: _server,
            commands: _commands,
            ..
        } = metered_session().await;
        super::run_loop::negotiate_graceful_restart(&mut session, false);
        let _held = if full_channel {
            fill_rib_channel(&session);
            buffer_and_process(&mut session, &[block_pdu(40, INGEST_BUDGET_ROUTES, 24)]).await;
            None
        } else {
            Some(gated_with_buffered_keepalives(&mut session, &mut rib_rx, 0).await)
        };
        let (peer, _write) = private_reader(&mut session).await;
        peer_resets(peer, &mut session).await;
        if full_channel {
            assert!(hold_expiry(&mut session).await, "the wait earns a deferral");
        }
        assert!(!hold_expiry(&mut session).await);
        let sent = notifications_sent(&session, "4") + notifications_sent(&session, "6");
        assert_eq!(sent, 0.0, "full channel {full_channel}");
        assert_eq!(
            session_end(&session, &mut rib_rx),
            "PeerGracefulRestart",
            "full channel {full_channel}"
        );
    }
}

/// A session held only for the fleet-wide bound (the RIB channel has room,
/// the session's own gate is open) waits for the RIB's pace, like a session
/// behind its own spent budget: three hold expiries with the peer still
/// sending KEEPALIVEs do not close it as a local overload, where the
/// full-channel policy would close it on the third.
#[tokio::test]
async fn fleet_hold_alone_survives_three_hold_expiries() {
    let Metered {
        mut session,
        rib_rx: _rib_rx,
        mut server,
        commands: _commands,
        ..
    } = metered_session().await;
    // Other sessions' messages, still in the RIB, hold the whole bound.
    let fleet = rustbgpd_rib::ingest_budget::FleetIngest::with_rows(BLOCK);
    let _others = fleet.acquire(u32::try_from(BLOCK).unwrap()).await.unwrap();
    session.set_fleet_ingest(fleet);
    buffer_and_process(&mut session, &[burst_pdu(10)]).await;
    assert!(
        !session.ingest_gate_closed,
        "the session's own budget has room"
    );
    assert!(
        session.fleet_acquire.is_some(),
        "held for the fleet bound only"
    );
    assert_eq!(session.rib_backlog.len(), 1);

    for expiry in 1..=3 {
        peer_sends(&mut server, &mut session, &keepalive_pdu()).await;
        assert!(
            hold_expiry(&mut session).await,
            "expiry {expiry}: a live peer behind the fleet bound is closed"
        );
    }
    assert_eq!(notifications_sent(&session, "6"), 0.0);
}

/// A fleet-only hold whose session has an enhanced-refresh window open: the
/// session's held burst.
async fn fleet_hold_with_a_refresh_window(
    max_prefixes: Option<u32>,
) -> (
    Metered,
    rustbgpd_rib::ingest_budget::FleetIngest,
    tokio::sync::OwnedSemaphorePermit,
    Prefix,
) {
    let mut metered = metered_session().await;
    let session = &mut metered.session;
    session.config.max_prefixes = max_prefixes;
    // Announced before the refresh began and not re-announced in it: the
    // window's correction sweeps it.
    let stale = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(192, 0, 2, 0), 24));
    session.remember_known_path(stale, 0);
    session.begin_refresh_accounting(Afi::Ipv4, Safi::Unicast);
    let fleet = rustbgpd_rib::ingest_budget::FleetIngest::with_rows(BLOCK);
    let others = fleet.acquire(u32::try_from(BLOCK).unwrap()).await.unwrap();
    session.set_fleet_ingest(fleet.clone());
    buffer_and_process(session, &[burst_pdu(10)]).await;
    assert!(session.held_for_fleet_only());
    (metered, fleet, others, stale)
}

/// [`fleet_hold_with_a_refresh_window`], then the window's deadline passes.
async fn fleet_hold_with_an_expired_refresh_window(
    max_prefixes: Option<u32>,
) -> (
    Metered,
    rustbgpd_rib::ingest_budget::FleetIngest,
    tokio::sync::OwnedSemaphorePermit,
    Prefix,
) {
    let mut held = fleet_hold_with_a_refresh_window(max_prefixes).await;
    held.0.session.elapse_refresh_windows_for_test();
    held
}

fn held_refresh_timeouts(session: &PeerSession) -> usize {
    session
        .rib_backlog
        .iter()
        .filter(|(update, _)| matches!(update, RibUpdate::RouteRefreshTimeout { .. }))
        .count()
}

/// A refresh window that times out during a fleet-only hold queues one
/// timeout marker, however many hold expiries follow, and each expiry still
/// admits the peer's KEEPALIVE: ten hold times behind the bound leave a
/// live peer Established (from the eleventh the bounded policy applies, as
/// behind a gate that never reopens).
/// Red proofs: without the dedupe every expiry queues another marker;
/// without the liveness admission no KEEPALIVE is processed and the
/// bounded policy closes the session on the third expiry.
#[tokio::test]
async fn fleet_hold_with_a_timed_out_refresh_window_admits_keepalives() {
    let (mut metered, _fleet, _others, _stale) =
        fleet_hold_with_an_expired_refresh_window(None).await;
    for expiry in 1..=10 {
        peer_sends(&mut metered.server, &mut metered.session, &keepalive_pdu()).await;
        assert!(
            hold_expiry(&mut metered.session).await,
            "expiry {expiry}: a live peer behind the fleet bound is closed"
        );
        assert_eq!(
            held_refresh_timeouts(&metered.session),
            1,
            "expiry {expiry}"
        );
    }
    assert_eq!(notifications_sent(&metered.session, "6"), 0.0);
}

/// An UPDATE behind a queued refresh correction stays unread past a
/// fleet-only hold, and is counted after the correction is admitted, as in
/// stream order: with the limit one above the corrected count it is
/// accepted, where counting it before the sweep would exceed the limit.
/// Red proof: admitting it on the hold expiry counts the stale prefix and
/// trips max-prefix.
#[tokio::test]
async fn an_update_behind_a_queued_refresh_correction_is_counted_after_it() {
    let limit = u32::try_from(BLOCK).unwrap() + 2;
    let (mut metered, _fleet, others, stale) =
        fleet_hold_with_an_expired_refresh_window(Some(limit)).await;
    // Two prefixes the session has not seen.
    let pdu = block_pdu(30, 2, 24);
    peer_sends(&mut metered.server, &mut metered.session, &pdu).await;
    assert!(
        hold_expiry(&mut metered.session).await,
        "a pending frame is not silence"
    );
    assert_eq!(held_refresh_timeouts(&metered.session), 1);
    assert_eq!(
        metered.session.known_prefix_count(),
        BLOCK + 1,
        "the UPDATE is not counted before its correction"
    );

    // The fleet returns rows: the held burst and the timeout are admitted,
    // the window is swept, then the UPDATE is read.
    drop(others);
    let acquired = super::inbound::poll_fleet_acquire(&mut metered.session.fleet_acquire).await;
    metered.session.admit_fleet_head(acquired);
    metered.session.advance_rib_backlog(Err(())).await;
    assert!(
        !metered.session.known_plain_prefixes.contains(&stale),
        "swept"
    );
    assert_eq!(metered.session.known_prefix_count(), BLOCK + 2);
    assert_eq!(
        notifications_sent(&metered.session, "6"),
        0.0,
        "within the limit"
    );
}

/// The peer sends `pdus` behind the hold, then closes. The first hold expiry
/// reads them and leaves the session up; the next finds the close and ends
/// the session.
async fn peer_sends_then_closes(metered: &mut Metered, pdus: &[u8]) {
    peer_sends(&mut metered.server, &mut metered.session, pdus).await;
    assert!(hold_expiry(&mut metered.session).await);
    peer_closes(&mut metered.server, &mut metered.session).await;
    assert!(!hold_expiry(&mut metered.session).await);
}

fn max_prefix_trips(session: &PeerSession) -> f64 {
    counter(
        &session.metrics,
        "bgp_max_prefix_exceeded_total",
        &[
            ("peer", &session.peer_label),
            ("family", "aggregate"),
            ("stage", "accepted"),
        ],
    )
}

/// A closed connection drains its buffered UPDATEs behind held messages.
/// The timed-out refresh window's correction is applied before they are
/// counted, as in stream order: with the limit one above the corrected
/// count the close stays a TCP failure, so a restarting peer's routes are
/// retained.
/// Red proof: counting the drained UPDATE against the stale prefix exceeds
/// the limit, latches max-prefix and sends a Cease to a peer that never
/// crossed it.
#[tokio::test]
async fn a_closed_drain_counts_after_a_timed_out_refresh_window_is_corrected() {
    let limit = u32::try_from(BLOCK).unwrap() + 2;
    let (mut metered, _fleet, _others, _stale) =
        fleet_hold_with_an_expired_refresh_window(Some(limit)).await;
    super::run_loop::negotiate_graceful_restart(&mut metered.session, false);
    Box::pin(peer_sends_then_closes(&mut metered, &block_pdu(30, 2, 24))).await;
    let session = &metered.session;
    assert_eq!(max_prefix_trips(session), 0.0);
    assert_eq!(notifications_sent(session, "6"), 0.0);
    assert!(!session.stop_requested, "no max-prefix latch");
    assert_eq!(
        session_end(session, &mut metered.rib_rx),
        "PeerGracefulRestart"
    );
}

/// Route-message blocks held for the RIB, in order.
fn held_blocks(session: &PeerSession) -> Vec<(u8, usize)> {
    session
        .rib_backlog
        .iter()
        .filter_map(|(update, _)| burst_block(update))
        .collect()
}

/// The same drain still trips a peer that is over the limit once the window
/// is corrected: the first UPDATE fits only after the sweep and reaches the
/// RIB, the second crosses the limit.
/// Red proof: without the correction the first UPDATE already trips.
#[tokio::test]
async fn a_closed_drain_over_the_corrected_limit_still_trips_max_prefix() {
    let limit = u32::try_from(BLOCK).unwrap() + 1;
    let (mut metered, _fleet, _others, _stale) =
        fleet_hold_with_an_expired_refresh_window(Some(limit)).await;
    super::run_loop::negotiate_graceful_restart(&mut metered.session, false);
    let pdus = [block_pdu(30, 1, 24), block_pdu(31, 1, 24)].concat();
    Box::pin(peer_sends_then_closes(&mut metered, &pdus)).await;
    let session = &metered.session;
    assert_eq!(
        held_blocks(session),
        [(10, BLOCK), (30, 1)],
        "the first UPDATE is within the corrected limit"
    );
    assert_eq!(max_prefix_trips(session), 1.0);
    assert!(session.stop_requested, "max-prefix latches");
    assert_eq!(session_end(session, &mut metered.rib_rx), "PeerDown");
}

/// A closed drain corrects only windows that are due: behind a full channel,
/// with the window still open, the stale prefix still counts and the same
/// two prefixes trip the limit they fit after a timeout.
/// Red proof: ending every open window on the close accepts them.
#[tokio::test]
async fn a_closed_drain_keeps_counting_a_window_not_yet_due() {
    let limit = u32::try_from(BLOCK).unwrap() + 2;
    let (mut metered, _fleet, _others, _stale) =
        fleet_hold_with_a_refresh_window(Some(limit)).await;
    super::run_loop::negotiate_graceful_restart(&mut metered.session, false);
    let session = &mut metered.session;
    fill_rib_channel(session);
    assert!(!session.held_for_fleet_only(), "held for a full channel");
    peer_sends(&mut metered.server, session, &block_pdu(30, 2, 24)).await;
    assert!(hold_expiry(session).await, "the wait earns a deferral");
    assert!(hold_expiry(session).await, "new bytes earn a second");
    assert!(session.read_buf.has_complete_frame(), "the UPDATE is read");
    peer_closes(&mut metered.server, session).await;
    assert!(!hold_expiry(session).await);
    assert_eq!(max_prefix_trips(session), 1.0);
    assert_eq!(session_end(session, &mut metered.rib_rx), "PeerDown");
}

/// The timeout variant of the closed-drain cases (LAN-3888 round 1): a
/// window that comes due during the hold is first expired inside the
/// drain. The expiry only queues its end marker behind the held burst, so
/// the drain walk must apply that end — sweeping the stale identity —
/// before the drained UPDATE counts. On the head before the round-1 fix
/// the marker sat unapplied, the UPDATE counted the stale identity too,
/// and the session ended as a max-prefix teardown where in stream order
/// the sweep runs first and the UPDATE fits at the limit.
#[tokio::test(start_paused = true)]
async fn a_closed_drain_applies_a_timeout_queued_in_the_drain_before_counting() {
    let limit = u32::try_from(BLOCK).unwrap() + 2;
    let (mut metered, _fleet, _others, _stale) =
        fleet_hold_with_a_refresh_window(Some(limit)).await;
    super::run_loop::negotiate_graceful_restart(&mut metered.session, false);
    let session = &mut metered.session;
    fill_rib_channel(session);
    assert!(!session.held_for_fleet_only(), "held for a full channel");
    peer_sends(&mut metered.server, session, &block_pdu(30, 2, 24)).await;
    assert!(hold_expiry(session).await, "the wait earns a deferral");
    assert!(hold_expiry(session).await, "new bytes earn a second");
    assert!(session.read_buf.has_complete_frame(), "the UPDATE is read");
    session.elapse_refresh_windows_for_test();
    peer_closes(&mut metered.server, session).await;
    assert!(!hold_expiry(session).await);
    assert_eq!(
        max_prefix_trips(session),
        0.0,
        "the timeout's sweep applies before the drained UPDATE counts"
    );
    assert_eq!(
        session_end(session, &mut metered.rib_rx),
        "PeerGracefulRestart",
        "the close stays a TCP failure, retaining the peer's routes"
    );
}

/// The session negotiates Enhanced Route Refresh for IPv4 and IPv6 unicast
/// and has the peer's End-of-RIB for both, so a `BoRR` from it is accepted.
fn accept_enhanced_refresh(session: &mut PeerSession) {
    let mut negotiated = (*session.negotiated.clone().unwrap()).clone();
    negotiated.peer_route_refresh = true;
    negotiated.peer_enhanced_route_refresh = true;
    for afi in [Afi::Ipv4, Afi::Ipv6] {
        if !negotiated
            .negotiated_families
            .contains(&(afi, Safi::Unicast))
        {
            negotiated.negotiated_families.push((afi, Safi::Unicast));
        }
        session.received_eor_families.insert((afi, Safi::Unicast));
    }
    session.negotiated = Some(Arc::new(negotiated));
}

fn refresh_pdu(afi: Afi, subtype: RouteRefreshSubtype) -> Vec<u8> {
    rustbgpd_wire::encode_message(&Message::RouteRefresh(
        RouteRefreshMessage::new_with_subtype(afi, Safi::Unicast, subtype),
    ))
    .unwrap()
    .to_vec()
}

/// A fleet-only hold whose refresh window is replaced by a `BoRR` the first
/// hold expiry admits past the hold; the `BoRR` is held for the RIB when the
/// old window's deadline passes.
async fn fleet_hold_with_a_held_replacement_borr() -> (
    Metered,
    rustbgpd_rib::ingest_budget::FleetIngest,
    tokio::sync::OwnedSemaphorePermit,
) {
    let (mut metered, fleet, others, _stale) = fleet_hold_with_a_refresh_window(None).await;
    super::run_loop::negotiate_graceful_restart(&mut metered.session, false);
    accept_enhanced_refresh(&mut metered.session);
    peer_sends(
        &mut metered.server,
        &mut metered.session,
        &refresh_pdu(Afi::Ipv4, RouteRefreshSubtype::BoRR),
    )
    .await;
    assert!(hold_expiry(&mut metered.session).await);
    assert!(
        metered
            .session
            .rib_backlog
            .iter()
            .any(|(update, _)| matches!(update, RibUpdate::BeginRouteRefresh { .. })),
        "the BoRR is held"
    );
    metered.session.elapse_refresh_windows_for_test();
    (metered, fleet, others)
}

/// A held `BoRR` replaces its family's window once admitted, so the old
/// window's deadline passing meanwhile queues no timeout behind it: the RIB
/// would end the new refresh on it. Past a fleet-only hold the next hold
/// expiry still admits the peer's KEEPALIVE.
/// Red proof: without the held-`BoRR` check the expiry queues a
/// `RouteRefreshTimeout` behind the `BoRR`.
#[tokio::test]
async fn held_borr_past_a_fleet_hold_is_not_timed_out_by_the_window_it_replaces() {
    let (mut metered, _fleet, _others) = Box::pin(fleet_hold_with_a_held_replacement_borr()).await;
    peer_sends(&mut metered.server, &mut metered.session, &keepalive_pdu()).await;
    assert!(hold_expiry(&mut metered.session).await);
    assert!(
        metered.session.read_buf.buf.is_empty(),
        "KEEPALIVE admitted"
    );
    assert_eq!(held_refresh_timeouts(&metered.session), 0);
    assert!(
        metered
            .session
            .refresh_accounting_has_window((Afi::Ipv4, Safi::Unicast))
    );
}

/// The same held `BoRR` when the peer closes: the closed drain queues no
/// timeout behind it either, and the close stays a TCP failure.
/// Red proof: a drain that times out every due window queues a
/// `RouteRefreshTimeout` behind the `BoRR`.
#[tokio::test]
async fn held_borr_is_not_timed_out_by_a_closed_drain() {
    let (mut metered, _fleet, _others) = Box::pin(fleet_hold_with_a_held_replacement_borr()).await;
    peer_closes(&mut metered.server, &mut metered.session).await;
    assert!(!hold_expiry(&mut metered.session).await);
    assert_eq!(held_refresh_timeouts(&metered.session), 0);
    assert_eq!(
        session_end(&metered.session, &mut metered.rib_rx),
        "PeerGracefulRestart"
    );
}

/// A closed drain of a session with no open refresh window and no
/// negotiated enhanced refresh pays neither the held-message walk nor the
/// backlog scan that precedes it: under RIB overload either would run
/// once per drained frame.
/// Red proof: without the early return each drained frame walks them.
#[tokio::test]
async fn a_closed_drain_without_a_refresh_window_does_not_walk_held_messages() {
    let Metered {
        mut session,
        rib_rx: _rib_rx,
        mut server,
        commands: _commands,
        ..
    } = metered_session().await;
    let fleet = rustbgpd_rib::ingest_budget::FleetIngest::with_rows(BLOCK);
    let _others = fleet.acquire(u32::try_from(BLOCK).unwrap()).await.unwrap();
    session.set_fleet_ingest(fleet);
    buffer_and_process(&mut session, &[burst_pdu(10)]).await;
    assert!(session.held_for_fleet_only());
    session.gate_hold_admissions = MAX_GATE_HOLD_ADMISSIONS;
    let frames = [keepalive_pdu(), keepalive_pdu(), keepalive_pdu()].concat();
    peer_sends(&mut server, &mut session, &frames).await;
    assert!(hold_expiry(&mut session).await, "the wait earns a deferral");
    peer_closes(&mut server, &mut session).await;
    let scans = &super::super::refresh_accounting::HELD_REFRESH_END_SCANS;
    scans.with(|scans| scans.set(0));
    assert!(!hold_expiry(&mut session).await);
    assert_eq!(
        scans.with(std::cell::Cell::get),
        0,
        "a session with no window and no negotiated enhanced refresh pays \
         neither walk nor backlog scan in its drain"
    );
}

/// A peer `EoRR` held for the RIB ends its window before a closed drain
/// counts the UPDATEs behind it: with the limit one above the swept count
/// they fit, and the close stays a TCP failure.
/// Red proof: ending only timed-out windows counts them against the stale
/// prefix and trips max-prefix.
#[tokio::test]
async fn a_closed_drain_counts_after_a_held_eorr_sweeps_its_window() {
    let limit = u32::try_from(BLOCK).unwrap() + 2;
    let (mut metered, _fleet, _others, _stale) =
        fleet_hold_with_a_refresh_window(Some(limit)).await;
    super::run_loop::negotiate_graceful_restart(&mut metered.session, false);
    accept_enhanced_refresh(&mut metered.session);
    let session = &mut metered.session;
    let eorr = refresh_pdu(Afi::Ipv4, RouteRefreshSubtype::EoRR);
    peer_sends(&mut metered.server, session, &eorr).await;
    assert!(hold_expiry(session).await);
    assert!(
        session
            .rib_backlog
            .iter()
            .any(|(update, _)| matches!(update, RibUpdate::EndRouteRefresh { .. })),
        "the EoRR is held"
    );
    assert!(
        session.refresh_accounting_has_window((Afi::Ipv4, Safi::Unicast)),
        "its sweep waits for the RIB"
    );
    // The next frames wait for the close instead of passing the hold.
    session.gate_hold_admissions = MAX_GATE_HOLD_ADMISSIONS;
    peer_sends(&mut metered.server, session, &block_pdu(30, 2, 24)).await;
    assert!(hold_expiry(session).await, "the wait earns a deferral");
    peer_closes(&mut metered.server, session).await;
    assert!(!hold_expiry(session).await);
    assert_eq!(max_prefix_trips(session), 0.0);
    assert_eq!(notifications_sent(session, "6"), 0.0);
    assert_eq!(
        session_end(session, &mut metered.rib_rx),
        "PeerGracefulRestart"
    );
}

/// A held `BoRR` holds back only its own family's timeout: with an IPv6
/// `BoRR` held, the due IPv4 window still queues its timeout.
/// Red proof: a family-blind held-`BoRR` check queues none.
#[tokio::test]
async fn a_held_borr_of_another_family_does_not_hold_back_a_due_timeout() {
    let (mut metered, _fleet, _others, _stale) = fleet_hold_with_a_refresh_window(None).await;
    super::run_loop::negotiate_graceful_restart(&mut metered.session, false);
    accept_enhanced_refresh(&mut metered.session);
    let session = &mut metered.session;
    let borr = refresh_pdu(Afi::Ipv6, RouteRefreshSubtype::BoRR);
    peer_sends(&mut metered.server, session, &borr).await;
    assert!(hold_expiry(session).await);
    assert!(
        session.rib_backlog.iter().any(|(update, _)| matches!(
            update,
            RibUpdate::BeginRouteRefresh { afi: Afi::Ipv6, .. }
        )),
        "the IPv6 BoRR is held"
    );
    session.elapse_refresh_windows_for_test();
    peer_sends(&mut metered.server, session, &keepalive_pdu()).await;
    assert!(hold_expiry(session).await);
    assert_eq!(held_refresh_timeouts(session), 1, "IPv4 still times out");
}

/// An UPDATE past a fleet-only hold must not be admitted while a same-family
/// `BoRR` is held for the RIB. The held `BoRR` has not opened its window
/// yet, so the UPDATE's identities would be counted into the OLD window's
/// stale-set bookkeeping and land in the RIB's `End-of-RIB` order behind
/// the `BoRR`'s snapshot — the snapshot then includes them, its local sweep
/// forgets them while the RIB keeps them, and max-prefix undercounts by
/// every affected identity (LAN-3880's undercount).
/// Red on main: the past-hold guard checks only timed-out windows, so the
/// UPDATE is admitted.
#[tokio::test]
async fn an_update_behind_a_held_borr_waits_instead_of_being_admitted() {
    let (mut metered, _fleet, others) = Box::pin(fleet_hold_with_a_held_replacement_borr()).await;
    let session = &mut metered.session;
    let known_before = session.known_prefix_count();
    assert!(
        session
            .rib_backlog
            .iter()
            .any(|(update, _)| matches!(update, RibUpdate::BeginRouteRefresh { .. })),
        "the BoRR is held"
    );
    peer_sends(&mut metered.server, session, &block_pdu(30, 2, 24)).await;
    assert!(hold_expiry(session).await, "a pending frame is not silence");
    assert_eq!(
        session.known_prefix_count(),
        known_before,
        "the UPDATE must stay unread while the BoRR is held: admitting it \
         lands its identities behind the BoRR's RIB snapshot and the local \
         sweep would forget what the RIB keeps"
    );
    assert!(
        !session.read_buf.buf.is_empty(),
        "the UPDATE is still in the read buffer"
    );

    // Follow the drain through: the fleet returns rows, the held burst and
    // the BoRR are admitted in RIB order — W2 opens with a snapshot taken
    // before the UPDATE's identities were known — and only then the
    // UPDATE is read and counted, so they are OUTSIDE W2's stale set.
    drop(others);
    let acquired = super::inbound::poll_fleet_acquire(&mut metered.session.fleet_acquire).await;
    metered.session.admit_fleet_head(acquired);
    metered.session.advance_rib_backlog(Err(())).await;
    assert_eq!(
        metered.session.known_prefix_count(),
        known_before + 2,
        "the UPDATE's two identities are counted after the BoRR opens W2"
    );

    // EoRR ends W2. Everything the peer did not re-announce inside W2 is
    // swept — the burst's identities, which its snapshot includes — but the
    // UPDATE's identities are outside W2's stale set (they were counted only
    // after W2 opened), so the sweep must keep exactly them.
    peer_sends(
        &mut metered.server,
        &mut metered.session,
        &refresh_pdu(Afi::Ipv4, RouteRefreshSubtype::EoRR),
    )
    .await;
    assert!(hold_expiry(&mut metered.session).await, "the EoRR is read");
    metered.session.advance_rib_backlog(Err(())).await;
    for index in 0..2 {
        let update_prefix = Prefix::V4(block_prefix(30, index, 24));
        assert!(
            metered
                .session
                .known_plain_prefixes
                .contains(&update_prefix),
            "EoRR2's sweep must not remove the UPDATE's identity {update_prefix:?}"
        );
    }
    assert_eq!(
        metered.session.known_prefix_count(),
        2,
        "only the UPDATE's identities survive W2's sweep"
    );
    assert_eq!(max_prefix_trips(&metered.session), 0.0);
}

/// The same invariant for a held `EoRR`: an UPDATE past a fleet-only hold
/// must wait while the sweep is queued, or it is counted against identities
/// the `EoRR` is about to sweep and can trip max-prefix that in stream
/// order would not trip (LAN-3880's false trip). With the limit one above
/// the swept count the UPDATE fits after the sweep; on main it is admitted
/// first and trips.
#[tokio::test]
async fn an_update_behind_a_held_eorr_waits_instead_of_counting_before_the_sweep() {
    let limit = u32::try_from(BLOCK).unwrap() + 2;
    let (mut metered, _fleet, others, stale) = fleet_hold_with_a_refresh_window(Some(limit)).await;
    super::run_loop::negotiate_graceful_restart(&mut metered.session, false);
    accept_enhanced_refresh(&mut metered.session);
    let session = &mut metered.session;
    let eorr = refresh_pdu(Afi::Ipv4, RouteRefreshSubtype::EoRR);
    peer_sends(&mut metered.server, session, &eorr).await;
    assert!(hold_expiry(session).await);
    assert!(
        session
            .rib_backlog
            .iter()
            .any(|(update, _)| matches!(update, RibUpdate::EndRouteRefresh { .. })),
        "the EoRR is held"
    );
    peer_sends(&mut metered.server, session, &block_pdu(30, 2, 24)).await;
    assert!(hold_expiry(session).await, "a pending frame is not silence");
    assert_eq!(
        session.known_prefix_count(),
        BLOCK + 1,
        "the UPDATE must stay unread while the EoRR sweep is held: admitting \
         it counts two identities against a count the sweep is about to lower, \
         tripping max-prefix that in stream order would not trip"
    );
    // Follow the drain through: the fleet returns rows, the held burst and
    // the EoRR are admitted in RIB order, the sweep removes the stale
    // identity from the local count, and only then the UPDATE is read and
    // counted — it fits at the limit, whereas counting it before the sweep
    // is the false trip.
    drop(others);
    let acquired = super::inbound::poll_fleet_acquire(&mut metered.session.fleet_acquire).await;
    metered.session.admit_fleet_head(acquired);
    metered.session.advance_rib_backlog(Err(())).await;
    assert!(
        !metered.session.known_plain_prefixes.contains(&stale),
        "the stale identity is swept"
    );
    assert_eq!(
        metered.session.known_prefix_count(),
        BLOCK + 2,
        "the UPDATE's two identities fit at the limit after the sweep"
    );
    assert_eq!(
        max_prefix_trips(&metered.session),
        0.0,
        "in stream order the UPDATE fits after the sweep"
    );
}
/// A closed drain must apply held refresh boundaries before counting a
/// drained UPDATE behind them (LAN-3888): the peer's stream is a `BoRR`, its
/// `EoRR` and a two-identity UPDATE behind a held burst, then the close. In
/// stream order the `BoRR` opens W2 (snapshotting the burst's identities),
/// the `EoRR` sweeps them, and the UPDATE counts 2 — far below the limit of
/// BLOCK + 1. On the parent the drain counts the UPDATE against the
/// unswept burst (BLOCK + 2 > BLOCK + 1): one trip, a Cease, and the
/// session ends as a max-prefix teardown. With GR negotiated the correct
/// end keeps the peer's routes retained: the close stays a TCP failure.
/// Red proof: the probe log in the ticket (trips 1, `PeerDown`).
#[tokio::test(start_paused = true)]
async fn a_drained_update_behind_held_refresh_boundaries_counts_after_them() {
    let limit = u32::try_from(BLOCK).unwrap() + 1;
    let Metered {
        mut session,
        mut rib_rx,
        mut server,
        commands: _commands,
        ..
    } = metered_session().await;
    session.config.max_prefixes = Some(limit);
    super::run_loop::negotiate_graceful_restart(&mut session, false);
    accept_enhanced_refresh(&mut session);

    // W1 opens with an empty stale set; the burst's identities are
    // announced after it, so W1's sweep removes nothing and the boundaries
    // reach the backlog only when the closed drain decodes them.
    session.begin_refresh_accounting(Afi::Ipv4, Safi::Unicast);
    fill_rib_channel(&session);
    buffer_and_process(&mut session, &[block_pdu(40, BLOCK, 24)]).await;
    assert_eq!(session.rib_backlog.len(), 1, "the burst is held");
    assert_eq!(session.known_prefix_count(), BLOCK);

    let frames = [
        refresh_pdu(Afi::Ipv4, RouteRefreshSubtype::BoRR),
        refresh_pdu(Afi::Ipv4, RouteRefreshSubtype::EoRR),
        block_pdu(50, 2, 24),
    ]
    .concat();
    peer_sends(&mut server, &mut session, &frames).await;
    server.shutdown().await.unwrap();

    let mut expiries = 0;
    while hold_expiry(&mut session).await {
        expiries += 1;
        assert!(expiries < 16, "the close ends the session");
    }

    // The count evidence is the trip itself: the update's identities are
    // counted at exactly 2 (the sweep removed the burst first), far below
    // the limit, where counting them against the unswept burst (BLOCK + 2
    // over BLOCK + 1) is the parent's latched shutdown.
    assert_eq!(
        max_prefix_trips(&session),
        0.0,
        "the drained UPDATE counts after the boundaries' stream order"
    );
    assert_eq!(notifications_sent(&session, "6"), 0.0, "no Cease");
    assert_eq!(
        session_end(&session, &mut rib_rx),
        "PeerGracefulRestart",
        "the close stays a TCP failure, retaining the peer's routes"
    );
    // The RIB still gets the whole peer stream in order: the burst, both
    // boundary markers, then the update's routes — the walk applied only
    // the local admission hooks early.
    let held: Vec<String> = session
        .rib_backlog
        .iter()
        .map(|(update, _)| match update {
            RibUpdate::BeginRouteRefresh { .. } => "begin".to_string(),
            RibUpdate::EndRouteRefresh { .. } => "end".to_string(),
            other => format!(
                "routes {}",
                burst_block(other).map_or(-1, |(block, _)| i32::from(block))
            ),
        })
        .collect();
    let position = |name: &str| held.iter().position(|entry| entry == name);
    let burst = position("routes 40").expect("the burst's message is held");
    let begin = position("begin").expect("the BoRR is held");
    let end = position("end").expect("the EoRR is held");
    let update = position("routes 50").expect("the update's message is held");
    assert!(
        burst < begin && begin < end && end < update,
        "the boundaries and the update reach the RIB in stream order: {held:?}"
    );
}

/// The second closed-drain case (LAN-3888): a `BoRR` held behind a fleet
/// hold is in the backlog before the drain walk first runs, and the `EoRR`
/// is decoded in the drain behind it. The walk applies the `BoRR`'s begin —
/// opening W2, whose snapshot includes the burst — and then the `EoRR`'s end
/// lands on W2, not on W1: on the parent the end clears W1's stale set (the
/// one stale identity), the burst stays counted, and the drained UPDATE
/// trips; in stream order W2's sweep removes the burst too and the UPDATE
/// counts at exactly 2.
#[tokio::test(start_paused = true)]
async fn a_closed_drain_end_applies_to_the_window_the_held_borr_opened() {
    let limit = u32::try_from(BLOCK).unwrap() + 1;
    let (mut metered, _fleet, _others, _stale) =
        fleet_hold_with_a_refresh_window(Some(limit)).await;
    let session = &mut metered.session;
    super::run_loop::negotiate_graceful_restart(session, false);
    accept_enhanced_refresh(session);

    // The BoRR is decoded one past the held burst and held behind it: its
    // begin is in the backlog before the drain walk first runs.
    peer_sends(
        &mut metered.server,
        session,
        &refresh_pdu(Afi::Ipv4, RouteRefreshSubtype::BoRR),
    )
    .await;
    assert!(hold_expiry(session).await);
    assert!(
        session
            .rib_backlog
            .iter()
            .any(|(update, _)| matches!(update, RibUpdate::BeginRouteRefresh { .. })),
        "the BoRR is held behind the burst"
    );

    // An exhausted admission budget parks the rest of the stream: the EoRR
    // and a two-identity UPDATE arrive with the close, so the drain decodes
    // both behind the walk.
    session.gate_hold_admissions = MAX_GATE_HOLD_ADMISSIONS;
    let frames = [
        refresh_pdu(Afi::Ipv4, RouteRefreshSubtype::EoRR),
        block_pdu(50, 2, 24),
    ]
    .concat();
    peer_sends(&mut metered.server, session, &frames).await;
    metered.server.shutdown().await.unwrap();

    let mut expiries = 0;
    while hold_expiry(session).await {
        expiries += 1;
        assert!(expiries < 16, "the close ends the session");
    }

    assert_eq!(
        max_prefix_trips(session),
        0.0,
        "the end must land on W2, the window the held BoRR opened"
    );
    assert_eq!(notifications_sent(session, "6"), 0.0, "no Cease");
    assert_eq!(
        session_end(session, &mut metered.rib_rx),
        "PeerGracefulRestart",
        "the close stays a TCP failure, retaining the peer's routes"
    );
}
