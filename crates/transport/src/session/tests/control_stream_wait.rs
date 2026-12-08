//! Controls from a shared-group follower waiting for a stream-window slot.
//!
//! A group's stream window is saturated by other live members, so this
//! follower has published chunks it cannot admit. One real actor run stages
//! `QueryState`, `SendRouteRefresh`, and `Stop` behind that closed window and
//! asserts each control's observable effect plus zero bulk UPDATEs on the
//! wire. There are no sleeps, no select-order dependence, and no permit
//! release: while the window is closed the command FIFO is the only ready
//! `select!` arm.
//!
//! The held permits stand in for the members that own the other slots.

use super::control_checkpoint::follower_update;
use super::*;
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Waker};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

/// Tests size the window at two slots, both held by other members. The
/// production bound chooses its own K.
const TEST_K: usize = 2;

type RunFuture<'a> = Pin<Box<dyn Future<Output = Result<(), crate::TransportError>> + 'a>>;

fn actor(member: &mut PeerSession) -> RunFuture<'_> {
    Box::pin(member.run())
}

fn poll(actor: &mut RunFuture<'_>) -> bool {
    let mut cx = Context::from_waker(Waker::noop());
    actor.as_mut().poll(&mut cx).is_pending()
}

struct WaitingFollower {
    member: PeerSession,
    commands: mpsc::Sender<PeerCommand>,
    frames: mpsc::Receiver<Bytes>,
    priority_frames: mpsc::UnboundedReceiver<Bytes>,
    /// Slots owned by the other live members of the group.
    held: Vec<OwnedSemaphorePermit>,
}

/// A follower with a published chunk, a ready writer, and a window fully held
/// by other members. The window is installed and the envelope admitted before
/// any poll, and the one-slot writer starts full so only the window can
/// explain the park; draining that dummy frame makes writer capacity unable to
/// explain it too.
async fn window_waiting_follower() -> WaitingFollower {
    let (mut member, commands, _rib_rx) = make_test_session_with_channels(65001, 65002, 64);
    let mut negotiated = negotiated_session(65002, false);
    negotiated.peer_route_refresh = true;
    install_test_negotiated_session(&mut member, negotiated);
    enter_test_fsm_established(&mut member);

    let window = Arc::new(Semaphore::new(TEST_K));
    let held: Vec<_> = (0..TEST_K)
        .map(|_| {
            Arc::clone(&window)
                .try_acquire_owned()
                .expect("the fixture owns a fresh window")
        })
        .collect();
    member.config.shared_stream_window = crate::SharedStreamWindow::for_test(window);

    let (bulk, mut frames) = mpsc::channel(1);
    bulk.try_send(Bytes::from_static(&[0]))
        .expect("the one-slot writer starts full");
    member.writer_bulk_tx = Some(bulk);
    let (priority, priority_frames) = mpsc::unbounded_channel();
    member.writer_priority_tx = Some(priority);
    member.writer_refresh_pending = Some(super::writer::RefreshPending::default());

    let announce: Vec<Route> = (0..=super::shared_group::PROGRESSIVE_SLICE_ROUTES)
        .map(|index| {
            let index = u32::try_from(index).unwrap();
            make_sourced_route(
                Ipv4Addr::new(10, 54, 0, 1),
                Ipv4Prefix::new(Ipv4Addr::from(0xCB00_B000 + index * 0x100), 24),
                64_602,
            )
        })
        .collect();
    let (typed, update, chunks) = follower_update(&member, &announce);
    assert!(
        chunks.len() >= 2,
        "the follower must have several chunks to stream"
    );
    typed.test_publish(chunks);
    typed.test_finish(super::shared_group::StreamTerminal::Complete);
    member.handle_outbound_route_update(update).await;
    assert!(
        member.pending_outbound.is_some(),
        "the follower owns the published stream"
    );
    frames
        .try_recv()
        .expect("drain the fixture's dummy so the writer is ready");
    WaitingFollower {
        member,
        commands,
        frames,
        priority_frames,
        held,
    }
}

/// One actor run behind the saturated window: the query replies, the refresh
/// is acknowledged with a real ROUTE-REFRESH frame on the priority wire, and
/// the close is accepted, all with zero bulk UPDATEs admitted. The close is
/// last, so `stop_requested` is checked after the actor future is dropped.
#[tokio::test]
async fn controls_precede_a_waiting_followers_first_update() {
    let WaitingFollower {
        mut member,
        commands,
        mut frames,
        mut priority_frames,
        held: _held,
    } = window_waiting_follower().await;
    assert!(
        member.pending_outbound.is_some(),
        "the follower owns an unsent stream"
    );
    {
        let mut actor = actor(&mut member);

        let (reply, mut state) = oneshot::channel();
        commands
            .try_send(PeerCommand::QueryState { reply })
            .expect("the command FIFO has room");
        assert!(poll(&mut actor), "the waiting actor keeps running");
        assert_eq!(
            state
                .try_recv()
                .expect("query answered while the window is closed")
                .fsm_state,
            SessionState::Established
        );

        let (reply, mut response) = oneshot::channel();
        commands
            .try_send(PeerCommand::SendRouteRefresh {
                afi: Afi::Ipv4,
                safi: Safi::Unicast,
                reply,
            })
            .expect("the command FIFO has room");
        assert!(poll(&mut actor), "the waiting actor keeps running");
        response
            .try_recv()
            .expect("refresh acknowledged while the window is closed")
            .expect("refresh accepted");
        let mut frame = priority_frames
            .try_recv()
            .expect("refresh reached the writer's priority channel");
        let Message::RouteRefresh(refresh) =
            rustbgpd_wire::decode_message(&mut frame, rustbgpd_wire::MAX_MESSAGE_LEN).unwrap()
        else {
            panic!("expected a ROUTE-REFRESH priority frame");
        };
        assert_eq!(refresh.subtype_raw, 0, "a plain ROUTE-REFRESH request");

        commands
            .try_send(PeerCommand::Stop { reason: None })
            .expect("the command FIFO has room");
        let _ = poll(&mut actor);
    }
    assert!(
        member.stop_requested,
        "the close was accepted while the window is closed"
    );
    assert!(
        frames.try_recv().is_err(),
        "no bulk UPDATE may be admitted before any control is served"
    );
}
