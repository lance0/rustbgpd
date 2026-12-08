//! Candidate-only proof for the extracted ordinary command-turn operation.

use super::control_checkpoint::{blocked_follower_member, queued_announcement};
use super::*;
use std::task::{Context, Waker};

/// One poll of the command turn has to answer the query and admit a real
/// follower chunk before returning to the outer select. Deleting the single
/// `advance_ready_outbound_now` call site leaves both the yield and the chunk
/// missing.
#[tokio::test]
async fn ordinary_command_turn_admits_a_follower_chunk_before_returning() {
    let (mut member, _commands, mut frames) = blocked_follower_member().await;
    assert!(
        frames.try_recv().is_ok(),
        "drain the dummy so the writer is ready"
    );
    let (reply, mut state) = oneshot::channel();
    let mut turn = Box::pin(member.handle_ready_command(PeerCommand::QueryState { reply }, false));
    let mut cx = Context::from_waker(Waker::noop());
    assert!(
        turn.as_mut().poll(&mut cx).is_pending(),
        "the command turn yields inside the admitted step"
    );
    assert_eq!(
        state.try_recv().expect("the query replied").fsm_state,
        SessionState::Established
    );
    assert!(
        frames.try_recv().is_ok(),
        "a real follower chunk was admitted in the same turn"
    );
}

#[tokio::test]
async fn command_turn_receives_a_new_envelope_only_when_admitted() {
    for receive_outbound in [false, true] {
        let (mut member, _commands, mut frames) = queued_announcement();
        assert!(member.pending_outbound.is_none());
        let (reply, mut state) = oneshot::channel();
        let mut turn = Box::pin(
            member.handle_ready_command(PeerCommand::QueryState { reply }, receive_outbound),
        );
        let mut cx = Context::from_waker(Waker::noop());
        assert_eq!(turn.as_mut().poll(&mut cx).is_pending(), receive_outbound);
        assert_eq!(
            state.try_recv().unwrap().fsm_state,
            SessionState::Established
        );
        drop(turn);
        if receive_outbound {
            let mut frame = frames
                .try_recv()
                .expect("admitted envelope reached the writer");
            assert!(matches!(
                rustbgpd_wire::decode_message(&mut frame, rustbgpd_wire::MAX_MESSAGE_LEN).unwrap(),
                Message::Update(_)
            ));
        } else {
            assert!(frames.try_recv().is_err());
            assert!(
                member.outbound_rx.try_recv().is_ok(),
                "the replay barrier retained the envelope"
            );
        }
    }
}
