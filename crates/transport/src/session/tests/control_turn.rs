//! Candidate-only proof for the extracted ordinary command-turn operation.

use super::control_checkpoint::{blocked_follower_member, queued_announcement};
use super::*;
use std::task::{Context, Waker};

/// One poll of the command turn has to answer the query and admit a real
/// follower chunk before returning to the outer select. Deleting the single
/// `advance_ready_pending_outbound` call site leaves both the yield and the chunk
/// missing.
#[tokio::test]
async fn ordinary_command_turn_admits_a_follower_chunk_before_returning() {
    let (mut member, _commands, mut frames) = blocked_follower_member().await;
    assert!(
        frames.try_recv().is_ok(),
        "drain the dummy so the writer is ready"
    );
    let (reply, mut state) = oneshot::channel();
    let mut turn = std::pin::pin!(member.handle_ready_command(PeerCommand::QueryState { reply }));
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
async fn command_turn_leaves_a_fresh_envelope_for_the_select() {
    let (mut member, _commands, mut frames) = queued_announcement();
    let (reply, mut state) = oneshot::channel();
    assert_eq!(
        member
            .handle_ready_command(PeerCommand::QueryState { reply })
            .await,
        ControlFlow::Continue(())
    );
    assert_eq!(
        state.try_recv().unwrap().fsm_state,
        SessionState::Established
    );
    assert!(
        frames.try_recv().is_err(),
        "the read must not start delivery"
    );
    assert!(
        member.outbound_rx.try_recv().is_ok(),
        "the next select still owns the envelope"
    );
}
