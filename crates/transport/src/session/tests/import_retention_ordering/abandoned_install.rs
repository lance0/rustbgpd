//! A changed install the session applies after its requester stopped waiting
//! is never committed and never restored for that reason: the manager records
//! the outcome as unknown and leaves the peer out of its commit. The session
//! runs the chain regardless, so it owns the replay the chain owes, and a
//! drop before that replay must not keep the peer's rows under ordinary
//! GR/LLGR retention.
//!
//! The requester's side is a reply channel whose receiver is already gone,
//! which is exactly what the session finds when it reaches a queued install
//! after the manager's deadline. The regression asserts the RIB outcome.

use super::basic_refresh::assert_drop;
use super::*;

/// Deliver a changed install whose requester has already stopped waiting.
async fn install_abandoned(session: &mut PeerSession, policy: Option<PolicyChain>) {
    let (reply, requester) = oneshot::channel();
    drop(requester);
    let flow = session
        .handle_command(PeerCommand::UpdateImportPolicy {
            policy: policy.map(Box::new),
            install: crate::ImportPolicyInstall::Change,
            reply,
        })
        .await;
    assert!(flow.is_continue());
}

/// The session's recorded chain denies the fixture row. It applies an
/// unacknowledged change to an accepting chain, accepts the row under it, and
/// drops. The requester still records the denying chain, so the row must be
/// withdrawn, not retained.
#[tokio::test(start_paused = true)]
async fn a_row_accepted_under_an_unacknowledged_install_is_withdrawn_on_a_drop() {
    let mut rib = GatedRib::spawn();
    let (mut session, _commands, _peer) = established(&rib, 1).await;
    negotiate_import_refresh(&mut session);
    // A setup chain is not an operator change and owes no replay of its own.
    session.install_import_policy(Some(deny_chain()));

    install_abandoned(&mut session, Some(accept_chain())).await;
    assert_eq!(
        session.import_policy,
        Some(accept_chain()),
        "the session runs the chain whose acknowledgement was lost"
    );
    receive(&mut session, first());
    session.process_read_buffer().await;
    rib.release().await;
    assert_eq!(
        rib.loc_rib_count().await,
        1,
        "the row is accepted under the unacknowledged chain"
    );

    assert_drop(session, &mut rib, false).await;
}

/// The same loss for a row the session already held: it has not been
/// replayed under the chain the session now runs, so the drop keeps nothing.
#[tokio::test(start_paused = true)]
async fn an_unacknowledged_install_owes_its_replay_without_a_commit() {
    let mut rib = GatedRib::spawn();
    let (mut session, _peer) = session_with_one_retained_route(&mut rib).await;

    install_abandoned(&mut session, Some(deny_chain())).await;

    assert_drop(session, &mut rib, false).await;
}

/// Control: an equal install changes nothing the session runs, so a lost
/// acknowledgement leaves nothing owed and the drop retains as usual.
#[tokio::test(start_paused = true)]
async fn an_unacknowledged_equal_install_still_retains() {
    let mut rib = GatedRib::spawn();
    let (mut session, _peer) = session_with_one_retained_route(&mut rib).await;
    let running = session.import_policy.clone();

    install_abandoned(&mut session, running).await;
    assert!(!session.gr_retained_connection.import_retention_claim());

    assert_drop(session, &mut rib, true).await;
}

/// Control: an acknowledged install stays provisional. Its drop keeps the
/// retention and binds it for the requester's commit or restore.
#[tokio::test(start_paused = true)]
async fn an_acknowledged_install_still_waits_for_its_commit() {
    let mut rib = GatedRib::spawn();
    let (mut session, _peer) = session_with_one_retained_route(&mut rib).await;

    install_change(&mut session, Some(deny_chain())).await;
    tcp_fails(&mut session).await;
    rib.release().await;

    assert!(session.gr_retained_connection.import_purge());
    assert_eq!(rib.loc_rib_count().await, 1);
    assert_eq!(rib.retained_stale(session.rib_peer()).await, 1);
}

/// Control: with the connection already down, an unacknowledged install
/// binds the existing retention exactly as an acknowledged one does. The
/// rows were accepted under the chain the requester still records, so they
/// stay until its retry commits or its restore disarms the claim.
#[tokio::test(start_paused = true)]
async fn an_unacknowledged_install_while_down_keeps_the_bound_retention() {
    let mut rib = GatedRib::spawn();
    let (mut session, _peer) = session_with_one_retained_route(&mut rib).await;
    tcp_fails(&mut session).await;
    rib.release().await;

    install_abandoned(&mut session, Some(deny_chain())).await;

    assert!(session.gr_retained_connection.import_purge());
    assert_eq!(rib.loc_rib_count().await, 1);
    assert_eq!(rib.retained_stale(session.rib_peer()).await, 1);
}

/// Finding 2: a timed-out import install applied while the session is down
/// must not leak across reconnect. Re-establishing clears connection-local
/// claims; if the session kept the unacknowledged permissive chain installed,
/// the new connection would accept a row the manager's recorded chain denies
/// and retain it on the next drop.
#[tokio::test(start_paused = true)]
async fn an_unacknowledged_install_while_down_does_not_leak_across_reconnect() {
    let mut rib = GatedRib::spawn();
    let (mut session, _commands, _peer1) = established(&rib, 1).await;
    negotiate_retention(&mut session);
    session.install_import_policy(Some(deny_chain()));

    tcp_fails(&mut session).await;
    rib.release().await;
    assert_ne!(session.fsm.state(), SessionState::Established);

    install_abandoned(&mut session, Some(accept_chain())).await;

    // Reconnect through the real FSM Established transition (`fsm.rs:1269`),
    // accept/evaluate a route from the peer, and disconnect into GR.
    let (client, _peer2) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    negotiate_retention(&mut session);
    rib.release().await;

    receive(&mut session, first());
    session.process_read_buffer().await;
    rib.release().await;

    let peer = session.rib_peer();
    tcp_fails(&mut session).await;
    rib.release().await;

    assert_eq!(
        rib.loc_rib_count().await,
        0,
        "a row accepted only under an unacknowledged down-state install must not survive reconnect and drop"
    );
    assert_eq!(rib.retained_stale(peer).await, 0);
}

async fn reconnect_with_retention(session: &mut PeerSession) -> tokio::net::TcpStream {
    let (client, peer) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(session, 65002).await;
    negotiate_retention(session);
    peer
}

async fn restore_policy(session: &mut PeerSession, policy: Option<PolicyChain>) {
    let (reply, reply_rx) = oneshot::channel();
    let flow = session
        .handle_command(PeerCommand::UpdateImportPolicy {
            policy: policy.map(Box::new),
            install: crate::ImportPolicyInstall::Restore,
            reply,
        })
        .await;
    assert!(flow.is_continue());
    assert!(matches!(reply_rx.await, Ok(Ok(()))));
}

/// A retention-only purge while down (such as link-down failover or idle admin
/// reset calling `gr_retained_connection.set(None)`) clears the obsolete bound
/// retention without restoring the installed policy, so it must preserve
/// unresolved lost-acknowledgement ownership across the next reconnect.
#[tokio::test(start_paused = true)]
async fn retention_only_purge_preserves_unacked_down_across_reconnect() {
    let mut rib = GatedRib::spawn();
    let (mut session, _commands, _peer1) = established(&rib, 1).await;
    negotiate_retention(&mut session);
    session.install_import_policy(Some(deny_chain()));
    tcp_fails(&mut session).await;
    rib.release().await;
    assert!(session.gr_retained_connection.get().is_some());

    // Down-state unacknowledged forward install binds existing retention.
    install_abandoned(&mut session, Some(accept_chain())).await;
    assert!(session.gr_retained_connection.import_purge());

    // Retention-only purge while down (same call as fsm.rs:562 / commands.rs:215)
    // clears the obsolete bound retention while preserving lost-ack ownership.
    session.gr_retained_connection.set(None);
    assert!(!session.gr_retained_connection.import_purge());

    let _peer2 = reconnect_with_retention(&mut session).await;
    rib.release().await;
    receive(&mut session, first());
    session.process_read_buffer().await;
    rib.release().await;
    assert_eq!(rib.loc_rib_count().await, 1);

    let peer = session.rib_peer();
    tcp_fails(&mut session).await;
    rib.release().await;
    assert_eq!(
        rib.loc_rib_count().await,
        0,
        "retention-only purge must not erase unacked down-state ownership before reconnect"
    );
    assert_eq!(rib.retained_stale(peer).await, 0);
}

/// Self-settling a lost acknowledgement must preserve an older committed
/// replay obligation and the provisional marker that `restore_import_replay_debt`
/// uses to reset replay progress: a `BoRR` opened under an unacknowledged
/// permissive chain cannot close and clear the restored restrictive chain's debt.
#[tokio::test(start_paused = true)]
async fn unacked_install_preserves_prior_committed_debt_and_invalidates_its_window_on_restore() {
    let mut rib = GatedRib::spawn();
    let (mut session, _peer) = session_with_one_retained_route(&mut rib).await;

    // 1. Committed restrictive chain still owes its replay.
    install_change(&mut session, Some(deny_chain())).await;
    assert!(!session.gr_retained_connection.commit_import_claim());

    // 2. Unacknowledged permissive chain installed on top.
    install_abandoned(&mut session, Some(accept_chain())).await;

    // 3. Peer opens an Enhanced Route Refresh window under the permissive chain.
    session
        .gr_retained_connection
        .begin_import_replay_window(Afi::Ipv4, Safi::Unicast);

    // 4. Manager restores the prior restrictive chain.
    restore_policy(&mut session, Some(deny_chain())).await;

    // 5. The EoRR from the window opened under the permissive chain arrives
    //    and must NOT clear the restored restrictive chain's committed debt.
    session
        .gr_retained_connection
        .end_import_replay_window(Afi::Ipv4, Safi::Unicast);

    // 6. Disconnecting must withdraw, not retain under GR.
    assert_drop(session, &mut rib, false).await;
}

/// An acknowledged retry of the same chain (which installs no new provisional
/// roster) followed by the manager's commit must clear `unacked` while keeping
/// the current connection's replay debt, so a subsequent connection retains
/// normally under GR instead of withdrawing forever.
#[tokio::test(start_paused = true)]
async fn acknowledged_retry_commit_clears_unacked_so_next_connection_retains() {
    let mut rib = GatedRib::spawn();
    let (mut session, _commands, _peer1) = established(&rib, 1).await;
    negotiate_retention(&mut session);
    session.install_import_policy(Some(deny_chain()));

    // Down-state unacknowledged install of accept_chain(), then reconnect.
    tcp_fails(&mut session).await;
    rib.release().await;
    install_abandoned(&mut session, Some(accept_chain())).await;

    let _peer2 = reconnect_with_retention(&mut session).await;
    rib.release().await;
    receive(&mut session, first());
    session.process_read_buffer().await;
    rib.release().await;
    assert_eq!(rib.loc_rib_count().await, 1);

    // Manager retries the same chain (equal chain, acknowledged) and commits.
    install_change(&mut session, Some(accept_chain())).await;
    assert!(
        session.gr_retained_connection.import_retention_claim(),
        "retry before commit still exposes the pending claim for capture"
    );
    assert!(!session.gr_retained_connection.commit_import_claim());

    // Current connection drops before replay completes: withdraws.
    let peer = session.rib_peer();
    tcp_fails(&mut session).await;
    rib.release().await;
    assert_eq!(rib.loc_rib_count().await, 0);
    assert_eq!(rib.retained_stale(peer).await, 0);

    // Next connection runs under the now-committed chain and must retain on GR drop.
    let _peer3 = reconnect_with_retention(&mut session).await;
    rib.release().await;
    receive(&mut session, first());
    session.process_read_buffer().await;
    rib.release().await;
    assert_eq!(rib.loc_rib_count().await, 1);

    tcp_fails(&mut session).await;
    rib.release().await;
    assert_eq!(
        rib.loc_rib_count().await,
        1,
        "after an acknowledged retry commits, a later connection must retain normally under GR"
    );
    assert_eq!(rib.retained_stale(peer).await, 1);
}
