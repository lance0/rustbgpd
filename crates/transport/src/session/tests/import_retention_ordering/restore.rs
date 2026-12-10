//! A Restore on an Established session is itself the commit of the rollback:
//! it runs the restored chain from the request until the restoring refresh
//! proves the peer replayed under it. Rows the provisional chain accepted stay
//! in the RIB until then, so a drop in that gap must withhold the ordinary
//! GR/LLGR retention that would keep rows the restored chain denies.
//!
//! These drive local session/RIB state only: an in-process connection pair,
//! buffered fixture input, and the session's own retention cell. The
//! regression asserts the RIB outcome, not the claim.

use super::basic_refresh::assert_drop;
use super::*;

/// An Established session that holds one fixture row accepted under a
/// provisional chain, with the restored (pre-provisional) chain denying it.
async fn provisional_row_session(rib: &mut GatedRib) -> (PeerSession, TcpStream) {
    let (mut session, _commands, peer) = established(rib, 1).await;
    negotiate_import_refresh(&mut session);
    // The chain before the forward change denies the fixture row. Install it
    // directly: a setup chain is not an operator change and owes no replay of
    // its own.
    session.install_import_policy(Some(deny_chain()));
    install_change(&mut session, Some(accept_chain())).await;
    receive(&mut session, first());
    session.process_read_buffer().await;
    rib.release().await;
    assert_eq!(
        rib.loc_rib_count().await,
        1,
        "the row is accepted under the provisional chain"
    );
    (session, peer)
}

/// The regression: restore, then drop before the restoring refresh has
/// replayed the row. The restored chain denies it, so the drop must withdraw
/// it rather than keep it under ordinary Graceful Restart.
///
/// Red on the parent at the RIB outcome: the restore dropped the provisional
/// roster and left no committed obligation, so the drop retained the row as
/// selected and stale.
#[tokio::test(start_paused = true)]
async fn a_restore_before_the_replay_withdraws_rows_the_restored_chain_denies() {
    let mut rib = GatedRib::spawn();
    let (mut session, _peer) = provisional_row_session(&mut rib).await;

    restore_policy(&mut session, Some(deny_chain())).await;

    assert_drop(session, &mut rib, false).await;
}

/// The restoring refresh is the same basic-refresh obligation a committed
/// change owes: a drop inside the five-minute window still withdraws, a
/// silent family keeps its debt past the window, and an UPDATE inside the
/// window lets the debt clear at the window's end.
/// The receipt is stamped as the writer would at the request's write
/// completion; no frame leaves the session.
#[tokio::test(start_paused = true)]
async fn a_restore_reuses_the_basic_refresh_bound() {
    let past_window = rustbgpd_rib::ERR_REFRESH_TIMEOUT + Duration::from_secs(60);
    for (activity, waited, retains) in [
        (true, Duration::from_secs(60), false),
        (false, past_window, false),
        (true, past_window, true),
    ] {
        let mut rib = GatedRib::spawn();
        let (mut session, _peer) = provisional_row_session(&mut rib).await;
        restore_policy(&mut session, Some(deny_chain())).await;

        let receipt = session
            .gr_retained_connection
            .basic_refresh_receipt(Afi::Ipv4, Safi::Unicast)
            .expect("restored chain must yield a basic refresh receipt");
        receipt.stamp_for_test();
        if activity {
            session
                .gr_retained_connection
                .observe_basic_update(|afi, _| afi == Afi::Ipv4);
        }

        tokio::time::advance(waited).await;
        let may_retain =
            session
                .gr_retained_connection
                .finish_connection(Some(retained()), "test", |_, _| true);
        assert_eq!(
            may_retain, retains,
            "retention after a restore (activity={activity}, waited={waited:?})"
        );
    }
}

/// A restore with no Established connection has nothing to replay: it must
/// not arm a live obligation that a later drop would read.
#[tokio::test]
async fn a_restore_without_an_established_session_owes_no_replay() {
    let (mut session, _commands, _rib) = make_test_session_with_channels(65001, 65002, 8);
    assert_ne!(session.fsm.state(), SessionState::Established);

    restore_policy(&mut session, Some(deny_chain())).await;

    assert!(
        session
            .gr_retained_connection
            .import_refresh_owed()
            .is_none(),
        "no Established connection can owe a replay"
    );
    assert!(
        !session.gr_retained_connection.import_retention_claim(),
        "an idle restore arms no retention"
    );
}

/// Finding 3 (drop before rollback): a provisional permissive chain accepts a
/// row, then the session disconnects into Graceful Restart before rollback
/// restores the denying chain while down. The down-state restore must purge
/// that retention instead of clearing the bound claim and leaving the row
/// accepted under the provisional chain retained.
#[tokio::test(start_paused = true)]
async fn a_drop_before_restore_withdraws_rows_accepted_under_the_provisional_chain() {
    let mut rib = GatedRib::spawn();
    let (mut session, _peer) = provisional_row_session(&mut rib).await;
    let peer = session.rib_peer();

    tcp_fails(&mut session).await;
    rib.release().await;
    assert_eq!(rib.ends, vec![("PeerGracefulRestart", 1)]);
    assert_eq!(rib.retained_stale(peer).await, 1);

    restore_policy(&mut session, Some(deny_chain())).await;
    rib.release().await;

    assert_eq!(
        rib.ends,
        vec![("PeerGracefulRestart", 1), ("PeerDown", 1)],
        "down-state restore must purge retention created under the provisional chain"
    );
    assert_eq!(rib.retained_stale(peer).await, 0);
    assert_eq!(rib.loc_rib_count().await, 0);
}

/// Even if an Enhanced Route Refresh completed under the provisional chain
/// before the peer disconnected, rolling back to the prior chain while down
/// must still purge the retention created under that provisional chain.
#[tokio::test(start_paused = true)]
async fn a_drop_after_provisional_replay_before_restore_still_withdraws_on_restore() {
    let mut rib = GatedRib::spawn();
    let (mut session, _peer) = provisional_row_session(&mut rib).await;
    let peer = session.rib_peer();

    session
        .gr_retained_connection
        .begin_import_replay_window(Afi::Ipv4, Safi::Unicast);
    session
        .gr_retained_connection
        .end_import_replay_window(Afi::Ipv4, Safi::Unicast);
    assert!(!session.gr_retained_connection.import_retention_claim());

    tcp_fails(&mut session).await;
    rib.release().await;
    assert_eq!(rib.ends, vec![("PeerGracefulRestart", 1)]);
    assert_eq!(rib.retained_stale(peer).await, 1);

    restore_policy(&mut session, Some(deny_chain())).await;
    rib.release().await;

    assert_eq!(
        rib.ends,
        vec![("PeerGracefulRestart", 1), ("PeerDown", 1)],
        "down-state restore must purge retention replayed under the provisional chain"
    );
    assert_eq!(rib.retained_stale(peer).await, 0);
    assert_eq!(rib.loc_rib_count().await, 0);
}

/// Control: when the session was already disconnected before a forward change
/// arrived, its retained rows were accepted under the restored chain, so a
/// down-state restore disarms the bound claim without purging them.
#[tokio::test(start_paused = true)]
async fn a_down_change_rolled_back_still_preserves_prior_retention() {
    let mut rib = GatedRib::spawn();
    let (mut session, _peer) = session_with_one_retained_route(&mut rib).await;
    let peer = session.rib_peer();

    tcp_fails(&mut session).await;
    rib.release().await;
    assert_eq!(rib.ends, vec![("PeerGracefulRestart", 1)]);
    assert_eq!(rib.retained_stale(peer).await, 1);

    install_change(&mut session, Some(deny_chain())).await;
    assert!(session.gr_retained_connection.import_purge());

    restore_policy(&mut session, None).await;
    rib.release().await;

    assert_eq!(
        rib.ends,
        vec![("PeerGracefulRestart", 1)],
        "rolling back a down-state change must preserve rows accepted under the prior chain"
    );
    assert!(!session.gr_retained_connection.import_retention_claim());
    assert_eq!(rib.retained_stale(peer).await, 1);
    assert_eq!(rib.loc_rib_count().await, 1);
}

/// If Enhanced Route Refresh completes before the manager captures the peer's
/// claim, `needs_import_claim_settlement` (read via
/// `PeerHandle::capture_import_retention_claim`) must still report the pending
/// provisional claim so commit clears it; otherwise a later disconnect leaves
/// `Bound { on_commit: false, on_restore: true }` and an unrelated down-state
/// edit + rollback purges valid retained rows.
#[tokio::test(start_paused = true)]
async fn err_completion_before_capture_settles_at_commit_and_survives_later_down_rollback() {
    let mut rib = GatedRib::spawn();
    let (mut session, _peer) = provisional_row_session(&mut rib).await;
    let peer = session.rib_peer();

    // Enhanced Route Refresh finishes before the manager captures the claim.
    session
        .gr_retained_connection
        .begin_import_replay_window(Afi::Ipv4, Safi::Unicast);
    session
        .gr_retained_connection
        .end_import_replay_window(Afi::Ipv4, Safi::Unicast);

    // Simulate `record_import_retention` -> `commit_import_claim`: the
    // capture predicate (`needs_import_claim_settlement`) must include a
    // completed provisional roster so commit clears it before the next drop.
    if session
        .gr_retained_connection
        .needs_import_claim_settlement()
    {
        let _ = session.gr_retained_connection.commit_import_claim();
    }

    // Later disconnect into ordinary GR retention, followed by an unrelated
    // edit and rollback entirely while disconnected.
    tcp_fails(&mut session).await;
    rib.release().await;
    assert_eq!(rib.retained_stale(peer).await, 1);

    install_change(&mut session, Some(deny_chain())).await;
    restore_policy(&mut session, Some(accept_chain())).await;
    rib.release().await;

    assert_eq!(
        rib.ends,
        vec![("PeerGracefulRestart", 1)],
        "an unrelated down-state rollback after a committed ERR must preserve valid retention"
    );
    assert_eq!(rib.retained_stale(peer).await, 1);
    assert_eq!(rib.loc_rib_count().await, 1);
}

/// An equal Restore on an Established session drops any provisional roster
/// while preserving an already-committed obligation.
#[tokio::test]
async fn an_equal_restore_while_established_drops_provisional_and_keeps_committed() {
    let (mut session, _server) = established_with_refresh().await;
    install_change(&mut session, Some(deny_chain())).await;
    assert!(owed_unicast(
        session.gr_retained_connection.import_refresh_owed()
    ));

    // Equal Restore over a provisional roster drops it, matching parent behavior.
    restore_policy(&mut session, Some(deny_chain())).await;
    assert!(
        !session.gr_retained_connection.import_retention_claim(),
        "an equal Restore on an Established session drops its provisional roster"
    );

    // Equal Restore over a committed obligation (no provisional roster) leaves it intact.
    install_change(&mut session, Some(accept_chain())).await;
    let _ = session.gr_retained_connection.commit_import_claim();
    assert!(owed_unicast(
        session.gr_retained_connection.import_refresh_owed()
    ));
    restore_policy(&mut session, Some(accept_chain())).await;
    assert!(
        owed_unicast(session.gr_retained_connection.import_refresh_owed()),
        "an equal Restore never discards an already-committed replay obligation"
    );
}
