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

        if let Some(receipt) = session
            .gr_retained_connection
            .basic_refresh_receipt(Afi::Ipv4, Safi::Unicast)
        {
            receipt.stamp_for_test();
        }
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
