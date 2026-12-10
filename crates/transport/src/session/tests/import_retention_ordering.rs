//! A committed import change ends the GR/LLGR retention its session
//! predated through that session's own ordered RIB queue, never out of band.
//! The session here already holds its own `PeerGracefulRestart` for the RIB
//! when the purge arrives; the end must join that queue behind it, because a
//! late end that overtakes its own retention is discarded as stale and the
//! rows linger.

use super::abort_handoff::{
    BURST, FLEET_ROWS, GatedRib, established, first, receive, receive_burst, tcp_fails,
};
use super::run_loop::negotiate_graceful_restart;
use super::*;

use rustbgpd_policy::{Policy, PolicyAction, PolicyChain};
use rustbgpd_rib::ingest_budget::FleetIngest;

fn deny_chain() -> PolicyChain {
    PolicyChain::new(vec![Policy {
        entries: Vec::new(),
        default_action: PolicyAction::Deny,
    }])
}

/// Give the Established session a GR capability whose restart time the
/// paused clock never reaches, so its close retains the row.
fn negotiate_retention(session: &mut PeerSession) {
    negotiate_graceful_restart(session, false);
    let mut negotiated = (*session.negotiated.clone().unwrap()).clone();
    negotiated.peer_restart_time = 120;
    session.negotiated = Some(Arc::new(negotiated));
}

#[tokio::test(start_paused = true)]
async fn an_import_purge_joins_the_sessions_rib_queue_behind_its_graceful_restart() {
    let mut rib = GatedRib::spawn();
    let (mut session, _commands, _peer) = established(&rib, 1).await;
    negotiate_retention(&mut session);
    let fleet = FleetIngest::with_rows(FLEET_ROWS);
    session.ingest_budget = Some(rustbgpd_rib::ingest_budget::IngestBudget::new());
    session.set_fleet_ingest(fleet.clone());
    receive(&mut session, first());
    session.process_read_buffer().await;
    rib.release().await;
    assert_eq!(rib.loc_rib_count().await, 1, "the route is installed");

    // A real metered envelope parks; connection loss queues its GR end behind it.
    let others = fleet
        .acquire(u32::try_from(FLEET_ROWS).unwrap())
        .await
        .unwrap();
    receive_burst(&mut session, BURST);
    session.process_read_buffer().await;
    assert!(session.held_for_fleet_only());
    tcp_fails(&mut session).await;
    assert_eq!(session.fsm.state(), SessionState::Idle);
    assert!(
        matches!(
            session.rib_backlog.back().map(|(update, _)| update),
            Some(RibUpdate::PeerGracefulRestart { .. })
        ),
        "the session's own GR end is held for the RIB"
    );

    assert!(session.held_for_fleet_only());

    let (reply, reply_rx) = oneshot::channel();
    let flow = session
        .handle_command(PeerCommand::UpdateImportPolicy {
            policy: Some(Box::new(deny_chain())),
            install: crate::ImportPolicyInstall::Change,
            reply,
        })
        .await;
    assert!(flow.is_continue());
    assert!(matches!(reply_rx.await, Ok(Ok(()))));
    assert!(
        session.gr_retained_connection.import_purge(),
        "the changed install binds the purge claim"
    );

    rib.hold_full();
    let (reply, reply_rx) = oneshot::channel();
    let flow = session
        .handle_command(PeerCommand::PurgeImportRetention { reply })
        .await;
    assert!(flow.is_continue());
    assert!(matches!(reply_rx.await, Ok(Ok(()))));
    assert!(
        matches!(
            session.rib_backlog.back().map(|(update, _)| update),
            Some(RibUpdate::LateSessionEnd(end))
                if matches!(end.as_ref(), RibUpdate::PeerDown { .. })
        ),
        "the purge joins the queue behind the GR end"
    );
    assert!(session.gr_retained_connection.get().is_none());

    drop(others);
    tokio::join!(session.flush_rib_backlog(), rib.release());
    assert!(session.rib_backlog.is_empty(), "the session queue drained");

    assert_eq!(
        rib.ends,
        vec![("PeerGracefulRestart", 1), ("PeerDown", 1)],
        "the end reaches the RIB after the retention it names"
    );
    let peer = session.rib_peer();
    assert_eq!(
        rib.retained_stale(peer).await,
        0,
        "the committed change ends the retention"
    );
    assert_eq!(rib.loc_rib_count().await, 0);
}

#[tokio::test(start_paused = true)]
async fn a_newer_retention_supersedes_an_earlier_import_purge_claim() {
    let mut rib = GatedRib::spawn();
    let (mut session, _commands, _peer) = established(&rib, 1).await;
    negotiate_retention(&mut session);
    receive(&mut session, first());
    session.process_read_buffer().await;
    rib.release().await;

    // The close retains the row, then a forward import change binds its end
    // to exactly that retention.
    tcp_fails(&mut session).await;
    rib.release().await;
    let (reply, reply_rx) = oneshot::channel();
    let _ = session
        .handle_command(PeerCommand::UpdateImportPolicy {
            policy: Some(Box::new(deny_chain())),
            install: crate::ImportPolicyInstall::Change,
            reply,
        })
        .await;
    assert!(matches!(reply_rx.await, Ok(Ok(()))));
    assert!(session.gr_retained_connection.import_purge());

    // The session reaches Established again, which always clears the cell,
    // then the next close retains a new connection's routes. The old claim
    // cannot survive that Established transition.
    session.gr_retained_connection.set(None);
    let session_id = session.session_identity.id;
    session
        .gr_retained_connection
        .set(Some(crate::session::RetainedConnection {
            connection: Some(crate::session::ConnectionStamp {
                local: std::net::SocketAddr::from((Ipv4Addr::LOCALHOST, 41_000)),
                remote: std::net::SocketAddr::from((Ipv4Addr::LOCALHOST, 179)),
                carrier: None,
            }),
            ebgp: true,
            session_id,
        }));
    assert!(
        !session.gr_retained_connection.import_purge(),
        "an Established transition and a newer retention clear the claim"
    );

    let (reply, reply_rx) = oneshot::channel();
    let _ = session
        .handle_command(PeerCommand::PurgeImportRetention { reply })
        .await;
    assert!(matches!(reply_rx.await, Ok(Ok(()))));
    assert!(
        session.gr_retained_connection.get().is_some(),
        "the stale claim never ends the newer retention"
    );
}

#[tokio::test(start_paused = true)]
async fn an_equal_import_install_binds_no_purge_claim() {
    let mut rib = GatedRib::spawn();
    let (mut session, _commands, _peer) = established(&rib, 1).await;
    negotiate_retention(&mut session);
    receive(&mut session, first());
    session.process_read_buffer().await;
    rib.release().await;
    tcp_fails(&mut session).await;
    rib.release().await;

    // Reinstall exactly the chain the session runs: the install changes
    // nothing, so it must claim nothing from the retention it would keep.
    let current = session.import_policy.clone().map(Box::new);
    let (reply, reply_rx) = oneshot::channel();
    let _ = session
        .handle_command(PeerCommand::UpdateImportPolicy {
            policy: current,
            install: crate::ImportPolicyInstall::Change,
            reply,
        })
        .await;
    assert!(matches!(reply_rx.await, Ok(Ok(()))));
    assert!(
        !session.gr_retained_connection.import_purge(),
        "an equal install binds no claim"
    );

    let (reply, reply_rx) = oneshot::channel();
    let _ = session
        .handle_command(PeerCommand::PurgeImportRetention { reply })
        .await;
    assert!(matches!(reply_rx.await, Ok(Ok(()))));
    assert!(
        session.gr_retained_connection.get().is_some(),
        "nothing ends the retained rows"
    );
}

/// A changed install on an Established connection owes a Route Refresh only
/// for families the peer can actually be asked to replay. Received VPN
/// FlowSpec is discarded on arrival, so it never arms the claim, and a
/// negotiated set with nothing requestable arms nothing at all.
#[tokio::test]
async fn an_established_install_owes_only_refreshable_families() {
    for (negotiated_families, expected) in [
        (
            vec![(Afi::Ipv4, Safi::Unicast), (Afi::Ipv4, Safi::FlowSpecVpn)],
            Some(vec![(Afi::Ipv4, Safi::Unicast)]),
        ),
        (vec![(Afi::Ipv4, Safi::FlowSpecVpn)], None),
    ] {
        let (mut session, _rib_rx) = make_test_session_with_rib(65001, 65002);
        let mut negotiated = negotiated_session(65002, false);
        negotiated.peer_route_refresh = true;
        negotiated.negotiated_families = negotiated_families;
        install_test_negotiated_session(&mut session, negotiated);
        enter_test_fsm_established(&mut session);

        let (reply, reply_rx) = oneshot::channel();
        let flow = session
            .handle_command(PeerCommand::UpdateImportPolicy {
                policy: Some(Box::new(deny_chain())),
                install: crate::ImportPolicyInstall::Change,
                reply,
            })
            .await;
        assert!(flow.is_continue());
        assert!(matches!(reply_rx.await, Ok(Ok(()))));
        assert_eq!(
            session.gr_retained_connection.import_refresh_owed(),
            expected,
            "only refreshable negotiated families can be owed"
        );
        assert_eq!(
            session.gr_retained_connection.import_retention_claim(),
            expected.is_some()
        );
    }
}

/// The claim cell's own lifecycle: partial and full admission, the retaining
/// end of the connection that armed it, the epoch and non-retaining ends that
/// clear it, the commit that closes a live awaiting claim, a restore, a
/// carrier write, and inheritance.
#[test]
fn import_claim_controls() {
    let retained = || crate::session::RetainedConnection {
        connection: None,
        ebgp: true,
        session_id: 7,
    };
    let cell = crate::handle::RetainedConnectionState::default();

    assert!(!cell.import_retention_claim());
    cell.begin_import_refresh_debt(Vec::new());
    assert!(
        !cell.import_retention_claim(),
        "an empty debt is never armed"
    );

    cell.begin_import_refresh_debt(vec![(Afi::Ipv4, Safi::Unicast), (Afi::Ipv6, Safi::Unicast)]);
    assert_eq!(
        cell.import_refresh_owed(),
        Some(vec![(Afi::Ipv4, Safi::Unicast), (Afi::Ipv6, Safi::Unicast)])
    );
    cell.note_import_refresh_admitted(Afi::Ipv4, Safi::Unicast);
    assert_eq!(
        cell.import_refresh_owed(),
        Some(vec![(Afi::Ipv6, Safi::Unicast)]),
        "one admission leaves the rest owed"
    );
    cell.note_import_refresh_admitted(Afi::Ipv6, Safi::Unicast);
    assert!(
        !cell.import_retention_claim(),
        "a full dispatch disarms the claim"
    );
    assert!(!cell.import_purge());

    cell.begin_import_refresh_debt(vec![(Afi::Ipv4, Safi::Unicast)]);
    cell.finish_connection(None);
    assert!(
        !cell.import_retention_claim(),
        "a non-retaining end owes no end"
    );

    cell.begin_import_refresh_debt(vec![(Afi::Ipv4, Safi::Unicast)]);
    cell.finish_connection(Some(retained()));
    assert!(
        cell.import_purge(),
        "the retaining end binds the awaiting claim"
    );
    assert!(
        cell.commit_import_claim(),
        "the commit purges a bound retention"
    );

    cell.set(Some(retained()));
    assert!(cell.import_purge(), "a carrier write keeps the bound claim");
    cell.set(None);
    assert!(
        !cell.import_retention_claim(),
        "a new Established epoch clears the bound claim"
    );

    cell.begin_import_refresh_debt(vec![(Afi::Ipv4, Safi::Unicast)]);
    assert!(
        !cell.commit_import_claim(),
        "an awaiting claim has no retention to purge"
    );
    assert!(
        !cell.import_retention_claim(),
        "the commit closed the awaiting claim"
    );
    cell.finish_connection(Some(retained()));
    assert!(
        !cell.import_purge(),
        "a later retention is not the old commit's"
    );

    cell.bind_import_purge();
    assert!(cell.import_purge());
    cell.clear_import_purge();
    assert!(
        !cell.import_retention_claim(),
        "a restore disarms the claim"
    );

    let predecessor = crate::handle::RetainedConnectionState::default();
    let successor = crate::handle::RetainedConnectionState::default();
    predecessor.begin_import_refresh_debt(vec![(Afi::Ipv4, Safi::Unicast)]);
    successor.inherit(&predecessor);
    assert!(
        !successor.import_retention_claim(),
        "an awaiting claim never transfers"
    );
    predecessor.finish_connection(Some(retained()));
    successor.inherit(&predecessor);
    assert!(
        successor.import_purge(),
        "a bound claim survives a legitimate handoff"
    );
}
