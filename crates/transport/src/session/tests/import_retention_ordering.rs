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
/// `FlowSpec` is discarded on arrival, so it never arms the claim, and a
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

/// An Established session that negotiated Route Refresh, so a changed import
/// chain is admitted (not refused) and arms the claim.
async fn established_with_refresh() -> (PeerSession, TcpStream) {
    let (mut session, _commands, _rib_rx) = make_test_session_with_channels(65001, 65002, 64);
    let (client, server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    let mut negotiated = (*session.negotiated.clone().expect("negotiated")).clone();
    negotiated.peer_route_refresh = true;
    negotiated.peer_enhanced_route_refresh = true;
    session.negotiated = Some(Arc::new(negotiated));
    (session, server)
}

async fn install_change(session: &mut PeerSession, policy: Option<PolicyChain>) {
    let (reply, reply_rx) = oneshot::channel();
    let flow = session
        .handle_command(PeerCommand::UpdateImportPolicy {
            policy: policy.map(Box::new),
            install: crate::ImportPolicyInstall::Change,
            reply,
        })
        .await;
    assert!(flow.is_continue());
    assert!(matches!(reply_rx.await, Ok(Ok(()))));
}

fn refresh_all(session: &PeerSession) -> OutboundRouteUpdate {
    OutboundRouteUpdate {
        exact_export_snapshot: Some(session.publish_export_profile()),
        request_refresh_all_negotiated: true,
        ..OutboundRouteUpdate::default()
    }
}

fn marker_only_update(session: &PeerSession) -> OutboundRouteUpdate {
    OutboundRouteUpdate {
        exact_export_snapshot: Some(session.publish_export_profile()),
        refresh_markers: vec![
            (Afi::Ipv4, Safi::Unicast, RouteRefreshSubtype::BoRR),
            (Afi::Ipv4, Safi::Unicast, RouteRefreshSubtype::EoRR),
        ],
        ..OutboundRouteUpdate::default()
    }
}

fn owed_unicast(owed: Option<Vec<(Afi, Safi)>>) -> bool {
    owed.is_some_and(|families| families == [(Afi::Ipv4, Safi::Unicast)])
}

/// Reinstalling exactly the chain the Established session runs changes
/// nothing, so it must arm nothing: the claim only ever describes a forward
/// import change that moved the chain.
#[tokio::test]
async fn an_equal_install_while_established_arms_no_claim() {
    let (mut session, _server) = established_with_refresh().await;
    let current = session.import_policy.clone();
    install_change(&mut session, current).await;
    assert!(
        !session.gr_retained_connection.import_retention_claim(),
        "an equal install owes no Route Refresh"
    );
}

/// A Restore reinstates the chain the retained rows were accepted under. It
/// must drop the still-unrefreshed claim from the forward install it undoes,
/// so a later commit cannot purge rows that chain accepts.
#[tokio::test]
async fn a_restore_while_established_clears_an_unbound_claim() {
    let (mut session, _server) = established_with_refresh().await;
    let prior = session.import_policy.clone();
    install_change(&mut session, Some(deny_chain())).await;
    assert!(
        owed_unicast(session.gr_retained_connection.import_refresh_owed()),
        "the changed install owes its refresh"
    );

    let (reply, reply_rx) = oneshot::channel();
    let flow = session
        .handle_command(PeerCommand::UpdateImportPolicy {
            policy: prior.map(Box::new),
            install: crate::ImportPolicyInstall::Restore,
            reply,
        })
        .await;
    assert!(flow.is_continue());
    assert!(matches!(reply_rx.await, Ok(Ok(()))));
    assert!(
        !session.gr_retained_connection.import_retention_claim(),
        "a restore disarms the claim it undoes"
    );
}

/// Isolate the new epoch's invalidation from the preceding connection-end
/// action, which would otherwise bind or clear the provisional claim first.
#[tokio::test]
async fn a_new_established_epoch_clears_an_unbound_claim() {
    let (mut session, _commands, _rib) = make_test_session_with_channels(65001, 65002, 8);
    session
        .gr_retained_connection
        .begin_import_refresh_debt(vec![(Afi::Ipv4, Safi::Unicast)]);
    assert!(owed_unicast(
        session.gr_retained_connection.import_refresh_owed()
    ));

    let (client, _server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    assert!(
        !session.gr_retained_connection.import_retention_claim(),
        "a new Established epoch clears the claim of the connection it replaced"
    );
}

/// The RIB manager's outbound-registration failback asks the session to
/// replay its negotiated families. That Normal request is an admission
/// boundary for a changed install: only a frame that actually reaches the
/// writer settles the family.
#[tokio::test]
async fn a_rib_initiated_normal_refresh_settles_only_on_actual_admission() {
    let (mut session, _server) = established_with_refresh().await;
    install_change(&mut session, Some(deny_chain())).await;
    assert!(owed_unicast(
        session.gr_retained_connection.import_refresh_owed()
    ));

    // No writer at all: the envelope retires without admitting a frame.
    session.writer_bulk_tx = None;
    let update = refresh_all(&session);
    session.handle_outbound_route_update(update).await;
    assert!(
        owed_unicast(session.gr_retained_connection.import_refresh_owed()),
        "a writer that is gone settles nothing"
    );
    let mut steps = 0;
    while session.pending_outbound.is_some() {
        session.advance_pending_outbound();
        steps += 1;
        assert!(steps < 8, "the retired envelope drains");
    }

    // A full one-slot writer has no room yet: the request stays queued.
    let (bulk, mut held) = mpsc::channel(1);
    bulk.try_send(Bytes::from_static(b"held")).unwrap();
    session.writer_bulk_tx = Some(bulk);
    let update = refresh_all(&session);
    session.handle_outbound_route_update(update).await;
    assert!(
        owed_unicast(session.gr_retained_connection.import_refresh_owed()),
        "a request still queued for the writer settles nothing"
    );

    // Free one slot: the queued Normal request is admitted now.
    assert!(held.try_recv().is_ok());
    session.advance_pending_outbound();
    assert_eq!(
        session.gr_retained_connection.import_refresh_owed(),
        None,
        "actual admission settles the family"
    );
}

/// `BoRR`/`EoRR` are markers for the peer's own replay, not requests to replay:
/// they travel through the same frame sender but must never settle an armed
/// import change.
#[tokio::test]
async fn refresh_markers_never_settle_an_armed_claim() {
    let (mut session, _server) = established_with_refresh().await;
    install_change(&mut session, Some(deny_chain())).await;
    assert!(owed_unicast(
        session.gr_retained_connection.import_refresh_owed()
    ));

    let (writer, mut frames) = mpsc::channel(4);
    session.writer_bulk_tx = Some(writer);
    let update = marker_only_update(&session);
    session.handle_outbound_route_update(update).await;
    // Drive the remaining outbound phases as the session loop would.
    for _ in 0..16 {
        if session.pending_outbound.is_none() {
            break;
        }
        session.advance_pending_outbound();
    }
    for expected in [RouteRefreshSubtype::BoRR, RouteRefreshSubtype::EoRR] {
        let mut frame = frames.try_recv().expect("marker admitted");
        assert!(matches!(
            rustbgpd_wire::decode_message(&mut frame, rustbgpd_wire::MAX_MESSAGE_LEN).unwrap(),
            Message::RouteRefresh(marker) if marker.subtype() == expected
        ));
    }
    assert!(
        owed_unicast(session.gr_retained_connection.import_refresh_owed()),
        "a BoRR/EoRR marker is not an admission"
    );
}
