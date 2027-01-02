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

mod basic_refresh;
mod failback_refresh;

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
            limits: None,
            policy: Some(Box::new(deny_chain())),
            install: crate::ImportPolicyInstall::Change,
            ticket: crate::CommandTicket::default(),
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
    assert!(matches!(reply_rx.await, Ok(Ok(None))));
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
async fn selective_end_waits_behind_gr_for_the_ribs_reply() {
    let mut rib = GatedRib::spawn();
    let (mut session, _commands, _peer) = established(&rib, 1).await;
    negotiate_retention(&mut session);
    receive(&mut session, first());
    session.process_read_buffer().await;
    rib.release().await;
    assert_eq!(rib.loc_rib_count().await, 1);
    rib.hold_full();
    tcp_fails(&mut session).await;
    let (reply, mut answer) = oneshot::channel();
    assert!(
        session
            .handle_command(PeerCommand::EndRetainedThrough {
                peer: session.rib_peer(),
                through: 1,
                reply,
            })
            .await
            .is_continue()
    );
    assert_eq!(answer.try_recv(), Err(oneshot::error::TryRecvError::Empty));
    tokio::join!(session.flush_rib_backlog(), rib.release());
    assert_eq!(
        answer.await.unwrap(),
        rustbgpd_rib::RetainedEnd::Ended { routes: 1 }
    );
    assert_eq!(rib.loc_rib_count().await, 0);
}

#[tokio::test(start_paused = true)]
async fn a_purged_retention_cannot_end_a_later_connections_routes() {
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
            limits: None,
            policy: Some(Box::new(deny_chain())),
            install: crate::ImportPolicyInstall::Change,
            ticket: crate::CommandTicket::default(),
            reply,
        })
        .await;
    assert!(matches!(reply_rx.await, Ok(Ok(()))));
    assert!(session.gr_retained_connection.import_purge());

    // An administrative purge ends this retention before a later connection.
    let _ = session.handle_command(PeerCommand::disable(None)).await;
    rib.release().await;
    assert_eq!(rib.loc_rib_count().await, 0);
    let session_id = session.session_identity.id;
    session
        .gr_retained_connection
        .set(Some(crate::session::RetainedConnection {
            connection: Some(crate::session::ConnectionStamp {
                local: std::net::SocketAddr::from((Ipv4Addr::LOCALHOST, 41_000)),
                remote: std::net::SocketAddr::from((Ipv4Addr::LOCALHOST, 179)),
                vrf: None,
                carrier: None,
            }),
            ebgp: true,
            session_id,
        }));
    assert!(
        !session.gr_retained_connection.import_purge(),
        "the administrative purge cancelled the old claim"
    );

    let (reply, reply_rx) = oneshot::channel();
    let _ = session
        .handle_command(PeerCommand::PurgeImportRetention { reply })
        .await;
    assert!(matches!(reply_rx.await, Ok(Ok(None))));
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
            limits: None,
            policy: current,
            install: crate::ImportPolicyInstall::Change,
            ticket: crate::CommandTicket::default(),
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
    assert!(matches!(reply_rx.await, Ok(Ok(None))));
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
                limits: None,
                policy: Some(Box::new(deny_chain())),
                install: crate::ImportPolicyInstall::Change,
                ticket: crate::CommandTicket::default(),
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

fn retained() -> crate::session::RetainedConnection {
    crate::session::RetainedConnection {
        connection: None,
        ebgp: true,
        session_id: 7,
    }
}

#[test]
fn replay_completion_and_commit_order_control_retention() {
    let cell = crate::handle::RetainedConnectionState::default();
    let unicast = (Afi::Ipv4, Safi::Unicast);
    let v6 = (Afi::Ipv6, Safi::Unicast);

    assert!(!cell.import_retention_claim());
    cell.arm_import_replay_debt(Vec::new());
    assert!(
        !cell.import_retention_claim(),
        "an empty debt is never armed"
    );

    // A window already open at the install replayed under the previous
    // chain and proves nothing about the installed one.
    cell.begin_import_replay_window(unicast.0, unicast.1);
    cell.arm_import_replay_debt(vec![unicast, v6]);
    assert_eq!(cell.import_refresh_owed(), Some(vec![unicast, v6]));
    assert!(
        !cell.import_retention_claim_committed(),
        "a fresh install is pending until the enclosing operation commits"
    );
    cell.end_import_replay_window(unicast.0, unicast.1);
    assert_eq!(
        cell.import_refresh_owed(),
        Some(vec![unicast, v6]),
        "a window opened before the install proves no replay"
    );

    // A window opened after the arm completes at its ordered close: the
    // peer's EoRR, or the timeout's sweep of the same snapshot. Either way
    // the rows that survive were replayed under the installed chain.
    cell.begin_import_replay_window(unicast.0, unicast.1);
    cell.end_import_replay_window(unicast.0, unicast.1);
    assert_eq!(
        cell.import_refresh_owed(),
        Some(vec![v6]),
        "the ordered close proves the family"
    );
    cell.begin_import_replay_window(v6.0, v6.1);
    cell.end_import_replay_window(v6.0, v6.1);
    assert!(
        !cell.import_retention_claim(),
        "a fully proved provisional roster with no committed debt clears the claim"
    );
    assert!(!cell.import_purge());

    // The commit keeps the debt and records it. A manager that armed
    // `pending_refresh` at commit still has a connection that can drop with
    // the replay owed, so cancelling here would lose the drop rule.
    cell.arm_import_replay_debt(vec![unicast]);
    assert!(
        cell.commit_import_claim().is_none(),
        "a replay claim has no retention to purge"
    );
    assert!(
        cell.import_retention_claim(),
        "the commit keeps the committed replay debt"
    );
    assert!(
        cell.import_retention_claim_committed(),
        "the commit records the commit point"
    );
    cell.begin_import_replay_window(unicast.0, unicast.1);
    cell.end_import_replay_window(unicast.0, unicast.1);
    assert!(
        !cell.import_retention_claim(),
        "the peer's replay ends the debt after the commit"
    );

    // A drop during a fresh provisional install keeps the retention and
    // binds it: both commit and restore must end it.
    cell.arm_import_replay_debt(vec![unicast]);
    assert!(
        cell.finish_connection(Some(retained()), "test", |_, _| true),
        "an uncommitted install keeps its retention"
    );
    assert!(cell.get().is_some());
    assert!(
        cell.import_purge(),
        "the end binds the retention to the enclosing commit"
    );
    assert_eq!(cell.commit_import_claim(), Some(7));
    assert!(
        cell.import_retention_claim(),
        "the bound claim waits for the ordered purge"
    );
    cell.set(None);
    assert!(
        !cell.import_retention_claim(),
        "the ordered purge ends the bound claim"
    );

    // A drop after the debt committed and before its replay withholds: the
    // manager has already moved on, so this end is the only purge point.
    cell.arm_import_replay_debt(vec![unicast]);
    let _ = cell.commit_import_claim();
    assert!(
        !cell.finish_connection(Some(retained()), "test", |_, _| true),
        "committed unfinished debt withholds retention"
    );
    assert!(
        cell.get().is_none(),
        "the withheld retention is never published"
    );
    assert!(
        !cell.import_retention_claim(),
        "the withholding end discharges the claim"
    );
}

#[test]
fn restore_and_handoff_preserve_only_the_obligation_they_own() {
    let cell = crate::handle::RetainedConnectionState::default();
    let unicast = (Afi::Ipv4, Safi::Unicast);
    let v6 = (Afi::Ipv6, Safi::Unicast);

    // A drop during a newer provisional edit over committed unfinished debt
    // withdraws even when the newer roster is fully proved: the enclosing
    // transaction can still restore the chain that debt is about.
    cell.arm_import_replay_debt(vec![unicast]);
    let _ = cell.commit_import_claim();
    assert!(cell.import_retention_claim_committed());
    cell.arm_import_replay_debt(vec![unicast]);
    cell.begin_import_replay_window(unicast.0, unicast.1);
    cell.end_import_replay_window(unicast.0, unicast.1);
    assert_eq!(cell.import_refresh_owed(), Some(Vec::new()));
    assert!(
        cell.import_retention_claim_committed(),
        "the provisional proof does not settle the committed debt"
    );
    assert!(
        !cell.finish_connection(Some(retained()), "test", |_, _| true),
        "a provisional edit over committed unfinished debt withdraws at a drop"
    );
    assert!(cell.get().is_none());

    // With no claim the end keeps its retention; a non-retaining end keeps
    // nothing.
    assert!(cell.finish_connection(Some(retained()), "test", |_, _| true));
    assert!(cell.get().is_some());
    assert!(
        !cell.finish_connection(None, "test", |_, _| true),
        "a non-retaining end keeps nothing"
    );

    // A carrier write keeps a bound claim; an administrative end clears it.
    cell.set(Some(retained()));
    cell.bind_import_purge();
    assert!(cell.import_purge());
    cell.set(Some(retained()));
    assert!(cell.import_purge(), "a carrier write keeps the bound claim");
    cell.set(None);
    assert!(
        !cell.import_retention_claim(),
        "an administrative end clears the bound claim"
    );

    // Multiple provisional installs before one commit keep the committed
    // obligation; the restored chain needs its own full replay.
    cell.arm_import_replay_debt(vec![unicast]);
    let _ = cell.commit_import_claim();
    cell.arm_import_replay_debt(vec![unicast]);
    cell.arm_import_replay_debt(vec![unicast, v6]);
    assert!(
        cell.import_retention_claim(),
        "a later edit keeps the older committed debt"
    );
    assert!(
        cell.import_retention_claim_committed(),
        "the committed obligation survives intermediate installs"
    );
    assert_eq!(
        cell.import_refresh_owed(),
        Some(vec![unicast, v6]),
        "the newest provisional roster is live"
    );
    cell.arm_import_replay_debt([unicast, v6]);
    assert!(cell.commit_import_claim().is_none());
    assert!(cell.import_retention_claim_committed());
    assert_eq!(cell.import_refresh_owed(), Some(vec![unicast, v6]));

    let predecessor = crate::handle::RetainedConnectionState::default();
    let successor = crate::handle::RetainedConnectionState::default();
    predecessor.arm_import_replay_debt(vec![unicast]);
    successor.inherit(&predecessor);
    assert!(
        !successor.import_retention_claim(),
        "a replay claim never transfers"
    );
    predecessor.set(Some(retained()));
    predecessor.bind_import_purge();
    successor.inherit(&predecessor);
    assert!(
        successor.import_purge(),
        "a bound claim survives a legitimate handoff"
    );
    assert!(!successor.restore_requires_purge());
    assert_eq!(successor.get().unwrap().session_id, 7);
    assert_eq!(
        successor.commit_import_claim(),
        None,
        "restore cancelled the change"
    );

    predecessor.set(None);
    predecessor.arm_import_replay_debt([unicast]);
    assert!(predecessor.finish_connection(Some(retained()), "test", |_, _| true));
    predecessor.bind_import_purge();
    successor.inherit(&predecessor);
    assert!(successor.restore_requires_purge());
    assert_eq!(successor.commit_import_claim(), Some(7));
}

#[test]
fn restored_downtime_proof_follows_only_the_retained_supplier_until_settlement() {
    let cell = crate::handle::RetainedConnectionState::default();
    cell.set(Some(retained()));
    cell.bind_import_purge();
    assert!(!cell.restore_requires_purge());
    assert!(cell.import_claim_predates_change());
    assert!(!cell.import_retention_claim());

    let successor = crate::handle::RetainedConnectionState::default();
    successor.inherit(&cell);
    assert!(successor.import_claim_predates_change());
    assert!(
        successor.establish(7).is_none(),
        "no purge cutoff on redial"
    );
    assert!(!successor.import_claim_predates_change());
    assert!(successor.finish_connection(Some(retained()), "test", |_, _| true));
    assert!(
        successor.restore_requires_purge(),
        "a new supplier has no proof"
    );

    cell.settle_redial();
    assert!(!cell.import_claim_predates_change());
    assert_eq!(cell.get().unwrap().session_id, 7);
    cell.bind_import_purge();
    assert_eq!(cell.commit_import_claim(), Some(7));
}

#[test]
fn discarding_a_stage_either_side_of_redial_leaves_no_end_for_the_next_commit() {
    for before in [true, false] {
        let cell = crate::handle::RetainedConnectionState::default();
        cell.set(Some(retained()));
        cell.bind_import_purge();
        if before {
            cell.settle_redial();
        }
        assert_eq!(cell.establish(7).is_some(), !before);
        if !before {
            cell.settle_redial();
        }
        cell.arm_import_replay_debt([(Afi::Ipv4, Safi::Unicast)]);
        assert_eq!(cell.commit_import_claim(), None);
        assert!(!cell.finish_connection(Some(retained()), "test", |_, _| true));
    }
}

/// A connection that is up has no old routes to purge, but its successor does
/// until the RIB has admitted the connection. An end of that connection's own
/// means nothing before.
#[test]
fn a_successor_ends_old_routes_until_the_connection_is_registered() {
    let inherited = |from: &crate::handle::RetainedConnectionState| {
        let successor = crate::handle::RetainedConnectionState::default();
        successor.inherit(from);
        successor.get().map(|retained| retained.session_id)
    };
    let cell = crate::handle::RetainedConnectionState::default();
    cell.set(Some(retained()));
    cell.establish(8);
    assert!(cell.get().is_none(), "nothing for its own purge");
    assert_eq!(inherited(&cell), Some(7));
    let own = RetainedConnection {
        session_id: 8,
        ..retained()
    };
    assert!(cell.finish_connection(Some(own), "test", |_, _| true));
    assert_eq!(inherited(&cell), Some(7));
    cell.registered();
    assert_eq!(inherited(&cell), Some(8));
    cell.establish(8);
    cell.registered();
    assert_eq!(inherited(&cell), None);

    cell.set(Some(retained()));
    cell.establish(8);
    assert_eq!(cell.take(), Some(7), "the manager's end of a joined actor");
    assert_eq!(inherited(&cell), None);
}

/// A failed purge must not acknowledge the restore or forget its owner.
#[tokio::test]
async fn restore_of_inherited_retention_requires_an_ordered_end() {
    let predecessor = crate::handle::RetainedConnectionState::default();
    predecessor.set(Some(retained()));
    let (mut session, rib) = make_test_session_with_rib(65001, 65002);
    session.gr_retained_connection.inherit(&predecessor);
    drop(rib);
    let (reply, answer) = oneshot::channel();
    let _ = session
        .handle_command(PeerCommand::UpdateImportPolicy {
            limits: None,
            policy: Some(Box::new(deny_chain())),
            install: crate::ImportPolicyInstall::Restore,
            ticket: crate::CommandTicket::default(),
            reply,
        })
        .await;
    assert!(matches!(
        answer.await,
        Ok(Err(PeerCommandError::CommandFailed(_)))
    ));
    assert_eq!(session.gr_retained_connection.get().unwrap().session_id, 7);
}

/// An Established session that negotiated Route Refresh, so a changed import
/// chain is admitted (not refused) and arms the claim.
async fn established_with_refresh() -> (PeerSession, TcpStream) {
    let (session, server, _rib) = established_for_replay_debt(true).await;
    (session, server)
}

async fn install_change(session: &mut PeerSession, policy: Option<PolicyChain>) {
    let (reply, reply_rx) = oneshot::channel();
    let flow = session
        .handle_command(PeerCommand::UpdateImportPolicy {
            limits: None,
            policy: policy.map(Box::new),
            install: crate::ImportPolicyInstall::Change,
            ticket: crate::CommandTicket::default(),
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

/// Putting back the prior chain does not prove all rows came from it:
/// the peer could send an UPDATE between installs. Only the new replay counts.
#[tokio::test]
async fn a_restore_while_established_requires_its_own_replay() {
    let (mut session, _server, _rib) = established_for_replay_debt(true).await;
    let prior = session.import_policy.clone();
    install_change(&mut session, Some(deny_chain())).await;
    receive_marker(&mut session, RouteRefreshSubtype::BoRR).await;
    assert!(
        owed_unicast(session.gr_retained_connection.import_refresh_owed()),
        "the changed install owes its refresh"
    );

    let (reply, reply_rx) = oneshot::channel();
    let flow = session
        .handle_command(PeerCommand::UpdateImportPolicy {
            limits: None,
            policy: prior.map(Box::new),
            install: crate::ImportPolicyInstall::Restore,
            ticket: crate::CommandTicket::default(),
            reply,
        })
        .await;
    assert!(flow.is_continue());
    assert!(matches!(reply_rx.await, Ok(Ok(()))));
    receive_marker(&mut session, RouteRefreshSubtype::EoRR).await;
    assert!(
        session
            .gr_retained_connection
            .import_retention_claim_committed()
    );
    receive_marker(&mut session, RouteRefreshSubtype::BoRR).await;
    receive_marker(&mut session, RouteRefreshSubtype::EoRR).await;
    assert!(!replay_owed(&session));
}

/// Isolate the new epoch's invalidation from the preceding connection-end
/// action, which would otherwise bind or clear the provisional claim first.
#[tokio::test]
async fn a_new_established_epoch_clears_an_unbound_claim() {
    let (mut session, _commands, _rib) = make_test_session_with_channels(65001, 65002, 8);
    session
        .gr_retained_connection
        .arm_import_replay_debt(vec![(Afi::Ipv4, Safi::Unicast)]);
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

    // It owes no replay under its own chain, so nobody has to ask for one.
    Arc::make_mut(session.negotiated.as_mut().unwrap()).peer_route_refresh = false;
    for (armed, only_if_owed, settled) in [
        (false, true, true),
        (false, false, false),
        (true, true, false),
    ] {
        if armed {
            session
                .gr_retained_connection
                .arm_import_replay_debt(vec![(Afi::Ipv4, Safi::Unicast)]);
        }
        let (reply, answer) = oneshot::channel();
        let _ = session
            .handle_command(PeerCommand::SendRouteRefresh {
                afi: Afi::Ipv4,
                safi: Safi::Unicast,
                replay_retained: true,
                only_if_owed,
                ticket: crate::CommandTicket::default(),
                reply,
            })
            .await;
        match answer.await.unwrap() {
            Ok(answer) => {
                assert!(settled, "{armed} {only_if_owed}");
                assert_eq!(
                    answer,
                    crate::RefreshAnswer::NothingToSend,
                    "{armed} {only_if_owed}"
                );
            }
            Err(error) => assert!(
                !settled && matches!(error, crate::PeerCommandError::RouteRefreshUnsupported),
                "{armed} {only_if_owed}: {error}"
            ),
        }
    }
}

/// Both command paths report a family the connection owes nothing for as
/// `NothingToSend`, so a caller does not count the skip as delivery.
#[tokio::test]
async fn both_command_paths_report_a_family_that_owes_nothing() {
    let (mut session, _commands, _rib) = make_test_session_with_channels(65001, 65002, 8);
    let (client, _server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    for via_control_head in [false, true] {
        let (reply, answer) = oneshot::channel();
        let command = PeerCommand::SendRouteRefresh {
            afi: Afi::Ipv4,
            safi: Safi::Unicast,
            replay_retained: true,
            only_if_owed: true,
            ticket: crate::CommandTicket::default(),
            reply,
        };
        if via_control_head {
            session.handle_read_during_wait(command);
        } else {
            let _ = session.handle_command(command).await;
        }
        assert_eq!(
            answer.await.unwrap(),
            Ok(crate::RefreshAnswer::NothingToSend),
            "via_control_head={via_control_head}"
        );
    }
    assert!(session.deferred_commands.is_empty());
}

/// The RIB manager's outbound-registration failback asks the session to
/// replay its negotiated families. A Normal request on the wire is not a
/// completion: the peer's own `EoRR` for a window opened afterwards is, so
/// even a request that reaches the writer leaves the debt standing.
#[tokio::test]
async fn a_rib_initiated_normal_refresh_admission_settles_nothing() {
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

    // Free one slot: the queued Normal request is admitted now, but only the
    // peer's replay proof retires the family.
    assert!(held.try_recv().is_ok());
    session.advance_pending_outbound();
    assert!(
        owed_unicast(session.gr_retained_connection.import_refresh_owed()),
        "an admitted request is not the replay it asks for"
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

fn accept_chain() -> PolicyChain {
    PolicyChain::new(vec![Policy {
        entries: Vec::new(),
        default_action: PolicyAction::Permit,
    }])
}

/// An Established session whose RIB channel stays open, so a marker's
/// admission hook runs and a test can read the debt it resolves.
async fn established_for_replay_debt(
    enhanced: bool,
) -> (PeerSession, TcpStream, mpsc::Receiver<RibUpdate>) {
    let (mut session, _commands, mut rib_rx) = make_test_session_with_channels(65001, 65002, 64);
    let (client, server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    let mut negotiated = (*session.negotiated.clone().expect("negotiated")).clone();
    negotiated.peer_route_refresh = true;
    negotiated.peer_enhanced_route_refresh = enhanced;
    session.negotiated = Some(Arc::new(negotiated));
    while rib_rx.try_recv().is_ok() {}
    (session, server, rib_rx)
}

async fn receive_marker(session: &mut PeerSession, subtype: RouteRefreshSubtype) {
    buffer_route_refresh(session, Afi::Ipv4, Safi::Unicast, subtype);
    session.process_read_buffer().await;
}

/// Families whose replay under the installed chain is still owed, as the
/// peer manager reads them from the session's published claim.
fn replay_owed(session: &PeerSession) -> bool {
    session.gr_retained_connection.import_retention_claim()
}

/// Graceful Restart whose retained rows this drop would normally keep, plus
/// Route Refresh, so an Established changed install is admitted and arms the
/// replay debt.
fn negotiate_import_refresh(session: &mut PeerSession) {
    negotiate_retention(session);
    let mut negotiated = (*session.negotiated.clone().unwrap()).clone();
    negotiated.peer_route_refresh = true;
    negotiated.peer_enhanced_route_refresh = true;
    session.negotiated = Some(Arc::new(negotiated));
}

/// An Established session with one received route, ready to drop.
async fn session_with_one_retained_route(rib: &mut GatedRib) -> (PeerSession, TcpStream) {
    let (mut session, _commands, peer) = established(rib, 1).await;
    negotiate_import_refresh(&mut session);
    receive(&mut session, first());
    session.process_read_buffer().await;
    rib.release().await;
    assert_eq!(rib.loc_rib_count().await, 1, "the route is installed");
    (session, peer)
}

/// The request reaching the writer and a marker with no window prove
/// nothing: the family stays owed, and the published claim still names it.
#[tokio::test]
async fn an_import_debt_outlives_refresh_admission_and_a_stray_eorr() {
    let (mut session, _server, _rib_rx) = established_for_replay_debt(true).await;
    install_change(&mut session, Some(deny_chain())).await;
    assert!(owed_unicast(
        session.gr_retained_connection.import_refresh_owed()
    ));

    session
        .send_route_refresh(Afi::Ipv4, Safi::Unicast)
        .unwrap();
    assert!(
        replay_owed(&session),
        "a request reaching the writer is not the replay it asks for"
    );

    receive_marker(&mut session, RouteRefreshSubtype::EoRR).await;
    assert!(!session.refresh_accounting_has_window((Afi::Ipv4, Safi::Unicast)));
    assert!(
        replay_owed(&session),
        "a stray EoRR with no open window proves no replay"
    );
    assert!(owed_unicast(
        session.gr_retained_connection.import_refresh_owed()
    ));
}

/// A window the install opened closes the family's debt: the RIB withdrew
/// the snapshot rows the peer did not re-send inside it.
#[tokio::test]
async fn a_post_install_window_close_resolves_the_family() {
    let (mut session, _server, _rib_rx) = established_for_replay_debt(true).await;
    install_change(&mut session, Some(deny_chain())).await;

    receive_marker(&mut session, RouteRefreshSubtype::BoRR).await;
    assert!(session.refresh_accounting_has_window((Afi::Ipv4, Safi::Unicast)));
    receive_marker(&mut session, RouteRefreshSubtype::EoRR).await;
    assert!(!session.refresh_accounting_has_window((Afi::Ipv4, Safi::Unicast)));
    assert!(
        !replay_owed(&session),
        "the window swept the family under the installed chain"
    );
    assert!(!session.gr_retained_connection.import_retention_claim());
}

/// A window already open when the install lands replayed some rows under the
/// older chain, so its close resolves nothing; the next window does.
#[tokio::test]
async fn a_window_opened_before_the_install_resolves_no_debt() {
    let (mut session, _server, _rib_rx) = established_for_replay_debt(true).await;
    receive_marker(&mut session, RouteRefreshSubtype::BoRR).await;
    assert!(session.refresh_accounting_has_window((Afi::Ipv4, Safi::Unicast)));

    install_change(&mut session, Some(deny_chain())).await;
    assert!(replay_owed(&session));

    receive_marker(&mut session, RouteRefreshSubtype::EoRR).await;
    assert!(!session.refresh_accounting_has_window((Afi::Ipv4, Safi::Unicast)));
    assert!(
        replay_owed(&session),
        "a window opened before the install cannot prove a replay under it"
    );

    receive_marker(&mut session, RouteRefreshSubtype::BoRR).await;
    receive_marker(&mut session, RouteRefreshSubtype::EoRR).await;
    assert!(
        !replay_owed(&session),
        "a window opened under the installed chain does resolve it"
    );
}

/// The existing refresh-window timeout is the same ordered close: it makes
/// the RIB sweep the window's unreplayed snapshot rows, so it resolves a
/// post-install family without a second timer.
#[tokio::test(start_paused = true)]
async fn the_existing_refresh_timeout_resolves_a_post_install_window() {
    let (mut session, _server, _rib_rx) = established_for_replay_debt(true).await;
    install_change(&mut session, Some(deny_chain())).await;
    receive_marker(&mut session, RouteRefreshSubtype::BoRR).await;

    session.elapse_refresh_windows_for_test();
    session
        .expire_refresh_accounting_windows()
        .expect("the RIB admits the timeout");
    assert!(!session.refresh_accounting_has_window((Afi::Ipv4, Safi::Unicast)));
    assert!(
        !replay_owed(&session),
        "the ordered timeout swept the unreplayed rows the family owed"
    );
}

/// An unsolicited `EoRR` is not completion evidence for basic Route Refresh.
#[tokio::test]
async fn a_basic_refresh_peer_cannot_resolve_debt_with_a_stray_eorr() {
    let (mut session, _server, _rib_rx) = established_for_replay_debt(false).await;
    install_change(&mut session, Some(deny_chain())).await;
    session
        .send_route_refresh(Afi::Ipv4, Safi::Unicast)
        .unwrap();
    assert_eq!(session.refresh_accounting_window_count(), 0);

    receive_marker(&mut session, RouteRefreshSubtype::EoRR).await;
    assert_eq!(session.refresh_accounting_window_count(), 0);
    assert!(
        replay_owed(&session),
        "a stray EoRR does not complete a basic replay"
    );
}

/// Window 1, pre-commit: the drop lands after the refresh was admitted but
/// before the peer replayed. Admission must not disarm the claim, so the
/// retaining end binds the purge to the enclosing commit instead of keeping
/// rows no commit will end.
#[tokio::test(start_paused = true)]
async fn a_drop_after_refresh_admission_binds_the_purge_to_the_commit() {
    let mut rib = GatedRib::spawn();
    let (mut session, _peer) = session_with_one_retained_route(&mut rib).await;

    install_change(&mut session, Some(deny_chain())).await;
    session
        .send_route_refresh(Afi::Ipv4, Safi::Unicast)
        .unwrap();
    assert!(replay_owed(&session));

    tcp_fails(&mut session).await;
    rib.release().await;
    assert_eq!(rib.ends, vec![("PeerGracefulRestart", 1)]);
    assert!(
        session.gr_retained_connection.import_purge(),
        "the admitted request left the claim armed, so this retention is the commit's to end"
    );

    // The commit point ends what its install created.
    assert!(
        session
            .gr_retained_connection
            .commit_import_claim()
            .is_some(),
        "the commit purges the provisional retention"
    );
    let (reply, reply_rx) = oneshot::channel();
    let flow = session
        .handle_command(PeerCommand::PurgeImportRetention { reply })
        .await;
    assert!(flow.is_continue());
    assert!(matches!(reply_rx.await, Ok(Ok(None))));
    let peer = session.rib_peer();
    rib.release().await;
    assert_eq!(
        rib.ends,
        vec![("PeerGracefulRestart", 1), ("PeerDown", 1)],
        "the end joins the queue behind the retention it names"
    );
    assert_eq!(
        rib.late_ends, 1,
        "the purge keeps its late-end ownership check"
    );
    assert_eq!(rib.retained_stale(peer).await, 0);
}

/// Window 1, committed: the edit already committed, then the connection
/// drops before the peer replayed. Nothing will purge later, so the drop
/// keeps no rows.
#[tokio::test(start_paused = true)]
async fn a_committed_edit_with_an_admitted_refresh_withdraws_on_a_drop() {
    let mut rib = GatedRib::spawn();
    let (mut session, _peer) = session_with_one_retained_route(&mut rib).await;

    install_change(&mut session, Some(deny_chain())).await;
    session
        .send_route_refresh(Afi::Ipv4, Safi::Unicast)
        .unwrap();
    assert!(
        session
            .gr_retained_connection
            .commit_import_claim()
            .is_none(),
        "no retention exists yet to end"
    );
    assert!(replay_owed(&session), "the commit point proves no replay");

    tcp_fails(&mut session).await;
    rib.release().await;
    assert_eq!(
        rib.ends,
        vec![("PeerDown", 1)],
        "an unproven replay keeps no rows"
    );
    assert_eq!(
        rib.late_ends, 1,
        "the withheld end keeps its late ownership check"
    );
    assert_eq!(rib.loc_rib_count().await, 0);
}

/// Once replay under the committed policy completes, a drop can retain the
/// row the peer re-sent.
#[tokio::test(start_paused = true)]
async fn a_completed_post_install_window_still_retains_on_a_drop() {
    let mut rib = GatedRib::spawn();
    let (mut session, _peer) = session_with_one_retained_route(&mut rib).await;

    install_change(&mut session, Some(accept_chain())).await;
    session
        .send_route_refresh(Afi::Ipv4, Safi::Unicast)
        .unwrap();
    let _ = session.gr_retained_connection.commit_import_claim();
    receive_marker(&mut session, RouteRefreshSubtype::BoRR).await;
    receive(&mut session, first());
    session.process_read_buffer().await;
    receive_marker(&mut session, RouteRefreshSubtype::EoRR).await;

    let peer = session.rib_peer();
    tcp_fails(&mut session).await;
    rib.release().await;
    assert_eq!(rib.ends, vec![("PeerGracefulRestart", 1)]);
    assert_eq!(
        rib.retained_stale(peer).await,
        1,
        "the replayed row is retained"
    );
}

/// Control: no import change, no debt, ordinary Graceful Restart.
#[tokio::test(start_paused = true)]
async fn a_flap_without_an_import_change_still_retains() {
    let mut rib = GatedRib::spawn();
    let (mut session, _peer) = session_with_one_retained_route(&mut rib).await;
    let peer = session.rib_peer();

    tcp_fails(&mut session).await;
    rib.release().await;
    assert_eq!(rib.ends, vec![("PeerGracefulRestart", 1)]);
    assert_eq!(rib.retained_stale(peer).await, 1);
}

/// There is no proof the candidate saw no input. Even this quiet peer must
/// replay before a drop can keep the routes under the restored chain.
#[tokio::test(start_paused = true)]
async fn a_restore_before_a_drop_withholds_retention_until_replay() {
    let mut rib = GatedRib::spawn();
    let (mut session, _peer) = session_with_one_retained_route(&mut rib).await;
    let prior = session.import_policy.clone();

    install_change(&mut session, Some(deny_chain())).await;
    assert!(replay_owed(&session));
    let (reply, reply_rx) = oneshot::channel();
    let flow = session
        .handle_command(PeerCommand::UpdateImportPolicy {
            limits: None,
            policy: prior.map(Box::new),
            install: crate::ImportPolicyInstall::Restore,
            ticket: crate::CommandTicket::default(),
            reply,
        })
        .await;
    assert!(flow.is_continue());
    assert!(matches!(reply_rx.await, Ok(Ok(()))));
    assert!(replay_owed(&session));

    tcp_fails(&mut session).await;
    rib.release().await;
    assert_eq!(rib.ends, vec![("PeerDown", 1)]);
    assert_eq!(rib.loc_rib_count().await, 0);
}

/// A restore rolls back one edit, not the replay an earlier committed edit
/// still owes.
#[tokio::test]
async fn a_restore_keeps_an_older_committed_installs_debt() {
    let (mut session, _server, _rib_rx) = established_for_replay_debt(true).await;
    install_change(&mut session, Some(deny_chain())).await;
    assert!(
        session
            .gr_retained_connection
            .commit_import_claim()
            .is_none(),
        "the first edit's transaction commits with its replay still owed"
    );
    install_change(&mut session, Some(accept_chain())).await;
    assert!(replay_owed(&session));

    let (reply, reply_rx) = oneshot::channel();
    let flow = session
        .handle_command(PeerCommand::UpdateImportPolicy {
            limits: None,
            policy: Some(Box::new(deny_chain())),
            install: crate::ImportPolicyInstall::Restore,
            ticket: crate::CommandTicket::default(),
            reply,
        })
        .await;
    assert!(flow.is_continue());
    assert!(matches!(reply_rx.await, Ok(Ok(()))));
    assert!(
        replay_owed(&session),
        "rolling one change back never forgives an older install's owed replay"
    );
    assert!(owed_unicast(
        session.gr_retained_connection.import_refresh_owed()
    ));
}

/// A provisional rollback over an earlier committed edit's unfinished replay
/// must confirm through the same FIFO end that withdraws the connection. The
/// debt withholds GR, so the drop's end is delivered owner-checked as a
/// `LateSessionEnd`; the epoch bookkeeping must release the captured read
/// behind it, or the manager reports failed compensation for a teardown that
/// already happened.
#[tokio::test(start_paused = true)]
async fn a_withheld_replay_drop_releases_the_captured_rollback_read() {
    let mut rib = GatedRib::spawn();
    let (mut session, _server) = session_with_one_retained_route(&mut rib).await;
    let peer = session.rib_peer();
    let id = session.session_identity.id;

    // The provisional transaction observes this registered connection.
    let proof = session
        .established
        .rollback()
        .capture(peer, id)
        .expect("the connection is registered");

    // Edit 1 is acknowledged and committed; its replay is still owed.
    install_change(&mut session, Some(deny_chain())).await;
    assert!(
        session
            .gr_retained_connection
            .commit_import_claim()
            .is_none(),
        "no retention exists yet to end"
    );
    assert!(
        session
            .gr_retained_connection
            .import_retention_claim_committed(),
        "the commit point keeps the owed replay"
    );

    // Edit 2 is provisional when the connection drops.
    install_change(&mut session, Some(accept_chain())).await;
    tcp_fails(&mut session).await;
    assert_eq!(session.fsm.state(), SessionState::Idle);

    // The rollback reinstates the committed chain, then asks its capture to
    // prove the connection ended.
    let (reply, reply_rx) = oneshot::channel();
    let flow = session
        .handle_command(PeerCommand::UpdateImportPolicy {
            limits: None,
            policy: Some(Box::new(deny_chain())),
            install: crate::ImportPolicyInstall::Restore,
            ticket: crate::CommandTicket::default(),
            reply,
        })
        .await;
    assert!(flow.is_continue());
    assert!(matches!(reply_rx.await, Ok(Ok(()))));

    let deadline = tokio::time::Instant::now() + Duration::from_secs(1);
    let deliver = async {
        let read = crate::import_rollback::OrderedRead::requested(&mut session.rollback_read).await;
        session.enqueue_rollback_read(read);
        rib.release().await;
    };
    let (confirmed, ()) = tokio::join!(proof.confirm(deadline), deliver);
    assert!(
        confirmed,
        "the rollback's teardown must confirm once its ordered end is admitted"
    );
    assert_eq!(
        rib.ends,
        vec![("PeerDown", 1)],
        "the committed debt withheld GR and withdrew the connection"
    );
    assert_eq!(
        rib.late_ends, 1,
        "the withheld end keeps its ownership check"
    );
    assert_eq!(rib.loc_rib_count().await, 0, "the withdrawn row is gone");
}

/// The request to end retained routes names one peer and session. It must
/// not remove another session's routes, or those of a live session.
#[tokio::test]
async fn end_retained_through_ignores_other_identities_and_live_sessions() {
    async fn refused(session: &mut PeerSession, peer: PeerId, through: u64) -> bool {
        let (reply, mut answer) = oneshot::channel();
        let _ = session
            .handle_command(PeerCommand::EndRetainedThrough {
                peer,
                through,
                reply,
            })
            .await;
        matches!(answer.try_recv(), Err(oneshot::error::TryRecvError::Closed))
    }

    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    let (peer, id) = (session.rib_peer(), session.session_identity.id);
    assert!(refused(&mut session, peer, id + 1).await, "other session");
    let other = PeerId::from_addr("192.0.2.9".parse().unwrap());
    assert!(refused(&mut session, other, id).await, "other peer");
    assert!(rib_rx.try_recv().is_err());

    enter_test_fsm_established(&mut session);
    assert!(refused(&mut session, peer, id).await, "live session");
    assert!(rib_rx.try_recv().is_err());
}
