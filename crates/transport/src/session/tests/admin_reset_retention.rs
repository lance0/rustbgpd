//! An administrative reset (`rbgp neighbor reset`) and a final stop (a
//! disable, a config `admin_down` or a deletion) never leave the peer's
//! routes retained under Graceful Restart or Long-Lived Graceful Restart,
//! whatever the session's state when they arrive, N bit or not. Other
//! teardowns keep their retention. A real `RibManager` answers what stays
//! retained; the clock is paused, so no restart or stale timer runs out.
use super::abort_handoff::{GatedRib, established, first, receive, tcp_fails};
use super::rib_park::counter;
use super::run_loop::negotiate_graceful_restart;
use super::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Retention {
    Gr,
    Llgr,
}

/// Make the Established `session`'s end retain its routes: Graceful Restart
/// with a restart time the paused clock never reaches, or LLGR only (RFC
/// 9494 §4.2: no GR family, one LLGR family).
fn retain(session: &mut PeerSession, retention: Retention, notification_gr: bool) {
    negotiate_graceful_restart(session, notification_gr);
    let mut negotiated = (*session.negotiated.clone().unwrap()).clone();
    negotiated.peer_restart_time = 120;
    if retention == Retention::Llgr {
        negotiated.peer_gr_families.clear();
        negotiated.peer_llgr_capable = true;
        negotiated.peer_llgr_families = vec![rustbgpd_wire::LlgrFamily {
            afi: Afi::Ipv4,
            safi: Safi::Unicast,
            forwarding_preserved: false,
            stale_time: 3600,
        }];
        session.config.llgr_stale_time = 3600;
    }
    session.negotiated = Some(Arc::new(negotiated));
}

/// A replacement stop command and the receipt its actor reports once earlier
/// retention is enqueued, before any stop action.
fn replacement_shutdown() -> (PeerCommand, oneshot::Receiver<()>) {
    let (purged, receipt) = oneshot::channel();
    (
        PeerCommand::ShutdownForReplacement {
            reason: None,
            hard_reset: false,
            purged,
        },
        receipt,
    )
}

/// One Established session holding one received route in a real RIB.
async fn session_with_one_route(
    retention: Retention,
    notification_gr: bool,
) -> (GatedRib, PeerSession, TcpStream) {
    let mut rib = GatedRib::spawn();
    let (mut session, _commands, peer) = established(&rib, 1).await;
    retain(&mut session, retention, notification_gr);
    receive(&mut session, first());
    session.process_read_buffer().await;
    rib.release().await;
    assert_eq!(rib.loc_rib_count().await, 1, "the route is installed");
    (rib, session, peer)
}

/// Queue a route-bearing envelope without its export snapshot: the close
/// drain raises Cease/8 on it.
async fn queue_unadmittable_update(session: &PeerSession) {
    session
        .outbound_tx
        .send(OutboundRouteUpdate {
            announce: vec![make_route(100)].into(),
            next_hop_override: vec![None].into(),
            ..OutboundRouteUpdate::default()
        })
        .await
        .unwrap();
}

/// The close drain of a reset or a final stop raises Cease/8. With the N bit
/// a plain Cease/8 is a graceful NOTIFICATION that both sides must answer
/// with retention (RFC 8538 §4), so it is sent as a Hard Reset carrying the
/// Cease/8 (§3.1): the session ends with `PeerDown` and the route is gone.
/// Without the N bit the plain Cease/8 already purges (RFC 4724 §4).
/// Mutation-red: without the Hard Reset, the N-bit case sends a plain 6/8,
/// queues `PeerGracefulRestart`, and keeps the route as stale.
#[tokio::test(start_paused = true)]
async fn a_reset_or_stop_whose_close_drain_raises_cease_8_never_retains() {
    let mut got = Vec::new();
    let mut want = Vec::new();
    let cause = Some(crate::handle::SessionFailureCause::ExportSnapshotMissing);
    for (command, notification_gr) in [
        ("reset", false),
        ("reset", true),
        ("stop", false),
        ("stop", true),
    ] {
        let (mut rib, mut session, mut peer) =
            session_with_one_route(Retention::Gr, notification_gr).await;
        let rib_peer = session.rib_peer();
        let (event_tx, mut events) = mpsc::channel(8);
        session.session_event_tx = Some(event_tx);
        queue_unadmittable_update(&session).await;

        let command_sent = if command == "reset" {
            PeerCommand::AdministrativeReset { reason: None }
        } else {
            PeerCommand::Stop { reason: None }
        };
        let _ = session.handle_command(command_sent).await;
        rib.release().await;

        let wire = read_until_notification(&mut peer).await;
        let event = events.try_recv().expect("the sent NOTIFICATION event");
        got.push((
            command,
            notification_gr,
            wire.subcode,
            wire.data.to_vec(),
            rib.ends.clone(),
            rib.retained_stale(rib_peer).await,
            rib.loc_rib_count().await,
            session.config.neighbor_counters.notifications_sent(),
            event.subcode,
            event.failure_cause,
        ));
        let (subcode, data) = if notification_gr {
            (
                cease_subcode::HARD_RESET,
                vec![
                    NotificationCode::Cease.as_u8(),
                    cease_subcode::OUT_OF_RESOURCES,
                ],
            )
        } else {
            (cease_subcode::OUT_OF_RESOURCES, vec![])
        };
        want.push((
            command,
            notification_gr,
            subcode,
            data,
            vec![("PeerDown", 1)],
            0,
            0,
            1,
            subcode,
            cause,
        ));
    }
    assert_eq!(
        got, want,
        "(command, N bit, wire subcode, wire data, session ends, routes retained as \
         stale, Loc-RIB routes, NOTIFICATIONs sent, event subcode, event failure cause)"
    );
}

/// A final stop (`rbgp neighbor disable`, a config `admin_down`, a deletion)
/// of a peer that negotiated the N bit ends the session for good on both
/// sides: Cease / Hard Reset wrapping the Administrative Shutdown and any RFC
/// 9003 communication (RFC 8538 §5.1, §5.2), then `PeerDown`, for GR and
/// LLGR. The event and the sent-NOTIFICATION metric report the outer
/// subcode. Without the N bit the plain Cease/2 is unchanged and already
/// purges (RFC 4724 §4).
/// Mutation-red: without the Hard Reset, the N-bit cases send a plain 6/2,
/// queue `PeerGracefulRestart`, and keep the route as stale.
#[tokio::test(start_paused = true)]
async fn a_final_stop_hard_resets_under_notification_gr() {
    let communication = rustbgpd_wire::notification::encode_shutdown_communication("maintenance");
    let mut got = Vec::new();
    let mut want = Vec::new();
    for retention in [Retention::Gr, Retention::Llgr] {
        for notification_gr in [true, false] {
            for reason in [None, Some(communication.clone())] {
                let (mut rib, mut session, mut peer) =
                    session_with_one_route(retention, notification_gr).await;
                let rib_peer = session.rib_peer();
                let (event_tx, mut events) = mpsc::channel(8);
                session.session_event_tx = Some(event_tx);
                session.last_error = "prior actionable failure".to_string();

                let _ = session
                    .handle_command(PeerCommand::Stop {
                        reason: reason.clone(),
                    })
                    .await;
                rib.release().await;

                let wire = read_until_notification(&mut peer).await;
                let event = events.try_recv().expect("the sent NOTIFICATION event");
                assert_eq!(
                    session.last_error, "prior actionable failure",
                    "the administrative Hard Reset replaced the prior cause"
                );
                let (metrics, label) = (session.metrics.clone(), session.peer_label.clone());
                let sent = |subcode: u8| {
                    counter(
                        &metrics,
                        "bgp_notifications_sent_total",
                        &[
                            ("peer", &label),
                            ("code", "6"),
                            ("subcode", &subcode.to_string()),
                        ],
                    )
                };
                got.push((
                    retention,
                    notification_gr,
                    reason.is_some(),
                    wire.subcode,
                    wire.data.to_vec(),
                    event.subcode,
                    event.shutdown_reason,
                    sent(wire.subcode),
                    rib.ends.clone(),
                    rib.retained_stale(rib_peer).await,
                    rib.loc_rib_count().await,
                ));
                let inner = reason.clone().unwrap_or_default().to_vec();
                let (subcode, data) = if notification_gr {
                    let mut data = vec![
                        NotificationCode::Cease.as_u8(),
                        cease_subcode::ADMINISTRATIVE_SHUTDOWN,
                    ];
                    data.extend_from_slice(&inner);
                    (cease_subcode::HARD_RESET, data)
                } else {
                    (cease_subcode::ADMINISTRATIVE_SHUTDOWN, inner)
                };
                want.push((
                    retention,
                    notification_gr,
                    reason.is_some(),
                    subcode,
                    data,
                    subcode,
                    reason.is_some().then(|| "maintenance".to_string()),
                    1.0,
                    vec![("PeerDown", 1)],
                    0,
                    0,
                ));
            }
        }
    }
    assert_eq!(
        got, want,
        "(retention, N bit, reason, wire subcode, wire data, event subcode, event \
         communication, sent metric at the wire subcode, session ends, routes retained \
         as stale, Loc-RIB routes)"
    );
}

/// Move a session that is Idle after a retaining close into `state`.
/// Returns the peer end of any replacement connection, to keep it open.
async fn enter(session: &mut PeerSession, state: SessionState) -> Option<TcpStream> {
    if state == SessionState::Idle {
        return None;
    }
    if matches!(state, SessionState::Connect | SessionState::Active) {
        // No connection installed: the dial is outstanding, or failed.
        session.drive_fsm(Event::ManualStart).await;
        if state == SessionState::Active {
            session.drive_fsm(Event::TcpConnectionFails).await;
        }
        return None;
    }
    let (client, server) = connected_stream_pair().await;
    session.test_install_stream(client);
    session.drive_fsm(Event::ManualStart).await;
    if state == SessionState::OpenConfirm {
        session
            .drive_fsm(Event::OpenReceived(rustbgpd_wire::OpenMessage {
                version: 4,
                my_as: 65002,
                hold_time: 90,
                bgp_identifier: Ipv4Addr::new(10, 0, 0, 2),
                capabilities: vec![
                    Capability::MultiProtocol {
                        afi: Afi::Ipv4,
                        safi: Safi::Unicast,
                    },
                    Capability::FourOctetAs { asn: 65002 },
                ],
            }))
            .await;
    }
    Some(server)
}

#[tokio::test(start_paused = true)]
async fn bfd_admission_hold_preserves_retention_until_a_real_failure() {
    for retention in [Retention::Gr, Retention::Llgr] {
        let (mut rib, mut session, _peer) = session_with_one_route(retention, false).await;
        let peer = session.rib_peer();
        let _ = session.handle_command(PeerCommand::BfdWithhold).await;
        assert_eq!(session.fsm.state(), SessionState::Established);
        tcp_fails(&mut session).await;
        rib.release().await;
        assert!(session.reconnect_timer.is_none());
        assert_eq!(rib.retained_stale(peer).await, 1);
        let _ = session.handle_command(PeerCommand::BfdDown).await;
        rib.release().await;
        assert_eq!(rib.loc_rib_count().await, 0);
    }
}

#[tokio::test(start_paused = true)]
async fn bfd_admission_hold_during_redial_keeps_the_predecessors_gr_route() {
    let (mut rib, mut session, _peer) = session_with_one_route(Retention::Gr, false).await;
    let peer = session.rib_peer();
    tcp_fails(&mut session).await;
    rib.release().await;
    assert_eq!(rib.retained_stale(peer).await, 1);

    // A permitted redial has sent OPEN but owns no routes yet. Losing
    // admission stops this handshake; it isn't a BFD failure.
    session.reconnect_timer.take().expect("redial armed").await;
    let mut next = enter(&mut session, SessionState::OpenSent).await.unwrap();
    assert_eq!(session.fsm.state(), SessionState::OpenSent);
    assert_eq!(rib.retained_stale(peer).await, 1);
    let _ = session.handle_command(PeerCommand::BfdWithhold).await;
    let cease = read_until_notification(&mut next).await;
    assert_eq!(cease.code, NotificationCode::Cease);
    assert_eq!(cease.subcode, cease_subcode::BFD_DOWN);
    assert_eq!(session.fsm.state(), SessionState::Idle);
    assert!(session.reconnect_timer.is_none());
    rib.release().await;
    assert_eq!(
        rib.retained_stale(peer).await,
        1,
        "OpenSent admission hold ended GR retention: {:?}",
        rib.ends
    );

    let _ = session.handle_command(PeerCommand::BfdDown).await;
    rib.release().await;
    assert_eq!(rib.loc_rib_count().await, 0);
}

#[tokio::test(start_paused = true)]
async fn bfd_withhold_cancels_dials_and_idle_resets_until_permission() {
    for state in [
        SessionState::Idle,
        SessionState::Connect,
        SessionState::Active,
    ] {
        let mut session = make_test_session(65001, 65002);
        let _connection = enter(&mut session, state).await;
        assert_eq!(session.fsm.state(), state);
        let _ = session.handle_command(PeerCommand::BfdWithhold).await;
        let _ = session
            .handle_command(PeerCommand::AdministrativeReset { reason: None })
            .await;
        assert_eq!(session.fsm.state(), SessionState::Idle);
        assert!(session.reconnect_timer.is_none());
        let _ = session.handle_command(PeerCommand::Start).await;
        assert_eq!(session.fsm.state(), SessionState::Connect);
    }
}

#[tokio::test(start_paused = true)]
async fn bfd_down_before_open_withdraws_the_retained_sessions_routes_once() {
    for retention in [Retention::Gr, Retention::Llgr] {
        for state in [
            SessionState::Idle,
            SessionState::Connect,
            SessionState::Active,
        ] {
            let (mut rib, mut previous, _peer) = session_with_one_route(retention, false).await;
            let peer = previous.rib_peer();
            tcp_fails(&mut previous).await;
            rib.release().await;
            assert_eq!(rib.retained_stale(peer).await, 1);

            // The reconnect has its own session ID but inherits the old retention.
            let (mut session, _commands) =
                super::abort_handoff::idle_session(previous.rib_tx.clone(), 2, Some(peer), None);
            session
                .gr_retained_connection
                .set(previous.gr_retained_connection.get());
            let _connection = enter(&mut session, state).await;
            assert_eq!(session.fsm.state(), state);

            // The purge is owner-checked: it reaches the RIB as a late
            // session end, not a plain PeerDown that would tear the
            // retention down regardless of who owns it now. With the
            // plain purge swapped in this stays 0 and the test is red.
            let late_mark = rib.late_ends;
            let mark = rib.ends.len();
            let _ = session.handle_command(PeerCommand::BfdDown).await;
            rib.release().await;
            assert_eq!(
                &rib.ends[mark..],
                &[("PeerDown", 1)],
                "{state:?}, {retention:?}"
            );
            assert_eq!(
                rib.late_ends,
                late_mark + 1,
                "the pre-OPEN BFD Down ends retention as a late session end, \
                 {state:?}, {retention:?}"
            );
            assert_eq!(rib.retained_stale(peer).await, 0);
            assert_eq!(rib.loc_rib_count().await, 0);
            assert_eq!(session.fsm.state(), SessionState::Idle);
            assert!(session.reconnect_timer.is_none());

            let _ = session.handle_command(PeerCommand::BfdDown).await;
            rib.release().await;
            assert_eq!(&rib.ends[mark..], &[("PeerDown", 1)], "no second end");
            assert_eq!(rib.late_ends, late_mark + 1, "no second late end");
        }
    }
}

/// The same owner-checked end is discarded when a newer session owns the
/// retention: the reconnecting session holds the earlier session's
/// retained-connection cell, but the peer's retention has since been
/// re-created by a later session's graceful teardown. The RIB drops the
/// end and counts it under `bgp_rib_stale_peer_down_ignored_total`, so the
/// newer session's rows stay. A plain `PeerDown` here would purge the
/// newer session's retention; with the owner-checked late end the rows
/// survive.
#[tokio::test(start_paused = true)]
async fn bfd_down_before_open_discards_the_end_when_a_newer_session_owns_retention() {
    let mut rib = GatedRib::spawn();
    let (mut first_session, _commands, _server) = super::abort_handoff::established(&rib, 1).await;
    let peer = first_session.rib_peer();
    retain(&mut first_session, Retention::Gr, false);
    receive(&mut first_session, first());
    first_session.process_read_buffer().await;
    tcp_fails(&mut first_session).await;
    rib.release().await;
    assert_eq!(rib.retained_stale(peer).await, 1);
    // The stale cell the reconnect will inherit, still pointing at session 1.
    let stale_cell = first_session.gr_retained_connection.get();
    assert!(stale_cell.is_some());

    // A later session establishes and ends gracefully: it now owns the
    // peer's retention, and its rows are the retained ones.
    let (mut second_session, _commands, _server) = super::abort_handoff::established(&rib, 2).await;
    retain(&mut second_session, Retention::Gr, false);
    receive(&mut second_session, first());
    second_session.process_read_buffer().await;
    rib.release().await;
    assert_eq!(rib.loc_rib_count().await, 1);
    tcp_fails(&mut second_session).await;
    rib.release().await;
    assert_eq!(
        rib.retained_stale(peer).await,
        1,
        "session 2 owns the retention"
    );

    // The reconnect before OPEN inherits the STALE session-1 cell; its
    // BFD Down sends that end. The RIB sees the retention owner is
    // session 2, discards the late end, and keeps session 2's rows.
    let (mut third_session, _commands) =
        super::abort_handoff::idle_session(rib.relay_tx.clone(), 3, Some(peer), None);
    third_session.gr_retained_connection.set(stale_cell);
    let _connection = enter(&mut third_session, SessionState::Connect).await;

    let ignored_before = counter(
        &rib.metrics,
        "bgp_rib_stale_peer_down_ignored_total",
        &[("peer", &peer.label())],
    );
    let late_mark = rib.late_ends;
    let _ = third_session.handle_command(PeerCommand::BfdDown).await;
    rib.release().await;
    assert_eq!(rib.late_ends, late_mark + 1, "the end arrives late");
    assert_eq!(
        counter(
            &rib.metrics,
            "bgp_rib_stale_peer_down_ignored_total",
            &[("peer", &peer.label())],
        ),
        ignored_before + 1.0,
        "the discarded end is counted under stale_peer_down_ignored"
    );
    assert_eq!(
        rib.retained_stale(peer).await,
        1,
        "the newer session's retained rows stay"
    );
}

/// A session lost to a TCP failure leaves its routes retained (GR or LLGR).
/// A reset or a final stop that reaches the session afterwards, in Idle or
/// while it reconnects, purges them. A reset still brings the session back:
/// from Idle it starts a connection, from the other states it returns to
/// Idle with the reconnect timer armed. A stop leaves it Idle.
/// Mutation-red: without the purge in the Idle reset, the Idle reset cases
/// keep the route as stale; without the stop's purge, every stop case does.
#[tokio::test(start_paused = true)]
async fn a_reset_or_stop_in_any_state_purges_routes_retained_by_an_earlier_close() {
    let mut got = Vec::new();
    let mut want = Vec::new();
    for (command, retention) in [
        ("reset", Retention::Gr),
        ("reset", Retention::Llgr),
        ("stop", Retention::Gr),
        ("stop", Retention::Llgr),
    ] {
        for state in [
            SessionState::Idle,
            SessionState::Connect,
            SessionState::Active,
            SessionState::OpenSent,
            SessionState::OpenConfirm,
        ] {
            let (mut rib, mut session, _peer) = session_with_one_route(retention, false).await;
            let rib_peer = session.rib_peer();
            tcp_fails(&mut session).await;
            rib.release().await;
            assert_eq!(
                rib.retained_stale(rib_peer).await,
                1,
                "{retention:?}: the TCP loss retains the route"
            );
            let _replacement = enter(&mut session, state).await;
            assert_eq!(session.fsm.state(), state);

            let command_sent = if command == "reset" {
                PeerCommand::AdministrativeReset { reason: None }
            } else {
                PeerCommand::Stop { reason: None }
            };
            let _ = session.handle_command(command_sent).await;
            rib.release().await;

            got.push((
                command,
                retention,
                state,
                rib.retained_stale(rib_peer).await,
                rib.loc_rib_count().await,
                session.fsm.state(),
                session.reconnect_timer.is_some(),
            ));
            let (after, timer) = if command == "stop" {
                (SessionState::Idle, false)
            } else if state == SessionState::Idle {
                (SessionState::Connect, false)
            } else {
                (SessionState::Idle, true)
            };
            want.push((command, retention, state, 0, 0, after, timer));
        }
    }
    assert_eq!(
        got, want,
        "(command, retention, state at the command, routes retained as stale, \
         Loc-RIB routes, state after, reconnect timer armed)"
    );
}

/// A replacement stop ends retention an earlier connection left behind,
/// under that retention's owner session id, before the FSM stop runs. Plain
/// shutdown keeps it; only the replacement command claims it.
#[tokio::test(start_paused = true)]
async fn a_replacement_shutdown_purges_retention_an_earlier_close_created() {
    for retention in [Retention::Gr, Retention::Llgr] {
        let (mut rib, mut session, _peer) = session_with_one_route(retention, false).await;
        let rib_peer = session.rib_peer();
        tcp_fails(&mut session).await;
        rib.release().await;
        assert_eq!(
            rib.retained_stale(rib_peer).await,
            1,
            "{retention:?}: the earlier close retained its row"
        );

        let (command, mut purged) = replacement_shutdown();
        let _ = session.handle_command(command).await;
        assert!(
            purged.try_recv().is_ok(),
            "{retention:?}: the actor reports the purge before stopping"
        );
        rib.release().await;
        assert_eq!(
            rib.retained_stale(rib_peer).await,
            0,
            "{retention:?}: the replacement ends the earlier connection's retention"
        );
        assert_eq!(rib.loc_rib_count().await, 0);
        assert_eq!(
            rib.ends,
            vec![("PeerGracefulRestart", 1), ("PeerDown", 1)],
            "{retention:?}: the end names the retention owner"
        );
    }
}

/// A replacement's purge is closure, not best-effort input: when the RIB
/// mailbox is full the actor exits with it held, and the hand-off delivers it
/// in order after the session is gone.
#[tokio::test(start_paused = true)]
async fn a_replacement_shutdown_delivers_its_purge_after_exiting_with_a_full_mailbox() {
    let (mut rib, mut session, _peer) = session_with_one_route(Retention::Gr, false).await;
    let rib_peer = session.rib_peer();
    tcp_fails(&mut session).await;
    rib.release().await;
    assert_eq!(rib.retained_stale(rib_peer).await, 1);

    rib.hold_full();
    let (command, mut purged) = replacement_shutdown();
    let _ = session.handle_command(command).await;
    assert!(
        purged.try_recv().is_ok(),
        "the actor reports the purge before stopping"
    );
    drop(session);
    rib.release().await;
    assert_eq!(
        rib.retained_stale(rib_peer).await,
        0,
        "the hand-off delivers the held purge after the session exits"
    );
    assert_eq!(rib.loc_rib_count().await, 0);
    assert_eq!(
        rib.ends.last(),
        Some(&("PeerDown", 1)),
        "the purge keeps its retention owner"
    );
}

/// The replacement's purge must not overtake a predecessor whose hand-off is
/// still delivering: admitted first, the RIB would discard it for having no
/// retention owner and the predecessor's restart end would then retain rows
/// nobody can end. The wait survives the actor's exit.
#[tokio::test(start_paused = true)]
async fn a_replacement_purge_waits_for_the_predecessor_delivery() {
    let (mut rib, mut session, _peer) = session_with_one_route(Retention::Gr, false).await;
    let rib_peer = session.rib_peer();
    tcp_fails(&mut session).await;
    rib.release().await;
    assert_eq!(rib.retained_stale(rib_peer).await, 1);

    // A predecessor hand-off still open, as a replacement actor inherits it.
    let prior = session.established.registration().hold_tail();
    let (command, mut purged) = replacement_shutdown();
    let _ = session.handle_command(command).await;
    assert!(
        purged.try_recv().is_ok(),
        "the actor reports the purge before stopping"
    );
    drop(session);
    rib.release().await;
    assert!(
        !rib.ends.contains(&("PeerDown", 1)),
        "the purge waits for the predecessor's delivery"
    );

    prior.release().await;
    rib.release().await;
    assert_eq!(
        rib.ends.last(),
        Some(&("PeerDown", 1)),
        "the purge is delivered after the predecessor"
    );
    assert_eq!(rib.retained_stale(rib_peer).await, 0);
    assert_eq!(rib.loc_rib_count().await, 0);
}

/// The replacement begins detaching an actor that holds an earlier
/// connection's retention, and the actor reaches Established before the
/// replacement stop is handled. The stop's own teardown creates new
/// retention; ending the earlier one must not touch it, and the replacement
/// inherits the new state.
#[tokio::test(start_paused = true)]
async fn a_replacement_shutdown_keeps_retention_its_established_stop_creates() {
    let (mut rib, mut session, _peer) = session_with_one_route(Retention::Gr, false).await;
    let rib_peer = session.rib_peer();
    tcp_fails(&mut session).await;
    rib.release().await;
    assert_eq!(
        rib.retained_stale(rib_peer).await,
        1,
        "the earlier connection left a retained row"
    );

    // The actor establishes before the replacement stop is handled.
    let (client, _peer) = connected_stream_pair().await;
    session.test_install_stream(client);
    let _ = session.handle_command(PeerCommand::Start).await;
    session
        .drive_fsm(Event::OpenReceived(rustbgpd_wire::OpenMessage {
            version: 4,
            my_as: 65002,
            hold_time: 90,
            bgp_identifier: Ipv4Addr::new(10, 0, 0, 2),
            capabilities: vec![
                Capability::MultiProtocol {
                    afi: Afi::Ipv4,
                    safi: Safi::Unicast,
                },
                Capability::FourOctetAs { asn: 65002 },
            ],
        }))
        .await;
    session.drive_fsm(Event::KeepaliveReceived).await;
    assert_eq!(session.fsm.state(), SessionState::Established);
    retain(&mut session, Retention::Gr, true);
    receive(&mut session, first());
    session.process_read_buffer().await;
    rib.release().await;
    assert_eq!(
        rib.loc_rib_count().await,
        1,
        "the new connection installed its row"
    );
    let mark = rib.ends.len();

    let (command, mut purged) = replacement_shutdown();
    let _ = session.handle_command(command).await;
    assert!(
        purged.try_recv().is_ok(),
        "the actor reports the purge before stopping"
    );
    rib.release().await;
    assert_eq!(session.fsm.state(), SessionState::Idle);
    assert_eq!(
        &rib.ends[mark..],
        &[("PeerGracefulRestart", 1)],
        "only the stop's own Established teardown ends the session"
    );
    assert_eq!(
        rib.retained_stale(rib_peer).await,
        1,
        "the retention this stop created survives the replacement purge"
    );
    assert_eq!(rib.loc_rib_count().await, 1);
    assert_eq!(
        session
            .gr_retained_connection
            .get()
            .map(|retained| retained.session_id),
        Some(1),
        "the replacement inherits the retention owner"
    );
}

/// Drive a fresh connection to `state` with Graceful Restart configured; the
/// N bit is negotiated when the peer's OPEN arrives. Returns the peer end.
async fn replacement_stop_peer(state: SessionState) -> (PeerSession, TcpStream) {
    let (mut session, _rib_rx) = make_test_session_with_rib(65001, 65002);
    session.config.peer.graceful_restart = true;
    session.fsm = rustbgpd_fsm::Session::new(session.config.peer.clone());
    let (client, peer) = connected_stream_pair().await;
    session.test_install_stream(client);
    session.drive_fsm(Event::ManualStart).await;
    assert_eq!(session.fsm.state(), SessionState::OpenSent);
    if state == SessionState::OpenConfirm {
        session
            .drive_fsm(Event::OpenReceived(notification_gr_open(false)))
            .await;
        assert_eq!(session.fsm.state(), SessionState::OpenConfirm);
    }
    (session, peer)
}

/// A replacement that disables the peer stops like a final `Stop` in every
/// state, not only Established: in OpenSent/OpenConfirm the FSM stop is what
/// sends the Cease before TCP closes, and under the N bit it is a Hard Reset
/// (RFC 8538 §5.1) so a Notification-GR helper does not keep our routes.
/// Mutation-red: dropping the `hard_reset` term from the guard closes TCP
/// with no NOTIFICATION, and the peer read fails at EOF.
#[tokio::test(start_paused = true)]
async fn a_disabling_replacement_outside_established_sends_its_cease() {
    let communication = rustbgpd_wire::notification::encode_shutdown_communication("disabled");
    for state in [SessionState::OpenSent, SessionState::OpenConfirm] {
        let (mut session, mut peer) = replacement_stop_peer(state).await;
        let (purged, mut receipt) = oneshot::channel();
        assert_eq!(
            session
                .handle_command(PeerCommand::ShutdownForReplacement {
                    reason: Some(communication.clone()),
                    hard_reset: true,
                    purged,
                })
                .await,
            ControlFlow::Break(()),
            "{state:?}: the replacement command ends the actor"
        );
        assert!(
            receipt.try_recv().is_ok(),
            "{state:?}: the actor reports the replacement purge before stopping"
        );

        let wire = read_until_notification(&mut peer).await;
        assert_eq!(wire.code, NotificationCode::Cease);
        let (subcode, data) = if state == SessionState::OpenConfirm {
            let mut data = vec![
                NotificationCode::Cease.as_u8(),
                cease_subcode::ADMINISTRATIVE_SHUTDOWN,
            ];
            data.extend_from_slice(&communication);
            (cease_subcode::HARD_RESET, data)
        } else {
            (
                cease_subcode::ADMINISTRATIVE_SHUTDOWN,
                communication.to_vec(),
            )
        };
        assert_eq!(wire.subcode, subcode, "{state:?}: wire subcode");
        assert_eq!(wire.data.as_ref(), data.as_slice(), "{state:?}: wire data");
        assert_eq!(session.fsm.state(), SessionState::Idle);
    }
}

/// Guard: every teardown that is not an administrative reset or a final stop
/// keeps its retention under the N bit: a TCP loss, a hold-timer expiry, a
/// graceful NOTIFICATION from the peer, a stop for a peer expected back (a
/// dynamic peer bounced onto new configuration) with or without a Cease/8
/// raised by its close drain, and the shutdown that daemon shutdown and a
/// changed peer's delete-then-re-add send. Those last ones send a plain
/// Cease/Administrative Shutdown.
#[tokio::test(start_paused = true)]
async fn other_teardowns_still_retain_under_notification_gr() {
    let causes = [
        "tcp loss",
        "hold timer",
        "peer notification",
        "reconnect stop",
        "reconnect stop drain",
        "shutdown",
    ];
    let mut got = Vec::new();
    for cause in causes {
        let (mut rib, mut session, mut peer) = session_with_one_route(Retention::Gr, true).await;
        let rib_peer = session.rib_peer();
        match cause {
            "tcp loss" => tcp_fails(&mut session).await,
            "hold timer" => session.drive_fsm(Event::HoldTimerExpires).await,
            "peer notification" => {
                session
                    .drive_fsm(Event::NotificationReceived(NotificationMessage::new(
                        NotificationCode::Cease,
                        cease_subcode::OUT_OF_RESOURCES,
                        Bytes::new(),
                    )))
                    .await;
            }
            "reconnect stop" => {
                let _ = session
                    .handle_command(PeerCommand::StopForReconnect { reason: None })
                    .await;
            }
            "reconnect stop drain" => {
                queue_unadmittable_update(&session).await;
                let _ = session
                    .handle_command(PeerCommand::StopForReconnect { reason: None })
                    .await;
            }
            _ => {
                let _ = session.handle_command(PeerCommand::Shutdown).await;
            }
        }
        rib.release().await;
        let wire = if matches!(cause, "reconnect stop" | "shutdown") {
            Some(read_until_notification(&mut peer).await.subcode)
        } else {
            None
        };
        got.push((
            cause,
            wire,
            rib.ends.clone(),
            rib.retained_stale(rib_peer).await,
        ));
    }
    assert_eq!(
        got,
        causes
            .map(|cause| (
                cause,
                matches!(cause, "reconnect stop" | "shutdown")
                    .then_some(cease_subcode::ADMINISTRATIVE_SHUTDOWN),
                vec![("PeerGracefulRestart", 1)],
                1
            ))
            .to_vec(),
        "(cause, wire Cease subcode, session ends, routes retained as stale)"
    );
}

/// A final stop marks only its own teardown as a Hard Reset. When the same
/// session is started and re-established afterwards, the shutdown that
/// daemon shutdown sends, and a stop for a peer expected back, still send a
/// plain Cease/Administrative Shutdown and retain the routes, for GR and LLGR.
/// Mutation-red: if `manual_stop` left the Hard Reset marking set, the later
/// shutdown sends a Hard Reset, queues `PeerDown`, and keeps nothing.
#[tokio::test(start_paused = true)]
async fn a_restarted_session_after_a_final_stop_keeps_graceful_teardowns() {
    let mut got = Vec::new();
    let mut want = Vec::new();
    for retention in [Retention::Gr, Retention::Llgr] {
        for command in ["shutdown", "reconnect stop"] {
            let (mut rib, mut session, mut peer) = session_with_one_route(retention, true).await;
            let rib_peer = session.rib_peer();
            let _ = session
                .handle_command(PeerCommand::Stop { reason: None })
                .await;
            rib.release().await;
            let stop_wire = read_until_notification(&mut peer).await.subcode;

            let (client, mut peer) = connected_stream_pair().await;
            session.test_install_stream(client);
            let _ = session.handle_command(PeerCommand::Start).await;
            session
                .drive_fsm(Event::OpenReceived(rustbgpd_wire::OpenMessage {
                    version: 4,
                    my_as: 65002,
                    hold_time: 90,
                    bgp_identifier: Ipv4Addr::new(10, 0, 0, 2),
                    capabilities: vec![
                        Capability::MultiProtocol {
                            afi: Afi::Ipv4,
                            safi: Safi::Unicast,
                        },
                        Capability::FourOctetAs { asn: 65002 },
                    ],
                }))
                .await;
            session.drive_fsm(Event::KeepaliveReceived).await;
            assert_eq!(session.fsm.state(), SessionState::Established);
            retain(&mut session, retention, true);
            receive(&mut session, first());
            session.process_read_buffer().await;
            rib.release().await;

            let command_sent = if command == "shutdown" {
                PeerCommand::Shutdown
            } else {
                PeerCommand::StopForReconnect { reason: None }
            };
            let _ = session.handle_command(command_sent).await;
            rib.release().await;
            got.push((
                retention,
                command,
                stop_wire,
                read_until_notification(&mut peer).await.subcode,
                rib.ends.clone(),
                rib.retained_stale(rib_peer).await,
                rib.loc_rib_count().await,
            ));
            want.push((
                retention,
                command,
                cease_subcode::HARD_RESET,
                cease_subcode::ADMINISTRATIVE_SHUTDOWN,
                vec![("PeerDown", 1), ("PeerGracefulRestart", 1)],
                1,
                1,
            ));
        }
    }
    assert_eq!(
        got, want,
        "(retention, command, final stop wire subcode, later wire subcode, session ends, \
         routes retained as stale, Loc-RIB routes)"
    );
}
