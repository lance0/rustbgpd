use super::*;
use crate::session::writer::refresh_write_gate::{self, Point};

async fn install_and_read_refresh(
    session: &mut PeerSession,
    peer: &mut TcpStream,
    policy: Option<PolicyChain>,
) {
    install_change(session, policy).await;
    session
        .send_route_refresh(Afi::Ipv4, Safi::Unicast)
        .unwrap();
    let _ = session.gr_retained_connection.commit_import_claim();
    read_refresh(peer).await;
}

/// Read until the peer sees the plain ROUTE-REFRESH the writer sends.
async fn read_refresh(peer: &mut TcpStream) {
    loop {
        match read_single_bgp_message(peer).await {
            Message::RouteRefresh(_) => return,
            Message::Keepalive | Message::Open(_) => (),
            other => panic!("expected the refresh, got {other:?}"),
        }
    }
}

/// FIFO barrier: queue a KEEPALIVE behind the writer's in-flight work and
/// read until it arrives, so the writer demonstrably advanced past the
/// receipt-bearing request's write.
async fn writer_caught_up(session: &mut PeerSession, peer: &mut TcpStream) {
    session.enqueue_priority(&Message::Keepalive).unwrap();
    read_refresh(peer).await; // Skip establishment traffic, not the barrier.
    assert!(matches!(
        read_single_bgp_message(peer).await,
        Message::Keepalive
    ));
}

async fn basic_session(rib: &mut GatedRib) -> (PeerSession, TcpStream) {
    let (mut session, mut peer) = session_with_one_retained_route(rib).await;
    Arc::make_mut(session.negotiated.as_mut().unwrap()).peer_enhanced_route_refresh = false;
    install_and_read_refresh(&mut session, &mut peer, Some(accept_chain())).await;
    (session, peer)
}

pub(super) async fn resend(session: &mut PeerSession) {
    receive(session, first());
    session.process_read_buffer().await;
}

/// Inspect the selected row and stale input after the session's ordered end,
/// not just the claim's view of whether the family still owes a replay.
pub(super) async fn assert_drop(mut session: PeerSession, rib: &mut GatedRib, retains: bool) {
    let peer = session.rib_peer();
    tcp_fails(&mut session).await;
    rib.release().await;
    let expected = usize::from(retains);
    assert_eq!(
        rib.loc_rib_count().await,
        expected,
        "selected row after disconnect"
    );
    assert_eq!(
        rib.retained_stale(peer).await,
        expected,
        "stale row after disconnect"
    );
}

#[tokio::test(start_paused = true)]
async fn basic_refresh_keeps_debt_for_one_minute_but_allows_retention_at_six() {
    for (minutes, retains) in [(1, false), (6, true)] {
        let mut rib = GatedRib::spawn();
        let (mut session, _peer) = basic_session(&mut rib).await;
        resend(&mut session).await;
        tokio::time::advance(Duration::from_secs(60 * minutes)).await;
        assert_drop(session, &mut rib, retains).await;
    }
}

#[tokio::test(start_paused = true)]
async fn a_second_install_restarts_the_basic_window() {
    let mut rib = GatedRib::spawn();
    let (mut session, mut peer) = basic_session(&mut rib).await;
    resend(&mut session).await;
    tokio::time::advance(Duration::from_secs(240)).await;
    install_and_read_refresh(&mut session, &mut peer, None).await;
    resend(&mut session).await;
    tokio::time::advance(Duration::from_secs(120)).await;
    assert_drop(session, &mut rib, false).await;
}

#[test]
fn a_silent_basic_family_keeps_its_debt_and_logs_once() {
    // The existing thread-local capture records the actual disconnect log.
    let logs = crate::session::tests::notification::capture_session_logs(|| {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .start_paused(true)
            .build()
            .unwrap()
            .block_on(async {
                let mut rib = GatedRib::spawn();
                let (mut session, _peer) = basic_session(&mut rib).await;
                tokio::time::advance(Duration::from_secs(360)).await;
                // An UPDATE after the window does not excuse silence inside it.
                resend(&mut session).await;
                assert_drop(session, &mut rib, false).await;
            });
    });
    let silent: Vec<_> = logs
        .iter()
        .filter(|fields| {
            fields
                .get("reason")
                .is_some_and(|reason| reason == "basic_refresh_silent")
        })
        .collect();
    assert_eq!(
        silent.len(),
        1,
        "one diagnostic for the silent family: {logs:?}"
    );
    assert_eq!(silent[0]["level"], "INFO");
    assert_eq!(silent[0]["afi"], "Ipv4");
    assert_eq!(silent[0]["safi"], "Unicast");
}

const WITHHELD: &str = "graceful restart withheld: the import policy changed and the peer's routes were not all replayed under it";

/// The `waiting` field of each withheld-restart line that `end` logs.
fn withheld(end: impl FnOnce()) -> Vec<String> {
    crate::session::tests::notification::capture_session_logs(end)
        .into_iter()
        .filter(|fields| {
            fields
                .get("message")
                .is_some_and(|message| message == WITHHELD)
        })
        .map(|fields| {
            assert_eq!(fields["level"], "INFO");
            assert_eq!(fields["reason"], "import_replay_owed");
            assert!(fields.contains_key("peer"));
            fields["waiting"].clone()
        })
        .collect()
}

/// Mutation-red: without the line in `finish_connection` the first case is
/// empty; logged for every end that retains nothing, the Hard Reset has one.
#[test]
fn a_withheld_restart_names_the_owed_replay_and_a_hard_reset_does_not() {
    for (hard_reset, minutes, expected) in [
        (
            false,
            1,
            vec!["ipv4_unicast: no Enhanced Route Refresh, so the wait lasts up to five minutes"],
        ),
        (false, 6, vec![]),
        (true, 1, vec![]),
    ] {
        let lines = withheld(|| {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .start_paused(true)
                .build()
                .unwrap()
                .block_on(async {
                    let mut rib = GatedRib::spawn();
                    let (mut session, _peer) = basic_session(&mut rib).await;
                    resend(&mut session).await;
                    tokio::time::advance(Duration::from_secs(60 * minutes)).await;
                    if hard_reset {
                        let reset = rustbgpd_wire::NotificationMessage::new(
                            NotificationCode::Cease,
                            cease_subcode::HARD_RESET,
                            Bytes::from_static(&[6, 2]),
                        );
                        session.read_buf.buf.extend_from_slice(
                            &rustbgpd_wire::encode_message(&Message::Notification(reset)).unwrap(),
                        );
                        session.process_read_buffer().await;
                        assert!(session.negotiated.is_none(), "the session ended");
                    }
                    assert_drop(session, &mut rib, minutes == 6).await;
                });
        });
        assert_eq!(lines, expected, "Hard Reset {hard_reset}, {minutes} min");
    }
}

/// Every state in which a family can owe its replay has words of its own.
#[tokio::test(start_paused = true)]
async fn a_withheld_restart_names_each_state_of_the_replay() {
    type Prepare = fn(&crate::handle::RetainedConnectionState);
    let unicast = (Afi::Ipv4, Safi::Unicast);
    let cases: [(Prepare, &str); 5] = [
        (|_| (), "replay not started"),
        (
            |cell| cell.begin_import_replay_window(Afi::Ipv4, Safi::Unicast),
            "Enhanced Route Refresh not finished",
        ),
        (
            |cell| cell.begin_local_import_replay(Afi::Ipv4, Safi::Unicast),
            "replay of kept routes not finished",
        ),
        (
            |cell| drop(cell.basic_refresh_receipt(Afi::Ipv4, Safi::Unicast)),
            "refresh request not sent",
        ),
        (
            |cell| {
                cell.basic_refresh_receipt(Afi::Ipv4, Safi::Unicast)
                    .unwrap()
                    .stamp_for_test();
            },
            "no UPDATE within five minutes of the refresh request",
        ),
    ];
    for (prepare, words) in cases {
        let cell = crate::handle::RetainedConnectionState::default();
        cell.arm_import_replay_debt([unicast]);
        prepare(&cell);
        let _ = cell.commit_import_claim();
        tokio::time::advance(rustbgpd_rib::ERR_REFRESH_TIMEOUT).await;
        let lines = withheld(|| {
            assert!(!cell.finish_connection(Some(retained()), "test", |_, _| true));
        });
        assert_eq!(lines, [format!("ipv4_unicast: {words}")]);
    }
}

#[tokio::test(start_paused = true)]
async fn activity_in_one_family_does_not_cover_rows_in_another() {
    for silent_family_has_rows in [true, false] {
        let cell = crate::handle::RetainedConnectionState::default();
        cell.arm_import_replay_debt([(Afi::Ipv4, Safi::Unicast), (Afi::Ipv6, Safi::Unicast)]);
        for afi in [Afi::Ipv4, Afi::Ipv6] {
            cell.basic_refresh_receipt(afi, Safi::Unicast)
                .unwrap()
                .stamp_for_test();
        }
        let _ = cell.commit_import_claim();
        cell.observe_basic_update(|afi, _| afi == Afi::Ipv4);
        tokio::time::advance(rustbgpd_rib::ERR_REFRESH_TIMEOUT).await;
        let may_retain = cell.finish_connection(Some(retained()), "test", |afi, _| {
            afi == Afi::Ipv4 || silent_family_has_rows
        });
        assert_eq!(may_retain, !silent_family_has_rows);
    }
}

/// The basic window starts when the request's write completes. An UPDATE the
/// peer sends after the write, while the writer is still held before it
/// advances, is inside the window: a drop past the window retains the rows.
///
/// Mutation-red: when the writer publishes its receipt only after the write
/// call returns, the UPDATE is processed with no window open, the family
/// reads silent at the drop, and the rows are withdrawn.
#[tokio::test(start_paused = true)]
async fn an_update_after_the_refresh_write_is_inside_the_basic_window() {
    let mut rib = GatedRib::spawn();
    let (mut session, mut peer) = session_with_one_retained_route(&mut rib).await;
    Arc::make_mut(session.negotiated.as_mut().unwrap()).peer_enhanced_route_refresh = false;

    install_change(&mut session, Some(accept_chain())).await;
    let (paused, release) = refresh_write_gate::arm(Point::After);
    session
        .send_route_refresh(Afi::Ipv4, Safi::Unicast)
        .unwrap();
    let _ = session.gr_retained_connection.commit_import_claim();
    // The writer took the request and completed its write; it is held there.
    tokio::time::timeout(Duration::from_secs(1), paused)
        .await
        .expect("the writer completes the refresh write")
        .expect("the writer holds after the write");
    resend(&mut session).await;
    release.send(()).unwrap();
    // The window start is published at the current (paused) instant before
    // the clock moves past it.
    writer_caught_up(&mut session, &mut peer).await;

    tokio::time::advance(Duration::from_secs(360)).await;
    assert_drop(session, &mut rib, true).await;
}

/// An UPDATE that arrives after the request is admitted but before it is
/// written is not evidence about the replay: the window has not opened, so
/// the family still reads silent and the rows go.
///
/// Mutation-red: crediting admission or the start of the write counts this
/// UPDATE even though it predates the request reaching the wire.
#[tokio::test(start_paused = true)]
async fn an_update_before_the_refresh_write_stays_outside_the_window() {
    let mut rib = GatedRib::spawn();
    let (mut session, mut peer) = session_with_one_retained_route(&mut rib).await;
    Arc::make_mut(session.negotiated.as_mut().unwrap()).peer_enhanced_route_refresh = false;

    install_change(&mut session, Some(accept_chain())).await;
    let (admitted, release) = refresh_write_gate::arm(Point::Before);
    session
        .send_route_refresh(Afi::Ipv4, Safi::Unicast)
        .unwrap();
    let _ = session.gr_retained_connection.commit_import_claim();
    tokio::time::timeout(Duration::from_secs(1), admitted)
        .await
        .expect("the writer takes the request")
        .expect("the writer holds before the write");
    // The request is admitted but not on the wire: no window is open yet.
    resend(&mut session).await;
    release.send(()).unwrap();
    writer_caught_up(&mut session, &mut peer).await;

    tokio::time::advance(Duration::from_secs(360)).await;
    assert_drop(session, &mut rib, false).await;
}

/// An UPDATE that predates the request is not evidence about the replay it
/// asks for: the family still reads silent at the drop and the rows go.
#[tokio::test(start_paused = true)]
async fn an_update_before_the_refresh_request_stays_outside_the_window() {
    let mut rib = GatedRib::spawn();
    let (mut session, mut peer) = session_with_one_retained_route(&mut rib).await;
    Arc::make_mut(session.negotiated.as_mut().unwrap()).peer_enhanced_route_refresh = false;

    // The install owes a replay; this UPDATE predates the request for it.
    install_change(&mut session, Some(accept_chain())).await;
    resend(&mut session).await;
    session
        .send_route_refresh(Afi::Ipv4, Safi::Unicast)
        .unwrap();
    let _ = session.gr_retained_connection.commit_import_claim();
    read_refresh(&mut peer).await;

    tokio::time::advance(Duration::from_secs(360)).await;
    assert_drop(session, &mut rib, false).await;
}
