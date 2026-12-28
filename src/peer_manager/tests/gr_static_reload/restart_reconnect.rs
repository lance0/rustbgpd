//! RFC 4724 §4.2: a peer that restarts without closing its old connection
//! reconnects while this side still sees the old session Established. With
//! Graceful Restart negotiated, the new connection's OPEN is read; if it
//! carries the capability, the old session ends as a transport failure and
//! the new one is kept. Assertions read the real RIB.

use super::refused_policy::{announce, until_held};
use super::*;

use tokio::io::AsyncReadExt;

mod import_commit;

/// [`graceful_open`] from a restarted peer: the Restart State bit is set.
fn restarting_open() -> OpenMessage {
    let mut open = graceful_open(SOURCE_ASN);
    for capability in &mut open.capabilities {
        if let Capability::GracefulRestart { restart_state, .. } = capability {
            *restart_state = true;
        }
    }
    open
}

/// [`graceful_open`] without any Graceful Restart capability.
fn plain_open() -> OpenMessage {
    let mut open = graceful_open(SOURCE_ASN);
    open.capabilities
        .retain(|capability| !matches!(capability, Capability::GracefulRestart { .. }));
    open
}

/// Accept a second connection from the source and hand it to the manager.
pub(super) async fn accept_reconnect(mgr: &mut PeerManager) -> TcpStream {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let connecting = tokio::spawn(async move { TcpStream::connect(addr).await.unwrap() });
    let (server, _) = listener.accept().await.unwrap();
    let client = connecting.await.unwrap();
    mgr.handle_inbound(server, sock(SOURCE), None, None).await;
    client
}

/// Reconnect while the first session is Established and answer the
/// candidate's OPEN with `open`. Returns once the manager has handled the
/// candidate's `OpenReceived`, with the new connection and the candidate's
/// session id.
async fn reconnect_with(mgr: &mut PeerManager, open: OpenMessage) -> (TcpStream, u64) {
    let mut client = accept_reconnect(mgr).await;
    let candidate = pending_reconnect(mgr);
    let notice = answer_open(mgr, &mut client, candidate, open).await;
    mgr.handle_session_notification(notice).await;
    (client, candidate)
}

/// The session id of the source's collision candidate.
fn pending_reconnect(mgr: &PeerManager) -> u64 {
    mgr.peers[&key(SOURCE)]
        .pending_inbound
        .as_ref()
        .map(|pending| pending.session_id)
        .expect("a graceful-restart peer's reconnect becomes a collision candidate")
}

/// Answer the candidate's OPEN with `open`. Returns the candidate's
/// `OpenReceived`, which the manager has not handled yet.
async fn answer_open(
    mgr: &mut PeerManager,
    client: &mut TcpStream,
    candidate: u64,
    open: OpenMessage,
) -> SessionNotification {
    let mut buf = BytesMut::new();
    assert!(matches!(
        tokio::time::timeout(Duration::from_secs(5), read_bgp_message(client, &mut buf))
            .await
            .expect("the candidate sends its OPEN"),
        Message::Open(_)
    ));
    send_bgp_message(client, &Message::Open(open)).await;
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let notice = mgr
                .session_notify_rx
                .recv()
                .await
                .expect("the session notification channel stays open");
            if matches!(
                &notice,
                SessionNotification::OpenReceived { session_id, .. } if *session_id == candidate
            ) {
                return notice;
            }
            mgr.handle_session_notification(notice).await;
        }
    })
    .await
    .expect("the candidate reports the peer's OPEN")
}

/// Read `stream` to its end. Returns the BGP messages that arrived first,
/// so a caller can tell a silent close from a NOTIFICATION.
async fn read_to_close(stream: &mut TcpStream) -> Vec<Message> {
    let mut buf = BytesMut::new();
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            match stream.read_buf(&mut buf).await {
                Ok(0) | Err(_) => return,
                Ok(_) => {}
            }
        }
    })
    .await
    .expect("the connection closes");
    let mut messages = Vec::new();
    while let Ok(Some(len)) = peek_message_length(&buf, rustbgpd_wire::MAX_MESSAGE_LEN) {
        let len = usize::from(len);
        if buf.len() < len {
            break;
        }
        let mut frame = buf.split_to(len).freeze();
        messages.push(decode_message(&mut frame, rustbgpd_wire::MAX_MESSAGE_LEN).unwrap());
    }
    messages
}

pub(super) fn end_of_rib() -> Message {
    Message::Update(UpdateMessage::build(
        &[],
        &[],
        &[],
        true,
        false,
        Ipv4UnicastMode::Body,
    ))
}

/// The restart timer the RIB armed lies within the peer's advertised
/// Restart Time (120 s in [`graceful_open`]).
fn assert_restart_timer(retention: &PeerRetention) {
    let remaining = retention
        .next_deadline
        .expect("the RIB arms the restart timer")
        .saturating_duration_since(tokio::time::Instant::now());
    assert!(
        remaining > Duration::from_secs(100) && remaining <= Duration::from_secs(120),
        "restart timer {remaining:?}"
    );
}

#[tokio::test]
async fn graceful_restart_reconnect_replaces_the_established_session() {
    let (mut fixture, mut old) =
        established_source(make_config(SOURCE, SOURCE_ASN), graceful_open(SOURCE_ASN)).await;
    let old_session = fixture.mgr.peers[&key(SOURCE)].session_id();

    let (mut new, candidate) = reconnect_with(&mut fixture.mgr, restarting_open()).await;

    assert_eq!(
        fixture.mgr.peers[&key(SOURCE)].session_id(),
        candidate,
        "the new connection is retained"
    );
    assert!(fixture.mgr.peers[&key(SOURCE)].pending_inbound.is_none());
    let sent = read_to_close(&mut old).await;
    assert!(
        !sent.iter().any(|m| matches!(m, Message::Notification(_))),
        "the old connection closes without a NOTIFICATION: {sent:?}"
    );
    let retention = await_retention(&fixture.rib_tx, fixture.source_peer, 1).await;
    assert_restart_timer(&retention);
    assert_eq!(loc_rib_count(&fixture.rib_tx).await, 1);

    // The new session completes the restart: it establishes, re-announces
    // the route and ends its table, which clears the stale mark.
    let mut buf = BytesMut::new();
    assert!(matches!(
        tokio::time::timeout(Duration::from_secs(5), read_bgp_message(&mut new, &mut buf))
            .await
            .expect("the promoted candidate sends its KEEPALIVE"),
        Message::Keepalive
    ));
    send_bgp_message(&mut new, &Message::Keepalive).await;
    await_source_established(&mut fixture.mgr).await;
    assert_eq!(fixture.mgr.peers[&key(SOURCE)].session_id(), candidate);
    assert_eq!(
        peer_retention(&fixture.rib_tx, fixture.source_peer)
            .await
            .stale_routes,
        1,
        "the routes stay stale until the new session's End-of-RIB"
    );
    send_bgp_message(&mut new, &peer_update([198, 51, 100, 0], None)).await;
    send_bgp_message(&mut new, &end_of_rib()).await;
    await_retention(&fixture.rib_tx, fixture.source_peer, 0).await;
    await_loc_rib_count(&fixture.rib_tx, 1).await;
    fixture.observer.drain();
    assert!(
        !fixture.observer.withdrawn.contains(&prefix()),
        "the receiver never loses the route"
    );
    assert_ne!(old_session, candidate);
    fixture.rib_task.abort();
    assert_session_rows(&mut fixture.mgr, 2).await;
}

/// The peer restarted, connected again, and lost that connection too before
/// its OPEN. Its next connection replaces the silent one, and the old session
/// ends only with the OPEN on it.
#[tokio::test]
async fn a_newer_reconnect_replaces_a_silent_one() {
    let (mut fixture, mut old) =
        established_source(make_config(SOURCE, SOURCE_ASN), graceful_open(SOURCE_ASN)).await;
    let mgr = &mut fixture.mgr;
    let old_session = mgr.peers[&key(SOURCE)].session_id();

    let mut silent = accept_reconnect(mgr).await;
    let silent_id = pending_reconnect(mgr);
    let mut new = accept_reconnect(mgr).await;
    let new_id = pending_reconnect(mgr);

    assert_ne!(new_id, silent_id, "the silent connection gives way");
    let mut buf = BytesMut::new();
    assert!(matches!(
        read_bgp_message(&mut silent, &mut buf).await,
        Message::Open(_)
    ));
    super::super::collision::expect_cease(&mut silent, &mut buf, 7, &[]).await;
    assert_eq!(mgr.peers[&key(SOURCE)].session_id(), old_session);
    assert!(mgr.peers[&key(SOURCE)].handle().is_established());
    assert_eq!(mgr.peer_key_for_session(silent_id), None);
    assert!(mgr.retiring_sessions.is_empty());
    let retention = peer_retention(&fixture.rib_tx, fixture.source_peer).await;
    assert_eq!(retention.stale_routes, 0);
    assert_eq!(loc_rib_count(&fixture.rib_tx).await, 1);

    let notice = answer_open(mgr, &mut new, new_id, restarting_open()).await;
    assert_eq!(mgr.peers[&key(SOURCE)].session_id(), old_session);
    mgr.handle_session_notification(notice).await;
    assert_eq!(mgr.peers[&key(SOURCE)].session_id(), new_id);
    let sent = read_to_close(&mut old).await;
    assert!(
        !sent.iter().any(|m| matches!(m, Message::Notification(_))),
        "the old connection closes without a NOTIFICATION: {sent:?}"
    );
    let retention = await_retention(&fixture.rib_tx, fixture.source_peer, 1).await;
    assert_restart_timer(&retention);

    send_bgp_message(&mut new, &Message::Keepalive).await;
    await_source_established(&mut fixture.mgr).await;
    send_bgp_message(&mut new, &peer_update([198, 51, 100, 0], None)).await;
    send_bgp_message(&mut new, &end_of_rib()).await;
    await_retention(&fixture.rib_tx, fixture.source_peer, 0).await;
    await_loc_rib_count(&fixture.rib_tx, 1).await;
    fixture.observer.drain();
    assert!(!fixture.observer.withdrawn.contains(&prefix()));
    fixture.rib_task.abort();
    assert_session_rows(&mut fixture.mgr, 2).await;
}

/// The peer closed its silent connection and connected again at once. The
/// candidate has seen the close, and the manager has yet to handle that. The
/// newer connection takes its place.
#[tokio::test]
async fn a_newer_reconnect_replaces_one_that_just_ended() {
    let (mut fixture, _old) =
        established_source(make_config(SOURCE, SOURCE_ASN), graceful_open(SOURCE_ASN)).await;
    let mgr = &mut fixture.mgr;
    let first = accept_reconnect(mgr).await;
    let first_id = pending_reconnect(mgr);
    let commands = mgr.peers[&key(SOURCE)]
        .pending_inbound
        .as_ref()
        .unwrap()
        .handle
        .commands_sender();
    drop(first);
    tokio::time::timeout(Duration::from_secs(10), async {
        while PeerHandle::query_state_with(commands.clone(), Duration::from_secs(1))
            .await
            .is_none_or(|state| state.fsm_state != SessionState::Idle)
        {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the candidate sees its connection close");

    let _newer = accept_reconnect(mgr).await;

    assert_ne!(pending_reconnect(mgr), first_id);
    assert!(mgr.peers[&key(SOURCE)].handle().is_established());
    assert_eq!(mgr.peer_key_for_session(first_id), None);
    fixture.rib_task.abort();
}

/// The candidate has the peer's OPEN, and the manager has yet to handle it.
/// A newer connection does not replace it, and the OPEN then ends the old
/// session.
#[tokio::test]
async fn a_newer_reconnect_does_not_replace_one_with_a_waiting_open() {
    let (mut fixture, _old) =
        established_source(make_config(SOURCE, SOURCE_ASN), graceful_open(SOURCE_ASN)).await;
    let mgr = &mut fixture.mgr;
    let mut first = accept_reconnect(mgr).await;
    let first_id = pending_reconnect(mgr);
    let notice = answer_open(mgr, &mut first, first_id, restarting_open()).await;

    let mut newer = accept_reconnect(mgr).await;

    assert_eq!(pending_reconnect(mgr), first_id);
    assert_eq!(read_to_close(&mut newer).await, []);
    mgr.handle_session_notification(notice).await;
    assert_eq!(mgr.peers[&key(SOURCE)].session_id(), first_id);
    await_retention(&fixture.rib_tx, fixture.source_peer, 1).await;
    send_bgp_message(&mut first, &Message::Keepalive).await;
    await_source_established(&mut fixture.mgr).await;
    fixture.rib_task.abort();
}

/// A candidate that does not say whether it has an OPEN stays, and the accept
/// waits for one state query only.
#[tokio::test]
async fn a_reconnect_that_does_not_answer_is_not_replaced() {
    let (mut fixture, _old) =
        established_source(make_config(SOURCE, SOURCE_ASN), graceful_open(SOURCE_ASN)).await;
    let mgr = &mut fixture.mgr;
    let mut first = accept_reconnect(mgr).await;
    let first_id = pending_reconnect(mgr);
    // Its OPEN shows that the candidate has taken its start command.
    assert!(matches!(
        read_bgp_message(&mut first, &mut BytesMut::new()).await,
        Message::Open(_)
    ));
    let commands = mgr.peers[&key(SOURCE)]
        .pending_inbound
        .as_ref()
        .unwrap()
        .handle
        .commands_sender();
    let _held = commands.try_reserve_many(commands.max_capacity()).unwrap();
    let (server, mut newer) = super::super::inbound_admission::localhost_inbound_stream().await;

    tokio::time::pause();
    let started = tokio::time::Instant::now();
    mgr.handle_inbound(server, sock(SOURCE), None, None).await;
    let waited = started.elapsed();
    tokio::time::resume();

    assert!(
        waited < 2 * super::super::super::PEER_QUERY_TIMEOUT,
        "{waited:?}"
    );
    assert_eq!(pending_reconnect(mgr), first_id);
    assert_eq!(read_to_close(&mut newer).await, []);
    assert!(mgr.peers[&key(SOURCE)].handle().is_established());
    fixture.rib_task.abort();
}

/// Closing the silent candidate handles the neighbor's waiting notices. A
/// prefix-limit breach among them disables the neighbor, so the newer
/// connection is closed too.
#[tokio::test]
async fn a_limit_breach_behind_a_silent_reconnect_refuses_the_newer_one() {
    let (mut fixture, _old) =
        established_source(make_config(SOURCE, SOURCE_ASN), graceful_open(SOURCE_ASN)).await;
    let mgr = &mut fixture.mgr;
    let _silent = accept_reconnect(mgr).await;
    pending_reconnect(mgr);
    mgr.session_notify_tx
        .send(SessionNotification::MaxPrefixExceeded {
            session_id: mgr.peers[&key(SOURCE)].session_id(),
            role: rustbgpd_transport::SessionRole::Primary,
            peer_addr: SOURCE,
            count: 501,
            bound: 500,
            family: Some((Afi::Ipv4, Safi::Unicast)),
            received: false,
            path_limit: false,
        })
        .unwrap();

    let mut newer = accept_reconnect(mgr).await;

    assert!(!mgr.peers[&key(SOURCE)].enabled);
    assert!(mgr.peers[&key(SOURCE)].pending_inbound.is_none());
    assert_eq!(read_to_close(&mut newer).await, []);
    fixture.rib_task.abort();
}

/// `sessions` establishments, each but the last followed by its one loss.
pub(super) async fn assert_session_rows(mgr: &mut PeerManager, sessions: usize) {
    use rustbgpd_api::peer_types::SessionLifecycleEventType::{Established, Lost};
    mgr.drain_ready_session_lifecycle_notifications();
    let kinds = BTreeSet::from([Established, Lost]);
    let rows = query_session_event_history(mgr, Some(SOURCE), kinds, 0).await;
    let types: Vec<_> = rows.iter().map(|row| row.event_type).collect();
    let mut expected = [Established, Lost].repeat(sessions);
    expected.pop();
    assert_eq!(types, expected, "{rows:?}");
}

/// A changed setting rebuilds the neighbor. The old session's loss is in the
/// history once, before the new session's establishment.
#[tokio::test]
async fn a_rebuilt_neighbor_reports_one_loss_before_its_new_session() {
    let config = make_config(SOURCE, SOURCE_ASN);
    let (mut fixture, _old) = established_source(config.clone(), plain_open()).await;

    let mut changed = config;
    changed.hold_time = Some(60);
    let outcome = fixture
        .mgr
        .reconcile_peers(Vec::new(), Vec::new(), vec![changed])
        .await;
    assert!(outcome.failures.is_empty(), "{:?}", outcome.failures);
    let _new = establish_source_with(&mut fixture.mgr, plain_open()).await;

    fixture.rib_task.abort();
    assert_session_rows(&mut fixture.mgr, 2).await;
}

/// RFC 9494 §4.1: a peer that lists no family for the ordinary phase still
/// has its routes kept, so its reconnect ends the old session too. The routes
/// start in the long-lived phase, for the 300 s the peer gave them.
#[tokio::test]
async fn long_lived_only_reconnect_replaces_the_established_session() {
    let mut config = make_config(SOURCE, SOURCE_ASN);
    config.llgr_stale_time = 3600;
    let open = graceful_open_llgr(SOURCE_ASN);
    let (mut fixture, mut old) = established_source(config, open.clone()).await;

    let (mut new, candidate) = reconnect_with(&mut fixture.mgr, open).await;

    assert_eq!(
        fixture.mgr.peers[&key(SOURCE)].session_id(),
        candidate,
        "the new connection is retained"
    );
    let sent = read_to_close(&mut old).await;
    assert!(
        !sent.iter().any(|m| matches!(m, Message::Notification(_))),
        "the old connection closes without a NOTIFICATION: {sent:?}"
    );
    let retention = await_retention(&fixture.rib_tx, fixture.source_peer, 1).await;
    let remaining = retention
        .next_deadline
        .expect("the RIB arms the long-lived timer")
        .saturating_duration_since(tokio::time::Instant::now());
    assert!(
        remaining > Duration::from_secs(280) && remaining <= Duration::from_secs(300),
        "long-lived timer {remaining:?}"
    );
    assert_eq!(loc_rib_count(&fixture.rib_tx).await, 1);

    send_bgp_message(&mut new, &Message::Keepalive).await;
    await_source_established(&mut fixture.mgr).await;
    send_bgp_message(&mut new, &peer_update([198, 51, 100, 0], None)).await;
    send_bgp_message(&mut new, &end_of_rib()).await;
    await_retention(&fixture.rib_tx, fixture.source_peer, 0).await;
    await_loc_rib_count(&fixture.rib_tx, 1).await;
    fixture.rib_task.abort();
}

/// RFC 9494 §4.2: the peer restarts again before its End-of-RIB. The routes
/// that it has not sent again stay, and the long-lived timer runs on.
#[tokio::test]
async fn second_long_lived_only_reconnect_keeps_the_routes_and_their_timer() {
    let mut config = make_config(SOURCE, SOURCE_ASN);
    config.llgr_stale_time = 3600;
    let open = graceful_open_llgr(SOURCE_ASN);
    let (mut fixture, _old) = established_source(config, open.clone()).await;
    let (mut second, _) = reconnect_with(&mut fixture.mgr, open.clone()).await;
    let first = await_retention(&fixture.rib_tx, fixture.source_peer, 1).await;
    send_bgp_message(&mut second, &Message::Keepalive).await;
    await_source_established(&mut fixture.mgr).await;

    let (mut third, candidate) = reconnect_with(&mut fixture.mgr, open).await;

    assert_eq!(fixture.mgr.peers[&key(SOURCE)].session_id(), candidate);
    read_to_close(&mut second).await;
    send_bgp_message(&mut third, &Message::Keepalive).await;
    await_source_established(&mut fixture.mgr).await;
    let retention = await_retention(&fixture.rib_tx, fixture.source_peer, 1).await;
    assert_eq!(retention.next_deadline, first.next_deadline);
    assert_eq!(loc_rib_count(&fixture.rib_tx).await, 1);

    send_bgp_message(&mut third, &end_of_rib()).await;
    await_loc_rib_count(&fixture.rib_tx, 0).await;
    fixture.rib_task.abort();
}

/// The RIB keeps nothing of a family with a Long-Lived Stale Time of zero. A
/// peer that lists the family twice gets the shorter time.
#[tokio::test]
async fn long_lived_only_reconnect_is_refused_when_the_peer_gives_no_time() {
    for times in [&[0][..], &[0, 300], &[300, 0]] {
        let mut config = make_config(SOURCE, SOURCE_ASN);
        config.llgr_stale_time = 3600;
        let mut open = graceful_open_llgr(SOURCE_ASN);
        for capability in &mut open.capabilities {
            if let Capability::LongLivedGracefulRestart(families) = capability {
                *families = times
                    .iter()
                    .map(|&stale_time| rustbgpd_wire::LlgrFamily {
                        stale_time,
                        ..families[0]
                    })
                    .collect();
            }
        }
        let (mut fixture, _old) = established_source(config, open).await;
        let session = fixture.mgr.peers[&key(SOURCE)].session_id();

        let mut new = accept_reconnect(&mut fixture.mgr).await;

        assert!(
            fixture.mgr.peers[&key(SOURCE)].pending_inbound.is_none(),
            "{times:?}"
        );
        assert_eq!(read_to_close(&mut new).await, []);
        assert_eq!(fixture.mgr.peers[&key(SOURCE)].session_id(), session);
        assert_eq!(loc_rib_count(&fixture.rib_tx).await, 1);
        fixture.rib_task.abort();
    }
}

/// With long-lived restart, or the whole helper, off on this side, nothing of
/// that peer would be kept: the old session stays and the new connection is
/// closed at accept.
#[tokio::test]
async fn long_lived_only_reconnect_is_refused_when_it_is_off_on_this_side() {
    for (graceful_restart, llgr_stale_time) in [(true, 0), (false, 3600)] {
        let mut config = make_config(SOURCE, SOURCE_ASN);
        config.graceful_restart = graceful_restart;
        config.llgr_stale_time = llgr_stale_time;
        let (mut fixture, _old) = established_source(config, graceful_open_llgr(SOURCE_ASN)).await;
        let session = fixture.mgr.peers[&key(SOURCE)].session_id();

        let mut new = accept_reconnect(&mut fixture.mgr).await;

        assert_eq!(read_to_close(&mut new).await, []);
        assert_eq!(fixture.mgr.peers[&key(SOURCE)].session_id(), session);
        assert!(fixture.mgr.peers[&key(SOURCE)].pending_inbound.is_none());
        await_source_established(&mut fixture.mgr).await;
        fixture.rib_task.abort();
    }
}

/// The takeover's RIB outcome equals a lost connection's: the same rows held
/// stale under the same restart timer.
#[tokio::test]
async fn graceful_restart_reconnect_retains_routes_as_a_transport_failure_does() {
    let (mut lost, lost_source) =
        established_source(make_config(SOURCE, SOURCE_ASN), graceful_open(SOURCE_ASN)).await;
    drop_source_into_retention(&mut lost.mgr, &lost.rib_tx, lost.source_peer, lost_source).await;
    let by_failure = peer_retention(&lost.rib_tx, lost.source_peer).await;
    let by_failure_routes = loc_rib_count(&lost.rib_tx).await;
    lost.rib_task.abort();

    let (mut replaced, _old) =
        established_source(make_config(SOURCE, SOURCE_ASN), graceful_open(SOURCE_ASN)).await;
    let (_new, _) = reconnect_with(&mut replaced.mgr, restarting_open()).await;
    let by_takeover = await_retention(&replaced.rib_tx, replaced.source_peer, 1).await;

    assert_eq!(by_takeover.stale_routes, by_failure.stale_routes);
    assert_eq!(loc_rib_count(&replaced.rib_tx).await, by_failure_routes);
    assert_restart_timer(&by_failure);
    assert_restart_timer(&by_takeover);
    replaced.rib_task.abort();
}

/// After the commit point, a new connection that fails before it
/// establishes leaves an ordinary graceful restart: the rows stay stale
/// under the old session's restart timer.
#[tokio::test]
async fn a_failed_reconnect_after_takeover_leaves_the_restart_timer_running() {
    let (mut fixture, _old) =
        established_source(make_config(SOURCE, SOURCE_ASN), graceful_open(SOURCE_ASN)).await;
    let (new, candidate) = reconnect_with(&mut fixture.mgr, restarting_open()).await;
    await_retention(&fixture.rib_tx, fixture.source_peer, 1).await;

    drop(new);
    await_back_to_idle(&mut fixture.mgr, candidate).await;

    let retention = peer_retention(&fixture.rib_tx, fixture.source_peer).await;
    assert_eq!(retention.stale_routes, 1);
    assert_restart_timer(&retention);
    assert_eq!(loc_rib_count(&fixture.rib_tx).await, 1);
    assert_eq!(fixture.mgr.peers[&key(SOURCE)].session_id(), candidate);
    fixture.rib_task.abort();
}

/// Control: an OPEN without the capability is a plain RFC 4271 §6.8
/// collision with an Established session, so the new connection is closed.
#[tokio::test]
async fn reconnect_without_graceful_restart_keeps_the_established_session() {
    let (mut fixture, _old) =
        established_source(make_config(SOURCE, SOURCE_ASN), graceful_open(SOURCE_ASN)).await;
    let old_session = fixture.mgr.peers[&key(SOURCE)].session_id();

    let (mut new, _) = reconnect_with(&mut fixture.mgr, plain_open()).await;

    let sent = read_to_close(&mut new).await;
    assert!(
        !sent.iter().any(|m| matches!(m, Message::Keepalive)),
        "the candidate never accepts the OPEN: {sent:?}"
    );
    assert_eq!(fixture.mgr.peers[&key(SOURCE)].session_id(), old_session);
    assert!(fixture.mgr.peers[&key(SOURCE)].pending_inbound.is_none());
    await_source_established(&mut fixture.mgr).await;
    assert_eq!(
        peer_retention(&fixture.rib_tx, fixture.source_peer)
            .await
            .stale_routes,
        0
    );
    assert_eq!(loc_rib_count(&fixture.rib_tx).await, 1);
    fixture.rib_task.abort();
}

/// Control: without Graceful Restart on the Established session, a new
/// connection is dropped before its OPEN is read, as before.
#[tokio::test]
async fn non_graceful_restart_session_drops_a_reconnect_before_its_open() {
    let (mut fixture, _old) =
        established_source(make_config(SOURCE, SOURCE_ASN), plain_open()).await;
    let old_session = fixture.mgr.peers[&key(SOURCE)].session_id();

    let mut new = accept_reconnect(&mut fixture.mgr).await;

    assert!(fixture.mgr.peers[&key(SOURCE)].pending_inbound.is_none());
    assert_eq!(
        read_to_close(&mut new).await.len(),
        0,
        "no session ever speaks on the dropped connection"
    );
    assert_eq!(fixture.mgr.peers[&key(SOURCE)].session_id(), old_session);
    await_source_established(&mut fixture.mgr).await;
    assert_eq!(loc_rib_count(&fixture.rib_tx).await, 1);
    fixture.rib_task.abort();
}

/// Hold all session command slots. A duplicate connection must lose to the
/// published non-GR Established state without even trying a state query.
#[tokio::test]
async fn wedged_established_peer_refuses_reconnects_without_a_query() {
    assert_immediate_refusal(make_config(SOURCE, SOURCE_ASN), plain_open()).await;
}

#[tokio::test]
async fn local_gr_disabled_refuses_a_gr_peers_reconnect_without_a_query() {
    let mut config = make_config(SOURCE, SOURCE_ASN);
    config.graceful_restart = false;
    assert_immediate_refusal(config, graceful_open(SOURCE_ASN)).await;
}

async fn assert_immediate_refusal(config: PeerManagerNeighborConfig, open: OpenMessage) {
    let (mut fixture, _old) = established_source(config, open).await;
    let mgr = &mut fixture.mgr;
    let primary = mgr.peers[&key(SOURCE)].handle();
    assert!(primary.is_established());
    let commands = primary.commands_sender();
    let _held = commands.try_reserve_many(commands.max_capacity()).unwrap();
    for _ in 0..32 {
        let (server, mut client) =
            super::super::inbound_admission::localhost_inbound_stream().await;
        let accept = mgr.handle_inbound(server, sock(SOURCE), None, None);
        tokio::pin!(accept);
        assert!(
            futures::poll!(accept.as_mut()).is_ready(),
            "the manager must not wait for a session command slot"
        );
        assert_eq!(read_to_close(&mut client).await.len(), 0);
    }
    assert!(mgr.peers[&key(SOURCE)].pending_inbound.is_none());
    assert!(mgr.peers[&key(SOURCE)].handle().is_established());
    fixture.rib_task.abort();
}

/// Control: the exception covers only a connection accepted while the old
/// session was already Established (RFC 4724 §5 amends the Established
/// state's Event 16/17). A candidate accepted while the primary was still
/// dialing keeps the RFC 4271 §6.8 rule, even when its OPEN carries the
/// capability and is resolved after the primary established.
#[tokio::test]
async fn a_candidate_accepted_before_the_primary_established_keeps_the_collision_rule() {
    let (mut mgr, _rib_tx, rib_task) = manager_with_rib();
    let listener = TcpListener::bind((SOURCE, 0)).await.unwrap();
    let (commands, _source_peer) = insert_dialing_source(&mut mgr, &listener);
    let primary = mgr.peers[&key(SOURCE)].session_id();
    commands.send(PeerCommand::Start).await.unwrap();

    let mut new = accept_reconnect(&mut mgr).await;
    let candidate = mgr.peers[&key(SOURCE)]
        .pending_inbound
        .as_ref()
        .map(|pending| pending.session_id)
        .expect("a reconnect beside a dialing primary becomes a collision candidate");
    let _dialed = dialed_handshake(&listener).await;
    await_dialed_established(&commands).await;

    let mut buf = BytesMut::new();
    assert!(matches!(
        tokio::time::timeout(Duration::from_secs(5), read_bgp_message(&mut new, &mut buf))
            .await
            .expect("the candidate sends its OPEN"),
        Message::Open(_)
    ));
    send_bgp_message(&mut new, &Message::Open(restarting_open())).await;
    // Resolve the candidate's OPEN against the now Established primary. The
    // primary's own OPEN notice is left unhandled, so the candidate's verdict
    // is the one under test.
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let notice = mgr
                .session_notify_rx
                .recv()
                .await
                .expect("the session notification channel stays open");
            match &notice {
                SessionNotification::OpenReceived { session_id, .. } if *session_id == primary => {}
                SessionNotification::OpenReceived { session_id, .. }
                    if *session_id == candidate =>
                {
                    mgr.handle_session_notification(notice).await;
                    return;
                }
                _ => mgr.handle_session_notification(notice).await,
            }
        }
    })
    .await
    .expect("the candidate reports the peer's OPEN");

    let sent = read_to_close(&mut new).await;
    assert!(
        !sent.iter().any(|m| matches!(m, Message::Keepalive)),
        "the candidate never accepts the OPEN: {sent:?}"
    );
    assert_eq!(mgr.peers[&key(SOURCE)].session_id(), primary);
    await_dialed_established(&commands).await;
    rib_task.abort();
}

/// A restarting peer reconnects while its old session's routes and restart
/// end still wait for fleet rows, and the new connection's session task
/// crashes before its OPEN. The second replacement follows that held end
/// too, so the old session's routes are retained as stale.
/// Red proof: without the crash replacement inheriting the registration, its
/// `PeerUp` is admitted while the rows are taken, the end is then discarded,
/// and no route is left. Without the retained connection, the refused version
/// at the end leaves the stale route in use.
#[tokio::test]
async fn crash_replacement_waits_for_an_earlier_sessions_held_restart_end() {
    crash_behind_a_held_restart_end(false, false).await;
}

/// The replacement is Established, but its `PeerUp` still waits for the held
/// end when it crashes too. The next session ends the old routes the same way,
/// for a refused version and for a disable.
/// Red proof: if the crashed session forgets the routes once Established, the
/// refused version leaves the stale route in use, and the disable all of them.
#[tokio::test]
async fn crash_before_the_peer_up_is_admitted_keeps_the_retained_state() {
    crash_behind_a_held_restart_end(true, false).await;
    crash_behind_a_held_restart_end(true, true).await;
}

async fn crash_behind_a_held_restart_end(crash_established: bool, disable: bool) {
    const BURST: u8 = 17;
    let (mgr, rib, rib_task) = manager_with_rib();
    let fleet = rustbgpd_rib::ingest_budget::FleetIngest::with_rows(32);
    let mut mgr = mgr.with_fleet_ingest(fleet.clone());
    mgr.add_peer(make_config(SOURCE, SOURCE_ASN), false)
        .await
        .unwrap();
    // Held input parks the socket, so the hold timer finds the closed one.
    let open = OpenMessage {
        hold_time: 3,
        ..graceful_open(SOURCE_ASN)
    };
    let (mut old, first) = establish_source_with(&mut mgr, open).await;
    let peer = mgr.rib_peer_of(&key(SOURCE));
    send_bgp_message(&mut old, &peer_update([198, 51, 100, 0], None)).await;
    await_loc_rib_count(&rib, 1).await;
    let others = fleet.acquire(32).await.unwrap();
    send_bgp_message(&mut old, &announce([203, 0, 113, 0], BURST)).await;
    until_held(&mgr, "fleet_budget").await;
    drop(old);
    await_back_to_idle(&mut mgr, first).await;

    let _second_connection = accept_reconnect(&mut mgr).await;
    let second = mgr.peers[&key(SOURCE)].session_id();
    assert_ne!(second, first);
    let listener = TcpListener::bind((SOURCE, 0)).await.unwrap();
    mgr.peers
        .get_mut(&key(SOURCE))
        .unwrap()
        .transport_config
        .remote_addr = listener.local_addr().unwrap();
    let mut last = crash(&mut mgr, second).await;
    let mut connection = dialed_handshake(&listener).await;
    await_dialed_established(&mgr.peers[&key(SOURCE)].handle().commands_sender()).await;
    let owner = |mgr: &PeerManager, session| {
        mgr.peers[&key(SOURCE)]
            .handle()
            .rib_registration_owner(session)
    };
    assert_eq!(
        owner(&mgr, last),
        Some(first),
        "the Established replacement still waits for the first session's end"
    );
    if crash_established {
        last = crash(&mut mgr, last).await;
        connection = dialed_handshake(&listener).await;
        if disable {
            mgr.disable_peer(key(SOURCE), None).await.unwrap();
            drop(others);
            await_retention(&rib, peer, 0).await;
            await_loc_rib_count(&rib, 0).await;
            rib_task.abort();
            return;
        }
        await_dialed_established(&mgr.peers[&key(SOURCE)].handle().commands_sender()).await;
        assert_eq!(owner(&mgr, last), Some(first));
    }

    drop(others);
    tokio::time::timeout(Duration::from_secs(5), async {
        while owner(&mgr, last) != Some(last) {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the replacement registers once the held end is delivered");
    let retained = mgr.peers[&key(SOURCE)].handle().retained_connection_state();
    assert_eq!(retained.take(), None, "nothing is left for a successor");
    let all = 1 + usize::from(BURST);
    assert_eq!(
        (
            loc_rib_count(&rib).await,
            peer_retention(&rib, peer).await.stale_routes
        ),
        (all, all),
        "(installed, stale)"
    );
    send_bgp_message(&mut connection, &super::crashed_replacement::looped_route()).await;
    await_loc_rib_count(&rib, all - 1).await;
    rib_task.abort();
}

/// Report a crash of `session`, the primary, and return its replacement.
async fn crash(mgr: &mut PeerManager, session: u64) -> u64 {
    mgr.handle_session_notification(SessionNotification::TaskExited {
        session_id: session,
        role: rustbgpd_transport::SessionRole::Primary,
        peer_addr: SOURCE,
        cause: "test crash".into(),
    })
    .await;
    let replacement = mgr.peers[&key(SOURCE)].session_id();
    assert_ne!(replacement, session);
    replacement
}

/// A `remote_asn = "external"` neighbor accepts any external AS on each
/// connection, so a restart from another one still replaces the session.
#[tokio::test]
async fn graceful_restart_reconnect_of_an_external_neighbor_may_change_its_as() {
    let mut config = make_config(SOURCE, 0);
    config.remote_asn_external = true;
    let (mut fixture, _old) = established_source(config, graceful_open(SOURCE_ASN)).await;

    let (_new, candidate) = reconnect_with(&mut fixture.mgr, graceful_open(SOURCE_ASN + 1)).await;

    assert_eq!(fixture.mgr.peers[&key(SOURCE)].session_id(), candidate);
    fixture.rib_task.abort();
}
