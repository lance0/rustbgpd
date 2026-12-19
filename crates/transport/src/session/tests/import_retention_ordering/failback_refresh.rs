use super::basic_refresh::{assert_drop, resend};
use super::*;

/// A committed policy install with no manager refresh sent.
async fn deferred(rib: &mut GatedRib) -> (PeerSession, TcpStream) {
    let (mut session, peer) = session_with_one_retained_route(rib).await;
    Arc::make_mut(session.negotiated.as_mut().unwrap()).peer_enhanced_route_refresh = false;
    install_change(&mut session, Some(accept_chain())).await;
    let _ = session.gr_retained_connection.commit_import_claim();
    (session, peer)
}

fn assert_normal(message: &Message) {
    assert!(matches!(message, Message::RouteRefresh(rr)
        if rr.subtype() == RouteRefreshSubtype::Normal
        && rr.afi() == Some(Afi::Ipv4) && rr.safi() == Some(Safi::Unicast)));
}

async fn read_normal_refresh(peer: &mut TcpStream) {
    loop {
        match read_single_bgp_message(peer).await {
            msg @ Message::RouteRefresh(_) => return assert_normal(&msg),
            Message::Keepalive | Message::Open(_) => (),
            other => panic!("expected the RIB-initiated refresh, got {other:?}"),
        }
    }
}

fn route_refresh_sent(session: &PeerSession) -> Option<f64> {
    counter_samples(&session.metrics, "bgp_messages_sent_total")
        .into_iter()
        .find(|(labels, _)| {
            labels.get("peer").map(String::as_str) == Some(session.peer_label.as_str())
                && labels.get("type").map(String::as_str) == Some("route_refresh")
        })
        .map(|(_, value)| value)
}

/// Deliver the RIB manager's own failback envelope as the run loop would,
/// then let its deferred request reach the writer.
async fn deliver_rib_refresh(session: &mut PeerSession) {
    let update = refresh_all(session);
    session.handle_outbound_route_update(update).await;
    for _ in 0..8 {
        if session.pending_outbound.is_none() {
            return;
        }
        session.advance_pending_outbound();
    }
    panic!("the refresh envelope never drained");
}

/// Hold both lanes so the writer cannot take a queued request between sends.
fn hold_writer(
    session: &mut PeerSession,
) -> (mpsc::Receiver<Bytes>, mpsc::UnboundedReceiver<Bytes>) {
    session.writer_join.take().unwrap().abort();
    let (bulk, bulk_rx) = mpsc::channel(8);
    let (priority, priority_rx) = mpsc::unbounded_channel();
    session.writer_bulk_tx = Some(bulk);
    session.writer_priority_tx = Some(priority);
    session.writer_refresh_pending = Some(crate::session::writer::RefreshPending::default());
    (bulk_rx, priority_rx)
}

#[tokio::test(start_paused = true)]
async fn a_deferred_manager_claim_is_completed_by_the_rib_normal_refresh() {
    for (before, after) in [(false, true), (true, false), (false, false)] {
        let mut rib = GatedRib::spawn();
        let (mut session, mut peer) = deferred(&mut rib).await;
        if before {
            resend(&mut session).await;
        }
        deliver_rib_refresh(&mut session).await;
        read_normal_refresh(&mut peer).await;
        if after {
            resend(&mut session).await;
        }
        tokio::time::advance(Duration::from_secs(360)).await;
        assert_drop(session, &mut rib, after).await;
    }
}

#[tokio::test(start_paused = true)]
async fn a_command_and_failback_request_coalesce_into_one_frame() {
    let mut rib = GatedRib::spawn();
    let (mut session, _peer) = deferred(&mut rib).await;
    let (mut bulk, mut priority) = hold_writer(&mut session);
    session
        .send_route_refresh(Afi::Ipv4, Safi::Unicast)
        .unwrap();
    deliver_rib_refresh(&mut session).await;
    let mut frame = priority.try_recv().expect("one priority request");
    assert_normal(
        &rustbgpd_wire::decode_message(&mut frame, rustbgpd_wire::MAX_MESSAGE_LEN).unwrap(),
    );
    assert!(priority.try_recv().is_err());
    assert!(
        bulk.try_recv().is_err(),
        "no duplicate failback request on bulk"
    );
    assert_eq!(route_refresh_sent(&session), Some(1.0));
}

#[tokio::test(start_paused = true)]
async fn a_written_basic_receipt_keeps_the_next_failback_on_bulk() {
    let mut rib = GatedRib::spawn();
    let (mut session, mut peer) = deferred(&mut rib).await;
    deliver_rib_refresh(&mut session).await;
    read_normal_refresh(&mut peer).await;
    let (mut bulk, mut priority) = hold_writer(&mut session);
    deliver_rib_refresh(&mut session).await;
    let mut frame = bulk.try_recv().expect("already written: use the bulk lane");
    assert_normal(
        &rustbgpd_wire::decode_message(&mut frame, rustbgpd_wire::MAX_MESSAGE_LEN).unwrap(),
    );
    assert!(bulk.try_recv().is_err());
    assert!(priority.try_recv().is_err());
    assert_eq!(route_refresh_sent(&session), Some(2.0));
}
