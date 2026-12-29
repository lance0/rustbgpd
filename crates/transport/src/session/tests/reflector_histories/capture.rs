use super::*;

/// The writer sends its own keepalives across GR and RTC deadlines. Use a
/// reserved refresh tuple on the bulk FIFO, behind every encoded slice.
pub(super) async fn flush(peer: &mut Peer, mut pending: Vec<Family>) -> Vec<Message> {
    let mut frames = Vec::new();
    if pending.is_empty() && peer.session.outbound_rx.is_empty() {
        return frames;
    }
    let mut ticks = 0;
    while !pending.is_empty() {
        let update = tokio::select! {
            update=peer.session.outbound_rx.recv()=>update.unwrap(),
            ()=async {for _ in 0..256 {tokio::task::yield_now().await;}}=>{
                ticks+=1;
                assert!(ticks<10,"{} incomplete {pending:?}",peer.session.peer_ip);
                tokio::time::advance(Duration::from_secs(1)).await;
                continue;
            },
        };
        pending.retain(|f| !update.end_of_rib.contains(f));
        peer.session.test_drain_outbound(update).await;
    }
    while let Ok(update) = peer.session.outbound_rx.try_recv() {
        peer.session.test_drain_outbound(update).await;
    }
    let fence = rustbgpd_wire::RouteRefreshMessage {
        afi_raw: u16::MAX,
        safi_raw: u8::MAX,
        subtype_raw: 0xfe,
        orf: None,
    };
    peer.session
        .enqueue_bulk(&Message::RouteRefresh(fence.clone()))
        .unwrap();
    loop {
        match read_single_bgp_message(&mut peer.wire).await {
            Message::RouteRefresh(rr) if rr == fence => return frames,
            Message::Keepalive => {}
            frame => frames.push(frame),
        }
    }
}
