//! A receiver catches up after its source withdraws nearly its entire table.
use std::collections::BTreeSet;

use super::*;
use rustbgpd_rib::{OutboundRouteUpdate, manager::BenchReplayEvent};

#[derive(Default)]
struct Received {
    table: BTreeMap<Ipv4Prefix, Vec<PathAttribute>>,
    withdrawn: BTreeSet<Ipv4Prefix>,
    only_announce: Option<Ipv4Prefix>,
}

// Decode the TCP stream through the last row or marker in this writer envelope.
async fn deliver(
    session: &mut PeerSession,
    wire: &mut TcpStream,
    page: OutboundRouteUpdate,
    state: &mut Received,
) -> usize {
    let rows = page.announce.len() + page.unicast_withdrawals().count();
    let markers = page.end_of_rib.len();
    let ((), seen_markers) = tokio::join!(session.test_drain_outbound(page), async {
        let (mut received, mut ends) = (0, 0);
        while received < rows || ends < markers {
            let Message::Update(update) = read_single_bgp_message(wire).await else {
                continue;
            };
            let parsed = update.parse(true, false, &[]).unwrap();
            if parsed.withdrawn.is_empty() && parsed.announced.is_empty() {
                assert!(
                    parsed.attributes.is_empty(),
                    "unexpected non-unicast UPDATE"
                );
                ends += 1;
            }
            received += parsed.announced.len() + parsed.withdrawn.len();
            for entry in parsed.withdrawn {
                assert!(
                    state.table.remove(&entry.prefix).is_some()
                        && state.withdrawn.insert(entry.prefix),
                    "unexpected withdrawal"
                );
            }
            for entry in parsed.announced {
                if let Some(allowed) = state.only_announce {
                    assert_eq!(
                        entry.prefix, allowed,
                        "unexpected announcement after withdrawal"
                    );
                }
                state.table.insert(entry.prefix, parsed.attributes.clone());
            }
        }
        assert_eq!((received, ends), (rows, markers));
        ends
    });
    seen_markers
}

async fn lagged_withdrawals(role: Option<BgpRole>) {
    let (tx, rx) = mpsc::channel(32);
    let (_queries, queries) = mpsc::channel(1);
    let (observe, mut events) = mpsc::unbounded_channel();
    let mut manager = rustbgpd_rib::RibManager::new(rx, queries, None, None, BgpMetrics::new())
        .with_bench_initial_replay_observer(move |_, _, event| observe.send(event).unwrap());
    let (mut session, mut wire, _, _commands) =
        establish_member(&tx, role, true, false, Changes::None, true).await;
    manager.bench_drain_primary_updates();
    manager.bench_complete_deferred_registrations();
    let mut state = Received::default();
    let initial = session.outbound_rx.try_recv().expect("initial End-of-RIB");
    assert_eq!(
        deliver(&mut session, &mut wire, initial, &mut state).await,
        1
    );

    let keys: Vec<_> = (0..ROUTES).map(prefix).collect();
    for chunk in keys.chunks(128) {
        manager.bench_seed_loc_rib(
            chunk
                .iter()
                .map(|&p| make_sourced_route(A, p, 65021))
                .collect(),
        );
        let page = session.outbound_rx.try_recv().expect("announcements");
        assert_eq!(deliver(&mut session, &mut wire, page, &mut state).await, 0);
    }
    assert_eq!(state.table.keys().copied().collect::<Vec<_>>(), keys);
    let mark = role.map(|_| PathAttribute::OnlyToCustomer(LOCAL_ASN));
    for attrs in state.table.values() {
        let sent = attrs.iter().find(|attr| attr.only_to_customer().is_some());
        assert_eq!(sent, mark.as_ref());
    }
    let survivor = prefix(0);
    let expected = BTreeMap::from([(survivor, state.table[&survivor].clone())]);
    state.only_announce = Some(survivor);
    let source = PeerId::from_addr(IpAddr::V4(A));
    // Leave the first withdrawal queued. Further UPDATEs miss the one-slot
    // writer. No resync timer runs until the source has only the survivor.
    manager.bench_withdraw_loc_rib(source, vec![(Prefix::V4(keys[1]), 0)]);
    for chunk in keys[2..].chunks(128) {
        manager.bench_withdraw_loc_rib(source, chunk.iter().map(|&p| (Prefix::V4(p), 0)).collect());
    }
    let first = session.outbound_rx.try_recv().expect("first withdrawal");
    assert_eq!(deliver(&mut session, &mut wire, first, &mut state).await, 0);
    assert_eq!(state.table.len(), keys.len() - 1);
    manager.bench_resync_dirty_peers();
    assert_eq!(
        events.try_recv().unwrap(),
        BenchReplayEvent::ResyncReconcile
    );

    let actor = tokio::spawn(manager.run());
    loop {
        tokio::select! {
            event = events.recv() => {
                assert_eq!(event, Some(BenchReplayEvent::Completed));
                break;
            }
            page = session.outbound_rx.recv() => {
                assert_eq!(deliver(&mut session, &mut wire, page.unwrap(), &mut state).await, 0);
            }
        }
    }
    // The completion observation precedes marker settlement in the same turn.
    let _ = winners(&tx, vec![Prefix::V4(survivor)]).await;
    while let Ok(page) = session.outbound_rx.try_recv() {
        assert_eq!(deliver(&mut session, &mut wire, page, &mut state).await, 0);
    }
    assert_eq!(state.table, expected);
    assert_eq!(state.withdrawn, keys[1..].iter().copied().collect());
    // Flush the same TCP writer through a fresh prefix. Any trailing marker
    // or duplicate from recovery would appear before this announcement.
    let fence = prefix(ROUTES);
    state.only_announce = Some(fence);
    update_source(&tx, vec![make_sourced_route(A, fence, 65022)], vec![]).await;
    let page = session.outbound_rx.recv().await.expect("wire fence");
    assert_eq!(deliver(&mut session, &mut wire, page, &mut state).await, 0);
    assert!(
        state.table.contains_key(&fence),
        "writer stopped before the fence"
    );
    actor.abort();
    let _ = actor.await;
}

#[tokio::test]
async fn lagged_receiver_withdraws_its_large_old_table_on_the_wire() {
    for role in [None, Some(BgpRole::RouteServer), Some(BgpRole::Provider)] {
        tokio::time::timeout(Duration::from_secs(60), Box::pin(lagged_withdrawals(role)))
            .await
            .expect("grouped recovery to finish");
    }
}
