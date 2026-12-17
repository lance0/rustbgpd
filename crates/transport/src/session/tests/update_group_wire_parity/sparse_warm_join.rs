//! A fresh route-server client joins a published group after most routes leave.
use super::*;

const ROWS: u32 = 32_768;
const STRIDE: u32 = 256;

fn prefix(index: u32) -> Ipv4Prefix {
    Ipv4Prefix::new(Ipv4Addr::from(0x0ac8_0000 + index), 32)
}

fn source_route(index: u32) -> Route {
    make_sourced_route(A, prefix(index), 65_021 + (index / STRIDE) % 2)
}

async fn rs_member(tx: &mpsc::Sender<RibUpdate>, addr: Ipv4Addr) -> (PeerSession, TcpStream) {
    let mut config = initial_dump_config(None);
    config.remote_addr.set_ip(IpAddr::V4(addr));
    config.route_server_client = true;
    config.rs_control_communities = true;
    let (_commands, rx) = mpsc::channel(1);
    let mut session = PeerSession::new(
        config,
        BgpMetrics::new(),
        rx,
        tx.clone(),
        None,
        None,
        None,
        None,
        None,
        false,
    );
    let (client, wire) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65_010).await;
    (session, wire)
}

async fn check_fresh_stream(mut wire: TcpStream) {
    let expected: BTreeMap<_, _> = (0..ROWS)
        .step_by(STRIDE as usize)
        .map(|i| {
            (
                prefix(i),
                vec![
                    PathAttribute::Origin(Origin::Igp),
                    PathAttribute::AsPath(AsPath {
                        segments: vec![AsPathSegment::AsSequence(vec![65_021 + (i / STRIDE) % 2])],
                    }),
                    PathAttribute::NextHop(A),
                ],
            )
        })
        .collect();
    let mut received = BTreeMap::new();
    let mut ended = false;
    loop {
        let Message::Update(message) = read_single_bgp_message(&mut wire).await else {
            continue;
        };
        let update = message.parse(true, false, &[]).unwrap();
        assert!(update.withdrawn.is_empty(), "fresh member got a withdrawal");
        if update.announced.is_empty() {
            assert!(update.attributes.is_empty() && !ended, "unexpected marker");
            assert_eq!(received, expected, "table at End-of-RIB");
            ended = true;
            continue;
        }
        if ended {
            assert_eq!(
                update.announced.len(),
                1,
                "unexpected data after End-of-RIB"
            );
            assert_eq!(
                update.announced[0].prefix,
                prefix(ROWS),
                "expected the fence"
            );
            eprintln!(
                "decoded {} exact prefixes, one End-of-RIB, then the fence",
                received.len()
            );
            return;
        }
        for row in update.announced {
            assert!(
                received
                    .insert(row.prefix, update.attributes.clone())
                    .is_none(),
                "duplicate {}",
                row.prefix
            );
        }
    }
}

async fn join_sparse_group() {
    let (tx, rx) = mpsc::channel(32);
    let (_queries, queries) = mpsc::channel(1);
    let mut manager = rustbgpd_rib::RibManager::new(rx, queries, None, None, BgpMetrics::new());
    let (mut sibling, _sibling_wire) = rs_member(&tx, B).await;
    manager.bench_drain_primary_updates();
    manager.bench_complete_deferred_registrations();
    assert_eq!(
        sibling.outbound_rx.try_recv().unwrap().end_of_rib,
        [(Afi::Ipv4, Safi::Unicast)]
    );
    let mut announced = 0;
    for start in (0..ROWS).step_by(256) {
        manager.bench_seed_loc_rib((start..start + 256).map(source_route).collect());
        while let Ok(page) = sibling.outbound_rx.try_recv() {
            announced += page.announce.len();
        }
    }
    assert_eq!(announced, ROWS as usize);
    let mut withdrawn = 0;
    for start in (0..ROWS).step_by(256) {
        manager.bench_withdraw_loc_rib(
            PeerId::from_addr(IpAddr::V4(A)),
            (start + 1..start + STRIDE)
                .map(|i| (Prefix::V4(prefix(i)), 0))
                .collect(),
        );
        while let Ok(page) = sibling.outbound_rx.try_recv() {
            withdrawn += page.unicast_withdrawals().count();
        }
    }
    assert_eq!(withdrawn, (ROWS - 128) as usize);
    eprintln!("sibling received {announced} announcements and {withdrawn} withdrawals");

    let actor = tokio::spawn(manager.run());
    let (mut fresh, wire) = rs_member(&tx, C).await;
    let stream = tokio::spawn(check_fresh_stream(wire));
    loop {
        let update = fresh.outbound_rx.recv().await.unwrap();
        let ends = !update.end_of_rib.is_empty();
        fresh.test_drain_outbound(update).await;
        if ends {
            break;
        }
    }
    let mut labels = std::collections::BTreeSet::new();
    for peer in [sibling.rib_peer(), fresh.rib_peer()] {
        let (reply, result) = oneshot::channel();
        tx.send(RibUpdate::QueryPeerUpdateGroup { peer, reply })
            .await
            .unwrap();
        labels.insert(result.await.unwrap());
    }
    assert_eq!(labels.len(), 1);
    assert!(labels.first().unwrap().starts_with("group:"));
    while let Ok(page) = fresh.outbound_rx.try_recv() {
        fresh.test_drain_outbound(page).await;
    }
    let mut fence = empty_outbound_update();
    fence.exact_export_snapshot = Some(fresh.publish_export_profile());
    fence.announce = vec![source_route(ROWS)].into();
    fence.next_hop_override = vec![None].into();
    fresh.test_drain_outbound(fence).await;
    stream.await.unwrap();
    actor.abort();
    let _ = actor.await;
}

#[tokio::test]
async fn warm_group_join_sends_only_the_surviving_routes_on_the_wire() {
    tokio::time::timeout(Duration::from_secs(60), Box::pin(join_sparse_group()))
        .await
        .expect("warm group join to finish");
}
