//! A release overlaps the other family's initial replay. Observe what each
//! writer actually accepted, including repeats that a final table hides.

use super::*;
use crate::loc_rib::TEST_PAGE_ROWS;
use crate::manager::helpers::prefix_family;
use crate::manager::tests::update_groups::community_chain;

type Family = (Afi, Safi);
const LIVE: usize = 96;
const HELD: usize = 25;

struct Client {
    peer: PeerId,
    tag: u32,
    rx: mpsc::Receiver<OutboundRouteUpdate>,
    rows: BTreeMap<Prefix, (PeerId, IpAddr, Vec<PathAttribute>)>,
    markers: Vec<Family>,
    released: usize,
}

impl Client {
    fn join(manager: &mut RibManager, n: u8, session: u64, capacity: usize) -> Self {
        let peer = peer_v4(Ipv4Addr::new(192, 0, 2, 10 + n));
        let tag = 0xfde8_0000 + u32::from(n);
        let (tx, rx) = mpsc::channel(capacity);
        let mut up = registration_with_sender(peer, session, tx);
        let RibUpdate::PeerUp {
            sendable_families,
            export_policy,
            ..
        } = &mut up
        else {
            unreachable!()
        };
        *sendable_families = vec![V4, V6];
        *export_policy = Some(community_chain(tag));
        manager.handle_update(up);
        Self {
            peer,
            tag,
            rx,
            rows: BTreeMap::new(),
            markers: vec![],
            released: 0,
        }
    }

    fn read(&mut self, held: Family) {
        while let Ok(batch) = self.rx.try_recv() {
            self.take(held, &batch);
        }
    }

    fn take(&mut self, held: Family, batch: &OutboundRouteUpdate) {
        for (prefix, _) in batch.unicast_withdrawals() {
            self.rows.remove(prefix);
        }
        for row in batch.announce.iter() {
            if prefix_family(&row.prefix) == held {
                assert!(!self.markers.contains(&held), "late row for {}", self.peer);
                self.released += 1;
            }
            self.rows.insert(
                row.prefix,
                (row.peer, row.next_hop, row.attributes.to_vec()),
            );
        }
        self.markers.extend(&batch.end_of_rib);
    }

    fn check(&self, expected: &[Route]) {
        assert_eq!(self.markers.len(), 2);
        assert!(self.markers.contains(&V4) && self.markers.contains(&V6));
        assert_eq!(self.rows.len(), expected.len());
        for row in expected {
            let mut attrs = row.attributes.to_vec();
            attrs.push(PathAttribute::Communities(vec![self.tag]));
            assert_eq!(
                self.rows[&row.prefix],
                (row.peer, row.next_hop, attrs),
                "{}: {}",
                self.peer,
                row.prefix
            );
        }
    }
}

async fn overlap(count: u8) {
    let page = TEST_PAGE_ROWS.replace(16);
    let (tx, rx) = mpsc::channel(8);
    let mut m = manager(rx);
    m.initial_member_replays.min_routes = Some(1);
    for msg in receive_only_waiter(peer_v4(V6_WAITER), 1, &[V6]) {
        m.handle_update(msg);
    }
    let mut rows = v6_rows(u16::try_from(LIVE).unwrap());
    m.handle_update(update(V6_WAITER, rows.clone()));
    drain_route_chunks(&mut m);
    m.handle_update(end_of_rib(V6_WAITER, V6));
    drain_unicast_release(&mut m);
    let held = v4_rows(u32::try_from(HELD).unwrap());
    m.handle_update(update(SOURCE, held.clone()));
    drain_route_chunks(&mut m);
    rows.extend(held);
    let mut clients: Vec<_> = (0..count)
        .map(|n| Client::join(&mut m, n, 1, 256))
        .collect();
    for _ in 0..4096 {
        if clients.iter().all(|c| !c.rows.is_empty()) {
            break;
        }
        assert!(m.service_initial_member_replay());
        for client in &mut clients {
            client.read(V4);
        }
    }
    for client in &clients {
        assert!((1..LIVE).contains(&client.rows.len()));
        assert_eq!(client.released, 0);
        assert!(m.is_initial_member_replay(client.peer));
    }
    m.handle_update(end_of_rib(SOURCE, V4));
    drain_unicast_release(&mut m);
    finish(m, tx, &mut clients, V4, &rows).await;
    TEST_PAGE_ROWS.set(page);
    let counts: Vec<_> = clients.iter().map(|c| c.released).collect();
    assert_eq!(counts, vec![HELD; usize::from(count)]);
}

async fn finish(
    m: RibManager,
    tx: mpsc::Sender<RibUpdate>,
    clients: &mut [Client],
    held: Family,
    rows: &[Route],
) {
    let actor = tokio::spawn(m.run_actor());
    for client in &mut *clients {
        tokio::time::timeout(Duration::from_secs(5), async {
            while client.markers.len() < 2 {
                let batch = client.rx.recv().await.unwrap();
                client.take(held, &batch);
            }
        })
        .await
        .unwrap();
    }
    drop(tx);
    let manager = actor.await.unwrap();
    for client in clients {
        client.read(held);
        client.check(rows);
        assert!(!manager.dirty_peers.contains(&client.peer));
    }
}

#[tokio::test(start_paused = true)]
async fn eight_clients_get_each_released_row_once() {
    Box::pin(overlap(8)).await;
}

#[tokio::test(start_paused = true)]
async fn thirty_two_clients_get_each_released_row_once() {
    Box::pin(overlap(32)).await;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Release {
    Before,
    During,
    After,
    Frozen,
    Full,
    Replace,
    Refuse,
}

fn setup(
    rx: mpsc::Receiver<RibUpdate>,
    held: Family,
    frozen: bool,
) -> (
    RibManager,
    Vec<Route>,
    Vec<Route>,
    Ipv4Addr,
    mpsc::Receiver<OutboundRouteUpdate>,
) {
    let mut m = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
        .with_selection_deferral(SelectionDeferralConfig {
            timeout: Duration::from_mins(2),
            waiters: vec![SelectionDeferralWaiterConfig {
                peer: peer_v4(CLIENT).into(),
                families: vec![held],
            }],
        });
    let (source, mut released, live_source, rows) = if held == V4 {
        (SOURCE, v4_rows(25), V6_WAITER, v6_rows(96))
    } else {
        (V6_WAITER, v6_rows(25), SOURCE, v4_rows(96))
    };
    for peer in [source, live_source] {
        m.handle_update(registering_peer_up(peer_v4(peer), 1));
    }
    m.handle_update(update(live_source, rows.clone()));
    // A frozen winner makes the join synchronous. With no group delta
    // for that prefix, only the release's missing-row fill can send it.
    if frozen {
        m.handle_update(update(source, vec![released[0].clone()]));
    }
    drain_route_chunks(&mut m);
    let (mut up, observer) = client_up(Ipv4Addr::new(192, 0, 2, 5), &[V4, V6]);
    let RibUpdate::PeerUp { export_policy, .. } = &mut up else {
        unreachable!()
    };
    *export_policy = Some(community_chain(0xfde8_0000));
    m.handle_update(up);
    for msg in receive_only_waiter(peer_v4(CLIENT), 1, &[held]) {
        m.handle_update(msg);
    }
    released[1].attributes = AttrSet::new(vec![PathAttribute::Origin(Origin::Igp)]);
    m.handle_update(update(source, released[usize::from(frozen)..].to_vec()));
    drain_route_chunks(&mut m);
    m.initial_member_replays.min_routes = Some(1);
    (m, rows, released, live_source, observer)
}

async fn release_at(held: Family, when: Release) {
    let (tx, rx) = mpsc::channel(8);
    let (mut m, mut rows, released, live_source, _observer) =
        setup(rx, held, when == Release::Frozen);
    let mut client = Client::join(&mut m, 0, 1, if when == Release::Full { 1 } else { 256 });
    assert_eq!(
        m.is_initial_member_replay(client.peer),
        when != Release::Frozen,
        "{held:?} {when:?}"
    );
    client.read(held);
    while match when {
        Release::Before | Release::Frozen => false,
        Release::Full => client.rx.is_empty(),
        Release::After => m.is_initial_member_replay(client.peer),
        _ => client.rows.len() < LIVE / 2,
    } {
        assert!(m.service_initial_member_replay());
        if when != Release::Full {
            client.read(held);
        }
    }
    assert_eq!(client.released, 0);
    assert!(!client.markers.contains(&held));
    if when == Release::Refuse {
        let removed = *client.rows.keys().next().unwrap();
        rows.retain(|row| row.prefix != removed);
        let mut msg = update(live_source, vec![]);
        let RibUpdate::RoutesReceived { withdrawn, .. } = &mut msg else {
            unreachable!()
        };
        withdrawn.push((removed, 0));
        m.handle_update(msg);
        drain_route_chunks(&mut m);
        m.pending_group_admitted.set_test_peer_limit(0);
    }
    m.handle_update(end_of_rib(CLIENT, held));
    drain_unicast_release(&mut m);
    if when == Release::Replace {
        client.read(held);
        assert_eq!(client.released, HELD);
        let old = client;
        m.handle_update(RibUpdate::PeerDown {
            peer: old.peer,
            session_id: 1,
        });
        client = Client::join(&mut m, 0, 2, 256);
        assert!(old.rx.is_empty());
    }
    rows.extend(released);
    let metrics = m.metrics.clone();
    finish(m, tx, std::slice::from_mut(&mut client), held, &rows).await;
    if when == Release::Refuse {
        assert!(
            counter_metric_value(
                &metrics,
                "bgp_update_group_recovery_fallback_total",
                &[("cause", "peer_limit")]
            ) > 0.0
        );
    } else {
        assert_eq!(client.released, HELD, "{held:?} {when:?}");
    }
}

#[tokio::test(start_paused = true)]
async fn a_replacement_at_a_released_key_reaches_the_writer_before_its_marker() {
    let page = TEST_PAGE_ROWS.replace(16);
    let (tx, rx) = mpsc::channel(8);
    let (mut m, mut rows, mut released, _, _observer) = setup(rx, V4, false);
    let mut client = Client::join(&mut m, 0, 1, 256);
    while client.rows.is_empty() {
        assert!(m.service_initial_member_replay());
        client.read(V4);
    }
    m.handle_update(end_of_rib(CLIENT, V4));
    drain_unicast_release(&mut m);
    client.read(V4);
    assert_eq!(client.released, HELD);
    assert!(!client.markers.contains(&V4));
    released[1].attributes = AttrSet::new(vec![PathAttribute::Origin(Origin::Incomplete)]);
    m.handle_update(update(SOURCE, vec![released[1].clone()]));
    drain_route_chunks(&mut m);
    rows.extend(released);
    finish(m, tx, std::slice::from_mut(&mut client), V4, &rows).await;
    TEST_PAGE_ROWS.set(page);
}

#[tokio::test(start_paused = true)]
async fn frozen_and_new_winners_reach_the_current_writer_in_both_family_orders() {
    let page = TEST_PAGE_ROWS.replace(16);
    for held in [V4, V6] {
        for when in [
            Release::Before,
            Release::During,
            Release::After,
            Release::Frozen,
            Release::Full,
            Release::Replace,
            Release::Refuse,
        ] {
            Box::pin(release_at(held, when)).await;
        }
    }
    TEST_PAGE_ROWS.set(page);
}
