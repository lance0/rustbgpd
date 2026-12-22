//! An Add-Path client's first table is sent in pages: no actor poll reads
//! more than one page of prefixes, however large the table and however many
//! clients join together.

use std::future::{Future, poll_fn};
use std::task::Poll;

use super::lifecycle::{test_peer_up, test_routes_received};
use super::*;
use crate::loc_rib::REGISTRATION_PAGE_SIZE;

const V4: (Afi, Safi) = (Afi::Ipv4, Safi::Unicast);
/// Paths of each prefix, one from each source.
const SOURCES: u8 = 3;
/// Paths of each prefix a client accepts.
const LIMIT: u32 = 2;

fn prefix(index: usize) -> Ipv4Prefix {
    let index = u32::try_from(index).unwrap();
    Ipv4Prefix::new(Ipv4Addr::from(0x1400_0000 + (index << 8)), 24)
}

/// A manager holding `routes` prefixes with [`SOURCES`] paths each. One actor
/// poll runs one unit of work, so the counts do not depend on the host.
fn seeded(rx: mpsc::Receiver<RibUpdate>, routes: usize) -> RibManager {
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    manager.initial_dump_defer_min_routes = 1;
    manager.initial_member_replays.min_routes = Some(1);
    for source in 1..=SOURCES {
        let address = Ipv4Addr::new(10, 0, 0, source);
        let announced = (0..routes)
            .map(|index| make_route(prefix(index), address))
            .collect();
        register_test_peer(&mut manager, peer_v4(address), 0);
        manager.handle_update(test_routes_received(peer_v4(address), announced));
        drain_route_chunks(&mut manager);
    }
    assert_eq!(manager.loc_rib.len(), routes);
    manager.flush_poll_budget = Duration::ZERO;
    manager
}

fn add_path_peer_up(client: u8, outbound_tx: mpsc::Sender<OutboundRouteUpdate>) -> RibUpdate {
    let peer = peer_v4(Ipv4Addr::new(10, 0, 1, client));
    let mut registration = test_peer_up(peer, 1, outbound_tx);
    let RibUpdate::PeerUp {
        add_path_send_families,
        ..
    } = &mut registration
    else {
        unreachable!()
    };
    *add_path_send_families = add_path_limits([V4], LIMIT);
    registration
}

/// The paths a client holds, and the markers it was sent.
#[derive(Default)]
struct Client {
    rows: HashSet<(Prefix, u32)>,
    markers: usize,
}

impl Client {
    fn receive(&mut self, update: &OutboundRouteUpdate) {
        assert!(update.withdraw.is_empty() && update.shared_withdraw.is_empty());
        for route in update.announce.iter() {
            assert_eq!(self.markers, 0, "a path after End-of-RIB");
            assert!(self.rows.insert((route.prefix, route.path_id)));
        }
        self.markers += update.end_of_rib.len();
    }
}

/// Join `clients` at once and return the most candidate paths one actor poll
/// read, with the actor's metrics. Every client receives its exact table,
/// then one End-of-RIB.
async fn peak_paths_per_poll(routes: usize, clients: u8) -> (usize, BgpMetrics) {
    let (tx, rx) = mpsc::channel(usize::from(clients));
    let manager = seeded(rx, routes);
    let metrics = manager.metrics.clone();
    let mut receivers = Vec::new();
    for client in 0..clients {
        let (outbound_tx, outbound_rx) = mpsc::channel(4096);
        tx.try_send(add_path_peer_up(client, outbound_tx)).unwrap();
        receivers.push((outbound_rx, Client::default()));
    }
    let read = || {
        super::super::slice_timing::group_work()
            .get("first_pcb_gathered")
            .copied()
            .unwrap_or(0)
    };
    let mut peak = 0;
    let mut actor = Box::pin(manager.run_actor());
    let joined = poll_fn(|context| {
        let before = read();
        assert!(actor.as_mut().poll(context).is_pending());
        peak = peak.max(read() - before);
        for (receiver, client) in &mut receivers {
            while let Ok(update) = receiver.try_recv() {
                client.receive(&update);
            }
        }
        if receivers.iter().all(|(_, client)| client.markers != 0) {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    });
    tokio::time::timeout(Duration::from_mins(10), joined)
        .await
        .expect("every client finishes its first table");
    for (_, client) in &receivers {
        assert_eq!(client.markers, 1);
        assert_eq!(client.rows.len(), routes * LIMIT as usize);
        let prefixes: HashSet<_> = client.rows.iter().map(|(prefix, _)| *prefix).collect();
        assert_eq!(prefixes.len(), routes);
    }
    (peak, metrics)
}

#[tokio::test(start_paused = true)]
async fn an_add_path_first_table_reads_one_page_per_poll() {
    let page = REGISTRATION_PAGE_SIZE * usize::from(SOURCES);
    let mut peaks = Vec::new();
    let mut fallbacks = Vec::new();
    for routes in [4 * REGISTRATION_PAGE_SIZE, 16 * REGISTRATION_PAGE_SIZE] {
        for clients in [8, 32] {
            let (peak, metrics) = peak_paths_per_poll(routes, clients).await;
            peaks.push((routes, clients, peak));
            fallbacks.push(metrics);
        }
    }
    assert!(
        peaks.iter().all(|&(_, _, peak)| peak <= page),
        "paths read in one poll, at most {page}: (routes, clients, peak) = {peaks:?}"
    );
    for metrics in &fallbacks {
        assert_paced_fallbacks(metrics, &[]);
    }
}
