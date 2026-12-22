//! An Add-Path client's first table is sent in pages: no actor poll reads
//! more than one page of prefixes, however large the table and however many
//! clients join together.

use std::future::{Future, poll_fn};
use std::task::Poll;

use super::super::outbound_owing::OwedFamily;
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

fn add_path_peer_up(
    client: u8,
    limit: u32,
    outbound_tx: mpsc::Sender<OutboundRouteUpdate>,
) -> RibUpdate {
    let peer = peer_v4(Ipv4Addr::new(10, 0, 1, client));
    let mut registration = test_peer_up(peer, 1, outbound_tx);
    let RibUpdate::PeerUp {
        add_path_send_families,
        ..
    } = &mut registration
    else {
        unreachable!()
    };
    *add_path_send_families = add_path_limits([V4], limit);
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
        tx.try_send(add_path_peer_up(client, LIMIT, outbound_tx))
            .unwrap();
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

/// What a client's session holds and what was refused toward it.
#[derive(Debug, PartialEq, Eq)]
struct Records {
    held: BTreeSet<(Prefix, u32, PeerId)>,
    denied: BTreeSet<(Prefix, PeerId, u32)>,
    otc_blocked: BTreeSet<(Prefix, u32)>,
    otc_unsent: usize,
    unexportable: usize,
    otc_reported: BTreeMap<(Prefix, u32), usize>,
}

fn records(manager: &RibManager, peer: PeerId, sent: &[OutboundRouteUpdate]) -> Records {
    let mut otc_reported = BTreeMap::new();
    for route in sent.iter().flat_map(|update| &update.otc_blocked) {
        *otc_reported
            .entry((route.prefix, route.path_id))
            .or_default() += 1;
    }
    Records {
        held: manager
            .adj_ribs_out
            .get(&peer)
            .map_or_else(BTreeSet::new, |out| {
                out.iter()
                    .map(|route| (route.prefix, route.path_id, route.peer))
                    .collect()
            }),
        denied: manager
            .policy_filtered_routes
            .get(&peer)
            .into_iter()
            .flat_map(BTreeMap::values)
            .flat_map(|bucket| match bucket {
                crate::manager::PolicyFilteredBucket::One(key) => vec![*key],
                crate::manager::PolicyFilteredBucket::Many(keys) => keys.iter().copied().collect(),
            })
            .map(|key| (key.prefix, key.source_peer, key.path_id))
            .collect(),
        otc_blocked: manager
            .peer_otc_blocked
            .get(&peer)
            .into_iter()
            .flatten()
            .flat_map(|(prefix, paths)| paths.iter().map(|path| (*prefix, *path)))
            .collect(),
        otc_unsent: manager
            .pending_otc_blocked
            .get(&peer)
            .map_or(0, HashMap::len),
        unexportable: manager.peer_unexportable.get(&peer).map_or(0, HashSet::len),
        otc_reported,
    }
}

/// Announce the prefixes `indices` from every source: a third of them only
/// with OTC, and a third with OTC on the first source's path. `turn` moves
/// which third is which.
fn announce_with_otc(
    manager: &mut RibManager,
    indices: impl Iterator<Item = usize> + Clone,
    turn: usize,
) {
    for source in 1..=SOURCES {
        let address = Ipv4Addr::new(10, 0, 0, source);
        register_test_peer(manager, peer_v4(address), 0);
        let announced = indices
            .clone()
            .map(|index| {
                let mut route = make_route(prefix(index), address);
                let kind = (index + turn) % 3;
                if kind == 0 || (kind == 1 && source == 1) {
                    AttrSet::edit(&mut route.attributes, |attrs| {
                        attrs.push(PathAttribute::OnlyToCustomer(64_512));
                    });
                }
                route
            })
            .collect();
        manager.handle_update(test_routes_received(peer_v4(address), announced));
        drain_route_chunks(manager);
    }
}

/// Move which paths carry OTC on every seventh prefix, and withdraw every
/// path of every eleventh.
fn change_with_otc(manager: &mut RibManager, routes: usize) {
    announce_with_otc(manager, (0..routes).step_by(7), 1);
    for source in 1..=SOURCES {
        let mut update = test_routes_received(peer_v4(Ipv4Addr::new(10, 0, 0, source)), Vec::new());
        let RibUpdate::RoutesReceived { withdrawn, .. } = &mut update else {
            unreachable!()
        };
        *withdrawn = (0..routes)
            .step_by(11)
            .map(|index| (Prefix::V4(prefix(index)), 0))
            .collect();
        manager.handle_update(update);
        drain_route_chunks(manager);
    }
}

/// How [`joined`] sends the client its table.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Join {
    OneTurn,
    Drained,
}

/// The records of a client whose policy and role refuse paths, joined to a
/// table that changes before the join, or for a drain between two steps.
fn joined(limit: u32, deny_all: bool, changes: bool, join: Join) -> Records {
    const ROUTES: usize = 2 * REGISTRATION_PAGE_SIZE + 77;
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let peer = peer_v4(Ipv4Addr::new(10, 0, 1, 1));
    let (outbound_tx, mut outbound_rx) = mpsc::channel(8192);
    if join == Join::OneTurn {
        announce_with_otc(&mut manager, 0..ROUTES, 0);
        if changes {
            change_with_otc(&mut manager, ROUTES);
        }
    }
    manager.handle_update(RibUpdate::SetPeerExportContext {
        peer,
        session_id: 1,
        local_role: Some(rustbgpd_wire::BgpRole::Customer),
    });
    let mut registration = add_path_peer_up(1, limit, outbound_tx);
    let RibUpdate::PeerUp { export_policy, .. } = &mut registration else {
        unreachable!()
    };
    let mut policy = deny_prefixes_chain(
        &(0..ROUTES)
            .step_by(77)
            .map(|index| Prefix::V4(prefix(index)))
            .collect::<Vec<_>>(),
    );
    if deny_all {
        policy = rustbgpd_policy::PolicyChain::new(vec![rustbgpd_policy::Policy {
            entries: Vec::new(),
            default_action: rustbgpd_policy::PolicyAction::Deny,
        }]);
    }
    *export_policy = Some(policy);
    manager.handle_update(registration);
    if join == Join::Drained {
        manager.owe_whole_family(peer, OwedFamily::IPV4_UNICAST);
        announce_with_otc(&mut manager, 0..ROUTES, 0);
        manager.flush_poll_budget = Duration::ZERO;
        manager.drain_owing_bounded(std::time::Instant::now());
        if changes {
            change_with_otc(&mut manager, ROUTES);
        }
        while manager.owing(peer).is_some() {
            manager.drain_owing_bounded(std::time::Instant::now());
        }
    }
    let sent: Vec<_> = std::iter::from_fn(|| outbound_rx.try_recv().ok()).collect();
    records(&manager, peer, &sent)
}

/// The owed-row drain, the pages of a first table, records the paths that
/// policy or the client's role refuses exactly as a table sent in one turn.
#[test]
fn a_drained_table_records_denials_and_otc_blocks_as_one_turn_does() {
    for limit in [1, LIMIT, u32::MAX] {
        for deny_all in [false, true] {
            let whole = joined(limit, deny_all, false, Join::OneTurn);
            assert!(!whole.denied.is_empty());
            assert_eq!(whole.otc_reported.is_empty(), deny_all);
            assert_eq!(
                joined(limit, deny_all, false, Join::Drained),
                whole,
                "limit {limit}, deny all {deny_all}"
            );
        }
    }
}

/// So does one whose rows change, move their OTC mark or leave between its
/// pages.
#[test]
fn a_drained_table_records_changes_between_its_pages() {
    for limit in [1, LIMIT, u32::MAX] {
        let whole = joined(limit, false, true, Join::OneTurn);
        let mut drained = joined(limit, false, true, Join::Drained);
        // The drain also reports the blocks a change superseded.
        for key in whole.otc_reported.keys() {
            assert!(drained.otc_reported.contains_key(key), "{key:?}");
        }
        drained.otc_reported.clone_from(&whole.otc_reported);
        assert_eq!(drained, whole, "limit {limit}");
    }
}

fn withdraw(manager: &mut RibManager, source: u8, indices: impl Iterator<Item = usize>) {
    let mut update = test_routes_received(peer_v4(Ipv4Addr::new(10, 0, 0, source)), Vec::new());
    let RibUpdate::RoutesReceived { withdrawn, .. } = &mut update else {
        unreachable!()
    };
    *withdrawn = indices
        .map(|index| (Prefix::V4(prefix(index)), 0))
        .collect();
    manager.handle_update(update);
    drain_route_chunks(manager);
}

/// A path the client's role blocks can leave while its other paths stay as
/// they are. The next block is then a new one, and is reported.
#[test]
fn an_otc_block_ends_when_its_path_leaves() {
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let peer = peer_v4(Ipv4Addr::new(10, 0, 1, 1));
    let (outbound_tx, mut output) = mpsc::channel(64);
    manager.handle_update(RibUpdate::SetPeerExportContext {
        peer,
        session_id: 1,
        local_role: Some(rustbgpd_wire::BgpRole::Customer),
    });
    manager.handle_update(add_path_peer_up(1, u32::MAX, outbound_tx));
    // Prefix 1 has OTC on the first source's path only.
    announce_with_otc(&mut manager, std::iter::once(1), 0);
    let mut blocks = |manager: &RibManager| {
        let sent: Vec<_> = std::iter::from_fn(|| output.try_recv().ok()).collect();
        let records = records(manager, peer, &sent);
        (records.otc_blocked.len(), records.otc_reported.len())
    };
    assert_eq!(blocks(&manager), (1, 1));
    withdraw(&mut manager, 1, std::iter::once(1));
    assert_eq!(blocks(&manager), (0, 0));
    announce_with_otc(&mut manager, std::iter::once(1), 0);
    assert_eq!(blocks(&manager), (1, 1));
}
