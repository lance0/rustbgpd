//! An Add-Path client's first table is sent in pages: no step of the drain
//! reads more than one page of prefixes, however large the table and however
//! many clients join together. In production an actor poll runs steps until
//! about 20 ms are spent. These tests set that budget to zero, so that a poll
//! is one step.

mod limit_changes;

use std::future::{Future, poll_fn};
use std::task::Poll;

use super::lifecycle::{test_peer_up, test_routes_received};
use super::*;
use crate::loc_rib::REGISTRATION_PAGE_SIZE;

const V4: (Afi, Safi) = (Afi::Ipv4, Safi::Unicast);
const V6: (Afi, Safi) = (Afi::Ipv6, Safi::Unicast);
/// Paths of each prefix, one from each source.
const SOURCES: u8 = 3;
/// Paths of each prefix a client accepts.
const LIMIT: u32 = 2;

fn prefix(index: usize) -> Ipv4Prefix {
    let index = u32::try_from(index).unwrap();
    Ipv4Prefix::new(Ipv4Addr::from(0x1400_0000 + (index << 8)), 24)
}

/// A manager holding `routes` prefixes with [`SOURCES`] paths each. One actor
/// poll runs one step, so the counts do not depend on the host.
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

/// Candidate paths read so far on this thread.
fn candidate_paths_read() -> usize {
    super::super::slice_timing::group_work()
        .get("first_pcb_gathered")
        .copied()
        .unwrap_or(0)
}

/// Join `clients` at once. Every client receives its exact table, then one
/// End-of-RIB, and no part of it falls back to another path. Returns the most
/// candidate paths one step read, and how many tables' worth of paths were
/// read by the time half the clients had theirs.
async fn join_at_once(routes: usize, clients: u8) -> (usize, f64) {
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
    let read = candidate_paths_read;
    let started = read();
    let mut peak = 0;
    let mut finished = Vec::new();
    let mut actor = Box::pin(manager.run_actor());
    let joined = poll_fn(|context| {
        let before = read();
        assert!(actor.as_mut().poll(context).is_pending());
        peak = peak.max(read() - before);
        for (receiver, client) in &mut receivers {
            while let Ok(update) = receiver.try_recv() {
                client.receive(&update);
                if !update.end_of_rib.is_empty() {
                    finished.push(read() - started);
                }
            }
        }
        if finished.len() == usize::from(clients) {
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
    assert_paced_fallbacks(&metrics, &[]);
    // Every client's table was read once: the counter counts.
    assert_eq!(
        read() - started,
        usize::from(clients) * routes * usize::from(SOURCES)
    );
    #[expect(clippy::cast_precision_loss, reason = "small test counts")]
    let median_tables =
        finished[usize::from(clients) / 2 - 1] as f64 / (routes * usize::from(SOURCES)) as f64;
    (peak, median_tables)
}

/// No step reads more than one page, however large the table and however many
/// clients join. The tables go out in join order: half the clients have
/// theirs after half the work, as when each goes out in one turn.
#[tokio::test(start_paused = true)]
async fn an_add_path_first_table_reads_one_page_per_step() {
    let page = REGISTRATION_PAGE_SIZE * usize::from(SOURCES);
    let mut joins = Vec::new();
    for (pages, clients) in [(4, 8), (4, 32), (8, 8)] {
        let routes = pages * REGISTRATION_PAGE_SIZE;
        let (peak, tables) = join_at_once(routes, clients).await;
        joins.push((routes, clients, peak, tables));
    }
    assert!(
        joins
            .iter()
            .all(|&(_, clients, peak, tables)| peak <= page && tables <= f64::from(clients) / 2.0),
        "(routes, clients, most paths in a step, tables read by the median finish), \
         at most {page} paths a step and in join order: {joins:?}"
    );
}

/// What a client's session holds and what was refused toward it.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Records {
    held: BTreeSet<(Prefix, u32, PeerId)>,
    pub(super) denied: BTreeSet<(Prefix, PeerId, u32)>,
    pub(super) otc_blocked: BTreeSet<(Prefix, u32)>,
    otc_unsent: usize,
    unexportable: usize,
    otc_reported: BTreeMap<(Prefix, u32), usize>,
}

pub(super) fn records(manager: &RibManager, peer: PeerId, sent: &[OutboundRouteUpdate]) -> Records {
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
    indices: &(impl Iterator<Item = usize> + Clone),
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
    announce_with_otc(manager, &(0..routes).step_by(7), 1);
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
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Join {
    OneTurn,
    Paged,
}

/// The records of a client whose policy and role refuse paths. The table
/// changes before the join, or for a paged one behind its first page.
fn joined(limit: u32, deny_all: bool, changes: bool, join: Join) -> Records {
    const ROUTES: usize = 2 * REGISTRATION_PAGE_SIZE + 77;
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    manager.initial_member_replays.min_routes = Some(match join {
        Join::OneTurn => usize::MAX,
        Join::Paged => 1,
    });
    let peer = peer_v4(Ipv4Addr::new(10, 0, 1, 1));
    let (outbound_tx, mut outbound_rx) = mpsc::channel(8192);
    announce_with_otc(&mut manager, &(0..ROUTES), 0);
    if changes && join == Join::OneTurn {
        change_with_otc(&mut manager, ROUTES);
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
    assert_eq!(
        manager.loc_rib.first_table_open(peer),
        join == Join::Paged,
        "{join:?}"
    );
    if join == Join::Paged {
        manager.flush_poll_budget = Duration::ZERO;
        manager.drain_owing_bounded(std::time::Instant::now());
        assert!(manager.loc_rib.first_table_open(peer));
        if changes {
            change_with_otc(&mut manager, ROUTES);
        }
        while manager.owing(peer).is_some() {
            manager.drain_owing_bounded(std::time::Instant::now());
        }
        assert_paced_fallbacks(&manager.metrics, &[]);
    }
    let sent: Vec<_> = std::iter::from_fn(|| outbound_rx.try_recv().ok()).collect();
    records(&manager, peer, &sent)
}

/// The pages of a first table record the paths that policy or the client's
/// role refuses exactly as one turn does.
#[test]
fn a_paged_table_records_denials_and_otc_blocks_as_one_turn_does() {
    for limit in [1, LIMIT, u32::MAX] {
        for deny_all in [false, true] {
            let whole = joined(limit, deny_all, false, Join::OneTurn);
            assert!(!whole.denied.is_empty());
            assert_eq!(whole.otc_reported.is_empty(), deny_all);
            assert_eq!(
                joined(limit, deny_all, false, Join::Paged),
                whole,
                "limit {limit}, deny all {deny_all}"
            );
        }
    }
}

/// An Add-Path client whose role blocks OTC routes still pages its table.
/// The blocked paths are neither held nor sent, and every one is reported in
/// the client's rejected/blocked listing.
#[test]
fn an_add_path_client_with_a_blocking_role_pages_and_reports_otc_blocks() {
    let whole = joined(LIMIT, false, false, Join::OneTurn);
    let paged = joined(LIMIT, false, false, Join::Paged);
    assert!(!paged.otc_blocked.is_empty());
    assert!(!paged.otc_reported.is_empty());
    assert!(
        paged
            .held
            .iter()
            .all(|(prefix, path_id, _)| !paged.otc_blocked.contains(&(*prefix, *path_id))),
        "an OTC-blocked path was sent"
    );
    assert_eq!(
        paged.otc_reported.keys().copied().collect::<BTreeSet<_>>(),
        paged.otc_blocked,
        "the rejected listing missed or added an OTC-blocked path"
    );
    assert_eq!(paged, whole);
}

/// So does one whose rows change, move their OTC mark or leave between its
/// pages.
#[test]
fn a_paged_table_records_changes_between_its_pages() {
    for limit in [1, LIMIT, u32::MAX] {
        let whole = joined(limit, false, true, Join::OneTurn);
        let mut paged = joined(limit, false, true, Join::Paged);
        // The pages also report the blocks a change superseded.
        for key in whole.otc_reported.keys() {
            assert!(paged.otc_reported.contains_key(key), "{key:?}");
        }
        paged.otc_reported.clone_from(&whole.otc_reported);
        assert_eq!(paged, whole, "limit {limit}");
    }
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
    announce_with_otc(&mut manager, &std::iter::once(1), 0);
    let mut blocks = |manager: &RibManager| {
        let sent: Vec<_> = std::iter::from_fn(|| output.try_recv().ok()).collect();
        let records = records(manager, peer, &sent);
        (records.otc_blocked.len(), records.otc_reported.len())
    };
    assert_eq!(blocks(&manager), (1, 1));
    withdraw(&mut manager, 1, std::iter::once(1));
    assert_eq!(blocks(&manager), (0, 0));
    announce_with_otc(&mut manager, &std::iter::once(1), 0);
    assert_eq!(blocks(&manager), (1, 1));
}

/// The source and attributes of each path a client holds.
type Rows = BTreeMap<(Prefix, u32), (PeerId, Arc<[PathAttribute]>)>;

/// The paths of `rows` without their IDs, by prefix and source.
fn paths(rows: &Rows) -> Vec<(Prefix, PeerId, Arc<[PathAttribute]>)> {
    let mut paths: Vec<_> = rows
        .iter()
        .map(|((prefix, _), (source, attributes))| (*prefix, *source, attributes.clone()))
        .collect();
    paths.sort_by_key(|(prefix, source, _)| (*prefix, *source));
    paths
}

/// A manager and one client of it.
struct Rig {
    manager: RibManager,
    peer: PeerId,
    output: mpsc::Receiver<OutboundRouteUpdate>,
    rows: Rows,
    /// IPv4 End-of-RIB markers received, apart from those of refresh answers.
    markers: usize,
    /// The same for IPv6.
    ipv6_markers: usize,
    /// Answers to a route refresh received.
    answers: usize,
    /// Rows an operator's refresh has still to send again.
    unsent: HashSet<(Prefix, u32)>,
    /// Rows received although the client held them as they were.
    repeated: usize,
    policy: Option<PolicyChain>,
    families: Vec<(Afi, Safi)>,
    /// The families with Add-Path.
    add_path: Vec<(Afi, Safi)>,
}

const TABLE: usize = 4 * REGISTRATION_PAGE_SIZE;

impl Rig {
    /// `min_routes` above the table's size sends it in one turn.
    fn join(min_routes: usize, limit: u32) -> Self {
        let (_tx, rx) = mpsc::channel(1);
        let mut manager = seeded(rx, TABLE);
        manager.initial_member_replays.min_routes = Some(min_routes);
        let mut rig = Self {
            manager,
            peer: peer_v4(Ipv4Addr::new(10, 0, 1, 1)),
            output: mpsc::channel(1).1,
            rows: BTreeMap::new(),
            markers: 0,
            ipv6_markers: 0,
            answers: 0,
            unsent: HashSet::new(),
            repeated: 0,
            policy: None,
            families: vec![V4],
            add_path: vec![V4],
        };
        rig.connect(1, limit);
        rig
    }

    /// A client that is sent `families`, amid a selection hold of `held`.
    fn hold(held: (Afi, Safi), families: &[(Afi, Safi)]) -> Self {
        let waiter = peer_v4(Ipv4Addr::new(192, 0, 2, 83));
        let mut rig = Self::join(usize::MAX, LIMIT);
        rig.manager.handle_update(RibUpdate::PeerDown {
            peer: rig.peer,
            session_id: 1,
        });
        rig.manager = rig
            .manager
            .with_selection_deferral(SelectionDeferralConfig {
                timeout: Duration::from_secs(60),
                waiters: vec![SelectionDeferralWaiterConfig {
                    peer: waiter.into(),
                    families: vec![held],
                }],
            });
        rig.manager.initial_member_replays.min_routes = Some(1);
        rig.families = families.to_vec();
        rig.connect(1, LIMIT);
        rig.manager
            .handle_update(RibUpdate::SetPeerGracefulRestartContext {
                peer: waiter,
                session_id: 1,
                peer_restart_state: false,
                peer_gr_helper: true,
                peer_restart_time: 120,
                peer_gr_families: preserved([held]),
                peer_enhanced_refresh: true,
                peer_llgr_families: vec![],
                local_llgr_stale_time: 0,
            });
        let (outbound_tx, _output) = mpsc::channel(64);
        let mut registration = test_peer_up(waiter, 1, outbound_tx);
        let RibUpdate::PeerUp {
            sendable_families, ..
        } = &mut registration
        else {
            unreachable!()
        };
        *sendable_families = vec![held];
        rig.manager.handle_update(registration);
        assert!(rig.manager.selection_deferred(held));
        rig
    }

    /// A client that has the first page of its table.
    fn paged() -> Self {
        let mut rig = Self::join(1, LIMIT);
        assert!(rig.open());
        rig.tick();
        assert!(rig.open());
        assert!(!rig.rows.is_empty() && rig.rows.len() < TABLE);
        rig
    }

    fn open(&self) -> bool {
        self.manager.loc_rib.first_table_open(self.peer)
    }

    fn connect(&mut self, session: u64, limit: u32) {
        let (outbound_tx, output) = mpsc::channel(4096);
        let mut registration = add_path_peer_up(1, limit, outbound_tx);
        let RibUpdate::PeerUp {
            session_id,
            export_policy,
            sendable_families,
            add_path_send_families,
            ..
        } = &mut registration
        else {
            unreachable!()
        };
        *session_id = session;
        *add_path_send_families = add_path_limits(self.add_path.clone(), limit);
        export_policy.clone_from(&self.policy);
        sendable_families.clone_from(&self.families);
        self.manager.handle_update(registration);
        (self.output, self.rows, self.markers) = (output, BTreeMap::new(), 0);
        (self.answers, self.unsent) = (0, HashSet::new());
        self.ipv6_markers = 0;
        self.read();
    }

    /// Receive everything queued.
    fn read(&mut self) {
        while let Ok(update) = self.output.try_recv() {
            if !update.refresh_markers.is_empty() {
                assert_eq!(self.markers, 1, "answered before End-of-RIB");
                self.answers += 1;
            }
            for key in update.unicast_withdrawals() {
                assert!(self.rows.remove(key).is_some(), "{key:?} was not held");
                self.unsent.remove(key);
            }
            for route in update.announce.iter() {
                // The answer to a route refresh does not stand in for them.
                if self.answers == 0 {
                    self.unsent.remove(&(route.prefix, route.path_id));
                }
                let row = (route.peer, route.attributes.iter().cloned().collect());
                let held = self.rows.insert((route.prefix, route.path_id), row.clone());
                self.repeated += usize::from(held == Some(row));
            }
            // The answer to a route refresh carries its own.
            if update.refresh_markers.is_empty() {
                let of = |family| update.end_of_rib.iter().filter(|&f| *f == family).count();
                let [ipv4, ipv6] = [of(V4), of(V6)];
                let early = |(prefix, _): &&(Prefix, u32)| match prefix {
                    Prefix::V4(_) => ipv4 != 0,
                    Prefix::V6(_) => ipv6 != 0,
                };
                let unsent = self.unsent.iter().filter(early).count();
                assert_eq!(unsent, 0, "End-of-RIB before rows of an outbound refresh");
                self.markers += ipv4;
                self.ipv6_markers += ipv6;
            }
        }
    }

    fn tick(&mut self) {
        self.manager.resync_dirty_peers_bounded();
        self.read();
    }

    /// Tick until the client owes nothing. A tick may take many steps: the
    /// log of an uncapped client drains a prefix at a time.
    fn finish(&mut self) {
        self.manager.flush_poll_budget = Duration::from_secs(1);
        for _ in 0..2_000 {
            if self.manager.owing(self.peer).is_none()
                && self.manager.source_departure.is_none()
                && !self.manager.resync_tick_pending()
            {
                assert!(!self.open());
                return;
            }
            // A source's departure takes turns with the drain.
            for _ in 0..8 {
                if self.manager.source_departure.is_some() {
                    self.manager.advance_source_departure();
                }
            }
            self.tick();
        }
        panic!("the table does not finish");
    }

    /// The client got one End-of-RIB and holds what one turn would send it
    /// now, with the same denied paths on record. A path keeps the ID it was first sent with, so IDs can differ.
    fn assert_as_one_turn(&mut self, limit: u32) {
        assert_eq!(self.markers, 1, "one End-of-RIB");
        assert_eq!(self.unsent.len(), 0, "rows a refresh did not send again");
        let rows = paths(&self.rows);
        let denied = records(&self.manager, self.peer, &[]).denied;
        self.manager.initial_member_replays.min_routes = Some(usize::MAX);
        self.manager.handle_update(RibUpdate::PeerDown {
            peer: self.peer,
            session_id: self.manager.outbound_session_ids[&self.peer],
        });
        self.connect(u64::MAX, limit);
        assert!(!self.open());
        let one_turn = paths(&self.rows);
        let one_turn_denied = records(&self.manager, self.peer, &[]).denied;
        assert!(denied == one_turn_denied, "denied paths on record");
        assert!(
            rows == one_turn,
            "{} rows, one turn sends {}",
            rows.len(),
            one_turn.len()
        );
    }

    /// Announce `indices` from one source with new attributes.
    fn change(&mut self, source: u8, indices: impl Iterator<Item = usize>, med: u32) {
        let address = Ipv4Addr::new(10, 0, 0, source);
        let announced = indices
            .map(|index| {
                let mut route = make_route(prefix(index), address);
                AttrSet::edit(&mut route.attributes, |attrs| {
                    attrs.push(PathAttribute::Med(med));
                });
                route
            })
            .collect();
        self.manager
            .handle_update(test_routes_received(peer_v4(address), announced));
        drain_route_chunks(&mut self.manager);
    }

    fn withdraw(&mut self, source: u8, indices: impl Iterator<Item = usize>) {
        withdraw(&mut self.manager, source, indices);
    }

    /// The denied paths on record for the client, and the denials reported.
    fn denials(&self) -> (usize, usize) {
        let events = self.manager.route_event_history.iter();
        let denied = crate::event::RouteEventType::PolicyFiltered;
        (
            records(&self.manager, self.peer, &[]).denied.len(),
            events.filter(|event| event.event_type == denied).count(),
        )
    }

    /// Reload the client's export policy with one that denies `denied`.
    fn reload(&mut self, denied: &[usize]) {
        let denied: Vec<_> = denied.iter().map(|&i| Prefix::V4(prefix(i))).collect();
        self.reload_with(deny_prefixes_chain(&denied));
    }

    fn reload_with(&mut self, policy: PolicyChain) {
        self.policy = Some(policy);
        let (reply, mut result) = oneshot::channel();
        self.manager
            .handle_update(RibUpdate::ReplacePeerExportPolicy {
                peer: self.peer,
                expected_registration: None,
                export_policy: self.policy.clone(),
                reply,
            });
        result.try_recv().unwrap().unwrap();
        self.read();
    }

    /// An operator's outbound refresh.
    fn refresh(&mut self) {
        self.read();
        (self.answers, self.unsent) = (0, self.rows.keys().copied().collect());
        let (reply, mut result) = oneshot::channel();
        self.manager.handle_update(RibUpdate::RefreshPeerOutbound {
            peer: self.peer,
            reply,
            done: None,
        });
        result.try_recv().unwrap().unwrap();
        self.read();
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

/// Changes behind the scan and ahead of it, growth that moves the buckets it
/// has read, and a source that leaves all keep the table paged and exact.
#[test]
fn a_paged_table_takes_changes_between_its_pages() {
    for limit in [1, LIMIT, u32::MAX] {
        let mut rig = Rig::join(1, limit);
        for step in 0..3 {
            rig.tick();
            rig.change(2, (step..TABLE).step_by(5), 7);
            rig.withdraw(1, (step..TABLE).step_by(9));
            assert!(rig.open());
        }
        // Past the map's load factor, so its buckets move.
        rig.change(3, TABLE..4 * TABLE, 3);
        rig.manager.handle_update(RibUpdate::PeerDown {
            peer: peer_v4(Ipv4Addr::new(10, 0, 0, 2)),
            session_id: 0,
        });
        drain_route_chunks(&mut rig.manager);
        assert!(rig.open());
        assert_eq!(rig.markers, 0);
        rig.finish();
        assert_paced_fallbacks(&rig.manager.metrics, &[]);
        rig.assert_as_one_turn(limit);
    }
}

/// Steady changes to the table do not hold its End-of-RIB back.
#[test]
fn a_paged_table_ends_under_steady_changes() {
    let mut rig = Rig::paged();
    let mut ticks = 0;
    while rig.markers == 0 {
        ticks += 1;
        assert!(ticks < 60, "End-of-RIB starved");
        rig.change(2, (0..TABLE).step_by(4), ticks);
        rig.tick();
    }
    rig.finish();
    assert_paced_fallbacks(&rig.manager.metrics, &[]);
    rig.assert_as_one_turn(LIMIT);
}

/// An export-policy reload and an operator's refresh start the pages over.
/// Neither reads the table in its own turn.
#[test]
fn a_resync_restarts_a_paged_table() {
    let mut rig = Rig::paged();
    let read = candidate_paths_read();
    assert!(read > 0);
    let denied: Vec<_> = (0..TABLE).step_by(3).collect();
    rig.reload(&denied);
    assert!(rig.open());
    assert_eq!(candidate_paths_read(), read);
    assert_eq!(rig.markers, 0);
    rig.finish();
    assert_eq!(rig.rows.len(), (TABLE - denied.len()) * LIMIT as usize);
    assert_paced_fallbacks(
        &rig.manager.metrics,
        &[("initial_replay", "already_dirty", 1.0)],
    );
    rig.assert_as_one_turn(LIMIT);

    let mut rig = Rig::paged();
    let read = candidate_paths_read();
    rig.refresh();
    assert!(rig.open());
    assert_eq!(candidate_paths_read(), read);
    rig.finish();
    assert_paced_fallbacks(
        &rig.manager.metrics,
        &[("initial_replay", "forced_resync", 1.0)],
    );
    rig.assert_as_one_turn(LIMIT);
}

/// A resync before the first page starts nothing over. The client holds no
/// row to send again, so a change amid the pages goes out once.
#[test]
fn a_resync_ahead_of_the_first_page_changes_nothing() {
    let mut rig = Rig::join(1, LIMIT);
    rig.reload(&[1, 2, 3]);
    rig.refresh();
    assert!(rig.manager.loc_rib.first_table_unread(rig.peer));
    rig.tick();
    rig.change(1, 0..TABLE, 7);
    assert!(rig.open());
    rig.finish();
    assert_eq!(rig.repeated, 0, "rows sent twice");
    assert_paced_fallbacks(&rig.manager.metrics, &[]);
    rig.assert_as_one_turn(LIMIT);
}

/// Reloads that arrive faster than the pages do not hold the table back: the
/// ninth is one turn.
#[test]
fn repeated_reloads_finish_a_paged_table() {
    let mut rig = Rig::paged();
    for reload in 1..=9 {
        rig.reload(&[reload, reload + 7]);
        assert_eq!(rig.open(), reload < 9, "reload {reload}");
        rig.tick();
    }
    rig.finish();
    assert_paced_fallbacks(
        &rig.manager.metrics,
        &[
            ("initial_replay", "already_dirty", 8.0),
            ("initial_replay", "lag", 1.0),
        ],
    );
    rig.assert_as_one_turn(LIMIT);
}

/// A resync sends the client's other families at once and leaves its unicast
/// rows, and their End-of-RIB, to the pages.
#[test]
fn a_resync_of_another_family_keeps_the_table_paged() {
    const EVPN: (Afi, Safi) = (Afi::L2Vpn, Safi::Evpn);
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = seeded(rx, TABLE);
    let source = Ipv4Addr::new(10, 0, 0, 1);
    let mut update = test_routes_received(peer_v4(source), Vec::new());
    let RibUpdate::RoutesReceived { evpn_announced, .. } = &mut update else {
        unreachable!()
    };
    evpn_announced.push(make_evpn_imet(source, 7));
    manager.handle_update(update);
    drain_route_chunks(&mut manager);
    let peer = peer_v4(Ipv4Addr::new(10, 0, 1, 1));
    let (outbound_tx, mut output) = mpsc::channel(4096);
    let mut registration = add_path_peer_up(1, LIMIT, outbound_tx);
    let RibUpdate::PeerUp {
        sendable_families, ..
    } = &mut registration
    else {
        unreachable!()
    };
    *sendable_families = vec![V4, EVPN];
    manager.handle_update(registration);
    assert!(manager.loc_rib.first_table_open(peer));
    let (mut rows, mut evpn, mut markers) = (HashSet::new(), 0, Vec::new());
    let mut read = |manager: &mut RibManager| {
        manager.resync_dirty_peers_bounded();
        while let Ok(update) = output.try_recv() {
            rows.extend(
                update
                    .announce
                    .iter()
                    .map(|route| (route.prefix, route.path_id)),
            );
            evpn += update.evpn_announce.len();
            markers.extend(update.end_of_rib.iter().copied());
        }
        (rows.len(), evpn, markers.clone())
    };
    assert_eq!(read(&mut manager).1, 1);
    manager.mark_outbound_dirty(peer);
    // Dirty, so that the resync may carry markers, and forced, so that it
    // sends the EVPN route again.
    let (reply, mut result) = oneshot::channel();
    manager.handle_update(RibUpdate::RefreshPeerOutbound {
        peer,
        reply,
        done: None,
    });
    result.try_recv().unwrap().unwrap();
    let (rows, evpn, markers) = read(&mut manager);
    assert_eq!(evpn, 2);
    assert!(!manager.dirty_peers.contains(&peer), "resynced");
    assert!(manager.loc_rib.first_table_open(peer));
    assert!(
        rows < TABLE && markers == [EVPN],
        "{rows} rows, {markers:?}"
    );
    while manager.owing(peer).is_some() {
        read(&mut manager);
    }
    let (rows, _, markers) = read(&mut manager);
    assert_eq!(rows, TABLE * LIMIT as usize);
    assert_eq!(markers, [EVPN, V4]);
    assert_paced_fallbacks(
        &manager.metrics,
        &[("initial_replay", "forced_resync", 1.0)],
    );
}

/// A restart selection hold of a family the client is not sent leaves its
/// table alone: a resync during the hold restarts it like any other.
#[test]
fn a_hold_of_another_family_leaves_the_table_alone() {
    let mut rig = Rig::hold((Afi::Ipv6, Safi::Unicast), &[V4]);
    rig.tick();
    assert!(rig.open());
    rig.manager.mark_outbound_dirty(rig.peer);
    rig.tick();
    assert!(rig.open() && rig.rows.len() < TABLE);
    rig.finish();
    assert_paced_fallbacks(
        &rig.manager.metrics,
        &[("initial_replay", "already_dirty", 1.0)],
    );
    rig.assert_as_one_turn(LIMIT);
}

/// A prefix limit set amid the table caps the pages behind it. A resync under
/// a limit is one turn.
#[test]
fn a_new_prefix_limit_caps_a_paged_table() {
    let mut rig = Rig::paged();
    let cap = TABLE - 100;
    super::local_route_export::install_prefix_limits(
        &mut rig.manager,
        1,
        rig.peer,
        u32::try_from(cap).unwrap(),
    );
    rig.tick();
    assert!(rig.open());
    rig.finish();
    let prefixes: HashSet<_> = rig.rows.keys().map(|(prefix, _)| prefix).collect();
    assert_eq!((prefixes.len(), rig.markers), (cap, 1));
    assert_paced_fallbacks(&rig.manager.metrics, &[]);

    let mut rig = Rig::paged();
    let cap = u32::try_from(TABLE).unwrap();
    super::local_route_export::install_prefix_limits(&mut rig.manager, 1, rig.peer, cap);
    rig.reload(&[1, 2, 3]);
    assert!(!rig.open());
    rig.finish();
    assert_paced_fallbacks(
        &rig.manager.metrics,
        &[("initial_replay", "already_dirty", 1.0)],
    );
    rig.assert_as_one_turn(LIMIT);
}

/// Apply a limit for one page, then remove it. A tight limit admits one
/// more prefix; a loose one admits the whole page.
fn limit_one_page(rig: &mut Rig, txn: u64, tight: bool) {
    use super::local_route_export::install_prefix_limits;
    let max = if tight {
        rig.rows.len() / LIMIT as usize + 1
    } else {
        TABLE
    };
    install_prefix_limits(&mut rig.manager, txn, rig.peer, u32::try_from(max).unwrap());
    rig.tick();
    assert_eq!(rig.manager.outbound_blocking(rig.peer, V4.0), tight);
    assert!(rig.open());
    install_prefix_limits(&mut rig.manager, txn + 1, rig.peer, 0);
}

#[test]
fn removing_a_mid_table_limit_does_not_duplicate_add_path_rows() {
    for tight in [false, true] {
        let mut rig = Rig::paged();
        let start = candidate_paths_read();
        limit_one_page(&mut rig, 1, tight);
        for _ in 0..100 {
            let before = candidate_paths_read();
            rig.tick();
            assert_eq!(rig.repeated, 0, "tight: {tight}");
            assert!(
                candidate_paths_read() - before <= REGISTRATION_PAGE_SIZE * usize::from(SOURCES)
            );
            if rig.markers != 0 {
                break;
            }
        }
        assert_eq!((rig.rows.len(), rig.markers), (TABLE * LIMIT as usize, 1));
        assert!(!rig.manager.outbound_limit_recovery_pending());
        if !tight {
            assert!(candidate_paths_read() - start < TABLE * usize::from(SOURCES));
        }
        rig.assert_as_one_turn(LIMIT);
    }
}

#[test]
fn a_reinstalled_limit_does_not_repeat_the_table_after_the_marker() {
    for prefixes in [TABLE, TABLE / 2] {
        let mut rig = Rig::paged();
        limit_one_page(&mut rig, 1, true);
        let max = u32::try_from(prefixes).unwrap();
        super::local_route_export::install_prefix_limits(&mut rig.manager, 3, rig.peer, max);
        rig.finish();
        assert_eq!(
            (rig.rows.len(), rig.markers, rig.repeated),
            (prefixes * LIMIT as usize, 1, 0)
        );
        assert!(!rig.manager.outbound_limit_recovery_pending());
        assert_eq!(
            rig.manager.outbound_blocking(rig.peer, V4.0),
            prefixes < TABLE
        );
        assert_eq!(
            rig.manager.outbound_prefix_limit_rows(rig.peer)[0].limit,
            Some(max)
        );
    }
}

#[test]
fn a_held_vpn_does_not_keep_the_unicast_recovery_open() {
    const VPN: (Afi, Safi) = (Afi::Ipv4, Safi::MplsVpn);
    let mut rig = Rig::hold(VPN, &[V4, VPN]);
    rig.tick();
    limit_one_page(&mut rig, 1, true);
    rig.finish();
    assert!(rig.manager.selection_deferred(VPN));
    assert!(!rig.manager.outbound_limit_recovery_pending());
    assert_eq!(rig.repeated, 0);
    rig.assert_as_one_turn(LIMIT);
}

#[test]
fn a_limit_repair_does_not_force_the_same_pages_twice() {
    let mut rig = Rig::paged();
    let requested = rig.rows.len();
    rig.refresh();
    rig.tick();
    assert_eq!(rig.repeated, requested);
    limit_one_page(&mut rig, 1, true);
    rig.finish();
    assert_eq!(rig.repeated, requested);
    assert!(!rig.manager.outbound_limit_recovery_pending());
    rig.assert_as_one_turn(LIMIT);
}

#[test]
fn a_second_limit_during_recovery_keeps_the_first_table_paged() {
    let mut rig = Rig::paged();
    limit_one_page(&mut rig, 1, true);
    // Reinstall before the next tick. Let the scan reach new prefixes.
    super::local_route_export::install_prefix_limits(
        &mut rig.manager,
        3,
        rig.peer,
        u32::try_from(rig.rows.len() / LIMIT as usize + 1).unwrap(),
    );
    for _ in 0..10 {
        rig.tick();
        if rig.manager.outbound_blocking(rig.peer, V4.0) {
            break;
        }
    }
    assert!(rig.open() && rig.manager.outbound_blocking(rig.peer, V4.0));
    super::local_route_export::install_prefix_limits(&mut rig.manager, 4, rig.peer, 0);
    rig.finish();
    assert_eq!(rig.repeated, 0);
    assert!(!rig.manager.outbound_limit_recovery_pending());
    assert_paced_fallbacks(
        &rig.manager.metrics,
        &[("initial_replay", "prefix_limit", 2.0)],
    );
    rig.assert_as_one_turn(LIMIT);
}

#[test]
fn a_removed_limit_follows_the_first_table_until_completion_or_abort() {
    for abort in [false, true] {
        let mut rig = Rig::paged();
        limit_one_page(&mut rig, 1, true);
        let spent = crate::OutboundCharge::new(
            &rig.manager.outbound_credit_handle(rig.peer),
            rig.manager.outbound_row_credit(),
        );
        let before = rig.rows.len();
        rig.tick();
        assert!(rig.open());
        assert_eq!((rig.rows.len(), rig.markers), (before, 0));
        drop(spent);
        if abort {
            fall_off_the_change_log(&mut rig);
        }
        rig.finish();
        assert!(!rig.manager.outbound_limit_recovery_pending());
        assert_eq!(rig.repeated, 0);
        rig.assert_as_one_turn(LIMIT);
    }
}

#[test]
fn a_limit_rewind_past_the_restart_budget_hands_recovery_to_the_resync() {
    use crate::manager::initial_member_replay::MAX_REARMS;
    let mut rig = Rig::paged();
    for i in 0..MAX_REARMS {
        rig.reload(&[usize::from(i)]);
        rig.tick();
    }
    limit_one_page(&mut rig, 1, true);
    assert!(!rig.open());
    rig.finish();
    assert!(!rig.manager.outbound_limit_recovery_pending());
    assert_paced_fallbacks(
        &rig.manager.metrics,
        &[
            ("initial_replay", "already_dirty", f64::from(MAX_REARMS)),
            ("initial_replay", "lag", 1.0),
        ],
    );
    rig.assert_as_one_turn(LIMIT);
}

#[test]
fn reconnect_during_limit_recovery_gets_one_new_table() {
    let mut rig = Rig::paged();
    limit_one_page(&mut rig, 1, true);
    rig.connect(2, LIMIT);
    assert!(rig.open());
    rig.finish();
    assert_eq!(
        (rig.rows.len(), rig.markers, rig.repeated),
        (TABLE * LIMIT as usize, 1, 0)
    );
    assert!(!rig.manager.outbound_limit_recovery_pending());
}

/// Inserts that keep moving the Loc-RIB's buckets start the scan's shard over.
/// Once that spent the scan's budget the table goes out in one turn, and the
/// clients behind it get theirs.
#[test]
fn a_table_whose_buckets_keep_moving_ends_in_one_turn() {
    use crate::manager::first_group_build::BEHIND_TURNS_BEFORE_SEAL;
    let mut rig = Rig::paged();
    let (outbound_tx, mut behind) = mpsc::channel(4096);
    rig.manager
        .handle_update(add_path_peer_up(2, LIMIT, outbound_tx));
    let peer = rig.peer;
    let rewinds = |rig: &mut Rig, count| rig.manager.loc_rib.set_first_table_rewinds(peer, count);
    rewinds(&mut rig, BEHIND_TURNS_BEFORE_SEAL - 1);
    rig.tick();
    assert!(rig.open());
    for _ in 0..4 {
        rewinds(&mut rig, BEHIND_TURNS_BEFORE_SEAL);
        rig.tick();
        if !rig.open() {
            break;
        }
    }
    assert!(!rig.open(), "the scan goes on");
    rig.finish();
    assert_paced_fallbacks(&rig.manager.metrics, &[("initial_replay", "lag", 1.0)]);
    let sent: Vec<_> = std::iter::from_fn(|| behind.try_recv().ok()).collect();
    let rows: usize = sent.iter().map(|update| update.announce.len()).sum();
    assert_eq!(rows, TABLE * LIMIT as usize);
    rig.assert_as_one_turn(LIMIT);
}

/// A client that leaves or reconnects takes its scan with it. The new
/// session gets a whole table of its own.
#[test]
fn a_paged_table_ends_with_its_session() {
    let mut rig = Rig::paged();
    rig.manager.handle_update(RibUpdate::PeerDown {
        peer: rig.peer,
        session_id: 1,
    });
    assert_eq!(rig.manager.loc_rib.first_tables().count(), 0);

    let mut rig = Rig::paged();
    // A replacement session, before the old one ends.
    rig.connect(2, LIMIT);
    assert!(rig.manager.loc_rib.first_table_unread(rig.peer));
    rig.finish();
    assert_eq!(rig.rows.len(), TABLE * LIMIT as usize);
    assert_eq!(rig.markers, 1);
    assert_paced_fallbacks(&rig.manager.metrics, &[]);
}

/// A route refresh behind a paged table is answered after its End-of-RIB.
#[test]
fn a_refresh_waits_for_the_paged_table() {
    let mut rig = Rig::paged();
    rig.manager.handle_update(RibUpdate::RouteRefreshRequest {
        peer: rig.peer,
        session_id: 1,
        afi: Afi::Ipv4,
        safi: Safi::Unicast,
        queued: Arc::new(std::sync::atomic::AtomicBool::new(true)),
    });
    assert!(rig.open());
    assert!(rig.output.is_empty(), "answered in one turn");
    let mut order = Vec::new();
    let mut ticks = 0;
    while order.last() != Some(&"refresh") {
        ticks += 1;
        assert!(ticks < 100, "the refresh is not answered");
        while let Ok(update) = rig.output.try_recv() {
            if !update.end_of_rib.is_empty() {
                order.push("end-of-rib");
            }
            if !update.refresh_markers.is_empty() {
                order.push("refresh");
            }
        }
        rig.manager.resync_dirty_peers_bounded();
    }
    assert_eq!(order[0], "end-of-rib");
    assert_paced_fallbacks(&rig.manager.metrics, &[]);
}

/// Shutdown amid the table withdraws what left and sends no End-of-RIB.
#[test]
fn shutdown_amid_a_paged_table_withdraws_and_sends_no_marker() {
    shutdown_amid_a_paged_table(Rig::paged());
    let mut rig = Rig::paged();
    limit_one_page(&mut rig, 1, true);
    shutdown_amid_a_paged_table(rig);
}

fn shutdown_amid_a_paged_table(mut rig: Rig) {
    let gone = (0..TABLE)
        .find(|&index| rig.rows.contains_key(&(Prefix::V4(prefix(index)), 1)))
        .unwrap();
    for source in 1..=SOURCES {
        rig.withdraw(source, std::iter::once(gone));
    }
    rig.manager.owing_close_flush();
    rig.read();
    assert_eq!(rig.markers, 0, "the table was not finished");
    assert!(rig.rows.keys().all(|(p, _)| *p != Prefix::V4(prefix(gone))));
}

/// The oldest join is served first. While it does not read, its credit or its
/// channel is spent and the next one is served. Neither holds back another
/// client's owed withdrawal.
#[test]
fn first_tables_go_out_in_join_order_past_a_client_that_does_not_read() {
    past_a_client_that_does_not_read(4096);
    past_a_client_that_does_not_read(2);
}

fn past_a_client_that_does_not_read(channel: usize) {
    const CREDIT: usize = 3 * REGISTRATION_PAGE_SIZE;
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = seeded(rx, TABLE).with_outbound_row_credit(CREDIT);
    let peer = |client| peer_v4(Ipv4Addr::new(10, 0, 1, client));
    let join = |manager: &mut RibManager, client, channel| {
        let (outbound_tx, output) = mpsc::channel(channel);
        manager.handle_update(add_path_peer_up(client, LIMIT, outbound_tx));
        output
    };
    // The highest address, so its turn comes behind the scanning clients.
    let mut settled = join(&mut manager, 9, 4096);
    while manager.owing(peer(9)).is_some() {
        manager.resync_dirty_peers_bounded();
        while settled.try_recv().is_ok() {}
    }
    // Joined in an order that is not address order.
    let mut first = join(&mut manager, 7, channel);
    let mut second = join(&mut manager, 5, 4096);
    let mut third = join(&mut manager, 3, 4096);
    let spent = crate::OutboundCharge::new(&manager.outbound_credit_handle(peer(9)), CREDIT);
    withdraw(&mut manager, 1, std::iter::once(0));
    assert!(settled.try_recv().is_err());
    drop(spent);

    // The first client never reads. Both others do.
    let mut order = Vec::new();
    let mut withdrawn_after = None;
    for tick in 0..200 {
        manager.resync_dirty_peers_bounded();
        if settled.try_recv().is_ok() {
            withdrawn_after.get_or_insert(tick);
        }
        for (client, output) in [(5, &mut second), (3, &mut third)] {
            while let Ok(update) = output.try_recv() {
                if !update.end_of_rib.is_empty() {
                    order.push(client);
                }
            }
        }
        if order.len() == 2 {
            break;
        }
    }
    assert_eq!(order, [5, 3], "in join order");
    assert!(withdrawn_after.unwrap() <= 8, "{withdrawn_after:?}");
    assert!(manager.loc_rib.first_table_open(peer(7)));
    assert!(!first.is_empty(), "it was served before it stalled");
    // It reads again, and its table goes on.
    let mut rows = 0;
    while manager.owing(peer(7)).is_some() {
        while let Ok(update) = first.try_recv() {
            rows += update.announce.len();
        }
        manager.resync_dirty_peers_bounded();
    }
    while let Ok(update) = first.try_recv() {
        rows += update.announce.len();
    }
    assert!(rows >= TABLE * LIMIT as usize);
    assert_paced_fallbacks(&manager.metrics, &[]);
}

/// Stop reading while the table keeps replacing its prefixes, until the client
/// falls off the change log.
fn fall_off_the_change_log(rig: &mut Rig) {
    let _spent = crate::OutboundCharge::new(
        &rig.manager.outbound_credit_handle(rig.peer),
        rig.manager.outbound_row_credit(),
    );
    let mut next = TABLE;
    while !rig.manager.owed_row_evicted.contains(&rig.peer) {
        assert!(next < 40 * TABLE, "the log keeps growing");
        rig.change(1, next..next + REGISTRATION_PAGE_SIZE, 1);
        rig.withdraw(1, next..next + REGISTRATION_PAGE_SIZE);
        next += REGISTRATION_PAGE_SIZE;
    }
    assert!(!rig.open());
}

/// A client that stops reading falls off the change log. The tick then resyncs
/// it, and counts why.
#[test]
fn a_stopped_reader_falls_back_once_the_change_log_passes_it() {
    let mut rig = Rig::paged();
    fall_off_the_change_log(&mut rig);
    rig.finish();
    assert_paced_fallbacks(&rig.manager.metrics, &[("owed_rows", "owed_row_cap", 1.0)]);
    rig.assert_as_one_turn(LIMIT);
}

/// Whatever ends the pages of an unfinished outbound refresh passes the refresh
/// on. The rows sent before it go out again, once with End-of-RIB, and a route
/// refresh is answered behind that.
#[test]
fn a_fallback_finishes_an_outbound_refresh() {
    use crate::manager::first_group_build::BEHIND_TURNS_BEFORE_SEAL;
    type End = fn(&mut Rig);
    type Causes = &'static [(&'static str, &'static str, f64)];
    const REFRESH: (&str, &str, f64) = ("initial_replay", "forced_resync", 1.0);
    const LAG: (&str, &str, f64) = ("initial_replay", "lag", 1.0);
    let ends: [(End, Causes); 4] = [
        (
            fall_off_the_change_log,
            &[REFRESH, ("owed_rows", "owed_row_cap", 1.0)],
        ),
        // A resync under a new prefix limit.
        (
            |rig| {
                let limit = u32::try_from(TABLE).unwrap();
                let peer = rig.peer;
                super::local_route_export::install_prefix_limits(&mut rig.manager, 1, peer, limit);
                rig.reload(&[1]);
            },
            &[("initial_replay", "already_dirty", 1.0), REFRESH],
        ),
        // More restarts than one table has.
        (
            |rig| {
                for reload in 1..=8 {
                    rig.tick();
                    rig.reload(&[reload]);
                }
            },
            &[("initial_replay", "already_dirty", 7.0), REFRESH, LAG],
        ),
        // Buckets that keep moving.
        (
            |rig| {
                let budget = BEHIND_TURNS_BEFORE_SEAL;
                let loc_rib = &mut rig.manager.loc_rib;
                loc_rib.set_first_table_rewinds(rig.peer, budget);
                rig.tick();
            },
            &[REFRESH, LAG],
        ),
    ];
    let mut lost = Vec::new();
    for (end, causes) in ends {
        let mut rig = Rig::paged();
        // Three pages, so that one more does not cover them.
        rig.tick();
        rig.tick();
        rig.refresh();
        assert!(rig.open());
        rig.manager.handle_update(RibUpdate::RouteRefreshRequest {
            peer: rig.peer,
            session_id: 1,
            afi: Afi::Ipv4,
            safi: Safi::Unicast,
            queued: Arc::new(std::sync::atomic::AtomicBool::new(true)),
        });
        end(&mut rig);
        assert!(!rig.open(), "{causes:?}");
        rig.finish();
        assert!(rig.answers > 0, "{causes:?}");
        assert_paced_fallbacks(&rig.manager.metrics, causes);
        lost.push(std::mem::take(&mut rig.unsent).len());
        rig.assert_as_one_turn(LIMIT);
    }
    assert_eq!(lost, [0; 4], "rows the refresh did not send again");
}

/// A route that leaves amid the pages of an outbound refresh and comes back as
/// it was behind them is sent again too, from the change log. A route refresh
/// that takes over the rest of the log does the same: the row goes out ahead of
/// End-of-RIB and of the answer ([`Rig::read`] checks the order).
#[test]
fn an_outbound_refresh_covers_a_route_that_came_back() {
    #[derive(Debug, PartialEq)]
    enum Request {
        None,
        /// Pending when the last page goes out.
        AmidPages,
        BehindPages,
    }
    for request in [Request::None, Request::AmidPages, Request::BehindPages] {
        let mut rig = Rig::paged();
        rig.tick();
        rig.refresh();
        let gone = 0..64;
        for source in 1..=SOURCES {
            rig.withdraw(source, gone.clone());
        }
        let mut ticks = 0;
        while rig.manager.loc_rib.first_table_pages_left(rig.peer) {
            ticks += 1;
            assert!(ticks < 40);
            rig.tick();
        }
        // More than one step of the log ahead of the route.
        rig.change(1, gone.end..TABLE, 1);
        for source in 1..=SOURCES {
            let address = Ipv4Addr::new(10, 0, 0, source);
            let routes = gone.clone().map(|index| make_route(prefix(index), address));
            rig.manager
                .handle_update(test_routes_received(peer_v4(address), routes.collect()));
            drain_route_chunks(&mut rig.manager);
        }
        let ask = |rig: &mut Rig| {
            rig.manager.handle_update(RibUpdate::RouteRefreshRequest {
                peer: rig.peer,
                session_id: 1,
                afi: Afi::Ipv4,
                safi: Safi::Unicast,
                queued: Arc::new(std::sync::atomic::AtomicBool::new(true)),
            });
        };
        if request == Request::AmidPages {
            ask(&mut rig);
        }
        while rig.open() {
            ticks += 1;
            assert!(ticks < 80);
            rig.tick();
        }
        if request != Request::AmidPages {
            assert!(!rig.unsent.is_empty() && rig.markers == 0, "in the log");
        }
        if request == Request::BehindPages {
            ask(&mut rig);
        }
        while rig.markers == 0 {
            ticks += 1;
            assert!(ticks < 120);
            rig.tick();
        }
        rig.finish();
        assert_eq!(rig.answers > 0, request != Request::None, "{request:?}");
        rig.assert_as_one_turn(LIMIT);
    }
}

/// A resync that a restart selection hold of another family keeps open would
/// hold the pages back until the release. The table goes out in its turn.
#[test]
fn a_resync_under_a_hold_of_another_family_is_one_turn() {
    const VPN: (Afi, Safi) = (Afi::Ipv4, Safi::MplsVpn);
    for force in [false, true] {
        let mut rig = Rig::hold(VPN, &[V4, VPN]);
        rig.tick();
        assert!(rig.open());
        assert!(rig.manager.selection_resync_held(rig.peer));
        if force {
            rig.refresh();
        } else {
            rig.reload(&[1, 2, 3]);
        }
        rig.finish();
        assert!(rig.manager.selection_deferred(VPN));
        let cause = if force {
            "forced_resync"
        } else {
            "already_dirty"
        };
        assert_paced_fallbacks(&rig.manager.metrics, &[("initial_replay", cause, 1.0)]);
        rig.assert_as_one_turn(LIMIT);
    }
}

/// Pages that start over under the same policy report no denied path twice.
#[test]
fn a_restarted_table_reports_each_denial_once() {
    let mut rig = Rig::join(usize::MAX, LIMIT);
    rig.manager.handle_update(RibUpdate::PeerDown {
        peer: rig.peer,
        session_id: 1,
    });
    let denied: Vec<_> = (0..TABLE).step_by(8).collect();
    let prefixes: Vec<_> = denied.iter().map(|&i| Prefix::V4(prefix(i))).collect();
    rig.policy = Some(deny_prefixes_chain(&prefixes));
    let (_, seen) = rig.denials();
    rig.manager.initial_member_replays.min_routes = Some(1);
    rig.connect(1, LIMIT);
    rig.tick();
    rig.tick();
    let (_, paged) = rig.denials();
    assert!(rig.open() && paged > seen, "the pages denied something");
    rig.refresh();
    assert!(rig.open());
    rig.finish();
    let (paths, events) = rig.denials();
    assert_eq!(events - seen, denied.len() * usize::from(SOURCES));
    assert_eq!(paths, events - seen, "paths on record");
    rig.assert_as_one_turn(LIMIT);
}

/// A client that waits for its first page needs nothing from the change log:
/// its pages read the table as it is by then. It keeps its paged table.
#[test]
fn the_change_log_does_not_pass_a_client_that_waits_for_its_turn() {
    let mut rig = Rig::paged();
    let (outbound_tx, mut output) = mpsc::channel(4096);
    rig.manager
        .handle_update(add_path_peer_up(2, LIMIT, outbound_tx));
    let waits = rig.manager.loc_rib.first_tables().map(|(_, peer)| peer);
    let waits = waits.max_by_key(|&peer| peer != rig.peer).unwrap();
    fall_off_the_change_log(&mut rig);
    rig.finish();
    assert_paced_fallbacks(&rig.manager.metrics, &[("owed_rows", "owed_row_cap", 1.0)]);
    let mut rows = HashSet::new();
    while let Ok(update) = output.try_recv() {
        assert!(update.unicast_withdrawals().next().is_none());
        rows.extend(update.announce.iter().map(|route| route.prefix));
    }
    assert_eq!(rows.len(), TABLE);
    assert!(rig.manager.owing(waits).is_none());
    rig.assert_as_one_turn(LIMIT);
}

/// Without an Add-Path cap a page still goes out in one or two updates.
#[test]
fn an_uncapped_table_is_not_sent_a_prefix_at_a_time() {
    let mut rig = Rig::join(1, u32::MAX);
    assert!(
        rig.open() && rig.rows.is_empty(),
        "nothing went out at once"
    );
    let (mut updates, mut rows, mut markers) = (0, 0, 0);
    while rig.manager.owing(rig.peer).is_some() {
        rig.manager.resync_dirty_peers_bounded();
        while let Ok(update) = rig.output.try_recv() {
            updates += 1;
            rows += update.announce.len();
            markers += update.end_of_rib.len();
        }
    }
    assert_eq!((rows, markers), (TABLE * usize::from(SOURCES), 1));
    let pages = 2 * TABLE / REGISTRATION_PAGE_SIZE;
    assert!(updates <= 2 * pages + 2, "{updates} updates");
}

/// The `index`th IPv6 route of the first source.
fn ipv6_route(index: usize) -> Route {
    let mut route = make_route(prefix(index), Ipv4Addr::new(10, 0, 0, 1));
    let index = u128::try_from(index).unwrap();
    route.prefix = Prefix::V6(rustbgpd_wire::Ipv6Prefix::new(
        std::net::Ipv6Addr::from((0x2001_0db8 << 96) | (index << 80)),
        48,
    ));
    route.next_hop = "2001:db8::1".parse().unwrap();
    route
}

/// [`TABLE`] IPv6 routes from the first source.
fn announce_ipv6(manager: &mut RibManager) {
    let source = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    let announced = (0..TABLE).map(ipv6_route).collect();
    manager.handle_update(test_routes_received(source, announced));
    drain_route_chunks(manager);
}

/// Both unicast families page from one scan, each with its own End-of-RIB.
/// A client with one of them is sent only that one.
#[test]
fn a_dual_stack_table_is_paged_for_both_families() {
    for families in [vec![V4], vec![V6], vec![V4, V6]] {
        let (_tx, rx) = mpsc::channel(1);
        let mut manager = seeded(rx, TABLE);
        announce_ipv6(&mut manager);

        let (outbound_tx, mut output) = mpsc::channel(4096);
        let mut registration = add_path_peer_up(1, LIMIT, outbound_tx);
        let RibUpdate::PeerUp {
            sendable_families,
            add_path_send_families,
            ..
        } = &mut registration
        else {
            unreachable!()
        };
        sendable_families.clone_from(&families);
        *add_path_send_families = add_path_limits(families.clone(), LIMIT);
        manager.handle_update(registration);
        let peer = peer_v4(Ipv4Addr::new(10, 0, 1, 1));
        assert!(manager.loc_rib.first_table_open(peer));
        let mut rows = [0, 0];
        let mut markers = Vec::new();
        while manager.owing(peer).is_some() {
            manager.resync_dirty_peers_bounded();
            while let Ok(update) = output.try_recv() {
                for route in update.announce.iter() {
                    rows[usize::from(matches!(route.prefix, Prefix::V6(_)))] += 1;
                }
                markers.extend(update.end_of_rib.iter().copied());
            }
        }
        // One source has the IPv6 rows, three the IPv4 ones.
        let expected = [
            usize::from(families.contains(&V4)) * TABLE * LIMIT as usize,
            usize::from(families.contains(&V6)) * TABLE,
        ];
        assert_eq!(rows, expected, "{families:?}");
        assert_eq!(markers.len(), families.len());
        assert!(families.iter().all(|family| markers.contains(family)));
        assert_paced_fallbacks(&manager.metrics, &[]);
    }
}

/// Random changes, refreshes, reloads and source restarts between the pages
/// leave the client with what one turn would send it.
#[test]
fn random_events_between_pages_leave_an_exact_table() {
    for seed in 1..=8_u64 {
        let mut state = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15);
        let mut next = |bound: usize| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            usize::try_from(state >> 33).unwrap() % bound
        };
        let limit = [1, LIMIT, u32::MAX][next(3)];
        let mut rig = Rig::join(1, limit);
        assert!(rig.open());
        for med in 0..12 {
            let source = u8::try_from(1 + next(usize::from(SOURCES))).unwrap();
            let start = next(2 * TABLE);
            let indices = (start..start + next(TABLE)).step_by(1 + next(9));
            match next(12) {
                0..=3 => rig.change(source, indices, med),
                4..=6 => rig.withdraw(source, indices),
                7 => {
                    let source = peer_v4(Ipv4Addr::new(10, 0, 0, source));
                    rig.manager.handle_update(RibUpdate::PeerDown {
                        peer: source,
                        session_id: 0,
                    });
                    drain_source_departure(&mut rig.manager);
                    register_test_peer(&mut rig.manager, source, 0);
                }
                8 => rig.manager.handle_update(RibUpdate::RouteRefreshRequest {
                    peer: rig.peer,
                    session_id: 1,
                    afi: Afi::Ipv4,
                    safi: Safi::Unicast,
                    queued: Arc::new(std::sync::atomic::AtomicBool::new(true)),
                }),
                9 => rig.refresh(),
                10 => rig.reload(&indices.collect::<Vec<_>>()),
                _ => {}
            }
            rig.read();
            for _ in 0..next(3) {
                rig.tick();
            }
        }
        rig.finish();
        println!("seed {seed}, limit {limit}");
        rig.assert_as_one_turn(limit);
    }
}

/// A client that is sent IPv4 unicast with Add-Path and maybe other families.
/// IPv6 unicast was negotiated but is withheld.
struct Slots {
    manager: RibManager,
    peer: PeerId,
    output: mpsc::Receiver<OutboundRouteUpdate>,
    rows: HashSet<(Prefix, u32)>,
    /// IPv6 rows due before an IPv6 End-of-RIB.
    ipv6: usize,
    /// Messages that carry routes of other families.
    others: usize,
    markers: Vec<(Afi, Safi)>,
}

impl Slots {
    /// Join through a queue of `capacity` messages.
    fn join(
        manager: RibManager,
        capacity: usize,
        others: &[(Afi, Safi)],
        vantage: Option<IpAddr>,
    ) -> Self {
        Self::join_with(manager, capacity, others, vantage, &[], None)
    }

    /// The same, with the tables of `orf` waiting for the client's ORF, and
    /// an export policy.
    fn join_with(
        mut manager: RibManager,
        capacity: usize,
        others: &[(Afi, Safi)],
        vantage: Option<IpAddr>,
        orf: &[(Afi, Safi)],
        policy: Option<PolicyChain>,
    ) -> Self {
        let peer = peer_v4(Ipv4Addr::new(10, 0, 1, 1));
        let (outbound_tx, output) = mpsc::channel(capacity);
        manager.handle_update(RibUpdate::SetPeerWithheldFamilies {
            peer,
            session_id: 1,
            families: vec![(V6, crate::update::ExactExportErrorCode::MissingIpv6NextHop)],
        });
        let mut registration = add_path_peer_up(1, LIMIT, outbound_tx);
        let RibUpdate::PeerUp {
            sendable_families,
            orr_vantage,
            negotiated_orf_recv,
            export_policy,
            ..
        } = &mut registration
        else {
            unreachable!()
        };
        *negotiated_orf_recv = orf.to_vec();
        *export_policy = policy;
        *sendable_families = [&[V4], others].concat();
        *orr_vantage = vantage;
        manager.handle_update(registration);
        assert!(manager.loc_rib.first_table_open(peer));
        Self {
            manager,
            peer,
            output,
            rows: HashSet::new(),
            ipv6: 0,
            others: 0,
            markers: Vec::new(),
        }
    }

    fn read(&mut self) {
        while let Ok(update) = self.output.try_recv() {
            for row in &update.withdraw {
                self.rows.remove(row);
            }
            let rows = update.announce.iter();
            self.rows
                .extend(rows.map(|route| (route.prefix, route.path_id)));
            self.others += usize::from(
                !update.flowspec_announce.is_empty()
                    || !update.vpn_announce.is_empty()
                    || !update.evpn_announce.is_empty(),
            );
            let ipv6 = |row: &&(Prefix, u32)| matches!(row.0, Prefix::V6(_));
            let ipv6 = self.rows.iter().filter(ipv6).count();
            for &family in &update.end_of_rib {
                let (rows, due) = match family {
                    V4 => (self.rows.len() - ipv6, TABLE * LIMIT as usize),
                    V6 => (ipv6, self.ipv6),
                    _ => (0, 0),
                };
                assert_eq!(rows, due, "rows ahead of the End-of-RIB of {family:?}");
                self.markers.push(family);
            }
        }
    }

    /// Read without a check of the rows ahead of each End-of-RIB, for routes
    /// that leave meanwhile.
    fn drain(&mut self) {
        while let Ok(update) = self.output.try_recv() {
            for row in &update.withdraw {
                self.rows.remove(row);
            }
            let rows = update.announce.iter();
            self.rows
                .extend(rows.map(|route| (route.prefix, route.path_id)));
            self.markers.extend(&update.end_of_rib);
        }
    }

    /// A reload gives the session an IPv6 next hop.
    fn unlock_ipv6(&mut self) {
        self.ipv6 = TABLE;
        self.manager.handle_update(RibUpdate::PeerFamilySendable {
            peer: self.peer,
            session_id: 1,
            family: V6,
            add_path_send_limit: Some(LIMIT),
        });
    }

    /// Resync ticks until the client got `markers` End-of-RIB, with `event`
    /// ahead of each.
    fn finish(&mut self, markers: usize, mut event: impl FnMut(&mut RibManager, u32)) {
        for tick in 1..=60 {
            if self.markers.len() == markers {
                return;
            }
            event(&mut self.manager, tick);
            self.read();
            self.manager.resync_dirty_peers_bounded();
            self.read();
        }
        panic!(
            "after 60 ticks: {} rows, End-of-RIB {:?}, {} messages of other families, dirty {}",
            self.rows.len(),
            self.markers,
            self.others,
            self.manager.dirty_peers.contains(&self.peer),
        );
    }
}

/// Change one route of `family` on the first source.
fn change_other(manager: &mut RibManager, family: (Afi, Safi), change: u32) {
    let source = Ipv4Addr::new(10, 0, 0, 1);
    let peer = peer_v4(source);
    if family.1 == Safi::MplsVpn {
        manager.handle_update(RibUpdate::VpnRoutesReceived {
            peer,
            session_id: 0,
            announced: vec![make_vpn_rib_route(source, 1, 100 + change, 100)],
            withdrawn: Vec::new(),
        });
        return;
    }
    let mut update = test_routes_received(peer, Vec::new());
    let RibUpdate::RoutesReceived {
        flowspec_announced,
        evpn_announced,
        ..
    } = &mut update
    else {
        unreachable!()
    };
    let med = PathAttribute::Med(change);
    if family.1 == Safi::FlowSpec {
        let mut rule = make_flowspec_route(source);
        AttrSet::edit(&mut rule.attributes, |attributes| attributes.push(med));
        flowspec_announced.push(rule);
    } else {
        let mut route = make_evpn_imet(source, 7);
        AttrSet::edit(&mut route.attributes, |attributes| attributes.push(med));
        evpn_announced.push(route);
    }
    manager.handle_update(update);
    drain_route_chunks(manager);
}

/// A resync that sends another family takes a small queue's only slot. The
/// End-of-RIB of the withheld IPv6 family goes along with it: refused on its
/// own, it would make the client dirty again, and each tick would send the
/// other family once more instead of a page. The End-of-RIB of IPv4 waits for
/// its rows ([`Slots::read`]).
#[test]
fn a_resync_through_one_slot_makes_way_for_the_pages() {
    const FLOWSPEC: (Afi, Safi) = (Afi::Ipv4, Safi::FlowSpec);
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = seeded(rx, TABLE);
    change_other(&mut manager, FLOWSPEC, 0);
    let mut client = Slots::join(manager, 1, &[FLOWSPEC], None);
    client.finish(3, |_, _| {});
    assert_eq!(client.markers, [FLOWSPEC, V6, V4]);
    assert_paced_fallbacks(&client.manager.metrics, &[]);
}

/// Changes of another family that the writer refuses are owed as keys. They
/// take turns with the pages.
#[test]
fn refused_changes_of_another_family_leave_the_pages_their_turn() {
    for other in [
        (Afi::Ipv4, Safi::FlowSpec),
        (Afi::Ipv4, Safi::MplsVpn),
        (Afi::L2Vpn, Safi::Evpn),
    ] {
        let (_tx, rx) = mpsc::channel(1);
        let mut client = Slots::join(seeded(rx, TABLE), 1, &[other], None);
        client.finish(3, |manager, tick| {
            for change in [2 * tick, 2 * tick + 1] {
                change_other(manager, other, change);
            }
        });
        assert_eq!(client.markers, [other, V6, V4]);
        assert_paced_fallbacks(&client.manager.metrics, &[]);
    }
}

/// The export policy changes between the pages of a first table. The client
/// counts as pending for as long as it holds a route that the policy denies.
#[test]
fn a_policy_change_amid_a_first_table_is_pending_until_the_client_is_clean() {
    for paced in [false, true] {
        let (_tx, rx) = mpsc::channel(1);
        let mut manager = seeded(rx, 8 * REGISTRATION_PAGE_SIZE);
        let peer = peer_v4(Ipv4Addr::new(10, 0, 1, 1));
        let (outbound_tx, mut output) = mpsc::channel(8192);
        manager.handle_update(add_path_peer_up(1, LIMIT, outbound_tx));
        let mut held: HashSet<(Prefix, u32)> = HashSet::new();
        let mut read = || {
            while let Ok(update) = output.try_recv() {
                for key in update.withdraw.iter().chain(update.shared_withdraw.iter()) {
                    held.remove(key);
                }
                let sent = update.announce.iter();
                held.extend(sent.map(|route| (route.prefix, route.path_id)));
            }
            held.len()
        };
        for _ in 0..4 {
            manager.drain_owing_bounded(std::time::Instant::now());
        }
        assert!(manager.loc_rib.first_table_open(peer) && read() != 0);
        let export_policy = Some(rustbgpd_policy::PolicyChain::new(vec![
            rustbgpd_policy::Policy {
                entries: Vec::new(),
                default_action: rustbgpd_policy::PolicyAction::Deny,
            },
        ]));
        if paced {
            let (reply, mut result) = oneshot::channel();
            manager.handle_update(RibUpdate::ApplyPacedExportPolicies {
                replacements: vec![crate::update::PeerExportPolicyReplacement {
                    original_registration: None,
                    peer,
                    export_policy,
                }],
                cost: None,
                reply,
            });
            assert!(result.try_recv().unwrap().is_ok());
        } else {
            let (reply, mut result) = oneshot::channel();
            manager.handle_update(RibUpdate::ReplacePeerExportPolicy {
                peer,
                expected_registration: None,
                export_policy,
                reply,
            });
            assert!(result.try_recv().unwrap().is_ok());
        }
        let mut steps = 0;
        loop {
            let left = read();
            if left == 0 {
                break;
            }
            assert!(steps < 1000, "paced {paced}: {left} denied paths stay");
            assert!(
                manager.outbound_convergence().pending_peers == 1
                    && manager.neighbor_rib_snapshot(peer).outbound_resync.pending,
                "paced {paced}: converged with {left} denied paths at step {steps}"
            );
            let _ = manager.resync_dirty_peers(true);
            steps += 1;
        }
        assert!(steps > 1, "the change went out in one step");
    }
}

/// A family that becomes sendable ahead of, amid or behind the pages is sent
/// whole, and its End-of-RIB follows its rows ([`Slots::read`]).
#[test]
fn a_family_unlocked_amid_the_table_joins_it() {
    for capacity in [1, 4096] {
        for ticks in [0, 1, 3, 60] {
            let (_tx, rx) = mpsc::channel(1);
            let mut manager = seeded(rx, TABLE);
            announce_ipv6(&mut manager);
            let mut client = Slots::join(manager, capacity, &[], None);
            client.read();
            for _ in 0..ticks {
                client.manager.resync_dirty_peers_bounded();
                client.read();
            }
            let open = client.manager.loc_rib.first_table_open(client.peer);
            assert_eq!(open, ticks < 60);
            client.unlock_ipv6();
            assert_eq!(
                client.manager.loc_rib.first_table_open(client.peer),
                open,
                "the pages go on"
            );
            client.finish(3, |_, _| {});
            assert_eq!(client.rows.len(), TABLE * (LIMIT as usize + 1));
            assert_eq!(client.markers[0], V6);
            assert!(client.markers[1..].contains(&V4) && client.markers[1..].contains(&V6));
            assert!(client.manager.owing(client.peer).is_none());
        }
    }
}

/// A client with optimal route reflection is sent small changes while its
/// resync waits for room. One that it was sent of the unlocked family and that
/// leaves before the resync is in no page: the client still has to lose it.
#[test]
fn a_row_sent_between_the_unlock_and_its_resync_is_withdrawn() {
    use super::orr::{ORR_FEED, feed_update};
    use crate::orr::fixtures::{A, X, square_topology};

    let (_tx, rx) = mpsc::channel(1);
    let mut manager = seeded(rx, TABLE);
    register_test_peer(&mut manager, peer_v4(ORR_FEED), 0);
    manager.handle_update(feed_update(square_topology(ORR_FEED), vec![]));
    let vantage = IpAddr::V4(Ipv4Addr::new(10, 0, A, X));
    let mut client = Slots::join(manager, 2, &[], Some(vantage));
    client.manager.resync_dirty_peers_bounded();
    assert_eq!(client.output.len(), 2, "no room for the unlock's resync");
    client.unlock_ipv6();
    client.ipv6 = 0;
    client.read();
    let source = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    let route = ipv6_route(0);
    let prefix = route.prefix;
    let manager = &mut client.manager;
    manager.handle_update(test_routes_received(source, vec![route]));
    drain_route_chunks(manager);
    assert_eq!(client.output.len(), 1, "the change goes out");
    let mut update = test_routes_received(source, Vec::new());
    let RibUpdate::RoutesReceived { withdrawn, .. } = &mut update else {
        unreachable!()
    };
    withdrawn.push((prefix, 0));
    manager.handle_update(update);
    drain_route_chunks(manager);
    client.finish(3, |_, _| {});
    let out = &client.manager.adj_ribs_out[&client.peer];
    assert_eq!(out.iter_prefix(&prefix).count(), 0, "it keeps the route");
}

/// A denied route can leave while the resync of the unlock waits for room.
/// Its denial record leaves with it, so the next denial of the same path is
/// reported again.
#[test]
fn a_denial_that_leaves_ahead_of_the_unlocks_resync_is_reported_again() {
    use super::super::outbound_owing::OwedFamily;
    use super::orr::{ORR_FEED, feed_update};
    use crate::orr::fixtures::{A, X, square_topology};

    let (_tx, rx) = mpsc::channel(1);
    let mut manager = seeded(rx, TABLE);
    register_test_peer(&mut manager, peer_v4(ORR_FEED), 0);
    manager.handle_update(feed_update(square_topology(ORR_FEED), vec![]));
    let vantage = IpAddr::V4(Ipv4Addr::new(10, 0, A, X));
    // The first page records a denial of the family that is not unlocked.
    let source = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    let first = Ipv4Prefix::new(Ipv4Addr::new(11, 0, 0, 0), 24);
    let route = make_route(first, Ipv4Addr::new(10, 0, 0, 1));
    manager.handle_update(test_routes_received(source, vec![route]));
    drain_route_chunks(&mut manager);
    let denied = ipv6_route(0).prefix;
    let policy = Some(deny_prefixes_chain(&[Prefix::V4(first), denied]));
    let mut client = Slots::join_with(manager, 2, &[], Some(vantage), &[], policy);
    let peer = client.peer;
    client.manager.resync_dirty_peers_bounded();
    assert_eq!(client.output.len(), 2, "no room for the unlock's resync");
    let denials = |manager: &RibManager| {
        let denied = records(manager, peer, &[]).denied.into_iter();
        denied.map(|row| row.0).collect::<Vec<_>>()
    };
    assert_eq!(denials(&client.manager), [Prefix::V4(first)]);
    client.unlock_ipv6();
    client.ipv6 = 0;
    client.read();
    client.ipv6 = 1;
    let events = |manager: &RibManager| {
        let events = manager.route_event_history.iter();
        events
            .filter(|event| {
                event.event_type == crate::event::RouteEventType::PolicyFiltered
                    && event.prefix == denied
            })
            .count()
    };
    let manager = &mut client.manager;
    let routes = vec![ipv6_route(0), ipv6_route(1)];
    manager.handle_update(test_routes_received(source, routes));
    drain_route_chunks(manager);
    assert_eq!(client.output.len(), 1, "the change goes out");
    assert_eq!(denials(manager), [Prefix::V4(first), denied]);
    assert_eq!(events(manager), 1);
    let mut update = test_routes_received(source, Vec::new());
    let RibUpdate::RoutesReceived { withdrawn, .. } = &mut update else {
        unreachable!()
    };
    withdrawn.push((denied, 0));
    manager.handle_update(update);
    drain_route_chunks(manager);
    assert!(manager.loc_rib.first_table_open(peer));
    // The restart owes the row and the denial of IPv6 by key, not the denial
    // of IPv4: the pages go over that family again.
    assert!(manager.restart_first_table(peer, false));
    assert_eq!(manager.owed_key_count(peer, OwedFamily::IPV4_UNICAST), 0);
    assert_eq!(manager.owed_key_count(peer, OwedFamily::IPV6_UNICAST), 2);
    client.finish(3, |_, _| {});
    let manager = &mut client.manager;
    assert_eq!(denials(manager), [Prefix::V4(first)]);
    manager.handle_update(test_routes_received(source, vec![ipv6_route(0)]));
    drain_route_chunks(manager);
    assert_eq!(events(manager), 2, "the second denial is reported");
}

/// A path the client's role blocks can leave there too. A refresh has
/// recorded its block meanwhile, and the next block is reported again.
#[test]
fn an_otc_block_that_leaves_ahead_of_the_unlocks_resync_is_reported_again() {
    const FLOWSPEC: (Afi, Safi) = (Afi::Ipv4, Safi::FlowSpec);

    let source = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    let announce = |manager: &mut RibManager| {
        let mut route = ipv6_route(0);
        AttrSet::edit(&mut route.attributes, |attrs| {
            attrs.push(PathAttribute::OnlyToCustomer(64_512));
        });
        manager.handle_update(test_routes_received(source, vec![route]));
        drain_route_chunks(manager);
    };
    let blocks = |client: &mut Slots| {
        let sent: Vec<_> = std::iter::from_fn(|| client.output.try_recv().ok()).collect();
        let records = records(&client.manager, client.peer, &sent);
        (records.otc_blocked.len(), records.otc_reported.len())
    };
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = seeded(rx, TABLE);
    announce(&mut manager);
    change_other(&mut manager, FLOWSPEC, 0);
    manager.handle_update(RibUpdate::SetPeerExportContext {
        peer: peer_v4(Ipv4Addr::new(10, 0, 1, 1)),
        session_id: 1,
        local_role: Some(rustbgpd_wire::BgpRole::Customer),
    });
    let mut client = Slots::join_with(manager, 4096, &[FLOWSPEC], None, &[V6], None);
    let peer = client.peer;
    client.unlock_ipv6();
    assert_eq!(blocks(&mut client), (0, 0));
    client
        .manager
        .handle_update(RibUpdate::RouteRefreshRequest {
            peer,
            session_id: 1,
            afi: V6.0,
            safi: V6.1,
            queued: Arc::default(),
        });
    // The resync waits until the client has read the refresh's answer.
    let mut update = test_routes_received(source, Vec::new());
    let RibUpdate::RoutesReceived { withdrawn, .. } = &mut update else {
        unreachable!()
    };
    withdrawn.push((ipv6_route(0).prefix, 0));
    client.manager.handle_update(update);
    drain_route_chunks(&mut client.manager);
    assert!(client.manager.dirty_peers.contains(&peer));
    assert!(client.manager.loc_rib.first_table_open(peer));
    assert_eq!(blocks(&mut client), (1, 1));
    for _ in 0..20 {
        client.manager.resync_dirty_peers_bounded();
        assert_eq!(blocks(&mut client).1, 0);
    }
    assert!(client.manager.owing(peer).is_none());
    assert!(!client.manager.dirty_peers.contains(&peer));
    assert_eq!(blocks(&mut client), (0, 0));
    announce(&mut client.manager);
    assert_eq!(blocks(&mut client), (1, 1));
}

/// The join leaves a `FlowSpec` message in the queue, so the resync of the
/// unlock waits. A refresh then opens the ORF gate of IPv6 and sends its whole
/// table. The resync owes at most a page of those rows by key; with more, the
/// table goes out in one counted turn. Withdrawals arrive either way.
#[test]
fn a_refresh_ahead_of_the_unlocks_resync_does_not_grow_its_keys() {
    use super::super::outbound_owing::OwedFamily;
    const FLOWSPEC: (Afi, Safi) = (Afi::Ipv4, Safi::FlowSpec);
    const PAGE: usize = REGISTRATION_PAGE_SIZE;

    let source = peer_v4(Ipv4Addr::new(10, 0, 0, 1));
    let withdraw_ipv6 = |manager: &mut RibManager, routes: usize| {
        let mut update = test_routes_received(source, Vec::new());
        let RibUpdate::RoutesReceived { withdrawn, .. } = &mut update else {
            unreachable!()
        };
        *withdrawn = (0..routes).map(|i| (ipv6_route(i).prefix, 0)).collect();
        manager.handle_update(update);
        drain_route_chunks(manager);
    };
    for (routes, early) in [
        (1, false),
        (PAGE, false),
        (PAGE + 1, false),
        (4 * PAGE, true),
        (16 * PAGE, false),
    ] {
        let (_tx, rx) = mpsc::channel(1);
        let mut manager = seeded(rx, TABLE);
        let announced = (0..routes).map(ipv6_route).collect();
        manager.handle_update(test_routes_received(source, announced));
        drain_route_chunks(&mut manager);
        change_other(&mut manager, FLOWSPEC, 0);
        let mut client = Slots::join_with(manager, 4096, &[FLOWSPEC], None, &[V6], None);
        let peer = client.peer;
        assert!(client.manager.outbound_operation_live(peer));
        client.unlock_ipv6();
        assert!(client.manager.dirty_peers.contains(&peer));
        client.ipv6 = 0;
        client.read();
        client.ipv6 = routes;
        client
            .manager
            .handle_update(RibUpdate::RouteRefreshRequest {
                peer,
                session_id: 1,
                afi: V6.0,
                safi: V6.1,
                queued: Arc::default(),
            });
        if early {
            withdraw_ipv6(&mut client.manager, routes);
        }
        client.read();
        assert!(client.manager.dirty_peers.contains(&peer));
        client.manager.resync_dirty_peers_bounded();
        let owed = client
            .manager
            .owed_key_count(peer, OwedFamily::IPV6_UNICAST);
        assert!(owed <= PAGE, "{owed} keys owed of {routes} rows");
        let paged = client.manager.loc_rib.first_table_open(peer);
        assert_eq!(paged, routes <= PAGE, "{routes} rows");
        let one_turn = [("initial_replay", "already_dirty", 1.0)];
        assert_paced_fallbacks(&client.manager.metrics, if paged { &[] } else { &one_turn });
        if !early {
            withdraw_ipv6(&mut client.manager, routes);
        }
        for _ in 0..150 {
            client.drain();
            client.manager.resync_dirty_peers_bounded();
        }
        client.drain();
        assert_eq!(client.rows.len(), TABLE * LIMIT as usize);
        assert!(client.rows.iter().all(|row| matches!(row.0, Prefix::V4(_))));
        assert!(client.markers.contains(&V4) && client.markers.contains(&V6));
        assert!(client.manager.owing(peer).is_none());
        assert!(!client.manager.dirty_peers.contains(&peer));
        let out = &client.manager.adj_ribs_out[&peer];
        assert_eq!(out.unicast_prefix_count(Afi::Ipv6), 0);
    }
}

/// A family whose table waits for the client's ORF does not hold the pages of
/// the others back: they go out in one turn, as on a join.
#[test]
fn a_family_unlocked_behind_its_orf_gate_ends_the_pages() {
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = seeded(rx, TABLE);
    announce_ipv6(&mut manager);
    let mut client = Slots::join(manager, 4096, &[], None);
    client.read();
    client.manager.resync_dirty_peers_bounded();
    let gated = client.manager.peer_orf_pending.entry(client.peer);
    gated.or_default().insert(V6);
    client.unlock_ipv6();
    client.finish(2, |_, _| {});
    assert_eq!(client.markers, [V6, V4]);
    assert_eq!(client.rows.len(), TABLE * LIMIT as usize);
    client
        .manager
        .handle_update(RibUpdate::RouteRefreshRequest {
            peer: client.peer,
            session_id: 1,
            afi: V6.0,
            safi: V6.1,
            queued: Arc::default(),
        });
    client.finish(3, |_, _| {});
    assert_eq!(client.rows.len(), TABLE * (LIMIT as usize + 1));
}

/// A topology change ahead of every tick makes a client with optimal route
/// reflection dirty each time. A page follows each resync, so the restarts
/// count: the ninth sends the table in one turn.
#[test]
fn topology_changes_ahead_of_every_tick_do_not_hold_the_table_back() {
    use super::orr::{ORR_FEED, a_x_link, feed_update};
    use crate::orr::fixtures::{A, X, square_topology};

    let vantage = IpAddr::V4(Ipv4Addr::new(10, 0, A, X));
    for capacity in [1, 4096] {
        let (_tx, rx) = mpsc::channel(1);
        let mut manager = seeded(rx, TABLE);
        register_test_peer(&mut manager, peer_v4(ORR_FEED), 0);
        manager.handle_update(feed_update(square_topology(ORR_FEED), vec![]));
        let mut client = Slots::join(manager, capacity, &[], Some(vantage));
        let peer = client.peer;
        client.finish(2, |manager, tick| {
            let metric = if tick % 2 == 0 { 1 } else { 100 };
            manager.handle_update(feed_update(vec![a_x_link(metric)], vec![]));
            assert!(manager.dirty_peers.contains(&peer));
        });
        assert_eq!(client.markers, [V6, V4]);
        assert_paced_fallbacks(
            &client.manager.metrics,
            &[
                ("initial_replay", "already_dirty", 8.0),
                ("initial_replay", "lag", 1.0),
            ],
        );
    }
}
