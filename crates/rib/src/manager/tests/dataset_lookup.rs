//! Finding the routes an export dataset swap affects. A changed prefix set
//! is looked up in the Adj-RIB-In prefix tries instead of walking every
//! received and best route. The affected set must equal the walk's, and the
//! exports must equal those of a full re-evaluation.

use std::sync::atomic::{AtomicUsize, Ordering};

use proptest::prelude::*;
use rustbgpd_policy::PolicyChain;
use rustbgpd_policy::datasets::{
    DatasetBindings, DatasetData, DatasetHandle, DatasetKind, DatasetSnapshot,
};
use rustbgpd_policy::sets::{AsnSet, PrefixSet, PrefixSetEntry};

use super::cursor_presize::{dataset_chain, rpol_chain};
use super::lifecycle::{test_peer_up, test_routes_received};
use super::work_scaling::checkpoints_in;
use super::*;
use crate::PeerId;
use crate::adj_rib_in::AdjRibIn;
use crate::manager::FullPassPath;
use crate::test_support::peer_v4;
use crate::update::DatasetSwap;

const V4: (Afi, Safi) = (Afi::Ipv4, Safi::Unicast);
const V6: (Afi, Safi) = (Afi::Ipv6, Safi::Unicast);

fn new_manager() -> RibManager {
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    super::distribution_window::untimed_window(&mut manager);
    manager
}

fn prefix_data(entries: impl IntoIterator<Item = PrefixSetEntry>) -> DatasetData {
    DatasetData::Prefix(PrefixSet::new(entries))
}

/// Publish `data`, returning the swap when the contents changed.
fn publish(handle: &Arc<DatasetHandle>, data: DatasetData) -> Option<DatasetSwap> {
    let prior = handle.pin();
    handle.refresh(data).map(|_| DatasetSwap {
        handle: Arc::clone(handle),
        prior,
    })
}

fn reevaluate(manager: &mut RibManager, peers: &[PeerId], swaps: Option<&[DatasetSwap]>) {
    let (reply, mut done) = oneshot::channel();
    manager.handle_reevaluate_peer_export_policies(peers, swaps, reply);
    done.try_recv().unwrap().unwrap();
}

type Changed = Vec<(Arc<DatasetSnapshot>, Arc<DatasetSnapshot>)>;

fn changed(swaps: &[DatasetSwap]) -> Changed {
    swaps
        .iter()
        .map(|swap| (Arc::clone(&swap.prior), swap.handle.pin()))
        .collect()
}

/// The reference: every candidate and every best route, one by one.
fn walked(manager: &RibManager, changed: &Changed) -> HashSet<Prefix> {
    let candidates = manager.ribs.values().flat_map(AdjRibIn::iter);
    candidates
        .chain(manager.loc_rib.iter())
        .filter(|route| {
            let origin = route.as_path().and_then(AsPath::origin_asn);
            changed.iter().any(|(prior, current)| {
                prior
                    .data
                    .route_key_verdict_differs(&current.data, route.prefix, origin)
            })
        })
        .map(|route| route.prefix)
        .collect()
}

fn numbered(index: usize) -> Prefix {
    let [_, high, middle, low] = u32::try_from(index).unwrap().to_be_bytes();
    Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, high, middle, low), 32))
}

fn numbered_routes(rows: usize, source: Ipv4Addr) -> Vec<Route> {
    (0..rows)
        .map(|index| {
            let mut route = make_route(Ipv4Prefix::new(source, 32), source);
            route.prefix = numbered(index);
            route
        })
        .collect()
}

/// Per-item steps of a swap that drops the entry for route 0, or for a /24 of
/// 256 routes, from a list of `listed` prefixes that covers all `rows`
/// routes, and the routes withdrawn from each member.
fn swap_steps(rows: usize, listed: usize, range: bool) -> (usize, usize) {
    let source = Ipv4Addr::new(198, 51, 100, 1);
    let mut manager = new_manager();
    register_test_peer(&mut manager, peer_v4(source), 0);
    let (dropped, first_kept) = if range {
        let block = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 24));
        let entry = PrefixSetEntry {
            prefix: block,
            ge: None,
            le: Some(32),
        };
        (entry, 256)
    } else {
        (PrefixSetEntry::exact(numbered(0)), 1)
    };
    let kept = || {
        (first_kept..listed)
            .map(numbered)
            .map(PrefixSetEntry::exact)
    };
    let handle = Arc::new(DatasetHandle::new(
        "allowed",
        DatasetKind::Prefix,
        prefix_data(kept().chain([dropped])),
    ));
    let chain = dataset_chain(&handle);
    let members = [1, 2].map(|host| peer_v4(Ipv4Addr::new(192, 0, 2, host)));
    let mut receivers = members.map(|peer| {
        let (tx, rx) = mpsc::channel(4096);
        let mut up = test_peer_up(peer, 1, tx);
        if let RibUpdate::PeerUp { export_policy, .. } = &mut up {
            *export_policy = Some(chain.clone());
        }
        manager.handle_update(up);
        rx
    });
    let routes = numbered_routes(rows, source);
    manager.handle_update(test_routes_received(peer_v4(source), routes));
    drain_route_chunks(&mut manager);
    for rx in &mut receivers {
        while rx.try_recv().is_ok() {}
    }
    let swaps = [publish(&handle, prefix_data(kept())).unwrap()];
    let work = checkpoints_in(|| reevaluate(&mut manager, &members, Some(&swaps)));
    let [withdrawn, other] = receivers.map(|mut rx| {
        std::iter::from_fn(|| rx.try_recv().ok())
            .map(|update| update.unicast_withdrawals().count())
            .sum::<usize>()
    });
    assert_eq!(withdrawn, other);
    (work["checkpoints"], withdrawn)
}

#[test]
fn a_changed_entry_costs_the_routes_under_it_not_the_table() {
    for (range, routes) in [(false, 1), (true, 256)] {
        let [small, large] = [8_000, 32_000].map(|rows| swap_steps(rows, 32_000, range));
        eprintln!("range={range}: (steps, withdrawn) = {small:?} {large:?}");
        assert_eq!((small.1, large.1), (routes, routes));
        // Hash iteration order moves a wide change by about a step per route.
        assert!(
            large.0 <= small.0 + 5 * routes,
            "range={range}: steps grew with the table: {small:?} {large:?}"
        );
    }
}

/// Unchanged entries yield no prefix to look under, so only a step for each
/// keeps a long list from running without a readiness checkpoint.
#[test]
fn every_compared_entry_is_one_step() {
    let [small, large] = [8_000, 32_000].map(|listed| swap_steps(100, listed, false));
    eprintln!("(steps, withdrawn) = {small:?} {large:?}");
    assert_eq!((small.1, large.1), (1, 1));
    assert_eq!(large.0 - small.0, 24_000);
}

/// A held selection keeps a best route whose last candidate has left. Only
/// the walk sees it, during the hold and until its release has drained.
#[test]
fn a_held_best_route_without_a_candidate_is_still_found() {
    const ROWS: usize = 64;
    let (_tx, rx) = mpsc::channel(1);
    let waiter = peer_v4(Ipv4Addr::new(192, 0, 2, 83));
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
        .with_selection_deferral(SelectionDeferralConfig {
            timeout: Duration::from_mins(1),
            waiters: vec![SelectionDeferralWaiterConfig {
                peer: waiter.into(),
                families: vec![V4],
            }],
        });
    let source = Ipv4Addr::new(198, 51, 100, 1);
    register_test_peer(&mut manager, peer_v4(source), 0);
    let kept = |from: usize| prefix_data((from..ROWS).map(numbered).map(PrefixSetEntry::exact));
    let handle = Arc::new(DatasetHandle::new("allowed", DatasetKind::Prefix, kept(0)));
    let client = peer_v4(Ipv4Addr::new(192, 0, 2, 1));
    let (out, _receiver) = mpsc::channel(4096);
    let mut up = test_peer_up(client, 1, out);
    if let RibUpdate::PeerUp { export_policy, .. } = &mut up {
        *export_policy = Some(dataset_chain(&handle));
    }
    manager.handle_update(up);
    let routes = numbered_routes(ROWS, source);
    manager.handle_update(test_routes_received(peer_v4(source), routes));
    drain_route_chunks(&mut manager);
    arm_selection_waiter(&mut manager, waiter, &[V4]);
    let mut update = test_routes_received(peer_v4(source), vec![]);
    if let RibUpdate::RoutesReceived { withdrawn, .. } = &mut update {
        withdrawn.extend((0..ROWS).map(|index| (numbered(index), 0)));
    }
    manager.handle_update(update);
    drain_route_chunks(&mut manager);
    assert!(manager.ribs.values().all(AdjRibIn::is_empty));

    let find = |manager: &RibManager, gone: usize| {
        assert_eq!(manager.loc_rib.len(), ROWS);
        let swaps = [publish(&handle, kept(gone + 1)).unwrap()];
        let bound = manager.dataset_swap_bound(&[client], &swaps).unwrap();
        assert_eq!(bound.prefixes, HashSet::from([numbered(gone)]));
    };
    assert!(manager.selection_deferred_any());
    find(&manager, 0);
    manager.expire_selection_deferral();
    assert!(manager.release_owns_selection() && !manager.selection_deferred_any());
    find(&manager, 1);
}

const SOURCES: u8 = 3;
/// Two grouped clients, then per-client best, Add-Path, ORR and a client
/// that joins late and leaves.
const CLIENTS: u8 = 6;

fn source_addr(index: u8) -> Ipv4Addr {
    Ipv4Addr::new(198, 51, 100, 1 + index)
}

fn client(index: u8) -> PeerId {
    peer_v4(Ipv4Addr::new(192, 0, 2, 1 + index))
}

/// Few enough addresses and lengths that entries, ranges and routes nest,
/// collide and miss.
fn any_prefix() -> impl Strategy<Value = Prefix> {
    (any::<bool>(), 0..8usize, 0..8u8).prop_map(|(v6, len, bits)| {
        let bit = |n: u8| (bits >> n) & 1;
        if v6 {
            let half = |n: u8| u16::from(bit(n)) << 15;
            let addr = std::net::Ipv6Addr::new(0x2001, 0xdb8, half(0), half(1), half(2), 0, 0, 0);
            let len = [0, 32, 33, 48, 49, 64, 65, 128][len];
            Prefix::V6(rustbgpd_wire::Ipv6Prefix::new(addr, len))
        } else {
            let addr = Ipv4Addr::new(10, bit(0) << 7, bit(1) << 7, bit(2) << 7);
            let len = [0, 8, 9, 16, 17, 24, 25, 32][len];
            Prefix::V4(Ipv4Prefix::new(addr, len))
        }
    })
}

/// Any bounds, including the `ge` below the entry's length that the loader
/// refuses and the matcher defines.
fn any_entries() -> impl Strategy<Value = Vec<PrefixSetEntry>> {
    let bound = || proptest::option::of(proptest::sample::select(vec![8, 9, 16, 24, 32, 64, 128]));
    let entry = (any_prefix(), bound(), bound()).prop_map(|(prefix, ge, le)| PrefixSetEntry {
        prefix,
        ge,
        le,
    });
    proptest::collection::vec(entry, 0..6)
}

#[derive(Clone, Debug)]
enum Op {
    Announce {
        source: u8,
        prefix: Prefix,
        path_id: u32,
        local_pref: u32,
        origin: u32,
        tagged: bool,
    },
    Withdraw {
        source: u8,
        prefix: Prefix,
        path_id: u32,
    },
    SourceDown(u8),
    Swap(Swap),
    /// Move every client to another policy over the same datasets.
    Reload(u8),
    /// The last client joins or leaves.
    Toggle,
}

/// New contents for some of the datasets, published in one command.
#[derive(Clone, Debug)]
struct Swap {
    allowed: Option<Vec<PrefixSetEntry>>,
    extra: Option<Vec<PrefixSetEntry>>,
    blocked: Option<Vec<u32>>,
    /// Publish `allowed` empty first, so the command's prior snapshot is
    /// two generations old and the bound cannot be proved.
    twice: bool,
}

fn any_op() -> impl Strategy<Value = Op> {
    let source = || 0..SOURCES;
    let asns = proptest::collection::vec(64_501..64_504u32, 0..3);
    prop_oneof![
        8 => (source(), any_prefix(), 0..2u32, 100..103u32, 64_501..64_504u32, any::<bool>())
            .prop_map(|(source, prefix, path_id, local_pref, origin, tagged)| Op::Announce {
                source, prefix, path_id, local_pref, origin, tagged,
            }),
        2 => (source(), any_prefix(), 0..2u32)
            .prop_map(|(source, prefix, path_id)| Op::Withdraw { source, prefix, path_id }),
        1 => source().prop_map(Op::SourceDown),
        6 => (
            proptest::option::weighted(0.7, any_entries()),
            proptest::option::weighted(0.3, any_entries()),
            proptest::option::weighted(0.15, asns),
            proptest::bool::weighted(0.1),
        )
            .prop_map(|(allowed, extra, blocked, twice)| {
                Op::Swap(Swap { allowed, extra, blocked, twice })
            }),
        1 => (0..3u8).prop_map(Op::Reload),
        1 => Just(Op::Toggle),
    ]
}

/// One manager with its own dataset handles and what its clients hold.
struct Side {
    manager: RibManager,
    handles: [Arc<DatasetHandle>; 3],
    policy: u8,
    clients: BTreeMap<PeerId, Client>,
    /// Swaps that looked the affected routes up.
    lookups: usize,
}

struct Client {
    outbound: mpsc::Receiver<OutboundRouteUpdate>,
    held: BTreeMap<(Prefix, u32), String>,
}

impl Side {
    fn new(path: FullPassPath) -> Self {
        let mut manager = new_manager();
        manager.full_pass_path = path;
        let topology = Ipv4Addr::new(10, 9, 9, 9);
        register_test_peer(&mut manager, peer_v4(topology), 0);
        manager.handle_update(RibUpdate::BgpLsRoutesReceived {
            session_id: 0,
            peer: peer_v4(topology),
            announced: crate::orr::fixtures::square_topology(topology),
            withdrawn: vec![],
        });
        for index in 0..SOURCES {
            register_test_peer(&mut manager, peer_v4(source_addr(index)), 0);
        }
        let handle = |name: &str, kind, data| Arc::new(DatasetHandle::new(name, kind, data));
        let mut side = Self {
            manager,
            handles: [
                handle("allowed", DatasetKind::Prefix, prefix_data([])),
                handle("extra", DatasetKind::Prefix, prefix_data([])),
                handle(
                    "blocked",
                    DatasetKind::Asn,
                    DatasetData::Asn(AsnSet::new([])),
                ),
            ],
            policy: 0,
            clients: BTreeMap::new(),
            lookups: 0,
        };
        for index in 0..CLIENTS - 1 {
            side.join(index);
        }
        side
    }

    fn chain(&self) -> PolicyChain {
        let mut bindings = DatasetBindings::new();
        for handle in &self.handles {
            bindings.insert(Arc::clone(handle));
        }
        let terms = match self.policy {
            0 => "term t { if route.prefix in allowed { accept } reject }",
            1 => {
                "term t { if !(route.prefix in allowed) && route.communities has 65000:7 \
                 { reject } } term rest { accept }"
            }
            _ => {
                "term t { if (route.prefix in allowed || route.prefix in extra) \
                 && !(route.origin-as in blocked) { accept } reject }"
            }
        };
        let source = format!(
            "dataset prefix-set allowed\ndataset prefix-set extra\ndataset asn-set blocked\n\
             policy p {{ {terms} }}"
        );
        rpol_chain(&source, &bindings)
    }

    fn join(&mut self, index: u8) {
        let (tx, outbound) = mpsc::channel(4096);
        let mut up = test_peer_up(client(index), 1, tx);
        let RibUpdate::PeerUp {
            export_policy,
            sendable_families,
            per_client_best,
            add_path_send_families,
            orr_vantage,
            is_ebgp,
            route_reflector_client,
            ..
        } = &mut up
        else {
            unreachable!()
        };
        *export_policy = Some(self.chain());
        *sendable_families = vec![V4, V6];
        *per_client_best = index == 2;
        if index == 3 {
            *add_path_send_families = add_path_limits([V4, V6], 4);
        }
        if index == 4 {
            *orr_vantage = Some(vantage_at_node_a());
            *is_ebgp = false;
            *route_reflector_client = true;
        }
        self.manager.handle_update(up);
        let held = BTreeMap::new();
        self.clients
            .insert(client(index), Client { outbound, held });
    }

    fn apply(&mut self, op: &Op) {
        match op {
            Op::Announce {
                source,
                prefix,
                path_id,
                local_pref,
                origin,
                tagged,
            } => {
                let addr = source_addr(*source);
                register_test_peer(&mut self.manager, peer_v4(addr), 0);
                let mut route = make_route(Ipv4Prefix::new(addr, 32), addr);
                route.prefix = *prefix;
                route.path_id = *path_id;
                if matches!(prefix, Prefix::V6(_)) {
                    route.next_hop = IpAddr::V6(addr.to_ipv6_mapped());
                }
                let mut attributes = vec![
                    PathAttribute::Origin(Origin::Igp),
                    PathAttribute::AsPath(AsPath {
                        segments: vec![AsPathSegment::AsSequence(vec![65_100, *origin])],
                    }),
                    PathAttribute::LocalPref(*local_pref),
                ];
                if *tagged {
                    attributes.push(PathAttribute::Communities(vec![0xFDE8_0007]));
                }
                route.attributes = AttrSet::new(attributes);
                self.manager
                    .handle_update(test_routes_received(peer_v4(addr), vec![route]));
            }
            Op::Withdraw {
                source,
                prefix,
                path_id,
            } => {
                let mut update = test_routes_received(peer_v4(source_addr(*source)), vec![]);
                if let RibUpdate::RoutesReceived { withdrawn, .. } = &mut update {
                    withdrawn.push((*prefix, *path_id));
                }
                self.manager.handle_update(update);
            }
            Op::SourceDown(source) => self.manager.handle_update(RibUpdate::PeerDown {
                peer: peer_v4(source_addr(*source)),
                session_id: 0,
            }),
            Op::Swap(swap) => self.swap(swap),
            Op::Reload(policy) => {
                self.policy = *policy;
                let chain = self.chain();
                for &peer in self.clients.keys() {
                    self.manager
                        .replace_peer_export_policy_synchronously(peer, Some(chain.clone()))
                        .unwrap();
                }
            }
            Op::Toggle => {
                let peer = client(CLIENTS - 1);
                if self.clients.remove(&peer).is_some() {
                    self.manager.handle_update(RibUpdate::PeerDown {
                        peer,
                        session_id: 1,
                    });
                } else {
                    self.join(CLIENTS - 1);
                }
            }
        }
        drain_route_chunks(&mut self.manager);
        drain_source_departure(&mut self.manager);
    }

    fn swap(&mut self, next: &Swap) {
        let prefixes = |entries: &Vec<PrefixSetEntry>| prefix_data(entries.iter().copied());
        let asns = |asns: &Vec<u32>| DatasetData::Asn(AsnSet::new(asns.iter().copied()));
        let next_data = [
            next.allowed.as_ref().map(prefixes),
            next.extra.as_ref().map(prefixes),
            next.blocked.as_ref().map(asns),
        ];
        let mut swaps = Vec::new();
        for (index, (handle, data)) in self.handles.iter().zip(next_data).enumerate() {
            let Some(data) = data else { continue };
            let first = (next.twice && index == 0)
                .then(|| publish(handle, prefix_data([])))
                .flatten();
            let second = publish(handle, data);
            swaps.extend(first.or(second));
        }
        let peers: Vec<PeerId> = self.clients.keys().copied().collect();
        if self.manager.full_pass_path == FullPassPath::Member {
            reevaluate(&mut self.manager, &peers, None);
            return;
        }
        if let Some(bound) = self.manager.dataset_swap_bound(&peers, &swaps) {
            // The bound ignores a dataset no installed policy reads.
            let read = |swap: &&DatasetSwap| self.policy == 2 || **swap.handle.name() == *"allowed";
            let changed = changed(&swaps.iter().filter(read).cloned().collect::<Vec<_>>());
            let roots = self.manager.dataset_lookup_roots(&changed);
            self.lookups += usize::from(roots.is_some_and(|roots| !roots.is_empty()));
            assert_eq!(bound.prefixes, walked(&self.manager, &changed), "found");
        }
        reevaluate(&mut self.manager, &peers, Some(&swaps));
    }

    /// The paths each client holds. Add-Path identifiers depend on the
    /// order paths were first sent, so they are left out.
    fn advertised(&mut self) -> BTreeMap<PeerId, Vec<(Prefix, String)>> {
        let mut all = BTreeMap::new();
        for (peer, client) in &mut self.clients {
            while let Ok(update) = client.outbound.try_recv() {
                for key in update.unicast_withdrawals() {
                    client.held.remove(key);
                }
                for route in update.announce.iter() {
                    client.held.insert(
                        (route.prefix, route.path_id),
                        format!("{} {:?}", route.peer, route.attributes),
                    );
                }
            }
            let rows = client.held.iter();
            let mut paths: Vec<_> = rows
                .map(|((prefix, _), path)| (*prefix, path.clone()))
                .collect();
            paths.sort();
            all.insert(*peer, paths);
        }
        all
    }
}

/// Random routes, sources, clients, policies and swaps: the affected set is
/// the walk's, and every client holds what the per-member full
/// re-evaluation gives it.
#[test]
fn random_swaps_match_the_walk_and_a_full_reevaluation() {
    static LOOKUPS: AtomicUsize = AtomicUsize::new(0);
    static PATHS: AtomicUsize = AtomicUsize::new(0);
    let config = ProptestConfig {
        cases: std::env::var("PROPTEST_CASES").map_or(96, |n| n.parse().unwrap()),
        failure_persistence: None,
        ..ProptestConfig::default()
    };
    proptest!(config, |(ops in proptest::collection::vec(any_op(), 1..60))| {
        let mut bounded = Side::new(FullPassPath::Group);
        let mut full = Side::new(FullPassPath::Member);
        for (step, op) in ops.iter().enumerate() {
            bounded.apply(op);
            full.apply(op);
            let sent = bounded.advertised();
            prop_assert_eq!(&sent, &full.advertised(), "step {}: {:?}", step, op);
            PATHS.fetch_add(sent.values().map(Vec::len).sum(), Ordering::Relaxed);
        }
        LOOKUPS.fetch_add(bounded.lookups, Ordering::Relaxed);
    });
    let (lookups, paths) = (
        LOOKUPS.load(Ordering::Relaxed),
        PATHS.load(Ordering::Relaxed),
    );
    eprintln!("{lookups} lookups, {paths} paths compared");
    assert!(lookups > 50 && paths > 1000, "the generator went idle");
}
