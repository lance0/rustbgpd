use rustbgpd_rib::PeerId;
use std::collections::HashSet;
use std::hash::{Hash, Hasher};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use criterion::{BatchSize, BenchmarkId, Criterion, criterion_group, criterion_main};

use rustbgpd_policy::{PolicyChain, RouteContext, evaluate_chain};
use rustbgpd_rib::AttrSet;
use rustbgpd_rib::adj_rib_in::AdjRibIn;
use rustbgpd_rib::adj_rib_out::AdjRibOut;
use rustbgpd_rib::attr_intern::AttrInternTable;
use rustbgpd_rib::best_path::{ValidationRanking::Off, best_path_cmp};
use rustbgpd_rib::loc_rib::LocRib;
use rustbgpd_rib::route::{Route, RouteOrigin};
use rustbgpd_wire::{
    AsPath, AsPathSegment, ExtendedCommunity, Ipv4Prefix, LargeCommunity, Origin, PathAttribute,
    Prefix, RpkiValidation,
};
use rustc_hash::FxHasher;

/// Benches link the allocator the daemon ships with, so allocation-heavy
/// paths are timed under jemalloc rather than the system allocator.
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn generate_prefixes(count: usize) -> Vec<Prefix> {
    const PREFIXES_PER_BLOCK: usize = 1 << 16;
    const BLOCKS: usize = 256 - 10;
    assert!(
        count <= PREFIXES_PER_BLOCK * BLOCKS,
        "benchmark prefix space exhausted"
    );
    let prefixes: Vec<_> = (0..count)
        .map(|i| {
            let block =
                u8::try_from(i / PREFIXES_PER_BLOCK).expect("benchmark prefix block fits u8");
            let b1 = ((i >> 8) & 0xFF) as u8;
            let b2 = (i & 0xFF) as u8;
            Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10 + block, b1, b2, 0), 24))
        })
        .collect();
    assert_eq!(
        prefixes.iter().copied().collect::<HashSet<_>>().len(),
        count,
        "benchmark prefixes must remain unique beyond 65,536"
    );
    prefixes
}

fn typical_attributes(peer_idx: u32) -> Vec<PathAttribute> {
    vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath {
            segments: vec![AsPathSegment::AsSequence(vec![
                65000 + peer_idx,
                65100,
                65200,
            ])],
        }),
        PathAttribute::NextHop(Ipv4Addr::new(10, 0, peer_idx as u8, 1)),
        PathAttribute::LocalPref(100),
        PathAttribute::Med(50),
    ]
}

fn rich_attributes(peer_idx: u32) -> Vec<PathAttribute> {
    let mut attrs = typical_attributes(peer_idx);
    attrs.push(PathAttribute::Communities(
        (0..32).map(|i| (65_000_u32 << 16) | i).collect(),
    ));
    attrs.push(PathAttribute::ExtendedCommunities(
        (0..24)
            .map(|i| ExtendedCommunity::new(0x0002_FDE8_0000_0000 | i))
            .collect(),
    ));
    attrs.push(PathAttribute::LargeCommunities(
        (0..16)
            .map(|i| LargeCommunity::new(65_000, 100 + i, 200 + i))
            .collect(),
    ));
    attrs.push(PathAttribute::OriginatorId(Ipv4Addr::new(192, 0, 2, 1)));
    attrs.push(PathAttribute::ClusterList(
        (0..16)
            .map(|i| Ipv4Addr::new(198, 51, 100, i + 1))
            .collect(),
    ));
    attrs.push(PathAttribute::OnlyToCustomer(65_000));
    attrs
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum AttrProfile {
    Typical,
    Rich,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum AttrAllocation {
    SharedArc,
    IndependentEqual,
    ManyUnique,
}

#[derive(Clone, Copy, Debug)]
struct AttrCase {
    label: &'static str,
    count: usize,
    profile: AttrProfile,
    allocation: AttrAllocation,
}

const fn attr_case(
    label: &'static str,
    count: usize,
    profile: AttrProfile,
    allocation: AttrAllocation,
) -> AttrCase {
    AttrCase {
        label,
        count,
        profile,
        allocation,
    }
}

const ATTR_CASES: [AttrCase; 7] = [
    attr_case(
        "typical_shared_arc",
        10_000,
        AttrProfile::Typical,
        AttrAllocation::SharedArc,
    ),
    attr_case(
        "typical_independent_equal",
        10_000,
        AttrProfile::Typical,
        AttrAllocation::IndependentEqual,
    ),
    attr_case(
        "rich_shared_arc",
        10_000,
        AttrProfile::Rich,
        AttrAllocation::SharedArc,
    ),
    attr_case(
        "rich_independent_equal",
        10_000,
        AttrProfile::Rich,
        AttrAllocation::IndependentEqual,
    ),
    attr_case(
        "many_unique",
        10_000,
        AttrProfile::Typical,
        AttrAllocation::ManyUnique,
    ),
    attr_case(
        "typical_shared_arc",
        100_000,
        AttrProfile::Typical,
        AttrAllocation::SharedArc,
    ),
    attr_case(
        "typical_independent_equal",
        100_000,
        AttrProfile::Typical,
        AttrAllocation::IndependentEqual,
    ),
];

fn base_attributes(profile: AttrProfile) -> Vec<PathAttribute> {
    match profile {
        AttrProfile::Typical => typical_attributes(1),
        AttrProfile::Rich => rich_attributes(1),
    }
}

fn unique_attributes(index: usize) -> Vec<PathAttribute> {
    let mut attrs = typical_attributes(1);
    let med = attrs
        .iter_mut()
        .find_map(|attr| match attr {
            PathAttribute::Med(value) => Some(value),
            _ => None,
        })
        .expect("typical benchmark attributes contain MED");
    *med = u32::try_from(index).expect("benchmark unique index fits u32");
    attrs
}

fn build_attribute_arcs(case: AttrCase, count: usize) -> Vec<Arc<AttrSet>> {
    match case.allocation {
        AttrAllocation::SharedArc => {
            let attrs = AttrSet::new(base_attributes(case.profile));
            vec![attrs; count]
        }
        AttrAllocation::IndependentEqual => {
            let attrs = base_attributes(case.profile);
            (0..count).map(|_| AttrSet::new(attrs.clone())).collect()
        }
        AttrAllocation::ManyUnique => (0..count)
            .map(|index| AttrSet::new(unique_attributes(index)))
            .collect(),
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct HashObservation {
    digest: u64,
    writes: u64,
    bytes: u64,
}

#[derive(Default)]
struct CountingHasher {
    inner: FxHasher,
    writes: u64,
    bytes: u64,
}

macro_rules! forward_counted_write {
    ($method:ident, $ty:ty) => {
        fn $method(&mut self, value: $ty) {
            self.writes += 1;
            self.bytes += std::mem::size_of::<$ty>() as u64;
            self.inner.$method(value);
        }
    };
}

impl Hasher for CountingHasher {
    fn finish(&self) -> u64 {
        self.inner.finish()
    }

    fn write(&mut self, bytes: &[u8]) {
        self.writes += 1;
        self.bytes += bytes.len() as u64;
        self.inner.write(bytes);
    }

    forward_counted_write!(write_u8, u8);
    forward_counted_write!(write_u16, u16);
    forward_counted_write!(write_u32, u32);
    forward_counted_write!(write_u64, u64);
    forward_counted_write!(write_u128, u128);
    forward_counted_write!(write_usize, usize);
    forward_counted_write!(write_i8, i8);
    forward_counted_write!(write_i16, i16);
    forward_counted_write!(write_i32, i32);
    forward_counted_write!(write_i64, i64);
    forward_counted_write!(write_i128, i128);
    forward_counted_write!(write_isize, isize);
}

fn observe_hash(attrs: &[PathAttribute]) -> HashObservation {
    let mut hasher = CountingHasher::default();
    attrs.hash(&mut hasher);
    HashObservation {
        digest: hasher.finish(),
        writes: hasher.writes,
        bytes: hasher.bytes,
    }
}

fn hash_with_production_hasher(attrs: &[PathAttribute]) -> u64 {
    let mut hasher = FxHasher::default();
    attrs.hash(&mut hasher);
    hasher.finish()
}

fn validate_attr_case(case: AttrCase) {
    let mut attrs = build_attribute_arcs(case, case.count);
    let input_pointers = attrs
        .iter()
        .map(|attrs| Arc::as_ptr(attrs) as usize)
        .collect::<HashSet<_>>()
        .len();
    let input_contents = attrs.iter().map(Arc::as_ref).collect::<HashSet<_>>().len();

    match case.allocation {
        AttrAllocation::SharedArc => {
            assert_eq!(input_pointers, 1, "shared case must reuse one Arc");
            assert_eq!(input_contents, 1, "shared case must have equal content");
        }
        AttrAllocation::IndependentEqual => {
            assert_eq!(input_pointers, case.count, "equal case must start unshared");
            assert_eq!(input_contents, 1, "equal case must have equal content");
        }
        AttrAllocation::ManyUnique => {
            assert_eq!(
                input_pointers, case.count,
                "unique case must start unshared"
            );
            assert_eq!(
                input_contents, case.count,
                "unique content must not collapse"
            );
        }
    }

    let mut table = AttrInternTable::new();
    for value in &mut attrs {
        table.intern(value);
    }
    let output_pointers = attrs
        .iter()
        .map(|attrs| Arc::as_ptr(attrs) as usize)
        .collect::<HashSet<_>>()
        .len();
    let expected = if case.allocation == AttrAllocation::ManyUnique {
        case.count
    } else {
        1
    };
    assert_eq!(
        table.len(),
        expected,
        "intern table length must match content"
    );
    assert_eq!(
        output_pointers, expected,
        "interned pointer roster must match table"
    );
}

fn validate_attr_hash_measurement() {
    let typical_shared = build_attribute_arcs(ATTR_CASES[0], 1);
    let typical_equal = build_attribute_arcs(ATTR_CASES[1], 1);
    let rich_shared = build_attribute_arcs(ATTR_CASES[2], 1);
    let rich_equal = build_attribute_arcs(ATTR_CASES[3], 1);

    let typical_shared_hash = observe_hash(&typical_shared[0]);
    let typical_equal_hash = observe_hash(&typical_equal[0]);
    let rich_shared_hash = observe_hash(&rich_shared[0]);
    let rich_equal_hash = observe_hash(&rich_equal[0]);

    assert!(
        typical_shared_hash.writes > 0 && typical_shared_hash.bytes > 0,
        "attrs.hash must perform counted work"
    );
    assert_eq!(
        typical_shared_hash, typical_equal_hash,
        "shared and independently allocated equal typical attrs must hash identically"
    );
    assert_eq!(
        rich_shared_hash, rich_equal_hash,
        "shared and independently allocated equal rich attrs must hash identically"
    );
    assert_eq!(
        typical_shared_hash.digest,
        hash_with_production_hasher(&typical_shared[0]),
        "counting and timed hash helpers must agree for typical attrs"
    );
    assert_eq!(
        rich_shared_hash.digest,
        hash_with_production_hasher(&rich_shared[0]),
        "counting and timed hash helpers must agree for rich attrs"
    );
    assert!(
        rich_shared_hash.writes > typical_shared_hash.writes,
        "rich attrs must perform more hash writes"
    );
    assert!(
        rich_shared_hash.bytes > typical_shared_hash.bytes,
        "rich attrs must hash more bytes"
    );
    assert_ne!(
        hash_with_production_hasher(&unique_attributes(1)),
        hash_with_production_hasher(&unique_attributes(2)),
        "distinct attribute content must produce distinct fixture digests"
    );

    for case in ATTR_CASES {
        validate_attr_case(case);
    }
    let prefixes = generate_prefixes(100_000);
    assert_eq!(
        prefixes[0],
        Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 24))
    );
    assert_eq!(
        prefixes[65_535],
        Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 255, 255, 0), 24))
    );
    assert_eq!(
        prefixes[65_536],
        Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(11, 0, 0, 0), 24))
    );
}

fn make_route(prefix: Prefix, peer_idx: u32) -> Route {
    make_route_with_attributes(prefix, peer_idx, AttrSet::new(typical_attributes(peer_idx)))
}

fn make_route_with_attributes(prefix: Prefix, peer_idx: u32, attributes: Arc<AttrSet>) -> Route {
    Route {
        prefix,
        next_hop: IpAddr::V4(Ipv4Addr::new(10, 0, peer_idx as u8, 1)),
        link_local_next_hop: None,
        next_hop_scope: None,
        peer: PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, peer_idx as u8, 1))),
        attributes,
        received_at: rustbgpd_rib::route::ReceivedAt::now(),
        origin_type: RouteOrigin::Ebgp,
        peer_router_id: Ipv4Addr::new(10, 0, peer_idx as u8, 1),
        is_stale: false,
        status: rustbgpd_rib::route::PathStatus::default(),
        path_id: 0,
        validation_state: RpkiValidation::NotFound,
        aspa_state: rustbgpd_wire::AspaValidation::Unknown,
        received_as_path: None,
        aspa_context: rustbgpd_rib::route::AspaContextId::DEFAULT,
    }
}

fn route_as_path(route: &Route) -> Option<&AsPath> {
    route.attributes.iter().find_map(|a| match a {
        PathAttribute::AsPath(p) => Some(p),
        _ => None,
    })
}

fn export_ctx(prefix: Prefix, aspath_str: &str) -> RouteContext<'_> {
    RouteContext {
        prefix: Some(prefix),
        next_hop: None,
        extended_communities: &[],
        communities: &[],
        large_communities: &[],
        as_path_str: aspath_str,
        as_path: None,
        as_path_len: 0,
        origin_asn: None,
        validation_state: RpkiValidation::NotFound,
        aspa_state: rustbgpd_wire::AspaValidation::Unknown,
        peer_address: None,
        peer_asn: None,
        peer_group: None,
        route_type: None,
        family: None,
        evpn_route_type: None,
        local_pref: None,
        med: None,
    }
}

fn bench_attr_intern_hashing(c: &mut Criterion) {
    // This is deliberately outside every timed loop. Deleting the real
    // `attrs.hash(&mut hasher)` call makes the executable fail here before it
    // can publish Criterion numbers.
    validate_attr_hash_measurement();

    let mut hash_group = c.benchmark_group("attr_hash_only");
    hash_group.sample_size(10);
    for case in ATTR_CASES {
        let attrs = build_attribute_arcs(case, case.count);
        hash_group.bench_with_input(
            BenchmarkId::new(case.label, case.count),
            &attrs,
            |b, attrs| {
                b.iter(|| {
                    let mut folded = 0_u64;
                    for (index, attrs) in attrs.iter().enumerate() {
                        let digest = hash_with_production_hasher(std::hint::black_box(attrs));
                        folded = folded.rotate_left(1) ^ digest ^ index as u64;
                    }
                    std::hint::black_box(folded)
                });
            },
        );
    }
    hash_group.finish();

    let mut intern_group = c.benchmark_group("attr_intern");
    intern_group.sample_size(10);
    for case in ATTR_CASES {
        let attrs = build_attribute_arcs(case, case.count);
        intern_group.bench_with_input(
            BenchmarkId::new(case.label, case.count),
            &attrs,
            |b, attrs| {
                b.iter_batched(
                    || (attrs.clone(), AttrInternTable::new()),
                    |(mut attrs, mut table)| {
                        for value in &mut attrs {
                            table.intern(value);
                        }
                        std::hint::black_box((attrs, table))
                    },
                    BatchSize::LargeInput,
                );
            },
        );
    }
    intern_group.finish();
}

fn case_routes(case: AttrCase, peer_idx: u32) -> (Vec<Prefix>, Vec<Route>) {
    let prefixes = generate_prefixes(case.count);
    let attrs = build_attribute_arcs(case, case.count);
    let routes = prefixes
        .iter()
        .zip(attrs)
        .map(|(prefix, attrs)| make_route_with_attributes(*prefix, peer_idx, attrs))
        .collect();
    (prefixes, routes)
}

fn bench_attr_hashing_adj_rib_in_insert(c: &mut Criterion) {
    let mut group = c.benchmark_group("attr_hashing_adj_rib_in_insert");
    group.sample_size(10);
    for case in ATTR_CASES {
        let (_, routes) = case_routes(case, 1);
        group.bench_with_input(
            BenchmarkId::new(case.label, case.count),
            &routes,
            |b, routes| {
                b.iter_batched(
                    || {
                        (
                            AdjRibIn::with_capacity(
                                PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 1, 1))),
                                routes.len(),
                                0,
                            ),
                            AttrInternTable::new(),
                        )
                    },
                    |(mut rib, mut intern)| {
                        for route in routes {
                            let mut route = route.clone();
                            intern.intern(&mut route.attributes);
                            rib.insert(route);
                        }
                        std::hint::black_box((rib, intern))
                    },
                    BatchSize::LargeInput,
                );
            },
        );
    }
    group.finish();
}

fn bench_attr_hashing_bulk_initial_load(c: &mut Criterion) {
    let mut group = c.benchmark_group("attr_hashing_bulk_initial_load");
    group.sample_size(10);
    for case in ATTR_CASES {
        let (prefixes, routes) = case_routes(case, 1);
        group.bench_with_input(
            BenchmarkId::new(case.label, case.count),
            &(&prefixes, &routes),
            |b, (prefixes, routes)| {
                b.iter_batched(
                    || {
                        (
                            AdjRibIn::with_capacity(
                                PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 1, 1))),
                                routes.len(),
                                0,
                            ),
                            LocRib::with_capacity(routes.len()),
                            AdjRibOut::with_capacity(
                                PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 2, 1))),
                                routes.len(),
                            ),
                            AttrInternTable::new(),
                        )
                    },
                    |(mut rib, mut loc, mut out, mut intern)| {
                        for route in *routes {
                            let mut route = route.clone();
                            intern.intern(&mut route.attributes);
                            rib.insert(route);
                        }
                        for prefix in *prefixes {
                            if loc.recompute(*prefix, rib.iter_prefix(prefix))
                                && let Some(best) = loc.get(prefix)
                            {
                                out.insert(best.clone());
                            }
                        }
                        std::hint::black_box((rib, loc, out, intern))
                    },
                    BatchSize::LargeInput,
                );
            },
        );
    }
    group.finish();
}

fn bench_attr_hashing_route_churn(c: &mut Criterion) {
    let mut group = c.benchmark_group("attr_hashing_route_churn");
    group.sample_size(10);
    for case in ATTR_CASES {
        let churn_count = case.count / 10;
        let prefixes = generate_prefixes(case.count);
        let attrs = build_attribute_arcs(case, case.count + churn_count);
        let base_routes: Vec<_> = prefixes
            .iter()
            .zip(attrs[..case.count].iter().cloned())
            .map(|(prefix, attrs)| make_route_with_attributes(*prefix, 1, attrs))
            .collect();
        let churn_routes: Vec<_> = prefixes[..churn_count]
            .iter()
            .zip(attrs[case.count..].iter().cloned())
            .map(|(prefix, attrs)| make_route_with_attributes(*prefix, 2, attrs))
            .collect();

        group.bench_with_input(
            BenchmarkId::new(case.label, case.count),
            &(&prefixes, &base_routes, &churn_routes),
            |b, (prefixes, base_routes, churn_routes)| {
                b.iter_batched(
                    || {
                        let mut rib = AdjRibIn::with_capacity(
                            PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 1, 1))),
                            base_routes.len(),
                            0,
                        );
                        let rib2 = AdjRibIn::with_capacity(
                            PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 2, 1))),
                            churn_routes.len(),
                            0,
                        );
                        let mut loc = LocRib::with_capacity(base_routes.len());
                        let mut intern = AttrInternTable::new();
                        for route in *base_routes {
                            let mut route = route.clone();
                            intern.intern(&mut route.attributes);
                            rib.insert(route);
                        }
                        for prefix in *prefixes {
                            loc.recompute(*prefix, rib.iter_prefix(prefix));
                        }
                        (rib, rib2, loc, intern)
                    },
                    |(rib, mut rib2, mut loc, mut intern)| {
                        for route in *churn_routes {
                            let mut route = route.clone();
                            intern.intern(&mut route.attributes);
                            rib2.insert(route);
                        }
                        for prefix in &prefixes[..churn_count] {
                            let candidates =
                                rib.iter_prefix(prefix).chain(rib2.iter_prefix(prefix));
                            loc.recompute(*prefix, candidates);
                        }
                        for prefix in &prefixes[..churn_count] {
                            rib2.withdraw(prefix, 0);
                        }
                        for prefix in &prefixes[..churn_count] {
                            loc.recompute(*prefix, rib.iter_prefix(prefix));
                        }
                        intern.gc();
                        std::hint::black_box((rib, rib2, loc, intern))
                    },
                    BatchSize::LargeInput,
                );
            },
        );
    }
    group.finish();
}

// The manager seam includes the real dispatcher, one-route chunk, recompute,
// and distribution drain. It excludes channel dequeue and actor scheduling.
// N diverse background routes keep all N attribute sets alive; one extra route
// alternates between two of those sets. Every timed replacement/withdrawal
// retains exactly N live interned sets, without fixture-owned Arcs or event-history
// growth changing table size. A collection scans that table; deferred operations
// keep the same inventory. This measures sweep cost, not orphan reclamation.
fn bench_attr_intern_manager_churn(c: &mut Criterion) {
    #[cfg(not(feature = "bench-internals"))]
    let _ = c;
    #[cfg(feature = "bench-internals")]
    {
        use std::time::Duration;

        use criterion::SamplingMode;
        use rustbgpd_rib::RibManager;
        use rustbgpd_telemetry::BgpMetrics;
        use tokio::sync::mpsc;

        let mut group = c.benchmark_group("attr_intern_manager_churn");
        group.sample_size(10);
        group.warm_up_time(Duration::from_secs(1));
        group.measurement_time(Duration::from_secs(3));
        group.sampling_mode(SamplingMode::Linear);
        for count in [1_000, 200_000, 1_000_000] {
            for withdraw in [false, true] {
                let (_tx, rx) = mpsc::channel(8);
                let (_query_tx, query_rx) = mpsc::channel(8);
                let mut manager = RibManager::new(rx, query_rx, None, None, BgpMetrics::new());
                let prefixes = generate_prefixes(count + 1);
                let routes = prefixes[..count]
                    .iter()
                    .enumerate()
                    .map(|(index, prefix)| {
                        let mut attrs = typical_attributes(1);
                        attrs.push(PathAttribute::Communities(vec![
                            u32::try_from(index).expect("fixture community fits u32"),
                        ]));
                        make_route_with_attributes(*prefix, 1, AttrSet::new(attrs))
                    })
                    .collect();
                manager.bench_seed_loc_rib(routes);
                let make_target = |variant: u32| {
                    let mut attrs = typical_attributes(1);
                    attrs.push(PathAttribute::Communities(vec![variant]));
                    make_route_with_attributes(prefixes[count], 1, AttrSet::new(attrs))
                };
                let peer = make_target(0).peer;
                manager.bench_seed_loc_rib(vec![make_target(0)]);
                let inventory = manager.bench_attr_intern_inventory();
                assert_eq!(&inventory[..3], &[count + 1, count + 1, count]);
                eprintln!("attr-intern fixture: {inventory:?}");
                let mut variant = 0;
                group.bench_function(
                    BenchmarkId::new(if withdraw { "withdraw" } else { "replace" }, count),
                    |b| {
                        b.iter_custom(|iterations| {
                            let mut elapsed = Duration::ZERO;
                            for _ in 0..iterations {
                                if withdraw {
                                    let withdrawn = vec![(prefixes[count], 0)];
                                    let start = std::time::Instant::now();
                                    manager.bench_withdraw_loc_rib(peer, withdrawn);
                                    elapsed += start.elapsed();
                                    assert_eq!(
                                        &manager.bench_attr_intern_inventory()[..3],
                                        &[count, count, count],
                                    );
                                    manager.bench_seed_loc_rib(vec![make_target(0)]);
                                } else {
                                    variant ^= 1;
                                    let announced = vec![make_target(variant)];
                                    let start = std::time::Instant::now();
                                    manager.bench_seed_loc_rib(announced);
                                    elapsed += start.elapsed();
                                }
                                assert_eq!(manager.bench_attr_intern_inventory(), inventory);
                                manager.bench_assert_unicast_attributes(&make_target(variant));
                            }
                            elapsed
                        });
                    },
                );
            }
        }
        group.finish();
    }
}

// Typed-family twin: the same N live background sets, with a VPN target
// replacing or withdrawing through VpnRoutesReceived instead of unicast chunks.
fn bench_attr_intern_manager_vpn_churn(c: &mut Criterion) {
    #[cfg(not(feature = "bench-internals"))]
    let _ = c;
    #[cfg(feature = "bench-internals")]
    {
        use std::time::{Duration, Instant};

        use criterion::SamplingMode;
        use rustbgpd_rib::{RibManager, route::VpnRibRoute};
        use rustbgpd_telemetry::BgpMetrics;
        use rustbgpd_wire::{MplsLabelEntry, RouteDistinguisher, VpnNlri, VpnPrefix};
        use tokio::sync::mpsc;

        // Criterion's untimed test mode pins deferral; measured parent controls may sweep.
        let check_deferral = !std::env::args().any(|arg| arg == "--bench")
            || std::env::args().any(|arg| arg == "--test");
        let mut group = c.benchmark_group("attr_intern_manager_vpn_churn");
        group.sample_size(10);
        group.warm_up_time(Duration::from_secs(1));
        group.measurement_time(Duration::from_secs(3));
        group.sampling_mode(SamplingMode::Linear);
        for count in [1_000, 200_000, 1_000_000] {
            for withdraw in [false, true] {
                let (_tx, rx) = mpsc::channel(8);
                let (_query_tx, query_rx) = mpsc::channel(8);
                let mut manager = RibManager::new(rx, query_rx, None, None, BgpMetrics::new());
                let routes = generate_prefixes(count)
                    .into_iter()
                    .enumerate()
                    .map(|(index, prefix)| {
                        let mut attrs = typical_attributes(1);
                        attrs.push(PathAttribute::Communities(vec![
                            u32::try_from(index).expect("fixture community fits u32"),
                        ]));
                        make_route_with_attributes(prefix, 1, AttrSet::new(attrs))
                    })
                    .collect();
                manager.bench_seed_loc_rib(routes);
                let make_target = |variant: u32| {
                    let mut attrs = typical_attributes(1);
                    attrs.push(PathAttribute::Communities(vec![variant]));
                    VpnRibRoute {
                        nlri: VpnNlri {
                            labels: vec![MplsLabelEntry::try_new(100, 0, true).unwrap()],
                            route_distinguisher: RouteDistinguisher([0, 0, 0xFD, 0xE8, 0, 0, 0, 1]),
                            prefix: VpnPrefix::v4(Ipv4Addr::new(198, 51, 100, 0), 24).unwrap(),
                        },
                        next_hop: IpAddr::V4(Ipv4Addr::new(10, 0, 1, 1)),
                        link_local_next_hop: None,
                        next_hop_scope: None,
                        peer: PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 1, 1))),
                        attributes: AttrSet::new(attrs),
                        received_at: Instant::now(),
                        origin_type: RouteOrigin::Ebgp,
                        peer_router_id: Ipv4Addr::new(10, 0, 1, 1),
                        is_stale: false,
                        status: rustbgpd_rib::route::PathStatus::default(),
                        path_id: 0,
                    }
                };
                let peer = make_target(0).peer;
                manager.bench_apply_vpn_routes_received(peer, vec![make_target(0)], vec![]);
                let inventory = manager.bench_attr_intern_inventory();
                assert_eq!(&inventory[..3], &[count, count, count]);
                assert_eq!(manager.bench_attr_intern_displaced(), 0);
                eprintln!("VPN attr-intern fixture: {inventory:?}");
                let mut variant = 0;
                let mut first_batch = true;
                group.bench_function(
                    BenchmarkId::new(if withdraw { "withdraw" } else { "replace" }, count),
                    |b| {
                        b.iter_custom(|iterations| {
                            let mut elapsed = Duration::ZERO;
                            for _ in 0..iterations {
                                if withdraw {
                                    let withdrawn = vec![make_target(0).key()];
                                    let start = Instant::now();
                                    manager.bench_apply_vpn_routes_received(peer, vec![], withdrawn);
                                    elapsed += start.elapsed();
                                    assert_eq!(manager.bench_vpn_attributes(&make_target(0)), [None, None]);
                                } else {
                                    variant ^= 1;
                                    let announced = vec![make_target(variant)];
                                    let start = Instant::now();
                                    manager.bench_apply_vpn_routes_received(peer, announced, vec![]);
                                    elapsed += start.elapsed();
                                }
                                if check_deferral && first_batch && count >= 200_000 {
                                    assert_eq!(
                                        manager.bench_attr_intern_displaced(),
                                        1,
                                        "the first VPN displacement must defer the whole-table sweep",
                                    );
                                }
                                first_batch = false;
                                if withdraw {
                                    manager.bench_apply_vpn_routes_received(peer, vec![make_target(0)], vec![]);
                                }
                                assert_eq!(manager.bench_attr_intern_inventory(), inventory);
                                let expected = make_target(variant);
                                assert_eq!(
                                    manager.bench_vpn_attributes(&expected),
                                    [Some(Arc::clone(&expected.attributes)), Some(expected.attributes)],
                                );
                            }
                            elapsed
                        });
                    },
                );
            }
        }
        group.finish();
    }
}

/// Manager-level contested-prefix selection: a challenger announces every
/// prefix a holder already has, equal through every step above the peer
/// tie-break, and wins on the lower peer address, so each prefix's best path
/// changes. The timed interval is the announcement through the production
/// `RoutesReceived` dispatcher, recompute and distribution; the withdrawal
/// that restores the holder runs outside it. IPv6 pinned identities resolve
/// through the peer table where `PeerId` is a handle.
fn bench_contested_prefix_selection(c: &mut Criterion) {
    #[cfg(not(feature = "bench-internals"))]
    let _ = c;
    #[cfg(feature = "bench-internals")]
    {
        use std::time::Duration;

        use rustbgpd_rib::RibManager;
        use rustbgpd_telemetry::BgpMetrics;
        use tokio::sync::mpsc;

        let mut group = c.benchmark_group("contested_prefix_selection");
        group.sample_size(10);
        let holder = PeerId::from_addr("2001:db8::2".parse().unwrap());
        let challenger = PeerId::from_addr("2001:db8::1".parse().unwrap());
        for count in [1_000, 100_000] {
            let prefixes = generate_prefixes(count);
            let routes = |peer: PeerId| -> Vec<Route> {
                prefixes
                    .iter()
                    .map(|prefix| {
                        let mut route = make_route(*prefix, 1);
                        route.peer = peer;
                        route
                    })
                    .collect()
            };
            let withdrawn: Vec<(Prefix, u32)> = prefixes.iter().map(|p| (*p, 0)).collect();
            let (_tx, rx) = mpsc::channel(8);
            let (_query_tx, query_rx) = mpsc::channel(8);
            let mut manager = RibManager::new(rx, query_rx, None, None, BgpMetrics::new());
            manager.bench_seed_loc_rib(routes(holder));
            manager.bench_register_restarted_source(challenger);
            group.bench_function(BenchmarkId::new("numbered_v6", count), |b| {
                b.iter_custom(|iterations| {
                    let mut elapsed = Duration::ZERO;
                    for _ in 0..iterations {
                        let announced = routes(challenger);
                        let start = std::time::Instant::now();
                        manager.bench_seed_loc_rib(announced);
                        elapsed += start.elapsed();
                        manager.bench_withdraw_loc_rib(challenger, withdrawn.clone());
                    }
                    elapsed
                });
            });
        }
        group.finish();
    }
}

/// Manager-level full-table load: one peer's million-route initial table
/// through the production `RoutesReceived` dispatcher, recompute and
/// distribution, into an empty RIB.
fn bench_full_table_load(c: &mut Criterion) {
    #[cfg(not(feature = "bench-internals"))]
    let _ = c;
    #[cfg(feature = "bench-internals")]
    {
        use rustbgpd_rib::RibManager;
        use rustbgpd_telemetry::BgpMetrics;
        use tokio::sync::mpsc;

        let mut group = c.benchmark_group("full_table_load");
        group.sample_size(10);
        let count = 1_000_000;
        let prefixes = generate_prefixes(count);
        let routes: Vec<Route> = prefixes.iter().map(|p| make_route(*p, 1)).collect();
        group.bench_function(BenchmarkId::from_parameter(count), |b| {
            b.iter_batched(
                || {
                    let (tx, rx) = mpsc::channel(8);
                    let (query_tx, query_rx) = mpsc::channel(8);
                    let mut manager = RibManager::new(rx, query_rx, None, None, BgpMetrics::new());
                    manager.bench_register_restarted_source(routes[0].peer);
                    (manager, routes.clone(), tx, query_tx)
                },
                |(mut manager, routes, tx, query_tx)| {
                    manager.bench_seed_loc_rib(routes);
                    (manager, tx, query_tx)
                },
                BatchSize::PerIteration,
            );
        });
        group.finish();
    }
}

fn bench_best_path_cmp(c: &mut Criterion) {
    let mut group = c.benchmark_group("best_path_cmp");
    let prefix = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 24));

    // Equal routes — full tiebreak path
    let a = make_route(prefix, 1);
    let b = make_route(prefix, 1);
    group.bench_function("equal", |bench| {
        bench.iter(|| {
            for _ in 0..1000 {
                std::hint::black_box(best_path_cmp(&a, &b, Off));
            }
        });
    });

    // LOCAL_PREF difference — early exit at step 1
    let mut b_lp = make_route(prefix, 2);
    b_lp.attributes = AttrSet::new(vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath {
            segments: vec![AsPathSegment::AsSequence(vec![65002, 65100, 65200])],
        }),
        PathAttribute::NextHop(Ipv4Addr::new(10, 0, 2, 1)),
        PathAttribute::LocalPref(200),
    ]);
    group.bench_function("local_pref_diff", |bench| {
        bench.iter(|| {
            for _ in 0..1000 {
                std::hint::black_box(best_path_cmp(&a, &b_lp, Off));
            }
        });
    });

    // Full tiebreak — different peer addresses
    let a2 = make_route(prefix, 1);
    let b2 = make_route(prefix, 2);
    group.bench_function("full_tiebreak", |bench| {
        bench.iter(|| {
            for _ in 0..1000 {
                std::hint::black_box(best_path_cmp(&a2, &b2, Off));
            }
        });
    });

    // Peer-address tie-break: equal through every earlier step, including
    // the BGP Identifier, so the peers' addresses decide. IPv6 pinned
    // identities resolve through the peer table where `PeerId` is a handle.
    let mut a_v6 = make_route(prefix, 1);
    a_v6.peer = PeerId::from_addr("2001:db8::1".parse().unwrap());
    let mut b_v6 = make_route(prefix, 1);
    b_v6.peer = PeerId::from_addr("2001:db8::2".parse().unwrap());
    assert_eq!(best_path_cmp(&a_v6, &b_v6, Off), std::cmp::Ordering::Less);
    group.bench_function("peer_tiebreak_v6", |bench| {
        bench.iter(|| {
            for _ in 0..1000 {
                std::hint::black_box(best_path_cmp(&a_v6, &b_v6, Off));
            }
        });
    });

    // Full tiebreak over rich attributes: 32 COMMUNITIES (none of them
    // LLGR_STALE), extended/large communities, ORIGINATOR_ID, CLUSTER_LIST.
    let a3 = make_route_with_attributes(prefix, 1, AttrSet::new(rich_attributes(1)));
    let b3 = make_route_with_attributes(prefix, 2, AttrSet::new(rich_attributes(2)));
    group.bench_function("rich_full_tiebreak", |bench| {
        bench.iter(|| {
            for _ in 0..1000 {
                std::hint::black_box(best_path_cmp(&a3, &b3, Off));
            }
        });
    });

    group.finish();
}

fn bench_adj_rib_in_insert(c: &mut Criterion) {
    let mut group = c.benchmark_group("adj_rib_in_insert");
    group.sample_size(10);

    for count in [10_000, 100_000, 500_000] {
        let prefixes = generate_prefixes(count);
        let routes: Vec<Route> = prefixes.iter().map(|p| make_route(*p, 1)).collect();
        group.bench_with_input(BenchmarkId::from_parameter(count), &routes, |b, routes| {
            b.iter_batched(
                || {
                    (
                        AdjRibIn::new(PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 1, 1)))),
                        AttrInternTable::new(),
                    )
                },
                |(mut rib, mut intern)| {
                    for route in routes {
                        let mut route = route.clone();
                        intern.intern(&mut route.attributes);
                        rib.insert(route);
                    }
                    (rib, intern)
                },
                BatchSize::LargeInput,
            );
        });
    }
    group.finish();
}

/// Fisher-Yates order from a fixed seed. A sequential probe would walk the
/// route slab in allocation order and hide the cost of reading scattered rows.
fn evpn_probe_order(count: u32) -> Vec<u32> {
    let mut order: Vec<_> = (0..count).collect();
    let mut state = 0x2b41_fe6c_b924_4b17_u64;
    for index in (1..count).rev() {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        let target = usize::try_from(state % u64::from(index + 1)).unwrap();
        order.swap(index as usize, target);
    }
    order
}

/// Report-only storage probes. Like evpn-tester, vary only the low 24 MAC
/// bits within a single Type 2 source. Inbound sizes straddle the index split;
/// outbound sizes exercise one private receiver after the split.
fn bench_evpn_adjacencies(c: &mut Criterion) {
    use rustbgpd_rib::route::EvpnRibRoute;
    use rustbgpd_wire::evpn::{
        EthernetSegmentIdentifier, EthernetTagId, EvpnMacIp, EvpnRoute, MacAddress, MplsLabel,
        RouteDistinguisher,
    };

    let router_id = Ipv4Addr::new(10, 78, 0, 1);
    let peer = PeerId::from_addr(IpAddr::V4(router_id));
    let attributes = AttrSet::new(vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath { segments: vec![] }),
        PathAttribute::LocalPref(100),
    ]);
    let received_at = std::time::Instant::now();
    let route = |index: u32| {
        let [_, a, b, c] = index.to_be_bytes();
        EvpnRibRoute {
            route: EvpnRoute::MacIp(EvpnMacIp {
                rd: RouteDistinguisher([0, 1, 10, 78, 0, 1, 0, 1]),
                esi: EthernetSegmentIdentifier([0; 10]),
                ethernet_tag: EthernetTagId(0),
                mac: MacAddress([2, 0, 0, a, b, c]),
                ip: None,
                label1: MplsLabel::new(100),
                label2: None,
            }),
            next_hop: peer.addr(),
            link_local_next_hop: None,
            peer,
            attributes: Arc::clone(&attributes),
            received_at,
            origin_type: RouteOrigin::Ibgp,
            peer_router_id: router_id,
            is_stale: false,
            is_llgr_stale: false,
        }
    };

    let mut group = c.benchmark_group("evpn_adj_rib_in");
    group.sample_size(10);
    for count in [10_000_u32, 100_000] {
        // Build inputs and drop the table outside the measured interval.
        group.bench_function(BenchmarkId::new("insert", count), |b| {
            b.iter_batched_ref(
                || {
                    (
                        AdjRibIn::new(peer),
                        (0..count).map(route).collect::<Vec<_>>(),
                    )
                },
                |(rib, routes)| {
                    for row in routes.drain(..) {
                        rib.insert_evpn(row);
                    }
                    assert_eq!(rib.evpn_len(), count as usize);
                },
                BatchSize::PerIteration,
            );
        });
        group.bench_function(BenchmarkId::new("withdraw", count), |b| {
            let keys: Vec<_> = (0..count).map(|i| route(i).key()).collect();
            b.iter_batched_ref(
                || {
                    let mut rib = AdjRibIn::new(peer);
                    for i in 0..count {
                        rib.insert_evpn(route(i));
                    }
                    assert_eq!(rib.evpn_len(), keys.len());
                    rib
                },
                |rib| {
                    for key in &keys {
                        rib.withdraw_evpn(key);
                    }
                    assert_eq!(rib.evpn_len(), 0);
                },
                BatchSize::PerIteration,
            );
        });
    }
    group.finish();

    let mut group = c.benchmark_group("evpn_adj_rib_out");
    group.sample_size(10);
    for count in [200_000_u32, 1_000_000] {
        // Leave initial fills sequential. Build the permutation only when a
        // selected cell needs it, never inside the measured loop.
        let order = std::cell::LazyCell::new(|| evpn_probe_order(count));
        let populated = || {
            let mut rib = AdjRibOut::new(peer);
            for i in 0..count {
                rib.insert_evpn(route(i));
            }
            rib
        };
        for replace in [false, true] {
            let name = if replace { "replace" } else { "insert" };
            group.bench_function(BenchmarkId::new(name, count), |b| {
                b.iter_batched_ref(
                    || {
                        let rib = if replace {
                            populated()
                        } else {
                            AdjRibOut::new(peer)
                        };
                        let rows: Vec<_> = (0..count)
                            .map(|i| {
                                let mut row = route(if replace { order[i as usize] } else { i });
                                row.next_hop = IpAddr::V4(Ipv4Addr::LOCALHOST);
                                row
                            })
                            .collect();
                        (rib, rows)
                    },
                    |(rib, rows)| {
                        for row in rows.drain(..) {
                            rib.insert_evpn(row);
                        }
                        assert_eq!(rib.evpn_len(), count as usize);
                    },
                    BatchSize::PerIteration,
                );
            });
        }
        group.bench_function(BenchmarkId::new("withdraw", count), |b| {
            let keys: Vec<_> = order.iter().map(|&i| route(i).key()).collect();
            b.iter_batched_ref(
                populated,
                |rib| {
                    for key in &keys {
                        assert!(rib.remove_evpn(key));
                    }
                    assert_eq!(rib.evpn_len(), 0);
                },
                BatchSize::PerIteration,
            );
        });
        for (name, start) in [("hit", 0), ("miss", count)] {
            group.bench_function(BenchmarkId::new(name, count), |b| {
                let rib = populated();
                let keys: Vec<_> = order.iter().map(|&i| route(start + i).key()).collect();
                b.iter(|| {
                    let mut hits = 0;
                    for key in &keys {
                        hits += usize::from(std::hint::black_box(rib.get_evpn(key)).is_some());
                    }
                    assert_eq!(hits, if start == 0 { keys.len() } else { 0 });
                });
            });
        }
    }
    group.finish();
}

fn bench_loc_rib_recompute(c: &mut Criterion) {
    let mut group = c.benchmark_group("loc_rib_recompute");
    let prefix = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 24));

    for num_candidates in [1, 2, 4, 8] {
        let candidates: Vec<Route> = (0..num_candidates)
            .map(|i| make_route(prefix, i as u32))
            .collect();
        group.bench_with_input(
            BenchmarkId::from_parameter(num_candidates),
            &candidates,
            |b, candidates| {
                b.iter_batched(
                    LocRib::new,
                    |mut rib| {
                        rib.recompute(prefix, candidates.iter());
                        rib
                    },
                    BatchSize::SmallInput,
                );
            },
        );
    }
    group.finish();
}

/// Production-shaped Loc-RIB probes. The legacy benchmark above intentionally
/// remains byte-for-byte stable, but it constructs an empty `LocRib` and moves
/// the whole value through Criterion for every sample. These cells keep the RIB
/// behind a box so they isolate steady table access from that struct-move cost.
fn bench_loc_rib_steady(c: &mut Criterion) {
    let prefix = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 24));
    let installed = make_route(prefix, 1);

    let mut replacement = installed.clone();
    replacement.next_hop = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));

    let mut group = c.benchmark_group("loc_rib_recompute_steady");
    group.bench_function("unchanged_hit", |b| {
        b.iter_batched(
            || {
                let mut rib = Box::new(LocRib::new());
                assert!(rib.recompute(prefix, std::iter::once(&installed)));
                rib
            },
            |mut rib| {
                std::hint::black_box(rib.recompute(prefix, std::iter::once(&installed)));
            },
            BatchSize::SmallInput,
        );
    });
    group.bench_function("payload_replace_hit", |b| {
        b.iter_batched(
            || {
                let mut rib = Box::new(LocRib::new());
                assert!(rib.recompute(prefix, std::iter::once(&installed)));
                rib
            },
            |mut rib| {
                std::hint::black_box(rib.recompute(prefix, std::iter::once(&replacement)));
            },
            BatchSize::SmallInput,
        );
    });
    group.bench_function("withdraw_hit", |b| {
        b.iter_batched(
            || {
                let mut rib = Box::new(LocRib::new());
                assert!(rib.recompute(prefix, std::iter::once(&installed)));
                rib
            },
            |mut rib| {
                std::hint::black_box(rib.recompute(prefix, std::iter::empty::<&Route>()));
            },
            BatchSize::SmallInput,
        );
    });
    // Route-server shape: one prefix with 32 rich-attribute paths that tie
    // down to the peer-address step; the installed best is unchanged.
    let rich_paths: Vec<Route> = (1..=32)
        .map(|i| make_route_with_attributes(prefix, i, AttrSet::new(rich_attributes(1))))
        .collect();
    group.bench_function("unchanged_32_rich_paths", |b| {
        b.iter_batched(
            || {
                let mut rib = Box::new(LocRib::new());
                assert!(rib.recompute(prefix, rich_paths.iter()));
                rib
            },
            |mut rib| {
                std::hint::black_box(rib.recompute(prefix, rich_paths.iter()));
            },
            BatchSize::SmallInput,
        );
    });
    group.finish();

    let prefixes = generate_prefixes(100_000);
    let attributes = AttrSet::new(typical_attributes(1));
    let routes: Vec<_> = prefixes
        .iter()
        .map(|prefix| make_route_with_attributes(*prefix, 1, Arc::clone(&attributes)))
        .collect();
    let mut rib = LocRib::with_capacity(prefixes.len());
    for route in &routes {
        assert!(rib.recompute(route.prefix, std::iter::once(route)));
    }
    assert_eq!(rib.len(), prefixes.len());

    let mut group = c.benchmark_group("loc_rib_lookup");
    group.sample_size(10);
    group.bench_function("100000_hits", |b| {
        b.iter(|| {
            for prefix in &prefixes {
                std::hint::black_box(rib.get(prefix));
            }
        });
    });
    group.finish();
}

fn bench_rib_pipeline(c: &mut Criterion) {
    let mut group = c.benchmark_group("rib_pipeline");
    group.sample_size(10);

    for count in [1_000, 10_000, 50_000] {
        let prefixes = generate_prefixes(count);
        let peer1_routes: Vec<Route> = prefixes.iter().map(|p| make_route(*p, 1)).collect();
        let peer2_routes: Vec<Route> = prefixes.iter().map(|p| make_route(*p, 2)).collect();

        group.bench_with_input(
            BenchmarkId::from_parameter(count),
            &(&prefixes, &peer1_routes, &peer2_routes),
            |b, (prefixes, p1_routes, p2_routes)| {
                b.iter_batched(
                    || {
                        (
                            AdjRibIn::new(PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(
                                10, 0, 1, 1,
                            )))),
                            AdjRibIn::new(PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(
                                10, 0, 2, 1,
                            )))),
                            LocRib::new(),
                            AdjRibOut::new(PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(
                                10, 0, 3, 1,
                            )))),
                            AttrInternTable::new(),
                        )
                    },
                    |(mut rib1, mut rib2, mut loc, mut out, mut intern)| {
                        // Insert into Adj-RIB-In from two peers
                        for route in *p1_routes {
                            let mut route = route.clone();
                            intern.intern(&mut route.attributes);
                            rib1.insert(route);
                        }
                        for route in *p2_routes {
                            let mut route = route.clone();
                            intern.intern(&mut route.attributes);
                            rib2.insert(route);
                        }
                        // Recompute best path for each prefix
                        for prefix in *prefixes {
                            let candidates =
                                rib1.iter_prefix(prefix).chain(rib2.iter_prefix(prefix));
                            if loc.recompute(*prefix, candidates)
                                && let Some(best) = loc.get(prefix)
                            {
                                out.insert(best.clone());
                            }
                        }
                        (rib1, rib2, loc, out, intern)
                    },
                    BatchSize::LargeInput,
                );
            },
        );
    }
    group.finish();
}

/// Ingest through the actor's own loop with the whole input queued: the
/// primary intake, route chunks and selection, with no receiver. `tables`
/// is one source's full-size messages; `small` is one-route messages from
/// eight sources, the shape whose per-message intake cost shows most.
fn bench_actor_ingest(c: &mut Criterion) {
    use rustbgpd_rib::{RibManager, RibUpdate};
    use rustbgpd_telemetry::BgpMetrics;
    use tokio::sync::mpsc;

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .expect("runtime builds");
    let mut group = c.benchmark_group("rib_actor_ingest");
    group.sample_size(20);
    for (name, messages, rows, sources) in [
        ("tables", 64_usize, 1024_usize, 1_u32),
        ("small", 8192, 1, 8),
    ] {
        let prefixes = generate_prefixes(messages * rows);
        let batches: Vec<Vec<Route>> = prefixes
            .chunks(rows)
            .zip((1..=sources).cycle())
            .map(|(chunk, source)| chunk.iter().map(|p| make_route(*p, source)).collect())
            .collect();
        group.bench_function(BenchmarkId::new(name, format!("{messages}x{rows}")), |b| {
            b.iter_batched(
                || {
                    let (tx, rx) = mpsc::channel(messages + 64);
                    let (query_tx, query_rx) = mpsc::channel(8);
                    let manager = RibManager::new(rx, query_rx, None, None, BgpMetrics::new());
                    for source in 1..=sources {
                        let (outbound_tx, _outbound_rx) = mpsc::channel(8);
                        tx.try_send(RibUpdate::PeerUp {
                            supersedes: None,
                            peer: make_route(prefixes[0], source).peer,
                            session_id: 0,
                            peer_asn: 65001,
                            peer_router_id: Ipv4Addr::new(192, 0, 2, 254),
                            outbound_tx,
                            export_policy: None,
                            sendable_families: Vec::new(),
                            is_ebgp: true,
                            route_reflector_client: false,
                            sole_neighbor: false,
                            orr_vantage: None,
                            per_client_best: false,
                            interpret_rfc1997: true,
                            add_path_send_families: Vec::new(),
                            negotiated_orf_recv: Vec::new(),
                            negotiated_llgr_families: Vec::new(),
                        })
                        .expect("channel has room");
                    }
                    for batch in &batches {
                        tx.try_send(RibUpdate::RoutesReceived {
                            peer: batch[0].peer,
                            session_id: 0,
                            announced: batch.clone(),
                            withdrawn: Vec::new(),
                            flowspec_announced: Vec::new(),
                            flowspec_withdrawn: Vec::new(),
                            evpn_announced: Vec::new(),
                            evpn_withdrawn: Vec::new(),
                            validated_with: None,
                        })
                        .expect("channel has room");
                    }
                    // The actor ends once it has drained the closed channel.
                    drop(tx);
                    (manager, query_tx)
                },
                |(manager, query_tx)| {
                    runtime.block_on(manager.run());
                    query_tx
                },
                BatchSize::LargeInput,
            );
        });
    }
    group.finish();
}

fn bench_bulk_initial_load(c: &mut Criterion) {
    let mut group = c.benchmark_group("bulk_initial_load");
    group.sample_size(10);

    // Keep this CI-sized. The larger 500k cold-load shape is useful for
    // manual perf work, but 100k is enough to expose scaling regressions
    // without making routine benchmark comparisons drag.
    for count in [10_000, 100_000] {
        let prefixes = generate_prefixes(count);
        let routes: Vec<Route> = prefixes.iter().map(|p| make_route(*p, 1)).collect();

        group.bench_with_input(
            BenchmarkId::from_parameter(count),
            &(&prefixes, &routes),
            |b, (prefixes, routes)| {
                b.iter_batched(
                    || {
                        (
                            AdjRibIn::with_capacity(
                                PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 1, 1))),
                                routes.len(),
                                0,
                            ),
                            LocRib::with_capacity(routes.len()),
                            AdjRibOut::with_capacity(
                                PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 2, 1))),
                                routes.len(),
                            ),
                            AttrInternTable::new(),
                        )
                    },
                    |(mut rib, mut loc, mut out, mut intern)| {
                        for route in *routes {
                            let mut route = route.clone();
                            intern.intern(&mut route.attributes);
                            rib.insert(route);
                        }

                        for prefix in *prefixes {
                            if loc.recompute(*prefix, rib.iter_prefix(prefix))
                                && let Some(best) = loc.get(prefix)
                            {
                                out.insert(best.clone());
                            }
                        }

                        (rib, loc, out, intern)
                    },
                    BatchSize::LargeInput,
                );
            },
        );
    }

    group.finish();
}

/// One 100k-route `RoutesReceived` batch through the production dispatcher
/// and chunk path, with and without a 500k-VRP table and an ASPA table.
/// `revalidate` is a batch the session did not validate against the RIB's
/// tables; `session_validated` carries the RIB's own tables as provenance.
fn bench_announce_validation(c: &mut Criterion) {
    #[cfg(not(feature = "bench-internals"))]
    let _ = c;
    #[cfg(feature = "bench-internals")]
    {
        use std::time::Duration;

        use rustbgpd_rib::RibManager;
        use rustbgpd_rib::update::RibUpdate;
        use rustbgpd_rpki::{AspaRecord, AspaTable, ValidationSnapshot, VrpEntry, VrpTable};
        use rustbgpd_telemetry::BgpMetrics;
        use tokio::sync::mpsc;

        let count = 100_000;
        let context = rustbgpd_rpki::aspa_verify::validation_context(65_001, None);
        let aspa_context = rustbgpd_rib::route::AspaContextId::intern(context);
        let routes: Vec<Route> = generate_prefixes(count)
            .into_iter()
            .map(|prefix| {
                let mut route = make_route(prefix, 1);
                route.aspa_context = aspa_context;
                route
            })
            .collect();
        // 500k /24 VRPs laid out like `generate_prefixes`: every route is an
        // exact Valid match for its origin, 65200.
        let vrps = Arc::new(VrpTable::new(
            generate_prefixes(500_000)
                .into_iter()
                .map(|prefix| {
                    let Prefix::V4(prefix) = prefix else {
                        unreachable!("IPv4 fixture")
                    };
                    VrpEntry {
                        prefix: IpAddr::V4(prefix.addr),
                        prefix_len: 24,
                        max_len: 24,
                        origin_asn: 65_200,
                    }
                })
                .collect(),
        ));
        // A few thousand attestations plus the chain the bench path walks.
        let mut records: Vec<_> = (0..4_000)
            .map(|i| AspaRecord {
                customer_asn: 4_200_000_000 + i,
                provider_asns: vec![174, 3356],
            })
            .collect();
        records.push(AspaRecord {
            customer_asn: 65_200,
            provider_asns: vec![65_100],
        });
        records.push(AspaRecord {
            customer_asn: 65_100,
            provider_asns: vec![65_001],
        });
        let aspa = Arc::new(AspaTable::new(records));
        // Outside the timed loop: the fixture must reach the table walks,
        // not a cheap NotFound/Unknown shortcut.
        let sample = &routes[count - 1];
        assert_eq!(vrps.validate(&sample.prefix, 65_200), RpkiValidation::Valid);
        assert_eq!(
            rustbgpd_rpki::aspa_verify::verify_detailed(
                sample.validation_as_path().expect("fixture AS_PATH"),
                &aspa,
                context,
            )
            .state,
            rustbgpd_wire::AspaValidation::Valid
        );
        let peer = sample.peer;

        let mut group = c.benchmark_group("announce_validation");
        group.sample_size(10);
        group.warm_up_time(Duration::from_secs(2));
        group.measurement_time(Duration::from_secs(8));
        for arm in ["table_off", "revalidate", "session_validated"] {
            group.bench_function(BenchmarkId::new(arm, count), |b| {
                b.iter_custom(|iterations| {
                    let mut elapsed = Duration::ZERO;
                    for _ in 0..iterations {
                        let (tx, rx) = mpsc::channel(4);
                        let (_query_tx, query_rx) = mpsc::channel(1);
                        let mut manager =
                            RibManager::new(rx, query_rx, None, None, BgpMetrics::new());
                        manager.bench_register_restarted_source(peer);
                        if arm != "table_off" {
                            tx.try_send(RibUpdate::ValidationTables {
                                update: rustbgpd_rpki::RpkiTableUpdate::new(
                                    Arc::clone(&vrps),
                                    None,
                                )
                                .into(),
                                admission: None,
                            })
                            .unwrap();
                            tx.try_send(RibUpdate::ValidationTables {
                                update: rustbgpd_rpki::AspaTableUpdate::new(
                                    Arc::clone(&aspa),
                                    None,
                                )
                                .into(),
                                admission: None,
                            })
                            .unwrap();
                            manager.bench_drain_primary_updates();
                        }
                        let validated_with = (arm == "session_validated").then(|| {
                            rustbgpd_rib::update::ValidationProvenance::from(
                                &ValidationSnapshot::new(
                                    Some(Arc::clone(&vrps)),
                                    Some(Arc::clone(&aspa)),
                                ),
                            )
                        });
                        tx.try_send(RibUpdate::RoutesReceived {
                            peer,
                            session_id: 0,
                            announced: routes.clone(),
                            withdrawn: Vec::new(),
                            flowspec_announced: Vec::new(),
                            flowspec_withdrawn: Vec::new(),
                            evpn_announced: Vec::new(),
                            evpn_withdrawn: Vec::new(),
                            validated_with,
                        })
                        .unwrap();
                        let start = std::time::Instant::now();
                        manager.bench_drain_primary_updates();
                        elapsed += start.elapsed();
                        assert_eq!(manager.bench_attr_intern_inventory()[0], count);
                        drop(manager);
                    }
                    elapsed
                });
            });
        }
        group.finish();
    }
}

fn bench_route_churn(c: &mut Criterion) {
    let mut group = c.benchmark_group("route_churn");
    group.sample_size(10);

    let base_count = 10_000;
    let churn_count = 1_000;
    let prefixes = generate_prefixes(base_count);
    let base_routes: Vec<Route> = prefixes.iter().map(|p| make_route(*p, 1)).collect();
    let churn_routes: Vec<Route> = prefixes[..churn_count]
        .iter()
        .map(|p| make_route(*p, 2))
        .collect();

    group.bench_function("10k_base_1k_churn", |b| {
        b.iter_batched(
            || {
                let mut rib =
                    AdjRibIn::new(PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 1, 1))));
                let rib2 = AdjRibIn::new(PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 2, 1))));
                let mut loc = LocRib::new();
                let mut intern = AttrInternTable::new();
                for route in &base_routes {
                    let mut route = route.clone();
                    intern.intern(&mut route.attributes);
                    rib.insert(route);
                }
                for prefix in &prefixes {
                    loc.recompute(*prefix, rib.iter_prefix(prefix));
                }
                (rib, rib2, loc, intern)
            },
            |(rib, mut rib2, mut loc, mut intern)| {
                // Announce churn routes from peer 2
                for route in &churn_routes {
                    let mut route = route.clone();
                    intern.intern(&mut route.attributes);
                    rib2.insert(route);
                }
                for prefix in &prefixes[..churn_count] {
                    let candidates = rib.iter_prefix(prefix).chain(rib2.iter_prefix(prefix));
                    loc.recompute(*prefix, candidates);
                }
                // Withdraw churn routes
                for prefix in &prefixes[..churn_count] {
                    rib2.withdraw(prefix, 0);
                }
                for prefix in &prefixes[..churn_count] {
                    loc.recompute(*prefix, rib.iter_prefix(prefix));
                }
                // Reclaim the withdrawn churn attrs — the manager gc's at
                // this seam, so the benched pipeline does too.
                intern.gc();
                (rib, rib2, loc, intern)
            },
            BatchSize::LargeInput,
        );
    });

    group.finish();
}

// Export-path AS_PATH-string cost: eager (always render) vs lazy (skip when the
// export chain has no AS_PATH regex). The delta is the per-route allocation the
// lazy gate removes — the dominant RR/route-server fanout waste. Self-contained
// (both arms in one run) since a git A/B can't reference the new predicate on a
// pre-change baseline.
fn bench_export_policy_eval(c: &mut Criterion) {
    let mut group = c.benchmark_group("export_policy_eval");
    let routes: Vec<Route> = generate_prefixes(10_000)
        .iter()
        .map(|p| make_route(*p, 1))
        .collect();
    // Empty chain permits all and requires_as_path_string() is false.
    let chain = PolicyChain::new(vec![]);

    group.bench_function("eager_as_path_string", |b| {
        b.iter(|| {
            for route in &routes {
                // black_box the rendered string so the eager arm genuinely pays
                // the allocation even though the empty chain never reads it, and
                // black_box the chain + result so neither is constant-folded away.
                let aspath_str = std::hint::black_box(
                    route_as_path(route).map_or_else(String::new, AsPath::to_aspath_string),
                );
                let ctx = export_ctx(route.prefix, &aspath_str);
                std::hint::black_box(evaluate_chain(Some(std::hint::black_box(&chain)), &ctx));
            }
        });
    });

    group.bench_function("lazy_as_path_string", |b| {
        let needs_as_path_string = chain.requires_as_path_string();
        b.iter(|| {
            for route in &routes {
                let aspath_str = std::hint::black_box(if needs_as_path_string {
                    route_as_path(route).map_or_else(String::new, AsPath::to_aspath_string)
                } else {
                    String::new()
                });
                let ctx = export_ctx(route.prefix, &aspath_str);
                std::hint::black_box(evaluate_chain(Some(std::hint::black_box(&chain)), &ctx));
            }
        });
    });

    group.finish();
}

criterion_group!(
    benches,
    bench_attr_intern_hashing,
    bench_attr_intern_manager_churn,
    bench_attr_intern_manager_vpn_churn,
    bench_attr_hashing_adj_rib_in_insert,
    bench_attr_hashing_bulk_initial_load,
    bench_attr_hashing_route_churn,
    bench_best_path_cmp,
    bench_adj_rib_in_insert,
    bench_evpn_adjacencies,
    bench_loc_rib_recompute,
    bench_loc_rib_steady,
    bench_rib_pipeline,
    bench_actor_ingest,
    bench_bulk_initial_load,
    bench_announce_validation,
    bench_route_churn,
    bench_export_policy_eval,
    bench_contested_prefix_selection,
    bench_full_table_load,
);
criterion_main!(benches);
