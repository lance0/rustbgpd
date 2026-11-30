//! Memory profiling for RIB data structures.
//!
//! The high-N profile is an ignored, manual regression harness. It emits JSONL
//! rows that `bench/compare-rib-memory.sh` can compare across git refs:
//!
//! ```text
//! cargo test -p rustbgpd-rib --features bench-internals \
//!   --test memory_profile memory_profile_high_n -- --ignored --nocapture
//! ```
//!
//! A small non-ignored test keeps the profile shapes and JSON schema compiling
//! under ordinary `cargo test`.

use rustbgpd_rib::PeerId;
use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::Instant;

use rustbgpd_rib::AttrSet;
use rustbgpd_rib::adj_rib_in::AdjRibIn;
use rustbgpd_rib::adj_rib_out::AdjRibOut;
use rustbgpd_rib::attr_intern::AttrInternTable;
use rustbgpd_rib::loc_rib::LocRib;
use rustbgpd_rib::route::{
    BgpLsRibRoute, EvpnRibRoute, LabeledRibRoute, Route, RouteOrigin, RtcRibRoute, VpnRibRoute,
};
use rustbgpd_wire::{
    AsPath, AsPathSegment, Ipv4Prefix, MpReachNlri, MpUnreachNlri, Origin, PathAttribute, Prefix,
    RpkiValidation,
};

/// Live IPv4 sampling observed roughly one interned set for every seven
/// prefixes. Keep the calibrated synthetic arm explicit rather than letting a
/// fixture accidentally drift back to one set per prefix.
const REPRESENTATIVE_PREFIXES_PER_ATTRIBUTE_SET: usize = 7;

// Counting is per thread, not per process. Each `measure_*` window runs
// entirely on the test thread (none of the measured RIB code spawns threads),
// but sibling tests in this binary allocate and free megabytes on their own
// threads; a process-wide counter let one of those frees land inside a window
// and underflow `allocated() - baseline`. Frees of memory allocated on another
// thread are charged to the freeing thread, so the counters are signed.
thread_local! {
    static LIVE: Cell<isize> = const { Cell::new(0) };
    static PEAK: Cell<isize> = const { Cell::new(0) };
}

struct TrackingAllocator {
    inner: System,
}

impl TrackingAllocator {
    const fn new() -> Self {
        Self { inner: System }
    }

    /// Net bytes allocated minus freed on the calling thread.
    fn allocated(&self) -> isize {
        LIVE.get()
    }

    /// Highest `allocated()` on the calling thread since `reset_peak`.
    fn peak(&self) -> isize {
        PEAK.get()
    }

    fn reset_peak(&self) {
        PEAK.set(LIVE.get());
    }

    // `try_with` (not `with`): the allocator is reachable from TLS
    // destructors on exiting threads, where key access would panic.
    fn record(&self, delta: isize) {
        let _ = LIVE.try_with(|live| {
            let current = live.get().wrapping_add(delta);
            live.set(current);
            let _ = PEAK.try_with(|peak| peak.set(peak.get().max(current)));
        });
    }
}

/// Bytes `now` exceeds the window's `baseline`, both read on the measuring
/// thread.
fn window_bytes(now: isize, baseline: isize, what: &str) -> usize {
    now.checked_sub(baseline)
        .and_then(|delta| usize::try_from(delta).ok())
        .unwrap_or_else(|| {
            panic!(
                "{what} bytes {now} fell below the window baseline {baseline}: \
                 the window freed memory allocated before it on this thread"
            )
        })
}

#[expect(
    clippy::cast_possible_wrap,
    reason = "a single allocation never exceeds isize::MAX bytes"
)]
fn signed(size: usize) -> isize {
    size as isize
}

unsafe impl GlobalAlloc for TrackingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let ptr = unsafe { self.inner.alloc(layout) };
        if !ptr.is_null() {
            self.record(signed(layout.size()));
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        self.record(-signed(layout.size()));
        unsafe { self.inner.dealloc(ptr, layout) };
    }
}

#[global_allocator]
static ALLOC: TrackingAllocator = TrackingAllocator::new();

#[derive(Debug, Clone, Copy)]
struct ComponentStats {
    adj_in_routes: usize,
    adj_in_capacity: usize,
    adj_in_prefix_index_entries: usize,
    adj_in_prefix_index_bytes: usize,
    adj_in_attr_intern_entries: usize,
    adj_in_attr_intern_capacity: usize,
    loc_routes: usize,
    loc_capacity: usize,
    adj_out_routes: usize,
    adj_out_capacity: usize,
    adj_out_prefix_index_entries: usize,
    adj_out_prefix_index_bytes: usize,
}

impl ComponentStats {
    const ZERO: Self = Self {
        adj_in_routes: 0,
        adj_in_capacity: 0,
        adj_in_prefix_index_entries: 0,
        adj_in_prefix_index_bytes: 0,
        adj_in_attr_intern_entries: 0,
        adj_in_attr_intern_capacity: 0,
        loc_routes: 0,
        loc_capacity: 0,
        adj_out_routes: 0,
        adj_out_capacity: 0,
        adj_out_prefix_index_entries: 0,
        adj_out_prefix_index_bytes: 0,
    };
}

#[derive(Debug, Clone)]
struct MemoryRow {
    profile: &'static str,
    shape: &'static str,
    prefixes: usize,
    input_peers: usize,
    output_peers: usize,
    route_copies: usize,
    live_bytes: usize,
    peak_bytes: usize,
    elapsed_ms: u128,
    stats: ComponentStats,
}

impl MemoryRow {
    fn bytes_per_prefix(&self) -> usize {
        self.live_bytes / self.prefixes.max(1)
    }

    fn arc_slice_pointer_growth_bytes(&self) -> usize {
        let per_route = std::mem::size_of::<Arc<[PathAttribute]>>()
            .saturating_sub(std::mem::size_of::<Arc<AttrSet>>());
        self.route_copies.saturating_mul(per_route)
    }

    fn vec_header_savings_bytes(&self) -> usize {
        self.stats
            .adj_in_attr_intern_entries
            .saturating_mul(std::mem::size_of::<Vec<PathAttribute>>())
    }

    fn modeled_structural_delta_bytes(&self) -> i128 {
        i128::try_from(self.arc_slice_pointer_growth_bytes())
            .expect("profile pointer-growth bytes fit i128")
            - i128::try_from(self.vec_header_savings_bytes())
                .expect("profile Vec-header bytes fit i128")
    }

    fn break_even_attribute_sets(&self) -> usize {
        let header = std::mem::size_of::<Vec<PathAttribute>>();
        let growth = self.arc_slice_pointer_growth_bytes();
        growth.saturating_add(header - 1) / header
    }

    fn to_json(&self) -> String {
        format!(
            concat!(
                "{{",
                "\"kind\":\"rib_memory\",",
                "\"profile\":\"{}\",",
                "\"shape\":\"{}\",",
                "\"prefixes\":{},",
                "\"input_peers\":{},",
                "\"output_peers\":{},",
                "\"route_copies\":{},",
                "\"live_bytes\":{},",
                "\"peak_bytes\":{},",
                "\"bytes_per_prefix\":{},",
                "\"elapsed_ms\":{},",
                "\"route_size\":{},",
                "\"prefix_size\":{},",
                "\"path_attribute_size\":{},",
                "\"bgp_ls_route_size\":{},",
                "\"vpn_route_size\":{},",
                "\"labeled_route_size\":{},",
                "\"rtc_route_size\":{},",
                "\"evpn_route_size\":{},",
                "\"mp_reach_size\":{},",
                "\"mp_unreach_size\":{},",
                "\"boxed_mp_reach_size\":{},",
                "\"boxed_mp_unreach_size\":{},",
                "\"arc_vec_attribute_pointer_size\":{},",
                "\"arc_slice_attribute_pointer_size\":{},",
                "\"vec_attribute_header_size\":{},",
                "\"attribute_sets\":{},",
                "\"representative_prefixes_per_attribute_set\":{},",
                "\"modeled_slice_pointer_growth_bytes\":{},",
                "\"modeled_vec_header_savings_bytes\":{},",
                "\"modeled_structural_delta_bytes\":{},",
                "\"modeled_break_even_attribute_sets\":{},",
                "\"adj_in_routes\":{},",
                "\"adj_in_capacity\":{},",
                "\"adj_in_prefix_index_entries\":{},",
                "\"adj_in_prefix_index_bytes\":{},",
                "\"adj_in_attr_intern_entries\":{},",
                "\"adj_in_attr_intern_capacity\":{},",
                "\"loc_routes\":{},",
                "\"loc_capacity\":{},",
                "\"adj_out_routes\":{},",
                "\"adj_out_capacity\":{},",
                "\"adj_out_prefix_index_entries\":{},",
                "\"adj_out_prefix_index_bytes\":{}",
                "}}"
            ),
            self.profile,
            self.shape,
            self.prefixes,
            self.input_peers,
            self.output_peers,
            self.route_copies,
            self.live_bytes,
            self.peak_bytes,
            self.bytes_per_prefix(),
            self.elapsed_ms,
            std::mem::size_of::<Route>(),
            std::mem::size_of::<Prefix>(),
            std::mem::size_of::<PathAttribute>(),
            std::mem::size_of::<BgpLsRibRoute>(),
            std::mem::size_of::<VpnRibRoute>(),
            std::mem::size_of::<LabeledRibRoute>(),
            std::mem::size_of::<RtcRibRoute>(),
            std::mem::size_of::<EvpnRibRoute>(),
            std::mem::size_of::<MpReachNlri>(),
            std::mem::size_of::<MpUnreachNlri>(),
            std::mem::size_of::<Box<MpReachNlri>>(),
            std::mem::size_of::<Box<MpUnreachNlri>>(),
            std::mem::size_of::<Arc<AttrSet>>(),
            std::mem::size_of::<Arc<[PathAttribute]>>(),
            std::mem::size_of::<Vec<PathAttribute>>(),
            self.stats.adj_in_attr_intern_entries,
            REPRESENTATIVE_PREFIXES_PER_ATTRIBUTE_SET,
            self.arc_slice_pointer_growth_bytes(),
            self.vec_header_savings_bytes(),
            self.modeled_structural_delta_bytes(),
            self.break_even_attribute_sets(),
            self.stats.adj_in_routes,
            self.stats.adj_in_capacity,
            self.stats.adj_in_prefix_index_entries,
            self.stats.adj_in_prefix_index_bytes,
            self.stats.adj_in_attr_intern_entries,
            self.stats.adj_in_attr_intern_capacity,
            self.stats.loc_routes,
            self.stats.loc_capacity,
            self.stats.adj_out_routes,
            self.stats.adj_out_capacity,
            self.stats.adj_out_prefix_index_entries,
            self.stats.adj_out_prefix_index_bytes,
        )
    }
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
        PathAttribute::Communities(vec![0xFFFF_0001, 0xFFFF_0002]),
    ]
}

/// Per-prefix-unique attribute set, identical across peers for the same
/// prefix index. Models the LAN-336 RR dual-feed shape: two clients
/// advertising the same routes carry byte-identical attribute sets
/// (NEXT_HOP preserved by reflection), while attribute diversity across
/// prefixes matches a real table (unique AS_PATH tails / MED / community
/// values per route) instead of `typical_attributes`' single set per peer.
fn diverse_attributes(idx: u32) -> Vec<PathAttribute> {
    vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath {
            segments: vec![AsPathSegment::AsSequence(vec![
                64512 + (idx % 1024),
                65100 + (idx % 7),
                65200 + (idx % 3),
                idx,
            ])],
        }),
        PathAttribute::NextHop(Ipv4Addr::new(10, 255, 0, 1)),
        PathAttribute::LocalPref(100),
        PathAttribute::Med(idx % 16),
        PathAttribute::Communities(vec![0xFFFF_0001, idx]),
    ]
}

fn representative_attributes(idx: usize) -> Vec<PathAttribute> {
    let set_idx = idx / REPRESENTATIVE_PREFIXES_PER_ATTRIBUTE_SET;
    #[expect(
        clippy::cast_possible_truncation,
        reason = "the largest committed profile contains 900,000 prefixes"
    )]
    let set_idx = set_idx as u32;
    diverse_attributes(set_idx)
}

fn excludes_mp_framing(attrs: &[PathAttribute]) -> bool {
    attrs.iter().all(|attr| {
        !matches!(
            attr,
            PathAttribute::MpReachNlri(_) | PathAttribute::MpUnreachNlri(_)
        )
    })
}

fn make_route(prefix: Prefix, peer_idx: u32, attrs: &[PathAttribute]) -> Route {
    Route {
        prefix,
        next_hop: IpAddr::V4(Ipv4Addr::new(10, 0, peer_idx as u8, 1)),
        link_local_next_hop: None,
        next_hop_scope: None,
        peer: PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, peer_idx as u8, 1))),
        attributes: AttrSet::new(attrs.to_vec()),
        received_at: rustbgpd_rib::route::ReceivedAt::now(),
        origin_type: RouteOrigin::Ebgp,
        peer_router_id: Ipv4Addr::new(10, 0, peer_idx as u8, 1),
        is_stale: false,
        is_llgr_stale: false,
        path_id: 0,
        validation_state: RpkiValidation::NotFound,
        aspa_state: rustbgpd_wire::AspaValidation::Unknown,
        received_as_path: None,
        aspa_context: rustbgpd_rib::route::AspaContextId::DEFAULT,
    }
}

fn generate_prefixes(count: usize) -> Vec<Prefix> {
    (0..count)
        .map(|i| {
            let b0 = ((i >> 16) & 0xFF) as u8;
            let b1 = ((i >> 8) & 0xFF) as u8;
            let b2 = (i & 0xFF) as u8;
            Prefix::V4(Ipv4Prefix::new(
                Ipv4Addr::new(b0.wrapping_add(1), b1, b2, 0),
                24,
            ))
        })
        .collect()
}

#[cfg(feature = "bench-internals")]
fn adj_in_route_capacity(rib: &AdjRibIn) -> usize {
    rib.bench_route_capacity()
}
#[cfg(not(feature = "bench-internals"))]
fn adj_in_route_capacity(_rib: &AdjRibIn) -> usize {
    0
}

#[cfg(feature = "bench-internals")]
fn adj_in_prefix_index_len(rib: &AdjRibIn) -> usize {
    rib.bench_prefix_index_len()
}
#[cfg(not(feature = "bench-internals"))]
fn adj_in_prefix_index_len(_rib: &AdjRibIn) -> usize {
    0
}

#[cfg(feature = "bench-internals")]
fn adj_in_prefix_index_mem_size(rib: &AdjRibIn) -> usize {
    rib.bench_prefix_index_mem_size()
}
#[cfg(not(feature = "bench-internals"))]
fn adj_in_prefix_index_mem_size(_rib: &AdjRibIn) -> usize {
    0
}

#[cfg(feature = "bench-internals")]
fn loc_route_capacity(rib: &LocRib) -> usize {
    rib.bench_route_capacity()
}
#[cfg(not(feature = "bench-internals"))]
fn loc_route_capacity(_rib: &LocRib) -> usize {
    0
}

#[cfg(feature = "bench-internals")]
fn adj_out_route_capacity(rib: &AdjRibOut) -> usize {
    rib.bench_route_capacity()
}
#[cfg(not(feature = "bench-internals"))]
fn adj_out_route_capacity(_rib: &AdjRibOut) -> usize {
    0
}

#[cfg(feature = "bench-internals")]
fn adj_out_prefix_index_len(rib: &AdjRibOut) -> usize {
    rib.bench_prefix_index_len()
}
#[cfg(not(feature = "bench-internals"))]
fn adj_out_prefix_index_len(_rib: &AdjRibOut) -> usize {
    0
}

#[cfg(feature = "bench-internals")]
fn adj_out_prefix_index_mem_size(rib: &AdjRibOut) -> usize {
    rib.bench_prefix_index_mem_size()
}
#[cfg(not(feature = "bench-internals"))]
fn adj_out_prefix_index_mem_size(_rib: &AdjRibOut) -> usize {
    0
}

fn adj_in_stats(ribs: &[&AdjRibIn], intern: &AttrInternTable) -> ComponentStats {
    let mut stats = ribs.iter().fold(ComponentStats::ZERO, |mut stats, rib| {
        stats.adj_in_routes += rib.len();
        stats.adj_in_capacity += adj_in_route_capacity(rib);
        stats.adj_in_prefix_index_entries += adj_in_prefix_index_len(rib);
        stats.adj_in_prefix_index_bytes += adj_in_prefix_index_mem_size(rib);
        stats
    });
    // One global cross-peer table (LAN-336), not a per-rib sum.
    stats.adj_in_attr_intern_entries = intern.len();
    stats.adj_in_attr_intern_capacity = intern.capacity();
    stats
}

fn loc_stats(rib: &LocRib) -> ComponentStats {
    ComponentStats {
        loc_routes: rib.len(),
        loc_capacity: loc_route_capacity(rib),
        ..ComponentStats::ZERO
    }
}

fn adj_out_stats(ribs: &[&AdjRibOut]) -> ComponentStats {
    ribs.iter().fold(ComponentStats::ZERO, |mut stats, rib| {
        stats.adj_out_routes += rib.len();
        stats.adj_out_capacity += adj_out_route_capacity(rib);
        stats.adj_out_prefix_index_entries += adj_out_prefix_index_len(rib);
        stats.adj_out_prefix_index_bytes += adj_out_prefix_index_mem_size(rib);
        stats
    })
}

fn merge_stats(parts: &[ComponentStats]) -> ComponentStats {
    parts.iter().fold(ComponentStats::ZERO, |mut total, stats| {
        total.adj_in_routes += stats.adj_in_routes;
        total.adj_in_capacity += stats.adj_in_capacity;
        total.adj_in_prefix_index_entries += stats.adj_in_prefix_index_entries;
        total.adj_in_prefix_index_bytes += stats.adj_in_prefix_index_bytes;
        total.adj_in_attr_intern_entries += stats.adj_in_attr_intern_entries;
        total.adj_in_attr_intern_capacity += stats.adj_in_attr_intern_capacity;
        total.loc_routes += stats.loc_routes;
        total.loc_capacity += stats.loc_capacity;
        total.adj_out_routes += stats.adj_out_routes;
        total.adj_out_capacity += stats.adj_out_capacity;
        total.adj_out_prefix_index_entries += stats.adj_out_prefix_index_entries;
        total.adj_out_prefix_index_bytes += stats.adj_out_prefix_index_bytes;
        total
    })
}

fn measure_adj_rib_in(profile: &'static str, prefixes: &[Prefix]) -> MemoryRow {
    let attrs = typical_attributes(1);
    let baseline = ALLOC.allocated();
    ALLOC.reset_peak();
    let start = Instant::now();

    let mut intern = AttrInternTable::new();
    let mut rib = AdjRibIn::with_capacity(
        PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 1, 1))),
        prefixes.len(),
        0,
    );
    for prefix in prefixes {
        let mut route = make_route(*prefix, 1, &attrs);
        intern.intern(&mut route.attributes);
        rib.insert(route);
    }

    let elapsed_ms = start.elapsed().as_millis();
    let live_bytes = window_bytes(ALLOC.allocated(), baseline, "live");
    let peak_bytes = window_bytes(ALLOC.peak(), baseline, "peak");
    let stats = adj_in_stats(&[&rib], &intern);
    let route_copies = stats.adj_in_routes;
    drop(rib);
    drop(intern);

    MemoryRow {
        profile,
        shape: "adj_rib_in",
        prefixes: prefixes.len(),
        input_peers: 1,
        output_peers: 0,
        route_copies,
        live_bytes,
        peak_bytes,
        elapsed_ms,
        stats,
    }
}

/// Isolate the allocator-visible Loc-RIB storage from the two Adj-RIB-In
/// copies in `full_rib`. Attribute interning is used during construction and
/// then dropped before the live-byte snapshot, leaving only the selected
/// routes and their shared attribute body owned by the Loc-RIB. The intern
/// count is still reported as the row's attribute-set count, since that shared
/// body is what the attribute-container model prices.
fn measure_loc_rib_only(profile: &'static str, prefixes: &[Prefix]) -> MemoryRow {
    let attrs = typical_attributes(1);
    let baseline = ALLOC.allocated();
    ALLOC.reset_peak();
    let start = Instant::now();

    let mut intern = AttrInternTable::new();
    let mut loc = LocRib::with_capacity(prefixes.len());
    for prefix in prefixes {
        let mut route = make_route(*prefix, 1, &attrs);
        intern.intern(&mut route.attributes);
        loc.recompute(*prefix, std::iter::once(&route));
    }
    let attribute_sets = intern.len();
    drop(intern);

    let elapsed_ms = start.elapsed().as_millis();
    let live_bytes = window_bytes(ALLOC.allocated(), baseline, "live");
    let peak_bytes = window_bytes(ALLOC.peak(), baseline, "peak");
    let stats = ComponentStats {
        adj_in_attr_intern_entries: attribute_sets,
        ..loc_stats(&loc)
    };
    let route_copies = stats.loc_routes;
    drop(loc);

    MemoryRow {
        profile,
        shape: "loc_rib_only",
        prefixes: prefixes.len(),
        input_peers: 0,
        output_peers: 0,
        route_copies,
        live_bytes,
        peak_bytes,
        elapsed_ms,
        stats,
    }
}

fn measure_full_rib(profile: &'static str, prefixes: &[Prefix]) -> MemoryRow {
    let attrs1 = typical_attributes(1);
    let attrs2 = typical_attributes(2);
    let baseline = ALLOC.allocated();
    ALLOC.reset_peak();
    let start = Instant::now();

    let mut intern = AttrInternTable::new();
    let mut rib1 = AdjRibIn::with_capacity(
        PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 1, 1))),
        prefixes.len(),
        0,
    );
    let mut rib2 = AdjRibIn::with_capacity(
        PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 2, 1))),
        prefixes.len(),
        0,
    );
    let mut loc = LocRib::with_capacity(prefixes.len());

    for prefix in prefixes {
        let mut r1 = make_route(*prefix, 1, &attrs1);
        intern.intern(&mut r1.attributes);
        rib1.insert(r1);
        let mut r2 = make_route(*prefix, 2, &attrs2);
        intern.intern(&mut r2.attributes);
        rib2.insert(r2);
    }
    for prefix in prefixes {
        let candidates = rib1.iter_prefix(prefix).chain(rib2.iter_prefix(prefix));
        loc.recompute(*prefix, candidates);
    }

    let elapsed_ms = start.elapsed().as_millis();
    let live_bytes = window_bytes(ALLOC.allocated(), baseline, "live");
    let peak_bytes = window_bytes(ALLOC.peak(), baseline, "peak");
    let stats = merge_stats(&[adj_in_stats(&[&rib1, &rib2], &intern), loc_stats(&loc)]);
    let route_copies = stats.adj_in_routes + stats.loc_routes;
    drop(loc);
    drop(rib1);
    drop(rib2);
    drop(intern);

    MemoryRow {
        profile,
        shape: "full_rib",
        prefixes: prefixes.len(),
        input_peers: 2,
        output_peers: 0,
        route_copies,
        live_bytes,
        peak_bytes,
        elapsed_ms,
        stats,
    }
}

/// `full_rib` with per-prefix-diverse, cross-peer-identical attributes
/// (see [`diverse_attributes`]). This is the shape where attribute-set
/// heap is a first-order cost and where cross-peer interning can act;
/// the plain `full_rib` shape carries one attribute set per peer by
/// construction, so its intern dimension is degenerate (2 entries).
fn measure_full_rib_attribute_ratio(
    profile: &'static str,
    shape: &'static str,
    prefixes: &[Prefix],
    prefixes_per_attribute_set: usize,
) -> MemoryRow {
    assert!(prefixes_per_attribute_set > 0);
    let baseline = ALLOC.allocated();
    ALLOC.reset_peak();
    let start = Instant::now();

    let mut intern = AttrInternTable::new();
    let mut rib1 = AdjRibIn::with_capacity(
        PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 1, 1))),
        prefixes.len(),
        0,
    );
    let mut rib2 = AdjRibIn::with_capacity(
        PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 2, 1))),
        prefixes.len(),
        0,
    );
    let mut loc = LocRib::with_capacity(prefixes.len());

    for (idx, prefix) in prefixes.iter().enumerate() {
        #[expect(clippy::cast_possible_truncation, reason = "profile sizes fit u32")]
        let attrs = diverse_attributes((idx / prefixes_per_attribute_set) as u32);
        assert!(excludes_mp_framing(&attrs));
        let mut r1 = make_route(*prefix, 1, &attrs);
        intern.intern(&mut r1.attributes);
        rib1.insert(r1);
        let mut r2 = make_route(*prefix, 2, &attrs);
        intern.intern(&mut r2.attributes);
        rib2.insert(r2);
    }
    for prefix in prefixes {
        let candidates = rib1.iter_prefix(prefix).chain(rib2.iter_prefix(prefix));
        loc.recompute(*prefix, candidates);
    }

    let elapsed_ms = start.elapsed().as_millis();
    let live_bytes = window_bytes(ALLOC.allocated(), baseline, "live");
    let peak_bytes = window_bytes(ALLOC.peak(), baseline, "peak");
    let stats = merge_stats(&[adj_in_stats(&[&rib1, &rib2], &intern), loc_stats(&loc)]);
    let route_copies = stats.adj_in_routes + stats.loc_routes;
    drop(loc);
    drop(rib1);
    drop(rib2);
    drop(intern);

    MemoryRow {
        profile,
        shape,
        prefixes: prefixes.len(),
        input_peers: 2,
        output_peers: 0,
        route_copies,
        live_bytes,
        peak_bytes,
        elapsed_ms,
        stats,
    }
}

fn measure_full_rib_diverse(profile: &'static str, prefixes: &[Prefix]) -> MemoryRow {
    measure_full_rib_attribute_ratio(profile, "full_rib_diverse", prefixes, 1)
}

fn measure_full_rib_representative(profile: &'static str, prefixes: &[Prefix]) -> MemoryRow {
    measure_full_rib_attribute_ratio(
        profile,
        "full_rib_representative",
        prefixes,
        REPRESENTATIVE_PREFIXES_PER_ATTRIBUTE_SET,
    )
}

fn measure_rr_fanout(profile: &'static str, prefixes: &[Prefix]) -> MemoryRow {
    let attrs1 = typical_attributes(1);
    let attrs2 = typical_attributes(2);
    let baseline = ALLOC.allocated();
    ALLOC.reset_peak();
    let start = Instant::now();

    let mut intern = AttrInternTable::new();
    let mut rib1 = AdjRibIn::with_capacity(
        PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 1, 1))),
        prefixes.len(),
        0,
    );
    let mut rib2 = AdjRibIn::with_capacity(
        PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 2, 1))),
        prefixes.len(),
        0,
    );
    let mut loc = LocRib::with_capacity(prefixes.len());

    for prefix in prefixes {
        let mut r1 = make_route(*prefix, 1, &attrs1);
        intern.intern(&mut r1.attributes);
        rib1.insert(r1);
        let mut r2 = make_route(*prefix, 2, &attrs2);
        intern.intern(&mut r2.attributes);
        rib2.insert(r2);
    }
    for prefix in prefixes {
        let candidates = rib1.iter_prefix(prefix).chain(rib2.iter_prefix(prefix));
        loc.recompute(*prefix, candidates);
    }

    let mut out1 = AdjRibOut::with_capacity(
        PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 11, 1))),
        loc.len(),
    );
    let mut out2 = AdjRibOut::with_capacity(
        PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 12, 1))),
        loc.len(),
    );
    for prefix in prefixes {
        let Some(best) = loc.get(prefix) else {
            continue;
        };
        out1.insert(best.clone());
        out2.insert(best.clone());
    }

    let elapsed_ms = start.elapsed().as_millis();
    let live_bytes = window_bytes(ALLOC.allocated(), baseline, "live");
    let peak_bytes = window_bytes(ALLOC.peak(), baseline, "peak");
    let stats = merge_stats(&[
        adj_in_stats(&[&rib1, &rib2], &intern),
        loc_stats(&loc),
        adj_out_stats(&[&out1, &out2]),
    ]);
    let route_copies = stats.adj_in_routes + stats.loc_routes + stats.adj_out_routes;
    drop(out1);
    drop(out2);
    drop(loc);
    drop(rib1);
    drop(rib2);
    drop(intern);

    MemoryRow {
        profile,
        shape: "rr_fanout",
        prefixes: prefixes.len(),
        input_peers: 2,
        output_peers: 2,
        route_copies,
        live_bytes,
        peak_bytes,
        elapsed_ms,
        stats,
    }
}

fn measure_rr_fanout_representative(profile: &'static str, prefixes: &[Prefix]) -> MemoryRow {
    let baseline = ALLOC.allocated();
    ALLOC.reset_peak();
    let start = Instant::now();

    let mut intern = AttrInternTable::new();
    let mut rib1 = AdjRibIn::with_capacity(
        PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 1, 1))),
        prefixes.len(),
        0,
    );
    let mut rib2 = AdjRibIn::with_capacity(
        PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 2, 1))),
        prefixes.len(),
        0,
    );
    let mut loc = LocRib::with_capacity(prefixes.len());

    for (idx, prefix) in prefixes.iter().enumerate() {
        let attrs = representative_attributes(idx);
        assert!(excludes_mp_framing(&attrs));
        let mut r1 = make_route(*prefix, 1, &attrs);
        intern.intern(&mut r1.attributes);
        rib1.insert(r1);
        let mut r2 = make_route(*prefix, 2, &attrs);
        intern.intern(&mut r2.attributes);
        rib2.insert(r2);
    }
    for prefix in prefixes {
        let candidates = rib1.iter_prefix(prefix).chain(rib2.iter_prefix(prefix));
        loc.recompute(*prefix, candidates);
    }

    let mut out1 = AdjRibOut::with_capacity(
        PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 11, 1))),
        loc.len(),
    );
    let mut out2 = AdjRibOut::with_capacity(
        PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 12, 1))),
        loc.len(),
    );
    for prefix in prefixes {
        let Some(best) = loc.get(prefix) else {
            continue;
        };
        out1.insert(best.clone());
        out2.insert(best.clone());
    }

    let elapsed_ms = start.elapsed().as_millis();
    let live_bytes = window_bytes(ALLOC.allocated(), baseline, "live");
    let peak_bytes = window_bytes(ALLOC.peak(), baseline, "peak");
    let stats = merge_stats(&[
        adj_in_stats(&[&rib1, &rib2], &intern),
        loc_stats(&loc),
        adj_out_stats(&[&out1, &out2]),
    ]);
    let route_copies = stats.adj_in_routes + stats.loc_routes + stats.adj_out_routes;
    drop(out1);
    drop(out2);
    drop(loc);
    drop(rib1);
    drop(rib2);
    drop(intern);

    MemoryRow {
        profile,
        shape: "rr_fanout_representative",
        prefixes: prefixes.len(),
        input_peers: 2,
        output_peers: 2,
        route_copies,
        live_bytes,
        peak_bytes,
        elapsed_ms,
        stats,
    }
}

fn profile_rows(profile: &'static str, sizes: &[usize]) -> Vec<MemoryRow> {
    let mut rows = Vec::with_capacity(sizes.len() * 7);
    for &size in sizes {
        let prefixes = generate_prefixes(size);
        rows.push(measure_adj_rib_in(profile, &prefixes));
        rows.push(measure_loc_rib_only(profile, &prefixes));
        rows.push(measure_full_rib(profile, &prefixes));
        rows.push(measure_full_rib_diverse(profile, &prefixes));
        rows.push(measure_full_rib_representative(profile, &prefixes));
        rows.push(measure_rr_fanout(profile, &prefixes));
        rows.push(measure_rr_fanout_representative(profile, &prefixes));
        drop(prefixes);
    }
    rows
}

fn configured_profile() -> (&'static str, Vec<usize>) {
    if let Ok(raw) = std::env::var("RUSTBGPD_RIB_MEMORY_SIZES") {
        let sizes: Vec<usize> = raw
            .split(',')
            .map(str::trim)
            .filter(|part| !part.is_empty())
            .map(|part| {
                part.parse::<usize>()
                    .unwrap_or_else(|_| panic!("invalid RUSTBGPD_RIB_MEMORY_SIZES entry: {part}"))
            })
            .collect();
        assert!(
            !sizes.is_empty(),
            "RUSTBGPD_RIB_MEMORY_SIZES must include at least one size"
        );
        return ("custom", sizes);
    }

    match std::env::var("RUSTBGPD_RIB_MEMORY_PROFILE")
        .unwrap_or_else(|_| "full".to_string())
        .as_str()
    {
        "quick" => ("quick", vec![10_000, 100_000]),
        "full" => ("full", vec![100_000, 500_000, 900_000]),
        other => panic!("unknown RUSTBGPD_RIB_MEMORY_PROFILE: {other}"),
    }
}

#[test]
fn memory_profile_schema_quick() {
    let rows = profile_rows("schema", &[512]);
    assert_eq!(rows.len(), 7);

    let adj = rows.iter().find(|row| row.shape == "adj_rib_in").unwrap();
    assert_eq!(adj.prefixes, 512);
    assert_eq!(adj.input_peers, 1);
    assert_eq!(adj.output_peers, 0);
    assert_eq!(adj.route_copies, 512);
    assert_eq!(adj.stats.adj_in_routes, 512);
    assert!(adj.live_bytes > 0);
    assert!(adj.peak_bytes >= adj.live_bytes);
    assert!(adj.to_json().starts_with("{\"kind\":\"rib_memory\""));
    assert_eq!(
        std::mem::size_of::<Arc<AttrSet>>(),
        std::mem::size_of::<usize>()
    );
    assert_eq!(
        std::mem::size_of::<Arc<[PathAttribute]>>(),
        std::mem::size_of::<usize>() * 2
    );
    assert_eq!(
        std::mem::size_of::<Vec<PathAttribute>>(),
        std::mem::size_of::<usize>() * 3
    );

    let loc = rows.iter().find(|row| row.shape == "loc_rib_only").unwrap();
    assert_eq!(loc.input_peers, 0);
    assert_eq!(loc.output_peers, 0);
    assert_eq!(loc.route_copies, 512);
    assert_eq!(loc.stats.loc_routes, 512);
    assert_eq!(loc.stats.adj_in_routes, 0);
    assert_eq!(loc.stats.adj_out_routes, 0);
    assert_eq!(loc.stats.adj_in_attr_intern_entries, 1);
    assert!(loc.live_bytes > 0);
    assert!(loc.peak_bytes >= loc.live_bytes);

    let full = rows.iter().find(|row| row.shape == "full_rib").unwrap();
    assert_eq!(full.input_peers, 2);
    assert_eq!(full.output_peers, 0);
    assert_eq!(full.route_copies, 512 * 3);
    assert_eq!(full.stats.adj_in_routes, 512 * 2);
    assert_eq!(full.stats.loc_routes, 512);

    let diverse = rows
        .iter()
        .find(|row| row.shape == "full_rib_diverse")
        .unwrap();
    assert_eq!(diverse.input_peers, 2);
    assert_eq!(diverse.route_copies, 512 * 3);
    assert_eq!(diverse.stats.adj_in_routes, 512 * 2);
    assert_eq!(diverse.stats.adj_in_attr_intern_entries, 512);

    let representative = rows
        .iter()
        .find(|row| row.shape == "full_rib_representative")
        .unwrap();
    assert_eq!(representative.route_copies, 512 * 3);
    assert_eq!(
        representative.stats.adj_in_attr_intern_entries,
        512_usize.div_ceil(REPRESENTATIVE_PREFIXES_PER_ATTRIBUTE_SET)
    );
    assert!(representative.modeled_structural_delta_bytes() > 0);
    assert!(
        representative.break_even_attribute_sets()
            > representative.stats.adj_in_attr_intern_entries
    );

    let rr = rows.iter().find(|row| row.shape == "rr_fanout").unwrap();
    assert_eq!(rr.input_peers, 2);
    assert_eq!(rr.output_peers, 2);
    assert_eq!(rr.route_copies, 512 * 5);
    assert_eq!(rr.stats.adj_out_routes, 512 * 2);

    let rr_representative = rows
        .iter()
        .find(|row| row.shape == "rr_fanout_representative")
        .unwrap();
    assert_eq!(rr_representative.route_copies, 512 * 5);
    assert_eq!(rr_representative.stats.adj_out_routes, 512 * 2);
    assert_eq!(
        rr_representative.stats.adj_in_attr_intern_entries,
        512_usize.div_ceil(REPRESENTATIVE_PREFIXES_PER_ATTRIBUTE_SET)
    );
    assert!(rr_representative.modeled_structural_delta_bytes() > 0);
}

#[cfg(feature = "bench-internals")]
#[test]
fn adj_rib_out_release_unicast_reclaims_100k_structural_capacity() {
    const PREFIX_COUNT: usize = 100_000;
    const MIN_RECLAIMED_BYTES: usize = 1024 * 1024;

    let prefixes = generate_prefixes(PREFIX_COUNT);
    let attrs = typical_attributes(1);
    let mut rib = AdjRibOut::new(PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 11, 1))));
    for prefix in &prefixes {
        rib.insert(make_route(*prefix, 1, &attrs));
    }

    let route_capacity_before = rib.bench_route_capacity();
    let prefix_len_before = rib.bench_prefix_index_len();
    let route_bytes_before = route_capacity_before * std::mem::size_of::<Option<Route>>();
    let prefix_bytes_before = rib.bench_prefix_index_mem_size();
    let structural_bytes_before = route_bytes_before + prefix_bytes_before;
    assert_eq!(rib.len(), PREFIX_COUNT);
    assert_eq!(prefix_len_before, PREFIX_COUNT);
    let fresh = AdjRibOut::new(PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 12, 1))));
    let fresh_route_capacity = fresh.bench_route_capacity();
    let fresh_route_bytes = fresh_route_capacity * std::mem::size_of::<Option<Route>>();
    let fresh_prefix_len = fresh.bench_prefix_index_len();
    let fresh_prefix_bytes = fresh.bench_prefix_index_mem_size();

    rib.release_unicast();

    let route_capacity_after = rib.bench_route_capacity();
    let prefix_len_after = rib.bench_prefix_index_len();
    let route_bytes_after = route_capacity_after * std::mem::size_of::<Option<Route>>();
    let prefix_bytes_after = rib.bench_prefix_index_mem_size();
    let structural_bytes_after = route_bytes_after + prefix_bytes_after;
    let route_reclaimed = route_bytes_before.saturating_sub(route_bytes_after);
    let prefix_reclaimed = prefix_bytes_before.saturating_sub(prefix_bytes_after);
    let reclaimed = route_reclaimed + prefix_reclaimed;
    println!(
        "route_capacity_before={} route_bytes_before={route_bytes_before} prefix_len_before={} prefix_bytes_before={prefix_bytes_before} route_capacity_after={} route_bytes_after={route_bytes_after} prefix_len_after={} prefix_bytes_after={prefix_bytes_after} fresh_route_bytes={fresh_route_bytes} fresh_prefix_bytes={fresh_prefix_bytes} route_reclaimed={route_reclaimed} prefix_reclaimed={prefix_reclaimed} total_before={structural_bytes_before} total_after={structural_bytes_after} total_reclaimed={reclaimed}",
        route_capacity_before, prefix_len_before, route_capacity_after, prefix_len_after,
    );
    assert!(rib.is_empty());
    assert_eq!(route_capacity_after, fresh_route_capacity);
    assert_eq!(route_bytes_after, fresh_route_bytes);
    assert_eq!(prefix_bytes_after, fresh_prefix_bytes);
    assert_eq!(prefix_len_after, fresh_prefix_len);
    assert!(route_bytes_before > route_bytes_after);
    assert!(prefix_bytes_before > prefix_bytes_after);
    assert!(
        reclaimed >= MIN_RECLAIMED_BYTES,
        "released {reclaimed} structural bytes, expected at least {MIN_RECLAIMED_BYTES}"
    );
}

#[cfg(feature = "bench-internals")]
#[test]
fn adj_rib_out_first_adoption_tail_trim_reclaims_expected_slot_bytes() {
    const RESERVED: usize = 100_000;
    const STAGED: usize = 68_928;
    const MIN_RECLAIMED_BYTES: usize = (RESERVED - STAGED) * std::mem::size_of::<Option<Route>>();

    let prefixes = generate_prefixes(STAGED);
    let attrs = typical_attributes(1);
    let mut rib = AdjRibOut::with_capacity(
        PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 11, 1))),
        RESERVED,
    );
    for prefix in prefixes {
        rib.insert(make_route(prefix, 1, &attrs));
    }
    let capacity_before = rib.bench_route_capacity();
    let bytes_before = capacity_before * std::mem::size_of::<Option<Route>>();

    rib.shrink_unicast_to_fit();

    let capacity_after = rib.bench_route_capacity();
    let bytes_after = capacity_after * std::mem::size_of::<Option<Route>>();
    let slot_delta_bytes = bytes_before.saturating_sub(bytes_after);
    println!(
        "reserved={RESERVED} staged={STAGED} capacity_before={capacity_before} capacity_after={capacity_after} bytes_before={bytes_before} bytes_after={bytes_after} slot_delta_bytes={slot_delta_bytes}"
    );
    assert_eq!(rib.len(), STAGED);
    assert!(capacity_before >= RESERVED);
    assert!(capacity_after >= STAGED);
    assert!(capacity_after <= capacity_before);
    assert!(slot_delta_bytes >= MIN_RECLAIMED_BYTES);
}

#[cfg(feature = "bench-internals")]
#[path = "fixtures/sparse_dfz.rs"]
mod sparse_dfz;

#[cfg(feature = "bench-internals")]
struct SparseIndexBytes {
    announcer: usize,
    loc_empty: usize,
    loc: usize,
}

/// Live requested heap bytes retained by each actual index, with one announcer
/// and one winner per prefix. Each owner starts empty; caller-owned input,
/// route attributes, channels and metrics are allocated outside its window.
#[cfg(feature = "bench-internals")]
fn sparse_index_bytes(prefixes: &[Prefix]) -> SparseIndexBytes {
    let announcer_bytes = {
        let (_tx, rx) = tokio::sync::mpsc::channel(1);
        let (_query_tx, query_rx) = tokio::sync::mpsc::channel(1);
        let mut manager = rustbgpd_rib::RibManager::new(
            rx,
            query_rx,
            None,
            None,
            rustbgpd_telemetry::BgpMetrics::new(),
        );
        let baseline = ALLOC.allocated();
        let receipt = manager.bench_populate_unicast_prefix_peers(prefixes, 1);
        let bytes = window_bytes(ALLOC.allocated(), baseline, "announcer index");
        assert_eq!(receipt.entries, prefixes.len());
        assert_eq!(receipt.spill_slots, 0);
        bytes
    };
    let mut route = make_route(
        Prefix::V4(Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0)),
        1,
        &typical_attributes(1),
    );
    // Include and separately report the empty RIB’s preallocated journal.
    let baseline = ALLOC.allocated();
    let mut rib = LocRib::new();
    let loc_empty = window_bytes(ALLOC.allocated(), baseline, "empty Loc-RIB");
    for &prefix in prefixes {
        route.prefix = prefix;
        assert!(rib.recompute(prefix, std::iter::once(&route)));
    }
    let loc_bytes = window_bytes(ALLOC.allocated(), baseline, "Loc-RIB");
    assert_eq!(rib.len(), prefixes.len());
    SparseIndexBytes {
        announcer: announcer_bytes,
        loc_empty,
        loc: loc_bytes,
    }
}

#[cfg(feature = "bench-internals")]
#[test]
fn sparse_index_bytes_exclude_fixture_setup() {
    let empty = sparse_index_bytes(&[]);
    assert_eq!(empty.announcer, 0);
    assert_eq!(empty.loc, empty.loc_empty);
    let populated = sparse_index_bytes(&generate_prefixes(128));
    assert!(populated.announcer > 0);
    assert_eq!(populated.loc_empty, empty.loc_empty);
    assert!(populated.loc > populated.loc_empty);
}

#[cfg(feature = "bench-internals")]
#[test]
#[ignore = "report-only 400k allocator profile paired with the sparse DFZ Criterion cells"]
fn sparse_dfz_index_resident_bytes() {
    let prefixes = sparse_dfz::prefixes();
    assert_eq!(prefixes.len(), 400_000);
    let mut lengths = [0_usize; 33];
    let mut first_octets = [0_usize; 256];
    for prefix in &prefixes {
        let Prefix::V4(p) = prefix else {
            panic!("expected an IPv4 DFZ prefix");
        };
        lengths[usize::from(p.len)] += 1;
        first_octets[usize::from(p.addr.octets()[0])] += 1;
    }
    let bytes = sparse_index_bytes(&prefixes);
    println!(
        "{{\"kind\":\"sparse_dfz_index_resident_bytes\",\"prefixes\":{},\"announcers_per_prefix\":1,\"announcer_live_bytes\":{},\"loc_rib_empty_live_bytes\":{},\"loc_rib_live_bytes\":{},\"prefix_length_counts\":{lengths:?},\"first_octet_counts\":{first_octets:?}}}",
        prefixes.len(),
        bytes.announcer,
        bytes.loc_empty,
        bytes.loc
    );
}

#[test]
#[ignore = "manual high-N memory regression harness; use bench/compare-rib-memory.sh"]
fn memory_profile_high_n() {
    let (profile, sizes) = configured_profile();
    for row in profile_rows(profile, &sizes) {
        println!("{}", row.to_json());
    }
}

/// Sibling tests in this binary free megabytes on their own threads while a
/// `measure_*` window is open. Force that interleaving: a sibling frees 8 MiB
/// between the baseline and the read. A process-wide counter underflows here;
/// the per-thread counter sees only the window's own 4 KiB.
#[test]
fn measure_window_ignores_frees_on_sibling_threads() {
    use std::sync::Barrier;

    let barrier = Arc::new(Barrier::new(2));
    let sibling = {
        let barrier = Arc::clone(&barrier);
        std::thread::spawn(move || {
            let buffer = std::hint::black_box(vec![1_u8; 8 << 20]);
            barrier.wait();
            barrier.wait();
            drop(buffer);
            barrier.wait();
        })
    };
    barrier.wait();
    let baseline = ALLOC.allocated();
    ALLOC.reset_peak();
    barrier.wait();
    barrier.wait();
    let window = std::hint::black_box(vec![0_u8; 4096]);
    let live_bytes = window_bytes(ALLOC.allocated(), baseline, "live");
    let peak_bytes = window_bytes(ALLOC.peak(), baseline, "peak");
    drop(window);
    sibling.join().unwrap();
    assert_eq!(live_bytes, 4096);
    assert_eq!(peak_bytes, 4096);
}
