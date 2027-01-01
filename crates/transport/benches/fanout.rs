//! Manager-level export/distribution fanout microbench.
//!
//! Drives the real `RibManager::distribute_changes` hot path — the per-peer
//! export work (policy eval + Adj-RIB-Out staging + bounded-channel send) that a
//! route reflector / route server pays when a batch of best paths changes and
//! must be re-advertised to N clients. Unlike `rib_ops`, which exercises bare
//! `AdjRibIn`/`LocRib`/`AdjRibOut` structs, this drives the manager itself via
//! the `bench-internals` fanout driver (synthetic peer registration + Loc-RIB
//! seed + `distribute_changes`).
//!
//! Shape: advertise `CHANGED` MED-50 best paths to N peers, drain and verify
//! that setup, then replace every best path with a MED-51 route outside
//! accumulated time. One production `distribute_changes` pass is timed and its
//! receipt and wire envelopes are verified afterward. `no_policy` vs
//! `with_policy` isolates the per-peer export-policy share. The family-gauge
//! target separately prewarms a first advertise, mutates every route's MED
//! outside accumulated time, and measures the resulting second changed-route
//! pass on persistent fleets.
//! All peers occupy one update group and ordinary members share the same
//! unicast route/next-hop payload Arcs. The exact-export path may therefore
//! encode each route once per compatible wire-profile cohort and reapply each
//! target's negotiated ceiling; it does not perform a full exact encode per
//! peer. This is not a resync or full-table convergence benchmark.
//!
//! `initial_table_peer_join` is a separate one-peer RR shape: it pre-seeds the
//! Loc-RIB through production `RoutesReceived` handling before the timed call,
//! then measures the production `PeerUp` registration and initial-table dump.
//! Loc-RIB fixture construction, channel allocation, encoder construction, and
//! envelope inspection stay outside accumulated time; the joining peer's first
//! update-group construction remains inside it. The fixture uses one eBGP
//! source, IPv4 /32 routes with the representative attribute set below, one
//! joining iBGP RR client, no export policy, no Add-Path, and one negotiated
//! IPv4 unicast family.
//!
//! `initial_table_deferred_group_join` queues 4 or 16 RR clients behind a busy
//! actor against one converged 65,536-route group, then times only the
//! production drain of the deferred-registration queue (registration, replay,
//! exact-export probe, commit and enqueue for every joiner). Fixture and
//! `PeerUp` admission stay outside accumulated time.
//!
//! `grouped_withdrawal_fanout` is the complementary route-server withdrawal
//! shape. It pre-advertises 64 routes to one real update group, drains setup
//! output, and times one production `RoutesReceived` withdrawal through direct
//! manager dispatch, bounded route-chunk processing, Loc-RIB recompute, grouped
//! distribution, commit, and enqueue at 8/64/256/1,000 members. Manager-channel
//! dequeue, Tokio actor scheduling, receipt checks, and queue inspection remain
//! outside accumulated time. Its synthetic, unregistered source uses the
//! production legacy-producer `session_id = 0` compatibility branch.
//!
//! `queued_announce_fanout` is the small-UPDATE input shape. It queues 64
//! prefixes on the manager's primary channel either packed into one
//! `RoutesReceived` per source or as 64 one-prefix messages, then times the
//! production drain (route chunks, admission of the next queued message,
//! recompute, distribution, commit, enqueue) at 256 and 1,000 members of a
//! plain group, a per-client-best group, and a per-client-best group whose
//! two sources displace each other's best. Message construction and queueing,
//! receipt checks, envelope folding and the untimed table restore stay
//! outside accumulated time.
//!
//! `add_path_export_staging` measures one negotiated IPv4-unicast Add-Path
//! peer's production top-N selection, policy evaluation, private Adj-RIB-Out
//! staging, exact transport probe, commit, and enqueue. Its 12 rows cross
//! permit-all/deny-best policy, 8/64/256 candidates, and send_max 1/4.
//! Candidate replacement and recompute stay outside timing; every pass
//! alternates a wire-visible MED while fixed LOCAL_PREF values preserve rank.
//! This ref introduces the instrument, so it makes no performance claim.
//!
//! `grouped_policy_denial_fanout` covers the grouped export-policy deny arm.
//! Setup advertises and drains 64 MED-50 routes, then a MED-51 replacement is
//! prepared outside timing. One production distribution pass evaluates the
//! shared deny policy, retires the prior group-owned Adj-RIB-Out inventory, and
//! enqueues one exact withdrawal-only envelope per member. This instrument also
//! makes no performance claim.
//!
//! `per_client_best_full_resync` covers the authoritative private fallback at
//! 4,096 IPv4 routes and 8/64 eBGP route-server clients. Since the ADR-0126
//! Phase 3 classifier flip that fallback requires a non-unicast-only session,
//! so each fixture peer also negotiates VPNv4 (route-free — the wire stays
//! pure IPv4-unicast). Routes are sourced round-robin from that same fleet, so
//! every resync proves both self-source exclusion and the singleton per-target
//! candidate arm. Setup output is drained before one export-policy replacement
//! per peer is timed; selection, exact-encoder, private commit, enqueue,
//! inventory, and residue receipts are checked afterward. This is
//! instrumentation only and makes no performance claim.
//!
//! Gated behind `bench-internals`; run with:
//!   cargo bench -p rustbgpd-transport --features bench-internals --bench fanout
//!
//! Historical first-advertise A/B receipt:
//! `docs/perf/exact-export-fanout-2026-07.md`.

use rustbgpd_rib::PeerId;
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use criterion::{BatchSize, BenchmarkId, Criterion, criterion_group, criterion_main};

use bytes::Bytes;
use rustbgpd_policy::{
    NeighborSetMatch, Policy, PolicyAction, PolicyChain, PolicyStatement, RouteModifications,
};
use rustbgpd_rib::AttrSet;
use rustbgpd_rib::RibManager;
use rustbgpd_rib::manager::{AdjRibOutFanoutBenchReceipt, PolicyTransitionBenchReceipt};
use rustbgpd_rib::route::{Route, RouteOrigin};
use rustbgpd_rib::update::{
    ExactExportCandidate, ExactExportEncoder, OutboundRouteUpdate, RibUpdate,
};
use rustbgpd_telemetry::BgpMetrics;
use rustbgpd_transport::{
    FanoutBenchExportSnapshotEvidence, fanout_bench_add_path_export_encoder,
    fanout_bench_export_encoder, fanout_bench_export_snapshot_evidence,
    fanout_bench_route_server_export_encoder,
};
use rustbgpd_wire::{
    Afi, AsPath, AsPathSegment, ExtendedCommunity, Ipv4Prefix, Ipv6Prefix, LargeCommunity, Origin,
    PathAttribute, Prefix, RawAttribute, RpkiValidation, Safi,
};
use tokio::sync::mpsc;

/// Benches link the allocator the daemon ships with, so allocation-heavy
/// paths are timed under jemalloc rather than the system allocator.
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// Best paths flapping in a single `distribute_changes` pass.
const CHANGED: usize = 64;
/// Peer fanout factors (the independent variable).
const PEER_COUNTS: [usize; 4] = [1, 8, 64, 256];
/// IXP route-server fanout factors retained in the exact-export receipt.
const IXP_PEER_COUNTS: [usize; 3] = [8, 64, 256];
/// Route-server fleets retained for the family-gauge A/B receipt.
const ADJ_RIB_OUT_GAUGE_PEER_COUNTS: [usize; 5] = [1, 8, 64, 256, 1_000];
/// Route-server fleets for the production grouped-withdrawal measurement.
const GROUPED_WITHDRAWAL_PEER_COUNTS: [usize; 4] = [8, 64, 256, 1_000];
/// Route-server fleets for grouped export-policy denial staging.
const GROUPED_POLICY_DENIAL_PEER_COUNTS: [usize; 3] = [8, 64, 256];
/// Fleet sizes for the private per-client-best full-table resync instrument.
const PER_CLIENT_BEST_RESYNC_PEER_COUNTS: [usize; 2] = [8, 64];
/// Fixed Loc-RIB inventory for private per-client-best full-table resync.
const PER_CLIENT_BEST_RESYNC_ROUTES: usize = 4_096;
const PER_CLIENT_BEST_COMMUNITY_A: u32 = (65_000 << 16) | 100;
const PER_CLIENT_BEST_COMMUNITY_B: u32 = (65_000 << 16) | 200;
/// Loc-RIB sizes for the late RR-client initial-table join instrument.
const INITIAL_TABLE_JOIN_ROUTE_COUNTS: [usize; 2] = [4_096, 65_536];
/// Candidate-set sizes for Add-Path top-N export staging.
const ADD_PATH_CANDIDATE_COUNTS: [usize; 3] = [8, 64, 256];
/// Negotiated Add-Path send ceilings exercised by every candidate set.
const ADD_PATH_SEND_MAXES: [u32; 2] = [1, 4];
/// Per-peer channel capacity — one pass of `CHANGED` announces fits without
/// filling (a full channel would divert the peer to the dirty-resync path).
const CHANNEL_CAP: usize = CHANGED + 8;

fn typical_attributes() -> Vec<PathAttribute> {
    vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath {
            segments: vec![AsPathSegment::AsSequence(vec![65000, 65100, 65200])],
        }),
        PathAttribute::NextHop(Ipv4Addr::new(198, 51, 100, 1)),
        PathAttribute::LocalPref(100),
        PathAttribute::Med(50),
    ]
}

fn make_route_with_med(prefix: Prefix, med: u32) -> Route {
    let mut attributes = typical_attributes();
    let med_attr = attributes
        .iter_mut()
        .find(|attribute| matches!(attribute, PathAttribute::Med(_)))
        .expect("benchmark attributes include MED");
    *med_attr = PathAttribute::Med(med);
    Route {
        prefix,
        next_hop: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)),
        link_local_next_hop: None,
        next_hop_scope: None,
        peer: PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1))),
        attributes: AttrSet::new(attributes),
        received_at: rustbgpd_rib::route::ReceivedAt::now(),
        // eBGP-learned so it reflects freely to the iBGP / RR clients (no
        // iBGP-to-iBGP split-horizon suppression in the way).
        origin_type: RouteOrigin::Ebgp,
        peer_router_id: Ipv4Addr::new(198, 51, 100, 1),
        is_stale: false,
        status: rustbgpd_rib::route::PathStatus::default(),
        path_id: 0,
        validation_state: RpkiValidation::NotFound,
        aspa_state: rustbgpd_wire::AspaValidation::Unknown,
        received_as_path: None,
        aspa_context: rustbgpd_rib::route::AspaContextId::DEFAULT,
    }
}

fn make_route(prefix: Prefix) -> Route {
    make_route_with_med(prefix, 50)
}

fn mp_prefix(index: usize, prefix_len: u8) -> Prefix {
    Prefix::V6(Ipv6Prefix::new(
        Ipv6Addr::from(0x2001_0db8_1000_0000_0000_0000_0000_0000_u128 | ((index as u128) << 64)),
        prefix_len,
    ))
}

fn mp_route(index: usize, prefix_len: u8, attributes: Arc<AttrSet>) -> Route {
    let mut route = make_route(mp_prefix(index, prefix_len));
    route.prefix = mp_prefix(index, prefix_len);
    route.next_hop = IpAddr::V6(Ipv6Addr::from(
        0x2001_0db8_ffff_0000_0000_0000_0000_0001_u128,
    ));
    route.attributes = attributes;
    route
}

fn rich_mp_attributes(index: usize) -> Arc<AttrSet> {
    AttrSet::new(vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath {
            segments: vec![
                AsPathSegment::AsSequence(vec![65_000, 65_001, 65_002, 65_003]),
                AsPathSegment::AsSequence(vec![65_010, 65_011]),
            ],
        }),
        PathAttribute::LocalPref(100),
        PathAttribute::Med(u32::try_from(index).expect("benchmark index fits u32")),
        PathAttribute::Communities((0..32).map(|value| 0xFDE8_0000 + value).collect()),
        PathAttribute::ExtendedCommunities(vec![ExtendedCommunity::new(0x0002_FDE8_0000_0007)]),
        PathAttribute::LargeCommunities(vec![LargeCommunity::new(65_000, 7, 9)]),
        PathAttribute::OriginatorId(Ipv4Addr::new(192, 0, 2, 9)),
        PathAttribute::ClusterList(vec![
            Ipv4Addr::new(192, 0, 2, 10),
            Ipv4Addr::new(192, 0, 2, 11),
        ]),
        PathAttribute::Unknown(RawAttribute {
            flags: 0xE0,
            type_code: 99,
            data: Bytes::from(vec![0x5A; 96]),
        }),
    ])
}

fn changed_prefixes() -> Vec<Prefix> {
    (0..CHANGED)
        .map(|i| {
            let b1 = ((i >> 8) & 0xFF) as u8;
            let b2 = (i & 0xFF) as u8;
            Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(172, 16 + b1, b2, 0), 24))
        })
        .collect()
}

/// A `PolicyStatement` with every field unset (matches any prefix, permits).
fn blank_stmt() -> PolicyStatement {
    PolicyStatement {
        prefix: None,
        ge: None,
        le: None,
        action: PolicyAction::Permit,
        match_community: Vec::new(),
        match_as_path: None,
        match_neighbor_set: None,
        match_route_type: None,
        match_evpn_route_type: None,
        match_rpki_validation: None,
        match_aspa_validation: None,
        match_as_path_length_ge: None,
        match_as_path_length_le: None,
        match_local_pref_ge: None,
        match_local_pref_le: None,
        match_med_ge: None,
        match_med_le: None,
        match_next_hop: None,
        modifications: RouteModifications::default(),
    }
}

/// A representative export filter: several cheap-miss statements the route falls
/// through (it carries `LOCAL_PREF` 100, so a `>= 64000` guard misses on a
/// tier-1 scalar compare — the common "this clause doesn't apply" case) ending
/// in a catch-all permit, so every route is evaluated against the whole chain.
fn representative_export_chain() -> PolicyChain {
    let mut entries = Vec::with_capacity(8);
    for _ in 0..7 {
        let mut s = blank_stmt();
        s.match_local_pref_ge = Some(64_000);
        s.action = PolicyAction::Deny;
        entries.push(s);
    }
    entries.push(blank_stmt()); // catch-all permit
    PolicyChain::new(vec![Policy {
        entries,
        default_action: PolicyAction::Deny,
    }])
}

fn peer_context_export_chain() -> PolicyChain {
    let mut miss = blank_stmt();
    miss.match_neighbor_set = Some(
        NeighborSetMatch {
            addresses: Vec::new(),
            remote_asns: vec![65_099],
            peer_groups: Vec::new(),
        }
        .into(),
    );
    miss.action = PolicyAction::Deny;
    PolicyChain::new(vec![Policy {
        entries: vec![miss],
        default_action: PolicyAction::Permit,
    }])
}

fn deny_replacement_export_chain() -> PolicyChain {
    let mut deny = blank_stmt();
    deny.match_med_ge = Some(51);
    deny.action = PolicyAction::Deny;
    PolicyChain::new(vec![Policy {
        entries: vec![deny, blank_stmt()],
        default_action: PolicyAction::Deny,
    }])
}

fn community_export_chain(community: u32) -> PolicyChain {
    let mut statement = blank_stmt();
    statement.modifications.communities_add.push(community);
    PolicyChain::new(vec![Policy {
        entries: vec![statement],
        default_action: PolicyAction::Deny,
    }])
}

fn deny_best_export_chain(best_local_pref: u32) -> PolicyChain {
    let mut deny = blank_stmt();
    deny.match_local_pref_ge = Some(best_local_pref);
    deny.action = PolicyAction::Deny;
    PolicyChain::new(vec![Policy {
        entries: vec![deny, blank_stmt()],
        default_action: PolicyAction::Deny,
    }])
}

fn add_path_source(index: usize) -> Ipv4Addr {
    let index_u32 = u32::try_from(index).expect("benchmark candidate index fits u32");
    let [_, _, b2, b3] = index_u32.to_be_bytes();
    Ipv4Addr::new(198, 18, b2, b3)
}

fn add_path_route(index: usize, candidates: usize, med: u32) -> Route {
    let mut route = make_route_with_med(add_path_prefix(), med);
    let source = add_path_source(index);
    route.peer = PeerId::from_addr(IpAddr::V4(source));
    route.peer_router_id = source;
    let local_pref =
        10_000 + u32::try_from(candidates - index).expect("benchmark candidate count fits u32");
    let mut attributes = typical_attributes();
    *attributes
        .iter_mut()
        .find(|attribute| matches!(attribute, PathAttribute::LocalPref(_)))
        .expect("benchmark attributes include LOCAL_PREF") = PathAttribute::LocalPref(local_pref);
    *attributes
        .iter_mut()
        .find(|attribute| matches!(attribute, PathAttribute::Med(_)))
        .expect("benchmark attributes include MED") = PathAttribute::Med(med);
    route.attributes = AttrSet::new(attributes);
    route
}

fn policy_regroup_routes(count: usize) -> Vec<Route> {
    (0..count)
        .map(|index| {
            let bytes = u32::try_from(index)
                .expect("benchmark route count fits u32")
                .to_be_bytes();
            let prefix = Prefix::V4(Ipv4Prefix::new(
                Ipv4Addr::new(100, bytes[1], bytes[2], bytes[3]),
                32,
            ));
            make_route(prefix)
        })
        .collect()
}

type FanoutState = (
    RibManager,
    Vec<mpsc::Receiver<OutboundRouteUpdate>>,
    HashSet<Prefix>,
);

struct ReplacementFanoutState {
    manager: RibManager,
    receivers: Vec<mpsc::Receiver<OutboundRouteUpdate>>,
    changed: HashSet<Prefix>,
    expected_inventory: HashSet<Prefix>,
}

fn register_fanout_source(manager: &mut RibManager) {
    let before = manager
        .bench_adj_rib_out_fanout_receipt()
        .pristine_otc_reconcile_candidates;
    manager.bench_register_restarted_source(PeerId::from_ipv4(Ipv4Addr::new(198, 51, 100, 1)));
    assert_eq!(
        manager
            .bench_adj_rib_out_fanout_receipt()
            .pristine_otc_reconcile_candidates,
        before + 1,
        "the empty ingress PeerUp must contribute exactly one setup reconciliation"
    );
}

/// Build a manager with `n_peers` registered and `CHANGED` best paths seeded.
/// The receivers are returned so the caller keeps the bounded channels open
/// across the measured `distribute_changes`.
fn build(n_peers: usize, export_policy: Option<PolicyChain>) -> FanoutState {
    let (_tx, rx) = mpsc::channel::<RibUpdate>(16);
    let (_qtx, qrx) = mpsc::channel::<RibUpdate>(16);
    let mut mgr = RibManager::new(
        rx,
        qrx,
        None,
        Some(Ipv4Addr::new(10, 255, 255, 255)), // cluster id (RR path)
        BgpMetrics::new(),
    );
    let prefixes = changed_prefixes();
    // Register peers first (Loc-RIB empty → the initial-table dump only emits an
    // EoR marker, which the driver drains → channels start empty), then seed the
    // table to fan out.
    let receivers = mgr.bench_register_peers(
        n_peers,
        export_policy.as_ref(),
        true,
        CHANNEL_CAP,
        fanout_bench_export_encoder,
    );
    register_fanout_source(&mut mgr);
    mgr.bench_seed_loc_rib(prefixes.iter().copied().map(make_route).collect());
    mgr.bench_assert_empty_source_group(&[PeerId::from_ipv4(Ipv4Addr::new(198, 51, 100, 1))]);
    let changed: HashSet<Prefix> = prefixes.into_iter().collect();
    (mgr, receivers, changed)
}

fn route_server_remote_asns(n_peers: usize, distinct: bool) -> Vec<u32> {
    (0..n_peers)
        .map(|index| {
            if distinct {
                65_001 + u32::try_from(index).expect("benchmark peer count fits u32")
            } else {
                65_001
            }
        })
        .collect()
}

fn build_ixp_with_policy(
    n_peers: usize,
    distinct_remote_asns: bool,
    export_policy: Option<&PolicyChain>,
) -> FanoutState {
    let (_tx, rx) = mpsc::channel::<RibUpdate>(16);
    let (_qtx, qrx) = mpsc::channel::<RibUpdate>(16);
    let mut manager = RibManager::new(rx, qrx, None, None, BgpMetrics::new());
    let prefixes = changed_prefixes();
    let remote_asns = route_server_remote_asns(n_peers, distinct_remote_asns);
    let receivers = manager.bench_register_route_server_peers(
        &remote_asns,
        export_policy,
        CHANNEL_CAP,
        fanout_bench_route_server_export_encoder,
    );
    register_fanout_source(&mut manager);
    manager.bench_seed_loc_rib(prefixes.iter().copied().map(make_route).collect());
    manager.bench_assert_empty_source_group(&[PeerId::from_ipv4(Ipv4Addr::new(198, 51, 100, 1))]);
    let changed = prefixes.into_iter().collect();
    (manager, receivers, changed)
}

fn build_ixp(n_peers: usize, distinct_remote_asns: bool) -> FanoutState {
    build_ixp_with_policy(n_peers, distinct_remote_asns, None)
}

fn expected_fanout_receipt(
    peers: usize,
    routes_received_dispatches: usize,
) -> AdjRibOutFanoutBenchReceipt {
    assert!(
        routes_received_dispatches <= 1,
        "receipt is either the initial seed or one prepared replacement"
    );
    AdjRibOutFanoutBenchReceipt {
        update_groups: 2, // one exporter group plus the proven empty ingress group
        grouped_peers: peers + 1,
        ungrouped_peers: 0,
        dirty_peers: 0,
        grouped_unicast_routes: CHANGED,
        private_unicast_routes: 0,
        routes_received_dispatches,
        routes_received_withdrawals: 0,
        exact_probe_batches: 1,
        exact_probe_candidates: CHANGED,
        exact_probe_nonzero_encoded_lengths: CHANGED * peers,
        exact_probe_cache_reuses: CHANGED * peers.saturating_sub(1),
        successful_commits: peers,
        successful_enqueues: peers,
        family_gauge_writes: peers,
        last_family_gauge_write_mask: 0x01,
        // Initial PeerUp also reconciles the proven empty ingress source once.
        // Receipt resets exclude that setup work from timed replacements.
        pristine_otc_reconcile_candidates: peers
            * if routes_received_dispatches == 0 {
                1
            } else {
                2
            }
            + usize::from(routes_received_dispatches != 0),
        private_extra_prefix_scans: 0,
        first_peer_family_values: [
            i64::try_from(CHANGED).expect("fixture size fits i64"),
            0,
            0,
            0,
            0,
            0,
            0,
        ],
    }
}

fn expected_private_single_best_receipt(
    peers: usize,
    routes_received_dispatches: usize,
) -> AdjRibOutFanoutBenchReceipt {
    assert!(
        routes_received_dispatches <= 1,
        "receipt is either the initial seed or one prepared replacement"
    );
    AdjRibOutFanoutBenchReceipt {
        update_groups: 1, // only the proven empty ingress group
        grouped_peers: 1,
        ungrouped_peers: peers,
        dirty_peers: 0,
        grouped_unicast_routes: 0,
        private_unicast_routes: CHANGED * peers,
        routes_received_dispatches,
        routes_received_withdrawals: 0,
        exact_probe_batches: peers,
        exact_probe_candidates: CHANGED * peers,
        exact_probe_nonzero_encoded_lengths: CHANGED * peers,
        exact_probe_cache_reuses: 0,
        successful_commits: peers,
        successful_enqueues: peers,
        family_gauge_writes: peers,
        last_family_gauge_write_mask: 0x01,
        // Include the source's initial reconciliation only in the setup receipt.
        pristine_otc_reconcile_candidates: peers + usize::from(routes_received_dispatches != 0),
        private_extra_prefix_scans: 0,
        first_peer_family_values: [CHANGED as i64, 0, 0, 0, 0, 0, 0],
    }
}

fn route_med(route: &Route) -> u32 {
    route
        .attributes
        .iter()
        .find_map(|attribute| match attribute {
            PathAttribute::Med(med) => Some(*med),
            _ => None,
        })
        .expect("every fanout route must retain its MED")
}

fn drain_fanout_envelopes(
    receivers: &mut [mpsc::Receiver<OutboundRouteUpdate>],
    expected_inventory: &HashSet<Prefix>,
    expected_med: u32,
) {
    for receiver in receivers {
        let update = receiver
            .try_recv()
            .expect("every fanout member must receive one route-bearing envelope");
        assert_eq!(update.announce.len(), CHANGED);
        assert!(update.unicast_withdrawals().next().is_none());
        assert_unicast_only_envelope(&update);
        assert_real_transport_snapshot(&update);
        let actual_inventory = update
            .announce
            .iter()
            .map(|route| {
                assert_eq!(
                    route_med(route),
                    expected_med,
                    "the envelope must carry the prepared wire-visible replacement"
                );
                assert_eq!(route.path_id, 0);
                route.prefix
            })
            .collect::<HashSet<_>>();
        assert_eq!(
            actual_inventory, *expected_inventory,
            "the envelope must contain the exact replacement inventory"
        );
        assert!(
            matches!(receiver.try_recv(), Err(mpsc::error::TryRecvError::Empty)),
            "one distribution pass must leave a live channel with no second envelope"
        );
    }
}

fn prepare_replacement_fanout(
    (mut manager, mut receivers, expected_inventory): FanoutState,
    peers: usize,
    expected_receipt: fn(usize, usize) -> AdjRibOutFanoutBenchReceipt,
) -> ReplacementFanoutState {
    assert_eq!(expected_inventory.len(), CHANGED);
    assert_eq!(
        manager.bench_adj_rib_out_fanout_receipt(),
        expected_receipt(peers, 1),
        "the production MED-50 seed must populate the exact grouped fixture"
    );
    drain_fanout_envelopes(&mut receivers, &expected_inventory, 50);

    let replacements = changed_prefixes()
        .into_iter()
        .map(|prefix| make_route_with_med(prefix, 51))
        .collect();
    let changed = manager.bench_prepare_unicast_replacement(replacements);
    assert_eq!(
        changed, expected_inventory,
        "every prepared MED-51 best path must be wire-visible"
    );
    manager.bench_reset_adj_rib_out_fanout_receipt();
    ReplacementFanoutState {
        manager,
        receivers,
        changed,
        expected_inventory,
    }
}

fn measure_replacement_fanout<F>(
    iterations: u64,
    peers: usize,
    build: F,
    expected_receipt: fn(usize, usize) -> AdjRibOutFanoutBenchReceipt,
) -> Duration
where
    F: Fn(usize) -> FanoutState,
{
    let mut accumulated = Duration::ZERO;
    for _ in 0..iterations {
        let mut state = prepare_replacement_fanout(build(peers), peers, expected_receipt);
        let started = Instant::now();
        state.manager.bench_distribute(&state.changed);
        accumulated += started.elapsed();
        assert_eq!(
            state.manager.bench_adj_rib_out_fanout_receipt(),
            expected_receipt(peers, 0),
            "the timed replacement must use one clean production group and commit every member"
        );
        drain_fanout_envelopes(&mut state.receivers, &state.expected_inventory, 51);
    }
    accumulated
}

fn bench_fanout(c: &mut Criterion) {
    let mut group = c.benchmark_group("distribute_fanout");
    for &n in &PEER_COUNTS {
        group.bench_with_input(BenchmarkId::new("no_policy", n), &n, |b, &n| {
            b.iter_custom(|iterations| {
                measure_replacement_fanout(
                    iterations,
                    n,
                    |peers| build(peers, None),
                    expected_fanout_receipt,
                )
            });
        });
        group.bench_with_input(BenchmarkId::new("with_policy", n), &n, |b, &n| {
            b.iter_custom(|iterations| {
                measure_replacement_fanout(
                    iterations,
                    n,
                    |peers| build(peers, Some(representative_export_chain())),
                    expected_fanout_receipt,
                )
            });
        });
        // A modifying chain takes the export memo's modified-attribute path
        // for every (route, peer).
        group.bench_with_input(BenchmarkId::new("with_modifying_policy", n), &n, |b, &n| {
            b.iter_custom(|iterations| {
                measure_replacement_fanout(
                    iterations,
                    n,
                    |peers| build(peers, Some(community_export_chain(0xFDE8_0001))),
                    expected_fanout_receipt,
                )
            });
        });
    }
    group.finish();
}

fn bench_ixp_exact_export_fanout(c: &mut Criterion) {
    let mut group = c.benchmark_group("ixp_exact_export_fanout");
    for &n in &IXP_PEER_COUNTS {
        group.bench_with_input(
            BenchmarkId::new("homogeneous_remote_asn", n),
            &n,
            |b, &n| {
                b.iter_custom(|iterations| {
                    measure_replacement_fanout(
                        iterations,
                        n,
                        |peers| build_ixp(peers, false),
                        expected_fanout_receipt,
                    )
                });
            },
        );
        group.bench_with_input(BenchmarkId::new("distinct_remote_asns", n), &n, |b, &n| {
            b.iter_custom(|iterations| {
                measure_replacement_fanout(
                    iterations,
                    n,
                    |peers| build_ixp(peers, true),
                    expected_fanout_receipt,
                )
            });
        });
    }
    group.finish();
}

fn bench_private_single_best_fanout(c: &mut Criterion) {
    let mut group = c.benchmark_group("private_single_best_fanout");
    for &peers in &PEER_COUNTS {
        group.bench_with_input(
            BenchmarkId::new("policy_peer_context", peers),
            &peers,
            |b, &peers| {
                b.iter_custom(|iterations| {
                    measure_replacement_fanout(
                        iterations,
                        peers,
                        |peers| build(peers, Some(peer_context_export_chain())),
                        expected_private_single_best_receipt,
                    )
                });
            },
        );
    }
    group.finish();
}

struct AdjRibOutGaugeFanoutState {
    manager: RibManager,
    receivers: Vec<mpsc::Receiver<OutboundRouteUpdate>>,
    prefixes: Vec<Prefix>,
    med: u32,
}

fn assert_unicast_only_envelope(update: &OutboundRouteUpdate) {
    assert!(update.end_of_rib.is_empty());
    assert!(update.refresh_markers.is_empty());
    assert!(update.flowspec_announce.is_empty());
    assert!(update.flowspec_withdraw.is_empty());
    assert!(update.evpn_announce.is_empty());
    assert!(update.evpn_withdraw.is_empty());
    assert!(update.bgpls_announce.is_empty());
    assert!(update.bgpls_withdraw.is_empty());
    assert!(update.vpn_announce.is_empty());
    assert!(update.vpn_withdraw.is_empty());
    assert!(update.labeled_announce.is_empty());
    assert!(update.labeled_withdraw.is_empty());
    assert!(update.rtc_announce.is_empty());
    assert!(update.rtc_withdraw.is_empty());
    assert!(update.otc_blocked.is_empty());
    assert!(!update.request_refresh_all_negotiated);
}

fn assert_real_transport_snapshot(update: &OutboundRouteUpdate) {
    let snapshot = update
        .exact_export_snapshot
        .as_ref()
        .expect("route-bearing benchmark envelope must retain an exact-export snapshot");
    let evidence = fanout_bench_export_snapshot_evidence(snapshot.as_ref())
        .expect("benchmark envelope must use the concrete transport-session snapshot");
    assert_ne!(
        evidence.owner_id, 0,
        "the concrete transport snapshot must have a real session owner"
    );
    assert_eq!(
        evidence.max_message_len,
        usize::from(rustbgpd_wire::MAX_MESSAGE_LEN),
        "the benchmark fleet must use classic-message session profiles"
    );
}

struct PerClientBestResyncState {
    manager: RibManager,
    receivers: Vec<mpsc::Receiver<OutboundRouteUpdate>>,
    expected_inventories: Vec<HashSet<(Prefix, u32)>>,
    current_community: u32,
}

fn per_client_best_resync_routes(peers: usize) -> Vec<Route> {
    assert_eq!(PER_CLIENT_BEST_RESYNC_ROUTES % peers, 0);
    policy_regroup_routes(PER_CLIENT_BEST_RESYNC_ROUTES)
        .into_iter()
        .enumerate()
        .map(|(index, mut route)| {
            let source = RibManager::bench_peer_address(index % peers);
            route.peer = source;
            route.peer_router_id = match source.addr() {
                IpAddr::V4(address) => address,
                IpAddr::V6(_) => unreachable!("benchmark peer addresses are IPv4"),
            };
            route
        })
        .collect()
}

fn route_has_community(route: &Route, community: u32) -> bool {
    route.attributes.iter().any(|attribute| {
        matches!(attribute, PathAttribute::Communities(values) if values.contains(&community))
    })
}

fn drain_per_client_best_resync_envelopes(
    receiver: &mut mpsc::Receiver<OutboundRouteUpdate>,
    target: PeerId,
    expected: &HashSet<(Prefix, u32)>,
    expected_community: u32,
    expected_envelopes: usize,
) {
    let mut actual = HashSet::with_capacity(expected.len());
    for _ in 0..expected_envelopes {
        let update = receiver
            .try_recv()
            .expect("each private full-resync phase must enqueue its route inventory");
        assert_unicast_only_envelope(&update);
        assert_real_transport_snapshot(&update);
        assert!(update.announce_source_exclusion.is_none());
        assert!(update.unicast_withdrawals().next().is_none());
        assert_eq!(update.announce.len(), update.next_hop_override.len());
        assert!(update.next_hop_override.iter().all(Option::is_none));
        for route in update.announce.iter() {
            assert_ne!(route.peer, target, "self-sourced routes must stay excluded");
            assert_eq!(route.path_id, 0, "per-client best is single-path output");
            assert!(
                route_has_community(route, expected_community),
                "the policy replacement must remain wire-visible"
            );
            assert!(
                actual.insert((route.prefix, route.path_id)),
                "a private inventory must not repeat an NLRI identity"
            );
        }
    }
    assert_eq!(actual, *expected);
    assert!(
        matches!(receiver.try_recv(), Err(mpsc::error::TryRecvError::Empty)),
        "the live channel must be empty after the expected private envelope(s)"
    );
}

fn build_per_client_best_resync(peers: usize) -> PerClientBestResyncState {
    let (_tx, rx) = mpsc::channel::<RibUpdate>(16);
    let (_qtx, qrx) = mpsc::channel::<RibUpdate>(16);
    let mut manager = RibManager::new(rx, qrx, None, None, BgpMetrics::new());
    let remote_asns = route_server_remote_asns(peers, true);
    let old_policy = community_export_chain(PER_CLIENT_BEST_COMMUNITY_A);
    let mut receivers = manager.bench_register_per_client_best_route_server_peers(
        &remote_asns,
        Some(&old_policy),
        peers + 1,
        fanout_bench_route_server_export_encoder,
    );
    let routes = per_client_best_resync_routes(peers);
    let expected_inventories = (0..peers)
        .map(|index| {
            let target = RibManager::bench_peer_address(index);
            routes
                .iter()
                .filter(|route| route.peer != target)
                .map(|route| (route.prefix, route.path_id))
                .collect::<HashSet<_>>()
        })
        .collect::<Vec<_>>();
    manager.bench_seed_loc_rib(routes);

    let expected_per_peer = PER_CLIENT_BEST_RESYNC_ROUTES
        - PER_CLIENT_BEST_RESYNC_ROUTES
            .checked_div(peers)
            .expect("nonzero fleet");
    let setup_receipt = manager.bench_adj_rib_out_fanout_receipt();
    assert_eq!(setup_receipt.update_groups, 0);
    assert_eq!(setup_receipt.grouped_peers, 0);
    assert_eq!(setup_receipt.ungrouped_peers, peers);
    assert_eq!(setup_receipt.dirty_peers, 0);
    assert_eq!(setup_receipt.grouped_unicast_routes, 0);
    assert_eq!(
        setup_receipt.private_unicast_routes,
        expected_per_peer * peers
    );
    for (index, receiver) in receivers.iter_mut().enumerate() {
        assert_eq!(expected_inventories[index].len(), expected_per_peer);
        drain_per_client_best_resync_envelopes(
            receiver,
            RibManager::bench_peer_address(index),
            &expected_inventories[index],
            PER_CLIENT_BEST_COMMUNITY_A,
            peers - 1,
        );
    }
    manager.bench_reset_adj_rib_out_fanout_receipt();
    manager.bench_reset_per_client_best_resync_receipt();
    PerClientBestResyncState {
        manager,
        receivers,
        expected_inventories,
        current_community: PER_CLIENT_BEST_COMMUNITY_A,
    }
}

fn assert_per_client_best_resync_receipts(state: &mut PerClientBestResyncState, peers: usize) {
    let expected_per_peer = PER_CLIENT_BEST_RESYNC_ROUTES - PER_CLIENT_BEST_RESYNC_ROUTES / peers;
    let expected_private = expected_per_peer * peers;
    let fanout = state.manager.bench_adj_rib_out_fanout_receipt();
    assert_eq!(fanout.update_groups, 0);
    assert_eq!(fanout.grouped_peers, 0);
    assert_eq!(fanout.ungrouped_peers, peers);
    assert_eq!(fanout.dirty_peers, 0);
    assert_eq!(fanout.grouped_unicast_routes, 0);
    assert_eq!(fanout.private_unicast_routes, expected_private);
    assert_eq!(fanout.routes_received_dispatches, 0);
    assert_eq!(fanout.routes_received_withdrawals, 0);
    assert_eq!(fanout.exact_probe_batches, peers);
    assert_eq!(fanout.exact_probe_candidates, expected_private);
    assert_eq!(fanout.exact_probe_nonzero_encoded_lengths, expected_private);
    assert_eq!(fanout.exact_probe_cache_reuses, 0);
    assert_eq!(fanout.successful_commits, peers);
    assert_eq!(fanout.successful_enqueues, peers);
    assert_eq!(fanout.family_gauge_writes, peers);
    assert_eq!(fanout.last_family_gauge_write_mask, 0x01);
    assert_eq!(fanout.private_extra_prefix_scans, 0);
    assert_eq!(fanout.first_peer_family_values[0], expected_per_peer as i64);

    let policy = state.manager.bench_policy_transition_receipt();
    assert_eq!(policy.plan_builds, 0);
    assert_eq!(policy.full_exact_probes, 0);
    assert_eq!(policy.route_shell_materializations, 0);
    assert_eq!(policy.actor_polls, 0);
    assert_eq!(policy.authoritative_peer_applies, peers);

    let pcb = state.manager.bench_per_client_best_resync_receipt();
    let prefix_visits = PER_CLIENT_BEST_RESYNC_ROUTES * peers;
    assert_eq!(pcb.candidate_prefix_visits, prefix_visits);
    assert_eq!(pcb.empty_candidate_sets, PER_CLIENT_BEST_RESYNC_ROUTES);
    assert_eq!(pcb.singleton_candidate_sets, expected_private);
    assert_eq!(pcb.multi_candidate_sets, 0);
    assert_eq!(pcb.heap_backed_candidate_collections, expected_private);
    assert_eq!(pcb.enumeration_phases, peers);
    assert_eq!(pcb.enumerated_prefixes, prefix_visits);
    assert_eq!(pcb.staging_phases, peers);
    assert_eq!(pcb.staging_prefixes, prefix_visits);
    assert_eq!(pcb.exact_phases, peers);
    assert_eq!(pcb.commit_phases, peers);
    assert_eq!(pcb.enqueue_phases, peers);
    assert_eq!(pcb.pending_regroup_baselines, 0);
    assert_eq!(pcb.pending_extra_withdraw_peers, 0);
    assert_eq!(pcb.pending_exact_export_withdrawals, 0);
    assert_eq!(pcb.exact_export_rejection_peers, 0);
    assert_eq!(pcb.outbound_prefix_limit_peers, 0);
    assert_eq!(pcb.forced_resync_peers, 0);
    assert!(!pcb.total_enumeration.is_zero());
    assert!(!pcb.total_staging.is_zero());
    assert!(!pcb.total_exact_build_and_encode.is_zero());
    assert!(!pcb.total_private_commit.is_zero());
    assert!(!pcb.total_enqueue.is_zero());

    for (index, receiver) in state.receivers.iter_mut().enumerate() {
        drain_per_client_best_resync_envelopes(
            receiver,
            RibManager::bench_peer_address(index),
            &state.expected_inventories[index],
            state.current_community,
            1,
        );
    }
}

fn bench_per_client_best_full_resync(c: &mut Criterion) {
    let mut group = c.benchmark_group("per_client_best_full_resync");
    group.sample_size(10);
    for &peers in &PER_CLIENT_BEST_RESYNC_PEER_COUNTS {
        group.bench_with_input(
            BenchmarkId::new(
                "ipv4_routes",
                format!("{PER_CLIENT_BEST_RESYNC_ROUTES}/{peers}"),
            ),
            &peers,
            |bench, &peers| {
                let mut state = build_per_client_best_resync(peers);
                bench.iter_custom(|iterations| {
                    let mut accumulated = Duration::ZERO;
                    for _ in 0..iterations {
                        state.current_community =
                            if state.current_community == PER_CLIENT_BEST_COMMUNITY_A {
                                PER_CLIENT_BEST_COMMUNITY_B
                            } else {
                                PER_CLIENT_BEST_COMMUNITY_A
                            };
                        let next_policy = community_export_chain(state.current_community);
                        state.manager.bench_reset_adj_rib_out_fanout_receipt();
                        state.manager.bench_reset_per_client_best_resync_receipt();
                        let started = Instant::now();
                        state
                            .manager
                            .bench_replace_export_policy_per_peer(peers, &next_policy);
                        accumulated += started.elapsed();
                        assert_per_client_best_resync_receipts(&mut state, peers);
                    }
                    accumulated
                });
            },
        );
    }
    group.finish();
}

fn drain_one_route_bearing_envelope_per_peer(
    receivers: &mut [mpsc::Receiver<OutboundRouteUpdate>],
) {
    for receiver in receivers {
        let update = receiver
            .try_recv()
            .expect("each changed-route pass enqueues one envelope per peer");
        assert_eq!(update.announce.len(), CHANGED);
        assert!(update.unicast_withdrawals().next().is_none());
        assert_unicast_only_envelope(&update);
        assert!(
            update.exact_export_snapshot.is_some(),
            "route-bearing benchmark envelopes retain the real session snapshot"
        );
        assert!(
            receiver.try_recv().is_err(),
            "one changed-route pass must enqueue exactly one envelope per peer"
        );
    }
}

struct GroupedWithdrawalFanoutState {
    manager: RibManager,
    receivers: Vec<mpsc::Receiver<OutboundRouteUpdate>>,
    source_peer: IpAddr,
    routes: Vec<Route>,
    withdrawals: Vec<(Prefix, u32)>,
    expected_inventory: HashSet<(Prefix, u32)>,
}

fn drain_grouped_withdrawal_setup(
    receivers: &mut [mpsc::Receiver<OutboundRouteUpdate>],
    expected_inventory: &HashSet<(Prefix, u32)>,
) {
    for receiver in receivers {
        let update = receiver
            .try_recv()
            .expect("pre-advertisement must enqueue one setup envelope per peer");
        assert_eq!(
            update.announce.len(),
            expected_inventory.len(),
            "setup must advertise every route exactly once"
        );
        let actual = update
            .announce
            .iter()
            .map(|route| (route.prefix, route.path_id))
            .collect::<HashSet<_>>();
        assert_eq!(
            actual, *expected_inventory,
            "setup must advertise the fixed withdrawal inventory"
        );
        assert!(update.unicast_withdrawals().next().is_none());
        assert_unicast_only_envelope(&update);
        assert_real_transport_snapshot(&update);
        assert!(
            receiver.try_recv().is_err(),
            "setup must enqueue exactly one envelope per peer"
        );
    }
}

fn build_grouped_withdrawal_fanout(peers: usize) -> GroupedWithdrawalFanoutState {
    let (manager, mut receivers, _changed) = build_ixp(peers, false);
    let routes = changed_prefixes()
        .into_iter()
        .map(make_route)
        .collect::<Vec<_>>();
    let withdrawals = routes
        .iter()
        .map(|route| (route.prefix, route.path_id))
        .collect::<Vec<_>>();
    let expected_inventory = withdrawals.iter().copied().collect::<HashSet<_>>();
    assert_eq!(expected_inventory.len(), CHANGED);
    drain_grouped_withdrawal_setup(&mut receivers, &expected_inventory);
    GroupedWithdrawalFanoutState {
        manager,
        receivers,
        source_peer: (routes
            .first()
            .expect("grouped-withdrawal fixture must contain routes")
            .peer)
            .addr(),
        routes,
        withdrawals,
        expected_inventory,
    }
}

fn assert_grouped_withdrawal_setup_receipt(receipt: AdjRibOutFanoutBenchReceipt, peers: usize) {
    assert_eq!(
        receipt.routes_received_dispatches, 1,
        "setup must traverse one accepted production RoutesReceived dispatch"
    );
    assert_eq!(
        receipt.routes_received_withdrawals, 0,
        "setup must be a pure pre-advertisement"
    );
    assert_eq!(
        receipt.update_groups, 2,
        "setup must populate one exporter group beside the empty ingress group"
    );
    assert_eq!(receipt.grouped_peers, peers + 1);
    assert_eq!(
        receipt.ungrouped_peers, 0,
        "private fallback invalidates the grouped-withdrawal setup"
    );
    assert_eq!(
        receipt.dirty_peers, 0,
        "dirty resync invalidates the grouped-withdrawal setup"
    );
    assert_eq!(
        receipt.grouped_unicast_routes, CHANGED,
        "setup must populate the group-owned Adj-RIB-Out before withdrawal"
    );
    assert_eq!(
        receipt.private_unicast_routes, 0,
        "setup must not populate a private unicast Adj-RIB-Out"
    );
    assert_eq!(
        receipt.exact_probe_batches, 1,
        "one real exact probe batch must seed compatible grouped reuse"
    );
    assert_eq!(
        receipt.exact_probe_candidates, CHANGED,
        "every setup route must traverse the real exact encoder"
    );
    assert_eq!(
        receipt.exact_probe_nonzero_encoded_lengths,
        CHANGED * peers,
        "every member must retain a nonzero real-encoder result per route"
    );
    assert_eq!(
        receipt.exact_probe_cache_reuses,
        CHANGED * peers.saturating_sub(1),
        "every member after the first must reuse compatible exact lengths"
    );
    assert_eq!(
        receipt.successful_commits, peers,
        "every grouped member must commit the setup advertisement"
    );
    assert_eq!(
        receipt.successful_enqueues, peers,
        "every grouped member must enqueue the setup advertisement"
    );
    assert_eq!(receipt.family_gauge_writes, peers);
    assert_eq!(receipt.last_family_gauge_write_mask, 0x01);
    assert_eq!(
        receipt.first_peer_family_values,
        [
            i64::try_from(CHANGED).expect("fixture size fits i64"),
            0,
            0,
            0,
            0,
            0,
            0
        ],
        "the first member's grouped IPv4-unicast gauge must reflect setup state"
    );
}

fn expected_grouped_withdrawal_exact_probe_batches(peers: usize) -> usize {
    const ENV: &str = "RUSTBGPD_GROUPED_WITHDRAWAL_EXPECT_EXACT_PROBE_BATCHES";

    match std::env::var(ENV) {
        Ok(value) if value == "0" => 0,
        Ok(value) if value == "per-peer" => peers,
        Ok(value) => panic!("{ENV} must be unset, \"0\", or \"per-peer\", got {value:?}"),
        Err(std::env::VarError::NotPresent) => 0,
        Err(std::env::VarError::NotUnicode(_)) => panic!("{ENV} must be valid Unicode"),
    }
}

fn assert_grouped_withdrawal_receipt(receipt: AdjRibOutFanoutBenchReceipt, peers: usize) {
    assert_eq!(
        receipt.routes_received_dispatches, 1,
        "the timed pass must traverse one accepted production RoutesReceived dispatch"
    );
    assert_eq!(
        receipt.routes_received_withdrawals, CHANGED,
        "the production dispatch must carry the complete withdrawal inventory"
    );
    assert_eq!(
        receipt.update_groups, 2,
        "the fleet must remain one exporter group beside the empty ingress group"
    );
    assert_eq!(receipt.grouped_peers, peers + 1);
    assert_eq!(
        receipt.ungrouped_peers, 0,
        "private fallback invalidates the grouped-withdrawal shape"
    );
    assert_eq!(receipt.dirty_peers, 0, "dirty resync invalidates the shape");
    assert_eq!(
        receipt.grouped_unicast_routes, 0,
        "the folded group-owned Adj-RIB-Out must contain no withdrawn route"
    );
    assert_eq!(
        receipt.private_unicast_routes, 0,
        "no private Adj-RIB-Out may retain or receive a withdrawn route"
    );
    assert_eq!(
        receipt.exact_probe_batches,
        expected_grouped_withdrawal_exact_probe_batches(peers),
        "withdrawal-only grouped envelopes must skip exact-export announcement probes; \
         set RUSTBGPD_GROUPED_WITHDRAWAL_EXPECT_EXACT_PROBE_BATCHES=per-peer to measure the \
         harness-only parent"
    );
    assert_eq!(receipt.exact_probe_candidates, 0);
    assert_eq!(receipt.exact_probe_nonzero_encoded_lengths, 0);
    assert_eq!(receipt.exact_probe_cache_reuses, 0);
    assert_eq!(
        receipt.successful_commits, peers,
        "every grouped member must commit one route-bearing withdrawal"
    );
    assert_eq!(
        receipt.successful_enqueues, peers,
        "every grouped member must enqueue one withdrawal envelope"
    );
    assert_eq!(receipt.family_gauge_writes, peers);
    assert_eq!(receipt.last_family_gauge_write_mask, 0x01);
    assert_eq!(
        receipt.first_peer_family_values, [0; 7],
        "the final folded Adj-RIB-Out gauges must be empty"
    );
}

fn drain_grouped_withdrawals(
    receivers: &mut [mpsc::Receiver<OutboundRouteUpdate>],
    expected_inventory: &HashSet<(Prefix, u32)>,
) {
    for receiver in receivers {
        let update = receiver
            .try_recv()
            .expect("every grouped member must receive one withdrawal envelope");
        assert!(update.announce.is_empty());
        assert!(update.next_hop_override.is_empty());
        assert_eq!(
            update.unicast_withdrawals().count(),
            expected_inventory.len(),
            "withdrawal envelope must contain every route exactly once"
        );
        let actual = update
            .unicast_withdrawals()
            .copied()
            .collect::<HashSet<_>>();
        assert_eq!(
            actual, *expected_inventory,
            "withdrawal envelope must match the pre-advertised inventory"
        );
        assert_unicast_only_envelope(&update);
        assert_real_transport_snapshot(&update);
        assert!(
            receiver.try_recv().is_err(),
            "one source withdrawal must enqueue exactly one envelope per peer"
        );
    }
}

fn bench_grouped_withdrawal_fanout(c: &mut Criterion) {
    let mut group = c.benchmark_group("grouped_withdrawal_fanout");
    group.sample_size(10);
    for &peers in &GROUPED_WITHDRAWAL_PEER_COUNTS {
        let shape = format!("{CHANGED}/{peers}");
        group.bench_with_input(
            BenchmarkId::new("homogeneous_route_server", &shape),
            &peers,
            |bench, &peers| {
                let mut state = build_grouped_withdrawal_fanout(peers);
                bench.iter_custom(|iterations| {
                    let mut accumulated = Duration::ZERO;
                    for _ in 0..iterations {
                        assert_grouped_withdrawal_setup_receipt(
                            state.manager.bench_adj_rib_out_fanout_receipt(),
                            peers,
                        );
                        let withdrawn = state.withdrawals.clone();
                        state.manager.bench_reset_adj_rib_out_fanout_receipt();
                        let started = Instant::now();
                        state.manager.bench_withdraw_loc_rib(
                            PeerId::from_addr(state.source_peer),
                            withdrawn,
                        );
                        accumulated += started.elapsed();
                        assert_grouped_withdrawal_receipt(
                            state.manager.bench_adj_rib_out_fanout_receipt(),
                            peers,
                        );
                        drain_grouped_withdrawals(&mut state.receivers, &state.expected_inventory);

                        // Restore the identical pre-advertised inventory and
                        // isolate its receipt before the next timed withdrawal.
                        state.manager.bench_reset_adj_rib_out_fanout_receipt();
                        state.manager.bench_seed_loc_rib(state.routes.clone());
                        drain_grouped_withdrawal_setup(
                            &mut state.receivers,
                            &state.expected_inventory,
                        );
                    }
                    accumulated
                });
            },
        );
    }
    group.finish();
}

struct GroupedPolicyDenialState {
    manager: RibManager,
    receivers: Vec<mpsc::Receiver<OutboundRouteUpdate>>,
    changed: HashSet<Prefix>,
    expected_inventory: HashSet<(Prefix, u32)>,
}

fn build_grouped_policy_denial_fanout(peers: usize) -> GroupedPolicyDenialState {
    let policy = deny_replacement_export_chain();
    let (mut manager, mut receivers, expected_prefixes) =
        build_ixp_with_policy(peers, false, Some(&policy));
    assert_eq!(
        manager.bench_adj_rib_out_fanout_receipt(),
        expected_fanout_receipt(peers, 1),
        "the MED-50 setup must traverse policy and populate one clean update group"
    );
    drain_fanout_envelopes(&mut receivers, &expected_prefixes, 50);

    let expected_inventory = expected_prefixes
        .iter()
        .copied()
        .map(|prefix| (prefix, 0))
        .collect::<HashSet<_>>();
    let replacements = changed_prefixes()
        .into_iter()
        .map(|prefix| make_route_with_med(prefix, 51))
        .collect();
    let changed = manager.bench_prepare_unicast_replacement(replacements);
    assert_eq!(
        changed, expected_prefixes,
        "every denied MED-51 replacement must reach production distribution"
    );
    manager.bench_reset_adj_rib_out_fanout_receipt();
    GroupedPolicyDenialState {
        manager,
        receivers,
        changed,
        expected_inventory,
    }
}

fn assert_grouped_policy_denial_receipt(receipt: AdjRibOutFanoutBenchReceipt, peers: usize) {
    assert_eq!(receipt.update_groups, 2);
    assert_eq!(receipt.grouped_peers, peers + 1);
    assert_eq!(
        receipt.ungrouped_peers, 0,
        "private fallback invalidates grouped policy-denial staging"
    );
    assert_eq!(
        receipt.dirty_peers, 0,
        "dirty resync invalidates grouped policy-denial staging"
    );
    assert_eq!(
        receipt.grouped_unicast_routes, 0,
        "the denied replacement must retire the prior group-owned inventory"
    );
    assert_eq!(
        receipt.private_unicast_routes, 0,
        "no private Adj-RIB-Out may retain the denied replacement"
    );
    assert_eq!(receipt.routes_received_dispatches, 0);
    assert_eq!(receipt.routes_received_withdrawals, 0);
    assert_eq!(
        receipt.exact_probe_batches, 0,
        "withdrawal-only policy-denial envelopes must skip announcement probes"
    );
    assert_eq!(receipt.exact_probe_candidates, 0);
    assert_eq!(receipt.exact_probe_nonzero_encoded_lengths, 0);
    assert_eq!(receipt.exact_probe_cache_reuses, 0);
    assert_eq!(
        receipt.successful_commits, peers,
        "every grouped member must commit the policy withdrawal"
    );
    assert_eq!(
        receipt.successful_enqueues, peers,
        "every grouped member must enqueue the policy withdrawal"
    );
    assert_eq!(receipt.family_gauge_writes, peers);
    assert_eq!(receipt.last_family_gauge_write_mask, 0x01);
    assert_eq!(
        receipt.first_peer_family_values, [0; 7],
        "the denied inventory must leave the first member's Adj-RIB-Out empty"
    );
}

fn drain_grouped_policy_denials(
    receivers: &mut [mpsc::Receiver<OutboundRouteUpdate>],
    expected_inventory: &HashSet<(Prefix, u32)>,
) {
    for receiver in receivers {
        let update = receiver
            .try_recv()
            .expect("every grouped member must receive one policy withdrawal");
        assert!(
            update.announce.is_empty(),
            "the denied MED-51 replacement must never be announced"
        );
        assert!(update.next_hop_override.is_empty());
        assert_eq!(
            update
                .unicast_withdrawals()
                .copied()
                .collect::<HashSet<_>>(),
            *expected_inventory,
            "the withdrawal must exactly retire the MED-50 setup inventory"
        );
        assert_eq!(
            update.unicast_withdrawals().count(),
            expected_inventory.len(),
            "the policy withdrawal must not contain duplicate identities"
        );
        assert_unicast_only_envelope(&update);
        assert_real_transport_snapshot(&update);
        assert!(
            matches!(receiver.try_recv(), Err(mpsc::error::TryRecvError::Empty)),
            "one denied replacement must leave a live channel with no residue"
        );
    }
}

fn bench_grouped_policy_denial_fanout(c: &mut Criterion) {
    let mut group = c.benchmark_group("grouped_policy_denial_fanout");
    group.sample_size(10);
    for &peers in &GROUPED_POLICY_DENIAL_PEER_COUNTS {
        group.bench_with_input(
            BenchmarkId::new("homogeneous_route_server", peers),
            &peers,
            |bench, &peers| {
                bench.iter_custom(|iterations| {
                    let mut accumulated = Duration::ZERO;
                    for _ in 0..iterations {
                        let mut state = build_grouped_policy_denial_fanout(peers);
                        let started = Instant::now();
                        state.manager.bench_distribute(&state.changed);
                        accumulated += started.elapsed();
                        assert_grouped_policy_denial_receipt(
                            state.manager.bench_adj_rib_out_fanout_receipt(),
                            peers,
                        );
                        drain_grouped_policy_denials(
                            &mut state.receivers,
                            &state.expected_inventory,
                        );
                    }
                    accumulated
                });
            },
        );
    }
    group.finish();
}

fn build_adj_rib_out_gauge_fanout(peers: usize) -> AdjRibOutGaugeFanoutState {
    let (manager, mut receivers, _changed) = build_ixp(peers, false);
    // The production seed already distributed the first advertisement. Drain
    // it outside measured time: this both prewarms every metric label and
    // proves the next pass starts with empty writer channels.
    drain_one_route_bearing_envelope_per_peer(&mut receivers);
    AdjRibOutGaugeFanoutState {
        manager,
        receivers,
        prefixes: changed_prefixes(),
        med: 50,
    }
}

fn assert_adj_rib_out_gauge_receipt(receipt: AdjRibOutFanoutBenchReceipt, peers: usize) {
    assert_eq!(
        receipt.update_groups, 2,
        "fixture must use one exporter group beside the empty ingress group"
    );
    assert_eq!(receipt.grouped_peers, peers + 1);
    assert_eq!(
        receipt.ungrouped_peers, 0,
        "fallback peers invalidate the A/B"
    );
    assert_eq!(receipt.dirty_peers, 0, "dirty resync invalidates the A/B");
    assert_eq!(
        receipt.exact_probe_batches, 1,
        "one real full exact probe batch seeds compatible grouped reuse"
    );
    assert_eq!(
        receipt.exact_probe_candidates, CHANGED,
        "every changed route must traverse the real exact encoder"
    );
    assert_eq!(
        receipt.exact_probe_cache_reuses,
        CHANGED * peers.saturating_sub(1),
        "every remaining grouped member must reuse compatible exact lengths"
    );
    assert_eq!(
        receipt.successful_commits, peers,
        "equality suppression or commit failure invalidates the A/B"
    );
    assert_eq!(
        receipt.successful_enqueues, peers,
        "every committed route-bearing envelope must be enqueued"
    );
    assert_eq!(
        receipt.family_gauge_writes, peers,
        "unicast-only fanout refreshes one family gauge per peer"
    );
    assert_eq!(
        receipt.pristine_otc_reconcile_candidates, peers,
        "every peer must satisfy the exact pristine predicate used by the target early return"
    );
    assert_eq!(receipt.last_family_gauge_write_mask, 0x01);
    assert_eq!(
        receipt.first_peer_family_values,
        [
            i64::try_from(CHANGED).expect("fixture size fits i64"),
            0,
            0,
            0,
            0,
            0,
            0
        ],
        "group-derived unicast truth and untouched zero families must remain exact"
    );
}

fn bench_adj_rib_out_family_gauge(c: &mut Criterion) {
    let mut group = c.benchmark_group("adj_rib_out_family_gauge");
    group.sample_size(10);
    for &peers in &ADJ_RIB_OUT_GAUGE_PEER_COUNTS {
        group.bench_with_input(
            BenchmarkId::new("homogeneous_route_server_second_pass", peers),
            &peers,
            |bench, &peers| {
                let mut state = build_adj_rib_out_gauge_fanout(peers);
                bench.iter_custom(|iterations| {
                    let mut accumulated = Duration::ZERO;
                    for _ in 0..iterations {
                        state.med = if state.med == 50 { 51 } else { 50 };
                        let changed = state.manager.bench_prepare_unicast_replacement(
                            state
                                .prefixes
                                .iter()
                                .copied()
                                .map(|prefix| make_route_with_med(prefix, state.med))
                                .collect(),
                        );
                        assert_eq!(changed.len(), CHANGED);
                        state.manager.bench_reset_adj_rib_out_fanout_receipt();
                        let started = Instant::now();
                        state.manager.bench_distribute(&changed);
                        accumulated += started.elapsed();
                        assert_adj_rib_out_gauge_receipt(
                            state.manager.bench_adj_rib_out_fanout_receipt(),
                            peers,
                        );
                        // Channel inspection is deliberately outside the
                        // accumulated actor/probe/commit/enqueue duration.
                        drain_one_route_bearing_envelope_per_peer(&mut state.receivers);
                    }
                    accumulated
                });
            },
        );
    }
    group.finish();
}

struct InitialTableJoinState {
    manager: RibManager,
    sender: Option<mpsc::Sender<OutboundRouteUpdate>>,
    receiver: mpsc::Receiver<OutboundRouteUpdate>,
    encoder: Option<Arc<dyn ExactExportEncoder>>,
    snapshot_evidence: FanoutBenchExportSnapshotEvidence,
    expected_inventory: HashSet<(Prefix, u32)>,
}

fn build_initial_table_join(routes: usize) -> InitialTableJoinState {
    let (_tx, rx) = mpsc::channel::<RibUpdate>(16);
    let (_qtx, qrx) = mpsc::channel::<RibUpdate>(16);
    let mut manager = RibManager::new(
        rx,
        qrx,
        None,
        Some(Ipv4Addr::new(10, 255, 255, 255)),
        BgpMetrics::new(),
    );
    // Pre-seeding is the defining control: registering first would time no
    // initial inventory and leave the EoR as the first queued envelope.
    let seeded = policy_regroup_routes(routes);
    let expected_inventory = seeded
        .iter()
        .map(|route| (route.prefix, route.path_id))
        .collect::<HashSet<_>>();
    assert_eq!(
        expected_inventory.len(),
        routes,
        "the deterministic seed must contain one unique route identity per row"
    );
    manager.bench_seed_loc_rib(seeded);
    manager.bench_assert_empty_source_group(&[PeerId::from_ipv4(Ipv4Addr::new(198, 51, 100, 1))]);
    manager.bench_reset_adj_rib_out_fanout_receipt();

    // Keep the original two-slot writer. Drain admitted pages between actor
    // steps so writer work stays outside the measured join.
    let (sender, receiver) = mpsc::channel(2);
    let encoder = fanout_bench_export_encoder();
    let snapshot = encoder.snapshot();
    let snapshot_evidence = fanout_bench_export_snapshot_evidence(snapshot.as_ref())
        .expect("the fixture must use the authoritative transport-session snapshot");
    assert_ne!(
        snapshot_evidence.owner_id, 0,
        "the authoritative snapshot must be owned by a real session encoder"
    );
    assert_eq!(snapshot_evidence.owner_id, encoder.owner_id());
    assert_eq!(
        snapshot_evidence.max_message_len,
        usize::from(rustbgpd_wire::MAX_MESSAGE_LEN),
        "the fixture models a classic-message negotiated session"
    );

    InitialTableJoinState {
        manager,
        sender: Some(sender),
        receiver,
        encoder: Some(encoder),
        snapshot_evidence,
        expected_inventory,
    }
}

fn finish_initial_table_join(state: &mut InitialTableJoinState, routes: usize) -> Duration {
    let mut pages = 0;
    let mut eors = 0;
    let elapsed = state.manager.bench_finish_initial_replays(|| {
        while let Ok(update) = state.receiver.try_recv() {
            assert_eq!(eors, 0, "unexpected output after End-of-RIB");
            if update.end_of_rib.is_empty() {
                pages += 1;
                if routes == 65_536 {
                    assert!(
                        update.announce.len() <= 1024,
                        "large join must send bounded pages"
                    );
                }
                assert_initial_page(
                    update,
                    &mut state.expected_inventory,
                    state.snapshot_evidence,
                );
            } else {
                assert!(
                    state.expected_inventory.is_empty(),
                    "missing initial routes before End-of-RIB"
                );
                assert_initial_eor(&update);
                eors += 1;
            }
        }
    });
    assert_eq!(eors, 1);
    if routes == 4096 {
        assert_eq!(pages, 1, "small join uses one batch");
    }
    state
        .manager
        .bench_assert_empty_source_group(&[PeerId::from_ipv4(Ipv4Addr::new(198, 51, 100, 1))]);
    let receipt = state.manager.bench_adj_rib_out_fanout_receipt();
    assert_eq!(
        receipt.update_groups, 2,
        "the joining RR client must build and replay one exporter group beside the empty ingress group"
    );
    assert_eq!(receipt.grouped_peers, 2);
    assert_eq!(
        receipt.ungrouped_peers, 0,
        "a private fallback would measure the wrong initial-table join shape"
    );
    assert_eq!(receipt.dirty_peers, 0);
    assert_eq!(
        receipt.exact_probe_batches, pages,
        "each initial page must traverse one real exact-export batch"
    );
    assert_eq!(
        receipt.exact_probe_candidates, routes,
        "every pre-seeded route must traverse the authoritative encoder"
    );
    assert_eq!(
        receipt.exact_probe_nonzero_encoded_lengths, routes,
        "every production probe must report a nonzero encoded UPDATE length"
    );
    assert_eq!(receipt.exact_probe_cache_reuses, 0);
    assert_eq!(receipt.successful_commits, pages);
    assert_eq!(receipt.successful_enqueues, pages);
    assert_eq!(receipt.family_gauge_writes, pages);
    assert_eq!(receipt.last_family_gauge_write_mask, 0x01);
    assert_eq!(
        receipt.first_peer_family_values,
        [
            i64::try_from(routes).expect("fixture size fits i64"),
            0,
            0,
            0,
            0,
            0,
            0
        ],
        "the committed Adj-RIB-Out inventory must match the pre-seeded table exactly"
    );
    elapsed
}

fn assert_initial_page(
    initial: OutboundRouteUpdate,
    remaining: &mut HashSet<(Prefix, u32)>,
    snapshot_evidence: FanoutBenchExportSnapshotEvidence,
) {
    assert!(!initial.announce.is_empty(), "empty initial page");
    assert_eq!(initial.next_hop_override.len(), initial.announce.len());
    assert!(
        initial.next_hop_override.iter().all(Option::is_none),
        "the no-policy fixture must not carry any next-hop override"
    );
    for route in initial.announce.iter() {
        assert!(
            remaining.remove(&(route.prefix, route.path_id)),
            "unexpected or duplicate initial route"
        );
    }
    // A page the join cohort shares names the joiner, so that transport
    // drops the rows it sourced. This joiner sources none.
    let joiner = RibManager::bench_peer_address(0);
    assert!(
        initial
            .announce_source_exclusion
            .is_none_or(|peer| peer == joiner)
    );
    assert!(initial.announce.iter().all(|route| route.peer != joiner));
    assert!(initial.unicast_withdrawals().next().is_none());
    assert!(initial.end_of_rib.is_empty());
    assert!(initial.refresh_markers.is_empty());
    assert!(initial.flowspec_announce.is_empty());
    assert!(initial.flowspec_withdraw.is_empty());
    assert!(initial.evpn_announce.is_empty());
    assert!(initial.evpn_withdraw.is_empty());
    assert!(initial.bgpls_announce.is_empty());
    assert!(initial.bgpls_withdraw.is_empty());
    assert!(initial.vpn_announce.is_empty());
    assert!(initial.vpn_withdraw.is_empty());
    assert!(initial.labeled_announce.is_empty());
    assert!(initial.labeled_withdraw.is_empty());
    assert!(initial.rtc_announce.is_empty());
    assert!(initial.rtc_withdraw.is_empty());
    assert!(initial.otc_blocked.is_empty());
    assert!(!initial.request_refresh_all_negotiated);
    // Only a page the join cohort shares carries the encode cell, and it
    // carries the joiner's exclusion with it.
    assert_eq!(
        initial.shared_group_encode.is_some(),
        initial.announce_source_exclusion.is_some()
    );
    let snapshot = initial
        .exact_export_snapshot
        .expect("route-bearing initial dump must retain the real session snapshot");
    assert_eq!(
        fanout_bench_export_snapshot_evidence(snapshot.as_ref()),
        Some(snapshot_evidence),
        "the envelope must retain the authoritative transport-session snapshot"
    );
}

fn assert_initial_eor(eor: &OutboundRouteUpdate) {
    assert!(eor.exact_export_snapshot.is_none());
    assert!(eor.announce_source_exclusion.is_none());
    assert!(eor.announce.is_empty());
    assert!(eor.unicast_withdrawals().next().is_none());
    assert_eq!(eor.end_of_rib, vec![(Afi::Ipv4, Safi::Unicast)]);
    assert!(eor.refresh_markers.is_empty());
    assert!(eor.next_hop_override.is_empty());
    assert!(eor.flowspec_announce.is_empty());
    assert!(eor.flowspec_withdraw.is_empty());
    assert!(eor.evpn_announce.is_empty());
    assert!(eor.evpn_withdraw.is_empty());
    assert!(eor.bgpls_announce.is_empty());
    assert!(eor.bgpls_withdraw.is_empty());
    assert!(eor.vpn_announce.is_empty());
    assert!(eor.vpn_withdraw.is_empty());
    assert!(eor.labeled_announce.is_empty());
    assert!(eor.labeled_withdraw.is_empty());
    assert!(eor.rtc_announce.is_empty());
    assert!(eor.rtc_withdraw.is_empty());
    assert!(eor.otc_blocked.is_empty());
    assert!(!eor.request_refresh_all_negotiated);
    assert!(eor.shared_group_encode.is_none());
}

fn bench_initial_table_peer_join(c: &mut Criterion) {
    let mut group = c.benchmark_group("initial_table_peer_join");
    group.sample_size(10);
    for &routes in &INITIAL_TABLE_JOIN_ROUTE_COUNTS {
        group.bench_with_input(
            BenchmarkId::new("rr_client_ipv4_unicast", routes),
            &routes,
            |bench, &routes| {
                bench.iter_custom(|iterations| {
                    let mut accumulated = Duration::ZERO;
                    for _ in 0..iterations {
                        let mut state = build_initial_table_join(routes);
                        let sender = state.sender.take().expect("one timed join");
                        let encoder = state.encoder.take().expect("one timed join");
                        let started = Instant::now();
                        state
                            .manager
                            .bench_join_route_reflector_peer(0, sender, encoder);
                        accumulated += started.elapsed();
                        // Include producer turns through End-of-RIB. Receiver
                        // inspection and fixture assertions stay outside the timer.
                        accumulated += finish_initial_table_join(&mut state, routes);
                    }
                    accumulated
                });
            },
        );
    }
    group.finish();
}

/// Joiners timed per `initial_table_group_join` iteration.
const GROUP_JOINERS: usize = 4;

/// Drain and acknowledge the initial pages from every joining receiver.
fn finish_group_joins(
    manager: &mut RibManager,
    receivers: &mut [mpsc::Receiver<OutboundRouteUpdate>],
    routes: usize,
) -> Duration {
    let mut progress = vec![(0, false); receivers.len()];
    let elapsed = manager.bench_finish_initial_replays(|| {
        for (rx, (rows, ended)) in receivers.iter_mut().zip(&mut progress) {
            while let Ok(update) = rx.try_recv() {
                assert!(!*ended, "unexpected output after End-of-RIB");
                *rows += update.announce.len();
                if !update.end_of_rib.is_empty() {
                    assert_eq!(*rows, routes, "every initial row precedes End-of-RIB");
                    assert_initial_eor(&update);
                    *ended = true;
                }
            }
        }
    });
    assert!(progress.iter().all(|&(_, ended)| ended));
    elapsed
}

/// `sources` eBGP sources each announcing the same `routes` prefixes (a
/// multi-homed table: one Loc-RIB best, `sources` Adj-RIB-In paths per
/// prefix) and one RR client already registered, so the group exists and
/// is converged before the timed joins.
fn build_group_join(sources: u8, routes: usize) -> RibManager {
    let (_tx, rx) = mpsc::channel::<RibUpdate>(16);
    let (_qtx, qrx) = mpsc::channel::<RibUpdate>(16);
    let mut manager = RibManager::new(
        rx,
        qrx,
        None,
        Some(Ipv4Addr::new(10, 255, 255, 255)),
        BgpMetrics::new(),
    );
    let base = policy_regroup_routes(routes);
    manager.bench_seed_loc_rib(
        (1..=sources)
            .flat_map(|source| {
                base.iter().map(move |route| Route {
                    peer: PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(192, 0, 2, source))),
                    ..route.clone()
                })
            })
            .collect(),
    );
    manager.bench_assert_empty_source_group(
        &(1..=sources)
            .map(|source| PeerId::from_ipv4(Ipv4Addr::new(192, 0, 2, source)))
            .collect::<Vec<_>>(),
    );
    let (sender, mut receiver) = mpsc::channel(2);
    manager.bench_join_route_reflector_peer(0, sender, fanout_bench_export_encoder());
    finish_group_joins(&mut manager, std::slice::from_mut(&mut receiver), routes);
    manager
}

/// `GROUP_JOINERS` RR clients joining one converged update group back to
/// back, each through production `PeerUp` registration and initial-table
/// replay. Timed as the sum of the joins; fixture construction, channel
/// allocation, encoder construction and receipt checks stay outside.
fn bench_initial_table_group_join(c: &mut Criterion) {
    let mut group = c.benchmark_group("initial_table_group_join");
    group.sample_size(10);
    for sources in [1u8, 8] {
        let routes = 65_536;
        group.bench_function(
            BenchmarkId::new(format!("{sources}_sources"), routes),
            |bench| {
                bench.iter_custom(|iterations| {
                    let mut accumulated = Duration::ZERO;
                    for _ in 0..iterations {
                        let mut manager = build_group_join(sources, routes);
                        let joiners: Vec<_> = (1..=GROUP_JOINERS)
                            .map(|index| {
                                let (sender, receiver) = mpsc::channel(2);
                                (index, sender, receiver, fanout_bench_export_encoder())
                            })
                            .collect();
                        let mut receivers = Vec::with_capacity(GROUP_JOINERS);
                        for (index, sender, mut receiver, encoder) in joiners {
                            let started = Instant::now();
                            manager.bench_join_route_reflector_peer(index, sender, encoder);
                            accumulated += started.elapsed();
                            accumulated += finish_group_joins(
                                &mut manager,
                                std::slice::from_mut(&mut receiver),
                                routes,
                            );
                            receivers.push(receiver);
                        }
                        manager.bench_assert_empty_source_group(
                            &(1..=sources)
                                .map(|source| PeerId::from_ipv4(Ipv4Addr::new(192, 0, 2, source)))
                                .collect::<Vec<_>>(),
                        );
                        let receipt = manager.bench_adj_rib_out_fanout_receipt();
                        assert_eq!(
                            receipt.update_groups, 2,
                            "joiners share the founder's group"
                        );
                        assert_eq!(
                            receipt.grouped_peers,
                            usize::from(sources) + 1 + GROUP_JOINERS
                        );
                        assert_eq!(receipt.ungrouped_peers, 0);
                    }
                    accumulated
                });
            },
        );
    }
    group.finish();
}

/// `joiners` RR clients reconnecting together against one converged update
/// group: each `PeerUp` defers behind the busy actor (untimed), then the timed
/// section completes the whole deferred-registration queue through the run
/// loop's production advance seam. Receipt checks stay outside the timer.
fn bench_initial_table_deferred_group_join(c: &mut Criterion) {
    let mut group = c.benchmark_group("initial_table_deferred_group_join");
    group.sample_size(10);
    let routes = 65_536;
    for joiners in [4usize, 16] {
        group.bench_function(
            BenchmarkId::new(format!("{joiners}_joiners"), routes),
            |bench| {
                bench.iter_custom(|iterations| {
                    let mut accumulated = Duration::ZERO;
                    for _ in 0..iterations {
                        let mut manager = build_group_join(1, routes);
                        let mut receivers = Vec::with_capacity(joiners);
                        let queued = (1..=joiners)
                            .map(|index| {
                                let (sender, receiver) = mpsc::channel(2);
                                receivers.push(receiver);
                                (index, sender, fanout_bench_export_encoder())
                            })
                            .collect();
                        manager.bench_defer_route_reflector_peers(queued);
                        for receiver in &mut receivers {
                            assert!(receiver.try_recv().is_err(), "joins must be deferred");
                        }
                        let started = Instant::now();
                        manager.bench_complete_deferred_registrations();
                        accumulated += started.elapsed();
                        accumulated += finish_group_joins(&mut manager, &mut receivers, routes);
                        manager.bench_assert_empty_source_group(&[PeerId::from_ipv4(
                            Ipv4Addr::new(192, 0, 2, 1),
                        )]);
                        let receipt = manager.bench_adj_rib_out_fanout_receipt();
                        assert_eq!(
                            receipt.update_groups, 2,
                            "joiners share the founder's group"
                        );
                        assert_eq!(receipt.grouped_peers, 1 + 1 + joiners);
                    }
                    accumulated
                });
            },
        );
    }
    group.finish();
}

#[derive(Clone, Copy)]
enum AddPathPolicy {
    PermitAll,
    DenyBest,
}

impl AddPathPolicy {
    const fn label(self) -> &'static str {
        match self {
            Self::PermitAll => "permit_all",
            Self::DenyBest => "deny_best",
        }
    }

    const fn first_eligible_index(self) -> usize {
        match self {
            Self::PermitAll => 0,
            Self::DenyBest => 1,
        }
    }
}

struct AddPathStagingState {
    manager: RibManager,
    receiver: mpsc::Receiver<OutboundRouteUpdate>,
    candidates: usize,
    send_max: u32,
    policy: AddPathPolicy,
    med: u32,
}

fn build_add_path_staging(
    candidates: usize,
    send_max: u32,
    policy: AddPathPolicy,
) -> AddPathStagingState {
    let (_tx, rx) = mpsc::channel::<RibUpdate>(16);
    let (_qtx, qrx) = mpsc::channel::<RibUpdate>(16);
    let mut manager = RibManager::new(
        rx,
        qrx,
        None,
        Some(Ipv4Addr::new(10, 255, 255, 255)),
        BgpMetrics::new(),
    );
    let best_local_pref =
        10_000 + u32::try_from(candidates).expect("benchmark candidate count fits u32");
    let export_policy = match policy {
        AddPathPolicy::PermitAll => None,
        AddPathPolicy::DenyBest => Some(deny_best_export_chain(best_local_pref)),
    };
    manager.bench_seed_loc_rib(
        (0..candidates)
            .map(|index| add_path_route(index, candidates, 40))
            .collect(),
    );
    let mut receiver = manager.bench_register_add_path_peer(
        export_policy.as_ref(),
        send_max,
        4,
        fanout_bench_add_path_export_encoder(),
    );
    let setup = receiver
        .try_recv()
        .expect("Add-Path setup must enqueue one route-bearing initial table");
    assert_add_path_envelope(&setup, candidates, send_max, policy, 40);
    let eor = receiver
        .try_recv()
        .expect("Add-Path setup inventory must be followed by one EoR");
    assert_add_path_eor(&eor);
    assert!(
        matches!(receiver.try_recv(), Err(mpsc::error::TryRecvError::Empty)),
        "Add-Path setup must leave a live channel with no residue"
    );
    manager.bench_assert_empty_source_group(
        &(0..candidates)
            .map(|index| PeerId::from_ipv4(add_path_source(index)))
            .collect::<Vec<_>>(),
    );
    assert_add_path_receipt(
        manager.bench_adj_rib_out_fanout_receipt(),
        candidates,
        send_max,
    );
    assert_eq!(
        manager.bench_unicast_candidate_count(add_path_prefix()),
        candidates,
        "setup must retain the complete reverse-index candidate inventory"
    );
    manager.bench_reset_adj_rib_out_fanout_receipt();
    AddPathStagingState {
        manager,
        receiver,
        candidates,
        send_max,
        policy,
        med: 40,
    }
}

fn add_path_prefix() -> Prefix {
    Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 7), 32))
}

fn assert_add_path_eor(update: &OutboundRouteUpdate) {
    assert!(update.announce.is_empty());
    assert!(update.unicast_withdrawals().next().is_none());
    assert_eq!(update.end_of_rib, vec![(Afi::Ipv4, Safi::Unicast)]);
    assert!(update.refresh_markers.is_empty());
    assert!(update.next_hop_override.is_empty());
    assert!(update.flowspec_announce.is_empty());
    assert!(update.flowspec_withdraw.is_empty());
    assert!(update.evpn_announce.is_empty());
    assert!(update.evpn_withdraw.is_empty());
    assert!(update.bgpls_announce.is_empty());
    assert!(update.bgpls_withdraw.is_empty());
    assert!(update.vpn_announce.is_empty());
    assert!(update.vpn_withdraw.is_empty());
    assert!(update.labeled_announce.is_empty());
    assert!(update.labeled_withdraw.is_empty());
    assert!(update.rtc_announce.is_empty());
    assert!(update.rtc_withdraw.is_empty());
    assert!(update.otc_blocked.is_empty());
    assert!(update.exact_export_snapshot.is_none());
    assert!(!update.request_refresh_all_negotiated);
}

fn assert_add_path_envelope(
    update: &OutboundRouteUpdate,
    candidates: usize,
    send_max: u32,
    policy: AddPathPolicy,
    med: u32,
) {
    let expected_count = usize::try_from(send_max).expect("send_max fits usize");
    assert_eq!(
        update.announce.len(),
        expected_count,
        "policy must run before the Add-Path cap"
    );
    assert!(update.unicast_withdrawals().next().is_none());
    assert_unicast_only_envelope(update);
    let expected_path_ids = (1..=send_max).collect::<Vec<_>>();
    assert_eq!(
        update
            .announce
            .iter()
            .map(|route| route.path_id)
            .collect::<Vec<_>>(),
        expected_path_ids,
        "eligible Add-Path candidates must receive compact path IDs"
    );
    let first = policy.first_eligible_index();
    let expected_local_prefs = (first..first + expected_count)
        .map(|index| {
            10_000 + u32::try_from(candidates - index).expect("benchmark candidate rank fits u32")
        })
        .collect::<Vec<_>>();
    assert_eq!(
        update
            .announce
            .iter()
            .map(Route::local_pref)
            .collect::<Vec<_>>(),
        expected_local_prefs,
        "the top eligible candidates must fill send_max in best-path order"
    );
    assert_eq!(
        update
            .announce
            .iter()
            .map(|route| route.peer)
            .collect::<Vec<_>>(),
        (first..first + expected_count)
            .map(|index| PeerId::from_addr(IpAddr::V4(add_path_source(index))))
            .collect::<Vec<_>>(),
        "the exact eligible source inventory must fill send_max"
    );
    assert!(
        update.announce.iter().all(|route| {
            route
                .attributes
                .iter()
                .any(|attribute| *attribute == PathAttribute::Med(med))
        }),
        "every measured pass must carry the alternating wire-visible MED"
    );
    let snapshot = update
        .exact_export_snapshot
        .as_ref()
        .expect("Add-Path envelope must retain the real transport snapshot");
    let evidence = fanout_bench_export_snapshot_evidence(snapshot.as_ref())
        .expect("Add-Path envelope must use the concrete transport snapshot");
    assert_ne!(evidence.owner_id, 0);
    assert!(
        evidence.add_path_ipv4_unicast,
        "the transport encoder must have negotiated IPv4-unicast Add-Path send"
    );
    assert_eq!(
        evidence.max_message_len,
        usize::from(rustbgpd_wire::MAX_MESSAGE_LEN)
    );
}

fn assert_add_path_receipt(receipt: AdjRibOutFanoutBenchReceipt, candidates: usize, send_max: u32) {
    let send_max = usize::try_from(send_max).expect("send_max fits usize");
    assert_eq!(receipt.update_groups, 1);
    assert_eq!(receipt.grouped_peers, candidates);
    assert_eq!(receipt.ungrouped_peers, 1);
    assert_eq!(receipt.dirty_peers, 0);
    assert_eq!(receipt.grouped_unicast_routes, 0);
    assert_eq!(
        receipt.private_unicast_routes, send_max,
        "Add-Path must retain a private per-peer inventory"
    );
    assert_eq!(receipt.exact_probe_batches, 1);
    assert_eq!(receipt.exact_probe_candidates, send_max);
    assert_eq!(receipt.exact_probe_nonzero_encoded_lengths, send_max);
    assert_eq!(receipt.successful_commits, 1);
    assert_eq!(receipt.successful_enqueues, 1);
    assert_eq!(receipt.first_peer_family_values[0], send_max as i64);
}

fn measure_add_path_staging(
    iterations: u64,
    candidates: usize,
    send_max: u32,
    policy: AddPathPolicy,
) -> Duration {
    let mut state = build_add_path_staging(candidates, send_max, policy);
    let mut accumulated = Duration::ZERO;
    for _ in 0..iterations {
        state.med = if state.med == 50 { 51 } else { 50 };
        let affected = state.manager.bench_prepare_multipath_replacement(
            (0..state.candidates)
                .map(|index| add_path_route(index, state.candidates, state.med))
                .collect(),
        );
        assert_eq!(affected.len(), 1);
        assert_eq!(
            state
                .manager
                .bench_unicast_candidate_count(add_path_prefix()),
            state.candidates,
            "replacement must retain the complete reverse-index candidate inventory"
        );
        state.manager.bench_reset_adj_rib_out_fanout_receipt();
        assert_eq!(
            state
                .manager
                .bench_unicast_candidate_count(add_path_prefix()),
            state.candidates,
            "the timed distribution must start with the exact candidate inventory"
        );
        let started = Instant::now();
        state.manager.bench_distribute(&affected);
        accumulated += started.elapsed();
        assert_add_path_receipt(
            state.manager.bench_adj_rib_out_fanout_receipt(),
            state.candidates,
            state.send_max,
        );
        let update = state
            .receiver
            .try_recv()
            .expect("measured Add-Path pass must enqueue one envelope");
        assert_add_path_envelope(
            &update,
            state.candidates,
            state.send_max,
            state.policy,
            state.med,
        );
        assert!(
            matches!(
                state.receiver.try_recv(),
                Err(mpsc::error::TryRecvError::Empty)
            ),
            "draining the measured envelope must leave a live channel with no residue"
        );
    }
    accumulated
}

fn bench_add_path_export_staging(c: &mut Criterion) {
    let mut group = c.benchmark_group("add_path_export_staging");
    for policy in [AddPathPolicy::PermitAll, AddPathPolicy::DenyBest] {
        for &candidates in &ADD_PATH_CANDIDATE_COUNTS {
            for &send_max in &ADD_PATH_SEND_MAXES {
                let parameter = format!("{candidates}/send_max_{send_max}");
                group.bench_with_input(
                    BenchmarkId::new(policy.label(), parameter),
                    &(candidates, send_max),
                    |bench, &(candidates, send_max)| {
                        bench.iter_custom(|iterations| {
                            measure_add_path_staging(iterations, candidates, send_max, policy)
                        });
                    },
                );
            }
        }
    }
    group.finish();
}

type PolicyRegroupState = (
    RibManager,
    Vec<mpsc::Receiver<OutboundRouteUpdate>>,
    PolicyChain,
);

fn assert_shared_transition_receipt(
    fast: bool,
    receipt: &PolicyTransitionBenchReceipt,
    routes: usize,
    peers: usize,
) {
    assert_eq!(
        fast,
        peers > 1,
        "only multi-peer fixtures are eligible for the clean shared transition"
    );
    if fast {
        assert_eq!(receipt.plan_builds, 1, "one shared plan per transition");
        assert_eq!(
            receipt.full_exact_probes, routes,
            "one full exact probe per route"
        );
        assert_eq!(
            receipt.route_shell_materializations, routes,
            "one route-shell materialization per route"
        );
        assert_eq!(
            receipt.authoritative_peer_applies, 0,
            "the clean shared transition must not use per-peer fallback"
        );
    } else {
        assert_eq!(
            receipt.plan_builds, 0,
            "fallback must not build a shared plan"
        );
        assert_eq!(
            receipt.full_exact_probes, 0,
            "fallback must not run a shared exact probe"
        );
        assert_eq!(
            receipt.route_shell_materializations, 0,
            "fallback must not materialize shared route shells"
        );
        assert_eq!(
            receipt.authoritative_peer_applies, 1,
            "the one-peer fixture must use one authoritative apply"
        );
    }
}

fn build_policy_regroup(routes: usize, peers: usize) -> PolicyRegroupState {
    let (_tx, rx) = mpsc::channel::<RibUpdate>(16);
    let (_qtx, qrx) = mpsc::channel::<RibUpdate>(16);
    let mut manager = RibManager::new(
        rx,
        qrx,
        None,
        Some(Ipv4Addr::new(10, 255, 255, 255)),
        BgpMetrics::new(),
    );
    let old_policy = community_export_chain(0xFDE8_0001);
    let mut receivers = manager.bench_register_peers(
        peers,
        Some(&old_policy),
        true,
        4,
        fanout_bench_export_encoder,
    );
    let seeded = policy_regroup_routes(routes);
    let changed = seeded
        .iter()
        .map(|route| route.prefix)
        .collect::<HashSet<_>>();
    manager.bench_seed_loc_rib(seeded);
    manager.bench_distribute(&changed);
    for receiver in &mut receivers {
        while receiver.try_recv().is_ok() {}
    }
    (manager, receivers, community_export_chain(0xFDE8_0002))
}

fn build_ixp_policy_regroup(
    routes: usize,
    peers: usize,
    distinct_remote_asns: bool,
) -> PolicyRegroupState {
    let (_tx, rx) = mpsc::channel::<RibUpdate>(16);
    let (_qtx, qrx) = mpsc::channel::<RibUpdate>(16);
    let mut manager = RibManager::new(rx, qrx, None, None, BgpMetrics::new());
    let old_policy = community_export_chain(0xFDE8_0001);
    let remote_asns = route_server_remote_asns(peers, distinct_remote_asns);
    let mut receivers = manager.bench_register_route_server_peers(
        &remote_asns,
        Some(&old_policy),
        4,
        fanout_bench_route_server_export_encoder,
    );
    let seeded = policy_regroup_routes(routes);
    let changed = seeded
        .iter()
        .map(|route| route.prefix)
        .collect::<HashSet<_>>();
    manager.bench_seed_loc_rib(seeded);
    manager.bench_distribute(&changed);
    for receiver in &mut receivers {
        while receiver.try_recv().is_ok() {}
    }
    (manager, receivers, community_export_chain(0xFDE8_0002))
}

fn bench_ixp_policy_regroup_resync(c: &mut Criterion) {
    let mut group = c.benchmark_group("ixp_policy_regroup_resync");
    group.sample_size(10);
    let mut peer_counts = vec![64usize];
    if std::env::var_os("RUSTBGPD_IXP_LARGE_RECEIPT").is_some() {
        peer_counts.push(700);
    }
    for peers in peer_counts {
        for (shape, distinct) in [
            ("homogeneous_remote_asn", false),
            ("distinct_remote_asns", true),
        ] {
            let parameter = format!("{shape}/4096/{peers}");
            group.bench_with_input(
                BenchmarkId::new("shared_plan", &parameter),
                &(peers, distinct),
                |bench, &(peers, distinct)| {
                    bench.iter_batched_ref(
                        || build_ixp_policy_regroup(4_096, peers, distinct),
                        |(manager, _receivers, next)| {
                            let fast = manager.bench_replace_export_policy_cohort(peers, next);
                            let receipt = manager.bench_policy_transition_receipt();
                            assert_shared_transition_receipt(fast, &receipt, 4_096, peers);
                            std::hint::black_box((fast, receipt))
                        },
                        BatchSize::PerIteration,
                    );
                },
            );
        }
    }
    group.finish();
}

fn bench_policy_regroup_resync(c: &mut Criterion) {
    let mut group = c.benchmark_group("policy_regroup_resync");
    group.sample_size(10);
    for routes in [4_096usize, 65_536] {
        for peers in [1usize, 8, 64] {
            let parameter = format!("{routes}/{peers}");
            group.bench_with_input(
                BenchmarkId::new("shared_plan", &parameter),
                &(routes, peers),
                |bench, &(routes, peers)| {
                    bench.iter_batched_ref(
                        || build_policy_regroup(routes, peers),
                        |(manager, _receivers, next)| {
                            let fast = manager.bench_replace_export_policy_cohort(peers, next);
                            let receipt = manager.bench_policy_transition_receipt();
                            assert_shared_transition_receipt(fast, &receipt, routes, peers);
                            std::hint::black_box((fast, receipt))
                        },
                        BatchSize::PerIteration,
                    );
                },
            );
            group.bench_with_input(
                BenchmarkId::new("forced_per_peer", &parameter),
                &(routes, peers),
                |bench, &(routes, peers)| {
                    bench.iter_batched_ref(
                        || build_policy_regroup(routes, peers),
                        |(manager, _receivers, next)| {
                            manager.bench_replace_export_policy_per_peer(peers, next);
                        },
                        BatchSize::PerIteration,
                    );
                },
            );
        }
    }
    if std::env::var_os("RUSTBGPD_POLICY_TRANSITION_LARGE_RECEIPT").is_some() {
        let routes = 4_096usize;
        let peers = 700usize;
        group.bench_function("shared_plan/4096/700", |bench| {
            bench.iter_batched_ref(
                || build_policy_regroup(routes, peers),
                |(manager, _receivers, next)| {
                    let fast = manager.bench_replace_export_policy_cohort(peers, next);
                    let receipt = manager.bench_policy_transition_receipt();
                    assert_shared_transition_receipt(fast, &receipt, routes, peers);
                    std::hint::black_box((fast, receipt))
                },
                BatchSize::PerIteration,
            );
        });
    }
    group.finish();
}

fn assert_exact_probe_results(
    results: &[Result<rustbgpd_rib::ExactExportResult, rustbgpd_rib::ExactExportError>],
    expected: usize,
) {
    assert_eq!(results.len(), expected, "probe cardinality must be exact");
    for result in results {
        let result = result.as_ref().expect("every MP export probe must succeed");
        assert!(
            result.encoded_len > 19,
            "MP UPDATE must have a nonempty body"
        );
        assert!(result.encoded_len <= result.max_len);
    }
}

fn bench_mp_exact_export_probe(c: &mut Criterion) {
    let encoder = fanout_bench_export_encoder();
    let snapshot = encoder.snapshot();
    let shared_attributes = AttrSet::new(typical_attributes());
    let same_shape_routes = (0..64)
        .map(|index| mp_route(index, 64, Arc::clone(&shared_attributes)))
        .collect::<Vec<_>>();
    let distinct_shape_routes = (0..64)
        .map(|index| mp_route(index, 64, AttrSet::new(typical_attributes())))
        .collect::<Vec<_>>();
    let rich_routes = (0..50)
        .map(|index| mp_route(index, 64, rich_mp_attributes(index)))
        .collect::<Vec<_>>();
    let same_shape_one = [ExactExportCandidate::Unicast {
        route: &same_shape_routes[0],
        next_hop_override: None,
    }];
    let same_shape_many = same_shape_routes
        .iter()
        .map(|route| ExactExportCandidate::Unicast {
            route,
            next_hop_override: None,
        })
        .collect::<Vec<_>>();
    let distinct_shape_many = distinct_shape_routes
        .iter()
        .map(|route| ExactExportCandidate::Unicast {
            route,
            next_hop_override: None,
        })
        .collect::<Vec<_>>();
    let rich_candidates = rich_routes
        .iter()
        .map(|route| ExactExportCandidate::Unicast {
            route,
            next_hop_override: None,
        })
        .collect::<Vec<_>>();

    assert_exact_probe_results(&snapshot.probe_announcements(&same_shape_one), 1);
    assert_exact_probe_results(&snapshot.probe_announcements(&same_shape_many), 64);
    assert_exact_probe_results(&snapshot.probe_announcements(&distinct_shape_many), 64);
    let rich_setup = rich_candidates
        .iter()
        .map(|candidate| snapshot.probe_announcement(*candidate))
        .collect::<Vec<_>>();
    assert_exact_probe_results(&rich_setup, 50);

    let mut group = c.benchmark_group("mp_exact_export_probe");
    group.bench_function("same_shape/1", |bench| {
        bench.iter(|| {
            std::hint::black_box(
                snapshot.probe_announcements(std::hint::black_box(&same_shape_one)),
            )
        });
    });
    group.bench_function("same_shape/64", |bench| {
        bench.iter(|| {
            std::hint::black_box(
                snapshot.probe_announcements(std::hint::black_box(&same_shape_many)),
            )
        });
    });
    group.bench_function("distinct_shape/64", |bench| {
        bench.iter(|| {
            std::hint::black_box(
                snapshot.probe_announcements(std::hint::black_box(&distinct_shape_many)),
            )
        });
    });
    group.bench_function("rich_scalar/50", |bench| {
        bench.iter(|| {
            for candidate in &rich_candidates {
                let _ = std::hint::black_box(
                    snapshot.probe_announcement(std::hint::black_box(*candidate)),
                );
            }
        });
    });
    group.finish();
}

/// Route-server fleets for the queued small-message announcement measurement.
const QUEUED_ANNOUNCE_PEER_COUNTS: [usize; 2] = [256, 1_000];
/// Primary-channel capacity for the queued-announcement fixture: one
/// measured input of `CHANGED` one-prefix messages fits without blocking.
const QUEUED_ANNOUNCE_PRIMARY_CAP: usize = 2 * CHANGED;

#[derive(Clone, Copy)]
enum QueuedAnnounceFleet {
    /// One plain homogeneous update group.
    Plain,
    /// One grouped per-client-best route-server group, the rendered
    /// route-server default.
    PerClientBest,
    /// The per-client-best group with two sources alternately displacing
    /// each other's best path.
    MultiSource,
}

impl QueuedAnnounceFleet {
    const ALL: [Self; 3] = [Self::Plain, Self::PerClientBest, Self::MultiSource];

    const fn label(self) -> &'static str {
        match self {
            Self::Plain => "plain",
            Self::PerClientBest => "per_client_best",
            Self::MultiSource => "multi_source",
        }
    }
}

#[derive(Clone, Copy)]
enum QueuedAnnouncePacking {
    /// Each source's share of the input in one `RoutesReceived`.
    Packed,
    /// One prefix per `RoutesReceived`, every message queued before the drain.
    OnePerMessage,
}

impl QueuedAnnouncePacking {
    const fn label(self) -> &'static str {
        match self {
            Self::Packed => "packed",
            Self::OnePerMessage => "one_per_message",
        }
    }
}

const QUEUED_SOURCE_A: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 1);
const QUEUED_SOURCE_B: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 2);

fn queued_route(prefix: Prefix, source: Ipv4Addr, med: u32) -> Route {
    let mut route = make_route_with_med(prefix, med);
    route.peer = PeerId::from_addr(IpAddr::V4(source));
    route.peer_router_id = source;
    route
}

/// One `RoutesReceived` message: `(source, announced, withdrawn)`.
type QueuedMessage = (Ipv4Addr, Vec<Route>, Vec<(Prefix, u32)>);

struct QueuedAnnounceState {
    manager: RibManager,
    tx: mpsc::Sender<RibUpdate>,
    receivers: Vec<mpsc::Receiver<OutboundRouteUpdate>>,
    fleet: QueuedAnnounceFleet,
    prefixes: Vec<Prefix>,
}

fn queue_messages(tx: &mpsc::Sender<RibUpdate>, messages: Vec<QueuedMessage>) {
    for (source, announced, withdrawn) in messages {
        tx.try_send(RibUpdate::RoutesReceived {
            peer: PeerId::from_addr(IpAddr::V4(source)),
            session_id: 0,
            announced,
            withdrawn,
            flowspec_announced: Vec::new(),
            flowspec_withdrawn: Vec::new(),
            evpn_announced: Vec::new(),
            evpn_withdrawn: Vec::new(),
            validated_with: None,
        })
        .expect("queued-announcement input fits the primary channel");
    }
}

/// Fold every queued envelope into each member's advertised view and return
/// the envelope count observed at the first member.
fn fold_queued_envelopes(
    receivers: &mut [mpsc::Receiver<OutboundRouteUpdate>],
    expected: &HashMap<Prefix, u32>,
) -> usize {
    let mut first_member_envelopes = 0;
    for (index, receiver) in receivers.iter_mut().enumerate() {
        let mut advertised = HashMap::new();
        let mut envelopes = 0;
        while let Ok(update) = receiver.try_recv() {
            envelopes += 1;
            assert_unicast_only_envelope(&update);
            for (prefix, _) in update.unicast_withdrawals() {
                advertised.remove(prefix);
            }
            for route in update.announce.iter() {
                advertised.insert(route.prefix, route_med(route));
            }
        }
        assert!(
            envelopes > 0,
            "every member must receive the measured input"
        );
        assert!(
            envelopes <= CHANGED,
            "at most one envelope per input message"
        );
        if index == 0 {
            first_member_envelopes = envelopes;
        }
        // Withdraw-then-reannounce folding: a member's view of every
        // measured prefix must end on the expected MED.
        for (prefix, med) in expected {
            assert_eq!(
                advertised.get(prefix),
                Some(med),
                "member {index} must end on the expected best for {prefix}"
            );
        }
    }
    first_member_envelopes
}

fn drain_queued_restore(receivers: &mut [mpsc::Receiver<OutboundRouteUpdate>]) {
    for receiver in receivers {
        while receiver.try_recv().is_ok() {}
    }
}

fn build_queued_announce(peers: usize, fleet: QueuedAnnounceFleet) -> QueuedAnnounceState {
    let (tx, rx) = mpsc::channel::<RibUpdate>(QUEUED_ANNOUNCE_PRIMARY_CAP);
    let (_qtx, qrx) = mpsc::channel::<RibUpdate>(16);
    let mut manager = RibManager::new(rx, qrx, None, None, BgpMetrics::new());
    let receivers = manager.bench_register_unicast_route_server_peers(
        peers,
        &[(Afi::Ipv4, Safi::Unicast)],
        !matches!(fleet, QueuedAnnounceFleet::Plain),
        CHANNEL_CAP,
        fanout_bench_route_server_export_encoder,
    );
    manager.bench_register_restarted_source(PeerId::from_ipv4(QUEUED_SOURCE_A));
    if matches!(fleet, QueuedAnnounceFleet::MultiSource) {
        manager.bench_register_restarted_source(PeerId::from_ipv4(QUEUED_SOURCE_B));
    }
    let mut state = QueuedAnnounceState {
        manager,
        tx,
        receivers,
        fleet,
        prefixes: changed_prefixes(),
    };
    queued_announce_restore(&mut state);
    let sources = if matches!(fleet, QueuedAnnounceFleet::MultiSource) {
        vec![
            PeerId::from_ipv4(QUEUED_SOURCE_A),
            PeerId::from_ipv4(QUEUED_SOURCE_B),
        ]
    } else {
        vec![PeerId::from_ipv4(QUEUED_SOURCE_A)]
    };
    state.manager.bench_assert_empty_source_group(&sources);
    let receipt = state.manager.bench_adj_rib_out_fanout_receipt();
    assert_eq!(
        receipt.update_groups, 2,
        "one exporter group beside the empty ingress group"
    );
    assert_eq!(receipt.grouped_peers, peers + sources.len());
    assert_eq!(receipt.ungrouped_peers, 0);
    state
}

/// Return the fixture to its pre-measurement table outside timing: no
/// measured prefix for the single-source fleets, source A best (MED 50) over
/// source B (MED 60) for the multi-source fleet.
fn queued_announce_restore(state: &mut QueuedAnnounceState) {
    let all = |source, med| -> Vec<Route> {
        state
            .prefixes
            .iter()
            .map(|&prefix| queued_route(prefix, source, med))
            .collect()
    };
    let messages = match state.fleet {
        QueuedAnnounceFleet::Plain | QueuedAnnounceFleet::PerClientBest => vec![(
            QUEUED_SOURCE_A,
            Vec::new(),
            state.prefixes.iter().map(|&prefix| (prefix, 0)).collect(),
        )],
        QueuedAnnounceFleet::MultiSource => vec![
            (QUEUED_SOURCE_A, all(QUEUED_SOURCE_A, 50), Vec::new()),
            (QUEUED_SOURCE_B, all(QUEUED_SOURCE_B, 60), Vec::new()),
        ],
    };
    queue_messages(&state.tx, messages);
    state.manager.bench_drain_primary_updates();
    drain_queued_restore(&mut state.receivers);
}

/// Build the measured input and each member's expected final MED per prefix.
///
/// Single-source fleets announce every prefix from source A. The
/// multi-source fleet alternates: even prefixes are withdrawn by source A
/// (source B's MED-60 path becomes best), odd prefixes are re-announced by
/// source B at MED 40 (displacing source A).
fn queued_announce_input(
    state: &QueuedAnnounceState,
    packing: QueuedAnnouncePacking,
) -> (Vec<QueuedMessage>, HashMap<Prefix, u32>) {
    let mut per_prefix = Vec::with_capacity(CHANGED);
    let mut expected = HashMap::new();
    for (index, &prefix) in state.prefixes.iter().enumerate() {
        match state.fleet {
            QueuedAnnounceFleet::Plain | QueuedAnnounceFleet::PerClientBest => {
                per_prefix.push((
                    QUEUED_SOURCE_A,
                    vec![queued_route(prefix, QUEUED_SOURCE_A, 50)],
                    Vec::new(),
                ));
                expected.insert(prefix, 50);
            }
            QueuedAnnounceFleet::MultiSource if index % 2 == 0 => {
                per_prefix.push((QUEUED_SOURCE_A, Vec::new(), vec![(prefix, 0)]));
                expected.insert(prefix, 60);
            }
            QueuedAnnounceFleet::MultiSource => {
                per_prefix.push((
                    QUEUED_SOURCE_B,
                    vec![queued_route(prefix, QUEUED_SOURCE_B, 40)],
                    Vec::new(),
                ));
                expected.insert(prefix, 40);
            }
        }
    }
    let messages = match packing {
        QueuedAnnouncePacking::OnePerMessage => per_prefix,
        QueuedAnnouncePacking::Packed => {
            let mut packed: Vec<QueuedMessage> = Vec::new();
            for (source, announced, withdrawn) in per_prefix {
                if let Some(message) = packed.iter_mut().find(|message| message.0 == source) {
                    message.1.extend(announced);
                    message.2.extend(withdrawn);
                } else {
                    packed.push((source, announced, withdrawn));
                }
            }
            packed
        }
    };
    (messages, expected)
}

fn bench_queued_announce_fanout(c: &mut Criterion) {
    let mut group = c.benchmark_group("queued_announce_fanout");
    group.sample_size(10);
    for fleet in QueuedAnnounceFleet::ALL {
        for &peers in &QUEUED_ANNOUNCE_PEER_COUNTS {
            for packing in [
                QueuedAnnouncePacking::Packed,
                QueuedAnnouncePacking::OnePerMessage,
            ] {
                let id = BenchmarkId::new(
                    format!("{}/{}", fleet.label(), packing.label()),
                    format!("{CHANGED}/{peers}"),
                );
                let mut reported = false;
                group.bench_with_input(id, &peers, |bench, &peers| {
                    let mut state = build_queued_announce(peers, fleet);
                    bench.iter_custom(|iterations| {
                        let mut accumulated = Duration::ZERO;
                        for _ in 0..iterations {
                            let (messages, expected) = queued_announce_input(&state, packing);
                            let dispatches = messages.len();
                            queue_messages(&state.tx, messages);
                            state.manager.bench_reset_adj_rib_out_fanout_receipt();
                            let started = Instant::now();
                            state.manager.bench_drain_primary_updates();
                            accumulated += started.elapsed();
                            let receipt = state.manager.bench_adj_rib_out_fanout_receipt();
                            assert_eq!(receipt.routes_received_dispatches, dispatches);
                            assert_eq!(
                                receipt.dirty_peers, 0,
                                "dirty resync invalidates the shape"
                            );
                            let sources =
                                1 + usize::from(matches!(fleet, QueuedAnnounceFleet::MultiSource));
                            assert_eq!(receipt.grouped_peers, peers + sources);
                            let envelopes = fold_queued_envelopes(&mut state.receivers, &expected);
                            if !reported {
                                eprintln!(
                                    "queued_announce_fanout {}/{}/{peers}: {dispatches} messages, \
                                     {envelopes} envelopes per member",
                                    fleet.label(),
                                    packing.label(),
                                );
                                reported = true;
                            }
                            queued_announce_restore(&mut state);
                        }
                        accumulated
                    });
                });
            }
        }
    }
    group.finish();
}

/// Each of `GROUP_JOINERS` RR clients of one converged update group sends an
/// IPv4 unicast ROUTE-REFRESH, answered back to back through the production
/// dispatch. Timed as the sum of the responses; fixture construction, the
/// joins and receipt checks stay outside.
fn bench_route_refresh_group_member(c: &mut Criterion) {
    let mut group = c.benchmark_group("route_refresh_group_member");
    group.sample_size(10);
    for sources in [1u8, 8] {
        let routes = 65_536;
        group.bench_function(
            BenchmarkId::new(format!("{sources}_sources"), routes),
            |bench| {
                bench.iter_custom(|iterations| {
                    let mut accumulated = Duration::ZERO;
                    for _ in 0..iterations {
                        let mut manager = build_group_join(sources, routes);
                        let mut receivers: Vec<_> = (1..=GROUP_JOINERS)
                            .map(|index| {
                                let (sender, mut receiver) = mpsc::channel(2);
                                manager.bench_join_route_reflector_peer(
                                    index,
                                    sender,
                                    fanout_bench_export_encoder(),
                                );
                                finish_group_joins(
                                    &mut manager,
                                    std::slice::from_mut(&mut receiver),
                                    routes,
                                );
                                (index, receiver)
                            })
                            .collect();
                        // Every refreshed member must take the grouped refresh
                        // arm; an ungrouped member would time the full walk.
                        manager.bench_assert_empty_source_group(
                            &(1..=sources)
                                .map(|source| PeerId::from_ipv4(Ipv4Addr::new(192, 0, 2, source)))
                                .collect::<Vec<_>>(),
                        );
                        let receipt = manager.bench_adj_rib_out_fanout_receipt();
                        assert_eq!(
                            receipt.update_groups, 2,
                            "one exporter group beside the empty ingress group"
                        );
                        assert_eq!(
                            receipt.grouped_peers,
                            usize::from(sources) + 1 + GROUP_JOINERS
                        );
                        assert_eq!(
                            receipt.ungrouped_peers, 0,
                            "no refreshed member is ungrouped"
                        );
                        for (index, _) in &receivers {
                            let started = Instant::now();
                            manager.bench_route_refresh_joined_peer(*index);
                            accumulated += started.elapsed();
                        }
                        for (_, receiver) in &mut receivers {
                            let response = receiver.try_recv().expect("refresh response");
                            assert_eq!(response.announce.len(), routes);
                            assert_eq!(response.end_of_rib, vec![(Afi::Ipv4, Safi::Unicast)]);
                            assert_eq!(response.refresh_markers.len(), 2, "BoRR and EoRR");
                        }
                        assert_eq!(
                            manager.bench_adj_rib_out_fanout_receipt().update_groups,
                            2,
                            "refreshing members stay in the founder's group"
                        );
                    }
                    accumulated
                });
            },
        );
    }
    group.finish();
}

/// `GROUP_JOINERS` RR clients of one exporter group beside the empty ingress group go dirty together and
/// hold admitted-key proofs; timed is their full dirty resync: the
/// production resync timer, which enrolls each member's paced reconcile,
/// then every reconcile turn to completion. Fixture construction, the dirty
/// marks (proof capture), draining the writers and receipt checks stay
/// outside.
fn bench_grouped_dirty_resync(c: &mut Criterion) {
    let mut group = c.benchmark_group("grouped_dirty_resync");
    group.sample_size(10);
    let routes = 65_536;
    group.bench_function(BenchmarkId::new("proof_backed", routes), |bench| {
        bench.iter_custom(|iterations| {
            let mut accumulated = Duration::ZERO;
            for _ in 0..iterations {
                let mut manager = build_group_join(1, routes);
                let mut receivers: Vec<_> = (1..=GROUP_JOINERS)
                    .map(|index| {
                        let (sender, mut receiver) = mpsc::channel(2);
                        manager.bench_join_route_reflector_peer(
                            index,
                            sender,
                            fanout_bench_export_encoder(),
                        );
                        finish_group_joins(
                            &mut manager,
                            std::slice::from_mut(&mut receiver),
                            routes,
                        );
                        receiver
                    })
                    .collect();
                for index in 1..=GROUP_JOINERS {
                    assert!(manager.bench_mark_joined_peer_dirty(index));
                }
                let started = Instant::now();
                manager.bench_resync_dirty_peers();
                accumulated += started.elapsed();
                let mut rows = vec![0; receivers.len()];
                accumulated += manager.bench_finish_initial_replays(|| {
                    for (receiver, rows) in receivers.iter_mut().zip(&mut rows) {
                        while let Ok(response) = receiver.try_recv() {
                            assert!(response.unicast_withdrawals().next().is_none());
                            assert!(
                                response.end_of_rib.is_empty(),
                                "a resync owes no End-of-RIB"
                            );
                            *rows += response.announce.len();
                        }
                    }
                });
                let held = manager.bench_resync_dirty_peers();
                assert_eq!(held, (0, 0), "every member syncs and releases its proof");
                assert!(rows.iter().all(|&rows| rows == routes), "{rows:?}");
            }
            accumulated
        });
    });
    group.finish();
}

criterion_group!(
    benches,
    bench_fanout,
    bench_private_single_best_fanout,
    bench_per_client_best_full_resync,
    bench_ixp_exact_export_fanout,
    bench_adj_rib_out_family_gauge,
    bench_grouped_withdrawal_fanout,
    bench_queued_announce_fanout,
    bench_grouped_policy_denial_fanout,
    bench_initial_table_peer_join,
    bench_initial_table_group_join,
    bench_initial_table_deferred_group_join,
    bench_route_refresh_group_member,
    bench_grouped_dirty_resync,
    bench_add_path_export_staging,
    bench_policy_regroup_resync,
    bench_ixp_policy_regroup_resync,
    bench_mp_exact_export_probe
);
criterion_main!(benches);
