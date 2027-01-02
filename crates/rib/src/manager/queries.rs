//! Read-only RIB query, export-explain, and snapshot handlers.

use crate::PeerId;
use std::collections::{BTreeSet, HashMap, HashSet, hash_map};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use rustbgpd_policy::PolicyChain;
use rustbgpd_wire::{Afi, AspaValidation, Prefix, RpkiValidation, Safi};
use tokio::sync::broadcast;
use tracing::debug;

use super::helpers::{LOCAL_PEER, prefix_family, unicast_deferral_exempt, unicast_route_family};
use super::{
    EVPN_ROUTE_EVENT_HISTORY_MAX_PAGE_SIZE, ROUTE_EVENT_HISTORY_CAPACITY,
    ROUTE_QUERY_MAX_PAGE_SIZE, RibManager, distribution, update_groups,
};
use crate::adj_rib_in::AdjRibIn;
use crate::adj_rib_out::AdjRibOut;
use crate::event::{RouteEvent, RouteEventType};
use crate::update::{
    BestPathCandidate, BestRoutesPage, DataplaneExactQueryError, DataplanePageError,
    DataplaneVersions, EvpnRoutePage, EvpnRouteQueryKey, ExactBestRoutes, ExactExportKey,
    ExactFibInstallCandidates, ExplainAdvertisedRoute, ExplainAdvertisedRouteError,
    ExplainBestPath, ExportDestination, FibInstallCandidatesPage, ImportRollbackTeardown,
    LocalRouteExports, MrtPeerEntry, MrtSnapshotChunk, MrtSnapshotCursor, MrtSnapshotData,
    MrtSnapshotPeer, MrtSnapshotPhase, NeighborRibSnapshot, NeighborRibSnapshotResponse,
    PeerRouteExport, RetainedRows, RibRowFilter, RouteExportCursor, RouteExportDisposition,
    RouteExportPage, RouteExportPageError, RouteExportVersion, RoutePage, RoutePageError,
    RoutePageVersion, RouteQueryFilter, RouteQueryKey, RouteQueryScope, UpdateGroupPeerComparison,
    VersionedPeerGroups, WarmMrtSnapshotBudget, WarmMrtSnapshotView, ordered_route_query,
    prefix_route_query_plan, route_query_key,
};

#[cfg(test)]
thread_local! {
    pub(super) static ROUTE_PAGE_ROWS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    pub(super) static VPN_EXPLAIN_ROWS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// The value of each field that all paths of a source agree on. The fields
/// are independent: one that differs for good must not freeze the other.
/// An outbound Add-Path rank is not a received path ID.
fn consensus<A: Copy + PartialEq, B: Copy + PartialEq>(
    mut paths: impl Iterator<Item = (A, B)>,
) -> (Option<A>, Option<B>) {
    let (mut a, mut b) = paths.next().unzip();
    while (a.is_some() || b.is_some())
        && let Some((next_a, next_b)) = paths.next()
    {
        a = a.filter(|&value| value == next_a);
        b = b.filter(|&value| value == next_b);
    }
    (a, b)
}

impl RibManager {
    fn has_client_best(&self, peer: PeerId) -> bool {
        self.peer_per_client_best.contains(&peer) || self.peer_orr_vantage.contains_key(&peer)
    }

    fn advertised_validation(
        &self,
        peer: PeerId,
        client_best: bool,
        row: &crate::Route,
    ) -> Option<(RpkiValidation, AspaValidation)> {
        let rib = self.ribs.get(&row.peer)?;
        if row.path_id == 0 {
            // Rank zero lost the received ID. A client-specific choice can
            // differ even when the same source supplied the Loc-RIB winner.
            // Keep a committed verdict unless the siblings agree on it.
            if !client_best
                && let Some(best) = self.loc_rib.get(&row.prefix).filter(|r| r.peer == row.peer)
            {
                return Some((best.validation_state, best.aspa_state));
            }
            let (rpki, aspa) = consensus(
                rib.iter_prefix(&row.prefix)
                    .map(|r| (r.validation_state, r.aspa_state)),
            );
            return Some((
                rpki.unwrap_or(row.validation_state),
                aspa.unwrap_or(row.aspa_state),
            ));
        }
        let out = self.adj_ribs_out.get(&peer)?;
        let id = if row.peer == LOCAL_PEER {
            out.local_export_source(&row.prefix, row.path_id)?.path_id
        } else {
            out.received_export_source(&row.prefix, row.path_id)
        };
        let source = rib.get(&row.prefix, id)?;
        Some((source.validation_state, source.aspa_state))
    }

    fn advertised_filter<'a>(
        &'a self,
        peer: PeerId,
        filter: &'a RouteQueryFilter,
    ) -> impl Fn(&crate::Route) -> bool + 'a {
        let client_best = self.has_client_best(peer);
        move |route| {
            if let Some(states) = self.advertised_validation(peer, client_best, route)
                && states != (route.validation_state, route.aspa_state)
            {
                let mut row = route.clone();
                (row.validation_state, row.aspa_state) = states;
                filter(&row)
            } else {
                filter(route)
            }
        }
    }
}

trait AdvertisedRow: Sized {
    fn refresh_live_fields(manager: &RibManager, peer: PeerId, rows: &mut [Self]);
}

// Only the index and NLRI identity differ between families. A sorted page
// keeps ranks for one source together: scan those input paths once per run,
// not once per rank. Single-path families need only an exact lookup.
macro_rules! advertised_row {
    ($ty:ident, |$rib:ident, $row:ident| $path:expr) => {
        advertised_row!($ty, |$rib, $row| ($path).into_iter(), |_, _| false);
    };
    ($ty:ident, |$rib:ident, $row:ident| $paths:expr, $same:expr) => {
        impl AdvertisedRow for crate::route::$ty {
            fn refresh_live_fields(manager: &RibManager, _peer: PeerId, rows: &mut [Self]) {
                let same_nlri: fn(&Self, &Self) -> bool = $same;
                for ranks in rows.chunk_by_mut(|a, b| a.peer == b.peer && same_nlri(a, b)) {
                    let $row = &ranks[0];
                    let Some($rib) = manager.ribs.get(&$row.peer) else {
                        continue;
                    };
                    let (stale, llgr_stale) = consensus(($paths).map(|path| {
                        (
                            path.is_stale,
                            path.is_llgr_stale() || path.attributes.summary().llgr_stale(),
                        )
                    }));
                    for rank in ranks {
                        rank.is_stale = stale.unwrap_or(rank.is_stale);
                        if let Some(llgr) = llgr_stale {
                            rank.set_llgr_stale(llgr);
                        }
                    }
                }
            }
        }
    };
}

impl AdvertisedRow for crate::route::Route {
    fn refresh_live_fields(manager: &RibManager, peer: PeerId, rows: &mut [Self]) {
        let client_best = manager.has_client_best(peer);
        for ranks in rows.chunk_by_mut(|a, b| a.peer == b.peer && a.prefix == b.prefix) {
            let first = &ranks[0];
            let Some(rib) = manager.ribs.get(&first.peer) else {
                continue;
            };
            let (stale, llgr_stale) = consensus(rib.iter_prefix(&first.prefix).map(|path| {
                (
                    path.is_stale,
                    path.status.is_llgr_stale() || path.attributes.summary().llgr_stale(),
                )
            }));
            for row in ranks {
                row.is_stale = stale.unwrap_or(row.is_stale);
                if let Some(llgr) = llgr_stale {
                    row.set_llgr_stale(llgr);
                }
                if let Some(states) = manager.advertised_validation(peer, client_best, row) {
                    (row.validation_state, row.aspa_state) = states;
                }
            }
        }
    }
}
advertised_row!(
    VpnRibRoute,
    |rib, row| rib.iter_vpn_for_nlri(&row.nlri.key()),
    |a, b| a.nlri.key() == b.nlri.key()
);
advertised_row!(
    LabeledRibRoute,
    |rib, row| rib.iter_labeled_for_prefix(&row.nlri.prefix),
    |a, b| a.nlri.prefix == b.nlri.prefix
);
advertised_row!(EvpnRibRoute, |rib, row| rib.get_evpn(&row.key()));
advertised_row!(FlowSpecRoute, |rib, row| rib.get_flowspec(&row.key()));
advertised_row!(BgpLsRibRoute, |rib, row| rib.get_bgpls(&row.key()));
advertised_row!(RtcRibRoute, |rib, row| rib.get_rtc(&row.key()));

/// Full-snapshot queries check cancellation at bounded work intervals instead
/// of adding a branch and clock read to every route on the normal path.
const FULL_SNAPSHOT_CANCELLATION_STRIDE: usize = 256;
pub(super) const DATAPLANE_PAGE_MAX_PREFIXES: usize = 1_000;
pub(super) const DATAPLANE_PAGE_MAX_NEXT_HOPS: usize = 8_192;
const DATAPLANE_PAGE_MAX_PATHS: u32 = 256;

fn srv6_ineligible_candidate(
    route: crate::route::Route,
    aspa_invalid_hop: Option<rustbgpd_rpki::AspaInvalidHop>,
) -> BestPathCandidate {
    BestPathCandidate {
        route,
        aspa_invalid_hop,
        vs_best_reason: crate::best_path::BestPathReason::Srv6SidInvalid,
        vs_best_ordering: std::cmp::Ordering::Greater,
        advertised_path_id: 0,
        vs_best_detail: crate::srv6::INVALID_DETAIL.to_string(),
        multipath: crate::best_path::MultipathEligibility::None,
    }
}

fn canceled_at_stride(completed: usize, canceled: &mut impl FnMut() -> bool) -> bool {
    completed.is_multiple_of(FULL_SNAPSHOT_CANCELLATION_STRIDE) && canceled()
}

fn dataplane_visit(completed: &mut usize, canceled: &mut impl FnMut() -> bool) -> bool {
    *completed = completed.saturating_add(1);
    (*completed).is_multiple_of(FULL_SNAPSHOT_CANCELLATION_STRIDE) && canceled()
}

fn collect_full_snapshot<'a, T: Clone + 'a>(
    capacity: usize,
    rows: impl Iterator<Item = &'a T>,
    canceled: &mut impl FnMut() -> bool,
) -> Option<Vec<T>> {
    if canceled() {
        return None;
    }

    let mut out = Vec::with_capacity(capacity);
    for (index, row) in rows.enumerate() {
        if index != 0 && canceled_at_stride(index, canceled) {
            return None;
        }
        out.push(row.clone());
    }

    (!canceled()).then_some(out)
}

/// Copy the rows of one non-unicast Loc-RIB table that match the caller's
/// pushed-down predicate.
///
/// The listing RPCs over these families (EVPN, BGP-LS, VPN, labeled-unicast,
/// RT-Constrain, `FlowSpec`) all narrow their result afterwards. Evaluating
/// that predicate here means the RIB task clones only the rows the caller
/// keeps instead of materializing the whole family table and handing the API
/// a snapshot it immediately discards.
///
/// These tables are keyed maps with no ordered index, so this bounds the
/// copy, not the walk. Unicast listings resume through ordered indices via
/// `handle_query_routes_page_versioned` instead.
pub(super) fn filter_rows<'a, T: Clone + 'a>(
    rows: impl Iterator<Item = &'a T>,
    filter: Option<&RibRowFilter<T>>,
) -> Vec<T> {
    match filter {
        Some(matches) => rows.filter(|row| matches(row)).cloned().collect(),
        None => rows.cloned().collect(),
    }
}

/// [`filter_rows`] plus the reply, sharing the MRT snapshot chunk's
/// cancellation rule: an abandoned caller (dropped receiver — e.g. a canceled gRPC request
/// whose query was already queued behind other work) skips the copy entirely.
pub(super) fn send_filtered_rows<'a, T: Clone + 'a>(
    rows: impl Iterator<Item = &'a T>,
    filter: Option<&RibRowFilter<T>>,
    reply: tokio::sync::oneshot::Sender<Vec<T>>,
) {
    if reply.is_closed() {
        debug!("route listing canceled before materialization");
        return;
    }
    if reply.send(filter_rows(rows, filter)).is_err() {
        debug!("query caller dropped before receiving response");
    }
}

/// [`send_filtered_rows`] for an unpaged `FlowSpec` listing, pairing the
/// rows with the peer table of the same RIB turn.
pub(super) fn send_flowspec_rows<'a, T: Clone + 'a>(
    rows: impl Iterator<Item = &'a T>,
    filter: Option<&RibRowFilter<T>>,
    reply: tokio::sync::oneshot::Sender<crate::update::FlowSpecQueryRows<T>>,
) {
    if reply.is_closed() {
        debug!("route listing canceled before materialization");
        return;
    }
    let routes = filter_rows(until_canceled(rows, || reply.is_closed()), filter);
    let peer_scope = crate::PeerScope::capture();
    if reply
        .send(crate::update::FlowSpecQueryRows { routes, peer_scope })
        .is_err()
    {
        debug!("query caller dropped before receiving response");
    }
}

/// MRT snapshot chunks built on this thread, for the cancellation test.
#[cfg(test)]
pub(super) mod mrt_chunks_built {
    thread_local! {
        static BUILT: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
        static SLOTS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
        static ROWS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    }

    pub(super) fn record() {
        BUILT.with(|count| count.set(count.get() + 1));
    }

    pub(super) fn record_slot() {
        SLOTS.with(|count| count.set(count.get() + 1));
    }

    pub(super) fn record_row() {
        ROWS.with(|count| count.set(count.get() + 1));
    }

    pub(crate) fn take_slots() -> usize {
        SLOTS.with(|count| count.replace(0))
    }

    pub(crate) fn take_rows() -> usize {
        ROWS.with(|count| count.replace(0))
    }

    /// The chunks built since the last call.
    pub(crate) fn take() -> usize {
        BUILT.with(|count| count.replace(0))
    }
}

fn materialize_neighbor_rib_snapshot(
    peers: Vec<PeerId>,
    comparison: Option<(PeerId, PeerId)>,
    include_retained: RetainedRows,
    retained_candidates: BTreeSet<PeerId>,
    mut is_canceled: impl FnMut() -> bool,
    mut build_row: impl FnMut(PeerId) -> NeighborRibSnapshot,
    build_comparison: impl FnOnce(PeerId, PeerId) -> UpdateGroupPeerComparison,
) -> Option<NeighborRibSnapshotResponse> {
    let peer_scope = crate::PeerScope::capture();
    let requested: HashSet<PeerId> = if retained_candidates.is_empty() {
        HashSet::new()
    } else {
        peers.iter().copied().collect()
    };
    let mut snapshots = Vec::with_capacity(peers.len());
    for peer in peers {
        if is_canceled() {
            return None;
        }
        snapshots.push(build_row(peer));
    }
    let mut retained = Vec::new();
    for peer in retained_candidates {
        if is_canceled() {
            return None;
        }
        let asked = match include_retained {
            RetainedRows::None => false,
            RetainedRows::All => true,
            RetainedRows::At(address) => peer_scope.addr(peer) == address,
        };
        if !asked || requested.contains(&peer) || peer.is_superseded() {
            continue;
        }
        let row = build_row(peer);
        if !row.gr_retention.is_empty() {
            retained.push(row);
        }
    }
    if is_canceled() {
        return None;
    }
    let comparison = comparison.map(|(primary, comparison)| build_comparison(primary, comparison));
    if is_canceled() {
        return None;
    }
    Some(NeighborRibSnapshotResponse {
        snapshots,
        comparison,
        retained,
        peer_scope,
    })
}

/// Answer one aggregate neighbor snapshot. `retained_candidates` are the
/// peers that may hold GR/LLGR retention, live or in a frozen view (empty
/// for [`RetainedRows::None`]). Those that `include_retained` asks for, that
/// the request does not name and that still retain something are returned as
/// `retained` rows. Either source can hold an identity whose address another
/// one has taken; it is left out here, once for both.
pub(super) fn send_neighbor_rib_snapshot(
    reply: tokio::sync::oneshot::Sender<NeighborRibSnapshotResponse>,
    peers: Vec<PeerId>,
    comparison: Option<(PeerId, PeerId)>,
    include_retained: RetainedRows,
    retained_candidates: BTreeSet<PeerId>,
    build_row: impl FnMut(PeerId) -> NeighborRibSnapshot,
    build_comparison: impl FnOnce(PeerId, PeerId) -> UpdateGroupPeerComparison,
) {
    let Some(snapshot) = materialize_neighbor_rib_snapshot(
        peers,
        comparison,
        include_retained,
        retained_candidates,
        || reply.is_closed(),
        build_row,
        build_comparison,
    ) else {
        debug!("neighbor RIB snapshot query canceled during materialization");
        return;
    };
    let _ = reply.send(snapshot);
}

/// Synthesized messages per RFC 9069 Loc-RIB dump chunk — the
/// per-request allocation bound of the resumable dump (the final chunk
/// additionally carries one End-of-RIB marker per streamed family).
pub(super) const BMP_DUMP_CHUNK_SIZE: usize = 256;
/// The `n` smallest keys strictly greater than `after`, ascending,
/// selected in one pass over an unordered key iterator with a max-heap
/// capped at `n` — the mutation-robust cursor step of the resumable
/// BMP VPN dumps. Every call walks all keys, so ask for a large page.
/// Returns fewer than `n` keys iff the walk past `after` is exhausted.
/// The `n` smallest export destinations strictly after `after`, ascending,
/// holding at most `n` at any time. A destination listed both as a
/// registered session and as a managed peer (same address and scope) is kept
/// once, as registered. Unregistered orders immediately before registered
/// for one destination, so the two forms always fall on the same side of the
/// cut: the selection holds the registered form or neither.
fn smallest_destinations_after(
    candidates: impl Iterator<Item = ExportCandidate>,
    after: Option<&ExportCandidate>,
    n: usize,
) -> Vec<ExportCandidate> {
    let mut kept = std::collections::BTreeSet::new();
    for candidate in candidates {
        if after.is_some_and(|after| candidate <= *after) {
            continue;
        }
        // Equality ignores the handle, so any `Some` names the registered form.
        let registered_form = ExportCandidate {
            peer: Some(PeerId::LOCAL),
            ..candidate.clone()
        };
        if candidate.peer.is_some() {
            kept.remove(&ExportCandidate {
                peer: None,
                ..candidate.clone()
            });
        } else if kept.contains(&registered_form) {
            continue;
        }
        kept.insert(candidate);
        if kept.len() > n {
            kept.pop_last();
        }
        #[cfg(test)]
        EXPORT_SELECTION_HIGH_WATER.set(EXPORT_SELECTION_HIGH_WATER.get().max(kept.len()));
    }
    kept.into_iter().collect()
}

const BMP_VPN_KEY_PAGE: usize = crate::loc_rib::PAGE_CANDIDATE_BUDGET;

/// Take up to `max` VPN keys from the cursor page, refilling it with one
/// bounded pass over the table only when the previous page is used up.
fn next_vpn_dump_keys<K: Ord + Copy>(
    page: &mut Option<rustbgpd_bmp::BmpVpnKeyPage<K>>,
    max: usize,
    belongs: impl Fn(&K) -> bool,
    collect: impl FnOnce(Option<&K>) -> Vec<K>,
) -> Vec<K> {
    let need = match page {
        None => true,
        Some(page) => page.keys.is_empty() && page.more,
    };
    if need {
        let after = page.as_ref().and_then(|page| page.after);
        let keys = collect(after.as_ref());
        let more = keys.len() == BMP_VPN_KEY_PAGE;
        let after = keys.last().copied().or(after);
        #[cfg(test)]
        crate::manager::grouped_move_work::count("vpn key page passes", 1);
        *page = Some(rustbgpd_bmp::BmpVpnKeyPage { keys, after, more });
    }
    let Some(page) = page.as_mut() else {
        return Vec::new();
    };
    let take = page
        .keys
        .iter()
        .take_while(|&key| belongs(key))
        .take(max)
        .count();
    page.keys.drain(..take).collect()
}

fn smallest_keys_after<K: Ord>(
    keys: impl Iterator<Item = K>,
    after: Option<&K>,
    n: usize,
) -> Vec<K> {
    let mut heap = std::collections::BinaryHeap::with_capacity(n + 1);
    for key in keys {
        if after.is_some_and(|a| key <= *a) {
            continue;
        }
        if heap.len() < n {
            heap.push(key);
        } else if heap.peek().is_some_and(|top| key < *top) {
            heap.pop();
            heap.push(key);
        }
    }
    heap.into_sorted_vec()
}

// Count visits before filtering. A filter can reject every remaining row.
// Only use this with a dropped reply: the partial result must never escape.
fn until_canceled<T>(
    rows: impl Iterator<Item = T>,
    mut canceled: impl FnMut() -> bool,
) -> impl Iterator<Item = T> {
    rows.enumerate()
        .take_while(move |(index, _)| !canceled_at_stride(*index, &mut canceled))
        .map(|(_, row)| row)
}

/// One bounded page over an unordered route iterator: the filter-matching
/// routes with the `page_size` smallest identity keys strictly greater
/// than `after`, ascending, plus the scope's total matching count.
/// Single pass, O(page) allocation — the same mutation-robust cursor
/// step as [`smallest_keys_after`], carrying the routes alongside the
/// keys so no per-key re-lookup is needed. Cancellation discards the
/// partial total and heap without cloning a page.
pub(super) fn page_routes<'a, F: Fn(&crate::route::Route) -> bool + ?Sized>(
    routes: impl Iterator<Item = &'a crate::route::Route>,
    filter: Option<&F>,
    after: Option<RouteQueryKey>,
    page_size: usize,
    mut canceled: impl FnMut() -> bool,
) -> Option<RoutePage> {
    /// Max-heap entry ordered by identity key only.
    struct Entry<'a>(RouteQueryKey, &'a crate::route::Route);
    impl PartialEq for Entry<'_> {
        fn eq(&self, other: &Self) -> bool {
            self.0 == other.0
        }
    }
    impl Eq for Entry<'_> {}
    impl PartialOrd for Entry<'_> {
        fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
            Some(self.cmp(other))
        }
    }
    impl Ord for Entry<'_> {
        fn cmp(&self, other: &Self) -> std::cmp::Ordering {
            self.0.cmp(&other.0)
        }
    }

    let n = page_size.clamp(1, ROUTE_QUERY_MAX_PAGE_SIZE);
    let mut heap = std::collections::BinaryHeap::with_capacity(n + 1);
    let mut total: u64 = 0;
    // Matching routes strictly past the cursor — tells whether routes
    // remain beyond this page.
    let mut remaining: u64 = 0;
    for (index, route) in routes.enumerate() {
        if index != 0 && canceled_at_stride(index, &mut canceled) {
            return None;
        }
        #[cfg(test)]
        ROUTE_PAGE_ROWS.with(|rows| rows.set(rows.get() + 1));
        if let Some(filter) = filter
            && !filter(route)
        {
            continue;
        }
        total += 1;
        let key = route_query_key(route);
        if after.is_some_and(|a| key <= a) {
            continue;
        }
        remaining += 1;
        if heap.len() < n {
            heap.push(Entry(key, route));
        } else if heap.peek().is_some_and(|top| key < top.0) {
            heap.pop();
            heap.push(Entry(key, route));
        }
    }
    if canceled() {
        return None;
    }
    let routes: Vec<_> = heap
        .into_sorted_vec()
        .into_iter()
        .map(|entry| entry.1.clone())
        .collect();
    let has_more = remaining > routes.len() as u64;
    Some(RoutePage {
        releasing: [false; 2],
        peer_scope: crate::PeerScope::capture(),
        routes,
        total,
        has_more,
        version: RoutePageVersion::default(),
        injection: Vec::new(),
    })
}
/// Full unordered scope scan, O(page) retained references and clones.
///
/// The cursor step is a live walk, like the BMP Loc-RIB dump cursor: it
/// returns the smallest keys strictly after `after` in the table as it is
/// now. A row present for the whole walk appears exactly once, a row removed
/// mid-walk stops appearing, and a row added behind the cursor is missed.
/// Only `FlowSpec` fences its continuations on a version.
// shortcut: each page scans its scope; add an ordered index when these families need large-table reads.
#[expect(
    clippy::needless_pass_by_value,
    reason = "every family dispatch hands over its owned decoded cursor"
)]
fn page_family_rows<'a, T: Clone + 'a, K: Ord>(
    routes: impl Iterator<Item = &'a T>,
    filter: Option<&RibRowFilter<T>>,
    after: Option<K>,
    page_size: usize,
    key: impl Fn(&'a T) -> K,
) -> crate::update::RibRowsPage<T> {
    struct Entry<'a, K, T>(K, &'a T);
    impl<K: Ord, T> PartialEq for Entry<'_, K, T> {
        fn eq(&self, other: &Self) -> bool {
            self.0 == other.0
        }
    }
    impl<K: Ord, T> Eq for Entry<'_, K, T> {}
    impl<K: Ord, T> PartialOrd for Entry<'_, K, T> {
        fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
            Some(self.cmp(other))
        }
    }
    impl<K: Ord, T> Ord for Entry<'_, K, T> {
        fn cmp(&self, other: &Self) -> std::cmp::Ordering {
            self.0.cmp(&other.0)
        }
    }
    let n = page_size.clamp(1, ROUTE_QUERY_MAX_PAGE_SIZE);
    let mut heap = std::collections::BinaryHeap::with_capacity(n);
    let mut total = 0;
    let mut remaining = 0;
    for route in routes {
        if filter.is_some_and(|filter| !filter(route)) {
            continue;
        }
        total += 1;
        let key = key(route);
        if after.as_ref().is_some_and(|after| &key <= after) {
            continue;
        }
        remaining += 1;
        if heap.len() < n {
            heap.push(Entry(key, route));
        } else if heap.peek().is_some_and(|top| key < top.0) {
            heap.pop();
            heap.push(Entry(key, route));
        }
    }
    let routes: Vec<_> = heap
        .into_sorted_vec()
        .into_iter()
        .map(|entry| entry.1.clone())
        .collect();
    crate::update::RibRowsPage {
        peer_scope: crate::PeerScope::capture(),
        has_more: remaining > routes.len(),
        routes,
        total,
        version: RoutePageVersion::default(),
    }
}

type FlowSpecPageKeyRef<'a> = (
    u16,
    Option<[u8; 8]>,
    &'a rustbgpd_wire::FlowSpecRule,
    crate::update::PageSource,
    u32,
);

/// Borrowed page identity: no rule is cloned while a page scans its scope.
fn flowspec_page_key(route: &crate::route::FlowSpecRoute) -> FlowSpecPageKeyRef<'_> {
    (
        route.afi as u16,
        route.rd.map(|rd| rd.0),
        &route.rule,
        crate::update::PageSource::of(route.peer),
        route.path_id,
    )
}

fn flowspec_page_key_ref(key: &crate::update::FlowSpecRouteQueryKey) -> FlowSpecPageKeyRef<'_> {
    (key.0, key.1, &key.2, key.3, key.4)
}

fn page_evpn_routes<'a>(
    routes: impl Iterator<Item = &'a crate::route::EvpnRibRoute>,
    filter: Option<&RibRowFilter<crate::route::EvpnRibRoute>>,
    after: Option<EvpnRouteQueryKey>,
    page_size: usize,
) -> EvpnRoutePage {
    let page = page_family_rows(routes, filter, after, page_size, |r| {
        (r.key(), crate::update::PageSource::of(r.peer))
    });
    EvpnRoutePage {
        peer_scope: crate::PeerScope::capture(),
        routes: page.routes,
        total: page.total,
        has_more: page.has_more,
        version: page.version,
    }
}

/// One bounded page over rows yielded in order strictly after the cursor.
/// At most `page_size + 1` yielded rows are cloned: the extra row proves
/// `has_more` without restarting the ordered iterator. Callers whose iterator
/// applies member-local filters may inspect additional underlying index rows
/// before yielding those rows.
fn page_ordered_routes<'a>(
    routes: impl Iterator<Item = &'a crate::route::Route>,
    total: u64,
    page_size: usize,
) -> RoutePage {
    let n = page_size.clamp(1, ROUTE_QUERY_MAX_PAGE_SIZE);
    let mut routes: Vec<_> = routes.take(n + 1).cloned().collect();
    let has_more = routes.len() > n;
    routes.truncate(n);
    RoutePage {
        releasing: [false; 2],
        peer_scope: crate::PeerScope::capture(),
        routes,
        total,
        has_more,
        version: RoutePageVersion::default(),
        injection: Vec::new(),
    }
}

fn matches_ordered_family(route: &crate::route::Route, family: Option<Afi>) -> bool {
    family.is_none_or(|family| prefix_family(&route.prefix).0 == family)
}

fn ordered_family_routes<'a>(
    routes: impl Iterator<Item = &'a crate::route::Route>,
    family: Option<Afi>,
) -> impl Iterator<Item = &'a crate::route::Route> {
    routes
        .inspect(|_| {
            #[cfg(test)]
            ROUTE_PAGE_ROWS.with(|rows| rows.set(rows.get() + 1));
        })
        .skip_while(move |route| family == Some(Afi::Ipv6) && matches!(route.prefix, Prefix::V4(_)))
        .take_while(move |route| matches_ordered_family(route, family))
}

fn page_ordered_family<'a>(
    routes: impl Iterator<Item = &'a crate::route::Route>,
    family: Option<Afi>,
    total: u64,
    page_size: usize,
) -> RoutePage {
    page_ordered_routes(ordered_family_routes(routes, family), total, page_size)
}

/// Merge multiple individually ordered Adj-RIB-In iterators into one route
/// page. The heap retains one key per peer and the output retains at most one
/// page, so a Received(all) request is bounded by O(peers + page) rather than
/// the route-table size. With one source, the initial peek plus the lookahead
/// that proves `has_more` visits `page_size + 2` path-index entries per page
/// (102 visits for 100 rows).
fn page_merged_ordered_routes<'a, I>(
    mut iterators: Vec<I>,
    total: u64,
    page_size: usize,
) -> RoutePage
where
    I: Iterator<Item = &'a crate::route::Route>,
{
    use std::cmp::Reverse;
    use std::collections::BinaryHeap;

    let n = page_size.clamp(1, ROUTE_QUERY_MAX_PAGE_SIZE);
    let mut current = Vec::with_capacity(iterators.len());
    let mut heap = BinaryHeap::with_capacity(iterators.len());
    for (index, iterator) in iterators.iter_mut().enumerate() {
        let route = iterator.next();
        if let Some(route) = route {
            heap.push(Reverse((route_query_key(route), index)));
        }
        current.push(route);
    }

    let mut routes = Vec::with_capacity(n + 1);
    while routes.len() <= n {
        let Some(Reverse((_, index))) = heap.pop() else {
            break;
        };
        let route = current[index]
            .take()
            .expect("heap entry always owns one current route");
        routes.push(route.clone());
        let next = iterators[index].next();
        if let Some(route) = next {
            heap.push(Reverse((route_query_key(route), index)));
        }
        current[index] = next;
    }
    let has_more = routes.len() > n;
    routes.truncate(n);
    RoutePage {
        releasing: [false; 2],
        peer_scope: crate::PeerScope::capture(),
        routes,
        total,
        has_more,
        version: RoutePageVersion::default(),
        injection: Vec::new(),
    }
}

#[cfg(test)]
thread_local! {
    /// Test hook run once between a disposition page's version check and its
    /// row evaluation, to land a dataset refresh in that window.
    pub(in crate::manager) static BEFORE_EXPORT_ROWS: std::cell::Cell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::Cell::new(None) };
    /// Most destinations one disposition page's selection has held.
    pub(in crate::manager) static EXPORT_SELECTION_HIGH_WATER: std::cell::Cell<usize> =
        const { std::cell::Cell::new(0) };
}

impl RibManager {
    fn refresh_advertised_fields<R: AdvertisedRow>(&self, scope: RouteQueryScope, rows: &mut [R]) {
        if let RouteQueryScope::Advertised { peer } = scope {
            R::refresh_live_fields(self, peer, rows);
        }
    }

    /// Project only cross-family rows, from the action that belongs to the
    /// same admitted entry. Never rewrite shared rows or re-evaluate policy.
    fn advertised_next_hops(
        &self,
        peer: PeerId,
        rows: &mut [crate::Route],
        baseline: Option<&update_groups::RegroupBaseline>,
    ) {
        let mut profile = None;
        for row in rows {
            if !matches!(row.prefix, Prefix::V4(_)) || row.next_hop.is_ipv4() {
                continue;
            }
            let Some(snapshot) = profile.get_or_insert_with(|| {
                self.peer_export_encoders
                    .get(&peer)
                    .map(|encoder| encoder.snapshot())
            }) else {
                return;
            };
            let action = if let Some(baseline) = baseline {
                baseline.next_hop_overrides.get(&(row.prefix, row.path_id))
            } else if let Some(group) = self
                .grouped_member_of(peer)
                .and_then(|id| self.group_ribs.get(&id))
            {
                if let Some(frozen) = self.frozen_group_local_row(peer, &row.prefix) {
                    frozen.action.as_ref()
                } else {
                    group
                        .adv_entry_post_backstop_for(
                            peer,
                            &row.prefix,
                            row.path_id,
                            self.rs_control_context(peer),
                        )
                        .and_then(|entry| entry.nh)
                }
            } else {
                self.adj_ribs_out
                    .get(&peer)
                    .and_then(|rib| rib.next_hop_override(&row.prefix, row.path_id))
            };
            if let Some(hop) = snapshot.unicast_wire_next_hop(row, action) {
                row.next_hop = hop;
            }
        }
    }

    /// Visit cancellation at bounded intervals even when every row is filtered
    /// out. Only matching committed rows are cloned; no export re-evaluation.
    pub(super) fn collect_advertised_flowspec(
        &self,
        peer: PeerId,
        filter: Option<&RibRowFilter<crate::route::FlowSpecRoute>>,
        mut canceled: impl FnMut() -> bool,
    ) -> Option<Vec<crate::route::FlowSpecRoute>> {
        if canceled() {
            return None;
        }
        let mut rows = Vec::new();
        if let Some(rib) = self.adj_ribs_out.get(&peer) {
            for (visited, route) in rib.iter_flowspec().enumerate() {
                if visited != 0 && canceled_at_stride(visited, &mut canceled) {
                    return None;
                }
                if filter.is_none_or(|filter| filter(route)) {
                    let mut row = route.clone();
                    AdvertisedRow::refresh_live_fields(self, peer, std::slice::from_mut(&mut row));
                    rows.push(row);
                }
            }
        }
        (!canceled()).then_some(rows)
    }

    /// One bounded chunk of the RFC 9069 Loc-RIB table dump: synthesize
    /// at most [`BMP_DUMP_CHUNK_SIZE`] UPDATE PDUs (unicast bests, then
    /// VPN bests) resuming after `cursor`, and reply with the next
    /// resume position. The BMP dump forwarder drives the loop, so the
    /// full table is never materialized at once and every other RIB
    /// command interleaves between chunk requests.
    ///
    /// Cursor semantics: unicast chunks consume the keys of one part of the
    /// table at a time ([`LocRib::prefix_part`](crate::loc_rib::LocRib::prefix_part));
    /// VPN chunks consume a sorted key
    /// page collected once per 16,384 keys over the unordered Loc-RIB map. That makes the cursor
    /// robust to mutations between chunks — a route that survives the
    /// dump is emitted exactly once, a removed route simply stops
    /// matching, and any route installed after the monotonic `started_at`
    /// instant (behind *or ahead of* the cursor) reaches the collector only
    /// via the live stream, which the BMP manager holds back while it forwards
    /// a chunk, so no change can precede an older row of its route.
    /// Unicast hands over to VPN, and VPN closes the dump with one
    /// End-of-RIB per streamed family.
    // Unicast reads each key once per dump. VPN amortizes its scan over
    // 64 chunks through the cursor page, so per-chunk allocation stays bounded.
    pub(super) fn handle_query_bmp_loc_rib_dump(
        &self,
        cursor: Option<rustbgpd_bmp::BmpDumpCursor>,
        started_at: std::time::Instant,
        reply: tokio::sync::oneshot::Sender<rustbgpd_bmp::BmpDumpChunk>,
    ) {
        use crate::bmp_sync;
        use rustbgpd_bmp::BmpDumpCursor as Cursor;
        let clocks = crate::loc_rib::read_clocks();
        let now = clocks.1;
        // Dump entries carry the Path Marking status bits (Best +
        // stale flags) but no reason code — deriving one would mean a
        // full best-path re-comparison per prefix; live emissions
        // attach it where the comparison already ran.
        let mut messages: Vec<(
            bytes::Bytes,
            std::time::SystemTime,
            Option<rustbgpd_bmp::BmpPathStatus>,
        )> = Vec::with_capacity(BMP_DUMP_CHUNK_SIZE);
        let next = match cursor {
            None | Some(Cursor::Unicast { .. }) => {
                let (mut keys, mut part) = match cursor {
                    Some(Cursor::Unicast { keys, part }) => (keys, part),
                    _ => (Vec::new(), Some(0)),
                };
                if keys.is_empty()
                    && let Some(at) = part
                {
                    (keys, part) = self.loc_rib.prefix_part(at);
                }
                let rest = keys.len().saturating_sub(BMP_DUMP_CHUNK_SIZE);
                for key in &keys.split_off(rest) {
                    // Stored monotonic install instant; the per-peer header
                    // timestamp is its real wall-clock projection.
                    let Some((route, installed_at)) = self.loc_rib.get_with_install_time(key)
                    else {
                        continue;
                    };
                    // LAN-885: the walk reads the live table, so a route
                    // admitted after the collector's generation began must
                    // not become dump content: its live delta brings it.
                    // Monotonic ordering keeps a backward wall-clock step
                    // from hiding pre-existing routes or readmitting new ones.
                    if installed_at > started_at {
                        continue;
                    }
                    let (Some(pdu), status) = bmp_sync::unicast_best(route, None, &self.metrics)
                    else {
                        // Even the withdrawal failed. Do not certify this dump.
                        return;
                    };
                    messages.push((
                        pdu,
                        crate::loc_rib::install_wall_time(installed_at, clocks),
                        status,
                    ));
                }
                if keys.is_empty() && part.is_none() {
                    Some(Cursor::Vpn(None))
                } else {
                    Some(Cursor::Unicast { keys, part })
                }
            }
            Some(Cursor::Vpn(mut page)) => {
                let keys = next_vpn_dump_keys(
                    &mut page,
                    BMP_DUMP_CHUNK_SIZE,
                    |_| true,
                    |after| {
                        smallest_keys_after(
                            self.loc_rib.iter_vpn().map(|r| r.nlri.key()),
                            after,
                            BMP_VPN_KEY_PAGE,
                        )
                    },
                );
                for key in &keys {
                    let Some((route, installed_at)) = self.loc_rib.get_vpn_with_install_time(key)
                    else {
                        continue;
                    };
                    // LAN-885: same post-generation-start exclusion as the
                    // unicast phase above.
                    if installed_at > started_at {
                        continue;
                    }
                    let (Some(pdu), status) = bmp_sync::vpn_best(route, &self.metrics) else {
                        return;
                    };
                    messages.push((
                        pdu,
                        crate::loc_rib::install_wall_time(installed_at, clocks),
                        status,
                    ));
                }
                if keys.len() == BMP_DUMP_CHUNK_SIZE
                    || page
                        .as_ref()
                        .is_some_and(|page| !page.keys.is_empty() || page.more)
                {
                    Some(Cursor::Vpn(page))
                } else {
                    // End-of-RIB per family closes the dump; live
                    // emission continues seamlessly after (dump→EoR→
                    // live). EoR markers announce no path — nothing
                    // to mark.
                    for (afi, safi) in bmp_sync::LOC_RIB_FAMILIES {
                        if let Some(pdu) = bmp_sync::synthesize_end_of_rib(afi, safi) {
                            messages.push((pdu, now, None));
                        }
                    }
                    None
                }
            }
        };
        if reply
            .send(rustbgpd_bmp::BmpDumpChunk { messages, next })
            .is_err()
        {
            debug!("BMP Loc-RIB dump consumer dropped, aborting dump");
        }
    }
    /// One bounded chunk of a per-neighbor post-policy Adj-RIB-In table
    /// dump. Every chunk emits at most [`BMP_DUMP_CHUNK_SIZE`] route
    /// monitoring or End-of-RIB PDUs for the frozen neighbor list, and
    /// passes at most as many neighbors, with
    /// the peer's negotiated AS4 and Add-Path framing. Families the session
    /// did not negotiate are skipped, including their End-of-RIB markers.
    #[expect(
        clippy::too_many_lines,
        reason = "one chunk walks four scoped families with per-family cursors and EoR markers"
    )]
    pub(super) fn handle_query_bmp_in_post_dump(
        &self,
        neighbors: &[u64],
        connections: &[u64],
        cursor: Option<rustbgpd_bmp::BmpPostDumpCursor>,
        reply: tokio::sync::oneshot::Sender<rustbgpd_bmp::BmpPostDumpChunk>,
    ) {
        use rustbgpd_bmp::{
            BmpPostDumpChunk, BmpPostDumpCursor, BmpPostDumpKey, BmpPostDumpMessage,
        };
        const FAMILIES: [(Afi, Safi); 4] = [
            (Afi::Ipv4, Safi::Unicast),
            (Afi::Ipv6, Safi::Unicast),
            (Afi::Ipv4, Safi::MplsVpn),
            (Afi::Ipv6, Safi::MplsVpn),
        ];
        let mut messages = Vec::with_capacity(BMP_DUMP_CHUNK_SIZE);
        let now = std::time::SystemTime::now();
        let mut state = match cursor {
            None => {
                let Some(&first) = neighbors.first() else {
                    let _ = reply.send(BmpPostDumpChunk {
                        messages,
                        next: None,
                        retry: false,
                    });
                    return;
                };
                BmpPostDumpCursor {
                    neighbor: first,
                    family: 0,
                    after: None,
                    emit_eor: false,
                    incomplete: false,
                    vpn_page: None,
                }
            }
            Some(cursor) => cursor,
        };
        let Some(mut index) = neighbors.iter().position(|&n| n == state.neighbor) else {
            let _ = reply.send(BmpPostDumpChunk {
                messages,
                next: None,
                retry: false,
            });
            return;
        };
        // A neighbor without one of these families sends nothing, so the
        // messages alone do not bound the walk.
        let last = index + BMP_DUMP_CHUNK_SIZE;
        loop {
            let Some(&(afi, safi)) = FAMILIES.get(usize::from(state.family)) else {
                if index + 1 >= neighbors.len() {
                    let _ = reply.send(BmpPostDumpChunk {
                        messages,
                        next: None,
                        retry: false,
                    });
                    return;
                }
                index += 1;
                state = BmpPostDumpCursor {
                    neighbor: neighbors[index],
                    family: 0,
                    after: None,
                    emit_eor: false,
                    incomplete: false,
                    vpn_page: None,
                };
                if index == last {
                    let _ = reply.send(BmpPostDumpChunk {
                        messages,
                        next: Some(state),
                        retry: false,
                    });
                    return;
                }
                continue;
            };
            let peer = PeerId::from_raw(state.neighbor);
            let Some(context) = peer
                .and_then(|peer| self.bmp_in_post_peers.get(&peer))
                .filter(|context| connections.get(index) == Some(&context.connection_id))
            else {
                let _ = reply.send(BmpPostDumpChunk {
                    messages,
                    next: Some(state),
                    retry: true,
                });
                return;
            };
            if !context.negotiated_families.contains(&(afi, safi)) {
                state.family += 1;
                state.after = None;
                state.emit_eor = false;
                state.incomplete = false;
                state.vpn_page = None;
                continue;
            }
            if state.emit_eor {
                let Some(pdu) = crate::bmp_sync::synthesize_end_of_rib(afi, safi) else {
                    return;
                };
                messages.push(BmpPostDumpMessage {
                    end_of_rib: true,
                    neighbor: state.neighbor,
                    update_pdu: pdu,
                    timestamp: now,
                });
                state.family += 1;
                state.after = None;
                state.emit_eor = false;
                if messages.len() >= BMP_DUMP_CHUNK_SIZE {
                    let _ = reply.send(BmpPostDumpChunk {
                        messages,
                        next: Some(state),
                        retry: false,
                    });
                    return;
                }
                continue;
            }
            let rib = peer.and_then(|peer| self.ribs.get(&peer));
            let add_path = context.add_path_for(afi, safi);
            let remaining = BMP_DUMP_CHUNK_SIZE - messages.len();
            if safi == Safi::Unicast {
                let (start, after_key) = match state.after {
                    Some(BmpPostDumpKey::Unicast(prefix, path_id)) => {
                        // Without Add-Path the whole prefix was emitted, even if
                        // several retained paths still share it after a restart.
                        (
                            Some(prefix),
                            Some((prefix, if add_path { path_id } else { u32::MAX })),
                        )
                    }
                    _ => (None, None),
                };
                let family_start = (afi == Afi::Ipv6).then(|| {
                    Prefix::V6(rustbgpd_wire::Ipv6Prefix::new(
                        std::net::Ipv6Addr::UNSPECIFIED,
                        0,
                    ))
                });
                let start = start.max(family_start);
                let Some(rib) = rib else {
                    state.emit_eor = true;
                    state.after = None;
                    continue;
                };
                let mut last_key = None;
                let mut full = false;
                'walk: for (prefix, paths) in rib.iter_prefix_paths_from(start, after_key) {
                    if prefix_family(&prefix) != (afi, safi) {
                        break;
                    }
                    for route in paths.take(if add_path { usize::MAX } else { 1 }) {
                        let path_id = route.path_id;
                        let (pdu, timestamp) =
                            match crate::bmp_sync::synthesize_post_unicast_announce(
                                route,
                                context.four_octet_as,
                                add_path,
                            ) {
                                Some(pdu) => (Some(pdu), route.receive_time(now)),
                                None => (
                                    crate::bmp_sync::synthesize_post_unicast_withdraw(
                                        prefix,
                                        path_id,
                                        context.four_octet_as,
                                        add_path,
                                    ),
                                    now,
                                ),
                            };
                        let Some(pdu) = pdu else {
                            continue;
                        };
                        messages.push(BmpPostDumpMessage {
                            end_of_rib: false,
                            neighbor: state.neighbor,
                            update_pdu: pdu,
                            timestamp,
                        });
                        last_key = Some((prefix, path_id));
                        if messages.len() >= BMP_DUMP_CHUNK_SIZE {
                            full = true;
                            break 'walk;
                        }
                    }
                }
                if full {
                    let Some((prefix, path_id)) = last_key else {
                        return;
                    };
                    state.after = Some(BmpPostDumpKey::Unicast(prefix, path_id));
                    let _ = reply.send(BmpPostDumpChunk {
                        messages,
                        next: Some(state),
                        retry: false,
                    });
                    return;
                }
            } else {
                let family_slot = state.family;
                let keys = next_vpn_dump_keys(
                    &mut state.vpn_page,
                    remaining,
                    |key| matches!(key, BmpPostDumpKey::Vpn(slot, ..) if *slot == family_slot),
                    |after| {
                        rib.map_or_else(Vec::new, |rib| {
                            smallest_keys_after(
                                rib.iter_vpn().filter_map(|route| {
                                    let slot = match route.afi_safi() {
                                        (Afi::Ipv4, Safi::MplsVpn) => 2,
                                        (Afi::Ipv6, Safi::MplsVpn) => 3,
                                        _ => return None,
                                    };
                                    Some(BmpPostDumpKey::Vpn(slot, route.nlri.key(), route.path_id))
                                }),
                                after,
                                BMP_VPN_KEY_PAGE,
                            )
                        })
                    },
                );
                for key in &keys {
                    let BmpPostDumpKey::Vpn(_, nlri_key, path_id) = *key else {
                        continue;
                    };
                    let key = crate::route::VpnRibRouteKey { nlri_key, path_id };
                    let Some(route) = rib.and_then(|rib| rib.get_vpn(&key)) else {
                        continue;
                    };
                    if !add_path
                        && rib.and_then(|rib| rib.first_vpn_path_id(&nlri_key)) != Some(path_id)
                    {
                        continue;
                    }
                    let nlri = rustbgpd_wire::VpnNlri {
                        labels: Vec::new(),
                        route_distinguisher: nlri_key.route_distinguisher,
                        prefix: nlri_key.prefix,
                    };
                    let (pdu, timestamp) = match crate::bmp_sync::synthesize_post_vpn_announce(
                        route,
                        context.four_octet_as,
                        add_path,
                    ) {
                        Some(pdu) => (Some(pdu), route.receive_time(now)),
                        None => (
                            crate::bmp_sync::synthesize_post_vpn_withdraw(
                                &nlri,
                                path_id,
                                context.four_octet_as,
                                add_path,
                            ),
                            now,
                        ),
                    };
                    let Some(pdu) = pdu else {
                        continue;
                    };
                    messages.push(BmpPostDumpMessage {
                        end_of_rib: false,
                        neighbor: state.neighbor,
                        update_pdu: pdu,
                        timestamp,
                    });
                }
                let has_matching_more = state.vpn_page.as_ref().is_some_and(|page| {
                    page.keys.first().is_some_and(
                        |key| matches!(key, BmpPostDumpKey::Vpn(slot, ..) if *slot == family_slot),
                    ) || (page.keys.is_empty() && page.more)
                });
                if (keys.len() == remaining && !keys.is_empty()) || has_matching_more {
                    let _ = reply.send(BmpPostDumpChunk {
                        messages,
                        next: Some(state),
                        retry: false,
                    });
                    return;
                }
            }
            state.emit_eor = true;
            state.after = None;
        }
    }

    /// Per-AFI/SAFI Loc-RIB route counts for the RFC 9069 BMP stats
    /// report (stat type 10; type 8 is the sum). Scoped to the streamed
    /// Loc-RIB families — counting families absent from the fabricated
    /// OPEN would advertise routes the collector can never receive.
    pub(super) fn handle_query_bmp_loc_rib_stats(
        &self,
        reply: tokio::sync::oneshot::Sender<Vec<(u16, u8, u64)>>,
    ) {
        // O(1) from the Loc-RIB's maintained per-family counts — the
        // periodic 60-second BMP tick must not walk the whole best-path
        // table. Counts best unicast and selected VPN routes per AFI,
        // exactly what the table walks counted.
        let lens = self.loc_rib.family_lens();
        let _ = reply.send(vec![
            (
                Afi::Ipv4 as u16,
                Safi::Unicast as u8,
                u64::try_from(lens.unicast[0]).unwrap_or(u64::MAX),
            ),
            (
                Afi::Ipv6 as u16,
                Safi::Unicast as u8,
                u64::try_from(lens.unicast[1]).unwrap_or(u64::MAX),
            ),
            (
                Afi::Ipv4 as u16,
                Safi::MplsVpn as u8,
                u64::try_from(lens.vpn[0]).unwrap_or(u64::MAX),
            ),
            (
                Afi::Ipv6 as u16,
                Safi::MplsVpn as u8,
                u64::try_from(lens.vpn[1]).unwrap_or(u64::MAX),
            ),
        ]);
    }
    pub(super) fn handle_query_evpn_routes_page(
        &self,
        scope: RouteQueryScope,
        filter: Option<&RibRowFilter<crate::route::EvpnRibRoute>>,
        after: Option<EvpnRouteQueryKey>,
        expected_version: Option<RoutePageVersion>,
        page_size: usize,
        reply: tokio::sync::oneshot::Sender<Result<EvpnRoutePage, RoutePageError>>,
    ) {
        if reply.is_closed() {
            return;
        }
        let result = self.route_page_version(scope).and_then(|version| {
            // Live walk: the version is reported, never compared.
            if after.is_some() != expected_version.is_some() {
                return Err(RoutePageError::Invalidated);
            }
            if let RouteQueryScope::Advertised { peer } = scope
                && self.evpn_advertised_resync_in_progress(peer)
            {
                return Err(RoutePageError::ResyncInProgress);
            }
            let mut page = match scope {
                RouteQueryScope::Received { peer: Some(peer) } => page_evpn_routes(
                    self.ribs
                        .get(&peer)
                        .into_iter()
                        .flat_map(AdjRibIn::iter_evpn),
                    filter,
                    after,
                    page_size,
                ),
                RouteQueryScope::Received { peer: None } => page_evpn_routes(
                    self.ribs.values().flat_map(AdjRibIn::iter_evpn),
                    filter,
                    after,
                    page_size,
                ),
                RouteQueryScope::Best => {
                    page_evpn_routes(self.loc_rib.iter_evpn(), filter, after, page_size)
                }
                RouteQueryScope::Advertised { peer } => page_evpn_routes(
                    self.adj_ribs_out
                        .get(&peer)
                        .into_iter()
                        .flat_map(AdjRibOut::iter_evpn),
                    filter,
                    after,
                    page_size,
                ),
            };
            self.refresh_advertised_fields(scope, &mut page.routes);
            page.version = version;
            Ok(page)
        });
        let _ = reply.send(result);
    }

    pub(super) fn handle_query_vpn_best(
        &self,
        keys: &[rustbgpd_wire::VpnRouteKey],
        reply: tokio::sync::oneshot::Sender<Vec<crate::route::VpnRibRoute>>,
    ) {
        if reply.is_closed() {
            return;
        }
        let routes = keys
            .iter()
            .take(ROUTE_QUERY_MAX_PAGE_SIZE)
            .filter_map(|key| self.loc_rib.get_vpn(key).cloned())
            .collect();
        let _ = reply.send(routes);
    }

    pub(super) fn handle_query_vpn_best_page(
        &self,
        after: Option<usize>,
        reply: tokio::sync::oneshot::Sender<(Vec<crate::route::VpnRibRoute>, Option<usize>)>,
    ) {
        if reply.is_closed() {
            return;
        }
        let (routes, next) = self
            .loc_rib
            .vpn_best_page(after, ROUTE_QUERY_MAX_PAGE_SIZE, 4096);
        let _ = reply.send((routes, next));
    }

    /// Explain one RD+prefix VPN best-path decision in a single actor turn.
    pub(super) fn handle_explain_vpn_best_path(
        &mut self,
        nlri_key: rustbgpd_wire::VpnRouteKey,
        reply: tokio::sync::oneshot::Sender<Option<ExplainBestPath>>,
    ) {
        use crate::best_path::{BestPathReason, ranked_reason_detail};
        use crate::loc_rib::{vpn_cmp_chain_with_reason as compare, vpn_explain_route as view};
        let paths = || {
            self.ribs
                .values()
                .flat_map(|rib| rib.iter_vpn_for_nlri(&nlri_key))
        };
        // During restart the Loc-RIB can still hold a withdrawn path. The
        // current inputs explain neither its selection nor any runner-up.
        let family = crate::route::VpnRibRouteKey {
            nlri_key,
            path_id: 0,
        }
        .afi_safi();
        let (winner, alternatives) = if self.selection_deferred(family) {
            (self.loc_rib.get_vpn(&nlri_key), None)
        } else {
            let winner = paths()
                .filter(|r| crate::srv6::vpn_eligible(r))
                .min_by(|a, b| compare(a, b, None).0);
            (winner, Some(paths()))
        };
        let best = winner.map(view);
        let mut candidates = Vec::new();
        let mut second = None;
        for path in alternatives.into_iter().flatten() {
            if winner.is_some_and(|w| (w.peer, w.path_id) == (path.peer, path.path_id)) {
                continue;
            }
            let route = view(path);
            let ((vs_best_ordering, vs_best_reason), vs_best_detail) =
                match winner.zip(best.as_ref()) {
                    Some((w, selected)) if crate::srv6::vpn_eligible(path) => {
                        if second.is_none_or(|r| compare(path, r, None).0.is_lt()) {
                            second = Some(path);
                        }
                        let d = compare(path, w, None);
                        (d, ranked_reason_detail(d, &route, selected))
                    }
                    _ => (
                        (std::cmp::Ordering::Greater, BestPathReason::Srv6SidInvalid),
                        crate::srv6::INVALID_DETAIL.to_string(),
                    ),
                };
            candidates.push(crate::update::BestPathCandidate {
                route,
                aspa_invalid_hop: None,
                vs_best_reason,
                vs_best_ordering,
                advertised_path_id: 0,
                vs_best_detail,
                multipath: crate::best_path::MultipathEligibility::None,
            });
        }
        let (best_reason, best_reason_detail) =
            if let (Some(w), Some(selected), Some(other)) = (winner, best.as_ref(), second) {
                let d = compare(w, other, None);
                (Some(d.1), ranked_reason_detail(d, selected, &view(other)))
            } else {
                (None, String::new())
            };
        let Some(prefix) = best
            .as_ref()
            .or_else(|| candidates.first().map(|c| &c.route))
            .map(|r| r.prefix)
        else {
            let _ = reply.send(None);
            return;
        };
        let explanation = ExplainBestPath {
            peer_scope: crate::PeerScope::capture(),
            prefix,
            best,
            best_aspa_invalid_hop: None,
            candidates,
            peer: None,
            orr_vantage: None,
            add_path_send_max: 0,
            best_reason,
            best_reason_detail,
            validation_ranking: crate::best_path::ValidationRanking::Off,
        };
        let _ = reply.send(Some(explanation));
    }

    pub(super) fn handle_query_vpn_routes_page(
        &self,
        scope: RouteQueryScope,
        filter: Option<&RibRowFilter<crate::route::VpnRibRoute>>,
        after: Option<crate::update::VpnRouteQueryKey>,
        expected_version: Option<RoutePageVersion>,
        page_size: usize,
        reply: tokio::sync::oneshot::Sender<
            Result<crate::update::RibRowsPage<crate::route::VpnRibRoute>, RoutePageError>,
        >,
    ) {
        if reply.is_closed() {
            return;
        }
        let result = self.route_page_version(scope).and_then(|version| {
            // Live walk: the version is reported, never compared.
            if after.is_some() != expected_version.is_some() {
                return Err(RoutePageError::Invalidated);
            }
            if let RouteQueryScope::Advertised { peer } = scope
                && self.vpn_advertised_state_incomplete(peer)
            {
                return Err(RoutePageError::ResyncInProgress);
            }
            let key = |r: &crate::route::VpnRibRoute| {
                (
                    r.nlri.key(),
                    crate::update::PageSource::of(r.peer),
                    r.path_id,
                )
            };
            let mut page = match scope {
                RouteQueryScope::Received { peer: Some(peer) } => page_family_rows(
                    self.ribs
                        .get(&peer)
                        .into_iter()
                        .flat_map(AdjRibIn::iter_vpn),
                    filter,
                    after,
                    page_size,
                    key,
                ),
                RouteQueryScope::Received { peer: None } => page_family_rows(
                    self.ribs.values().flat_map(AdjRibIn::iter_vpn),
                    filter,
                    after,
                    page_size,
                    key,
                ),
                RouteQueryScope::Best => {
                    page_family_rows(self.loc_rib.iter_vpn(), filter, after, page_size, key)
                }
                RouteQueryScope::Advertised { peer } => {
                    match self.grouped_advertised_vpn_routes_iter(peer) {
                        Some(routes) => page_family_rows(routes, filter, after, page_size, key),
                        None => page_family_rows(
                            self.adj_ribs_out
                                .get(&peer)
                                .into_iter()
                                .flat_map(AdjRibOut::iter_vpn),
                            filter,
                            after,
                            page_size,
                            key,
                        ),
                    }
                }
            };
            self.refresh_advertised_fields(scope, &mut page.routes);
            page.version = version;
            Ok(page)
        });
        let _ = reply.send(result);
    }

    pub(super) fn handle_query_labeled_routes_page(
        &self,
        scope: RouteQueryScope,
        filter: Option<&RibRowFilter<crate::route::LabeledRibRoute>>,
        after: Option<crate::update::LabeledRouteQueryKey>,
        expected_version: Option<RoutePageVersion>,
        page_size: usize,
        reply: tokio::sync::oneshot::Sender<
            Result<crate::update::RibRowsPage<crate::route::LabeledRibRoute>, RoutePageError>,
        >,
    ) {
        if reply.is_closed() {
            return;
        }
        let result = self.route_page_version(scope).and_then(|version| {
            // Live walk: the version is reported, never compared.
            if after.is_some() != expected_version.is_some() {
                return Err(RoutePageError::Invalidated);
            }
            let key = |r: &crate::route::LabeledRibRoute| {
                (
                    r.nlri.prefix,
                    crate::update::PageSource::of(r.peer),
                    r.path_id,
                )
            };
            let mut page = match scope {
                RouteQueryScope::Received { peer: Some(peer) } => page_family_rows(
                    self.ribs
                        .get(&peer)
                        .into_iter()
                        .flat_map(AdjRibIn::iter_labeled),
                    filter,
                    after,
                    page_size,
                    key,
                ),
                RouteQueryScope::Received { peer: None } => page_family_rows(
                    self.ribs.values().flat_map(AdjRibIn::iter_labeled),
                    filter,
                    after,
                    page_size,
                    key,
                ),
                RouteQueryScope::Best => {
                    page_family_rows(self.loc_rib.iter_labeled(), filter, after, page_size, key)
                }
                RouteQueryScope::Advertised { peer } => page_family_rows(
                    self.adj_ribs_out
                        .get(&peer)
                        .into_iter()
                        .flat_map(AdjRibOut::iter_labeled),
                    filter,
                    after,
                    page_size,
                    key,
                ),
            };
            self.refresh_advertised_fields(scope, &mut page.routes);
            page.version = version;
            Ok(page)
        });
        let _ = reply.send(result);
    }

    pub(super) fn handle_query_bgpls_routes_page(
        &self,
        scope: RouteQueryScope,
        filter: Option<&RibRowFilter<crate::route::BgpLsRibRoute>>,
        after: Option<crate::update::BgpLsRouteQueryKey>,
        expected_version: Option<RoutePageVersion>,
        page_size: usize,
        reply: tokio::sync::oneshot::Sender<
            Result<crate::update::RibRowsPage<crate::route::BgpLsRibRoute>, RoutePageError>,
        >,
    ) {
        if reply.is_closed() {
            return;
        }
        let result = self.route_page_version(scope).and_then(|version| {
            // Live walk: the version is reported, never compared.
            if after.is_some() != expected_version.is_some() {
                return Err(RoutePageError::Invalidated);
            }
            let key = |r: &crate::route::BgpLsRibRoute| {
                (
                    r.family,
                    r.nlri.nlri_type.as_u16(),
                    r.nlri.route_distinguisher,
                    r.nlri.payload.clone(),
                    crate::update::PageSource::of(r.peer),
                    r.path_id,
                )
            };
            let mut page = match scope {
                RouteQueryScope::Received { peer: Some(peer) } => page_family_rows(
                    self.ribs
                        .get(&peer)
                        .into_iter()
                        .flat_map(AdjRibIn::iter_bgpls),
                    filter,
                    after,
                    page_size,
                    key,
                ),
                RouteQueryScope::Received { peer: None } => page_family_rows(
                    self.ribs.values().flat_map(AdjRibIn::iter_bgpls),
                    filter,
                    after,
                    page_size,
                    key,
                ),
                RouteQueryScope::Best => {
                    page_family_rows(self.loc_rib.iter_bgpls(), filter, after, page_size, key)
                }
                RouteQueryScope::Advertised { peer } => page_family_rows(
                    self.adj_ribs_out
                        .get(&peer)
                        .into_iter()
                        .flat_map(AdjRibOut::iter_bgpls),
                    filter,
                    after,
                    page_size,
                    key,
                ),
            };
            self.refresh_advertised_fields(scope, &mut page.routes);
            page.version = version;
            Ok(page)
        });
        let _ = reply.send(result);
    }

    /// One `FlowSpec` Loc-RIB or advertised page under the scope's version.
    pub(super) fn handle_query_flowspec_routes_page(
        &self,
        scope: RouteQueryScope,
        filter: Option<&RibRowFilter<crate::route::FlowSpecRoute>>,
        after: Option<&crate::update::FlowSpecRouteQueryKey>,
        expected_version: Option<RoutePageVersion>,
        page_size: usize,
        reply: tokio::sync::oneshot::Sender<
            Result<crate::update::RibRowsPage<crate::route::FlowSpecRoute>, RoutePageError>,
        >,
    ) {
        if reply.is_closed() {
            return;
        }
        let result = self.flowspec_page_version(scope).and_then(|version| {
            if after.is_some() != expected_version.is_some()
                || expected_version.is_some_and(|expected| expected != version)
            {
                return Err(RoutePageError::Invalidated);
            }
            let after = after.map(flowspec_page_key_ref);
            let canceled = || reply.is_closed();
            let mut page = match scope {
                RouteQueryScope::Best => page_family_rows(
                    until_canceled(self.loc_rib.iter_flowspec(), canceled),
                    filter,
                    after,
                    page_size,
                    flowspec_page_key,
                ),
                RouteQueryScope::Advertised { peer } => page_family_rows(
                    until_canceled(
                        self.adj_ribs_out
                            .get(&peer)
                            .into_iter()
                            .flat_map(AdjRibOut::iter_flowspec),
                        canceled,
                    ),
                    filter,
                    after,
                    page_size,
                    flowspec_page_key,
                ),
                RouteQueryScope::Received { peer } => page_family_rows(
                    until_canceled(
                        self.ribs
                            .iter()
                            .filter(|(source, _)| peer.is_none_or(|peer| **source == peer))
                            .flat_map(|(_, rib)| rib.iter_flowspec()),
                        canceled,
                    ),
                    filter,
                    after,
                    page_size,
                    flowspec_page_key,
                ),
            };
            self.refresh_advertised_fields(scope, &mut page.routes);
            page.version = version;
            Ok(page)
        });
        let _ = reply.send(result);
    }

    /// One page of `peer`'s retained `FlowSpec` candidates under the shared
    /// table version; only the page's rows are decorated and cloned.
    pub(super) fn handle_query_received_flowspec_routes_page(
        &self,
        peer: PeerId,
        filter: Option<&RibRowFilter<crate::route::FlowSpecRoute>>,
        after: Option<&crate::update::FlowSpecRouteQueryKey>,
        expected_version: Option<RoutePageVersion>,
        page_size: usize,
        reply: tokio::sync::oneshot::Sender<
            Result<
                crate::update::RibRowsPage<crate::update::ReceivedFlowSpecRoute>,
                RoutePageError,
            >,
        >,
    ) {
        if reply.is_closed() {
            return;
        }
        let scope = RouteQueryScope::Received { peer: Some(peer) };
        let result = self.flowspec_page_version(scope).and_then(|version| {
            if after.is_some() != expected_version.is_some()
                || expected_version.is_some_and(|expected| expected != version)
            {
                return Err(RoutePageError::Invalidated);
            }
            let page = page_family_rows(
                until_canceled(
                    self.ribs
                        .get(&peer)
                        .into_iter()
                        .flat_map(AdjRibIn::iter_flowspec),
                    || reply.is_closed(),
                ),
                filter,
                after.map(flowspec_page_key_ref),
                page_size,
                flowspec_page_key,
            );
            Ok(crate::update::RibRowsPage {
                routes: page
                    .routes
                    .into_iter()
                    .map(|route| self.received_flowspec_row(peer, route))
                    .collect(),
                total: page.total,
                has_more: page.has_more,
                version,
                peer_scope: page.peer_scope,
            })
        });
        let _ = reply.send(result);
    }

    /// Run `page` over the current ORR topology. The topology is the BGP-LS
    /// Adj-RIB-In union, so the table version, reported on every page, covers
    /// every change to it; a continuation walks the current topology.
    fn orr_topology_page<T>(
        &mut self,
        continued: bool,
        expected_version: Option<RoutePageVersion>,
        page: impl FnOnce(&crate::orr::OrrTopology) -> crate::update::RibRowsPage<T>,
    ) -> Result<crate::update::RibRowsPage<T>, RoutePageError> {
        let version = self.route_page_version(RouteQueryScope::Best)?;
        // Live walk: the version is reported, never compared.
        if continued != expected_version.is_some() {
            return Err(RoutePageError::Invalidated);
        }
        // Without vantages the vantage cache is intentionally empty; build
        // from the same input once per table version and reuse it across the
        // walk's pages.
        let topology = if self.peer_orr_vantage.is_empty() {
            if self
                .orr_page_topology
                .as_ref()
                .is_none_or(|cached| cached.0 != version)
            {
                #[cfg(test)]
                {
                    self.orr_page_topology_builds += 1;
                }
                self.orr_page_topology = Some(Box::new((version, self.build_orr_topology())));
            }
            &self
                .orr_page_topology
                .as_ref()
                .expect("page topology built above")
                .1
        } else {
            self.orr_page_topology = None;
            &self.orr.topology
        };
        let mut page = page(topology);
        page.version = version;
        Ok(page)
    }

    pub(super) fn handle_query_orr_nodes_page(
        &mut self,
        after: Option<crate::update::OrrNodeQueryKey>,
        expected_version: Option<RoutePageVersion>,
        page_size: usize,
        reply: tokio::sync::oneshot::Sender<
            Result<crate::update::RibRowsPage<crate::orr::OrrNodeSnapshot>, RoutePageError>,
        >,
    ) {
        if reply.is_closed() {
            return;
        }
        let continued = after.is_some();
        let result = self.orr_topology_page(continued, expected_version, |topology| {
            let page = page_family_rows(topology.node_keys().iter(), None, after, page_size, |k| {
                k.as_bytes().to_vec()
            });
            crate::update::RibRowsPage {
                peer_scope: crate::PeerScope::capture(),
                routes: topology.render_nodes(&page.routes),
                total: page.total,
                has_more: page.has_more,
                version: page.version,
            }
        });
        let _ = reply.send(result);
    }

    pub(super) fn handle_query_orr_links_page(
        &mut self,
        after: Option<crate::update::OrrLinkQueryKey>,
        expected_version: Option<RoutePageVersion>,
        page_size: usize,
        reply: tokio::sync::oneshot::Sender<
            Result<crate::update::RibRowsPage<crate::orr::OrrLinkSnapshot>, RoutePageError>,
        >,
    ) {
        if reply.is_closed() {
            return;
        }
        let continued = after.is_some();
        let result = self.orr_topology_page(continued, expected_version, |topology| {
            let key = |link: &crate::orr::OrrLink| {
                let endpoint = |ix| {
                    topology
                        .node_key(ix)
                        .map(|key| key.as_bytes().to_vec())
                        .unwrap_or_default()
                };
                (
                    endpoint(link.local),
                    endpoint(link.remote),
                    link.nlri.route_distinguisher,
                    link.nlri.payload.clone(),
                )
            };
            let page = page_family_rows(topology.links().iter(), None, after, page_size, key);
            crate::update::RibRowsPage {
                peer_scope: crate::PeerScope::capture(),
                routes: topology.render_links(&page.routes),
                total: page.total,
                has_more: page.has_more,
                version: page.version,
            }
        });
        let _ = reply.send(result);
    }

    pub(super) fn handle_query_rtc_routes_page(
        &self,
        scope: RouteQueryScope,
        filter: Option<&RibRowFilter<crate::route::RtcRibRoute>>,
        after: Option<crate::update::RtcRouteQueryKey>,
        expected_version: Option<RoutePageVersion>,
        page_size: usize,
        reply: tokio::sync::oneshot::Sender<
            Result<crate::update::RibRowsPage<crate::route::RtcRibRoute>, RoutePageError>,
        >,
    ) {
        if reply.is_closed() {
            return;
        }
        let result = self.route_page_version(scope).and_then(|version| {
            // Live walk: the version is reported, never compared.
            if after.is_some() != expected_version.is_some() {
                return Err(RoutePageError::Invalidated);
            }
            let key = |r: &crate::route::RtcRibRoute| {
                (r.nlri, crate::update::PageSource::of(r.peer), r.path_id)
            };
            let mut page = match scope {
                RouteQueryScope::Received { peer: Some(peer) } => page_family_rows(
                    self.ribs
                        .get(&peer)
                        .into_iter()
                        .flat_map(AdjRibIn::iter_rtc),
                    filter,
                    after,
                    page_size,
                    key,
                ),
                RouteQueryScope::Received { peer: None } => page_family_rows(
                    self.ribs.values().flat_map(AdjRibIn::iter_rtc),
                    filter,
                    after,
                    page_size,
                    key,
                ),
                RouteQueryScope::Best => {
                    page_family_rows(self.loc_rib.iter_rtc(), filter, after, page_size, key)
                }
                RouteQueryScope::Advertised { peer } => page_family_rows(
                    self.adj_ribs_out
                        .get(&peer)
                        .into_iter()
                        .flat_map(AdjRibOut::iter_rtc),
                    filter,
                    after,
                    page_size,
                    key,
                ),
            };
            self.refresh_advertised_fields(scope, &mut page.routes);
            page.version = version;
            Ok(page)
        });
        let _ = reply.send(result);
    }

    fn route_query_family_total(&self, scope: RouteQueryScope, family: Afi) -> u64 {
        if !matches!(family, Afi::Ipv4 | Afi::Ipv6) {
            return 0;
        }
        let slot = usize::from(family == Afi::Ipv6);
        match scope {
            RouteQueryScope::Received { peer: Some(peer) } => self
                .ribs
                .get(&peer)
                .map_or(0, |rib| rib.unicast_lens()[slot] as u64),
            RouteQueryScope::Received { peer: None } => self
                .ribs
                .values()
                .map(|rib| rib.unicast_lens()[slot] as u64)
                .sum(),
            RouteQueryScope::Best => self.loc_rib.family_lens().unicast[slot] as u64,
            RouteQueryScope::Advertised { peer } => {
                // shortcut: a grouped member's total still walks that member's
                // rejections; ungrouped totals read the maintained per-family counter.
                self.grouped_advertised_unicast_lens(peer).map_or_else(
                    || {
                        self.adj_ribs_out
                            .get(&peer)
                            .map_or(0, |rib| rib.family_lens().unicast[slot] as u64)
                    },
                    |lens| lens[slot] as u64,
                )
            }
        }
    }

    /// Whether `peer`'s received view still reads as it did at `anchor`, the
    /// shared table version its walk's first page reported. The anchor must
    /// come from the current epoch and not be newer than `now`; the source
    /// must still hold unicast rows, the last of its writes must be no newer
    /// than the anchor, and so must every release edge of a family the reply
    /// shows. A removed or emptied source refuses the walk; one rebuilt
    /// afterwards carries a newer stamp from the writes that refilled it.
    fn received_anchor_current(
        &self,
        peer: PeerId,
        anchor: RoutePageVersion,
        now: RoutePageVersion,
        filter: Option<&RouteQueryFilter>,
    ) -> bool {
        let after_anchor = |stamp: RoutePageVersion| {
            (stamp.epoch, stamp.generation) > (anchor.epoch, anchor.generation)
        };
        let visible = filter
            .and_then(crate::update::route_query_family)
            .map_or([true; 2], |afi| [afi == Afi::Ipv4, afi == Afi::Ipv6]);
        anchor.epoch == now.epoch
            && anchor.generation <= now.generation
            && self.ribs.get(&peer).is_some_and(|rib| {
                !rib.is_empty() && rib.last_unicast_write.is_some_and(|w| !after_anchor(w))
            })
            && !visible
                .into_iter()
                .zip(self.unicast_release_edges)
                .any(|(shown, edge)| shown && edge.is_some_and(after_anchor))
    }

    /// One bounded page of a version-fenced route listing; see
    /// [`Self::handle_query_routes_page_in_mode`].
    #[cfg(any(test, feature = "bench-internals"))]
    pub(super) fn handle_query_routes_page_versioned(
        &mut self,
        scope: RouteQueryScope,
        filter: Option<&RouteQueryFilter>,
        after: Option<RouteQueryKey>,
        expected_version: Option<RoutePageVersion>,
        page_size: usize,
        reply: tokio::sync::oneshot::Sender<Result<RoutePage, RoutePageError>>,
    ) {
        self.handle_query_routes_page_in_mode(
            scope,
            filter,
            after,
            expected_version,
            false,
            page_size,
            reply,
        );
    }

    /// One bounded page of a resumable route listing. The reply channel
    /// doubles as the cancellation token: an abandoned caller (dropped
    /// receiver — e.g. a canceled gRPC request whose page query was
    /// already enqueued) skips the scan entirely, so abandoned
    /// pagination stops costing the RIB task anything.
    ///
    /// A fenced continuation (`live == false`) whose version differs from
    /// the scope's current one returns [`RoutePageError::Invalidated`]. A
    /// live continuation skips only that comparison: it returns the keys
    /// after its cursor in the table as it is now.
    #[expect(clippy::too_many_lines, reason = "paired paging branches")]
    #[expect(
        clippy::too_many_arguments,
        reason = "one argument per page request field"
    )]
    pub(super) fn handle_query_routes_page_in_mode(
        &mut self,
        scope: RouteQueryScope,
        filter: Option<&RouteQueryFilter>,
        after: Option<RouteQueryKey>,
        expected_version: Option<RoutePageVersion>,
        live: bool,
        page_size: usize,
        reply: tokio::sync::oneshot::Sender<Result<RoutePage, RoutePageError>>,
    ) {
        if reply.is_closed() {
            debug!("route page query canceled before scan; skipping");
            return;
        }
        let releasing = [Afi::Ipv4, Afi::Ipv6].map(|afi| self.unicast_release_in_progress(afi));
        let version = match self.route_page_version(scope) {
            Ok(version) => version,
            Err(error) => {
                let _ = reply.send(Err(error));
                return;
            }
        };
        if after.is_some() != expected_version.is_some() {
            let _ = reply.send(Err(RoutePageError::Invalidated));
            return;
        }
        // A fenced walk of one source's received view is refused only by a
        // change to that source's rows or a visible release edge after its
        // anchor, and keeps reporting the anchor. Every other fenced view
        // needs the shared version unchanged.
        let version = match (live, scope, expected_version) {
            (false, RouteQueryScope::Received { peer: Some(peer) }, Some(anchor)) => {
                if !self.received_anchor_current(peer, anchor, version, filter) {
                    let _ = reply.send(Err(RoutePageError::Invalidated));
                    return;
                }
                anchor
            }
            (false, _, Some(expected)) if expected != version => {
                let _ = reply.send(Err(RoutePageError::Invalidated));
                return;
            }
            _ => version,
        };
        let canceled = || reply.is_closed();
        // A grouped member that missed delivery lists what it admitted, the
        // same state unicast export explain reads: its regroup baseline, or
        // a refusal when no admitted record exists.
        if let RouteQueryScope::Advertised { peer } = scope {
            if self.owes_unicast_withdrawals(peer)
                || self.grouped_unicast_admission_unknown(peer, || {
                    filter.and_then(crate::update::route_query_family)
                })
            {
                let _ = reply.send(Err(RoutePageError::ResyncInProgress));
                return;
            }
            if let Some(baseline) = self.grouped_dirty_unicast_baseline(peer) {
                // The baseline is unordered, so each page scans it whole;
                // it exists only until the member's next successful resync.
                let advertised_filter = filter.map(|filter| self.advertised_filter(peer, filter));
                let Some(mut page) = page_routes(
                    baseline.unicast.values(),
                    advertised_filter.as_ref(),
                    after,
                    page_size,
                    canceled,
                ) else {
                    return;
                };
                self.refresh_advertised_fields(scope, &mut page.routes);
                self.advertised_next_hops(peer, &mut page.routes, Some(baseline));
                // Advertised rows carry outbound path IDs, so they are not
                // tagged; see `tag_injected_rows`.
                let _ = reply.send(Ok(RoutePage {
                    releasing,
                    version,
                    ..page
                }));
                return;
            }
        }
        // Exact prefixes narrow the input before residual predicates run.
        // Other predicates still scan to preserve the cursor-independent total.
        // Unfiltered and family-only listings resume
        // through persistent ordered indices and clone only one page plus a
        // lookahead row. A grouped advertised view may inspect extra index rows
        // while applying member-local split horizon and exact-rejection filters.
        let prefix_query = filter.and_then(prefix_route_query_plan);
        let prefix = prefix_query.map(|query| query.prefix);
        let ordered_family = filter
            .and_then(ordered_route_query)
            .and_then(|(family, total)| {
                total
                    .or_else(|| family.map(|family| self.route_query_family_total(scope, family)))
                    .map(|total| (family, total))
            });
        let page = if filter.is_some() && ordered_family.is_none() {
            let scanned = match scope {
                RouteQueryScope::Received { peer: Some(peer) } => {
                    match (self.ribs.get(&peer), prefix_query) {
                        (Some(rib), Some(query)) => {
                            let total = query.known_total.or_else(|| {
                                query.filter_is_prefix_only.then(|| {
                                    u64::try_from(rib.prefix_path_count(&query.prefix))
                                        .unwrap_or(u64::MAX)
                                })
                            });
                            if let Some(total) = total {
                                Some(page_ordered_routes(
                                    until_canceled(
                                        rib.iter_ordered_prefix_from(query.prefix, after),
                                        canceled,
                                    )
                                    .filter(move |route| filter.is_none_or(|filter| filter(route))),
                                    total,
                                    page_size,
                                ))
                            } else {
                                page_routes(
                                    rib.iter_ordered_prefix_from(query.prefix, None),
                                    filter,
                                    after,
                                    page_size,
                                    canceled,
                                )
                            }
                        }
                        (rib, _) => page_routes(
                            rib.into_iter()
                                .flat_map(|rib| rib.iter_query_prefix(prefix)),
                            filter,
                            after,
                            page_size,
                            canceled,
                        ),
                    }
                }
                RouteQueryScope::Received { peer: None } => {
                    if let Some(query) = prefix_query {
                        let total = query.known_total.or_else(|| {
                            query.filter_is_prefix_only.then(|| {
                                u64::try_from(
                                    self.ribs
                                        .values()
                                        .map(|rib| rib.prefix_path_count(&query.prefix))
                                        .sum::<usize>(),
                                )
                                .unwrap_or(u64::MAX)
                            })
                        });
                        if let Some(total) = total {
                            let iterators = self
                                .ribs
                                .values()
                                .map(|rib| {
                                    until_canceled(
                                        rib.iter_ordered_prefix_from(query.prefix, after),
                                        canceled,
                                    )
                                    .filter(move |route| filter.is_none_or(|filter| filter(route)))
                                })
                                .collect();
                            Some(page_merged_ordered_routes(iterators, total, page_size))
                        } else {
                            page_routes(
                                self.ribs.values().flat_map(|rib| {
                                    rib.iter_ordered_prefix_from(query.prefix, None)
                                }),
                                filter,
                                after,
                                page_size,
                                canceled,
                            )
                        }
                    } else {
                        page_routes(
                            self.ribs
                                .values()
                                .flat_map(|rib| rib.iter_query_prefix(prefix)),
                            filter,
                            after,
                            page_size,
                            canceled,
                        )
                    }
                }
                RouteQueryScope::Best => page_routes(
                    self.loc_rib
                        .iter()
                        .take(if prefix.is_none() { usize::MAX } else { 0 })
                        .chain(prefix.and_then(|prefix| self.loc_rib.get(&prefix))),
                    filter,
                    after,
                    page_size,
                    canceled,
                ),
                RouteQueryScope::Advertised { peer } => {
                    let advertised_filter =
                        filter.map(|filter| self.advertised_filter(peer, filter));
                    let row_filter = advertised_filter.as_ref();
                    match self.grouped_advertised_routes_for_prefix(peer, prefix) {
                        // RFC 7947: an rs-control member's filter sees its
                        // wire form (prepend, control-community scrub), as
                        // an ungrouped client's Adj-RIB-Out holds it. Other
                        // members filter the borrowed shared rows.
                        Some(routes) => {
                            match row_filter.filter(|_| self.rs_control_context(peer).is_some()) {
                                Some(filter) => {
                                    let wire_form = |route: &crate::route::Route| {
                                        let mut row = route.clone();
                                        self.rewrite_grouped_advertised_rows(
                                            peer,
                                            std::slice::from_mut(&mut row),
                                        );
                                        filter(&row)
                                    };
                                    page_routes(
                                        routes,
                                        Some(&wire_form),
                                        after,
                                        page_size,
                                        canceled,
                                    )
                                }
                                None => page_routes(routes, row_filter, after, page_size, canceled),
                            }
                        }
                        None => page_routes(
                            self.adj_ribs_out
                                .get(&peer)
                                .into_iter()
                                .flat_map(|rib| rib.iter_query_prefix(prefix)),
                            row_filter,
                            after,
                            page_size,
                            canceled,
                        ),
                    }
                }
            };
            let Some(page) = scanned else { return };
            if canceled() {
                return;
            }
            page
        } else {
            let family = ordered_family.and_then(|(family, _)| family);
            let total = |unfiltered: usize| {
                ordered_family.map_or_else(
                    || u64::try_from(unfiltered).unwrap_or(u64::MAX),
                    |(_, total)| total,
                )
            };
            match scope {
                RouteQueryScope::Received { peer: Some(peer) } => {
                    self.ribs.get(&peer).map_or_else(RoutePage::default, |rib| {
                        page_ordered_family(
                            rib.iter_ordered_family_from(after, family),
                            family,
                            total(rib.len()),
                            page_size,
                        )
                    })
                }
                RouteQueryScope::Received { peer: None } => {
                    let route_total = total(self.ribs.values().map(AdjRibIn::len).sum());
                    let iterators = self
                        .ribs
                        .values()
                        .map(|rib| {
                            ordered_family_routes(
                                rib.iter_ordered_family_from(after, family),
                                family,
                            )
                        })
                        .collect();
                    page_merged_ordered_routes(iterators, route_total, page_size)
                }
                RouteQueryScope::Best => {
                    let route_total = total(self.loc_rib.len());
                    page_ordered_routes(
                        ordered_family_routes(
                            self.loc_rib.iter_ordered_family_from(after, family),
                            family,
                        ),
                        route_total,
                        page_size,
                    )
                }
                RouteQueryScope::Advertised { peer } => {
                    // A grouped member holds no per-peer unicast Adj-RIB-Out;
                    // its view is group table − own-sourced − exact-export
                    // rejections. Both branches resume through their table's
                    // compact prefix index without materializing the scope.
                    match self.grouped_advertised_routes_ordered_family_iter(peer, after, family) {
                        Some(routes) => {
                            let route_total = ordered_family.map_or_else(
                                || {
                                    u64::try_from(
                                        self.grouped_advertised_count(peer).unwrap_or_default(),
                                    )
                                    .unwrap_or(u64::MAX)
                                },
                                |(_, total)| total,
                            );
                            page_ordered_routes(
                                ordered_family_routes(routes, family),
                                route_total,
                                page_size,
                            )
                        }
                        None => {
                            self.adj_ribs_out
                                .get(&peer)
                                .map_or_else(RoutePage::default, |rib| {
                                    page_ordered_family(
                                        rib.iter_ordered_family_from(after, family),
                                        family,
                                        total(rib.len()),
                                        page_size,
                                    )
                                })
                        }
                    }
                }
            }
        };
        let mut page = RoutePage {
            releasing,
            version,
            ..page
        };
        if let RouteQueryScope::Advertised { peer } = scope {
            self.rewrite_grouped_advertised_rows(peer, &mut page.routes);
            self.refresh_advertised_fields(scope, &mut page.routes);
            self.advertised_next_hops(peer, &mut page.routes, None);
        } else {
            self.tag_injected_rows(&mut page);
        }
        if reply.send(Ok(page)).is_err() {
            debug!("query caller dropped before receiving response");
        }
    }
    /// Compatibility boundary for the retained ordered route-paging benchmark.
    ///
    /// The canonical bench-support source is overlaid byte-for-byte onto the
    /// pre-continuation baseline, whose handler had this signature. A stable
    /// wrapper keeps that measurement honest while production callers use the
    /// versioned handler above. The wrapper supplies the current version for a
    /// continuation because the benchmark performs no concurrent mutation.
    #[cfg(feature = "bench-internals")]
    pub(super) fn handle_query_routes_page(
        &mut self,
        scope: RouteQueryScope,
        filter: Option<&RouteQueryFilter>,
        after: Option<RouteQueryKey>,
        page_size: usize,
        reply: tokio::sync::oneshot::Sender<RoutePage>,
    ) {
        let expected_version = after.and_then(|_| self.route_page_version(scope).ok());
        let (versioned_reply, mut versioned_response) = tokio::sync::oneshot::channel();
        self.handle_query_routes_page_versioned(
            scope,
            filter,
            after,
            expected_version,
            page_size,
            versioned_reply,
        );
        let page = versioned_response
            .try_recv()
            .expect("route page handler replies synchronously")
            .expect("benchmark route-page generation remains available");
        let _ = reply.send(page);
    }
    pub(super) fn handle_query_best_routes(
        &mut self,
        deadline: tokio::time::Instant,
        reply: tokio::sync::oneshot::Sender<Vec<crate::route::Route>>,
    ) {
        let routes = collect_full_snapshot(self.loc_rib.len(), self.loc_rib.iter(), &mut || {
            reply.is_closed() || tokio::time::Instant::now() >= deadline
        });
        let Some(routes) = routes else {
            debug!("best-route query canceled during materialization");
            return;
        };
        if reply.send(routes).is_err() {
            debug!("query caller dropped before receiving response");
        }
    }

    pub(super) fn materialize_best_routes_page(
        &self,
        after: Option<Prefix>,
        observed_version: Option<RoutePageVersion>,
        canceled: &mut impl FnMut() -> bool,
    ) -> Option<Result<BestRoutesPage, DataplanePageError>> {
        if canceled() {
            return None;
        }
        let Some(observed_version) = observed_version else {
            return Some(Err(DataplanePageError::GenerationExhausted));
        };
        if !self.loc_rib.dataplane_prefix_index_enabled() {
            return Some(Err(DataplanePageError::IndexDisabled));
        }

        let mut routes = Vec::with_capacity(DATAPLANE_PAGE_MAX_PREFIXES);
        let mut prefix_visits = 0;
        let mut has_more = false;
        for route in self.loc_rib.iter_dataplane_ordered_after(after) {
            if dataplane_visit(&mut prefix_visits, &mut *canceled) {
                return None;
            }
            if routes.len() == DATAPLANE_PAGE_MAX_PREFIXES {
                has_more = true;
                break;
            }
            routes.push(route.clone());
        }
        if canceled() {
            return None;
        }
        let next_cursor = has_more.then(|| {
            routes
                .last()
                .expect("a full dataplane page has a last route")
                .prefix
        });
        Some(Ok(BestRoutesPage {
            routes,
            next_cursor,
            observed_version,
        }))
    }

    pub(super) fn handle_query_best_routes_page(
        &mut self,
        after: Option<Prefix>,
        deadline: tokio::time::Instant,
        reply: tokio::sync::oneshot::Sender<Result<BestRoutesPage, DataplanePageError>>,
    ) {
        // Capture the signal at handler entry. It deliberately does not fence
        // continuation: prefix cursors have live-walk churn semantics.
        let observed_version = self.route_page_table_version;
        let page = self.materialize_best_routes_page(after, observed_version, &mut || {
            reply.is_closed() || tokio::time::Instant::now() >= deadline
        });
        let Some(page) = page else {
            debug!("best-route page query canceled during materialization");
            return;
        };
        if reply.send(page).is_err() {
            debug!("query caller dropped before receiving response");
        }
    }

    fn finish_fib_install_candidate(
        best: &crate::route::Route,
        mut siblings: Vec<&crate::route::Route>,
        cap: usize,
        weighted: bool,
    ) -> crate::route::FibInstallCandidate {
        use crate::best_path::link_bandwidth_weights;
        use crate::route::{FibInstallCandidate, FibInstallNextHop};

        if cap == 1 {
            return FibInstallCandidate {
                best: best.clone(),
                next_hops: vec![FibInstallNextHop {
                    next_hop: best.next_hop,
                    link_local_next_hop: best.link_local_next_hop,
                    next_hop_scope: best.next_hop_scope.as_deref().cloned(),
                    peer: best.peer,
                    path_id: best.path_id,
                    weight: 1,
                }],
            };
        }

        siblings.sort_by(|a, b| {
            a.next_hop
                .cmp(&b.next_hop)
                .then(crate::best_path::peer_tiebreak((a.peer, a.path_id), (b.peer, b.path_id)).0)
        });
        let mut next_hops = Vec::new();
        let mut seen: std::collections::BTreeSet<(IpAddr, Option<u32>)> =
            std::collections::BTreeSet::new();
        let mut bandwidths = Vec::new();
        for route in std::iter::once(best).chain(siblings) {
            if next_hops.len() >= cap {
                break;
            }
            // A scope distinguishes only link-local next hops; a global one
            // may carry its companion's scope.
            let scope_ifindex = route
                .next_hop_scope
                .as_ref()
                .filter(|_| matches!(route.next_hop, IpAddr::V6(v6) if v6.is_unicast_link_local()))
                .map(|scope| scope.ifindex);
            if seen.insert((route.next_hop, scope_ifindex)) {
                next_hops.push(FibInstallNextHop {
                    next_hop: route.next_hop,
                    link_local_next_hop: route.link_local_next_hop,
                    next_hop_scope: route.next_hop_scope.as_deref().cloned(),
                    peer: route.peer,
                    path_id: route.path_id,
                    weight: 1,
                });
                bandwidths.push(route.link_bandwidth());
            }
        }
        for (next_hop, weight) in next_hops
            .iter_mut()
            .zip(link_bandwidth_weights(weighted, &bandwidths))
        {
            next_hop.weight = weight;
        }
        FibInstallCandidate {
            best: best.clone(),
            next_hops,
        }
    }

    /// Build the per-prefix FIB install-candidate view: each Loc-RIB best plus
    /// the equal-cost (ECMP) next-hop set, bounded by `max_paths`. Loc-RIB holds
    /// only the single best per prefix, so the equal-cost siblings are gathered
    /// from the Adj-RIB-In snapshots (the same source `distribute_multipath_prefix`
    /// scans for Add-Path), filtered by `multipath_equal`. Output ordering: the
    /// best route's next-hop is always index 0; the remaining equal-cost siblings
    /// follow ordered by `(next_hop, peer, path_id)`. Deduped by next-hop *before*
    /// the `max_paths` cap.
    fn materialize_fib_install_candidates(
        &self,
        max_paths: u32,
        relax: bool,
        weighted: bool,
        canceled: &mut impl FnMut() -> bool,
    ) -> Option<Vec<crate::route::FibInstallCandidate>> {
        use crate::best_path::ranked_multipath_equal;

        if canceled() {
            debug!("FIB install-candidate query canceled before materialization");
            return None;
        }

        let cap = max_paths.max(1) as usize;
        let ranking = self.loc_rib.validation_ranking();
        let mut out = Vec::with_capacity(self.loc_rib.len());
        let mut peer_rib_work = 0;
        let mut sibling_work = 0;
        for (best_index, best) in self.loc_rib.iter().enumerate() {
            if best_index != 0 && canceled_at_stride(best_index, &mut *canceled) {
                debug!("FIB install-candidate query canceled during Loc-RIB materialization");
                return None;
            }
            let mut siblings = Vec::new();
            if cap > 1 {
                for rib in self.ribs.values() {
                    peer_rib_work += 1;
                    if canceled_at_stride(peer_rib_work, &mut *canceled) {
                        debug!("FIB install-candidate query canceled during ECMP peer-RIB walk");
                        return None;
                    }
                    for route in rib.iter_prefix(&best.prefix) {
                        sibling_work += 1;
                        if canceled_at_stride(sibling_work, &mut *canceled) {
                            debug!(
                                "FIB install-candidate query canceled during ECMP sibling gathering"
                            );
                            return None;
                        }
                        if ranked_multipath_equal(best, route, relax, ranking) {
                            siblings.push(route);
                        }
                    }
                }
            }
            out.push(Self::finish_fib_install_candidate(
                best, siblings, cap, weighted,
            ));
        }
        if canceled() {
            debug!("FIB install-candidate query canceled after materialization");
            return None;
        }
        Some(out)
    }

    pub(super) fn materialize_fib_install_candidates_page(
        &self,
        after: Option<Prefix>,
        max_paths: u32,
        relax: bool,
        weighted: bool,
        observed_version: Option<RoutePageVersion>,
        canceled: &mut impl FnMut() -> bool,
    ) -> Option<Result<FibInstallCandidatesPage, DataplanePageError>> {
        use crate::best_path::ranked_multipath_equal;

        if canceled() {
            return None;
        }
        let Some(observed_version) = observed_version else {
            return Some(Err(DataplanePageError::GenerationExhausted));
        };
        if !self.loc_rib.dataplane_prefix_index_enabled() {
            return Some(Err(DataplanePageError::IndexDisabled));
        }

        let cap = max_paths.clamp(1, DATAPLANE_PAGE_MAX_PATHS) as usize;
        let ranking = self.loc_rib.validation_ranking();
        let mut candidates = Vec::with_capacity(DATAPLANE_PAGE_MAX_PREFIXES);
        let mut next_hop_rows = 0usize;
        let mut prefix_visits = 0usize;
        let mut announcer_visits = 0usize;
        let mut sibling_visits = 0usize;
        let mut has_more = false;
        for best in self.loc_rib.iter_dataplane_ordered_after(after) {
            if dataplane_visit(&mut prefix_visits, &mut *canceled) {
                return None;
            }
            if candidates.len() == DATAPLANE_PAGE_MAX_PREFIXES
                || next_hop_rows == DATAPLANE_PAGE_MAX_NEXT_HOPS
            {
                has_more = true;
                break;
            }

            let mut siblings = Vec::new();
            if cap > 1 {
                // Count the announcing-peer index walk independently from the
                // routes it yields. This keeps cancellation bounded even when
                // many stale announcer entries produce no sibling rows.
                for _ in self.unicast_prefix_peers.peers(&best.prefix) {
                    #[cfg(test)]
                    self.dataplane_page_announcer_visits
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    if dataplane_visit(&mut announcer_visits, &mut *canceled) {
                        return None;
                    }
                }
                for route in Self::unicast_candidates(
                    &self.ribs,
                    &self.unicast_prefix_peers,
                    &best.prefix,
                    self.selection_deferred(prefix_family(&best.prefix)),
                ) {
                    #[cfg(test)]
                    self.dataplane_page_sibling_visits
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    if dataplane_visit(&mut sibling_visits, &mut *canceled) {
                        return None;
                    }
                    if ranked_multipath_equal(best, route, relax, ranking) {
                        siblings.push(route);
                    }
                }
            }
            let candidate = Self::finish_fib_install_candidate(best, siblings, cap, weighted);
            if !candidates.is_empty()
                && next_hop_rows.saturating_add(candidate.next_hops.len())
                    > DATAPLANE_PAGE_MAX_NEXT_HOPS
            {
                has_more = true;
                break;
            }
            next_hop_rows = next_hop_rows.saturating_add(candidate.next_hops.len());
            candidates.push(candidate);
        }
        if canceled() {
            return None;
        }
        let next_cursor = has_more.then(|| {
            candidates
                .last()
                .expect("a non-terminal dataplane page has a last candidate")
                .best
                .prefix
        });
        Some(Ok(FibInstallCandidatesPage {
            candidates,
            next_cursor,
            observed_version,
        }))
    }
    pub(super) fn handle_query_fib_install_candidates(
        &mut self,
        max_paths: u32,
        relax: bool,
        weighted: bool,
        deadline: tokio::time::Instant,
        reply: tokio::sync::oneshot::Sender<Vec<crate::route::FibInstallCandidate>>,
    ) {
        let candidates =
            self.materialize_fib_install_candidates(max_paths, relax, weighted, &mut || {
                reply.is_closed() || tokio::time::Instant::now() >= deadline
            });
        let Some(candidates) = candidates else {
            return;
        };
        if reply.send(candidates).is_err() {
            debug!("query caller dropped before receiving response");
        }
    }

    pub(super) fn handle_query_fib_install_candidates_page(
        &mut self,
        after: Option<Prefix>,
        max_paths: u32,
        relax: bool,
        weighted: bool,
        deadline: tokio::time::Instant,
        reply: tokio::sync::oneshot::Sender<Result<FibInstallCandidatesPage, DataplanePageError>>,
    ) {
        let observed_version = self.route_page_table_version;
        let page = self.materialize_fib_install_candidates_page(
            after,
            max_paths,
            relax,
            weighted,
            observed_version,
            &mut || reply.is_closed() || tokio::time::Instant::now() >= deadline,
        );
        let Some(page) = page else {
            debug!("FIB install-candidate page query canceled during materialization");
            return;
        };
        if reply.send(page).is_err() {
            debug!("query caller dropped before receiving response");
        }
    }

    pub(super) fn handle_query_dataplane_versions(
        &self,
        deadline: tokio::time::Instant,
        reply: tokio::sync::oneshot::Sender<Result<DataplaneVersions, DataplaneExactQueryError>>,
    ) {
        if reply.is_closed() || tokio::time::Instant::now() >= deadline {
            return;
        }
        let result = match (self.route_page_table_version, self.peer_group_version) {
            (Some(routes), Some(peer_groups)) => Ok(DataplaneVersions {
                routes,
                peer_groups,
            }),
            _ => Err(DataplaneExactQueryError::GenerationExhausted),
        };
        let _ = reply.send(result);
    }

    pub(super) fn handle_query_peer_groups_versioned(
        &self,
        deadline: tokio::time::Instant,
        reply: tokio::sync::oneshot::Sender<Result<VersionedPeerGroups, DataplaneExactQueryError>>,
    ) {
        let mut visits = 0usize;
        if reply.is_closed() || tokio::time::Instant::now() >= deadline {
            return;
        }
        let Some(observed_version) = self.peer_group_version else {
            let _ = reply.send(Err(DataplaneExactQueryError::GenerationExhausted));
            return;
        };
        let mut groups = HashMap::with_capacity(self.peer_group.len());
        for (&peer, group) in &self.peer_group {
            visits += 1;
            if canceled_at_stride(visits, &mut || {
                reply.is_closed() || tokio::time::Instant::now() >= deadline
            }) {
                return;
            }
            groups.insert(peer, group.clone());
        }
        if reply.is_closed() || tokio::time::Instant::now() >= deadline {
            return;
        }
        let _ = reply.send(Ok(VersionedPeerGroups {
            groups,
            observed_version,
        }));
    }

    pub(super) fn handle_query_best_routes_exact(
        &self,
        prefixes: Vec<Prefix>,
        deadline: tokio::time::Instant,
        reply: tokio::sync::oneshot::Sender<Result<ExactBestRoutes, DataplaneExactQueryError>>,
    ) {
        if prefixes.len() > DATAPLANE_PAGE_MAX_PREFIXES {
            let _ = reply.send(Err(DataplaneExactQueryError::BudgetExceeded));
            return;
        }
        let Some(observed_version) = self.route_page_table_version else {
            let _ = reply.send(Err(DataplaneExactQueryError::GenerationExhausted));
            return;
        };
        let mut routes = Vec::with_capacity(prefixes.len());
        for (index, prefix) in prefixes.into_iter().enumerate() {
            if index.is_multiple_of(FULL_SNAPSHOT_CANCELLATION_STRIDE)
                && (reply.is_closed() || tokio::time::Instant::now() >= deadline)
            {
                return;
            }
            routes.push(self.loc_rib.get(&prefix).cloned());
        }
        if reply.is_closed() || tokio::time::Instant::now() >= deadline {
            return;
        }
        let _ = reply.send(Ok(ExactBestRoutes {
            routes,
            observed_version,
        }));
    }

    pub(super) fn handle_query_fib_install_candidates_exact(
        &self,
        prefixes: Vec<Prefix>,
        max_paths: u32,
        relax: bool,
        weighted: bool,
        deadline: tokio::time::Instant,
        reply: tokio::sync::oneshot::Sender<
            Result<ExactFibInstallCandidates, DataplaneExactQueryError>,
        >,
    ) {
        use crate::best_path::ranked_multipath_equal;
        if reply.is_closed() || tokio::time::Instant::now() >= deadline {
            return;
        }
        let cap = max_paths.clamp(1, DATAPLANE_PAGE_MAX_PATHS) as usize;
        let ranking = self.loc_rib.validation_ranking();
        if prefixes.len() > DATAPLANE_PAGE_MAX_PREFIXES
            || prefixes.len().saturating_mul(cap) > DATAPLANE_PAGE_MAX_NEXT_HOPS
        {
            let _ = reply.send(Err(DataplaneExactQueryError::BudgetExceeded));
            return;
        }
        let Some(observed_version) = self.route_page_table_version else {
            let _ = reply.send(Err(DataplaneExactQueryError::GenerationExhausted));
            return;
        };
        let mut visits = 0usize;
        #[cfg(test)]
        let cancel_after = self
            .dataplane_exact_cancel_after_visits
            .load(std::sync::atomic::Ordering::Relaxed);
        #[cfg(not(test))]
        let cancel_after = 0usize;
        let mut candidates = Vec::with_capacity(prefixes.len());
        for prefix in prefixes {
            visits += 1;
            if canceled_at_stride(visits, &mut || {
                reply.is_closed()
                    || tokio::time::Instant::now() >= deadline
                    || cfg!(test) && cancel_after != 0 && visits >= cancel_after
            }) {
                return;
            }
            let Some(best) = self.loc_rib.get(&prefix) else {
                candidates.push(None);
                continue;
            };
            let mut siblings = Vec::new();
            if cap > 1 {
                for _ in self.unicast_prefix_peers.peers(&prefix) {
                    visits += 1;
                    if canceled_at_stride(visits, &mut || {
                        reply.is_closed()
                            || tokio::time::Instant::now() >= deadline
                            || cfg!(test) && cancel_after != 0 && visits >= cancel_after
                    }) {
                        return;
                    }
                }
                for route in Self::unicast_candidates(
                    &self.ribs,
                    &self.unicast_prefix_peers,
                    &prefix,
                    self.selection_deferred(prefix_family(&prefix)),
                ) {
                    visits += 1;
                    if canceled_at_stride(visits, &mut || {
                        reply.is_closed()
                            || tokio::time::Instant::now() >= deadline
                            || cfg!(test) && cancel_after != 0 && visits >= cancel_after
                    }) {
                        return;
                    }
                    if ranked_multipath_equal(best, route, relax, ranking) {
                        siblings.push(route);
                    }
                }
            }
            candidates.push(Some(Self::finish_fib_install_candidate(
                best, siblings, cap, weighted,
            )));
        }
        if reply.is_closed() || tokio::time::Instant::now() >= deadline {
            return;
        }
        let _ = reply.send(Ok(ExactFibInstallCandidates {
            candidates,
            best_routes: self.loc_rib.family_lens().unicast,
            observed_version,
        }));
    }
    pub(super) fn handle_query_peer_groups(
        &mut self,
        reply: tokio::sync::oneshot::Sender<std::collections::HashMap<PeerId, String>>,
    ) {
        if reply.send(self.peer_group.clone()).is_err() {
            debug!("query caller dropped before receiving peer-group map");
        }
    }
    pub(super) fn handle_explain_advertised_route(
        &mut self,
        peer: PeerId,
        prefix: Prefix,
        rd: Option<rustbgpd_wire::RouteDistinguisher>,
        labeled: bool,
        source: Option<crate::update::RouteSourceIdentity>,
        reply: tokio::sync::oneshot::Sender<
            Result<ExplainAdvertisedRoute, ExplainAdvertisedRouteError>,
        >,
    ) {
        if !self.peer_sendable_families.contains_key(&peer) {
            let _ = reply.send(Err(ExplainAdvertisedRouteError::NotFound(
                "peer not registered for outbound updates".to_string(),
            )));
            return;
        }
        if source.is_some() && (rd.is_some() || labeled) {
            let _ = reply.send(Err(ExplainAdvertisedRouteError::FailedPrecondition(
                "source selection is supported only for unicast Add-Path export explain"
                    .to_string(),
            )));
            return;
        }
        if rd.is_some() || labeled {
            let safi = if labeled {
                Safi::LabeledUnicast
            } else {
                Safi::MplsVpn
            };
            if self.add_path_send_max_for_family(peer, (prefix_family(&prefix).0, safi)) > 0 {
                let _ = reply.send(Err(ExplainAdvertisedRouteError::FailedPrecondition(
                    "export explain does not support VPN or labeled unicast with Add-Path send"
                        .to_string(),
                )));
                return;
            }
        }
        if let Some(source) = source {
            if self.add_path_send_max_for_prefix(peer, &prefix) == 0 {
                let _ = reply.send(Err(ExplainAdvertisedRouteError::FailedPrecondition(
                    format!("peer {peer} did not negotiate Add-Path send for this prefix family"),
                )));
                return;
            }
            let exists = self.ribs.get(&source.peer).is_some_and(|rib| {
                rib.iter_prefix(&prefix)
                    .any(|route| route.path_id == source.path_id)
            });
            if !exists {
                let _ = reply.send(Err(ExplainAdvertisedRouteError::NotFound(format!(
                    "source path {}/{} from {} with path ID {} not found in Adj-RIB-In",
                    prefix.addr_string(),
                    prefix.prefix_len(),
                    source.peer,
                    source.path_id
                ))));
                return;
            }
        }
        if (rd.is_none()
            && !labeled
            && self.unicast_admission_unknown_for_source(peer, &prefix, source))
            || (rd.is_some() && self.vpn_advertised_state_incomplete(peer))
        {
            let _ = reply.send(Err(ExplainAdvertisedRouteError::FailedPrecondition(
                "advertised state is resynchronizing; no admitted baseline is available"
                    .to_string(),
            )));
            return;
        }
        let mut explanation = match (rd, labeled) {
            (Some(rd), _) => self.explain_vpn_export(peer, prefix, rd),
            (None, true) => self.explain_labeled_export(peer, prefix),
            (None, false) => self.explain_unicast_export(peer, prefix, source),
        };
        let missing_policy =
            || distribution::missing_export_policy_stop(self.export_policy_for(peer));
        explanation.prefix_admission = explanation.prefix_admission.or_else(missing_policy);
        if (rd.is_some() || labeled)
            && let Some(route_peer) = explanation.route_peer
        {
            // These routes record no interface: name the source neighbor's.
            explanation.route_peer_interface = explanation
                .peer_scope
                .endpoint(route_peer)
                .and_then(|endpoint| endpoint.interface);
        } else if explanation.route_peer_interface.is_none()
            && let (Some(route_peer), Some(path_id)) =
                (explanation.route_peer, explanation.route_path_id)
        {
            explanation.route_peer_interface = self
                .ribs
                .get(&route_peer)
                .and_then(|rib| rib.get(&prefix, path_id))
                .and_then(crate::route::Route::peer_interface);
        }
        if reply.send(Ok(explanation)).is_err() {
            debug!("query caller dropped before receiving response");
        }
    }
    /// Answer [`crate::update::RibUpdate::QueryLocalRouteExport`].
    pub(super) fn handle_query_local_route_export(
        &mut self,
        keys: &[Option<(Prefix, u32)>],
        managed: Option<Vec<ExportDestination>>,
        resume: Option<(RouteExportCursor, RouteExportVersion)>,
        page_size: usize,
        reply: tokio::sync::oneshot::Sender<Result<RouteExportPage, RouteExportPageError>>,
    ) {
        let page = self.local_route_export_page(keys, managed, resume, page_size);
        if reply.send(page).is_err() {
            debug!("query caller dropped before receiving response");
        }
    }

    /// One page of per-destination export dispositions for the local routes
    /// `keys`: keys in query order, each key's destinations in order, at most
    /// `page_size` entries. A destination row costs one prefix-local export
    /// explain, or none for a managed peer that is not registered; a key with
    /// no local route, or with no destinations, is one entry with no rows.
    /// So the page size bounds the explains and every page makes progress.
    ///
    /// A resumed walk is served only while every key's route content, the
    /// outbound peer roster, the peers' export policy and other export
    /// settings, and the named managed peers match its first page, so a
    /// route removed mid-walk is not reported as never having existed and a
    /// peer that joins, leaves or becomes Established is neither skipped nor
    /// counted twice. Any page,
    /// including the first, is refused when the policy version moves while
    /// its rows are evaluated. Removing a route and restoring identical
    /// content between pages leaves the walk valid. Competing routes and
    /// delivery progress are sampled anew on each page.
    fn local_route_export_page(
        &mut self,
        keys: &[Option<(Prefix, u32)>],
        managed: Option<Vec<ExportDestination>>,
        resume: Option<(RouteExportCursor, RouteExportVersion)>,
        page_size: usize,
    ) -> Result<RouteExportPage, RouteExportPageError> {
        let (routes, version) = self.local_route_export_version(keys, managed.as_deref());
        self.local_export_page(
            &routes,
            version,
            managed,
            resume,
            page_size,
            Self::local_route_export,
        )
    }

    /// Answer [`crate::update::RibUpdate::QueryLocalFlowSpecExport`].
    pub(super) fn handle_query_local_flowspec_export(
        &mut self,
        keys: &[Option<crate::route::FlowSpecKey>],
        managed: Option<Vec<ExportDestination>>,
        resume: Option<(RouteExportCursor, RouteExportVersion)>,
        page_size: usize,
        reply: tokio::sync::oneshot::Sender<Result<RouteExportPage, RouteExportPageError>>,
    ) {
        let local = self.ribs.get(&LOCAL_PEER);
        let rules: Vec<_> = keys
            .iter()
            .map(|key| {
                key.as_ref()
                    .zip(local)
                    .and_then(|(key, rib)| {
                        rib.get_flowspec(&crate::route::FlowSpecRouteKey {
                            afi: key.afi,
                            rd: key.rd,
                            rule: key.rule.clone(),
                            path_id: 0,
                        })
                    })
                    .cloned()
            })
            .collect();
        let fingerprint = {
            use std::hash::{Hash, Hasher};
            let mut hasher = std::collections::hash_map::DefaultHasher::new();
            for rule in &rules {
                rule.as_ref().map(|rule| &rule.attributes).hash(&mut hasher);
            }
            hasher.finish()
        };
        let version = self.export_walk_version(fingerprint, managed.as_deref());
        let page = self.local_export_page(
            &rules,
            version,
            managed,
            resume,
            page_size,
            |manager, peer, destination, rule| {
                manager.local_flowspec_export(peer, destination, rule)
            },
        );
        if reply.send(page).is_err() {
            debug!("query caller dropped before receiving response");
        }
    }

    /// One page of the export walk over the local entries `routes` read
    /// under `version`; `export` gives one registered peer's row for one
    /// entry. See [`Self::local_route_export_page`] for the walk's contract.
    fn local_export_page<R>(
        &mut self,
        routes: &[Option<R>],
        version: RouteExportVersion,
        managed: Option<Vec<ExportDestination>>,
        resume: Option<(RouteExportCursor, RouteExportVersion)>,
        page_size: usize,
        mut export: impl FnMut(&mut Self, PeerId, &ExportCandidate, &R) -> PeerRouteExport,
    ) -> Result<RouteExportPage, RouteExportPageError> {
        let (cursor, expected) = resume.unzip();
        if expected.is_some_and(|expected| expected != version)
            || cursor
                .as_ref()
                .is_some_and(|cursor| cursor.key >= routes.len())
        {
            return Err(RouteExportPageError::Invalidated);
        }
        let managed = managed.unwrap_or_default();
        let RouteExportCursor { key: start, after } = cursor.unwrap_or_default();
        let mut budget = page_size.clamp(1, ROUTE_QUERY_MAX_PAGE_SIZE);
        // At most two bounded selections per page, each keeping only the
        // `budget + 1` smallest destinations: one after the cursor for the
        // resumed key, one from the start for every later key. A later key
        // never needs more than the budget left, so the second selection's
        // prefix serves them all.
        let mut resumed = after.map(|(peer, scope)| {
            smallest_destinations_after(
                self.export_candidates(&managed),
                Some(&ExportCandidate {
                    addr: peer,
                    scope,
                    peer: Some(PeerId::LOCAL),
                }),
                budget + 1,
            )
        });
        let mut from_start: Option<Vec<ExportCandidate>> = None;
        #[cfg(test)]
        if let Some(hook) = BEFORE_EXPORT_ROWS.take() {
            hook();
        }
        let mut listed = Vec::new();
        let mut next = None;
        for (index, route) in routes.iter().enumerate().skip(start) {
            if budget == 0 {
                next = Some(RouteExportCursor {
                    key: index,
                    after: None,
                });
                break;
            }
            let mut entry = LocalRouteExports {
                key: index,
                found: route.is_some(),
                peers: Vec::new(),
            };
            let Some(route) = route else {
                budget -= 1;
                listed.push(entry);
                continue;
            };
            // The cursor applies only to the key it was issued in, which is
            // the first one this page visits.
            let after_cursor;
            let remaining: &[ExportCandidate] = if let Some(selected) =
                resumed.take().filter(|_| index == start)
            {
                after_cursor = selected;
                &after_cursor
            } else {
                from_start.get_or_insert_with(|| {
                    smallest_destinations_after(self.export_candidates(&managed), None, budget + 1)
                })
            };
            let take = remaining.len().min(budget);
            budget -= take.max(1);
            entry.peers = remaining[..take]
                .iter()
                .map(|candidate| match candidate.peer {
                    Some(peer) => export(self, peer, candidate, route),
                    None => not_established_export(candidate.addr, candidate.scope.clone()),
                })
                .collect();
            listed.push(entry);
            if take < remaining.len() {
                let last = &remaining[take - 1];
                next = Some(RouteExportCursor {
                    key: index,
                    after: Some((last.addr, last.scope.clone())),
                });
                break;
            }
        }
        // A dataset refresh or an encoder profile change is not a RIB
        // message: it can land while the rows above evaluate, each pinning
        // datasets or an encoder snapshot on its own. Recheck so no page,
        // first or last, mixes generations or carries a version its rows
        // were not read under. Routes, roster and managed peers are fixed
        // for this call.
        if self.export_policy_version() != version.policy {
            return Err(RouteExportPageError::Invalidated);
        }
        Ok(RouteExportPage {
            routes: listed,
            next,
            version,
        })
    }

    /// The local routes of `keys`, in order, and the walk version a page
    /// reads under them and the named `managed` peers.
    fn local_route_export_version(
        &self,
        keys: &[Option<(Prefix, u32)>],
        managed: Option<&[ExportDestination]>,
    ) -> (Vec<Option<crate::route::Route>>, RouteExportVersion) {
        let local = self.ribs.get(&LOCAL_PEER);
        let routes: Vec<Option<crate::route::Route>> = keys
            .iter()
            .map(|key| {
                let (prefix, path_id) = key.as_ref()?;
                local.and_then(|rib| {
                    rib.iter_prefix(prefix)
                        .find(|route| route.path_id == *path_id)
                        .cloned()
                })
            })
            .collect();
        let version = self.export_walk_version(local_routes_fingerprint(&routes), managed);
        (routes, version)
    }

    /// The version an export walk reads under, given its entries'
    /// fingerprint and the named `managed` peers.
    fn export_walk_version(
        &self,
        route: u64,
        managed: Option<&[ExportDestination]>,
    ) -> RouteExportVersion {
        RouteExportVersion {
            roster: self.outbound_roster_generation,
            route,
            policy: self.export_policy_version(),
            managed: managed.map_or(0, |peers| {
                use std::hash::{Hash, Hasher};
                let mut hasher = std::collections::hash_map::DefaultHasher::new();
                peers.hash(&mut hasher);
                hasher.finish() | 1
            }),
        }
    }

    /// Every destination of an export walk, unordered, with whether it is
    /// registered for outbound updates: the registered sessions, then each
    /// `managed` peer as unregistered. A managed peer that a registered
    /// session also covers appears in both forms; the bounded selection
    /// ([`smallest_destinations_after`]) keeps the registered one. Nothing
    /// is collected.
    fn export_candidates<'a>(
        &'a self,
        managed: &'a [ExportDestination],
    ) -> impl Iterator<Item = ExportCandidate> + 'a {
        let registered = self
            .peer_sendable_families
            .keys()
            .map(|&peer| ExportCandidate {
                addr: peer.addr(),
                scope: self.session_peer_scope(peer).peer_interface(),
                peer: Some(peer),
            });
        let unregistered = managed.iter().map(|(addr, scope)| ExportCandidate {
            addr: *addr,
            scope: scope.clone(),
            peer: None,
        });
        registered.chain(unregistered)
    }

    /// [`RouteExportVersion::policy`]: the installed export chains' change
    /// version, the registered peers' export-settings generation, and the
    /// summed generations of every dataset the registered peers' export
    /// chains and attached conditional-advertisement `advertise_policy`
    /// chains read, and of their sessions' exact export encoders. A
    /// suppressing gate evaluates its `advertise_policy` live, so refreshing
    /// a dataset only that policy reads changes no applied state. A dataset
    /// swap or a session's encoder profile change is visible to the next
    /// explain before the RIB hears of it, so those generations are read
    /// directly; each only grows, so any change moves its sum.
    fn export_policy_version(&self) -> u64 {
        use std::hash::{Hash, Hasher};
        let peers = self.peer_sendable_families.keys();
        let datasets = peers
            .clone()
            .flat_map(|&peer| {
                self.export_chains
                    .for_peer(peer)
                    .into_iter()
                    .chain(self.attached_advertise_policies(peer))
            })
            .flat_map(|chain| chain.compiled().referenced_datasets())
            .fold(0u64, |sum, slot| {
                sum.wrapping_add(slot.handle.pin().generation)
            });
        let encoders = peers
            .filter_map(|peer| self.peer_export_encoders.get(peer))
            .fold(0u64, |sum, encoder| {
                sum.wrapping_add(encoder.snapshot().generation())
            });
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        (
            self.export_chains.version(),
            self.export_settings_generation,
            datasets,
            encoders,
        )
            .hash(&mut hasher);
        hasher.finish()
    }

    /// An Add-Path peer explains the exact source. A per-client walk
    /// explains its winner, but can also report why the local path lost.
    fn explain_local_export(
        &mut self,
        peer: PeerId,
        prefix: Prefix,
        source: crate::update::RouteSourceIdentity,
    ) -> (
        ExplainAdvertisedRoute,
        Option<(crate::update::ExportGateStep, Vec<String>)>,
    ) {
        let add_path = self.add_path_send_max_for_prefix(peer, &prefix) > 0;
        let mut stop = None;
        let explanation = self.explain_unicast_export_probed(
            peer,
            prefix,
            add_path.then_some(source),
            (!add_path).then_some(source.path_id),
            &mut stop,
        );
        (explanation, stop)
    }

    /// The first stop on the aggregate ladder, when the per-client walk did
    /// not already record the injected path's own stop.
    fn local_export_stop(
        explanation: &ExplainAdvertisedRoute,
    ) -> Option<&crate::update::ExportGateStep> {
        explanation
            .gates
            .iter()
            .find(|step| step.verdict == crate::update::ExportGateVerdict::Stop)
    }

    /// Whether the row reports another source's selected path instead of the
    /// injected path's own stop. A per-client winner that passed OTC egress
    /// leaves no path selected and quotes the first OTC stop.
    fn local_export_other_source(
        explanation: &ExplainAdvertisedRoute,
        local_candidate_stop: Option<&(crate::update::ExportGateStep, Vec<String>)>,
        ladder_stop: Option<&crate::update::ExportGateStep>,
        route_path_id: u32,
    ) -> bool {
        explanation.source.is_none()
            && explanation.route_peer.is_some()
            && (explanation.route_peer, explanation.route_path_id)
                != (Some(LOCAL_PEER), Some(route_path_id))
            && (local_candidate_stop.is_none()
                || ladder_stop.is_none_or(|step| step.code != "otc_egress_blocked"))
    }

    /// Export row for a local route held by graceful-restart selection
    /// deferral: committed when an admitted row survives, pending otherwise.
    fn local_deferred_export(
        &mut self,
        peer: PeerId,
        destination: &ExportCandidate,
        route: &crate::route::Route,
        resyncing: bool,
    ) -> PeerRouteExport {
        use RouteExportDisposition::{Committed, Pending};
        let prefix = route.prefix;
        let source = crate::update::RouteSourceIdentity {
            peer: LOCAL_PEER,
            path_id: route.path_id,
        };
        let row = |disposition, reason: &str, explain_code, detail: String| PeerRouteExport {
            peer: destination.addr,
            peer_interface: destination.scope.clone(),
            disposition,
            reason: reason.to_string(),
            explain_code,
            detail,
            advertised_path_id: 0,
            deny_validation: Vec::new(),
        };
        // A row admitted before the hold stays in the Adj-RIB-Out; the
        // source-scoped explain finds it at its frozen outbound path ID.
        let explanation = self
            .held_local_export_known(peer, route, resyncing)
            .then(|| self.explain_unicast_export(peer, prefix, Some(source)));
        if let Some(explanation) = explanation.filter(|explanation| {
            explanation.decision == crate::update::ExplainDecision::Advertise
                && explanation.already_advertised
        }) {
            return PeerRouteExport {
                advertised_path_id: explanation.path_id,
                ..row(Committed, "", "", "in the peer's Adj-RIB-Out".to_string())
            };
        }
        row(
            Pending,
            "selection_deferred",
            "selection_deferred",
            "route awaits graceful-restart selection deferral".to_string(),
        )
    }

    /// The export disposition of the local `route` toward one registered
    /// peer. Committed means the explain found an identical entry for this
    /// exact source in the peer's Adj-RIB-Out (or its group view); a route
    /// from any other source, or another local path ID, never counts.
    fn local_route_export(
        &mut self,
        peer: PeerId,
        destination: &ExportCandidate,
        route: &crate::route::Route,
    ) -> PeerRouteExport {
        use RouteExportDisposition::{Committed, Pending, Withheld};
        let prefix = route.prefix;
        let family = prefix_family(&prefix);
        let row = |disposition, reason: &str, explain_code, detail: String| PeerRouteExport {
            peer: destination.addr,
            peer_interface: destination.scope.clone(),
            disposition,
            reason: reason.to_string(),
            explain_code,
            detail,
            advertised_path_id: 0,
            deny_validation: Vec::new(),
        };
        if let Some((reason, detail)) = self.unexported_family(peer, family) {
            return row(Withheld, &reason, "family_not_sendable", detail);
        }
        let source = crate::update::RouteSourceIdentity {
            peer: LOCAL_PEER,
            path_id: route.path_id,
        };
        let resyncing = (self.dirty_peers.contains(&peer)
            && !self.selection_partial_caught_up(peer))
            || self.private_reload_since(peer).is_some()
            || self.outbound_channel_gone(peer)
            || self.unicast_admission_unknown_for_source(peer, &prefix, Some(source));
        if self.selection_deferred(family) && !unicast_deferral_exempt(route) {
            return self.local_deferred_export(peer, destination, route, resyncing);
        }
        if resyncing {
            return row(
                Pending,
                "outbound_resync",
                "",
                "outbound delivery to this peer is resynchronizing".to_string(),
            );
        }
        let (explanation, local_candidate_stop) = self.explain_local_export(peer, prefix, source);
        let ladder_stop = Self::local_export_stop(&explanation);
        let other_source = Self::local_export_other_source(
            &explanation,
            local_candidate_stop.as_ref(),
            ladder_stop,
            route.path_id,
        );
        if other_source {
            let code = ladder_stop.map_or("", |step| step.code);
            row(
                Withheld,
                "not_selected",
                code,
                format!(
                    "this peer's selected path is from {} with path ID {}",
                    explanation.route_peer.unwrap_or(LOCAL_PEER),
                    explanation.route_path_id.unwrap_or_default()
                ),
            )
        } else if explanation.decision == crate::update::ExplainDecision::Advertise {
            if explanation.already_advertised {
                PeerRouteExport {
                    advertised_path_id: explanation.path_id,
                    ..row(Committed, "", "", "in the peer's Adj-RIB-Out".to_string())
                }
            } else {
                row(
                    Pending,
                    "not_yet_committed",
                    "",
                    "export is staged but the peer's Adj-RIB-Out does not hold it yet".to_string(),
                )
            }
        } else {
            let code = local_candidate_stop
                .as_ref()
                .map(|(step, _)| step)
                .or(ladder_stop)
                .map_or("", |step| step.code);
            let (disposition, reason) = self.stopped_export_reason(peer, route, &explanation, code);
            let (detail, deny_validation) = match local_candidate_stop {
                Some((step, codes)) => (step.detail, codes),
                None => (
                    ladder_stop.map_or_else(String::new, |step| step.detail.clone()),
                    explanation.deny_validation,
                ),
            };
            PeerRouteExport {
                deny_validation,
                ..row(disposition, &reason, code, detail)
            }
        }
    }

    /// The export disposition of the local `FlowSpec` `rule` toward one
    /// registered peer. Committed means the peer's Adj-RIB-Out holds this
    /// key from the local source with the attributes export would send now.
    fn local_flowspec_export(
        &self,
        peer: PeerId,
        destination: &ExportCandidate,
        rule: &crate::route::FlowSpecRoute,
    ) -> PeerRouteExport {
        use RouteExportDisposition::{Committed, Pending, Withheld};
        let family = rule.family();
        let row = |disposition, reason: &str, explain_code, detail: String| PeerRouteExport {
            peer: destination.addr,
            peer_interface: destination.scope.clone(),
            disposition,
            reason: reason.to_string(),
            explain_code,
            detail,
            advertised_path_id: 0,
            deny_validation: Vec::new(),
        };
        if let Some((reason, detail)) = self.unexported_family(peer, family) {
            return row(Withheld, &reason, "family_not_sendable", detail);
        }
        if (self.dirty_peers.contains(&peer) && !self.selection_partial_caught_up(peer))
            || self.outbound_channel_gone(peer)
        {
            return row(
                Pending,
                "outbound_resync",
                "",
                "outbound delivery to this peer is resynchronizing".to_string(),
            );
        }
        let key = rule.selection_key();
        let export = match self.loc_rib.get_flowspec(&key) {
            None => row(
                Withheld,
                "not_selected",
                "no_best_route",
                "no rule is selected for this FlowSpec key".to_string(),
            ),
            Some(best) if best.peer != LOCAL_PEER => row(
                Withheld,
                "not_selected",
                "",
                format!("the selected rule for this key is from {}", best.peer),
            ),
            Some(best) => match self.explain_flowspec_export(peer, best) {
                Err(stop) => {
                    let reason = match stop.code {
                        "policy_denied" | "rfc8212_missing_export_policy" => "export_policy",
                        _ => "export_rule",
                    };
                    PeerRouteExport {
                        deny_validation: stop.deny_validation,
                        ..row(Withheld, reason, stop.code, stop.detail)
                    }
                }
                Ok(announced) => match self
                    .adj_ribs_out
                    .get(&peer)
                    .and_then(|rib_out| rib_out.get_flowspec(&key))
                {
                    Some(held)
                        if held.peer == LOCAL_PEER && held.attributes == announced.attributes =>
                    {
                        row(Committed, "", "", "in the peer's Adj-RIB-Out".to_string())
                    }
                    _ if self.peer_unexportable.get(&peer).is_some_and(|keys| {
                        keys.contains(&ExactExportKey::FlowSpec(key.clone()))
                    }) =>
                    {
                        row(
                            Withheld,
                            "exact_export_rejected",
                            "exact_export_rejected",
                            "the session's encoder cannot carry this rule".to_string(),
                        )
                    }
                    _ => row(
                        Pending,
                        "not_yet_committed",
                        "",
                        "export is staged but the peer's Adj-RIB-Out does not hold it yet"
                            .to_string(),
                    ),
                },
            },
        };
        // No `selection_deferred_export`: injected FlowSpec selection is not
        // deferred (ADR-0141 amendment), so this disposition is already final.
        export
    }

    /// Reason and detail when the peer's session does not export `family`
    /// at all: withheld by the session, or never negotiated. No resync or
    /// selection deferral can change either, so they are checked first.
    fn unexported_family(&self, peer: PeerId, family: (Afi, Safi)) -> Option<(String, String)> {
        let label = rustbgpd_wire::family_label(family.0, family.1).unwrap_or("this family");
        if let Some((_, code)) = self
            .registered_withheld_families(peer)
            .iter()
            .find(|(withheld, _)| *withheld == family)
        {
            return Some((
                format!("family_suppressed:{}", code.as_str()),
                format!("the session negotiated {label} but withholds the family from export"),
            ));
        }
        (!self
            .peer_sendable_families
            .get(&peer)
            .is_some_and(|families| families.contains(&family)))
        .then(|| {
            (
                "family_not_negotiated".to_string(),
                format!("the session did not negotiate {label}"),
            )
        })
    }

    /// The bounded disposition reason for an export explain that stopped
    /// this route at the gate named `code`.
    fn stopped_export_reason(
        &self,
        peer: PeerId,
        route: &crate::route::Route,
        explanation: &ExplainAdvertisedRoute,
        code: &str,
    ) -> (RouteExportDisposition, String) {
        let reason = match code {
            "orf_pending" => return (RouteExportDisposition::Pending, code.to_string()),
            "family_not_sendable" => "family_not_negotiated".to_string(),
            "policy_denied" | "rfc8212_missing_export_policy" | "per_client_all_denied" => {
                "export_policy".to_string()
            }
            crate::update::OUTBOUND_PREFIX_LIMIT_REACHED => "outbound_prefix_limit".to_string(),
            "exact_export_rejected" => self
                .exact_export_rejection_reason(peer, route, explanation)
                .map_or_else(
                    || "exact_export_rejected".to_string(),
                    |reason| format!("exact_export_rejected:{reason}"),
                ),
            "beyond_send_max" | "no_best_route" | "no_orr_candidate" => "not_selected".to_string(),
            _ => "export_rule".to_string(),
        };
        (RouteExportDisposition::Withheld, reason)
    }

    /// The exact-export reason for a route the peer's overlay rejected,
    /// re-probed with the session's live encoder. `None` when the probe no
    /// longer reproduces the rejection.
    fn exact_export_rejection_reason(
        &self,
        peer: PeerId,
        route: &crate::route::Route,
        explanation: &ExplainAdvertisedRoute,
    ) -> Option<&'static str> {
        let snapshot = self.peer_export_encoders.get(&peer)?.snapshot();
        let (mut modified, action) =
            distribution::ExportMemo::default().apply(route, &explanation.modifications);
        modified.path_id = explanation.path_id;
        distribution::rs_control::rs_control_route_rewrite(
            &mut modified,
            route.large_communities(),
            self.rs_control_context(peer),
        );
        snapshot
            .probe_announcement(crate::update::ExactExportCandidate::Unicast {
                route: &modified,
                next_hop_override: action.as_ref(),
            })
            .err()
            .map(|error| error.code().as_str())
    }
    /// A gate-ladder explanation for a family whose advertisement is
    /// still held by the RFC 5291 §6 initial-ORF gate — live staging
    /// skips the family wholesale, before any per-prefix work.
    fn orf_gated_explain(
        peer: PeerId,
        prefix: Prefix,
        rd: Option<rustbgpd_wire::RouteDistinguisher>,
    ) -> ExplainAdvertisedRoute {
        let mut trace = distribution::ExportGateTrace::default();
        trace.gates.push(crate::update::ExportGateStep {
            gate: "orf_gate",
            code: "orf_pending",
            verdict: crate::update::ExportGateVerdict::Stop,
            detail: "peer negotiated ORF for this family; advertisement is deferred until \
                     its first ROUTE-REFRESH lifts the gate (RFC 5291 §6)"
                .to_string(),
        });
        trace.into_explain(peer, prefix, rd, None)
    }
    /// Exact EVPN explain walks peers but retains at most a winner and comparison.
    pub(super) fn explain_evpn_route(
        &self,
        key: rustbgpd_wire::EvpnRouteKey,
        received_from: Option<PeerId>,
        advertised_to: Option<PeerId>,
        srv6_argument_companion: Option<rustbgpd_wire::EvpnRouteKey>,
    ) -> crate::update::ExplainEvpnRoute {
        use crate::loc_rib::{evpn_cmp_with_reason, evpn_reason_detail};
        let candidates = || self.ribs.values().filter_map(|rib| rib.get_evpn(&key));
        let candidate_count = candidates().count();
        let selection_best = candidates()
            .filter(|route| crate::srv6::evpn_eligible(route))
            .min_by(|a, b| evpn_cmp_with_reason(a, b).0);
        let received = received_from.and_then(|peer| self.ribs.get(&peer)?.get_evpn(&key));
        let compared = match (selection_best, received_from, received) {
            (Some(best), _, Some(source)) if source.peer != best.peer => Some(source),
            (_, Some(_), None) | (None, _, _) => None,
            (Some(best), _, _) => candidates()
                .filter(|route| route.peer != best.peer)
                .filter(|route| crate::srv6::evpn_eligible(route))
                .min_by(|a, b| evpn_cmp_with_reason(a, b).0),
        };
        let (reason, reason_detail) = match (selection_best, compared) {
            _ if received.is_some_and(|route| !crate::srv6::evpn_eligible(route))
                || (selection_best.is_none() && candidate_count != 0) =>
            {
                (
                    Some(crate::best_path::BestPathReason::Srv6SidInvalid),
                    crate::srv6::INVALID_DETAIL.to_string(),
                )
            }
            (Some(best), Some(other)) => {
                let (_, reason) = evpn_cmp_with_reason(best, other);
                (Some(reason), evpn_reason_detail(reason, best, other))
            }
            _ if received_from.is_some() && received.is_none() =>
                (None, "requested source has no retained accepted route; import rejection history is not retained".to_string()),
            (Some(_), None) => (None, "only eligible candidate".to_string()),
            _ => (None, "no retained accepted candidates; absence does not establish whether a peer sent the route".to_string()),
        };
        crate::update::ExplainEvpnRoute {
            peer_scope: crate::PeerScope::capture(),
            key,
            received_from,
            received: received.cloned(),
            best: self.loc_rib.get_evpn(&key).cloned(),
            selection_best: selection_best.cloned(),
            compared: compared.cloned(),
            candidate_count,
            reason,
            reason_detail,
            selection_deferred: self.selection_deferred((Afi::L2Vpn, Safi::Evpn)),
            export: advertised_to.map(|peer| self.explain_evpn_export(key, peer)),
            srv6_argument: srv6_argument_companion.map(|companion| {
                self.explain_srv6_argument(key, companion, received_from, advertised_to)
            }),
        }
    }

    /// Both exact keys are read in this actor turn, from the same committed
    /// table. Fresh selection and export dry-runs are not composition inputs.
    fn explain_srv6_argument(
        &self,
        key: rustbgpd_wire::EvpnRouteKey,
        companion_key: rustbgpd_wire::EvpnRouteKey,
        received_from: Option<PeerId>,
        advertised_to: Option<PeerId>,
    ) -> crate::update::ExplainSrv6Argument {
        use crate::update::RouteQueryScope;
        let scope = if let Some(peer) = received_from {
            RouteQueryScope::Received { peer: Some(peer) }
        } else if let Some(peer) = advertised_to {
            RouteQueryScope::Advertised { peer }
        } else {
            RouteQueryScope::Best
        };
        let lookup = |key: &rustbgpd_wire::EvpnRouteKey| match scope {
            RouteQueryScope::Received { peer: Some(peer) } => self.ribs.get(&peer)?.get_evpn(key),
            RouteQueryScope::Advertised { peer } => self.adj_ribs_out.get(&peer)?.get_evpn(key),
            RouteQueryScope::Best => self.loc_rib.get_evpn(key),
            RouteQueryScope::Received { peer: None } => None,
        };
        let companion = lookup(&companion_key);
        let result = crate::srv6::inspect_argument_pair(lookup(&key), companion);
        let mut companion = companion.cloned();
        self.refresh_advertised_fields(scope, companion.as_mut_slice());
        crate::update::ExplainSrv6Argument {
            companion_key,
            companion,
            scope,
            status: result.status,
            detail: result.detail.to_string(),
            sid: result.sid,
            association: "caller_selected",
        }
    }

    fn explain_evpn_export(
        &self,
        key: rustbgpd_wire::EvpnRouteKey,
        peer: PeerId,
    ) -> crate::update::ExplainEvpnExport {
        use crate::update::{ExplainDecision, ExplainReason, ExportGateStep, ExportGateVerdict};
        let empty = AdjRibOut::new(peer);
        let rib_out = self.adj_ribs_out.get(&peer).unwrap_or(&empty);
        let mut trace = distribution::ExportGateTrace::default();
        if self.outbound_peers.contains_key(&peer) {
            let mut target = distribution::ExportTarget::Explain {
                peer,
                peer_asn: self.peer_asn.get(&peer).copied(),
                peer_group: self.peer_group.get(&peer).map(String::as_str),
                local_role: self.peer_local_roles.get(&peer).copied().flatten(),
                snapshot: None,
                trace: &mut trace,
            };
            Self::stage_evpn_routes(
                &self.loc_rib,
                rib_out,
                &self.peer_is_rr_client,
                &HashSet::from([key]),
                &mut target,
                self.peer_is_ebgp.get(&peer).copied().unwrap_or(true),
                self.rfc1997_export(peer),
                self.peer_is_rr_client.get(&peer).copied().unwrap_or(false),
                self.cluster_id,
                self.peer_sendable_families.get(&peer),
                self.peer_advertised_llgr_families.get(&peer),
                self.export_policy_for(peer),
                self.rtc_export_filter(peer, self.peer_sendable_families.get(&peer))
                    .as_ref(),
                &mut Vec::new(),
                &mut Vec::new(),
                false,
            );
        } else {
            trace.gates.push(ExportGateStep {
                gate: "destination",
                code: "destination_unavailable",
                verdict: ExportGateVerdict::Stop,
                detail: "destination has no active outbound session".to_string(),
            });
        }
        let mut received = self
            .ribs
            .values()
            .filter_map(|rib| rib.get_evpn(&key))
            .peekable();
        if received.peek().is_some() && received.all(|route| !crate::srv6::evpn_eligible(route)) {
            trace.gates.push(crate::update::ExportGateStep {
                gate: "srv6_service",
                code: "srv6_sid_invalid",
                verdict: ExportGateVerdict::Stop,
                detail: crate::srv6::INVALID_DETAIL.to_string(),
            });
        }
        let (mut decision, mut reasons) = trace.decision_and_reasons();
        if decision == ExplainDecision::Advertise
            && self
                .peer_unexportable
                .get(&peer)
                .is_some_and(|rejected| rejected.contains(&ExactExportKey::Evpn(key)))
        {
            let detail = "the active session's exact wire encoder rejected this post-policy route"
                .to_string();
            decision = ExplainDecision::Deny;
            trace.staged_evpn = None;
            trace.suppressed_identical = false;
            reasons = vec![ExplainReason {
                code: "exact_export_rejected",
                message: detail.clone(),
            }];
            trace.gates.push(ExportGateStep {
                gate: "exact_export",
                code: "exact_export_rejected",
                verdict: ExportGateVerdict::Stop,
                detail,
            });
        }
        let mut advertised = rib_out.get_evpn(&key).cloned();
        AdvertisedRow::refresh_live_fields(self, peer, advertised.as_mut_slice());
        crate::update::ExplainEvpnExport {
            peer,
            decision,
            reasons,
            gates: trace.gates,
            modifications: trace.modifications,
            staged: trace.staged_evpn,
            advertised,
            already_advertised: trace.suppressed_identical,
            outbound_dirty: self.dirty_peers.contains(&peer),
        }
    }

    fn apply_exact_export_overlay_to_explain(
        &self,
        peer: PeerId,
        key: &ExactExportKey,
        mut explanation: ExplainAdvertisedRoute,
    ) -> ExplainAdvertisedRoute {
        if explanation.decision != crate::update::ExplainDecision::Advertise
            || !self
                .peer_unexportable
                .get(&peer)
                .is_some_and(|rejected| rejected.contains(key))
        {
            return explanation;
        }
        let detail =
            "the active session's exact wire encoder rejected this post-policy route".to_string();
        explanation.decision = crate::update::ExplainDecision::Deny;
        explanation.already_advertised = false;
        explanation.reasons = vec![crate::update::ExplainReason {
            code: "exact_export_rejected",
            message: detail.clone(),
        }];
        explanation.gates.push(crate::update::ExportGateStep {
            gate: "exact_export",
            code: "exact_export_rejected",
            verdict: crate::update::ExportGateVerdict::Stop,
            detail,
        });
        explanation
    }

    /// Name `local_ipv6_nexthop` when the family gate stopped IPv6 unicast
    /// only because the registered session withheld it for lack of a next
    /// hop. The code, decision, other gates, other withheld reasons and a
    /// genuinely unnegotiated family keep their existing explanation.
    fn annotate_withheld_ipv6_stop(&self, peer: PeerId, explanation: &mut ExplainAdvertisedRoute) {
        let family = (Afi::Ipv6, Safi::Unicast);
        if prefix_family(&explanation.prefix) != family
            || explanation.decision != crate::update::ExplainDecision::UnsupportedFamily
            || !self.registered_withheld_families(peer).contains(&(
                family,
                crate::update::ExactExportErrorCode::MissingIpv6NextHop,
            ))
        {
            return;
        }
        let Some(gate) = explanation.gates.iter_mut().find(|step| {
            step.gate == "family"
                && step.code == "family_not_sendable"
                && step.verdict == crate::update::ExportGateVerdict::Stop
        }) else {
            return;
        };
        let message =
            "IPv6 unicast export withheld: no usable IPv6 next hop; set local_ipv6_nexthop";
        message.clone_into(&mut gate.detail);
        for reason in &mut explanation.reasons {
            if reason.code == "family_not_sendable" {
                message.clone_into(&mut reason.message);
            }
        }
    }

    /// Apply the live unicast commit gates after the staging dry run.
    fn apply_unicast_export_overlays_to_explain(
        &self,
        peer: PeerId,
        explanation: ExplainAdvertisedRoute,
    ) -> ExplainAdvertisedRoute {
        let mut explanation = self.apply_exact_export_overlay_to_explain(
            peer,
            &ExactExportKey::Unicast(explanation.prefix, explanation.path_id),
            explanation,
        );
        self.annotate_withheld_ipv6_stop(peer, &mut explanation);
        explanation.prefix_admission = self.outbound_limit_stop(peer, &explanation.prefix);
        if explanation.decision != crate::update::ExplainDecision::Advertise {
            return explanation;
        }
        let Some(step) = explanation.prefix_admission.clone() else {
            return explanation;
        };
        explanation.decision = crate::update::ExplainDecision::Deny;
        explanation.already_advertised = false;
        explanation.reasons = vec![crate::update::ExplainReason {
            code: crate::update::OUTBOUND_PREFIX_LIMIT_REACHED,
            message: step.detail.clone(),
        }];
        explanation.gates.push(step);
        explanation
    }

    fn outbound_limit_stop(
        &self,
        peer: PeerId,
        prefix: &Prefix,
    ) -> Option<crate::update::ExportGateStep> {
        let (limit, usage) = self.outbound_limit_withholds(peer, prefix)?;
        let usage = if usage == usize::MAX {
            "unknown during recovery".to_string()
        } else {
            usage.to_string()
        };
        Some(crate::update::ExportGateStep {
            gate: "outbound_prefix_limit",
            code: crate::update::OUTBOUND_PREFIX_LIMIT_REACHED,
            verdict: crate::update::ExportGateVerdict::Stop,
            detail: format!(
                "{} outbound prefix limit reached for peer {}: limit {limit}, usage {usage}",
                super::outbound_prefix_limits::family_label(prefix_family(prefix).0),
                peer.label()
            ),
        })
    }

    /// ADR-0113 commit gate: `Some((limit, usage))` when `peer`'s outbound
    /// prefix limit withholds `prefix` — its family is at the cap and the
    /// prefix holds no admitted slot.
    fn outbound_limit_withholds(
        &self,
        peer: PeerId,
        prefix: &Prefix,
    ) -> Option<(std::num::NonZeroU32, usize)> {
        let afi = prefix_family(prefix).0;
        let limits = self.outbound_prefix_limits.get(&peer)?;
        let limit = limits.family(afi)?.configured_limit()?;
        let grouped = self.grouped_member_of(peer).is_some();
        // A peer that left its group behind its writer keeps the bounded set
        // until its private table is resynced; commits read that set too.
        let admitted = if grouped || limits.grouped_len(afi) != 0 {
            limits.grouped_contains(prefix)
        } else {
            self.adj_ribs_out
                .get(&peer)
                .is_some_and(|rib| rib.iter_prefix(prefix).next().is_some())
        };
        let usage = self.outbound_family_usage(peer, afi, grouped);
        (!admitted && usage >= usize::try_from(limit.get()).unwrap_or(usize::MAX))
            .then_some((limit, usage))
    }

    fn held_local_export_known(
        &self,
        peer: PeerId,
        route: &crate::route::Route,
        resyncing: bool,
    ) -> bool {
        if self.grouped_member_of(peer).is_none() {
            return !resyncing;
        }
        !self.outbound_channel_gone(peer)
            && (!self
                .grouped_unicast_admission_unknown(peer, || Some(prefix_family(&route.prefix).0))
                || self
                    .frozen_group_local_row(peer, &route.prefix)
                    .is_some_and(|row| row.source.path_id == route.path_id))
    }

    /// Whether `peer`'s resync owes withdrawals for unicast rows it may still
    /// hold but no record lists, such as after a first outbound limit. A
    /// baseline kept for its VPN rows does not make them known.
    fn owes_unicast_withdrawals(&self, peer: PeerId) -> bool {
        self.pending_extra_withdraws
            .get(&peer)
            .is_some_and(|extras| !extras.unicast.is_empty())
    }

    /// Whether `peer`'s admitted unicast state is unknown. Either its proof was
    /// refused and it [owes withdrawals](Self::owes_unicast_withdrawals). Or it
    /// is a grouped member that missed delivery or its channel closed, and it
    /// retains no regroup baseline, or its initial replay holds changes its
    /// writer has not accepted. Closed channels lose retry flags before
    /// `PeerDown`.
    /// Its group view is then desired state, and no per-key record says
    /// which entries changed after the missed send, so unicast export explain
    /// and the advertised listing both refuse until the resync completes.
    fn grouped_unicast_admission_unknown(
        &self,
        peer: PeerId,
        family: impl FnOnce() -> Option<Afi>,
    ) -> bool {
        self.private_unicast_admission_incomplete(peer)
            || (self.group_recovery_fallback(peer).is_some() && self.owes_unicast_withdrawals(peer))
            || self.initial_member_replay_changes_pending(peer)
            || (self.held_policy_queue_active() && {
                let afi = family();
                [Afi::Ipv4, Afi::Ipv6]
                    .into_iter()
                    .enumerate()
                    .any(|(i, f)| {
                        afi.is_none_or(|wanted| f == wanted)
                            && self.held_policy_page(peer, i).is_some()
                    })
            })
            || (self.grouped_member_of(peer).is_some()
                && (self.dirty_peers.contains(&peer)
                    || self.outbound_channel_gone(peer)
                    || (self.retain_initial_group_admitted(peer)
                        && self.initial_group_admitted(peer).is_none()))
                && !self.pending_regroup_baseline.contains_key(&peer))
    }

    /// Whether unicast export state for `prefix` is unsettled for `peer`,
    /// except when the exact local source is a frozen held row or an RTBH row
    /// whose admission is known. Shared by advertised export explain and the
    /// local export read-back.
    fn unicast_admission_unknown_for_source(
        &self,
        peer: PeerId,
        prefix: &Prefix,
        source: Option<crate::update::RouteSourceIdentity>,
    ) -> bool {
        self.grouped_unicast_admission_unknown(peer, || Some(prefix_family(prefix).0))
            && !self.selection_rtbh_admission_known(peer, prefix)
            && !self
                .frozen_group_local_row(peer, prefix)
                .is_some_and(|row| {
                    source.is_none_or(|source| {
                        source.peer == LOCAL_PEER && row.source.path_id == source.path_id
                    })
                })
    }

    /// Whether VPN export state is unsettled for `peer`: private admission
    /// is incomplete, VPN withdrawals are still owed, or a grouped member
    /// missed delivery, closed its channel, retains no admitted proof, or
    /// still has a regroup baseline awaiting resync. Shared by the advertised
    /// VPN listing and export explain.
    fn vpn_advertised_state_incomplete(&self, peer: PeerId) -> bool {
        self.private_vpn_admission_incomplete(peer)
            || self
                .pending_extra_withdraws
                .get(&peer)
                .is_some_and(|extras| !extras.vpn.is_empty())
            || self.vpn_grouped_member_of(peer).is_some_and(|gid| {
                self.outbound_channel_gone(peer)
                    || self.dirty_peers.contains(&peer)
                    || (self.retain_initial_group_admitted(peer)
                        && self.initial_group_admitted(peer).is_none())
                    || self.pending_regroup_baseline.contains_key(&peer)
                    || self
                        .group_ribs
                        .get(&gid)
                        .is_some_and(|group| group.dirty_members.contains(&peer))
            })
    }

    /// The admitted unicast state of an unsettled grouped member that retains
    /// a regroup baseline; `None` when the group view is authoritative or the
    /// state is unknown. A closed channel remains unsettled without retry flags.
    fn grouped_dirty_unicast_baseline(
        &self,
        peer: PeerId,
    ) -> Option<&update_groups::RegroupBaseline> {
        self.grouped_member_of(peer)?;
        if !self.dirty_peers.contains(&peer) && !self.outbound_channel_gone(peer) {
            return None;
        }
        self.pending_regroup_baseline.get(&peer)
    }

    /// Materialize the member-specific wire view used to explain a grouped
    /// unicast export — `adv(m)` per staged key (ADR-0126 Decision 4): the
    /// staged entry minus own-sourced slots, with the exception-lane
    /// runner-up substituting at an own-sourced slot of a per-client-best
    /// group. The shared advertised iterator applies the member's OTC
    /// backstop, exact-export rejections and outbound capacity admission.
    /// An unsettled member is explained against its retained regroup baseline;
    /// without one, the caller has already refused
    /// ([`Self::grouped_unicast_admission_unknown`]). The advertised listing
    /// applies the same baseline rule. It does not apply RFC 7947 route-server
    /// control, which this view does, so the two differ for a slot suppressed
    /// toward an rs-control member. Explain reads only the explained prefix,
    /// so the view holds only that prefix's entries.
    fn selection_rtbh_admission_known(&self, peer: PeerId, prefix: &Prefix) -> bool {
        if !self.selection_partial_caught_up(peer) {
            return false;
        }
        let Some(group) = self
            .grouped_member_of(peer)
            .and_then(|gid| self.group_ribs.get(&gid))
        else {
            return false;
        };
        let actual = self.adj_ribs_out.get(&peer);
        let rs_control = self.rs_control_context(peer);
        group.table.iter_prefix(prefix).any(|route| {
            group
                .adv_entry_for(peer, prefix, route.path_id, rs_control)
                .is_some_and(|entry| {
                    entry
                        .local_source
                        .is_some_and(|source| source.deferral_exempt)
                        && actual
                            .and_then(|rib| rib.local_export_source(prefix, entry.route.path_id))
                            == entry.local_source
                        && self.initial_group_admitted(peer).is_some_and(|proof| {
                            proof.contains(&ExactExportKey::Unicast(*prefix, entry.route.path_id))
                        })
                })
        })
    }

    fn grouped_unicast_explain_view(&self, peer: PeerId, prefix: &Prefix) -> Option<AdjRibOut> {
        let group = self.group_ribs.get(&self.grouped_member_of(peer)?)?;
        let mut view = AdjRibOut::new(peer);
        if let Some(row) = self.frozen_group_local_row(peer, prefix) {
            view.insert_with_next_hop(row.route.clone(), row.action.clone(), &mut || {});
            view.set_local_export_source((*prefix, 0), Some(row.source));
            return Some(view);
        }
        if self.selection_deferred(prefix_family(prefix))
            && let Some(source) = self.adj_ribs_out.get(&peer)?.local_export_source(prefix, 0)
            && !source.deferral_exempt
            && let Some(baseline) = self.grouped_dirty_unicast_baseline(peer)
        {
            let key = (*prefix, 0);
            if let Some(route) = baseline.unicast.get(&key) {
                view.insert_with_next_hop(
                    route.clone(),
                    baseline.next_hop_overrides.get(&key).cloned(),
                    &mut || {},
                );
                view.set_local_export_source(key, Some(source));
            }
            return Some(view);
        }
        if (self.dirty_peers.contains(&peer) && !self.selection_partial_caught_up(peer))
            || self.outbound_channel_gone(peer)
        {
            let baseline = self.pending_regroup_baseline.get(&peer)?;
            for (key, route) in baseline.unicast.iter().filter(|(key, _)| key.0 == *prefix) {
                view.insert_with_next_hop(
                    route.clone(),
                    baseline.next_hop_overrides.get(key).cloned(),
                    &mut || {},
                );
                view.set_local_export_source(
                    *key,
                    self.adj_ribs_out
                        .get(&peer)
                        .and_then(|rib| rib.local_export_source(&key.0, key.1)),
                );
            }
            return Some(view);
        }
        // The member filters of `grouped_advertised_routes_iter`, applied to
        // the staged entries of this one prefix, plus route-server control:
        // the member's wire form is the emit seams' per-target resolution
        // (suppression and fallback) and rewrite of the shared row.
        for staged in group.table.iter_prefix(prefix) {
            if let Some((route, action, source)) =
                self.grouped_member_unicast_row(group, peer, prefix, staged.path_id)
            {
                let key = (*prefix, route.path_id);
                view.insert_with_next_hop(route, action, &mut || {});
                view.set_local_export_source(key, source);
            }
        }
        Some(view)
    }

    /// Resolve a grouped member's advertised entry for `(prefix, path_id)`
    /// without cloning the route, applying every per-client exclusion
    /// (route-server control, RFC 9234 egress OTC, saved initial proof,
    /// `peer_unexportable`, and outbound prefix limits).
    pub(super) fn grouped_member_unicast_entry<'a>(
        &self,
        group: &'a update_groups::GroupRibOut,
        peer: PeerId,
        prefix: &Prefix,
        path_id: u32,
    ) -> Option<(update_groups::AdvEntry<'a>, Option<(u32, u32)>)> {
        let rs_control = self.rs_control_context(peer);
        let entry = group.adv_entry_post_backstop_for(peer, prefix, path_id, rs_control)?;
        let route = entry.route;
        let key = ExactExportKey::Unicast(route.prefix, route.path_id);
        if self
            .initial_group_admitted(peer)
            .is_some_and(|admitted| !admitted.contains(&key))
            || self
                .peer_unexportable
                .get(&peer)
                .is_some_and(|keys| keys.contains(&key))
            || self
                .outbound_prefix_limits
                .get(&peer)
                .is_some_and(|limits| !limits.admits_grouped(&route.prefix))
        {
            return None;
        }
        Some((entry, rs_control))
    }

    pub(super) fn grouped_member_unicast_row(
        &self,
        group: &update_groups::GroupRibOut,
        peer: PeerId,
        prefix: &Prefix,
        path_id: u32,
    ) -> Option<(
        crate::Route,
        Option<rustbgpd_policy::NextHopAction>,
        Option<crate::adj_rib_out::LocalExportSource>,
    )> {
        let (entry, rs_control) =
            self.grouped_member_unicast_entry(group, peer, prefix, path_id)?;
        let route = entry.route;
        let (_, large_communities) = group.source_control_for_route(route, entry.source_attrs);
        let mut member_route = route.clone();
        distribution::rs_control::rs_control_route_rewrite(
            &mut member_route,
            large_communities,
            rs_control,
        );
        Some((member_route, entry.nh.cloned(), entry.local_source))
    }

    /// During a hold the deferred candidate set omits a non-RTBH local row
    /// that a peer still holds from before the hold. The source of that
    /// frozen row: the Loc-RIB best for Add-Path, otherwise the advertised row.
    fn frozen_local_explain_source(
        &self,
        prefix: Prefix,
        add_path: bool,
        view: Option<&AdjRibOut>,
    ) -> Option<crate::update::RouteSourceIdentity> {
        let view = view?;
        let path_id = if add_path {
            let best = self.loc_rib.get(&prefix)?;
            (best.peer == LOCAL_PEER
                && view
                    .frozen_local_outbound_path_id(&prefix, best.path_id)
                    .is_some())
            .then_some(best.path_id)?
        } else {
            view.local_export_source(&prefix, 0)
                .filter(|source| !source.deferral_exempt)?
                .path_id
        };
        let route = self.ribs.get(&LOCAL_PEER)?.get(&prefix, path_id)?;
        (!unicast_deferral_exempt(route)).then_some(crate::update::RouteSourceIdentity {
            peer: LOCAL_PEER,
            path_id,
        })
    }

    /// Whether `source` is a deferred non-RTBH local injection that `view`
    /// still holds from before the hold.
    fn frozen_local_row(
        &self,
        prefix: Prefix,
        source: crate::update::RouteSourceIdentity,
        view: Option<&AdjRibOut>,
    ) -> bool {
        source.peer == LOCAL_PEER
            && self.selection_deferred(prefix_family(&prefix))
            && self
                .ribs
                .get(&LOCAL_PEER)
                .and_then(|rib| rib.get(&prefix, source.path_id))
                .is_some_and(|route| !unicast_deferral_exempt(route))
            && view.is_some_and(|view| {
                view.frozen_local_outbound_path_id(&prefix, source.path_id)
                    .is_some()
            })
    }

    /// Explain the unicast export ladder for `(prefix, peer)`.
    ///
    /// Truthfulness mechanism: for the single-best shapes — per-peer
    /// AND update-grouped — this dry-runs the very staging body live
    /// distribution executes (`distribute_single_best_prefix`) with an
    /// explain-only `ExportTarget` that records the gate ladder and
    /// counts nothing; a grouped member is explained against its own
    /// admitted advertised view with split horizon applied
    /// against the member, exactly like the source-flip matrix does at
    /// emit time. ORR-vantage, Add-Path-send, and per-client-best peers
    /// take the dedicated explain that shares its candidate collection
    /// and gate helpers with the live ORR/multipath bodies — a
    /// per-client-best peer's explain ranks the same filtered-best
    /// candidate walk live staging performs, so it reports the
    /// advertised runner-up (not a false "denied") when the Loc-RIB
    /// best is policy-denied OR own-sourced. A GROUPED per-client-best
    /// member (ADR-0126) takes this same dedicated arm — the group's
    /// winner walk and the ungrouped walk select identically per member
    /// — with its advertised-state diff materialized from the group's
    /// `adv(m)` view (lane substitution included) instead of the empty
    /// private Adj-RIB-Out.
    fn explain_unicast_export(
        &mut self,
        peer: PeerId,
        prefix: Prefix,
        source: Option<crate::update::RouteSourceIdentity>,
    ) -> ExplainAdvertisedRoute {
        let mut local_candidate_stop = None;
        self.explain_unicast_export_probed(peer, prefix, source, None, &mut local_candidate_stop)
    }

    /// [`Self::explain_unicast_export`] that also records the stop of the
    /// local path `local_candidate_path_id` through a per-client-best
    /// aggregation, without evaluating that path a second time.
    #[expect(
        clippy::too_many_lines,
        reason = "the explain path mirrors the complete live unicast gate ladder"
    )]
    fn explain_unicast_export_probed(
        &mut self,
        peer: PeerId,
        prefix: Prefix,
        source: Option<crate::update::RouteSourceIdentity>,
        local_candidate_path_id: Option<u32>,
        local_candidate_stop: &mut Option<(crate::update::ExportGateStep, Vec<String>)>,
    ) -> ExplainAdvertisedRoute {
        let family = prefix_family(&prefix);
        if self
            .peer_orf_pending
            .get(&peer)
            .is_some_and(|gated| gated.contains(&family))
        {
            let mut explanation = Self::orf_gated_explain(peer, prefix, None);
            explanation.add_path_send_max = self.add_path_send_max_for_prefix(peer, &prefix);
            explanation.prefix_admission = self.outbound_limit_stop(peer, &prefix);
            explanation.source = source;
            return explanation;
        }

        let sendable = self.peer_sendable_families.get(&peer);
        let llgr = self.peer_advertised_llgr_families.get(&peer);
        let orf = self
            .peer_orf_filters
            .get(&peer)
            .and_then(|filters| filters.get(&family));
        let target_is_ebgp = self.peer_is_ebgp.get(&peer).copied().unwrap_or(true);
        let interpret_rfc1997 = self.rfc1997_export(peer);
        let target_is_rr_client = self.peer_is_rr_client.get(&peer).copied().unwrap_or(false);
        let peer_asn = self.peer_asn.get(&peer).copied();
        let peer_group = self.peer_group.get(&peer).map(String::as_str);
        let export_pol = self.export_policy_for(peer);
        let conditional = self.conditional_gate(peer, true, export_pol);

        // Same resolved-vantage gate as live distribution: an ORR peer
        // whose vantage did not resolve falls back to the standard
        // Loc-RIB-best explain, exactly like the distribution loop.
        let orr_ctx = self.peer_orr_vantage.get(&peer).and_then(|vantage| {
            self.orr
                .spf
                .get(vantage)
                .map(|spf| (&self.orr.topology, spf, *vantage))
        });
        let add_path_send_max = self.add_path_send_max_for_prefix(peer, &prefix);
        let per_client_best = self.peer_per_client_best.contains(&peer);

        // A grouped member has no private unicast Adj-RIB-Out, so its
        // advertised-state diff runs against the materialized group
        // view (`adv(m)`) on BOTH explain arms below.
        let member_of = self.grouped_member_of(peer);
        let snapshot = self
            .peer_export_encoders
            .get(&peer)
            .map(|encoder| encoder.snapshot());
        let grouped_rib_out = self.grouped_unicast_explain_view(peer, &prefix);
        let frozen_source = if source.is_none() && self.selection_deferred(family) {
            self.frozen_local_explain_source(
                prefix,
                add_path_send_max > 0,
                grouped_rib_out
                    .as_ref()
                    .or_else(|| self.adj_ribs_out.get(&peer)),
            )
        } else {
            None
        };

        // Whether the scoped local source still holds a row admitted before
        // the hold, decided before any export gate can return early.
        let frozen = source.or(frozen_source).is_some_and(|scoped| {
            self.frozen_local_row(
                prefix,
                scoped,
                grouped_rib_out
                    .as_ref()
                    .or_else(|| self.adj_ribs_out.get(&peer)),
            )
        });

        // The RPC accepts a source only for Add-Path send; export readback
        // and a frozen row also scope the explain to one local source.
        if orr_ctx.is_some()
            || add_path_send_max > 0
            || per_client_best
            || source.is_some()
            || frozen_source.is_some()
        {
            let mut explanation = Self::explain_single_best_prefix(
                &self.loc_rib,
                &self.ribs,
                &self.unicast_prefix_peers,
                &self.peer_is_rr_client,
                grouped_rib_out
                    .as_ref()
                    .or_else(|| self.adj_ribs_out.get(&peer)),
                prefix,
                self.selection_deferred(family),
                peer,
                peer_asn,
                peer_group,
                target_is_ebgp,
                interpret_rfc1997,
                self.peer_rs_control.get(&peer).copied(),
                target_is_rr_client,
                self.peer_local_roles.get(&peer).copied().flatten(),
                self.cluster_id,
                sendable,
                llgr,
                orf,
                conditional.as_ref(),
                add_path_send_max,
                export_pol,
                orr_ctx,
                per_client_best,
                source.or(frozen_source),
                snapshot.as_deref(),
                local_candidate_path_id,
                local_candidate_stop,
            );
            explanation.source = source;
            explanation.update_group_id = member_of.map(|gid| gid as u64);
            let mut explanation = self.apply_unicast_export_overlays_to_explain(peer, explanation);
            if frozen {
                defer_frozen_export_change(&mut explanation);
            }
            return explanation;
        }

        // Dry run of the live single-best staging body against the
        // member's exact wire view.
        let empty_rib_out;
        let rib_out = if let Some(grouped) = grouped_rib_out.as_ref() {
            grouped
        } else if let Some(out) = self.adj_ribs_out.get(&peer) {
            out
        } else {
            empty_rib_out = AdjRibOut::new(peer);
            &empty_rib_out
        };

        let mut trace = distribution::ExportGateTrace::default();
        let mut target = distribution::ExportTarget::Explain {
            peer,
            peer_asn,
            peer_group,
            local_role: self.peer_local_roles.get(&peer).copied().flatten(),
            snapshot: snapshot.as_deref(),
            trace: &mut trace,
        };
        let mut memo = distribution::ExportMemo::default();
        let mut result = distribution::UnicastDistributionResult::default();
        Self::distribute_single_best_prefix(
            &self.loc_rib,
            rib_out,
            &self.peer_is_rr_client,
            &prefix,
            self.selection_deferred(prefix_family(&prefix)),
            &mut target,
            target_is_ebgp,
            interpret_rfc1997,
            self.peer_rs_control.get(&peer).copied(),
            target_is_rr_client,
            self.cluster_id,
            sendable,
            llgr,
            export_pol,
            orf,
            conditional.as_ref(),
            &mut memo,
            &mut result,
            false,
        );
        let explanation = trace.into_explain(peer, prefix, None, member_of.map(|gid| gid as u64));
        self.apply_unicast_export_overlays_to_explain(peer, explanation)
    }
    /// Explain the VPNv4/VPNv6 (SAFI 128) export ladder for
    /// `(rd, prefix, peer)` by dry-running the live VPN staging body
    /// (`stage_vpn_routes`) over the singleton identity with an
    /// explain-only target — the RT-Constrain membership gate, RR
    /// suppression, LLGR restriction, export policy, and the
    /// advertised-state diff all come from the same code live
    /// reflection runs. A VPN-staging group member is diffed against
    /// its group table under its own RT filter `Φ_m`, matching the
    /// emit-time matrix.
    #[expect(
        clippy::too_many_lines,
        reason = "the explain path mirrors the complete live VPN gate ladder"
    )]
    fn explain_vpn_export(
        &mut self,
        peer: PeerId,
        prefix: Prefix,
        rd: rustbgpd_wire::RouteDistinguisher,
    ) -> ExplainAdvertisedRoute {
        let vpn_prefix = match prefix {
            Prefix::V4(p) => rustbgpd_wire::VpnPrefix::V4 {
                addr: p.addr,
                len: p.len,
            },
            Prefix::V6(p) => rustbgpd_wire::VpnPrefix::V6 {
                addr: p.addr,
                len: p.len,
            },
        };
        let key = rustbgpd_wire::VpnRouteKey {
            route_distinguisher: rd,
            prefix: vpn_prefix,
        };
        let family = match key.prefix {
            rustbgpd_wire::VpnPrefix::V4 { .. } => (Afi::Ipv4, Safi::MplsVpn),
            rustbgpd_wire::VpnPrefix::V6 { .. } => (Afi::Ipv6, Safi::MplsVpn),
        };
        if self
            .peer_orf_pending
            .get(&peer)
            .is_some_and(|gated| gated.contains(&family))
        {
            return Self::orf_gated_explain(peer, prefix, Some(rd));
        }

        let sendable = self.peer_sendable_families.get(&peer);
        let llgr = self.peer_advertised_llgr_families.get(&peer);
        let target_is_ebgp = self.peer_is_ebgp.get(&peer).copied().unwrap_or(true);
        let interpret_rfc1997 = self.rfc1997_export(peer);
        let target_is_rr_client = self.peer_is_rr_client.get(&peer).copied().unwrap_or(false);
        let peer_asn = self.peer_asn.get(&peer).copied();
        let peer_group = self.peer_group.get(&peer).map(String::as_str);
        let rtc_filter = self.rtc_export_filter(peer, sendable);
        let orr_ctx = self
            .peer_orr_vantage
            .get(&peer)
            .and_then(|vantage| self.orr.spf.get(vantage))
            .map(|spf| (&self.orr.topology, spf));
        let vpn_grouped = self.vpn_grouped_member_of(peer);
        let empty_rib_out;
        let grouped_rib_out;
        let rib_out = if let Some(group) = vpn_grouped.and_then(|gid| self.group_ribs.get(&gid)) {
            let rejected = self.peer_unexportable.get(&peer);
            let initial = self.initial_group_admitted(peer);
            let mut view = AdjRibOut::new(peer);
            // The dry run stages only this RD and prefix, including its prior paths.
            let paths = group.table.vpn_path_ids_for_key(&key);
            for &path_id in paths {
                let Some(route) = group.table.get_vpn(&crate::route::VpnRibRouteKey {
                    nlri_key: key,
                    path_id,
                }) else {
                    continue;
                };
                #[cfg(test)]
                VPN_EXPLAIN_ROWS.with(|rows| rows.set(rows.get() + 1));
                let key = ExactExportKey::Vpn(route.key());
                if route.peer != peer
                    && initial.is_none_or(|admitted| admitted.contains(&key))
                    && update_groups::rt_passes(rtc_filter.as_ref(), group.vpn_rt_ecs(route))
                    && !rejected.is_some_and(|keys| keys.contains(&key))
                {
                    view.insert_vpn(route.clone());
                }
            }
            grouped_rib_out = view;
            &grouped_rib_out
        } else if let Some(out) = self.adj_ribs_out.get(&peer) {
            out
        } else {
            empty_rib_out = AdjRibOut::new(peer);
            &empty_rib_out
        };
        let context = super::VpnLabeledStagingContext {
            loc_rib: &self.loc_rib,
            ribs: super::StagingRibs::new(&self.ribs),
            rib_out,
            peer_is_rr_client: &self.peer_is_rr_client,
            target_is_ebgp,
            interpret_rfc1997,
            target_is_rr_client,
            cluster_id: self.cluster_id,
            sendable,
            llgr,
            orr_ctx,
            add_path_send_limits: None,
            add_path_send_families: &[],
            export_pol: self.export_policy_for(peer),
            force: false,
        };

        let mut trace = distribution::ExportGateTrace::default();
        let mut target = distribution::ExportTarget::Explain {
            peer,
            peer_asn,
            peer_group,
            local_role: self.peer_local_roles.get(&peer).copied().flatten(),
            snapshot: None,
            trace: &mut trace,
        };
        let mut keys = HashSet::new();
        keys.insert(key);
        let mut vpn_announce = Vec::new();
        let mut vpn_withdraw = Vec::new();
        Self::stage_vpn_routes(
            &context,
            &keys,
            &mut target,
            rtc_filter.as_ref(),
            &mut vpn_announce,
            &mut vpn_withdraw,
            None,
        );
        let mut received = self
            .ribs
            .values()
            .flat_map(|rib| rib.iter_vpn_for_nlri(&key))
            .peekable();
        if received.peek().is_some() && received.all(|route| !crate::srv6::vpn_eligible(route)) {
            trace.gates.push(crate::update::ExportGateStep {
                gate: "srv6_service",
                code: "srv6_sid_invalid",
                verdict: crate::update::ExportGateVerdict::Stop,
                detail: crate::srv6::INVALID_DETAIL.to_string(),
            });
        }
        let explanation =
            trace.into_explain(peer, prefix, Some(rd), vpn_grouped.map(|gid| gid as u64));
        self.apply_exact_export_overlay_to_explain(
            peer,
            &ExactExportKey::Vpn(crate::route::VpnRibRouteKey {
                nlri_key: key,
                path_id: explanation.path_id,
            }),
            explanation,
        )
    }
    /// Explain the labeled-unicast (SAFI 4, RFC 8277) export ladder for
    /// `(prefix, peer)` by dry-running the live labeled staging body
    /// (`stage_labeled_routes`) over the singleton identity with an
    /// explain-only target — RR suppression, the LLGR restriction,
    /// RFC 1997 community suppression, export policy, and the
    /// advertised-state diff all come from the same code live
    /// reflection runs. Labeled-unicast has no update-group staging,
    /// so the explain always diffs the peer's private Adj-RIB-Out.
    fn explain_labeled_export(&mut self, peer: PeerId, prefix: Prefix) -> ExplainAdvertisedRoute {
        let family = match prefix {
            Prefix::V4(_) => (Afi::Ipv4, Safi::LabeledUnicast),
            Prefix::V6(_) => (Afi::Ipv6, Safi::LabeledUnicast),
        };
        if self
            .peer_orf_pending
            .get(&peer)
            .is_some_and(|gated| gated.contains(&family))
        {
            return Self::orf_gated_explain(peer, prefix, None);
        }

        let sendable = self.peer_sendable_families.get(&peer);
        let llgr = self.peer_advertised_llgr_families.get(&peer);
        let target_is_ebgp = self.peer_is_ebgp.get(&peer).copied().unwrap_or(true);
        let interpret_rfc1997 = self.rfc1997_export(peer);
        let target_is_rr_client = self.peer_is_rr_client.get(&peer).copied().unwrap_or(false);
        let peer_asn = self.peer_asn.get(&peer).copied();
        let peer_group = self.peer_group.get(&peer).map(String::as_str);
        let orr_ctx = self
            .peer_orr_vantage
            .get(&peer)
            .and_then(|vantage| self.orr.spf.get(vantage))
            .map(|spf| (&self.orr.topology, spf));
        let empty_rib_out;
        let rib_out = if let Some(out) = self.adj_ribs_out.get(&peer) {
            out
        } else {
            empty_rib_out = AdjRibOut::new(peer);
            &empty_rib_out
        };
        let context = super::VpnLabeledStagingContext {
            loc_rib: &self.loc_rib,
            ribs: super::StagingRibs::new(&self.ribs),
            rib_out,
            peer_is_rr_client: &self.peer_is_rr_client,
            target_is_ebgp,
            interpret_rfc1997,
            target_is_rr_client,
            cluster_id: self.cluster_id,
            sendable,
            llgr,
            orr_ctx,
            add_path_send_limits: None,
            add_path_send_families: &[],
            export_pol: self.export_policy_for(peer),
            force: false,
        };

        let mut trace = distribution::ExportGateTrace::default();
        let mut target = distribution::ExportTarget::Explain {
            peer,
            peer_asn,
            peer_group,
            local_role: self.peer_local_roles.get(&peer).copied().flatten(),
            snapshot: None,
            trace: &mut trace,
        };
        let mut keys = HashSet::new();
        keys.insert(prefix);
        let mut labeled_announce = Vec::new();
        let mut labeled_withdraw = Vec::new();
        Self::stage_labeled_routes(
            &context,
            &keys,
            &mut target,
            &mut labeled_announce,
            &mut labeled_withdraw,
        );
        let explanation = trace.into_explain(peer, prefix, None, None);
        self.apply_exact_export_overlay_to_explain(
            peer,
            &ExactExportKey::Labeled(crate::route::LabeledRibRouteKey {
                prefix,
                path_id: explanation.path_id,
            }),
            explanation,
        )
    }

    // One context snapshot per explanation, only if a path needs it. Never
    // attach evidence to a different stored verdict during revalidation.
    fn aspa_hop_explainer(
        &self,
    ) -> impl FnMut(&crate::route::Route) -> Option<rustbgpd_rpki::AspaInvalidHop> {
        let mut contexts = None;
        move |route| {
            if route.aspa_state != rustbgpd_wire::AspaValidation::Invalid {
                return None;
            }
            super::helpers::validate_route_aspa_detailed(
                route,
                self.aspa_table.as_deref()?,
                contexts.get_or_insert_with(crate::route::AspaContextId::snapshot),
            )
            .invalid_hop
        }
    }

    #[expect(
        clippy::too_many_lines,
        reason = "best-path explain assembles route, policy, and attribution in one snapshot"
    )]
    pub(super) fn handle_explain_best_path(
        &mut self,
        prefix: Prefix,
        peer: Option<PeerId>,
        reply: tokio::sync::oneshot::Sender<Option<ExplainBestPath>>,
    ) {
        use crate::best_path::{
            BestPathReason, orr_interior_cost_detail, ranked_cmp, ranked_cmp_orr,
            ranked_cmp_orr_with_reason, ranked_cmp_with_reason, ranked_reason_detail,
        };
        use crate::manager::conditional_advertisement::ConditionalGate;
        use crate::manager::helpers::should_suppress_ibgp_inner;
        use rustbgpd_policy::{PolicyAction, PolicyResult, RouteContext, RouteType};

        // Mirrors `distribution::route_type`. Local copy because that
        // helper is private to the distribution module and lifting it
        // up would be a wider surgery than this slice warrants.
        fn route_type_for(origin: crate::route::RouteOrigin) -> RouteType {
            match origin {
                crate::route::RouteOrigin::Local => RouteType::Local,
                crate::route::RouteOrigin::Ibgp => RouteType::Internal,
                crate::route::RouteOrigin::Ebgp => RouteType::External,
            }
        }

        // Peer-scoped: reject the call before any work if the peer
        // isn't registered. Mirrors handle_explain_advertised_route's
        // not-found semantics so the CLI can give the operator a
        // clear "unknown peer" error instead of a silently-empty
        // response.
        if let Some(peer_addr) = peer
            && !self.peer_sendable_families.contains_key(&peer_addr)
        {
            let _ = reply.send(None);
            return;
        }

        // A usable resolved vantage changes both the candidate set and
        // comparator in exactly the same way as live ORR distribution:
        // split horizon / RFC 4456 filtering happens before the
        // per-vantage ranking. An unresolved vantage deliberately falls
        // back to the ordinary global best, matching distribution.
        let orr_ctx = peer.and_then(|peer_addr| {
            self.peer_orr_vantage
                .get(&peer_addr)
                .and_then(|vantage| self.orr.spf.get(vantage).map(|spf| (*vantage, spf)))
        });

        // Collect all candidates from all Adj-RIB-In tables.
        let mut all_candidates: Vec<crate::route::Route> =
            if self.selection_deferred(prefix_family(&prefix)) {
                self.ribs
                    .get(&LOCAL_PEER)
                    .into_iter()
                    .flat_map(|rib| rib.iter_prefix(&prefix))
                    .filter(|route| unicast_deferral_exempt(route))
                    .cloned()
                    .collect()
            } else {
                self.ribs
                    .values()
                    .flat_map(|rib| rib.iter_prefix(&prefix).cloned())
                    .collect()
            };

        if let (Some(peer_addr), Some(_)) = (peer, orr_ctx) {
            let target_is_ebgp = self.peer_is_ebgp.get(&peer_addr).copied().unwrap_or(true);
            let target_is_rr_client = self
                .peer_is_rr_client
                .get(&peer_addr)
                .copied()
                .unwrap_or(false);
            all_candidates.retain(|route| {
                route.peer != peer_addr
                    && !should_suppress_ibgp_inner(
                        route.peer,
                        route.origin_type,
                        target_is_ebgp,
                        target_is_rr_client,
                        self.cluster_id,
                        &self.peer_is_rr_client,
                    )
            });
        }

        let ranking = self.loc_rib.validation_ranking();
        let compare = |a: &crate::route::Route, b: &crate::route::Route| {
            orr_ctx.map_or_else(
                || ranked_cmp(a, b, ranking),
                |(_, spf)| {
                    ranked_cmp_orr(
                        a,
                        b,
                        spf.cost_to(&self.orr.topology, a.next_hop),
                        spf.cost_to(&self.orr.topology, b.next_hop),
                        ranking,
                    )
                },
            )
        };
        let compare_with_reason = |a: &crate::route::Route, b: &crate::route::Route| {
            orr_ctx.map_or_else(
                || ranked_cmp_with_reason(a, b, ranking),
                |(_, spf)| {
                    ranked_cmp_orr_with_reason(
                        a,
                        b,
                        spf.cost_to(&self.orr.topology, a.next_hop),
                        spf.cost_to(&self.orr.topology, b.next_hop),
                        ranking,
                    )
                },
            )
        };
        let reason_detail =
            |decision: (_, BestPathReason), a: &crate::route::Route, b: &crate::route::Route| {
                if decision.1 == BestPathReason::OrrInteriorCost {
                    let (_, spf) = orr_ctx.expect("ORR reason requires a resolved vantage");
                    orr_interior_cost_detail(
                        spf.cost_to(&self.orr.topology, a.next_hop),
                        spf.cost_to(&self.orr.topology, b.next_hop),
                    )
                } else {
                    ranked_reason_detail(decision, a, b)
                }
            };

        // Global/non-ORR queries use the ordinary best-path ladder;
        // a resolved ORR peer uses its per-vantage ladder.
        let best = all_candidates
            .iter()
            .filter(|route| crate::srv6::unicast_eligible(route))
            .min_by(|a, b| compare(a, b))
            .cloned();

        // For the peer-aware path, build the ranked advertised set so
        // each candidate can be tagged with its `advertised_path_id`.
        // The selection mirrors `distribute_multipath_prefix`:
        // RFC 5291 §6 refresh gate → family check → Address-Prefix ORF
        // filter → split-horizon → iBGP/RR suppression → source-route
        // gates (`multipath_candidate_suppressed`: `NO_ADVERTISE`,
        // `NO_EXPORT`, route-server control, LLGR) → conditional
        // advertisement → export policy → modified-route `NO_ADVERTISE` →
        // top-N by best-path, then the commit gates: RFC 9234 OTC egress,
        // exact-export rejection and the ADR-0113 outbound prefix limit.
        // Mirroring the contract is deliberate —
        // operators trust explain only if it produces the same selection
        // that distribution would, modulo state changes between the two
        // calls.
        let mut advertised: Vec<(PeerId, u32, u32)> = Vec::new();
        let mut add_path_send_max: u32 = 0;
        if let Some(peer_addr) = peer {
            let target_is_ebgp = self.peer_is_ebgp.get(&peer_addr).copied().unwrap_or(true);
            let interpret_rfc1997 = self.rfc1997_export(peer_addr);
            let target_is_rr_client = self
                .peer_is_rr_client
                .get(&peer_addr)
                .copied()
                .unwrap_or(false);
            let target_peer_asn = self.peer_asn.get(&peer_addr).copied();
            let target_peer_group = self.peer_group.get(&peer_addr).map(String::as_str);
            let cluster_id = self.cluster_id;
            let sendable = self.peer_sendable_families.get(&peer_addr);
            let family = match prefix {
                Prefix::V4(_) => (Afi::Ipv4, Safi::Unicast),
                Prefix::V6(_) => (Afi::Ipv6, Safi::Unicast),
            };
            // `add_path_send_max_for_prefix()` already returns 0 if
            // the peer's `add_path_send_families` doesn't cover this
            // prefix's AFI/SAFI; we additionally zero it out when the
            // sendable-family check fails so the response always
            // reflects the *effective* cap. A peer with
            // `add_path_send_max=4` for IPv4 unicast but no IPv6
            // unicast sendable will see `add_path_send_max=0` here
            // for an IPv6 prefix — same answer distribution would
            // produce.
            //
            // Peers without Add-Path send (`effective send_max == 0`)
            // skip the ranking loop entirely and are sent one path at
            // `path_id = 0`: `distribute_single_best_prefix` sends only
            // the Loc-RIB best, never the next-best candidate, while a
            // per-client-best route-server client is sent the first
            // candidate its export gates permit, which can be a non-best
            // one. Neither selection fits this field, so the candidates
            // list surfaces the alternatives with `advertised_path_id =
            // 0` and `ExplainAdvertisedRoute` answers what the peer is
            // sent.
            let family_sendable = sendable.is_some_and(|f| f.contains(&family));
            add_path_send_max = if family_sendable {
                self.add_path_send_max_for_prefix(peer_addr, &prefix)
            } else {
                0
            };
            // RFC 5291, whole-prefix like live staging: a family still
            // waiting on the peer's first ROUTE-REFRESH (§6) stages nothing,
            // and the session's Adj-RIB-Out starts empty when the gate arms;
            // live staging withdraws every path ID of a prefix the peer's
            // Address-Prefix ORF denies. Either way no candidate gets a path
            // ID. This is the next staging decision: a DEFER filter installs
            // without a re-advertise, so the wire can still carry the prefix
            // until its next change or the next ROUTE-REFRESH.
            let orf_withheld = self
                .peer_orf_pending
                .get(&peer_addr)
                .is_some_and(|gated| gated.contains(&family))
                || self
                    .peer_orf_filters
                    .get(&peer_addr)
                    .and_then(|filters| filters.get(&family))
                    .is_some_and(|filter| !filter.permits(&prefix));
            if add_path_send_max > 0 && !orf_withheld {
                let export_pol = self.export_policy_for(peer_addr);
                let rs_control = self
                    .peer_rs_control
                    .get(&peer_addr)
                    .copied()
                    .zip(target_peer_asn);
                let llgr = self.peer_advertised_llgr_families.get(&peer_addr);
                // The live gate: `None` while every attached definition
                // advertises, the same verdicts otherwise.
                let conditional = self.conditional_gate(peer_addr, false, export_pol);
                let gate_frame = conditional.as_ref().and_then(ConditionalGate::export_frame);
                let owned_frame = distribution::pin_export_chain_frame(export_pol, gate_frame);
                let export_frame = gate_frame.or(owned_frame.as_ref());
                let mut filtered: Vec<&crate::route::Route> = all_candidates
                    .iter()
                    .filter(|route| crate::srv6::unicast_eligible(route))
                    .filter(|route| {
                        if route.peer == peer_addr {
                            return false; // split horizon
                        }
                        if should_suppress_ibgp_inner(
                            route.peer,
                            route.origin_type,
                            target_is_ebgp,
                            target_is_rr_client,
                            cluster_id,
                            &self.peer_is_rr_client,
                        ) {
                            return false;
                        }
                        !distribution::multipath_candidate_suppressed(
                            route,
                            target_is_ebgp,
                            interpret_rfc1997,
                            rs_control,
                            family,
                            llgr,
                        )
                    })
                    .collect();
                filtered.sort_by(|a, b| compare(a, b));

                let limit = if add_path_send_max == u32::MAX {
                    usize::MAX
                } else {
                    add_path_send_max as usize
                };

                let needs_as_path_string = export_pol
                    .is_some_and(PolicyChain::requires_as_path_string)
                    || ConditionalGate::requires_as_path_string(conditional.as_ref());
                let mut permitted: Vec<(&crate::route::Route, Option<bool>)> = Vec::new();
                let mut otc_blocked: Vec<bool> = Vec::new();
                let mut exact_rejected: Vec<bool> = Vec::new();
                let local_role = self.peer_local_roles.get(&peer_addr).copied().flatten();
                let mut export_memo = distribution::ExportMemo::default();
                // Rank picks the paths; their keys follow live staging, on
                // an empty wire before the peer's first commit.
                let empty = AdjRibOut::new(peer_addr);
                let mut keys = distribution::AddPathKeys::new(
                    self.adj_ribs_out.get(&peer_addr).unwrap_or(&empty),
                    &prefix,
                    self.selection_deferred(family),
                    &self.ribs,
                    &mut || {},
                );
                let snapshot = self
                    .peer_export_encoders
                    .get(&peer_addr)
                    .map(|encoder| encoder.snapshot());
                for cand in &filtered {
                    if permitted.len() >= limit {
                        break;
                    }
                    let aspath_str = if needs_as_path_string {
                        cand.as_path()
                            .map_or_else(String::new, rustbgpd_wire::AsPath::to_aspath_string)
                    } else {
                        String::new()
                    };
                    let aspath_len = cand.as_path().map_or(0, rustbgpd_wire::AsPath::len);
                    let origin_asn = cand.as_path().and_then(rustbgpd_wire::AsPath::origin_asn);
                    let ctx = RouteContext {
                        prefix: Some(prefix),
                        next_hop: Some(cand.next_hop),
                        extended_communities: cand.extended_communities(),
                        communities: cand.communities(),
                        large_communities: cand.large_communities(),
                        as_path_str: &aspath_str,
                        as_path: cand.as_path(),
                        as_path_len: aspath_len,
                        origin_asn,
                        validation_state: cand.validation_state,
                        aspa_state: cand.aspa_state,
                        peer_address: Some(peer_addr.addr()),
                        peer_asn: target_peer_asn,
                        peer_group: target_peer_group,
                        route_type: Some(route_type_for(cand.origin_type)),
                        family: Some(unicast_route_family(&prefix)),
                        evpn_route_type: None,
                        local_pref: cand.local_pref_attr(),
                        med: cand.med_attr(),
                    };
                    // ADR-0137: conditional advertisement, last before the
                    // export chain; a suppressed candidate consumes no rank.
                    if ConditionalGate::evaluate(conditional.as_ref(), &ctx).suppresses() {
                        continue;
                    }
                    let result = match (export_frame, export_pol) {
                        (Some(frame), Some(chain)) => {
                            frame
                                .evaluate_with_attribution(chain.compiled(), &ctx, None)
                                .0
                        }
                        (None, Some(chain)) => chain.compiled().evaluate(&ctx),
                        (_, None) => PolicyResult::permit(),
                    };
                    #[cfg(test)]
                    if let Some(hook) = distribution::AFTER_EXPORT_EXPLAIN_WALK.take() {
                        hook();
                    }
                    if result.action != PolicyAction::Permit {
                        continue;
                    }
                    let (modified, action) = export_memo.apply(cand, &result.modifications);
                    if distribution::no_advertise_export_suppressed(
                        &modified.attributes,
                        interpret_rfc1997,
                    ) {
                        continue;
                    }
                    // RFC 9234: an OTC-blocked row keeps its rank and key
                    // but is dropped at commit, like live staging.
                    otc_blocked.push(distribution::otc_egress_blocked(&modified, local_role));
                    let mut probed = None;
                    let class = keys.plan_class(
                        distribution::blackholing(cand, &modified, local_role),
                        || {
                            let ok = distribution::exact_exportable(
                                snapshot.as_deref(),
                                cand,
                                &modified,
                                rs_control,
                                action.as_ref(),
                            );
                            probed = Some(ok);
                            ok
                        },
                    );
                    let rejected = !probed.unwrap_or_else(|| {
                        distribution::exact_exportable(
                            snapshot.as_deref(),
                            cand,
                            &modified,
                            rs_control,
                            action.as_ref(),
                        )
                    });
                    exact_rejected.push(rejected);
                    permitted.push((*cand, class));
                }
                let keys = keys.assign_all(&permitted, limit, &mut || {});
                for ((((cand, _), key), otc_blocked), exact_rejected) in permitted
                    .into_iter()
                    .zip(keys)
                    .zip(otc_blocked)
                    .zip(exact_rejected)
                {
                    if otc_blocked
                        || exact_rejected
                        || self
                            .peer_unexportable
                            .get(&peer_addr)
                            .is_some_and(|rejected| {
                                rejected.contains(&ExactExportKey::Unicast(prefix, key))
                            })
                    {
                        continue;
                    }
                    advertised.push((cand.peer, cand.path_id, key));
                }
                // ADR-0113: a prefix the outbound limit withholds at commit
                // sends no path.
                if self.outbound_limit_withholds(peer_addr, &prefix).is_some() {
                    advertised.clear();
                }
            }
        }

        // Build the advertised-rank index once (O(N) build, O(1)
        // lookup) so the per-candidate tagging below stays linear in
        // candidate count rather than quadratic. With Add-Path
        // peers commonly carrying tens of paths per prefix this is
        // a meaningful difference at scale.
        let advertised_rank: HashMap<(PeerId, u32), u32> = advertised
            .into_iter()
            .map(|(peer, inbound_path_id, outbound_rank)| ((peer, inbound_path_id), outbound_rank))
            .collect();

        let mut invalid_hop = self.aspa_hop_explainer();
        let candidates: Vec<BestPathCandidate> = if let Some(ref best_route) = best {
            all_candidates
                .drain(..)
                .filter(|c| !(c.peer == best_route.peer && c.path_id == best_route.path_id))
                .map(|candidate| {
                    let aspa_invalid_hop = invalid_hop(&candidate);
                    if !crate::srv6::unicast_eligible(&candidate) {
                        return srv6_ineligible_candidate(candidate, aspa_invalid_hop);
                    }
                    let decision @ (ordering, reason) = compare_with_reason(&candidate, best_route);
                    let vs_best_detail = reason_detail(decision, &candidate, best_route);
                    let multipath = crate::best_path::ranked_multipath_eligibility(
                        best_route, &candidate, ranking,
                    );
                    let advertised_path_id = advertised_rank
                        .get(&(candidate.peer, candidate.path_id))
                        .copied()
                        .unwrap_or(0);
                    BestPathCandidate {
                        route: candidate,
                        aspa_invalid_hop,
                        vs_best_reason: reason,
                        vs_best_ordering: ordering,
                        advertised_path_id,
                        vs_best_detail,
                        multipath,
                    }
                })
                .collect()
        } else {
            all_candidates
                .into_iter()
                .map(|route| {
                    let hop = invalid_hop(&route);
                    srv6_ineligible_candidate(route, hop)
                })
                .collect()
        };

        // The step that *won*: the comparison against the runner-up —
        // the closest competitor by best-path order — is the last
        // decision the winner had to survive. Re-derived on demand from
        // the same explain-only ladder (`ranked_cmp_with_reason`);
        // the hot-path comparator never records anything.
        let runner_up = candidates
            .iter()
            .filter(|candidate| candidate.vs_best_reason != BestPathReason::Srv6SidInvalid)
            .map(|candidate| &candidate.route)
            .min_by(|a, b| compare(a, b));
        let (best_reason, best_reason_detail) = match (&best, runner_up) {
            (Some(best_route), Some(runner_up)) => {
                let decision @ (_, reason) = compare_with_reason(best_route, runner_up);
                let detail = reason_detail(decision, best_route, runner_up);
                (Some(reason), detail)
            }
            // Single-path trivial winner or no best route at all.
            _ => (None, String::new()),
        };

        let explanation = ExplainBestPath {
            peer_scope: crate::PeerScope::capture(),
            prefix,
            best_aspa_invalid_hop: best.as_ref().and_then(invalid_hop),
            best,
            candidates,
            peer,
            orr_vantage: orr_ctx.map(|(vantage, _)| vantage),
            add_path_send_max,
            best_reason,
            best_reason_detail,
            validation_ranking: ranking,
        };

        if reply.send(Some(explanation)).is_err() {
            debug!("query caller dropped before receiving best-path explanation");
        }
    }

    /// Resolve one global LPM query and snapshot the matched winner plus every
    /// exact-prefix alternative within this single actor turn.
    pub(super) fn handle_lookup_best_path(
        &mut self,
        query: Prefix,
        reply: tokio::sync::oneshot::Sender<Option<ExplainBestPath>>,
    ) {
        use crate::best_path::{
            ranked_cmp, ranked_cmp_with_reason, ranked_multipath_eligibility, ranked_reason_detail,
        };

        let Some((prefix, best)) = self.loc_rib.longest_match(&query) else {
            let _ = reply.send(None);
            return;
        };
        let best = best.clone();
        let ranking = self.loc_rib.validation_ranking();
        let local_only = self.selection_deferred(prefix_family(&prefix));
        let mut invalid_hop = self.aspa_hop_explainer();
        let candidates: Vec<BestPathCandidate> = local_only
            .then(|| self.ribs.get(&LOCAL_PEER))
            .flatten()
            .into_iter()
            .chain(
                (!local_only)
                    .then(|| self.ribs.values())
                    .into_iter()
                    .flatten(),
            )
            .flat_map(|rib| rib.iter_prefix(&prefix))
            .filter(|route| !local_only || unicast_deferral_exempt(route))
            .filter(|route| !(route.peer == best.peer && route.path_id == best.path_id))
            .cloned()
            .map(|route| {
                let aspa_invalid_hop = invalid_hop(&route);
                if !crate::srv6::unicast_eligible(&route) {
                    return srv6_ineligible_candidate(route, aspa_invalid_hop);
                }
                let decision @ (vs_best_ordering, vs_best_reason) =
                    ranked_cmp_with_reason(&route, &best, ranking);
                BestPathCandidate {
                    vs_best_detail: ranked_reason_detail(decision, &route, &best),
                    aspa_invalid_hop,
                    multipath: ranked_multipath_eligibility(&best, &route, ranking),
                    route,
                    vs_best_reason,
                    vs_best_ordering,
                    advertised_path_id: 0,
                }
            })
            .collect();
        let (best_reason, best_reason_detail) = candidates
            .iter()
            .filter(|candidate| {
                candidate.vs_best_reason != crate::best_path::BestPathReason::Srv6SidInvalid
            })
            .map(|candidate| &candidate.route)
            .min_by(|a, b| ranked_cmp(a, b, ranking))
            .map_or_else(
                || (None, String::new()),
                |runner_up| {
                    let decision @ (_, reason) = ranked_cmp_with_reason(&best, runner_up, ranking);
                    (
                        Some(reason),
                        ranked_reason_detail(decision, &best, runner_up),
                    )
                },
            );
        let explanation = ExplainBestPath {
            peer_scope: crate::PeerScope::capture(),
            prefix,
            best_aspa_invalid_hop: invalid_hop(&best),
            best: Some(best),
            candidates,
            peer: None,
            orr_vantage: None,
            add_path_send_max: 0,
            best_reason,
            best_reason_detail,
            validation_ranking: ranking,
        };
        if reply.send(Some(explanation)).is_err() {
            debug!("query caller dropped before receiving best-path lookup");
        }
    }
    pub(super) fn handle_subscribe_route_events(
        &mut self,
        reply: tokio::sync::oneshot::Sender<broadcast::Receiver<Arc<RouteEvent>>>,
    ) {
        let rx = self.route_events_tx.subscribe();
        let _ = reply.send(rx);
    }
    pub(super) fn handle_query_route_event_history(
        &mut self,
        peer: Option<(IpAddr, Option<&str>)>,
        afi: Option<Afi>,
        prefix: Option<Prefix>,
        limit: usize,
        reply: tokio::sync::oneshot::Sender<Vec<RouteEvent>>,
    ) {
        let limit = if limit == 0 {
            ROUTE_EVENT_HISTORY_CAPACITY
        } else {
            limit.min(ROUTE_EVENT_HISTORY_CAPACITY)
        };

        let mut events: Vec<RouteEvent> = self
            .route_event_history
            .iter()
            .rev()
            .filter(|event| match afi {
                Some(Afi::Ipv4) => matches!(event.prefix, Prefix::V4(_)),
                Some(Afi::Ipv6) => matches!(event.prefix, Prefix::V6(_)),
                Some(_) => false,
                None => true,
            })
            .filter(|event| match peer {
                Some((peer, interface)) => event.involves(peer, interface),
                None => true,
            })
            .filter(|event| match prefix {
                Some(prefix) => event.prefix == prefix,
                None => true,
            })
            .take(limit)
            .map(|event| event.as_ref().clone())
            .collect();
        events.reverse();
        let _ = reply.send(events);
    }
    pub(super) fn handle_subscribe_evpn_route_events(
        &mut self,
        reply: tokio::sync::oneshot::Sender<broadcast::Receiver<Arc<crate::event::EvpnRouteEvent>>>,
    ) {
        let rx = self.evpn_events_tx.subscribe();
        let _ = reply.send(rx);
    }
    pub(super) fn handle_subscribe_vpn_changes(
        &mut self,
        reply: tokio::sync::oneshot::Sender<broadcast::Receiver<rustbgpd_wire::VpnRouteKey>>,
    ) {
        if reply.is_closed() {
            return;
        }
        let rx = if let Some(tx) = &self.vpn_best_changes_tx {
            tx.subscribe()
        } else {
            let (tx, rx) = broadcast::channel(super::VPN_BEST_CHANGES_CAPACITY);
            self.vpn_best_changes_tx = Some(tx);
            rx
        };
        let _ = reply.send(rx);
        if self
            .vpn_best_changes_tx
            .as_ref()
            .is_some_and(|tx| tx.receiver_count() == 0)
        {
            self.vpn_best_changes_tx = None;
        }
    }
    pub(super) fn handle_query_evpn_route_event_history(
        &self,
        peer: Option<(IpAddr, Option<&str>)>,
        route_type: Option<u8>,
        rd: Option<rustbgpd_wire::RouteDistinguisher>,
        event_types: &std::collections::BTreeSet<RouteEventType>,
        limit: usize,
        before_seq: Option<u64>,
    ) -> crate::event::EvpnRouteEventHistoryPage {
        let limit = if limit == 0 {
            EVPN_ROUTE_EVENT_HISTORY_MAX_PAGE_SIZE
        } else {
            limit.min(EVPN_ROUTE_EVENT_HISTORY_MAX_PAGE_SIZE)
        };
        let len = self.evpn_route_event_history.len();
        if len == 0 {
            return crate::event::EvpnRouteEventHistoryPage {
                events: Vec::new(),
                has_more: false,
            };
        }
        let newest_seq = self.next_evpn_route_event_seq.saturating_sub(1);
        let oldest_seq = self
            .next_evpn_route_event_seq
            .saturating_sub(u64::try_from(len).unwrap_or(u64::MAX));
        let skip = match before_seq {
            None => 0,
            Some(bound) if bound <= oldest_seq => {
                return crate::event::EvpnRouteEventHistoryPage {
                    events: Vec::new(),
                    has_more: false,
                };
            }
            Some(bound) => usize::try_from(newest_seq.saturating_add(1).saturating_sub(bound))
                .unwrap_or(usize::MAX),
        };

        let mut matched = self
            .evpn_route_event_history
            .iter()
            .rev()
            .enumerate()
            .skip(skip)
            .filter(|(_, event)| {
                route_type.is_none_or(|route_type| event.key.route_type() == route_type)
            })
            .filter(|(_, event)| {
                rd.is_none_or(|rd| crate::event::evpn_key_rd(&event.key) == Some(rd))
            })
            .filter(|(_, event)| event_types.is_empty() || event_types.contains(&event.event_type))
            .filter(|(_, event)| match peer {
                Some((peer, interface)) => event.involves(peer, interface),
                None => true,
            });

        let mut events = Vec::with_capacity(limit.min(len.saturating_sub(skip)));
        for (rev_idx, event) in matched.by_ref().take(limit) {
            let seq = newest_seq.saturating_sub(u64::try_from(rev_idx).unwrap_or(0));
            events.push((seq, event.as_ref().clone()));
        }
        let has_more = matched.next().is_some();
        events.reverse();
        crate::event::EvpnRouteEventHistoryPage { events, has_more }
    }
    pub(super) fn handle_query_loc_rib_count(
        &mut self,
        reply: tokio::sync::oneshot::Sender<usize>,
    ) {
        let _ = reply.send(self.completed_loc_rib_count());
    }
    pub(super) fn handle_query_advertised_count(
        &mut self,
        peer: PeerId,
        reply: tokio::sync::oneshot::Sender<usize>,
    ) {
        // Grouped members synthesize: group table len − own-sourced.
        let count = self.actual_unicast_advertised_count(peer);
        let _ = reply.send(count);
    }
    /// ADR-0112: routes this peer's Adj-RIB-In still retains as GR or LLGR
    /// stale. Counted over every family the RIB stores, because one directional
    /// RFC 8212 verdict governs all of a neighbor's families — a retained
    /// EVPN or VPN route is as much prior-policy state as a retained unicast
    /// one.
    pub(super) fn handle_query_peer_retained_stale(
        &mut self,
        peer: PeerId,
        reply: tokio::sync::oneshot::Sender<usize>,
    ) {
        let retained = self.ribs.get(&peer).map_or(0, |rib| {
            usize::try_from(rib.retained_stale_count()).unwrap_or(usize::MAX)
        });
        let _ = reply.send(retained);
    }

    /// Ordered import-rollback teardown confirmation for one peer.
    ///
    /// Reads registration/staging identity plus the seven Adj-RIB-In length
    /// counters; never scans routes and keeps no teardown history. The
    /// caller's ordered transport proof is what turns
    /// [`ImportRollbackTeardown::Confirmed`] into a teardown proof — the RIB
    /// only attests the state at this primary-FIFO position. The observer is
    /// pure so `handle_update` can capture it at admission and deliver the
    /// captured verdict later without re-reading mutated state.
    pub(super) fn import_rollback_teardown(
        &self,
        peer: PeerId,
        session_id: u64,
    ) -> ImportRollbackTeardown {
        let families = self.peer_family_lengths(peer);
        // The canonical owner is the outbound registration or the newest live
        // record. A session that staged its pre-`PeerUp` context but has not
        // registered yet still owns the peer's next state, and a reconnect
        // must not read as the old session being gone.
        if let Some(owner) = self.current_session_id(peer) {
            return ImportRollbackTeardown::SessionPresent {
                peer,
                requested_session_id: session_id,
                session_id: owner,
                families,
            };
        }
        if self.staged_peer_session_present(peer) {
            return ImportRollbackTeardown::StagingPresent {
                peer,
                requested_session_id: session_id,
                families,
            };
        }
        if families != [0; 7] {
            return ImportRollbackTeardown::RowsRemain {
                peer,
                requested_session_id: session_id,
                families,
            };
        }
        ImportRollbackTeardown::Confirmed { peer, session_id }
    }

    /// Fail closed when earlier primary work is still held for paced work:
    /// the message's FIFO position cannot be attested, so its state is not
    /// read and the caller keeps its safety stop.
    pub(super) fn import_rollback_teardown_unconfirmed(
        &self,
        peer: PeerId,
        session_id: u64,
    ) -> ImportRollbackTeardown {
        ImportRollbackTeardown::Unconfirmed {
            peer,
            requested_session_id: session_id,
            families: self.peer_family_lengths(peer),
        }
    }

    /// The peer's live Adj-RIB-In lengths in GR retention's family order.
    pub(super) fn peer_family_lengths(&self, peer: PeerId) -> [usize; 7] {
        self.ribs
            .get(&peer)
            .map_or([0; 7], crate::adj_rib_in::AdjRibIn::family_table_lengths)
    }

    /// Whether any session has registration context staged before its
    /// `PeerUp`. Each staging map is grouped by peer, so this is eight keyed
    /// outer probes with an early exit: constant in unrelated peers and in
    /// the number of ids staged for this peer, and never a representative id.
    pub(super) fn staged_peer_session_present(&self, peer: PeerId) -> bool {
        self.pending_peer_export_context.contains_peer(peer)
            || self.pending_peer_withheld_families.contains_peer(peer)
            || self.pending_peer_rs_control.contains_peer(peer)
            || self.pending_peer_export_encoders.contains_peer(peer)
            || self.pending_peer_export_counters.contains_peer(peer)
            || self.pending_peer_gr_context.contains_peer(peer)
            || self.pending_peer_source_context.contains_peer(peer)
            || self.pending_peer_policy_context.contains_peer(peer)
    }

    /// ADR-0142: the peer's retained stale routes and its earliest GR or
    /// LLGR deadline. Keyed lookups only, never a route scan.
    pub(super) fn peer_retention(&self, peer: PeerId) -> crate::update::PeerRetention {
        let stale_routes = self.ribs.get(&peer).map_or(0, |rib| {
            usize::try_from(rib.retained_stale_count()).unwrap_or(usize::MAX)
        });
        let next_deadline = rustbgpd_wire::CONFIGURED_FAMILIES
            .iter()
            .filter_map(|&(_, afi, safi)| self.llgr_stale_deadlines.get(&(peer, afi, safi)))
            .chain(self.gr_stale_deadlines.get(&peer))
            .copied()
            .min();
        crate::update::PeerRetention {
            stale_routes,
            next_deadline,
        }
    }

    /// Routes advertised to `peer` per family, from maintained counters; no
    /// table is walked. Families without a route are left out.
    fn advertised_family_counts(&self, peer: PeerId) -> Vec<((Afi, Safi), u64)> {
        let table = self.adj_ribs_out.get(&peer);
        let mut counts = table.map_or_else(Vec::new, AdjRibOut::maintained_family_counts);
        // A grouped member's unicast and VPN routes are in the group table.
        counts.extend(self.grouped_family_counts(peer).unwrap_or_default());
        if let Some(admitted) = self.initial_group_admitted_counts(peer) {
            counts.retain(|((_, safi), _)| !matches!(safi, Safi::Unicast | Safi::MplsVpn));
            counts.extend(
                [
                    (Afi::Ipv4, Safi::Unicast),
                    (Afi::Ipv6, Safi::Unicast),
                    (Afi::Ipv4, Safi::MplsVpn),
                    (Afi::Ipv6, Safi::MplsVpn),
                ]
                .into_iter()
                .zip(admitted)
                .filter(|(_, count)| *count != 0)
                .map(|(family, count)| (family, u64::try_from(count).unwrap_or(u64::MAX))),
            );
        }
        counts
    }

    pub(super) fn handle_query_bmp_peer_stats(
        &mut self,
        reply: tokio::sync::oneshot::Sender<crate::update::BmpPeerStats>,
    ) {
        let mut counts: crate::update::AdjRibOutCounts = self
            .adj_ribs_out
            .keys()
            .map(|&peer| (peer, self.advertised_family_counts(peer)))
            .collect();
        // Grouped members can have no table of their own.
        let members = self.update_groups.members.keys();
        for &peer in members.chain(self.outbound_peers.keys()) {
            if let hash_map::Entry::Vacant(entry) = counts.entry(peer) {
                let row = self.advertised_family_counts(peer);
                if !row.is_empty() {
                    entry.insert(row);
                }
            }
        }
        let rpki_adj_rib_in_post = self.vrp_table.is_some().then(|| {
            self.ribs
                .iter()
                .map(|(&peer, rib)| (peer, rib.rpki_validation_counts()))
                .collect()
        });
        let _ = reply.send(crate::update::BmpPeerStats {
            adj_rib_out_post: counts,
            rpki_adj_rib_in_post,
        });
    }

    /// Answer `NeighborService`'s aggregate read in one actor turn.  Keep this
    /// adjacent to the individual count/counter handlers so their semantics
    /// cannot drift: the aggregate is deliberately their one-turn projection,
    /// not a second notion of neighbor state.
    pub(super) fn handle_query_neighbor_rib_snapshots(
        &self,
        peers: Vec<PeerId>,
        comparison: Option<(PeerId, PeerId)>,
        include_retained: RetainedRows,
        reply: tokio::sync::oneshot::Sender<NeighborRibSnapshotResponse>,
    ) {
        let retained_candidates = match include_retained {
            RetainedRows::None => BTreeSet::new(),
            RetainedRows::All | RetainedRows::At(_) => self.gr_retention_peers(),
        };
        let mut counts = super::selection_deferral::WaiterCounts::new();
        send_neighbor_rib_snapshot(
            reply,
            peers,
            comparison,
            include_retained,
            retained_candidates,
            |peer| self.neighbor_rib_snapshot_with_proof(peer, None, &mut counts),
            |primary, comparison| self.update_group_comparison(primary, comparison),
        );
    }
    #[cfg(test)]
    pub(super) fn neighbor_rib_snapshot(&self, peer: PeerId) -> NeighborRibSnapshot {
        self.neighbor_rib_snapshot_with_proof(
            peer,
            None,
            &mut super::selection_deferral::WaiterCounts::new(),
        )
    }

    pub(super) fn neighbor_rib_snapshot_with_proof(
        &self,
        peer: PeerId,
        initial_proof: Option<bool>,
        counts: &mut super::selection_deferral::WaiterCounts,
    ) -> NeighborRibSnapshot {
        #[cfg(test)]
        super::grouped_move_work::count("neighbor rows built", 1);
        NeighborRibSnapshot {
            peer,
            advertised_count: self.actual_unicast_advertised_count(peer),
            advertised_families: self.advertised_family_counts(peer),
            policy_stats: self
                .export_policy_counters
                .get(&peer)
                .map(crate::update::ExportPolicyCounters::snapshot)
                .unwrap_or_default(),
            outbound: self.peer_outbound_state_with_counts(peer, counts),
            remote_asn: self.peer_asn.get(&peer).copied(),
            gr_retention: self.gr_retention_snapshot(peer),
            outbound_resync: self.outbound_resync_state(peer, initial_proof),
        }
    }

    /// The count is pending under the same rules the advertised listing uses:
    /// an unsettled grouped member, or any peer whose resync still owes
    /// unicast withdrawals for rows it may hold.
    fn outbound_resync_state(
        &self,
        peer: PeerId,
        initial_proof: Option<bool>,
    ) -> crate::update::OutboundResyncState {
        let paged = [
            self.resync_reconcile_since(peer),
            self.private_reload_since(peer),
        ];
        let dirty = self.dirty_peers.contains(&peer);
        let resyncing = dirty || paged.iter().any(Option::is_some);
        // The record of what the client was sent keeps the count right here.
        let held = self.held_policy_since(peer);
        // `dirty_since` outlives its episode.
        let marked = self.dirty_since.get(&peer).filter(|_| dirty);
        let reasons = paged.into_iter().chain([held, marked.map(|e| e.since)]);
        crate::update::OutboundResyncState {
            pending: resyncing || held.is_some(),
            dirty_secs: reasons
                .flatten()
                .min()
                .map(|since| since.elapsed().as_secs()),
            advertised_count_pending: self.owes_unicast_withdrawals(peer)
                || self.private_unicast_admission_incomplete(peer)
                || (self.grouped_member_of(peer).is_some()
                    && (resyncing
                        || self.outbound_channel_gone(peer)
                        || (self.retain_initial_group_admitted(peer)
                            && !initial_proof.unwrap_or_else(|| {
                                self.pending_group_admitted.get(&peer).is_some()
                            })))),
            recovery_fallback: self
                .group_recovery_fallback(peer)
                .map(super::update_groups::RecoveryFallbackCause::as_str),
        }
    }

    /// Serve `QueryOrrStatus`: per-vantage resolution/SPF/bound-peer
    /// status plus topology totals, from the cached `OrrState` (fresh by
    /// construction while any vantage is configured; empty otherwise).
    pub(super) fn handle_query_orr_status(
        &self,
        reply: tokio::sync::oneshot::Sender<crate::orr::OrrStatusSnapshot>,
    ) {
        let mut vantages: Vec<crate::orr::OrrVantageStatus> = self
            .orr
            .resolved
            .iter()
            .map(|(&vantage, &resolved)| {
                let node = self
                    .orr
                    .topology
                    .resolve_node(vantage)
                    .and_then(|ix| self.orr.topology.node_key(ix));
                let descriptors = node.map(crate::orr::NodeDescriptors::parse);
                let mut peers: Vec<_> = self
                    .peer_orr_vantage
                    .iter()
                    .filter(|&(_, &bound)| bound == vantage)
                    .filter_map(|(&peer, _)| peer.endpoint())
                    .collect();
                peers.sort_unstable();
                crate::orr::OrrVantageStatus {
                    vantage,
                    resolved,
                    node_key_hex: node
                        .map(|key| crate::orr::hex(key.as_bytes()))
                        .unwrap_or_default(),
                    asn: descriptors.as_ref().and_then(|d| d.asn),
                    bgp_ls_id: descriptors.as_ref().and_then(|d| d.bgp_ls_id),
                    router_id_hex: descriptors
                        .and_then(|d| d.router_id.as_deref().map(crate::orr::hex))
                        .unwrap_or_default(),
                    reachable_nodes: self.orr.spf.get(&vantage).map_or(0, |spf| {
                        u32::try_from(spf.reachable_count()).unwrap_or(u32::MAX)
                    }),
                    peers,
                }
            })
            .collect();
        vantages.sort_by_key(|status| status.vantage);
        let _ = reply.send(crate::orr::OrrStatusSnapshot {
            vantages,
            topology_nodes: u32::try_from(self.orr.topology.node_count()).unwrap_or(u32::MAX),
            topology_links: u32::try_from(self.orr.topology.link_count()).unwrap_or(u32::MAX),
            input_diagnostics: self.orr.topology.input_diagnostics(),
        });
    }
    pub(super) fn handle_query_mrt_snapshot_chunk(
        &self,
        cursor: Option<MrtSnapshotCursor>,
        reply: tokio::sync::oneshot::Sender<Result<MrtSnapshotChunk, String>>,
    ) {
        // A canceled request may still be waiting in the actor mailbox.
        if reply.is_closed() {
            debug!("MRT snapshot query canceled before materialization");
            return;
        }
        let chunk = self.mrt_snapshot_chunk(cursor, crate::update::MRT_SNAPSHOT_CHUNK_ROWS);
        if reply.send(chunk).is_err() {
            debug!("MRT snapshot query caller dropped before receiving response");
        }
    }

    /// Freeze the peer index before the encoder writes its first record.
    fn mrt_snapshot_peers(&self) -> Arc<[MrtSnapshotPeer]> {
        self.ribs
            .iter()
            .filter(|(_, rib)| !rib.is_empty() || rib.evpn_len() > 0)
            .map(|(peer, _)| peer)
            .chain(self.peer_asn.keys())
            .copied()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .map(|peer| {
                let (evpn_identity, evpn_slots) = self
                    .ribs
                    .get(&peer)
                    .map_or((None, 0), AdjRibIn::evpn_snapshot_state);
                MrtSnapshotPeer {
                    entry: MrtPeerEntry::capture(
                        peer,
                        self.peer_asn.get(&peer).copied().unwrap_or(0),
                        self.peer_bgp_id
                            .get(&peer)
                            .copied()
                            .unwrap_or(Ipv4Addr::UNSPECIFIED),
                    ),
                    evpn_identity,
                    evpn_slots,
                }
            })
            .collect()
    }

    /// Copy one bounded turn. Unicast preserves whole-prefix consistency;
    /// EVPN visits stable slots directly, charging vacancies as work.
    pub(super) fn mrt_snapshot_chunk(
        &self,
        cursor: Option<MrtSnapshotCursor>,
        budget: usize,
    ) -> Result<MrtSnapshotChunk, String> {
        #[cfg(test)]
        mrt_chunks_built::record();
        let first = cursor.is_none();
        let mut cursor = cursor.unwrap_or_else(|| MrtSnapshotCursor {
            phase: MrtSnapshotPhase::Unicast(None),
            peers: self.mrt_snapshot_peers(),
        });
        let mut chunk = MrtSnapshotChunk::default();
        if first {
            chunk.peers = cursor.peers.iter().map(|peer| peer.entry.clone()).collect();
        }
        let budget = budget.max(1);
        let next = match cursor.phase {
            MrtSnapshotPhase::Unicast(after) => {
                self.mrt_unicast_chunk(&cursor.peers, after, budget, &mut chunk)?
            }
            MrtSnapshotPhase::Evpn { peer, slot } => {
                self.mrt_evpn_chunk(&cursor.peers, peer, slot, budget, &mut chunk)?
            }
        };
        if let Some(phase) = next {
            cursor.phase = phase;
            chunk.next = Some(cursor);
        }
        Ok(chunk)
    }

    fn mrt_unicast_chunk(
        &self,
        peers: &[MrtSnapshotPeer],
        after: Option<Prefix>,
        budget: usize,
        chunk: &mut MrtSnapshotChunk,
    ) -> Result<Option<MrtSnapshotPhase>, String> {
        use std::cmp::Reverse;
        // The optional scope is the only clone-side allocation beyond the
        // vector; charging it for every row avoids a second route scan.
        let row_bytes = std::mem::size_of::<crate::route::Route>()
            + std::mem::size_of::<crate::route::NextHopScope>();
        let max_rows = crate::update::MRT_SNAPSHOT_CHUNK_BYTES / row_bytes;
        let mut walks: Vec<_> = peers
            .iter()
            .filter_map(|peer| self.ribs.get(&peer.entry.peer))
            .map(|rib| rib.iter_prefix_groups_after(after))
            .collect();
        let mut heads = Vec::with_capacity(walks.len());
        let mut order = std::collections::BinaryHeap::with_capacity(walks.len());
        for (index, walk) in walks.iter_mut().enumerate() {
            let head = walk.next();
            if let Some((prefix, _, _)) = &head {
                order.push(Reverse((*prefix, index)));
            }
            heads.push(head);
        }
        let mut walked = after;
        let mut members = Vec::new();
        while let Some(&Reverse((prefix, _))) = order.peek() {
            if chunk.routes.len() >= budget {
                return Ok(Some(MrtSnapshotPhase::Unicast(walked)));
            }
            members.clear();
            let mut prefix_rows = 0usize;
            while let Some(&Reverse((next, index))) = order.peek() {
                if next != prefix {
                    break;
                }
                order.pop();
                prefix_rows = prefix_rows.saturating_add(heads[index].as_ref().unwrap().1);
                members.push(index);
            }
            if prefix_rows > max_rows {
                return Err(format!(
                    "MRT prefix {prefix} exceeds the {}-byte chunk cap",
                    crate::update::MRT_SNAPSHOT_CHUNK_BYTES
                ));
            }
            let wanted = chunk.routes.len() + prefix_rows;
            if wanted > max_rows {
                return Ok(Some(MrtSnapshotPhase::Unicast(walked)));
            }
            if wanted > chunk.routes.capacity() {
                let reserve = wanted.max(budget.min(max_rows)) - chunk.routes.len();
                chunk
                    .routes
                    .try_reserve_exact(reserve)
                    .map_err(|_| "failed to reserve MRT unicast chunk storage".to_string())?;
            }
            for &index in &members {
                if let Some((_, _, paths)) = heads[index].take() {
                    for route in paths {
                        #[cfg(test)]
                        mrt_chunks_built::record_row();
                        chunk.routes.push(route.clone());
                    }
                }
                heads[index] = walks[index].next();
                if let Some((prefix, _, _)) = &heads[index] {
                    order.push(Reverse((*prefix, index)));
                }
            }
            walked = Some(prefix);
        }
        Ok(Some(MrtSnapshotPhase::Evpn { peer: 0, slot: 0 }))
    }

    fn mrt_evpn_chunk(
        &self,
        peers: &[MrtSnapshotPeer],
        mut peer: usize,
        mut slot: usize,
        budget: usize,
        chunk: &mut MrtSnapshotChunk,
    ) -> Result<Option<MrtSnapshotPhase>, String> {
        let max_rows = crate::update::MRT_SNAPSHOT_CHUNK_BYTES
            / std::mem::size_of::<crate::route::EvpnRibRoute>();
        let mut visited = 0;
        while let Some(captured) = peers.get(peer) {
            if slot == captured.evpn_slots {
                peer += 1;
                slot = 0;
                continue;
            }
            // A removed, cleared or replaced table withdrew every row the walk
            // had not reached; its new slots are not the captured ones.
            let Some(rib) = self.ribs.get(&captured.entry.peer).filter(|rib| {
                rib.evpn_snapshot_state()
                    .0
                    .as_ref()
                    .zip(captured.evpn_identity.as_ref())
                    .is_some_and(|(current, initial)| Arc::ptr_eq(current, initial))
            }) else {
                debug!(
                    peer = %captured.entry.peer_addr,
                    "MRT EVPN table reset during the snapshot; skipping its remaining rows"
                );
                peer += 1;
                slot = 0;
                continue;
            };
            while slot < captured.evpn_slots {
                if visited >= budget || chunk.evpn_routes.len() >= max_rows {
                    return Ok(Some(MrtSnapshotPhase::Evpn { peer, slot }));
                }
                #[cfg(test)]
                mrt_chunks_built::record_slot();
                visited += 1;
                if let Some(route) = rib.evpn_snapshot_slot(
                    u32::try_from(slot).expect("EVPN slot fits the slab handle space"),
                ) {
                    if chunk.evpn_routes.len() == chunk.evpn_routes.capacity() {
                        let reserve = budget.min(max_rows) - chunk.evpn_routes.len();
                        chunk
                            .evpn_routes
                            .try_reserve_exact(reserve)
                            .map_err(|_| "failed to reserve MRT EVPN chunk storage".to_string())?;
                    }
                    #[cfg(test)]
                    mrt_chunks_built::record_row();
                    chunk.evpn_routes.push(route.clone());
                }
                slot += 1;
            }
        }
        Ok(None)
    }
    pub(super) fn handle_query_warm_mrt_snapshot(
        &mut self,
        views: &[WarmMrtSnapshotView],
        budget: &WarmMrtSnapshotBudget,
        reply: tokio::sync::oneshot::Sender<Result<MrtSnapshotData, String>>,
    ) {
        let result = self.build_warm_mrt_snapshot(views, budget);
        if reply.send(result).is_err() {
            debug!("warm MRT snapshot query caller dropped before receiving response");
        }
    }
    /// Build a route snapshot and verify the exact active session inventory in
    /// one RIB-actor turn. The supplied views came from the peer-manager actor;
    /// session generation/ASN/router-ID checks close replacement races between
    /// those two captures. Any mismatch rejects the complete checkpoint.
    ///
    /// This is an actor-ordered snapshot, not a global transport quiescence
    /// barrier: UPDATEs the RIB actor processes before this query are included;
    /// UPDATEs arriving later are not. On a later restore tranche, ordinary GR
    /// stale-route reconciliation remains authoritative for that bounded edge.
    #[expect(
        clippy::too_many_lines,
        reason = "one actor turn validates the complete identity fence and captures every supported route view"
    )]
    fn build_warm_mrt_snapshot(
        &self,
        views: &[WarmMrtSnapshotView],
        budget: &WarmMrtSnapshotBudget,
    ) -> Result<MrtSnapshotData, String> {
        budget.check()?;
        if views.is_empty() {
            return Err("warm checkpoint has no eligible peer/family views".to_string());
        }
        if views
            .windows(2)
            .any(|pair| pair[0].sort_key() >= pair[1].sort_key())
        {
            return Err(
                "warm checkpoint views must be strictly sorted and duplicate-free".to_string(),
            );
        }

        let mut peer_identity = HashMap::<PeerId, (u64, u32, Ipv4Addr)>::new();
        let mut families = HashMap::<PeerId, HashSet<(Afi, Safi)>>::new();
        for view in views {
            budget.check()?;
            if !matches!(
                (view.afi, view.safi),
                (Afi::Ipv4 | Afi::Ipv6, Safi::Unicast) | (Afi::L2Vpn, Safi::Evpn)
            ) {
                return Err(format!(
                    "warm checkpoint view for {} uses unsupported family {:?}/{:?}",
                    view.peer, view.afi, view.safi
                ));
            }
            let identity = (view.session_id, view.peer_asn, view.peer_router_id);
            if peer_identity
                .insert(view.peer, identity)
                .is_some_and(|prior| prior != identity)
            {
                return Err(format!(
                    "warm checkpoint views disagree on identity for peer {}",
                    view.peer
                ));
            }
            if !families
                .entry(view.peer)
                .or_default()
                .insert((view.afi, view.safi))
            {
                return Err(format!(
                    "warm checkpoint repeats family {:?}/{:?} for peer {}",
                    view.afi, view.safi, view.peer
                ));
            }
        }

        for (&peer, &(session_id, peer_asn, peer_router_id)) in &peer_identity {
            budget.check()?;
            if self.outbound_session_ids.get(&peer).copied() != Some(session_id) {
                return Err(format!(
                    "peer {peer} changed active session during warm checkpoint"
                ));
            }
            if self.peer_asn.get(&peer).copied() != Some(peer_asn) {
                return Err(format!(
                    "peer {peer} changed negotiated ASN during warm checkpoint"
                ));
            }
            if self.peer_bgp_id.get(&peer).copied() != Some(peer_router_id) {
                return Err(format!(
                    "peer {peer} changed BGP identifier during warm checkpoint"
                ));
            }
        }

        let mut peers: Vec<_> = peer_identity
            .iter()
            .map(|(&peer, &(_, peer_asn, peer_bgp_id))| {
                MrtPeerEntry::capture(peer, peer_asn, peer_bgp_id)
            })
            .collect();
        peers.sort_by_key(|peer| peer.peer_addr);

        let route_is_allowed = |route: &crate::route::Route| {
            let family = match route.prefix {
                Prefix::V4(_) => (Afi::Ipv4, Safi::Unicast),
                Prefix::V6(_) => (Afi::Ipv6, Safi::Unicast),
            };
            families
                .get(&route.peer)
                .is_some_and(|allowed| allowed.contains(&family))
        };
        let evpn_is_allowed = |route: &crate::route::EvpnRibRoute| {
            families
                .get(&route.peer)
                .is_some_and(|allowed| allowed.contains(&(Afi::L2Vpn, Safi::Evpn)))
        };

        // Count and bound every owned allocation before cloning even one
        // route. Route attributes and interface names are Arc-backed; the
        // only clone-side allocation outside the Vec buffers is the optional
        // boxed next-hop scope, accounted explicitly below.
        let mut route_count = 0usize;
        let mut boxed_scope_count = 0usize;
        let mut evpn_count = 0usize;
        for rib in self.ribs.values() {
            for route in rib.iter() {
                budget.check()?;
                if route_is_allowed(route) {
                    route_count = route_count
                        .checked_add(1)
                        .ok_or_else(|| "warm checkpoint route count overflow".to_string())?;
                    boxed_scope_count = boxed_scope_count
                        .checked_add(usize::from(route.next_hop_scope.is_some()))
                        .ok_or_else(|| "warm checkpoint route scope count overflow".to_string())?;
                }
            }
            for route in rib.iter_evpn() {
                budget.check()?;
                if evpn_is_allowed(route) {
                    evpn_count = evpn_count
                        .checked_add(1)
                        .ok_or_else(|| "warm checkpoint EVPN route count overflow".to_string())?;
                }
            }
        }
        let materialized_bytes = peers
            .len()
            .checked_mul(std::mem::size_of::<MrtPeerEntry>())
            .and_then(|bytes| {
                route_count
                    .checked_mul(std::mem::size_of::<crate::route::Route>())
                    .and_then(|routes| bytes.checked_add(routes))
            })
            .and_then(|bytes| {
                boxed_scope_count
                    .checked_mul(std::mem::size_of::<crate::route::NextHopScope>())
                    .and_then(|scopes| bytes.checked_add(scopes))
            })
            .and_then(|bytes| {
                evpn_count
                    .checked_mul(std::mem::size_of::<crate::route::EvpnRibRoute>())
                    .and_then(|routes| bytes.checked_add(routes))
            })
            .ok_or_else(|| "warm checkpoint materialized size overflow".to_string())?;
        if materialized_bytes > budget.max_materialized_bytes {
            return Err(format!(
                "warm checkpoint needs {materialized_bytes} materialized bytes, exceeding the {}-byte cap",
                budget.max_materialized_bytes
            ));
        }

        let mut routes = Vec::new();
        routes.try_reserve_exact(route_count).map_err(|_| {
            format!("failed to reserve {route_count} warm checkpoint unicast routes")
        })?;
        let mut evpn_routes = Vec::new();
        evpn_routes
            .try_reserve_exact(evpn_count)
            .map_err(|_| format!("failed to reserve {evpn_count} warm checkpoint EVPN routes"))?;
        for rib in self.ribs.values() {
            for route in rib.iter() {
                budget.check()?;
                if route_is_allowed(route) {
                    routes.push(route.clone());
                }
            }
            for route in rib.iter_evpn() {
                budget.check()?;
                if evpn_is_allowed(route) {
                    evpn_routes.push(route.clone());
                }
            }
        }

        Ok(MrtSnapshotData {
            peers,
            routes,
            evpn_routes,
        })
    }
}

/// A destination of an export walk: the address, the scope of a scoped
/// neighbor, and the neighbor when a session is registered for it. Walks
/// order by address, then scope, then unregistered before registered. A
/// cursor compares as registered, so it skips its destination in either form.
#[derive(Debug, Clone)]
struct ExportCandidate {
    addr: IpAddr,
    scope: Option<Arc<str>>,
    peer: Option<PeerId>,
}

impl ExportCandidate {
    fn order_key(&self) -> (IpAddr, Option<&str>, bool) {
        (self.addr, self.scope.as_deref(), self.peer.is_some())
    }
}

impl PartialEq for ExportCandidate {
    fn eq(&self, other: &Self) -> bool {
        self.order_key() == other.order_key()
    }
}

impl Eq for ExportCandidate {}

impl PartialOrd for ExportCandidate {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for ExportCandidate {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.order_key().cmp(&other.order_key())
    }
}

/// Fingerprint of the local route state that export reads for every
/// queried key, absent routes included, for [`RouteExportVersion::route`].
fn local_routes_fingerprint(routes: &[Option<crate::route::Route>]) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    for route in routes {
        route
            .as_ref()
            .map(|route| {
                (
                    route.next_hop,
                    route.link_local_next_hop,
                    &*route.attributes,
                    route.validation_state,
                    route.aspa_state,
                )
            })
            .hash(&mut hasher);
    }
    hasher.finish()
}

/// The row of a managed peer with no session registered for outbound
/// updates: nothing is exported to it, and no explain runs.
fn not_established_export(peer: IpAddr, peer_interface: Option<Arc<str>>) -> PeerRouteExport {
    PeerRouteExport {
        peer,
        peer_interface,
        disposition: RouteExportDisposition::NotEstablished,
        reason: "not_established".to_string(),
        explain_code: "",
        detail: "no Established session; nothing is exported to this peer".to_string(),
        advertised_path_id: 0,
        deny_validation: Vec::new(),
    }
}

/// A frozen source that would no longer export as admitted (changed body,
/// ORF, policy deny, `NO_ADVERTISE`, ...) still leaves its admitted row on
/// the peer's wire: the change itself is what selection deferral holds.
/// `selection_deferred` becomes the one deciding stop; the stop the ladder
/// reached is kept only as the detail of what would apply after release.
fn defer_frozen_export_change(explanation: &mut crate::update::ExplainAdvertisedRoute) {
    use crate::update::ExplainDecision::{Advertise, NoBestRoute};
    use crate::update::ExportGateVerdict::Stop;
    if (explanation.decision == Advertise && explanation.already_advertised)
        || explanation
            .gates
            .iter()
            .any(|step| step.verdict == Stop && step.code == "selection_deferred")
    {
        return;
    }
    explanation.decision = NoBestRoute;
    explanation.already_advertised = false;
    explanation.deny_validation.clear();
    let mut message = "this source no longer exports as admitted; the peer keeps the admitted \
                       row until graceful-restart selection deferral ends"
        .to_string();
    // Nothing after a stop was evaluated; drop the stop and keep its verdict
    // only as the hypothetical post-release outcome.
    let first_stop = explanation
        .gates
        .iter()
        .position(|step| step.verdict == Stop);
    if let Some(stop) = first_stop.and_then(|at| explanation.gates.drain(at..).next()) {
        message = format!(
            "{message}; after release the {} gate would stop it ({}: {})",
            stop.gate, stop.code, stop.detail
        );
        // The displaced stop is hypothetical now; unrelated diagnostics stay.
        explanation
            .reasons
            .retain(|reason| reason.code != stop.code);
    }
    explanation.gates.push(crate::update::ExportGateStep {
        gate: "adj_rib_out",
        code: "selection_deferred",
        verdict: Stop,
        detail: message.clone(),
    });
    explanation.reasons.insert(
        0,
        crate::update::ExplainReason {
            code: "selection_deferred",
            message,
        },
    );
}

#[cfg(test)]
mod cancellation_tests {
    use super::*;

    fn manager_with_best(best: &crate::route::Route) -> RibManager {
        let (_tx, rx) = tokio::sync::mpsc::channel(1);
        let (_query_tx, query_rx) = tokio::sync::mpsc::channel(1);
        let mut manager = RibManager::new(
            rx,
            query_rx,
            None,
            None,
            rustbgpd_telemetry::BgpMetrics::new(),
        );
        assert!(
            manager
                .loc_rib
                .recompute(best.prefix, std::iter::once(best))
        );
        manager
    }

    #[test]
    fn family_continuation_starts_at_cursor_and_reads_one_lookahead() {
        let peer = Ipv4Addr::new(192, 0, 2, 1);
        let mut rib = AdjRibIn::new(PeerId::from_addr(peer.into()));
        for octet in 0..6 {
            rib.insert(crate::test_support::make_route(
                rustbgpd_wire::Ipv4Prefix::new(Ipv4Addr::new(10, 0, octet, 0), 24),
                peer,
            ));
        }
        let cursor = rib.iter_ordered_from(None).nth(1).map(route_query_key);
        let scanned = std::cell::Cell::new(0);
        let page = page_ordered_family(
            rib.iter_ordered_from(cursor)
                .inspect(|_| scanned.set(scanned.get() + 1)),
            Some(Afi::Ipv4),
            6,
            2,
        );
        assert_eq!((scanned.get(), page.routes.len(), page.total), (3, 2, 6));
    }

    #[test]
    fn ipv6_family_first_page_and_continuation_are_lazy_and_complete() {
        let peer = Ipv4Addr::new(192, 0, 2, 1);
        let mut rib = AdjRibIn::new(PeerId::from_addr(peer.into()));
        for octet in 0..4 {
            rib.insert(crate::test_support::make_route(
                rustbgpd_wire::Ipv4Prefix::new(Ipv4Addr::new(10, 0, octet, 0), 24),
                peer,
            ));
        }
        let next_hop = "2001:db8::1".parse().unwrap();
        let mut expected = Vec::new();
        for segment in 0..5 {
            let route = crate::test_support::make_v6_route(
                rustbgpd_wire::Ipv6Prefix::new(
                    std::net::Ipv6Addr::new(0x2001, 0xdb8, segment, 0, 0, 0, 0, 0),
                    48,
                ),
                next_hop,
            );
            expected.push(route_query_key(&route));
            rib.insert(route);
        }
        expected.sort_unstable();

        let scanned = std::cell::Cell::new(0);
        let first = page_ordered_family(
            rib.iter_ordered_from(None)
                .inspect(|_| scanned.set(scanned.get() + 1)),
            Some(Afi::Ipv6),
            5,
            2,
        );
        assert_eq!(
            first.routes.iter().map(route_query_key).collect::<Vec<_>>(),
            expected[..2]
        );
        assert_eq!((scanned.get(), first.has_more, first.total), (7, true, 5));

        scanned.set(0);
        let second = page_ordered_family(
            rib.iter_ordered_from(first.routes.last().map(route_query_key))
                .inspect(|_| scanned.set(scanned.get() + 1)),
            Some(Afi::Ipv6),
            5,
            2,
        );
        assert_eq!(
            second
                .routes
                .iter()
                .map(route_query_key)
                .collect::<Vec<_>>(),
            expected[2..4]
        );
        assert_eq!((scanned.get(), second.has_more, second.total), (3, true, 5));
    }

    #[test]
    fn preclosed_full_snapshot_does_not_advance_iterator() {
        let (reply, receiver) = tokio::sync::oneshot::channel::<Vec<usize>>();
        drop(receiver);
        let rows =
            std::iter::once_with(|| -> &'static usize { panic!("canceled query materialized") });
        assert!(collect_full_snapshot(1, rows, &mut || reply.is_closed()).is_none());
    }

    #[test]
    fn full_snapshot_cancels_at_fixed_stride_without_returning_partial_rows() {
        let visited = std::cell::Cell::new(0);
        let checks = std::cell::Cell::new(0);
        let source = (0..FULL_SNAPSHOT_CANCELLATION_STRIDE * 3).collect::<Vec<_>>();
        let rows = source.iter().inspect(|_| {
            visited.set(visited.get() + 1);
        });
        let result =
            collect_full_snapshot(FULL_SNAPSHOT_CANCELLATION_STRIDE * 3, rows, &mut || {
                checks.set(checks.get() + 1);
                checks.get() == 2
            });

        assert!(result.is_none(), "partial full snapshot must not escape");
        assert_eq!(checks.get(), 2, "start plus one stride boundary");
        assert_eq!(
            visited.get(),
            FULL_SNAPSHOT_CANCELLATION_STRIDE + 1,
            "materialization stops at the chosen stride"
        );
    }

    #[test]
    fn fib_snapshot_cancels_inside_peer_rib_walk() {
        let prefix = rustbgpd_wire::Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 24);
        let best = crate::test_support::make_route(prefix, Ipv4Addr::new(192, 0, 2, 1));
        let mut manager = manager_with_best(&best);
        for index in 0..=FULL_SNAPSHOT_CANCELLATION_STRIDE {
            let peer = IpAddr::V4(Ipv4Addr::new(
                198,
                18,
                u8::try_from(index / 256).unwrap(),
                u8::try_from(index % 256).unwrap(),
            ));
            manager.ribs.insert(
                PeerId::from_addr(peer),
                AdjRibIn::new(PeerId::from_addr(peer)),
            );
        }

        let checks = std::cell::Cell::new(0);
        let result = manager.materialize_fib_install_candidates(2, false, false, &mut || {
            checks.set(checks.get() + 1);
            checks.get() == 2
        });

        assert!(result.is_none(), "partial FIB snapshot must not escape");
        assert_eq!(checks.get(), 2, "start plus one peer-RIB stride");
    }

    #[test]
    fn fib_snapshot_cancels_inside_high_fanout_sibling_gathering() {
        let prefix = rustbgpd_wire::Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 24);
        let peer = PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)));
        let best = crate::test_support::make_route(prefix, Ipv4Addr::new(192, 0, 2, 1));
        let mut manager = manager_with_best(&best);
        let mut rib = AdjRibIn::new(peer);
        for index in 0..=FULL_SNAPSHOT_CANCELLATION_STRIDE {
            let mut route = crate::test_support::make_route(
                prefix,
                Ipv4Addr::new(
                    203,
                    0,
                    u8::try_from(index / 256).unwrap(),
                    u8::try_from(index % 256).unwrap(),
                ),
            );
            crate::test_support::set_peer(&mut route, peer);
            route.path_id = u32::try_from(index + 1).unwrap();
            rib.insert(route);
        }
        manager.ribs.insert(peer, rib);

        let checks = std::cell::Cell::new(0);
        let result = manager.materialize_fib_install_candidates(2, false, false, &mut || {
            checks.set(checks.get() + 1);
            checks.get() == 2
        });

        assert!(result.is_none(), "partial FIB snapshot must not escape");
        assert_eq!(checks.get(), 2, "start plus one sibling stride");
    }

    #[test]
    fn canceled_neighbor_rib_snapshot_does_not_invoke_builder() {
        let (reply, receiver) = tokio::sync::oneshot::channel();
        drop(receiver);
        send_neighbor_rib_snapshot(
            reply,
            vec![PeerId::from_addr("192.0.2.1".parse().unwrap())],
            None,
            RetainedRows::None,
            BTreeSet::new(),
            |_| panic!("canceled query materialized"),
            |_, _| panic!("canceled query compared"),
        );
    }

    /// Load-bearing mid-materialization cancellation proof: removing the
    /// per-row closure check visits K+1 and continues building an
    /// undeliverable response; removing the pre-comparison check invokes the
    /// comparison after the Kth row cancels the request.
    #[test]
    fn canceled_neighbor_rib_snapshot_stops_at_exact_row_boundary() {
        use std::cell::RefCell;
        use std::rc::Rc;

        const PEERS: usize = 32;
        const CLOSE_AFTER: usize = 7;
        let canceled = Rc::new(std::cell::Cell::new(false));
        let visited = Rc::new(RefCell::new(Vec::new()));
        let peers: Vec<PeerId> = (1..=PEERS)
            .map(|octet| {
                PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(
                    192,
                    0,
                    2,
                    u8::try_from(octet).unwrap(),
                )))
            })
            .collect();

        let response = materialize_neighbor_rib_snapshot(
            peers.clone(),
            Some((peers[0], peers[1])),
            RetainedRows::None,
            BTreeSet::new(),
            {
                let canceled = Rc::clone(&canceled);
                move || canceled.get()
            },
            {
                let canceled = Rc::clone(&canceled);
                let visited = Rc::clone(&visited);
                move |peer| {
                    visited.borrow_mut().push(peer);
                    if visited.borrow().len() == CLOSE_AFTER {
                        canceled.set(true);
                    }
                    NeighborRibSnapshot {
                        peer,
                        advertised_count: 0,
                        advertised_families: Vec::new(),
                        policy_stats: crate::update::NeighborPolicyStats::default(),
                        outbound: crate::update::PeerOutboundState {
                            rtc_memberships: None,
                            update_group: String::new(),
                            effective_distribution_mode:
                                crate::update::EffectiveDistributionMode::Unknown,
                            selection_deferral: Vec::new(),
                            outbound_prefix_limits: Vec::new(),
                        },
                        remote_asn: None,
                        gr_retention: Vec::new(),
                        outbound_resync: crate::update::OutboundResyncState::default(),
                    }
                }
            },
            |_, _| panic!("comparison must not be built after cancellation"),
        );

        assert!(response.is_none(), "canceled snapshot is never publishable");
        assert_eq!(&*visited.borrow(), &peers[..CLOSE_AFTER]);
    }

    /// Load-bearing pre-comparison fence: removing the check immediately
    /// after the final row invokes comparison construction for a request that
    /// was canceled while that row was materialized.
    #[test]
    fn canceled_neighbor_rib_snapshot_skips_comparison_after_last_row() {
        let canceled = std::cell::Cell::new(false);
        let response = materialize_neighbor_rib_snapshot(
            vec![PeerId::from_addr("192.0.2.1".parse().unwrap())],
            Some((
                PeerId::from_addr("192.0.2.1".parse().unwrap()),
                PeerId::from_addr("192.0.2.2".parse().unwrap()),
            )),
            RetainedRows::None,
            BTreeSet::new(),
            || canceled.get(),
            |peer| {
                canceled.set(true);
                NeighborRibSnapshot {
                    peer,
                    advertised_count: 0,
                    advertised_families: Vec::new(),
                    policy_stats: crate::update::NeighborPolicyStats::default(),
                    outbound: crate::update::PeerOutboundState {
                        rtc_memberships: None,
                        update_group: String::new(),
                        effective_distribution_mode:
                            crate::update::EffectiveDistributionMode::Unknown,
                        selection_deferral: Vec::new(),
                        outbound_prefix_limits: Vec::new(),
                    },
                    remote_asn: None,
                    gr_retention: Vec::new(),
                    outbound_resync: crate::update::OutboundResyncState::default(),
                }
            },
            |_, _| panic!("comparison must not be built after the final row canceled"),
        );
        assert!(response.is_none());
    }

    /// Load-bearing final fence: removing the post-comparison cancellation
    /// check returns `Some`, which makes the caller enter its send path after
    /// the request was canceled during comparison construction.
    #[test]
    fn canceled_neighbor_rib_snapshot_skips_send_after_comparison() {
        let canceled = std::cell::Cell::new(false);
        let response = materialize_neighbor_rib_snapshot(
            Vec::new(),
            Some((
                PeerId::from_addr("192.0.2.1".parse().unwrap()),
                PeerId::from_addr("192.0.2.2".parse().unwrap()),
            )),
            RetainedRows::None,
            BTreeSet::new(),
            || canceled.get(),
            |_| unreachable!("no rows requested"),
            |_, _| {
                canceled.set(true);
                UpdateGroupPeerComparison {
                    primary_update_group: String::new(),
                    verdict: crate::update::UpdateGroupComparisonVerdict::Unknown,
                    primary_membership: crate::update::UpdateGroupComparisonMembership::Unknown,
                    comparison_membership: crate::update::UpdateGroupComparisonMembership::Unknown,
                    differences: Vec::new(),
                }
            },
        );
        assert!(response.is_none(), "send path must remain unreachable");
    }
}
