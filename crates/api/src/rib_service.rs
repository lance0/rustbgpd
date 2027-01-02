//! gRPC RIB service — route listing, filtering, and bounded event history.

use rustbgpd_rib::{PageSource, PeerId, PeerScope};
use std::net::{IpAddr, Ipv4Addr};
use std::pin::Pin;
use std::sync::{Arc, OnceLock};

use sha2::{Digest, Sha256};
use tokio::sync::mpsc;
use tonic::{Request, Response, Status};

use crate::actor_read::{KnownPeerQueries, neighbor_rib_peer, rib_manager_read};
use crate::audit::set_request_target;
use crate::authz::ResolvedPrincipal;
use crate::fib_status::{
    FibRuntimeStatus, FibStatusRows, cmp_next_hop_display, cmp_peer_display,
    cmp_peer_display_to_str, cmp_peer_interface_display, cmp_peer_interface_display_to_str,
    cmp_prefix_display, cmp_prefix_display_to_str, fib_status_to_proto, ip_display_key,
    prefix_addr,
};
use crate::import_roster::ImportRosterReader;
use crate::peer_types::PeerKey;
use crate::proto;
use crate::route_distinguisher::{format_rd, parse_family_rd, parse_rd};
use rustbgpd_rib::manager::ROUTE_QUERY_MAX_PAGE_SIZE;
use rustbgpd_rib::update::{
    family_route_query_filter, ordered_route_query_filter, prefix_route_query_filter_with_total,
};
use rustbgpd_rib::{
    BgpLsFamily, BgpLsRibRoute, EvpnRibRoute, EvpnRouteQueryKey, ExplainAdvertisedRoute,
    ExplainAdvertisedRouteError, ExplainBestPath, ExplainDecision, ExportGateVerdict,
    FlowSpecRoute, FlowSpecValidationStatus, LabeledRibRoute, OrrLinkSnapshot, OrrNodeSnapshot,
    OrrStatusSnapshot, OrrVantageStatus, ReceivedFlowSpecRoute, RibRowFilter, RibUpdate, Route,
    RouteEventType, RoutePage, RoutePageError, RoutePageVersion, RouteQueryFilter, RouteQueryKey,
    RouteQueryScope, RouteSourceIdentity, RtcRibRoute, VpnRibRoute, route_query_key_in,
};
use rustbgpd_wire::{
    Afi, AsPath, AsPathSegment, AspaValidation, EvpnRoute, LargeCommunity, PathAttribute, Prefix,
    RpkiValidation, bgpls::BgpLsNlriType,
};

/// A reflector tracks next hops or a forwarding router resolves them, never both.
pub type NextHopReader = mpsc::Sender<NextHopQuery>;

/// One seek in the owning actor's ordered address index.
pub struct NextHopQuery {
    /// Exact address, or list the index.
    pub address: Option<IpAddr>,
    /// Exclusive cursor within the selected index.
    pub after: Option<(IpAddr, u32)>,
    /// Reply channel consumed by [`Self::answer`].
    pub reply: tokio::sync::oneshot::Sender<Vec<proto::NextHopEntry>>,
}

const HOP_PAGE: usize = 128;
impl NextHopQuery {
    /// Return at most one page and a lookahead, even for a sparse filter.
    pub fn answer(self, rows: impl Iterator<Item = proto::NextHopEntry>) {
        if !self.reply.is_closed() {
            let _ = self.reply.send(rows.take(HOP_PAGE + 1).collect());
        }
    }
}

/// Live snapshot provider for daemon-owned BLACKHOLE discard status.
pub type BlackholeDiscardSnapshotFn =
    std::sync::Arc<dyn Fn() -> Vec<proto::BlackholeDiscard> + Send + Sync + 'static>;

/// Borrow a publication; only admitted blocking work can retain retired data.
#[derive(Debug, Clone)]
pub struct FibRouteSnapshotReader {
    receiver: tokio::sync::watch::Receiver<FibRouteSnapshot>,
    build_slot: Arc<tokio::sync::Semaphore>,
}

impl FibRouteSnapshotReader {
    /// Connect to the daemon's off-actor status publisher.
    #[must_use]
    pub fn new(receiver: tokio::sync::watch::Receiver<FibRouteSnapshot>) -> Self {
        Self {
            receiver,
            build_slot: Arc::new(tokio::sync::Semaphore::new(1)),
        }
    }

    /// Read while the publication is pinned. The publisher or an admitted
    /// blocking worker owns retired rows.
    ///
    /// The callback cannot keep the publication alive after the read:
    ///
    /// ```compile_fail
    /// use rustbgpd_api::rib_service::FibRouteSnapshotReader;
    /// let reader = FibRouteSnapshotReader::default();
    /// let retained = reader.with_snapshot(|snapshot| snapshot);
    /// ```
    pub fn with_snapshot<T>(&self, read: impl FnOnce(&FibRouteSnapshot) -> T) -> T {
        read(&self.receiver.borrow())
    }

    async fn list(
        &self,
        filters: FibRouteFilters,
        page: Option<FibRoutePageParams>,
    ) -> Result<proto::ListFibRoutesResponse, Status> {
        if let Some(response) = self.with_snapshot(|snapshot| {
            snapshot
                .is_prepared(&filters)
                .then(|| snapshot.list(&filters, page))
        }) {
            return response;
        }
        let permit = self
            .build_slot
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| Status::unavailable("FIB index preparation unavailable"))?;
        // Only admitted blocking work may retain a retired publication.
        let snapshot = self.with_snapshot(FibRouteSnapshot::for_worker);
        tokio::task::spawn_blocking(move || {
            // Drop retained data before releasing the slot, including on unwind.
            let (_permit, owned_snapshot) = (permit, snapshot);
            owned_snapshot.list(&filters, page)
        })
        .await
        .map_err(|error| Status::internal(format!("FIB index preparation failed: {error}")))?
    }
}

impl Default for FibRouteSnapshotReader {
    fn default() -> Self {
        Self::new(tokio::sync::watch::channel(FibRouteSnapshot::default()).1)
    }
}

/// Immutable shared FIB rows with lazily prepared equality indexes.
///
/// The canonical order and every requested varying filter combination are
/// built on first use in the admitted blocking worker, so publication never
/// allocates a row-index array. Once prepared, matching rows form one
/// contiguous range in canonical page order, so pages need only two binary
/// searches and their returned rows.
#[derive(Debug)]
pub struct FibRouteSnapshot {
    rows: Arc<FibStatusRows>,
    indexes: Arc<[OnceLock<Vec<usize>>; 64]>,
    varying: usize,
    summary: crate::event_service::dataplane::DataplaneSummary,
    #[cfg(test)]
    build_gate: Option<Arc<FibIndexBuildGate>>,
}

#[cfg(test)]
#[derive(Debug)]
struct FibIndexBuildGate {
    entered: tokio::sync::Notify,
    release: std::sync::Mutex<std::sync::mpsc::Receiver<()>>,
}

impl Default for FibRouteSnapshot {
    fn default() -> Self {
        Self {
            rows: Arc::new(FibStatusRows::default()),
            indexes: Arc::new(std::array::from_fn(|_| OnceLock::new())),
            varying: 0,
            summary: crate::event_service::dataplane::count_fib_statuses(&FibStatusRows::default()),
            #[cfg(test)]
            build_gate: None,
        }
    }
}

impl FibRouteSnapshot {
    /// Publish shared immutable rows without building any row-index array.
    #[must_use]
    pub fn new(rows: Arc<FibStatusRows>) -> Self {
        let summary = crate::event_service::dataplane::count_fib_statuses(&rows);
        let mut snapshot = Self {
            rows,
            summary,
            ..Self::default()
        };
        let Some(first) = snapshot.rows.first() else {
            return snapshot;
        };
        for column in 0..6 {
            let mask = 1 << column;
            if snapshot
                .rows
                .iter()
                .any(|row| compare_fib_filters(row, first, mask).is_ne())
            {
                snapshot.varying |= mask;
            }
        }
        snapshot
    }

    /// Installed rows only, counted once when publishing the snapshot.
    #[must_use]
    pub fn installed_routes(&self) -> u64 {
        self.summary.installed
    }

    pub(crate) fn summary(&self) -> crate::event_service::dataplane::DataplaneSummary {
        self.summary
    }

    fn for_worker(&self) -> Self {
        Self {
            rows: self.rows.clone(),
            indexes: self.indexes.clone(),
            varying: self.varying,
            summary: self.summary,
            #[cfg(test)]
            build_gate: self.build_gate.clone(),
        }
    }

    fn matching_mask(&self, filters: &FibRouteFilters) -> Option<usize> {
        let first = self.rows.first()?;
        let mask = filters.mask();
        if filters.compare(first, mask & !self.varying).is_ne() {
            return None;
        }
        Some(mask & self.varying)
    }

    fn is_prepared(&self, filters: &FibRouteFilters) -> bool {
        self.matching_mask(filters)
            .is_none_or(|mask| self.indexes[mask].get().is_some())
    }

    #[cfg(test)]
    fn pause_for_build_gate(&self) {
        if let Some(gate) = &self.build_gate {
            gate.entered.notify_one();
            gate.release.lock().unwrap().recv().unwrap();
        }
    }

    fn build_canonical(&self) -> Vec<usize> {
        let mut canonical: Vec<_> = (0..self.rows.len()).collect();
        self.sort_by_address(
            &mut canonical,
            |row| Some(prefix_addr(row.prefix)),
            compare_fib_tables,
            compare_fib_routes,
        );
        canonical
    }

    /// Stable sort by `complete`, which compares the columns of `leading` and
    /// then `address` first. Each address is rendered once into a 16-byte key
    /// instead of at every comparison; `complete` runs only for equal keys.
    fn sort_by_address(
        &self,
        order: &mut [usize],
        address: impl Fn(&FibRuntimeStatus) -> Option<IpAddr>,
        leading: impl Fn(&FibRuntimeStatus, &FibRuntimeStatus) -> std::cmp::Ordering,
        complete: impl Fn(&FibRuntimeStatus, &FibRuntimeStatus) -> std::cmp::Ordering,
    ) {
        let keys: Vec<_> = self
            .rows
            .iter()
            .map(|row| ip_display_key(address(row)))
            .collect();
        order.sort_by(|&a, &b| {
            let (row_a, row_b) = (&self.rows[a], &self.rows[b]);
            leading(row_a, row_b)
                .then_with(|| keys[a].cmp(&keys[b]))
                .then_with(|| complete(row_a, row_b))
        });
    }

    fn canonical(&self) -> &[usize] {
        self.indexes[0].get_or_init(|| self.build_canonical())
    }

    fn matching(&self, filters: &FibRouteFilters) -> &[usize] {
        let Some(mask) = self.matching_mask(filters) else {
            return &[];
        };
        let index = if mask == 0 {
            self.indexes[0].get_or_init(|| {
                #[cfg(test)]
                self.pause_for_build_gate();
                self.build_canonical()
            })
        } else {
            self.indexes[mask].get_or_init(|| {
                #[cfg(test)]
                self.pause_for_build_gate();
                let mut index = self.canonical().to_vec();
                // Stable sorting preserves canonical order inside every match.
                let complete =
                    |a: &FibRuntimeStatus, b: &FibRuntimeStatus| compare_fib_filters(a, b, mask);
                if mask & (8 | 16) == 0 {
                    index.sort_by(|&a, &b| complete(&self.rows[a], &self.rows[b]));
                } else {
                    self.sort_by_address(
                        &mut index,
                        |row| {
                            if mask & 8 == 0 {
                                row.peer
                            } else {
                                Some(prefix_addr(row.prefix))
                            }
                        },
                        |a, b| compare_fib_filters(a, b, mask & 7),
                        complete,
                    );
                }
                index
            })
        };
        if mask == 0 {
            return index;
        }
        let start = index.partition_point(|&i| filters.compare(&self.rows[i], mask).is_lt());
        let end = index[start..]
            .partition_point(|&i| !filters.compare(&self.rows[i], mask).is_gt())
            + start;
        &index[start..end]
    }

    fn list(
        &self,
        filters: &FibRouteFilters,
        page: Option<FibRoutePageParams>,
    ) -> Result<proto::ListFibRoutesResponse, Status> {
        if page.is_none() && self.matching_mask(filters) == Some(0) {
            // Every row in publication order needs no index.
            return Ok(proto::ListFibRoutesResponse {
                vrf: None,
                routes: self.rows.iter().map(fib_status_to_proto).collect(),
                next_page_token: String::new(),
                total_count: u64::try_from(self.rows.len()).unwrap_or(u64::MAX),
            });
        }
        let matching = self.matching(filters);
        let total_count = u64::try_from(matching.len()).unwrap_or(u64::MAX);
        let Some(page) = page else {
            let mut original_order = matching.to_vec();
            #[cfg(test)]
            FIB_UNPAGED_REORDER_ROWS.with(|rows| rows.set(rows.get() + original_order.len()));
            original_order.sort_unstable();
            return Ok(proto::ListFibRoutesResponse {
                vrf: None,
                routes: original_order
                    .into_iter()
                    .map(|i| fib_status_to_proto(&self.rows[i]))
                    .collect(),
                next_page_token: String::new(),
                total_count,
            });
        };
        if page.offset > matching.len() {
            return Err(Status::invalid_argument("page_token is out of range"));
        }
        let end = page
            .offset
            .saturating_add(page.page_size)
            .min(matching.len());
        let next_page_token = if end < matching.len() {
            encode_fib_page_token(end, filters)
        } else {
            String::new()
        };
        Ok(proto::ListFibRoutesResponse {
            vrf: None,
            routes: matching[page.offset..end]
                .iter()
                .map(|&i| fib_status_to_proto(&self.rows[i]))
                .collect(),
            next_page_token,
            total_count,
        })
    }
}

impl std::ops::Deref for FibRouteSnapshot {
    type Target = FibStatusRows;

    fn deref(&self) -> &Self::Target {
        &self.rows
    }
}

fn compare_fib_filters(
    a: &FibRuntimeStatus,
    b: &FibRuntimeStatus,
    mask: usize,
) -> std::cmp::Ordering {
    let mut result = std::cmp::Ordering::Equal;
    if mask & 1 != 0 {
        result = result.then_with(|| a.table_name.as_str().cmp(b.table_name.as_str()));
    }
    if mask & 2 != 0 {
        result = result.then_with(|| a.state.as_proto_i32().cmp(&b.state.as_proto_i32()));
    }
    if mask & 4 != 0 {
        result = result.then_with(|| a.reason.as_str().cmp(b.reason.as_str()));
    }
    if mask & 8 != 0 {
        result = result.then_with(|| {
            cmp_prefix_display(a.prefix, b.prefix).then_with(|| {
                u32::from(a.prefix.prefix_len()).cmp(&u32::from(b.prefix.prefix_len()))
            })
        });
    }
    if mask & 16 != 0 {
        result = result.then_with(|| cmp_peer_display(a, b));
    }
    if mask & 32 != 0 {
        result = result.then_with(|| cmp_peer_interface_display(a, b));
    }
    result
}

fn explain_advertised_error_status(error: ExplainAdvertisedRouteError) -> Status {
    match error {
        ExplainAdvertisedRouteError::NotFound(message) => Status::not_found(message),
        ExplainAdvertisedRouteError::FailedPrecondition(message) => {
            Status::failed_precondition(message)
        }
    }
}

/// The lanes of one VRF's RIB that reads use.
#[derive(Clone, Debug)]
pub struct VrfRibLanes {
    /// Queries about routes.
    pub queries: mpsc::Sender<RibUpdate>,
    /// Neighbor summaries.
    pub summaries: mpsc::Sender<rustbgpd_rib::RibSummaryQuery>,
    /// The readiness probe.
    pub readiness: mpsc::Sender<rustbgpd_rib::RibReadinessQuery>,
    /// The writer attaches its reader after the RIB starts. It stays attached
    /// through removal and reactivation of the same table.
    pub fib: Arc<OnceLock<FibRouteSnapshotReader>>,
}

/// The RIBs of the running VRFs, by VRF name. All services share one set, and
/// a VRF that is opened later joins it.
#[derive(Clone, Debug, Default)]
pub struct VrfRibs(
    std::sync::Arc<std::sync::RwLock<std::collections::BTreeMap<std::sync::Arc<str>, VrfRibLanes>>>,
);

impl VrfRibs {
    /// Serve `vrf` from now on.
    pub fn insert(&self, vrf: std::sync::Arc<str>, lanes: VrfRibLanes) {
        (self.0.write())
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(vrf, lanes);
    }

    /// Serve `vrf` no longer.
    pub fn remove(&self, vrf: &str) {
        (self.0.write())
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(vrf);
    }

    fn read(
        &self,
    ) -> std::sync::RwLockReadGuard<'_, std::collections::BTreeMap<std::sync::Arc<str>, VrfRibLanes>>
    {
        (self.0.read()).unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub(crate) fn get(&self, vrf: &str) -> Option<(std::sync::Arc<str>, VrfRibLanes)> {
        let ribs = self.read();
        let (name, lanes) = ribs.get_key_value(vrf)?;
        Some((name.clone(), lanes.clone()))
    }

    pub(crate) fn readiness_lanes(
        &self,
    ) -> Vec<(Arc<str>, mpsc::Sender<rustbgpd_rib::RibReadinessQuery>)> {
        (self.read().iter())
            .map(|(name, lanes)| (name.clone(), lanes.readiness.clone()))
            .collect()
    }
}

/// `ErrorInfo.reason` of `ExplainBestPath` when the scoped peer is not
/// registered with the RIB.
const EXPLAIN_PEER_NOT_REGISTERED: &str = "PEER_NOT_REGISTERED";
/// `ErrorInfo.reason` of `ExplainBestPath` when the prefix has no candidate
/// paths in any Adj-RIB-In.
const EXPLAIN_NO_PATHS: &str = "NO_PATHS";

/// An optional neighbor selector (see [`crate::peer_selector`]).
fn parse_optional_peer_filter(
    field: &str,
    value: &str,
    roster: Option<&ImportRosterReader>,
) -> Result<Option<PeerKey>, Status> {
    crate::peer_selector::parse_neighbor(field, value, "", roster)
}

/// One CRUD operation for the daemon FIB-table control hook (`[[fib_tables]]`).
///
/// The binary-owned closure behind [`FibTableControlFn`] interprets these:
/// it reads the FIB reconciler's current table set, applies the op, validates
/// the candidate against the live config, hot-applies it through the reconciler,
/// and persists the accepted set — all under a coordinator lock shared with the
/// SIGHUP reload path so concurrent edits can't interleave.
pub enum FibTableControlRequest {
    /// Create-or-replace a table by name (upsert).
    Set {
        /// The full definition.
        table: proto::FibTableConfig,
        /// Caller to record in the configuration history.
        principal: Option<std::sync::Arc<str>>,
    },
    /// Remove a table by name.
    Delete {
        /// The table's name.
        name: String,
        /// Caller to record in the configuration history.
        principal: Option<std::sync::Arc<str>>,
    },
    /// Read the current accepted table set + runtime availability.
    List,
}

/// Error returned by the daemon FIB-table control hook.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FibTableControlError {
    /// Candidate validation failed (bad `table_id` / family / caps / refs).
    InvalidArgument(String),
    /// Delete target name does not exist in the current set.
    NotFound(String),
    /// The FIB reconciler is not running: either no `[[fib_tables]]` entry was
    /// present at startup (enabling FIB is restart-required) or the runtime is
    /// unavailable (non-Linux platform / netlink setup failure).
    FailedPrecondition(String),
    /// A retryable actor-read or persistence channel is unavailable.
    Unavailable(String),
    /// Coordinator lock poisoned, actor channel closed, or other internal fault.
    Internal(String),
    /// The wrapped refusal came after the tables were applied, and the previous
    /// ones were put back. The status keeps its code and carries the shared
    /// fully-compensated marker.
    FullyCompensated(Box<FibTableControlError>),
}

impl FibTableControlError {
    fn into_status(self) -> Status {
        match self {
            Self::InvalidArgument(message) => Status::invalid_argument(message),
            Self::NotFound(message) => Status::not_found(message),
            Self::FailedPrecondition(message) => Status::failed_precondition(message),
            Self::Unavailable(message) => Status::unavailable(message),
            Self::Internal(message) => Status::internal(message),
            Self::FullyCompensated(error) => {
                crate::server::fully_compensated_status(&error.into_status())
            }
        }
    }
}

impl std::fmt::Display for FibTableControlError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidArgument(message)
            | Self::NotFound(message)
            | Self::FailedPrecondition(message)
            | Self::Unavailable(message)
            | Self::Internal(message) => f.write_str(message),
            Self::FullyCompensated(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for FibTableControlError {}

/// Future returned by the FIB-table control hook.
pub type FibTableControlFuture = Pin<
    Box<
        dyn std::future::Future<Output = Result<proto::ListFibTablesResponse, FibTableControlError>>
            + Send,
    >,
>;
/// Daemon-owned hook that performs `[[fib_tables]]` CRUD. Wired in `main.rs`
/// where the binary config types, validator, FIB actor sender, and config
/// persistence channel are all visible; injected here so this API crate never
/// needs to reach across the crate boundary into the binary.
pub type FibTableControlFn =
    std::sync::Arc<dyn Fn(FibTableControlRequest) -> FibTableControlFuture + Send + Sync + 'static>;

/// gRPC service for querying the RIB (received, best, advertised routes).
#[derive(Clone)]
pub struct RibService {
    rib_tx: mpsc::Sender<RibUpdate>,
    /// The VRF whose RIB `rib_tx` is; `None` for the global table.
    vrf: Option<std::sync::Arc<str>>,
    vrf_ribs: VrfRibs,
    blackhole_discard_snapshot: BlackholeDiscardSnapshotFn,
    fib_route_snapshot: Option<FibRouteSnapshotReader>,
    /// Per-listener ceiling; gates the mutating FIB-table RPCs as
    /// defense-in-depth behind the authz interceptor's `Mutating` tier.
    max_tier: crate::authz::AuthTier,
    /// Daemon FIB-table CRUD hook. `None` when the service was built without
    /// it (tests, or a build without FIB control) — the mutating RPCs then
    /// return `FAILED_PRECONDITION`.
    fib_table_control: Option<FibTableControlFn>,
    /// Resolves an empty peer-scoped listing to `NOT_FOUND` for an unknown
    /// peer. `None` (tests, benchmarks) leaves every listing unchecked.
    known_peers: Option<KnownPeerQueries>,
    /// ADR-0141 lease table, for the owner and remaining lease on locally
    /// injected rows. `None` leaves those fields unset.
    injection_leases: Option<std::sync::Arc<rustbgpd_rib::injection_lease::InjectionLeases>>,
    /// Whether `[global.next_hop_tracking]` is enabled at startup. When true,
    /// locally ranked received/best rows and best-path explain rows report
    /// the stored next-hop reachability bit; advertised rows omit it.
    next_hop_tracking_enabled: bool,
    next_hops: Option<NextHopReader>,
}

impl RibService {
    /// Create a new RIB service backed by the given RIB channel.
    ///
    /// Test-only, and `cfg(test)` holds only inside this crate:
    /// the daemon, other workspace crates, and this crate's own `tests/*.rs`
    /// integration targets all link `rustbgpd-api` as an ordinary dependency
    /// with `cfg(test)` unset, so none of them can call this even under
    /// `cargo test --workspace`. Build it the way production does instead —
    /// [`RibService::with_status_snapshots`], plus
    /// [`RibService::with_fib_table_control`] for the mutating FIB-table
    /// RPCs.
    #[cfg(test)]
    pub fn new(rib_tx: mpsc::Sender<RibUpdate>) -> Self {
        Self {
            rib_tx,
            vrf: None,
            vrf_ribs: VrfRibs::default(),
            blackhole_discard_snapshot: std::sync::Arc::new(Vec::new),
            fib_route_snapshot: Some(FibRouteSnapshotReader::default()),
            // Fail closed: callers opt into mutations via `with_fib_table_control`.
            max_tier: crate::authz::AuthTier::SensitiveRead,
            fib_table_control: None,
            known_peers: None,
            injection_leases: None,
            next_hop_tracking_enabled: false,
            next_hops: None,
        }
    }

    /// Create a RIB service with live kernel route status snapshots.
    pub fn with_status_snapshots(
        rib_tx: mpsc::Sender<RibUpdate>,
        blackhole_discard_snapshot: BlackholeDiscardSnapshotFn,
        fib_route_snapshot: FibRouteSnapshotReader,
    ) -> Self {
        Self {
            rib_tx,
            vrf: None,
            vrf_ribs: VrfRibs::default(),
            blackhole_discard_snapshot,
            fib_route_snapshot: Some(fib_route_snapshot),
            max_tier: crate::authz::AuthTier::SensitiveRead,
            fib_table_control: None,
            known_peers: None,
            injection_leases: None,
            next_hop_tracking_enabled: false,
            next_hops: None,
        }
    }

    /// Attach the per-listener ceiling and the daemon FIB-table CRUD hook,
    /// enabling `SetFibTable` / `DeleteFibTable` / `ListFibTables`. Without this
    /// the mutating RPCs report the runtime as unavailable.
    #[must_use]
    pub fn with_fib_table_control(
        mut self,
        max_tier: crate::authz::AuthTier,
        fib_table_control: Option<FibTableControlFn>,
    ) -> Self {
        self.max_tier = max_tier;
        self.fib_table_control = fib_table_control;
        self
    }

    /// Answer an empty peer-scoped listing with `NOT_FOUND` for an unknown
    /// peer (see [`KnownPeerQueries::require_known`]).
    #[must_use]
    pub(crate) fn with_known_peer_queries(mut self, known_peers: KnownPeerQueries) -> Self {
        self.known_peers = Some(known_peers);
        self
    }

    /// Fill the lease owner and remaining lease on a locally injected rule,
    /// from the owner and generation captured with the RIB snapshot.
    fn annotate_flowspec_lease(
        &self,
        tag: Option<&rustbgpd_rib::injection_lease::InjectionTag>,
        entry: &mut proto::FlowSpecRouteEntry,
    ) {
        if let (Some(tag), Some(leases)) = (tag, self.injection_leases.as_deref()) {
            set_row_lease(
                &mut entry.injection_owner,
                &mut entry.lease_generation,
                &mut entry.lease_remaining_ms,
                tag,
                leases.remaining(tag),
            );
            entry.admission_revision = tag.revision.map(std::num::NonZeroU64::get);
        }
    }

    /// Report known next-hop reachability on received and best route rows
    /// when `[global.next_hop_tracking]` is enabled at startup. Best-path
    /// explain uses the same bit; advertised rows omit it.
    #[must_use]
    pub(crate) fn with_next_hop_tracking_enabled(
        mut self,
        enabled: bool,
        reader: Option<NextHopReader>,
    ) -> Self {
        self.next_hops = reader;
        self.next_hop_tracking_enabled = enabled;
        self
    }

    /// Report the lease owner and remaining lease on locally injected rows.
    #[must_use]
    pub fn with_injection_leases(
        mut self,
        leases: std::sync::Arc<rustbgpd_rib::injection_lease::InjectionLeases>,
    ) -> Self {
        self.injection_leases = Some(leases);
        self
    }

    /// Serve the RIBs of the VRFs too.
    #[must_use]
    pub fn with_vrf_ribs(mut self, vrf_ribs: VrfRibs) -> Self {
        self.vrf_ribs = vrf_ribs;
        self
    }

    /// This service over the RIB of the VRF a request names, `None` when it
    /// names none.
    fn in_vrf(&self, vrf: Option<&String>) -> Result<Option<Self>, Status> {
        let Some(vrf) = crate::peer_selector::vrf_of_request(vrf)? else {
            return Ok(None);
        };
        let (name, lanes) = self
            .vrf_ribs
            .get(vrf)
            .ok_or_else(|| Status::not_found(format!("VRF {vrf:?} has no route table")))?;
        Ok(Some(Self {
            rib_tx: lanes.queries,
            fib_route_snapshot: lanes.fib.get().cloned(),
            vrf: Some(name),
            ..self.clone()
        }))
    }

    /// The RIB identity of the neighbor `key`, managed or down with its
    /// routes kept.
    async fn rib_peer(&self, key: &PeerKey) -> Result<PeerId, Status> {
        neighbor_rib_peer(&self.rib_tx, self.roster(), key).await
    }

    /// [`route_page_query_identity`], which a VRF changes: a token of one table
    /// is refused for another.
    fn route_page_identity(
        &self,
        afi_safi: i32,
        filters: &RouteFilters,
        live_paging: bool,
    ) -> String {
        let identity = route_page_query_identity(afi_safi, filters, live_paging);
        match &self.vrf {
            None => identity,
            Some(vrf) => crate::peer_selector::identity_with(
                b"rustbgpd-vrf-page-identity-v1\0",
                &identity,
                vrf,
            ),
        }
    }

    /// [`Self::rib_peer`] of an optional selector.
    async fn optional_rib_peer(&self, key: Option<&PeerKey>) -> Result<Option<PeerId>, Status> {
        match key {
            Some(key) => self.rib_peer(key).await.map(Some),
            None => Ok(None),
        }
    }

    /// The published managed-peer roster, when wired.
    fn roster(&self) -> Option<&ImportRosterReader> {
        self.known_peers.as_ref()?.roster.as_ref()
    }

    /// Whether startup has yet to install the configured neighbors, so that a
    /// missing one is not proof it is unknown. Read this before the peer is
    /// looked up: the installation can overtake the reply.
    fn initial_roster_pending(&self) -> bool {
        self.known_peers
            .as_ref()
            .is_some_and(|known_peers| known_peers.daemon_gate.initial_roster_pending())
    }

    /// Parse a required neighbor selector with the startup roster gate.
    fn require_roster_neighbor(
        &self,
        field: &str,
        value: &str,
        interface: &str,
    ) -> Result<PeerKey, Status> {
        if let Some(vrf) = &self.vrf {
            return crate::peer_selector::neighbor_in_vrf(field, value, interface, vrf);
        }
        let pending = self.initial_roster_pending();
        let selector =
            crate::peer_selector::require_neighbor(field, value, interface, self.roster());
        crate::peer_selector::map_selector_not_found(pending, selector)
    }

    /// Parse an optional neighbor selector with the startup roster gate.
    fn optional_roster_neighbor(
        &self,
        field: &str,
        value: &str,
    ) -> Result<Option<PeerKey>, Status> {
        if self.vrf.is_some() && !value.is_empty() {
            return self.require_roster_neighbor(field, value, "").map(Some);
        }
        let pending = self.initial_roster_pending();
        let selector = parse_optional_peer_filter(field, value, self.roster());
        crate::peer_selector::map_selector_not_found(pending, selector)
    }

    /// Resolve a family-page selector and RIB peer under the startup gate.
    async fn family_page_scope(
        &self,
        view: i32,
        neighbor: &str,
        source: &str,
    ) -> Result<(RouteQueryScope, Option<PeerId>, Option<PeerKey>), Status> {
        let roster_pending = self.initial_roster_pending();
        let lookup = family_page_scope(&self.rib_tx, view, neighbor, source, self.roster()).await;
        crate::peer_selector::map_selector_not_found(roster_pending, lookup)
    }

    /// Build the EVPN loc-RIB filter under the startup roster gate.
    async fn evpn_loc_filter(
        &self,
        req: &proto::ListBestEvpnRoutesRequest,
    ) -> Result<(Option<RibRowFilter<EvpnRibRoute>>, String), Status> {
        let roster_pending = self.initial_roster_pending();
        let lookup = evpn_loc_filter(&self.rib_tx, req, self.roster()).await;
        crate::peer_selector::map_selector_not_found(roster_pending, lookup)
    }

    /// Fail an empty listing scoped to `peer` when that peer is unknown.
    async fn require_known_peer_if_empty(&self, peer: &PeerKey, empty: bool) -> Result<(), Status> {
        match &self.known_peers {
            Some(known_peers) if empty => known_peers.require_known(peer).await,
            _ => Ok(()),
        }
    }

    async fn query_orr_status(&self) -> Result<OrrStatusSnapshot, Status> {
        rib_manager_read(&self.rib_tx, |reply| RibUpdate::QueryOrrStatus { reply }).await
    }

    /// One bounded, resumable page from the RIB task. Filtering and
    /// pagination run inside the actor; the reply channel doubles as
    /// the cancellation token (dropping this future drops the receiver,
    /// so an already-enqueued page query is skipped by the actor).
    async fn query_routes_page(
        &self,
        scope: RouteQueryScope,
        req: &proto::ListRoutesRequest,
        filters: RouteFilters,
        query_identity: &str,
    ) -> Result<RoutePage, Status> {
        let ((after, expected_version, known_total), page_size) =
            parse_route_page_params(req, scope, query_identity)?;
        let prefix = filters.prefix;
        let filter = build_route_query_filter(req.afi_safi, filters, known_total);
        let mut page = rib_manager_read(&self.rib_tx, |reply| RibUpdate::QueryRoutesPage {
            accept_releasing: req.accept_releasing,
            live: req.live_paging,
            scope,
            filter,
            after,
            expected_version,
            page_size,
            reply,
        })
        .await?
        .map_err(|error| match error {
            RoutePageError::ResyncInProgress => Status::failed_precondition(
                "advertised routes are unavailable until outbound resynchronization completes",
            ),
            RoutePageError::Invalidated => crate::injection_service::walk_invalidated(
                "route table changed during pagination; restart with an empty page_token",
            ),
            RoutePageError::GenerationExhausted => Status::unavailable(
                "route pagination unavailable because its process-local generation is exhausted",
            ),
        })?;
        page.releasing[0] &= req.afi_safi != proto::AddressFamily::Ipv6Unicast as i32
            && !matches!(prefix, Some(Prefix::V6(_)));
        page.releasing[1] &= req.afi_safi != proto::AddressFamily::Ipv4Unicast as i32
            && !matches!(prefix, Some(Prefix::V4(_)));
        Ok(page)
    }

    /// The `ListFlowSpecRoutes` view: best, advertised to or received from
    /// the selected peer.
    async fn flowspec_page_scope(
        &self,
        req: &proto::ListFlowSpecRequest,
    ) -> Result<(RouteQueryScope, Option<PeerKey>), Status> {
        Ok(if req.received_peer_address.is_empty() {
            let key = self.optional_roster_neighbor(
                "advertised_peer_address",
                &req.advertised_peer_address,
            )?;
            let scope = self
                .optional_rib_peer(key.as_ref())
                .await?
                .map_or(RouteQueryScope::Best, |peer| RouteQueryScope::Advertised {
                    peer,
                });
            (scope, key)
        } else {
            let key = self.require_roster_neighbor(
                "received_peer_address",
                &req.received_peer_address,
                "",
            )?;
            let peer = self.rib_peer(&key).await?;
            (RouteQueryScope::Received { peer: Some(peer) }, Some(key))
        })
    }

    /// Received `FlowSpec` rows as listed, each local rule annotated with
    /// its lease. Render source addresses as of the page's RIB turn.
    fn received_flowspec_rows_to_proto(
        &self,
        rows: &[ReceivedFlowSpecRoute],
        peers: &PeerScope,
    ) -> Vec<proto::ReceivedFlowSpecRouteEntry> {
        rows.iter()
            .map(|row| {
                let mut out = received_flowspec_route_to_proto_in(row, peers);
                if let Some(entry) = out.route.as_mut() {
                    self.annotate_flowspec_lease(row.injection.as_ref(), entry);
                }
                out
            })
            .collect()
    }

    /// One bounded `ListFlowSpecRoutes` page under the family-page token contract.
    async fn list_flow_spec_routes_page(
        &self,
        req: proto::ListFlowSpecRequest,
    ) -> Result<Response<proto::ListFlowSpecResponse>, Status> {
        let family = req.afi_safi;
        let filter =
            Some(
                Box::new(move |route: &FlowSpecRoute| flowspec_matches_family(route, family))
                    as RibRowFilter<FlowSpecRoute>,
            );
        let (scope, key) = self.flowspec_page_scope(&req).await?;
        let identity = family_query_identity("flowspec", &format!("{family}"));
        let identity = crate::peer_selector::scoped_identity(identity, key.as_ref());
        let (page_size, after, expected_version) = family_page_params_within(
            req.page_size,
            &req.page_token,
            scope,
            &identity,
            FLOWSPEC_PAGE_TOKEN_MAX_LEN,
            parse_flowspec_page_key,
        )?;
        let (routes, received_routes, total, has_more, version, peer_scope) =
            if let RouteQueryScope::Received { peer: Some(peer) } = scope {
                let page = rib_manager_read(&self.rib_tx, |reply| {
                    RibUpdate::QueryReceivedFlowSpecRoutesPage {
                        peer,
                        filter,
                        after,
                        expected_version,
                        page_size,
                        reply,
                    }
                })
                .await?
                .map_err(family_page_error)?;
                let rows = page.routes;
                (
                    Vec::new(),
                    rows,
                    page.total,
                    page.has_more,
                    page.version,
                    page.peer_scope,
                )
            } else {
                let page =
                    rib_manager_read(&self.rib_tx, |reply| RibUpdate::QueryFlowSpecRoutesPage {
                        scope,
                        filter,
                        after,
                        expected_version,
                        page_size,
                        reply,
                    })
                    .await?
                    .map_err(family_page_error)?;
                let rows = page.routes;
                (
                    rows,
                    Vec::new(),
                    page.total,
                    page.has_more,
                    page.version,
                    page.peer_scope,
                )
            };
        if let Some(key) = &key {
            self.require_known_peer_if_empty(key, routes.is_empty() && received_routes.is_empty())
                .await?;
        }
        let last = received_routes
            .last()
            .map(|row| &row.route)
            .or(routes.last());
        let next_page_token = match last {
            Some(last) if has_more => encode_family_page_token(
                scope,
                &identity,
                &encode_flowspec_page_key(last, &peer_scope)?,
                version,
            ),
            _ => String::new(),
        };
        Ok(Response::new(proto::ListFlowSpecResponse {
            routes: routes
                .iter()
                .map(|route| flowspec_route_to_proto_in(route, &peer_scope))
                .collect(),
            received_routes: self.received_flowspec_rows_to_proto(&received_routes, &peer_scope),
            received_view: matches!(scope, RouteQueryScope::Received { .. }),
            advertised_view: matches!(scope, RouteQueryScope::Advertised { .. }),
            next_page_token,
            total_count: total,
            page_version: Some(proto::RoutePageVersion {
                epoch: version.epoch,
                generation: version.generation,
            }),
        }))
    }

    async fn list_peer_evpn_routes(
        &self,
        req: proto::ListPeerEvpnRoutesRequest,
        advertised: bool,
    ) -> Result<Response<proto::ListPeerEvpnRoutesResponse>, Status> {
        let filters_requested =
            !req.mac_filter.is_empty() || !req.esi_filter.is_empty() || req.vni_filter.is_some();
        let key = self.require_roster_neighbor("neighbor_address", &req.neighbor_address, "")?;
        let peer = self.rib_peer(&key).await?;
        let scope = if advertised {
            RouteQueryScope::Advertised { peer }
        } else {
            RouteQueryScope::Received { peer: Some(peer) }
        };
        let (filter, identity) = peer_evpn_filter(
            req.route_type_filter,
            &req.rd_filter,
            &req.mac_filter,
            &req.esi_filter,
            req.vni_filter,
        )?;
        let identity = crate::peer_selector::scoped_identity(identity, Some(&key));
        let (after, expected_version) = if req.page_token.is_empty() {
            (None, None)
        } else {
            let cursor = decode_evpn_page_token(&req.page_token)?;
            if cursor.scope != scope || cursor.query_identity != identity {
                return Err(Status::invalid_argument(
                    "page_token belongs to a different EVPN scope or filters",
                ));
            }
            (Some(cursor.after), Some(cursor.version))
        };
        let page_size = if req.page_size == 0 {
            DEFAULT_ROUTE_PAGE_SIZE
        } else {
            (req.page_size as usize).min(ROUTE_QUERY_MAX_PAGE_SIZE)
        };
        let page = rib_manager_read(&self.rib_tx, |reply| RibUpdate::QueryEvpnRoutesPage {
            scope,
            filter,
            after,
            expected_version,
            page_size,
            reply,
        })
        .await?
        .map_err(|error| match error {
            RoutePageError::ResyncInProgress => Status::failed_precondition(
                "EVPN advertised routes are unavailable until outbound resynchronization completes",
            ),
            RoutePageError::Invalidated => crate::injection_service::walk_invalidated(
                "EVPN route table changed during pagination; restart with an empty page_token",
            ),
            RoutePageError::GenerationExhausted => Status::unavailable(
                "EVPN pagination unavailable because its process-local generation is exhausted",
            ),
        })?;
        self.require_known_peer_if_empty(&key, page.routes.is_empty())
            .await?;
        let next_page_token = if page.has_more {
            page.routes
                .last()
                .map(|route| {
                    encode_evpn_page_token(scope, &identity, route, &page.peer_scope, page.version)
                })
                .transpose()?
                .unwrap_or_default()
        } else {
            String::new()
        };
        let mut response = Response::new(proto::ListPeerEvpnRoutesResponse {
            routes: page
                .routes
                .iter()
                .map(|route| evpn_route_to_proto_in(route, &page.peer_scope))
                .collect(),
            next_page_token,
            total_count: page.total,
            page_version: Some(proto::RoutePageVersion {
                epoch: page.version.epoch,
                generation: page.version.generation,
            }),
        });
        if filters_requested {
            // Older daemons ignore these additive fields; clients require acknowledgement.
            response.metadata_mut().insert(
                "x-rustbgpd-evpn-peer-filters",
                tonic::metadata::MetadataValue::from_static("mac,esi,vni"),
            );
        }
        Ok(response)
    }

    async fn query_explain_advertised_route(
        &self,
        peer: PeerId,
        prefix: Prefix,
        rd: Option<rustbgpd_wire::RouteDistinguisher>,
        labeled: bool,
        source: Option<RouteSourceIdentity>,
    ) -> Result<ExplainAdvertisedRoute, Status> {
        rib_manager_read(&self.rib_tx, |reply| RibUpdate::ExplainAdvertisedRoute {
            peer,
            prefix,
            rd,
            labeled,
            source,
            reply,
        })
        .await?
        .map_err(explain_advertised_error_status)
    }

    async fn query_explain_best_path(
        &self,
        prefix: Prefix,
        peer: Option<PeerId>,
        rd: Option<rustbgpd_wire::RouteDistinguisher>,
    ) -> Result<Option<ExplainBestPath>, Status> {
        rib_manager_read(&self.rib_tx, |reply| match rd {
            Some(rd) => RibUpdate::ExplainVpnBestPath {
                nlri_key: rustbgpd_wire::VpnRouteKey {
                    route_distinguisher: rd,
                    prefix: vpn_prefix(prefix),
                },
                reply,
            },
            None => RibUpdate::ExplainBestPath {
                prefix,
                peer,
                reply,
            },
        })
        .await
    }

    async fn query_lookup_best_path(
        &self,
        prefix: Prefix,
    ) -> Result<Option<ExplainBestPath>, Status> {
        rib_manager_read(&self.rib_tx, |reply| RibUpdate::LookupBestPath {
            prefix,
            reply,
        })
        .await
    }
}

/// Hand a non-unicast listing predicate to the RIB task, or `None` when the
/// request carries no filters at all.
///
/// The RIB task clones only the rows this returns true for, so a narrowed
/// listing no longer occupies the single-threaded actor building a full
/// family-table snapshot that this service would immediately discard.
/// `None` is not merely an optimization for the unfiltered case: it keeps
/// the actor's copy loop free of a per-row indirect call.
fn row_filter<T>(
    narrowed: bool,
    matches: impl Fn(&T) -> bool + Send + Sync + 'static,
) -> Option<RibRowFilter<T>> {
    narrowed.then(|| Box::new(matches) as RibRowFilter<T>)
}

/// Validate the requested unicast route-listing address family.
/// 0 = UNSPECIFIED (treat as "any"), 1-2 = valid unicast families.
fn validate_unicast_afi_safi(value: i32) -> Result<(), Status> {
    if value != 0
        && value != proto::AddressFamily::Ipv4Unicast as i32
        && value != proto::AddressFamily::Ipv6Unicast as i32
    {
        return Err(Status::invalid_argument(
            "route listing supports only IPv4/IPv6 unicast address families",
        ));
    }
    Ok(())
}

/// Validate the requested `FlowSpec` route-listing address family.
/// UNSPECIFIED selects only global SAFI 133; VPN requires explicit family 13 or 14.
fn validate_flowspec_afi_safi(value: i32) -> Result<(), Status> {
    if value != 0
        && value != proto::AddressFamily::Ipv4Flowspec as i32
        && value != proto::AddressFamily::Ipv6Flowspec as i32
        && value != proto::AddressFamily::L3vpnIpv4Flowspec as i32
        && value != proto::AddressFamily::L3vpnIpv6Flowspec as i32
    {
        return Err(Status::invalid_argument(
            "FlowSpec route listing supports global or VPN IPv4/IPv6 FlowSpec",
        ));
    }
    Ok(())
}

fn flowspec_matches_family(route: &FlowSpecRoute, family: i32) -> bool {
    match proto::AddressFamily::try_from(family) {
        Ok(proto::AddressFamily::Unspecified) => {
            route.rd.is_none() && matches!(route.afi, Afi::Ipv4 | Afi::Ipv6)
        }
        Ok(proto::AddressFamily::Ipv4Flowspec) => route.afi == Afi::Ipv4 && route.rd.is_none(),
        Ok(proto::AddressFamily::Ipv6Flowspec) => route.afi == Afi::Ipv6 && route.rd.is_none(),
        Ok(proto::AddressFamily::L3vpnIpv4Flowspec) => route.afi == Afi::Ipv4 && route.rd.is_some(),
        Ok(proto::AddressFamily::L3vpnIpv6Flowspec) => route.afi == Afi::Ipv6 && route.rd.is_some(),
        _ => false,
    }
}

/// Whether a route matches the requested address family.
/// `afi_safi == 0` (UNSPECIFIED) matches all routes.
fn route_matches_family(route: &Route, afi_safi: i32) -> bool {
    match afi_safi {
        x if x == proto::AddressFamily::Ipv4Unicast as i32 => {
            matches!(route.prefix, Prefix::V4(_))
        }
        x if x == proto::AddressFamily::Ipv6Unicast as i32 => {
            matches!(route.prefix, Prefix::V6(_))
        }
        _ => true,
    }
}

/// Whether `afi_safi` leaves every route matching — i.e. `route_matches_family`
/// is `true` for all routes, so the family filter does not narrow the snapshot.
fn family_filter_is_noop(afi_safi: i32) -> bool {
    afi_safi != proto::AddressFamily::Ipv4Unicast as i32
        && afi_safi != proto::AddressFamily::Ipv6Unicast as i32
}

/// Parsed route filters extracted from a `ListRoutesRequest`.
pub(crate) struct RouteFilters {
    /// Exact or covering prefix to match against.
    prefix: Option<Prefix>,
    /// If true, match any prefix that falls within `prefix` (longer-or-equal).
    longer: bool,
    /// Origin ASN (last ASN in `AS_PATH`). 0 = no filter.
    origin_asn: u32,
    /// Community values to match (OR logic).
    communities: Vec<u32>,
    /// Whether a large-community filter was requested.
    large_community_filter_active: bool,
    /// Canonical large community values to match (OR logic).
    large_communities: Vec<LargeCommunity>,
    /// Exact recorded RPKI origin-validation verdict.
    rpki_validation: Option<proto::RouteOriginValidation>,
    /// Exact recorded ASPA path-verification verdict.
    aspa_validation: Option<proto::RouteAspaValidation>,
    /// Exact ASN membership in the represented AS path.
    as_path_contains: Option<u32>,
}

struct RouteFilterAttrs<'a> {
    origin_asn: Option<u32>,
    as_path: Option<&'a AsPath>,
    communities: &'a [u32],
    large_communities: &'a [LargeCommunity],
}

impl<'a> RouteFilterAttrs<'a> {
    fn from_route(route: &'a Route) -> Self {
        let mut origin_asn = None;
        let mut as_path = None;
        let mut communities = None;
        let mut large_communities = None;

        for attr in route.attributes.iter() {
            if communities.is_none()
                && let Some(values) = attr.communities()
            {
                communities = Some(values);
                continue;
            }
            if large_communities.is_none()
                && let Some(values) = attr.large_communities()
            {
                large_communities = Some(values);
                continue;
            }
            match attr {
                PathAttribute::AsPath(path) if as_path.is_none() => {
                    origin_asn = path.origin_asn();
                    as_path = Some(path);
                }
                _ => {}
            }
        }

        Self {
            origin_asn,
            as_path,
            communities: communities.unwrap_or(&[]),
            large_communities: large_communities.unwrap_or(&[]),
        }
    }
}

impl RouteFilters {
    pub(crate) fn from_request(req: &proto::ListRoutesRequest) -> Result<Self, Status> {
        let prefix = if req.prefix_filter.is_empty() {
            if req.prefix_filter_length != 0 {
                return Err(Status::invalid_argument(
                    "prefix_filter_length requires a non-empty prefix_filter",
                ));
            }
            None
        } else {
            let addr: IpAddr = req.prefix_filter.parse().map_err(|e| {
                Status::invalid_argument(format!("invalid prefix_filter address: {e}"))
            })?;
            match addr {
                IpAddr::V4(_) if req.prefix_filter_length > 32 => {
                    return Err(Status::invalid_argument(
                        "prefix_filter_length must be 0-32 for IPv4",
                    ));
                }
                IpAddr::V6(_) if req.prefix_filter_length > 128 => {
                    return Err(Status::invalid_argument(
                        "prefix_filter_length must be 0-128 for IPv6",
                    ));
                }
                _ => {}
            }
            let len = u8::try_from(req.prefix_filter_length)
                .expect("validated prefix_filter_length fits in u8");
            Some(match addr {
                IpAddr::V4(v4) => Prefix::V4(rustbgpd_wire::Ipv4Prefix::new(v4, len)),
                IpAddr::V6(v6) => Prefix::V6(rustbgpd_wire::Ipv6Prefix::new(v6, len)),
            })
        };

        // Sorted and deduplicated, so a route's match costs a binary search
        // per route community rather than a scan of every filter term.
        let mut communities = req.community_filter.clone();
        communities.sort_unstable();
        communities.dedup();
        let mut large_communities: Vec<_> = req
            .large_community_filter
            .iter()
            .filter_map(|value| parse_canonical_large_community(value))
            .collect();
        large_communities.sort_unstable_by_key(large_community_key);
        large_communities.dedup();

        let rpki_validation = match proto::RouteOriginValidation::try_from(req.rpki_validation) {
            Ok(proto::RouteOriginValidation::Unspecified) => None,
            Ok(value) => Some(value),
            Err(_) => {
                return Err(Status::invalid_argument(format!(
                    "unknown rpki_validation value {}",
                    req.rpki_validation
                )));
            }
        };
        let aspa_validation = match proto::RouteAspaValidation::try_from(req.aspa_validation) {
            Ok(proto::RouteAspaValidation::Unspecified) => None,
            Ok(value) => Some(value),
            Err(_) => {
                return Err(Status::invalid_argument(format!(
                    "unknown aspa_validation value {}",
                    req.aspa_validation
                )));
            }
        };
        if req.as_path_contains == Some(0) {
            return Err(Status::invalid_argument(
                "as_path_contains must be a nonzero ASN",
            ));
        }

        Ok(Self {
            prefix,
            longer: req.longer_prefixes,
            origin_asn: req.origin_asn,
            communities,
            large_community_filter_active: !req.large_community_filter.is_empty(),
            large_communities,
            rpki_validation,
            aspa_validation,
            as_path_contains: req.as_path_contains,
        })
    }

    fn is_empty(&self) -> bool {
        self.prefix.is_none()
            && self.origin_asn == 0
            && self.communities.is_empty()
            && !self.large_community_filter_active
            && self.rpki_validation.is_none()
            && self.aspa_validation.is_none()
            && self.as_path_contains.is_none()
    }

    fn is_exact_prefix_only(&self) -> bool {
        self.prefix.is_some()
            && !self.longer
            && self.origin_asn == 0
            && self.communities.is_empty()
            && !self.large_community_filter_active
            && self.large_communities.is_empty()
            && self.rpki_validation.is_none()
            && self.aspa_validation.is_none()
            && self.as_path_contains.is_none()
    }

    fn matches(&self, route: &Route) -> bool {
        #[cfg(test)]
        ROUTE_FILTER_VISITS.with(|visits| visits.set(visits.get() + 1));
        if let Some(ref filter_prefix) = self.prefix {
            if self.longer {
                if !prefix_contains(filter_prefix, &route.prefix) {
                    return false;
                }
            } else if route.prefix != *filter_prefix {
                return false;
            }
        }

        if let Some(validation) = self.rpki_validation
            && !matches!(
                (validation, route.validation_state),
                (proto::RouteOriginValidation::Valid, RpkiValidation::Valid)
                    | (
                        proto::RouteOriginValidation::Invalid,
                        RpkiValidation::Invalid
                    )
                    | (
                        proto::RouteOriginValidation::NotFound,
                        RpkiValidation::NotFound
                    )
            )
        {
            return false;
        }

        if let Some(validation) = self.aspa_validation
            && !matches!(
                (validation, route.aspa_state),
                (proto::RouteAspaValidation::Valid, AspaValidation::Valid)
                    | (proto::RouteAspaValidation::Invalid, AspaValidation::Invalid)
                    | (proto::RouteAspaValidation::Unknown, AspaValidation::Unknown)
            )
        {
            return false;
        }

        if self.origin_asn != 0
            || !self.communities.is_empty()
            || self.large_community_filter_active
            || self.as_path_contains.is_some()
        {
            let attrs = RouteFilterAttrs::from_route(route);

            if self.origin_asn != 0 && attrs.origin_asn != Some(self.origin_asn) {
                return false;
            }

            if let Some(asn) = self.as_path_contains
                && !attrs.as_path.is_some_and(|path| path.contains_asn(asn))
            {
                return false;
            }

            if !self.communities.is_empty()
                && !attrs
                    .communities
                    .iter()
                    .any(|c| self.communities.binary_search(c).is_ok())
            {
                return false;
            }

            if self.large_community_filter_active
                && (self.large_communities.is_empty()
                    || !attrs.large_communities.iter().any(|lc| {
                        self.large_communities
                            .binary_search_by_key(&large_community_key(lc), large_community_key)
                            .is_ok()
                    }))
            {
                return false;
            }
        }

        true
    }
}

fn large_community_key(community: &LargeCommunity) -> (u32, u32, u32) {
    (
        community.global_admin,
        community.local_data1,
        community.local_data2,
    )
}

fn parse_canonical_large_community(value: &str) -> Option<LargeCommunity> {
    let mut parts = value.split(':');
    let global_admin = parts.next()?.parse::<u32>().ok()?;
    let local_data1 = parts.next()?.parse::<u32>().ok()?;
    let local_data2 = parts.next()?.parse::<u32>().ok()?;
    if parts.next().is_some() {
        return None;
    }
    let parsed = LargeCommunity::new(global_admin, local_data1, local_data2);
    (parsed.to_string() == value).then_some(parsed)
}

/// Check if `container` prefix contains `candidate` (candidate is equal or more specific).
fn prefix_contains(container: &Prefix, candidate: &Prefix) -> bool {
    match (container, candidate) {
        (Prefix::V4(c), Prefix::V4(p)) => {
            if p.len < c.len {
                return false;
            }
            let mask = if c.len == 0 {
                0u32
            } else {
                u32::MAX << (32 - c.len)
            };
            u32::from(c.addr) & mask == u32::from(p.addr) & mask
        }
        (Prefix::V6(c), Prefix::V6(p)) => {
            if p.len < c.len {
                return false;
            }
            let mask = if c.len == 0 {
                0u128
            } else {
                u128::MAX << (128 - c.len)
            };
            u128::from(c.addr) & mask == u128::from(p.addr) & mask
        }
        _ => false, // V4 vs V6 never matches
    }
}

pub(crate) struct FibRouteFilters {
    table_name: Option<String>,
    state: Option<proto::FibRouteState>,
    reason: Option<String>,
    prefix: Option<(String, u32)>,
    peer_address: Option<String>,
    peer_interface: Option<String>,
    /// Bind paging to both the scoped peer and the selected table.
    peer_scope: Option<String>,
}

#[cfg(test)]
thread_local! {
    static FIB_FILTER_VISITS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static ROUTE_FILTER_VISITS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static FIB_UNPAGED_REORDER_ROWS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

impl FibRouteFilters {
    #[cfg(any(test, feature = "fuzz-support"))]
    pub(crate) fn from_request(
        req: &proto::ListFibRoutesRequest,
        roster: Option<&ImportRosterReader>,
    ) -> Result<Self, Status> {
        let key = parse_optional_peer_filter("peer_address", &req.peer_address, roster)?;
        Self::from_request_with_peer(req, key.as_ref())
    }

    fn from_request_with_peer(
        req: &proto::ListFibRoutesRequest,
        key: Option<&PeerKey>,
    ) -> Result<Self, Status> {
        let table_name = (!req.table_name.is_empty()).then(|| req.table_name.clone());
        let reason = (!req.reason.is_empty()).then(|| req.reason.clone());
        let prefix =
            parse_route_event_prefix_filter(&req.prefix, req.prefix_length, None)?.map(|prefix| {
                let (addr, len) = prefix_parts(prefix);
                (addr, len)
            });
        let peer_address = key.as_ref().map(|key| key.address.to_string());
        let peer_interface = key.as_ref().and_then(|key| key.interface.clone());
        let peer_scope = key
            .as_ref()
            .filter(|key| key.interface.is_some())
            .map(|key| crate::peer_selector::scoped_identity("fib".to_string(), Some(key)));
        let peer_scope = match &req.vrf {
            None => peer_scope,
            Some(vrf) => Some(crate::peer_selector::identity_with(
                b"rustbgpd-vrf-fib-page-v1\0",
                peer_scope.as_deref().unwrap_or_default(),
                vrf,
            )),
        };
        let state = match proto::FibRouteState::try_from(req.state) {
            Ok(proto::FibRouteState::Unspecified) => None,
            Ok(state) => Some(state),
            Err(_) => {
                return Err(Status::invalid_argument(format!(
                    "invalid fib route state: {}",
                    req.state
                )));
            }
        };

        Ok(Self {
            table_name,
            state,
            reason,
            prefix,
            peer_address,
            peer_interface,
            peer_scope,
        })
    }

    fn mask(&self) -> usize {
        usize::from(self.table_name.is_some())
            | (usize::from(self.state.is_some()) << 1)
            | (usize::from(self.reason.is_some()) << 2)
            | (usize::from(self.prefix.is_some()) << 3)
            | (usize::from(self.peer_address.is_some()) << 4)
            | (usize::from(self.peer_interface.is_some()) << 5)
    }

    fn compare(&self, row: &FibRuntimeStatus, mask: usize) -> std::cmp::Ordering {
        #[cfg(test)]
        FIB_FILTER_VISITS.with(|visits| visits.set(visits.get() + 1));
        let mut result = std::cmp::Ordering::Equal;
        if mask & 1 != 0
            && let Some(value) = &self.table_name
        {
            result = result.then_with(|| row.table_name.as_str().cmp(value));
        }
        if mask & 2 != 0
            && let Some(value) = self.state
        {
            result = result.then_with(|| row.state.as_proto_i32().cmp(&(value as i32)));
        }
        if mask & 4 != 0
            && let Some(value) = &self.reason
        {
            result = result.then_with(|| row.reason.as_str().cmp(value));
        }
        if mask & 8 != 0
            && let Some((prefix, length)) = &self.prefix
        {
            result = result.then_with(|| {
                cmp_prefix_display_to_str(row.prefix, prefix)
                    .then_with(|| u32::from(row.prefix.prefix_len()).cmp(length))
            });
        }
        if mask & 16 != 0
            && let Some(value) = &self.peer_address
        {
            result = result.then_with(|| cmp_peer_display_to_str(row, value));
        }
        if mask & 32 != 0
            && let Some(value) = &self.peer_interface
        {
            result = result.then_with(|| cmp_peer_interface_display_to_str(row, value));
        }
        result
    }
}

#[derive(Clone, Copy)]
struct FibRoutePageParams {
    offset: usize,
    page_size: usize,
}

/// The fixed-size token binding of the whole filter set, via the same
/// digest identity the family pages use: the seven filter values
/// serialized NUL-separated (values cannot contain NUL, so
/// `("a", "")` never collides with `("", "a")`), hashed by
/// `family_query_identity`. Two requests agree only when every field
/// agrees; the peer scope binds like every other field.
fn fib_filter_binding(filters: &FibRouteFilters) -> String {
    // Length-prefixed because proto strings may contain NUL and any
    // separator bytes could appear inside a value: each value
    // contributes its u32 big-endian byte length then its bytes, so no
    // two distinct filter sets share a serialization.
    let mut serialized = Vec::new();
    for value in [
        filters.table_name.as_deref().unwrap_or_default(),
        &filters
            .state
            .map(|state| (state as i32).to_string())
            .unwrap_or_default(),
        filters.reason.as_deref().unwrap_or_default(),
        &filters
            .prefix
            .as_ref()
            .map(|(addr, len)| format!("{addr}/{len}"))
            .unwrap_or_default(),
        filters.peer_address.as_deref().unwrap_or_default(),
        filters.peer_interface.as_deref().unwrap_or_default(),
        filters.peer_scope.as_deref().unwrap_or_default(),
    ] {
        serialized.extend_from_slice(
            &u32::try_from(value.len())
                .expect("filter value fits u32")
                .to_be_bytes(),
        );
        serialized.extend_from_slice(value.as_bytes());
    }
    // Hex keeps the binary serialization valid UTF-8 for the digest
    // helper without changing its structure.
    let mut serialized_hex = String::with_capacity(serialized.len() * 2);
    for byte in serialized {
        serialized_hex.push(char::from_digit(u32::from(byte >> 4), 16).expect("hex digit"));
        serialized_hex.push(char::from_digit(u32::from(byte & 0x0f), 16).expect("hex digit"));
    }
    family_query_identity("fib", &serialized_hex)
}

/// Encode the continuation at `end` for `filters`, bound to exactly those
/// filters and carrying the process-local integrity tag the other paged
/// RPCs use.
fn encode_fib_page_token(end: usize, filters: &FibRouteFilters) -> String {
    sign_page_token(&format!("{end}:{}", fib_filter_binding(filters)))
}

/// A FIB page token is the signed `offset:binding` pair; the binding hexes
/// every request filter, and a token is refused for a request whose
/// filters differ in any field, so paging never resumes a different query
/// at a stale offset. The FIB snapshot has no generation to fence, so a
/// snapshot change between pages is not detected here.
fn parse_fib_page_params(
    req: &proto::ListFibRoutesRequest,
    filters: &FibRouteFilters,
) -> Result<Option<FibRoutePageParams>, &'static str> {
    if req.page_size == 0 {
        if req.page_token.is_empty() {
            return Ok(None);
        }
        return Err("page_token requires page_size");
    }

    let offset: usize = if req.page_token.is_empty() {
        0
    } else {
        let verified = verified_page_token_payload(&req.page_token).ok_or("invalid page_token")?;
        let (offset, binding) = verified.split_once(':').ok_or("invalid page_token")?;
        if binding != fib_filter_binding(filters) {
            return Err("page_token belongs to a different filter set");
        }
        offset.parse().map_err(|_| "invalid page_token")?
    };

    Ok(Some(FibRoutePageParams {
        offset,
        page_size: req.page_size as usize,
    }))
}

fn compare_fib_tables(a: &FibRuntimeStatus, b: &FibRuntimeStatus) -> std::cmp::Ordering {
    a.table_name
        .as_str()
        .cmp(b.table_name.as_str())
        .then_with(|| a.table_id.cmp(&b.table_id))
        .then_with(|| a.metric.cmp(&b.metric))
}

fn compare_fib_routes(a: &FibRuntimeStatus, b: &FibRuntimeStatus) -> std::cmp::Ordering {
    compare_fib_tables(a, b)
        .then_with(|| cmp_prefix_display(a.prefix, b.prefix))
        .then_with(|| u32::from(a.prefix.prefix_len()).cmp(&u32::from(b.prefix.prefix_len())))
        .then_with(|| cmp_next_hop_display(a, b))
        .then_with(|| cmp_peer_display(a, b))
        .then_with(|| a.state.as_proto_i32().cmp(&b.state.as_proto_i32()))
        .then_with(|| a.reason.as_str().cmp(b.reason.as_str()))
}

fn prefix_parts(prefix: Prefix) -> (String, u32) {
    match prefix {
        Prefix::V4(prefix) => (prefix.addr.to_string(), u32::from(prefix.len)),
        Prefix::V6(prefix) => (prefix.addr.to_string(), u32::from(prefix.len)),
    }
}

/// Default page size when the request leaves `page_size` at 0.
const DEFAULT_ROUTE_PAGE_SIZE: usize = 100;

/// Decode the pagination fields of a route-listing request: the resume
/// cursor (from the opaque `page_token`) and the requested page size.
type ParsedRouteCursor = (Option<RouteQueryKey>, Option<RoutePageVersion>, Option<u64>);

fn parse_route_page_params(
    req: &proto::ListRoutesRequest,
    scope: RouteQueryScope,
    query_identity: &str,
) -> Result<(ParsedRouteCursor, usize), Status> {
    let (after, expected_version, known_total) = if req.page_token.is_empty() {
        (None, None, None)
    } else {
        let cursor = decode_route_page_token(&req.page_token)?;
        if cursor.scope != scope {
            return Err(Status::invalid_argument(
                "page_token belongs to a different route scope",
            ));
        }
        if cursor.query_identity != query_identity {
            return Err(Status::invalid_argument(
                "page_token belongs to different route filters or live_paging mode",
            ));
        }
        // A live walk reports the table's current total on every page.
        let known_total = (!req.live_paging).then_some(cursor.total);
        (Some(cursor.after), Some(cursor.version), known_total)
    };
    let page_size = if req.page_size == 0 {
        DEFAULT_ROUTE_PAGE_SIZE
    } else {
        req.page_size as usize
    };
    Ok(((after, expected_version, known_total), page_size))
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct RoutePageCursor {
    scope: RouteQueryScope,
    query_identity: String,
    after: RouteQueryKey,
    version: RoutePageVersion,
    total: u64,
}

fn route_page_scope_token(scope: RouteQueryScope) -> String {
    match scope {
        RouteQueryScope::Received { peer: None } => "received:*".to_string(),
        // The neighbor's handle, not its address: the token resumes the
        // same neighbor, and a re-added one at the address is another scope.
        RouteQueryScope::Received { peer: Some(peer) } => format!("received:{:x}", peer.to_raw()),
        RouteQueryScope::Best => "best".to_string(),
        RouteQueryScope::Advertised { peer } => format!("advertised:{:x}", peer.to_raw()),
    }
}

fn parse_route_page_scope_token(token: &str) -> Option<RouteQueryScope> {
    if token == "best" {
        return Some(RouteQueryScope::Best);
    }
    if token == "received:*" {
        return Some(RouteQueryScope::Received { peer: None });
    }
    let peer = |raw: &str| PeerId::from_raw(u64::from_str_radix(raw, 16).ok()?);
    if let Some(raw) = token.strip_prefix("received:") {
        return Some(RouteQueryScope::Received {
            peer: Some(peer(raw)?),
        });
    }
    let raw = token.strip_prefix("advertised:")?;
    Some(RouteQueryScope::Advertised { peer: peer(raw)? })
}

/// Canonical semantic identity of every route-listing predicate and of the
/// `live_paging` mode, so a token never continues in the other mode. OR
/// filters are sorted and deduplicated, prefixes are already
/// network-normalized by `RouteFilters::from_request`, and `longer` is
/// ignored when no prefix exists. The fixed-size digest bounds response
/// tokens independently of filter count.
fn route_page_query_identity(afi_safi: i32, filters: &RouteFilters, live_paging: bool) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";

    let mut bytes = Vec::new();
    bytes.push(2); // identity encoding version
    bytes.extend_from_slice(&afi_safi.to_be_bytes());
    match filters.prefix {
        None => bytes.push(0),
        Some(Prefix::V4(prefix)) => {
            bytes.push(4);
            bytes.extend_from_slice(&prefix.addr.octets());
            bytes.push(prefix.len);
        }
        Some(Prefix::V6(prefix)) => {
            bytes.push(6);
            bytes.extend_from_slice(&prefix.addr.octets());
            bytes.push(prefix.len);
        }
    }
    bytes.push(u8::from(filters.prefix.is_some() && filters.longer));
    bytes.extend_from_slice(&filters.origin_asn.to_be_bytes());

    let mut communities = filters.communities.clone();
    communities.sort_unstable();
    communities.dedup();
    bytes.extend_from_slice(
        &u64::try_from(communities.len())
            .expect("route filter count fits in u64")
            .to_be_bytes(),
    );
    for community in communities {
        bytes.extend_from_slice(&community.to_be_bytes());
    }

    bytes.push(u8::from(filters.large_community_filter_active));
    let mut large_communities = filters.large_communities.clone();
    large_communities.sort_unstable_by_key(|community| {
        (
            community.global_admin,
            community.local_data1,
            community.local_data2,
        )
    });
    large_communities.dedup();
    bytes.extend_from_slice(
        &u64::try_from(large_communities.len())
            .expect("large-community filter count fits in u64")
            .to_be_bytes(),
    );
    for community in large_communities {
        bytes.extend_from_slice(&community.global_admin.to_be_bytes());
        bytes.extend_from_slice(&community.local_data1.to_be_bytes());
        bytes.extend_from_slice(&community.local_data2.to_be_bytes());
    }

    bytes.extend_from_slice(
        &(filters
            .rpki_validation
            .map_or(proto::RouteOriginValidation::Unspecified as i32, |value| {
                value as i32
            }))
        .to_be_bytes(),
    );
    bytes.extend_from_slice(
        &(filters
            .aspa_validation
            .map_or(proto::RouteAspaValidation::Unspecified as i32, |value| {
                value as i32
            }))
        .to_be_bytes(),
    );
    match filters.as_path_contains {
        None => bytes.push(0),
        Some(asn) => {
            bytes.push(1);
            bytes.extend_from_slice(&asn.to_be_bytes());
        }
    }
    bytes.push(u8::from(live_paging));

    let digest = Sha256::digest(bytes);
    let mut encoded = String::with_capacity(digest.len() * 2);
    for byte in digest {
        encoded.push(char::from(HEX[usize::from(byte >> 4)]));
        encoded.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    encoded
}

fn family_page_error(error: RoutePageError) -> Status {
    match error {
        RoutePageError::Invalidated => crate::injection_service::walk_invalidated(
            "route table changed during pagination; restart with an empty page_token",
        ),
        RoutePageError::ResyncInProgress => Status::failed_precondition(
            "advertised VPN state is resynchronizing; retry after export settles",
        ),
        RoutePageError::GenerationExhausted => {
            Status::unavailable("route pagination generation exhausted")
        }
    }
}

async fn family_page_scope(
    rib: &mpsc::Sender<RibUpdate>,
    view: i32,
    neighbor: &str,
    source: &str,
    roster: Option<&ImportRosterReader>,
) -> Result<(RouteQueryScope, Option<PeerId>, Option<PeerKey>), Status> {
    let view = proto::FamilyRouteView::try_from(view)
        .map_err(|_| Status::invalid_argument("unknown family route view"))?;
    if view == proto::FamilyRouteView::Unspecified {
        return Err(Status::invalid_argument(
            "view must be BEST, RECEIVED or ADVERTISED",
        ));
    }
    let key = if view == proto::FamilyRouteView::Best {
        if !neighbor.is_empty() {
            return Err(Status::invalid_argument(
                "neighbor_address is not valid for best view",
            ));
        }
        parse_optional_peer_filter("source_peer_filter", source, roster)?
    } else {
        if !source.is_empty() {
            return Err(Status::invalid_argument(
                "source_peer_filter is only valid for best view",
            ));
        }
        Some(
            parse_optional_peer_filter("neighbor_address", neighbor, roster)?
                .ok_or_else(|| Status::invalid_argument("peer views require neighbor_address"))?,
        )
    };
    let peer = match &key {
        Some(key) => Some(neighbor_rib_peer(rib, roster, key).await?),
        None => None,
    };
    let scope = match view {
        proto::FamilyRouteView::Best => RouteQueryScope::Best,
        proto::FamilyRouteView::Received => RouteQueryScope::Received { peer },
        proto::FamilyRouteView::Advertised => RouteQueryScope::Advertised {
            peer: peer.expect("peer view requires a validated neighbor"),
        },
        proto::FamilyRouteView::Unspecified => unreachable!("unspecified view rejected above"),
    };
    Ok((scope, peer, key))
}

fn parse_family_prefix(value: &str, length: u32) -> Result<Option<Prefix>, Status> {
    if value.is_empty() {
        if length != 0 {
            return Err(Status::invalid_argument(
                "prefix_filter_length requires a non-empty prefix_filter",
            ));
        }
        return Ok(None);
    }
    parse_prefix_request(value, length).map(Some)
}

fn family_ip_prefix(prefix: rustbgpd_wire::VpnPrefix) -> Prefix {
    match prefix {
        rustbgpd_wire::VpnPrefix::V4 { addr, len } => {
            Prefix::V4(rustbgpd_wire::Ipv4Prefix::new(addr, len))
        }
        rustbgpd_wire::VpnPrefix::V6 { addr, len } => {
            Prefix::V6(rustbgpd_wire::Ipv6Prefix::new(addr, len))
        }
    }
}

fn vpn_prefix(prefix: Prefix) -> rustbgpd_wire::VpnPrefix {
    match prefix {
        Prefix::V4(prefix) => rustbgpd_wire::VpnPrefix::V4 {
            addr: prefix.addr,
            len: prefix.len,
        },
        Prefix::V6(prefix) => rustbgpd_wire::VpnPrefix::V6 {
            addr: prefix.addr,
            len: prefix.len,
        },
    }
}

fn parse_family_cursor_prefix(value: &str) -> Result<Prefix, Status> {
    let (address, length) = value
        .split_once('/')
        .ok_or_else(|| Status::invalid_argument("page cursor prefix must be CIDR"))?;
    let length = length
        .parse()
        .map_err(|_| Status::invalid_argument("invalid cursor prefix length"))?;
    let prefix = parse_prefix_request(address, length)?;
    if prefix
        .to_string()
        .split_once('/')
        .map(|(addr, _)| addr.parse::<IpAddr>())
        != Some(address.parse::<IpAddr>())
    {
        return Err(Status::invalid_argument(
            "page cursor prefix must have zero host bits",
        ));
    }
    Ok(prefix)
}

fn family_page_afi(
    value: i32,
    ipv4: proto::AddressFamily,
    ipv6: proto::AddressFamily,
) -> Result<Option<Afi>, Status> {
    if value == proto::AddressFamily::Unspecified as i32 {
        Ok(None)
    } else if value == ipv4 as i32 {
        Ok(Some(Afi::Ipv4))
    } else if value == ipv6 as i32 {
        Ok(Some(Afi::Ipv6))
    } else {
        Err(Status::invalid_argument(
            "unsupported address family for this route query",
        ))
    }
}

fn family_prefix_matches(
    afi: Option<Afi>,
    filter: Option<Prefix>,
    longer: bool,
    candidate: Prefix,
) -> bool {
    afi.is_none_or(|afi| match candidate {
        Prefix::V4(_) => afi == Afi::Ipv4,
        Prefix::V6(_) => afi == Afi::Ipv6,
    }) && filter.is_none_or(|prefix| {
        if longer {
            prefix_contains(&prefix, &candidate)
        } else {
            prefix == candidate
        }
    })
}

fn parse_page_octets(hex: &str) -> Result<u64, Status> {
    if hex.len() != 16 || !hex.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(Status::invalid_argument(
            "raw identity requires 0x followed by exactly 16 hexadecimal digits",
        ));
    }
    u64::from_str_radix(hex, 16).map_err(|_| Status::invalid_argument("invalid raw identity"))
}

fn parse_family_route_target(value: &str) -> Result<Option<u64>, Status> {
    if value.is_empty() {
        return Ok(None);
    }
    // `extcomm::parse` is the inverse of the form the list prints: RT:,
    // RO:, OV_*, and 0x plus 16 hex digits. Accept every one so each /96
    // membership can select itself; matching decides which types can match.
    if let Some(value) = rustbgpd_policy::extcomm::parse(value) {
        return Ok(Some(value));
    }
    if value.starts_with("0x") {
        return Err(Status::invalid_argument(
            "route_target_filter must be a form printed by ListRtcRibRoutes",
        ));
    }
    let community =
        crate::injection_service::parse_route_target(value.strip_prefix("RT:").unwrap_or(value))?;
    if community.route_target().is_none() {
        return Err(Status::invalid_argument(
            "route_target_filter must be a form printed by ListRtcRibRoutes",
        ));
    }
    Ok(Some(community.as_u64()))
}

fn family_query_identity(family: &str, filters: &str) -> String {
    use std::fmt::Write as _;
    let mut identity = format!("{family}:");
    for byte in Sha256::digest(filters.as_bytes()) {
        let _ = write!(identity, "{byte:02x}");
    }
    identity
}

struct FamilyPageCursor {
    scope: RouteQueryScope,
    identity: String,
    after: String,
    version: RoutePageVersion,
}

fn encode_family_page_token(
    scope: RouteQueryScope,
    identity: &str,
    after: &str,
    version: RoutePageVersion,
) -> String {
    let payload = format!(
        "fp2|{:016x}|{:016x}|{}|{identity}|{after}",
        version.epoch,
        version.generation,
        route_page_scope_token(scope)
    );
    format!("{payload}|{}", route_page_token_signature(&payload))
}

const FAMILY_PAGE_TOKEN_MAX_LEN: usize = 1024;
/// BGP-LS cursors carry the opaque NLRI bytes in hex, up to the 16-bit
/// Total NLRI Length.
const BGPLS_PAGE_TOKEN_MAX_LEN: usize = FAMILY_PAGE_TOKEN_MAX_LEN + 2 * u16::MAX as usize;

fn decode_family_page_token(token: &str, max_len: usize) -> Result<FamilyPageCursor, Status> {
    let invalid = || Status::invalid_argument("invalid family page_token");
    if token.len() > max_len {
        return Err(invalid());
    }
    let (payload, signature) = token.rsplit_once('|').ok_or_else(invalid)?;
    let expected = route_page_token_signature(payload);
    if signature.len() != expected.len()
        || signature
            .bytes()
            .zip(expected.bytes())
            .fold(0u8, |diff, (a, b)| diff | (a ^ b))
            != 0
    {
        return Err(invalid());
    }
    let parts: Vec<_> = payload.split('|').collect();
    let ["fp2", epoch, generation, scope, identity, after] = parts.as_slice() else {
        return Err(invalid());
    };
    Ok(FamilyPageCursor {
        scope: parse_route_page_scope_token(scope).ok_or_else(invalid)?,
        identity: (*identity).into(),
        after: (*after).into(),
        version: RoutePageVersion {
            epoch: u64::from_str_radix(epoch, 16).map_err(|_| invalid())?,
            generation: u64::from_str_radix(generation, 16).map_err(|_| invalid())?,
        },
    })
}

fn family_page_params<K>(
    size: u32,
    token: &str,
    scope: RouteQueryScope,
    identity: &str,
    parse: impl FnOnce(&str) -> Result<K, Status>,
) -> Result<(usize, Option<K>, Option<RoutePageVersion>), Status> {
    family_page_params_within(
        size,
        token,
        scope,
        identity,
        FAMILY_PAGE_TOKEN_MAX_LEN,
        parse,
    )
}

fn family_page_params_within<K>(
    size: u32,
    token: &str,
    scope: RouteQueryScope,
    identity: &str,
    max_token_len: usize,
    parse: impl FnOnce(&str) -> Result<K, Status>,
) -> Result<(usize, Option<K>, Option<RoutePageVersion>), Status> {
    let size = if size == 0 {
        DEFAULT_ROUTE_PAGE_SIZE
    } else {
        (size as usize).min(ROUTE_QUERY_MAX_PAGE_SIZE)
    };
    if token.is_empty() {
        return Ok((size, None, None));
    }
    let cursor = decode_family_page_token(token, max_token_len)?;
    if cursor.scope != scope || cursor.identity != identity {
        return Err(Status::invalid_argument(
            "page_token belongs to a different family, scope or filters",
        ));
    }
    Ok((size, Some(parse(&cursor.after)?), Some(cursor.version)))
}

fn parse_vpn_page_key(value: &str) -> Result<rustbgpd_rib::VpnRouteQueryKey, Status> {
    let invalid = || Status::invalid_argument("invalid VPN page cursor");
    let parts: Vec<_> = value.split('~').collect();
    let [rd, prefix, peer, path] = parts.as_slice() else {
        return Err(invalid());
    };
    Ok((
        rustbgpd_wire::VpnRouteKey {
            route_distinguisher: rustbgpd_wire::RouteDistinguisher(
                parse_page_octets(rd).map_err(|_| invalid())?.to_be_bytes(),
            ),
            prefix: vpn_prefix(parse_family_cursor_prefix(prefix)?),
        },
        peer.parse().map_err(|_| invalid())?,
        path.parse().map_err(|_| invalid())?,
    ))
}

fn parse_labeled_page_key(value: &str) -> Result<rustbgpd_rib::LabeledRouteQueryKey, Status> {
    let invalid = || Status::invalid_argument("invalid labeled page cursor");
    let parts: Vec<_> = value.split('~').collect();
    let [prefix, peer, path] = parts.as_slice() else {
        return Err(invalid());
    };
    Ok((
        parse_family_cursor_prefix(prefix)?,
        peer.parse().map_err(|_| invalid())?,
        path.parse().map_err(|_| invalid())?,
    ))
}

fn parse_rtc_page_key(value: &str) -> Result<rustbgpd_rib::RtcRouteQueryKey, Status> {
    let invalid = || Status::invalid_argument("invalid RTC page cursor");
    let parts: Vec<_> = value.split('~').collect();
    let [origin, rt, length, peer, path] = parts.as_slice() else {
        return Err(invalid());
    };
    let nlri = rustbgpd_wire::RtcNlri::new(
        origin.parse().map_err(|_| invalid())?,
        rt.parse().map_err(|_| invalid())?,
        length.parse().map_err(|_| invalid())?,
    )
    .map_err(|_| invalid())?;
    Ok((
        nlri,
        peer.parse().map_err(|_| invalid())?,
        path.parse().map_err(|_| invalid())?,
    ))
}

fn parse_bgpls_page_family(value: i32) -> Result<Option<BgpLsFamily>, Status> {
    if value == proto::AddressFamily::Unspecified as i32 {
        Ok(None)
    } else if value == proto::AddressFamily::BgpLs as i32 {
        Ok(Some(BgpLsFamily::LinkState))
    } else if value == proto::AddressFamily::BgpLsVpn as i32 {
        Ok(Some(BgpLsFamily::LinkStateVpn))
    } else {
        Err(Status::invalid_argument(format!(
            "invalid afi_safi {value}: expected BGP-LS, BGP-LS VPN, or unspecified"
        )))
    }
}

fn hex_octets(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut hex = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(hex, "{byte:02x}");
    }
    hex
}

fn parse_hex_octets(hex: &str) -> Option<Vec<u8>> {
    if !hex.len().is_multiple_of(2) || !hex.is_ascii() {
        return None;
    }
    (0..hex.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&hex[index..index + 2], 16).ok())
        .collect()
}

fn encode_bgpls_page_key(route: &BgpLsRibRoute, peers: &PeerScope) -> String {
    format!(
        "{}~{:04x}~{}~{}~{}~{}",
        bgpls_family_label(route.family),
        route.nlri.nlri_type.as_u16(),
        route
            .nlri
            .route_distinguisher
            .map_or_else(|| "-".to_string(), |rd| hex_octets(&rd)),
        hex_octets(&route.nlri.payload),
        PageSource::in_scope(route.peer, peers),
        route.path_id
    )
}

fn parse_bgpls_page_key(value: &str) -> Result<rustbgpd_rib::BgpLsRouteQueryKey, Status> {
    let invalid = || Status::invalid_argument("invalid BGP-LS page cursor");
    let parts: Vec<_> = value.split('~').collect();
    let [family, nlri_type, rd, payload, peer, path] = parts.as_slice() else {
        return Err(invalid());
    };
    let family = match *family {
        "linkstate" => BgpLsFamily::LinkState,
        "linkstate_vpn" => BgpLsFamily::LinkStateVpn,
        _ => return Err(invalid()),
    };
    let rd = match *rd {
        "-" => None,
        rd => Some(
            parse_hex_octets(rd)
                .and_then(|rd| <[u8; 8]>::try_from(rd).ok())
                .ok_or_else(invalid)?,
        ),
    };
    if rd.is_some() != family.requires_route_distinguisher() || nlri_type.len() != 4 {
        return Err(invalid());
    }
    Ok((
        family,
        u16::from_str_radix(nlri_type, 16).map_err(|_| invalid())?,
        rd,
        bytes::Bytes::from(parse_hex_octets(payload).ok_or_else(invalid)?),
        peer.parse().map_err(|_| invalid())?,
        path.parse().map_err(|_| invalid())?,
    ))
}

/// `FlowSpec` cursors carry the rule's NLRI bytes in hex, up to the 4095-octet
/// rule plus its two-octet length.
const FLOWSPEC_PAGE_TOKEN_MAX_LEN: usize =
    FAMILY_PAGE_TOKEN_MAX_LEN + 2 * (rustbgpd_wire::flowspec::MAX_FLOWSPEC_NLRI_RULE_LEN + 2);

fn flowspec_page_afi(afi: Afi) -> Result<u16, Status> {
    match afi {
        Afi::Ipv4 | Afi::Ipv6 => Ok(afi as u16),
        _ => Err(Status::internal("FlowSpec rule has no IPv4 or IPv6 AFI")),
    }
}

/// The cursor of `route`. The rule travels as NLRI bytes and must decode
/// back to the identical typed rule, or the page order could skip a row.
fn encode_flowspec_page_key(route: &FlowSpecRoute, peers: &PeerScope) -> Result<String, Status> {
    let afi = flowspec_page_afi(route.afi)?;
    let mut nlri = Vec::new();
    rustbgpd_wire::flowspec::try_encode_flowspec_nlri(
        std::slice::from_ref(&route.rule),
        &mut nlri,
        route.afi,
    )
    .map_err(|error| Status::internal(format!("FlowSpec page cursor: {error}")))?;
    if rustbgpd_wire::flowspec::decode_flowspec_nlri(&nlri, route.afi)
        .ok()
        .as_deref()
        != Some(std::slice::from_ref(&route.rule))
    {
        return Err(Status::internal(
            "FlowSpec rule does not round-trip through its page cursor",
        ));
    }
    Ok(format!(
        "{afi:04x}~{}~{}~{}~{}",
        route
            .rd
            .map_or_else(|| "-".to_string(), |rd| hex_octets(&rd.0)),
        hex_octets(&nlri),
        PageSource::in_scope(route.peer, peers),
        route.path_id
    ))
}

fn parse_flowspec_page_key(value: &str) -> Result<rustbgpd_rib::FlowSpecRouteQueryKey, Status> {
    let invalid = || Status::invalid_argument("invalid FlowSpec page cursor");
    let parts: Vec<_> = value.split('~').collect();
    let [afi_code, rd, nlri, peer, path] = parts.as_slice() else {
        return Err(invalid());
    };
    let afi = match *afi_code {
        "0001" => Afi::Ipv4,
        "0002" => Afi::Ipv6,
        _ => return Err(invalid()),
    };
    let rd = match *rd {
        "-" => None,
        rd => Some(
            parse_hex_octets(rd)
                .and_then(|rd| <[u8; 8]>::try_from(rd).ok())
                .ok_or_else(invalid)?,
        ),
    };
    let nlri = parse_hex_octets(nlri).ok_or_else(invalid)?;
    let [rule] = <[_; 1]>::try_from(
        rustbgpd_wire::flowspec::decode_flowspec_nlri(&nlri, afi).map_err(|_| invalid())?,
    )
    .map_err(|_| invalid())?;
    Ok((
        afi as u16,
        rd,
        rule,
        peer.parse().map_err(|_| invalid())?,
        path.parse().map_err(|_| invalid())?,
    ))
}

fn parse_orr_node_page_key(value: &str) -> Result<rustbgpd_rib::OrrNodeQueryKey, Status> {
    parse_hex_octets(value)
        .filter(|key| !key.is_empty())
        .ok_or_else(|| Status::invalid_argument("invalid topology node page cursor"))
}

fn encode_orr_link_page_key(link: &OrrLinkSnapshot) -> String {
    format!(
        "{}~{}",
        link.nlri
            .route_distinguisher
            .map_or_else(|| "-".to_string(), |rd| hex_octets(&rd)),
        hex_octets(&link.nlri.payload)
    )
}

/// The cursor carries only the Link NLRI; its endpoint keys are derived
/// exactly as the topology build derives them.
fn parse_orr_link_page_key(value: &str) -> Result<rustbgpd_rib::OrrLinkQueryKey, Status> {
    let invalid = || Status::invalid_argument("invalid topology link page cursor");
    let (rd, payload) = value.split_once('~').ok_or_else(invalid)?;
    let route_distinguisher = match rd {
        "-" => None,
        rd => Some(
            parse_hex_octets(rd)
                .and_then(|rd| <[u8; 8]>::try_from(rd).ok())
                .ok_or_else(invalid)?,
        ),
    };
    let nlri = rustbgpd_wire::bgpls::BgpLsNlri {
        nlri_type: rustbgpd_wire::bgpls::BgpLsNlriType::Link,
        route_distinguisher,
        payload: parse_hex_octets(payload).ok_or_else(invalid)?.into(),
    };
    let local = nlri.local_node_key().ok_or_else(invalid)?;
    let remote = nlri.remote_node_key().ok_or_else(invalid)?;
    Ok((
        local.as_bytes().to_vec(),
        remote.as_bytes().to_vec(),
        nlri.route_distinguisher,
        nlri.payload,
    ))
}

async fn evpn_loc_filter(
    rib: &mpsc::Sender<RibUpdate>,
    req: &proto::ListBestEvpnRoutesRequest,
    roster: Option<&ImportRosterReader>,
) -> Result<(Option<RibRowFilter<EvpnRibRoute>>, String), Status> {
    let (base, base_identity) = peer_evpn_filter(
        req.route_type_filter,
        &req.rd_filter,
        &req.mac_filter,
        &req.esi_filter,
        req.vni_filter,
    )?;
    let key = parse_optional_peer_filter("source_peer_filter", &req.source_peer_filter, roster)?;
    let peer = match &key {
        Some(key) => Some(neighbor_rib_peer(rib, roster, key).await?),
        None => None,
    };
    let identity = crate::peer_selector::scoped_identity(
        family_query_identity("evpn-loc", &format!("{base_identity}:{peer:?}")),
        key.as_ref(),
    );
    let filter = row_filter(
        base.is_some() || peer.is_some(),
        move |route: &EvpnRibRoute| {
            base.as_ref().is_none_or(|filter| filter(route))
                && peer.is_none_or(|peer| route.peer == peer)
        },
    );
    Ok((filter, identity))
}

fn peer_evpn_filter(
    route_type: u32,
    rd: &str,
    mac: &str,
    esi: &str,
    vni: Option<u32>,
) -> Result<(Option<RibRowFilter<EvpnRibRoute>>, String), Status> {
    if route_type > 6 {
        return Err(Status::invalid_argument(
            "route_type_filter must be 0 or 1..=6",
        ));
    }
    let rd = parse_family_rd(rd)?;
    let mac = if mac.is_empty() {
        None
    } else {
        Some(crate::injection_service::parse_mac(mac)?)
    };
    let esi =
        if esi.is_empty() {
            None
        } else {
            Some(rustbgpd_evpn::parse_esi(esi).map_err(|error| {
                Status::invalid_argument(format!("invalid esi_filter: {error}"))
            })?)
        };
    if vni.is_some_and(|vni| vni > 0x00ff_ffff) {
        return Err(Status::invalid_argument(
            "vni_filter must be at most 16777215",
        ));
    }
    let identity = family_query_identity(
        "evpn-rows",
        &format!("{route_type}:{rd:?}:{mac:?}:{esi:?}:{vni:?}"),
    );
    let filter = row_filter(
        route_type != 0 || rd.is_some() || mac.is_some() || esi.is_some() || vni.is_some(),
        move |route: &EvpnRibRoute| {
            if (route_type != 0 && u32::from(route.route_type()) != route_type)
                || rd.is_some_and(|rd| !evpn_route_matches_rd(&route.route, rd))
            {
                return false;
            }
            if mac.is_some_and(|mac| !matches!(&route.route, EvpnRoute::MacIp(r) if r.mac == mac)) {
                return false;
            }
            if let Some(esi) = esi {
                let matches = match &route.route {
                    EvpnRoute::EadPerEs(r) => r.esi == esi,
                    EvpnRoute::EadPerEvi(r) => r.esi == esi,
                    EvpnRoute::MacIp(r) => r.esi == esi,
                    EvpnRoute::Es(r) => r.esi == esi,
                    EvpnRoute::IpPrefix(r) => r.esi == esi,
                    _ => false,
                };
                if !matches {
                    return false;
                }
            }
            if let Some(vni) = vni {
                if !route
                    .attributes
                    .iter()
                    .filter_map(PathAttribute::extended_communities)
                    .flatten()
                    .any(|community| community.as_bgp_encapsulation() == Some(8))
                {
                    return false;
                }
                let matches = match &route.route {
                    EvpnRoute::EadPerEvi(r) => r.label.as_vni() == vni,
                    EvpnRoute::MacIp(r) => {
                        r.label1.as_vni() == vni
                            || r.label2.is_some_and(|label| label.as_vni() == vni)
                    }
                    EvpnRoute::IpPrefix(r) => r.label.as_vni() == vni,
                    EvpnRoute::Imet(_) => route
                        .attributes
                        .iter()
                        .filter_map(PathAttribute::pmsi_tunnel)
                        .any(|pmsi| pmsi.mpls_label == vni),
                    _ => false,
                };
                if !matches {
                    return false;
                }
            }
            true
        },
    );
    Ok((filter, identity))
}

fn evpn_route_matches_rd(route: &EvpnRoute, rd: rustbgpd_wire::RouteDistinguisher) -> bool {
    match route {
        EvpnRoute::EadPerEs(route) => route.rd == rd,
        EvpnRoute::EadPerEvi(route) => route.rd == rd,
        EvpnRoute::MacIp(route) => route.rd == rd,
        EvpnRoute::Imet(route) => route.rd == rd,
        EvpnRoute::Es(route) => route.rd == rd,
        EvpnRoute::IpPrefix(route) => route.rd == rd,
        EvpnRoute::Smet(route) => route.rd == rd,
        _ => false,
    }
}

#[derive(Debug, PartialEq, Eq)]
struct EvpnPageCursor {
    scope: RouteQueryScope,
    query_identity: String,
    after: EvpnRouteQueryKey,
    version: RoutePageVersion,
}

fn encode_evpn_page_token(
    scope: RouteQueryScope,
    identity: &str,
    route: &EvpnRibRoute,
    peers: &PeerScope,
    version: RoutePageVersion,
) -> Result<String, Status> {
    use std::fmt::Write as _;
    // Existing wire codecs preserve all typed key fields; labels and other
    // non-key payload are ignored after decoding the continuation identity.
    let mut nlri = Vec::new();
    rustbgpd_wire::encode_evpn_nlri(std::slice::from_ref(&route.route), &mut nlri)
        .map_err(|error| Status::internal(format!("cannot encode EVPN page cursor: {error}")))?;
    let mut hex = String::with_capacity(nlri.len() * 2);
    for byte in nlri {
        let _ = write!(hex, "{byte:02x}");
    }
    let payload = format!(
        "ep2|{:016x}|{:016x}|{}|{identity}|{hex}|{}",
        version.epoch,
        version.generation,
        route_page_scope_token(scope),
        PageSource::in_scope(route.peer, peers)
    );
    Ok(format!(
        "{payload}|{}",
        route_page_token_signature(&payload)
    ))
}

fn decode_evpn_page_token(token: &str) -> Result<EvpnPageCursor, Status> {
    let invalid = || Status::invalid_argument("invalid EVPN page_token");
    // Every supported NLRI is smaller than 256 octets; reject oversized input
    // before hashing, allocating, or invoking the wire decoder.
    if token.len() > 1024 {
        return Err(invalid());
    }
    let (payload, signature) = token.rsplit_once('|').ok_or_else(invalid)?;
    let expected = route_page_token_signature(payload);
    if signature.len() != expected.len()
        || signature
            .bytes()
            .zip(expected.bytes())
            .fold(0u8, |diff, (a, b)| diff | (a ^ b))
            != 0
    {
        return Err(invalid());
    }
    let parts: Vec<_> = payload.split('|').collect();
    let ["ep2", epoch, generation, scope, identity, hex, peer] = parts.as_slice() else {
        return Err(invalid());
    };
    if hex.len() % 2 != 0 || !hex.is_ascii() {
        return Err(invalid());
    }
    let nlri = (0..hex.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&hex[index..index + 2], 16).map_err(|_| invalid()))
        .collect::<Result<Vec<_>, _>>()?;
    let routes = rustbgpd_wire::decode_evpn_nlri(&nlri).map_err(|_| invalid())?;
    let [route] = routes.as_slice() else {
        return Err(invalid());
    };
    Ok(EvpnPageCursor {
        scope: parse_route_page_scope_token(scope).ok_or_else(invalid)?,
        query_identity: (*identity).to_string(),
        after: (route.key(), peer.parse().map_err(|_| invalid())?),
        version: RoutePageVersion {
            epoch: u64::from_str_radix(epoch, 16).map_err(|_| invalid())?,
            generation: u64::from_str_radix(generation, 16).map_err(|_| invalid())?,
        },
    })
}

static ROUTE_PAGE_TOKEN_SECRET: OnceLock<[u8; 16]> = OnceLock::new();

fn route_page_token_signature(payload: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let secret = ROUTE_PAGE_TOKEN_SECRET.get_or_init(|| *uuid::Uuid::new_v4().as_bytes());
    let mut hasher = Sha256::new();
    hasher.update(b"rustbgpd-route-page-token-v1");
    hasher.update(secret);
    hasher.update(payload.as_bytes());
    hasher.update(secret);
    let digest = hasher.finalize();
    let mut encoded = String::with_capacity(digest.len() * 2);
    for byte in digest {
        encoded.push(char::from(HEX[usize::from(byte >> 4)]));
        encoded.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    encoded
}

/// `payload` with its process-local integrity tag appended, for page tokens
/// of RPCs outside this service.
pub(crate) fn sign_page_token(payload: &str) -> String {
    let signature = route_page_token_signature(payload);
    format!("{payload}|{signature}")
}

/// The payload of a token [`sign_page_token`] produced in this process, or
/// `None` for a forged, altered or pre-restart token.
pub(crate) fn verified_page_token_payload(token: &str) -> Option<&str> {
    let (payload, signature) = token.rsplit_once('|')?;
    let expected = route_page_token_signature(payload);
    (signature.len() == expected.len()
        && signature
            .bytes()
            .zip(expected.bytes())
            .fold(0u8, |diff, (a, b)| diff | (a ^ b))
            == 0)
        .then_some(payload)
}

/// Encode an opaque cursor whose process-local integrity tag binds every field.
/// Tokens intentionally expire across process restarts.
fn encode_route_page_token(
    scope: RouteQueryScope,
    query_identity: &str,
    key: &RouteQueryKey,
    version: RoutePageVersion,
    total: u64,
) -> String {
    let (prefix, peer, path_id) = key;
    let (addr, len) = prefix_parts(*prefix);
    let payload = format!(
        "rp6|{:016x}|{:016x}|{total}|{}|{query_identity}|{addr}/{len}|{peer}|{path_id}",
        version.epoch,
        version.generation,
        route_page_scope_token(scope)
    );
    let signature = route_page_token_signature(&payload);
    format!("{payload}|{signature}")
}

fn decode_route_page_token(token: &str) -> Result<RoutePageCursor, Status> {
    let invalid = || Status::invalid_argument("invalid page_token");
    let (payload, signature) = token.rsplit_once('|').ok_or_else(invalid)?;
    let expected_signature = route_page_token_signature(payload);
    if signature.len() != expected_signature.len()
        || signature
            .bytes()
            .zip(expected_signature.bytes())
            .fold(0u8, |difference, (actual, expected)| {
                difference | (actual ^ expected)
            })
            != 0
    {
        return Err(invalid());
    }
    let mut parts = payload.split('|');
    let (
        Some("rp6"),
        Some(epoch),
        Some(generation),
        Some(total),
        Some(scope),
        Some(query_identity),
        Some(prefix),
        Some(peer),
        Some(path_id),
        None,
    ) = (
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
    )
    else {
        return Err(invalid());
    };
    let epoch = u64::from_str_radix(epoch, 16).map_err(|_| invalid())?;
    let generation = u64::from_str_radix(generation, 16).map_err(|_| invalid())?;
    let total: u64 = total.parse().map_err(|_| invalid())?;
    let scope = parse_route_page_scope_token(scope).ok_or_else(invalid)?;
    if query_identity.len() != 64
        || !query_identity
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(invalid());
    }
    let (addr, len) = prefix.split_once('/').ok_or_else(invalid)?;
    let len: u32 = len.parse().map_err(|_| invalid())?;
    let prefix = parse_prefix_request(addr, len).map_err(|_| invalid())?;
    let peer: PageSource = peer.parse().map_err(|_| invalid())?;
    let path_id: u32 = path_id.parse().map_err(|_| invalid())?;
    Ok(RoutePageCursor {
        scope,
        query_identity: query_identity.to_string(),
        after: (prefix, peer, path_id),
        version: RoutePageVersion { epoch, generation },
        total,
    })
}

/// Build the row filter evaluated inside the RIB task. `None` when
/// neither the family filter nor the route filters narrow the scope, so
/// the actor skips per-route predicate calls entirely.
fn build_route_query_filter(
    afi_safi: i32,
    mut filters: RouteFilters,
    known_total: Option<u64>,
) -> Option<RouteQueryFilter> {
    if filters.is_empty() && family_filter_is_noop(afi_safi) {
        return known_total.map(|total| ordered_route_query_filter(None, Some(total)));
    }
    if filters.is_empty() {
        let family = if afi_safi == proto::AddressFamily::Ipv4Unicast as i32 {
            Afi::Ipv4
        } else {
            Afi::Ipv6
        };
        return Some(ordered_route_query_filter(Some(family), known_total));
    }
    // Host routes have no more-specifics. Narrow the scan after token
    // validation so this optimization cannot change the query identity.
    if filters.longer {
        filters.longer = match filters.prefix {
            Some(Prefix::V4(p)) => p.len < 32,
            Some(Prefix::V6(p)) => p.len < 128,
            None => false,
        };
    }
    let prefix = filters.prefix.filter(|_| !filters.longer);
    let prefix_only = filters.is_exact_prefix_only()
        && match afi_safi {
            0 => true,
            x if x == proto::AddressFamily::Ipv4Unicast as i32 => {
                matches!(prefix, Some(Prefix::V4(_)))
            }
            x if x == proto::AddressFamily::Ipv6Unicast as i32 => {
                matches!(prefix, Some(Prefix::V6(_)))
            }
            _ => false,
        };
    // The family whose `releasing` flag the reply shows, as
    // `query_routes_page` masks it.
    let family = if afi_safi == proto::AddressFamily::Ipv4Unicast as i32 {
        Some(Afi::Ipv4)
    } else if afi_safi == proto::AddressFamily::Ipv6Unicast as i32 {
        Some(Afi::Ipv6)
    } else {
        filters.prefix.map(|prefix| match prefix {
            Prefix::V4(_) => Afi::Ipv4,
            Prefix::V6(_) => Afi::Ipv6,
        })
    };
    let matches =
        move |route: &Route| route_matches_family(route, afi_safi) && filters.matches(route);
    Some(match (prefix, family) {
        (Some(prefix), _) => {
            prefix_route_query_filter_with_total(prefix, matches, known_total, prefix_only)
        }
        (None, Some(family)) => family_route_query_filter(family, matches),
        (None, None) => Box::new(matches),
    })
}

fn set_row_lease(
    owner: &mut String,
    generation: &mut Option<proto::LeaseGeneration>,
    remaining_ms: &mut Option<u32>,
    tag: &rustbgpd_rib::injection_lease::InjectionTag,
    remaining: std::time::Duration,
) {
    *owner = tag.owner.to_string();
    *generation = Some(proto::LeaseGeneration {
        incarnation: tag.generation.incarnation,
        sequence: tag.generation.sequence,
    });
    *remaining_ms = Some(crate::injection_service::millis(remaining));
}

fn reports_next_hop(scope: RouteQueryScope, next_hop_tracking_enabled: bool) -> bool {
    next_hop_tracking_enabled && !matches!(scope, RouteQueryScope::Advertised { .. })
}

fn route_page_to_response(
    page: &RoutePage,
    scope: RouteQueryScope,
    query_identity: &str,
    best: bool,
    leases: Option<&rustbgpd_rib::injection_lease::InjectionLeases>,
    next_hop_tracking_enabled: bool,
) -> proto::ListRoutesResponse {
    let report_next_hop = reports_next_hop(scope, next_hop_tracking_enabled);
    let next_page_token = if page.has_more {
        page.routes
            .last()
            .map(|route| {
                encode_route_page_token(
                    scope,
                    query_identity,
                    &route_query_key_in(route, &page.peer_scope),
                    page.version,
                    page.total,
                )
            })
            .unwrap_or_default()
    } else {
        String::new()
    };
    proto::ListRoutesResponse {
        selection_release: Some(proto::SelectionReleaseState {
            releasing_families: [
                proto::AddressFamily::Ipv4Unicast,
                proto::AddressFamily::Ipv6Unicast,
            ]
            .into_iter()
            .zip(page.releasing)
            .filter_map(|(family, releasing)| releasing.then_some(family as i32))
            .collect(),
        }),
        routes: page
            .routes
            .iter()
            .enumerate()
            .map(|(index, route)| {
                let mut row = scoped_route_to_proto(route, best, &page.peer_scope, report_next_hop);
                if let (Some(Some(tag)), Some(leases)) = (page.injection.get(index), leases) {
                    set_row_lease(
                        &mut row.injection_owner,
                        &mut row.lease_generation,
                        &mut row.lease_remaining_ms,
                        tag,
                        leases.remaining(tag),
                    );
                }
                row
            })
            .collect(),
        next_page_token,
        total_count: page.total,
        page_version: Some(proto::RoutePageVersion {
            epoch: page.version.epoch,
            generation: page.version.generation,
        }),
    }
}

fn parse_evpn_selector(
    selector: &proto::EvpnRouteSelector,
) -> Result<rustbgpd_wire::EvpnRouteKey, Status> {
    use proto::evpn_route_selector::Route as Selector;
    use rustbgpd_wire::{EthernetTagId, EvpnIpPrefixValue, EvpnRouteKey};

    let rd = parse_rd(&selector.rd)?;
    let ip = |value: &str| {
        value
            .parse::<IpAddr>()
            .map_err(|error| Status::invalid_argument(format!("invalid EVPN IP: {error}")))
    };
    let esi = |value: &str| {
        rustbgpd_evpn::parse_esi(value)
            .map_err(|error| Status::invalid_argument(format!("invalid EVPN ESI: {error}")))
    };
    match selector
        .route
        .as_ref()
        .ok_or_else(|| Status::invalid_argument("EVPN route selector is required"))?
    {
        Selector::EadPerEs(route) => {
            if route.ethernet_tag != u32::MAX {
                return Err(Status::invalid_argument(
                    "EAD per-ES requires Ethernet Tag MAX_ET (4294967295)",
                ));
            }
            Ok(EvpnRouteKey::EadPerEs {
                rd,
                esi: esi(&route.esi)?,
                ethernet_tag: EthernetTagId::MAX_ET,
            })
        }
        Selector::EadPerEvi(route) => {
            if route.ethernet_tag == u32::MAX {
                return Err(Status::invalid_argument(
                    "EAD per-EVI cannot use Ethernet Tag MAX_ET",
                ));
            }
            Ok(EvpnRouteKey::EadPerEvi {
                rd,
                esi: esi(&route.esi)?,
                ethernet_tag: EthernetTagId(route.ethernet_tag),
            })
        }
        Selector::MacIp(route) => Ok(EvpnRouteKey::MacIp {
            rd,
            ethernet_tag: EthernetTagId(route.ethernet_tag),
            mac: crate::injection_service::parse_mac(&route.mac)?,
            ip: (!route.ip.is_empty()).then(|| ip(&route.ip)).transpose()?,
        }),
        Selector::Imet(route) => Ok(EvpnRouteKey::Imet {
            rd,
            ethernet_tag: EthernetTagId(route.ethernet_tag),
            originator_ip: ip(&route.originator_ip)?,
        }),
        Selector::Es(route) => Ok(EvpnRouteKey::Es {
            rd,
            esi: esi(&route.esi)?,
            originator_ip: ip(&route.originator_ip)?,
        }),
        Selector::IpPrefix(route) => {
            let (address, length) = route
                .prefix
                .split_once('/')
                .ok_or_else(|| Status::invalid_argument("EVPN prefix must use CIDR notation"))?;
            let length = length.parse::<u32>().map_err(|error| {
                Status::invalid_argument(format!("invalid EVPN prefix length: {error}"))
            })?;
            let prefix = parse_prefix_request(address, length)?;
            if prefix.addr_string() != ip(address)?.to_string() {
                return Err(Status::invalid_argument(
                    "EVPN prefix host bits must be zero",
                ));
            }
            Ok(EvpnRouteKey::IpPrefix {
                rd,
                ethernet_tag: EthernetTagId(route.ethernet_tag),
                prefix: match prefix {
                    Prefix::V4(prefix) => EvpnIpPrefixValue::V4(prefix),
                    Prefix::V6(prefix) => EvpnIpPrefixValue::V6(prefix),
                },
            })
        }
        Selector::Smet(route) => {
            let source_ip = parse_smet_address(route.source.as_ref())?;
            let group_ip = parse_smet_address(route.group.as_ref())?;
            if source_ip.is_some_and(|source| {
                group_ip.is_none_or(|group| source.is_ipv4() != group.is_ipv4())
            }) {
                return Err(Status::invalid_argument(
                    "SMET source/group families or wildcard shape disagree",
                ));
            }
            Ok(EvpnRouteKey::Smet {
                rd,
                ethernet_tag: EthernetTagId(route.ethernet_tag),
                source_ip,
                group_ip,
                originator_ip: ip(&route.originator_ip)?,
            })
        }
    }
}

fn parse_smet_address(address: Option<&proto::EvpnSmetAddress>) -> Result<Option<IpAddr>, Status> {
    match address.and_then(|address| address.address.as_ref()) {
        Some(proto::evpn_smet_address::Address::Wildcard(true)) => Ok(None),
        Some(proto::evpn_smet_address::Address::Ip(ip)) => ip
            .parse()
            .map(Some)
            .map_err(|error| Status::invalid_argument(format!("invalid SMET IP: {error}"))),
        _ => Err(Status::invalid_argument(
            "SMET address requires wildcard=true or an IP address",
        )),
    }
}

fn smet_address_to_proto(address: Option<IpAddr>) -> proto::EvpnSmetAddress {
    proto::EvpnSmetAddress {
        address: Some(match address {
            None => proto::evpn_smet_address::Address::Wildcard(true),
            Some(ip) => proto::evpn_smet_address::Address::Ip(ip.to_string()),
        }),
    }
}

fn explain_evpn_to_proto(
    explain: rustbgpd_rib::update::ExplainEvpnRoute,
    key: proto::EvpnRouteSelector,
    companion_key: Option<proto::EvpnRouteSelector>,
) -> proto::ExplainEvpnRouteResponse {
    let peers = &explain.peer_scope;
    let row = |route: &EvpnRibRoute| evpn_route_to_proto_in(route, peers);
    let address = |peer: Option<PeerId>| peer.map_or_else(String::new, |peer| peers.display(peer));
    let interface =
        |peer: Option<PeerId>| peer.map_or_else(String::new, |peer| peer_interface_in(peer, peers));
    proto::ExplainEvpnRouteResponse {
        key: Some(key),
        received_from: address(explain.received_from),
        received_from_interface: interface(explain.received_from),
        received: explain.received.as_ref().map(row),
        best: explain.best.as_ref().map(row),
        selection_best: explain.selection_best.as_ref().map(row),
        compared: explain.compared.as_ref().map(row),
        candidate_count: u64::try_from(explain.candidate_count).unwrap_or(u64::MAX),
        selection_reason: explain.reason.map(|reason| proto::ExplainReason {
            code: reason.code().to_string(),
            message: explain.reason_detail,
        }),
        selection_deferred: explain.selection_deferred,
        export: explain.export.map(|export| proto::ExplainEvpnExport {
            peer_address: address(Some(export.peer)),
            peer_interface: interface(Some(export.peer)),
            decision: explain_decision_to_proto(export.decision),
            reasons: export
                .reasons
                .into_iter()
                .map(explain_reason_to_proto)
                .collect(),
            gates: export.gates.into_iter().map(export_gate_to_proto).collect(),
            modifications: Some(explain_modifications_to_proto(&export.modifications)),
            staged: export.staged.as_ref().map(row),
            advertised: export.advertised.as_ref().map(row),
            already_advertised: export.already_advertised,
            outbound_dirty: export.outbound_dirty,
        }),
        srv6_argument: explain.srv6_argument.map(|argument| {
            use rustbgpd_rib::update::{RouteQueryScope, Srv6ArgumentStatus};
            let (scope, peer) = match argument.scope {
                RouteQueryScope::Best => ("best", None),
                RouteQueryScope::Received { peer } => ("received", peer),
                RouteQueryScope::Advertised { peer } => ("advertised", Some(peer)),
            };
            let status = match argument.status {
                Srv6ArgumentStatus::Composed => proto::Srv6ArgumentStatus::Composed,
                Srv6ArgumentStatus::LocFuncOnly => proto::Srv6ArgumentStatus::LocFuncOnly,
                Srv6ArgumentStatus::Conflict => proto::Srv6ArgumentStatus::Conflict,
                Srv6ArgumentStatus::Unavailable => proto::Srv6ArgumentStatus::Unavailable,
                Srv6ArgumentStatus::Ambiguous => proto::Srv6ArgumentStatus::Ambiguous,
            };
            proto::ExplainSrv6Argument {
                companion_key,
                companion: argument.companion.as_ref().map(row),
                scope: scope.to_string(),
                scope_peer: address(peer),
                scope_peer_interface: interface(peer),
                status: status.into(),
                detail: argument.detail,
                sid: argument.sid.map(|sid| sid.to_string()),
                association: argument.association.to_string(),
            }
        }),
    }
}

fn parse_prefix_request(prefix: &str, prefix_length: u32) -> Result<Prefix, Status> {
    let addr: IpAddr = prefix
        .parse()
        .map_err(|e| Status::invalid_argument(format!("invalid prefix address: {e}")))?;
    Ok(match addr {
        IpAddr::V4(_) if prefix_length > 32 => {
            return Err(Status::invalid_argument(
                "prefix_length must be 0-32 for IPv4",
            ));
        }
        IpAddr::V6(_) if prefix_length > 128 => {
            return Err(Status::invalid_argument(
                "prefix_length must be 0-128 for IPv6",
            ));
        }
        IpAddr::V4(v4) => Prefix::V4(rustbgpd_wire::Ipv4Prefix::new(
            v4,
            u8::try_from(prefix_length).expect("validated IPv4 prefix_length fits in u8"),
        )),
        IpAddr::V6(v6) => Prefix::V6(rustbgpd_wire::Ipv6Prefix::new(
            v6,
            u8::try_from(prefix_length).expect("validated IPv6 prefix_length fits in u8"),
        )),
    })
}

pub(crate) fn parse_route_event_prefix_filter(
    prefix: &str,
    prefix_length: u32,
    afi: Option<Afi>,
) -> Result<Option<Prefix>, Status> {
    if prefix.is_empty() {
        if prefix_length != 0 {
            return Err(Status::invalid_argument(
                "prefix_length requires a non-empty prefix",
            ));
        }
        return Ok(None);
    }

    let parsed = parse_prefix_request(prefix, prefix_length)?;
    match (afi, parsed) {
        (Some(Afi::Ipv4), Prefix::V6(_)) | (Some(Afi::Ipv6), Prefix::V4(_)) => Err(
            Status::invalid_argument("prefix family does not match requested address family"),
        ),
        (_, prefix) => Ok(Some(prefix)),
    }
}

fn explain_modifications_to_proto(
    modifications: &rustbgpd_policy::RouteModifications,
) -> proto::ExplainModifications {
    proto::ExplainModifications {
        set_local_pref: modifications.set_local_pref,
        set_med: modifications.set_med,
        set_next_hop: modifications
            .set_next_hop
            .as_ref()
            .map_or_else(String::new, |nh| match nh {
                rustbgpd_policy::NextHopAction::Self_ => "self".to_string(),
                rustbgpd_policy::NextHopAction::Specific(addr) => addr.to_string(),
            }),
        communities_add: modifications.communities_add.clone(),
        communities_remove: modifications.communities_remove.clone(),
        extended_communities_add: modifications
            .extended_communities_add
            .iter()
            .map(|ec| ec.as_u64())
            .collect(),
        extended_communities_remove: modifications
            .extended_communities_remove
            .iter()
            .map(|ec| ec.as_u64())
            .collect(),
        large_communities_add: modifications
            .large_communities_add
            .iter()
            .map(ToString::to_string)
            .collect(),
        large_communities_remove: modifications
            .large_communities_remove
            .iter()
            .map(ToString::to_string)
            .collect(),
        as_path_prepend: modifications.prepended_asns(),
    }
}

fn explain_decision_to_proto(decision: ExplainDecision) -> i32 {
    match decision {
        ExplainDecision::Advertise => proto::ExplainDecision::Advertise as i32,
        ExplainDecision::Deny => proto::ExplainDecision::Deny as i32,
        ExplainDecision::NoBestRoute => proto::ExplainDecision::NoBestRoute as i32,
        ExplainDecision::UnsupportedFamily => proto::ExplainDecision::UnsupportedFamily as i32,
    }
}

fn explain_reason_to_proto(reason: rustbgpd_rib::update::ExplainReason) -> proto::ExplainReason {
    proto::ExplainReason {
        code: reason.code.to_string(),
        message: reason.message,
    }
}

fn export_gate_to_proto(step: rustbgpd_rib::update::ExportGateStep) -> proto::ExportGateStep {
    proto::ExportGateStep {
        gate: step.gate.to_string(),
        code: step.code.to_string(),
        detail: step.detail,
        verdict: match step.verdict {
            ExportGateVerdict::Pass => proto::ExportGateVerdict::Pass as i32,
            ExportGateVerdict::Stop => proto::ExportGateVerdict::Stop as i32,
            ExportGateVerdict::NotApplicable => proto::ExportGateVerdict::NotApplicable as i32,
        },
    }
}

fn explain_to_proto(explain: ExplainAdvertisedRoute) -> proto::ExplainAdvertisedRouteResponse {
    // Handles resolve as they were when the RIB built the explanation.
    let peers = &explain.peer_scope;
    let deny_validation = if explain.gates.iter().any(|step| {
        step.gate == "export_policy"
            && step.code == "policy_denied"
            && step.verdict == ExportGateVerdict::Stop
    }) {
        explain.deny_validation
    } else {
        Vec::new()
    };
    proto::ExplainAdvertisedRouteResponse {
        decision: explain_decision_to_proto(explain.decision),
        peer_address: peers.display(explain.peer),
        prefix: explain.prefix.addr_string(),
        prefix_length: u32::from(explain.prefix.prefix_len()),
        next_hop: explain
            .next_hop
            .map_or_else(String::new, |nh| nh.to_string()),
        path_id: explain.path_id,
        add_path_send_max: explain.add_path_send_max,
        route_peer_address: explain
            .route_peer
            .map_or_else(String::new, |peer| peers.display(peer)),
        route_peer_interface: explain
            .route_peer_interface
            .as_deref()
            .unwrap_or_default()
            .to_string(),
        // Echoed from the request by the handler.
        peer_interface: String::new(),
        route_type: explain.route_type.map_or_else(String::new, |route_type| {
            match route_type {
                rustbgpd_policy::RouteType::Local => "local",
                rustbgpd_policy::RouteType::Internal => "internal",
                rustbgpd_policy::RouteType::External => "external",
            }
            .to_string()
        }),
        reasons: explain
            .reasons
            .into_iter()
            .map(explain_reason_to_proto)
            .collect(),
        modifications: Some(explain_modifications_to_proto(&explain.modifications)),
        orr_vantage: explain
            .orr_vantage
            .map_or_else(String::new, |vantage| vantage.to_string()),
        orr_candidates: explain
            .orr_candidates
            .into_iter()
            .map(|candidate| proto::OrrExplainCandidate {
                peer_address: peers.display(candidate.peer),
                peer_interface: candidate
                    .peer_interface
                    .as_deref()
                    .unwrap_or_default()
                    .to_string(),
                path_id: candidate.path_id,
                next_hop: candidate.next_hop.to_string(),
                cost: candidate.cost,
                selected: candidate.selected,
            })
            .collect(),
        gates: explain
            .gates
            .into_iter()
            .map(export_gate_to_proto)
            .collect(),
        prefix_admission: explain.prefix_admission.map(export_gate_to_proto),
        update_group_id: explain.update_group_id,
        already_advertised: explain.already_advertised,
        deny_validation,
        statements: explain
            .statements
            .iter()
            .map(crate::policy_service::statement_step_to_proto)
            .collect(),
        rd: explain.rd.map_or_else(String::new, format_rd),
        // The explained route is the requested source, so it shares the
        // selected route's recorded scope.
        source: explain.source.map(|source| proto::RouteSourceIdentity {
            peer_address: peers.display(source.peer),
            path_id: source.path_id,
            peer_interface: explain
                .route_peer_interface
                .as_deref()
                .unwrap_or_default()
                .to_string(),
        }),
    }
}

fn explain_best_path_to_proto(
    explain: ExplainBestPath,
    next_hop_tracking_enabled: bool,
) -> proto::ExplainBestPathResponse {
    // Handles resolve as they were when the RIB built the explanation.
    let peers = &explain.peer_scope;
    proto::ExplainBestPathResponse {
        prefix: explain.prefix.addr_string(),
        prefix_length: u32::from(explain.prefix.prefix_len()),
        best_route: explain
            .best
            .as_ref()
            .map(|r| scoped_route_to_proto(r, true, peers, next_hop_tracking_enabled)),
        // The step that selected the winner (vs the runner-up). A best
        // route with no eligible competing candidates is the trivial winner:
        // "only_path". Invalid-only input retains candidate diagnostics with
        // no best route and an empty best_reason.
        best_reason: explain.best_reason.map_or_else(
            || {
                if explain.best.is_some() {
                    "only_path".to_string()
                } else {
                    String::new()
                }
            },
            |reason| reason.to_string(),
        ),
        best_reason_detail: explain.best_reason_detail,
        best_aspa_invalid_hop: explain.best_aspa_invalid_hop.map(Into::into),
        candidates: explain
            .candidates
            .into_iter()
            .map(|c| {
                // Candidates never include the winner (filtered in RIB manager).
                proto::BestPathCandidate {
                    route: Some(scoped_route_to_proto(
                        &c.route,
                        false,
                        peers,
                        next_hop_tracking_enabled,
                    )),
                    aspa_invalid_hop: c.aspa_invalid_hop.map(Into::into),
                    vs_best_reason: c.vs_best_reason.to_string(),
                    vs_best_ordering: match c.vs_best_ordering {
                        std::cmp::Ordering::Less => "better".to_string(),
                        std::cmp::Ordering::Equal => "equal".to_string(),
                        std::cmp::Ordering::Greater => "worse".to_string(),
                    },
                    advertised_path_id: c.advertised_path_id,
                    vs_best_detail: c.vs_best_detail,
                    multipath: c.multipath.to_string(),
                }
            })
            .collect(),
        peer_address: explain.peer.map(|p| peers.display(p)).unwrap_or_default(),
        // Echoed from the request by the handler.
        peer_interface: String::new(),
        rank_by_validation: Some(explain.validation_ranking == rustbgpd_rib::ValidationRanking::On),
        add_path_send_max: explain.add_path_send_max,
        orr_vantage: explain
            .orr_vantage
            .map_or_else(String::new, |vantage| vantage.to_string()),
        route_distinguisher: String::new(),
    }
}

/// [`route_to_proto`] for a row of a reply that carries the peer table as
/// of its RIB turn: the source address is the one the row was built with.
fn scoped_route_to_proto(
    route: &Route,
    best: bool,
    peers: &PeerScope,
    report_next_hop: bool,
) -> proto::Route {
    proto::Route {
        peer_address: peers.display(route.peer),
        next_hop_unreachable: report_next_hop.then(|| route.status.next_hop_down()),
        ..route_to_proto(route, best)
    }
}

pub(crate) fn route_to_proto(route: &Route, best: bool) -> proto::Route {
    let mut origin = 0u32;
    let mut as_path = Vec::new();
    // Effective LOCAL_PREF: the attribute value when present, otherwise
    // the default 100 the RIB applies (`Route::local_pref()`), which is
    // what best-path selection actually compares. Wire-level presence is
    // `local_pref_attr` below.
    let mut local_pref = 100u32;
    let mut communities = Vec::new();
    let mut extended_communities = Vec::new();
    let mut large_communities = Vec::new();
    let mut aggregator = None;
    let mut atomic_aggregate = false;

    for attr in route.attributes.iter() {
        if let Some(values) = attr.communities() {
            communities.extend(values);
            continue;
        }
        if let Some(values) = attr.extended_communities() {
            extended_communities.extend(values.iter().map(|c| c.as_u64()));
            continue;
        }
        if let Some(values) = attr.large_communities() {
            large_communities.extend(values.iter().map(ToString::to_string));
            continue;
        }
        match attr {
            PathAttribute::Origin(o) => origin = *o as u32,
            PathAttribute::AsPath(path) => {
                for segment in &path.segments {
                    let asns = match segment {
                        AsPathSegment::AsSequence(a) | AsPathSegment::AsSet(a) => a,
                    };
                    as_path.extend(asns);
                }
            }
            PathAttribute::LocalPref(lp) => local_pref = *lp,
            PathAttribute::Aggregator(a) => {
                aggregator = Some(proto::RouteAggregator {
                    asn: a.asn,
                    router_id: a.router_id.to_string(),
                });
            }
            PathAttribute::AtomicAggregate => atomic_aggregate = true,
            _ => {}
        }
    }

    proto::Route {
        prefix: route.prefix.addr_string(),
        prefix_length: u32::from(route.prefix.prefix_len()),
        next_hop: route.next_hop.to_string(),
        peer_address: route.peer.to_string(),
        peer_interface: route
            .peer_interface()
            .as_deref()
            .unwrap_or_default()
            .to_string(),
        origin,
        as_path,
        local_pref,
        best,
        communities,
        extended_communities,
        large_communities,
        path_id: route.path_id,
        validation_state: route.validation_state.to_string(),
        aspa_state: route.aspa_state.to_string(),
        // GR stale flags, same population as the VPN/labeled/RTC/BGP-LS
        // route entries (LAN-347: unicast was the only family that
        // dropped them on conversion).
        stale: route.is_stale,
        llgr_stale: route.status.is_llgr_stale(),
        // Distinguishes "explicit LOCAL_PREF attribute" from "no
        // attribute" — required for the M35 interop test to assert
        // that the RFC 8326 implicit demotion actually fired on a
        // tagged route (otherwise local_pref=0 is ambiguous between
        // "policy set it" and "no LOCAL_PREF on EBGP wire").
        local_pref_attr: route.local_pref_attr(),
        // MED with presence: `None` means the route carries no MED.
        med_attr: route.med_attr(),
        // RFC 4271 AGGREGATOR / ATOMIC_AGGREGATE, straight from the
        // stored path attributes; an absent attribute stays None / false.
        aggregator,
        atomic_aggregate,
        // Receive wall time recovered from the whole-second monotonic
        // receive stamp. Approximation: `now()` and the stamp's age are two
        // independent clock reads, so a wall-clock step between them skews
        // the recovered epoch by that step, and the stamp's whole-second
        // floor can place it up to one second early. Acceptable for a
        // display timestamp; not re-architected into a stored wall time.
        received_at_epoch_seconds: route
            .received_at
            .approx_wall_time(std::time::SystemTime::now())
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map_or(0, |d| d.as_secs()),
        // Filled from the lease table for locally injected rows.
        injection_owner: String::new(),
        lease_generation: None,
        lease_remaining_ms: None,
        // Known next-hop reachability, only on locally ranked rows.
        next_hop_unreachable: None,
        configured: route.is_configured(),
    }
}

pub(crate) fn route_event_to_proto(event: rustbgpd_rib::RouteEvent) -> proto::RouteEvent {
    let event_type = match event.event_type {
        RouteEventType::Added => proto::RouteEventType::Added,
        RouteEventType::Withdrawn => proto::RouteEventType::Withdrawn,
        RouteEventType::BestChanged => proto::RouteEventType::BestChanged,
        RouteEventType::PolicyFiltered => proto::RouteEventType::PolicyFiltered,
    };

    proto::RouteEvent {
        event_type: event_type.into(),
        prefix: event.prefix.addr_string(),
        prefix_length: u32::from(event.prefix.prefix_len()),
        peer_address: event.peer.map_or_else(String::new, |p| p.to_string()),
        afi_safi: match event.prefix {
            Prefix::V4(_) => proto::AddressFamily::Ipv4Unicast,
            Prefix::V6(_) => proto::AddressFamily::Ipv6Unicast,
        }
        .into(),
        timestamp_unix_ms: event.timestamp_unix_ms,
        previous_peer_address: event
            .previous_peer
            .map_or_else(String::new, |p| p.to_string()),
        path_id: event.path_id,
        event_id: event.event_id,
        target_peer_address: event
            .target_peer
            .map_or_else(String::new, |p| p.to_string()),
        peer_interface: event
            .peer_interface()
            .as_deref()
            .unwrap_or_default()
            .to_string(),
        previous_peer_interface: event
            .previous_peer_interface()
            .as_deref()
            .unwrap_or_default()
            .to_string(),
        target_peer_interface: event
            .target_peer_interface()
            .as_deref()
            .unwrap_or_default()
            .to_string(),
        reason: event.reason,
    }
}

pub(crate) fn route_event_afi_filter(afi_safi: i32) -> Result<Option<Afi>, Status> {
    match afi_safi {
        0 => Ok(None),
        x if x == proto::AddressFamily::Ipv4Unicast as i32 => Ok(Some(Afi::Ipv4)),
        x if x == proto::AddressFamily::Ipv6Unicast as i32 => Ok(Some(Afi::Ipv6)),
        _ => Err(Status::invalid_argument(
            "route event history supports only IPv4/IPv6 unicast families",
        )),
    }
}

#[tonic::async_trait]
impl proto::rib_service_server::RibService for RibService {
    async fn list_received_routes(
        &self,
        request: Request<proto::ListRoutesRequest>,
    ) -> Result<Response<proto::ListRoutesResponse>, Status> {
        let mut req = request.into_inner();
        if let Some(service) = self.in_vrf(req.vrf.take().as_ref())? {
            return service.list_received_routes(Request::new(req)).await;
        }
        validate_unicast_afi_safi(req.afi_safi)?;

        let key = self.optional_roster_neighbor("neighbor_address", &req.neighbor_address)?;
        let peer = self.optional_rib_peer(key.as_ref()).await?;

        let filters = RouteFilters::from_request(&req)?;
        let query_identity = crate::peer_selector::scoped_identity(
            self.route_page_identity(req.afi_safi, &filters, req.live_paging),
            key.as_ref(),
        );
        let scope = RouteQueryScope::Received { peer };
        let page = self
            .query_routes_page(scope, &req, filters, &query_identity)
            .await?;
        if let Some(key) = &key {
            self.require_known_peer_if_empty(key, page.routes.is_empty())
                .await?;
        }
        // Received rows carry their source scope: a scoped selector never
        // returns another interface's routes for the same address.
        if let Some(key) = &key
            && page
                .routes
                .iter()
                .any(|route| route.peer_interface().as_deref() != key.interface.as_deref())
        {
            return Err(Status::not_found(format!("neighbor {key} not found")));
        }
        Ok(Response::new(route_page_to_response(
            &page,
            scope,
            &query_identity,
            false,
            self.injection_leases.as_deref(),
            self.next_hop_tracking_enabled,
        )))
    }

    async fn list_best_routes(
        &self,
        request: Request<proto::ListRoutesRequest>,
    ) -> Result<Response<proto::ListRoutesResponse>, Status> {
        let mut req = request.into_inner();
        if let Some(service) = self.in_vrf(req.vrf.take().as_ref())? {
            return service.list_best_routes(Request::new(req)).await;
        }
        validate_unicast_afi_safi(req.afi_safi)?;
        if !req.neighbor_address.is_empty() {
            return Err(Status::invalid_argument(
                "neighbor_address is not valid for best view",
            ));
        }
        let filters = RouteFilters::from_request(&req)?;
        let query_identity = self.route_page_identity(req.afi_safi, &filters, req.live_paging);
        let scope = RouteQueryScope::Best;
        let page = self
            .query_routes_page(scope, &req, filters, &query_identity)
            .await?;
        Ok(Response::new(route_page_to_response(
            &page,
            scope,
            &query_identity,
            true,
            self.injection_leases.as_deref(),
            self.next_hop_tracking_enabled,
        )))
    }

    async fn list_advertised_routes(
        &self,
        request: Request<proto::ListRoutesRequest>,
    ) -> Result<Response<proto::ListRoutesResponse>, Status> {
        let mut req = request.into_inner();
        if let Some(service) = self.in_vrf(req.vrf.take().as_ref())? {
            return service.list_advertised_routes(Request::new(req)).await;
        }
        validate_unicast_afi_safi(req.afi_safi)?;

        if req.neighbor_address.is_empty() {
            return Err(Status::invalid_argument(
                "neighbor_address is required for advertised routes",
            ));
        }

        let key = self.require_roster_neighbor("neighbor_address", &req.neighbor_address, "")?;
        let peer = self.rib_peer(&key).await?;

        let filters = RouteFilters::from_request(&req)?;
        let query_identity = crate::peer_selector::scoped_identity(
            self.route_page_identity(req.afi_safi, &filters, req.live_paging),
            Some(&key),
        );
        let scope = RouteQueryScope::Advertised { peer };
        let page = self
            .query_routes_page(scope, &req, filters, &query_identity)
            .await?;
        self.require_known_peer_if_empty(&key, page.routes.is_empty())
            .await?;
        Ok(Response::new(route_page_to_response(
            &page,
            scope,
            &query_identity,
            false,
            self.injection_leases.as_deref(),
            self.next_hop_tracking_enabled,
        )))
    }

    async fn explain_advertised_route(
        &self,
        request: Request<proto::ExplainAdvertisedRouteRequest>,
    ) -> Result<Response<proto::ExplainAdvertisedRouteResponse>, Status> {
        let mut req = request.into_inner();
        if let Some(service) = self.in_vrf(req.vrf.take().as_ref())? {
            return service.explain_advertised_route(Request::new(req)).await;
        }
        let roster_pending = self.initial_roster_pending();
        let target = self.require_roster_neighbor("peer_address", &req.peer_address, "")?;
        let peer = self.rib_peer(&target).await?;
        let prefix = parse_prefix_request(&req.prefix, req.prefix_length)?;
        let rd = if req.rd.is_empty() {
            None
        } else {
            Some(parse_rd(&req.rd)?)
        };
        if req.labeled && rd.is_some() {
            return Err(Status::invalid_argument(
                "rd and labeled are mutually exclusive: a route is VPN or labeled-unicast, not both",
            ));
        }
        if req.source.is_some() && (rd.is_some() || req.labeled) {
            return Err(Status::invalid_argument(
                "source is mutually exclusive with rd and labeled",
            ));
        }
        let source_key = req
            .source
            .as_ref()
            .map(|source| {
                self.require_roster_neighbor(
                    "source peer_address",
                    &source.peer_address,
                    &source.peer_interface,
                )
            })
            .transpose()?;
        let source = req
            .source
            .as_ref()
            .zip(self.optional_rib_peer(source_key.as_ref()).await?)
            .map(|(source, peer)| RouteSourceIdentity {
                peer,
                path_id: source.path_id,
            });
        // The handle the query sent: the roster can change during the read.
        let source_peer = source.as_ref().map(|source| source.peer);
        let explain = crate::peer_selector::map_selector_not_found(
            roster_pending,
            self.query_explain_advertised_route(peer, prefix, rd, req.labeled, source)
                .await,
        )?;
        // The explained source route records its scope; a selector naming
        // another interface does not identify it.
        if let Some(key) = &source_key
            && explain.route_peer == source_peer
            && explain.route_peer_interface.as_deref() != key.interface.as_deref()
        {
            return Err(Status::not_found(format!(
                "no path from neighbor {key} with path ID {}",
                req.source.as_ref().map_or(0, |source| source.path_id)
            )));
        }
        let mut response = explain_to_proto(explain);
        response.peer_interface = crate::peer_selector::interface_of(Some(&target));
        // The source echo is the validated selector, also when the ladder
        // stopped before selecting a route (e.g. at an ORF gate).
        if let (Some(source), Some(key)) = (response.source.as_mut(), source_key.as_ref()) {
            source.peer_interface = crate::peer_selector::interface_of(Some(key));
        }
        Ok(Response::new(response))
    }

    async fn list_next_hops(
        &self,
        request: Request<proto::ListNextHopsRequest>,
    ) -> Result<Response<proto::ListNextHopsResponse>, Status> {
        let r = request.into_inner();
        let address = (!r.address.is_empty())
            .then(|| r.address.parse::<IpAddr>())
            .transpose()
            .map_err(|_| Status::invalid_argument("invalid next-hop address"))?;
        let invalid = || Status::invalid_argument("invalid next-hop page token");
        let after = if r.page_token.is_empty() {
            None
        } else {
            type Cursor = ((IpAddr, u32), Option<IpAddr>, bool);
            let (after, filter, unreachable): Cursor = verified_page_token_payload(&r.page_token)
                .and_then(|s| serde_json::from_str(s).ok())
                .ok_or_else(invalid)?;
            if (filter, unreachable) != (address, r.unreachable) {
                return Err(invalid());
            }
            Some(after)
        };
        let mut result = proto::ListNextHopsResponse {
            tracking_enabled: self.next_hop_tracking_enabled,
            ..Default::default()
        };
        if let Some(tx) = &self.next_hops {
            let read = crate::actor_read::rib_read(tx, |reply| NextHopQuery {
                address,
                after,
                reply,
            });
            let mut rows = tokio::time::timeout(crate::actor_read::PEER_MANAGER_READ_TIMEOUT, read)
                .await
                .map_err(|_| Status::deadline_exceeded("next-hop read timed out"))??;
            if rows.len() > HOP_PAGE {
                rows.pop();
                let last = &rows[HOP_PAGE - 1];
                let key = (&last.address, last.table_id.unwrap_or_default());
                result.next_page_token =
                    sign_page_token(&serde_json::json!([key, address, r.unreachable]).to_string());
            }
            if r.unreachable {
                rows.retain(|row| row.state == "unreachable");
            }
            result.entries = rows;
        }
        Ok(Response::new(result))
    }

    async fn explain_best_path(
        &self,
        request: Request<proto::ExplainBestPathRequest>,
    ) -> Result<Response<proto::ExplainBestPathResponse>, Status> {
        let mut req = request.into_inner();
        if let Some(service) = self.in_vrf(req.vrf.take().as_ref())? {
            return service.explain_best_path(Request::new(req)).await;
        }
        let prefix = parse_prefix_request(&req.prefix, req.prefix_length)?;
        let rd = (!req.rd.is_empty())
            .then(|| parse_rd(&req.rd))
            .transpose()?;
        if rd.is_some() && !req.peer_address.is_empty() {
            return Err(Status::invalid_argument(
                "rd and peer_address are mutually exclusive: VPN best-path explain is global",
            ));
        }
        let roster_pending = !req.peer_address.is_empty() && self.initial_roster_pending();
        let not_found = |reason: &str, message| {
            if roster_pending {
                crate::actor_read::roster_pending()
            } else {
                crate::injection_service::status_with_reason(tonic::Code::NotFound, reason, message)
            }
        };
        // A wrong interface can miss in the roster before the RIB sees
        // the request. Keep the diagnostic naming the configured scopes.
        let key = match &self.vrf {
            Some(vrf) if !req.peer_address.is_empty() => {
                crate::peer_selector::neighbor_in_vrf("peer_address", &req.peer_address, "", vrf)
                    .map(Some)
            }
            _ => parse_optional_peer_filter("peer_address", &req.peer_address, self.roster()),
        }
        .map_err(|status| match status.code() {
            tonic::Code::NotFound => {
                not_found(EXPLAIN_PEER_NOT_REGISTERED, status.message().to_owned())
            }
            _ => status,
        })?;
        let peer = self.optional_rib_peer(key.as_ref()).await?;
        let explain = self
            .query_explain_best_path(prefix, peer, rd)
            .await?
            .ok_or_else(|| {
                if rd.is_some() {
                    return not_found(
                        EXPLAIN_NO_PATHS,
                        format!(
                            "no paths for RD {} prefix {}/{}",
                            req.rd, req.prefix, req.prefix_length
                        ),
                    );
                }
                not_found(
                    EXPLAIN_PEER_NOT_REGISTERED,
                    format!("peer {} not registered with this RIB", req.peer_address),
                )
            })?;
        // No candidates in this view. Keep the message older clients match.
        if explain.best.is_none() && explain.candidates.is_empty() {
            return Err(not_found(
                EXPLAIN_NO_PATHS,
                format!(
                    "no paths for prefix {}/{} in any Adj-RIB-In",
                    req.prefix, req.prefix_length
                ),
            ));
        }
        let mut response = explain_best_path_to_proto(explain, self.next_hop_tracking_enabled);
        response.peer_interface = crate::peer_selector::interface_of(key.as_ref());
        response.route_distinguisher = rd.map(format_rd).unwrap_or_default();
        Ok(Response::new(response))
    }

    async fn lookup_best_path(
        &self,
        request: Request<proto::LookupBestPathRequest>,
    ) -> Result<Response<proto::ExplainBestPathResponse>, Status> {
        let mut req = request.into_inner();
        if let Some(service) = self.in_vrf(req.vrf.take().as_ref())? {
            return service.lookup_best_path(Request::new(req)).await;
        }
        let prefix = parse_prefix_request(&req.prefix, req.prefix_length)?;
        let explain = self.query_lookup_best_path(prefix).await?.ok_or_else(|| {
            Status::not_found(format!(
                "no Loc-RIB ancestor for {}/{}",
                req.prefix, req.prefix_length
            ))
        })?;
        Ok(Response::new(explain_best_path_to_proto(
            explain,
            self.next_hop_tracking_enabled,
        )))
    }

    async fn list_blackhole_discards(
        &self,
        _request: Request<proto::ListBlackholeDiscardsRequest>,
    ) -> Result<Response<proto::ListBlackholeDiscardsResponse>, Status> {
        Ok(Response::new(proto::ListBlackholeDiscardsResponse {
            discards: (self.blackhole_discard_snapshot)(),
        }))
    }

    async fn list_fib_routes(
        &self,
        request: Request<proto::ListFibRoutesRequest>,
    ) -> Result<Response<proto::ListFibRoutesResponse>, Status> {
        let req = request.into_inner();
        let scoped = self.in_vrf(req.vrf.as_ref())?;
        let service = scoped.as_ref().unwrap_or(self);
        let snapshot = service.fib_route_snapshot.as_ref().ok_or_else(|| {
            Status::failed_precondition("VRF has no active [[fib_tables]] writer; use rbgp vrf to check the table ID and ip route show table ID")
        })?;
        let key = service.optional_roster_neighbor("peer_address", &req.peer_address)?;
        let filters = FibRouteFilters::from_request_with_peer(&req, key.as_ref())?;
        let page = parse_fib_page_params(&req, &filters).map_err(Status::invalid_argument)?;
        let mut response = snapshot.list(filters, page).await?;
        response.vrf = req.vrf;
        Ok(Response::new(response))
    }

    async fn list_route_events(
        &self,
        request: Request<proto::ListRouteEventsRequest>,
    ) -> Result<Response<proto::ListRouteEventsResponse>, Status> {
        let req = request.into_inner();
        let afi = route_event_afi_filter(req.afi_safi)?;
        let prefix = parse_route_event_prefix_filter(&req.prefix, req.prefix_length, afi)?;
        // Historical scope need not belong to a neighbor in the current roster.
        let key = parse_optional_peer_filter("neighbor_address", &req.neighbor_address, None)?;
        let peer = key.as_ref().map(|key| key.address);
        let peer_interface = key
            .and_then(|key| key.interface)
            .map(std::sync::Arc::<str>::from);

        let events = rib_manager_read(&self.rib_tx, |reply| RibUpdate::QueryRouteEventHistory {
            peer,
            peer_interface,
            afi,
            prefix,
            limit: req.limit as usize,
            reply,
        })
        .await?;
        Ok(Response::new(proto::ListRouteEventsResponse {
            events: events.into_iter().map(route_event_to_proto).collect(),
        }))
    }

    async fn list_flow_spec_routes(
        &self,
        request: Request<proto::ListFlowSpecRequest>,
    ) -> Result<Response<proto::ListFlowSpecResponse>, Status> {
        let req = request.into_inner();
        validate_flowspec_afi_safi(req.afi_safi)?;
        if !req.received_peer_address.is_empty() && !req.advertised_peer_address.is_empty() {
            return Err(Status::invalid_argument(
                "received_peer_address and advertised_peer_address are mutually exclusive",
            ));
        }

        self.list_flow_spec_routes_page(req).await
    }

    async fn list_received_evpn_routes(
        &self,
        request: Request<proto::ListPeerEvpnRoutesRequest>,
    ) -> Result<Response<proto::ListPeerEvpnRoutesResponse>, Status> {
        self.list_peer_evpn_routes(request.into_inner(), false)
            .await
    }

    async fn list_advertised_evpn_routes(
        &self,
        request: Request<proto::ListPeerEvpnRoutesRequest>,
    ) -> Result<Response<proto::ListPeerEvpnRoutesResponse>, Status> {
        self.list_peer_evpn_routes(request.into_inner(), true).await
    }

    async fn explain_evpn_route(
        &self,
        request: Request<proto::ExplainEvpnRouteRequest>,
    ) -> Result<Response<proto::ExplainEvpnRouteResponse>, Status> {
        let request = request.into_inner();
        let selector = request
            .key
            .ok_or_else(|| Status::invalid_argument("EVPN key is required"))?;
        let key = parse_evpn_selector(&selector)?;
        let received_from_key =
            self.optional_roster_neighbor("received_from", &request.received_from)?;
        let advertised_to_key =
            self.optional_roster_neighbor("advertised_to", &request.advertised_to)?;
        let received_from = self.optional_rib_peer(received_from_key.as_ref()).await?;
        let advertised_to = self.optional_rib_peer(advertised_to_key.as_ref()).await?;
        let companion_selector = request.srv6_argument_companion;
        let srv6_argument_companion = companion_selector
            .as_ref()
            .map(parse_evpn_selector)
            .transpose()?;
        if let Some(companion) = srv6_argument_companion {
            if !matches!(key, rustbgpd_wire::EvpnRouteKey::Imet { .. })
                || !matches!(companion, rustbgpd_wire::EvpnRouteKey::EadPerEs { esi, .. } if esi != rustbgpd_wire::EthernetSegmentIdentifier::ZERO)
            {
                return Err(Status::invalid_argument(
                    "SRv6 Argument inspection requires an IMET key and one Ethernet A-D per ES companion with nonzero ESI",
                ));
            }
            if received_from.is_some() && advertised_to.is_some() {
                return Err(Status::invalid_argument(
                    "SRv6 Argument inspection requires one table scope; received_from and advertised_to cannot both be set",
                ));
            }
        }
        let explanation = rib_manager_read(&self.rib_tx, |reply| RibUpdate::ExplainEvpnRoute {
            key,
            received_from,
            advertised_to,
            srv6_argument_companion,
            reply,
        })
        .await?;
        if let Some(key) = &received_from_key {
            self.require_known_peer_if_empty(key, explanation.received.is_none())
                .await?;
        }
        if let Some(key) = &advertised_to_key {
            let advertised = explanation
                .export
                .as_ref()
                .is_some_and(|export| export.advertised.is_some());
            self.require_known_peer_if_empty(key, !advertised).await?;
        }
        Ok(Response::new(explain_evpn_to_proto(
            explanation,
            selector,
            companion_selector,
        )))
    }

    async fn list_vpn_rib_routes(
        &self,
        request: Request<proto::ListVpnRibRoutesRequest>,
    ) -> Result<Response<proto::ListVpnRibRoutesResponse>, Status> {
        let req = request.into_inner();
        let (scope, peer, key) = self
            .family_page_scope(req.view, &req.neighbor_address, &req.source_peer_filter)
            .await?;
        let afi = family_page_afi(
            req.afi_safi,
            proto::AddressFamily::L3vpnIpv4Unicast,
            proto::AddressFamily::L3vpnIpv6Unicast,
        )?;
        let prefix = parse_family_prefix(&req.prefix_filter, req.prefix_filter_length)?;
        let longer = req.longer_prefixes && prefix.is_some();
        let rd = parse_family_rd(&req.rd_filter)?;
        let identity = family_query_identity(
            "vpn",
            &format!("{afi:?}:{peer:?}:{prefix:?}:{longer}:{rd:?}"),
        );
        let identity = crate::peer_selector::scoped_identity(identity, key.as_ref());
        let (page_size, after, expected_version) = family_page_params(
            req.page_size,
            &req.page_token,
            scope,
            &identity,
            parse_vpn_page_key,
        )?;
        let filter = Some(Box::new(move |route: &VpnRibRoute| {
            family_prefix_matches(afi, prefix, longer, family_ip_prefix(route.nlri.prefix))
                && rd.is_none_or(|rd| route.nlri.route_distinguisher == rd)
                && (scope != RouteQueryScope::Best || peer.is_none_or(|peer| route.peer == peer))
        }) as RibRowFilter<VpnRibRoute>);
        let page = rib_manager_read(&self.rib_tx, |reply| RibUpdate::QueryVpnRoutesPage {
            scope,
            filter,
            after,
            expected_version,
            page_size,
            reply,
        })
        .await?
        .map_err(family_page_error)?;
        if scope != RouteQueryScope::Best
            && let Some(key) = &key
        {
            self.require_known_peer_if_empty(key, page.routes.is_empty())
                .await?;
        }
        let next_page_token = if page.has_more {
            page.routes
                .last()
                .map(|r| {
                    encode_family_page_token(
                        scope,
                        &identity,
                        &format!(
                            "{:016x}~{}~{}~{}",
                            u64::from_be_bytes(r.nlri.route_distinguisher.0),
                            r.nlri.prefix,
                            PageSource::in_scope(r.peer, &page.peer_scope),
                            r.path_id
                        ),
                        page.version,
                    )
                })
                .unwrap_or_default()
        } else {
            String::new()
        };
        let report_next_hop = reports_next_hop(scope, self.next_hop_tracking_enabled);
        Ok(Response::new(proto::ListVpnRibRoutesResponse {
            routes: page
                .routes
                .iter()
                .map(|route| vpn_route_to_proto_in(route, &page.peer_scope, report_next_hop))
                .collect(),
            next_page_token,
            total_count: page.total,
            page_version: Some(proto::RoutePageVersion {
                epoch: page.version.epoch,
                generation: page.version.generation,
            }),
        }))
    }

    async fn list_labeled_rib_routes(
        &self,
        request: Request<proto::ListLabeledRibRoutesRequest>,
    ) -> Result<Response<proto::ListLabeledRibRoutesResponse>, Status> {
        let req = request.into_inner();
        let (scope, peer, key) = self
            .family_page_scope(req.view, &req.neighbor_address, &req.source_peer_filter)
            .await?;
        let afi = family_page_afi(
            req.afi_safi,
            proto::AddressFamily::Ipv4LabeledUnicast,
            proto::AddressFamily::Ipv6LabeledUnicast,
        )?;
        let prefix = parse_family_prefix(&req.prefix_filter, req.prefix_filter_length)?;
        let longer = req.longer_prefixes && prefix.is_some();
        let identity =
            family_query_identity("labeled", &format!("{afi:?}:{peer:?}:{prefix:?}:{longer}"));
        let identity = crate::peer_selector::scoped_identity(identity, key.as_ref());
        let (page_size, after, expected_version) = family_page_params(
            req.page_size,
            &req.page_token,
            scope,
            &identity,
            parse_labeled_page_key,
        )?;
        let filter = Some(Box::new(move |route: &LabeledRibRoute| {
            family_prefix_matches(afi, prefix, longer, route.nlri.prefix)
                && (scope != RouteQueryScope::Best || peer.is_none_or(|peer| route.peer == peer))
        }) as RibRowFilter<LabeledRibRoute>);
        let page = rib_manager_read(&self.rib_tx, |reply| RibUpdate::QueryLabeledRoutesPage {
            scope,
            filter,
            after,
            expected_version,
            page_size,
            reply,
        })
        .await?
        .map_err(family_page_error)?;
        if scope != RouteQueryScope::Best
            && let Some(key) = &key
        {
            self.require_known_peer_if_empty(key, page.routes.is_empty())
                .await?;
        }
        let next_page_token = if page.has_more {
            page.routes
                .last()
                .map(|r| {
                    encode_family_page_token(
                        scope,
                        &identity,
                        &format!(
                            "{}~{}~{}",
                            r.nlri.prefix,
                            PageSource::in_scope(r.peer, &page.peer_scope),
                            r.path_id
                        ),
                        page.version,
                    )
                })
                .unwrap_or_default()
        } else {
            String::new()
        };
        Ok(Response::new(proto::ListLabeledRibRoutesResponse {
            routes: page
                .routes
                .iter()
                .map(|route| labeled_route_to_proto_in(route, &page.peer_scope))
                .collect(),
            next_page_token,
            total_count: page.total,
            page_version: Some(proto::RoutePageVersion {
                epoch: page.version.epoch,
                generation: page.version.generation,
            }),
        }))
    }

    async fn list_rtc_rib_routes(
        &self,
        request: Request<proto::ListRtcRibRoutesRequest>,
    ) -> Result<Response<proto::ListRtcRibRoutesResponse>, Status> {
        let req = request.into_inner();
        let (scope, peer, key) = self
            .family_page_scope(req.view, &req.neighbor_address, &req.source_peer_filter)
            .await?;
        if req.afi_safi != proto::AddressFamily::Unspecified as i32
            && req.afi_safi != proto::AddressFamily::Ipv4RtConstrain as i32
        {
            return Err(Status::invalid_argument(
                "unsupported address family for RTC query",
            ));
        }
        let rt = parse_family_route_target(&req.route_target_filter)?;
        let origin = req.origin_as_filter;
        let identity = family_query_identity("rtc", &format!("{peer:?}:{rt:?}:{origin:?}"));
        let identity = crate::peer_selector::scoped_identity(identity, key.as_ref());
        let (page_size, after, expected_version) = family_page_params(
            req.page_size,
            &req.page_token,
            scope,
            &identity,
            parse_rtc_page_key,
        )?;
        let filter = Some(Box::new(move |route: &RtcRibRoute| {
            origin.is_none_or(|origin| route.nlri.origin_as == origin)
                && rt.is_none_or(|rt| {
                    route.nlri.prefix_len == 96 && route.nlri.route_target_bits == rt
                })
                && (scope != RouteQueryScope::Best || peer.is_none_or(|peer| route.peer == peer))
        }) as RibRowFilter<RtcRibRoute>);
        let page = rib_manager_read(&self.rib_tx, |reply| RibUpdate::QueryRtcRoutesPage {
            scope,
            filter,
            after,
            expected_version,
            page_size,
            reply,
        })
        .await?
        .map_err(family_page_error)?;
        if scope != RouteQueryScope::Best
            && let Some(key) = &key
        {
            self.require_known_peer_if_empty(key, page.routes.is_empty())
                .await?;
        }
        let next_page_token = if page.has_more {
            page.routes
                .last()
                .map(|r| {
                    encode_family_page_token(
                        scope,
                        &identity,
                        &format!(
                            "{}~{}~{}~{}~{}",
                            r.nlri.origin_as,
                            r.nlri.route_target_bits,
                            r.nlri.prefix_len,
                            PageSource::in_scope(r.peer, &page.peer_scope),
                            r.path_id
                        ),
                        page.version,
                    )
                })
                .unwrap_or_default()
        } else {
            String::new()
        };
        Ok(Response::new(proto::ListRtcRibRoutesResponse {
            routes: page
                .routes
                .iter()
                .map(|route| rtc_route_to_proto_in(route, &page.peer_scope))
                .collect(),
            next_page_token,
            total_count: page.total,
            page_version: Some(proto::RoutePageVersion {
                epoch: page.version.epoch,
                generation: page.version.generation,
            }),
        }))
    }

    async fn list_bgp_ls_rib_routes(
        &self,
        request: Request<proto::ListBgpLsRibRoutesRequest>,
    ) -> Result<Response<proto::ListBgpLsRibRoutesResponse>, Status> {
        let req = request.into_inner();
        let (scope, peer, key) = self
            .family_page_scope(req.view, &req.neighbor_address, &req.source_peer_filter)
            .await?;
        let family = parse_bgpls_page_family(req.afi_safi)?;
        let nlri_type = req.nlri_type_filter;
        let identity = family_query_identity("bgpls", &format!("{family:?}:{peer:?}:{nlri_type}"));
        let identity = crate::peer_selector::scoped_identity(identity, key.as_ref());
        let (page_size, after, expected_version) = family_page_params_within(
            req.page_size,
            &req.page_token,
            scope,
            &identity,
            BGPLS_PAGE_TOKEN_MAX_LEN,
            parse_bgpls_page_key,
        )?;
        let filter = Some(Box::new(move |route: &BgpLsRibRoute| {
            family.is_none_or(|family| route.family == family)
                && (nlri_type == 0 || u32::from(route.nlri.nlri_type.as_u16()) == nlri_type)
                && (scope != RouteQueryScope::Best || peer.is_none_or(|peer| route.peer == peer))
        }) as RibRowFilter<BgpLsRibRoute>);
        let page = rib_manager_read(&self.rib_tx, |reply| RibUpdate::QueryBgpLsRoutesPage {
            scope,
            filter,
            after,
            expected_version,
            page_size,
            reply,
        })
        .await?
        .map_err(family_page_error)?;
        if scope != RouteQueryScope::Best
            && let Some(key) = &key
        {
            self.require_known_peer_if_empty(key, page.routes.is_empty())
                .await?;
        }
        let next_page_token = if page.has_more {
            page.routes
                .last()
                .map(|r| {
                    encode_family_page_token(
                        scope,
                        &identity,
                        &encode_bgpls_page_key(r, &page.peer_scope),
                        page.version,
                    )
                })
                .unwrap_or_default()
        } else {
            String::new()
        };
        Ok(Response::new(proto::ListBgpLsRibRoutesResponse {
            routes: page
                .routes
                .iter()
                .map(|route| bgpls_route_to_proto_in(route, &page.peer_scope))
                .collect(),
            next_page_token,
            total_count: page.total,
            page_version: Some(proto::RoutePageVersion {
                epoch: page.version.epoch,
                generation: page.version.generation,
            }),
        }))
    }

    async fn list_best_evpn_routes(
        &self,
        request: Request<proto::ListBestEvpnRoutesRequest>,
    ) -> Result<Response<proto::ListBestEvpnRoutesResponse>, Status> {
        let req = request.into_inner();
        let (filter, identity) = self.evpn_loc_filter(&req).await?;
        let scope = RouteQueryScope::Best;
        let (after, expected_version) = if req.page_token.is_empty() {
            (None, None)
        } else {
            let cursor = decode_evpn_page_token(&req.page_token)?;
            if cursor.scope != scope || cursor.query_identity != identity {
                return Err(Status::invalid_argument(
                    "page_token belongs to a different EVPN scope or filters",
                ));
            }
            (Some(cursor.after), Some(cursor.version))
        };
        let page_size = if req.page_size == 0 {
            DEFAULT_ROUTE_PAGE_SIZE
        } else {
            (req.page_size as usize).min(ROUTE_QUERY_MAX_PAGE_SIZE)
        };
        let page = rib_manager_read(&self.rib_tx, |reply| RibUpdate::QueryEvpnRoutesPage {
            scope,
            filter,
            after,
            expected_version,
            page_size,
            reply,
        })
        .await?
        .map_err(family_page_error)?;
        let next_page_token = if page.has_more {
            page.routes
                .last()
                .map(|r| {
                    encode_evpn_page_token(scope, &identity, r, &page.peer_scope, page.version)
                })
                .transpose()?
                .unwrap_or_default()
        } else {
            String::new()
        };
        Ok(Response::new(proto::ListBestEvpnRoutesResponse {
            routes: page
                .routes
                .iter()
                .map(|route| evpn_route_to_proto_in(route, &page.peer_scope))
                .collect(),
            next_page_token,
            total_count: page.total,
            page_version: Some(proto::RoutePageVersion {
                epoch: page.version.epoch,
                generation: page.version.generation,
            }),
        }))
    }

    async fn list_orr_topology_nodes(
        &self,
        request: Request<proto::ListOrrTopologyNodesRequest>,
    ) -> Result<Response<proto::ListOrrTopologyNodesResponse>, Status> {
        let req = request.into_inner();
        let scope = RouteQueryScope::Best;
        let identity = family_query_identity("orr-nodes", "");
        let (page_size, after, expected_version) = family_page_params_within(
            req.page_size,
            &req.page_token,
            scope,
            &identity,
            BGPLS_PAGE_TOKEN_MAX_LEN,
            parse_orr_node_page_key,
        )?;
        let page = rib_manager_read(&self.rib_tx, |reply| RibUpdate::QueryOrrTopologyNodesPage {
            after,
            expected_version,
            page_size,
            reply,
        })
        .await?
        .map_err(family_page_error)?;
        let next_page_token = if page.has_more {
            page.routes
                .last()
                .map(|node| encode_family_page_token(scope, &identity, &node.key_hex, page.version))
                .unwrap_or_default()
        } else {
            String::new()
        };
        Ok(Response::new(proto::ListOrrTopologyNodesResponse {
            nodes: page.routes.iter().map(topology_node_to_proto).collect(),
            next_page_token,
            total_count: page.total,
            page_version: Some(proto::RoutePageVersion {
                epoch: page.version.epoch,
                generation: page.version.generation,
            }),
        }))
    }

    async fn list_orr_topology_links(
        &self,
        request: Request<proto::ListOrrTopologyLinksRequest>,
    ) -> Result<Response<proto::ListOrrTopologyLinksResponse>, Status> {
        let req = request.into_inner();
        let scope = RouteQueryScope::Best;
        let identity = family_query_identity("orr-links", "");
        let (page_size, after, expected_version) = family_page_params_within(
            req.page_size,
            &req.page_token,
            scope,
            &identity,
            BGPLS_PAGE_TOKEN_MAX_LEN,
            parse_orr_link_page_key,
        )?;
        let page = rib_manager_read(&self.rib_tx, |reply| RibUpdate::QueryOrrTopologyLinksPage {
            after,
            expected_version,
            page_size,
            reply,
        })
        .await?
        .map_err(family_page_error)?;
        let next_page_token = if page.has_more {
            page.routes
                .last()
                .map(|link| {
                    encode_family_page_token(
                        scope,
                        &identity,
                        &encode_orr_link_page_key(link),
                        page.version,
                    )
                })
                .unwrap_or_default()
        } else {
            String::new()
        };
        Ok(Response::new(proto::ListOrrTopologyLinksResponse {
            links: page.routes.iter().map(topology_link_to_proto).collect(),
            next_page_token,
            total_count: page.total,
            page_version: Some(proto::RoutePageVersion {
                epoch: page.version.epoch,
                generation: page.version.generation,
            }),
        }))
    }

    async fn list_orr_status(
        &self,
        _request: Request<proto::ListOrrStatusRequest>,
    ) -> Result<Response<proto::ListOrrStatusResponse>, Status> {
        let snapshot = self.query_orr_status().await?;
        Ok(Response::new(proto::ListOrrStatusResponse {
            vantages: snapshot
                .vantages
                .iter()
                .map(orr_vantage_status_to_proto)
                .collect(),
            topology_nodes: snapshot.topology_nodes,
            topology_links: snapshot.topology_links,
            input_diagnostics: Some(proto::OrrInputDiagnostics {
                included_default: snapshot.input_diagnostics.included_default,
                excluded_nondefault: snapshot.input_diagnostics.excluded_nondefault,
                malformed_topology: snapshot.input_diagnostics.malformed_topology,
                malformed_attribute_29: snapshot.input_diagnostics.malformed_attribute_29,
                default_with_ignored_flex_algo: snapshot
                    .input_diagnostics
                    .default_with_ignored_flex_algo,
            }),
        }))
    }

    async fn set_fib_table(
        &self,
        request: Request<proto::SetFibTableRequest>,
    ) -> Result<Response<proto::ListFibTablesResponse>, Status> {
        if let Some(status) = crate::server::read_only_rejection(self.max_tier) {
            return Err(status);
        }
        let table = request.get_ref().table.as_ref();
        set_request_target(
            &request,
            &[
                ("table", &table.map_or("", |table| &table.name)),
                ("table_id", &table.map_or(0, |table| table.table_id)),
            ],
        );
        let principal = ResolvedPrincipal::from_extensions(request.extensions());
        let table = request
            .into_inner()
            .table
            .ok_or_else(|| Status::invalid_argument("set_fib_table: missing table definition"))?;
        dispatch_fib_table_control(
            self.fib_table_control.as_ref(),
            FibTableControlRequest::Set { table, principal },
        )
        .await
    }

    async fn delete_fib_table(
        &self,
        request: Request<proto::DeleteFibTableRequest>,
    ) -> Result<Response<proto::ListFibTablesResponse>, Status> {
        if let Some(status) = crate::server::read_only_rejection(self.max_tier) {
            return Err(status);
        }
        set_request_target(&request, &[("table", &request.get_ref().name)]);
        let principal = ResolvedPrincipal::from_extensions(request.extensions());
        let name = request.into_inner().name;
        if name.trim().is_empty() {
            return Err(Status::invalid_argument(
                "delete_fib_table: table name is required",
            ));
        }
        dispatch_fib_table_control(
            self.fib_table_control.as_ref(),
            FibTableControlRequest::Delete { name, principal },
        )
        .await
    }

    async fn list_fib_tables(
        &self,
        _request: Request<proto::ListFibTablesRequest>,
    ) -> Result<Response<proto::ListFibTablesResponse>, Status> {
        // Read-only: no listener-ceiling gate. The hook reports runtime availability
        // even when the reconciler is not running (configured-but-not-started).
        dispatch_fib_table_control(
            self.fib_table_control.as_ref(),
            FibTableControlRequest::List,
        )
        .await
    }
}

/// Forward a FIB-table CRUD request to the daemon control hook, mapping the
/// hook's typed error to a gRPC `Status`. A missing hook means the daemon was
/// built without FIB-table control (tests / non-gRPC builds).
async fn dispatch_fib_table_control(
    control: Option<&FibTableControlFn>,
    request: FibTableControlRequest,
) -> Result<Response<proto::ListFibTablesResponse>, Status> {
    let control = control.ok_or_else(|| {
        Status::failed_precondition(
            "FIB-table control is unavailable (the FIB reconciler was not started)",
        )
    })?;
    control(request)
        .await
        .map(Response::new)
        .map_err(FibTableControlError::into_status)
}

fn received_flowspec_route_to_proto(
    row: &ReceivedFlowSpecRoute,
) -> proto::ReceivedFlowSpecRouteEntry {
    let validation = match row.validation {
        FlowSpecValidationStatus::Disabled => proto::FlowSpecValidationStatus::Disabled,
        FlowSpecValidationStatus::Pending => proto::FlowSpecValidationStatus::Pending,
        FlowSpecValidationStatus::Local => proto::FlowSpecValidationStatus::Local,
        FlowSpecValidationStatus::Feasible => proto::FlowSpecValidationStatus::Feasible,
        FlowSpecValidationStatus::Infeasible => proto::FlowSpecValidationStatus::Infeasible,
    };
    proto::ReceivedFlowSpecRouteEntry {
        route: Some(flowspec_route_to_proto(&row.route)),
        path_id: row.route.path_id,
        selected: row.selected,
        validation: validation.into(),
        reason: row.reason.unwrap_or_default().into(),
        pending: row.pending,
    }
}

/// A `FlowSpec` rule's match components as the API names them, the same form
/// `AddFlowSpec` and `DeleteFlowSpec` take.
pub(crate) fn flowspec_components_to_proto(
    rule: &rustbgpd_wire::FlowSpecRule,
) -> Vec<proto::FlowSpecComponent> {
    rule.components
        .iter()
        .map(|c| {
            use rustbgpd_wire::FlowSpecComponent as FC;
            match c {
                FC::DestinationPrefix(p) => proto::FlowSpecComponent {
                    r#type: 1,
                    prefix: format_flowspec_prefix(p),
                    value: String::new(),
                    offset: flowspec_prefix_offset(p),
                },
                FC::SourcePrefix(p) => proto::FlowSpecComponent {
                    r#type: 2,
                    prefix: format_flowspec_prefix(p),
                    value: String::new(),
                    offset: flowspec_prefix_offset(p),
                },
                FC::IpProtocol(ops) => proto::FlowSpecComponent {
                    r#type: 3,
                    prefix: String::new(),
                    value: format_numeric_ops(ops),
                    offset: 0,
                },
                FC::Port(ops) => proto::FlowSpecComponent {
                    r#type: 4,
                    prefix: String::new(),
                    value: format_numeric_ops(ops),
                    offset: 0,
                },
                FC::DestinationPort(ops) => proto::FlowSpecComponent {
                    r#type: 5,
                    prefix: String::new(),
                    value: format_numeric_ops(ops),
                    offset: 0,
                },
                FC::SourcePort(ops) => proto::FlowSpecComponent {
                    r#type: 6,
                    prefix: String::new(),
                    value: format_numeric_ops(ops),
                    offset: 0,
                },
                FC::IcmpType(ops) => proto::FlowSpecComponent {
                    r#type: 7,
                    prefix: String::new(),
                    value: format_numeric_ops(ops),
                    offset: 0,
                },
                FC::IcmpCode(ops) => proto::FlowSpecComponent {
                    r#type: 8,
                    prefix: String::new(),
                    value: format_numeric_ops(ops),
                    offset: 0,
                },
                FC::TcpFlags(ops) => proto::FlowSpecComponent {
                    r#type: 9,
                    prefix: String::new(),
                    value: format_bitmask_ops(ops),
                    offset: 0,
                },
                FC::PacketLength(ops) => proto::FlowSpecComponent {
                    r#type: 10,
                    prefix: String::new(),
                    value: format_numeric_ops(ops),
                    offset: 0,
                },
                FC::Dscp(ops) => proto::FlowSpecComponent {
                    r#type: 11,
                    prefix: String::new(),
                    value: format_numeric_ops(ops),
                    offset: 0,
                },
                FC::Fragment(ops) => proto::FlowSpecComponent {
                    r#type: 12,
                    prefix: String::new(),
                    value: format_bitmask_ops(ops),
                    offset: 0,
                },
                FC::FlowLabel(ops) => proto::FlowSpecComponent {
                    r#type: 13,
                    prefix: String::new(),
                    value: format_numeric_ops(ops),
                    offset: 0,
                },
                // Non-exhaustive: component types this build does not model
                // surface as type 0 with empty fields.
                _ => proto::FlowSpecComponent {
                    r#type: 0,
                    prefix: String::new(),
                    value: String::new(),
                    offset: 0,
                },
            }
        })
        .collect()
}

fn flowspec_actions_to_proto(attributes: &[PathAttribute]) -> Vec<proto::FlowSpecAction> {
    // Extract FlowSpec actions from extended communities
    let mut actions: Vec<proto::FlowSpecAction> = attributes
        .iter()
        .filter_map(PathAttribute::extended_communities)
        .flatten()
        .filter_map(|ec| {
            use rustbgpd_wire::flowspec::FlowSpecAction as FA;
            let redirect = |route_target| {
                proto::flow_spec_action::Action::Redirect(proto::FlowSpecRedirect { route_target })
            };
            let action = ec.as_flowspec_action()?;
            let inner = match action {
                FA::TrafficRateBytes { rate, .. } => {
                    proto::flow_spec_action::Action::TrafficRate(proto::FlowSpecTrafficRate {
                        rate,
                    })
                }
                FA::TrafficAction { sample, terminal } => {
                    proto::flow_spec_action::Action::TrafficAction(proto::FlowSpecTrafficAction {
                        sample,
                        terminal,
                    })
                }
                FA::TrafficMarking { dscp } => {
                    proto::flow_spec_action::Action::TrafficMarking(proto::FlowSpecTrafficMarking {
                        dscp: u32::from(dscp),
                    })
                }
                FA::TrafficRatePackets { rate, .. } => {
                    proto::flow_spec_action::Action::TrafficRatePackets(
                        proto::FlowSpecTrafficRatePackets { rate },
                    )
                }
                FA::Redirect2Octet { asn, value } => redirect(format!("{asn}:{value}")),
                FA::RedirectIpv4 { addr, value } => redirect(format!("{addr}:{value}")),
                // RFC 5396 asdot keeps a 16-bit ASN in the 4-octet form apart
                // from the 2-octet form when the string is sent back.
                FA::Redirect4Octet { asn, value } if u16::try_from(asn).is_ok() => {
                    redirect(format!("0.{asn}:{value}"))
                }
                FA::Redirect4Octet { asn, value } => redirect(format!("{asn}:{value}")),
                FA::RedirectToIp { addr, copy } => {
                    proto::flow_spec_action::Action::RedirectIp(proto::FlowSpecRedirectIp {
                        address: addr.to_string(),
                        copy,
                    })
                }
                _ => return None,
            };
            Some(proto::FlowSpecAction {
                action: Some(inner),
            })
        })
        .collect();
    actions.extend(
        attributes
            .iter()
            .filter_map(PathAttribute::ipv6_extended_communities)
            .flatten()
            .filter_map(|community| {
                let (addr, copy) = community.as_flowspec_redirect_to_ip()?;
                Some(proto::FlowSpecAction {
                    action: Some(proto::flow_spec_action::Action::RedirectIp(
                        proto::FlowSpecRedirectIp {
                            address: addr.to_string(),
                            copy,
                        },
                    )),
                })
            }),
    );

    actions
}

fn flowspec_scope_rt_to_proto(community: rustbgpd_wire::ExtendedCommunity) -> Option<String> {
    if !crate::injection_service::is_flowspec_scope_rt(community) {
        return None;
    }
    let (admin, value) = community.route_target()?;
    Some(match community.type_byte() {
        0x01 => format!("{}:{value}", Ipv4Addr::from(admin)),
        0x02 if u16::try_from(admin).is_ok() => format!("0.{admin}:{value}"),
        _ => format!("{admin}:{value}"),
    })
}

pub(crate) fn flowspec_route_to_proto(route: &FlowSpecRoute) -> proto::FlowSpecRouteEntry {
    let mut as_path = Vec::new();
    let mut communities = Vec::new();
    let mut extended_communities = Vec::new();
    let mut ipv6_extended_communities = Vec::new();
    let mut route_targets = Vec::new();

    for attr in route.attributes.iter() {
        if let Some(values) = attr.communities() {
            communities.extend(values);
            continue;
        }
        if let Some(values) = attr.extended_communities() {
            extended_communities.extend(values.iter().map(|c| c.as_u64()));
            if route.rd.is_some() {
                route_targets.extend(
                    values
                        .iter()
                        .copied()
                        .filter_map(flowspec_scope_rt_to_proto),
                );
            }
            continue;
        }
        if let Some(values) = attr.ipv6_extended_communities() {
            ipv6_extended_communities.extend(values.iter().map(|value| value.as_bytes().to_vec()));
            continue;
        }
        if let PathAttribute::AsPath(path) = attr {
            for segment in &path.segments {
                let asns = match segment {
                    AsPathSegment::AsSequence(a) | AsPathSegment::AsSet(a) => a,
                };
                as_path.extend(asns);
            }
        }
    }

    let components = flowspec_components_to_proto(&route.rule);

    let actions = flowspec_actions_to_proto(&route.attributes);

    // FlowSpec routes never carry AFI L2VPN; map any unexpected variant
    // to UNSPECIFIED rather than panicking inside the async gRPC handler
    // (an `unreachable!` here would abort the task and drop the
    // connection, masking an upstream invariant violation as a transport
    // error). Debug builds still surface the bug via debug_assert.
    debug_assert!(
        !matches!(route.afi, Afi::L2Vpn),
        "FlowSpec route with AFI L2VPN — upstream invariant violation"
    );
    let afi_safi = match (route.afi, route.rd) {
        (Afi::Ipv4, Some(_)) => proto::AddressFamily::L3vpnIpv4Flowspec,
        (Afi::Ipv6, Some(_)) => proto::AddressFamily::L3vpnIpv6Flowspec,
        (Afi::Ipv4, None) => proto::AddressFamily::Ipv4Flowspec,
        (Afi::Ipv6, None) => proto::AddressFamily::Ipv6Flowspec,
        _ => proto::AddressFamily::Unspecified,
    };

    proto::FlowSpecRouteEntry {
        components,
        actions,
        peer_address: route.peer.to_string(),
        peer_interface: interface_text(route.peer.interface().as_deref()),
        afi_safi: afi_safi.into(),
        as_path,
        communities,
        extended_communities,
        ipv6_extended_communities,
        injection_owner: String::new(),
        lease_generation: None,
        lease_remaining_ms: None,
        admission_revision: None,
        rd: route.rd.map_or_else(String::new, format_rd),
        route_targets,
        stale: route.is_stale,
        llgr_stale: route.is_llgr_stale,
    }
}

fn bgpls_family_to_proto(family: BgpLsFamily) -> proto::AddressFamily {
    match family {
        BgpLsFamily::LinkState => proto::AddressFamily::BgpLs,
        BgpLsFamily::LinkStateVpn => proto::AddressFamily::BgpLsVpn,
    }
}

fn bgpls_family_label(family: BgpLsFamily) -> &'static str {
    match family {
        BgpLsFamily::LinkState => "linkstate",
        BgpLsFamily::LinkStateVpn => "linkstate_vpn",
    }
}

fn bgpls_nlri_type_name(nlri_type: BgpLsNlriType) -> String {
    match nlri_type {
        BgpLsNlriType::Node => "node".to_string(),
        BgpLsNlriType::Link => "link".to_string(),
        BgpLsNlriType::Ipv4TopologyPrefix => "ipv4_topology_prefix".to_string(),
        BgpLsNlriType::Ipv6TopologyPrefix => "ipv6_topology_prefix".to_string(),
        BgpLsNlriType::Unknown(value) => format!("unknown_{value}"),
        // Non-exhaustive: NLRI types this build does not model.
        _ => "unmodeled".to_string(),
    }
}

pub(crate) fn bgpls_route_to_proto(route: &BgpLsRibRoute) -> proto::BgpLsRouteEntry {
    let mut as_path = Vec::new();
    let mut communities = Vec::new();
    let mut extended_communities = Vec::new();
    let mut bgp_ls_attribute = Vec::new();

    for attr in route.attributes.iter() {
        if let Some(values) = attr.communities() {
            communities.extend(values);
            continue;
        }
        if let Some(values) = attr.extended_communities() {
            extended_communities.extend(values.iter().map(|ec| ec.as_u64()));
            continue;
        }
        match attr {
            PathAttribute::AsPath(path) => {
                for segment in &path.segments {
                    let asns = match segment {
                        AsPathSegment::AsSequence(a) | AsPathSegment::AsSet(a) => a,
                    };
                    as_path.extend(asns);
                }
            }
            PathAttribute::Unknown(raw) if raw.type_code == 29 => {
                bgp_ls_attribute = raw.data.to_vec();
            }
            _ => {}
        }
    }

    proto::BgpLsRouteEntry {
        afi_safi: bgpls_family_to_proto(route.family) as i32,
        family: bgpls_family_label(route.family).to_string(),
        nlri_type: u32::from(route.nlri.nlri_type.as_u16()),
        nlri_type_name: bgpls_nlri_type_name(route.nlri.nlri_type),
        route_distinguisher: route
            .nlri
            .route_distinguisher
            .map_or_else(Vec::new, |rd| rd.to_vec()),
        payload: route.nlri.payload.to_vec(),
        raw_descriptor: route
            .nlri
            .descriptor_bytes()
            .map_or_else(Vec::new, ToOwned::to_owned),
        next_hop: route.next_hop.to_string(),
        peer_address: route.peer.to_string(),
        peer_interface: interface_text(route.peer.interface().as_deref()),
        as_path,
        communities,
        extended_communities,
        stale: route.is_stale,
        llgr_stale: route.is_llgr_stale,
        path_id: route.path_id,
        bgp_ls_attribute,
    }
}

fn vpn_family_label(route: &VpnRibRoute) -> &'static str {
    match route.family() {
        rustbgpd_wire::VpnAddressFamily::V4 => "l3vpn_ipv4_unicast",
        rustbgpd_wire::VpnAddressFamily::V6 => "l3vpn_ipv6_unicast",
    }
}

/// Restore only a Function wholly determined by this route (RFC 9252 section 4).
fn reconstruct_srv6_sid(
    sid: &rustbgpd_wire::Srv6SidInformation,
    label: Option<(u32, u8)>,
) -> Option<String> {
    let (label, width) = label?;
    let [structure] = sid.structures.as_slice() else {
        return None;
    };
    let locator =
        u16::from(structure.locator_block_length) + u16::from(structure.locator_node_length);
    let function_end = locator + u16::from(structure.function_length);
    let offset = u16::from(structure.transposition_offset);
    let length = u16::from(structure.transposition_length);
    // Argument composition can need another route and its SID Structure
    // (RFC 9819 section 3.3); this inspection view has no such association.
    if structure.argument_length != 0
        || function_end > 128
        || length == 0
        || length > u16::from(width)
        || offset < locator
        || offset + length > function_end
        || label >= (1_u32 << width)
    {
        return None;
    }
    let shift = 128 - offset - length;
    let mask = (u128::MAX >> (128 - length)) << shift;
    let advertised = u128::from(sid.sid_value);
    if advertised & mask != 0 {
        return None;
    }
    // Verified errata 7652/7817: high-order label bits, with equality allowed
    // at the end of the SID Structure and Function.
    let function = u128::from(label >> (u16::from(width) - length));
    Some(std::net::Ipv6Addr::from(advertised | (function << shift)).to_string())
}

fn prefix_sid_to_proto(
    attributes: &[PathAttribute],
    l3_label: Option<(u32, u8)>,
    l2_label: Option<(u32, u8)>,
) -> Option<Box<proto::PrefixSidView>> {
    let raw = attributes.iter().find_map(PathAttribute::prefix_sid)?;
    let mut view = proto::PrefixSidView {
        raw_value: raw.data.to_vec(),
        flags: u32::from(raw.flags),
        ..Default::default()
    };
    match rustbgpd_wire::decode_prefix_sid_services(&raw.data) {
        Ok(services) => {
            view.services = services
                .into_iter()
                .map(|service| proto::Srv6Service {
                    tlv_type: u32::from(service.tlv_type),
                    sids: service
                        .sids
                        .into_iter()
                        .map(|sid| proto::Srv6SidInformation {
                            reconstructed_sid: reconstruct_srv6_sid(
                                &sid,
                                match service.tlv_type {
                                    5 => l3_label,
                                    6 => l2_label,
                                    _ => None,
                                },
                            ),
                            sid_value: sid.sid_value.to_string(),
                            endpoint_behavior: u32::from(sid.endpoint_behavior),
                            flags: u32::from(sid.flags),
                            structures: sid
                                .structures
                                .into_iter()
                                .map(|structure| proto::Srv6SidStructure {
                                    locator_block_length: u32::from(structure.locator_block_length),
                                    locator_node_length: u32::from(structure.locator_node_length),
                                    function_length: u32::from(structure.function_length),
                                    argument_length: u32::from(structure.argument_length),
                                    transposition_length: u32::from(structure.transposition_length),
                                    transposition_offset: u32::from(structure.transposition_offset),
                                })
                                .collect(),
                        })
                        .collect(),
                })
                .collect();
        }
        Err(error) => view.decode_error = error.to_string(),
    }
    Some(Box::new(view))
}

/// Family row converters for a page row, with the source address and
/// interface recorded in the page's RIB turn rather than resolved now.
fn vpn_route_to_proto_in(
    route: &VpnRibRoute,
    peers: &PeerScope,
    report_next_hop: bool,
) -> proto::VpnRouteEntry {
    proto::VpnRouteEntry {
        peer_address: peers.display(route.peer),
        peer_interface: peer_interface_in(route.peer, peers),
        next_hop_unreachable: report_next_hop.then(|| route.status.next_hop_down()),
        ..vpn_route_to_proto(route)
    }
}

fn labeled_route_to_proto_in(
    route: &LabeledRibRoute,
    peers: &PeerScope,
) -> proto::LabeledRouteEntry {
    proto::LabeledRouteEntry {
        peer_address: peers.display(route.peer),
        peer_interface: peer_interface_in(route.peer, peers),
        ..labeled_route_to_proto(route)
    }
}

fn rtc_route_to_proto_in(route: &RtcRibRoute, peers: &PeerScope) -> proto::RtcRouteEntry {
    proto::RtcRouteEntry {
        peer_address: peers.display(route.peer),
        peer_interface: peer_interface_in(route.peer, peers),
        ..rtc_route_to_proto(route)
    }
}

fn bgpls_route_to_proto_in(route: &BgpLsRibRoute, peers: &PeerScope) -> proto::BgpLsRouteEntry {
    proto::BgpLsRouteEntry {
        peer_address: peers.display(route.peer),
        peer_interface: peer_interface_in(route.peer, peers),
        ..bgpls_route_to_proto(route)
    }
}

fn flowspec_route_to_proto_in(
    route: &FlowSpecRoute,
    peers: &PeerScope,
) -> proto::FlowSpecRouteEntry {
    proto::FlowSpecRouteEntry {
        peer_address: peers.display(route.peer),
        peer_interface: peer_interface_in(route.peer, peers),
        ..flowspec_route_to_proto(route)
    }
}

fn received_flowspec_route_to_proto_in(
    row: &ReceivedFlowSpecRoute,
    peers: &PeerScope,
) -> proto::ReceivedFlowSpecRouteEntry {
    let mut out = received_flowspec_route_to_proto(row);
    if let Some(route) = out.route.as_mut() {
        route.peer_address = peers.display(row.route.peer);
        route.peer_interface = peer_interface_in(row.route.peer, peers);
    }
    out
}

/// The interface of a scoped neighbor as of `peers`; empty for a numbered one.
fn peer_interface_in(peer: PeerId, peers: &PeerScope) -> String {
    let endpoint = peers.endpoint(peer);
    interface_text(endpoint.and_then(|endpoint| endpoint.interface).as_deref())
}

fn interface_text(interface: Option<&str>) -> String {
    interface.unwrap_or_default().to_string()
}

fn evpn_route_to_proto_in(route: &EvpnRibRoute, peers: &PeerScope) -> proto::EvpnRouteEntry {
    proto::EvpnRouteEntry {
        peer_address: peers.display(route.peer),
        peer_interface: peer_interface_in(route.peer, peers),
        ..evpn_route_to_proto(route)
    }
}

pub(crate) fn vpn_route_to_proto(route: &VpnRibRoute) -> proto::VpnRouteEntry {
    let mut as_path = Vec::new();
    let mut communities = Vec::new();
    let mut extended_communities = Vec::new();

    for attr in route.attributes.iter() {
        if let Some(values) = attr.communities() {
            communities.extend(values.iter().map(|c| format!("{}:{}", c >> 16, c & 0xFFFF)));
            continue;
        }
        if let Some(values) = attr.extended_communities() {
            extended_communities.extend(
                values
                    .iter()
                    .map(|ec| rustbgpd_policy::extcomm::format(ec.as_u64())),
            );
            continue;
        }
        if let PathAttribute::AsPath(path) = attr {
            for segment in &path.segments {
                let asns = match segment {
                    AsPathSegment::AsSequence(a) | AsPathSegment::AsSet(a) => a,
                };
                as_path.extend(asns);
            }
        }
    }

    proto::VpnRouteEntry {
        afi_safi: vpn_family_label(route).to_string(),
        route_distinguisher: route.nlri.route_distinguisher.0.to_vec(),
        route_distinguisher_str: format_rd(route.nlri.route_distinguisher),
        prefix: route.nlri.prefix.to_string(),
        labels: route.nlri.labels.iter().map(|l| l.label).collect(),
        next_hop: route.next_hop.to_string(),
        peer_address: route.peer.to_string(),
        peer_interface: interface_text(route.peer.interface().as_deref()),
        as_path,
        communities,
        extended_communities,
        stale: route.is_stale,
        llgr_stale: route.status.is_llgr_stale(),
        path_id: route.path_id,
        prefix_sid: prefix_sid_to_proto(
            &route.attributes,
            match route.nlri.labels.as_slice() {
                [label] => Some((label.label, 20)),
                _ => None,
            },
            None,
        ),
        next_hop_unreachable: None,
    }
}

fn labeled_family_label(route: &LabeledRibRoute) -> &'static str {
    match route.nlri.family() {
        rustbgpd_wire::LabeledAddressFamily::V4 => "ipv4_labeled_unicast",
        rustbgpd_wire::LabeledAddressFamily::V6 => "ipv6_labeled_unicast",
    }
}

pub(crate) fn labeled_route_to_proto(route: &LabeledRibRoute) -> proto::LabeledRouteEntry {
    let mut as_path = Vec::new();
    let mut communities = Vec::new();
    let mut extended_communities = Vec::new();

    for attr in route.attributes.iter() {
        if let Some(values) = attr.communities() {
            communities.extend(values.iter().map(|c| format!("{}:{}", c >> 16, c & 0xFFFF)));
            continue;
        }
        if let Some(values) = attr.extended_communities() {
            extended_communities.extend(
                values
                    .iter()
                    .map(|ec| rustbgpd_policy::extcomm::format(ec.as_u64())),
            );
            continue;
        }
        if let PathAttribute::AsPath(path) = attr {
            for segment in &path.segments {
                let asns = match segment {
                    AsPathSegment::AsSequence(a) | AsPathSegment::AsSet(a) => a,
                };
                as_path.extend(asns);
            }
        }
    }

    proto::LabeledRouteEntry {
        afi_safi: labeled_family_label(route).to_string(),
        prefix: route.nlri.prefix.to_string(),
        labels: route.nlri.labels.iter().map(|l| l.label).collect(),
        next_hop: route.next_hop.to_string(),
        peer_address: route.peer.to_string(),
        peer_interface: interface_text(route.peer.interface().as_deref()),
        as_path,
        communities,
        extended_communities,
        stale: route.is_stale,
        llgr_stale: route.is_llgr_stale,
        path_id: route.path_id,
    }
}

pub(crate) fn rtc_route_to_proto(route: &RtcRibRoute) -> proto::RtcRouteEntry {
    let mut as_path = Vec::new();
    let mut communities = Vec::new();

    for attr in route.attributes.iter() {
        if let Some(values) = attr.communities() {
            communities.extend(values.iter().map(|c| format!("{}:{}", c >> 16, c & 0xFFFF)));
            continue;
        }
        if let PathAttribute::AsPath(path) = attr {
            for segment in &path.segments {
                let asns = match segment {
                    AsPathSegment::AsSequence(a) | AsPathSegment::AsSet(a) => a,
                };
                as_path.extend(asns);
            }
        }
    }

    let route_target = if route.nlri.is_default() {
        String::new()
    } else {
        rustbgpd_policy::extcomm::format(route.nlri.route_target_bits)
    };

    proto::RtcRouteEntry {
        is_default: route.nlri.is_default(),
        origin_as: route.nlri.origin_as,
        route_target,
        prefix_len: u32::from(route.nlri.prefix_len),
        next_hop: route.next_hop.to_string(),
        peer_address: route.peer.to_string(),
        peer_interface: interface_text(route.peer.interface().as_deref()),
        as_path,
        communities,
        stale: route.is_stale,
        llgr_stale: route.is_llgr_stale,
        path_id: route.path_id,
    }
}

pub(crate) fn topology_node_to_proto(node: &OrrNodeSnapshot) -> proto::TopologyNodeEntry {
    proto::TopologyNodeEntry {
        key: node.key_hex.clone(),
        asn: node.asn.unwrap_or(0),
        bgp_ls_id: node.bgp_ls_id.unwrap_or(0),
        router_id: node.router_id_hex.clone(),
        link_count: node.link_count,
    }
}

pub(crate) fn orr_vantage_status_to_proto(
    status: &OrrVantageStatus,
) -> proto::OrrVantageStatusEntry {
    proto::OrrVantageStatusEntry {
        vantage: status.vantage.to_string(),
        resolved: status.resolved,
        node_key: status.node_key_hex.clone(),
        asn: status.asn.unwrap_or(0),
        bgp_ls_id: status.bgp_ls_id.unwrap_or(0),
        router_id: status.router_id_hex.clone(),
        reachable_nodes: status.reachable_nodes,
        peers: status.peers.iter().map(ToString::to_string).collect(),
    }
}

pub(crate) fn topology_link_to_proto(link: &OrrLinkSnapshot) -> proto::TopologyLinkEntry {
    proto::TopologyLinkEntry {
        local_key: link.local_key_hex.clone(),
        local_router_id: link.local_router_id_hex.clone(),
        remote_key: link.remote_key_hex.clone(),
        remote_router_id: link.remote_router_id_hex.clone(),
        cost: link.cost,
        addresses: link.addresses.clone(),
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "EVPN route conversion keeps per-route-type field mapping in one audited place"
)]
pub(crate) fn evpn_route_to_proto(route: &EvpnRibRoute) -> proto::EvpnRouteEntry {
    let mut as_path = Vec::new();
    let mut communities = Vec::new();
    let mut extended_communities = Vec::new();
    let mut tunnel_type = 0u32;

    for attr in route.attributes.iter() {
        if let Some(values) = attr.communities() {
            communities.extend(values);
            continue;
        }
        if let Some(values) = attr.extended_communities() {
            for ec in values {
                extended_communities.push(ec.as_u64());
                if let Some(tt) = ec.as_bgp_encapsulation() {
                    tunnel_type = u32::from(tt);
                }
            }
            continue;
        }
        if let PathAttribute::AsPath(path) = attr {
            for segment in &path.segments {
                let asns = match segment {
                    AsPathSegment::AsSequence(a) | AsPathSegment::AsSet(a) => a,
                };
                as_path.extend(asns);
            }
        }
    }

    let (rd, esi, ethernet_tag, mac, ip, prefix, gateway, label, label2) = match &route.route {
        EvpnRoute::EadPerEs(e) => (
            format_rd(e.rd),
            e.esi.to_string(),
            e.ethernet_tag.to_string(),
            String::new(),
            String::new(),
            String::new(),
            String::new(),
            e.label.value(),
            0,
        ),
        EvpnRoute::EadPerEvi(e) => (
            format_rd(e.rd),
            e.esi.to_string(),
            e.ethernet_tag.to_string(),
            String::new(),
            String::new(),
            String::new(),
            String::new(),
            e.label.value(),
            0,
        ),
        EvpnRoute::MacIp(e) => (
            format_rd(e.rd),
            e.esi.to_string(),
            e.ethernet_tag.to_string(),
            e.mac.to_string(),
            e.ip.map(|ip| ip.to_string()).unwrap_or_default(),
            String::new(),
            String::new(),
            e.label1.value(),
            e.label2.map_or(0, |l| l.value()),
        ),
        EvpnRoute::Imet(e) => (
            format_rd(e.rd),
            String::new(),
            e.ethernet_tag.to_string(),
            String::new(),
            e.originator_ip.to_string(),
            String::new(),
            String::new(),
            0,
            0,
        ),
        EvpnRoute::Es(e) => (
            format_rd(e.rd),
            e.esi.to_string(),
            String::new(),
            String::new(),
            e.originator_ip.to_string(),
            String::new(),
            String::new(),
            0,
            0,
        ),
        EvpnRoute::IpPrefix(e) => (
            format_rd(e.rd),
            e.esi.to_string(),
            e.ethernet_tag.to_string(),
            String::new(),
            String::new(),
            e.prefix.to_string(),
            e.gateway.to_string(),
            e.label.value(),
            0,
        ),
        EvpnRoute::Smet(e) => (
            format_rd(e.rd),
            String::new(),
            e.ethernet_tag.to_string(),
            String::new(),
            String::new(),
            String::new(),
            String::new(),
            0,
            0,
        ),
        // Non-exhaustive: route types this build does not model render with
        // empty fields; the numeric route type is still reported alongside.
        _ => (
            String::new(),
            String::new(),
            String::new(),
            String::new(),
            String::new(),
            String::new(),
            String::new(),
            0,
            0,
        ),
    };

    proto::EvpnRouteEntry {
        route_type: u32::from(route.route_type()),
        rd,
        esi,
        ethernet_tag,
        mac,
        ip,
        prefix,
        gateway,
        label,
        label2,
        next_hop: route.next_hop.to_string(),
        peer_address: route.peer.to_string(),
        peer_interface: interface_text(route.peer.interface().as_deref()),
        as_path,
        communities,
        extended_communities,
        tunnel_type,
        smet: match &route.route {
            EvpnRoute::Smet(smet) => Some(Box::new(proto::EvpnSmetView {
                source: Some(smet_address_to_proto(smet.source_ip)),
                group: Some(smet_address_to_proto(smet.group_ip)),
                originator_ip: smet.originator_ip.to_string(),
                flags: u32::from(smet.flags),
            })),
            _ => None,
        },
        prefix_sid: prefix_sid_to_proto(
            &route.attributes,
            match &route.route {
                EvpnRoute::MacIp(mac) if mac.ip.is_some() => mac.label2.map(|l| (l.value(), 24)),
                EvpnRoute::IpPrefix(prefix) => Some((prefix.label.value(), 24)),
                _ => None,
            },
            match &route.route {
                EvpnRoute::EadPerEvi(ead) => Some((ead.label.value(), 24)),
                EvpnRoute::MacIp(mac) => Some((mac.label1.value(), 24)),
                EvpnRoute::Imet(_) => {
                    let mut tunnels = route
                        .attributes
                        .iter()
                        .filter_map(PathAttribute::pmsi_tunnel);
                    tunnels
                        .next()
                        .filter(|_| tunnels.next().is_none())
                        .and_then(|pmsi| {
                            let width = pmsi.tunnel_type.evpn_srv6_function_bits()?;
                            // PMSI stores 24 bits; P2MP uses only the high 20.
                            Some((pmsi.mpls_label >> (24 - width), width))
                        })
                }
                _ => None,
            },
        ),
        stale: route.is_stale,
        llgr_stale: route.is_llgr_stale,
    }
}

fn format_flowspec_prefix(p: &rustbgpd_wire::FlowSpecPrefix) -> String {
    match p {
        rustbgpd_wire::FlowSpecPrefix::V4(v4) => format!("{}/{}", v4.addr, v4.len),
        rustbgpd_wire::FlowSpecPrefix::V6(v6) => {
            format!("{}/{}", v6.prefix.addr, v6.prefix.len)
        }
    }
}

fn flowspec_prefix_offset(p: &rustbgpd_wire::FlowSpecPrefix) -> u32 {
    match p {
        rustbgpd_wire::FlowSpecPrefix::V4(_) => 0,
        rustbgpd_wire::FlowSpecPrefix::V6(v6) => u32::from(v6.offset),
    }
}

/// Numeric operators in the syntax `parse_numeric_value` accepts, so a listed
/// component can be passed back unchanged; only the all-clear operator,
/// which the injection API cannot create, has no input form.
pub(crate) fn format_numeric_ops(ops: &[rustbgpd_wire::NumericMatch]) -> String {
    use std::fmt::Write;
    let mut rendered = String::new();
    for (idx, o) in ops.iter().enumerate() {
        if idx > 0 {
            if o.and_bit {
                rendered.push_str(" & ");
            } else {
                rendered.push_str(", ");
            }
        }
        let cmp = match (o.lt, o.gt, o.eq) {
            (false, false, true) => "==",
            (true, false, false) => "<",
            (false, true, false) => ">",
            (true, false, true) => "<=",
            (false, true, true) => ">=",
            (true, true, false) => "!=",
            (true, true, true) => "<>=",
            (false, false, false) => "?",
        };
        let _ = write!(rendered, "{cmp}{}", o.value);
    }
    rendered
}

fn format_bitmask_ops(ops: &[rustbgpd_wire::BitmaskMatch]) -> String {
    use std::fmt::Write;
    let mut rendered = String::new();
    for (idx, o) in ops.iter().enumerate() {
        if idx > 0 {
            if o.and_bit {
                rendered.push_str(" & ");
            } else {
                rendered.push_str(", ");
            }
        }
        if o.not_bit {
            rendered.push('!');
        }
        let _ = write!(rendered, "0x{:04x}", o.value);
        rendered.push_str(if o.match_bit { "/match" } else { "/any" });
    }
    rendered
}

#[cfg(test)]
fn test_flowspec_page<T>(routes: Vec<T>, peer_scope: PeerScope) -> rustbgpd_rib::RibRowsPage<T> {
    rustbgpd_rib::RibRowsPage {
        total: routes.len() as u64,
        routes,
        peer_scope,
        has_more: false,
        version: RoutePageVersion::default(),
    }
}

#[cfg(test)]
mod tests {
    use rustbgpd_rib::PeerId;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::sync::Arc;
    use std::time::Instant;

    use bytes::Bytes;

    use crate::fib_status::{
        FibNextHops, FibRuntimeState, FibStatusText, FibStatusValue, projection_count,
        reset_projection_count,
    };
    use rustbgpd_rib::AttrSet;
    use rustbgpd_wire::{
        Aggregator, AsPath, Ipv4Prefix, Ipv6Prefix, RawAttribute, bgpls::decode_bgpls_vpn_nlri,
    };

    use super::*;
    use proto::rib_service_server::RibService as _;

    #[tokio::test]
    async fn next_hops_cross_empty_filtered_page() {
        let (track, mut a) = mpsc::channel(1);
        let service = make_service().with_next_hop_tracking_enabled(true, Some(track));
        let make = |i: u32| proto::NextHopEntry {
            address: Ipv4Addr::from(i).to_string(),
            state: if i <= 128 { "reachable" } else { "unreachable" }.into(),
            ..Default::default()
        };
        let actor = tokio::spawn(async move {
            let q = a.recv().await.unwrap();
            q.answer((1..=200).map(make));
            let q = a.recv().await.unwrap();
            assert_eq!(q.after, Some((IpAddr::V4(Ipv4Addr::from(128)), 0)));
            q.answer((129..=200).map(make));
        });
        let mut r = proto::ListNextHopsRequest {
            unreachable: true,
            ..Default::default()
        };
        for count in [0, 72] {
            let page = service
                .list_next_hops(Request::new(r.clone()))
                .await
                .unwrap()
                .into_inner();
            assert!(page.tracking_enabled);
            assert_eq!(page.entries.len(), count);
            r.page_token = page.next_page_token;
            assert_eq!(r.page_token.is_empty(), count == 72);
            if count == 0 {
                let mut changed = r.clone();
                changed.unreachable = false;
                assert_eq!(
                    service
                        .list_next_hops(Request::new(changed))
                        .await
                        .unwrap_err()
                        .code(),
                    tonic::Code::InvalidArgument
                );
            }
        }
        actor.await.unwrap();
        for (address, token) in [("bad", ""), ("", "not a token")] {
            let request = proto::ListNextHopsRequest {
                address: address.into(),
                page_token: token.into(),
                ..Default::default()
            };
            assert_eq!(
                service
                    .list_next_hops(Request::new(request))
                    .await
                    .unwrap_err()
                    .code(),
                tonic::Code::InvalidArgument
            );
        }
        let off = make_service()
            .list_next_hops(Request::new(proto::ListNextHopsRequest::default()))
            .await
            .unwrap()
            .into_inner();
        assert!(!off.tracking_enabled);
        assert_eq!(off.entries, []);
    }

    fn make_service() -> RibService {
        let (tx, _rx) = mpsc::channel(16);
        RibService::new(tx)
    }

    #[derive(Clone, Copy, Debug)]
    enum UnaryRibRead {
        ListReceivedRoutes,
        ListBestRoutes,
        ListAdvertisedRoutes,
        ExplainAdvertisedRoute,
        ExplainBestPath,
        LookupBestPath,
        ListRouteEvents,
        ListFlowSpecRoutes,
        ListReceivedFlowSpecRoutes,
        ListAdvertisedFlowSpecRoutes,
        ListReceivedEvpnRoutes,
        ListAdvertisedEvpnRoutes,
        ExplainEvpnRoute,
        ListVpnRibRoutes,
        ListLabeledRibRoutes,
        ListRtcRibRoutes,
        ListBgpLsRibRoutes,
        ListBestEvpnRoutes,
        ListOrrTopologyNodes,
        ListOrrTopologyLinks,
        ListOrrStatus,
    }

    const UNARY_RIB_READS: [UnaryRibRead; 21] = [
        UnaryRibRead::ListReceivedRoutes,
        UnaryRibRead::ListBestRoutes,
        UnaryRibRead::ListAdvertisedRoutes,
        UnaryRibRead::ExplainAdvertisedRoute,
        UnaryRibRead::ExplainBestPath,
        UnaryRibRead::LookupBestPath,
        UnaryRibRead::ListRouteEvents,
        UnaryRibRead::ListFlowSpecRoutes,
        UnaryRibRead::ListReceivedFlowSpecRoutes,
        UnaryRibRead::ListAdvertisedFlowSpecRoutes,
        UnaryRibRead::ListReceivedEvpnRoutes,
        UnaryRibRead::ListAdvertisedEvpnRoutes,
        UnaryRibRead::ExplainEvpnRoute,
        UnaryRibRead::ListVpnRibRoutes,
        UnaryRibRead::ListLabeledRibRoutes,
        UnaryRibRead::ListRtcRibRoutes,
        UnaryRibRead::ListBgpLsRibRoutes,
        UnaryRibRead::ListBestEvpnRoutes,
        UnaryRibRead::ListOrrTopologyNodes,
        UnaryRibRead::ListOrrTopologyLinks,
        UnaryRibRead::ListOrrStatus,
    ];

    #[expect(
        clippy::too_many_lines,
        reason = "the regression names every unary RIB read explicitly to keep failure mapping coverage visible"
    )]
    async fn invoke_unary_rib_read(svc: &RibService, rpc: UnaryRibRead) -> Result<(), Status> {
        match rpc {
            UnaryRibRead::ListReceivedRoutes => svc
                .list_received_routes(Request::new(list_routes_request()))
                .await
                .map(|_| ()),
            UnaryRibRead::ListBestRoutes => svc
                .list_best_routes(Request::new(list_routes_request()))
                .await
                .map(|_| ()),
            UnaryRibRead::ListAdvertisedRoutes => svc
                .list_advertised_routes(Request::new(proto::ListRoutesRequest {
                    neighbor_address: "192.0.2.1".into(),
                    ..list_routes_request()
                }))
                .await
                .map(|_| ()),
            UnaryRibRead::ExplainAdvertisedRoute => svc
                .explain_advertised_route(Request::new(proto::ExplainAdvertisedRouteRequest {
                    peer_address: "192.0.2.1".into(),
                    prefix: "203.0.113.0".into(),
                    prefix_length: 24,
                    ..Default::default()
                }))
                .await
                .map(|_| ()),
            UnaryRibRead::ExplainBestPath => svc
                .explain_best_path(Request::new(explain_best_path_request()))
                .await
                .map(|_| ()),
            UnaryRibRead::LookupBestPath => svc
                .lookup_best_path(Request::new(lookup_best_path_request()))
                .await
                .map(|_| ()),
            UnaryRibRead::ListRouteEvents => svc
                .list_route_events(Request::new(proto::ListRouteEventsRequest::default()))
                .await
                .map(|_| ()),
            UnaryRibRead::ListFlowSpecRoutes => svc
                .list_flow_spec_routes(Request::new(proto::ListFlowSpecRequest::default()))
                .await
                .map(|_| ()),
            UnaryRibRead::ListReceivedFlowSpecRoutes => svc
                .list_flow_spec_routes(Request::new(proto::ListFlowSpecRequest {
                    afi_safi: 0,
                    received_peer_address: "192.0.2.1".into(),
                    advertised_peer_address: String::new(),
                    ..Default::default()
                }))
                .await
                .map(|_| ()),
            UnaryRibRead::ListAdvertisedFlowSpecRoutes => svc
                .list_flow_spec_routes(Request::new(proto::ListFlowSpecRequest {
                    afi_safi: 0,
                    advertised_peer_address: "192.0.2.1".into(),
                    received_peer_address: String::new(),
                    ..Default::default()
                }))
                .await
                .map(|_| ()),
            UnaryRibRead::ListReceivedEvpnRoutes => svc
                .list_received_evpn_routes(Request::new(proto::ListPeerEvpnRoutesRequest {
                    neighbor_address: "192.0.2.1".into(),
                    ..Default::default()
                }))
                .await
                .map(|_| ()),
            UnaryRibRead::ListAdvertisedEvpnRoutes => svc
                .list_advertised_evpn_routes(Request::new(proto::ListPeerEvpnRoutesRequest {
                    neighbor_address: "192.0.2.1".into(),
                    ..Default::default()
                }))
                .await
                .map(|_| ()),
            UnaryRibRead::ExplainEvpnRoute => svc
                .explain_evpn_route(Request::new(evpn_explain_request()))
                .await
                .map(|_| ()),
            UnaryRibRead::ListVpnRibRoutes => svc
                .list_vpn_rib_routes(Request::new(proto::ListVpnRibRoutesRequest {
                    view: proto::FamilyRouteView::Best as i32,
                    ..Default::default()
                }))
                .await
                .map(|_| ()),
            UnaryRibRead::ListLabeledRibRoutes => svc
                .list_labeled_rib_routes(Request::new(proto::ListLabeledRibRoutesRequest {
                    view: proto::FamilyRouteView::Best as i32,
                    ..Default::default()
                }))
                .await
                .map(|_| ()),
            UnaryRibRead::ListRtcRibRoutes => svc
                .list_rtc_rib_routes(Request::new(proto::ListRtcRibRoutesRequest {
                    view: proto::FamilyRouteView::Best as i32,
                    ..Default::default()
                }))
                .await
                .map(|_| ()),
            UnaryRibRead::ListBgpLsRibRoutes => svc
                .list_bgp_ls_rib_routes(Request::new(proto::ListBgpLsRibRoutesRequest {
                    view: proto::FamilyRouteView::Best as i32,
                    ..Default::default()
                }))
                .await
                .map(|_| ()),
            UnaryRibRead::ListBestEvpnRoutes => svc
                .list_best_evpn_routes(Request::new(proto::ListBestEvpnRoutesRequest::default()))
                .await
                .map(|_| ()),
            UnaryRibRead::ListOrrTopologyNodes => svc
                .list_orr_topology_nodes(
                    Request::new(proto::ListOrrTopologyNodesRequest::default()),
                )
                .await
                .map(|_| ()),
            UnaryRibRead::ListOrrTopologyLinks => svc
                .list_orr_topology_links(
                    Request::new(proto::ListOrrTopologyLinksRequest::default()),
                )
                .await
                .map(|_| ()),
            UnaryRibRead::ListOrrStatus => svc
                .list_orr_status(Request::new(proto::ListOrrStatusRequest {}))
                .await
                .map(|_| ()),
        }
    }

    #[derive(Clone, Copy, Debug)]
    enum PeerScopedRead {
        ListReceivedRoutes,
        ListAdvertisedRoutes,
        ListReceivedFlowSpecRoutes,
        ListAdvertisedFlowSpecRoutes,
        ListReceivedEvpnRoutes,
        ListAdvertisedEvpnRoutes,
        VpnPageReceived,
        VpnPageAdvertised,
        LabeledPageReceived,
        LabeledPageAdvertised,
        RtcPageReceived,
        RtcPageAdvertised,
        BgpLsPageReceived,
        BgpLsPageAdvertised,
        ExplainEvpnReceivedFrom,
        ExplainEvpnAdvertisedTo,
    }

    #[expect(
        clippy::too_many_lines,
        reason = "table-driven dispatch covers each peer-scoped RPC"
    )]
    async fn invoke_peer_scoped_read(
        svc: &RibService,
        rpc: PeerScopedRead,
        peer: &str,
    ) -> Result<(), Status> {
        let peer = peer.to_string();
        let evpn_peer = proto::ListPeerEvpnRoutesRequest {
            neighbor_address: peer.clone(),
            ..Default::default()
        };
        let routes = proto::ListRoutesRequest {
            neighbor_address: peer.clone(),
            ..list_routes_request()
        };
        match rpc {
            PeerScopedRead::ListReceivedRoutes => svc
                .list_received_routes(Request::new(routes))
                .await
                .map(|_| ()),
            PeerScopedRead::ListAdvertisedRoutes => svc
                .list_advertised_routes(Request::new(routes))
                .await
                .map(|_| ()),
            PeerScopedRead::ListReceivedFlowSpecRoutes => svc
                .list_flow_spec_routes(Request::new(proto::ListFlowSpecRequest {
                    afi_safi: 0,
                    received_peer_address: peer,
                    advertised_peer_address: String::new(),
                    ..Default::default()
                }))
                .await
                .map(|_| ()),
            PeerScopedRead::ListAdvertisedFlowSpecRoutes => svc
                .list_flow_spec_routes(Request::new(proto::ListFlowSpecRequest {
                    afi_safi: 0,
                    advertised_peer_address: peer,
                    received_peer_address: String::new(),
                    ..Default::default()
                }))
                .await
                .map(|_| ()),
            PeerScopedRead::ListReceivedEvpnRoutes => svc
                .list_received_evpn_routes(Request::new(evpn_peer))
                .await
                .map(|_| ()),
            PeerScopedRead::ListAdvertisedEvpnRoutes => svc
                .list_advertised_evpn_routes(Request::new(evpn_peer))
                .await
                .map(|_| ()),
            PeerScopedRead::VpnPageReceived => svc
                .list_vpn_rib_routes(Request::new(proto::ListVpnRibRoutesRequest {
                    view: proto::FamilyRouteView::Received as i32,
                    neighbor_address: peer,
                    ..Default::default()
                }))
                .await
                .map(|_| ()),
            PeerScopedRead::VpnPageAdvertised => svc
                .list_vpn_rib_routes(Request::new(proto::ListVpnRibRoutesRequest {
                    view: proto::FamilyRouteView::Advertised as i32,
                    neighbor_address: peer,
                    ..Default::default()
                }))
                .await
                .map(|_| ()),
            PeerScopedRead::LabeledPageReceived => svc
                .list_labeled_rib_routes(Request::new(proto::ListLabeledRibRoutesRequest {
                    view: proto::FamilyRouteView::Received as i32,
                    neighbor_address: peer,
                    ..Default::default()
                }))
                .await
                .map(|_| ()),
            PeerScopedRead::LabeledPageAdvertised => svc
                .list_labeled_rib_routes(Request::new(proto::ListLabeledRibRoutesRequest {
                    view: proto::FamilyRouteView::Advertised as i32,
                    neighbor_address: peer,
                    ..Default::default()
                }))
                .await
                .map(|_| ()),
            PeerScopedRead::RtcPageReceived => svc
                .list_rtc_rib_routes(Request::new(proto::ListRtcRibRoutesRequest {
                    view: proto::FamilyRouteView::Received as i32,
                    neighbor_address: peer,
                    ..Default::default()
                }))
                .await
                .map(|_| ()),
            PeerScopedRead::RtcPageAdvertised => svc
                .list_rtc_rib_routes(Request::new(proto::ListRtcRibRoutesRequest {
                    view: proto::FamilyRouteView::Advertised as i32,
                    neighbor_address: peer,
                    ..Default::default()
                }))
                .await
                .map(|_| ()),
            PeerScopedRead::BgpLsPageReceived => svc
                .list_bgp_ls_rib_routes(Request::new(proto::ListBgpLsRibRoutesRequest {
                    view: proto::FamilyRouteView::Received as i32,
                    neighbor_address: peer,
                    ..Default::default()
                }))
                .await
                .map(|_| ()),
            PeerScopedRead::BgpLsPageAdvertised => svc
                .list_bgp_ls_rib_routes(Request::new(proto::ListBgpLsRibRoutesRequest {
                    view: proto::FamilyRouteView::Advertised as i32,
                    neighbor_address: peer,
                    ..Default::default()
                }))
                .await
                .map(|_| ()),
            PeerScopedRead::ExplainEvpnReceivedFrom => svc
                .explain_evpn_route(Request::new(proto::ExplainEvpnRouteRequest {
                    received_from: peer,
                    ..evpn_explain_request()
                }))
                .await
                .map(|_| ()),
            PeerScopedRead::ExplainEvpnAdvertisedTo => svc
                .explain_evpn_route(Request::new(proto::ExplainEvpnRouteRequest {
                    advertised_to: peer,
                    ..evpn_explain_request()
                }))
                .await
                .map(|_| ()),
        }
    }

    /// Answers every peer-scoped RIB read with an empty result.
    fn empty_peer_scoped_rib() -> mpsc::Sender<RibUpdate> {
        let (tx, mut rx) = mpsc::channel(8);
        tokio::spawn(async move {
            while let Some(update) = rx.recv().await {
                match update {
                    RibUpdate::QueryRoutesPage { reply, .. } => {
                        let _ = reply.send(Ok(RoutePage::default()));
                    }
                    RibUpdate::QueryEvpnRoutesPage { reply, .. } => {
                        let _ = reply.send(Ok(rustbgpd_rib::EvpnRoutePage::default()));
                    }
                    RibUpdate::QueryVpnRoutesPage { reply, .. } => {
                        let _ = reply.send(Ok(rustbgpd_rib::RibRowsPage {
                            peer_scope: rustbgpd_rib::PeerScope::default(),
                            routes: Vec::new(),
                            total: 0,
                            has_more: false,
                            version: RoutePageVersion::default(),
                        }));
                    }
                    RibUpdate::QueryLabeledRoutesPage { reply, .. } => {
                        let _ = reply.send(Ok(rustbgpd_rib::RibRowsPage {
                            peer_scope: rustbgpd_rib::PeerScope::default(),
                            routes: Vec::new(),
                            total: 0,
                            has_more: false,
                            version: RoutePageVersion::default(),
                        }));
                    }
                    RibUpdate::QueryRtcRoutesPage { reply, .. } => {
                        let _ = reply.send(Ok(rustbgpd_rib::RibRowsPage {
                            peer_scope: rustbgpd_rib::PeerScope::default(),
                            routes: Vec::new(),
                            total: 0,
                            has_more: false,
                            version: RoutePageVersion::default(),
                        }));
                    }
                    RibUpdate::QueryBgpLsRoutesPage { reply, .. } => {
                        let _ = reply.send(Ok(rustbgpd_rib::RibRowsPage {
                            peer_scope: rustbgpd_rib::PeerScope::default(),
                            routes: Vec::new(),
                            total: 0,
                            has_more: false,
                            version: RoutePageVersion::default(),
                        }));
                    }
                    RibUpdate::QueryReceivedFlowSpecRoutesPage { reply, .. } => {
                        let _ =
                            reply.send(Ok(test_flowspec_page(Vec::new(), PeerScope::default())));
                    }
                    RibUpdate::QueryFlowSpecRoutesPage { reply, .. } => {
                        let _ =
                            reply.send(Ok(test_flowspec_page(Vec::new(), PeerScope::default())));
                    }
                    RibUpdate::ExplainEvpnRoute {
                        key,
                        received_from,
                        reply,
                        ..
                    } => {
                        let _ = reply.send(rustbgpd_rib::update::ExplainEvpnRoute {
                            peer_scope: rustbgpd_rib::PeerScope::default(),
                            key,
                            received_from,
                            received: None,
                            best: None,
                            selection_best: None,
                            compared: None,
                            candidate_count: 0,
                            reason: None,
                            reason_detail: String::new(),
                            selection_deferred: false,
                            export: None,
                            srv6_argument: None,
                        });
                    }
                    _ => panic!("unexpected RIB read"),
                }
            }
        });
        tx
    }

    /// Load-bearing: removing the known-peer check from any peer-scoped view
    /// makes its unknown row answer OK-empty; checking before the empty test
    /// or dropping a known-peer clause makes a managed or retained row red.
    #[tokio::test]
    async fn empty_peer_scoped_views_reject_only_unknown_peers() {
        let managed: IpAddr = "192.0.2.1".parse().unwrap();
        let retained: IpAddr = "192.0.2.2".parse().unwrap();
        let svc = RibService::new(empty_peer_scoped_rib()).with_known_peer_queries(
            crate::actor_read::mock_known_peer_queries(managed, retained),
        );
        for rpc in [
            PeerScopedRead::ListReceivedRoutes,
            PeerScopedRead::ListAdvertisedRoutes,
            PeerScopedRead::ListReceivedFlowSpecRoutes,
            PeerScopedRead::ListAdvertisedFlowSpecRoutes,
            PeerScopedRead::ListReceivedEvpnRoutes,
            PeerScopedRead::ListAdvertisedEvpnRoutes,
            PeerScopedRead::VpnPageReceived,
            PeerScopedRead::VpnPageAdvertised,
            PeerScopedRead::LabeledPageReceived,
            PeerScopedRead::LabeledPageAdvertised,
            PeerScopedRead::RtcPageReceived,
            PeerScopedRead::RtcPageAdvertised,
            PeerScopedRead::BgpLsPageReceived,
            PeerScopedRead::BgpLsPageAdvertised,
            PeerScopedRead::ExplainEvpnReceivedFrom,
            PeerScopedRead::ExplainEvpnAdvertisedTo,
        ] {
            invoke_peer_scoped_read(&svc, rpc, "192.0.2.1")
                .await
                .unwrap_or_else(|error| panic!("{rpc:?} managed: {error}"));
            invoke_peer_scoped_read(&svc, rpc, "192.0.2.2")
                .await
                .unwrap_or_else(|error| panic!("{rpc:?} retained: {error}"));
            // The synthetic injected-route peer is always known, even when
            // nothing has been injected.
            invoke_peer_scoped_read(&svc, rpc, "0.0.0.0")
                .await
                .unwrap_or_else(|error| panic!("{rpc:?} local injection: {error}"));
            let error = invoke_peer_scoped_read(&svc, rpc, "192.0.2.99")
                .await
                .unwrap_err();
            assert_eq!(error.code(), tonic::Code::NotFound, "{rpc:?}");
            assert_eq!(error.message(), "neighbor 192.0.2.99 not found", "{rpc:?}");
        }
        // Without a known-peer lane (benchmarks, unit fixtures) the empty
        // listing stays unchecked.
        invoke_peer_scoped_read(
            &RibService::new(empty_peer_scoped_rib()),
            PeerScopedRead::ListReceivedRoutes,
            "192.0.2.99",
        )
        .await
        .unwrap();
    }

    /// `BEST` family queries with a known `source_peer_filter` return the
    /// winner rows from that source, while an unknown source returns an empty
    /// `OK` page rather than `NOT_FOUND`, even when known-peer checks are
    /// wired.
    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "one populated actor applies the source filter for all five bounded BEST queries"
    )]
    async fn best_family_views_return_empty_ok_for_unknown_source_peer_filter() {
        let managed: IpAddr = "192.0.2.1".parse().unwrap();
        let retained: IpAddr = "192.0.2.2".parse().unwrap();
        let (evpn, mut bgpls_routes, vpn, labeled, rtc) = non_unicast_routes(managed);
        let bgpls_route = bgpls_routes.remove(0);
        let (rib_tx, mut rib_rx) = mpsc::channel(16);
        let actor = tokio::spawn(async move {
            let version = RoutePageVersion {
                epoch: 1,
                generation: 2,
            };
            while let Some(update) = rib_rx.recv().await {
                match update {
                    RibUpdate::QueryVpnRoutesPage { filter, reply, .. } => {
                        let routes = if filter.as_ref().is_none_or(|matches| matches(&vpn)) {
                            vec![vpn.clone()]
                        } else {
                            Vec::new()
                        };
                        let total = routes.len() as u64;
                        let _ = reply.send(Ok(rustbgpd_rib::RibRowsPage {
                            routes,
                            total,
                            has_more: false,
                            version,
                            peer_scope: rustbgpd_rib::PeerScope::default(),
                        }));
                    }
                    RibUpdate::QueryLabeledRoutesPage { filter, reply, .. } => {
                        let routes = if filter.as_ref().is_none_or(|matches| matches(&labeled)) {
                            vec![labeled.clone()]
                        } else {
                            Vec::new()
                        };
                        let total = routes.len() as u64;
                        let _ = reply.send(Ok(rustbgpd_rib::RibRowsPage {
                            routes,
                            total,
                            has_more: false,
                            version,
                            peer_scope: rustbgpd_rib::PeerScope::default(),
                        }));
                    }
                    RibUpdate::QueryRtcRoutesPage { filter, reply, .. } => {
                        let routes = if filter.as_ref().is_none_or(|matches| matches(&rtc)) {
                            vec![rtc.clone()]
                        } else {
                            Vec::new()
                        };
                        let total = routes.len() as u64;
                        let _ = reply.send(Ok(rustbgpd_rib::RibRowsPage {
                            routes,
                            total,
                            has_more: false,
                            version,
                            peer_scope: rustbgpd_rib::PeerScope::default(),
                        }));
                    }
                    RibUpdate::QueryBgpLsRoutesPage { filter, reply, .. } => {
                        let routes = if filter.as_ref().is_none_or(|matches| matches(&bgpls_route))
                        {
                            vec![bgpls_route.clone()]
                        } else {
                            Vec::new()
                        };
                        let total = routes.len() as u64;
                        let _ = reply.send(Ok(rustbgpd_rib::RibRowsPage {
                            routes,
                            total,
                            has_more: false,
                            version,
                            peer_scope: rustbgpd_rib::PeerScope::default(),
                        }));
                    }
                    RibUpdate::QueryEvpnRoutesPage { filter, reply, .. } => {
                        let routes = if filter.as_ref().is_none_or(|matches| matches(&evpn)) {
                            vec![evpn.clone()]
                        } else {
                            Vec::new()
                        };
                        let total = routes.len() as u64;
                        let _ = reply.send(Ok(rustbgpd_rib::EvpnRoutePage {
                            routes,
                            total,
                            has_more: false,
                            version,
                            peer_scope: rustbgpd_rib::PeerScope::default(),
                        }));
                    }
                    _ => panic!("unexpected bounded BEST query"),
                }
            }
        });
        let svc = RibService::new(rib_tx).with_known_peer_queries(
            crate::actor_read::mock_known_peer_queries(managed, retained),
        );
        let best = proto::FamilyRouteView::Best as i32;
        let known = managed.to_string();
        let unknown = "192.0.2.99".to_string();

        for source in [&known, &unknown] {
            let vpn = svc
                .list_vpn_rib_routes(Request::new(proto::ListVpnRibRoutesRequest {
                    view: best,
                    source_peer_filter: source.clone(),
                    ..Default::default()
                }))
                .await
                .expect("VPN BEST must answer OK")
                .into_inner();
            let expected = u64::from(source == &known);
            assert_eq!(
                (vpn.routes.len() as u64, vpn.total_count),
                (expected, expected)
            );
        }

        for source in [&known, &unknown] {
            let labeled = svc
                .list_labeled_rib_routes(Request::new(proto::ListLabeledRibRoutesRequest {
                    view: best,
                    source_peer_filter: source.clone(),
                    ..Default::default()
                }))
                .await
                .expect("labeled BEST must answer OK")
                .into_inner();
            let expected = u64::from(source == &known);
            assert_eq!(
                (labeled.routes.len() as u64, labeled.total_count),
                (expected, expected)
            );
        }

        for source in [&known, &unknown] {
            let rtc = svc
                .list_rtc_rib_routes(Request::new(proto::ListRtcRibRoutesRequest {
                    view: best,
                    source_peer_filter: source.clone(),
                    ..Default::default()
                }))
                .await
                .expect("RTC BEST must answer OK")
                .into_inner();
            let expected = u64::from(source == &known);
            assert_eq!(
                (rtc.routes.len() as u64, rtc.total_count),
                (expected, expected)
            );
        }

        for source in [&known, &unknown] {
            let bgpls = svc
                .list_bgp_ls_rib_routes(Request::new(proto::ListBgpLsRibRoutesRequest {
                    view: best,
                    source_peer_filter: source.clone(),
                    ..Default::default()
                }))
                .await
                .expect("BGP-LS BEST must answer OK")
                .into_inner();
            let expected = u64::from(source == &known);
            assert_eq!(
                (bgpls.routes.len() as u64, bgpls.total_count),
                (expected, expected)
            );
        }

        for source in [&known, &unknown] {
            let evpn = svc
                .list_best_evpn_routes(Request::new(proto::ListBestEvpnRoutesRequest {
                    route_type_filter: 3,
                    source_peer_filter: source.clone(),
                    ..Default::default()
                }))
                .await
                .expect("EVPN BEST must answer OK")
                .into_inner();
            let expected = u64::from(source == &known);
            assert_eq!(
                (evpn.routes.len() as u64, evpn.total_count),
                (expected, expected)
            );
        }

        drop(svc);
        actor.await.unwrap();
    }

    /// A view with rows answers without consulting the known-peer lanes, so
    /// a populated listing is never delayed or failed by the check.
    #[tokio::test]
    async fn populated_peer_scoped_view_skips_known_peer_check() {
        let peer = PeerId::from_addr("192.0.2.99".parse().unwrap());
        let (rib_tx, mut rib_rx) = mpsc::channel(1);
        tokio::spawn(async move {
            let Some(RibUpdate::QueryRoutesPage { reply, .. }) = rib_rx.recv().await else {
                panic!("expected route page query");
            };
            let route = Route {
                peer,
                ..test_route(
                    Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24)),
                    Vec::new(),
                )
            };
            let _ = reply.send(Ok(RoutePage {
                routes: vec![route],
                total: 1,
                ..RoutePage::default()
            }));
        });
        // Closed lanes: any known-peer read would fail UNAVAILABLE.
        let (peer_mgr_tx, _) = mpsc::channel(1);
        let (known_rib_tx, _) = mpsc::channel(1);
        let svc = RibService::new(rib_tx).with_known_peer_queries(KnownPeerQueries {
            peer_manager: peer_mgr_tx,
            operator_lane: None,
            rib: known_rib_tx,
            daemon_gate: crate::health_probe::DaemonGate::new(),
            roster: None,
        });
        let response = svc
            .list_received_routes(Request::new(proto::ListRoutesRequest {
                neighbor_address: peer.to_string(),
                ..list_routes_request()
            }))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(response.routes.len(), 1);
    }

    /// Load-bearing: restoring any included unary RIB send mapping to
    /// `INTERNAL` makes its row red. Stream subscription RPCs are absent.
    #[tokio::test]
    async fn unary_rib_read_send_failures_are_unavailable() {
        for rpc in UNARY_RIB_READS {
            let (tx, rx) = mpsc::channel(1);
            drop(rx);
            let error = invoke_unary_rib_read(&RibService::new(tx), rpc)
                .await
                .unwrap_err();
            assert_eq!(error.code(), tonic::Code::Unavailable, "{rpc:?}");
            assert_eq!(error.message(), "RIB manager unavailable", "{rpc:?}");
        }
    }

    /// Load-bearing: restoring any included unary RIB reply-await mapping to
    /// `INTERNAL` makes its accepted-then-dropped row red.
    #[tokio::test]
    async fn unary_rib_read_reply_drops_are_unavailable() {
        for rpc in UNARY_RIB_READS {
            let (tx, mut rx) = mpsc::channel(1);
            let actor = tokio::spawn(async move {
                drop(rx.recv().await.expect("unary RIB read command"));
            });
            let error = invoke_unary_rib_read(&RibService::new(tx), rpc)
                .await
                .unwrap_err();
            actor.await.unwrap();
            assert_eq!(error.code(), tonic::Code::Unavailable, "{rpc:?}");
            assert_eq!(error.message(), "RIB manager dropped reply", "{rpc:?}");
        }
    }

    fn bgpls_test_routes(peer: IpAddr) -> Vec<BgpLsRibRoute> {
        use rustbgpd_wire::bgpls::{decode_bgpls_nlri, decode_bgpls_vpn_nlri};

        let base = BgpLsRibRoute {
            family: BgpLsFamily::LinkState,
            nlri: decode_bgpls_nlri(&[0xfd, 0xe8, 0, 3, 0xaa, 0xbb, 0xcc])
                .unwrap()
                .pop()
                .unwrap(),
            next_hop: peer,
            peer: PeerId::from_addr(peer),
            attributes: AttrSet::new(Vec::new()),
            received_at: Instant::now(),
            origin_type: rustbgpd_rib::RouteOrigin::Ibgp,
            peer_router_id: Ipv4Addr::new(192, 0, 2, 1),
            is_stale: false,
            is_llgr_stale: false,
            path_id: 0,
        };
        let vpn = BgpLsRibRoute {
            family: BgpLsFamily::LinkStateVpn,
            nlri: decode_bgpls_vpn_nlri(&[
                0xfd, 0xe8, 0, 11, // type, length = RD + opaque payload
                0, 0, 0xfd, 0xe8, 0, 0, 0, 100, 0xaa, 0xbb, 0xcc,
            ])
            .unwrap()
            .pop()
            .unwrap(),
            ..base.clone()
        };
        vec![base, vpn]
    }

    #[path = "rd_roundtrip_tests.rs"]
    mod rd_roundtrip;

    #[path = "family_pages_tests.rs"]
    mod family_pages;

    #[path = "vpn_best_path_explain_tests.rs"]
    mod vpn_best_path_explain;

    #[path = "rebind_pages_tests.rs"]
    mod rebind_pages;

    #[path = "live_route_pages_tests.rs"]
    mod live_route_pages;

    mod query_boundaries;

    fn non_unicast_routes(
        peer: IpAddr,
    ) -> (
        EvpnRibRoute,
        Vec<BgpLsRibRoute>,
        VpnRibRoute,
        LabeledRibRoute,
        RtcRibRoute,
    ) {
        use rustbgpd_wire::{
            EthernetTagId, EvpnImet, LabeledNlri, MplsLabelEntry, VpnNlri, VpnPrefix,
        };
        let rd: rustbgpd_wire::RouteDistinguisher = "65000:100".parse().unwrap();
        let common = (
            peer,
            AttrSet::new(Vec::new()),
            Instant::now(),
            rustbgpd_rib::RouteOrigin::Ibgp,
            Ipv4Addr::new(192, 0, 2, 1),
        );
        let evpn = EvpnRibRoute {
            route: EvpnRoute::Imet(EvpnImet {
                rd,
                ethernet_tag: EthernetTagId(100),
                originator_ip: "2001:db8::10".parse().unwrap(),
            }),
            next_hop: peer,
            link_local_next_hop: None,
            peer: PeerId::from_addr(common.0),
            attributes: Arc::clone(&common.1),
            received_at: common.2,
            origin_type: common.3,
            peer_router_id: common.4,
            is_stale: false,
            is_llgr_stale: false,
        };
        let bgpls = bgpls_test_routes(peer);
        let vpn = VpnRibRoute {
            nlri: VpnNlri {
                labels: vec![MplsLabelEntry::try_new(16_000, 0, true).unwrap()],
                route_distinguisher: rd,
                prefix: VpnPrefix::v6("2001:db8:100::".parse::<Ipv6Addr>().unwrap(), 64).unwrap(),
            },
            next_hop: peer,
            link_local_next_hop: None,
            next_hop_scope: None,
            peer: PeerId::from_addr(common.0),
            attributes: Arc::clone(&common.1),
            received_at: common.2,
            origin_type: common.3,
            peer_router_id: common.4,
            is_stale: false,
            status: rustbgpd_rib::route::PathStatus::default(),
            path_id: 0,
        };
        let labeled = LabeledRibRoute {
            nlri: LabeledNlri {
                labels: vec![MplsLabelEntry::try_new(16_001, 0, true).unwrap()],
                prefix: Prefix::V6(Ipv6Prefix::new("2001:db8:200::".parse().unwrap(), 64)),
            },
            next_hop: peer,
            link_local_next_hop: None,
            next_hop_scope: None,
            peer: PeerId::from_addr(common.0),
            attributes: Arc::clone(&common.1),
            received_at: common.2,
            origin_type: common.3,
            peer_router_id: common.4,
            is_stale: false,
            is_llgr_stale: false,
            path_id: 0,
        };
        let rtc = RtcRibRoute {
            nlri: rustbgpd_wire::RtcNlri::DEFAULT,
            next_hop: peer,
            peer: PeerId::from_addr(common.0),
            attributes: common.1,
            received_at: common.2,
            origin_type: common.3,
            peer_router_id: common.4,
            is_stale: false,
            is_llgr_stale: false,
            path_id: 0,
        };
        (evpn, bgpls, vpn, labeled, rtc)
    }

    #[test]
    fn prefix_sid_frr_transposition_matches_captured_vpn_allocations() {
        use rustbgpd_wire::{MplsLabelEntry, VpnPrefix};
        // FRR 10.7.1 VPNv4/6 Prefix-SID values captured by the M111 lab.
        // The service functions 1 and 2 are in NLRI labels, not these SID bytes.
        for (behavior, label, prefix, expected, value) in [
            (
                19,
                16,
                VpnPrefix::v4("198.51.111.0".parse().unwrap(), 24).unwrap(),
                "2001:db8:111:1:1::",
                &[
                    0x05, 0x00, 0x22, 0x00, 0x01, 0x00, 0x1e, 0x00, 0x20, 0x01, 0x0d, 0xb8, 0x01,
                    0x11, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                    0x13, 0x00, 0x01, 0x00, 0x06, 0x28, 0x18, 0x10, 0x00, 0x10, 0x40,
                ][..],
            ),
            (
                18,
                32,
                VpnPrefix::v6("2001:db8:111:1000::".parse().unwrap(), 64).unwrap(),
                "2001:db8:111:1:2::",
                &[
                    0x05, 0x00, 0x22, 0x00, 0x01, 0x00, 0x1e, 0x00, 0x20, 0x01, 0x0d, 0xb8, 0x01,
                    0x11, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                    0x12, 0x00, 0x01, 0x00, 0x06, 0x28, 0x18, 0x10, 0x00, 0x10, 0x40,
                ][..],
            ),
        ] {
            let (_, _, mut vpn, _, _) = non_unicast_routes("192.0.2.1".parse().unwrap());
            vpn.nlri.prefix = prefix;
            vpn.nlri.labels = vec![MplsLabelEntry::try_new(label, 0, true).unwrap()];
            vpn.attributes = AttrSet::new(vec![PathAttribute::Unknown(RawAttribute {
                flags: 0xc0,
                type_code: 40,
                data: Bytes::copy_from_slice(value),
            })]);
            let view = vpn_route_to_proto(&vpn).prefix_sid.unwrap();
            assert_eq!(
                view.services[0].sids[0].reconstructed_sid.as_deref(),
                Some(expected)
            );
            assert_eq!(view.decode_error.len(), 0);
            assert_eq!(view.raw_value, value);
            assert_eq!(view.flags, 0xc0);
            let sid = &view.services[0].sids[0];
            assert_eq!(sid.sid_value, "2001:db8:111:1::");
            assert_eq!(sid.endpoint_behavior, behavior);
            assert_eq!(sid.structures[0].transposition_length, 16);
            assert_eq!(sid.structures[0].transposition_offset, 64);

            let (own, entry) = PathAttribute::srv6_l3_service(
                expected.parse().unwrap(),
                u16::try_from(behavior).unwrap(),
                rustbgpd_wire::Srv6SidStructure::with_transposition(40, 24, 16, 0, 16, 64),
            )
            .unwrap();
            vpn.attributes = AttrSet::new(vec![own]);
            vpn.nlri.labels = vec![entry];
            assert_eq!(
                vpn_route_to_proto(&vpn).prefix_sid.as_deref(),
                Some(view.as_ref())
            );
        }
    }

    #[test]
    fn prefix_sid_reconstruction_checks_function_boundaries_and_ambiguity() {
        let PathAttribute::Unknown(raw) = transposed_service(5, false) else {
            unreachable!()
        };
        let mut sid = rustbgpd_wire::decode_prefix_sid_services(&raw.data)
            .unwrap()
            .remove(0)
            .sids
            .remove(0);
        for (fields, label, expected) in [
            (
                [40, 24, 16, 0, 16, 64],
                Some((0x10, 20)),
                Some("2001:db8:111:1:1::"),
            ),
            // Unused low label bits do not change the transposed Function.
            (
                [40, 24, 16, 0, 16, 64],
                Some((0x1f, 20)),
                Some("2001:db8:111:1:1::"),
            ),
            (
                [40, 25, 7, 0, 7, 65],
                Some((0x55 << 13, 20)),
                Some("2001:db8:111:1:5500::"),
            ),
            (
                [40, 24, 64, 0, 1, 127],
                Some((1 << 19, 20)),
                Some("2001:db8:111:1::1"),
            ),
            (
                [40, 24, 24, 0, 24, 64],
                Some((0x00ab_cdef, 24)),
                Some("2001:db8:111:1:abcd:ef00::"),
            ),
            ([40, 24, 16, 0, 16, 64], None, None),
            ([40, 24, 16, 0, 0, 0], Some((16, 20)), None),
            ([40, 24, 24, 0, 21, 64], Some((16, 20)), None),
            ([40, 24, 32, 0, 25, 64], Some((16, 24)), None),
            ([40, 24, 16, 0, 1, 63], Some((16, 20)), None),
            ([40, 24, 16, 0, 16, 65], Some((16, 20)), None),
            ([40, 24, 65, 0, 16, 64], Some((16, 20)), None),
            ([255; 6], Some((16, 20)), None),
            ([40, 24, 16, 0, 16, 64], Some((1 << 20, 20)), None),
            ([40, 24, 16, 0, 16, 64], Some((1 << 24, 24)), None),
            ([40, 24, 16, 16, 16, 80], Some((16, 24)), None),
            ([40, 24, 16, 16, 16, 64], Some((16, 24)), None),
        ] {
            let structure = &mut sid.structures[0];
            structure.locator_block_length = fields[0];
            structure.locator_node_length = fields[1];
            structure.function_length = fields[2];
            structure.argument_length = fields[3];
            structure.transposition_length = fields[4];
            structure.transposition_offset = fields[5];
            assert_eq!(
                reconstruct_srv6_sid(&sid, label).as_deref(),
                expected,
                "{fields:?} {label:?}"
            );
        }
        sid.structures[0].argument_length = 0;
        sid.sid_value = "2001:db8:111:1:1::".parse().unwrap();
        assert!(reconstruct_srv6_sid(&sid, Some((16, 20))).is_none());
        sid.sid_value = "2001:db8:111:1::".parse().unwrap();
        sid.structures.push(sid.structures[0]);
        assert!(reconstruct_srv6_sid(&sid, Some((16, 20))).is_none());
        sid.structures.clear();
        assert!(reconstruct_srv6_sid(&sid, Some((16, 20))).is_none());
    }

    #[test]
    fn prefix_sid_duplicate_structures_remain_visible_without_reconstruction() {
        let PathAttribute::Unknown(mut raw) = transposed_service(5, false) else {
            unreachable!()
        };
        let mut data = raw.data.to_vec();
        let structure = data[data.len() - 9..].to_vec();
        data.extend(structure);
        data[2] += 9;
        data[6] += 9;
        raw.data = data.into();
        let view =
            prefix_sid_to_proto(&[PathAttribute::Unknown(raw.clone())], Some((16, 20)), None)
                .unwrap();
        assert_eq!(view.raw_value, raw.data);
        assert_eq!(view.services[0].sids[0].structures.len(), 2);
        assert!(view.services[0].sids[0].reconstructed_sid.is_none());
    }

    fn transposed_service(kind: u8, argument: bool) -> PathAttribute {
        let mut value = vec![kind, 0, 34, 0, 1, 0, 30, 0];
        value.extend(
            if argument {
                Ipv6Addr::UNSPECIFIED
            } else {
                "2001:db8:111:1::".parse().unwrap()
            }
            .octets(),
        );
        value.extend(if argument {
            [0, 0, 24, 0, 1, 0, 6, 40, 24, 16, 16, 16, 80]
        } else {
            [0, 0, 19, 0, 1, 0, 6, 40, 24, 16, 0, 16, 64]
        });
        PathAttribute::Unknown(RawAttribute {
            flags: 0xe0,
            type_code: 40,
            data: value.into(),
        })
    }

    #[test]
    fn prefix_sid_evpn_reconstruction_uses_each_services_label() {
        use rustbgpd_wire::{
            EthernetSegmentIdentifier, EthernetTagId, EvpnMacIp, MacAddress, MplsLabel,
        };
        let (mut evpn, _, _, _, _) = non_unicast_routes("192.0.2.1".parse().unwrap());
        let PathAttribute::Unknown(mut raw) = transposed_service(6, false) else {
            unreachable!()
        };
        let PathAttribute::Unknown(l3) = transposed_service(5, false) else {
            unreachable!()
        };
        // Keep L2 then L3 order and an ignored duplicate service verbatim.
        raw.data = [raw.data.as_ref(), l3.data.as_ref(), l3.data.as_ref()]
            .concat()
            .into();
        evpn.attributes = AttrSet::new(vec![PathAttribute::Unknown(raw.clone())]);
        let mut mac = EvpnMacIp {
            rd: rustbgpd_wire::RouteDistinguisher::ZERO,
            esi: EthernetSegmentIdentifier::ZERO,
            ethernet_tag: EthernetTagId(0),
            mac: MacAddress([0, 1, 2, 3, 4, 5]),
            ip: Some("192.0.2.1".parse().unwrap()),
            label1: MplsLabel::new(0x0012_3400),
            label2: Some(MplsLabel::new(0x00ab_cd00)),
        };
        for (ip, label2, expected_l3) in [
            (mac.ip, mac.label2, Some("2001:db8:111:1:abcd::")),
            (mac.ip, None, None),
            (None, mac.label2, None),
        ] {
            mac.ip = ip;
            mac.label2 = label2;
            evpn.route = EvpnRoute::MacIp(mac.clone());
            let view = evpn_route_to_proto(&evpn).prefix_sid.unwrap();
            assert_eq!(view.raw_value, raw.data);
            assert_eq!(view.services.len(), 2);
            assert_eq!(view.services[0].tlv_type, 6);
            assert_eq!(view.services[1].tlv_type, 5);
            assert_eq!(view.services[0].sids[0].sid_value, "2001:db8:111:1::");
            assert_eq!(
                view.services[0].sids[0].reconstructed_sid.as_deref(),
                Some("2001:db8:111:1:1234::")
            );
            assert_eq!(
                view.services[1].sids[0].reconstructed_sid.as_deref(),
                expected_l3
            );
        }
        evpn.route = EvpnRoute::EadPerEvi(rustbgpd_wire::EvpnEadPerEvi {
            rd: mac.rd,
            esi: mac.esi,
            ethernet_tag: mac.ethernet_tag,
            label: mac.label1,
        });
        assert_eq!(
            evpn_route_to_proto(&evpn).prefix_sid.unwrap().services[0].sids[0]
                .reconstructed_sid
                .as_deref(),
            Some("2001:db8:111:1:1234::")
        );
        evpn.route = EvpnRoute::IpPrefix(rustbgpd_wire::EvpnIpPrefixRoute {
            rd: mac.rd,
            esi: mac.esi,
            ethernet_tag: mac.ethernet_tag,
            prefix: rustbgpd_wire::EvpnIpPrefixValue::V4(Ipv4Prefix::new(
                "192.0.2.0".parse().unwrap(),
                24,
            )),
            gateway: "0.0.0.0".parse().unwrap(),
            label: mac.label1,
        });
        let view = evpn_route_to_proto(&evpn).prefix_sid.unwrap();
        assert!(view.services[0].sids[0].reconstructed_sid.is_none());
        assert_eq!(
            view.services[1].sids[0].reconstructed_sid.as_deref(),
            Some("2001:db8:111:1:1234::")
        );
    }

    #[test]
    fn prefix_sid_imet_p2mp_reconstruction_preserves_raw_bits_and_width_limits() {
        use rustbgpd_wire::{PmsiTunnel, PmsiTunnelIdentifier, PmsiTunnelType};
        let (mut evpn, _, _, _, _) = non_unicast_routes("192.0.2.1".parse().unwrap());
        for (tunnel_type, count, length, label, expected) in [
            (0x0d, 1, 16, 0x00fb_d100, Some("2001:db8:1:fbd1::")),
            (0x0d, 1, 16, 0x00fb_d10f, Some("2001:db8:1:fbd1::")),
            (0x0d, 1, 20, 0x00ab_cdef, Some("2001:db8:1:abcd:e000::")),
            (0x0d, 1, 21, 0x00ab_cdef, None),
            (0x06, 1, 24, 0x00ab_cdef, Some("2001:db8:1:abcd:ef00::")),
            (0x0d, 0, 16, 0x00fb_d100, None),
            (0x00, 1, 16, 0x00fb_d100, None),
            (0x01, 1, 16, 0x00fb_d100, None),
            (0x0c, 1, 16, 0x00fb_d100, None),
            (0x8d, 1, 16, 0x00fb_d100, None),
            (0x0d, 2, 16, 0x00fb_d100, None),
        ] {
            let PathAttribute::Unknown(mut raw) = transposed_service(6, false) else {
                unreachable!()
            };
            let mut value = raw.data.to_vec();
            value[8..24].copy_from_slice(&"2001:db8:1::".parse::<Ipv6Addr>().unwrap().octets());
            value[26] = 24; // End.DT2M
            // Keep Function Length >= 21 to isolate the P2MP label width limit.
            value[31..].copy_from_slice(&[
                32,
                16,
                if length == 16 { 16 } else { 24 },
                0,
                length,
                48,
            ]);
            raw.data = value.into();
            let pmsi = PathAttribute::PmsiTunnel(PmsiTunnel {
                flags: 0,
                tunnel_type: match tunnel_type {
                    0 => PmsiTunnelType::NoTunnelInfo,
                    1 => PmsiTunnelType::RsvpTeP2mp,
                    6 => PmsiTunnelType::IngressReplication,
                    value => PmsiTunnelType::Other(value),
                },
                mpls_label: label,
                tunnel_identifier: match tunnel_type {
                    0 => PmsiTunnelIdentifier::Empty,
                    6 => PmsiTunnelIdentifier::Ipv4("192.0.2.1".parse().unwrap()),
                    _ => PmsiTunnelIdentifier::Raw(vec![0, 0, 0, 1, 192, 0, 2, 1]),
                },
            });
            let mut attributes = vec![PathAttribute::Unknown(raw.clone())];
            attributes.extend(std::iter::repeat_n(pmsi, count));
            evpn.attributes = AttrSet::new(attributes);
            let original = evpn.attributes.clone();
            let view = evpn_route_to_proto(&evpn).prefix_sid.unwrap();
            assert_eq!(view.raw_value, raw.data);
            assert_eq!(view.flags, u32::from(raw.flags));
            assert_eq!(view.decode_error, "");
            let sid = &view.services[0].sids[0];
            assert_eq!(sid.sid_value, "2001:db8:1::");
            assert_eq!(sid.endpoint_behavior, 24);
            assert_eq!(
                sid.reconstructed_sid.as_deref(),
                expected,
                "type={tunnel_type:#x}, count={count}, length={length}, label={label:#x}"
            );
            assert_eq!(evpn.attributes, original);
        }
    }

    #[test]
    fn prefix_sid_missing_labels_and_argument_only_remain_absent() {
        use rustbgpd_wire::{EthernetTagId, PmsiTunnel, PmsiTunnelIdentifier, PmsiTunnelType};
        let (mut evpn, _, mut vpn, _, _) = non_unicast_routes("192.0.2.1".parse().unwrap());
        vpn.attributes = AttrSet::new(vec![transposed_service(5, false)]);
        for labels in [vec![], vec![vpn.nlri.labels[0]; 2]] {
            vpn.nlri.labels = labels;
            assert!(
                vpn_route_to_proto(&vpn).prefix_sid.unwrap().services[0].sids[0]
                    .reconstructed_sid
                    .is_none()
            );
        }
        let pmsi = PathAttribute::PmsiTunnel(PmsiTunnel {
            flags: 0,
            tunnel_type: PmsiTunnelType::IngressReplication,
            mpls_label: 0x0012_3400,
            tunnel_identifier: PmsiTunnelIdentifier::Ipv6("2001:db8::1".parse().unwrap()),
        });
        for (tunnels, expected) in [
            (vec![], None),
            (vec![pmsi.clone()], Some("2001:db8:111:1:1234::")),
            (vec![pmsi.clone(), pmsi], None),
            (
                vec![PathAttribute::PmsiTunnel(PmsiTunnel {
                    flags: 0,
                    tunnel_type: PmsiTunnelType::NoTunnelInfo,
                    mpls_label: 0x0012_3400,
                    tunnel_identifier: PmsiTunnelIdentifier::Empty,
                })],
                None,
            ),
        ] {
            evpn.attributes = AttrSet::new([vec![transposed_service(6, false)], tunnels].concat());
            assert_eq!(
                evpn_route_to_proto(&evpn).prefix_sid.unwrap().services[0].sids[0]
                    .reconstructed_sid
                    .as_deref(),
                expected
            );
        }
        evpn.route = EvpnRoute::EadPerEs(rustbgpd_wire::EvpnEadPerEs {
            rd: rustbgpd_wire::RouteDistinguisher::ZERO,
            esi: rustbgpd_wire::EthernetSegmentIdentifier::new([1; 10]),
            ethernet_tag: EthernetTagId::MAX_ET,
            label: rustbgpd_wire::MplsLabel::new(0),
        });
        evpn.attributes = AttrSet::new(vec![
            transposed_service(6, true),
            PathAttribute::ExtendedCommunities(vec![rustbgpd_wire::ExtendedCommunity::esi_label(
                false,
                0x0012_3400,
            )]),
        ]);
        let view = evpn_route_to_proto(&evpn).prefix_sid.unwrap();
        assert_eq!(view.services[0].sids[0].sid_value, "::");
        assert!(
            view.services[0].sids[0].reconstructed_sid.is_none(),
            "an Argument alone is not a complete destination SID"
        );
    }

    #[test]
    fn pre_prefix_sid_route_bytes_decode_without_changing_their_encoding() {
        use prost::Message;
        let old_sid = b"\x0a\x02::";
        // A prior SID Information message carries only the advertised value.
        let sid = proto::Srv6SidInformation::decode(old_sid.as_slice()).unwrap();
        assert!(sid.reconstructed_sid.is_none());
        assert_eq!(sid.encode_to_vec(), old_sid);
        // Produced with the preceding protobuf schema: next_hop field 6/11,
        // peer_address field 7/12, no Prefix-SID field on either route type.
        let vpn_bytes = b"\x32\x0b2001:db8::1\x3a\x09192.0.2.1";
        let evpn_bytes = b"\x5a\x0b2001:db8::1\x62\x09192.0.2.1";
        let vpn = proto::VpnRouteEntry::decode(vpn_bytes.as_slice()).unwrap();
        let evpn = proto::EvpnRouteEntry::decode(evpn_bytes.as_slice()).unwrap();
        assert_eq!(vpn.next_hop, "2001:db8::1");
        assert_eq!(evpn.next_hop, "2001:db8::1");
        assert!(vpn.prefix_sid.is_none());
        assert!(evpn.prefix_sid.is_none());
        assert_eq!(vpn.encode_to_vec(), vpn_bytes);
        assert_eq!(evpn.encode_to_vec(), evpn_bytes);
    }

    #[test]
    fn prefix_sid_views_preserve_raw_bytes_and_never_return_partial_decode() {
        use prost::Message;
        let (mut evpn, _, mut vpn, _, _) = non_unicast_routes("192.0.2.1".parse().unwrap());
        vpn.nlri.labels.clear();
        let vpn_before = vpn_route_to_proto(&vpn);
        let ethernet_before = evpn_route_to_proto(&evpn);
        assert!(vpn_before.prefix_sid.is_none());
        assert!(ethernet_before.prefix_sid.is_none());
        assert!(
            proto::VpnRouteEntry::decode(vpn_before.encode_to_vec().as_slice())
                .unwrap()
                .prefix_sid
                .is_none()
        );
        assert!(
            proto::EvpnRouteEntry::decode(ethernet_before.encode_to_vec().as_slice())
                .unwrap()
                .prefix_sid
                .is_none()
        );
        // L3 Service, SID Information, SID Structure, then an opaque extension.
        let mut value = vec![5, 0, 34, 0xa5, 1, 0, 30, 0xff];
        value.extend("fc00:0:1::".parse::<Ipv6Addr>().unwrap().octets());
        value.extend([0x80, 0, 19, 0xff, 1, 0, 6, 40, 24, 16, 0, 16, 64]);
        value.extend([254, 0, 2, 0xde, 0xad]);
        for raw in [value.clone(), [value, vec![254, 0, 1]].concat()] {
            let attributes = AttrSet::new(vec![PathAttribute::Unknown(RawAttribute {
                flags: 0xe0,
                type_code: 40,
                data: Bytes::from(raw.clone()),
            })]);
            evpn.attributes = Arc::clone(&attributes);
            vpn.attributes = attributes;
            let vpn_entry = vpn_route_to_proto(&vpn);
            let evpn_entry = evpn_route_to_proto(&evpn);
            let view = vpn_entry.prefix_sid.as_ref().unwrap();
            assert_eq!(Some(view), evpn_entry.prefix_sid.as_ref());
            assert_eq!(view.raw_value, raw);
            assert_eq!(view.flags, 0xe0);
            if raw.last() == Some(&1) {
                assert_ne!(view.decode_error.len(), 0);
                assert_eq!(view.services.len(), 0);
            } else {
                assert_eq!(view.decode_error.len(), 0);
                assert_eq!(view.services[0].tlv_type, 5);
                let sid = &view.services[0].sids[0];
                assert_eq!(sid.sid_value, "fc00:0:1::");
                assert_eq!(sid.endpoint_behavior, 19);
                assert_eq!(sid.flags, 0x80);
                assert_eq!(sid.structures[0].transposition_offset, 64);
            }
            assert_eq!(
                proto::VpnRouteEntry::decode(vpn_entry.encode_to_vec().as_slice()).unwrap(),
                vpn_entry
            );
            assert_eq!(
                proto::EvpnRouteEntry::decode(evpn_entry.encode_to_vec().as_slice()).unwrap(),
                evpn_entry
            );
        }
        // Existing first path-attribute occurrence remains authoritative.
        let first = PathAttribute::Unknown(RawAttribute {
            flags: 0xc0,
            type_code: 40,
            data: Bytes::from_static(&[254, 0, 0]),
        });
        let second = PathAttribute::Unknown(RawAttribute {
            flags: 0xe0,
            type_code: 40,
            data: Bytes::new(),
        });
        let view = prefix_sid_to_proto(&[first, second], None, None).unwrap();
        assert_eq!(view.raw_value, [254, 0, 0]);
        assert_eq!(view.flags, 0xc0);
        assert_eq!(view.services.len(), 0);
        assert_eq!(view.decode_error.len(), 0);
    }

    fn evpn_explain_selector(route: proto::evpn_route_selector::Route) -> proto::EvpnRouteSelector {
        proto::EvpnRouteSelector {
            rd: "65000:100".into(),
            route: Some(route),
        }
    }

    #[test]
    fn smet_view_selector_filters_and_cursor_preserve_independent_fields() {
        let peer = PeerId::from_addr("192.0.2.1".parse().unwrap());
        let (mut route, ..) = non_unicast_routes(peer.addr());
        let smet = rustbgpd_wire::EvpnSmet {
            rd: "65000:100".parse().unwrap(),
            ethernet_tag: rustbgpd_wire::EthernetTagId(100),
            source_ip: None,
            group_ip: Some("239.1.2.3".parse().unwrap()),
            originator_ip: "2001:db8::10".parse().unwrap(),
            flags: 0xf2,
        };
        route.route = EvpnRoute::Smet(smet);
        let view = evpn_route_to_proto(&route);
        assert_eq!(view.route_type, 6);
        assert_eq!(view.rd, "65000:100");
        assert_eq!(view.ethernet_tag, "100");
        assert_eq!(view.ip, "");
        let typed = view.smet.unwrap();
        assert_eq!(typed.source, Some(smet_address_to_proto(None)));
        assert_eq!(typed.group, Some(smet_address_to_proto(smet.group_ip)));
        assert_eq!(typed.originator_ip, "2001:db8::10");
        assert_eq!(typed.flags, 0xf2);
        let selector = evpn_explain_selector(proto::evpn_route_selector::Route::Smet(
            proto::EvpnSmetSelector {
                ethernet_tag: 100,
                source: typed.source,
                group: typed.group,
                originator_ip: typed.originator_ip,
            },
        ));
        assert_eq!(parse_evpn_selector(&selector).unwrap(), route.key());
        let (filter, _) = peer_evpn_filter(6, "65000:100", "", "", None).unwrap();
        assert!(filter.unwrap()(&route));
        let (filter, _) = peer_evpn_filter(6, "65000:101", "", "", None).unwrap();
        assert!(!filter.unwrap()(&route));
        let scope = RouteQueryScope::Received { peer: Some(peer) };
        let version = RoutePageVersion {
            epoch: 5,
            generation: 17,
        };
        let token =
            encode_evpn_page_token(scope, "6:65000:100", &route, &PeerScope::default(), version)
                .unwrap();
        assert!(token.starts_with("ep2|"));
        let before = decode_evpn_page_token(&token).unwrap();
        route.route = EvpnRoute::Smet(rustbgpd_wire::EvpnSmet {
            flags: 0xfa,
            ..smet
        });
        let token =
            encode_evpn_page_token(scope, "6:65000:100", &route, &PeerScope::default(), version)
                .unwrap();
        assert_eq!(decode_evpn_page_token(&token).unwrap().after, before.after);
        assert_eq!(before.after, (route.key(), PageSource::of(peer)));
        assert!(token.len() <= 1024);
    }

    #[tokio::test]
    async fn smet_list_received_and_advertised_keep_typed_payload_and_filters() {
        let peer = PeerId::from_addr("192.0.2.1".parse().unwrap());
        let (mut route, ..) = non_unicast_routes(peer.addr());
        route.route = EvpnRoute::Smet(rustbgpd_wire::EvpnSmet {
            rd: "65000:100".parse().unwrap(),
            ethernet_tag: rustbgpd_wire::EthernetTagId(100),
            source_ip: None,
            group_ip: None,
            originator_ip: "2001:db8::10".parse().unwrap(),
            flags: 0xf1,
        });
        let expected = evpn_route_to_proto(&route);
        let expected_key = route.key();
        let (tx, mut rx) = mpsc::channel(1);
        let actor = tokio::spawn(async move {
            for index in 0..2 {
                match rx.recv().await.unwrap() {
                    RibUpdate::QueryEvpnRoutesPage {
                        scope,
                        filter,
                        after,
                        reply,
                        ..
                    } => {
                        assert_eq!(
                            scope,
                            if index == 0 {
                                RouteQueryScope::Received { peer: Some(peer) }
                            } else {
                                RouteQueryScope::Advertised { peer }
                            }
                        );
                        assert!(filter.as_ref().unwrap()(&route));
                        assert!(after.is_none());
                        reply
                            .send(Ok(rustbgpd_rib::EvpnRoutePage {
                                peer_scope: rustbgpd_rib::PeerScope::default(),
                                routes: vec![route.clone()],
                                total: 2,
                                has_more: true,
                                version: RoutePageVersion {
                                    epoch: 1,
                                    generation: 2,
                                },
                            }))
                            .unwrap();
                    }
                    _ => panic!("EVPN query"),
                }
            }
        });
        let service = RibService::new(tx);
        for advertised in [false, true] {
            let request = Request::new(proto::ListPeerEvpnRoutesRequest {
                neighbor_address: peer.to_string(),
                route_type_filter: 6,
                rd_filter: "65000:100".into(),
                page_size: 1,
                page_token: String::new(),
                ..Default::default()
            });
            let response = if advertised {
                service.list_advertised_evpn_routes(request).await
            } else {
                service.list_received_evpn_routes(request).await
            }
            .unwrap()
            .into_inner();
            assert_eq!(response.routes, vec![expected.clone()]);
            assert_eq!(response.total_count, 2);
            assert_eq!(
                decode_evpn_page_token(&response.next_page_token)
                    .unwrap()
                    .after,
                (expected_key, PageSource::of(peer))
            );
        }
        actor.await.unwrap();
    }

    #[test]
    fn smet_selector_rejects_absence_false_wildcard_and_family_mismatch() {
        assert!(parse_smet_address(None).is_err());
        assert!(parse_smet_address(Some(&proto::EvpnSmetAddress::default())).is_err());
        assert!(
            parse_smet_address(Some(&proto::EvpnSmetAddress {
                address: Some(proto::evpn_smet_address::Address::Wildcard(false)),
            }))
            .is_err()
        );
        assert!(
            parse_smet_address(Some(&proto::EvpnSmetAddress {
                address: Some(proto::evpn_smet_address::Address::Ip("*".into())),
            }))
            .is_err()
        );
        for group in [None, Some("ff3e::1".parse().unwrap())] {
            let selector = evpn_explain_selector(proto::evpn_route_selector::Route::Smet(
                proto::EvpnSmetSelector {
                    ethernet_tag: 100,
                    source: Some(smet_address_to_proto(Some("192.0.2.1".parse().unwrap()))),
                    group: Some(smet_address_to_proto(group)),
                    originator_ip: "192.0.2.10".into(),
                },
            ));
            assert_eq!(
                parse_evpn_selector(&selector).unwrap_err().code(),
                tonic::Code::InvalidArgument
            );
        }
    }

    fn evpn_explain_request() -> proto::ExplainEvpnRouteRequest {
        proto::ExplainEvpnRouteRequest {
            key: Some(evpn_explain_selector(
                proto::evpn_route_selector::Route::Imet(proto::EvpnImetSelector {
                    ethernet_tag: 100,
                    originator_ip: "2001:db8::10".into(),
                }),
            )),
            ..Default::default()
        }
    }

    #[expect(
        clippy::too_many_lines,
        reason = "keeps exact selector fixtures and their typed expectations together"
    )]
    fn evpn_selector_cases() -> Vec<(proto::EvpnRouteSelector, rustbgpd_wire::EvpnRouteKey)> {
        use proto::evpn_route_selector::Route as S;
        use rustbgpd_wire::{EthernetTagId, EvpnIpPrefixValue, EvpnRouteKey as K};
        let rd = "65000:100".parse().unwrap();
        let esi = rustbgpd_evpn::parse_esi("00:11:22:33:44:55:66:77:88:99").unwrap();
        let mac = rustbgpd_wire::MacAddress::new([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]);
        let mut cases = vec![
            (
                S::Smet(proto::EvpnSmetSelector {
                    ethernet_tag: 100,
                    source: Some(smet_address_to_proto(None)),
                    group: Some(smet_address_to_proto(None)),
                    originator_ip: "2001:db8::10".into(),
                }),
                K::Smet {
                    rd,
                    ethernet_tag: EthernetTagId(100),
                    source_ip: None,
                    group_ip: None,
                    originator_ip: "2001:db8::10".parse().unwrap(),
                },
            ),
            (
                S::EadPerEs(proto::EvpnEadSelector {
                    esi: esi.to_string(),
                    ethernet_tag: u32::MAX,
                }),
                K::EadPerEs {
                    rd,
                    esi,
                    ethernet_tag: EthernetTagId::MAX_ET,
                },
            ),
            (
                S::EadPerEvi(proto::EvpnEadSelector {
                    esi: esi.to_string(),
                    ethernet_tag: 7,
                }),
                K::EadPerEvi {
                    rd,
                    esi,
                    ethernet_tag: EthernetTagId(7),
                },
            ),
            (
                S::MacIp(proto::EvpnMacIpSelector {
                    mac: "AA:BB:CC:DD:EE:FF".into(),
                    ip: String::new(),
                    ethernet_tag: 7,
                }),
                K::MacIp {
                    rd,
                    mac,
                    ip: None,
                    ethernet_tag: EthernetTagId(7),
                },
            ),
            (
                S::Imet(proto::EvpnImetSelector {
                    originator_ip: "2001:db8::10".into(),
                    ethernet_tag: 100,
                }),
                K::Imet {
                    rd,
                    originator_ip: "2001:db8::10".parse().unwrap(),
                    ethernet_tag: EthernetTagId(100),
                },
            ),
            (
                S::Es(proto::EvpnEsSelector {
                    esi: esi.to_string(),
                    originator_ip: "192.0.2.4".into(),
                }),
                K::Es {
                    rd,
                    esi,
                    originator_ip: "192.0.2.4".parse().unwrap(),
                },
            ),
            (
                S::IpPrefix(proto::EvpnIpPrefixSelector {
                    ethernet_tag: 99,
                    prefix: "198.51.100.0/24".into(),
                }),
                K::IpPrefix {
                    rd,
                    ethernet_tag: EthernetTagId(99),
                    prefix: EvpnIpPrefixValue::V4(Ipv4Prefix::new(
                        "198.51.100.0".parse().unwrap(),
                        24,
                    )),
                },
            ),
            (
                S::IpPrefix(proto::EvpnIpPrefixSelector {
                    ethernet_tag: 99,
                    prefix: "2001:DB8::/48".into(),
                }),
                K::IpPrefix {
                    rd,
                    ethernet_tag: EthernetTagId(99),
                    prefix: EvpnIpPrefixValue::V6(Ipv6Prefix::new(
                        "2001:db8::".parse().unwrap(),
                        48,
                    )),
                },
            ),
        ];
        for ip in ["192.0.2.2", "2001:db8::2"] {
            cases.push((
                S::MacIp(proto::EvpnMacIpSelector {
                    mac: mac.to_string(),
                    ip: ip.into(),
                    ethernet_tag: 7,
                }),
                K::MacIp {
                    rd,
                    mac,
                    ip: Some(ip.parse().unwrap()),
                    ethernet_tag: EthernetTagId(7),
                },
            ));
        }
        cases
            .into_iter()
            .map(|(selector, key)| (evpn_explain_selector(selector), key))
            .collect()
    }

    #[test]
    fn evpn_explain_parses_exact_key_variants_and_prefix_boundaries() {
        for (selector, expected) in evpn_selector_cases() {
            assert_eq!(
                parse_evpn_selector(&selector).unwrap(),
                expected,
                "{selector:?}"
            );
        }
        for prefix in ["0.0.0.0/0", "192.0.2.1/32", "::/0", "2001:db8::1/128"] {
            let selector = evpn_explain_selector(proto::evpn_route_selector::Route::IpPrefix(
                proto::EvpnIpPrefixSelector {
                    ethernet_tag: 3,
                    prefix: prefix.into(),
                },
            ));
            assert!(parse_evpn_selector(&selector).is_ok(), "{prefix}");
        }
        for ethernet_tag in [0, u32::MAX - 1] {
            let selector = evpn_explain_selector(proto::evpn_route_selector::Route::EadPerEvi(
                proto::EvpnEadSelector {
                    esi: "00:11:22:33:44:55:66:77:88:99".into(),
                    ethernet_tag,
                },
            ));
            assert!(
                matches!(parse_evpn_selector(&selector).unwrap(), rustbgpd_wire::EvpnRouteKey::EadPerEvi { ethernet_tag: rustbgpd_wire::EthernetTagId(tag), .. } if tag == ethernet_tag)
            );
        }
    }

    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "exercises malformed selector boundaries against one untouched actor channel"
    )]
    async fn evpn_explain_invalid_selectors_never_query_actor() {
        use proto::evpn_route_selector::Route as S;
        let esi = "00:11:22:33:44:55:66:77:88:99";
        let mut invalid = vec![
            S::MacIp(proto::EvpnMacIpSelector::default()),
            S::MacIp(proto::EvpnMacIpSelector {
                mac: "aa:bb:cc:dd:ee:ff".into(),
                ip: "192.0.2.1/32".into(),
                ..Default::default()
            }),
            S::MacIp(proto::EvpnMacIpSelector {
                mac: "+a:bb:cc:dd:ee:ff".into(),
                ..Default::default()
            }),
            S::Imet(proto::EvpnImetSelector::default()),
            S::Es(proto::EvpnEsSelector {
                esi: esi.into(),
                originator_ip: String::new(),
            }),
            S::Es(proto::EvpnEsSelector {
                esi: String::new(),
                originator_ip: "192.0.2.4".into(),
            }),
            S::EadPerEs(proto::EvpnEadSelector {
                esi: esi.into(),
                ethernet_tag: 0,
            }),
            S::EadPerEs(proto::EvpnEadSelector {
                esi: String::new(),
                ethernet_tag: u32::MAX,
            }),
            S::EadPerEvi(proto::EvpnEadSelector {
                esi: esi.into(),
                ethernet_tag: u32::MAX,
            }),
            S::EadPerEvi(proto::EvpnEadSelector {
                esi: "00:11".into(),
                ethernet_tag: 0,
            }),
        ];
        for prefix in [
            "",
            "192.0.2.1",
            "192.0.2.1/24",
            "192.0.2.1/0",
            "::1/0",
            "2001:db8::1/64",
            "192.0.2.0/33",
            "::/129",
            "::/-1",
            "::/x",
        ] {
            invalid.push(S::IpPrefix(proto::EvpnIpPrefixSelector {
                ethernet_tag: 0,
                prefix: prefix.into(),
            }));
        }
        let mut requests: Vec<_> = invalid
            .into_iter()
            .map(|route| proto::ExplainEvpnRouteRequest {
                key: Some(evpn_explain_selector(route)),
                ..Default::default()
            })
            .collect();
        requests.push(proto::ExplainEvpnRouteRequest::default());
        requests.push(proto::ExplainEvpnRouteRequest {
            key: Some(proto::EvpnRouteSelector {
                rd: "65000:100".into(),
                route: None,
            }),
            ..Default::default()
        });
        for rd in ["", "invalid", "65536:65536"] {
            let mut request = evpn_explain_request();
            request.key.as_mut().unwrap().rd = rd.into();
            requests.push(request);
        }
        // A bare link-local peer needs its scope; a numbered one cannot
        // take one.
        for (received, advertised) in [
            ("not-a-peer", ""),
            ("", "not-a-peer"),
            ("fe80::1", ""),
            ("", "fe80::1"),
            ("192.0.2.1%eth0", ""),
        ] {
            requests.push(proto::ExplainEvpnRouteRequest {
                received_from: received.into(),
                advertised_to: advertised.into(),
                ..evpn_explain_request()
            });
        }
        let (tx, mut rx) = mpsc::channel(1);
        let service = RibService::new(tx);
        for request in requests {
            let error = tokio::time::timeout(
                std::time::Duration::from_secs(1),
                service.explain_evpn_route(Request::new(request.clone())),
            )
            .await
            .expect("malformed key must fail without waiting for the actor")
            .unwrap_err();
            assert_eq!(
                error.code(),
                tonic::Code::InvalidArgument,
                "{request:?}: {error}"
            );
            assert!(matches!(
                rx.try_recv(),
                Err(mpsc::error::TryRecvError::Empty)
            ));
        }
    }

    fn srv6_argument_companion_selector() -> proto::EvpnRouteSelector {
        proto::EvpnRouteSelector {
            // Explicit companions may have a different RD from the primary.
            rd: "65000:200".into(),
            route: Some(proto::evpn_route_selector::Route::EadPerEs(
                proto::EvpnEadSelector {
                    esi: "00:11:22:33:44:55:66:77:88:99".into(),
                    ethernet_tag: u32::MAX,
                },
            )),
        }
    }

    fn empty_evpn_explanation(
        key: rustbgpd_wire::EvpnRouteKey,
    ) -> rustbgpd_rib::update::ExplainEvpnRoute {
        rustbgpd_rib::update::ExplainEvpnRoute {
            peer_scope: rustbgpd_rib::PeerScope::default(),
            key,
            received_from: None,
            received: None,
            best: None,
            selection_best: None,
            compared: None,
            candidate_count: 0,
            reason: None,
            reason_detail: String::new(),
            selection_deferred: false,
            export: None,
            srv6_argument: None,
        }
    }

    #[tokio::test]
    async fn srv6_argument_invalid_companions_and_scopes_never_query_actor() {
        use proto::evpn_route_selector::Route;
        let mut requests = Vec::new();
        for (selector, _) in evpn_selector_cases() {
            if !matches!(&selector.route, Some(Route::Imet(_))) {
                requests.push(proto::ExplainEvpnRouteRequest {
                    key: Some(selector.clone()),
                    srv6_argument_companion: Some(srv6_argument_companion_selector()),
                    ..Default::default()
                });
            }
            if !matches!(&selector.route, Some(Route::EadPerEs(_))) {
                requests.push(proto::ExplainEvpnRouteRequest {
                    srv6_argument_companion: Some(selector),
                    ..evpn_explain_request()
                });
            }
        }
        for companion in [
            proto::EvpnRouteSelector::default(),
            proto::EvpnRouteSelector {
                rd: "invalid".into(),
                ..srv6_argument_companion_selector()
            },
            evpn_explain_selector(Route::EadPerEs(proto::EvpnEadSelector {
                esi: "00:00:00:00:00:00:00:00:00:00".into(),
                ethernet_tag: u32::MAX,
            })),
            evpn_explain_selector(Route::EadPerEs(proto::EvpnEadSelector {
                esi: "00:11".into(),
                ethernet_tag: u32::MAX,
            })),
            evpn_explain_selector(Route::EadPerEs(proto::EvpnEadSelector {
                esi: "00:11:22:33:44:55:66:77:88:99".into(),
                ethernet_tag: 100,
            })),
        ] {
            requests.push(proto::ExplainEvpnRouteRequest {
                srv6_argument_companion: Some(companion),
                ..evpn_explain_request()
            });
        }
        requests.push(proto::ExplainEvpnRouteRequest {
            received_from: "192.0.2.1".into(),
            advertised_to: "192.0.2.2".into(),
            srv6_argument_companion: Some(srv6_argument_companion_selector()),
            ..evpn_explain_request()
        });
        let (tx, mut rx) = mpsc::channel(1);
        let service = RibService::new(tx);
        for request in requests {
            let error = tokio::time::timeout(
                std::time::Duration::from_secs(1),
                service.explain_evpn_route(Request::new(request.clone())),
            )
            .await
            .expect("invalid inspection must fail before actor admission")
            .unwrap_err();
            assert_eq!(
                error.code(),
                tonic::Code::InvalidArgument,
                "{request:?}: {error}"
            );
            assert!(matches!(
                rx.try_recv(),
                Err(mpsc::error::TryRecvError::Empty)
            ));
        }
    }

    #[tokio::test]
    async fn srv6_argument_forwards_explicit_companion_and_one_scope() {
        use rustbgpd_rib::update::{ExplainSrv6Argument, Srv6ArgumentStatus};
        let peer = PeerId::from_addr("192.0.2.9".parse().unwrap());
        for (scope, received_from, advertised_to, scope_name) in [
            (RouteQueryScope::Best, None, None, "best"),
            (
                RouteQueryScope::Received { peer: Some(peer) },
                Some(peer),
                None,
                "received",
            ),
            (
                RouteQueryScope::Advertised { peer },
                None,
                Some(peer),
                "advertised",
            ),
        ] {
            let companion = srv6_argument_companion_selector();
            let companion_key = parse_evpn_selector(&companion).unwrap();
            let request = proto::ExplainEvpnRouteRequest {
                received_from: received_from.map_or_else(String::new, |p| p.to_string()),
                advertised_to: advertised_to.map_or_else(String::new, |p| p.to_string()),
                srv6_argument_companion: Some(companion.clone()),
                ..evpn_explain_request()
            };
            let expected_key = parse_evpn_selector(request.key.as_ref().unwrap()).unwrap();
            let (tx, mut rx) = mpsc::channel(1);
            let actor = tokio::spawn(async move {
                let RibUpdate::ExplainEvpnRoute {
                    key,
                    received_from: received,
                    advertised_to: advertised,
                    srv6_argument_companion,
                    reply,
                } = rx.recv().await.unwrap()
                else {
                    panic!("expected exact EVPN explain query")
                };
                assert_eq!(key, expected_key);
                assert_eq!(srv6_argument_companion, Some(companion_key));
                assert_eq!(received, received_from);
                assert_eq!(advertised, advertised_to);
                let mut explanation = empty_evpn_explanation(key);
                explanation.received_from = received;
                explanation.srv6_argument = Some(ExplainSrv6Argument {
                    companion_key,
                    companion: None,
                    scope,
                    status: Srv6ArgumentStatus::Unavailable,
                    detail: "companion is absent in the selected scope".into(),
                    sid: None,
                    association: "caller_selected",
                });
                reply.send(explanation).unwrap();
            });
            let response = RibService::new(tx)
                .explain_evpn_route(Request::new(request))
                .await
                .unwrap()
                .into_inner();
            actor.await.unwrap();
            let argument = response.srv6_argument.unwrap();
            assert_eq!(argument.companion_key, Some(companion));
            assert!(argument.companion.is_none());
            assert_eq!(argument.scope, scope_name);
            assert_eq!(
                argument.scope_peer,
                if scope_name == "best" {
                    String::new()
                } else {
                    peer.to_string()
                }
            );
            assert_eq!(
                argument.status,
                proto::Srv6ArgumentStatus::Unavailable as i32
            );
            assert!(argument.sid.is_none());
            assert_eq!(argument.association, "caller_selected");
        }
    }

    #[test]
    fn srv6_argument_projection_preserves_status_scope_and_unverified_provenance() {
        use rustbgpd_rib::update::{ExplainSrv6Argument, Srv6ArgumentStatus as Status};
        let primary = evpn_explain_request().key.unwrap();
        let companion_selector = srv6_argument_companion_selector();
        let companion_key = parse_evpn_selector(&companion_selector).unwrap();
        let peer = PeerId::from_addr("192.0.2.9".parse().unwrap());
        let mut companion = non_unicast_routes("192.0.2.7".parse().unwrap()).0;
        companion.route = EvpnRoute::EadPerEs(rustbgpd_wire::EvpnEadPerEs {
            rd: "65000:200".parse().unwrap(),
            esi: rustbgpd_evpn::parse_esi("00:11:22:33:44:55:66:77:88:99").unwrap(),
            ethernet_tag: rustbgpd_wire::EthernetTagId::MAX_ET,
            label: rustbgpd_wire::MplsLabel::new(0),
        });
        for (status, expected_status, sid) in [
            (
                Status::Composed,
                proto::Srv6ArgumentStatus::Composed,
                Some("2001:db8::1234"),
            ),
            (
                Status::LocFuncOnly,
                proto::Srv6ArgumentStatus::LocFuncOnly,
                Some("2001:db8::"),
            ),
            (Status::Conflict, proto::Srv6ArgumentStatus::Conflict, None),
            (
                Status::Unavailable,
                proto::Srv6ArgumentStatus::Unavailable,
                None,
            ),
            (
                Status::Ambiguous,
                proto::Srv6ArgumentStatus::Ambiguous,
                None,
            ),
        ] {
            for (scope, scope_name, scope_peer) in [
                (RouteQueryScope::Best, "best", String::new()),
                (
                    RouteQueryScope::Received { peer: Some(peer) },
                    "received",
                    peer.to_string(),
                ),
                (
                    RouteQueryScope::Advertised { peer },
                    "advertised",
                    peer.to_string(),
                ),
            ] {
                let mut explanation =
                    empty_evpn_explanation(parse_evpn_selector(&primary).unwrap());
                let retained = (status != Status::Unavailable).then(|| companion.clone());
                let expected_companion = retained.as_ref().map(evpn_route_to_proto);
                explanation.srv6_argument = Some(ExplainSrv6Argument {
                    companion_key,
                    companion: retained,
                    scope,
                    status,
                    detail: "explicit pair; same egress association is not verified".into(),
                    sid: sid.map(|value| value.parse().unwrap()),
                    association: "caller_selected",
                });
                let response = explain_evpn_to_proto(
                    explanation,
                    primary.clone(),
                    Some(companion_selector.clone()),
                );
                assert_eq!(response.key, Some(primary.clone()));
                let argument = response.srv6_argument.unwrap();
                assert_eq!(argument.companion_key, Some(companion_selector.clone()));
                assert_eq!(argument.companion, expected_companion);
                assert_eq!(argument.scope, scope_name);
                assert_eq!(argument.scope_peer, scope_peer);
                assert_eq!(argument.status, expected_status as i32);
                assert_eq!(argument.sid.as_deref(), sid);
                assert_eq!(argument.association, "caller_selected");
                assert_eq!(
                    argument.detail,
                    "explicit pair; same egress association is not verified"
                );
            }
        }
    }

    #[tokio::test]
    async fn evpn_explain_forwards_every_typed_key_and_optional_peers() {
        for (selector, expected_key) in evpn_selector_cases() {
            for scoped in [false, true] {
                let received_from = scoped.then(|| "192.0.2.1".parse::<IpAddr>().unwrap());
                let advertised_to = scoped.then(|| "2001:db8::9".parse::<IpAddr>().unwrap());
                let (tx, mut rx) = mpsc::channel(1);
                let actor = tokio::spawn(async move {
                    let RibUpdate::ExplainEvpnRoute {
                        key,
                        received_from: received,
                        advertised_to: advertised,
                        srv6_argument_companion,
                        reply,
                    } = rx.recv().await.unwrap()
                    else {
                        panic!("expected exact EVPN explain query")
                    };
                    assert_eq!(key, expected_key);
                    assert_eq!(received, received_from.map(PeerId::from_addr));
                    assert_eq!(advertised, advertised_to.map(PeerId::from_addr));
                    assert!(srv6_argument_companion.is_none());
                    reply
                        .send(rustbgpd_rib::update::ExplainEvpnRoute {
                            peer_scope: rustbgpd_rib::PeerScope::default(),
                            key,
                            received_from: received,
                            received: None,
                            best: None,
                            selection_best: None,
                            compared: None,
                            candidate_count: 0,
                            reason: None,
                            reason_detail: String::new(),
                            selection_deferred: false,
                            export: None,
                            srv6_argument: None,
                        })
                        .unwrap();
                });
                let response = RibService::new(tx)
                    .explain_evpn_route(Request::new(proto::ExplainEvpnRouteRequest {
                        key: Some(selector.clone()),
                        received_from: received_from.map_or_else(String::new, |p| p.to_string()),
                        advertised_to: advertised_to.map_or_else(String::new, |p| p.to_string()),
                        srv6_argument_companion: None,
                    }))
                    .await
                    .unwrap()
                    .into_inner();
                actor.await.unwrap();
                assert_eq!(response.key, Some(selector.clone()));
                assert_eq!(
                    response.received_from,
                    received_from.map_or_else(String::new, |p| p.to_string())
                );
                assert_eq!(response.candidate_count, 0);
                assert!(
                    response.best.is_none()
                        && response.selection_best.is_none()
                        && response.received.is_none()
                        && response.selection_reason.is_none()
                        && response.export.is_none()
                        && response.srv6_argument.is_none()
                );
            }
        }
    }

    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "keeps one complete actor response and its distinct state-mapping assertions together"
    )]
    async fn evpn_explain_maps_selection_gates_and_committed_export_separately() {
        use rustbgpd_rib::update::{
            ExplainEvpnExport, ExplainEvpnRoute, ExplainReason, ExportGateStep,
        };
        let installed = non_unicast_routes("192.0.2.1".parse().unwrap()).0;
        let fresh = non_unicast_routes("192.0.2.2".parse().unwrap()).0;
        let source = non_unicast_routes("192.0.2.3".parse().unwrap()).0;
        let mut staged = installed.clone();
        staged.next_hop = "192.0.2.10".parse().unwrap();
        let mut committed = installed.clone();
        committed.next_hop = "192.0.2.11".parse().unwrap();
        let expected_staged = evpn_route_to_proto(&staged);
        let expected_committed = evpn_route_to_proto(&committed);
        let request = proto::ExplainEvpnRouteRequest {
            received_from: source.peer.to_string(),
            advertised_to: "192.0.2.9".into(),
            ..evpn_explain_request()
        };
        let explanation = ExplainEvpnRoute {
            peer_scope: rustbgpd_rib::PeerScope::default(),
            key: installed.key(),
            received_from: Some(source.peer),
            received: Some(source),
            best: Some(installed.clone()),
            selection_best: Some(fresh),
            compared: Some(installed),
            candidate_count: 3,
            reason: Some(rustbgpd_rib::best_path::BestPathReason::HigherLocalPref),
            reason_detail: "local preference 200 versus 100".into(),
            selection_deferred: true,
            export: Some(ExplainEvpnExport {
                peer: PeerId::from_addr("192.0.2.9".parse().unwrap()),
                decision: ExplainDecision::Advertise,
                reasons: vec![ExplainReason {
                    code: "export_permitted",
                    message: "term permit".into(),
                }],
                gates: vec![
                    ExportGateStep {
                        gate: "family",
                        code: "family_negotiated",
                        verdict: ExportGateVerdict::Pass,
                        detail: "EVPN negotiated".into(),
                    },
                    ExportGateStep {
                        gate: "export_policy",
                        code: "policy_permitted",
                        verdict: ExportGateVerdict::Pass,
                        detail: "term permit".into(),
                    },
                ],
                modifications: rustbgpd_policy::RouteModifications {
                    set_med: Some(0),
                    set_local_pref: Some(200),
                    as_path_prepend: vec![rustbgpd_policy::AsPathPrepend::asn(65000, 2)],
                    ..Default::default()
                },
                staged: Some(staged),
                advertised: Some(committed),
                already_advertised: false,
                outbound_dirty: true,
            }),
            srv6_argument: None,
        };
        let (tx, mut rx) = mpsc::channel(1);
        let actor = tokio::spawn(async move {
            let RibUpdate::ExplainEvpnRoute { reply, .. } = rx.recv().await.unwrap() else {
                panic!("expected exact EVPN explain query")
            };
            reply.send(explanation).unwrap();
        });
        let response = RibService::new(tx)
            .explain_evpn_route(Request::new(request))
            .await
            .unwrap()
            .into_inner();
        actor.await.unwrap();
        assert_eq!(response.best.unwrap().peer_address, "192.0.2.1");
        assert_eq!(response.selection_best.unwrap().peer_address, "192.0.2.2");
        assert_eq!(response.received.unwrap().peer_address, "192.0.2.3");
        assert_eq!(response.compared.unwrap().peer_address, "192.0.2.1");
        assert_eq!(response.candidate_count, 3);
        assert!(response.selection_deferred);
        let reason = response.selection_reason.unwrap();
        assert_eq!(reason.code, "higher_local_pref");
        assert_eq!(reason.message, "local preference 200 versus 100");
        let export = response.export.unwrap();
        assert_eq!(export.peer_address, "192.0.2.9");
        assert_eq!(export.decision, proto::ExplainDecision::Advertise as i32);
        assert_eq!(export.reasons[0].code, "export_permitted");
        assert_eq!(export.reasons[0].message, "term permit");
        assert_eq!(
            export
                .gates
                .iter()
                .map(|g| g.gate.as_str())
                .collect::<Vec<_>>(),
            ["family", "export_policy"]
        );
        assert_eq!(export.gates[1].code, "policy_permitted");
        assert_eq!(
            export.gates[1].verdict,
            proto::ExportGateVerdict::Pass as i32
        );
        assert_eq!(export.gates[1].detail, "term permit");
        let modifications = export.modifications.unwrap();
        assert_eq!(modifications.set_med, Some(0));
        assert_eq!(modifications.set_local_pref, Some(200));
        assert_eq!(modifications.as_path_prepend, [65000, 65000]);
        assert_eq!(export.staged, Some(expected_staged));
        assert_eq!(export.advertised, Some(expected_committed));
        assert!(!export.already_advertised);
        assert!(export.outbound_dirty);
    }

    /// The RIB actor's copy rule, for the non-unicast listing fakes.
    #[test]
    fn evpn_page_tokens_roundtrip_typed_keys_and_reject_tampering() {
        use rustbgpd_wire::{
            EthernetSegmentIdentifier, EthernetTagId, EvpnEs, EvpnMacIp, MacAddress, MplsLabel,
        };
        let peer = PeerId::from_addr("192.0.2.1".parse().unwrap());
        let scope = RouteQueryScope::Advertised { peer };
        let version = RoutePageVersion {
            epoch: 5,
            generation: 17,
        };
        let (mut route, ..) = non_unicast_routes(peer.addr());
        let rd = "65000:100".parse().unwrap();
        let mut variants = vec![route.route.clone()];
        variants.push(EvpnRoute::Es(EvpnEs {
            rd,
            esi: EthernetSegmentIdentifier([0, 1, 2, 3, 4, 5, 6, 7, 8, 9]),
            originator_ip: "2001:db8::2".parse().unwrap(),
        }));
        variants.push(EvpnRoute::MacIp(EvpnMacIp {
            rd,
            esi: EthernetSegmentIdentifier([0; 10]),
            ethernet_tag: EthernetTagId(3),
            mac: MacAddress([2, 0, 0, 0, 0, 1]),
            ip: Some("2001:db8::3".parse().unwrap()),
            label1: MplsLabel::new(100),
            label2: Some(MplsLabel::new(200)),
        }));
        variants.push(EvpnRoute::EadPerEs(rustbgpd_wire::EvpnEadPerEs {
            rd,
            esi: EthernetSegmentIdentifier([0, 1, 2, 3, 4, 5, 6, 7, 8, 9]),
            ethernet_tag: EthernetTagId(u32::MAX),
            label: MplsLabel::new(123),
        }));
        variants.push(EvpnRoute::EadPerEvi(rustbgpd_wire::EvpnEadPerEvi {
            rd,
            esi: EthernetSegmentIdentifier([0, 1, 2, 3, 4, 5, 6, 7, 8, 9]),
            ethernet_tag: EthernetTagId(17),
            label: MplsLabel::new(123),
        }));
        variants.push(EvpnRoute::IpPrefix(rustbgpd_wire::EvpnIpPrefixRoute {
            rd,
            esi: EthernetSegmentIdentifier([0; 10]),
            ethernet_tag: EthernetTagId(0),
            prefix: rustbgpd_wire::EvpnIpPrefixValue::V6(rustbgpd_wire::Ipv6Prefix::new(
                "2001:db8:1::".parse().unwrap(),
                64,
            )),
            gateway: "2001:db8::1".parse().unwrap(),
            label: MplsLabel::new(456),
        }));
        for variant in variants {
            route.route = variant;
            let token = encode_evpn_page_token(scope, "0:", &route, &PeerScope::default(), version)
                .unwrap();
            let cursor = decode_evpn_page_token(&token).unwrap();
            assert_eq!(cursor.after, (route.key(), PageSource::of(peer)));
            assert_eq!(cursor.scope, scope);
            assert_eq!(cursor.version, version);
            assert!(token.len() < 1024);
            for index in [0, token.find("0000000000000011").unwrap(), token.len() - 1] {
                let mut tampered = token.as_bytes().to_vec();
                tampered[index] = if tampered[index] == b'0' { b'1' } else { b'0' };
                assert_eq!(
                    decode_evpn_page_token(std::str::from_utf8(&tampered).unwrap())
                        .unwrap_err()
                        .code(),
                    tonic::Code::InvalidArgument
                );
            }
        }
        assert!(decode_evpn_page_token(&"x".repeat(1025)).is_err());
        assert!(decode_evpn_page_token("not a token").is_err());
    }

    #[test]
    fn evpn_peer_filters_match_typed_rd_and_route_type() {
        let (mut route, ..) = non_unicast_routes("192.0.2.1".parse().unwrap());
        let (filter, identity) = peer_evpn_filter(3, "065000:0100", "", "", None).unwrap();
        assert_eq!(
            identity,
            peer_evpn_filter(3, "65000:100", "", "", None).unwrap().1
        );
        let filter = filter.unwrap();
        assert!(filter(&route));
        assert!(!peer_evpn_filter(2, "", "", "", None).unwrap().0.unwrap()(
            &route
        ));
        let EvpnRoute::Imet(imet) = &mut route.route else {
            panic!("IMET fixture");
        };
        imet.rd = "65000:101".parse().unwrap();
        assert!(!filter(&route));
        assert!(peer_evpn_filter(0, "", "", "", None).unwrap().0.is_none());
    }

    #[tokio::test]
    async fn evpn_peer_pages_validate_scope_filters_and_map_stale_tokens() {
        let (tx, mut rx) = mpsc::channel(8);
        let svc = RibService::new(tx);
        let peer = PeerId::from_addr("192.0.2.1".parse().unwrap());
        let (route, ..) = non_unicast_routes(peer.addr());
        let version = RoutePageVersion {
            epoch: 2,
            generation: 3,
        };
        let token = encode_evpn_page_token(
            RouteQueryScope::Received { peer: Some(peer) },
            &peer_evpn_filter(3, "65000:100", "", "", None).unwrap().1,
            &route,
            &PeerScope::default(),
            version,
        )
        .unwrap();
        let request = proto::ListPeerEvpnRoutesRequest {
            neighbor_address: peer.to_string(),
            route_type_filter: 3,
            rd_filter: "65000:100".into(),
            page_size: 1,
            page_token: token.clone(),
            ..Default::default()
        };
        let task = tokio::spawn(async move {
            let Some(RibUpdate::QueryEvpnRoutesPage {
                scope,
                filter,
                after,
                expected_version,
                page_size,
                reply,
            }) = rx.recv().await
            else {
                panic!("expected EVPN page");
            };
            assert_eq!(scope, RouteQueryScope::Received { peer: Some(peer) });
            assert_eq!(after, Some((route.key(), PageSource::of(peer))));
            assert_eq!(expected_version, Some(version));
            assert_eq!(page_size, 1);
            assert!(filter.as_ref().unwrap()(&route));
            let (other, ..) = non_unicast_routes("192.0.2.2".parse().unwrap());
            assert!(
                filter.as_ref().unwrap()(&other),
                "source filtering belongs to scope, not predicate"
            );
            reply.send(Err(RoutePageError::Invalidated)).unwrap();
        });
        assert_eq!(
            svc.list_received_evpn_routes(Request::new(request.clone()))
                .await
                .unwrap_err()
                .code(),
            tonic::Code::Aborted
        );
        task.await.unwrap();
        assert_eq!(
            svc.list_advertised_evpn_routes(Request::new(request.clone()))
                .await
                .unwrap_err()
                .code(),
            tonic::Code::InvalidArgument
        );
        for invalid in [
            proto::ListPeerEvpnRoutesRequest {
                neighbor_address: String::new(),
                ..request.clone()
            },
            proto::ListPeerEvpnRoutesRequest {
                neighbor_address: "192.0.2.2".into(),
                ..request.clone()
            },
            proto::ListPeerEvpnRoutesRequest {
                route_type_filter: 2,
                ..request.clone()
            },
            proto::ListPeerEvpnRoutesRequest {
                route_type_filter: 7,
                ..request.clone()
            },
            proto::ListPeerEvpnRoutesRequest {
                rd_filter: "65000:101".into(),
                ..request.clone()
            },
            proto::ListPeerEvpnRoutesRequest {
                rd_filter: "bad".into(),
                ..request.clone()
            },
        ] {
            assert_eq!(
                svc.list_received_evpn_routes(Request::new(invalid))
                    .await
                    .unwrap_err()
                    .code(),
                tonic::Code::InvalidArgument
            );
        }
    }

    #[tokio::test]
    async fn evpn_peer_page_response_preserves_source_and_bounded_metadata() {
        let source = "192.0.2.1".parse().unwrap();
        let destination = PeerId::from_addr("192.0.2.2".parse().unwrap());
        let (route, ..) = non_unicast_routes(source);
        let expected_key = route.key();
        let (tx, mut rx) = mpsc::channel(8);
        let svc = RibService::new(tx);
        let task = tokio::spawn(async move {
            let Some(RibUpdate::QueryEvpnRoutesPage {
                scope,
                after,
                expected_version,
                page_size,
                reply,
                ..
            }) = rx.recv().await
            else {
                panic!("expected EVPN page");
            };
            assert_eq!(scope, RouteQueryScope::Advertised { peer: destination });
            assert_eq!(after, None);
            assert_eq!(expected_version, None);
            assert_eq!(page_size, 100);
            reply
                .send(Ok(rustbgpd_rib::EvpnRoutePage {
                    peer_scope: rustbgpd_rib::PeerScope::default(),
                    routes: vec![route],
                    total: 2,
                    has_more: true,
                    version: RoutePageVersion {
                        epoch: 7,
                        generation: 8,
                    },
                }))
                .unwrap();
        });
        let response = svc
            .list_advertised_evpn_routes(Request::new(proto::ListPeerEvpnRoutesRequest {
                neighbor_address: destination.to_string(),
                ..Default::default()
            }))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(response.routes[0].peer_address, source.to_string());
        assert_eq!(response.total_count, 2);
        assert_eq!(response.page_version.unwrap().generation, 8);
        let cursor = decode_evpn_page_token(&response.next_page_token).unwrap();
        assert_eq!(
            cursor.after,
            (expected_key, PageSource::of(PeerId::from_addr(source)))
        );
        assert_eq!(
            cursor.scope,
            RouteQueryScope::Advertised { peer: destination }
        );
        task.await.unwrap();
    }

    #[tokio::test]
    async fn evpn_advertised_page_refuses_unsettled_group_projection() {
        let (tx, mut rx) = mpsc::channel(1);
        let svc = RibService::new(tx);
        let task = tokio::spawn(async move {
            let Some(RibUpdate::QueryEvpnRoutesPage { scope, reply, .. }) = rx.recv().await else {
                panic!("expected EVPN advertised page");
            };
            assert_eq!(
                scope,
                RouteQueryScope::Advertised {
                    peer: PeerId::from_addr("192.0.2.2".parse().unwrap()),
                }
            );
            reply.send(Err(RoutePageError::ResyncInProgress)).unwrap();
        });
        let error = svc
            .list_advertised_evpn_routes(Request::new(proto::ListPeerEvpnRoutesRequest {
                neighbor_address: "192.0.2.2".into(),
                ..Default::default()
            }))
            .await
            .unwrap_err();
        assert_eq!(error.code(), tonic::Code::FailedPrecondition);
        assert!(error.message().contains("resynchronization"));
        task.await.unwrap();
    }

    #[tokio::test]
    async fn unicast_advertised_page_refuses_unsettled_group_projection() {
        let (tx, mut rx) = mpsc::channel(1);
        let svc = RibService::new(tx);
        let task = tokio::spawn(async move {
            let Some(RibUpdate::QueryRoutesPage { scope, reply, .. }) = rx.recv().await else {
                panic!("expected unicast advertised page");
            };
            assert_eq!(
                scope,
                RouteQueryScope::Advertised {
                    peer: PeerId::from_addr("192.0.2.2".parse().unwrap()),
                }
            );
            reply.send(Err(RoutePageError::ResyncInProgress)).unwrap();
        });
        let error = svc
            .list_advertised_routes(Request::new(proto::ListRoutesRequest {
                neighbor_address: "192.0.2.2".into(),
                ..Default::default()
            }))
            .await
            .unwrap_err();
        assert_eq!(error.code(), tonic::Code::FailedPrecondition);
        assert_eq!(
            error.message(),
            "advertised routes are unavailable until outbound resynchronization completes"
        );
        task.await.unwrap();
    }

    fn matching<T: Clone>(rows: &[T], filter: Option<&RibRowFilter<T>>) -> Vec<T> {
        rows.iter()
            .filter(|row| filter.is_none_or(|matches| matches(row)))
            .cloned()
            .collect()
    }

    fn fib_table_proto(name: &str) -> proto::FibTableConfig {
        proto::FibTableConfig {
            name: name.to_string(),
            table_id: 1000,
            metric: 200,
            ..Default::default()
        }
    }

    #[test]
    fn bgpls_route_to_proto_preserves_opaque_vpn_fields() {
        let nlri = decode_bgpls_vpn_nlri(&[
            0xfd, 0xe8, 0, 12, // type 65000, length = RD + 4 bytes
            0, 0, 0xfd, 0xe8, 0, 0, 0, 42, // RD
            0xde, 0xad, 0xbe, 0xef, // opaque payload
        ])
        .expect("fixture BGP-LS VPN NLRI decodes")
        .pop()
        .expect("fixture contains one NLRI");

        let route = BgpLsRibRoute {
            family: BgpLsFamily::LinkStateVpn,
            nlri,
            next_hop: Ipv4Addr::new(192, 0, 2, 1).into(),
            peer: PeerId::from_addr(Ipv4Addr::new(192, 0, 2, 2).into()),
            attributes: AttrSet::new(vec![
                PathAttribute::AsPath(AsPath {
                    segments: vec![AsPathSegment::AsSequence(vec![64512, 64513])],
                }),
                PathAttribute::Communities(vec![0x0001_0002]),
                PathAttribute::Unknown(RawAttribute {
                    flags: 0x80,
                    type_code: 29,
                    data: Bytes::from_static(&[0xba, 0xdc, 0x0d, 0xe0]),
                }),
            ]),
            received_at: Instant::now(),
            origin_type: rustbgpd_rib::RouteOrigin::Ibgp,
            peer_router_id: Ipv4Addr::new(192, 0, 2, 2),
            is_stale: true,
            is_llgr_stale: false,
            path_id: 9,
        };

        let entry = bgpls_route_to_proto(&route);
        assert_eq!(entry.afi_safi, proto::AddressFamily::BgpLsVpn as i32);
        assert_eq!(entry.family, "linkstate_vpn");
        assert_eq!(entry.nlri_type, 65_000);
        assert_eq!(entry.nlri_type_name, "unknown_65000");
        assert_eq!(entry.route_distinguisher, [0, 0, 0xfd, 0xe8, 0, 0, 0, 42]);
        assert_eq!(entry.payload, [0xde, 0xad, 0xbe, 0xef]);
        assert_eq!(entry.next_hop, "192.0.2.1");
        assert_eq!(entry.peer_address, "192.0.2.2");
        assert_eq!(entry.as_path, [64512, 64513]);
        assert_eq!(entry.communities, [0x0001_0002]);
        assert_eq!(entry.bgp_ls_attribute, [0xba, 0xdc, 0x0d, 0xe0]);
        assert!(entry.stale);
        assert_eq!(entry.path_id, 9);
    }

    #[test]
    fn bgpls_route_to_proto_keeps_missing_rd_empty_and_explicit_zero_rd() {
        let peer = IpAddr::V4("192.0.2.2".parse().unwrap());
        let routes = bgpls_test_routes(peer);
        let base = routes
            .iter()
            .find(|route| route.family == BgpLsFamily::LinkState)
            .expect("base fixture");
        assert!(
            bgpls_route_to_proto(base).route_distinguisher.is_empty(),
            "base BGP-LS has no Route Distinguisher"
        );

        let mut zero = base.clone();
        zero.family = BgpLsFamily::LinkStateVpn;
        zero.nlri.route_distinguisher = Some([0; 8]);
        assert_eq!(
            bgpls_route_to_proto(&zero).route_distinguisher,
            vec![0; 8],
            "an explicit zero VPN Route Distinguisher stays eight bytes"
        );
    }

    #[test]
    fn vpn_route_to_proto_preserves_rd_prefix_labels_and_route_targets() {
        use rustbgpd_wire::{ExtendedCommunity, MplsLabelEntry, VpnNlri, VpnPrefix};

        let route = VpnRibRoute {
            nlri: VpnNlri {
                labels: vec![
                    MplsLabelEntry::try_new(16_000, 0, false).unwrap(),
                    MplsLabelEntry::try_new(24_017, 0, true).unwrap(),
                ],
                route_distinguisher: rustbgpd_wire::RouteDistinguisher([
                    0, 0, 0xFD, 0xE8, 0, 0, 0, 1,
                ]),
                prefix: VpnPrefix::v4(Ipv4Addr::new(10, 1, 0, 0), 24).unwrap(),
            },
            next_hop: Ipv4Addr::new(192, 0, 2, 1).into(),
            link_local_next_hop: None,
            next_hop_scope: None,
            peer: PeerId::from_addr(Ipv4Addr::new(192, 0, 2, 2).into()),
            attributes: AttrSet::new(vec![
                PathAttribute::AsPath(AsPath {
                    segments: vec![AsPathSegment::AsSequence(vec![64512, 64513])],
                }),
                PathAttribute::Communities(vec![0x0001_0002]),
                // 2-octet AS Route Target: RT:65000:1
                PathAttribute::ExtendedCommunities(vec![ExtendedCommunity::new(
                    0x0002_FDE8_0000_0001,
                )]),
            ]),
            received_at: Instant::now(),
            origin_type: rustbgpd_rib::RouteOrigin::Ibgp,
            peer_router_id: Ipv4Addr::new(192, 0, 2, 2),
            is_stale: true,
            status: rustbgpd_rib::route::PathStatus::default(),
            path_id: 0,
        };

        let entry = vpn_route_to_proto(&route);
        assert_eq!(entry.afi_safi, "l3vpn_ipv4_unicast");
        assert_eq!(entry.route_distinguisher, [0, 0, 0xFD, 0xE8, 0, 0, 0, 1]);
        assert_eq!(entry.route_distinguisher_str, "65000:1");
        assert_eq!(entry.prefix, "10.1.0.0/24");
        assert_eq!(entry.labels, [16_000, 24_017]);
        assert_eq!(entry.next_hop, "192.0.2.1");
        assert_eq!(entry.peer_address, "192.0.2.2");
        assert_eq!(entry.as_path, [64512, 64513]);
        assert_eq!(entry.communities, ["1:2"]);
        assert_eq!(entry.extended_communities, ["RT:65000:1"]);
        assert!(entry.stale);
        assert!(!entry.llgr_stale);
        assert_eq!(entry.path_id, 0);
    }

    /// Extended communities whose short `RT:`/`RO:` text would parse back
    /// to a different value, one per ambiguous encoding, plus the
    /// unambiguous forms that keep their short text.
    const EXTCOMM_ROUND_TRIP_CASES: [(u64, &str); 10] = [
        // Two-octet-AS route target.
        (0x0002_fde8_0000_0001, "RT:65000:1"),
        // Four-octet-AS route target above 65535.
        (0x0202_fa56_ea00_0009, "RT:4200000000:9"),
        // Four-octet-AS route target with an ASN that fits two octets.
        (0x0202_0000_fde9_0009, "0x02020000fde90009"),
        // IPv4-address-specific route target.
        (0x0102_c000_0201_0064, "RT:192.0.2.1:100"),
        // Two-octet-AS route origin.
        (0x0003_fde9_0000_000a, "RO:65001:10"),
        // Non-transitive route targets, types 0x40 to 0x42.
        (0x4002_fde9_0000_0009, "0x4002fde900000009"),
        (0x4102_c000_0201_0064, "0x4102c00002010064"),
        (0x4202_fa56_ea00_0009, "0x4202fa56ea000009"),
        // RFC 8097 origin validation.
        (0x4300_0000_0000_0002, "OV_INVALID"),
        // Unknown type.
        (0x8899_aabb_ccdd_eeff, "0x8899aabbccddeeff"),
    ];

    fn assert_extcomm_round_trip(rendered: &[String]) {
        let expected: Vec<&str> = EXTCOMM_ROUND_TRIP_CASES.iter().map(|(_, s)| *s).collect();
        assert_eq!(rendered, expected);
        for ((raw, _), text) in EXTCOMM_ROUND_TRIP_CASES.iter().zip(rendered) {
            assert_eq!(
                rustbgpd_policy::extcomm::parse(text),
                Some(*raw),
                "{text} must parse back to 0x{raw:016x}"
            );
        }
    }

    fn extcomm_round_trip_attributes() -> Arc<AttrSet> {
        AttrSet::new(vec![PathAttribute::ExtendedCommunities(
            EXTCOMM_ROUND_TRIP_CASES
                .iter()
                .map(|(raw, _)| rustbgpd_wire::ExtendedCommunity::new(*raw))
                .collect(),
        )])
    }

    #[test]
    fn vpn_and_labeled_extended_communities_round_trip() {
        use rustbgpd_wire::{LabeledNlri, MplsLabelEntry, VpnNlri, VpnPrefix};

        let label = MplsLabelEntry::try_new(16_000, 0, true).unwrap();
        let vpn = VpnRibRoute {
            nlri: VpnNlri {
                labels: vec![label],
                route_distinguisher: rustbgpd_wire::RouteDistinguisher([
                    0, 0, 0xFD, 0xE8, 0, 0, 0, 1,
                ]),
                prefix: VpnPrefix::v4(Ipv4Addr::new(10, 1, 0, 0), 24).unwrap(),
            },
            next_hop: Ipv4Addr::new(192, 0, 2, 1).into(),
            link_local_next_hop: None,
            next_hop_scope: None,
            peer: PeerId::from_addr(Ipv4Addr::new(192, 0, 2, 2).into()),
            attributes: extcomm_round_trip_attributes(),
            received_at: Instant::now(),
            origin_type: rustbgpd_rib::RouteOrigin::Ibgp,
            peer_router_id: Ipv4Addr::new(192, 0, 2, 2),
            is_stale: false,
            status: rustbgpd_rib::route::PathStatus::default(),
            path_id: 0,
        };
        assert_extcomm_round_trip(&vpn_route_to_proto(&vpn).extended_communities);

        let labeled = LabeledRibRoute {
            nlri: LabeledNlri {
                labels: vec![label],
                prefix: Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 2, 0, 0), 24)),
            },
            next_hop: Ipv4Addr::new(192, 0, 2, 1).into(),
            link_local_next_hop: None,
            next_hop_scope: None,
            peer: PeerId::from_addr(Ipv4Addr::new(192, 0, 2, 2).into()),
            attributes: extcomm_round_trip_attributes(),
            received_at: Instant::now(),
            origin_type: rustbgpd_rib::RouteOrigin::Ibgp,
            peer_router_id: Ipv4Addr::new(192, 0, 2, 2),
            is_stale: false,
            is_llgr_stale: false,
            path_id: 0,
        };
        assert_extcomm_round_trip(&labeled_route_to_proto(&labeled).extended_communities);
    }

    /// The VPN flow-rule scope route targets keep their own asdot grammar,
    /// which external tooling parses; a four-octet-AS value with a small ASN prints
    /// as `0.<asn>:<n>`, never through the shared extended-community form.
    #[test]
    fn flowspec_scope_route_target_strings_are_unchanged() {
        use rustbgpd_wire::ExtendedCommunity;

        for (raw, text) in [
            (0x0002_fde8_0000_0001, Some("65000:1")),
            (0x0102_c000_0201_0064, Some("192.0.2.1:100")),
            (0x0202_0000_fde8_0309, Some("0.65000:777")),
            (0x0202_fa56_ea00_0009, Some("4200000000:9")),
            (0x0003_fde9_0000_000a, None),
            (0x4002_fde9_0000_0009, None),
        ] {
            assert_eq!(
                flowspec_scope_rt_to_proto(ExtendedCommunity::new(raw)).as_deref(),
                text,
                "0x{raw:016x}"
            );
        }
    }

    /// LAN-347: the unicast conversion dropped the GR stale flags, so
    /// A page that left the RIB still renders its neighbor's address, and
    /// still builds its cursor from it, after that neighbor is deleted and
    /// other neighbors come and go before the page is converted.
    #[test]
    fn a_page_renders_its_neighbor_after_release_and_slot_churn() {
        let address: IpAddr = "192.0.2.77".parse().unwrap();
        let peer = PeerId::allocate(rustbgpd_rib::PeerEndpoint::new(address, None, None));
        let mut route = test_route(
            Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 24)),
            vec![],
        );
        route.peer = peer;
        let page = RoutePage {
            releasing: [false; 2],
            peer_scope: rustbgpd_rib::PeerScope::default(),
            routes: vec![route],
            total: 2,
            has_more: true,
            version: RoutePageVersion::default(),
            injection: Vec::new(),
        };

        // Deleted while the page is in flight, then other neighbors churn.
        assert!(peer.release());
        for octet in 0..=255u8 {
            let churn = PeerId::allocate(rustbgpd_rib::PeerEndpoint::new(
                IpAddr::V4(Ipv4Addr::new(198, 18, 0, octet)),
                None,
                None,
            ));
            assert!(churn.release());
        }

        let scope = RouteQueryScope::Received { peer: None };
        let response = route_page_to_response(&page, scope, &"0".repeat(64), false, None, false);
        assert_eq!(response.routes[0].peer_address, "192.0.2.77");
        let cursor = decode_route_page_token(&response.next_page_token).unwrap();
        assert_eq!(cursor.after.1.addr, address);
    }

    /// `rbgp rib received` showed stale routes as normal during a
    /// graceful-restart window.
    #[test]
    fn route_to_proto_populates_gr_stale_flags() {
        let mut route = Route {
            prefix: Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 24)),
            next_hop: "192.0.2.1".parse().unwrap(),
            link_local_next_hop: None,
            next_hop_scope: None,
            peer: PeerId::from_addr("192.0.2.2".parse().unwrap()),
            attributes: AttrSet::new(vec![]),
            received_at: rustbgpd_rib::route::ReceivedAt::now(),
            origin_type: rustbgpd_rib::RouteOrigin::Ebgp,
            peer_router_id: Ipv4Addr::UNSPECIFIED,
            is_stale: true,
            status: rustbgpd_rib::route::PathStatus::default(),
            path_id: 0,
            validation_state: rustbgpd_wire::RpkiValidation::NotFound,
            aspa_state: rustbgpd_wire::AspaValidation::Unknown,
            received_as_path: None,
            aspa_context: rustbgpd_rib::route::AspaContextId::DEFAULT,
        };

        let entry = route_to_proto(&route, true);
        assert_eq!(entry.prefix, "10.0.0.0");
        assert_eq!(entry.prefix_length, 24);
        assert!(entry.best);
        assert!(entry.stale);
        assert!(!entry.llgr_stale);

        route.status.set_llgr_stale(true);
        let entry = route_to_proto(&route, false);
        assert!(entry.stale);
        assert!(entry.llgr_stale);

        route.is_stale = false;
        route.status.set_llgr_stale(false);
        let entry = route_to_proto(&route, false);
        assert!(!entry.stale);
        assert!(!entry.llgr_stale);
    }

    #[test]
    fn route_page_reports_next_hop_state_outside_advertised_views() {
        let prefix = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 24));
        let mut down = test_route(prefix, vec![]);
        down.status.set_next_hop_down(true);
        let page = RoutePage {
            routes: vec![down],
            total: 1,
            ..RoutePage::default()
        };
        let peer = PeerId::from_addr("192.0.2.1".parse().unwrap());

        let best = route_page_to_response(&page, RouteQueryScope::Best, "id", true, None, true);
        assert_eq!(best.routes[0].next_hop_unreachable, Some(true));
        let received = route_page_to_response(
            &page,
            RouteQueryScope::Received { peer: None },
            "id",
            false,
            None,
            true,
        );
        assert_eq!(received.routes[0].next_hop_unreachable, Some(true));
        let advertised = route_page_to_response(
            &page,
            RouteQueryScope::Advertised { peer },
            "id",
            false,
            None,
            true,
        );
        assert_eq!(advertised.routes[0].next_hop_unreachable, None);
        let disabled =
            route_page_to_response(&page, RouteQueryScope::Best, "id", true, None, false);
        assert_eq!(disabled.routes[0].next_hop_unreachable, None);
    }

    #[test]
    fn vpn_conversion_reports_next_hop_state_only_when_requested() {
        let (_, _, mut vpn, _, _) = non_unicast_routes("192.0.2.1".parse().unwrap());
        let peers = PeerScope::default();

        assert_eq!(vpn_route_to_proto(&vpn).next_hop_unreachable, None);
        assert_eq!(
            vpn_route_to_proto_in(&vpn, &peers, false).next_hop_unreachable,
            None
        );
        assert_eq!(
            vpn_route_to_proto_in(&vpn, &peers, true).next_hop_unreachable,
            Some(false)
        );
        vpn.status.set_next_hop_down(true);
        assert_eq!(
            vpn_route_to_proto_in(&vpn, &peers, true).next_hop_unreachable,
            Some(true)
        );
    }

    #[test]
    fn explain_best_path_reports_next_hop_state_only_when_enabled() {
        let prefix = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 24));
        let route = test_route(prefix, vec![]);
        let explanation = rustbgpd_rib::ExplainBestPath {
            best_aspa_invalid_hop: None,
            peer_scope: rustbgpd_rib::PeerScope::default(),
            prefix,
            best: Some(route.clone()),
            candidates: vec![rustbgpd_rib::BestPathCandidate {
                aspa_invalid_hop: None,
                route: Route {
                    path_id: 1,
                    ..route
                },
                vs_best_reason: rustbgpd_rib::BestPathReason::LowerPathId,
                vs_best_ordering: std::cmp::Ordering::Greater,
                advertised_path_id: 0,
                vs_best_detail: "path_id 1 > 0".to_string(),
                multipath: rustbgpd_rib::MultipathEligibility::None,
            }],
            peer: None,
            orr_vantage: None,
            add_path_send_max: 0,
            best_reason: Some(rustbgpd_rib::BestPathReason::LowerPathId),
            best_reason_detail: "path_id 0 < 1".to_string(),
            validation_ranking: rustbgpd_rib::ValidationRanking::Off,
        };

        let disabled = explain_best_path_to_proto(explanation.clone(), false);
        assert_eq!(disabled.best_route.unwrap().next_hop_unreachable, None);
        assert_eq!(
            disabled.candidates[0]
                .route
                .as_ref()
                .unwrap()
                .next_hop_unreachable,
            None
        );

        let enabled = explain_best_path_to_proto(explanation, true);
        assert_eq!(
            enabled.best_route.unwrap().next_hop_unreachable,
            Some(false)
        );
        assert_eq!(
            enabled.candidates[0]
                .route
                .as_ref()
                .unwrap()
                .next_hop_unreachable,
            Some(false)
        );
    }

    #[test]
    fn rtc_page_cursor_accepts_only_valid_lengths() {
        let peer = rustbgpd_rib::PageSource::of(rustbgpd_rib::PeerId::from_addr(
            "192.0.2.1".parse().unwrap(),
        ));
        for length in [0u8, 32, 48, 96] {
            let nlri = rustbgpd_wire::RtcNlri::new(65000, 0x0002_FDE9_0000_0064, length).unwrap();
            let cursor = format!(
                "{}~{}~{}~{peer}~7",
                nlri.origin_as, nlri.route_target_bits, nlri.prefix_len
            );
            assert_eq!(parse_rtc_page_key(&cursor).unwrap(), (nlri, peer, 7));
        }
        for length in [31u8, 97] {
            let cursor = format!("65000~169869312000100~{length}~{peer}~7");
            assert!(parse_rtc_page_key(&cursor).is_err(), "length {length}");
        }
    }

    #[test]
    fn rtc_route_to_proto_renders_default_and_full_nlri() {
        let full = RtcRibRoute {
            // RT:65001:100 from origin AS 65001, /96.
            nlri: rustbgpd_wire::RtcNlri::new(65001, 0x0002_FDE9_0000_0064, 96).unwrap(),
            next_hop: Ipv4Addr::new(192, 0, 2, 1).into(),
            peer: PeerId::from_addr(Ipv4Addr::new(192, 0, 2, 2).into()),
            attributes: AttrSet::new(vec![
                PathAttribute::AsPath(AsPath {
                    segments: vec![AsPathSegment::AsSequence(vec![64512, 64513])],
                }),
                PathAttribute::Communities(vec![0x0001_0002]),
            ]),
            received_at: Instant::now(),
            origin_type: rustbgpd_rib::RouteOrigin::Ibgp,
            peer_router_id: Ipv4Addr::new(192, 0, 2, 2),
            is_stale: true,
            is_llgr_stale: false,
            path_id: 0,
        };
        let entry = rtc_route_to_proto(&full);
        assert!(!entry.is_default);
        assert_eq!(entry.origin_as, 65001);
        assert_eq!(entry.route_target, "RT:65001:100");
        assert_eq!(entry.prefix_len, 96);
        assert_eq!(entry.next_hop, "192.0.2.1");
        assert_eq!(entry.peer_address, "192.0.2.2");
        assert_eq!(entry.as_path, [64512, 64513]);
        assert_eq!(entry.communities, ["1:2"]);
        assert!(entry.stale);
        assert!(!entry.llgr_stale);

        // A four-octet-AS route target with a small ASN prints in hex, and
        // that text selects the same route through route_target_filter.
        let ambiguous = RtcRibRoute {
            nlri: rustbgpd_wire::RtcNlri::new(65001, 0x0202_0000_FDE9_0009, 96).unwrap(),
            ..full
        };
        let entry = rtc_route_to_proto(&ambiguous);
        assert_eq!(entry.route_target, "0x02020000fde90009");
        assert_eq!(
            parse_family_route_target(&entry.route_target).unwrap(),
            Some(0x0202_0000_FDE9_0009)
        );

        // Every form the list prints round-trips, including non-RT values.
        for value in [
            rustbgpd_wire::ExtendedCommunity::new(0x0002_FDE9_0000_0064),
            rustbgpd_wire::ExtendedCommunity::new(0x0003_FDE9_0000_0064),
            rustbgpd_wire::ExtendedCommunity::ORIGIN_VALIDATION_VALID,
            rustbgpd_wire::ExtendedCommunity::es_import_rt([0x02, 0, 0, 0, 0, 1]),
            rustbgpd_wire::ExtendedCommunity::new(0x0601_0000_0000_0001),
        ] {
            let text = rustbgpd_policy::extcomm::format(value.as_u64());
            assert_eq!(
                parse_family_route_target(&text).unwrap(),
                Some(value.as_u64()),
                "{text}"
            );
        }
        assert!(parse_family_route_target("0x06020000000000").is_err());

        let default = RtcRibRoute {
            nlri: rustbgpd_wire::RtcNlri::DEFAULT,
            next_hop: Ipv4Addr::UNSPECIFIED.into(),
            peer: PeerId::from_addr(Ipv4Addr::UNSPECIFIED.into()),
            attributes: AttrSet::new(vec![]),
            received_at: Instant::now(),
            origin_type: rustbgpd_rib::RouteOrigin::Local,
            peer_router_id: Ipv4Addr::UNSPECIFIED,
            is_stale: false,
            is_llgr_stale: false,
            path_id: 0,
        };
        let entry = rtc_route_to_proto(&default);
        assert!(entry.is_default);
        assert_eq!(entry.origin_as, 0);
        assert_eq!(entry.route_target, "");
        assert_eq!(entry.prefix_len, 0);
        assert_eq!(entry.peer_address, "0.0.0.0");
    }

    /// `ListOrrTopologyNodes`/`ListOrrTopologyLinks` round-trip: the service
    /// queries the manager channel and maps each page row to proto entries.
    #[tokio::test]
    async fn list_orr_topology_nodes_and_links_map_page_rows() {
        let (tx, mut rx) = mpsc::channel(16);
        let svc = RibService::new(tx);
        tokio::spawn(async move {
            while let Some(update) = rx.recv().await {
                match update {
                    RibUpdate::QueryOrrTopologyNodesPage { reply, .. } => {
                        let _ = reply.send(Ok(rustbgpd_rib::RibRowsPage {
                            routes: vec![OrrNodeSnapshot {
                                key_hex: "02aabb".to_string(),
                                asn: Some(64512),
                                bgp_ls_id: None,
                                router_id_hex: "000000000001".to_string(),
                                link_count: 2,
                            }],
                            total: 1,
                            has_more: false,
                            version: rustbgpd_rib::RoutePageVersion {
                                epoch: 3,
                                generation: 7,
                            },
                            peer_scope: rustbgpd_rib::PeerScope::default(),
                        }));
                    }
                    RibUpdate::QueryOrrTopologyLinksPage { reply, .. } => {
                        let _ = reply.send(Ok(rustbgpd_rib::RibRowsPage {
                            routes: vec![OrrLinkSnapshot {
                                local_key_hex: "02aabb".to_string(),
                                local_router_id_hex: "000000000001".to_string(),
                                remote_key_hex: "02ccdd".to_string(),
                                remote_router_id_hex: String::new(),
                                cost: 10,
                                addresses: vec!["10.0.8.1".to_string()],
                                nlri: rustbgpd_wire::bgpls::BgpLsNlri {
                                    nlri_type: rustbgpd_wire::bgpls::BgpLsNlriType::Link,
                                    route_distinguisher: None,
                                    payload: bytes::Bytes::new(),
                                },
                            }],
                            total: 1,
                            has_more: false,
                            version: rustbgpd_rib::RoutePageVersion {
                                epoch: 3,
                                generation: 7,
                            },
                            peer_scope: rustbgpd_rib::PeerScope::default(),
                        }));
                    }
                    _ => panic!("unexpected RIB update"),
                }
            }
        });

        let nodes_response = svc
            .list_orr_topology_nodes(Request::new(proto::ListOrrTopologyNodesRequest::default()))
            .await
            .expect("nodes query succeeds")
            .into_inner();
        assert_eq!(
            nodes_response.page_version,
            Some(proto::RoutePageVersion {
                epoch: 3,
                generation: 7,
            })
        );
        let nodes = nodes_response.nodes;
        assert_eq!(nodes.len(), 1);
        assert_eq!(nodes[0].key, "02aabb");
        assert_eq!(nodes[0].asn, 64512);
        assert_eq!(nodes[0].bgp_ls_id, 0, "absent BGP-LS id flattens to 0");
        assert_eq!(nodes[0].router_id, "000000000001");
        assert_eq!(nodes[0].link_count, 2);

        let links_response = svc
            .list_orr_topology_links(Request::new(proto::ListOrrTopologyLinksRequest::default()))
            .await
            .expect("links query succeeds")
            .into_inner();
        assert_eq!(
            links_response.page_version,
            Some(proto::RoutePageVersion {
                epoch: 3,
                generation: 7,
            })
        );
        let links = links_response.links;
        assert_eq!(links.len(), 1);
        assert_eq!(links[0].local_key, "02aabb");
        assert_eq!(links[0].remote_key, "02ccdd");
        assert_eq!(links[0].remote_router_id, "");
        assert_eq!(links[0].cost, 10);
        assert_eq!(links[0].addresses, ["10.0.8.1"]);
    }

    /// `ListOrrStatus` round-trip: the service queries the manager
    /// channel and maps the per-vantage status snapshot to proto entries
    /// (absent descriptors flatten to 0/empty).
    #[tokio::test]
    async fn list_orr_status_round_trips_snapshot() {
        use rustbgpd_rib::OrrVantageStatus;

        let (tx, mut rx) = mpsc::channel(16);
        let svc = RibService::new(tx);
        tokio::spawn(async move {
            while let Some(update) = rx.recv().await {
                let RibUpdate::QueryOrrStatus { reply } = update else {
                    panic!("unexpected RIB update");
                };
                let _ = reply.send(OrrStatusSnapshot {
                    vantages: vec![
                        OrrVantageStatus {
                            vantage: "10.0.8.1".parse().unwrap(),
                            resolved: true,
                            node_key_hex: "02aabb".to_string(),
                            asn: Some(64512),
                            bgp_ls_id: None,
                            router_id_hex: "000000000001".to_string(),
                            reachable_nodes: 3,
                            peers: vec![rustbgpd_rib::PeerEndpoint::new(
                                "192.0.2.1".parse().unwrap(),
                                None,
                                None,
                            )],
                        },
                        OrrVantageStatus {
                            vantage: "203.0.113.9".parse().unwrap(),
                            resolved: false,
                            node_key_hex: String::new(),
                            asn: None,
                            bgp_ls_id: None,
                            router_id_hex: String::new(),
                            reachable_nodes: 0,
                            peers: vec![rustbgpd_rib::PeerEndpoint::new(
                                "192.0.2.2".parse().unwrap(),
                                None,
                                None,
                            )],
                        },
                    ],
                    topology_nodes: 4,
                    topology_links: 4,
                    input_diagnostics: rustbgpd_rib::orr::OrrInputDiagnostics {
                        included_default: 8,
                        excluded_nondefault: 2,
                        malformed_topology: 1,
                        malformed_attribute_29: 3,
                        default_with_ignored_flex_algo: 4,
                    },
                });
            }
        });

        let resp = svc
            .list_orr_status(Request::new(proto::ListOrrStatusRequest {}))
            .await
            .expect("status query succeeds")
            .into_inner();
        assert_eq!(resp.topology_nodes, 4);
        assert_eq!(resp.topology_links, 4);
        assert_eq!(
            resp.input_diagnostics,
            Some(proto::OrrInputDiagnostics {
                included_default: 8,
                excluded_nondefault: 2,
                malformed_topology: 1,
                malformed_attribute_29: 3,
                default_with_ignored_flex_algo: 4,
            })
        );
        assert_eq!(resp.vantages.len(), 2);

        let resolved = &resp.vantages[0];
        assert_eq!(resolved.vantage, "10.0.8.1");
        assert!(resolved.resolved);
        assert_eq!(resolved.node_key, "02aabb");
        assert_eq!(resolved.asn, 64512);
        assert_eq!(resolved.bgp_ls_id, 0, "absent BGP-LS id flattens to 0");
        assert_eq!(resolved.router_id, "000000000001");
        assert_eq!(resolved.reachable_nodes, 3);
        assert_eq!(resolved.peers, ["192.0.2.1"]);

        let unresolved = &resp.vantages[1];
        assert_eq!(unresolved.vantage, "203.0.113.9");
        assert!(!unresolved.resolved);
        assert_eq!(unresolved.node_key, "");
        assert_eq!(unresolved.reachable_nodes, 0);
        assert_eq!(unresolved.peers, ["192.0.2.2"]);
    }

    /// `ListOrrStatus` keeps the transport scope of each bound peer: two
    /// link-local neighbors sharing an address on different interfaces stay
    /// distinct across vantages, ordinary addresses remain bare, and peers
    /// stay in address-then-interface order.
    #[tokio::test]
    async fn list_orr_status_reports_scoped_and_ordered_peers() {
        use rustbgpd_rib::PeerEndpoint;

        let (tx, rx) = mpsc::channel(16);
        let manager = rustbgpd_rib::RibManager::new(
            rx,
            mpsc::channel(1).1,
            None,
            None,
            rustbgpd_telemetry::BgpMetrics::new(),
        );
        let actor = tokio::spawn(manager.run());
        let svc = RibService::new(tx.clone());

        let vantage_a: IpAddr = "10.0.1.3".parse().unwrap();
        let vantage_b: IpAddr = "203.0.113.9".parse().unwrap();
        let peers = [
            ("fe80::1", Some("eth1"), vantage_a),
            ("fe80::1", Some("eth2"), vantage_b),
            ("10.0.0.10", None, vantage_a),
            ("fe80::1", Some("eth0"), vantage_a),
            ("2001:db8::1", None, vantage_a),
            ("10.0.0.2", None, vantage_a),
        ];
        let mut receivers = Vec::new();
        for (addr, interface, vantage) in peers {
            let peer = PeerId::allocate(PeerEndpoint::new(addr.parse().unwrap(), interface, None));
            let (outbound_tx, outbound_rx) = mpsc::channel(16);
            receivers.push(outbound_rx);
            tx.send(RibUpdate::PeerUp {
                supersedes: None,
                peer,
                session_id: 0,
                peer_asn: 65000,
                peer_router_id: Ipv4Addr::UNSPECIFIED,
                outbound_tx,
                export_policy: None,
                sendable_families: vec![(Afi::Ipv4, rustbgpd_wire::Safi::Unicast)],
                is_ebgp: false,
                route_reflector_client: true,
                sole_neighbor: false,
                orr_vantage: Some(vantage),
                per_client_best: false,
                interpret_rfc1997: true,
                add_path_send_families: vec![],
                negotiated_orf_recv: vec![],
                negotiated_llgr_families: vec![],
            })
            .await
            .unwrap();
        }

        let resp = svc
            .list_orr_status(Request::new(proto::ListOrrStatusRequest {}))
            .await
            .expect("status query succeeds")
            .into_inner();
        assert_eq!(resp.vantages.len(), 2);
        assert_eq!(resp.vantages[0].vantage, "10.0.1.3");
        assert_eq!(
            resp.vantages[0].peers,
            [
                "10.0.0.2",
                "10.0.0.10",
                "2001:db8::1",
                "fe80::1%eth0",
                "fe80::1%eth1",
            ]
        );
        assert_eq!(resp.vantages[1].vantage, "203.0.113.9");
        assert_eq!(resp.vantages[1].peers, ["fe80::1%eth2"]);
        let again = svc
            .list_orr_status(Request::new(proto::ListOrrStatusRequest {}))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(resp.vantages, again.vantages);

        drop(receivers);
        drop(svc);
        drop(tx);
        actor.await.unwrap();
    }

    #[tokio::test]
    async fn set_fib_table_rejected_when_read_only() {
        // make_service() defaults to a sensitive_read ceiling with no control hook.
        let status = make_service()
            .set_fib_table(Request::new(proto::SetFibTableRequest {
                table: Some(fib_table_proto("edge")),
            }))
            .await
            .unwrap_err();
        assert_eq!(status.code(), tonic::Code::PermissionDenied);
    }

    #[tokio::test]
    async fn set_fib_table_unavailable_without_control_hook() {
        let (tx, _rx) = mpsc::channel(16);
        let svc =
            RibService::new(tx).with_fib_table_control(crate::authz::AuthTier::OperatorOnly, None);
        let status = svc
            .set_fib_table(Request::new(proto::SetFibTableRequest {
                table: Some(fib_table_proto("edge")),
            }))
            .await
            .unwrap_err();
        assert_eq!(status.code(), tonic::Code::FailedPrecondition);
    }

    #[tokio::test]
    async fn set_fib_table_missing_table_is_invalid_argument() {
        let (tx, _rx) = mpsc::channel(16);
        let svc =
            RibService::new(tx).with_fib_table_control(crate::authz::AuthTier::OperatorOnly, None);
        let status = svc
            .set_fib_table(Request::new(proto::SetFibTableRequest { table: None }))
            .await
            .unwrap_err();
        assert_eq!(status.code(), tonic::Code::InvalidArgument);
    }

    #[tokio::test]
    async fn list_fib_tables_unavailable_without_control_hook() {
        let status = make_service()
            .list_fib_tables(Request::new(proto::ListFibTablesRequest {}))
            .await
            .unwrap_err();
        assert_eq!(status.code(), tonic::Code::FailedPrecondition);
    }

    /// Service wired to a stub RIB manager that answers every
    /// `ExplainBestPath` query with the given canned explanation.
    fn make_explain_best_path_service(
        explanation: Option<rustbgpd_rib::ExplainBestPath>,
    ) -> RibService {
        let (tx, mut rx) = mpsc::channel(16);
        tokio::spawn(async move {
            while let Some(update) = rx.recv().await {
                if let RibUpdate::ExplainBestPath { reply, .. } = update {
                    let _ = reply.send(explanation.clone());
                }
            }
        });
        RibService::new(tx)
    }

    fn explain_best_path_request() -> proto::ExplainBestPathRequest {
        proto::ExplainBestPathRequest {
            vrf: None,
            prefix: "10.0.0.0".to_string(),
            prefix_length: 24,
            peer_address: String::new(),
            rd: String::new(),
        }
    }

    fn lookup_best_path_request() -> proto::LookupBestPathRequest {
        proto::LookupBestPathRequest {
            vrf: None,
            prefix: "10.0.0.128".to_string(),
            prefix_length: 25,
        }
    }

    fn make_lookup_best_path_service(
        explanation: Option<rustbgpd_rib::ExplainBestPath>,
    ) -> RibService {
        let (tx, mut rx) = mpsc::channel(1);
        tokio::spawn(async move {
            let update = rx.recv().await.expect("lookup command");
            let RibUpdate::LookupBestPath { reply, .. } = update else {
                panic!("LookupBestPath RPC must use only the distinct LPM actor command");
            };
            let _ = reply.send(explanation);
        });
        RibService::new(tx)
    }

    #[tokio::test]
    async fn lookup_best_path_uses_distinct_command_and_returns_matched_prefix() {
        let matched = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 24));
        let explanation = rustbgpd_rib::ExplainBestPath {
            best_aspa_invalid_hop: None,
            peer_scope: rustbgpd_rib::PeerScope::default(),
            prefix: matched,
            best: Some(test_route(matched, vec![PathAttribute::LocalPref(100)])),
            candidates: vec![],
            peer: None,
            orr_vantage: None,
            add_path_send_max: 0,
            best_reason: None,
            best_reason_detail: String::new(),
            validation_ranking: rustbgpd_rib::ValidationRanking::Off,
        };
        let response = make_lookup_best_path_service(Some(explanation))
            .lookup_best_path(Request::new(lookup_best_path_request()))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(response.prefix, "10.0.0.0");
        assert_eq!(response.prefix_length, 24);
        assert!(response.best_route.is_some());
    }

    #[tokio::test]
    async fn lookup_best_path_no_ancestor_is_not_found() {
        let status = make_lookup_best_path_service(None)
            .lookup_best_path(Request::new(lookup_best_path_request()))
            .await
            .unwrap_err();
        assert_eq!(status.code(), tonic::Code::NotFound);
        assert!(status.message().contains("10.0.0.128/25"));
    }

    #[tokio::test]
    async fn explain_best_path_returns_tiebreaker_trace() {
        let prefix = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 24));
        let mut best = test_route(prefix, vec![PathAttribute::LocalPref(200)]);
        let mut loser = test_route(prefix, vec![PathAttribute::LocalPref(100)]);
        best.aspa_state = rustbgpd_wire::AspaValidation::Invalid;
        loser.aspa_state = rustbgpd_wire::AspaValidation::Invalid;
        loser.peer = PeerId::from_addr("10.0.0.2".parse().unwrap());
        let explanation = rustbgpd_rib::ExplainBestPath {
            best_aspa_invalid_hop: Some(rustbgpd_rpki::AspaInvalidHop {
                customer_asn: 64496,
                provider_asn: 64497,
            }),
            peer_scope: rustbgpd_rib::PeerScope::default(),
            prefix,
            best: Some(best),
            candidates: vec![rustbgpd_rib::BestPathCandidate {
                aspa_invalid_hop: Some(rustbgpd_rpki::AspaInvalidHop {
                    customer_asn: 64498,
                    provider_asn: 64499,
                }),
                route: loser,
                vs_best_reason: rustbgpd_rib::BestPathReason::HigherLocalPref,
                vs_best_ordering: std::cmp::Ordering::Greater,
                advertised_path_id: 0,
                vs_best_detail: "local_pref 100 < 200".to_string(),
                multipath: rustbgpd_rib::MultipathEligibility::None,
            }],
            peer: None,
            orr_vantage: None,
            add_path_send_max: 0,
            best_reason: Some(rustbgpd_rib::BestPathReason::HigherLocalPref),
            best_reason_detail: "local_pref 200 > 100".to_string(),
            validation_ranking: rustbgpd_rib::ValidationRanking::Off,
        };

        let resp = make_explain_best_path_service(Some(explanation))
            .explain_best_path(Request::new(explain_best_path_request()))
            .await
            .unwrap()
            .into_inner();

        assert_eq!(resp.best_reason, "higher_local_pref");
        assert_eq!(resp.best_reason_detail, "local_pref 200 > 100");
        assert_eq!(resp.candidates.len(), 1);
        let cand = &resp.candidates[0];
        assert_eq!(cand.vs_best_reason, "higher_local_pref");
        assert_eq!(cand.vs_best_detail, "local_pref 100 < 200");
        assert_eq!(
            resp.best_aspa_invalid_hop,
            Some(proto::AspaInvalidHop {
                customer_asn: 64496,
                provider_asn: 64497,
            })
        );
        assert_eq!(
            cand.aspa_invalid_hop,
            Some(proto::AspaInvalidHop {
                customer_asn: 64498,
                provider_asn: 64499,
            })
        );
        assert_eq!(cand.vs_best_ordering, "worse");
        assert_eq!(cand.multipath, "none");
    }

    #[tokio::test]
    async fn explain_best_path_returns_ipv6_prefix() {
        let prefix = Prefix::V6(Ipv6Prefix::new("2001:db8:1234::".parse().unwrap(), 48));
        let mut best = test_route(prefix, vec![PathAttribute::LocalPref(200)]);
        best.next_hop = "2001:db8::1".parse().unwrap();
        let explanation = rustbgpd_rib::ExplainBestPath {
            best_aspa_invalid_hop: None,
            peer_scope: rustbgpd_rib::PeerScope::default(),
            prefix,
            validation_ranking: rustbgpd_rib::ValidationRanking::Off,
            best: Some(best),
            candidates: vec![],
            peer: None,
            orr_vantage: None,
            add_path_send_max: 0,
            best_reason: None,
            best_reason_detail: String::new(),
        };
        let (tx, mut rx) = mpsc::channel(4);
        tokio::spawn(async move {
            let update = rx.recv().await.expect("explain command");
            let RibUpdate::ExplainBestPath {
                prefix,
                peer,
                reply,
            } = update
            else {
                panic!("ExplainBestPath RPC must use the ExplainBestPath command");
            };
            assert_eq!(
                prefix,
                Prefix::V6(Ipv6Prefix::new("2001:db8:1234::".parse().unwrap(), 48))
            );
            assert_eq!(peer, None);
            let _ = reply.send(Some(explanation));
        });

        let resp = RibService::new(tx)
            .explain_best_path(Request::new(proto::ExplainBestPathRequest {
                vrf: None,
                prefix: "2001:db8:1234::".to_string(),
                prefix_length: 48,
                peer_address: String::new(),
                rd: String::new(),
            }))
            .await
            .unwrap()
            .into_inner();

        assert_eq!(resp.prefix, "2001:db8:1234::");
        assert_eq!(resp.prefix_length, 48);
        let best = resp.best_route.expect("best route");
        assert_eq!(best.prefix, "2001:db8:1234::");
        assert_eq!(best.prefix_length, 48);
        assert_eq!(best.next_hop, "2001:db8::1");
        assert_eq!(resp.best_reason, "only_path");
    }

    #[tokio::test]
    async fn explain_best_path_returns_orr_vantage() {
        let prefix = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 24));
        let vantage: IpAddr = "10.0.1.9".parse().unwrap();
        let explanation = rustbgpd_rib::ExplainBestPath {
            best_aspa_invalid_hop: None,
            peer_scope: rustbgpd_rib::PeerScope::default(),
            prefix,
            best: Some(test_route(prefix, vec![PathAttribute::LocalPref(100)])),
            candidates: vec![],
            peer: Some(PeerId::from_addr("10.0.0.9".parse().unwrap())),
            orr_vantage: Some(vantage),
            add_path_send_max: 0,
            best_reason: None,
            best_reason_detail: String::new(),
            validation_ranking: rustbgpd_rib::ValidationRanking::Off,
        };

        let resp = make_explain_best_path_service(Some(explanation))
            .explain_best_path(Request::new(proto::ExplainBestPathRequest {
                peer_address: "10.0.0.9".to_string(),
                ..explain_best_path_request()
            }))
            .await
            .unwrap()
            .into_inner();

        assert_eq!(resp.peer_address, "10.0.0.9");
        assert_eq!(resp.orr_vantage, vantage.to_string());
        assert_eq!(resp.best_reason, "only_path");
    }

    #[tokio::test]
    async fn explain_best_path_single_path_reports_only_path() {
        let prefix = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 24));
        let explanation = rustbgpd_rib::ExplainBestPath {
            best_aspa_invalid_hop: None,
            peer_scope: rustbgpd_rib::PeerScope::default(),
            prefix,
            best: Some(test_route(prefix, vec![PathAttribute::LocalPref(100)])),
            candidates: vec![],
            peer: None,
            orr_vantage: None,
            add_path_send_max: 0,
            best_reason: None,
            best_reason_detail: String::new(),
            validation_ranking: rustbgpd_rib::ValidationRanking::Off,
        };

        let resp = make_explain_best_path_service(Some(explanation))
            .explain_best_path(Request::new(explain_best_path_request()))
            .await
            .unwrap()
            .into_inner();

        assert_eq!(resp.best_reason, "only_path");
        assert_eq!(resp.best_reason_detail.len(), 0);
        assert_eq!(resp.candidates.len(), 0);
    }

    #[tokio::test]
    async fn explain_best_path_preserves_srv6_ineligible_only_candidates() {
        let prefix = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 24));
        let explanation = rustbgpd_rib::ExplainBestPath {
            best_aspa_invalid_hop: None,
            peer_scope: rustbgpd_rib::PeerScope::default(),
            prefix,
            best: None,
            candidates: vec![rustbgpd_rib::BestPathCandidate {
                aspa_invalid_hop: None,
                route: test_route(prefix, vec![PathAttribute::LocalPref(200)]),
                vs_best_reason: rustbgpd_rib::BestPathReason::Srv6SidInvalid,
                vs_best_ordering: std::cmp::Ordering::Greater,
                advertised_path_id: 0,
                vs_best_detail: "no semantically valid applicable SRv6 service SID".to_string(),
                multipath: rustbgpd_rib::MultipathEligibility::None,
            }],
            peer: None,
            orr_vantage: None,
            add_path_send_max: 0,
            best_reason: None,
            best_reason_detail: String::new(),
            validation_ranking: rustbgpd_rib::ValidationRanking::Off,
        };
        let response = make_explain_best_path_service(Some(explanation))
            .explain_best_path(Request::new(explain_best_path_request()))
            .await
            .unwrap()
            .into_inner();
        assert!(response.best_route.is_none());
        assert_eq!(response.best_reason.len(), 0);
        assert_eq!(response.candidates.len(), 1);
        assert_eq!(response.candidates[0].vs_best_reason, "srv6_sid_invalid");
        assert_eq!(response.candidates[0].advertised_path_id, 0);
        assert_eq!(response.candidates[0].multipath, "none");
    }

    #[tokio::test]
    async fn explain_best_path_unknown_prefix_is_not_found() {
        let prefix = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 24));
        // No paths in any Adj-RIB-In: the manager reports an empty
        // explanation; the RPC maps it to NOT_FOUND.
        let explanation = rustbgpd_rib::ExplainBestPath {
            best_aspa_invalid_hop: None,
            peer_scope: rustbgpd_rib::PeerScope::default(),
            prefix,
            best: None,
            candidates: vec![],
            peer: None,
            orr_vantage: None,
            add_path_send_max: 0,
            best_reason: None,
            best_reason_detail: String::new(),
            validation_ranking: rustbgpd_rib::ValidationRanking::Off,
        };

        let known = crate::actor_read::mock_known_peer_queries(
            "192.0.2.1".parse().unwrap(),
            "192.0.2.2".parse().unwrap(),
        );
        let gate = known.daemon_gate.clone();
        gate.arm_initial_roster();
        let svc = make_explain_best_path_service(Some(explanation)).with_known_peer_queries(known);
        let scoped = proto::ExplainBestPathRequest {
            peer_address: "192.0.2.1".into(),
            ..explain_best_path_request()
        };
        let pending = svc
            .explain_best_path(Request::new(scoped.clone()))
            .await
            .unwrap_err();
        assert_eq!(pending.code(), tonic::Code::Unavailable);
        gate.complete_initial_roster();
        for request in [scoped, explain_best_path_request()] {
            let status = svc
                .explain_best_path(Request::new(request))
                .await
                .unwrap_err();
            assert_eq!(status.code(), tonic::Code::NotFound);
            assert!(
                status
                    .message()
                    .starts_with("no paths for prefix 10.0.0.0/24"),
                "unexpected message: {}",
                status.message()
            );
            assert_eq!(
                crate::injection_service::error_info_reason(&status, tonic::Code::NotFound),
                "NO_PATHS"
            );
        }
    }

    #[tokio::test]
    async fn explain_best_path_wrong_interface_reports_the_missing_peer() {
        let mut known = crate::actor_read::mock_known_peer_queries(
            "fe80::1".parse().unwrap(),
            "192.0.2.2".parse().unwrap(),
        );
        let (_, publication) = tokio::sync::watch::channel(None);
        let mut peer = crate::import_roster::test_support::peer("fe80::1", publication);
        peer.key.interface = Some("eth0".into());
        let roster = crate::import_roster::test_support::publisher(vec![peer], vec![]);
        known.roster = Some(roster.reader());
        let gate = known.daemon_gate.clone();
        gate.arm_initial_roster();
        let svc = make_explain_best_path_service(None).with_known_peer_queries(known);
        let request = |address: &str| {
            Request::new(proto::ExplainBestPathRequest {
                peer_address: address.into(),
                ..explain_best_path_request()
            })
        };

        let invalid = svc.explain_best_path(request("fe80::1")).await.unwrap_err();
        assert_eq!(invalid.code(), tonic::Code::InvalidArgument);
        let pending = svc
            .explain_best_path(request("fe80::1%eth1"))
            .await
            .unwrap_err();
        assert_eq!(pending.code(), tonic::Code::Unavailable);
        gate.complete_initial_roster();
        let status = svc
            .explain_best_path(request("fe80::1%eth1"))
            .await
            .unwrap_err();
        assert_eq!(status.code(), tonic::Code::NotFound);
        assert_eq!(
            status.message(),
            "neighbor fe80::1%eth1 not found; configured: fe80::1%eth0"
        );
        assert_eq!(
            crate::injection_service::error_info_reason(&status, tonic::Code::NotFound),
            "PEER_NOT_REGISTERED"
        );
    }

    #[tokio::test]
    async fn explain_best_path_unknown_peer_is_not_found() {
        // The roster resolves the peer, but it leaves before the RIB
        // checks outbound registration. The reply still names the peer.
        let address = "192.0.2.99";
        let mut known = crate::actor_read::mock_known_peer_queries(
            address.parse().unwrap(),
            "192.0.2.2".parse().unwrap(),
        );
        let (_, publication) = tokio::sync::watch::channel(None);
        let peer = crate::import_roster::test_support::peer(address, publication);
        let mut roster = crate::import_roster::test_support::publisher(vec![peer], vec![]);
        known.roster = Some(roster.reader());
        let (tx, mut rx) = mpsc::channel(1);
        let svc = RibService::new(tx).with_known_peer_queries(known);
        let request = svc.explain_best_path(Request::new(proto::ExplainBestPathRequest {
            peer_address: address.into(),
            ..explain_best_path_request()
        }));
        let (result, ()) = tokio::join!(request, async {
            let Some(RibUpdate::ExplainBestPath { peer, reply, .. }) = rx.recv().await else {
                panic!("expected a scoped explanation");
            };
            assert_eq!(peer, Some(PeerId::from_addr(address.parse().unwrap())));
            roster.publish(vec![], Arc::from([]));
            reply.send(None).unwrap();
        });
        let status = result.unwrap_err();

        assert_eq!(status.code(), tonic::Code::NotFound);
        assert!(
            status.message().contains("192.0.2.99"),
            "unexpected message: {}",
            status.message()
        );
        assert_eq!(
            crate::injection_service::error_info_reason(&status, tonic::Code::NotFound),
            "PEER_NOT_REGISTERED"
        );
    }

    fn list_routes_request() -> proto::ListRoutesRequest {
        proto::ListRoutesRequest {
            vrf: None,
            accept_releasing: false,
            live_paging: false,
            neighbor_address: String::new(),
            afi_safi: 0,
            page_size: 0,
            page_token: String::new(),
            prefix_filter: String::new(),
            prefix_filter_length: 0,
            longer_prefixes: false,
            origin_asn: 0,
            community_filter: vec![],
            large_community_filter: vec![],
            rpki_validation: proto::RouteOriginValidation::Unspecified as i32,
            aspa_validation: proto::RouteAspaValidation::Unspecified as i32,
            as_path_contains: None,
        }
    }

    fn route_page_identity(req: &proto::ListRoutesRequest) -> String {
        let filters = RouteFilters::from_request(req).expect("valid route filters");
        route_page_query_identity(req.afi_safi, &filters, req.live_paging)
    }

    fn fib_prefix(prefix: &str, prefix_length: u32) -> Prefix {
        let addr: IpAddr = prefix.parse().expect("fixture prefix");
        let len = u8::try_from(prefix_length).expect("fixture prefix length");
        match addr {
            IpAddr::V4(addr) => Prefix::V4(Ipv4Prefix { addr, len }),
            IpAddr::V6(addr) => Prefix::V6(Ipv6Prefix { addr, len }),
        }
    }

    fn fib_scope(interface: &str) -> rustbgpd_rib::route::AspaContextId {
        if interface.is_empty() {
            rustbgpd_rib::route::AspaContextId::DEFAULT
        } else {
            rustbgpd_rib::route::AspaContextId::intern_scoped(
                rustbgpd_wire::AspaValidationContext::default(),
                Some(interface),
            )
        }
    }

    fn fib_snapshot_provider(rows: Vec<FibRuntimeStatus>) -> FibRouteSnapshotReader {
        FibRouteSnapshotReader::new(
            tokio::sync::watch::channel(FibRouteSnapshot::new(Arc::new(FibStatusRows::from(rows))))
                .1,
        )
    }

    fn fib_proto_rows(rows: &[FibRuntimeStatus]) -> Vec<proto::FibRouteStatus> {
        rows.iter().map(fib_status_to_proto).collect()
    }

    #[test]
    fn fib_prepared_summary_keeps_the_legacy_three_state_counts() {
        let rows: Vec<_> = [
            proto::FibRouteState::Installed,
            proto::FibRouteState::Installed,
            proto::FibRouteState::Rejected,
            proto::FibRouteState::Failed,
            proto::FibRouteState::Unresolved,
        ]
        .into_iter()
        .map(|state| fib_status("edge", "203.0.113.0", 24, "198.51.100.1", state, "owned"))
        .collect();
        let snapshot = FibRouteSnapshot::new(Arc::new(FibStatusRows::from(rows)));
        assert_eq!(
            snapshot.summary(),
            crate::event_service::dataplane::DataplaneSummary {
                source: "fib",
                installed: 2,
                rejected: 1,
                failed: 1,
            }
        );
        assert_eq!(FibRouteSnapshot::default().summary().source, "fib");
    }

    #[tokio::test]
    async fn fib_publication_prepares_only_requested_filter_indexes() {
        let rows = (0_usize..16)
            .map(|i| {
                fib_status(
                    &format!("table{}", i % 2),
                    &format!("203.0.113.{i}"),
                    32,
                    &format!("198.51.100.{}", i % 4 + 1),
                    [
                        proto::FibRouteState::Installed,
                        proto::FibRouteState::Rejected,
                        proto::FibRouteState::Failed,
                    ][i % 3],
                    &format!("reason{}", i % 2),
                )
            })
            .collect();
        let reader = fib_snapshot_provider(rows);
        let prepared = || {
            reader.with_snapshot(|snapshot| {
                snapshot
                    .indexes
                    .iter()
                    .filter(|index| index.get().is_some())
                    .count()
            })
        };
        assert_eq!(
            prepared(),
            0,
            "publication builds no row-index array before a read"
        );
        let (tx, _rx) = mpsc::channel(1);
        let service = RibService::with_status_snapshots(tx, Arc::new(Vec::new), reader.clone());
        for (request, expected_indexes) in [
            // Publication order, so a complete unpaged read sorts nothing.
            (proto::ListFibRoutesRequest::default(), 0),
            (
                proto::ListFibRoutesRequest {
                    page_size: 1,
                    ..Default::default()
                },
                1,
            ),
            (proto::ListFibRoutesRequest::default(), 1),
            (
                proto::ListFibRoutesRequest {
                    table_name: "table0".to_string(),
                    page_size: 1,
                    ..Default::default()
                },
                2,
            ),
            (
                proto::ListFibRoutesRequest {
                    table_name: "table1".to_string(),
                    page_size: 1,
                    ..Default::default()
                },
                2,
            ),
            (
                proto::ListFibRoutesRequest {
                    peer_address: "198.51.100.1".to_string(),
                    page_size: 1,
                    ..Default::default()
                },
                3,
            ),
        ] {
            service
                .list_fib_routes(Request::new(request))
                .await
                .unwrap();
            assert_eq!(prepared(), expected_indexes);
        }
    }

    #[test]
    fn fib_indexes_sort_random_addresses_as_the_complete_comparison() {
        let mut state = 0x9e37_79b9_7f4a_7c15_u64;
        let mut next = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let rows: Vec<_> = (0..3000)
            .map(|_| {
                let (bits, choice) = (next(), next());
                // Few enough values for equal prefixes, and IPv6 texts that
                // differ only after their first 16 bytes.
                let (prefix, length) = if choice & 1 == 0 {
                    let address = Ipv4Addr::from_bits(u32::try_from(bits >> 32).unwrap());
                    (
                        Ipv4Addr::from_bits(address.to_bits() & 0x0303_ff00).to_string(),
                        24,
                    )
                } else {
                    (format!("2001:db8:1234:{:x}::", bits & 0x1ff), 64)
                };
                let mut row = fib_status(
                    &format!("table{}", choice >> 1 & 1),
                    &prefix,
                    length,
                    &format!("2001:db8:aaaa:bbbb::{:x}", choice >> 8 & 0x1f),
                    proto::FibRouteState::Installed,
                    "owned",
                );
                row.next_hop = Some(
                    format!("198.51.100.{}", choice >> 16 & 0xf)
                        .parse()
                        .unwrap(),
                );
                if (choice >> 24).is_multiple_of(8) {
                    row.peer = None;
                }
                row
            })
            .collect();
        let snapshot = FibRouteSnapshot::new(Arc::new(FibStatusRows::from(rows.clone())));
        let mut expected: Vec<_> = (0..rows.len()).collect();
        expected.sort_by(|&a, &b| compare_fib_routes(&rows[a], &rows[b]));
        assert_eq!(snapshot.canonical(), expected);
        for mask in [8, 16, 1 | 8, 8 | 16] {
            let request = proto::ListFibRoutesRequest {
                table_name: if mask & 1 == 0 { "" } else { "table1" }.into(),
                prefix: if mask & 8 == 0 {
                    ""
                } else {
                    "2001:db8:1234:1f::"
                }
                .into(),
                prefix_length: if mask & 8 == 0 { 0 } else { 64 },
                peer_address: if mask & 16 == 0 {
                    ""
                } else {
                    "2001:db8:aaaa:bbbb::1f"
                }
                .into(),
                ..Default::default()
            };
            snapshot.matching(&FibRouteFilters::from_request(&request, None).unwrap());
            let mut expected = expected.clone();
            expected.sort_by(|&a, &b| compare_fib_filters(&rows[a], &rows[b], mask));
            assert_eq!(snapshot.indexes[mask].get(), Some(&expected), "mask={mask}");
        }
    }

    fn gated_fib_snapshot(gate: &Arc<FibIndexBuildGate>) -> FibRouteSnapshot {
        let rows: Vec<_> = ["198.51.100.2", "198.51.100.1"]
            .into_iter()
            .map(|peer| {
                fib_status(
                    "edge",
                    "203.0.113.0",
                    24,
                    peer,
                    proto::FibRouteState::Installed,
                    "owned",
                )
            })
            .collect();
        let mut snapshot = FibRouteSnapshot::new(Arc::new(FibStatusRows::from(rows)));
        snapshot.build_gate = Some(gate.clone());
        snapshot
    }

    #[tokio::test]
    async fn fib_cold_index_cancellation_keeps_slot_without_pinning_publication() {
        let (release, released) = std::sync::mpsc::channel();
        let gate = Arc::new(FibIndexBuildGate {
            entered: tokio::sync::Notify::new(),
            release: std::sync::Mutex::new(released),
        });
        let snapshot = gated_fib_snapshot(&gate);
        let retired_rows = Arc::downgrade(&snapshot.rows);
        let (publisher, receiver) = tokio::sync::watch::channel(snapshot);
        let reader = FibRouteSnapshotReader::new(receiver);
        let (tx, _rx) = mpsc::channel(1);
        let service = RibService::with_status_snapshots(tx, Arc::new(Vec::new), reader.clone());
        let request = tokio::spawn(async move {
            service
                .list_fib_routes(Request::new(proto::ListFibRoutesRequest {
                    peer_address: "198.51.100.1".to_string(),
                    page_size: 1,
                    ..Default::default()
                }))
                .await
        });
        tokio::time::timeout(std::time::Duration::from_secs(2), gate.entered.notified())
            .await
            .unwrap();
        request.abort();
        assert!(request.await.unwrap_err().is_cancelled());
        assert_eq!(
            reader.build_slot.available_permits(),
            0,
            "canceled request still owns its running build"
        );
        let next = fib_status(
            "edge",
            "192.0.2.0",
            24,
            "198.51.100.3",
            proto::FibRouteState::Installed,
            "owned",
        );
        let (completed, completion) = tokio::sync::oneshot::channel();
        let publisher = tokio::task::spawn_blocking(move || {
            let ready = FibRouteSnapshot::new(Arc::new(FibStatusRows::from(vec![next])));
            ready.canonical();
            publisher.send_replace(ready);
            completed.send(()).unwrap();
            publisher
        });
        let publication_result =
            tokio::time::timeout(std::time::Duration::from_secs(2), completion).await;
        if publication_result.is_err() {
            release.send(()).unwrap();
            panic!("cold index preparation held the publication lock");
        }
        publication_result.unwrap().unwrap();
        let publisher = publisher.await.unwrap();
        let response = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            reader.list(
                FibRouteFilters::from_request(&proto::ListFibRoutesRequest::default(), None)
                    .unwrap(),
                Some(FibRoutePageParams {
                    offset: 0,
                    page_size: 1,
                }),
            ),
        )
        .await
        .expect("warm read waited for cold index preparation")
        .unwrap();
        assert_eq!(response.routes[0].prefix, "192.0.2.0");
        assert!(
            retired_rows.upgrade().is_some(),
            "blocking worker retains only its own generation"
        );
        release.send(()).unwrap();
        let settled = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            reader.build_slot.clone().acquire_owned(),
        )
        .await
        .unwrap()
        .unwrap();
        assert!(
            retired_rows.upgrade().is_none(),
            "retired rows are dropped before the build slot is released"
        );
        drop(settled);
        drop(publisher);
    }

    #[tokio::test]
    async fn fib_cold_base_index_builds_in_admitted_worker_and_warm_read_skips_it() {
        let (release, released) = std::sync::mpsc::channel();
        let gate = Arc::new(FibIndexBuildGate {
            entered: tokio::sync::Notify::new(),
            release: std::sync::Mutex::new(released),
        });
        let snapshot = gated_fib_snapshot(&gate);
        assert!(snapshot.indexes[0].get().is_none());
        let (publisher, receiver) = tokio::sync::watch::channel(snapshot);
        let reader = FibRouteSnapshotReader::new(receiver);
        let (tx, _rx) = mpsc::channel(1);
        let service = RibService::with_status_snapshots(tx, Arc::new(Vec::new), reader.clone());
        let request = tokio::spawn(async move {
            service
                .list_fib_routes(Request::new(proto::ListFibRoutesRequest {
                    page_size: 1,
                    ..Default::default()
                }))
                .await
        });
        tokio::time::timeout(std::time::Duration::from_secs(2), gate.entered.notified())
            .await
            .unwrap();
        assert!(!request.is_finished());
        assert_eq!(reader.build_slot.available_permits(), 0);
        release.send(()).unwrap();
        let response = tokio::time::timeout(std::time::Duration::from_secs(2), request)
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .into_inner();
        assert_eq!(response.total_count, 2);
        assert_eq!(response.routes.len(), 1);
        assert_eq!(response.routes[0].peer_address, "198.51.100.1");
        assert!(reader.with_snapshot(|snapshot| snapshot.indexes[0].get().is_some()));
        let held = reader.build_slot.clone().acquire_owned().await.unwrap();
        let warm = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            reader.list(
                FibRouteFilters::from_request(&proto::ListFibRoutesRequest::default(), None)
                    .unwrap(),
                Some(FibRoutePageParams {
                    offset: 0,
                    page_size: 1,
                }),
            ),
        )
        .await
        .expect("warm read waited for the build slot")
        .unwrap();
        assert_eq!(warm.routes[0].peer_address, "198.51.100.1");
        drop(held);
        drop(publisher);
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "one scoped walk covers every filter mask, expected order and page tokens"
    )]
    fn fib_scoped_indexes_preserve_filter_combinations_and_page_order() {
        let rows: Vec<_> = (0..96)
            .rev()
            .map(|i| {
                let next_hop: IpAddr = format!("198.51.100.{}", i % 2 + 1).parse().unwrap();
                FibRuntimeStatus::new(
                    fib_prefix(&format!("192.0.2.{}", i % 8), 32),
                    FibStatusValue {
                        table_name: format!("table{}", i % 3).into(),
                        table_id: i % 3,
                        metric: i % 2,
                        protocol: 186,
                        next_hop: Some(next_hop),
                        next_hops: FibNextHops::Single(next_hop),
                        peer: Some(format!("fe80::{:x}", i % 4 + 1).parse().unwrap()),
                        peer_scope: fib_scope(&format!("eth{}", i % 3)),
                        state: FibRuntimeState::from_proto_i32(i32::try_from(i % 4 + 1).unwrap())
                            .unwrap(),
                        reason: format!("reason{}", i % 2).into(),
                        sampling: None,
                        detail: None,
                    },
                )
            })
            .collect();
        let snapshot = FibRouteSnapshot::new(Arc::new(FibStatusRows::from(rows.clone())));
        for mask in 0..16 {
            for selected in [&rows[0], &rows[37]] {
                let selected_peer = selected.peer.expect("fixture peer");
                let selected_interface = selected
                    .peer_interface()
                    .expect("fixture peer interface")
                    .to_string();
                let request = proto::ListFibRoutesRequest {
                    table_name: if mask & 1 != 0 {
                        selected.table_name.as_str().to_string()
                    } else {
                        String::new()
                    },
                    state: if mask & 2 != 0 {
                        selected.state.as_proto_i32()
                    } else {
                        0
                    },
                    reason: if mask & 4 != 0 {
                        selected.reason.as_str().to_string()
                    } else {
                        String::new()
                    },
                    prefix: if mask & 8 != 0 {
                        selected.prefix.addr_string()
                    } else {
                        String::new()
                    },
                    prefix_length: if mask & 8 != 0 {
                        u32::from(selected.prefix.prefix_len())
                    } else {
                        0
                    },
                    peer_address: format!("{selected_peer}%{selected_interface}"),
                    ..Default::default()
                };
                let filters = FibRouteFilters::from_request(&request, None).unwrap();
                let mut expected: Vec<_> = rows
                    .iter()
                    .filter(|row| {
                        row.peer == selected.peer
                            && row.peer_interface() == selected.peer_interface()
                            && (request.table_name.is_empty()
                                || row.table_name.as_str() == request.table_name.as_str())
                            && (request.state == 0 || row.state.as_proto_i32() == request.state)
                            && (request.reason.is_empty()
                                || row.reason.as_str() == request.reason.as_str())
                            && (request.prefix.is_empty()
                                || (row.prefix.addr_string() == request.prefix
                                    && u32::from(row.prefix.prefix_len()) == request.prefix_length))
                    })
                    .cloned()
                    .collect();
                assert_eq!(
                    snapshot.list(&filters, None).unwrap().routes,
                    fib_proto_rows(&expected)
                );
                expected.sort_by(compare_fib_routes);
                for offset in 0..=expected.len() {
                    FIB_FILTER_VISITS.with(|visits| visits.set(0));
                    let page = snapshot
                        .list(
                            &filters,
                            Some(FibRoutePageParams {
                                offset,
                                page_size: 2,
                            }),
                        )
                        .unwrap();
                    assert_eq!(page.total_count, expected.len() as u64);
                    assert_eq!(
                        page.routes,
                        fib_proto_rows(&expected[offset..(offset + 2).min(expected.len())])
                    );
                    assert!(FIB_FILTER_VISITS.with(std::cell::Cell::get) <= 32);
                }
            }
        }
    }

    #[test]
    fn fib_unpaged_reorders_only_partial_matches() {
        let rows: Vec<_> = [3, 1, 4, 2]
            .into_iter()
            .map(|peer| {
                fib_status(
                    "edge",
                    "203.0.113.0",
                    24,
                    &format!("198.51.100.{peer}"),
                    if peer % 2 == 0 {
                        proto::FibRouteState::Installed
                    } else {
                        proto::FibRouteState::Failed
                    },
                    "owned",
                )
            })
            .collect();
        let proto_rows = fib_proto_rows(&rows);
        let snapshot = FibRouteSnapshot::new(Arc::new(FibStatusRows::from(rows)));
        for (request, expected, reordered) in [
            (
                proto::ListFibRoutesRequest::default(),
                proto_rows.clone(),
                0,
            ),
            (
                proto::ListFibRoutesRequest {
                    table_name: "edge".into(),
                    reason: "owned".into(),
                    ..Default::default()
                },
                proto_rows.clone(),
                0,
            ),
            (
                proto::ListFibRoutesRequest {
                    state: proto::FibRouteState::Installed as i32,
                    ..Default::default()
                },
                vec![proto_rows[2].clone(), proto_rows[3].clone()],
                2,
            ),
            (
                proto::ListFibRoutesRequest {
                    table_name: "missing".into(),
                    ..Default::default()
                },
                Vec::new(),
                0,
            ),
        ] {
            let filters = FibRouteFilters::from_request(&request, None).unwrap();
            FIB_UNPAGED_REORDER_ROWS.with(|rows| rows.set(0));
            let response = snapshot.list(&filters, None).unwrap();
            assert_eq!(response.routes, expected);
            assert_eq!(response.total_count, expected.len() as u64);
            assert_eq!(response.next_page_token, "");
            assert_eq!(
                FIB_UNPAGED_REORDER_ROWS.with(std::cell::Cell::get),
                reordered
            );
        }
        let snapshot = FibRouteSnapshot::default();
        for table_name in ["", "edge"] {
            let filters = FibRouteFilters::from_request(
                &proto::ListFibRoutesRequest {
                    table_name: table_name.into(),
                    ..Default::default()
                },
                None,
            )
            .unwrap();
            FIB_UNPAGED_REORDER_ROWS.with(|rows| rows.set(0));
            let response = snapshot.list(&filters, None).unwrap();
            assert_eq!(response.routes, []);
            assert_eq!(response.total_count, 0);
            assert_eq!(response.next_page_token, "");
            assert_eq!(FIB_UNPAGED_REORDER_ROWS.with(std::cell::Cell::get), 0);
        }
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "one walk over every filter mask covers index shape, original-order rows and the signed page tokens"
    )]
    fn fib_indexes_preserve_all_filter_combinations_and_original_order() {
        let rows: Vec<_> = (0..96)
            .rev()
            .map(|i| {
                let next_hop: IpAddr = format!("198.51.100.{}", i % 2 + 1).parse().unwrap();
                FibRuntimeStatus::new(
                    fib_prefix(&format!("192.0.2.{}", i % 8), 32),
                    FibStatusValue {
                        table_name: format!("table{}", i % 3).into(),
                        table_id: i % 3,
                        metric: i % 2,
                        protocol: 186,
                        next_hop: Some(next_hop),
                        next_hops: FibNextHops::Single(next_hop),
                        peer: Some(format!("203.0.113.{}", i % 4 + 1).parse().unwrap()),
                        peer_scope: fib_scope(&format!("interface{i}")),
                        state: FibRuntimeState::from_proto_i32(i32::try_from(i % 4 + 1).unwrap())
                            .unwrap(),
                        reason: format!("reason{}", i % 2).into(),
                        sampling: None,
                        detail: None,
                    },
                )
            })
            .collect();
        let snapshot = FibRouteSnapshot::new(Arc::new(FibStatusRows::from(rows.clone())));
        assert_eq!(snapshot.varying, 63);
        for mask in 0..32 {
            for selected in [&rows[0], &rows[37]] {
                let req = proto::ListFibRoutesRequest {
                    table_name: if mask & 1 != 0 {
                        selected.table_name.as_str().to_string()
                    } else {
                        String::new()
                    },
                    state: if mask & 2 != 0 {
                        selected.state.as_proto_i32()
                    } else {
                        0
                    },
                    reason: if mask & 4 != 0 {
                        selected.reason.as_str().to_string()
                    } else {
                        String::new()
                    },
                    prefix: if mask & 8 != 0 {
                        selected.prefix.addr_string()
                    } else {
                        String::new()
                    },
                    prefix_length: if mask & 8 != 0 {
                        u32::from(selected.prefix.prefix_len())
                    } else {
                        0
                    },
                    peer_address: if mask & 16 != 0 {
                        selected
                            .peer
                            .map_or_else(String::new, |peer| peer.to_string())
                    } else {
                        String::new()
                    },
                    ..Default::default()
                };
                let filters = FibRouteFilters::from_request(&req, None).unwrap();
                let mut expected: Vec<_> = rows
                    .iter()
                    .filter(|row| {
                        (req.table_name.is_empty()
                            || req.table_name.as_str() == row.table_name.as_str())
                            && (req.state == 0 || req.state == row.state.as_proto_i32())
                            && (req.reason.is_empty() || req.reason.as_str() == row.reason.as_str())
                            && (req.prefix.is_empty()
                                || (req.prefix.as_str() == row.prefix.addr_string().as_str()
                                    && req.prefix_length == u32::from(row.prefix.prefix_len())))
                            && (req.peer_address.is_empty()
                                || row
                                    .peer
                                    .is_some_and(|peer| peer.to_string() == req.peer_address))
                    })
                    .cloned()
                    .collect();
                assert_eq!(
                    snapshot.list(&filters, None).unwrap().routes,
                    fib_proto_rows(&expected),
                    "unpaged mask={mask}"
                );
                expected.sort_by(compare_fib_routes);
                for offset in [0, 1, expected.len(), expected.len() + 1] {
                    FIB_FILTER_VISITS.with(|visits| visits.set(0));
                    let result = snapshot.list(
                        &filters,
                        Some(FibRoutePageParams {
                            offset,
                            page_size: 2,
                        }),
                    );
                    assert!(FIB_FILTER_VISITS.with(std::cell::Cell::get) <= 32);
                    if offset > expected.len() {
                        assert_eq!(result.unwrap_err().code(), tonic::Code::InvalidArgument);
                    } else {
                        let result = result.unwrap();
                        let end = (offset + 2).min(expected.len());
                        assert_eq!(
                            result.routes,
                            fib_proto_rows(&expected[offset..end]),
                            "paged mask={mask} offset={offset}"
                        );
                        assert_eq!(result.total_count, expected.len() as u64);
                        let token = result.next_page_token;
                        if end < expected.len() {
                            let (offset, _) = token.split_once(':').expect("signed token");
                            assert_eq!(offset, end.to_string());
                        } else {
                            assert_eq!(token, "");
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn fib_indexes_handle_empty_and_constant_columns_without_missing_indexes() {
        for rows in [
            Vec::new(),
            vec![fib_status(
                "edge",
                "192.0.2.0",
                24,
                "198.51.100.1",
                proto::FibRouteState::Installed,
                "owned",
            )],
        ] {
            let snapshot = FibRouteSnapshot::new(Arc::new(FibStatusRows::from(rows)));
            assert_eq!(snapshot.varying, 0);
            for req in [
                proto::ListFibRoutesRequest::default(),
                proto::ListFibRoutesRequest {
                    table_name: "missing".into(),
                    ..Default::default()
                },
                proto::ListFibRoutesRequest {
                    state: proto::FibRouteState::Failed as i32,
                    ..Default::default()
                },
                proto::ListFibRoutesRequest {
                    reason: "missing".into(),
                    ..Default::default()
                },
                proto::ListFibRoutesRequest {
                    prefix: "203.0.113.0".into(),
                    prefix_length: 24,
                    ..Default::default()
                },
                proto::ListFibRoutesRequest {
                    peer_address: "198.51.100.2".into(),
                    ..Default::default()
                },
            ] {
                let filters = FibRouteFilters::from_request(&req, None).unwrap();
                let response = snapshot
                    .list(
                        &filters,
                        Some(FibRoutePageParams {
                            offset: 0,
                            page_size: 1,
                        }),
                    )
                    .unwrap();
                assert_eq!(
                    response.routes.len(),
                    if filters.mask() == 0 {
                        snapshot.len()
                    } else {
                        0
                    }
                );
                assert_eq!(response.next_page_token, "");
            }
        }
    }

    fn fib_status(
        table_name: &str,
        prefix: &str,
        prefix_length: u32,
        peer_address: &str,
        state: proto::FibRouteState,
        reason: &str,
    ) -> FibRuntimeStatus {
        let next_hop = "192.0.2.1".parse().unwrap();
        FibRuntimeStatus::new(
            fib_prefix(prefix, prefix_length),
            FibStatusValue {
                table_name: FibStatusText::from(table_name),
                table_id: 1000,
                metric: 200,
                protocol: 186,
                next_hop: Some(next_hop),
                next_hops: FibNextHops::Single(next_hop),
                peer: Some(peer_address.parse().expect("fixture peer")),
                peer_scope: rustbgpd_rib::route::AspaContextId::DEFAULT,
                state: FibRuntimeState::from_proto_i32(state as i32).expect("fixture state"),
                reason: FibStatusText::from(reason),
                sampling: None,
                detail: None,
            },
        )
    }

    #[tokio::test]
    async fn list_route_events_forwards_filters_and_maps_response() {
        let (tx, mut rx) = mpsc::channel(16);
        let svc = RibService::new(tx);
        let req = Request::new(proto::ListRouteEventsRequest {
            neighbor_address: "192.0.2.1".to_string(),
            afi_safi: proto::AddressFamily::Ipv4Unicast as i32,
            limit: 7,
            prefix: "203.0.113.0".to_string(),
            prefix_length: 24,
        });

        let call = tokio::spawn(async move { svc.list_route_events(req).await });
        let update = rx.recv().await.unwrap();
        let reply = match update {
            RibUpdate::QueryRouteEventHistory {
                peer,
                peer_interface,
                afi,
                prefix,
                limit,
                reply,
            } => {
                assert_eq!(peer, Some("192.0.2.1".parse::<IpAddr>().unwrap()));
                assert_eq!(peer_interface, None);
                assert_eq!(afi, Some(Afi::Ipv4));
                assert_eq!(
                    prefix,
                    Some(Prefix::V4(Ipv4Prefix::new(
                        "203.0.113.0".parse().unwrap(),
                        24
                    )))
                );
                assert_eq!(limit, 7);
                reply
            }
            _ => panic!("unexpected update variant"),
        };

        reply
            .send(vec![rustbgpd_rib::RouteEvent {
                event_id: 0,
                event_type: RouteEventType::BestChanged,
                prefix: Prefix::V4(Ipv4Prefix::new("203.0.113.0".parse().unwrap(), 24)),
                peer: Some("192.0.2.1".parse().unwrap()),
                previous_peer: Some("192.0.2.2".parse().unwrap()),
                target_peer: None,
                peer_scope: rustbgpd_rib::route::AspaContextId::DEFAULT,
                previous_peer_scope: rustbgpd_rib::route::AspaContextId::DEFAULT,
                target_peer_scope: rustbgpd_rib::route::AspaContextId::DEFAULT,
                timestamp_unix_ms: 123_000,
                path_id: 99,
                reason: String::new(),
            }])
            .unwrap();

        let response = call.await.unwrap().unwrap().into_inner();
        assert_eq!(response.events.len(), 1);
        let event = &response.events[0];
        assert_eq!(event.event_type, proto::RouteEventType::BestChanged as i32);
        assert_eq!(event.prefix, "203.0.113.0");
        assert_eq!(event.prefix_length, 24);
        assert_eq!(event.peer_address, "192.0.2.1");
        assert_eq!(event.previous_peer_address, "192.0.2.2");
        assert_eq!(event.path_id, 99);
    }

    #[test]
    fn filter_routes_unspecified_returns_all() {
        let v4 = Route {
            prefix: Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 24)),
            next_hop: "10.0.0.1".parse().unwrap(),
            link_local_next_hop: None,
            next_hop_scope: None,
            peer: PeerId::from_addr("10.0.0.1".parse().unwrap()),
            attributes: AttrSet::new(vec![]),
            received_at: rustbgpd_rib::route::ReceivedAt::now(),
            origin_type: rustbgpd_rib::RouteOrigin::Ebgp,
            peer_router_id: Ipv4Addr::UNSPECIFIED,
            is_stale: false,
            status: rustbgpd_rib::route::PathStatus::default(),
            path_id: 0,
            validation_state: rustbgpd_wire::RpkiValidation::NotFound,
            aspa_state: rustbgpd_wire::AspaValidation::Unknown,
            received_as_path: None,
            aspa_context: rustbgpd_rib::route::AspaContextId::DEFAULT,
        };
        let v6 = Route {
            prefix: Prefix::V6(Ipv6Prefix::new("2001:db8::".parse().unwrap(), 32)),
            next_hop: "2001:db8::1".parse().unwrap(),
            link_local_next_hop: None,
            next_hop_scope: None,
            peer: PeerId::from_addr("2001:db8::1".parse().unwrap()),
            attributes: AttrSet::new(vec![]),
            received_at: rustbgpd_rib::route::ReceivedAt::now(),
            origin_type: rustbgpd_rib::RouteOrigin::Ebgp,
            peer_router_id: Ipv4Addr::UNSPECIFIED,
            is_stale: false,
            status: rustbgpd_rib::route::PathStatus::default(),
            path_id: 0,
            validation_state: rustbgpd_wire::RpkiValidation::NotFound,
            aspa_state: rustbgpd_wire::AspaValidation::Unknown,
            received_as_path: None,
            aspa_context: rustbgpd_rib::route::AspaContextId::DEFAULT,
        };

        // Unspecified matches all.
        assert!(route_matches_family(&v4, 0));
        assert!(route_matches_family(&v6, 0));

        // IPv4 filter.
        assert!(route_matches_family(
            &v4,
            proto::AddressFamily::Ipv4Unicast as i32,
        ));
        assert!(!route_matches_family(
            &v6,
            proto::AddressFamily::Ipv4Unicast as i32,
        ));

        // IPv6 filter.
        assert!(route_matches_family(
            &v6,
            proto::AddressFamily::Ipv6Unicast as i32,
        ));
        assert!(!route_matches_family(
            &v4,
            proto::AddressFamily::Ipv6Unicast as i32,
        ));
    }

    #[test]
    fn unspecified_continuation_preserves_signed_known_total_marker() {
        let request = list_routes_request();
        let first_filters = RouteFilters::from_request(&request).unwrap();
        assert!(build_route_query_filter(request.afi_safi, first_filters, None).is_none());
        let filters = RouteFilters::from_request(&request).unwrap();
        let filter = build_route_query_filter(request.afi_safi, filters, Some(23)).unwrap();
        assert!(filter(&test_route(
            Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 24)),
            vec![],
        )));
    }

    #[tokio::test]
    async fn list_received_routes_rejects_unsupported_afi() {
        let svc = make_service();
        let req = Request::new(proto::ListRoutesRequest {
            afi_safi: 99,
            ..list_routes_request()
        });
        let err = svc.list_received_routes(req).await.unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
    }

    #[tokio::test]
    async fn list_received_routes_rejects_flowspec_afi() {
        let svc = make_service();
        let req = Request::new(proto::ListRoutesRequest {
            afi_safi: proto::AddressFamily::Ipv4Flowspec as i32,
            ..list_routes_request()
        });
        let err = svc.list_received_routes(req).await.unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
    }

    #[tokio::test]
    async fn unicast_list_routes_rejects_labeled_unicast_across_all_views() {
        let svc = make_service();
        for family in [
            proto::AddressFamily::Ipv4LabeledUnicast as i32,
            proto::AddressFamily::Ipv6LabeledUnicast as i32,
        ] {
            let received_err = svc
                .list_received_routes(Request::new(proto::ListRoutesRequest {
                    afi_safi: family,
                    ..list_routes_request()
                }))
                .await
                .unwrap_err();
            assert_eq!(received_err.code(), tonic::Code::InvalidArgument);

            let best_err = svc
                .list_best_routes(Request::new(proto::ListRoutesRequest {
                    afi_safi: family,
                    ..list_routes_request()
                }))
                .await
                .unwrap_err();
            assert_eq!(best_err.code(), tonic::Code::InvalidArgument);

            let advertised_err = svc
                .list_advertised_routes(Request::new(proto::ListRoutesRequest {
                    afi_safi: family,
                    neighbor_address: "192.0.2.1".into(),
                    ..list_routes_request()
                }))
                .await
                .unwrap_err();
            assert_eq!(advertised_err.code(), tonic::Code::InvalidArgument);
        }
    }

    #[test]
    fn route_filters_reject_length_without_prefix() {
        let req = proto::ListRoutesRequest {
            prefix_filter_length: 24,
            ..list_routes_request()
        };
        let Err(err) = RouteFilters::from_request(&req) else {
            panic!("prefix_filter_length without prefix_filter should fail");
        };
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
        assert!(err.message().contains("prefix_filter"));
    }

    #[test]
    fn route_filters_reject_ipv4_length_over_32() {
        let req = proto::ListRoutesRequest {
            prefix_filter: "203.0.113.0".into(),
            prefix_filter_length: 33,
            ..list_routes_request()
        };
        let Err(err) = RouteFilters::from_request(&req) else {
            panic!("IPv4 prefix_filter_length over 32 should fail");
        };
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
        assert!(err.message().contains("0-32 for IPv4"));
    }

    #[test]
    fn route_filters_reject_ipv6_length_over_128() {
        let req = proto::ListRoutesRequest {
            prefix_filter: "2001:db8::".into(),
            prefix_filter_length: 129,
            ..list_routes_request()
        };
        let Err(err) = RouteFilters::from_request(&req) else {
            panic!("IPv6 prefix_filter_length over 128 should fail");
        };
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
        assert!(err.message().contains("0-128 for IPv6"));
    }

    #[test]
    fn route_filters_reject_unknown_typed_verdicts_and_asn_zero() {
        for (request, field) in [
            (
                proto::ListRoutesRequest {
                    rpki_validation: 99,
                    ..list_routes_request()
                },
                "rpki_validation",
            ),
            (
                proto::ListRoutesRequest {
                    aspa_validation: 99,
                    ..list_routes_request()
                },
                "aspa_validation",
            ),
            (
                proto::ListRoutesRequest {
                    as_path_contains: Some(0),
                    ..list_routes_request()
                },
                "as_path_contains",
            ),
        ] {
            let error = RouteFilters::from_request(&request)
                .err()
                .expect("invalid typed route filter must fail");
            assert_eq!(error.code(), tonic::Code::InvalidArgument);
            assert!(error.message().contains(field));
        }
    }

    #[tokio::test]
    async fn advertised_flowspec_rejects_invalid_selectors_before_enqueue() {
        let (tx, mut rx) = mpsc::channel(1);
        let svc = RibService::new(tx);
        for (received, advertised) in [("192.0.2.1", "192.0.2.2"), ("", "not-an-ip")] {
            let error = svc
                .list_flow_spec_routes(Request::new(proto::ListFlowSpecRequest {
                    received_peer_address: received.into(),
                    advertised_peer_address: advertised.into(),
                    ..Default::default()
                }))
                .await
                .unwrap_err();
            assert_eq!(error.code(), tonic::Code::InvalidArgument);
            assert!(matches!(
                rx.try_recv(),
                Err(mpsc::error::TryRecvError::Empty)
            ));
        }
    }

    #[tokio::test]
    async fn advertised_flowspec_acknowledges_empty_and_filters_each_family() {
        let (tx, mut rx) = mpsc::channel(1);
        let svc = RibService::new(tx);
        let actor = tokio::spawn(async move {
            for afi in [Afi::Ipv4, Afi::Ipv6, Afi::Ipv4] {
                let RibUpdate::QueryFlowSpecRoutesPage {
                    scope: RouteQueryScope::Advertised { peer },
                    filter,
                    reply,
                    ..
                } = rx.recv().await.unwrap()
                else {
                    panic!("expected advertised FlowSpec query");
                };
                assert_eq!(
                    peer,
                    PeerId::from_addr("2001:db8::1".parse::<IpAddr>().unwrap())
                );
                let mut row = FlowSpecRoute {
                    rule: rustbgpd_wire::FlowSpecRule { components: vec![] },
                    afi,
                    rd: None,
                    peer: PeerId::from_addr("0.0.0.0".parse().unwrap()),
                    attributes: AttrSet::new(vec![]),
                    received_at: Instant::now(),
                    origin_type: rustbgpd_rib::RouteOrigin::Local,
                    peer_router_id: Ipv4Addr::UNSPECIFIED,
                    is_stale: false,
                    is_llgr_stale: false,
                    path_id: 0,
                    received_as_path: None,
                };
                let filter = filter.unwrap();
                assert!(filter(&row));
                row.afi = if afi == Afi::Ipv4 {
                    Afi::Ipv6
                } else {
                    Afi::Ipv4
                };
                assert!(!filter(&row));
                row.afi = afi;
                let routes = if afi == Afi::Ipv6 {
                    AttrSet::edit(&mut row.attributes, |attrs| {
                        attrs.push(PathAttribute::Communities(vec![(65000 << 16) | 0x002a]));
                    });
                    vec![row]
                } else {
                    vec![]
                };
                reply
                    .send(Ok(test_flowspec_page(routes, PeerScope::default())))
                    .unwrap();
            }
        });
        for family in [
            proto::AddressFamily::Ipv4Flowspec,
            proto::AddressFamily::Ipv6Flowspec,
            proto::AddressFamily::Ipv4Flowspec,
        ] {
            let response = svc
                .list_flow_spec_routes(Request::new(proto::ListFlowSpecRequest {
                    advertised_peer_address: "2001:db8::1".into(),
                    afi_safi: family as i32,
                    ..Default::default()
                }))
                .await
                .unwrap()
                .into_inner();
            assert!(response.advertised_view);
            assert!(!response.received_view);
            if family == proto::AddressFamily::Ipv6Flowspec {
                assert_eq!(response.routes.len(), 1);
                assert_eq!(response.routes[0].peer_address, "0.0.0.0");
                assert_eq!(response.routes[0].communities, vec![(65000 << 16) | 0x002a]);
            } else {
                assert_eq!(response.routes.len(), 0);
            }
            assert_eq!(response.received_routes.len(), 0);
        }
        actor.await.unwrap();
    }

    #[tokio::test]
    async fn advertised_flowspec_unknown_waits_for_startup_roster() {
        let known = crate::actor_read::mock_known_peer_queries(
            "192.0.2.1".parse().unwrap(),
            "192.0.2.2".parse().unwrap(),
        );
        let gate = known.daemon_gate.clone();
        gate.arm_initial_roster();
        let svc = RibService::new(empty_peer_scoped_rib()).with_known_peer_queries(known);
        let request = proto::ListFlowSpecRequest {
            advertised_peer_address: "192.0.2.99".into(),
            ..Default::default()
        };
        assert_eq!(
            svc.list_flow_spec_routes(Request::new(request.clone()))
                .await
                .unwrap_err()
                .code(),
            tonic::Code::Unavailable
        );
        gate.complete_initial_roster();
        assert_eq!(
            svc.list_flow_spec_routes(Request::new(request))
                .await
                .unwrap_err()
                .code(),
            tonic::Code::NotFound
        );
    }

    /// Neither explain read calls a neighbor unknown that startup has still
    /// to install.
    #[test]
    fn restored_fib_tables_keep_the_code_and_carry_the_marker() {
        let refused = || FibTableControlError::FailedPrecondition("no file".into());
        let marked = |status: &Status| {
            status
                .metadata()
                .contains_key("rustbgpd-runtime-config-outcome")
        };
        let plain = refused().into_status();
        let restored = FibTableControlError::FullyCompensated(Box::new(refused())).into_status();
        assert_eq!(restored.code(), plain.code());
        assert!(restored.message().ends_with("no file"));
        assert_eq!((marked(&plain), marked(&restored)), (false, true));
    }

    #[tokio::test]
    async fn explain_reads_wait_for_the_startup_roster() {
        let known = crate::actor_read::mock_known_peer_queries(
            "192.0.2.1".parse().unwrap(),
            "192.0.2.2".parse().unwrap(),
        );
        let gate = known.daemon_gate.clone();
        gate.arm_initial_roster();
        let (tx, mut rx) = mpsc::channel(8);
        tokio::spawn(async move {
            while let Some(update) = rx.recv().await {
                match update {
                    RibUpdate::ExplainBestPath { reply, .. } => {
                        let _ = reply.send(None);
                    }
                    RibUpdate::ExplainAdvertisedRoute { reply, .. } => {
                        let _ = reply.send(Err(ExplainAdvertisedRouteError::NotFound(
                            "peer not registered for outbound updates".into(),
                        )));
                    }
                    RibUpdate::QueryNeighborRibSnapshots { reply, .. } => {
                        let _ = reply.send(rustbgpd_rib::NeighborRibSnapshotResponse {
                            snapshots: Vec::new(),
                            retained: Vec::new(),
                            comparison: None,
                            peer_scope: rustbgpd_rib::PeerScope::capture(),
                        });
                    }
                    _ => panic!("unexpected RIB command"),
                }
            }
        });
        let svc = RibService::new(tx).with_known_peer_queries(known);
        for code in [tonic::Code::Unavailable, tonic::Code::NotFound] {
            let best = svc
                .explain_best_path(Request::new(proto::ExplainBestPathRequest {
                    peer_address: "192.0.2.99".into(),
                    ..explain_best_path_request()
                }))
                .await
                .unwrap_err();
            assert_eq!(best.code(), code, "{best:?}");
            if code == tonic::Code::NotFound {
                assert_eq!(
                    crate::injection_service::error_info_reason(&best, tonic::Code::NotFound),
                    "PEER_NOT_REGISTERED"
                );
            }
            let advertised = svc
                .explain_advertised_route(Request::new(proto::ExplainAdvertisedRouteRequest {
                    peer_address: "192.0.2.99".into(),
                    prefix: "10.0.0.0".into(),
                    prefix_length: 24,
                    ..Default::default()
                }))
                .await
                .unwrap_err();
            assert_eq!(advertised.code(), code, "{advertised:?}");
            gate.complete_initial_roster();
        }
    }

    #[tokio::test]
    async fn scoped_selectors_wait_for_the_startup_roster() {
        let mut peer = crate::import_roster::test_support::peer(
            "fe80::1",
            tokio::sync::watch::channel(None).1,
        );
        peer.key = crate::peer_types::PeerKey::new(
            "fe80::1".parse().unwrap(),
            Some("eth0".to_string()),
            None,
        );
        let roster = crate::import_roster::test_support::publisher(vec![peer], vec![]);
        let mut known = crate::actor_read::mock_known_peer_queries(
            "192.0.2.1".parse().unwrap(),
            "192.0.2.2".parse().unwrap(),
        );
        known.roster = Some(roster.reader());
        let gate = known.daemon_gate.clone();
        gate.arm_initial_roster();
        let (tx, _rx) = mpsc::channel(1);
        let svc = RibService::new(tx).with_known_peer_queries(known);
        for code in [tonic::Code::Unavailable, tonic::Code::NotFound] {
            let advertised = svc
                .explain_advertised_route(Request::new(proto::ExplainAdvertisedRouteRequest {
                    peer_address: "fe80::1%eth1".into(),
                    prefix: "10.0.0.0".into(),
                    prefix_length: 24,
                    ..Default::default()
                }))
                .await
                .unwrap_err();
            assert_eq!(advertised.code(), code, "{advertised:?}");
            let received = svc
                .list_received_routes(Request::new(proto::ListRoutesRequest {
                    neighbor_address: "fe80::1%eth1".into(),
                    ..Default::default()
                }))
                .await
                .unwrap_err();
            assert_eq!(received.code(), code, "{received:?}");
            gate.complete_initial_roster();
        }
    }

    #[tokio::test]
    async fn received_flowspec_routes_reject_invalid_peer_before_enqueue() {
        let (tx, mut rx) = mpsc::channel(1);
        let svc = RibService::new(tx);
        let error = svc
            .list_flow_spec_routes(Request::new(proto::ListFlowSpecRequest {
                afi_safi: 0,
                received_peer_address: "not-an-ip".into(),
                advertised_peer_address: String::new(),
                ..Default::default()
            }))
            .await
            .unwrap_err();
        assert_eq!(error.code(), tonic::Code::InvalidArgument);
        assert!(error.message().contains("received_peer_address"));
        assert!(matches!(
            rx.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));
    }

    #[tokio::test]
    async fn received_flowspec_routes_query_filters_and_preserves_diagnostics() {
        let (tx, mut rx) = mpsc::channel(1);
        let svc = RibService::new(tx);
        let actor = tokio::spawn(async move {
            let RibUpdate::QueryReceivedFlowSpecRoutesPage {
                peer,
                filter,
                reply,
                ..
            } = rx.recv().await.unwrap()
            else {
                panic!("expected received FlowSpec query")
            };
            assert_eq!(
                peer,
                PeerId::from_addr("192.0.2.1".parse::<IpAddr>().unwrap())
            );
            let mut row = ReceivedFlowSpecRoute {
                route: FlowSpecRoute {
                    rule: rustbgpd_wire::FlowSpecRule {
                        components: vec![rustbgpd_wire::FlowSpecComponent::DestinationPrefix(
                            rustbgpd_wire::FlowSpecPrefix::V4(Ipv4Prefix::new(
                                Ipv4Addr::new(203, 0, 113, 0),
                                24,
                            )),
                        )],
                    },
                    afi: Afi::Ipv4,
                    rd: None,
                    peer,
                    attributes: AttrSet::new(Vec::new()),
                    received_at: Instant::now(),
                    origin_type: rustbgpd_rib::RouteOrigin::Ebgp,
                    peer_router_id: Ipv4Addr::new(192, 0, 2, 1),
                    is_stale: false,
                    is_llgr_stale: false,
                    path_id: u32::MAX,
                    received_as_path: None,
                },
                selected: false,
                validation: FlowSpecValidationStatus::Infeasible,
                reason: Some("originator_mismatch"),
                pending: true,
                injection: None,
            };
            let filter = filter.expect("family filter runs in actor");
            assert!(filter(&row.route));
            row.route.afi = Afi::Ipv6;
            assert!(!filter(&row.route));
            row.route.afi = Afi::Ipv4;
            reply
                .send(Ok(test_flowspec_page(vec![row], PeerScope::default())))
                .unwrap();
        });
        let response = svc
            .list_flow_spec_routes(Request::new(proto::ListFlowSpecRequest {
                afi_safi: proto::AddressFamily::Ipv4Flowspec as i32,
                received_peer_address: "192.0.2.1".into(),
                advertised_peer_address: String::new(),
                ..Default::default()
            }))
            .await
            .unwrap()
            .into_inner();
        actor.await.unwrap();
        assert_eq!(response.routes.len(), 0);
        assert!(response.received_view);
        assert_eq!(
            response.received_routes,
            vec![proto::ReceivedFlowSpecRouteEntry {
                route: Some(proto::FlowSpecRouteEntry {
                    components: vec![proto::FlowSpecComponent {
                        r#type: 1,
                        prefix: "203.0.113.0/24".into(),
                        value: String::new(),
                        offset: 0,
                    }],
                    actions: Vec::new(),
                    peer_address: "192.0.2.1".into(),
                    afi_safi: proto::AddressFamily::Ipv4Flowspec as i32,
                    as_path: Vec::new(),
                    communities: Vec::new(),
                    extended_communities: Vec::new(),
                    injection_owner: String::new(),
                    lease_generation: None,
                    lease_remaining_ms: None,
                    ipv6_extended_communities: vec![],
                    admission_revision: None,
                    ..Default::default()
                }),
                path_id: u32::MAX,
                selected: false,
                validation: proto::FlowSpecValidationStatus::Infeasible as i32,
                reason: "originator_mismatch".into(),
                pending: true,
            }]
        );
    }

    /// A rule received from a peer reports traffic-rate-packets and every
    /// redirect form typed, in a string `AddFlowSpec` maps back to the same
    /// community, and still echoes each community raw.
    fn flowspec_observation_route(attributes: Vec<PathAttribute>) -> FlowSpecRoute {
        FlowSpecRoute {
            rule: rustbgpd_wire::FlowSpecRule {
                components: vec![rustbgpd_wire::FlowSpecComponent::DestinationPrefix(
                    rustbgpd_wire::FlowSpecPrefix::V4(Ipv4Prefix::new(
                        Ipv4Addr::new(203, 0, 113, 0),
                        24,
                    )),
                )],
            },
            afi: Afi::Ipv4,
            rd: None,
            peer: PeerId::from_addr("192.0.2.1".parse().unwrap()),
            attributes: AttrSet::new(attributes),
            received_at: Instant::now(),
            origin_type: rustbgpd_rib::RouteOrigin::Ebgp,
            peer_router_id: Ipv4Addr::new(192, 0, 2, 1),
            is_stale: false,
            is_llgr_stale: false,
            path_id: 0,
            received_as_path: None,
        }
    }

    fn direct_ip_action(address: &str, copy: bool) -> proto::FlowSpecAction {
        proto::FlowSpecAction {
            action: Some(proto::flow_spec_action::Action::RedirectIp(
                proto::FlowSpecRedirectIp {
                    address: address.into(),
                    copy,
                },
            )),
        }
    }

    #[tokio::test]
    async fn advertised_flowspec_returns_direct_targets_and_full_ipv6_raw_values() {
        use rustbgpd_wire::{ExtendedCommunity, Ipv6ExtendedCommunity};
        let raw_v4 = 0x010c_c000_020a_0001;
        let target = Ipv6ExtendedCommunity::from_flowspec_redirect_to_ip(
            "2001:db8::10".parse().unwrap(),
            false,
        );
        let raw_v6 = vec![vec![0xff; 20], target.as_bytes().to_vec(), vec![0xff; 20]];
        let row = flowspec_observation_route(vec![
            PathAttribute::ExtendedCommunities(vec![ExtendedCommunity::new(raw_v4)]),
            PathAttribute::Ipv6ExtendedCommunitiesPartial(vec![
                Ipv6ExtendedCommunity::new([0xff; 20]),
                target,
                Ipv6ExtendedCommunity::new([0xff; 20]),
            ]),
        ]);
        let (tx, mut rx) = mpsc::channel(1);
        let svc = RibService::new(tx);
        let actor = tokio::spawn(async move {
            let RibUpdate::QueryFlowSpecRoutesPage {
                scope: RouteQueryScope::Advertised { peer },
                filter,
                reply,
                ..
            } = rx.recv().await.unwrap()
            else {
                panic!("expected committed advertised query");
            };
            assert_eq!(peer, PeerId::from_addr("2001:db8::1".parse().unwrap()));
            assert!(filter.unwrap()(&row));
            reply
                .send(Ok(test_flowspec_page(vec![row], PeerScope::default())))
                .unwrap();
        });
        let response = svc
            .list_flow_spec_routes(Request::new(proto::ListFlowSpecRequest {
                advertised_peer_address: "2001:db8::1".into(),
                afi_safi: proto::AddressFamily::Ipv4Flowspec as i32,
                ..Default::default()
            }))
            .await
            .unwrap()
            .into_inner();
        assert!(response.advertised_view);
        assert_eq!(response.routes.len(), 1);
        assert_eq!(response.routes[0].extended_communities, vec![raw_v4]);
        assert_eq!(response.routes[0].ipv6_extended_communities, raw_v6);
        assert_eq!(
            response.routes[0].actions,
            vec![
                direct_ip_action("192.0.2.10", true),
                direct_ip_action("2001:db8::10", false),
            ]
        );
        actor.await.unwrap();
    }

    #[test]
    fn received_flowspec_rule_maps_each_action_form_typed() {
        use rustbgpd_wire::flowspec::FlowSpecAction as FA;
        let wire_actions = [
            FA::TrafficRatePackets {
                asn: 65000,
                rate: 500.0,
            },
            FA::Redirect2Octet {
                asn: 65001,
                value: u32::MAX,
            },
            FA::RedirectIpv4 {
                addr: Ipv4Addr::new(192, 0, 2, 1),
                value: 200,
            },
            FA::Redirect4Octet {
                asn: 4_200_000_000,
                value: 300,
            },
            FA::Redirect4Octet {
                asn: 65001,
                value: 400,
            },
            FA::RedirectToIp {
                addr: Ipv4Addr::new(192, 0, 2, 10),
                copy: true,
            },
        ];
        let ecs: Vec<_> = wire_actions
            .iter()
            .map(rustbgpd_wire::ExtendedCommunity::from_flowspec_action)
            .collect();
        let mut raw_ipv6 = [0xff; 20];
        let unknown = rustbgpd_wire::Ipv6ExtendedCommunity::new(raw_ipv6);
        raw_ipv6 = *rustbgpd_wire::Ipv6ExtendedCommunity::from_flowspec_redirect_to_ip(
            "2001:db8::10".parse().unwrap(),
            false,
        )
        .as_bytes();
        // Reserved bits are ignored by the typed projection, retained raw.
        raw_ipv6[18] = 0xff;
        raw_ipv6[19] = 0xfe;
        let target = rustbgpd_wire::Ipv6ExtendedCommunity::new(raw_ipv6);
        let route = flowspec_observation_route(vec![
            PathAttribute::ExtendedCommunities(ecs.clone()),
            PathAttribute::Ipv6ExtendedCommunitiesPartial(vec![unknown, target, unknown]),
        ]);
        let entry = flowspec_route_to_proto(&route);
        let redirect = |route_target: &str| proto::FlowSpecAction {
            action: Some(proto::flow_spec_action::Action::Redirect(
                proto::FlowSpecRedirect {
                    route_target: route_target.into(),
                },
            )),
        };
        assert_eq!(
            entry.actions,
            vec![
                proto::FlowSpecAction {
                    action: Some(proto::flow_spec_action::Action::TrafficRatePackets(
                        proto::FlowSpecTrafficRatePackets { rate: 500.0 },
                    )),
                },
                redirect("65001:4294967295"),
                redirect("192.0.2.1:200"),
                redirect("4200000000:300"),
                redirect("0.65001:400"),
                direct_ip_action("192.0.2.10", true),
                direct_ip_action("2001:db8::10", false),
            ]
        );
        assert_eq!(
            entry.extended_communities,
            ecs.iter().map(|ec| ec.as_u64()).collect::<Vec<_>>()
        );
        assert_eq!(
            entry.ipv6_extended_communities,
            vec![vec![0xff; 20], raw_ipv6.to_vec(), vec![0xff; 20]]
        );
    }

    #[tokio::test]
    async fn flowspec_empty_listing_acknowledges_only_requested_received_mode() {
        let (tx, mut rx) = mpsc::channel(1);
        let svc = RibService::new(tx);
        let actor = tokio::spawn(async move {
            let RibUpdate::QueryFlowSpecRoutesPage {
                scope: RouteQueryScope::Best,
                filter,
                reply,
                ..
            } = rx.recv().await.unwrap()
            else {
                panic!("ordinary listing must use selected query")
            };
            assert!(filter.is_some());
            reply
                .send(Ok(test_flowspec_page(Vec::new(), PeerScope::default())))
                .unwrap();
            let RibUpdate::QueryReceivedFlowSpecRoutesPage { filter, reply, .. } =
                rx.recv().await.unwrap()
            else {
                panic!("expected received query")
            };
            assert!(filter.is_some());
            reply
                .send(Ok(test_flowspec_page(Vec::new(), PeerScope::default())))
                .unwrap();
        });
        for received in [false, true] {
            let response = svc
                .list_flow_spec_routes(Request::new(proto::ListFlowSpecRequest {
                    afi_safi: 0,
                    received_peer_address: if received {
                        "2001:db8::1".into()
                    } else {
                        String::new()
                    },
                    advertised_peer_address: String::new(),
                    ..Default::default()
                }))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(
                response,
                proto::ListFlowSpecResponse {
                    routes: Vec::new(),
                    received_routes: Vec::new(),
                    received_view: received,
                    advertised_view: false,
                    page_version: Some(proto::RoutePageVersion::default()),
                    ..Default::default()
                }
            );
        }
        actor.await.unwrap();
    }

    #[tokio::test]
    async fn list_flowspec_routes_rejects_unicast_afi() {
        let svc = make_service();
        let req = Request::new(proto::ListFlowSpecRequest {
            afi_safi: proto::AddressFamily::Ipv4Unicast as i32,
            received_peer_address: String::new(),
            advertised_peer_address: String::new(),
            ..Default::default()
        });
        let err = svc.list_flow_spec_routes(req).await.unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
    }

    #[tokio::test]
    async fn list_blackhole_discards_returns_live_snapshot() {
        let (tx, _rx) = mpsc::channel(16);
        let svc = RibService::with_status_snapshots(
            tx,
            Arc::new(|| {
                vec![proto::BlackholeDiscard {
                    prefix: "203.0.113.66".to_string(),
                    prefix_length: 32,
                    peer_address: "192.0.2.1".to_string(),
                    peer_interface: String::new(),
                    state: proto::BlackholeDiscardState::Installed as i32,
                    reason: "owned".to_string(),
                }]
            }),
            FibRouteSnapshotReader::default(),
        );

        let resp = svc
            .list_blackhole_discards(Request::new(proto::ListBlackholeDiscardsRequest {}))
            .await
            .unwrap()
            .into_inner();

        assert_eq!(resp.discards.len(), 1);
        let row = &resp.discards[0];
        assert_eq!(row.prefix, "203.0.113.66");
        assert_eq!(row.prefix_length, 32);
        assert_eq!(row.peer_address, "192.0.2.1");
        assert_eq!(row.state, proto::BlackholeDiscardState::Installed as i32);
        assert_eq!(row.reason, "owned");
    }

    #[tokio::test]
    async fn vrf_fib_pages_and_install_counts_never_cross_tables() {
        let snapshot = |table| {
            fib_snapshot_provider(vec![
                fib_status(
                    table,
                    "203.0.113.0",
                    24,
                    "198.51.100.1",
                    proto::FibRouteState::Installed,
                    "owned",
                ),
                fib_status(
                    table,
                    "203.0.114.0",
                    24,
                    "198.51.100.1",
                    proto::FibRouteState::Failed,
                    "kernel",
                ),
            ])
        };
        let ribs = VrfRibs::default();
        let svc = RibService::with_status_snapshots(
            mpsc::channel(1).0,
            Arc::new(Vec::new),
            snapshot("global"),
        )
        .with_vrf_ribs(ribs.clone());
        let page = async |vrf: Option<&str>, page_token: String| {
            svc.list_fib_routes(Request::new(proto::ListFibRoutesRequest {
                vrf: vrf.map(Into::into),
                page_size: 1,
                page_token,
                ..Default::default()
            }))
            .await
            .map(tonic::Response::into_inner)
        };
        for table in ["blue", "red"] {
            let lanes = VrfRibLanes {
                queries: mpsc::channel(1).0,
                summaries: mpsc::channel(1).0,
                readiness: mpsc::channel(1).0,
                fib: Arc::default(),
            };
            ribs.insert(table.into(), lanes.clone());
            let missing = page(Some(table), String::new()).await.unwrap_err();
            assert_eq!(missing.code(), tonic::Code::FailedPrecondition);
            let reader = snapshot(table);
            assert_eq!(reader.with_snapshot(FibRouteSnapshot::installed_routes), 1);
            lanes.fib.set(reader).unwrap();
        }
        let blue = page(Some("blue"), String::new()).await.unwrap();
        assert_eq!(blue.vrf.as_deref(), Some("blue"));
        assert_eq!(blue.routes[0].table_name, "blue");
        assert_eq!(blue.total_count, 2);
        let token = blue.next_page_token;
        for table in [None, Some("red")] {
            let other = page(table, String::new()).await.unwrap();
            assert_eq!(other.routes[0].table_name, table.unwrap_or("global"));
            let err = page(table, token.clone()).await.unwrap_err();
            assert_eq!(err.code(), tonic::Code::InvalidArgument);
        }
        assert_eq!(
            page(Some("blue"), token).await.unwrap().routes[0].prefix,
            "203.0.114.0"
        );
        ribs.remove("blue");
        assert_eq!(
            page(Some("blue"), String::new()).await.unwrap_err().code(),
            tonic::Code::NotFound
        );
    }

    #[tokio::test]
    async fn list_fib_routes_returns_live_snapshot() {
        let (tx, _rx) = mpsc::channel(16);
        let svc = RibService::with_status_snapshots(
            tx,
            Arc::new(Vec::new),
            fib_snapshot_provider(vec![fib_status(
                "edge",
                "203.0.113.0",
                24,
                "198.51.100.1",
                proto::FibRouteState::Installed,
                "owned",
            )]),
        );

        let resp = svc
            .list_fib_routes(Request::new(proto::ListFibRoutesRequest::default()))
            .await
            .unwrap()
            .into_inner();

        assert_eq!(resp.routes.len(), 1);
        let row = &resp.routes[0];
        assert_eq!(row.table_name, "edge");
        assert_eq!(row.table_id, 1000);
        assert_eq!(row.metric, 200);
        assert_eq!(row.prefix, "203.0.113.0");
        assert_eq!(row.prefix_length, 24);
        assert_eq!(row.next_hop, "192.0.2.1");
        assert_eq!(row.peer_address, "198.51.100.1");
        assert_eq!(row.state, proto::FibRouteState::Installed as i32);
        assert_eq!(row.reason, "owned");
    }

    #[tokio::test]
    async fn list_fib_routes_warm_page_work_does_not_scan_snapshot() {
        let (tx, _rx) = mpsc::channel(16);
        let rows: Vec<_> = (0..10_000)
            .map(|i| {
                fib_status(
                    "edge",
                    &Ipv4Addr::from(0x0a00_0000 + i).to_string(),
                    32,
                    "198.51.100.1",
                    proto::FibRouteState::Installed,
                    "owned",
                )
            })
            .collect();
        let svc =
            RibService::with_status_snapshots(tx, Arc::new(Vec::new), fib_snapshot_provider(rows));
        svc.list_fib_routes(Request::new(proto::ListFibRoutesRequest {
            prefix: "10.0.0.7".to_string(),
            prefix_length: 32,
            page_size: 1,
            ..Default::default()
        }))
        .await
        .unwrap();
        FIB_FILTER_VISITS.with(|visits| visits.set(0));
        let response = svc
            .list_fib_routes(Request::new(proto::ListFibRoutesRequest {
                prefix: "10.0.0.7".to_string(),
                prefix_length: 32,
                page_size: 1,
                ..Default::default()
            }))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(response.total_count, 1);
        assert_eq!(response.routes[0].prefix, "10.0.0.7");
        let visits = FIB_FILTER_VISITS.with(std::cell::Cell::get);
        assert!(
            (3..=128).contains(&visits),
            "warm one-row page examined {visits} rows"
        );
    }

    #[tokio::test]
    async fn fib_page_projection_renders_only_returned_rows() {
        let (tx, _rx) = mpsc::channel(16);
        let rows: Vec<_> = (0..1_000)
            .map(|i| {
                fib_status(
                    "edge",
                    &Ipv4Addr::from(0x0a00_0000 + i).to_string(),
                    32,
                    "198.51.100.1",
                    proto::FibRouteState::Installed,
                    "owned",
                )
            })
            .collect();
        let svc =
            RibService::with_status_snapshots(tx, Arc::new(Vec::new), fib_snapshot_provider(rows));
        // The cold worker has its own thread-local projection counter.
        svc.list_fib_routes(Request::new(proto::ListFibRoutesRequest {
            page_size: 1,
            ..Default::default()
        }))
        .await
        .unwrap();
        reset_projection_count();
        let response = svc
            .list_fib_routes(Request::new(proto::ListFibRoutesRequest {
                page_size: 10,
                ..Default::default()
            }))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(response.routes.len(), 10);
        assert_eq!(
            projection_count(),
            10,
            "page listing projected rows outside the returned page"
        );
    }

    #[tokio::test]
    #[ignore = "large FIB page-walk measurement"]
    async fn fib_full_page_walk_receipt() {
        let count: u32 = std::env::var("FIB_READ_RECEIPT_ROUTES")
            .map_or(100_000, |value| value.parse().unwrap());
        let shape =
            std::env::var("FIB_READ_RECEIPT_SHAPE").unwrap_or_else(|_| "single".to_string());
        assert!(["single", "common", "all"].contains(&shape.as_str()));
        let rows: Vec<_> = (0..count)
            .map(|i| {
                let mut row = fib_status(
                    "edge",
                    &Ipv4Addr::from(0x0a00_0000 + i).to_string(),
                    32,
                    "198.51.100.1",
                    proto::FibRouteState::Installed,
                    "owned",
                );
                if shape != "single" {
                    row.peer = Some(format!("198.51.100.{}", i % 8 + 1).parse().unwrap());
                }
                if shape == "all" {
                    row.table_name = format!("table{}", i % 4).into();
                    row.state = [
                        FibRuntimeState::Installed,
                        FibRuntimeState::Rejected,
                        FibRuntimeState::Failed,
                    ][i as usize % 3];
                    row.reason = format!("reason{}", i % 2).into();
                }
                row
            })
            .collect();
        let started = std::time::Instant::now();
        let snapshot = FibRouteSnapshot::new(Arc::new(FibStatusRows::from(rows)));
        let indexes = snapshot
            .indexes
            .iter()
            .filter(|index| index.get().is_some_and(|index| !index.is_empty()))
            .count();
        let index_bytes: usize = snapshot
            .indexes
            .iter()
            .filter_map(OnceLock::get)
            .map(|index| index.capacity() * std::mem::size_of::<usize>())
            .sum();
        eprintln!(
            "fib_prepare shape={shape} routes={count} indexes={indexes} index_bytes={index_bytes} elapsed_ms={}",
            started.elapsed().as_millis()
        );
        let (tx, _rx) = mpsc::channel(16);
        let svc = RibService::with_status_snapshots(
            tx,
            Arc::new(Vec::new),
            FibRouteSnapshotReader::new(tokio::sync::watch::channel(snapshot).1),
        );
        let started = std::time::Instant::now();
        let mut token = String::new();
        let mut returned = 0;
        let mut pages = 0;
        loop {
            let response = svc
                .list_fib_routes(Request::new(proto::ListFibRoutesRequest {
                    page_size: 1000,
                    page_token: token,
                    ..Default::default()
                }))
                .await
                .unwrap()
                .into_inner();
            returned += response.routes.len();
            pages += 1;
            token = response.next_page_token;
            if token.is_empty() {
                break;
            }
        }
        assert_eq!(returned, count as usize);
        eprintln!(
            "fib_page_walk routes={count} pages={pages} elapsed_ms={}",
            started.elapsed().as_millis()
        );
    }

    /// A FIB page token for a scoped peer binds the scope: it continues the
    /// same scoped query and is refused for another interface or a numbered
    /// query, while a numbered query keeps the plain decimal offset.
    /// Red proof: dropping the scope comparison accepts the eth1 request.
    #[tokio::test]
    async fn fib_page_tokens_bind_the_peer_scope() {
        let (tx, _rx) = mpsc::channel(16);
        let svc = RibService::with_status_snapshots(
            tx,
            Arc::new(Vec::new),
            fib_snapshot_provider({
                ["203.0.113.0", "203.0.113.64", "198.51.100.0"]
                    .into_iter()
                    .zip(["fe80::1", "fe80::1", "192.0.2.1"])
                    .map(|(prefix, peer)| {
                        FibRuntimeStatus::new(
                            fib_prefix(prefix, 26),
                            FibStatusValue {
                                table_name: "edge".into(),
                                table_id: 0,
                                metric: 0,
                                protocol: 186,
                                next_hop: None,
                                next_hops: FibNextHops::None,
                                peer: Some(peer.parse().unwrap()),
                                peer_scope: fib_scope(if peer == "fe80::1" { "eth0" } else { "" }),
                                state: FibRuntimeState::Installed,
                                reason: "".into(),
                                sampling: None,
                                detail: None,
                            },
                        )
                    })
                    .collect()
            }),
        );
        let list = |peer: &str, page_token: String| {
            svc.list_fib_routes(Request::new(proto::ListFibRoutesRequest {
                peer_address: peer.to_string(),
                page_size: 1,
                page_token,
                ..Default::default()
            }))
        };

        let first = list("fe80::1%eth0", String::new())
            .await
            .unwrap()
            .into_inner();
        assert_eq!(first.total_count, 2);
        let token = first.next_page_token;
        // The offset leads the signed filter binding.
        assert!(token.starts_with("1:"), "{token}");
        let second = list("fe80::1%eth0", token.clone())
            .await
            .unwrap()
            .into_inner();
        assert_eq!(second.routes[0].prefix, "203.0.113.64");
        for other in ["fe80::1%eth1", "192.0.2.1", ""] {
            let error = list(other, token.clone()).await.unwrap_err();
            assert_eq!(
                error.code(),
                tonic::Code::InvalidArgument,
                "{other}: {error}"
            );
        }

        let numbered = list("", String::new()).await.unwrap().into_inner();
        // The unscoped token is offset plus the empty-filter binding;
        // the scope mismatch is caught by the field binding either way.
        let error = list("fe80::1%eth0", numbered.next_page_token)
            .await
            .unwrap_err();
        assert_eq!(error.code(), tonic::Code::InvalidArgument, "{error}");
    }

    /// The token binding length-prefixes every filter value: a value may
    /// contain NUL (proto strings allow it), so a separator-only scheme
    /// would collide filter sets that merely split the same bytes
    /// differently. Red on a NUL-separator scheme with these pairs.
    #[test]
    fn fib_filter_binding_distinguishes_nul_containing_values() {
        let empty_filters = || FibRouteFilters {
            table_name: None,
            state: None,
            reason: None,
            prefix: None,
            peer_address: None,
            peer_interface: None,
            peer_scope: None,
        };
        let mut shifted = empty_filters();
        shifted.table_name = Some("a\0".to_string());
        let mut other = empty_filters();
        other.table_name = Some("a".to_string());
        other.reason = Some("\0".to_string());
        assert_eq!(fib_filter_binding(&shifted), fib_filter_binding(&shifted));
        assert_ne!(
            fib_filter_binding(&shifted),
            fib_filter_binding(&other),
            "a\\0 in one field must not bind like a plus \\0 in the next"
        );
        std::mem::swap(&mut shifted.table_name, &mut other.reason);
        assert_ne!(fib_filter_binding(&shifted), fib_filter_binding(&other));
    }

    /// A FIB page token binds every request filter, not just the peer
    /// scope: resuming with a changed `state` or `table` filter is
    /// `INVALID_ARGUMENT` instead of returning rows at the first query's
    /// offset. Red on main: only the scope was bound, so both resumes
    /// returned Ok with wrong-offset rows.
    #[tokio::test]
    async fn fib_page_tokens_bind_every_filter() {
        let (tx, _rx) = mpsc::channel(16);
        // Both changed-filter queries match enough rows that a stale
        // offset is in range: with the old scope-only binding they
        // would return rows at the wrong offset instead of failing.
        let installed = |table_name: &str, prefix: &str, state: proto::FibRouteState| {
            FibRuntimeStatus::new(
                fib_prefix(prefix, 26),
                FibStatusValue {
                    table_name: table_name.into(),
                    table_id: 0,
                    metric: 0,
                    protocol: 186,
                    next_hop: None,
                    next_hops: FibNextHops::None,
                    peer: None,
                    peer_scope: rustbgpd_rib::route::AspaContextId::DEFAULT,
                    state: FibRuntimeState::from_proto_i32(state as i32).expect("fixture state"),
                    reason: "".into(),
                    sampling: None,
                    detail: None,
                },
            )
        };
        let edge_installed = ["203.0.113.0", "203.0.113.64", "198.51.100.0"]
            .into_iter()
            .map(|prefix| installed("edge", prefix, proto::FibRouteState::Installed))
            .collect::<Vec<_>>();
        let mut rows = edge_installed;
        for _ in 0..3 {
            rows.push(installed(
                "core",
                "192.0.2.0",
                proto::FibRouteState::Installed,
            ));
            rows.push(installed(
                "edge",
                "198.18.0.0",
                proto::FibRouteState::Rejected,
            ));
        }
        let svc =
            RibService::with_status_snapshots(tx, Arc::new(Vec::new), fib_snapshot_provider(rows));
        let first = svc
            .list_fib_routes(Request::new(proto::ListFibRoutesRequest {
                table_name: "edge".to_string(),
                state: proto::FibRouteState::Installed as i32,
                page_size: 2,
                ..Default::default()
            }))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(first.routes.len(), 2);
        let token = first.next_page_token;
        // A continuation exists while matching rows remain past the page.
        assert_eq!(first.routes.len(), 2, "{token}");
        assert!(token.split_once(':').is_some(), "{token}");

        for changed in [
            proto::ListFibRoutesRequest {
                table_name: "core".to_string(),
                state: proto::FibRouteState::Installed as i32,
                page_size: 2,
                page_token: token.clone(),
                ..Default::default()
            },
            proto::ListFibRoutesRequest {
                table_name: "edge".to_string(),
                state: proto::FibRouteState::Rejected as i32,
                page_size: 2,
                page_token: token.clone(),
                ..Default::default()
            },
        ] {
            let error = svc
                .list_fib_routes(Request::new(changed))
                .await
                .unwrap_err();
            assert_eq!(error.code(), tonic::Code::InvalidArgument, "{error}");
        }

        // The original query still resumes cleanly.
        let resumed = svc
            .list_fib_routes(Request::new(proto::ListFibRoutesRequest {
                table_name: "edge".to_string(),
                state: proto::FibRouteState::Installed as i32,
                page_size: 2,
                page_token: token,
                ..Default::default()
            }))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(resumed.routes.len(), 1);
    }

    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "one scoped reader regression covers retained identity, cursor binding and legacy responses"
    )]
    async fn fib_scoped_peer_filter_matches_retained_interface() {
        let (_publication, publication) = tokio::sync::watch::channel(None);
        let roster = crate::import_roster::test_support::publisher(
            ["eth0", "eth1"]
                .into_iter()
                .map(|interface| crate::import_roster::ImportRosterPeer {
                    key: PeerKey::new(
                        "fe80::1".parse().unwrap(),
                        Some(interface.to_string()),
                        None,
                    ),
                    session_id: 1,
                    publication: publication.clone(),
                    rib_peer: rustbgpd_transport::RibPeerSlot::default(),
                })
                .collect(),
            Vec::new(),
        );
        let rows: Vec<_> = [
            ("203.0.113.3", "fe80::1", "eth1"),
            ("203.0.113.1", "fe80::1", "eth0"),
            ("203.0.113.4", "fe80::1", ""),
            ("203.0.113.2", "fe80::1", "eth1"),
            ("203.0.113.0", "fe80::1", "eth0"),
            ("198.51.100.0", "192.0.2.1", ""),
        ]
        .into_iter()
        .map(|(prefix, peer, interface)| {
            let mut row = fib_status(
                "edge",
                prefix,
                32,
                peer,
                proto::FibRouteState::Installed,
                "owned",
            );
            row.peer_scope = fib_scope(interface);
            row
        })
        .collect();
        let (tx, _rx) = mpsc::channel(1);
        let (peer_manager, _) = mpsc::channel(1);
        let service = RibService::with_status_snapshots(
            tx.clone(),
            Arc::new(Vec::new),
            fib_snapshot_provider(rows.clone()),
        )
        .with_known_peer_queries(KnownPeerQueries {
            peer_manager,
            operator_lane: None,
            rib: tx,
            daemon_gate: crate::health_probe::DaemonGate::new(),
            roster: Some(roster.reader()),
        });
        for interface in ["eth0", "eth1"] {
            for page_size in [0, 1] {
                let mut token = String::new();
                let mut actual = Vec::new();
                loop {
                    let response = service
                        .list_fib_routes(Request::new(proto::ListFibRoutesRequest {
                            peer_address: format!("fe80::1%{interface}"),
                            page_size,
                            page_token: token,
                            ..Default::default()
                        }))
                        .await
                        .unwrap()
                        .into_inner();
                    assert_eq!(response.total_count, 2, "{interface} page_size={page_size}");
                    actual.extend(response.routes);
                    token = response.next_page_token;
                    if token.is_empty() {
                        break;
                    }
                    let other = if interface == "eth0" { "eth1" } else { "eth0" };
                    let error = service
                        .list_fib_routes(Request::new(proto::ListFibRoutesRequest {
                            peer_address: format!("fe80::1%{other}"),
                            page_size,
                            page_token: token.clone(),
                            ..Default::default()
                        }))
                        .await
                        .unwrap_err();
                    assert_eq!(error.code(), tonic::Code::InvalidArgument);
                }
                let mut expected: Vec<_> = rows
                    .iter()
                    .filter(|row| row.peer_interface().as_deref() == Some(interface))
                    .cloned()
                    .collect();
                if page_size != 0 {
                    expected.sort_by(compare_fib_routes);
                }
                assert_eq!(actual, fib_proto_rows(&expected));
            }
        }
        let all_rows = fib_proto_rows(&rows);
        for (peer_address, expected) in [
            ("", all_rows.clone()),
            ("192.0.2.1", fib_proto_rows(&rows[5..6])),
        ] {
            let response = service
                .list_fib_routes(Request::new(proto::ListFibRoutesRequest {
                    peer_address: peer_address.to_string(),
                    ..Default::default()
                }))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(response.total_count, expected.len() as u64);
            assert_eq!(response.routes, expected);
        }
    }

    #[tokio::test]
    async fn list_fib_routes_filters_snapshot_rows() {
        let (tx, _rx) = mpsc::channel(16);
        let svc = RibService::with_status_snapshots(
            tx,
            Arc::new(Vec::new),
            fib_snapshot_provider({
                vec![
                    fib_status(
                        "edge",
                        "203.0.113.0",
                        24,
                        "198.51.100.1",
                        proto::FibRouteState::Installed,
                        "owned",
                    ),
                    fib_status(
                        "edge",
                        "203.0.113.0",
                        24,
                        "198.51.100.2",
                        proto::FibRouteState::Rejected,
                        "route_limit_exceeded",
                    ),
                    fib_status(
                        "backup",
                        "2001:db8::",
                        64,
                        "2001:db8::1",
                        proto::FibRouteState::Installed,
                        "owned",
                    ),
                ]
            }),
        );

        let resp = svc
            .list_fib_routes(Request::new(proto::ListFibRoutesRequest {
                table_name: "edge".to_string(),
                state: proto::FibRouteState::Rejected as i32,
                reason: "route_limit_exceeded".to_string(),
                prefix: "203.0.113.0".to_string(),
                prefix_length: 24,
                peer_address: "198.51.100.2".to_string(),
                ..Default::default()
            }))
            .await
            .unwrap()
            .into_inner();

        assert_eq!(resp.routes.len(), 1);
        assert_eq!(resp.routes[0].peer_address, "198.51.100.2");
        assert_eq!(resp.routes[0].state, proto::FibRouteState::Rejected as i32);
    }

    #[tokio::test]
    async fn list_fib_routes_filters_unresolved_state_and_reason() {
        let (tx, _rx) = mpsc::channel(16);
        let svc = RibService::with_status_snapshots(
            tx,
            Arc::new(Vec::new),
            fib_snapshot_provider({
                vec![fib_status(
                    "edge",
                    "203.0.113.0",
                    24,
                    "198.51.100.1",
                    proto::FibRouteState::Unresolved,
                    "next_hop_unresolved",
                )]
            }),
        );

        let resp = svc
            .list_fib_routes(Request::new(proto::ListFibRoutesRequest {
                state: proto::FibRouteState::Unresolved as i32,
                reason: "next_hop_unresolved".to_string(),
                ..Default::default()
            }))
            .await
            .unwrap()
            .into_inner();

        assert_eq!(resp.routes.len(), 1);
        assert_eq!(
            resp.routes[0].state,
            proto::FibRouteState::Unresolved as i32
        );
        assert_eq!(resp.routes[0].reason, "next_hop_unresolved");
    }

    #[tokio::test]
    async fn list_fib_routes_paginates_filtered_snapshot_deterministically() {
        let (tx, _rx) = mpsc::channel(16);
        let svc = RibService::with_status_snapshots(
            tx,
            Arc::new(Vec::new),
            fib_snapshot_provider({
                vec![
                    fib_status(
                        "edge",
                        "203.0.113.0",
                        24,
                        "198.51.100.3",
                        proto::FibRouteState::Installed,
                        "owned",
                    ),
                    fib_status(
                        "backup",
                        "2001:db8::",
                        64,
                        "2001:db8::1",
                        proto::FibRouteState::Installed,
                        "owned",
                    ),
                    fib_status(
                        "edge",
                        "203.0.113.0",
                        24,
                        "198.51.100.1",
                        proto::FibRouteState::Installed,
                        "owned",
                    ),
                ]
            }),
        );

        let first = svc
            .list_fib_routes(Request::new(proto::ListFibRoutesRequest {
                table_name: "edge".to_string(),
                page_size: 1,
                ..Default::default()
            }))
            .await
            .unwrap()
            .into_inner();

        assert_eq!(first.total_count, 2);
        // The token is the offset plus its signed filter binding.
        assert!(
            first.next_page_token.starts_with("1:"),
            "{}",
            first.next_page_token
        );
        assert_eq!(first.routes.len(), 1);
        assert_eq!(first.routes[0].peer_address, "198.51.100.1");

        let second = svc
            .list_fib_routes(Request::new(proto::ListFibRoutesRequest {
                table_name: "edge".to_string(),
                page_size: 1,
                page_token: first.next_page_token,
                ..Default::default()
            }))
            .await
            .unwrap()
            .into_inner();

        assert_eq!(second.total_count, 2);
        assert_eq!(second.next_page_token.len(), 0);
        assert_eq!(second.routes.len(), 1);
        assert_eq!(second.routes[0].peer_address, "198.51.100.3");
    }

    #[tokio::test]
    async fn list_fib_routes_unpaged_preserves_snapshot_order() {
        let (tx, _rx) = mpsc::channel(16);
        let svc = RibService::with_status_snapshots(
            tx,
            Arc::new(Vec::new),
            fib_snapshot_provider({
                vec![
                    fib_status(
                        "edge",
                        "203.0.113.0",
                        24,
                        "198.51.100.3",
                        proto::FibRouteState::Installed,
                        "owned",
                    ),
                    fib_status(
                        "edge",
                        "203.0.113.0",
                        24,
                        "198.51.100.1",
                        proto::FibRouteState::Installed,
                        "owned",
                    ),
                ]
            }),
        );

        let resp = svc
            .list_fib_routes(Request::new(proto::ListFibRoutesRequest::default()))
            .await
            .unwrap()
            .into_inner();

        assert_eq!(resp.total_count, 2);
        assert_eq!(resp.next_page_token.len(), 0);
        assert_eq!(resp.routes[0].peer_address, "198.51.100.3");
        assert_eq!(resp.routes[1].peer_address, "198.51.100.1");
    }

    #[tokio::test]
    async fn list_fib_routes_rejects_bad_filters() {
        let (tx, _rx) = mpsc::channel(16);
        let svc = RibService::with_status_snapshots(
            tx,
            Arc::new(Vec::new),
            FibRouteSnapshotReader::default(),
        );

        let err = svc
            .list_fib_routes(Request::new(proto::ListFibRoutesRequest {
                prefix: "203.0.113.0".to_string(),
                prefix_length: 33,
                ..Default::default()
            }))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
        assert!(err.message().contains("prefix_length"));

        let err = svc
            .list_fib_routes(Request::new(proto::ListFibRoutesRequest {
                peer_address: "not-an-ip".to_string(),
                ..Default::default()
            }))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
        assert!(err.message().contains("peer_address"));

        let err = svc
            .list_fib_routes(Request::new(proto::ListFibRoutesRequest {
                state: 99,
                ..Default::default()
            }))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
        assert!(err.message().contains("invalid fib route state"));

        let err = svc
            .list_fib_routes(Request::new(proto::ListFibRoutesRequest {
                page_token: "1".to_string(),
                ..Default::default()
            }))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
        assert!(err.message().contains("page_size"));

        let err = svc
            .list_fib_routes(Request::new(proto::ListFibRoutesRequest {
                page_size: 1,
                page_token: "not-a-token".to_string(),
                ..Default::default()
            }))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
        assert!(err.message().contains("page_token"));

        let err = svc
            .list_fib_routes(Request::new(proto::ListFibRoutesRequest {
                page_size: 1,
                page_token: "1".to_string(),
                ..Default::default()
            }))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
        // A bare offset is not a signed token anymore.
        assert!(err.message().contains("invalid page_token"));
    }

    #[tokio::test]
    async fn explain_advertised_route_rejects_invalid_peer_address() {
        let svc = make_service();
        let req = Request::new(proto::ExplainAdvertisedRouteRequest {
            vrf: None,
            peer_address: "not-an-ip".to_string(),
            prefix: "203.0.113.0".to_string(),
            prefix_length: 24,
            rd: String::new(),
            labeled: false,
            source: None,
        });
        let err = svc.explain_advertised_route(req).await.unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
    }

    #[test]
    fn explain_advertised_route_errors_map_to_grpc_codes() {
        let not_found = explain_advertised_error_status(ExplainAdvertisedRouteError::NotFound(
            "source path ID 9 is unknown".to_string(),
        ));
        assert_eq!(not_found.code(), tonic::Code::NotFound);
        assert!(not_found.message().contains("path ID 9"));

        let precondition = explain_advertised_error_status(
            ExplainAdvertisedRouteError::FailedPrecondition("Add-Path send not active".to_string()),
        );
        assert_eq!(precondition.code(), tonic::Code::FailedPrecondition);
        // Load-bearing proof: swapping or collapsing either mapping makes this test red.
    }

    /// An Add-Path source selector names a scoped neighbor: the explained
    /// route's recorded scope must match it, and the response reports it.
    /// Red proof: dropping the scope comparison answers the eth1 request.
    #[tokio::test]
    async fn explain_advertised_route_source_scope_must_match_the_route() {
        let (tx, mut rx) = mpsc::channel(16);
        tokio::spawn(async move {
            while let Some(update) = rx.recv().await {
                let RibUpdate::ExplainAdvertisedRoute {
                    peer,
                    prefix,
                    source,
                    reply,
                    ..
                } = update
                else {
                    continue;
                };
                // Path ID 9 stops before selection, as an ORF gate does.
                let selected = source.filter(|source| source.path_id != 9);
                let _ = reply.send(Ok(ExplainAdvertisedRoute {
                    peer_scope: rustbgpd_rib::PeerScope::default(),
                    decision: ExplainDecision::Advertise,
                    peer,
                    prefix,
                    next_hop: None,
                    path_id: 1,
                    add_path_send_max: 1,
                    route_peer: selected.map(|source| source.peer),
                    route_path_id: selected.map(|source| source.path_id),
                    route_peer_interface: selected.map(|_| "eth0".into()),
                    route_type: None,
                    reasons: Vec::new(),
                    modifications: rustbgpd_policy::RouteModifications::default(),
                    orr_vantage: None,
                    orr_candidates: Vec::new(),
                    deny_validation: Vec::new(),
                    statements: Vec::new(),
                    gates: Vec::new(),
                    prefix_admission: None,
                    update_group_id: None,
                    already_advertised: false,
                    rd: None,
                    source,
                }));
            }
        });
        let svc = RibService::new(tx);
        let request_path = |source: &str, path_id: u32| {
            Request::new(proto::ExplainAdvertisedRouteRequest {
                peer_address: "192.0.2.1".to_string(),
                prefix: "203.0.113.0".to_string(),
                prefix_length: 24,
                source: Some(proto::RouteSourceIdentity {
                    peer_address: source.to_string(),
                    path_id,
                    peer_interface: String::new(),
                }),
                ..Default::default()
            })
        };
        let request = |source: &str| request_path(source, 7);

        let response = svc
            .explain_advertised_route(request("fe80::1%eth0"))
            .await
            .unwrap()
            .into_inner();
        let source = response.source.unwrap();
        assert_eq!(
            (source.peer_address.as_str(), source.peer_interface.as_str()),
            ("fe80::1", "eth0")
        );
        assert_eq!(response.route_peer_interface, "eth0");

        let error = svc
            .explain_advertised_route(request("fe80::1%eth1"))
            .await
            .unwrap_err();
        assert_eq!(error.code(), tonic::Code::NotFound, "{error}");
        let error = svc
            .explain_advertised_route(request("fe80::1"))
            .await
            .unwrap_err();
        assert_eq!(error.code(), tonic::Code::InvalidArgument, "{error}");

        // A ladder that stops before selection still echoes the source scope.
        let stopped = svc
            .explain_advertised_route(request_path("fe80::1%eth0", 9))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(stopped.route_peer_interface, "");
        assert_eq!(stopped.source.unwrap().peer_interface, "eth0");
    }

    #[derive(Clone, PartialEq, prost::Message)]
    struct LegacyExplainAdvertisedRouteResponse {
        #[prost(int32, tag = "1")]
        decision: i32,
        #[prost(string, tag = "2")]
        peer_address: String,
        #[prost(string, tag = "3")]
        prefix: String,
        #[prost(uint32, tag = "4")]
        prefix_length: u32,
    }

    #[test]
    fn advertised_explain_statement_field_is_additive_on_the_wire() {
        use prost::Message as _;

        let legacy = LegacyExplainAdvertisedRouteResponse {
            decision: proto::ExplainDecision::Deny as i32,
            peer_address: "192.0.2.1".to_string(),
            prefix: "203.0.113.0".to_string(),
            prefix_length: 24,
        };
        let new = proto::ExplainAdvertisedRouteResponse::decode(legacy.encode_to_vec().as_slice())
            .expect("old daemon response decodes on the new client");
        assert_eq!(new.decision, proto::ExplainDecision::Deny as i32);
        assert_eq!(new.peer_address, "192.0.2.1");
        assert_eq!(
            new.statements,
            Vec::<proto::ImportExplainStatementStep>::new()
        );

        let current = proto::ExplainAdvertisedRouteResponse {
            decision: proto::ExplainDecision::Deny as i32,
            peer_address: "192.0.2.1".to_string(),
            prefix: "203.0.113.0".to_string(),
            prefix_length: 24,
            statements: vec![proto::ImportExplainStatementStep {
                policy_index: 0,
                policy_name: "edge-out".to_string(),
                default_action: true,
                action: "deny".to_string(),
                unmatched_statements: vec![
                    "statement 0: rpki invalid does not match route rpki not_found".to_string(),
                ],
                unmatched_statements_omitted: 1,
                ..Default::default()
            }],
            ..Default::default()
        };
        let decoded_legacy =
            LegacyExplainAdvertisedRouteResponse::decode(current.encode_to_vec().as_slice())
                .expect("new daemon response decodes on an old client");
        assert_eq!(decoded_legacy.decision, proto::ExplainDecision::Deny as i32);
        assert_eq!(decoded_legacy.peer_address, "192.0.2.1");
        assert_eq!(decoded_legacy.prefix, "203.0.113.0");
        assert_eq!(decoded_legacy.prefix_length, 24);
    }

    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "one RPC round trip proves every export-explain field including source presence"
    )]
    async fn explain_advertised_route_round_trips() {
        let (tx, mut rx) = mpsc::channel(16);
        let svc = RibService::new(tx);
        let req = Request::new(proto::ExplainAdvertisedRouteRequest {
            vrf: None,
            peer_address: "192.0.2.1".to_string(),
            prefix: "203.0.113.0".to_string(),
            prefix_length: 24,
            rd: String::new(),
            labeled: false,
            source: Some(proto::RouteSourceIdentity {
                peer_address: "198.51.100.2".to_string(),
                path_id: 0,
                peer_interface: String::new(),
            }),
        });

        let call = tokio::spawn(async move { svc.explain_advertised_route(req).await });
        let update = rx.recv().await.unwrap();
        let reply = match update {
            RibUpdate::ExplainAdvertisedRoute {
                peer,
                prefix,
                rd,
                labeled,
                source,
                reply,
            } => {
                assert_eq!(
                    peer,
                    PeerId::from_addr("192.0.2.1".parse::<IpAddr>().unwrap())
                );
                assert_eq!(rd, None);
                assert!(!labeled);
                assert_eq!(
                    source,
                    Some(RouteSourceIdentity {
                        peer: PeerId::from_addr("198.51.100.2".parse().unwrap()),
                        path_id: 0,
                    })
                );
                assert_eq!(
                    prefix,
                    Prefix::V4(Ipv4Prefix::new("203.0.113.0".parse().unwrap(), 24))
                );
                reply
            }
            _ => panic!("unexpected update variant"),
        };
        let explanation = ExplainAdvertisedRoute {
            peer_scope: rustbgpd_rib::PeerScope::default(),
            decision: ExplainDecision::Advertise,
            peer: PeerId::from_addr("192.0.2.1".parse().unwrap()),
            prefix: Prefix::V4(Ipv4Prefix::new("203.0.113.0".parse().unwrap(), 24)),
            next_hop: Some("198.51.100.1".parse().unwrap()),
            path_id: 0,
            add_path_send_max: 2,
            route_peer: Some(PeerId::from_addr("198.51.100.2".parse().unwrap())),
            route_path_id: Some(0),
            route_peer_interface: None,
            route_type: Some(rustbgpd_policy::RouteType::External),
            reasons: vec![rustbgpd_rib::ExplainReason {
                code: "policy_permitted",
                message: "export policy permitted this route".to_string(),
            }],
            modifications: rustbgpd_policy::RouteModifications::default(),
            orr_vantage: Some("10.0.1.1".parse().unwrap()),
            orr_candidates: vec![
                rustbgpd_rib::OrrExplainCandidate {
                    peer: PeerId::from_addr("198.51.100.2".parse().unwrap()),
                    peer_interface: None,
                    path_id: 0,
                    next_hop: "198.51.100.1".parse().unwrap(),
                    cost: Some(12),
                    selected: true,
                },
                rustbgpd_rib::OrrExplainCandidate {
                    peer: PeerId::from_addr("198.51.100.3".parse().unwrap()),
                    peer_interface: None,
                    path_id: 0,
                    next_hop: "198.51.100.4".parse().unwrap(),
                    cost: None,
                    selected: false,
                },
            ],
            deny_validation: Vec::new(),
            statements: Vec::new(),
            gates: vec![rustbgpd_rib::ExportGateStep {
                gate: "export_policy",
                code: "policy_permitted",
                verdict: rustbgpd_rib::ExportGateVerdict::Pass,
                detail: "export policy permitted this route".to_string(),
            }],
            prefix_admission: None,
            update_group_id: Some(3),
            already_advertised: true,
            rd: None,
            source: Some(RouteSourceIdentity {
                peer: PeerId::from_addr("198.51.100.2".parse().unwrap()),
                path_id: 0,
            }),
        };
        let mut denied = explanation.clone();
        denied.decision = ExplainDecision::Deny;
        denied.deny_validation = vec!["rpki_invalid".to_string(), "aspa_unknown".to_string()];
        denied.gates[0].code = "policy_denied";
        denied.gates[0].verdict = rustbgpd_rib::ExportGateVerdict::Stop;
        assert_eq!(
            explain_to_proto(denied).deny_validation,
            ["rpki_invalid", "aspa_unknown"]
        );
        let mut permitted_with_codes = explanation.clone();
        permitted_with_codes.deny_validation = vec!["rpki_invalid".to_string()];
        assert_eq!(
            explain_to_proto(permitted_with_codes).deny_validation.len(),
            0
        );
        let mut with_statements = explanation.clone();
        with_statements.statements = vec![rustbgpd_policy::StatementAttribution {
            policy_index: 0,
            policy_name: Some("edge-out".to_string()),
            statement_index: None,
            action: rustbgpd_policy::PolicyAction::Permit,
            matched_conditions: Vec::new(),
            unmatched_statements: vec![
                "statement 0: rpki invalid does not match route rpki not_found".to_string(),
            ],
            unmatched_statements_omitted: 3,
            modifications: Vec::new(),
            term_name: None,
            term_traces: Vec::new(),
            term_traces_omitted: 2,
        }];
        let mapped = explain_to_proto(with_statements);
        assert_eq!(mapped.statements.len(), 1);
        assert_eq!(mapped.statements[0].policy_name, "edge-out");
        assert!(mapped.statements[0].default_action);
        assert_eq!(
            mapped.statements[0].unmatched_statements,
            ["statement 0: rpki invalid does not match route rpki not_found"]
        );
        assert_eq!(mapped.statements[0].unmatched_statements_omitted, 3);
        assert_eq!(mapped.statements[0].term_traces_omitted, 2);
        let mut with_admission = explanation.clone();
        with_admission.prefix_admission = Some(rustbgpd_rib::ExportGateStep {
            gate: "outbound_prefix_limit",
            code: "outbound_prefix_limit_reached",
            verdict: rustbgpd_rib::ExportGateVerdict::Stop,
            detail: "ipv4_unicast outbound prefix limit reached".to_string(),
        });
        let mapped = explain_to_proto(with_admission);
        assert_eq!(
            mapped.prefix_admission.unwrap().code,
            "outbound_prefix_limit_reached"
        );
        reply.send(Ok(explanation)).unwrap();

        let resp = call.await.unwrap().unwrap().into_inner();
        assert_eq!(resp.decision, proto::ExplainDecision::Advertise as i32);
        assert_eq!(resp.peer_address, "192.0.2.1");
        assert_eq!(resp.add_path_send_max, 2);
        assert_eq!(resp.route_peer_address, "198.51.100.2");
        assert_eq!(resp.route_type, "external");
        assert_eq!(resp.reasons.len(), 1);
        assert_eq!(resp.orr_vantage, "10.0.1.1");
        assert_eq!(resp.orr_candidates.len(), 2);
        assert_eq!(resp.orr_candidates[0].next_hop, "198.51.100.1");
        assert_eq!(resp.orr_candidates[0].cost, Some(12));
        assert!(resp.orr_candidates[0].selected);
        assert_eq!(resp.orr_candidates[1].peer_address, "198.51.100.3");
        assert_eq!(
            resp.orr_candidates[1].cost, None,
            "unreachable maps to absent"
        );
        assert!(!resp.orr_candidates[1].selected);
        assert_eq!(resp.gates.len(), 1);
        assert_eq!(resp.gates[0].gate, "export_policy");
        assert_eq!(resp.gates[0].code, "policy_permitted");
        assert_eq!(resp.deny_validation.len(), 0);
        assert_eq!(resp.gates[0].verdict, proto::ExportGateVerdict::Pass as i32);
        assert_eq!(resp.update_group_id, Some(3));
        assert!(resp.already_advertised);
        assert_eq!(resp.rd, "");
        assert_eq!(resp.source.as_ref().map(|source| source.path_id), Some(0));
        assert_eq!(
            resp.source
                .as_ref()
                .map(|source| source.peer_address.as_str()),
            Some("198.51.100.2")
        );
        // Load-bearing proof: replacing presence with path_id != 0 drops this
        // source at either API boundary and makes both assertions red.
    }

    #[test]
    fn format_numeric_ops_preserves_and_bit() {
        let rendered = format_numeric_ops(&[
            rustbgpd_wire::NumericMatch {
                end_of_list: false,
                and_bit: false,
                lt: false,
                gt: true,
                eq: true,
                value: 1024,
            },
            rustbgpd_wire::NumericMatch {
                end_of_list: true,
                and_bit: true,
                lt: true,
                gt: false,
                eq: true,
                value: 65535,
            },
        ]);
        assert_eq!(rendered, ">=1024 & <=65535");
    }

    #[test]
    fn format_bitmask_ops_preserves_and_bit_and_not() {
        let rendered = format_bitmask_ops(&[
            rustbgpd_wire::BitmaskMatch {
                end_of_list: false,
                and_bit: false,
                not_bit: false,
                match_bit: true,
                value: 0x0002,
            },
            rustbgpd_wire::BitmaskMatch {
                end_of_list: true,
                and_bit: true,
                not_bit: true,
                match_bit: false,
                value: 0x0004,
            },
        ]);
        assert_eq!(rendered, "0x0002/match & !0x0004/any");
    }

    #[test]
    fn prefix_contains_exact_match() {
        let container = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 8));
        assert!(prefix_contains(&container, &container));
    }

    #[test]
    fn prefix_contains_longer_match() {
        let container = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 8));
        let longer = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 1, 2, 0), 24));
        assert!(prefix_contains(&container, &longer));
    }

    #[test]
    fn prefix_contains_rejects_shorter() {
        let container = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 16));
        let shorter = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 8));
        assert!(!prefix_contains(&container, &shorter));
    }

    #[test]
    fn prefix_contains_rejects_different_network() {
        let container = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 8));
        let other = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(172, 16, 0, 0), 12));
        assert!(!prefix_contains(&container, &other));
    }

    #[test]
    fn prefix_contains_v4_v6_never_matches() {
        let v4 = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 8));
        let v6 = Prefix::V6(Ipv6Prefix::new("2001:db8::".parse().unwrap(), 32));
        assert!(!prefix_contains(&v4, &v6));
        assert!(!prefix_contains(&v6, &v4));
    }

    #[test]
    fn route_event_prefix_filter_accepts_matching_family() {
        let prefix = parse_route_event_prefix_filter("203.0.113.0", 24, Some(Afi::Ipv4)).unwrap();
        assert_eq!(
            prefix,
            Some(Prefix::V4(Ipv4Prefix::new(
                Ipv4Addr::new(203, 0, 113, 0),
                24
            )))
        );
    }

    #[test]
    fn route_event_prefix_filter_rejects_family_mismatch() {
        let err = parse_route_event_prefix_filter("2001:db8::", 64, Some(Afi::Ipv4)).unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
        assert!(err.message().contains("prefix family"));
    }

    #[test]
    fn route_event_prefix_filter_rejects_empty_prefix_with_length() {
        let err = parse_route_event_prefix_filter("", 24, None).unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
        assert!(err.message().contains("non-empty prefix"));
    }

    #[test]
    fn route_event_prefix_filter_rejects_ipv4_length_over_32() {
        let err = parse_route_event_prefix_filter("203.0.113.0", 33, None).unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
        assert!(err.message().contains("0-32 for IPv4"));
    }

    fn test_route(prefix: Prefix, attributes: Vec<PathAttribute>) -> Route {
        Route {
            prefix,
            next_hop: "10.0.0.1".parse().unwrap(),
            link_local_next_hop: None,
            next_hop_scope: None,
            peer: PeerId::from_addr("10.0.0.1".parse().unwrap()),
            attributes: AttrSet::new(attributes),
            received_at: rustbgpd_rib::route::ReceivedAt::now(),
            origin_type: rustbgpd_rib::RouteOrigin::Ebgp,
            peer_router_id: Ipv4Addr::UNSPECIFIED,
            is_stale: false,
            status: rustbgpd_rib::route::PathStatus::default(),
            path_id: 0,
            validation_state: rustbgpd_wire::RpkiValidation::NotFound,
            aspa_state: rustbgpd_wire::AspaValidation::Unknown,
            received_as_path: None,
            aspa_context: rustbgpd_rib::route::AspaContextId::DEFAULT,
        }
    }

    #[test]
    fn route_to_proto_serves_effective_local_pref_with_presence_marker() {
        let prefix = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 24));

        // No LOCAL_PREF attribute (the eBGP wire): the effective default
        // 100 is served, and the presence marker stays absent.
        let absent = route_to_proto(&test_route(prefix, vec![]), false);
        assert_eq!(absent.local_pref, 100);
        assert_eq!(absent.local_pref_attr, None);

        // Explicit LOCAL_PREF 0 (e.g. RFC 8326 demotion) must not be
        // conflated with the default.
        let zero = route_to_proto(
            &test_route(prefix, vec![PathAttribute::LocalPref(0)]),
            false,
        );
        assert_eq!(zero.local_pref, 0);
        assert_eq!(zero.local_pref_attr, Some(0));

        let explicit = route_to_proto(
            &test_route(prefix, vec![PathAttribute::LocalPref(200)]),
            false,
        );
        assert_eq!(explicit.local_pref, 200);
        assert_eq!(explicit.local_pref_attr, Some(200));
    }

    /// Only a local row under the reserved path ID comes from the configuration;
    /// a neighbor may use the same path ID.
    #[test]
    fn route_to_proto_marks_configured_routes() {
        let prefix = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(192, 0, 2, 0), 24));
        let mut route = test_route(prefix, vec![]);
        route.path_id = rustbgpd_rib::route::CONFIGURED_PATH_ID;
        assert!(!route_to_proto(&route, false).configured);
        route.peer = PeerId::LOCAL;
        route.origin_type = rustbgpd_rib::RouteOrigin::Local;
        assert!(route_to_proto(&route, false).configured);
        route.path_id = 0;
        assert!(!route_to_proto(&route, false).configured);
    }

    #[test]
    fn route_to_proto_carries_aggregator_and_atomic_aggregate() {
        let with = route_to_proto(
            &test_route(
                Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 24)),
                vec![
                    PathAttribute::AtomicAggregate,
                    PathAttribute::Aggregator(Aggregator {
                        asn: 64496,
                        router_id: Ipv4Addr::new(203, 0, 113, 1),
                        partial: false,
                    }),
                ],
            ),
            false,
        );
        assert_eq!(
            with.aggregator,
            Some(proto::RouteAggregator {
                asn: 64496,
                router_id: "203.0.113.1".to_string(),
            })
        );
        assert!(with.atomic_aggregate);

        let without = route_to_proto(
            &test_route(
                Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 1, 0), 24)),
                vec![],
            ),
            false,
        );
        assert_eq!(without.aggregator, None);
        assert!(!without.atomic_aggregate);
    }

    #[test]
    fn route_to_proto_projects_partial_transitive_values_like_canonical() {
        let prefix = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 2, 0), 24));
        let communities = vec![0x0001_0002];
        let extended = vec![rustbgpd_wire::ExtendedCommunity::new(0x0002_FDE8_0000_0064)];
        let large = vec![LargeCommunity::new(65_000, 1, 100)];
        let canonical = route_to_proto(
            &test_route(
                prefix,
                vec![
                    PathAttribute::Communities(communities.clone()),
                    PathAttribute::ExtendedCommunities(extended.clone()),
                    PathAttribute::LargeCommunities(large.clone()),
                ],
            ),
            false,
        );
        let partial = route_to_proto(
            &test_route(
                prefix,
                vec![
                    PathAttribute::CommunitiesPartial(communities),
                    PathAttribute::ExtendedCommunitiesPartial(extended),
                    PathAttribute::LargeCommunitiesPartial(large),
                ],
            ),
            false,
        );

        assert_eq!(partial, canonical);
        assert_eq!(partial.communities, [0x0001_0002]);
        assert_eq!(partial.extended_communities, [0x0002_FDE8_0000_0064]);
        assert_eq!(partial.large_communities, ["65000:1:100"]);
    }

    #[test]
    fn route_filters_exact_prefix() {
        let route = Route {
            prefix: Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 1, 0, 0), 24)),
            next_hop: "10.0.0.1".parse().unwrap(),
            link_local_next_hop: None,
            next_hop_scope: None,
            peer: PeerId::from_addr("10.0.0.1".parse().unwrap()),
            attributes: AttrSet::new(vec![]),
            received_at: rustbgpd_rib::route::ReceivedAt::now(),
            origin_type: rustbgpd_rib::RouteOrigin::Ebgp,
            peer_router_id: Ipv4Addr::UNSPECIFIED,
            is_stale: false,
            status: rustbgpd_rib::route::PathStatus::default(),
            path_id: 0,
            validation_state: rustbgpd_wire::RpkiValidation::NotFound,
            aspa_state: rustbgpd_wire::AspaValidation::Unknown,
            received_as_path: None,
            aspa_context: rustbgpd_rib::route::AspaContextId::DEFAULT,
        };

        let filters = RouteFilters {
            prefix: Some(Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 1, 0, 0), 24))),
            longer: false,
            origin_asn: 0,
            communities: vec![],
            large_community_filter_active: false,
            large_communities: vec![],
            rpki_validation: None,
            aspa_validation: None,
            as_path_contains: None,
        };
        assert!(filters.matches(&route));

        let wrong_prefix = RouteFilters {
            prefix: Some(Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 2, 0, 0), 24))),
            longer: false,
            origin_asn: 0,
            communities: vec![],
            large_community_filter_active: false,
            large_communities: vec![],
            rpki_validation: None,
            aspa_validation: None,
            as_path_contains: None,
        };
        assert!(!wrong_prefix.matches(&route));
    }

    #[test]
    fn route_filters_community_match() {
        let community_val = 65001u32 * 65536 + 100;
        let route = Route {
            prefix: Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 24)),
            next_hop: "10.0.0.1".parse().unwrap(),
            link_local_next_hop: None,
            next_hop_scope: None,
            peer: PeerId::from_addr("10.0.0.1".parse().unwrap()),
            attributes: AttrSet::new(vec![PathAttribute::Communities(vec![community_val])]),
            received_at: rustbgpd_rib::route::ReceivedAt::now(),
            origin_type: rustbgpd_rib::RouteOrigin::Ebgp,
            peer_router_id: Ipv4Addr::UNSPECIFIED,
            is_stale: false,
            status: rustbgpd_rib::route::PathStatus::default(),
            path_id: 0,
            validation_state: rustbgpd_wire::RpkiValidation::NotFound,
            aspa_state: rustbgpd_wire::AspaValidation::Unknown,
            received_as_path: None,
            aspa_context: rustbgpd_rib::route::AspaContextId::DEFAULT,
        };

        let filters = RouteFilters {
            prefix: None,
            longer: false,
            origin_asn: 0,
            communities: vec![community_val],
            large_community_filter_active: false,
            large_communities: vec![],
            rpki_validation: None,
            aspa_validation: None,
            as_path_contains: None,
        };
        assert!(filters.matches(&route));

        let wrong_community = RouteFilters {
            prefix: None,
            longer: false,
            origin_asn: 0,
            communities: vec![65002u32 * 65536 + 200],
            large_community_filter_active: false,
            large_communities: vec![],
            rpki_validation: None,
            aspa_validation: None,
            as_path_contains: None,
        };
        assert!(!wrong_community.matches(&route));
    }

    #[test]
    fn route_filters_canonicalize_repeated_community_terms() {
        let large = |global_admin, local_data1, local_data2| LargeCommunity {
            global_admin,
            local_data1,
            local_data2,
        };
        let request = proto::ListRoutesRequest {
            community_filter: vec![300, 100, 200, 100, 300],
            large_community_filter: vec![
                "65001:9:9".to_string(),
                "65001:1:1".to_string(),
                "65001:9:9".to_string(),
            ],
            ..list_routes_request()
        };
        let filters = RouteFilters::from_request(&request).unwrap();
        assert_eq!(filters.communities, vec![100, 200, 300]);
        assert_eq!(
            filters.large_communities,
            vec![large(65001, 1, 1), large(65001, 9, 9)]
        );

        let prefix = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 24));
        let both = test_route(
            prefix,
            vec![
                PathAttribute::Communities(vec![7, 300]),
                PathAttribute::LargeCommunities(vec![large(65001, 9, 9)]),
            ],
        );
        assert!(filters.matches(&both));
        let neither = test_route(
            prefix,
            vec![
                PathAttribute::Communities(vec![7]),
                PathAttribute::LargeCommunities(vec![large(65001, 9, 9)]),
            ],
        );
        assert!(!filters.matches(&neither));
    }

    #[test]
    fn route_filters_origin_asn() {
        let route = Route {
            prefix: Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 24)),
            next_hop: "10.0.0.1".parse().unwrap(),
            link_local_next_hop: None,
            next_hop_scope: None,
            peer: PeerId::from_addr("10.0.0.1".parse().unwrap()),
            attributes: AttrSet::new(vec![PathAttribute::AsPath(AsPath {
                segments: vec![AsPathSegment::AsSequence(vec![65001, 65002, 65003])],
            })]),
            received_at: rustbgpd_rib::route::ReceivedAt::now(),
            origin_type: rustbgpd_rib::RouteOrigin::Ebgp,
            peer_router_id: Ipv4Addr::UNSPECIFIED,
            is_stale: false,
            status: rustbgpd_rib::route::PathStatus::default(),
            path_id: 0,
            validation_state: rustbgpd_wire::RpkiValidation::NotFound,
            aspa_state: rustbgpd_wire::AspaValidation::Unknown,
            received_as_path: None,
            aspa_context: rustbgpd_rib::route::AspaContextId::DEFAULT,
        };

        let filters = RouteFilters {
            prefix: None,
            longer: false,
            origin_asn: 65003,
            communities: vec![],
            large_community_filter_active: false,
            large_communities: vec![],
            rpki_validation: None,
            aspa_validation: None,
            as_path_contains: None,
        };
        assert!(filters.matches(&route));

        let wrong_asn = RouteFilters {
            prefix: None,
            longer: false,
            origin_asn: 65001,
            communities: vec![],
            large_community_filter_active: false,
            large_communities: vec![],
            rpki_validation: None,
            aspa_validation: None,
            as_path_contains: None,
        };
        assert!(!wrong_asn.matches(&route));
    }

    #[test]
    fn route_filter_attr_summary_preserves_first_as_path_semantics() {
        let route = test_route(
            Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 24)),
            vec![
                PathAttribute::AsPath(AsPath { segments: vec![] }),
                PathAttribute::AsPath(AsPath {
                    segments: vec![AsPathSegment::AsSequence(vec![65001, 65002])],
                }),
            ],
        );

        let filters = RouteFilters {
            prefix: None,
            longer: false,
            origin_asn: 65002,
            communities: vec![],
            large_community_filter_active: false,
            large_communities: vec![],
            rpki_validation: None,
            aspa_validation: None,
            as_path_contains: None,
        };

        assert!(!filters.matches(&route));
    }

    #[test]
    fn route_filters_and_compose_verdicts_and_exact_path_membership() {
        let mut route = test_route(
            Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 24)),
            vec![
                PathAttribute::AsPath(AsPath {
                    segments: vec![
                        AsPathSegment::AsSequence(vec![64500, 64501]),
                        AsPathSegment::AsSet(vec![64510, 64511]),
                    ],
                }),
                PathAttribute::Communities(vec![42]),
            ],
        );
        route.validation_state = RpkiValidation::Invalid;
        route.aspa_state = AspaValidation::Valid;

        let request = proto::ListRoutesRequest {
            prefix_filter: "10.0.0.0".to_string(),
            prefix_filter_length: 24,
            community_filter: vec![42],
            rpki_validation: proto::RouteOriginValidation::Invalid as i32,
            aspa_validation: proto::RouteAspaValidation::Valid as i32,
            as_path_contains: Some(64510),
            ..list_routes_request()
        };
        assert!(
            RouteFilters::from_request(&request)
                .unwrap()
                .matches(&route)
        );

        for changed in [
            proto::ListRoutesRequest {
                rpki_validation: proto::RouteOriginValidation::Valid as i32,
                ..request.clone()
            },
            proto::ListRoutesRequest {
                aspa_validation: proto::RouteAspaValidation::Unknown as i32,
                ..request.clone()
            },
            proto::ListRoutesRequest {
                as_path_contains: Some(6451),
                ..request.clone()
            },
        ] {
            assert!(
                !RouteFilters::from_request(&changed)
                    .unwrap()
                    .matches(&route)
            );
        }

        let absent_path = test_route(route.prefix, vec![PathAttribute::Communities(vec![42])]);
        let path_only = proto::ListRoutesRequest {
            as_path_contains: Some(64510),
            ..list_routes_request()
        };
        assert!(
            !RouteFilters::from_request(&path_only)
                .unwrap()
                .matches(&absent_path)
        );
    }

    #[test]
    fn route_filters_match_every_recorded_verdict_and_reject_empty_path() {
        let prefix = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 24));

        for (filter, matching, nonmatching) in [
            (
                proto::RouteOriginValidation::Valid,
                RpkiValidation::Valid,
                RpkiValidation::Invalid,
            ),
            (
                proto::RouteOriginValidation::Invalid,
                RpkiValidation::Invalid,
                RpkiValidation::Valid,
            ),
            (
                proto::RouteOriginValidation::NotFound,
                RpkiValidation::NotFound,
                RpkiValidation::Valid,
            ),
        ] {
            let request = proto::ListRoutesRequest {
                rpki_validation: filter as i32,
                ..list_routes_request()
            };
            let filters = RouteFilters::from_request(&request).unwrap();
            let mut route = test_route(prefix, vec![]);
            route.validation_state = matching;
            assert!(filters.matches(&route), "{filter:?} must match");
            route.validation_state = nonmatching;
            assert!(!filters.matches(&route), "{filter:?} must be exact");
        }

        for (filter, matching, nonmatching) in [
            (
                proto::RouteAspaValidation::Valid,
                AspaValidation::Valid,
                AspaValidation::Invalid,
            ),
            (
                proto::RouteAspaValidation::Invalid,
                AspaValidation::Invalid,
                AspaValidation::Valid,
            ),
            (
                proto::RouteAspaValidation::Unknown,
                AspaValidation::Unknown,
                AspaValidation::Valid,
            ),
        ] {
            let request = proto::ListRoutesRequest {
                aspa_validation: filter as i32,
                ..list_routes_request()
            };
            let filters = RouteFilters::from_request(&request).unwrap();
            let mut route = test_route(prefix, vec![]);
            route.aspa_state = matching;
            assert!(filters.matches(&route), "{filter:?} must match");
            route.aspa_state = nonmatching;
            assert!(!filters.matches(&route), "{filter:?} must be exact");
        }

        let empty_path = test_route(
            prefix,
            vec![PathAttribute::AsPath(AsPath { segments: vec![] })],
        );
        let filters = RouteFilters::from_request(&proto::ListRoutesRequest {
            as_path_contains: Some(64500),
            ..list_routes_request()
        })
        .unwrap();
        assert!(!filters.matches(&empty_path));
    }

    #[test]
    fn route_filters_large_community_match_preserves_no_match_for_invalid_values() {
        let route = test_route(
            Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 24)),
            vec![PathAttribute::LargeCommunities(vec![LargeCommunity::new(
                65001, 100, 200,
            )])],
        );

        let req = proto::ListRoutesRequest {
            large_community_filter: vec!["65001:100:200".to_string()],
            ..list_routes_request()
        };
        let filters = RouteFilters::from_request(&req).unwrap();
        assert!(filters.matches(&route));

        let noncanonical = proto::ListRoutesRequest {
            large_community_filter: vec!["065001:100:200".to_string()],
            ..list_routes_request()
        };
        let filters = RouteFilters::from_request(&noncanonical).unwrap();
        assert!(!filters.matches(&route));

        let invalid = proto::ListRoutesRequest {
            large_community_filter: vec!["not-a-large-community".to_string()],
            ..list_routes_request()
        };
        let filters = RouteFilters::from_request(&invalid).unwrap();
        assert!(!filters.matches(&route));
    }

    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "one shared actor fixture compares complete API pages and mutation invalidation"
    )]
    async fn typed_route_api_pages_equal_full_scan_rows_totals_tokens_and_invalidation() {
        let (tx, rx) = mpsc::channel(32);
        let (query_tx, query_rx) = mpsc::channel(1);
        let manager = rustbgpd_rib::RibManager::new(
            rx,
            query_rx,
            None,
            None,
            rustbgpd_telemetry::BgpMetrics::new(),
        );
        let actor = tokio::spawn(manager.run());
        let (scan_tx, mut scan_rx) = mpsc::channel(4);
        let forward = tx.clone();
        // The same production handler and table, with trusted metadata removed.
        let proxy = tokio::spawn(async move {
            while let Some(mut update) = scan_rx.recv().await {
                if let RibUpdate::QueryRoutesPage {
                    filter: Some(filter),
                    ..
                } = &mut update
                {
                    let typed = std::mem::replace(filter, Box::new(|_| false));
                    *filter = Box::new(move |route| typed(route));
                }
                forward.send(update).await.unwrap();
            }
        });
        let peers = ["typed-api-a", "typed-api-b"].map(|interface| {
            PeerId::allocate(rustbgpd_rib::PeerEndpoint::new(
                "fe80::1".parse().unwrap(),
                Some(interface),
                None,
            ))
        });
        let roster = crate::import_roster::test_support::publisher(
            peers
                .into_iter()
                .zip(["typed-api-a", "typed-api-b"])
                .map(|(peer, interface)| crate::import_roster::ImportRosterPeer {
                    key: PeerKey::new(peer.addr(), Some(interface.to_string()), None),
                    session_id: 0,
                    publication: tokio::sync::watch::channel(None).1,
                    rib_peer: rustbgpd_transport::RibPeerSlot::assigned(peer),
                })
                .collect(),
            Vec::new(),
        );
        let (peer_manager, mut peer_commands) = mpsc::channel(4);
        let known_peer_commands = tokio::spawn(async move {
            while let Some(crate::peer_types::PeerManagerCommand::HasPeerAddress {
                reply, ..
            }) = peer_commands.recv().await
            {
                let _ = reply.send(true);
            }
        });
        let known = KnownPeerQueries {
            peer_manager,
            operator_lane: None,
            rib: tx.clone(),
            daemon_gate: crate::health_probe::DaemonGate::new(),
            roster: Some(roster.reader()),
        };
        let typed = RibService::new(tx.clone()).with_known_peer_queries(known.clone());
        let scanned = RibService::new(scan_tx).with_known_peer_queries(known);
        let mut receivers = Vec::new();
        for (index, peer) in peers.into_iter().enumerate() {
            let (outbound_tx, receiver) = mpsc::channel(64);
            receivers.push(receiver);
            tx.send(RibUpdate::SetPeerExportEncoder {
                peer,
                session_id: 0,
                encoder: Arc::new(AcceptAllExportEncoder),
            })
            .await
            .unwrap();
            tx.send(RibUpdate::PeerUp {
                supersedes: None,
                peer,
                session_id: 0,
                peer_asn: 65001,
                peer_router_id: Ipv4Addr::new(192, 0, 2, 1 + u8::try_from(index).unwrap()),
                outbound_tx,
                export_policy: None,
                sendable_families: vec![
                    (Afi::Ipv4, rustbgpd_wire::Safi::Unicast),
                    (Afi::Ipv6, rustbgpd_wire::Safi::Unicast),
                ],
                is_ebgp: false,
                route_reflector_client: true,
                sole_neighbor: false,
                orr_vantage: None,
                per_client_best: false,
                interpret_rfc1997: true,
                add_path_send_families: vec![],
                negotiated_orf_recv: vec![],
                negotiated_llgr_families: vec![],
            })
            .await
            .unwrap();
            let mut announced = Vec::new();
            for prefix in [
                Prefix::V4(Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0)),
                Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 1), 32)),
                Prefix::V6(Ipv6Prefix::new(std::net::Ipv6Addr::UNSPECIFIED, 0)),
                Prefix::V6(Ipv6Prefix::new("2001:db8::1".parse().unwrap(), 128)),
            ] {
                for path_id in [0, 7] {
                    let mut route = test_route(prefix, vec![PathAttribute::Communities(vec![42])]);
                    route.peer = peer;
                    route.aspa_context = rustbgpd_rib::route::AspaContextId::intern_scoped(
                        rustbgpd_wire::AspaValidationContext::default(),
                        peer.interface().as_deref(),
                    );
                    route.path_id = path_id;
                    announced.push(route);
                }
            }
            tx.send(RibUpdate::RoutesReceived {
                peer,
                session_id: 0,
                announced,
                withdrawn: vec![],
                flowspec_announced: vec![],
                flowspec_withdrawn: vec![],
                evpn_announced: vec![],
                evpn_withdrawn: vec![],
                validated_with: None,
            })
            .await
            .unwrap();
        }
        let (reply, ready) = tokio::sync::oneshot::channel();
        tx.send(RibUpdate::QueryLocRibCount { reply })
            .await
            .unwrap();
        assert_eq!(ready.await.unwrap(), 4);
        for (addr, length, total) in [
            ("10.0.0.1", 32, 1),
            ("192.0.2.255", 32, 0),
            ("2001:db8::1", 128, 1),
            ("2001:db8::2", 128, 0),
        ] {
            ROUTE_FILTER_VISITS.set(0);
            let page = typed
                .list_best_routes(Request::new(proto::ListRoutesRequest {
                    prefix_filter: addr.to_string(),
                    prefix_filter_length: length,
                    longer_prefixes: true,
                    community_filter: vec![42],
                    ..list_routes_request()
                }))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(page.total_count, total);
            assert_eq!(ROUTE_FILTER_VISITS.get() as u64, total, "{addr}");
        }
        for best in [false, true] {
            for (prefix, length, afi_safi, longer) in [
                ("0.0.0.0", 0, 0, false),
                ("::", 0, 0, false),
                ("192.0.2.255", 32, 0, false),
                ("10.0.0.1", 32, 0, true),
                ("2001:db8::1", 128, 0, true),
                (
                    "0.0.0.0",
                    0,
                    proto::AddressFamily::Ipv6Unicast as i32,
                    false,
                ),
                ("", 0, proto::AddressFamily::Ipv4Unicast as i32, false),
                ("", 0, proto::AddressFamily::Ipv6Unicast as i32, false),
                ("0.0.0.0", 0, 0, true),
            ] {
                let mut request = proto::ListRoutesRequest {
                    prefix_filter: prefix.to_string(),
                    prefix_filter_length: length,
                    afi_safi,
                    longer_prefixes: longer,
                    page_size: 1,
                    ..list_routes_request()
                };
                loop {
                    let actual = if best {
                        typed.list_best_routes(Request::new(request.clone())).await
                    } else {
                        typed
                            .list_received_routes(Request::new(request.clone()))
                            .await
                    }
                    .unwrap()
                    .into_inner();
                    let expected = if best {
                        scanned
                            .list_best_routes(Request::new(request.clone()))
                            .await
                    } else {
                        scanned
                            .list_received_routes(Request::new(request.clone()))
                            .await
                    }
                    .unwrap()
                    .into_inner();
                    assert_eq!(
                        actual, expected,
                        "prefix {prefix}, family {afi_safi}, best {best}"
                    );
                    if actual.next_page_token.is_empty() {
                        break;
                    }
                    request.page_token = actual.next_page_token;
                }
            }
        }
        let mut advertised_rows = 0;
        for (prefix, length, afi_safi, longer) in [
            ("0.0.0.0", 0, 0, false),
            ("::", 0, 0, false),
            ("192.0.2.255", 32, 0, false),
            ("10.0.0.1", 32, 0, true),
            ("2001:db8::1", 128, 0, true),
            (
                "0.0.0.0",
                0,
                proto::AddressFamily::Ipv6Unicast as i32,
                false,
            ),
            ("", 0, proto::AddressFamily::Ipv4Unicast as i32, false),
            ("", 0, proto::AddressFamily::Ipv6Unicast as i32, false),
            ("0.0.0.0", 0, 0, true),
        ] {
            let mut request = proto::ListRoutesRequest {
                neighbor_address: "fe80::1%typed-api-b".to_string(),
                prefix_filter: prefix.to_string(),
                prefix_filter_length: length,
                afi_safi,
                longer_prefixes: longer,
                page_size: 1,
                ..list_routes_request()
            };
            loop {
                let actual = typed
                    .list_advertised_routes(Request::new(request.clone()))
                    .await
                    .unwrap()
                    .into_inner();
                let expected = scanned
                    .list_advertised_routes(Request::new(request.clone()))
                    .await
                    .unwrap()
                    .into_inner();
                assert_eq!(
                    actual, expected,
                    "advertised prefix {prefix}, family {afi_safi}, longer {longer}"
                );
                advertised_rows = advertised_rows.max(actual.total_count);
                if actual.next_page_token.is_empty() {
                    break;
                }
                request.page_token = actual.next_page_token;
            }
        }
        assert!(
            advertised_rows > 0,
            "advertised differential scope was empty"
        );
        // Scope-bound continuations retain Add-Path identities and reject mutation.
        let mut request = proto::ListRoutesRequest {
            neighbor_address: "fe80::1%typed-api-a".to_string(),
            prefix_filter: "0.0.0.0".to_string(),
            prefix_filter_length: 0,
            page_size: 1,
            ..list_routes_request()
        };
        let first = typed
            .list_received_routes(Request::new(request.clone()))
            .await
            .unwrap()
            .into_inner();
        let reference = scanned
            .list_received_routes(Request::new(request.clone()))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(first, reference);
        assert_eq!(first.total_count, 2);
        assert_ne!(first.next_page_token, "");
        request.page_token = first.next_page_token;
        tx.send(RibUpdate::RoutesReceived {
            peer: peers[0],
            session_id: 0,
            announced: vec![],
            withdrawn: vec![(Prefix::V4(Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0)), 7)],
            flowspec_announced: vec![],
            flowspec_withdrawn: vec![],
            evpn_announced: vec![],
            evpn_withdrawn: vec![],
            validated_with: None,
        })
        .await
        .unwrap();
        for service in [&typed, &scanned] {
            assert_eq!(
                service
                    .list_received_routes(Request::new(request.clone()))
                    .await
                    .unwrap_err()
                    .code(),
                tonic::Code::Aborted
            );
        }
        drop(typed);
        drop(scanned);
        proxy.await.unwrap();
        known_peer_commands.await.unwrap();
        drop(tx);
        drop(query_tx);
        actor.await.unwrap();
        for peer in peers {
            assert!(peer.release());
        }
    }

    #[tokio::test]
    async fn route_views_keep_typed_prefix_plan_for_the_rib_actor() {
        use rustbgpd_rib::{RouteQueryPlanKind, route_query_plan_kind};
        for view in ["received", "best", "advertised"] {
            let (tx, mut rx) = mpsc::channel(1);
            let service = RibService::new(tx);
            let actor = tokio::spawn(async move {
                let Some(RibUpdate::QueryRoutesPage {
                    filter,
                    reply,
                    scope,
                    ..
                }) = rx.recv().await
                else {
                    panic!("expected paged route query");
                };
                let filter = filter.expect("typed prefix query must carry its filter");
                assert_eq!(
                    route_query_plan_kind(&filter),
                    Some(RouteQueryPlanKind::Prefix),
                    "{view}: exact-prefix request lost its typed plan"
                );
                reply
                    .send(Ok(RoutePage {
                        releasing: [false; 2],
                        peer_scope: rustbgpd_rib::PeerScope::default(),
                        routes: vec![],
                        total: 0,
                        has_more: false,
                        version: RoutePageVersion {
                            epoch: 1,
                            generation: 1,
                        },
                        injection: Vec::new(),
                    }))
                    .unwrap();
                scope
            });
            let mut request = proto::ListRoutesRequest {
                prefix_filter: "10.0.0.0".to_string(),
                prefix_filter_length: 24,
                page_size: 1,
                ..list_routes_request()
            };
            let response = match view {
                "received" => service
                    .list_received_routes(Request::new(request))
                    .await
                    .unwrap(),
                "best" => service
                    .list_best_routes(Request::new(request))
                    .await
                    .unwrap(),
                "advertised" => {
                    request.neighbor_address = "192.0.2.9".to_string();
                    service
                        .list_advertised_routes(Request::new(request))
                        .await
                        .unwrap()
                }
                _ => unreachable!(),
            };
            assert_eq!(response.into_inner().routes.len(), 0);
            let scope = actor.await.unwrap();
            assert_eq!(
                matches!(scope, RouteQueryScope::Advertised { .. }),
                view == "advertised"
            );
        }
    }

    #[test]
    fn route_page_token_round_trips() {
        let version = RoutePageVersion {
            epoch: 0x0123_4567_89ab_cdef,
            generation: 42,
        };
        let query_identity = route_page_identity(&list_routes_request());
        for key in [
            (
                Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 24)),
                PageSource::of(PeerId::from_addr("192.0.2.1".parse().unwrap())),
                0u32,
            ),
            (
                Prefix::V6(Ipv6Prefix::new("2001:db8::".parse().unwrap(), 32)),
                PageSource::of(PeerId::from_addr("2001:db8::1".parse().unwrap())),
                7u32,
            ),
        ] {
            for scope in [
                RouteQueryScope::Received { peer: None },
                RouteQueryScope::Received {
                    peer: Some(PeerId::from_addr("2001:db8::5".parse().unwrap())),
                },
                RouteQueryScope::Best,
                RouteQueryScope::Advertised {
                    peer: PeerId::from_addr("192.0.2.9".parse().unwrap()),
                },
            ] {
                let token = encode_route_page_token(scope, &query_identity, &key, version, 37);
                assert_eq!(
                    decode_route_page_token(&token).unwrap(),
                    RoutePageCursor {
                        scope,
                        query_identity: query_identity.clone(),
                        after: key,
                        version,
                        total: 37,
                    }
                );
            }
        }
    }

    fn encode_test_route_page_token(query_identity: &str, total: u64) -> String {
        encode_route_page_token(
            RouteQueryScope::Best,
            query_identity,
            &(
                Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 24)),
                PageSource::of(PeerId::from_addr("192.0.2.1".parse().unwrap())),
                0,
            ),
            RoutePageVersion {
                epoch: 1,
                generation: 2,
            },
            total,
        )
    }

    /// Load-bearing response proof: removing `page_version` from
    /// A row's lease comes from the owner and generation the RIB captured
    /// with the page, and its remaining time is measured against exactly
    /// that pair: once the owner holds another generation, the captured one
    /// reports 0 rather than the newer generation's remaining time.
    ///
    /// Break-to-red: looking the key's lease up again when the response is
    /// built reports the current generation instead of the captured one.
    #[tokio::test(start_paused = true)]
    async fn route_rows_report_the_lease_captured_with_the_page() {
        let leases = rustbgpd_rib::injection_lease::InjectionLeases::new();
        let captured = leases.admit("ctl", 30).unwrap();
        let mut route = test_route(
            Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 7), 32)),
            Vec::new(),
        );
        route.peer = PeerId::LOCAL;
        let page = RoutePage {
            routes: vec![route.clone(), route],
            total: 2,
            injection: vec![Some(captured.clone()), None],
            ..RoutePage::default()
        };
        let render = |leases| {
            route_page_to_response(
                &page,
                RouteQueryScope::Best,
                &route_page_identity(&list_routes_request()),
                true,
                Some(leases),
                false,
            )
            .routes
        };
        let rows = render(&leases);
        assert_eq!(rows[0].injection_owner, "ctl");
        assert_eq!(
            rows[0].lease_generation,
            Some(proto::LeaseGeneration {
                incarnation: captured.generation.incarnation,
                sequence: captured.generation.sequence,
            })
        );
        assert_eq!(rows[0].lease_remaining_ms, Some(30_000));
        assert_eq!(rows[1].injection_owner, "");
        assert_eq!(rows[1].lease_generation, None);
        assert_eq!(rows[1].lease_remaining_ms, None);

        // The owner's generation dies and a newer one starts after the
        // snapshot: the captured row still names its own generation, now dead.
        tokio::time::advance(std::time::Duration::from_secs(30)).await;
        let newer = leases.admit("ctl", 60).unwrap();
        assert_ne!(newer.generation, captured.generation);
        let rows = render(&leases);
        assert_eq!(rows[0].injection_owner, "ctl");
        assert_eq!(
            rows[0].lease_generation.map(|g| g.sequence),
            Some(captured.generation.sequence)
        );
        assert_eq!(rows[0].lease_remaining_ms, Some(0));
    }

    /// A leased unicast route reads its lease back on `ListBestRoutes`; the
    /// advertised route page and both explain views leave all three lease
    /// fields unset.
    ///
    /// Break-to-red: applying a captured tag to advertised or explain rows,
    /// or failing to pass the lease table to `ListBestRoutes`, names a wrong
    /// owner or drops the generation on the best row.
    #[tokio::test(start_paused = true)]
    #[expect(
        clippy::too_many_lines,
        reason = "one leased route read through best, advertised, explain and lookup views"
    )]
    async fn lease_read_back_covers_best_and_skips_advertised_and_explain_views() {
        let (tx, rx) = mpsc::channel(64);
        let manager = rustbgpd_rib::RibManager::new(
            rx,
            mpsc::channel(1).1,
            None,
            None,
            rustbgpd_telemetry::BgpMetrics::new(),
        );
        let leases = manager.injection_leases();
        let actor = tokio::spawn(manager.run());
        let svc = RibService::new(tx.clone()).with_injection_leases(Arc::clone(&leases));
        let peer = PeerId::from_addr("192.0.2.2".parse().unwrap());
        let (outbound_tx, _outbound_rx) = mpsc::channel(16);
        tx.send(RibUpdate::SetPeerExportEncoder {
            peer,
            session_id: 0,
            encoder: Arc::new(AcceptAllExportEncoder),
        })
        .await
        .unwrap();
        tx.send(RibUpdate::PeerUp {
            supersedes: None,
            peer,
            session_id: 0,
            peer_asn: 65001,
            peer_router_id: Ipv4Addr::new(192, 0, 2, 2),
            outbound_tx,
            export_policy: None,
            sendable_families: vec![(Afi::Ipv4, rustbgpd_wire::Safi::Unicast)],
            is_ebgp: true,
            route_reflector_client: false,
            sole_neighbor: false,
            orr_vantage: None,
            per_client_best: false,
            interpret_rfc1997: true,
            add_path_send_families: vec![],
            negotiated_orf_recv: vec![],
            negotiated_llgr_families: vec![],
        })
        .await
        .unwrap();

        let prefix = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 7), 32));
        let mut route = test_route(
            prefix,
            vec![
                PathAttribute::Origin(rustbgpd_wire::Origin::Igp),
                PathAttribute::AsPath(AsPath { segments: vec![] }),
                PathAttribute::NextHop(Ipv4Addr::UNSPECIFIED),
            ],
        );
        route.peer = PeerId::LOCAL;
        route.next_hop = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
        route.origin_type = rustbgpd_rib::RouteOrigin::Local;
        route.peer_router_id = Ipv4Addr::UNSPECIFIED;
        let (reply, injected) = tokio::sync::oneshot::channel();
        tx.send(RibUpdate::InjectLeasedRoute {
            route,
            owner: "ctl".to_string(),
            lease_seconds: 30,
            reply,
        })
        .await
        .unwrap();
        let (outcome, generation) = injected.await.unwrap().unwrap();
        assert_eq!(outcome, rustbgpd_rib::update::InjectOutcome::Created);

        let assert_no_lease = |route: &proto::Route| {
            assert_eq!(route.injection_owner, "");
            assert_eq!(route.lease_generation, None);
            assert_eq!(route.lease_remaining_ms, None);
        };
        let filter = || proto::ListRoutesRequest {
            prefix_filter: "198.51.100.7".to_string(),
            prefix_filter_length: 32,
            ..list_routes_request()
        };

        let best = svc
            .list_best_routes(Request::new(filter()))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(best.routes.len(), 1);
        let row = &best.routes[0];
        assert_eq!(row.injection_owner, "ctl");
        assert_eq!(
            row.lease_generation,
            Some(proto::LeaseGeneration {
                incarnation: generation.incarnation,
                sequence: generation.sequence,
            })
        );
        assert!(
            row.lease_remaining_ms
                .is_some_and(|ms| ms > 0 && ms <= 30_000)
        );

        let advertised = svc
            .list_advertised_routes(Request::new(proto::ListRoutesRequest {
                neighbor_address: "192.0.2.2".to_string(),
                ..filter()
            }))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(advertised.routes.len(), 1);
        assert_no_lease(&advertised.routes[0]);

        let explained = svc
            .explain_best_path(Request::new(proto::ExplainBestPathRequest {
                vrf: None,
                prefix: "198.51.100.7".to_string(),
                prefix_length: 32,
                peer_address: String::new(),
                rd: String::new(),
            }))
            .await
            .unwrap()
            .into_inner();
        assert_no_lease(explained.best_route.as_ref().expect("best route"));
        for candidate in explained
            .candidates
            .iter()
            .filter_map(|candidate| candidate.route.as_ref())
        {
            assert_no_lease(candidate);
        }

        let looked_up = svc
            .lookup_best_path(Request::new(proto::LookupBestPathRequest {
                vrf: None,
                prefix: "198.51.100.7".to_string(),
                prefix_length: 32,
            }))
            .await
            .unwrap()
            .into_inner();
        assert_no_lease(looked_up.best_route.as_ref().expect("best route"));

        drop(svc);
        drop(tx);
        actor.await.unwrap();
    }

    /// `route_page_to_response` makes this empty terminal-page assertion red.
    #[test]
    fn empty_terminal_route_page_exposes_process_local_version() {
        use prost::Message;

        let version = RoutePageVersion {
            epoch: 0x0123_4567_89ab_cdef,
            generation: 42,
        };
        let response = route_page_to_response(
            &RoutePage {
                releasing: [false; 2],
                peer_scope: rustbgpd_rib::PeerScope::default(),
                routes: Vec::new(),
                total: 0,
                has_more: false,
                version,
                injection: Vec::new(),
            },
            RouteQueryScope::Best,
            &route_page_identity(&list_routes_request()),
            true,
            None,
            false,
        );

        assert_eq!(response.routes.len(), 0);
        assert_eq!(response.next_page_token.len(), 0);
        assert_eq!(response.total_count, 0);
        assert_eq!(
            response.page_version,
            Some(proto::RoutePageVersion {
                epoch: version.epoch,
                generation: version.generation,
            })
        );

        let decoded = proto::ListRoutesResponse::decode(response.encode_to_vec().as_slice())
            .expect("route-page response round trip");
        assert_eq!(
            decoded.selection_release,
            Some(proto::SelectionReleaseState::default())
        );
        let legacy = proto::ListRoutesResponse {
            selection_release: None,
            ..response
        };
        let decoded_legacy =
            proto::ListRoutesResponse::decode(legacy.encode_to_vec().as_slice()).unwrap();
        assert!(decoded_legacy.selection_release.is_none());
        assert_eq!(
            decoded.page_version,
            Some(proto::RoutePageVersion {
                epoch: version.epoch,
                generation: version.generation,
            })
        );
    }

    #[test]
    fn route_page_token_rejects_garbage() {
        let mut tokens = vec![
            String::new(),
            "5".to_string(),
            "not-a-token".to_string(),
            "10.0.0.0/24|192.0.2.1".to_string(),
            "a|b|c|d".to_string(),
        ];
        for identity in ["a".repeat(63), "A".repeat(64)] {
            tokens.push(encode_test_route_page_token(&identity, 3));
        }
        for token in tokens {
            let err = decode_route_page_token(&token).unwrap_err();
            assert_eq!(err.code(), tonic::Code::InvalidArgument);
        }
    }

    #[test]
    fn route_page_token_rejects_altered_total() {
        let identity = route_page_identity(&list_routes_request());
        let token = encode_test_route_page_token(&identity, 37);
        let mut fields: Vec<_> = token.split('|').collect();
        assert_eq!(fields[3], "37");
        fields[3] = "38";
        let error = decode_route_page_token(&fields.join("|")).unwrap_err();
        assert_eq!(error.code(), tonic::Code::InvalidArgument);
    }

    #[test]
    fn route_page_token_binds_canonical_filter_semantics() {
        let scope = RouteQueryScope::Best;
        let key = (
            Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 24)),
            PageSource::of(PeerId::from_addr("192.0.2.1".parse().unwrap())),
            7,
        );
        let version = RoutePageVersion {
            epoch: 11,
            generation: 13,
        };
        let base = proto::ListRoutesRequest {
            afi_safi: proto::AddressFamily::Ipv4Unicast as i32,
            page_size: 1,
            prefix_filter: "10.0.0.1".to_string(),
            prefix_filter_length: 24,
            longer_prefixes: true,
            origin_asn: 65001,
            community_filter: vec![20, 10, 20],
            large_community_filter: vec![
                "65001:2:3".to_string(),
                "65001:1:2".to_string(),
                "65001:2:3".to_string(),
                "not-a-large-community".to_string(),
            ],
            ..list_routes_request()
        };
        let base_identity = route_page_identity(&base);
        assert_eq!(base_identity.len(), 64);
        let token = encode_route_page_token(scope, &base_identity, &key, version, 19);

        // Host bits, OR-filter ordering/duplicates, invalid large-community
        // spellings, and page size do not change the query's semantics.
        let equivalent = proto::ListRoutesRequest {
            page_size: 999,
            prefix_filter: "10.0.0.254".to_string(),
            community_filter: vec![10, 20],
            large_community_filter: vec![
                "another-invalid-value".to_string(),
                "65001:1:2".to_string(),
                "65001:2:3".to_string(),
            ],
            page_token: token.clone(),
            ..base.clone()
        };
        let equivalent_identity = route_page_identity(&equivalent);
        assert_eq!(equivalent_identity, base_identity);
        assert_eq!(
            parse_route_page_params(&equivalent, scope, &equivalent_identity).unwrap(),
            ((Some(key), Some(version), Some(19)), 999)
        );

        let mut changed_requests = Vec::new();
        let mut changed = base.clone();
        changed.afi_safi = proto::AddressFamily::Ipv6Unicast as i32;
        changed_requests.push(changed);
        let mut changed = base.clone();
        changed.prefix_filter = "10.0.1.1".to_string();
        changed_requests.push(changed);
        let mut changed = base.clone();
        changed.longer_prefixes = false;
        changed_requests.push(changed);
        let mut changed = base.clone();
        changed.origin_asn = 65002;
        changed_requests.push(changed);
        let mut changed = base.clone();
        changed.community_filter = vec![10, 21];
        changed_requests.push(changed);
        let mut changed = base.clone();
        changed.large_community_filter = vec!["65001:1:2".to_string(), "65001:9:9".to_string()];
        changed_requests.push(changed);
        let mut changed = base.clone();
        changed.large_community_filter.clear();
        changed_requests.push(changed);
        let mut changed = base.clone();
        changed.rpki_validation = proto::RouteOriginValidation::NotFound as i32;
        changed_requests.push(changed);
        let mut changed = base.clone();
        changed.aspa_validation = proto::RouteAspaValidation::Unknown as i32;
        changed_requests.push(changed);
        let mut changed = base.clone();
        changed.as_path_contains = Some(65001);
        changed_requests.push(changed);

        for mut changed in changed_requests {
            let changed_identity = route_page_identity(&changed);
            assert_ne!(changed_identity, base_identity);
            changed.page_token = token.clone();
            let error = parse_route_page_params(&changed, scope, &changed_identity).unwrap_err();
            assert_eq!(error.code(), tonic::Code::InvalidArgument);
            assert!(error.message().contains("different route filters"));
        }
    }

    #[test]
    fn route_page_filter_identity_tracks_match_none_and_ignored_fields() {
        let invalid_a = proto::ListRoutesRequest {
            large_community_filter: vec!["invalid-a".to_string()],
            ..list_routes_request()
        };
        let invalid_b = proto::ListRoutesRequest {
            large_community_filter: vec!["invalid-b".to_string(), "invalid-c".to_string()],
            ..list_routes_request()
        };
        assert_eq!(
            route_page_identity(&invalid_a),
            route_page_identity(&invalid_b),
            "all invalid non-empty large-community filters have match-none semantics"
        );
        assert_ne!(
            route_page_identity(&invalid_a),
            route_page_identity(&list_routes_request()),
            "match-none must remain distinct from no large-community filter"
        );

        let longer_without_prefix = proto::ListRoutesRequest {
            longer_prefixes: true,
            ..list_routes_request()
        };
        assert_eq!(
            route_page_identity(&longer_without_prefix),
            route_page_identity(&list_routes_request()),
            "longer_prefixes is semantically ignored without prefix_filter"
        );
    }

    #[test]
    fn route_page_token_rejects_cross_scope_reuse() {
        let key = (
            Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 24)),
            PageSource::of(PeerId::from_addr("192.0.2.1".parse().unwrap())),
            0,
        );
        let mut request = list_routes_request();
        let query_identity = route_page_identity(&request);
        request.page_token = encode_route_page_token(
            RouteQueryScope::Best,
            &query_identity,
            &key,
            RoutePageVersion {
                epoch: 1,
                generation: 2,
            },
            0,
        );
        let error = parse_route_page_params(
            &request,
            RouteQueryScope::Received { peer: None },
            &query_identity,
        )
        .unwrap_err();
        assert_eq!(error.code(), tonic::Code::InvalidArgument);
        assert!(error.message().contains("different route scope"));
    }

    #[tokio::test]
    async fn empty_terminal_unicast_pages_mark_only_requested_releasing_families() {
        use proto::AddressFamily::{Ipv4Unicast, Ipv6Unicast, Unspecified};

        let (tx, mut rx) = mpsc::channel(1);
        let service = RibService::new(tx);
        for (family, prefix, expected) in [
            (
                Unspecified,
                "",
                vec![Ipv4Unicast as i32, Ipv6Unicast as i32],
            ),
            (Ipv4Unicast, "", vec![Ipv4Unicast as i32]),
            (Ipv6Unicast, "", vec![Ipv6Unicast as i32]),
            (Unspecified, "192.0.2.1", vec![Ipv4Unicast as i32]),
            (Ipv4Unicast, "2001:db8::1", vec![]),
        ] {
            let request = Request::new(proto::ListRoutesRequest {
                afi_safi: family as i32,
                prefix_filter: prefix.to_owned(),
                accept_releasing: true,
                ..Default::default()
            });
            let serve_page = async {
                let Some(RibUpdate::QueryRoutesPage {
                    accept_releasing,
                    reply,
                    ..
                }) = rx.recv().await
                else {
                    panic!("expected route page");
                };
                assert!(accept_releasing);
                reply
                    .send(Ok(RoutePage {
                        releasing: [true, true],
                        ..RoutePage::default()
                    }))
                    .unwrap();
            };
            let (response, ()) = tokio::join!(service.list_best_routes(request), serve_page);
            let response = response.unwrap().into_inner();
            assert_eq!(response.routes, []);
            assert_eq!(response.next_page_token, "");
            assert_eq!(
                response.selection_release.unwrap().releasing_families,
                expected
            );
        }
    }

    #[tokio::test]
    async fn stale_route_page_generation_maps_to_aborted_restart() {
        let (tx, mut rx) = mpsc::channel(1);
        tokio::spawn(async move {
            if let Some(RibUpdate::QueryRoutesPage { reply, .. }) = rx.recv().await {
                let _ = reply.send(Err(RoutePageError::Invalidated));
            }
        });
        let service = RibService::new(tx);
        let error = service
            .list_best_routes(Request::new(list_routes_request()))
            .await
            .unwrap_err();
        assert_eq!(error.code(), tonic::Code::Aborted);
        assert!(error.message().contains("empty page_token"));
        assert_eq!(
            crate::injection_service::error_info_reason(&error, tonic::Code::Aborted),
            "WALK_INVALIDATED"
        );
    }

    #[tokio::test]
    async fn list_received_routes_pages_through_the_actor() {
        // The RPC forwards cursor + page size to the actor and turns the
        // page's last key into the next_page_token when more rows remain.
        let (tx, mut rx) = mpsc::channel(16);
        let peer = PeerId::from_addr("192.0.2.1".parse().unwrap());
        let route = {
            let mut route = test_route(
                Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 24)),
                vec![],
            );
            route.peer = peer;
            route
        };
        let page_route = route.clone();
        tokio::spawn(async move {
            while let Some(update) = rx.recv().await {
                if let RibUpdate::QueryRoutesPage {
                    accept_releasing: _,
                    live: false,
                    scope,
                    filter,
                    after,
                    expected_version,
                    page_size,
                    reply,
                } = update
                {
                    assert_eq!(scope, RouteQueryScope::Received { peer: None });
                    assert!(filter.is_none(), "unfiltered list sends no predicate");
                    assert!(after.is_none());
                    assert!(expected_version.is_none());
                    assert_eq!(page_size, 1);
                    let _ = reply.send(Ok(RoutePage {
                        releasing: [false; 2],
                        peer_scope: rustbgpd_rib::PeerScope::default(),
                        routes: vec![page_route.clone()],
                        total: 2,
                        has_more: true,
                        version: RoutePageVersion {
                            epoch: 7,
                            generation: 9,
                        },
                        injection: Vec::new(),
                    }));
                }
            }
        });

        let svc = RibService::new(tx);
        let resp = svc
            .list_received_routes(Request::new(proto::ListRoutesRequest {
                page_size: 1,
                ..list_routes_request()
            }))
            .await
            .unwrap()
            .into_inner();

        assert_eq!(resp.total_count, 2);
        assert_eq!(resp.routes.len(), 1);
        assert_eq!(resp.routes[0].prefix, "10.0.0.0");
        let query_identity = route_page_identity(&proto::ListRoutesRequest {
            page_size: 1,
            ..list_routes_request()
        });
        assert_eq!(
            resp.next_page_token,
            encode_route_page_token(
                RouteQueryScope::Received { peer: None },
                &query_identity,
                &rustbgpd_rib::route_query_key(&route),
                RoutePageVersion {
                    epoch: 7,
                    generation: 9
                },
                2,
            )
        );
    }

    /// Scoped neighbor selection on a paged unicast view: a bare
    /// link-local selector fails before the actor, rows report the scope
    /// recorded with the route, a page token issued for one interface is
    /// refused for another, and rows learned on another interface never
    /// answer a scoped selector.
    #[tokio::test]
    async fn received_routes_require_scope_and_bind_it_into_page_tokens() {
        let (tx, mut rx) = mpsc::channel(16);
        let svc = RibService::new(tx);
        let error = svc
            .list_received_routes(Request::new(proto::ListRoutesRequest {
                neighbor_address: "fe80::1".to_string(),
                ..list_routes_request()
            }))
            .await
            .unwrap_err();
        assert_eq!(error.code(), tonic::Code::InvalidArgument);
        assert!(
            error.message().contains("%<interface>"),
            "{}",
            error.message()
        );
        assert!(
            rx.try_recv().is_err(),
            "a bare selector never reaches the actor"
        );

        let peer = PeerId::from_addr("fe80::1".parse().unwrap());
        let mut route = test_route(
            Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 24)),
            vec![],
        );
        route.peer = peer;
        route.aspa_context = rustbgpd_rib::route::AspaContextId::intern_scoped(
            rustbgpd_wire::AspaValidationContext::default(),
            Some("eth0"),
        );
        tokio::spawn(async move {
            while let Some(update) = rx.recv().await {
                if let RibUpdate::QueryRoutesPage { scope, reply, .. } = update {
                    assert_eq!(scope, RouteQueryScope::Received { peer: Some(peer) });
                    let _ = reply.send(Ok(RoutePage {
                        releasing: [false; 2],
                        peer_scope: rustbgpd_rib::PeerScope::default(),
                        routes: vec![route.clone()],
                        total: 2,
                        has_more: true,
                        version: RoutePageVersion {
                            epoch: 1,
                            generation: 1,
                        },
                        injection: Vec::new(),
                    }));
                }
            }
        });
        let request = |neighbor: &str, page_token: String| proto::ListRoutesRequest {
            neighbor_address: neighbor.to_string(),
            page_size: 1,
            page_token,
            ..list_routes_request()
        };
        let page = svc
            .list_received_routes(Request::new(request("fe80::1%eth0", String::new())))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(page.routes[0].peer_address, "fe80::1");
        assert_eq!(page.routes[0].peer_interface, "eth0");
        assert_ne!(page.next_page_token, "");

        // The same token continues the eth0 walk but not another scope.
        let continued = svc
            .list_received_routes(Request::new(request(
                "fe80::1%eth0",
                page.next_page_token.clone(),
            )))
            .await;
        assert!(continued.is_ok(), "{continued:?}");
        let error = svc
            .list_received_routes(Request::new(request(
                "fe80::1%eth1",
                page.next_page_token.clone(),
            )))
            .await
            .unwrap_err();
        assert_eq!(error.code(), tonic::Code::InvalidArgument, "{error}");

        let error = svc
            .list_received_routes(Request::new(request("fe80::1%eth1", String::new())))
            .await
            .unwrap_err();
        assert_eq!(error.code(), tonic::Code::NotFound, "{error}");
    }

    /// A request that names a VRF reads the RIB of that VRF. Its neighbor and
    /// its page tokens mean nothing in another table.
    #[tokio::test]
    async fn a_vrf_selects_the_rib_its_neighbor_and_its_tokens() {
        let address: std::net::IpAddr = "192.0.2.1".parse().unwrap();
        let tables = [None, Some("blue"), Some("red")];
        let peers =
            tables.map(|vrf| PeerId::allocate(rustbgpd_rib::PeerEndpoint::new(address, None, vrf)));
        let roster =
            tables
                .iter()
                .zip(peers)
                .map(|(vrf, peer)| crate::import_roster::ImportRosterPeer {
                    key: PeerKey::new(address, None, vrf.map(Into::into)),
                    session_id: 1,
                    publication: tokio::sync::watch::channel(None).1,
                    rib_peer: rustbgpd_transport::RibPeerSlot::assigned(peer),
                });
        let mut publisher = crate::import_roster::ImportRosterPublisher::new();
        publisher.publish(roster.collect(), std::sync::Arc::new([]));

        // Each RIB answers only for its own neighbor.
        let rib = |peer: PeerId| {
            let (tx, mut rx) = mpsc::channel(16);
            let prefix = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 24));
            let mut route = test_route(prefix, vec![]);
            route.peer = peer;
            tokio::spawn(async move {
                while let Some(update) = rx.recv().await {
                    let RibUpdate::QueryRoutesPage { scope, reply, .. } = update else {
                        panic!("only route pages are read");
                    };
                    assert_eq!(scope, RouteQueryScope::Received { peer: Some(peer) });
                    let _ = reply.send(Ok(RoutePage {
                        releasing: [false; 2],
                        peer_scope: rustbgpd_rib::PeerScope::capture(),
                        routes: vec![route.clone()],
                        total: 2,
                        has_more: true,
                        version: RoutePageVersion {
                            epoch: 1,
                            generation: 1,
                        },
                        injection: Vec::new(),
                    }));
                }
            });
            tx
        };
        let vrf_ribs = VrfRibs::default();
        for (vrf, peer) in tables.iter().zip(peers).skip(1) {
            let lanes = VrfRibLanes {
                fib: Arc::default(),
                queries: rib(peer),
                summaries: mpsc::channel(1).0,
                readiness: mpsc::channel(1).0,
            };
            vrf_ribs.insert(vrf.unwrap().into(), lanes);
        }
        let svc = RibService::new(rib(peers[0]))
            .with_known_peer_queries(KnownPeerQueries {
                peer_manager: mpsc::channel(1).0,
                operator_lane: None,
                rib: mpsc::channel(1).0,
                daemon_gate: crate::health_probe::DaemonGate::default(),
                roster: Some(publisher.reader()),
            })
            .with_vrf_ribs(vrf_ribs);
        let read = async |vrf: Option<&str>, page_token: String| {
            svc.list_received_routes(Request::new(proto::ListRoutesRequest {
                neighbor_address: address.to_string(),
                page_size: 1,
                page_token,
                vrf: vrf.map(Into::into),
                ..list_routes_request()
            }))
            .await
            .map(|response| response.into_inner().next_page_token)
        };

        let mut tokens = Vec::new();
        for vrf in tables {
            tokens.push(read(vrf, String::new()).await.unwrap());
        }
        for (vrf, own) in tables.into_iter().zip(0..) {
            for (token, other) in tokens.iter().zip(0..) {
                let page = read(vrf, token.clone()).await;
                match page {
                    Ok(_) => assert_eq!(own, other, "a token of another table was taken"),
                    Err(error) => {
                        assert_ne!(own, other, "{error}");
                        assert_eq!(error.code(), tonic::Code::InvalidArgument);
                    }
                }
            }
        }
        let unknown = read(Some("green"), String::new()).await.unwrap_err();
        assert_eq!(unknown.code(), tonic::Code::NotFound);
        let empty = read(Some(""), String::new()).await.unwrap_err();
        assert_eq!(empty.code(), tonic::Code::InvalidArgument);
    }

    #[tokio::test]
    async fn accepted_route_views_push_down_identical_recorded_route_predicates() {
        for scope in [
            RouteQueryScope::Received { peer: None },
            RouteQueryScope::Best,
            RouteQueryScope::Advertised {
                peer: PeerId::from_addr("192.0.2.9".parse().unwrap()),
            },
        ] {
            let (tx, mut rx) = mpsc::channel(1);
            let mut matching = test_route(
                Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 24)),
                vec![PathAttribute::AsPath(AsPath {
                    segments: vec![AsPathSegment::AsSequence(vec![64500, 64501])],
                })],
            );
            matching.validation_state = RpkiValidation::Invalid;
            matching.aspa_state = AspaValidation::Unknown;
            let mut nonmatching = matching.clone();
            nonmatching.validation_state = RpkiValidation::Valid;
            let response_route = matching.clone();
            tokio::spawn(async move {
                let Some(RibUpdate::QueryRoutesPage {
                    scope: actual_scope,
                    filter,
                    reply,
                    ..
                }) = rx.recv().await
                else {
                    panic!("expected paged route query");
                };
                assert_eq!(actual_scope, scope);
                let filter = filter.expect("recorded-route predicates are pushed to the actor");
                assert!(filter(&matching));
                assert!(!filter(&nonmatching));
                let _ = reply.send(Ok(RoutePage {
                    releasing: [false; 2],
                    peer_scope: rustbgpd_rib::PeerScope::default(),
                    routes: vec![response_route],
                    total: 1,
                    has_more: false,
                    version: RoutePageVersion {
                        epoch: 1,
                        generation: 1,
                    },
                    injection: Vec::new(),
                }));
            });

            let mut request = proto::ListRoutesRequest {
                rpki_validation: proto::RouteOriginValidation::Invalid as i32,
                aspa_validation: proto::RouteAspaValidation::Unknown as i32,
                as_path_contains: Some(64500),
                ..list_routes_request()
            };
            let service = RibService::new(tx);
            let response = match scope {
                RouteQueryScope::Received { .. } => service
                    .list_received_routes(Request::new(request))
                    .await
                    .unwrap(),
                RouteQueryScope::Best => service
                    .list_best_routes(Request::new(request))
                    .await
                    .unwrap(),
                RouteQueryScope::Advertised { peer } => {
                    request.neighbor_address = peer.to_string();
                    service
                        .list_advertised_routes(Request::new(request))
                        .await
                        .unwrap()
                }
            };
            assert_eq!(response.into_inner().routes.len(), 1);
        }
    }

    #[tokio::test]
    async fn continuation_token_forwards_scope_key_and_generation_to_actor() {
        let (tx, mut rx) = mpsc::channel(1);
        let scope = RouteQueryScope::Received { peer: None };
        let key = (
            Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 24)),
            PageSource::of(PeerId::from_addr("192.0.2.1".parse().unwrap())),
            7,
        );
        let version = RoutePageVersion {
            epoch: 11,
            generation: 13,
        };
        let mut request = list_routes_request();
        request.afi_safi = proto::AddressFamily::Ipv4Unicast as i32;
        let query_identity = route_page_identity(&request);
        tokio::spawn(async move {
            if let Some(RibUpdate::QueryRoutesPage {
                scope: actual_scope,
                filter,
                after,
                expected_version,
                reply,
                ..
            }) = rx.recv().await
            {
                assert_eq!(actual_scope, scope);
                let filter = filter.expect("family continuation carries a filter");
                assert!(filter(&test_route(
                    Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 24)),
                    vec![],
                )));
                assert!(!filter(&test_route(
                    Prefix::V6(Ipv6Prefix::new("2001:db8::".parse().unwrap(), 32)),
                    vec![],
                )));
                assert_eq!(after, Some(key));
                assert_eq!(expected_version, Some(version));
                let _ = reply.send(Ok(RoutePage {
                    releasing: [false; 2],
                    peer_scope: rustbgpd_rib::PeerScope::default(),
                    routes: Vec::new(),
                    total: 1,
                    has_more: false,
                    version,
                    injection: Vec::new(),
                }));
            }
        });

        let service = RibService::new(tx);
        let response = service
            .list_received_routes(Request::new(proto::ListRoutesRequest {
                page_size: 1,
                page_token: encode_route_page_token(scope, &query_identity, &key, version, 1),
                ..request
            }))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(response.total_count, 1);
        assert_eq!(response.next_page_token.len(), 0);
    }

    #[tokio::test]
    async fn list_routes_distinguishes_med_absent_from_med_zero() {
        // LAN-313: `med_attr` is the only MED report — a route whose MED
        // attribute is explicitly 0 and a route with no MED attribute must
        // differ in `med_attr` through the service and a wire round trip.
        use prost::Message;

        let (tx, mut rx) = mpsc::channel(16);
        let med_zero = test_route(
            Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 24)),
            vec![PathAttribute::Med(0)],
        );
        let med_absent = test_route(
            Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 1, 0), 24)),
            vec![],
        );
        let page = vec![med_zero, med_absent];
        tokio::spawn(async move {
            while let Some(update) = rx.recv().await {
                if let RibUpdate::QueryRoutesPage { reply, .. } = update {
                    let _ = reply.send(Ok(RoutePage {
                        releasing: [false; 2],
                        peer_scope: rustbgpd_rib::PeerScope::default(),
                        routes: page.clone(),
                        total: 2,
                        has_more: false,
                        version: RoutePageVersion::default(),
                        injection: Vec::new(),
                    }));
                }
            }
        });

        let svc = RibService::new(tx);
        let resp = svc
            .list_received_routes(Request::new(list_routes_request()))
            .await
            .unwrap()
            .into_inner();

        assert_eq!(resp.routes.len(), 2);
        let zero = &resp.routes[0];
        let absent = &resp.routes[1];
        assert_eq!(zero.med_attr, Some(0));
        assert_eq!(absent.med_attr, None);

        // The distinction must survive protobuf encode/decode.
        let decoded = proto::Route::decode(zero.encode_to_vec().as_slice()).unwrap();
        assert_eq!(decoded.med_attr, Some(0));
        let decoded = proto::Route::decode(absent.encode_to_vec().as_slice()).unwrap();
        assert_eq!(decoded.med_attr, None);
    }

    #[tokio::test]
    async fn list_received_routes_rejects_invalid_page_token() {
        let svc = make_service();
        let err = svc
            .list_received_routes(Request::new(proto::ListRoutesRequest {
                page_token: "not-a-token".to_string(),
                ..list_routes_request()
            }))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
        assert!(err.message().contains("page_token"));
    }

    #[tokio::test]
    async fn list_best_routes_rejects_decimal_page_offset() {
        let err = make_service()
            .list_best_routes(Request::new(proto::ListRoutesRequest {
                page_size: 2,
                page_token: "2".to_owned(),
                ..list_routes_request()
            }))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
        assert!(err.message().contains("page_token"));
    }

    #[tokio::test]
    async fn list_best_routes_rejects_neighbor_address() {
        let (tx, mut rx) = mpsc::channel(4);
        tokio::spawn(async move {
            while let Some(update) = rx.recv().await {
                if let RibUpdate::QueryRoutesPage { reply, .. } = update {
                    let _ = reply.send(Ok(RoutePage {
                        routes: Vec::new(),
                        total: 0,
                        has_more: false,
                        version: RoutePageVersion::default(),
                        injection: Vec::new(),
                        peer_scope: rustbgpd_rib::PeerScope::default(),
                        releasing: [false; 2],
                    }));
                }
            }
        });
        let svc = RibService::new(tx);
        let err = svc
            .list_best_routes(Request::new(proto::ListRoutesRequest {
                neighbor_address: "198.51.100.1".to_string(),
                ..list_routes_request()
            }))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
        assert_eq!(err.message(), "neighbor_address is not valid for best view");
    }

    struct AcceptAllExportEncoder;
    impl rustbgpd_rib::update::ExactExportEncoder for AcceptAllExportEncoder {
        fn owner_id(&self) -> u64 {
            1
        }
        fn snapshot(&self) -> Arc<dyn rustbgpd_rib::update::ExactExportSnapshot> {
            Arc::new(Self)
        }
    }
    impl rustbgpd_rib::update::ExactExportSnapshot for AcceptAllExportEncoder {
        fn owner_id(&self) -> u64 {
            1
        }
        fn generation(&self) -> u64 {
            1
        }
        fn probe_announcement(
            &self,
            _candidate: rustbgpd_rib::update::ExactExportCandidate<'_>,
        ) -> Result<rustbgpd_rib::update::ExactExportResult, rustbgpd_rib::update::ExactExportError>
        {
            Ok(rustbgpd_rib::update::ExactExportResult {
                encoded_len: 0,
                max_len: usize::MAX,
                generation: 1,
            })
        }
        fn as_any(&self) -> &dyn std::any::Any {
            self
        }
    }

    #[expect(
        clippy::too_many_lines,
        reason = "checks all FlowSpec and EVPN best/received/advertised/explain views in one helper"
    )]
    async fn assert_stale_flag_views(
        phase: &'static str,
        expected: (bool, bool),
        src_ip: IpAddr,
        dst_ip: IpAddr,
        svc: &RibService,
    ) {
        let fs_best = svc
            .list_flow_spec_routes(Request::new(proto::ListFlowSpecRequest::default()))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(fs_best.routes.len(), 1, "{phase}: fs best len");
        assert_eq!(
            (fs_best.routes[0].stale, fs_best.routes[0].llgr_stale),
            expected,
            "{phase}: fs best flags"
        );

        let fs_recv = svc
            .list_flow_spec_routes(Request::new(proto::ListFlowSpecRequest {
                received_peer_address: src_ip.to_string(),
                ..Default::default()
            }))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(fs_recv.received_routes.len(), 1, "{phase}: fs recv len");
        let nested = fs_recv.received_routes[0].route.as_ref().unwrap();
        assert_eq!(
            (nested.stale, nested.llgr_stale),
            expected,
            "{phase}: fs recv nested flags"
        );

        let fs_adv = svc
            .list_flow_spec_routes(Request::new(proto::ListFlowSpecRequest {
                advertised_peer_address: dst_ip.to_string(),
                ..Default::default()
            }))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(fs_adv.routes.len(), 1, "{phase}: fs adv len");
        assert_eq!(
            (fs_adv.routes[0].stale, fs_adv.routes[0].llgr_stale),
            expected,
            "{phase}: fs adv flags"
        );

        let evpn_best = svc
            .list_best_evpn_routes(Request::new(proto::ListBestEvpnRoutesRequest {
                route_type_filter: 2,
                ..Default::default()
            }))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(evpn_best.routes.len(), 1, "{phase}: evpn best len");
        assert_eq!(
            (evpn_best.routes[0].stale, evpn_best.routes[0].llgr_stale),
            expected,
            "{phase}: evpn best flags"
        );

        let evpn_recv = svc
            .list_received_evpn_routes(Request::new(proto::ListPeerEvpnRoutesRequest {
                neighbor_address: src_ip.to_string(),
                route_type_filter: 2,
                ..Default::default()
            }))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(evpn_recv.routes.len(), 1, "{phase}: evpn recv len");
        assert_eq!(
            (evpn_recv.routes[0].stale, evpn_recv.routes[0].llgr_stale),
            expected,
            "{phase}: evpn recv flags"
        );

        let evpn_adv = svc
            .list_advertised_evpn_routes(Request::new(proto::ListPeerEvpnRoutesRequest {
                neighbor_address: dst_ip.to_string(),
                route_type_filter: 2,
                ..Default::default()
            }))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(evpn_adv.routes.len(), 1, "{phase}: evpn adv len");
        assert_eq!(
            (evpn_adv.routes[0].stale, evpn_adv.routes[0].llgr_stale),
            expected,
            "{phase}: evpn adv flags"
        );

        let explained = svc
            .explain_evpn_route(Request::new(proto::ExplainEvpnRouteRequest {
                key: Some(proto::EvpnRouteSelector {
                    rd: "65001:100".into(),
                    route: Some(proto::evpn_route_selector::Route::MacIp(
                        proto::EvpnMacIpSelector {
                            ethernet_tag: 0,
                            mac: "02:00:00:00:00:01".into(),
                            ip: "192.0.2.10".into(),
                        },
                    )),
                }),
                received_from: src_ip.to_string(),
                advertised_to: dst_ip.to_string(),
                ..Default::default()
            }))
            .await
            .unwrap()
            .into_inner();
        let best = explained.best.as_ref().unwrap();
        let recv = explained.received.as_ref().unwrap();
        assert_eq!(
            (best.stale, best.llgr_stale),
            expected,
            "{phase}: explain best flags"
        );
        assert_eq!(
            (recv.stale, recv.llgr_stale),
            expected,
            "{phase}: explain received flags"
        );
        let export = explained.export.as_ref().unwrap();
        let staged = export.staged.as_ref().unwrap();
        let advertised = export.advertised.as_ref().unwrap();
        assert_eq!(
            (staged.stale, staged.llgr_stale),
            expected,
            "{phase}: explain export staged flags"
        );
        assert_eq!(
            (advertised.stale, advertised.llgr_stale),
            expected,
            "{phase}: explain export advertised flags"
        );
    }

    #[tokio::test(start_paused = true)]
    #[expect(
        clippy::too_many_lines,
        reason = "drives fresh, GR-stale, LLGR-stale, and refreshed lifecycle phases against one real RIB"
    )]
    async fn flowspec_and_evpn_stale_flags_track_gr_llgr_and_refresh() {
        use rustbgpd_wire::{
            Afi, EthernetSegmentIdentifier, EthernetTagId, EvpnMacIp, EvpnRoute, FlowSpecComponent,
            FlowSpecPrefix, FlowSpecRule, LlgrFamily, MacAddress, MplsLabel, RouteDistinguisher,
            Safi,
        };
        use std::time::Duration;

        let (tx, rx) = mpsc::channel(64);
        let (query_tx, query_rx) = mpsc::channel(16);
        let manager = rustbgpd_rib::RibManager::new(
            rx,
            query_rx,
            None,
            Some(Ipv4Addr::new(192, 0, 2, 100)),
            rustbgpd_telemetry::BgpMetrics::new(),
        );
        let actor = tokio::spawn(manager.run());
        let svc = RibService::new(tx.clone());

        let (events_tx, events_rx) = tokio::sync::oneshot::channel();
        tx.send(RibUpdate::SubscribeEvpnRouteEvents { reply: events_tx })
            .await
            .unwrap();
        let mut evpn_events = events_rx.await.unwrap();

        let src_ip: IpAddr = "198.51.100.1".parse().unwrap();
        let dst_ip: IpAddr = "198.51.100.2".parse().unwrap();
        let src_peer = PeerId::from_addr(src_ip);
        let dst_peer = PeerId::from_addr(dst_ip);
        let families = vec![(Afi::Ipv4, Safi::FlowSpec), (Afi::L2Vpn, Safi::Evpn)];

        let (src_out_tx, mut src_out_rx) = mpsc::channel::<rustbgpd_rib::OutboundRouteUpdate>(32);
        let (dst_out_tx, mut dst_out_rx) = mpsc::channel::<rustbgpd_rib::OutboundRouteUpdate>(32);
        let (dst_seen_tx, mut dst_seen_rx) = tokio::sync::watch::channel((0usize, 0usize));
        let drain_out = tokio::spawn(async move {
            let mut fs_seen = 0usize;
            let mut evpn_seen = 0usize;
            loop {
                tokio::select! {
                    Some(_) = src_out_rx.recv() => {}
                    Some(update) = dst_out_rx.recv() => {
                        fs_seen += update.flowspec_announce.len();
                        evpn_seen += update.evpn_announce.len();
                        let _ = dst_seen_tx.send((fs_seen, evpn_seen));
                    }
                    else => break,
                }
            }
        });

        let peer_up =
            |peer: PeerId, session_id: u64, router_id: Ipv4Addr, outbound_tx| RibUpdate::PeerUp {
                supersedes: None,
                peer,
                session_id,
                peer_asn: 65001,
                peer_router_id: router_id,
                outbound_tx,
                export_policy: None,
                sendable_families: families.clone(),
                is_ebgp: false,
                route_reflector_client: true,
                sole_neighbor: false,
                orr_vantage: None,
                per_client_best: false,
                interpret_rfc1997: true,
                add_path_send_families: vec![],
                negotiated_orf_recv: vec![],
                negotiated_llgr_families: families.clone(),
            };

        tx.send(RibUpdate::SetPeerExportEncoder {
            peer: src_peer,
            session_id: 1,
            encoder: Arc::new(AcceptAllExportEncoder),
        })
        .await
        .unwrap();
        tx.send(peer_up(
            src_peer,
            1,
            Ipv4Addr::new(198, 51, 100, 1),
            src_out_tx,
        ))
        .await
        .unwrap();
        tx.send(RibUpdate::SetPeerExportEncoder {
            peer: dst_peer,
            session_id: 1,
            encoder: Arc::new(AcceptAllExportEncoder),
        })
        .await
        .unwrap();
        tx.send(peer_up(
            dst_peer,
            1,
            Ipv4Addr::new(198, 51, 100, 2),
            dst_out_tx,
        ))
        .await
        .unwrap();

        let fs_route = FlowSpecRoute {
            rule: FlowSpecRule {
                components: vec![FlowSpecComponent::DestinationPrefix(FlowSpecPrefix::V4(
                    Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24),
                ))],
            },
            afi: Afi::Ipv4,
            rd: None,
            peer: src_peer,
            attributes: AttrSet::new(vec![
                PathAttribute::Origin(rustbgpd_wire::Origin::Igp),
                PathAttribute::AsPath(AsPath { segments: vec![] }),
                PathAttribute::ExtendedCommunities(vec![
                    rustbgpd_wire::ExtendedCommunity::from_flowspec_action(
                        &rustbgpd_wire::flowspec::FlowSpecAction::TrafficRatePackets {
                            asn: 0,
                            rate: 0.0,
                        },
                    ),
                ]),
            ]),
            received_at: std::time::Instant::now(),
            origin_type: rustbgpd_rib::RouteOrigin::Ibgp,
            peer_router_id: Ipv4Addr::new(198, 51, 100, 1),
            is_stale: false,
            is_llgr_stale: false,
            path_id: 0,
            received_as_path: None,
        };
        let rd = RouteDistinguisher::new([0, 0, 0xFD, 0xE9, 0, 0, 0, 100]);
        let evpn_route = EvpnRibRoute {
            route: EvpnRoute::MacIp(EvpnMacIp {
                rd,
                esi: EthernetSegmentIdentifier::ZERO,
                ethernet_tag: EthernetTagId(0),
                mac: MacAddress([0x02, 0x00, 0x00, 0x00, 0x00, 0x01]),
                ip: Some("192.0.2.10".parse().unwrap()),
                label1: MplsLabel::new(100),
                label2: None,
            }),
            next_hop: src_ip,
            link_local_next_hop: None,
            peer: src_peer,
            attributes: AttrSet::new(vec![
                PathAttribute::Origin(rustbgpd_wire::Origin::Igp),
                PathAttribute::AsPath(AsPath { segments: vec![] }),
            ]),
            received_at: std::time::Instant::now(),
            origin_type: rustbgpd_rib::RouteOrigin::Ibgp,
            peer_router_id: Ipv4Addr::new(198, 51, 100, 1),
            is_stale: false,
            is_llgr_stale: false,
        };

        tx.send(RibUpdate::RoutesReceived {
            peer: src_peer,
            session_id: 1,
            announced: vec![],
            withdrawn: vec![],
            flowspec_announced: vec![fs_route.clone()],
            flowspec_withdrawn: vec![],
            evpn_announced: vec![evpn_route.clone()],
            evpn_withdrawn: vec![],
            validated_with: None,
        })
        .await
        .unwrap();

        // Wait until the initial replay / distribution commits both rows to dst_peer.
        let ok = tokio::time::timeout(
            Duration::from_secs(2),
            dst_seen_rx.wait_for(|&(fs, evpn)| fs >= 1 && evpn >= 1),
        )
        .await
        .is_ok();
        assert!(
            ok,
            "timed out waiting for dst_peer outbound commit; seen={:?}",
            *dst_seen_rx.borrow()
        );

        // Phase 1: Fresh routes.
        assert_stale_flag_views("fresh", (false, false), src_ip, dst_ip, &svc).await;
        let initial_evt = crate::event_service::convert::evpn_event_to_bgp_event(
            &evpn_events.recv().await.unwrap(),
        );
        let Some(proto::bgp_event::Payload::Evpn(evpn_payload)) = initial_evt.payload else {
            panic!("expected EVPN event payload");
        };
        let evt_route = evpn_payload.route.as_ref().unwrap();
        assert_eq!((evt_route.stale, evt_route.llgr_stale), (false, false));

        // Phase 2: Peer enters Graceful Restart -> GR stale = true, llgr_stale = false.
        tx.send(RibUpdate::PeerGracefulRestart {
            peer: src_peer,
            session_id: 1,
            restart_time: 2,
            stale_routes_time: 30,
            gr_families: families.clone(),
            peer_notification_gr: false,
            peer_llgr_capable: true,
            peer_llgr_families: vec![
                LlgrFamily {
                    afi: Afi::Ipv4,
                    safi: Safi::FlowSpec,
                    forwarding_preserved: true,
                    stale_time: 300,
                },
                LlgrFamily {
                    afi: Afi::L2Vpn,
                    safi: Safi::Evpn,
                    forwarding_preserved: true,
                    stale_time: 300,
                },
            ],
            llgr_stale_time: 300,
        })
        .await
        .unwrap();
        assert_stale_flag_views("gr-stale", (true, false), src_ip, dst_ip, &svc).await;
        let gr_evt = crate::event_service::convert::evpn_event_to_bgp_event(
            &evpn_events.recv().await.unwrap(),
        );
        let Some(proto::bgp_event::Payload::Evpn(evpn_payload)) = gr_evt.payload else {
            panic!("expected EVPN GR stale event");
        };
        let evt_route = evpn_payload.route.as_ref().unwrap();
        assert_eq!((evt_route.stale, evt_route.llgr_stale), (true, false));

        // Phase 3: Advance past restart_time -> LLGR promotion (stale = false, llgr_stale = true).
        // LLGR_STALE community changes attributes so EVPN re-announces to dst_peer with llgr_stale = true.
        tokio::time::advance(Duration::from_secs(3)).await;
        tokio::task::yield_now().await;
        let llgr_evt = crate::event_service::convert::evpn_event_to_bgp_event(
            &evpn_events.recv().await.unwrap(),
        );
        let Some(proto::bgp_event::Payload::Evpn(evpn_payload)) = llgr_evt.payload else {
            panic!("expected EVPN LLGR stale event");
        };
        let evt_route = evpn_payload.route.as_ref().unwrap();
        assert_eq!((evt_route.stale, evt_route.llgr_stale), (false, true));
        assert_stale_flag_views("llgr-stale", (false, true), src_ip, dst_ip, &svc).await;

        // Phase 4: Peer reconnects, refreshes routes, and sends End-of-RIB -> both false.
        let (src_out_tx2, _src_out_rx2) = mpsc::channel(32);
        tx.send(RibUpdate::SetPeerExportEncoder {
            peer: src_peer,
            session_id: 2,
            encoder: Arc::new(AcceptAllExportEncoder),
        })
        .await
        .unwrap();
        tx.send(peer_up(
            src_peer,
            2,
            Ipv4Addr::new(198, 51, 100, 1),
            src_out_tx2,
        ))
        .await
        .unwrap();
        tx.send(RibUpdate::RoutesReceived {
            peer: src_peer,
            session_id: 2,
            announced: vec![],
            withdrawn: vec![],
            flowspec_announced: vec![fs_route],
            flowspec_withdrawn: vec![],
            evpn_announced: vec![evpn_route],
            evpn_withdrawn: vec![],
            validated_with: None,
        })
        .await
        .unwrap();
        for (afi, safi) in families {
            tx.send(RibUpdate::EndOfRib {
                peer: src_peer,
                session_id: 2,
                afi,
                safi,
            })
            .await
            .unwrap();
        }
        let refresh_evt = crate::event_service::convert::evpn_event_to_bgp_event(
            &evpn_events.recv().await.unwrap(),
        );
        let Some(proto::bgp_event::Payload::Evpn(evpn_payload)) = refresh_evt.payload else {
            panic!("expected EVPN refresh event");
        };
        let evt_route = evpn_payload.route.as_ref().unwrap();
        assert_eq!((evt_route.stale, evt_route.llgr_stale), (false, false));
        assert_stale_flag_views("refreshed", (false, false), src_ip, dst_ip, &svc).await;

        drop(query_tx);
        drop(tx);
        actor.abort();
        drain_out.abort();
    }

    #[test]
    #[expect(
        clippy::err_expect,
        reason = "cursor result payloads omit Debug; the test asserts each refusal message"
    )]
    fn route_page_cursor_refusals_name_the_cursor_and_field() {
        let invalid = |error: Status, expected: &str| {
            assert_eq!(error.code(), tonic::Code::InvalidArgument, "{error}");
            assert!(error.message().contains(expected), "{error}");
        };
        for (value, expected) in [
            ("10.0.0.0", "page cursor prefix must be CIDR"),
            ("10.0.0.0/xx", "invalid cursor prefix length"),
        ] {
            invalid(
                parse_family_cursor_prefix(value)
                    .err()
                    .expect("bad cursor prefix"),
                expected,
            );
        }
        for value in ["bad", "zzzzzzzzzzzzzzzz"] {
            invalid(
                parse_page_octets(value).err().expect("bad octets"),
                "raw identity requires 0x followed by exactly 16 hexadecimal digits",
            );
        }
        invalid(
            parse_vpn_page_key("bad").err().expect("bad VPN cursor"),
            "invalid VPN page cursor",
        );
        invalid(
            parse_labeled_page_key("bad")
                .err()
                .expect("bad labeled cursor"),
            "invalid labeled page cursor",
        );
        invalid(
            parse_rtc_page_key("bad").err().expect("bad RTC cursor"),
            "invalid RTC page cursor",
        );
        invalid(
            parse_flowspec_page_key("bad")
                .err()
                .expect("bad FlowSpec cursor"),
            "invalid FlowSpec page cursor",
        );
        invalid(
            parse_flowspec_page_key("9999~-~00~1.2.3.4~1")
                .err()
                .expect("bad FlowSpec cursor"),
            "invalid FlowSpec page cursor",
        );

        let sign = |payload: &str| format!("{payload}|{}", route_page_token_signature(payload));
        invalid(
            decode_family_page_token(&sign("fp2|0|0|x|id"), 1024)
                .err()
                .expect("bad family token"),
            "invalid family page_token",
        );
        invalid(
            decode_evpn_page_token(&sign("bad"))
                .err()
                .expect("bad EVPN token"),
            "invalid EVPN page_token",
        );
        invalid(
            decode_evpn_page_token(&sign("ep2|0000000000000000|0000000000000000|x|id|abc|p"))
                .err()
                .expect("bad EVPN token"),
            "invalid EVPN page_token",
        );
        invalid(
            decode_evpn_page_token(&sign("ep2|0000000000000000|0000000000000000|x|id||p"))
                .err()
                .expect("bad EVPN token"),
            "invalid EVPN page_token",
        );
        invalid(
            decode_route_page_token(&sign("bad"))
                .err()
                .expect("bad route token"),
            "invalid page_token",
        );
    }
}

#[cfg(test)]
mod vpn_flowspec_tests;
