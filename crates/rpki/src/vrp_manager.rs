//! VRP + ASPA manager — merges tables from multiple RTR cache servers.
//!
//! Runs as a single tokio task. Receives cache updates from RTR clients
//! through its [`CacheInventoryAttachment`] and maintains merged, deduplicated [`VrpTable`] and [`AspaTable`]
//! snapshots. When a cache changes either table, sends what changed as one
//! [`ValidationTableUpdate`] to the RIB manager.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;

use tokio::sync::{mpsc, oneshot, watch};
use tokio::time::Instant as TokioInstant;
use tracing::{debug, error, info, warn};

use crate::aspa::{AspaRecord, AspaTable};
use crate::rtr_client::{Reservation, VrpUpdate, catch_panic};
use crate::vrp::{VrpEntry, VrpTable};

const CACHE_QUERY_CAPACITY: usize = 16;
/// Maximum number of configured cache rows returned by one inventory query.
pub const MAX_CACHE_ROWS: usize = 256;

/// Most recent accepted contribution from one configured cache.
///
/// This state can remain present after a disconnect until it is flushed or
/// expires. Counts describe this cache's retained data, not the merged table.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct AcceptedCacheState {
    /// RTR protocol version at the last accepted End of Data, when known.
    pub protocol_version: Option<u8>,
    /// RTR session ID at the last accepted End of Data, when known.
    pub session_id: Option<u16>,
    /// RTR serial at the last accepted End of Data, when known.
    pub serial: Option<u32>,
    /// Distinct IPv4 VRPs retained from this cache.
    pub vrp_v4_count: usize,
    /// Distinct IPv6 VRPs retained from this cache.
    pub vrp_v6_count: usize,
    /// Customer ASNs with retained ASPA records from this cache.
    pub aspa_count: usize,
    /// Whole seconds elapsed since the last accepted update's monotonic instant.
    pub age_seconds: u64,
    /// Expire interval of this data in seconds: the data is removed when its
    /// age reaches it. The cache's End of Data can override the configured one.
    pub effective_expire_seconds: Option<u64>,
}

/// Connection and accepted-data state for one configured cache server.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct CacheState {
    /// Configured cache address.
    pub server: SocketAddr,
    /// Whether the RTR session is currently connected.
    pub connected: bool,
    /// Retained accepted data, independent of current connectivity.
    /// `None` means no update has been accepted, or data was flushed or expired.
    pub accepted: Option<AcceptedCacheState>,
}

/// Bounded snapshot of configured cache servers, ordered by socket address.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct CacheList {
    /// First [`MAX_CACHE_ROWS`] configured servers in address order.
    pub rows: Vec<CacheState>,
    /// Configured servers excluded by the row limit.
    pub omitted: u64,
}

/// Opaque inventory request delivered to the manager actor by
/// [`CacheQueryHandle::list`].
pub struct CacheQuery {
    reply: oneshot::Sender<CacheList>,
}

/// Cloneable sender for cache inventory requests to a running [`VrpManager`].
#[derive(Clone)]
pub struct CacheQueryHandle(mpsc::Sender<CacheQuery>);

impl CacheQueryHandle {
    /// Request the current bounded cache inventory.
    ///
    /// Awaits channel capacity and then the actor's reply without an internal
    /// timeout. Callers needing a deadline must bound the whole operation.
    ///
    /// # Errors
    ///
    /// Returns [`CacheQueryError`] when the manager actor has stopped or
    /// could not answer the request.
    pub async fn list(&self) -> Result<CacheList, CacheQueryError> {
        let (reply, rx) = oneshot::channel();
        self.0
            .send(CacheQuery { reply })
            .await
            .map_err(|_| CacheQueryError)?;
        rx.await.map_err(|_| CacheQueryError)
    }
}

/// The manager actor stopped or failed to answer an inventory query.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
#[error("RPKI cache inventory actor is unavailable")]
pub struct CacheQueryError;

#[derive(Debug, Default)]
struct ServerVrpTable {
    entries: HashSet<VrpEntry>,
    v4_count: usize,
    v6_count: usize,
    /// Provider entries in this cache's ASPA map, not merged customers.
    providers: usize,
    /// Record-budget charge for this cache's VRP and ASPA data, released
    /// when the table is replaced or removed.
    charge: Option<Reservation>,
    /// When the owning client's expire interval ends for this data, as its
    /// last applied update reported it.
    expires_at: Option<TokioInstant>,
}

impl ServerVrpTable {
    fn from_entries(entries: impl IntoIterator<Item = VrpEntry>) -> Self {
        let mut table = Self::default();
        for entry in entries {
            table.insert(entry);
        }
        table
    }

    fn insert(&mut self, entry: VrpEntry) -> bool {
        let is_v4 = entry.prefix.is_ipv4();
        if !self.entries.insert(entry) {
            return false;
        }
        if is_v4 {
            self.v4_count += 1;
        } else {
            self.v6_count += 1;
        }
        true
    }

    fn remove(&mut self, entry: &VrpEntry) -> bool {
        if !self.entries.remove(entry) {
            return false;
        }
        match entry.prefix {
            std::net::IpAddr::V4(_) => self.v4_count -= 1,
            std::net::IpAddr::V6(_) => self.v6_count -= 1,
        }
        true
    }

    fn announce_aspa(&mut self, aspas: &mut HashMap<u32, Vec<u32>>, record: AspaRecord) {
        self.providers += record.provider_asns.len().max(1);
        if let Some(old) = aspas.insert(record.customer_asn, record.provider_asns) {
            self.providers -= old.len().max(1);
        }
    }

    fn iter(&self) -> impl Iterator<Item = &VrpEntry> {
        self.entries.iter()
    }

    const fn counts(&self) -> (usize, usize) {
        (self.v4_count, self.v6_count)
    }
}

#[derive(Debug)]
pub(crate) enum EnhancedVrpUpdate {
    Connected {
        server: SocketAddr,
    },
    Disconnected {
        server: SocketAddr,
        flush: bool,
    },
    Expired {
        server: SocketAddr,
    },
    Full {
        server: SocketAddr,
        entries: Vec<VrpEntry>,
        aspa_records: Vec<AspaRecord>,
        charge: Reservation,
        version: u8,
        session_id: u16,
        serial: u32,
        accepted_at: Instant,
        expires_at: TokioInstant,
    },
    Incremental {
        server: SocketAddr,
        announced: Vec<VrpEntry>,
        withdrawn: Vec<VrpEntry>,
        aspa_announced: Vec<AspaRecord>,
        aspa_withdrawn: Vec<AspaRecord>,
        charge: Reservation,
        version: u8,
        session_id: u16,
        serial: u32,
        accepted_at: Instant,
        expires_at: TokioInstant,
    },
}

/// How many times the manager has asked each cache's client for a full
/// table. A client answers a count above the one it last saw.
pub(crate) type ResyncRequests = HashMap<SocketAddr, u64>;

/// Cloneable sender used by RTR clients to report cache updates to the manager.
#[derive(Clone)]
pub struct CacheUpdateHandle(
    pub(crate) mpsc::Sender<EnhancedVrpUpdate>,
    pub(crate) watch::Receiver<ResyncRequests>,
);

// The handle and the attachment were unwind safe before they carried the
// resync watch, and still are: they hold only channel endpoints and plain
// collections, and a panic while one is borrowed leaves nothing half
// written (the watch value is replaced under its own lock, which does not
// poison).
impl std::panic::UnwindSafe for CacheUpdateHandle {}
impl std::panic::RefUnwindSafe for CacheUpdateHandle {}
impl std::panic::UnwindSafe for CacheInventoryAttachment {}
impl std::panic::RefUnwindSafe for CacheInventoryAttachment {}

/// Inventory state and receivers owned by one [`VrpManager`].
///
/// Pass this to [`VrpManager::new`]. Retain update senders for active
/// clients; closing all update senders ends the actor. Query senders alone
/// do not keep it running.
pub struct CacheInventoryAttachment {
    update_rx: mpsc::Receiver<EnhancedVrpUpdate>,
    query_rx: mpsc::Receiver<CacheQuery>,
    query_open: bool,
    states: BTreeMap<SocketAddr, InternalCacheState>,
    resync_tx: watch::Sender<ResyncRequests>,
    /// Caches whose next applied data update must be a full table: the
    /// manager lost an update from them, so it no longer knows what a serial
    /// delta applies to. What it holds from them stays in use until then.
    resync_pending: HashSet<SocketAddr>,
}

#[derive(Clone, Debug)]
struct InternalCacheState {
    connected: bool,
    accepted: Option<AcceptedMetadata>,
    // Last accepted count, frozen across a drop so a second low End of
    // Data neither clears the warning nor raises another one.
    record_baseline: usize,
    record_drop: bool,
}

#[derive(Clone, Debug)]
struct AcceptedMetadata {
    version: Option<u8>,
    session_id: Option<u16>,
    serial: Option<u32>,
    accepted_at: Instant,
}

impl CacheInventoryAttachment {
    /// Initialize rows for configured servers and return the attachment,
    /// update sender, and query sender. Rows start disconnected with no
    /// accepted data. Pass the attachment to [`VrpManager::new`], the update
    /// sender to each [`RtrClient::new`](crate::RtrClient::new), and run that
    /// manager to serve queries.
    #[must_use]
    pub fn new(
        servers: impl IntoIterator<Item = SocketAddr>,
    ) -> (Self, CacheUpdateHandle, CacheQueryHandle) {
        let (update_tx, update_rx) = mpsc::channel(256);
        let (query_tx, query_rx) = mpsc::channel(CACHE_QUERY_CAPACITY);
        let (resync_tx, resync_rx) = watch::channel(ResyncRequests::new());
        let states = servers
            .into_iter()
            .map(|server| {
                (
                    server,
                    InternalCacheState {
                        connected: false,
                        accepted: None,
                        record_baseline: 0,
                        record_drop: false,
                    },
                )
            })
            .collect();
        (
            Self {
                update_rx,
                query_rx,
                query_open: true,
                states,
                resync_tx,
                resync_pending: HashSet::new(),
            },
            CacheUpdateHandle(update_tx, resync_rx),
            CacheQueryHandle(query_tx),
        )
    }
}

/// The VRP half of a [`ValidationTableUpdate`].
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct RpkiTableUpdate {
    /// The new merged VRP table snapshot.
    pub table: Arc<VrpTable>,
    /// A superset of the VRP entries that differ between the previously
    /// distributed snapshot and this one, whatever produced the update. The
    /// merged table is a union of per-server sets, so a route's validation
    /// outcome can only change if its prefix is covered by one of these
    /// entries, which lets the RIB manager revalidate just the covered
    /// routes.
    ///
    /// For a full table that replaces a server's previous one, and for the
    /// removal of a server's data (flush or expiry), the list is exactly the
    /// entries that joined or left the merged table: an entry another server
    /// still holds is not in it. For an RTR incremental (serial) sync it is
    /// every entry the server announced or withdrawn.
    ///
    /// `None` means there is no baseline to compare with (a server's first
    /// table, also after its data was flushed or expired) and consumers
    /// must revalidate everything.
    pub delta: Option<Vec<VrpEntry>>,
}

impl RpkiTableUpdate {
    /// Construct an `RpkiTableUpdate` from a merged VRP table and optional delta.
    #[must_use]
    pub const fn new(table: Arc<VrpTable>, delta: Option<Vec<VrpEntry>>) -> Self {
        Self { table, delta }
    }
}

/// The ASPA half of a [`ValidationTableUpdate`].
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct AspaTableUpdate {
    /// The new merged ASPA table snapshot.
    pub table: Arc<AspaTable>,
    /// A superset of the customer ASNs whose merged provider set differs
    /// from the previously distributed snapshot: the customers one server
    /// announced or withdrew in an incremental update, those whose record
    /// differs between a server's replacing full table and its previous
    /// one, or those a removed server held. Another server's record for the
    /// same customer is not taken into account.
    ///
    /// `None` requires a full revalidation (a server's first table).
    pub changed_customer_asns: Option<HashSet<u32>>,
}

impl AspaTableUpdate {
    /// Construct an `AspaTableUpdate` from a merged ASPA table and optional
    /// changed customer ASN set.
    #[must_use]
    pub const fn new(table: Arc<AspaTable>, changed_customer_asns: Option<HashSet<u32>>) -> Self {
        Self {
            table,
            changed_customer_asns,
        }
    }
}

/// Message sent from VRP manager to RIB manager when a cache changes the
/// merged tables: what one accepted transfer, flush or expiry changed.
///
/// Install both halves in one step. Between them the tables are a pair that no
/// cache state led to, and a route can pass a policy that denies it both
/// before and after the change.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct ValidationTableUpdate {
    /// The new VRP table, or `None` if it did not change.
    pub vrps: Option<RpkiTableUpdate>,
    /// The new ASPA table, or `None` if it did not change.
    pub aspas: Option<AspaTableUpdate>,
}

impl ValidationTableUpdate {
    /// Construct a `ValidationTableUpdate` from optional VRP and ASPA halves.
    #[must_use]
    pub const fn new(vrps: Option<RpkiTableUpdate>, aspas: Option<AspaTableUpdate>) -> Self {
        Self { vrps, aspas }
    }
}

impl From<RpkiTableUpdate> for ValidationTableUpdate {
    fn from(vrps: RpkiTableUpdate) -> Self {
        Self {
            vrps: Some(vrps),
            aspas: None,
        }
    }
}

impl From<AspaTableUpdate> for ValidationTableUpdate {
    fn from(aspas: AspaTableUpdate) -> Self {
        Self {
            vrps: None,
            aspas: Some(aspas),
        }
    }
}

type EndOfDataObserver = Box<dyn Fn(SocketAddr, Option<Instant>) + Send + Sync>;
type RecordObserver = Box<dyn Fn(SocketAddr, Option<AcceptedCacheState>, bool) + Send + Sync>;
type CacheLabeler = Box<dyn Fn(SocketAddr) -> (String, Option<SocketAddr>) + Send + Sync>;

/// What the inventory channel adds to a data update: applied in the same
/// commit as the data it describes.
struct Accepted {
    charge: Reservation,
    expires_at: TokioInstant,
    metadata: AcceptedMetadata,
}

/// One update, built and not yet installed; see [`VrpManager::stage`].
struct Staged {
    server: SocketAddr,
    incremental: bool,
    /// The cache's next sets; `None` removes them.
    vrps: Option<ServerVrpTable>,
    aspas: Option<HashMap<u32, Vec<u32>>>,
    /// The merged tables to distribute, those that change.
    update: ValidationTableUpdate,
    accepted: Option<Accepted>,
}

/// The inventory messages by what a panic in their handling can cost.
#[derive(Clone, Copy)]
enum UpdateClass {
    /// Connectivity only: no validation data involved.
    Session,
    /// A full table or a serial delta, lost if its handling panics.
    Data,
    /// A flush or an expiry, which must still take effect.
    Removal,
}

/// Merges VRP and ASPA data from multiple RTR cache servers.
pub struct VrpManager {
    /// Per-server VRP tables. Each table owns a set for bounded incremental
    /// updates and cached family counts for bounded inventory queries.
    server_tables: HashMap<SocketAddr, ServerVrpTable>,
    /// Per-server ASPA state, keyed by customer ASN.
    ///
    /// Keyed (not a record list) because 8210bis ASPA PDUs carry the
    /// complete provider set per customer ASN: an announce REPLACES the
    /// customer's previous provider set, and a withdraw removes the
    /// customer ASN entirely.
    server_aspa_tables: HashMap<SocketAddr, HashMap<u32, Vec<u32>>>,
    /// Current distributed VRP table; absent until the first accepted update.
    current_table: Option<Arc<VrpTable>>,
    /// Current distributed ASPA table; absent until the first accepted update.
    current_aspa_table: Option<Arc<AspaTable>>,
    /// Sender for table snapshots to the RIB manager.
    rib_tx: mpsc::Sender<ValidationTableUpdate>,
    readiness_observer: Option<Box<dyn Fn(SocketAddr, bool) + Send + Sync>>,
    connectivity_observer: Option<Box<dyn Fn(SocketAddr, bool) + Send + Sync>>,
    end_of_data_observer: Option<EndOfDataObserver>,
    record_observer: Option<RecordObserver>,
    fault_observer: Option<Box<dyn Fn() + Send + Sync>>,
    resync_observer: Option<Box<dyn Fn(SocketAddr, bool) + Send + Sync>>,
    cache_labeler: Option<CacheLabeler>,
    /// Receivers for updates from RTR clients and inventory queries, and
    /// the per-cache inventory state.
    cache_inventory: CacheInventoryAttachment,
    test_precommit_panic_on: Option<std::sync::atomic::AtomicUsize>,
    /// Upcoming [`Self::injected_fault`] calls that panic.
    #[cfg(test)]
    pub(crate) injected_faults: Arc<std::sync::atomic::AtomicUsize>,
}

impl VrpManager {
    /// Create a new VRP manager that receives cache updates and inventory
    /// queries through `cache_inventory`: pass the update handle from
    /// [`CacheInventoryAttachment::new`] to RTR clients and retain its query
    /// handle for inventory readers. Changed tables go to `rib_tx`.
    #[must_use]
    pub fn new(
        cache_inventory: CacheInventoryAttachment,
        rib_tx: mpsc::Sender<ValidationTableUpdate>,
    ) -> Self {
        Self {
            server_tables: HashMap::new(),
            server_aspa_tables: HashMap::new(),
            current_table: None,
            current_aspa_table: None,
            rib_tx,
            readiness_observer: None,
            connectivity_observer: None,
            end_of_data_observer: None,
            record_observer: None,
            fault_observer: None,
            resync_observer: None,
            cache_labeler: None,
            cache_inventory,
            test_precommit_panic_on: None,
            #[cfg(test)]
            injected_faults: Arc::default(),
        }
    }

    /// Observe per-cache readiness: `true` after its accepted data is applied
    /// and both merged validation tables have been updated, `false` when its
    /// data is flushed or expires.
    #[must_use]
    pub fn with_readiness_observer(
        mut self,
        observer: impl Fn(SocketAddr, bool) + Send + Sync + 'static,
    ) -> Self {
        self.readiness_observer = Some(Box::new(observer));
        self
    }

    /// Observe a configured cache's RTR session going up (`true`) or down
    /// (`false`), from the same transitions that set
    /// [`CacheState::connected`]. Independent of readiness: an ordinary
    /// disconnect retains the contribution until expiry, while a flush drops
    /// it at once. Fires only for
    /// caches registered through [`CacheInventoryAttachment`].
    #[must_use]
    pub fn with_connectivity_observer(
        mut self,
        observer: impl Fn(SocketAddr, bool) + Send + Sync + 'static,
    ) -> Self {
        self.connectivity_observer = Some(Box::new(observer));
        self
    }

    /// Observe a configured cache's last accepted End of Data: `Some` with
    /// the monotonic instant [`AcceptedCacheState::age_seconds`] counts from,
    /// after each accepted full or incremental transaction, and `None` when
    /// a flush or expiry drops the retained contribution. An ordinary
    /// disconnect does not fire it, because the contribution is retained.
    /// Fires only for caches registered through [`CacheInventoryAttachment`],
    /// from the updates their clients send on its [`CacheUpdateHandle`].
    #[must_use]
    pub fn with_end_of_data_observer(
        mut self,
        observer: impl Fn(SocketAddr, Option<Instant>) + Send + Sync + 'static,
    ) -> Self {
        self.end_of_data_observer = Some(Box::new(observer));
        self
    }

    /// Observe the retained inventory row and whether its VRP plus ASPA
    /// customer count is still more than 2% below the pre-drop count. Called
    /// after each accepted full table or delta, even if another cache masks
    /// the change in the union. Flush and expiry report `None, false`;
    /// disconnect retains data.
    #[must_use]
    pub fn with_record_observer(
        mut self,
        observer: impl Fn(SocketAddr, Option<AcceptedCacheState>, bool) + Send + Sync + 'static,
    ) -> Self {
        self.record_observer = Some(Box::new(observer));
        self
    }

    /// Observe each panic the manager recovers from; see [`Self::run`].
    #[must_use]
    pub fn with_fault_observer(mut self, observer: impl Fn() + Send + Sync + 'static) -> Self {
        self.fault_observer = Some(Box::new(observer));
        self
    }

    /// Observe a configured cache becoming resync pending (`true`) and its
    /// next full table being applied (`false`). While pending, the manager
    /// keeps using what it last accepted from that cache, until that data's
    /// expiry; see [`Self::run`].
    #[must_use]
    pub fn with_resync_observer(
        mut self,
        observer: impl Fn(SocketAddr, bool) + Send + Sync + 'static,
    ) -> Self {
        self.resync_observer = Some(Box::new(observer));
        self
    }

    /// Inject one panic before the numbered metadata-bearing data update is
    /// staged. Zero disables the injection. For daemon integration tests only;
    /// never enable this in a running service.
    #[doc(hidden)]
    #[must_use]
    pub fn with_test_precommit_panic_on(mut self, update_number: usize) -> Self {
        self.test_precommit_panic_on = Some(std::sync::atomic::AtomicUsize::new(update_number));
        self
    }

    /// Where a test makes the manager panic: before any state changes.
    #[cfg_attr(
        not(test),
        expect(clippy::unused_self, reason = "test-only fault hook")
    )]
    fn injected_fault(&self) {
        #[cfg(test)]
        {
            use std::sync::atomic::Ordering;
            let faults = &self.injected_faults;
            if faults
                .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
                .is_ok()
            {
                panic!("injected VRP manager fault");
            }
        }
    }

    fn notify_records(&mut self, server: SocketAddr) {
        let Some(state) = self.cache_inventory.states.get(&server) else {
            return;
        };
        let accepted = state
            .accepted
            .as_ref()
            .map(|meta| self.accepted_state(server, meta));
        let current = accepted.as_ref().map_or(0, |row| {
            row.vrp_v4_count + row.vrp_v6_count + row.aspa_count
        });
        let previous = state.record_baseline;
        let low =
            accepted.is_some() && crate::record_drop::large_drop(previous as u128, current as u128);
        if low && !state.record_drop {
            let (cache, address) = self.log_fields(server);
            warn!(%cache, server = %address, previous, current, "RPKI cache record count dropped");
        }
        let state = self
            .cache_inventory
            .states
            .get_mut(&server)
            .expect("registered cache");
        state.record_drop = low;
        if !low {
            state.record_baseline = current;
        }
        if let Some(observer) = &self.record_observer {
            self.observe(|| observer(server, accepted, low));
        }
    }

    /// Report the cache's current accepted instant to the End-of-Data
    /// observer, from the same state [`Self::cache_list`] serves.
    fn notify_end_of_data(&self, server: SocketAddr) {
        let Some(state) = self.cache_inventory.states.get(&server) else {
            return;
        };
        let accepted_at = state.accepted.as_ref().map(|m| m.accepted_at);
        if let Some(observer) = &self.end_of_data_observer {
            self.observe(|| observer(server, accepted_at));
        }
    }

    /// Call an embedder's observer. A panic in it is counted and logged as a
    /// fault and costs only that notification: every observer runs after the
    /// state it reports was installed, so the panic says nothing about the
    /// update and must not be handled as a lost one.
    fn observe(&self, notify: impl FnOnce()) {
        // Unwind safety: the manager's state does not depend on observers.
        if std::panic::catch_unwind(std::panic::AssertUnwindSafe(notify)).is_err() {
            error!(
                what = "observer",
                "VRP manager observer panicked; keeping the applied state"
            );
            self.notify_fault();
        }
    }

    fn set_connected(&mut self, server: SocketAddr, connected: bool) {
        let Some(state) = self.cache_inventory.states.get_mut(&server) else {
            return;
        };
        state.connected = connected;
        if let Some(observer) = &self.connectivity_observer {
            self.observe(|| observer(server, connected));
        }
    }

    /// Log the configured name of a cache and the address of its latest
    /// connection, if any, instead of the key that identifies it here.
    #[must_use]
    pub fn with_cache_labeler(
        mut self,
        labeler: impl Fn(SocketAddr) -> (String, Option<SocketAddr>) + Send + Sync + 'static,
    ) -> Self {
        self.cache_labeler = Some(Box::new(labeler));
        self
    }

    fn log_fields(&self, server: SocketAddr) -> (String, String) {
        let (cache, address) = match &self.cache_labeler {
            Some(labeler) => labeler(server),
            None => (server.to_string(), None),
        };
        let address = address.map_or_else(|| cache.clone(), |address| address.to_string());
        (cache, address)
    }

    /// Main event loop.
    ///
    /// Consumes `self` and runs until every [`CacheUpdateHandle`] clone is
    /// dropped (active [`CacheQueryHandle`] clones alone do not keep the actor
    /// alive). Use [`CacheQueryHandle::list`] to inspect per-cache state while
    /// the manager is running.
    ///
    /// A panic while handling one of the [`CacheInventoryAttachment`]'s
    /// messages does not end the manager. Every update is built before
    /// any of it is installed, so the per-cache sets and the published
    /// tables are as they were before the message:
    ///
    /// - A lost full table or serial delta leaves the cache's previous data
    ///   in use and marks the cache resync pending. Its client is asked for
    ///   a full table and sends a Reset Query after its retry interval;
    ///   until that table is applied, the cache's serial deltas are dropped,
    ///   and the manager drops the data it holds at the expiry instant that
    ///   came with it, because the client's own clock now belongs to the
    ///   update that was lost (RFC 8210 section 6: data is not retained past
    ///   the expire interval).
    /// - A lost flush or expiry is carried out again; the cache's data
    ///   leaves the tables. A second panic there ends the manager.
    /// - A panic in an observer is counted as a fault and costs only that
    ///   notification; the update it reported is already installed.
    /// - A lost connectivity change or inventory query costs only itself.
    ///
    /// A panic outside these per-message and read-only query boundaries ends
    /// the manager; there is no proved state checkpoint for a general restart.
    pub async fn run(mut self) {
        let mut updates_open = true;
        while updates_open {
            let held_expiry = self.pending_expiry();
            let inventory = &mut self.cache_inventory;
            tokio::select! {
                biased;
                // First, so held data leaves at its instant whatever else
                // is queued.
                server = async {
                    match held_expiry {
                        Some((at, server)) => {
                            tokio::time::sleep_until(at).await;
                            server
                        }
                        None => std::future::pending().await,
                    }
                } => {
                    let (cache, address) = self.log_fields(server);
                    warn!(
                        %cache,
                        server = %address,
                        "data held for a cache awaiting resynchronization reached its expiry"
                    );
                    self.receive(EnhancedVrpUpdate::Expired { server }).await;
                }
                update = inventory.update_rx.recv() => match update {
                    Some(update) => self.receive(update).await,
                    None => updates_open = false,
                },
                query = inventory.query_rx.recv(), if inventory.query_open => match query {
                    Some(query) => {
                        // Unwind safety: `cache_list` only reads.
                        let list = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                            self.cache_list()
                        }));
                        match list {
                            Ok(list) => { let _ = query.reply.send(list); }
                            Err(_) => self.record_fault("cache inventory query", None),
                        }
                    }
                    None => inventory.query_open = false,
                },
            }
        }
        info!("VRP manager shutting down");
    }

    /// The earliest expiry among the data held for resync-pending caches.
    fn pending_expiry(&self) -> Option<(TokioInstant, SocketAddr)> {
        self.cache_inventory
            .resync_pending
            .iter()
            .filter_map(|server| Some((self.server_tables.get(server)?.expires_at?, *server)))
            .min()
    }

    /// Handle one inventory message, recovering from a panic in it as
    /// [`Self::run`] describes.
    async fn receive(&mut self, update: EnhancedVrpUpdate) {
        let (server, class, what) = match &update {
            EnhancedVrpUpdate::Connected { server }
            | EnhancedVrpUpdate::Disconnected {
                server,
                flush: false,
            } => (*server, UpdateClass::Session, "connectivity change"),
            EnhancedVrpUpdate::Disconnected {
                server,
                flush: true,
            } => (*server, UpdateClass::Removal, "flush"),
            EnhancedVrpUpdate::Expired { server } => (*server, UpdateClass::Removal, "expiry"),
            EnhancedVrpUpdate::Full { server, .. } => (*server, UpdateClass::Data, "full table"),
            EnhancedVrpUpdate::Incremental { server, .. } => {
                (*server, UpdateClass::Data, "serial delta")
            }
        };
        // Unwind safety: the panicked future is never polled again. A data
        // update or a removal mutates only in `commit`, after everything
        // that can panic has run, so the per-cache sets, their charges and
        // deadlines, the inventory rows and the published tables are those
        // of before the message or, for a panic in an observer afterwards,
        // of the fully applied message. A dropped update releases its own
        // record charge.
        if catch_panic(self.handle_enhanced_update(update))
            .await
            .is_some()
        {
            return;
        }
        self.record_fault(what, Some(server));
        match class {
            UpdateClass::Session => {}
            UpdateClass::Data => self.request_resync(server),
            UpdateClass::Removal => {
                // Not caught: if the tables cannot be rebuilt without this
                // cache, nothing can make its data leave on time, and the
                // manager ends instead of holding it.
                self.remove_cache(server).await;
                self.observe_removed(server);
                // No resync request: a client that sends a flush or an
                // expiry has already dropped its epoch, so its next query
                // is a Reset Query, and the manager expires data only for
                // a cache that is already pending.
            }
        }
    }

    fn record_fault(&self, what: &'static str, server: Option<SocketAddr>) {
        let labels = server.map(|server| self.log_fields(server));
        error!(
            what,
            cache = labels
                .as_ref()
                .map(|(cache, _)| tracing::field::display(cache)),
            server = labels
                .as_ref()
                .map(|(_, address)| tracing::field::display(address)),
            "VRP manager panicked handling a message; continuing with its state as before it"
        );
        self.notify_fault();
    }

    fn notify_fault(&self) {
        // Unwind safety: the observer is the embedder's, and the manager's
        // state does not depend on it.
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            if let Some(observer) = &self.fault_observer {
                observer();
            }
        }));
    }

    /// Ask `server`'s client for a full table and hold what the cache last
    /// delivered until it arrives.
    fn request_resync(&mut self, server: SocketAddr) {
        let inventory = &mut self.cache_inventory;
        inventory.resync_pending.insert(server);
        inventory
            .resync_tx
            .send_modify(|requests| *requests.entry(server).or_default() += 1);
        if let Some(observer) = &self.resync_observer {
            self.observe(|| observer(server, true));
        }
    }

    /// Drop `server`'s accepted state and data and redistribute.
    async fn remove_cache(&mut self, server: SocketAddr) {
        // Staged first: a panic there leaves the inventory row untouched.
        let staged = self.stage(VrpUpdate::ServerDown { server }, None);
        if let Some(state) = self.cache_inventory.states.get_mut(&server) {
            state.accepted = None;
        }
        self.distribute(staged).await;
    }

    fn observe_removed(&mut self, server: SocketAddr) {
        self.notify_records(server);
        if let Some(observer) = &self.readiness_observer {
            self.observe(|| observer(server, false));
        }
        self.notify_end_of_data(server);
    }

    fn accepted_state(
        &self,
        server: SocketAddr,
        metadata: &AcceptedMetadata,
    ) -> AcceptedCacheState {
        let table = self.server_tables.get(&server);
        let (vrp_v4_count, vrp_v6_count) = table.map_or((0, 0), ServerVrpTable::counts);
        AcceptedCacheState {
            protocol_version: metadata.version,
            session_id: metadata.session_id,
            serial: metadata.serial,
            vrp_v4_count,
            vrp_v6_count,
            aspa_count: self.server_aspa_tables.get(&server).map_or(0, HashMap::len),
            age_seconds: TokioInstant::from_std(metadata.accepted_at)
                .elapsed()
                .as_secs(),
            effective_expire_seconds: table
                .and_then(|table| table.expires_at)
                .map(|at| at.into_std().duration_since(metadata.accepted_at).as_secs()),
        }
    }

    fn cache_list(&self) -> CacheList {
        self.injected_fault();
        let inventory = &self.cache_inventory;
        let total = inventory.states.len();
        let rows = inventory
            .states
            .iter()
            .take(MAX_CACHE_ROWS)
            .map(|(&server, state)| {
                let accepted = state
                    .accepted
                    .as_ref()
                    .map(|meta| self.accepted_state(server, meta));
                CacheState {
                    server,
                    connected: state.connected,
                    accepted,
                }
            })
            .collect();
        CacheList {
            rows,
            omitted: u64::try_from(total.saturating_sub(MAX_CACHE_ROWS)).unwrap_or(u64::MAX),
        }
    }

    async fn handle_enhanced_update(&mut self, update: EnhancedVrpUpdate) {
        match update {
            EnhancedVrpUpdate::Connected { server } => self.set_connected(server, true),
            EnhancedVrpUpdate::Disconnected { server, flush } => {
                self.set_connected(server, false);
                if flush {
                    self.remove_cache(server).await;
                    self.observe_removed(server);
                }
            }
            EnhancedVrpUpdate::Expired { server } => {
                self.remove_cache(server).await;
                self.observe_removed(server);
            }
            EnhancedVrpUpdate::Full {
                server,
                entries,
                aspa_records,
                charge,
                version,
                session_id,
                serial,
                accepted_at,
                expires_at,
            } => {
                if self
                    .discard_if_expired(server, expires_at, "full table")
                    .await
                {
                    return;
                }
                // The replaced table releases its charge when it is dropped;
                // this one holds the new data's.
                self.handle_accepted_update(
                    VrpUpdate::FullTable {
                        server,
                        entries,
                        aspa_records,
                    },
                    Accepted {
                        charge,
                        expires_at,
                        metadata: AcceptedMetadata {
                            version: Some(version),
                            session_id: Some(session_id),
                            serial: Some(serial),
                            accepted_at,
                        },
                    },
                )
                .await;
                self.notify_end_of_data(server);
            }
            EnhancedVrpUpdate::Incremental {
                server,
                announced,
                withdrawn,
                aspa_announced,
                aspa_withdrawn,
                charge,
                version,
                session_id,
                serial,
                accepted_at,
                expires_at,
            } => {
                if self
                    .discard_if_expired(server, expires_at, "serial delta")
                    .await
                {
                    return;
                }
                if self.cache_inventory.resync_pending.contains(&server) {
                    // An earlier update from this cache was lost, so this
                    // delta's base is not the set held here. Dropping it
                    // releases its charge; the full table that is on its
                    // way replaces the set.
                    let (cache, address) = self.log_fields(server);
                    warn!(%cache, server = %address, serial, "serial delta dropped: cache is awaiting resynchronization");
                    return;
                }
                self.handle_accepted_update(
                    VrpUpdate::IncrementalUpdate {
                        server,
                        announced,
                        withdrawn,
                        aspa_announced,
                        aspa_withdrawn,
                    },
                    Accepted {
                        charge,
                        expires_at,
                        metadata: AcceptedMetadata {
                            version: Some(version),
                            session_id: Some(session_id),
                            serial: Some(serial),
                            accepted_at,
                        },
                    },
                )
                .await;
                self.notify_end_of_data(server);
            }
        }
    }

    /// Drop an update whose absolute expiry already passed before the
    /// manager could apply it, treating it as that cache expiring and
    /// requiring a fresh full table for any later deltas.
    async fn discard_if_expired(
        &mut self,
        server: SocketAddr,
        expires_at: TokioInstant,
        kind: &'static str,
    ) -> bool {
        if TokioInstant::now() < expires_at {
            return false;
        }
        let (cache, address) = self.log_fields(server);
        warn!(
            %cache,
            server = %address,
            update = kind,
            "cache update expired before it was applied; removing its data and requiring resync"
        );
        self.remove_cache(server).await;
        self.observe_removed(server);
        self.request_resync(server);
        true
    }

    /// Apply one data update in two steps: [`Self::stage`] builds everything
    /// that can fail, then [`Self::commit`] installs it with plain inserts. A
    /// panic while staging leaves every per-cache set and both published
    /// tables exactly as they were before the update.
    async fn handle_accepted_update(&mut self, update: VrpUpdate, accepted: Accepted) {
        let server = if let VrpUpdate::IncrementalUpdate {
            server,
            announced,
            withdrawn,
            aspa_announced,
            aspa_withdrawn,
        } = &update
            && announced.is_empty()
            && withdrawn.is_empty()
            && aspa_announced.is_empty()
            && aspa_withdrawn.is_empty()
            && let Some(table) = self.server_tables.get_mut(server)
        {
            // Only renew an existing contribution. Even an empty first
            // table must still initialize both published snapshots.
            Self::accept(table, self.cache_inventory.states.get_mut(server), accepted);
            *server
        } else {
            let staged = self.stage(canonical_update(update), Some(accepted));
            let server = staged.server;
            self.distribute(staged).await;
            server
        };
        self.notify_records(server);
        if let Some(observer) = &self.readiness_observer {
            self.observe(|| observer(server, true));
        }
    }

    /// Commit a staged update and send the tables it changed.
    async fn distribute(&mut self, staged: Staged) {
        let (update, resynchronized) = self.commit(staged);
        if let Some(vrps) = &update.vrps {
            info!(
                v4 = vrps.table.v4_count(),
                v6 = vrps.table.v6_count(),
                total = vrps.table.len(),
                "VRP table updated"
            );
        }
        if let Some(aspas) = &update.aspas {
            info!(records = aspas.table.len(), "ASPA table updated");
        }
        if update.vrps.is_some() || update.aspas.is_some() {
            let _ = self.rib_tx.send(update).await;
        }
        if let (Some(server), Some(observer)) = (resynchronized, &self.resync_observer) {
            self.observe(|| observer(server, false));
        }
    }

    /// Build the cache's next contribution and the merged tables it leads
    /// to, without changing any state.
    #[expect(
        clippy::too_many_lines,
        reason = "one update's sets, tables and deltas are built together, before any is installed"
    )]
    fn stage(&self, update: VrpUpdate, accepted: Option<Accepted>) -> Staged {
        self.injected_fault();
        if accepted.is_some()
            && let Some(countdown) = &self.test_precommit_panic_on
        {
            use std::sync::atomic::Ordering;
            assert!(
                countdown.try_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_sub(1))
                    != Ok(1),
                "injected VRP manager pre-commit panic"
            );
        }
        let old_vrps = |server| self.server_tables.get(server);
        let old_aspas = |server| self.server_aspa_tables.get(server);
        // Whether a cache other than `server` holds `entry`: such an entry
        // stays in the merged table whatever `server` does with it.
        let held_elsewhere = |server: SocketAddr, entry: &VrpEntry| {
            self.server_tables
                .iter()
                .any(|(other, table)| *other != server && table.entries.contains(entry))
        };
        let (server, incremental, vrps, aspas, vrp_delta, changed_customer_asns) = match update {
            VrpUpdate::FullTable {
                server,
                entries,
                aspa_records,
            } => {
                let (cache, address) = self.log_fields(server);
                info!(
                    %cache,
                    server = %address,
                    vrps = entries.len(),
                    aspa = aspa_records.len(),
                    "full table from cache"
                );
                let mut vrps = ServerVrpTable::from_entries(entries);
                // Later PDUs for the same customer ASN replace earlier
                // ones within a full table (8210bis replacement semantics).
                let mut aspas = HashMap::with_capacity(aspa_records.len());
                for record in aspa_records {
                    vrps.announce_aspa(&mut aspas, record);
                }
                // A table that replaces this cache's previous one changes
                // the merged table by exactly the entries the two differ in
                // that no other cache holds (only this cache's set changes,
                // and the merged table is the union), so those are the
                // delta. A cache's first table has no previous set to
                // compare with, and downstream rescans.
                // The ASPA set below is not narrowed the same way: the RIB
                // scans every route for an ASPA update and uses the set only
                // to skip detailed validation, so its size costs nothing.
                let vrp_delta = old_vrps(&server).map(|old| {
                    old.entries
                        .symmetric_difference(&vrps.entries)
                        .filter(|entry| !held_elsewhere(server, entry))
                        .cloned()
                        .collect()
                });
                let changed = old_aspas(&server).map(|old| {
                    old.keys()
                        .chain(aspas.keys())
                        .filter(|customer| old.get(customer) != aspas.get(customer))
                        .copied()
                        .collect()
                });
                (server, false, Some(vrps), Some(aspas), vrp_delta, changed)
            }
            VrpUpdate::IncrementalUpdate {
                server,
                announced,
                withdrawn,
                aspa_announced,
                aspa_withdrawn,
            } => {
                let (cache, address) = self.log_fields(server);
                debug!(
                    %cache,
                    server = %address,
                    vrps_announced = announced.len(),
                    vrps_withdrawn = withdrawn.len(),
                    aspa_announced = aspa_announced.len(),
                    aspa_withdrawn = aspa_withdrawn.len(),
                    "incremental update from cache"
                );
                // VRP incremental. Withdrawals apply before announcements —
                // wire order within the serial was already discarded by the
                // RTR client's flag-bit split. This assumes the cache sends
                // net deltas per serial (RFC 8210 semantics); a pathological
                // "announce X then withdraw X" in one serial would leave X
                // present. Robustness-only: correct caches never send both
                // sides for one record in one serial.
                // The delta is applied to a copy of the cache's
                // set, the same order of work as the merged rebuild below;
                // apply in place with an undo list if deltas ever get hot.
                let mut table =
                    old_vrps(&server).map_or_else(ServerVrpTable::default, |old| ServerVrpTable {
                        entries: old.entries.clone(),
                        v4_count: old.v4_count,
                        v6_count: old.v6_count,
                        providers: old.providers,
                        charge: None,
                        expires_at: None,
                    });
                for w in &withdrawn {
                    table.remove(w);
                }
                // Every merged-table entry that can differ from the previous
                // snapshot is in one of these two lists (only this server's
                // set is mutated, and only by exactly these entries).
                let mut delta = withdrawn.clone();
                delta.extend(announced.iter().cloned());
                for entry in announced {
                    table.insert(entry);
                }

                // ASPA incremental (8210bis semantics): a withdraw (which
                // carries an empty provider set on the wire) removes the
                // customer ASN; an announce replaces the customer's entire
                // provider set.
                let mut aspa_table = old_aspas(&server).cloned().unwrap_or_default();
                let changed_customer_asns = aspa_announced
                    .iter()
                    .chain(&aspa_withdrawn)
                    .map(|record| record.customer_asn)
                    .collect();
                for w in &aspa_withdrawn {
                    if let Some(old) = aspa_table.remove(&w.customer_asn) {
                        table.providers -= old.len().max(1);
                    }
                }
                for a in aspa_announced {
                    table.announce_aspa(&mut aspa_table, a);
                }
                (
                    server,
                    true,
                    Some(table),
                    Some(aspa_table),
                    Some(delta),
                    Some(changed_customer_asns),
                )
            }
            VrpUpdate::ServerDown { server } => {
                let (cache, address) = self.log_fields(server);
                info!(%cache, server = %address, "cache server down — removing entries");
                // Only this cache's set leaves, so the delta is what it
                // alone held: with two caches serving the same data, one
                // of them expiring changes almost nothing. A cache that
                // held nothing changes nothing.
                let vrp_delta = Some(
                    old_vrps(&server)
                        .map(|old| {
                            old.entries
                                .iter()
                                .filter(|entry| !held_elsewhere(server, entry))
                                .cloned()
                                .collect()
                        })
                        .unwrap_or_default(),
                );
                let changed = Some(
                    old_aspas(&server)
                        .map(|old| old.keys().copied().collect())
                        .unwrap_or_default(),
                );
                (server, false, None, None, vrp_delta, changed)
            }
        };
        let update = ValidationTableUpdate {
            vrps: self.stage_vrp_table(server, vrps.as_ref(), vrp_delta),
            aspas: self.stage_aspa_table(server, aspas.as_ref(), changed_customer_asns),
        };
        Staged {
            server,
            incremental,
            vrps,
            aspas,
            update,
            accepted,
        }
    }

    fn accept(
        table: &mut ServerVrpTable,
        state: Option<&mut InternalCacheState>,
        accepted: Accepted,
    ) {
        let mut charge = accepted.charge;
        if let Some(old) = table.charge.take() {
            charge.absorb(old);
        }
        charge.retain(table.entries.len() + table.providers);
        table.charge = Some(charge);
        table.expires_at = Some(accepted.expires_at);
        if let Some(state) = state {
            state.accepted = Some(accepted.metadata);
        }
    }

    /// Install a staged update. Only map inserts and removals: nothing here
    /// can panic part-way, so the per-cache sets and the published tables
    /// always describe one accepted state.
    ///
    /// Returns the tables to distribute and, when a full table just ended
    /// the cache's wait for resynchronization, the cache.
    fn commit(&mut self, staged: Staged) -> (ValidationTableUpdate, Option<SocketAddr>) {
        let Staged {
            server,
            incremental,
            vrps,
            aspas,
            update,
            accepted,
        } = staged;
        let mut resynchronized = None;
        // Drop the replaced sets before returning any of their budget.
        match aspas {
            Some(table) => {
                self.server_aspa_tables.insert(server, table);
            }
            None => {
                self.server_aspa_tables.remove(&server);
            }
        }
        match vrps {
            Some(mut table) => {
                if incremental && let Some(old) = self.server_tables.get_mut(&server) {
                    // A delta extends the data it applies to: the charge
                    // and the deadline stay with it.
                    table.charge = old.charge.take();
                    table.expires_at = old.expires_at;
                }
                let table = self
                    .server_tables
                    .entry(server)
                    .insert_entry(table)
                    .into_mut();
                // Every data update arrives with its acceptance; only a
                // removal is staged without one.
                if let Some(accepted) = accepted {
                    Self::accept(
                        table,
                        self.cache_inventory.states.get_mut(&server),
                        accepted,
                    );
                }
                if !incremental && self.cache_inventory.resync_pending.remove(&server) {
                    resynchronized = Some(server);
                }
            }
            None => {
                self.server_tables.remove(&server);
            }
        }
        if let Some(vrps) = &update.vrps {
            self.current_table = Some(Arc::clone(&vrps.table));
        }
        if let Some(aspas) = &update.aspas {
            self.current_aspa_table = Some(Arc::clone(&aspas.table));
        }
        (update, resynchronized)
    }

    // Full rebuild (clone + sort of every entry) on every update, even a
    // one-entry incremental. Fine at real-world shapes: RTR serial-notify
    // deltas are tiny next to the ~600k-VRP global table, and rebuilds are
    // O(total log total) on a single manager task off the hot path.
    // Revisit with per-family incremental table maintenance only if
    // caches ever stream high-rate deltas.
    /// The merged VRP table once `server`'s set is `next` (`None`: removed),
    /// or `None` when there is nothing new to distribute.
    fn stage_vrp_table(
        &self,
        server: SocketAddr,
        next: Option<&ServerVrpTable>,
        delta: Option<Vec<VrpEntry>>,
    ) -> Option<RpkiTableUpdate> {
        let mut tables = self
            .server_tables
            .iter()
            .filter(|(other, _)| **other != server)
            .map(|(_, table)| table)
            .chain(next)
            .peekable();
        // A pre-accept disconnect must not initialize an authoritative table.
        if self.current_table.is_none() && tables.peek().is_none() {
            return None;
        }
        let merged: Vec<VrpEntry> = tables.flat_map(|v| v.iter().cloned()).collect();
        let table = Arc::new(VrpTable::new(merged));

        // Dropping a suppressed update's delta is sound: suppression proves
        // the merged table did not change, so the last *distributed* snapshot
        // still equals the table any later delta is computed against.
        if self.current_table.as_ref() == Some(&table) {
            debug!("VRP table unchanged — skipping distribution");
            return None;
        }
        Some(RpkiTableUpdate { table, delta })
    }

    /// The merged ASPA table once `server`'s records are `next`, as for
    /// [`Self::stage_vrp_table`].
    fn stage_aspa_table(
        &self,
        server: SocketAddr,
        next: Option<&HashMap<u32, Vec<u32>>>,
        changed_customer_asns: Option<HashSet<u32>>,
    ) -> Option<AspaTableUpdate> {
        let mut tables = self
            .server_aspa_tables
            .iter()
            .filter(|(other, _)| **other != server)
            .map(|(_, table)| table)
            .chain(next)
            .peekable();
        if self.current_aspa_table.is_none() && tables.peek().is_none() {
            return None;
        }
        let merged: Vec<AspaRecord> = tables
            .flat_map(|per_customer| {
                per_customer.iter().map(|(customer, providers)| AspaRecord {
                    customer_asn: *customer,
                    provider_asns: providers.clone(),
                })
            })
            .collect();
        let table = Arc::new(AspaTable::new(merged));
        if self.current_aspa_table.as_ref() == Some(&table) {
            debug!("ASPA table unchanged — skipping distribution");
            return None;
        }
        Some(AspaTableUpdate {
            table,
            changed_customer_asns,
        })
    }

    /// Number of caches with retained VRP data, whether or not connected.
    #[cfg(test)]
    #[must_use]
    fn connected_servers(&self) -> usize {
        self.server_tables.len()
    }
}

/// The update with every VRP keyed by its canonical prefix (host bits
/// cleared). Validation already masks prefixes, so the per-cache set and the
/// distributed delta must use the same identity.
fn canonical_update(update: VrpUpdate) -> VrpUpdate {
    let canonical = |entries: Vec<VrpEntry>| entries.into_iter().map(VrpEntry::canonical).collect();
    match update {
        VrpUpdate::FullTable {
            server,
            entries,
            aspa_records,
        } => VrpUpdate::FullTable {
            server,
            entries: canonical(entries),
            aspa_records,
        },
        VrpUpdate::IncrementalUpdate {
            server,
            announced,
            withdrawn,
            aspa_announced,
            aspa_withdrawn,
        } => VrpUpdate::IncrementalUpdate {
            server,
            announced: canonical(announced),
            withdrawn: canonical(withdrawn),
            aspa_announced,
            aspa_withdrawn,
        },
        other @ VrpUpdate::ServerDown { .. } => other,
    }
}

#[cfg(test)]
mod budget_history;

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use super::*;

    #[derive(Debug, Default, Clone)]
    struct CapturedFields(Vec<(String, String)>);

    impl tracing::field::Visit for CapturedFields {
        fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
            self.0.push((field.name().to_owned(), format!("{value:?}")));
        }

        fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
            self.0.push((field.name().to_owned(), value.to_owned()));
        }
    }

    struct LogCapture(Arc<Mutex<Vec<CapturedFields>>>);

    impl LogCapture {
        fn scoped(self) -> tracing::dispatcher::DefaultGuard {
            static SECOND: std::sync::LazyLock<tracing::Dispatch> =
                std::sync::LazyLock::new(|| {
                    tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default())
                });
            std::sync::LazyLock::force(&SECOND);
            let guard = tracing::subscriber::set_default(self);
            tracing::callsite::rebuild_interest_cache();
            guard
        }
    }

    impl tracing::Subscriber for LogCapture {
        fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
            true
        }

        fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            tracing::span::Id::from_u64(1)
        }

        fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}

        fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}

        fn event(&self, event: &tracing::Event<'_>) {
            let mut fields = CapturedFields::default();
            event.record(&mut fields);
            self.0.lock().unwrap().push(fields);
        }

        fn enter(&self, _: &tracing::span::Id) {}

        fn exit(&self, _: &tracing::span::Id) {}
    }

    fn field_value<'a>(fields: &'a CapturedFields, name: &str) -> Option<&'a str> {
        fields
            .0
            .iter()
            .find(|(field, _)| field == name)
            .map(|(_, value)| value.as_str())
    }

    fn event_with_message<'a>(events: &'a [CapturedFields], message: &str) -> &'a CapturedFields {
        events
            .iter()
            .find(|fields| field_value(fields, "message") == Some(message))
            .unwrap_or_else(|| panic!("missing log event {message:?}: {events:?}"))
    }

    /// An expiry no test reaches unless it means to.
    fn far_expiry() -> TokioInstant {
        TokioInstant::now() + Duration::from_secs(7200)
    }

    fn entry(addr: Ipv4Addr, prefix_len: u8, max_len: u8, asn: u32) -> VrpEntry {
        VrpEntry {
            prefix: IpAddr::V4(addr),
            prefix_len,
            max_len,
            origin_asn: asn,
        }
    }

    fn entry_v6(addr: Ipv6Addr, prefix_len: u8, max_len: u8, asn: u32) -> VrpEntry {
        VrpEntry {
            prefix: IpAddr::V6(addr),
            prefix_len,
            max_len,
            origin_asn: asn,
        }
    }

    fn aspa(customer_asn: u32, provider_asns: &[u32]) -> AspaRecord {
        AspaRecord {
            customer_asn,
            provider_asns: provider_asns.to_vec(),
        }
    }

    /// Reserve room for any of the small synthetic fixtures. Acceptance
    /// trims the reservation to the records in the fixture.
    fn test_charge() -> Reservation {
        static BUDGET: std::sync::OnceLock<Arc<crate::rtr_client::RecordBudget>> =
            std::sync::OnceLock::new();
        Reservation::charged(
            BUDGET.get_or_init(|| crate::rtr_client::RecordBudget::new(usize::MAX)),
            1000,
            0,
        )
    }

    fn server1() -> SocketAddr {
        "10.0.0.1:3323".parse().unwrap()
    }

    fn server2() -> SocketAddr {
        "10.0.0.2:3323".parse().unwrap()
    }

    /// A manager whose cache inventory lists both test caches.
    fn manager(rib_tx: mpsc::Sender<ValidationTableUpdate>) -> VrpManager {
        let (attachment, _updates, _queries) =
            CacheInventoryAttachment::new([server1(), server2()]);
        VrpManager::new(attachment, rib_tx)
    }

    impl VrpManager {
        /// Apply `update` as its cache's client would send it: a data update
        /// as an accepted epoch, a removal as an expiry.
        async fn apply(&mut self, update: VrpUpdate) {
            let update = match update {
                VrpUpdate::FullTable {
                    server,
                    entries,
                    aspa_records,
                } => EnhancedVrpUpdate::Full {
                    server,
                    entries,
                    aspa_records,
                    charge: test_charge(),
                    version: 2,
                    session_id: 7,
                    serial: 1,
                    accepted_at: Instant::now(),
                    expires_at: far_expiry(),
                },
                VrpUpdate::IncrementalUpdate {
                    server,
                    announced,
                    withdrawn,
                    aspa_announced,
                    aspa_withdrawn,
                } => EnhancedVrpUpdate::Incremental {
                    server,
                    announced,
                    withdrawn,
                    aspa_announced,
                    aspa_withdrawn,
                    charge: test_charge(),
                    version: 2,
                    session_id: 7,
                    serial: 1,
                    accepted_at: Instant::now(),
                    expires_at: far_expiry(),
                },
                VrpUpdate::ServerDown { server } => EnhancedVrpUpdate::Expired { server },
            };
            self.handle_enhanced_update(update).await;
        }
    }

    #[test]
    fn cache_query_error_has_stable_error_contract() {
        fn assert_error(error: &dyn std::error::Error) -> String {
            error.to_string()
        }

        assert_eq!(
            assert_error(&CacheQueryError),
            "RPKI cache inventory actor is unavailable"
        );
    }

    #[tokio::test]
    async fn empty_serial_advances_epoch_and_expiry_without_staging_tables() {
        use std::sync::atomic::Ordering;

        let (rib_tx, mut rib_rx) = mpsc::channel(4);
        let mut mgr = manager(rib_tx).with_test_precommit_panic_on(10);
        let server = server1();
        mgr.apply(VrpUpdate::FullTable {
            server,
            entries: vec![entry(Ipv4Addr::new(192, 0, 2, 0), 24, 24, 64_496)],
            aspa_records: vec![AspaRecord {
                customer_asn: 64_496,
                provider_asns: vec![64_497],
            }],
        })
        .await;
        let first = rib_rx.try_recv().unwrap();
        assert!(first.vrps.is_some() && first.aspas.is_some());
        // The existing precommit countdown decrements once per staged
        // data update, before cloning either per-cache table.
        let stages = |mgr: &VrpManager| {
            10 - mgr
                .test_precommit_panic_on
                .as_ref()
                .unwrap()
                .load(Ordering::Relaxed)
        };
        assert_eq!(stages(&mgr), 1);
        let accepted_at = Instant::now();
        let expires_at = TokioInstant::now() + Duration::from_secs(120);
        mgr.handle_enhanced_update(EnhancedVrpUpdate::Incremental {
            server,
            announced: vec![],
            withdrawn: vec![],
            aspa_announced: vec![],
            aspa_withdrawn: vec![],
            charge: test_charge(),
            version: 2,
            session_id: 7,
            serial: 2,
            accepted_at,
            expires_at,
        })
        .await;
        let accepted = mgr.cache_list().rows[0].accepted.clone().unwrap();
        assert_eq!(accepted.serial, Some(2));
        assert_eq!((accepted.vrp_v4_count, accepted.aspa_count), (1, 1));
        assert_eq!(mgr.server_tables[&server].expires_at, Some(expires_at));
        assert!(rib_rx.is_empty());
        assert_eq!(stages(&mgr) - 1, 0, "empty delta staged a full table copy");
    }

    #[tokio::test]
    async fn readiness_follows_completed_retained_contribution_lifecycle() {
        let (rib_tx, mut rib_rx) = mpsc::channel(16);
        let observed = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&observed);
        let mut mgr = manager(rib_tx).with_readiness_observer(move |server, ready| {
            sink.lock().unwrap().push((server, ready));
        });

        mgr.apply(VrpUpdate::FullTable {
            server: server1(),
            entries: vec![],
            aspa_records: vec![],
        })
        .await;
        assert_eq!(*observed.lock().unwrap(), [(server1(), true)]);

        mgr.apply(VrpUpdate::IncrementalUpdate {
            server: server1(),
            announced: vec![entry(Ipv4Addr::new(10, 0, 0, 0), 24, 24, 65001)],
            withdrawn: vec![],
            aspa_announced: vec![],
            aspa_withdrawn: vec![],
        })
        .await;
        let _ = rib_rx.try_recv();
        assert_eq!(observed.lock().unwrap().last(), Some(&(server1(), true)));

        mgr.apply(VrpUpdate::ServerDown { server: server1() }).await;
        assert!(!mgr.server_tables.contains_key(&server1()));
        assert!(!mgr.server_aspa_tables.contains_key(&server1()));
        assert_eq!(observed.lock().unwrap().last(), Some(&(server1(), false)));
    }

    #[tokio::test]
    async fn record_drop_tracks_consecutive_sets_until_recovery_or_expiry() {
        let (tx, _rx) = mpsc::channel(16);
        let seen = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&seen);
        let mut mgr = manager(tx).with_record_observer(move |_, row, low| {
            sink.lock()
                .unwrap()
                .push((row.map(|r| r.vrp_v4_count), low));
        });
        let server = server1();
        let full = |n| VrpUpdate::FullTable {
            server,
            entries: (0..n).map(host).collect(),
            aspa_records: vec![],
        };
        mgr.apply(full(102)).await;
        mgr.apply(full(100)).await; // small loss: move the baseline
        mgr.apply(full(97)).await;
        mgr.handle_enhanced_update(EnhancedVrpUpdate::Disconnected {
            server,
            flush: false,
        })
        .await;
        mgr.handle_enhanced_update(EnhancedVrpUpdate::Connected { server })
            .await;
        mgr.apply(full(97)).await;
        mgr.apply(full(98)).await; // exactly 98% of the pre-drop count
        mgr.apply(full(0)).await;
        mgr.apply(VrpUpdate::ServerDown { server }).await;
        mgr.apply(full(1)).await;

        // 48 IPv4 VRPs and one ASPA customer stay fixed. Losing two
        // IPv6 VRPs trips the alert; losing one of 50 is exactly 2%.
        for v6_count in [2, 0, 2, 1, 0] {
            let mut entries: Vec<_> = (0..48).map(host).collect();
            for i in 0..v6_count {
                let addr = Ipv6Addr::new(0x2001, 0xdb8, i, 0, 0, 0, 0, 0);
                entries.push(entry_v6(addr, 48, 48, 65001));
            }
            mgr.apply(VrpUpdate::FullTable {
                server,
                entries,
                aspa_records: vec![aspa(65001, &[65002])],
            })
            .await;
        }
        assert_eq!(
            *seen.lock().unwrap(),
            [
                (Some(102), false),
                (Some(100), false),
                (Some(97), true),
                (Some(97), true),
                (Some(98), false),
                (Some(0), true),
                (None, false),
                (Some(1), false),
                (Some(48), false),
                (Some(48), true),
                (Some(48), false),
                (Some(48), false),
                (Some(48), false),
            ]
        );
    }

    #[tokio::test]
    async fn full_table_from_single_server() {
        let (rib_tx, mut rib_rx) = mpsc::channel(16);
        let mut mgr = manager(rib_tx);

        let entries = vec![
            entry(Ipv4Addr::new(10, 0, 0, 0), 24, 24, 65001),
            entry(Ipv4Addr::new(192, 168, 0, 0), 16, 24, 65002),
        ];

        mgr.apply(VrpUpdate::FullTable {
            server: server1(),
            entries,
            aspa_records: vec![],
        })
        .await;

        let update = rib_rx.try_recv().unwrap().vrps.unwrap();
        assert_eq!(update.table.len(), 2);
        assert!(
            update.delta.is_none(),
            "full snapshot must not carry a delta"
        );
    }

    #[tokio::test]
    async fn merge_from_two_servers_deduplicates() {
        let (rib_tx, mut rib_rx) = mpsc::channel(16);
        let mut mgr = manager(rib_tx);

        let shared = entry(Ipv4Addr::new(10, 0, 0, 0), 24, 24, 65001);

        mgr.apply(VrpUpdate::FullTable {
            server: server1(),
            entries: vec![shared.clone()],
            aspa_records: vec![],
        })
        .await;
        let _ = rib_rx.try_recv(); // consume first update

        mgr.apply(VrpUpdate::FullTable {
            server: server2(),
            entries: vec![
                shared, // duplicate
                entry(Ipv4Addr::new(10, 1, 0, 0), 24, 24, 65002),
            ],
            aspa_records: vec![],
        })
        .await;

        let update = rib_rx.try_recv().unwrap().vrps.unwrap();
        assert_eq!(update.table.len(), 2);
    }

    /// RTR v1 accepts Prefix PDUs with host bits set, and validation masks
    /// them. A cache that announces a VRP with host bits and then withdraws
    /// the canonical form must leave nothing behind, and the same VRP sent
    /// both ways counts once.
    #[tokio::test]
    async fn host_bit_prefixes_share_the_canonical_identity() {
        let (rib_tx, mut rib_rx) = mpsc::channel(16);
        let mut mgr = manager(rib_tx);
        let host_bits = entry(Ipv4Addr::new(10, 0, 0, 1), 8, 8, 65001);
        let canonical = entry(Ipv4Addr::new(10, 0, 0, 0), 8, 8, 65001);
        let other = entry(Ipv4Addr::new(192, 0, 2, 0), 24, 24, 65002);

        mgr.apply(VrpUpdate::FullTable {
            server: server1(),
            entries: vec![host_bits.clone(), canonical.clone(), other.clone()],
            aspa_records: vec![],
        })
        .await;
        let update = rib_rx.try_recv().unwrap().vrps.unwrap();
        assert_eq!(update.table.len(), 2, "one VRP sent two ways counted twice");

        mgr.apply(VrpUpdate::IncrementalUpdate {
            server: server1(),
            announced: vec![],
            withdrawn: vec![canonical],
            aspa_announced: vec![],
            aspa_withdrawn: vec![],
        })
        .await;
        let update = rib_rx.try_recv().unwrap().vrps.unwrap();
        assert_eq!(
            update.table.len(),
            1,
            "the withdrawn VRP still authorizes its prefix through the host-bit copy"
        );
        assert_eq!(mgr.server_tables[&server1()].counts(), (1, 0));
    }

    #[tokio::test]
    async fn incremental_update_adds_and_removes() {
        let (rib_tx, mut rib_rx) = mpsc::channel(16);
        let mut mgr = manager(rib_tx);

        let e1 = entry(Ipv4Addr::new(10, 0, 0, 0), 24, 24, 65001);
        let e2 = entry(Ipv4Addr::new(10, 1, 0, 0), 24, 24, 65002);
        let e3 = entry(Ipv4Addr::new(10, 2, 0, 0), 24, 24, 65003);

        mgr.apply(VrpUpdate::FullTable {
            server: server1(),
            entries: vec![e1.clone(), e2.clone()],
            aspa_records: vec![],
        })
        .await;
        let _ = rib_rx.try_recv();

        mgr.apply(VrpUpdate::IncrementalUpdate {
            server: server1(),
            announced: vec![e3.clone()],
            withdrawn: vec![e1.clone()],
            aspa_announced: vec![],
            aspa_withdrawn: vec![],
        })
        .await;

        let update = rib_rx.try_recv().unwrap().vrps.unwrap();
        assert_eq!(update.table.len(), 2); // e2 + e3
        // Incremental sync carries exactly the withdrawn + announced entries.
        let delta = update.delta.expect("incremental sync must carry a delta");
        assert_eq!(delta.len(), 2);
        assert!(delta.contains(&e1) && delta.contains(&e3));
    }

    #[tokio::test]
    async fn server_down_removes_entries() {
        let (rib_tx, mut rib_rx) = mpsc::channel(16);
        let mut mgr = manager(rib_tx);

        mgr.apply(VrpUpdate::FullTable {
            server: server1(),
            entries: vec![entry(Ipv4Addr::new(10, 0, 0, 0), 24, 24, 65001)],
            aspa_records: vec![],
        })
        .await;
        let _ = rib_rx.try_recv();

        mgr.apply(VrpUpdate::FullTable {
            server: server2(),
            entries: vec![entry(Ipv4Addr::new(10, 1, 0, 0), 24, 24, 65002)],
            aspa_records: vec![],
        })
        .await;
        let _ = rib_rx.try_recv();

        mgr.apply(VrpUpdate::ServerDown { server: server1() }).await;

        let update = rib_rx.try_recv().unwrap().vrps.unwrap();
        assert_eq!(update.table.len(), 1);
        assert_eq!(
            update.delta,
            Some(vec![entry(Ipv4Addr::new(10, 0, 0, 0), 24, 24, 65001)]),
            "server loss changes exactly what that server held"
        );
    }

    #[tokio::test]
    async fn empty_table_after_all_servers_down() {
        let (rib_tx, mut rib_rx) = mpsc::channel(16);
        let mut mgr = manager(rib_tx);

        mgr.apply(VrpUpdate::FullTable {
            server: server1(),
            entries: vec![entry(Ipv4Addr::new(10, 0, 0, 0), 24, 24, 65001)],
            aspa_records: vec![],
        })
        .await;
        let _ = rib_rx.try_recv();

        mgr.apply(VrpUpdate::ServerDown { server: server1() }).await;

        let update = rib_rx.try_recv().unwrap().vrps.unwrap();
        assert!(update.table.is_empty());
    }

    #[tokio::test]
    async fn unchanged_table_does_not_redistribute() {
        let (rib_tx, mut rib_rx) = mpsc::channel(16);
        let mut mgr = manager(rib_tx);

        let entries = vec![entry(Ipv4Addr::new(10, 0, 0, 0), 24, 24, 65001)];

        mgr.apply(VrpUpdate::FullTable {
            server: server1(),
            entries: entries.clone(),
            aspa_records: vec![],
        })
        .await;
        let _ = rib_rx.try_recv().unwrap();

        mgr.apply(VrpUpdate::FullTable {
            server: server1(),
            entries,
            aspa_records: vec![],
        })
        .await;

        assert!(rib_rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn first_empty_validation_tables_published_once() {
        for first_update in [
            VrpUpdate::FullTable {
                server: server1(),
                entries: vec![],
                aspa_records: vec![],
            },
            VrpUpdate::IncrementalUpdate {
                server: server1(),
                announced: vec![],
                withdrawn: vec![],
                aspa_announced: vec![],
                aspa_withdrawn: vec![],
            },
        ] {
            let (rib_tx, mut rib_rx) = mpsc::channel(16);
            let mut mgr = manager(rib_tx);

            // A disconnected cache that never supplied data is still unavailable.
            mgr.apply(VrpUpdate::ServerDown { server: server1() }).await;
            assert_eq!(
                rib_rx.try_recv().unwrap_err(),
                mpsc::error::TryRecvError::Empty
            );

            mgr.apply(first_update).await;
            let update = rib_rx.try_recv().expect("first accepted empty tables");
            assert!(update.vrps.unwrap().table.is_empty());
            assert!(update.aspas.unwrap().table.is_empty());

            // Identical full/incremental replays and removal/reconnection of an
            // empty contribution do not republish the initialized merged table.
            for update in [
                VrpUpdate::FullTable {
                    server: server1(),
                    entries: vec![],
                    aspa_records: vec![],
                },
                VrpUpdate::IncrementalUpdate {
                    server: server1(),
                    announced: vec![],
                    withdrawn: vec![],
                    aspa_announced: vec![],
                    aspa_withdrawn: vec![],
                },
                VrpUpdate::ServerDown { server: server1() },
                VrpUpdate::FullTable {
                    server: server1(),
                    entries: vec![],
                    aspa_records: vec![],
                },
            ] {
                mgr.apply(update).await;
                assert_eq!(
                    rib_rx.try_recv().unwrap_err(),
                    mpsc::error::TryRecvError::Empty
                );
            }
        }
    }

    #[tokio::test]
    async fn aspa_full_table_distributed() {
        let (rib_tx, mut rib_rx) = mpsc::channel(16);
        let mut mgr = manager(rib_tx);

        mgr.apply(VrpUpdate::FullTable {
            server: server1(),
            entries: vec![],
            aspa_records: vec![AspaRecord {
                customer_asn: 65001,
                provider_asns: vec![65002, 65003],
            }],
        })
        .await;

        let update = rib_rx.try_recv().unwrap().aspas.unwrap();
        assert_eq!(update.table.len(), 1);
    }

    #[tokio::test]
    async fn aspa_update_change_scope_follows_update_kind() {
        let (rib_tx, mut rib_rx) = mpsc::channel(16);
        let mut mgr = manager(rib_tx);

        mgr.apply(VrpUpdate::FullTable {
            server: server1(),
            entries: vec![],
            aspa_records: vec![
                AspaRecord {
                    customer_asn: 65001,
                    provider_asns: vec![65101],
                },
                AspaRecord {
                    customer_asn: 65002,
                    provider_asns: vec![65102],
                },
            ],
        })
        .await;
        assert!(
            rib_rx
                .try_recv()
                .unwrap()
                .aspas
                .unwrap()
                .changed_customer_asns
                .is_none()
        );

        mgr.apply(VrpUpdate::IncrementalUpdate {
            server: server1(),
            announced: vec![],
            withdrawn: vec![],
            aspa_announced: vec![AspaRecord {
                customer_asn: 65001,
                provider_asns: vec![65111],
            }],
            aspa_withdrawn: vec![AspaRecord {
                customer_asn: 65002,
                provider_asns: vec![],
            }],
        })
        .await;
        assert_eq!(
            rib_rx
                .try_recv()
                .unwrap()
                .aspas
                .unwrap()
                .changed_customer_asns
                .unwrap(),
            HashSet::from_iter([65001, 65002])
        );

        mgr.apply(VrpUpdate::ServerDown { server: server1() }).await;
        assert_eq!(
            rib_rx
                .try_recv()
                .unwrap()
                .aspas
                .unwrap()
                .changed_customer_asns
                .unwrap(),
            HashSet::from_iter([65001]),
            "server loss changes exactly the customers that server held"
        );
    }

    #[tokio::test]
    async fn aspa_server_down_clears() {
        let (rib_tx, mut rib_rx) = mpsc::channel(16);
        let mut mgr = manager(rib_tx);

        mgr.apply(VrpUpdate::FullTable {
            server: server1(),
            entries: vec![],
            aspa_records: vec![AspaRecord {
                customer_asn: 65001,
                provider_asns: vec![65002],
            }],
        })
        .await;
        let _ = rib_rx.try_recv();

        mgr.apply(VrpUpdate::ServerDown { server: server1() }).await;

        let update = rib_rx.try_recv().unwrap().aspas.unwrap();
        assert!(update.table.is_empty());
    }

    /// Transient disconnect (`flush: false`) retains ASPA records until
    /// replacement or expiry; both `Expired` and `Disconnected { flush: true }`
    /// clear the cache's ASPA records and publish the removed customer ASNs.
    #[tokio::test]
    async fn aspa_disconnect_retains_until_flush_or_expiry_and_emits_changed_customers() {
        let (rib_tx, mut rib_rx) = mpsc::channel(16);
        let mut mgr = manager(rib_tx);

        let full = || EnhancedVrpUpdate::Full {
            charge: test_charge(),
            server: server1(),
            entries: vec![],
            aspa_records: vec![AspaRecord {
                customer_asn: 65001,
                provider_asns: vec![65002],
            }],
            version: 2,
            session_id: 7,
            serial: 1,
            accepted_at: Instant::now(),
            expires_at: far_expiry(),
        };

        mgr.handle_enhanced_update(full()).await;
        let initial = rib_rx.try_recv().unwrap().aspas.unwrap();
        assert_eq!(initial.table.len(), 1);
        assert!(initial.changed_customer_asns.is_none());

        // Transient disconnect without flush retains the ASPA table.
        mgr.handle_enhanced_update(EnhancedVrpUpdate::Disconnected {
            server: server1(),
            flush: false,
        })
        .await;
        assert!(rib_rx.try_recv().is_err());

        // Expiry clears the cache's ASPA records and names the affected CAS.
        mgr.handle_enhanced_update(EnhancedVrpUpdate::Expired { server: server1() })
            .await;
        let expired = rib_rx.try_recv().unwrap().aspas.unwrap();
        assert!(expired.table.is_empty());
        assert_eq!(
            expired.changed_customer_asns,
            Some([65001].into_iter().collect())
        );

        // Reload and then disconnect with flush (fatal corrupt-data path).
        mgr.handle_enhanced_update(full()).await;
        let reloaded = rib_rx.try_recv().unwrap().aspas.unwrap();
        assert_eq!(reloaded.table.len(), 1);
        mgr.handle_enhanced_update(EnhancedVrpUpdate::Disconnected {
            server: server1(),
            flush: true,
        })
        .await;
        let flushed = rib_rx.try_recv().unwrap().aspas.unwrap();
        assert!(flushed.table.is_empty());
        assert_eq!(
            flushed.changed_customer_asns,
            Some([65001].into_iter().collect())
        );
    }

    #[tokio::test]
    async fn aspa_reannounce_replaces_provider_set() {
        use crate::aspa::ProviderAuth;

        let (rib_tx, mut rib_rx) = mpsc::channel(16);
        let mut mgr = manager(rib_tx);

        mgr.apply(VrpUpdate::FullTable {
            server: server1(),
            entries: vec![],
            aspa_records: vec![AspaRecord {
                customer_asn: 65001,
                provider_asns: vec![65002, 65003],
            }],
        })
        .await;
        let _ = rib_rx.try_recv().unwrap().aspas.unwrap();

        // Re-announce with a different provider set: the new set REPLACES
        // the old one (8210bis), it does not merge.
        mgr.apply(VrpUpdate::IncrementalUpdate {
            server: server1(),
            announced: vec![],
            withdrawn: vec![],
            aspa_announced: vec![AspaRecord {
                customer_asn: 65001,
                provider_asns: vec![65004],
            }],
            aspa_withdrawn: vec![],
        })
        .await;
        let update = rib_rx.try_recv().unwrap().aspas.unwrap();
        assert_eq!(
            update.table.authorized(65001, 65004),
            ProviderAuth::ProviderPlus
        );
        assert_eq!(
            update.table.authorized(65001, 65002),
            ProviderAuth::NotProviderPlus
        );
        assert_eq!(
            update.table.authorized(65001, 65003),
            ProviderAuth::NotProviderPlus
        );
    }

    #[tokio::test]
    async fn aspa_empty_provider_withdraw_removes_customer() {
        use crate::aspa::ProviderAuth;

        let (rib_tx, mut rib_rx) = mpsc::channel(16);
        let mut mgr = manager(rib_tx);

        mgr.apply(VrpUpdate::FullTable {
            server: server1(),
            entries: vec![],
            aspa_records: vec![AspaRecord {
                customer_asn: 65001,
                provider_asns: vec![65002],
            }],
        })
        .await;
        let _ = rib_rx.try_recv().unwrap().aspas.unwrap();

        // 8210bis withdraw carries an empty provider set and withdraws the
        // whole customer ASN.
        mgr.apply(VrpUpdate::IncrementalUpdate {
            server: server1(),
            announced: vec![],
            withdrawn: vec![],
            aspa_announced: vec![],
            aspa_withdrawn: vec![AspaRecord {
                customer_asn: 65001,
                provider_asns: vec![],
            }],
        })
        .await;
        let update = rib_rx.try_recv().unwrap().aspas.unwrap();
        assert!(update.table.is_empty());
        assert_eq!(
            update.table.authorized(65001, 65002),
            ProviderAuth::NoAttestation
        );
    }

    #[tokio::test]
    async fn aspa_full_table_last_record_per_customer_wins() {
        use crate::aspa::ProviderAuth;

        let (rib_tx, mut rib_rx) = mpsc::channel(16);
        let mut mgr = manager(rib_tx);

        mgr.apply(VrpUpdate::FullTable {
            server: server1(),
            entries: vec![],
            aspa_records: vec![
                AspaRecord {
                    customer_asn: 65001,
                    provider_asns: vec![65002],
                },
                AspaRecord {
                    customer_asn: 65001,
                    provider_asns: vec![65003],
                },
            ],
        })
        .await;
        let update = rib_rx.try_recv().unwrap().aspas.unwrap();
        assert_eq!(
            update.table.authorized(65001, 65003),
            ProviderAuth::ProviderPlus
        );
        assert_eq!(
            update.table.authorized(65001, 65002),
            ProviderAuth::NotProviderPlus
        );
    }

    #[tokio::test]
    async fn cache_logs_use_configured_name_and_connected_address() {
        let (rib_tx, _rib_rx) = mpsc::channel(16);
        let (attachment, _updates, _queries) = CacheInventoryAttachment::new([server1()]);
        let mut mgr = VrpManager::new(attachment, rib_tx).with_cache_labeler(|_| {
            (
                "cache.example:3323".to_string(),
                Some("172.30.108.20:3323".parse().unwrap()),
            )
        });
        mgr.handle_enhanced_update(EnhancedVrpUpdate::Connected { server: server1() })
            .await;
        let captured = Arc::new(Mutex::new(Vec::new()));
        let _guard = LogCapture(Arc::clone(&captured)).scoped();
        mgr.handle_enhanced_update(EnhancedVrpUpdate::Full {
            charge: test_charge(),
            expires_at: far_expiry(),
            server: server1(),
            entries: vec![host(1)],
            aspa_records: vec![],
            version: 2,
            session_id: 7,
            serial: 11,
            accepted_at: Instant::now(),
        })
        .await;
        let events = captured.lock().unwrap().clone();
        let full = events
            .iter()
            .find(|fields| field_value(fields, "message") == Some("full table from cache"))
            .unwrap_or_else(|| panic!("missing full table log: {events:?}"));
        assert_eq!(field_value(full, "cache"), Some("cache.example:3323"));
        assert_eq!(field_value(full, "server"), Some("172.30.108.20:3323"));
        assert!(
            full.0
                .iter()
                .all(|(_, value)| value != &server1().to_string()),
            "internal key leaked into log event: {full:?}"
        );
    }

    #[tokio::test]
    async fn cache_inventory_tracks_atomic_epochs_retention_and_flush() {
        let (rib_tx, _rib_rx) = mpsc::channel(16);
        let (attachment, _updates, _queries) = CacheInventoryAttachment::new([server1()]);
        let mut mgr = VrpManager::new(attachment, rib_tx);

        mgr.handle_enhanced_update(EnhancedVrpUpdate::Connected { server: server1() })
            .await;
        mgr.handle_enhanced_update(EnhancedVrpUpdate::Full {
            charge: test_charge(),
            expires_at: far_expiry(),
            server: server1(),
            entries: vec![
                entry(Ipv4Addr::new(192, 0, 2, 0), 24, 24, 64_496),
                entry_v6("2001:db8::".parse().unwrap(), 32, 48, 64_496),
            ],
            aspa_records: vec![AspaRecord {
                customer_asn: 64_496,
                provider_asns: vec![64_497],
            }],
            version: 2,
            session_id: 7,
            serial: 11,
            accepted_at: Instant::now()
                .checked_sub(std::time::Duration::from_secs(3))
                .unwrap_or_else(Instant::now),
        })
        .await;
        let row = mgr.cache_list().rows.pop().unwrap();
        assert!(row.connected);
        let accepted = row.accepted.unwrap();
        assert_eq!(
            (
                accepted.protocol_version,
                accepted.session_id,
                accepted.serial
            ),
            (Some(2), Some(7), Some(11))
        );
        assert_eq!(
            (
                accepted.vrp_v4_count,
                accepted.vrp_v6_count,
                accepted.aspa_count
            ),
            (1, 1, 1)
        );
        assert!(accepted.age_seconds >= 3);

        mgr.handle_enhanced_update(EnhancedVrpUpdate::Disconnected {
            server: server1(),
            flush: false,
        })
        .await;
        let retained = mgr.cache_list().rows.pop().unwrap();
        assert!(!retained.connected);
        assert!(retained.accepted.is_some());
        let prefix = rustbgpd_wire::Prefix::V4(rustbgpd_wire::Ipv4Prefix::new(
            Ipv4Addr::new(192, 0, 2, 0),
            24,
        ));
        let table = mgr.current_table.as_ref().unwrap();
        assert_eq!(
            table.validate(&prefix, 64_496),
            rustbgpd_wire::RpkiValidation::Valid
        );

        mgr.handle_enhanced_update(EnhancedVrpUpdate::Connected { server: server1() })
            .await;
        mgr.handle_enhanced_update(EnhancedVrpUpdate::Incremental {
            charge: test_charge(),
            server: server1(),
            announced: vec![
                // Duplicate announcement must not inflate the v6 count.
                entry_v6("2001:db8::".parse().unwrap(), 32, 48, 64_496),
                entry(Ipv4Addr::new(198, 51, 100, 0), 24, 24, 64_497),
            ],
            withdrawn: vec![
                entry(Ipv4Addr::new(192, 0, 2, 0), 24, 24, 64_496),
                // Absent withdrawal must not deflate the v4 count.
                entry(Ipv4Addr::new(203, 0, 113, 0), 24, 24, 64_498),
            ],
            aspa_announced: vec![],
            aspa_withdrawn: vec![],
            version: 2,
            session_id: 7,
            serial: 12,
            accepted_at: Instant::now(),
            expires_at: far_expiry(),
        })
        .await;
        assert_eq!(
            mgr.cache_list().rows[0].accepted.as_ref().unwrap().serial,
            Some(12)
        );
        let accepted = mgr.cache_list().rows[0].accepted.clone().unwrap();
        assert_eq!((accepted.vrp_v4_count, accepted.vrp_v6_count), (1, 1));

        mgr.handle_enhanced_update(EnhancedVrpUpdate::Disconnected {
            server: server1(),
            flush: true,
        })
        .await;
        let flushed = mgr.cache_list().rows.pop().unwrap();
        assert!(!flushed.connected);
        assert!(flushed.accepted.is_none());
        assert_eq!(mgr.connected_servers(), 0);
    }

    /// Connectivity and readiness are separate per-cache signals: an
    /// ordinary disconnect drops connectivity while the retained
    /// contribution stays ready, and neither expiry nor a flush reconnects.
    /// Driving connectivity from the readiness transitions makes the
    /// disconnected-but-ready assertion red.
    #[tokio::test]
    async fn connectivity_observer_is_independent_of_readiness() {
        let (rib_tx, _rib_rx) = mpsc::channel(16);
        let (attachment, _updates, _queries) = CacheInventoryAttachment::new([server1()]);
        let gauges = Arc::new(Mutex::new(HashMap::<(&str, SocketAddr), bool>::new()));
        let (ready_sink, connected_sink) = (Arc::clone(&gauges), Arc::clone(&gauges));
        let mut mgr = VrpManager::new(attachment, rib_tx)
            .with_readiness_observer(move |server, ready| {
                ready_sink.lock().unwrap().insert(("ready", server), ready);
            })
            .with_connectivity_observer(move |server, connected| {
                connected_sink
                    .lock()
                    .unwrap()
                    .insert(("connected", server), connected);
            });
        let full = || EnhancedVrpUpdate::Full {
            charge: test_charge(),
            server: server1(),
            entries: vec![entry(Ipv4Addr::new(192, 0, 2, 0), 24, 24, 64_496)],
            aspa_records: vec![],
            version: 2,
            session_id: 7,
            serial: 11,
            accepted_at: Instant::now(),
            expires_at: far_expiry(),
        };
        let state = |gauges: &Mutex<HashMap<(&str, SocketAddr), bool>>| {
            let gauges = gauges.lock().unwrap();
            (
                gauges.get(&("connected", server1())).copied(),
                gauges.get(&("ready", server1())).copied(),
            )
        };

        mgr.handle_enhanced_update(EnhancedVrpUpdate::Connected { server: server1() })
            .await;
        assert_eq!(state(&gauges), (Some(true), None));
        mgr.handle_enhanced_update(full()).await;
        assert_eq!(state(&gauges), (Some(true), Some(true)));

        mgr.handle_enhanced_update(EnhancedVrpUpdate::Disconnected {
            server: server1(),
            flush: false,
        })
        .await;
        assert_eq!(state(&gauges), (Some(false), Some(true)));
        mgr.handle_enhanced_update(EnhancedVrpUpdate::Expired { server: server1() })
            .await;
        assert_eq!(state(&gauges), (Some(false), Some(false)));

        mgr.handle_enhanced_update(EnhancedVrpUpdate::Connected { server: server1() })
            .await;
        mgr.handle_enhanced_update(full()).await;
        assert_eq!(state(&gauges), (Some(true), Some(true)));
        mgr.handle_enhanced_update(EnhancedVrpUpdate::Disconnected {
            server: server1(),
            flush: true,
        })
        .await;
        assert_eq!(state(&gauges), (Some(false), Some(false)));

        // Only configured caches have a connectivity series.
        mgr.handle_enhanced_update(EnhancedVrpUpdate::Connected { server: server2() })
            .await;
        assert!(
            !gauges
                .lock()
                .unwrap()
                .contains_key(&("connected", server2()))
        );
    }

    /// The End-of-Data observer carries the exact instant `ListCaches` ages
    /// from, survives an ordinary disconnect, and is cleared by both a flush
    /// and an expiry. Dropping the notify on either clearing path, or
    /// reporting a fresh `Instant::now()` instead of the accepted instant,
    /// turns this red.
    /// A cache's record charge lives with its data in the manager: a full
    /// table releases the charge of the table it replaces, a delta adds to
    /// it, and a flush releases it.
    #[tokio::test]
    async fn table_charge_is_released_when_the_data_is_replaced_or_removed() {
        let budget = crate::rtr_client::RecordBudget::new(10);
        let (rib_tx, mut rib_rx) = mpsc::channel(16);
        let (attachment, _updates, _queries) = CacheInventoryAttachment::new([server1()]);
        let mut mgr = VrpManager::new(attachment, rib_tx);
        let full = |records: u8| EnhancedVrpUpdate::Full {
            charge: Reservation::charged(&budget, records.into(), 0),
            server: server1(),
            entries: (0..records).map(host).collect(),
            aspa_records: vec![],
            version: 2,
            session_id: 7,
            serial: 11,
            accepted_at: Instant::now(),
            expires_at: far_expiry(),
        };

        mgr.handle_enhanced_update(full(3)).await;
        assert_eq!(budget.used(), 3);
        let slow_reader = rib_rx.recv().await.unwrap().vrps.unwrap().table;
        let replacement = full(2);
        assert_eq!(
            budget.used(),
            5,
            "a queued table is charged beside the held one"
        );
        mgr.handle_enhanced_update(replacement).await;
        assert_eq!(budget.used(), 2, "the replaced table released its charge");

        // A delta with one announcement and two withdrawals: the withdrawals
        // are charged while it waits, and released once it is applied.
        let delta = EnhancedVrpUpdate::Incremental {
            charge: Reservation::charged(&budget, 1, 2),
            server: server1(),
            announced: vec![entry(Ipv4Addr::new(192, 0, 2, 128), 25, 25, 64_496)],
            withdrawn: vec![
                entry(Ipv4Addr::new(198, 51, 100, 0), 24, 24, 64_496),
                entry(Ipv4Addr::new(203, 0, 113, 0), 24, 24, 64_496),
            ],
            aspa_announced: vec![],
            aspa_withdrawn: vec![],
            version: 2,
            session_id: 7,
            serial: 12,
            accepted_at: Instant::now(),
            expires_at: far_expiry(),
        };
        assert_eq!(budget.used(), 5);
        mgr.handle_enhanced_update(delta).await;
        assert_eq!(budget.used(), 3, "applied withdrawals stayed charged");

        mgr.handle_enhanced_update(EnhancedVrpUpdate::Disconnected {
            server: server1(),
            flush: true,
        })
        .await;
        assert_eq!(budget.used(), 0, "a flush released the cache's charge");
        assert!(covers(&slow_reader, 2), "the old snapshot remains usable");
    }

    #[tokio::test]
    async fn end_of_data_observer_tracks_accepted_instant_until_flush_or_expiry() {
        let (rib_tx, _rib_rx) = mpsc::channel(16);
        let (attachment, _updates, _queries) = CacheInventoryAttachment::new([server1()]);
        let events = Arc::new(Mutex::new(Vec::<(SocketAddr, Option<Instant>)>::new()));
        let sink = Arc::clone(&events);
        let mut mgr = VrpManager::new(attachment, rib_tx).with_end_of_data_observer(
            move |server, accepted_at| {
                sink.lock().unwrap().push((server, accepted_at));
            },
        );
        let earlier = |secs| {
            Instant::now()
                .checked_sub(Duration::from_secs(secs))
                .unwrap()
        };
        let full = |server, accepted_at| EnhancedVrpUpdate::Full {
            charge: test_charge(),
            server,
            entries: vec![entry(Ipv4Addr::new(192, 0, 2, 0), 24, 24, 64_496)],
            aspa_records: vec![],
            version: 2,
            session_id: 7,
            serial: 11,
            accepted_at,
            expires_at: far_expiry(),
        };
        let last = || *events.lock().unwrap().last().unwrap();

        let first = earlier(30);
        mgr.handle_enhanced_update(full(server1(), first)).await;
        assert_eq!(last(), (server1(), Some(first)));
        let listed = mgr.cache_list().rows[0].accepted.clone().unwrap();
        assert!(
            listed.age_seconds >= 30,
            "ListCaches ages from the same instant"
        );

        // An ordinary disconnect retains the contribution: no event.
        let count = events.lock().unwrap().len();
        mgr.handle_enhanced_update(EnhancedVrpUpdate::Disconnected {
            server: server1(),
            flush: false,
        })
        .await;
        assert_eq!(events.lock().unwrap().len(), count);

        let second = earlier(10);
        mgr.handle_enhanced_update(EnhancedVrpUpdate::Incremental {
            charge: test_charge(),
            server: server1(),
            announced: vec![],
            withdrawn: vec![],
            aspa_announced: vec![],
            aspa_withdrawn: vec![],
            version: 2,
            session_id: 7,
            serial: 12,
            accepted_at: second,
            expires_at: far_expiry(),
        })
        .await;
        assert_eq!(last(), (server1(), Some(second)));

        mgr.handle_enhanced_update(EnhancedVrpUpdate::Expired { server: server1() })
            .await;
        assert_eq!(last(), (server1(), None), "expiry clears the instant");

        let third = earlier(5);
        mgr.handle_enhanced_update(full(server1(), third)).await;
        assert_eq!(last(), (server1(), Some(third)));
        mgr.handle_enhanced_update(EnhancedVrpUpdate::Disconnected {
            server: server1(),
            flush: true,
        })
        .await;
        assert_eq!(last(), (server1(), None), "a flush clears the instant");

        // Unconfigured caches never reach the observer.
        let count = events.lock().unwrap().len();
        mgr.handle_enhanced_update(full(server2(), earlier(1)))
            .await;
        assert_eq!(events.lock().unwrap().len(), count);
    }

    #[tokio::test]
    async fn record_drop_compares_complete_sets_across_reconnect_but_not_expiry() {
        let (rib_tx, _rib_rx) = mpsc::channel(16);
        let server = server1();
        let (attachment, _updates, _queries) = CacheInventoryAttachment::new([server]);
        let events = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&events);
        let mut mgr =
            VrpManager::new(attachment, rib_tx).with_record_observer(move |_, row, low| {
                sink.lock()
                    .unwrap()
                    .push((row.map(|r| r.vrp_v4_count), low));
            });
        let full = |session_id, count| EnhancedVrpUpdate::Full {
            charge: test_charge(),
            server,
            entries: (0..count).map(host).collect(),
            aspa_records: vec![],
            version: 2,
            session_id,
            serial: 1,
            accepted_at: Instant::now(),
            expires_at: far_expiry(),
        };
        mgr.handle_enhanced_update(full(1, 50)).await;
        mgr.handle_enhanced_update(EnhancedVrpUpdate::Disconnected {
            server,
            flush: false,
        })
        .await;
        mgr.handle_enhanced_update(EnhancedVrpUpdate::Connected { server })
            .await;
        mgr.handle_enhanced_update(full(2, 50)).await;
        mgr.handle_enhanced_update(full(3, 49)).await; // exactly 2% is not a drop
        mgr.handle_enhanced_update(full(4, 0)).await; // empty, not expired
        mgr.handle_enhanced_update(EnhancedVrpUpdate::Expired { server })
            .await;
        mgr.handle_enhanced_update(full(5, 1)).await;
        assert_eq!(
            *events.lock().unwrap(),
            [
                (Some(50), false),
                (Some(50), false),
                (Some(49), false),
                (Some(0), true),
                (None, false),
                (Some(1), false),
            ]
        );
    }

    #[tokio::test]
    async fn accepted_empty_table_metadata_expiry_and_cap_are_exact() {
        let (rib_tx, _rib_rx) = mpsc::channel(16);
        let servers: Vec<SocketAddr> = (0..257)
            .map(|index| format!("[2001:db8::{:x}]:3323", index + 1).parse().unwrap())
            .collect();
        let first = servers[0];
        let (attachment, _updates, _queries) = CacheInventoryAttachment::new(servers);
        let mut mgr = VrpManager::new(attachment, rib_tx);
        mgr.apply(VrpUpdate::FullTable {
            server: first,
            entries: vec![],
            aspa_records: vec![],
        })
        .await;
        let list = mgr.cache_list();
        assert_eq!(list.rows.len(), 256);
        assert_eq!(list.omitted, 1);
        let accepted = list
            .rows
            .iter()
            .find(|row| row.server == first)
            .unwrap()
            .accepted
            .as_ref()
            .unwrap();
        assert_eq!(
            (
                accepted.protocol_version,
                accepted.session_id,
                accepted.serial
            ),
            (Some(2), Some(7), Some(1))
        );
        assert_eq!(
            (
                accepted.vrp_v4_count,
                accepted.vrp_v6_count,
                accepted.aspa_count
            ),
            (0, 0, 0)
        );
        mgr.handle_enhanced_update(EnhancedVrpUpdate::Expired { server: first })
            .await;
        assert!(
            mgr.cache_list()
                .rows
                .iter()
                .find(|row| row.server == first)
                .unwrap()
                .accepted
                .is_none()
        );
    }

    #[tokio::test]
    async fn query_senders_do_not_keep_manager_alive_after_the_update_lane_closes() {
        let (rib_tx, _rib_rx) = mpsc::channel(1);
        let (attachment, updates, queries) = CacheInventoryAttachment::new([server1()]);
        let task = tokio::spawn(VrpManager::new(attachment, rib_tx).run());
        drop(updates);
        tokio::time::timeout(std::time::Duration::from_secs(1), task)
            .await
            .unwrap()
            .unwrap();
        assert!(queries.list().await.is_err());
    }

    #[tokio::test]
    async fn closed_query_lane_does_not_stop_or_spin_the_update_actor() {
        let (rib_tx, mut rib_rx) = mpsc::channel(1);
        let (attachment, updates, queries) = CacheInventoryAttachment::new([server1()]);
        let task = tokio::spawn(VrpManager::new(attachment, rib_tx).run());
        drop(queries);
        updates
            .0
            .send(EnhancedVrpUpdate::Full {
                charge: test_charge(),
                server: server1(),
                entries: vec![entry(Ipv4Addr::new(192, 0, 2, 0), 24, 24, 64_496)],
                aspa_records: vec![],
                version: 2,
                session_id: 7,
                serial: 11,
                accepted_at: Instant::now(),
                expires_at: far_expiry(),
            })
            .await
            .unwrap();
        let update = tokio::time::timeout(std::time::Duration::from_secs(1), rib_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(update.vrps.unwrap().table.len(), 1);
        drop(updates);
        tokio::time::timeout(std::time::Duration::from_secs(1), task)
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn update_lane_updates_and_answers_queries_until_it_closes() {
        let (rib_tx, mut rib_rx) = mpsc::channel(2);
        let (attachment, updates, queries) = CacheInventoryAttachment::new([server1()]);
        let task = tokio::spawn(VrpManager::new(attachment, rib_tx).run());
        updates
            .0
            .send(EnhancedVrpUpdate::Full {
                charge: test_charge(),
                server: server1(),
                entries: vec![entry(Ipv4Addr::new(192, 0, 2, 0), 24, 24, 64_496)],
                aspa_records: vec![],
                version: 2,
                session_id: 7,
                serial: 11,
                accepted_at: Instant::now(),
                expires_at: far_expiry(),
            })
            .await
            .unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(1), rib_rx.recv())
            .await
            .unwrap()
            .unwrap();
        let list = tokio::time::timeout(std::time::Duration::from_secs(1), queries.list())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(list.rows[0].accepted.as_ref().unwrap().serial, Some(11));
        drop(updates);
        tokio::time::timeout(std::time::Duration::from_secs(1), task)
            .await
            .unwrap()
            .unwrap();
    }

    // ── Recovery from a panic in one message ─────────────────────────

    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use crate::rtr_client::RecordBudget;

    struct Recovering {
        mgr: VrpManager,
        rib_rx: mpsc::Receiver<ValidationTableUpdate>,
        updates: CacheUpdateHandle,
        queries: CacheQueryHandle,
        budget: Arc<RecordBudget>,
        faults: Arc<AtomicUsize>,
        resyncs: Arc<Mutex<Vec<(SocketAddr, bool)>>>,
        observer_panics: Arc<AtomicBool>,
    }

    /// A manager with two configured caches, each holding one table that
    /// expires 120 s from now, and every observer attached.
    async fn recovering() -> Recovering {
        let (rib_tx, rib_rx) = mpsc::channel(16);
        let (attachment, updates, queries) = CacheInventoryAttachment::new([server1(), server2()]);
        let faults = Arc::new(AtomicUsize::new(0));
        let resyncs = Arc::new(Mutex::new(Vec::new()));
        let observer_panics = Arc::new(AtomicBool::new(false));
        let (fault_count, resync_log, panics) = (
            Arc::clone(&faults),
            Arc::clone(&resyncs),
            Arc::clone(&observer_panics),
        );
        let resync_panics = Arc::clone(&observer_panics);
        let mgr = VrpManager::new(attachment, rib_tx)
            .with_fault_observer(move || {
                fault_count.fetch_add(1, Ordering::SeqCst);
            })
            .with_resync_observer(move |server, pending| {
                resync_log.lock().unwrap().push((server, pending));
                assert!(
                    pending || !resync_panics.load(Ordering::SeqCst),
                    "injected observer panic"
                );
            })
            .with_connectivity_observer(move |_, _| {
                assert!(!panics.load(Ordering::SeqCst), "injected observer panic");
            });
        let mut fixture = Recovering {
            mgr,
            rib_rx,
            updates,
            queries,
            budget: RecordBudget::new(1000),
            faults,
            resyncs,
            observer_panics,
        };
        for (server, last) in [(server1(), 1), (server2(), 2)] {
            let update = fixture.full(server, &[last, 9], 120);
            fixture.mgr.receive(update).await;
        }
        fixture.drain();
        fixture
    }

    fn host(last: u8) -> VrpEntry {
        entry(Ipv4Addr::new(203, 0, 113, last), 32, 32, 65001)
    }

    impl Recovering {
        fn full(&self, server: SocketAddr, hosts: &[u8], expires_in: u64) -> EnhancedVrpUpdate {
            EnhancedVrpUpdate::Full {
                server,
                entries: hosts.iter().copied().map(host).collect(),
                aspa_records: vec![AspaRecord {
                    customer_asn: u32::from(hosts[0]),
                    provider_asns: vec![64_500],
                }],
                charge: Reservation::charged(&self.budget, hosts.len() + 1, 0),
                version: 2,
                session_id: 7,
                serial: 100,
                accepted_at: Instant::now(),
                expires_at: TokioInstant::now() + Duration::from_secs(expires_in),
            }
        }

        fn delta(&self, server: SocketAddr, announce: u8, withdraw: u8) -> EnhancedVrpUpdate {
            EnhancedVrpUpdate::Incremental {
                server,
                announced: vec![host(announce)],
                withdrawn: vec![host(withdraw)],
                aspa_announced: vec![],
                aspa_withdrawn: vec![],
                charge: Reservation::charged(&self.budget, 1, 1),
                version: 2,
                session_id: 7,
                serial: 101,
                accepted_at: Instant::now(),
                expires_at: TokioInstant::now() + Duration::from_secs(1000),
            }
        }

        fn drain(&mut self) {
            while self.rib_rx.try_recv().is_ok() {}
        }

        fn inject(&self, faults: usize) {
            self.mgr.injected_faults.store(faults, Ordering::SeqCst);
        }

        fn pending(&self) -> Vec<SocketAddr> {
            let inventory = &self.mgr.cache_inventory;
            let mut pending: Vec<_> = inventory.resync_pending.iter().copied().collect();
            pending.sort();
            pending
        }

        /// Everything a lost message must leave alone: each cache's sets,
        /// deadline and charge, both published tables, the inventory rows
        /// and the record budget.
        fn state(&self) -> impl PartialEq + std::fmt::Debug + use<> {
            let per_cache: BTreeMap<_, _> = self
                .mgr
                .server_tables
                .iter()
                .map(|(server, table)| {
                    let mut entries: Vec<_> = table.entries.iter().cloned().collect();
                    entries.sort();
                    let mut aspas: Vec<_> = self.mgr.server_aspa_tables[server]
                        .iter()
                        .map(|(customer, providers)| (*customer, providers.clone()))
                        .collect();
                    aspas.sort();
                    let charge = table.charge.as_ref().map(|charge| format!("{charge:?}"));
                    (*server, (entries, aspas, table.expires_at, charge))
                })
                .collect();
            let published = self
                .mgr
                .current_table
                .as_ref()
                .map(|table| [1, 2, 3, 4, 9].map(|last| covers(table, last)));
            let published_aspa = self
                .mgr
                .current_aspa_table
                .as_ref()
                .map(|table| table.len());
            (
                per_cache,
                published,
                published_aspa,
                self.mgr.cache_list(),
                self.budget.used(),
            )
        }
    }

    fn covers(table: &VrpTable, last: u8) -> bool {
        let prefix = rustbgpd_wire::Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, last), 32);
        table.validate(&rustbgpd_wire::Prefix::V4(prefix), 65001)
            == rustbgpd_wire::RpkiValidation::Valid
    }

    #[tokio::test(start_paused = true)]
    async fn precommit_test_fault_is_one_shot_and_zero_disables_it() {
        let mut f = recovering().await;
        f.mgr = f.mgr.with_test_precommit_panic_on(1);
        let before = f.state();
        let update = f.full(server1(), &[3, 4], 500);
        f.mgr.receive(update).await;
        assert_eq!(f.state(), before);
        assert_eq!(f.pending(), [server1()]);
        let update = f.full(server1(), &[3, 4], 500);
        f.mgr.receive(update).await;
        assert_eq!(f.pending(), [] as [SocketAddr; 0]);
        assert!(covers(f.mgr.current_table.as_ref().unwrap(), 3));
        assert_eq!(f.faults.load(Ordering::SeqCst), 1);

        f.mgr = f.mgr.with_test_precommit_panic_on(0);
        let update = f.full(server1(), &[1, 9], 500);
        f.mgr.receive(update).await;
        assert!(covers(f.mgr.current_table.as_ref().unwrap(), 1));
        assert_eq!(f.faults.load(Ordering::SeqCst), 1);
    }

    /// A panic while a full table or a serial delta is being applied loses
    /// that update and nothing else: no set, deadline, charge, inventory row
    /// or published table changes, nothing is distributed, and the cache is
    /// asked to resynchronize.
    #[tokio::test(start_paused = true)]
    async fn panic_in_a_data_update_leaves_state_as_before_and_requests_a_resync() {
        let mut f = recovering().await;
        let before = f.state();
        let table = Arc::clone(f.mgr.current_table.as_ref().unwrap());

        f.inject(1);
        let update = f.full(server1(), &[3, 4], 500);
        f.mgr.receive(update).await;
        assert_eq!(f.state(), before);
        assert!(Arc::ptr_eq(f.mgr.current_table.as_ref().unwrap(), &table));
        assert_eq!(f.pending(), [server1()]);

        f.inject(1);
        let update = f.delta(server2(), 5, 2);
        f.mgr.receive(update).await;
        assert_eq!(f.state(), before);
        assert_eq!(f.pending(), [server1(), server2()]);

        assert!(f.rib_rx.try_recv().is_err());
        assert_eq!(f.faults.load(Ordering::SeqCst), 2);
        assert_eq!(
            *f.resyncs.lock().unwrap(),
            [(server1(), true), (server2(), true)]
        );
        let requests = f.updates.1.borrow().clone();
        assert_eq!(requests[&server1()], 1);
        assert_eq!(requests[&server2()], 1);
    }

    /// A panic in a connectivity change, here in the embedder's observer,
    /// costs only that notification: no data moves and no resync is asked.
    #[tokio::test(start_paused = true)]
    async fn panic_in_a_connectivity_change_touches_no_data() {
        let mut f = recovering().await;
        let before = f.state();
        f.observer_panics.store(true, Ordering::SeqCst);
        f.mgr
            .receive(EnhancedVrpUpdate::Disconnected {
                server: server1(),
                flush: false,
            })
            .await;
        f.observer_panics.store(false, Ordering::SeqCst);
        assert_eq!(f.state(), before);
        assert_eq!(f.faults.load(Ordering::SeqCst), 1);
        assert_eq!(f.pending(), Vec::<SocketAddr>::new());
        assert!(f.rib_rx.try_recv().is_err());
    }

    /// An observer that panics when told a cache has resynchronized does
    /// not undo the resynchronization: the full table is installed and
    /// published, the cache is no longer pending, and no further full table
    /// is asked of it. The log says so instead of reporting a lost update.
    #[tokio::test(start_paused = true)]
    async fn panic_in_the_resynchronized_notification_leaves_the_cache_resynchronized() {
        let mut f = recovering().await;
        f.inject(1);
        let lost = f.delta(server1(), 3, 1);
        f.mgr.receive(lost).await;
        assert_eq!(f.pending(), [server1()]);

        f.observer_panics.store(true, Ordering::SeqCst);
        let resync = f.full(server1(), &[3, 4], 500);
        let captured = Arc::new(Mutex::new(Vec::new()));
        let guard = LogCapture(Arc::clone(&captured)).scoped();
        f.mgr.receive(resync).await;
        drop(guard);
        f.observer_panics.store(false, Ordering::SeqCst);
        let events = std::mem::take(&mut *captured.lock().unwrap());
        event_with_message(
            &events,
            "VRP manager observer panicked; keeping the applied state",
        );
        assert!(!events.iter().any(|event| {
            field_value(event, "message")
                .is_some_and(|message| message.contains("continuing with its state as before it"))
        }));

        assert_eq!(f.pending(), Vec::<SocketAddr>::new());
        assert_eq!(f.updates.1.borrow()[&server1()], 1, "no second request");
        assert!(covers(
            &f.rib_rx.try_recv().expect("published").vrps.unwrap().table,
            3
        ));
        assert_eq!(
            f.faults.load(Ordering::SeqCst),
            2,
            "the loss and the observer"
        );
        // Serial deltas are applied again.
        let applied = f.delta(server1(), 5, 3);
        f.mgr.receive(applied).await;
        assert!(covers(&f.rib_rx.try_recv().unwrap().vrps.unwrap().table, 5));
    }

    /// The two types an embedder holds across its own unwinding code keep
    /// the auto traits they were published with.
    #[test]
    fn inventory_handles_stay_unwind_safe() {
        fn assert_unwind_safe<T: std::panic::UnwindSafe + std::panic::RefUnwindSafe>() {}
        assert_unwind_safe::<CacheUpdateHandle>();
        assert_unwind_safe::<CacheInventoryAttachment>();
    }

    /// A panic in an inventory query loses that query: the caller gets an
    /// error, the manager keeps running and answers the next one.
    #[tokio::test(start_paused = true)]
    async fn panic_in_an_inventory_query_fails_only_that_query() {
        let f = recovering().await;
        f.inject(1);
        let (faults, queries) = (Arc::clone(&f.faults), f.queries.clone());
        let _updates = f.updates.clone();
        let manager = tokio::spawn(f.mgr.run());
        assert_eq!(queries.list().await, Err(CacheQueryError));
        let list = queries.list().await.expect("the manager is still running");
        assert_eq!(list.rows.len(), 2);
        assert_eq!(faults.load(Ordering::SeqCst), 1);
        assert!(!manager.is_finished());
    }

    /// A panic while a cache's data is being removed must not keep the
    /// data: the removal is carried out again, the remaining caches' table
    /// is published with what left as its delta, and the cache owes a full
    /// table.
    #[tokio::test(start_paused = true)]
    async fn panic_in_an_expiry_still_removes_the_data() {
        for flush in [false, true] {
            let mut f = recovering().await;
            f.inject(1);
            let removal = if flush {
                EnhancedVrpUpdate::Disconnected {
                    server: server1(),
                    flush: true,
                }
            } else {
                EnhancedVrpUpdate::Expired { server: server1() }
            };
            f.mgr.receive(removal).await;

            let update = f.rib_rx.try_recv().expect("the removal is published");
            let update = update.vrps.unwrap();
            assert!(f.rib_rx.try_recv().is_err(), "published once");
            assert!(!covers(&update.table, 1) && covers(&update.table, 2));
            assert!(covers(&update.table, 9), "the other cache still holds it");
            // Exactly what left the merged table: the other cache still
            // holds host 9.
            assert_eq!(update.delta, Some(vec![host(1)]));
            assert!(!f.mgr.server_tables.contains_key(&server1()));
            assert!(!f.mgr.server_aspa_tables.contains_key(&server1()));
            assert!(f.mgr.cache_list().rows[0].accepted.is_none());
            assert_eq!(f.budget.used(), 3, "the removed table's charge is released");
            assert_eq!(f.faults.load(Ordering::SeqCst), 1);
            // The client that sent the removal has no epoch left, so no
            // resync is asked of it.
            assert_eq!(f.pending(), Vec::<SocketAddr>::new());
        }
    }

    /// If the tables cannot be rebuilt without the cache either, the
    /// manager ends instead of holding data it can no longer expire.
    #[tokio::test(start_paused = true)]
    async fn a_removal_that_panics_twice_ends_the_manager() {
        let mut f = recovering().await;
        f.inject(2);
        let ended = tokio::spawn(async move {
            f.mgr
                .receive(EnhancedVrpUpdate::Expired { server: server1() })
                .await;
        })
        .await;
        assert!(ended.unwrap_err().is_panic());
    }

    /// While a cache is resync pending its serial deltas are dropped (their
    /// base is the lost update, not the set held here) and release their
    /// charge. Only that cache's full table ends the wait, and it is
    /// published once with exactly the entries the two tables differ in.
    #[tokio::test(start_paused = true)]
    async fn pending_cache_drops_serial_deltas_until_its_full_table() {
        let mut f = recovering().await;
        f.inject(1);
        let lost = f.delta(server1(), 3, 1);
        f.mgr.receive(lost).await;
        let before = f.state();

        // The delta after the lost one, and another cache's full table,
        // leave the cache pending.
        let captured = Arc::new(Mutex::new(Vec::new()));
        let _guard = LogCapture(Arc::clone(&captured)).scoped();
        let next = f.delta(server1(), 4, 9);
        f.mgr.receive(next).await;
        {
            let events = captured.lock().unwrap();
            let dropped = event_with_message(
                &events,
                "serial delta dropped: cache is awaiting resynchronization",
            );
            assert_eq!(field_value(dropped, "server"), Some("10.0.0.1:3323"));
            assert_eq!(field_value(dropped, "serial"), Some("101"));
        }
        assert_eq!(f.state(), before);
        let other = f.full(server2(), &[2, 9], 120);
        f.mgr.receive(other).await;
        assert_eq!(f.pending(), [server1()]);
        assert!(
            f.rib_rx.try_recv().is_err(),
            "nothing changed, nothing published"
        );

        let resync = f.full(server1(), &[3, 4], 500);
        f.mgr.receive(resync).await;
        assert_eq!(f.pending(), Vec::<SocketAddr>::new());
        assert_eq!(
            *f.resyncs.lock().unwrap(),
            [(server1(), true), (server1(), false)]
        );
        let update = f.rib_rx.try_recv().expect("one publication");
        let update = update.vrps.unwrap();
        assert!(f.rib_rx.try_recv().is_err());
        let mut delta = update
            .delta
            .expect("a replacing table carries its difference");
        delta.sort();
        // Host 9 left this cache's set too, but the other cache still has
        // it, so it did not leave the merged table.
        assert_eq!(delta, [host(1), host(3), host(4)]);
        assert_eq!(
            [1, 2, 3, 4, 9].map(|last| covers(&update.table, last)),
            [false, true, true, true, true]
        );
        // A delta is applied again once the cache is no longer pending.
        let applied = f.delta(server1(), 5, 3);
        f.mgr.receive(applied).await;
        assert!(covers(&f.rib_rx.try_recv().unwrap().vrps.unwrap().table, 5));
    }

    /// A full table equal to the one it replaces changes nothing and is not
    /// distributed, so a resynchronization with unchanged data costs the
    /// RIB no work.
    #[tokio::test(start_paused = true)]
    async fn identical_replacing_table_is_not_distributed() {
        let mut f = recovering().await;
        let same = f.full(server1(), &[1, 9], 120);
        f.mgr.receive(same).await;
        assert!(f.rib_rx.try_recv().is_err());

        // A pending cache's identical full table ends its resync wait,
        // updates its epoch and deadline, and leaves both tables untouched.
        f.inject(1);
        let lost = f.delta(server1(), 3, 1);
        f.mgr.receive(lost).await;
        assert_eq!(f.pending(), [server1()]);
        assert_eq!(f.budget.used(), 6);

        let new_expiry = TokioInstant::now() + Duration::from_secs(500);
        let identical = EnhancedVrpUpdate::Full {
            server: server1(),
            entries: vec![host(1), host(9)],
            aspa_records: vec![aspa(1, &[64_500])],
            charge: Reservation::charged(&f.budget, 3, 0),
            version: 2,
            session_id: 7,
            serial: 200,
            accepted_at: Instant::now(),
            expires_at: new_expiry,
        };
        f.mgr.receive(identical).await;
        assert_eq!(f.pending(), [] as [SocketAddr; 0]);
        assert_eq!(
            *f.resyncs.lock().unwrap(),
            [(server1(), true), (server1(), false)]
        );
        assert!(f.rib_rx.try_recv().is_err());
        assert_eq!(f.mgr.server_tables[&server1()].expires_at, Some(new_expiry));
        assert_eq!(f.budget.used(), 6);
        let accepted = f
            .mgr
            .cache_list()
            .rows
            .into_iter()
            .find(|row| row.server == server1())
            .unwrap()
            .accepted
            .unwrap();
        assert_eq!(
            (accepted.serial, accepted.vrp_v4_count, accepted.aspa_count),
            (Some(200), 2, 1)
        );
    }

    #[tokio::test(start_paused = true)]
    async fn queued_table_cannot_publish_expired_vrps_or_aspas() {
        let f = recovering().await;
        let (attachment, updates, _queries) = CacheInventoryAttachment::new([server1(), server2()]);
        let (rib_tx, mut rib_rx) = mpsc::channel(4);
        let manager = VrpManager::new(attachment, rib_tx);

        // Both clients finished in time. The manager can be behind on output
        // admission while the first client's expiry queues behind its table.
        updates.0.send(f.full(server1(), &[1], 600)).await.unwrap();
        updates.0.send(f.full(server2(), &[2], 3600)).await.unwrap();
        tokio::time::advance(Duration::from_secs(601)).await;
        updates
            .0
            .send(EnhancedVrpUpdate::Expired { server: server1() })
            .await
            .unwrap();
        drop(updates);
        manager.run().await;

        let mut vrps = Vec::new();
        let mut aspas = Vec::new();
        while let Some(update) = rib_rx.recv().await {
            if let Some(RpkiTableUpdate { table, .. }) = update.vrps {
                vrps.push((covers(&table, 1), covers(&table, 2)));
            }
            if let Some(AspaTableUpdate { table, .. }) = update.aspas {
                aspas.push((table.providers(1).is_some(), table.providers(2).is_some()));
            }
        }
        assert_eq!(vrps.last(), Some(&(false, true)));
        assert_eq!(aspas.last(), Some(&(false, true)));
        assert!(
            !vrps.iter().chain(&aspas).any(|&(stale, _)| stale),
            "expired contribution published: VRPs {vrps:?}, ASPAs {aspas:?}"
        );
    }

    /// The manager drops a pending cache's held data at the expiry instant
    /// that came with it. The client cannot: it renewed its own clock for
    /// the update that was lost.
    #[tokio::test(start_paused = true)]
    async fn held_data_of_a_pending_cache_leaves_at_its_original_expiry() {
        let mut f = recovering().await;
        let start = TokioInstant::now();
        f.inject(1);
        // The lost update would have renewed the deadline to 1000 s.
        let lost = f.delta(server1(), 3, 1);
        f.mgr.receive(lost).await;
        // The other cache is not pending: its own client expires it.
        let updates = f.updates.clone();
        let mut rib_rx = f.rib_rx;
        let captured = Arc::new(Mutex::new(Vec::new()));
        let _guard = LogCapture(Arc::clone(&captured)).scoped();
        let manager = tokio::spawn(f.mgr.run());

        // Bounded, so a manager that never drops the data fails the test.
        let update = tokio::time::timeout(Duration::from_secs(1000), rib_rx.recv())
            .await
            .expect("the held data was never dropped")
            .unwrap()
            .vrps
            .unwrap();
        assert_eq!(start.elapsed(), Duration::from_secs(120));
        {
            let events = captured.lock().unwrap();
            let expired = event_with_message(
                &events,
                "data held for a cache awaiting resynchronization reached its expiry",
            );
            assert_eq!(field_value(expired, "server"), Some("10.0.0.1:3323"));
        }
        assert!(!covers(&update.table, 1) && covers(&update.table, 2));
        // Nothing else leaves on the manager's clock.
        tokio::time::sleep(Duration::from_secs(5000)).await;
        assert!(rib_rx.try_recv().is_err());
        drop(updates);
        manager.abort();
    }

    #[test]
    fn server_vrp_table_remove_decrements_ipv6_count() {
        let v4 = entry(Ipv4Addr::new(203, 0, 113, 0), 24, 24, 65001);
        let v6 = entry_v6("2001:db8::".parse().unwrap(), 32, 32, 65002);
        let mut table = ServerVrpTable::from_entries([v4.clone(), v6.clone()]);
        assert_eq!(table.counts(), (1, 1));
        assert!(table.remove(&v6));
        assert_eq!(table.counts(), (1, 0));
        assert!(table.remove(&v4));
        assert_eq!(table.counts(), (0, 0));
    }

    #[tokio::test(start_paused = true)]
    async fn update_at_exact_expiry_is_discarded() {
        let (rib_tx, _rib_rx) = mpsc::channel(16);
        let mut mgr = manager(rib_tx);
        let at = TokioInstant::now();
        assert!(mgr.discard_if_expired(server1(), at, "full table").await);
    }

    #[tokio::test]
    async fn connected_servers_counts_caches_with_tables() {
        let (rib_tx, _rib_rx) = mpsc::channel(16);
        let mut mgr = manager(rib_tx);
        assert_eq!(mgr.connected_servers(), 0);
        mgr.apply(VrpUpdate::FullTable {
            server: server1(),
            entries: vec![],
            aspa_records: vec![],
        })
        .await;
        assert_eq!(mgr.connected_servers(), 1);
    }

    #[tokio::test]
    async fn full_table_change_scope_names_only_changed_customers() {
        let (rib_tx, mut rib_rx) = mpsc::channel(16);
        let mut mgr = manager(rib_tx);
        let table = |provider_65002: u32| VrpUpdate::FullTable {
            server: server1(),
            entries: vec![],
            aspa_records: vec![
                AspaRecord {
                    customer_asn: 65001,
                    provider_asns: vec![65101],
                },
                AspaRecord {
                    customer_asn: 65002,
                    provider_asns: vec![provider_65002],
                },
            ],
        };
        mgr.apply(table(65102)).await;
        let initial = rib_rx.try_recv().unwrap().aspas.unwrap();
        assert!(initial.changed_customer_asns.is_none());
        mgr.apply(table(65202)).await;
        let changed = rib_rx.try_recv().unwrap().aspas.unwrap();
        assert_eq!(
            changed.changed_customer_asns,
            Some(HashSet::from_iter([65002]))
        );
    }

    #[tokio::test]
    async fn multicache_aspa_union_survives_one_cache_leaving() {
        let (rib_tx, mut rib_rx) = mpsc::channel(16);
        let mut mgr = manager(rib_tx);
        let shared = entry(Ipv4Addr::new(10, 0, 0, 0), 24, 24, 65_001);
        let only1 = entry(Ipv4Addr::new(10, 1, 0, 0), 24, 24, 65_002);
        let only2 = entry(Ipv4Addr::new(10, 2, 0, 0), 24, 24, 65_003);

        mgr.apply(VrpUpdate::FullTable {
            server: server1(),
            entries: vec![shared.clone(), only1.clone()],
            aspa_records: vec![aspa(65_010, &[65_020])],
        })
        .await;
        let ValidationTableUpdate { vrps, aspas } = rib_rx.try_recv().unwrap();
        let update = vrps.unwrap();
        assert_eq!(
            &*update.table,
            &VrpTable::new(vec![shared.clone(), only1.clone()])
        );
        let update = aspas.unwrap();
        assert_eq!(update.table.providers(65_010), Some([65_020].as_slice()));

        mgr.apply(VrpUpdate::FullTable {
            server: server2(),
            entries: vec![shared.clone(), only2.clone()],
            aspa_records: vec![aspa(65_010, &[65_030, 65_040]), aspa(65_011, &[65_050])],
        })
        .await;
        let ValidationTableUpdate { vrps, aspas } = rib_rx.try_recv().unwrap();
        let update = vrps.unwrap();
        assert_eq!(
            &*update.table,
            &VrpTable::new(vec![shared.clone(), only1.clone(), only2.clone()])
        );
        let update = aspas.unwrap();
        assert_eq!(
            update.table.providers(65_010),
            Some([65_020, 65_030, 65_040].as_slice())
        );
        assert_eq!(update.table.providers(65_011), Some([65_050].as_slice()));
        let row = mgr
            .cache_list()
            .rows
            .into_iter()
            .find(|row| row.server == server2())
            .unwrap();
        assert_eq!(row.accepted.unwrap().aspa_count, 2);

        // Losing server1 removes only its unique VRP and provider.
        mgr.apply(VrpUpdate::ServerDown { server: server1() }).await;
        let ValidationTableUpdate { vrps, aspas } = rib_rx.try_recv().unwrap();
        let update = vrps.unwrap();
        assert_eq!(update.delta, Some(vec![only1]));
        assert_eq!(
            &*update.table,
            &VrpTable::new(vec![shared.clone(), only2.clone()])
        );
        let update = aspas.unwrap();
        assert_eq!(
            update.changed_customer_asns,
            Some(HashSet::from_iter([65_010]))
        );
        assert_eq!(
            update.table.providers(65_010),
            Some([65_030, 65_040].as_slice())
        );
        assert_eq!(update.table.providers(65_011), Some([65_050].as_slice()));

        // An authoritative empty full table from the last cache removes
        // its remaining records and names what left.
        mgr.apply(VrpUpdate::FullTable {
            server: server2(),
            entries: vec![],
            aspa_records: vec![],
        })
        .await;
        let ValidationTableUpdate { vrps, aspas } = rib_rx.try_recv().unwrap();
        let update = vrps.unwrap();
        assert!(update.table.is_empty());
        let mut delta = update.delta.expect("removed entries");
        delta.sort();
        let mut removed = vec![shared, only2];
        removed.sort();
        assert_eq!(delta, removed);
        let update = aspas.unwrap();
        assert!(update.table.is_empty());
        assert_eq!(
            update.changed_customer_asns,
            Some(HashSet::from_iter([65_010, 65_011]))
        );
    }

    #[tokio::test]
    async fn v1_full_replacement_clears_aspa_without_republishing_vrps() {
        let (rib_tx, mut rib_rx) = mpsc::channel(16);
        let mut mgr = manager(rib_tx);
        let vrp = entry(Ipv4Addr::new(203, 0, 113, 0), 24, 24, 65_001);
        let full = |version, session_id, serial, aspa_records| EnhancedVrpUpdate::Full {
            server: server1(),
            entries: vec![vrp.clone()],
            aspa_records,
            charge: test_charge(),
            version,
            session_id,
            serial,
            accepted_at: Instant::now(),
            expires_at: far_expiry(),
        };

        mgr.handle_enhanced_update(full(2, 7, 10, vec![aspa(65_010, &[65_020])]))
            .await;
        let ValidationTableUpdate { vrps, aspas } = rib_rx.try_recv().unwrap();
        assert_eq!(&*vrps.unwrap().table, &VrpTable::new(vec![vrp.clone()]));
        let update = aspas.unwrap();
        assert_eq!(update.table.providers(65_010), Some([65_020].as_slice()));

        mgr.handle_enhanced_update(full(1, 9, 1, vec![])).await;
        let ValidationTableUpdate { vrps, aspas } = rib_rx.try_recv().unwrap();
        assert!(vrps.is_none(), "unchanged VRP table was republished");
        let update = aspas.unwrap();
        assert!(update.table.is_empty());
        assert_eq!(
            update.changed_customer_asns,
            Some(HashSet::from_iter([65_010]))
        );
        let accepted = mgr
            .cache_list()
            .rows
            .into_iter()
            .find(|row| row.server == server1())
            .unwrap()
            .accepted
            .unwrap();
        assert_eq!(
            (
                accepted.protocol_version,
                accepted.session_id,
                accepted.serial
            ),
            (Some(1), Some(9), Some(1))
        );
        assert_eq!((accepted.vrp_v4_count, accepted.aspa_count), (1, 0));
    }

    /// A queued serial delta that arrives after its deadline has passed is
    /// discarded, the cache's old data is removed, a resync is requested,
    /// and the warning still records what update expired.
    #[tokio::test(start_paused = true)]
    async fn expired_queued_incremental_drops_prior_data_and_requests_resync() {
        let (rib_tx, mut rib_rx) = mpsc::channel(16);
        let (attachment, updates, _queries) = CacheInventoryAttachment::new([server1()]);
        let mut mgr = VrpManager::new(attachment, rib_tx);
        mgr.handle_enhanced_update(EnhancedVrpUpdate::Full {
            charge: test_charge(),
            server: server1(),
            entries: vec![entry(Ipv4Addr::new(192, 0, 2, 0), 24, 24, 64_496)],
            aspa_records: vec![],
            version: 2,
            session_id: 7,
            serial: 11,
            accepted_at: Instant::now(),
            expires_at: far_expiry(),
        })
        .await;
        let _ = rib_rx.try_recv().unwrap();

        let captured = Arc::new(Mutex::new(Vec::new()));
        let _guard = LogCapture(Arc::clone(&captured)).scoped();
        mgr.handle_enhanced_update(EnhancedVrpUpdate::Incremental {
            charge: test_charge(),
            server: server1(),
            announced: vec![entry(Ipv4Addr::new(198, 51, 100, 0), 24, 24, 64_497)],
            withdrawn: vec![],
            aspa_announced: vec![],
            aspa_withdrawn: vec![],
            version: 2,
            session_id: 7,
            serial: 12,
            accepted_at: Instant::now(),
            expires_at: TokioInstant::now(),
        })
        .await;

        let update = rib_rx.try_recv().unwrap();
        let vrps = update.vrps.expect("expiry publishes the VRP removal");
        assert!(vrps.table.is_empty());
        assert_eq!(
            vrps.delta,
            Some(vec![entry(Ipv4Addr::new(192, 0, 2, 0), 24, 24, 64_496)])
        );
        assert!(mgr.cache_inventory.resync_pending.contains(&server1()));
        assert_eq!(updates.1.borrow().get(&server1()), Some(&1));
        assert!(mgr.cache_inventory.states[&server1()].accepted.is_none());
        let events = captured.lock().unwrap();
        let expired = event_with_message(
            &events,
            "cache update expired before it was applied; removing its data and requiring resync",
        );
        assert_eq!(field_value(expired, "update"), Some("serial delta"));
        assert_eq!(field_value(expired, "server"), Some("10.0.0.1:3323"));
    }

    /// Removing a cache the inventory has no row for still clears the data
    /// it staged, leaves the configured rows alone, and does not panic.
    #[tokio::test]
    async fn removal_of_unconfigured_cache_clears_only_its_data() {
        let (rib_tx, mut rib_rx) = mpsc::channel(16);
        let (attachment, _updates, _queries) = CacheInventoryAttachment::new([server1()]);
        let mut mgr = VrpManager::new(attachment, rib_tx);
        let other: SocketAddr = "10.0.0.3:3323".parse().unwrap();
        mgr.handle_enhanced_update(EnhancedVrpUpdate::Full {
            charge: test_charge(),
            server: other,
            entries: vec![entry(Ipv4Addr::new(192, 0, 2, 0), 24, 24, 64_496)],
            aspa_records: vec![],
            version: 2,
            session_id: 7,
            serial: 11,
            accepted_at: Instant::now(),
            expires_at: far_expiry(),
        })
        .await;
        let _ = rib_rx.try_recv().unwrap();
        assert_eq!(mgr.cache_list().rows.len(), 1);

        mgr.handle_enhanced_update(EnhancedVrpUpdate::Expired { server: other })
            .await;
        let update = rib_rx.try_recv().unwrap();
        assert!(update.vrps.expect("nothing to remove").table.is_empty());
        assert_eq!(mgr.cache_list().rows.len(), 1);
    }
}
