//! BMP fan-out manager.
//!
//! Receives `BmpEvent`s from transport, encodes them into BMP wire
//! format, and distributes the encoded bytes to all collector channels.
//!
//! Internal events are version-agnostic (raw PDU + peer metadata);
//! framing happens per collector at fan-out time — each collector is
//! configured v3 or v4 ([`BmpVersion`]) and an event is encoded at
//! most once per version actually in use.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU16, AtomicU64, Ordering};
use std::time::Duration;

use bytes::Bytes;
use rustbgpd_telemetry::BgpMetrics;
use tokio::sync::mpsc;
use tracing::{debug, info, warn};

use crate::codec;
use crate::status::BmpCollectorStatusHandle;
use crate::types::{
    BmpCollectorBootstrap, BmpCollectorSpec, BmpControlEvent, BmpDumpRequest, BmpEvent,
    BmpLocRibConfig, BmpMonitorFilter, BmpPostDumpCursor, BmpPostDumpRequest,
    BmpRpkiValidationCounts, BmpVersion,
};

/// Aggregate grace for stopping manager-owned clients during retirement and
/// shutdown before the remaining tasks are aborted.
const BMP_CLIENT_STOP_DEADLINE: Duration = Duration::from_secs(2);

/// One spawned live collector client owned by the manager.
struct ManagedClient {
    /// Manager-to-client stop signal; `true` ends reconnection and makes an
    /// active generation drain and send Termination.
    stop: tokio::sync::watch::Sender<bool>,
    /// Termination reason used when `stop` ends the connection.
    reason: Arc<AtomicU16>,
    handle: tokio::task::JoinHandle<()>,
}

/// A live collector whose state is installed while its client waits behind
/// earlier retirements so connections to the same address stay ordered.
struct PendingClient {
    id: usize,
    addr: SocketAddr,
    spec: BmpCollectorSpec,
}

/// Events from spawned clients and the retirement deadline watchdog.
enum ClientEvent {
    /// Client task for this stable collector id has returned.
    Exited(usize),
    /// The time that this retiring client had to finish is over.
    RetireDeadline(usize),
}

/// One ordered change to the live set. Retirement precedes producer changes.
pub struct CollectorUpdate {
    /// Complete target configuration, including unchanged collectors.
    pub target: Vec<BmpCollectorSpec>,
    /// Only remove obsolete entries; the new producers are not yet ready.
    pub retire_only: bool,
    /// Acknowledge the local change, independent of collector TCP progress.
    pub reply: tokio::sync::oneshot::Sender<()>,
}

async fn recv_live_update(
    rx: &mut Option<mpsc::Receiver<CollectorUpdate>>,
) -> Option<CollectorUpdate> {
    match rx {
        Some(rx) => rx.recv().await,
        None => std::future::pending().await,
    }
}

/// Append one row per `(AFI, SAFI)` for each of `stat_types`, in family
/// order so the legacy (unsorted) block stays deterministic.
fn append_family_counters(
    stat_types: &[u16],
    per_family: &[(u16, u8, u64)],
    afi_counters: &mut Vec<codec::AfiStatCounter>,
) {
    let mut sorted = per_family.iter().collect::<Vec<_>>();
    sorted.sort_by_key(|(afi, safi, _)| (*afi, *safi));
    for &&(afi, safi, value) in &sorted {
        for &stat_type in stat_types {
            afi_counters.push(codec::AfiStatCounter {
                stat_type,
                afi,
                safi,
                value,
            });
        }
    }
}

fn append_rpki_validation_counters(
    per_family: &[(u16, u8, BmpRpkiValidationCounts)],
    afi_counters: &mut Vec<codec::AfiStatCounter>,
) {
    let mut sorted = per_family.iter().collect::<Vec<_>>();
    sorted.sort_by_key(|(afi, safi, _)| (*afi, *safi));
    for &&(afi, safi, counts) in &sorted {
        for (stat_type, value) in [
            (35, counts.invalid),
            (36, counts.valid),
            (37, counts.not_found),
        ] {
            afi_counters.push(codec::AfiStatCounter {
                stat_type,
                afi,
                safi,
                value,
            });
        }
    }
}

/// Maximum time a dump request may wait for admission to the bounded
/// RIB-manager request channel.
const LOC_RIB_DUMP_REQUEST_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(1);

/// Short wait before retrying a post-policy dump whose expected session
/// the RIB has not registered yet.
const POST_DUMP_SESSION_RETRY: std::time::Duration = std::time::Duration::from_millis(20);

/// Maximum time the RIB manager may hold one admitted chunk request
/// before replying. This is deliberately separate from admission:
/// saturation and a wedged request handler are different failures.
const LOC_RIB_DUMP_REPLY_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// Per-message send timeout for a Loc-RIB dump forwarder. Paces the dump
/// to the collector's TCP drain rate via the bounded collector channel;
/// a collector that stalls longer than this aborts the dump (the next
/// reconnect triggers a fresh one).
const LOC_RIB_DUMP_SEND_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);
const TABLE_ROOM_RETRY: std::time::Duration = std::time::Duration::from_millis(1);

/// Maximum live rows held behind bootstrap or one part of an in-flight dump.
/// Exceeding the cap fails that collector generation closed rather than
/// certifying a snapshot that omitted live deltas.
const LOC_RIB_DUMP_LIVE_BUFFER_CAP: usize = 8192;

type OutboundReplayEnrollment = (Arc<crate::BmpReplay>, Vec<(usize, u64)>);

/// One in-flight Loc-RIB dump — or a post-dump flush round of its
/// held-back live messages — for a collector connection generation.
/// The dump sends the held messages after each chunk, so steady changes
/// do not fill the buffer while a large table streams. An older dump row
/// can never follow a newer live withdrawal for a key: a row is the state at
/// the time of its read, and changes after the read wait for the row. Changes
/// from before the read can also come after it, when they arrive while held
/// messages go out. They keep their order and end at the state of the row.
struct ActiveDump {
    /// Connection generation the dump was started for.
    generation: u64,
    /// The forwarder or flush task, aborted when the connection is
    /// superseded.
    task: tokio::task::JoinHandle<()>,
    rows: SharedPostRows,
}

impl ActiveDump {
    /// Abort the task and drop the messages it still holds. From then on it
    /// writes no buffer depth, so the caller can reset or remove that gauge.
    fn release(self) -> tokio::task::JoinHandle<()> {
        self.task.abort();
        lock_rows(&self.rows).live.clear();
        self.task
    }
}

/// Sent by a dump forwarder when it finishes (complete or aborted) so
/// the manager flushes the held-back live messages and stops buffering.
struct DumpDone {
    collector_id: usize,
    generation: u64,
    outcome: DumpOutcome,
}

/// Messages that wait for table rows, each with its neighbor
/// ([`LOC_RIB_NEIGHBOR`] in a Loc-RIB dump).
type HeldPost = std::collections::VecDeque<(u64, Bytes)>;

/// What a table or flush task shares with the manager. The task holds the
/// lock while it queues a row, so none can follow the Peer Down.
#[derive(Default)]
struct PostRows {
    /// Live messages behind the rows that the RIB has read already.
    live: HeldPost,
    /// Neighbors whose Peer Down, or next Peer Up, came after the task
    /// started. It sends no more table rows of their old sessions.
    ended: std::collections::HashSet<u64>,
}

/// The Loc-RIB has one emulated peer, which never ends during a dump.
const LOC_RIB_NEIGHBOR: u64 = 0;

type SharedPostRows = Arc<std::sync::Mutex<PostRows>>;

fn shared_rows(live: HeldPost) -> SharedPostRows {
    Arc::new(std::sync::Mutex::new(PostRows {
        live,
        ..PostRows::default()
    }))
}

fn lock_rows(rows: &SharedPostRows) -> std::sync::MutexGuard<'_, PostRows> {
    rows.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// In-flight Adj-RIB-In table dump and held-back live
/// messages for one collector. The initial neighbors are frozen at
/// dump start; Peer Ups arriving mid-dump queue behind them.
struct ActivePostDump {
    /// Sorted frozen roster, shared with the forwarder. Empty for a flush.
    neighbors: Arc<[u64]>,
    generation: u64,
    task: tokio::task::JoinHandle<()>,
    pending: Vec<u64>,
    rows: SharedPostRows,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DumpOutcome {
    /// The terminal RIB-owned chunk, including its End-of-RIB closure,
    /// was forwarded in full.
    Complete,
    /// The dump ended before its terminal RIB-owned End-of-RIB closure.
    Failed(DumpFailure),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DumpFailure {
    RequestTimeout,
    RequestClosed,
    ReplyTimeout,
    ReplyClosed,
    ChannelTimeout,
    ChannelClosed,
    /// The post-dump flush of held-back live messages stalled past
    /// [`LOC_RIB_DUMP_SEND_TIMEOUT`] with this many messages undelivered.
    FlushTimeout(u64),
    /// The collector channel closed mid-flush with this many messages
    /// undelivered.
    FlushClosed(u64),
}

impl DumpFailure {
    const fn reason(self) -> &'static str {
        match self {
            Self::RequestTimeout => "request_timeout",
            Self::RequestClosed => "request_closed",
            Self::ReplyTimeout => "reply_timeout",
            Self::ReplyClosed => "reply_closed",
            Self::ChannelTimeout => "channel_timeout",
            Self::ChannelClosed => "channel_closed",
            Self::FlushTimeout(_) => "flush_timeout",
            Self::FlushClosed(_) => "flush_closed",
        }
    }

    /// Messages irrecoverably lost by the failure itself. Dump failures
    /// count as one dropped stream; a flush failure knows exactly how
    /// many held-back live messages it left undelivered.
    const fn dropped(self) -> u64 {
        match self {
            Self::FlushTimeout(n) | Self::FlushClosed(n) => n,
            _ => 1,
        }
    }
}

/// Connection-local resources. The sender is absent while disconnected
/// and is never reused across TCP connections.
enum CollectorPhase {
    Disconnected,
    BootstrapPending {
        generation: u64,
        sender: mpsc::Sender<Bytes>,
        loc_rib_peer_up: bool,
        /// Loc-RIB deltas accepted after the finite bootstrap snapshot but
        /// before the client confirms it reached TCP. They follow the
        /// first chunk of the initial dump.
        loc_rib_buffer: HeldPost,
        /// Adj-RIB-In deltas accepted after the finite bootstrap
        /// snapshot but before bootstrap completion. Flushed after the table.
        rib_in_post_buffer: HeldPost,
        has_pre_table: bool,
        /// When this generation began holding live deltas back. Carried
        /// on every dump chunk request so the RIB walk excludes routes
        /// installed after it — those arrive as live deltas (LAN-885).
        started_at: std::time::SystemTime,
    },
    Active {
        generation: u64,
        sender: mpsc::Sender<Bytes>,
        loc_rib_peer_up: bool,
    },
}

impl CollectorPhase {
    fn sender(&self) -> Option<&mpsc::Sender<Bytes>> {
        match self {
            Self::Disconnected => None,
            Self::BootstrapPending { sender, .. } | Self::Active { sender, .. } => Some(sender),
        }
    }

    const fn generation(&self) -> Option<u64> {
        match self {
            Self::Disconnected => None,
            Self::BootstrapPending { generation, .. } | Self::Active { generation, .. } => {
                Some(*generation)
            }
        }
    }

    const fn loc_rib_peer_up(&self) -> bool {
        match self {
            Self::BootstrapPending {
                loc_rib_peer_up, ..
            }
            | Self::Active {
                loc_rib_peer_up, ..
            } => *loc_rib_peer_up,
            Self::Disconnected => false,
        }
    }
}

struct Collector {
    /// Stable id allocated once and never reused for the process lifetime.
    id: usize,
    addr: SocketAddr,
    addr_label: String,
    filter: BmpMonitorFilter,
    version: BmpVersion,
    /// Desired live configuration; present on reconciled collectors.
    spec: Option<BmpCollectorSpec>,
    phase: CollectorPhase,
    /// Shared solely with this collector's dump task. The manager is
    /// the only writer and advances it before replacing connection state.
    generation: Arc<AtomicU64>,
}

struct CachedPeerUp {
    peer_info: crate::BmpPeerInfo,
    connection_id: u64,
    encoded: [Bytes; 2],
    epoch: Arc<crate::types::BmpPeerEpoch>,
}

/// BMP manager that fans out encoded messages to all collectors.
pub struct BmpManager {
    event_rx: mpsc::Receiver<BmpEvent>,
    control_rx: mpsc::Receiver<BmpControlEvent>,
    /// Per-collector immutable metadata plus generation-local connection
    /// state. The address is the operator-facing
    /// identifier used as the `collector` label on `bmp_*` Prometheus
    /// counters.
    collectors: Vec<Collector>,
    /// Latest encoded `PeerUp` message per neighbor
    /// ([`BmpPeerInfo::neighbor`](crate::BmpPeerInfo::neighbor)), with its
    /// identity for replay order and a lost Peer Down, and one encoding per
    /// BMP version (indexed by [`BmpVersion::idx`]).
    peer_up_cache: std::collections::HashMap<u64, CachedPeerUp>,
    /// Coalesce lost Peer Downs without queuing another task per abort.
    abandoned: Arc<tokio::sync::Notify>,
    loc_rib_loss: Arc<tokio::sync::Notify>,
    rib_in_post_loss: Arc<tokio::sync::Notify>,
    /// One metadata-only explicit replay per neighbor; generation enrollment is fixed.
    outbound_replays: std::collections::HashMap<u64, OutboundReplayEnrollment>,
    /// RFC 9069 Loc-RIB instance-peer identity. `None` = no collector
    /// monitors `loc_rib`; Loc-RIB events are dropped.
    loc_rib: Option<BmpLocRibConfig>,
    /// Loc-RIB table-dump request channel toward the RIB manager, used
    /// on collector (re)connect to synthesize the initial table sync.
    dump_tx: Option<mpsc::Sender<BmpDumpRequest>>,
    /// Collector indices whose current generation's Loc-RIB dump failed
    /// before its RIB-owned End-of-RIB closure. Live Loc-RIB output is
    /// suppressed for the rest of that generation; a later connection
    /// generation starts clean and heals the suppression.
    loc_rib_suppressed: std::collections::HashSet<usize>,
    /// In-flight Loc-RIB dump (plus its held-back live messages) per
    /// collector index. Present from dump spawn until the dump and
    /// every follow-up flush round report [`DumpDone`] with nothing
    /// left held back.
    active_dumps: std::collections::HashMap<usize, ActiveDump>,
    /// Cloned into each spawned dump forwarder; completions come back
    /// on `dump_done_rx` in the manager loop.
    dump_done_tx: mpsc::Sender<DumpDone>,
    dump_done_rx: mpsc::Receiver<DumpDone>,
    /// Post-policy Adj-RIB-In dump channel toward the RIB manager and
    /// in-flight per-collector dump state.
    post_dump_tx: Option<mpsc::Sender<BmpPostDumpRequest>>,
    active_post_dumps: std::collections::HashMap<usize, ActivePostDump>,
    post_dump_done_tx: mpsc::Sender<DumpDone>,
    post_dump_done_rx: mpsc::Receiver<DumpDone>,
    /// Control sender for live-reconciled clients. `None` for static setups.
    live_control_tx: Option<mpsc::Sender<BmpControlEvent>>,
    /// Desired collector list channel, taken into `run`.
    live_updates_rx: Option<mpsc::Receiver<CollectorUpdate>>,
    /// Monotonic stable collector id allocator; ids are never reused.
    next_collector_id: usize,
    /// Spawned live clients by stable collector id, active or retiring.
    clients: std::collections::HashMap<usize, ManagedClient>,
    /// Retiring clients and their addresses in retirement order.
    retiring: std::collections::VecDeque<(usize, SocketAddr)>,
    /// Installed collectors whose clients wait behind a retiring client of the
    /// same address.
    pending_starts: std::collections::VecDeque<PendingClient>,
    /// Completion events from spawned clients and retirement deadlines.
    client_event_tx: mpsc::UnboundedSender<ClientEvent>,
    client_event_rx: mpsc::UnboundedReceiver<ClientEvent>,
    status: BmpCollectorStatusHandle,
    metrics: BgpMetrics,
}

impl BmpManager {
    /// Create a new BMP manager with the given event/control channels and collectors.
    #[must_use]
    pub fn new(
        event_rx: mpsc::Receiver<BmpEvent>,
        control_rx: mpsc::Receiver<BmpControlEvent>,
        collectors: Vec<(SocketAddr, BmpMonitorFilter, BmpVersion)>,
        metrics: BgpMetrics,
    ) -> Self {
        Self::from_collectors(
            event_rx,
            control_rx,
            collectors
                .into_iter()
                .enumerate()
                .map(|(id, (addr, filter, version))| Collector {
                    id,
                    addr,
                    addr_label: addr.to_string(),
                    filter,
                    version,
                    spec: None,
                    phase: CollectorPhase::Disconnected,
                    generation: Arc::new(AtomicU64::new(0)),
                })
                .collect(),
            metrics,
        )
    }

    /// Explicit active-state fixture for legacy fan-out tests. Generation and
    /// bootstrap tests use [`Self::new`] so this seam cannot make them green.
    #[cfg(test)]
    fn new_connected_for_test(
        event_rx: mpsc::Receiver<BmpEvent>,
        control_rx: mpsc::Receiver<BmpControlEvent>,
        collectors: Vec<(
            SocketAddr,
            mpsc::Sender<Bytes>,
            BmpMonitorFilter,
            BmpVersion,
        )>,
        metrics: BgpMetrics,
    ) -> Self {
        Self::from_collectors(
            event_rx,
            control_rx,
            collectors
                .into_iter()
                .enumerate()
                .map(|(id, (addr, sender, filter, version))| {
                    let loc_rib_peer_up = filter.loc_rib;
                    Collector {
                        id,
                        addr,
                        addr_label: addr.to_string(),
                        filter,
                        version,
                        spec: None,
                        phase: CollectorPhase::Active {
                            generation: 1,
                            sender,
                            loc_rib_peer_up,
                        },
                        generation: Arc::new(AtomicU64::new(1)),
                    }
                })
                .collect(),
            metrics,
        )
    }

    fn from_collectors(
        event_rx: mpsc::Receiver<BmpEvent>,
        control_rx: mpsc::Receiver<BmpControlEvent>,
        collectors: Vec<Collector>,
        metrics: BgpMetrics,
    ) -> Self {
        for collector in &collectors {
            metrics.seed_bmp_collector_alert_counters(&collector.addr_label);
        }
        let status = BmpCollectorStatusHandle::new(metrics.clone());
        // At most one in-flight dump (and thus one pending completion)
        // per collector.
        let (dump_done_tx, dump_done_rx) = mpsc::channel(collectors.len().max(1));
        let (post_dump_done_tx, post_dump_done_rx) = mpsc::channel(collectors.len().max(1));
        let (client_event_tx, client_event_rx) = mpsc::unbounded_channel();
        let next_collector_id = collectors
            .iter()
            .map(|collector| collector.id.saturating_add(1))
            .max()
            .unwrap_or(0);
        Self {
            event_rx,
            control_rx,
            collectors,
            peer_up_cache: std::collections::HashMap::new(),
            abandoned: Arc::default(),
            loc_rib_loss: Arc::default(),
            rib_in_post_loss: Arc::default(),
            outbound_replays: std::collections::HashMap::new(),
            loc_rib: None,
            dump_tx: None,
            loc_rib_suppressed: std::collections::HashSet::new(),
            active_dumps: std::collections::HashMap::new(),
            dump_done_tx,
            dump_done_rx,
            post_dump_tx: None,
            active_post_dumps: std::collections::HashMap::new(),
            post_dump_done_tx,
            post_dump_done_rx,
            live_control_tx: None,
            live_updates_rx: None,
            next_collector_id,
            clients: std::collections::HashMap::new(),
            retiring: std::collections::VecDeque::new(),
            pending_starts: std::collections::VecDeque::new(),
            client_event_tx,
            client_event_rx,
            status,
            metrics,
        }
    }

    /// Publish the live collectors and their state through this handle.
    #[must_use]
    pub fn with_collector_status(mut self, status: BmpCollectorStatusHandle) -> Self {
        self.status = status;
        self
    }

    /// Enable live reconciliation of the collector set from SIGHUP and config
    /// transactions. The manager starts with no collectors; every update
    /// carries the complete desired set and is acknowledged once that state
    /// is installed, without waiting for socket I/O.
    #[must_use]
    pub fn with_live_collectors(
        mut self,
        control_tx: mpsc::Sender<BmpControlEvent>,
        updates: mpsc::Receiver<CollectorUpdate>,
    ) -> Self {
        self.live_control_tx = Some(control_tx);
        self.live_updates_rx = Some(updates);
        self
    }

    fn collector_pos(&self, collector_id: usize) -> Option<usize> {
        self.collectors
            .binary_search_by_key(&collector_id, |collector| collector.id)
            .ok()
    }

    /// Enable RFC 9069 Loc-RIB monitoring: the emulated Loc-RIB instance
    /// peer identity plus the table-dump request channel used to
    /// synchronize a (re)connecting collector with the current Loc-RIB.
    #[must_use]
    pub fn with_loc_rib(
        mut self,
        cfg: BmpLocRibConfig,
        dump_tx: mpsc::Sender<BmpDumpRequest>,
    ) -> Self {
        self.loc_rib = Some(cfg);
        self.dump_tx = Some(dump_tx);
        self
    }

    /// Notify this manager of a lost live Loc-RIB change even when its
    /// event channel has no space and no later change is forthcoming.
    #[must_use]
    pub fn loc_rib_loss_signal(&self) -> Arc<tokio::sync::Notify> {
        self.loc_rib_loss.clone()
    }

    /// Enable post-policy Adj-RIB-In table dumps for collector connect and
    /// Peer Up via the RIB manager query channel.
    #[must_use]
    pub fn with_rib_in_post(mut self, dump_tx: mpsc::Sender<BmpPostDumpRequest>) -> Self {
        self.post_dump_tx = Some(dump_tx);
        self
    }

    /// Notify this manager of a lost post-policy Adj-RIB-In change even
    /// when its event channel has no space.
    #[must_use]
    pub fn rib_in_post_loss_signal(&self) -> Arc<tokio::sync::Notify> {
        self.rib_in_post_loss.clone()
    }

    async fn reset_rib_in_post_collectors(&mut self) {
        let connected: Vec<(usize, u64)> = self
            .collectors
            .iter()
            .filter(|collector| collector.filter.rib_in_post)
            .filter_map(|collector| {
                collector
                    .phase
                    .generation()
                    .map(|generation| (collector.id, generation))
            })
            .collect();
        for (id, generation) in connected {
            self.disconnect_current(id, generation);
        }
        // Do not replay an old announcement after a reconnect table which
        // omits its lost withdrawal. Process only the queued FIFO prefix.
        for _ in 0..self.event_rx.len() {
            let Ok(event) = self.event_rx.try_recv() else {
                break;
            };
            if !matches!(event, BmpEvent::RibInPostRouteMonitoring { .. }) {
                self.handle_event(&event).await;
            }
        }
    }

    async fn reset_loc_rib_collectors(&mut self) {
        let connected: Vec<(usize, u64)> = self
            .collectors
            .iter()
            .filter(|collector| collector.filter.loc_rib)
            .filter_map(|collector| {
                collector
                    .phase
                    .generation()
                    .map(|generation| (collector.id, generation))
            })
            .collect();
        for (id, generation) in connected {
            self.disconnect_current(id, generation);
        }
        // Do not replay an old announcement after a new dump which omits
        // its lost withdrawal. Process just the FIFO prefix already queued
        // before another bootstrap; ordinary peers still need their events.
        for _ in 0..self.event_rx.len() {
            let Ok(event) = self.event_rx.try_recv() else {
                break;
            };
            if !matches!(event, BmpEvent::LocRibRouteMonitoring { .. }) {
                self.handle_event(&event).await;
            }
        }
    }

    /// Run the manager loop. Receives events, encodes, and fans out.
    /// Returns when both channels are closed or an explicit shutdown is
    /// requested.
    pub async fn run(mut self) {
        let mut events_open = true;
        let mut control_open = true;
        let mut live_updates = self.live_updates_rx.take();
        let updates_open = live_updates.is_some();

        while events_open || control_open || updates_open {
            tokio::select! {
                () = self.abandoned.notified() => self.evict_abandoned().await,
                () = self.loc_rib_loss.notified() => self.reset_loc_rib_collectors().await,
                () = self.rib_in_post_loss.notified() => self.reset_rib_in_post_collectors().await,
                maybe_event = self.event_rx.recv(), if events_open => {
                    if let Some(event) = maybe_event {
                        self.handle_event(&event).await;
                    } else {
                        events_open = false;
                        debug!("BMP event channel closed");
                    }
                }
                maybe_control = self.control_rx.recv(), if control_open => {
                    if let Some(control) = maybe_control {
                        if self.handle_control(control).await {
                            break;
                        }
                    } else {
                        control_open = false;
                        debug!("BMP control channel closed");
                    }
                }
                maybe_done = self.dump_done_rx.recv() => {
                    // Never `None`: the manager holds a `dump_done_tx`.
                    if let Some(done) = maybe_done {
                        self.handle_dump_done(&done);
                    }
                }
                maybe_post_done = self.post_dump_done_rx.recv() => {
                    // Never `None`: the manager holds a `post_dump_done_tx`.
                    if let Some(done) = maybe_post_done {
                        self.handle_post_dump_done(&done);
                    }
                }
                maybe_client = self.client_event_rx.recv() => {
                    // Never `None`: the manager holds a `client_event_tx`.
                    if let Some(event) = maybe_client {
                        self.handle_client_event(event).await;
                    }
                }
                maybe_update = recv_live_update(&mut live_updates), if updates_open => {
                    if let Some(CollectorUpdate { target, retire_only, reply }) = maybe_update {
                        self.apply_live_collectors(target, retire_only, reply).await;
                    } else {
                        info!("BMP collector updates channel closed");
                        self.begin_shutdown().await;
                        break;
                    }
                }
            }
        }
        self.signal_clients_shutdown();
        self.fence_and_abort_dumps().await;
        for collector in &mut self.collectors {
            collector.phase = CollectorPhase::Disconnected;
        }
        self.shutdown_clients().await;
        debug!("BMP manager shutting down");
    }

    /// Install one desired collector list. Unchanged specs keep their
    /// connection; removed or changed collectors are fenced and retired with
    /// Termination reason 4; added collectors get fresh never-reused ids and
    /// start only after preceding retirees finish, all before the caller is
    /// acknowledged and without waiting for socket I/O.
    #[expect(
        clippy::too_many_lines,
        reason = "one reconciliation transaction installs state, fences retirees, and orders pending starts"
    )]
    async fn apply_live_collectors(
        &mut self,
        specs: Vec<BmpCollectorSpec>,
        retire_only: bool,
        ack: tokio::sync::oneshot::Sender<()>,
    ) {
        let mut old = std::mem::take(&mut self.collectors);
        let mut new_collectors = Vec::with_capacity(specs.len());
        let mut new_pending = Vec::new();
        // In configuration order. A collector that waits for its sources has
        // no id yet, but operators must see that it is configured.
        let mut listed = Vec::with_capacity(specs.len());
        let mut seen_addresses = std::collections::HashSet::new();
        for spec in specs {
            let Ok(addr) = spec.address.parse::<SocketAddr>() else {
                warn!(
                    address = %spec.address,
                    "invalid BMP collector address in update; ignoring entry"
                );
                continue;
            };
            if !seen_addresses.insert(addr) {
                warn!(
                    address = %spec.address,
                    "duplicate BMP collector address in update; ignoring later entry"
                );
                continue;
            }
            if let Some(pos) = old
                .iter()
                .position(|collector| collector.spec.as_ref() == Some(&spec))
            {
                let kept = old.remove(pos);
                listed.push((Some(kept.id), kept.addr_label.clone()));
                new_collectors.push(kept);
                continue;
            }
            if retire_only {
                listed.push((None, addr.to_string()));
                continue;
            }
            let id = self.next_collector_id;
            self.next_collector_id = self.next_collector_id.saturating_add(1);
            let addr_label = addr.to_string();
            self.metrics.seed_bmp_collector_alert_counters(&addr_label);
            listed.push((Some(id), addr_label.clone()));
            new_collectors.push(Collector {
                id,
                addr,
                addr_label,
                filter: spec.filter,
                version: spec.version,
                spec: Some(spec.clone()),
                phase: CollectorPhase::Disconnected,
                generation: Arc::new(AtomicU64::new(0)),
            });
            new_pending.push(PendingClient { id, addr, spec });
        }

        let new_labels: std::collections::HashSet<String> = new_collectors
            .iter()
            .map(|collector| collector.addr_label.clone())
            .collect();
        for collector in &old {
            let id = collector.id;
            if let Some(client) = self.clients.get(&id) {
                // Set the Termination reason before the stop signal can wake
                // the client.
                client.reason.store(4, Ordering::SeqCst);
                let _ = client.stop.send(true);
                self.retiring.push_back((id, collector.addr));
                let events = self.client_event_tx.clone();
                tokio::spawn(async move {
                    tokio::time::sleep(BMP_CLIENT_STOP_DEADLINE).await;
                    let _ = events.send(ClientEvent::RetireDeadline(id));
                });
            } else {
                self.pending_starts.retain(|pending| pending.id != id);
            }
        }
        let mut tasks = Vec::new();
        for mut collector in old {
            let id = collector.id;
            collector.generation.fetch_add(1, Ordering::SeqCst);
            let was_connected = collector.phase.generation().is_some();
            collector.phase = CollectorPhase::Disconnected;
            if let Some(dump) = self.active_dumps.remove(&id) {
                tasks.push(dump.release());
            }
            if was_connected && collector.filter.loc_rib && self.loc_rib.is_some() {
                self.metrics
                    .clear_bmp_loc_rib_dump_live_buffer(&collector.addr_label);
            }
            if let Some(dump) = self.active_post_dumps.remove(&id) {
                tasks.push(dump.task);
            }
            self.loc_rib_suppressed.remove(&id);
            if !new_labels.contains(&collector.addr_label) {
                self.metrics
                    .reap_bmp_loc_rib_dump_live_buffer(&collector.addr_label);
            }
        }
        self.status.replace_collectors(listed);
        // Replay membership uses binary search, independent of config order.
        new_collectors.sort_unstable_by_key(|collector| collector.id);
        self.collectors = new_collectors;
        self.pending_starts.extend(new_pending);
        if self.collectors.is_empty() {
            tasks.extend(self.active_dumps.drain().map(|(_, dump)| dump.release()));
            tasks.extend(self.active_post_dumps.drain().map(|(_, dump)| dump.task));
            self.clear_disabled_collector_state();
        }
        for task in &tasks {
            task.abort();
        }
        for task in tasks {
            let _ = task.await;
        }

        self.start_pending_clients();
        let _ = ack.send(());
    }

    /// Without collectors nothing can complete a replay. Keep the Peer Ups:
    /// sessions still hold their streams while the only collector is replaced
    /// or its removal is undone, and do not send Peer Up again. Turning BMP
    /// off makes each session send the Peer Down that frees its entry.
    fn clear_disabled_collector_state(&mut self) {
        for (_, (replay, _)) in self.outbound_replays.drain() {
            replay.cancel();
        }
        self.loc_rib_suppressed.clear();
    }

    /// Start every waiting client whose address no retiring client still uses.
    fn start_pending_clients(&mut self) {
        for pending in std::mem::take(&mut self.pending_starts) {
            if !self
                .collectors
                .iter()
                .any(|collector| collector.id == pending.id)
            {
                continue;
            }
            if (self.retiring.iter()).any(|&(_, addr)| addr == pending.addr) {
                self.pending_starts.push_back(pending);
                continue;
            }
            self.spawn_live_client(pending);
        }
    }

    fn spawn_live_client(&mut self, pending: PendingClient) {
        let Some(control_tx) = self.live_control_tx.clone() else {
            debug!(
                collector_id = pending.id,
                "no live control sender; not spawning BMP client"
            );
            return;
        };
        let PendingClient { id, addr, spec } = pending;
        let (stop, stop_rx) = tokio::sync::watch::channel(false);
        let reason = Arc::new(AtomicU16::new(0));
        let metrics = self.metrics.clone();
        let events = self.client_event_tx.clone();
        let client = crate::client::BmpClient::new(
            crate::types::BmpClientConfig {
                collector_id: id,
                collector_addr: addr,
                reconnect_interval: spec.reconnect_interval,
                version: spec.version,
            },
            spec.sys_name,
            spec.sys_descr,
            control_tx,
            metrics,
        )
        .with_reconnect_shutdown(stop_rx)
        .with_termination_reason(Arc::clone(&reason));
        let addr_label = addr.to_string();
        let client = if let Some(guard) = self.status.claim_client(id, &addr_label) {
            client.with_collector_status(guard)
        } else {
            debug!(collector_id = id, collector = %addr, "collector status row missing; starting untracked BMP client");
            client
        };
        info!(collector_id = id, collector = %addr, "spawning BMP client");
        let handle = tokio::spawn(async move {
            client.run().await;
            let _ = events.send(ClientEvent::Exited(id));
        });
        self.clients.insert(
            id,
            ManagedClient {
                stop,
                reason,
                handle,
            },
        );
    }

    async fn handle_client_event(&mut self, event: ClientEvent) {
        match event {
            ClientEvent::Exited(id) => {
                if let Some(client) = self.clients.remove(&id) {
                    let _ = client.handle.await;
                }
                self.retiring.retain(|&(retiring, _)| retiring != id);
                self.start_pending_clients();
            }
            ClientEvent::RetireDeadline(id) => {
                let Some(pos) = self
                    .retiring
                    .iter()
                    .position(|&(retiring, _)| retiring == id)
                else {
                    return;
                };
                self.retiring.remove(pos);
                if let Some(client) = self.clients.remove(&id) {
                    client.handle.abort();
                    let _ = client.handle.await;
                }
                warn!(
                    collector_id = id,
                    timeout_ms = BMP_CLIENT_STOP_DEADLINE.as_millis(),
                    "BMP client did not retire before the deadline; aborted its task"
                );
                self.start_pending_clients();
            }
        }
    }

    /// Ask every active client to stop with daemon-shutdown reason 0.
    /// Retiring collectors keep their administrative-close reason.
    fn signal_clients_shutdown(&mut self) {
        let retiring: std::collections::HashSet<usize> =
            self.retiring.iter().map(|&(id, _)| id).collect();
        for (&id, client) in &self.clients {
            if retiring.contains(&id) {
                continue;
            }
            client.reason.store(0, Ordering::SeqCst);
            let _ = client.stop.send(true);
        }
    }

    /// Stop and reap every manager-owned client under one aggregate deadline.
    async fn shutdown_clients(&mut self) {
        self.pending_starts.clear();
        self.signal_clients_shutdown();
        if self.clients.is_empty() {
            self.retiring.clear();
            return;
        }
        let mut ids: Vec<usize> = self.clients.keys().copied().collect();
        ids.sort_unstable();
        let deadline = tokio::time::Instant::now() + BMP_CLIENT_STOP_DEADLINE;
        let mut index = 0;
        while index < ids.len() {
            let id = ids[index];
            let Some(mut client) = self.clients.remove(&id) else {
                index += 1;
                continue;
            };
            match tokio::time::timeout_at(deadline, &mut client.handle).await {
                Ok(Ok(())) => {
                    index += 1;
                }
                Ok(Err(error)) => {
                    warn!(
                        collector_id = id,
                        error = %error,
                        "BMP client task failed during shutdown"
                    );
                    index += 1;
                }
                Err(_) => {
                    let remaining = ids.len() - index;
                    warn!(
                        remaining,
                        timeout_ms = BMP_CLIENT_STOP_DEADLINE.as_millis(),
                        "BMP clients did not stop before the aggregate deadline; aborting remaining tasks"
                    );
                    client.handle.abort();
                    let mut aborted = vec![client.handle];
                    for &rest in &ids[index + 1..] {
                        if let Some(client) = self.clients.remove(&rest) {
                            client.handle.abort();
                            aborted.push(client.handle);
                        }
                    }
                    for handle in aborted {
                        let _ = handle.await;
                    }
                    break;
                }
            }
        }
        self.retiring.clear();
    }

    fn encode_event(event: &BmpEvent, version: BmpVersion) -> Bytes {
        match event {
            BmpEvent::OutboundReplayBegin { .. }
            | BmpEvent::OutboundReplayReset { .. }
            | BmpEvent::OutboundReplayComplete { .. }
            | BmpEvent::RibInPostRouteMonitoring { .. }
            | BmpEvent::LocRibRouteMonitoring { .. }
            | BmpEvent::LocRibStats { .. } => {
                unreachable!("special events are handled separately")
            }
            BmpEvent::PeerUp {
                peer_info,
                local_open,
                remote_open,
                local_addr,
                local_port,
                remote_port,
                ..
            } => codec::encode_peer_up(
                peer_info,
                *local_addr,
                *local_port,
                *remote_port,
                local_open,
                remote_open,
                version,
            ),
            BmpEvent::PeerDown { peer_info, reason } => {
                codec::encode_peer_down(peer_info, reason, version)
            }
            BmpEvent::RouteMonitoring {
                peer_info,
                update_pdu,
                // Path marking is Loc-RIB-only: the rib-in tap fires at
                // receive time (before best-path selection) and rib-out
                // is per-peer staged output — neither has an honest
                // local decision status to mark.
            } => codec::encode_route_monitoring(peer_info, update_pdu, None, version),
            BmpEvent::StatsReport {
                peer_info,
                adj_rib_in_routes,
                rfc9972_adj_rib_in_pre,
                rfc9972_adj_rib_in_post_total,
                rfc9972_adj_rib_in_post,
                rfc9972_policy_rejects,
                rfc9972_rpki_adj_rib_in_post,
                adj_rib_out_post,
            } => {
                let mut counters = Vec::new();
                let mut afi_counters = Vec::new();
                // RFC 7854 type 7 and RFC 9972 type 18 carry the same exact
                // pre-policy count; RFC 9972 §5 recommends sending both.
                if let Some(value) = *adj_rib_in_routes {
                    counters.push(codec::StatCounter {
                        stat_type: 7,
                        value,
                    });
                    counters.push(codec::StatCounter {
                        stat_type: 18,
                        value,
                    });
                }
                if let Some(per_family) = rfc9972_adj_rib_in_pre {
                    append_family_counters(&[19], per_family, &mut afi_counters);
                }
                if let Some(total) = *rfc9972_adj_rib_in_post_total {
                    counters.push(codec::StatCounter {
                        stat_type: 20,
                        value: total,
                    });
                }
                if let Some(per_family) = rfc9972_adj_rib_in_post {
                    append_family_counters(&[21, 23], per_family, &mut afi_counters);
                }
                if let Some(per_family) = rfc9972_policy_rejects {
                    append_family_counters(&[22], per_family, &mut afi_counters);
                }
                if let Some(per_family) = rfc9972_rpki_adj_rib_in_post {
                    append_rpki_validation_counters(per_family, &mut afi_counters);
                }
                // RFC 8671: type 15 = post-policy Adj-RIB-Out total,
                // type 17 = its per-AFI/SAFI breakdown. Omitted when
                // the counts were unavailable this tick.
                if let Some(per_family) = adj_rib_out_post {
                    counters.push(codec::StatCounter {
                        stat_type: 15,
                        value: per_family.iter().map(|(_, _, count)| count).sum(),
                    });
                    append_family_counters(&[17], per_family, &mut afi_counters);
                }
                codec::encode_stats_report(peer_info, &counters, &afi_counters, version)
            }
        }
    }

    /// Encode and fan out an RFC 9069 Loc-RIB event to `loc_rib`
    /// collectors. Dropped silently when Loc-RIB monitoring is not
    /// configured (no collector monitors the view).
    ///
    /// A collector with an in-flight initial dump does not receive the
    /// message directly: it is held back in the dump's buffer and sent
    /// after the chunk in work, or after the End-of-RIB for the last chunk
    /// ([`Self::handle_dump_done`]), so a change always follows the dump
    /// row that it supersedes.
    #[expect(
        clippy::too_many_lines,
        reason = "encoding, fan-out, and fail-closed fencing form one actor transaction"
    )]
    async fn handle_loc_rib_event(&mut self, event: &BmpEvent) {
        let Some(cfg) = self.loc_rib.clone() else {
            return;
        };
        if !matches!(
            event,
            BmpEvent::LocRibRouteMonitoring { .. } | BmpEvent::LocRibStats { .. }
        ) {
            return;
        }
        let now = std::time::SystemTime::now();
        let encode = |version: BmpVersion| match event {
            BmpEvent::LocRibRouteMonitoring {
                update_pdu,
                timestamp,
                path_status,
            } => codec::encode_route_monitoring(
                &cfg.peer_info(*timestamp),
                update_pdu,
                *path_status,
                version,
            ),
            BmpEvent::LocRibStats { per_family } => {
                // RFC 9069 stat type 8 = Loc-RIB total (64-bit gauge),
                // type 10 = its per-AFI/SAFI breakdown.
                let counters = vec![codec::StatCounter {
                    stat_type: 8,
                    value: per_family.iter().map(|(_, _, count)| count).sum(),
                }];
                let afi_counters: Vec<codec::AfiStatCounter> = per_family
                    .iter()
                    .map(|&(afi, safi, value)| codec::AfiStatCounter {
                        stat_type: 10,
                        afi,
                        safi,
                        value,
                    })
                    .collect();
                codec::encode_stats_report(&cfg.peer_info(now), &counters, &afi_counters, version)
            }
            _ => unreachable!("guarded above"),
        };
        let mut memo: [Option<Bytes>; 2] = [None, None];
        let mut overflowed = Vec::new();
        let mut failed = Vec::new();
        let mut tasks = Vec::new();
        for idx in 0..self.collectors.len() {
            let collector_id = self.collectors[idx].id;
            if !self.collectors[idx].filter.loc_rib
                || self.loc_rib_suppressed.contains(&collector_id)
            {
                continue;
            }
            let version = self.collectors[idx].version;
            let msg = memo[version.idx()]
                .get_or_insert_with(|| encode(version))
                .clone();
            let current_generation = self.collectors[idx].phase.generation();
            if self
                .active_dumps
                .get(&collector_id)
                .is_some_and(|dump| Some(dump.generation) != current_generation)
                && let Some(stale) = self.active_dumps.remove(&collector_id)
            {
                tasks.push(stale.release());
            }
            let collector = &mut self.collectors[idx];
            let addr = collector.addr;
            let addr_label = collector.addr_label.as_str();
            match &mut collector.phase {
                CollectorPhase::Disconnected => {}
                CollectorPhase::BootstrapPending { loc_rib_buffer, .. } => {
                    let overflow = buffer_post_message(loc_rib_buffer, LOC_RIB_NEIGHBOR, msg);
                    self.metrics
                        .observe_bmp_loc_rib_dump_live_buffer(addr_label, loc_rib_buffer.len());
                    if overflow {
                        overflowed.push(collector_id);
                    }
                }
                CollectorPhase::Active {
                    generation, sender, ..
                } => {
                    if self
                        .active_dumps
                        .get(&collector_id)
                        .is_some_and(|dump| *generation == dump.generation)
                    {
                        if let Some(dump) = self.active_dumps.get(&collector_id) {
                            let live = &mut lock_rows(&dump.rows).live;
                            let overflow = buffer_post_message(live, LOC_RIB_NEIGHBOR, msg);
                            self.metrics
                                .observe_bmp_loc_rib_dump_live_buffer(addr_label, live.len());
                            if overflow {
                                overflowed.push(collector_id);
                            }
                        }
                    } else if let Err(e) = sender.try_send(msg) {
                        let reason = trysend_reason(&e);
                        self.metrics
                            .record_bmp_collector_drop(addr_label, "fan_out", reason, 1);
                        failed.push((collector_id, *generation));
                        warn!(collector = %addr, error = %e, "BMP collector channel full or closed, resetting generation");
                    }
                }
            }
        }
        tasks.extend(self.fence_collector_generations_now(failed));

        // Fence every affected generation before awaiting any forwarder. TCP
        // EOF invalidates all rows already observed for that BMP session.
        for collector_id in overflowed {
            let Some(idx) = self.collector_pos(collector_id) else {
                continue;
            };
            self.collectors[idx]
                .generation
                .fetch_add(1, Ordering::SeqCst);
            let phase = std::mem::replace(
                &mut self.collectors[idx].phase,
                CollectorPhase::Disconnected,
            );
            let discarded = match phase {
                CollectorPhase::BootstrapPending { loc_rib_buffer, .. } => loc_rib_buffer.len(),
                CollectorPhase::Active { .. } => {
                    let dump = self.active_dumps.remove(&collector_id).unwrap();
                    let len = lock_rows(&dump.rows).live.len();
                    tasks.push(dump.release());
                    len
                }
                CollectorPhase::Disconnected => unreachable!("validated connected phase"),
            };
            if let Some(dump) = self.active_post_dumps.remove(&collector_id) {
                tasks.push(dump.task);
            }
            self.metrics.record_bmp_collector_drop(
                &self.collectors[idx].addr.to_string(),
                "loc_rib_dump",
                "live_buffer_full",
                u64::try_from(discarded).unwrap_or(u64::MAX),
            );
            self.metrics
                .clear_bmp_loc_rib_dump_live_buffer(&self.collectors[idx].addr.to_string());
            warn!(collector = %self.collectors[idx].addr, discarded, "live Loc-RIB buffer exceeded its bound; closing incomplete BMP generation");
        }
        for task in &tasks {
            task.abort();
        }
        for task in tasks {
            let _ = task.await;
        }
    }

    fn enroll_outbound_replay(&mut self, peer: u64, replay: &Arc<crate::BmpReplay>) {
        let active = self
            .outbound_replays
            .get(&peer)
            .is_some_and(|(old, _)| old.is_valid());
        // filtering and retention preserve stable collector ids and order.
        let collectors: Vec<_> = self
            .collectors
            .iter()
            .filter_map(|collector| {
                if collector.filter.rib_out_post
                    && !collector.filter.rib_in_pre
                    && !collector.filter.rib_in_post
                    && let CollectorPhase::Active { generation, .. } = collector.phase
                {
                    Some((collector.id, generation))
                } else {
                    None
                }
            })
            .collect();
        let accepted =
            replay.is_valid() && !active && self.has_live_peer(peer) && !collectors.is_empty();
        if accepted {
            self.outbound_replays
                .insert(peer, (Arc::clone(replay), collectors));
        }
        replay.acknowledge(accepted);
    }

    async fn handle_rib_in_post_event(&mut self, event: &BmpEvent) {
        let BmpEvent::RibInPostRouteMonitoring {
            neighbor,
            connection_id,
            update_pdu,
            timestamp,
        } = event
        else {
            return;
        };
        if !self.has_live_peer(*neighbor) {
            return;
        }
        // The RIB can report changes of an ended session after the Peer Up of
        // its successor, whose table starts later and has every route.
        let Some(up) = self
            .peer_up_cache
            .get(neighbor)
            .filter(|up| up.connection_id == *connection_id)
        else {
            return;
        };
        let mut peer_info = up.peer_info.clone();
        peer_info.is_post_policy = true;
        peer_info.is_rib_out = false;
        peer_info.timestamp = *timestamp;
        self.fan_out_table_change(&peer_info, update_pdu).await;
    }

    /// Both input views share one ordered queue per collector generation.
    async fn fan_out_table_change(&mut self, peer_info: &crate::BmpPeerInfo, update_pdu: &Bytes) {
        let neighbor = &peer_info.neighbor;
        let encode = |version| codec::encode_route_monitoring(peer_info, update_pdu, None, version);
        let mut memo: [Option<Bytes>; 2] = [None, None];
        let mut overflowed = Vec::new();
        let mut failed = Vec::new();
        let mut tasks = Vec::new();
        for collector in &mut self.collectors {
            let collector_id = collector.id;
            let filter = &collector.filter;
            if !filter.monitors_input(peer_info.is_post_policy) {
                continue;
            }
            let version = collector.version;
            let current_generation = collector.phase.generation();
            if self
                .active_post_dumps
                .get(&collector_id)
                .is_some_and(|dump| Some(dump.generation) != current_generation)
                && let Some(stale) = self.active_post_dumps.remove(&collector_id)
            {
                tasks.push(stale.task);
            }
            let msg = memo[version.idx()]
                .get_or_insert_with(|| encode(version))
                .clone();
            let addr = collector.addr;
            let addr_label = collector.addr_label.as_str();
            match &mut collector.phase {
                CollectorPhase::Disconnected => {}
                CollectorPhase::BootstrapPending {
                    rib_in_post_buffer, ..
                } => {
                    if buffer_post_message(rib_in_post_buffer, *neighbor, msg) {
                        overflowed.push(collector_id);
                    }
                }
                CollectorPhase::Active {
                    generation, sender, ..
                } => {
                    if self
                        .active_post_dumps
                        .get(&collector_id)
                        .is_some_and(|dump| *generation == dump.generation)
                    {
                        if let Some(dump) = self.active_post_dumps.get(&collector_id)
                            && buffer_post_message(&mut lock_rows(&dump.rows).live, *neighbor, msg)
                        {
                            overflowed.push(collector_id);
                        }
                    } else if let Err(e) = sender.try_send(msg) {
                        let reason = trysend_reason(&e);
                        self.metrics
                            .record_bmp_collector_drop(addr_label, "fan_out", reason, 1);
                        failed.push((collector_id, *generation));
                        warn!(collector = %addr, error = %e, "BMP collector channel full or closed, resetting generation");
                    }
                }
            }
        }
        // Fence every affected generation before awaiting any forwarder.
        for collector_id in overflowed {
            let Some(idx) = self.collector_pos(collector_id) else {
                continue;
            };
            let collector = &self.collectors[idx];
            let (generation, discarded) = match &collector.phase {
                CollectorPhase::Disconnected => continue,
                CollectorPhase::BootstrapPending {
                    generation,
                    rib_in_post_buffer,
                    ..
                } => (*generation, rib_in_post_buffer.len()),
                CollectorPhase::Active { generation, .. } => (
                    *generation,
                    self.active_post_dumps
                        .get(&collector_id)
                        .map_or(0, |dump| lock_rows(&dump.rows).live.len()),
                ),
            };
            self.metrics.record_bmp_collector_drop(
                &collector.addr_label,
                "rib_in_post_dump",
                "live_buffer_full",
                u64::try_from(discarded).unwrap_or(u64::MAX),
            );
            warn!(collector = %collector.addr, discarded, "live Adj-RIB-In buffer exceeded its bound; closing incomplete BMP generation");
            failed.push((collector_id, generation));
        }
        tasks.extend(self.fence_collector_generations_now(failed));
        for task in &tasks {
            task.abort();
        }
        for task in tasks {
            let _ = task.await;
        }
    }

    fn retain_active_collectors(&self, collectors: &mut Vec<(usize, u64)>) {
        collectors.retain(|&(collector_id, generation)| {
            self.collectors
                .iter()
                .find(|collector| collector.id == collector_id)
                .is_some_and(|collector| {
                    matches!(
                        collector.phase,
                        CollectorPhase::Active { generation: current, .. } if current == generation
                    )
                })
        });
    }

    async fn handle_outbound_replay_event(&mut self, event: &BmpEvent) {
        match event {
            BmpEvent::OutboundReplayBegin { peer_info, replay } => {
                self.enroll_outbound_replay(peer_info.neighbor, replay);
            }
            BmpEvent::OutboundReplayReset {
                peer_info,
                replay,
                reply,
            } => {
                let peer = peer_info.neighbor;
                let Some((current, _)) = self.outbound_replays.get(&peer) else {
                    let _ = reply.try_send(false);
                    return;
                };
                if !Arc::ptr_eq(current, replay) || !replay.is_valid() || replay.reset_started() {
                    let _ = reply.try_send(false);
                    return;
                }
                let (_, mut collectors) = self
                    .outbound_replays
                    .remove(&peer)
                    .expect("matched enrollment");
                // A reconnect between enrollment and admission belongs to neither
                // the reset nor the completion, even at the same collector id.
                self.retain_active_collectors(&mut collectors);
                let up = &self.peer_up_cache[&peer];
                let mut accepted =
                    !collectors.is_empty() && !up.epoch.abandoned() && replay.begin_view_reset();
                if accepted {
                    let cached = up.encoded.clone();
                    let mut down_info = peer_info.clone();
                    down_info.is_rib_out = false;
                    down_info.is_post_policy = false;
                    let down = BmpEvent::PeerDown {
                        peer_info: down_info,
                        reason: crate::PeerDownReason::MonitoringStopped,
                    };
                    self.fan_out_filtered(
                        |id, _| collectors.binary_search_by_key(&id, |e| e.0).is_ok(),
                        |version| Self::encode_event(&down, version),
                    )
                    .await;
                    self.fan_out_filtered(
                        |id, _| collectors.binary_search_by_key(&id, |e| e.0).is_ok(),
                        |version| cached[version.idx()].clone(),
                    )
                    .await;
                    self.retain_active_collectors(&mut collectors);
                    accepted = replay.is_valid() && !collectors.is_empty();
                    if accepted {
                        self.outbound_replays
                            .insert(peer, (Arc::clone(replay), collectors));
                    }
                }
                if reply.try_send(accepted).is_err() || !accepted {
                    replay.cancel();
                }
            }
            BmpEvent::OutboundReplayComplete {
                peer_info,
                replay,
                end_of_rib,
            } => {
                let peer = peer_info.neighbor;
                let matches = self
                    .outbound_replays
                    .get(&peer)
                    .is_some_and(|(current, _)| Arc::ptr_eq(current, replay));
                if !matches || !replay.reset_started() {
                    return;
                }
                let (_, mut enrolled) = self
                    .outbound_replays
                    .remove(&peer)
                    .expect("matched replay exists");
                if !replay.is_valid() || !self.has_live_peer(peer) {
                    return;
                }
                self.retain_active_collectors(&mut enrolled);
                for pdu in end_of_rib {
                    if !replay.is_valid() || !self.has_live_peer(peer) {
                        return;
                    }
                    self.fan_out_filtered(
                        |id, filter| {
                            filter.rib_out_post
                                && enrolled.binary_search_by_key(&id, |e| e.0).is_ok()
                        },
                        |version| codec::encode_route_monitoring(peer_info, pdu, None, version),
                    )
                    .await;
                }
            }

            _ => unreachable!("outbound replay events only"),
        }
    }

    fn has_live_peer(&self, peer: u64) -> bool {
        self.peer_up_cache
            .get(&peer)
            .is_some_and(|up| !up.epoch.abandoned())
    }

    /// Send the Peer Down that an abandoned session could not queue. Its
    /// later events are ignored and a successor's Peer Up comes after this,
    /// so collectors keep their connections and the views of other peers,
    /// which a reconnect would not rebuild.
    async fn evict_abandoned(&mut self) {
        let lost: Vec<_> = self
            .peer_up_cache
            .extract_if(|_, up| up.epoch.abandoned())
            .collect();
        for (peer, up) in lost {
            if let Some((replay, _)) = self.outbound_replays.remove(&peer) {
                replay.cancel();
            }
            let down = BmpEvent::PeerDown {
                peer_info: crate::BmpPeerInfo {
                    timestamp: std::time::SystemTime::now(),
                    ..up.peer_info
                },
                reason: crate::PeerDownReason::LocalNoNotification(0),
            };
            self.end_post_rows(peer);
            self.fan_out(|version| Self::encode_event(&down, version))
                .await;
        }
    }

    async fn handle_event(&mut self, event: &BmpEvent) {
        match event {
            BmpEvent::OutboundReplayBegin { .. }
            | BmpEvent::OutboundReplayReset { .. }
            | BmpEvent::OutboundReplayComplete { .. } => {
                self.handle_outbound_replay_event(event).await;
            }
            BmpEvent::RibInPostRouteMonitoring { .. } => {
                self.handle_rib_in_post_event(event).await;
            }
            BmpEvent::LocRibRouteMonitoring { .. } | BmpEvent::LocRibStats { .. } => {
                self.handle_loc_rib_event(event).await;
            }
            BmpEvent::PeerUp {
                peer_info,
                epoch,
                connection_id,
                ..
            } => {
                // A successor can beat the abandonment wake. Do not overwrite
                // the only record that collectors still need a Peer Down.
                if self
                    .peer_up_cache
                    .get(&peer_info.neighbor)
                    .is_some_and(|up| up.epoch.abandoned())
                {
                    self.evict_abandoned().await;
                }
                if let Some((replay, _)) = self.outbound_replays.remove(&peer_info.neighbor) {
                    replay.cancel();
                }

                epoch.register(&self.abandoned);
                if epoch.abandoned() {
                    self.peer_up_cache.remove(&peer_info.neighbor);
                    return;
                }

                // Encode both versions eagerly: the cache must be able
                // to replay to any collector version on reconnect.
                let encoded = [
                    Self::encode_event(event, BmpVersion::V3),
                    Self::encode_event(event, BmpVersion::V4),
                ];
                self.end_post_rows(peer_info.neighbor);
                self.fan_out(|version| encoded[version.idx()].clone()).await;
                self.peer_up_cache.insert(
                    peer_info.neighbor,
                    CachedPeerUp {
                        peer_info: peer_info.clone(),
                        connection_id: *connection_id,
                        encoded,
                        epoch: Arc::clone(epoch),
                    },
                );
                self.start_post_table_for_peer(peer_info.neighbor);
            }
            BmpEvent::PeerDown { peer_info, .. } => {
                if let Some((replay, _)) = self.outbound_replays.remove(&peer_info.neighbor) {
                    replay.cancel();
                }

                self.peer_up_cache.remove(&peer_info.neighbor);
                self.end_post_rows(peer_info.neighbor);
                self.fan_out(|version| Self::encode_event(event, version))
                    .await;
            }
            // Events already queued behind an abandoned Peer Up can beat
            // the eviction wake or outlive the cache entry. The successor
            // queues its own Peer Up before emitting routes.
            BmpEvent::StatsReport { peer_info, .. } if !self.has_live_peer(peer_info.neighbor) => {}
            // Route monitoring is the only per-collector-filtered
            // message: rib-in RM only to `rib_in_pre` collectors,
            // rib-out RM only to `rib_out_post` collectors.
            BmpEvent::RouteMonitoring {
                peer_info,
                update_pdu,
            } => {
                let Some(up) = self
                    .peer_up_cache
                    .get(&peer_info.neighbor)
                    .filter(|up| !up.epoch.abandoned())
                else {
                    return;
                };
                if !peer_info.is_rib_out && up.epoch.pre().is_some() {
                    self.fan_out_table_change(peer_info, update_pdu).await;
                    return;
                }
                let rib_out = peer_info.is_rib_out;
                self.fan_out_filtered(
                    |_, f| {
                        if rib_out {
                            f.rib_out_post
                        } else {
                            f.rib_in_pre
                        }
                    },
                    |version| Self::encode_event(event, version),
                )
                .await;
            }
            BmpEvent::StatsReport { .. } => {
                self.fan_out(|version| Self::encode_event(event, version))
                    .await;
            }
        }
    }

    /// Returns true when manager should exit.
    async fn handle_control(&mut self, control: BmpControlEvent) -> bool {
        match control {
            BmpControlEvent::CollectorConnected {
                collector_id,
                collector_addr,
                sender,
                bootstrap,
            } => {
                self.handle_collector_connected(collector_id, collector_addr, sender, bootstrap)
                    .await;
                false
            }
            BmpControlEvent::CollectorDisconnected {
                collector_id,
                collector_addr,
                generation,
            } => {
                self.handle_collector_disconnected(collector_id, collector_addr, generation);
                false
            }
            BmpControlEvent::CollectorBootstrapComplete {
                collector_id,
                generation,
            } => {
                self.handle_bootstrap_complete(collector_id, generation);
                false
            }
            BmpControlEvent::Shutdown => {
                self.begin_shutdown().await;
                self.shutdown_clients().await;
                true
            }
        }
    }

    /// Ordered daemon shutdown: notify manager-owned clients, drain already
    /// accepted events, fence generations and dumps, then emit the terminal
    /// Loc-RIB Peer Down before dropping the generation senders.
    async fn begin_shutdown(&mut self) {
        info!("BMP manager received shutdown request");
        self.signal_clients_shutdown();
        // Control and data use distinct channels. Drain every data
        // event already accepted before fencing generations so its
        // wire message precedes the terminal Loc-RIB Peer Down.
        while let Ok(event) = self.event_rx.try_recv() {
            self.handle_event(&event).await;
        }
        self.fence_and_abort_dumps().await;
        // RFC 9069 §5.3: emit Peer Down only for a generation whose
        // bootstrap carried the matching Loc-RIB Peer Up, including a
        // pending bootstrap the client will finish before Termination.
        if let Some(cfg) = self.loc_rib.clone() {
            let now = std::time::SystemTime::now();
            let mut memo: [Option<Bytes>; 2] = [None, None];
            for collector in &self.collectors {
                let (sender, loc_rib_peer_up) = match &collector.phase {
                    CollectorPhase::Active {
                        sender,
                        loc_rib_peer_up,
                        ..
                    }
                    | CollectorPhase::BootstrapPending {
                        sender,
                        loc_rib_peer_up,
                        ..
                    } => (sender, *loc_rib_peer_up),
                    CollectorPhase::Disconnected => continue,
                };
                if !loc_rib_peer_up {
                    continue;
                }
                let msg = memo[collector.version.idx()]
                    .get_or_insert_with(|| {
                        codec::encode_loc_rib_peer_down(&cfg, now, collector.version)
                    })
                    .clone();
                if let Err(e) = sender.try_send(msg) {
                    self.metrics.record_bmp_collector_drop(
                        &collector.addr.to_string(),
                        "fan_out",
                        trysend_reason(&e),
                        1,
                    );
                    warn!(collector = %collector.addr, error = %e, "failed to enqueue shutdown Loc-RIB Peer Down");
                }
            }
        }
        // Dropping the last sender for every active generation lets
        // clients drain Peer Down before emitting Termination.
        for collector in &mut self.collectors {
            if collector.phase.loc_rib_peer_up() {
                self.metrics
                    .clear_bmp_loc_rib_dump_live_buffer(&collector.addr.to_string());
            }
            collector.phase = CollectorPhase::Disconnected;
        }
    }

    /// Fence every connection generation and wait until all dump forwarders
    /// have observed cancellation. Awaiting is load-bearing: a task that is
    /// merely told to abort can still enqueue one final row after Peer Down.
    async fn fence_and_abort_dumps(&mut self) {
        let mut tasks: Vec<_> = self
            .active_dumps
            .drain()
            .map(|(_, dump)| dump.release())
            .collect();
        for collector in &self.collectors {
            collector.generation.fetch_add(1, Ordering::SeqCst);
            if collector.phase.loc_rib_peer_up() {
                self.metrics
                    .clear_bmp_loc_rib_dump_live_buffer(&collector.addr.to_string());
            }
        }
        tasks.extend(self.active_post_dumps.drain().map(|(_, dump)| dump.task));
        for task in &tasks {
            task.abort();
        }
        for task in tasks {
            let _ = task.await;
        }
    }

    fn cancel_dump(&mut self, collector_id: usize) {
        self.cancel_post_dump(collector_id);
        if let Some(dump) = self.active_dumps.remove(&collector_id) {
            dump.release();
            debug!(
                collector_id,
                "cancelled stale Loc-RIB dump from superseded collector connection"
            );
        }
    }

    async fn handle_collector_connected(
        &mut self,
        collector_id: usize,
        collector_addr: SocketAddr,
        sender: mpsc::Sender<Bytes>,
        bootstrap: tokio::sync::oneshot::Sender<BmpCollectorBootstrap>,
    ) {
        let Some(pos) = self.collector_pos(collector_id) else {
            warn!(collector_id, collector = %collector_addr, "BMP connect target id unknown, rejecting connection");
            return;
        };
        if self.collectors[pos].addr != collector_addr {
            warn!(collector_id, configured = %self.collectors[pos].addr, reported = %collector_addr, "BMP connect address mismatch, rejecting connection");
            return;
        }

        self.cancel_dump(collector_id);
        // The connect control message can win the select over the wake. The
        // connection this one replaces needs no Peer Down.
        self.collectors[pos].phase = CollectorPhase::Disconnected;
        self.evict_abandoned().await;
        let collector = &mut self.collectors[pos];
        let generation = collector.generation.fetch_add(1, Ordering::SeqCst) + 1;
        let addr_label = collector.addr.to_string();
        self.metrics.record_bmp_replay_attempt(&addr_label);

        // Stable ordering makes reconnect behavior deterministic without
        // retaining any history beyond the current Peer Up cache.
        let mut peers: Vec<_> = self.peer_up_cache.iter().collect();
        peers.sort_unstable_by_key(|&(&neighbor, up)| (up.peer_info.peer_addr, neighbor));
        let mut messages = Vec::with_capacity(peers.len() + usize::from(collector.filter.loc_rib));
        let mut has_pre_table = false;
        for (_, up) in peers {
            has_pre_table |= collector.filter.rib_in_pre && up.epoch.pre().is_some();
            messages.push(up.encoded[collector.version.idx()].clone());
        }
        let loc_rib_peer_up = collector.filter.loc_rib && self.loc_rib.is_some();
        if loc_rib_peer_up {
            self.metrics.reset_bmp_loc_rib_dump_live_buffer(&addr_label);
        }
        if let Some(cfg) = self.loc_rib.as_ref().filter(|_| loc_rib_peer_up) {
            messages.push(codec::encode_loc_rib_peer_up(
                cfg,
                std::time::SystemTime::now(),
                collector.version,
            ));
        }

        collector.phase = CollectorPhase::BootstrapPending {
            generation,
            sender,
            loc_rib_peer_up,
            loc_rib_buffer: HeldPost::new(),
            rib_in_post_buffer: HeldPost::new(),
            has_pre_table,
            started_at: std::time::SystemTime::now(),
        };
        self.loc_rib_suppressed.remove(&collector_id);
        info!(
            collector_id,
            collector = %collector_addr,
            generation,
            peer_count = self.peer_up_cache.len(),
            loc_rib_peer_up,
            "BMP collector connected, returning ordered bootstrap"
        );
        if bootstrap
            .send(BmpCollectorBootstrap {
                generation,
                messages,
            })
            .is_err()
        {
            warn!(collector_id, collector = %collector_addr, generation, "BMP client dropped bootstrap acknowledgement receiver");
            self.disconnect_current(collector_id, generation);
        }
    }

    fn handle_bootstrap_complete(&mut self, collector_id: usize, generation: u64) {
        let Some(pos) = self.collector_pos(collector_id) else {
            warn!(
                collector_id,
                generation, "BMP bootstrap completion target id unknown, ignoring"
            );
            return;
        };
        let old_phase = std::mem::replace(
            &mut self.collectors[pos].phase,
            CollectorPhase::Disconnected,
        );
        let (loc_rib_buffer, rib_in_post_buffer, started_at, has_pre_table) = match old_phase {
            CollectorPhase::BootstrapPending {
                generation: current,
                sender,
                loc_rib_peer_up,
                loc_rib_buffer,
                rib_in_post_buffer,
                has_pre_table,
                started_at,
            } if current == generation => {
                self.collectors[pos].phase = CollectorPhase::Active {
                    generation,
                    sender,
                    loc_rib_peer_up,
                };
                (
                    loc_rib_buffer,
                    rib_in_post_buffer,
                    started_at,
                    has_pre_table,
                )
            }
            other => {
                self.collectors[pos].phase = other;
                debug!(collector_id, generation, current = ?self.collectors[pos].phase.generation(), "stale BMP bootstrap completion ignored");
                return;
            }
        };
        debug!(
            collector_id,
            generation, "BMP collector bootstrap completed"
        );
        self.start_loc_rib_dump(collector_id, generation, loc_rib_buffer, started_at);
        self.start_post_dump_for_connect(
            collector_id,
            generation,
            rib_in_post_buffer,
            has_pre_table,
        );
    }

    fn handle_collector_disconnected(
        &mut self,
        collector_id: usize,
        collector_addr: SocketAddr,
        generation: u64,
    ) {
        let Some(collector) = self
            .collectors
            .iter()
            .find(|collector| collector.id == collector_id)
        else {
            warn!(collector_id, collector = %collector_addr, generation, "BMP disconnect target id unknown, ignoring");
            return;
        };
        if collector.addr != collector_addr || collector.phase.generation() != Some(generation) {
            debug!(collector_id, collector = %collector_addr, generation, current = ?collector.phase.generation(), "stale or mismatched BMP disconnect ignored");
            return;
        }
        debug!(collector_id, collector = %collector_addr, generation, "BMP collector disconnected");
        self.disconnect_current(collector_id, generation);
    }

    fn disconnect_current(&mut self, collector_id: usize, generation: u64) {
        self.cancel_dump(collector_id);
        let Some(pos) = self.collector_pos(collector_id) else {
            return;
        };
        let collector = &mut self.collectors[pos];
        if collector.phase.generation() == Some(generation) {
            if collector.filter.loc_rib && self.loc_rib.is_some() {
                self.metrics
                    .clear_bmp_loc_rib_dump_live_buffer(&collector.addr.to_string());
            }
            collector.generation.fetch_add(1, Ordering::SeqCst);
            collector.phase = CollectorPhase::Disconnected;
        }
    }

    fn cancel_post_dump(&mut self, collector_id: usize) {
        if let Some(dump) = self.active_post_dumps.remove(&collector_id) {
            dump.task.abort();
            debug!(
                collector_id,
                "cancelled stale Adj-RIB-In dump from superseded collector connection"
            );
        }
    }

    fn start_post_dump_task(
        &mut self,
        collector_id: usize,
        generation: u64,
        neighbors: Arc<[u64]>,
        buffered: HeldPost,
        pending: Vec<u64>,
        include_pre: bool,
    ) {
        let Some(collector) = self
            .collectors
            .iter()
            .find(|collector| collector.id == collector_id)
        else {
            return;
        };
        let dump_tx = self
            .post_dump_tx
            .as_ref()
            .filter(|_| collector.filter.rib_in_post)
            .cloned();
        if collector.phase.generation() != Some(generation) {
            return;
        }
        let Some(collector_tx) = collector.phase.sender().cloned() else {
            return;
        };
        let version = collector.version;
        let addr_label = collector.addr_label.clone();
        let generation_arc = Arc::clone(&collector.generation);
        let mut pre = Vec::new();
        let mut peer_infos = std::collections::HashMap::new();
        for &neighbor in neighbors.iter() {
            if let Some(up) = self.peer_up_cache.get(&neighbor) {
                if (include_pre || up.epoch.recover_pre)
                    && collector.filter.rib_in_pre
                    && up.epoch.pre().is_some()
                {
                    pre.push((neighbor, up.connection_id, Arc::clone(&up.epoch)));
                }
                peer_infos.insert(neighbor, up.peer_info.clone());
            }
        }
        let connections: Vec<u64> = neighbors
            .iter()
            .map(|neighbor| {
                self.peer_up_cache
                    .get(neighbor)
                    .map_or(0, |up| up.connection_id)
            })
            .collect();
        let rows = shared_rows(buffered);
        let forwarder = PostDumpForwarder {
            pre,
            dump_tx,
            collector_tx,
            neighbors: Arc::clone(&neighbors),
            rows: Arc::clone(&rows),
            connections: Arc::from(connections),
            peer_infos,
            version,
            addr_label,
            generation: generation_arc,
            dump_generation: generation,
        };
        let task = tokio::spawn(forward_post_dump(
            forwarder,
            self.post_dump_done_tx.clone(),
            collector_id,
        ));
        self.active_post_dumps.insert(
            collector_id,
            ActivePostDump {
                neighbors,
                generation,
                task,
                pending,
                rows,
            },
        );
    }

    fn spawn_post_flush(&mut self, collector_id: usize, generation: u64, buffered: HeldPost) {
        let Some(collector) = self
            .collectors
            .iter()
            .find(|collector| collector.id == collector_id)
        else {
            return;
        };
        if collector.phase.generation() != Some(generation) {
            return;
        }
        let Some(tx) = collector.phase.sender().cloned() else {
            return;
        };
        let flush = FlushForwarder {
            collector_tx: tx,
            generation: Arc::clone(&collector.generation),
            dump_generation: generation,
            depth: None,
        };
        let rows = shared_rows(buffered);
        let task = tokio::spawn(flush_held_post(
            flush,
            Arc::clone(&rows),
            self.post_dump_done_tx.clone(),
            collector_id,
        ));
        self.active_post_dumps.insert(
            collector_id,
            ActivePostDump {
                neighbors: Arc::default(),
                generation,
                task,
                pending: Vec::new(),
                rows,
            },
        );
    }

    fn start_post_dump_for_connect(
        &mut self,
        collector_id: usize,
        generation: u64,
        buffered: HeldPost,
        has_pre_table: bool,
    ) {
        let Some(collector) = self
            .collectors
            .iter()
            .find(|collector| collector.id == collector_id)
        else {
            return;
        };
        let post = collector.filter.rib_in_post && self.post_dump_tx.is_some();
        if !post && !has_pre_table && buffered.is_empty() {
            return;
        }
        let mut neighbors: Vec<u64> = self
            .peer_up_cache
            .iter()
            .filter_map(|(id, up)| (post || up.epoch.pre().is_some()).then_some(*id))
            .collect();
        neighbors.sort_unstable();
        if neighbors.is_empty() {
            if !buffered.is_empty() {
                self.spawn_post_flush(collector_id, generation, buffered);
            }
            return;
        }
        self.start_post_dump_task(
            collector_id,
            generation,
            Arc::from(neighbors),
            buffered,
            Vec::new(),
            true,
        );
    }

    fn start_post_table_for_peer(&mut self, neighbor: u64) {
        if !self.has_live_peer(neighbor) {
            return;
        }
        let epoch = &self.peer_up_cache[&neighbor].epoch;
        let recover = epoch.recover_pre && epoch.pre().is_some();
        for idx in 0..self.collectors.len() {
            let collector_id = self.collectors[idx].id;
            let collector = &mut self.collectors[idx];
            let pre = recover && collector.filter.rib_in_pre;
            if pre
                && let CollectorPhase::BootstrapPending { has_pre_table, .. } = &mut collector.phase
            {
                *has_pre_table = true;
            }
            if !(pre || collector.filter.rib_in_post && self.post_dump_tx.is_some()) {
                continue;
            }
            let generation = match &self.collectors[idx].phase {
                CollectorPhase::Active { generation, .. } => Some(*generation),
                _ => None,
            };
            let Some(generation) = generation else {
                continue;
            };
            if self
                .active_post_dumps
                .get(&collector_id)
                .is_some_and(|dump| dump.generation == generation)
            {
                if let Some(active) = self.active_post_dumps.get_mut(&collector_id)
                    && !active.pending.contains(&neighbor)
                {
                    active.pending.push(neighbor);
                }
                continue;
            }
            if let Some(stale) = self.active_post_dumps.remove(&collector_id) {
                stale.task.abort();
            }
            self.start_post_dump_task(
                collector_id,
                generation,
                Arc::from([neighbor]),
                HeldPost::new(),
                Vec::new(),
                false,
            );
        }
    }

    /// Before a Peer Down or Peer Up: nothing held, queued or still coming
    /// from a table for the neighbor's old session may follow it. The tables
    /// of the other neighbors go on.
    fn end_post_rows(&mut self, neighbor: u64) {
        for collector in &mut self.collectors {
            if let CollectorPhase::BootstrapPending {
                rib_in_post_buffer, ..
            } = &mut collector.phase
            {
                rib_in_post_buffer.retain(|&(held, _)| held != neighbor);
            }
        }
        for dump in self.active_post_dumps.values_mut() {
            dump.pending.retain(|&queued| queued != neighbor);
            let mut rows = lock_rows(&dump.rows);
            rows.live.retain(|&(held, _)| held != neighbor);
            if dump.neighbors.binary_search(&neighbor).is_ok() {
                rows.ended.insert(neighbor);
            }
        }
    }

    fn handle_post_dump_done(&mut self, done: &DumpDone) {
        let Some(dump) = self.active_post_dumps.get(&done.collector_id) else {
            return;
        };
        if dump.generation != done.generation {
            return;
        }
        let Some(mut dump) = self.active_post_dumps.remove(&done.collector_id) else {
            return;
        };
        let Some(collector) = self
            .collectors
            .iter()
            .find(|collector| collector.id == done.collector_id)
        else {
            return;
        };
        let collector_addr = collector.addr;
        let addr_label = collector.addr_label.clone();
        if collector.phase.generation() != Some(done.generation) {
            return;
        }
        let buffered = std::mem::take(&mut lock_rows(&dump.rows).live);
        if let DumpOutcome::Failed(failure) = done.outcome {
            let buffered_dropped = u64::try_from(buffered.len()).unwrap_or(u64::MAX);
            self.metrics.record_bmp_collector_drop(
                &addr_label,
                "rib_in_post_dump",
                failure.reason(),
                failure.dropped().saturating_add(buffered_dropped),
            );
            warn!(
                collector = %collector_addr,
                generation = done.generation,
                reason = failure.reason(),
                buffered_dropped = buffered.len(),
                "Adj-RIB-In dump or flush failed; closing collector generation"
            );
            self.disconnect_current(done.collector_id, done.generation);
            return;
        }
        while let Some(peer) = dump.pending.first().copied() {
            dump.pending.remove(0);
            if self.has_live_peer(peer) {
                self.start_post_dump_task(
                    done.collector_id,
                    done.generation,
                    Arc::from([peer]),
                    buffered,
                    dump.pending,
                    false,
                );
                return;
            }
        }
        if buffered.is_empty() {
            return;
        }
        self.spawn_post_flush(done.collector_id, done.generation, buffered);
    }

    /// Apply a generation-current dump outcome. Only a complete terminal
    /// RIB chunk flushes buffered deltas. Failure discards them and
    /// suppresses this Loc-RIB view until a later connection generation.
    ///
    /// The flush runs as a follow-up task registered in
    /// [`Self::active_dumps`]: the held-back buffer (up to
    /// [`LOC_RIB_DUMP_LIVE_BUFFER_CAP`] messages) can exceed the
    /// collector channel's free capacity, so delivery must await
    /// capacity at the collector's drain rate ([`flush_held_post`])
    /// instead of dropping whatever the burst could not fit. While a
    /// round flushes, live events keep buffering behind it; each round's
    /// completion arrives back here and flushes what accumulated
    /// meanwhile, and the collector goes live once a round completes
    /// with nothing held.
    fn handle_dump_done(&mut self, done: &DumpDone) {
        match self.active_dumps.get(&done.collector_id) {
            Some(dump) if dump.generation == done.generation => {}
            _ => return,
        }
        let Some(dump) = self.active_dumps.remove(&done.collector_id) else {
            return;
        };
        let Some(collector) = self
            .collectors
            .iter()
            .find(|collector| collector.id == done.collector_id)
        else {
            return;
        };
        if collector.phase.generation() != Some(done.generation) {
            return;
        }
        let Some(tx) = collector.phase.sender() else {
            return;
        };
        let collector_addr = collector.addr;
        let addr_label = collector.addr.to_string();
        let generation = Arc::clone(&collector.generation);
        let buffered = std::mem::take(&mut lock_rows(&dump.rows).live);
        if let DumpOutcome::Failed(failure) = done.outcome {
            self.metrics.clear_bmp_loc_rib_dump_live_buffer(&addr_label);
            self.loc_rib_suppressed.insert(done.collector_id);
            // The discarded held-back live messages are real drops too:
            // count them alongside what the failure itself lost.
            let buffered_dropped = u64::try_from(buffered.len()).unwrap_or(u64::MAX);
            self.metrics.record_bmp_collector_drop(
                &addr_label,
                "loc_rib_dump",
                failure.reason(),
                failure.dropped().saturating_add(buffered_dropped),
            );
            warn!(
                collector = %collector_addr,
                generation = done.generation,
                reason = failure.reason(),
                buffered_dropped = buffered.len(),
                "Loc-RIB dump or post-dump flush failed; suppressing this view until reconnect"
            );
            return;
        }
        if buffered.is_empty() {
            return;
        }

        let flush = FlushForwarder {
            collector_tx: tx.clone(),
            generation,
            dump_generation: done.generation,
            depth: Some((self.metrics.clone(), addr_label)),
        };
        let rows = shared_rows(buffered);
        let task = tokio::spawn(flush_held_post(
            flush,
            Arc::clone(&rows),
            self.dump_done_tx.clone(),
            done.collector_id,
        ));
        self.active_dumps.insert(
            done.collector_id,
            ActiveDump {
                generation: done.generation,
                task,
                rows,
            },
        );
    }

    /// RFC 9069 table sync for a (re)connected collector that monitors
    /// `loc_rib`: after its finite bootstrap reaches TCP, request a
    /// Loc-RIB dump from the RIB manager and forward its chunks —
    /// synthesized Route Monitoring PDUs ending with per-AFI/SAFI
    /// End-of-RIB markers — to this collector only.
    ///
    /// The forwarder runs as its own task so the manager loop never
    /// blocks on a slow collector. While it runs, live Loc-RIB events
    /// for this collector are held back and sent after each chunk
    /// ([`Self::handle_loc_rib_event`]), and the task is
    /// fenced by the collector's connection generation so a reconnect
    /// mid-dump can never leak stale dump rows into the new
    /// connection's stream (LAN-289).
    fn start_loc_rib_dump(
        &mut self,
        collector_id: usize,
        generation: u64,
        buffered: HeldPost,
        started_at: std::time::SystemTime,
    ) {
        let Some(ref cfg) = self.loc_rib else {
            return;
        };
        let Some(collector) = self
            .collectors
            .iter()
            .find(|collector| collector.id == collector_id)
        else {
            return;
        };
        if !collector.filter.loc_rib
            || collector.phase.generation() != Some(generation)
            || !matches!(collector.phase, CollectorPhase::Active { .. })
        {
            return;
        }
        let Some(collector_tx) = collector.phase.sender().cloned() else {
            return;
        };
        let addr_label = collector.addr.to_string();
        let version = collector.version;
        let cfg = cfg.clone();

        let Some(ref dump_tx) = self.dump_tx else {
            return;
        };
        let generation_fence = Arc::clone(&collector.generation);
        let rows = shared_rows(buffered);
        let task = tokio::spawn(forward_loc_rib_dump(
            DumpForwarder {
                rows: Arc::clone(&rows),
                dump_tx: dump_tx.clone(),
                collector_tx,
                cfg,
                version,
                addr_label,
                metrics: self.metrics.clone(),
                generation: generation_fence,
                dump_generation: generation,
                started_at,
            },
            self.dump_done_tx.clone(),
            collector_id,
        ));
        self.active_dumps.insert(
            collector_id,
            ActiveDump {
                generation,
                task,
                rows,
            },
        );
    }

    async fn fan_out(&mut self, encode: impl Fn(BmpVersion) -> Bytes) {
        self.fan_out_filtered(|_, _| true, encode).await;
    }

    /// Fan out one event, framing per collector version. `want` receives
    /// the stable collector id and filter; `encode` is called at most once
    /// per BMP version in use (two-slot memo).
    async fn fan_out_filtered(
        &mut self,
        want: impl Fn(usize, &BmpMonitorFilter) -> bool,
        encode: impl Fn(BmpVersion) -> Bytes,
    ) {
        let mut memo: [Option<Bytes>; 2] = [None, None];
        let mut failed = Vec::new();
        for collector in &self.collectors {
            if !want(collector.id, &collector.filter) {
                continue;
            }
            let Some(tx) = collector.phase.sender() else {
                continue;
            };
            let msg = memo[collector.version.idx()]
                .get_or_insert_with(|| encode(collector.version))
                .clone();
            if let Err(e) = tx.try_send(msg) {
                let reason = trysend_reason(&e);
                self.metrics.record_bmp_collector_drop(
                    &collector.addr.to_string(),
                    "fan_out",
                    reason,
                    1,
                );
                if let Some(generation) = collector.phase.generation() {
                    failed.push((collector.id, generation));
                }
                warn!(
                    collector = %collector.addr,
                    error = %e,
                    "BMP collector channel full or closed, resetting generation"
                );
            }
        }
        self.fence_collector_generations(failed).await;
    }

    /// Atomically retire the listed current generations, dropping every
    /// manager-owned sender clone before waiting for their dump tasks to stop.
    /// Stale or duplicate requests are harmless.
    async fn fence_collector_generations(
        &mut self,
        generations: impl IntoIterator<Item = (usize, u64)>,
    ) {
        let tasks = self.fence_collector_generations_now(generations);
        for task in &tasks {
            task.abort();
        }
        for task in tasks {
            let _ = task.await;
        }
    }

    fn fence_collector_generations_now(
        &mut self,
        generations: impl IntoIterator<Item = (usize, u64)>,
    ) -> Vec<tokio::task::JoinHandle<()>> {
        let mut tasks = Vec::new();
        for (collector_id, generation) in generations {
            let Some(pos) = self.collector_pos(collector_id) else {
                continue;
            };
            let collector = &mut self.collectors[pos];
            if collector.phase.generation() != Some(generation) {
                continue;
            }
            collector.generation.fetch_add(1, Ordering::SeqCst);
            collector.phase = CollectorPhase::Disconnected;
            if self
                .active_dumps
                .get(&collector_id)
                .is_some_and(|dump| dump.generation == generation)
                && let Some(dump) = self.active_dumps.remove(&collector_id)
            {
                tasks.push(dump.release());
            }
            if collector.filter.loc_rib && self.loc_rib.is_some() {
                self.metrics
                    .clear_bmp_loc_rib_dump_live_buffer(&collector.addr_label);
            }
            if let Some(dump) = self.active_post_dumps.remove(&collector_id) {
                tasks.push(dump.task);
            }
        }
        tasks
    }
}

impl Drop for BmpManager {
    fn drop(&mut self) {
        for (_, client) in self.clients.drain() {
            let _ = client.stop.send(true);
            client.handle.abort();
        }
        self.pending_starts.clear();
        // Dropping a handle only detaches its task, which could set the
        // buffer depth again after the series are gone.
        for (_, dump) in self.active_dumps.drain() {
            drop(dump.release());
        }
        for (_, dump) in self.active_post_dumps.drain() {
            dump.task.abort();
        }
        for collector in &self.collectors {
            let addr_label = collector.addr.to_string();
            self.metrics.reap_bmp_loc_rib_dump_live_buffer(&addr_label);
            self.metrics.reap_bmp_collector_series(&addr_label);
        }
        self.status.clear_collectors();
    }
}

/// Everything one Loc-RIB dump forwarder task needs, bundled so the
/// spawn site stays readable.
struct DumpForwarder {
    /// Live messages that wait for the current chunk.
    rows: SharedPostRows,
    dump_tx: mpsc::Sender<BmpDumpRequest>,
    collector_tx: mpsc::Sender<Bytes>,
    cfg: BmpLocRibConfig,
    version: BmpVersion,
    addr_label: String,
    metrics: BgpMetrics,
    /// Live connection generation of the collector (shared with the
    /// manager, which bumps it on every connect/disconnect).
    generation: Arc<AtomicU64>,
    /// The generation this dump was started for; the forwarder aborts
    /// as soon as the live value moves past it.
    dump_generation: u64,
    /// When the generation began holding live Loc-RIB deltas back;
    /// carried on every chunk request so the RIB walk never emits a
    /// route installed after it as dump content (LAN-885).
    started_at: std::time::SystemTime,
}

impl DumpForwarder {
    /// LAN-289 generation fence: `true` when the collector connection
    /// this dump was started for has been superseded. Checked before
    /// every send — a stale dump row must never enter a newer
    /// connection's stream (an older announce after a newer withdrawal
    /// would leave the collector with a route that no longer exists).
    fn superseded(&self) -> bool {
        self.generation.load(Ordering::SeqCst) != self.dump_generation
    }
}

/// Forward one generation's Loc-RIB dump and report only a terminal
/// success or failure. Superseded tasks are silently fenced; their
/// manager-owned state was already discarded.
async fn forward_loc_rib_dump(
    forwarder: DumpForwarder,
    done_tx: mpsc::Sender<DumpDone>,
    collector_id: usize,
) {
    let generation = forwarder.dump_generation;
    if let Some(outcome) = stream_loc_rib_dump(forwarder).await {
        let _ = done_tx
            .send(DumpDone {
                collector_id,
                generation,
                outcome,
            })
            .await;
    }
}

/// The dump chunk loop: request one bounded chunk from the RIB
/// manager, forward it, then request the next from the returned
/// cursor. The RIB manager synthesizes at most one chunk per request,
/// so live route processing interleaves between chunks and no
/// full-table dump vector ever materializes.
///
/// The bounded collector channel plus a per-message send timeout pace
/// the dump at the collector's drain rate; a timeout or closed channel
/// aborts the dump (a fresh one runs on the next reconnect), and the
/// connection-generation fence aborts it the moment the collector
/// reconnects or drops (LAN-289).
async fn stream_loc_rib_dump(f: DumpForwarder) -> Option<DumpOutcome> {
    let mut cursor = None;
    let mut sent: u64 = 0;
    loop {
        if f.superseded() {
            debug!(collector = %f.addr_label, "collector connection superseded, aborting stale Loc-RIB dump");
            return None;
        }
        let (reply, chunk_rx) = tokio::sync::oneshot::channel();
        match tokio::time::timeout(
            LOC_RIB_DUMP_REQUEST_TIMEOUT,
            f.dump_tx.send(BmpDumpRequest {
                cursor,
                started_at: f.started_at,
                reply,
            }),
        )
        .await
        {
            Ok(Ok(())) => {}
            Ok(Err(_)) => {
                return (!f.superseded())
                    .then_some(DumpOutcome::Failed(DumpFailure::RequestClosed));
            }
            Err(_) => {
                return (!f.superseded())
                    .then_some(DumpOutcome::Failed(DumpFailure::RequestTimeout));
            }
        }
        let chunk = match tokio::time::timeout(LOC_RIB_DUMP_REPLY_TIMEOUT, chunk_rx).await {
            Ok(Ok(chunk)) => chunk,
            Ok(Err(_)) => {
                return (!f.superseded()).then_some(DumpOutcome::Failed(DumpFailure::ReplyClosed));
            }
            Err(_) => {
                return (!f.superseded()).then_some(DumpOutcome::Failed(DumpFailure::ReplyTimeout));
            }
        };
        for (pdu, timestamp, path_status) in chunk.messages {
            if f.superseded() {
                debug!(collector = %f.addr_label, "collector connection superseded, aborting stale Loc-RIB dump");
                return None;
            }
            let msg = codec::encode_route_monitoring(
                &f.cfg.peer_info(timestamp),
                &pdu,
                path_status,
                f.version,
            );
            match table_permit(&f.collector_tx).await {
                Ok(permit) => permit.send(msg),
                Err(failure) => {
                    return (!f.superseded()).then_some(DumpOutcome::Failed(failure));
                }
            }
            sent += 1;
        }
        if let Some(next) = chunk.next {
            // The next chunk can only have newer rows than these changes.
            // Those behind the last chunk go out after its End-of-RIB.
            if let Err(failure) =
                send_held_post(&f.collector_tx, &f.rows, Some((&f.metrics, &f.addr_label))).await
            {
                return (!f.superseded()).then_some(DumpOutcome::Failed(failure));
            }
            cursor = Some(next);
        } else {
            debug!(collector = %f.addr_label, messages = sent, "Loc-RIB dump forwarded through RIB-owned End-of-RIB closure");
            return Some(DumpOutcome::Complete);
        }
    }
}

/// Everything one Adj-RIB-In dump forwarder task needs.
struct PostDumpForwarder {
    pre: Vec<(u64, u64, Arc<crate::types::BmpPeerEpoch>)>,
    dump_tx: Option<mpsc::Sender<BmpPostDumpRequest>>,
    collector_tx: mpsc::Sender<Bytes>,
    neighbors: Arc<[u64]>,
    rows: SharedPostRows,
    connections: Arc<[u64]>,
    peer_infos: std::collections::HashMap<u64, crate::BmpPeerInfo>,
    version: BmpVersion,
    addr_label: String,
    generation: Arc<AtomicU64>,
    dump_generation: u64,
}

impl PostDumpForwarder {
    fn superseded(&self) -> bool {
        self.generation.load(Ordering::SeqCst) != self.dump_generation
    }

    /// `cursor`, or the start of the next neighbor that has not ended.
    fn skip_ended(&self, cursor: BmpPostDumpCursor) -> Option<BmpPostDumpCursor> {
        let rows = lock_rows(&self.rows);
        if !rows.ended.contains(&cursor.neighbor) {
            return Some(cursor);
        }
        let mut rest = self.neighbors.iter().copied();
        rest.find(|&neighbor| neighbor == cursor.neighbor);
        rest.find(|neighbor| !rows.ended.contains(neighbor))
            .map(|neighbor| BmpPostDumpCursor {
                neighbor,
                family: 0,
                after: None,
                emit_eor: false,
                incomplete: false,
                vpn_page: None,
            })
    }
}

/// Wait for room for one row of a table, or of the changes held behind it.
/// These rows use at most half of the channel. The manager sends live messages
/// without waiting, and a full channel closes the connection.
async fn table_permit(
    collector_tx: &mpsc::Sender<Bytes>,
) -> Result<mpsc::Permit<'_, Bytes>, DumpFailure> {
    tokio::time::timeout(LOC_RIB_DUMP_SEND_TIMEOUT, async {
        // A waiting `reserve_many` would take the free places from `try_send`.
        while !collector_tx.is_closed()
            && collector_tx.capacity() <= collector_tx.max_capacity() / 2
        {
            tokio::time::sleep(TABLE_ROOM_RETRY).await;
        }
        collector_tx.reserve().await
    })
    .await
    .map_err(|_| DumpFailure::ChannelTimeout)?
    .map_err(|_| DumpFailure::ChannelClosed)
}

/// Queue one table row, unless its neighbor has ended by the time the channel
/// has room.
async fn send_post_row(
    f: &PostDumpForwarder,
    info: &crate::BmpPeerInfo,
    message: &crate::BmpPostDumpMessage,
    post: bool,
) -> Result<(), DumpFailure> {
    let permit = table_permit(&f.collector_tx).await?;
    let mut peer_info = info.clone();
    peer_info.is_post_policy = post;
    peer_info.is_rib_out = false;
    peer_info.timestamp = message.timestamp;
    let row = codec::encode_route_monitoring(&peer_info, &message.update_pdu, None, f.version);
    let rows = lock_rows(&f.rows);
    if !rows.ended.contains(&message.neighbor) {
        permit.send(row);
    }
    Ok(())
}

/// Queue the live messages held so far. Later ones wait for the next call, so
/// steady changes cannot stop a table. `depth` is the Loc-RIB buffer gauge and
/// its collector label.
async fn send_held_post(
    collector_tx: &mpsc::Sender<Bytes>,
    rows: &SharedPostRows,
    depth: Option<(&BgpMetrics, &str)>,
) -> Result<(), DumpFailure> {
    let held = lock_rows(rows).live.len();
    for _ in 0..held {
        let permit = table_permit(collector_tx).await?;
        let mut rows = lock_rows(rows);
        let Some((_, row)) = rows.live.pop_front() else {
            break;
        };
        permit.send(row);
        if let Some((metrics, collector)) = depth {
            metrics.observe_bmp_loc_rib_dump_live_buffer(collector, rows.live.len());
        }
    }
    Ok(())
}

async fn forward_post_dump(
    forwarder: PostDumpForwarder,
    done_tx: mpsc::Sender<DumpDone>,
    collector_id: usize,
) {
    let generation = forwarder.dump_generation;
    if let Some(outcome) = stream_post_dump(&forwarder).await {
        let _ = done_tx
            .send(DumpDone {
                collector_id,
                generation,
                outcome,
            })
            .await;
    }
}

async fn stream_post_dump(f: &PostDumpForwarder) -> Option<DumpOutcome> {
    for (neighbor, connection, epoch) in &f.pre {
        if lock_rows(&f.rows).ended.contains(neighbor) || epoch.abandoned() {
            continue;
        }
        let Some(reader) = epoch.pre() else {
            continue;
        };
        let source = TableSource {
            reader: TableReader::Session(reader),
            neighbors: Arc::from([*neighbor]),
            connections: Arc::from([*connection]),
        };
        let outcome = stream_table(f, &source).await?;
        // Nobody answers once the session has ended. Its Peer Down may still be
        // in the queue, and clears the neighbor at the collector.
        let ended = matches!(
            outcome,
            DumpOutcome::Failed(DumpFailure::RequestClosed | DumpFailure::ReplyClosed)
        ) || lock_rows(&f.rows).ended.contains(neighbor);
        if outcome != DumpOutcome::Complete && !ended {
            return Some(outcome);
        }
    }
    if let Some(tx) = &f.dump_tx {
        let source = TableSource {
            reader: TableReader::Rib(tx),
            neighbors: Arc::clone(&f.neighbors),
            connections: Arc::clone(&f.connections),
        };
        return stream_table(f, &source).await;
    }
    Some(DumpOutcome::Complete)
}

enum TableReader<'a> {
    Session(&'a dyn crate::types::BmpPreSource),
    Rib(&'a mpsc::Sender<BmpPostDumpRequest>),
}

struct TableSource<'a> {
    reader: TableReader<'a>,
    neighbors: Arc<[u64]>,
    connections: Arc<[u64]>,
}

impl TableSource<'_> {
    fn post(&self) -> bool {
        matches!(self.reader, TableReader::Rib(_))
    }

    async fn page(
        &self,
        cursor: Option<BmpPostDumpCursor>,
        retry_deadline: Option<tokio::time::Instant>,
    ) -> Result<crate::BmpPostDumpChunk, DumpFailure> {
        let (reply, chunk_rx) = tokio::sync::oneshot::channel();
        let request = BmpPostDumpRequest {
            neighbors: Arc::clone(&self.neighbors),
            connections: Arc::clone(&self.connections),
            cursor,
            reply,
        };
        let now = tokio::time::Instant::now();
        let mut deadline = now + LOC_RIB_DUMP_REPLY_TIMEOUT;
        if let Some(limit) = retry_deadline {
            deadline = deadline.min(limit);
        }
        let admitted =
            tokio::time::timeout_at(deadline.min(now + LOC_RIB_DUMP_REQUEST_TIMEOUT), async {
                match self.reader {
                    TableReader::Session(source) => source.request(request).await,
                    TableReader::Rib(tx) => tx.send(request).await.is_ok(),
                }
            })
            .await
            .map_err(|_| DumpFailure::RequestTimeout)?;
        if !admitted {
            return Err(DumpFailure::RequestClosed);
        }
        tokio::time::timeout_at(deadline, chunk_rx)
            .await
            .map_err(|_| DumpFailure::ReplyTimeout)?
            .map_err(|_| DumpFailure::ReplyClosed)
    }
}

async fn stream_table(f: &PostDumpForwarder, source: &TableSource<'_>) -> Option<DumpOutcome> {
    let mut cursor = None;
    let mut sent: u64 = 0;
    // A neighbor whose session the RIB does not know yet, and when the
    // requests, retries and replies for it must end.
    let mut refused: Option<(u64, tokio::time::Instant)> = None;
    loop {
        if f.superseded() {
            debug!(collector = %f.addr_label, "collector connection superseded, aborting stale Adj-RIB-In dump");
            return None;
        }
        let chunk = match source
            .page(cursor, refused.map(|(_, deadline)| deadline))
            .await
        {
            Ok(chunk) => chunk,
            Err(failure) => return (!f.superseded()).then_some(DumpOutcome::Failed(failure)),
        };
        // A chunk can end several peers and start another. Send all its
        // route rows before draining live changes, or a later peer's older
        // table row could overwrite its live update. All family markers
        // wait for the drain. Sample once so steady input cannot stall them.
        for markers in [false, true] {
            if markers {
                let started = tokio::time::Instant::now();
                if let Err(failure) = send_held_post(&f.collector_tx, &f.rows, None).await {
                    return (!f.superseded()).then_some(DumpOutcome::Failed(failure));
                }
                if let Some((_, deadline)) = &mut refused {
                    // The collector, not the RIB, took this time.
                    *deadline += started.elapsed();
                }
            }
            for message in chunk
                .messages
                .iter()
                .filter(|row| row.end_of_rib == markers)
            {
                if f.superseded() {
                    debug!(collector = %f.addr_label, "collector connection superseded, aborting stale Adj-RIB-In dump");
                    return None;
                }
                let Some(info) = f.peer_infos.get(&message.neighbor) else {
                    continue;
                };
                if let Err(failure) = send_post_row(f, info, message, source.post()).await {
                    return (!f.superseded()).then_some(DumpOutcome::Failed(failure));
                }
                sent += 1;
            }
        }
        let Some(next) = chunk.next.and_then(|next| {
            if source.post() {
                f.skip_ended(next)
            } else {
                (!lock_rows(&f.rows).ended.contains(&next.neighbor)).then_some(next)
            }
        }) else {
            debug!(collector = %f.addr_label, messages = sent, "Adj-RIB-In dump forwarded through EoR closure");
            return Some(DumpOutcome::Complete);
        };
        if chunk.retry {
            // The tables of the other neighbors wait too, so one session that
            // the RIB never registers must not hold them for ever.
            let deadline = match refused {
                Some((neighbor, deadline)) if neighbor == next.neighbor => deadline,
                _ => tokio::time::Instant::now() + LOC_RIB_DUMP_REPLY_TIMEOUT,
            };
            refused = Some((next.neighbor, deadline));
            tokio::time::sleep(POST_DUMP_SESSION_RETRY).await;
        } else {
            refused = None;
        }
        cursor = Some(next);
    }
}

fn buffer_post_message(buffer: &mut HeldPost, neighbor: u64, message: Bytes) -> bool {
    buffer.push_back((neighbor, message));
    buffer.len() > LOC_RIB_DUMP_LIVE_BUFFER_CAP
}

async fn flush_held_post(
    f: FlushForwarder,
    rows: SharedPostRows,
    done_tx: mpsc::Sender<DumpDone>,
    collector_id: usize,
) {
    if f.superseded() {
        return;
    }
    let depth = (f.depth.as_ref()).map(|(metrics, label)| (metrics, label.as_str()));
    // The manager counts the messages that stay behind.
    let outcome = match send_held_post(&f.collector_tx, &rows, depth).await {
        Ok(()) => DumpOutcome::Complete,
        Err(DumpFailure::ChannelClosed) => DumpOutcome::Failed(DumpFailure::FlushClosed(0)),
        Err(_) => DumpOutcome::Failed(DumpFailure::FlushTimeout(0)),
    };
    if f.superseded() {
        return;
    }
    let _ = done_tx
        .send(DumpDone {
            collector_id,
            generation: f.dump_generation,
            outcome,
        })
        .await;
}

/// Everything one post-dump flush task needs, mirroring
/// [`DumpForwarder`] for the flush leg. It runs as the collector's
/// registered dump task, so one flush never blocks the manager loop or the
/// other collectors.
struct FlushForwarder {
    collector_tx: mpsc::Sender<Bytes>,
    /// Live connection generation shared with the manager; same fencing
    /// contract as [`DumpForwarder::generation`].
    generation: Arc<AtomicU64>,
    dump_generation: u64,
    /// The Loc-RIB buffer gauge and its collector label.
    depth: Option<(BgpMetrics, String)>,
}

impl FlushForwarder {
    fn superseded(&self) -> bool {
        self.generation.load(Ordering::SeqCst) != self.dump_generation
    }
}

/// Classify a `tokio::sync::mpsc::error::TrySendError` into the
/// `reason` label used on `bmp_*_drops_total` counters.
fn trysend_reason<T>(err: &mpsc::error::TrySendError<T>) -> &'static str {
    match err {
        mpsc::error::TrySendError::Full(_) => "channel_full",
        mpsc::error::TrySendError::Closed(_) => "channel_closed",
    }
}

#[cfg(test)]
mod live_tests;
#[cfg(test)]
mod replay_tests;

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};
    use std::time::UNIX_EPOCH;

    use super::*;
    use crate::types::{BmpPeerInfo, BmpPeerType, PeerDownReason};

    struct FanOutCancelProbe {
        healthy: mpsc::Sender<Bytes>,
        later_generation: Arc<AtomicU64>,
        later_old_generation: u64,
        observed: Option<tokio::sync::oneshot::Sender<(bool, bool)>>,
    }

    impl Drop for FanOutCancelProbe {
        fn drop(&mut self) {
            if let Some(observed) = self.observed.take() {
                let _ = observed.send((
                    self.healthy.capacity() == 0,
                    self.later_generation.load(Ordering::SeqCst) != self.later_old_generation,
                ));
            }
        }
    }

    pub(super) fn collector_addr(id: u16) -> SocketAddr {
        SocketAddr::from(([127, 0, 0, 1], 11000 + id))
    }

    pub(super) fn sample_peer_info() -> BmpPeerInfo {
        BmpPeerInfo {
            peer_addr: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            neighbor: 1,
            peer_asn: 65002,
            peer_bgp_id: Ipv4Addr::new(10, 0, 0, 2),
            peer_type: BmpPeerType::Global,
            is_ipv6: false,
            is_post_policy: false,
            is_rib_out: false,
            is_as4: true,
            timestamp: UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000),
        }
    }

    async fn connect_collector(
        control_tx: &mpsc::Sender<BmpControlEvent>,
        collector_id: usize,
        collector_addr: SocketAddr,
        capacity: usize,
    ) -> (BmpCollectorBootstrap, mpsc::Receiver<Bytes>) {
        let (sender, receiver) = mpsc::channel(capacity);
        let (bootstrap, bootstrap_rx) = tokio::sync::oneshot::channel();
        control_tx
            .send(BmpControlEvent::CollectorConnected {
                collector_id,
                collector_addr,
                sender,
                bootstrap,
            })
            .await
            .unwrap();
        (bootstrap_rx.await.unwrap(), receiver)
    }

    async fn complete_bootstrap(
        control_tx: &mpsc::Sender<BmpControlEvent>,
        collector_id: usize,
        generation: u64,
    ) {
        control_tx
            .send(BmpControlEvent::CollectorBootstrapComplete {
                collector_id,
                generation,
            })
            .await
            .unwrap();
    }

    async fn wait_until_received<T>(sender: &mpsc::Sender<T>, capacity: usize) {
        while sender.capacity() != capacity {
            tokio::task::yield_now().await;
        }
    }

    async fn wait_until_received_requests(requests: &mpsc::Receiver<BmpDumpRequest>) {
        while requests.is_empty() {
            tokio::task::yield_now().await;
        }
    }

    fn held_rows(row: Bytes, count: usize) -> SharedPostRows {
        shared_rows(vec![(LOC_RIB_NEIGHBOR, row); count].into())
    }

    fn dump_forwarder(
        dump_tx: mpsc::Sender<BmpDumpRequest>,
        collector_tx: mpsc::Sender<Bytes>,
    ) -> DumpForwarder {
        DumpForwarder {
            rows: SharedPostRows::default(),
            dump_tx,
            collector_tx,
            cfg: loc_rib_config(),
            version: BmpVersion::V3,
            addr_label: collector_addr(0).to_string(),
            metrics: BgpMetrics::new(),
            generation: Arc::new(AtomicU64::new(1)),
            dump_generation: 1,
            started_at: std::time::SystemTime::now(),
        }
    }

    fn bmp_spec(addr: SocketAddr, tag: &str) -> BmpCollectorSpec {
        BmpCollectorSpec {
            address: addr.to_string(),
            filter: BmpMonitorFilter::default(),
            version: BmpVersion::V3,
            reconnect_interval: 1,
            sys_name: tag.into(),
            sys_descr: "test".into(),
            identity: tag.into(),
        }
    }

    async fn apply_specs(manager: &mut BmpManager, specs: Vec<BmpCollectorSpec>) {
        let (ack_tx, ack_rx) = tokio::sync::oneshot::channel();
        manager.apply_live_collectors(specs, false, ack_tx).await;
        ack_rx.await.unwrap();
    }

    #[tokio::test]
    async fn collector_status_publishes_configuration_order_and_delayed_connect_keeps_error() {
        let (_event_tx, event_rx) = mpsc::channel(16);
        let (_control_tx, control_rx) = mpsc::channel(16);
        let metrics = BgpMetrics::new();
        let mut manager = BmpManager::new(event_rx, control_rx, Vec::new(), metrics.clone());
        let addr_a = collector_addr(0);
        let addr_b = collector_addr(1);
        let addr_c = collector_addr(2);
        let spec_a = bmp_spec(addr_a, "a");
        let spec_b = bmp_spec(addr_b, "b");
        apply_specs(&mut manager, vec![spec_a.clone(), spec_b.clone()]).await;
        let addresses = |manager: &BmpManager| {
            manager
                .status
                .snapshot()
                .into_iter()
                .map(|row| row.address)
                .collect::<Vec<_>>()
        };
        assert_eq!(
            addresses(&manager),
            vec![addr_a.to_string(), addr_b.to_string()]
        );
        assert_eq!(gauge_value(&metrics, "bmp_collector_connected", addr_a), 0);
        assert_eq!(gauge_value(&metrics, "bmp_collector_connected", addr_b), 0);

        let id_a = manager
            .collectors
            .iter()
            .find(|collector| collector.addr == addr_a)
            .unwrap()
            .id;
        let guard = manager
            .status
            .claim_client(id_a, &addr_a.to_string())
            .unwrap();
        guard.failed("bootstrap acknowledgement timed out");

        // A delayed connect event whose client already gave up must not clear
        // the recorded bootstrap timeout error.
        let (sender, _collector_rx) = mpsc::channel(4);
        let (bootstrap, bootstrap_rx) = tokio::sync::oneshot::channel();
        drop(bootstrap_rx);
        manager
            .handle_collector_connected(id_a, addr_a, sender, bootstrap)
            .await;
        let row_a = manager
            .status
            .snapshot()
            .into_iter()
            .find(|row| row.address == addr_a.to_string())
            .unwrap();
        assert!(!row_a.connected);
        assert_eq!(
            row_a.last_error.as_deref(),
            Some("bootstrap acknowledgement timed out")
        );
        assert_eq!(gauge_value(&metrics, "bmp_collector_connected", addr_a), 0);

        // Reorder and insert: publication follows the new configuration order
        // while the surviving collector keeps its state.
        let spec_c = bmp_spec(addr_c, "c");
        apply_specs(&mut manager, vec![spec_c.clone(), spec_b, spec_a]).await;
        assert_eq!(
            addresses(&manager),
            vec![addr_c.to_string(), addr_b.to_string(), addr_a.to_string()]
        );
        let snapshot = manager.status.snapshot();
        assert_eq!(
            snapshot[2].last_error.as_deref(),
            Some("bootstrap acknowledgement timed out")
        );
        assert_eq!(gauge_value(&metrics, "bmp_collector_connected", addr_c), 0);
        assert_eq!(gauge_value(&metrics, "bmp_collector_connected", addr_a), 0);
        drop(guard);
    }

    #[tokio::test]
    async fn live_collector_changes_seed_move_and_reap_connected_gauge() {
        let (_event_tx, event_rx) = mpsc::channel(1);
        let (_control_tx, control_rx) = mpsc::channel(1);
        let metrics = BgpMetrics::new();
        let mut manager = BmpManager::new(event_rx, control_rx, Vec::new(), metrics.clone());
        let addr_a = collector_addr(0);
        let addr_b = collector_addr(1);
        apply_specs(&mut manager, vec![bmp_spec(addr_a, "a")]).await;
        assert_eq!(gauge_value(&metrics, "bmp_collector_connected", addr_a), 0);
        assert_eq!(manager.status.snapshot().len(), 1);

        apply_specs(&mut manager, vec![bmp_spec(addr_b, "b")]).await;
        assert!(!collector_series_exists(
            &metrics,
            "bmp_collector_connected",
            addr_a
        ));
        assert_eq!(gauge_value(&metrics, "bmp_collector_connected", addr_b), 0);
        assert_eq!(
            manager.status.snapshot(),
            vec![crate::BmpCollectorStatus {
                address: addr_b.to_string(),
                connected: false,
                last_error: None,
            }]
        );
    }

    #[tokio::test]
    async fn manager_fans_out_to_all_collectors() {
        let (event_tx, event_rx) = mpsc::channel(16);
        let (control_tx, control_rx) = mpsc::channel(16);
        let (c1_tx, mut c1_rx) = mpsc::channel(16);
        let (c2_tx, mut c2_rx) = mpsc::channel(16);

        let mgr = BmpManager::new_connected_for_test(
            event_rx,
            control_rx,
            vec![
                (
                    collector_addr(0),
                    c1_tx,
                    BmpMonitorFilter::default(),
                    BmpVersion::V3,
                ),
                (
                    collector_addr(1),
                    c2_tx,
                    BmpMonitorFilter::default(),
                    BmpVersion::V3,
                ),
            ],
            BgpMetrics::new(),
        );
        let handle = tokio::spawn(mgr.run());

        establish_peer(&event_tx, &mut [&mut c1_rx, &mut c2_rx]).await;
        // Send a RouteMonitoring event
        let info = sample_peer_info();
        let update = Bytes::from_static(&[0xAA; 23]);
        event_tx
            .send(BmpEvent::RouteMonitoring {
                peer_info: info,
                update_pdu: update,
            })
            .await
            .unwrap();

        // Both collectors should receive the encoded message
        let msg1 = c1_rx.recv().await.unwrap();
        let msg2 = c2_rx.recv().await.unwrap();
        assert_eq!(msg1, msg2);
        assert!(!msg1.is_empty());

        // Verify BMP common header
        assert_eq!(msg1[0], 3); // BMP version
        assert_eq!(msg1[5], 0); // Route Monitoring type

        drop(event_tx);
        drop(control_tx);
        handle.await.unwrap();
    }

    /// Mixed-version fan-out (draft-ietf-grow-bmp-tlv-21): one v3 and
    /// one v4 collector receive the same events, each framed at its
    /// configured version. Route Monitoring: bare PDU for v3, BGP
    /// Message TLV (type 4, index 0) for v4. Peer Up (TLV-provisioned
    /// already in v3) differs only in the version byte — including the
    /// cached copy replayed on reconnect.
    #[tokio::test]
    async fn mixed_version_collectors_get_version_correct_framing() {
        let (event_tx, event_rx) = mpsc::channel(16);
        let (control_tx, control_rx) = mpsc::channel(16);
        let (v3_tx, mut v3_rx) = mpsc::channel(16);
        let (v4_tx, mut v4_rx) = mpsc::channel(16);

        let mgr = BmpManager::new_connected_for_test(
            event_rx,
            control_rx,
            vec![
                (
                    collector_addr(0),
                    v3_tx,
                    BmpMonitorFilter::default(),
                    BmpVersion::V3,
                ),
                (
                    collector_addr(1),
                    v4_tx,
                    BmpMonitorFilter::default(),
                    BmpVersion::V4,
                ),
            ],
            BgpMetrics::new(),
        );
        let handle = tokio::spawn(mgr.run());

        // Peer Up: same bytes except the version byte.
        event_tx
            .send(BmpEvent::PeerUp {
                epoch: Arc::default(),
                connection_id: 1,
                peer_info: sample_peer_info(),
                local_open: Bytes::from_static(&[0xFF; 29]),
                remote_open: Bytes::from_static(&[0xFE; 29]),
                local_addr: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
                local_port: 179,
                remote_port: 54321,
            })
            .await
            .unwrap();
        let up3 = v3_rx.recv().await.unwrap();
        let up4 = v4_rx.recv().await.unwrap();
        assert_eq!(up3[0], 3);
        assert_eq!(up4[0], 4);
        assert_eq!(up3[1..], up4[1..], "Peer Up: version byte only");

        // Route Monitoring: v3 bare PDU, v4 BGP Message TLV wrap.
        let pdu = [0xAA; 23];
        event_tx
            .send(BmpEvent::RouteMonitoring {
                peer_info: sample_peer_info(),
                update_pdu: Bytes::copy_from_slice(&pdu),
            })
            .await
            .unwrap();
        let rm3 = v3_rx.recv().await.unwrap();
        let rm4 = v4_rx.recv().await.unwrap();
        assert_eq!(rm3[0], 3);
        assert_eq!(&rm3[6 + 42..], &pdu, "v3: bare PDU after per-peer header");
        assert_eq!(rm4[0], 4);
        let tlv = &rm4[6 + 42..];
        assert_eq!(u16::from_be_bytes([tlv[0], tlv[1]]), 4, "BGP Message TLV");
        assert_eq!(u16::from_be_bytes([tlv[2], tlv[3]]) as usize, pdu.len());
        assert_eq!(u16::from_be_bytes([tlv[4], tlv[5]]), 0, "index 0");
        assert_eq!(&tlv[6..], &pdu);

        // Stats Report: v4 wraps in the Stats TLV (code point 1).
        event_tx
            .send(BmpEvent::StatsReport {
                peer_info: sample_peer_info(),
                adj_rib_in_routes: Some(42),
                rfc9972_adj_rib_in_pre: None,
                rfc9972_adj_rib_in_post_total: None,
                rfc9972_adj_rib_in_post: None,
                rfc9972_policy_rejects: None,
                rfc9972_rpki_adj_rib_in_post: None,
                adj_rib_out_post: None,
            })
            .await
            .unwrap();
        let st3 = v3_rx.recv().await.unwrap();
        let st4 = v4_rx.recv().await.unwrap();
        assert_eq!(st3[0], 3);
        assert_eq!(st4[0], 4);
        let tlv = &st4[6 + 42..];
        assert_eq!(u16::from_be_bytes([tlv[0], tlv[1]]), 1, "Stats TLV");
        assert_eq!(&tlv[4..], &st3[6 + 42..], "value = v3 count + stats bytes");

        // Reconnect of the v4 collector replays the v4-framed Peer Up.
        let (bootstrap, _new_v4_rx) =
            connect_collector(&control_tx, 1, collector_addr(1), 16).await;
        let replay = &bootstrap.messages[0];
        assert_eq!(replay[0], 4, "replayed Peer Up framed at collector version");
        assert_eq!(replay[..], up4[..], "replay = original v4 Peer Up");

        drop(event_tx);
        drop(control_tx);
        handle.await.unwrap();
    }

    /// Per-collector monitor filtering: collector A monitors rib-in
    /// only (default), collector B monitors both. A rib-in RM reaches
    /// both; a rib-out RM reaches only B. Non-RM messages (stats)
    /// reach both regardless.
    #[tokio::test]
    async fn route_monitoring_filtered_per_collector_monitor_selection() {
        let (event_tx, event_rx) = mpsc::channel(16);
        let (control_tx, control_rx) = mpsc::channel(16);
        let (a_tx, mut a_rx) = mpsc::channel(16);
        let (b_tx, mut b_rx) = mpsc::channel(16);

        let mgr = BmpManager::new_connected_for_test(
            event_rx,
            control_rx,
            vec![
                (
                    collector_addr(0),
                    a_tx,
                    BmpMonitorFilter::default(),
                    BmpVersion::V3,
                ),
                (
                    collector_addr(1),
                    b_tx,
                    BmpMonitorFilter {
                        rib_in_pre: true,
                        rib_in_post: false,
                        rib_out_post: true,
                        loc_rib: false,
                    },
                    BmpVersion::V3,
                ),
            ],
            BgpMetrics::new(),
        );
        let handle = tokio::spawn(mgr.run());

        establish_peer(&event_tx, &mut [&mut a_rx, &mut b_rx]).await;
        // Rib-out RM: only collector B.
        let mut rib_out_info = sample_peer_info();
        rib_out_info.is_rib_out = true;
        rib_out_info.is_post_policy = true;
        event_tx
            .send(BmpEvent::RouteMonitoring {
                peer_info: rib_out_info,
                update_pdu: Bytes::from_static(&[0xBB; 23]),
            })
            .await
            .unwrap();

        // Rib-in RM: both collectors.
        event_tx
            .send(BmpEvent::RouteMonitoring {
                peer_info: sample_peer_info(),
                update_pdu: Bytes::from_static(&[0xAA; 23]),
            })
            .await
            .unwrap();

        // B sees rib-out first (O flag set), then rib-in.
        let b_first = b_rx.recv().await.unwrap();
        assert_eq!(b_first[5], 0, "route monitoring type");
        assert_ne!(b_first[6 + 1] & 0x10, 0, "O flag set on rib-out RM");
        assert_ne!(b_first[6 + 1] & 0x40, 0, "L flag set on rib-out RM");
        let b_second = b_rx.recv().await.unwrap();
        assert_eq!(b_second[6 + 1] & 0x10, 0, "O flag clear on rib-in RM");

        // A sees only the rib-in RM — the rib-out one was filtered.
        let a_first = a_rx.recv().await.unwrap();
        assert_eq!(a_first[5], 0);
        assert_eq!(a_first[6 + 1] & 0x10, 0, "collector A must not see rib-out");
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(100), a_rx.recv())
                .await
                .is_err(),
            "collector A (rib-in only) must not receive the rib-out RM"
        );

        drop(event_tx);
        drop(control_tx);
        handle.await.unwrap();
    }

    #[tokio::test]
    async fn rib_in_post_route_monitoring_reaches_only_post_collectors_with_l_flag() {
        let (event_tx, event_rx) = mpsc::channel(16);
        let (control_tx, control_rx) = mpsc::channel(16);
        let (pre_tx, mut pre_rx) = mpsc::channel(16);
        let (post_tx, mut post_rx) = mpsc::channel(16);
        let (out_tx, mut out_rx) = mpsc::channel(16);
        let mgr = BmpManager::new_connected_for_test(
            event_rx,
            control_rx,
            vec![
                (
                    collector_addr(0),
                    pre_tx,
                    BmpMonitorFilter::default(),
                    BmpVersion::V3,
                ),
                (
                    collector_addr(1),
                    post_tx,
                    BmpMonitorFilter {
                        rib_in_pre: false,
                        rib_in_post: true,
                        rib_out_post: false,
                        loc_rib: false,
                    },
                    BmpVersion::V4,
                ),
                (
                    collector_addr(2),
                    out_tx,
                    BmpMonitorFilter {
                        rib_in_pre: false,
                        rib_in_post: false,
                        rib_out_post: true,
                        loc_rib: false,
                    },
                    BmpVersion::V3,
                ),
            ],
            BgpMetrics::new(),
        );
        let handle = tokio::spawn(mgr.run());
        establish_peer(&event_tx, &mut [&mut pre_rx, &mut post_rx, &mut out_rx]).await;
        let timestamp = UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000);
        event_tx
            .send(BmpEvent::RibInPostRouteMonitoring {
                neighbor: sample_peer_info().neighbor,
                connection_id: 1,
                update_pdu: Bytes::from_static(&[0xAA; 23]),
                timestamp,
            })
            .await
            .unwrap();
        let msg = post_rx.recv().await.unwrap();
        assert_eq!(msg[0], 4, "v4 framing");
        assert_eq!(msg[5], 0, "route monitoring type");
        assert_eq!(
            msg[6 + 1] & 0x40,
            0x40,
            "L flag set on post-policy Adj-RIB-In"
        );
        assert_eq!(msg[6 + 1] & 0x10, 0, "O flag clear on Adj-RIB-In");
        assert!(
            pre_rx.try_recv().is_err(),
            "pre collector must not get post RM"
        );
        assert!(
            out_rx.try_recv().is_err(),
            "rib-out collector must not get post RM"
        );
        drop(event_tx);
        drop(control_tx);
        handle.await.unwrap();
    }

    #[tokio::test]
    async fn manager_handles_peer_up() {
        let (event_tx, event_rx) = mpsc::channel(16);
        let (control_tx, control_rx) = mpsc::channel(16);
        let (c_tx, mut c_rx) = mpsc::channel(16);

        let mgr = BmpManager::new_connected_for_test(
            event_rx,
            control_rx,
            vec![(
                collector_addr(0),
                c_tx,
                BmpMonitorFilter::default(),
                BmpVersion::V3,
            )],
            BgpMetrics::new(),
        );
        let handle = tokio::spawn(mgr.run());

        event_tx
            .send(BmpEvent::PeerUp {
                epoch: Arc::default(),
                connection_id: 1,
                peer_info: sample_peer_info(),
                local_open: Bytes::from_static(&[0xFF; 29]),
                remote_open: Bytes::from_static(&[0xFE; 29]),
                local_addr: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
                local_port: 179,
                remote_port: 54321,
            })
            .await
            .unwrap();

        let msg = c_rx.recv().await.unwrap();
        assert_eq!(msg[5], 3); // Peer Up type

        drop(event_tx);
        drop(control_tx);
        handle.await.unwrap();
    }

    #[tokio::test]
    async fn manager_handles_peer_down() {
        let (event_tx, event_rx) = mpsc::channel(16);
        let (control_tx, control_rx) = mpsc::channel(16);
        let (c_tx, mut c_rx) = mpsc::channel(16);

        let mgr = BmpManager::new_connected_for_test(
            event_rx,
            control_rx,
            vec![(
                collector_addr(0),
                c_tx,
                BmpMonitorFilter::default(),
                BmpVersion::V3,
            )],
            BgpMetrics::new(),
        );
        let handle = tokio::spawn(mgr.run());

        event_tx
            .send(BmpEvent::PeerDown {
                peer_info: sample_peer_info(),
                reason: PeerDownReason::RemoteNoNotification,
            })
            .await
            .unwrap();

        let msg = c_rx.recv().await.unwrap();
        assert_eq!(msg[5], 2); // Peer Down type

        drop(event_tx);
        drop(control_tx);
        handle.await.unwrap();
    }

    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "one end-to-end proof couples emitted Stats Report bytes to the crate README contract"
    )]
    async fn manager_handles_stats_report() {
        fn decode_stats(message: &[u8]) -> Vec<(u16, &[u8])> {
            assert!(
                message.len() >= 52,
                "Stats Report must contain both BMP headers and Stats Count"
            );
            assert_eq!(message[5], 1, "expected a Stats Report");
            let count = u32::from_be_bytes(message[48..52].try_into().unwrap());
            let mut cursor: usize = 52;
            let mut stats = Vec::new();
            for _ in 0..count {
                let header_end = cursor.checked_add(4).expect("Stats header offset overflow");
                assert!(
                    header_end <= message.len(),
                    "Stats entry header exceeds the BMP message"
                );
                let stat_type = u16::from_be_bytes(message[cursor..cursor + 2].try_into().unwrap());
                let len = usize::from(u16::from_be_bytes(
                    message[cursor + 2..header_end].try_into().unwrap(),
                ));
                cursor = header_end;
                let payload_end = cursor
                    .checked_add(len)
                    .expect("Stats payload offset overflow");
                assert!(
                    payload_end <= message.len(),
                    "Stats entry payload exceeds the BMP message"
                );
                stats.push((stat_type, &message[cursor..payload_end]));
                cursor = payload_end;
            }
            assert_eq!(cursor, message.len(), "all Stats Report bytes are decoded");
            stats
        }

        let (event_tx, event_rx) = mpsc::channel(16);
        let (control_tx, control_rx) = mpsc::channel(16);
        let (c_tx, mut c_rx) = mpsc::channel(16);

        let mgr = BmpManager::new_connected_for_test(
            event_rx,
            control_rx,
            vec![(
                collector_addr(0),
                c_tx,
                BmpMonitorFilter::default(),
                BmpVersion::V3,
            )],
            BgpMetrics::new(),
        );
        let handle = tokio::spawn(mgr.run());

        establish_peer(&event_tx, &mut [&mut c_rx]).await;
        event_tx
            .send(BmpEvent::StatsReport {
                peer_info: sample_peer_info(),
                adj_rib_in_routes: Some(23),
                rfc9972_adj_rib_in_pre: Some(vec![(2, 1, 10), (1, 1, 13)]),
                rfc9972_adj_rib_in_post_total: Some(18),
                rfc9972_adj_rib_in_post: Some(vec![(2, 1, 7), (1, 1, 11)]),
                rfc9972_policy_rejects: Some(vec![(2, 1, 3), (1, 1, 2)]),
                rfc9972_rpki_adj_rib_in_post: Some(vec![
                    (
                        2,
                        1,
                        BmpRpkiValidationCounts {
                            invalid: 5,
                            valid: 7,
                            not_found: 9,
                        },
                    ),
                    (
                        1,
                        1,
                        BmpRpkiValidationCounts {
                            invalid: 2,
                            valid: 3,
                            not_found: 4,
                        },
                    ),
                ]),
                adj_rib_out_post: Some(vec![(2, 1, 5), (1, 1, 10)]),
            })
            .await
            .unwrap();

        let msg = c_rx.recv().await.unwrap();
        let stats = decode_stats(&msg);
        assert_eq!(stats.len(), 20);

        let adj_rib_in_type = stats[0].0;
        let adj_rib_out_total_type = stats[1].0;
        let adj_rib_out_family_type = stats[2].0;
        assert_eq!(stats[3].0, adj_rib_out_family_type);
        assert_eq!(
            (
                adj_rib_in_type,
                adj_rib_out_total_type,
                adj_rib_out_family_type
            ),
            (7, 15, 17)
        );
        assert_eq!(
            stats
                .iter()
                .map(|(_, payload)| payload.len())
                .collect::<Vec<_>>(),
            vec![
                8, 8, 11, 11, 8, 11, 11, 8, 11, 11, 11, 11, 11, 11, 11, 11, 11, 11, 11, 11
            ]
        );
        assert_eq!(
            stats
                .iter()
                .map(|(stat_type, _)| *stat_type)
                .collect::<Vec<_>>(),
            vec![
                7, 15, 17, 17, 18, 19, 19, 20, 21, 21, 22, 22, 23, 23, 35, 35, 36, 36, 37, 37,
            ]
        );
        // Types 7 and 18 carry the same exact pre-policy total; type 19 is
        // its per-family breakdown, sorted by (AFI, SAFI).
        assert_eq!(u64::from_be_bytes(stats[4].1.try_into().unwrap()), 23);
        assert_eq!(&stats[5].1[..3], &[0, 1, 1]);
        assert_eq!(u64::from_be_bytes(stats[5].1[3..].try_into().unwrap()), 13);
        assert_eq!(&stats[6].1[..3], &[0, 2, 1]);
        assert_eq!(u64::from_be_bytes(stats[6].1[3..].try_into().unwrap()), 10);
        assert_eq!(u64::from_be_bytes(stats[7].1.try_into().unwrap()), 18);
        assert_eq!(&stats[8].1[..3], &[0, 1, 1]);
        assert_eq!(&stats[9].1[..3], &[0, 2, 1]);
        assert_eq!(&stats[10].1[..3], &[0, 1, 1]);
        assert_eq!(u64::from_be_bytes(stats[10].1[3..].try_into().unwrap()), 2);
        assert_eq!(&stats[11].1[..3], &[0, 2, 1]);
        assert_eq!(u64::from_be_bytes(stats[11].1[3..].try_into().unwrap()), 3);

        assert_eq!(u64::from_be_bytes(stats[0].1.try_into().unwrap()), 23);
        assert_eq!(u64::from_be_bytes(stats[1].1.try_into().unwrap()), 15);
        assert_eq!(&stats[2].1[..3], &[0, 1, 1]);
        assert_eq!(u64::from_be_bytes(stats[2].1[3..].try_into().unwrap()), 10);
        assert_eq!(&stats[3].1[..3], &[0, 2, 1]);
        assert_eq!(u64::from_be_bytes(stats[3].1[3..].try_into().unwrap()), 5);
        assert_eq!(u64::from_be_bytes(stats[14].1[3..].try_into().unwrap()), 2);
        assert_eq!(u64::from_be_bytes(stats[15].1[3..].try_into().unwrap()), 5);
        assert_eq!(u64::from_be_bytes(stats[16].1[3..].try_into().unwrap()), 3);
        assert_eq!(u64::from_be_bytes(stats[17].1[3..].try_into().unwrap()), 7);
        assert_eq!(u64::from_be_bytes(stats[18].1[3..].try_into().unwrap()), 4);
        assert_eq!(u64::from_be_bytes(stats[19].1[3..].try_into().unwrap()), 9);

        event_tx
            .send(BmpEvent::StatsReport {
                peer_info: sample_peer_info(),
                adj_rib_in_routes: Some(0),
                rfc9972_adj_rib_in_pre: Some(vec![(1, 1, 0), (2, 1, 0)]),
                rfc9972_adj_rib_in_post_total: Some(0),
                rfc9972_adj_rib_in_post: Some(vec![(1, 1, 0), (2, 1, 0)]),
                rfc9972_policy_rejects: Some(vec![(1, 1, 0), (2, 1, 0)]),
                rfc9972_rpki_adj_rib_in_post: Some(vec![
                    (1, 1, BmpRpkiValidationCounts::default()),
                    (2, 1, BmpRpkiValidationCounts::default()),
                ]),
                adj_rib_out_post: None,
            })
            .await
            .unwrap();
        let zero = c_rx.recv().await.unwrap();
        let zero_stats = decode_stats(&zero);
        assert_eq!(
            zero_stats
                .iter()
                .map(|(stat_type, _)| *stat_type)
                .collect::<Vec<_>>(),
            vec![
                7, 18, 19, 19, 20, 21, 21, 22, 22, 23, 23, 35, 35, 36, 36, 37, 37,
            ],
            "available zero gauges remain present in legacy-then-RFC order"
        );
        assert_eq!(
            zero_stats
                .iter()
                .filter(|(stat_type, payload)| *stat_type == 20 && payload.len() == 8)
                .count(),
            1
        );
        assert!(
            zero_stats
                .iter()
                .all(|(stat_type, payload)| match stat_type {
                    7 | 18 | 20 => payload.len() == 8 && payload.iter().all(|byte| *byte == 0),
                    19 | 21..=23 | 35..=37 => {
                        payload.len() == 11
                            && matches!(&payload[..3], [0, 1 | 2, 1])
                            && payload[3..].iter().all(|byte| *byte == 0)
                    }
                    _ => false,
                })
        );
        for stat_type in [19, 21, 22, 23, 35, 36, 37] {
            let families = zero_stats
                .iter()
                .filter(|(candidate, _)| *candidate == stat_type)
                .map(|(_, payload)| &payload[..3])
                .collect::<Vec<_>>();
            assert_eq!(families, vec![&[0, 1, 1], &[0, 2, 1]]);
        }

        // A family without an exact pre-policy count (for example a
        // negotiated VPN family) removes the global total but keeps the
        // exact unicast rows.
        event_tx
            .send(BmpEvent::StatsReport {
                peer_info: sample_peer_info(),
                adj_rib_in_routes: None,
                rfc9972_adj_rib_in_pre: Some(vec![(1, 1, 43)]),
                rfc9972_adj_rib_in_post_total: None,
                rfc9972_adj_rib_in_post: None,
                rfc9972_policy_rejects: None,
                rfc9972_rpki_adj_rib_in_post: None,
                adj_rib_out_post: None,
            })
            .await
            .unwrap();
        let family_only = c_rx.recv().await.unwrap();
        let family_only_stats = decode_stats(&family_only);
        assert_eq!(family_only_stats.len(), 1);
        assert_eq!(family_only_stats[0].0, 19);
        assert_eq!(&family_only_stats[0].1[..3], &[0, 1, 1]);
        assert_eq!(
            u64::from_be_bytes(family_only_stats[0].1[3..].try_into().unwrap()),
            43
        );

        // A global post-policy total with other families negotiated is
        // omitted, while the exact IPv4/IPv6-unicast family rows remain.
        event_tx
            .send(BmpEvent::StatsReport {
                peer_info: sample_peer_info(),
                adj_rib_in_routes: None,
                rfc9972_adj_rib_in_pre: None,
                rfc9972_adj_rib_in_post_total: None,
                rfc9972_adj_rib_in_post: Some(vec![(1, 1, 44)]),
                rfc9972_policy_rejects: None,
                rfc9972_rpki_adj_rib_in_post: None,
                adj_rib_out_post: None,
            })
            .await
            .unwrap();
        let unavailable = c_rx.recv().await.unwrap();
        let unavailable_stats = decode_stats(&unavailable);
        assert_eq!(
            unavailable_stats
                .iter()
                .map(|(stat_type, _)| *stat_type)
                .collect::<Vec<_>>(),
            vec![21, 23],
            "omitted type 20 while family rows remain, and no pre-policy type 7/18/19"
        );

        let readme =
            include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/README.md")).replace("\r\n", "\n");
        let features_marker = "## Features\n";
        let architecture_marker = "\n## Architecture\n";
        assert_eq!(readme.matches(features_marker).count(), 1);
        assert_eq!(readme.matches(architecture_marker).count(), 1);
        let features_start = readme.find(features_marker).unwrap() + features_marker.len();
        let architecture_start = readme.find(architecture_marker).unwrap();
        assert!(features_start < architecture_start);
        let features = &readme[features_start..architecture_start];

        let mut bullets = Vec::new();
        let mut active_bullet = None;
        for line in features.lines() {
            if line.starts_with("- ") {
                bullets.push(line.to_owned());
                active_bullet = Some(bullets.len() - 1);
                continue;
            }
            if line.starts_with("  ")
                && let Some(index) = active_bullet
            {
                bullets[index].push(' ');
                bullets[index].push_str(line.trim());
                continue;
            }
            active_bullet = None;
        }
        let matching: Vec<_> = bullets
            .iter()
            .filter(|bullet| bullet.starts_with("- Periodic Stats Report"))
            .collect();
        assert_eq!(matching.len(), 1);
        let actual = matching[0].split_whitespace().collect::<Vec<_>>().join(" ");
        let expected = format!(
            "- Periodic Stats Reports for each peer carry the pre-policy Adj-RIB-In route \
             count only when it is exact: RFC 9972 type 19 per negotiated IPv4/IPv6 unicast \
             family, plus the RFC 7854 total (type {adj_rib_in_type}) and its RFC 9972 twin \
             (type 18) when no other family is negotiated. Exact means rejected-route \
             retention is enabled with no eviction or max-prefix `Block` withholding since \
             the session reset and no unicast Add-Path receive; \
             otherwise types \
             {adj_rib_in_type}/18/19 are omitted rather than approximated. When available, \
             reports also carry the RFC 8671 post-policy Adj-RIB-Out total (type \
             {adj_rib_out_total_type}) and per-(AFI, SAFI) counts (type \
             {adj_rib_out_family_type}); types {adj_rib_out_total_type}/{adj_rib_out_family_type} \
             are omitted when unavailable rather than reported as false zero. RFC 9972 \
             post-policy Adj-RIB-In family gauges (types 21/23) cover negotiated IPv4/IPv6 \
             unicast and are omitted when effective unicast Add-Path receive is active. The \
             global type 20 total is included only when every negotiated family is IPv4/IPv6 \
             unicast and effective unicast Add-Path receive is inactive; otherwise it is \
             omitted rather than undercounting other families. Type 22 reports \
             exact retained policy rejections for those negotiated families, including under \
             Add-Path; it is omitted when rejected-route retention is disabled or a capacity \
             eviction makes the retained set incomplete. Types 35/36/37 report exact \
             post-policy RPKI Invalid, Valid, and NotFound path counts per negotiated \
             IPv4/IPv6-unicast family, including Add-Path identities; they are omitted until a \
             VRP table is authoritative."
        );
        assert_eq!(
            actual,
            expected.split_whitespace().collect::<Vec<_>>().join(" ")
        );

        drop(event_tx);
        drop(control_tx);
        handle.await.unwrap();
    }

    #[tokio::test]
    async fn manager_exits_on_channel_close() {
        let (event_tx, event_rx) = mpsc::channel(16);
        let (control_tx, control_rx) = mpsc::channel(16);
        let (c_tx, _c_rx) = mpsc::channel(16);

        let mgr = BmpManager::new_connected_for_test(
            event_rx,
            control_rx,
            vec![(
                collector_addr(0),
                c_tx,
                BmpMonitorFilter::default(),
                BmpVersion::V3,
            )],
            BgpMetrics::new(),
        );
        let handle = tokio::spawn(mgr.run());

        drop(event_tx);
        drop(control_tx);
        // Manager should exit cleanly
        handle.await.unwrap();
    }

    /// Production mutation: retaining a sender while disconnected, or caching
    /// ordinary Route Monitoring, makes the 0xAA backlog appear on reconnect;
    /// removing Peer Up cache maintenance makes the bootstrap empty instead.
    #[tokio::test]
    async fn disconnected_backlog_is_skipped_while_peer_up_cache_stays_current() {
        let (event_tx, event_rx) = mpsc::channel(16);
        let (control_tx, control_rx) = mpsc::channel(16);

        let mgr = BmpManager::new(
            event_rx,
            control_rx,
            vec![
                (
                    collector_addr(0),
                    BmpMonitorFilter::default(),
                    BmpVersion::V3,
                ),
                (
                    collector_addr(1),
                    BmpMonitorFilter::default(),
                    BmpVersion::V3,
                ),
            ],
            BgpMetrics::new(),
        );
        let handle = tokio::spawn(mgr.run());

        event_tx
            .send(BmpEvent::RouteMonitoring {
                peer_info: sample_peer_info(),
                update_pdu: Bytes::from_static(&[0xAA; 23]),
            })
            .await
            .unwrap();
        event_tx
            .send(BmpEvent::PeerUp {
                epoch: Arc::default(),
                connection_id: 1,
                peer_info: sample_peer_info(),
                local_open: Bytes::from_static(&[0xFF; 29]),
                remote_open: Bytes::from_static(&[0xFE; 29]),
                local_addr: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
                local_port: 179,
                remote_port: 54321,
            })
            .await
            .unwrap();
        wait_until_received(&event_tx, 16).await;

        let (bootstrap, mut live_rx) =
            connect_collector(&control_tx, 0, collector_addr(0), 16).await;
        assert_eq!(
            bootstrap.messages.len(),
            1,
            "only current Peer Up is replayable"
        );
        let replay = &bootstrap.messages[0];
        assert_eq!(replay[0], 3); // BMP version
        assert_eq!(replay[5], 3); // PeerUp message type
        assert!(
            live_rx.try_recv().is_err(),
            "disconnected RM has no backlog"
        );

        drop(event_tx);
        drop(control_tx);
        handle.await.unwrap();
    }

    /// Sum the values of all metrics in the family with `name`.
    /// Returns `0` if the family is absent. Counters are always
    /// integer-valued so `as u64` is exact (no float-cmp drama).
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "Prometheus counters are monotonic non-negative integers exposed as f64"
    )]
    fn metric_family_sum(metrics: &BgpMetrics, name: &str) -> u64 {
        metrics
            .registry()
            .gather()
            .iter()
            .find(|f| f.name() == name)
            .map_or(0, |f| {
                f.get_metric()
                    .iter()
                    .map(|m| m.get_counter().get_value() as u64)
                    .sum()
            })
    }

    /// Find a counter sample in the family `name` whose label set
    /// matches every (key, value) pair in `match_labels`.
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "Prometheus counters are monotonic non-negative integers exposed as f64"
    )]
    fn metric_value_with_labels(
        metrics: &BgpMetrics,
        name: &str,
        match_labels: &[(&str, &str)],
    ) -> u64 {
        metrics
            .registry()
            .gather()
            .into_iter()
            .find(|f| f.name() == name)
            .and_then(|mut f| {
                f.take_metric().into_iter().find(|m| {
                    match_labels.iter().all(|(k, v)| {
                        m.get_label()
                            .iter()
                            .any(|l| l.name() == *k && l.value() == *v)
                    })
                })
            })
            .map_or(0, |m| m.get_counter().get_value() as u64)
    }

    #[expect(
        clippy::cast_possible_truncation,
        reason = "test gauges use small exact integer values"
    )]
    pub(super) fn gauge_value(metrics: &BgpMetrics, name: &str, collector: SocketAddr) -> i64 {
        metrics
            .registry()
            .gather()
            .into_iter()
            .find(|f| f.name() == name)
            .and_then(|mut f| {
                f.take_metric().into_iter().find(|m| {
                    m.get_label()
                        .iter()
                        .any(|l| l.name() == "collector" && l.value() == collector.to_string())
                })
            })
            .map_or(0, |m| m.get_gauge().get_value() as i64)
    }

    pub(super) fn collector_series_exists(
        metrics: &BgpMetrics,
        name: &str,
        collector: SocketAddr,
    ) -> bool {
        metrics.registry().gather().into_iter().any(|f| {
            f.name() == name
                && f.get_metric().iter().any(|m| {
                    m.get_label()
                        .iter()
                        .any(|l| l.name() == "collector" && l.value() == collector.to_string())
                })
        })
    }

    fn assert_live_buffer_gauges(
        metrics: &BgpMetrics,
        collector: SocketAddr,
        depth: i64,
        hwm: i64,
    ) {
        assert_eq!(
            gauge_value(metrics, "bmp_loc_rib_dump_live_buffer_depth", collector),
            depth
        );
        assert_eq!(
            gauge_value(
                metrics,
                "bmp_loc_rib_dump_live_buffer_high_watermark",
                collector
            ),
            hwm
        );
    }

    #[tokio::test]
    async fn loc_rib_live_buffer_metrics_follow_generation_storage_lifecycle() {
        let (_event_tx, event_rx) = mpsc::channel(1);
        let (_control_tx, control_rx) = mpsc::channel(1);
        let (dump_tx, _dump_rx) = mpsc::channel(1);
        let metrics = BgpMetrics::new();
        let addr = collector_addr(0);
        let mut manager = BmpManager::new(
            event_rx,
            control_rx,
            vec![(addr, loc_rib_filter(), BmpVersion::V3)],
            metrics.clone(),
        )
        .with_loc_rib(loc_rib_config(), dump_tx);
        let (bad_sender, _bad_receiver) = mpsc::channel(1);
        let (bad_bootstrap, _bad_bootstrap_rx) = tokio::sync::oneshot::channel();
        manager
            .handle_collector_connected(0, collector_addr(1), bad_sender, bad_bootstrap)
            .await;
        assert!(!collector_series_exists(
            &metrics,
            "bmp_loc_rib_dump_live_buffer_depth",
            addr
        ));
        let (sender, _receiver) = mpsc::channel(4);
        let (bootstrap_tx, bootstrap_rx) = tokio::sync::oneshot::channel();
        manager
            .handle_collector_connected(0, addr, sender, bootstrap_tx)
            .await;
        let generation = bootstrap_rx.await.unwrap().generation;
        assert_live_buffer_gauges(&metrics, addr, 0, 0);

        manager
            .handle_loc_rib_event(&BmpEvent::LocRibStats { per_family: vec![] })
            .await;
        assert_live_buffer_gauges(&metrics, addr, 1, 1);
        manager.handle_bootstrap_complete(0, generation);
        assert_eq!(
            gauge_value(&metrics, "bmp_loc_rib_dump_live_buffer_depth", addr),
            1
        );
        manager.handle_collector_disconnected(0, addr, generation + 1);
        assert_eq!(
            gauge_value(&metrics, "bmp_loc_rib_dump_live_buffer_depth", addr),
            1
        );

        manager.handle_dump_done(&DumpDone {
            collector_id: 0,
            generation,
            outcome: DumpOutcome::Complete,
        });
        assert_live_buffer_gauges(&metrics, addr, 1, 1);
        let flushed = manager.dump_done_rx.recv().await.unwrap();
        assert_live_buffer_gauges(&metrics, addr, 0, 1);
        manager.handle_dump_done(&flushed);
    }

    #[tokio::test(start_paused = true)]
    async fn manager_drop_reaps_only_its_exact_collector_series() {
        let metrics = BgpMetrics::new();
        let addr0 = collector_addr(0);
        let addr1 = collector_addr(1);
        metrics.reset_bmp_loc_rib_dump_live_buffer(&addr0.to_string());
        metrics.reset_bmp_loc_rib_dump_live_buffer(&addr1.to_string());
        metrics.observe_bmp_loc_rib_dump_live_buffer(&addr0.to_string(), 3);
        metrics.observe_bmp_loc_rib_dump_live_buffer(&addr1.to_string(), 5);
        for addr in [addr0, addr1] {
            let label = addr.to_string();
            metrics.record_bmp_collector_drop(&label, "fan_out", "channel_full", 1);
            metrics.record_bmp_replay_attempt(&label);
            metrics.record_bmp_control_event_drop(&label, "collector_connected", "channel_full");
        }
        let (_event_tx, event_rx) = mpsc::channel(1);
        let (_control_tx, control_rx) = mpsc::channel(1);
        let mut manager = BmpManager::new(
            event_rx,
            control_rx,
            vec![(addr0, loc_rib_filter(), BmpVersion::V3)],
            metrics.clone(),
        );
        // Held messages that wait for room when the manager goes.
        let (collector_tx, mut collector_rx) = mpsc::channel(2);
        collector_tx.try_send(Bytes::new()).unwrap();
        let rows = shared_rows(vec![(0, Bytes::new()); 2].into());
        let flush = FlushForwarder {
            collector_tx,
            generation: Arc::new(AtomicU64::new(1)),
            dump_generation: 1,
            depth: Some((metrics.clone(), addr0.to_string())),
        };
        let done_tx = manager.dump_done_tx.clone();
        let task = tokio::spawn(flush_held_post(flush, Arc::clone(&rows), done_tx, 0));
        let dump = ActiveDump {
            generation: 1,
            task,
            rows,
        };
        manager.active_dumps.insert(0, dump);
        tokio::task::yield_now().await;

        drop(manager);
        collector_rx.recv().await.unwrap();
        tokio::time::sleep(LOC_RIB_DUMP_SEND_TIMEOUT).await;
        assert!(collector_rx.try_recv().is_err(), "the flush went on");

        for name in [
            "bmp_loc_rib_dump_live_buffer_depth",
            "bmp_loc_rib_dump_live_buffer_high_watermark",
            "bmp_collector_drops_total",
            "bmp_replay_attempts_total",
            "bmp_control_event_drops_total",
        ] {
            assert!(!collector_series_exists(&metrics, name, addr0), "{name}");
            assert!(collector_series_exists(&metrics, name, addr1), "{name}");
        }
        assert_eq!(
            gauge_value(&metrics, "bmp_loc_rib_dump_live_buffer_depth", addr1),
            5
        );
    }

    #[test]
    fn manager_drop_does_not_materialize_never_connected_series() {
        let metrics = BgpMetrics::new();
        let addr = collector_addr(0);
        let (_event_tx, event_rx) = mpsc::channel(1);
        let (_control_tx, control_rx) = mpsc::channel(1);
        drop(BmpManager::new(
            event_rx,
            control_rx,
            vec![(addr, loc_rib_filter(), BmpVersion::V3)],
            metrics.clone(),
        ));
        assert!(!collector_series_exists(
            &metrics,
            "bmp_loc_rib_dump_live_buffer_depth",
            addr
        ));
    }

    /// Capacity-one Full and Closed failures retire only their current
    /// generations, after both healthy BMP versions receive the event.
    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "one fixture proves fan-out ordering, generation fencing, dump cancellation, EOF, and metrics"
    )]
    async fn fan_out_full_and_closed_fence_affected_but_reach_healthy_v3_v4() {
        let (_event_tx, event_rx) = mpsc::channel(16);
        let (_control_tx, control_rx) = mpsc::channel(16);
        let (full_tx, mut full_rx) = mpsc::channel::<Bytes>(1);
        let full_dump_tx = full_tx.clone();
        let (closed_tx, closed_rx) = mpsc::channel::<Bytes>(1);
        let (v3_tx, mut v3_rx) = mpsc::channel::<Bytes>(1);
        let healthy_probe_tx = v3_tx.clone();
        let (v4_tx, mut v4_rx) = mpsc::channel::<Bytes>(1);
        let full_addr = collector_addr(7);
        let closed_addr = collector_addr(8);

        let metrics = BgpMetrics::new();
        let mut manager = BmpManager::new_connected_for_test(
            event_rx,
            control_rx,
            vec![
                (
                    full_addr,
                    full_tx,
                    BmpMonitorFilter::default(),
                    BmpVersion::V3,
                ),
                (
                    closed_addr,
                    closed_tx,
                    BmpMonitorFilter::default(),
                    BmpVersion::V4,
                ),
                (
                    collector_addr(9),
                    v3_tx,
                    BmpMonitorFilter::default(),
                    BmpVersion::V3,
                ),
                (
                    collector_addr(10),
                    v4_tx,
                    BmpMonitorFilter::default(),
                    BmpVersion::V4,
                ),
            ],
            metrics.clone(),
        );
        manager
            .handle_event(&peer_up_event(sample_peer_info()))
            .await;
        for rx in [&mut full_rx, &mut v3_rx, &mut v4_rx] {
            assert_eq!(rx.try_recv().unwrap()[5], 3);
        }
        full_dump_tx
            .try_send(Bytes::from_static(b"prefill"))
            .unwrap();
        drop(closed_rx);
        let full_generation = manager.collectors[0].phase.generation().unwrap();
        let later_old_generation = manager.collectors[1].phase.generation().unwrap();
        let later_generation = Arc::clone(&manager.collectors[1].generation);
        let (cancel_sentinel_tx, mut cancel_sentinel_rx) = tokio::sync::oneshot::channel::<()>();
        let (order_probe_tx, mut order_probe_rx) = tokio::sync::oneshot::channel();
        let order_probe = FanOutCancelProbe {
            healthy: healthy_probe_tx,
            later_generation,
            later_old_generation,
            observed: Some(order_probe_tx),
        };
        manager.active_dumps.insert(
            0,
            ActiveDump {
                generation: full_generation,
                task: tokio::spawn(async move {
                    let _held_until_cancel = (full_dump_tx, cancel_sentinel_tx, order_probe);
                    std::future::pending::<()>().await;
                }),
                rows: SharedPostRows::default(),
            },
        );
        manager
            .handle_event(&BmpEvent::RouteMonitoring {
                peer_info: sample_peer_info(),
                update_pdu: Bytes::from_static(&[0xAA; 23]),
            })
            .await;

        assert_eq!(
            order_probe_rx.try_recv().unwrap(),
            (true, true),
            "healthy send and later affected fence must precede first dump-task drop"
        );
        assert!(matches!(
            cancel_sentinel_rx.try_recv(),
            Err(tokio::sync::oneshot::error::TryRecvError::Closed)
        ));
        assert_eq!(v3_rx.recv().await.unwrap()[0], 3);
        assert_eq!(v4_rx.recv().await.unwrap()[0], 4);
        assert!(matches!(
            manager.collectors[0].phase,
            CollectorPhase::Disconnected
        ));
        assert_eq!(
            manager.collectors[0].generation.load(Ordering::SeqCst),
            full_generation + 1
        );
        assert!(!manager.active_dumps.contains_key(&0));
        assert!(matches!(
            manager.collectors[1].phase,
            CollectorPhase::Disconnected
        ));
        assert!(matches!(
            manager.collectors[2].phase,
            CollectorPhase::Active { .. }
        ));
        assert!(matches!(
            manager.collectors[3].phase,
            CollectorPhase::Active { .. }
        ));
        assert_eq!(
            full_rx.recv().await.unwrap(),
            Bytes::from_static(b"prefill")
        );
        assert!(
            full_rx.recv().await.is_none(),
            "manager sender clone must be dropped"
        );
        for (addr, reason) in [(full_addr, "channel_full"), (closed_addr, "channel_closed")] {
            assert_eq!(
                metric_value_with_labels(
                    &metrics,
                    "bmp_collector_drops_total",
                    &[
                        ("collector", &addr.to_string()),
                        ("phase", "fan_out"),
                        ("reason", reason)
                    ],
                ),
                1
            );
        }
    }

    #[tokio::test]
    async fn active_loc_rib_no_dump_full_and_closed_reset_idempotently() {
        let (_event_tx, event_rx) = mpsc::channel(1);
        let (_control_tx, control_rx) = mpsc::channel(1);
        let (full_tx, mut full_rx) = mpsc::channel(1);
        full_tx.try_send(Bytes::from_static(b"prefill")).unwrap();
        let (closed_tx, closed_rx) = mpsc::channel(1);
        drop(closed_rx);
        let (dump_tx, _dump_rx) = mpsc::channel(1);
        let metrics = BgpMetrics::new();
        let mut manager = BmpManager::new_connected_for_test(
            event_rx,
            control_rx,
            vec![
                (collector_addr(0), full_tx, loc_rib_filter(), BmpVersion::V3),
                (
                    collector_addr(1),
                    closed_tx,
                    loc_rib_filter(),
                    BmpVersion::V4,
                ),
            ],
            metrics.clone(),
        )
        .with_loc_rib(loc_rib_config(), dump_tx);
        let generations: Vec<_> = manager
            .collectors
            .iter()
            .map(|collector| collector.phase.generation().unwrap())
            .collect();

        manager
            .handle_loc_rib_event(&BmpEvent::LocRibStats {
                per_family: vec![(1, 1, 1)],
            })
            .await;
        manager
            .fence_collector_generations([(0, generations[0]), (1, generations[1])])
            .await;

        assert!(
            manager
                .collectors
                .iter()
                .all(|collector| matches!(collector.phase, CollectorPhase::Disconnected))
        );
        assert_eq!(
            full_rx.recv().await.unwrap(),
            Bytes::from_static(b"prefill")
        );
        assert!(full_rx.recv().await.is_none());
        for (addr, reason) in [
            (collector_addr(0), "channel_full"),
            (collector_addr(1), "channel_closed"),
        ] {
            assert_eq!(
                metric_value_with_labels(
                    &metrics,
                    "bmp_collector_drops_total",
                    &[
                        ("collector", &addr.to_string()),
                        ("phase", "fan_out"),
                        ("reason", reason)
                    ],
                ),
                1
            );
        }
    }

    #[tokio::test]
    async fn failed_peer_events_update_cache_before_generation_reset() {
        let (_event_tx, event_rx) = mpsc::channel(1);
        let (_control_tx, control_rx) = mpsc::channel(1);
        let (first_tx, _first_rx) = mpsc::channel(1);
        first_tx.try_send(Bytes::from_static(b"prefill")).unwrap();
        let addr = collector_addr(0);
        let mut manager = BmpManager::new_connected_for_test(
            event_rx,
            control_rx,
            vec![(addr, first_tx, BmpMonitorFilter::default(), BmpVersion::V3)],
            BgpMetrics::new(),
        );
        let peer_up = BmpEvent::PeerUp {
            epoch: Arc::default(),
            connection_id: 1,
            peer_info: sample_peer_info(),
            local_open: Bytes::from_static(&[0x11; 29]),
            remote_open: Bytes::from_static(&[0x22; 29]),
            local_addr: IpAddr::V4(Ipv4Addr::LOCALHOST),
            local_port: 179,
            remote_port: 49152,
        };
        manager.handle_event(&peer_up).await;

        let (second_tx, mut second_rx) = mpsc::channel(1);
        second_tx
            .try_send(Bytes::from_static(b"replacement prefill"))
            .unwrap();
        let (bootstrap_tx, bootstrap_rx) = tokio::sync::oneshot::channel();
        manager
            .handle_collector_connected(0, addr, second_tx, bootstrap_tx)
            .await;
        let bootstrap = bootstrap_rx.await.unwrap();
        assert_eq!(bootstrap.messages.len(), 1, "failed PeerUp must be cached");
        manager.handle_bootstrap_complete(0, bootstrap.generation);
        manager
            .handle_event(&BmpEvent::PeerDown {
                peer_info: sample_peer_info(),
                reason: PeerDownReason::LocalNoNotification(0),
            })
            .await;
        assert!(matches!(
            manager.collectors[0].phase,
            CollectorPhase::Disconnected
        ));
        assert_eq!(
            second_rx.recv().await.unwrap(),
            Bytes::from_static(b"replacement prefill")
        );
        assert!(second_rx.recv().await.is_none());

        let (third_tx, _third_rx) = mpsc::channel(1);
        let (bootstrap_tx, bootstrap_rx) = tokio::sync::oneshot::channel();
        manager
            .handle_collector_connected(0, addr, third_tx, bootstrap_tx)
            .await;
        assert!(
            bootstrap_rx.await.unwrap().messages.is_empty(),
            "failed PeerDown must remove cache entry before reset"
        );
    }

    #[tokio::test]
    async fn stale_dump_entry_falls_through_to_live_send_and_is_cancelled() {
        let (_event_tx, event_rx) = mpsc::channel(1);
        let (_control_tx, control_rx) = mpsc::channel(1);
        let (collector_tx, mut collector_rx) = mpsc::channel(1);
        let (dump_tx, _dump_rx) = mpsc::channel(1);
        let mut manager = BmpManager::new_connected_for_test(
            event_rx,
            control_rx,
            vec![(
                collector_addr(0),
                collector_tx,
                loc_rib_filter(),
                BmpVersion::V3,
            )],
            BgpMetrics::new(),
        )
        .with_loc_rib(loc_rib_config(), dump_tx);
        manager.active_dumps.insert(
            0,
            ActiveDump {
                generation: 0,
                task: tokio::spawn(std::future::pending()),
                rows: SharedPostRows::default(),
            },
        );

        manager
            .handle_loc_rib_event(&BmpEvent::LocRibStats {
                per_family: vec![(1, 1, 1)],
            })
            .await;

        assert!(manager.active_dumps.is_empty());
        assert_eq!(collector_rx.recv().await.unwrap()[0], 3);
        assert!(matches!(
            manager.collectors[0].phase,
            CollectorPhase::Active { .. }
        ));
    }

    /// Production mutation: replaying cached Peer Ups through the one-deep
    /// live sender truncates this six-message bootstrap at the first entry.
    #[tokio::test]
    async fn capacity_one_sender_gets_complete_finite_bootstrap() {
        let (event_tx, event_rx) = mpsc::channel(16);
        let (control_tx, control_rx) = mpsc::channel(16);
        let addr = collector_addr(9);
        let (dump_tx, _dump_rx) = mpsc::channel(1);
        let mgr = BmpManager::new(
            event_rx,
            control_rx,
            vec![(addr, loc_rib_filter(), BmpVersion::V3)],
            BgpMetrics::new(),
        )
        .with_loc_rib(loc_rib_config(), dump_tx);
        let handle = tokio::spawn(mgr.run());

        for octet in 1..=5u8 {
            let mut info = sample_peer_info();
            info.peer_addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, octet));
            info.neighbor = u64::from(octet);
            info.peer_bgp_id = Ipv4Addr::new(10, 0, 0, octet);
            event_tx
                .send(BmpEvent::PeerUp {
                    epoch: Arc::default(),
                    connection_id: 1,
                    peer_info: info,
                    local_open: Bytes::from_static(&[0xFF; 29]),
                    remote_open: Bytes::from_static(&[0xFE; 29]),
                    local_addr: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
                    local_port: 179,
                    remote_port: 54321,
                })
                .await
                .unwrap();
        }
        wait_until_received(&event_tx, 16).await;

        let (bootstrap, mut live_rx) = connect_collector(&control_tx, 0, addr, 1).await;
        assert_eq!(
            bootstrap.messages.len(),
            6,
            "five ordinary plus Loc-RIB Peer Up"
        );
        assert!(
            bootstrap.messages[..5]
                .iter()
                .all(|message| message[5] == 3)
        );
        assert_eq!(bootstrap.messages[5][6], 3, "Loc-RIB instance Peer Up last");
        assert!(
            live_rx.try_recv().is_err(),
            "bootstrap bypasses bounded live sender"
        );

        drop(event_tx);
        drop(control_tx);
        handle.await.unwrap();
    }

    /// Collector reconnect (`CollectorConnected`) → manager records a
    /// `bmp_replay_attempts_total{collector=...}` increment, even if
    /// the `PeerUp` cache is empty.
    #[tokio::test]
    async fn collector_connected_increments_replay_attempts() {
        let (event_tx, event_rx) = mpsc::channel(16);
        let (control_tx, control_rx) = mpsc::channel(16);
        let addr = collector_addr(3);

        let metrics = BgpMetrics::new();
        let mgr = BmpManager::new(
            event_rx,
            control_rx,
            vec![(addr, BmpMonitorFilter::default(), BmpVersion::V3)],
            metrics.clone(),
        );
        let handle = tokio::spawn(mgr.run());

        let (_bootstrap, _new_rx) = connect_collector(&control_tx, 0, addr, 16).await;

        // Allow the manager to process the control event.
        for _ in 0..20 {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            if metric_family_sum(&metrics, "bmp_replay_attempts_total") >= 1 {
                break;
            }
        }

        let attempts = metric_value_with_labels(
            &metrics,
            "bmp_replay_attempts_total",
            &[("collector", &addr.to_string())],
        );
        assert_eq!(
            attempts, 1,
            "replay attempt should have incremented counter"
        );

        drop(event_tx);
        drop(control_tx);
        handle.await.unwrap();
    }

    /// Production mutation: omitting either generation comparison lets an old
    /// Complete start gen-2's dump or an old Disconnect close gen-2's sender.
    #[tokio::test]
    async fn stale_generation_control_events_are_ignored() {
        let (event_tx, event_rx) = mpsc::channel(16);
        let (control_tx, control_rx) = mpsc::channel(16);
        let (dump_tx, mut dump_rx) = mpsc::channel(4);
        let addr = collector_addr(0);
        let mgr = BmpManager::new(
            event_rx,
            control_rx,
            vec![(addr, loc_rib_filter(), BmpVersion::V3)],
            BgpMetrics::new(),
        )
        .with_loc_rib(loc_rib_config(), dump_tx);
        let handle = tokio::spawn(mgr.run());

        let (first, _first_rx) = connect_collector(&control_tx, 0, addr, 8).await;
        let (second, mut second_rx) = connect_collector(&control_tx, 0, addr, 8).await;
        complete_bootstrap(&control_tx, 0, first.generation).await;
        control_tx
            .send(BmpControlEvent::CollectorDisconnected {
                collector_id: 0,
                collector_addr: addr,
                generation: first.generation,
            })
            .await
            .unwrap();
        assert!(
            dump_rx.try_recv().is_err(),
            "stale Complete cannot start a dump"
        );

        complete_bootstrap(&control_tx, 0, second.generation).await;
        let request = tokio::time::timeout(std::time::Duration::from_secs(2), dump_rx.recv())
            .await
            .expect("current generation did not start dump")
            .unwrap();
        request
            .reply
            .send(crate::types::BmpDumpChunk {
                messages: vec![],
                next: None,
            })
            .unwrap();
        establish_peer(&event_tx, &mut [&mut second_rx]).await;
        event_tx
            .send(BmpEvent::StatsReport {
                peer_info: sample_peer_info(),
                adj_rib_in_routes: Some(1),
                rfc9972_adj_rib_in_pre: None,
                rfc9972_adj_rib_in_post_total: None,
                rfc9972_adj_rib_in_post: None,
                rfc9972_policy_rejects: None,
                rfc9972_rpki_adj_rib_in_post: None,
                adj_rib_out_post: None,
            })
            .await
            .unwrap();
        assert_eq!(second_rx.recv().await.unwrap()[5], 1);

        drop(event_tx);
        drop(control_tx);
        handle.await.unwrap();
    }

    /// Production mutation: collapsing admission/reply/send errors into one
    /// path, or treating any of them as Complete, changes these bounded
    /// outcomes and can flush an unterminated Loc-RIB view.
    #[tokio::test(start_paused = true)]
    async fn every_loc_rib_dump_failure_has_a_bounded_outcome() {
        let (dump_tx, dump_rx) = mpsc::channel(1);
        drop(dump_rx);
        let (collector_tx, _collector_rx) = mpsc::channel(1);
        assert_eq!(
            stream_loc_rib_dump(dump_forwarder(dump_tx, collector_tx)).await,
            Some(DumpOutcome::Failed(DumpFailure::RequestClosed))
        );

        let (dump_tx, mut dump_rx) = mpsc::channel(1);
        let (reply, _reply_rx) = tokio::sync::oneshot::channel();
        dump_tx
            .try_send(BmpDumpRequest {
                cursor: None,
                started_at: std::time::SystemTime::now(),
                reply,
            })
            .unwrap();
        let (collector_tx, _collector_rx) = mpsc::channel(1);
        let task = tokio::spawn(stream_loc_rib_dump(dump_forwarder(dump_tx, collector_tx)));
        tokio::task::yield_now().await;
        tokio::time::advance(LOC_RIB_DUMP_REQUEST_TIMEOUT).await;
        assert_eq!(
            task.await.unwrap(),
            Some(DumpOutcome::Failed(DumpFailure::RequestTimeout))
        );
        drop(dump_rx.recv().await);

        let (dump_tx, mut dump_rx) = mpsc::channel(1);
        let (collector_tx, _collector_rx) = mpsc::channel(1);
        let task = tokio::spawn(stream_loc_rib_dump(dump_forwarder(dump_tx, collector_tx)));
        drop(dump_rx.recv().await.unwrap().reply);
        assert_eq!(
            task.await.unwrap(),
            Some(DumpOutcome::Failed(DumpFailure::ReplyClosed))
        );

        let (dump_tx, mut dump_rx) = mpsc::channel(1);
        let (collector_tx, _collector_rx) = mpsc::channel(1);
        let task = tokio::spawn(stream_loc_rib_dump(dump_forwarder(dump_tx, collector_tx)));
        let held_request = dump_rx.recv().await.unwrap();
        tokio::time::advance(LOC_RIB_DUMP_REPLY_TIMEOUT).await;
        assert_eq!(
            task.await.unwrap(),
            Some(DumpOutcome::Failed(DumpFailure::ReplyTimeout))
        );
        drop(held_request);

        let terminal_chunk = || crate::types::BmpDumpChunk {
            messages: vec![(Bytes::from_static(&[0xE0; 23]), UNIX_EPOCH, None)],
            next: None,
        };
        let (dump_tx, mut dump_rx) = mpsc::channel(1);
        let (collector_tx, collector_rx) = mpsc::channel(1);
        drop(collector_rx);
        let task = tokio::spawn(stream_loc_rib_dump(dump_forwarder(dump_tx, collector_tx)));
        dump_rx
            .recv()
            .await
            .unwrap()
            .reply
            .send(terminal_chunk())
            .unwrap();
        assert_eq!(
            task.await.unwrap(),
            Some(DumpOutcome::Failed(DumpFailure::ChannelClosed))
        );

        let (dump_tx, mut dump_rx) = mpsc::channel(1);
        let (collector_tx, _collector_rx) = mpsc::channel(1);
        collector_tx.try_send(Bytes::from_static(b"full")).unwrap();
        let task = tokio::spawn(stream_loc_rib_dump(dump_forwarder(dump_tx, collector_tx)));
        dump_rx
            .recv()
            .await
            .unwrap()
            .reply
            .send(terminal_chunk())
            .unwrap();
        tokio::time::advance(LOC_RIB_DUMP_SEND_TIMEOUT).await;
        assert_eq!(
            task.await.unwrap(),
            Some(DumpOutcome::Failed(DumpFailure::ChannelTimeout))
        );
    }

    fn loc_rib_config() -> crate::types::BmpLocRibConfig {
        crate::types::BmpLocRibConfig {
            local_asn: 65001,
            router_id: Ipv4Addr::new(10, 0, 0, 1),
            open_pdu: Bytes::from_static(&[0xAB; 29]),
        }
    }

    fn loc_rib_filter() -> BmpMonitorFilter {
        BmpMonitorFilter {
            rib_in_pre: false,
            rib_in_post: false,
            rib_out_post: false,
            loc_rib: true,
        }
    }

    /// Loc-RIB RM events reach only `loc_rib` collectors (peer type 3 in
    /// the header); rib-in RM events do NOT reach a loc_rib-only
    /// collector.
    #[tokio::test]
    async fn loc_rib_route_monitoring_filtered_per_collector() {
        let (event_tx, event_rx) = mpsc::channel(16);
        let (control_tx, control_rx) = mpsc::channel(16);
        let (rib_in_tx, mut rib_in_rx) = mpsc::channel(16);
        let (loc_rib_tx, mut loc_rib_rx) = mpsc::channel(16);
        let (dump_tx, _dump_rx) = mpsc::channel(4);

        let mgr = BmpManager::new_connected_for_test(
            event_rx,
            control_rx,
            vec![
                (
                    collector_addr(0),
                    rib_in_tx,
                    BmpMonitorFilter::default(),
                    BmpVersion::V3,
                ),
                (
                    collector_addr(1),
                    loc_rib_tx,
                    loc_rib_filter(),
                    BmpVersion::V3,
                ),
            ],
            BgpMetrics::new(),
        )
        .with_loc_rib(loc_rib_config(), dump_tx);
        let handle = tokio::spawn(mgr.run());

        establish_peer(&event_tx, &mut [&mut rib_in_rx, &mut loc_rib_rx]).await;
        event_tx
            .send(BmpEvent::LocRibRouteMonitoring {
                update_pdu: Bytes::from_static(&[0xCC; 23]),
                timestamp: UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000),
                path_status: None,
            })
            .await
            .unwrap();
        event_tx
            .send(BmpEvent::RouteMonitoring {
                peer_info: sample_peer_info(),
                update_pdu: Bytes::from_static(&[0xAA; 23]),
            })
            .await
            .unwrap();

        // loc_rib collector: exactly the Loc-RIB RM, peer type 3, flags 0.
        let msg = loc_rib_rx.recv().await.unwrap();
        assert_eq!(msg[5], 0, "route monitoring type");
        assert_eq!(msg[6], 3, "peer type 3 (Loc-RIB instance)");
        assert_eq!(msg[7], 0, "loc-rib flags always 0");
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(100), loc_rib_rx.recv())
                .await
                .is_err(),
            "loc_rib-only collector must not receive the rib-in RM"
        );

        // rib-in collector: only the rib-in RM (peer type 0).
        let msg = rib_in_rx.recv().await.unwrap();
        assert_eq!(msg[6], 0, "peer type 0 (global instance peer)");
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(100), rib_in_rx.recv())
                .await
                .is_err(),
            "rib-in collector must not receive the Loc-RIB RM"
        );

        drop(event_tx);
        drop(control_tx);
        handle.await.unwrap();
    }

    /// RFC 9069 stats (types 8 + 10) fan out to `loc_rib` collectors only.
    #[tokio::test]
    async fn loc_rib_stats_reach_only_loc_rib_collectors() {
        let (event_tx, event_rx) = mpsc::channel(16);
        let (control_tx, control_rx) = mpsc::channel(16);
        let (rib_in_tx, mut rib_in_rx) = mpsc::channel(16);
        let (loc_rib_tx, mut loc_rib_rx) = mpsc::channel(16);
        let (dump_tx, _dump_rx) = mpsc::channel(4);

        let mgr = BmpManager::new_connected_for_test(
            event_rx,
            control_rx,
            vec![
                (
                    collector_addr(0),
                    rib_in_tx,
                    BmpMonitorFilter::default(),
                    BmpVersion::V3,
                ),
                (
                    collector_addr(1),
                    loc_rib_tx,
                    loc_rib_filter(),
                    BmpVersion::V3,
                ),
            ],
            BgpMetrics::new(),
        )
        .with_loc_rib(loc_rib_config(), dump_tx);
        let handle = tokio::spawn(mgr.run());

        event_tx
            .send(BmpEvent::LocRibStats {
                per_family: vec![(1, 1, 10), (2, 1, 5)],
            })
            .await
            .unwrap();

        let msg = loc_rib_rx.recv().await.unwrap();
        assert_eq!(msg[5], 1, "stats report type");
        assert_eq!(msg[6], 3, "peer type 3");
        // count(4) at offset 48: type 8 + two type-10 entries = 3.
        assert_eq!(u32::from_be_bytes(msg[48..52].try_into().unwrap()), 3);
        // First: type 8, len 8, value = 15 (sum).
        assert_eq!(u16::from_be_bytes([msg[52], msg[53]]), 8);
        assert_eq!(u64::from_be_bytes(msg[56..64].try_into().unwrap()), 15);
        // Then the per-family type-10 entries.
        assert_eq!(u16::from_be_bytes([msg[64], msg[65]]), 10);

        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(100), rib_in_rx.recv())
                .await
                .is_err(),
            "non-loc_rib collector must not receive Loc-RIB stats"
        );

        drop(event_tx);
        drop(control_tx);
        handle.await.unwrap();
    }

    /// Production mutation: starting the dump in `CollectorConnected`
    /// makes this test observe a request before bootstrap completion.
    /// Collector connect triggers the RFC 9069 table sync: Loc-RIB Peer
    /// Up first, then the dump chunks as RM messages (install-time
    /// headers), then live Loc-RIB events keep flowing — and the dump
    /// request goes out for `loc_rib` collectors only.
    #[tokio::test]
    async fn collector_connect_triggers_loc_rib_peer_up_then_dump_then_live() {
        let (event_tx, event_rx) = mpsc::channel(16);
        let (control_tx, control_rx) = mpsc::channel(16);
        let (dump_tx, mut dump_rx) = mpsc::channel(4);

        let mgr = BmpManager::new(
            event_rx,
            control_rx,
            vec![(collector_addr(0), loc_rib_filter(), BmpVersion::V3)],
            BgpMetrics::new(),
        )
        .with_loc_rib(loc_rib_config(), dump_tx);
        let handle = tokio::spawn(mgr.run());

        let (bootstrap, mut c_rx) = connect_collector(&control_tx, 0, collector_addr(0), 16).await;

        let change = |octet: u8| BmpEvent::LocRibRouteMonitoring {
            update_pdu: Bytes::from(vec![octet; 23]),
            timestamp: UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000),
            path_status: None,
        };
        // 1. Loc-RIB Peer Up replay (peer type 3, fabricated OPEN twice,
        // table-name TLV at the tail).
        let peer_up = &bootstrap.messages[0];
        assert_eq!(peer_up[5], 3, "PeerUp message type");
        assert_eq!(peer_up[6], 3, "peer type 3");
        assert_eq!(&peer_up[peer_up.len() - 6..], b"global");
        event_tx.send(change(0xCC)).await.unwrap();
        wait_until_received(&event_tx, 16).await;
        assert!(
            dump_rx.try_recv().is_err(),
            "dump admission must wait for matching bootstrap completion"
        );
        assert!(
            c_rx.try_recv().is_err(),
            "pending Loc-RIB delta must wait behind the first chunk"
        );
        complete_bootstrap(&control_tx, 0, bootstrap.generation).await;

        // 2. The manager requested the first dump chunk (fresh cursor);
        // answer with a resumable chunk playing the RIB manager's role,
        // then serve the follow-up request from the returned cursor
        // (1 route + 1 "EoR" PDU) — proving the forwarder drives the
        // request→forward→request-next loop and round-trips the cursor.
        let request = tokio::time::timeout(std::time::Duration::from_secs(2), dump_rx.recv())
            .await
            .expect("dump requested on connect")
            .expect("dump channel open");
        assert!(request.cursor.is_none(), "fresh dump starts cursor-less");
        let install = UNIX_EPOCH + std::time::Duration::from_secs(1_600_000_000);
        let resume = rustbgpd_wire::Prefix::V4(rustbgpd_wire::Ipv4Prefix::new(
            std::net::Ipv4Addr::new(10, 2, 0, 0),
            16,
        ));
        request
            .reply
            .send(crate::types::BmpDumpChunk {
                messages: vec![
                    (Bytes::from_static(&[0xD1; 23]), install, None),
                    (Bytes::from_static(&[0xD2; 23]), install, None),
                ],
                next: Some(crate::types::BmpDumpCursor::Unicast {
                    keys: vec![resume],
                    part: Some(7),
                }),
            })
            .unwrap();
        let request = tokio::time::timeout(std::time::Duration::from_secs(2), dump_rx.recv())
            .await
            .expect("follow-up chunk requested")
            .expect("dump channel open");
        match request.cursor {
            Some(crate::types::BmpDumpCursor::Unicast { keys, part }) => {
                assert_eq!(
                    (keys, part),
                    (vec![resume], Some(7)),
                    "cursor round-trips verbatim"
                );
            }
            other => panic!("expected the returned cursor back, got {other:?}"),
        }
        request
            .reply
            .send(crate::types::BmpDumpChunk {
                messages: vec![(Bytes::from_static(&[0xE0; 23]), install, None)],
                next: None,
            })
            .unwrap();

        // The delta accepted before Complete goes out after the first chunk.
        let (install, live) = (1_600_000_000, 1_700_000_000);
        for (expected, timestamp) in [
            (0xD1, install),
            (0xD2, install),
            (0xCC, live),
            (0xE0, install),
        ] {
            let msg = c_rx.recv().await.unwrap();
            assert_eq!(msg[5], 0, "route monitoring type");
            assert_eq!(msg[6], 3, "peer type 3");
            let ts = u32::from_be_bytes(msg[40..44].try_into().unwrap());
            assert_eq!(ts, timestamp, "per-message install timestamp");
            assert_eq!(msg[48], expected, "dump PDU order preserved");
        }

        // 3. Live emission continues seamlessly after the dump.
        event_tx.send(change(0xF7)).await.unwrap();
        let live = c_rx.recv().await.unwrap();
        assert_eq!(live[48], 0xF7);

        drop(event_tx);
        drop(control_tx);
        handle.await.unwrap();
    }

    /// Production mutation: accepting completion/disconnect events without
    /// comparing generations lets the held stale request leak into gen 2.
    /// LAN-289 generation fence: a Loc-RIB dump task started for a
    /// previous collector connection stops on reconnect — nothing from
    /// the stale dump may interleave after the new generation's stream
    /// (`PeerUp` + fresh dump) starts.
    #[tokio::test]
    async fn reconnect_fences_stale_loc_rib_dump_task() {
        let (event_tx, event_rx) = mpsc::channel(16);
        let (control_tx, control_rx) = mpsc::channel(16);
        let (dump_tx, mut dump_rx) = mpsc::channel(4);

        let mgr = BmpManager::new(
            event_rx,
            control_rx,
            vec![(collector_addr(0), loc_rib_filter(), BmpVersion::V3)],
            BgpMetrics::new(),
        )
        .with_loc_rib(loc_rib_config(), dump_tx);
        let handle = tokio::spawn(mgr.run());

        let install = UNIX_EPOCH + std::time::Duration::from_secs(1_600_000_000);
        let chunk = |octet: u8, next| crate::types::BmpDumpChunk {
            messages: vec![(
                Bytes::from_static(match octet {
                    0xA1 => &[0xA1; 23],
                    0xBB => &[0xBB; 23],
                    _ => &[0xC1; 23],
                }),
                install,
                None,
            )],
            next,
        };

        // Generation 1: connect → PeerUp, opening dump request.
        let (bootstrap1, mut c_rx) = connect_collector(&control_tx, 0, collector_addr(0), 64).await;
        let peer_up = &bootstrap1.messages[0];
        assert_eq!(peer_up[5], 3, "gen-1 Loc-RIB PeerUp");
        complete_bootstrap(&control_tx, 0, bootstrap1.generation).await;
        let req1 = tokio::time::timeout(std::time::Duration::from_secs(2), dump_rx.recv())
            .await
            .expect("gen-1 dump requested")
            .expect("dump channel open");
        assert!(req1.cursor.is_none());
        let resume = rustbgpd_wire::Prefix::V4(rustbgpd_wire::Ipv4Prefix::new(
            std::net::Ipv4Addr::new(10, 1, 0, 0),
            16,
        ));
        req1.reply
            .send(chunk(
                0xA1,
                Some(crate::types::BmpDumpCursor::Unicast {
                    keys: vec![resume],
                    part: None,
                }),
            ))
            .unwrap();
        let row = c_rx.recv().await.unwrap();
        assert_eq!(row[48], 0xA1, "gen-1 dump row before the reconnect flows");
        // The gen-1 task asks for its next chunk; hold the reply.
        let stale_req = tokio::time::timeout(std::time::Duration::from_secs(2), dump_rx.recv())
            .await
            .expect("gen-1 follow-up requested")
            .expect("dump channel open");
        assert!(stale_req.cursor.is_some(), "gen-1 resume cursor");

        // Reconnect → generation 2: the manager cancels the gen-1 task
        // and starts a fresh dump (cursor-less request).
        let (bootstrap2, mut c_rx2) =
            connect_collector(&control_tx, 0, collector_addr(0), 64).await;
        let peer_up2 = &bootstrap2.messages[0];
        assert_eq!(peer_up2[5], 3, "gen-2 Loc-RIB PeerUp");
        complete_bootstrap(&control_tx, 0, bootstrap2.generation).await;
        let req2 = tokio::time::timeout(std::time::Duration::from_secs(2), dump_rx.recv())
            .await
            .expect("gen-2 dump requested")
            .expect("dump channel open");
        assert!(req2.cursor.is_none(), "fresh dump for the new generation");

        // Answer the STALE gen-1 request — its rows must never reach
        // the collector (task aborted and generation-fenced).
        let _ = stale_req.reply.send(chunk(0xBB, None));
        // Complete the gen-2 dump.
        req2.reply.send(chunk(0xC1, None)).unwrap();

        let row = c_rx2.recv().await.unwrap();
        assert_eq!(
            row[48], 0xC1,
            "only the new generation's dump rows reach the collector"
        );
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(200), c_rx2.recv())
                .await
                .is_err(),
            "stale gen-1 dump row must never interleave into the gen-2 stream"
        );

        drop(event_tx);
        drop(control_tx);
        handle.await.unwrap();
    }

    /// Production mutation: flushing buffered live rows on any dump outcome,
    /// or before terminal completion, makes the 0xEE row arrive before `EoR`.
    /// Dump-vs-live serialization (LAN-289/LAN-193): a live Loc-RIB
    /// event arriving while the initial dump streams is held back and
    /// delivered after the chunk in work (here the only one), so a collector
    /// never sees an older dump announcement after a newer live withdrawal
    /// for the same key.
    #[tokio::test]
    async fn live_loc_rib_events_flush_after_dump_completes() {
        let (event_tx, event_rx) = mpsc::channel(16);
        let (control_tx, control_rx) = mpsc::channel(16);
        let (dump_tx, mut dump_rx) = mpsc::channel(4);

        let mgr = BmpManager::new(
            event_rx,
            control_rx,
            vec![(collector_addr(0), loc_rib_filter(), BmpVersion::V3)],
            BgpMetrics::new(),
        )
        .with_loc_rib(loc_rib_config(), dump_tx);
        let handle = tokio::spawn(mgr.run());

        let (bootstrap, mut c_rx) = connect_collector(&control_tx, 0, collector_addr(0), 16).await;
        let peer_up = &bootstrap.messages[0];
        assert_eq!(peer_up[5], 3);
        complete_bootstrap(&control_tx, 0, bootstrap.generation).await;
        let request = tokio::time::timeout(std::time::Duration::from_secs(2), dump_rx.recv())
            .await
            .expect("dump requested on connect")
            .expect("dump channel open");

        // A live withdrawal for a key the in-flight dump also carries
        // lands while the dump is mid-stream.
        event_tx
            .send(BmpEvent::LocRibRouteMonitoring {
                update_pdu: Bytes::from_static(&[0xEE; 23]),
                timestamp: UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000),
                path_status: None,
            })
            .await
            .unwrap();
        // Held back: nothing may reach the collector before the dump.
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(200), c_rx.recv())
                .await
                .is_err(),
            "live Loc-RIB RM must be held back while the dump streams"
        );

        // The dump completes: its (older) announcement for the key,
        // then EoR, in the final chunk.
        let install = UNIX_EPOCH + std::time::Duration::from_secs(1_600_000_000);
        request
            .reply
            .send(crate::types::BmpDumpChunk {
                messages: vec![(Bytes::from_static(&[0xD1; 23]), install, None)],
                next: None,
            })
            .unwrap();

        // Wire order: dump row first, THEN the buffered live
        // withdrawal — the collector ends without the route.
        let first = c_rx.recv().await.unwrap();
        assert_eq!(first[48], 0xD1, "dump row precedes the held-back delta");
        let second = c_rx.recv().await.unwrap();
        assert_eq!(second[48], 0xEE, "live withdrawal flushes after the dump");

        // Post-dump live events flow directly again.
        event_tx
            .send(BmpEvent::LocRibRouteMonitoring {
                update_pdu: Bytes::from_static(&[0xF7; 23]),
                timestamp: UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_111),
                path_status: None,
            })
            .await
            .unwrap();
        let third = c_rx.recv().await.unwrap();
        assert_eq!(third[48], 0xF7);

        drop(event_tx);
        drop(control_tx);
        handle.await.unwrap();
    }

    /// Changes wait for the chunk in work only. A dump of many chunks ends
    /// although more changes than the buffer holds arrive while it streams.
    #[tokio::test]
    async fn loc_rib_changes_follow_each_chunk_so_a_long_dump_ends() {
        const CHANGES: usize = LOC_RIB_DUMP_LIVE_BUFFER_CAP * 3 / 4;
        const CHUNKS: u8 = 4;
        let (event_tx, event_rx) = mpsc::channel(CHANGES);
        let (control_tx, control_rx) = mpsc::channel(16);
        let (dump_tx, mut dump_rx) = mpsc::channel(4);
        let metrics = BgpMetrics::new();
        let mgr = BmpManager::new(
            event_rx,
            control_rx,
            vec![(collector_addr(0), loc_rib_filter(), BmpVersion::V3)],
            metrics.clone(),
        )
        .with_loc_rib(loc_rib_config(), dump_tx);
        let handle = tokio::spawn(mgr.run());
        let (bootstrap, mut rows) =
            connect_collector(&control_tx, 0, collector_addr(0), 4 * CHANGES).await;
        complete_bootstrap(&control_tx, 0, bootstrap.generation).await;

        for chunk in 0..CHUNKS {
            let request = tokio::time::timeout(std::time::Duration::from_secs(5), dump_rx.recv())
                .await
                .expect("the dump goes on")
                .unwrap();
            for _ in 0..CHANGES {
                event_tx
                    .send(BmpEvent::LocRibRouteMonitoring {
                        update_pdu: Bytes::from(vec![0xC0 + chunk; 23]),
                        timestamp: UNIX_EPOCH,
                        path_status: None,
                    })
                    .await
                    .unwrap();
            }
            wait_until_received(&event_tx, CHANGES).await;
            request
                .reply
                .send(crate::types::BmpDumpChunk {
                    messages: vec![(Bytes::from(vec![0xD0 + chunk; 23]), UNIX_EPOCH, None)],
                    next: (chunk + 1 < CHUNKS).then_some(crate::types::BmpDumpCursor::Vpn(None)),
                })
                .unwrap();
            let row = rows.recv().await.expect("the connection stays");
            assert_eq!(row[48], 0xD0 + chunk, "the row of the chunk goes first");
            for _ in 0..CHANGES {
                let change = rows.recv().await.expect("the connection stays");
                assert_eq!(change[48], 0xC0 + chunk);
            }
            if chunk + 1 < CHUNKS {
                // The next request follows the last change of this chunk.
                wait_until_received_requests(&dump_rx).await;
                let peak = i64::try_from(CHANGES).unwrap();
                assert_live_buffer_gauges(&metrics, collector_addr(0), 0, peak);
            }
        }
        assert_eq!(metric_family_sum(&metrics, "bmp_collector_drops_total"), 0);
        drop(event_tx);
        drop(control_tx);
        handle.await.unwrap();
    }

    /// Mixed v3/v4 collectors, one marked Loc-RIB RM event: the v3
    /// collector's message carries no TLV bytes at all (bare PDU after
    /// the per-peer header) while the v4 collector gets the BGP
    /// Message TLV only. Path Marking stays unavailable while its
    /// draft type 5 collides with draft-21 Sequence Number.
    #[tokio::test]
    async fn mixed_version_collectors_loc_rib_omit_path_marking() {
        let (event_tx, event_rx) = mpsc::channel(16);
        let (control_tx, control_rx) = mpsc::channel(16);
        let (v3_tx, mut v3_rx) = mpsc::channel(16);
        let (v4_tx, mut v4_rx) = mpsc::channel(16);
        let (dump_tx, _dump_rx) = mpsc::channel(4);

        let mgr = BmpManager::new_connected_for_test(
            event_rx,
            control_rx,
            vec![
                (collector_addr(0), v3_tx, loc_rib_filter(), BmpVersion::V3),
                (collector_addr(1), v4_tx, loc_rib_filter(), BmpVersion::V4),
            ],
            BgpMetrics::new(),
        )
        .with_loc_rib(loc_rib_config(), dump_tx);
        let handle = tokio::spawn(mgr.run());

        let pdu = [0xCC; 23];
        event_tx
            .send(BmpEvent::LocRibRouteMonitoring {
                update_pdu: Bytes::copy_from_slice(&pdu),
                timestamp: UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000),
                path_status: Some(crate::types::BmpPathStatus {
                    status: 0x0000_0002,
                    reason: Some(0x0003),
                }),
            })
            .await
            .unwrap();

        // v3: bare PDU right after the per-peer header — no TLVs.
        let msg = v3_rx.recv().await.unwrap();
        assert_eq!(msg[0], 3);
        assert_eq!(&msg[6 + 42..], &pdu, "v3 carries the bare PDU, no TLVs");

        // v4: only the draft-21 BGP Message TLV.
        let msg = v4_rx.recv().await.unwrap();
        assert_eq!(msg[0], 4);
        let tlvs = &msg[6 + 42..];
        assert_eq!(u16::from_be_bytes([tlvs[0], tlvs[1]]), 4, "BGP Message");
        assert_eq!(&tlvs[6..], &pdu);

        drop(event_tx);
        drop(control_tx);
        handle.await.unwrap();
    }

    /// Production mutation: starting every collector's Loc-RIB dump without
    /// checking its filter makes this test receive a request.
    /// A collector that does not monitor `loc_rib` gets neither the
    /// Loc-RIB Peer Up nor a dump request on connect.
    #[tokio::test]
    async fn non_loc_rib_collector_connect_skips_dump() {
        let (event_tx, event_rx) = mpsc::channel(16);
        let (control_tx, control_rx) = mpsc::channel(16);
        let (dump_tx, mut dump_rx) = mpsc::channel(4);

        let mgr = BmpManager::new(
            event_rx,
            control_rx,
            vec![(
                collector_addr(0),
                BmpMonitorFilter::default(),
                BmpVersion::V3,
            )],
            BgpMetrics::new(),
        )
        .with_loc_rib(loc_rib_config(), dump_tx);
        let handle = tokio::spawn(mgr.run());

        let (bootstrap, mut c_rx) = connect_collector(&control_tx, 0, collector_addr(0), 16).await;
        assert_eq!(bootstrap.messages, [] as [bytes::Bytes; 0]);
        complete_bootstrap(&control_tx, 0, bootstrap.generation).await;

        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(100), c_rx.recv())
                .await
                .is_err(),
            "no Loc-RIB PeerUp for a non-loc_rib collector (empty PeerUp cache)"
        );
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(100), dump_rx.recv())
                .await
                .is_err(),
            "no dump request for a non-loc_rib collector"
        );

        drop(event_tx);
        drop(control_tx);
        handle.await.unwrap();
    }

    /// Production mutation: treating `ReplyClosed` as completion flushes the
    /// buffered 0xCC row, while failing to clear suppression on reconnect
    /// prevents the later 0xDD row. Ordinary stats must survive both cases.
    #[tokio::test]
    async fn failed_dump_suppresses_loc_rib_until_reconnect_but_not_ordinary_views() {
        let (event_tx, event_rx) = mpsc::channel(16);
        let (control_tx, control_rx) = mpsc::channel(16);
        let (dump_tx, mut dump_rx) = mpsc::channel(4);
        let metrics = BgpMetrics::new();
        let mgr = BmpManager::new(
            event_rx,
            control_rx,
            vec![(collector_addr(0), loc_rib_filter(), BmpVersion::V3)],
            metrics.clone(),
        )
        .with_loc_rib(loc_rib_config(), dump_tx);
        let handle = tokio::spawn(mgr.run());

        let (bootstrap1, mut c_rx1) =
            connect_collector(&control_tx, 0, collector_addr(0), 16).await;
        complete_bootstrap(&control_tx, 0, bootstrap1.generation).await;
        let request = dump_rx.recv().await.unwrap();
        event_tx
            .send(BmpEvent::LocRibRouteMonitoring {
                update_pdu: Bytes::from_static(&[0xCC; 23]),
                timestamp: UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000),
                path_status: None,
            })
            .await
            .unwrap();
        wait_until_received(&event_tx, 16).await;
        drop(request.reply);
        // One dropped dump stream plus one discarded held-back live message.
        let dump_drops = || {
            metric_value_with_labels(
                &metrics,
                "bmp_collector_drops_total",
                &[("phase", "loc_rib_dump"), ("reason", "reply_closed")],
            )
        };
        for _ in 0..40 {
            if dump_drops() == 2 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert_eq!(dump_drops(), 2);
        assert_live_buffer_gauges(&metrics, collector_addr(0), 0, 1);
        event_tx
            .send(BmpEvent::LocRibRouteMonitoring {
                update_pdu: Bytes::from_static(&[0xCF; 23]),
                timestamp: UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_001),
                path_status: None,
            })
            .await
            .unwrap();
        establish_peer(&event_tx, &mut [&mut c_rx1]).await;
        event_tx
            .send(BmpEvent::StatsReport {
                peer_info: sample_peer_info(),
                adj_rib_in_routes: Some(7),
                rfc9972_adj_rib_in_pre: None,
                rfc9972_adj_rib_in_post_total: None,
                rfc9972_adj_rib_in_post: None,
                rfc9972_policy_rejects: None,
                rfc9972_rpki_adj_rib_in_post: None,
                adj_rib_out_post: None,
            })
            .await
            .unwrap();
        assert_eq!(
            c_rx1.recv().await.unwrap()[5],
            1,
            "failed Loc-RIB stays suppressed while ordinary view continues"
        );

        let (bootstrap2, mut c_rx2) =
            connect_collector(&control_tx, 0, collector_addr(0), 16).await;
        assert_live_buffer_gauges(&metrics, collector_addr(0), 0, 0);
        complete_bootstrap(&control_tx, 0, bootstrap2.generation).await;
        let request = dump_rx.recv().await.unwrap();
        request
            .reply
            .send(crate::types::BmpDumpChunk {
                messages: vec![(
                    Bytes::from_static(&[0xE0; 23]),
                    UNIX_EPOCH + std::time::Duration::from_secs(1_600_000_000),
                    None,
                )],
                next: None,
            })
            .unwrap();
        event_tx
            .send(BmpEvent::LocRibRouteMonitoring {
                update_pdu: Bytes::from_static(&[0xDD; 23]),
                timestamp: UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_001),
                path_status: None,
            })
            .await
            .unwrap();
        assert_eq!(c_rx2.recv().await.unwrap()[48], 0xE0);
        assert_eq!(
            c_rx2.recv().await.unwrap()[48],
            0xDD,
            "reconnect heals suppression"
        );

        drop((event_tx, control_tx));
        handle.await.unwrap();
    }

    /// Production mutation: closing senders before queuing Peer Down, or
    /// emitting it for a generation without a bootstrap Peer Up, makes this
    /// test miss or spuriously receive the shutdown message.
    #[tokio::test]
    async fn shutdown_emits_loc_rib_peer_down_reason_6() {
        let (event_tx, event_rx) = mpsc::channel(16);
        let (control_tx, control_rx) = mpsc::channel(16);
        let (dump_tx, _dump_rx) = mpsc::channel(4);

        let mgr = BmpManager::new(
            event_rx,
            control_rx,
            vec![(collector_addr(0), loc_rib_filter(), BmpVersion::V3)],
            BgpMetrics::new(),
        )
        .with_loc_rib(loc_rib_config(), dump_tx);
        let handle = tokio::spawn(mgr.run());

        let (bootstrap, mut c_rx) = connect_collector(&control_tx, 0, collector_addr(0), 16).await;
        assert_eq!(bootstrap.messages[0][5], 3);
        complete_bootstrap(&control_tx, 0, bootstrap.generation).await;
        establish_peer(&event_tx, &mut [&mut c_rx]).await;
        event_tx
            .send(BmpEvent::StatsReport {
                peer_info: sample_peer_info(),
                adj_rib_in_routes: Some(9),
                rfc9972_adj_rib_in_pre: None,
                rfc9972_adj_rib_in_post_total: None,
                rfc9972_adj_rib_in_post: None,
                rfc9972_policy_rejects: None,
                rfc9972_rpki_adj_rib_in_post: None,
                adj_rib_out_post: None,
            })
            .await
            .unwrap();
        control_tx.send(BmpControlEvent::Shutdown).await.unwrap();
        handle.await.unwrap();

        assert_eq!(
            c_rx.recv().await.unwrap()[5],
            1,
            "accepted event drains first"
        );
        let msg = c_rx.recv().await.unwrap();
        assert_eq!(msg[5], 2, "PeerDown message type");
        assert_eq!(msg[6], 3, "peer type 3");
        assert_eq!(msg[48], 6, "reason 6: local system closed, TLV follows");
        assert_eq!(&msg[msg.len() - 6..], b"global");
        assert!(c_rx.recv().await.is_none(), "sender closes after Peer Down");

        drop(event_tx);
    }

    /// The client writes the finite bootstrap and then Termination after
    /// shutdown closes its generation. A bootstrap that already carries the
    /// Loc-RIB Peer Up therefore also needs the reason-6 Peer Down before the
    /// session ends.
    #[tokio::test]
    async fn shutdown_queues_loc_rib_peer_down_for_bootstrap_carrying_peer_up() {
        let (_event_tx, event_rx) = mpsc::channel(4);
        let (control_tx, control_rx) = mpsc::channel(16);
        let (dump_tx, _dump_rx) = mpsc::channel(4);
        let mgr = BmpManager::new(
            event_rx,
            control_rx,
            vec![(collector_addr(0), loc_rib_filter(), BmpVersion::V3)],
            BgpMetrics::new(),
        )
        .with_loc_rib(loc_rib_config(), dump_tx);
        let handle = tokio::spawn(mgr.run());

        let (bootstrap, mut collector_rx) =
            connect_collector(&control_tx, 0, collector_addr(0), 16).await;
        assert_eq!(bootstrap.messages.len(), 1);
        assert_eq!(
            bootstrap.messages[0][5], 3,
            "bootstrap carries Loc-RIB Peer Up"
        );
        assert_eq!(bootstrap.messages[0][6], 3, "Loc-RIB peer type");

        control_tx.send(BmpControlEvent::Shutdown).await.unwrap();
        handle.await.unwrap();

        let messages: Vec<Bytes> = std::iter::from_fn(|| collector_rx.try_recv().ok()).collect();
        assert!(
            messages
                .iter()
                .any(|message| message[5] == 2 && message[6] == 3 && message[48] == 6),
            "shutdown must queue Loc-RIB Peer Down reason 6 for a bootstrap that carried Peer Up; got {:?}",
            messages
                .iter()
                .map(|message| (message.get(5), message.get(6), message.get(48)))
                .collect::<Vec<_>>()
        );
    }

    /// Load-bearing proof: removing the await from dump cancellation queues
    /// Peer Down before the dump task's cancellation sentinel. That models a
    /// forwarder winning one last send after shutdown fencing.
    #[tokio::test]
    async fn shutdown_awaits_dump_cancellation_before_peer_down() {
        struct CancellationSentinel(mpsc::Sender<Bytes>);

        impl Drop for CancellationSentinel {
            fn drop(&mut self) {
                let _ = self.0.try_send(Bytes::from_static(b"dump-cancelled"));
            }
        }

        let (_event_tx, event_rx) = mpsc::channel(1);
        let (_control_tx, control_rx) = mpsc::channel(1);
        let (collector_tx, mut collector_rx) = mpsc::channel(16);
        let (dump_tx, _dump_rx) = mpsc::channel(1);
        let mut manager = BmpManager::new_connected_for_test(
            event_rx,
            control_rx,
            vec![(
                collector_addr(0),
                collector_tx.clone(),
                loc_rib_filter(),
                BmpVersion::V3,
            )],
            BgpMetrics::new(),
        )
        .with_loc_rib(loc_rib_config(), dump_tx);
        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(async move {
            let _sentinel = CancellationSentinel(collector_tx);
            started_tx.send(()).unwrap();
            std::future::pending::<()>().await;
        });
        started_rx.await.unwrap();
        manager.active_dumps.insert(
            0,
            ActiveDump {
                generation: 1,
                task,
                rows: SharedPostRows::default(),
            },
        );

        assert!(manager.handle_control(BmpControlEvent::Shutdown).await);
        assert_eq!(
            collector_rx.recv().await.unwrap(),
            Bytes::from_static(b"dump-cancelled"),
            "dump cancellation completes before Peer Down is queued"
        );
        assert_eq!(
            collector_rx.recv().await.unwrap()[5],
            2,
            "Loc-RIB Peer Down follows cancellation"
        );
    }

    /// Load-bearing proof: dropping an active dump task handle without
    /// aborting and awaiting it leaves both its RIB reply and collector sender
    /// alive after the manager exits on natural channel closure.
    #[tokio::test]
    async fn channel_close_cancels_active_dump_and_closes_generation() {
        let (event_tx, event_rx) = mpsc::channel(4);
        let (control_tx, control_rx) = mpsc::channel(4);
        let (dump_tx, mut dump_rx) = mpsc::channel(1);
        let manager = BmpManager::new(
            event_rx,
            control_rx,
            vec![(collector_addr(0), loc_rib_filter(), BmpVersion::V3)],
            BgpMetrics::new(),
        )
        .with_loc_rib(loc_rib_config(), dump_tx);
        let handle = tokio::spawn(manager.run());
        let (bootstrap, mut collector_rx) =
            connect_collector(&control_tx, 0, collector_addr(0), 8).await;
        complete_bootstrap(&control_tx, 0, bootstrap.generation).await;
        let request = dump_rx.recv().await.unwrap();

        drop(event_tx);
        drop(control_tx);
        handle.await.unwrap();

        assert!(
            request.reply.is_closed(),
            "manager exit left the dump reply receiver alive"
        );
        assert!(
            collector_rx.recv().await.is_none(),
            "detached dump retained the generation sender"
        );
    }

    /// Production mutation: restoring the `len < CAP` drop-newest branch
    /// leaves the generation connected and records one drop instead of all
    /// CAP+1 rows invalidated by the now-incomplete TCP session.
    #[tokio::test]
    async fn bootstrap_live_buffer_overflow_closes_generation_and_counts_all_rows() {
        let (_event_tx, event_rx) = mpsc::channel(1);
        let (_control_tx, control_rx) = mpsc::channel(1);
        let (dump_tx, _dump_rx) = mpsc::channel(1);
        let metrics = BgpMetrics::new();
        let mut manager = BmpManager::new(
            event_rx,
            control_rx,
            vec![(collector_addr(0), loc_rib_filter(), BmpVersion::V3)],
            metrics.clone(),
        )
        .with_loc_rib(loc_rib_config(), dump_tx);
        let (sender, mut receiver) = mpsc::channel(1);
        manager.collectors[0].generation.store(7, Ordering::SeqCst);
        manager.collectors[0].phase = CollectorPhase::BootstrapPending {
            generation: 7,
            sender,
            loc_rib_peer_up: true,
            loc_rib_buffer: vec![(0, Bytes::new()); LOC_RIB_DUMP_LIVE_BUFFER_CAP].into(),
            rib_in_post_buffer: HeldPost::new(),
            has_pre_table: false,
            started_at: std::time::SystemTime::now(),
        };
        assert_eq!(manager.collectors[0].phase.generation(), Some(7));
        assert!(!receiver.is_closed(), "CAP rows keep the generation live");

        manager
            .handle_event(&BmpEvent::LocRibStats { per_family: vec![] })
            .await;

        assert!(matches!(
            manager.collectors[0].phase,
            CollectorPhase::Disconnected
        ));
        assert!(receiver.recv().await.is_none(), "CAP+1 closes the sender");
        assert_eq!(
            metric_value_with_labels(
                &metrics,
                "bmp_collector_drops_total",
                &[
                    ("collector", &collector_addr(0).to_string()),
                    ("phase", "loc_rib_dump"),
                    ("reason", "live_buffer_full"),
                ],
            ),
            (LOC_RIB_DUMP_LIVE_BUFFER_CAP + 1) as u64
        );
        assert_live_buffer_gauges(&metrics, collector_addr(0), 0, 8193);
        assert_eq!(LOC_RIB_DUMP_LIVE_BUFFER_CAP, 8192);
    }

    /// Production mutations: awaiting one task before fencing collector 1
    /// makes the first sentinel report false; omitting abort-or-await leaves a
    /// sentinel/reply live; fencing all collectors closes the unaffected third.
    #[expect(
        clippy::too_many_lines,
        reason = "one fixture proves fencing, cancellation, accounting, and isolation"
    )]
    #[tokio::test]
    async fn active_dump_overflow_fences_all_then_awaits_with_isolation() {
        struct FenceSentinel {
            other: Arc<AtomicU64>,
            result: Option<tokio::sync::oneshot::Sender<bool>>,
        }
        impl Drop for FenceSentinel {
            fn drop(&mut self) {
                let _ = self
                    .result
                    .take()
                    .unwrap()
                    .send(self.other.load(Ordering::SeqCst) != 9);
            }
        }

        let (_event_tx, event_rx) = mpsc::channel(1);
        let (_control_tx, control_rx) = mpsc::channel(1);
        let (dump_tx, _dump_rx) = mpsc::channel(1);
        let metrics = BgpMetrics::new();
        let mut manager = BmpManager::new(
            event_rx,
            control_rx,
            (0..3)
                .map(|id| (collector_addr(id), loc_rib_filter(), BmpVersion::V3))
                .collect(),
            metrics.clone(),
        )
        .with_loc_rib(loc_rib_config(), dump_tx);
        let mut receivers = Vec::new();
        let mut task_senders = Vec::new();
        for collector in &mut manager.collectors {
            let (sender, receiver) = mpsc::channel(1);
            task_senders.push(sender.clone());
            collector.generation.store(9, Ordering::SeqCst);
            collector.phase = CollectorPhase::Active {
                generation: 9,
                sender,
                loc_rib_peer_up: true,
            };
            receivers.push(receiver);
        }
        let other = Arc::clone(&manager.collectors[1].generation);
        let (fenced_tx, fenced_rx) = tokio::sync::oneshot::channel();
        let held0 = task_senders.remove(0);
        let task0 = tokio::spawn(async move {
            let _held = held0;
            let _sentinel = FenceSentinel {
                other,
                result: Some(fenced_tx),
            };
            std::future::pending::<()>().await;
        });
        let (reply_tx, reply_rx) = tokio::sync::oneshot::channel::<()>();
        let held1 = task_senders.remove(0);
        let task1 = tokio::spawn(async move {
            let _held = held1;
            let _ = reply_rx.await;
        });
        tokio::task::yield_now().await;
        manager.active_dumps.insert(
            0,
            ActiveDump {
                generation: 9,
                task: task0,
                rows: held_rows(Bytes::new(), LOC_RIB_DUMP_LIVE_BUFFER_CAP),
            },
        );
        manager.active_dumps.insert(
            1,
            ActiveDump {
                generation: 9,
                task: task1,
                rows: held_rows(Bytes::new(), LOC_RIB_DUMP_LIVE_BUFFER_CAP),
            },
        );

        tokio::time::timeout(
            std::time::Duration::from_secs(1),
            manager.handle_event(&BmpEvent::LocRibStats { per_family: vec![] }),
        )
        .await
        .expect("overflow handler did not abort and await every dump");

        assert!(
            tokio::time::timeout(std::time::Duration::from_secs(1), fenced_rx)
                .await
                .expect("cancellation sentinel was not dropped")
                .unwrap(),
            "all generations fence before await"
        );
        assert!(reply_tx.is_closed(), "dump reply closed before resume");
        assert!(!manager.active_dumps.contains_key(&0));
        assert!(!manager.active_dumps.contains_key(&1));
        assert!(matches!(
            manager.collectors[0].phase,
            CollectorPhase::Disconnected
        ));
        assert!(matches!(
            manager.collectors[1].phase,
            CollectorPhase::Disconnected
        ));
        assert_eq!(manager.collectors[2].phase.generation(), Some(9));
        for receiver in &mut receivers[..2] {
            assert!(
                tokio::time::timeout(std::time::Duration::from_secs(1), receiver.recv())
                    .await
                    .expect("affected generation sender remained live")
                    .is_none()
            );
        }
        assert_eq!(
            tokio::time::timeout(std::time::Duration::from_secs(1), receivers[2].recv())
                .await
                .expect("unaffected collector stopped receiving")
                .unwrap()[5],
            1,
            "third stays live"
        );
        for id in 0..2 {
            assert_eq!(
                metric_value_with_labels(
                    &metrics,
                    "bmp_collector_drops_total",
                    &[
                        ("collector", &collector_addr(id).to_string()),
                        ("reason", "live_buffer_full"),
                    ],
                ),
                (LOC_RIB_DUMP_LIVE_BUFFER_CAP + 1) as u64
            );
        }
    }

    /// Production mutation: omitting the `ActiveDump` generation comparison
    /// lets an overflow left by generation 4 fence its generation 5 replacement.
    #[tokio::test]
    async fn stale_active_dump_overflow_cannot_fence_replacement() {
        let (_event_tx, event_rx) = mpsc::channel(1);
        let (_control_tx, control_rx) = mpsc::channel(1);
        let (dump_tx, _dump_rx) = mpsc::channel(1);
        let mut manager = BmpManager::new(
            event_rx,
            control_rx,
            vec![(collector_addr(0), loc_rib_filter(), BmpVersion::V3)],
            BgpMetrics::new(),
        )
        .with_loc_rib(loc_rib_config(), dump_tx);
        let (sender, mut receiver) = mpsc::channel(1);
        manager.collectors[0].generation.store(5, Ordering::SeqCst);
        manager.collectors[0].phase = CollectorPhase::Active {
            generation: 5,
            sender,
            loc_rib_peer_up: true,
        };
        manager.active_dumps.insert(
            0,
            ActiveDump {
                generation: 4,
                task: tokio::spawn(std::future::pending()),
                rows: held_rows(Bytes::new(), LOC_RIB_DUMP_LIVE_BUFFER_CAP),
            },
        );

        manager
            .handle_event(&BmpEvent::LocRibStats { per_family: vec![] })
            .await;

        assert_eq!(manager.collectors[0].phase.generation(), Some(5));
        assert!(!receiver.is_closed(), "replacement remains connected");
        assert!(
            !manager.active_dumps.contains_key(&0),
            "stale dump is reaped"
        );
        assert_eq!(
            receiver.recv().await.unwrap()[0],
            3,
            "live row falls through"
        );
    }

    /// Load-bearing proof that the post-dump flush awaits collector-channel
    /// capacity: the held-back buffer exceeds the channel and churn keeps
    /// arriving while nothing drains, so a `try_send` flush cannot deliver.
    /// Every message must arrive, held-back before churn, with zero drops.
    #[tokio::test]
    async fn post_dump_flush_with_concurrent_churn_delivers_everything() {
        const HELD: usize = 64;
        const CHURN: usize = 64;
        // Far smaller than HELD so the flush burst can never fit at once.
        const CHANNEL: usize = 8;

        let (event_tx, event_rx) = mpsc::channel(CHURN);
        let (control_tx, control_rx) = mpsc::channel(1);
        let (dump_tx, _dump_rx) = mpsc::channel(1);
        let (collector_tx, mut collector_rx) = mpsc::channel::<Bytes>(CHANNEL);
        let metrics = BgpMetrics::new();
        let addr = collector_addr(0);
        let mut manager = BmpManager::new_connected_for_test(
            event_rx,
            control_rx,
            vec![(addr, collector_tx, loc_rib_filter(), BmpVersion::V3)],
            metrics.clone(),
        )
        .with_loc_rib(loc_rib_config(), dump_tx);
        manager.active_dumps.insert(
            0,
            ActiveDump {
                generation: 1,
                task: tokio::spawn(async {}),
                rows: held_rows(Bytes::from_static(b"held"), HELD),
            },
        );
        let done_tx = manager.dump_done_tx.clone();
        let handle = tokio::spawn(manager.run());

        done_tx
            .send(DumpDone {
                collector_id: 0,
                generation: 1,
                outcome: DumpOutcome::Complete,
            })
            .await
            .unwrap();
        // Concurrent churn: accepted by the manager while the flush is
        // still blocked on the full channel (nothing drains yet).
        for _ in 0..CHURN {
            event_tx
                .send(BmpEvent::LocRibStats { per_family: vec![] })
                .await
                .unwrap();
        }
        wait_until_received(&event_tx, CHURN).await;

        let drops = |phase: &str| {
            metric_value_with_labels(
                &metrics,
                "bmp_collector_drops_total",
                &[("collector", &addr.to_string()), ("phase", phase)],
            )
        };
        let total = HELD + CHURN;
        let mut held_seen = 0_usize;
        let mut churn_seen = 0_usize;
        for _ in 0..total {
            let Ok(Some(msg)) =
                tokio::time::timeout(std::time::Duration::from_secs(10), collector_rx.recv()).await
            else {
                panic!(
                    "delivery stalled after {} of {total} messages \
                     (drops: loc_rib_dump={}, fan_out={})",
                    held_seen + churn_seen,
                    drops("loc_rib_dump"),
                    drops("fan_out"),
                )
            };
            if msg == Bytes::from_static(b"held") {
                assert_eq!(churn_seen, 0, "held-back message delivered after churn");
                held_seen += 1;
            } else {
                churn_seen += 1;
            }
        }
        assert_eq!(held_seen, HELD);
        assert_eq!(churn_seen, CHURN);
        assert_eq!(drops("loc_rib_dump"), 0);
        assert_eq!(drops("fan_out"), 0);

        drop(event_tx);
        drop(control_tx);
        handle.await.unwrap();
    }

    #[tokio::test]
    async fn manager_exits_on_explicit_shutdown() {
        let (event_tx, event_rx) = mpsc::channel(16);
        let (control_tx, control_rx) = mpsc::channel(16);
        let (c_tx, _c_rx) = mpsc::channel(16);

        let mgr = BmpManager::new_connected_for_test(
            event_rx,
            control_rx,
            vec![(
                collector_addr(0),
                c_tx,
                BmpMonitorFilter::default(),
                BmpVersion::V3,
            )],
            BgpMetrics::new(),
        );
        let mut handle = tokio::spawn(mgr.run());

        control_tx.send(BmpControlEvent::Shutdown).await.unwrap();

        tokio::time::timeout(std::time::Duration::from_secs(1), &mut handle)
            .await
            .expect("BMP manager did not exit after explicit shutdown")
            .unwrap();

        // Keep sender alive until after manager exits to prove explicit
        // shutdown does not depend on event channel closure.
        drop(event_tx);
    }

    async fn establish_peer(
        event_tx: &mpsc::Sender<BmpEvent>,
        receivers: &mut [&mut mpsc::Receiver<Bytes>],
    ) {
        send_peer_up(event_tx, sample_peer_info()).await;
        for rx in receivers {
            assert_eq!(rx.recv().await.unwrap()[5], 3);
        }
    }

    async fn send_peer_up(event_tx: &mpsc::Sender<BmpEvent>, peer_info: BmpPeerInfo) {
        event_tx.send(peer_up_event(peer_info)).await.unwrap();
    }

    pub(super) fn peer_up_event(peer_info: BmpPeerInfo) -> BmpEvent {
        let local_addr = if peer_info.is_ipv6 {
            "2001:db8::1".parse().unwrap()
        } else {
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))
        };
        BmpEvent::PeerUp {
            epoch: Arc::default(),
            connection_id: 1,
            peer_info,
            local_open: Bytes::from_static(&[0xFF; 29]),
            remote_open: Bytes::from_static(&[0xFE; 29]),
            local_addr,
            local_port: 179,
            remote_port: 54321,
        }
    }

    /// Compatibility pin: the Peer Up bootstrap and live stream for ordinary
    /// (one neighbor per address) peers stay byte-identical to main's output
    /// from before the caches were keyed by neighbor identity, for both BMP
    /// versions. Regenerate with `BLESS=1` only for an intended format change.
    #[tokio::test]
    async fn ordinary_peer_stream_bytes_are_unchanged() {
        fn info(addr: &str, asn: u32) -> BmpPeerInfo {
            let peer_addr: IpAddr = addr.parse().unwrap();
            BmpPeerInfo {
                peer_addr,
                neighbor: u64::from(asn),
                peer_asn: asn,
                peer_bgp_id: Ipv4Addr::new(10, 9, 0, u8::try_from(asn % 200).unwrap()),
                is_ipv6: peer_addr.is_ipv6(),
                ..sample_peer_info()
            }
        }
        let (event_tx, event_rx) = mpsc::channel(16);
        let (control_tx, control_rx) = mpsc::channel(16);
        let mgr = BmpManager::new(
            event_rx,
            control_rx,
            vec![
                (
                    collector_addr(0),
                    BmpMonitorFilter::default(),
                    BmpVersion::V3,
                ),
                (
                    collector_addr(1),
                    BmpMonitorFilter::default(),
                    BmpVersion::V4,
                ),
            ],
            BgpMetrics::new(),
        );
        let handle = tokio::spawn(mgr.run());
        let (a, b, v6) = (
            info("10.0.0.2", 65002),
            info("10.0.0.3", 65003),
            info("2001:db8::2", 65006),
        );
        for peer_info in [&b, &v6, &a] {
            send_peer_up(&event_tx, peer_info.clone()).await;
        }
        wait_until_received(&event_tx, 16).await;
        let mut out = Vec::new();
        let mut record = |message: &Bytes| {
            out.extend_from_slice(&u32::try_from(message.len()).unwrap().to_be_bytes());
            out.extend_from_slice(message);
        };
        let mut live = Vec::new();
        for (id, port) in [(0, 0), (1, 1)] {
            let (bootstrap, rx) =
                connect_collector(&control_tx, id, collector_addr(port), 16).await;
            bootstrap.messages.iter().for_each(&mut record);
            complete_bootstrap(&control_tx, id, bootstrap.generation).await;
            live.push(rx);
        }
        event_tx
            .send(BmpEvent::RouteMonitoring {
                peer_info: a.clone(),
                update_pdu: Bytes::from_static(&[0xAA; 23]),
            })
            .await
            .unwrap();
        event_tx
            .send(BmpEvent::StatsReport {
                peer_info: b.clone(),
                adj_rib_in_routes: Some(42),
                rfc9972_adj_rib_in_pre: None,
                rfc9972_adj_rib_in_post_total: Some(40),
                rfc9972_adj_rib_in_post: Some(vec![(1, 1, 40)]),
                rfc9972_policy_rejects: None,
                rfc9972_rpki_adj_rib_in_post: None,
                adj_rib_out_post: Some(vec![(1, 1, 7)]),
            })
            .await
            .unwrap();
        event_tx
            .send(BmpEvent::PeerDown {
                peer_info: a,
                reason: PeerDownReason::RemoteNoNotification,
            })
            .await
            .unwrap();
        for rx in &mut live {
            for _ in 0..3 {
                record(&rx.recv().await.unwrap());
            }
        }
        // The cache now holds `b` and `v6` only, replayed in address order.
        let (bootstrap, _rx) = connect_collector(&control_tx, 0, collector_addr(0), 16).await;
        assert_eq!(bootstrap.messages.len(), 2);
        bootstrap.messages.iter().for_each(&mut record);

        let fixture = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/ordinary_peer_stream.bin"
        );
        if std::env::var_os("BLESS").is_some() {
            std::fs::create_dir_all(std::path::Path::new(fixture).parent().unwrap()).unwrap();
            std::fs::write(fixture, &out).unwrap();
        }
        assert_eq!(out, std::fs::read(fixture).unwrap());

        drop(live);
        control_tx.send(BmpControlEvent::Shutdown).await.unwrap();
        handle.await.unwrap();
    }

    #[test]
    fn dump_failure_dropped_counts_flushed_messages() {
        assert_eq!(DumpFailure::FlushTimeout(5).dropped(), 5);
        assert_eq!(DumpFailure::FlushClosed(7).dropped(), 7);
        assert_eq!(DumpFailure::RequestTimeout.dropped(), 1);
        assert_eq!(DumpFailure::ChannelClosed.dropped(), 1);
    }

    #[test]
    fn collector_phase_loc_rib_peer_up_tracks_phase_flag() {
        let (sender, _receiver) = mpsc::channel(1);
        assert!(!CollectorPhase::Disconnected.loc_rib_peer_up());
        assert!(
            CollectorPhase::Active {
                generation: 1,
                sender: sender.clone(),
                loc_rib_peer_up: true,
            }
            .loc_rib_peer_up()
        );
        assert!(
            !CollectorPhase::Active {
                generation: 1,
                sender: sender.clone(),
                loc_rib_peer_up: false,
            }
            .loc_rib_peer_up()
        );
        assert!(
            CollectorPhase::BootstrapPending {
                generation: 1,
                sender,
                loc_rib_peer_up: true,
                loc_rib_buffer: HeldPost::new(),
                rib_in_post_buffer: HeldPost::new(),
                has_pre_table: false,
                started_at: std::time::SystemTime::now(),
            }
            .loc_rib_peer_up()
        );
    }

    #[tokio::test]
    async fn manager_keeps_serving_events_after_control_channel_closes() {
        let (event_tx, event_rx) = mpsc::channel(8);
        let (control_tx, control_rx) = mpsc::channel(8);
        let (c_tx, mut c_rx) = mpsc::channel(8);
        let mgr = BmpManager::new_connected_for_test(
            event_rx,
            control_rx,
            vec![(
                collector_addr(0),
                c_tx,
                BmpMonitorFilter::default(),
                BmpVersion::V3,
            )],
            BgpMetrics::new(),
        );
        let handle = tokio::spawn(mgr.run());
        drop(control_tx);
        tokio::task::yield_now().await;
        assert!(
            !handle.is_finished(),
            "manager exited while the event lane was still open"
        );
        event_tx
            .send(peer_up_event(sample_peer_info()))
            .await
            .unwrap();
        let msg = tokio::time::timeout(std::time::Duration::from_secs(2), c_rx.recv())
            .await
            .expect("event was not served after control closed")
            .unwrap();
        assert_eq!(msg[5], 3);
        drop(event_tx);
        handle.await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn cancel_dump_removes_and_aborts_the_active_dump() {
        let (_event_tx, event_rx) = mpsc::channel(1);
        let (_control_tx, control_rx) = mpsc::channel(1);
        let (c_tx, _c_rx) = mpsc::channel(1);
        let mut mgr = BmpManager::new_connected_for_test(
            event_rx,
            control_rx,
            vec![(
                collector_addr(0),
                c_tx,
                BmpMonitorFilter::default(),
                BmpVersion::V3,
            )],
            BgpMetrics::new(),
        );
        let (ended_tx, ended_rx) = tokio::sync::oneshot::channel::<()>();
        let task = tokio::spawn(async move {
            let _ended = ended_tx;
            std::future::pending::<()>().await;
        });
        mgr.active_dumps.insert(
            0,
            ActiveDump {
                generation: 1,
                task,
                rows: SharedPostRows::default(),
            },
        );
        mgr.cancel_dump(0);
        assert!(mgr.active_dumps.is_empty());
        tokio::time::timeout(std::time::Duration::from_secs(1), async {
            let _ = ended_rx.await;
        })
        .await
        .expect("canceled dump task did not stop");
    }

    #[test]
    fn collector_disconnect_validates_address_and_generation() {
        let (_event_tx, event_rx) = mpsc::channel(1);
        let (_control_tx, control_rx) = mpsc::channel(1);
        let (c_tx, _c_rx) = mpsc::channel(1);
        let mut mgr = BmpManager::new_connected_for_test(
            event_rx,
            control_rx,
            vec![(
                collector_addr(0),
                c_tx,
                BmpMonitorFilter::default(),
                BmpVersion::V3,
            )],
            BgpMetrics::new(),
        );
        mgr.handle_collector_disconnected(0, collector_addr(1), 1);
        assert_eq!(mgr.collectors[0].phase.generation(), Some(1));
        mgr.handle_collector_disconnected(0, collector_addr(0), 2);
        assert_eq!(mgr.collectors[0].phase.generation(), Some(1));
        mgr.handle_collector_disconnected(0, collector_addr(0), 1);
        assert!(matches!(
            mgr.collectors[0].phase,
            CollectorPhase::Disconnected
        ));
        assert_eq!(mgr.collectors[0].generation.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn stale_dump_done_does_not_remove_a_newer_dump() {
        let (_event_tx, event_rx) = mpsc::channel(1);
        let (_control_tx, control_rx) = mpsc::channel(1);
        let (c_tx, _c_rx) = mpsc::channel(1);
        let mut mgr = BmpManager::new_connected_for_test(
            event_rx,
            control_rx,
            vec![(
                collector_addr(0),
                c_tx,
                BmpMonitorFilter::default(),
                BmpVersion::V3,
            )],
            BgpMetrics::new(),
        );
        let task = tokio::spawn(std::future::pending::<()>());
        mgr.active_dumps.insert(
            0,
            ActiveDump {
                generation: 2,
                task,
                rows: SharedPostRows::default(),
            },
        );
        mgr.handle_dump_done(&DumpDone {
            collector_id: 0,
            generation: 1,
            outcome: DumpOutcome::Complete,
        });
        assert!(mgr.active_dumps.contains_key(&0));
    }

    #[tokio::test]
    async fn start_loc_rib_dump_skips_collectors_without_loc_rib_filter() {
        let (_event_tx, event_rx) = mpsc::channel(1);
        let (_control_tx, control_rx) = mpsc::channel(1);
        let (c_tx, _c_rx) = mpsc::channel(1);
        let mut mgr = BmpManager::new_connected_for_test(
            event_rx,
            control_rx,
            vec![(
                collector_addr(0),
                c_tx,
                BmpMonitorFilter::default(),
                BmpVersion::V3,
            )],
            BgpMetrics::new(),
        );
        mgr.loc_rib = Some(loc_rib_config());
        let (dump_tx, _dump_rx) = mpsc::channel(1);
        mgr.dump_tx = Some(dump_tx);
        mgr.start_loc_rib_dump(0, 1, HeldPost::new(), std::time::SystemTime::now());
        assert!(mgr.active_dumps.is_empty());
    }

    #[tokio::test]
    async fn start_loc_rib_dump_skips_a_stale_generation() {
        let (_event_tx, event_rx) = mpsc::channel(1);
        let (_control_tx, control_rx) = mpsc::channel(1);
        let (c_tx, _c_rx) = mpsc::channel(1);
        let mut mgr = BmpManager::new_connected_for_test(
            event_rx,
            control_rx,
            vec![(collector_addr(0), c_tx, loc_rib_filter(), BmpVersion::V3)],
            BgpMetrics::new(),
        );
        mgr.loc_rib = Some(loc_rib_config());
        let (dump_tx, _dump_rx) = mpsc::channel(1);
        mgr.dump_tx = Some(dump_tx);
        mgr.start_loc_rib_dump(0, 999, HeldPost::new(), std::time::SystemTime::now());
        assert!(mgr.active_dumps.is_empty());
    }

    #[test]
    fn forwarder_superseded_tracks_generation_bumps() {
        let (dump_tx, _dump_rx) = mpsc::channel(1);
        let (collector_tx, _collector_rx) = mpsc::channel(1);
        let dump = dump_forwarder(dump_tx, collector_tx.clone());
        assert!(!dump.superseded());
        dump.generation.fetch_add(1, Ordering::SeqCst);
        assert!(dump.superseded());

        let flush = FlushForwarder {
            collector_tx,
            generation: Arc::new(AtomicU64::new(1)),
            dump_generation: 1,
            depth: None,
        };
        assert!(!flush.superseded());
        flush.generation.fetch_add(1, Ordering::SeqCst);
        assert!(flush.superseded());
    }

    #[tokio::test]
    async fn flush_leaves_messages_remaining_after_partial_flush_to_the_manager() {
        let (collector_tx, mut collector_rx) = mpsc::channel(1);
        let (done_tx, mut done_rx) = mpsc::channel(1);
        let forwarder = FlushForwarder {
            collector_tx,
            generation: Arc::new(AtomicU64::new(1)),
            dump_generation: 1,
            depth: None,
        };
        let rows =
            shared_rows([(0, Bytes::from_static(b"a")), (0, Bytes::from_static(b"b"))].into());
        let handle = tokio::spawn(flush_held_post(forwarder, Arc::clone(&rows), done_tx, 0));
        assert_eq!(collector_rx.recv().await.unwrap(), Bytes::from_static(b"a"));
        drop(collector_rx);
        let done = tokio::time::timeout(std::time::Duration::from_secs(2), done_rx.recv())
            .await
            .expect("flush completion was not reported")
            .unwrap();
        let DumpOutcome::Failed(failure) = done.outcome else {
            panic!("expected flush failure");
        };
        assert_eq!(failure.dropped(), 0);
        assert_eq!(lock_rows(&rows).live.len(), 1);
        handle.await.unwrap();
    }

    #[test]
    fn buffer_post_message_overflows_only_past_capacity() {
        let mut buffer = HeldPost::new();
        for _ in 0..LOC_RIB_DUMP_LIVE_BUFFER_CAP {
            assert!(!buffer_post_message(&mut buffer, 0, Bytes::new()));
        }
        assert!(buffer_post_message(&mut buffer, 0, Bytes::new()));
    }

    #[tokio::test]
    async fn out_of_range_control_and_disconnect_requests_leave_manager_state() {
        let (_event_tx, event_rx) = mpsc::channel(1);
        let (_control_tx, control_rx) = mpsc::channel(1);
        let (c_tx, _c_rx) = mpsc::channel(4);
        let mut manager = BmpManager::new_connected_for_test(
            event_rx,
            control_rx,
            vec![(collector_addr(0), c_tx, loc_rib_filter(), BmpVersion::V3)],
            BgpMetrics::new(),
        );

        let (sender, receiver) = mpsc::channel(1);
        let (bootstrap_tx, bootstrap_rx) = tokio::sync::oneshot::channel();
        assert!(
            !manager
                .handle_control(BmpControlEvent::CollectorConnected {
                    collector_id: 5,
                    collector_addr: collector_addr(5),
                    sender,
                    bootstrap: bootstrap_tx,
                })
                .await
        );
        assert!(bootstrap_rx.await.is_err());
        assert!(receiver.is_closed());

        manager.handle_collector_disconnected(5, collector_addr(5), 1);
        manager.handle_bootstrap_complete(5, 99);
        manager.disconnect_current(0, 99);
        assert_eq!(manager.collectors[0].phase.generation(), Some(1));
        assert!(manager.fence_collector_generations_now([(5, 1)]).is_empty());
        assert_eq!(manager.collectors[0].phase.generation(), Some(1));

        manager.loc_rib = Some(loc_rib_config());
        manager.dump_tx = None;
        manager.start_loc_rib_dump(0, 1, HeldPost::new(), std::time::SystemTime::now());
        assert!(manager.active_dumps.is_empty());
        let (dump_tx, _dump_rx) = mpsc::channel(1);
        manager.dump_tx = Some(dump_tx);
        manager.start_loc_rib_dump(5, 1, HeldPost::new(), std::time::SystemTime::now());
        assert!(manager.active_dumps.is_empty());
    }

    #[tokio::test]
    async fn connected_collector_with_dropped_bootstrap_receiver_disconnects() {
        let (_event_tx, event_rx) = mpsc::channel(1);
        let (_control_tx, control_rx) = mpsc::channel(1);
        let mut manager = BmpManager::new(
            event_rx,
            control_rx,
            vec![(
                collector_addr(0),
                BmpMonitorFilter::default(),
                BmpVersion::V3,
            )],
            BgpMetrics::new(),
        );
        let (sender, mut receiver) = mpsc::channel(1);
        let (bootstrap_tx, bootstrap_rx) = tokio::sync::oneshot::channel();
        drop(bootstrap_rx);
        assert!(
            !manager
                .handle_control(BmpControlEvent::CollectorConnected {
                    collector_id: 0,
                    collector_addr: collector_addr(0),
                    sender,
                    bootstrap: bootstrap_tx,
                })
                .await
        );
        assert!(matches!(
            manager.collectors[0].phase,
            CollectorPhase::Disconnected
        ));
        assert_eq!(manager.collectors[0].generation.load(Ordering::SeqCst), 2);
        assert!(receiver.recv().await.is_none());
    }

    #[tokio::test]
    async fn stream_loc_rib_dump_superseded_mid_chunk_sends_nothing() {
        let (dump_tx, mut dump_rx) = mpsc::channel(1);
        let (collector_tx, mut collector_rx) = mpsc::channel(1);
        let forwarder = dump_forwarder(dump_tx, collector_tx);
        let generation = Arc::clone(&forwarder.generation);
        let task = tokio::spawn(stream_loc_rib_dump(forwarder));
        let request = dump_rx.recv().await.unwrap();
        generation.fetch_add(1, Ordering::SeqCst);
        request
            .reply
            .send(crate::types::BmpDumpChunk {
                messages: vec![(Bytes::from_static(&[0xAA; 23]), UNIX_EPOCH, None)],
                next: None,
            })
            .unwrap();
        assert_eq!(task.await.unwrap(), None);
        assert!(collector_rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn flush_superseded_before_send_reports_nothing() {
        let (collector_tx, mut collector_rx) = mpsc::channel(1);
        let (done_tx, mut done_rx) = mpsc::channel(1);
        let forwarder = FlushForwarder {
            collector_tx,
            generation: Arc::new(AtomicU64::new(2)),
            dump_generation: 1,
            depth: None,
        };
        let task = tokio::spawn(flush_held_post(
            forwarder,
            held_rows(Bytes::from_static(b"held"), 1),
            done_tx,
            0,
        ));
        task.await.unwrap();
        assert!(collector_rx.try_recv().is_err());
        assert!(done_rx.try_recv().is_err());
    }

    fn post_filter() -> BmpMonitorFilter {
        BmpMonitorFilter {
            rib_in_pre: false,
            rib_in_post: true,
            rib_out_post: false,
            loc_rib: false,
        }
    }

    fn post_request_neighbor(request: &BmpPostDumpRequest) -> u64 {
        request.neighbors[0]
    }

    #[tokio::test]
    async fn post_collector_connect_dump_sends_table_rows_before_live_changes() {
        let (event_tx, event_rx) = mpsc::channel(16);
        let (control_tx, control_rx) = mpsc::channel(16);
        let (post_dump_tx, mut post_dump_rx) = mpsc::channel(4);
        let mgr = BmpManager::new(
            event_rx,
            control_rx,
            vec![(collector_addr(0), post_filter(), BmpVersion::V3)],
            BgpMetrics::new(),
        )
        .with_rib_in_post(post_dump_tx);
        let handle = tokio::spawn(mgr.run());
        send_peer_up(&event_tx, sample_peer_info()).await;
        wait_until_received(&event_tx, 16).await;

        let (bootstrap, mut c_rx) = connect_collector(&control_tx, 0, collector_addr(0), 32).await;
        assert_eq!(bootstrap.messages.len(), 1);
        assert_eq!(bootstrap.messages[0][5], 3, "cached Peer Up in bootstrap");
        assert_eq!(bootstrap.messages[0][6 + 1] & 0x40, 0, "Peer Up keeps L=0");
        complete_bootstrap(&control_tx, 0, bootstrap.generation).await;
        let request = post_dump_rx.recv().await.unwrap();
        assert_eq!(request.neighbors.as_ref(), &[sample_peer_info().neighbor]);

        let timestamp = UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_001);
        event_tx
            .send(BmpEvent::RibInPostRouteMonitoring {
                neighbor: sample_peer_info().neighbor,
                connection_id: 1,
                update_pdu: Bytes::from_static(&[0xCC; 23]),
                timestamp,
            })
            .await
            .unwrap();
        wait_until_received(&event_tx, 16).await;
        assert!(
            c_rx.try_recv().is_err(),
            "live post-policy RM must be held behind the table dump"
        );
        request
            .reply
            .send(crate::types::BmpPostDumpChunk {
                messages: vec![crate::types::BmpPostDumpMessage {
                    end_of_rib: false,
                    neighbor: sample_peer_info().neighbor,
                    update_pdu: Bytes::from_static(&[0xBB; 23]),
                    timestamp,
                }],
                next: None,
                retry: false,
            })
            .unwrap();
        let dump_row = tokio::time::timeout(std::time::Duration::from_secs(2), c_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(dump_row[5], 0);
        assert_eq!(dump_row[6 + 1] & 0x40, 0x40, "L flag on table row");
        assert_eq!(dump_row[6 + 1] & 0x10, 0, "O flag clear on Adj-RIB-In");
        assert_eq!(&dump_row[dump_row.len() - 23..], &[0xBB; 23]);
        let live_row = tokio::time::timeout(std::time::Duration::from_secs(2), c_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&live_row[live_row.len() - 23..], &[0xCC; 23]);
        assert_eq!(live_row[6 + 1] & 0x40, 0x40);

        // Once the dump is complete, live output is immediate again.
        event_tx
            .send(BmpEvent::RibInPostRouteMonitoring {
                neighbor: sample_peer_info().neighbor,
                connection_id: 1,
                update_pdu: Bytes::from_static(&[0xDD; 23]),
                timestamp,
            })
            .await
            .unwrap();
        let live = tokio::time::timeout(std::time::Duration::from_secs(2), c_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&live[live.len() - 23..], &[0xDD; 23]);
        drop((event_tx, control_tx));
        handle.await.unwrap();
    }

    #[tokio::test]
    async fn post_peer_up_dumps_single_neighbor_and_peer_down_ends_view() {
        let (event_tx, event_rx) = mpsc::channel(16);
        let (control_tx, control_rx) = mpsc::channel(16);
        let (post_dump_tx, mut post_dump_rx) = mpsc::channel(4);
        let mgr = BmpManager::new(
            event_rx,
            control_rx,
            vec![(collector_addr(0), post_filter(), BmpVersion::V3)],
            BgpMetrics::new(),
        )
        .with_rib_in_post(post_dump_tx);
        let handle = tokio::spawn(mgr.run());
        let (bootstrap, mut c_rx) = connect_collector(&control_tx, 0, collector_addr(0), 32).await;
        complete_bootstrap(&control_tx, 0, bootstrap.generation).await;
        assert!(
            post_dump_rx.try_recv().is_err(),
            "no table for a collector connected before any Peer Up"
        );

        let peer = sample_peer_info();
        send_peer_up(&event_tx, peer.clone()).await;
        let request = tokio::time::timeout(std::time::Duration::from_secs(2), post_dump_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            request.neighbors.as_ref(),
            &[post_request_neighbor(&request)]
        );
        assert_eq!(post_request_neighbor(&request), peer.neighbor);
        let timestamp = UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_002);
        request
            .reply
            .send(crate::types::BmpPostDumpChunk {
                messages: vec![crate::types::BmpPostDumpMessage {
                    end_of_rib: false,
                    neighbor: peer.neighbor,
                    update_pdu: Bytes::from_static(&[0xAA; 23]),
                    timestamp,
                }],
                next: None,
                retry: false,
            })
            .unwrap();
        let peer_up = c_rx.recv().await.unwrap();
        assert_eq!(peer_up[5], 3, "Peer Up precedes the table");
        let row = c_rx.recv().await.unwrap();
        assert_eq!(row[5], 0);
        assert_eq!(&row[row.len() - 23..], &[0xAA; 23]);

        event_tx
            .send(BmpEvent::PeerDown {
                peer_info: peer.clone(),
                reason: crate::PeerDownReason::LocalNoNotification(0),
            })
            .await
            .unwrap();
        let down = c_rx.recv().await.unwrap();
        assert_eq!(down[5], 2, "Peer Down once");
        assert_eq!(down[6 + 1] & 0x40, 0, "Peer Down keeps L=0");
        event_tx
            .send(BmpEvent::RibInPostRouteMonitoring {
                neighbor: peer.neighbor,
                connection_id: 1,
                update_pdu: Bytes::from_static(&[0xEE; 23]),
                timestamp,
            })
            .await
            .unwrap();
        wait_until_received(&event_tx, 16).await;
        assert!(
            c_rx.try_recv().is_err(),
            "post-policy RM after Peer Down must not be sent"
        );
        drop((event_tx, control_tx));
        handle.await.unwrap();
    }

    #[tokio::test]
    async fn post_dump_failure_closes_collector_generation() {
        let (event_tx, event_rx) = mpsc::channel(16);
        let (control_tx, control_rx) = mpsc::channel(16);
        let (post_dump_tx, mut post_dump_rx) = mpsc::channel(4);
        let mgr = BmpManager::new(
            event_rx,
            control_rx,
            vec![(collector_addr(0), post_filter(), BmpVersion::V3)],
            BgpMetrics::new(),
        )
        .with_rib_in_post(post_dump_tx);
        let handle = tokio::spawn(mgr.run());
        send_peer_up(&event_tx, sample_peer_info()).await;
        wait_until_received(&event_tx, 16).await;
        let (bootstrap, mut c_rx) = connect_collector(&control_tx, 0, collector_addr(0), 16).await;
        complete_bootstrap(&control_tx, 0, bootstrap.generation).await;
        let request = post_dump_rx.recv().await.unwrap();
        drop(request.reply);
        let closed = tokio::time::timeout(std::time::Duration::from_secs(2), c_rx.recv())
            .await
            .unwrap();
        assert!(
            closed.is_none(),
            "failed table dump closes the collector channel"
        );
        drop((event_tx, control_tx));
        handle.await.unwrap();
    }

    #[tokio::test]
    async fn post_dump_retries_after_rib_session_refusal() {
        let (event_tx, event_rx) = mpsc::channel(16);
        let (control_tx, control_rx) = mpsc::channel(16);
        let (post_dump_tx, mut post_dump_rx) = mpsc::channel(4);
        let mgr = BmpManager::new(
            event_rx,
            control_rx,
            vec![(collector_addr(0), post_filter(), BmpVersion::V3)],
            BgpMetrics::new(),
        )
        .with_rib_in_post(post_dump_tx);
        let handle = tokio::spawn(mgr.run());
        send_peer_up(&event_tx, sample_peer_info()).await;
        wait_until_received(&event_tx, 16).await;
        let (bootstrap, _c_rx) = connect_collector(&control_tx, 0, collector_addr(0), 16).await;
        complete_bootstrap(&control_tx, 0, bootstrap.generation).await;
        let first = post_dump_rx.recv().await.unwrap();
        assert_eq!(first.connections.as_ref(), &[1]);
        let cursor = crate::types::BmpPostDumpCursor {
            neighbor: sample_peer_info().neighbor,
            family: 0,
            after: None,
            emit_eor: false,
            incomplete: false,
            vpn_page: None,
        };
        first
            .reply
            .send(crate::types::BmpPostDumpChunk {
                messages: Vec::new(),
                next: Some(cursor.clone()),
                retry: true,
            })
            .unwrap();
        let retry = tokio::time::timeout(std::time::Duration::from_secs(2), post_dump_rx.recv())
            .await
            .expect("retry request arrives")
            .unwrap();
        assert_eq!(retry.cursor, Some(cursor));
        assert_eq!(retry.connections.as_ref(), &[1]);
        retry
            .reply
            .send(crate::types::BmpPostDumpChunk {
                messages: Vec::new(),
                next: None,
                retry: false,
            })
            .unwrap();
        drop((event_tx, control_tx));
        handle.await.unwrap();
    }

    #[tokio::test]
    async fn post_live_buffer_overflow_closes_only_that_collector_generation() {
        let (event_tx, event_rx) = mpsc::channel(LOC_RIB_DUMP_LIVE_BUFFER_CAP + 16);
        let (control_tx, control_rx) = mpsc::channel(16);
        let (post_dump_tx, mut post_dump_rx) = mpsc::channel(4);
        let metrics = BgpMetrics::new();
        let mgr = BmpManager::new(
            event_rx,
            control_rx,
            vec![(collector_addr(0), post_filter(), BmpVersion::V3)],
            metrics.clone(),
        )
        .with_rib_in_post(post_dump_tx);
        let handle = tokio::spawn(mgr.run());
        send_peer_up(&event_tx, sample_peer_info()).await;
        wait_until_received(&event_tx, LOC_RIB_DUMP_LIVE_BUFFER_CAP + 16).await;
        let (bootstrap, mut c_rx) = connect_collector(&control_tx, 0, collector_addr(0), 16).await;
        complete_bootstrap(&control_tx, 0, bootstrap.generation).await;
        let _request = post_dump_rx.recv().await.unwrap();
        let timestamp = UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_003);
        for _ in 0..=LOC_RIB_DUMP_LIVE_BUFFER_CAP {
            event_tx
                .send(BmpEvent::RibInPostRouteMonitoring {
                    neighbor: sample_peer_info().neighbor,
                    connection_id: 1,
                    update_pdu: Bytes::from_static(&[0xAB; 23]),
                    timestamp,
                })
                .await
                .unwrap();
        }
        let closed = tokio::time::timeout(std::time::Duration::from_secs(2), c_rx.recv())
            .await
            .unwrap();
        assert!(
            closed.is_none(),
            "overflow closes the incomplete collector generation"
        );
        let drops = metric_value_with_labels(
            &metrics,
            "bmp_collector_drops_total",
            &[
                ("collector", &collector_addr(0).to_string()),
                ("phase", "rib_in_post_dump"),
                ("reason", "live_buffer_full"),
            ],
        );
        assert_eq!(
            drops,
            u64::try_from(LOC_RIB_DUMP_LIVE_BUFFER_CAP + 1).unwrap()
        );
        drop((event_tx, control_tx));
        handle.await.unwrap();
    }

    #[tokio::test]
    async fn rib_in_post_loss_keeps_queued_loc_rib_events() {
        let (event_tx, event_rx) = mpsc::channel(8);
        let (_control_tx, control_rx) = mpsc::channel(8);
        let (loc_tx, mut loc_rx) = mpsc::channel(8);
        let (post_tx, mut post_rx) = mpsc::channel(8);
        let (loc_dump_tx, _loc_dump_rx) = mpsc::channel(1);
        let (post_dump_tx, _post_dump_rx) = mpsc::channel(1);
        let mut manager = BmpManager::new_connected_for_test(
            event_rx,
            control_rx,
            vec![
                (collector_addr(0), loc_tx, loc_rib_filter(), BmpVersion::V3),
                (collector_addr(1), post_tx, post_filter(), BmpVersion::V3),
            ],
            BgpMetrics::new(),
        )
        .with_loc_rib(loc_rib_config(), loc_dump_tx)
        .with_rib_in_post(post_dump_tx);
        event_tx
            .send(BmpEvent::LocRibRouteMonitoring {
                update_pdu: Bytes::from_static(&[0xAA; 23]),
                timestamp: UNIX_EPOCH,
                path_status: None,
            })
            .await
            .unwrap();
        event_tx
            .send(BmpEvent::RibInPostRouteMonitoring {
                neighbor: sample_peer_info().neighbor,
                connection_id: 1,
                update_pdu: Bytes::from_static(&[0xBB; 23]),
                timestamp: UNIX_EPOCH,
            })
            .await
            .unwrap();

        manager.reset_rib_in_post_collectors().await;

        let loc = loc_rx
            .try_recv()
            .expect("queued Loc-RIB event survives post-policy loss");
        assert_eq!(loc[5], 0, "Loc-RIB route monitoring message type");
        assert!(matches!(
            manager.collectors[1].phase,
            CollectorPhase::Disconnected
        ));
        assert!(
            post_rx.try_recv().is_err(),
            "queued post-policy event is dropped"
        );
        drop(manager);
        assert!(
            post_rx.recv().await.is_none(),
            "post collector was disconnected"
        );
    }

    async fn post_manager(
        peers: u64,
        capacity: usize,
    ) -> (
        mpsc::Sender<BmpEvent>,
        mpsc::Sender<BmpControlEvent>,
        mpsc::Receiver<BmpPostDumpRequest>,
        mpsc::Receiver<Bytes>,
    ) {
        let (event_tx, event_rx) = mpsc::channel(16);
        let (control_tx, control_rx) = mpsc::channel(16);
        let (dump_tx, dump_rx) = mpsc::channel(4);
        let mgr = BmpManager::new(
            event_rx,
            control_rx,
            vec![(collector_addr(0), post_filter(), BmpVersion::V3)],
            BgpMetrics::new(),
        )
        .with_rib_in_post(dump_tx);
        tokio::spawn(mgr.run());
        for neighbor in 1..=peers {
            event_tx.send(post_peer_up(neighbor, 1)).await.unwrap();
        }
        wait_until_received(&event_tx, 16).await;
        let (bootstrap, rows) =
            connect_collector(&control_tx, 0, collector_addr(0), capacity).await;
        complete_bootstrap(&control_tx, 0, bootstrap.generation).await;
        (event_tx, control_tx, dump_rx, rows)
    }

    fn post_peer(neighbor: u64) -> BmpPeerInfo {
        BmpPeerInfo {
            neighbor,
            ..sample_peer_info()
        }
    }

    fn post_peer_up(neighbor: u64, session: u64) -> BmpEvent {
        let mut up = peer_up_event(post_peer(neighbor));
        if let BmpEvent::PeerUp { connection_id, .. } = &mut up {
            *connection_id = session;
        }
        up
    }

    fn post_peer_down(neighbor: u64) -> BmpEvent {
        BmpEvent::PeerDown {
            peer_info: post_peer(neighbor),
            reason: crate::PeerDownReason::LocalNoNotification(0),
        }
    }

    fn post_change(neighbor: u64, connection_id: u64, mark: u8) -> BmpEvent {
        BmpEvent::RibInPostRouteMonitoring {
            neighbor,
            connection_id,
            update_pdu: Bytes::from(vec![mark; 23]),
            timestamp: UNIX_EPOCH,
        }
    }

    fn post_cursor(neighbor: u64) -> crate::types::BmpPostDumpCursor {
        crate::types::BmpPostDumpCursor {
            neighbor,
            family: 0,
            after: None,
            emit_eor: false,
            incomplete: false,
            vpn_page: None,
        }
    }

    fn post_reply(request: BmpPostDumpRequest, rows: &[(u64, u8)], next: Option<u64>, retry: bool) {
        let messages = rows
            .iter()
            .map(|&(neighbor, mark)| crate::types::BmpPostDumpMessage {
                end_of_rib: false,
                neighbor,
                update_pdu: Bytes::from(vec![mark; 23]),
                timestamp: UNIX_EPOCH,
            })
            .collect();
        let _ = request.reply.send(crate::types::BmpPostDumpChunk {
            messages,
            next: next.map(post_cursor),
            retry,
        });
    }

    async fn soon<T>(wait: impl Future<Output = T>) -> T {
        tokio::time::timeout(std::time::Duration::from_secs(2), wait)
            .await
            .expect("nothing within two seconds")
    }

    /// The message type of a Peer Up or Down, or the mark of a route.
    async fn next_post(rows: &mut mpsc::Receiver<Bytes>) -> u8 {
        let row = soon(rows.recv()).await.expect("collector stays connected");
        if row[5] == 0 {
            row[row.len() - 1]
        } else {
            row[5]
        }
    }

    #[derive(Debug)]
    struct PreReader(mpsc::Sender<BmpPostDumpRequest>);

    impl crate::types::BmpPreSource for PreReader {
        fn request(
            &self,
            request: BmpPostDumpRequest,
        ) -> std::pin::Pin<Box<dyn Future<Output = bool> + Send + '_>> {
            Box::pin(async move { self.0.send(request).await.is_ok() })
        }
    }

    fn retained_up(neighbor: u64, tx: &mpsc::Sender<BmpPostDumpRequest>) -> BmpEvent {
        let up = post_peer_up(neighbor, 17);
        if let BmpEvent::PeerUp { epoch, .. } = &up {
            epoch.attach_pre(PreReader(tx.clone()));
        }
        up
    }

    fn pre_change(neighbor: u64, mark: u8) -> BmpEvent {
        BmpEvent::RouteMonitoring {
            peer_info: post_peer(neighbor),
            update_pdu: Bytes::from(vec![mark; 23]),
        }
    }

    async fn pre_connect(manager: &mut BmpManager, id: usize) -> mpsc::Receiver<Bytes> {
        let (sender, rx) = mpsc::channel(32);
        let (tx, up) = tokio::sync::oneshot::channel();
        manager
            .handle_collector_connected(id, manager.collectors[id].addr, sender, tx)
            .await;
        let bootstrap = up.await.unwrap();
        assert_eq!(bootstrap.messages.len(), manager.peer_up_cache.len());
        manager.handle_bootstrap_complete(id, bootstrap.generation);
        rx
    }

    #[tokio::test]
    async fn pre_live_only_connect_starts_no_dump_or_buffer() {
        let mut manager = BmpManager::new(
            mpsc::channel(1).1,
            mpsc::channel(1).1,
            vec![(
                collector_addr(0),
                BmpMonitorFilter::default(),
                BmpVersion::V3,
            )],
            BgpMetrics::new(),
        );
        for id in 1..=32 {
            manager.handle_event(&post_peer_up(id, 1)).await;
        }
        let mut rx = pre_connect(&mut manager, 0).await;
        assert_eq!(manager.active_post_dumps.capacity(), 0);
        manager.handle_event(&pre_change(17, 0xEF)).await;
        assert_eq!(next_post(&mut rx).await, 0xEF);
    }

    #[tokio::test]
    async fn pre_connect_holds_changes_through_page_then_sends_marker_with_l_clear() {
        let (tx, mut requests) = mpsc::channel(4);
        let (post, mut post_requests) = mpsc::channel(4);
        let mut manager = BmpManager::new(
            mpsc::channel(1).1,
            mpsc::channel(1).1,
            vec![(
                collector_addr(0),
                BmpMonitorFilter {
                    rib_in_pre: true,
                    ..post_filter()
                },
                BmpVersion::V3,
            )],
            BgpMetrics::new(),
        )
        .with_rib_in_post(post);
        manager.handle_event(&retained_up(1, &tx)).await;
        let mut rx = pre_connect(&mut manager, 0).await;
        let first = soon(requests.recv()).await.unwrap();
        assert_eq!(first.connections.as_ref(), &[17]);
        post_reply(first, &[(1, 0xA0)], Some(1), false);
        let page = soon(requests.recv()).await.unwrap();
        assert_eq!(next_post(&mut rx).await, 0xA0);
        manager.handle_event(&pre_change(1, 0xA2)).await;
        assert!(rx.try_recv().is_err());
        let message = |mark, end_of_rib| crate::BmpPostDumpMessage {
            end_of_rib,
            neighbor: 1,
            update_pdu: Bytes::from(vec![mark; 23]),
            timestamp: UNIX_EPOCH,
        };
        page.reply
            .send(crate::BmpPostDumpChunk {
                messages: vec![message(0xA1, false), message(0xA3, true)],
                next: None,
                retry: false,
            })
            .unwrap();
        post_reply(
            soon(post_requests.recv()).await.unwrap(),
            &[(1, 0xB1)],
            None,
            false,
        );
        for (mark, flags) in [(0xA1, 0), (0xA2, 0), (0xA3, 0), (0xB1, 0x40)] {
            let row = soon(rx.recv()).await.unwrap();
            assert_eq!(row[7] & 0x50, flags);
            assert_eq!(row.last(), Some(&mark));
        }
    }

    /// The Peer Down of a session that has ended can still be in the event
    /// queue when its table stops. The other neighbors keep their views.
    #[tokio::test]
    async fn pre_table_of_an_ended_session_does_not_close_the_collector() {
        for answers in [false, true] {
            let (ended, mut unanswered) = mpsc::channel(4);
            let (tx, mut requests) = mpsc::channel(4);
            let mut manager = BmpManager::new(
                mpsc::channel(1).1,
                mpsc::channel(1).1,
                vec![(
                    collector_addr(0),
                    BmpMonitorFilter::default(),
                    BmpVersion::V3,
                )],
                BgpMetrics::new(),
            );
            manager.handle_event(&retained_up(1, &ended)).await;
            manager.handle_event(&retained_up(2, &tx)).await;
            if !answers {
                unanswered.close();
            }
            let mut rx = pre_connect(&mut manager, 0).await;
            if answers {
                drop(soon(unanswered.recv()).await.unwrap());
            }
            let page = soon(requests.recv()).await.unwrap();
            post_reply(page, &[(2, 0xBA)], None, false);
            assert_eq!(next_post(&mut rx).await, 0xBA);
            let done = soon(manager.post_dump_done_rx.recv()).await.unwrap();
            manager.handle_post_dump_done(&done);
            manager.handle_event(&post_peer_down(1)).await;
            assert_eq!(soon(rx.recv()).await.unwrap()[5], 2);
            manager.handle_event(&pre_change(2, 0xBB)).await;
            assert_eq!(next_post(&mut rx).await, 0xBB);
        }
    }

    #[tokio::test]
    async fn pre_reconnect_and_peer_down_fence_stale_pages_independently() {
        let (tx, mut requests) = mpsc::channel(4);
        let mut manager = BmpManager::new(
            mpsc::channel(1).1,
            mpsc::channel(1).1,
            (0..2)
                .map(|id| {
                    (
                        collector_addr(id),
                        BmpMonitorFilter::default(),
                        BmpVersion::V3,
                    )
                })
                .collect(),
            BgpMetrics::new(),
        );
        for id in 1..=2 {
            manager.handle_event(&retained_up(id, &tx)).await;
        }
        let mut old = pre_connect(&mut manager, 0).await;
        let stale = soon(requests.recv()).await.unwrap();
        let mut other = pre_connect(&mut manager, 1).await;
        let a = soon(requests.recv()).await.unwrap();
        let mut new = pre_connect(&mut manager, 0).await;
        let b = soon(requests.recv()).await.unwrap();
        post_reply(stale, &[(1, 0xEE)], None, false);
        assert!(soon(old.recv()).await.is_none());
        manager.handle_event(&pre_change(1, 0xDD)).await;
        manager.handle_event(&post_peer_down(1)).await;
        for page in [a, b] {
            post_reply(page, &[(1, 0xCC)], Some(1), false);
        }
        for _ in 0..2 {
            let next = soon(requests.recv()).await.unwrap();
            assert_eq!(next.neighbors.as_ref(), &[2]);
            post_reply(next, &[(2, 0xBA)], None, false);
        }
        for rx in [&mut new, &mut other] {
            assert_eq!(next_post(rx).await, 2);
            assert_eq!(next_post(rx).await, 0xBA);
        }
    }

    /// The RIB can still work through a session's updates after its Peer
    /// Down and its successor's Peer Up. It reports no withdrawal when that
    /// session ends, so such a route would stay at the collector for ever.
    #[tokio::test]
    async fn post_change_of_an_ended_session_stays_out_of_its_successors_view() {
        let (events, _control, mut requests, mut rows) = post_manager(1, 32).await;
        post_reply(soon(requests.recv()).await.unwrap(), &[], None, false);
        for event in [
            post_peer_down(1),
            post_peer_up(1, 2),
            post_change(1, 1, 0xA1),
            post_change(1, 2, 0xA2),
        ] {
            events.send(event).await.unwrap();
        }
        wait_until_received(&events, 16).await;
        let table = soon(requests.recv()).await.unwrap();
        assert_eq!(table.connections.as_ref(), &[2]);
        post_reply(table, &[(1, 0xB2)], None, false);
        for expected in [2, 3, 0xB2, 0xA2] {
            assert_eq!(next_post(&mut rows).await, expected);
        }
    }

    /// One neighbor that keeps going up and down must not keep a collector
    /// from getting the table of the others.
    #[tokio::test]
    async fn post_peer_down_during_a_table_ends_only_that_neighbors_rows() {
        let (events, _control, mut requests, mut rows) = post_manager(3, 32).await;
        let table = soon(requests.recv()).await.unwrap();
        assert_eq!(table.neighbors.as_ref(), &[1, 2, 3]);
        for event in [
            post_change(1, 1, 0xA1),
            post_change(3, 1, 0xA3),
            post_peer_down(1),
            post_peer_down(2),
            post_peer_up(1, 2),
            post_change(1, 2, 0xA4),
        ] {
            events.send(event).await.unwrap();
        }
        wait_until_received(&events, 16).await;
        post_reply(table, &[(1, 0xB1)], Some(1), false);
        let rest = soon(requests.recv()).await.unwrap();
        assert_eq!(rest.cursor, Some(post_cursor(3)), "1 and 2 are skipped");
        post_reply(rest, &[(3, 0xB3)], None, false);
        let again = soon(requests.recv()).await.unwrap();
        assert_eq!(again.neighbors.as_ref(), &[1]);
        assert_eq!(again.connections.as_ref(), &[2]);
        post_reply(again, &[(1, 0xB4)], None, false);
        for expected in [2, 2, 3, 0xA3, 0xA4, 0xB3, 0xB4] {
            assert_eq!(next_post(&mut rows).await, expected);
        }
    }

    #[tokio::test]
    async fn post_peer_down_before_the_table_drops_only_that_neighbors_held_changes() {
        let (event_tx, event_rx) = mpsc::channel(16);
        let (_control_tx, control_rx) = mpsc::channel(16);
        let (dump_tx, mut dump_rx) = mpsc::channel(4);
        let mut mgr = BmpManager::new(
            event_rx,
            control_rx,
            vec![(collector_addr(0), post_filter(), BmpVersion::V3)],
            BgpMetrics::new(),
        )
        .with_rib_in_post(dump_tx);
        for neighbor in [1, 2] {
            mgr.handle_event(&post_peer_up(neighbor, 1)).await;
        }
        let (sender, mut rows) = mpsc::channel(16);
        let (bootstrap, _bootstrap) = tokio::sync::oneshot::channel();
        mgr.handle_collector_connected(0, collector_addr(0), sender, bootstrap)
            .await;
        let generation = mgr.collectors[0].phase.generation().unwrap();
        mgr.handle_event(&post_change(1, 1, 0xA1)).await;
        mgr.handle_event(&post_change(2, 1, 0xA2)).await;
        mgr.handle_event(&post_peer_down(1)).await;
        mgr.handle_bootstrap_complete(0, generation);
        let run = tokio::spawn(mgr.run());
        let table = soon(dump_rx.recv()).await.unwrap();
        assert_eq!(table.neighbors.as_ref(), &[2]);
        post_reply(table, &[], None, false);
        for expected in [2, 0xA2] {
            assert_eq!(next_post(&mut rows).await, expected);
        }
        drop(event_tx);
        run.abort();
    }

    /// A neighbor can go down while the held changes wait for room.
    #[tokio::test]
    async fn post_flush_skips_a_neighbor_that_ends_while_it_waits_for_room() {
        let (_event_tx, event_rx) = mpsc::channel(1);
        let (_control_tx, control_rx) = mpsc::channel(1);
        let (collector_tx, mut rows) = mpsc::channel(1);
        let mut mgr = BmpManager::new_connected_for_test(
            event_rx,
            control_rx,
            vec![(
                collector_addr(0),
                collector_tx,
                post_filter(),
                BmpVersion::V3,
            )],
            BgpMetrics::new(),
        );
        let held = [(1, b"a"), (1, b"b"), (2, b"c")]
            .map(|(neighbor, row)| (neighbor, Bytes::from_static(row)))
            .into();
        let generation = mgr.collectors[0].phase.generation().unwrap();
        mgr.spawn_post_flush(0, generation, held);
        while rows.is_empty() {
            tokio::task::yield_now().await;
        }
        mgr.end_post_rows(1);
        assert_eq!(soon(rows.recv()).await.unwrap(), Bytes::from_static(b"a"));
        assert_eq!(soon(rows.recv()).await.unwrap(), Bytes::from_static(b"c"));
    }

    /// A lost Peer Down cannot leave a table waiting for a session that has
    /// a successor.
    #[tokio::test]
    async fn post_table_of_a_replaced_session_makes_room_for_its_successor() {
        let (events, _control, mut requests, mut rows) = post_manager(1, 32).await;
        let old = soon(requests.recv()).await.unwrap();
        events.send(post_peer_up(1, 2)).await.unwrap();
        wait_until_received(&events, 16).await;
        post_reply(old, &[], Some(1), true);
        let new = soon(requests.recv()).await.unwrap();
        assert_eq!((new.connections.as_ref(), &new.cursor), (&[2][..], &None));
        post_reply(new, &[(1, 0xB2)], None, false);
        for expected in [3, 0xB2] {
            assert_eq!(next_post(&mut rows).await, expected);
        }
    }

    /// The changes of every neighbor wait behind a table, so one session
    /// that the RIB never registers must not hold them without an end.
    #[tokio::test(start_paused = true)]
    async fn post_table_gives_up_on_a_session_the_rib_does_not_register() {
        let (_events, _control, mut requests, mut rows) = post_manager(1, 32).await;
        let started = tokio::time::Instant::now();
        loop {
            tokio::select! {
                request = requests.recv() => {
                    post_reply(request.unwrap(), &[], Some(1), true);
                }
                row = rows.recv() => {
                    assert!(row.is_none(), "no row, only the end of the connection");
                    break;
                }
            }
            assert!(started.elapsed() < LOC_RIB_DUMP_REPLY_TIMEOUT * 2);
        }
        assert!(started.elapsed() >= LOC_RIB_DUMP_REPLY_TIMEOUT);
    }

    /// The client sees the end of a connection when the last sender is gone.
    /// A table that waits for the RIB must not keep one.
    #[tokio::test]
    async fn post_table_does_not_keep_a_failed_connection_open() {
        let (events, _control, mut requests, mut rows) = post_manager(1, 1).await;
        let _unanswered = soon(requests.recv()).await.unwrap();
        for neighbor in [2, 3] {
            events.send(post_peer_up(neighbor, 1)).await.unwrap();
        }
        wait_until_received(&events, 16).await;
        assert_eq!(next_post(&mut rows).await, 3);
        assert!(soon(rows.recv()).await.is_none());
    }

    /// A table can go out faster than its collector reads. The manager does
    /// not wait for room, so a Peer Down must still find some.
    #[tokio::test]
    async fn post_table_leaves_room_for_a_peer_down() {
        let (events, _control, mut requests, mut rows) = post_manager(2, 8).await;
        let table = soon(requests.recv()).await.unwrap();
        post_reply(table, &[(1, 0xB1); 20], None, false);
        while rows.is_empty() {
            tokio::task::yield_now().await;
        }
        for _ in 0..50 {
            tokio::task::yield_now().await;
        }
        events.send(post_peer_down(2)).await.unwrap();
        wait_until_received(&events, 16).await;
        let mut seen = Vec::new();
        for _ in 0..21 {
            seen.push(next_post(&mut rows).await);
        }
        seen.sort_unstable();
        assert_eq!(seen, [vec![2], vec![0xB1; 20]].concat());
    }

    #[tokio::test]
    async fn loc_rib_table_and_held_changes_leave_half_the_channel() {
        for held in [false, true] {
            let (dump_tx, mut dump_rx) = mpsc::channel(1);
            let (collector_tx, rows) = mpsc::channel(8);
            let row = Bytes::from_static(&[0xAA; 23]);
            let task = if held {
                let flush = FlushForwarder {
                    collector_tx,
                    generation: Arc::new(AtomicU64::new(1)),
                    dump_generation: 1,
                    depth: None,
                };
                let (done_tx, _done_rx) = mpsc::channel(1);
                tokio::spawn(flush_held_post(flush, held_rows(row, 20), done_tx, 0))
            } else {
                let forwarder = dump_forwarder(dump_tx, collector_tx);
                let task = tokio::spawn(async move {
                    let _ = stream_loc_rib_dump(forwarder).await;
                });
                let _ = dump_rx
                    .recv()
                    .await
                    .unwrap()
                    .reply
                    .send(crate::types::BmpDumpChunk {
                        messages: vec![(row, UNIX_EPOCH, None); 20],
                        next: None,
                    });
                task
            };
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            assert_eq!(rows.len(), 4, "held {held}");
            task.abort();
        }
    }

    #[tokio::test(start_paused = true)]
    async fn post_policy_registration_deadline_includes_an_unanswered_retry() {
        let (_events, _control, mut requests, mut rows) = post_manager(1, 32).await;
        post_reply(soon(requests.recv()).await.unwrap(), &[], Some(1), true);
        let retry = soon(requests.recv()).await.unwrap();
        tokio::time::advance(LOC_RIB_DUMP_REPLY_TIMEOUT / 2).await;
        post_reply(retry, &[], Some(1), true);
        let _unanswered = soon(requests.recv()).await.unwrap();
        tokio::time::advance(LOC_RIB_DUMP_REPLY_TIMEOUT / 2).await;
        assert!(soon(rows.recv()).await.is_none());
    }

    /// More changes than the live buffer holds can arrive during a table.
    /// They wait only for the rows that the RIB has read already.
    #[tokio::test]
    async fn post_changes_go_out_between_two_chunks_of_a_table() {
        let (events, _control, mut requests, mut rows) = post_manager(1, 4096).await;
        let mut request = soon(requests.recv()).await.unwrap();
        for _ in 0..3 {
            for _ in 0..LOC_RIB_DUMP_LIVE_BUFFER_CAP / 2 {
                events.send(post_change(1, 1, 0xA1)).await.unwrap();
            }
            wait_until_received(&events, 16).await;
            post_reply(request, &[(1, 0xB1)], Some(1), false);
            assert_eq!(next_post(&mut rows).await, 0xB1);
            for _ in 0..LOC_RIB_DUMP_LIVE_BUFFER_CAP / 2 {
                assert_eq!(next_post(&mut rows).await, 0xA1);
            }
            request = soon(requests.recv()).await.unwrap();
        }
    }

    /// Tables that start one after another must not hold back the changes of
    /// a neighbor whose own table is complete.
    #[tokio::test]
    async fn post_changes_do_not_wait_for_the_tables_of_later_neighbors() {
        let (events, _control, mut requests, mut rows) = post_manager(1, 64).await;
        post_reply(soon(requests.recv()).await.unwrap(), &[], None, false);
        wait_until_received(&events, 16).await;
        events.send(post_peer_up(2, 1)).await.unwrap();
        assert_eq!(next_post(&mut rows).await, 3);
        let second = soon(requests.recv()).await.unwrap();
        events.send(post_change(1, 1, 0xA1)).await.unwrap();
        events.send(post_peer_up(3, 1)).await.unwrap();
        assert_eq!(next_post(&mut rows).await, 3);
        post_reply(second, &[], None, false);
        let _third = soon(requests.recv()).await.unwrap();
        assert_eq!(next_post(&mut rows).await, 0xA1);
    }

    #[tokio::test]
    async fn post_table_remembers_only_ended_members_of_its_frozen_roster() {
        let (tx, mut rx) = mpsc::channel(16);
        let (dump_tx, mut requests) = mpsc::channel(1);
        let mut mgr = BmpManager::new_connected_for_test(
            mpsc::channel(1).1,
            mpsc::channel(1).1,
            vec![(collector_addr(0), tx, post_filter(), BmpVersion::V3)],
            BgpMetrics::new(),
        )
        .with_rib_in_post(dump_tx);
        mgr.handle_event(&post_peer_up(1, 1)).await;
        assert_eq!(next_post(&mut rx).await, 3);
        let table = soon(requests.recv()).await.unwrap();
        for peer in 2..=65 {
            mgr.handle_event(&post_peer_up(peer, peer)).await;
            mgr.handle_event(&post_peer_down(peer)).await;
            assert_eq!(next_post(&mut rx).await, 3);
            assert_eq!(next_post(&mut rx).await, 2);
        }
        mgr.handle_event(&post_peer_down(1)).await;
        let dump = &mgr.active_post_dumps[&0];
        assert_eq!(dump.pending, [] as [u64; 0]);
        assert_eq!(
            lock_rows(&dump.rows).ended,
            table.neighbors.iter().copied().collect()
        );
    }

    #[tokio::test]
    async fn post_markers_follow_held_changes_without_reordering_later_routes() {
        let (events, _control, mut requests, mut rows) = post_manager(2, 32).await;
        let request = soon(requests.recv()).await.unwrap();
        for peer in [2, 1] {
            events
                .send(post_change(peer, 1, if peer == 1 { 0xA1 } else { 0xA2 }))
                .await
                .unwrap();
        }
        wait_until_received(&events, 16).await;
        let row = |neighbor, mark: u8, end_of_rib| crate::types::BmpPostDumpMessage {
            neighbor,
            end_of_rib,
            update_pdu: Bytes::from(vec![mark; 23]),
            timestamp: UNIX_EPOCH,
        };
        request
            .reply
            .send(crate::types::BmpPostDumpChunk {
                messages: vec![
                    row(1, 0xB1, false),
                    row(1, 0xE1, true),
                    row(2, 0xB2, false),
                    row(2, 0xE2, true),
                ],
                next: None,
                retry: false,
            })
            .unwrap();
        let mut seen = Vec::new();
        for _ in 0..6 {
            seen.push(next_post(&mut rows).await);
        }
        for peer in [1, 2] {
            let own: Vec<_> = seen
                .iter()
                .copied()
                .filter(|mark| mark & 0x0f == peer)
                .collect();
            assert_eq!(own, [0xB0 | peer, 0xA0 | peer, 0xE0 | peer]);
        }
    }

    #[tokio::test]
    async fn post_ipv4_marker_follows_held_ipv4_change() {
        let (events, _control, mut requests, mut rows) = post_manager(1, 32).await;
        let request = soon(requests.recv()).await.unwrap();
        events.send(post_change(1, 1, 0xA1)).await.unwrap();
        wait_until_received(&events, 16).await;
        let row = |mark: u8, end_of_rib| crate::types::BmpPostDumpMessage {
            neighbor: 1,
            end_of_rib,
            update_pdu: Bytes::from(vec![mark; 23]),
            timestamp: UNIX_EPOCH,
        };
        request
            .reply
            .send(crate::types::BmpPostDumpChunk {
                messages: vec![
                    row(0xB1, false),
                    row(0xE1, true),
                    row(0xE2, true),
                    row(0xE3, true),
                    row(0xE4, true),
                ],
                next: None,
                retry: false,
            })
            .unwrap();
        let mut seen = Vec::new();
        for _ in 0..6 {
            seen.push(next_post(&mut rows).await);
        }
        assert_eq!(seen, [0xB1, 0xA1, 0xE1, 0xE2, 0xE3, 0xE4], "{seen:02X?}");
    }
}
